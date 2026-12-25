//! Sequence/timestamp/marker-aware VP8 frame assembler with a
//! bounded reorder deadline, NACK generation and PLI signalling
//! (RFC 7741 VP8 payload descriptor, RFC 3550 RTP sequence space).
//!
//! This is the receive-side core that sits between the RTP sink
//! and the VP8 decoder. Packets may arrive reordered, duplicated
//! or not at all; the assembler:
//!
//! - orders fragments by *extended* RTP sequence number (the
//!   16-bit wire sequence is unwrapped, so wrap-around at
//!   65535 -> 0 is invisible to callers) inside a bounded
//!   reorder buffer,
//! - groups fragments by RTP timestamp and completes a frame
//!   only on the marker packet with every sequence present —
//!   a frame is never glued to its neighbour or delivered
//!   with a hole in it,
//! - drops duplicates (already buffered, or recently consumed)
//!   and late packets (sequence already passed, including
//!   retransmissions that arrive after the reorder deadline),
//! - detects sequence gaps and reports the exact missing
//!   sequence numbers as a NACK list, re-reporting still-missing
//!   sequences on a repeat interval so the caller can re-send
//!   the RTCP NACK while repair is still possible,
//! - detects picture-ID gaps (RFC 7741 `PictureID`, 7- or 15-bit)
//!   at frame starts, which catch whole lost frames even if
//!   sequence accounting was resynchronised,
//! - abandons an incomplete frame once the reorder deadline
//!   passes, resynchronises on the next frame start, drops
//!   delta frames until a keyframe arrives (a delta referencing
//!   a lost frame would corrupt the decoder's reference), and
//!   raises a PLI-needed signal (edge-triggered, with a repeat
//!   interval while it stays unanswered) so the caller can send
//!   RTCP PLI / a signalling keyframe request,
//! - bounds every allocation a peer can force: packet count,
//!   buffered bytes, single-packet bytes, assembled-frame bytes,
//!   future-sequence window and NACK report size are all capped
//!   in [`Vp8ReorderConfig`]. Overflow drops the *incoming*
//!   packet, never evicts buffered data, and is counted.
//!
//! Time is supplied by the caller as a monotonic millisecond
//! clock (`now_ms`); the assembler owns no timer and no socket,
//! which keeps it deterministic and unit-testable. Call
//! [`Vp8ReorderAssembler::poll`] periodically (e.g. on the
//! playout tick) so deadlines expire and NACK/PLI repeats fire
//! even when no packets are arriving.
//!
//! Clean-room implementation from the RFCs; no third-party code
//! copied. Pure `std`, no dependencies.

use std::collections::{BTreeMap, BTreeSet};

/// Default reorder deadline: how long a gap may stay open
/// waiting for a retransmission / reordered fragment before the
/// incomplete frame is abandoned. ~4-5 frames at 30 fps — long
/// enough for one NACK round trip on a mobile link, short
/// enough that the decoder is not starved.
pub const DEFAULT_DEADLINE_MS: u64 = 150;
/// Default interval after which still-missing sequences are
/// re-reported in the NACK list.
pub const DEFAULT_NACK_REPEAT_MS: u64 = 100;
/// Default interval after which an unanswered PLI-needed signal
/// is re-raised.
pub const DEFAULT_PLI_REPEAT_MS: u64 = 500;
/// Default reorder-buffer packet cap. A 4K keyframe at
/// ~1200-byte payloads is a few thousand packets; beyond this
/// the peer is flooding, not reordering. Also used as the
/// future-sequence window: a packet further ahead than this is
/// dropped as implausible.
pub const DEFAULT_MAX_BUFFER_PACKETS: usize = 4096;
/// Default reorder-buffer byte cap (descriptor-stripped bytes).
pub const DEFAULT_MAX_BUFFER_BYTES: usize = 8 * 1024 * 1024;
/// Default assembled-frame byte cap.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// Default single-packet payload cap. RTP over UDP cannot
/// exceed 64 KiB; anything larger is not a wire packet.
pub const DEFAULT_MAX_PACKET_BYTES: usize = 64 * 1024;
/// Default cap on sequences reported in one NACK list, so a
/// crafted sequence jump cannot force an unbounded report.
pub const DEFAULT_MAX_NACK_PER_REPORT: usize = 256;

/// How many recently consumed sequences are remembered to
/// classify a re-arrival as a duplicate rather than merely late.
const RECENT_CONSUMED: u64 = 2048;

/// Tunables for [`Vp8ReorderAssembler`]. Every field is clamped
/// to a sane minimum by [`Vp8ReorderAssembler::new`], so a zero
/// or absurd config cannot disable the bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vp8ReorderConfig {
    /// Reorder deadline in milliseconds (see
    /// [`DEFAULT_DEADLINE_MS`]).
    pub deadline_ms: u64,
    /// NACK re-report interval in milliseconds.
    pub nack_repeat_ms: u64,
    /// PLI-needed re-raise interval in milliseconds.
    pub pli_repeat_ms: u64,
    /// Max packets held in the reorder buffer; also the
    /// future-sequence acceptance window.
    pub max_buffer_packets: usize,
    /// Max descriptor-stripped bytes held in the reorder buffer.
    pub max_buffer_bytes: usize,
    /// Max bytes in one assembled frame.
    pub max_frame_bytes: usize,
    /// Max bytes in one incoming RTP payload (descriptor
    /// included).
    pub max_packet_bytes: usize,
    /// Max sequences in one NACK report.
    pub max_nack_per_report: usize,
    /// When true (default), delta frames are dropped until the
    /// first keyframe: a stream joined mid-GOP cannot be
    /// decoded anyway, and PLI is raised for the first delta
    /// frame seen. Set false only for tests / known-keyframe
    /// senders that omit the keyframe flag semantics.
    pub require_keyframe_first: bool,
}

impl Default for Vp8ReorderConfig {
    fn default() -> Self {
        Self {
            deadline_ms: DEFAULT_DEADLINE_MS,
            nack_repeat_ms: DEFAULT_NACK_REPEAT_MS,
            pli_repeat_ms: DEFAULT_PLI_REPEAT_MS,
            max_buffer_packets: DEFAULT_MAX_BUFFER_PACKETS,
            max_buffer_bytes: DEFAULT_MAX_BUFFER_BYTES,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_packet_bytes: DEFAULT_MAX_PACKET_BYTES,
            max_nack_per_report: DEFAULT_MAX_NACK_PER_REPORT,
            require_keyframe_first: true,
        }
    }
}

impl Vp8ReorderConfig {
    /// Clamp every bound to a minimum that keeps the assembler
    /// functional and bounded.
    fn sanitized(self) -> Self {
        Self {
            deadline_ms: self.deadline_ms.max(1),
            nack_repeat_ms: self.nack_repeat_ms.max(1),
            pli_repeat_ms: self.pli_repeat_ms.max(1),
            max_buffer_packets: self.max_buffer_packets.max(1),
            max_buffer_bytes: self.max_buffer_bytes.max(1),
            max_frame_bytes: self.max_frame_bytes.max(1),
            max_packet_bytes: self.max_packet_bytes.max(1),
            max_nack_per_report: self.max_nack_per_report.max(1),
            require_keyframe_first: self.require_keyframe_first,
        }
    }
}

/// One complete VP8 frame, descriptor stripped, ready for the
/// decoder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssembledFrame {
    /// RTP timestamp shared by every fragment of the frame.
    pub timestamp: u32,
    /// RFC 7741 `PictureID` of the frame, when the sender sends
    /// one.
    pub picture_id: Option<u16>,
    /// True when the VP8 frame tag marks a keyframe.
    pub keyframe: bool,
    /// The frame bytes (VP8 bitstream).
    pub data: Vec<u8>,
}

/// What one `feed` / `poll` produced.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReorderOutput {
    /// Complete frames, in decode order.
    pub frames: Vec<AssembledFrame>,
    /// Sequence numbers to NACK now: newly detected missing
    /// sequences, plus still-missing ones when the repeat
    /// interval elapses. Capped by
    /// [`Vp8ReorderConfig::max_nack_per_report`]; any remainder
    /// is reported on the next call.
    pub nack: Vec<u16>,
    /// Edge-triggered: send RTCP PLI / a keyframe request now.
    /// Fires when the need first arises and again every
    /// `pli_repeat_ms` while it stays unanswered (checked on
    /// `feed` and `poll`).
    pub pli_requested: bool,
    /// Latched PLI-needed state after this call: true from the
    /// moment a frame is lost/abandoned until a keyframe is
    /// delivered.
    pub pli_needed: bool,
    /// Whole frames found missing by picture-ID gap detection
    /// during this call (0 when picture IDs are absent or
    /// contiguous).
    pub picture_gap_frames: u32,
}

/// Counters for diagnostics; every drop is accounted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReorderStats {
    /// Packets accepted into the reorder buffer.
    pub accepted: u64,
    /// Duplicate packets dropped (already buffered, or a
    /// re-arrival of a recently consumed sequence).
    pub duplicates: u64,
    /// Late packets dropped (sequence already passed and not a
    /// known duplicate; includes retransmissions that missed
    /// the reorder deadline).
    pub late: u64,
    /// Malformed packets dropped (unparseable descriptor,
    /// empty, or over the single-packet cap).
    pub malformed: u64,
    /// Packets dropped because the reorder buffer (packet or
    /// byte cap) was full.
    pub buffer_overflow: u64,
    /// Packets dropped for being implausibly far ahead of the
    /// next expected sequence.
    pub far_future: u64,
    /// Mid-frame fragments dropped with no frame start (orphans
    /// after a lost start, or the tail of a skipped frame).
    pub orphans: u64,
    /// Sequence gaps opened (missing runs first detected).
    pub gaps: u64,
    /// Sequences reported in NACK lists (including repeats).
    pub nack_reported: u64,
    /// Whole frames found missing via picture-ID gaps.
    pub picture_gap_frames: u64,
    /// Incomplete frames abandoned (deadline, superseded by a
    /// new timestamp, or oversize).
    pub abandoned_frames: u64,
    /// Complete delta frames dropped while awaiting a keyframe.
    pub dropped_delta_frames: u64,
    /// Complete frames delivered.
    pub frames_delivered: u64,
    /// Keyframes delivered.
    pub keyframes_delivered: u64,
}

/// Parsed RFC 7741 `PictureID`: value plus its wire width, which
/// determines the wrap modulus (128 or 32768).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PictureId {
    value: u16,
    bits: u8,
}

/// Which head-of-line gap the deadline clock belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GapHead {
    /// Orphans buffered, waiting for a frame start to sync on.
    Orphans,
    /// This sequence is missing while later packets are held.
    Sequence(u64),
}

struct BufferedPacket {
    timestamp: u32,
    marker: bool,
    /// Start of frame: S bit set and `PartID` == 0. (S alone is
    /// only start-of-partition; VP8 frames can carry several
    /// partitions.)
    frame_start: bool,
    picture_id: Option<PictureId>,
    /// Frame bytes with the VP8 descriptor stripped.
    data: Vec<u8>,
    arrival_ms: u64,
}

struct Assembling {
    timestamp: u32,
    picture_id: Option<u16>,
    keyframe: bool,
    data: Vec<u8>,
    last_packet_ms: u64,
}

/// Parse the RFC 7741 VP8 payload descriptor.
/// Returns `(frame_start, picture_id, header_len)`.
fn parse_descriptor(payload: &[u8]) -> Option<(bool, Option<PictureId>, usize)> {
    let first = *payload.first()?;
    let extended = first & 0x80 != 0;
    let start_of_partition = first & 0x10 != 0;
    let partition_id = first & 0x0f;
    let mut offset = 1usize;
    let mut picture_id = None;
    if extended {
        let flags = *payload.get(offset)?;
        offset += 1;
        if flags & 0x80 != 0 {
            // PictureID: 7-bit, or 15-bit when the M bit (top
            // bit of its first byte) is set.
            let first_pic = *payload.get(offset)?;
            offset += 1;
            if first_pic & 0x80 != 0 {
                let second_pic = *payload.get(offset)?;
                offset += 1;
                picture_id = Some(PictureId {
                    value: (u16::from(first_pic & 0x7f) << 8) | u16::from(second_pic),
                    bits: 15,
                });
            } else {
                picture_id = Some(PictureId {
                    value: u16::from(first_pic & 0x7f),
                    bits: 7,
                });
            }
        }
        if flags & 0x40 != 0 {
            // TL0PICIDX
            payload.get(offset)?;
            offset += 1;
        }
        if flags & 0x20 != 0 || flags & 0x10 != 0 {
            // TID/Y/KEYIDX byte
            payload.get(offset)?;
            offset += 1;
        }
    }
    if offset >= payload.len() {
        // Descriptor with no frame bytes is not a fragment.
        return None;
    }
    Some((start_of_partition && partition_id == 0, picture_id, offset))
}

/// VP8 frame tag: bit 0 of the first frame byte is 0 for a
/// keyframe, 1 for an interframe.
fn is_keyframe_start(data: &[u8]) -> bool {
    data.first().is_some_and(|byte| byte & 0x01 == 0)
}

/// Sequence/timestamp/marker-aware VP8 assembler for one source
/// stream (one SSRC). Create a new assembler when the SSRC
/// changes; call [`Self::reset`] on a known sender restart.
pub struct Vp8ReorderAssembler {
    config: Vp8ReorderConfig,
    /// Next extended sequence expected in order; `None` while
    /// waiting for a frame start to (re)synchronise.
    next_expected: Option<u64>,
    /// Highest extended sequence ever accepted into the buffer.
    highest_seen: Option<u64>,
    /// Highest extended sequence consumed in order or skipped
    /// by an abandon; a frame start at or below this is late,
    /// never a resync point.
    last_consumed: Option<u64>,
    buffer: BTreeMap<u64, BufferedPacket>,
    buffered_bytes: usize,
    assembling: Option<Assembling>,
    /// Skipping the tail of an abandoned/oversize frame until
    /// its marker (or a new frame start) is consumed.
    skipping_timestamp: Option<u32>,
    awaiting_keyframe: bool,
    pli_needed: bool,
    pli_edge: bool,
    last_pli_ms: u64,
    /// When the current head-of-line gap was first observed.
    gap_since_ms: Option<u64>,
    /// Which head the gap clock belongs to. When the
    /// head advances to a different missing sequence, the clock
    /// is re-derived from that sequence's first-missing time —
    /// a later gap must not inherit an earlier gap's deadline
    /// and lose its repair window.
    gap_head: Option<GapHead>,
    /// First-observed-missing time per missing sequence (the
    /// moment it was first reported missing). Bounded by the acceptance
    /// window, like the buffer itself.
    missing_since_ms: BTreeMap<u64, u64>,
    /// Missing sequences already reported and still missing.
    reported_missing: BTreeSet<u64>,
    last_nack_ms: Option<u64>,
    last_picture_id: Option<PictureId>,
    picture_gap_pending: u32,
    recent_consumed: BTreeSet<u64>,
    stats: ReorderStats,
}

impl Vp8ReorderAssembler {
    /// Create an assembler with the given (sanitised) config.
    #[must_use]
    pub fn new(config: Vp8ReorderConfig) -> Self {
        let config = config.sanitized();
        Self {
            awaiting_keyframe: config.require_keyframe_first,
            config,
            next_expected: None,
            highest_seen: None,
            last_consumed: None,
            buffer: BTreeMap::new(),
            buffered_bytes: 0,
            assembling: None,
            skipping_timestamp: None,
            pli_needed: false,
            pli_edge: false,
            last_pli_ms: 0,
            gap_since_ms: None,
            gap_head: None,
            missing_since_ms: BTreeMap::new(),
            reported_missing: BTreeSet::new(),
            last_nack_ms: None,
            last_picture_id: None,
            picture_gap_pending: 0,
            recent_consumed: BTreeSet::new(),
            stats: ReorderStats::default(),
        }
    }

    /// Forget all stream state (sender restart / SSRC change).
    /// Statistics are kept; they describe the call, not the
    /// synchronisation point.
    pub fn reset(&mut self) {
        self.next_expected = None;
        self.highest_seen = None;
        self.last_consumed = None;
        self.buffer.clear();
        self.buffered_bytes = 0;
        self.assembling = None;
        self.skipping_timestamp = None;
        self.awaiting_keyframe = self.config.require_keyframe_first;
        self.pli_needed = false;
        self.pli_edge = false;
        self.gap_since_ms = None;
        self.gap_head = None;
        self.missing_since_ms.clear();
        self.reported_missing.clear();
        self.last_nack_ms = None;
        self.last_picture_id = None;
        self.picture_gap_pending = 0;
        self.recent_consumed.clear();
    }

    /// Counters snapshot.
    #[must_use]
    pub const fn stats(&self) -> ReorderStats {
        self.stats
    }

    /// Packets currently held in the reorder buffer.
    #[must_use]
    pub fn buffered_packets(&self) -> usize {
        self.buffer.len()
    }

    /// Descriptor-stripped bytes currently buffered.
    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Latched PLI-needed state.
    #[must_use]
    pub const fn pli_needed(&self) -> bool {
        self.pli_needed
    }

    /// True while delta frames are being dropped pending a
    /// keyframe.
    #[must_use]
    pub const fn awaiting_keyframe(&self) -> bool {
        self.awaiting_keyframe
    }

    /// Next expected wire sequence number, when synchronised.
    #[must_use]
    pub fn next_expected_seq(&self) -> Option<u16> {
        self.next_expected
            .map(|ext| u16::try_from(ext & 0xffff).unwrap_or(0))
    }

    /// Feed one RTP packet: wire sequence, RTP timestamp, marker
    /// bit, VP8 payload (descriptor included), and the caller's
    /// monotonic clock in milliseconds.
    pub fn feed(
        &mut self,
        sequence: u16,
        timestamp: u32,
        marker: bool,
        payload: &[u8],
        now_ms: u64,
    ) -> ReorderOutput {
        let mut out = ReorderOutput::default();
        // Expire first: a retransmission arriving after the
        // deadline must be classified late, not resurrected.
        self.expire(now_ms, &mut out.frames);
        self.accept(sequence, timestamp, marker, payload, now_ms);
        self.drain(now_ms, &mut out.frames);
        self.update_gap_clock(now_ms);
        self.finish_output(now_ms, &mut out);
        out
    }

    /// Advance time without a packet: expire reorder deadlines,
    /// re-report still-missing sequences, re-raise an unanswered
    /// PLI. Call on the playout tick.
    pub fn poll(&mut self, now_ms: u64) -> ReorderOutput {
        let mut out = ReorderOutput::default();
        self.expire(now_ms, &mut out.frames);
        self.update_gap_clock(now_ms);
        self.finish_output(now_ms, &mut out);
        out
    }

    /// Unwrap a wire sequence against the current reference
    /// point. `None` when it would unwrap below zero (only
    /// possible before the first wrap, for a packet from before
    /// the stream start).
    fn extend(&self, sequence: u16) -> Option<u64> {
        let reference = match (self.next_expected, self.highest_seen) {
            (Some(next), _) => next,
            (None, Some(highest)) => highest.saturating_add(1),
            (None, None) => u64::from(sequence),
        };
        let reference_low = u16::try_from(reference & 0xffff).unwrap_or(0);
        let diff = i64::from(sequence.wrapping_sub(reference_low).cast_signed());
        let reference_i64 = i64::try_from(reference).unwrap_or(i64::MAX);
        u64::try_from(reference_i64.saturating_add(diff)).ok()
    }

    fn request_pli(&mut self, now_ms: u64) {
        if !self.pli_needed {
            self.pli_needed = true;
            self.pli_edge = true;
            self.last_pli_ms = now_ms;
        }
    }

    /// Validate, classify and buffer one packet. Draining is
    /// the caller's job.
    fn accept(&mut self, sequence: u16, timestamp: u32, marker: bool, payload: &[u8], now_ms: u64) {
        if payload.is_empty() || payload.len() > self.config.max_packet_bytes {
            self.stats.malformed = self.stats.malformed.saturating_add(1);
            return;
        }
        let Some((frame_start, picture_id, header_len)) = parse_descriptor(payload) else {
            self.stats.malformed = self.stats.malformed.saturating_add(1);
            return;
        };
        let Some(ext) = self.extend(sequence) else {
            self.stats.late = self.stats.late.saturating_add(1);
            return;
        };
        if self.buffer.contains_key(&ext) || self.recent_consumed.contains(&ext) {
            self.stats.duplicates = self.stats.duplicates.saturating_add(1);
            return;
        }
        if let Some(next) = self.next_expected {
            if ext < next {
                self.stats.late = self.stats.late.saturating_add(1);
                return;
            }
            let window = u64::try_from(self.config.max_buffer_packets).unwrap_or(u64::MAX);
            if ext - next > window {
                self.stats.far_future = self.stats.far_future.saturating_add(1);
                return;
            }
        } else {
            // Unsynchronised: a frame start above everything
            // consumed is the resync point (buffered orphans
            // above it may be its own later fragments). A
            // start at/below last_consumed is a late packet
            // from an abandoned frame, never a resync.
            if self.last_consumed.is_some_and(|consumed| ext <= consumed) {
                self.stats.late = self.stats.late.saturating_add(1);
                return;
            }
            // The future window applies while unsynchronised
            // too, measured from the oldest buffered orphan:
            // a packet implausibly far ahead of everything
            // held is flooding, not a resync point. (After
            // the orphans expire, a fresh frame start syncs
            // normally.)
            let window = u64::try_from(self.config.max_buffer_packets).unwrap_or(u64::MAX);
            if let Some((&oldest, _)) = self.buffer.iter().next()
                && ext > oldest
                && ext - oldest > window
            {
                self.stats.far_future = self.stats.far_future.saturating_add(1);
                return;
            }
            if frame_start {
                self.next_expected = Some(ext);
                // Buffered orphans below the sync point belong
                // to an earlier, already-lost frame.
                let stale: Vec<u64> = self
                    .buffer
                    .keys()
                    .copied()
                    .filter(|key| *key < ext)
                    .collect();
                for key in stale {
                    if let Some(packet) = self.buffer.remove(&key) {
                        self.buffered_bytes = self.buffered_bytes.saturating_sub(packet.data.len());
                        self.stats.orphans = self.stats.orphans.saturating_add(1);
                    }
                }
            }
        }
        let data_len = payload.len() - header_len;
        // The head-of-line packet bypasses the buffer caps: it
        // is consumed (with every contiguous packet behind it)
        // by the drain that follows, so admitting it cannot grow
        // the buffer — and rejecting it would let a flood of
        // later packets permanently block repair of the gap.
        let is_head = self.next_expected == Some(ext);
        if !is_head
            && (self.buffer.len() >= self.config.max_buffer_packets
                || self.buffered_bytes.saturating_add(data_len) > self.config.max_buffer_bytes)
        {
            self.stats.buffer_overflow = self.stats.buffer_overflow.saturating_add(1);
            return;
        }
        self.buffer.insert(
            ext,
            BufferedPacket {
                timestamp,
                marker,
                frame_start,
                picture_id,
                data: payload[header_len..].to_vec(),
                arrival_ms: now_ms,
            },
        );
        self.buffered_bytes = self.buffered_bytes.saturating_add(data_len);
        self.highest_seen = Some(self.highest_seen.map_or(ext, |highest| highest.max(ext)));
        self.stats.accepted = self.stats.accepted.saturating_add(1);
    }

    /// Consume every contiguous packet from `next_expected`,
    /// assembling and delivering complete frames.
    fn drain(&mut self, now_ms: u64, frames: &mut Vec<AssembledFrame>) {
        while let Some(next) = self.next_expected {
            let Some(packet) = self.buffer.remove(&next) else {
                break;
            };
            self.buffered_bytes = self.buffered_bytes.saturating_sub(packet.data.len());
            self.next_expected = Some(next.saturating_add(1));
            self.last_consumed = Some(next);
            self.recent_consumed.insert(next);
            let floor = next.saturating_sub(RECENT_CONSUMED);
            self.recent_consumed.retain(|seq| *seq >= floor);
            self.consume(packet, now_ms, frames);
        }
    }

    /// Feed one in-order packet into frame assembly.
    fn consume(&mut self, packet: BufferedPacket, now_ms: u64, frames: &mut Vec<AssembledFrame>) {
        if let Some(skip_timestamp) = self.skipping_timestamp {
            if packet.frame_start && packet.timestamp != skip_timestamp {
                self.skipping_timestamp = None;
            } else {
                self.stats.orphans = self.stats.orphans.saturating_add(1);
                if packet.marker {
                    self.skipping_timestamp = None;
                }
                return;
            }
        }
        // A new timestamp while a frame is open means the open
        // frame's marker (or tail) was lost: abandon it and
        // process this packet as a fresh frame boundary.
        if self
            .assembling
            .as_ref()
            .is_some_and(|frame| frame.timestamp != packet.timestamp)
        {
            self.assembling = None;
            self.stats.abandoned_frames = self.stats.abandoned_frames.saturating_add(1);
            self.awaiting_keyframe = true;
            self.request_pli(now_ms);
        }
        if self.assembling.is_none() {
            if !packet.frame_start {
                // Mid-frame fragment with no start: its frame is
                // undecodable; skip to its marker.
                self.stats.orphans = self.stats.orphans.saturating_add(1);
                self.awaiting_keyframe = true;
                self.request_pli(now_ms);
                if !packet.marker {
                    self.skipping_timestamp = Some(packet.timestamp);
                }
                return;
            }
            self.note_picture_id(packet.picture_id, now_ms);
            if packet.data.len() > self.config.max_frame_bytes {
                self.abandon_oversize(&packet, now_ms);
                return;
            }
            self.assembling = Some(Assembling {
                timestamp: packet.timestamp,
                picture_id: packet.picture_id.map(|pic| pic.value),
                keyframe: is_keyframe_start(&packet.data),
                data: packet.data,
                last_packet_ms: now_ms,
            });
        } else if let Some(frame) = self.assembling.as_mut() {
            if frame.data.len().saturating_add(packet.data.len()) > self.config.max_frame_bytes {
                self.assembling = None;
                self.abandon_oversize(&packet, now_ms);
                return;
            }
            frame.data.extend_from_slice(&packet.data);
            frame.last_packet_ms = now_ms;
        }
        if packet.marker
            && let Some(frame) = self.assembling.take()
        {
            self.deliver(frame, now_ms, frames);
        }
    }

    fn abandon_oversize(&mut self, packet: &BufferedPacket, now_ms: u64) {
        self.stats.abandoned_frames = self.stats.abandoned_frames.saturating_add(1);
        self.awaiting_keyframe = true;
        self.request_pli(now_ms);
        if !packet.marker {
            self.skipping_timestamp = Some(packet.timestamp);
        }
    }

    fn deliver(&mut self, frame: Assembling, now_ms: u64, frames: &mut Vec<AssembledFrame>) {
        if self.awaiting_keyframe && !frame.keyframe {
            self.stats.dropped_delta_frames = self.stats.dropped_delta_frames.saturating_add(1);
            // Dropping a delta for want of a keyframe is exactly
            // what PLI exists for (including a stream joined
            // mid-GOP, where no frame was ever "lost").
            self.request_pli(now_ms);
            return;
        }
        if frame.keyframe {
            self.awaiting_keyframe = false;
            self.pli_needed = false;
            self.pli_edge = false;
            self.stats.keyframes_delivered = self.stats.keyframes_delivered.saturating_add(1);
        }
        self.stats.frames_delivered = self.stats.frames_delivered.saturating_add(1);
        frames.push(AssembledFrame {
            timestamp: frame.timestamp,
            picture_id: frame.picture_id,
            keyframe: frame.keyframe,
            data: frame.data,
        });
    }

    /// Picture-ID gap detection at a frame start. A forward jump
    /// means whole frames were lost: count them, raise PLI, and
    /// require a keyframe (this frame, if it is one, still
    /// delivers and clears the latch in `deliver`).
    fn note_picture_id(&mut self, picture_id: Option<PictureId>, now_ms: u64) {
        let Some(picture_id) = picture_id else {
            return;
        };
        if let Some(last) = self.last_picture_id
            && last.bits == picture_id.bits
        {
            let modulus = 1u32 << picture_id.bits;
            let delta = (u32::from(picture_id.value) + modulus - u32::from(last.value)) % modulus;
            if delta > 1 && delta < modulus / 2 {
                let missing = delta - 1;
                self.picture_gap_pending = self.picture_gap_pending.saturating_add(missing);
                self.stats.picture_gap_frames = self
                    .stats
                    .picture_gap_frames
                    .saturating_add(u64::from(missing));
                self.awaiting_keyframe = true;
                self.request_pli(now_ms);
            }
            // delta == 0 (same picture re-sent) and backward
            // jumps (sender restart / picture-ID reset) are
            // resyncs, not gaps.
        }
        self.last_picture_id = Some(picture_id);
    }

    /// Maintain `gap_since_ms`: the clock starts when the head
    /// of the line is missing while later packets are buffered
    /// (or orphans wait for a frame start), and clears when the
    /// head arrives.
    fn update_gap_clock(&mut self, now_ms: u64) {
        let head = match self.next_expected {
            Some(next) if !self.buffer.is_empty() && !self.buffer.contains_key(&next) => {
                Some(GapHead::Sequence(next))
            }
            None if !self.buffer.is_empty() => Some(GapHead::Orphans),
            _ => None,
        };
        match head {
            None => {
                self.gap_since_ms = None;
                self.gap_head = None;
            }
            Some(head) => {
                if self.gap_since_ms.is_none() || self.gap_head != Some(head) {
                    self.gap_head = Some(head);
                    self.gap_since_ms = Some(match head {
                        GapHead::Sequence(seq) => {
                            self.missing_since_ms.get(&seq).copied().unwrap_or(now_ms)
                        }
                        GapHead::Orphans => now_ms,
                    });
                }
            }
        }
    }

    /// Expire the reorder deadline, possibly several frames in a
    /// row after a long stall (each abandon re-derives the gap
    /// clock from the oldest buffered packet, so a burst loss
    /// does not take one deadline per lost frame to clear).
    fn expire(&mut self, now_ms: u64, frames: &mut Vec<AssembledFrame>) {
        // Bounded loop: every iteration either consumes buffered
        // packets or clears state, so this cannot spin.
        for _ in 0..=self.buffer.len().saturating_add(2) {
            if !self.deadline_passed(now_ms) {
                break;
            }
            self.abandon_head(now_ms);
            self.drain(now_ms, frames);
            // Re-derive the gap clock for the new head from when
            // that sequence was first known missing (its NACK
            // time), falling back to the oldest buffered packet's
            // arrival. A head whose repair window has genuinely
            // elapsed expires in the same pass (burst loss does
            // not take one deadline per lost frame); a head only
            // recently detected keeps its remaining window.
            let head = match self.next_expected {
                Some(next) if !self.buffer.is_empty() && !self.buffer.contains_key(&next) => {
                    Some(GapHead::Sequence(next))
                }
                None if !self.buffer.is_empty() => Some(GapHead::Orphans),
                _ => None,
            };
            self.gap_head = head;
            self.gap_since_ms = head.map(|head| {
                let known_since = match head {
                    GapHead::Sequence(seq) => self.missing_since_ms.get(&seq).copied(),
                    GapHead::Orphans => None,
                };
                known_since
                    .or_else(|| self.buffer.values().map(|packet| packet.arrival_ms).min())
                    .unwrap_or(now_ms)
            });
        }
    }

    fn deadline_passed(&self, now_ms: u64) -> bool {
        let head_missing = match self.next_expected {
            Some(next) => !self.buffer.contains_key(&next),
            None => !self.buffer.is_empty(),
        };
        if !head_missing {
            return false;
        }
        // The clock is the gap observation time, or — for an
        // open frame with nothing buffered behind it (lost
        // marker/tail) — the last fragment's arrival.
        let since = self
            .gap_since_ms
            .or_else(|| self.assembling.as_ref().map(|frame| frame.last_packet_ms));
        since.is_some_and(|since| now_ms.saturating_sub(since) >= self.config.deadline_ms)
    }

    /// Abandon whatever is stuck at the head of the line and
    /// resynchronise on the next buffered frame start.
    fn abandon_head(&mut self, now_ms: u64) {
        if self.assembling.take().is_some() || self.next_expected.is_some() {
            self.stats.abandoned_frames = self.stats.abandoned_frames.saturating_add(1);
        }
        self.skipping_timestamp = None;
        self.awaiting_keyframe = true;
        self.request_pli(now_ms);
        let floor = self.next_expected.unwrap_or(0);
        let resync = self
            .buffer
            .iter()
            .find(|(ext, packet)| **ext >= floor && packet.frame_start)
            .map(|(ext, _)| *ext);
        if let Some(start) = resync {
            let stale: Vec<u64> = self
                .buffer
                .keys()
                .copied()
                .filter(|key| *key < start)
                .collect();
            for key in stale {
                if let Some(packet) = self.buffer.remove(&key) {
                    self.buffered_bytes = self.buffered_bytes.saturating_sub(packet.data.len());
                    self.stats.orphans = self.stats.orphans.saturating_add(1);
                }
            }
            if start > 0 {
                self.last_consumed = Some(
                    self.last_consumed
                        .map_or(start - 1, |consumed| consumed.max(start - 1)),
                );
            }
            self.next_expected = Some(start);
            self.reported_missing.retain(|seq| *seq >= start);
            self.missing_since_ms.retain(|seq, _| *seq >= start);
        } else {
            // No frame start buffered: drop the orphans and
            // wait for a fresh start above everything seen.
            let dropped = u64::try_from(self.buffer.len()).unwrap_or(u64::MAX);
            self.stats.orphans = self.stats.orphans.saturating_add(dropped);
            self.buffer.clear();
            self.buffered_bytes = 0;
            if let Some(highest) = self.highest_seen {
                self.last_consumed = Some(
                    self.last_consumed
                        .map_or(highest, |consumed| consumed.max(highest)),
                );
            }
            self.next_expected = None;
            self.reported_missing.clear();
            self.missing_since_ms.clear();
        }
    }

    /// Compute the NACK list, PLI edge/repeat and picture-gap
    /// fields for one output.
    fn finish_output(&mut self, now_ms: u64, out: &mut ReorderOutput) {
        out.nack = self.compute_nack(now_ms);
        if self.pli_needed
            && !self.pli_edge
            && now_ms.saturating_sub(self.last_pli_ms) >= self.config.pli_repeat_ms
        {
            self.pli_edge = true;
            self.last_pli_ms = now_ms;
        }
        out.pli_requested = self.pli_edge;
        self.pli_edge = false;
        out.pli_needed = self.pli_needed;
        out.picture_gap_frames = self.picture_gap_pending;
        self.picture_gap_pending = 0;
    }

    /// Missing sequences between the head of the line and the
    /// highest buffered packet. Reports newly missing sequences
    /// immediately and still-missing ones on the repeat
    /// interval, capped per report.
    fn compute_nack(&mut self, now_ms: u64) -> Vec<u16> {
        let (Some(next), Some((&highest, _))) =
            (self.next_expected, self.buffer.iter().next_back())
        else {
            self.reported_missing.clear();
            self.missing_since_ms.clear();
            return Vec::new();
        };
        if highest < next {
            self.reported_missing.clear();
            self.missing_since_ms.clear();
            return Vec::new();
        }
        let missing: Vec<u64> = (next..=highest)
            .filter(|seq| !self.buffer.contains_key(seq))
            .collect();
        if missing.is_empty() {
            self.reported_missing.clear();
            self.missing_since_ms.clear();
            return Vec::new();
        }
        let missing_set: BTreeSet<u64> = missing.iter().copied().collect();
        // A new gap run starts at a missing sequence whose
        // predecessor is not missing. Count it only when that
        // run was not already being tracked: one lost burst is
        // one gap, however many packets it spans, and a report
        // cap that defers the rest of a run does not open a
        // second gap.
        let new_gap_runs = missing
            .iter()
            .filter(|seq| {
                let run_start = seq
                    .checked_sub(1)
                    .is_none_or(|prev| !missing_set.contains(&prev));
                run_start && !self.reported_missing.contains(seq)
            })
            .count();
        if new_gap_runs > 0 {
            self.stats.gaps = self
                .stats
                .gaps
                .saturating_add(u64::try_from(new_gap_runs).unwrap_or(u64::MAX));
        }
        self.reported_missing
            .retain(|seq| missing_set.contains(seq));
        self.missing_since_ms
            .retain(|seq, _| missing_set.contains(seq));
        let fresh: Vec<u64> = missing
            .iter()
            .copied()
            .filter(|seq| !self.reported_missing.contains(seq))
            .collect();
        // First-missing time is when the gap was detected, even
        // if the report cap defers the NACK itself to a later
        // call: the repair clock starts at detection.
        for seq in &fresh {
            self.missing_since_ms.entry(*seq).or_insert(now_ms);
        }
        let repeat_due = self
            .last_nack_ms
            .is_some_and(|last| now_ms.saturating_sub(last) >= self.config.nack_repeat_ms);
        let to_report: &[u64] = if !fresh.is_empty() {
            &fresh
        } else if repeat_due {
            &missing
        } else {
            return Vec::new();
        };
        let capped: Vec<u64> = to_report
            .iter()
            .copied()
            .take(self.config.max_nack_per_report)
            .collect();
        // Only what was actually reported is marked reported;
        // the remainder surfaces on the next call.
        for seq in &capped {
            self.reported_missing.insert(*seq);
        }
        self.last_nack_ms = Some(now_ms);
        self.stats.nack_reported = self
            .stats
            .nack_reported
            .saturating_add(u64::try_from(capped.len()).unwrap_or(u64::MAX));
        capped
            .iter()
            .map(|ext| u16::try_from(ext & 0xffff).unwrap_or(0))
            .collect()
    }
}

impl Default for Vp8ReorderAssembler {
    fn default() -> Self {
        Self::new(Vp8ReorderConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap as Map;

    /// Build an RFC 7741 payload: extended descriptor with a
    /// 15-bit `PictureID`, S bit per `frame_start`, `PartID` 0.
    fn payload(picture_id: u16, frame_start: bool, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x80 | (u8::from(frame_start) << 4), 0x80];
        out.push(0x80 | u8::try_from((picture_id >> 8) & 0x7f).unwrap_or(0));
        out.push(u8::try_from(picture_id & 0xff).unwrap_or(0));
        out.extend_from_slice(data);
        out
    }

    /// Frame bytes: tag byte (0 = keyframe, 1 = delta) plus a
    /// fill byte identifying the frame.
    fn frame_data(keyframe: bool, fill: u8, len: usize) -> Vec<u8> {
        let mut data = vec![fill; len];
        if let Some(first) = data.first_mut() {
            *first = u8::from(!keyframe);
        }
        data
    }

    /// Split `data` into `chunks` packets and feed them in
    /// order starting at `seq`. Returns (next seq, output).
    fn feed_frame(
        asm: &mut Vp8ReorderAssembler,
        seq: u16,
        timestamp: u32,
        picture_id: u16,
        data: &[u8],
        chunks: usize,
        now_ms: u64,
    ) -> (u16, ReorderOutput) {
        let chunk_len = data.len().div_ceil(chunks.max(1));
        let mut out = ReorderOutput::default();
        let mut current = seq;
        let parts: Vec<&[u8]> = data.chunks(chunk_len).collect();
        for (index, part) in parts.iter().enumerate() {
            let marker = index + 1 == parts.len();
            let step = asm.feed(
                current,
                timestamp,
                marker,
                &payload(picture_id, index == 0, part),
                now_ms,
            );
            out.frames.extend(step.frames);
            out.nack.extend(step.nack);
            out.pli_requested |= step.pli_requested;
            out.pli_needed = step.pli_needed;
            out.picture_gap_frames += step.picture_gap_frames;
            current = current.wrapping_add(1);
        }
        (current, out)
    }

    fn assembler() -> Vp8ReorderAssembler {
        Vp8ReorderAssembler::default()
    }

    #[test]
    fn in_order_keyframe_then_delta_delivered_on_marker() {
        let mut asm = assembler();
        let key = frame_data(true, 0xaa, 30);
        let (seq, out) = feed_frame(&mut asm, 100, 1000, 1, &key, 3, 0);
        assert_eq!(out.frames.len(), 1);
        assert_eq!(out.frames[0].data, key);
        assert!(out.frames[0].keyframe);
        assert_eq!(out.frames[0].picture_id, Some(1));
        assert_eq!(out.frames[0].timestamp, 1000);
        assert!(!out.pli_needed);
        assert_eq!(out.nack, Vec::<u16>::new());

        let delta = frame_data(false, 0xbb, 20);
        let (_, out) = feed_frame(&mut asm, seq, 3000, 2, &delta, 2, 33);
        assert_eq!(out.frames.len(), 1);
        assert_eq!(out.frames[0].data, delta);
        assert!(!out.frames[0].keyframe);
        assert_eq!(asm.stats().frames_delivered, 2);
        assert_eq!(asm.stats().keyframes_delivered, 1);
    }

    #[test]
    fn reorder_within_deadline_is_repaired() {
        let mut asm = assembler();
        let key = frame_data(true, 0x11, 40);
        let parts: Vec<&[u8]> = key.chunks(10).collect();
        // Arrival order: 2, 0, 3(marker), 1.
        let order = [2usize, 0, 3, 1];
        let mut delivered = Vec::new();
        for (tick, &index) in order.iter().enumerate() {
            let out = asm.feed(
                10 + u16::try_from(index).unwrap_or(0),
                500,
                index == 3,
                &payload(7, index == 0, parts[index]),
                u64::try_from(tick).unwrap_or(0) * 5,
            );
            delivered.extend(out.frames);
        }
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].data, key);
        assert!(!asm.pli_needed());
        assert_eq!(asm.stats().abandoned_frames, 0);
    }

    #[test]
    fn duplicates_and_late_packets_dropped() {
        let mut asm = assembler();
        let key = frame_data(true, 0x22, 20);
        let first = payload(1, true, &key[..10]);
        let second = payload(1, false, &key[10..]);
        let out = asm.feed(0, 100, false, &first, 0);
        assert_eq!(out.frames, Vec::new());
        // Duplicate of a buffered/consumed packet.
        let out = asm.feed(0, 100, false, &first, 1);
        assert_eq!(out.frames, Vec::new());
        assert_eq!(asm.stats().duplicates, 1);
        let out = asm.feed(1, 100, true, &second, 2);
        assert_eq!(out.frames.len(), 1);
        // Re-arrival after delivery: duplicate (recently consumed).
        let out = asm.feed(1, 100, true, &second, 3);
        assert_eq!(out.frames, Vec::new());
        assert_eq!(asm.stats().duplicates, 2);
        // A sequence from long before the sync point is late.
        let out = asm.feed(60_000, 50, true, &payload(0, true, &key), 4);
        assert_eq!(out.frames, Vec::new());
        assert_eq!(asm.stats().late, 1);
        assert_eq!(asm.stats().frames_delivered, 1);
    }

    #[test]
    fn sequence_gap_produces_nack_and_repair_delivers() {
        let mut asm = assembler();
        let key = frame_data(true, 0x33, 30);
        let parts: Vec<&[u8]> = key.chunks(10).collect();
        asm.feed(0, 100, false, &payload(1, true, parts[0]), 0);
        // seq 1 lost (for now); seq 2 arrives and opens the gap.
        let out = asm.feed(2, 100, true, &payload(1, false, parts[2]), 10);
        assert_eq!(out.nack, vec![1]);
        assert_eq!(out.frames, Vec::new());
        assert!(!out.pli_needed, "gap alone must not raise PLI yet");
        // NACK repeat after the interval, via poll.
        let out = asm.poll(10 + DEFAULT_NACK_REPEAT_MS);
        assert_eq!(out.nack, vec![1]);
        // No repeat before the interval.
        let out = asm.poll(10 + DEFAULT_NACK_REPEAT_MS + 1);
        assert_eq!(out.nack, Vec::<u16>::new());
        // Retransmission inside the deadline repairs the frame.
        let out = asm.feed(1, 100, false, &payload(1, false, parts[1]), 120);
        assert_eq!(out.frames.len(), 1);
        assert_eq!(out.frames[0].data, key);
        assert!(!out.pli_needed);
        assert_eq!(asm.stats().gaps, 1);
    }

    #[test]
    fn deadline_abandon_raises_pli_and_drops_delta_until_keyframe() {
        let mut asm = assembler();
        let key = frame_data(true, 0x44, 20);
        let (seq, out) = feed_frame(&mut asm, 0, 100, 1, &key, 2, 0);
        assert_eq!(out.frames.len(), 1);
        // Delta frame pic 2: first fragment lost, tail buffered.
        let delta = frame_data(false, 0x55, 20);
        let out = asm.feed(seq + 1, 200, true, &payload(2, false, &delta[10..]), 33);
        assert_eq!(out.nack, vec![seq]);
        assert_eq!(out.frames, Vec::new());
        // Deadline passes: abandon, PLI edge fires.
        let out = asm.poll(33 + DEFAULT_DEADLINE_MS);
        assert!(out.pli_requested);
        assert!(out.pli_needed);
        assert_eq!(asm.stats().abandoned_frames, 1);
        // The late retransmission is now late, not resurrected.
        let out = asm.feed(
            seq + 2 - 2,
            200,
            false,
            &payload(2, true, &delta[..10]),
            200,
        );
        assert_eq!(out.frames, Vec::new());
        assert_eq!(asm.stats().late + asm.stats().duplicates, 1);
        // Next delta (pic 3) is complete but dropped: it
        // references the lost frame.
        let delta3 = frame_data(false, 0x66, 20);
        let (seq, out) = feed_frame(&mut asm, seq + 2, 300, 3, &delta3, 2, 233);
        assert_eq!(out.frames, Vec::new());
        assert!(out.pli_needed);
        assert_eq!(asm.stats().dropped_delta_frames, 1);
        // PLI repeats while unanswered.
        let out = asm.poll(233 + DEFAULT_PLI_REPEAT_MS);
        assert!(out.pli_requested);
        // A keyframe recovers the stream and clears PLI.
        let key4 = frame_data(true, 0x77, 20);
        let (_, out) = feed_frame(&mut asm, seq, 400, 4, &key4, 2, 800);
        assert_eq!(out.frames.len(), 1);
        assert_eq!(out.frames[0].data, key4);
        assert!(!out.pli_needed);
        assert!(!asm.awaiting_keyframe());
    }

    #[test]
    fn picture_id_gap_signals_pli_even_when_sequences_contiguous() {
        // Simulates a resync where sequence accounting restarted
        // but whole frames were lost: pic jumps 1 -> 4.
        let mut asm = assembler();
        let key = frame_data(true, 0x10, 10);
        let (seq, _) = feed_frame(&mut asm, 0, 100, 1, &key, 1, 0);
        let delta = frame_data(false, 0x20, 10);
        let (seq, out) = feed_frame(&mut asm, seq, 200, 4, &delta, 1, 33);
        assert_eq!(out.picture_gap_frames, 2);
        assert!(out.pli_needed);
        assert_eq!(out.frames, Vec::new(), "delta after pic gap is dropped");
        assert_eq!(asm.stats().picture_gap_frames, 2);
        let key5 = frame_data(true, 0x30, 10);
        let (_, out) = feed_frame(&mut asm, seq, 300, 5, &key5, 1, 66);
        assert_eq!(out.frames.len(), 1);
        assert!(!out.pli_needed);
    }

    #[test]
    fn sequence_wrap_around_is_transparent() {
        let mut asm = assembler();
        let key = frame_data(true, 0x99, 40);
        let (seq, out) = feed_frame(&mut asm, 65_534, 100, 1, &key, 4, 0);
        assert_eq!(out.frames.len(), 1);
        assert_eq!(out.frames[0].data, key);
        assert_eq!(seq, 2);
        let delta = frame_data(false, 0x88, 20);
        let (_, out) = feed_frame(&mut asm, seq, 200, 2, &delta, 2, 33);
        assert_eq!(out.frames.len(), 1);
        assert_eq!(asm.next_expected_seq(), Some(4));
    }

    #[test]
    fn first_delta_frame_raises_pli_and_is_dropped() {
        let mut asm = assembler();
        let delta = frame_data(false, 0x42, 10);
        let (seq, out) = feed_frame(&mut asm, 500, 100, 9, &delta, 1, 0);
        assert_eq!(out.frames, Vec::new());
        assert!(out.pli_needed);
        let key = frame_data(true, 0x43, 10);
        let (_, out) = feed_frame(&mut asm, seq, 200, 10, &key, 1, 33);
        assert_eq!(out.frames.len(), 1);
        assert!(!out.pli_needed);
    }

    #[test]
    fn lost_marker_abandoned_by_next_timestamp_and_by_poll() {
        let mut asm = assembler();
        let key = frame_data(true, 0x01, 20);
        // Marker fragment of the keyframe never arrives; the
        // next frame's start supersedes it — but only after the
        // gap deadline, because the marker may be reordered.
        asm.feed(0, 100, false, &payload(1, true, &key[..10]), 0);
        let delta = frame_data(false, 0x02, 10);
        let out = asm.feed(2, 200, true, &payload(2, true, &delta), 33);
        assert_eq!(out.nack, vec![1]);
        let out = asm.poll(33 + DEFAULT_DEADLINE_MS);
        assert!(out.pli_needed);
        assert_eq!(out.frames, Vec::new(), "delta pic2 dropped, keyframe lost");
        // Recovery on the next keyframe.
        let key3 = frame_data(true, 0x03, 10);
        let (_, out) = feed_frame(&mut asm, 3, 300, 3, &key3, 1, 300);
        assert_eq!(out.frames.len(), 1);

        // Open frame with nothing behind it: poll alone abandons.
        let mut asm = assembler();
        asm.feed(0, 100, false, &payload(1, true, &key[..10]), 0);
        let out = asm.poll(DEFAULT_DEADLINE_MS);
        assert!(out.pli_requested);
        assert_eq!(asm.stats().abandoned_frames, 1);
        let (_, out) = feed_frame(&mut asm, 5, 200, 2, &key, 1, 200);
        assert_eq!(out.frames.len(), 1, "resync on later keyframe start");
    }

    #[test]
    fn bounded_buffer_rejects_flood_without_evicting() {
        let config = Vp8ReorderConfig {
            max_buffer_packets: 8,
            max_buffer_bytes: 80,
            ..Vp8ReorderConfig::default()
        };
        let mut asm = Vp8ReorderAssembler::new(config);
        // Gap at seq 0; flood seqs 1..=100 of 10-byte fragments.
        let frag = payload(1, false, &[0x07; 10]);
        for seq in 1..=100u16 {
            asm.feed(seq, 100, false, &frag, 0);
        }
        assert!(asm.buffered_packets() <= 8);
        assert!(asm.buffered_bytes() <= 80);
        assert!(asm.stats().buffer_overflow > 0);
        assert!(asm.stats().far_future > 0, "window cap rejects far seqs");
        // The buffered head is intact: seq 0 still repairs into
        // assembly (frame then waits for its marker/deadline).
        let head = payload(1, true, &frame_data(true, 0x07, 10));
        asm.feed(0, 100, false, &head, 1);
        assert_eq!(asm.next_expected_seq(), Some(9));
    }

    #[test]
    fn malformed_and_oversize_packets_dropped() {
        let config = Vp8ReorderConfig {
            max_frame_bytes: 25,
            max_packet_bytes: 64,
            ..Vp8ReorderConfig::default()
        };
        let mut asm = Vp8ReorderAssembler::new(config);
        assert_eq!(asm.feed(0, 100, true, &[], 0).frames, Vec::new());
        // Descriptor only, no frame bytes.
        assert_eq!(asm.feed(0, 100, true, &[0x10], 0).frames, Vec::new());
        // Truncated extended descriptor.
        assert_eq!(asm.feed(0, 100, true, &[0x90, 0x80], 0).frames, Vec::new());
        // Over the single-packet cap.
        let big = payload(1, true, &[0x00; 100]);
        assert_eq!(asm.feed(0, 100, true, &big, 0).frames, Vec::new());
        assert_eq!(asm.stats().malformed, 4);
        // Frame growing past the frame cap is abandoned and its
        // tail skipped; the next keyframe still delivers.
        let chunk = frame_data(true, 0x0a, 20);
        asm.feed(0, 100, false, &payload(1, true, &chunk), 0);
        let out = asm.feed(1, 100, false, &payload(1, false, &chunk), 1);
        assert!(out.pli_needed);
        assert_eq!(asm.stats().abandoned_frames, 1);
        let out = asm.feed(2, 100, true, &payload(1, false, &chunk), 2);
        assert_eq!(out.frames, Vec::new());
        let key = frame_data(true, 0x0b, 10);
        let (_, out) = feed_frame(&mut asm, 3, 200, 2, &key, 1, 33);
        assert_eq!(out.frames.len(), 1);
    }

    #[test]
    fn nack_report_is_capped_and_remainder_surfaces() {
        let config = Vp8ReorderConfig {
            max_nack_per_report: 4,
            ..Vp8ReorderConfig::default()
        };
        let mut asm = Vp8ReorderAssembler::new(config);
        let key = frame_data(true, 0x5a, 10);
        asm.feed(0, 100, false, &payload(1, true, &key), 0);
        // Seqs 1..=10 missing, seq 11 buffered.
        let out = asm.feed(11, 100, true, &payload(1, false, &key), 1);
        assert_eq!(out.nack, vec![1, 2, 3, 4]);
        let out = asm.poll(2);
        assert_eq!(out.nack, vec![5, 6, 7, 8]);
        let out = asm.poll(3);
        assert_eq!(out.nack, vec![9, 10]);
    }

    #[test]
    fn reset_resynchronises() {
        let mut asm = assembler();
        let key = frame_data(true, 0x77, 10);
        let (_, out) = feed_frame(&mut asm, 1000, 100, 50, &key, 1, 0);
        assert_eq!(out.frames.len(), 1);
        asm.reset();
        // New stream, unrelated sequence/picture space.
        let (_, out) = feed_frame(&mut asm, 7, 900, 1, &key, 1, 10);
        assert_eq!(out.frames.len(), 1);
        assert!(!out.pli_needed);
    }

    /// Deterministic loss simulator: 300 frames of 10 packets,
    /// keyframe every 30 frames, each packet dropped with
    /// probability `loss_percent` (seeded LCG, identical stream
    /// for every rate so higher rates drop a superset).
    ///
    /// The sender honours NACKs: a NACK-reported packet is retransmitted
    /// 66 ms later (inside the 150 ms reorder deadline), the
    /// retransmission is itself subject to the same loss rate,
    /// and each sequence gets at most 3 retries. This exercises
    /// the full repair loop the pipeline will run, not just
    /// abandonment.
    ///
    /// Returns delivered picture IDs, the union of NACK-reported
    /// sequences, the dropped set, and whether PLI ever fired.
    #[allow(clippy::too_many_lines)] // one linear simulation script; splitting hides the timeline
    fn simulate_loss(loss_percent: u32) -> (Vec<u16>, BTreeSet<u16>, BTreeSet<u16>, bool) {
        let frames_total = 300u16;
        let packets_per_frame = 10usize;
        let mut asm = assembler();
        let mut originals: Map<u16, Vec<u8>> = Map::new();
        // Every packet ever sent, by sequence, for retransmission:
        // (timestamp, marker, payload).
        let mut sent: Map<u16, (u32, bool, Vec<u8>)> = Map::new();
        let mut delivered: Vec<u16> = Vec::new();
        let mut nacked: BTreeSet<u16> = BTreeSet::new();
        let mut dropped: BTreeSet<u16> = BTreeSet::new();
        let mut pli_seen = false;
        // Pending retransmissions: (due_ms, sequence, retries_left).
        let mut pending: Vec<(u64, u16, u8)> = Vec::new();
        let mut seq: u16 = 0;
        let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_drop = move || {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (rng >> 33) % 1000 < u64::from(loss_percent) * 10
        };
        // Record one assembler output: verify delivered bytes,
        // collect NACKs and schedule their retransmissions.
        macro_rules! record {
            ($out:expr, $now_ms:expr) => {{
                let out = $out;
                for assembled in &out.frames {
                    let pic = assembled.picture_id.unwrap_or(0);
                    assert_eq!(
                        originals.get(&pic),
                        Some(&assembled.data),
                        "delivered frame pic {pic} must be byte-identical, never partial/glued"
                    );
                    delivered.push(pic);
                }
                for nack_seq in &out.nack {
                    nacked.insert(*nack_seq);
                    if sent.contains_key(nack_seq)
                        && !pending
                            .iter()
                            .any(|(_, pending_seq, _)| pending_seq == nack_seq)
                    {
                        pending.push(($now_ms + 66, *nack_seq, 3));
                    }
                }
                pli_seen |= out.pli_requested || out.pli_needed;
            }};
        }
        for frame in 0..frames_total {
            let picture_id = frame + 1;
            let keyframe = frame % 30 == 0;
            let data = frame_data(
                keyframe,
                u8::try_from(frame % 251).unwrap_or(0),
                packets_per_frame * 10,
            );
            originals.insert(picture_id, data.clone());
            let now_ms = u64::from(frame) * 33;
            // Retransmissions due by now land before this frame.
            let mut due: Vec<(u64, u16, u8)> = Vec::new();
            pending.retain(|item| {
                if item.0 <= now_ms {
                    due.push(*item);
                    false
                } else {
                    true
                }
            });
            for (_, retry_seq, retries_left) in due {
                if next_drop() {
                    // Retransmission lost too; the next NACK repeat
                    // re-schedules it while retries remain.
                    if retries_left > 1 {
                        pending.push((now_ms + 66, retry_seq, retries_left - 1));
                    }
                    continue;
                }
                if let Some((timestamp, marker, packet_payload)) = sent.get(&retry_seq).cloned() {
                    let out = asm.feed(retry_seq, timestamp, marker, &packet_payload, now_ms);
                    record!(out, now_ms);
                }
            }
            for (index, part) in data.chunks(10).enumerate() {
                let marker = index + 1 == packets_per_frame;
                let packet_payload = payload(picture_id, index == 0, part);
                sent.insert(
                    seq,
                    (u32::from(frame) * 3000, marker, packet_payload.clone()),
                );
                if frame == 0 || !next_drop() {
                    // Frame 0 is the initial keyframe: never drop
                    // it, so the stream starts synchronised.
                    let out = asm.feed(
                        seq,
                        u32::from(frame) * 3000,
                        marker,
                        &packet_payload,
                        now_ms,
                    );
                    record!(out, now_ms);
                } else {
                    dropped.insert(seq);
                }
                seq = seq.wrapping_add(1);
            }
        }
        // Flush: deadline expiry, then a final keyframe that must
        // recover the stream regardless of the loss rate.
        let flush_ms = u64::from(frames_total) * 33 + DEFAULT_DEADLINE_MS + 1;
        let out = asm.poll(flush_ms);
        record!(out, flush_ms);
        let final_pic = frames_total + 1;
        let final_data = frame_data(true, 0xfe, packets_per_frame * 10);
        originals.insert(final_pic, final_data.clone());
        let (_, out) = feed_frame(
            &mut asm,
            seq,
            u32::from(frames_total) * 3000,
            final_pic,
            &final_data,
            packets_per_frame,
            flush_ms + 33,
        );
        record!(out, flush_ms + 33);
        (delivered, nacked, dropped, pli_seen)
    }

    #[test]
    fn loss_matrix_1_3_5_10_percent() {
        // Minimum delivered frames (of 301) with NACK repair at
        // 66 ms RTT inside the 150 ms deadline. Observed with
        // this seed: 301 / 301 / 299 / 212.
        for (loss_percent, min_delivered) in [(1u32, 290usize), (3, 290), (5, 280), (10, 180)] {
            let (delivered, nacked, dropped, pli_seen) = simulate_loss(loss_percent);
            assert!(
                !dropped.is_empty(),
                "{loss_percent}%: simulator must drop packets"
            );
            // PLI fires exactly when repair failed and frames
            // were actually lost; fully repaired loss needs none.
            assert_eq!(
                pli_seen,
                delivered.len() < 301,
                "{loss_percent}%: PLI must track unrepaired loss"
            );
            // Every dropped sequence is eventually NACKed (the
            // final keyframe guarantees a later packet opens
            // every gap).
            let unreported: Vec<u16> = dropped.difference(&nacked).copied().collect();
            assert!(
                unreported.is_empty(),
                "{loss_percent}%: dropped seqs never NACKed: {unreported:?}"
            );
            // Delivered pictures strictly increase (no duplicates,
            // no out-of-order delivery) and include the first and
            // final keyframes.
            assert_eq!(delivered.first(), Some(&1), "{loss_percent}%");
            assert_eq!(
                delivered.last(),
                Some(&301),
                "{loss_percent}%: final keyframe recovers"
            );
            assert!(
                delivered.windows(2).all(|pair| pair[0] < pair[1]),
                "{loss_percent}%: delivered pictures must strictly increase: {delivered:?}"
            );
            assert!(
                delivered.len() >= min_delivered,
                "{loss_percent}%: NACK repair delivered {}, want >= {min_delivered}",
                delivered.len()
            );
            eprintln!(
                "loss {loss_percent}%: dropped {} packets, delivered {}/301 frames",
                dropped.len(),
                delivered.len()
            );
        }
    }

    #[test]
    fn burst_loss_nacks_whole_burst_and_recovers_on_keyframe() {
        let mut asm = assembler();
        let mut seq: u16 = 0;
        let mut nacked: BTreeSet<u16> = BTreeSet::new();
        let mut delivered: Vec<u16> = Vec::new();
        // 60 frames, 10 packets each; drop a 35-packet burst
        // spanning frames 10..14 (seqs 100..135).
        for frame in 0..60u16 {
            let picture_id = frame + 1;
            let keyframe = frame % 30 == 0;
            let data = frame_data(keyframe, 0x40, 100);
            let now_ms = u64::from(frame) * 33;
            for (index, part) in data.chunks(10).enumerate() {
                if !(100..135).contains(&seq) {
                    let out = asm.feed(
                        seq,
                        u32::from(frame) * 3000,
                        index == 9,
                        &payload(picture_id, index == 0, part),
                        now_ms,
                    );
                    nacked.extend(out.nack);
                    delivered.extend(out.frames.iter().map(|f| f.picture_id.unwrap_or(0)));
                }
                seq = seq.wrapping_add(1);
            }
        }
        let out = asm.poll(60 * 33 + DEFAULT_DEADLINE_MS + 1);
        nacked.extend(out.nack);
        delivered.extend(out.frames.iter().map(|f| f.picture_id.unwrap_or(0)));
        // The whole burst was NACKed before abandonment.
        for burst_seq in 100..135u16 {
            assert!(
                nacked.contains(&burst_seq),
                "burst seq {burst_seq} not NACKed"
            );
        }
        // Frames before the burst delivered; the keyframe at
        // frame 30 (pic 31) and everything after it delivered;
        // nothing from the burst or its dependent deltas did.
        assert!(delivered.contains(&10), "pre-burst frame delivered");
        assert!(!delivered.contains(&11), "burst frame must not deliver");
        assert!(!delivered.contains(&20), "dependent delta must not deliver");
        assert!(delivered.contains(&31), "keyframe after burst recovers");
        assert!(delivered.contains(&60), "stream healthy after recovery");
        assert!(asm.stats().picture_gap_frames > 0 || asm.stats().abandoned_frames > 0);
        assert!(!asm.pli_needed(), "PLI cleared by recovered keyframe");
    }
}
