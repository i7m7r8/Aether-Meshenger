//! Call audio quality core: adaptive jitter buffering,
//! packet-loss concealment decisions, per-peer volume, and
//! residual echo suppression.
//!
//! Why this exists: the pipeline used to decode and play
//! every remote Opus packet the moment it arrived. On a
//! clean LAN that sounds fine; on mobile data, arrival
//! jitter becomes audible gaps and overlaps, a lost packet
//! is a 20 ms hole, a reordered packet plays out of order,
//! and a loud peer cannot be turned down without turning
//! everyone down. This module is the deterministic,
//! clock-injected core that fixes those four things; the
//! pipeline owns the threads and the Opus codec and asks
//! this core what to play and when.
//!
//! - [`JitterBuffer`]: sequence-aware (RTP `u16` sequence
//!   numbers unwrapped across the wrap), reorders, drops
//!   duplicates and too-late packets, and adapts its target
//!   playout delay to the measured inter-arrival jitter
//!   (RFC 3550 estimator): 40 ms on a clean link, growing
//!   fast under jitter, shrinking slowly when the link
//!   calms, capped at 240 ms so a bad leg cannot add
//!   unbounded conversational delay. When the expected
//!   packet is missing at its playout deadline it asks for
//!   concealment instead of stalling — the caller first
//!   tries Opus in-band FEC from the next packet (the
//!   encoder enables it whenever loss is expected, see
//!   `OpusAudio::set_expected_loss_percent`), then Opus
//!   PLC. Concealment is capped: after
//!   [`MAX_CONCEAL_FRAMES`] consecutive concealed frames
//!   the buffer goes idle and resynchronises on the next
//!   real packet, so a peer who stopped sending (DTX,
//!   mute, dead leg) is not hallucinated forever.
//! - [`apply_gain_ramp`]: per-peer volume (0.0 mute … 2.0
//!   boost) applied with a per-frame gain ramp so volume
//!   changes never click, soft-clipped so a boost cannot
//!   wrap or hard-clip.
//! - [`EchoSuppressor`]: residual echo suppression for
//!   the microphone path. The primary echo canceller is
//!   the platform's (Android `MODE_IN_COMMUNICATION`, set
//!   by the app); this is the safety net for
//!   loudspeaker/desktop paths with no platform AEC. It
//!   correlates the microphone energy envelope against
//!   the played-back (far-end) envelope over plausible
//!   speaker→mic delays, estimates how much of the mic
//!   signal is explained by echo, and attenuates only
//!   that share. Uncorrelated near-end speech is left
//!   alone — this suppresses echo, it does not gate the
//!   microphone. Honest limit: envelope suppression is
//!   not a full adaptive-filter AEC; it cannot remove
//!   echo that overlaps loud near-end speech, and it
//!   deliberately errs toward preserving speech.

use std::collections::BTreeMap;

/// One Opus frame on the wire: 20 ms. All playout math in
/// this module is in these frames.
pub const FRAME_MILLIS: u64 = 20;
/// Minimum target playout delay: 2 frames. Below this,
/// ordinary scheduling jitter underruns constantly.
pub const MIN_TARGET_FRAMES: usize = 2;
/// Maximum target playout delay: 12 frames = 240 ms.
/// Beyond this, conversation turn-taking suffers more
/// than the occasional concealment does.
pub const MAX_TARGET_FRAMES: usize = 12;
/// Hard cap on buffered packets (25 × 20 ms = 500 ms).
/// A sender flooding faster than real time drops its
/// oldest packets here, never unbounded latency.
pub const MAX_BUFFERED_FRAMES: usize = 25;
/// Consecutive concealed frames before the buffer
/// declares the stream idle and resynchronises:
/// 5 × 20 ms = 100 ms of PLC is intelligible; more is
/// hallucination.
pub const MAX_CONCEAL_FRAMES: u32 = 5;
/// Maximum per-peer volume gain (boost). 2.0 = +6 dB.
pub const MAX_PEER_GAIN: f32 = 2.0;
/// Largest Opus payload buffered. The frame-count cap alone
/// does not bound memory if each payload is huge; a real
/// 20 ms Opus packet is well under this.
pub const MAX_PACKET_BYTES: usize = 8192;

/// What the caller should do at a playout tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Playout {
    /// Play this packet now (in sequence).
    Frame {
        /// RTP sequence number of the packet.
        sequence: u16,
        /// Opus payload bytes.
        payload: Vec<u8>,
    },
    /// The expected packet is lost: conceal one frame.
    /// `next_payload` is the following packet when it has
    /// already arrived — decode it with Opus FEC to
    /// reconstruct the lost frame, falling back to PLC
    /// when it is `None` or FEC fails.
    Conceal {
        /// RTP sequence number being concealed.
        sequence: u16,
        /// Next packet's payload, for in-band FEC.
        next_payload: Option<Vec<u8>>,
    },
    /// Nothing is due yet; the buffer is still filling to
    /// its target delay. Play nothing this tick.
    Wait,
    /// No stream (never started, or idle after loss):
    /// play nothing and do not conceal.
    Idle,
}

/// Outcome of offering a packet to the buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    /// Buffered for playout.
    Accepted,
    /// Same sequence already buffered: dropped.
    Duplicate,
    /// Sequence already played/concealed: dropped.
    Late,
    /// Buffer full; the oldest packet was dropped to
    /// make room (counted, latency stays bounded).
    AcceptedDroppedOldest,
    /// Payload larger than [`MAX_PACKET_BYTES`]: dropped
    /// before it can occupy buffer memory.
    TooLarge,
}

/// Live counters for one jitter buffer. Every number is
/// measured, never estimated for display.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct JitterStats {
    /// Packets offered.
    pub received: u64,
    /// Packets played in sequence.
    pub played: u64,
    /// Frames concealed (FEC or PLC).
    pub concealed: u64,
    /// Duplicate packets dropped.
    pub duplicates: u64,
    /// Too-late packets dropped.
    pub late: u64,
    /// Oldest packets dropped on overflow / drift.
    pub overflow_drops: u64,
    /// Measured inter-arrival jitter (RFC 3550), ms.
    pub jitter_ms: f32,
    /// Current adaptive target playout delay, ms.
    pub target_delay_ms: u32,
    /// Packets currently buffered.
    pub buffered: usize,
}

/// Adaptive jitter buffer for one remote audio stream.
///
/// Clock-injected: the caller passes monotonic arrival /
/// playout times in milliseconds, which keeps the core
/// deterministic and unit-testable without sleeping.
#[derive(Debug)]
pub struct JitterBuffer {
    packets: BTreeMap<i64, Vec<u8>>,
    /// Next extended sequence expected at playout.
    next_sequence: Option<i64>,
    /// Highest extended sequence ever accepted (unwrap
    /// reference for the `u16` wrap).
    highest_sequence: Option<i64>,
    /// Whether playout has started (target reached once).
    playing: bool,
    /// When the current fill started waiting (first packet
    /// buffered while not playing), for the sparse-stream
    /// start timeout.
    buffered_since_ms: Option<u64>,
    /// Monotonic deadline for the next playout frame.
    next_deadline_ms: u64,
    /// Consecutive concealed frames since the last real
    /// packet played.
    consecutive_conceal: u32,
    /// RFC 3550 jitter estimate, ms.
    jitter_ms: f32,
    /// Previous packet's transit time (arrival − media
    /// time), for the jitter estimator.
    previous_transit_ms: Option<i64>,
    /// Current adaptive target depth, frames.
    target_frames: usize,
    /// Playout ticks since the target last shrank; the
    /// target shrinks at most one frame per 50 ticks
    /// (1 s) so delay does not oscillate audibly.
    ticks_since_shrink: u32,
    stats: JitterStats,
}

impl Default for JitterBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl JitterBuffer {
    /// Empty buffer, target delay at the minimum until
    /// jitter measurements say otherwise.
    #[must_use]
    pub fn new() -> Self {
        Self {
            packets: BTreeMap::new(),
            next_sequence: None,
            highest_sequence: None,
            playing: false,
            buffered_since_ms: None,
            next_deadline_ms: 0,
            consecutive_conceal: 0,
            jitter_ms: 0.0,
            previous_transit_ms: None,
            target_frames: MIN_TARGET_FRAMES,
            ticks_since_shrink: 0,
            stats: JitterStats::default(),
        }
    }

    /// Unwrap a wire `u16` sequence against the highest
    /// seen so far, so ordering survives the 65535 → 0
    /// wrap and a reordered pre-wrap packet still sorts
    /// before a post-wrap one.
    fn extend(&self, sequence: u16) -> i64 {
        let Some(highest) = self.highest_sequence else {
            return i64::from(sequence);
        };
        let base = highest & !0xFFFF;
        let mut candidate = base | i64::from(sequence);
        // Pick the representative closest to `highest`:
        // a packet more than half the sequence space away
        // belongs to the neighbouring cycle.
        if candidate < highest.saturating_sub(0x8000) {
            candidate = candidate.saturating_add(0x1_0000);
        } else if candidate > highest.saturating_add(0x8000) {
            candidate = candidate.saturating_sub(0x1_0000);
        }
        candidate
    }

    /// Offer one arrived packet. `arrival_ms` is a
    /// monotonic millisecond clock.
    pub fn push(&mut self, sequence: u16, payload: Vec<u8>, arrival_ms: u64) -> PushOutcome {
        self.stats.received = self.stats.received.saturating_add(1);
        if payload.len() > MAX_PACKET_BYTES {
            self.stats.late = self.stats.late.saturating_add(1);
            return PushOutcome::TooLarge;
        }
        let extended = self.extend(sequence);
        if let Some(next) = self.next_sequence
            && extended < next
        {
            // Before playout starts, an earlier packet
            // is not late — it is the real stream start
            // arriving reordered. Rewind to it.
            if !self.playing
                && next - extended <= i64::try_from(MAX_BUFFERED_FRAMES).unwrap_or(i64::MAX)
            {
                self.next_sequence = Some(extended);
            } else {
                self.stats.late = self.stats.late.saturating_add(1);
                return PushOutcome::Late;
            }
        }
        if self.packets.contains_key(&extended) {
            self.stats.duplicates = self.stats.duplicates.saturating_add(1);
            return PushOutcome::Duplicate;
        }
        if self.next_sequence.is_none() && self.highest_sequence.is_some() {
            // Resynchronising after idle: the old stream's
            // jitter estimate says nothing about the new
            // one, and a stale high target would hold the
            // first frames hostage.
            self.jitter_ms = 0.0;
            self.previous_transit_ms = None;
            self.target_frames = MIN_TARGET_FRAMES;
        }
        // Jitter estimate (RFC 3550 §A.8): transit =
        // arrival − media time; D is the transit change
        // between consecutive packets; J += (|D| − J)/16.
        // Only forward-moving packets update it — a
        // reordered packet's transit is not jitter news.
        let is_forward = self
            .highest_sequence
            .is_none_or(|highest| extended > highest);
        if is_forward {
            let arrival = i64::try_from(arrival_ms).unwrap_or(i64::MAX);
            let transit = arrival.saturating_sub(extended.saturating_mul(20));
            if let Some(previous) = self.previous_transit_ms {
                #[expect(clippy::cast_precision_loss)] // ms differences are small
                let delta = transit.saturating_sub(previous).unsigned_abs() as f32;
                self.jitter_ms += (delta - self.jitter_ms) / 16.0;
                // A bogus clock jump must not pin the target
                // at maximum for the rest of the call.
                self.jitter_ms = self.jitter_ms.clamp(0.0, 1_000.0);
                self.adapt_target();
            }
            self.previous_transit_ms = Some(transit);
            self.highest_sequence = Some(extended);
        }
        if self.next_sequence.is_none() {
            self.next_sequence = Some(extended);
        }
        if !self.playing && self.buffered_since_ms.is_none() {
            self.buffered_since_ms = Some(arrival_ms);
        }
        self.packets.insert(extended, payload);
        if self.packets.len() > MAX_BUFFERED_FRAMES {
            // Flooding / clock drift: shed the oldest.
            // If that was the expected packet, playout
            // resynchronises to the new oldest instead of
            // concealing a gap we created ourselves.
            if let Some((&oldest, _)) = self.packets.first_key_value() {
                self.packets.remove(&oldest);
                self.stats.overflow_drops = self.stats.overflow_drops.saturating_add(1);
                if self.next_sequence == Some(oldest) {
                    self.next_sequence = self.packets.first_key_value().map(|(seq, _)| *seq);
                }
                return PushOutcome::AcceptedDroppedOldest;
            }
        }
        PushOutcome::Accepted
    }

    /// Recompute the target depth from measured jitter:
    /// enough headroom for ~2× the jitter estimate plus
    /// one frame, clamped to the delay budget. Grows
    /// immediately (a jitter spike must be absorbed now),
    /// shrinks one frame per second of calm (delay that
    /// yo-yos is more audible than delay that lingers).
    fn adapt_target(&mut self) {
        if !self.jitter_ms.is_finite() {
            self.jitter_ms = 0.0;
        }
        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let wanted = ((40.0 + 2.0 * self.jitter_ms) / 20.0).ceil() as usize;
        let wanted = wanted.clamp(MIN_TARGET_FRAMES, MAX_TARGET_FRAMES);
        if wanted > self.target_frames {
            self.target_frames = wanted;
            self.ticks_since_shrink = 0;
        } else if wanted < self.target_frames && self.ticks_since_shrink >= 50 {
            self.target_frames -= 1;
            self.ticks_since_shrink = 0;
        }
    }

    /// Advance playout to `now_ms` and return what to
    /// play. Call once per 20 ms tick (the pipeline's
    /// mixer tick / a dedicated playout task); calling
    /// early returns [`Playout::Wait`], never a frame
    /// before its deadline.
    pub fn pop_due(&mut self, now_ms: u64) -> Playout {
        self.ticks_since_shrink = self.ticks_since_shrink.saturating_add(1);
        let Some(next) = self.next_sequence else {
            return Playout::Idle;
        };
        if !self.playing {
            // Fill to the target depth before starting, so
            // the first jitter spike does not underrun.
            // A stream that never reaches target (sender
            // slower than real time) starts anyway once
            // the oldest packet has waited 2× target.
            let oldest_present = self
                .packets
                .first_key_value()
                .is_some_and(|(seq, _)| *seq == next);
            // Sparse stream (DTX, a sender slower than
            // real time, one packet then silence): start
            // anyway once the oldest packet has waited
            // twice the target delay, rather than holding
            // it hostage for a target that may never fill.
            let waited_long_enough = self.buffered_since_ms.is_some_and(|since| {
                now_ms.saturating_sub(since) >= self.target_frames as u64 * FRAME_MILLIS * 2
            });
            if oldest_present && (self.packets.len() >= self.target_frames || waited_long_enough) {
                self.playing = true;
                self.buffered_since_ms = None;
                self.next_deadline_ms = now_ms;
            } else if self.packets.is_empty() {
                return Playout::Idle;
            } else {
                return Playout::Wait;
            }
        }
        if now_ms < self.next_deadline_ms {
            return Playout::Wait;
        }
        // Drift control: if the buffer has grown far past
        // target (sender clock faster than ours, or a
        // burst after a stall), skip the oldest frames to
        // pull delay back — counted, and only in whole
        // frames at a tick boundary, never mid-frame.
        while self.packets.len() > self.target_frames + MAX_TARGET_FRAMES {
            if let Some((&oldest, _)) = self.packets.first_key_value() {
                self.packets.remove(&oldest);
                self.stats.overflow_drops = self.stats.overflow_drops.saturating_add(1);
                if self.next_sequence == Some(oldest) {
                    self.next_sequence = Some(oldest.saturating_add(1));
                }
            } else {
                break;
            }
        }
        let next = self.next_sequence.unwrap_or(next);
        self.next_deadline_ms = self.next_deadline_ms.saturating_add(FRAME_MILLIS);
        // If the caller stalled (task starved), do not
        // burst-play to catch up: re-anchor the deadline.
        if self.next_deadline_ms < now_ms {
            self.next_deadline_ms = now_ms.saturating_add(FRAME_MILLIS);
        }
        if let Some(payload) = self.packets.remove(&next) {
            self.next_sequence = Some(next.saturating_add(1));
            self.consecutive_conceal = 0;
            self.stats.played = self.stats.played.saturating_add(1);
            let sequence = u16::try_from(next & 0xFFFF).unwrap_or_default();
            return Playout::Frame { sequence, payload };
        }
        // Expected packet missing at its deadline.
        if self.consecutive_conceal >= MAX_CONCEAL_FRAMES {
            // Stream has stopped or the leg is dead:
            // go idle and resynchronise on whatever
            // arrives next instead of concealing forever.
            self.playing = false;
            self.buffered_since_ms = None;
            self.next_sequence = self.packets.first_key_value().map(|(seq, _)| *seq);
            self.consecutive_conceal = 0;
            return Playout::Idle;
        }
        self.consecutive_conceal = self.consecutive_conceal.saturating_add(1);
        self.stats.concealed = self.stats.concealed.saturating_add(1);
        self.next_sequence = Some(next.saturating_add(1));
        let sequence = u16::try_from(next & 0xFFFF).unwrap_or_default();
        let next_payload = self.packets.get(&next.saturating_add(1)).cloned();
        Playout::Conceal {
            sequence,
            next_payload,
        }
    }

    /// Forget the stream (leg left / call ended).
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Current measured counters.
    #[must_use]
    pub fn stats(&self) -> JitterStats {
        JitterStats {
            jitter_ms: self.jitter_ms,
            target_delay_ms: u32::try_from(
                u64::try_from(self.target_frames).unwrap_or(0) * FRAME_MILLIS,
            )
            .unwrap_or(u32::MAX),
            buffered: self.packets.len(),
            ..self.stats
        }
    }
}

/// Clamp a user volume to the supported gain range:
/// 0.0 (mute) … [`MAX_PEER_GAIN`] (boost). Non-finite
/// input becomes unity — a broken slider must not mute
/// or blast a call.
#[must_use]
pub fn clamp_gain(gain: f32) -> f32 {
    if gain.is_finite() {
        gain.clamp(0.0, MAX_PEER_GAIN)
    } else {
        1.0
    }
}

/// Apply per-peer volume to one PCM frame, ramping the
/// gain linearly from `from_gain` to `to_gain` across
/// the frame so a volume change never clicks. Unity
/// gain is a no-op (the common case costs nothing).
/// Boosted samples soft-clip instead of wrapping.
pub fn apply_gain_ramp(pcm: &mut [i16], from_gain: f32, to_gain: f32) {
    let from = clamp_gain(from_gain);
    let to = clamp_gain(to_gain);
    if (from - 1.0).abs() < f32::EPSILON && (to - 1.0).abs() < f32::EPSILON {
        return;
    }
    #[expect(clippy::cast_precision_loss)] // frame lengths are ~1920
    let len = pcm.len().max(1) as f32;
    for (index, sample) in pcm.iter_mut().enumerate() {
        #[expect(clippy::cast_precision_loss)]
        let t = index as f32 / len;
        let gain = from + (to - from) * t;
        let scaled = f32::from(*sample) * gain;
        *sample = soft_clip_f32(scaled);
    }
}

/// Soft-clip a scaled sample into i16 range: linear
/// near zero, saturating toward full scale.
fn soft_clip_f32(scaled: f32) -> i16 {
    let x = scaled / f32::from(i16::MAX);
    // Linear to 80% of full scale, then saturate
    // smoothly toward full scale: a boost gets louder
    // without hard-clipping or wrapping.
    let magnitude = x.abs();
    let y = if magnitude <= 0.8 {
        x
    } else {
        x.signum() * (0.8 + 0.2 * ((magnitude - 0.8) / 0.2).tanh())
    };
    #[expect(clippy::cast_possible_truncation)] // |y| <= 1, scaled to i16
    let sample = (y.clamp(-1.0, 1.0) * f32::from(i16::MAX)) as i32;
    i16::try_from(sample.clamp(i32::from(i16::MIN), i32::from(i16::MAX))).unwrap_or(0)
}

/// Envelope block: 1 ms of 48 kHz audio. Echo delay
/// search and correlation run on 1 ms RMS envelopes —
/// cheap enough for every frame, fine enough to find
/// the speaker→mic delay.
const ENVELOPE_BLOCK_SAMPLES: usize = 48;
/// Far-end envelope history kept: 400 ms. Covers
/// speaker→mic delays well past any real device path.
const REFERENCE_ENVELOPE_BLOCKS: usize = 400;
/// Microphone envelope history kept for correlation.
const MIC_ENVELOPE_BLOCKS: usize = 400;
/// Longest echo delay searched, ms.
const MAX_ECHO_DELAY_BLOCKS: usize = 180;
/// Correlation window, ms of envelope. Long enough
/// that a lag search over uncorrelated speech cannot
/// find a spurious match by chance.
const CORRELATION_BLOCKS: usize = 200;
/// Minimum envelope correlation before any suppression
/// happens. Below this the mic signal is not explained
/// by the far end and is left untouched.
const MIN_ECHO_CORRELATION: f32 = 0.85;
/// Deepest suppression: −16 dB. Never a hard gate — a
/// misjudged frame still passes quiet speech.
const MIN_ECHO_GAIN: f32 = 0.15;

/// Residual echo suppressor for the microphone path.
/// Feed every played far-end frame to
/// [`Self::push_reference`], run every captured mic
/// frame through [`Self::process`]. Both are 48 kHz
/// interleaved stereo i16 (the pipeline format); other
/// lengths are handled by envelope blocks, not assumed.
#[derive(Debug)]
pub struct EchoSuppressor {
    reference_envelope: std::collections::VecDeque<f32>,
    mic_envelope: std::collections::VecDeque<f32>,
    /// Smoothed gain currently applied (ramps between
    /// frames, never steps).
    current_gain: f32,
    /// Frames where suppression actually engaged.
    suppressed_frames: u64,
    /// Last estimated echo delay, ms (diagnostics).
    estimated_delay_ms: Option<u32>,
    /// Last envelope correlation (diagnostics).
    last_correlation: f32,
}

impl Default for EchoSuppressor {
    fn default() -> Self {
        Self::new()
    }
}

impl EchoSuppressor {
    /// New suppressor, gain at unity.
    #[must_use]
    pub fn new() -> Self {
        Self {
            reference_envelope: std::collections::VecDeque::new(),
            mic_envelope: std::collections::VecDeque::new(),
            current_gain: 1.0,
            suppressed_frames: 0,
            estimated_delay_ms: None,
            last_correlation: 0.0,
        }
    }

    /// Record one played far-end frame as the echo
    /// reference. Call with exactly what was handed to
    /// the speaker.
    pub fn push_reference(&mut self, pcm: &[i16]) {
        push_envelope(&mut self.reference_envelope, pcm, REFERENCE_ENVELOPE_BLOCKS);
    }

    /// Suppress residual echo in one captured mic frame,
    /// in place. Returns the gain applied (1.0 = untouched).
    pub fn process(&mut self, mic: &mut [i16]) -> f32 {
        push_envelope(&mut self.mic_envelope, mic, MIC_ENVELOPE_BLOCKS);
        let target_gain = self.estimate_gain(mic);
        let from = self.current_gain;
        // Smooth: fall fast when echo appears, recover
        // slower so speech onsets are not pumped.
        let to = if target_gain < from {
            from + (target_gain - from) * 0.7
        } else {
            from + (target_gain - from) * 0.3
        };
        self.current_gain = to;
        if to < 0.99 {
            self.suppressed_frames = self.suppressed_frames.saturating_add(1);
        }
        apply_gain_ramp(mic, from, to);
        to
    }

    /// Estimate the gain that removes the echo-explained
    /// share of this mic frame's energy.
    fn estimate_gain(&mut self, mic: &[i16]) -> f32 {
        let mic_rms = rms(mic);
        if mic_rms < 1.0
            || self.mic_envelope.len() < CORRELATION_BLOCKS
            || self.reference_envelope.len() < CORRELATION_BLOCKS
        {
            self.last_correlation = 0.0;
            return 1.0;
        }
        let mic_tail: Vec<f32> = self
            .mic_envelope
            .iter()
            .rev()
            .take(CORRELATION_BLOCKS)
            .rev()
            .copied()
            .collect();
        let reference: Vec<f32> = self.reference_envelope.iter().copied().collect();
        // Search the delay whose far-end envelope best
        // explains the recent mic envelope. The reference
        // segment for delay d ends d blocks before the
        // reference tail.
        let mut best: Option<(f32, usize, f32)> = None; // (correlation, delay, coupling)
        let max_delay =
            MAX_ECHO_DELAY_BLOCKS.min(reference.len().saturating_sub(CORRELATION_BLOCKS));
        for delay in 0..=max_delay {
            let end = reference.len() - delay;
            let segment = &reference[end - CORRELATION_BLOCKS..end];
            let (correlation, coupling) = correlate(&mic_tail, segment);
            if best.is_none_or(|(best_corr, _, _)| correlation > best_corr) {
                best = Some((correlation, delay, coupling));
            }
        }
        let Some((correlation, delay, coupling)) = best else {
            return 1.0;
        };
        self.last_correlation = correlation;
        if correlation < MIN_ECHO_CORRELATION || coupling <= 0.0 {
            return 1.0;
        }
        self.estimated_delay_ms = u32::try_from(delay).ok();
        // Echo energy in the current frame ≈ coupling ×
        // far-end level at the estimated delay. Remove
        // that share of mic power, floored so speech is
        // never gated away entirely.
        let ref_now = reference.iter().rev().nth(delay).copied().unwrap_or(0.0);
        let echo_rms = coupling * ref_now;
        if echo_rms <= 0.0 {
            return 1.0;
        }
        let residual_power = (mic_rms * mic_rms - echo_rms * echo_rms).max(0.0);
        (residual_power.sqrt() / mic_rms).clamp(MIN_ECHO_GAIN, 1.0)
    }

    /// Frames where suppression engaged (gain < 0.99).
    #[must_use]
    pub fn suppressed_frames(&self) -> u64 {
        self.suppressed_frames
    }

    /// Last estimated speaker→mic delay, ms, when echo
    /// was actually detected.
    #[must_use]
    pub fn estimated_delay_ms(&self) -> Option<u32> {
        self.estimated_delay_ms
    }

    /// Last mic↔far-end envelope correlation (0..=1).
    #[must_use]
    pub fn last_correlation(&self) -> f32 {
        self.last_correlation
    }
}

/// Append 1 ms RMS envelope blocks for `pcm` (stereo
/// interleaved: a block is 48 sample pairs), keeping at
/// most `cap` blocks.
fn push_envelope(envelope: &mut std::collections::VecDeque<f32>, pcm: &[i16], cap: usize) {
    let block = ENVELOPE_BLOCK_SAMPLES * 2;
    for chunk in pcm.chunks(block) {
        envelope.push_back(rms(chunk));
        while envelope.len() > cap {
            envelope.pop_front();
        }
    }
}

/// RMS amplitude of i16 samples (0 for empty).
fn rms(pcm: &[i16]) -> f32 {
    if pcm.is_empty() {
        return 0.0;
    }
    let sum: f64 = pcm.iter().map(|s| f64::from(*s).powi(2)).sum();
    #[expect(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
    let value = (sum / pcm.len() as f64).sqrt() as f32;
    value
}

/// Pearson correlation and least-squares coupling
/// (mic ≈ coupling × reference) between two envelopes.
fn correlate(mic: &[f32], reference: &[f32]) -> (f32, f32) {
    let n = mic.len().min(reference.len());
    if n == 0 {
        return (0.0, 0.0);
    }
    #[expect(clippy::cast_precision_loss)]
    let count = n as f32;
    let mic_mean = mic[..n].iter().sum::<f32>() / count;
    let ref_mean = reference[..n].iter().sum::<f32>() / count;
    let mut covariance = 0.0f32;
    let mut mic_variance = 0.0f32;
    let mut ref_variance = 0.0f32;
    let mut cross = 0.0f32;
    for (mic_sample, ref_sample) in mic[..n].iter().zip(&reference[..n]) {
        let mic_dev = mic_sample - mic_mean;
        let ref_dev = ref_sample - ref_mean;
        covariance += mic_dev * ref_dev;
        mic_variance += mic_dev * mic_dev;
        ref_variance += ref_dev * ref_dev;
        cross += mic_dev * ref_dev;
    }
    if mic_variance <= 0.0 || ref_variance <= 0.0 {
        return (0.0, 0.0);
    }
    let correlation = covariance / (mic_variance.sqrt() * ref_variance.sqrt());
    // Coupling is the regression slope (means removed):
    // envelopes are always positive, so a through-origin
    // fit would overestimate echo from the shared mean.
    (correlation.clamp(-1.0, 1.0), cross / ref_variance)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(sequence: u16) -> Vec<u8> {
        vec![u8::try_from(sequence % 251).unwrap_or(0)]
    }

    #[test]
    fn clean_stream_plays_in_order_after_min_target() {
        let mut buffer = JitterBuffer::new();
        assert_eq!(buffer.pop_due(0), Playout::Idle);
        assert_eq!(buffer.push(10, packet(10), 0), PushOutcome::Accepted);
        // One frame buffered, target is 2: still filling.
        assert_eq!(buffer.pop_due(0), Playout::Wait);
        assert_eq!(buffer.push(11, packet(11), 20), PushOutcome::Accepted);
        assert!(matches!(
            buffer.pop_due(20),
            Playout::Frame { sequence: 10, .. }
        ));
        // Next frame not due until its deadline.
        assert_eq!(buffer.pop_due(30), Playout::Wait);
        assert!(matches!(
            buffer.pop_due(40),
            Playout::Frame { sequence: 11, .. }
        ));
        let stats = buffer.stats();
        assert_eq!(stats.played, 2);
        assert_eq!(stats.concealed, 0);
        assert_eq!(stats.target_delay_ms, 40);
    }

    #[test]
    fn sparse_stream_starts_after_wait_timeout() {
        // One packet, then silence (DTX): it must still
        // play, after at most 2x the target delay.
        let mut buffer = JitterBuffer::new();
        buffer.push(7, packet(7), 0);
        assert_eq!(buffer.pop_due(40), Playout::Wait);
        assert!(matches!(
            buffer.pop_due(80),
            Playout::Frame { sequence: 7, .. }
        ));
    }

    #[test]
    fn reordered_and_duplicate_packets_are_handled() {
        let mut buffer = JitterBuffer::new();
        buffer.push(2, packet(2), 0);
        buffer.push(1, packet(1), 5);
        assert_eq!(buffer.push(1, packet(1), 6), PushOutcome::Duplicate);
        buffer.push(3, packet(3), 40);
        // Packet 1 arrived reordered before playout
        // started, so it is the stream start, not late.
        assert!(matches!(
            buffer.pop_due(40),
            Playout::Frame { sequence: 1, .. }
        ));
        assert!(matches!(
            buffer.pop_due(60),
            Playout::Frame { sequence: 2, .. }
        ));
        assert_eq!(buffer.push(2, packet(2), 65), PushOutcome::Late);
    }

    #[test]
    fn lost_packet_conceals_with_fec_hint_then_recovers() {
        let mut buffer = JitterBuffer::new();
        buffer.push(0, packet(0), 0);
        buffer.push(1, packet(1), 20);
        // 2 is lost; 3 and 4 arrive.
        buffer.push(3, packet(3), 60);
        buffer.push(4, packet(4), 80);
        assert!(matches!(
            buffer.pop_due(80),
            Playout::Frame { sequence: 0, .. }
        ));
        assert!(matches!(
            buffer.pop_due(100),
            Playout::Frame { sequence: 1, .. }
        ));
        match buffer.pop_due(120) {
            Playout::Conceal {
                sequence,
                next_payload,
            } => {
                assert_eq!(sequence, 2);
                assert_eq!(next_payload, Some(packet(3)));
            }
            other => panic!("expected conceal, got {other:?}"),
        }
        assert!(matches!(
            buffer.pop_due(140),
            Playout::Frame { sequence: 3, .. }
        ));
        assert_eq!(buffer.stats().concealed, 1);
    }

    #[test]
    fn concealment_is_capped_and_stream_resynchronises() {
        let mut buffer = JitterBuffer::new();
        buffer.push(0, packet(0), 0);
        buffer.push(1, packet(1), 20);
        assert!(matches!(buffer.pop_due(20), Playout::Frame { .. }));
        assert!(matches!(buffer.pop_due(40), Playout::Frame { .. }));
        // Sender stops: at most MAX_CONCEAL_FRAMES of PLC,
        // then idle — never hallucinated forever.
        let mut concealed = 0;
        for tick in 0..20 {
            match buffer.pop_due(60 + tick * FRAME_MILLIS) {
                Playout::Conceal { .. } => concealed += 1,
                Playout::Idle => break,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(concealed, MAX_CONCEAL_FRAMES);
        // A fresh packet resynchronises the stream.
        buffer.push(100, packet(100), 1_000);
        buffer.push(101, packet(101), 1_020);
        assert!(matches!(
            buffer.pop_due(1_020),
            Playout::Frame { sequence: 100, .. }
        ));
    }

    #[test]
    fn sequence_wrap_orders_correctly() {
        let mut buffer = JitterBuffer::new();
        buffer.push(65_534, packet(1), 0);
        buffer.push(65_535, packet(2), 20);
        buffer.push(0, packet(3), 40);
        buffer.push(1, packet(4), 60);
        let mut played = Vec::new();
        for tick in 0..4 {
            if let Playout::Frame { sequence, .. } = buffer.pop_due(60 + tick * FRAME_MILLIS) {
                played.push(sequence);
            }
        }
        assert_eq!(played, vec![65_534, 65_535, 0, 1]);
    }

    #[test]
    fn jitter_grows_target_delay_within_cap() {
        let mut buffer = JitterBuffer::new();
        // Wildly jittery arrivals: transit swings ±60 ms.
        let mut arrival = 0u64;
        for sequence in 0..200u16 {
            arrival += if sequence % 2 == 0 { 80 } else { 0 };
            // Keep media time advancing 20 ms/packet; the
            // alternating 80/0 spacing is the jitter.
            buffer.push(sequence, packet(sequence), arrival);
            let _ = buffer.pop_due(arrival);
        }
        let stats = buffer.stats();
        assert!(stats.jitter_ms > 5.0, "jitter {}", stats.jitter_ms);
        assert!(
            stats.target_delay_ms > 40,
            "target {}",
            stats.target_delay_ms
        );
        assert!(stats.target_delay_ms <= 240);
    }

    #[test]
    fn overflow_sheds_oldest_and_bounds_latency() {
        let mut buffer = JitterBuffer::new();
        let mut dropped = 0;
        for sequence in 0..100u16 {
            if buffer.push(sequence, packet(sequence), u64::from(sequence) * 20)
                == PushOutcome::AcceptedDroppedOldest
            {
                dropped += 1;
            }
        }
        assert!(dropped > 0);
        assert!(buffer.stats().buffered <= MAX_BUFFERED_FRAMES);
        assert!(buffer.stats().overflow_drops > 0);
    }

    #[test]
    fn gain_ramp_mutes_boosts_and_never_wraps() {
        let mut pcm = vec![10_000i16; 100];
        apply_gain_ramp(&mut pcm, 1.0, 0.0);
        assert!(pcm[0] > 9_000, "ramp starts near unity: {}", pcm[0]);
        assert!(pcm[99].abs() < 200, "ramp ends near mute: {}", pcm[99]);
        let mut loud = vec![30_000i16; 10];
        apply_gain_ramp(&mut loud, 2.0, 2.0);
        assert!(loud.iter().all(|s| *s > 30_000));
        let mut unity = vec![12_345i16; 4];
        apply_gain_ramp(&mut unity, 1.0, 1.0);
        assert_eq!(unity, vec![12_345; 4]);
        assert_eq!(clamp_gain(f32::NAN), 1.0);
        assert_eq!(clamp_gain(99.0), MAX_PEER_GAIN);
        assert_eq!(clamp_gain(-1.0), 0.0);
    }

    /// Deterministic pseudo-random envelope-ish signal:
    /// amplitude-modulated noise so envelopes vary.
    fn modulated(seed: u32, frames: usize) -> Vec<Vec<i16>> {
        let mut state = seed;
        let mut envelope_state = seed ^ 0x9E37_79B9;
        let mut previous_envelope = 0.5f32;
        (0..frames)
            .map(|_frame| {
                // Aperiodic per-frame envelope (smoothed
                // hash noise): speech-like, and two seeds
                // do not align at any lag.
                envelope_state = envelope_state
                    .wrapping_mul(1_664_525)
                    .wrapping_add(1_013_904_223);
                #[expect(clippy::cast_precision_loss)]
                let raw = ((envelope_state >> 16) & 0xFF) as f32 / 255.0;
                let envelope = 0.2 + 0.8 * (0.5 * previous_envelope + 0.5 * raw);
                previous_envelope = envelope;
                (0..960)
                    .flat_map(|_| {
                        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                        #[expect(clippy::cast_possible_wrap, clippy::cast_precision_loss)]
                        let noise = ((state >> 16) as i32 - 32_768) as f32 / 32_768.0;
                        #[expect(clippy::cast_possible_truncation)]
                        let sample = (noise * envelope * 20_000.0) as i16;
                        [sample, sample]
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn echo_suppressor_attenuates_delayed_echo() {
        let far = modulated(42, 40);
        let mut suppressor = EchoSuppressor::new();
        // Mic hears the far end 3 frames (60 ms) late at
        // half amplitude — pure echo, no near-end speech.
        let mut last_gain = 1.0;
        let mut mic_energy_before = 0.0f64;
        let mut mic_energy_after = 0.0f64;
        for (index, frame) in far.iter().enumerate() {
            suppressor.push_reference(frame);
            let mut mic: Vec<i16> = if index >= 3 {
                far[index - 3].iter().map(|s| s / 2).collect()
            } else {
                vec![0; 1920]
            };
            mic_energy_before += mic.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>();
            last_gain = suppressor.process(&mut mic);
            mic_energy_after += mic.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>();
        }
        assert!(last_gain < 0.6, "gain {last_gain}");
        assert!(
            mic_energy_after < mic_energy_before * 0.6,
            "echo energy not attenuated: {mic_energy_after} vs {mic_energy_before}"
        );
        assert!(suppressor.suppressed_frames() > 0);
        assert!(suppressor.estimated_delay_ms().is_some());
    }

    #[test]
    fn echo_suppressor_preserves_uncorrelated_speech() {
        let far = modulated(7, 40);
        let near = modulated(99_991, 40);
        let mut suppressor = EchoSuppressor::new();
        let mut energy_before = 0.0f64;
        let mut energy_after = 0.0f64;
        for (index, frame) in far.iter().enumerate() {
            suppressor.push_reference(frame);
            let mut mic = near[index].clone();
            if index >= 20 {
                energy_before += mic.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>();
            }
            let _ = suppressor.process(&mut mic);
            if index >= 20 {
                energy_after += mic.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>();
            }
        }
        assert!(
            energy_after > energy_before * 0.7,
            "near-end speech suppressed: {energy_after} vs {energy_before}"
        );
    }

    #[test]
    fn jitter_buffer_rejects_oversized_payloads_and_extreme_clocks() {
        let mut buffer = JitterBuffer::new();
        assert_eq!(
            buffer.push(1, vec![0u8; MAX_PACKET_BYTES + 1], 0),
            PushOutcome::TooLarge
        );
        assert_eq!(buffer.stats().buffered, 0);
        // Extreme arrival clocks must not overflow-panic.
        buffer.push(1, packet(1), u64::MAX);
        buffer.push(2, packet(2), 0);
        let _ = buffer.pop_due(u64::MAX);
    }

    #[test]
    fn echo_suppressor_untouched_without_reference() {
        let mut suppressor = EchoSuppressor::new();
        let mut mic = vec![8_000i16; 1920];
        let gain = suppressor.process(&mut mic);
        assert_eq!(gain, 1.0);
        assert!(mic.iter().all(|s| *s == 8_000));
    }
}
