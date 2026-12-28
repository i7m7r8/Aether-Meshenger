//! Public-DHT mailbox: sealed envelopes deposited on the
//! mainline DHT (BEP 44 mutable items) for a recipient who is
//! not reachable right now, fetched when they next come
//! online. Owner directive (2026-12-19, latest): the DHT
//! mailbox and its expiry auto-seed helper are PRESERVED;
//! only peer-custody offline delivery (store-and-forward
//! deposits carried by other peers) is removed. No server,
//! no carrier: the public DHT holds the sealed records,
//! best-effort, until expiry or ack.
//!
//! Both sides of a 1:1 session share the handshake hash
//! (`MessagingSession::session_handshake_hash`). From that
//! secret + directional sender→recipient pair + epoch + slot
//! both sides derive the manifest slot's BEP 44 signing key
//! (only they can compute its target or write it), an AEAD
//! key sealing the manifest (padded fixed-size, so manifest
//! vs ack tombstone is length-indistinguishable), and
//! per-message chunk keys. There is **no payload size cap**:
//! chunk/segment indexes are `u32` (wire bound `u32::MAX`
//! chunks). Payloads past the legacy 64 KiB shape use
//! **chained segment manifests** — each segment (128 chunk
//! records, ~125 KiB plaintext) is AEAD-sealed under a
//! segment-bound key, split into ≤1000-byte BEP 44 chunk
//! values, and described by a segment manifest record
//! (chunk range, lengths, BLAKE3, next-segment link) in its
//! own derived slot. Chunks publish first, then segment
//! manifests, root manifest last (only when everything
//! before it stored somewhere) — the commit point.
//! [`publish_payload_streaming`] deposits from any reader
//! with at most two segments resident and
//! [`fetch_payload_to_writer`] fetches segment-by-segment
//! into a spool writer, verifying each segment before
//! writing it; RAM never scales with payload. The recipient polls
//! slots (current + previous epoch), hash-verifies chunks,
//! unseals, ingests via the normal session path, then
//! tombstones the slot as the delivery ack. Unacked entries
//! republish every [`MAILBOX_REPUBLISH_INTERVAL_MILLIS`] and
//! on epoch rollover while the sender is online; see
//! `crate::dht_storage_check` for the auto-seed policy.
//!
//! Honest limits: DHT retention is best-effort (records churn
//! out within hours without republication); a deposit unacked
//! at [`DEFAULT_MAILBOX_TTL_MILLIS`] expiry is marked failed,
//! never delivered. Anyone learning the handshake hash can
//! find/read/overwrite the slots — it is a session secret.
//! The same holds for the peer: slot keys derive from the
//! shared secret, so either side can forge the other's
//! manifest or ack tombstone; only the sealed payload's
//! inner session envelope authenticates the sender, and an
//! ack is trusted because forging one only harms the
//! forger's own delivery bookkeeping. PQ audit note: the outer
//! BEP 44 slot signature is protocol-forced Ed25519, but its
//! seed and the manifest/payload AEAD keys all derive from the
//! handshake hash, which mixes in the hybrid-KEM (ML-KEM-768 +
//! X25519) secret — so a quantum adversary who recovers a slot
//! Ed25519 key from its public half can overwrite a slot with
//! garbage (availability) but cannot seal a manifest or payload
//! the recipient will accept (integrity/confidentiality stay
//! PQ). An inner hybrid signature cannot be added to the
//! manifest record itself: ML-DSA-65 (3309 B) exceeds the
//! 1000-byte BEP 44 value cap and would break the fixed-size
//! manifest/tombstone indistinguishability. A TTL past roughly
//! two epochs ([`MAX_MAILBOX_TTL_MILLIS`] is 30 days, an
//! epoch 7) stays findable only while the sender keeps
//! republishing into the current epoch; a sender who goes
//! offline for good leaves a deposit the recipient's
//! current+previous-epoch poll stops seeing long before a
//! 30-day expiry. Storing nodes see ciphertext sizes,
//! publish/lookup timing and IPs, and the BEP 44 seq is a
//! publish timestamp.
//! Cost scales linearly (~1000 sealed bytes per BEP 44
//! record): unlimited means no artificial refusal, not
//! instant/free at any size, and one missing chunk retries
//! next poll, never a partial payload.
//! Nothing runs unless the caller builds a DHT record store
//! (DHT discovery off in Settings = no mailbox).

use std::io::{Read, Write};
use std::time::Duration;

use aether_crypto::aead::{decrypt, encrypt};
use aether_p2p::{DhtRecordStore, MAX_RECORD_VALUE_BYTES, RecordLookup, RecordReceipt};
use ed25519_dalek::SigningKey;
use futures::stream::{FuturesUnordered, StreamExt};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Manifest slots per direction per epoch: max mailbox
/// messages per contact in flight; more stay queued locally.
/// Was 4: the fifth unacked message to an offline peer
/// never deposited at all until an ack or the 7-day
/// expiry freed a slot, so a burst of queued messages
/// silently stopped at four. 16 keeps a real burst in
/// flight; recipient slot reads are parallel and a found
/// deposit no longer waits out every empty slot (see the
/// app fetch round), so the wider scan is not latency.
/// Both phones must run a build with the same slot count:
/// an older build rejects slot >= 4 manifests and never
/// polls those slots.
pub const MANIFEST_SLOTS: u8 = 16;
/// Default deposit lifetime before expiry-unacked = failed.
pub const DEFAULT_MAILBOX_TTL_MILLIS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Longest TTL a caller may request.
pub const MAX_MAILBOX_TTL_MILLIS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Epoch length (7 days = default TTL; recipient polls
/// current + previous epoch, so a default-TTL deposit
/// stays findable its whole life even if the sender then
/// goes offline — longer TTLs need sender republication
/// into each new epoch, see module docs).
pub const MAILBOX_EPOCH_MILLIS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Recipient poll cadence while online.
pub const MAILBOX_POLL_INTERVAL_MILLIS: u64 = 60 * 1000;
/// Sender republish cadence while online (BEP 44 records
/// churn out within hours; 30 min keeps live copies).
pub const MAILBOX_REPUBLISH_INTERVAL_MILLIS: u64 = 30 * 60 * 1000;
/// Chunk records one chained segment manifest covers.
pub const SEGMENT_CHUNKS: u32 = 128;
/// AEAD overhead per sealed segment (nonce + tag).
const AEAD_OVERHEAD: usize = 12 + 16;
/// Sealed bytes one full segment carries.
pub const SEGMENT_SEALED_BYTES: usize = SEGMENT_CHUNKS as usize * MAX_RECORD_VALUE_BYTES;
/// Plaintext bytes one full segment carries (~125 KiB).
pub const SEGMENT_PLAINTEXT_BYTES: usize = SEGMENT_SEALED_BYTES - AEAD_OVERHEAD;
/// Payloads at or under this keep the legacy single-seal
/// shape older builds fetch; larger payloads chain segment
/// manifests. This is a compatibility boundary, not a cap.
const LEGACY_MAX_PAYLOAD_BYTES: usize = 64 * 1024;
/// Per-record receipts retained in a publish receipt; the
/// aggregate always covers every record and the weakest
/// record is always retained, so health maths stays exact
/// while receipt size never scales with payload.
const RETAINED_RECORD_RECEIPTS: usize = 256;
/// Future-issued manifests beyond this skew are rejected.
pub const MAILBOX_MAX_SKEW_MILLIS: u64 = 5 * 60 * 1000;
/// Most inbox ids remembered for dedupe/ack.
pub const MAX_INBOX_ENTRIES: usize = 1024;
/// How long an inbox id is remembered after ingest.
pub const INBOX_RETENTION_MILLIS: u64 = 30 * 24 * 60 * 60 * 1000;

const MAGIC: &[u8; 6] = b"AEMB01";
const VERSION: u8 = 1;
/// Chained-manifest root/segment plaintext version. Legacy
/// manifests and tombstones keep [`VERSION`] so older
/// builds still read acks and small deposits.
const VERSION_CHAINED: u8 = 2;
const STATE_MANIFEST: u8 = 1;
const STATE_TOMBSTONE: u8 = 2;
const STATE_SEGMENT: u8 = 3;
const SLOT_PLAINTEXT_BYTES: usize = 128;
/// slice9 residual: offset of the manifest media-kind
/// extension in the slot plaintext. Bytes 98..128 are
/// padding (zero) in both the legacy (fields end at 80)
/// and chained (fields end at 98) layouts, so an old
/// manifest decodes with `media_kind: None` and a new one
/// carries `len || utf8 kind` there, zero-padded after.
/// Fixed size is kept: manifest/tombstone stay
/// length-indistinguishable.
const MEDIA_KIND_EXTENSION_OFFSET: usize = 98;
/// Concurrent BEP 44 record operations (publish, fetch,
/// link probe) in flight at once. A sliding window, not
/// batch barriers: each completed operation immediately
/// admits the next, so one slow/dead storing node cannot
/// stall the other slots behind a `join_all` batch. 16
/// iterative DHT queries is a bounded UDP burst a phone
/// NAT table absorbs; the old serial-batch-of-8 made
/// deposit/fetch latency rounds x slowest-node.
const DHT_WINDOW: usize = 16;
/// Segment links retained from the parallel preflight so
/// the fetch loop needs no per-segment link lookup. Past
/// this many segments (~64 MiB payload) links re-fetch
/// per segment instead: RAM never scales with a claimed
/// segment count.
const RETAINED_SEGMENT_LINKS: u32 = 512;
/// Largest payload [`fetch_payload`] will hold in RAM.
/// The deposit itself stays uncapped: larger payloads
/// must stream through [`fetch_payload_to_writer`] into
/// a spool, so a pair member depositing a huge envelope
/// cannot OOM the recipient's auto-poll.
const MAX_IN_MEMORY_PAYLOAD_BYTES: u64 = 32 * 1024 * 1024;
/// Per-attempt slot-probe timeout. A timed-out probe
/// blocks the deposit outright (`slot_blocks_publish`:
/// occupant unknown), and an empty slot only answers
/// `NotFound` once the iterative query exhausts — on a
/// mobile NAT that routinely takes longer than the old
/// 3 s, so deposits aborted with chunks already stored
/// and no root ever published. `probe_slot` retries a
/// timed-out probe once before giving up.
const SEQ_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const ACK_PROBE_TIMEOUT: Duration = Duration::from_secs(8);

/// Errors from DHT mailbox operations.
#[derive(Debug, thiserror::Error)]
pub enum MailboxError {
    /// Caller input or a fetched record failed validation.
    #[error("invalid DHT mailbox data: {0}")]
    Invalid(String),
    /// Sealing/unsealing failed.
    #[error("DHT mailbox crypto failed: {0}")]
    Crypto(String),
    /// The DHT operation itself failed.
    #[error("DHT mailbox transport failed: {0}")]
    Transport(String),
    /// Streaming reader/writer failed.
    #[error("DHT mailbox stream io failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Result type for this module.
pub type Result<T> = std::result::Result<T, MailboxError>;

fn invalid(message: impl Into<String>) -> MailboxError {
    MailboxError::Invalid(message.into())
}

impl From<aether_p2p::P2pError> for MailboxError {
    fn from(error: aether_p2p::P2pError) -> Self {
        Self::Transport(error.to_string())
    }
}

/// What a mailbox payload carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxPayloadKind {
    /// Sealed session envelope (JSON), ingested as a live frame.
    Envelope,
    /// Media pointer (content hash + metadata), not bytes.
    MediaPointer,
    /// Signed SOS custom frame (alert/cancel/ack JSON),
    /// deposited for a trusted-circle member who is offline
    /// now; fetched + handled on their next online, kept
    /// seeded by the storage keeper until ack/alert expiry.
    /// See `crate::sos_mailbox`.
    SosFrame,
    /// Story frame deposit (story poll owns ingest; the
    /// generic mailbox fetch only logs it).
    StoryFrame,
    /// Actual 1:1 media bytes: length-prefixed
    /// `media_mailbox::MediaMailboxHeader` + raw file,
    /// streamed. Legacy `MediaPointer` still parses.
    MediaBytes,
    /// Signed key-rotation gossip frame (statement for a
    /// fellow group member), deposited for a member who is
    /// offline now; fetched + handled on their next online
    /// through the exact live gossip gates, kept seeded by
    /// the storage keeper until ack/statement expiry. See
    /// `crate::key_rotation`.
    KeyRotationGossipFrame,
    /// Group/channel leave frame, deposited for a member
    /// or admin who is offline now; fetched + handled on
    /// their next online through the exact live leave
    /// gates, kept seeded until ack/expiry. See
    /// `crate::group_leave`.
    LeaveFrame,
    /// Sealed 1:1 call-signalling frame (offer/answer,
    /// `AESS01` ratchet frame bytes), deposited when the
    /// direct dial and the volunteer relay both fail to
    /// reach the peer (backgrounded / hard CGNAT). Short
    /// TTL (ring window); fetched + handled through the
    /// exact live signalling gates (hybrid signature,
    /// replay, accepted-contact ring check), so a deposit
    /// can never ring anyone the live copy could not.
    CallSignalFrame,
}

impl MailboxPayloadKind {
    fn to_byte(self) -> u8 {
        match self {
            Self::Envelope => 1,
            Self::MediaPointer => 2,
            Self::SosFrame => 3,
            Self::StoryFrame => 4,
            Self::MediaBytes => 5,
            Self::KeyRotationGossipFrame => 6,
            Self::LeaveFrame => 7,
            Self::CallSignalFrame => 8,
        }
    }
    fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::Envelope),
            2 => Ok(Self::MediaPointer),
            3 => Ok(Self::SosFrame),
            4 => Ok(Self::StoryFrame),
            5 => Ok(Self::MediaBytes),
            6 => Ok(Self::KeyRotationGossipFrame),
            7 => Ok(Self::LeaveFrame),
            8 => Ok(Self::CallSignalFrame),
            other => Err(invalid(format!("unknown mailbox payload kind {other}"))),
        }
    }
}

/// Unsealed manifest: fetch/verify instructions for chunks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxManifest {
    /// Message this deposit carries (dedupe + ack key).
    pub message_id: Uuid,
    /// Payload kind.
    pub kind: MailboxPayloadKind,
    /// Manifest slot occupied.
    pub slot: u8,
    /// When (last) sealed, Unix millis.
    pub created_millis: u64,
    /// When the deposit stops being valid, Unix millis.
    pub expires_millis: u64,
    /// Chunk records holding the sealed payload (`u32`).
    pub chunk_count: u32,
    /// Total sealed length across segments.
    pub sealed_len: u64,
    /// BLAKE3 of the concatenated sealed segment bytes.
    pub sealed_hash: [u8; 32],
    /// Plaintext payload length.
    pub payload_len: u64,
    /// Chained segment manifests; 0 = legacy single-seal.
    pub segment_count: u32,
    /// slice9 residual: media kind (`file`/`image`/…,
    /// exactly [`crate::media_mailbox::MEDIA_MAILBOX_KINDS`])
    /// declared by a direct `MediaBytes` deposit so the
    /// recipient can skip downloading a held file before
    /// Accept. `None` on every non-media deposit and on
    /// legacy manifests sealed before this field existed
    /// (serde default + zero extension tail); those keep
    /// the download-once-then-park ingest path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_kind: Option<String>,
}

/// One link of the chained manifest: covers
/// [`SEGMENT_CHUNKS`] chunk records, sealed in its own
/// derived BEP 44 slot, pointing at the next segment.
/// Verified link-by-link against the root on fetch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxSegmentManifest {
    /// Message this segment belongs to.
    pub message_id: Uuid,
    /// Segment index in the chain (`u32`).
    pub segment_index: u32,
    /// First chunk index covered.
    pub start_chunk: u32,
    /// Chunk records covered (≤ [`SEGMENT_CHUNKS`]).
    pub chunk_count: u32,
    /// Plaintext bytes covered.
    pub payload_len: u64,
    /// Sealed bytes covered (payload + AEAD overhead).
    pub sealed_len: u64,
    /// BLAKE3 of this segment's sealed bytes.
    pub sealed_hash: [u8; 32],
    /// Next segment, `None` on the last link.
    pub next_segment: Option<u32>,
    /// Expiry (matches the root manifest).
    pub expires_millis: u64,
}

impl MailboxSegmentManifest {
    /// Shape the root demands at `segment_index` (hash
    /// filled by the sealer). `None` out of range / legacy.
    #[must_use]
    pub fn expected(root: &MailboxManifest, segment_index: u32) -> Option<Self> {
        // A crafted/deserialized root must never panic here
        // (chunk-count underflow) or yield a zero-length
        // link: only a geometrically exact root has links.
        if root.segment_count == 0
            || segment_index >= root.segment_count
            || !root.is_structurally_valid()
        {
            return None;
        }
        let start_chunk = segment_index.checked_mul(SEGMENT_CHUNKS)?;
        let chunk_count = SEGMENT_CHUNKS.min(root.chunk_count.checked_sub(start_chunk)?);
        let start_byte = u64::from(segment_index) * SEGMENT_PLAINTEXT_BYTES as u64;
        let payload_len = root
            .payload_len
            .saturating_sub(start_byte)
            .min(SEGMENT_PLAINTEXT_BYTES as u64);
        if chunk_count == 0 || payload_len == 0 {
            return None;
        }
        Some(Self {
            message_id: root.message_id,
            segment_index,
            start_chunk,
            chunk_count,
            payload_len,
            sealed_len: payload_len + AEAD_OVERHEAD as u64,
            sealed_hash: [0u8; 32],
            next_segment: segment_index
                .checked_add(1)
                .filter(|next| *next < root.segment_count),
            expires_millis: root.expires_millis,
        })
    }

    /// Whether this link exactly matches the root's shape
    /// (hash itself verified against fetched bytes).
    #[must_use]
    pub fn matches_root(&self, root: &MailboxManifest) -> bool {
        Self::expected(root, self.segment_index).is_some_and(|expected| {
            self.message_id == expected.message_id
                && self.start_chunk == expected.start_chunk
                && self.chunk_count == expected.chunk_count
                && self.payload_len == expected.payload_len
                && self.sealed_len == expected.sealed_len
                && self.next_segment == expected.next_segment
                && self.expires_millis == expected.expires_millis
        })
    }
}

/// Chunks needed for `sealed_len` sealed bytes.
#[must_use]
pub fn mailbox_chunk_count(sealed_len: u64) -> u64 {
    sealed_len.div_ceil(MAX_RECORD_VALUE_BYTES as u64).max(1)
}

/// Segments needed for `payload_len` plaintext bytes.
#[must_use]
pub fn mailbox_segment_count(payload_len: u64) -> u64 {
    payload_len.div_ceil(SEGMENT_PLAINTEXT_BYTES as u64).max(1)
}

impl MailboxManifest {
    /// Whether live at `now_millis`.
    #[must_use]
    pub fn is_live(&self, now_millis: u64) -> bool {
        self.expires_millis > now_millis
            && self.created_millis <= now_millis.saturating_add(MAILBOX_MAX_SKEW_MILLIS)
    }

    /// Whether chained segment manifests cover this deposit.
    #[must_use]
    pub fn is_chained(&self) -> bool {
        self.segment_count > 0
    }

    /// Geometry cross-check: chunk/segment counts exactly
    /// covering the lengths. No size cap — a `u32::MAX`
    /// chunk manifest is structurally valid; fetching is
    /// bounded by records actually present, and allocation
    /// never follows the claimed length alone.
    #[must_use]
    pub fn is_structurally_valid(&self) -> bool {
        // Slot and lifetime are geometry too: a manifest
        // claiming a slot that does not exist, or a TTL past
        // the promised maximum (replayable long after the
        // recipient's dedupe retention), is not a deposit
        // this build ever seals and must not be fetched.
        // slice9 residual: a declared media kind is only
        // meaningful on a direct media deposit and only
        // with an exact allowlisted value; anything else
        // is not a manifest this build seals.
        if self.media_kind.as_deref().is_some_and(|media_kind| {
            self.kind != MailboxPayloadKind::MediaBytes
                || !crate::media_mailbox::MEDIA_MAILBOX_KINDS.contains(&media_kind)
        }) {
            return false;
        }
        if self.message_id.is_nil()
            || self.payload_len == 0
            || self.chunk_count == 0
            || self.slot >= MANIFEST_SLOTS
            || u64::from(self.chunk_count) != mailbox_chunk_count(self.sealed_len)
            || self.expires_millis <= self.created_millis
            || self.expires_millis - self.created_millis > MAX_MAILBOX_TTL_MILLIS
        {
            return false;
        }
        if self.segment_count == 0 {
            self.payload_len <= LEGACY_MAX_PAYLOAD_BYTES as u64
                && self.sealed_len == self.payload_len + AEAD_OVERHEAD as u64
        } else {
            u64::from(self.segment_count) == mailbox_segment_count(self.payload_len)
                && self.sealed_len
                    == self.payload_len + AEAD_OVERHEAD as u64 * u64::from(self.segment_count)
        }
    }
}

/// Sealed deposit ready to publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedPayload {
    /// Root manifest describing the deposit.
    pub manifest: MailboxManifest,
    /// Sealed bytes in BEP 44-sized values, index order.
    pub chunks: Vec<Vec<u8>>,
    /// Sealed segment manifests in chain order (empty for
    /// legacy single-seal deposits).
    pub segments: Vec<SealedSegment>,
}

/// One sealed segment manifest ready to publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedSegment {
    /// Segment index (`u32`).
    pub index: u32,
    /// Sealed segment-manifest value for its derived slot.
    pub value: Vec<u8>,
    /// The segment manifest inside the sealed value.
    pub manifest: MailboxSegmentManifest,
}

/// Alias matching the app/other-module naming.
pub type SealedMailboxPayload = SealedPayload;

/// Which record a receipt line describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxRecordRole {
    /// Manifest slot record (published last).
    Manifest,
    /// Chunk record by `u32` index.
    Chunk(u32),
    /// Chained segment manifest by `u32` index.
    Segment(u32),
    /// Ack tombstone in the manifest slot.
    Tombstone,
}

/// One published record's honest storage outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxRecordReceipt {
    /// Which record this is.
    pub role: MailboxRecordRole,
    /// DHT target published under.
    pub target: [u8; 20],
    /// Nodes acknowledging storage; 0 = reached nobody, retry.
    pub stored_at: u32,
}

/// Aggregate receipt for a deposit publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxPublishReceipt {
    /// Records attempted (chunks + segments + root when
    /// gated in); covers every record published.
    pub items: u64,
    /// Weakest `stored_at`; deposit counts only when ≥1.
    pub min_stored_at: u32,
    /// Retained per-record outcomes for the storage-health
    /// book (bounded subset; weakest always retained).
    pub records: Vec<MailboxRecordReceipt>,
    /// Whether `records` is a subset of all items.
    pub records_truncated: bool,
}

/// Aggregates publish outcomes without retaining every
/// record receipt for a huge chained deposit.
#[derive(Default)]
struct ReceiptBuilder {
    items: u64,
    min_stored_at: u32,
    records: Vec<MailboxRecordReceipt>,
    weakest: Option<MailboxRecordReceipt>,
}

impl ReceiptBuilder {
    fn new() -> Self {
        Self {
            min_stored_at: u32::MAX,
            ..Self::default()
        }
    }
    fn add(&mut self, record: MailboxRecordReceipt) {
        self.items += 1;
        self.min_stored_at = self.min_stored_at.min(record.stored_at);
        if self
            .weakest
            .is_none_or(|weakest| record.stored_at < weakest.stored_at)
        {
            self.weakest = Some(record);
        }
        let retain = !matches!(record.role, MailboxRecordRole::Chunk(_)) || record.stored_at < 3;
        if retain && self.records.len() < RETAINED_RECORD_RECEIPTS {
            self.records.push(record);
        }
    }
    /// Fold a parallel phase's builder into this one
    /// (chunks and segment manifests publish concurrently
    /// into separate builders, then merge). Aggregate
    /// items/min/weakest stay exact; retained records
    /// stay capped.
    fn absorb(&mut self, other: ReceiptBuilder) {
        self.items += other.items;
        if other.items > 0 {
            self.min_stored_at = self.min_stored_at.min(other.min_stored_at);
        }
        if let Some(weakest) = other.weakest
            && self
                .weakest
                .is_none_or(|current| weakest.stored_at < current.stored_at)
        {
            self.weakest = Some(weakest);
        }
        for record in other.records {
            if self.records.len() < RETAINED_RECORD_RECEIPTS {
                self.records.push(record);
            }
        }
    }
    fn finish(mut self) -> MailboxPublishReceipt {
        if let Some(weakest) = self.weakest.take()
            && !self
                .records
                .iter()
                .any(|r| r.role == weakest.role && r.target == weakest.target)
        {
            self.records.push(weakest);
        }
        MailboxPublishReceipt {
            items: self.items,
            min_stored_at: if self.items == 0 {
                0
            } else {
                self.min_stored_at
            },
            records_truncated: self.items > self.records.len() as u64,
            records: self.records,
        }
    }
}

/// State of one manifest slot as read by either side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestSlotState {
    /// DHT answered: no record in this slot/epoch.
    Empty,
    /// Live, verified manifest.
    Manifest(MailboxManifest),
    /// Recipient's ack tombstone.
    Tombstone {
        /// Message acknowledged.
        message_id: Uuid,
    },
    /// Manifest past expiry / beyond skew guard.
    Expired {
        /// Message the stale manifest named.
        message_id: Uuid,
    },
    /// Bytes present but failed unsealing/validation.
    Invalid,
    /// No answer in time; says nothing about the slot.
    TimedOut,
}

/// One unacked deposit the sender keeps auto-seeding.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxOutboxEntry {
    /// Recipient peer id.
    pub to_peer: String,
    /// Message deposited.
    pub message_id: Uuid,
    /// Manifest slot occupied.
    pub slot: u8,
    /// Epoch last published under.
    pub epoch: u64,
    /// Last BEP 44 seq used.
    pub last_seq: i64,
    /// When last published (0 = never stored anywhere).
    pub last_published_millis: u64,
    /// When the deposit expires unacked.
    pub expires_millis: u64,
    /// Plaintext payload for re-seal/republish (local only).
    pub payload: Vec<u8>,
    /// Payload kind.
    pub kind: MailboxPayloadKind,
    /// Media deposit source (local path + header only,
    /// never bytes). `serde(default)` for old outboxes.
    #[serde(default)]
    pub media: Option<crate::media_mailbox::MailboxMediaSource>,
    /// BLAKE3 hex tag of the session handshake hash this
    /// deposit was sealed under. A later handshake replaces
    /// the session (and the slot keys); an entry whose tag
    /// no longer matches the current session is stale and
    /// must be re-deposited, never treated as live mail.
    #[serde(default)]
    pub session_hash: Option<String>,
}

impl std::fmt::Debug for MailboxOutboxEntry {
    /// Redacted: `payload` is plaintext user content
    /// (envelope/SOS JSON) and must never reach a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailboxOutboxEntry")
            .field("to_peer", &self.to_peer)
            .field("message_id", &self.message_id)
            .field("slot", &self.slot)
            .field("epoch", &self.epoch)
            .field("last_seq", &self.last_seq)
            .field("last_published_millis", &self.last_published_millis)
            .field("expires_millis", &self.expires_millis)
            .field(
                "payload",
                &format_args!("[{} bytes redacted]", self.payload.len()),
            )
            .field("kind", &self.kind)
            .field("media", &self.media)
            .field("session_hash", &self.session_hash)
            .finish()
    }
}

impl MailboxOutboxEntry {
    /// Whether expired unacked.
    #[must_use]
    pub fn is_expired(&self, now_millis: u64) -> bool {
        self.expires_millis <= now_millis
    }
    /// Republish due: never stored, interval passed, or
    /// epoch rolled over.
    #[must_use]
    pub fn republish_due(&self, now_millis: u64) -> bool {
        !self.is_expired(now_millis)
            && (self.last_published_millis == 0
                // A future publish stamp (clock rollback)
                // says nothing about record age; the copies
                // may already have churned out.
                || self.last_published_millis
                    > now_millis.saturating_add(MAILBOX_MAX_SKEW_MILLIS)
                || now_millis.saturating_sub(self.last_published_millis)
                    >= MAILBOX_REPUBLISH_INTERVAL_MILLIS
                || self.epoch != mailbox_epoch(now_millis))
    }
}

/// Sender book of unacked deposits (persisted encrypted).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxOutboxBook {
    /// Unacked deposits, oldest first.
    pub entries: Vec<MailboxOutboxEntry>,
}

impl MailboxOutboxBook {
    /// Whether `message_id` already has a deposit.
    #[must_use]
    pub fn contains(&self, message_id: Uuid) -> bool {
        self.entries.iter().any(|e| e.message_id == message_id)
    }
    /// First slot free for `peer_id`, or `None` if all busy.
    #[must_use]
    pub fn free_slot(&self, peer_id: &str) -> Option<u8> {
        self.free_slot_at(peer_id, 0)
    }
    /// [`Self::free_slot`] treating expired entries as
    /// free: an expired unacked deposit can never be
    /// fetched again, but it held its slot until the
    /// housekeeping round retired it, so a fresh deposit
    /// reported "slots full" behind dead entries. The
    /// expired entry itself stays in the book for
    /// housekeeping to retire (failed marking, seed/health
    /// cleanup); `upsert` supersedes it when the new
    /// deposit registers in the same slot.
    #[must_use]
    pub fn free_slot_at(&self, peer_id: &str, now_millis: u64) -> Option<u8> {
        (0..MANIFEST_SLOTS).find(|slot| {
            !self
                .entries
                .iter()
                .any(|e| e.to_peer == peer_id && e.slot == *slot && !e.is_expired(now_millis))
        })
    }
    /// Insert or replace by message id. One manifest slot
    /// holds one deposit: an entry taking a peer+slot
    /// another entry still claims supersedes it, instead
    /// of both keeper-seeding over each other until expiry.
    pub fn upsert(&mut self, entry: MailboxOutboxEntry) {
        self.entries.retain(|e| {
            e.message_id == entry.message_id || e.to_peer != entry.to_peer || e.slot != entry.slot
        });
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.message_id == entry.message_id)
        {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
    }
    /// Drop by message id (acked/expired).
    pub fn remove(&mut self, message_id: Uuid) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.message_id != message_id);
        self.entries.len() != before
    }
}

/// One ingested mailbox message (dedupe record).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxInboxEntry {
    /// Ingested message id.
    pub message_id: Uuid,
    /// When ingested, Unix millis.
    pub received_millis: u64,
}

/// Recipient dedupe book: ingest once, re-ack every sighting.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxInboxBook {
    /// Ingested ids, oldest first.
    pub entries: Vec<MailboxInboxEntry>,
}

impl MailboxInboxBook {
    /// Whether already ingested.
    #[must_use]
    pub fn contains(&self, message_id: Uuid) -> bool {
        self.entries.iter().any(|e| e.message_id == message_id)
    }
    /// Remember an ingested message (capped, oldest evicted).
    pub fn record(&mut self, message_id: Uuid, now_millis: u64) {
        if self.contains(message_id) {
            return;
        }
        self.entries.push(MailboxInboxEntry {
            message_id,
            received_millis: now_millis,
        });
        if self.entries.len() > MAX_INBOX_ENTRIES {
            let excess = self.entries.len() - MAX_INBOX_ENTRIES;
            self.entries.drain(..excess);
        }
    }
    /// Forget ids older than [`INBOX_RETENTION_MILLIS`].
    pub fn prune(&mut self, now_millis: u64) {
        self.entries
            .retain(|e| now_millis.saturating_sub(e.received_millis) < INBOX_RETENTION_MILLIS);
    }
}

/// Epoch index for `now_millis`.
#[must_use]
pub fn mailbox_epoch(now_millis: u64) -> u64 {
    now_millis / MAILBOX_EPOCH_MILLIS
}

fn check_parties(sender: &str, recipient: &str) -> Result<()> {
    if sender.is_empty() || recipient.is_empty() || sender == recipient {
        return Err(invalid("mailbox sender and recipient must differ"));
    }
    Ok(())
}

fn check_slot(slot: u8) -> Result<()> {
    if slot >= MANIFEST_SLOTS {
        return Err(invalid(format!(
            "mailbox slot {slot} out of range 0..{MANIFEST_SLOTS}"
        )));
    }
    Ok(())
}

fn key_material(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    epoch: u64,
    slot: u8,
    extra: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut material = Zeroizing::new(Vec::with_capacity(32 + sender.len() + recipient.len() + 32));
    material.extend_from_slice(secret);
    for party in [sender, recipient] {
        material.extend_from_slice(&u32::try_from(party.len()).unwrap_or(u32::MAX).to_be_bytes());
        material.extend_from_slice(party.as_bytes());
    }
    material.extend_from_slice(&epoch.to_be_bytes());
    material.push(slot);
    material.extend_from_slice(extra);
    material
}

fn derive(
    context: &str,
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    epoch: u64,
    slot: u8,
    extra: &[u8],
) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(
        context,
        &key_material(secret, sender, recipient, epoch, slot, extra),
    ))
}

pub(crate) fn manifest_signing_seed(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    epoch: u64,
    slot: u8,
) -> Zeroizing<[u8; 32]> {
    derive(
        "aether dht mailbox manifest signing v1",
        secret,
        sender,
        recipient,
        epoch,
        slot,
        &[],
    )
}

fn manifest_aead_key(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    epoch: u64,
    slot: u8,
) -> Zeroizing<[u8; 32]> {
    derive(
        "aether dht mailbox manifest seal v1",
        secret,
        sender,
        recipient,
        epoch,
        slot,
        &[],
    )
}

fn manifest_aad(sender: &str, recipient: &str, epoch: u64, slot: u8) -> Vec<u8> {
    let mut aad = b"aether dht mailbox manifest v1".to_vec();
    aad.extend_from_slice(sender.as_bytes());
    aad.push(0);
    aad.extend_from_slice(recipient.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.push(slot);
    aad
}

fn payload_aead_key(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    message_id: Uuid,
) -> Zeroizing<[u8; 32]> {
    // Epoch/slot excluded: message-bound, so republication in
    // a later epoch/slot unseals with the same key.
    derive(
        "aether dht mailbox payload seal v1",
        secret,
        sender,
        recipient,
        0,
        0,
        message_id.as_bytes(),
    )
}

fn payload_aad(
    sender: &str,
    recipient: &str,
    message_id: Uuid,
    kind: MailboxPayloadKind,
) -> Vec<u8> {
    let mut aad = b"aether dht mailbox payload v1".to_vec();
    aad.extend_from_slice(sender.as_bytes());
    aad.push(0);
    aad.extend_from_slice(recipient.as_bytes());
    aad.extend_from_slice(message_id.as_bytes());
    aad.push(kind.to_byte());
    aad
}

fn chunk_signing_seed(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    message_id: Uuid,
    index: u32,
) -> Zeroizing<[u8; 32]> {
    let mut extra = message_id.as_bytes().to_vec();
    // Indexes fitting u16 keep the legacy derivation, so
    // deposits at/under the old cap stay fetchable by older
    // builds; larger indexes use a distinct u32 domain and
    // never wrap onto a legacy slot.
    if let Ok(legacy) = u16::try_from(index) {
        extra.extend_from_slice(&legacy.to_be_bytes());
        derive(
            "aether dht mailbox chunk signing v1",
            secret,
            sender,
            recipient,
            0,
            0,
            &extra,
        )
    } else {
        extra.extend_from_slice(&index.to_be_bytes());
        derive(
            "aether dht mailbox chunk signing u32 v2",
            secret,
            sender,
            recipient,
            0,
            0,
            &extra,
        )
    }
}

/// Signing seed for a chained segment manifest slot.
fn segment_signing_seed(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    message_id: Uuid,
    segment_index: u32,
) -> Zeroizing<[u8; 32]> {
    let mut extra = message_id.as_bytes().to_vec();
    extra.extend_from_slice(&segment_index.to_be_bytes());
    derive(
        "aether dht mailbox segment signing v2",
        secret,
        sender,
        recipient,
        0,
        0,
        &extra,
    )
}

/// AEAD key sealing one segment's plaintext (index-bound,
/// so a segment replayed at another chain position fails).
fn segment_payload_key(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    message_id: Uuid,
    segment_index: u32,
) -> Zeroizing<[u8; 32]> {
    let mut extra = message_id.as_bytes().to_vec();
    extra.extend_from_slice(&segment_index.to_be_bytes());
    derive(
        "aether dht mailbox segment payload seal v2",
        secret,
        sender,
        recipient,
        0,
        0,
        &extra,
    )
}

fn segment_payload_aad(
    sender: &str,
    recipient: &str,
    message_id: Uuid,
    kind: MailboxPayloadKind,
    segment_index: u32,
) -> Vec<u8> {
    let mut aad = payload_aad(sender, recipient, message_id, kind);
    aad.extend_from_slice(b" segment ");
    aad.extend_from_slice(&segment_index.to_be_bytes());
    aad
}

/// AEAD key sealing a segment manifest record.
fn segment_manifest_key(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    message_id: Uuid,
    segment_index: u32,
) -> Zeroizing<[u8; 32]> {
    let mut extra = message_id.as_bytes().to_vec();
    extra.extend_from_slice(&segment_index.to_be_bytes());
    derive(
        "aether dht mailbox segment manifest seal v2",
        secret,
        sender,
        recipient,
        0,
        0,
        &extra,
    )
}

fn segment_manifest_aad(
    sender: &str,
    recipient: &str,
    message_id: Uuid,
    segment_index: u32,
) -> Vec<u8> {
    let mut aad = b"aether dht mailbox segment manifest v2".to_vec();
    aad.extend_from_slice(sender.as_bytes());
    aad.push(0);
    aad.extend_from_slice(recipient.as_bytes());
    aad.extend_from_slice(message_id.as_bytes());
    aad.extend_from_slice(&segment_index.to_be_bytes());
    aad
}

/// Seal a payload into a publishable deposit. `epoch` is for
/// call-site symmetry; the seal is epoch-independent. No
/// size cap: payloads past the legacy 64 KiB shape chain
/// segment manifests with `u32` chunk/segment indexes.
/// In-memory convenience; [`publish_payload_streaming`]
/// deposits without holding the payload whole.
///
/// # Errors
/// Empty payload, bad slot/parties, TTL out of range, or
/// payload past the `u32` chunk-index wire bound.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn seal_payload(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    slot: u8,
    epoch: u64,
    message_id: Uuid,
    kind: MailboxPayloadKind,
    payload: &[u8],
    now_millis: u64,
    ttl_millis: u64,
    media_kind: Option<&str>,
) -> Result<SealedPayload> {
    check_parties(sender, recipient)?;
    check_slot(slot)?;
    if message_id.is_nil() {
        return Err(invalid("mailbox message id is nil"));
    }
    if payload.is_empty() {
        return Err(invalid("mailbox payload must not be empty"));
    }
    if ttl_millis == 0 || ttl_millis > MAX_MAILBOX_TTL_MILLIS {
        return Err(invalid("mailbox TTL out of range"));
    }
    // slice9 residual: same media-kind shape the manifest
    // validity check enforces, refused at seal time so a
    // caller bug never deposits an unreadable manifest.
    if media_kind.is_some_and(|media_kind| {
        kind != MailboxPayloadKind::MediaBytes
            || !crate::media_mailbox::MEDIA_MAILBOX_KINDS.contains(&media_kind)
    }) {
        return Err(invalid("mailbox media kind out of shape"));
    }
    let _ = epoch;
    let expires_millis = now_millis.saturating_add(ttl_millis);
    if payload.len() <= LEGACY_MAX_PAYLOAD_BYTES {
        // Legacy single-seal shape older builds fetch.
        let key = payload_aead_key(secret, sender, recipient, message_id);
        let sealed = encrypt(
            &key,
            payload,
            &payload_aad(sender, recipient, message_id, kind),
        )
        .map_err(|e| MailboxError::Crypto(e.to_string()))?;
        let chunks: Vec<Vec<u8>> = sealed
            .chunks(MAX_RECORD_VALUE_BYTES)
            .map(<[u8]>::to_vec)
            .collect();
        return Ok(SealedPayload {
            manifest: MailboxManifest {
                message_id,
                kind,
                slot,
                created_millis: now_millis,
                expires_millis,
                chunk_count: u32::try_from(chunks.len())
                    .map_err(|_| invalid("mailbox chunk count overflow"))?,
                sealed_len: sealed.len() as u64,
                sealed_hash: *blake3::hash(&sealed).as_bytes(),
                payload_len: payload.len() as u64,
                segment_count: 0,
                media_kind: media_kind.map(str::to_string),
            },
            chunks,
            segments: Vec::new(),
        });
    }
    // Chained shape: segment-wise seals + segment manifests.
    let segment_count = u32::try_from(mailbox_segment_count(payload.len() as u64))
        .map_err(|_| invalid("mailbox segment count overflow"))?;
    let mut manifest = MailboxManifest {
        message_id,
        kind,
        slot,
        created_millis: now_millis,
        expires_millis,
        chunk_count: 0,
        sealed_len: 0,
        sealed_hash: [0u8; 32],
        payload_len: payload.len() as u64,
        segment_count,
        media_kind: media_kind.map(str::to_string),
    };
    let mut chunks = Vec::new();
    let mut segments = Vec::with_capacity(segment_count as usize);
    let mut sealed_hasher = blake3::Hasher::new();
    for segment_index in 0..segment_count {
        let start = segment_index as usize * SEGMENT_PLAINTEXT_BYTES;
        let end = (start + SEGMENT_PLAINTEXT_BYTES).min(payload.len());
        let (sealed_segment, segment) = seal_segment(
            secret,
            sender,
            recipient,
            &manifest,
            segment_index,
            &payload[start..end],
        )?;
        sealed_hasher.update(&sealed_segment);
        manifest.sealed_len += sealed_segment.len() as u64;
        chunks.extend(
            sealed_segment
                .chunks(MAX_RECORD_VALUE_BYTES)
                .map(<[u8]>::to_vec),
        );
        segments.push(segment);
    }
    manifest.chunk_count =
        u32::try_from(chunks.len()).map_err(|_| invalid("mailbox chunk count overflow"))?;
    manifest.sealed_hash = *sealed_hasher.finalize().as_bytes();
    Ok(SealedPayload {
        manifest,
        chunks,
        segments,
    })
}

/// Seal one segment's plaintext and its chained manifest
/// record. Returns the sealed segment bytes (to split into
/// chunk records) and the sealed segment manifest. The
/// root's `chunk_count`/`sealed_len`/`sealed_hash` may
/// still be under construction; segment shape derives
/// from `payload_len`/`segment_count` only.
///
/// # Errors
/// Segment plaintext oversized or crypto failure.
fn seal_segment(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    root: &MailboxManifest,
    segment_index: u32,
    plaintext: &[u8],
) -> Result<(Vec<u8>, SealedSegment)> {
    if plaintext.len() > SEGMENT_PLAINTEXT_BYTES {
        return Err(invalid("mailbox segment plaintext oversized"));
    }
    // Expected shape needs a root whose chunk_count already
    // covers this segment; during streaming/sealing the
    // final total is not known yet, so derive the shape
    // from payload_len/segment_count directly.
    let start_chunk = segment_index
        .checked_mul(SEGMENT_CHUNKS)
        .ok_or_else(|| invalid("mailbox segment index overflow"))?;
    let sealed = encrypt(
        &segment_payload_key(secret, sender, recipient, root.message_id, segment_index),
        plaintext,
        &segment_payload_aad(sender, recipient, root.message_id, root.kind, segment_index),
    )
    .map_err(|e| MailboxError::Crypto(e.to_string()))?;
    let segment = MailboxSegmentManifest {
        message_id: root.message_id,
        segment_index,
        start_chunk,
        chunk_count: u32::try_from(mailbox_chunk_count(sealed.len() as u64))
            .map_err(|_| invalid("mailbox segment chunk overflow"))?,
        payload_len: plaintext.len() as u64,
        sealed_len: sealed.len() as u64,
        sealed_hash: *blake3::hash(&sealed).as_bytes(),
        next_segment: (segment_index + 1 < root.segment_count).then_some(segment_index + 1),
        expires_millis: root.expires_millis,
    };
    let value = seal_segment_manifest_value(secret, sender, recipient, &segment)?;
    Ok((
        sealed,
        SealedSegment {
            index: segment_index,
            value,
            manifest: segment,
        },
    ))
}

fn encode_slot_plaintext(
    state: u8,
    manifest: Option<&MailboxManifest>,
    message_id: Uuid,
) -> Vec<u8> {
    let mut out = vec![0u8; SLOT_PLAINTEXT_BYTES];
    out[..6].copy_from_slice(MAGIC);
    // Chained roots use the v2 layout (u32/u64 fields in
    // the old padding); legacy manifests and tombstones
    // keep the v1 layout older builds read. Both are the
    // same padded fixed size.
    out[6] = match manifest {
        Some(manifest) if manifest.is_chained() => VERSION_CHAINED,
        _ => VERSION,
    };
    out[7] = state;
    out[8..24].copy_from_slice(message_id.as_bytes());
    if let Some(manifest) = manifest {
        out[24] = manifest.kind.to_byte();
        out[25] = manifest.slot;
        out[26..34].copy_from_slice(&manifest.created_millis.to_be_bytes());
        out[34..42].copy_from_slice(&manifest.expires_millis.to_be_bytes());
        if manifest.is_chained() {
            out[42..46].copy_from_slice(&manifest.chunk_count.to_be_bytes());
            out[46..54].copy_from_slice(&manifest.sealed_len.to_be_bytes());
            out[54..62].copy_from_slice(&manifest.payload_len.to_be_bytes());
            out[62..66].copy_from_slice(&manifest.segment_count.to_be_bytes());
            out[66..98].copy_from_slice(&manifest.sealed_hash);
        } else {
            let chunk_count = u16::try_from(manifest.chunk_count).unwrap_or(u16::MAX);
            let sealed_len = u32::try_from(manifest.sealed_len).unwrap_or(u32::MAX);
            out[42..44].copy_from_slice(&chunk_count.to_be_bytes());
            out[44..48].copy_from_slice(&sealed_len.to_be_bytes());
            out[48..80].copy_from_slice(&manifest.sealed_hash);
        }
        // slice9 residual: media-kind extension in the
        // common zero tail (see MEDIA_KIND_EXTENSION_OFFSET).
        // Validity (allowlist, MediaBytes-only) is enforced
        // by is_structurally_valid on both seal and decode;
        // an overlong/invalid kind simply does not encode,
        // and decode then yields None (legacy behaviour)
        // rather than a manifest no peer can parse.
        if let Some(media_kind) = manifest.media_kind.as_deref()
            && manifest.kind == MailboxPayloadKind::MediaBytes
            && crate::media_mailbox::MEDIA_MAILBOX_KINDS.contains(&media_kind)
        {
            out[MEDIA_KIND_EXTENSION_OFFSET] = u8::try_from(media_kind.len()).unwrap_or(0);
            out[MEDIA_KIND_EXTENSION_OFFSET + 1
                ..MEDIA_KIND_EXTENSION_OFFSET + 1 + media_kind.len()]
                .copy_from_slice(media_kind.as_bytes());
        }
    }
    out
}

fn seal_slot_value(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    epoch: u64,
    slot: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let key = manifest_aead_key(secret, sender, recipient, epoch, slot);
    encrypt(
        &key,
        plaintext,
        &manifest_aad(sender, recipient, epoch, slot),
    )
    .map_err(|e| MailboxError::Crypto(e.to_string()))
}

fn manifest_slot_value(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    epoch: u64,
    manifest: &MailboxManifest,
) -> Result<Vec<u8>> {
    seal_slot_value(
        secret,
        sender,
        recipient,
        epoch,
        manifest.slot,
        &encode_slot_plaintext(STATE_MANIFEST, Some(manifest), manifest.message_id),
    )
}

fn tombstone_slot_value(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    epoch: u64,
    slot: u8,
    message_id: Uuid,
) -> Result<Vec<u8>> {
    seal_slot_value(
        secret,
        sender,
        recipient,
        epoch,
        slot,
        &encode_slot_plaintext(STATE_TOMBSTONE, None, message_id),
    )
}

#[allow(clippy::too_many_lines)]
fn decode_slot_plaintext(bytes: &[u8], expected_slot: u8) -> Result<ManifestSlotState> {
    if bytes.len() != SLOT_PLAINTEXT_BYTES
        || &bytes[..6] != MAGIC
        || !matches!(bytes[6], VERSION | VERSION_CHAINED)
    {
        return Err(invalid("bad mailbox slot magic/version/length"));
    }
    let version = bytes[6];
    let mut id_bytes = [0u8; 16];
    id_bytes.copy_from_slice(&bytes[8..24]);
    let message_id = Uuid::from_bytes(id_bytes);
    // Padding is part of the format, not a covert channel:
    // every byte the encoder leaves zero must read zero,
    // so one logical slot state has exactly one plaintext.
    let padding_zero = |from: usize| bytes[from..].iter().all(|byte| *byte == 0);
    match bytes[7] {
        STATE_TOMBSTONE => {
            if version != VERSION || message_id.is_nil() || !padding_zero(24) {
                return Err(invalid("mailbox tombstone layout inconsistent"));
            }
            Ok(ManifestSlotState::Tombstone { message_id })
        }
        STATE_MANIFEST => {
            let kind = MailboxPayloadKind::from_byte(bytes[24])?;
            if bytes[25] != expected_slot {
                return Err(invalid("mailbox manifest slot mismatch"));
            }
            let read_u64 = |range: std::ops::Range<usize>| {
                let mut buf = [0u8; 8];
                buf.copy_from_slice(&bytes[range]);
                u64::from_be_bytes(buf)
            };
            let read_u32 = |range: std::ops::Range<usize>| {
                let mut buf = [0u8; 4];
                buf.copy_from_slice(&bytes[range]);
                u32::from_be_bytes(buf)
            };
            // slice9 residual: media-kind extension in the
            // common tail. All-zero (every legacy manifest)
            // is None; a present kind must be exact-length
            // UTF-8 with zero padding after it, and the
            // allowlist/MediaBytes shape is enforced by
            // is_structurally_valid below.
            let media_kind_len = usize::from(bytes[MEDIA_KIND_EXTENSION_OFFSET]);
            let media_kind = if media_kind_len == 0 {
                if !padding_zero(MEDIA_KIND_EXTENSION_OFFSET + 1) {
                    return Err(invalid("mailbox manifest geometry inconsistent"));
                }
                None
            } else {
                let end = MEDIA_KIND_EXTENSION_OFFSET + 1 + media_kind_len;
                if end > SLOT_PLAINTEXT_BYTES || !padding_zero(end) {
                    return Err(invalid("mailbox manifest geometry inconsistent"));
                }
                Some(
                    std::str::from_utf8(&bytes[MEDIA_KIND_EXTENSION_OFFSET + 1..end])
                        .map_err(|_| invalid("mailbox manifest media kind not utf8"))?
                        .to_string(),
                )
            };
            let manifest = if version == VERSION_CHAINED {
                let mut sealed_hash = [0u8; 32];
                sealed_hash.copy_from_slice(&bytes[66..98]);
                MailboxManifest {
                    message_id,
                    kind,
                    slot: expected_slot,
                    created_millis: read_u64(26..34),
                    expires_millis: read_u64(34..42),
                    chunk_count: read_u32(42..46),
                    sealed_len: read_u64(46..54),
                    sealed_hash,
                    payload_len: read_u64(54..62),
                    segment_count: read_u32(62..66),
                    media_kind,
                }
            } else {
                let sealed_len = u64::from(read_u32(44..48));
                let mut sealed_hash = [0u8; 32];
                sealed_hash.copy_from_slice(&bytes[48..80]);
                MailboxManifest {
                    message_id,
                    kind,
                    slot: expected_slot,
                    created_millis: read_u64(26..34),
                    expires_millis: read_u64(34..42),
                    chunk_count: u32::from(u16::from_be_bytes([bytes[42], bytes[43]])),
                    sealed_len,
                    sealed_hash,
                    payload_len: sealed_len.saturating_sub(AEAD_OVERHEAD as u64),
                    segment_count: 0,
                    media_kind,
                }
            };
            // Version and shape must agree (v2 is exactly
            // the chained layout), padding must be zero,
            // and geometry is cross-checked before any
            // fetch. No size cap: counts must exactly cover
            // the lengths, and fetch allocation never
            // follows the claimed length alone.
            // Legacy layout: bytes 80..98 (between the v1
            // fields and the media-kind extension) stay
            // zero; the extension tail itself was checked
            // exactly above for both layouts.
            let padding_ok = version == VERSION_CHAINED
                || bytes[80..MEDIA_KIND_EXTENSION_OFFSET]
                    .iter()
                    .all(|byte| *byte == 0);
            if !padding_ok
                || (version == VERSION_CHAINED) != manifest.is_chained()
                || !manifest.is_structurally_valid()
            {
                return Err(invalid("mailbox manifest geometry inconsistent"));
            }
            Ok(ManifestSlotState::Manifest(manifest))
        }
        other => Err(invalid(format!("unknown mailbox slot state {other}"))),
    }
}

/// Fixed-size padded segment-manifest plaintext (same
/// 128-byte shape as slot plaintexts).
fn encode_segment_plaintext(segment: &MailboxSegmentManifest) -> Vec<u8> {
    let mut out = vec![0u8; SLOT_PLAINTEXT_BYTES];
    out[..6].copy_from_slice(MAGIC);
    out[6] = VERSION_CHAINED;
    out[7] = STATE_SEGMENT;
    out[8..24].copy_from_slice(segment.message_id.as_bytes());
    out[24..28].copy_from_slice(&segment.segment_index.to_be_bytes());
    out[28..32].copy_from_slice(&segment.start_chunk.to_be_bytes());
    out[32..36].copy_from_slice(&segment.chunk_count.to_be_bytes());
    out[36..44].copy_from_slice(&segment.payload_len.to_be_bytes());
    out[44..52].copy_from_slice(&segment.sealed_len.to_be_bytes());
    if let Some(next) = segment.next_segment {
        out[52] = 1;
        out[53..57].copy_from_slice(&next.to_be_bytes());
    }
    out[57..65].copy_from_slice(&segment.expires_millis.to_be_bytes());
    out[65..97].copy_from_slice(&segment.sealed_hash);
    out
}

fn decode_segment_plaintext(bytes: &[u8]) -> Result<MailboxSegmentManifest> {
    if bytes.len() != SLOT_PLAINTEXT_BYTES
        || &bytes[..6] != MAGIC
        || bytes[6] != VERSION_CHAINED
        || bytes[7] != STATE_SEGMENT
    {
        return Err(invalid("bad mailbox segment magic/version/length"));
    }
    let read_u64 = |range: std::ops::Range<usize>| {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes[range]);
        u64::from_be_bytes(buf)
    };
    let read_u32 = |range: std::ops::Range<usize>| {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(&bytes[range]);
        u32::from_be_bytes(buf)
    };
    if !matches!(bytes[52], 0 | 1)
        || (bytes[52] == 0 && bytes[53..57].iter().any(|byte| *byte != 0))
        || bytes[97..].iter().any(|byte| *byte != 0)
    {
        return Err(invalid("mailbox segment layout inconsistent"));
    }
    let mut id_bytes = [0u8; 16];
    id_bytes.copy_from_slice(&bytes[8..24]);
    let mut sealed_hash = [0u8; 32];
    sealed_hash.copy_from_slice(&bytes[65..97]);
    Ok(MailboxSegmentManifest {
        message_id: Uuid::from_bytes(id_bytes),
        segment_index: read_u32(24..28),
        start_chunk: read_u32(28..32),
        chunk_count: read_u32(32..36),
        payload_len: read_u64(36..44),
        sealed_len: read_u64(44..52),
        sealed_hash,
        next_segment: (bytes[52] == 1).then(|| read_u32(53..57)),
        expires_millis: read_u64(57..65),
    })
}

/// Seal one chained segment manifest record value.
///
/// # Errors
/// Crypto failure only.
pub fn seal_segment_manifest_value(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    segment: &MailboxSegmentManifest,
) -> Result<Vec<u8>> {
    encrypt(
        &segment_manifest_key(
            secret,
            sender,
            recipient,
            segment.message_id,
            segment.segment_index,
        ),
        &encode_segment_plaintext(segment),
        &segment_manifest_aad(sender, recipient, segment.message_id, segment.segment_index),
    )
    .map_err(|e| MailboxError::Crypto(e.to_string()))
}

/// Open one fetched segment manifest value and verify the
/// link against the root chain.
///
/// # Errors
/// Tampered value, or a link that does not exactly match
/// the root's expected range/length/next-segment.
pub fn open_segment_manifest_value(
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    root: &MailboxManifest,
    segment_index: u32,
    value: &[u8],
) -> Result<MailboxSegmentManifest> {
    let plaintext = decrypt(
        &segment_manifest_key(secret, sender, recipient, root.message_id, segment_index),
        value,
        &segment_manifest_aad(sender, recipient, root.message_id, segment_index),
    )
    .map_err(|e| MailboxError::Crypto(e.to_string()))?;
    let segment = decode_segment_plaintext(&plaintext)?;
    if segment.segment_index != segment_index || !segment.matches_root(root) {
        return Err(invalid("segment manifest does not match root chain"));
    }
    Ok(segment)
}

fn next_seq(now_millis: u64, last_seq: i64, existing_seq: Option<i64>) -> i64 {
    i64::try_from(now_millis)
        .unwrap_or(i64::MAX)
        .max(last_seq.saturating_add(1))
        .max(existing_seq.map_or(i64::MIN, |seq| seq.saturating_add(1)))
}

fn receipt_of(role: MailboxRecordRole, receipt: RecordReceipt) -> MailboxRecordReceipt {
    MailboxRecordReceipt {
        role,
        target: receipt.target,
        stored_at: receipt.stored_at,
    }
}

/// Probe the manifest slot: compute a seq beating
/// whatever occupies it (previous ack/message) despite
/// clock skew, and decode the occupant so callers never
/// blindly overwrite it — a publish must not resurrect
/// its own ack tombstone, an ack must not clobber a
/// newer live deposit that reused the slot. `None` state
/// means the probe timed out and says nothing.
#[allow(clippy::too_many_arguments)]
async fn probe_slot(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    epoch: u64,
    slot: u8,
    last_seq: i64,
    now_millis: u64,
    timeout: Duration,
) -> (i64, Option<i64>, Option<ManifestSlotState>) {
    let slot_seed = manifest_signing_seed(secret, sender, recipient, epoch, slot);
    let slot_public = SigningKey::from_bytes(&slot_seed)
        .verifying_key()
        .to_bytes();
    // One retry on timeout: a timed-out probe blocks the
    // deposit/ack outright, and the first lookup is the
    // one that warms the routing table toward this slot
    // target, so the second usually answers. Found /
    // NotFound are definitive and never retried.
    let mut lookup = dht.lookup_record(&slot_public, None, timeout).await;
    if matches!(lookup, RecordLookup::TimedOut) {
        lookup = dht.lookup_record(&slot_public, None, timeout).await;
    }
    let (existing_seq, state) = match lookup {
        RecordLookup::Found(record) => {
            let key = manifest_aead_key(secret, sender, recipient, epoch, slot);
            let state = decrypt(
                &key,
                &record.value,
                &manifest_aad(sender, recipient, epoch, slot),
            )
            .ok()
            .and_then(|plaintext| decode_slot_plaintext(&plaintext, slot).ok())
            .unwrap_or(ManifestSlotState::Invalid);
            (Some(record.seq), Some(state))
        }
        RecordLookup::NotFound => (None, Some(ManifestSlotState::Empty)),
        RecordLookup::TimedOut => (None, None),
    };
    (
        next_seq(now_millis, last_seq, existing_seq),
        existing_seq,
        state,
    )
}

/// Whether publishing `message_id` into the probed slot
/// would resurrect or clobber something: the probe timed
/// out (occupant unknown — it may be this deposit's ack
/// tombstone or a newer live deposit that reused the
/// slot, and a blind publish with a wall-clock seq can
/// beat both), the slot already acked this deposit, or
/// a different live deposit occupies it (double slot
/// allocation across devices/backups must lose the
/// newcomer, never the deposit already visible). An
/// expired or invalid occupant may be overwritten: it
/// can never be fetched again either way.
fn slot_blocks_publish(
    state: Option<&ManifestSlotState>,
    message_id: Uuid,
    now_millis: u64,
) -> bool {
    match state {
        None => true,
        Some(ManifestSlotState::Tombstone { message_id: acked }) => *acked == message_id,
        Some(ManifestSlotState::Manifest(manifest)) => {
            manifest.message_id != message_id && manifest.is_live(now_millis)
        }
        Some(_) => false,
    }
}

/// Whether acking `message_id` may tombstone the probed
/// slot: only when it is empty or still holds (or
/// already acked) exactly this deposit. A timed-out
/// probe, a different deposit (live, expired or
/// future-dated), another deposit's tombstone, or
/// undecodable bytes (possibly a newer build's manifest)
/// must never be clobbered by a stale ack.
fn slot_allows_ack(state: Option<&ManifestSlotState>, message_id: Uuid) -> bool {
    match state {
        Some(ManifestSlotState::Empty) => true,
        Some(ManifestSlotState::Manifest(manifest)) => manifest.message_id == message_id,
        Some(ManifestSlotState::Tombstone { message_id: acked }) => *acked == message_id,
        _ => false,
    }
}

/// Publish chunk records `start_index..` through a
/// sliding [`DHT_WINDOW`], folding outcomes into
/// `builder` as they land. Returns
/// whether every chunk stored somewhere.
///
/// # Errors
/// DHT transport failure.
#[allow(clippy::too_many_arguments)]
async fn publish_chunks(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    message_id: Uuid,
    start_index: u32,
    chunks: &[Vec<u8>],
    seq: i64,
    builder: &mut ReceiptBuilder,
) -> Result<bool> {
    let mut all_stored = true;
    let mut next = 0usize;
    let mut in_flight = FuturesUnordered::new();
    loop {
        while next < chunks.len() && in_flight.len() < DHT_WINDOW {
            let i = next;
            next += 1;
            // Indexes are checked by callers against the
            // u32 wire bound; saturate rather than
            // wrap/panic if a future caller forgets.
            let chunk_index = start_index.saturating_add(u32::try_from(i).unwrap_or(u32::MAX));
            let chunk_seed = chunk_signing_seed(secret, sender, recipient, message_id, chunk_index);
            let chunk = &chunks[i];
            in_flight.push(async move {
                let receipt = dht.publish_record(&chunk_seed, None, chunk, seq).await?;
                Ok::<_, MailboxError>(receipt_of(MailboxRecordRole::Chunk(chunk_index), receipt))
            });
        }
        let Some(outcome) = in_flight.next().await else {
            break;
        };
        // First transport error fails the deposit and
        // drops the remaining in-flight puts (orphan
        // ciphertext, no manifest ever points at it):
        // waiting out every window slot only delays the
        // caller's retry.
        let record = outcome?;
        all_stored &= record.stored_at >= 1;
        builder.add(record);
    }
    Ok(all_stored)
}

/// Publish segment manifest records through the same
/// sliding window.
///
/// # Errors
/// DHT transport failure.
#[allow(clippy::too_many_arguments)]
async fn publish_segments(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    message_id: Uuid,
    segments: &[SealedSegment],
    seq: i64,
    builder: &mut ReceiptBuilder,
) -> Result<bool> {
    let mut all_stored = true;
    let mut next = 0usize;
    let mut in_flight = FuturesUnordered::new();
    loop {
        while next < segments.len() && in_flight.len() < DHT_WINDOW {
            let segment = &segments[next];
            next += 1;
            let seed = segment_signing_seed(secret, sender, recipient, message_id, segment.index);
            in_flight.push(async move {
                let receipt = dht.publish_record(&seed, None, &segment.value, seq).await?;
                Ok::<_, MailboxError>(receipt_of(
                    MailboxRecordRole::Segment(segment.index),
                    receipt,
                ))
            });
        }
        let Some(outcome) = in_flight.next().await else {
            break;
        };
        let record = outcome?;
        all_stored &= record.stored_at >= 1;
        builder.add(record);
    }
    Ok(all_stored)
}

/// Publish a sealed deposit: slot probe, chunks and
/// segment manifests concurrently, root manifest last
/// and only when everything before it stored somewhere
/// and the probe allows it — a visible root never
/// dangles over records that reached nobody. Seq =
/// max(now, last+1, existing slot seq+1) via the probe.
/// Published under the epoch of `now_millis`.
/// `min_stored_at == 0` means retry, not deposited.
///
/// # Errors
/// Invalid parties/slot/manifest geometry or DHT failure.
#[expect(clippy::too_many_lines)]
pub async fn publish_payload(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    sealed: &SealedPayload,
    last_seq: i64,
    now_millis: u64,
) -> Result<(MailboxPublishReceipt, i64)> {
    check_parties(sender, recipient)?;
    check_slot(sealed.manifest.slot)?;
    // The whole sealed shape must match the manifest
    // before anything publishes: exact chunk lengths
    // summing to `sealed_len`, segment links in order
    // matching the root, fixed-size segment values. A
    // root over records that can never reassemble is a
    // deposit the recipient polls until expiry.
    let chunk_lengths_exact = sealed.chunks.iter().enumerate().all(|(index, chunk)| {
        let expected = if index + 1 == sealed.chunks.len() {
            usize::try_from(sealed.manifest.sealed_len.saturating_sub(
                (sealed.chunks.len() as u64).saturating_sub(1) * MAX_RECORD_VALUE_BYTES as u64,
            ))
            .unwrap_or(0)
        } else {
            MAX_RECORD_VALUE_BYTES
        };
        chunk.len() == expected
    });
    let segments_exact = sealed.segments.iter().enumerate().all(|(index, segment)| {
        u32::try_from(index).is_ok_and(|index| segment.index == index)
            && segment.manifest.matches_root(&sealed.manifest)
            && segment.value.len() == SLOT_PLAINTEXT_BYTES + AEAD_OVERHEAD
    });
    if !sealed.manifest.is_structurally_valid()
        || !sealed.manifest.is_live(now_millis)
        || sealed.chunks.len() as u64 != u64::from(sealed.manifest.chunk_count)
        || sealed.segments.len() as u64 != u64::from(sealed.manifest.segment_count)
        || !chunk_lengths_exact
        || !segments_exact
    {
        return Err(invalid("sealed payload inconsistent with manifest"));
    }
    let epoch = mailbox_epoch(now_millis);
    let slot_seed = manifest_signing_seed(secret, sender, recipient, epoch, sealed.manifest.slot);
    // Latency: the slot probe, the chunk puts and the
    // segment-manifest puts are independent DHT rounds —
    // run all three concurrently instead of probe ->
    // chunks -> segments serially (that chain was most of
    // deposit latency). Chunks/segments go out at the
    // provisional seq (wall clock vs last publish); only
    // the root manifest needs the probe's occupant/CAS
    // verdict, and it still publishes last. If the probe
    // finds an occupant seq above provisional (skewed
    // clock), records republish at the final seq below so
    // no higher-seq stale copy can shadow them. If the
    // slot blocks publishing, the speculative records are
    // orphan ciphertext no manifest points at, and the
    // empty receipt keeps the retry/stop signal exact.
    let provisional_seq = next_seq(now_millis, last_seq, None);
    let mut chunk_builder = ReceiptBuilder::new();
    let mut segment_builder = ReceiptBuilder::new();
    let ((seq, existing_seq, occupant), chunks_stored, segments_stored) = futures::join!(
        probe_slot(
            dht,
            secret,
            sender,
            recipient,
            epoch,
            sealed.manifest.slot,
            last_seq,
            now_millis,
            SEQ_PROBE_TIMEOUT,
        ),
        publish_chunks(
            dht,
            secret,
            sender,
            recipient,
            sealed.manifest.message_id,
            0,
            &sealed.chunks,
            provisional_seq,
            &mut chunk_builder,
        ),
        publish_segments(
            dht,
            secret,
            sender,
            recipient,
            sealed.manifest.message_id,
            &sealed.segments,
            provisional_seq,
            &mut segment_builder,
        ),
    );
    let mut all_stored = chunks_stored? && segments_stored?;
    if slot_blocks_publish(occupant.as_ref(), sealed.manifest.message_id, now_millis) {
        // Acked, occupied by a different live deposit, or
        // probe timed out: no root published on purpose,
        // `min_stored_at == 0` is the retry/stop signal
        // callers already honour.
        return Ok((ReceiptBuilder::new().finish(), seq));
    }
    let mut builder = ReceiptBuilder::new();
    if seq > provisional_seq {
        // Skewed occupant: re-put every record at the
        // final seq so the visible deposit is the newest
        // copy of each target, exactly as the old serial
        // probe-first order guaranteed.
        let mut chunk_builder = ReceiptBuilder::new();
        let mut segment_builder = ReceiptBuilder::new();
        let (chunks_stored, segments_stored) = futures::join!(
            publish_chunks(
                dht,
                secret,
                sender,
                recipient,
                sealed.manifest.message_id,
                0,
                &sealed.chunks,
                seq,
                &mut chunk_builder,
            ),
            publish_segments(
                dht,
                secret,
                sender,
                recipient,
                sealed.manifest.message_id,
                &sealed.segments,
                seq,
                &mut segment_builder,
            ),
        );
        all_stored = chunks_stored? && segments_stored?;
        builder.absorb(chunk_builder);
        builder.absorb(segment_builder);
    } else {
        builder.absorb(chunk_builder);
        builder.absorb(segment_builder);
    }
    if all_stored {
        let value = manifest_slot_value(secret, sender, recipient, epoch, &sealed.manifest)?;
        let receipt = dht
            .publish_record_cas(&slot_seed, None, &value, seq, existing_seq)
            .await?;
        builder.add(receipt_of(MailboxRecordRole::Manifest, receipt));
    }
    Ok((builder.finish(), seq))
}

/// Parameters for one streaming deposit; see
/// [`publish_payload_streaming`].
#[derive(Clone, Copy)]
pub struct MailboxStreamingDeposit<'a> {
    /// Pairwise session secret.
    pub secret: &'a [u8; 32],
    /// Sender peer id.
    pub from_peer: &'a str,
    /// Recipient peer id.
    pub to_peer: &'a str,
    /// Manifest slot occupied.
    pub slot: u8,
    /// Message id (also derives chunk/segment slots).
    pub message_id: Uuid,
    /// Payload kind.
    pub kind: MailboxPayloadKind,
    /// Publish time (Unix millis).
    pub now_millis: u64,
    /// Recipient-enforced TTL (millis).
    pub ttl_millis: u64,
    /// Seq of the previous publish round (0 if none).
    pub last_seq: i64,
    /// slice9 residual: media kind declared in the root
    /// manifest; `Some` only for direct `MediaBytes`
    /// deposits (exact allowlisted value), `None` for
    /// every other deposit (legacy manifest shape).
    pub media_kind: Option<&'a str>,
}

impl std::fmt::Debug for MailboxStreamingDeposit<'_> {
    /// Redacted: the pairwise secret is a bearer key for
    /// the whole direction and must never reach a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailboxStreamingDeposit")
            .field("secret", &"[redacted]")
            .field("from_peer", &self.from_peer)
            .field("to_peer", &self.to_peer)
            .field("slot", &self.slot)
            .field("message_id", &self.message_id)
            .field("kind", &self.kind)
            .field("now_millis", &self.now_millis)
            .field("ttl_millis", &self.ttl_millis)
            .field("last_seq", &self.last_seq)
            .field("media_kind", &self.media_kind)
            .finish()
    }
}

/// Read up to `limit` bytes from `reader`; `Ok(None)` at
/// clean EOF with no bytes.
fn read_up_to(reader: &mut impl Read, limit: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(limit);
    let mut scratch = [0u8; 8192];
    while buf.len() < limit {
        let want = scratch.len().min(limit - buf.len());
        match reader.read(&mut scratch[..want]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&scratch[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok((!buf.is_empty()).then_some(buf))
}

/// Stream-deposit a payload of any size from `reader`:
/// at most two segments (~250 KiB) resident (one
/// publishing, one lookahead so segment count/chain links
/// are exact), chunks and segment manifests publish in
/// bounded batches, root manifest last as the commit
/// point. Payloads at/under the legacy shape keep it.
///
/// The root's segment count must be known before segment
/// manifests seal (chain links), but a stream's length is
/// only known at EOF — so chained segment manifests are
/// sealed with a provisional root whose `segment_count`
/// is patched per link: every link except the last knows
/// `next_segment = index + 1` without knowing the total,
/// and the last link is recognised by lookahead EOF.
/// Segment shape validation on fetch derives from the
/// final root, which the links match exactly.
///
/// Returns receipt, seq to persist, and the root manifest
/// (`None` when aborted before EOF because a record stored
/// nowhere; no root was published, so nothing partial is
/// visible — orphan records are ciphertext that expires).
///
/// # Errors
/// Bad parties/slot/TTL, empty stream, reader IO, payload
/// past the `u32` chunk-index bound, crypto/DHT failure.
#[expect(clippy::too_many_lines)]
pub async fn publish_payload_streaming(
    dht: &dyn DhtRecordStore,
    deposit: MailboxStreamingDeposit<'_>,
    reader: &mut impl Read,
) -> Result<(MailboxPublishReceipt, i64, Option<MailboxManifest>)> {
    check_parties(deposit.from_peer, deposit.to_peer)?;
    check_slot(deposit.slot)?;
    if deposit.message_id.is_nil() {
        return Err(invalid("mailbox message id is nil"));
    }
    if deposit.ttl_millis == 0 || deposit.ttl_millis > MAX_MAILBOX_TTL_MILLIS {
        return Err(invalid("mailbox TTL out of range"));
    }
    // slice9 residual: refuse a media kind this build
    // would reject on decode, before any record publishes.
    if deposit.media_kind.is_some_and(|media_kind| {
        deposit.kind != MailboxPayloadKind::MediaBytes
            || !crate::media_mailbox::MEDIA_MAILBOX_KINDS.contains(&media_kind)
    }) {
        return Err(invalid("mailbox media kind out of shape"));
    }
    let epoch = mailbox_epoch(deposit.now_millis);
    let slot_seed = manifest_signing_seed(
        deposit.secret,
        deposit.from_peer,
        deposit.to_peer,
        epoch,
        deposit.slot,
    );
    // Latency: the slot probe runs concurrently with the
    // first record puts (legacy chunks, or chained
    // segment 0) at the provisional seq instead of
    // serially before them — deposit was probe -> chunks
    // -> root, three DHT rounds; now max(probe, chunks)
    // -> root. Only the root needs the probe verdict and
    // it still publishes last; a blocked slot wastes at
    // most one segment of orphan ciphertext, and a
    // skewed occupant seq triggers a re-put at the final
    // seq before continuing (see `publish_payload`).
    let provisional_seq = next_seq(deposit.now_millis, deposit.last_seq, None);
    let mut probe = std::pin::pin!(probe_slot(
        dht,
        deposit.secret,
        deposit.from_peer,
        deposit.to_peer,
        epoch,
        deposit.slot,
        deposit.last_seq,
        deposit.now_millis,
        SEQ_PROBE_TIMEOUT,
    ));
    let expires_millis = deposit.now_millis.saturating_add(deposit.ttl_millis);
    let mut builder = ReceiptBuilder::new();
    // Legacy probe: read up to the legacy bound + 1 byte.
    // At/under it with EOF reached, keep the legacy shape.
    let first = read_up_to(reader, LEGACY_MAX_PAYLOAD_BYTES + 1)?
        .ok_or_else(|| invalid("mailbox payload must not be empty"))?;
    if first.len() <= LEGACY_MAX_PAYLOAD_BYTES {
        let sealed = seal_payload(
            deposit.secret,
            deposit.from_peer,
            deposit.to_peer,
            deposit.slot,
            epoch,
            deposit.message_id,
            deposit.kind,
            &first,
            deposit.now_millis,
            deposit.ttl_millis,
            deposit.media_kind,
        )?;
        let manifest = sealed.manifest.clone();
        let ((seq, existing_seq, occupant), chunks_stored) = futures::join!(
            probe.as_mut(),
            publish_chunks(
                dht,
                deposit.secret,
                deposit.from_peer,
                deposit.to_peer,
                deposit.message_id,
                0,
                &sealed.chunks,
                provisional_seq,
                &mut builder,
            )
        );
        let mut all_stored = chunks_stored?;
        if slot_blocks_publish(occupant.as_ref(), deposit.message_id, deposit.now_millis) {
            return Ok((ReceiptBuilder::new().finish(), seq, None));
        }
        if seq > provisional_seq {
            builder = ReceiptBuilder::new();
            all_stored = publish_chunks(
                dht,
                deposit.secret,
                deposit.from_peer,
                deposit.to_peer,
                deposit.message_id,
                0,
                &sealed.chunks,
                seq,
                &mut builder,
            )
            .await?;
        }
        if !all_stored {
            return Ok((builder.finish(), seq, None));
        }
        let value = manifest_slot_value(
            deposit.secret,
            deposit.from_peer,
            deposit.to_peer,
            epoch,
            &manifest,
        )?;
        let receipt = dht
            .publish_record_cas(&slot_seed, None, &value, seq, existing_seq)
            .await?;
        builder.add(receipt_of(MailboxRecordRole::Manifest, receipt));
        // A root that stored nowhere committed nothing:
        // report no manifest, exactly like an aborted
        // chained deposit, so no caller registers a
        // deposit the recipient cannot see.
        let committed = (receipt.stored_at >= 1).then_some(manifest);
        return Ok((builder.finish(), seq, committed));
    }
    // Chained path: `first` holds legacy-bound+1 bytes;
    // top it up to a full segment, then lookahead segments.
    let mut current = first;
    if current.len() < SEGMENT_PLAINTEXT_BYTES
        && let Some(rest) = read_up_to(reader, SEGMENT_PLAINTEXT_BYTES - current.len())?
    {
        current.extend_from_slice(&rest);
    }
    let mut payload_len: u64 = 0;
    let mut chunk_count: u32 = 0;
    let mut sealed_len: u64 = 0;
    let mut sealed_hasher = blake3::Hasher::new();
    let mut segment_index: u32 = 0;
    // Final seq/CAS from the probe, resolved alongside
    // segment 0's puts; later segments publish at `seq`.
    let mut seq = provisional_seq;
    let mut existing_seq: Option<i64> = None;
    loop {
        let next = read_up_to(reader, SEGMENT_PLAINTEXT_BYTES)?;
        let is_last = next.is_none();
        // Provisional root: segment_count patched so this
        // link's next pointer is exact (see fn docs).
        let provisional = MailboxManifest {
            message_id: deposit.message_id,
            kind: deposit.kind,
            slot: deposit.slot,
            created_millis: deposit.now_millis,
            expires_millis,
            chunk_count: 0,
            sealed_len: 0,
            sealed_hash: [0u8; 32],
            payload_len: 0,
            segment_count: segment_index.saturating_add(if is_last { 1 } else { 2 }),
            media_kind: deposit.media_kind.map(str::to_string),
        };
        let (sealed_segment, segment) = seal_segment(
            deposit.secret,
            deposit.from_peer,
            deposit.to_peer,
            &provisional,
            segment_index,
            &current,
        )?;
        let segment_chunks: Vec<Vec<u8>> = sealed_segment
            .chunks(MAX_RECORD_VALUE_BYTES)
            .map(<[u8]>::to_vec)
            .collect();
        let start_chunk = chunk_count;
        chunk_count = chunk_count
            .checked_add(segment.manifest.chunk_count)
            .ok_or_else(|| invalid("mailbox chunk count overflow"))?;
        payload_len += current.len() as u64;
        sealed_len += sealed_segment.len() as u64;
        sealed_hasher.update(&sealed_segment);
        // Segment chunks and its manifest record are
        // independent puts: concurrent, not serial.
        // Segment 0 also carries the slot probe.
        let mut chunk_builder = ReceiptBuilder::new();
        let mut segment_builder = ReceiptBuilder::new();
        let mut slot_blocked = false;
        let (chunks_stored, segments_stored) = if segment_index == 0 {
            let (probe_outcome, chunks_stored, segments_stored) = futures::join!(
                probe.as_mut(),
                publish_chunks(
                    dht,
                    deposit.secret,
                    deposit.from_peer,
                    deposit.to_peer,
                    deposit.message_id,
                    start_chunk,
                    &segment_chunks,
                    provisional_seq,
                    &mut chunk_builder,
                ),
                publish_segments(
                    dht,
                    deposit.secret,
                    deposit.from_peer,
                    deposit.to_peer,
                    deposit.message_id,
                    std::slice::from_ref(&segment),
                    provisional_seq,
                    &mut segment_builder,
                ),
            );
            let (final_seq, cas, occupant) = probe_outcome;
            seq = final_seq;
            existing_seq = cas;
            slot_blocked =
                slot_blocks_publish(occupant.as_ref(), deposit.message_id, deposit.now_millis);
            (chunks_stored, segments_stored)
        } else {
            futures::join!(
                publish_chunks(
                    dht,
                    deposit.secret,
                    deposit.from_peer,
                    deposit.to_peer,
                    deposit.message_id,
                    start_chunk,
                    &segment_chunks,
                    seq,
                    &mut chunk_builder,
                ),
                publish_segments(
                    dht,
                    deposit.secret,
                    deposit.from_peer,
                    deposit.to_peer,
                    deposit.message_id,
                    std::slice::from_ref(&segment),
                    seq,
                    &mut segment_builder,
                ),
            )
        };
        let mut all_stored = chunks_stored? && segments_stored?;
        if slot_blocked {
            // Acked/occupied/probe timed out: stop after
            // the one speculative segment, no root, empty
            // receipt (retry/stop signal).
            return Ok((ReceiptBuilder::new().finish(), seq, None));
        }
        if segment_index == 0 && seq > provisional_seq {
            // Skewed occupant: re-put segment 0 at the
            // final seq before any later segment.
            chunk_builder = ReceiptBuilder::new();
            segment_builder = ReceiptBuilder::new();
            let (chunks_stored, segments_stored) = futures::join!(
                publish_chunks(
                    dht,
                    deposit.secret,
                    deposit.from_peer,
                    deposit.to_peer,
                    deposit.message_id,
                    start_chunk,
                    &segment_chunks,
                    seq,
                    &mut chunk_builder,
                ),
                publish_segments(
                    dht,
                    deposit.secret,
                    deposit.from_peer,
                    deposit.to_peer,
                    deposit.message_id,
                    std::slice::from_ref(&segment),
                    seq,
                    &mut segment_builder,
                ),
            );
            all_stored = chunks_stored? && segments_stored?;
        }
        builder.absorb(chunk_builder);
        builder.absorb(segment_builder);
        if !all_stored {
            return Ok((builder.finish(), seq, None));
        }
        if is_last {
            break;
        }
        segment_index = segment_index
            .checked_add(1)
            .ok_or_else(|| invalid("mailbox segment count overflow"))?;
        current = next.unwrap_or_default();
    }
    let manifest = MailboxManifest {
        message_id: deposit.message_id,
        kind: deposit.kind,
        slot: deposit.slot,
        created_millis: deposit.now_millis,
        expires_millis,
        chunk_count,
        sealed_len,
        sealed_hash: *sealed_hasher.finalize().as_bytes(),
        payload_len,
        segment_count: segment_index.saturating_add(1),
        media_kind: deposit.media_kind.map(str::to_string),
    };
    let value = manifest_slot_value(
        deposit.secret,
        deposit.from_peer,
        deposit.to_peer,
        epoch,
        &manifest,
    )?;
    let receipt = dht
        .publish_record_cas(&slot_seed, None, &value, seq, existing_seq)
        .await?;
    builder.add(receipt_of(MailboxRecordRole::Manifest, receipt));
    let committed = (receipt.stored_at >= 1).then_some(manifest);
    Ok((builder.finish(), seq, committed))
}

/// Read one manifest slot. Expired → `Expired`, forged/corrupt
/// → `Invalid`; neither reaches the fetch path as live.
#[allow(clippy::too_many_arguments)]
pub async fn read_manifest_slot(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    epoch: u64,
    slot: u8,
    now_millis: u64,
    timeout: Duration,
) -> ManifestSlotState {
    if check_parties(sender, recipient).is_err() || check_slot(slot).is_err() {
        return ManifestSlotState::Invalid;
    }
    let seed = manifest_signing_seed(secret, sender, recipient, epoch, slot);
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    match dht.lookup_record(&public, None, timeout).await {
        RecordLookup::NotFound => ManifestSlotState::Empty,
        RecordLookup::TimedOut => ManifestSlotState::TimedOut,
        RecordLookup::Found(record) => {
            let key = manifest_aead_key(secret, sender, recipient, epoch, slot);
            let Ok(plaintext) = decrypt(
                &key,
                &record.value,
                &manifest_aad(sender, recipient, epoch, slot),
            ) else {
                return ManifestSlotState::Invalid;
            };
            match decode_slot_plaintext(&plaintext, slot) {
                // Future-dated beyond skew is forged, not
                // expired: reporting `Expired` would make
                // the keeper treat the slot as blocked
                // until the forged expiry (potentially
                // years out) instead of re-seeding over it.
                Ok(ManifestSlotState::Manifest(manifest))
                    if manifest.created_millis
                        > now_millis.saturating_add(MAILBOX_MAX_SKEW_MILLIS) =>
                {
                    ManifestSlotState::Invalid
                }
                Ok(ManifestSlotState::Manifest(manifest)) if !manifest.is_live(now_millis) => {
                    ManifestSlotState::Expired {
                        message_id: manifest.message_id,
                    }
                }
                Ok(state) => state,
                Err(_) => ManifestSlotState::Invalid,
            }
        }
    }
}

/// Fetch one segment manifest link, verified against the
/// root chain. `Ok(None)` = link missing/timed out.
#[allow(clippy::too_many_arguments)]
async fn fetch_segment_manifest(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    root: &MailboxManifest,
    segment_index: u32,
    timeout: Duration,
) -> Result<Option<MailboxSegmentManifest>> {
    let seed = segment_signing_seed(secret, sender, recipient, root.message_id, segment_index);
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    match dht.lookup_record(&public, None, timeout).await {
        RecordLookup::Found(record) => open_segment_manifest_value(
            secret,
            sender,
            recipient,
            root,
            segment_index,
            &record.value,
        )
        .map(Some),
        RecordLookup::NotFound | RecordLookup::TimedOut => Ok(None),
    }
}

/// Bounded presence probe for the storage keeper: every
/// chained segment link verifies against the root, and
/// the first/last chunk of every segment is present with
/// its exact length. That is ~3 lookups per 128 chunk
/// records, so verifying a huge deposit never downloads
/// it whole; the keeper's unconditional auto-seed still
/// republishes every record on its cadence, which is
/// what repairs a non-sampled missing chunk. `false`
/// covers missing, timed-out and tampered alike — the
/// keeper re-seeds, which is safe in all three cases.
pub(crate) async fn deposit_links_present(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    root: &MailboxManifest,
    timeout: Duration,
) -> bool {
    if check_parties(sender, recipient).is_err() || !root.is_structurally_valid() {
        return false;
    }
    // Sample indexes are generated per batch, never
    // collected: RAM must not scale with the claimed
    // segment count of a manifest from the DHT.
    let segment_total = if root.is_chained() {
        root.segment_count
    } else {
        1
    };
    let mut offset = 0u32;
    while offset < segment_total {
        let batch_end = offset
            .saturating_add(u32::try_from(DHT_WINDOW).unwrap_or(u32::MAX))
            .min(segment_total);
        if root.is_chained() {
            // Sliding window with early exit: first missing
            // link answers `false` without waiting out the
            // rest of the batch's slowest lookup.
            let mut in_flight = FuturesUnordered::new();
            let mut next = offset;
            loop {
                while next < batch_end && in_flight.len() < DHT_WINDOW {
                    in_flight.push(fetch_segment_manifest(
                        dht, secret, sender, recipient, root, next, timeout,
                    ));
                    next += 1;
                }
                let Some(link) = in_flight.next().await else {
                    break;
                };
                if !matches!(link, Ok(Some(_))) {
                    return false;
                }
            }
        }
        let mut sample_chunks: Vec<u32> = Vec::with_capacity(DHT_WINDOW * 2);
        for index in offset..batch_end {
            let (start_chunk, chunk_count) = if root.is_chained() {
                let Some(segment) = MailboxSegmentManifest::expected(root, index) else {
                    return false;
                };
                (segment.start_chunk, segment.chunk_count)
            } else {
                (0, root.chunk_count)
            };
            sample_chunks.push(start_chunk);
            if chunk_count > 1 {
                sample_chunks.push(start_chunk + chunk_count - 1);
            }
        }
        let mut in_flight = FuturesUnordered::new();
        let mut samples = sample_chunks.into_iter();
        loop {
            while in_flight.len() < DHT_WINDOW {
                let Some(index) = samples.next() else { break };
                let seed = chunk_signing_seed(secret, sender, recipient, root.message_id, index);
                let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
                in_flight
                    .push(async move { (index, dht.lookup_record(&public, None, timeout).await) });
            }
            let Some((index, found)) = in_flight.next().await else {
                break;
            };
            let expected = if index.checked_add(1) == Some(root.chunk_count) {
                usize::try_from(
                    root.sealed_len
                        .saturating_sub(u64::from(index) * MAX_RECORD_VALUE_BYTES as u64),
                )
                .unwrap_or(0)
            } else {
                MAX_RECORD_VALUE_BYTES
            };
            if !matches!(
                found,
                RecordLookup::Found(record) if record.value.len() == expected
            ) {
                return false;
            }
        }
        offset = batch_end;
    }
    true
}

/// Fetch a deposit segment-by-segment into `writer` (spool
/// file for large payloads, `std::io::sink()` to verify
/// storage). Each segment's chunks fetch through a
/// sliding window, the segment sealed hash verifies, the segment
/// unseals, and only then its plaintext writes; the root
/// sealed hash verifies at the end. RAM holds at most one
/// segment whatever the payload size. `Ok(None)` = not yet
/// whole on the DHT (link/chunk missing or hash mismatch);
/// retry next poll. The writer may hold earlier verified
/// segments then — spool callers discard on `None`/error
/// and ingest only on `Ok(Some(len))`.
///
/// # Errors
/// Invalid parties/slot/geometry, unseal failure after
/// hash match, or writer IO failure.
#[allow(clippy::too_many_arguments)]
#[expect(clippy::too_many_lines)]
pub async fn fetch_payload_to_writer(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    epoch: u64,
    manifest: &MailboxManifest,
    timeout: Duration,
    writer: &mut impl Write,
) -> Result<Option<u64>> {
    check_parties(sender, recipient)?;
    check_slot(manifest.slot)?;
    if !manifest.is_structurally_valid() {
        return Err(invalid("mailbox manifest geometry inconsistent"));
    }
    let _ = epoch; // chunk/segment keys are message-bound
    let segment_total = if manifest.is_chained() {
        manifest.segment_count
    } else {
        1
    };
    // Preflight the chain links before downloading any
    // chunk: a deposit whose segment manifest churned out
    // must cost a few small lookups per poll, not a full
    // re-download of every present segment until the gap.
    // Links fetch through the sliding window (serially
    // they were one DHT round per segment before the
    // first chunk) and are retained up to
    // RETAINED_SEGMENT_LINKS so the main loop needs no
    // per-segment link round; past that they re-fetch
    // per segment (bounded RAM).
    let mut retained_links: Vec<Option<MailboxSegmentManifest>> = Vec::new();
    if manifest.is_chained() {
        let retain = segment_total <= RETAINED_SEGMENT_LINKS;
        if retain {
            retained_links.resize_with(segment_total as usize, || None);
        }
        let mut in_flight = FuturesUnordered::new();
        let mut next = 0u32;
        loop {
            while next < segment_total && in_flight.len() < DHT_WINDOW {
                let index = next;
                next += 1;
                in_flight.push(async move {
                    let link = fetch_segment_manifest(
                        dht, secret, sender, recipient, manifest, index, timeout,
                    )
                    .await;
                    (index, link)
                });
            }
            let Some((index, link)) = in_flight.next().await else {
                break;
            };
            let Some(link) = link? else {
                // First missing link ends the poll attempt;
                // remaining lookups drop instead of each
                // burning a full timeout serially.
                return Ok(None);
            };
            if retain {
                retained_links[index as usize] = Some(link);
            }
        }
    }
    let mut sealed_hasher = blake3::Hasher::new();
    let mut written: u64 = 0;
    for segment_index in 0..segment_total {
        let segment = if manifest.is_chained() {
            if let Some(Some(link)) = retained_links.get(segment_index as usize) {
                link.clone()
            } else {
                let Some(segment) = fetch_segment_manifest(
                    dht,
                    secret,
                    sender,
                    recipient,
                    manifest,
                    segment_index,
                    timeout,
                )
                .await?
                else {
                    return Ok(None);
                };
                segment
            }
        } else {
            MailboxSegmentManifest {
                message_id: manifest.message_id,
                segment_index: 0,
                start_chunk: 0,
                chunk_count: manifest.chunk_count,
                payload_len: manifest.payload_len,
                sealed_len: manifest.sealed_len,
                sealed_hash: manifest.sealed_hash,
                next_segment: None,
                expires_millis: manifest.expires_millis,
            }
        };
        // Fetch this segment's chunks through the sliding
        // window: a finished lookup immediately admits the
        // next chunk, and the first missing/wrong-length
        // chunk ends the attempt (retry next poll) instead
        // of waiting out a whole batch barrier. Capacity
        // is capped at one segment whatever the manifest
        // claims; geometry already bounds it, the cap
        // keeps that true if validation ever loosens.
        let mut sealed = Vec::with_capacity(
            usize::try_from(segment.sealed_len)
                .unwrap_or(SEGMENT_SEALED_BYTES)
                .min(SEGMENT_SEALED_BYTES),
        );
        let mut chunks: Vec<Option<Vec<u8>>> = (0..segment.chunk_count).map(|_| None).collect();
        let mut in_flight = FuturesUnordered::new();
        let mut next = 0u32;
        loop {
            while next < segment.chunk_count && in_flight.len() < DHT_WINDOW {
                let within = next;
                next += 1;
                let index = segment.start_chunk.saturating_add(within);
                let seed =
                    chunk_signing_seed(secret, sender, recipient, manifest.message_id, index);
                let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
                in_flight.push(async move {
                    let found = dht.lookup_record(&public, None, timeout).await;
                    (within, found)
                });
            }
            let Some((within, found)) = in_flight.next().await else {
                break;
            };
            let RecordLookup::Found(record) = found else {
                return Ok(None);
            };
            let expected = if within.checked_add(1) == Some(segment.chunk_count) {
                usize::try_from(
                    segment
                        .sealed_len
                        .saturating_sub(u64::from(within) * MAX_RECORD_VALUE_BYTES as u64),
                )
                .unwrap_or(0)
            } else {
                MAX_RECORD_VALUE_BYTES
            };
            if record.value.len() != expected {
                return Ok(None);
            }
            chunks[within as usize] = Some(record.value);
        }
        for value in chunks {
            let Some(value) = value else {
                return Ok(None);
            };
            sealed.extend_from_slice(&value);
        }
        if sealed.len() as u64 != segment.sealed_len
            || blake3::hash(&sealed).as_bytes() != &segment.sealed_hash
        {
            return Ok(None);
        }
        sealed_hasher.update(&sealed);
        let plaintext = if manifest.is_chained() {
            decrypt(
                &segment_payload_key(
                    secret,
                    sender,
                    recipient,
                    manifest.message_id,
                    segment_index,
                ),
                &sealed,
                &segment_payload_aad(
                    sender,
                    recipient,
                    manifest.message_id,
                    manifest.kind,
                    segment_index,
                ),
            )
        } else {
            decrypt(
                &payload_aead_key(secret, sender, recipient, manifest.message_id),
                &sealed,
                &payload_aad(sender, recipient, manifest.message_id, manifest.kind),
            )
        }
        .map_err(|e| MailboxError::Crypto(e.to_string()))?;
        if plaintext.len() as u64 != segment.payload_len {
            return Ok(None);
        }
        writer.write_all(&plaintext)?;
        written += plaintext.len() as u64;
    }
    if written != manifest.payload_len
        || sealed_hasher.finalize().as_bytes() != &manifest.sealed_hash
    {
        return Ok(None);
    }
    writer.flush()?;
    Ok(Some(written))
}

/// Fetch + unseal a manifest's payload into memory.
/// `Ok(None)` = not yet whole on the DHT; retry next poll,
/// never "message does not exist". Payloads past the
/// in-memory bound are refused before any chunk is
/// fetched — use [`fetch_payload_to_writer`] with a
/// spool file for those (the deposit stays uncapped).
///
/// # Errors
/// Invalid parties/slot/geometry, payload past the
/// in-memory bound, or unseal failure.
pub async fn fetch_payload(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    epoch: u64,
    manifest: &MailboxManifest,
    timeout: Duration,
) -> Result<Option<Vec<u8>>> {
    if manifest.payload_len > MAX_IN_MEMORY_PAYLOAD_BYTES {
        return Err(invalid(
            "mailbox payload too large for in-memory fetch; stream to a spool",
        ));
    }
    let mut payload = Vec::new();
    match fetch_payload_to_writer(
        dht,
        secret,
        sender,
        recipient,
        epoch,
        manifest,
        timeout,
        &mut payload,
    )
    .await?
    {
        Some(_) => Ok(Some(payload)),
        None => Ok(None),
    }
}

/// Ack a deposit: sealed tombstone over its manifest slot,
/// seq probed so it beats the manifest despite clock skew.
/// If the slot has since been reused by a different
/// deposit, holds undecodable bytes, or the probe timed
/// out, nothing is published (`items == 0`): acking the
/// old message must not tombstone whatever is there now.
/// Best-effort: a lost ack only means republish + dedupe.
///
/// # Errors
/// Invalid parties/slot or DHT transport failure.
#[allow(clippy::too_many_arguments)]
pub async fn ack_manifest_slot(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    recipient: &str,
    epoch: u64,
    slot: u8,
    message_id: Uuid,
    now_millis: u64,
) -> Result<MailboxPublishReceipt> {
    check_parties(sender, recipient)?;
    check_slot(slot)?;
    if message_id.is_nil() {
        return Err(invalid("mailbox message id is nil"));
    }
    let seed = manifest_signing_seed(secret, sender, recipient, epoch, slot);
    let (seq, existing_seq, occupant) = probe_slot(
        dht,
        secret,
        sender,
        recipient,
        epoch,
        slot,
        0,
        now_millis,
        ACK_PROBE_TIMEOUT,
    )
    .await;
    let _ = now_millis; // occupant identity, not liveness, gates the ack
    if !slot_allows_ack(occupant.as_ref(), message_id) {
        return Ok(ReceiptBuilder::new().finish());
    }
    let value = tombstone_slot_value(secret, sender, recipient, epoch, slot, message_id)?;
    let receipt = dht
        .publish_record_cas(&seed, None, &value, seq, existing_seq)
        .await?;
    let record = receipt_of(MailboxRecordRole::Tombstone, receipt);
    Ok(MailboxPublishReceipt {
        items: 1,
        min_stored_at: record.stored_at,
        records: vec![record],
        records_truncated: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [9u8; 32];
    const NOW: u64 = 1_800_000_000_000;

    fn seal(payload: &[u8]) -> SealedPayload {
        seal_payload(
            &SECRET,
            "alice",
            "bob",
            1,
            mailbox_epoch(NOW),
            Uuid::from_u128(42),
            MailboxPayloadKind::Envelope,
            payload,
            NOW,
            DEFAULT_MAILBOX_TTL_MILLIS,
            None,
        )
        .unwrap()
    }

    #[test]
    fn seal_chunks_and_manifest_geometry() {
        let payload = vec![7u8; 2500];
        let sealed = seal(&payload);
        assert_eq!(
            sealed.manifest.expires_millis,
            NOW + DEFAULT_MAILBOX_TTL_MILLIS
        );
        assert!(
            sealed
                .chunks
                .iter()
                .all(|c| c.len() <= MAX_RECORD_VALUE_BYTES)
        );
        assert_eq!(
            sealed.chunks.iter().map(Vec::len).sum::<usize>(),
            usize::try_from(sealed.manifest.sealed_len).unwrap_or(usize::MAX)
        );
        assert_ne!(sealed.chunks.concat()[12..76], payload[..64]);
        assert!(sealed.manifest.is_live(NOW));
        assert!(!sealed.manifest.is_live(sealed.manifest.expires_millis));
    }

    #[test]
    fn seal_rejects_bad_inputs() {
        let id = Uuid::from_u128(1);
        let epoch = mailbox_epoch(NOW);
        let kind = MailboxPayloadKind::Envelope;
        assert!(
            seal_payload(&SECRET, "a", "a", 0, epoch, id, kind, b"x", NOW, 1000, None).is_err()
        );
        assert!(
            seal_payload(
                &SECRET,
                "a",
                "b",
                MANIFEST_SLOTS,
                epoch,
                id,
                kind,
                b"x",
                NOW,
                1000,
                None
            )
            .is_err()
        );
        assert!(seal_payload(&SECRET, "a", "b", 0, epoch, id, kind, b"", NOW, 1000, None).is_err());
        assert!(seal_payload(&SECRET, "a", "b", 0, epoch, id, kind, b"x", NOW, 0, None).is_err());
        assert!(
            seal_payload(
                &SECRET,
                "a",
                "b",
                0,
                epoch,
                id,
                kind,
                b"x",
                NOW,
                MAX_MAILBOX_TTL_MILLIS + 1,
                None
            )
            .is_err()
        );
        // Past the legacy 64 KiB shape is not refused: it
        // chains segment manifests instead (see below).
        let big = vec![0u8; 64 * 1024 + 1];
        assert!(seal_payload(&SECRET, "a", "b", 0, epoch, id, kind, &big, NOW, 1000, None).is_ok());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn past_legacy_cap_chains_segment_manifests() {
        // ~3 MiB: past the old 64 KiB cap and past one
        // 1 MiB segment, so the chain has multiple links.
        let payload: Vec<u8> = (0..3_000_000usize)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let sealed = seal(&payload);
        assert!(sealed.manifest.is_chained());
        assert!(sealed.manifest.is_structurally_valid());
        assert_eq!(sealed.manifest.payload_len, 3_000_000);
        assert_eq!(sealed.segments.len(), 3);
        assert_eq!(
            sealed.manifest.segment_count,
            u32::try_from(mailbox_segment_count(3_000_000)).unwrap()
        );
        assert_eq!(
            sealed.chunks.len() as u64,
            u64::from(sealed.manifest.chunk_count)
        );
        assert!(
            sealed
                .chunks
                .iter()
                .all(|c| c.len() <= MAX_RECORD_VALUE_BYTES)
        );
        // Root slot value: same padded size as a tombstone.
        let epoch = mailbox_epoch(NOW);
        let root_value =
            manifest_slot_value(&SECRET, "alice", "bob", epoch, &sealed.manifest).unwrap();
        let tombstone_value = tombstone_slot_value(
            &SECRET,
            "alice",
            "bob",
            epoch,
            1,
            sealed.manifest.message_id,
        )
        .unwrap();
        assert_eq!(root_value.len(), tombstone_value.len());
        let key = manifest_aead_key(&SECRET, "alice", "bob", epoch, 1);
        let aad = manifest_aad("alice", "bob", epoch, 1);
        let plain = decrypt(&key, &root_value, &aad).unwrap();
        assert_eq!(
            decode_slot_plaintext(&plain, 1).unwrap(),
            ManifestSlotState::Manifest(sealed.manifest.clone())
        );
        // Every chain link opens, matches the root shape,
        // links to the next, and unseals its segment slice.
        let mut reassembled = Vec::new();
        for (position, segment) in sealed.segments.iter().enumerate() {
            let index = u32::try_from(position).unwrap();
            assert_eq!(segment.index, index);
            assert_eq!(segment.manifest.start_chunk, index * SEGMENT_CHUNKS);
            assert_eq!(
                segment.manifest.next_segment,
                (index + 1 < 3).then_some(index + 1)
            );
            let opened = open_segment_manifest_value(
                &SECRET,
                "alice",
                "bob",
                &sealed.manifest,
                index,
                &segment.value,
            )
            .unwrap();
            assert_eq!(opened, segment.manifest);
            // Link replayed at another chain position fails.
            assert!(
                open_segment_manifest_value(
                    &SECRET,
                    "alice",
                    "bob",
                    &sealed.manifest,
                    (index + 1) % 3,
                    &segment.value,
                )
                .is_err()
            );
            let start = segment.manifest.start_chunk as usize;
            let end = start + segment.manifest.chunk_count as usize;
            let sealed_segment = sealed.chunks[start..end].concat();
            assert_eq!(sealed_segment.len() as u64, segment.manifest.sealed_len);
            assert_eq!(
                blake3::hash(&sealed_segment).as_bytes(),
                &segment.manifest.sealed_hash
            );
            let plaintext = decrypt(
                &segment_payload_key(&SECRET, "alice", "bob", sealed.manifest.message_id, index),
                &sealed_segment,
                &segment_payload_aad(
                    "alice",
                    "bob",
                    sealed.manifest.message_id,
                    MailboxPayloadKind::Envelope,
                    index,
                ),
            )
            .unwrap();
            reassembled.extend_from_slice(&plaintext);
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn u32_indexes_have_no_smaller_cap() {
        // Manifest at the u32 chunk-index wire bound is
        // structurally valid: no 64 KiB / u16 refusal.
        let segment_count = u32::MAX / SEGMENT_CHUNKS;
        let payload_len = u64::from(segment_count) * SEGMENT_PLAINTEXT_BYTES as u64;
        let sealed_len = payload_len + AEAD_OVERHEAD as u64 * u64::from(segment_count);
        let manifest = MailboxManifest {
            message_id: Uuid::from_u128(1),
            kind: MailboxPayloadKind::Envelope,
            slot: 0,
            created_millis: NOW,
            expires_millis: NOW + DEFAULT_MAILBOX_TTL_MILLIS,
            chunk_count: u32::try_from(mailbox_chunk_count(sealed_len)).unwrap(),
            sealed_len,
            sealed_hash: [7u8; 32],
            payload_len,
            segment_count,
            media_kind: None,
        };
        assert!(manifest.is_structurally_valid());
        let last = MailboxSegmentManifest::expected(&manifest, segment_count - 1).expect("last");
        assert_eq!(last.next_segment, None);
        assert_eq!(last.start_chunk + last.chunk_count, manifest.chunk_count);
        // Chunk slots past u16 never wrap onto legacy slots.
        let id = Uuid::from_u128(42);
        assert_ne!(
            chunk_signing_seed(&SECRET, "alice", "bob", id, 65_536),
            chunk_signing_seed(&SECRET, "alice", "bob", id, 0)
        );
        assert_ne!(
            chunk_signing_seed(&SECRET, "alice", "bob", id, 65_536),
            chunk_signing_seed(&SECRET, "alice", "bob", id, 65_535)
        );
        // Broken chain geometry is refused.
        let mut broken = manifest.clone();
        broken.segment_count -= 1;
        assert!(!broken.is_structurally_valid());
    }

    #[test]
    fn streaming_reader_segments_bounded() {
        let payload = vec![3u8; 3_000_000];
        let mut reader = std::io::Cursor::new(payload.clone());
        let mut segments = Vec::new();
        while let Some(segment) = read_up_to(&mut reader, SEGMENT_PLAINTEXT_BYTES).unwrap() {
            assert!(segment.len() <= SEGMENT_PLAINTEXT_BYTES);
            segments.push(segment);
        }
        assert_eq!(segments.len(), 3);
        assert_eq!(segments.concat(), payload);
        let mut empty = std::io::Cursor::new(Vec::new());
        assert_eq!(
            read_up_to(&mut empty, SEGMENT_PLAINTEXT_BYTES).unwrap(),
            None
        );
    }

    #[test]
    fn receipt_aggregate_covers_every_record() {
        let mut builder = ReceiptBuilder::new();
        for index in 0..10_000u32 {
            builder.add(MailboxRecordReceipt {
                role: MailboxRecordRole::Chunk(index),
                target: [1u8; 20],
                stored_at: 8,
            });
        }
        builder.add(MailboxRecordReceipt {
            role: MailboxRecordRole::Chunk(10_000),
            target: [2u8; 20],
            stored_at: 1,
        });
        builder.add(MailboxRecordReceipt {
            role: MailboxRecordRole::Manifest,
            target: [3u8; 20],
            stored_at: 5,
        });
        let receipt = builder.finish();
        assert_eq!(receipt.items, 10_002);
        assert_eq!(receipt.min_stored_at, 1);
        assert!(receipt.records_truncated);
        assert!(receipt.records.len() <= RETAINED_RECORD_RECEIPTS + 1);
        assert_eq!(
            receipt.records.iter().map(|r| r.stored_at).min(),
            Some(receipt.min_stored_at)
        );
    }

    #[test]
    fn receipt_builder_absorb_keeps_aggregate_exact() {
        // Parallel chunk/segment phases merge builders;
        // items/min/weakest must match a serial build.
        let mut chunks = ReceiptBuilder::new();
        chunks.add(MailboxRecordReceipt {
            role: MailboxRecordRole::Chunk(0),
            target: [1u8; 20],
            stored_at: 8,
        });
        chunks.add(MailboxRecordReceipt {
            role: MailboxRecordRole::Chunk(1),
            target: [2u8; 20],
            stored_at: 2,
        });
        let mut segments = ReceiptBuilder::new();
        segments.add(MailboxRecordReceipt {
            role: MailboxRecordRole::Segment(0),
            target: [3u8; 20],
            stored_at: 5,
        });
        chunks.absorb(segments);
        chunks.absorb(ReceiptBuilder::new());
        let receipt = chunks.finish();
        assert_eq!(receipt.items, 3);
        assert_eq!(receipt.min_stored_at, 2);
        assert_eq!(receipt.records.iter().map(|r| r.stored_at).min(), Some(2));
    }

    #[test]
    fn slot_values_round_trip_and_hide_state() {
        let sealed = seal(b"hello mailbox");
        let epoch = mailbox_epoch(NOW);
        let manifest_value =
            manifest_slot_value(&SECRET, "alice", "bob", epoch, &sealed.manifest).unwrap();
        let tombstone_value = tombstone_slot_value(
            &SECRET,
            "alice",
            "bob",
            epoch,
            1,
            sealed.manifest.message_id,
        )
        .unwrap();
        assert_eq!(manifest_value.len(), tombstone_value.len());
        assert!(manifest_value.len() <= MAX_RECORD_VALUE_BYTES);
        let key = manifest_aead_key(&SECRET, "alice", "bob", epoch, 1);
        let aad = manifest_aad("alice", "bob", epoch, 1);
        let plain = decrypt(&key, &manifest_value, &aad).unwrap();
        assert_eq!(
            decode_slot_plaintext(&plain, 1).unwrap(),
            ManifestSlotState::Manifest(sealed.manifest.clone())
        );
        assert!(decode_slot_plaintext(&plain, 2).is_err());
        let plain = decrypt(&key, &tombstone_value, &aad).unwrap();
        assert_eq!(
            decode_slot_plaintext(&plain, 1).unwrap(),
            ManifestSlotState::Tombstone {
                message_id: sealed.manifest.message_id
            }
        );
        let wrong = manifest_aead_key(&SECRET, "bob", "alice", epoch, 1);
        assert!(decrypt(&wrong, &manifest_value, &aad).is_err());
        let wrong_secret = manifest_aead_key(&[1u8; 32], "alice", "bob", epoch, 1);
        assert!(decrypt(&wrong_secret, &manifest_value, &aad).is_err());
    }

    #[test]
    fn derived_targets_directional_epoch_bound() {
        let epoch = mailbox_epoch(NOW);
        let ab = manifest_signing_seed(&SECRET, "alice", "bob", epoch, 0);
        assert_ne!(ab, manifest_signing_seed(&SECRET, "bob", "alice", epoch, 0));
        assert_ne!(
            ab,
            manifest_signing_seed(&SECRET, "alice", "bob", epoch + 1, 0)
        );
        assert_ne!(ab, manifest_signing_seed(&SECRET, "alice", "bob", epoch, 1));
        assert_ne!(
            ab,
            manifest_signing_seed(&[2u8; 32], "alice", "bob", epoch, 0)
        );
        assert_ne!(
            manifest_signing_seed(&SECRET, "ab", "c", epoch, 0),
            manifest_signing_seed(&SECRET, "a", "bc", epoch, 0)
        );
        let id = Uuid::from_u128(7);
        assert_ne!(
            chunk_signing_seed(&SECRET, "alice", "bob", id, 0),
            chunk_signing_seed(&SECRET, "alice", "bob", id, 1)
        );
    }

    #[test]
    fn payload_unseals_only_for_right_session() {
        let sealed = seal(b"secret envelope bytes");
        let bytes = sealed.chunks.concat();
        assert_eq!(
            blake3::hash(&bytes).as_bytes(),
            &sealed.manifest.sealed_hash
        );
        let key = payload_aead_key(&SECRET, "alice", "bob", sealed.manifest.message_id);
        let aad = payload_aad(
            "alice",
            "bob",
            sealed.manifest.message_id,
            MailboxPayloadKind::Envelope,
        );
        assert_eq!(
            decrypt(&key, &bytes, &aad).unwrap(),
            b"secret envelope bytes"
        );
        let wrong = payload_aead_key(&[3u8; 32], "alice", "bob", sealed.manifest.message_id);
        assert!(decrypt(&wrong, &bytes, &aad).is_err());
    }

    #[test]
    fn seq_always_advances() {
        let now_seq = i64::try_from(NOW).unwrap();
        assert_eq!(next_seq(NOW, 0, None), now_seq);
        assert_eq!(next_seq(NOW, now_seq, None), now_seq + 1);
        assert_eq!(next_seq(NOW - 60_000, 0, Some(now_seq)), now_seq + 1);
    }

    #[test]
    fn outbox_slots_republish_expiry() {
        let mut book = MailboxOutboxBook::default();
        let entry = |id: u128, slot: u8| MailboxOutboxEntry {
            to_peer: "bob".into(),
            message_id: Uuid::from_u128(id),
            slot,
            epoch: mailbox_epoch(NOW),
            last_seq: 1,
            last_published_millis: NOW,
            expires_millis: NOW + DEFAULT_MAILBOX_TTL_MILLIS,
            payload: b"x".to_vec(),
            kind: MailboxPayloadKind::Envelope,
            media: None,
            session_hash: None,
        };
        for slot in 0..MANIFEST_SLOTS {
            book.upsert(entry(u128::from(slot) + 1, slot));
        }
        assert_eq!(book.free_slot("bob"), None);
        assert_eq!(book.free_slot("carol"), Some(0));
        // Expired entries free their slot for a fresh
        // deposit instead of reporting slots-full behind
        // dead deposits until housekeeping retires them.
        assert_eq!(
            book.free_slot_at("bob", NOW + DEFAULT_MAILBOX_TTL_MILLIS),
            Some(0)
        );
        assert!(book.remove(Uuid::from_u128(1)));
        assert_eq!(book.free_slot("bob"), Some(0));
        let mut e = entry(9, 0);
        assert!(!e.republish_due(NOW + 60_000));
        assert!(e.republish_due(NOW + MAILBOX_REPUBLISH_INTERVAL_MILLIS));
        e.last_published_millis = 0;
        assert!(e.republish_due(NOW));
        assert!(e.is_expired(e.expires_millis));
        assert!(!e.republish_due(e.expires_millis));
    }

    #[test]
    fn inbox_dedupes_caps_prunes() {
        let mut book = MailboxInboxBook::default();
        book.record(Uuid::from_u128(1), NOW);
        book.record(Uuid::from_u128(1), NOW + 1);
        assert_eq!(book.entries.len(), 1);
        for i in 0..MAX_INBOX_ENTRIES + 5 {
            book.record(Uuid::from_u128(100 + i as u128), NOW);
        }
        assert_eq!(book.entries.len(), MAX_INBOX_ENTRIES);
        book.prune(NOW + INBOX_RETENTION_MILLIS);
        assert_eq!(book.entries, [] as [MailboxInboxEntry; 0]);
    }

    #[test]
    fn manifest_geometry_bounds_slot_and_lifetime() {
        let sealed = seal(b"hello mailbox");
        let mut bad_slot = sealed.manifest.clone();
        bad_slot.slot = MANIFEST_SLOTS;
        assert!(!bad_slot.is_structurally_valid());
        let mut eternal = sealed.manifest.clone();
        eternal.expires_millis = eternal.created_millis + MAX_MAILBOX_TTL_MILLIS + 1;
        assert!(!eternal.is_structurally_valid());
        // A crafted root yields no segment link and no
        // panic (chunk-count underflow), however broken.
        let mut broken = sealed.manifest.clone();
        broken.segment_count = 3;
        broken.chunk_count = 1;
        assert_eq!(MailboxSegmentManifest::expected(&broken, 2), None);
        assert!(!broken.is_structurally_valid());
    }

    #[test]
    fn slot_plaintext_padding_is_strict() {
        let sealed = seal(b"hello mailbox");
        let mut plain = encode_slot_plaintext(
            STATE_MANIFEST,
            Some(&sealed.manifest),
            sealed.manifest.message_id,
        );
        assert!(decode_slot_plaintext(&plain, 1).is_ok());
        plain[127] = 1;
        assert!(decode_slot_plaintext(&plain, 1).is_err());
        let mut tombstone =
            encode_slot_plaintext(STATE_TOMBSTONE, None, sealed.manifest.message_id);
        assert!(decode_slot_plaintext(&tombstone, 1).is_ok());
        tombstone[24] = 1;
        assert!(decode_slot_plaintext(&tombstone, 1).is_err());
        tombstone[24] = 0;
        tombstone[6] = VERSION_CHAINED;
        assert!(decode_slot_plaintext(&tombstone, 1).is_err());
    }

    #[test]
    fn outbox_upsert_supersedes_same_slot() {
        let entry = |id: u128, slot: u8| MailboxOutboxEntry {
            to_peer: "bob".into(),
            message_id: Uuid::from_u128(id),
            slot,
            epoch: mailbox_epoch(NOW),
            last_seq: 1,
            last_published_millis: NOW,
            expires_millis: NOW + DEFAULT_MAILBOX_TTL_MILLIS,
            payload: b"x".to_vec(),
            kind: MailboxPayloadKind::Envelope,
            media: None,
            session_hash: None,
        };
        let mut book = MailboxOutboxBook::default();
        book.upsert(entry(1, 0));
        book.upsert(entry(2, 0));
        assert_eq!(book.entries.len(), 1);
        assert!(book.contains(Uuid::from_u128(2)));
        book.upsert(entry(3, 1));
        assert_eq!(book.entries.len(), 2);
    }

    #[test]
    fn slot_guards_never_clobber_unknown_or_foreign_occupants() {
        let sealed = seal(b"hello mailbox");
        let mine = sealed.manifest.clone();
        let mut foreign = mine.clone();
        foreign.message_id = Uuid::from_u128(99);
        let live_foreign = ManifestSlotState::Manifest(foreign.clone());
        // Probe timeout: occupant unknown, publish and ack
        // both stand down instead of blindly overwriting.
        assert!(slot_blocks_publish(None, mine.message_id, NOW));
        assert!(!slot_allows_ack(None, mine.message_id));
        // A different live deposit owns the slot.
        assert!(slot_blocks_publish(
            Some(&live_foreign),
            mine.message_id,
            NOW
        ));
        assert!(!slot_allows_ack(Some(&live_foreign), mine.message_id));
        // Expired foreign occupant may be overwritten by a
        // publish, but a stale ack still must not touch it.
        assert!(!slot_blocks_publish(
            Some(&live_foreign),
            mine.message_id,
            foreign.expires_millis
        ));
        // Own manifest / own tombstone / empty slot ack fine;
        // another deposit's tombstone and invalid bytes do not.
        let own = ManifestSlotState::Manifest(mine.clone());
        assert!(!slot_blocks_publish(Some(&own), mine.message_id, NOW));
        assert!(slot_allows_ack(Some(&own), mine.message_id));
        let acked = ManifestSlotState::Tombstone {
            message_id: mine.message_id,
        };
        assert!(slot_blocks_publish(Some(&acked), mine.message_id, NOW));
        assert!(slot_allows_ack(Some(&acked), mine.message_id));
        let foreign_ack = ManifestSlotState::Tombstone {
            message_id: foreign.message_id,
        };
        assert!(!slot_allows_ack(Some(&foreign_ack), mine.message_id));
        assert!(!slot_allows_ack(
            Some(&ManifestSlotState::Invalid),
            mine.message_id
        ));
        assert!(slot_allows_ack(
            Some(&ManifestSlotState::Empty),
            mine.message_id
        ));
        // Nil ids are never a deposit or an ack.
        let mut nil = mine;
        nil.message_id = Uuid::nil();
        assert!(!nil.is_structurally_valid());
        let nil_tombstone = encode_slot_plaintext(STATE_TOMBSTONE, None, Uuid::nil());
        assert!(decode_slot_plaintext(&nil_tombstone, 1).is_err());
        assert!(
            seal_payload(
                &SECRET,
                "alice",
                "bob",
                1,
                mailbox_epoch(NOW),
                Uuid::nil(),
                MailboxPayloadKind::Envelope,
                b"x",
                NOW,
                DEFAULT_MAILBOX_TTL_MILLIS,
                None
            )
            .is_err()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn slice9_residual_manifest_media_kind_serde_and_slot_round_trip() {
        // Old manifest JSON (sealed/persisted before the
        // field existed) parses with media_kind None.
        let old_json = format!(
            "{{\"message_id\":\"00000000-0000-0000-0000-00000000002a\",             \"kind\":\"media_bytes\",\"slot\":1,             \"created_millis\":{NOW},             \"expires_millis\":{},             \"chunk_count\":1,\"sealed_len\":29,             \"sealed_hash\":[{}],\"payload_len\":1,             \"segment_count\":0}}",
            NOW + DEFAULT_MAILBOX_TTL_MILLIS,
            vec!["0"; 32].join(",")
        );
        let legacy: MailboxManifest = serde_json::from_str(&old_json).unwrap();
        assert_eq!(legacy.media_kind, None);
        assert!(legacy.is_structurally_valid());
        // Legacy slot plaintext (zero extension tail)
        // decodes back to exactly that manifest.
        let legacy_plain = encode_slot_plaintext(STATE_MANIFEST, Some(&legacy), legacy.message_id);
        assert_eq!(
            decode_slot_plaintext(&legacy_plain, 1).unwrap(),
            ManifestSlotState::Manifest(legacy.clone())
        );

        // New manifest: JSON round-trip keeps the kind, and
        // the slot plaintext carries it in the extension
        // tail for both legacy-shape and chained roots.
        for (payload_len, segment_count, chunk_count, sealed_len) in [
            (1u64, 0u32, 1u32, 29u64),
            (
                SEGMENT_PLAINTEXT_BYTES as u64 + 1,
                2,
                u32::try_from(mailbox_chunk_count(
                    SEGMENT_PLAINTEXT_BYTES as u64 + 1 + 2 * AEAD_OVERHEAD as u64,
                ))
                .unwrap(),
                SEGMENT_PLAINTEXT_BYTES as u64 + 1 + 2 * AEAD_OVERHEAD as u64,
            ),
        ] {
            let manifest = MailboxManifest {
                message_id: Uuid::from_u128(42),
                kind: MailboxPayloadKind::MediaBytes,
                slot: 1,
                created_millis: NOW,
                expires_millis: NOW + DEFAULT_MAILBOX_TTL_MILLIS,
                chunk_count,
                sealed_len,
                sealed_hash: [7u8; 32],
                payload_len,
                segment_count,
                media_kind: Some("file".to_string()),
            };
            assert!(manifest.is_structurally_valid());
            let json = serde_json::to_string(&manifest).unwrap();
            assert!(json.contains("\"media_kind\":\"file\""));
            assert_eq!(
                serde_json::from_str::<MailboxManifest>(&json).unwrap(),
                manifest
            );
            let plain = encode_slot_plaintext(STATE_MANIFEST, Some(&manifest), manifest.message_id);
            assert_eq!(plain.len(), SLOT_PLAINTEXT_BYTES);
            assert_eq!(
                decode_slot_plaintext(&plain, 1).unwrap(),
                ManifestSlotState::Manifest(manifest)
            );
        }

        // Non-file kinds round-trip too (download-park path
        // keys off the exact value, not mere presence).
        let mut image = legacy.clone();
        image.media_kind = Some("image".to_string());
        let plain = encode_slot_plaintext(STATE_MANIFEST, Some(&image), image.message_id);
        assert_eq!(
            decode_slot_plaintext(&plain, 1).unwrap(),
            ManifestSlotState::Manifest(image)
        );

        // A declared kind that is not allowlisted, or sits
        // on a non-media manifest, is structurally invalid
        // and never decodes as a live manifest.
        for (kind, media_kind) in [
            (MailboxPayloadKind::MediaBytes, "executable"),
            (MailboxPayloadKind::Envelope, "file"),
        ] {
            let mut bad = legacy.clone();
            bad.kind = kind;
            bad.media_kind = Some(media_kind.to_string());
            assert!(!bad.is_structurally_valid());
            // Hand-forge the extension tail the encoder
            // refuses to write.
            let mut plain = encode_slot_plaintext(STATE_MANIFEST, Some(&legacy), legacy.message_id);
            plain[24] = kind.to_byte();
            plain[MEDIA_KIND_EXTENSION_OFFSET] = u8::try_from(media_kind.len()).unwrap();
            plain[MEDIA_KIND_EXTENSION_OFFSET + 1
                ..MEDIA_KIND_EXTENSION_OFFSET + 1 + media_kind.len()]
                .copy_from_slice(media_kind.as_bytes());
            assert!(decode_slot_plaintext(&plain, 1).is_err());
        }
        // Trailing nonzero padding after a valid kind is
        // not a second encoding: refused.
        let mut plain = encode_slot_plaintext(STATE_MANIFEST, Some(&legacy), legacy.message_id);
        plain[MEDIA_KIND_EXTENSION_OFFSET] = 4;
        plain[MEDIA_KIND_EXTENSION_OFFSET + 1..MEDIA_KIND_EXTENSION_OFFSET + 5]
            .copy_from_slice(b"file");
        plain[SLOT_PLAINTEXT_BYTES - 1] = 1;
        assert!(decode_slot_plaintext(&plain, 1).is_err());
    }

    #[test]
    fn epoch_rolls_weekly() {
        assert_eq!(mailbox_epoch(MAILBOX_EPOCH_MILLIS - 1), 0);
        assert_eq!(mailbox_epoch(MAILBOX_EPOCH_MILLIS), 1);
    }
}
