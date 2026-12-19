//! DHT mailbox: serverless "instant send, seen when the
//! recipient comes online" over the public BitTorrent mainline
//! DHT (BEP 44 mutable items), replacing peer custody /
//! store-and-forward carriers entirely. This is the owner's
//! latest directive and supersedes the brief online-only
//! removal: delivery is live when possible, DHT mailbox when
//! the recipient is offline, never a server or carrier.
//!
//! # How it works
//!
//! When the recipient is not reachable live, the sender seals
//! the payload into AEAD-encrypted chunks of at most
//! [`MAX_RECORD_VALUE_BYTES`] and publishes each chunk as a
//! BEP 44 mutable item on the public mainline DHT — the FOSS
//! peer network BitTorrent clients run. Ordinary DHT nodes
//! near each target store a copy (BEP 44 replication,
//! typically the ~8 closest); the publish receipt reports
//! `stored_at`, and storing nowhere is a failure, never
//! reported as sent.
//!
//! There is **no payload size cap**. Chunk and segment
//! indexes are `u32` (the wire-format bound is therefore
//! `u32::MAX` chunks, ~3.7 TiB of payload — a format limit,
//! not a product cap). Payloads past one segment
//! ([`SEGMENT_CHUNKS`] chunks, ~112 KiB — the old total cap,
//! now only the segment span) use **chained segment
//! manifests**: the root manifest in the polled slot names
//! the total chunk/segment counts, and each segment manifest
//! (its own derived BEP 44 slot) covers one segment's chunk
//! range, byte length and BLAKE3, and links to the next
//! segment. Publish order is chunks, then segment manifests,
//! then the root manifest last — the commit point — so a
//! visible root never dangles over unpublished segments.
//! Single-segment payloads keep the legacy shape (no segment
//! records), so deposits at or under the old cap stay
//! fetchable by older builds.
//!
//! [`publish_payload_streaming`] deposits from any
//! [`std::io::Read`] holding at most two segments (~225 KiB)
//! in RAM, and [`fetch_payload_to_writer`] fetches segment
//! by segment into any [`std::io::Write`] (a spool file for
//! large payloads), verifying each segment's hash before
//! writing it and the whole-payload hash at the end. RAM
//! never scales with payload size on either path; DHT
//! lookups/publishes run in bounded batches.
//!
//! Both sides of an established session share a pairwise
//! secret (session handshake hash) and derive, per direction
//! and weekly epoch: [`MANIFEST_SLOTS`] manifest slot keypairs
//! (recipient polls current + previous epoch), one segment
//! slot keypair per (message, segment) and one chunk slot
//! keypair per (message, chunk), so records sit at unrelated
//! targets. Pairwise-derived slot keys also let the
//! recipient sign the tombstone ack the sender polls for.
//! Sender republishes every [`REPUBLISH_INTERVAL_MILLIS`] and
//! on epoch rollover while online: replication maintenance.
//!
//! # Honest limits
//!
//! - **No delivery guarantee.** DHT nodes churn; BEP 44 items
//!   are commonly expired after ~2 h without republish. Sender
//!   offline + recipient online many hours later = copies may
//!   be gone. Expiry (default [`DEFAULT_MAILBOX_TTL_MILLIS`])
//!   is a recipient-enforced bound, not retention promise.
//! - **Cost scales linearly.** ~880 payload bytes per BEP 44
//!   record: a 10 MiB payload is ~12,000 records to publish,
//!   keep seeded and fetch. Unlimited means no artificial
//!   refusal, not instant or free at any size; one missing
//!   chunk means retry next poll, never a partial payload.
//! - **Concurrency.** [`MANIFEST_SLOTS`] in flight per contact
//!   direction; more queue locally. No lifetime cap.
//! - **Metadata.** Nodes see ciphertext sizes/timing/targets
//!   and publisher/lookup IPs. Targets rotate weekly and are
//!   unlinkable without the pairwise secret.
//! - Requires an established session and DHT discovery on.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::time::Duration;

use aether_crypto::aead::{decrypt, derive_key, encrypt};
use aether_p2p::{MAX_RECORD_VALUE_BYTES, RecordLookup, RendezvousDht};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Manifest slots per contact direction per epoch.
pub const MANIFEST_SLOTS: u8 = 8;
/// Mailbox epoch length (7 days, matching the default TTL:
/// the recipient polls current + previous epoch, so a deposit
/// stays findable for its whole life even if the sender goes
/// offline right after depositing; targets are secret-derived,
/// so a week-stable target is unattributable to outsiders).
pub const MAILBOX_EPOCH_MILLIS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Longest TTL a caller may request.
pub const MAX_MAILBOX_TTL_MILLIS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Alias: sender republish cadence while online.
pub const MAILBOX_REPUBLISH_INTERVAL_MILLIS: u64 = REPUBLISH_INTERVAL_MILLIS;
/// Default recipient-enforced expiry (7 days); DHT retention
/// is usually far shorter without republishing.
pub const DEFAULT_MAILBOX_TTL_MILLIS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Sender republish cadence while online.
pub const REPUBLISH_INTERVAL_MILLIS: u64 = 30 * 60 * 1000;
/// Recipient poll cadence while online.
pub const MAILBOX_POLL_INTERVAL_MILLIS: u64 = 60 * 1000;
const HEADER_LEN: usize = 6 + 1 + 1;
const AEAD_OVERHEAD: usize = 12 + 16;
/// Payload bytes one chunk carries.
pub const CHUNK_PLAINTEXT_BYTES: usize = MAX_RECORD_VALUE_BYTES - HEADER_LEN - AEAD_OVERHEAD;
/// Chunks one chained segment manifest covers. This was the
/// old total payload cap (~112 KiB); it is now only the
/// segment span — segment count is `u32`, so total payload
/// size is bounded by the `u32` chunk index (~3.7 TiB), not
/// by any product cap.
pub const SEGMENT_CHUNKS: u32 = 128;
/// Payload bytes one full segment carries (~112 KiB).
pub const SEGMENT_PLAINTEXT_BYTES: usize = CHUNK_PLAINTEXT_BYTES * SEGMENT_CHUNKS as usize;
/// DHT publishes/lookups in flight at once on the streaming
/// paths: bounded concurrency, so a huge deposit neither
/// serialises on one round-trip per chunk nor floods the
/// DHT client with unbounded parallel queries.
const RECORD_BATCH: usize = 16;
/// Per-record receipts retained in a publish receipt. The
/// aggregate (`items`, `min_stored_at`) always covers every
/// record and the weakest record is always retained, so
/// health maths stays exact; retaining millions of receipts
/// for a huge deposit would make RAM scale with payload.
const RETAINED_RECORD_RECEIPTS: usize = 256;

const MAGIC: &[u8; 6] = b"AEMB01";
const VERSION: u8 = 1;
const KIND_MANIFEST: u8 = 1;
const KIND_CHUNK: u8 = 2;
const KIND_TOMBSTONE: u8 = 3;
const KIND_SEGMENT: u8 = 4;
const SLOT_INFO: &[u8] = b"aether dht mailbox slot v1";
const PAYLOAD_INFO: &[u8] = b"aether dht mailbox payload v1";
const MANIFEST_INFO: &[u8] = b"aether dht mailbox manifest v1";
const SEGMENT_INFO: &[u8] = b"aether dht mailbox segment v1";

/// Errors from the DHT mailbox.
#[derive(Debug, thiserror::Error)]
pub enum DhtMailboxError {
    /// Malformed mailbox data or argument.
    #[error("invalid DHT mailbox data: {0}")]
    Invalid(String),
    /// Payload exceeds the `u32` chunk-index wire bound
    /// (~3.7 TiB), or a single sealed value exceeds the
    /// BEP 44 record limit. There is no smaller cap.
    #[error("mailbox payload too large: {0} bytes")]
    TooLarge(u64),
    /// The DHT operation itself failed.
    #[error("DHT mailbox transport failed: {0}")]
    Transport(String),
    /// Streaming reader/writer failed.
    #[error("mailbox stream io failed: {0}")]
    Io(#[from] std::io::Error),
    /// Underlying crypto failed.
    #[error("crypto error: {0}")]
    Crypto(#[from] aether_crypto::CryptoError),
}

/// Result type for this module.
pub type Result<T> = std::result::Result<T, DhtMailboxError>;

/// Alias used by the storage-check helper.
pub type MailboxError = DhtMailboxError;

fn invalid(message: impl Into<String>) -> DhtMailboxError {
    DhtMailboxError::Invalid(message.into())
}

impl From<aether_p2p::P2pError> for DhtMailboxError {
    fn from(error: aether_p2p::P2pError) -> Self {
        Self::Transport(error.to_string())
    }
}

/// What a mailbox payload carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxPayloadKind {
    /// A full message envelope (JSON), ready to ingest.
    Envelope,
    /// A [`MediaPointer`] JSON.
    MediaPointer,
    /// An SOS custom frame (alert / cancel / ack JSON, see
    /// `sos_mailbox`): deposited for trusted-circle members
    /// not reached live, fetched when they come online.
    SosFrame,
}

/// Pointer to media whose bytes stay off the DHT.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaPointer {
    /// Message this pointer belongs to.
    pub message_id: Uuid,
    /// Conversation the message belongs to.
    pub conversation_id: Uuid,
    /// Media record id on the sender.
    pub media_id: String,
    /// BLAKE3 hex of the media bytes.
    pub blake3_hex: String,
    /// Media size in bytes.
    pub size_bytes: u64,
    /// File name for display, if any.
    pub file_name: Option<String>,
    /// Message kind string.
    pub kind: String,
}

/// Chunks needed for `payload_len` payload bytes (at least
/// one, so an empty payload still has a commit record).
/// Returned as `u64`; callers sealing a deposit check it
/// fits the `u32` wire index.
#[must_use]
pub fn mailbox_chunk_count(payload_len: u64) -> u64 {
    payload_len
        .div_ceil(CHUNK_PLAINTEXT_BYTES as u64)
        .max(1)
}

/// Segment manifests needed for `chunk_count` chunks.
#[must_use]
pub fn mailbox_segment_count(chunk_count: u32) -> u32 {
    chunk_count.div_ceil(SEGMENT_CHUNKS).max(1)
}

/// Exact plaintext length chunk `index` must carry for a
/// payload of `payload_len` bytes. `None` out of range.
#[must_use]
pub fn mailbox_chunk_len(payload_len: u64, index: u32) -> Option<usize> {
    if u64::from(index) >= mailbox_chunk_count(payload_len) {
        return None;
    }
    let start = u64::from(index) * CHUNK_PLAINTEXT_BYTES as u64;
    let remaining = payload_len.saturating_sub(start);
    usize::try_from(remaining.min(CHUNK_PLAINTEXT_BYTES as u64)).ok()
}

fn hash_hex_ok(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Root manifest published in a manifest slot, sealed under
/// the pairwise secret. For chained deposits this is the
/// commit record naming the totals; the per-segment detail
/// lives in [`MailboxSegmentManifest`] records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxManifest {
    /// Message id (also derives chunk/segment slots).
    pub message_id: Uuid,
    /// Payload kind.
    pub kind: MailboxPayloadKind,
    /// Total chunk count (`u32` wire index; no smaller cap).
    pub chunk_count: u32,
    /// Total payload length.
    pub payload_len: u64,
    /// BLAKE3 hex of the whole payload.
    pub payload_blake3_hex: String,
    /// Publish time (Unix millis).
    pub created_millis: u64,
    /// Recipient-enforced expiry (Unix millis).
    pub expires_millis: u64,
    /// Chained segment manifests covering this payload.
    /// `0` = legacy single-segment shape (payload at or
    /// under one segment, no segment records published);
    /// absent in manifests written by older builds.
    #[serde(default)]
    pub segment_count: u32,
}

impl MailboxManifest {
    /// Whether the manifest is structurally sane: chunk
    /// count exactly covering the payload length, segment
    /// count matching the chain shape, well-formed hash,
    /// expiry not before creation. No size cap is applied —
    /// a `u32::MAX`-chunk manifest is structurally valid;
    /// fetching it is bounded by records actually present.
    #[must_use]
    pub fn is_structurally_valid(&self) -> bool {
        self.chunk_count >= 1
            && u64::from(self.chunk_count) == mailbox_chunk_count(self.payload_len)
            && hash_hex_ok(&self.payload_blake3_hex)
            && self.expires_millis >= self.created_millis
            && if self.segment_count == 0 {
                self.chunk_count <= SEGMENT_CHUNKS
            } else {
                self.segment_count == mailbox_segment_count(self.chunk_count)
            }
    }

    /// Whether still acceptable at `now`.
    #[must_use]
    pub fn is_live(&self, now_millis: u64) -> bool {
        now_millis <= self.expires_millis && self.is_structurally_valid()
    }

    /// Whether this deposit uses chained segment manifests.
    #[must_use]
    pub fn is_chained(&self) -> bool {
        self.segment_count > 0
    }
}

/// One link of the chained manifest: covers
/// [`SEGMENT_CHUNKS`] chunks (fewer for the last segment),
/// sealed in its own derived BEP 44 slot, pointing at the
/// next segment. The chain is verified link by link against
/// the root manifest on fetch — a segment that does not
/// exactly match its expected range/length/next-link is
/// rejected, never partially trusted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxSegmentManifest {
    /// Message id this segment belongs to.
    pub message_id: Uuid,
    /// Segment index in the chain (`u32`).
    pub segment_index: u32,
    /// First chunk index this segment covers.
    pub start_chunk: u32,
    /// Chunks this segment covers (≤ [`SEGMENT_CHUNKS`]).
    pub chunk_count: u32,
    /// Payload bytes this segment covers.
    pub payload_len: u64,
    /// BLAKE3 hex of this segment's payload bytes.
    pub payload_blake3_hex: String,
    /// Next segment in the chain, `None` on the last link.
    pub next_segment: Option<u32>,
    /// Recipient-enforced expiry (matches the root).
    pub expires_millis: u64,
}

impl MailboxSegmentManifest {
    /// The segment shape the root manifest demands at
    /// `segment_index`, with `payload_blake3_hex` filled in
    /// by the sealer. `None` when the root has no such
    /// segment (legacy shape or index out of range).
    #[must_use]
    pub fn expected(root: &MailboxManifest, segment_index: u32) -> Option<Self> {
        if root.segment_count == 0 || segment_index >= root.segment_count {
            return None;
        }
        let start_chunk = segment_index.checked_mul(SEGMENT_CHUNKS)?;
        let chunk_count = SEGMENT_CHUNKS.min(root.chunk_count - start_chunk);
        let start_byte = u64::from(start_chunk) * CHUNK_PLAINTEXT_BYTES as u64;
        let payload_len = root
            .payload_len
            .saturating_sub(start_byte)
            .min(SEGMENT_PLAINTEXT_BYTES as u64);
        Some(Self {
            message_id: root.message_id,
            segment_index,
            start_chunk,
            chunk_count,
            payload_len,
            payload_blake3_hex: String::new(),
            next_segment: (segment_index + 1 < root.segment_count)
                .then_some(segment_index + 1),
            expires_millis: root.expires_millis,
        })
    }

    /// Whether this link exactly matches the shape the root
    /// demands (hash well-formed; the hash itself is
    /// verified against the fetched segment bytes).
    #[must_use]
    pub fn matches_root(&self, root: &MailboxManifest) -> bool {
        hash_hex_ok(&self.payload_blake3_hex)
            && Self::expected(root, self.segment_index).is_some_and(|expected| {
                self.message_id == expected.message_id
                    && self.start_chunk == expected.start_chunk
                    && self.chunk_count == expected.chunk_count
                    && self.payload_len == expected.payload_len
                    && self.next_segment == expected.next_segment
                    && self.expires_millis == expected.expires_millis
            })
    }
}

/// Mailbox epoch containing `now_millis`.
#[must_use]
pub fn mailbox_epoch(now_millis: u64) -> u64 {
    now_millis / MAILBOX_EPOCH_MILLIS
}

fn direction_info(from_peer: &str, to_peer: &str, what: &[u8]) -> Vec<u8> {
    let mut info = SLOT_INFO.to_vec();
    info.push(0);
    info.extend_from_slice(what);
    info.push(0);
    info.extend_from_slice(from_peer.as_bytes());
    info.push(0);
    info.extend_from_slice(to_peer.as_bytes());
    info
}

fn slot_seed(
    secret: &[u8; 32],
    from_peer: &str,
    to_peer: &str,
    epoch: u64,
    what: &[u8],
) -> [u8; 32] {
    derive_key(
        secret,
        &epoch.to_be_bytes(),
        &direction_info(from_peer, to_peer, what),
    )
}

/// Signing seed for a manifest slot; both sides derive it,
/// recipient signs the tombstone with it.
#[must_use]
pub fn manifest_slot_seed(
    secret: &[u8; 32],
    from_peer: &str,
    to_peer: &str,
    epoch: u64,
    slot: u8,
) -> [u8; 32] {
    let mut what = b"manifest".to_vec();
    what.push(slot);
    slot_seed(secret, from_peer, to_peer, epoch, &what)
}

/// Signing seed for chunk `index` of `message_id`. Indexes
/// that fit `u16` keep the legacy derivation (deposits at or
/// under the old cap stay fetchable by older builds); larger
/// indexes use a distinct `u32` domain.
#[must_use]
pub fn chunk_slot_seed(
    secret: &[u8; 32],
    from_peer: &str,
    to_peer: &str,
    epoch: u64,
    message_id: Uuid,
    index: u32,
) -> [u8; 32] {
    let mut what = Vec::new();
    if let Ok(legacy) = u16::try_from(index) {
        what.extend_from_slice(b"chunk");
        what.extend_from_slice(message_id.as_bytes());
        what.extend_from_slice(&legacy.to_be_bytes());
    } else {
        what.extend_from_slice(b"chunk-u32-v2");
        what.extend_from_slice(message_id.as_bytes());
        what.extend_from_slice(&index.to_be_bytes());
    }
    slot_seed(secret, from_peer, to_peer, epoch, &what)
}

/// Signing seed for segment manifest `segment_index` of
/// `message_id` in the chained-manifest chain.
#[must_use]
pub fn segment_slot_seed(
    secret: &[u8; 32],
    from_peer: &str,
    to_peer: &str,
    epoch: u64,
    message_id: Uuid,
    segment_index: u32,
) -> [u8; 32] {
    let mut what = b"segment".to_vec();
    what.extend_from_slice(message_id.as_bytes());
    what.extend_from_slice(&segment_index.to_be_bytes());
    slot_seed(secret, from_peer, to_peer, epoch, &what)
}

fn slot_public(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Chunk AEAD key. Legacy single-segment deposits use the
/// message-bound key older builds derive; chained deposits
/// bind the chunk index into the key, so a chunk replayed
/// at another index never opens.
fn chunk_key(secret: &[u8; 32], message_id: Uuid, index: u32, chained: bool) -> [u8; 32] {
    if chained {
        let mut info = PAYLOAD_INFO.to_vec();
        info.extend_from_slice(b" chunk ");
        info.extend_from_slice(&index.to_be_bytes());
        derive_key(secret, message_id.as_bytes(), &info)
    } else {
        derive_key(secret, message_id.as_bytes(), PAYLOAD_INFO)
    }
}

fn manifest_key(
    secret: &[u8; 32],
    from_peer: &str,
    to_peer: &str,
    epoch: u64,
    slot: u8,
) -> [u8; 32] {
    let mut info = MANIFEST_INFO.to_vec();
    info.push(0);
    info.extend_from_slice(from_peer.as_bytes());
    info.push(0);
    info.extend_from_slice(to_peer.as_bytes());
    info.push(slot);
    derive_key(secret, &epoch.to_be_bytes(), &info)
}

fn segment_key(secret: &[u8; 32], message_id: Uuid, segment_index: u32) -> [u8; 32] {
    let mut info = SEGMENT_INFO.to_vec();
    info.push(0);
    info.extend_from_slice(&segment_index.to_be_bytes());
    derive_key(secret, message_id.as_bytes(), &info)
}

fn seal_value(kind: u8, key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    // Header is magic/version/kind only: the message id lives
    // inside the sealed plaintext (manifest JSON / tombstone
    // body) or in the chunk key derivation, never in clear, so
    // an observer cannot link a deposit's records by id.
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.push(kind);
    let sealed = encrypt(key, plaintext, &header)?;
    let mut value = header;
    value.extend_from_slice(&sealed);
    if value.len() > MAX_RECORD_VALUE_BYTES {
        return Err(DhtMailboxError::TooLarge(value.len() as u64));
    }
    Ok(value)
}

fn open_value(expected_kind: u8, key: &[u8; 32], value: &[u8]) -> Result<Option<Vec<u8>>> {
    if value.len() < HEADER_LEN + AEAD_OVERHEAD
        || &value[..6] != MAGIC
        || value[6] != VERSION
        || value[7] != expected_kind
    {
        return Ok(None);
    }
    let plaintext = decrypt(key, &value[HEADER_LEN..], &value[..HEADER_LEN])?;
    Ok(Some(plaintext))
}

fn validate_deposit(slot: u8, from_peer: &str, to_peer: &str, ttl_millis: u64) -> Result<()> {
    if slot >= MANIFEST_SLOTS {
        return Err(invalid("manifest slot out of range"));
    }
    if from_peer.is_empty() || to_peer.is_empty() || from_peer == to_peer {
        return Err(invalid("mailbox sender and recipient must differ"));
    }
    if ttl_millis == 0 || ttl_millis > MAX_MAILBOX_TTL_MILLIS {
        return Err(invalid("mailbox TTL out of range"));
    }
    Ok(())
}

/// One sealed chunk ready to publish.
#[derive(Clone, Debug)]
pub struct SealedChunk {
    /// Chunk index (`u32`).
    pub index: u32,
    /// BEP 44 signing seed for this chunk's slot.
    pub slot_seed: [u8; 32],
    /// Sealed value (≤ [`MAX_RECORD_VALUE_BYTES`]).
    pub value: Vec<u8>,
}

/// One sealed segment manifest ready to publish.
#[derive(Clone, Debug)]
pub struct SealedSegment {
    /// Segment index in the chain (`u32`).
    pub index: u32,
    /// BEP 44 signing seed for this segment's slot.
    pub slot_seed: [u8; 32],
    /// Sealed value (≤ [`MAX_RECORD_VALUE_BYTES`]).
    pub value: Vec<u8>,
    /// The segment manifest inside the sealed value.
    pub manifest: MailboxSegmentManifest,
}

/// Seal one payload chunk. `plaintext` must fit one chunk;
/// `chained` selects the index-bound key chained deposits
/// use (legacy single-segment deposits pass `false`).
///
/// # Errors
/// Oversized plaintext or crypto failure.
#[allow(clippy::too_many_arguments)]
pub fn seal_chunk(
    secret: &[u8; 32],
    from_peer: &str,
    to_peer: &str,
    epoch: u64,
    message_id: Uuid,
    index: u32,
    chained: bool,
    plaintext: &[u8],
) -> Result<SealedChunk> {
    if plaintext.len() > CHUNK_PLAINTEXT_BYTES {
        return Err(DhtMailboxError::TooLarge(plaintext.len() as u64));
    }
    Ok(SealedChunk {
        index,
        slot_seed: chunk_slot_seed(secret, from_peer, to_peer, epoch, message_id, index),
        value: seal_value(
            KIND_CHUNK,
            &chunk_key(secret, message_id, index, chained),
            plaintext,
        )?,
    })
}

/// Seal one chained segment manifest record.
///
/// # Errors
/// Crypto failure, or the manifest JSON exceeding one
/// BEP 44 record (it is ~250 bytes; this cannot trigger
/// for a well-formed segment manifest).
pub fn seal_segment_manifest(
    secret: &[u8; 32],
    from_peer: &str,
    to_peer: &str,
    epoch: u64,
    segment: &MailboxSegmentManifest,
) -> Result<SealedSegment> {
    let json =
        serde_json::to_vec(segment).map_err(|e| invalid(format!("segment encode: {e}")))?;
    Ok(SealedSegment {
        index: segment.segment_index,
        slot_seed: segment_slot_seed(
            secret,
            from_peer,
            to_peer,
            epoch,
            segment.message_id,
            segment.segment_index,
        ),
        value: seal_value(
            KIND_SEGMENT,
            &segment_key(secret, segment.message_id, segment.segment_index),
            &json,
        )?,
        manifest: segment.clone(),
    })
}

/// Open one fetched segment manifest value and verify the
/// link against the root manifest. `Ok(None)` when the
/// value is not a segment record at all.
///
/// # Errors
/// Tampered value, or a link that does not exactly match
/// the root's expected range/length/next-segment.
pub fn open_segment_manifest(
    secret: &[u8; 32],
    root: &MailboxManifest,
    segment_index: u32,
    value: &[u8],
) -> Result<Option<MailboxSegmentManifest>> {
    let key = segment_key(secret, root.message_id, segment_index);
    let Some(json) = open_value(KIND_SEGMENT, &key, value)? else {
        return Ok(None);
    };
    let segment: MailboxSegmentManifest =
        serde_json::from_slice(&json).map_err(|e| invalid(format!("segment decode: {e}")))?;
    if segment.segment_index != segment_index || !segment.matches_root(root) {
        return Err(invalid("segment manifest does not match root chain"));
    }
    Ok(Some(segment))
}
