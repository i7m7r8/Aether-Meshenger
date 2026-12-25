//! First-contact DHT bootstrap: signed identity/prekey record +
//! sealed contact-request deposit on the public mainline DHT
//! (BEP 44 chunked records), so two phones behind hard CGNAT
//! can establish a session with **no direct dial and no
//! volunteer relay**.
//!
//! # Why this exists
//!
//! An invite carries only the endpoint id and the identity
//! fingerprint — no keys. Before this module, identity exchange
//! and the Noise/PQXDH handshake needed a live dial (or a third
//! volunteer relay), and the contact request is ratchet-encrypted
//! so it cannot precede the session. A CGNAT pair with no
//! volunteer therefore never exchanged keys, never handshaked,
//! and the request sat queued forever (`DIAL_FAILED` — dial to
//! peer failed") while both phones showed DHT Connected. The
//! pairwise DHT mailbox cannot help pre-session: its secret is
//! the session handshake hash.
//!
//! # Design
//!
//! Two record families, both chunked over BEP 44 mutable items
//! (values ≤ [`MAX_RECORD_VALUE_BYTES`]) under slot keys derived
//! deterministically from the owner's identity fingerprint +
//! kind + daily epoch + slot + chunk index. Anyone who knows a
//! fingerprint can derive the slots — that is the point: the
//! requester knows nothing else. Slot keys are therefore public
//! knowledge and authenticate nothing; authenticity is inner:
//!
//! 1. **Identity record** (owner-published, refreshed while
//!    online): the owner's *signed-only* prekey bundle (identity
//!    keys + signed prekey, no one-time prekeys — a public bundle
//!    cannot allocate one-time prekeys per requester, so the
//!    session is flagged signed-only, never silent) plus the
//!    endpoint id, hybrid-signed by the owner. A fetcher verifies
//!    the bundle signature, that the bundle fingerprint equals
//!    the invite fingerprint, and freshness before encapsulating.
//! 2. **Inbox deposit** (requester-published into one of
//!    [`INBOX_SLOTS`] slots of the recipient, chosen by
//!    sender/recipient fingerprint hash so retries overwrite the
//!    sender's own slot): a sealed payload carrying the sender's
//!    public identity, endpoint id, the handshake Initiate frame
//!    (with its PQXDH prekey trailer) and the contact-request
//!    frame JSON. Sealed under a fresh encapsulation to the
//!    recipient's signed prekey (separate from the session
//!    trailer encapsulation), hybrid-signed by the sender inside
//!    the seal. The recipient polls its own slots, unseals,
//!    verifies, installs the responder session via the normal
//!    `accept_session` path, surfaces the contact request through
//!    the normal contact gate, and deposits the Respond frame
//!    back into the requester's inbox (sealed to the requester's
//!    identity KEM key) so the requester completes the session
//!    with no dial either. After that both sides hold the
//!    handshake hash and the ordinary pairwise mailbox carries
//!    the request/accept/message traffic.
//!
//! # Honest limits
//!
//! - Slot squatting: anyone knowing a fingerprint can publish
//!   garbage into its slots with a newer seq. Garbage fails the
//!   inner signature/hash checks and is reported `Invalid`, never
//!   trusted; daily epoch rotation bounds a squat to the current
//!   epoch and fetch/poll covers every epoch a valid record
//!   can sit in (routine inbox poll: current + previous, with
//!   an archive sweep over the whole deposit TTL).
//!   A determined squatter who re-squats every epoch can deny
//!   this bootstrap path (availability only — never impersonate:
//!   the identity record must verify against the invite
//!   fingerprint and deposits must unseal + verify). Direct dial
//!   and volunteer relay remain parallel paths.
//! - DHT retention is best-effort: records churn out within
//!   hours. The owner republishes the identity record while
//!   online; the requester republishes its deposit while the
//!   request is pending. A deposit whose sender goes offline
//!   for good stays fetchable for its whole TTL via the
//!   archive inbox sweep, as long as storing nodes retain it;
//!   past the TTL the request needs the sender back online,
//!   exactly like a Signal prekey fetch against a dead
//!   server, except there is no server.
//! - Privacy: publishing an identity record reveals the owner's
//!   identity keys + endpoint id to anyone who learns the
//!   fingerprint (they could already confirm presence via
//!   rendezvous announce), and deposit timing/sizes are visible
//!   to storing nodes. Deposit contents are sealed; the sender's
//!   identity is inside the seal, not in the clear. Nothing here
//!   runs with DHT discovery off in Settings.
//! - Spam: anyone can seal garbage to a signed prekey; the
//!   recipient spends one decapsulation + AEAD open per deposit
//!   slot per poll. Bounded by [`INBOX_SLOTS`] × 2 epochs and
//!   deposit-id dedupe in the app; a deposit that unseals still
//!   faces the blocked check and the contact-request gate
//!   (pending-incoming until the user accepts).

use std::time::Duration;

use aether_crypto::aead::{decrypt, derive_key, encrypt};
use aether_crypto::kem::HybridKemPublicKey;
use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use aether_crypto::{Identity, PublicIdentity};
use aether_p2p::{
    DhtRecordStore, HandshakeFrame, MAX_RECORD_VALUE_BYTES, RecordLookup, RecordReceipt,
};
use ed25519_dalek::SigningKey;
use futures::stream::{FuturesUnordered, StreamExt};
use zeroize::Zeroizing;

use crate::prekeys::{PrekeyBundle, PrekeyEncapsulation, encapsulate_to_bundle};

/// Slot-key epoch: records rotate daily; fetch/poll covers
/// every epoch a still-valid record can sit in
/// ([`record_fetch_epochs`]).
pub const FIRST_CONTACT_EPOCH_MILLIS: u64 = 24 * 60 * 60 * 1000;
/// Inbox slots per recipient per epoch. A sender's slot is a
/// deterministic hash of the sender/recipient fingerprint pair,
/// so distinct senders spread and one sender's retries overwrite
/// its own deposit instead of flooding slots.
pub const INBOX_SLOTS: u8 = 8;
/// Slots in each kind's half of the inbox: Initiate deposits
/// own `0..INBOX_SLOTS_PER_KIND`, Respond deposits own
/// `INBOX_SLOTS_PER_KIND..INBOX_SLOTS`. The partition stops
/// an Initiate keeper and a Respond keeper addressed to the
/// same recipient from phase-locking / overwriting each
/// other in one shared slot (one record per slot): in glare
/// both keepers republish at keeper cadence and whoever
/// published last owned the only slot the recipient polled
/// for that pair. Polling still covers all [`INBOX_SLOTS`]
/// slots, so deposits from older builds in either half are
/// still ingested.
pub const INBOX_SLOTS_PER_KIND: u8 = INBOX_SLOTS / 2;
/// Deposit lifetime. The sender republishes into the current
/// epoch while pending; past this the deposit is refused.
pub const DEPOSIT_TTL_MILLIS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Identity-record lifetime cap (the signed prekey's own expiry
/// may cut it shorter). The owner republishes while online.
pub const IDENTITY_RECORD_TTL_MILLIS: u64 = 2 * 24 * 60 * 60 * 1000;
/// Clock skew tolerated on record/deposit timestamps.
pub const FIRST_CONTACT_MAX_SKEW_MILLIS: u64 = 5 * 60 * 1000;
/// Largest chunked-record payload accepted (identity record
/// ~13 KiB, deposit ~16 KiB; the bound stops a squatter manifest
/// claiming megabytes of chunk fetches).
pub const MAX_FIRST_CONTACT_PAYLOAD_BYTES: usize = 64 * 1024;
/// Concurrent BEP 44 chunk operations in flight.
const DHT_WINDOW: usize = 8;

const MANIFEST_MAGIC: &[u8; 6] = b"AEFC01";
const IDENTITY_MAGIC: &[u8; 6] = b"AEFI01";
const DEPOSIT_MAGIC: &[u8; 6] = b"AEFD01";
const PLAINTEXT_MAGIC: &[u8; 6] = b"AEFP01";
const VERSION: u8 = 1;
const SLOT_CONTEXT: &str = "aether first contact slot v1";
const IDENTITY_SIGNATURE_DOMAIN: &[u8] = b"aether first contact identity record v1";
const DEPOSIT_SIGNATURE_DOMAIN: &[u8] = b"aether first contact deposit v1";
const DEPOSIT_SEAL_INFO: &[u8] = b"aether first contact deposit seal v1";
/// Serialised hybrid signature length (Ed25519 + ML-DSA-65).
const SIGNATURE_LEN: usize = 3_373;
/// Longest endpoint id / contact JSON accepted in a deposit.
const MAX_ENDPOINT_ID_BYTES: usize = 128;
const MAX_CONTACT_JSON_BYTES: usize = 64 * 1024;
/// Longest ephemeral-room redeem frame JSON accepted in a
/// deposit. The real frame (kind + room id + 64-hex token,
/// JSON-escaped inside the custom frame) is ~200 bytes; the
/// cap is generous headroom, not a second payload channel.
pub const MAX_ROOM_REDEEM_JSON_BYTES: usize = 1024;
/// Deposit-plaintext version carrying a room redeem. Plaintext
/// without one stays [`VERSION`] byte-for-byte, so old peers
/// keep unsealing ordinary deposits and new peers keep
/// unsealing old deposits; only a redeem-carrying deposit
/// (a feature old peers cannot act on anyway — their strict
/// magic/version + trailing-bytes parse refuses it whole
/// rather than surfacing a request whose room never burns)
/// uses the new version. The outer deposit/manifest/identity
/// versions are unchanged.
const PLAINTEXT_VERSION_ROOM_REDEEM: u8 = 2;

/// Errors from first-contact DHT operations.
#[derive(Debug, thiserror::Error)]
pub enum FirstContactError {
    /// Caller input or a fetched record failed validation.
    #[error("invalid first-contact data: {0}")]
    Invalid(String),
    /// Sealing/unsealing or signature verification failed.
    #[error("first-contact crypto failed: {0}")]
    Crypto(String),
    /// The DHT operation itself failed.
    #[error("first-contact DHT transport failed: {0}")]
    Transport(String),
}

/// Result type for this module.
pub type Result<T> = std::result::Result<T, FirstContactError>;

fn invalid(message: impl Into<String>) -> FirstContactError {
    FirstContactError::Invalid(message.into())
}

impl From<aether_p2p::P2pError> for FirstContactError {
    fn from(error: aether_p2p::P2pError) -> Self {
        Self::Transport(error.to_string())
    }
}

impl From<aether_crypto::CryptoError> for FirstContactError {
    fn from(error: aether_crypto::CryptoError) -> Self {
        Self::Crypto(error.to_string())
    }
}

impl From<crate::prekeys::PrekeyError> for FirstContactError {
    fn from(error: crate::prekeys::PrekeyError) -> Self {
        Self::Invalid(error.to_string())
    }
}

/// Epoch index for `now_millis`.
#[must_use]
pub fn first_contact_epoch(now_millis: u64) -> u64 {
    now_millis / FIRST_CONTACT_EPOCH_MILLIS
}

/// Publish stamp for a chunked record: never older than the
/// real clock at publish time. Callers capture `now` at round
/// start and may await minutes of chunk puts; a stale seq
/// loses BEP 44 seq comparison on nodes holding a newer
/// version of the same slot keys, mixing manifest/chunks from
/// two payloads into a permanently Invalid slot. The epoch is
/// derived from the same stamp, so a round straddling midnight
/// publishes into the epoch the recipient actually polls.
#[must_use]
pub fn publish_stamp(caller_now_millis: u64, real_now_millis: u64) -> u64 {
    caller_now_millis.max(real_now_millis)
}

/// Epochs a fetch must cover for a record family with
/// `ttl_millis` lifetime, newest first. A record published
/// in the last millisecond of epoch E stays valid until the
/// last millisecond of epoch E + ttl/epoch, so fetching
/// only current + previous epoch made every 2-day-TTL
/// fingerprint record (identity, membership, revocation)
/// unreachable for up to a day of its signed life whenever
/// the owner stayed offline after publishing — the deposit
/// create then read `RecordNotFound` for a record that was
/// still valid. The channel descriptor fetch already
/// covered three epochs for the same reason; this is the
/// shared rule (deposit archive poll: 7-day TTL, 8 epochs).
#[must_use]
pub fn record_fetch_epochs(now_millis: u64, ttl_millis: u64) -> Vec<u64> {
    let epoch = first_contact_epoch(now_millis);
    let back = ttl_millis / FIRST_CONTACT_EPOCH_MILLIS;
    // Current epoch FIRST: callers treat index 0 as the
    // current epoch and stop on its match. Fetching the
    // never-published next epoch first made every identity
    // fetch scan an empty slot on the real DHT (seconds of
    // lookup time each) before the live record, exhausting
    // the scan deadline. E+1 follows for an owner clock
    // ahead of ours (published into the next epoch), older
    // epochs last, newest first.
    let mut epochs = vec![epoch, epoch.saturating_add(1)];
    epochs.extend((1..=back).filter_map(|offset| epoch.checked_sub(offset)));
    epochs
}

/// Parse a 64-hex identity fingerprint into its 32 bytes.
fn fingerprint_bytes(fingerprint_hex: &str) -> Result<[u8; 32]> {
    let hex = fingerprint_hex.trim().to_ascii_lowercase();
    if hex.len() != 64 {
        return Err(invalid("fingerprint must be 64 hex chars"));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| invalid("fingerprint is not hex"))?;
    }
    Ok(out)
}

/// Which record family a chunked slot set belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstContactRecordKind {
    /// Owner-published signed identity/prekey record (slot 0).
    Identity,
    /// Sender-published sealed deposit in a recipient inbox slot.
    Inbox,
    /// Owner-published signed device-membership record (slot 0):
    /// current device ids + primary flag only, so peers learn
    /// link/revocation with no live session (Jami device
    /// announce / revocation-list mechanism). See
    /// [`crate::device_membership_dht`].
    Devices,
    /// Owner-published signed public-channel descriptor
    /// (slot 0), keyed by a hash of the channel id instead of
    /// an identity fingerprint — a joiner knows the id from
    /// the link before knowing the owner. See
    /// [`crate::channel_dht`].
    ChannelDescriptor,
}

impl FirstContactRecordKind {
    fn to_byte(self) -> u8 {
        match self {
            Self::Identity => 1,
            Self::Inbox => 2,
            Self::Devices => 3,
            Self::ChannelDescriptor => 4,
        }
    }
    fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::Identity),
            2 => Ok(Self::Inbox),
            3 => Ok(Self::Devices),
            4 => Ok(Self::ChannelDescriptor),
            other => Err(invalid(format!(
                "unknown first-contact record kind {other}"
            ))),
        }
    }
}

/// BEP 44 signing seed for one chunk slot. Publicly derivable
/// from the fingerprint by design (see module docs); the inner
/// signatures are the authentication.
fn slot_seed(
    fingerprint: &[u8; 32],
    kind: FirstContactRecordKind,
    epoch: u64,
    slot: u8,
    chunk_index: u16,
) -> Zeroizing<[u8; 32]> {
    let mut material = Vec::with_capacity(32 + 1 + 8 + 1 + 2);
    material.extend_from_slice(fingerprint);
    material.push(kind.to_byte());
    material.extend_from_slice(&epoch.to_be_bytes());
    material.push(slot);
    material.extend_from_slice(&chunk_index.to_be_bytes());
    Zeroizing::new(blake3::derive_key(SLOT_CONTEXT, &material))
}

fn slot_public_key(
    fingerprint: &[u8; 32],
    kind: FirstContactRecordKind,
    epoch: u64,
    slot: u8,
    chunk_index: u16,
) -> [u8; 32] {
    SigningKey::from_bytes(&slot_seed(fingerprint, kind, epoch, slot, chunk_index))
        .verifying_key()
        .to_bytes()
}

/// Manifest describing one chunked payload (the chunk-0 value).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkManifest {
    /// Record family.
    pub kind: FirstContactRecordKind,
    /// Inbox slot (0 for identity records).
    pub slot: u8,
    /// Epoch the record was published under.
    pub epoch: u64,
    /// Total payload length.
    pub total_len: u32,
    /// Payload chunk records (indexes `1..=chunk_count`).
    pub chunk_count: u16,
    /// When sealed/built, Unix millis.
    pub created_millis: u64,
    /// When the record stops being valid, Unix millis.
    pub expires_millis: u64,
    /// BLAKE3 of the whole payload.
    pub payload_hash: [u8; 32],
}

impl ChunkManifest {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(71);
        out.extend_from_slice(MANIFEST_MAGIC);
        out.push(VERSION);
        out.push(self.kind.to_byte());
        out.push(self.slot);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.total_len.to_be_bytes());
        out.extend_from_slice(&self.chunk_count.to_be_bytes());
        out.extend_from_slice(&self.created_millis.to_be_bytes());
        out.extend_from_slice(&self.expires_millis.to_be_bytes());
        out.extend_from_slice(&self.payload_hash);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 71 || &bytes[..6] != MANIFEST_MAGIC || bytes[6] != VERSION {
            return Err(invalid("bad first-contact manifest magic/version/length"));
        }
        let read_u64 = |range: std::ops::Range<usize>| {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[range]);
            u64::from_be_bytes(buf)
        };
        let mut payload_hash = [0u8; 32];
        payload_hash.copy_from_slice(&bytes[39..71]);
        let manifest = Self {
            kind: FirstContactRecordKind::from_byte(bytes[7])?,
            slot: bytes[8],
            epoch: read_u64(9..17),
            total_len: u32::from_be_bytes([bytes[17], bytes[18], bytes[19], bytes[20]]),
            chunk_count: u16::from_be_bytes([bytes[21], bytes[22]]),
            created_millis: read_u64(23..31),
            expires_millis: read_u64(31..39),
            payload_hash,
        };
        // Geometry cross-check before any chunk fetch: counts
        // must exactly cover the length, the length is bounded,
        // and the lifetime is sane. A squatter manifest claiming
        // a huge payload must not turn into a fetch storm.
        let expected_chunks = (manifest.total_len as usize).div_ceil(MAX_RECORD_VALUE_BYTES);
        if manifest.total_len == 0
            || manifest.total_len as usize > MAX_FIRST_CONTACT_PAYLOAD_BYTES
            || manifest.chunk_count as usize != expected_chunks
            || manifest.expires_millis <= manifest.created_millis
            || manifest.expires_millis - manifest.created_millis
                > DEPOSIT_TTL_MILLIS.max(IDENTITY_RECORD_TTL_MILLIS)
        {
            return Err(invalid("first-contact manifest geometry inconsistent"));
        }
        Ok(manifest)
    }

    /// Whether live at `now_millis` (with skew tolerance).
    #[must_use]
    pub fn is_live(&self, now_millis: u64) -> bool {
        self.expires_millis > now_millis
            && self.created_millis <= now_millis.saturating_add(FIRST_CONTACT_MAX_SKEW_MILLIS)
    }
}

/// Split a payload into (manifest value, chunk values).
fn encode_chunk_values(
    kind: FirstContactRecordKind,
    slot: u8,
    epoch: u64,
    payload: &[u8],
    created_millis: u64,
    expires_millis: u64,
) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    if payload.is_empty() || payload.len() > MAX_FIRST_CONTACT_PAYLOAD_BYTES {
        return Err(invalid("first-contact payload size out of range"));
    }
    let chunks: Vec<Vec<u8>> = payload
        .chunks(MAX_RECORD_VALUE_BYTES)
        .map(<[u8]>::to_vec)
        .collect();
    let manifest = ChunkManifest {
        kind,
        slot,
        epoch,
        total_len: u32::try_from(payload.len()).map_err(|_| invalid("payload too large"))?,
        chunk_count: u16::try_from(chunks.len()).map_err(|_| invalid("too many chunks"))?,
        created_millis,
        expires_millis,
        payload_hash: *blake3::hash(payload).as_bytes(),
    };
    Ok((manifest.encode(), chunks))
}

/// Reassemble + hash-verify a payload from its chunk values.
fn decode_chunk_values(manifest: &ChunkManifest, chunks: &[Vec<u8>]) -> Result<Vec<u8>> {
    if chunks.len() != manifest.chunk_count as usize {
        return Err(invalid("first-contact chunk count mismatch"));
    }
    let mut payload = Vec::with_capacity(manifest.total_len as usize);
    for (index, chunk) in chunks.iter().enumerate() {
        let last = index + 1 == chunks.len();
        if chunk.is_empty()
            || chunk.len() > MAX_RECORD_VALUE_BYTES
            || (!last && chunk.len() != MAX_RECORD_VALUE_BYTES)
        {
            return Err(invalid("first-contact chunk size inconsistent"));
        }
        payload.extend_from_slice(chunk);
    }
    if payload.len() != manifest.total_len as usize
        || *blake3::hash(&payload).as_bytes() != manifest.payload_hash
    {
        return Err(invalid("first-contact payload hash mismatch"));
    }
    Ok(payload)
}

/// Publish one chunked record: chunks first (parallel window),
/// manifest last as the commit point. `seq` is the publish
/// millis; a republish must use a newer seq than any previous
/// version of the same slots. Returns the weakest receipt
/// (`stored_at == 0` = reached nobody, retry — never report as
/// published).
///
/// # Errors
/// Bad fingerprint/payload, or a chunk publish transport failure
/// (manifest is then not published, so no dangling manifest
/// points at chunks this attempt never stored).
#[allow(clippy::too_many_arguments)]
pub async fn publish_chunked(
    dht: &dyn DhtRecordStore,
    fingerprint_hex: &str,
    kind: FirstContactRecordKind,
    slot: u8,
    epoch: u64,
    payload: &[u8],
    created_millis: u64,
    expires_millis: u64,
    seq_millis: u64,
) -> Result<RecordReceipt> {
    fn note(weakest: &mut Option<RecordReceipt>, receipt: RecordReceipt) {
        if weakest
            .as_ref()
            .is_none_or(|w| receipt.stored_at < w.stored_at)
        {
            *weakest = Some(receipt);
        }
    }
    let fingerprint = fingerprint_bytes(fingerprint_hex)?;
    let (manifest_value, chunks) =
        encode_chunk_values(kind, slot, epoch, payload, created_millis, expires_millis)?;
    let seq = i64::try_from(seq_millis).map_err(|_| invalid("seq out of range"))?;
    let mut weakest: Option<RecordReceipt> = None;
    // Per-chunk retry: a deposit/identity record is 14-17
    // chunks and the manifest only publishes when EVERY chunk
    // stored somewhere. The old all-or-nothing pass aborted
    // on the first transport error and voided the whole
    // record when one chunk stored at 0 nodes; the keeper
    // then rotated slot and discarded the partial progress,
    // so on mobile/CGNAT DHT one bad neighbourhood per pass
    // meant the contact request never existed. Retry only
    // the failed / stored-nowhere chunks in place (same
    // slot, same seq — identical signed values, idempotent)
    // for a few rounds before giving up honestly.
    let mut outstanding: Vec<usize> = (0..chunks.len()).collect();
    let mut last_error: Option<FirstContactError> = None;
    for _round in 0..4 {
        if outstanding.is_empty() {
            break;
        }
        // Chunks in a sliding window: one slow storing node
        // must not serialise the whole record behind it.
        let mut pending = FuturesUnordered::new();
        let mut next = 0usize;
        let mut retry: Vec<usize> = Vec::new();
        loop {
            while next < outstanding.len() && pending.len() < DHT_WINDOW {
                let index = outstanding[next];
                next += 1;
                let seed = slot_seed(
                    &fingerprint,
                    kind,
                    epoch,
                    slot,
                    u16::try_from(index + 1).map_err(|_| invalid("chunk index overflow"))?,
                );
                let value = chunks[index].clone();
                pending.push(
                    async move { (index, dht.publish_record(&seed, None, &value, seq).await) },
                );
            }
            match pending.next().await {
                Some((index, Ok(receipt))) => {
                    if receipt.stored_at == 0 {
                        retry.push(index);
                    } else {
                        // Only stored receipts count toward the
                        // weakest: a chunk that stored nowhere
                        // in round 1 but landed on retry must
                        // not void the manifest below.
                        note(&mut weakest, receipt);
                    }
                }
                Some((index, Err(e))) => {
                    retry.push(index);
                    last_error = Some(e.into());
                }
                None => break,
            }
        }
        outstanding = retry;
    }
    if !outstanding.is_empty() {
        // Still missing chunks after in-place retries: no
        // manifest (below), honest weakest receipt. A pure
        // transport failure with nothing stored at all keeps
        // surfacing as an error for the caller's backoff.
        if weakest.is_none()
            && let Some(error) = last_error
        {
            return Err(error);
        }
        return Ok(RecordReceipt {
            target: weakest.map_or([0; 20], |receipt| receipt.target),
            stored_at: 0,
        });
    }
    // P0: a chunk that stored nowhere must not leave a
    // dangling manifest pointing at missing chunks (the
    // receiver then reads Invalid forever and the sender
    // believes it published). Report the honest weakest
    // receipt (stored_at == 0) and publish no manifest;
    // the caller's faster republish retry re-puts chunks.
    if weakest
        .as_ref()
        .is_none_or(|receipt| receipt.stored_at == 0)
    {
        return Ok(weakest.unwrap_or(RecordReceipt {
            target: [0; 20],
            stored_at: 0,
        }));
    }
    let manifest_seed = slot_seed(&fingerprint, kind, epoch, slot, 0);
    // The manifest is the commit point: retry it in place
    // too, or one stored-nowhere manifest voids 17 good
    // chunk puts exactly like the old chunk pass did.
    let mut receipt = dht
        .publish_record(&manifest_seed, None, &manifest_value, seq)
        .await?;
    for _ in 0..3 {
        if receipt.stored_at > 0 {
            break;
        }
        receipt = dht
            .publish_record(&manifest_seed, None, &manifest_value, seq)
            .await?;
    }
    note(&mut weakest, receipt);
    Ok(weakest.unwrap_or(receipt))
}

/// Outcome of fetching one chunked record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkedFetch {
    /// Verified payload (hash-checked; inner signature checks
    /// are the caller's layer).
    Found {
        /// The manifest that described the payload.
        manifest: ChunkManifest,
        /// Payload bytes.
        payload: Vec<u8>,
    },
    /// DHT answered: no record in this slot/epoch.
    NotFound,
    /// Bytes present but failed validation (squatter garbage,
    /// expired, hash mismatch) — distinct from absent.
    /// urgent-rx: carries a static diagnostic reason so the
    /// receiver log names *why* a slot is Invalid instead of
    /// silently swallowing the BEP44 outcome.
    Invalid(&'static str),
    /// No answer in time; says nothing about existence.
    TimedOut,
}

/// Fetch one chunked record by fingerprint/kind/slot/epoch.
///
/// # Errors
/// Only a malformed fingerprint; DHT outcomes are values.
pub async fn fetch_chunked(
    dht: &dyn DhtRecordStore,
    fingerprint_hex: &str,
    kind: FirstContactRecordKind,
    slot: u8,
    epoch: u64,
    now_millis: u64,
    timeout: Duration,
) -> Result<ChunkedFetch> {
    let fingerprint = fingerprint_bytes(fingerprint_hex)?;
    let manifest_key = slot_public_key(&fingerprint, kind, epoch, slot, 0);
    let manifest = match dht.lookup_record(&manifest_key, None, timeout).await {
        RecordLookup::Found(record) => match ChunkManifest::decode(&record.value) {
            Ok(manifest)
                if manifest.kind == kind && manifest.slot == slot && manifest.epoch == epoch =>
            {
                if manifest.is_live(now_millis) {
                    manifest
                } else {
                    // Expired (or not yet valid) at the source:
                    // absent, not forged. The slot still carries
                    // a genuine manifest until its epoch rotates
                    // out of the fetch window, so it must read
                    // as NotFound rather than Invalid.
                    return Ok(ChunkedFetch::NotFound);
                }
            }
            _ => {
                return Ok(ChunkedFetch::Invalid(
                    "manifest decode/kind/slot/epoch/expiry",
                ));
            } // urgent-rx
        },
        RecordLookup::NotFound => return Ok(ChunkedFetch::NotFound),
        RecordLookup::TimedOut => return Ok(ChunkedFetch::TimedOut),
    };
    // Chunks in parallel; a missing chunk is an incomplete
    // (invalid) record, a timed-out chunk is unknown.
    let mut pending = FuturesUnordered::new();
    for index in 0..manifest.chunk_count {
        let key = slot_public_key(&fingerprint, kind, epoch, slot, index + 1);
        pending.push(async move { (index, dht.lookup_record(&key, None, timeout).await) });
    }
    let mut chunks: Vec<Option<Vec<u8>>> = vec![None; manifest.chunk_count as usize];
    let mut timed_out = false;
    while let Some((index, outcome)) = pending.next().await {
        match outcome {
            RecordLookup::Found(record) => chunks[index as usize] = Some(record.value),
            // Manifest found but a chunk absent: incomplete
            // propagation (or a chunk put that stored
            // nowhere), not proof of forgery. Report
            // TimedOut (unknown) so callers retry instead
            // of recording a definitive Invalid/processed.
            RecordLookup::NotFound => return Ok(ChunkedFetch::TimedOut),
            RecordLookup::TimedOut => timed_out = true,
        }
    }
    if timed_out {
        return Ok(ChunkedFetch::TimedOut);
    }
    let chunks: Vec<Vec<u8>> = chunks
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default();
    match decode_chunk_values(&manifest, &chunks) {
        Ok(payload) => Ok(ChunkedFetch::Found { manifest, payload }),
        Err(_) => Ok(ChunkedFetch::Invalid("chunk geometry/hash mismatch")), // urgent-rx
    }
}

// ---------------------------------------------------------------------------
// Identity record
// ---------------------------------------------------------------------------

/// A verified owner identity record fetched from the DHT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityRecord {
    /// Owner endpoint id (iroh) at publish time.
    pub endpoint_id: String,
    /// Signed-only prekey bundle (identity + signed prekey).
    pub bundle: PrekeyBundle,
    /// When built, Unix millis.
    pub created_millis: u64,
    /// When it stops being valid, Unix millis.
    pub expires_millis: u64,
}

fn write_field(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(field);
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| invalid("truncated first-contact record"))?;
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }
    fn magic(&mut self, magic: [u8; 6]) -> Result<()> {
        self.magic_any(magic, &[VERSION]).map(|_| ())
    }
    fn magic_any(&mut self, magic: [u8; 6], versions: &[u8]) -> Result<u8> {
        if self.take(6)? != magic.as_slice() {
            return Err(invalid("bad first-contact magic/version"));
        }
        let version = self.take(1)?[0];
        if !versions.contains(&version) {
            return Err(invalid("bad first-contact magic/version"));
        }
        Ok(version)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> Result<u64> {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(buf))
    }
    fn field(&mut self, max_len: usize) -> Result<Vec<u8>> {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(self.take(4)?);
        let len = u32::from_be_bytes(buf) as usize;
        if len > max_len {
            return Err(invalid("first-contact field too large"));
        }
        Ok(self.take(len)?.to_vec())
    }
    fn field_exact(&mut self, len: usize) -> Result<Vec<u8>> {
        let field = self.field(len)?;
        if field.len() != len {
            return Err(invalid("first-contact field has wrong length"));
        }
        Ok(field)
    }
    fn finish(&self) -> Result<()> {
        if self.offset != self.bytes.len() {
            return Err(invalid("trailing bytes in first-contact record"));
        }
        Ok(())
    }
}

/// Build the identity-record payload for `identity` + its
/// signed-only `bundle`. The bundle must belong to the identity,
/// carry no one-time prekeys (a public record cannot allocate
/// them per requester), and verify fresh at `now_millis`.
///
/// # Errors
/// Bundle/identity mismatch, one-time prekeys present, stale
/// bundle, or a bad endpoint id.
pub fn build_identity_record(
    identity: &Identity,
    bundle: &PrekeyBundle,
    endpoint_id: &str,
    now_millis: u64,
) -> Result<Vec<u8>> {
    if endpoint_id.is_empty() || endpoint_id.len() > MAX_ENDPOINT_ID_BYTES {
        return Err(invalid("endpoint id size out of range"));
    }
    if bundle.fingerprint() != identity.fingerprint() {
        return Err(invalid("prekey bundle belongs to a different identity"));
    }
    if !bundle.one_time_prekeys.is_empty() {
        return Err(invalid(
            "identity record bundle must be signed-only (no one-time prekeys)",
        ));
    }
    bundle.verify(now_millis, Some(&identity.fingerprint()))?;
    let expires_millis = now_millis
        .saturating_add(IDENTITY_RECORD_TTL_MILLIS)
        .min(bundle.signed_prekey.expires_at_millis);
    let bundle_bytes = bundle.to_bytes();
    let mut signed = Vec::new();
    signed.extend_from_slice(IDENTITY_SIGNATURE_DOMAIN);
    write_field(&mut signed, endpoint_id.as_bytes());
    signed.extend_from_slice(&now_millis.to_be_bytes());
    signed.extend_from_slice(&expires_millis.to_be_bytes());
    signed.extend_from_slice(blake3::hash(&bundle_bytes).as_bytes());
    let signature = identity.sign(&signed).to_bytes();
    let mut out = Vec::new();
    out.extend_from_slice(IDENTITY_MAGIC);
    out.push(VERSION);
    write_field(&mut out, endpoint_id.as_bytes());
    out.extend_from_slice(&now_millis.to_be_bytes());
    out.extend_from_slice(&expires_millis.to_be_bytes());
    write_field(&mut out, &bundle_bytes);
    write_field(&mut out, &signature);
    Ok(out)
}

/// Parse + verify an identity-record payload against the
/// expected invite fingerprint. Never encapsulate to a bundle
/// that has not passed this (or `PrekeyBundle::verify` with the
/// same expected fingerprint).
///
/// # Errors
/// Malformed record, fingerprint mismatch, expired record or
/// bundle, one-time prekeys present, or signature failure.
pub fn parse_identity_record(
    bytes: &[u8],
    expected_fingerprint: &str,
    now_millis: u64,
) -> Result<IdentityRecord> {
    let mut reader = Reader::new(bytes);
    reader.magic(*IDENTITY_MAGIC)?;
    let endpoint_id = String::from_utf8(reader.field(MAX_ENDPOINT_ID_BYTES)?)
        .map_err(|_| invalid("endpoint id is not UTF-8"))?;
    if endpoint_id.is_empty() {
        return Err(invalid("empty endpoint id in identity record"));
    }
    let created_millis = reader.u64()?;
    let expires_millis = reader.u64()?;
    let bundle_bytes = reader.field(MAX_FIRST_CONTACT_PAYLOAD_BYTES)?;
    let signature = reader.field_exact(SIGNATURE_LEN)?;
    reader.finish()?;
    if expires_millis <= now_millis
        || created_millis > now_millis.saturating_add(FIRST_CONTACT_MAX_SKEW_MILLIS)
        || expires_millis <= created_millis
        || expires_millis - created_millis > IDENTITY_RECORD_TTL_MILLIS
    {
        return Err(invalid("identity record expired or not yet valid"));
    }
    let bundle = PrekeyBundle::from_bytes(&bundle_bytes)?;
    if !bundle.one_time_prekeys.is_empty() {
        return Err(invalid(
            "identity record bundle carries one-time prekeys (refused)",
        ));
    }
    bundle.verify(now_millis, Some(expected_fingerprint))?;
    let mut signed = Vec::new();
    signed.extend_from_slice(IDENTITY_SIGNATURE_DOMAIN);
    write_field(&mut signed, endpoint_id.as_bytes());
    signed.extend_from_slice(&created_millis.to_be_bytes());
    signed.extend_from_slice(&expires_millis.to_be_bytes());
    signed.extend_from_slice(blake3::hash(&bundle_bytes).as_bytes());
    let verifying = HybridVerifyingKey::from_bytes(&bundle.identity.signing_public)?;
    let signature = HybridSignature::from_bytes(&signature)?;
    HybridSigningKeypair::verify(&verifying, &signed, &signature)?;
    Ok(IdentityRecord {
        endpoint_id,
        bundle,
        created_millis,
        expires_millis,
    })
}

/// Publish (or refresh) our identity record under the current
/// epoch. Returns the weakest chunk receipt.
///
/// # Errors
/// As [`build_identity_record`] / [`publish_chunked`].
pub async fn publish_identity_record(
    dht: &dyn DhtRecordStore,
    identity: &Identity,
    bundle: &PrekeyBundle,
    endpoint_id: &str,
    now_millis: u64,
) -> Result<RecordReceipt> {
    let payload = build_identity_record(identity, bundle, endpoint_id, now_millis)?;
    let expires_millis = now_millis
        .saturating_add(IDENTITY_RECORD_TTL_MILLIS)
        .min(bundle.signed_prekey.expires_at_millis);
    let stamp = publish_stamp(now_millis, crate::now_millis());
    publish_chunked(
        dht,
        &identity.fingerprint(),
        FirstContactRecordKind::Identity,
        0,
        first_contact_epoch(stamp),
        &payload,
        now_millis,
        expires_millis,
        stamp,
    )
    .await
}

/// Outcome of fetching a peer's identity record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityRecordFetch {
    /// Verified record (bundle fingerprint == queried fingerprint).
    Found(Box<IdentityRecord>),
    /// No record in any epoch a valid record can sit in.
    NotFound,
    /// Records present but none verified (squatter/expired).
    Invalid,
    /// No conclusive answer in time.
    TimedOut,
}

/// Fetch + verify the identity record for `fingerprint_hex`
/// (every epoch a still-valid record can sit in, newest
/// first — see [`record_fetch_epochs`]). This is the prekey
/// fetch a CGNAT requester runs instead of dialling: the
/// returned bundle is verified against the invite
/// fingerprint, so a squatter can deny but never
/// impersonate.
///
/// # Errors
/// Only a malformed fingerprint.
pub async fn fetch_identity_record(
    dht: &dyn DhtRecordStore,
    fingerprint_hex: &str,
    now_millis: u64,
    timeout: Duration,
) -> Result<IdentityRecordFetch> {
    let mut saw_invalid = false;
    let mut saw_timeout = false;
    for candidate in record_fetch_epochs(now_millis, IDENTITY_RECORD_TTL_MILLIS) {
        match fetch_chunked(
            dht,
            fingerprint_hex,
            FirstContactRecordKind::Identity,
            0,
            candidate,
            now_millis,
            timeout,
        )
        .await?
        {
            ChunkedFetch::Found { payload, .. } => {
                match parse_identity_record(&payload, fingerprint_hex, now_millis) {
                    Ok(record) => return Ok(IdentityRecordFetch::Found(Box::new(record))),
                    Err(_) => saw_invalid = true,
                }
            }
            ChunkedFetch::NotFound => {}
            ChunkedFetch::Invalid(_) => saw_invalid = true, // urgent-rx
            ChunkedFetch::TimedOut => saw_timeout = true,
        }
    }
    Ok(if saw_invalid {
        IdentityRecordFetch::Invalid
    } else if saw_timeout {
        IdentityRecordFetch::TimedOut
    } else {
        IdentityRecordFetch::NotFound
    })
}

// ---------------------------------------------------------------------------
// Inbox deposit
// ---------------------------------------------------------------------------

/// What a deposit carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepositKind {
    /// Requester → recipient: handshake Initiate + contact request.
    Initiate,
    /// Recipient → requester: handshake Respond.
    Respond,
}

impl DepositKind {
    fn to_byte(self) -> u8 {
        match self {
            Self::Initiate => 1,
            Self::Respond => 2,
        }
    }
    fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::Initiate),
            2 => Ok(Self::Respond),
            other => Err(invalid(format!("unknown deposit kind {other}"))),
        }
    }
}

/// How a deposit payload was sealed (outer header, in the clear;
/// contents stay sealed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepositSeal {
    /// Fresh encapsulation to the recipient's signed prekey
    /// (Initiate deposits). The recipient decapsulates it with
    /// its prekey store to derive the seal key.
    SignedPrekey(PrekeyEncapsulation),
    /// KEM ciphertext to the recipient's long-term identity KEM
    /// key (Respond deposits; the responder knows the requester's
    /// identity keys from the Initiate deposit but not its
    /// prekey bundle).
    IdentityKem(Vec<u8>),
}

/// Outer deposit header: everything the recipient needs to
/// unseal, nothing about the sender.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositHeader {
    /// Initiate or Respond.
    pub kind: DepositKind,
    /// Seal mode + public encapsulation/ciphertext.
    pub seal: DepositSeal,
    /// When sealed, Unix millis.
    pub created_millis: u64,
    /// When it stops being valid, Unix millis.
    pub expires_millis: u64,
    /// BLAKE3 of the whole sealed payload (dedupe key).
    pub deposit_id: [u8; 32],
}

/// An unsealed, signature-verified deposit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstContactDeposit {
    /// Initiate or Respond.
    pub kind: DepositKind,
    /// Sender endpoint id (iroh).
    pub sender_endpoint_id: String,
    /// Sender public identity (fingerprint derived from it).
    pub sender_identity: PublicIdentity,
    /// Handshake frame bytes (`HandshakeFrame::to_bytes`).
    pub handshake_frame: Vec<u8>,
    /// Contact-request frame JSON (Initiate deposits only).
    pub contact_frame_json: Option<String>,
    /// Ephemeral-room redeem frame JSON (Initiate deposits
    /// only): the scanner's one-time-room redemption proof,
    /// carried inside the seal so the issuer burns the room
    /// and surfaces Accept pre-session instead of waiting
    /// for a ratchet session that hard CGNAT may never form.
    /// Serialised `CustomFrame` JSON; the app dispatches it
    /// through the same background redeem handler as a
    /// ratchet-carried proof, authenticated here by the
    /// deposit signature + recipient binding.
    pub room_redeem_json: Option<String>,
    /// When sealed, Unix millis.
    pub created_millis: u64,
    /// When it stops being valid, Unix millis.
    pub expires_millis: u64,
}

impl FirstContactDeposit {
    /// Sender identity fingerprint.
    #[must_use]
    pub fn sender_fingerprint(&self) -> String {
        self.sender_identity.fingerprint()
    }
}

/// A sealed deposit ready to publish into the recipient inbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedDeposit {
    /// Chunked-record payload bytes.
    pub payload: Vec<u8>,
    /// BLAKE3 of `payload` (dedupe/republish identity).
    pub deposit_id: [u8; 32],
    /// When sealed, Unix millis.
    pub created_millis: u64,
    /// When it stops being valid, Unix millis.
    pub expires_millis: u64,
}

/// Inbox slot for a sender→recipient pair and deposit kind:
/// deterministic, so a sender's retries/republishes overwrite
/// its own slot and distinct senders spread across slots.
/// Kinds partition the inbox 4+4 (see
/// [`INBOX_SLOTS_PER_KIND`]): Initiate lands in `0..4`,
/// Respond in `4..8`, exactly `INBOX_SLOTS_PER_KIND` above
/// the same pair's Initiate slot, so the two keepers can
/// never overwrite each other. The within-half index is the
/// legacy slot modulo the half size (`hash % 4` equals the
/// old `hash % 8 % 4`), so a legacy persisted base slot
/// normalises into its kind's half by `% INBOX_SLOTS_PER_KIND`.
/// Fingerprints are canonicalised (trim + lowercase, exactly
/// as `fingerprint_bytes` parses them for the slot keys)
/// before hashing: a non-canonical spelling from an invite
/// pin, username claim or membership list must land in the
/// same slot as the canonical fingerprint, or one sender
/// phase-locks two slots and its retries stop overwriting
/// its own deposit.
#[must_use]
pub fn inbox_slot(sender_fingerprint: &str, recipient_fingerprint: &str, kind: DepositKind) -> u8 {
    let mut material = Vec::with_capacity(64);
    material.extend_from_slice(sender_fingerprint.trim().to_ascii_lowercase().as_bytes());
    material.extend_from_slice(recipient_fingerprint.trim().to_ascii_lowercase().as_bytes());
    let hash = blake3::derive_key("aether first contact inbox slot v1", &material);
    let within_half = hash[0] % INBOX_SLOTS_PER_KIND;
    match kind {
        DepositKind::Initiate => within_half,
        DepositKind::Respond => within_half + INBOX_SLOTS_PER_KIND,
    }
}

#[allow(clippy::too_many_arguments)]
fn deposit_plaintext(
    sender: &Identity,
    sender_endpoint_id: &str,
    recipient_fingerprint: &str,
    kind: DepositKind,
    handshake_frame: &[u8],
    contact_frame_json: Option<&str>,
    room_redeem_json: Option<&str>,
    created_millis: u64,
    expires_millis: u64,
) -> Result<Vec<u8>> {
    // The handshake frame kind must match the deposit kind, so a
    // deposit can never smuggle a Respond into the Initiate path
    // (or vice versa) past the app's dispatch.
    match (kind, HandshakeFrame::from_bytes(handshake_frame)) {
        (DepositKind::Initiate, Ok(HandshakeFrame::Initiate(_)))
        | (DepositKind::Respond, Ok(HandshakeFrame::Respond(_))) => {}
        _ => return Err(invalid("handshake frame kind does not match deposit kind")),
    }
    if sender_endpoint_id.is_empty() || sender_endpoint_id.len() > MAX_ENDPOINT_ID_BYTES {
        return Err(invalid("sender endpoint id size out of range"));
    }
    if contact_frame_json.is_some_and(|json| json.len() > MAX_CONTACT_JSON_BYTES) {
        return Err(invalid("contact frame JSON too large"));
    }
    if kind == DepositKind::Respond && contact_frame_json.is_some() {
        return Err(invalid("respond deposit must not carry a contact frame"));
    }
    if room_redeem_json
        .is_some_and(|json| json.is_empty() || json.len() > MAX_ROOM_REDEEM_JSON_BYTES)
    {
        return Err(invalid("room redeem JSON size out of range"));
    }
    if kind == DepositKind::Respond && room_redeem_json.is_some() {
        return Err(invalid("respond deposit must not carry a room redeem"));
    }
    let public = sender.to_public_identity();
    let mut out = Vec::new();
    out.extend_from_slice(PLAINTEXT_MAGIC);
    // Redeem-carrying plaintext is v2 (see
    // PLAINTEXT_VERSION_ROOM_REDEEM); everything else keeps
    // the exact v1 bytes old peers already unseal.
    out.push(if room_redeem_json.is_some() {
        PLAINTEXT_VERSION_ROOM_REDEEM
    } else {
        VERSION
    });
    out.push(kind.to_byte());
    write_field(&mut out, sender_endpoint_id.as_bytes());
    write_field(&mut out, &public.signing_public);
    write_field(&mut out, &public.kem_public);
    write_field(&mut out, handshake_frame);
    match contact_frame_json {
        Some(json) => {
            out.push(1);
            write_field(&mut out, json.as_bytes());
        }
        None => out.push(0),
    }
    if let Some(json) = room_redeem_json {
        // v2 only: flag + field, inside the signed prefix so
        // the redeem is bound to this sender + recipient
        // exactly like the contact frame.
        out.push(1);
        write_field(&mut out, json.as_bytes());
    }
    out.extend_from_slice(&created_millis.to_be_bytes());
    out.extend_from_slice(&expires_millis.to_be_bytes());
    // Signature over the whole plaintext prefix, bound to the
    // recipient fingerprint so a deposit cannot be replayed into
    // a third party's inbox as if addressed to them.
    let mut signed = Vec::new();
    signed.extend_from_slice(DEPOSIT_SIGNATURE_DOMAIN);
    write_field(&mut signed, recipient_fingerprint.as_bytes());
    signed.extend_from_slice(&out);
    let signature = sender.sign(&signed).to_bytes();
    write_field(&mut out, &signature);
    Ok(out)
}

fn seal_deposit_payload(
    kind: DepositKind,
    seal: &DepositSeal,
    secret: &Zeroizing<[u8; 32]>,
    recipient_fingerprint: &str,
    plaintext: &[u8],
    created_millis: u64,
    expires_millis: u64,
) -> Result<SealedDeposit> {
    let key = derive_key(
        &**secret,
        recipient_fingerprint.as_bytes(),
        DEPOSIT_SEAL_INFO,
    );
    let mut aad = DEPOSIT_SIGNATURE_DOMAIN.to_vec();
    aad.extend_from_slice(recipient_fingerprint.as_bytes());
    aad.push(kind.to_byte());
    let ciphertext =
        encrypt(&key, plaintext, &aad).map_err(|e| FirstContactError::Crypto(e.to_string()))?;
    let mut out = Vec::new();
    out.extend_from_slice(DEPOSIT_MAGIC);
    out.push(VERSION);
    out.push(kind.to_byte());
    match seal {
        DepositSeal::SignedPrekey(encapsulation) => {
            out.push(1);
            write_field(&mut out, &encapsulation.to_bytes());
        }
        DepositSeal::IdentityKem(ciphertext_bytes) => {
            out.push(2);
            write_field(&mut out, ciphertext_bytes);
        }
    }
    out.extend_from_slice(&created_millis.to_be_bytes());
    out.extend_from_slice(&expires_millis.to_be_bytes());
    write_field(&mut out, &ciphertext);
    if out.len() > MAX_FIRST_CONTACT_PAYLOAD_BYTES {
        return Err(invalid("sealed deposit exceeds payload bound"));
    }
    Ok(SealedDeposit {
        deposit_id: *blake3::hash(&out).as_bytes(),
        payload: out,
        created_millis,
        expires_millis,
    })
}

/// Seal an Initiate deposit (handshake Initiate + contact
/// request) to the recipient's verified signed-only bundle. The
/// seal encapsulation is fresh and separate from the session
/// trailer encapsulation inside the Initiate frame.
///
/// # Errors
/// Bundle verification failure, one-time prekeys in the bundle
/// (identity-record bundles are signed-only), or bad inputs.
#[allow(clippy::too_many_arguments)]
pub fn seal_initiate_deposit(
    sender: &Identity,
    sender_endpoint_id: &str,
    recipient_bundle: &PrekeyBundle,
    handshake_frame: &[u8],
    contact_frame_json: &str,
    now_millis: u64,
) -> Result<SealedDeposit> {
    seal_initiate_deposit_with_room_redeem(
        sender,
        sender_endpoint_id,
        recipient_bundle,
        handshake_frame,
        contact_frame_json,
        None,
        now_millis,
    )
}

/// [`seal_initiate_deposit`] plus the scanner's ephemeral-room
/// redeem frame JSON inside the seal, so the issuer burns the
/// one-time room and surfaces Accept on deposit ingest,
/// pre-session. `None` is byte-identical to
/// [`seal_initiate_deposit`] (plaintext v1); `Some` uses
/// plaintext v2, refused whole by pre-redeem peers.
///
/// # Errors
/// As [`seal_initiate_deposit`], plus an empty/oversized
/// redeem JSON ([`MAX_ROOM_REDEEM_JSON_BYTES`]).
#[allow(clippy::too_many_arguments)]
pub fn seal_initiate_deposit_with_room_redeem(
    sender: &Identity,
    sender_endpoint_id: &str,
    recipient_bundle: &PrekeyBundle,
    handshake_frame: &[u8],
    contact_frame_json: &str,
    room_redeem_json: Option<&str>,
    now_millis: u64,
) -> Result<SealedDeposit> {
    if !recipient_bundle.one_time_prekeys.is_empty() {
        return Err(invalid(
            "initiate deposit bundle must be signed-only (identity record)",
        ));
    }
    let recipient_fingerprint = recipient_bundle.fingerprint();
    let (secret, encapsulation) =
        encapsulate_to_bundle(recipient_bundle, now_millis, Some(&recipient_fingerprint))?;
    let expires_millis = now_millis.saturating_add(DEPOSIT_TTL_MILLIS);
    let plaintext = deposit_plaintext(
        sender,
        sender_endpoint_id,
        &recipient_fingerprint,
        DepositKind::Initiate,
        handshake_frame,
        Some(contact_frame_json),
        room_redeem_json,
        now_millis,
        expires_millis,
    )?;
    seal_deposit_payload(
        DepositKind::Initiate,
        &DepositSeal::SignedPrekey(encapsulation),
        &secret,
        &recipient_fingerprint,
        &plaintext,
        now_millis,
        expires_millis,
    )
}

/// Seal a Respond deposit (handshake Respond) to the requester's
/// identity KEM key, learned from its Initiate deposit.
///
/// # Errors
/// Bad recipient identity keys or inputs.
pub fn seal_respond_deposit(
    sender: &Identity,
    sender_endpoint_id: &str,
    recipient_identity: &PublicIdentity,
    handshake_frame: &[u8],
    now_millis: u64,
) -> Result<SealedDeposit> {
    let recipient_fingerprint = recipient_identity.fingerprint();
    let kem_public = HybridKemPublicKey::from_bytes(&recipient_identity.kem_public)?;
    let (secret, kem_ciphertext) = Identity::encapsulate_to(&kem_public)?;
    let expires_millis = now_millis.saturating_add(DEPOSIT_TTL_MILLIS);
    let plaintext = deposit_plaintext(
        sender,
        sender_endpoint_id,
        &recipient_fingerprint,
        DepositKind::Respond,
        handshake_frame,
        None,
        None,
        now_millis,
        expires_millis,
    )?;
    seal_deposit_payload(
        DepositKind::Respond,
        &DepositSeal::IdentityKem(kem_ciphertext),
        &secret,
        &recipient_fingerprint,
        &plaintext,
        now_millis,
        expires_millis,
    )
}

/// Seal an Initiate deposit to the recipient's identity KEM
/// key (glare back-deposit): we won simultaneous initiation,
/// the peer's identity keys arrived inside its own deposit,
/// and our winning Initiate must reach it with no dial and
/// no identity-record fetch. Same plaintext/signature as
/// [`seal_initiate_deposit`]; only the seal differs, and the
/// recipient unseals via its identity decapsulation.
///
/// # Errors
/// Bad recipient identity keys or inputs.
pub fn seal_initiate_deposit_to_identity(
    sender: &Identity,
    sender_endpoint_id: &str,
    recipient_identity: &PublicIdentity,
    handshake_frame: &[u8],
    // urgent-rx: contact frame optional — a glare winner who
    // never added the peer must not fabricate a request
    // (crossed-request auto-accept would bypass consent);
    // the handshake alone converges the session.
    contact_frame_json: Option<&str>,
    now_millis: u64,
) -> Result<SealedDeposit> {
    seal_initiate_deposit_to_identity_with_room_redeem(
        sender,
        sender_endpoint_id,
        recipient_identity,
        handshake_frame,
        contact_frame_json,
        None,
        now_millis,
    )
}

/// [`seal_initiate_deposit_to_identity`] plus the ephemeral-room
/// redeem frame JSON inside the seal (glare winner who scanned
/// the peer's one-time room: the burn proof rides the
/// back-deposit instead of waiting for a session). `None` is
/// byte-identical to [`seal_initiate_deposit_to_identity`].
///
/// # Errors
/// As [`seal_initiate_deposit_to_identity`], plus an
/// empty/oversized redeem JSON.
#[allow(clippy::too_many_arguments)]
pub fn seal_initiate_deposit_to_identity_with_room_redeem(
    sender: &Identity,
    sender_endpoint_id: &str,
    recipient_identity: &PublicIdentity,
    handshake_frame: &[u8],
    contact_frame_json: Option<&str>,
    room_redeem_json: Option<&str>,
    now_millis: u64,
) -> Result<SealedDeposit> {
    let recipient_fingerprint = recipient_identity.fingerprint();
    let kem_public = HybridKemPublicKey::from_bytes(&recipient_identity.kem_public)?;
    let (secret, kem_ciphertext) = Identity::encapsulate_to(&kem_public)?;
    let expires_millis = now_millis.saturating_add(DEPOSIT_TTL_MILLIS);
    let plaintext = deposit_plaintext(
        sender,
        sender_endpoint_id,
        &recipient_fingerprint,
        DepositKind::Initiate,
        handshake_frame,
        contact_frame_json,
        room_redeem_json,
        now_millis,
        expires_millis,
    )?;
    seal_deposit_payload(
        DepositKind::Initiate,
        &DepositSeal::IdentityKem(kem_ciphertext),
        &secret,
        &recipient_fingerprint,
        &plaintext,
        now_millis,
        expires_millis,
    )
}

/// Parse a sealed deposit's outer header (no unsealing). The
/// recipient uses `header.seal` to derive the unseal secret:
/// `SignedPrekey` via its prekey store `decapsulate`, or
/// `IdentityKem` via its identity `decapsulate`.
///
/// # Errors
/// Malformed or expired deposit payload.
pub fn parse_deposit_header(payload: &[u8], now_millis: u64) -> Result<DepositHeader> {
    let (header, _) = parse_deposit_outer(payload)?;
    if header.expires_millis <= now_millis
        || header.created_millis > now_millis.saturating_add(FIRST_CONTACT_MAX_SKEW_MILLIS)
    {
        return Err(invalid("deposit expired or not yet valid"));
    }
    Ok(header)
}

fn parse_deposit_outer(payload: &[u8]) -> Result<(DepositHeader, Vec<u8>)> {
    if payload.len() > MAX_FIRST_CONTACT_PAYLOAD_BYTES {
        return Err(invalid("deposit payload exceeds bound"));
    }
    let mut reader = Reader::new(payload);
    reader.magic(*DEPOSIT_MAGIC)?;
    let kind = DepositKind::from_byte(reader.u8()?)?;
    let seal = match reader.u8()? {
        1 => DepositSeal::SignedPrekey(PrekeyEncapsulation::from_bytes(
            &reader.field(MAX_FIRST_CONTACT_PAYLOAD_BYTES)?,
        )?),
        2 => DepositSeal::IdentityKem(reader.field(MAX_FIRST_CONTACT_PAYLOAD_BYTES)?),
        other => return Err(invalid(format!("unknown deposit seal mode {other}"))),
    };
    // Seal mode and kind agree by construction; a mismatch is a
    // crafted deposit trying the other unseal path.
    match (kind, &seal) {
        // Glare back-deposit: the winner re-deposits its own
        // Initiate to the loser's identity KEM key, learned
        // from the loser's deposit — no bundle fetch, so it
        // works exactly when dial + record fetch cannot.
        (DepositKind::Initiate, DepositSeal::SignedPrekey(_) | DepositSeal::IdentityKem(_))
        | (DepositKind::Respond, DepositSeal::IdentityKem(_)) => {}
        _ => return Err(invalid("deposit seal mode does not match kind")),
    }
    let created_millis = reader.u64()?;
    let expires_millis = reader.u64()?;
    if expires_millis <= created_millis || expires_millis - created_millis > DEPOSIT_TTL_MILLIS {
        return Err(invalid("deposit lifetime inconsistent"));
    }
    let ciphertext = reader.field(MAX_FIRST_CONTACT_PAYLOAD_BYTES)?;
    reader.finish()?;
    Ok((
        DepositHeader {
            kind,
            seal,
            created_millis,
            expires_millis,
            deposit_id: *blake3::hash(payload).as_bytes(),
        },
        ciphertext,
    ))
}

/// Unseal + verify a deposit with the secret derived from its
/// header seal (see [`parse_deposit_header`]). Verifies the
/// sender hybrid signature, recipient binding, expiry, and
/// handshake-frame kind before returning anything the app acts
/// on. The app must still run its blocked/contact gates.
///
/// # Errors
/// Malformed, expired, wrong-secret, or forged deposit.
pub fn unseal_deposit(
    payload: &[u8],
    secret: &[u8; 32],
    recipient_fingerprint: &str,
    now_millis: u64,
) -> Result<FirstContactDeposit> {
    let header = parse_deposit_header(payload, now_millis)?;
    let (_, ciphertext) = parse_deposit_outer(payload)?;
    let key = derive_key(secret, recipient_fingerprint.as_bytes(), DEPOSIT_SEAL_INFO);
    let mut aad = DEPOSIT_SIGNATURE_DOMAIN.to_vec();
    aad.extend_from_slice(recipient_fingerprint.as_bytes());
    aad.push(header.kind.to_byte());
    let plaintext =
        decrypt(&key, &ciphertext, &aad).map_err(|e| FirstContactError::Crypto(e.to_string()))?;
    let mut reader = Reader::new(&plaintext);
    // v1 = no room redeem (every pre-redeem deposit); v2 =
    // redeem field after the contact frame. Anything else is
    // refused, never guessed at.
    let plaintext_version =
        reader.magic_any(*PLAINTEXT_MAGIC, &[VERSION, PLAINTEXT_VERSION_ROOM_REDEEM])?;
    let kind = DepositKind::from_byte(reader.u8()?)?;
    if kind != header.kind {
        return Err(invalid("deposit kind mismatch inside seal"));
    }
    let sender_endpoint_id = String::from_utf8(reader.field(MAX_ENDPOINT_ID_BYTES)?)
        .map_err(|_| invalid("sender endpoint id is not UTF-8"))?;
    if sender_endpoint_id.is_empty() {
        return Err(invalid("empty sender endpoint id in deposit"));
    }
    let signing_public = reader.field(MAX_FIRST_CONTACT_PAYLOAD_BYTES)?;
    let kem_public = reader.field(MAX_FIRST_CONTACT_PAYLOAD_BYTES)?;
    // Key-shape validation before the signature check parses
    // attacker-controlled keys any further.
    let verifying = HybridVerifyingKey::from_bytes(&signing_public)?;
    HybridKemPublicKey::from_bytes(&kem_public)?;
    let handshake_frame = reader.field(MAX_FIRST_CONTACT_PAYLOAD_BYTES)?;
    let contact_frame_json = match reader.u8()? {
        0 => None,
        1 => Some(
            String::from_utf8(reader.field(MAX_CONTACT_JSON_BYTES)?)
                .map_err(|_| invalid("contact frame JSON is not UTF-8"))?,
        ),
        other => return Err(invalid(format!("bad contact-frame flag {other}"))),
    };
    let room_redeem_json = if plaintext_version == PLAINTEXT_VERSION_ROOM_REDEEM {
        match reader.u8()? {
            1 => Some(
                String::from_utf8(reader.field(MAX_ROOM_REDEEM_JSON_BYTES)?)
                    .map_err(|_| invalid("room redeem JSON is not UTF-8"))?,
            ),
            other => return Err(invalid(format!("bad room-redeem flag {other}"))),
        }
    } else {
        None
    };
    if room_redeem_json.as_deref().is_some_and(str::is_empty) {
        return Err(invalid("empty room redeem JSON in deposit"));
    }
    let created_millis = reader.u64()?;
    let expires_millis = reader.u64()?;
    let signed_len = reader.offset;
    let signature = reader.field_exact(SIGNATURE_LEN)?;
    reader.finish()?;
    if created_millis != header.created_millis || expires_millis != header.expires_millis {
        return Err(invalid("deposit timestamps mismatch inside seal"));
    }
    match (kind, HandshakeFrame::from_bytes(&handshake_frame)) {
        (DepositKind::Initiate, Ok(HandshakeFrame::Initiate(_)))
        | (DepositKind::Respond, Ok(HandshakeFrame::Respond(_))) => {}
        _ => return Err(invalid("handshake frame kind does not match deposit kind")),
    }
    // urgent-rx: a contact-frame-less Initiate is only the
    // glare back-deposit (identity-KEM sealed); a signed-
    // prekey Initiate must still carry its request.
    if kind == DepositKind::Initiate
        && contact_frame_json.is_none()
        && !matches!(header.seal, DepositSeal::IdentityKem(_))
    {
        return Err(invalid("initiate deposit carries no contact frame"));
    }
    if kind == DepositKind::Respond && contact_frame_json.is_some() {
        return Err(invalid("respond deposit carries a contact frame"));
    }
    if kind == DepositKind::Respond && room_redeem_json.is_some() {
        return Err(invalid("respond deposit carries a room redeem"));
    }
    let mut signed = Vec::new();
    signed.extend_from_slice(DEPOSIT_SIGNATURE_DOMAIN);
    write_field(&mut signed, recipient_fingerprint.as_bytes());
    signed.extend_from_slice(&plaintext[..signed_len]);
    let signature = HybridSignature::from_bytes(&signature)?;
    HybridSigningKeypair::verify(&verifying, &signed, &signature)?;
    Ok(FirstContactDeposit {
        kind,
        sender_endpoint_id,
        sender_identity: PublicIdentity {
            signing_public,
            kem_public,
        },
        handshake_frame,
        contact_frame_json,
        room_redeem_json,
        created_millis,
        expires_millis,
    })
}

/// Publish a sealed deposit into the recipient's inbox slot
/// under the current epoch. Republishing the same deposit later
/// (keeper refresh / epoch rollover) reuses the payload with a
/// newer seq.
///
/// # Errors
/// Bad recipient fingerprint, a slot outside
/// `0..INBOX_SLOTS` (the recipient only ever polls those;
/// publishing elsewhere would store a deposit nobody can
/// fetch while reporting success), or DHT transport
/// failure.
pub async fn publish_deposit(
    dht: &dyn DhtRecordStore,
    recipient_fingerprint: &str,
    slot: u8,
    deposit: &SealedDeposit,
    now_millis: u64,
) -> Result<RecordReceipt> {
    if slot >= INBOX_SLOTS {
        return Err(invalid(format!(
            "inbox slot {slot} out of range 0..{INBOX_SLOTS}"
        )));
    }
    let stamp = publish_stamp(now_millis, crate::now_millis());
    publish_chunked(
        dht,
        recipient_fingerprint,
        FirstContactRecordKind::Inbox,
        slot,
        first_contact_epoch(stamp),
        &deposit.payload,
        deposit.created_millis,
        deposit.expires_millis,
        stamp,
    )
    .await
}

/// One inbox slot fetch outcome from [`poll_inbox`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboxSlotFetch {
    /// Slot polled.
    pub slot: u8,
    /// Epoch polled.
    pub epoch: u64,
    /// Fetch outcome.
    pub fetch: ChunkedFetch,
}

/// Epochs an inbox poll covers, newest first. The routine
/// poll covers current + previous (the sender keeper
/// republishes into the current epoch while online). The
/// archive poll additionally covers every epoch a still-live
/// deposit can sit in: a deposit sealed late in epoch E is
/// valid until late in E+7, so a sender who stored once and
/// went offline must remain reachable for the deposit's whole
/// TTL, not just the current+previous window.
#[must_use]
pub fn inbox_poll_epochs(now_millis: u64, archive: bool) -> Vec<u64> {
    let epoch = first_contact_epoch(now_millis);
    let back = if archive {
        DEPOSIT_TTL_MILLIS / FIRST_CONTACT_EPOCH_MILLIS
    } else {
        1
    };
    // Current epoch FIRST (a fresh request must not queue
    // behind skew/older copies under the ingest cap). Next
    // epoch too: a sender clock ahead of ours publishes
    // into E+1, which was never polled until our epoch
    // caught up (skew = permanent delay). Older epochs last.
    let mut epochs = vec![epoch, epoch.saturating_add(1)];
    epochs.extend((1..=back).filter_map(|offset| epoch.checked_sub(offset)));
    epochs
}

/// Poll every inbox slot for the current and previous epoch in
/// parallel. Found payloads are hash-verified chunk assemblies;
/// unsealing/verification is [`parse_deposit_header`] +
/// [`unseal_deposit`] in the app (it owns the secrets).
///
/// # Errors
/// Only a malformed fingerprint.
pub async fn poll_inbox(
    dht: &dyn DhtRecordStore,
    own_fingerprint: &str,
    now_millis: u64,
    timeout: Duration,
) -> Result<Vec<InboxSlotFetch>> {
    poll_inbox_epochs(dht, own_fingerprint, now_millis, timeout, false).await
}

/// Archive inbox poll: every epoch a live deposit can occupy
/// (see [`inbox_poll_epochs`]). Eight epochs of manifest
/// lookups — callers run this on a slow cadence (hourly / on
/// boot), never on the foreground poll cadence.
///
/// # Errors
/// Only a malformed fingerprint.
pub async fn poll_inbox_archive(
    dht: &dyn DhtRecordStore,
    own_fingerprint: &str,
    now_millis: u64,
    timeout: Duration,
) -> Result<Vec<InboxSlotFetch>> {
    poll_inbox_epochs(dht, own_fingerprint, now_millis, timeout, true).await
}

async fn poll_inbox_epochs(
    dht: &dyn DhtRecordStore,
    own_fingerprint: &str,
    now_millis: u64,
    timeout: Duration,
    archive: bool,
) -> Result<Vec<InboxSlotFetch>> {
    // Validate once up front so a bad fingerprint is an error,
    // not sixteen slot failures.
    fingerprint_bytes(own_fingerprint)?;
    let epochs = inbox_poll_epochs(now_millis, archive);
    let current_epoch = first_contact_epoch(now_millis);
    let mut pending = FuturesUnordered::new();
    for epoch in epochs {
        for slot in 0..INBOX_SLOTS {
            pending.push(async move {
                let fetch = fetch_chunked(
                    dht,
                    own_fingerprint,
                    FirstContactRecordKind::Inbox,
                    slot,
                    epoch,
                    now_millis,
                    timeout,
                )
                .await
                .unwrap_or(ChunkedFetch::Invalid("fingerprint")); // urgent-rx
                InboxSlotFetch { slot, epoch, fetch }
            });
        }
    }
    let mut out = Vec::new();
    while let Some(fetch) = pending.next().await {
        out.push(fetch);
    }
    // urgent-rx: current epoch first — skew (E+1) and
    // previous-epoch garbage/stale deposits must not consume
    // the ingest cap ahead of a fresh current-epoch request.
    out.sort_by_key(|fetch| {
        (
            fetch.epoch != current_epoch,
            std::cmp::Reverse(fetch.epoch),
            fetch.slot,
        )
    });
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prekeys::PrekeyStore;

    const NOW: u64 = 1_800_000_000_000;

    fn signed_only_bundle(owner: &Identity) -> (PrekeyStore, PrekeyBundle) {
        let mut store = PrekeyStore::new(owner, NOW);
        let bundle = store.bundle(owner, NOW, 0).unwrap();
        (store, bundle)
    }

    #[test]
    fn chunk_codec_round_trips_and_rejects_tamper() {
        let payload = vec![42u8; 12_345];
        let (manifest_value, chunks) = encode_chunk_values(
            FirstContactRecordKind::Inbox,
            3,
            7,
            &payload,
            NOW,
            NOW + DEPOSIT_TTL_MILLIS,
        )
        .unwrap();
        let manifest = ChunkManifest::decode(&manifest_value).unwrap();
        assert_eq!(manifest.chunk_count as usize, chunks.len());
        assert!(manifest.is_live(NOW));
        assert_eq!(decode_chunk_values(&manifest, &chunks).unwrap(), payload);
        let mut tampered = chunks.clone();
        tampered[0][0] ^= 1;
        assert!(decode_chunk_values(&manifest, &tampered).is_err());
        assert!(decode_chunk_values(&manifest, &chunks[..chunks.len() - 1]).is_err());
        // Oversized payload refused before chunking.
        assert!(
            encode_chunk_values(
                FirstContactRecordKind::Inbox,
                0,
                7,
                &vec![0u8; MAX_FIRST_CONTACT_PAYLOAD_BYTES + 1],
                NOW,
                NOW + 1,
            )
            .is_err()
        );
    }

    #[test]
    fn identity_record_round_trips_and_binds_fingerprint() {
        let owner = Identity::generate();
        let (_store, bundle) = signed_only_bundle(&owner);
        let bytes = build_identity_record(&owner, &bundle, "endpoint-abc", NOW).unwrap();
        let record = parse_identity_record(&bytes, &owner.fingerprint(), NOW).unwrap();
        assert_eq!(record.endpoint_id, "endpoint-abc");
        assert_eq!(record.bundle, bundle);
        // Wrong expected fingerprint: a squatter record for a
        // different identity never verifies as the invite peer.
        let other = Identity::generate();
        assert!(parse_identity_record(&bytes, &other.fingerprint(), NOW).is_err());
        // Tampered endpoint breaks the owner signature.
        let mut tampered = bytes.clone();
        let pos = tampered.windows(8).position(|w| w == b"endpoint").unwrap();
        tampered[pos] ^= 1;
        assert!(parse_identity_record(&tampered, &owner.fingerprint(), NOW).is_err());
        // Expired record refused.
        assert!(
            parse_identity_record(
                &bytes,
                &owner.fingerprint(),
                NOW + IDENTITY_RECORD_TTL_MILLIS
            )
            .is_err()
        );
    }

    #[test]
    fn identity_record_rejects_one_time_prekey_bundle() {
        let owner = Identity::generate();
        let mut store = PrekeyStore::new(&owner, NOW);
        let bundle = store.bundle(&owner, NOW, 4).unwrap();
        assert_ne!(
            bundle.one_time_prekeys,
            [] as [crate::prekeys::OneTimePrekey; 0]
        );
        assert!(build_identity_record(&owner, &bundle, "endpoint-abc", NOW).is_err());
    }

    #[test]
    fn initiate_deposit_seals_unseals_and_verifies() {
        let sender = Identity::generate();
        let recipient = Identity::generate();
        let (mut recipient_store, bundle) = signed_only_bundle(&recipient);
        let initiate = HandshakeFrame::Initiate(vec![7u8; 64]).to_bytes();
        let sealed = seal_initiate_deposit(
            &sender,
            "sender-endpoint",
            &bundle,
            &initiate,
            "{\"action\":\"request\"}",
            NOW,
        )
        .unwrap();
        // Sender identity is inside the seal, not in the clear.
        assert!(!sealed.payload.windows(15).any(|w| w == b"sender-endpoint"));
        let header = parse_deposit_header(&sealed.payload, NOW).unwrap();
        assert_eq!(header.kind, DepositKind::Initiate);
        assert_eq!(header.deposit_id, sealed.deposit_id);
        let DepositSeal::SignedPrekey(encapsulation) = &header.seal else {
            panic!("initiate deposit must seal to the signed prekey");
        };
        let secret = recipient_store
            .decapsulate(encapsulation, NOW, false)
            .unwrap();
        let deposit =
            unseal_deposit(&sealed.payload, &secret, &recipient.fingerprint(), NOW).unwrap();
        assert_eq!(deposit.sender_endpoint_id, "sender-endpoint");
        assert_eq!(deposit.sender_fingerprint(), sender.fingerprint());
        assert_eq!(deposit.handshake_frame, initiate);
        assert_eq!(
            deposit.contact_frame_json.as_deref(),
            Some("{\"action\":\"request\"}")
        );
        // Wrong recipient binding / wrong secret / tamper fail.
        assert!(unseal_deposit(&sealed.payload, &secret, &sender.fingerprint(), NOW).is_err());
        assert!(
            unseal_deposit(&sealed.payload, &[9u8; 32], &recipient.fingerprint(), NOW).is_err()
        );
        let mut tampered = sealed.payload.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(unseal_deposit(&tampered, &secret, &recipient.fingerprint(), NOW).is_err());
        // Expired deposit refused at the header.
        assert!(parse_deposit_header(&sealed.payload, NOW + DEPOSIT_TTL_MILLIS).is_err());
    }

    #[test]
    #[expect(clippy::too_many_lines)] // signed-prekey + plain + glare + refusal proof in one fixture
    fn initiate_deposit_carries_room_redeem_inside_seal() {
        let sender = Identity::generate();
        let recipient = Identity::generate();
        let (mut recipient_store, bundle) = signed_only_bundle(&recipient);
        let initiate = HandshakeFrame::Initiate(vec![7u8; 64]).to_bytes();
        let redeem = "{\"kind\":\"ephemeral_room_redeem\",\"payload_json\":\"{}\"}";
        let sealed = seal_initiate_deposit_with_room_redeem(
            &sender,
            "sender-endpoint",
            &bundle,
            &initiate,
            "{\"action\":\"request\"}",
            Some(redeem),
            NOW,
        )
        .unwrap();
        // Token-bearing redeem is inside the seal, not clear.
        assert!(
            !sealed
                .payload
                .windows(b"ephemeral_room_redeem".len())
                .any(|w| w == b"ephemeral_room_redeem")
        );
        let header = parse_deposit_header(&sealed.payload, NOW).unwrap();
        let DepositSeal::SignedPrekey(encapsulation) = &header.seal else {
            panic!("initiate deposit must seal to the signed prekey");
        };
        let secret = recipient_store
            .decapsulate(encapsulation, NOW, false)
            .unwrap();
        let deposit =
            unseal_deposit(&sealed.payload, &secret, &recipient.fingerprint(), NOW).unwrap();
        assert_eq!(deposit.room_redeem_json.as_deref(), Some(redeem));
        assert_eq!(
            deposit.contact_frame_json.as_deref(),
            Some("{\"action\":\"request\"}")
        );
        // No-redeem deposit stays v1-shaped: unseals with no
        // redeem (old deposits / old peers unaffected).
        let plain = seal_initiate_deposit(
            &sender,
            "sender-endpoint",
            &bundle,
            &initiate,
            "{\"action\":\"request\"}",
            NOW,
        )
        .unwrap();
        let header = parse_deposit_header(&plain.payload, NOW).unwrap();
        let DepositSeal::SignedPrekey(encapsulation) = &header.seal else {
            panic!("signed-prekey seal expected");
        };
        let secret = recipient_store
            .decapsulate(encapsulation, NOW, false)
            .unwrap();
        let deposit =
            unseal_deposit(&plain.payload, &secret, &recipient.fingerprint(), NOW).unwrap();
        assert!(deposit.room_redeem_json.is_none());
        // Identity-KEM (glare) variant carries it too, even
        // frame-less; oversized/empty redeem refused at seal.
        let glare = seal_initiate_deposit_to_identity_with_room_redeem(
            &sender,
            "sender-endpoint",
            &recipient.to_public_identity(),
            &initiate,
            None,
            Some(redeem),
            NOW,
        )
        .unwrap();
        let header = parse_deposit_header(&glare.payload, NOW).unwrap();
        let DepositSeal::IdentityKem(ciphertext) = &header.seal else {
            panic!("identity-KEM seal expected");
        };
        let secret = recipient.decapsulate(ciphertext).unwrap();
        let deposit =
            unseal_deposit(&glare.payload, &secret, &recipient.fingerprint(), NOW).unwrap();
        assert_eq!(deposit.room_redeem_json.as_deref(), Some(redeem));
        assert!(deposit.contact_frame_json.is_none());
        let oversized = "x".repeat(MAX_ROOM_REDEEM_JSON_BYTES + 1);
        assert!(
            seal_initiate_deposit_with_room_redeem(
                &sender,
                "sender-endpoint",
                &bundle,
                &initiate,
                "{}",
                Some(&oversized),
                NOW,
            )
            .is_err()
        );
        assert!(
            seal_initiate_deposit_with_room_redeem(
                &sender,
                "sender-endpoint",
                &bundle,
                &initiate,
                "{}",
                Some(""),
                NOW,
            )
            .is_err()
        );
        // Initiate-only: a Respond plaintext must never carry
        // one (checked at the shared plaintext builder).
        let respond = HandshakeFrame::Respond(vec![3u8; 64]).to_bytes();
        assert!(
            deposit_plaintext(
                &sender,
                "sender-endpoint",
                &recipient.fingerprint(),
                DepositKind::Respond,
                &respond,
                None,
                Some(redeem),
                NOW,
                NOW + DEPOSIT_TTL_MILLIS,
            )
            .is_err()
        );
    }

    #[test]
    fn respond_deposit_seals_to_identity_kem() {
        let responder = Identity::generate();
        let requester = Identity::generate();
        let respond = HandshakeFrame::Respond(vec![3u8; 64]).to_bytes();
        let sealed = seal_respond_deposit(
            &responder,
            "responder-endpoint",
            &requester.to_public_identity(),
            &respond,
            NOW,
        )
        .unwrap();
        let header = parse_deposit_header(&sealed.payload, NOW).unwrap();
        let DepositSeal::IdentityKem(ciphertext) = &header.seal else {
            panic!("respond deposit must seal to the identity KEM key");
        };
        let secret = requester.decapsulate(ciphertext).unwrap();
        let deposit =
            unseal_deposit(&sealed.payload, &secret, &requester.fingerprint(), NOW).unwrap();
        assert_eq!(deposit.kind, DepositKind::Respond);
        assert_eq!(deposit.sender_fingerprint(), responder.fingerprint());
        assert_eq!(deposit.handshake_frame, respond);
        assert!(deposit.contact_frame_json.is_none());
    }

    /// urgent-rx glare deposit-back, dial off: the glare
    /// winner's Initiate sealed to the loser's identity KEM
    /// (no contact frame fabricated) unseals as an Initiate
    /// the loser can accept + Respond to.
    #[test]
    fn glare_initiate_deposit_to_identity_unseals_without_contact_frame() {
        let winner = Identity::generate();
        let loser = Identity::generate();
        let initiate = HandshakeFrame::Initiate(vec![5u8; 64]).to_bytes();
        let sealed = seal_initiate_deposit_to_identity(
            &winner,
            "winner-endpoint",
            &loser.to_public_identity(),
            &initiate,
            None,
            NOW,
        )
        .unwrap();
        let header = parse_deposit_header(&sealed.payload, NOW).unwrap();
        assert_eq!(header.kind, DepositKind::Initiate);
        let DepositSeal::IdentityKem(ciphertext) = &header.seal else {
            panic!("glare deposit must seal to the identity KEM key");
        };
        let secret = loser.decapsulate(ciphertext).unwrap();
        let deposit = unseal_deposit(&sealed.payload, &secret, &loser.fingerprint(), NOW).unwrap();
        assert_eq!(deposit.kind, DepositKind::Initiate);
        assert_eq!(deposit.handshake_frame, initiate);
        assert!(deposit.contact_frame_json.is_none());
        assert_eq!(deposit.sender_fingerprint(), winner.fingerprint());
    }

    #[test]
    fn deposit_kind_frame_mismatch_refused() {
        let sender = Identity::generate();
        let recipient = Identity::generate();
        let (_store, bundle) = signed_only_bundle(&recipient);
        let respond = HandshakeFrame::Respond(vec![3u8; 64]).to_bytes();
        assert!(
            seal_initiate_deposit(&sender, "ep", &bundle, &respond, "{}", NOW).is_err(),
            "a Respond frame must not ride an Initiate deposit"
        );
    }

    #[test]
    fn inbox_slot_is_deterministic_and_spreads() {
        let a = Identity::generate().fingerprint();
        let b = Identity::generate().fingerprint();
        assert_eq!(
            inbox_slot(&a, &b, DepositKind::Initiate),
            inbox_slot(&a, &b, DepositKind::Initiate)
        );
        assert!(inbox_slot(&a, &b, DepositKind::Initiate) < INBOX_SLOTS_PER_KIND);
        let slots: std::collections::HashSet<u8> = (0..64)
            .map(|_| {
                inbox_slot(
                    &Identity::generate().fingerprint(),
                    &b,
                    DepositKind::Initiate,
                )
            })
            .collect();
        assert!(slots.len() > 1, "senders must spread across slots");
    }

    #[test]
    fn inbox_slot_partitions_kinds_disjointly() {
        // Keeper slot partition 4+4: for every pair the
        // Initiate slot is in 0..4, the Respond slot is the
        // same within-half index +4 in 4..8, and the two
        // halves never overlap — an Initiate keeper and a
        // Respond keeper to one recipient cannot overwrite
        // each other. The within-half index is the legacy
        // `hash % 8` slot modulo 4, so a legacy base slot
        // normalises by `% INBOX_SLOTS_PER_KIND`.
        let recipient = Identity::generate().fingerprint();
        for _ in 0..64 {
            let sender = Identity::generate().fingerprint();
            let initiate = inbox_slot(&sender, &recipient, DepositKind::Initiate);
            let respond = inbox_slot(&sender, &recipient, DepositKind::Respond);
            assert!(initiate < INBOX_SLOTS_PER_KIND, "initiate {initiate}");
            assert!(
                (INBOX_SLOTS_PER_KIND..INBOX_SLOTS).contains(&respond),
                "respond {respond}"
            );
            assert_eq!(respond, initiate + INBOX_SLOTS_PER_KIND);
            assert_eq!(initiate, respond % INBOX_SLOTS_PER_KIND);
        }
        assert_eq!(INBOX_SLOTS_PER_KIND, 4);
        assert_eq!(INBOX_SLOTS, 8);
    }

    /// End-to-end CGNAT first contact with no dial: identity
    /// record -> Initiate deposit -> responder session -> Respond
    /// deposit -> initiator session -> message both ways.
    #[test]
    #[expect(clippy::too_many_lines)]
    fn deposit_handshake_establishes_session_and_messages_flow() {
        use crate::session::MessagingSession;
        use aether_store::Store;
        use std::sync::Arc;

        fn temp_store(name: &str) -> (Arc<Store>, std::path::PathBuf) {
            let mut path = std::env::temp_dir();
            path.push(format!(
                "aether-first-contact-test-{name}-{}.redb",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&path);
            (
                Arc::new(Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap()),
                path,
            )
        }

        let alice = Identity::generate();
        let bob = Identity::generate();
        let (store_a, path_a) = temp_store("alice");
        let (store_b, path_b) = temp_store("bob");
        let session_a = MessagingSession::new("alice-ep".into(), store_a);
        let session_b = MessagingSession::new("bob-ep".into(), store_b);
        session_a.set_local_identity(&alice).unwrap();
        session_b.set_local_identity(&bob).unwrap();
        let (bob_prekeys, bob_bundle) = signed_only_bundle(&bob);
        session_b
            .set_prekey_store(bob_prekeys, Arc::new(|_| {}))
            .expect("installing the prekey store must succeed");

        // Bob's identity record, fetched/verified by Alice from
        // the invite fingerprint alone.
        let record_bytes = build_identity_record(&bob, &bob_bundle, "bob-ep", NOW).unwrap();
        let record = parse_identity_record(&record_bytes, &bob.fingerprint(), NOW).unwrap();

        // Alice initiates against the record bundle and deposits.
        let prekey = encapsulate_to_bundle(&record.bundle, NOW, Some(&bob.fingerprint())).unwrap();
        let initiate = session_a
            .establish_session_with_prekey(
                "bob-ep",
                &bob.kem_public(),
                &bob.signing_public(),
                Some(prekey),
            )
            .unwrap();
        assert!(!session_a.has_session("bob-ep"));
        let sealed = seal_initiate_deposit(
            &alice,
            "alice-ep",
            &record.bundle,
            &initiate.to_bytes(),
            "{\"action\":\"request\"}",
            NOW,
        )
        .unwrap();

        // Bob polls, unseals, accepts: responder session installs.
        let header = parse_deposit_header(&sealed.payload, NOW).unwrap();
        let DepositSeal::SignedPrekey(encapsulation) = &header.seal else {
            panic!("signed-prekey seal expected");
        };
        let secret = session_b
            .with_prekey_store(|prekeys| prekeys.decapsulate(encapsulation, NOW, false))
            .unwrap()
            .unwrap();
        let deposit = unseal_deposit(&sealed.payload, &secret, &bob.fingerprint(), NOW).unwrap();
        assert_eq!(deposit.sender_fingerprint(), alice.fingerprint());
        let initiate_frame = HandshakeFrame::from_bytes(&deposit.handshake_frame).unwrap();
        let respond = session_b
            .accept_session(
                "alice-ep",
                &alice.kem_public(),
                &alice.signing_public(),
                &initiate_frame,
            )
            .unwrap();
        assert!(matches!(respond, HandshakeFrame::Respond(_)));
        assert!(session_b.has_session("alice-ep"));
        // Signed-only session is flagged, never silent.
        assert_eq!(session_b.peer_used_one_time_prekey("alice-ep"), Some(false));

        // Respond deposit back; Alice completes with no dial.
        let sealed_respond = seal_respond_deposit(
            &bob,
            "bob-ep",
            &deposit.sender_identity,
            &respond.to_bytes(),
            NOW,
        )
        .unwrap();
        let header = parse_deposit_header(&sealed_respond.payload, NOW).unwrap();
        let DepositSeal::IdentityKem(ciphertext) = &header.seal else {
            panic!("identity-KEM seal expected");
        };
        let secret = alice.decapsulate(ciphertext).unwrap();
        let respond_deposit =
            unseal_deposit(&sealed_respond.payload, &secret, &alice.fingerprint(), NOW).unwrap();
        let respond_frame = HandshakeFrame::from_bytes(&respond_deposit.handshake_frame).unwrap();
        session_a
            .complete_session("bob-ep", &bob.signing_public(), &respond_frame)
            .unwrap();
        assert!(session_a.has_session("bob-ep"));
        assert_eq!(session_a.peer_used_one_time_prekey("bob-ep"), Some(false));
        // Same handshake hash both sides: pairwise mailbox works.
        assert_eq!(
            &*session_a.session_handshake_hash("bob-ep").unwrap(),
            &*session_b.session_handshake_hash("alice-ep").unwrap()
        );
        // Message flows both ways under the deposit-built ratchet.
        let bytes = session_a
            .encrypt_bytes_for_peer("bob-ep", b"hello via deposit")
            .unwrap();
        assert_eq!(
            &*session_b
                .decrypt_bytes_for_peer("alice-ep", &bytes)
                .unwrap(),
            b"hello via deposit"
        );
        let bytes = session_b
            .encrypt_bytes_for_peer("alice-ep", b"reply via deposit")
            .unwrap();
        assert_eq!(
            &*session_a.decrypt_bytes_for_peer("bob-ep", &bytes).unwrap(),
            b"reply via deposit"
        );
        let _ = std::fs::remove_file(path_a);
        let _ = std::fs::remove_file(path_b);
    }

    #[test]
    fn glare_initiate_deposit_to_identity_round_trips() {
        // Dial-off glare: winner deposits its Initiate to
        // the loser's identity KEM key; loser unseals via
        // identity decapsulation, kind stays Initiate.
        let alice = Identity::generate();
        let bob = Identity::generate();
        let frame = HandshakeFrame::Initiate(vec![9u8; 64]);
        let sealed = seal_initiate_deposit_to_identity(
            &alice,
            "alice-ep",
            &bob.to_public_identity(),
            &frame.to_bytes(),
            Some("{\"action\":\"request\"}"), // urgent-rx Option contact
            NOW,
        )
        .unwrap();
        let header = parse_deposit_header(&sealed.payload, NOW).unwrap();
        assert_eq!(header.kind, DepositKind::Initiate);
        let DepositSeal::IdentityKem(ciphertext) = &header.seal else {
            panic!("identity-KEM seal expected");
        };
        let secret = bob.decapsulate(ciphertext).unwrap();
        let deposit = unseal_deposit(&sealed.payload, &secret, &bob.fingerprint(), NOW).unwrap();
        assert_eq!(deposit.kind, DepositKind::Initiate);
        assert_eq!(deposit.sender_fingerprint(), alice.fingerprint());
        assert!(deposit.contact_frame_json.is_some());
        // Rotation: a fresh seal is a fresh payload/id, so a
        // receiver that processed the old copy cannot
        // dedupe-block the recreated deposit.
        let rotated = seal_initiate_deposit_to_identity(
            &alice,
            "alice-ep",
            &bob.to_public_identity(),
            &frame.to_bytes(),
            Some("{\"action\":\"request\"}"), // urgent-rx Option contact
            NOW + 1,
        )
        .unwrap();
        assert_ne!(sealed.deposit_id, rotated.deposit_id);
        assert_ne!(sealed.payload, rotated.payload);
    }

    #[test]
    fn glare_initiate_without_contact_frame_round_trips() {
        // No outgoing consent: handshake-only Initiate, no
        // fabricated request.
        let alice = Identity::generate();
        let bob = Identity::generate();
        let frame = HandshakeFrame::Initiate(vec![7u8; 64]);
        let sealed = seal_initiate_deposit_to_identity(
            &alice,
            "alice-ep",
            &bob.to_public_identity(),
            &frame.to_bytes(),
            None,
            NOW,
        )
        .unwrap();
        let header = parse_deposit_header(&sealed.payload, NOW).unwrap();
        let DepositSeal::IdentityKem(ciphertext) = &header.seal else {
            panic!("identity-KEM seal expected");
        };
        let secret = bob.decapsulate(ciphertext).unwrap();
        let deposit = unseal_deposit(&sealed.payload, &secret, &bob.fingerprint(), NOW).unwrap();
        assert_eq!(deposit.kind, DepositKind::Initiate);
        assert!(deposit.contact_frame_json.is_none());
    }

    #[test]
    fn slot_keys_are_epoch_and_kind_bound() {
        let fingerprint = fingerprint_bytes(&Identity::generate().fingerprint()).unwrap();
        let base = slot_public_key(&fingerprint, FirstContactRecordKind::Inbox, 10, 2, 0);
        assert_eq!(
            base,
            slot_public_key(&fingerprint, FirstContactRecordKind::Inbox, 10, 2, 0)
        );
        assert_ne!(
            base,
            slot_public_key(&fingerprint, FirstContactRecordKind::Inbox, 11, 2, 0)
        );
        assert_ne!(
            base,
            slot_public_key(&fingerprint, FirstContactRecordKind::Identity, 10, 2, 0)
        );
        assert_ne!(
            base,
            slot_public_key(&fingerprint, FirstContactRecordKind::Inbox, 10, 2, 1)
        );
    }

    #[test]
    fn archive_poll_epochs_cover_whole_deposit_ttl() {
        // Deposit sealed in the last millisecond of epoch E
        // expires in the last millisecond of E+7; a poll then
        // must still reach epoch E. Routine poll is exactly
        // current + previous.
        let epoch = 20_000u64;
        let now = (epoch + 7) * FIRST_CONTACT_EPOCH_MILLIS + FIRST_CONTACT_EPOCH_MILLIS - 1;
        // Current epoch first, then the skew epoch (E+1),
        // then older epochs newest first.
        assert_eq!(
            inbox_poll_epochs(now, false),
            vec![epoch + 7, epoch + 8, epoch + 6]
        );
        let mut archive = vec![epoch + 7, epoch + 8];
        archive.extend((0..=6).rev().map(|offset| epoch + offset));
        assert_eq!(inbox_poll_epochs(now, true), archive);
        assert_eq!(inbox_poll_epochs(now, true).len(), 9);
        // Epoch 0/1 never underflow; next epoch always polled.
        assert_eq!(inbox_poll_epochs(0, false), vec![0, 1]);
        assert_eq!(inbox_poll_epochs(0, true), vec![0, 1]);
        assert_eq!(
            inbox_poll_epochs(FIRST_CONTACT_EPOCH_MILLIS, true),
            vec![1, 2, 0]
        );
    }

    #[test]
    fn publish_stamp_never_goes_backwards_from_round_start() {
        // Stale round-start now: real clock wins (seq + epoch).
        assert_eq!(publish_stamp(1_000, 2_000), 2_000);
        // Caller ahead (skew / explicit future stamp): kept.
        assert_eq!(publish_stamp(2_000, 1_000), 2_000);
        assert_eq!(publish_stamp(1_500, 1_500), 1_500);
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn slice7_record_fetch_epochs_cover_whole_ttl() {
        // 2-day TTL, 1-day epochs: published in the last
        // millisecond of epoch E, valid until the last
        // millisecond of E+2 — the fetch window at E+2 must
        // still reach E (current+previous missed it).
        let epoch = 20_000u64;
        let fetch_now = (epoch + 2) * FIRST_CONTACT_EPOCH_MILLIS + FIRST_CONTACT_EPOCH_MILLIS - 1;
        assert_eq!(
            record_fetch_epochs(fetch_now, IDENTITY_RECORD_TTL_MILLIS),
            vec![epoch + 2, epoch + 3, epoch + 1, epoch]
        );
        // Deposit TTL window matches the archive poll.
        // Archive poll = TTL window plus next epoch (skew).
        assert_eq!(
            inbox_poll_epochs(fetch_now, true),
            record_fetch_epochs(fetch_now, DEPOSIT_TTL_MILLIS)
        );
        // Epoch 0/1 never underflow or repeat.
        assert_eq!(
            record_fetch_epochs(0, IDENTITY_RECORD_TTL_MILLIS),
            vec![0, 1]
        );
        assert_eq!(
            record_fetch_epochs(FIRST_CONTACT_EPOCH_MILLIS, IDENTITY_RECORD_TTL_MILLIS),
            vec![1, 2, 0]
        );
    }

    #[test]
    fn slice7_identity_record_fetchable_for_whole_ttl_and_any_fingerprint_spelling() {
        block_on(async {
            use aether_p2p::FakeDhtStore;
            let store = FakeDhtStore::new();
            let owner = Identity::generate();
            // Publish in the last second of an epoch; fetch
            // two epochs later, one second before the signed
            // expiry, owner offline the whole time. The old
            // current+previous window read NotFound here and
            // the deposit create never happened. Anchor to
            // real now as well as NOW: publish_stamp takes
            // max(caller, real), so a fixed past `late` would
            // publish into the real epoch once wall time
            // passes it and the fetch window would miss.
            let base = NOW.max(crate::now_millis());
            let late = (base / FIRST_CONTACT_EPOCH_MILLIS + 1) * FIRST_CONTACT_EPOCH_MILLIS - 1_000;
            let mut prekeys = PrekeyStore::new(&owner, late);
            let bundle = prekeys.bundle(&owner, late, 0).unwrap();
            let receipt = publish_identity_record(&store, &owner, &bundle, "endpoint-abc", late)
                .await
                .unwrap();
            assert!(receipt.stored_at > 0);
            let fetch_now = late + IDENTITY_RECORD_TTL_MILLIS - 1_000;
            assert_eq!(
                first_contact_epoch(fetch_now),
                first_contact_epoch(late) + 2
            );
            // Non-canonical fingerprint spelling (uppercase
            // invite pin / membership pointer) addresses the
            // same slots and verifies the same bundle.
            let fetched = fetch_identity_record(
                &store,
                &owner.fingerprint().to_ascii_uppercase(),
                fetch_now,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            let IdentityRecordFetch::Found(record) = fetched else {
                panic!("identity record inside its TTL must stay fetchable, got {fetched:?}");
            };
            assert_eq!(record.endpoint_id, "endpoint-abc");
            assert_eq!(record.bundle.fingerprint(), owner.fingerprint());
        });
    }

    #[test]
    fn slice7_inbox_slot_canonicalises_fingerprints() {
        let a = Identity::generate().fingerprint();
        let b = Identity::generate().fingerprint();
        for kind in [DepositKind::Initiate, DepositKind::Respond] {
            assert_eq!(
                inbox_slot(&a, &b, kind),
                inbox_slot(&a.to_ascii_uppercase(), &format!(" {b} "), kind)
            );
            assert_eq!(inbox_slot(&a, &b, kind), inbox_slot(&a, &b, kind));
        }
    }

    #[test]
    fn slice7_publish_deposit_refuses_unpolled_slot() {
        block_on(async {
            use aether_p2p::FakeDhtStore;
            let store = FakeDhtStore::new();
            let recipient = Identity::generate();
            let deposit = SealedDeposit {
                payload: vec![7u8; 64],
                deposit_id: [7u8; 32],
                created_millis: NOW,
                expires_millis: NOW + DEPOSIT_TTL_MILLIS,
            };
            // Slot == INBOX_SLOTS is never polled: refuse
            // before any put instead of storing a deposit
            // nobody can fetch and reporting success.
            assert!(
                publish_deposit(&store, &recipient.fingerprint(), INBOX_SLOTS, &deposit, NOW)
                    .await
                    .is_err()
            );
            assert_eq!(store.stats().puts, 0);
            assert_eq!(store.record_count(), 0);
        });
    }
}
