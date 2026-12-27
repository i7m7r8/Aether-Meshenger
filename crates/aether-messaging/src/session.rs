//! A messaging session: identity + store + online retry queue + ratchets.
//!
//! v1 session responsibilities:
//! - Create conversations and messages, persist them in the store.
//! - Queue outgoing messages when the peer is unreachable.
//! - Add reactions / replies (stored in the reactions table).
//! - Accept incoming envelopes, verify the sender, persist the message.
//!
//! Each peer has one Double Ratchet session, established by the full
//! hybrid KEM + Noise IK handshake in `aether-crypto` (`noise.rs`):
//! `establish_session` begins the handshake as initiator (fresh
//! ML-KEM-768 encapsulation to the peer's KEM public key, fresh
//! ephemeral `X25519` keys, hybrid signatures), `accept_session`
//! answers it as responder, and `complete_session` finishes it as
//! initiator. The handshake messages travel as [`HandshakeFrame`]s
//! over the P2P node (see `send_handshake_via_node` /
//! `handle_handshake_frame`); where UDP is blocked the same frames
//! are delivered in memory via `Node::inject_frame`. Outgoing text
//! is encrypted under the peer's ratchet and sent over the P2P node;
//! incoming frames are decrypted the same way. There is no silent
//! fallback key: sending to a peer with no established session is an
//! error naming that peer.
//!
//! Prekey (PQXDH) sessions: when a verified bundle was fetched,
//! [`MessagingSession::establish_session_with_prekey`] carries the
//! encapsulation as a trailer on the Initiate frame and mixes the
//! combined signed/one-time secret into the ratchet root; the
//! responder decapsulates against its installed
//! [`crate::prekeys::PrekeyStore`], consuming the one-time secret
//! only after the initiator authenticates. Sessions without a
//! one-time prekey are flagged, never silent
//! ([`MessagingSession::peer_used_one_time_prekey`]). Replayed
//! Initiate frames never reinstall a ratchet.
//!
//! Rekeying: [`MessagingSession::rekey`] rotates the ratchet's DH
//! keys in place (see `Ratchet::rekey`), automatically also after
//! [`REKEY_AFTER_MESSAGES`](aether_crypto::ratchet::REKEY_AFTER_MESSAGES) messages in a chain; a full rekey — a
//! fresh handshake with new session keys — is
//! [`MessagingSession::rekey_via_handshake`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use aether_crypto::noise::{InitiatorSessionHandshake, SESSION_PROLOGUE};
use aether_crypto::ratchet::{Ratchet, RatchetMessage};
use aether_crypto::{
    HybridKemKeypair, HybridKemPublicKey, HybridSignature, HybridSigningKeypair,
    HybridVerifyingKey, Identity,
};
use aether_p2p::{EndpointAddr, HandshakeFrame, IncomingFrame, Node};
use aether_store::Store;
use aether_store::records::{ConversationRecord, MessageRecord, PollRecord, ReactionRecord};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::delete::DeleteOutcome;
use crate::edit::EditOutcome;
use crate::envelope::{
    CustomFrame, DeleteFrame, EditFrame, Envelope, PinStateFrame, PollCloseFrame, PollCreateFrame,
    PollVoteFrame, ReactionFrame,
};
use crate::group::{EpochKeyBinding, GroupSession, ReceivedEpochKey};
use crate::polls::PollOutcome;
use crate::prekeys::{PrekeyEncapsulation, PrekeyError, PrekeyStore};
use crate::queue::OnlineRetryQueue;
use crate::types::{
    Conversation, ConversationKind, DeliveryStatus, Message, MessageKind, Receipt, TypingIndicator,
};
use crate::{Result, now_millis};

/// AAD bound into every ratchet-encrypted 1:1 message envelope.
const RATCHET_MESSAGE_AAD: &[u8] = b"aether ratchet message v1";

/// Magic prefix of a prekey-carrying Initiate payload:
/// `magic || u32be msg1_len || msg1 || prekey encapsulation`,
/// followed by the initiator hybrid signature over
/// `PREKEY_TRAILER_SIGNATURE_DOMAIN || msg1 || encapsulation`.
/// A legacy Initiate payload is the bare msg1 (fixed length,
/// starting with ML-KEM ciphertext bytes); the magic makes the
/// two forms unambiguous, and stripping the trailer derives a
/// different ratchet root on the responder, so a downgrade to
/// the legacy root is never silent — messages simply do not
/// decrypt, and the session is flagged
/// ([`MessagingSession::peer_used_one_time_prekey`]).
///
/// The signature binds the trailer to this initiation: without
/// it, anyone holding the responder's bundle could swap their
/// own encapsulation onto a captured genuine msg1, burning the
/// one-time prekey it named and resetting the responder's
/// ratchet to a root the initiator never derived. The unsigned
/// v1 form (`AEPI01`) is refused outright.
const PREKEY_INITIATE_MAGIC: &[u8; 6] = b"AEPI02";
/// Unsigned prekey-trailer form, refused (see above).
const PREKEY_INITIATE_MAGIC_UNSIGNED: &[u8; 6] = b"AEPI01";
/// Domain for the initiator signature over a prekey trailer.
const PREKEY_TRAILER_SIGNATURE_DOMAIN: &[u8] = b"aether prekey initiate trailer v2";
/// Serialised hybrid signature length (Ed25519 + ML-DSA-65).
const HYBRID_SIGNATURE_LEN: usize = 3_373;
/// Initiate payload hashes retained per peer for replay refusal.
/// Bounded so a peer rekeying in a loop cannot grow this map
/// without limit; the oldest hashes evict first.
const MAX_ACCEPTED_INITIATES_PER_PEER: usize = 8_192;

/// extra8 replay-loop bound: how many times one Initiate
/// payload may elicit a reply (the cached Respond for a
/// retransmitted most-recent Initiate, or the winning
/// Initiate re-sent for a glare-refused one) before further
/// copies must wait out [`REPLY_ELICITATION_COOLDOWN_MILLIS`].
/// The burst covers honest duplicate delivery (direct +
/// relay + deposit copies of one Initiate, a lost Respond
/// retransmitted at once); past it, a replayed captured
/// Initiate previously elicited an outbound dial / relay /
/// back-deposit — and, on the glare path, a full hybrid
/// re-authentication — on *every* copy, forever. Suppressed
/// copies fail [`crate::MessagingError::Transient`], so
/// deposit ingest holds them for its backoff retry and the
/// reply is re-elicited after the cooldown, never consumed
/// as converged while the peer may still need it.
const MAX_REPLY_ELICITATIONS_BURST: u32 = 3;
/// See [`MAX_REPLY_ELICITATIONS_BURST`]: past the burst, one
/// re-elicitation per peer per this window (matches the
/// app's 30 s handshake-inflight timeout, so an honest
/// retransmission after a lost reply is never suppressed).
const REPLY_ELICITATION_COOLDOWN_MILLIS: u64 = 30_000;

/// extra8 pure: may this Initiate payload elicit another
/// reply now, given how many it already elicited and when
/// the last one went out?
fn reply_elicitation_allowed(elicited: u32, last_millis: u64, now_millis: u64) -> bool {
    elicited < MAX_REPLY_ELICITATIONS_BURST
        || now_millis.saturating_sub(last_millis) >= REPLY_ELICITATION_COOLDOWN_MILLIS
}

/// Post-quantum rekey policy. The Double Ratchet's DH rotation
/// is X25519-only, so post-compromise security between
/// handshakes is classical; only a fresh hybrid handshake
/// (ML-KEM-768 + X25519, PQXDH prekey when available) restores
/// PQ security. A session is therefore re-handshaked after
/// this many sent ratchet frames or this long, whichever
/// first — the SPQR-style periodic PQ ratchet step, at
/// handshake granularity. Ratchets are in-memory only, so a
/// restart already forces a fresh PQ handshake; this bound
/// covers long-lived processes.
pub const PQ_REKEY_AFTER_SENT_FRAMES: u64 = 1_000;
/// See [`PQ_REKEY_AFTER_SENT_FRAMES`]: 7 days.
pub const PQ_REKEY_AFTER_MILLIS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Minimum gap between PQ rekey attempts to one peer, so a
/// peer who never answers cannot be handshake-flooded.
pub const PQ_REKEY_ATTEMPT_COOLDOWN_MILLIS: u64 = 60 * 60 * 1000;

/// Per-peer PQ rekey bookkeeping for the installed session.
#[derive(Clone, Copy, Debug, Default)]
struct PqSessionState {
    /// When the current session's PQ handshake completed.
    established_millis: u64,
    /// Ratchet frames sent since that handshake.
    sent_since_pq: u64,
    /// Last PQ rekey attempt (0 = none).
    last_attempt_millis: u64,
}

/// Incoming text has no fixed size limit (Jami-style):
/// transport frame/fragment bounds and device storage are
/// the only limits, never an artificial product cap.
/// AAD for group/channel ciphertext: domain + group id + epoch.
fn group_message_aad(group_id: Uuid, epoch: u32) -> Vec<u8> {
    let mut aad = b"aether group message v2".to_vec();
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

fn status_str(status: DeliveryStatus) -> &'static str {
    match status {
        DeliveryStatus::Queued => "queued",
        DeliveryStatus::Sent => "sent",
        DeliveryStatus::Delivered => "delivered",
        DeliveryStatus::Read => "read",
        DeliveryStatus::Failed => "failed",
        DeliveryStatus::Unknown => "unknown",
    }
}

/// Dial intent for retrying an already-persisted message
/// ([`MessagingSession::send_existing_via_node`]). A row
/// still Queued is user-composed mail that has never left
/// this device: the user's send intent stands until it
/// delivers or fails, so the retry forces past reconnect
/// backoff like the original tap
/// ([`aether_p2p::DialIntent::User`]) instead of being
/// deferred as background plumbing — deferred retries
/// were then recorded as route failures, parking the very
/// route the queued mail needed. A row already Sent
/// (unreceipted resend of possibly-delivered mail) stays
/// Background and respects backoff: it must not hammer a
/// peer for a receipt that may simply have been lost.
fn retry_dial_intent(still_queued: bool) -> aether_p2p::DialIntent {
    if still_queued {
        aether_p2p::DialIntent::User
    } else {
        aether_p2p::DialIntent::Background
    }
}

fn lock_error<T>(err: &std::sync::PoisonError<T>) -> crate::MessagingError {
    // urgent-rx-p13: a poisoned lock is a local condition,
    // not a property of the peer's frame — typed Transient
    // so a deposited frame is re-ingested, not dropped as
    // permanently invalid.
    crate::MessagingError::Transient(format!("session lock poisoned: {err}"))
}

/// Split an Initiate payload into `(msg1_bytes, prekey trailer)`.
/// Legacy payloads are the bare msg1; prekey payloads are
/// `PREKEY_INITIATE_MAGIC || u32be msg1_len || msg1 || trailer`
/// (see the magic's documentation). Strict: a magic-prefixed
/// payload that does not parse exactly is an error, never a
/// fallback to the legacy form.
/// A parsed prekey trailer: the encapsulation, its exact wire
/// bytes (for signature verification), and the initiator
/// signature over it.
struct PrekeyTrailer<'a> {
    encapsulation: PrekeyEncapsulation,
    encapsulation_bytes: &'a [u8],
    signature: &'a [u8],
}

fn parse_initiate_payload(payload: &[u8]) -> Result<(&[u8], Option<PrekeyTrailer<'_>>)> {
    if payload.starts_with(PREKEY_INITIATE_MAGIC_UNSIGNED) {
        return Err(crate::MessagingError::Invalid(
            "unsigned prekey initiate trailer refused".into(),
        ));
    }
    let Some(rest) = payload.strip_prefix(PREKEY_INITIATE_MAGIC.as_slice()) else {
        return Ok((payload, None));
    };
    let Some((len_bytes, rest)) = rest.split_at_checked(4) else {
        return Err(crate::MessagingError::Invalid(
            "prekey initiate frame truncated before msg1 length".into(),
        ));
    };
    let msg1_len =
        u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    let Some((msg1, trailer)) = rest.split_at_checked(msg1_len) else {
        return Err(crate::MessagingError::Invalid(
            "prekey initiate frame msg1 length exceeds the frame".into(),
        ));
    };
    let Some(split) = trailer.len().checked_sub(HYBRID_SIGNATURE_LEN) else {
        return Err(crate::MessagingError::Invalid(
            "prekey initiate frame truncated before trailer signature".into(),
        ));
    };
    let (encapsulation_bytes, signature) = trailer.split_at(split);
    let encapsulation = PrekeyEncapsulation::from_bytes(encapsulation_bytes)
        .map_err(crate::MessagingError::from)?;
    if !encapsulation.one_time_consistent() {
        return Err(crate::MessagingError::Invalid(
            "prekey encapsulation one-time id/ciphertext mismatch".into(),
        ));
    }
    Ok((
        msg1,
        Some(PrekeyTrailer {
            encapsulation,
            encapsulation_bytes,
            signature,
        }),
    ))
}

/// Bytes the initiator signs to bind a prekey trailer to msg1.
fn prekey_trailer_signed_bytes(msg1_bytes: &[u8], encapsulation_bytes: &[u8]) -> Vec<u8> {
    let mut signed = Vec::with_capacity(
        PREKEY_TRAILER_SIGNATURE_DOMAIN.len() + msg1_bytes.len() + encapsulation_bytes.len(),
    );
    signed.extend_from_slice(PREKEY_TRAILER_SIGNATURE_DOMAIN);
    signed.extend_from_slice(msg1_bytes);
    signed.extend_from_slice(encapsulation_bytes);
    signed
}

/// This session's local key material, extracted from the local
/// [`Identity`] by [`MessagingSession::set_local_identity`]: the
/// hybrid KEM keypair (decapsulation + Noise IK static key) and the
/// hybrid signing keypair (handshake signatures).
struct LocalKeys {
    kem: HybridKemKeypair,
    signing: HybridSigningKeypair,
}

/// A peer's public keys for a session, plus the handshake hash of the
/// session currently installed for them (when one is).
struct PeerSessionKeys {
    kem_public: HybridKemPublicKey,
    sig_public: HybridVerifyingKey,
    handshake_hash: Option<[u8; 32]>,
    /// Whether the installed session mixed in a one-time prekey
    /// secret. `None` until a session completes; `Some(false)` is
    /// the flagged legacy/signed-only mode, never silent.
    used_one_time_prekey: Option<bool>,
}

/// urgent-rx: pending-initiation lifetime. Long enough for
/// a DHT deposit Respond to return while the receiver was
/// briefly offline; past it the initiation is re-driven
/// fresh instead of wedging glare/completion forever.
pub const PENDING_HANDSHAKE_TTL_MILLIS: u64 = 30 * 60 * 1000;

/// urgent-rx: pure stale check (unit-tested).
#[must_use]
pub fn pending_handshake_stale(created_millis: u64, now_millis: u64) -> bool {
    now_millis.saturating_sub(created_millis) >= PENDING_HANDSHAKE_TTL_MILLIS
}

/// A handshake this side initiated: the Noise/KEM state, the exact
/// msg1 bytes sent (to pre-verify the responder's signature over
/// them before the pending state is consumed), the exact Initiate
/// payload sent (re-sent verbatim when simultaneous initiation —
/// glare — resolves in this side's favour, see
/// [`MessagingSession::accept_session`]), and the prekey secret to
/// mix into the ratchet root on completion.
struct PendingHandshake {
    state: InitiatorSessionHandshake,
    msg1_bytes: Vec<u8>,
    initiate_payload: Vec<u8>,
    /// urgent-rx: when this initiation began. A pending
    /// handshake older than [`PENDING_HANDSHAKE_TTL_MILLIS`]
    /// is stale: it must not win glare forever against a
    /// live Initiate that actually arrived, nor complete
    /// from a Respond to a long-dead initiation.
    created_millis: u64,
    prekey_secret: Option<Zeroizing<[u8; 32]>>,
    used_one_time_prekey: bool,
}

/// Read one u32 little-endian length-prefixed field from serialised
/// identity bytes, as produced by [`Identity::to_bytes`].
fn read_identity_field(bytes: &[u8], offset: &mut usize) -> Result<Zeroizing<Vec<u8>>> {
    // Checked arithmetic throughout: `offset + len` must not wrap
    // (32-bit targets) into a passing bounds check.
    let len_end = offset.checked_add(4).ok_or_else(|| {
        crate::MessagingError::Invalid("identity field offset overflow".to_string())
    })?;
    if bytes.len() < len_end {
        return Err(crate::MessagingError::Invalid(
            "truncated identity: missing field length".to_string(),
        ));
    }
    let len = u32::from_le_bytes(
        bytes[*offset..len_end]
            .try_into()
            .map_err(|_| crate::MessagingError::Invalid("bad identity field length".into()))?,
    ) as usize;
    let field_end = len_end.checked_add(len).ok_or_else(|| {
        crate::MessagingError::Invalid("identity field length overflow".to_string())
    })?;
    if bytes.len() < field_end {
        return Err(crate::MessagingError::Invalid(
            "truncated identity: field extends past the end".to_string(),
        ));
    }
    let field = Zeroizing::new(bytes[len_end..field_end].to_vec());
    *offset = field_end;
    Ok(field)
}

/// Extract the local KEM and signing keypairs from an [`Identity`].
///
/// This mirrors the documented v1 serialisation of
/// [`Identity::to_bytes`] (magic `"YZID02"`, then four u32
/// little-endian length-prefixed fields: Ed25519 secret, ML-DSA
/// secret + public, ML-KEM secret, `X25519` secret) and rebuilds the
/// keypairs with their own validated constructors, so a corrupt or
/// foreign blob is rejected here. If `Identity` grows accessors for
/// its keypairs, this helper should be replaced by them; the bytes
/// never leave this process and are never written anywhere.
fn local_keys_from_identity(
    identity: &Identity,
) -> Result<(HybridKemKeypair, HybridSigningKeypair)> {
    // Serialised identity = all long-term secrets: wiped on drop.
    // (This was a plain Vec: the comment claimed wiping the code
    // did not do, leaving every long-term secret in freed heap.)
    let bytes = Zeroizing::new(identity.to_bytes());
    if bytes.len() < 6 || &bytes[..6] != b"YZID02" {
        return Err(crate::MessagingError::Invalid(
            "bad identity magic (expected YZID02)".into(),
        ));
    }
    let mut offset = 6;
    let ed25519_field = read_identity_field(&bytes, &mut offset)?;
    let mldsa_field = read_identity_field(&bytes, &mut offset)?;
    let mlkem_field = read_identity_field(&bytes, &mut offset)?;
    let x25519_field = read_identity_field(&bytes, &mut offset)?;
    if offset != bytes.len() {
        return Err(crate::MessagingError::Invalid(
            "trailing bytes after identity".into(),
        ));
    }
    let ed25519_secret: [u8; 32] = ed25519_field
        .as_slice()
        .try_into()
        .map_err(|_| crate::MessagingError::Invalid("Ed25519 secret must be 32 bytes".into()))?;
    let x25519_secret: [u8; 32] = x25519_field
        .as_slice()
        .try_into()
        .map_err(|_| crate::MessagingError::Invalid("X25519 secret must be 32 bytes".into()))?;
    let signing =
        HybridSigningKeypair::from_secret_bytes(Zeroizing::new(ed25519_secret), mldsa_field)
            .map_err(crate::MessagingError::Crypto)?;
    let kem = HybridKemKeypair::from_secret_bytes(mlkem_field, Zeroizing::new(x25519_secret))
        .map_err(crate::MessagingError::Crypto)?;
    Ok((kem, signing))
}

/// Callback that persists a prekey-store snapshot (see
/// [`MessagingSession::set_prekey_store`]). The snapshot
/// contains secrets: the callback must store it encrypted.
pub type PrekeyPersistCallback = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// Most recent Respond frame per peer id, paired with the
/// hash of the Initiate it answered.
type LastRespondByPeer = HashMap<String, ([u8; 32], Vec<u8>)>;

/// Accepted Initiate payload hashes per peer id: the lookup set
/// plus insertion order for oldest-first eviction.
type AcceptedInitiatesByPeer = HashMap<String, (HashSet<[u8; 32]>, VecDeque<[u8; 32]>)>;

/// extra8: per-peer reply-elicitation ledger — the Initiate
/// payload hash that last elicited a reply, how many replies
/// it elicited, and when the last went out. One entry per
/// peer (a newer Initiate replaces it), so a replay flood
/// cannot grow it.
type ReplyElicitationsByPeer = HashMap<String, ([u8; 32], u32, u64)>;

/// A messaging session for one local identity.
pub struct MessagingSession {
    /// Local peer id (fingerprint hex).
    pub local_peer_id: String,
    store: Arc<Store>,
    queue: Mutex<OnlineRetryQueue>,
    /// One Double Ratchet per peer id, each behind its own lock:
    /// decrypting one peer's frame (trial-copy + AEAD, and the
    /// skipped-key store can be large) must not block every other
    /// peer's send/receive behind one global mutex.
    ratchets: Mutex<HashMap<String, Arc<Mutex<Ratchet>>>>,
    /// One group session per group id.
    groups: Mutex<HashMap<Uuid, GroupSession>>,
    /// Local key material for handshakes, set by
    /// [`MessagingSession::set_local_identity`].
    local_keys: Mutex<Option<LocalKeys>>,
    /// Handshakes this side initiated and is waiting to complete,
    /// keyed by peer id.
    pending_handshakes: Mutex<HashMap<String, PendingHandshake>>,
    /// Own signed/one-time prekey secrets, installed by
    /// [`MessagingSession::set_prekey_store`]. Initiations carrying
    /// a prekey trailer decapsulate against this store; without
    /// one, a trailer is refused rather than silently ignored.
    prekey_store: Mutex<Option<PrekeyStore>>,
    /// Persists a prekey-store snapshot after one-time
    /// consumption, so consumption survives restart. The snapshot
    /// contains secrets: the callback must store it encrypted.
    prekey_persist: Mutex<Option<PrekeyPersistCallback>>,
    /// BLAKE3 hashes of Initiate payloads already accepted, per
    /// peer. A captured Initiate replayed later must not reset
    /// the installed ratchet (session rollback / denial of
    /// service) or re-consume a one-time prekey. In-memory only:
    /// after a restart, one-time consumption still blocks prekey
    /// replays, but a legacy Initiate replay is only stopped
    /// once it has been accepted again in this process.
    accepted_initiates: Mutex<AcceptedInitiatesByPeer>,
    /// BLAKE3 hashes of Initiate payloads refused in glare
    /// this side won, per peer. Kept apart from
    /// `accepted_initiates`: a retransmission of a refused
    /// Initiate (the winning Initiate back-deposit/dial was
    /// lost) must re-elicit the winning Initiate after the
    /// initiator re-authenticates, not Err as a replay —
    /// that Err livelocked first contact. Only once a
    /// session has converged (or the payload is actually
    /// accepted) does it become replay-refused.
    glare_refused_initiates: Mutex<AcceptedInitiatesByPeer>,
    /// Serialises handshake state transitions (establish /
    /// accept / complete) so two concurrent copies of one
    /// Initiate cannot both pass the replay check and install
    /// competing ratchets, and a Respond cannot race the
    /// pending handshake it completes.
    handshake_lock: Mutex<()>,
    /// Serialises envelope ingestion so the duplicate/id-
    /// collision check and the store write are atomic against
    /// a concurrent re-delivery of the same envelope (live +
    /// mailbox paths racing).
    ingest_lock: Mutex<()>,
    /// Newest pin-state `updated_millis` applied per
    /// conversation (clamped to near-now), so a re-delivered
    /// older pin list cannot overwrite a newer one.
    pin_watermarks: Mutex<HashMap<Uuid, u64>>,
    /// The most recent Respond frame per peer, with the hash of
    /// the Initiate it answered: a retransmitted Initiate (the
    /// Respond was lost) gets the same Respond back, without
    /// reinstalling the ratchet or re-consuming a prekey.
    last_respond: Mutex<LastRespondByPeer>,
    /// extra8: reply-elicitation ledger bounding how often
    /// one Initiate payload can make this side re-send a
    /// Respond / winning Initiate (see
    /// [`MAX_REPLY_ELICITATIONS_BURST`]).
    reply_elicitations: Mutex<ReplyElicitationsByPeer>,
    /// extra8: BLAKE3 hash of the most recent Respond payload
    /// this side completed per peer. An exact re-delivery of
    /// that Respond (deposit keeper republish, direct+relay
    /// duplicate) is idempotent `Ok` while its session is
    /// installed and no new handshake is pending — previously
    /// it failed permanent-invalid, which deposit ingest
    /// answered by dropping the deposit and starting a fresh
    /// handshake, churning the working ratchet on every
    /// duplicate copy.
    last_completed_respond: Mutex<HashMap<String, [u8; 32]>>,
    /// Peers' public keys (and handshake hashes) for established or
    /// in-progress sessions, keyed by peer id.
    peer_keys: Mutex<HashMap<String, PeerSessionKeys>>,
    /// Linked-device endpoint id -> canonical identity id (the
    /// primary device's endpoint id; for our own devices, our
    /// local peer id). Installed by the app from the signed
    /// device lists it holds, so a reaction sent from any of an
    /// identity's devices is stored under that one identity —
    /// never once per device, and a removal from a different
    /// device of the same identity still lands.
    device_identity: Mutex<HashMap<String, String>>,
    /// PQ rekey bookkeeping per peer (see
    /// [`PQ_REKEY_AFTER_SENT_FRAMES`]).
    pq_sessions: Mutex<HashMap<String, PqSessionState>>,
}

/// What one incoming P2P frame carried, after decryption:
/// a message (persisted), a typing indicator, or neither
/// (a receipt, reaction, edit, delete, pin-state or custom
/// frame, applied to the store on receipt).
#[derive(Clone, Debug, Default)]
pub struct HandledFrame {
    /// The message the frame carried, if any.
    pub message: Option<Message>,
    /// The typing indicator the frame carried, if any.
    pub typing: Option<TypingIndicator>,
    /// The edit outcome, if the frame carried an edit.
    pub edit: Option<EditOutcome>,
    /// The poll outcome, if the frame carried a poll create,
    /// vote or close.
    pub poll: Option<PollOutcome>,
    /// The delete outcome, if the frame carried a delete.
    pub delete: Option<DeleteOutcome>,
    /// The pin state, if the frame carried a pin-state broadcast.
    pub pin_state: Option<PinStateFrame>,
    /// The custom frame, if the frame carried one. The session
    /// never interprets it: the receiving feature dispatches on
    /// `custom.kind` (see `envelope::CustomFrame`).
    pub custom: Option<CustomFrame>,
    /// The delivery/read receipt the frame carried, if any,
    /// with its peer timestamp intact so the app can record
    /// seen times (`seen::SeenState::apply_legacy_receipt`).
    /// Only authenticated delivered/read receipts surface here.
    pub receipt: Option<Receipt>,
    /// A genuine duplicate of a message already stored (same
    /// author identity + conversation). Surfaced separately
    /// from `message` so the app re-sends the delivered
    /// receipt — if the first receipt was lost, the sender
    /// otherwise sits on a single tick forever, because every
    /// re-delivery was dropped silently — without bumping
    /// unread or notifying again.
    pub duplicate_message: Option<Message>,
}

impl HandledFrame {
    /// A frame that carried a message.
    fn with_message(message: Message) -> Self {
        Self {
            message: Some(message),
            ..Self::default()
        }
    }

    /// A frame that carried a typing indicator.
    fn with_typing(typing: TypingIndicator) -> Self {
        Self {
            typing: Some(typing),
            ..Self::default()
        }
    }

    /// A frame that carried a message edit.
    fn with_edit(edit: EditOutcome) -> Self {
        Self {
            edit: Some(edit),
            ..Self::default()
        }
    }

    /// A frame that carried a message delete-for-everyone.
    fn with_delete(delete: DeleteOutcome) -> Self {
        Self {
            delete: Some(delete),
            ..Self::default()
        }
    }

    /// A frame that carried a poll create, vote or close.
    fn with_poll(poll: PollOutcome) -> Self {
        Self {
            poll: Some(poll),
            ..Self::default()
        }
    }

    /// A frame that carried a pin-state broadcast.
    fn with_pin_state(pin_state: PinStateFrame) -> Self {
        Self {
            pin_state: Some(pin_state),
            ..Self::default()
        }
    }

    /// A frame that carried a generic typed frame.
    fn with_custom(custom: CustomFrame) -> Self {
        Self {
            custom: Some(custom),
            ..Self::default()
        }
    }

    /// A frame that re-delivered an already-stored message.
    fn with_duplicate_message(message: Message) -> Self {
        Self {
            duplicate_message: Some(message),
            ..Self::default()
        }
    }

    /// A frame that carried a delivery/read receipt.
    fn with_receipt(receipt: Receipt) -> Self {
        Self {
            receipt: Some(receipt),
            ..Self::default()
        }
    }
}

impl MessagingSession {
    /// The per-peer ratchet lock for `peer_id`, if a session is
    /// installed. The map lock is released before the ratchet
    /// lock is taken, so peers never block each other.
    fn ratchet_for(&self, peer_id: &str) -> Result<Option<Arc<Mutex<Ratchet>>>> {
        let ratchets = self.ratchets.lock().map_err(|e| lock_error(&e))?;
        Ok(ratchets.get(peer_id).cloned())
    }

    /// Remember an Initiate payload hash from `peer_id` as
    /// accepted, so the same payload can never reinstall a
    /// ratchet later. Bounded, oldest evicted first.
    fn record_accepted_initiate(&self, peer_id: &str, payload_hash: [u8; 32]) -> Result<()> {
        Self::record_initiate_hash(&self.accepted_initiates, peer_id, payload_hash)
    }

    /// Remember an Initiate payload hash refused in glare
    /// this side won (see `glare_refused_initiates`).
    fn record_glare_refused_initiate(&self, peer_id: &str, payload_hash: [u8; 32]) -> Result<()> {
        Self::record_initiate_hash(&self.glare_refused_initiates, peer_id, payload_hash)
    }

    fn record_initiate_hash(
        map: &Mutex<AcceptedInitiatesByPeer>,
        peer_id: &str,
        payload_hash: [u8; 32],
    ) -> Result<()> {
        let mut accepted = map.lock().map_err(|e| lock_error(&e))?;
        let (hashes, order) = accepted.entry(peer_id.to_string()).or_default();
        if hashes.insert(payload_hash) {
            order.push_back(payload_hash);
            while order.len() > MAX_ACCEPTED_INITIATES_PER_PEER {
                if let Some(oldest) = order.pop_front() {
                    hashes.remove(&oldest);
                }
            }
        }
        Ok(())
    }

    fn initiate_hash_recorded(
        map: &Mutex<AcceptedInitiatesByPeer>,
        peer_id: &str,
        payload_hash: &[u8; 32],
    ) -> Result<bool> {
        let recorded = map.lock().map_err(|e| lock_error(&e))?;
        Ok(recorded
            .get(peer_id)
            .is_some_and(|(hashes, _)| hashes.contains(payload_hash)))
    }

    fn forget_glare_refused_initiate(&self, peer_id: &str, payload_hash: &[u8; 32]) -> Result<()> {
        let mut refused = self
            .glare_refused_initiates
            .lock()
            .map_err(|e| lock_error(&e))?;
        if let Some((hashes, order)) = refused.get_mut(peer_id) {
            hashes.remove(payload_hash);
            order.retain(|hash| hash != payload_hash);
        }
        Ok(())
    }

    /// extra8: whether `payload_hash` may elicit another
    /// reply to `peer_id` now (see
    /// [`reply_elicitation_allowed`]). Read-only: call
    /// [`MessagingSession::note_reply_elicited`] when the
    /// reply is actually returned.
    fn reply_elicitation_due(&self, peer_id: &str, payload_hash: &[u8; 32]) -> Result<bool> {
        let ledger = self.reply_elicitations.lock().map_err(|e| lock_error(&e))?;
        Ok(match ledger.get(peer_id) {
            Some((hash, elicited, last_millis)) if hash == payload_hash => {
                reply_elicitation_allowed(*elicited, *last_millis, now_millis())
            }
            _ => true,
        })
    }

    /// extra8: record that `payload_hash` just elicited a
    /// reply to `peer_id` (a different payload resets the
    /// burst: a fresh Initiate is a fresh handshake, not a
    /// replay of the previous one).
    fn note_reply_elicited(&self, peer_id: &str, payload_hash: [u8; 32]) -> Result<()> {
        let mut ledger = self.reply_elicitations.lock().map_err(|e| lock_error(&e))?;
        let entry = ledger
            .entry(peer_id.to_string())
            .or_insert((payload_hash, 0, 0));
        if entry.0 != payload_hash {
            *entry = (payload_hash, 0, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.2 = now_millis();
        Ok(())
    }

    /// extra8: typed refusal for a duplicate Initiate whose
    /// reply was already elicited inside the cooldown.
    /// Transient, never replay-converged: the peer may still
    /// be waiting for that reply, so deposit ingest must hold
    /// the frame for backoff retry (re-eliciting after the
    /// cooldown) instead of consuming it.
    fn elicitation_suppressed(peer_id: &str) -> crate::MessagingError {
        crate::MessagingError::Transient(format!(
            "duplicate initiate from peer {peer_id} already elicited a handshake reply; \
             re-elicitation suppressed until cooldown"
        ))
    }

    /// Refuse a session with ourselves: a reflected handshake or
    /// ratchet frame naming our own endpoint is never a peer.
    /// (Own *other* devices have different endpoint ids and are
    /// unaffected.)
    fn reject_self_peer(&self, peer_id: &str) -> Result<()> {
        if peer_id.is_empty() || peer_id.len() > 512 {
            return Err(crate::MessagingError::Invalid(
                "peer id must be 1..=512 bytes".into(),
            ));
        }
        if peer_id == self.local_peer_id {
            return Err(crate::MessagingError::Invalid(
                "refusing a session with our own endpoint id (reflected frame)".into(),
            ));
        }
        Ok(())
    }

    /// Create a session backed by `store`.
    #[must_use]
    pub fn new(local_peer_id: String, store: Arc<Store>) -> Self {
        Self {
            local_peer_id,
            store,
            queue: Mutex::new(OnlineRetryQueue::new()),
            ratchets: Mutex::new(HashMap::new()),
            groups: Mutex::new(HashMap::new()),
            local_keys: Mutex::new(None),
            pending_handshakes: Mutex::new(HashMap::new()),
            prekey_store: Mutex::new(None),
            prekey_persist: Mutex::new(None),
            accepted_initiates: Mutex::new(HashMap::new()),
            glare_refused_initiates: Mutex::new(HashMap::new()),
            handshake_lock: Mutex::new(()),
            ingest_lock: Mutex::new(()),
            pin_watermarks: Mutex::new(HashMap::new()),
            last_respond: Mutex::new(HashMap::new()),
            reply_elicitations: Mutex::new(HashMap::new()),
            last_completed_respond: Mutex::new(HashMap::new()),
            peer_keys: Mutex::new(HashMap::new()),
            device_identity: Mutex::new(HashMap::new()),
            pq_sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Replace the linked-device alias map (device endpoint id
    /// -> canonical identity id). The app rebuilds it from its
    /// own signed list plus every peer list it holds whenever
    /// one changes, so a revoked device drops out of the map
    /// with the list that revoked it. Self-aliases are dropped.
    pub fn set_device_identity_aliases(&self, aliases: impl IntoIterator<Item = (String, String)>) {
        if let Ok(mut map) = self.device_identity.lock() {
            *map = aliases
                .into_iter()
                .filter(|(device, identity)| {
                    device != identity && !device.is_empty() && !identity.is_empty()
                })
                .collect();
        }
    }

    /// The canonical identity a device endpoint belongs to:
    /// itself, unless the alias map names a primary for it.
    #[must_use]
    pub fn canonical_identity(&self, device_id: &str) -> String {
        self.device_identity
            .lock()
            .ok()
            .and_then(|map| map.get(device_id).cloned())
            .unwrap_or_else(|| device_id.to_string())
    }

    /// The stored author id to authorise an edit/delete frame
    /// against: when the authenticated sending device belongs
    /// to the same identity as the stored message's sender
    /// (per the signed-list alias map), the frame is the
    /// author's, whichever of their devices sent the original
    /// and whichever sent this frame. Otherwise the raw peer
    /// id, so the apply functions reject it as `NotSender` (or
    /// `UnknownMessage`). The alias map only ever comes from
    /// verified signed device lists, and a revoked device
    /// drops out of it, so this grants nothing to strangers
    /// or revoked devices.
    fn authorised_author(&self, message_id: Uuid, peer_id: &str) -> String {
        if let Ok(Some(record)) = self.store.get_message(&message_id.to_string())
            && self.canonical_identity(&record.sender_id) == self.canonical_identity(peer_id)
        {
            return record.sender_id.clone();
        }
        peer_id.to_string()
    }

    /// Install the local identity's key material for handshakes.
    /// Call once after loading the local identity, before
    /// [`MessagingSession::establish_session`] or
    /// [`MessagingSession::accept_session`].
    ///
    /// Installing a *different* identity (key rotation) drops
    /// every ratchet, pending handshake and peer-key record:
    /// sessions established under the old identity must never be
    /// silently continued under the new one.
    ///
    /// # Errors
    ///
    /// Returns an error if the identity bytes cannot be parsed.
    pub fn set_local_identity(&self, identity: &Identity) -> Result<()> {
        // Serialised with handshakes and ingestion: an accept
        // racing an identity change must not install a ratchet
        // under the old identity after the clear below.
        let _handshake_guard = self.handshake_lock.lock().map_err(|e| lock_error(&e))?;
        let _ingest_guard = self.ingest_lock.lock().map_err(|e| lock_error(&e))?;
        let (kem, signing) = local_keys_from_identity(identity)?;
        let changed = {
            let mut keys = self.local_keys.lock().map_err(|e| lock_error(&e))?;
            let changed = keys.as_ref().is_some_and(|old| {
                old.kem.public_key().to_bytes() != kem.public_key().to_bytes()
                    || old.signing.verifying_key() != signing.verifying_key()
            });
            *keys = Some(LocalKeys { kem, signing });
            changed
        };
        if changed {
            self.ratchets.lock().map_err(|e| lock_error(&e))?.clear();
            if let Ok(mut pq) = self.pq_sessions.lock() {
                pq.clear();
            }
            self.pending_handshakes
                .lock()
                .map_err(|e| lock_error(&e))?
                .clear();
            self.peer_keys.lock().map_err(|e| lock_error(&e))?.clear();
            self.accepted_initiates
                .lock()
                .map_err(|e| lock_error(&e))?
                .clear();
            self.last_respond
                .lock()
                .map_err(|e| lock_error(&e))?
                .clear();
            // extra8: glare refusals, elicitation ledger and
            // completed-Respond hashes name handshakes under
            // the old identity too; none may gate or
            // idempotently absorb a handshake under the new
            // one. (Glare refusals were previously missed
            // here, unlike accepted Initiates.)
            self.glare_refused_initiates
                .lock()
                .map_err(|e| lock_error(&e))?
                .clear();
            self.reply_elicitations
                .lock()
                .map_err(|e| lock_error(&e))?
                .clear();
            self.last_completed_respond
                .lock()
                .map_err(|e| lock_error(&e))?
                .clear();
            // Group keys and queued messages belong to the old
            // identity too: neither may be used or sent under
            // the new one.
            self.groups.lock().map_err(|e| lock_error(&e))?.clear();
            *self.queue.lock().map_err(|e| lock_error(&e))? = OnlineRetryQueue::new();
            self.pin_watermarks
                .lock()
                .map_err(|e| lock_error(&e))?
                .clear();
        }
        Ok(())
    }

    /// Whether [`MessagingSession::set_local_identity`] has been called.
    #[must_use]
    pub fn has_local_identity(&self) -> bool {
        self.local_keys.lock().is_ok_and(|keys| keys.is_some())
    }

    /// Install the own prekey store plus the callback that
    /// persists its snapshot (encrypted at rest — snapshots
    /// contain secret keys) after every mutation: one-time
    /// consumption, bundle allocation and signed-prekey rotation
    /// must all survive restart, or a consumed one-time prekey
    /// could be resurrected from a stale snapshot. The callback
    /// must not call back into this session.
    ///
    /// # Errors
    ///
    /// Returns an error if a session lock is poisoned; on
    /// error nothing is installed.
    pub fn set_prekey_store(
        &self,
        store: PrekeyStore,
        persist: PrekeyPersistCallback,
    ) -> anyhow::Result<()> {
        // Serialised with handshakes: swapping the store mid-
        // accept could consume a one-time prekey from the old
        // store and persist the new one's snapshot, resurrecting
        // the consumed secret.
        let _handshake_guard = self
            .handshake_lock
            .lock()
            .map_err(|e| anyhow::anyhow!("handshake lock poisoned: {e}"))?;
        // Lock both halves before mutating either (same
        // store -> persist order as `with_prekey_store` /
        // `persist_prekey_snapshot`, so no lock inversion):
        // a poisoned persist lock must not leave a new store
        // installed behind the old (or no) persist callback,
        // and a concurrent `with_prekey_store` must never
        // persist the new store's snapshot through the old
        // callback. On error nothing is installed.
        let mut guard = self
            .prekey_store
            .lock()
            .map_err(|e| anyhow::anyhow!("prekey store lock poisoned: {e}"))?;
        let mut persist_guard = self
            .prekey_persist
            .lock()
            .map_err(|e| anyhow::anyhow!("prekey persist lock poisoned: {e}"))?;
        *guard = Some(store);
        *persist_guard = Some(persist);
        Ok(())
    }

    /// Whether a prekey store is installed.
    #[must_use]
    pub fn has_prekey_store(&self) -> bool {
        self.prekey_store.lock().is_ok_and(|store| store.is_some())
    }

    /// Run `f` against the own prekey store, persisting the
    /// snapshot afterwards (allocation/rotation/consumption are
    /// mutations even when `f` looks read-only). `None` when no
    /// store is installed.
    pub fn with_prekey_store<T>(&self, f: impl FnOnce(&mut PrekeyStore) -> T) -> Option<T> {
        let mut guard = self.prekey_store.lock().ok()?;
        let store = guard.as_mut()?;
        let out = f(store);
        self.persist_prekey_snapshot(store);
        Some(out)
    }

    /// Persist the current prekey-store snapshot via the callback
    /// installed with [`MessagingSession::set_prekey_store`].
    fn persist_prekey_snapshot(&self, store: &PrekeyStore) {
        let persist = self
            .prekey_persist
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        if let Some(persist) = persist {
            let snapshot = store.to_bytes();
            persist(&snapshot);
        }
    }

    /// Run `f` with the local key material, or an error naming the
    /// missing local identity.
    fn with_local_keys<T>(&self, f: impl FnOnce(&LocalKeys) -> Result<T>) -> Result<T> {
        let keys = self.local_keys.lock().map_err(|e| lock_error(&e))?;
        let Some(keys) = keys.as_ref() else {
            // urgent-rx-p13: identity not installed yet is a
            // local startup-ordering condition — transient,
            // so a deposited frame is re-ingested after
            // `set_local_identity`, not dropped as invalid.
            return Err(crate::MessagingError::Transient(
                "no local identity set; call set_local_identity before handshaking".into(),
            ));
        };
        f(keys)
    }

    /// Begin a session handshake with a peer, as initiator.
    ///
    /// Runs the full hybrid KEM + Noise IK handshake: a fresh
    /// ML-KEM-768 encapsulation to `peer_kem_pub`, fresh ephemeral
    /// `X25519` keys, and a hybrid signature over message 1 (see
    /// `aether-crypto` `noise::initiator_begin_session`). No static
    /// shared secret is reused: every call generates fresh KEM and
    /// ephemeral material, so every session has fresh keys.
    ///
    /// This is the legacy form with no prekey secret mixed into
    /// the ratchet root; the resulting session is flagged
    /// ([`MessagingSession::peer_used_one_time_prekey`] returns
    /// `Some(false)`). Prefer
    /// [`MessagingSession::establish_session_with_prekey`] when a
    /// verified bundle was fetched.
    ///
    /// Returns the [`HandshakeFrame::Initiate`] frame to send to the
    /// peer (over the node, or in memory via `Node::inject_frame`).
    /// The ratchet is installed only when the peer's reply is
    /// processed with [`MessagingSession::complete_session`].
    ///
    /// # Errors
    ///
    /// Returns an error if no local identity is set or the handshake
    /// cannot be started.
    pub fn establish_session(
        &self,
        peer_id: &str,
        peer_kem_pub: &HybridKemPublicKey,
        peer_sig_pub: &HybridVerifyingKey,
    ) -> Result<HandshakeFrame> {
        self.establish_session_with_prekey(peer_id, peer_kem_pub, peer_sig_pub, None)
    }

    /// Begin a session handshake mixing a prekey secret into the
    /// ratchet root (PQXDH-style forward secrecy): `prekey` is the
    /// `(secret, encapsulation)` pair from
    /// `prekeys::encapsulate_to_bundle` against the peer's
    /// verified bundle. The encapsulation travels as a trailer on
    /// the Initiate frame; the responder decapsulates it against
    /// its [`PrekeyStore`] and mixes the same secret in, so both
    /// roots agree. Stripping or substituting the trailer derives
    /// a different root — never a silently weaker same root.
    ///
    /// # Errors
    ///
    /// Returns an error if no local identity is set, the peer is
    /// ourselves, the encapsulation is mismatched, or the
    /// handshake cannot be started. On error no pending state is
    /// installed and any previous session is untouched.
    pub fn establish_session_with_prekey(
        &self,
        peer_id: &str,
        peer_kem_pub: &HybridKemPublicKey,
        peer_sig_pub: &HybridVerifyingKey,
        prekey: Option<(Zeroizing<[u8; 32]>, PrekeyEncapsulation)>,
    ) -> Result<HandshakeFrame> {
        let _handshake_guard = self.handshake_lock.lock().map_err(|e| lock_error(&e))?;
        self.reject_self_peer(peer_id)?;
        if let Some((_, encapsulation)) = &prekey
            && !encapsulation.one_time_consistent()
        {
            return Err(crate::MessagingError::Invalid(
                "prekey encapsulation one-time id/ciphertext mismatch".into(),
            ));
        }
        let (msg1, state) = self.with_local_keys(|keys| {
            aether_crypto::noise::initiator_begin_session(
                &keys.kem,
                peer_kem_pub,
                &keys.signing,
                SESSION_PROLOGUE,
            )
            .map_err(crate::MessagingError::Crypto)
        })?;
        let msg1_bytes = msg1.to_bytes();
        let (payload, prekey_secret, used_one_time_prekey) = match prekey {
            Some((secret, encapsulation)) => {
                let used = encapsulation.used_one_time_prekey();
                let encapsulation_bytes = encapsulation.to_bytes();
                // Bind the trailer to this msg1 with our hybrid
                // signature; the responder verifies it before
                // decapsulating or consuming anything.
                let signature = self.with_local_keys(|keys| {
                    Ok(keys
                        .signing
                        .sign(&prekey_trailer_signed_bytes(
                            &msg1_bytes,
                            &encapsulation_bytes,
                        ))
                        .to_bytes())
                })?;
                let mut payload = Vec::with_capacity(
                    PREKEY_INITIATE_MAGIC.len()
                        + 4
                        + msg1_bytes.len()
                        + encapsulation_bytes.len()
                        + signature.len(),
                );
                payload.extend_from_slice(PREKEY_INITIATE_MAGIC);
                payload.extend_from_slice(
                    &u32::try_from(msg1_bytes.len())
                        .map_err(|_| {
                            crate::MessagingError::Invalid("handshake message too long".into())
                        })?
                        .to_be_bytes(),
                );
                payload.extend_from_slice(&msg1_bytes);
                payload.extend_from_slice(&encapsulation_bytes);
                payload.extend_from_slice(&signature);
                (payload, Some(secret), used)
            }
            None => (msg1_bytes.clone(), None, false),
        };
        self.pending_handshakes
            .lock()
            .map_err(|e| lock_error(&e))?
            .insert(
                peer_id.to_string(),
                PendingHandshake {
                    state,
                    msg1_bytes,
                    initiate_payload: payload.clone(),
                    created_millis: now_millis(), // urgent-rx
                    prekey_secret,
                    used_one_time_prekey,
                },
            );
        // Record the peer keys, but keep the installed session's
        // handshake hash / one-time flag until the new handshake
        // actually completes — a failed rekey must not erase the
        // evidence of the session still in use. Different keys
        // (rotation) clear them: the old hash names a session
        // with a different identity.
        let mut peer_keys = self.peer_keys.lock().map_err(|e| lock_error(&e))?;
        let (handshake_hash, used) = peer_keys
            .get(peer_id)
            .filter(|old| {
                old.kem_public.to_bytes() == peer_kem_pub.to_bytes()
                    && old.sig_public == *peer_sig_pub
            })
            .map_or((None, None), |old| {
                (old.handshake_hash, old.used_one_time_prekey)
            });
        peer_keys.insert(
            peer_id.to_string(),
            PeerSessionKeys {
                kem_public: peer_kem_pub.clone(),
                sig_public: peer_sig_pub.clone(),
                handshake_hash,
                used_one_time_prekey: used,
            },
        );
        Ok(HandshakeFrame::Initiate(payload))
    }

    /// Accept a session handshake from a peer, as responder.
    ///
    /// Verifies the initiator's hybrid signature against
    /// `peer_sig_pub`, decapsulates the fresh KEM ciphertext, checks
    /// the authenticated initiator static key against
    /// `peer_kem_pub`, and derives the Double Ratchet (see
    /// `aether-crypto` `noise::responder_accept_session`). The
    /// ratchet is installed immediately, so this side can decrypt
    /// messages as soon as the initiator completes its side.
    ///
    /// A prekey trailer on the Initiate frame is decapsulated
    /// against the installed [`PrekeyStore`] and mixed into the
    /// ratchet root; the one-time secret is consumed (and the
    /// snapshot persisted) only after the initiator's signature
    /// and static key verify, so a captured bundle cannot be used
    /// to burn one-time prekeys with garbage initiations. A
    /// trailer with no store installed is refused, never ignored.
    ///
    /// Replay: an Initiate payload already accepted from this
    /// peer never reinstalls a ratchet. A retransmission of the
    /// most recent one gets the same Respond frame back —
    /// rate-bounded (extra8, `MAX_REPLY_ELICITATIONS_BURST`):
    /// past a small burst, further copies inside the cooldown
    /// fail [`crate::MessagingError::Transient`] instead of
    /// eliciting another outbound reply per copy; an older
    /// replay is an error. A retransmission of an Initiate
    /// refused in glare this side won is not a replay while
    /// our winning initiation is still pending: it
    /// re-authenticates and re-elicits the winning Initiate
    /// (the back-deposit/dial carrying it may have been
    /// lost); after convergence it is refused.
    ///
    /// Glare (both sides initiated at once — first contact from
    /// both phones, or both restarting with queued mail): exactly
    /// one initiation must survive, or each side accepts the
    /// other's Initiate and then completes its own, leaving both
    /// with `has_session == true` on *different* ratchets that
    /// encrypt fine and decrypt nothing, forever. The side whose
    /// local peer id sorts first wins (the same deterministic
    /// initiator rule as [`MessagingSession::pq_rekey_due`]): it
    /// refuses the peer's Initiate — no ratchet installed, no
    /// one-time prekey consumed, and the refused payload is
    /// remembered so a duplicate delivery after convergence
    /// cannot reinstall it — and returns its own pending Initiate
    /// frame to re-send. The losing side abandons its pending
    /// handshake and accepts normally. The decision is made only
    /// after the initiator authenticates, so a forged Initiate
    /// can neither drop a pending handshake nor elicit the
    /// re-send.
    ///
    /// Returns the frame to send back to the peer: normally the
    /// [`HandshakeFrame::Respond`], or — glare won by this side —
    /// this side's own [`HandshakeFrame::Initiate`] re-sent
    /// verbatim. Callers must send whichever frame is returned.
    ///
    /// # Errors
    ///
    /// Returns an error if no local identity is set, the frame is
    /// not an initiate frame, or the signature, decapsulation, or
    /// Noise handshake fails. On error the installed session (if
    /// any) and the one-time prekey pool are untouched.
    ///
    /// urgent-rx-p13: failures are typed for deposit
    /// processed/retry decisions — an older accepted replay
    /// is [`crate::MessagingError::ReplayedInitiate`], a
    /// glare-refused frame re-delivered after convergence is
    /// [`crate::MessagingError::GlareConverged`], a missing
    /// prekey store / missing prekey secret / missing local
    /// identity / poisoned lock is
    /// [`crate::MessagingError::Transient`], and malformed
    /// or unauthenticated frames stay `Invalid`/`Crypto`.
    /// Classify with
    /// [`crate::MessagingError::handshake_failure_class`];
    /// never match the Display string.
    #[expect(clippy::too_many_lines)]
    pub fn accept_session(
        &self,
        peer_id: &str,
        peer_kem_pub: &HybridKemPublicKey,
        peer_sig_pub: &HybridVerifyingKey,
        frame: &HandshakeFrame,
    ) -> Result<HandshakeFrame> {
        let _handshake_guard = self.handshake_lock.lock().map_err(|e| lock_error(&e))?;
        self.reject_self_peer(peer_id)?;
        let HandshakeFrame::Initiate(payload) = frame else {
            return Err(crate::MessagingError::Invalid(format!(
                "expected an initiate handshake frame from peer {peer_id}, got a respond frame"
            )));
        };
        let payload_hash = *blake3::hash(payload).as_bytes();
        // Replay / retransmission handling before any crypto or
        // state mutation.
        {
            let cached = {
                let last = self.last_respond.lock().map_err(|e| lock_error(&e))?;
                match last.get(peer_id) {
                    Some((hash, respond)) if *hash == payload_hash => Some(respond.clone()),
                    _ => None,
                }
            };
            if let Some(respond) = cached {
                // extra8: bound re-elicitation of the cached
                // Respond (see MAX_REPLY_ELICITATIONS_BURST).
                if !self.reply_elicitation_due(peer_id, &payload_hash)? {
                    return Err(Self::elicitation_suppressed(peer_id));
                }
                self.note_reply_elicited(peer_id, payload_hash)?;
                return Ok(HandshakeFrame::Respond(respond));
            }
        }
        if Self::initiate_hash_recorded(&self.accepted_initiates, peer_id, &payload_hash)? {
            // urgent-rx-p13: older accepted replay (the most
            // recent retransmission returned the cached
            // Respond above) — typed, permanently converged.
            return Err(crate::MessagingError::ReplayedInitiate {
                peer_id: peer_id.to_string(),
            });
        }
        // A glare-refused retransmission is not a replay:
        // it proceeds through initiator authentication
        // below, then either re-elicits our winning
        // Initiate (still pending), is accepted (our
        // pending expired / we now lose), or — session
        // already converged — is refused there.
        let glare_refused_retransmission =
            Self::initiate_hash_recorded(&self.glare_refused_initiates, peer_id, &payload_hash)?;
        // extra8: a glare-refused retransmission that would
        // only re-elicit our winning Initiate is suppressed
        // *before* the hybrid re-authentication below, once
        // its burst is spent — a captured refused Initiate
        // must not buy a full KEM decapsulation + signature
        // verification + outbound re-send per copy. Only when
        // the outcome is certainly that re-send (our pending
        // initiation is live and wins the tie-break); a stale
        // pending, a losing tie-break or convergence all fall
        // through to the normal path and its typed outcomes.
        if glare_refused_retransmission
            && self.local_peer_id.as_str() < peer_id
            && !self.reply_elicitation_due(peer_id, &payload_hash)?
            && self
                .pending_handshakes
                .lock()
                .map_err(|e| lock_error(&e))?
                .get(peer_id)
                .is_some_and(|entry| !pending_handshake_stale(entry.created_millis, now_millis()))
        {
            return Err(Self::elicitation_suppressed(peer_id));
        }
        let (msg1_bytes, trailer) = parse_initiate_payload(payload)?;
        // Verify the initiator's signature over the trailer
        // before decapsulating anything: a swapped trailer must
        // not burn the one-time prekey it names.
        if let Some(trailer) = &trailer {
            let signature = HybridSignature::from_bytes(trailer.signature)
                .map_err(crate::MessagingError::Crypto)?;
            HybridSigningKeypair::verify(
                peer_sig_pub,
                &prekey_trailer_signed_bytes(msg1_bytes, trailer.encapsulation_bytes),
                &signature,
            )
            .map_err(crate::MessagingError::Crypto)?;
        }
        let encapsulation = trailer.map(|trailer| trailer.encapsulation);
        let msg1 = aether_crypto::noise::SessionHandshakeMessage1::from_bytes(msg1_bytes)
            .map_err(crate::MessagingError::Crypto)?;
        // Trial-decapsulate the prekey trailer without consuming
        // the one-time secret; consumption happens below, after
        // the initiator is authenticated. The store lock is held
        // across the accept so a concurrent initiation cannot
        // consume the same one-time prekey in between.
        // Legacy initiations never touch the store: do not hold
        // its lock across signature verification.
        let mut prekey_guard = match &encapsulation {
            Some(_) => Some(self.prekey_store.lock().map_err(|e| lock_error(&e))?),
            None => None,
        };
        let (prekey_secret, used_one_time_prekey, consume_id) = match &encapsulation {
            Some(encapsulation) => {
                let Some(store) = prekey_guard.as_ref().and_then(|guard| guard.as_ref()) else {
                    // urgent-rx-p13: the store may simply not
                    // be installed yet (startup ordering) —
                    // transient; the identical frame must be
                    // re-ingested, never dropped as invalid.
                    return Err(crate::MessagingError::Transient(
                        "initiate frame carries a prekey trailer but no prekey store is installed"
                            .into(),
                    ));
                };
                // urgent-rx-p13: classify trial-decapsulation
                // exactly by PrekeyError variant. A secret
                // this store does not currently hold
                // (UnknownPrekey: consumed/pruned/not yet
                // restored) is transient for deposit
                // re-ingest; malformed encapsulation data
                // and crypto failure are properties of the
                // frame and stay permanent-invalid.
                let secret = store
                    .decapsulate_trial(encapsulation, now_millis(), false)
                    .map_err(|error| match error {
                        PrekeyError::UnknownPrekey(_) => {
                            crate::MessagingError::Transient(error.to_string())
                        }
                        PrekeyError::Crypto(crypto) => crate::MessagingError::Crypto(crypto),
                        other @ (PrekeyError::Invalid(_)
                        | PrekeyError::ExpiredBundle
                        | PrekeyError::OneTimePrekeyRequired) => {
                            crate::MessagingError::Invalid(other.to_string())
                        }
                    })?;
                (
                    Some(secret),
                    encapsulation.used_one_time_prekey(),
                    encapsulation.one_time_prekey_id,
                )
            }
            None => (None, false, None),
        };
        let (msg2, established) = self.with_local_keys(|keys| {
            aether_crypto::noise::responder_accept_session_with_prekey(
                &msg1,
                &keys.kem,
                &keys.signing,
                peer_kem_pub,
                peer_sig_pub,
                SESSION_PROLOGUE,
                prekey_secret.as_deref(),
            )
            .map_err(crate::MessagingError::Crypto)
        })?;
        // Glare: we also have a handshake in flight to this peer.
        // Resolved only now, after the initiator authenticated
        // (see the method docs): the lexicographically-first
        // peer id's initiation survives.
        // urgent-rx: a stale pending initiation does not
        // participate in glare — the Initiate that actually
        // arrived is re-driven (accepted) instead of being
        // refused forever by a dead initiation.
        let own_initiate = {
            let mut pending = self.pending_handshakes.lock().map_err(|e| lock_error(&e))?;
            match pending.get(peer_id) {
                Some(entry) if pending_handshake_stale(entry.created_millis, now_millis()) => {
                    pending.remove(peer_id);
                    None
                }
                Some(entry) => Some(entry.initiate_payload.clone()),
                None => None,
            }
        };
        let had_own_initiate = own_initiate.is_some();
        if let Some(own_initiate) = own_initiate {
            if self.local_peer_id.as_str() < peer_id {
                // We win: discard the responder session just
                // derived, consume no one-time prekey, remember
                // the refused Initiate so a duplicate delivery
                // cannot reinstall it after convergence, and
                // re-send our own Initiate — the peer, losing the
                // same tie-break, abandons its pending handshake
                // and answers ours.
                drop(prekey_guard);
                drop(established);
                self.record_glare_refused_initiate(peer_id, payload_hash)?;
                self.note_reply_elicited(peer_id, payload_hash)?;
                return Ok(HandshakeFrame::Initiate(own_initiate));
            }
            // We lose: abandon our pending initiation so its
            // Respond (if one was ever sent) can never overwrite
            // the responder ratchet installed below.
            self.pending_handshakes
                .lock()
                .map_err(|e| lock_error(&e))?
                .remove(peer_id);
        }
        if glare_refused_retransmission && !had_own_initiate && self.has_session(peer_id) {
            // Converged since the refusal (our Initiate won
            // and completed): the refused payload must not
            // reinstall the loser's ratchet now.
            drop(prekey_guard);
            drop(established);
            // urgent-rx-p13: glare-refused frame re-delivered
            // after convergence — typed GlareConverged,
            // distinct from an older accepted replay.
            return Err(crate::MessagingError::GlareConverged {
                peer_id: peer_id.to_string(),
            });
        }
        // Accepting it for real (pending expired, or we
        // lost): it leaves the refused set and joins the
        // accepted set below.
        self.forget_glare_refused_initiate(peer_id, &payload_hash)?;
        // Initiator authenticated: now burn the one-time secret
        // and persist, so consumption survives restart.
        if let Some(store) = prekey_guard.as_mut().and_then(|guard| guard.as_mut()) {
            store.consume_one_time(consume_id);
            if consume_id.is_some() {
                self.persist_prekey_snapshot(store);
            }
        }
        drop(prekey_guard);
        let handshake_hash = established.handshake_hash;
        let respond_bytes = msg2.to_bytes();
        self.ratchets.lock().map_err(|e| lock_error(&e))?.insert(
            peer_id.to_string(),
            Arc::new(Mutex::new(established.into_ratchet())),
        );
        self.note_pq_session_established(peer_id);
        self.peer_keys.lock().map_err(|e| lock_error(&e))?.insert(
            peer_id.to_string(),
            PeerSessionKeys {
                kem_public: peer_kem_pub.clone(),
                sig_public: peer_sig_pub.clone(),
                handshake_hash: Some(handshake_hash),
                used_one_time_prekey: Some(used_one_time_prekey),
            },
        );
        self.record_accepted_initiate(peer_id, payload_hash)?;
        self.last_respond
            .lock()
            .map_err(|e| lock_error(&e))?
            .insert(peer_id.to_string(), (payload_hash, respond_bytes.clone()));
        self.note_reply_elicited(peer_id, payload_hash)?;
        Ok(HandshakeFrame::Respond(respond_bytes))
    }

    /// Complete a session handshake this side initiated, processing
    /// the responder's reply frame.
    ///
    /// The responder's hybrid signature is verified against
    /// `peer_sig_pub` (which must match the key recorded at
    /// [`MessagingSession::establish_session`] time) **before**
    /// the pending handshake is consumed, so a forged or replayed
    /// Respond frame cannot destroy a pending handshake or the
    /// installed session. The previous ratchet for the peer, if
    /// any, is replaced only on success. (A Respond that passes
    /// the signature check but fails the Noise static-key check
    /// does consume the pending handshake: that failure is
    /// authenticated-peer behaviour, and a fresh
    /// [`MessagingSession::establish_session`] recovers.)
    ///
    /// # Errors
    ///
    /// Returns an error if there is no pending handshake for the
    /// peer, the frame is not a respond frame, or the signature or
    /// Noise handshake fails.
    pub fn complete_session(
        &self,
        peer_id: &str,
        peer_sig_pub: &HybridVerifyingKey,
        frame: &HandshakeFrame,
    ) -> Result<()> {
        let _handshake_guard = self.handshake_lock.lock().map_err(|e| lock_error(&e))?;
        self.reject_self_peer(peer_id)?;
        let HandshakeFrame::Respond(payload) = frame else {
            return Err(crate::MessagingError::Invalid(format!(
                "expected a respond handshake frame from peer {peer_id}, got an initiate frame"
            )));
        };
        let msg2 = aether_crypto::noise::SessionHandshakeMessage2::from_bytes(payload)
            .map_err(crate::MessagingError::Crypto)?;
        // The completing key must be the key the handshake was
        // begun against; a caller swapping keys mid-handshake
        // would otherwise rebind the session to another identity.
        {
            let peer_keys = self.peer_keys.lock().map_err(|e| lock_error(&e))?;
            if let Some(keys) = peer_keys.get(peer_id)
                && keys.sig_public != *peer_sig_pub
            {
                return Err(crate::MessagingError::Invalid(format!(
                    "respond frame for peer {peer_id} presented with a different signing key than the handshake began with"
                )));
            }
        }
        // extra8: exact re-delivery of the Respond that
        // installed the current session, with no newer
        // handshake pending, is idempotent — the session it
        // names is already live, so no fresh handshake may
        // be started in answer to it. Hash equality with a
        // Respond this side verified and completed is the
        // authentication; nothing is mutated. A pending
        // handshake falls through to normal verification
        // (the duplicate's signature cannot verify against
        // the new msg1, and the pending state survives).
        {
            let respond_hash = *blake3::hash(payload).as_bytes();
            let duplicate = self
                .last_completed_respond
                .lock()
                .map_err(|e| lock_error(&e))?
                .get(peer_id)
                .is_some_and(|hash| *hash == respond_hash);
            // A stale pending is not a newer live handshake:
            // it must not turn the duplicate into an
            // expired-pending error (and a fresh-handshake
            // churn) when the completed session is live.
            let pending_live = self
                .pending_handshakes
                .lock()
                .map_err(|e| lock_error(&e))?
                .get(peer_id)
                .is_some_and(|entry| !pending_handshake_stale(entry.created_millis, now_millis()));
            if duplicate && !pending_live && self.has_session(peer_id) {
                return Ok(());
            }
        }
        let msg1_bytes = {
            let mut pending = self.pending_handshakes.lock().map_err(|e| lock_error(&e))?;
            // urgent-rx: stale pending expires here; the
            // caller re-initiates/deposits fresh.
            if pending
                .get(peer_id)
                .is_some_and(|entry| pending_handshake_stale(entry.created_millis, now_millis()))
            {
                pending.remove(peer_id);
                return Err(crate::MessagingError::Invalid(format!(
                    "pending handshake for peer {peer_id} expired; re-initiate"
                )));
            }
            let Some(pending) = pending.get(peer_id) else {
                return Err(crate::MessagingError::Invalid(format!(
                    "no pending handshake for peer {peer_id}; establish a session before completing one"
                )));
            };
            pending.msg1_bytes.clone()
        };
        // Pre-verify the responder signature over
        // prologue || msg1 || msg2 fields (the exact bytes
        // `noise` signs) while the pending state is still
        // installed. finish_with_prekey verifies again; this
        // pass exists so a bad signature mutates nothing.
        let mut signed = Vec::with_capacity(SESSION_PROLOGUE.len() + msg1_bytes.len() + 92);
        signed.extend_from_slice(SESSION_PROLOGUE);
        signed.extend_from_slice(&msg1_bytes);
        signed.extend_from_slice(&msg2.noise.ephemeral_public);
        signed.extend_from_slice(&msg2.noise.encrypted_static);
        let signature =
            HybridSignature::from_bytes(&msg2.signature).map_err(crate::MessagingError::Crypto)?;
        HybridSigningKeypair::verify(peer_sig_pub, &signed, &signature)
            .map_err(crate::MessagingError::Crypto)?;
        let pending = self
            .pending_handshakes
            .lock()
            .map_err(|e| lock_error(&e))?
            .remove(peer_id)
            .ok_or_else(|| {
                crate::MessagingError::Invalid(format!(
                    "no pending handshake for peer {peer_id}; establish a session before completing one"
                ))
            })?;
        let used_one_time_prekey = pending.used_one_time_prekey;
        let respond_hash = *blake3::hash(payload).as_bytes();
        let established = pending
            .state
            .finish_with_prekey(&msg2, peer_sig_pub, pending.prekey_secret.as_deref())
            .map_err(crate::MessagingError::Crypto)?;
        let handshake_hash = established.handshake_hash;
        self.ratchets.lock().map_err(|e| lock_error(&e))?.insert(
            peer_id.to_string(),
            Arc::new(Mutex::new(established.into_ratchet())),
        );
        self.note_pq_session_established(peer_id);
        if let Ok(mut peer_keys) = self.peer_keys.lock()
            && let Some(keys) = peer_keys.get_mut(peer_id)
        {
            keys.handshake_hash = Some(handshake_hash);
            keys.used_one_time_prekey = Some(used_one_time_prekey);
        }
        // extra8: remember the completed Respond so its exact
        // re-delivery is idempotent (see above).
        self.last_completed_respond
            .lock()
            .map_err(|e| lock_error(&e))?
            .insert(peer_id.to_string(), respond_hash);
        Ok(())
    }

    /// Handshake hash of the session currently installed for
    /// `peer_id`, when one has completed. The hash binds the session
    /// to its handshake (`BLAKE3(prologue || msg1 || msg2 ||
    /// kem_secret)`); two sessions for the same peer have different
    /// hashes.
    ///
    /// # Errors
    ///
    /// Returns an error when the peer is unknown or has no completed
    /// session.
    pub fn session_handshake_hash(&self, peer_id: &str) -> Result<Zeroizing<[u8; 32]>> {
        let peer_keys = self.peer_keys.lock().map_err(|e| lock_error(&e))?;
        peer_keys
            .get(peer_id)
            .and_then(|keys| keys.handshake_hash)
            .map(Zeroizing::new)
            .ok_or_else(|| {
                crate::MessagingError::Invalid(format!("no completed session for peer {peer_id}"))
            })
    }

    /// Whether the session installed for `peer_id` mixed in a
    /// one-time prekey secret: `Some(true)` full PQXDH forward
    /// secrecy, `Some(false)` legacy long-term-KEM or
    /// signed-prekey-only (flagged, never silent), `None` no
    /// completed session.
    #[must_use]
    pub fn peer_used_one_time_prekey(&self, peer_id: &str) -> Option<bool> {
        self.peer_keys
            .lock()
            .ok()
            .and_then(|keys| keys.get(peer_id).and_then(|k| k.used_one_time_prekey))
    }

    /// Hybrid signing (verifying) key the session with
    /// `peer_id` was established against. Call signalling
    /// verifies the peer's detached hybrid signature against
    /// exactly this key — never a key carried in a frame.
    ///
    /// # Errors
    ///
    /// Returns an error when the peer is unknown.
    pub fn peer_signing_public(&self, peer_id: &str) -> Result<HybridVerifyingKey> {
        let peer_keys = self.peer_keys.lock().map_err(|e| lock_error(&e))?;
        peer_keys
            .get(peer_id)
            .map(|keys| keys.sig_public.clone())
            .ok_or_else(|| {
                crate::MessagingError::Invalid(format!("no session keys for peer {peer_id}"))
            })
    }

    /// urgent-rx: drop every stale pending initiation and
    /// return the peer ids, so the app can re-drive them
    /// (fresh deposit/dial) instead of a dead pending
    /// handshake suppressing initiation forever.
    #[must_use]
    pub fn expire_stale_pending_handshakes(&self) -> Vec<String> {
        let now = now_millis();
        let Ok(mut pending) = self.pending_handshakes.lock() else {
            return Vec::new();
        };
        let stale: Vec<String> = pending
            .iter()
            .filter(|(_, entry)| pending_handshake_stale(entry.created_millis, now))
            .map(|(peer, _)| peer.clone())
            .collect();
        for peer in &stale {
            pending.remove(peer);
        }
        stale
    }

    /// Whether a ratchet session exists for `peer_id`.
    #[must_use]
    pub fn has_session(&self, peer_id: &str) -> bool {
        self.ratchets.lock().is_ok_and(|r| r.contains_key(peer_id))
    }

    /// Record that a fresh PQ handshake just installed the
    /// session for `peer_id`, resetting its PQ rekey clock.
    fn note_pq_session_established(&self, peer_id: &str) {
        if let Ok(mut pq) = self.pq_sessions.lock() {
            pq.insert(
                peer_id.to_string(),
                PqSessionState {
                    established_millis: now_millis(),
                    sent_since_pq: 0,
                    last_attempt_millis: 0,
                },
            );
        }
    }

    /// Whether the installed session with `peer_id` is due a
    /// post-quantum rekey (fresh ML-KEM handshake): at least
    /// [`PQ_REKEY_AFTER_SENT_FRAMES`] sent frames or
    /// [`PQ_REKEY_AFTER_MILLIS`] since the last PQ handshake,
    /// and the attempt cooldown has passed. Only the side
    /// whose local peer id sorts first initiates, so both
    /// sides never re-handshake at once (glare would install
    /// competing ratchets); the other side simply accepts.
    /// A session with no bookkeeping (installed before this
    /// policy existed in-process) is treated as due once,
    /// subject to the same tie-break.
    #[must_use]
    pub fn pq_rekey_due(&self, peer_id: &str) -> bool {
        if self.local_peer_id.as_str() >= peer_id || !self.has_session(peer_id) {
            return false;
        }
        let now = now_millis();
        let Ok(pq) = self.pq_sessions.lock() else {
            return false;
        };
        let Some(state) = pq.get(peer_id) else {
            return true;
        };
        if state.last_attempt_millis != 0
            && now.saturating_sub(state.last_attempt_millis) < PQ_REKEY_ATTEMPT_COOLDOWN_MILLIS
        {
            return false;
        }
        state.sent_since_pq >= PQ_REKEY_AFTER_SENT_FRAMES
            || now.saturating_sub(state.established_millis) >= PQ_REKEY_AFTER_MILLIS
    }

    /// Record a PQ rekey attempt to `peer_id` (starts the
    /// attempt cooldown whether or not the peer answers).
    pub fn mark_pq_rekey_attempt(&self, peer_id: &str) {
        if let Ok(mut pq) = self.pq_sessions.lock() {
            pq.entry(peer_id.to_string())
                .or_default()
                .last_attempt_millis = now_millis();
        }
    }

    /// Rekey the session with a peer in place: rotate the ratchet's
    /// DH keys (see `Ratchet::rekey`). Messages sent after the rekey
    /// use fresh DH material; messages the peer already sent in the
    /// current chain still decrypt.
    ///
    /// # Errors
    ///
    /// Returns an error when there is no session for the peer.
    pub fn rekey(&self, peer_id: &str) -> Result<()> {
        let Some(ratchet) = self.ratchet_for(peer_id)? else {
            return Err(crate::MessagingError::Invalid(format!(
                "no ratchet session established for peer {peer_id}; establish one before rekeying"
            )));
        };
        ratchet.lock().map_err(|e| lock_error(&e))?.rekey();
        Ok(())
    }

    /// Full rekey: start a fresh handshake with a peer using the
    /// public keys stored when the session was established, exactly
    /// like [`MessagingSession::establish_session`]. Returns the
    /// initiate frame to send; the new session replaces the old one
    /// only when the peer's reply is processed with
    /// [`MessagingSession::complete_session`], so a failed rekey
    /// leaves the old session working. After the rekey, the old
    /// session's keys cannot decrypt the new session's messages.
    ///
    /// # Errors
    ///
    /// Returns an error when no local identity is set, the peer's
    /// keys are unknown, or the handshake cannot be started.
    pub fn rekey_via_handshake(&self, peer_id: &str) -> Result<HandshakeFrame> {
        let (kem_public, sig_public) = {
            let peer_keys = self.peer_keys.lock().map_err(|e| lock_error(&e))?;
            let Some(keys) = peer_keys.get(peer_id) else {
                return Err(crate::MessagingError::Invalid(format!(
                    "no stored public keys for peer {peer_id}; establish a session before rekeying"
                )));
            };
            (keys.kem_public.clone(), keys.sig_public.clone())
        };
        self.establish_session(peer_id, &kem_public, &sig_public)
    }

    /// Encrypt `plaintext` for a peer under their ratchet. When the
    /// ratchet has sent [`REKEY_AFTER_MESSAGES`](aether_crypto::ratchet::REKEY_AFTER_MESSAGES) messages in the
    /// current chain it is rekeyed (DH rotation) first, so long
    /// conversations rotate keys automatically.
    fn encrypt_for_peer(&self, peer_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.reject_self_peer(peer_id)?;
        let Some(ratchet) = self.ratchet_for(peer_id)? else {
            return Err(crate::MessagingError::Invalid(format!(
                "no ratchet session established for peer {peer_id}; establish one before sending"
            )));
        };
        let mut ratchet = ratchet.lock().map_err(|e| lock_error(&e))?;
        if ratchet.should_rekey() {
            ratchet.rekey();
        }
        let message = ratchet
            .encrypt(plaintext, RATCHET_MESSAGE_AAD)
            .map_err(crate::MessagingError::Crypto)?;
        drop(ratchet);
        if let Ok(mut pq) = self.pq_sessions.lock()
            && let Some(state) = pq.get_mut(peer_id)
        {
            state.sent_since_pq = state.sent_since_pq.saturating_add(1);
        }
        Ok(message.to_bytes())
    }

    /// Encrypt an envelope for a peer under their ratchet, returning
    /// the ratchet wire bytes. Useful for sending over any transport.
    /// Returns an `Invalid` error naming the peer when no ratchet
    /// session exists for them.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn encrypt_envelope_for_peer(&self, peer_id: &str, envelope: &Envelope) -> Result<Vec<u8>> {
        envelope.validate()?;
        // Recipient binding: never encrypt a conversation's
        // envelope to a peer who is not in that conversation
        // (a wrong-address bug would otherwise leak the message
        // to a third party under a conversation id they can
        // file it into). Linked devices count as their identity;
        // custom frames are exempt (contact/channel flows name
        // conversations the recipient is not yet a member of),
        // as are conversations with no local record yet.
        if envelope.custom.is_none()
            && !self.conversation_allows_peer(envelope.conversation_id, peer_id)?
        {
            return Err(crate::MessagingError::Invalid(format!(
                "peer {peer_id} is not a member of conversation {}; refusing to encrypt its envelope to them",
                envelope.conversation_id
            )));
        }
        let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(envelope)?);
        self.encrypt_for_peer(peer_id, &plaintext)
    }

    /// Decrypt ratchet bytes received from a peer. The ratchet
    /// itself is verify-before-mutate (trial copy, committed only
    /// on AEAD success), so a forged or reflected frame cannot
    /// advance the session.
    fn decrypt_for_peer(&self, peer_id: &str, bytes: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.reject_self_peer(peer_id)?;
        let message = RatchetMessage::from_bytes(bytes).map_err(crate::MessagingError::Crypto)?;
        let Some(ratchet) = self.ratchet_for(peer_id)? else {
            return Err(crate::MessagingError::Invalid(format!(
                "no ratchet session established for peer {peer_id}; cannot decrypt their message"
            )));
        };
        ratchet
            .lock()
            .map_err(|e| lock_error(&e))?
            .decrypt(&message, RATCHET_MESSAGE_AAD)
            .map(zeroize::Zeroizing::new)
            .map_err(crate::MessagingError::Crypto)
    }

    /// Create a direct conversation with a peer.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn create_direct_conversation(&self, peer_id: &str, title: &str) -> Result<Conversation> {
        let conversation = Conversation {
            id: Uuid::now_v7(),
            kind: ConversationKind::Direct,
            title: title.to_string(),
            members: vec![self.local_peer_id.clone(), peer_id.to_string()],
            unread_count: 0,
        };
        self.store.put_conversation(&ConversationRecord {
            id: conversation.id.to_string(),
            kind: "direct".to_string(),
            title: conversation.title.clone(),
            members: conversation.members.clone(),
            last_message_millis: 0,
            unread_count: 0,
            muted: false,
            folder: None,
            archived: false,
            disappearing_timer_secs: None,
            is_saved_messages: false,
            pinned_message_ids: Vec::new(),
        })?;
        Ok(conversation)
    }

    /// Create a group: a shared group key, a group conversation
    /// record in the store, and one group session held by this
    /// session. Callers must distribute the key to each member with
    /// `distribute_group_key` (ratchet-encrypted per member) before
    /// the member can read group messages.
    ///
    /// # Errors
    ///
    /// Returns an error if the group record cannot be stored.
    pub fn create_group(&self, title: &str, members: Vec<String>) -> Result<Conversation> {
        let group_id = Uuid::now_v7();
        let mut all_members = vec![self.local_peer_id.clone()];
        all_members.extend(members);
        let conversation = Conversation {
            id: group_id,
            kind: ConversationKind::Group,
            title: title.to_string(),
            members: all_members.clone(),
            unread_count: 0,
        };
        self.store.put_conversation(&ConversationRecord {
            id: conversation.id.to_string(),
            kind: "group".to_string(),
            title: conversation.title.clone(),
            members: conversation.members.clone(),
            last_message_millis: 0,
            unread_count: 0,
            muted: false,
            folder: None,
            archived: false,
            disappearing_timer_secs: None,
            is_saved_messages: false,
            pinned_message_ids: Vec::new(),
        })?;
        self.groups
            .lock()
            .map_err(|e| lock_error(&e))?
            .insert(group_id, GroupSession::new(group_id, all_members));
        Ok(conversation)
    }

    /// Current members of a group (excluding the local peer is the
    /// caller's choice; this returns the full member list).
    ///
    /// # Errors
    ///
    /// Returns an error when the group is unknown.
    pub fn group_members(&self, group_id: Uuid) -> Result<Vec<String>> {
        let groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        groups
            .get(&group_id)
            .map(|group| group.members.clone())
            .ok_or_else(|| crate::MessagingError::Invalid(format!("unknown group {group_id}")))
    }

    /// Replace the in-memory roster with the validated
    /// metadata roster from an authorised key frame.
    /// Without this a joiner's session roster stayed
    /// `[me, sender]`, and their first add/remove
    /// overwrote both persisted rosters with that
    /// truncated list.
    ///
    /// # Errors
    ///
    /// Returns an error if the group is unknown or the
    /// roster does not name the local peer.
    pub fn set_group_members(&self, group_id: Uuid, members: Vec<String>) -> Result<()> {
        if !members.iter().any(|m| m == &self.local_peer_id) {
            return Err(crate::MessagingError::Invalid(
                "group roster does not name the local peer".into(),
            ));
        }
        let mut groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        let group = groups
            .get_mut(&group_id)
            .ok_or_else(|| crate::MessagingError::Invalid(format!("unknown group {group_id}")))?;
        let mut deduped: Vec<String> = Vec::with_capacity(members.len());
        for member in members {
            if !deduped.contains(&member) {
                deduped.push(member);
            }
        }
        group.members = deduped;
        Ok(())
    }

    /// Current key epoch of a group, if a session is held.
    /// Lets the app refuse a replayed older group-key frame
    /// instead of silently downgrading the group key.
    #[must_use]
    pub fn group_epoch(&self, group_id: Uuid) -> Option<u32> {
        self.groups
            .lock()
            .ok()
            .and_then(|groups| groups.get(&group_id).map(|group| group.epoch))
    }

    /// DAG binding the group's current epoch key was
    /// derived under, if this epoch is DAG-bound.
    #[must_use]
    pub fn group_epoch_binding(&self, group_id: Uuid) -> Option<EpochKeyBinding> {
        self.groups
            .lock()
            .ok()
            .and_then(|groups| groups.get(&group_id).and_then(|g| g.epoch_binding.clone()))
    }

    /// Bind a freshly created group's epoch-0 secret to
    /// the DAG membership ancestry (genesis + invites)
    /// before first distribution, so the usable key is
    /// `derive_epoch_key(secret, dag_id, binding)`.
    /// Returns `false` for an unknown group or an epoch
    /// already bound differently (never forks mid-epoch).
    ///
    /// # Errors
    /// Returns an error only on lock poisoning.
    pub fn bind_group_epoch_key(&self, group_id: Uuid, binding: EpochKeyBinding) -> Result<bool> {
        let mut groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        Ok(groups
            .get_mut(&group_id)
            .is_some_and(|group| group.bind_epoch_key(binding)))
    }

    /// Encrypt a group message under the group's current key.
    /// Returns `(epoch, ciphertext)`; the AAD binds the group id
    /// and epoch (v2), so a ciphertext cannot be replayed under a
    /// different epoch label. Wire break: old builds cannot read
    /// v2 group ciphertext — both phones must update.
    ///
    /// # Errors
    ///
    /// Returns an error when the group is unknown or encryption fails.
    pub fn encrypt_group_message(
        &self,
        group_id: Uuid,
        plaintext: &[u8],
    ) -> Result<(u32, Vec<u8>)> {
        let groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        let Some(group) = groups.get(&group_id) else {
            return Err(crate::MessagingError::Invalid(format!(
                "unknown group {group_id}"
            )));
        };
        let ciphertext =
            group.encrypt_message(plaintext, &group_message_aad(group_id, group.epoch))?;
        Ok((group.epoch, ciphertext))
    }

    /// Decrypt a group message received for `group_id` at `epoch`.
    ///
    /// # Errors
    ///
    /// Returns an error when the group is unknown, the epoch does
    /// not match the current key (a rotation happened), or
    /// decryption fails.
    pub fn decrypt_group_message(
        &self,
        group_id: Uuid,
        epoch: u32,
        ciphertext: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        let Some(group) = groups.get(&group_id) else {
            return Err(crate::MessagingError::Invalid(format!(
                "unknown group {group_id}"
            )));
        };
        if group.epoch != epoch {
            return Err(crate::MessagingError::Invalid(format!(
                "group {group_id} is at epoch {}, message is epoch {epoch}",
                group.epoch
            )));
        }
        group
            .decrypt_message(ciphertext, &group_message_aad(group_id, epoch))
            .map(zeroize::Zeroizing::new)
    }

    /// Ratchet-encrypt the current group key for one member, so it
    /// can be sent to them over P2P. Returns `(epoch, ratchet
    /// bytes)`. The member needs a 1:1 ratchet session first.
    ///
    /// # Errors
    ///
    /// Returns an error when the group or the member's ratchet
    /// session is unknown, or encryption fails.
    pub fn distribute_group_key(&self, group_id: Uuid, member_id: &str) -> Result<(u32, Vec<u8>)> {
        self.distribute_group_key_bound(group_id, member_id, false)
    }

    /// [`Self::distribute_group_key`] with the recipient's
    /// `dag_epoch_key` capability: a capable recipient of
    /// a DAG-bound epoch receives secret + binding and
    /// derives the usable key; a legacy/unknown recipient
    /// receives the usable key raw in the original form,
    /// so mixed-version groups share the epoch key and old
    /// builds never see the secret.
    ///
    /// # Errors
    /// As [`Self::distribute_group_key`].
    pub fn distribute_group_key_bound(
        &self,
        group_id: Uuid,
        member_id: &str,
        recipient_bound_capable: bool,
    ) -> Result<(u32, Vec<u8>)> {
        let (epoch, group) = {
            let groups = self.groups.lock().map_err(|e| lock_error(&e))?;
            let Some(group) = groups.get(&group_id) else {
                return Err(crate::MessagingError::Invalid(format!(
                    "unknown group {group_id}"
                )));
            };
            // Never hand the group key to a non-member: the
            // recipient must be a member, or a linked device of
            // one (canonical identity in the member list — this
            // also covers our own other devices).
            let canonical = self.canonical_identity(member_id);
            if !group
                .members
                .iter()
                .any(|member| member == member_id || member == &canonical)
            {
                return Err(crate::MessagingError::Invalid(format!(
                    "peer {member_id} is not a member of group {group_id}; refusing to distribute its key"
                )));
            }
            (group.epoch, group.clone())
        };
        let Some(ratchet) = self.ratchet_for(member_id)? else {
            return Err(crate::MessagingError::Invalid(format!(
                "no ratchet session established for peer {member_id}; establish one before sending"
            )));
        };
        // Sealed sender: AAD carries no group id. The receiver
        // learns which group this is only from the group-key-sealed
        // metadata, never from a plaintext frame field.
        let mut ratchet = ratchet.lock().map_err(|e| lock_error(&e))?;
        let message = group.distribute_key_for_bound(
            &mut ratchet,
            b"aether group-key v2",
            recipient_bound_capable,
        )?;
        Ok((epoch, message.to_bytes()))
    }

    /// Accept a group key distributed by `sender_id` for `group_id`
    /// at `epoch`: decrypt it under the sender's 1:1 ratchet and
    /// store a group session for the new key. Never downgrades:
    /// an epoch older than the installed one is refused before
    /// the ratchet is touched, exactly like
    /// [`MessagingSession::install_group_key`] — this path
    /// previously overwrote a newer key with a replayed older
    /// one. Prefer the sealed-metadata path
    /// ([`MessagingSession::open_group_key_frame`] +
    /// [`MessagingSession::install_group_key`]), where group id
    /// and epoch are authenticated inside the frame; here they
    /// are caller-supplied.
    ///
    /// # Errors
    ///
    /// Returns an error when the sender has no ratchet session, the
    /// key bytes are malformed, or decryption fails.
    pub fn receive_group_key(
        &self,
        group_id: Uuid,
        epoch: u32,
        sender_id: &str,
        ratchet_bytes: &[u8],
    ) -> Result<()> {
        self.reject_self_peer(sender_id)?;
        if self
            .group_epoch(group_id)
            .is_some_and(|installed| epoch < installed)
        {
            return Err(crate::MessagingError::Invalid(format!(
                "group key epoch {epoch} is older than the installed epoch"
            )));
        }
        let message =
            RatchetMessage::from_bytes(ratchet_bytes).map_err(crate::MessagingError::Crypto)?;
        let Some(ratchet) = self.ratchet_for(sender_id)? else {
            return Err(crate::MessagingError::Invalid(format!(
                "no ratchet session established for peer {sender_id}; cannot receive their group key"
            )));
        };
        let received = {
            let mut ratchet = ratchet.lock().map_err(|e| lock_error(&e))?;
            GroupSession::receive_distributed_epoch_key(
                &message,
                &mut ratchet,
                b"aether group-key v2",
            )?
        };
        self.install_received_group_key(group_id, epoch, sender_id, received)
    }

    /// Shared install for both distribution forms: never
    /// downgrades the epoch, and never lets a same-epoch
    /// re-distribution fork a DAG-bound epoch onto a
    /// different (or legacy) binding — the installed bound
    /// key is already held, so a differing same-epoch
    /// frame can only be a fork attempt or a stale
    /// redistributor; the next owner/admin rotation is
    /// the way to a new binding.
    fn install_received_group_key(
        &self,
        group_id: Uuid,
        epoch: u32,
        sender_id: &str,
        received: ReceivedEpochKey,
    ) -> Result<()> {
        let mut groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        if let Some(existing) = groups.get(&group_id) {
            if epoch < existing.epoch {
                return Err(crate::MessagingError::Invalid(format!(
                    "group key epoch {epoch} is older than the installed epoch"
                )));
            }
            if epoch == existing.epoch
                && existing.epoch_binding.is_some()
                && received.binding != existing.epoch_binding
            {
                return Err(crate::MessagingError::Invalid(
                    "same-epoch group key frame would fork the DAG-bound epoch key".into(),
                ));
            }
        }
        let mut group = GroupSession::new(
            group_id,
            vec![self.local_peer_id.clone(), sender_id.to_string()],
        );
        group.epoch = epoch;
        group.install_received(received);
        // Preserve the known member list on re-distribution
        // instead of collapsing it to [us, sender].
        if let Some(existing) = groups.get(&group_id) {
            group.members.clone_from(&existing.members);
        }
        groups.insert(group_id, group);
        Ok(())
    }

    /// Ratchet-encrypt arbitrary bytes for a peer (sealed-sender
    /// frame wrapping: media headers/chunks, so file name,
    /// conversation id, hash and content never travel in
    /// plaintext JSON).
    ///
    /// # Errors
    ///
    /// Returns an error when no session exists for the peer.
    pub fn encrypt_bytes_for_peer(&self, peer_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encrypt_for_peer(peer_id, plaintext)
    }

    /// Decrypt bytes from [`Self::encrypt_bytes_for_peer`].
    ///
    /// # Errors
    ///
    /// Returns an error when no session exists or decryption fails.
    pub fn decrypt_bytes_for_peer(
        &self,
        peer_id: &str,
        bytes: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.decrypt_for_peer(peer_id, bytes)
    }

    /// Seal group metadata (group id, title, members, roles,
    /// sender) under the current group key. The wire frame then
    /// carries no plaintext group/sender/member metadata at all.
    ///
    /// # Errors
    ///
    /// Returns an error when the group is unknown.
    pub fn seal_group_metadata(&self, group_id: Uuid, plaintext: &[u8]) -> Result<(u32, Vec<u8>)> {
        let groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        let Some(group) = groups.get(&group_id) else {
            return Err(crate::MessagingError::Invalid(format!(
                "unknown group {group_id}"
            )));
        };
        let ciphertext = group.encrypt_message(plaintext, b"aether group metadata v2")?;
        Ok((group.epoch, ciphertext))
    }

    /// Open a sealed group-key frame: ratchet-decrypt the group
    /// key, then decrypt the metadata under it. Nothing is
    /// installed yet — the caller validates the metadata (sender
    /// must match the transport peer) and then calls
    /// [`Self::install_group_key`]. Returns `(group_key,
    /// metadata_plaintext)`.
    ///
    /// # Errors
    ///
    /// Returns an error when the sender has no session or either
    /// decryption fails.
    pub fn open_group_key_frame(
        &self,
        sender_id: &str,
        ratchet_bytes: &[u8],
        metadata_ciphertext: &[u8],
    ) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>)> {
        let (received, metadata) =
            self.open_group_key_frame_bound(sender_id, ratchet_bytes, metadata_ciphertext)?;
        Ok((received.usable_key, metadata))
    }

    /// [`Self::open_group_key_frame`] keeping the full
    /// received form: for a DAG-bound epoch the metadata
    /// is sealed under the *derived usable key*, and the
    /// returned secret + binding are what
    /// [`Self::install_group_key_bound`] installs so this
    /// device can redistribute the bound form onward.
    ///
    /// # Errors
    /// As [`Self::open_group_key_frame`].
    pub fn open_group_key_frame_bound(
        &self,
        sender_id: &str,
        ratchet_bytes: &[u8],
        metadata_ciphertext: &[u8],
    ) -> Result<(ReceivedEpochKey, Vec<u8>)> {
        self.reject_self_peer(sender_id)?;
        let message =
            RatchetMessage::from_bytes(ratchet_bytes).map_err(crate::MessagingError::Crypto)?;
        let Some(ratchet) = self.ratchet_for(sender_id)? else {
            return Err(crate::MessagingError::Invalid(format!(
                "no ratchet session established for peer {sender_id}; cannot receive their group key"
            )));
        };
        let received = {
            let mut ratchet = ratchet.lock().map_err(|e| lock_error(&e))?;
            GroupSession::receive_distributed_epoch_key(
                &message,
                &mut ratchet,
                b"aether group-key v2",
            )?
        };
        let metadata = aether_crypto::aead::decrypt(
            &received.usable_key,
            metadata_ciphertext,
            b"aether group metadata v2",
        )
        .map_err(crate::MessagingError::Crypto)?;
        Ok((received, metadata))
    }

    /// Install a group key opened by [`Self::open_group_key_frame`]
    /// after the caller validated its sealed metadata.
    ///
    /// # Errors
    ///
    /// Returns an error if the group table lock is poisoned.
    pub fn install_group_key(
        &self,
        group_id: Uuid,
        epoch: u32,
        sender_id: &str,
        key: Zeroizing<[u8; 32]>,
    ) -> Result<()> {
        self.install_group_key_bound(group_id, epoch, sender_id, ReceivedEpochKey::legacy(key))
    }

    /// Install a received epoch key (either form) opened
    /// by [`Self::open_group_key_frame_bound`] after the
    /// caller validated its sealed metadata. Never
    /// downgrades the epoch and never forks a bound epoch
    /// at the same epoch (see
    /// `install_received_group_key`); same-epoch
    /// re-distribution of the same binding is the normal
    /// recovery path and stays allowed, and the app layer
    /// gates *who* may distribute at all.
    ///
    /// # Errors
    ///
    /// Returns an error if the epoch would downgrade/fork
    /// or the group table lock is poisoned.
    pub fn install_group_key_bound(
        &self,
        group_id: Uuid,
        epoch: u32,
        sender_id: &str,
        received: ReceivedEpochKey,
    ) -> Result<()> {
        self.reject_self_peer(sender_id)?;
        self.install_received_group_key(group_id, epoch, sender_id, received)
    }

    /// Decrypt a group message without knowing its group in
    /// advance (sealed sender: the wire frame carries no group
    /// id or sender). Tries every known group at `epoch`; the
    /// AEAD tag identifies the right one. Returns `(group_id,
    /// plaintext)`; the plaintext itself names the sender, which
    /// the caller must check against the transport peer.
    ///
    /// # Errors
    ///
    /// Returns an error when no known group decrypts it.
    pub fn decrypt_group_message_any(
        &self,
        epoch: u32,
        ciphertext: &[u8],
    ) -> Result<(Uuid, zeroize::Zeroizing<Vec<u8>>)> {
        let groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        for group in groups.values() {
            if group.epoch != epoch {
                continue;
            }
            if let Ok(plaintext) =
                group.decrypt_message(ciphertext, &group_message_aad(group.group_id, epoch))
            {
                return Ok((group.group_id, zeroize::Zeroizing::new(plaintext)));
            }
        }
        Err(crate::MessagingError::Invalid(
            "group message does not decrypt under any known group at this epoch".into(),
        ))
    }

    /// Add a member to a group and rotate the key, so the new
    /// member cannot read earlier messages. Returns the new epoch;
    /// distribute the new key with `distribute_group_key` before
    /// the member can read messages sent after the rotation.
    ///
    /// # Errors
    ///
    /// Returns an error when the group is unknown.
    pub fn add_group_member(&self, group_id: Uuid, member_id: &str) -> Result<u32> {
        self.add_group_member_bound(group_id, member_id, None)
    }

    /// [`Self::add_group_member`] rotating under the
    /// post-add DAG `binding` (the caller appends the DAG
    /// invite first, then rotates, then distributes).
    ///
    /// # Errors
    /// Returns an error when the group is unknown.
    pub fn add_group_member_bound(
        &self,
        group_id: Uuid,
        member_id: &str,
        binding: Option<EpochKeyBinding>,
    ) -> Result<u32> {
        let mut groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        let Some(group) = groups.get_mut(&group_id) else {
            return Err(crate::MessagingError::Invalid(format!(
                "unknown group {group_id}"
            )));
        };
        group.add_member_bound(member_id, binding);
        Ok(group.epoch)
    }

    /// Remove a member from a group and rotate the key, so the
    /// removed member cannot read later messages. Returns the new
    /// epoch; distribute the new key to the remaining members.
    ///
    /// # Errors
    ///
    /// Returns an error when the group is unknown.
    pub fn remove_group_member(&self, group_id: Uuid, member_id: &str) -> Result<u32> {
        self.remove_group_member_bound(group_id, member_id, None)
    }

    /// [`Self::remove_group_member`] rotating under the
    /// post-removal DAG `binding` (the caller appends the
    /// DAG ban first, then rotates, then distributes to
    /// the remaining members only).
    ///
    /// # Errors
    /// Returns an error when the group is unknown.
    pub fn remove_group_member_bound(
        &self,
        group_id: Uuid,
        member_id: &str,
        binding: Option<EpochKeyBinding>,
    ) -> Result<u32> {
        let mut groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        let Some(group) = groups.get_mut(&group_id) else {
            return Err(crate::MessagingError::Invalid(format!(
                "unknown group {group_id}"
            )));
        };
        group.remove_member_bound(member_id, binding);
        Ok(group.epoch)
    }

    /// Drop a member from the session roster without
    /// rotating (non-rotator side of a leave; see
    /// `GroupSession::forget_member`). No-op for an unknown
    /// group.
    ///
    /// # Errors
    ///
    /// Returns an error only on lock poisoning.
    pub fn forget_group_member(&self, group_id: Uuid, member_id: &str) -> Result<()> {
        let mut groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        if let Some(group) = groups.get_mut(&group_id) {
            group.forget_member(member_id);
        }
        Ok(())
    }

    /// Forget a group session entirely, key included: the
    /// local user left, so this device must not keep reading
    /// (or be able to send into) the group. History in the
    /// store is untouched. Returns whether a session was held.
    ///
    /// # Errors
    ///
    /// Returns an error only on lock poisoning.
    pub fn forget_group(&self, group_id: Uuid) -> Result<bool> {
        let mut groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        Ok(groups.remove(&group_id).is_some())
    }

    /// Replace a group member with their key-rotation
    /// successor, rotating the group key once. Returns the
    /// new epoch, or `None` when the group session is not
    /// held here or the predecessor is not a member (records
    /// may still need rewriting by the caller).
    ///
    /// # Errors
    ///
    /// Returns an error only on lock poisoning.
    pub fn replace_group_member(
        &self,
        group_id: Uuid,
        old_member_id: &str,
        new_member_id: &str,
    ) -> Result<Option<u32>> {
        self.replace_group_member_bound(group_id, old_member_id, new_member_id, None)
    }

    /// [`Self::replace_group_member`] rotating under
    /// `binding` when supplied; identity succession with
    /// no new DAG ancestry preserves the existing binding.
    ///
    /// # Errors
    /// Returns an error only on lock poisoning.
    pub fn replace_group_member_bound(
        &self,
        group_id: Uuid,
        old_member_id: &str,
        new_member_id: &str,
        binding: Option<EpochKeyBinding>,
    ) -> Result<Option<u32>> {
        let mut groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        let Some(group) = groups.get_mut(&group_id) else {
            return Ok(None);
        };
        if group.replace_member_bound(old_member_id, new_member_id, binding) {
            Ok(Some(group.epoch))
        } else {
            Ok(None)
        }
    }

    /// The remote peer of a direct conversation (the member that
    /// is not us or one of our own devices). Group/channel
    /// conversations have no single remote peer and are an error
    /// here: callers must fan out per member or use the group
    /// key, never encrypt a 1:1 envelope to an arbitrary member.
    fn remote_peer_of(&self, conversation_id: Uuid) -> Result<String> {
        let Some(conversation) = self.store.get_conversation(&conversation_id.to_string())? else {
            return Err(crate::MessagingError::Invalid(format!(
                "unknown conversation {conversation_id}"
            )));
        };
        if conversation.kind != "direct" {
            return Err(crate::MessagingError::Invalid(format!(
                "conversation {conversation_id} is a {}, not a direct conversation; it has no single remote peer",
                conversation.kind
            )));
        }
        let canonical_local = self.canonical_identity(&self.local_peer_id);
        conversation
            .members
            .iter()
            .find(|m| *m != &self.local_peer_id && self.canonical_identity(m) != canonical_local)
            .cloned()
            .ok_or_else(|| {
                crate::MessagingError::Invalid(format!(
                    "conversation {conversation_id} has no remote peer"
                ))
            })
    }

    /// Send a text message: encrypt it under the peer's ratchet,
    /// persist it, queue it for delivery, and return the encrypted
    /// ratchet bytes for the P2P layer.
    ///
    /// `session_key` is retained for signature compatibility and is
    /// not used: the ratchet is the only encryption used here. When
    /// no ratchet session exists for the peer, this returns an
    /// `Invalid` error naming the peer instead of sending anything.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn send_text(
        &self,
        conversation_id: Uuid,
        text: &str,
        session_key: &[u8; 32],
    ) -> Result<Vec<u8>> {
        self.send_text_with_expiry(conversation_id, text, session_key, None)
    }

    /// Like [`Self::send_text`], but the message carries
    /// `expires_at_millis` (disappearing messages): the stored
    /// record and the wire copy agree on the expiry, because it
    /// is assigned before either is written.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn send_text_with_expiry(
        &self,
        conversation_id: Uuid,
        text: &str,
        _session_key: &[u8; 32],
        expires_at_millis: Option<u64>,
    ) -> Result<Vec<u8>> {
        let peer_id = self.remote_peer_of(conversation_id)?;
        let mut message = Message::text(
            conversation_id,
            self.local_peer_id.clone(),
            text.to_string(),
        );
        message.expires_at_millis = expires_at_millis;
        self.persist_message(&message, DeliveryStatus::Queued)?;
        self.queue_message(message.clone());
        let envelope = Envelope::for_message(self.local_peer_id.clone(), message.clone());
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        // Already persisted Queued: a poisoned in-memory queue
        // lock must not error the send (the caller would mint a
        // duplicate copy) — the store-driven flush still finds
        // the row. `queue_message` is that best-effort enqueue.
        Ok(bytes)
    }

    /// Send a text message over a live node: encrypt under the peer's
    /// ratchet, send via `node.send_to`, and mark the message Sent.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no ratchet session for the peer,
    /// or if the transport fails.
    pub async fn send_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        text: &str,
    ) -> Result<()> {
        self.send_via_node_with_expiry(node, addr, conversation_id, text, None)
            .await
    }

    /// Like [`Self::send_via_node`], but the message carries
    /// `expires_at_millis` (disappearing messages). This is the
    /// background/default transport path and respects reconnect backoff.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no ratchet session for the
    /// peer, or if the transport fails.
    pub async fn send_via_node_with_expiry(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        text: &str,
        expires_at_millis: Option<u64>,
    ) -> Result<()> {
        self.send_via_node_with_expiry_intent(
            node,
            addr,
            conversation_id,
            text,
            expires_at_millis,
            false,
        )
        .await
    }

    /// Send a newly composed message in response to a user's action.
    /// Unlike background sends, this marks only this transport attempt
    /// as user-initiated, after encryption and persistence are complete,
    /// so it is not lost behind a short-lived intent marker.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no ratchet session for the peer,
    /// or if the transport fails.
    pub async fn send_user_message_via_node_with_expiry(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        text: &str,
        expires_at_millis: Option<u64>,
    ) -> Result<()> {
        self.send_via_node_with_expiry_intent(
            node,
            addr,
            conversation_id,
            text,
            expires_at_millis,
            true,
        )
        .await
    }

    async fn send_via_node_with_expiry_intent(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        text: &str,
        expires_at_millis: Option<u64>,
        user_initiated: bool,
    ) -> Result<()> {
        let peer_id = addr.id.to_string();
        let mut message = Message::text(
            conversation_id,
            self.local_peer_id.clone(),
            text.to_string(),
        );
        message.expires_at_millis = expires_at_millis;
        self.persist_message(&message, DeliveryStatus::Queued)?;
        self.queue_message(message.clone());
        let envelope = Envelope::for_message(self.local_peer_id.clone(), message.clone());
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        // Enqueue BEFORE the transport attempt, drop only after
        // it (and the Sent mark) succeeds: a dial failure — or
        // the caller timing this future out mid-dial, cancelling
        // it — used to leave the row Queued in the store but
        // absent from the in-memory retry queue, so
        // `queued_count` (pending-outbound / urgent signals)
        // under-reported and only the periodic store flush
        // could ever retry it. Same id on retry; the receiver
        // dedupes if the cancelled attempt did land.
        if user_initiated {
            node.send_to_user(addr, &bytes).await?;
        } else {
            node.send_to(addr, &bytes).await?;
        }
        self.mark_status(&message.id, DeliveryStatus::Sent)?;
        let _ = self.drop_queued(message.id);
        Ok(())
    }

    /// Re-send a message that was already persisted and queued
    /// (same id, same body) over a live node, and mark it Sent.
    /// This is the offline-queue flush path: the message is NOT
    /// re-persisted as a new message, so no duplicate appears in
    /// history. On success this drops the message from the
    /// in-memory queue itself (a caller's own
    /// [`MessagingSession::drop_queued`] then no-ops); on
    /// failure or cancellation a still-Queued row is (re-)queued
    /// in memory, so a store-rebuilt flush candidate is never
    /// invisible to `queued_count` between attempts. A row
    /// already Sent (unreceipted resend) is not re-queued.
    ///
    /// A still-Queued row retries with
    /// [`aether_p2p::DialIntent::User`] and refreshes the
    /// node's user-intent mark for the peer (see
    /// `retry_dial_intent`): the original send tap's intent
    /// window is long gone by flush time, and a Background
    /// retry was deferred by reconnect backoff without
    /// dialling at all. The planner's retry gate in the
    /// app remains the throttle on flush frequency; this
    /// only stops the connection manager double-gating a
    /// flush the planner already approved. An already-Sent
    /// resend stays Background.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no ratchet session for the
    /// peer, or if the transport fails. The message stays Queued
    /// in the store on failure, for the next flush.
    pub async fn send_existing_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        message: &Message,
    ) -> Result<()> {
        let peer_id = addr.id.to_string();
        // Only an existing Queued row earns user intent and
        // re-queueing: a missing row (deleted while a flush
        // candidate was in flight) must not be resurrected
        // into the retry queue or force past backoff.
        let still_queued = self
            .store
            .get_message(&message.id.to_string())?
            .is_some_and(|record| record.status == "queued");
        if still_queued {
            self.queue_message(message.clone());
        }
        let envelope = Envelope::for_message(self.local_peer_id.clone(), message.clone());
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        let intent = retry_dial_intent(still_queued);
        if intent == aether_p2p::DialIntent::User {
            // Refresh after encryption, as late as possible:
            // background plumbing dialling for this peer on
            // behalf of the queued mail (session heal,
            // device copies, receipts) forces past backoff
            // for the node's user-intent window too, not
            // just this frame.
            node.note_user_intent(addr.id);
        }
        node.send_to_with(addr, &bytes, aether_p2p::ChannelPurpose::Messaging, intent)
            .await?;
        self.mark_status(&message.id, DeliveryStatus::Sent)?;
        let _ = self.drop_queued(message.id);
        Ok(())
    }

    /// Remote peer id of a conversation (the member that is not
    /// the local peer). Public form of `remote_peer_of`, for the
    /// app's queue flush, which resolves peers per conversation.
    ///
    /// # Errors
    ///
    /// Returns an error when the conversation is unknown or has
    /// no remote peer.
    pub fn peer_of_conversation(&self, conversation_id: Uuid) -> Result<String> {
        self.remote_peer_of(conversation_id)
    }

    /// Send a delivery/read receipt over a live node, encrypted
    /// under the peer's ratchet.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no ratchet session for the peer,
    /// or if the transport fails.
    pub async fn send_receipt_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        receipt: Receipt,
    ) -> Result<()> {
        let peer_id = addr.id.to_string();
        let envelope = Envelope::for_receipt(self.local_peer_id.clone(), conversation_id, receipt);
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        node.send_to(addr, &bytes).await?;
        Ok(())
    }

    /// Send a handshake frame to a peer over a live node.
    /// A handshake is always first-contact / user intent
    /// (initiate, respond, or glare re-send), never background
    /// plumbing, so it forces past reconnect backoff via
    /// [`Node::send_handshake_user`]: the background variant
    /// let a stale backoff from an earlier failed dial strand
    /// the very handshake that would have cleared it, and the
    /// contact request / queued mail behind it never left.
    ///
    /// # Errors
    ///
    /// Returns an error if the transport fails.
    #[allow(clippy::unused_self)]
    pub async fn send_handshake_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        frame: &HandshakeFrame,
    ) -> Result<()> {
        node.send_handshake_user(addr, frame).await?;
        Ok(())
    }

    /// Handle one incoming handshake frame from a peer: an initiate
    /// frame is accepted (returning the frame to send back — the
    /// respond frame, or this side's own initiate re-sent when
    /// simultaneous initiation resolves in this side's favour; see
    /// [`MessagingSession::accept_session`]), a respond frame
    /// completes a handshake this side initiated (returning
    /// `None`). `peer_kem_pub` and `peer_sig_pub` are the
    /// peer's public keys, obtained out of band (invite / public
    /// identity); the handshake verifies against them.
    ///
    /// # Errors
    ///
    /// Returns an error if the frame is not a handshake frame, or
    /// the handshake step fails.
    // The owned-frame signature is contractual (callers hand over a
    // frame they no longer need); taking it by value is intentional.
    #[expect(clippy::needless_pass_by_value)]
    pub fn handle_handshake_frame(
        &self,
        frame: IncomingFrame,
        peer_kem_pub: &HybridKemPublicKey,
        peer_sig_pub: &HybridVerifyingKey,
    ) -> Result<Option<HandshakeFrame>> {
        let peer_id = frame.peer.to_string();
        let handshake = HandshakeFrame::from_bytes(&frame.payload)?;
        match &handshake {
            HandshakeFrame::Initiate(_) => {
                let reply =
                    self.accept_session(&peer_id, peer_kem_pub, peer_sig_pub, &handshake)?;
                Ok(Some(reply))
            }
            HandshakeFrame::Respond(_) => {
                self.complete_session(&peer_id, peer_sig_pub, &handshake)?;
                Ok(None)
            }
        }
    }

    /// Handle one incoming P2P frame: decrypt it under the sender's
    /// ratchet, verify the sender, persist the message (or apply a
    /// receipt / reaction / typing indicator), and return what the
    /// frame carried, if anything.
    ///
    /// A handshake frame is rejected here with an error naming the
    /// peer: handshake frames need the peer's public keys, so route
    /// them to [`MessagingSession::handle_handshake_frame`] instead.
    ///
    /// # Errors
    ///
    /// Returns an error if decryption or verification fails, or if
    /// there is no ratchet session for the sending peer.
    // The owned-frame signature is contractual (callers hand over a
    // frame they no longer need); taking it by value is intentional.
    #[expect(clippy::needless_pass_by_value)]
    pub fn handle_frame(&self, frame: IncomingFrame) -> Result<HandledFrame> {
        if HandshakeFrame::is_handshake_frame(&frame.payload) {
            return Err(crate::MessagingError::Invalid(format!(
                "handshake frame from peer {} needs peer public keys; use handle_handshake_frame",
                frame.peer
            )));
        }
        let peer_id = frame.peer.to_string();
        let plaintext = self.decrypt_for_peer(&peer_id, &frame.payload)?;
        let envelope: Envelope = serde_json::from_slice(&plaintext)?;
        self.handle_envelope(&peer_id, envelope)
    }

    /// Whether `peer_id` may act in `conversation_id` at the
    /// session layer: a conversation we hold a record for admits
    /// only its members (a linked device counts as its identity)
    /// and our own other devices; Saved Messages admits only our
    /// own devices. A conversation with no record yet is allowed
    /// through — the first direct message creates it, and the
    /// app's accepted-contact gate decides whether the peer may
    /// open one. This is defence in depth under that gate: a
    /// peer must never inject into an existing conversation they
    /// are not part of (a group they left, a direct chat with
    /// someone else) even if a caller forgets the app gate.
    fn conversation_allows_peer(&self, conversation_id: Uuid, peer_id: &str) -> Result<bool> {
        let Some(record) = self.store.get_conversation(&conversation_id.to_string())? else {
            return Ok(true);
        };
        let canonical_peer = self.canonical_identity(peer_id);
        if canonical_peer == self.canonical_identity(&self.local_peer_id) {
            return Ok(true);
        }
        if record.is_saved_messages {
            return Ok(false);
        }
        Ok(record
            .members
            .iter()
            .any(|member| member == peer_id || member == &canonical_peer))
    }

    /// Ingest an already-authenticated envelope from `peer_id`.
    /// The live path decrypts the ratchet frame first; the DHT
    /// mailbox path authenticates the deposit. Either way the
    /// envelope sender must be the authenticated peer, the
    /// envelope must be structurally valid (exactly one payload,
    /// inner/outer conversation agreement), and the peer must
    /// belong to the conversation it acts in. Custom frames are
    /// the one exemption from the conversation check: their
    /// kinds carry their own authorisation in the app
    /// (contact/channel/ephemeral-room flows name conversations
    /// the sender is not yet a member of).
    ///
    /// # Errors
    /// On sender mismatch, invalid envelope, foreign
    /// conversation, message-id collision, or store failure.
    #[expect(clippy::too_many_lines)]
    pub fn handle_envelope(&self, peer_id: &str, envelope: Envelope) -> Result<HandledFrame> {
        let _ingest_guard = self.ingest_lock.lock().map_err(|e| lock_error(&e))?;
        self.reject_self_peer(peer_id)?;
        envelope.validate()?;
        let peer_id = peer_id.to_string();
        if envelope.sender != peer_id {
            return Err(crate::MessagingError::Invalid(
                "envelope sender does not match the sending peer".into(),
            ));
        }
        if let Some(custom) = envelope.custom {
            return Ok(HandledFrame::with_custom(custom));
        }
        if let Some(receipt) = envelope.receipt {
            // Only the authenticated peer may receipt, and only
            // delivered/read carry a peer seen time; anything
            // else is dropped, never applied or surfaced.
            if receipt.peer_id != peer_id
                || !matches!(
                    receipt.status,
                    DeliveryStatus::Delivered | DeliveryStatus::Read
                )
            {
                return Ok(HandledFrame::default());
            }
            // A receipt is only meaningful for a message *we*
            // sent, in the conversation the envelope names, from
            // a member of it. Anything else (unknown id, another
            // conversation's message, a message the peer sent
            // themselves) is dropped, never surfaced as seen
            // state.
            let Some(record) = self.store.get_message(&receipt.message_id.to_string())? else {
                return Ok(HandledFrame::default());
            };
            if record.conversation_id != envelope.conversation_id.to_string()
                || self.canonical_identity(&record.sender_id)
                    != self.canonical_identity(&self.local_peer_id)
                // Unlike a first message, a receipt for a
                // message we sent implies the conversation
                // record exists; without one, membership cannot
                // be established and any peer who learned the
                // message id could poison its seen state.
                || self
                    .store
                    .get_conversation(&envelope.conversation_id.to_string())?
                    .is_none()
                || !self.conversation_allows_peer(envelope.conversation_id, &peer_id)?
            {
                return Ok(HandledFrame::default());
            }
            self.mark_status(&receipt.message_id, receipt.status)?;
            return Ok(HandledFrame::with_receipt(receipt));
        }
        if let Some(reaction) = envelope.reaction {
            // Unknown message (deleted for me, never arrived):
            // drop quietly instead of erroring the receive loop.
            let Some(record) = self.store.get_message(&reaction.message_id.to_string())? else {
                return Ok(HandledFrame::default());
            };
            // The envelope must name the message's own
            // conversation, and that conversation must parse:
            // a reaction smuggled under another conversation
            // (or a corrupt record) is dropped, never applied.
            if record.conversation_id != envelope.conversation_id.to_string() {
                return Ok(HandledFrame::default());
            }
            let Ok(conversation_id) = Uuid::parse_str(&record.conversation_id) else {
                return Ok(HandledFrame::default());
            };
            if !self.conversation_allows_peer(conversation_id, &peer_id)? {
                return Ok(HandledFrame::default());
            }
            self.apply_remote_reaction(
                &peer_id,
                reaction.message_id,
                &reaction.emoji,
                reaction.added,
            )?;
            return Ok(HandledFrame::default());
        }
        if let Some(edit) = envelope.edit {
            if !self.message_conversation_allows_peer(
                edit.message_id,
                envelope.conversation_id,
                &peer_id,
            )? {
                return Ok(HandledFrame::default());
            }
            // Authorised by identity, not endpoint: an edit
            // from any linked device of the author's identity
            // applies, exactly like a reaction copy. Without
            // this, a message sent from the peer's phone could
            // never be edited from their tablet (and vice
            // versa) — the frame was dropped as NotSender.
            let author = self.authorised_author(edit.message_id, &peer_id);
            let outcome = crate::edit::apply_remote_edit(&self.store, &author, &edit)?;
            return Ok(HandledFrame::with_edit(outcome));
        }
        if let Some(delete) = envelope.delete {
            if !self.message_conversation_allows_peer(
                delete.message_id,
                envelope.conversation_id,
                &peer_id,
            )? {
                return Ok(HandledFrame::default());
            }
            let author = self.authorised_author(delete.message_id, &peer_id);
            let outcome = crate::delete::apply_remote_delete(&self.store, &author, &delete)?;
            if matches!(outcome, DeleteOutcome::Applied { .. }) {
                // The message was tombstoned: drop it from the
                // online retry queue too, so a message deleted before
                // it was ever sent never goes out afterwards.
                let _ = self.drop_queued(delete.message_id);
            }
            return Ok(HandledFrame::with_delete(outcome));
        }
        // Remaining payloads act in the envelope's conversation.
        if !self.conversation_allows_peer(envelope.conversation_id, &peer_id)? {
            return Err(crate::MessagingError::Invalid(format!(
                "peer {peer_id} is not a member of conversation {}",
                envelope.conversation_id
            )));
        }
        if let Some(poll_create) = envelope.poll_create {
            let outcome =
                crate::polls::apply_remote_poll_create(&self.store, &peer_id, &poll_create)?;
            return Ok(HandledFrame::with_poll(outcome));
        }
        if let Some(poll_vote) = envelope.poll_vote {
            let outcome = crate::polls::apply_remote_vote(&self.store, &peer_id, &poll_vote)?;
            return Ok(HandledFrame::with_poll(outcome));
        }
        if let Some(poll_close) = envelope.poll_close {
            let outcome = crate::polls::apply_remote_close(&self.store, &peer_id, &poll_close)?;
            return Ok(HandledFrame::with_poll(outcome));
        }
        if let Some(pin_state) = envelope.pin_state {
            // Re-delivery replay guard: an older pin list must
            // not overwrite a newer one. The timestamp is
            // clamped to near-now so a far-future frame cannot
            // poison the watermark against all later lists.
            let effective = pin_state
                .updated_millis
                .min(now_millis().saturating_add(5 * 60 * 1000));
            {
                let mut watermarks = self.pin_watermarks.lock().map_err(|e| lock_error(&e))?;
                if watermarks
                    .get(&pin_state.conversation_id)
                    .is_some_and(|&seen| effective < seen)
                {
                    return Ok(HandledFrame::default());
                }
                if !watermarks.contains_key(&pin_state.conversation_id)
                    && watermarks.len() >= 4_096
                    && let Some(oldest) = watermarks.keys().next().copied()
                {
                    watermarks.remove(&oldest);
                }
                let entry = watermarks.entry(pin_state.conversation_id).or_insert(0);
                *entry = (*entry).max(effective);
            }
            crate::pins::apply_remote_pin_state(&self.store, &pin_state)?;
            return Ok(HandledFrame::with_pin_state(pin_state));
        }
        if let Some(typing) = envelope.typing {
            return Ok(HandledFrame::with_typing(typing));
        }
        let Some(message) = envelope.message else {
            return Ok(HandledFrame::default());
        };
        // Duplicate / replay / id-collision guard. The store is
        // an upsert: without this, re-delivering a message id
        // overwrites the stored body (an edit that bypasses the
        // edit frame, its window and its edited marker),
        // resurrects a tombstone, or — with an id colliding
        // with one of our own messages — flips its authorship
        // to the peer. A genuine duplicate (same author
        // identity, same conversation: per-device fan-out copies
        // and mailbox re-delivery) is dropped quietly; a
        // collision is refused.
        if let Some(existing) = self.store.get_message(&message.id.to_string())? {
            if self.canonical_identity(&existing.sender_id)
                == self.canonical_identity(&message.sender_id)
                && existing.conversation_id == message.conversation_id.to_string()
            {
                // Genuine duplicate: surface it for a receipt
                // re-send only (see `duplicate_message`).
                return Ok(HandledFrame::with_duplicate_message(message));
            }
            return Err(crate::MessagingError::Invalid(format!(
                "message id {} already exists with a different author or conversation",
                message.id
            )));
        }
        self.persist_message(&message, DeliveryStatus::Delivered)?;
        Ok(HandledFrame::with_message(message))
    }

    /// [`MessagingSession::conversation_allows_peer`] for the
    /// conversation a stored message belongs to. Unknown message
    /// is allowed through so the edit/delete handlers can report
    /// their `UnknownMessage` outcome.
    fn message_conversation_allows_peer(
        &self,
        message_id: Uuid,
        envelope_conversation_id: Uuid,
        peer_id: &str,
    ) -> Result<bool> {
        let Some(record) = self.store.get_message(&message_id.to_string())? else {
            return Ok(true);
        };
        // The envelope must name the target message's own
        // conversation: an edit/delete addressed to one
        // conversation must not act on a message in another.
        if record.conversation_id != envelope_conversation_id.to_string() {
            return Ok(false);
        }
        match Uuid::parse_str(&record.conversation_id) {
            Ok(conversation_id) => self.conversation_allows_peer(conversation_id, peer_id),
            Err(_) => Ok(false),
        }
    }

    /// Persist a message record in the store.
    fn persist_message(&self, message: &Message, status: DeliveryStatus) -> Result<()> {
        let kind = match &message.kind {
            MessageKind::Text { .. } => "text",
            MessageKind::Image { .. } => "image",
            MessageKind::Video { .. } => "video",
            MessageKind::Voice { .. } => "voice",
            MessageKind::VideoNote { .. } => "video_note",
            MessageKind::File { .. } => "file",
            MessageKind::Gif { .. } => "gif",
            MessageKind::Sticker { .. } => "sticker",
            MessageKind::Unknown => "unknown",
        };
        let body = if matches!(message.kind, MessageKind::Unknown) {
            crate::types::UNKNOWN_MESSAGE_PLACEHOLDER.to_string()
        } else {
            message.text_body().unwrap_or_default().to_string()
        };
        self.store.put_message(&MessageRecord {
            id: message.id.to_string(),
            conversation_id: message.conversation_id.to_string(),
            sender_id: message.sender_id.clone(),
            kind: kind.to_string(),
            body,
            reply_to: message.reply_to.map(|id| id.to_string()),
            media_id: None,
            sent_millis: message.sent_millis,
            status: status_str(status).to_string(),
            edited_millis: message.edited_millis,
            forwarded_from: message
                .forwarded_from
                .as_ref()
                .and_then(|info| serde_json::to_string(info).ok()),
            expires_at_millis: message.expires_at_millis,
        })?;
        Ok(())
    }

    /// Update the stored status of a message, if it is known.
    /// Monotonic: delivered/read never downgrade (a late
    /// delivered receipt must not erase a read tick), and
    /// failed never overwrites delivered/read.
    fn mark_status(&self, message_id: &Uuid, status: DeliveryStatus) -> Result<()> {
        self.store
            .update_message_status(&message_id.to_string(), status_str(status))?;
        Ok(())
    }

    /// Add a reaction to a message, stored in the reactions table.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn add_reaction(&self, message_id: Uuid, emoji: &str) -> Result<()> {
        let Some(record) = self.store.get_message(&message_id.to_string())? else {
            return Err(crate::MessagingError::Invalid(format!(
                "unknown message {message_id}"
            )));
        };
        if crate::delete::is_deleted(&record) {
            return Err(crate::MessagingError::Invalid(format!(
                "message {message_id} was deleted"
            )));
        }
        self.store.put_reaction(&ReactionRecord {
            message_id: message_id.to_string(),
            peer_id: self.local_peer_id.clone(),
            emoji: emoji.to_string(),
            created_millis: now_millis(),
        })?;
        Ok(())
    }

    /// Remove our reaction from a message.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn remove_reaction(&self, message_id: Uuid, emoji: &str) -> Result<()> {
        self.store
            .remove_reaction(&message_id.to_string(), &self.local_peer_id, emoji)?;
        Ok(())
    }

    /// Apply a reaction that arrived from a peer: store it under
    /// the peer identity's canonical id (add) or remove that
    /// identity's reaction (remove). The sender may be any of
    /// the identity's linked devices — or one of our own, for
    /// the self-sync copy — so the authenticated endpoint is
    /// canonicalised through the device-alias map first (see
    /// [`MessagingSession::set_device_identity_aliases`]): the
    /// reaction is one row per identity, and a removal sent
    /// from a different device of the same identity lands.
    /// This is what makes reactions shared instead of local-only:
    /// the sender's `toggle_reaction` sends a `ReactionFrame`
    /// (see [`MessagingSession::send_reaction_via_node`]) and the
    /// receiver applies it here, from `handle_frame`.
    ///
    /// # Errors
    ///
    /// Returns an error when the message is unknown or the store
    /// fails.
    pub fn apply_remote_reaction(
        &self,
        peer_id: &str,
        message_id: Uuid,
        emoji: &str,
        added: bool,
    ) -> Result<()> {
        if emoji.is_empty() || emoji.len() > 256 {
            return Err(crate::MessagingError::Invalid(
                "reaction emoji must be 1..=256 bytes".into(),
            ));
        }
        let Some(record) = self.store.get_message(&message_id.to_string())? else {
            return Err(crate::MessagingError::Invalid(format!(
                "unknown message {message_id}"
            )));
        };
        if crate::delete::is_deleted(&record) {
            // A deleted message keeps no reactions: a late
            // reaction frame for it is dropped quietly, never an
            // error, so it cannot break the receive loop.
            return Ok(());
        }
        let canonical = self.canonical_identity(peer_id);
        // Heal rows stored under a device endpoint before its
        // alias was known: the same identity's reaction with
        // this emoji under any other device id is the same
        // reaction, so it collapses into the canonical row
        // instead of showing twice or surviving a removal.
        for row in self.list_reactions_for(message_id)? {
            if row.emoji == emoji
                && row.peer_id != canonical
                && self.canonical_identity(&row.peer_id) == canonical
            {
                self.store
                    .remove_reaction(&message_id.to_string(), &row.peer_id, emoji)?;
            }
        }
        if added {
            // Bound distinct reactions per identity per message:
            // each is a stored row, and a peer minting endless
            // distinct emoji must not grow the store without
            // limit. Re-adding an existing one stays a no-op.
            let rows = self.list_reactions_for(message_id)?;
            let mine: Vec<&ReactionRecord> = rows
                .iter()
                .filter(|row| self.canonical_identity(&row.peer_id) == canonical)
                .collect();
            if mine.len() >= 128 && !mine.iter().any(|row| row.emoji == emoji) {
                return Ok(());
            }
            self.store.put_reaction(&ReactionRecord {
                message_id: message_id.to_string(),
                peer_id: canonical,
                emoji: emoji.to_string(),
                created_millis: now_millis(),
            })?;
        } else {
            self.store
                .remove_reaction(&message_id.to_string(), &canonical, emoji)?;
        }
        Ok(())
    }

    /// Send a reaction to a peer over a live node, encrypted under
    /// the peer's ratchet. The local store is updated by the
    /// caller (`add_reaction` / `remove_reaction`); this only
    /// carries the frame to the peer.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no ratchet session for the
    /// peer, or if the transport fails.
    pub async fn send_reaction_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        message_id: Uuid,
        emoji: &str,
        added: bool,
    ) -> Result<()> {
        let peer_id = addr.id.to_string();
        let envelope = Envelope::for_reaction(
            self.local_peer_id.clone(),
            conversation_id,
            ReactionFrame {
                message_id,
                emoji: emoji.to_string(),
                added,
            },
        );
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        node.send_to(addr, &bytes).await?;
        Ok(())
    }

    /// Send a typing indicator to a peer over a live node.
    /// Typing is live composer activity, so it dials with user
    /// intent: a reconnect backoff armed by an earlier failed
    /// background dial must not swallow "typing…" while both
    /// devices are online. A pooled live connection is reused
    /// as before.
    ///
    /// # Errors
    ///
    /// Returns an error if encryption or the transport fails.
    pub async fn send_typing_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        typing: TypingIndicator,
    ) -> Result<()> {
        let peer_id = addr.id.to_string();
        let envelope = Envelope::for_typing(self.local_peer_id.clone(), typing);
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        node.send_to_user(addr, &bytes).await?;
        Ok(())
    }

    /// Edit one of our own messages locally and return the
    /// updated record plus the [`EditFrame`] to send. The frame is
    /// not sent here: send it with
    /// [`MessagingSession::send_edit_frame_via_node`], or use the
    /// one-call [`MessagingSession::send_edit_via_node`].
    ///
    /// # Errors
    ///
    /// Returns an error when the message is unknown, is not ours,
    /// has no editable text, or the new body is blank.
    pub fn prepare_edit(
        &self,
        message_id: Uuid,
        new_body: &str,
    ) -> Result<(MessageRecord, EditFrame)> {
        crate::edit::edit_message(&self.store, &self.local_peer_id, message_id, new_body)
    }

    /// Send an already-prepared edit frame to a peer over a live
    /// node, encrypted under the peer's ratchet. The peer applies
    /// it on receipt (see `handle_frame`).
    ///
    /// # Errors
    ///
    /// Returns an error if there is no ratchet session for the
    /// peer, or if the transport fails.
    pub async fn send_edit_frame_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        frame: &EditFrame,
    ) -> Result<()> {
        let peer_id = addr.id.to_string();
        let envelope =
            Envelope::for_edit(self.local_peer_id.clone(), conversation_id, frame.clone());
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        node.send_to(addr, &bytes).await?;
        Ok(())
    }

    /// Edit one of our own messages and send the edit frame to a
    /// peer over a live node, encrypted under the peer's ratchet.
    /// Returns the updated record and the sent frame. The local
    /// edit is applied before the send, so if the transport fails
    /// this returns an error but the local message stays edited;
    /// re-send the same frame with
    /// [`MessagingSession::send_edit_frame_via_node`] (or edit
    /// again, which produces a fresh `edited_millis`).
    ///
    /// # Errors
    ///
    /// Returns an error when the message cannot be edited, there
    /// is no ratchet session for the peer, or the transport fails.
    pub async fn send_edit_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        message_id: Uuid,
        new_body: &str,
    ) -> Result<(MessageRecord, EditFrame)> {
        let (record, frame) = self.prepare_edit(message_id, new_body)?;
        self.send_edit_frame_via_node(node, addr, conversation_id, &frame)
            .await?;
        Ok((record, frame))
    }

    /// Delete one of our own messages for everyone locally and
    /// return the tombstoned record plus the [`DeleteFrame`] to
    /// send. The frame is not sent here: send it with
    /// [`MessagingSession::send_delete_frame_via_node`], or use
    /// the one-call [`MessagingSession::send_delete_via_node`].
    /// A message deleted before it was ever sent is also dropped
    /// from the in-memory online retry queue, so it never goes out.
    ///
    /// # Errors
    ///
    /// Returns an error when the message is unknown, is not ours,
    /// or was already deleted for everyone.
    pub fn prepare_delete(&self, message_id: Uuid) -> Result<(MessageRecord, DeleteFrame)> {
        let (record, frame) =
            crate::delete::delete_message(&self.store, &self.local_peer_id, message_id)?;
        let _ = self.drop_queued(message_id);
        Ok((record, frame))
    }

    /// Delete a message for me only: local row removed, no
    /// frame sent, peer keeps their copy. Also drops it from
    /// the online retry queue so a queued own message never goes
    /// out after being deleted locally. Returns `false` when
    /// already gone.
    ///
    /// # Errors
    ///
    /// Returns an error only when the store itself fails.
    pub fn delete_for_me(&self, message_id: Uuid) -> Result<bool> {
        let deleted = crate::delete::delete_for_me(&self.store, message_id)?;
        let _ = self.drop_queued(message_id);
        Ok(deleted)
    }

    /// Send an already-prepared delete frame to a peer over a live
    /// node, encrypted under the peer's ratchet. The peer
    /// tombstones the message on receipt (see `handle_frame`).
    ///
    /// # Errors
    ///
    /// Returns an error if there is no ratchet session for the
    /// peer, or if the transport fails.
    pub async fn send_delete_frame_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        frame: &DeleteFrame,
    ) -> Result<()> {
        let peer_id = addr.id.to_string();
        let envelope =
            Envelope::for_delete(self.local_peer_id.clone(), conversation_id, frame.clone());
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        node.send_to(addr, &bytes).await?;
        Ok(())
    }

    /// Delete one of our own messages for everyone and send the
    /// delete frame to a peer over a live node, encrypted under
    /// the peer's ratchet. Returns the tombstoned record and the
    /// sent frame. The local delete is applied before the send, so
    /// if the transport fails this returns an error but the local
    /// message stays deleted; re-send the same frame with
    /// [`MessagingSession::send_delete_frame_via_node`].
    ///
    /// # Errors
    ///
    /// Returns an error when the message cannot be deleted, there
    /// is no ratchet session for the peer, or the transport fails.
    pub async fn send_delete_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        message_id: Uuid,
    ) -> Result<(MessageRecord, DeleteFrame)> {
        let (record, frame) = self.prepare_delete(message_id)?;
        self.send_delete_frame_via_node(node, addr, conversation_id, &frame)
            .await?;
        Ok((record, frame))
    }

    /// Create a poll locally and return the poll message record,
    /// the poll record and the [`PollCreateFrame`] to send. The
    /// frame is not sent here: send it with
    /// [`MessagingSession::send_poll_create_frame_via_node`]. For
    /// a group, send the frame once per member over their 1:1
    /// ratchet (see `fan_out_envelope` in the app).
    ///
    /// # Errors
    ///
    /// Returns an error when the question or options are invalid.
    pub fn prepare_poll(
        &self,
        conversation_id: Uuid,
        question: &str,
        options: &[String],
        multiple_choice: bool,
    ) -> Result<(MessageRecord, PollRecord, PollCreateFrame)> {
        crate::polls::create_poll(
            &self.store,
            &self.local_peer_id,
            conversation_id,
            question,
            options,
            multiple_choice,
        )
    }

    /// Cast (or change) our vote in a poll locally and return
    /// the updated poll record and the [`PollVoteFrame`] to send.
    /// The frame is not sent here: send it with
    /// [`MessagingSession::send_poll_vote_frame_via_node`].
    ///
    /// # Errors
    ///
    /// Returns an error when the poll is unknown or closed, or
    /// the ballot is invalid.
    pub fn prepare_poll_vote(
        &self,
        poll_id: Uuid,
        option_indexes: &[usize],
    ) -> Result<(PollRecord, PollVoteFrame)> {
        crate::polls::cast_vote(&self.store, &self.local_peer_id, poll_id, option_indexes)
    }

    /// Close one of our own polls locally and return the updated
    /// poll record and the [`PollCloseFrame`] to send. The frame
    /// is not sent here: send it with
    /// [`MessagingSession::send_poll_close_frame_via_node`].
    ///
    /// # Errors
    ///
    /// Returns an error when the poll is unknown, is not ours,
    /// or is already closed.
    pub fn prepare_poll_close(&self, poll_id: Uuid) -> Result<(PollRecord, PollCloseFrame)> {
        crate::polls::close_poll(&self.store, &self.local_peer_id, poll_id)
    }

    /// Send an already-prepared poll-create frame to a peer over
    /// a live node, encrypted under the peer's ratchet. The peer
    /// stores the poll on receipt (see `handle_frame`).
    ///
    /// # Errors
    ///
    /// Returns an error if there is no ratchet session for the
    /// peer, or if the transport fails.
    pub async fn send_poll_create_frame_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        frame: &PollCreateFrame,
    ) -> Result<()> {
        let peer_id = addr.id.to_string();
        let envelope =
            Envelope::for_poll_create(self.local_peer_id.clone(), conversation_id, frame.clone());
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        node.send_to(addr, &bytes).await?;
        Ok(())
    }

    /// Send an already-prepared poll-vote frame to a peer over a
    /// live node, encrypted under the peer's ratchet.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no ratchet session for the
    /// peer, or if the transport fails.
    pub async fn send_poll_vote_frame_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        frame: &PollVoteFrame,
    ) -> Result<()> {
        let peer_id = addr.id.to_string();
        let envelope =
            Envelope::for_poll_vote(self.local_peer_id.clone(), conversation_id, frame.clone());
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        node.send_to(addr, &bytes).await?;
        Ok(())
    }

    /// Send an already-prepared poll-close frame to a peer over a
    /// live node, encrypted under the peer's ratchet.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no ratchet session for the
    /// peer, or if the transport fails.
    pub async fn send_poll_close_frame_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        frame: &PollCloseFrame,
    ) -> Result<()> {
        let peer_id = addr.id.to_string();
        let envelope =
            Envelope::for_poll_close(self.local_peer_id.clone(), conversation_id, frame.clone());
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        node.send_to(addr, &bytes).await?;
        Ok(())
    }

    /// Broadcast the conversation's current pin list to a peer
    /// over a live node, encrypted under the peer's ratchet.
    /// Returns the sent [`PinStateFrame`]. For a group or
    /// channel, call once per member (each member's 1:1 ratchet);
    /// the receiver replaces its pin list with the frame's.
    ///
    /// # Errors
    ///
    /// Returns an error when the conversation is unknown, there
    /// is no ratchet session for the peer, or the transport fails.
    pub async fn send_pin_state_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
    ) -> Result<PinStateFrame> {
        let frame = crate::pins::current_pin_state(&self.store, conversation_id)?;
        let peer_id = addr.id.to_string();
        let envelope = Envelope::for_pin_state(self.local_peer_id.clone(), frame.clone());
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        node.send_to(addr, &bytes).await?;
        // Watermark only once the frame actually left: advancing
        // it before encrypt/send let a failed attempt poison the
        // replay guard, dropping the peer's next (older-stamped)
        // pin list even though ours never reached them.
        if let Ok(mut watermarks) = self.pin_watermarks.lock() {
            let entry = watermarks.entry(conversation_id).or_insert(0);
            *entry = (*entry).max(frame.updated_millis);
        }
        Ok(frame)
    }

    /// Send a generic typed frame to a peer over a live node,
    /// encrypted under the peer's ratchet. The session never
    /// interprets the payload: the receiver dispatches on
    /// `frame.kind` (see `envelope::CustomFrame`). Unknown kinds
    /// are ignored on receipt, never an error.
    ///
    /// # Errors
    ///
    /// Returns an error when `frame.kind` is blank, there is no
    /// ratchet session for the peer, or the transport fails.
    pub async fn send_custom_frame_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        frame: CustomFrame,
    ) -> Result<()> {
        self.send_custom_frame_via_node_with(
            node,
            addr,
            conversation_id,
            frame,
            aether_p2p::ChannelPurpose::Messaging,
            aether_p2p::DialIntent::Background,
        )
        .await
    }

    /// slice2: custom frame with explicit stream purpose
    /// and dial intent (own-device sync = `DeviceSync`).
    ///
    /// # Errors
    /// Returns an error when `frame.kind` is blank, there is no
    /// ratchet session for the peer, or the transport fails.
    pub async fn send_custom_frame_via_node_with(
        &self,
        node: &Node,
        addr: EndpointAddr,
        conversation_id: Uuid,
        frame: CustomFrame,
        purpose: aether_p2p::ChannelPurpose,
        intent: aether_p2p::DialIntent,
    ) -> Result<()> {
        if frame.kind.trim().is_empty() {
            return Err(crate::MessagingError::Invalid(
                "custom frame kind must not be empty".to_string(),
            ));
        }
        let peer_id = addr.id.to_string();
        let envelope = Envelope::for_custom(self.local_peer_id.clone(), conversation_id, frame);
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        node.send_to_with(addr, &bytes, purpose, intent).await?; // slice2
        Ok(())
    }

    /// Forward a message into another conversation (see
    /// `forward::forward_message`): a new message with the same
    /// kind, `forwarded_from` set, and the local peer as sender,
    /// persisted and ready to send. Media is not re-uploaded.
    ///
    /// # Errors
    ///
    /// Returns an error when the message or the target
    /// conversation is unknown, or the stored message is corrupt
    /// for forwarding.
    pub fn forward_message(
        &self,
        message_id: Uuid,
        target_conversation_id: Uuid,
    ) -> Result<Message> {
        crate::forward::forward_message(
            &self.store,
            &self.local_peer_id,
            message_id,
            target_conversation_id,
        )
    }

    /// Enqueue an already-persisted message for delivery when the
    /// peer is reachable (the online-retry path for forwarded messages,
    /// which are persisted by `forward_message` instead of by
    /// `send_text`). The app's flush sends it with
    /// [`MessagingSession::send_existing_via_node`] and drops it
    /// with [`MessagingSession::drop_queued`] on success.
    pub fn queue_message(&self, message: Message) {
        if let Ok(mut queue) = self.queue.lock() {
            queue.enqueue(message);
        }
    }

    /// All reactions on a message, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_reactions_for(&self, message_id: Uuid) -> Result<Vec<ReactionRecord>> {
        Ok(self.store.get_reactions_for(&message_id.to_string())?)
    }

    /// Number of messages waiting in the online retry queue.
    #[must_use]
    pub fn queued_count(&self) -> usize {
        self.queue.lock().map_or(0, |q| q.len())
    }

    /// Snapshot of the messages waiting in the online retry queue, in
    /// send order, without removing them. The app's flush sends
    /// each one (see [`MessagingSession::send_existing_via_node`])
    /// and drops it from the queue on success.
    #[must_use]
    pub fn queued_messages(&self) -> Vec<Message> {
        self.queue
            .lock()
            .map_or_else(|_| Vec::new(), |q| q.snapshot())
    }

    /// Drop one message from the in-memory online retry queue by id
    /// (after a store-based flush re-sent it). Returns `true`
    /// when a message was removed.
    #[must_use]
    pub fn drop_queued(&self, message_id: Uuid) -> bool {
        self.queue.lock().is_ok_and(|mut q| q.remove(message_id))
    }

    /// List stored messages for a conversation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn history(&self, conversation_id: Uuid) -> Result<Vec<MessageRecord>> {
        Ok(self.store.list_messages_for(&conversation_id.to_string())?)
    }

    /// Search stored messages by words in their body.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn search(&self, query: &str) -> Result<Vec<MessageRecord>> {
        Ok(self.store.search_messages(query)?)
    }

    /// Current Unix time, for the UI.
    #[allow(clippy::unused_self)]
    #[must_use]
    pub fn now_millis(&self) -> u64 {
        now_millis()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_crypto::Identity;
    use aether_p2p::{EndpointId, IncomingFrame, Node};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::timeout;

    fn temp_store(name: &str) -> (Arc<Store>, PathBuf) {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "aether-messaging-test-{name}-{}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        (
            Arc::new(Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap()),
            path,
        )
    }

    fn cleanup(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);
    }

    /// Two sessions with local identities installed, ready to
    /// handshake. Returns `(alice_session, alice_id, bob_session,
    /// bob_id, alice_identity, bob_identity)`.
    fn two_sessions(
        store_a: &Arc<Store>,
        store_b: &Arc<Store>,
    ) -> (MessagingSession, Identity, MessagingSession, Identity) {
        let alice_identity = Identity::generate();
        let bob_identity = Identity::generate();
        let session_a = MessagingSession::new("alice".into(), Arc::clone(store_a));
        let session_b = MessagingSession::new("bob".into(), Arc::clone(store_b));
        session_a.set_local_identity(&alice_identity).unwrap();
        session_b.set_local_identity(&bob_identity).unwrap();
        (session_a, alice_identity, session_b, bob_identity)
    }

    /// Run the full handshake between two sessions (direct frame
    /// delivery, as in the sandbox fallback path).
    fn handshake_pair(
        a: &MessagingSession,
        a_identity: &Identity,
        b: &MessagingSession,
        b_identity: &Identity,
    ) {
        let frame1 = a
            .establish_session(
                "bob",
                &b_identity.kem_public(),
                &b_identity.signing_public(),
            )
            .unwrap();
        let frame2 = b
            .accept_session(
                "alice",
                &a_identity.kem_public(),
                &a_identity.signing_public(),
                &frame1,
            )
            .unwrap();
        a.complete_session("bob", &b_identity.signing_public(), &frame2)
            .unwrap();
        assert!(a.has_session("bob"));
        assert!(b.has_session("alice"));
    }

    #[test]
    fn send_text_requires_ratchet_session() {
        let (store, path) = temp_store("no-ratchet");
        let session = MessagingSession::new("local-peer".into(), Arc::clone(&store));
        let conv = session
            .create_direct_conversation("remote-peer", "chat")
            .unwrap();
        let err = session.send_text(conv.id, "hi", &[0u8; 32]).unwrap_err();
        assert!(
            err.to_string().contains("remote-peer"),
            "error must name the peer: {err}"
        );
        assert_eq!(session.queued_count(), 1);
        cleanup(&path);
    }

    #[test]
    fn establish_session_requires_local_identity() {
        let (store, path) = temp_store("no-identity");
        let session = MessagingSession::new("local-peer".into(), Arc::clone(&store));
        assert!(!session.has_local_identity());
        let peer = Identity::generate();
        let err = session
            .establish_session("remote-peer", &peer.kem_public(), &peer.signing_public())
            .unwrap_err();
        assert!(err.to_string().contains("local identity"), "error: {err}");
        // Installing the identity makes the same call succeed.
        session.set_local_identity(&Identity::generate()).unwrap();
        assert!(session.has_local_identity());
        let frame = session
            .establish_session("remote-peer", &peer.kem_public(), &peer.signing_public())
            .unwrap();
        assert!(matches!(frame, HandshakeFrame::Initiate(_)));
        cleanup(&path);
    }

    #[test]
    fn send_text_uses_ratchet_when_session_exists() {
        let (store_a, path_a) = temp_store("ratchet-send-a");
        let (store_b, path_b) = temp_store("ratchet-send-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        let bytes = session_a
            .send_text(conv.id, "hi there", &[0u8; 32])
            .unwrap();
        assert_eq!(session_a.queued_count(), 1);
        // The peer side decrypts the envelope under its ratchet.
        let plain = session_b.decrypt_for_peer("alice", &bytes).unwrap();
        let envelope: Envelope = serde_json::from_slice(&plain).unwrap();
        assert_eq!(envelope.message.unwrap().text_body(), Some("hi there"));
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn session_handshake_completes_via_frames_and_messages_flow() {
        let (store_a, path_a) = temp_store("hs-flow-a");
        let (store_b, path_b) = temp_store("hs-flow-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        // Full handshake over HandshakeFrames, then messages both ways.
        let frame1 = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        assert!(matches!(frame1, HandshakeFrame::Initiate(_)));
        let frame2 = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1,
            )
            .unwrap();
        assert!(matches!(frame2, HandshakeFrame::Respond(_)));
        assert!(
            !session_a.has_session("bob"),
            "initiator has no session until completion"
        );
        assert!(session_b.has_session("alice"));
        session_a
            .complete_session("bob", &identity_b.signing_public(), &frame2)
            .unwrap();
        assert!(session_a.has_session("bob"));
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        let bytes = session_a
            .send_text(conv.id, "hello via handshake", &[0u8; 32])
            .unwrap();
        let plain = session_b.decrypt_for_peer("alice", &bytes).unwrap();
        let envelope: Envelope = serde_json::from_slice(&plain).unwrap();
        assert_eq!(
            envelope.message.unwrap().text_body(),
            Some("hello via handshake")
        );
        // Reply direction works too.
        let reply = Envelope::for_message(
            "bob".to_string(),
            Message::text(conv.id, "bob".to_string(), "reply".to_string()),
        );
        let reply_bytes = session_b
            .encrypt_envelope_for_peer("alice", &reply)
            .unwrap();
        let plain = session_a.decrypt_for_peer("bob", &reply_bytes).unwrap();
        let envelope: Envelope = serde_json::from_slice(&plain).unwrap();
        assert_eq!(envelope.message.unwrap().text_body(), Some("reply"));
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn session_keys_differ_per_session() {
        let (store_a, path_a) = temp_store("keys-differ-a");
        let (store_b, path_b) = temp_store("keys-differ-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        let hash1 = session_a.session_handshake_hash("bob").unwrap();
        assert_eq!(hash1, session_b.session_handshake_hash("alice").unwrap());
        // A second handshake between the same identities gives a
        // different handshake hash: fresh KEM + fresh ephemerals.
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        let hash2 = session_a.session_handshake_hash("bob").unwrap();
        assert_ne!(hash1, hash2);
        assert_eq!(hash2, session_b.session_handshake_hash("alice").unwrap());
        // Messages still flow on the second session.
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        let bytes = session_a
            .send_text(conv.id, "second session", &[0u8; 32])
            .unwrap();
        let plain = session_b.decrypt_for_peer("alice", &bytes).unwrap();
        let envelope: Envelope = serde_json::from_slice(&plain).unwrap();
        assert_eq!(
            envelope.message.unwrap().text_body(),
            Some("second session")
        );
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn pq_rekey_due_after_age_with_deterministic_initiator_and_cooldown() {
        let (store_a, path_a) = temp_store("pq-rekey-a");
        let (store_b, path_b) = temp_store("pq-rekey-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        // Fresh PQ handshake: neither side is due.
        assert!(!session_a.pq_rekey_due("bob"));
        assert!(!session_b.pq_rekey_due("alice"));
        // Age both sessions past the PQ bound.
        for (session, peer) in [(&session_a, "bob"), (&session_b, "alice")] {
            let mut pq = session.pq_sessions.lock().unwrap();
            pq.get_mut(peer).unwrap().established_millis =
                now_millis().saturating_sub(PQ_REKEY_AFTER_MILLIS + 1);
        }
        // Only the lexicographically-first side initiates
        // (alice < bob), so rekeys never glare.
        assert!(session_a.pq_rekey_due("bob"));
        assert!(!session_b.pq_rekey_due("alice"));
        // An attempt starts the cooldown.
        session_a.mark_pq_rekey_attempt("bob");
        assert!(!session_a.pq_rekey_due("bob"));
        // A completed re-handshake resets the clock.
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        assert!(!session_a.pq_rekey_due("bob"));
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn old_session_keys_cannot_decrypt_new_session_messages() {
        let (store_a, path_a) = temp_store("old-keys-a");
        let (store_b, path_b) = temp_store("old-keys-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        // Capture a message encrypted under the old session.
        let old_bytes = session_a
            .send_text(conv.id, "old session", &[0u8; 32])
            .unwrap();
        // Full rekey via a fresh handshake.
        let frame1 = session_a.rekey_via_handshake("bob").unwrap();
        let frame2 = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1,
            )
            .unwrap();
        session_a
            .complete_session("bob", &identity_b.signing_public(), &frame2)
            .unwrap();
        // The old session's bytes do not decrypt under the new session.
        assert!(session_b.decrypt_for_peer("alice", &old_bytes).is_err());
        // Messages under the new session do flow.
        let new_bytes = session_a
            .send_text(conv.id, "new session", &[0u8; 32])
            .unwrap();
        let plain = session_b.decrypt_for_peer("alice", &new_bytes).unwrap();
        let envelope: Envelope = serde_json::from_slice(&plain).unwrap();
        assert_eq!(envelope.message.unwrap().text_body(), Some("new session"));
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn rekey_rotates_in_place_and_messages_continue() {
        let (store_a, path_a) = temp_store("rekey-a");
        let (store_b, path_b) = temp_store("rekey-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        // Rekeying an unknown peer is an error.
        assert!(session_a.rekey("nobody").is_err());
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        let before = session_a
            .send_text(conv.id, "before rekey", &[0u8; 32])
            .unwrap();
        let plain = session_b.decrypt_for_peer("alice", &before).unwrap();
        let envelope: Envelope = serde_json::from_slice(&plain).unwrap();
        assert_eq!(envelope.message.unwrap().text_body(), Some("before rekey"));
        session_a.rekey("bob").unwrap();
        // Messages after the in-place rekey still flow both ways.
        let after = session_a
            .send_text(conv.id, "after rekey", &[0u8; 32])
            .unwrap();
        let plain = session_b.decrypt_for_peer("alice", &after).unwrap();
        let envelope: Envelope = serde_json::from_slice(&plain).unwrap();
        assert_eq!(envelope.message.unwrap().text_body(), Some("after rekey"));
        let reply = Envelope::for_message(
            "bob".to_string(),
            Message::text(conv.id, "bob".to_string(), "reply after rekey".to_string()),
        );
        let reply_bytes = session_b
            .encrypt_envelope_for_peer("alice", &reply)
            .unwrap();
        let plain = session_a.decrypt_for_peer("bob", &reply_bytes).unwrap();
        let envelope: Envelope = serde_json::from_slice(&plain).unwrap();
        assert_eq!(
            envelope.message.unwrap().text_body(),
            Some("reply after rekey")
        );
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn auto_rekey_after_message_threshold_keeps_working() {
        let (store_a, path_a) = temp_store("auto-rekey-a");
        let (store_b, path_b) = temp_store("auto-rekey-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        // Send past the rekey threshold: the ratchet rotates
        // automatically and the peer keeps decrypting.
        for i in 0..aether_crypto::ratchet::REKEY_AFTER_MESSAGES + 5 {
            let bytes = session_a
                .send_text(conv.id, &format!("message {i}"), &[0u8; 32])
                .unwrap();
            let plain = session_b.decrypt_for_peer("alice", &bytes).unwrap();
            let envelope: Envelope = serde_json::from_slice(&plain).unwrap();
            assert_eq!(
                envelope.message.unwrap().text_body(),
                Some(format!("message {i}").as_str())
            );
        }
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn out_of_order_delivery_after_handshake() {
        let (store_a, path_a) = temp_store("ooo-a");
        let (store_b, path_b) = temp_store("ooo-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        let m0 = session_a
            .send_text(conv.id, "message zero", &[0u8; 32])
            .unwrap();
        let m1 = session_a
            .send_text(conv.id, "message one", &[0u8; 32])
            .unwrap();
        let m2 = session_a
            .send_text(conv.id, "message two", &[0u8; 32])
            .unwrap();
        // Deliver 2, then 0, then 1.
        for (bytes, expected) in [
            (&m2, "message two"),
            (&m0, "message zero"),
            (&m1, "message one"),
        ] {
            let plain = session_b.decrypt_for_peer("alice", bytes).unwrap();
            let envelope: Envelope = serde_json::from_slice(&plain).unwrap();
            assert_eq!(envelope.message.unwrap().text_body(), Some(expected));
        }
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn accept_session_rejects_wrong_peer_signature() {
        let (store_a, path_a) = temp_store("wrong-sig-a");
        let (store_b, path_b) = temp_store("wrong-sig-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        let third = Identity::generate();
        let frame1 = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        // The responder verifies message 1 against the wrong signing
        // key: the handshake must not complete.
        assert!(
            session_b
                .accept_session(
                    "alice",
                    &identity_a.kem_public(),
                    &third.signing_public(),
                    &frame1
                )
                .is_err()
        );
        assert!(!session_b.has_session("alice"));
        // A respond frame offered to accept_session is rejected.
        let frame2 = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1,
            )
            .unwrap();
        assert!(
            session_b
                .accept_session(
                    "alice",
                    &identity_a.kem_public(),
                    &identity_a.signing_public(),
                    &frame2
                )
                .is_err()
        );
        // Completing with the wrong responder signing key is rejected,
        // and the pending handshake is consumed, so a retry needs a
        // fresh establish.
        assert!(
            session_a
                .complete_session("bob", &third.signing_public(), &frame2)
                .is_err()
        );
        assert!(!session_a.has_session("bob"));
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn handle_handshake_frame_routes_initiate_and_respond() {
        let (store_a, path_a) = temp_store("hhf-a");
        let (store_b, path_b) = temp_store("hhf-b");
        let alice_endpoint: EndpointId = "11".repeat(32).parse().unwrap();
        let bob_endpoint: EndpointId = "22".repeat(32).parse().unwrap();
        let alice_id = alice_endpoint.to_string();
        let bob_id = bob_endpoint.to_string();
        let identity_a = Identity::generate();
        let identity_b = Identity::generate();
        let session_a = MessagingSession::new(alice_id.clone(), Arc::clone(&store_a));
        let session_b = MessagingSession::new(bob_id.clone(), Arc::clone(&store_b));
        session_a.set_local_identity(&identity_a).unwrap();
        session_b.set_local_identity(&identity_b).unwrap();
        // Alice initiates; the frame is routed as a handshake frame.
        let frame1 = session_a
            .establish_session(
                &bob_id,
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let incoming1 = IncomingFrame {
            peer: alice_endpoint,
            payload: frame1.to_bytes(),
            purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
        };
        // handle_frame rejects handshake frames outright.
        assert!(session_b.handle_frame(incoming1.clone()).is_err());
        let reply = session_b
            .handle_handshake_frame(
                incoming1,
                &identity_a.kem_public(),
                &identity_a.signing_public(),
            )
            .unwrap()
            .expect("initiate returns a respond frame");
        assert!(matches!(reply, HandshakeFrame::Respond(_)));
        assert!(session_b.has_session(&alice_id));
        // The reply completes Alice's session; handle_handshake_frame
        // returns None for a respond frame.
        let incoming2 = IncomingFrame {
            peer: bob_endpoint,
            payload: reply.to_bytes(),
            purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
        };
        assert!(
            session_a
                .handle_handshake_frame(
                    incoming2,
                    &identity_b.kem_public(),
                    &identity_b.signing_public(),
                )
                .unwrap()
                .is_none()
        );
        assert!(session_a.has_session(&bob_id));
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn group_message_aad_binds_epoch_and_group() {
        let group = Uuid::now_v7();
        assert_ne!(group_message_aad(group, 1), group_message_aad(group, 2));
        assert_ne!(
            group_message_aad(group, 1),
            group_message_aad(Uuid::now_v7(), 1)
        );
    }

    #[test]
    fn group_send_receive_via_session_ratchets() {
        let (store_a, path_a) = temp_store("group-a");
        let (store_b, path_b) = temp_store("group-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        let group = session_a.create_group("Team", vec!["bob".into()]).unwrap();
        assert!(
            session_a
                .group_members(group.id)
                .unwrap()
                .contains(&"bob".to_string())
        );
        // Distribute the key to Bob over his ratchet; Bob can then
        // decrypt group messages sent by Alice.
        let (epoch, key_bytes) = session_a.distribute_group_key(group.id, "bob").unwrap();
        session_b
            .receive_group_key(group.id, epoch, "alice", &key_bytes)
            .unwrap();
        let (epoch, ciphertext) = session_a
            .encrypt_group_message(group.id, b"hello group")
            .unwrap();
        assert_eq!(
            session_b
                .decrypt_group_message(group.id, epoch, &ciphertext)
                .unwrap()
                .as_slice(),
            b"hello group"
        );
        // Removing Bob rotates the key: messages sent after the
        // rotation fail under Bob's old epoch.
        let new_epoch = session_a.remove_group_member(group.id, "bob").unwrap();
        assert_eq!(new_epoch, epoch + 1);
        let (epoch2, ciphertext2) = session_a
            .encrypt_group_message(group.id, b"after removal")
            .unwrap();
        assert_eq!(epoch2, new_epoch);
        assert!(
            session_b
                .decrypt_group_message(group.id, epoch2, &ciphertext2)
                .is_err()
        );
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn dag_bound_epoch_key_live_distribution_and_rotation() {
        let (store_a, path_a) = temp_store("group-bound-a");
        let (store_b, path_b) = temp_store("group-bound-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        let group = session_a.create_group("Team", vec!["bob".into()]).unwrap();
        let binding1 = EpochKeyBinding::new("ab".repeat(32), [1u8; 32]).unwrap();
        assert!(
            session_a
                .bind_group_epoch_key(group.id, binding1.clone())
                .unwrap()
        );
        assert_eq!(session_a.group_epoch_binding(group.id), Some(binding1));

        // Capable recipient gets secret+binding, derives the
        // usable key, and reads group messages + metadata
        // sealed under the derived key.
        let (epoch, key_bytes) = session_a
            .distribute_group_key_bound(group.id, "bob", true)
            .unwrap();
        let (meta_epoch, metadata_ct) = session_a
            .seal_group_metadata(group.id, b"metadata")
            .unwrap();
        assert_eq!(meta_epoch, epoch);
        let (received, metadata) = session_b
            .open_group_key_frame_bound("alice", &key_bytes, &metadata_ct)
            .unwrap();
        assert_eq!(metadata, b"metadata");
        assert!(received.binding.is_some() && received.epoch_secret.is_some());
        session_b
            .install_group_key_bound(group.id, epoch, "alice", received)
            .unwrap();
        let (epoch, ciphertext) = session_a
            .encrypt_group_message(group.id, b"bound hello")
            .unwrap();
        assert_eq!(
            session_b
                .decrypt_group_message(group.id, epoch, &ciphertext)
                .unwrap()
                .as_slice(),
            b"bound hello"
        );

        // Rotation under a new binding (membership change):
        // bob installs epoch+1 bound to the new ancestry.
        let binding2 = EpochKeyBinding::new("ab".repeat(32), [2u8; 32]).unwrap();
        let new_epoch = session_a
            .add_group_member_bound(group.id, "carol", Some(binding2.clone()))
            .unwrap();
        assert_eq!(new_epoch, epoch + 1);
        let (epoch2, key_bytes2) = session_a
            .distribute_group_key_bound(group.id, "bob", true)
            .unwrap();
        session_b
            .receive_group_key(group.id, epoch2, "alice", &key_bytes2)
            .unwrap();
        assert_eq!(session_b.group_epoch_binding(group.id), Some(binding2));
        let (epoch2, ciphertext2) = session_a
            .encrypt_group_message(group.id, b"after rotation")
            .unwrap();
        assert_eq!(
            session_b
                .decrypt_group_message(group.id, epoch2, &ciphertext2)
                .unwrap()
                .as_slice(),
            b"after rotation"
        );

        // Same-epoch legacy re-distribution cannot fork the
        // bound epoch onto the raw form.
        let (epoch3, legacy_bytes) = session_a.distribute_group_key(group.id, "bob").unwrap();
        assert_eq!(epoch3, epoch2);
        assert!(
            session_b
                .receive_group_key(group.id, epoch3, "alice", &legacy_bytes)
                .is_err()
        );
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn reactions_use_reaction_table_not_body_suffix() {
        let (store, path) = temp_store("reactions");
        let session = MessagingSession::new("local-peer".into(), Arc::clone(&store));
        let message_id = Uuid::now_v7();
        store
            .put_message(&MessageRecord {
                id: message_id.to_string(),
                conversation_id: Uuid::now_v7().to_string(),
                sender_id: "local-peer".into(),
                kind: "text".into(),
                body: "hello".into(),
                reply_to: None,
                media_id: None,
                sent_millis: 1,
                status: "sent".into(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
        session.add_reaction(message_id, "👍").unwrap();
        session.add_reaction(message_id, "❤️").unwrap();
        // The body is untouched: no suffix marker.
        assert_eq!(
            store
                .get_message(&message_id.to_string())
                .unwrap()
                .unwrap()
                .body,
            "hello"
        );
        let reactions = session.list_reactions_for(message_id).unwrap();
        assert_eq!(reactions.len(), 2);
        session.remove_reaction(message_id, "👍").unwrap();
        let reactions = session.list_reactions_for(message_id).unwrap();
        assert_eq!(reactions.len(), 1);
        assert_eq!(reactions[0].emoji, "❤️");
        assert!(session.add_reaction(Uuid::now_v7(), "👍").is_err());
        cleanup(&path);
    }

    #[test]
    fn remote_reaction_applies_under_peer_id() {
        let (store, path) = temp_store("remote-reactions");
        let session = MessagingSession::new("local-peer".into(), Arc::clone(&store));
        let message_id = Uuid::now_v7();
        store
            .put_message(&MessageRecord {
                id: message_id.to_string(),
                conversation_id: Uuid::now_v7().to_string(),
                sender_id: "local-peer".into(),
                kind: "text".into(),
                body: "hello".into(),
                reply_to: None,
                media_id: None,
                sent_millis: 1,
                status: "sent".into(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
        // A reaction from a peer lands under the peer's id.
        session
            .apply_remote_reaction("remote-peer", message_id, "👍", true)
            .unwrap();
        let reactions = session.list_reactions_for(message_id).unwrap();
        assert_eq!(reactions.len(), 1);
        assert_eq!(reactions[0].peer_id, "remote-peer");
        assert_eq!(reactions[0].emoji, "👍");
        // Removal takes it back off.
        session
            .apply_remote_reaction("remote-peer", message_id, "👍", false)
            .unwrap();
        assert_eq!(session.list_reactions_for(message_id).unwrap().len(), 0);
        // Unknown messages are rejected, never stored.
        assert!(
            session
                .apply_remote_reaction("remote-peer", Uuid::now_v7(), "👍", true)
                .is_err()
        );
        cleanup(&path);
    }

    #[test]
    fn reaction_from_linked_device_applies_under_canonical_identity() {
        let (store, path) = temp_store("reaction-device-copy");
        let session = MessagingSession::new("local-peer".into(), Arc::clone(&store));
        let message_id = Uuid::now_v7();
        store
            .put_message(&MessageRecord {
                id: message_id.to_string(),
                conversation_id: Uuid::now_v7().to_string(),
                sender_id: "local-peer".into(),
                kind: "text".into(),
                body: "hello".into(),
                reply_to: None,
                media_id: None,
                sent_millis: 1,
                status: "sent".into(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
        // Before the alias is known, a copy from the peer's
        // tablet lands under the tablet endpoint.
        session
            .apply_remote_reaction("peer-tablet", message_id, "👍", true)
            .unwrap();
        assert_eq!(
            session.list_reactions_for(message_id).unwrap()[0].peer_id,
            "peer-tablet"
        );
        // The signed list arrives: tablet + our own second
        // device alias to their canonical identities.
        session.set_device_identity_aliases([
            ("peer-tablet".to_string(), "remote-peer".to_string()),
            ("own-tablet".to_string(), "local-peer".to_string()),
            ("remote-peer".to_string(), "remote-peer".to_string()),
        ]);
        assert_eq!(session.canonical_identity("peer-tablet"), "remote-peer");
        assert_eq!(session.canonical_identity("stranger"), "stranger");
        // The phone's copy of the same reaction collapses the
        // tablet row into one canonical row, never two.
        session
            .apply_remote_reaction("remote-peer", message_id, "👍", true)
            .unwrap();
        let reactions = session.list_reactions_for(message_id).unwrap();
        assert_eq!(reactions.len(), 1);
        assert_eq!(reactions[0].peer_id, "remote-peer");
        // Removal from the tablet removes the identity's row.
        session
            .apply_remote_reaction("peer-tablet", message_id, "👍", false)
            .unwrap();
        assert_eq!(session.list_reactions_for(message_id).unwrap().len(), 0);
        // The self-sync copy from our own other device is our
        // own reaction here, so toggling recognises it.
        session
            .apply_remote_reaction("own-tablet", message_id, "❤️", true)
            .unwrap();
        let reactions = session.list_reactions_for(message_id).unwrap();
        assert_eq!(reactions.len(), 1);
        assert_eq!(reactions[0].peer_id, "local-peer");
        session.remove_reaction(message_id, "❤️").unwrap();
        assert_eq!(session.list_reactions_for(message_id).unwrap().len(), 0);
        cleanup(&path);
    }

    #[test]
    fn edit_delete_from_linked_device_of_author_apply() {
        use crate::delete::DELETED_KIND;
        let (store, path) = temp_store("edit-delete-device-copy");
        let session = MessagingSession::new("local-peer".into(), Arc::clone(&store));
        let conv = Uuid::now_v7();
        let message_id = Uuid::now_v7();
        store
            .put_message(&MessageRecord {
                id: message_id.to_string(),
                conversation_id: conv.to_string(),
                // Sent from the peer's primary phone.
                sender_id: "remote-peer".into(),
                kind: "text".into(),
                body: "hello".into(),
                reply_to: None,
                media_id: None,
                sent_millis: 1,
                status: "delivered".into(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
        let edit_from = |device: &str, body: &str, edited_millis: u64| {
            session
                .handle_envelope(
                    device,
                    Envelope::for_edit(
                        device.to_string(),
                        conv,
                        EditFrame {
                            message_id,
                            new_body: body.to_string(),
                            edited_millis,
                        },
                    ),
                )
                .unwrap()
                .edit
        };
        // Before the signed list is known, the tablet is a
        // stranger endpoint: its edit is rejected.
        assert_eq!(
            edit_from("peer-tablet", "edited on tablet", 10),
            Some(EditOutcome::NotSender { message_id })
        );
        // Signed list known: tablet aliases to the author, so
        // its edit and later delete apply; a stranger's do not.
        session
            .set_device_identity_aliases([("peer-tablet".to_string(), "remote-peer".to_string())]);
        assert_eq!(
            edit_from("stranger", "hijack", 11),
            Some(EditOutcome::NotSender { message_id })
        );
        assert_eq!(
            edit_from("peer-tablet", "edited on tablet", 10),
            Some(EditOutcome::Applied {
                message_id,
                edited_millis: 10
            })
        );
        assert_eq!(
            store
                .get_message(&message_id.to_string())
                .unwrap()
                .unwrap()
                .body,
            "edited on tablet"
        );
        let handled = session
            .handle_envelope(
                "peer-tablet",
                Envelope::for_delete(
                    "peer-tablet".to_string(),
                    conv,
                    DeleteFrame {
                        message_id,
                        deleted_millis: 12,
                    },
                ),
            )
            .unwrap();
        assert_eq!(
            handled.delete,
            Some(DeleteOutcome::Applied {
                message_id,
                deleted_millis: 12
            })
        );
        assert_eq!(
            store
                .get_message(&message_id.to_string())
                .unwrap()
                .unwrap()
                .kind,
            DELETED_KIND
        );
        cleanup(&path);
    }

    #[test]
    fn reaction_envelope_encrypts_under_ratchet() {
        let (store_a, path_a) = temp_store("reaction-wire-a");
        let (store_b, path_b) = temp_store("reaction-wire-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        let message_id = Uuid::now_v7();
        let envelope = Envelope::for_reaction(
            "alice".to_string(),
            conv.id,
            ReactionFrame {
                message_id,
                emoji: "❤️".to_string(),
                added: true,
            },
        );
        let bytes = session_a
            .encrypt_envelope_for_peer("bob", &envelope)
            .unwrap();
        let plain = session_b.decrypt_for_peer("alice", &bytes).unwrap();
        let decoded: Envelope = serde_json::from_slice(&plain).unwrap();
        let reaction = decoded.reaction.unwrap();
        assert_eq!(reaction.message_id, message_id);
        assert_eq!(reaction.emoji, "❤️");
        assert!(reaction.added);
        assert!(decoded.message.is_none());
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn queued_retry_is_user_intent_sent_resend_is_background() {
        // Still-Queued user mail forces past reconnect
        // backoff; an already-Sent unreceipted resend
        // respects it.
        assert_eq!(retry_dial_intent(true), aether_p2p::DialIntent::User);
        assert_eq!(retry_dial_intent(false), aether_p2p::DialIntent::Background);
    }

    #[test]
    fn queued_message_resends_with_the_same_id() {
        let (store_a, path_a) = temp_store("flush-a");
        let (store_b, path_b) = temp_store("flush-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        let _bytes = session_a
            .send_text(conv.id, "queued hello", &[0u8; 32])
            .unwrap();
        assert_eq!(session_a.queued_count(), 1);
        // The flush takes the queued message as-is (same id) and
        // re-encrypts it for the peer: no duplicate is created.
        let queued = session_a.queued_messages();
        assert_eq!(queued.len(), 1);
        let message = queued.into_iter().next().unwrap();
        assert_eq!(message.text_body(), Some("queued hello"));
        let envelope = Envelope::for_message("alice".to_string(), message.clone());
        let bytes = session_a
            .encrypt_envelope_for_peer("bob", &envelope)
            .unwrap();
        let plain = session_b.decrypt_for_peer("alice", &bytes).unwrap();
        let decoded: Envelope = serde_json::from_slice(&plain).unwrap();
        let received = decoded.message.unwrap();
        assert_eq!(received.id, message.id);
        assert_eq!(received.text_body(), Some("queued hello"));
        // Dropping it from the in-memory queue after the resend
        // leaves the queue empty; dropping again is a no-op.
        assert!(session_a.drop_queued(message.id));
        assert_eq!(session_a.queued_count(), 0);
        assert!(!session_a.drop_queued(message.id));
        // The stored record is still Queued until the real
        // transport marks it Sent (see `send_existing_via_node`).
        assert_eq!(stored_status(&session_a, conv.id, message.id), "queued");
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[tokio::test]
    async fn failed_or_cancelled_node_send_stays_in_retry_queue() {
        let (store_a, path_a) = temp_store("send-fail-queue-a");
        let (store_b, path_b) = temp_store("send-fail-queue-b");
        let node_a = Node::bind_local().await.unwrap();
        let node_b = Node::bind_local().await.unwrap();
        let a_id = node_a.id().to_string();
        let b_id = node_b.id().to_string();
        let b_addr = node_b.addr();
        let identity_a = Identity::generate();
        let identity_b = Identity::generate();
        let session_a = MessagingSession::new(a_id.clone(), Arc::clone(&store_a));
        let session_b = MessagingSession::new(b_id.clone(), Arc::clone(&store_b));
        session_a.set_local_identity(&identity_a).unwrap();
        session_b.set_local_identity(&identity_b).unwrap();
        let frame1 = session_a
            .establish_session(
                &b_id,
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let frame2 = session_b
            .accept_session(
                &a_id,
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1,
            )
            .unwrap();
        session_a
            .complete_session(&b_id, &identity_b.signing_public(), &frame2)
            .unwrap();
        let conv = session_a.create_direct_conversation(&b_id, "chat").unwrap();
        // Peer gone before the send: the dial fails outright or
        // the caller's timeout cancels it mid-dial — either way
        // the persisted Queued row must also sit in the
        // in-memory retry queue (same id, same body), never
        // store-only where `queued_count` cannot see it.
        node_b.shutdown().await.unwrap();
        let sent = timeout(
            Duration::from_secs(3),
            session_a.send_via_node(&node_a, b_addr, conv.id, "are you there"),
        )
        .await;
        assert!(
            !matches!(sent, Ok(Ok(()))),
            "send to a shut-down peer must not report success"
        );
        assert_eq!(session_a.queued_count(), 1);
        let queued = session_a.queued_messages();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].text_body(), Some("are you there"));
        assert_eq!(stored_status(&session_a, conv.id, queued[0].id), "queued");
        node_a.shutdown().await.unwrap();
        drop(session_a);
        drop(session_b);
        drop(store_a);
        drop(store_b);
        cleanup(&path_a);
        cleanup(&path_b);
    }

    fn stored_status(session: &MessagingSession, conv: Uuid, id: Uuid) -> String {
        session
            .history(conv)
            .unwrap()
            .into_iter()
            .find(|m| m.id == id.to_string())
            .expect("sent message in history")
            .status
            .clone()
    }

    #[tokio::test]
    // End-to-end test: long by nature (two nodes, handshake,
    // encrypted message, receipt round-trip).
    #[expect(clippy::too_many_lines)]
    async fn e2e_encrypted_text_and_receipt_over_two_nodes() {
        let (store_a, path_a) = temp_store("e2e-a");
        let (store_b, path_b) = temp_store("e2e-b");
        let node_a = Node::bind_local().await.unwrap();
        let node_b = Node::bind_local().await.unwrap();
        let a_id = node_a.id().to_string();
        let b_id = node_b.id().to_string();
        let identity_a = Identity::generate();
        let identity_b = Identity::generate();
        let session_a = MessagingSession::new(a_id.clone(), Arc::clone(&store_a));
        let session_b = MessagingSession::new(b_id.clone(), Arc::clone(&store_b));
        session_a.set_local_identity(&identity_a).unwrap();
        session_b.set_local_identity(&identity_b).unwrap();
        // Handshake over the real transport first; in environments
        // where UDP is blocked (this sandbox denies UDP sendto with
        // EPERM) the dial never completes, so fall back to delivering
        // the handshake frames directly — the handshake itself is
        // identical either way.
        let frame1 = session_a
            .establish_session(
                &b_id,
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let frame2 = timeout(
            Duration::from_secs(10),
            session_a.send_handshake_via_node(&node_a, node_b.addr(), &frame1),
        )
        .await;
        let frame2 = if matches!(frame2, Ok(Ok(()))) {
            let incoming = timeout(Duration::from_secs(10), node_b.next_frame())
                .await
                .expect("handshake receive timed out")
                .expect("node closed");
            session_b
                .handle_handshake_frame(
                    incoming,
                    &identity_a.kem_public(),
                    &identity_a.signing_public(),
                )
                .unwrap()
                .expect("initiate returns a respond frame")
        } else {
            eprintln!(
                "real P2P path unavailable (UDP blocked?); handshaking via direct frame delivery"
            );
            let incoming = IncomingFrame {
                peer: node_a.id(),
                payload: frame1.to_bytes(),
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            };
            session_b
                .handle_handshake_frame(
                    incoming,
                    &identity_a.kem_public(),
                    &identity_a.signing_public(),
                )
                .unwrap()
                .expect("initiate returns a respond frame")
        };
        // Complete the handshake on Alice's side: deliver the respond
        // frame the same way it arrived (directly here, since the
        // reply path mirrors the initiate path).
        let incoming2 = IncomingFrame {
            peer: node_b.id(),
            payload: frame2.to_bytes(),
            purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
        };
        assert!(
            session_a
                .handle_handshake_frame(
                    incoming2,
                    &identity_b.kem_public(),
                    &identity_b.signing_public(),
                )
                .unwrap()
                .is_none()
        );
        assert!(session_a.has_session(&b_id));
        assert!(session_b.has_session(&a_id));
        let conv = session_a
            .create_direct_conversation(&b_id, "e2e")
            .unwrap()
            .id;
        // Try the real P2P path first: send over the node and read
        // the frame from the peer's node. In environments where UDP
        // is blocked the dial never completes, so fall back to
        // delivering the ratchet bytes as frames directly — the
        // encryption, receipt and persistence logic under test is
        // identical either way.
        let sent = timeout(
            Duration::from_secs(10),
            session_a.send_via_node(&node_a, node_b.addr(), conv, "hello e2e"),
        )
        .await;
        let (message, real_path) = if matches!(sent, Ok(Ok(()))) {
            let frame = timeout(Duration::from_secs(10), node_b.next_frame())
                .await
                .expect("receive timed out")
                .expect("node closed");
            (
                session_b
                    .handle_frame(frame)
                    .unwrap()
                    .message
                    .expect("message"),
                true,
            )
        } else {
            eprintln!(
                "real P2P path unavailable (UDP blocked?); verifying via direct frame delivery"
            );
            // Fresh handshake: the timed-out attempt already consumed
            // a sending message number on A, so re-handshake both
            // sides before the fallback.
            let frame1 = session_a
                .establish_session(
                    &b_id,
                    &identity_b.kem_public(),
                    &identity_b.signing_public(),
                )
                .unwrap();
            let frame2 = session_b
                .handle_handshake_frame(
                    IncomingFrame {
                        peer: node_a.id(),
                        payload: frame1.to_bytes(),
                        purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
                    },
                    &identity_a.kem_public(),
                    &identity_a.signing_public(),
                )
                .unwrap()
                .expect("initiate returns a respond frame");
            session_a
                .handle_handshake_frame(
                    IncomingFrame {
                        peer: node_b.id(),
                        payload: frame2.to_bytes(),
                        purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
                    },
                    &identity_b.kem_public(),
                    &identity_b.signing_public(),
                )
                .unwrap();
            let bytes = session_a.send_text(conv, "hello e2e", &[0u8; 32]).unwrap();
            let frame = IncomingFrame {
                peer: node_a.id(),
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            };
            (
                session_b
                    .handle_frame(frame)
                    .unwrap()
                    .message
                    .expect("message"),
                false,
            )
        };
        assert_eq!(message.text_body(), Some("hello e2e"));
        assert_eq!(session_b.history(conv).unwrap().len(), 1);
        // On the real path the message is marked Sent once the node
        // delivers it; on the fallback path it stays Queued (the
        // node was never used to send it).
        assert_eq!(
            stored_status(&session_a, conv, message.id),
            if real_path { "sent" } else { "queued" }
        );
        // Receipt round-trip: B acknowledges the message as read; A
        // applies it and handle_frame returns no message.
        let receipt = Receipt {
            message_id: message.id,
            peer_id: session_b.local_peer_id.clone(),
            status: DeliveryStatus::Read,
            created_millis: now_millis(),
        };
        if real_path {
            timeout(
                Duration::from_secs(10),
                session_b.send_receipt_via_node(&node_b, node_a.addr(), conv, receipt),
            )
            .await
            .expect("receipt send timed out")
            .unwrap();
            let frame = timeout(Duration::from_secs(10), node_a.next_frame())
                .await
                .expect("receipt receive timed out")
                .expect("node closed");
            let handled = session_a.handle_frame(frame).unwrap();
            assert!(handled.message.is_none());
            assert!(handled.typing.is_none());
        } else {
            let envelope = Envelope::for_receipt(session_b.local_peer_id.clone(), conv, receipt);
            let bytes = session_b
                .encrypt_envelope_for_peer(&a_id, &envelope)
                .unwrap();
            let frame = IncomingFrame {
                peer: node_b.id(),
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            };
            let handled = session_a.handle_frame(frame).unwrap();
            assert!(handled.message.is_none());
            assert!(handled.typing.is_none());
        }
        assert_eq!(stored_status(&session_a, conv, message.id), "read");
        // Typing round-trip: B sends typing=true then typing=false;
        // A surfaces each as `HandledFrame.typing` with no message
        // and no new message persisted.
        let history_before = session_a.history(conv).unwrap().len();
        for typing in [true, false] {
            let indicator = TypingIndicator {
                conversation_id: conv,
                peer_id: session_b.local_peer_id.clone(),
                typing,
            };
            let handled = if real_path {
                timeout(
                    Duration::from_secs(10),
                    session_b.send_typing_via_node(&node_b, node_a.addr(), indicator),
                )
                .await
                .expect("typing send timed out")
                .unwrap();
                let frame = timeout(Duration::from_secs(10), node_a.next_frame())
                    .await
                    .expect("typing receive timed out")
                    .expect("node closed");
                session_a.handle_frame(frame).unwrap()
            } else {
                let envelope = Envelope::for_typing(session_b.local_peer_id.clone(), indicator);
                let bytes = session_b
                    .encrypt_envelope_for_peer(&a_id, &envelope)
                    .unwrap();
                let frame = IncomingFrame {
                    peer: node_b.id(),
                    payload: bytes,
                    purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
                };
                session_a.handle_frame(frame).unwrap()
            };
            assert!(handled.message.is_none());
            let got = handled.typing.expect("typing indicator");
            assert_eq!(got.conversation_id, conv);
            assert_eq!(got.peer_id, session_b.local_peer_id);
            assert_eq!(got.typing, typing);
        }
        assert_eq!(session_a.history(conv).unwrap().len(), history_before);
        node_a.shutdown().await.unwrap();
        node_b.shutdown().await.unwrap();
        drop(session_a);
        drop(session_b);
        drop(store_a);
        drop(store_b);
        cleanup(&path_a);
        cleanup(&path_b);
    }

    /// Two sessions whose peer ids are real `EndpointId` strings,
    /// so frames can be delivered to `handle_frame` directly
    /// (it keys the ratchet by `frame.peer.to_string()`).
    fn endpoint_sessions(
        store_a: &Arc<Store>,
        store_b: &Arc<Store>,
    ) -> (
        MessagingSession,
        Identity,
        MessagingSession,
        Identity,
        EndpointId,
        EndpointId,
    ) {
        let alice_endpoint: EndpointId = "11".repeat(32).parse().unwrap();
        let bob_endpoint: EndpointId = "22".repeat(32).parse().unwrap();
        let alice_id = alice_endpoint.to_string();
        let bob_id = bob_endpoint.to_string();
        let identity_a = Identity::generate();
        let identity_b = Identity::generate();
        let session_a = MessagingSession::new(alice_id.clone(), Arc::clone(store_a));
        let session_b = MessagingSession::new(bob_id.clone(), Arc::clone(store_b));
        session_a.set_local_identity(&identity_a).unwrap();
        session_b.set_local_identity(&identity_b).unwrap();
        let frame1 = session_a
            .establish_session(
                &bob_id,
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let frame2 = session_b
            .accept_session(
                &alice_id,
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1,
            )
            .unwrap();
        session_a
            .complete_session(&bob_id, &identity_b.signing_public(), &frame2)
            .unwrap();
        (
            session_a,
            identity_a,
            session_b,
            identity_b,
            alice_endpoint,
            bob_endpoint,
        )
    }

    fn put_shared_conversation(store: &Store, id: Uuid, alice_id: &str, bob_id: &str) {
        store
            .put_conversation(&ConversationRecord {
                id: id.to_string(),
                kind: "direct".to_string(),
                title: "chat".to_string(),
                members: vec![alice_id.to_string(), bob_id.to_string()],
                last_message_millis: 0,
                unread_count: 0,
                muted: false,
                folder: None,
                archived: false,
                disappearing_timer_secs: None,
                is_saved_messages: false,
                pinned_message_ids: Vec::new(),
            })
            .unwrap();
    }

    #[test]
    fn edit_frame_flows_over_handle_frame_and_forgery_is_rejected() {
        let (store_a, path_a) = temp_store("edit-flow-a");
        let (store_b, path_b) = temp_store("edit-flow-b");
        let (session_a, _id_a, session_b, _id_b, alice_endpoint, bob_endpoint) =
            endpoint_sessions(&store_a, &store_b);
        let alice_id = alice_endpoint.to_string();
        let bob_id = bob_endpoint.to_string();
        let conv = session_a
            .create_direct_conversation(&bob_id, "chat")
            .unwrap()
            .id;
        let bytes = session_a.send_text(conv, "hello", &[0u8; 32]).unwrap();
        let handled = session_b
            .handle_frame(IncomingFrame {
                peer: alice_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        let message = handled.message.expect("message");
        assert_eq!(message.text_body(), Some("hello"));
        let sent_millis = message.sent_millis;
        // Alice edits; Bob applies the frame on receipt.
        let (_record, frame) = session_a.prepare_edit(message.id, "hello, edited").unwrap();
        let envelope = Envelope::for_edit(alice_id.clone(), conv, frame.clone());
        let bytes = session_a
            .encrypt_envelope_for_peer(&bob_id, &envelope)
            .unwrap();
        let handled = session_b
            .handle_frame(IncomingFrame {
                peer: alice_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        assert_eq!(
            handled.edit,
            Some(EditOutcome::Applied {
                message_id: message.id,
                edited_millis: frame.edited_millis,
            })
        );
        assert!(handled.message.is_none());
        let stored = store_b
            .get_message(&message.id.to_string())
            .unwrap()
            .unwrap();
        assert_eq!(stored.body, "hello, edited");
        assert_eq!(stored.sent_millis, sent_millis);
        assert_eq!(stored.edited_millis, Some(frame.edited_millis));
        // Bob forges an edit of Alice's message back to Alice:
        // the frame decrypts (it is Bob's ratchet), but the edit
        // is rejected because Bob is not the sender.
        let forged = EditFrame {
            message_id: message.id,
            new_body: "hijacked".to_string(),
            edited_millis: 1,
        };
        let envelope = Envelope::for_edit(bob_id.clone(), conv, forged);
        let bytes = session_b
            .encrypt_envelope_for_peer(&alice_id, &envelope)
            .unwrap();
        let handled = session_a
            .handle_frame(IncomingFrame {
                peer: bob_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        assert_eq!(
            handled.edit,
            Some(EditOutcome::NotSender {
                message_id: message.id
            })
        );
        assert_eq!(
            store_a
                .get_message(&message.id.to_string())
                .unwrap()
                .unwrap()
                .body,
            "hello, edited"
        );
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn delete_frame_flows_over_handle_frame() {
        use crate::delete::{DELETED_KIND, DeleteOutcome};
        let (store_a, path_a) = temp_store("delete-flow-a");
        let (store_b, path_b) = temp_store("delete-flow-b");
        let (session_a, _id_a, session_b, _id_b, alice_endpoint, bob_endpoint) =
            endpoint_sessions(&store_a, &store_b);
        let alice_id = alice_endpoint.to_string();
        let bob_id = bob_endpoint.to_string();
        let conv = session_a
            .create_direct_conversation(&bob_id, "chat")
            .unwrap()
            .id;
        let bytes = session_a.send_text(conv, "hello", &[0u8; 32]).unwrap();
        let handled = session_b
            .handle_frame(IncomingFrame {
                peer: alice_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        let message = handled.message.expect("message");
        assert_eq!(message.text_body(), Some("hello"));
        let sent_millis = message.sent_millis;
        // Alice deletes; Bob tombstones the message on receipt:
        // id, sender and sent time survive, the body is wiped.
        let (_record, frame) = session_a.prepare_delete(message.id).unwrap();
        let envelope = Envelope::for_delete(alice_id.clone(), conv, frame.clone());
        let bytes = session_a
            .encrypt_envelope_for_peer(&bob_id, &envelope)
            .unwrap();
        let handled = session_b
            .handle_frame(IncomingFrame {
                peer: alice_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        assert_eq!(
            handled.delete,
            Some(DeleteOutcome::Applied {
                message_id: message.id,
                deleted_millis: frame.deleted_millis,
            })
        );
        assert!(handled.message.is_none());
        let stored = store_b
            .get_message(&message.id.to_string())
            .unwrap()
            .unwrap();
        assert_eq!(stored.kind, DELETED_KIND);
        assert_eq!(stored.body, "");
        assert_eq!(stored.sender_id, alice_id);
        assert_eq!(stored.sent_millis, sent_millis);
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn delete_frame_forgery_and_unknown_are_rejected() {
        use crate::delete::DeleteOutcome;
        let (store_a, path_a) = temp_store("delete-forgery-a");
        let (store_b, path_b) = temp_store("delete-forgery-b");
        let (session_a, _id_a, session_b, _id_b, alice_endpoint, bob_endpoint) =
            endpoint_sessions(&store_a, &store_b);
        let alice_id = alice_endpoint.to_string();
        let bob_id = bob_endpoint.to_string();
        let conv = session_a
            .create_direct_conversation(&bob_id, "chat")
            .unwrap()
            .id;
        let bytes = session_a.send_text(conv, "hello", &[0u8; 32]).unwrap();
        let handled = session_b
            .handle_frame(IncomingFrame {
                peer: alice_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        let message = handled.message.expect("message");
        // Bob forges a delete of Alice's message back to Alice:
        // the frame decrypts (it is Bob's ratchet), but the
        // delete is rejected because Bob is not the sender.
        let forged = DeleteFrame {
            message_id: message.id,
            deleted_millis: 1,
        };
        let envelope = Envelope::for_delete(bob_id.clone(), conv, forged);
        let bytes = session_b
            .encrypt_envelope_for_peer(&alice_id, &envelope)
            .unwrap();
        let handled = session_a
            .handle_frame(IncomingFrame {
                peer: bob_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        assert_eq!(
            handled.delete,
            Some(DeleteOutcome::NotSender {
                message_id: message.id
            })
        );
        let stored = store_a
            .get_message(&message.id.to_string())
            .unwrap()
            .unwrap();
        assert_eq!(stored.kind, "text");
        assert_eq!(stored.body, "hello");
        // A delete of an unknown message is ignored quietly.
        let ghost = DeleteFrame {
            message_id: Uuid::now_v7(),
            deleted_millis: 1,
        };
        let envelope = Envelope::for_delete(alice_id.clone(), conv, ghost);
        let bytes = session_a
            .encrypt_envelope_for_peer(&bob_id, &envelope)
            .unwrap();
        let handled = session_b
            .handle_frame(IncomingFrame {
                peer: alice_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        assert!(matches!(
            handled.delete,
            Some(DeleteOutcome::UnknownMessage { .. })
        ));
        cleanup(&path_a);
        cleanup(&path_b);
    }

    /// A connected Alice/Bob pair with one poll created by
    /// Alice and stored by Bob. Each test gets its own temp
    /// stores, keyed by `name`, so tests can run in parallel.
    struct PollPair {
        store_a: Arc<Store>,
        path_a: PathBuf,
        store_b: Arc<Store>,
        path_b: PathBuf,
        session_a: MessagingSession,
        session_b: MessagingSession,
        alice_endpoint: EndpointId,
        bob_endpoint: EndpointId,
        alice_id: String,
        bob_id: String,
        conv: Uuid,
        poll_id: Uuid,
    }

    fn poll_pair(name: &str) -> PollPair {
        use crate::polls::PollOutcome;
        let (store_a, path_a) = temp_store(&format!("poll-{name}-a"));
        let (store_b, path_b) = temp_store(&format!("poll-{name}-b"));
        let (session_a, _id_a, session_b, _id_b, alice_endpoint, bob_endpoint) =
            endpoint_sessions(&store_a, &store_b);
        let alice_id = alice_endpoint.to_string();
        let bob_id = bob_endpoint.to_string();
        let conv = session_a
            .create_direct_conversation(&bob_id, "chat")
            .unwrap()
            .id;
        // Alice creates a poll; Bob stores it on receipt.
        let (_message, _poll, frame) = session_a
            .prepare_poll(
                conv,
                "Lunch?",
                &["Pizza".to_string(), "Sushi".to_string()],
                false,
            )
            .unwrap();
        let poll_id = frame.poll_id;
        let envelope = Envelope::for_poll_create(alice_id.clone(), conv, frame.clone());
        let bytes = session_a
            .encrypt_envelope_for_peer(&bob_id, &envelope)
            .unwrap();
        let handled = session_b
            .handle_frame(IncomingFrame {
                peer: alice_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        assert_eq!(
            handled.poll,
            Some(PollOutcome::Created {
                poll_id,
                conversation_id: conv
            })
        );
        assert!(handled.message.is_none());
        PollPair {
            store_a,
            path_a,
            store_b,
            path_b,
            session_a,
            session_b,
            alice_endpoint,
            bob_endpoint,
            alice_id,
            bob_id,
            conv,
            poll_id,
        }
    }

    #[test]
    fn poll_create_and_vote_flow_over_handle_frame() {
        use crate::polls::PollOutcome;
        let pair = poll_pair("create-vote");
        let stored = pair
            .store_b
            .get_poll(&pair.poll_id.to_string())
            .unwrap()
            .unwrap();
        assert_eq!(stored.question, "Lunch?");
        assert_eq!(stored.creator_id, pair.alice_id);
        assert_eq!(
            pair.store_b
                .get_message(&pair.poll_id.to_string())
                .unwrap()
                .unwrap()
                .kind,
            "poll"
        );
        // Bob votes; Alice records the ballot on receipt.
        let (_poll, vote_frame) = pair
            .session_b
            .prepare_poll_vote(pair.poll_id, &[1])
            .unwrap();
        let envelope = Envelope::for_poll_vote(pair.bob_id.clone(), pair.conv, vote_frame);
        let bytes = pair
            .session_b
            .encrypt_envelope_for_peer(&pair.alice_id, &envelope)
            .unwrap();
        let handled = pair
            .session_a
            .handle_frame(IncomingFrame {
                peer: pair.bob_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        assert_eq!(
            handled.poll,
            Some(PollOutcome::VoteApplied {
                poll_id: pair.poll_id,
                voter_id: pair.bob_id.clone(),
                changed: false,
            })
        );
        assert_eq!(
            crate::polls::tally(
                &pair
                    .store_a
                    .get_poll(&pair.poll_id.to_string())
                    .unwrap()
                    .unwrap()
            ),
            vec![0, 1]
        );
        // Bob forges a close of Alice's poll back to Alice: the
        // frame decrypts (it is Bob's ratchet), but the close is
        // rejected because Bob is not the creator.
        let forged = PollCloseFrame {
            poll_id: pair.poll_id,
            conversation_id: pair.conv,
            closed_millis: 1,
        };
        let envelope = Envelope::for_poll_close(pair.bob_id.clone(), pair.conv, forged);
        let bytes = pair
            .session_b
            .encrypt_envelope_for_peer(&pair.alice_id, &envelope)
            .unwrap();
        let handled = pair
            .session_a
            .handle_frame(IncomingFrame {
                peer: pair.bob_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        assert_eq!(
            handled.poll,
            Some(PollOutcome::NotCreator {
                poll_id: pair.poll_id
            })
        );
        assert!(
            !pair
                .store_a
                .get_poll(&pair.poll_id.to_string())
                .unwrap()
                .unwrap()
                .closed
        );
        cleanup(&pair.path_a);
        cleanup(&pair.path_b);
    }

    #[test]
    fn poll_close_flow_over_handle_frame_and_closed_votes_ignored() {
        use crate::polls::PollOutcome;
        let pair = poll_pair("close");
        // Alice closes; Bob applies it on receipt.
        let (_poll, close_frame) = pair.session_a.prepare_poll_close(pair.poll_id).unwrap();
        let envelope = Envelope::for_poll_close(pair.alice_id.clone(), pair.conv, close_frame);
        let bytes = pair
            .session_a
            .encrypt_envelope_for_peer(&pair.bob_id, &envelope)
            .unwrap();
        let handled = pair
            .session_b
            .handle_frame(IncomingFrame {
                peer: pair.alice_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        assert_eq!(
            handled.poll,
            Some(PollOutcome::Closed {
                poll_id: pair.poll_id
            })
        );
        assert!(
            pair.store_b
                .get_poll(&pair.poll_id.to_string())
                .unwrap()
                .unwrap()
                .closed
        );
        // A vote for the now-closed poll is ignored on receipt
        // (Bob's local vote is refused too, so the frame is
        // built by hand here).
        let vote_frame = PollVoteFrame {
            poll_id: pair.poll_id,
            conversation_id: pair.conv,
            option_indexes: vec![0],
            voted_millis: 2,
        };
        assert!(
            pair.session_b
                .prepare_poll_vote(pair.poll_id, &[0])
                .is_err()
        );
        let envelope = Envelope::for_poll_vote(pair.bob_id.clone(), pair.conv, vote_frame);
        let bytes = pair
            .session_b
            .encrypt_envelope_for_peer(&pair.alice_id, &envelope)
            .unwrap();
        let handled = pair
            .session_a
            .handle_frame(IncomingFrame {
                peer: pair.bob_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        assert_eq!(
            handled.poll,
            Some(PollOutcome::ClosedPoll {
                poll_id: pair.poll_id
            })
        );
        assert_eq!(
            crate::polls::tally(
                &pair
                    .store_a
                    .get_poll(&pair.poll_id.to_string())
                    .unwrap()
                    .unwrap()
            ),
            vec![0, 0],
            "closed-poll vote left the tally alone"
        );
        cleanup(&pair.path_a);
        cleanup(&pair.path_b);
    }

    #[test]
    fn pin_state_and_custom_frames_flow_over_handle_frame() {
        let (store_a, path_a) = temp_store("pin-flow-a");
        let (store_b, path_b) = temp_store("pin-flow-b");
        let (session_a, _id_a, session_b, _id_b, alice_endpoint, bob_endpoint) =
            endpoint_sessions(&store_a, &store_b);
        let alice_id = alice_endpoint.to_string();
        let bob_id = bob_endpoint.to_string();
        let conv = Uuid::now_v7();
        put_shared_conversation(&store_a, conv, &alice_id, &bob_id);
        put_shared_conversation(&store_b, conv, &alice_id, &bob_id);
        let bytes = session_a.send_text(conv, "pin me", &[0u8; 32]).unwrap();
        let handled = session_b
            .handle_frame(IncomingFrame {
                peer: alice_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        let message = handled.message.expect("message");
        // Alice pins; Bob converges on receipt of the pin state.
        crate::pins::pin_message(&store_a, conv, message.id).unwrap();
        let frame = crate::pins::current_pin_state(&store_a, conv).unwrap();
        let envelope = Envelope::for_pin_state(alice_id.clone(), frame);
        let bytes = session_a
            .encrypt_envelope_for_peer(&bob_id, &envelope)
            .unwrap();
        let handled = session_b
            .handle_frame(IncomingFrame {
                peer: alice_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        assert!(handled.message.is_none());
        assert_eq!(
            handled.pin_state.as_ref().unwrap().pinned_message_ids,
            vec![message.id.to_string()]
        );
        assert_eq!(
            crate::pins::pinned_ids(&store_b, conv).unwrap(),
            vec![message.id.to_string()]
        );
        // A custom frame passes through untouched: the session
        // never interprets the payload.
        let custom = CustomFrame {
            kind: "live_location".to_string(),
            payload_json: r#"{"lat":1.5,"lon":2.5}"#.to_string(),
        };
        let envelope = Envelope::for_custom(alice_id.clone(), conv, custom.clone());
        let bytes = session_a
            .encrypt_envelope_for_peer(&bob_id, &envelope)
            .unwrap();
        let handled = session_b
            .handle_frame(IncomingFrame {
                peer: alice_endpoint,
                payload: bytes,
                purpose: aether_p2p::ChannelPurpose::Messaging, // slice2
            })
            .unwrap();
        assert_eq!(handled.custom, Some(custom));
        assert!(handled.message.is_none());
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn session_forward_and_queue_message() {
        let (store, path) = temp_store("forward-session");
        let session = MessagingSession::new("alice".into(), Arc::clone(&store));
        let source = session
            .create_direct_conversation("bob", "source")
            .unwrap()
            .id;
        let target = session
            .create_direct_conversation("bob", "target")
            .unwrap()
            .id;
        // A message persisted directly (no ratchet needed: the
        // forward path is store-level).
        let original = Message::text(source, "bob".to_string(), "forward me".to_string());
        store
            .put_message(&crate::forward::record_for_message(&original))
            .unwrap();
        let forwarded = session.forward_message(original.id, target).unwrap();
        assert_eq!(forwarded.conversation_id, target);
        assert_eq!(forwarded.sender_id, "alice");
        assert_eq!(forwarded.text_body(), Some("forward me"));
        assert_eq!(
            forwarded.forwarded_from.as_ref().unwrap().from_peer_id,
            "bob"
        );
        // Offline path: queue the forwarded message for the flush.
        assert_eq!(session.queued_count(), 0);
        session.queue_message(forwarded.clone());
        assert_eq!(session.queued_count(), 1);
        assert_eq!(session.queued_messages()[0].id, forwarded.id);
        cleanup(&path);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn prekey_handshake_mixes_one_time_secret_and_replay_is_refused() {
        use crate::prekeys::{PrekeyStore, encapsulate_to_bundle};
        let (store_a, path_a) = temp_store("prekey-hs-a");
        let (store_b, path_b) = temp_store("prekey-hs-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        let now = now_millis();
        let mut prekeys = PrekeyStore::new(&identity_b, now);
        let bundle = prekeys.bundle(&identity_b, now, 3).unwrap();
        assert_eq!(bundle.one_time_prekeys.len(), 3);
        session_b
            .set_prekey_store(prekeys, Arc::new(|_: &[u8]| {}))
            .expect("installing the prekey store must succeed");
        let prekey = encapsulate_to_bundle(&bundle, now, Some(&identity_b.fingerprint())).unwrap();
        let frame1 = session_a
            .establish_session_with_prekey(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                Some(prekey),
            )
            .unwrap();
        let frame2 = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1,
            )
            .unwrap();
        // Retransmitted Initiate: same Respond back, no ratchet
        // reinstall, no second one-time consumption.
        let frame2_again = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1,
            )
            .unwrap();
        assert_eq!(frame2.payload(), frame2_again.payload());
        session_a
            .complete_session("bob", &identity_b.signing_public(), &frame2)
            .unwrap();
        assert_eq!(session_a.peer_used_one_time_prekey("bob"), Some(true));
        assert_eq!(session_b.peer_used_one_time_prekey("alice"), Some(true));
        // Exactly one one-time prekey was consumed.
        assert_eq!(
            session_b.with_prekey_store(|store| store.one_time_count()),
            Some(19)
        );
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        let bytes = session_a
            .send_text(conv.id, "pqxdh hello", &[0u8; 32])
            .unwrap();
        let plain = session_b.decrypt_for_peer("alice", &bytes).unwrap();
        let envelope: Envelope = serde_json::from_slice(&plain).unwrap();
        assert_eq!(envelope.message.unwrap().text_body(), Some("pqxdh hello"));
        // A fresh handshake supersedes; replaying the old Initiate
        // afterwards is refused, not a session rollback.
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        assert_eq!(session_b.peer_used_one_time_prekey("alice"), Some(false));
        assert!(
            session_b
                .accept_session(
                    "alice",
                    &identity_a.kem_public(),
                    &identity_a.signing_public(),
                    &frame1,
                )
                .is_err()
        );
        // A tampered trailer (swapped encapsulation / forged
        // signature) is refused before decapsulation, and the
        // unsigned v1 trailer form is refused outright; neither
        // burns a one-time prekey.
        let mut tampered = frame1.payload().to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(
            session_b
                .accept_session(
                    "alice",
                    &identity_a.kem_public(),
                    &identity_a.signing_public(),
                    &HandshakeFrame::Initiate(tampered),
                )
                .is_err()
        );
        let mut unsigned = frame1.payload().to_vec();
        unsigned[..6].copy_from_slice(b"AEPI01");
        assert!(
            session_b
                .accept_session(
                    "alice",
                    &identity_a.kem_public(),
                    &identity_a.signing_public(),
                    &HandshakeFrame::Initiate(unsigned),
                )
                .is_err()
        );
        assert_eq!(
            session_b.with_prekey_store(|store| store.one_time_count()),
            Some(19)
        );
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn forged_or_replayed_respond_does_not_destroy_pending_handshake() {
        let (store_a, path_a) = temp_store("forged-respond-a");
        let (store_b, path_b) = temp_store("forged-respond-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        let frame1 = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let stale_respond = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1,
            )
            .unwrap();
        // Alice starts a fresh handshake; the stale Respond must
        // fail signature pre-verification and leave the new
        // pending handshake intact.
        let frame1_new = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        assert!(
            session_a
                .complete_session("bob", &identity_b.signing_public(), &stale_respond)
                .is_err()
        );
        let frame2_new = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1_new,
            )
            .unwrap();
        session_a
            .complete_session("bob", &identity_b.signing_public(), &frame2_new)
            .unwrap();
        assert!(session_a.has_session("bob"));
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn handle_envelope_refuses_foreign_conversation_and_id_overwrite() {
        let (store_a, path_a) = temp_store("foreign-conv-a");
        let (store_b, path_b) = temp_store("foreign-conv-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        let conv = session_b
            .create_direct_conversation("alice", "chat")
            .unwrap();
        let foreign = session_b
            .create_direct_conversation("carol", "not alice")
            .unwrap();
        // Alice injects into Bob's conversation with Carol.
        let injected = Message::text(foreign.id, "alice".to_string(), "injected".to_string());
        assert!(
            session_b
                .handle_envelope("alice", Envelope::for_message("alice".into(), injected))
                .is_err()
        );
        // Legit message, then a same-id overwrite attempt: the
        // duplicate is dropped and the stored body is unchanged.
        let message = Message::text(conv.id, "alice".to_string(), "original".to_string());
        let message_id = message.id;
        let handled = session_b
            .handle_envelope("alice", Envelope::for_message("alice".into(), message))
            .unwrap();
        assert!(handled.message.is_some());
        let mut overwrite = Message::text(conv.id, "alice".to_string(), "rewritten".to_string());
        overwrite.id = message_id;
        let handled = session_b
            .handle_envelope("alice", Envelope::for_message("alice".into(), overwrite))
            .unwrap();
        assert!(handled.message.is_none(), "duplicate must be dropped");
        // ...but surfaced for a delivered-receipt re-send, so a
        // lost first receipt does not strand the sender on a
        // single tick forever.
        assert_eq!(
            handled.duplicate_message.as_ref().map(|m| m.id),
            Some(message_id)
        );
        let history = session_b.history(conv.id).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].body, "original");
        // Multi-payload envelope is refused, never partially applied.
        let mut smuggled = Envelope::for_message(
            "alice".into(),
            Message::text(conv.id, "alice".to_string(), "smuggled".to_string()),
        );
        smuggled.receipt = Some(Receipt {
            message_id,
            peer_id: "alice".to_string(),
            status: DeliveryStatus::Read,
            created_millis: 1,
        });
        assert!(session_b.handle_envelope("alice", smuggled).is_err());
        // A reaction addressed to another conversation must not
        // act on a message in this one.
        let cross_reaction = Envelope::for_reaction(
            "alice".into(),
            foreign.id,
            ReactionFrame {
                message_id,
                emoji: "👍".to_string(),
                added: true,
            },
        );
        let handled = session_b.handle_envelope("alice", cross_reaction).unwrap();
        assert!(handled.message.is_none());
        assert_eq!(session_b.list_reactions_for(message_id).unwrap().len(), 0);
        cleanup(&path_a);
        cleanup(&path_b);
    }

    /// Assert one encrypted envelope flows each way between the
    /// two sessions (the property glare used to break while
    /// `has_session` stayed true on both sides).
    fn assert_messages_flow_both_ways(
        session_a: &MessagingSession,
        session_b: &MessagingSession,
        conv: Uuid,
    ) {
        let bytes = session_a
            .send_text(conv, "alice to bob", &[0u8; 32])
            .unwrap();
        let plain = session_b.decrypt_for_peer("alice", &bytes).unwrap();
        let envelope: Envelope = serde_json::from_slice(&plain).unwrap();
        assert_eq!(envelope.message.unwrap().text_body(), Some("alice to bob"));
        let reply = Envelope::for_message(
            "bob".to_string(),
            Message::text(conv, "bob".to_string(), "bob to alice".to_string()),
        );
        let reply_bytes = session_b
            .encrypt_envelope_for_peer("alice", &reply)
            .unwrap();
        let plain = session_a.decrypt_for_peer("bob", &reply_bytes).unwrap();
        let envelope: Envelope = serde_json::from_slice(&plain).unwrap();
        assert_eq!(envelope.message.unwrap().text_body(), Some("bob to alice"));
    }

    #[test]
    fn simultaneous_initiate_glare_converges_on_first_peer_id() {
        let (store_a, path_a) = temp_store("glare-a");
        let (store_b, path_b) = temp_store("glare-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        // Both phones add each other / flush queued mail at once:
        // both initiate before either Initiate is delivered.
        // "alice" < "bob", so Alice's initiation must survive.
        let initiate_a = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let initiate_b = session_b
            .establish_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
            )
            .unwrap();
        // Bob's Initiate reaches Alice first: she refuses it (no
        // ratchet installed) and re-sends her own Initiate
        // verbatim instead of answering with a Respond.
        let resent = session_a
            .accept_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                &initiate_b,
            )
            .unwrap();
        assert!(matches!(resent, HandshakeFrame::Initiate(_)));
        assert_eq!(resent.payload(), initiate_a.payload());
        assert!(
            !session_a.has_session("bob"),
            "glare winner must not install the loser's ratchet"
        );
        // Alice's Initiate reaches Bob: he loses the tie-break,
        // abandons his pending handshake and answers normally.
        let respond = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &resent,
            )
            .unwrap();
        assert!(matches!(respond, HandshakeFrame::Respond(_)));
        assert!(session_b.has_session("alice"));
        session_a
            .complete_session("bob", &identity_b.signing_public(), &respond)
            .unwrap();
        assert!(session_a.has_session("bob"));
        // One session, agreed by both sides — not two competing
        // ratchets that encrypt and never decrypt.
        assert_eq!(
            session_a.session_handshake_hash("bob").unwrap(),
            session_b.session_handshake_hash("alice").unwrap()
        );
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        assert_messages_flow_both_ways(&session_a, &session_b, conv.id);
        // A duplicate delivery of Bob's refused Initiate after
        // convergence must not reinstall his ratchet and
        // re-diverge the session.
        assert!(
            session_a
                .accept_session(
                    "bob",
                    &identity_b.kem_public(),
                    &identity_b.signing_public(),
                    &initiate_b,
                )
                .is_err()
        );
        assert_messages_flow_both_ways(&session_a, &session_b, conv.id);
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn glare_refused_initiate_retransmission_resends_winning_initiate() {
        // The winning Initiate back-deposit/dial is lost, so
        // the loser retransmits its (refused) Initiate. That
        // retransmission must re-elicit the winning Initiate,
        // not Err as a replay — otherwise neither side ever
        // re-sends and first contact livelocks.
        let (store_a, path_a) = temp_store("glare-retransmit-a");
        let (store_b, path_b) = temp_store("glare-retransmit-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        let initiate_a = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let initiate_b = session_b
            .establish_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
            )
            .unwrap();
        let resent = session_a
            .accept_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                &initiate_b,
            )
            .unwrap();
        assert_eq!(resent.payload(), initiate_a.payload());
        // Winning Initiate lost in transit; Bob retransmits.
        let resent_again = session_a
            .accept_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                &initiate_b,
            )
            .expect("glare-refused retransmission must re-send the winning Initiate");
        assert_eq!(resent_again.payload(), initiate_a.payload());
        assert!(!session_a.has_session("bob"));
        // Convergence from the re-sent Initiate still works,
        // and only then is Bob's refused Initiate a replay.
        let respond = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &resent_again,
            )
            .unwrap();
        session_a
            .complete_session("bob", &identity_b.signing_public(), &respond)
            .unwrap();
        assert!(session_a.has_session("bob") && session_b.has_session("alice"));
        // Typed, not just `is_err`: a Transient/Invalid here
        // would mask a glare-bookkeeping regression and could
        // make the caller retry a frame that must be dropped.
        let err = session_a
            .accept_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                &initiate_b,
            )
            .unwrap_err();
        assert!(
            matches!(
                &err,
                crate::MessagingError::GlareConverged { peer_id } if peer_id == "bob"
            ),
            "refused Initiate after convergence must be typed GlareConverged, got: {err:?}"
        );
        assert_eq!(
            err.handshake_failure_class(),
            crate::HandshakeFailureClass::ReplayConverged
        );
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        assert_messages_flow_both_ways(&session_a, &session_b, conv.id);
        cleanup(&path_a);
        cleanup(&path_b);
    }

    /// urgent-rx: a stale pending initiation must not win
    /// glare forever — the Initiate that actually arrived
    /// is accepted (re-driven), and expire API drops stale
    /// pendings for app re-drive.
    #[test]
    fn stale_pending_handshake_expires_and_loses_glare() {
        assert!(!pending_handshake_stale(
            1_000,
            1_000 + PENDING_HANDSHAKE_TTL_MILLIS - 1
        ));
        assert!(pending_handshake_stale(
            1_000,
            1_000 + PENDING_HANDSHAKE_TTL_MILLIS
        ));
        let (store_a, path_a) = temp_store("glare-stale-a");
        let (store_b, path_b) = temp_store("glare-stale-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        // Alice (glare winner by id) initiated long ago; her
        // pending handshake is stale when Bob's Initiate lands.
        let _initiate_a = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        session_a
            .pending_handshakes
            .lock()
            .unwrap()
            .get_mut("bob")
            .unwrap()
            .created_millis = now_millis().saturating_sub(PENDING_HANDSHAKE_TTL_MILLIS + 1);
        let initiate_b = session_b
            .establish_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
            )
            .unwrap();
        let reply = session_a
            .accept_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                &initiate_b,
            )
            .unwrap();
        assert!(
            matches!(reply, HandshakeFrame::Respond(_)),
            "stale pending must yield: arrived Initiate accepted, not refused"
        );
        assert!(session_a.has_session("bob"));
        session_b
            .complete_session("alice", &identity_a.signing_public(), &reply)
            .unwrap();
        assert_eq!(
            session_a.session_handshake_hash("bob").unwrap(),
            session_b.session_handshake_hash("alice").unwrap()
        );
        // Expire API: a fresh pending survives, a backdated
        // one is dropped and reported for re-drive.
        let _again = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        assert_eq!(
            session_a.expire_stale_pending_handshakes(),
            [] as [String; 0]
        );
        session_a
            .pending_handshakes
            .lock()
            .unwrap()
            .get_mut("bob")
            .unwrap()
            .created_millis = now_millis().saturating_sub(PENDING_HANDSHAKE_TTL_MILLIS + 1);
        assert_eq!(
            session_a.expire_stale_pending_handshakes(),
            vec!["bob".to_string()]
        );
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn simultaneous_rekey_glare_converges_and_messages_continue() {
        let (store_a, path_a) = temp_store("glare-rekey-a");
        let (store_b, path_b) = temp_store("glare-rekey-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        // Both sides re-handshake at once (e.g. both restarted
        // with queued mail and heal the session simultaneously).
        let initiate_a = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let initiate_b = session_b
            .establish_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
            )
            .unwrap();
        // Deliver in the order that used to diverge: each side
        // receives the other's Initiate before any Respond.
        let resent = session_a
            .accept_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                &initiate_b,
            )
            .unwrap();
        assert_eq!(resent.payload(), initiate_a.payload());
        let respond = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &initiate_a,
            )
            .unwrap();
        session_a
            .complete_session("bob", &identity_b.signing_public(), &respond)
            .unwrap();
        assert_eq!(
            session_a.session_handshake_hash("bob").unwrap(),
            session_b.session_handshake_hash("alice").unwrap()
        );
        assert_messages_flow_both_ways(&session_a, &session_b, conv.id);
        cleanup(&path_a);
        cleanup(&path_b);
    }

    // urgent-rx-p13: typed handshake outcome. A deposit
    // re-ingest loop must be breakable by matching the
    // error variant / failure class, never by matching
    // the Display string.
    #[test]
    fn urgent_rx_p13_most_recent_initiate_retransmission_returns_cached_respond() {
        let (store_a, path_a) = temp_store("p13-retransmit-a");
        let (store_b, path_b) = temp_store("p13-retransmit-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        let frame1 = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let respond = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1,
            )
            .unwrap();
        let resent = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1,
            )
            .expect("most-recent retransmission gets the cached Respond, not an error");
        assert!(matches!(resent, HandshakeFrame::Respond(_)));
        assert_eq!(resent.payload(), respond.payload());
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn urgent_rx_p13_older_replayed_initiate_is_typed_replayed_initiate() {
        let (store_a, path_a) = temp_store("p13-replay-a");
        let (store_b, path_b) = temp_store("p13-replay-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        let frame1_old = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let respond_old = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1_old,
            )
            .unwrap();
        session_a
            .complete_session("bob", &identity_b.signing_public(), &respond_old)
            .unwrap();
        // A fresh handshake supersedes; the old Initiate is
        // now an older replay, not the most recent one.
        handshake_pair(&session_a, &identity_a, &session_b, &identity_b);
        let err = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1_old,
            )
            .unwrap_err();
        assert!(
            matches!(
                &err,
                crate::MessagingError::ReplayedInitiate { peer_id } if peer_id == "alice"
            ),
            "older replay must be typed ReplayedInitiate, got: {err:?}"
        );
        assert_eq!(
            err.handshake_failure_class(),
            crate::HandshakeFailureClass::ReplayConverged
        );
        assert!(session_b.has_session("alice"));
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn urgent_rx_p13_glare_refused_after_convergence_is_typed_glare_converged() {
        let (store_a, path_a) = temp_store("p13-glare-a");
        let (store_b, path_b) = temp_store("p13-glare-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        // "alice" < "bob": Alice's initiation survives glare.
        let initiate_a = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let initiate_b = session_b
            .establish_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
            )
            .unwrap();
        let resent = session_a
            .accept_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                &initiate_b,
            )
            .unwrap();
        assert_eq!(resent.payload(), initiate_a.payload());
        let respond = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &resent,
            )
            .unwrap();
        session_a
            .complete_session("bob", &identity_b.signing_public(), &respond)
            .unwrap();
        assert!(session_a.has_session("bob") && session_b.has_session("alice"));
        // Converged: Bob's refused Initiate re-delivered is
        // typed GlareConverged, distinct from an accepted
        // replay, and must not reinstall his ratchet.
        let err = session_a
            .accept_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                &initiate_b,
            )
            .unwrap_err();
        assert!(
            matches!(
                &err,
                crate::MessagingError::GlareConverged { peer_id } if peer_id == "bob"
            ),
            "glare-refused after convergence must be typed GlareConverged, got: {err:?}"
        );
        assert_eq!(
            err.handshake_failure_class(),
            crate::HandshakeFailureClass::ReplayConverged
        );
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        assert_messages_flow_both_ways(&session_a, &session_b, conv.id);
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn urgent_rx_p13_prekey_trailer_without_store_is_transient() {
        use crate::prekeys::{PrekeyStore, encapsulate_to_bundle};
        let (store_a, path_a) = temp_store("p13-prekey-nostore-a");
        let (store_b, path_b) = temp_store("p13-prekey-nostore-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        let now = now_millis();
        let mut prekeys = PrekeyStore::new(&identity_b, now);
        let bundle = prekeys.bundle(&identity_b, now, 3).unwrap();
        let prekey = encapsulate_to_bundle(&bundle, now, Some(&identity_b.fingerprint())).unwrap();
        let frame1 = session_a
            .establish_session_with_prekey(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                Some(prekey),
            )
            .unwrap();
        // No store installed on Bob yet (e.g. deposit ingested
        // before startup finished installing it): transient,
        // the same frame must succeed once the store lands.
        let err = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1,
            )
            .unwrap_err();
        assert!(
            matches!(&err, crate::MessagingError::Transient(_)),
            "prekey trailer with no store must be typed Transient, got: {err:?}"
        );
        assert_eq!(
            err.handshake_failure_class(),
            crate::HandshakeFailureClass::Transient
        );
        assert!(!session_b.has_session("alice"));
        session_b
            .set_prekey_store(prekeys, Arc::new(|_: &[u8]| {}))
            .expect("installing the prekey store must succeed");
        let respond = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1,
            )
            .expect("same Initiate accepts once the prekey store is installed");
        assert!(matches!(respond, HandshakeFrame::Respond(_)));
        assert!(session_b.has_session("alice"));
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn urgent_rx_p13_prekey_trial_decap_unknown_prekey_is_transient() {
        use crate::prekeys::{PrekeyStore, encapsulate_to_bundle};
        let (store_a, path_a) = temp_store("p13-prekey-unknown-a");
        let (store_b, path_b) = temp_store("p13-prekey-unknown-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        let now = now_millis();
        let mut prekeys = PrekeyStore::new(&identity_b, now);
        let bundle = prekeys.bundle(&identity_b, now, 3).unwrap();
        session_b
            .set_prekey_store(prekeys, Arc::new(|_: &[u8]| {}))
            .expect("installing the prekey store must succeed");
        // Two distinct Initiates encapsulating to the same
        // one-time prekey: the first accept consumes it, the
        // second trial-decapsulates against a missing secret.
        let first_encapsulation =
            encapsulate_to_bundle(&bundle, now, Some(&identity_b.fingerprint())).unwrap();
        let frame1 = session_a
            .establish_session_with_prekey(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                Some(first_encapsulation),
            )
            .unwrap();
        session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame1,
            )
            .unwrap();
        let second_encapsulation =
            encapsulate_to_bundle(&bundle, now, Some(&identity_b.fingerprint())).unwrap();
        let frame2 = session_a
            .establish_session_with_prekey(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                Some(second_encapsulation),
            )
            .unwrap();
        let err = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &frame2,
            )
            .unwrap_err();
        assert!(
            matches!(&err, crate::MessagingError::Transient(_)),
            "trial-decap against a missing prekey must be typed Transient, got: {err:?}"
        );
        assert_eq!(
            err.handshake_failure_class(),
            crate::HandshakeFailureClass::Transient
        );
        assert!(session_b.has_session("alice"));
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn urgent_rx_p13_forged_initiate_is_permanent_invalid() {
        let (store_a, path_a) = temp_store("p13-forged-a");
        let (store_b, path_b) = temp_store("p13-forged-b");
        let (_session_a, identity_a, session_b, _identity_b) = two_sessions(&store_a, &store_b);
        let forged = HandshakeFrame::Initiate(vec![7u8; 512]);
        let err = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &forged,
            )
            .unwrap_err();
        assert_eq!(
            err.handshake_failure_class(),
            crate::HandshakeFailureClass::PermanentInvalid,
            "forged Initiate must classify permanent-invalid, got: {err:?}"
        );
        assert!(!session_b.has_session("alice"));
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn forged_initiate_does_not_drop_pending_handshake_in_glare() {
        let (store_a, path_a) = temp_store("glare-forged-a");
        let (store_b, path_b) = temp_store("glare-forged-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        // Bob (the tie-break loser against "alice") has a
        // handshake in flight; a forged Initiate claiming to be
        // Alice's must fail authentication without dropping it.
        let _initiate_b = session_b
            .establish_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
            )
            .unwrap();
        let forged = HandshakeFrame::Initiate(vec![7u8; 512]);
        assert!(
            session_b
                .accept_session(
                    "alice",
                    &identity_a.kem_public(),
                    &identity_a.signing_public(),
                    &forged,
                )
                .is_err()
        );
        assert!(!session_b.has_session("alice"));
        // The genuine glare still resolves: Alice initiates, Bob
        // abandons his pending handshake and answers, Alice
        // completes, and messages flow both ways.
        let initiate_a = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let respond = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &initiate_a,
            )
            .unwrap();
        session_a
            .complete_session("bob", &identity_b.signing_public(), &respond)
            .unwrap();
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        assert_messages_flow_both_ways(&session_a, &session_b, conv.id);
        cleanup(&path_a);
        cleanup(&path_b);
    }

    /// extra8: one Initiate payload must not elicit a reply
    /// per replayed copy forever (outbound dial/relay/
    /// back-deposit amplification), and an exact duplicate
    /// Respond must not error into a fresh handshake that
    /// churns the working ratchet.
    #[test]
    #[allow(clippy::too_many_lines)] // one end-to-end replay scenario
    fn extra8_replayed_initiate_elicitation_is_bounded_and_duplicate_respond_idempotent() {
        // Pure bound: burst free, then one per cooldown.
        assert!(reply_elicitation_allowed(0, 1_000, 1_000));
        assert!(reply_elicitation_allowed(
            MAX_REPLY_ELICITATIONS_BURST - 1,
            1_000,
            1_000
        ));
        assert!(!reply_elicitation_allowed(
            MAX_REPLY_ELICITATIONS_BURST,
            1_000,
            1_000 + REPLY_ELICITATION_COOLDOWN_MILLIS - 1
        ));
        assert!(reply_elicitation_allowed(
            MAX_REPLY_ELICITATIONS_BURST,
            1_000,
            1_000 + REPLY_ELICITATION_COOLDOWN_MILLIS
        ));

        let (store_a, path_a) = temp_store("extra8-replay-a");
        let (store_b, path_b) = temp_store("extra8-replay-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        let initiate = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let respond = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &initiate,
            )
            .unwrap();
        // Honest duplicate delivery (direct + relay copies)
        // still gets the cached Respond inside the burst.
        for _ in 1..MAX_REPLY_ELICITATIONS_BURST {
            let again = session_b
                .accept_session(
                    "alice",
                    &identity_a.kem_public(),
                    &identity_a.signing_public(),
                    &initiate,
                )
                .unwrap();
            assert_eq!(again.payload(), respond.payload());
        }
        // Past the burst a replay elicits nothing: typed
        // Transient so deposit ingest retries after backoff
        // instead of consuming the frame as converged.
        let err = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &initiate,
            )
            .unwrap_err();
        assert!(
            matches!(&err, crate::MessagingError::Transient(_)),
            "suppressed re-elicitation must be Transient, got: {err:?}"
        );
        assert_eq!(
            err.handshake_failure_class(),
            crate::HandshakeFailureClass::Transient
        );
        // After the cooldown the same retransmission (the
        // Respond really was lost) elicits it again, once.
        session_b
            .reply_elicitations
            .lock()
            .unwrap()
            .get_mut("alice")
            .unwrap()
            .2 = now_millis().saturating_sub(REPLY_ELICITATION_COOLDOWN_MILLIS + 1);
        let again = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &initiate,
            )
            .unwrap();
        assert_eq!(again.payload(), respond.payload());
        assert!(
            session_b
                .accept_session(
                    "alice",
                    &identity_a.kem_public(),
                    &identity_a.signing_public(),
                    &initiate,
                )
                .is_err()
        );

        session_a
            .complete_session("bob", &identity_b.signing_public(), &respond)
            .unwrap();
        let hash = session_a.session_handshake_hash("bob").unwrap();
        // Exact duplicate Respond: idempotent, session and
        // ratchet untouched (no fresh-handshake churn).
        session_a
            .complete_session("bob", &identity_b.signing_public(), &respond)
            .expect("duplicate of the completed Respond must be idempotent");
        assert_eq!(session_a.session_handshake_hash("bob").unwrap(), hash);
        let conv = session_a.create_direct_conversation("bob", "chat").unwrap();
        assert_messages_flow_both_ways(&session_a, &session_b, conv.id);
        // With a newer handshake pending, the old Respond is
        // not absorbed: it errors and the pending survives to
        // complete from the genuine new Respond.
        let initiate2 = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        assert!(
            session_a
                .complete_session("bob", &identity_b.signing_public(), &respond)
                .is_err()
        );
        let respond2 = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &initiate2,
            )
            .unwrap();
        session_a
            .complete_session("bob", &identity_b.signing_public(), &respond2)
            .unwrap();
        assert_messages_flow_both_ways(&session_a, &session_b, conv.id);
        cleanup(&path_a);
        cleanup(&path_b);
    }

    /// extra8: a captured glare-refused Initiate must not
    /// buy a full re-authentication + winning-Initiate
    /// re-send per copy once its burst is spent.
    #[test]
    fn extra8_glare_refused_replay_elicitation_is_bounded() {
        let (store_a, path_a) = temp_store("extra8-glare-a");
        let (store_b, path_b) = temp_store("extra8-glare-b");
        let (session_a, identity_a, session_b, identity_b) = two_sessions(&store_a, &store_b);
        let initiate_a = session_a
            .establish_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
            )
            .unwrap();
        let initiate_b = session_b
            .establish_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
            )
            .unwrap();
        for _ in 0..MAX_REPLY_ELICITATIONS_BURST {
            let resent = session_a
                .accept_session(
                    "bob",
                    &identity_b.kem_public(),
                    &identity_b.signing_public(),
                    &initiate_b,
                )
                .unwrap();
            assert_eq!(resent.payload(), initiate_a.payload());
        }
        let err = session_a
            .accept_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                &initiate_b,
            )
            .unwrap_err();
        assert!(
            matches!(&err, crate::MessagingError::Transient(_)),
            "suppressed glare re-elicitation must be Transient, got: {err:?}"
        );
        assert!(!session_a.has_session("bob"));
        // Cooldown elapsed: the loser retransmitting because
        // the winning Initiate was lost re-elicits it, and
        // convergence still works from there.
        session_a
            .reply_elicitations
            .lock()
            .unwrap()
            .get_mut("bob")
            .unwrap()
            .2 = now_millis().saturating_sub(REPLY_ELICITATION_COOLDOWN_MILLIS + 1);
        let resent = session_a
            .accept_session(
                "bob",
                &identity_b.kem_public(),
                &identity_b.signing_public(),
                &initiate_b,
            )
            .unwrap();
        let respond = session_b
            .accept_session(
                "alice",
                &identity_a.kem_public(),
                &identity_a.signing_public(),
                &resent,
            )
            .unwrap();
        session_a
            .complete_session("bob", &identity_b.signing_public(), &respond)
            .unwrap();
        assert!(session_a.has_session("bob") && session_b.has_session("alice"));
        cleanup(&path_a);
        cleanup(&path_b);
    }
}
