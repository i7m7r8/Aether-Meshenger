//! `SFrame`-style end-to-end media encryption for group
//! calls, and for 1:1 calls via
//! [`derive_direct_call_secret`] (post-quantum media
//! confidentiality over the classical DTLS-SRTP layer).
//!
//! Relay-tree forwarding (see `relay_tree`) spreads the SFU
//! job over the participants: every hop is DTLS-SRTP, but a
//! forwarding neighbour used to receive each stream's codec
//! payload in the clear and could rewrite the source tag.
//! This layer seals the codec payload once, at the sender,
//! and opens it only at the final receiver. Forwarders copy
//! ciphertext they cannot read or re-attribute: the header,
//! call id, epoch, counter, claimed source and media kind
//! are all bound into the AEAD associated data, so a relay
//! that swaps the source tag, splices a packet into another
//! call/kind, or replays it fails authentication (or the
//! replay window) at every honest receiver.
//!
//! # Design (RFC 9605 shape, Aether suite)
//!
//! The header follows the `SFrame` idea — a small clear header
//! carrying key epoch + per-sender counter, ciphertext, tag —
//! but this is not wire-compatible with RFC 9605: the suite
//! is ChaCha20-Poly1305 with BLAKE3 key derivation, chosen
//! because both are already in the tree (no new dependency,
//! no AES-GCM implementation to audit). The wire form is
//!
//! ```text
//! magic(2) = A5 F1 || epoch u32 BE || counter u64 BE
//!          || ChaCha20-Poly1305 ciphertext || tag(16)
//! ```
//!
//! Keys are per sender and per epoch, derived from the call
//! secret the host distributes to the roster over each
//! member's ratchet-sealed channel (never in the signed
//! invite, which roster gossip forwards and equivocation
//! proofs export):
//!
//! ```text
//! sender_key = BLAKE3-derive("aether sframe sender key v1",
//!     secret || call_id || epoch || sender_id)
//! sender_salt = BLAKE3-derive("aether sframe sender salt v1",
//!     secret || call_id || epoch || sender_id)[..12]
//! nonce = sender_salt XOR counter (in the last 8 bytes)
//! AAD   = header || call_id || source_id || kind byte
//! ```
//!
//! The counter is monotonic per sender across audio and
//! video, so a `(key, nonce)` pair is never reused inside an
//! epoch; sealing refuses past [`MAX_FRAMES_PER_EPOCH`] and
//! the host must rotate. Rotation keeps the previous epoch
//! openable (packets already in flight across the tree)
//! until the next rotation drops it — a member removed at
//! epoch N+1 cannot read epoch N+1 media, and epoch N media
//! stops being accepted one rotation later.
//!
//! # Honest limits
//!
//! - Every roster member holds the call secret, so a member
//!   can derive another member's sender key and forge their
//!   stream. This matches `SFrame`/MLS sender-key semantics:
//!   it authenticates *membership and origin against
//!   non-members and relays*, not individual authorship
//!   against a malicious participant. The optional
//!   authorship layer below ([`SframeContext::set_authorship_signer`]
//!   / [`SframeContext::pin_authorship_key`]) closes that
//!   with a per-frame Ed25519 signature (64 bytes) verified
//!   against a pinned per-sender key: a member who forges
//!   another's stream then fails verification at every
//!   receiver that pinned the real author's key, and with
//!   [`SframeContext::set_authorship_required`] an unpinned
//!   author is refused outright. Ed25519 only, deliberately:
//!   the hybrid ML-DSA-65 half is a 3309-byte signature and
//!   cannot ride a media packet, so authorship here is
//!   classical-strength while confidentiality/membership
//!   keep the shared-secret properties above. Signing must
//!   only be enabled once receivers have pinned the key —
//!   a signed payload opened by a receiver with no pin (and
//!   no requirement) fails AEAD, it does not silently
//!   downgrade. See `docs/audit/sframe-authorship.md` for
//!   the option audit (checkpoint/TESLA/BLS/pairwise MAC)
//!   and `docs/audit/pq-group-call-media.md` for the
//!   epoch-level hybrid-attestation evaluation: the
//!   authorship-key announcement is already hybrid-signed
//!   per call, and a hybrid-signed frame-hash checkpoint
//!   would add after-the-fact detection, not prevention —
//!   forged media is heard before any checkpoint lands.
//! - A relay participant is still a participant: with the
//!   secret it *can* decrypt what it forwards, exactly as it
//!   could decode its own copy. What it cannot do is make
//!   other receivers accept altered/re-attributed media, and
//!   a future non-participant relay (or a recorded leg)
//!   sees only ciphertext.
//! - Packet sizes and timing stay visible to relays, as in
//!   `SFrame`. Padding is the cover-traffic layer's job.
//! - Counter uniqueness is per context: recreating a
//!   context for the same `(call, epoch, secret, sender)`
//!   restarts the counter and would reuse `(key, nonce)`
//!   pairs. The pipeline guards re-arming (same key is a
//!   no-op, never a reset); a sender that rejoins must do
//!   so under a rotated epoch, which the host distributes
//!   on join, and only one device per identity may seal
//!   under one source id at a time.

use std::collections::BTreeMap;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::{Zeroize, Zeroizing};

/// Magic prefix of a sealed `SFrame` payload. Inside the
/// relay source tag this distinguishes sealed codec bytes
/// from a legacy plaintext payload, which an armed receiver
/// must reject rather than decode (downgrade protection).
pub const SFRAME_MAGIC: [u8; 2] = [0xA5, 0xF1];
/// Header length: magic(2) + epoch(4) + counter(8).
pub const SFRAME_HEADER_LEN: usize = 14;
/// Poly1305 tag length appended to every sealed payload.
pub const SFRAME_TAG_LEN: usize = 16;
/// Total per-packet overhead over the codec payload.
pub const SFRAME_OVERHEAD: usize = SFRAME_HEADER_LEN + SFRAME_TAG_LEN;
/// Ed25519 authorship signature appended to a sealed
/// payload when authorship signing is armed.
pub const SFRAME_AUTHORSHIP_SIG_LEN: usize = 64;
/// Per-packet overhead with authorship signing armed.
pub const SFRAME_SIGNED_OVERHEAD: usize = SFRAME_OVERHEAD + SFRAME_AUTHORSHIP_SIG_LEN;
/// Sealing refuses past this many frames in one epoch; the
/// host rotates the call secret instead. At a combined
/// 500 packets/s this is still ~99 days, so in practice
/// rotation is driven by join/leave, never by this bound —
/// it exists so counter/nonce reuse is impossible by
/// construction, not by hoping calls stay short.
pub const MAX_FRAMES_PER_EPOCH: u64 = 1 << 32;
/// Replay window per (sender, epoch): frames this far
/// behind the highest accepted counter may still arrive
/// out of order (tree hops reorder); older or repeated
/// counters are rejected.
pub const SFRAME_REPLAY_WINDOW: u64 = 128;
/// Largest codec payload one sealed packet may carry.
/// Local payloads are one Opus frame or one MTU-sized VP8
/// fragment (~1.2 KiB) and the transport drops RTP payloads
/// over 16 KiB, so this bounds every allocation `seal` /
/// `open` makes from caller or network input without
/// refusing a frame the pipeline can actually produce.
pub const MAX_SFRAME_PLAINTEXT_BYTES: usize = 16 * 1024;
/// Largest sealed payload `open` will process (plaintext
/// bound plus header, tag and authorship signature).
pub const MAX_SFRAME_SEALED_BYTES: usize = MAX_SFRAME_PLAINTEXT_BYTES + SFRAME_SIGNED_OVERHEAD;
/// Longest source id bound into keys/AAD/signatures: the
/// relay source tag carries at most 255 bytes, so a longer
/// id can never be attributed on the wire anyway.
pub const MAX_SFRAME_SOURCE_ID_BYTES: usize = 255;
/// Previous-epoch packets accepted per sender after a
/// rotation, for media still crossing the tree. Bounded so
/// a member removed at rotation cannot keep injecting
/// old-epoch media indefinitely: at a combined ~350
/// packets/s this is still ~12 s of in-flight grace, and a
/// sender whose rotation frame is delayed longer than
/// that fails closed until it rotates instead of sealing
/// under a secret a removed member may hold forever.
pub const MAX_PREVIOUS_EPOCH_PACKETS: u64 = 4096;

const AUTHORSHIP_CONTEXT: &[u8] = b"aether sframe authorship v1";
const KEY_CONTEXT: &str = "aether sframe sender key v1";
const SALT_CONTEXT: &str = "aether sframe sender salt v1";
const DIRECT_CALL_SECRET_CONTEXT: &str = "aether direct call media secret v1";

/// Derive the per-call `SFrame` secret for a 1:1 call from
/// the pairwise session secret (the hybrid-handshake hash,
/// itself bound to the ML-KEM-768 + `X25519` shared secret —
/// see `aether-crypto` `noise.rs`).
///
/// Why this layer exists: 1:1 media otherwise rides only
/// DTLS-SRTP, whose key exchange is classical ECDHE. The
/// DTLS fingerprint is bound into hybrid-signed signalling,
/// so an active quantum attacker cannot substitute it, but
/// a recorded DTLS handshake is harvest-now-decrypt-later
/// material. Sealing codec payloads under this secret
/// (epoch 1, per-sender keys as usual) keeps media
/// confidentiality post-quantum even if the DTLS layer is
/// later broken; DTLS-SRTP stays as the transport layer.
///
/// Both sides derive the identical secret from the shared
/// session secret, the signalling call id and the two peer
/// ids (sorted, so caller/callee agree without a role
/// flag); nothing secret travels on the wire. `None` for
/// unusable input (short/all-zero session secret, nil call
/// id, empty/oversized/NUL-bearing or identical peer ids):
/// the caller must then leave the call on plain DTLS-SRTP
/// and say so, never seal under a guessed secret.
#[must_use]
pub fn derive_direct_call_secret(
    session_secret: &[u8],
    call_id: [u8; 16],
    local_id: &str,
    peer_id: &str,
) -> Option<Zeroizing<[u8; 32]>> {
    if session_secret.len() < 32
        || session_secret.iter().all(|byte| *byte == 0)
        || call_id == [0_u8; 16]
        || !valid_source_id(local_id)
        || !valid_source_id(peer_id)
        || local_id == peer_id
    {
        return None;
    }
    let (first, second) = if local_id < peer_id {
        (local_id, peer_id)
    } else {
        (peer_id, local_id)
    };
    let mut hasher = blake3::Hasher::new_derive_key(DIRECT_CALL_SECRET_CONTEXT);
    for field in [
        session_secret,
        call_id.as_slice(),
        first.as_bytes(),
        second.as_bytes(),
    ] {
        hasher.update(&u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(field);
    }
    let mut hash = hasher.finalize();
    let secret = Zeroizing::new(*hash.as_bytes());
    hasher.zeroize();
    hash.zeroize();
    // A derived all-zero secret would be refused by `seal`;
    // report it as unusable here instead of arming a
    // context that can never seal.
    (*secret != [0_u8; 32]).then_some(secret)
}

/// Why a sealed payload was refused. Every variant means
/// "drop the packet, decode nothing, forward nothing new" —
/// forwarding already happened on the sealed bytes, which
/// is safe: downstream receivers apply the same checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SframeError {
    /// Not a sealed payload (legacy plaintext / truncated).
    Malformed,
    /// Epoch is neither current nor the retained previous.
    UnknownEpoch,
    /// AEAD verification failed: tampered, re-attributed,
    /// spliced from another call/kind, or wrong secret.
    AuthenticationFailed,
    /// Counter already accepted, or too far behind.
    Replay,
    /// Sender counter exhausted for this epoch; rotate.
    RekeyRequired,
    /// Authorship signature missing, malformed or invalid
    /// for the pinned author key: a member forged (or
    /// altered) another participant's stream.
    AuthorshipFailed,
    /// Authorship is required for this call but no key is
    /// pinned for the claimed author, so authorship cannot
    /// be established at all. Refused, never downgraded to
    /// membership-only authentication.
    UnknownAuthor,
    /// Local input that must never seal/open: empty or
    /// oversized payload, empty/oversized/NUL-bearing
    /// source id, epoch 0, nil call id, or an all-zero
    /// secret/signer seed (an uninitialised buffer, whose
    /// derived keys anyone could compute).
    InvalidInput,
}

impl std::fmt::Display for SframeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::Malformed => "not a sealed SFrame payload",
            Self::UnknownEpoch => "SFrame epoch is not current or previous",
            Self::AuthenticationFailed => "SFrame authentication failed",
            Self::Replay => "SFrame counter replayed or too old",
            Self::RekeyRequired => "SFrame epoch exhausted; rotate the call secret",
            Self::AuthorshipFailed => "SFrame authorship signature failed",
            Self::UnknownAuthor => "SFrame author key not pinned",
            Self::InvalidInput => "invalid SFrame input",
        };
        f.write_str(text)
    }
}

impl std::error::Error for SframeError {}

/// One epoch's call secret. Zeroized on drop/rotation.
struct EpochSecret {
    epoch: u32,
    secret: Zeroizing<[u8; 32]>,
}

impl Drop for EpochSecret {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// Per-(sender, epoch) receive replay state: a fixed
/// 128-bit window bitmap, so per-source state is constant
/// size and marking is O(1) however the counters jump.
#[derive(Default)]
struct ReplayState {
    highest: Option<u64>,
    /// Bit `d` set = counter `highest - d` already accepted.
    seen: u128,
    /// Packets accepted under this state since its epoch
    /// became the retained previous epoch (grace budget).
    previous_accepted: u64,
}

impl ReplayState {
    /// Whether `counter` may be accepted; marks it only
    /// when the caller confirms authentication succeeded
    /// (a tampered copy must not burn the genuine counter).
    fn check(&self, counter: u64) -> Result<(), SframeError> {
        if counter == 0 || counter > MAX_FRAMES_PER_EPOCH {
            return Err(SframeError::Malformed);
        }
        if let Some(highest) = self.highest
            && counter <= highest
        {
            let behind = highest - counter;
            if behind >= SFRAME_REPLAY_WINDOW || (self.seen >> behind) & 1 == 1 {
                return Err(SframeError::Replay);
            }
        }
        Ok(())
    }

    fn mark(&mut self, counter: u64) {
        match self.highest {
            None => {
                self.highest = Some(counter);
                self.seen = 1;
            }
            Some(highest) if counter > highest => {
                let shift = counter - highest;
                self.seen = if shift >= SFRAME_REPLAY_WINDOW {
                    1
                } else {
                    // shift < 128 here, so the cast cannot wrap.
                    #[expect(clippy::cast_possible_truncation)]
                    let shifted = self.seen << (shift as u32);
                    shifted | 1
                };
                self.highest = Some(counter);
            }
            Some(highest) => {
                // `check` already refused counters at or
                // beyond the window edge.
                #[expect(clippy::cast_possible_truncation)]
                let behind = (highest - counter) as u32;
                self.seen |= 1_u128 << behind;
            }
        }
    }
}

/// A source id that can be bound into keys, AAD and
/// authorship signatures unambiguously: non-empty, within
/// the relay tag's length, and NUL-free (the authorship
/// encoding is NUL-delimited, so a NUL-bearing id could
/// alias another `(source, kind, sealed)` split).
fn valid_source_id(source_id: &str) -> bool {
    !source_id.is_empty()
        && source_id.len() <= MAX_SFRAME_SOURCE_ID_BYTES
        && !source_id.as_bytes().contains(&0)
}

/// Authorship configuration the app hands the pipeline:
/// the local signing secret (per-call ephemeral key whose
/// public half the roster pinned, or the identity Ed25519
/// secret), the pinned author keys by participant id, and
/// whether unpinned authors are refused. Applied to a
/// context with [`SframeAuthorshipConfig::apply`]; the
/// pipeline also stores it so a context armed later (host
/// secret arriving after the call starts) picks it up.
pub struct SframeAuthorshipConfig {
    /// Local Ed25519 signing secret, when we sign.
    pub signer_secret: Option<Zeroizing<[u8; 32]>>,
    /// Pinned author verifying keys by participant id.
    pub verifiers: Vec<(String, [u8; 32])>,
    /// Refuse authors with no pinned key.
    pub require: bool,
}

impl Drop for SframeAuthorshipConfig {
    fn drop(&mut self) {
        if let Some(secret) = &mut self.signer_secret {
            secret.zeroize();
        }
    }
}

impl SframeAuthorshipConfig {
    /// Install this configuration on `context`.
    ///
    /// # Errors
    ///
    /// [`SframeError::AuthorshipFailed`] when a pinned key
    /// is not a valid Ed25519 verifying key; nothing is
    /// installed in that case (validate-then-apply, so a
    /// bad roster key cannot half-arm authorship).
    pub fn apply(&self, context: &mut SframeContext) -> Result<(), SframeError> {
        if self
            .signer_secret
            .as_ref()
            .is_some_and(|secret| **secret == [0_u8; 32])
        {
            return Err(SframeError::InvalidInput);
        }
        let mut parsed = Vec::with_capacity(self.verifiers.len());
        for (source_id, key) in &self.verifiers {
            if !valid_source_id(source_id) || parsed.iter().any(|(seen, _)| seen == source_id) {
                // A duplicate pin must not silently win over
                // the first: which key authorship checks
                // against is a roster decision, not a
                // last-write accident.
                return Err(SframeError::InvalidInput);
            }
            let verifying =
                VerifyingKey::from_bytes(key).map_err(|_| SframeError::AuthorshipFailed)?;
            if verifying.is_weak() {
                return Err(SframeError::AuthorshipFailed);
            }
            parsed.push((source_id.clone(), verifying));
        }
        // Replace, never accumulate: a re-applied config is
        // the current roster's pins, so a departed author's
        // verifier (and a cleared signer) must not linger.
        context.authorship_signer = self
            .signer_secret
            .as_ref()
            .map(|secret| SigningKey::from_bytes(secret));
        context.authorship_verifiers = parsed.into_iter().collect();
        context.authorship_required = self.require;
        if self.require {
            let pinned: std::collections::BTreeSet<&str> = context
                .authorship_verifiers
                .keys()
                .map(String::as_str)
                .collect();
            context
                .replay
                .retain(|(source, _), _| pinned.contains(source.as_str()));
        }
        Ok(())
    }
}

/// Sealing/opening context for one group call.
///
/// One context per pipeline: it seals the local sender's
/// payloads and opens every other participant's. Relay
/// forwarding never touches this type — forwarders copy the
/// sealed bytes inside the source tag untouched.
pub struct SframeContext {
    call_id: [u8; 16],
    current: EpochSecret,
    previous: Option<EpochSecret>,
    /// Local sender counter in the current epoch. Starts
    /// at 1; 0 is never a valid counter on the wire.
    send_counter: u64,
    replay: BTreeMap<(String, u32), ReplayState>,
    /// Local authorship signing key, when armed.
    authorship_signer: Option<SigningKey>,
    /// Pinned author verifying keys by participant id.
    /// A payload from a pinned author must carry a valid
    /// trailing signature; there is no unsigned fallback
    /// for a pinned author.
    authorship_verifiers: BTreeMap<String, VerifyingKey>,
    /// Refuse authors with no pinned key.
    authorship_required: bool,
}

impl SframeContext {
    /// Arm a context for `call_id` at `epoch` with the
    /// host-distributed call `secret`.
    #[must_use]
    pub fn new(call_id: [u8; 16], epoch: u32, secret: Zeroizing<[u8; 32]>) -> Self {
        Self {
            call_id,
            current: EpochSecret { epoch, secret },
            previous: None,
            send_counter: 0,
            replay: BTreeMap::new(),
            authorship_signer: None,
            authorship_verifiers: BTreeMap::new(),
            authorship_required: false,
        }
    }

    /// Arm per-frame authorship signing with the local
    /// Ed25519 secret. Every sealed payload then carries a
    /// trailing 64-byte signature over the sealed bytes,
    /// bound to this call, the claimed source and the media
    /// kind. Only enable once receivers have pinned the
    /// matching public key (see module docs).
    ///
    /// # Errors
    ///
    /// [`SframeError::InvalidInput`] for an all-zero seed
    /// (a known keypair anyone could sign with); the
    /// previous signer, if any, stays armed.
    #[expect(clippy::needless_pass_by_value)]
    pub fn set_authorship_signer(
        &mut self,
        secret: Zeroizing<[u8; 32]>,
    ) -> Result<(), SframeError> {
        if *secret == [0_u8; 32] {
            return Err(SframeError::InvalidInput);
        }
        self.authorship_signer = Some(SigningKey::from_bytes(&secret));
        Ok(())
    }

    /// Whether local authorship signing is armed.
    #[must_use]
    pub fn authorship_signing(&self) -> bool {
        self.authorship_signer.is_some()
    }

    /// Pin `source_id`'s authorship verifying key. From
    /// then on their payloads must carry a valid signature
    /// under this key — an unsigned or wrongly signed
    /// payload claiming to be them is refused even though
    /// any member could have sealed it.
    ///
    /// # Errors
    ///
    /// [`SframeError::AuthorshipFailed`] when `key` is not
    /// a valid Ed25519 verifying key or conflicts with the
    /// key already pinned for `source_id`;
    /// [`SframeError::InvalidInput`] for an unusable
    /// `source_id`.
    pub fn pin_authorship_key(
        &mut self,
        source_id: &str,
        key: [u8; 32],
    ) -> Result<(), SframeError> {
        if !valid_source_id(source_id) {
            return Err(SframeError::InvalidInput);
        }
        let verifying =
            VerifyingKey::from_bytes(&key).map_err(|_| SframeError::AuthorshipFailed)?;
        if verifying.is_weak() {
            return Err(SframeError::AuthorshipFailed);
        }
        if let Some(existing) = self.authorship_verifiers.get(source_id) {
            // First pin wins: a conflicting re-pin is how a
            // member would substitute their key for the real
            // author's. The same key again is a harmless
            // re-announcement.
            return if existing.to_bytes() == key {
                Ok(())
            } else {
                Err(SframeError::AuthorshipFailed)
            };
        }
        self.authorship_verifiers
            .insert(source_id.to_string(), verifying);
        Ok(())
    }

    /// Whether an authorship key is pinned for `source_id`.
    #[must_use]
    pub fn authorship_pinned(&self, source_id: &str) -> bool {
        self.authorship_verifiers.contains_key(source_id)
    }

    /// Require pinned authorship for every author: payloads
    /// from unpinned authors are refused
    /// ([`SframeError::UnknownAuthor`]) instead of falling
    /// back to membership-only authentication.
    pub fn set_authorship_required(&mut self, required: bool) {
        self.authorship_required = required;
    }

    /// Whether pinned authorship is required for all authors.
    #[must_use]
    pub fn authorship_required(&self) -> bool {
        self.authorship_required
    }

    /// Bytes the authorship signature covers: domain tag,
    /// call id, claimed source, media kind and the whole
    /// sealed payload (header + ciphertext + AEAD tag), so
    /// a signature cannot be spliced onto another packet,
    /// author, kind or call.
    fn authorship_bytes(&self, source_id: &str, kind: u8, sealed: &[u8]) -> Vec<u8> {
        let mut bytes =
            Vec::with_capacity(AUTHORSHIP_CONTEXT.len() + 16 + source_id.len() + 1 + sealed.len());
        bytes.extend_from_slice(AUTHORSHIP_CONTEXT);
        bytes.push(0);
        bytes.extend_from_slice(&self.call_id);
        bytes.extend_from_slice(source_id.as_bytes());
        bytes.push(0);
        bytes.push(kind);
        bytes.extend_from_slice(sealed);
        bytes
    }

    /// Current epoch.
    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.current.epoch
    }

    /// Call this context is armed for.
    #[must_use]
    pub fn call_id(&self) -> [u8; 16] {
        self.call_id
    }

    /// Whether this context is already armed for exactly
    /// `(call_id, epoch, secret)`: re-arming with the same
    /// key must be a no-op (a reset would reuse counters
    /// under the same sender key), while the same epoch
    /// under a different call or secret is a different
    /// context entirely and must never silently keep
    /// sealing under the old one.
    #[must_use]
    pub fn is_current(&self, call_id: [u8; 16], epoch: u32, secret: &[u8; 32]) -> bool {
        // Constant-time secret compare: the caller is local
        // and trusted, but there is no reason to leak match
        // length through timing either.
        let mut diff = 0_u8;
        for (held, offered) in self.current.secret.iter().zip(secret.iter()) {
            diff |= held ^ offered;
        }
        self.call_id == call_id && self.current.epoch == epoch && diff == 0
    }

    /// Rotate to a fresh secret at `epoch` (must be newer
    /// than the current epoch; older/equal is refused so a
    /// replayed key-distribution frame cannot roll the call
    /// back). The outgoing epoch stays openable until the
    /// next rotation, for packets still crossing the tree.
    /// The local send counter restarts under the new key.
    ///
    /// # Errors
    ///
    /// [`SframeError::UnknownEpoch`] when `epoch` does not
    /// advance; [`SframeError::InvalidInput`] for an
    /// all-zero secret.
    pub fn rotate(&mut self, epoch: u32, secret: Zeroizing<[u8; 32]>) -> Result<(), SframeError> {
        if epoch <= self.current.epoch {
            return Err(SframeError::UnknownEpoch);
        }
        if *secret == [0_u8; 32] {
            return Err(SframeError::InvalidInput);
        }
        let old = std::mem::replace(&mut self.current, EpochSecret { epoch, secret });
        // Dropping the replaced previous zeroizes it: media
        // from two epochs ago is no longer accepted at all.
        self.previous = Some(old);
        self.send_counter = 0;
        // Keep replay state for exactly the epochs still
        // openable (current + retained previous), however
        // far the epoch jumped: retaining by `epoch + 1`
        // arithmetic dropped the previous epoch's replay
        // state on a jump of more than one, so an already
        // accepted in-flight packet could be replayed once
        // more after rotation.
        let current = self.current.epoch;
        let previous = self.previous.as_ref().map(|previous| previous.epoch);
        self.replay
            .retain(|(_, seen_epoch), _| *seen_epoch == current || Some(*seen_epoch) == previous);
        // The retained epoch's grace budget starts now:
        // packets accepted while it was current were not
        // in-flight stragglers.
        for ((_, seen_epoch), state) in &mut self.replay {
            if Some(*seen_epoch) == previous {
                state.previous_accepted = 0;
            }
        }
        Ok(())
    }

    fn sender_key_salt(
        &self,
        epoch_secret: &EpochSecret,
        sender_id: &str,
    ) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>) {
        // Derived key material is wiped on drop, never left
        // in a plain stack array after sealing/opening.
        let derive = |context: &str| {
            let mut hasher = blake3::Hasher::new_derive_key(context);
            hasher.update(&*epoch_secret.secret);
            hasher.update(&self.call_id);
            hasher.update(&epoch_secret.epoch.to_be_bytes());
            hasher.update(sender_id.as_bytes());
            let mut hash = hasher.finalize();
            let derived = Zeroizing::new(*hash.as_bytes());
            // The hasher state absorbed the call secret and
            // the hash is the derived key: wipe both stack
            // copies instead of leaving them for the next
            // frame (or a memory disclosure) to find.
            hasher.zeroize();
            hash.zeroize();
            derived
        };
        let key = derive(KEY_CONTEXT);
        let salt_full = derive(SALT_CONTEXT);
        let mut salt = Zeroizing::new([0_u8; 12]);
        salt.copy_from_slice(&salt_full[..12]);
        (key, salt)
    }

    fn aad(&self, header: &[u8], source_id: &str, kind: u8) -> Vec<u8> {
        let mut aad = Vec::with_capacity(header.len() + 16 + source_id.len() + 1);
        aad.extend_from_slice(header);
        aad.extend_from_slice(&self.call_id);
        aad.extend_from_slice(source_id.as_bytes());
        aad.push(kind);
        aad
    }

    /// Seal one locally captured codec payload. `kind` is
    /// the media kind byte (audio/video/screen — the caller
    /// owns the numbering, it only has to agree both sides).
    ///
    /// # Errors
    ///
    /// [`SframeError::RekeyRequired`] past
    /// [`MAX_FRAMES_PER_EPOCH`]; [`SframeError::InvalidInput`]
    /// for an empty/oversized payload, an unusable
    /// `source_id`, or a context armed with epoch 0, a nil
    /// call id or an all-zero secret. The caller must drop
    /// the packet rather than send it plaintext. Refusals
    /// never burn a counter.
    pub fn seal(
        &mut self,
        source_id: &str,
        kind: u8,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SframeError> {
        if !valid_source_id(source_id)
            || plaintext.is_empty()
            || plaintext.len() > MAX_SFRAME_PLAINTEXT_BYTES
            || self.current.epoch == 0
            || self.call_id == [0_u8; 16]
            || *self.current.secret == [0_u8; 32]
        {
            return Err(SframeError::InvalidInput);
        }
        if self.send_counter >= MAX_FRAMES_PER_EPOCH {
            return Err(SframeError::RekeyRequired);
        }
        self.send_counter += 1;
        let counter = self.send_counter;
        let mut header = Vec::with_capacity(SFRAME_HEADER_LEN);
        header.extend_from_slice(&SFRAME_MAGIC);
        header.extend_from_slice(&self.current.epoch.to_be_bytes());
        header.extend_from_slice(&counter.to_be_bytes());
        let (key, salt) = self.sender_key_salt(&self.current, source_id);
        let nonce = nonce_for(&salt, counter);
        let ciphertext = cipher_for(&key)
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &self.aad(&header, source_id, kind),
                },
            )
            .map_err(|_| SframeError::AuthenticationFailed)?;
        let mut out = header;
        out.extend_from_slice(&ciphertext);
        if let Some(signer) = &self.authorship_signer {
            let signature = signer.sign(&self.authorship_bytes(source_id, kind, &out));
            out.extend_from_slice(&signature.to_bytes());
        }
        Ok(out)
    }

    /// Open one sealed payload claimed to be from
    /// `source_id`. Plaintext (legacy) payloads, unknown
    /// epochs, tampering, re-attribution and replays are
    /// all refused; nothing is marked seen until AEAD and
    /// authorship verification both pass.
    ///
    /// # Errors
    ///
    /// The [`SframeError`] naming the refusal.
    pub fn open(
        &mut self,
        source_id: &str,
        kind: u8,
        sealed: &[u8],
    ) -> Result<Vec<u8>, SframeError> {
        if !valid_source_id(source_id)
            || sealed.len() <= SFRAME_HEADER_LEN + SFRAME_TAG_LEN
            || sealed.len() > MAX_SFRAME_SEALED_BYTES
            || sealed[..2] != SFRAME_MAGIC
        {
            return Err(SframeError::Malformed);
        }
        let epoch = u32::from_be_bytes(
            sealed[2..6]
                .try_into()
                .map_err(|_| SframeError::Malformed)?,
        );
        let counter = u64::from_be_bytes(
            sealed[6..14]
                .try_into()
                .map_err(|_| SframeError::Malformed)?,
        );
        if counter == 0 || counter > MAX_FRAMES_PER_EPOCH {
            // `seal` never emits these; a counter past the
            // epoch bound is a forgery or a window-poisoning
            // attempt, not a frame to authenticate.
            return Err(SframeError::Malformed);
        }
        let (epoch_secret, is_previous) = if epoch == self.current.epoch {
            (&self.current, false)
        } else if let Some(previous) = self
            .previous
            .as_ref()
            .filter(|previous| previous.epoch == epoch)
        {
            (previous, true)
        } else {
            return Err(SframeError::UnknownEpoch);
        };
        if epoch == 0 || self.call_id == [0_u8; 16] || *epoch_secret.secret == [0_u8; 32] {
            return Err(SframeError::InvalidInput);
        }
        // Replay and grace checks (read-only) before any
        // expensive verification: a relay flooding
        // duplicates of a genuine signed packet must not
        // force an Ed25519 verify per copy, and a removed
        // member's old-epoch stream stops once its grace
        // budget is spent. Nothing is marked here, so a
        // forged copy still cannot burn the genuine counter.
        let replay_key = (source_id.to_string(), epoch);
        if let Some(state) = self.replay.get(&replay_key) {
            state.check(counter)?;
            if is_previous && state.previous_accepted >= MAX_PREVIOUS_EPOCH_PACKETS {
                return Err(SframeError::UnknownEpoch);
            }
        }
        // Authorship: a pinned author must sign; an unpinned
        // author is refused when authorship is required and
        // membership-only otherwise. AEAD runs before the
        // Ed25519 verify so garbage from a non-member (who
        // cannot pass AEAD) never forces the expensive
        // signature check; the plaintext is still withheld
        // and the counter unmarked until the signature
        // passes, so a member's forgery gains nothing.
        let (sealed_body, signature) = match self.authorship_verifiers.get(source_id) {
            Some(verifying) => {
                if sealed.len() <= SFRAME_SIGNED_OVERHEAD {
                    return Err(SframeError::AuthorshipFailed);
                }
                let (body, signature) = sealed.split_at(sealed.len() - SFRAME_AUTHORSHIP_SIG_LEN);
                let signature: [u8; SFRAME_AUTHORSHIP_SIG_LEN] = signature
                    .try_into()
                    .map_err(|_| SframeError::AuthorshipFailed)?;
                (body, Some((*verifying, signature)))
            }
            None if self.authorship_required => return Err(SframeError::UnknownAuthor),
            None => (sealed, None),
        };
        let (key, salt) = self.sender_key_salt(epoch_secret, source_id);
        let nonce = nonce_for(&salt, counter);
        let mut plaintext = cipher_for(&key)
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &sealed_body[SFRAME_HEADER_LEN..],
                    aad: &self.aad(&sealed_body[..SFRAME_HEADER_LEN], source_id, kind),
                },
            )
            .map_err(|_| SframeError::AuthenticationFailed)?;
        if let Some((verifying, signature)) = signature
            && verifying
                .verify_strict(
                    &self.authorship_bytes(source_id, kind, sealed_body),
                    &Signature::from_bytes(&signature),
                )
                .is_err()
        {
            plaintext.zeroize();
            return Err(SframeError::AuthorshipFailed);
        }
        let state = self.replay.entry(replay_key).or_default();
        state.mark(counter);
        if is_previous {
            state.previous_accepted += 1;
        }
        Ok(plaintext)
    }
}

/// Build the AEAD cipher for a derived sender key,
/// wiping the temporary key copy (the cipher itself is
/// zeroized on drop via the crate's `zeroize` feature).
fn cipher_for(key: &[u8; 32]) -> ChaCha20Poly1305 {
    let mut cipher_key = Key::from(*key);
    let cipher = ChaCha20Poly1305::new(&cipher_key);
    cipher_key.as_mut_slice().zeroize();
    cipher
}

/// RFC 9605-style nonce: per-sender salt XOR the counter in
/// the last 8 bytes, so counters never repeat a nonce under
/// one sender key.
fn nonce_for(salt: &[u8; 12], counter: u64) -> [u8; 12] {
    let mut nonce = *salt;
    for (byte, counter_byte) in nonce[4..].iter_mut().zip(counter.to_be_bytes()) {
        *byte ^= counter_byte;
    }
    nonce
}

/// Whether `payload` carries the sealed-payload magic.
/// Armed receivers use this only for diagnostics; the
/// authoritative check is [`SframeContext::open`].
#[must_use]
pub fn is_sealed(payload: &[u8]) -> bool {
    payload.len() > SFRAME_HEADER_LEN + SFRAME_TAG_LEN
        && payload.len() <= MAX_SFRAME_SEALED_BYTES
        && payload[..2] == SFRAME_MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALL: [u8; 16] = [7; 16];
    const AUDIO: u8 = 1;
    const VIDEO: u8 = 2;

    fn context(epoch: u32, secret_byte: u8) -> SframeContext {
        SframeContext::new(CALL, epoch, Zeroizing::new([secret_byte; 32]))
    }

    #[test]
    fn seal_open_round_trip_and_relay_sees_ciphertext() {
        let mut alice = context(1, 9);
        let mut bob = context(1, 9);
        let sealed = alice.seal("alice", AUDIO, b"opus-frame-bytes").unwrap();
        assert!(is_sealed(&sealed));
        assert_eq!(sealed.len(), SFRAME_OVERHEAD + 16);
        // A relay copying these bytes learns no codec data.
        assert!(!sealed.windows(4).any(|window| window == b"opus"));
        assert_eq!(
            bob.open("alice", AUDIO, &sealed).unwrap(),
            b"opus-frame-bytes"
        );
    }

    #[test]
    fn tamper_reattribution_and_splice_are_rejected() {
        let mut alice = context(1, 9);
        let mut bob = context(1, 9);
        let sealed = alice.seal("alice", AUDIO, b"hello").unwrap();
        // Relay rewrites the source tag to blame mallory.
        assert_eq!(
            bob.open("mallory", AUDIO, &sealed),
            Err(SframeError::AuthenticationFailed)
        );
        // Audio spliced onto the video track.
        assert_eq!(
            bob.open("alice", VIDEO, &sealed),
            Err(SframeError::AuthenticationFailed)
        );
        // Bit flip in ciphertext and in the counter header.
        let mut flipped = sealed.clone();
        flipped[SFRAME_HEADER_LEN] ^= 1;
        assert_eq!(
            bob.open("alice", AUDIO, &flipped),
            Err(SframeError::AuthenticationFailed)
        );
        let mut header_flip = sealed.clone();
        // Counter 1 -> 257: in range, so this reaches AEAD
        // (flipping the low bit would make counter 0, which
        // is refused as malformed before verification).
        header_flip[12] ^= 1;
        assert_eq!(
            bob.open("alice", AUDIO, &header_flip),
            Err(SframeError::AuthenticationFailed)
        );
        // Another call (different call id) cannot open it.
        let mut other_call = SframeContext::new([8; 16], 1, Zeroizing::new([9; 32]));
        assert_eq!(
            other_call.open("alice", AUDIO, &sealed),
            Err(SframeError::AuthenticationFailed)
        );
        // Wrong secret (non-member relay) cannot open it.
        let mut outsider = context(1, 3);
        assert_eq!(
            outsider.open("alice", AUDIO, &sealed),
            Err(SframeError::AuthenticationFailed)
        );
        // None of the failures burned the genuine counter.
        assert_eq!(bob.open("alice", AUDIO, &sealed).unwrap(), b"hello");
    }

    #[test]
    fn replay_and_downgrade_are_rejected_out_of_order_accepted() {
        let mut alice = context(1, 9);
        let mut bob = context(1, 9);
        let first = alice.seal("alice", AUDIO, b"one").unwrap();
        let second = alice.seal("alice", AUDIO, b"two").unwrap();
        // Tree hops reorder: second before first is fine.
        assert_eq!(bob.open("alice", AUDIO, &second).unwrap(), b"two");
        assert_eq!(bob.open("alice", AUDIO, &first).unwrap(), b"one");
        // Exact replay is not.
        assert_eq!(bob.open("alice", AUDIO, &first), Err(SframeError::Replay));
        // Legacy plaintext payload in an armed call: refused,
        // never decoded (downgrade protection).
        assert_eq!(
            bob.open("alice", AUDIO, b"raw-opus-packet"),
            Err(SframeError::Malformed)
        );
    }

    #[test]
    fn rotation_grace_then_old_epoch_dropped() {
        let mut alice = context(1, 9);
        let mut bob = context(1, 9);
        let old = alice.seal("alice", AUDIO, b"epoch-one").unwrap();
        alice.rotate(2, Zeroizing::new([10; 32])).unwrap();
        bob.rotate(2, Zeroizing::new([10; 32])).unwrap();
        // In-flight epoch-1 packet still opens after rotation.
        assert_eq!(bob.open("alice", AUDIO, &old).unwrap(), b"epoch-one");
        let new = alice.seal("alice", AUDIO, b"epoch-two").unwrap();
        assert_eq!(bob.open("alice", AUDIO, &new).unwrap(), b"epoch-two");
        // A removed member holding only the epoch-1 secret
        // cannot read epoch-2 media.
        let mut removed = context(1, 9);
        assert_eq!(
            removed.open("alice", AUDIO, &new),
            Err(SframeError::UnknownEpoch)
        );
        // Next rotation drops epoch 1 entirely.
        alice.rotate(3, Zeroizing::new([11; 32])).unwrap();
        bob.rotate(3, Zeroizing::new([11; 32])).unwrap();
        let mut alice_old = context(1, 9);
        let stale = alice_old.seal("alice", AUDIO, b"stale").unwrap();
        assert_eq!(
            bob.open("alice", AUDIO, &stale),
            Err(SframeError::UnknownEpoch)
        );
        // Rollback rotation is refused.
        assert_eq!(
            bob.rotate(2, Zeroizing::new([10; 32])),
            Err(SframeError::UnknownEpoch)
        );
    }

    #[test]
    fn epoch_jump_rotation_keeps_previous_replay_state() {
        // Rotation may jump more than one epoch (host
        // re-keys after several joins at once). The retained
        // previous epoch's replay state must survive the
        // jump, or an already accepted packet replays.
        let mut alice = context(1, 9);
        let mut bob = context(1, 9);
        let old = alice.seal("alice", AUDIO, b"epoch-one").unwrap();
        assert_eq!(bob.open("alice", AUDIO, &old).unwrap(), b"epoch-one");
        bob.rotate(4, Zeroizing::new([10; 32])).unwrap();
        assert_eq!(bob.open("alice", AUDIO, &old), Err(SframeError::Replay));
    }

    #[test]
    fn counters_are_unique_across_kinds() {
        let mut alice = context(1, 9);
        let audio = alice.seal("alice", AUDIO, b"same").unwrap();
        let video = alice.seal("alice", VIDEO, b"same").unwrap();
        // Same plaintext, different counter/nonce/ciphertext.
        assert_ne!(audio, video);
        assert_ne!(&audio[6..14], &video[6..14]);
    }
    fn author_key(seed: u8) -> ([u8; 32], [u8; 32]) {
        let signing = SigningKey::from_bytes(&[seed; 32]);
        (signing.to_bytes(), signing.verifying_key().to_bytes())
    }

    #[test]
    fn signed_authorship_round_trip_and_member_forgery_rejected() {
        let (alice_secret, alice_public) = author_key(1);
        let mut alice = context(1, 9);
        alice
            .set_authorship_signer(Zeroizing::new(alice_secret))
            .unwrap();
        let mut bob = context(1, 9);
        bob.pin_authorship_key("alice", alice_public).unwrap();
        bob.set_authorship_required(true);
        let sealed = alice.seal("alice", AUDIO, b"genuine").unwrap();
        assert_eq!(sealed.len(), SFRAME_SIGNED_OVERHEAD + 7);
        assert_eq!(bob.open("alice", AUDIO, &sealed).unwrap(), b"genuine");
        // Replay of the genuine signed packet still refused.
        assert_eq!(bob.open("alice", AUDIO, &sealed), Err(SframeError::Replay));

        // Mallory is a roster member: she holds the call
        // secret and can seal a payload claiming to be
        // alice that passes AEAD — but she cannot sign as
        // alice. Unsigned forgery:
        let mut mallory = context(1, 9);
        // Burn counter 1 so the forgery is not refused as a
        // replay of alice's genuine first packet before
        // authorship is even checked.
        let _ = mallory.seal("alice", AUDIO, b"burn").unwrap();
        let forged_unsigned = mallory.seal("alice", AUDIO, b"forged").unwrap();
        assert_eq!(
            bob.open("alice", AUDIO, &forged_unsigned),
            Err(SframeError::AuthorshipFailed)
        );
        // Forgery signed with mallory's own key:
        let (mallory_secret, _) = author_key(2);
        mallory
            .set_authorship_signer(Zeroizing::new(mallory_secret))
            .unwrap();
        let forged_signed = mallory.seal("alice", AUDIO, b"forged").unwrap();
        assert_eq!(
            bob.open("alice", AUDIO, &forged_signed),
            Err(SframeError::AuthorshipFailed)
        );
        // Tampered signature on a genuine packet, and a
        // genuine packet spliced onto the video kind:
        let genuine = alice.seal("alice", AUDIO, b"second").unwrap();
        let mut tampered = genuine.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            bob.open("alice", AUDIO, &tampered),
            Err(SframeError::AuthorshipFailed)
        );
        // Kind is bound into both AAD and signature; AEAD
        // runs first, so the splice fails there.
        assert_eq!(
            bob.open("alice", VIDEO, &genuine),
            Err(SframeError::AuthenticationFailed)
        );
        // None of the forgeries burned alice's counter.
        assert_eq!(bob.open("alice", AUDIO, &genuine).unwrap(), b"second");
    }

    #[test]
    fn authorship_required_refuses_unpinned_author() {
        let mut carol = context(1, 9);
        let sealed = carol.seal("carol", AUDIO, b"hi").unwrap();
        let mut bob = context(1, 9);
        // Not required, no pin: membership-only, as before.
        assert_eq!(bob.open("carol", AUDIO, &sealed).unwrap(), b"hi");
        // Required, no pin: refused, never downgraded.
        let mut strict = context(1, 9);
        strict.set_authorship_required(true);
        assert_eq!(
            strict.open("carol", AUDIO, &sealed),
            Err(SframeError::UnknownAuthor)
        );
        // A signed payload opened without the pin does not
        // silently downgrade either: the trailing signature
        // is not valid ciphertext.
        let (carol_secret, _) = author_key(3);
        carol
            .set_authorship_signer(Zeroizing::new(carol_secret))
            .unwrap();
        let signed = carol.seal("carol", AUDIO, b"hi").unwrap();
        let mut unpinned = context(1, 9);
        assert_eq!(
            unpinned.open("carol", AUDIO, &signed),
            Err(SframeError::AuthenticationFailed)
        );
    }

    #[test]
    fn authorship_config_apply_is_validate_then_install() {
        let (alice_secret, alice_public) = author_key(1);
        let config = SframeAuthorshipConfig {
            signer_secret: Some(Zeroizing::new(alice_secret)),
            verifiers: vec![("alice".to_string(), alice_public)],
            require: true,
        };
        let mut alice = context(1, 9);
        config.apply(&mut alice).unwrap();
        assert!(alice.authorship_signing());
        assert!(alice.authorship_pinned("alice"));
        assert!(alice.authorship_required());
        // An invalid pinned key installs nothing.
        let bad = SframeAuthorshipConfig {
            signer_secret: Some(Zeroizing::new(alice_secret)),
            verifiers: vec![("mallory".to_string(), [0; 32])],
            require: true,
        };
        let mut fresh = context(1, 9);
        assert_eq!(bad.apply(&mut fresh), Err(SframeError::AuthorshipFailed));
        assert!(!fresh.authorship_signing());
        assert!(!fresh.authorship_required());
    }

    #[test]
    fn invalid_inputs_refused_without_burning_counter() {
        let mut alice = context(1, 9);
        assert_eq!(alice.seal("", AUDIO, b"x"), Err(SframeError::InvalidInput));
        assert_eq!(
            alice.seal("al\0ice", AUDIO, b"x"),
            Err(SframeError::InvalidInput)
        );
        assert_eq!(
            alice.seal(&"a".repeat(MAX_SFRAME_SOURCE_ID_BYTES + 1), AUDIO, b"x"),
            Err(SframeError::InvalidInput)
        );
        assert_eq!(
            alice.seal("alice", AUDIO, b""),
            Err(SframeError::InvalidInput)
        );
        assert_eq!(
            alice.seal("alice", AUDIO, &vec![0_u8; MAX_SFRAME_PLAINTEXT_BYTES + 1]),
            Err(SframeError::InvalidInput)
        );
        // None of the refusals consumed a counter.
        let sealed = alice.seal("alice", AUDIO, b"first").unwrap();
        assert_eq!(&sealed[6..14], &1_u64.to_be_bytes());
        // Oversized / empty-plaintext / out-of-range-counter
        // payloads are refused before any verification work.
        let mut bob = context(1, 9);
        assert_eq!(
            bob.open("alice", AUDIO, &vec![0xA5; MAX_SFRAME_SEALED_BYTES + 1]),
            Err(SframeError::Malformed)
        );
        let mut forged_counter = sealed.clone();
        forged_counter[6..14].copy_from_slice(&(MAX_FRAMES_PER_EPOCH + 1).to_be_bytes());
        assert_eq!(
            bob.open("alice", AUDIO, &forged_counter),
            Err(SframeError::Malformed)
        );
        assert_eq!(bob.open("alice", AUDIO, &sealed).unwrap(), b"first");
        // All-zero secret / epoch 0 / nil call never seal.
        let mut zero = SframeContext::new(CALL, 1, Zeroizing::new([0; 32]));
        assert_eq!(
            zero.seal("alice", AUDIO, b"x"),
            Err(SframeError::InvalidInput)
        );
        let mut epoch0 = context(0, 9);
        assert_eq!(
            epoch0.seal("alice", AUDIO, b"x"),
            Err(SframeError::InvalidInput)
        );
        let mut nil_call = SframeContext::new([0; 16], 1, Zeroizing::new([9; 32]));
        assert_eq!(
            nil_call.seal("alice", AUDIO, b"x"),
            Err(SframeError::InvalidInput)
        );
        assert_eq!(
            alice.rotate(2, Zeroizing::new([0; 32])),
            Err(SframeError::InvalidInput)
        );
        assert_eq!(
            alice.set_authorship_signer(Zeroizing::new([0; 32])),
            Err(SframeError::InvalidInput)
        );
        assert!(!alice.authorship_signing());
    }

    #[test]
    fn replay_window_edges() {
        let mut alice = context(1, 9);
        let mut bob = context(1, 9);
        let packets: Vec<Vec<u8>> = (0..130)
            .map(|_| alice.seal("alice", AUDIO, b"f").unwrap())
            .collect();
        // Jump to counter 130, then the oldest in-window
        // counter (130 - 127 = 3) still opens, counter 2 is
        // beyond the window, and repeats are replays.
        assert!(bob.open("alice", AUDIO, &packets[129]).is_ok());
        assert!(bob.open("alice", AUDIO, &packets[2]).is_ok());
        assert_eq!(
            bob.open("alice", AUDIO, &packets[1]),
            Err(SframeError::Replay)
        );
        assert_eq!(
            bob.open("alice", AUDIO, &packets[2]),
            Err(SframeError::Replay)
        );
        assert_eq!(
            bob.open("alice", AUDIO, &packets[129]),
            Err(SframeError::Replay)
        );
    }

    #[test]
    fn previous_epoch_grace_is_bounded() {
        let mut alice = context(1, 9);
        let mut bob = context(1, 9);
        let packets: Vec<Vec<u8>> = (0..=MAX_PREVIOUS_EPOCH_PACKETS)
            .map(|_| alice.seal("alice", AUDIO, b"old").unwrap())
            .collect();
        bob.rotate(2, Zeroizing::new([10; 32])).unwrap();
        for packet in &packets[..packets.len() - 1] {
            assert!(bob.open("alice", AUDIO, packet).is_ok());
        }
        // Grace spent: a removed member cannot inject
        // old-epoch media forever.
        assert_eq!(
            bob.open("alice", AUDIO, packets.last().unwrap()),
            Err(SframeError::UnknownEpoch)
        );
    }

    #[test]
    fn conflicting_pin_and_duplicate_config_refused() {
        let (_, alice_public) = author_key(1);
        let (_, mallory_public) = author_key(2);
        let mut bob = context(1, 9);
        bob.pin_authorship_key("alice", alice_public).unwrap();
        bob.pin_authorship_key("alice", alice_public).unwrap();
        assert_eq!(
            bob.pin_authorship_key("alice", mallory_public),
            Err(SframeError::AuthorshipFailed)
        );
        let duplicate = SframeAuthorshipConfig {
            signer_secret: None,
            verifiers: vec![
                ("alice".to_string(), alice_public),
                ("alice".to_string(), mallory_public),
            ],
            require: true,
        };
        let mut fresh = context(1, 9);
        assert_eq!(duplicate.apply(&mut fresh), Err(SframeError::InvalidInput));
        assert!(!fresh.authorship_pinned("alice"));
    }

    #[test]
    fn direct_call_secret_agrees_both_sides_and_binds_call() {
        let session = [42_u8; 32];
        let alice_side = derive_direct_call_secret(&session, CALL, "alice", "bob").unwrap();
        let bob_side = derive_direct_call_secret(&session, CALL, "bob", "alice").unwrap();
        assert_eq!(alice_side, bob_side);
        // A different call, peer pair or session derives a
        // different secret: a recorded call cannot be
        // re-keyed from another call's material.
        assert_ne!(
            alice_side,
            derive_direct_call_secret(&session, [8; 16], "alice", "bob").unwrap()
        );
        assert_ne!(
            alice_side,
            derive_direct_call_secret(&session, CALL, "alice", "carol").unwrap()
        );
        assert_ne!(
            alice_side,
            derive_direct_call_secret(&[43_u8; 32], CALL, "alice", "bob").unwrap()
        );
        // End to end: contexts armed with the derived
        // secret seal/open each other's media at epoch 1.
        let mut alice = SframeContext::new(CALL, 1, alice_side);
        let mut bob = SframeContext::new(CALL, 1, bob_side);
        let sealed = alice.seal("alice", AUDIO, b"direct opus").unwrap();
        assert_eq!(bob.open("alice", AUDIO, &sealed).unwrap(), b"direct opus");
        let reply = bob.seal("bob", AUDIO, b"reply opus").unwrap();
        assert_eq!(alice.open("bob", AUDIO, &reply).unwrap(), b"reply opus");
        // Unusable input never derives a secret.
        assert!(derive_direct_call_secret(&[1_u8; 31], CALL, "alice", "bob").is_none());
        assert!(derive_direct_call_secret(&[0_u8; 32], CALL, "alice", "bob").is_none());
        assert!(derive_direct_call_secret(&session, [0; 16], "alice", "bob").is_none());
        assert!(derive_direct_call_secret(&session, CALL, "alice", "alice").is_none());
        assert!(derive_direct_call_secret(&session, CALL, "", "bob").is_none());
        assert!(derive_direct_call_secret(&session, CALL, "al\0ice", "bob").is_none());
    }

    #[test]
    fn is_current_distinguishes_call_epoch_secret() {
        let alice = context(1, 9);
        assert!(alice.is_current(CALL, 1, &[9; 32]));
        assert!(!alice.is_current([8; 16], 1, &[9; 32]));
        assert!(!alice.is_current(CALL, 2, &[9; 32]));
        assert!(!alice.is_current(CALL, 1, &[10; 32]));
        assert_eq!(alice.call_id(), CALL);
    }
}
