//! Authenticated call signalling (security audit C1: "call
//! signalling (`7469`, any peer can ring/hangup/inject ICE)").
//!
//! The plain [`CallSignaling`] JSON frame is unauthenticated: any
//! peer that can dial the endpoint can ring, hang up, or inject
//! ICE candidates into a live call. This module wraps every
//! offer / answer / ICE / hangup / screen-share message in an
//! [`AuthenticatedSignaling`] envelope that is:
//!
//! - **Ratchet-bound**: authenticated with a BLAKE3 keyed MAC
//!   under a per-call, per-direction key derived from the
//!   established session secret (the Double Ratchet / handshake
//!   secret the app already holds for the contact). The app must
//!   additionally carry the envelope *inside* the ratchet
//!   envelope (e.g. a `CustomFrame`), exactly like live-location,
//!   and must only route it for an accepted contact with an
//!   established session. This crate cannot enforce that routing
//!   — it lives in `aether-app` — but it makes the payload
//!   unforgeable and unusable outside the intended call even if
//!   a frame leaks onto a plaintext path.
//! - **Optionally signed**: [`SignalingSender::seal_signed`]
//!   attaches a detached signature over the same canonical bytes
//!   via the [`SignalingSigner`] trait, so the app can plug in
//!   the identity hybrid signature (Ed25519 + ML-DSA) from
//!   `aether-crypto` without this crate depending on it.
//!   [`SignalingReceiver::verify_signed`] can *require* it.
//! - **Replay-rejected**: monotonic per-sender sequence numbers
//!   with a 4096-message sliding window, a short expiry, and
//!   binding to call id + sender + recipient. A captured offer
//!   cannot be replayed into another call, reflected back at the
//!   sender (direction-separated keys + recipient check), or
//!   re-sent later (expiry + window).
//! - **Transcript-bound**: the answer and every ICE / hangup /
//!   screen-share message carry the hash of the offer they
//!   belong to. The offer SDP contains the DTLS fingerprint, so
//!   this is what actually authenticates the DTLS session: an
//!   attacker cannot splice ICE candidates (or a different
//!   fingerprint) from another call into this one. Offer/answer
//!   SDP without a DTLS fingerprint is rejected outright.
//!
//! Renegotiation (ICE restart) stays on one call id but is
//! transcript-chained: every offer after the first carries the
//! binding hash of the previous offer, so a restart offer can
//! only splice onto the exact call transcript both sides have
//! already authenticated — never onto another call, and never
//! as a fresh unauthenticated ring. Simultaneous restart
//! offers (glare) chain onto the same previous binding; the
//! call layer's tie-break decides which one is answered.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::webrtc::{CallSignaling, SdpOffer};
use crate::{MediaError, Result};

/// Envelope version. Version 1 was the plain unauthenticated
/// `CallSignaling` JSON; receivers must not accept it any more.
pub const SIGNALING_VERSION: u8 = 2;
/// Largest SDP we will seal or accept. Anti-DoS memory bound
/// only: real offers are ~2-5 KiB, and even a many-m-line
/// group/relay-tree offer with every codec and candidate
/// inline stays far below this. Matches the WebRTC layer's
/// remote-SDP cap, so a verified offer is never then refused
/// by the stack for size.
pub const MAX_SDP_BYTES: usize = 256 * 1024;
/// Largest ICE candidate JSON we will seal or accept
/// (anti-DoS bound; real candidates are well under 1 KiB).
pub const MAX_ICE_BYTES: usize = 8 * 1024;
/// Largest peer id (fingerprint hex is 64 chars; anti-DoS
/// bound only).
pub const MAX_PEER_ID_BYTES: usize = 1024;
/// A signalling message is valid for at most this long. Each
/// message is issued fresh (trickle ICE included), so two
/// minutes is generous and bounds replay of a captured frame.
pub const MAX_SIGNALING_LIFETIME_MILLIS: u64 = 120_000;
/// How far in the future `issued_millis` may be (clock skew).
pub const MAX_CLOCK_SKEW_MILLIS: u64 = 30_000;
/// Replay window width, in sequence numbers. Wide enough
/// that a large group call's worth of trickle ICE arriving
/// badly out of order is never rejected as "too old"; the
/// bitmap is 512 bytes.
const REPLAY_WINDOW: u64 = 4096;

const KEY_CONTEXT: &str = "aether call signaling key v2";
const MAC_CONTEXT: &[u8] = b"aether call signaling mac v2";
const OFFER_BINDING_CONTEXT: &str = "aether call offer binding v2";

/// Per-call, per-direction signalling key.
///
/// Derive it from the established session secret with
/// [`SignalingKey::derive`]; never use the session secret (or a
/// message key) directly. Zeroized on drop; `Debug` is redacted.
pub struct SignalingKey([u8; 32]);

impl SignalingKey {
    /// Derive the key for messages sent `sender -> recipient`
    /// in call `call_id` from the session secret shared with
    /// that contact. The receiver derives the identical key by
    /// passing the same sender/recipient pair; the reverse
    /// direction derives a different key, so a reflected frame
    /// fails authentication even before the recipient check.
    ///
    /// # Errors
    ///
    /// Returns an error if `session_secret` is shorter than
    /// 32 bytes or a peer id is empty / overlong.
    pub fn derive(
        session_secret: &[u8],
        call_id: Uuid,
        sender: &str,
        recipient: &str,
    ) -> Result<Self> {
        if session_secret.len() < 32 {
            return Err(MediaError::Invalid(
                "signalling session secret must be at least 32 bytes".into(),
            ));
        }
        check_peer_id(sender)?;
        check_peer_id(recipient)?;
        if sender == recipient {
            return Err(MediaError::Invalid(
                "signalling sender and recipient must differ".into(),
            ));
        }
        let mut hasher = blake3::Hasher::new_derive_key(KEY_CONTEXT);
        push_field(&mut hasher, session_secret);
        push_field(&mut hasher, call_id.as_bytes());
        push_field(&mut hasher, sender.as_bytes());
        push_field(&mut hasher, recipient.as_bytes());
        Ok(Self(*hasher.finalize().as_bytes()))
    }

    fn mac(&self, canonical: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.0);
        hasher.update(MAC_CONTEXT);
        hasher.update(canonical);
        *hasher.finalize().as_bytes()
    }
}

impl std::fmt::Debug for SignalingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignalingKey(<redacted>)")
    }
}

impl Drop for SignalingKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Detached-signature provider (identity hybrid signature in
/// the app). `message` is the canonical envelope encoding.
pub trait SignalingSigner {
    /// Sign `message`, returning the raw signature bytes.
    fn sign(&self, message: &[u8]) -> Vec<u8>;
}

/// Detached-signature verifier matching [`SignalingSigner`].
/// Implementations must verify *both* halves of a hybrid
/// signature and use strict verification where available.
pub trait SignalingVerifier {
    /// Whether `signature` is valid for `message`.
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool;
}

/// One authenticated signalling message, as carried (inside the
/// ratchet envelope) over P2P messaging.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthenticatedSignaling {
    /// Envelope version ([`SIGNALING_VERSION`]).
    pub version: u8,
    /// Call this message belongs to.
    pub call_id: Uuid,
    /// Sender peer id (fingerprint hex).
    pub sender: String,
    /// Recipient peer id (fingerprint hex).
    pub recipient: String,
    /// Monotonic per-sender sequence number, starting at 1.
    pub seq: u64,
    /// Issue time, Unix millis.
    pub issued_millis: u64,
    /// Expiry time, Unix millis (<= issued + 120 s).
    pub expires_millis: u64,
    /// Hex hash of the offer this message belongs to. `None`
    /// only on the offer itself; required on everything else.
    pub offer_binding: Option<String>,
    /// The signalling payload.
    pub payload: CallSignaling,
    /// Hex BLAKE3 keyed MAC over the canonical encoding.
    pub tag: String,
    /// Optional hex detached identity signature over the
    /// canonical encoding.
    pub signature: Option<String>,
}

/// A signalling message that passed authentication, replay and
/// state checks. The payload is only reachable through this
/// type, so call sites cannot accidentally act on an
/// unverified frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSignaling {
    payload: CallSignaling,
    seq: u64,
    call_id: Uuid,
    sender: String,
    offer_binding: Option<[u8; 32]>,
}

impl VerifiedSignaling {
    /// The verified payload.
    #[must_use]
    pub fn payload(&self) -> &CallSignaling {
        &self.payload
    }

    /// Consume and return the verified payload.
    #[must_use]
    pub fn into_payload(self) -> CallSignaling {
        self.payload
    }

    /// Verified sequence number.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Verified call id.
    #[must_use]
    pub fn call_id(&self) -> Uuid {
        self.call_id
    }

    /// Verified sender peer id.
    #[must_use]
    pub fn sender(&self) -> &str {
        &self.sender
    }

    /// Offer hash this message was bound to, if any.
    #[must_use]
    pub fn offer_binding(&self) -> Option<[u8; 32]> {
        self.offer_binding
    }
}

/// Sender half for one call direction. Owns the sequence
/// counter and the offer binding; one instance per call.
#[derive(Debug)]
pub struct SignalingSender {
    key: SignalingKey,
    call_id: Uuid,
    sender: String,
    recipient: String,
    next_seq: u64,
    offer_binding: Option<[u8; 32]>,
    terminated: bool,
}

impl SignalingSender {
    /// New sender for `sender -> recipient` in `call_id`, keyed
    /// from the session secret shared with the recipient.
    ///
    /// # Errors
    ///
    /// Returns an error if the session secret is too short or a
    /// peer id is invalid (see [`SignalingKey::derive`]).
    pub fn new(
        session_secret: &[u8],
        call_id: Uuid,
        sender: &str,
        recipient: &str,
    ) -> Result<Self> {
        Ok(Self {
            key: SignalingKey::derive(session_secret, call_id, sender, recipient)?,
            call_id,
            sender: sender.to_string(),
            recipient: recipient.to_string(),
            next_seq: 1,
            offer_binding: None,
            terminated: false,
        })
    }

    /// Record the peer's verified offer so our answer / ICE /
    /// hangup bind to it. Call this with the
    /// [`VerifiedSignaling`] the receiver returned for the
    /// offer; anything else is rejected.
    ///
    /// # Errors
    ///
    /// Returns an error if `verified` is not an offer for this
    /// call from the expected peer.
    pub fn note_remote_offer(&mut self, verified: &VerifiedSignaling) -> Result<()> {
        let CallSignaling::Offer(offer) = verified.payload() else {
            return Err(MediaError::Invalid(
                "note_remote_offer requires a verified offer".into(),
            ));
        };
        if verified.sender() != self.recipient || verified.call_id() != self.call_id {
            return Err(MediaError::Invalid(
                "verified offer is not for this call".into(),
            ));
        }
        // The offer was verified by this call's receiver, so
        // noting it advances the transcript: our answer / ICE
        // now bind to it. This covers the initial offer, a
        // glare yield, and each renegotiation offer. The
        // call-id check above stops a verified offer from a
        // different call with the same peer rebinding us.
        self.offer_binding = Some(offer_binding_hash(
            self.call_id,
            &self.recipient,
            &self.sender,
            offer,
        ));
        Ok(())
    }

    /// Seal one payload into an authenticated envelope issued
    /// at `now_millis`.
    ///
    /// # Errors
    ///
    /// Returns an error on any non-offer
    /// message before the offer binding is known (send the
    /// offer first, or call
    /// [`SignalingSender::note_remote_offer`]), after hangup,
    /// or on an oversized / fingerprint-less SDP.
    pub fn seal(
        &mut self,
        payload: CallSignaling,
        now_millis: u64,
    ) -> Result<AuthenticatedSignaling> {
        self.seal_inner(payload, now_millis, None)
    }

    /// Like [`SignalingSender::seal`], plus a detached identity
    /// signature over the canonical encoding.
    ///
    /// # Errors
    ///
    /// Same as [`SignalingSender::seal`].
    pub fn seal_signed(
        &mut self,
        payload: CallSignaling,
        now_millis: u64,
        signer: &dyn SignalingSigner,
    ) -> Result<AuthenticatedSignaling> {
        self.seal_inner(payload, now_millis, Some(signer))
    }

    fn seal_inner(
        &mut self,
        payload: CallSignaling,
        now_millis: u64,
        signer: Option<&dyn SignalingSigner>,
    ) -> Result<AuthenticatedSignaling> {
        validate_payload(&payload)?;
        if self.terminated {
            return Err(MediaError::Invalid("signalling already terminated".into()));
        }
        // Sequence availability is checked before any state
        // mutation below, so a failed seal cannot mark an
        // offer sent / the call terminated without producing
        // the envelope.
        let seq = self.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or_else(|| MediaError::Invalid("signalling sequence exhausted".into()))?;
        // An offer chains onto the previous transcript
        // binding (`None` only for the very first offer of
        // the call); every other message binds to the latest
        // known offer. State is committed only after the
        // envelope is built and signed below, so a panicking
        // signer cannot leave the sender half-advanced.
        let (binding, new_binding) = match &payload {
            CallSignaling::Offer(offer) => (
                self.offer_binding,
                Some(offer_binding_hash(
                    self.call_id,
                    &self.sender,
                    &self.recipient,
                    offer,
                )),
            ),
            _ => (
                Some(self.offer_binding.ok_or_else(|| {
                    MediaError::Invalid(
                        "cannot seal non-offer signalling before the offer is known".into(),
                    )
                })?),
                None,
            ),
        };
        let mut envelope = AuthenticatedSignaling {
            version: SIGNALING_VERSION,
            call_id: self.call_id,
            sender: self.sender.clone(),
            recipient: self.recipient.clone(),
            seq,
            issued_millis: now_millis,
            expires_millis: now_millis.saturating_add(MAX_SIGNALING_LIFETIME_MILLIS),
            offer_binding: binding.map(|b| hex_encode(&b)),
            payload,
            tag: String::new(),
            signature: None,
        };
        let canonical = canonical_bytes(&envelope);
        envelope.tag = hex_encode(&self.key.mac(&canonical));
        envelope.signature = signer.map(|s| hex_encode(&s.sign(&canonical)));
        // Commit.
        if matches!(envelope.payload, CallSignaling::Offer(_)) {
            self.offer_binding = new_binding;
        }
        if matches!(
            envelope.payload,
            CallSignaling::Hangup | CallSignaling::Busy | CallSignaling::Decline
        ) {
            self.terminated = true;
        }
        self.next_seq = next_seq;
        Ok(envelope)
    }

    /// Hash of the offer this direction is bound to, once known.
    #[must_use]
    pub fn offer_binding(&self) -> Option<[u8; 32]> {
        self.offer_binding
    }

    /// Whether a hangup has been sealed in this direction.
    #[must_use]
    pub fn is_terminated(&self) -> bool {
        self.terminated
    }
}

/// Receiver half for one call direction. Owns the replay
/// window and the call state checks; one instance per call.
/// Dropping it ends the call — a later frame for the same call
/// id must be rejected by the app as unknown, not re-verified
/// against a fresh receiver (that would reset replay state).
#[derive(Debug)]
pub struct SignalingReceiver {
    key: SignalingKey,
    call_id: Uuid,
    expected_sender: String,
    local_id: String,
    highest_seq: u64,
    window: [u64; 64],
    remote_offer_binding: Option<[u8; 32]>,
    local_offer_binding: Option<[u8; 32]>,
    /// Binding of the offer before the latest one: a glare
    /// renegotiation offer chains onto it (both sides
    /// restarted from the same transcript).
    previous_offer_binding: Option<[u8; 32]>,
    seen_answer: bool,
    terminated: bool,
}

impl SignalingReceiver {
    /// New receiver expecting messages from `expected_sender`
    /// to `local_id` in `call_id`, keyed from the session
    /// secret shared with that peer.
    ///
    /// # Errors
    ///
    /// Returns an error if the session secret is too short or a
    /// peer id is invalid (see [`SignalingKey::derive`]).
    pub fn new(
        session_secret: &[u8],
        call_id: Uuid,
        expected_sender: &str,
        local_id: &str,
    ) -> Result<Self> {
        Ok(Self {
            key: SignalingKey::derive(session_secret, call_id, expected_sender, local_id)?,
            call_id,
            expected_sender: expected_sender.to_string(),
            local_id: local_id.to_string(),
            highest_seq: 0,
            window: [0; 64],
            remote_offer_binding: None,
            local_offer_binding: None,
            previous_offer_binding: None,
            seen_answer: false,
            terminated: false,
        })
    }

    /// Record the offer *we* sent, so the peer's answer / ICE
    /// can be checked against it. Without this, an answer is
    /// rejected (we never offered) and ICE is only accepted
    /// bound to the peer's own offer. Call it again for every
    /// renegotiation (ICE-restart) offer we seal: the answer
    /// to it binds to the new offer, and a fresh answer is
    /// expected for it.
    pub fn note_local_offer(&mut self, offer: &SdpOffer) {
        let binding =
            offer_binding_hash(self.call_id, &self.local_id, &self.expected_sender, offer);
        if self.local_offer_binding != Some(binding) {
            self.previous_offer_binding = self.remote_offer_binding.or(self.local_offer_binding);
            self.local_offer_binding = Some(binding);
            self.seen_answer = false;
        }
    }

    /// Verify one envelope at `now_millis` (MAC only).
    ///
    /// # Errors
    ///
    /// Returns an error — and records nothing — on any failed
    /// check: wrong version/call/sender/recipient, expired or
    /// future-dated, oversized, bad MAC, replayed or
    /// out-of-window sequence, unbound or mis-bound
    /// answer/ICE, duplicate offer/answer, or signalling after
    /// hangup.
    pub fn verify(
        &mut self,
        envelope: &AuthenticatedSignaling,
        now_millis: u64,
    ) -> Result<VerifiedSignaling> {
        self.verify_inner(envelope, now_millis, None, false)
    }

    /// Verify one envelope, additionally checking the detached
    /// identity signature. With `require_signature`, an
    /// unsigned envelope is rejected; a present-but-invalid
    /// signature is always rejected.
    ///
    /// # Errors
    ///
    /// Same as [`SignalingReceiver::verify`], plus signature
    /// failures.
    pub fn verify_signed(
        &mut self,
        envelope: &AuthenticatedSignaling,
        now_millis: u64,
        verifier: &dyn SignalingVerifier,
        require_signature: bool,
    ) -> Result<VerifiedSignaling> {
        self.verify_inner(envelope, now_millis, Some(verifier), require_signature)
    }

    fn verify_inner(
        &mut self,
        envelope: &AuthenticatedSignaling,
        now_millis: u64,
        verifier: Option<&dyn SignalingVerifier>,
        require_signature: bool,
    ) -> Result<VerifiedSignaling> {
        // Cheap structural checks before any cryptography.
        if envelope.version != SIGNALING_VERSION {
            return Err(invalid("unsupported signalling version"));
        }
        if envelope.call_id != self.call_id
            || envelope.sender != self.expected_sender
            || envelope.recipient != self.local_id
        {
            return Err(invalid("signalling not addressed to this call"));
        }
        if envelope.seq == 0 {
            return Err(invalid("signalling sequence must start at 1"));
        }
        if envelope.expires_millis < envelope.issued_millis
            || envelope.expires_millis - envelope.issued_millis > MAX_SIGNALING_LIFETIME_MILLIS
        {
            return Err(invalid("signalling lifetime too long"));
        }
        if now_millis > envelope.expires_millis {
            return Err(invalid("signalling expired"));
        }
        if envelope.issued_millis > now_millis.saturating_add(MAX_CLOCK_SKEW_MILLIS) {
            return Err(invalid("signalling issued in the future"));
        }
        // Only O(1) size bounds before authentication (they
        // cap the canonical-encoding copy); the SDP scan and
        // ICE JSON parse in `validate_payload` run after the
        // MAC/signature pass, so an unauthenticated frame
        // cannot force that work.
        validate_payload_size(&envelope.payload)?;
        let binding = match &envelope.offer_binding {
            Some(hex) => {
                Some(hex_decode_32(hex).ok_or_else(|| invalid("malformed offer binding"))?)
            }
            None => None,
        };
        // Authentication. Tag comparison is constant-time
        // (blake3::Hash equality).
        let canonical = canonical_bytes(envelope);
        let presented =
            hex_decode_32(&envelope.tag).ok_or_else(|| invalid("malformed signalling tag"))?;
        if blake3::Hash::from(presented) != blake3::Hash::from(self.key.mac(&canonical)) {
            return Err(invalid("signalling authentication failed"));
        }
        match (&envelope.signature, verifier) {
            (Some(hex), Some(verifier)) => {
                // Bound the hex length before decoding, so an
                // oversized signature cannot force a
                // proportional allocation first.
                if hex.is_empty() || hex.len() > 128 * 1024 {
                    return Err(invalid("signalling signature size out of range"));
                }
                let signature =
                    hex_decode(hex).ok_or_else(|| invalid("malformed signalling signature"))?;
                if signature.is_empty() || signature.len() > 64 * 1024 {
                    return Err(invalid("signalling signature size out of range"));
                }
                if !verifier.verify(&canonical, &signature) {
                    return Err(invalid("signalling signature verification failed"));
                }
            }
            (None, _) if require_signature => {
                return Err(invalid("signalling signature required but absent"));
            }
            (Some(_), None) if require_signature => {
                return Err(invalid("no signalling verifier configured"));
            }
            _ => {}
        }
        validate_payload(&envelope.payload)?;
        self.check_state_and_binding(envelope, binding)?;
        // Replay window last: only authenticated, in-state
        // frames consume sequence numbers.
        self.check_and_mark_seq(envelope.seq)?;
        // Commit state.
        match &envelope.payload {
            CallSignaling::Offer(offer) => {
                self.previous_offer_binding =
                    self.remote_offer_binding.or(self.local_offer_binding);
                self.remote_offer_binding = Some(offer_binding_hash(
                    self.call_id,
                    &self.expected_sender,
                    &self.local_id,
                    offer,
                ));
                // A renegotiation offer expects a fresh answer.
                self.seen_answer = false;
            }
            CallSignaling::Answer(_) => self.seen_answer = true,
            // Busy/Decline end the call exactly like a
            // hangup: nothing may follow them on this id.
            CallSignaling::Hangup | CallSignaling::Busy | CallSignaling::Decline => {
                self.terminated = true;
            }
            CallSignaling::Ringing
            | CallSignaling::IceCandidate(_)
            | CallSignaling::ScreenShare(_)
            | CallSignaling::KeyframeRequest
            | CallSignaling::Hold { .. }
            | CallSignaling::MediaState { .. }
            // slice6
            | CallSignaling::MediaChangeRequest { .. }
            | CallSignaling::MediaChangeResponse { .. }
            | CallSignaling::SteppedAway(_) => {}
        }
        Ok(VerifiedSignaling {
            payload: envelope.payload.clone(),
            seq: envelope.seq,
            call_id: envelope.call_id,
            sender: envelope.sender.clone(),
            offer_binding: binding,
        })
    }

    /// Whether a hangup has been verified in this direction.
    #[must_use]
    pub fn is_terminated(&self) -> bool {
        self.terminated
    }

    fn check_state_and_binding(
        &self,
        envelope: &AuthenticatedSignaling,
        binding: Option<[u8; 32]>,
    ) -> Result<()> {
        // State + binding checks (still before consuming the
        // sequence number, so a rejected frame cannot burn it).
        if self.terminated {
            return Err(invalid("signalling after terminal response"));
        }
        // Latest known offer either direction; ICE / screen
        // share / hangup bind to it (hangup also to the
        // previous one, so a hangup sealed just before a
        // renegotiation offer crossed it still ends the call).
        let latest = self.remote_offer_binding.or(self.local_offer_binding);
        match &envelope.payload {
            CallSignaling::Offer(_) => match binding {
                // First offer of the call (initial ring or
                // initial glare): no transcript to chain onto,
                // and we must not have seen a remote offer yet.
                None => {
                    if self.remote_offer_binding.is_some() {
                        return Err(invalid("unchained offer after the first offer"));
                    }
                }
                // Renegotiation: must chain onto the latest
                // transcript, or onto the previous one when
                // both sides restarted simultaneously (glare).
                Some(b) => {
                    if Some(b) != latest && Some(b) != self.previous_offer_binding {
                        return Err(invalid("renegotiation offer not chained to the call"));
                    }
                }
            },
            CallSignaling::Answer(_) => {
                if self.seen_answer {
                    return Err(invalid("duplicate answer on one call id"));
                }
                match (binding, self.local_offer_binding) {
                    (Some(b), Some(local)) if b == local => {}
                    _ => return Err(invalid("answer not bound to our offer")),
                }
            }
            CallSignaling::Ringing => {
                // A ringing ack binds to OUR offer, exactly
                // like an answer: the callee seals it bound
                // to the offer it received, so an ack for
                // another call (or a forged one) never shows
                // "Ringing". Duplicates are allowed (offer
                // retransmit refresh re-acks); the app
                // transition is idempotent.
                match (binding, self.local_offer_binding) {
                    (Some(b), Some(local)) if b == local => {}
                    _ => return Err(invalid("ringing ack not bound to our offer")),
                }
            }
            // In-call media feedback/state: bound to the
            // offer like ICE, so it can only ever act on
            // the live call it was sealed for.
            CallSignaling::IceCandidate(_)
            | CallSignaling::ScreenShare(_)
            | CallSignaling::KeyframeRequest
            | CallSignaling::Hold { .. }
            | CallSignaling::MediaState { .. }
            // slice6: consent/stepped-away bind to the live
            // offer like other in-call state.
            | CallSignaling::MediaChangeRequest { .. }
            | CallSignaling::MediaChangeResponse { .. }
            | CallSignaling::SteppedAway(_) => {
                // Bound to the latest offer, or to either
                // side's latest offer during glare (each side
                // trickles bound to its own offer until the
                // yield is noted).
                let known = [self.remote_offer_binding, self.local_offer_binding];
                match binding {
                    Some(b) if known.contains(&Some(b)) => {}
                    _ => return Err(invalid("signalling not bound to the call offer")),
                }
            }
            // Terminal responses bind like a hangup
            // (latest or previous offer), so a busy/decline
            // sealed against the offer it refuses can never
            // be replayed onto another call.
            CallSignaling::Hangup | CallSignaling::Busy | CallSignaling::Decline => {
                let known = [
                    self.remote_offer_binding,
                    self.local_offer_binding,
                    self.previous_offer_binding,
                ];
                match binding {
                    Some(b) if known.contains(&Some(b)) => {}
                    _ => return Err(invalid("hangup not bound to the call offer")),
                }
            }
        }
        Ok(())
    }

    fn check_and_mark_seq(&mut self, seq: u64) -> Result<()> {
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= REPLAY_WINDOW {
                self.window = [0; 64];
            } else {
                shift_window(&mut self.window, shift);
            }
            self.highest_seq = seq;
            self.window[0] |= 1;
            return Ok(());
        }
        let behind = self.highest_seq - seq;
        if behind >= REPLAY_WINDOW {
            return Err(invalid("signalling sequence too old (replay window)"));
        }
        let word = usize::try_from(behind / 64).unwrap_or(usize::MAX);
        let bit = 1u64 << (behind % 64);
        if (self.window[word] & bit) != 0 {
            return Err(invalid("replayed signalling sequence"));
        }
        self.window[word] |= bit;
        Ok(())
    }
}

fn shift_window(window: &mut [u64; 64], shift: u64) {
    // Bit `behind` lives at window[behind/64] bit behind%64,
    // so ageing by `shift` moves bit b to b+shift: a word
    // shift plus a bit shift, O(words) not O(window).
    let word_shift = usize::try_from(shift / 64).unwrap_or(usize::MAX);
    let bit_shift = u32::try_from(shift % 64).unwrap_or(0);
    let mut aged = [0u64; 64];
    for (index, word) in window.iter().enumerate() {
        let target = index + word_shift;
        if target >= aged.len() {
            break;
        }
        aged[target] |= word << bit_shift;
        if bit_shift != 0 && target + 1 < aged.len() {
            aged[target + 1] |= word >> (64 - bit_shift);
        }
    }
    *window = aged;
}

/// Hash binding an answer / ICE / hangup to one specific
/// offer (and therefore to the DTLS fingerprint inside it).
#[must_use]
pub fn offer_binding_hash(
    call_id: Uuid,
    offer_sender: &str,
    offer_recipient: &str,
    offer: &SdpOffer,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(OFFER_BINDING_CONTEXT);
    push_field(&mut hasher, call_id.as_bytes());
    push_field(&mut hasher, offer_sender.as_bytes());
    push_field(&mut hasher, offer_recipient.as_bytes());
    push_field(&mut hasher, offer.sdp_type.as_bytes());
    push_field(&mut hasher, offer.sdp.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Session-level SDP attribute negotiating direct (1:1)
/// post-quantum media sealing (`SFrame` under a secret
/// derived from the hybrid session; see
/// `sframe::derive_direct_call_secret`). It rides inside
/// the hybrid-signed, MAC-authenticated SDP, so stripping
/// or injecting it breaks signalling authentication —
/// there is no silent downgrade by a third party. The
/// caller adds it to an offer only when the callee's
/// advertised capabilities say it is supported (an older
/// peer never sees it and the call stays plain
/// DTLS-SRTP); the callee echoes it in the answer only
/// when the offer carried it, and each side arms sealing
/// exactly when the peer's SDP carried it. The WebRTC
/// stack never sees the line: `sanitize_remote_sdp`
/// strips it before `set_remote_description`.
pub const DIRECT_PQ_MEDIA_SDP_ATTRIBUTE: &str = "a=x-aether-pq-media:1";

/// Whether `sdp` advertises direct post-quantum media
/// sealing: exactly one attribute line, exactly the v1
/// value. Duplicates or another version do not count —
/// the call then stays on plain DTLS-SRTP rather than
/// guessing at a negotiation this build does not speak.
#[must_use]
pub fn sdp_advertises_direct_pq_media(sdp: &str) -> bool {
    sdp.lines()
        .filter(|line| line.trim() == DIRECT_PQ_MEDIA_SDP_ATTRIBUTE)
        .count()
        == 1
}

/// Return `sdp` with the direct post-quantum media
/// attribute inserted in the session section (before the
/// first `m=` line). Idempotent: an SDP already carrying
/// the attribute is returned unchanged, so a re-sealed
/// offer can never accumulate duplicates.
#[must_use]
pub fn sdp_with_direct_pq_media(sdp: &str) -> String {
    if sdp_advertises_direct_pq_media(sdp) {
        return sdp.to_string();
    }
    let mut out = String::with_capacity(sdp.len() + DIRECT_PQ_MEDIA_SDP_ATTRIBUTE.len() + 2);
    let mut inserted = false;
    for line in sdp.lines() {
        if !inserted && line.trim_start().starts_with("m=") {
            out.push_str(DIRECT_PQ_MEDIA_SDP_ATTRIBUTE);
            out.push_str("\r\n");
            inserted = true;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if !inserted {
        out.push_str(DIRECT_PQ_MEDIA_SDP_ATTRIBUTE);
        out.push_str("\r\n");
    }
    out
}

/// Extract and normalise the DTLS fingerprint
/// (`a=fingerprint:sha-256 AA:BB:...`) from SDP. Returns the
/// lowercase hex without colons, or `None` if absent/malformed.
/// The app should compare this against the fingerprint in the
/// authenticated offer/answer before trusting media — in
/// practice the offer binding already pins it.
#[must_use]
pub fn sdp_dtls_fingerprint(sdp: &str) -> Option<String> {
    for line in sdp.lines() {
        let Some(rest) = line.trim().strip_prefix("a=fingerprint:") else {
            continue;
        };
        let (algorithm, value) = rest.split_once(char::is_whitespace)?;
        if !algorithm.eq_ignore_ascii_case("sha-256") {
            return None;
        }
        let hex: String = value
            .trim()
            .chars()
            .filter(|c| *c != ':')
            .collect::<String>()
            .to_ascii_lowercase();
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hex);
        }
        return None;
    }
    None
}

/// O(1) size bounds only, safe to run on an
/// unauthenticated envelope before the MAC check.
fn validate_payload_size(payload: &CallSignaling) -> Result<()> {
    match payload {
        CallSignaling::Offer(offer) | CallSignaling::Answer(offer) => {
            if offer.sdp.is_empty() || offer.sdp.len() > MAX_SDP_BYTES {
                return Err(invalid("SDP size out of range"));
            }
        }
        CallSignaling::IceCandidate(json) => {
            if json.is_empty() || json.len() > MAX_ICE_BYTES {
                return Err(invalid("ICE candidate size out of range"));
            }
        }
        CallSignaling::Ringing
        | CallSignaling::Hangup
        | CallSignaling::Busy
        | CallSignaling::Decline
        | CallSignaling::Hold { .. }
        | CallSignaling::ScreenShare(_)
        | CallSignaling::KeyframeRequest
        | CallSignaling::MediaState { .. }
        // slice6
        | CallSignaling::MediaChangeRequest { .. }
        | CallSignaling::MediaChangeResponse { .. }
        | CallSignaling::SteppedAway(_) => {}
    }
    Ok(())
}

fn validate_payload(payload: &CallSignaling) -> Result<()> {
    match payload {
        CallSignaling::Offer(offer) => validate_sdp(offer, "offer"),
        CallSignaling::Answer(answer) => validate_sdp(answer, "answer"),
        CallSignaling::IceCandidate(json) => {
            if json.is_empty() || json.len() > MAX_ICE_BYTES {
                return Err(invalid("ICE candidate size out of range"));
            }
            // Strict shape: a JSON object carrying only the
            // known ICE-init fields. A candidate aimed at a
            // disallowed address (loopback, metadata,
            // multicast, a hostname) is refused here;
            // `handle_ice_candidate` drops it again at the
            // ICE agent as the second layer. A missing/empty
            // candidate is the end-of-candidates marker.
            let value: serde_json::Value =
                serde_json::from_str(json).map_err(|_| invalid("malformed ICE candidate JSON"))?;
            let object = value
                .as_object()
                .ok_or_else(|| invalid("ICE candidate JSON is not an object"))?;
            for (key, field) in object {
                match key.as_str() {
                    "candidate" => {
                        let candidate = field
                            .as_str()
                            .ok_or_else(|| invalid("ICE candidate is not a string"))?;
                        if !candidate.is_empty()
                            && !crate::webrtc::remote_ice_candidate_allowed(candidate)
                        {
                            return Err(invalid("ICE candidate address not allowed"));
                        }
                    }
                    "sdpMid" | "usernameFragment" | "url" => {
                        if !field.is_null() && field.as_str().is_none_or(|text| text.len() > 512) {
                            return Err(invalid("ICE candidate field out of range"));
                        }
                    }
                    "sdpMLineIndex" => {
                        if !field.is_null()
                            && field
                                .as_u64()
                                .is_none_or(|index| index > u64::from(u16::MAX))
                        {
                            return Err(invalid("ICE candidate m-line index out of range"));
                        }
                    }
                    _ => return Err(invalid("unknown ICE candidate field")),
                }
            }
            Ok(())
        }
        CallSignaling::Ringing
        | CallSignaling::Hangup
        | CallSignaling::Busy
        | CallSignaling::Decline
        | CallSignaling::Hold { .. }
        | CallSignaling::ScreenShare(_)
        | CallSignaling::KeyframeRequest
        | CallSignaling::MediaState { .. }
        // slice6
        | CallSignaling::MediaChangeRequest { .. }
        | CallSignaling::MediaChangeResponse { .. }
        | CallSignaling::SteppedAway(_) => Ok(()),
    }
}

fn validate_sdp(offer: &SdpOffer, expected_type: &str) -> Result<()> {
    if offer.sdp_type != expected_type {
        return Err(invalid("SDP type does not match signalling kind"));
    }
    if offer.sdp.is_empty() || offer.sdp.len() > MAX_SDP_BYTES {
        return Err(invalid("SDP size out of range"));
    }
    let fingerprint = sdp_dtls_fingerprint(&offer.sdp)
        .ok_or_else(|| invalid("SDP without a valid DTLS fingerprint"))?;
    // Every fingerprint line must be that same SHA-256
    // fingerprint: a second, different (or weaker-algorithm)
    // fingerprint on another m-line would leave which DTLS
    // identity is authenticated up to stack parsing order.
    // SDES `a=crypto` is refused outright (key material in
    // SDP is a downgrade from DTLS-SRTP), every m-line must
    // be DTLS-SRTP, and inline candidates obey the same
    // address policy as trickled ones.
    let mut media_sections = 0usize;
    let mut candidates = 0usize;
    let mut lines = 0usize;
    for line in offer.sdp.lines() {
        lines += 1;
        if lines > 4096 {
            return Err(invalid("SDP has too many lines"));
        }
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("a=fingerprint:") {
            let Some((algorithm, value)) = rest.split_once(char::is_whitespace) else {
                return Err(invalid("malformed SDP fingerprint"));
            };
            let hex: String = value
                .trim()
                .chars()
                .filter(|c| *c != ':')
                .collect::<String>()
                .to_ascii_lowercase();
            if !algorithm.eq_ignore_ascii_case("sha-256") || hex != fingerprint {
                return Err(invalid("inconsistent SDP DTLS fingerprints"));
            }
        } else if line.starts_with("a=crypto:") {
            return Err(invalid("SDP with SDES crypto is not accepted"));
        } else if line.starts_with("a=candidate:") {
            candidates += 1;
            if candidates > 256 {
                return Err(invalid("SDP has too many candidates"));
            }
            if !crate::webrtc::remote_ice_candidate_allowed(line) {
                return Err(invalid("SDP candidate address not allowed"));
            }
        } else if let Some(rest) = line.strip_prefix("c=") {
            // Connection address: unspecified or a probeable
            // address only — never loopback/metadata, which
            // some stacks synthesise into a default candidate.
            let address = rest.split_whitespace().nth(2).unwrap_or_default();
            let unspecified = address == "0.0.0.0" || address == "::";
            if !unspecified
                && !crate::webrtc::remote_ice_candidate_allowed(&format!(
                    "candidate:1 1 udp 1 {address} 9 typ host"
                ))
            {
                return Err(invalid("SDP connection address not allowed"));
            }
        } else if let Some(rest) = line.strip_prefix("a=rtcp:") {
            // a=rtcp:<port> IN IP4 <addr> — same probe policy.
            if let Some(address) = rest.split_whitespace().nth(3)
                && address != "0.0.0.0"
                && address != "::"
                && !crate::webrtc::remote_ice_candidate_allowed(&format!(
                    "candidate:1 1 udp 1 {address} 9 typ host"
                ))
            {
                return Err(invalid("SDP rtcp address not allowed"));
            }
        } else if let Some(rest) = line.strip_prefix("m=") {
            media_sections += 1;
            if media_sections > 16 {
                return Err(invalid("SDP has too many media sections"));
            }
            // m=<media> <port> <proto> <fmt>... — proto is a
            // slash-token list; match whole tokens, not
            // substrings an attacker can embed in a bogus proto.
            let proto = rest.split_whitespace().nth(2).unwrap_or_default();
            let tokens: Vec<&str> = proto.split('/').collect();
            let dtls_srtp = tokens.iter().any(|t| *t == "SAVP" || *t == "SAVPF")
                && tokens.iter().any(|t| *t == "DTLS" || *t == "TLS");
            let sctp_over_dtls = tokens.contains(&"DTLS") && tokens.contains(&"SCTP");
            if !dtls_srtp && !sctp_over_dtls {
                return Err(invalid("SDP media section is not DTLS-SRTP"));
            }
        }
    }
    if media_sections == 0 {
        return Err(invalid("SDP without a media section"));
    }
    Ok(())
}

fn check_peer_id(peer_id: &str) -> Result<()> {
    if peer_id.is_empty() || peer_id.len() > MAX_PEER_ID_BYTES {
        return Err(invalid("peer id size out of range"));
    }
    Ok(())
}

fn invalid(message: &str) -> MediaError {
    MediaError::Invalid(message.into())
}

/// Length-prefixed field into a hasher (no concatenation
/// ambiguity between adjacent fields).
fn push_field(hasher: &mut blake3::Hasher, field: &[u8]) {
    hasher.update(&u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
    hasher.update(field);
}

/// Canonical, length-prefixed encoding of everything except
/// the tag/signature themselves. This exact byte string is
/// what the MAC and the detached signature cover.
fn canonical_bytes(envelope: &AuthenticatedSignaling) -> Vec<u8> {
    let mut out = Vec::new();
    let mut field = |bytes: &[u8]| {
        out.extend_from_slice(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
        out.extend_from_slice(bytes);
    };
    field(b"aether call signaling v2");
    field(&[envelope.version]);
    field(envelope.call_id.as_bytes());
    field(envelope.sender.as_bytes());
    field(envelope.recipient.as_bytes());
    field(&envelope.seq.to_be_bytes());
    field(&envelope.issued_millis.to_be_bytes());
    field(&envelope.expires_millis.to_be_bytes());
    match &envelope.offer_binding {
        Some(binding) => {
            field(&[1]);
            field(binding.as_bytes());
        }
        None => field(&[0]),
    }
    match &envelope.payload {
        CallSignaling::Offer(offer) => {
            field(b"offer");
            field(offer.sdp_type.as_bytes());
            field(offer.sdp.as_bytes());
        }
        CallSignaling::Answer(answer) => {
            field(b"answer");
            field(answer.sdp_type.as_bytes());
            field(answer.sdp.as_bytes());
        }
        CallSignaling::IceCandidate(json) => {
            field(b"ice");
            field(json.as_bytes());
        }
        CallSignaling::Ringing => field(b"ringing"),
        CallSignaling::Hangup => field(b"hangup"),
        CallSignaling::Busy => field(b"busy"),
        CallSignaling::Decline => field(b"decline"),
        CallSignaling::Hold { held } => {
            field(b"hold");
            field(&[u8::from(*held)]);
        }
        CallSignaling::ScreenShare(sharing) => {
            field(b"screen-share");
            field(&[u8::from(*sharing)]);
        }
        CallSignaling::KeyframeRequest => field(b"keyframe-request"),
        CallSignaling::MediaState { muted, video_on } => {
            field(b"media-state");
            field(&[u8::from(*muted), u8::from(*video_on)]);
        }
        // slice6: consent + stepped-away are MAC/signature
        // covered exactly like every other payload.
        CallSignaling::MediaChangeRequest { request_id } => {
            field(b"media-change-request");
            field(request_id.as_bytes());
        }
        CallSignaling::MediaChangeResponse {
            request_id,
            accepted,
        } => {
            field(b"media-change-response");
            field(request_id.as_bytes());
            field(&[u8::from(*accepted)]);
        }
        CallSignaling::SteppedAway(away) => {
            field(b"stepped-away");
            field(&[u8::from(*away)]);
        }
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((hex_value(pair[0])? << 4) | hex_value(pair[1])?);
    }
    Some(out)
}

fn hex_decode_32(text: &str) -> Option<[u8; 32]> {
    // Length first: decoding an attacker-sized hex string
    // (tag / offer binding) would allocate half its length
    // before the size check ever ran.
    if text.len() != 64 {
        return None;
    }
    let decoded = hex_decode(text)?;
    decoded.try_into().ok()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";
    const NOW: u64 = 1_700_000_000_000;

    fn sdp(kind: &str, fingerprint_byte: &str) -> SdpOffer {
        let fingerprint = vec![fingerprint_byte; 32].join(":");
        SdpOffer {
            sdp_type: kind.into(),
            sdp: format!(
                "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 {fingerprint}\r\n"
            ),
        }
    }

    fn pair() -> (Uuid, SignalingSender, SignalingReceiver) {
        let call_id = Uuid::now_v7();
        let sender = SignalingSender::new(SECRET, call_id, "alice", "bob").unwrap();
        let receiver = SignalingReceiver::new(SECRET, call_id, "alice", "bob").unwrap();
        (call_id, sender, receiver)
    }

    #[test]
    fn direct_pq_media_sdp_attribute_negotiation() {
        let offer = sdp("offer", "AA");
        assert!(!sdp_advertises_direct_pq_media(&offer.sdp));
        let advertised = sdp_with_direct_pq_media(&offer.sdp);
        assert!(sdp_advertises_direct_pq_media(&advertised));
        // Session section: before the first m= line.
        assert!(
            advertised.find(DIRECT_PQ_MEDIA_SDP_ATTRIBUTE).unwrap()
                < advertised.find("m=audio").unwrap()
        );
        // Idempotent, and an advertised offer still seals
        // and verifies (the attribute is inside the MAC +
        // signature canonical bytes via the SDP).
        assert_eq!(sdp_with_direct_pq_media(&advertised), advertised);
        let (_, mut alice_tx, mut bob_rx) = pair();
        let env = alice_tx
            .seal(
                CallSignaling::Offer(SdpOffer {
                    sdp_type: "offer".into(),
                    sdp: advertised,
                }),
                NOW,
            )
            .unwrap();
        assert!(bob_rx.verify(&env, NOW).is_ok());
        // Duplicates and other versions do not count as
        // negotiation.
        let duplicated = format!(
            "{DIRECT_PQ_MEDIA_SDP_ATTRIBUTE}\r\n{DIRECT_PQ_MEDIA_SDP_ATTRIBUTE}\r\n{}",
            offer.sdp
        );
        assert!(!sdp_advertises_direct_pq_media(&duplicated));
        assert!(!sdp_advertises_direct_pq_media(
            "v=0\r\na=x-aether-pq-media:2\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
        ));
    }

    #[test]
    fn offer_answer_ice_hangup_round_trip() {
        let (call_id, mut alice_tx, mut bob_rx) = pair();
        let offer = sdp("offer", "AA");
        let offer_env = alice_tx
            .seal(CallSignaling::Offer(offer.clone()), NOW)
            .unwrap();
        let verified_offer = bob_rx.verify(&offer_env, NOW).unwrap();
        assert_eq!(verified_offer.seq(), 1);

        // Bob answers, bound to Alice's offer; Alice verifies
        // against the offer she sent.
        let mut bob_tx = SignalingSender::new(SECRET, call_id, "bob", "alice").unwrap();
        bob_tx.note_remote_offer(&verified_offer).unwrap();
        let mut alice_rx = SignalingReceiver::new(SECRET, call_id, "bob", "alice").unwrap();
        alice_rx.note_local_offer(&offer);
        // Bob's device is ringing: the ack binds to Alice's
        // offer and verifies only for a receiver that noted
        // that offer — an unbound ack proves nothing.
        let ringing_env = bob_tx.seal(CallSignaling::Ringing, NOW).unwrap();
        let mut unbound_rx = SignalingReceiver::new(SECRET, call_id, "bob", "alice").unwrap();
        assert!(unbound_rx.verify(&ringing_env, NOW).is_err());
        assert!(matches!(
            alice_rx.verify(&ringing_env, NOW).unwrap().payload(),
            CallSignaling::Ringing
        ));
        let answer_env = bob_tx
            .seal(CallSignaling::Answer(sdp("answer", "BB")), NOW)
            .unwrap();
        assert!(matches!(
            alice_rx.verify(&answer_env, NOW).unwrap().payload(),
            CallSignaling::Answer(_)
        ));

        // Trickle ICE both ways, then hangup; nothing after.
        let ice = alice_tx
            .seal(
                CallSignaling::IceCandidate("{\"candidate\":\"candidate:1 1 udp 2130706431 192.168.1.2 54321 typ host\",\"sdpMid\":\"0\",\"sdpMLineIndex\":0}".into()),
                NOW,
            )
            .unwrap();
        bob_rx.verify(&ice, NOW).unwrap();
        let hangup = alice_tx.seal(CallSignaling::Hangup, NOW).unwrap();
        bob_rx.verify(&hangup, NOW).unwrap();
        assert!(alice_tx.seal(CallSignaling::Hangup, NOW).is_err());
    }

    #[test]
    fn busy_decline_hold_round_trip_and_terminal() {
        // Hold is in-call state: bound to the offer,
        // non-terminal both ways.
        let (call_id, mut alice_tx, mut bob_rx) = pair();
        let offer = sdp("offer", "AA");
        let offer_env = alice_tx
            .seal(CallSignaling::Offer(offer.clone()), NOW)
            .unwrap();
        let verified_offer = bob_rx.verify(&offer_env, NOW).unwrap();
        let mut bob_tx = SignalingSender::new(SECRET, call_id, "bob", "alice").unwrap();
        bob_tx.note_remote_offer(&verified_offer).unwrap();
        let mut alice_rx = SignalingReceiver::new(SECRET, call_id, "bob", "alice").unwrap();
        alice_rx.note_local_offer(&offer);
        let answer_env = bob_tx
            .seal(CallSignaling::Answer(sdp("answer", "BB")), NOW)
            .unwrap();
        alice_rx.verify(&answer_env, NOW).unwrap();
        for held in [true, false] {
            let env = bob_tx.seal(CallSignaling::Hold { held }, NOW).unwrap();
            assert!(matches!(
                alice_rx.verify(&env, NOW).unwrap().payload(),
                CallSignaling::Hold { held: got } if *got == held
            ));
        }
        assert!(!bob_tx.is_terminated());
        assert!(!alice_rx.is_terminated());

        // Busy and Decline are terminal like Hangup: bound
        // to the refused offer, nothing seals or verifies
        // after them on that direction.
        for terminal in [CallSignaling::Busy, CallSignaling::Decline] {
            let (call_id, mut alice_tx, mut bob_rx) = pair();
            let offer = sdp("offer", "AA");
            let offer_env = alice_tx
                .seal(CallSignaling::Offer(offer.clone()), NOW)
                .unwrap();
            let verified_offer = bob_rx.verify(&offer_env, NOW).unwrap();
            let mut bob_tx = SignalingSender::new(SECRET, call_id, "bob", "alice").unwrap();
            bob_tx.note_remote_offer(&verified_offer).unwrap();
            let mut alice_rx = SignalingReceiver::new(SECRET, call_id, "bob", "alice").unwrap();
            alice_rx.note_local_offer(&offer);
            // Unbound receiver (never noted our offer)
            // cannot be busy/declined by a replay.
            let env = bob_tx.seal(terminal.clone(), NOW).unwrap();
            let mut unbound_rx = SignalingReceiver::new(SECRET, call_id, "bob", "alice").unwrap();
            assert!(unbound_rx.verify(&env, NOW).is_err());
            assert_eq!(alice_rx.verify(&env, NOW).unwrap().payload(), &terminal);
            assert!(bob_tx.is_terminated());
            assert!(alice_rx.is_terminated());
            assert!(bob_tx.seal(CallSignaling::Hangup, NOW).is_err());
        }
    }

    #[test]
    fn tampered_or_wrong_key_or_reflected_frames_rejected() {
        let (call_id, mut alice_tx, mut bob_rx) = pair();
        let env = alice_tx
            .seal(CallSignaling::Offer(sdp("offer", "AA")), NOW)
            .unwrap();

        // Tampered SDP (fingerprint swap) breaks the MAC.
        let mut tampered = env.clone();
        if let CallSignaling::Offer(offer) = &mut tampered.payload {
            offer.sdp = offer.sdp.replace("AA", "CC");
        }
        assert!(bob_rx.verify(&tampered, NOW).is_err());

        // Stranger without the session secret cannot forge.
        let mut mallory =
            SignalingSender::new(b"ffffffffffffffffffffffffffffffff", call_id, "alice", "bob")
                .unwrap();
        let forged = mallory
            .seal(CallSignaling::Offer(sdp("offer", "DD")), NOW)
            .unwrap();
        assert!(bob_rx.verify(&forged, NOW).is_err());

        // Reflection: Alice's own frame back at Alice.
        let mut alice_rx = SignalingReceiver::new(SECRET, call_id, "bob", "alice").unwrap();
        assert!(alice_rx.verify(&env, NOW).is_err());

        // Wrong call id / wrong recipient.
        let mut other_call =
            SignalingReceiver::new(SECRET, Uuid::now_v7(), "alice", "bob").unwrap();
        assert!(other_call.verify(&env, NOW).is_err());

        // The genuine frame still verifies (rejections above
        // must not have consumed sequence state).
        bob_rx.verify(&env, NOW).unwrap();
    }

    #[test]
    fn replay_expired_and_duplicate_offer_rejected() {
        let (_call_id, mut alice_tx, mut bob_rx) = pair();
        let env = alice_tx
            .seal(CallSignaling::Offer(sdp("offer", "AA")), NOW)
            .unwrap();
        bob_rx.verify(&env, NOW).unwrap();
        // Exact replay.
        assert!(bob_rx.verify(&env, NOW).is_err());
        // A renegotiation offer chains onto the first and
        // verifies; an unchained second offer (ring-again /
        // splice) is rejected by state.
        let restart = alice_tx
            .seal(CallSignaling::Offer(sdp("offer", "AA")), NOW)
            .unwrap();
        assert!(restart.offer_binding.is_some());
        bob_rx.verify(&restart, NOW).unwrap();
        let mut unchained = restart.clone();
        unchained.offer_binding = None;
        unchained.seq += 100;
        assert!(bob_rx.verify(&unchained, NOW).is_err());
        // Expired frame.
        let ice = alice_tx
            .seal(CallSignaling::IceCandidate("{}".into()), NOW)
            .unwrap();
        assert!(
            bob_rx
                .verify(&ice, NOW + MAX_SIGNALING_LIFETIME_MILLIS + 1)
                .is_err()
        );
        // Future-dated beyond skew.
        assert!(
            bob_rx
                .verify(&ice, NOW - MAX_CLOCK_SKEW_MILLIS - 1)
                .is_err()
        );
        // Still valid in-window (failed checks burn nothing).
        bob_rx.verify(&ice, NOW).unwrap();
    }

    #[test]
    fn out_of_order_ice_within_window_accepted_once() {
        let (_call_id, mut alice_tx, mut bob_rx) = pair();
        let offer = alice_tx
            .seal(CallSignaling::Offer(sdp("offer", "AA")), NOW)
            .unwrap();
        bob_rx.verify(&offer, NOW).unwrap();
        let mut ices = Vec::new();
        for _i in 0..10 {
            ices.push(
                alice_tx
                    .seal(CallSignaling::IceCandidate("{}".into()), NOW)
                    .unwrap(),
            );
        }
        // Deliver reversed: all accepted exactly once.
        for env in ices.iter().rev() {
            bob_rx.verify(env, NOW).unwrap();
        }
        for env in &ices {
            assert!(bob_rx.verify(env, NOW).is_err());
        }
    }

    #[test]
    fn unbound_or_misbound_answer_and_ice_rejected() {
        let (call_id, mut alice_tx, mut bob_rx) = pair();
        let offer = sdp("offer", "AA");
        let offer_env = alice_tx
            .seal(CallSignaling::Offer(offer.clone()), NOW)
            .unwrap();
        let verified = bob_rx.verify(&offer_env, NOW).unwrap();

        // Bob's sender refuses ICE before he has noted the offer.
        let mut bob_tx = SignalingSender::new(SECRET, call_id, "bob", "alice").unwrap();
        assert!(
            bob_tx
                .seal(CallSignaling::IceCandidate("{}".into()), NOW)
                .is_err()
        );
        bob_tx.note_remote_offer(&verified).unwrap();

        // Alice never noted her local offer -> answer rejected.
        let answer_env = bob_tx
            .seal(CallSignaling::Answer(sdp("answer", "BB")), NOW)
            .unwrap();
        let mut alice_rx = SignalingReceiver::new(SECRET, call_id, "bob", "alice").unwrap();
        assert!(alice_rx.verify(&answer_env, NOW).is_err());
        // Noted a *different* offer -> still rejected.
        alice_rx.note_local_offer(&sdp("offer", "EE"));
        assert!(alice_rx.verify(&answer_env, NOW).is_err());
        // The real offer -> accepted, duplicate rejected.
        alice_rx.note_local_offer(&offer);
        alice_rx.verify(&answer_env, NOW).unwrap();
        assert!(alice_rx.verify(&answer_env, NOW).is_err());
    }

    struct TestSigner;
    impl SignalingSigner for TestSigner {
        fn sign(&self, message: &[u8]) -> Vec<u8> {
            blake3::keyed_hash(&[7u8; 32], message).as_bytes().to_vec()
        }
    }
    struct TestVerifier;
    impl SignalingVerifier for TestVerifier {
        fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
            signature == blake3::keyed_hash(&[7u8; 32], message).as_bytes()
        }
    }

    #[test]
    fn detached_signature_required_mode() {
        let (_call_id, mut alice_tx, mut bob_rx) = pair();
        let unsigned = alice_tx
            .seal(CallSignaling::Offer(sdp("offer", "AA")), NOW)
            .unwrap();
        assert!(
            bob_rx
                .verify_signed(&unsigned, NOW, &TestVerifier, true)
                .is_err()
        );

        let (_call_id2, mut alice_tx2, mut bob_rx2) = pair();
        let signed = alice_tx2
            .seal_signed(CallSignaling::Offer(sdp("offer", "AA")), NOW, &TestSigner)
            .unwrap();
        bob_rx2
            .verify_signed(&signed, NOW, &TestVerifier, true)
            .unwrap();

        // Forged signature bytes rejected even with a valid MAC
        // path available.
        let (_c, mut alice_tx3, mut bob_rx3) = pair();
        let mut forged = alice_tx3
            .seal_signed(CallSignaling::Offer(sdp("offer", "AA")), NOW, &TestSigner)
            .unwrap();
        forged.signature = Some("00".repeat(32));
        assert!(
            bob_rx3
                .verify_signed(&forged, NOW, &TestVerifier, true)
                .is_err()
        );
    }

    #[test]
    fn fingerprint_less_or_mistyped_sdp_rejected() {
        let (_call_id, mut alice_tx, _bob_rx) = pair();
        let bare = SdpOffer {
            sdp_type: "offer".into(),
            sdp: "v=0\r\nm=audio 9 RTP/AVP 111\r\n".into(),
        };
        assert!(alice_tx.seal(CallSignaling::Offer(bare), NOW).is_err());
        // Answer payload carrying offer-typed SDP.
        assert!(
            alice_tx
                .seal(CallSignaling::Answer(sdp("offer", "AA")), NOW)
                .is_err()
        );
        assert_eq!(
            sdp_dtls_fingerprint(&sdp("offer", "aB").sdp).unwrap(),
            "ab".repeat(32)
        );
        assert!(sdp_dtls_fingerprint("a=fingerprint:sha-1 AA:BB").is_none());
    }

    #[test]
    fn sdp_downgrade_and_probe_variants_rejected() {
        let good = sdp("offer", "AA").sdp;
        let variants = [
            // Plain-RTP m-line hiding behind a valid fingerprint.
            good.replace("UDP/TLS/RTP/SAVPF", "RTP/AVP"),
            // Second m-line fingerprint differs from the first.
            format!(
                "{good}m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=fingerprint:sha-256 {}\r\n",
                vec!["BB"; 32].join(":")
            ),
            // Weaker second fingerprint algorithm.
            format!("{good}a=fingerprint:sha-1 {}\r\n", vec!["AA"; 20].join(":")),
            // SDES key material in SDP.
            format!("{good}a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:AAAA\r\n"),
            // Inline candidate aimed at loopback / metadata.
            format!("{good}a=candidate:1 1 udp 2130706431 127.0.0.1 5000 typ host\r\n"),
            format!("{good}a=candidate:1 1 udp 2130706431 169.254.169.254 80 typ host\r\n"),
        ];
        for variant in variants {
            let (_call_id, mut alice_tx, _bob_rx) = pair();
            let offer = SdpOffer {
                sdp_type: "offer".into(),
                sdp: variant,
            };
            assert!(alice_tx.seal(CallSignaling::Offer(offer), NOW).is_err());
        }
        // Same fingerprint repeated per m-line (bundled
        // audio+video) and a LAN inline candidate are fine.
        let (_call_id, mut alice_tx, _bob_rx) = pair();
        let bundled = format!(
            "{good}m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=fingerprint:sha-256 {}\r\na=candidate:1 1 udp 2130706431 192.168.0.5 5000 typ host\r\n",
            vec!["AA"; 32].join(":")
        );
        assert!(
            alice_tx
                .seal(
                    CallSignaling::Offer(SdpOffer {
                        sdp_type: "offer".into(),
                        sdp: bundled,
                    }),
                    NOW,
                )
                .is_ok()
        );
        // Trickled candidate to loopback refused at seal.
        assert!(
            alice_tx
                .seal(
                    CallSignaling::IceCandidate(
                        "{\"candidate\":\"candidate:1 1 udp 1 127.0.0.1 5000 typ host\"}".into(),
                    ),
                    NOW,
                )
                .is_err()
        );
    }

    #[test]
    fn oversized_tag_and_offer_rebinding_rejected() {
        let (call_id, mut alice_tx, mut bob_rx) = pair();
        let env = alice_tx
            .seal(CallSignaling::Offer(sdp("offer", "AA")), NOW)
            .unwrap();
        // Oversized hex fields are refused by length, before
        // any proportional decode allocation.
        let mut huge_tag = env.clone();
        huge_tag.tag = "aa".repeat(100_000);
        assert!(bob_rx.verify(&huge_tag, NOW).is_err());
        let mut huge_binding = env.clone();
        huge_binding.offer_binding = Some("aa".repeat(100_000));
        assert!(bob_rx.verify(&huge_binding, NOW).is_err());

        // Noting a verified offer from a different call must
        // not rebind this direction (cross-call splice);
        // re-noting this call's offer is idempotent.
        let verified = bob_rx.verify(&env, NOW).unwrap();
        let mut bob_tx = SignalingSender::new(SECRET, call_id, "bob", "alice").unwrap();
        bob_tx.note_remote_offer(&verified).unwrap();
        bob_tx.note_remote_offer(&verified).unwrap();
        let (_other_call, mut alice_tx2, mut bob_rx2) = pair();
        let env2 = alice_tx2
            .seal(CallSignaling::Offer(sdp("offer", "BB")), NOW)
            .unwrap();
        let verified2 = bob_rx2.verify(&env2, NOW).unwrap();
        assert!(bob_tx.note_remote_offer(&verified2).is_err());
    }

    #[test]
    fn ice_restart_renegotiation_round_trip() {
        // Offer/answer, then Alice restarts ICE: her second
        // offer chains onto the first, Bob answers it bound
        // to the restart offer, and trickle ICE binds to the
        // new transcript. A restart offer chained onto a
        // foreign binding is rejected.
        let (call_id, mut alice_tx, mut bob_rx) = pair();
        let offer = sdp("offer", "AA");
        let env = alice_tx
            .seal(CallSignaling::Offer(offer.clone()), NOW)
            .unwrap();
        let verified = bob_rx.verify(&env, NOW).unwrap();
        let mut bob_tx = SignalingSender::new(SECRET, call_id, "bob", "alice").unwrap();
        bob_tx.note_remote_offer(&verified).unwrap();
        let mut alice_rx = SignalingReceiver::new(SECRET, call_id, "bob", "alice").unwrap();
        alice_rx.note_local_offer(&offer);
        let answer = bob_tx
            .seal(CallSignaling::Answer(sdp("answer", "BB")), NOW)
            .unwrap();
        alice_rx.verify(&answer, NOW).unwrap();

        let restart_offer = sdp("offer", "AC");
        let restart = alice_tx
            .seal(CallSignaling::Offer(restart_offer.clone()), NOW)
            .unwrap();
        alice_rx.note_local_offer(&restart_offer);
        let verified_restart = bob_rx.verify(&restart, NOW).unwrap();
        bob_tx.note_remote_offer(&verified_restart).unwrap();
        let answer2 = bob_tx
            .seal(CallSignaling::Answer(sdp("answer", "BB")), NOW)
            .unwrap();
        alice_rx.verify(&answer2, NOW).unwrap();
        let ice = alice_tx
            .seal(CallSignaling::IceCandidate("{}".into()), NOW)
            .unwrap();
        bob_rx.verify(&ice, NOW).unwrap();
    }

    #[test]
    fn short_secret_and_self_call_rejected() {
        assert!(SignalingSender::new(b"short", Uuid::now_v7(), "alice", "bob").is_err());
        assert!(SignalingSender::new(SECRET, Uuid::now_v7(), "alice", "alice").is_err());
    }
}
