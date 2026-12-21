//! Hybrid-signed call signalling wiring (security audit C1).
//!
//! `aether-media::auth_signaling` defines the envelope —
//! ratchet-bound MAC, replay window, offer/DTLS-fingerprint
//! binding, optional detached signature — but deliberately
//! does not depend on `aether-crypto`, so the identity hybrid
//! signature (Ed25519 `verify_strict` + ML-DSA-65, both halves
//! required) is plugged in here through its
//! [`SignalingSigner`] / [`SignalingVerifier`] traits.
//!
//! Wire shape after this wiring: the JSON inside the existing
//! ratchet-sealed frame (`seal_frame`, `AESS01` magic) is an
//! [`AuthenticatedSignaling`] envelope, never a bare
//! [`CallSignaling`]. Every message — offer, answer, ICE,
//! hangup, screen-share — is sealed with
//! `seal_signed` and verified with
//! `verify_signed(.., require_signature = true)`: an unsigned,
//! wrongly-signed, replayed, expired, reflected or
//! offer-unbound frame is dropped before
//! `handle_call_signaling` ever sees it. Plaintext signalling
//! on the wire stays rejected by the frame handler.
//!
//! Keys and ids:
//! - The MAC key derives from the session handshake hash
//!   (`MessagingSession::session_handshake_hash`, equal on
//!   both sides, bound to the KEM secret) via
//!   `SignalingKey::derive` inside the sender/receiver —
//!   never the ratchet message key itself.
//! - Sender/recipient ids are the endpoint peer ids the
//!   session is keyed by (local peer id / peer id), identical
//!   strings on both sides of the call.
//! - The verifier key is the peer signing key the session
//!   was established against
//!   (`MessagingSession::peer_signing_public`), not a key
//!   carried in the frame.
//!
//! Group-call legs use [`GroupLegSignalingBook`]: the same
//! hybrid-signed envelope per (peer, group call id), kept
//! disjoint from the 1:1 book so a group leg offer can
//! neither retire nor be replayed as a 1:1 call (and vice
//! versa). The envelope call id *is* the group call id, so
//! a leg frame captured from one group call cannot be
//! spliced into another, and every leg message is bound to
//! that leg's offer / DTLS fingerprint.
//!
//! Call-id lifecycle: one [`PeerCallSignaling`] per peer.
//! An outgoing offer and an incoming offer each start a
//! fresh call id. Renegotiation / ICE restart is a second
//! offer on the same call id, transcript-chained to the
//! previous offer by the media crate; an unchained second
//! offer is rejected. Retired call ids are
//! remembered (bounded) so a captured offer from a finished
//! call cannot ring again by replacing the current state;
//! a renegotiation offer on the *current* call id goes
//! through the existing receiver; replays and unchained
//! offers are rejected without resetting replay state. State is retained after
//! hangup (terminated sender/receiver reject everything
//! further) until the next offer replaces it, so the
//! best-effort hangup thread cannot race a cleanup clear.

use std::collections::{HashMap, VecDeque};

use aether_crypto::Identity;
use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use aether_media::{
    AuthenticatedSignaling, CallSignaling, SignalingReceiver, SignalingSender, SignalingSigner,
    SignalingVerifier, VerifiedSignaling,
};
use uuid::Uuid;

/// Retired call ids remembered per peer. A captured offer
/// expires after 120 s anyway; remembering the last few
/// covers that window without unbounded growth.
const MAX_RETIRED_CALL_IDS: usize = 8;

/// [`SignalingSigner`] over the local identity hybrid key.
/// Signature bytes are `HybridSignature::to_bytes`
/// (Ed25519 64 B || ML-DSA-65 3309 B).
pub struct HybridSignalingSigner {
    identity: Identity,
}

impl HybridSignalingSigner {
    /// Wrap a restored local identity for signing.
    #[must_use]
    pub fn new(identity: Identity) -> Self {
        Self { identity }
    }
}

impl SignalingSigner for HybridSignalingSigner {
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.identity.sign(message).to_bytes()
    }
}

/// [`SignalingVerifier`] over a peer's hybrid verifying key.
/// Both halves must verify; the Ed25519 half uses
/// `verify_strict` inside
/// [`HybridSigningKeypair::verify`]. A signature of any
/// other length is rejected before verification.
pub struct HybridSignalingVerifier {
    public: HybridVerifyingKey,
}

impl HybridSignalingVerifier {
    /// Wrap the peer signing key the session was established
    /// against.
    #[must_use]
    pub fn new(public: HybridVerifyingKey) -> Self {
        Self { public }
    }
}

impl SignalingVerifier for HybridSignalingVerifier {
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        HybridSignature::from_bytes(signature).is_ok_and(|parsed| {
            HybridSigningKeypair::verify(&self.public, message, &parsed).is_ok()
        })
    }
}

/// Sender + receiver halves for one call with one peer.
pub struct PeerCallSignaling {
    call_id: Uuid,
    sender: SignalingSender,
    receiver: SignalingReceiver,
}

impl PeerCallSignaling {
    /// Start an outgoing call: fresh call id, seal the offer
    /// hybrid-signed, and prime the receiver with our offer
    /// so the peer's answer / ICE must bind to it.
    ///
    /// # Errors
    ///
    /// Returns the media error when the secret / peer ids are
    /// invalid or the offer SDP is oversized or has no DTLS
    /// fingerprint.
    pub fn outgoing(
        session_secret: &[u8],
        local_id: &str,
        peer_id: &str,
        offer: CallSignaling,
        now_millis: u64,
        signer: &dyn SignalingSigner,
    ) -> Result<(Self, AuthenticatedSignaling), String> {
        Self::outgoing_with_call_id(
            Uuid::now_v7(),
            session_secret,
            local_id,
            peer_id,
            offer,
            now_millis,
            signer,
        )
    }

    /// Like [`Self::outgoing`] with a caller-chosen call id
    /// (a group leg, whose envelope call id is the group
    /// call id shared by every leg).
    ///
    /// # Errors
    ///
    /// Same as [`Self::outgoing`].
    pub fn outgoing_with_call_id(
        call_id: Uuid,
        session_secret: &[u8],
        local_id: &str,
        peer_id: &str,
        offer: CallSignaling,
        now_millis: u64,
        signer: &dyn SignalingSigner,
    ) -> Result<(Self, AuthenticatedSignaling), String> {
        let CallSignaling::Offer(sdp) = &offer else {
            return Err("outgoing call signalling must start with an offer".to_string());
        };
        let mut sender = SignalingSender::new(session_secret, call_id, local_id, peer_id)
            .map_err(|e| e.to_string())?;
        let mut receiver = SignalingReceiver::new(session_secret, call_id, peer_id, local_id)
            .map_err(|e| e.to_string())?;
        receiver.note_local_offer(sdp);
        let envelope = sender
            .seal_signed(offer, now_millis, signer)
            .map_err(|e| e.to_string())?;
        Ok((
            Self {
                call_id,
                sender,
                receiver,
            },
            envelope,
        ))
    }

    /// Start an incoming call from a verified offer envelope:
    /// verify MAC + hybrid signature (required), then prime
    /// our sender bound to the peer's offer so our answer /
    /// ICE / hangup bind to it.
    ///
    /// # Errors
    ///
    /// Returns the media error on any failed check (see
    /// `SignalingReceiver::verify_signed`) or when the
    /// envelope is not an offer.
    pub fn incoming(
        session_secret: &[u8],
        local_id: &str,
        peer_id: &str,
        envelope: &AuthenticatedSignaling,
        now_millis: u64,
        verifier: &dyn SignalingVerifier,
    ) -> Result<(Self, VerifiedSignaling), String> {
        if !matches!(envelope.payload, CallSignaling::Offer(_)) {
            return Err("incoming call signalling must start with an offer".to_string());
        }
        let call_id = envelope.call_id;
        let mut receiver = SignalingReceiver::new(session_secret, call_id, peer_id, local_id)
            .map_err(|e| e.to_string())?;
        let authenticated = receiver
            .verify_signed(envelope, now_millis, verifier, true)
            .map_err(|e| e.to_string())?;
        let mut sender = SignalingSender::new(session_secret, call_id, local_id, peer_id)
            .map_err(|e| e.to_string())?;
        sender
            .note_remote_offer(&authenticated)
            .map_err(|e| e.to_string())?;
        Ok((
            Self {
                call_id,
                sender,
                receiver,
            },
            authenticated,
        ))
    }

    /// Call id this state belongs to.
    #[must_use]
    pub fn call_id(&self) -> Uuid {
        self.call_id
    }

    /// Whether a hangup has been sent or received on this
    /// call. Only terminated state may be evicted from the
    /// book; a live call's replay state is never dropped
    /// to make room.
    #[must_use]
    pub fn is_terminated(&self) -> bool {
        self.sender.is_terminated() || self.receiver.is_terminated()
    }

    /// Seal one non-offer message hybrid-signed.
    ///
    /// # Errors
    ///
    /// Returns the media error before the offer is known,
    /// after hangup, or on an oversized / fingerprint-less
    /// SDP.
    pub fn seal(
        &mut self,
        signal: CallSignaling,
        now_millis: u64,
        signer: &dyn SignalingSigner,
    ) -> Result<AuthenticatedSignaling, String> {
        // Terminated means terminated in both directions:
        // the sender half alone only knows about a hangup
        // *we* sealed, so without this check a hangup
        // received from the peer still left our sender able
        // to seal ICE / answers onto the dead call.
        if self.is_terminated() {
            return Err("call signalling already terminated by hangup".to_string());
        }
        let offer_sdp = match &signal {
            CallSignaling::Offer(sdp) => Some(sdp.clone()),
            _ => None,
        };
        let envelope = self
            .sender
            .seal_signed(signal, now_millis, signer)
            .map_err(|e| e.to_string())?;
        // Renegotiation (ICE restart) offer: prime the
        // receiver so the peer's fresh answer binds to it.
        if let Some(sdp) = &offer_sdp {
            self.receiver.note_local_offer(sdp);
        }
        Ok(envelope)
    }

    /// Verify one envelope, hybrid signature required.
    ///
    /// # Errors
    ///
    /// Returns the media error on any failed check; nothing
    /// is recorded for a rejected frame.
    pub fn verify(
        &mut self,
        envelope: &AuthenticatedSignaling,
        now_millis: u64,
        verifier: &dyn SignalingVerifier,
    ) -> Result<VerifiedSignaling, String> {
        // Symmetric to `seal`: once we sealed a hangup the
        // call is over, so late ICE / answers from the peer
        // are dropped instead of acted on. (A fresh offer
        // never reaches here — the books start new state
        // for a new call id before verifying it.)
        if self.sender.is_terminated() {
            return Err("call signalling already terminated by hangup".to_string());
        }
        let authenticated = self
            .receiver
            .verify_signed(envelope, now_millis, verifier, true)
            .map_err(|e| e.to_string())?;
        // Renegotiation / glare offer: our answer and ICE
        // must bind to this latest verified offer.
        if matches!(authenticated.payload(), CallSignaling::Offer(_)) {
            self.sender
                .note_remote_offer(&authenticated)
                .map_err(|e| e.to_string())?;
        }
        Ok(authenticated)
    }
}

struct PeerEntry {
    current: PeerCallSignaling,
    retired_call_ids: VecDeque<Uuid>,
}

impl PeerEntry {
    fn retire_current(&mut self, next: PeerCallSignaling) {
        self.retired_call_ids.push_back(self.current.call_id());
        while self.retired_call_ids.len() > MAX_RETIRED_CALL_IDS {
            self.retired_call_ids.pop_front();
        }
        self.current = next;
    }
}

/// Peer entries kept before terminated ones are evicted.
/// An internal memory bound, not a contact limit: entries
/// are only evicted once their call has terminated, oldest
/// first, and a book full of unterminated entries (which
/// requires that many accepted contacts with live
/// sessions) simply grows until calls end.
const MAX_CALL_SIGNALING_PEERS: usize = 1024;

/// Per-peer call-signalling state, held in `AppState`.
/// One live call per peer, matching the app's single 1:1
/// call slot.
#[derive(Default)]
pub struct CallSignalingBook {
    peers: HashMap<String, PeerEntry>,
    order: VecDeque<String>,
}

impl CallSignalingBook {
    fn insert_peer(&mut self, peer_id: &str, entry: PeerEntry) {
        if !self.peers.contains_key(peer_id) {
            self.order.push_back(peer_id.to_string());
            while self.peers.len() >= MAX_CALL_SIGNALING_PEERS {
                let Some(oldest) = self.order.front().cloned() else {
                    break;
                };
                let terminated = self
                    .peers
                    .get(&oldest)
                    .is_some_and(|entry| entry.current.is_terminated());
                if !terminated {
                    break;
                }
                self.order.pop_front();
                self.peers.remove(&oldest);
            }
        }
        self.peers.insert(peer_id.to_string(), entry);
    }
}

impl CallSignalingBook {
    /// Signalling call id of the current call with
    /// `peer_id`, when one exists. Both sides hold the
    /// same id for the same call (the caller's outgoing
    /// id, or the winning offer's id after glare), which
    /// is what direct post-quantum media key derivation
    /// binds to (`sframe::derive_direct_call_secret`).
    #[must_use]
    pub fn current_call_id(&self, peer_id: &str) -> Option<Uuid> {
        self.peers.get(peer_id).map(|entry| entry.current.call_id())
    }

    /// Seal one outgoing signalling message for `peer_id`.
    /// An offer starts a fresh call id (retiring the previous
    /// one); anything else must belong to the current call
    /// with that peer — there is no unauthenticated fallback.
    ///
    /// # Errors
    ///
    /// Returns the reason when there is no current call with
    /// the peer for a non-offer message, or sealing fails.
    pub fn seal(
        &mut self,
        session_secret: &[u8],
        local_id: &str,
        peer_id: &str,
        signal: CallSignaling,
        now_millis: u64,
        signer: &dyn SignalingSigner,
    ) -> Result<AuthenticatedSignaling, String> {
        if matches!(signal, CallSignaling::Offer(_)) {
            let (next, envelope) = PeerCallSignaling::outgoing(
                session_secret,
                local_id,
                peer_id,
                signal,
                now_millis,
                signer,
            )?;
            match self.peers.get_mut(peer_id) {
                Some(entry) => entry.retire_current(next),
                None => {
                    self.insert_peer(
                        peer_id,
                        PeerEntry {
                            current: next,
                            retired_call_ids: VecDeque::new(),
                        },
                    );
                }
            }
            return Ok(envelope);
        }
        let entry = self
            .peers
            .get_mut(peer_id)
            .ok_or_else(|| format!("no call signalling state for peer {peer_id}"))?;
        entry.current.seal(signal, now_millis, signer)
    }

    /// Verify one incoming envelope from `peer_id`, hybrid
    /// signature required, and return the verified payload.
    /// An offer on a new call id starts fresh state (the old
    /// call id is retired and can never ring again); an
    /// offer on the current call id is checked by the
    /// existing receiver, which rejects the duplicate
    /// without resetting replay state.
    ///
    /// # Errors
    ///
    /// Returns the reason on any failed check, a retired
    /// call id, or a non-offer frame with no current call.
    pub fn open(
        &mut self,
        session_secret: &[u8],
        local_id: &str,
        peer_id: &str,
        envelope: &AuthenticatedSignaling,
        now_millis: u64,
        verifier: &dyn SignalingVerifier,
    ) -> Result<CallSignaling, String> {
        if matches!(envelope.payload, CallSignaling::Offer(_)) {
            if let Some(entry) = self.peers.get_mut(peer_id) {
                if entry.retired_call_ids.contains(&envelope.call_id) {
                    return Err("offer for a retired call id (replay)".to_string());
                }
                if entry.current.call_id() == envelope.call_id {
                    // Renegotiation on the same call id goes
                    // through the existing receiver (chained
                    // offers verify, replays/unchained reject);
                    // state is never reset by a replay.
                    let authenticated = entry.current.verify(envelope, now_millis, verifier)?;
                    return Ok(authenticated.into_payload());
                }
            }
            let (next, authenticated) = PeerCallSignaling::incoming(
                session_secret,
                local_id,
                peer_id,
                envelope,
                now_millis,
                verifier,
            )?;
            match self.peers.get_mut(peer_id) {
                Some(entry) => entry.retire_current(next),
                None => {
                    self.insert_peer(
                        peer_id,
                        PeerEntry {
                            current: next,
                            retired_call_ids: VecDeque::new(),
                        },
                    );
                }
            }
            return Ok(authenticated.into_payload());
        }
        let entry = self
            .peers
            .get_mut(peer_id)
            .ok_or_else(|| format!("no call signalling state for peer {peer_id}"))?;
        if entry.retired_call_ids.contains(&envelope.call_id) {
            return Err("signalling for a retired call id (replay)".to_string());
        }
        let authenticated = entry.current.verify(envelope, now_millis, verifier)?;
        Ok(authenticated.into_payload())
    }
}

/// Legs remembered across group calls for replay rejection.
/// This is an internal cache bound, not a participant limit:
/// it is sized far beyond a live mesh's leg count, evicts
/// oldest-first, and envelopes expire after 120 s anyway.
const MAX_GROUP_LEGS: usize = 4096;

/// Per-(peer, group call) hybrid-signed leg signalling
/// state, held in `AppState` beside the 1:1 book. A leg
/// offer starts state for that group call id; a chained
/// renegotiation offer on the same leg verifies through
/// the existing receiver/sender, never by resetting state. There is no
/// unauthenticated fallback: a non-offer leg message with
/// no leg state, an unsigned envelope, or a signature from
/// any key other than the session peer's is dropped.
#[derive(Default)]
pub struct GroupLegSignalingBook {
    legs: HashMap<(String, Uuid), PeerCallSignaling>,
    order: VecDeque<(String, Uuid)>,
}

impl GroupLegSignalingBook {
    fn insert(&mut self, peer_id: &str, call_id: Uuid, leg: PeerCallSignaling) {
        let key = (peer_id.to_string(), call_id);
        if !self.legs.contains_key(&key) {
            self.order.push_back(key.clone());
            while self.order.len() > MAX_GROUP_LEGS {
                if let Some(oldest) = self.order.pop_front() {
                    self.legs.remove(&oldest);
                }
            }
        }
        self.legs.insert(key, leg);
    }

    /// Seal one outgoing leg message for `peer_id` in group
    /// call `call_id`, hybrid-signed. An offer starts the
    /// leg; anything else must belong to a leg whose offer
    /// is already known (sent by us, or verified from the
    /// peer) so it binds to that offer.
    ///
    /// # Errors
    ///
    /// Returns the reason when there is no leg state for a
    /// non-offer message, or sealing fails.
    pub fn seal(
        &mut self,
        session_secret: &[u8],
        local_id: &str,
        peer_id: &str,
        call_id: Uuid,
        signal: CallSignaling,
        now_millis: u64,
        signer: &dyn SignalingSigner,
    ) -> Result<AuthenticatedSignaling, String> {
        let key = (peer_id.to_string(), call_id);
        if let Some(leg) = self.legs.get_mut(&key) {
            // Existing leg (either direction offered): seal
            // through it. A second offer is a chained
            // renegotiation, never a leg reset.
            return leg.seal(signal, now_millis, signer);
        }
        if !matches!(signal, CallSignaling::Offer(_)) {
            return Err(format!(
                "no group leg signalling state for peer {peer_id} in this call"
            ));
        }
        let (leg, envelope) = PeerCallSignaling::outgoing_with_call_id(
            call_id,
            session_secret,
            local_id,
            peer_id,
            signal,
            now_millis,
            signer,
        )?;
        self.insert(peer_id, call_id, leg);
        Ok(envelope)
    }

    /// Verify one incoming leg envelope from `peer_id` for
    /// group call `call_id`, hybrid signature required, and
    /// return the authenticated payload. The envelope call id
    /// must be exactly this group call; an offer starts the
    /// leg, anything else must belong to a known leg.
    ///
    /// # Errors
    ///
    /// Returns the reason on any failed check (MAC,
    /// signature, replay, expiry, offer binding) or a
    /// non-offer frame with no leg state.
    pub fn open(
        &mut self,
        session_secret: &[u8],
        local_id: &str,
        peer_id: &str,
        call_id: Uuid,
        envelope: &AuthenticatedSignaling,
        now_millis: u64,
        verifier: &dyn SignalingVerifier,
    ) -> Result<CallSignaling, String> {
        if envelope.call_id != call_id {
            return Err("group leg signalling for a different call".to_string());
        }
        let key = (peer_id.to_string(), call_id);
        if let Some(leg) = self.legs.get_mut(&key) {
            let authenticated = leg.verify(envelope, now_millis, verifier)?;
            return Ok(authenticated.into_payload());
        }
        if !matches!(envelope.payload, CallSignaling::Offer(_)) {
            return Err(format!(
                "no group leg signalling state for peer {peer_id} in this call"
            ));
        }
        let (leg, authenticated) = PeerCallSignaling::incoming(
            session_secret,
            local_id,
            peer_id,
            envelope,
            now_millis,
            verifier,
        )?;
        self.insert(peer_id, call_id, leg);
        Ok(authenticated.into_payload())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_media::SdpOffer;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";
    const NOW: u64 = 1_700_000_000_000;

    fn sdp(kind: &str, byte: &str) -> SdpOffer {
        let fingerprint = vec![byte; 32].join(":");
        SdpOffer {
            sdp_type: kind.into(),
            sdp: format!(
                "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=fingerprint:sha-256 {fingerprint}\r\n"
            ),
        }
    }

    struct Side {
        book: CallSignalingBook,
        signer: HybridSignalingSigner,
        verifier: HybridSignalingVerifier,
        local_id: &'static str,
        peer_id: &'static str,
    }

    fn sides() -> (Side, Side) {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let alice_pub = alice.signing_public();
        let bob_pub = bob.signing_public();
        (
            Side {
                book: CallSignalingBook::default(),
                signer: HybridSignalingSigner::new(alice),
                verifier: HybridSignalingVerifier::new(bob_pub),
                local_id: "alice-endpoint",
                peer_id: "bob-endpoint",
            },
            Side {
                book: CallSignalingBook::default(),
                signer: HybridSignalingSigner::new(bob),
                verifier: HybridSignalingVerifier::new(alice_pub),
                local_id: "bob-endpoint",
                peer_id: "alice-endpoint",
            },
        )
    }

    impl Side {
        fn seal(&mut self, signal: CallSignaling) -> AuthenticatedSignaling {
            self.book
                .seal(
                    SECRET,
                    self.local_id,
                    self.peer_id,
                    signal,
                    NOW,
                    &self.signer,
                )
                .unwrap()
        }

        fn open(&mut self, envelope: &AuthenticatedSignaling) -> Result<CallSignaling, String> {
            self.book.open(
                SECRET,
                self.local_id,
                self.peer_id,
                envelope,
                NOW,
                &self.verifier,
            )
        }
    }

    #[test]
    fn hybrid_signed_offer_answer_ice_hangup_round_trip() {
        let (mut alice, mut bob) = sides();
        let offer = alice.seal(CallSignaling::Offer(sdp("offer", "AA")));
        assert!(offer.signature.is_some());
        assert!(matches!(bob.open(&offer).unwrap(), CallSignaling::Offer(_)));
        let answer = bob.seal(CallSignaling::Answer(sdp("answer", "BB")));
        assert!(matches!(
            alice.open(&answer).unwrap(),
            CallSignaling::Answer(_)
        ));
        let ice = alice.seal(CallSignaling::IceCandidate("{\"candidate\":\"candidate:1 1 udp 2130706431 192.168.1.2 54321 typ host\",\"sdpMid\":\"0\",\"sdpMLineIndex\":0}".into()));
        assert!(matches!(
            bob.open(&ice).unwrap(),
            CallSignaling::IceCandidate(_)
        ));
        let hangup = bob.seal(CallSignaling::Hangup);
        assert!(matches!(
            alice.open(&hangup).unwrap(),
            CallSignaling::Hangup
        ));
        // Nothing after hangup, either direction: Bob sealed
        // it, and Alice received it — her sender must refuse
        // too, not just his.
        assert!(
            bob.book
                .seal(
                    SECRET,
                    bob.local_id,
                    bob.peer_id,
                    CallSignaling::Hangup,
                    NOW,
                    &bob.signer
                )
                .is_err()
        );
        assert!(
            alice
                .book
                .seal(
                    SECRET,
                    alice.local_id,
                    alice.peer_id,
                    CallSignaling::IceCandidate("{}".into()),
                    NOW,
                    &alice.signer
                )
                .is_err()
        );
    }

    #[test]
    fn unsigned_wrong_key_and_tampered_frames_rejected() {
        let (mut alice, mut bob) = sides();
        let offer = alice.seal(CallSignaling::Offer(sdp("offer", "AA")));

        // Unsigned: signature stripped.
        let mut unsigned = offer.clone();
        unsigned.signature = None;
        assert!(bob.open(&unsigned).is_err());

        // Wrong identity key: a stranger's hybrid signature
        // over the same canonical bytes (MAC still valid, so
        // only the signature check can catch this).
        let stranger = Identity::generate();
        let mut forged = offer.clone();
        let signer = HybridSignalingSigner::new(stranger);
        // Re-signing needs the canonical bytes; emulate by
        // sealing a fresh offer as the stranger with Alice's
        // ids and secret — MAC verifies, signature must not.
        let mut stranger_book = CallSignalingBook::default();
        let forged_offer = stranger_book
            .seal(
                SECRET,
                "alice-endpoint",
                "bob-endpoint",
                CallSignaling::Offer(sdp("offer", "AA")),
                NOW,
                &signer,
            )
            .unwrap();
        forged.signature = forged_offer.signature;
        assert!(bob.open(&forged).is_err());

        // Tampered SDP breaks MAC and signature alike.
        let mut tampered = offer.clone();
        if let CallSignaling::Offer(sdp) = &mut tampered.payload {
            sdp.sdp = sdp.sdp.replace("AA", "CC");
        }
        assert!(bob.open(&tampered).is_err());

        // Genuine offer still opens: rejections burned no state.
        assert!(bob.open(&offer).is_ok());
    }

    #[test]
    fn replayed_offer_cannot_ring_again() {
        let (mut alice, mut bob) = sides();
        let offer = alice.seal(CallSignaling::Offer(sdp("offer", "AA")));
        bob.open(&offer).unwrap();
        // Exact replay on the current call id.
        assert!(bob.open(&offer).is_err());
        // Call ends; a fresh call retires the first call id.
        let hangup = bob.seal(CallSignaling::Hangup);
        alice.open(&hangup).unwrap();
        let offer2 = alice.seal(CallSignaling::Offer(sdp("offer", "AA")));
        bob.open(&offer2).unwrap();
        // Captured first offer replayed after retirement.
        assert!(bob.open(&offer).is_err());
    }

    #[test]
    fn glare_winner_keeps_book_state_and_answer_opens() {
        // Both dial at once. Alice (smaller id) wins the
        // tie-break: she never opens Bob's offer, so her
        // book still holds her outgoing call id. Bob
        // yields: opening Alice's offer replaces his
        // outgoing state, and his answer seals under
        // Alice's call id — the one her book accepts.
        // (Opening the losing offer on the winning side
        // used to retire the winning call id, so the
        // answer was rejected as a replay and both sides
        // rang to timeout.)
        let (mut alice, mut bob) = sides();
        let alice_offer = alice.seal(CallSignaling::Offer(sdp("offer", "AA")));
        let _bob_offer = bob.seal(CallSignaling::Offer(sdp("offer", "BB")));
        assert!(matches!(
            bob.open(&alice_offer).unwrap(),
            CallSignaling::Offer(_)
        ));
        let answer = bob.seal(CallSignaling::Answer(sdp("answer", "BB")));
        assert_eq!(answer.call_id, alice_offer.call_id);
        assert!(matches!(
            alice.open(&answer).unwrap(),
            CallSignaling::Answer(_)
        ));
        // Bob's abandoned offer can never ring Alice now:
        // it is not her current call and, once a later
        // call retires Alice's winning id, it stays dead.
        let hangup = alice.seal(CallSignaling::Hangup);
        assert!(matches!(bob.open(&hangup).unwrap(), CallSignaling::Hangup));
    }

    #[test]
    fn non_offer_without_call_state_rejected() {
        let (mut alice, mut bob) = sides();
        // Alice never offered: her book refuses to seal ICE.
        assert!(
            alice
                .book
                .seal(
                    SECRET,
                    alice.local_id,
                    alice.peer_id,
                    CallSignaling::IceCandidate("{}".into()),
                    NOW,
                    &alice.signer
                )
                .is_err()
        );
        // Bob has no state: an answer envelope (sealed by a
        // book that did offer) is refused, not acted on.
        let offer = alice.seal(CallSignaling::Offer(sdp("offer", "AA")));
        assert!(offer.signature.is_some());
        let ice = alice.seal(CallSignaling::IceCandidate("{}".into()));
        assert!(bob.open(&ice).is_err());
    }

    #[test]
    fn verifier_rejects_wrong_length_signature() {
        let identity = Identity::generate();
        let verifier = HybridSignalingVerifier::new(identity.signing_public());
        assert!(!verifier.verify(b"message", &[0u8; 64]));
        assert!(!verifier.verify(b"message", &[]));
        let signer = HybridSignalingSigner::new(identity);
        let signature = signer.sign(b"message");
        assert_eq!(signature.len(), 64 + 3309);
        assert!(verifier.verify(b"message", &signature));
        assert!(!verifier.verify(b"tampered", &signature));
    }

    #[test]
    fn book_evicts_oldest_terminated_peer_only() {
        struct DummySigner;
        impl SignalingSigner for DummySigner {
            fn sign(&self, _message: &[u8]) -> Vec<u8> {
                vec![0u8; 8]
            }
        }
        let mut book = CallSignalingBook::default();
        for i in 0..MAX_CALL_SIGNALING_PEERS {
            let peer = format!("peer-{i}");
            book.seal(
                SECRET,
                "local",
                &peer,
                CallSignaling::Offer(sdp("offer", "AA")),
                NOW,
                &DummySigner,
            )
            .unwrap();
            // Terminate every call except peer-1, whose live
            // state must survive eviction pressure.
            if i != 1 {
                book.seal(
                    SECRET,
                    "local",
                    &peer,
                    CallSignaling::Hangup,
                    NOW,
                    &DummySigner,
                )
                .unwrap();
            }
        }
        assert_eq!(book.peers.len(), MAX_CALL_SIGNALING_PEERS);
        book.seal(
            SECRET,
            "local",
            "peer-new",
            CallSignaling::Offer(sdp("offer", "AA")),
            NOW,
            &DummySigner,
        )
        .unwrap();
        // Oldest terminated (peer-0) evicted; live peer-1 and
        // the new peer remain; size stays bounded.
        assert_eq!(book.peers.len(), MAX_CALL_SIGNALING_PEERS);
        assert!(!book.peers.contains_key("peer-0"));
        assert!(book.peers.contains_key("peer-1"));
        assert!(book.peers.contains_key("peer-new"));
    }

    #[test]
    #[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
    fn group_leg_hybrid_signed_round_trip_and_rejections() {
        let (alice, bob) = sides();
        let call_id = Uuid::now_v7();
        let other_call = Uuid::now_v7();
        let mut alice_legs = GroupLegSignalingBook::default();
        let mut bob_legs = GroupLegSignalingBook::default();
        let seal =
            |book: &mut GroupLegSignalingBook, side: &Side, call: Uuid, signal: CallSignaling| {
                book.seal(
                    SECRET,
                    side.local_id,
                    side.peer_id,
                    call,
                    signal,
                    NOW,
                    &side.signer,
                )
            };
        let open = |book: &mut GroupLegSignalingBook,
                    side: &Side,
                    call: Uuid,
                    envelope: &AuthenticatedSignaling| {
            book.open(
                SECRET,
                side.local_id,
                side.peer_id,
                call,
                envelope,
                NOW,
                &side.verifier,
            )
        };

        // Non-offer before any leg state: refused both ways.
        assert!(
            seal(
                &mut alice_legs,
                &alice,
                call_id,
                CallSignaling::IceCandidate("{}".into())
            )
            .is_err()
        );

        let offer = seal(
            &mut alice_legs,
            &alice,
            call_id,
            CallSignaling::Offer(sdp("offer", "AA")),
        )
        .unwrap();
        assert_eq!(offer.call_id, call_id);
        assert!(offer.signature.is_some());

        // Unsigned, wrong group call, and tampered copies
        // are all dropped without burning leg state.
        let mut unsigned = offer.clone();
        unsigned.signature = None;
        assert!(open(&mut bob_legs, &bob, call_id, &unsigned).is_err());
        assert!(open(&mut bob_legs, &bob, other_call, &offer).is_err());
        let mut tampered = offer.clone();
        if let CallSignaling::Offer(sdp) = &mut tampered.payload {
            sdp.sdp = sdp.sdp.replace("AA", "CC");
        }
        assert!(open(&mut bob_legs, &bob, call_id, &tampered).is_err());

        // Genuine offer, answer, ICE, hangup round-trip.
        assert!(matches!(
            open(&mut bob_legs, &bob, call_id, &offer).unwrap(),
            CallSignaling::Offer(_)
        ));
        // Replay of the same offer on the live leg.
        assert!(open(&mut bob_legs, &bob, call_id, &offer).is_err());
        // Second offer from the offerer on the same leg is
        // a chained renegotiation (ICE restart), not a
        // rejection: it seals and verifies, and the answer
        // below binds to this latest offer.
        let restart = seal(
            &mut alice_legs,
            &alice,
            call_id,
            CallSignaling::Offer(sdp("offer", "EE")),
        )
        .unwrap();
        assert!(matches!(
            open(&mut bob_legs, &bob, call_id, &restart).unwrap(),
            CallSignaling::Offer(_)
        ));
        let answer = seal(
            &mut bob_legs,
            &bob,
            call_id,
            CallSignaling::Answer(sdp("answer", "BB")),
        )
        .unwrap();
        assert!(matches!(
            open(&mut alice_legs, &alice, call_id, &answer).unwrap(),
            CallSignaling::Answer(_)
        ));
        let ice = seal(
            &mut alice_legs,
            &alice,
            call_id,
            CallSignaling::IceCandidate("{\"candidate\":\"candidate:1 1 udp 2130706431 192.168.1.2 54321 typ host\",\"sdpMid\":\"0\",\"sdpMLineIndex\":0}".into()),
        )
        .unwrap();
        assert!(matches!(
            open(&mut bob_legs, &bob, call_id, &ice).unwrap(),
            CallSignaling::IceCandidate(_)
        ));
        let hangup = seal(&mut bob_legs, &bob, call_id, CallSignaling::Hangup).unwrap();
        assert!(matches!(
            open(&mut alice_legs, &alice, call_id, &hangup).unwrap(),
            CallSignaling::Hangup
        ));
        // Nothing after hangup on this leg; a new group call
        // with the same peer is a fresh leg.
        assert!(
            seal(
                &mut alice_legs,
                &alice,
                call_id,
                CallSignaling::IceCandidate("{}".into())
            )
            .is_err()
        );
        assert!(
            seal(
                &mut alice_legs,
                &alice,
                other_call,
                CallSignaling::Offer(sdp("offer", "AA"))
            )
            .is_ok()
        );
    }

    #[test]
    fn group_leg_and_1to1_books_are_disjoint() {
        let (mut alice, mut bob) = sides();
        // A group leg offer is not a 1:1 call: opening it
        // through the 1:1 book would start a 1:1 call, so
        // the app routes by frame kind — here we pin that
        // the leg book state does not satisfy the 1:1 book
        // and vice versa (non-offer needs its own state).
        let call_id = Uuid::now_v7();
        let mut alice_legs = GroupLegSignalingBook::default();
        let offer = alice_legs
            .seal(
                SECRET,
                alice.local_id,
                alice.peer_id,
                call_id,
                CallSignaling::Offer(sdp("offer", "AA")),
                NOW,
                &alice.signer,
            )
            .unwrap();
        let mut bob_legs = GroupLegSignalingBook::default();
        bob_legs
            .open(
                SECRET,
                bob.local_id,
                bob.peer_id,
                call_id,
                &offer,
                NOW,
                &bob.verifier,
            )
            .unwrap();
        // 1:1 book has no state from the group leg.
        assert!(
            bob.book
                .seal(
                    SECRET,
                    bob.local_id,
                    bob.peer_id,
                    CallSignaling::IceCandidate("{}".into()),
                    NOW,
                    &bob.signer
                )
                .is_err()
        );
        // And a 1:1 offer does not create group leg state.
        let one_to_one = alice.seal(CallSignaling::Offer(sdp("offer", "AA")));
        assert!(bob.open(&one_to_one).is_ok());
        let fresh_call = Uuid::now_v7();
        assert!(
            bob_legs
                .seal(
                    SECRET,
                    bob.local_id,
                    bob.peer_id,
                    fresh_call,
                    CallSignaling::IceCandidate("{}".into()),
                    NOW,
                    &bob.signer
                )
                .is_err()
        );
    }
}
