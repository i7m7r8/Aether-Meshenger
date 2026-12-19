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
//! Rekeying: [`MessagingSession::rekey`] rotates the ratchet's DH
//! keys in place (see `Ratchet::rekey`), automatically also after
//! [`REKEY_AFTER_MESSAGES`](aether_crypto::ratchet::REKEY_AFTER_MESSAGES) messages in a chain; a full rekey — a
//! fresh handshake with new session keys — is
//! [`MessagingSession::rekey_via_handshake`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use aether_crypto::noise::{InitiatorSessionHandshake, SESSION_PROLOGUE};
use aether_crypto::ratchet::{Ratchet, RatchetMessage};
use aether_crypto::{
    HybridKemKeypair, HybridKemPublicKey, HybridSigningKeypair, HybridVerifyingKey, Identity,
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
use crate::group::GroupSession;
use crate::polls::PollOutcome;
use crate::queue::OnlineRetryQueue;
use crate::types::{
    Conversation, ConversationKind, DeliveryStatus, Message, MessageKind, Receipt, TypingIndicator,
};
use crate::{Result, now_millis};

/// AAD bound into every ratchet-encrypted 1:1 message envelope.
const RATCHET_MESSAGE_AAD: &[u8] = b"aether ratchet message v1";

/// Incoming text has no fixed size limit (Jami-style):
/// transport frame/fragment bounds and device storage are
/// the only limits, never an artificial product cap.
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

fn lock_error<T>(err: &std::sync::PoisonError<T>) -> crate::MessagingError {
    crate::MessagingError::Invalid(format!("session lock poisoned: {err}"))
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
}

/// Read one u32 little-endian length-prefixed field from serialised
/// identity bytes, as produced by [`Identity::to_bytes`].
fn read_identity_field(bytes: &[u8], offset: &mut usize) -> Result<Vec<u8>> {
    if bytes.len() < *offset + 4 {
        return Err(crate::MessagingError::Invalid(
            "truncated identity: missing field length".to_string(),
        ));
    }
    let len = u32::from_le_bytes(
        bytes[*offset..*offset + 4]
            .try_into()
            .map_err(|_| crate::MessagingError::Invalid("bad identity field length".into()))?,
    ) as usize;
    *offset += 4;
    if bytes.len() < *offset + len {
        return Err(crate::MessagingError::Invalid(
            "truncated identity: field extends past the end".to_string(),
        ));
    }
    let field = bytes[*offset..*offset + len].to_vec();
    *offset += len;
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
    let bytes = identity.to_bytes();
    if bytes.len() < 6 || &bytes[..6] != b"YZID02" {
        return Err(crate::MessagingError::Invalid(
            "bad identity magic (expected YZID02)".into(),
        ));
    }
    let mut offset = 6;
    let ed25519_field = Zeroizing::new(read_identity_field(&bytes, &mut offset)?);
    let mldsa_field = Zeroizing::new(read_identity_field(&bytes, &mut offset)?);
    let mlkem_field = Zeroizing::new(read_identity_field(&bytes, &mut offset)?);
    let x25519_field = Zeroizing::new(read_identity_field(&bytes, &mut offset)?);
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

/// A messaging session for one local identity.
pub struct MessagingSession {
    /// Local peer id (fingerprint hex).
    pub local_peer_id: String,
    store: Arc<Store>,
    queue: Mutex<OnlineRetryQueue>,
    /// One Double Ratchet per peer id.
    ratchets: Mutex<HashMap<String, Ratchet>>,
    /// One group session per group id.
    groups: Mutex<HashMap<Uuid, GroupSession>>,
    /// Local key material for handshakes, set by
    /// [`MessagingSession::set_local_identity`].
    local_keys: Mutex<Option<LocalKeys>>,
    /// Handshakes this side initiated and is waiting to complete,
    /// keyed by peer id.
    pending_handshakes: Mutex<HashMap<String, InitiatorSessionHandshake>>,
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

    /// A frame that carried a delivery/read receipt.
    fn with_receipt(receipt: Receipt) -> Self {
        Self {
            receipt: Some(receipt),
            ..Self::default()
        }
    }
}

impl MessagingSession {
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
            peer_keys: Mutex::new(HashMap::new()),
            device_identity: Mutex::new(HashMap::new()),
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
                .filter(|(device, identity)| device != identity)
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
    /// id, so the apply functions reject it as NotSender (or
    /// UnknownMessage). The alias map only ever comes from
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
    /// # Errors
    ///
    /// Returns an error if the identity bytes cannot be parsed.
    pub fn set_local_identity(&self, identity: &Identity) -> Result<()> {
        let (kem, signing) = local_keys_from_identity(identity)?;
        *self.local_keys.lock().map_err(|e| lock_error(&e))? = Some(LocalKeys { kem, signing });
        Ok(())
    }

    /// Whether [`MessagingSession::set_local_identity`] has been called.
    pub fn has_local_identity(&self) -> bool {
        self.local_keys.lock().is_ok_and(|keys| keys.is_some())
    }

    /// Run `f` with the local key material, or an error naming the
    /// missing local identity.
    fn with_local_keys<T>(&self, f: impl FnOnce(&LocalKeys) -> Result<T>) -> Result<T> {
        let keys = self.local_keys.lock().map_err(|e| lock_error(&e))?;
        let Some(keys) = keys.as_ref() else {
            return Err(crate::MessagingError::Invalid(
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
        let frame = self.with_local_keys(|keys| {
            let (msg1, state) = aether_crypto::noise::initiator_begin_session(
                &keys.kem,
                peer_kem_pub,
                &keys.signing,
                SESSION_PROLOGUE,
            )
            .map_err(crate::MessagingError::Crypto)?;
            self.pending_handshakes
                .lock()
                .map_err(|e| lock_error(&e))?
                .insert(peer_id.to_string(), state);
            self.peer_keys.lock().map_err(|e| lock_error(&e))?.insert(
                peer_id.to_string(),
                PeerSessionKeys {
                    kem_public: peer_kem_pub.clone(),
                    sig_public: peer_sig_pub.clone(),
                    handshake_hash: None,
                },
            );
            Ok(HandshakeFrame::Initiate(msg1.to_bytes()))
        })?;
        Ok(frame)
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
    /// Returns the [`HandshakeFrame::Respond`] frame to send back to
    /// the peer.
    ///
    /// # Errors
    ///
    /// Returns an error if no local identity is set, the frame is
    /// not an initiate frame, or the signature, decapsulation, or
    /// Noise handshake fails.
    pub fn accept_session(
        &self,
        peer_id: &str,
        peer_kem_pub: &HybridKemPublicKey,
        peer_sig_pub: &HybridVerifyingKey,
        frame: &HandshakeFrame,
    ) -> Result<HandshakeFrame> {
        let HandshakeFrame::Initiate(payload) = frame else {
            return Err(crate::MessagingError::Invalid(format!(
                "expected an initiate handshake frame from peer {peer_id}, got a respond frame"
            )));
        };
        let msg1 = aether_crypto::noise::SessionHandshakeMessage1::from_bytes(payload)
            .map_err(crate::MessagingError::Crypto)?;
        let (msg2, established) = self.with_local_keys(|keys| {
            aether_crypto::noise::responder_accept_session(
                &msg1,
                &keys.kem,
                &keys.signing,
                peer_kem_pub,
                peer_sig_pub,
                SESSION_PROLOGUE,
            )
            .map_err(crate::MessagingError::Crypto)
        })?;
        let handshake_hash = established.handshake_hash;
        self.ratchets
            .lock()
            .map_err(|e| lock_error(&e))?
            .insert(peer_id.to_string(), established.into_ratchet());
        self.peer_keys.lock().map_err(|e| lock_error(&e))?.insert(
            peer_id.to_string(),
            PeerSessionKeys {
                kem_public: peer_kem_pub.clone(),
                sig_public: peer_sig_pub.clone(),
                handshake_hash: Some(handshake_hash),
            },
        );
        Ok(HandshakeFrame::Respond(msg2.to_bytes()))
    }

    /// Complete a session handshake this side initiated, processing
    /// the responder's reply frame.
    ///
    /// Verifies the responder's hybrid signature against
    /// `peer_sig_pub` and installs the Double Ratchet (see
    /// `aether-crypto` `noise::InitiatorSessionHandshake::finish`).
    /// The previous ratchet for the peer, if any, is replaced only
    /// here, on success — a failed or replayed reply leaves the old
    /// session untouched.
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
        let HandshakeFrame::Respond(payload) = frame else {
            return Err(crate::MessagingError::Invalid(format!(
                "expected a respond handshake frame from peer {peer_id}, got an initiate frame"
            )));
        };
        let msg2 = aether_crypto::noise::SessionHandshakeMessage2::from_bytes(payload)
            .map_err(crate::MessagingError::Crypto)?;
        let state = self
            .pending_handshakes
            .lock()
            .map_err(|e| lock_error(&e))?
            .remove(peer_id)
            .ok_or_else(|| {
                crate::MessagingError::Invalid(format!(
                    "no pending handshake for peer {peer_id}; establish a session before completing one"
                ))
            })?;
        let established = state
            .finish(&msg2, peer_sig_pub)
            .map_err(crate::MessagingError::Crypto)?;
        let handshake_hash = established.handshake_hash;
        self.ratchets
            .lock()
            .map_err(|e| lock_error(&e))?
            .insert(peer_id.to_string(), established.into_ratchet());
        if let Ok(mut peer_keys) = self.peer_keys.lock()
            && let Some(keys) = peer_keys.get_mut(peer_id)
        {
            keys.handshake_hash = Some(handshake_hash);
        }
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

    /// Whether a ratchet session exists for `peer_id`.
    pub fn has_session(&self, peer_id: &str) -> bool {
        self.ratchets.lock().is_ok_and(|r| r.contains_key(peer_id))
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
        let mut ratchets = self.ratchets.lock().map_err(|e| lock_error(&e))?;
        let Some(ratchet) = ratchets.get_mut(peer_id) else {
            return Err(crate::MessagingError::Invalid(format!(
                "no ratchet session established for peer {peer_id}; establish one before rekeying"
            )));
        };
        ratchet.rekey();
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
        let mut ratchets = self.ratchets.lock().map_err(|e| lock_error(&e))?;
        let Some(ratchet) = ratchets.get_mut(peer_id) else {
            return Err(crate::MessagingError::Invalid(format!(
                "no ratchet session established for peer {peer_id}; establish one before sending"
            )));
        };
        if ratchet.should_rekey() {
            ratchet.rekey();
        }
        let message = ratchet
            .encrypt(plaintext, RATCHET_MESSAGE_AAD)
            .map_err(crate::MessagingError::Crypto)?;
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
        let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(envelope)?);
        self.encrypt_for_peer(peer_id, &plaintext)
    }

    /// Decrypt ratchet bytes received from a peer.
    fn decrypt_for_peer(&self, peer_id: &str, bytes: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let message = RatchetMessage::from_bytes(bytes).map_err(crate::MessagingError::Crypto)?;
        let mut ratchets = self.ratchets.lock().map_err(|e| lock_error(&e))?;
        let Some(ratchet) = ratchets.get_mut(peer_id) else {
            return Err(crate::MessagingError::Invalid(format!(
                "no ratchet session established for peer {peer_id}; cannot decrypt their message"
            )));
        };
        ratchet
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

    /// Encrypt a group message under the group's current key.
    /// Returns `(epoch, ciphertext)`; the AAD binds the group id.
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
        let ciphertext = group.encrypt_message(plaintext, group_id.as_bytes())?;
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
            .decrypt_message(ciphertext, group_id.as_bytes())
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
        let (epoch, group) = {
            let groups = self.groups.lock().map_err(|e| lock_error(&e))?;
            let Some(group) = groups.get(&group_id) else {
                return Err(crate::MessagingError::Invalid(format!(
                    "unknown group {group_id}"
                )));
            };
            (group.epoch, group.clone())
        };
        let mut ratchets = self.ratchets.lock().map_err(|e| lock_error(&e))?;
        let Some(ratchet) = ratchets.get_mut(member_id) else {
            return Err(crate::MessagingError::Invalid(format!(
                "no ratchet session established for peer {member_id}; establish one before sending"
            )));
        };
        // Sealed sender: AAD carries no group id. The receiver
        // learns which group this is only from the group-key-sealed
        // metadata, never from a plaintext frame field.
        let message = group.distribute_key_for(ratchet, b"aether group-key v2")?;
        Ok((epoch, message.to_bytes()))
    }

    /// Accept a group key distributed by `sender_id` for `group_id`
    /// at `epoch`: decrypt it under the sender's 1:1 ratchet and
    /// store a group session for the new key. Overwrites any older
    /// session for the group.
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
        let message =
            RatchetMessage::from_bytes(ratchet_bytes).map_err(crate::MessagingError::Crypto)?;
        let mut ratchets = self.ratchets.lock().map_err(|e| lock_error(&e))?;
        let Some(ratchet) = ratchets.get_mut(sender_id) else {
            return Err(crate::MessagingError::Invalid(format!(
                "no ratchet session established for peer {sender_id}; cannot receive their group key"
            )));
        };
        let key = GroupSession::receive_distributed_key(&message, ratchet, b"aether group-key v2")?;
        drop(ratchets);
        let mut group = GroupSession::new(
            group_id,
            vec![self.local_peer_id.clone(), sender_id.to_string()],
        );
        group.epoch = epoch;
        group.group_key = key;
        self.groups
            .lock()
            .map_err(|e| lock_error(&e))?
            .insert(group_id, group);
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
        let message =
            RatchetMessage::from_bytes(ratchet_bytes).map_err(crate::MessagingError::Crypto)?;
        let key = {
            let mut ratchets = self.ratchets.lock().map_err(|e| lock_error(&e))?;
            let Some(ratchet) = ratchets.get_mut(sender_id) else {
                return Err(crate::MessagingError::Invalid(format!(
                    "no ratchet session established for peer {sender_id}; cannot receive their group key"
                )));
            };
            GroupSession::receive_distributed_key(&message, ratchet, b"aether group-key v2")?
        };
        let metadata =
            aether_crypto::aead::decrypt(&key, metadata_ciphertext, b"aether group metadata v2")
                .map_err(crate::MessagingError::Crypto)?;
        Ok((key, metadata))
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
        let mut groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        // Never downgrade: a replayed key frame from an older
        // epoch (e.g. from a since-removed member) must not
        // replace the current key. Same-epoch re-distribution
        // is the normal recovery path and stays allowed; the
        // app layer gates *who* may distribute at all.
        if groups
            .get(&group_id)
            .is_some_and(|existing| epoch < existing.epoch)
        {
            return Err(crate::MessagingError::Invalid(format!(
                "group key epoch {epoch} is older than the installed epoch"
            )));
        }
        let mut group = GroupSession::new(
            group_id,
            vec![self.local_peer_id.clone(), sender_id.to_string()],
        );
        group.epoch = epoch;
        group.group_key = key;
        groups.insert(group_id, group);
        Ok(())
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
            if let Ok(plaintext) = group.decrypt_message(ciphertext, group.group_id.as_bytes()) {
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
        let mut groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        let Some(group) = groups.get_mut(&group_id) else {
            return Err(crate::MessagingError::Invalid(format!(
                "unknown group {group_id}"
            )));
        };
        group.add_member(member_id);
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
        let mut groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        let Some(group) = groups.get_mut(&group_id) else {
            return Err(crate::MessagingError::Invalid(format!(
                "unknown group {group_id}"
            )));
        };
        group.remove_member(member_id);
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
        let mut groups = self.groups.lock().map_err(|e| lock_error(&e))?;
        let Some(group) = groups.get_mut(&group_id) else {
            return Ok(None);
        };
        if group.replace_member(old_member_id, new_member_id) {
            Ok(Some(group.epoch))
        } else {
            Ok(None)
        }
    }

    /// The remote peer of a conversation (the member that is not us).
    fn remote_peer_of(&self, conversation_id: Uuid) -> Result<String> {
        let conversations = self.store.list_conversations()?;
        let Some(conversation) = conversations
            .iter()
            .find(|c| c.id == conversation_id.to_string())
        else {
            return Err(crate::MessagingError::Invalid(format!(
                "unknown conversation {conversation_id}"
            )));
        };
        conversation
            .members
            .iter()
            .find(|m| *m != &self.local_peer_id)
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
        let envelope = Envelope::for_message(self.local_peer_id.clone(), message.clone());
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        self.persist_message(&message, DeliveryStatus::Queued)?;
        self.queue
            .lock()
            .map_err(|e| lock_error(&e))?
            .enqueue(message);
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
    /// `expires_at_millis` (disappearing messages).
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
        let peer_id = addr.id.to_string();
        let mut message = Message::text(
            conversation_id,
            self.local_peer_id.clone(),
            text.to_string(),
        );
        message.expires_at_millis = expires_at_millis;
        let envelope = Envelope::for_message(self.local_peer_id.clone(), message.clone());
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        self.persist_message(&message, DeliveryStatus::Queued)?;
        node.send_to(addr, &bytes).await?;
        self.mark_status(&message.id, DeliveryStatus::Sent)?;
        Ok(())
    }

    /// Re-send a message that was already persisted and queued
    /// (same id, same body) over a live node, and mark it Sent.
    /// This is the offline-queue flush path: the message is NOT
    /// re-persisted as a new message, so no duplicate appears in
    /// history. The caller drops the message from the in-memory
    /// queue (see [`MessagingSession::drop_queued`]) on success.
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
        let envelope = Envelope::for_message(self.local_peer_id.clone(), message.clone());
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        node.send_to(addr, &bytes).await?;
        self.mark_status(&message.id, DeliveryStatus::Sent)?;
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
    ///
    /// # Errors
    ///
    /// Returns an error if the transport fails.
    pub async fn send_handshake_via_node(
        &self,
        node: &Node,
        addr: EndpointAddr,
        frame: &HandshakeFrame,
    ) -> Result<()> {
        node.send_handshake(addr, frame).await?;
        Ok(())
    }

    /// Handle one incoming handshake frame from a peer: an initiate
    /// frame is accepted (returning the respond frame to send back),
    /// a respond frame completes a handshake this side initiated
    /// (returning `None`). `peer_kem_pub` and `peer_sig_pub` are the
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

    /// Ingest an already-authenticated envelope from `peer_id`.
    /// The live path decrypts the ratchet frame first; the DHT
    /// Either way the envelope
    /// sender must be the authenticated peer.
    ///
    /// # Errors
    /// On sender mismatch or store failure.
    pub fn handle_envelope(&self, peer_id: &str, envelope: Envelope) -> Result<HandledFrame> {
        let peer_id = peer_id.to_string();
        if envelope.sender != peer_id {
            return Err(crate::MessagingError::Invalid(
                "envelope sender does not match the sending peer".into(),
            ));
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
            self.mark_status(&receipt.message_id, receipt.status)?;
            return Ok(HandledFrame::with_receipt(receipt));
        }
        if let Some(reaction) = envelope.reaction {
            self.apply_remote_reaction(
                &peer_id,
                reaction.message_id,
                &reaction.emoji,
                reaction.added,
            )?;
            return Ok(HandledFrame::default());
        }
        if let Some(edit) = envelope.edit {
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
            let author = self.authorised_author(delete.message_id, &peer_id);
            let outcome = crate::delete::apply_remote_delete(&self.store, &author, &delete)?;
            if matches!(outcome, DeleteOutcome::Applied { .. }) {
                // The message was tombstoned: drop it from the
                // online retry queue too, so a message deleted before
                // it was ever sent never goes out afterwards.
                self.drop_queued(delete.message_id);
            }
            return Ok(HandledFrame::with_delete(outcome));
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
            crate::pins::apply_remote_pin_state(&self.store, &pin_state)?;
            return Ok(HandledFrame::with_pin_state(pin_state));
        }
        if let Some(custom) = envelope.custom {
            return Ok(HandledFrame::with_custom(custom));
        }
        if let Some(typing) = envelope.typing {
            // The claimed typer must be the authenticated peer.
            if typing.peer_id != peer_id {
                return Ok(HandledFrame::default());
            }
            return Ok(HandledFrame::with_typing(typing));
        }
        let Some(message) = envelope.message else {
            return Ok(HandledFrame::default());
        };
        if message.sender_id != envelope.sender {
            return Err(crate::MessagingError::Invalid(
                "envelope sender does not match message sender".into(),
            ));
        }
        self.persist_message(&message, DeliveryStatus::Delivered)?;
        Ok(HandledFrame::with_message(message))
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
        fn rank(status: &str) -> u8 {
            match status {
                "sent" => 1,
                "delivered" => 2,
                "read" => 3,
                _ => 0, // queued / failed / unknown
            }
        }
        let Some(mut record) = self.store.get_message(&message_id.to_string())? else {
            return Ok(());
        };
        let new = status_str(status);
        if rank(new) < rank(&record.status)
            || (status == DeliveryStatus::Failed && rank(&record.status) >= 2)
        {
            return Ok(());
        }
        record.status = new.to_string();
        self.store.put_message(&record)?;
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
        node.send_to(addr, &bytes).await?;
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
        self.drop_queued(message_id);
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
        self.drop_queued(message_id);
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
        if frame.kind.trim().is_empty() {
            return Err(crate::MessagingError::Invalid(
                "custom frame kind must not be empty".to_string(),
            ));
        }
        let peer_id = addr.id.to_string();
        let envelope = Envelope::for_custom(self.local_peer_id.clone(), conversation_id, frame);
        let bytes = self.encrypt_envelope_for_peer(&peer_id, &envelope)?;
        node.send_to(addr, &bytes).await?;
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
    pub fn queued_count(&self) -> usize {
        self.queue.lock().map_or(0, |q| q.len())
    }

    /// Snapshot of the messages waiting in the online retry queue, in
    /// send order, without removing them. The app's flush sends
    /// each one (see [`MessagingSession::send_existing_via_node`])
    /// and drops it from the queue on success.
    pub fn queued_messages(&self) -> Vec<Message> {
        self.queue
            .lock()
            .map_or_else(|_| Vec::new(), |q| q.snapshot())
    }

    /// Drop one message from the in-memory online retry queue by id
    /// (after a store-based flush re-sent it). Returns `true`
    /// when a message was removed.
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

    fn cleanup(path: &PathBuf) {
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
        assert_eq!(session.queued_count(), 0);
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

    fn stored_status(session: &MessagingSession, conv: Uuid, id: Uuid) -> String {
        session
            .history(conv)
            .unwrap()
            .into_iter()
            .find(|m| m.id == id.to_string())
            .expect("sent message in history")
            .status
    }

    #[tokio::test]
    // End-to-end test: long by nature (two nodes, handshake,
    // encrypted message, receipt round-trip).
    #[expect(clippy::too_many_lines)]
    async fn e2e_encrypted_text_and_receipt_over_two_nodes() {
        let (store_a, path_a) = temp_store("e2e-a");
        let (store_b, path_b) = temp_store("e2e-b");
        let mut node_a = Node::bind_local().await.unwrap();
        let mut node_b = Node::bind_local().await.unwrap();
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
        let frame2 = if let Ok(Ok(())) = frame2 {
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
        let (message, real_path) = if let Ok(Ok(())) = sent {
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
                    },
                    &identity_b.kem_public(),
                    &identity_b.signing_public(),
                )
                .unwrap();
            let bytes = session_a.send_text(conv, "hello e2e", &[0u8; 32]).unwrap();
            let frame = IncomingFrame {
                peer: node_a.id(),
                payload: bytes,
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
}
