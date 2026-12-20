//! Wire envelopes: a message, encrypted with a session key.
//!
//! Envelope layout (JSON, then AEAD-encrypted):
//! ```json
//! {
//!   "version": 1,
//!   "sender": "<fingerprint hex>",
//!   "conversation_id": "<uuid>",
//!   "message": { ... },
//!   "receipt": null,
//!   "typing": null
//! }
//! ```
//! The encrypted bytes are the P2P frame payload. In v1 the session
//! key is the Double Ratchet message key for that conversation;
//! `encrypt_envelope` / `decrypt_envelope` take the key explicitly so
//! the ratchet session management in `session.rs` stays testable.
//!
//! Wire format of `encrypt_envelope` output (sealed sender, v2):
//! ```text
//! "AESE02" (6 bytes) || AEAD ciphertext (nonce || ciphertext || tag)
//! ```
//! Neither the sender nor the conversation id travels in
//! plaintext: both live only inside the encrypted body, so a
//! live relay, or a network observer learns nothing about who
//! sent the envelope or which conversation it belongs to.
//! Routing uses the transport peer only, never a plaintext
//! header. `AAD = b"aether envelope v2"`.

use aether_crypto::aead::{decrypt, encrypt};
use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::types::{Message, Receipt, TypingIndicator};
use crate::{MessagingError, Result};

/// Fixed AAD prefix for envelopes.
const ENVELOPE_AAD_PREFIX: &[u8] = b"aether envelope v2";
/// Magic prefix of a sealed-sender (v2) envelope.
pub const SEALED_ENVELOPE_MAGIC: &[u8; 6] = b"AESE02";

/// Build the legacy (v1) AAD for an envelope: the fixed prefix,
/// then the conversation id bytes, then the sender bytes.
///
/// This is **not** the AAD [`encrypt_envelope`] uses: sealed-sender
/// v2 encrypts with the fixed prefix alone, because the sender and
/// conversation id live inside the ciphertext and are unknown to
/// the receiver before decryption. Sender/conversation binding in
/// v2 comes from the authenticated contents plus the caller's
/// sender check (`MessagingSession::handle_envelope`), never from
/// this helper. Retained for v1 interop code that still names it.
#[must_use]
pub fn envelope_aad(conversation_id: Uuid, sender: &str) -> Vec<u8> {
    let mut aad = ENVELOPE_AAD_PREFIX.to_vec();
    aad.extend_from_slice(conversation_id.as_bytes());
    aad.extend_from_slice(sender.as_bytes());
    aad
}

/// A reaction to a message, sent to the peer so reactions are
/// shared, not local-only. Carried in [`Envelope::reaction`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReactionFrame {
    /// Id of the message being reacted to.
    pub message_id: Uuid,
    /// The emoji reaction.
    pub emoji: String,
    /// `true` = add the reaction, `false` = remove it.
    pub added: bool,
}

/// An edit of a message the sender already sent, carried in
/// [`Envelope::edit`]. The receiver applies it to the stored
/// message (see `edit::apply_remote_edit`): the body becomes
/// `new_body`, `edited_millis` is recorded, and the original
/// `sent_millis` is kept. Only the original sender's edit is
/// honoured; an edit from anyone else is rejected on receipt.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EditFrame {
    /// Id of the message being edited.
    pub message_id: Uuid,
    /// New text (or new caption, for image/video messages).
    pub new_body: String,
    /// Unix millis when the edit was made.
    pub edited_millis: u64,
}

impl fmt::Debug for EditFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditFrame")
            .field("message_id", &self.message_id)
            .field(
                "new_body",
                &format_args!("[{} bytes redacted]", self.new_body.len()),
            )
            .field("edited_millis", &self.edited_millis)
            .finish()
    }
}
impl Drop for EditFrame {
    fn drop(&mut self) {
        self.new_body.zeroize();
    }
}

/// A delete-for-everyone of a message the sender already sent,
/// carried in [`Envelope::delete`]. The receiver tombstones the
/// stored message (see `delete::apply_remote_delete`): the body
/// and media reference are wiped, the kind becomes `"deleted"`,
/// and the id, sender and `sent_millis` are kept so the UI can
/// show a "This message was deleted" placeholder in place. Only
/// the original sender's delete is honoured; a delete from
/// anyone else is rejected on receipt. The frame is
/// ratchet-encrypted like [`EditFrame`]: there is no plaintext
/// delete path anywhere.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeleteFrame {
    /// Id of the message being deleted.
    pub message_id: Uuid,
    /// Unix millis when the delete was made.
    pub deleted_millis: u64,
}

/// The pinned-message list of one conversation, carried in
/// [`Envelope::pin_state`]. The receiver replaces its stored pin
/// list with this one (unknown message ids are dropped), so all
/// members converge on the same list: last writer wins. Sent
/// after every local pin/unpin; the app fans it out to each
/// member of a group/channel over their 1:1 ratchet.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinStateFrame {
    /// Conversation the pins belong to.
    pub conversation_id: Uuid,
    /// Pinned message ids, in pin order.
    pub pinned_message_ids: Vec<String>,
    /// Unix millis when this pin state was produced.
    pub updated_millis: u64,
}

/// A generic typed passthrough frame, carried in
/// [`Envelope::custom`]. Features that need their own wire frame
/// (for example live location) define their payload as JSON in
/// `payload_json` and send it through this frame instead of
/// growing the envelope: the envelope encrypts and routes it, the
/// receiving feature parses `payload_json` by `kind`. The
/// envelope never interprets the payload.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomFrame {
    /// Frame type, e.g. `"live_location"`. Receivers dispatch on
    /// this; unknown kinds are ignored, never an error.
    pub kind: String,
    /// JSON payload for `kind`.
    pub payload_json: String,
}

impl fmt::Debug for CustomFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomFrame")
            .field("kind", &self.kind)
            .field(
                "payload_json",
                &format_args!("[{} bytes redacted]", self.payload_json.len()),
            )
            .finish()
    }
}
impl Drop for CustomFrame {
    fn drop(&mut self) {
        self.payload_json.zeroize();
    }
}

/// Creation of a poll, carried in [`Envelope::poll_create`].
/// The receiver stores a `MessageRecord` with kind `"poll"`
/// (body = the question) plus a `PollRecord` holding the
/// options, ballots and closed flag (see `polls`). The poll id
/// is the id of the poll message, so a create for a poll the
/// receiver already knows is a duplicate and is ignored.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PollCreateFrame {
    /// Poll id (= the poll message id).
    pub poll_id: Uuid,
    /// Conversation the poll belongs to.
    pub conversation_id: Uuid,
    /// The poll question.
    pub question: String,
    /// Option labels, in display order (2..=10).
    pub options: Vec<String>,
    /// Whether a voter may pick more than one option.
    pub multiple_choice: bool,
    /// Unix millis when the poll was created.
    pub created_millis: u64,
}

impl fmt::Debug for PollCreateFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PollCreateFrame")
            .field("poll_id", &self.poll_id)
            .field("conversation_id", &self.conversation_id)
            .field(
                "question",
                &format_args!("[{} bytes redacted]", self.question.len()),
            )
            .field(
                "options",
                &format_args!("[{} redacted]", self.options.len()),
            )
            .field("multiple_choice", &self.multiple_choice)
            .field("created_millis", &self.created_millis)
            .finish()
    }
}
impl Drop for PollCreateFrame {
    fn drop(&mut self) {
        self.question.zeroize();
        for option in &mut self.options {
            option.zeroize();
        }
    }
}

/// One ballot in a poll, carried in [`Envelope::poll_vote`].
/// Voting again replaces the voter's previous ballot (a vote
/// change), it never adds a second ballot. A vote for an
/// unknown or closed poll, or with an out-of-range option
/// index, is ignored on receipt.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PollVoteFrame {
    /// Poll id (= the poll message id).
    pub poll_id: Uuid,
    /// Conversation the poll belongs to.
    pub conversation_id: Uuid,
    /// Option indexes chosen, in option order. Exactly one
    /// index for a single-choice poll, one or more for a
    /// multiple-choice poll.
    pub option_indexes: Vec<usize>,
    /// Unix millis when the vote was cast.
    pub voted_millis: u64,
}

/// Closing a poll, carried in [`Envelope::poll_close`]. Only
/// the poll creator's close is honoured; a close from anyone
/// else, or for an unknown poll, is ignored on receipt.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PollCloseFrame {
    /// Poll id (= the poll message id).
    pub poll_id: Uuid,
    /// Conversation the poll belongs to.
    pub conversation_id: Uuid,
    /// Unix millis when the poll was closed.
    pub closed_millis: u64,
}

/// A wire envelope (before encryption).
#[derive(Clone, Serialize, Deserialize)]
pub struct Envelope {
    /// Envelope version (currently 1).
    pub version: u32,
    /// Sender fingerprint hex.
    pub sender: String,
    /// Conversation id.
    pub conversation_id: Uuid,
    /// Message, if this envelope carries one.
    pub message: Option<Message>,
    /// Receipt, if this envelope carries one.
    pub receipt: Option<Receipt>,
    /// Typing indicator, if this envelope carries one.
    pub typing: Option<TypingIndicator>,
    /// Reaction, if this envelope carries one. `#[serde(default)]`
    /// so envelopes written before reactions existed still parse.
    #[serde(default)]
    pub reaction: Option<ReactionFrame>,
    /// Message edit, if this envelope carries one.
    /// `#[serde(default)]` so envelopes written before edits
    /// existed still parse.
    #[serde(default)]
    pub edit: Option<EditFrame>,
    /// Message delete-for-everyone, if this envelope carries
    /// one. `#[serde(default)]` so envelopes written before
    /// deletes existed still parse.
    #[serde(default)]
    pub delete: Option<DeleteFrame>,
    /// Pin-state broadcast, if this envelope carries one.
    /// `#[serde(default)]` so envelopes written before pins
    /// existed still parse.
    #[serde(default)]
    pub pin_state: Option<PinStateFrame>,
    /// Generic typed frame, if this envelope carries one.
    /// `#[serde(default)]` so envelopes written before custom
    /// frames existed still parse.
    #[serde(default)]
    pub custom: Option<CustomFrame>,
    /// Poll creation, if this envelope carries one.
    /// `#[serde(default)]` so envelopes written before polls
    /// existed still parse.
    #[serde(default)]
    pub poll_create: Option<PollCreateFrame>,
    /// Poll vote, if this envelope carries one.
    /// `#[serde(default)]` so envelopes written before polls
    /// existed still parse.
    #[serde(default)]
    pub poll_vote: Option<PollVoteFrame>,
    /// Poll close, if this envelope carries one.
    /// `#[serde(default)]` so envelopes written before polls
    /// existed still parse.
    #[serde(default)]
    pub poll_close: Option<PollCloseFrame>,
}

impl Envelope {
    /// Create an envelope carrying a message.
    #[must_use]
    pub fn for_message(sender: String, message: Message) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id: message.conversation_id,
            message: Some(message),
            receipt: None,
            typing: None,
            reaction: None,
            edit: None,
            delete: None,
            pin_state: None,
            custom: None,
            poll_create: None,
            poll_vote: None,
            poll_close: None,
        }
    }

    /// Create an envelope carrying a receipt.
    #[must_use]
    pub fn for_receipt(sender: String, conversation_id: Uuid, receipt: Receipt) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id,
            message: None,
            receipt: Some(receipt),
            typing: None,
            reaction: None,
            edit: None,
            delete: None,
            pin_state: None,
            custom: None,
            poll_create: None,
            poll_vote: None,
            poll_close: None,
        }
    }

    /// Create an envelope carrying a reaction to a message.
    #[must_use]
    pub fn for_reaction(sender: String, conversation_id: Uuid, reaction: ReactionFrame) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id,
            message: None,
            receipt: None,
            typing: None,
            reaction: Some(reaction),
            edit: None,
            delete: None,
            pin_state: None,
            custom: None,
            poll_create: None,
            poll_vote: None,
            poll_close: None,
        }
    }

    /// Create an envelope carrying a typing indicator.
    #[must_use]
    pub fn for_typing(sender: String, typing: TypingIndicator) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id: typing.conversation_id,
            message: None,
            receipt: None,
            typing: Some(typing),
            reaction: None,
            edit: None,
            delete: None,
            pin_state: None,
            custom: None,
            poll_create: None,
            poll_vote: None,
            poll_close: None,
        }
    }

    /// Create an envelope carrying a message edit.
    #[must_use]
    pub fn for_edit(sender: String, conversation_id: Uuid, edit: EditFrame) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id,
            message: None,
            receipt: None,
            typing: None,
            reaction: None,
            edit: Some(edit),
            delete: None,
            pin_state: None,
            custom: None,
            poll_create: None,
            poll_vote: None,
            poll_close: None,
        }
    }

    /// Create an envelope carrying a message delete-for-everyone.
    #[must_use]
    pub fn for_delete(sender: String, conversation_id: Uuid, delete: DeleteFrame) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id,
            message: None,
            receipt: None,
            typing: None,
            reaction: None,
            edit: None,
            delete: Some(delete),
            pin_state: None,
            custom: None,
            poll_create: None,
            poll_vote: None,
            poll_close: None,
        }
    }

    /// Create an envelope carrying a pin-state broadcast.
    #[must_use]
    pub fn for_pin_state(sender: String, pin_state: PinStateFrame) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id: pin_state.conversation_id,
            message: None,
            receipt: None,
            typing: None,
            reaction: None,
            edit: None,
            delete: None,
            pin_state: Some(pin_state),
            custom: None,
            poll_create: None,
            poll_vote: None,
            poll_close: None,
        }
    }

    /// Create an envelope carrying a generic typed frame.
    #[must_use]
    pub fn for_custom(sender: String, conversation_id: Uuid, custom: CustomFrame) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id,
            message: None,
            receipt: None,
            typing: None,
            reaction: None,
            edit: None,
            delete: None,
            pin_state: None,
            custom: Some(custom),
            poll_create: None,
            poll_vote: None,
            poll_close: None,
        }
    }

    /// Create an envelope carrying a poll creation.
    #[must_use]
    pub fn for_poll_create(
        sender: String,
        conversation_id: Uuid,
        poll_create: PollCreateFrame,
    ) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id,
            message: None,
            receipt: None,
            typing: None,
            reaction: None,
            edit: None,
            delete: None,
            pin_state: None,
            custom: None,
            poll_create: Some(poll_create),
            poll_vote: None,
            poll_close: None,
        }
    }

    /// Create an envelope carrying a poll vote.
    #[must_use]
    pub fn for_poll_vote(sender: String, conversation_id: Uuid, poll_vote: PollVoteFrame) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id,
            message: None,
            receipt: None,
            typing: None,
            reaction: None,
            edit: None,
            delete: None,
            pin_state: None,
            custom: None,
            poll_create: None,
            poll_vote: Some(poll_vote),
            poll_close: None,
        }
    }

    /// Create an envelope carrying a poll close.
    #[must_use]
    pub fn for_poll_close(
        sender: String,
        conversation_id: Uuid,
        poll_close: PollCloseFrame,
    ) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id,
            message: None,
            receipt: None,
            typing: None,
            reaction: None,
            edit: None,
            delete: None,
            pin_state: None,
            custom: None,
            poll_create: None,
            poll_vote: None,
            poll_close: Some(poll_close),
        }
    }
}

impl fmt::Debug for Envelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print the sender or any payload contents: an
        // envelope in a log line must not become a plaintext copy
        // of the message it carries.
        let payload = if self.message.is_some() {
            "message"
        } else if self.receipt.is_some() {
            "receipt"
        } else if self.typing.is_some() {
            "typing"
        } else if self.reaction.is_some() {
            "reaction"
        } else if self.edit.is_some() {
            "edit"
        } else if self.delete.is_some() {
            "delete"
        } else if self.pin_state.is_some() {
            "pin_state"
        } else if self.custom.is_some() {
            "custom"
        } else if self.poll_create.is_some() {
            "poll_create"
        } else if self.poll_vote.is_some() {
            "poll_vote"
        } else if self.poll_close.is_some() {
            "poll_close"
        } else {
            "empty"
        };
        f.debug_struct("Envelope")
            .field("version", &self.version)
            .field("conversation_id", &self.conversation_id)
            .field("payload", &payload)
            .finish_non_exhaustive()
    }
}

impl Envelope {
    /// Structural validity every envelope must satisfy before it
    /// is encrypted, or after it is decrypted and before any of
    /// it is applied: known version, a named sender, **exactly
    /// one** payload, and every payload that names a conversation
    /// naming the envelope's conversation.
    ///
    /// Exactly-one matters: the receiver dispatches on the first
    /// payload it finds, so an envelope smuggling a second
    /// payload (message + receipt, edit + delete, ...) would have
    /// the rest silently ignored — ambiguous wire data must be
    /// refused, never partially applied. Inner/outer conversation
    /// agreement stops a payload being filed under a conversation
    /// the envelope (and the receiver's conversation gate) never
    /// named.
    ///
    /// # Errors
    ///
    /// [`MessagingError::Invalid`] naming the violated rule.
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(MessagingError::Invalid(format!(
                "unsupported envelope version {}",
                self.version
            )));
        }
        if self.sender.is_empty() || self.sender.len() > 512 {
            return Err(MessagingError::Invalid(
                "envelope sender must be 1..=512 bytes".into(),
            ));
        }
        // A receipt names its sender in `peer_id`; if that could
        // differ from the envelope sender, a peer could forge
        // seen state in another peer's name (receipt poisoning)
        // on any path that trusts the inner field.
        if let Some(receipt) = &self.receipt
            && receipt.peer_id != self.sender
        {
            return Err(MessagingError::Invalid(
                "envelope sender does not match receipt peer".into(),
            ));
        }
        if let Some(reaction) = &self.reaction
            && (reaction.emoji.is_empty() || reaction.emoji.len() > 256)
        {
            return Err(MessagingError::Invalid(
                "reaction emoji must be 1..=256 bytes".into(),
            ));
        }
        if let Some(custom) = &self.custom
            && (custom.kind.trim().is_empty() || custom.kind.len() > 128)
        {
            return Err(MessagingError::Invalid(
                "custom frame kind must be 1..=128 bytes".into(),
            ));
        }
        let payloads = usize::from(self.message.is_some())
            + usize::from(self.receipt.is_some())
            + usize::from(self.typing.is_some())
            + usize::from(self.reaction.is_some())
            + usize::from(self.edit.is_some())
            + usize::from(self.delete.is_some())
            + usize::from(self.pin_state.is_some())
            + usize::from(self.custom.is_some())
            + usize::from(self.poll_create.is_some())
            + usize::from(self.poll_vote.is_some())
            + usize::from(self.poll_close.is_some());
        if payloads != 1 {
            return Err(MessagingError::Invalid(format!(
                "envelope must carry exactly one payload, carries {payloads}"
            )));
        }
        let inner = if let Some(message) = &self.message {
            if message.sender_id != self.sender {
                return Err(MessagingError::Invalid(
                    "envelope sender does not match message sender".into(),
                ));
            }
            Some(message.conversation_id)
        } else if let Some(typing) = &self.typing {
            if typing.peer_id != self.sender {
                return Err(MessagingError::Invalid(
                    "envelope sender does not match typing peer".into(),
                ));
            }
            Some(typing.conversation_id)
        } else if let Some(pin_state) = &self.pin_state {
            Some(pin_state.conversation_id)
        } else if let Some(poll_create) = &self.poll_create {
            Some(poll_create.conversation_id)
        } else if let Some(poll_vote) = &self.poll_vote {
            Some(poll_vote.conversation_id)
        } else {
            self.poll_close
                .as_ref()
                .map(|poll_close| poll_close.conversation_id)
        };
        if let Some(inner) = inner
            && inner != self.conversation_id
        {
            return Err(MessagingError::Invalid(
                "envelope conversation does not match payload conversation".into(),
            ));
        }
        Ok(())
    }
}

/// Encrypt an envelope with a 32-byte session key.
///
/// Sealed sender: the output is only the v2 magic plus AEAD
/// ciphertext. Sender and conversation id are inside the
/// encrypted body, never in a plaintext header.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn encrypt_envelope(session_key: &[u8; 32], envelope: &Envelope) -> Result<Vec<u8>> {
    envelope.validate()?;
    let json = Zeroizing::new(serde_json::to_vec(envelope)?);
    let ciphertext =
        encrypt(session_key, &json, ENVELOPE_AAD_PREFIX).map_err(MessagingError::Crypto)?;
    let mut out = Vec::with_capacity(SEALED_ENVELOPE_MAGIC.len() + ciphertext.len());
    out.extend_from_slice(SEALED_ENVELOPE_MAGIC);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a sealed-sender (v2) envelope with a 32-byte session
/// key. Legacy v1 plaintext-header envelopes are rejected: the
/// header leaked sender + conversation to every relay/carrier.
/// The decrypted envelope must pass [`Envelope::validate`].
///
/// Direction/reflection note: this is a bare symmetric-key AEAD,
/// so with the *same* key in both directions an envelope can be
/// reflected back to its sender and will decrypt; the sender
/// check on receipt is what refuses it. The ratchet path
/// (`MessagingSession`) is direction-separated and does not have
/// this property — prefer it for peer traffic.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn decrypt_envelope(session_key: &[u8; 32], ciphertext: &[u8]) -> Result<Envelope> {
    let Some(body) = ciphertext.strip_prefix(SEALED_ENVELOPE_MAGIC.as_slice()) else {
        return Err(MessagingError::Invalid(
            "envelope is not sealed-sender v2 (plaintext header rejected)".into(),
        ));
    };
    let json = Zeroizing::new(
        decrypt(session_key, body, ENVELOPE_AAD_PREFIX).map_err(MessagingError::Crypto)?,
    );
    let envelope: Envelope = serde_json::from_slice(&json)?;
    envelope.validate()?;
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ConversationId, MessageKind};

    fn test_envelope() -> Envelope {
        let message = Message {
            id: Uuid::now_v7(),
            conversation_id: ConversationId::now_v7(),
            sender_id: "peer-a".into(),
            kind: MessageKind::Text {
                text: "hello".into(),
            },
            reply_to: None,
            reactions: Vec::new(),
            sent_millis: 1,
            status: crate::types::DeliveryStatus::Sent,
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        };
        Envelope::for_message("peer-a".into(), message)
    }

    #[test]
    fn envelope_round_trip() {
        let key = [9u8; 32];
        let envelope = test_envelope();
        let ct = encrypt_envelope(&key, &envelope).unwrap();
        let back = decrypt_envelope(&key, &ct).unwrap();
        assert_eq!(back.message.unwrap(), envelope.message.unwrap());
        // Sealed sender: no sender / conversation id in plaintext.
        assert!(ct.starts_with(SEALED_ENVELOPE_MAGIC));
        assert!(!ct.windows(6).any(|w| w == b"peer-a"));
        assert!(
            !ct.windows(16)
                .any(|w| w == envelope.conversation_id.as_bytes())
        );
        assert_eq!(
            envelope_aad(envelope.conversation_id, &envelope.sender).len(),
            18 + 16 + 6
        );
    }

    #[test]
    fn envelope_header_tamper_fails() {
        let key = [9u8; 32];
        let envelope = test_envelope();
        // Legacy v1 plaintext-header form is rejected outright.
        let mut legacy = envelope.conversation_id.as_bytes().to_vec();
        legacy.extend_from_slice(&6u32.to_be_bytes());
        legacy.extend_from_slice(b"peer-a");
        legacy.extend_from_slice(&encrypt_envelope(&key, &envelope).unwrap());
        assert!(decrypt_envelope(&key, &legacy).is_err());
        // Flip a ciphertext byte: AEAD fails.
        let mut ct = encrypt_envelope(&key, &envelope).unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 1;
        assert!(decrypt_envelope(&key, &ct).is_err());
        // A wrong key fails as well.
        assert!(decrypt_envelope(&[8u8; 32], &encrypt_envelope(&key, &envelope).unwrap()).is_err());
    }

    #[test]
    fn envelope_aad_binds_conversation_and_sender() {
        let a = envelope_aad(Uuid::now_v7(), "peer-a");
        let b = envelope_aad(Uuid::now_v7(), "peer-a");
        assert_ne!(a, b, "different conversations must give different AAD");
        let conv = Uuid::now_v7();
        assert_ne!(
            envelope_aad(conv, "peer-a"),
            envelope_aad(conv, "peer-b"),
            "different senders must give different AAD"
        );
    }

    #[test]
    fn reaction_envelope_round_trip_and_old_envelopes_parse() {
        let key = [9u8; 32];
        let conversation_id = ConversationId::now_v7();
        let message_id = Uuid::now_v7();
        let envelope = Envelope::for_reaction(
            "peer-a".into(),
            conversation_id,
            ReactionFrame {
                message_id,
                emoji: "❤️".to_string(),
                added: true,
            },
        );
        let ct = encrypt_envelope(&key, &envelope).unwrap();
        let back = decrypt_envelope(&key, &ct).unwrap();
        let reaction = back.reaction.unwrap();
        assert_eq!(reaction.message_id, message_id);
        assert_eq!(reaction.emoji, "❤️");
        assert!(reaction.added);
        assert!(back.message.is_none());
        // Envelopes written before reactions existed (no
        // `reaction` field) still parse, with `None`.
        let old = serde_json::json!({
            "version": 1,
            "sender": "peer-a",
            "conversation_id": conversation_id,
            "message": null,
            "receipt": null,
            "typing": null,
        });
        let parsed: Envelope = serde_json::from_value(old).unwrap();
        assert!(parsed.reaction.is_none());
    }

    #[test]
    fn custom_set_emoji_travels_over_the_unchanged_reaction_frame() {
        // A reaction sent from a custom emoji set (any unicode
        // emoji, not just the built-in six) goes through the
        // existing ReactionFrame with no wire change: the frame's
        // `emoji` is a free-form string, so the receiver displays
        // it exactly as sent.
        let key = [9u8; 32];
        let conversation_id = ConversationId::now_v7();
        let message_id = Uuid::now_v7();
        for emoji in ["🔥", "🥳", "🫡", "🤯"] {
            let envelope = Envelope::for_reaction(
                "peer-a".into(),
                conversation_id,
                ReactionFrame {
                    message_id,
                    emoji: emoji.to_string(),
                    added: true,
                },
            );
            let back = decrypt_envelope(&key, &encrypt_envelope(&key, &envelope).unwrap()).unwrap();
            let reaction = back.reaction.unwrap();
            assert_eq!(reaction.message_id, message_id);
            assert_eq!(reaction.emoji, emoji);
            assert!(reaction.added);
        }
        // Toggling one off carries the same emoji with
        // `added: false`.
        let envelope = Envelope::for_reaction(
            "peer-a".into(),
            conversation_id,
            ReactionFrame {
                message_id,
                emoji: "🔥".to_string(),
                added: false,
            },
        );
        let back = decrypt_envelope(&key, &encrypt_envelope(&key, &envelope).unwrap()).unwrap();
        let reaction = back.reaction.unwrap();
        assert_eq!(reaction.emoji, "🔥");
        assert!(!reaction.added);
    }

    #[test]
    fn edit_pin_and_custom_envelope_round_trips() {
        let key = [9u8; 32];
        let conversation_id = ConversationId::now_v7();
        let message_id = Uuid::now_v7();
        let edit = Envelope::for_edit(
            "peer-a".into(),
            conversation_id,
            EditFrame {
                message_id,
                new_body: "fixed typo".to_string(),
                edited_millis: 42,
            },
        );
        let back = decrypt_envelope(&key, &encrypt_envelope(&key, &edit).unwrap()).unwrap();
        let frame = back.edit.unwrap();
        assert_eq!(frame.message_id, message_id);
        assert_eq!(frame.new_body, "fixed typo");
        assert_eq!(frame.edited_millis, 42);
        assert!(back.message.is_none());

        let pin_state = Envelope::for_pin_state(
            "peer-a".into(),
            PinStateFrame {
                conversation_id,
                pinned_message_ids: vec![message_id.to_string(), Uuid::now_v7().to_string()],
                updated_millis: 7,
            },
        );
        let back = decrypt_envelope(&key, &encrypt_envelope(&key, &pin_state).unwrap()).unwrap();
        let pins = back.pin_state.unwrap();
        assert_eq!(pins.conversation_id, conversation_id);
        assert_eq!(pins.pinned_message_ids.len(), 2);
        assert_eq!(pins.updated_millis, 7);

        let custom = Envelope::for_custom(
            "peer-a".into(),
            conversation_id,
            CustomFrame {
                kind: "live_location".to_string(),
                payload_json: r#"{"lat":1.0}"#.to_string(),
            },
        );
        let back = decrypt_envelope(&key, &encrypt_envelope(&key, &custom).unwrap()).unwrap();
        let frame = back.custom.unwrap();
        assert_eq!(frame.kind, "live_location");
        assert_eq!(frame.payload_json, r#"{"lat":1.0}"#);
    }

    #[test]
    fn poll_envelope_round_trips_and_old_envelopes_parse() {
        let key = [9u8; 32];
        let conversation_id = ConversationId::now_v7();
        let poll_id = Uuid::now_v7();
        let create = Envelope::for_poll_create(
            "peer-a".into(),
            conversation_id,
            PollCreateFrame {
                poll_id,
                conversation_id,
                question: "Lunch?".to_string(),
                options: vec!["Pizza".to_string(), "Sushi".to_string()],
                multiple_choice: false,
                created_millis: 11,
            },
        );
        let back = decrypt_envelope(&key, &encrypt_envelope(&key, &create).unwrap()).unwrap();
        let frame = back.poll_create.unwrap();
        assert_eq!(frame.poll_id, poll_id);
        assert_eq!(frame.question, "Lunch?");
        assert_eq!(frame.options.len(), 2);
        assert!(!frame.multiple_choice);
        assert!(back.message.is_none());

        let vote = Envelope::for_poll_vote(
            "peer-b".into(),
            conversation_id,
            PollVoteFrame {
                poll_id,
                conversation_id,
                option_indexes: vec![1],
                voted_millis: 12,
            },
        );
        let back = decrypt_envelope(&key, &encrypt_envelope(&key, &vote).unwrap()).unwrap();
        assert_eq!(back.poll_vote.unwrap().option_indexes, vec![1]);

        let close = Envelope::for_poll_close(
            "peer-a".into(),
            conversation_id,
            PollCloseFrame {
                poll_id,
                conversation_id,
                closed_millis: 13,
            },
        );
        let back = decrypt_envelope(&key, &encrypt_envelope(&key, &close).unwrap()).unwrap();
        assert_eq!(back.poll_close.unwrap().closed_millis, 13);

        // Envelopes written before polls existed still parse.
        let old = serde_json::json!({
            "version": 1,
            "sender": "peer-a",
            "conversation_id": conversation_id,
            "message": null,
            "receipt": null,
            "typing": null,
            "reaction": null,
        });
        let parsed: Envelope = serde_json::from_value(old).unwrap();
        assert!(parsed.poll_create.is_none());
        assert!(parsed.poll_vote.is_none());
        assert!(parsed.poll_close.is_none());
    }

    #[test]
    fn old_envelopes_parse_without_new_frames() {
        let conversation_id = ConversationId::now_v7();
        let old = serde_json::json!({
            "version": 1,
            "sender": "peer-a",
            "conversation_id": conversation_id,
            "message": null,
            "receipt": null,
            "typing": null,
            "reaction": null,
        });
        let parsed: Envelope = serde_json::from_value(old).unwrap();
        assert!(parsed.edit.is_none());
        assert!(parsed.delete.is_none());
        assert!(parsed.pin_state.is_none());
        assert!(parsed.custom.is_none());
    }

    #[test]
    fn delete_envelope_round_trip() {
        let key = [9u8; 32];
        let conversation_id = ConversationId::now_v7();
        let message_id = Uuid::now_v7();
        let delete = Envelope::for_delete(
            "peer-a".into(),
            conversation_id,
            DeleteFrame {
                message_id,
                deleted_millis: 77,
            },
        );
        let back = decrypt_envelope(&key, &encrypt_envelope(&key, &delete).unwrap()).unwrap();
        let frame = back.delete.unwrap();
        assert_eq!(frame.message_id, message_id);
        assert_eq!(frame.deleted_millis, 77);
        assert!(back.message.is_none());
        assert!(back.edit.is_none());
    }

    #[test]
    fn future_envelope_parses_instead_of_dropping_the_frame() {
        // Forward compatibility: a newer build's envelope
        // (version bump, unknown top-level field, unknown
        // message type, unknown delivery status, extra fields
        // inside known structs) must parse. Before the
        // `#[serde(other)]` variants this failed wholesale in
        // `handle_frame` after the ratchet had advanced, so
        // the message vanished with no placeholder.
        let conversation_id = ConversationId::now_v7();
        let future = serde_json::json!({
            "version": 2,
            "sender": "peer-a",
            "conversation_id": conversation_id,
            "future_frame": {"kind": "hologram", "payload": 1},
            "message": {
                "id": Uuid::now_v7(),
                "conversation_id": conversation_id,
                "sender_id": "peer-a",
                "kind": {"type": "hologram", "media_id": "abc", "depth": 3},
                "reply_to": null,
                "reactions": [],
                "sent_millis": 42,
                "status": "teleported",
                "future_field": true
            },
            "receipt": null,
            "typing": null
        });
        let parsed: Envelope = serde_json::from_value(future).unwrap();
        let message = parsed.message.unwrap();
        assert_eq!(message.kind, crate::types::MessageKind::Unknown);
        assert_eq!(message.status, crate::types::DeliveryStatus::Unknown);

        // An unknown custom kind is carried through untouched
        // for the app dispatcher to ignore, never an error.
        let custom = serde_json::json!({
            "version": 2,
            "sender": "peer-a",
            "conversation_id": conversation_id,
            "message": null,
            "receipt": null,
            "typing": null,
            "custom": {"kind": "future_feature", "payload_json": "{\"x\":1}"}
        });
        let parsed: Envelope = serde_json::from_value(custom).unwrap();
        assert_eq!(parsed.custom.unwrap().kind, "future_feature");

        // An unknown receipt status parses and is then dropped
        // by receipt handling, not a frame error.
        let receipt = serde_json::json!({
            "version": 1,
            "sender": "peer-a",
            "conversation_id": conversation_id,
            "message": null,
            "receipt": {
                "message_id": Uuid::now_v7(),
                "peer_id": "peer-a",
                "status": "seen_in_dream",
                "created_millis": 7
            },
            "typing": null
        });
        let parsed: Envelope = serde_json::from_value(receipt).unwrap();
        assert_eq!(
            parsed.receipt.unwrap().status,
            crate::types::DeliveryStatus::Unknown
        );
    }

    #[test]
    fn validate_refuses_multi_payload_version_and_conversation_mismatch() {
        let conversation_id = Uuid::now_v7();
        let message =
            crate::types::Message::text(conversation_id, "peer-a".to_string(), "hi".to_string());
        let mut envelope = Envelope::for_message("peer-a".to_string(), message);
        assert!(envelope.validate().is_ok());
        // Second payload smuggled alongside the message.
        envelope.receipt = Some(Receipt {
            message_id: Uuid::now_v7(),
            peer_id: "peer-a".to_string(),
            status: crate::types::DeliveryStatus::Read,
            created_millis: 1,
        });
        assert!(envelope.validate().is_err());
        assert!(encrypt_envelope(&[7u8; 32], &envelope).is_err());
        envelope.receipt = None;
        envelope.version = 2;
        assert!(envelope.validate().is_err());
        envelope.version = 1;
        envelope.conversation_id = Uuid::now_v7();
        assert!(envelope.validate().is_err());
        // Receipt claiming another peer as its sender is refused
        // at the envelope layer, not only in session handling.
        let forged_receipt = Envelope::for_receipt(
            "peer-a".to_string(),
            conversation_id,
            Receipt {
                message_id: Uuid::now_v7(),
                peer_id: "peer-b".to_string(),
                status: crate::types::DeliveryStatus::Read,
                created_millis: 1,
            },
        );
        assert!(forged_receipt.validate().is_err());
        assert!(encrypt_envelope(&[7u8; 32], &forged_receipt).is_err());
    }
}
