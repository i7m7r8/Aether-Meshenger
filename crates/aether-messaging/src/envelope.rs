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
//! Wire format of `encrypt_envelope` output:
//! ```text
//! conversation_id (16 bytes) || sender_len u32 BE || sender bytes
//!     || AEAD ciphertext (nonce || ciphertext || tag)
//! ```
//! The conversation id and sender travel as a plaintext header so a
//! relay (or a receiver that has not decrypted yet) can route and
//! demultiplex without the key. The same header is bound into the
//! AEAD as associated data, so a header that does not match the
//! encrypted body fails authentication:
//! `AAD = b"aether envelope v1" || conversation_id || sender`.

use aether_crypto::aead::{decrypt, encrypt};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::types::{Message, Receipt, TypingIndicator};
use crate::{MessagingError, Result};

/// Fixed AAD prefix for envelopes.
const ENVELOPE_AAD_PREFIX: &[u8] = b"aether envelope v1";

/// Build the AAD for an envelope: the fixed prefix, then the
/// conversation id bytes, then the sender bytes.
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
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EditFrame {
    /// Id of the message being edited.
    pub message_id: Uuid,
    /// New text (or new caption, for image/video messages).
    pub new_body: String,
    /// Unix millis when the edit was made.
    pub edited_millis: u64,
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
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomFrame {
    /// Frame type, e.g. `"live_location"`. Receivers dispatch on
    /// this; unknown kinds are ignored, never an error.
    pub kind: String,
    /// JSON payload for `kind`.
    pub payload_json: String,
}

/// Creation of a poll, carried in [`Envelope::poll_create`].
/// The receiver stores a `MessageRecord` with kind `"poll"`
/// (body = the question) plus a `PollRecord` holding the
/// options, ballots and closed flag (see `polls`). The poll id
/// is the id of the poll message, so a create for a poll the
/// receiver already knows is a duplicate and is ignored.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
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
#[derive(Clone, Debug, Serialize, Deserialize)]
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

/// Encrypt an envelope with a 32-byte session key.
///
/// The output starts with the plaintext conversation header
/// (conversation id + sender), followed by the AEAD ciphertext.
/// The AAD is `b"aether envelope v1" || conversation_id || sender`,
/// so the header is authenticated: changing it breaks decryption.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn encrypt_envelope(session_key: &[u8; 32], envelope: &Envelope) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(envelope)?;
    let aad = envelope_aad(envelope.conversation_id, &envelope.sender);
    let ciphertext = encrypt(session_key, &json, &aad).map_err(MessagingError::Crypto)?;
    let sender_bytes = envelope.sender.as_bytes();
    let mut out = Vec::with_capacity(20 + sender_bytes.len() + ciphertext.len());
    out.extend_from_slice(envelope.conversation_id.as_bytes());
    out.extend_from_slice(
        &u32::try_from(sender_bytes.len())
            .map_err(|_| MessagingError::Invalid("sender id too long".into()))?
            .to_be_bytes(),
    );
    out.extend_from_slice(sender_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt an envelope with a 32-byte session key.
///
/// The plaintext header is read first and used as AAD; the decrypted
/// body must agree with the header, or decryption fails.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn decrypt_envelope(session_key: &[u8; 32], ciphertext: &[u8]) -> Result<Envelope> {
    if ciphertext.len() < 20 {
        return Err(MessagingError::Invalid(
            "envelope too short for conversation header".into(),
        ));
    }
    let conversation_id = Uuid::from_slice(&ciphertext[..16])
        .map_err(|e| MessagingError::Invalid(format!("bad conversation id in header: {e}")))?;
    let sender_len = u32::from_be_bytes(
        ciphertext[16..20]
            .try_into()
            .map_err(|_| MessagingError::Invalid("bad sender length in header".into()))?,
    ) as usize;
    if ciphertext.len() < 20 + sender_len {
        return Err(MessagingError::Invalid(
            "envelope too short for sender in header".into(),
        ));
    }
    let sender = std::str::from_utf8(&ciphertext[20..20 + sender_len])
        .map_err(|e| MessagingError::Invalid(format!("bad sender in header: {e}")))?;
    let aad = envelope_aad(conversation_id, sender);
    let json = decrypt(session_key, &ciphertext[20 + sender_len..], &aad)
        .map_err(MessagingError::Crypto)?;
    let envelope: Envelope = serde_json::from_slice(&json)?;
    if envelope.conversation_id != conversation_id || envelope.sender != sender {
        return Err(MessagingError::Invalid(
            "envelope body does not match its plaintext header".into(),
        ));
    }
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
        // The plaintext header carries the conversation id and sender.
        assert_eq!(&ct[..16], envelope.conversation_id.as_bytes());
        assert_eq!(
            envelope_aad(envelope.conversation_id, &envelope.sender).len(),
            18 + 16 + 6
        );
    }

    #[test]
    fn envelope_header_tamper_fails() {
        let key = [9u8; 32];
        let envelope = test_envelope();
        let mut ct = encrypt_envelope(&key, &envelope).unwrap();
        // Flip a byte in the conversation id header: AAD no longer matches.
        ct[0] ^= 1;
        assert!(decrypt_envelope(&key, &ct).is_err());
        // Flip a byte in the sender header: same result.
        let mut ct = encrypt_envelope(&key, &envelope).unwrap();
        ct[20] ^= 1;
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
}
