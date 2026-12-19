//! Message, conversation, group and receipt types (wire + stored).

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

/// A message id (UUID v7, time-ordered).
pub type MessageId = Uuid;

/// A conversation id (UUID v7).
pub type ConversationId = Uuid;

/// Kind of a message.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MessageKind {
    /// Plain text.
    Text {
        /// Message text.
        text: String,
    },
    /// Image, with caption and media reference.
    Image {
        /// Caption, if any.
        caption: Option<String>,
        /// Media record id / BLAKE3 hash.
        media_id: String,
        /// MIME type.
        mime_type: String,
    },
    /// Video, with caption and media reference.
    Video {
        /// Caption, if any.
        caption: Option<String>,
        /// Media record id / BLAKE3 hash.
        media_id: String,
        /// Duration in seconds, if known.
        duration_secs: Option<u64>,
    },
    /// Voice note (Opus audio).
    Voice {
        /// Media record id / BLAKE3 hash.
        media_id: String,
        /// Duration in seconds.
        duration_secs: u64,
    },
    /// Round video message (VP8, Telegram-style video note).
    /// Rendered as a circle, not a rectangle.
    VideoNote {
        /// Media record id / BLAKE3 hash.
        media_id: String,
        /// Duration in seconds.
        duration_secs: u64,
    },
    /// File attachment.
    File {
        /// Original file name.
        file_name: String,
        /// Media record id / BLAKE3 hash.
        media_id: String,
        /// Size in bytes.
        size_bytes: u64,
    },
    /// GIF (an animated image; stored as a media reference).
    Gif {
        /// Media record id / BLAKE3 hash.
        media_id: String,
    },
    /// Sticker (a small image; stored as a media reference).
    Sticker {
        /// Sticker pack id, if any.
        pack_id: Option<String>,
        /// Media record id / BLAKE3 hash.
        media_id: String,
    },
    /// A message type from a newer build that this build does
    /// not know yet (forward compatibility). The envelope
    /// still parses and the message is stored as an
    /// unsupported placeholder instead of the whole frame
    /// being rejected after the ratchet already advanced.
    /// Never constructed locally.
    #[serde(other)]
    Unknown,
}

// Plaintext in RAM: `Debug` shows only byte length, `Drop`
// zeroizes text/caption/file-name buffers. The store encrypts at
// rest and the wire is ratchet-encrypted; this closes the freed-
// heap copy and any accidental `{:?}` log of a message.
impl fmt::Debug for MessageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, bytes) = match self {
            Self::Text { text } => ("Text", text.len()),
            Self::Image { caption, .. } => ("Image", caption.as_ref().map_or(0, String::len)),
            Self::Video { caption, .. } => ("Video", caption.as_ref().map_or(0, String::len)),
            Self::Voice { .. } => ("Voice", 0),
            Self::VideoNote { .. } => ("VideoNote", 0),
            Self::File { file_name, .. } => ("File", file_name.len()),
            Self::Gif { .. } => ("Gif", 0),
            Self::Sticker { .. } => ("Sticker", 0),
            Self::Unknown => ("Unknown", 0),
        };
        write!(f, "MessageKind::{name}([{bytes} bytes redacted])")
    }
}
impl Drop for MessageKind {
    fn drop(&mut self) {
        match self {
            Self::Text { text } => text.zeroize(),
            Self::Image { caption, .. } | Self::Video { caption, .. } => {
                if let Some(caption) = caption {
                    caption.zeroize();
                }
            }
            Self::File { file_name, .. } => file_name.zeroize(),
            _ => {}
        }
    }
}

/// Placeholder body stored for a [`MessageKind::Unknown`]
/// message, shown instead of silently dropping it.
pub const UNKNOWN_MESSAGE_PLACEHOLDER: &str =
    "Unsupported message \u{2014} update Aether to view it";

/// Delivery status of an outgoing message.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    /// Queued locally, peer not yet reachable.
    Queued,
    /// Sent over P2P.
    Sent,
    /// Peer confirmed receipt.
    Delivered,
    /// Peer confirmed reading.
    Read,
    /// Sending failed (will be retried from the queue).
    Failed,
    /// A status from a newer build (forward compatibility):
    /// parses so the envelope survives, then receipt handling
    /// drops it like any non-delivered/read status.
    #[serde(other)]
    Unknown,
}

/// Where a forwarded message originally came from.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForwardInfo {
    /// Peer id of the original sender.
    pub from_peer_id: String,
    /// Display name of the original sender.
    pub from_name: String,
    /// Unix millis when the original was sent.
    pub original_sent_millis: u64,
}

/// A message.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Message {
    /// Message id.
    pub id: MessageId,
    /// Conversation this belongs to.
    pub conversation_id: ConversationId,
    /// Sender peer id (fingerprint hex).
    pub sender_id: String,
    /// Message content.
    pub kind: MessageKind,
    /// Id of the message this replies to, if any.
    pub reply_to: Option<MessageId>,
    /// Reactions: list of (peer id, emoji).
    pub reactions: Vec<(String, String)>,
    /// Unix millis when sent.
    pub sent_millis: u64,
    /// Delivery status (for outgoing messages).
    pub status: DeliveryStatus,
    /// Unix millis of the last edit, if the message was edited.
    /// `#[serde(default)]` so messages stored before editing
    /// existed still deserialize (as never edited).
    #[serde(default)]
    pub edited_millis: Option<u64>,
    /// Original source, if this message was forwarded from
    /// another conversation. `#[serde(default)]` for old messages.
    #[serde(default)]
    pub forwarded_from: Option<ForwardInfo>,
    /// Unix millis when this message expires (disappearing
    /// messages), if any. `#[serde(default)]` for old messages.
    #[serde(default)]
    pub expires_at_millis: Option<u64>,
}

impl Message {
    /// Create a text message.
    #[must_use]
    pub fn text(conversation_id: ConversationId, sender_id: String, text: String) -> Self {
        Self {
            id: Uuid::now_v7(),
            conversation_id,
            sender_id,
            kind: MessageKind::Text { text },
            reply_to: None,
            reactions: Vec::new(),
            sent_millis: crate::now_millis(),
            status: DeliveryStatus::Queued,
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        }
    }

    /// Plain-text body, if this is a text message.
    #[must_use]
    pub fn text_body(&self) -> Option<&str> {
        match &self.kind {
            MessageKind::Text { text } => Some(text),
            _ => None,
        }
    }

    /// Rebuild a message from its stored record, for the
    /// offline-queue flush: the message is re-sent with the same
    /// id, so the peer sees one message, not a duplicate. Only
    /// text messages rebuild exactly (media kinds carry metadata
    /// the record does not store — mime type, duration — and media
    /// sends go through the transfer path, not the queue), so
    /// anything else returns `None` and the flush skips it.
    #[must_use]
    pub fn from_record(record: &aether_store::records::MessageRecord) -> Option<Self> {
        if record.kind != "text" {
            return None;
        }
        let id = Uuid::parse_str(&record.id).ok()?;
        let conversation_id = Uuid::parse_str(&record.conversation_id).ok()?;
        let reply_to = record
            .reply_to
            .as_ref()
            .and_then(|reply| Uuid::parse_str(reply).ok());
        Some(Self {
            id,
            conversation_id,
            sender_id: record.sender_id.clone(),
            kind: MessageKind::Text {
                text: record.body.clone(),
            },
            reply_to,
            reactions: Vec::new(),
            sent_millis: record.sent_millis,
            status: DeliveryStatus::Queued,
            edited_millis: record.edited_millis,
            forwarded_from: record
                .forwarded_from
                .as_ref()
                .and_then(|encoded| serde_json::from_str(encoded).ok()),
            expires_at_millis: record.expires_at_millis,
        })
    }
}

/// Kind of conversation.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConversationKind {
    /// 1:1 direct message.
    Direct,
    /// Group chat.
    Group,
    /// Broadcast channel (only admins post).
    Channel,
}

/// A conversation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Conversation {
    /// Conversation id.
    pub id: ConversationId,
    /// Kind.
    pub kind: ConversationKind,
    /// Display title.
    pub title: String,
    /// Member peer ids.
    pub members: Vec<String>,
    /// Unread count.
    pub unread_count: u32,
}

/// A group / channel.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Group {
    /// Group id.
    pub id: Uuid,
    /// Group name.
    pub name: String,
    /// Member peer ids.
    pub members: Vec<String>,
    /// Admin peer ids.
    pub admins: Vec<String>,
    /// Owner peer id (group creator). The owner outranks admins:
    /// only the owner can transfer ownership or remove admins.
    /// `#[serde(default)]` so groups created before owners were
    /// tracked still deserialize (as ownerless; the oldest admin
    /// acts as owner).
    #[serde(default)]
    pub owner_id: Option<String>,
    /// Whether this is a broadcast channel.
    pub is_channel: bool,
}

/// A delivery / read receipt.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Receipt {
    /// Message id this receipt is for.
    pub message_id: MessageId,
    /// Peer that sent the receipt.
    pub peer_id: String,
    /// New status.
    pub status: DeliveryStatus,
    /// Unix millis when the receipt was created.
    pub created_millis: u64,
}

/// A typing indicator.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TypingIndicator {
    /// Conversation id.
    pub conversation_id: ConversationId,
    /// Peer that is typing.
    pub peer_id: String,
    /// Whether the peer is currently typing.
    pub typing: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_store::records::MessageRecord;

    fn text_record() -> MessageRecord {
        MessageRecord {
            id: Uuid::now_v7().to_string(),
            conversation_id: Uuid::now_v7().to_string(),
            sender_id: "local-peer".to_string(),
            kind: "text".to_string(),
            body: "queued hello".to_string(),
            reply_to: None,
            media_id: None,
            sent_millis: 1234,
            status: "queued".to_string(),
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        }
    }

    #[test]
    fn from_record_rebuilds_text_with_the_same_id() {
        let record = text_record();
        let message = Message::from_record(&record).unwrap();
        assert_eq!(message.id.to_string(), record.id);
        assert_eq!(message.conversation_id.to_string(), record.conversation_id);
        assert_eq!(message.text_body(), Some("queued hello"));
        assert_eq!(message.sent_millis, 1234);
        assert_eq!(message.status, DeliveryStatus::Queued);
    }

    #[test]
    fn from_record_rejects_non_text_and_bad_ids() {
        let mut record = text_record();
        record.kind = "image".to_string();
        assert!(Message::from_record(&record).is_none());
        let mut record = text_record();
        record.id = "not-a-uuid".to_string();
        assert!(Message::from_record(&record).is_none());
    }
}
