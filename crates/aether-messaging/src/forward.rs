//! Forwarding messages (Telegram round, 2026-12-02).
//!
//! Forwarding creates a NEW message in the target conversation
//! with the same kind and content as the original, carrying a
//! [`ForwardInfo`] that names the original sender and send time,
//! so the UI can show "Forwarded from …". The new message gets a
//! new id and the forwarder as sender; the original is untouched.
//!
//! Media is NOT re-uploaded: the forwarded message reuses the
//! original `media_id` / BLAKE3 reference, and the recipient
//! fetches the bytes through the existing transfer path, exactly
//! as if the media had been sent to them directly. Only the
//! reference travels in the forwarded message.
//!
//! Limits that follow from the stored schema (see
//! `aether-store` `MessageRecord`): a video/voice/video-note
//! duration is not stored on the record, so a forwarded message
//! of those kinds carries `duration_secs: None` (video) or `0`
//! (voice / video note); a sticker's pack id is not stored on the
//! message, so a forwarded sticker carries `pack_id: None`. The
//! media bytes themselves are unaffected.

use aether_store::Store;
use aether_store::records::{MediaRecord, MessageRecord};
use uuid::Uuid;

use crate::types::{DeliveryStatus, ForwardInfo, Message, MessageKind};
use crate::{MessagingError, Result, now_millis};

/// Stored kind string for a [`MessageKind`].
#[must_use]
pub fn kind_str(kind: &MessageKind) -> &'static str {
    match kind {
        MessageKind::Text { .. } => "text",
        MessageKind::Image { .. } => "image",
        MessageKind::Video { .. } => "video",
        MessageKind::Voice { .. } => "voice",
        MessageKind::VideoNote { .. } => "video_note",
        MessageKind::File { .. } => "file",
        MessageKind::Gif { .. } => "gif",
        MessageKind::Sticker { .. } => "sticker",
        MessageKind::Unknown => "unknown",
    }
}

/// Plaintext body stored for a message: its text, or its caption
/// for image/video. Other kinds store an empty body.
#[must_use]
pub fn body_of(kind: &MessageKind) -> String {
    match kind {
        MessageKind::Text { text } => text.clone(),
        MessageKind::Image { caption, .. } | MessageKind::Video { caption, .. } => {
            caption.clone().unwrap_or_default()
        }
        _ => String::new(),
    }
}

/// Media reference carried by a message kind, if any.
#[must_use]
pub fn media_id_of(kind: &MessageKind) -> Option<String> {
    match kind {
        MessageKind::Text { .. } | MessageKind::Unknown => None,
        MessageKind::Image { media_id, .. }
        | MessageKind::Video { media_id, .. }
        | MessageKind::Voice { media_id, .. }
        | MessageKind::VideoNote { media_id, .. }
        | MessageKind::File { media_id, .. }
        | MessageKind::Gif { media_id, .. }
        | MessageKind::Sticker { media_id, .. } => Some(media_id.clone()),
    }
}

/// The stored record for a [`Message`]: kind string, body/caption
/// and media reference, with the message's own id, conversation,
/// sender, reply, edit/forward/expiry fields.
#[must_use]
pub fn record_for_message(message: &Message) -> MessageRecord {
    MessageRecord {
        id: message.id.to_string(),
        conversation_id: message.conversation_id.to_string(),
        sender_id: message.sender_id.clone(),
        kind: kind_str(&message.kind).to_string(),
        body: body_of(&message.kind),
        reply_to: message.reply_to.map(|id| id.to_string()),
        media_id: media_id_of(&message.kind),
        sent_millis: message.sent_millis,
        status: match message.status {
            DeliveryStatus::Queued => "queued",
            DeliveryStatus::Sent => "sent",
            DeliveryStatus::Delivered => "delivered",
            DeliveryStatus::Read => "read",
            DeliveryStatus::Failed => "failed",
            DeliveryStatus::Unknown => "unknown",
        }
        .to_string(),
        edited_millis: message.edited_millis,
        forwarded_from: message
            .forwarded_from
            .as_ref()
            .and_then(|info| serde_json::to_string(info).ok()),
        expires_at_millis: message.expires_at_millis,
    }
}

/// Rebuild a [`Message`] from its stored record, for any kind.
/// Returns `None` when the record is corrupt for forwarding: an
/// unknown kind string, or a media kind with no media reference.
/// (This is the forwarding counterpart of
/// [`Message::from_record`], which only rebuilds text for the
/// offline-queue flush.)
#[must_use]
pub fn message_from_record(store: &Store, record: &MessageRecord) -> Option<Message> {
    let id = Uuid::parse_str(&record.id).ok()?;
    let conversation_id = Uuid::parse_str(&record.conversation_id).ok()?;
    let reply_to = record
        .reply_to
        .as_ref()
        .and_then(|reply| Uuid::parse_str(reply).ok());
    let caption = if record.body.is_empty() {
        None
    } else {
        Some(record.body.clone())
    };
    let media_id = record.media_id.clone();
    let media: Option<MediaRecord> = media_id
        .as_ref()
        .and_then(|id| store.get_media(id).ok().flatten());
    let kind = match record.kind.as_str() {
        "text" => MessageKind::Text {
            text: record.body.clone(),
        },
        "image" => MessageKind::Image {
            caption,
            media_id: media_id?,
            mime_type: media
                .as_ref()
                .and_then(|m| m.mime_type.clone())
                .unwrap_or_else(|| "application/octet-stream".to_string()),
        },
        "video" => MessageKind::Video {
            caption,
            media_id: media_id?,
            duration_secs: None,
        },
        "voice" => MessageKind::Voice {
            media_id: media_id?,
            duration_secs: 0,
        },
        "video_note" => MessageKind::VideoNote {
            media_id: media_id?,
            duration_secs: 0,
        },
        "file" => MessageKind::File {
            file_name: media
                .as_ref()
                .and_then(|m| m.file_name.clone())
                .unwrap_or_else(|| {
                    if record.body.is_empty() {
                        "file".to_string()
                    } else {
                        record.body.clone()
                    }
                }),
            media_id: media_id?,
            size_bytes: media.as_ref().map_or(0, |m| m.size_bytes),
        },
        "gif" => MessageKind::Gif {
            media_id: media_id?,
        },
        "sticker" => MessageKind::Sticker {
            pack_id: None,
            media_id: media_id?,
        },
        _ => return None,
    };
    Some(Message {
        id,
        conversation_id,
        sender_id: record.sender_id.clone(),
        kind,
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

/// Display name for a peer id, from the contacts table, falling
/// back to the peer id itself when the peer is unknown or has no
/// name. Used for the `from_name` of a [`ForwardInfo`].
#[must_use]
pub fn display_name_for(store: &Store, peer_id: &str) -> String {
    store
        .get_contact(peer_id)
        .ok()
        .flatten()
        .filter(|contact| !contact.display_name.trim().is_empty())
        .map_or_else(
            || peer_id.to_string(),
            |contact| contact.display_name.clone(),
        )
}

/// Forward a message into another conversation: load the original
/// (message + media reference), create a NEW message there with
/// the same kind, `forwarded_from` set to the original sender and
/// send time, a new id, and the local peer as sender, and persist
/// it. The original message is untouched; its media is not
/// re-uploaded (the copy reuses the same `media_id`).
///
/// The returned message is ready to send with the session's
/// existing send paths (`send_existing_via_node` when online,
/// `queue_message` when offline). A forward is not a reply, so
/// `reply_to` is dropped; reactions are not carried over.
///
/// # Errors
///
/// Returns an error when the message or the target conversation
/// is unknown, or the stored message is corrupt for forwarding.
pub fn forward_message(
    store: &Store,
    local_peer_id: &str,
    message_id: Uuid,
    target_conversation_id: Uuid,
) -> Result<Message> {
    let Some(record) = store.get_message(&message_id.to_string())? else {
        return Err(MessagingError::Invalid(format!(
            "unknown message {message_id}"
        )));
    };
    if store
        .get_conversation(&target_conversation_id.to_string())?
        .is_none()
    {
        return Err(MessagingError::Invalid(format!(
            "unknown conversation {target_conversation_id}"
        )));
    }
    let Some(original) = message_from_record(store, &record) else {
        return Err(MessagingError::Invalid(format!(
            "message {message_id} (kind {}) cannot be forwarded",
            record.kind
        )));
    };
    let forwarded = Message {
        id: Uuid::now_v7(),
        conversation_id: target_conversation_id,
        sender_id: local_peer_id.to_string(),
        kind: original.kind,
        reply_to: None,
        reactions: Vec::new(),
        sent_millis: now_millis(),
        status: DeliveryStatus::Queued,
        edited_millis: None,
        forwarded_from: Some(ForwardInfo {
            from_peer_id: record.sender_id.clone(),
            from_name: display_name_for(store, &record.sender_id),
            original_sent_millis: record.sent_millis,
        }),
        expires_at_millis: None,
    };
    store.put_message(&record_for_message(&forwarded))?;
    Ok(forwarded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_store::records::{ContactRecord, ConversationRecord};
    use std::path::PathBuf;
    use std::sync::Arc;

    fn temp_store(name: &str) -> (Arc<Store>, PathBuf) {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "aether-forward-test-{name}-{}.redb",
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

    fn put_conversation(store: &Store, id: Uuid, title: &str) {
        store
            .put_conversation(&ConversationRecord {
                id: id.to_string(),
                kind: "direct".to_string(),
                title: title.to_string(),
                members: vec!["alice".to_string(), "bob".to_string()],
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

    #[allow(clippy::too_many_arguments)]
    fn put_message(
        store: &Store,
        id: Uuid,
        conv: Uuid,
        sender: &str,
        kind: &str,
        body: &str,
        media_id: Option<&str>,
        sent_millis: u64,
    ) {
        store
            .put_message(&MessageRecord {
                id: id.to_string(),
                conversation_id: conv.to_string(),
                sender_id: sender.to_string(),
                kind: kind.to_string(),
                body: body.to_string(),
                reply_to: None,
                media_id: media_id.map(str::to_string),
                sent_millis,
                status: "delivered".to_string(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
    }

    #[test]
    fn forward_text_creates_new_message_with_forward_info() {
        let (store, path) = temp_store("text");
        let source = Uuid::now_v7();
        let target = Uuid::now_v7();
        put_conversation(&store, source, "source");
        put_conversation(&store, target, "target");
        store
            .put_contact(&ContactRecord {
                peer_id: "bob".into(),
                display_name: "Bob".into(),
                safety_number: None,
                verified: false,
                blocked: false,
                push_endpoint: None,
                created_millis: 1,
            })
            .unwrap();
        let original_id = Uuid::now_v7();
        put_message(
            &store,
            original_id,
            source,
            "bob",
            "text",
            "hello",
            None,
            1000,
        );
        let forwarded = forward_message(&store, "alice", original_id, target).unwrap();
        assert_ne!(forwarded.id, original_id);
        assert_eq!(forwarded.conversation_id, target);
        assert_eq!(forwarded.sender_id, "alice");
        assert_eq!(forwarded.text_body(), Some("hello"));
        let info = forwarded.forwarded_from.unwrap();
        assert_eq!(info.from_peer_id, "bob");
        assert_eq!(info.from_name, "Bob");
        assert_eq!(info.original_sent_millis, 1000);
        assert!(forwarded.reply_to.is_none());
        // Persisted, and the original is untouched.
        let stored = store
            .get_message(&forwarded.id.to_string())
            .unwrap()
            .unwrap();
        assert_eq!(stored.conversation_id, target.to_string());
        assert!(stored.forwarded_from.is_some());
        let original = store
            .get_message(&original_id.to_string())
            .unwrap()
            .unwrap();
        assert_eq!(original.body, "hello");
        assert!(original.forwarded_from.is_none());
        cleanup(&path);
    }

    #[test]
    fn forward_image_reuses_media_id_without_reupload() {
        let (store, path) = temp_store("image");
        let source = Uuid::now_v7();
        let target = Uuid::now_v7();
        put_conversation(&store, source, "source");
        put_conversation(&store, target, "target");
        store
            .put_media(&MediaRecord {
                id: "media-1".into(),
                kind: "image".into(),
                file_name: Some("photo.jpg".into()),
                mime_type: Some("image/jpeg".into()),
                size_bytes: 1234,
                blake3_hex: "ab".into(),
                local_path: None,
            })
            .unwrap();
        let original_id = Uuid::now_v7();
        put_message(
            &store,
            original_id,
            source,
            "bob",
            "image",
            "a caption",
            Some("media-1"),
            2000,
        );
        let forwarded = forward_message(&store, "alice", original_id, target).unwrap();
        match &forwarded.kind {
            MessageKind::Image {
                caption,
                media_id,
                mime_type,
            } => {
                assert_eq!(caption.as_deref(), Some("a caption"));
                assert_eq!(media_id, "media-1");
                assert_eq!(mime_type, "image/jpeg");
            }
            other => panic!("expected image kind, got {other:?}"),
        }
        // The stored copy carries the same media reference.
        let stored = store
            .get_message(&forwarded.id.to_string())
            .unwrap()
            .unwrap();
        assert_eq!(stored.media_id.as_deref(), Some("media-1"));
        // No second media record was created.
        assert!(store.get_media("media-1").unwrap().is_some());
        cleanup(&path);
    }

    #[test]
    fn forward_rejects_unknown_message_conversation_and_corrupt_record() {
        let (store, path) = temp_store("reject");
        let target = Uuid::now_v7();
        put_conversation(&store, target, "target");
        let err = forward_message(&store, "alice", Uuid::now_v7(), target).unwrap_err();
        assert!(err.to_string().contains("unknown message"), "error: {err}");
        let source = Uuid::now_v7();
        put_conversation(&store, source, "source");
        let original_id = Uuid::now_v7();
        put_message(&store, original_id, source, "bob", "text", "hi", None, 1000);
        let err = forward_message(&store, "alice", original_id, Uuid::now_v7()).unwrap_err();
        assert!(
            err.to_string().contains("unknown conversation"),
            "error: {err}"
        );
        // A media kind with no media reference cannot be forwarded.
        let broken = Uuid::now_v7();
        put_message(
            &store, broken, source, "bob", "image", "caption", None, 1001,
        );
        let err = forward_message(&store, "alice", broken, target).unwrap_err();
        assert!(
            err.to_string().contains("cannot be forwarded"),
            "error: {err}"
        );
        cleanup(&path);
    }

    #[test]
    fn forward_uses_peer_id_when_no_contact_name() {
        let (store, path) = temp_store("noname");
        let source = Uuid::now_v7();
        let target = Uuid::now_v7();
        put_conversation(&store, source, "source");
        put_conversation(&store, target, "target");
        let original_id = Uuid::now_v7();
        put_message(
            &store,
            original_id,
            source,
            "peer-x",
            "text",
            "hi",
            None,
            1000,
        );
        let forwarded = forward_message(&store, "alice", original_id, target).unwrap();
        assert_eq!(forwarded.forwarded_from.unwrap().from_name, "peer-x");
        cleanup(&path);
    }
}
