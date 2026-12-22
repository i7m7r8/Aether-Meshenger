//! Deleting messages: delete-for-me (local only, no wire frame,
//! any sender) and delete-for-everyone (own messages, tombstone
//! propagated to peers).
//!
//! A delete travels as a ratchet-encrypted [`DeleteFrame`] (see
//! `envelope.rs`), exactly like an edit frame: the sender's
//! session encrypts it under each peer's Double Ratchet and the
//! receiver tombstones the stored message. There is no plaintext
//! delete path anywhere.
//!
//! Rules, enforced on both sides:
//! - Only the original sender may delete a message for everyone.
//!   A local delete of someone else's message is an error; a
//!   remote delete frame from anyone but the stored sender is
//!   rejected on receipt (the frame is dropped, the message
//!   untouched).
//! - A delete of an unknown message is ignored on receipt (the
//!   message may not have arrived yet).
//! - A message that is already deleted cannot be deleted again.
//! - Any kind can be deleted for everyone: text, captions, media,
//!   voice, video notes, files, GIFs and stickers alike. The
//!   tombstone wipes the body and the media reference, so the
//!   content is gone on every device that applies the frame.
//! - The tombstone keeps the id, sender, conversation and
//!   `sent_millis`, and sets the kind to `"deleted"`, so the UI
//!   can show a "This message was deleted" placeholder in place
//!   instead of the message vanishing and the thread re-flowing.
//!   Reactions on the message are removed and the message is
//!   unpinned, so no trace of its content lingers in the
//!   reactions or the pinned bar.

use aether_store::Store;
use aether_store::records::MessageRecord;
use uuid::Uuid;

use crate::envelope::DeleteFrame;
use crate::{MessagingError, Result, now_millis};

/// Stored kind string of a tombstoned message.
pub const DELETED_KIND: &str = "deleted";

/// Placeholder text shown in place of a deleted message.
pub const DELETED_PLACEHOLDER: &str = "This message was deleted";

/// Whether a stored record is a delete-for-everyone tombstone.
#[must_use]
pub fn is_deleted(record: &MessageRecord) -> bool {
    record.kind == DELETED_KIND
}

/// What applying a remote delete frame did. Anything but
/// [`DeleteOutcome::Applied`] leaves the stored message
/// untouched, and none of them is an error: a frame for an
/// unknown message, from a non-sender, or for a message that is
/// already deleted is dropped quietly so one bad frame cannot
/// break the receive loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeleteOutcome {
    /// The stored message was tombstoned.
    Applied {
        /// Id of the deleted message.
        message_id: Uuid,
        /// Unix millis of the delete (from the frame).
        deleted_millis: u64,
    },
    /// No such message in the store.
    UnknownMessage {
        /// Id from the frame.
        message_id: Uuid,
    },
    /// The frame's sender is not the stored message's sender.
    NotSender {
        /// Id from the frame.
        message_id: Uuid,
    },
    /// The message was already deleted for everyone.
    AlreadyDeleted {
        /// Id from the frame.
        message_id: Uuid,
    },
}

/// Tombstone a stored record in place: wipe the body and media
/// reference, drop the edit marker, set the kind to
/// [`DELETED_KIND`], and keep the id, sender, conversation and
/// `sent_millis`. Reactions on the message are removed and the
/// message is unpinned, so no trace of its content lingers.
/// The caller has already checked the message exists, belongs
/// to the deleter, and is not already deleted.
fn tombstone(store: &Store, record: &mut MessageRecord) -> Result<()> {
    let message_id = record.id.clone();
    record.kind = DELETED_KIND.to_string();
    record.body.clear();
    record.media_id = None;
    record.edited_millis = None;
    record.forwarded_from = None;
    record.expires_at_millis = None;
    store.put_message(record)?;
    // Reactions would otherwise keep the deleted message
    // visible in the reactions row; remove every one.
    if let Ok(reactions) = store.get_reactions_for(&message_id) {
        for reaction in reactions {
            let _ = store.remove_reaction(&message_id, &reaction.peer_id, &reaction.emoji);
        }
    }
    // A deleted message must not stay in the pinned bar.
    if let Ok(conversation_id) = Uuid::parse_str(&record.conversation_id)
        && let Ok(message_uuid) = Uuid::parse_str(&message_id)
    {
        let _ = crate::pins::unpin_message(store, conversation_id, message_uuid);
    }
    Ok(())
}

/// Delete one of our own messages for everyone locally:
/// validate, tombstone the stored record, and build the
/// [`DeleteFrame`] the session fans out to the peer(s) so they
/// tombstone the same message. The caller sends the frame (see
/// [`MessagingSession::send_delete_via_node`](crate::session::MessagingSession::send_delete_via_node));
/// this function never touches the network. The caller also
/// drops the message from the in-memory online retry queue, so a
/// message deleted before it was ever sent never goes out.
///
/// # Errors
///
/// Returns an error when the message is unknown, is not ours,
/// or was already deleted for everyone.
pub fn delete_message(
    store: &Store,
    local_peer_id: &str,
    message_id: Uuid,
) -> Result<(MessageRecord, DeleteFrame)> {
    let Some(mut record) = store.get_message(&message_id.to_string())? else {
        return Err(MessagingError::Invalid(format!(
            "unknown message {message_id}"
        )));
    };
    if record.sender_id != local_peer_id {
        return Err(MessagingError::Invalid(format!(
            "only the sender may delete message {message_id} for everyone"
        )));
    }
    if is_deleted(&record) {
        return Err(MessagingError::Invalid(format!(
            "message {message_id} was already deleted"
        )));
    }
    let deleted_millis = now_millis();
    tombstone(store, &mut record)?;
    let frame = DeleteFrame {
        message_id,
        deleted_millis,
    };
    Ok((record, frame))
}

/// Which delete the user picked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteScope {
    /// Remove only my local copy. No frame is sent; the peer
    /// keeps theirs. Works for anyone's message.
    ForMe,
    /// Tombstone on every device. Own messages only.
    ForEveryone,
}

/// Delete a message for me only: remove the local row, its
/// reactions and any pin. Nothing is sent to peers, so the
/// other side keeps the message exactly as it was. Works for
/// own and others' messages alike. Returns `false` when the
/// message was already gone (idempotent).
///
/// # Errors
///
/// Returns an error only when the store itself fails.
pub fn delete_for_me(store: &Store, message_id: Uuid) -> Result<bool> {
    let Some(record) = store.get_message(&message_id.to_string())? else {
        return Ok(false);
    };
    if let Ok(reactions) = store.get_reactions_for(&record.id) {
        for reaction in reactions {
            let _ = store.remove_reaction(&record.id, &reaction.peer_id, &reaction.emoji);
        }
    }
    if let Ok(conversation_id) = Uuid::parse_str(&record.conversation_id) {
        let _ = crate::pins::unpin_message(store, conversation_id, message_id);
    }
    Ok(store.delete_message(&record.id)?)
}

/// Delete one of our own messages for everyone; explicit-name
/// alias of [`delete_message`].
///
/// # Errors
///
/// Returns an error when the message is unknown, is not ours,
/// or was already deleted for everyone.
pub fn delete_for_everyone(
    store: &Store,
    local_peer_id: &str,
    message_id: Uuid,
) -> Result<(MessageRecord, DeleteFrame)> {
    delete_message(store, local_peer_id, message_id)
}

/// Apply a delete frame received from a peer: tombstone the
/// stored message, keeping its id, sender and `sent_millis`.
/// The frame is honoured only when its sender is the stored
/// message's sender; anything else is reported in the returned
/// [`DeleteOutcome`] and the message is left alone.
///
/// # Errors
///
/// Returns an error only when the store itself fails.
pub fn apply_remote_delete(
    store: &Store,
    sender_id: &str,
    frame: &DeleteFrame,
) -> Result<DeleteOutcome> {
    let message_id = frame.message_id;
    let Some(mut record) = store.get_message(&message_id.to_string())? else {
        return Ok(DeleteOutcome::UnknownMessage { message_id });
    };
    if record.sender_id != sender_id {
        return Ok(DeleteOutcome::NotSender { message_id });
    }
    if is_deleted(&record) {
        return Ok(DeleteOutcome::AlreadyDeleted { message_id });
    }
    let deleted_millis = if frame.deleted_millis == 0 {
        now_millis()
    } else {
        frame.deleted_millis
    };
    tombstone(store, &mut record)?;
    Ok(DeleteOutcome::Applied {
        message_id,
        deleted_millis,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_store::records::{ConversationRecord, ReactionRecord};
    use std::path::PathBuf;
    use std::sync::Arc;

    fn temp_store(name: &str) -> (Arc<Store>, PathBuf) {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "aether-delete-test-{name}-{}.redb",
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

    fn put_conversation(store: &Store, id: Uuid) {
        store
            .put_conversation(&ConversationRecord {
                id: id.to_string(),
                kind: "group".to_string(),
                title: "group".to_string(),
                members: vec!["alice".to_string(), "bob".to_string(), "carol".to_string()],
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
                status: "sent".to_string(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
    }

    #[test]
    fn local_delete_tombstones_and_keeps_id_sender_timestamp() {
        let (store, path) = temp_store("local");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        let id = Uuid::now_v7();
        put_message(
            &store,
            id,
            conv,
            "alice",
            "text",
            "secret hello",
            None,
            1000,
        );
        let (record, frame) = delete_message(&store, "alice", id).unwrap();
        assert_eq!(record.id, id.to_string());
        assert_eq!(record.sender_id, "alice");
        assert_eq!(record.conversation_id, conv.to_string());
        assert_eq!(record.sent_millis, 1000);
        assert_eq!(record.kind, DELETED_KIND);
        assert!(is_deleted(&record));
        assert_eq!(record.body, "", "body must be wiped");
        assert!(record.media_id.is_none());
        assert_eq!(frame.message_id, id);
        assert!(frame.deleted_millis > 0);
        // The stored record agrees.
        let stored = store.get_message(&id.to_string()).unwrap().unwrap();
        assert_eq!(stored.kind, DELETED_KIND);
        assert_eq!(stored.body, "");
        assert_eq!(stored.sent_millis, 1000);
        cleanup(&path);
    }

    #[test]
    fn local_delete_wipes_media_reactions_and_pin() {
        let (store, path) = temp_store("wipe");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        let id = Uuid::now_v7();
        put_message(
            &store,
            id,
            conv,
            "alice",
            "image",
            "a caption",
            Some("media-1"),
            1000,
        );
        store
            .put_reaction(&ReactionRecord {
                message_id: id.to_string(),
                peer_id: "bob".to_string(),
                emoji: "👍".to_string(),
                created_millis: 1001,
            })
            .unwrap();
        crate::pins::pin_message(&store, conv, id).unwrap();
        assert_eq!(store.get_reactions_for(&id.to_string()).unwrap().len(), 1);
        delete_message(&store, "alice", id).unwrap();
        let stored = store.get_message(&id.to_string()).unwrap().unwrap();
        assert_eq!(stored.kind, DELETED_KIND);
        assert!(stored.media_id.is_none());
        assert_eq!(store.get_reactions_for(&id.to_string()).unwrap().len(), 0);
        let conversation = store
            .list_conversations()
            .unwrap()
            .into_iter()
            .find(|c| c.id == conv.to_string())
            .unwrap();
        assert_eq!(conversation.pinned_message_ids.len(), 0);
        cleanup(&path);
    }

    #[test]
    fn local_delete_rejects_others_unknown_and_already_deleted() {
        let (store, path) = temp_store("reject");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        let id = Uuid::now_v7();
        put_message(&store, id, conv, "alice", "text", "hello", None, 1000);
        let err = delete_message(&store, "bob", id).unwrap_err();
        assert!(err.to_string().contains("only the sender"), "error: {err}");
        let err = delete_message(&store, "alice", Uuid::now_v7()).unwrap_err();
        assert!(err.to_string().contains("unknown message"), "error: {err}");
        delete_message(&store, "alice", id).unwrap();
        let err = delete_message(&store, "alice", id).unwrap_err();
        assert!(err.to_string().contains("already deleted"), "error: {err}");
        cleanup(&path);
    }

    #[test]
    fn remote_delete_applies_and_preserves_sender_timestamp() {
        let (store, path) = temp_store("remote");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        let id = Uuid::now_v7();
        put_message(
            &store,
            id,
            conv,
            "alice",
            "voice",
            "",
            Some("media-9"),
            1000,
        );
        let outcome = apply_remote_delete(
            &store,
            "alice",
            &DeleteFrame {
                message_id: id,
                deleted_millis: 5555,
            },
        )
        .unwrap();
        assert_eq!(
            outcome,
            DeleteOutcome::Applied {
                message_id: id,
                deleted_millis: 5555
            }
        );
        let stored = store.get_message(&id.to_string()).unwrap().unwrap();
        assert_eq!(stored.kind, DELETED_KIND);
        assert_eq!(stored.body, "");
        assert!(stored.media_id.is_none());
        assert_eq!(stored.sender_id, "alice");
        assert_eq!(stored.sent_millis, 1000);
        cleanup(&path);
    }

    #[test]
    fn remote_delete_ignores_unknown_rejects_non_sender_and_repeat() {
        let (store, path) = temp_store("remote-reject");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        let id = Uuid::now_v7();
        put_message(&store, id, conv, "alice", "text", "original", None, 1000);
        let ghost = Uuid::now_v7();
        assert_eq!(
            apply_remote_delete(
                &store,
                "alice",
                &DeleteFrame {
                    message_id: ghost,
                    deleted_millis: 1,
                },
            )
            .unwrap(),
            DeleteOutcome::UnknownMessage { message_id: ghost }
        );
        assert_eq!(
            apply_remote_delete(
                &store,
                "bob",
                &DeleteFrame {
                    message_id: id,
                    deleted_millis: 1,
                },
            )
            .unwrap(),
            DeleteOutcome::NotSender { message_id: id }
        );
        apply_remote_delete(
            &store,
            "alice",
            &DeleteFrame {
                message_id: id,
                deleted_millis: 2,
            },
        )
        .unwrap();
        assert_eq!(
            apply_remote_delete(
                &store,
                "alice",
                &DeleteFrame {
                    message_id: id,
                    deleted_millis: 3,
                },
            )
            .unwrap(),
            DeleteOutcome::AlreadyDeleted { message_id: id }
        );
        // The first delete stands; the forgery and the repeat
        // changed nothing.
        let stored = store.get_message(&id.to_string()).unwrap().unwrap();
        assert_eq!(stored.kind, DELETED_KIND);
        cleanup(&path);
    }

    #[test]
    fn delete_frame_round_trips_through_encrypt_decrypt() {
        use crate::envelope::{Envelope, decrypt_envelope, encrypt_envelope};
        let key = [9u8; 32];
        let conversation_id = Uuid::now_v7();
        let message_id = Uuid::now_v7();
        let frame = DeleteFrame {
            message_id,
            deleted_millis: 99,
        };
        let envelope = Envelope::for_delete("alice".into(), conversation_id, frame.clone());
        let bytes = encrypt_envelope(&key, &envelope).unwrap();
        let back = decrypt_envelope(&key, &bytes).unwrap();
        assert_eq!(back.delete.unwrap(), frame);
    }

    #[test]
    fn group_fan_out_builds_one_encrypted_envelope_per_member() {
        use crate::envelope::{Envelope, decrypt_envelope, encrypt_envelope};
        // Group fan-out (see `fan_out_envelope` in the app):
        // the same DeleteFrame is wrapped in one envelope per
        // member and encrypted under that member's 1:1 ratchet
        // key, so each member decrypts the identical frame.
        // Here each member stands in for a distinct ratchet key.
        let conversation_id = Uuid::now_v7();
        let message_id = Uuid::now_v7();
        let frame = DeleteFrame {
            message_id,
            deleted_millis: 42,
        };
        let member_keys: [([u8; 32], &str); 3] = [
            ([1u8; 32], "bob"),
            ([2u8; 32], "carol"),
            ([3u8; 32], "dave"),
        ];
        for (key, member) in member_keys {
            let envelope = Envelope::for_delete("alice".into(), conversation_id, frame.clone());
            let bytes = encrypt_envelope(&key, &envelope).unwrap();
            let back = decrypt_envelope(&key, &bytes).unwrap();
            assert_eq!(back.sender, "alice");
            assert_eq!(back.conversation_id, conversation_id);
            assert_eq!(back.delete.unwrap(), frame, "member {member}");
            // Another member's key cannot open this envelope.
            let other_key = [9u8; 32];
            assert!(decrypt_envelope(&other_key, &bytes).is_err());
        }
    }

    #[test]
    fn delete_for_me_is_local_only_and_works_for_others_messages() {
        let (store, path) = temp_store("for-me");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        let theirs = Uuid::now_v7();
        put_message(&store, theirs, conv, "bob", "text", "from bob", None, 1000);
        crate::pins::pin_message(&store, conv, theirs).unwrap();
        // Anyone's message can be deleted for me; no frame exists
        // to send, the row is simply gone locally.
        assert!(delete_for_me(&store, theirs).unwrap());
        assert!(store.get_message(&theirs.to_string()).unwrap().is_none());
        let conversation = store
            .list_conversations()
            .unwrap()
            .into_iter()
            .find(|c| c.id == conv.to_string())
            .unwrap();
        assert_eq!(
            conversation.pinned_message_ids,
            [] as [std::string::String; 0]
        );
        // Idempotent, and distinct from the tombstone path:
        // delete-for-everyone still refuses bob's message.
        assert!(!delete_for_me(&store, theirs).unwrap());
        let mine = Uuid::now_v7();
        put_message(&store, mine, conv, "alice", "text", "mine", None, 1001);
        let (record, _frame) = delete_for_everyone(&store, "alice", mine).unwrap();
        assert_eq!(record.kind, DELETED_KIND, "tombstone row remains");
        assert!(
            delete_for_me(&store, mine).unwrap(),
            "tombstone can be cleared locally"
        );
        assert!(store.get_message(&mine.to_string()).unwrap().is_none());
        cleanup(&path);
    }
}
