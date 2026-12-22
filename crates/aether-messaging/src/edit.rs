//! Editing own messages (Telegram round, 2026-12-02).
//!
//! An edit travels as a ratchet-encrypted [`EditFrame`] (see
//! `envelope.rs`), exactly like a reaction frame: the sender's
//! session encrypts it under the peer's Double Ratchet and the
//! receiver applies it to the stored message. There is no
//! plaintext edit path anywhere.
//!
//! Rules, enforced on both sides:
//! - Only the original sender may edit a message. A local edit of
//!   someone else's message is an error; a remote edit frame from
//!   anyone but the stored sender is rejected on receipt (the
//!   frame is dropped, the message untouched).
//! - An edit of an unknown message is ignored on receipt (the
//!   message may not have arrived yet, or was deleted).
//! - Text messages and image/video captions are editable. Kinds
//!   with no editable text (voice, video note, file, GIF,
//!   sticker) are not: their stored body is empty and editing it
//!   would be meaningless.
//! - Edits have no time limit (Jami-style): the original
//!   sender may edit at any age, locally and on receipt.
//! - An edit updates the stored body and `edited_millis` and
//!   keeps the original `sent_millis`, id, sender and reactions.
//!   The UI shows "edited" whenever `edited_millis` is set.

use aether_store::Store;
use aether_store::records::MessageRecord;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::envelope::EditFrame;
use crate::{MessagingError, Result, now_millis};

/// Whether an edit at `edited_millis` is allowed for a
/// message sent at `sent_millis`: always — edits have no
/// fixed time limit. Kept as a hook so call sites read the
/// same if a policy ever returns.
#[must_use]
pub fn within_edit_window(_sent_millis: u64, _edited_millis: u64) -> bool {
    true
}

/// Whether `local_peer_id` may edit this record at `now_millis`
/// (own message, editable kind, any age). The UI uses this to
/// show/hide the Edit action honestly.
#[must_use]
pub fn can_edit(record: &MessageRecord, local_peer_id: &str, now_millis: u64) -> bool {
    record.sender_id == local_peer_id
        && is_editable_kind(&record.kind)
        && within_edit_window(record.sent_millis, now_millis)
}

/// Message kinds whose body (text, or caption) can be edited.
#[must_use]
pub fn is_editable_kind(kind: &str) -> bool {
    matches!(kind, "text" | "image" | "video")
}

/// What applying a remote edit frame did. Anything but
/// [`EditOutcome::Applied`] leaves the stored message untouched,
/// and none of them is an error: a frame for an unknown message,
/// from a non-sender, or with an empty body is dropped quietly so
/// one bad frame cannot break the receive loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditOutcome {
    /// The stored message was updated.
    Applied {
        /// Id of the edited message.
        message_id: Uuid,
        /// Unix millis of the edit (from the frame).
        edited_millis: u64,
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
    /// The message kind has no editable text.
    NotEditable {
        /// Id from the frame.
        message_id: Uuid,
    },
    /// The frame carried no new text.
    EmptyBody {
        /// Id from the frame.
        message_id: Uuid,
    },
    /// A newer (or the same) edit is already stored: this
    /// copy arrived late or twice — e.g. concurrent edits
    /// from two linked devices, or a peer copy racing our
    /// own-device sync copy — and must not roll the body
    /// back.
    StaleEdit {
        /// Id from the frame.
        message_id: Uuid,
    },
    /// Legacy outcome kept for API compatibility; edits have
    /// no time limit, so this is never returned.
    WindowExpired {
        /// Id from the frame.
        message_id: Uuid,
    },
}

/// Edit one of our own messages locally: validate, update the
/// stored record's body and `edited_millis`, and build the
/// [`EditFrame`] the session sends to the peer(s) so they apply
/// the same edit. The caller sends the frame (see
/// [`MessagingSession::send_edit_via_node`](crate::session::MessagingSession::send_edit_via_node));
/// this function never touches the network.
///
/// # Errors
///
/// Returns an error when the message is unknown, is not ours,
/// has no editable text, or the new body is blank.
pub fn edit_message(
    store: &Store,
    local_peer_id: &str,
    message_id: Uuid,
    new_body: &str,
) -> Result<(MessageRecord, EditFrame)> {
    edit_message_at(store, local_peer_id, message_id, new_body, now_millis())
}

/// [`edit_message`] with an explicit clock (tests, and callers
/// that already sampled `now`).
///
/// # Errors
///
/// Returns an error when the message is unknown, is not ours,
/// has no editable text, or the new body is blank.
pub fn edit_message_at(
    store: &Store,
    local_peer_id: &str,
    message_id: Uuid,
    new_body: &str,
    now_millis: u64,
) -> Result<(MessageRecord, EditFrame)> {
    let Some(mut record) = store.get_message(&message_id.to_string())? else {
        return Err(MessagingError::Invalid(format!(
            "unknown message {message_id}"
        )));
    };
    if record.sender_id != local_peer_id {
        return Err(MessagingError::Invalid(format!(
            "only the sender may edit message {message_id}"
        )));
    }
    if !is_editable_kind(&record.kind) {
        return Err(MessagingError::Invalid(format!(
            "message {message_id} (kind {}) has no editable text",
            record.kind
        )));
    }
    if new_body.trim().is_empty() {
        return Err(MessagingError::Invalid(
            "edited text must not be empty".to_string(),
        ));
    }
    let edited_millis = now_millis;
    record.body.zeroize();
    record.body = new_body.to_string();
    record.edited_millis = Some(edited_millis);
    store.put_message(&record)?;
    let frame = EditFrame {
        message_id,
        new_body: new_body.to_string(),
        edited_millis,
    };
    Ok((record, frame))
}

/// Apply an edit frame received from a peer: update the stored
/// message's body and `edited_millis`, keeping its original
/// `sent_millis`. The frame is honoured only when its sender is
/// the stored message's sender; anything else is reported in the
/// returned [`EditOutcome`] and the message is left alone.
///
/// # Errors
///
/// Returns an error only when the store itself fails.
pub fn apply_remote_edit(store: &Store, sender_id: &str, frame: &EditFrame) -> Result<EditOutcome> {
    let message_id = frame.message_id;
    let Some(mut record) = store.get_message(&message_id.to_string())? else {
        return Ok(EditOutcome::UnknownMessage { message_id });
    };
    if record.sender_id != sender_id {
        return Ok(EditOutcome::NotSender { message_id });
    }
    if !is_editable_kind(&record.kind) {
        return Ok(EditOutcome::NotEditable { message_id });
    }
    if frame.new_body.trim().is_empty() {
        return Ok(EditOutcome::EmptyBody { message_id });
    }
    // Stale/duplicate copy: an edit at or before the stored
    // edit time never rolls the body back. Copies fan out
    // per linked device and can race or repeat; the newest
    // edit wins on every device. A zero timestamp (legacy
    // frame) is treated as "now" below, never stale.
    if frame.edited_millis != 0
        && record
            .edited_millis
            .is_some_and(|stored| stored >= frame.edited_millis)
    {
        return Ok(EditOutcome::StaleEdit { message_id });
    }
    let edited_millis = if frame.edited_millis == 0 {
        now_millis()
    } else {
        frame.edited_millis
    };
    record.body.clone_from(&frame.new_body);
    record.edited_millis = Some(edited_millis);
    store.put_message(&record)?;
    Ok(EditOutcome::Applied {
        message_id,
        edited_millis,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn temp_store(name: &str) -> (Arc<Store>, PathBuf) {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "aether-edit-test-{name}-{}.redb",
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

    fn put_message(
        store: &Store,
        id: Uuid,
        conv: Uuid,
        sender: &str,
        kind: &str,
        body: &str,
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
                media_id: None,
                sent_millis,
                status: "sent".to_string(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
    }

    #[test]
    fn local_edit_updates_body_and_keeps_sent_time() {
        let (store, path) = temp_store("local");
        let conv = Uuid::now_v7();
        let id = Uuid::now_v7();
        put_message(&store, id, conv, "alice", "text", "hello", now_millis());
        let (record, frame) = edit_message(&store, "alice", id, "hello, edited").unwrap();
        assert_eq!(record.body, "hello, edited");
        assert!(record.edited_millis.is_some());
        assert!(record.sent_millis > 0);
        assert_eq!(frame.message_id, id);
        assert_eq!(frame.new_body, "hello, edited");
        assert_eq!(frame.edited_millis, record.edited_millis.unwrap());
        // The stored record agrees.
        let stored = store.get_message(&id.to_string()).unwrap().unwrap();
        assert_eq!(stored.body, "hello, edited");
        assert_eq!(stored.edited_millis, record.edited_millis);
        cleanup(&path);
    }

    #[test]
    fn local_edit_rejects_others_unknown_blank_and_non_editable() {
        let (store, path) = temp_store("reject");
        let conv = Uuid::now_v7();
        let id = Uuid::now_v7();
        put_message(&store, id, conv, "alice", "text", "hello", now_millis());
        let err = edit_message(&store, "bob", id, "hijack").unwrap_err();
        assert!(err.to_string().contains("only the sender"), "error: {err}");
        let err = edit_message(&store, "alice", Uuid::now_v7(), "ghost").unwrap_err();
        assert!(err.to_string().contains("unknown message"), "error: {err}");
        let err = edit_message(&store, "alice", id, "   ").unwrap_err();
        assert!(
            err.to_string().contains("must not be empty"),
            "error: {err}"
        );
        // A voice note has no editable text.
        let voice = Uuid::now_v7();
        put_message(&store, voice, conv, "alice", "voice", "", now_millis());
        let err = edit_message(&store, "alice", voice, "caption?").unwrap_err();
        assert!(err.to_string().contains("no editable text"), "error: {err}");
        // The original is untouched by the rejections.
        assert_eq!(
            store.get_message(&id.to_string()).unwrap().unwrap().body,
            "hello"
        );
        cleanup(&path);
    }

    #[test]
    fn caption_edit_works_for_image_and_video() {
        let (store, path) = temp_store("caption");
        let conv = Uuid::now_v7();
        let image = Uuid::now_v7();
        put_message(
            &store,
            image,
            conv,
            "alice",
            "image",
            "old caption",
            now_millis(),
        );
        let (record, _) = edit_message(&store, "alice", image, "new caption").unwrap();
        assert_eq!(record.body, "new caption");
        let video = Uuid::now_v7();
        put_message(&store, video, conv, "alice", "video", "", now_millis());
        let (record, _) = edit_message(&store, "alice", video, "added caption").unwrap();
        assert_eq!(record.body, "added caption");
        cleanup(&path);
    }

    #[test]
    fn remote_edit_applies_and_preserves_sender_timestamp() {
        let (store, path) = temp_store("remote");
        let conv = Uuid::now_v7();
        let id = Uuid::now_v7();
        put_message(&store, id, conv, "alice", "text", "original", 1000);
        let outcome = apply_remote_edit(
            &store,
            "alice",
            &EditFrame {
                message_id: id,
                new_body: "from the peer".to_string(),
                edited_millis: 5555,
            },
        )
        .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Applied {
                message_id: id,
                edited_millis: 5555
            }
        );
        let stored = store.get_message(&id.to_string()).unwrap().unwrap();
        assert_eq!(stored.body, "from the peer");
        assert_eq!(stored.edited_millis, Some(5555));
        assert_eq!(stored.sent_millis, 1000);
        // A late older copy (another linked device racing) and
        // an exact re-delivery are stale: body never rolls back.
        for (body, edited_millis) in [("older edit", 4444), ("from the peer", 5555)] {
            assert_eq!(
                apply_remote_edit(
                    &store,
                    "alice",
                    &EditFrame {
                        message_id: id,
                        new_body: body.to_string(),
                        edited_millis,
                    },
                )
                .unwrap(),
                EditOutcome::StaleEdit { message_id: id }
            );
        }
        let stored = store.get_message(&id.to_string()).unwrap().unwrap();
        assert_eq!(stored.body, "from the peer");
        assert_eq!(stored.edited_millis, Some(5555));
        cleanup(&path);
    }

    #[test]
    fn remote_edit_ignores_unknown_rejects_non_sender_and_blank() {
        let (store, path) = temp_store("remote-reject");
        let conv = Uuid::now_v7();
        let id = Uuid::now_v7();
        put_message(&store, id, conv, "alice", "text", "original", 1000);
        let ghost = Uuid::now_v7();
        assert_eq!(
            apply_remote_edit(
                &store,
                "alice",
                &EditFrame {
                    message_id: ghost,
                    new_body: "ghost".to_string(),
                    edited_millis: 1,
                },
            )
            .unwrap(),
            EditOutcome::UnknownMessage { message_id: ghost }
        );
        assert_eq!(
            apply_remote_edit(
                &store,
                "bob",
                &EditFrame {
                    message_id: id,
                    new_body: "hijack".to_string(),
                    edited_millis: 1,
                },
            )
            .unwrap(),
            EditOutcome::NotSender { message_id: id }
        );
        assert_eq!(
            apply_remote_edit(
                &store,
                "alice",
                &EditFrame {
                    message_id: id,
                    new_body: "  ".to_string(),
                    edited_millis: 1,
                },
            )
            .unwrap(),
            EditOutcome::EmptyBody { message_id: id }
        );
        // Voice notes are not editable remotely either.
        let voice = Uuid::now_v7();
        put_message(&store, voice, conv, "alice", "voice", "", 1001);
        assert_eq!(
            apply_remote_edit(
                &store,
                "alice",
                &EditFrame {
                    message_id: voice,
                    new_body: "caption?".to_string(),
                    edited_millis: 1,
                },
            )
            .unwrap(),
            EditOutcome::NotEditable { message_id: voice }
        );
        assert_eq!(
            store.get_message(&id.to_string()).unwrap().unwrap().body,
            "original"
        );
        cleanup(&path);
    }

    #[test]
    fn edit_frame_round_trips_through_encrypt_decrypt() {
        use crate::envelope::{Envelope, decrypt_envelope, encrypt_envelope};
        let key = [9u8; 32];
        let conversation_id = Uuid::now_v7();
        let message_id = Uuid::now_v7();
        let frame = EditFrame {
            message_id,
            new_body: "edited over the wire".to_string(),
            edited_millis: 99,
        };
        let envelope = Envelope::for_edit("alice".into(), conversation_id, frame.clone());
        let bytes = encrypt_envelope(&key, &envelope).unwrap();
        let back = decrypt_envelope(&key, &bytes).unwrap();
        assert_eq!(back.edit.unwrap(), frame);
    }

    #[test]
    fn edits_have_no_time_limit_locally_and_remotely() {
        let (store, path) = temp_store("window");
        let conv = Uuid::now_v7();
        let sent = 1_700_000_000_000;
        let id = Uuid::now_v7();
        put_message(&store, id, conv, "alice", "text", "hello", sent);
        let much_later = sent + 10 * 365 * 24 * 60 * 60 * 1_000;
        assert!(within_edit_window(sent, much_later));
        let record = store.get_message(&id.to_string()).unwrap().unwrap();
        assert!(can_edit(&record, "alice", much_later));
        assert!(!can_edit(&record, "bob", much_later));
        let (_, frame) =
            edit_message_at(&store, "alice", id, "edited years later", much_later).unwrap();
        assert_eq!(frame.edited_millis, much_later);
        let outcome = apply_remote_edit(
            &store,
            "alice",
            &EditFrame {
                message_id: id,
                new_body: "remote years later".to_string(),
                edited_millis: much_later + 1,
            },
        )
        .unwrap();
        assert!(matches!(outcome, EditOutcome::Applied { .. }));
        assert_eq!(
            store.get_message(&id.to_string()).unwrap().unwrap().body,
            "remote years later"
        );
        cleanup(&path);
    }
}
