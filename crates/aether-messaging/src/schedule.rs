//! Scheduled messages (Telegram round, 2026-12-02).
//!
//! A scheduled message is stored locally as a
//! [`ScheduledMessageRecord`] and sent by the due-message driver
//! when `send_at_millis` arrives. The driver never hard-codes a
//! send path: [`send_due_with`] takes the caller-supplied sender,
//! so the app can send through the live session (or queue the
//! message when the peer is offline) while this module stays
//! transport-free and unit-testable.
//!
//! Lifecycle: `pending` → sent (row deleted once the send is
//! confirmed) or `failed` (row kept, with `last_error`, for the
//! user to retry or discard with [`cancel_scheduled`]).

use aether_store::records::ScheduledMessageRecord;
use aether_store::Store;
use uuid::Uuid;

use crate::{now_millis, MessagingError, Result};

/// Message kinds a scheduled message may carry. Keep in sync
/// with the kinds in `MessageKind`.
const SCHEDULED_KINDS: [&str; 8] = [
    "text",
    "image",
    "video",
    "voice",
    "video_note",
    "file",
    "gif",
    "sticker",
];

/// What one run of the due-message driver did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendDueReport {
    /// Ids of scheduled messages sent (their rows were deleted).
    pub sent: Vec<String>,
    /// `(id, error)` of scheduled messages whose send failed
    /// (their rows were kept, marked `failed`).
    pub failed: Vec<(String, String)>,
}

impl SendDueReport {
    /// Number of messages sent by this run.
    #[must_use]
    pub fn sent_count(&self) -> usize {
        self.sent.len()
    }

    /// Number of messages that failed to send in this run.
    #[must_use]
    pub fn failed_count(&self) -> usize {
        self.failed.len()
    }
}

/// Schedule a message to send later. Returns the stored record
/// (status `pending`). A text message needs a non-empty body;
/// media kinds may carry an empty body (caption optional).
///
/// # Errors
///
/// Returns an error when the conversation is unknown, the kind
/// is not a message kind, `send_at_millis` is zero, the body is
/// empty for a text message, or a `reply_to` message is unknown.
#[allow(clippy::too_many_arguments)]
pub fn schedule_message(
    store: &Store,
    conversation_id: Uuid,
    kind: &str,
    body: &str,
    media_id: Option<String>,
    reply_to: Option<Uuid>,
    send_at_millis: u64,
) -> Result<ScheduledMessageRecord> {
    if store
        .list_conversations()?
        .iter()
        .all(|c| c.id != conversation_id.to_string())
    {
        return Err(MessagingError::Invalid(format!(
            "unknown conversation {conversation_id}"
        )));
    }
    if !SCHEDULED_KINDS.contains(&kind) {
        return Err(MessagingError::Invalid(format!(
            "unknown message kind {kind}"
        )));
    }
    if send_at_millis == 0 {
        return Err(MessagingError::Invalid(
            "send_at_millis must not be zero".to_string(),
        ));
    }
    if kind == "text" && body.trim().is_empty() {
        return Err(MessagingError::Invalid(
            "scheduled text must not be empty".to_string(),
        ));
    }
    if let Some(reply_to) = reply_to {
        if store.get_message(&reply_to.to_string())?.is_none() {
            return Err(MessagingError::Invalid(format!(
                "unknown message {reply_to} to reply to"
            )));
        }
    }
    let record = ScheduledMessageRecord {
        id: Uuid::now_v7().to_string(),
        conversation_id: conversation_id.to_string(),
        kind: kind.to_string(),
        body: body.to_string(),
        media_id,
        reply_to: reply_to.map(|id| id.to_string()),
        send_at_millis,
        created_millis: now_millis(),
        status: "pending".to_string(),
        last_error: None,
    };
    store.put_scheduled_message(&record)?;
    Ok(record)
}

/// All scheduled messages, in send-time order.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn list_scheduled(store: &Store) -> Result<Vec<ScheduledMessageRecord>> {
    Ok(store.list_scheduled_messages()?)
}

/// Scheduled messages for one conversation, in send-time order.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn list_scheduled_for(
    store: &Store,
    conversation_id: Uuid,
) -> Result<Vec<ScheduledMessageRecord>> {
    Ok(store
        .list_scheduled_messages()?
        .into_iter()
        .filter(|record| record.conversation_id == conversation_id.to_string())
        .collect())
}

/// Pending scheduled messages whose send time has arrived
/// (`send_at_millis <= now_millis`), in send-time order.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn due_scheduled(store: &Store, now: u64) -> Result<Vec<ScheduledMessageRecord>> {
    Ok(store
        .list_scheduled_messages()?
        .into_iter()
        .filter(|record| record.status == "pending" && record.send_at_millis <= now)
        .collect())
}

/// Cancel (delete) a scheduled message. Returns `true` when a
/// row existed and was removed, `false` when there was nothing
/// with that id.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn cancel_scheduled(store: &Store, id: &str) -> Result<bool> {
    if store.get_scheduled_message(id)?.is_none() {
        return Ok(false);
    }
    store.remove_scheduled_message(id)?;
    Ok(true)
}

/// Send every due scheduled message with the caller-supplied
/// `send`. Each due row is passed to `send` once; a success
/// deletes the row, a failure marks it `failed` with the error
/// and keeps it for retry/discard. Rows that are not due, or
/// not `pending`, are left alone.
///
/// # Errors
///
/// Returns an error only when the store itself fails. A failure
/// of one message's `send` is reported in the returned
/// [`SendDueReport`], never as an error of this function.
pub fn send_due_with(
    store: &Store,
    now: u64,
    send: impl Fn(&ScheduledMessageRecord) -> Result<()>,
) -> Result<SendDueReport> {
    let mut report = SendDueReport::default();
    for mut record in due_scheduled(store, now)? {
        match send(&record) {
            Ok(()) => {
                store.remove_scheduled_message(&record.id)?;
                report.sent.push(record.id);
            }
            Err(error) => {
                let message = error.to_string();
                record.status = "failed".to_string();
                record.last_error = Some(message.clone());
                store.put_scheduled_message(&record)?;
                report.failed.push((record.id, message));
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_store::records::ConversationRecord;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn temp_store(name: &str) -> (Arc<Store>, PathBuf) {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "aether-schedule-test-{name}-{}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        (Arc::new(Store::open(&path, [7u8; 32]).unwrap()), path)
    }

    fn cleanup(path: &PathBuf) {
        let _ = std::fs::remove_file(path);
    }

    fn put_conversation(store: &Store, id: Uuid) {
        store
            .put_conversation(&ConversationRecord {
                id: id.to_string(),
                kind: "direct".to_string(),
                title: "chat".to_string(),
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

    #[test]
    fn schedule_list_and_cancel() {
        let (store, path) = temp_store("crud");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        let first = schedule_message(&store, conv, "text", "later", None, None, 300).unwrap();
        let second = schedule_message(&store, conv, "text", "sooner", None, None, 100).unwrap();
        assert_eq!(first.status, "pending");
        assert_eq!(first.conversation_id, conv.to_string());
        // Listed in send-time order, not creation order.
        let all = list_scheduled(&store).unwrap();
        assert_eq!(
            all.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec![second.id.as_str(), first.id.as_str()]
        );
        assert_eq!(list_scheduled_for(&store, conv).unwrap().len(), 2);
        assert_eq!(list_scheduled_for(&store, Uuid::now_v7()).unwrap().len(), 0);
        assert!(cancel_scheduled(&store, &first.id).unwrap());
        assert!(!cancel_scheduled(&store, &first.id).unwrap());
        assert_eq!(list_scheduled(&store).unwrap().len(), 1);
        cleanup(&path);
    }

    #[test]
    fn schedule_rejects_bad_input() {
        let (store, path) = temp_store("reject");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        assert!(schedule_message(&store, Uuid::now_v7(), "text", "hi", None, None, 100).is_err());
        let err =
            schedule_message(&store, conv, "smoke-signal", "hi", None, None, 100).unwrap_err();
        assert!(
            err.to_string().contains("unknown message kind"),
            "error: {err}"
        );
        assert!(schedule_message(&store, conv, "text", "hi", None, None, 0).is_err());
        assert!(schedule_message(&store, conv, "text", "   ", None, None, 100).is_err());
        // A media kind may have an empty caption.
        assert!(
            schedule_message(&store, conv, "image", "", Some("media-1".into()), None, 100).is_ok()
        );
        assert!(
            schedule_message(&store, conv, "text", "hi", None, Some(Uuid::now_v7()), 100).is_err()
        );
        cleanup(&path);
    }

    #[test]
    fn due_driver_sends_due_only_and_deletes_on_success() {
        let (store, path) = temp_store("due");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        let due = schedule_message(&store, conv, "text", "now", None, None, 100).unwrap();
        let later = schedule_message(&store, conv, "text", "later", None, None, 500).unwrap();
        let sent = std::cell::RefCell::new(Vec::new());
        let report = send_due_with(&store, 200, |record| {
            sent.borrow_mut().push(record.id.clone());
            Ok(())
        })
        .unwrap();
        assert_eq!(report.sent, vec![due.id.clone()]);
        assert_eq!(report.sent_count(), 1);
        assert_eq!(report.failed_count(), 0);
        assert_eq!(*sent.borrow(), vec![due.id]);
        // The sent row is gone; the future one is untouched.
        assert_eq!(list_scheduled(&store).unwrap().len(), 1);
        assert_eq!(list_scheduled(&store).unwrap()[0].id, later.id);
        // Nothing is due at the same instant any more.
        let report = send_due_with(&store, 200, |_| Ok(())).unwrap();
        assert_eq!(report.sent, [] as [String; 0]);
        cleanup(&path);
    }

    #[test]
    fn due_driver_keeps_failed_rows_marked_failed() {
        let (store, path) = temp_store("failed");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        let due = schedule_message(&store, conv, "text", "now", None, None, 100).unwrap();
        let report = send_due_with(&store, 200, |_| {
            Err(MessagingError::Invalid("peer offline".to_string()))
        })
        .unwrap();
        assert_eq!(report.sent, [] as [String; 0]);
        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.failed[0].0, due.id);
        assert!(report.failed[0].1.contains("peer offline"));
        let kept = store.get_scheduled_message(&due.id).unwrap().unwrap();
        assert_eq!(kept.status, "failed");
        assert_eq!(
            kept.last_error.as_deref(),
            Some("invalid message: peer offline")
        );
        // A failed row is not due again (not pending), so the
        // driver does not retry it on its own.
        let report = send_due_with(&store, 300, |_| Ok(())).unwrap();
        assert_eq!(report.sent, [] as [String; 0]);
        assert_eq!(report.failed, [] as [(String, String); 0]);
        cleanup(&path);
    }

    #[test]
    fn due_scheduled_filters_by_status_and_time() {
        let (store, path) = temp_store("filter");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        schedule_message(&store, conv, "text", "past", None, None, 50).unwrap();
        schedule_message(&store, conv, "text", "future", None, None, 9999).unwrap();
        assert_eq!(due_scheduled(&store, 100).unwrap().len(), 1);
        assert_eq!(due_scheduled(&store, 10).unwrap().len(), 0);
        cleanup(&path);
    }
}
