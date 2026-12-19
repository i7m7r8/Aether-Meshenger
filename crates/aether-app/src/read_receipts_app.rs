//! Read-receipt privacy, Signal style.
//!
//! The toggle (`SettingsRecord::read_receipts`, default on)
//! governs *read/viewed/played* events only:
//!
//! - On: opening a conversation (or marking it read from a
//!   notification) sends a read receipt for the messages that
//!   were unread, to each message's sender. A message that
//!   arrives while its conversation is open in the foreground
//!   is read on arrival, so its receipt goes out then.
//! - Off: no read receipt is ever sent — and, reciprocity,
//!   other people's read/viewed/played ticks and "Seen HH:MM"
//!   captions are not displayed either (see the seen section
//!   of `refresh_messages_inner`). You only see read times
//!   from people you share yours with.
//! - Delivered receipts are not gated by the toggle: Signal
//!   still shows the delivered tick when read receipts are
//!   off, so arrival always sends `Delivered` (or `Read`
//!   when the chat is open and the toggle is on).
//!
//! Receipts are never retroactive: messages read while the
//! toggle was off do not get receipts when it is turned back
//! on, because the unread count they arrived with is already
//! cleared. The toggle persists immediately on tap (never
//! via the Settings Save button), like presence privacy.

use std::sync::Arc;

use aether_messaging::seen::{
    ReadReceiptPrivacy, SeenEventFrame, SeenStatus, should_send_media_event,
    should_send_read_receipt,
};
use aether_messaging::{DeliveryStatus, Receipt};
use aether_store::records::MessageRecord;
use tracing::warn;
use uuid::Uuid;

use crate::{AppState, NodeRequest, now_millis, send_envelope_to_peer};

/// Encrypted-store key for the viewed/played dedupe log:
/// `"<message_id>:<status>"` entries, oldest first, capped
/// so it cannot grow without bound. Persisted (not just
/// in-memory) so re-opening media after a restart does not
/// re-send a receipt with a fresh, dishonest time.
const APP_STATE_SEEN_EVENTS_SENT: &str = "seen_events_sent";
const MAX_SEEN_EVENTS_SENT: usize = 2_000;

/// Cap on read receipts sent for one conversation-open, so a
/// huge backlog cannot flood the peer (or this device's dial
/// budget) with hundreds of receipt frames. The newest unread
/// messages are receipted; older ones simply stay delivered.
pub(crate) const MAX_READ_RECEIPTS_PER_OPEN: usize = 100;

/// Whether read receipts are enabled. Fail-closed: unreadable
/// settings send nothing and display no read times.
pub(crate) fn enabled(state: &AppState) -> bool {
    state
        .store
        .settings()
        .is_ok_and(|settings| settings.read_receipts)
}

/// Pick the incoming messages a conversation-open should
/// receipt: the newest `unread_count` messages from other
/// people, minus deleted/system kinds, capped. `records` is
/// oldest-first (store order). Pure, for tests.
pub(crate) fn receipts_for_unread(
    records: &[MessageRecord],
    local_peer_id: &str,
    unread_count: u64,
) -> Vec<MessageRecord> {
    let want = usize::try_from(unread_count)
        .unwrap_or(usize::MAX)
        .min(MAX_READ_RECEIPTS_PER_OPEN);
    if want == 0 {
        return Vec::new();
    }
    let mut picked: Vec<MessageRecord> = records
        .iter()
        .rev()
        .filter(|record| {
            should_send_read_receipt(
                ReadReceiptPrivacy::Everyone,
                true,
                record.sender_id == local_peer_id,
                false,
                &record.kind,
            )
        })
        .take(want)
        .cloned()
        .collect();
    picked.reverse();
    picked
}

/// Send read receipts for a conversation that was just read
/// (opened, or marked read from a notification), for the
/// `unread_count` messages that were unread before the badge
/// cleared. No-op when the toggle is off. Runs on a worker
/// thread: each send dials, and the caller is usually the UI
/// thread.
pub(crate) fn send_read_receipts_for_open(
    state: &Arc<AppState>,
    conversation_id: Uuid,
    unread_count: u64,
) {
    if unread_count == 0 || !enabled(state) {
        return;
    }
    let Ok(records) = state.store.list_messages_for(&conversation_id.to_string()) else {
        return;
    };
    let picked = receipts_for_unread(&records, &state.local_peer_id, unread_count);
    if picked.is_empty() {
        return;
    }
    let state = state.clone();
    std::thread::spawn(move || {
        // Re-check at send time: toggling off between the open
        // and this thread running must not leak a receipt.
        if !enabled(&state) {
            return;
        }
        let created_millis = now_millis();
        for record in picked {
            let Ok(message_id) = Uuid::parse_str(&record.id) else {
                continue;
            };
            let receipt = Receipt {
                message_id,
                peer_id: record.sender_id.clone(),
                status: DeliveryStatus::Read,
                created_millis,
            };
            let envelope = aether_messaging::envelope::Envelope::for_receipt(
                state.local_peer_id.clone(),
                conversation_id,
                receipt,
            );
            // To the message's sender only (group read
            // receipts aggregate on the sender's device).
            send_envelope_to_peer(&state, &record.sender_id, &envelope);
        }
    });
}

/// Dedupe key for one viewed/played event.
fn seen_event_key(message_id: &str, status: SeenStatus) -> String {
    let status = match status {
        SeenStatus::Delivered => "delivered",
        SeenStatus::Read => "read",
        SeenStatus::Viewed => "viewed",
        SeenStatus::Played => "played",
        SeenStatus::Unknown => "unknown",
    };
    format!("{message_id}:{status}")
}

/// Append to the dedupe log, dropping the oldest entries
/// past the cap. Pure, for tests.
fn remember_seen_event(log: &mut Vec<String>, key: String) {
    if log.contains(&key) {
        return;
    }
    log.push(key);
    if log.len() > MAX_SEEN_EVENTS_SENT {
        let excess = log.len() - MAX_SEEN_EVENTS_SENT;
        log.drain(..excess);
    }
}

/// Send one viewed/played seen-event for an incoming media
/// message to its sender (only the sender, even in groups —
/// the sender aggregates per-peer times in their seen book).
///
/// Callers must call this only when the event really
/// happened: media actually opened/decoded for `Viewed`,
/// first frame/packet actually played for `Played` — never
/// on tap alone, so a decode failure sends nothing. Gated
/// by the read-receipts toggle (reciprocity), own messages
/// and implausible kind/status pairs send nothing, and each
/// event is sent at most once per message (persisted
/// dedupe). A failed queue (no known address yet, node
/// queue full) does *not* mark the event sent, so the next
/// open/play retries honestly with that later time.
pub(crate) fn send_media_seen(state: &AppState, message_id: &str, status: SeenStatus) {
    if !matches!(status, SeenStatus::Viewed | SeenStatus::Played) || !enabled(state) {
        return;
    }
    let Ok(Some(record)) = state.store.get_message(message_id) else {
        return;
    };
    let key = seen_event_key(message_id, status);
    let mut log: Vec<String> = state
        .store
        .get_app_state(APP_STATE_SEEN_EVENTS_SENT)
        .ok()
        .flatten()
        .unwrap_or_default();
    if !should_send_media_event(
        ReadReceiptPrivacy::Everyone,
        true,
        record.sender_id == state.local_peer_id,
        log.contains(&key),
        status,
        &record.kind,
    ) {
        return;
    }
    let (Ok(message_uuid), Ok(conversation_id)) = (
        Uuid::parse_str(&record.id),
        Uuid::parse_str(&record.conversation_id),
    ) else {
        return;
    };
    let Some(addr) = state.peer_addr(&record.sender_id) else {
        warn!("seen event for {}: no known address yet", record.sender_id);
        return;
    };
    let event = SeenEventFrame {
        message_id: message_uuid,
        conversation_id,
        peer_id: state.local_peer_id.clone(),
        status,
        message_kind: record.kind.clone(),
        created_millis: now_millis(),
    };
    let Ok(frame) = event.to_custom_frame() else {
        return;
    };
    if state
        .node_tx
        .try_send(NodeRequest::SendCustom {
            addr,
            conversation_id,
            frame,
        })
        .is_err()
    {
        warn!("seen event for {}: node queue full", record.sender_id);
        return;
    }
    remember_seen_event(&mut log, key);
    if let Err(e) = state.store.put_app_state(APP_STATE_SEEN_EVENTS_SENT, &log) {
        warn!("seen-event dedupe log could not be persisted: {e}");
    }
}

/// Persist the toggle immediately (Settings tap, never the
/// Save button) and report success.
pub(crate) fn set_enabled(state: &AppState, on: bool) -> bool {
    match state.store.settings() {
        Ok(mut settings) => {
            settings.read_receipts = on;
            match state.store.put_settings(&settings) {
                Ok(()) => true,
                Err(e) => {
                    warn!("failed to save read receipts: {e}");
                    false
                }
            }
        }
        Err(e) => {
            warn!("failed to load settings for read receipts: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, sender: &str, kind: &str) -> MessageRecord {
        MessageRecord {
            id: id.to_string(),
            conversation_id: "conv".to_string(),
            sender_id: sender.to_string(),
            kind: kind.to_string(),
            body: String::new(),
            reply_to: None,
            media_id: None,
            sent_millis: 0,
            status: "delivered".to_string(),
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        }
    }

    #[test]
    fn receipts_cover_newest_unread_incoming_only() {
        let records = vec![
            record("1", "alice", "text"),
            record("2", "me", "text"),
            record("3", "alice", "image"),
            record("4", "bob", "deleted"),
            record("5", "bob", "text"),
        ];
        // Two unread: the newest two receiptable incoming
        // messages, oldest-first, own/deleted skipped.
        let picked = receipts_for_unread(&records, "me", 2);
        let ids: Vec<&str> = picked.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["3", "5"]);
        // Zero unread receipts nothing (no retroactive send
        // when the toggle comes back on).
        assert!(receipts_for_unread(&records, "me", 0).is_empty());
        // A huge backlog is capped at the newest messages.
        let many: Vec<MessageRecord> = (0..250)
            .map(|i| record(&i.to_string(), "alice", "text"))
            .collect();
        let picked = receipts_for_unread(&many, "me", 250);
        assert_eq!(picked.len(), MAX_READ_RECEIPTS_PER_OPEN);
        assert_eq!(picked.first().unwrap().id, "150");
        assert_eq!(picked.last().unwrap().id, "249");
    }

    #[test]
    fn seen_event_dedupe_is_per_status_and_capped() {
        let mut log = Vec::new();
        remember_seen_event(&mut log, seen_event_key("m1", SeenStatus::Viewed));
        remember_seen_event(&mut log, seen_event_key("m1", SeenStatus::Viewed));
        remember_seen_event(&mut log, seen_event_key("m1", SeenStatus::Played));
        assert_eq!(log, ["m1:viewed", "m1:played"]);
        for i in 0..MAX_SEEN_EVENTS_SENT {
            remember_seen_event(&mut log, format!("x{i}:viewed"));
        }
        assert_eq!(log.len(), MAX_SEEN_EVENTS_SENT);
        assert!(!log.contains(&"m1:viewed".to_string()), "oldest dropped");
        assert!(log.contains(&format!("x{}:viewed", MAX_SEEN_EVENTS_SENT - 1)));
    }
}
