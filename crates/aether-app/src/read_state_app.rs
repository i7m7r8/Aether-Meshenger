//! Read / unread sync between own linked devices — app
//! wiring over `aether_messaging::read_state`.
//!
//! Reading a conversation here records a watermark entry
//! (newest incoming message actually present) in the
//! encrypted book and fans the book out ratchet-sealed;
//! mark-as-unread records the manual flag the same way.
//! Receivers merge per entry and recompute each badge
//! from their own rows after the watermark — a message
//! that arrived after the sibling read stays unread, and
//! the badge never clears for a chat this device has not
//! seen. Applying never echoes and never sends read
//! receipts (the reading device already did).
//!
//! Honest limits: sync is best-effort live fan-out plus
//! the link-approval snapshot; a device offline for every
//! change catches up on the next change or link, there is
//! no server archive and no DHT mailbox deposit for this
//! frame. Pre-sync state is baseline (stamp 0)
//! reconstructed from the local badge, so two devices
//! that read differently before linking union instead of
//! one clobbering the other.

use std::sync::Arc;

use aether_messaging::read_state::{ReadStateBook, SyncedReadState, unread_after};
use aether_store::records::{ConversationRecord, MessageRecord};
use tracing::warn;
use uuid::Uuid;

use crate::{AppState, now_millis};

const APP_STATE_BOOK: &str = "read_state_sync";
/// A sibling clock further than this into the future is
/// refused per entry, so a wrong-clock device cannot
/// poison last-writer-wins forever.
const MAX_FUTURE_SKEW_MILLIS: u64 = 24 * 60 * 60 * 1_000;

pub(crate) fn load_book(state: &AppState) -> ReadStateBook {
    state
        .store
        .get_app_state(APP_STATE_BOOK)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_book(state: &AppState, book: &ReadStateBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_BOOK, book) {
        warn!("read state: could not persist sync book: {e}");
    }
}

/// Incoming (non-own, non-system) messages of one
/// conversation, oldest first.
fn incoming(state: &AppState, conversation_id: &str) -> Vec<MessageRecord> {
    let own = crate::linked_devices_app::own_identity_id(state);
    let mut messages: Vec<MessageRecord> = state
        .store
        .list_messages_for(conversation_id)
        .unwrap_or_default()
        .into_iter()
        .filter(|message| {
            message.kind != "system" && state.session.canonical_identity(&message.sender_id) != own
        })
        .collect();
    messages.sort_by(|a, b| (a.sent_millis, &a.id).cmp(&(b.sent_millis, &b.id)));
    messages
}

/// Watermark reconstructed from a local badge: the newest
/// incoming message that is not among the `unread_count`
/// newest. Baseline only — a real read records the exact
/// newest message present.
fn baseline_entry(
    state: &AppState,
    record: &ConversationRecord,
    previous: Option<&SyncedReadState>,
) -> SyncedReadState {
    let messages = incoming(state, &record.id);
    let unread = usize::try_from(record.unread_count).unwrap_or(usize::MAX);
    let read_count = messages.len().saturating_sub(unread);
    let watermark = read_count.checked_sub(1).and_then(|i| messages.get(i));
    SyncedReadState {
        key: crate::chat_organization_app::key_for(state, record),
        read_up_to_millis: watermark.map_or(0, |m| m.sent_millis),
        read_message_id: watermark.map(|m| m.id.clone()),
        // A badge with no incoming rows behind it can only
        // be a manual mark (or a since-deleted message);
        // keep it visible rather than silently clearing.
        manual_unread: record.unread_count > 0 && messages.is_empty(),
        updated_millis: previous.map_or(0, |entry| entry.updated_millis),
    }
}

/// Record pre-existing badges as baseline (stamp kept)
/// so sibling snapshots union with them. Entries already
/// recorded by a real read/mark are left alone.
fn capture_baseline(state: &AppState, book: &mut ReadStateBook) {
    for record in state.store.list_conversations().unwrap_or_default() {
        let key = crate::chat_organization_app::key_for(state, &record);
        match book.get(&key) {
            Some(entry) if entry.updated_millis > 0 => {}
            previous => {
                let entry = baseline_entry(state, &record, previous);
                book.entries.retain(|e| e.key != key);
                book.entries.push(entry);
            }
        }
    }
}

/// Startup / link-approval baseline capture.
pub(crate) fn baseline_capture(state: &AppState) {
    let mut book = load_book(state);
    capture_baseline(state, &mut book);
    save_book(state, &book);
}

/// Snapshot for a newly linked device: baseline-captured
/// current state, so the new device inherits read and
/// unread badges instead of starting from zero.
pub(crate) fn snapshot_for_link(state: &AppState) -> ReadStateBook {
    let mut book = load_book(state);
    capture_baseline(state, &mut book);
    save_book(state, &book);
    book
}

fn next_stamp(previous: Option<&SyncedReadState>) -> u64 {
    let now = now_millis();
    previous.map_or(now, |entry| now.max(entry.updated_millis.saturating_add(1)))
}

/// A real read happened here (chat opened / mark-as-read
/// / notification action): record the exact watermark
/// and fan the book out. Called from `clear_unread`'s
/// announce path, replacing the old raw-id `SyncRead`.
pub(crate) fn note_local_read(state: &Arc<AppState>, conversation_id: Uuid) {
    let Ok(Some(record)) = state.store.get_conversation(&conversation_id.to_string()) else {
        return;
    };
    let key = record_key(state, &record);
    let mut book = load_book(state);
    let previous = book.get(&key).cloned();
    let messages = incoming(state, &record.id);
    let watermark = messages.last();
    let entry = SyncedReadState {
        key,
        read_up_to_millis: watermark.map_or(0, |m| m.sent_millis),
        read_message_id: watermark.map(|m| m.id.clone()),
        manual_unread: false,
        updated_millis: next_stamp(previous.as_ref()),
    };
    if book.upsert(entry) {
        save_book(state, &book);
    }
    crate::linked_devices_app::sync_read_state_to_own_devices(state, &book);
}

fn record_key(state: &AppState, record: &ConversationRecord) -> String {
    crate::chat_organization_app::key_for(state, record)
}

/// Signal-style mark-as-unread: badge floors at one here
/// and on every own device, no notification, no read
/// receipt change (the peer is never told).
pub(crate) fn mark_unread(state: &Arc<AppState>, conversation_id: Uuid) {
    let Ok(Some(mut record)) = state.store.get_conversation(&conversation_id.to_string()) else {
        return;
    };
    if record.unread_count == 0 {
        record.unread_count = 1;
        if let Err(e) = state.store.put_conversation(&record) {
            warn!("read state: could not mark unread: {e}");
            return;
        }
    }
    let key = record_key(state, &record);
    let mut book = load_book(state);
    let previous = book.get(&key).cloned();
    let entry = SyncedReadState {
        key,
        read_up_to_millis: previous.as_ref().map_or(0, |e| e.read_up_to_millis),
        read_message_id: previous.as_ref().and_then(|e| e.read_message_id.clone()),
        manual_unread: true,
        updated_millis: next_stamp(previous.as_ref()),
    };
    if book.upsert(entry) {
        save_book(state, &book);
    }
    crate::linked_devices_app::sync_read_state_to_own_devices(state, &book);
}

/// Apply every entry that resolves to a local row:
/// recompute the badge from local incoming rows after
/// the watermark. Entries for conversations this device
/// does not have yet stay in the book.
fn apply_book(state: &Arc<AppState>, book: &ReadStateBook) {
    let conversations = state.store.list_conversations().unwrap_or_default();
    for entry in &book.entries {
        let Some(id) = crate::chat_organization_app::resolve_key(state, &entry.key, &conversations)
        else {
            continue;
        };
        let Some(mut record) = conversations.iter().find(|r| r.id == id).cloned() else {
            continue;
        };
        let messages = incoming(state, &id);
        let pairs: Vec<(u64, &str)> = messages
            .iter()
            .map(|m| (m.sent_millis, m.id.as_str()))
            .collect();
        let count = unread_after(entry, &pairs);
        if record.unread_count != count {
            record.unread_count = count;
            if let Err(e) = state.store.put_conversation(&record) {
                warn!("read state: could not apply badge: {e}");
                continue;
            }
        }
        if count == 0
            && let Ok(uuid) = Uuid::parse_str(&id)
        {
            state.push.cancel_notification(uuid);
            // A sibling read it: settle its reminder timer
            // here too (tombstone syncs back, harmlessly).
            crate::unread_reminder_app::note_synced_read(state, &entry.key);
        }
    }
}

/// Merge a sibling snapshot and apply it. Own-device
/// trust is checked by the caller; shape and future-clock
/// sanity are checked here. Never echoes.
pub(crate) fn apply_synced(state: &Arc<AppState>, remote: &ReadStateBook) -> bool {
    if !remote.validate() {
        warn!("read state: malformed book refused");
        return false;
    }
    let horizon = now_millis().saturating_add(MAX_FUTURE_SKEW_MILLIS);
    let remote = ReadStateBook {
        entries: remote
            .entries
            .iter()
            .filter(|entry| entry.updated_millis <= horizon)
            .cloned()
            .collect(),
    };
    let mut book = load_book(state);
    capture_baseline(state, &mut book);
    let changed = book.merge(&remote);
    save_book(state, &book);
    apply_book(state, &book);
    changed
}

/// Legacy `SyncRead` from an older build: raw local id,
/// but honour its read-up-to time instead of clearing
/// messages that arrived after that read.
pub(crate) fn apply_legacy_sync_read(
    state: &Arc<AppState>,
    conversation_id: Uuid,
    read_up_to_millis: u64,
) {
    let Ok(Some(mut record)) = state.store.get_conversation(&conversation_id.to_string()) else {
        return;
    };
    let messages = incoming(state, &record.id);
    let pairs: Vec<(u64, &str)> = messages
        .iter()
        .map(|m| (m.sent_millis, m.id.as_str()))
        .collect();
    let entry = SyncedReadState {
        key: record_key(state, &record),
        read_up_to_millis,
        read_message_id: None,
        manual_unread: false,
        updated_millis: read_up_to_millis,
    };
    record.unread_count = unread_after(&entry, &pairs);
    if let Err(e) = state.store.put_conversation(&record) {
        warn!("read state: could not apply legacy sync-read: {e}");
        return;
    }
    if record.unread_count == 0 {
        state.push.cancel_notification(conversation_id);
    }
    crate::refresh_ui_from_notification(state);
}
