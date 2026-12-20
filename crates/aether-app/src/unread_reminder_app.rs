//! Unread-chat reminder timers — app wiring over
//! `aether_messaging::unread_reminders`.
//!
//! Long-press a chat, pick 15 minutes / 1 hour / 3 hours
//! / tomorrow: the chat is marked unread (badge syncs to
//! own devices like any mark-as-unread) and a timer is
//! recorded in the encrypted store. When it fires, a
//! dedicated Reminder notification posts for that chat —
//! its own Android channel, never merged into the chat's
//! message notification. Reading the chat first (here or
//! on a sibling, via read-state sync) cancels the timer;
//! so does the sheet's cancel row.
//!
//! The book syncs between own linked devices, so the
//! timer is visible and read-cancellable everywhere.
//! Firing is device-local: each device holding the entry
//! notifies once (a local fired-marker stops repeats),
//! and the entry stays live until a read or cancel
//! tombstones it, so one device firing never silences a
//! sibling that was offline at the due time.
//!
//! An explicit reminder is not silenced by a per-chat
//! mute or a notification profile — the user asked for
//! this one by name. It does respect the global
//! notifications toggle (firing waits, catch-up style,
//! until notifications are back on) and a blocked peer
//! (timer dropped, no notification). The body is a
//! generic line, never message content, and there are
//! no shade actions, so the screen lock is never
//! bypassed; tapping opens the chat (or the PIN pad).
//!
//! Honest limit: there is no OS alarm here. The timer
//! fires from the node housekeeping tick while the app
//! process lives, and overdue timers catch up on the
//! next launch — a reminder set for 1 hour with the app
//! killed for 3 hours notifies on reopen, not at the
//! due minute.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use aether_messaging::unread_reminders::{
    REMINDER_PRESET_MINUTES, UnreadReminder, UnreadReminderBook, due_for_preset,
};
use aether_push::{NotificationKind, NotificationLabels, NotificationRequest};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{AppState, now_millis, tr};

const APP_STATE_BOOK: &str = "unread_reminders";
const APP_STATE_FIRED: &str = "unread_reminder_fired";
/// A sibling clock further than this into the future is
/// refused per entry, so a wrong-clock device cannot
/// poison last-writer-wins forever.
const MAX_FUTURE_SKEW_MILLIS: u64 = 24 * 60 * 60 * 1_000;
/// Housekeeping runs far more often than a reminder
/// needs; one check per this interval is plenty (the
/// shortest preset is 15 minutes).
const TICK_INTERVAL_MILLIS: u64 = 10_000;

static BOOK_LOCK: Mutex<()> = Mutex::new(());
static LAST_TICK_MILLIS: AtomicU64 = AtomicU64::new(0);

fn lock_book() -> MutexGuard<'static, ()> {
    BOOK_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn load_book(state: &AppState) -> UnreadReminderBook {
    state
        .store
        .get_app_state(APP_STATE_BOOK)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_book(state: &AppState, book: &UnreadReminderBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_BOOK, book) {
        warn!("unread reminder: could not persist book: {e}");
    }
}

/// Local fired markers, `"key\ndue_millis"` per entry
/// this device already notified for. Device-local on
/// purpose: firing here must not silence a sibling.
fn load_fired(state: &AppState) -> Vec<String> {
    state
        .store
        .get_app_state(APP_STATE_FIRED)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_fired(state: &AppState, fired: &[String]) {
    if let Err(e) = state.store.put_app_state(APP_STATE_FIRED, &fired) {
        warn!("unread reminder: could not persist fired markers: {e}");
    }
}

fn fired_marker(entry: &UnreadReminder) -> String {
    format!("{}\n{}", entry.key, entry.due_millis)
}

fn next_stamp(previous: Option<&UnreadReminder>) -> u64 {
    let now = now_millis();
    previous.map_or(now, |entry| now.max(entry.updated_millis.saturating_add(1)))
}

/// Set (or replace) the reminder for one conversation
/// from a sheet preset. Marks the chat unread first —
/// a reminder for a read chat the user then forgets is
/// the whole point — then records and syncs the timer.
pub(crate) fn set_reminder(state: &Arc<AppState>, conversation_id: Uuid, minutes: u64) {
    if !REMINDER_PRESET_MINUTES.contains(&minutes) {
        warn!("unread reminder: unknown preset {minutes}m refused");
        return;
    }
    let Some(record) = crate::conversation_record(state, conversation_id) else {
        return;
    };
    if record.unread_count == 0 {
        crate::read_state_app::mark_unread(state, conversation_id);
    }
    let key = crate::chat_organization_app::key_for(state, &record);
    let book = {
        let _guard = lock_book();
        let mut book = load_book(state);
        let previous = book.get(&key).cloned();
        let entry = UnreadReminder {
            key: key.clone(),
            due_millis: due_for_preset(now_millis(), minutes),
            cancelled: false,
            updated_millis: next_stamp(previous.as_ref()),
        };
        book.upsert(entry);
        save_book(state, &book);
        // A replaced timer may fire again at its new due
        // time even if the old one already fired here.
        let mut fired = load_fired(state);
        fired.retain(|marker| !marker.starts_with(&format!("{key}\n")));
        save_fired(state, &fired);
        book
    };
    info!("unread reminder set for {conversation_id} in {minutes}m");
    crate::linked_devices_app::sync_unread_reminders_to_own_devices(state, &book);
}

/// Cancel the live reminder for one canonical key, if
/// any, and sync the tombstone. No live entry = no
/// tombstone: reading an ordinary chat must not grow
/// the book or fan out a sync frame.
fn cancel_key(state: &Arc<AppState>, key: &str) {
    let book = {
        let _guard = lock_book();
        let mut book = load_book(state);
        let Some(previous) = book.live(key).cloned() else {
            return;
        };
        let entry = UnreadReminder {
            key: key.to_string(),
            due_millis: 0,
            cancelled: true,
            updated_millis: next_stamp(Some(&previous)),
        };
        if !book.upsert(entry) {
            return;
        }
        save_book(state, &book);
        let mut fired = load_fired(state);
        fired.retain(|marker| !marker.starts_with(&format!("{key}\n")));
        save_fired(state, &fired);
        book
    };
    crate::linked_devices_app::sync_unread_reminders_to_own_devices(state, &book);
}

/// Sheet cancel row.
pub(crate) fn cancel_reminder(state: &Arc<AppState>, conversation_id: Uuid) {
    let Some(record) = crate::conversation_record(state, conversation_id) else {
        return;
    };
    let key = crate::chat_organization_app::key_for(state, &record);
    cancel_key(state, &key);
}

/// The chat was read here (opened / mark-as-read /
/// shade action): its reminder is settled.
pub(crate) fn note_local_read(state: &Arc<AppState>, conversation_id: Uuid) {
    cancel_reminder(state, conversation_id);
}

/// A sibling read it (read-state sync landed a zero
/// badge for this key): settle the timer here too.
pub(crate) fn note_synced_read(state: &Arc<AppState>, key: &str) {
    cancel_key(state, key);
}

/// Snapshot for a newly linked device.
pub(crate) fn snapshot_for_link(state: &AppState) -> UnreadReminderBook {
    load_book(state)
}

/// Merge a sibling snapshot. Own-device trust is
/// checked by the caller; shape and future-clock sanity
/// are checked here. Never echoes.
pub(crate) fn apply_synced(state: &Arc<AppState>, remote: &UnreadReminderBook) -> bool {
    if !remote.validate() {
        warn!("unread reminder: malformed book refused");
        return false;
    }
    let horizon = now_millis().saturating_add(MAX_FUTURE_SKEW_MILLIS);
    let remote = UnreadReminderBook {
        entries: remote
            .entries
            .iter()
            .filter(|entry| entry.updated_millis <= horizon)
            .cloned()
            .collect(),
    };
    let _guard = lock_book();
    let mut book = load_book(state);
    let changed = book.merge(&remote);
    if changed {
        save_book(state, &book);
        // Markers for entries that no longer exist live
        // (cancelled, or replaced with a new due time)
        // are dead weight; a replaced timer must be able
        // to fire here at its new due time.
        let live_markers: Vec<String> = book
            .entries
            .iter()
            .filter(|entry| !entry.cancelled)
            .map(fired_marker)
            .collect();
        let mut fired = load_fired(state);
        fired.retain(|marker| live_markers.contains(marker));
        save_fired(state, &fired);
    }
    changed
}

/// Remaining-time label for one live entry, EN/BN, in
/// the mute label's shape. Empty when not live.
fn entry_label(state: &AppState, entry: Option<&UnreadReminder>) -> String {
    let Some(entry) = entry.filter(|entry| !entry.cancelled) else {
        return String::new();
    };
    let now = now_millis();
    if entry.due_millis <= now {
        return tr(state, "Reminder due", "মনে করানোর সময় হয়েছে").to_string();
    }
    let remaining = entry.due_millis - now;
    let (amount, ascii_suffix, bengali_word) = if remaining < 3_600_000 {
        (remaining.div_ceil(60_000), "m", "মিনিট")
    } else if remaining < 86_400_000 {
        (remaining.div_ceil(3_600_000), "h", "ঘণ্টা")
    } else {
        (remaining.div_ceil(86_400_000), "d", "দিন")
    };
    if tr(state, "en", "bn") == "bn" {
        format!("আরও {amount} {bengali_word} পরে মনে করিয়ে দেবে")
    } else {
        format!("Reminder in {amount}{ascii_suffix}")
    }
}

/// Labels for every live reminder, keyed canonically —
/// one book load for a whole chat-list refresh.
pub(crate) fn labels_snapshot(state: &AppState) -> HashMap<String, String> {
    let book = load_book(state);
    book.entries
        .iter()
        .filter(|entry| !entry.cancelled)
        .map(|entry| (entry.key.clone(), entry_label(state, Some(entry))))
        .collect()
}

/// Label for one conversation's row / sheet.
pub(crate) fn label(state: &AppState, conversation_id: Uuid) -> String {
    let Some(record) = crate::conversation_record(state, conversation_id) else {
        return String::new();
    };
    let key = crate::chat_organization_app::key_for(state, &record);
    let book = load_book(state);
    entry_label(state, book.live(&key))
}

fn notifications_enabled(state: &AppState) -> bool {
    state
        .extra_settings
        .lock()
        .map_or(true, |guard| guard.notifications)
}

/// Fire every due reminder once on this device. Called
/// from the node housekeeping tick; throttled inside.
/// Returns whether any timer settled (fired or dropped),
/// so the caller can repaint the chat list labels.
pub(crate) fn tick(state: &Arc<AppState>) -> bool {
    let now = now_millis();
    let last = LAST_TICK_MILLIS.load(Ordering::Relaxed);
    if now.saturating_sub(last) < TICK_INTERVAL_MILLIS {
        return false;
    }
    LAST_TICK_MILLIS.store(now, Ordering::Relaxed);

    let due: Vec<UnreadReminder> = {
        let _guard = lock_book();
        load_book(state).due(now).into_iter().cloned().collect()
    };
    if due.is_empty() {
        return false;
    }
    let conversations = state.store.list_conversations().unwrap_or_default();
    let mut settled = false;
    for entry in due {
        let Some(id) = crate::chat_organization_app::resolve_key(state, &entry.key, &conversations)
        else {
            // Chat not on this device (yet): keep the
            // timer; it fires when the row lands, or a
            // sibling read tombstones it first.
            continue;
        };
        let Ok(conversation_id) = Uuid::parse_str(&id) else {
            continue;
        };
        let Some(record) = conversations.iter().find(|r| r.id == id) else {
            continue;
        };
        // Read already (badge clear) or looking at it
        // right now: settled without a notification.
        let open = crate::android::app_in_foreground()
            && state
                .current_conversation
                .lock()
                .ok()
                .and_then(|guard| *guard)
                .is_some_and(|open| open == conversation_id);
        if record.unread_count == 0 || open {
            cancel_key(state, &entry.key);
            settled = true;
            continue;
        }
        // Blocked since the timer was set: drop it.
        let peer = record
            .members
            .iter()
            .find(|member| *member != &state.local_peer_id);
        if record.kind == "direct" && peer.is_some_and(|peer| crate::is_blocked(state, peer)) {
            cancel_key(state, &entry.key);
            settled = true;
            continue;
        }
        // Global notifications off: wait (catch-up when
        // they come back on), do not burn the reminder.
        if !notifications_enabled(state) {
            continue;
        }
        let marker = fired_marker(&entry);
        {
            let _guard = lock_book();
            let mut fired = load_fired(state);
            if fired.contains(&marker) {
                continue;
            }
            fired.push(marker);
            save_fired(state, &fired);
        }
        let is_group = matches!(record.kind.as_str(), "group" | "channel");
        state.push.notify_request(NotificationRequest {
            kind: NotificationKind::Reminder,
            title: record.title.clone(),
            body: tr(state, "Reminder: unread chat", "মনে করিয়ে দিচ্ছি: অপঠিত চ্যাট").to_string(),
            conversation_id: id,
            peer_id: String::new(),
            sender_name: record.title.clone(),
            is_group,
            unread_count: record.unread_count.max(1),
            allow_reply: false,
            silent_update: false,
            labels: NotificationLabels {
                reply: tr(state, "Reply", "উত্তর দিন").to_string(),
                reply_hint: tr(state, "Reply…", "উত্তর লিখুন…").to_string(),
                mark_read: tr(state, "Mark as read", "পঠিত হিসেবে চিহ্নিত করুন").to_string(),
                summary: tr(state, "Reminders", "মনে করানো").to_string(),
                ..Default::default()
            },
        });
        info!("unread reminder fired for {conversation_id}");
        settled = true;
    }
    settled
}
