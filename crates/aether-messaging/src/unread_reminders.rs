//! Unread-chat reminder timers ("remind me in 1 hour").
//!
//! Signal / Telegram behaviour: long-press a chat, pick a
//! delay, and the chat is marked unread; when the timer
//! fires the user gets a reminder notification for that
//! chat — unless they read it first, which cancels the
//! reminder. One reminder per conversation; picking a new
//! delay replaces the old one.
//!
//! The book syncs between own linked devices (canonical
//! conversation keys, same as read state / chat
//! organisation), so a reminder set on the phone is
//! visible — and cancellable by reading — on the tablet.
//! Entries merge per conversation last-writer-wins with
//! explicit cancel tombstones, so a stale snapshot can
//! never resurrect a reminder the user already read past
//! or cancelled. Firing itself is device-local (each
//! device that holds the entry notifies once); the entry
//! stays in the book until a read or cancel tombstones
//! it, so one device firing never silences a sibling
//! that was offline at the due time.

use serde::{Deserialize, Serialize};

use crate::chat_organization::valid_conversation_key;

/// Reminder delay presets offered in the chat sheet, in
/// minutes: 15 minutes, 1 hour, 3 hours, tomorrow
/// (24 hours). The book itself accepts any positive due
/// time; presets are a UI choice, not a wire cap.
pub const REMINDER_PRESET_MINUTES: [u64; 4] = [15, 60, 180, 24 * 60];

/// One conversation's reminder timer.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnreadReminder {
    /// Canonical conversation key (`direct:<peer>`,
    /// `group:<id>`, `channel:<id>`, `saved:self`).
    pub key: String,
    /// When the reminder fires (Unix millis). Zero on a
    /// cancel tombstone.
    #[serde(default)]
    pub due_millis: u64,
    /// Cancel tombstone: the reminder was read past or
    /// cancelled. Kept so stale snapshots cannot
    /// resurrect it.
    #[serde(default)]
    pub cancelled: bool,
    /// When this state was recorded (Unix millis); newer
    /// wins.
    #[serde(default)]
    pub updated_millis: u64,
}

impl UnreadReminder {
    /// Deterministic winner order: newer stamp, then a
    /// cancel over a live timer, then the later due time
    /// — same-millisecond conflicts converge identically
    /// on every device.
    fn rank(&self) -> (u64, bool, u64) {
        (self.updated_millis, self.cancelled, self.due_millis)
    }

    /// Whether this entry should fire at `now_millis`.
    #[must_use]
    pub fn is_due(&self, now_millis: u64) -> bool {
        !self.cancelled && self.due_millis > 0 && self.due_millis <= now_millis
    }
}

/// Every conversation's reminder timer, tombstones
/// included.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnreadReminderBook {
    /// Entries, live timers and cancel tombstones alike.
    #[serde(default)]
    pub entries: Vec<UnreadReminder>,
}

impl UnreadReminderBook {
    /// Exact-shape validation of a received book: every
    /// key well-formed, no duplicates, live timers carry
    /// a real due time. A book that fails is refused
    /// whole.
    #[must_use]
    pub fn validate(&self) -> bool {
        let mut keys: Vec<&str> = Vec::new();
        for entry in &self.entries {
            if !valid_conversation_key(&entry.key) || keys.contains(&entry.key.as_str()) {
                return false;
            }
            if !entry.cancelled && entry.due_millis == 0 {
                return false;
            }
            keys.push(&entry.key);
        }
        true
    }

    /// The entry for one canonical key, if recorded.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&UnreadReminder> {
        self.entries.iter().find(|entry| entry.key == key)
    }

    /// The live (not cancelled) reminder for one key.
    #[must_use]
    pub fn live(&self, key: &str) -> Option<&UnreadReminder> {
        self.get(key).filter(|entry| !entry.cancelled)
    }

    /// Record one entry if it wins over the stored one.
    /// Returns whether the book changed.
    pub fn upsert(&mut self, entry: UnreadReminder) -> bool {
        if let Some(existing) = self.entries.iter_mut().find(|e| e.key == entry.key) {
            if entry.rank() > existing.rank() {
                *existing = entry;
                return true;
            }
            return false;
        }
        self.entries.push(entry);
        true
    }

    /// Merge a sibling snapshot per entry. Returns
    /// whether anything changed; merging the same book
    /// twice is a no-op, and a stale snapshot never
    /// resurrects a cancelled reminder.
    pub fn merge(&mut self, remote: &UnreadReminderBook) -> bool {
        let mut changed = false;
        for entry in &remote.entries {
            changed |= self.upsert(entry.clone());
        }
        changed
    }

    /// Live reminders due at `now_millis`, earliest first.
    #[must_use]
    pub fn due(&self, now_millis: u64) -> Vec<&UnreadReminder> {
        let mut due: Vec<&UnreadReminder> = self
            .entries
            .iter()
            .filter(|entry| entry.is_due(now_millis))
            .collect();
        due.sort_by_key(|entry| entry.due_millis);
        due
    }
}

/// Due time for a preset chosen at `now_millis`.
/// Unknown preset minutes still compute (the UI only
/// offers [`REMINDER_PRESET_MINUTES`], but the book is
/// not capped to them).
#[must_use]
pub fn due_for_preset(now_millis: u64, minutes: u64) -> u64 {
    now_millis.saturating_add(minutes.saturating_mul(60_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live(key: &str, due: u64, updated: u64) -> UnreadReminder {
        UnreadReminder {
            key: key.to_string(),
            due_millis: due,
            cancelled: false,
            updated_millis: updated,
        }
    }

    fn cancelled(key: &str, updated: u64) -> UnreadReminder {
        UnreadReminder {
            key: key.to_string(),
            due_millis: 0,
            cancelled: true,
            updated_millis: updated,
        }
    }

    #[test]
    fn cancel_tombstone_beats_stale_live_snapshot() {
        let mut book = UnreadReminderBook::default();
        assert!(book.upsert(live("direct:peer", 10_000, 100)));
        // Read past it on a sibling: cancel lands.
        assert!(book.upsert(cancelled("direct:peer", 200)));
        assert!(book.live("direct:peer").is_none());
        // The pre-cancel snapshot arriving late must not
        // resurrect the reminder.
        let mut stale = UnreadReminderBook::default();
        stale.upsert(live("direct:peer", 10_000, 100));
        assert!(!book.merge(&stale));
        assert!(book.live("direct:peer").is_none());
        // A fresh reminder after the cancel works again.
        assert!(book.upsert(live("direct:peer", 20_000, 300)));
        assert_eq!(book.live("direct:peer").unwrap().due_millis, 20_000);
    }

    #[test]
    fn merge_is_idempotent_and_convergent() {
        let mut a = UnreadReminderBook::default();
        a.upsert(live("group:g1", 5_000, 10));
        a.upsert(live("direct:peer", 6_000, 10));
        let mut b = UnreadReminderBook::default();
        // Same-millisecond cancel vs live: cancel wins on
        // both sides regardless of merge order.
        b.upsert(cancelled("group:g1", 10));
        b.upsert(live("channel:c1", 7_000, 10));
        let mut c = a.clone();
        c.merge(&b);
        b.merge(&a);
        // Convergent per entry (insertion order may differ).
        for key in ["group:g1", "direct:peer", "channel:c1"] {
            assert_eq!(b.get(key), c.get(key), "{key}");
        }
        assert!(b.live("group:g1").is_none());
        assert!(b.live("direct:peer").is_some());
        assert!(b.live("channel:c1").is_some());
        assert!(!b.merge(&c), "re-merge is a no-op");
    }

    #[test]
    fn due_lists_only_live_expired_timers_earliest_first() {
        let mut book = UnreadReminderBook::default();
        book.upsert(live("direct:a", 3_000, 1));
        book.upsert(live("direct:b", 1_000, 1));
        book.upsert(live("direct:c", 9_000, 1));
        book.upsert(cancelled("direct:d", 1));
        let due = book.due(5_000);
        let keys: Vec<&str> = due.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys, ["direct:b", "direct:a"]);
        assert_eq!(book.due(999), [] as [&UnreadReminder; 0]);
    }

    #[test]
    fn validate_refuses_bad_keys_duplicates_and_zero_due() {
        let mut book = UnreadReminderBook::default();
        book.entries.push(live("direct:peer", 1_000, 1));
        assert!(book.validate());
        book.entries.push(live("direct:peer", 2_000, 2));
        assert!(!book.validate(), "duplicate key");
        book.entries.pop();
        book.entries.push(live("bogus", 1_000, 1));
        assert!(!book.validate(), "malformed key");
        book.entries.pop();
        book.entries.push(live("group:g1", 0, 1));
        assert!(!book.validate(), "live timer with no due time");
        book.entries.pop();
        book.entries.push(cancelled("group:g1", 1));
        assert!(book.validate(), "tombstone may carry zero due");
    }

    #[test]
    fn presets_compute_due_times() {
        assert_eq!(due_for_preset(1_000, 15), 901_000);
        assert_eq!(due_for_preset(0, 60), 3_600_000);
        assert_eq!(REMINDER_PRESET_MINUTES, [15, 60, 180, 1_440]);
    }
}
