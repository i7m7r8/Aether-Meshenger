//! Read / unread state sync between own linked devices.
//!
//! The old `SyncRead` frame named a conversation by its
//! local UUID and the receiver ignored its read-up-to time,
//! clearing the whole badge. Direct-chat UUIDs are minted
//! per device, so that frame usually named nothing on a
//! sibling; and when it did resolve (group/channel), it
//! also cleared messages that arrived after the read.
//!
//! This book fixes both: conversations are named by the
//! canonical key shared with chat organisation
//! (`direct:<peer-identity>`, `group:<id>`,
//! `channel:<id>`, `saved:self`), each entry carries a
//! read watermark (newest message actually read, by id and
//! send time) plus a manual-unread flag (Signal's
//! mark-as-unread), and entries merge per conversation
//! last-writer-wins. The receiver recomputes the badge
//! from its own message rows after the watermark, so a
//! message that arrived after the sibling read stays
//! unread, and a newly linked device inherits both read
//! and unread state from the link-approval snapshot.

use serde::{Deserialize, Serialize};

use crate::chat_organization::valid_conversation_key;

/// One conversation's synced read state.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncedReadState {
    /// Canonical conversation key (see module docs).
    pub key: String,
    /// Send time (Unix millis) of the newest message read
    /// when this state was recorded; 0 = nothing read.
    #[serde(default)]
    pub read_up_to_millis: u64,
    /// Id of that newest read message, when known. The id
    /// is the precise watermark; the time is the fallback
    /// for a device that has not received that message yet.
    #[serde(default)]
    pub read_message_id: Option<String>,
    /// Signal-style mark-as-unread: badge shows at least
    /// one unread even though everything is read. Cleared
    /// by the next real read of the conversation.
    #[serde(default)]
    pub manual_unread: bool,
    /// When this state was recorded (Unix millis); newer
    /// wins. Zero is a pre-sync baseline reconstructed from
    /// the local badge at link time.
    #[serde(default)]
    pub updated_millis: u64,
}

impl SyncedReadState {
    /// Deterministic winner order: newer stamp, then the
    /// further-read watermark, then manual-unread, then
    /// message id — so two devices that recorded in the
    /// same millisecond still converge identically.
    fn rank(&self) -> (u64, u64, bool, Option<&str>) {
        (
            self.updated_millis,
            self.read_up_to_millis,
            self.manual_unread,
            self.read_message_id.as_deref(),
        )
    }
}

/// Every conversation's synced read state.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReadStateBook {
    /// Entries, including manual-unread and baseline rows.
    #[serde(default)]
    pub entries: Vec<SyncedReadState>,
}

impl ReadStateBook {
    /// Exact-shape validation of a received book: every
    /// key well-formed, no duplicates, message ids sane.
    /// A book that fails is refused whole.
    #[must_use]
    pub fn validate(&self) -> bool {
        let mut keys: Vec<&str> = Vec::new();
        for entry in &self.entries {
            if !valid_conversation_key(&entry.key) || keys.contains(&entry.key.as_str()) {
                return false;
            }
            if let Some(id) = &entry.read_message_id
                && (id.is_empty() || id.len() > 512 || id.chars().any(char::is_control))
            {
                return false;
            }
            keys.push(&entry.key);
        }
        true
    }

    /// The entry for one canonical key, if recorded.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&SyncedReadState> {
        self.entries.iter().find(|entry| entry.key == key)
    }

    /// Record one entry if it wins over the stored one.
    /// Returns whether the book changed.
    pub fn upsert(&mut self, entry: SyncedReadState) -> bool {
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

    /// Merge a sibling snapshot per entry. Returns whether
    /// anything changed; merging the same book twice is a
    /// no-op, and a stale snapshot never resurrects an
    /// older read state over a newer one.
    pub fn merge(&mut self, remote: &ReadStateBook) -> bool {
        let mut changed = false;
        for entry in &remote.entries {
            changed |= self.upsert(entry.clone());
        }
        changed
    }
}

/// Badge count a synced entry implies for one device's
/// local rows. `incoming` is `(sent_millis, message_id)`
/// for every non-own, non-system message in the
/// conversation, any order. Messages after the watermark
/// count; the watermark message itself and everything
/// before it do not. Manual-unread floors the badge at
/// one without inventing a count above the real one.
#[must_use]
pub fn unread_after(entry: &SyncedReadState, incoming: &[(u64, &str)]) -> u32 {
    let mut sorted: Vec<(u64, &str)> = incoming.to_vec();
    sorted.sort_unstable();
    let after = match &entry.read_message_id {
        Some(id) => sorted
            .iter()
            .position(|(_, message_id)| message_id == id)
            .map_or_else(
                // Watermark message not here yet: fall back
                // to its send time.
                || {
                    sorted
                        .iter()
                        .filter(|(sent, _)| *sent > entry.read_up_to_millis)
                        .count()
                },
                |index| sorted.len() - index - 1,
            ),
        None => sorted
            .iter()
            .filter(|(sent, _)| *sent > entry.read_up_to_millis)
            .count(),
    };
    let count = u32::try_from(after).unwrap_or(u32::MAX);
    if entry.manual_unread {
        count.max(1)
    } else {
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(key: &str, up_to: u64, manual: bool, updated: u64) -> SyncedReadState {
        SyncedReadState {
            key: key.to_string(),
            read_up_to_millis: up_to,
            read_message_id: None,
            manual_unread: manual,
            updated_millis: updated,
        }
    }

    #[test]
    fn merge_is_lww_idempotent_and_convergent() {
        let mut a = ReadStateBook::default();
        assert!(a.upsert(entry("direct:peer", 100, false, 10)));
        // Stale snapshot cannot rewind the watermark.
        assert!(!a.upsert(entry("direct:peer", 50, true, 9)));
        assert_eq!(a.get("direct:peer").unwrap().read_up_to_millis, 100);
        // Same-millisecond conflict resolves identically on
        // both sides regardless of merge order.
        let mut b = ReadStateBook::default();
        b.upsert(entry("direct:peer", 100, true, 10));
        let mut c = a.clone();
        c.merge(&b);
        b.merge(&a);
        assert_eq!(b, c);
        assert!(b.get("direct:peer").unwrap().manual_unread);
        // Re-merge is a no-op.
        assert!(!b.merge(&c));
    }

    #[test]
    fn validate_refuses_bad_keys_duplicates_and_ids() {
        let mut book = ReadStateBook::default();
        book.entries.push(entry("direct:peer", 1, false, 1));
        assert!(book.validate());
        book.entries.push(entry("direct:peer", 2, false, 2));
        assert!(!book.validate(), "duplicate key");
        book.entries.pop();
        book.entries.push(entry("bogus", 1, false, 1));
        assert!(!book.validate(), "malformed key");
        book.entries.pop();
        let mut bad = entry("group:g1", 1, false, 1);
        bad.read_message_id = Some("a\nb".to_string());
        book.entries.push(bad);
        assert!(!book.validate(), "control char in message id");
    }

    #[test]
    fn unread_after_keeps_messages_newer_than_the_read() {
        let incoming = [(100, "m1"), (200, "m2"), (300, "m3")];
        // Read up to m2: m3 arrived after the read and
        // must stay unread (the old SyncRead cleared it).
        let mut read = entry("direct:peer", 200, false, 1_000);
        read.read_message_id = Some("m2".to_string());
        assert_eq!(unread_after(&read, &incoming), 1);
        // Watermark message not received yet: time fallback.
        read.read_message_id = Some("missing".to_string());
        assert_eq!(unread_after(&read, &incoming), 1);
        // Everything read, then mark-as-unread floors at 1.
        let mut manual = entry("direct:peer", 300, true, 2_000);
        manual.read_message_id = Some("m3".to_string());
        assert_eq!(unread_after(&manual, &incoming), 1);
        manual.manual_unread = false;
        assert_eq!(unread_after(&manual, &incoming), 0);
        // Nothing read: all incoming count.
        assert_eq!(
            unread_after(&entry("direct:peer", 0, false, 0), &incoming),
            3
        );
    }
}
