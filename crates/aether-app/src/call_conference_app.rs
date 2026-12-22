//! slice6: pending in-call message replay across subcall
//! legs, plus the conference (escalation / detach /
//! moderation UI) state the call screen reads.
//!
//! A text sent while a call is live but not yet delivered
//! (queued locally / pending group delivery) must not stay
//! tied to the subcall leg or device that happened to be
//! current when it was typed: when the fork winner changes,
//! a leg reconnects, the call escalates 1:1 -> group or
//! detaches back, the pending message replays toward the
//! *current* joined device / roster identity. This book is
//! the index of those messages (id + conversation +
//! recipient identity — never a body copy; the stored
//! message record stays authoritative and receivers dedupe
//! by message id, so a replay can never double-deliver).
//! Replay itself rides the existing queued-mail flush
//! (`ForceRetryQueued` / pending group delivery retry);
//! this book decides *when* a leg change makes a replay due
//! and bounds the set (dedupe, order, expiry, cap).

use std::collections::VecDeque;

use uuid::Uuid;

/// How long an in-call pending message stays replayable
/// across leg changes (matches the online retry window
/// spirit: after this the normal queued-mail machinery
/// alone owns it, and the book forgets it).
pub const IN_CALL_REPLAY_WINDOW_MILLIS: u64 = 15 * 60 * 1_000;

/// Bound on tracked in-call pending messages.
pub const MAX_PENDING_IN_CALL: usize = 128;

/// One pending in-call message awaiting a leg to replay on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingInCallMessage {
    /// Stored message id (dedupe key everywhere).
    pub message_id: Uuid,
    /// Conversation the queued flush replays.
    pub conversation_id: Uuid,
    /// Recipient identity (not device): the replay target
    /// device is resolved at replay time, so a fork-winner
    /// change retargets it automatically.
    pub recipient_identity: String,
    /// Call the message was sent during (1:1 or group id).
    pub call_id: Uuid,
    /// Unix millis it queued.
    pub queued_millis: u64,
    /// Leg-change replays issued for it so far.
    pub replays: u32,
}

/// Bounded, ordered, deduplicated pending book.
#[derive(Default)]
pub struct PendingInCallBook {
    entries: VecDeque<PendingInCallMessage>,
}

impl PendingInCallBook {
    /// Track one queued in-call message. Returns whether
    /// it was newly tracked.
    /// slice6-falsify-fix: the dedupe key is
    /// `(message_id, recipient_identity)` — one group
    /// message queues one pending copy per member, and
    /// keying by message id alone tracked only the first
    /// member, so leg-change replay never fired for the
    /// rest.
    pub fn track(&mut self, entry: PendingInCallMessage) -> bool {
        if self.entries.iter().any(|e| {
            e.message_id == entry.message_id && e.recipient_identity == entry.recipient_identity
        }) {
            return false;
        }
        if self.entries.len() >= MAX_PENDING_IN_CALL {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
        true
    }

    /// Drop expired entries; returns how many expired.
    pub fn expire(&mut self, now_millis: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|e| now_millis.saturating_sub(e.queued_millis) < IN_CALL_REPLAY_WINDOW_MILLIS);
        before - self.entries.len()
    }

    /// Conversations with pending in-call messages for
    /// `recipient_identity` (or all recipients when `None`),
    /// in queue order, deduplicated: the replay set for a
    /// leg change affecting that identity.
    /// slice6-falsify-fix: this only *selects* the set;
    /// replay counts are marked by
    /// [`Self::note_replay_enqueued`] after the caller
    /// actually enqueued the flush, so a full/closed
    /// node channel never inflates the count for a
    /// replay that never happened.
    pub fn replay_conversations(
        &mut self,
        recipient_identity: Option<&str>,
        now_millis: u64,
    ) -> Vec<Uuid> {
        self.expire(now_millis);
        let mut conversations: Vec<Uuid> = Vec::new();
        for entry in &self.entries {
            if recipient_identity.is_some_and(|id| id != entry.recipient_identity) {
                continue;
            }
            if !conversations.contains(&entry.conversation_id) {
                conversations.push(entry.conversation_id);
            }
        }
        conversations
    }

    // slice6-falsify-fix: count a replay only once its
    /// flush was successfully enqueued. Returns how many
    /// entries were marked.
    pub fn note_replay_enqueued(
        &mut self,
        conversation_id: Uuid,
        recipient_identity: Option<&str>,
    ) -> usize {
        let mut marked = 0;
        for entry in &mut self.entries {
            if entry.conversation_id != conversation_id
                || recipient_identity.is_some_and(|id| id != entry.recipient_identity)
            {
                continue;
            }
            entry.replays = entry.replays.saturating_add(1);
            marked += 1;
        }
        marked
    }

    /// Forget messages of a call that ended (the normal
    /// queued machinery keeps owning delivery; only the
    /// in-call leg-change replay stops).
    pub fn forget_call(&mut self, call_id: Uuid) {
        self.entries.retain(|e| e.call_id != call_id);
    }

    /// Forget one delivered message copy.
    /// slice6-falsify-fix: keyed by
    /// `(message_id, recipient_identity)` like `track`:
    /// delivery to one group member must not forget the
    /// still-pending copies for the other members.
    pub fn forget_message(&mut self, message_id: Uuid, recipient_identity: &str) {
        self.entries.retain(|e| {
            !(e.message_id == message_id && e.recipient_identity == recipient_identity)
        });
    }

    // slice6-falsify-fix: forget entries whose call is
    /// no longer live. Every call-end path (hangup,
    /// transport death, kicked/host-ended group, rekey
    /// escalation) funnels here at replay time, so a
    /// dead call's entries can never replay later even
    /// when that end path did not forget explicitly.
    /// Returns how many were forgotten.
    pub fn forget_except(&mut self, live_call_ids: &[Uuid]) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| live_call_ids.contains(&e.call_id));
        before - self.entries.len()
    }

    /// Tracked count (diagnostics/tests).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        message: u128,
        conversation: u128,
        recipient: &str,
        queued: u64,
    ) -> PendingInCallMessage {
        PendingInCallMessage {
            message_id: Uuid::from_u128(message),
            conversation_id: Uuid::from_u128(conversation),
            recipient_identity: recipient.to_string(),
            call_id: Uuid::from_u128(99),
            queued_millis: queued,
            replays: 0,
        }
    }

    #[test]
    fn slice6_pending_replay_dedupes_orders_and_expires() {
        let mut book = PendingInCallBook::default();
        assert!(book.track(entry(1, 10, "alice", 1_000)));
        assert!(book.track(entry(2, 10, "alice", 1_100)));
        assert!(book.track(entry(3, 11, "bob", 1_200)));
        // Same message id again: coalesced, order kept.
        assert!(!book.track(entry(1, 10, "alice", 1_300)));
        assert_eq!(book.len(), 3);
        // slice6-falsify-fix: same message id for another
        // recipient is a separate pending copy.
        assert!(book.track(entry(1, 10, "carol", 1_350)));
        assert_eq!(book.len(), 4);
        assert_eq!(
            book.replay_conversations(Some("carol"), 2_000),
            vec![Uuid::from_u128(10)]
        );
        // Leg change for alice replays only her conversation.
        assert_eq!(
            book.replay_conversations(Some("alice"), 2_000),
            vec![Uuid::from_u128(10)]
        );
        // Escalation/detach replays everyone, in order.
        assert_eq!(
            book.replay_conversations(None, 2_000),
            vec![Uuid::from_u128(10), Uuid::from_u128(11)]
        );
        // Expiry drops the whole window.
        assert_eq!(
            // slice6-falsify-fix: past the newest entry.
            book.replay_conversations(None, 1_350 + IN_CALL_REPLAY_WINDOW_MILLIS),
            Vec::<Uuid>::new()
        );
        assert!(book.is_empty());
        // Call end forgets only that call's entries.
        assert!(book.track(entry(4, 10, "alice", 5_000)));
        book.forget_call(Uuid::from_u128(99));
        assert!(book.is_empty());
        // slice6: delivered message is forgotten singly;
        // siblings for the same conversation still replay.
        assert!(book.track(entry(5, 10, "alice", 6_000)));
        assert!(book.track(entry(6, 10, "alice", 6_100)));
        // slice6-falsify-fix: forgetting alice's copy
        // leaves bob's copy of the same message tracked.
        assert!(book.track(entry(5, 10, "bob", 6_050)));
        book.forget_message(Uuid::from_u128(5), "alice");
        assert_eq!(book.len(), 2);
        book.forget_message(Uuid::from_u128(5), "bob");
        assert_eq!(book.len(), 1);
        assert_eq!(
            book.replay_conversations(Some("alice"), 7_000),
            vec![Uuid::from_u128(10)]
        );
        // slice6-falsify-fix: selecting a replay set does
        // not count it; only a successful enqueue does.
        assert_eq!(book.entries[0].replays, 0);
        assert_eq!(
            book.note_replay_enqueued(Uuid::from_u128(10), Some("alice")),
            1
        );
        assert_eq!(book.entries[0].replays, 1);
        // slice6-falsify-fix: entries of a call that is no
        // longer live are forgotten at replay time.
        assert_eq!(book.forget_except(&[]), 1);
        assert!(book.is_empty());
    }
}
