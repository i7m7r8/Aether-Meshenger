//! Online retry queue: in-memory only, short-lived.
//!
//! Aether is an online P2P messenger. A message whose live
//! send has not landed yet may retry briefly while both peers
//! and the app are running; after
//! [`ONLINE_RETRY_WINDOW_MILLIS`] it expires and the caller
//! marks it failed. Nothing here is persisted as an offline
//! queue, deposited with a carrier, or delivered when a peer
//! returns later.
//!
//! Storm caps (Extra6): the count bound alone was not a
//! memory bound — every entry carries a full message body,
//! so 1,024 queued long texts (or one conversation flooding
//! the queue) could pin unbounded RAM and evict every other
//! conversation's retries. The queue therefore also bounds
//! retained bytes globally and per conversation, a
//! re-enqueue of the same id cannot extend the retry window,
//! and a future-dated entry (clock rollback) is clamped to
//! now so it still expires instead of living forever.
//! Dropping/evicting here never deletes the message: the
//! persisted queued row stays the caller's record and the
//! store-based flush / mailbox deposit paths still own it;
//! this queue is only the short in-memory retry accelerator.

use std::collections::VecDeque;

use crate::now_millis;
use crate::types::{Message, MessageKind};
use uuid::Uuid;

/// How long an outgoing message may stay in online retry.
pub const ONLINE_RETRY_WINDOW_MILLIS: u64 = 120_000;

/// Most messages held for online retry at once. The queue is
/// in-memory and every entry carries a full message body, so an
/// uncapped queue is an unbounded memory sink for a flush loop
/// or a caller enqueueing in a spin; the oldest entry is
/// evicted past this bound (it is the closest to expiry anyway).
pub const MAX_QUEUED_MESSAGES: usize = 1_024;

/// Most retained body bytes held for online retry at once
/// (see [`retained_bytes`]). A single message larger than
/// this is not queued at all; its persisted row is unaffected.
pub const MAX_QUEUED_BYTES: usize = 16 * 1024 * 1024;

/// Most messages one conversation may hold in the queue: a
/// quarter of the global count bound, so one flooding
/// conversation evicts its own oldest retries instead of
/// every other conversation's.
pub const MAX_QUEUED_PER_CONVERSATION: usize = MAX_QUEUED_MESSAGES / 4;

/// Most retained bytes one conversation may hold: a quarter
/// of the global byte bound, same fairness rule as
/// [`MAX_QUEUED_PER_CONVERSATION`].
pub const MAX_QUEUED_BYTES_PER_CONVERSATION: usize = MAX_QUEUED_BYTES / 4;

/// Approximate retained heap bytes of one queued message:
/// every owned string plus a fixed per-entry / per-reaction
/// overhead, so the byte caps bound real memory, not just
/// body text. Media kinds carry references, not media bytes.
#[must_use]
pub fn retained_bytes(message: &Message) -> usize {
    const ENTRY_OVERHEAD: usize = 256;
    const REACTION_OVERHEAD: usize = 64;
    let kind_bytes = match &message.kind {
        MessageKind::Text { text } => text.len(),
        MessageKind::Image {
            caption,
            media_id,
            mime_type,
        } => caption.as_ref().map_or(0, String::len) + media_id.len() + mime_type.len(),
        MessageKind::Video {
            caption, media_id, ..
        } => caption.as_ref().map_or(0, String::len) + media_id.len(),
        MessageKind::Voice { media_id, .. }
        | MessageKind::VideoNote { media_id, .. }
        | MessageKind::Gif { media_id } => media_id.len(),
        MessageKind::File {
            file_name,
            media_id,
            ..
        } => file_name.len() + media_id.len(),
        MessageKind::Sticker { pack_id, media_id } => {
            pack_id.as_ref().map_or(0, String::len) + media_id.len()
        }
        MessageKind::Unknown => 0,
    };
    let reaction_bytes: usize = message
        .reactions
        .iter()
        .map(|(peer, emoji)| REACTION_OVERHEAD + peer.len() + emoji.len())
        .sum();
    let forwarded_bytes = message
        .forwarded_from
        .as_ref()
        .map_or(0, |f| f.from_peer_id.len() + f.from_name.len());
    ENTRY_OVERHEAD + message.sender_id.len() + kind_bytes + reaction_bytes + forwarded_bytes
}

/// In-memory FIFO of messages awaiting a live send attempt.
#[derive(Debug, Default)]
pub struct OnlineRetryQueue {
    messages: VecDeque<Message>,
}

impl OnlineRetryQueue {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_expired(&mut self, now: u64) {
        self.messages
            .retain(|m| now.saturating_sub(m.sent_millis) <= ONLINE_RETRY_WINDOW_MILLIS);
    }

    /// Evict oldest entries (never `keep_id`) until the
    /// global and `conversation_id` count/byte caps all hold
    /// with room for one more entry of `incoming_bytes` in
    /// that conversation. Same-conversation overflow evicts
    /// that conversation's oldest first; only a global
    /// overflow evicts other conversations' entries.
    fn make_room(
        &mut self,
        conversation_id: Uuid,
        incoming_bytes: usize,
        keep_id: Uuid,
        is_new: bool,
    ) {
        loop {
            let mut total_bytes = 0usize;
            let mut conv_count = 0usize;
            let mut conv_bytes = 0usize;
            for m in &self.messages {
                if m.id == keep_id {
                    continue;
                }
                let bytes = retained_bytes(m);
                total_bytes += bytes;
                if m.conversation_id == conversation_id {
                    conv_count += 1;
                    conv_bytes += bytes;
                }
            }
            // A single message may exceed the per-conversation
            // byte cap (up to the global cap): evicting its own
            // conversation's entries cannot make it fit, so the
            // byte overflow is only actionable when the incoming
            // entry itself fits the per-conversation cap. The
            // count cap still applies either way.
            let conv_overflow = conv_count >= MAX_QUEUED_PER_CONVERSATION
                || (incoming_bytes <= MAX_QUEUED_BYTES_PER_CONVERSATION
                    && conv_bytes + incoming_bytes > MAX_QUEUED_BYTES_PER_CONVERSATION);
            let global_overflow = self.messages.len() + usize::from(is_new) > MAX_QUEUED_MESSAGES
                || total_bytes + incoming_bytes > MAX_QUEUED_BYTES;
            if !conv_overflow && !global_overflow {
                return;
            }
            // Prefer evicting the flooding conversation's own
            // oldest. A single message may exceed the
            // per-conversation byte cap up to the global cap,
            // so a conversation overflow with no same-
            // conversation victim is not actionable — only
            // the global cap may then evict other entries.
            let conv_victim = self
                .messages
                .iter()
                .position(|m| m.conversation_id == conversation_id && m.id != keep_id);
            let victim = if conv_overflow && conv_victim.is_some() {
                conv_victim
            } else if global_overflow {
                self.messages.iter().position(|m| m.id != keep_id)
            } else {
                None
            };
            match victim {
                Some(index) => {
                    self.messages.remove(index);
                }
                None => return,
            }
        }
    }

    /// Queue (or replace, by id) a message for online retry.
    /// Already-expired messages are not queued, nor is a
    /// single message larger than [`MAX_QUEUED_BYTES`].
    /// Replacing an entry keeps the earlier `sent_millis`,
    /// so re-enqueueing in a loop cannot extend the retry
    /// window past [`ONLINE_RETRY_WINDOW_MILLIS`] from the
    /// original send; a future-dated `sent_millis` is
    /// clamped to now for the same reason.
    pub fn enqueue(&mut self, mut message: Message) {
        let now = now_millis();
        self.prune_expired(now);
        if self
            .messages
            .iter()
            .any(|m| m.id == message.id && m.sender_id != message.sender_id)
        {
            return;
        }
        if now.saturating_sub(message.sent_millis) > ONLINE_RETRY_WINDOW_MILLIS {
            self.remove(message.id);
            return;
        }
        message.sent_millis = message.sent_millis.min(now);
        let incoming_bytes = retained_bytes(&message);
        if incoming_bytes > MAX_QUEUED_BYTES {
            // Too large to ever hold: drop any queued copy
            // too, so a grown edit does not leave the stale
            // smaller body retrying in its place.
            self.remove(message.id);
            return;
        }
        if let Some(slot) = self.messages.iter_mut().find(|m| m.id == message.id) {
            message.sent_millis = message.sent_millis.min(slot.sent_millis);
            *slot = message;
            // A replacement may have grown (edit / reactions):
            // re-apply the caps around it, evicting others.
            let (conversation_id, id) = (slot.conversation_id, slot.id);
            self.make_room(conversation_id, incoming_bytes, id, false);
        } else {
            self.make_room(message.conversation_id, incoming_bytes, message.id, true);
            self.messages.push_back(message);
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        let now = now_millis();
        self.messages
            .iter()
            .filter(|m| now.saturating_sub(m.sent_millis) <= ONLINE_RETRY_WINDOW_MILLIS)
            .count()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Retained bytes of the unexpired queued messages.
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        let now = now_millis();
        self.messages
            .iter()
            .filter(|m| now.saturating_sub(m.sent_millis) <= ONLINE_RETRY_WINDOW_MILLIS)
            .map(retained_bytes)
            .sum()
    }

    /// Unexpired queued messages in send order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<Message> {
        self.snapshot_limited(usize::MAX)
    }

    /// Like [`Self::snapshot`], but clones at most `limit`
    /// messages (oldest first), so a flush pass over a full
    /// queue cannot clone the whole byte cap on every tick.
    #[must_use]
    pub fn snapshot_limited(&self, limit: usize) -> Vec<Message> {
        let now = now_millis();
        self.messages
            .iter()
            .filter(|m| now.saturating_sub(m.sent_millis) <= ONLINE_RETRY_WINDOW_MILLIS)
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn remove(&mut self, message_id: Uuid) -> bool {
        let before = self.messages.len();
        self.messages.retain(|m| m.id != message_id);
        self.messages.len() != before
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(sent_millis: u64) -> Message {
        msg_in(Uuid::new_v4(), sent_millis, "hi")
    }

    fn msg_in(conversation_id: Uuid, sent_millis: u64, text: &str) -> Message {
        let mut m = Message::text(conversation_id, "me".to_string(), text.to_string());
        m.sent_millis = sent_millis;
        m
    }

    #[test]
    fn expired_messages_are_never_queued() {
        let mut q = OnlineRetryQueue::new();
        q.enqueue(msg(
            now_millis().saturating_sub(ONLINE_RETRY_WINDOW_MILLIS + 1)
        ));
        assert!(q.is_empty());
        q.enqueue(msg(now_millis()));
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn queue_is_bounded_and_evicts_oldest() {
        // Spread over conversations so the per-conversation
        // cap is not the bound under test.
        let mut q = OnlineRetryQueue::new();
        let first = msg(now_millis());
        let first_id = first.id;
        q.enqueue(first);
        for _ in 0..MAX_QUEUED_MESSAGES {
            q.enqueue(msg(now_millis()));
        }
        assert_eq!(q.len(), MAX_QUEUED_MESSAGES);
        assert!(
            q.snapshot().iter().all(|m| m.id != first_id),
            "oldest entry evicted past the cap"
        );
    }

    #[test]
    fn one_conversation_cannot_evict_the_others() {
        let mut q = OnlineRetryQueue::new();
        let victim = msg(now_millis());
        let victim_id = victim.id;
        q.enqueue(victim);
        let flood_conversation = Uuid::new_v4();
        for _ in 0..MAX_QUEUED_MESSAGES {
            q.enqueue(msg_in(flood_conversation, now_millis(), "hi"));
        }
        let snapshot = q.snapshot();
        assert!(
            snapshot.iter().any(|m| m.id == victim_id),
            "other conversation's retry survives the flood"
        );
        assert_eq!(
            snapshot
                .iter()
                .filter(|m| m.conversation_id == flood_conversation)
                .count(),
            MAX_QUEUED_PER_CONVERSATION
        );
    }

    #[test]
    fn byte_cap_bounds_retained_memory() {
        let mut q = OnlineRetryQueue::new();
        // Each body is a quarter of the per-conversation byte
        // cap; spread over conversations so the global byte
        // cap is the bound under test.
        let body = "x".repeat(MAX_QUEUED_BYTES_PER_CONVERSATION / 4);
        for _ in 0..64 {
            q.enqueue(msg_in(Uuid::new_v4(), now_millis(), &body));
            assert!(q.queued_bytes() <= MAX_QUEUED_BYTES);
        }
        assert!(q.len() < 64, "byte cap evicted, not just counted");
    }

    #[test]
    fn per_conversation_byte_cap_evicts_own_oldest() {
        let mut q = OnlineRetryQueue::new();
        let conversation = Uuid::new_v4();
        let body = "x".repeat(MAX_QUEUED_BYTES_PER_CONVERSATION / 2);
        let first = msg_in(conversation, now_millis(), &body);
        let first_id = first.id;
        q.enqueue(first);
        for _ in 0..4 {
            q.enqueue(msg_in(conversation, now_millis(), &body));
        }
        assert!(q.queued_bytes() <= MAX_QUEUED_BYTES_PER_CONVERSATION);
        assert!(q.snapshot().iter().all(|m| m.id != first_id));
    }

    #[test]
    fn oversized_single_message_is_not_queued() {
        let mut q = OnlineRetryQueue::new();
        let body = "x".repeat(MAX_QUEUED_BYTES + 1);
        q.enqueue(msg_in(Uuid::new_v4(), now_millis(), &body));
        assert!(q.is_empty());
        assert_eq!(q.queued_bytes(), 0);
    }

    #[test]
    fn reenqueue_cannot_extend_the_retry_window() {
        let mut q = OnlineRetryQueue::new();
        let original_sent = now_millis().saturating_sub(ONLINE_RETRY_WINDOW_MILLIS - 1_000);
        let first = msg(original_sent);
        let id = first.id;
        let conversation = first.conversation_id;
        q.enqueue(first);
        // Same id, fresh timestamp: a flush loop re-enqueueing
        // must not make the entry immortal.
        let mut again = msg_in(conversation, now_millis(), "hi again");
        again.id = id;
        q.enqueue(again);
        let snapshot = q.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].sent_millis, original_sent);
    }

    #[test]
    fn future_dated_message_is_clamped_and_expires() {
        let mut q = OnlineRetryQueue::new();
        q.enqueue(msg(now_millis() + 10 * ONLINE_RETRY_WINDOW_MILLIS));
        let snapshot = q.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert!(
            snapshot[0].sent_millis <= now_millis(),
            "future stamp clamped to enqueue time, so the window still ends"
        );
    }

    #[test]
    fn single_large_message_may_exceed_per_conversation_cap() {
        let mut q = OnlineRetryQueue::new();
        let other = msg(now_millis());
        let other_id = other.id;
        q.enqueue(other);
        // Twice the per-conversation byte cap, well under the
        // global cap: queued, and the other conversation's
        // retry is not evicted chasing the per-conversation cap.
        let body = "x".repeat(MAX_QUEUED_BYTES_PER_CONVERSATION * 2);
        q.enqueue(msg_in(Uuid::new_v4(), now_millis(), &body));
        assert_eq!(q.len(), 2);
        assert!(q.snapshot().iter().any(|m| m.id == other_id));
        assert!(q.queued_bytes() <= MAX_QUEUED_BYTES);
    }

    #[test]
    fn single_large_message_does_not_evict_own_conversation() {
        let mut q = OnlineRetryQueue::new();
        let conversation = Uuid::new_v4();
        let small = msg_in(conversation, now_millis(), "hi");
        let small_id = small.id;
        q.enqueue(small);
        // Twice the per-conversation byte cap in the SAME
        // conversation: evicting the small retry cannot make
        // it fit the per-conversation cap, so both stay (the
        // global cap is the only bound that applies).
        let body = "x".repeat(MAX_QUEUED_BYTES_PER_CONVERSATION * 2);
        q.enqueue(msg_in(conversation, now_millis(), &body));
        assert_eq!(q.len(), 2);
        assert!(q.snapshot().iter().any(|m| m.id == small_id));
        assert!(q.queued_bytes() <= MAX_QUEUED_BYTES);
    }

    #[test]
    fn snapshot_limited_clones_at_most_limit() {
        let mut q = OnlineRetryQueue::new();
        for _ in 0..10 {
            q.enqueue(msg(now_millis()));
        }
        assert_eq!(q.snapshot_limited(3).len(), 3);
        assert_eq!(q.snapshot_limited(0).len(), 0);
        assert_eq!(q.snapshot().len(), 10);
    }
}
