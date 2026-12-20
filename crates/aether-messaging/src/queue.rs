//! Online retry queue: in-memory only, short-lived.
//!
//! Aether is an online P2P messenger. A message whose live
//! send has not landed yet may retry briefly while both peers
//! and the app are running; after
//! [`ONLINE_RETRY_WINDOW_MILLIS`] it expires and the caller
//! marks it failed. Nothing here is persisted as an offline
//! queue, deposited with a carrier, or delivered when a peer
//! returns later.

use crate::types::Message;
use uuid::Uuid;

/// How long an outgoing message may stay in online retry.
pub const ONLINE_RETRY_WINDOW_MILLIS: u64 = 120_000;

/// Most messages held for online retry at once. The queue is
/// in-memory and every entry carries a full message body, so an
/// uncapped queue is an unbounded memory sink for a flush loop
/// or a caller enqueueing in a spin; the oldest entry is
/// evicted past this bound (it is the closest to expiry anyway).
pub const MAX_QUEUED_MESSAGES: usize = 1_024;

use crate::now_millis;

/// In-memory FIFO of messages awaiting a live send attempt.
#[derive(Debug, Default)]
pub struct OnlineRetryQueue {
    messages: Vec<Message>,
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

    /// Queue (or replace, by id) a message for online retry.
    /// Already-expired messages are not queued.
    pub fn enqueue(&mut self, message: Message) {
        let now = now_millis();
        self.prune_expired(now);
        if now.saturating_sub(message.sent_millis) > ONLINE_RETRY_WINDOW_MILLIS {
            return;
        }
        if let Some(slot) = self.messages.iter_mut().find(|m| m.id == message.id) {
            *slot = message;
        } else {
            // Future-dated entries (clock rollback) sort as
            // newest and would otherwise never expire or be
            // evicted; the count bound still applies to them.
            while self.messages.len() >= MAX_QUEUED_MESSAGES {
                self.messages.remove(0);
            }
            self.messages.push(message);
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

    /// Unexpired queued messages in send order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<Message> {
        let now = now_millis();
        self.messages
            .iter()
            .filter(|m| now.saturating_sub(m.sent_millis) <= ONLINE_RETRY_WINDOW_MILLIS)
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
        let mut m = Message::text(Uuid::new_v4(), "me".to_string(), "hi".to_string());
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
}
