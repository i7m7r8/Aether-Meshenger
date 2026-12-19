//! Offline queue: messages waiting for a peer to become reachable.
//!
//! The queue is persisted in `aether-store` as message records with
//! status `Queued`. `OfflineQueue` is the in-memory view used by the
//! session: it tracks which messages are pending per conversation
//! and hands them out in send order for retry.

use std::collections::VecDeque;

use uuid::Uuid;

use crate::types::Message;

/// In-memory offline queue, backed by the store.
#[derive(Default, Debug)]
pub struct OfflineQueue {
    pending: VecDeque<Message>,
}

impl OfflineQueue {
    /// Create an empty queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueue a message for later delivery.
    pub fn enqueue(&mut self, message: Message) {
        self.pending.push_back(message);
    }

    /// Number of pending messages.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Whether the queue is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Take the next message to send, if any.
    pub fn pop_next(&mut self) -> Option<Message> {
        self.pending.pop_front()
    }

    /// Remove a queued message by id (used after a store-based
    /// flush re-sent it, so the in-memory queue does not send it
    /// twice). Returns `true` when a message was removed.
    pub fn remove(&mut self, message_id: Uuid) -> bool {
        let before = self.pending.len();
        self.pending.retain(|message| message.id != message_id);
        self.pending.len() != before
    }

    /// All pending messages, in send order, without removing them.
    #[must_use]
    pub fn snapshot(&self) -> Vec<Message> {
        self.pending.iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ConversationId, MessageKind};

    fn text_message(conversation: ConversationId, text: &str) -> Message {
        Message {
            id: Uuid::now_v7(),
            conversation_id: conversation,
            sender_id: "me".into(),
            kind: MessageKind::Text { text: text.into() },
            reply_to: None,
            reactions: Vec::new(),
            sent_millis: 0,
            status: crate::types::DeliveryStatus::Queued,
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        }
    }

    #[test]
    fn queue_is_fifo() {
        let mut q = OfflineQueue::new();
        let conv = ConversationId::now_v7();
        q.enqueue(text_message(conv, "first"));
        q.enqueue(text_message(conv, "second"));
        assert_eq!(q.len(), 2);
        assert_eq!(q.pop_next().unwrap().text_body(), Some("first"));
        assert_eq!(q.pop_next().unwrap().text_body(), Some("second"));
        assert!(q.pop_next().is_none());
    }
}
