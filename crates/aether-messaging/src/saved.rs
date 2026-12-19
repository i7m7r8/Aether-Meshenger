//! Saved Messages: the self-chat (Telegram round, 2026-12-02).
//!
//! Saved Messages is a normal direct conversation whose only
//! member is the local peer ([`ConversationRecord::is_saved_messages`]).
//! Anything the user sends to themselves — a note, a forwarded
//! message, a file — lands here, stored locally like any other
//! chat. There is no peer to send to, so "sending" to Saved
//! Messages is persisting the message in this conversation;
//! nothing leaves the device.

use aether_store::{
    Store,
    records::{ConversationRecord, MessageRecord},
};
use uuid::Uuid;

use crate::{MessagingError, Result};

/// Title of the Saved Messages conversation, as shown in the
/// chat list.
pub const SAVED_MESSAGES_TITLE: &str = "Saved Messages";

/// The Saved Messages conversation, if one exists. There is at
/// most one: [`ensure_saved_conversation`] creates it on first
/// use and returns the existing one afterwards.
///
/// # Errors
///
/// Returns an error when the store cannot be read.
pub fn get_saved_conversation(store: &Store) -> Result<Option<ConversationRecord>> {
    Ok(store
        .list_conversations()?
        .into_iter()
        .find(|conversation| conversation.is_saved_messages))
}

/// The Saved Messages conversation, creating it on first use.
/// The conversation is a direct chat with the local peer as its
/// only member, titled [`SAVED_MESSAGES_TITLE`].
///
/// # Errors
///
/// Returns an error when the store cannot be read or written.
pub fn ensure_saved_conversation(store: &Store, local_peer_id: &str) -> Result<ConversationRecord> {
    if let Some(conversation) = get_saved_conversation(store)? {
        return Ok(conversation);
    }
    let conversation = ConversationRecord {
        id: Uuid::now_v7().to_string(),
        kind: "direct".to_string(),
        title: SAVED_MESSAGES_TITLE.to_string(),
        members: vec![local_peer_id.to_string()],
        last_message_millis: 0,
        unread_count: 0,
        muted: false,
        folder: None,
        archived: false,
        disappearing_timer_secs: None,
        is_saved_messages: true,
        pinned_message_ids: Vec::new(),
    };
    store.put_conversation(&conversation)?;
    Ok(conversation)
}

/// Save a text note to Saved Messages: the note is stored as a
/// message from the local peer in the Saved Messages conversation
/// (created on first use), and the conversation's last-message
/// time is updated so it sorts to the top of the chat list.
/// Returns the stored message record.
///
/// Saved messages never expire: the conversation's disappearing
/// timer (if one was ever set on it) is ignored here — a note the
/// user saved to themselves must not vanish.
///
/// # Errors
///
/// Returns an error for an empty note or when the store cannot
/// be written.
pub fn send_to_saved(
    store: &Store,
    local_peer_id: &str,
    body: &str,
    now_millis: u64,
) -> Result<MessageRecord> {
    if body.trim().is_empty() {
        return Err(MessagingError::Invalid(
            "cannot save an empty note".to_string(),
        ));
    }
    let mut conversation = ensure_saved_conversation(store, local_peer_id)?;
    let record = MessageRecord {
        id: Uuid::now_v7().to_string(),
        conversation_id: conversation.id.clone(),
        sender_id: local_peer_id.to_string(),
        kind: "text".to_string(),
        body: body.to_string(),
        reply_to: None,
        media_id: None,
        sent_millis: now_millis,
        status: "sent".to_string(),
        edited_millis: None,
        forwarded_from: None,
        expires_at_millis: None,
    };
    store.put_message(&record)?;
    conversation.last_message_millis = now_millis;
    store.put_conversation(&conversation)?;
    Ok(record)
}

/// List the saved messages in the Saved Messages conversation,
/// in send order.
///
/// # Errors
///
/// Returns an error when the store cannot be read.
pub fn list_saved(store: &Store, conversation_id: &str) -> Result<Vec<MessageRecord>> {
    Ok(store.list_messages_for(conversation_id)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_store() -> (Store, std::path::PathBuf) {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "aether-saved-{}-{}.redb",
            std::process::id(),
            Uuid::now_v7()
        ));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path, zeroize::Zeroizing::new([77u8; 32])).unwrap();
        (store, path)
    }

    #[test]
    fn saved_conversation_is_created_once() {
        let (store, path) = test_store();
        assert!(get_saved_conversation(&store).unwrap().is_none());

        let first = ensure_saved_conversation(&store, "local-peer").unwrap();
        assert!(first.is_saved_messages);
        assert_eq!(first.kind, "direct");
        assert_eq!(first.title, SAVED_MESSAGES_TITLE);
        assert_eq!(first.members, vec!["local-peer".to_string()]);
        assert_eq!(first.folder, None);
        assert!(!first.archived);

        // Second call returns the same conversation, not a new one.
        let second = ensure_saved_conversation(&store, "local-peer").unwrap();
        assert_eq!(second.id, first.id);
        assert_eq!(store.list_conversations().unwrap().len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn send_to_saved_and_list_saved() {
        let (store, path) = test_store();
        let first = send_to_saved(&store, "local-peer", "remember this", 1_000).unwrap();
        assert_eq!(first.body, "remember this");
        assert_eq!(first.sender_id, "local-peer");
        assert_eq!(first.kind, "text");
        assert_eq!(first.status, "sent");
        assert_eq!(first.expires_at_millis, None);

        let second = send_to_saved(&store, "local-peer", "and this", 2_000).unwrap();
        assert_eq!(second.conversation_id, first.conversation_id);

        // The conversation sorts by its last message.
        let conversation = get_saved_conversation(&store).unwrap().unwrap();
        assert_eq!(conversation.last_message_millis, 2_000);

        let saved = list_saved(&store, &conversation.id).unwrap();
        assert_eq!(saved.len(), 2);
        assert_eq!(saved[0].id, first.id);
        assert_eq!(saved[1].id, second.id);
        assert_eq!(saved[0].body, "remember this");

        // An empty note is refused, and nothing was stored for it.
        assert!(send_to_saved(&store, "local-peer", "   ", 3_000).is_err());
        assert_eq!(list_saved(&store, &conversation.id).unwrap().len(), 2);
        let _ = std::fs::remove_file(&path);
    }
}
