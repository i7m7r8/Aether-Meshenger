//! Unsent message drafts (Telegram round, 2026-12-02).
//!
//! One draft per conversation, stored as a [`DraftRecord`] in the
//! encrypted store, so a draft survives app restarts. Saving a
//! draft replaces the previous one for that conversation;
//! sending the message or clearing the composer deletes it.
//! The UI saves on every composer change (debounced) and restores
//! on opening the conversation.

use aether_store::Store;
use aether_store::records::DraftRecord;
use uuid::Uuid;

use crate::{MessagingError, Result, now_millis};

/// Save (or replace) the draft for a conversation. Returns the
/// stored record.
///
/// # Errors
///
/// Returns an error when the conversation is unknown or the
/// store fails.
pub fn save_draft(store: &Store, conversation_id: Uuid, body: &str) -> Result<DraftRecord> {
    if store
        .get_conversation(&conversation_id.to_string())?
        .is_none()
    {
        return Err(MessagingError::Invalid(format!(
            "unknown conversation {conversation_id}"
        )));
    }
    let draft = DraftRecord {
        conversation_id: conversation_id.to_string(),
        body: body.to_string(),
        updated_millis: now_millis(),
    };
    store.put_draft(&draft)?;
    Ok(draft)
}

/// Load the draft for a conversation, if one was saved.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn load_draft(store: &Store, conversation_id: Uuid) -> Result<Option<DraftRecord>> {
    Ok(store.get_draft(&conversation_id.to_string())?)
}

/// Load the draft text for a conversation: `None` when there is
/// no draft, or the saved draft is empty.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn load_draft_text(store: &Store, conversation_id: Uuid) -> Result<Option<String>> {
    Ok(load_draft(store, conversation_id)?
        .filter(|draft| !draft.body.is_empty())
        .map(|draft| draft.body.clone()))
}

/// Delete the draft for a conversation (after sending, or when
/// the user clears the composer). Returns `true` when a draft
/// existed and was removed, `false` when there was none.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn clear_draft(store: &Store, conversation_id: Uuid) -> Result<bool> {
    if store.get_draft(&conversation_id.to_string())?.is_none() {
        return Ok(false);
    }
    store.remove_draft(&conversation_id.to_string())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_store::records::ConversationRecord;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn temp_store(name: &str) -> (Arc<Store>, PathBuf) {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "aether-draft-test-{name}-{}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        (
            Arc::new(Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap()),
            path,
        )
    }

    fn cleanup(path: &PathBuf) {
        let _ = std::fs::remove_file(path);
    }

    fn put_conversation(store: &Store, id: Uuid) {
        store
            .put_conversation(&ConversationRecord {
                id: id.to_string(),
                kind: "direct".to_string(),
                title: "chat".to_string(),
                members: vec!["alice".to_string(), "bob".to_string()],
                last_message_millis: 0,
                unread_count: 0,
                muted: false,
                folder: None,
                archived: false,
                disappearing_timer_secs: None,
                is_saved_messages: false,
                pinned_message_ids: Vec::new(),
            })
            .unwrap();
    }

    #[test]
    fn save_load_clear_round_trip() {
        let (store, path) = temp_store("crud");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        assert!(load_draft(&store, conv).unwrap().is_none());
        assert!(load_draft_text(&store, conv).unwrap().is_none());
        let saved = save_draft(&store, conv, "half typed").unwrap();
        assert_eq!(saved.body, "half typed");
        assert_eq!(saved.conversation_id, conv.to_string());
        assert_eq!(
            load_draft_text(&store, conv).unwrap().as_deref(),
            Some("half typed")
        );
        // Saving again replaces the draft.
        save_draft(&store, conv, "half typed more").unwrap();
        assert_eq!(
            load_draft(&store, conv).unwrap().unwrap().body,
            "half typed more"
        );
        assert!(clear_draft(&store, conv).unwrap());
        assert!(!clear_draft(&store, conv).unwrap());
        assert!(load_draft(&store, conv).unwrap().is_none());
        cleanup(&path);
    }

    #[test]
    fn draft_survives_reopen() {
        let (store, path) = temp_store("reopen");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        save_draft(&store, conv, "still here").unwrap();
        drop(store);
        let reopened = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        assert_eq!(
            load_draft_text(&reopened, conv).unwrap().as_deref(),
            Some("still here")
        );
        cleanup(&path);
    }

    #[test]
    fn save_rejects_unknown_conversation_and_empty_text_is_no_draft() {
        let (store, path) = temp_store("reject");
        assert!(save_draft(&store, Uuid::now_v7(), "hi").is_err());
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        save_draft(&store, conv, "").unwrap();
        assert!(load_draft_text(&store, conv).unwrap().is_none());
        // The empty row itself is still stored (a save is a save);
        // the UI treats it as no draft.
        assert!(load_draft(&store, conv).unwrap().is_some());
        cleanup(&path);
    }
}
