//! Unsent message drafts (Telegram round, 2026-12-02).
//!
//! One draft per conversation, stored as a [`DraftRecord`] in the
//! encrypted store, so a draft survives app restarts. Saving a
//! draft replaces the previous one for that conversation;
//! sending the message or clearing the composer clears it.
//! The UI saves on every composer change (debounced) and restores
//! on opening the conversation.
//!
//! Linked-device sync: every save/clear fans out to own
//! devices as a ratchet-sealed `SyncDraft` frame (see
//! `linked_devices`), so typing on the phone and opening
//! the tablet shows the same half-written text, and sending
//! on either device clears it everywhere. Merge is
//! last-writer-wins per conversation by `updated_millis`;
//! a clear leaves an empty tombstone row carrying its
//! timestamp, so an older synced copy arriving late cannot
//! resurrect text already sent or erased. Local edits stamp
//! strictly newer than the row they replace, so actively
//! typing here always wins over a sibling's earlier state
//! even under clock skew.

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
    // Strictly newer than the row being replaced: a local
    // edit must win the linked-device merge against the
    // state it was typed over, even if a sibling's clock
    // stamped that state in our future.
    let existing = store.get_draft(&conversation_id.to_string())?;
    let updated_millis = existing.map_or_else(now_millis, |row| {
        now_millis().max(row.updated_millis.saturating_add(1))
    });
    let draft = DraftRecord {
        conversation_id: conversation_id.to_string(),
        body: body.to_string(),
        updated_millis,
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

/// Clear the draft for a conversation (after sending, or when
/// the user clears the composer). Returns `true` when a
/// non-empty draft existed. The row stays as an empty
/// tombstone with a fresh timestamp: linked-device sync
/// needs it to refuse older copies of the cleared text, and
/// [`load_draft_text`] already treats empty as no draft.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn clear_draft(store: &Store, conversation_id: Uuid) -> Result<bool> {
    let existing = store.get_draft(&conversation_id.to_string())?;
    let had_text = existing.as_ref().is_some_and(|row| !row.body.is_empty());
    if existing.is_none()
        && store
            .get_conversation(&conversation_id.to_string())?
            .is_none()
    {
        return Ok(false);
    }
    let updated_millis = existing.map_or_else(now_millis, |row| {
        now_millis().max(row.updated_millis.saturating_add(1))
    });
    store.put_draft(&DraftRecord {
        conversation_id: conversation_id.to_string(),
        body: String::new(),
        updated_millis,
    })?;
    Ok(had_text)
}

/// Apply a draft state synced from an own linked device:
/// last-writer-wins by `updated_millis`, an empty `body` is
/// the clear tombstone. Equal timestamps resolve
/// deterministically on every device (clear beats text,
/// then the lexicographically greater body), so concurrent
/// edits in the same millisecond still converge. The row
/// is stored even when the conversation is not known here
/// yet (a group this device has not joined): when the
/// conversation lands under the same id, the draft is
/// already waiting. Returns `true` when the stored state
/// changed; re-delivery is a no-op.
///
/// # Errors
///
/// Returns an error if the store fails.
pub fn apply_synced_draft(
    store: &Store,
    conversation_id: Uuid,
    body: &str,
    updated_millis: u64,
) -> Result<bool> {
    if updated_millis == 0 {
        return Ok(false);
    }
    if let Some(existing) = store.get_draft(&conversation_id.to_string())? {
        let wins = updated_millis > existing.updated_millis
            || (updated_millis == existing.updated_millis
                && ((body.is_empty() && !existing.body.is_empty())
                    || (!body.is_empty()
                        && !existing.body.is_empty()
                        && body > existing.body.as_str())));
        if !wins {
            return Ok(false);
        }
    }
    store.put_draft(&DraftRecord {
        conversation_id: conversation_id.to_string(),
        body: body.to_string(),
        updated_millis,
    })?;
    Ok(true)
}

/// Every draft row including clear tombstones, for the
/// linked-device backlog sent when a new device links.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn list_drafts(store: &Store) -> Result<Vec<DraftRecord>> {
    Ok(store.list_drafts()?)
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
        // The row stays as an empty tombstone for sync.
        assert!(load_draft_text(&store, conv).unwrap().is_none());
        assert!(load_draft(&store, conv).unwrap().unwrap().body.is_empty());
        cleanup(&path);
    }

    #[test]
    fn synced_draft_lww_tombstone_and_tie_converge() {
        let (store, path) = temp_store("sync");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        // Newer wins, older is refused, re-delivery no-ops.
        assert!(apply_synced_draft(&store, conv, "from tablet", 2_000).unwrap());
        assert!(!apply_synced_draft(&store, conv, "older", 1_000).unwrap());
        assert!(!apply_synced_draft(&store, conv, "from tablet", 2_000).unwrap());
        assert_eq!(
            load_draft_text(&store, conv).unwrap().as_deref(),
            Some("from tablet")
        );
        // A clear tombstone refuses the pre-clear copy.
        assert!(apply_synced_draft(&store, conv, "", 3_000).unwrap());
        assert!(!apply_synced_draft(&store, conv, "from tablet", 2_000).unwrap());
        assert!(load_draft_text(&store, conv).unwrap().is_none());
        // Same-millisecond concurrent edits converge on the
        // greater body; a same-millisecond clear beats text.
        assert!(apply_synced_draft(&store, conv, "aaa", 4_000).unwrap());
        assert!(apply_synced_draft(&store, conv, "bbb", 4_000).unwrap());
        assert!(!apply_synced_draft(&store, conv, "aaa", 4_000).unwrap());
        assert!(apply_synced_draft(&store, conv, "", 4_000).unwrap());
        assert!(load_draft_text(&store, conv).unwrap().is_none());
        // Unknown conversation: the row waits for the
        // conversation to land under the same id.
        let group = Uuid::now_v7();
        assert!(apply_synced_draft(&store, group, "group draft", 5_000).unwrap());
        assert_eq!(
            load_draft_text(&store, group).unwrap().as_deref(),
            Some("group draft")
        );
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
