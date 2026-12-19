//! Chat folders and archiving (Telegram round, 2026-12-02).
//!
//! Folders are labels on [`ConversationRecord::folder`]: a
//! conversation belongs to at most one folder, and a folder exists
//! exactly when at least one conversation names it — there is no
//! separate folder table to get out of sync. Renaming or deleting
//! a folder rewrites the label on every conversation in it.
//!
//! Archiving hides a conversation from the main list
//! ([`ConversationRecord::archived`]); the coordinator unarchives
//! it again when a new message arrives (that wiring lives in the
//! session layer, not here).

use aether_store::{Store, records::ConversationRecord};

use crate::{MessagingError, Result};

/// Maximum folder name length, in characters. Long enough for
/// "Family & close friends", short enough for a folder tab.
pub const FOLDER_NAME_MAX_LEN: usize = 32;

/// One folder, as derived from the conversations in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderSummary {
    /// Folder name (the casing first used for it).
    pub name: String,
    /// Non-archived conversations in the folder.
    pub conversation_count: usize,
    /// Archived conversations in the folder.
    pub archived_count: usize,
    /// Unread messages across the non-archived, unmuted
    /// conversations — what a folder-tab badge should show.
    /// Muted and archived chats never light the badge
    /// (Telegram behaviour).
    pub unread_count: u32,
}

/// Smart-folder filter codes understood by [`matches_filter`],
/// alongside `""` (all chats), `"Archived"` and a folder name.
/// The `__` prefix can never be a folder name (see
/// [`validate_folder_name`]), so codes and names never collide.
pub const FILTER_UNREAD: &str = "__unread";
/// Smart folder: group conversations only.
pub const FILTER_GROUPS: &str = "__groups";
/// Smart folder: broadcast channels only.
pub const FILTER_CHANNELS: &str = "__channels";
/// Smart folder: one-to-one (direct) conversations only.
pub const FILTER_PERSONAL: &str = "__personal";

/// Whether `conversation` belongs in the chat-list view named
/// by `filter`: `""` = all non-archived chats, `"Archived"` =
/// archived only, a `FILTER_*` smart folder, or a folder name
/// (matched case-insensitively). Smart folders and named
/// folders never show archived chats.
#[must_use]
pub fn matches_filter(conversation: &ConversationRecord, filter: &str) -> bool {
    if filter == "Archived" {
        return conversation.archived;
    }
    if conversation.archived {
        return false;
    }
    match filter {
        "" => true,
        FILTER_UNREAD => conversation.unread_count > 0,
        FILTER_GROUPS => conversation.kind == "group",
        FILTER_CHANNELS => conversation.kind == "channel",
        FILTER_PERSONAL => conversation.kind == "direct",
        name => conversation
            .folder
            .as_deref()
            .is_some_and(|folder| folder.eq_ignore_ascii_case(name)),
    }
}

/// Validate a folder name: trimmed, non-empty, at most
/// [`FOLDER_NAME_MAX_LEN`] characters, no control characters.
/// Returns the trimmed name.
///
/// # Errors
///
/// Returns an error for an empty, over-long, or control-character
/// name.
pub fn validate_folder_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(MessagingError::Invalid(
            "folder name must not be empty".to_string(),
        ));
    }
    if trimmed.chars().count() > FOLDER_NAME_MAX_LEN {
        return Err(MessagingError::Invalid(format!(
            "folder name must be at most {FOLDER_NAME_MAX_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(MessagingError::Invalid(
            "folder name must not contain control characters".to_string(),
        ));
    }
    // Reserved: smart-folder codes and the built-in tab names
    // would make the chat-list filter ambiguous.
    if trimmed.starts_with("__")
        || [
            "all", "archived", "unread", "groups", "channels", "personal",
        ]
        .iter()
        .any(|reserved| trimmed.eq_ignore_ascii_case(reserved))
    {
        return Err(MessagingError::Invalid(format!(
            "\"{trimmed}\" is a reserved folder name"
        )));
    }
    Ok(trimmed.to_string())
}

/// Load one conversation by id (`None` when it does not exist).
/// The store has no `get_conversation`, so this scans the list —
/// the conversation list is small (one entry per chat).
fn find_conversation(store: &Store, conversation_id: &str) -> Result<Option<ConversationRecord>> {
    Ok(store
        .list_conversations()?
        .into_iter()
        .find(|conversation| conversation.id == conversation_id))
}

/// List all folders, with per-folder conversation and unread
/// counts, sorted by name. Unfiled conversations (no folder) are
/// not a folder and are not listed.
///
/// # Errors
///
/// Returns an error when the store cannot be read.
pub fn list_folders(store: &Store) -> Result<Vec<FolderSummary>> {
    let mut folders: Vec<FolderSummary> = Vec::new();
    for conversation in store.list_conversations()? {
        let Some(folder) = conversation.folder.as_ref() else {
            continue;
        };
        // Folder identity is case-insensitive: "Work" and
        // "work" are one folder, shown with the first casing.
        let summary = match folders
            .iter_mut()
            .find(|summary| summary.name.eq_ignore_ascii_case(folder))
        {
            Some(summary) => summary,
            None => {
                folders.push(FolderSummary {
                    name: folder.clone(),
                    conversation_count: 0,
                    archived_count: 0,
                    unread_count: 0,
                });
                folders.last_mut().expect("just pushed")
            }
        };
        if conversation.archived {
            summary.archived_count += 1;
        } else {
            summary.conversation_count += 1;
            if !conversation.muted {
                summary.unread_count += conversation.unread_count;
            }
        }
    }
    folders.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(folders)
}

/// Move a conversation into a folder, or out of folders entirely
/// (`folder = None` — the conversation becomes unfiled).
///
/// # Errors
///
/// Returns an error for an invalid folder name or an unknown
/// conversation id.
pub fn move_conversation(store: &Store, conversation_id: &str, folder: Option<&str>) -> Result<()> {
    let folder = folder.map(validate_folder_name).transpose()?;
    // Canonicalise casing to an existing folder of the same
    // name, so "work" joins "Work" instead of splitting it.
    let folder = folder.map(|name| {
        store
            .list_conversations()
            .ok()
            .and_then(|conversations| {
                conversations.into_iter().find_map(|other| {
                    other
                        .folder
                        .filter(|existing| existing.eq_ignore_ascii_case(&name))
                })
            })
            .unwrap_or(name)
    });
    let Some(mut conversation) = find_conversation(store, conversation_id)? else {
        return Err(MessagingError::Invalid(format!(
            "unknown conversation: {conversation_id}"
        )));
    };
    conversation.folder = folder;
    store.put_conversation(&conversation)?;
    Ok(())
}

/// Rename a folder: every conversation in `old_name` moves to
/// `new_name`. Returns how many conversations moved.
///
/// # Errors
///
/// Returns an error for an invalid new name, or when no
/// conversation is in `old_name` (an empty folder does not exist
/// in this model, so there is nothing to rename).
pub fn rename_folder(store: &Store, old_name: &str, new_name: &str) -> Result<usize> {
    let new_name = validate_folder_name(new_name)?;
    let mut moved = 0;
    for mut conversation in store.list_conversations()? {
        if conversation
            .folder
            .as_deref()
            .is_some_and(|folder| folder.eq_ignore_ascii_case(old_name))
        {
            conversation.folder = Some(new_name.clone());
            store.put_conversation(&conversation)?;
            moved += 1;
        }
    }
    if moved == 0 {
        return Err(MessagingError::Invalid(format!(
            "unknown folder: {old_name}"
        )));
    }
    Ok(moved)
}

/// Delete a folder: every conversation in it becomes unfiled
/// (nothing is deleted — the chats stay, just without a folder).
/// Returns how many conversations were unfiled.
///
/// # Errors
///
/// Returns an error when no conversation is in the folder.
pub fn delete_folder(store: &Store, name: &str) -> Result<usize> {
    let mut unfiled = 0;
    for mut conversation in store.list_conversations()? {
        if conversation
            .folder
            .as_deref()
            .is_some_and(|folder| folder.eq_ignore_ascii_case(name))
        {
            conversation.folder = None;
            store.put_conversation(&conversation)?;
            unfiled += 1;
        }
    }
    if unfiled == 0 {
        return Err(MessagingError::Invalid(format!("unknown folder: {name}")));
    }
    Ok(unfiled)
}

/// Archive (`archived = true`) or unarchive a conversation.
/// Archived chats are hidden from the main list until a new
/// message arrives (the session layer unarchives on arrival).
///
/// # Errors
///
/// Returns an error for an unknown conversation id.
pub fn archive_conversation(store: &Store, conversation_id: &str, archived: bool) -> Result<()> {
    let Some(mut conversation) = find_conversation(store, conversation_id)? else {
        return Err(MessagingError::Invalid(format!(
            "unknown conversation: {conversation_id}"
        )));
    };
    conversation.archived = archived;
    store.put_conversation(&conversation)?;
    Ok(())
}

/// List archived conversations, most recently active first.
///
/// # Errors
///
/// Returns an error when the store cannot be read.
pub fn list_archived(store: &Store) -> Result<Vec<ConversationRecord>> {
    let mut archived: Vec<ConversationRecord> = store
        .list_conversations()?
        .into_iter()
        .filter(|conversation| conversation.archived)
        .collect();
    archived.sort_by_key(|conversation| std::cmp::Reverse(conversation.last_message_millis));
    Ok(archived)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn test_store() -> (Store, std::path::PathBuf) {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "aether-folders-{}-{}.redb",
            std::process::id(),
            Uuid::now_v7()
        ));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path, [77u8; 32]).unwrap();
        (store, path)
    }

    fn conversation(
        id: &str,
        folder: Option<&str>,
        unread: u32,
        archived: bool,
    ) -> ConversationRecord {
        ConversationRecord {
            id: id.to_string(),
            kind: "direct".to_string(),
            title: id.to_string(),
            members: vec!["peer-a".to_string()],
            last_message_millis: 100,
            unread_count: unread,
            muted: false,
            folder: folder.map(ToString::to_string),
            archived,
            disappearing_timer_secs: None,
            is_saved_messages: false,
            pinned_message_ids: Vec::new(),
        }
    }

    #[test]
    fn folder_crud_round_trip() {
        let (store, path) = test_store();
        assert_eq!(list_folders(&store).unwrap(), Vec::new());

        store
            .put_conversation(&conversation("c1", None, 2, false))
            .unwrap();
        store
            .put_conversation(&conversation("c2", None, 0, false))
            .unwrap();
        store
            .put_conversation(&conversation("c3", None, 1, false))
            .unwrap();

        // Move two chats into "work", one into "family".
        move_conversation(&store, "c1", Some("  work ")).unwrap();
        move_conversation(&store, "c2", Some("work")).unwrap();
        move_conversation(&store, "c3", Some("family")).unwrap();
        let folders = list_folders(&store).unwrap();
        assert_eq!(folders.len(), 2);
        assert_eq!(folders[0].name, "family");
        assert_eq!(folders[0].conversation_count, 1);
        assert_eq!(folders[0].unread_count, 1);
        assert_eq!(folders[1].name, "work");
        assert_eq!(folders[1].conversation_count, 2);
        assert_eq!(folders[1].unread_count, 2);

        // Rename: the name is trimmed on move, so "work" is the name.
        assert_eq!(rename_folder(&store, "work", "job").unwrap(), 2);
        assert_eq!(
            list_folders(&store).unwrap()[1].name,
            "job",
            "renamed folder keeps its counts"
        );
        // Delete: chats survive, unfiled.
        assert_eq!(delete_folder(&store, "job").unwrap(), 2);
        assert_eq!(list_folders(&store).unwrap().len(), 1);
        let c1 = find_conversation(&store, "c1").unwrap().unwrap();
        assert_eq!(c1.folder, None);

        // Moving out explicitly also unfiles.
        move_conversation(&store, "c3", None).unwrap();
        assert_eq!(list_folders(&store).unwrap(), Vec::new());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn folder_errors_are_honest() {
        let (store, path) = test_store();
        store
            .put_conversation(&conversation("c1", None, 0, false))
            .unwrap();
        assert!(move_conversation(&store, "missing", Some("work")).is_err());
        assert!(move_conversation(&store, "c1", Some("")).is_err());
        assert!(move_conversation(&store, "c1", Some("   ")).is_err());
        assert!(move_conversation(&store, "c1", Some(&"x".repeat(33))).is_err());
        assert!(move_conversation(&store, "c1", Some("bad\nname")).is_err());
        assert!(rename_folder(&store, "nope", "work").is_err());
        assert!(rename_folder(&store, "work", "nope").is_err());
        assert!(delete_folder(&store, "nope").is_err());
        assert!(archive_conversation(&store, "missing", true).is_err());
        assert_eq!(validate_folder_name("  ok  ").unwrap(), "ok");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn case_insensitive_identity_and_badge_rules() {
        let (store, path) = test_store();
        let mut muted = conversation("c2", None, 5, false);
        muted.muted = true;
        let archived = conversation("c3", None, 7, true);
        store
            .put_conversation(&conversation("c1", None, 2, false))
            .unwrap();
        store.put_conversation(&muted).unwrap();
        store.put_conversation(&archived).unwrap();
        move_conversation(&store, "c1", Some("Work")).unwrap();
        move_conversation(&store, "c2", Some("work")).unwrap();
        move_conversation(&store, "c3", Some("WORK")).unwrap();
        let folders = list_folders(&store).unwrap();
        assert_eq!(folders.len(), 1, "one folder, not three casings");
        assert_eq!(folders[0].name, "Work");
        assert_eq!(folders[0].conversation_count, 2);
        assert_eq!(folders[0].archived_count, 1);
        assert_eq!(folders[0].unread_count, 2, "muted+archived unread excluded");
        // Rename/delete match case-insensitively too.
        assert_eq!(rename_folder(&store, "wOrK", "Job").unwrap(), 3);
        assert_eq!(delete_folder(&store, "JOB").unwrap(), 3);
        // Reserved names are refused.
        for reserved in ["Archived", "unread", "__groups", "All"] {
            assert!(validate_folder_name(reserved).is_err(), "{reserved}");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn smart_folder_filters() {
        let mut direct = conversation("d", Some("Work"), 1, false);
        let mut group = conversation("g", None, 0, false);
        group.kind = "group".to_string();
        let mut channel = conversation("ch", None, 3, false);
        channel.kind = "channel".to_string();
        let mut archived = conversation("a", Some("Work"), 9, true);
        archived.kind = "group".to_string();
        assert!(matches_filter(&direct, ""));
        assert!(matches_filter(&direct, FILTER_UNREAD));
        assert!(matches_filter(&direct, FILTER_PERSONAL));
        assert!(matches_filter(&direct, "work"));
        assert!(!matches_filter(&direct, FILTER_GROUPS));
        assert!(matches_filter(&group, FILTER_GROUPS));
        assert!(!matches_filter(&group, FILTER_UNREAD));
        assert!(matches_filter(&channel, FILTER_CHANNELS));
        assert!(matches_filter(&archived, "Archived"));
        assert!(!matches_filter(&archived, ""));
        assert!(!matches_filter(&archived, FILTER_GROUPS));
        assert!(!matches_filter(&archived, "Work"));
        direct.unread_count = 0;
        assert!(!matches_filter(&direct, FILTER_UNREAD));
    }

    #[test]
    fn archive_and_list_archived() {
        let (store, path) = test_store();
        let mut c1 = conversation("c1", None, 0, false);
        c1.last_message_millis = 300;
        let mut c2 = conversation("c2", None, 0, false);
        c2.last_message_millis = 100;
        store.put_conversation(&c1).unwrap();
        store.put_conversation(&c2).unwrap();
        assert_eq!(list_archived(&store).unwrap(), Vec::new());

        archive_conversation(&store, "c1", true).unwrap();
        archive_conversation(&store, "c2", true).unwrap();
        let archived = list_archived(&store).unwrap();
        assert_eq!(archived.len(), 2);
        assert_eq!(archived[0].id, "c1", "most recently active first");
        assert_eq!(archived[1].id, "c2");

        // Unarchive one: it leaves the archived list.
        archive_conversation(&store, "c1", false).unwrap();
        let archived = list_archived(&store).unwrap();
        assert_eq!(archived.len(), 1);
        assert_eq!(archived[0].id, "c2");
        let _ = std::fs::remove_file(&path);
    }
}
