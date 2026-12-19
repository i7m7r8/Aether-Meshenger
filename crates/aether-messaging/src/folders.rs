//! Chat folders and archiving (Telegram round, 2026-12-02;
//! folder table round, 2026-12-19).
//!
//! Folders live in a real folder table — one [`FolderDef`] per
//! folder, persisted as a single blob in the encrypted store's
//! app-state (`folder_table`) — instead of being only a label on
//! [`ConversationRecord::folder`]. That buys what a label cannot:
//!
//! - **Multi-folder**: a conversation may be explicitly included
//!   in several folders at once ([`add_to_folder`] /
//!   [`remove_from_folder`]); [`move_conversation`] stays the
//!   exclusive move the old UI used.
//! - **Rules**: a folder may auto-include conversations by kind,
//!   unread state and mute state ([`FolderRules`]); explicit
//!   exclusions always win over a rule match, so a chat can be
//!   kept out of a rule folder without deleting the rule.
//! - **Reorder**: every folder carries a `sort_order`; tabs list
//!   in that order ([`reorder_folder`] / [`move_folder_to`]).
//! - **Pin**: a pinned folder always lists before unpinned ones,
//!   whatever its sort order ([`set_folder_pinned`]).
//! - **Empty folders exist**: creating a folder does not require
//!   a chat to put in it.
//!
//! The legacy per-conversation label is kept in sync as the
//! *first* explicit folder (back-compat for older builds and
//! backups), and a store with labels but no table is migrated on
//! first load: each distinct label becomes a folder holding its
//! chats. Renaming or deleting a folder updates the table and
//! the labels together.
//!
//! Archiving hides a conversation from the main list
//! ([`ConversationRecord::archived`]); the coordinator unarchives
//! it again when a new message arrives (that wiring lives in the
//! session layer, not here). Archived chats never show in a
//! folder view, rule-matched or explicit.

use aether_store::{Store, records::ConversationRecord};
use serde::{Deserialize, Serialize};

use crate::{MessagingError, Result};

/// Maximum folder name length, in characters. Long enough for
/// "Family & close friends", short enough for a folder tab.
pub const FOLDER_NAME_MAX_LEN: usize = 32;

/// Maximum number of custom folders. Telegram caps at 10; 32 is
/// generous for a tab strip that must fit a 360px phone.
pub const FOLDER_MAX_COUNT: usize = 32;

/// App-state key the folder table persists under (encrypted
/// store, like every other app-state blob).
pub const FOLDER_TABLE_KEY: &str = "folder_table";

/// Auto-include rules for a folder. A conversation matches when
/// every set condition holds; an all-default rule set matches
/// nothing (manual folder), never everything — a rule folder
/// must opt in explicitly.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRules {
    /// Conversation kinds to include (`"direct"`, `"group"`,
    /// `"channel"`). Empty = any kind (when another condition
    /// is set).
    #[serde(default)]
    pub kinds: Vec<String>,
    /// Only conversations with unread messages.
    #[serde(default)]
    pub unread_only: bool,
    /// Exclude muted conversations from rule matches.
    #[serde(default)]
    pub exclude_muted: bool,
}

impl FolderRules {
    /// Manual folder: no auto-include.
    #[must_use]
    pub fn manual() -> Self {
        Self::default()
    }

    /// Rule preset by UI code: `"manual"`, `"groups"`,
    /// `"channels"`, `"personal"`, `"unread"`. Unknown codes are
    /// manual — never a surprise match-everything.
    #[must_use]
    pub fn from_code(code: &str) -> Self {
        match code {
            "groups" => Self {
                kinds: vec!["group".to_string()],
                ..Self::default()
            },
            "channels" => Self {
                kinds: vec!["channel".to_string()],
                ..Self::default()
            },
            "personal" => Self {
                kinds: vec!["direct".to_string()],
                ..Self::default()
            },
            "unread" => Self {
                unread_only: true,
                exclude_muted: true,
                ..Self::default()
            },
            _ => Self::default(),
        }
    }

    /// The UI code closest to these rules (for showing the
    /// current preset); custom combinations report `"custom"`.
    #[must_use]
    pub fn code(&self) -> &'static str {
        if !self.is_active() {
            "manual"
        } else if self.kinds == ["group"] && !self.unread_only {
            "groups"
        } else if self.kinds == ["channel"] && !self.unread_only {
            "channels"
        } else if self.kinds == ["direct"] && !self.unread_only {
            "personal"
        } else if self.kinds.is_empty() && self.unread_only {
            "unread"
        } else {
            "custom"
        }
    }

    /// Whether any auto-include condition is set.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.kinds.is_empty() || self.unread_only
    }

    /// Whether `conversation` is auto-included by these rules.
    /// Archived chats never match (folder views hide them).
    #[must_use]
    pub fn matches(&self, conversation: &ConversationRecord) -> bool {
        if !self.is_active() || conversation.archived {
            return false;
        }
        if !self.kinds.is_empty() && !self.kinds.iter().any(|kind| kind == &conversation.kind) {
            return false;
        }
        if self.unread_only && conversation.unread_count == 0 {
            return false;
        }
        if self.exclude_muted && conversation.muted {
            return false;
        }
        true
    }
}

/// One folder in the table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDef {
    /// Folder name (the casing first used for it); identity is
    /// case-insensitive, like the legacy label.
    pub name: String,
    /// Pinned folders list before unpinned ones.
    #[serde(default)]
    pub pinned: bool,
    /// Tab order within the pinned / unpinned group (lower
    /// first). Normalised to `0..n` on every reorder.
    #[serde(default)]
    pub sort_order: u32,
    /// Auto-include rules.
    #[serde(default)]
    pub rules: FolderRules,
    /// Explicitly included conversation ids (multi-folder: the
    /// same id may appear in several folders).
    #[serde(default)]
    pub included: Vec<String>,
    /// Explicitly excluded conversation ids — wins over both
    /// rule matches and stale explicit includes.
    #[serde(default)]
    pub excluded: Vec<String>,
}

impl FolderDef {
    fn new(name: String, sort_order: u32) -> Self {
        Self {
            name,
            pinned: false,
            sort_order,
            rules: FolderRules::manual(),
            included: Vec::new(),
            excluded: Vec::new(),
        }
    }

    /// Whether `conversation` is in this folder: explicit
    /// include or rule match, minus explicit exclusion.
    /// Archived chats are never in a folder view.
    #[must_use]
    pub fn contains(&self, conversation: &ConversationRecord) -> bool {
        if conversation.archived || self.excluded.iter().any(|id| id == &conversation.id) {
            return false;
        }
        self.included.iter().any(|id| id == &conversation.id) || self.rules.matches(conversation)
    }
}

/// The whole folder table, in tab order when loaded through
/// [`load_folder_table`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderTable {
    /// Folders, kept sorted pinned-first then `sort_order`.
    #[serde(default)]
    pub folders: Vec<FolderDef>,
}

impl FolderTable {
    /// Find a folder by name (case-insensitive).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&FolderDef> {
        self.folders
            .iter()
            .find(|folder| folder.name.eq_ignore_ascii_case(name))
    }

    fn get_mut(&mut self, name: &str) -> Option<&mut FolderDef> {
        self.folders
            .iter_mut()
            .find(|folder| folder.name.eq_ignore_ascii_case(name))
    }

    /// Sort into tab order and normalise `sort_order` to
    /// `0..n` within each pin group, so reorders stay stable
    /// and gaps from deletes never accumulate.
    fn normalise(&mut self) {
        self.folders.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then_with(|| a.sort_order.cmp(&b.sort_order))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        let mut pinned_next = 0u32;
        let mut unpinned_next = 0u32;
        for folder in &mut self.folders {
            if folder.pinned {
                folder.sort_order = pinned_next;
                pinned_next += 1;
            } else {
                folder.sort_order = unpinned_next;
                unpinned_next += 1;
            }
        }
    }

    /// Names of every folder explicitly including
    /// `conversation_id`, in tab order.
    #[must_use]
    pub fn explicit_folders_of(&self, conversation_id: &str) -> Vec<String> {
        self.folders
            .iter()
            .filter(|folder| folder.included.iter().any(|id| id == conversation_id))
            .map(|folder| folder.name.clone())
            .collect()
    }
}

/// One folder, as shown on a tab: table identity plus counts
/// over the conversations it currently contains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderSummary {
    /// Folder name (the casing first used for it).
    pub name: String,
    /// Pinned folders list first.
    pub pinned: bool,
    /// Tab order within its pin group.
    pub sort_order: u32,
    /// Rule preset code (`"manual"`, `"groups"`, …).
    pub rule_code: &'static str,
    /// Non-archived conversations in the folder (explicit +
    /// rule-matched, minus excluded).
    pub conversation_count: usize,
    /// Archived conversations explicitly in the folder.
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
/// by `filter`, resolving named folders against `table`
/// (multi-folder membership + rules). `""` = all non-archived
/// chats, `"Archived"` = archived only, a `FILTER_*` smart
/// folder, or a folder name (matched case-insensitively).
/// Smart folders and named folders never show archived chats.
/// A named folder absent from the table falls back to the
/// legacy label, so a filter set before migration still works.
#[must_use]
pub fn matches_filter_in_table(
    table: &FolderTable,
    conversation: &ConversationRecord,
    filter: &str,
) -> bool {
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
        name => table.get(name).map_or_else(
            || {
                conversation
                    .folder
                    .as_deref()
                    .is_some_and(|folder| folder.eq_ignore_ascii_case(name))
            },
            |folder| folder.contains(conversation),
        ),
    }
}

/// Legacy-label-only filter (no table). Kept for callers that
/// have not loaded the table; prefer
/// [`matches_filter_in_table`] so multi-folder and rule
/// membership count.
#[must_use]
pub fn matches_filter(conversation: &ConversationRecord, filter: &str) -> bool {
    matches_filter_in_table(&FolderTable::default(), conversation, filter)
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

/// Load the folder table, migrating legacy labels on first
/// load: when no table is stored yet, each distinct
/// conversation label becomes a folder explicitly holding its
/// chats (alphabetical tab order), and the migrated table is
/// persisted so the migration runs once.
///
/// # Errors
///
/// Returns an error when the store cannot be read or written.
pub fn load_folder_table(store: &Store) -> Result<FolderTable> {
    if let Some(mut table) = store.get_app_state::<FolderTable>(FOLDER_TABLE_KEY)? {
        table.normalise();
        return Ok(table);
    }
    let mut table = FolderTable::default();
    for conversation in store.list_conversations()? {
        let Some(label) = conversation.folder.as_ref() else {
            continue;
        };
        if table.get(label).is_none() {
            let order = u32::try_from(table.folders.len()).unwrap_or(u32::MAX);
            table.folders.push(FolderDef::new(label.clone(), order));
        }
        if let Some(folder) = table.get_mut(label) {
            folder.included.push(conversation.id.clone());
        }
    }
    // Migrated folders start alphabetical, matching the old
    // label-only tab order.
    table.folders.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.name.cmp(&b.name))
    });
    table.normalise();
    save_folder_table(store, &table)?;
    Ok(table)
}

/// Persist the folder table (normalised into tab order first).
///
/// # Errors
///
/// Returns an error when the store cannot be written.
pub fn save_folder_table(store: &Store, table: &FolderTable) -> Result<()> {
    let mut table = table.clone();
    table.normalise();
    store.put_app_state(FOLDER_TABLE_KEY, &table)?;
    Ok(())
}

/// Keep the legacy label in sync: it names the first folder (in
/// tab order) explicitly including the conversation, or `None`.
fn sync_legacy_label(store: &Store, table: &FolderTable, conversation_id: &str) -> Result<()> {
    if let Some(mut conversation) = find_conversation(store, conversation_id)? {
        let label = table
            .explicit_folders_of(conversation_id)
            .into_iter()
            .next();
        if conversation.folder != label {
            conversation.folder = label;
            store.put_conversation(&conversation)?;
        }
    }
    Ok(())
}

/// Ensure a folder exists in the table (creating it unpinned,
/// manual, at the end of the unpinned group), returning its
/// canonical name. Enforces [`FOLDER_MAX_COUNT`] for new
/// folders only.
fn ensure_folder(table: &mut FolderTable, name: &str) -> Result<String> {
    let validated = validate_folder_name(name)?;
    if let Some(existing) = table.get(&validated) {
        return Ok(existing.name.clone());
    }
    if table.folders.len() >= FOLDER_MAX_COUNT {
        return Err(MessagingError::Invalid(format!(
            "at most {FOLDER_MAX_COUNT} folders"
        )));
    }
    let order = u32::try_from(table.folders.iter().filter(|folder| !folder.pinned).count())
        .unwrap_or(u32::MAX);
    table.folders.push(FolderDef::new(validated.clone(), order));
    table.normalise();
    Ok(validated)
}

/// Create an empty folder (or return the existing one of that
/// name). Empty folders list as tabs with a zero count.
///
/// # Errors
///
/// Returns an error for an invalid name or when the folder cap
/// is reached.
pub fn create_folder(store: &Store, name: &str) -> Result<String> {
    let mut table = load_folder_table(store)?;
    let canonical = ensure_folder(&mut table, name)?;
    save_folder_table(store, &table)?;
    Ok(canonical)
}

/// List all folders in tab order (pinned first, then
/// `sort_order`), with per-folder conversation and unread
/// counts over explicit + rule membership. Empty folders are
/// listed; unfiled conversations are not a folder.
///
/// # Errors
///
/// Returns an error when the store cannot be read.
pub fn list_folders(store: &Store) -> Result<Vec<FolderSummary>> {
    let table = load_folder_table(store)?;
    let conversations = store.list_conversations()?;
    let mut summaries = Vec::with_capacity(table.folders.len());
    for folder in &table.folders {
        let mut summary = FolderSummary {
            name: folder.name.clone(),
            pinned: folder.pinned,
            sort_order: folder.sort_order,
            rule_code: folder.rules.code(),
            conversation_count: 0,
            archived_count: 0,
            unread_count: 0,
        };
        for conversation in &conversations {
            if conversation.archived {
                if folder.included.iter().any(|id| id == &conversation.id)
                    && !folder.excluded.iter().any(|id| id == &conversation.id)
                {
                    summary.archived_count += 1;
                }
            } else if folder.contains(conversation) {
                summary.conversation_count += 1;
                if !conversation.muted {
                    summary.unread_count += conversation.unread_count;
                }
            }
        }
        summaries.push(summary);
    }
    Ok(summaries)
}

/// Add a conversation to a folder without removing it from any
/// other folder (multi-folder). Creates the folder if needed
/// and clears any explicit exclusion, so re-adding a chat a
/// rule folder had excluded brings it back.
///
/// # Errors
///
/// Returns an error for an invalid folder name or an unknown
/// conversation id.
pub fn add_to_folder(store: &Store, conversation_id: &str, folder: &str) -> Result<()> {
    if find_conversation(store, conversation_id)?.is_none() {
        return Err(MessagingError::Invalid(format!(
            "unknown conversation: {conversation_id}"
        )));
    }
    let mut table = load_folder_table(store)?;
    let canonical = ensure_folder(&mut table, folder)?;
    if let Some(def) = table.get_mut(&canonical) {
        def.excluded.retain(|id| id != conversation_id);
        if !def.included.iter().any(|id| id == conversation_id) {
            def.included.push(conversation_id.to_string());
        }
    }
    save_folder_table(store, &table)?;
    sync_legacy_label(store, &table, conversation_id)
}

/// Remove a conversation from one folder, leaving its other
/// folders untouched. Removing from a rule folder records an
/// explicit exclusion when the rules would re-include it, so
/// the removal sticks; the exclusion clears on re-add or when
/// the rules change.
///
/// # Errors
///
/// Returns an error for an unknown folder or conversation id.
pub fn remove_from_folder(store: &Store, conversation_id: &str, folder: &str) -> Result<()> {
    let Some(conversation) = find_conversation(store, conversation_id)? else {
        return Err(MessagingError::Invalid(format!(
            "unknown conversation: {conversation_id}"
        )));
    };
    let mut table = load_folder_table(store)?;
    let Some(def) = table.get_mut(folder) else {
        return Err(MessagingError::Invalid(format!("unknown folder: {folder}")));
    };
    def.included.retain(|id| id != conversation_id);
    if def.rules.matches(&conversation) && !def.excluded.iter().any(|id| id == conversation_id) {
        def.excluded.push(conversation_id.to_string());
    }
    save_folder_table(store, &table)?;
    sync_legacy_label(store, &table, conversation_id)
}

/// Move a conversation into a folder exclusively, or out of
/// folders entirely (`folder = None` — the conversation becomes
/// unfiled). Exclusive means explicit membership in every other
/// folder is dropped; rule folders may still auto-include it
/// unless excluded there. Use [`add_to_folder`] for
/// multi-folder membership.
///
/// # Errors
///
/// Returns an error for an invalid folder name or an unknown
/// conversation id.
pub fn move_conversation(store: &Store, conversation_id: &str, folder: Option<&str>) -> Result<()> {
    if find_conversation(store, conversation_id)?.is_none() {
        return Err(MessagingError::Invalid(format!(
            "unknown conversation: {conversation_id}"
        )));
    }
    let mut table = load_folder_table(store)?;
    let canonical = folder
        .map(|name| ensure_folder(&mut table, name))
        .transpose()?;
    for def in &mut table.folders {
        def.included.retain(|id| id != conversation_id);
        if canonical
            .as_deref()
            .is_some_and(|name| def.name.eq_ignore_ascii_case(name))
        {
            def.excluded.retain(|id| id != conversation_id);
            def.included.push(conversation_id.to_string());
        }
    }
    save_folder_table(store, &table)?;
    sync_legacy_label(store, &table, conversation_id)
}

/// Rename a folder in the table and on every legacy label.
/// Renaming onto an existing folder merges into it (explicit
/// memberships union, exclusions union, target keeps its pin,
/// order and rules). Returns how many conversations were
/// explicitly in the renamed folder.
///
/// # Errors
///
/// Returns an error for an invalid new name or an unknown
/// folder.
pub fn rename_folder(store: &Store, old_name: &str, new_name: &str) -> Result<usize> {
    let new_name = validate_folder_name(new_name)?;
    let mut table = load_folder_table(store)?;
    let Some(position) = table
        .folders
        .iter()
        .position(|folder| folder.name.eq_ignore_ascii_case(old_name))
    else {
        return Err(MessagingError::Invalid(format!(
            "unknown folder: {old_name}"
        )));
    };
    let moved = table.folders[position].included.len();
    if table.folders[position].name.eq_ignore_ascii_case(&new_name) {
        // Same folder, new casing.
        table.folders[position].name = new_name;
    } else if table.get(&new_name).is_some() {
        let source = table.folders.remove(position);
        if let Some(target) = table.get_mut(&new_name) {
            for id in source.included {
                if !target.included.contains(&id) {
                    target.included.push(id);
                }
            }
            for id in source.excluded {
                if !target.excluded.contains(&id) {
                    target.excluded.push(id);
                }
            }
        }
    } else {
        table.folders[position].name = new_name;
    }
    save_folder_table(store, &table)?;
    // Legacy labels follow: re-sync every conversation that
    // named the old folder.
    for conversation in store.list_conversations()? {
        if conversation
            .folder
            .as_deref()
            .is_some_and(|folder| folder.eq_ignore_ascii_case(old_name))
        {
            sync_legacy_label(store, &table, &conversation.id)?;
        }
    }
    Ok(moved)
}

/// Delete a folder from the table: every conversation in it
/// keeps its other folders (nothing is deleted — the chats
/// stay). Returns how many conversations were explicitly in
/// it. Empty folders delete fine.
///
/// # Errors
///
/// Returns an error for an unknown folder.
pub fn delete_folder(store: &Store, name: &str) -> Result<usize> {
    let mut table = load_folder_table(store)?;
    let Some(position) = table
        .folders
        .iter()
        .position(|folder| folder.name.eq_ignore_ascii_case(name))
    else {
        return Err(MessagingError::Invalid(format!("unknown folder: {name}")));
    };
    let removed = table.folders.remove(position);
    let count = removed.included.len();
    save_folder_table(store, &table)?;
    for conversation_id in &removed.included {
        sync_legacy_label(store, &table, conversation_id)?;
    }
    Ok(count)
}

/// Pin or unpin a folder. Pinned folders list before unpinned
/// ones; pinning puts the folder at the end of the pinned
/// group, unpinning at the start of the unpinned group, so the
/// tab moves visibly instead of jumping to a stale slot.
///
/// # Errors
///
/// Returns an error for an unknown folder.
pub fn set_folder_pinned(store: &Store, name: &str, pinned: bool) -> Result<()> {
    let mut table = load_folder_table(store)?;
    if table.get(name).is_none() {
        return Err(MessagingError::Invalid(format!("unknown folder: {name}")));
    }
    if table
        .get(name)
        .is_some_and(|folder| folder.pinned == pinned)
    {
        return Ok(());
    }
    // Park the folder at the edge of its new group, then let
    // normalise renumber.
    let edge = if pinned {
        u32::try_from(table.folders.iter().filter(|f| f.pinned).count()).unwrap_or(u32::MAX)
    } else {
        0
    };
    if !pinned {
        for folder in table.folders.iter_mut().filter(|f| !f.pinned) {
            folder.sort_order = folder.sort_order.saturating_add(1);
        }
    }
    if let Some(def) = table.get_mut(name) {
        def.pinned = pinned;
        def.sort_order = edge;
    }
    save_folder_table(store, &table)
}

/// Move a folder one tab left (`delta = -1`) or right
/// (`delta = 1`) within its pin group. Moving past either end
/// is a no-op, not an error — the tab is already where the
/// user pushed it. Returns whether the order changed.
///
/// # Errors
///
/// Returns an error for an unknown folder.
pub fn reorder_folder(store: &Store, name: &str, delta: i32) -> Result<bool> {
    let mut table = load_folder_table(store)?;
    let Some(position) = table
        .folders
        .iter()
        .position(|folder| folder.name.eq_ignore_ascii_case(name))
    else {
        return Err(MessagingError::Invalid(format!("unknown folder: {name}")));
    };
    if delta == 0 {
        return Ok(false);
    }
    let pinned = table.folders[position].pinned;
    let step: isize = if delta < 0 { -1 } else { 1 };
    let target = position.checked_add_signed(step);
    let Some(target) = target.filter(|&index| {
        table
            .folders
            .get(index)
            .is_some_and(|folder| folder.pinned == pinned)
    }) else {
        return Ok(false);
    };
    table.folders.swap(position, target);
    // Swap sort orders too, so normalise keeps the new order
    // instead of sorting it back.
    let (a, b) = (
        table.folders[position].sort_order,
        table.folders[target].sort_order,
    );
    table.folders[position].sort_order = b;
    table.folders[target].sort_order = a;
    save_folder_table(store, &table)?;
    Ok(true)
}

/// Move a folder to an absolute tab index within its pin group
/// (clamped to the group). Returns whether the order changed.
///
/// # Errors
///
/// Returns an error for an unknown folder.
pub fn move_folder_to(store: &Store, name: &str, index: usize) -> Result<bool> {
    let mut table = load_folder_table(store)?;
    let Some(position) = table
        .folders
        .iter()
        .position(|folder| folder.name.eq_ignore_ascii_case(name))
    else {
        return Err(MessagingError::Invalid(format!("unknown folder: {name}")));
    };
    let pinned = table.folders[position].pinned;
    let group_start = table
        .folders
        .iter()
        .position(|folder| folder.pinned == pinned)
        .unwrap_or(0);
    let group_len = table
        .folders
        .iter()
        .filter(|folder| folder.pinned == pinned)
        .count();
    let target = group_start + index.min(group_len.saturating_sub(1));
    if target == position {
        return Ok(false);
    }
    let folder = table.folders.remove(position);
    table.folders.insert(target, folder);
    // Renumber the group in list order so normalise preserves it.
    for (next, def) in (0u32..).zip(table.folders.iter_mut().filter(|f| f.pinned == pinned)) {
        def.sort_order = next;
    }
    save_folder_table(store, &table)?;
    Ok(true)
}

/// Replace a folder's auto-include rules. Changing rules
/// clears explicit exclusions (they were recorded against the
/// old rules) but keeps explicit includes.
///
/// # Errors
///
/// Returns an error for an unknown folder or an unknown rule
/// kind.
pub fn set_folder_rules(store: &Store, name: &str, rules: FolderRules) -> Result<()> {
    for kind in &rules.kinds {
        if !matches!(kind.as_str(), "direct" | "group" | "channel") {
            return Err(MessagingError::Invalid(format!(
                "unknown folder rule kind: {kind}"
            )));
        }
    }
    let mut table = load_folder_table(store)?;
    let Some(def) = table.get_mut(name) else {
        return Err(MessagingError::Invalid(format!("unknown folder: {name}")));
    };
    def.rules = rules;
    def.excluded.clear();
    save_folder_table(store, &table)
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

    fn names(store: &Store) -> Vec<String> {
        list_folders(store)
            .unwrap()
            .into_iter()
            .map(|folder| folder.name)
            .collect()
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

        // Move two chats into "work", one into "family". Tab
        // order is creation order now (reorderable), not alpha.
        move_conversation(&store, "c1", Some("  work ")).unwrap();
        move_conversation(&store, "c2", Some("work")).unwrap();
        move_conversation(&store, "c3", Some("family")).unwrap();
        let folders = list_folders(&store).unwrap();
        assert_eq!(folders.len(), 2);
        assert_eq!(folders[0].name, "work");
        assert_eq!(folders[0].conversation_count, 2);
        assert_eq!(folders[0].unread_count, 2);
        assert_eq!(folders[1].name, "family");
        assert_eq!(folders[1].conversation_count, 1);
        assert_eq!(folders[1].unread_count, 1);

        // Rename keeps counts and position.
        assert_eq!(rename_folder(&store, "work", "job").unwrap(), 2);
        assert_eq!(names(&store), ["job", "family"]);
        // Delete: chats survive, unfiled.
        assert_eq!(delete_folder(&store, "job").unwrap(), 2);
        assert_eq!(names(&store), ["family"]);
        let c1 = find_conversation(&store, "c1").unwrap().unwrap();
        assert_eq!(c1.folder, None);

        // Moving out explicitly also unfiles, and the empty
        // folder stays as a tab until deleted (folder table).
        move_conversation(&store, "c3", None).unwrap();
        assert_eq!(names(&store), ["family"]);
        assert_eq!(list_folders(&store).unwrap()[0].conversation_count, 0);
        assert_eq!(delete_folder(&store, "family").unwrap(), 0);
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
        assert!(delete_folder(&store, "nope").is_err());
        assert!(archive_conversation(&store, "missing", true).is_err());
        assert!(add_to_folder(&store, "missing", "work").is_err());
        assert!(remove_from_folder(&store, "c1", "nope").is_err());
        assert!(set_folder_pinned(&store, "nope", true).is_err());
        assert!(reorder_folder(&store, "nope", 1).is_err());
        assert!(set_folder_rules(&store, "nope", FolderRules::manual()).is_err());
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
        add_to_folder(&store, "c2", "work").unwrap();
        add_to_folder(&store, "c3", "WORK").unwrap();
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
    fn multi_folder_membership_and_exclusive_move() {
        let (store, path) = test_store();
        store
            .put_conversation(&conversation("c1", None, 1, false))
            .unwrap();
        add_to_folder(&store, "c1", "work").unwrap();
        add_to_folder(&store, "c1", "family").unwrap();
        let table = load_folder_table(&store).unwrap();
        assert_eq!(table.explicit_folders_of("c1"), ["work", "family"]);
        let c1 = find_conversation(&store, "c1").unwrap().unwrap();
        assert!(matches_filter_in_table(&table, &c1, "work"));
        assert!(matches_filter_in_table(&table, &c1, "family"));
        // Legacy label names the first folder only.
        assert_eq!(c1.folder.as_deref(), Some("work"));
        // Removing from one leaves the other.
        remove_from_folder(&store, "c1", "work").unwrap();
        let table = load_folder_table(&store).unwrap();
        assert_eq!(table.explicit_folders_of("c1"), ["family"]);
        assert_eq!(
            find_conversation(&store, "c1")
                .unwrap()
                .unwrap()
                .folder
                .as_deref(),
            Some("family")
        );
        // Exclusive move drops the rest.
        add_to_folder(&store, "c1", "work").unwrap();
        move_conversation(&store, "c1", Some("solo")).unwrap();
        let table = load_folder_table(&store).unwrap();
        assert_eq!(table.explicit_folders_of("c1"), ["solo"]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rules_auto_include_and_exclusion_wins() {
        let (store, path) = test_store();
        let mut group = conversation("g1", None, 0, false);
        group.kind = "group".to_string();
        let mut group2 = conversation("g2", None, 3, false);
        group2.kind = "group".to_string();
        store.put_conversation(&group).unwrap();
        store.put_conversation(&group2).unwrap();
        store
            .put_conversation(&conversation("d1", None, 5, false))
            .unwrap();
        create_folder(&store, "teams").unwrap();
        set_folder_rules(&store, "teams", FolderRules::from_code("groups")).unwrap();
        let folders = list_folders(&store).unwrap();
        assert_eq!(
            folders[0].conversation_count, 2,
            "both groups auto-included"
        );
        assert_eq!(folders[0].rule_code, "groups");
        // Excluding one group sticks despite the rule.
        remove_from_folder(&store, "g1", "teams").unwrap();
        assert_eq!(list_folders(&store).unwrap()[0].conversation_count, 1);
        let table = load_folder_table(&store).unwrap();
        assert!(!matches_filter_in_table(&table, &group, "teams"));
        assert!(matches_filter_in_table(&table, &group2, "teams"));
        // Re-adding clears the exclusion.
        add_to_folder(&store, "g1", "teams").unwrap();
        assert_eq!(list_folders(&store).unwrap()[0].conversation_count, 2);
        // Unread rule skips muted and read chats.
        create_folder(&store, "hot").unwrap();
        set_folder_rules(&store, "hot", FolderRules::from_code("unread")).unwrap();
        let hot = list_folders(&store)
            .unwrap()
            .into_iter()
            .find(|folder| folder.name == "hot")
            .unwrap();
        assert_eq!(hot.conversation_count, 2, "g2 + d1 unread, g1 read");
        // Unknown rule kind is refused, manual matches nothing.
        let bad = FolderRules {
            kinds: vec!["spaceship".to_string()],
            ..FolderRules::default()
        };
        assert!(set_folder_rules(&store, "hot", bad).is_err());
        assert!(!FolderRules::manual().matches(&group2));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reorder_and_pin_tab_order() {
        let (store, path) = test_store();
        for name in ["alpha", "beta", "gamma"] {
            create_folder(&store, name).unwrap();
        }
        assert_eq!(names(&store), ["alpha", "beta", "gamma"]);
        assert!(reorder_folder(&store, "gamma", -1).unwrap());
        assert_eq!(names(&store), ["alpha", "gamma", "beta"]);
        assert!(
            !reorder_folder(&store, "alpha", -1).unwrap(),
            "already first"
        );
        assert!(move_folder_to(&store, "beta", 0).unwrap());
        assert_eq!(names(&store), ["beta", "alpha", "gamma"]);
        // Pin jumps ahead of unpinned regardless of order.
        set_folder_pinned(&store, "gamma", true).unwrap();
        assert_eq!(names(&store), ["gamma", "beta", "alpha"]);
        assert!(list_folders(&store).unwrap()[0].pinned);
        // Reorder stays inside the pin group.
        assert!(!reorder_folder(&store, "gamma", 1).unwrap());
        assert!(reorder_folder(&store, "alpha", -1).unwrap());
        assert_eq!(names(&store), ["gamma", "alpha", "beta"]);
        // Unpin lands at the start of the unpinned group.
        set_folder_pinned(&store, "gamma", false).unwrap();
        assert_eq!(names(&store), ["gamma", "alpha", "beta"]);
        assert!(!list_folders(&store).unwrap()[0].pinned);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn legacy_labels_migrate_into_table_once() {
        let (store, path) = test_store();
        store
            .put_conversation(&conversation("c1", Some("Work"), 1, false))
            .unwrap();
        store
            .put_conversation(&conversation("c2", Some("family"), 0, false))
            .unwrap();
        store
            .put_conversation(&conversation("c3", Some("work"), 0, false))
            .unwrap();
        // First load migrates: alphabetical, case-insensitive.
        assert_eq!(names(&store), ["family", "Work"]);
        let table = load_folder_table(&store).unwrap();
        assert_eq!(table.explicit_folders_of("c1"), ["Work"]);
        assert_eq!(table.explicit_folders_of("c3"), ["Work"]);
        // Table is persisted: deleting a folder does not
        // resurrect it from the labels on next load.
        delete_folder(&store, "Work").unwrap();
        assert_eq!(names(&store), ["family"]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rename_onto_existing_folder_merges() {
        let (store, path) = test_store();
        store
            .put_conversation(&conversation("c1", None, 0, false))
            .unwrap();
        store
            .put_conversation(&conversation("c2", None, 0, false))
            .unwrap();
        add_to_folder(&store, "c1", "work").unwrap();
        add_to_folder(&store, "c2", "job").unwrap();
        assert_eq!(rename_folder(&store, "work", "job").unwrap(), 1);
        assert_eq!(names(&store), ["job"]);
        assert_eq!(list_folders(&store).unwrap()[0].conversation_count, 2);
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
