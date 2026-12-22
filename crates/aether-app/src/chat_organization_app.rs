//! Folder / mute / archive sync between own linked
//! devices — app wiring over
//! `aether_messaging::chat_organization`.
//!
//! The sync book lives in the encrypted store
//! (`chat_organization_sync`). Local organisation changes
//! (folder create/move/add/rename/delete/pin/reorder/rules,
//! mute/unmute, archive/unarchive — including the automatic
//! unarchive when a message arrives) capture the current
//! state into the book, stamping changed entries, and fan
//! the book out to own devices ratchet-sealed. Receivers
//! merge per entry (last-writer-wins + tombstones) and
//! apply to the folder table, mute book and archive flags;
//! applying never echoes.
//!
//! Conversations are keyed canonically (direct chats by
//! peer identity, group/channel by shared id, Saved
//! Messages as `saved:self`) because local conversation ids
//! differ between devices. Entries for conversations this
//! device does not have yet stay in the book and apply when
//! the row appears (checked on chat-list refresh).
//!
//! Honest limits: sync is best-effort live fan-out — a
//! device offline for every change catches up on the next
//! change or link-approval snapshot, there is no server
//! archive and no DHT mailbox deposit for this frame.
//! Notification profiles are device-local by default and
//! sync only when the user opts in on each device (see
//! `notification_profiles_app`). Pre-sync state is baseline
//! (stamp 0): if two devices organised differently before
//! linking, different folders/mutes union and same-entry
//! conflicts resolve deterministically, not by which
//! device the user touched last before the feature existed.

use aether_messaging::chat_organization::{
    ChatOrganizationBook, SyncedArchive, SyncedFolder, SyncedMute,
};
use aether_messaging::folders::{FolderDef, FolderTable};
use aether_messaging::mute::{MuteBook, MuteState};
use aether_store::records::ConversationRecord;
use tracing::warn;
use uuid::Uuid;

use crate::{AppState, now_millis};

const APP_STATE_BOOK: &str = "chat_organization_sync";
const APP_STATE_UNRESOLVED: &str = "chat_organization_unresolved";
const APP_STATE_PINNED: &str = "pinned_chats";

/// Canonical keys of chats the user pinned to the top of
/// the chat list (Signal "Pinned" section), in the
/// encrypted store. Device-local for now: unlike
/// folder/mute/archive it does not yet ride the linked-
/// device organisation sync book.
pub(crate) fn pinned_keys(state: &AppState) -> std::collections::HashSet<String> {
    state
        .store
        .get_app_state::<Vec<String>>(APP_STATE_PINNED)
        .ok()
        .flatten()
        .unwrap_or_default()
        .into_iter()
        .collect()
}

/// Pin/unpin one conversation; returns the new state.
pub(crate) fn toggle_pinned(state: &AppState, record: &ConversationRecord) -> bool {
    let key = key_for(state, record);
    let mut keys: Vec<String> = state
        .store
        .get_app_state::<Vec<String>>(APP_STATE_PINNED)
        .ok()
        .flatten()
        .unwrap_or_default();
    let now_pinned = if let Some(pos) = keys.iter().position(|held| held == &key) {
        keys.remove(pos);
        false
    } else {
        keys.push(key);
        true
    };
    if let Err(e) = state.store.put_app_state(APP_STATE_PINNED, &keys) {
        warn!("pinned chats: could not persist: {e}");
    }
    now_pinned
}

/// A change the capture diff cannot see on its own (the
/// entry is absent from current state precisely because
/// the user just removed it, and it may predate the book).
pub(crate) enum OrgHint {
    /// This conversation was muted/unmuted to this state.
    Mute(Uuid, MuteState),
    /// This conversation was archived/unarchived to this
    /// state (authoritative for its row during capture).
    Archive(Uuid, bool),
    /// This folder was deleted or renamed away.
    FolderDeleted(String),
}

pub(crate) fn load_book(state: &AppState) -> ChatOrganizationBook {
    state
        .store
        .get_app_state(APP_STATE_BOOK)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_book(state: &AppState, book: &ChatOrganizationBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_BOOK, book) {
        warn!("chat organisation: could not persist sync book: {e}");
    }
}

/// Canonical sync key for a local conversation row.
pub(crate) fn key_for(state: &AppState, record: &ConversationRecord) -> String {
    key_for_with_own(
        state,
        record,
        &crate::linked_devices_app::own_identity_id(state),
    )
}

/// [`key_for`] with the own identity resolved once by the
/// caller. ANR slice A: `own_identity_id` reloads the
/// linked-device book from the encrypted store, and the
/// chat-list refresh keyed every direct row twice (pinned
/// pass + reminder label) — two book decrypts per row on
/// the UI thread at startup.
pub(crate) fn key_for_with_own(state: &AppState, record: &ConversationRecord, own: &str) -> String {
    if record.is_saved_messages {
        return "saved:self".to_string();
    }
    if record.kind == "direct" {
        if let Some(peer) = record
            .members
            .iter()
            .map(|member| state.session.canonical_identity(member))
            .find(|canonical| canonical != own)
        {
            return format!("direct:{peer}");
        }
        // Direct chat with our own identity: no other side
        // to name, key on the row id.
        return format!("direct-id:{}", record.id);
    }
    format!("{}:{}", record.kind, record.id)
}

/// Local conversation id a sync key names here, if the row
/// exists on this device yet.
pub(crate) fn resolve_key(
    state: &AppState,
    key: &str,
    conversations: &[ConversationRecord],
) -> Option<String> {
    let (kind, rest) = key.split_once(':')?;
    match kind {
        "saved" => conversations
            .iter()
            .find(|record| record.is_saved_messages)
            .map(|record| record.id.clone()),
        "direct" => conversations
            .iter()
            .find(|record| {
                record.kind == "direct"
                    && !record.is_saved_messages
                    && record
                        .members
                        .iter()
                        .any(|member| state.session.canonical_identity(member) == rest)
            })
            .map(|record| record.id.clone()),
        // group / channel / direct-id / unknown all carry a
        // conversation id that is shared or becomes known.
        _ => conversations
            .iter()
            .find(|record| record.id == rest)
            .map(|record| record.id.clone()),
    }
}

pub(crate) fn key_for_id(
    state: &AppState,
    conversation_id: &str,
    conversations: &[ConversationRecord],
) -> String {
    conversations
        .iter()
        .find(|record| record.id == conversation_id)
        .map_or_else(
            || format!("unknown:{conversation_id}"),
            |record| key_for(state, record),
        )
}

/// Stamp for a changed entry: a real change (`changed_at`)
/// wins over the previous stamp; a baseline capture keeps
/// the previous stamp (0 for first-seen pre-sync state).
fn next_stamp(changed_at: Option<u64>, previous: u64) -> u64 {
    changed_at.map_or(previous, |now| now.max(previous.saturating_add(1)))
}

/// Capture current folder/mute/archive state into the book.
/// With `changed_at`, entries that differ from the book are
/// stamped as changed then; without it this is the baseline
/// capture (startup / before applying a sibling snapshot /
/// link approval) that records pre-existing state at its
/// old stamp so it unions instead of clobbering.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn capture(
    state: &AppState,
    book: &mut ChatOrganizationBook,
    changed_at: Option<u64>,
    hint: Option<&OrgHint>,
) {
    let conversations = state.store.list_conversations().unwrap_or_default();
    let now = now_millis();

    // Folders: current table entries, plus tombstones for
    // book folders no longer in the table.
    if let Ok(table) = aether_messaging::folders::load_folder_table(&state.store) {
        for folder in &table.folders {
            let current = SyncedFolder {
                name: folder.name.clone(),
                pinned: folder.pinned,
                sort_order: folder.sort_order,
                rules: folder.rules.clone(),
                included: folder
                    .included
                    .iter()
                    .map(|id| key_for_id(state, id, &conversations))
                    .collect(),
                excluded: folder
                    .excluded
                    .iter()
                    .map(|id| key_for_id(state, id, &conversations))
                    .collect(),
                updated_millis: 0,
                deleted: false,
            };
            match book
                .folders
                .iter_mut()
                .find(|entry| entry.name.eq_ignore_ascii_case(&folder.name))
            {
                Some(entry) => {
                    if !entry.same_content(&current) {
                        let stamp = next_stamp(changed_at, entry.updated_millis);
                        *entry = SyncedFolder {
                            updated_millis: stamp,
                            ..current
                        };
                    }
                }
                None => book.folders.push(SyncedFolder {
                    updated_millis: next_stamp(changed_at, 0),
                    ..current
                }),
            }
        }
        for entry in &mut book.folders {
            if !entry.deleted
                && !table
                    .folders
                    .iter()
                    .any(|folder| folder.name.eq_ignore_ascii_case(&entry.name))
            {
                entry.deleted = true;
                entry.updated_millis = next_stamp(changed_at, entry.updated_millis);
            }
        }
    }
    if let Some(OrgHint::FolderDeleted(name)) = hint
        && !book
            .folders
            .iter()
            .any(|entry| entry.name.eq_ignore_ascii_case(name))
    {
        book.folders.push(SyncedFolder {
            name: name.clone(),
            pinned: false,
            sort_order: 0,
            rules: aether_messaging::folders::FolderRules::manual(),
            included: Vec::new(),
            excluded: Vec::new(),
            updated_millis: next_stamp(changed_at, 0),
            deleted: true,
        });
    }

    // Mutes: current book entries, plus explicit unmute
    // tombstones for entries that vanished. An expired
    // timed mute is not a user unmute — its deadline
    // already unmutes every device at the same moment, so
    // the entry is kept as-is.
    let mute_book = crate::notification_profiles_app::mute_book_snapshot(state);
    let mut current_mutes: Vec<(String, MuteState)> = mute_book
        .entries()
        .map(|(id, mute_state)| (key_for_id(state, id, &conversations), mute_state))
        .collect();
    if let Some(OrgHint::Mute(id, mute_state)) = hint {
        let key = key_for_id(state, &id.to_string(), &conversations);
        current_mutes.retain(|(existing, _)| existing != &key);
        current_mutes.push((key, *mute_state));
    }
    for (key, mute_state) in &current_mutes {
        match book.mutes.iter_mut().find(|entry| &entry.key == key) {
            Some(entry) => {
                if entry.state != *mute_state {
                    entry.state = *mute_state;
                    entry.updated_millis = next_stamp(changed_at, entry.updated_millis);
                } else if matches!(hint, Some(OrgHint::Mute(_, _)))
                    && changed_at.is_some()
                    && hint_key_matches(state, hint, key, &conversations)
                {
                    // Re-asserting the same state (e.g.
                    // unmute tapped here while a sibling
                    // still holds a stale mute) must win.
                    entry.updated_millis = next_stamp(changed_at, entry.updated_millis);
                }
            }
            None => book.mutes.push(SyncedMute {
                key: key.clone(),
                state: *mute_state,
                updated_millis: next_stamp(changed_at, 0),
            }),
        }
    }
    for entry in &mut book.mutes {
        if entry.state != MuteState::Unmuted
            && !current_mutes.iter().any(|(key, _)| key == &entry.key)
            && !matches!(entry.state, MuteState::Until(until) if until <= now)
        {
            entry.state = MuteState::Unmuted;
            entry.updated_millis = next_stamp(changed_at, entry.updated_millis);
        }
    }

    // Archives: every conversation row's flag. Entries for
    // conversations deleted here stay in the book (the row
    // may still exist on a sibling). Own identity and the
    // hint's key resolve once, not per row: `key_for`
    // reloads the linked-device book (see
    // `key_for_with_own`), and the hint key is the same
    // for every row.
    let own = crate::linked_devices_app::own_identity_id(state);
    let hint_key = match hint {
        Some(OrgHint::Mute(id, _) | OrgHint::Archive(id, _)) => {
            Some(key_for_id(state, &id.to_string(), &conversations))
        }
        _ => None,
    };
    let archive_hint = match hint {
        Some(OrgHint::Archive(_, archived)) => Some(*archived),
        _ => None,
    };
    for record in &conversations {
        let key = key_for_with_own(state, record, &own);
        // The hint's archived flag is authoritative for its
        // row: the caller just wrote it, and a row read that
        // raced that write must not re-stamp the old state
        // as the newest sync entry.
        let hint_matches = hint_key.as_deref() == Some(key.as_str());
        let hinted_archived = if hint_matches { archive_hint } else { None };
        let archived = hinted_archived.unwrap_or(record.archived);
        if let Some(entry) = book.archives.iter_mut().find(|entry| entry.key == key) {
            if entry.archived != archived {
                entry.archived = archived;
                entry.updated_millis = next_stamp(changed_at, entry.updated_millis);
            } else if changed_at.is_some() && hint_matches {
                entry.updated_millis = next_stamp(changed_at, entry.updated_millis);
            }
        } else {
            // Only archived rows and hinted rows need an
            // entry; an unarchived row with no entry is
            // the default everywhere.
            let hinted = hint_matches;
            if archived || hinted {
                book.archives.push(SyncedArchive {
                    key,
                    archived,
                    updated_millis: next_stamp(changed_at, 0),
                });
            }
        }
    }
}

fn hint_key_matches(
    state: &AppState,
    hint: Option<&OrgHint>,
    key: &str,
    conversations: &[ConversationRecord],
) -> bool {
    let Some(OrgHint::Mute(id, _) | OrgHint::Archive(id, _)) = hint else {
        return false;
    };
    key_for_id(state, &id.to_string(), conversations) == key
}

/// Baseline capture at startup: record pre-existing
/// organisation at its old stamp so a sibling snapshot
/// unions with it instead of replacing it, and later local
/// changes diff against a known book.
pub(crate) fn baseline_capture(state: &AppState) {
    let mut book = load_book(state);
    capture(state, &mut book, None, None);
    save_book(state, &book);
}

/// A local organisation change happened: capture it with a
/// fresh stamp and fan the book out to own devices.
pub(crate) fn note_local_change(state: &AppState, hint: Option<&OrgHint>) {
    let mut book = load_book(state);
    capture(state, &mut book, Some(now_millis()), hint);
    save_book(state, &book);
    crate::linked_devices_app::sync_chat_organization_to_own_devices(state, &book);
}

/// Capture + return the book for the link-approval
/// snapshot (a newly linked device starts with this
/// organisation; stamps ride along so it cannot overwrite
/// a newer change on another sibling).
pub(crate) fn snapshot_for_link(state: &AppState) -> ChatOrganizationBook {
    let mut book = load_book(state);
    capture(state, &mut book, None, None);
    save_book(state, &book);
    book
}

/// Apply a sibling's book: validate, refuse far-future
/// stamps (wrong-clock poison), baseline-capture local
/// state first so local-only entries union, merge, apply.
/// Returns whether anything changed. Never echoes.
pub(crate) fn apply_synced(state: &AppState, remote: &ChatOrganizationBook) -> bool {
    if !remote.validate() {
        warn!("chat organisation: malformed sync book; dropped");
        return false;
    }
    // Same clock-skew guard as privacy settings sync.
    if remote.newest_stamp() > now_millis().saturating_add(24 * 60 * 60 * 1_000) {
        warn!("chat organisation: sync book stamped in the future; dropped");
        return false;
    }
    let mut book = load_book(state);
    capture(state, &mut book, None, None);
    let changed = book.merge(remote);
    save_book(state, &book);
    if changed {
        apply_book(state, &book);
    }
    changed
}

/// Write the book into the folder table, mute book and
/// archive flags. Keys that do not resolve to a local row
/// yet are remembered and re-applied when the row appears.
fn apply_book(state: &AppState, book: &ChatOrganizationBook) {
    let conversations = state.store.list_conversations().unwrap_or_default();
    let mut unresolved: Vec<String> = Vec::new();
    let mut resolve = |key: &str| -> Option<String> {
        let found = resolve_key(state, key, &conversations);
        if found.is_none() && !unresolved.iter().any(|existing| existing == key) {
            unresolved.push(key.to_string());
        }
        found
    };

    let table = FolderTable {
        folders: book
            .folders
            .iter()
            .filter(|folder| !folder.deleted)
            .map(|folder| FolderDef {
                name: folder.name.clone(),
                pinned: folder.pinned,
                sort_order: folder.sort_order,
                rules: folder.rules.clone(),
                included: folder
                    .included
                    .iter()
                    .filter_map(|key| resolve(key))
                    .collect(),
                excluded: folder
                    .excluded
                    .iter()
                    .filter_map(|key| resolve(key))
                    .collect(),
            })
            .collect(),
    };
    if let Err(e) = aether_messaging::folders::save_folder_table(&state.store, &table) {
        warn!("chat organisation: could not apply folder table: {e}");
    }
    // Legacy labels follow the first explicit folder.
    for record in &conversations {
        let label = table.explicit_folders_of(&record.id).into_iter().next();
        if record.folder != label {
            let mut updated = record.clone();
            updated.folder = label;
            if let Err(e) = state.store.put_conversation(&updated) {
                warn!("chat organisation: could not sync folder label: {e}");
            }
        }
    }

    let mut mute_book = MuteBook::new();
    for entry in &book.mutes {
        if let Some(id) = resolve(&entry.key) {
            mute_book.set_state(&id, entry.state);
        }
    }
    crate::notification_profiles_app::apply_synced_mute_book(state, &mute_book);

    for record in &conversations {
        let key = key_for(state, record);
        if let Some(entry) = book.archives.iter().find(|entry| entry.key == key)
            && entry.archived != record.archived
        {
            let mut updated = record.clone();
            updated.archived = entry.archived;
            if let Err(e) = state.store.put_conversation(&updated) {
                warn!("chat organisation: could not apply archive flag: {e}");
            }
        }
    }
    // Archive entries naming rows we do not have yet.
    for entry in &book.archives {
        let _ = resolve(&entry.key);
    }

    if let Err(e) = state.store.put_app_state(APP_STATE_UNRESOLVED, &unresolved) {
        warn!("chat organisation: could not persist unresolved keys: {e}");
    }
}

/// Re-apply the book when a conversation row that synced
/// organisation was waiting for has appeared. Cheap when
/// nothing is unresolved (one app-state read).
pub(crate) fn reapply_if_needed(state: &AppState) {
    let unresolved: Vec<String> = state
        .store
        .get_app_state(APP_STATE_UNRESOLVED)
        .ok()
        .flatten()
        .unwrap_or_default();
    if unresolved.is_empty() {
        return;
    }
    let conversations = state.store.list_conversations().unwrap_or_default();
    if unresolved
        .iter()
        .any(|key| resolve_key(state, key, &conversations).is_some())
    {
        let book = load_book(state);
        apply_book(state, &book);
    }
}
