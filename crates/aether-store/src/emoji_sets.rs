//! Custom reaction emoji sets.
//!
//! A set is a user-defined, named list of unicode emoji for the
//! reaction picker. Sets are local-only data in the encrypted
//! store: the emoji themselves travel to the peer over the
//! existing `ReactionFrame` (a free-form string), so a set never
//! leaves the device, needs no wire change, and is never sent in
//! the clear — the reaction itself still rides the Double Ratchet
//! like every other reaction.
//!
//! Rules, enforced here so the UI cannot break them:
//! * the built-in set (`"builtin"`, the six default emoji) always
//!   exists, is listed first, and can never be deleted or renamed;
//! * a set has a non-empty name (at most [`MAX_SET_NAME_CHARS`]
//!   characters) and 1–[`MAX_EMOJI_PER_SET`] emoji;
//! * set names are unique (case-insensitive, ignoring surrounding
//!   whitespace);
//! * deleting the active set falls the picker back to the
//!   built-in set;
//! * the active set id lives on [`SettingsRecord`] so it survives
//!   restarts and rekeys with the rest of settings.
//!
//! Image-based custom emoji (sticker-like reaction images) are
//! deliberately out of scope: they would need image transfer plus
//! receiver-side bytes, a different feature.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::records::{BUILTIN_EMOJI, BUILTIN_EMOJI_SET_ID, BUILTIN_EMOJI_SET_NAME, EmojiSetRecord};
use crate::{Result, Store, StoreError};

/// Most emoji one set may hold.
pub const MAX_EMOJI_PER_SET: usize = 12;

/// Most characters in a set name.
pub const MAX_SET_NAME_CHARS: usize = 32;

/// Unix millis now (0 when the clock is unavailable — never
/// panics, so a broken clock cannot break set creation).
fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

/// The built-in set record: the six default emoji, in picker
/// order. Materialised into the store by
/// [`ensure_builtin_emoji_set`] on first use.
#[must_use]
pub fn builtin_emoji_set() -> EmojiSetRecord {
    EmojiSetRecord {
        set_id: BUILTIN_EMOJI_SET_ID.to_string(),
        name: BUILTIN_EMOJI_SET_NAME.to_string(),
        emoji: BUILTIN_EMOJI.map(str::to_string).to_vec(),
        builtin: true,
        created_millis: 0,
    }
}

/// Insert the built-in set when it is missing (fresh install, or
/// a store created before custom emoji sets existed). A no-op
/// when it is already there.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn ensure_builtin_emoji_set(store: &Store) -> Result<()> {
    if store.get_emoji_set(BUILTIN_EMOJI_SET_ID)?.is_none() {
        store.put_emoji_set(&builtin_emoji_set())?;
    }
    Ok(())
}

/// All emoji sets, built-in first, then user sets oldest first.
/// The built-in set is created on first call, so the list is
/// never empty.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn list_emoji_sets(store: &Store) -> Result<Vec<EmojiSetRecord>> {
    ensure_builtin_emoji_set(store)?;
    let mut sets = store.list_emoji_sets()?;
    sets.sort_by_key(|set| (!set.builtin, set.created_millis, set.set_id.clone()));
    Ok(sets)
}

/// Split free-form emoji text into the emoji list: entries are
/// separated by whitespace and/or commas, surrounding whitespace
/// is trimmed, empty entries are dropped, and duplicates are
/// removed keeping the first occurrence (picker order is the
/// order typed).
#[must_use]
pub fn parse_emoji_list(text: &str) -> Vec<String> {
    let mut emoji: Vec<String> = Vec::new();
    for entry in text.split(|c: char| c.is_whitespace() || c == ',') {
        let entry = entry.trim();
        if entry.is_empty() || emoji.iter().any(|seen| seen == entry) {
            continue;
        }
        emoji.push(entry.to_string());
    }
    emoji
}

/// Validate a set name: trimmed, non-empty, within the length
/// limit, and not already used by another set (case-insensitive).
/// Returns the trimmed name.
fn validate_set_name(store: &Store, name: &str, exclude_set_id: Option<&str>) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        return Err(StoreError::Invalid(
            "Emoji set name must not be empty.".to_string(),
        ));
    }
    if name.chars().count() > MAX_SET_NAME_CHARS {
        return Err(StoreError::Invalid(format!(
            "Emoji set name must be at most {MAX_SET_NAME_CHARS} characters."
        )));
    }
    for set in list_emoji_sets(store)? {
        if Some(set.set_id.as_str()) == exclude_set_id {
            continue;
        }
        if set.name.trim().eq_ignore_ascii_case(name) {
            return Err(StoreError::Invalid(format!(
                "An emoji set named \"{name}\" already exists."
            )));
        }
    }
    Ok(name.to_string())
}

/// Validate an emoji list: at least one emoji, at most
/// [`MAX_EMOJI_PER_SET`].
fn validate_emoji(emoji: &[String]) -> Result<()> {
    if emoji.is_empty() {
        return Err(StoreError::Invalid(
            "Emoji set must contain at least one emoji.".to_string(),
        ));
    }
    if emoji.len() > MAX_EMOJI_PER_SET {
        return Err(StoreError::Invalid(format!(
            "Emoji set holds at most {MAX_EMOJI_PER_SET} emoji."
        )));
    }
    Ok(())
}

/// A stable id for a new set: creation millis plus a slug of the
/// name, so two sets created in the same millisecond still differ
/// (their names differ — duplicates are rejected).
fn new_set_id(name: &str, created_millis: u64) -> String {
    let slug: String = name
        .trim()
        .to_lowercase()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(16)
        .collect();
    let slug = if slug.is_empty() {
        "set".to_string()
    } else {
        slug
    };
    format!("emoji-set-{created_millis}-{slug}")
}

/// Create a set from a name and free-form emoji text (see
/// [`parse_emoji_list`]). Returns the stored record.
///
/// # Errors
///
/// Returns an error when the name is empty, too long, or already
/// used, or when the emoji list is empty or over the limit, or
/// when the operation fails.
pub fn create_emoji_set(store: &Store, name: &str, emoji_text: &str) -> Result<EmojiSetRecord> {
    let name = validate_set_name(store, name, None)?;
    let emoji = parse_emoji_list(emoji_text);
    validate_emoji(&emoji)?;
    let created_millis = now_millis();
    let set = EmojiSetRecord {
        set_id: new_set_id(&name, created_millis),
        name,
        emoji,
        builtin: false,
        created_millis,
    };
    store.put_emoji_set(&set)?;
    Ok(set)
}

/// Rename a set. The built-in set can never be renamed — it is
/// the fixed default. Returns the updated record.
///
/// # Errors
///
/// Returns an error when the set does not exist, when it is the
/// built-in set, when the new name is empty, too long, or already
/// used, or when the operation fails.
pub fn rename_emoji_set(store: &Store, set_id: &str, new_name: &str) -> Result<EmojiSetRecord> {
    if set_id == BUILTIN_EMOJI_SET_ID {
        return Err(StoreError::Invalid(
            "The built-in Default set cannot be renamed.".to_string(),
        ));
    }
    let mut set = store
        .get_emoji_set(set_id)?
        .ok_or_else(|| StoreError::NotFound(format!("emoji set {set_id}")))?;
    set.name = validate_set_name(store, new_name, Some(set_id))?;
    store.put_emoji_set(&set)?;
    Ok(set)
}

/// Delete a set. The built-in set can never be deleted. Deleting
/// the active set falls the picker back to the built-in set.
///
/// # Errors
///
/// Returns an error when the set is the built-in set or when the
/// operation fails. Deleting a set that does not exist is a
/// no-op.
pub fn delete_emoji_set(store: &Store, set_id: &str) -> Result<()> {
    if set_id == BUILTIN_EMOJI_SET_ID {
        return Err(StoreError::Invalid(
            "The built-in Default set cannot be deleted.".to_string(),
        ));
    }
    store.delete_emoji_set(set_id)?;
    let settings = store.settings()?;
    if settings.active_emoji_set_id == set_id {
        let mut settings = settings;
        settings.active_emoji_set_id = BUILTIN_EMOJI_SET_ID.to_string();
        store.put_settings(&settings)?;
    }
    Ok(())
}

/// Make `set_id` the set the reaction picker shows.
///
/// # Errors
///
/// Returns an error when the set does not exist or when the
/// operation fails.
pub fn set_active_emoji_set(store: &Store, set_id: &str) -> Result<()> {
    ensure_builtin_emoji_set(store)?;
    if store.get_emoji_set(set_id)?.is_none() {
        return Err(StoreError::NotFound(format!("emoji set {set_id}")));
    }
    let mut settings = store.settings()?;
    settings.active_emoji_set_id = set_id.to_string();
    store.put_settings(&settings)?;
    Ok(())
}

/// The set the reaction picker shows: the active set, or the
/// built-in set when the stored active id points at a set that no
/// longer exists (a deleted set's id lingering in settings).
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn active_emoji_set(store: &Store) -> Result<EmojiSetRecord> {
    ensure_builtin_emoji_set(store)?;
    let active_id = store.settings()?.active_emoji_set_id;
    if let Some(set) = store.get_emoji_set(&active_id)? {
        return Ok(set);
    }
    Ok(builtin_emoji_set())
}

/// The emoji the reaction picker shows, from the active set.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn picker_emoji(store: &Store) -> Result<Vec<String>> {
    Ok(active_emoji_set(store)?.emoji)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_db(name: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("temp dir for emoji set test");
        let path = dir.path().join(format!("{name}.redb"));
        (dir, path)
    }

    fn open(name: &str) -> (tempfile::TempDir, Store) {
        let (dir, path) = temp_db(name);
        let store = Store::open(&path, [7u8; 32]).unwrap();
        (dir, store)
    }

    #[test]
    fn builtin_set_exists_and_is_listed_first() {
        let (_dir, store) = open("builtin");
        let sets = list_emoji_sets(&store).unwrap();
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].set_id, BUILTIN_EMOJI_SET_ID);
        assert_eq!(sets[0].name, BUILTIN_EMOJI_SET_NAME);
        assert!(sets[0].builtin);
        assert_eq!(sets[0].emoji, BUILTIN_EMOJI);
        assert_eq!(picker_emoji(&store).unwrap(), BUILTIN_EMOJI);
    }

    #[test]
    fn create_rejects_empty_name_duplicate_name_and_empty_emoji() {
        let (_dir, store) = open("create-rules");
        assert!(create_emoji_set(&store, "  ", "🔥").is_err());
        assert!(create_emoji_set(&store, "Party", "  ").is_err());
        assert!(create_emoji_set(&store, "Party", "").is_err());
        create_emoji_set(&store, "Party", "🔥 🎉").unwrap();
        // Duplicate names are rejected case-insensitively, and
        // surrounding whitespace does not make a name new.
        assert!(create_emoji_set(&store, "party", "😍").is_err());
        assert!(create_emoji_set(&store, "  Party  ", "😍").is_err());
        // A name over the length limit is rejected.
        assert!(create_emoji_set(&store, &"x".repeat(MAX_SET_NAME_CHARS + 1), "🔥").is_err());
        // A list over the limit is rejected.
        let many = (0..=MAX_EMOJI_PER_SET)
            .map(|i| format!("e{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(create_emoji_set(&store, "Too many", &many).is_err());
    }

    #[test]
    fn create_dedupes_emoji_and_keeps_order() {
        let (_dir, store) = open("create-dedupe");
        let set = create_emoji_set(&store, "Party", "🔥 🎉 🔥 😍, 🎉").unwrap();
        assert_eq!(set.emoji, vec!["🔥", "🎉", "😍"]);
        assert!(!set.builtin);
        assert!(set.set_id.starts_with("emoji-set-"));
        assert_eq!(store.get_emoji_set(&set.set_id).unwrap(), Some(set));
    }

    #[test]
    fn rename_and_delete_rules_protect_builtin() {
        let (_dir, store) = open("rename-delete");
        // The built-in set can never be renamed or deleted.
        assert!(rename_emoji_set(&store, BUILTIN_EMOJI_SET_ID, "New").is_err());
        assert!(delete_emoji_set(&store, BUILTIN_EMOJI_SET_ID).is_err());
        assert!(
            list_emoji_sets(&store)
                .unwrap()
                .iter()
                .any(|set| set.set_id == BUILTIN_EMOJI_SET_ID)
        );
        // Renaming a missing set fails; renaming to a duplicate
        // name fails; a good rename sticks.
        assert!(rename_emoji_set(&store, "nope", "New").is_err());
        let first = create_emoji_set(&store, "First", "🔥").unwrap();
        let second = create_emoji_set(&store, "Second", "🎉").unwrap();
        assert!(rename_emoji_set(&store, &second.set_id, "first").is_err());
        assert!(rename_emoji_set(&store, &second.set_id, "  ").is_err());
        let renamed = rename_emoji_set(&store, &second.set_id, "Renamed").unwrap();
        assert_eq!(renamed.name, "Renamed");
        assert_eq!(renamed.emoji, vec!["🎉"]);
        // Deleting a custom set removes it and leaves the rest.
        delete_emoji_set(&store, &first.set_id).unwrap();
        let sets = list_emoji_sets(&store).unwrap();
        assert_eq!(sets.len(), 2);
        assert!(sets.iter().all(|set| set.set_id != first.set_id));
        // Deleting a set that does not exist is a no-op.
        delete_emoji_set(&store, "nope").unwrap();
    }

    #[test]
    fn active_set_selection_and_picker_list() {
        let (_dir, store) = open("active");
        let party = create_emoji_set(&store, "Party", "🔥 🎉 😍").unwrap();
        let moods = create_emoji_set(&store, "Moods", "😴 🤔 😎").unwrap();
        // Default active is the built-in set.
        assert_eq!(
            active_emoji_set(&store).unwrap().set_id,
            BUILTIN_EMOJI_SET_ID
        );
        assert_eq!(picker_emoji(&store).unwrap(), BUILTIN_EMOJI);
        // Selecting a set changes the picker list to its emoji.
        set_active_emoji_set(&store, &party.set_id).unwrap();
        assert_eq!(active_emoji_set(&store).unwrap().set_id, party.set_id);
        assert_eq!(picker_emoji(&store).unwrap(), vec!["🔥", "🎉", "😍"]);
        set_active_emoji_set(&store, &moods.set_id).unwrap();
        assert_eq!(picker_emoji(&store).unwrap(), vec!["😴", "🤔", "😎"]);
        // Selecting a missing set fails and leaves the active set
        // alone.
        assert!(set_active_emoji_set(&store, "nope").is_err());
        assert_eq!(active_emoji_set(&store).unwrap().set_id, moods.set_id);
        // Deleting the active set falls back to the built-in set.
        delete_emoji_set(&store, &moods.set_id).unwrap();
        assert_eq!(
            active_emoji_set(&store).unwrap().set_id,
            BUILTIN_EMOJI_SET_ID
        );
        assert_eq!(picker_emoji(&store).unwrap(), BUILTIN_EMOJI);
        // The other set survives and can be re-selected.
        set_active_emoji_set(&store, &party.set_id).unwrap();
        assert_eq!(picker_emoji(&store).unwrap(), vec!["🔥", "🎉", "😍"]);
    }

    #[test]
    fn active_set_survives_reopen_and_missing_active_falls_back() {
        let (dir, path) = temp_db("persist");
        {
            let store = Store::open(&path, [7u8; 32]).unwrap();
            let party = create_emoji_set(&store, "Party", "🔥 🎉").unwrap();
            set_active_emoji_set(&store, &party.set_id).unwrap();
        }
        let store = Store::open(&path, [7u8; 32]).unwrap();
        assert_eq!(picker_emoji(&store).unwrap(), vec!["🔥", "🎉"]);
        // A stored active id pointing at a deleted set falls back
        // to the built-in set instead of erroring.
        let mut settings = store.settings().unwrap();
        settings.active_emoji_set_id = "deleted-set".to_string();
        store.put_settings(&settings).unwrap();
        assert_eq!(picker_emoji(&store).unwrap(), BUILTIN_EMOJI);
        drop(dir);
    }
}
