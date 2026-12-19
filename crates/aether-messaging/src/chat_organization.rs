//! Folder / mute / archive state as a mergeable sync book
//! (linked-device round, 2026-12-19).
//!
//! Folders, per-chat mutes and archiving used to be
//! per-device: organise chats on the phone and the linked
//! tablet kept its own folders, rang for chats muted on the
//! phone, and showed chats archived on the phone. This book
//! is the identity-level version of that state, merged
//! per entry last-writer-wins between own devices (the
//! ratchet-sealed `SyncChatOrganization` frame; only trusted
//! from an own device in the signed list).
//!
//! Conversations are named by a canonical key, not the local
//! conversation id: a direct chat may exist under a
//! different local id on each device, so direct chats key on
//! the peer's canonical identity (`direct:<peer-id>`),
//! group/channel chats on their shared id
//! (`group:<id>` / `channel:<id>`), and Saved Messages on
//! `saved:self`. The app layer maps keys to local rows;
//! entries whose conversation does not exist on a device yet
//! stay in the book and apply when the row appears.
//!
//! Deletions are explicit: a deleted folder is a tombstone
//! entry, an unmute is an `Unmuted` entry, an unarchive is
//! an `archived: false` entry — so a stale snapshot from a
//! sibling that was offline cannot resurrect any of them.
//! A stamp of 0 means "pre-sync baseline" (state that
//! existed before this sync did); any real change stamps
//! the entry with its change time and wins over baseline.
//! Concurrent edits to *different* entries union; concurrent
//! edits to the *same* entry resolve last-writer-wins, with
//! a deterministic content tie-break at equal stamps so
//! both devices converge on the same winner.

use serde::{Deserialize, Serialize};

use crate::folders::{FolderRules, validate_folder_name};
use crate::mute::MuteState;

/// One folder definition, synced. `included` / `excluded`
/// hold canonical conversation keys (see module docs), not
/// local conversation ids.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedFolder {
    /// Folder name; identity is case-insensitive.
    pub name: String,
    /// Pinned folders list before unpinned ones.
    #[serde(default)]
    pub pinned: bool,
    /// Tab order within its pin group.
    #[serde(default)]
    pub sort_order: u32,
    /// Auto-include rules.
    #[serde(default)]
    pub rules: FolderRules,
    /// Explicitly included conversation keys.
    #[serde(default)]
    pub included: Vec<String>,
    /// Explicitly excluded conversation keys.
    #[serde(default)]
    pub excluded: Vec<String>,
    /// Last change time (Unix millis); 0 = pre-sync baseline.
    #[serde(default)]
    pub updated_millis: u64,
    /// Tombstone: the folder was deleted (or renamed away).
    #[serde(default)]
    pub deleted: bool,
}

impl SyncedFolder {
    /// Content equality ignoring the stamp (change detection
    /// when capturing local state into the book).
    #[must_use]
    pub fn same_content(&self, other: &Self) -> bool {
        self.name.eq_ignore_ascii_case(&other.name)
            && self.pinned == other.pinned
            && self.sort_order == other.sort_order
            && self.rules == other.rules
            && self.included == other.included
            && self.excluded == other.excluded
            && self.deleted == other.deleted
    }
}

/// One conversation's mute state, synced. `Unmuted` is the
/// explicit unmute tombstone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedMute {
    /// Canonical conversation key.
    pub key: String,
    /// Mute state (timed mutes carry their deadline, so a
    /// sibling expires them at the same moment).
    pub state: MuteState,
    /// Last change time (Unix millis); 0 = pre-sync baseline.
    #[serde(default)]
    pub updated_millis: u64,
}

/// One conversation's archive flag, synced. `archived:
/// false` is the explicit unarchive tombstone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedArchive {
    /// Canonical conversation key.
    pub key: String,
    /// Whether the conversation is archived.
    pub archived: bool,
    /// Last change time (Unix millis); 0 = pre-sync baseline.
    #[serde(default)]
    pub updated_millis: u64,
}

/// The whole folder/mute/archive sync book. Persisted in
/// the encrypted store; sent whole to own devices on every
/// local change and on link approval (merge is per entry,
/// so resending is idempotent and concurrent edits on two
/// devices converge instead of clobbering).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatOrganizationBook {
    /// Folder entries, including delete tombstones.
    #[serde(default)]
    pub folders: Vec<SyncedFolder>,
    /// Mute entries, including unmute tombstones.
    #[serde(default)]
    pub mutes: Vec<SyncedMute>,
    /// Archive entries, including unarchive tombstones.
    #[serde(default)]
    pub archives: Vec<SyncedArchive>,
}

/// Whether `key` is a well-formed canonical conversation
/// key: a known kind prefix and a non-empty, control-free
/// remainder.
#[must_use]
pub fn valid_conversation_key(key: &str) -> bool {
    let Some((kind, rest)) = key.split_once(':') else {
        return false;
    };
    matches!(
        kind,
        "direct" | "direct-id" | "group" | "channel" | "saved" | "unknown"
    ) && !rest.is_empty()
        && !rest.chars().any(char::is_control)
}

impl ChatOrganizationBook {
    /// Exact-shape validation of a received book: folder
    /// names must be names this build would accept, rule
    /// kinds must be known, every conversation key must be
    /// well-formed, and no entry may be duplicated. A book
    /// that fails is refused whole — never partially applied
    /// into a weaker or stranger organisation than the
    /// sender had.
    #[must_use]
    pub fn validate(&self) -> bool {
        let mut folder_names: Vec<String> = Vec::new();
        for folder in &self.folders {
            if validate_folder_name(&folder.name).is_err()
                || folder
                    .rules
                    .kinds
                    .iter()
                    .any(|kind| !matches!(kind.as_str(), "direct" | "group" | "channel"))
                || folder
                    .included
                    .iter()
                    .chain(folder.excluded.iter())
                    .any(|key| !valid_conversation_key(key))
            {
                return false;
            }
            let lower = folder.name.to_lowercase();
            if folder_names.contains(&lower) {
                return false;
            }
            folder_names.push(lower);
        }
        let mut mute_keys: Vec<&str> = Vec::new();
        for mute in &self.mutes {
            if !valid_conversation_key(&mute.key)
                || matches!(mute.state, MuteState::Until(0))
                || mute_keys.contains(&mute.key.as_str())
            {
                return false;
            }
            mute_keys.push(&mute.key);
        }
        let mut archive_keys: Vec<&str> = Vec::new();
        for archive in &self.archives {
            if !valid_conversation_key(&archive.key) || archive_keys.contains(&archive.key.as_str())
            {
                return false;
            }
            archive_keys.push(&archive.key);
        }
        true
    }

    /// Newest stamp in the book (0 for an empty/baseline
    /// book). The app layer refuses books stamped far in
    /// the future, so a wrong-clock sibling cannot poison
    /// last-writer-wins.
    #[must_use]
    pub fn newest_stamp(&self) -> u64 {
        self.folders
            .iter()
            .map(|folder| folder.updated_millis)
            .chain(self.mutes.iter().map(|mute| mute.updated_millis))
            .chain(self.archives.iter().map(|archive| archive.updated_millis))
            .max()
            .unwrap_or(0)
    }

    /// Merge a sibling's book per entry, last-writer-wins.
    /// Returns whether anything changed. Idempotent, and
    /// order-independent: merging A into B and B into A
    /// converges on the same book.
    pub fn merge(&mut self, remote: &Self) -> bool {
        let mut changed = false;
        for folder in &remote.folders {
            match self
                .folders
                .iter_mut()
                .find(|local| local.name.eq_ignore_ascii_case(&folder.name))
            {
                Some(local) => {
                    if wins(folder.updated_millis, folder, local.updated_millis, local) {
                        *local = folder.clone();
                        changed = true;
                    }
                }
                None => {
                    self.folders.push(folder.clone());
                    changed = true;
                }
            }
        }
        for mute in &remote.mutes {
            match self.mutes.iter_mut().find(|local| local.key == mute.key) {
                Some(local) => {
                    if wins(mute.updated_millis, mute, local.updated_millis, local) {
                        *local = mute.clone();
                        changed = true;
                    }
                }
                None => {
                    self.mutes.push(mute.clone());
                    changed = true;
                }
            }
        }
        for archive in &remote.archives {
            match self
                .archives
                .iter_mut()
                .find(|local| local.key == archive.key)
            {
                Some(local) => {
                    if wins(archive.updated_millis, archive, local.updated_millis, local) {
                        *local = archive.clone();
                        changed = true;
                    }
                }
                None => {
                    self.archives.push(archive.clone());
                    changed = true;
                }
            }
        }
        changed
    }
}

/// Whether the remote entry replaces the local one: newer
/// stamp wins; at equal stamps the lexicographically
/// greater serialised entry wins, so both sides pick the
/// same winner without talking (concurrent same-millisecond
/// edits, or two pre-sync baselines that disagree).
fn wins<T: Serialize>(remote_stamp: u64, remote: &T, local_stamp: u64, local: &T) -> bool {
    if remote_stamp != local_stamp {
        return remote_stamp > local_stamp;
    }
    let remote_json = serde_json::to_string(remote).unwrap_or_default();
    let local_json = serde_json::to_string(local).unwrap_or_default();
    remote_json > local_json
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str, stamp: u64, deleted: bool) -> SyncedFolder {
        SyncedFolder {
            name: name.to_string(),
            pinned: false,
            sort_order: 0,
            rules: FolderRules::manual(),
            included: vec!["direct:peer-a".to_string()],
            excluded: Vec::new(),
            updated_millis: stamp,
            deleted,
        }
    }

    #[test]
    fn concurrent_folders_union_and_delete_tombstone_wins() {
        let mut phone = ChatOrganizationBook {
            folders: vec![folder("Work", 100, false)],
            ..Default::default()
        };
        let tablet = ChatOrganizationBook {
            folders: vec![folder("Family", 90, false), folder("work", 110, true)],
            ..Default::default()
        };
        assert!(phone.merge(&tablet));
        assert_eq!(phone.folders.len(), 2, "concurrent folders union");
        let work = phone
            .folders
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case("work"))
            .unwrap();
        assert!(work.deleted, "newer delete tombstone wins");
        // A stale snapshot cannot resurrect the folder.
        let stale = ChatOrganizationBook {
            folders: vec![folder("Work", 100, false)],
            ..Default::default()
        };
        assert!(!phone.merge(&stale));
        assert!(
            phone
                .folders
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case("work"))
                .unwrap()
                .deleted
        );
        // Idempotent.
        assert!(!phone.merge(&tablet.clone()));
    }

    #[test]
    fn unmute_and_unarchive_tombstones_beat_stale_state() {
        let mut book = ChatOrganizationBook {
            mutes: vec![SyncedMute {
                key: "group:g1".to_string(),
                state: MuteState::Unmuted,
                updated_millis: 200,
            }],
            archives: vec![SyncedArchive {
                key: "direct:peer-a".to_string(),
                archived: false,
                updated_millis: 200,
            }],
            ..Default::default()
        };
        let stale = ChatOrganizationBook {
            mutes: vec![SyncedMute {
                key: "group:g1".to_string(),
                state: MuteState::Forever,
                updated_millis: 100,
            }],
            archives: vec![SyncedArchive {
                key: "direct:peer-a".to_string(),
                archived: true,
                updated_millis: 100,
            }],
            ..Default::default()
        };
        assert!(!book.merge(&stale), "stale mute/archive refused");
        // And the tombstones propagate the other way.
        let mut other = stale.clone();
        assert!(other.merge(&book));
        assert_eq!(other.mutes[0].state, MuteState::Unmuted);
        assert!(!other.archives[0].archived);
    }

    #[test]
    fn baseline_loses_to_any_real_change_and_ties_converge() {
        // Pre-sync baseline (stamp 0) on both sides with
        // different content: deterministic winner either way.
        let mut a = ChatOrganizationBook {
            folders: vec![folder("Work", 0, false)],
            ..Default::default()
        };
        let mut b_folder = folder("Work", 0, false);
        b_folder.pinned = true;
        let mut b = ChatOrganizationBook {
            folders: vec![b_folder],
            ..Default::default()
        };
        let a_snapshot = a.clone();
        let b_snapshot = b.clone();
        a.merge(&b_snapshot);
        b.merge(&a_snapshot);
        assert_eq!(a.folders, b.folders, "tie-break converges");
        // A real change beats baseline even when it is the
        // lexicographically smaller entry.
        let changed = ChatOrganizationBook {
            folders: vec![folder("Work", 1, true)],
            ..Default::default()
        };
        assert!(a.merge(&changed));
        assert!(a.folders[0].deleted);
    }

    #[test]
    fn validate_refuses_malformed_books() {
        let good = ChatOrganizationBook {
            folders: vec![folder("Work", 1, false)],
            mutes: vec![SyncedMute {
                key: "direct:peer-a".to_string(),
                state: MuteState::Until(9_999),
                updated_millis: 1,
            }],
            archives: vec![SyncedArchive {
                key: "saved:self".to_string(),
                archived: true,
                updated_millis: 1,
            }],
        };
        assert!(good.validate());
        assert_eq!(good.newest_stamp(), 1);

        let mut bad = good.clone();
        bad.folders[0].name = "Archived".to_string();
        assert!(!bad.validate(), "reserved folder name refused");

        let mut bad = good.clone();
        bad.folders.push(folder("work", 2, false));
        assert!(!bad.validate(), "duplicate folder refused");

        let mut bad = good.clone();
        bad.mutes[0].key = "peer-a".to_string();
        assert!(!bad.validate(), "unprefixed key refused");

        let mut bad = good.clone();
        bad.mutes[0].state = MuteState::Until(0);
        assert!(!bad.validate(), "zero mute deadline refused");

        let mut bad = good.clone();
        bad.folders[0].rules.kinds = vec!["spaceship".to_string()];
        assert!(!bad.validate(), "unknown rule kind refused");

        assert!(valid_conversation_key("direct:abc"));
        assert!(!valid_conversation_key("direct:"));
        assert!(!valid_conversation_key("bogus:abc"));
        assert!(!valid_conversation_key("direct:a\nb"));
    }
}
