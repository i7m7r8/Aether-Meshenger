//! Saved searches + recent searches for the chat-list
//! search box (query + sender/date/kind filter chips).
//!
//! Live search re-filters on every keystroke, so a search
//! only becomes a *recent* when the user commits to it:
//! pressing Enter in the search field, opening a snippet
//! result, opening a chat while a search is active, or
//! saving it. Keystroke prefixes never pollute the list.
//!
//! A *saved* search is a named, pinned spec the user keeps
//! deliberately (save current, or pin a recent); recents
//! are the automatic trail. Both store the whole spec —
//! query text and every chip code, including a picked
//! contact's peer id + display label — so applying one
//! restores the exact search, not just the typed words.
//!
//! Persistence is the encrypted store (`app_state` key
//! `search_history_v1`), like emoji recents: search terms
//! can be as sensitive as message text, so they never sit
//! in a plaintext side file. They leave the device only
//! inside the ratchet-sealed linked-device sync frame to
//! our own devices (see `merge_synced`).
//! No count cap on either list (the owner's unlimited
//! rule); dedupe is by spec identity, most-recent first.

use aether_store::Store;
use serde::{Deserialize, Serialize};

const APP_STATE_KEY: &str = "search_history_v1";

/// One complete search: typed query plus chip codes.
/// Codes match `search_filters_app` (`""` = filter off).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchSpec {
    #[serde(default)]
    pub query: String,
    /// `""`, `me`, `others`, or a specific peer id.
    #[serde(default)]
    pub sender: String,
    /// Display name when `sender` is a picked contact.
    #[serde(default)]
    pub sender_label: String,
    /// `""`, `today`, `week`, `month`, or `year`.
    #[serde(default)]
    pub date: String,
    /// `""`, `text`, `media`, `voice`, `files`, `polls`,
    /// or `location`.
    #[serde(default)]
    pub kind: String,
}

impl SearchSpec {
    /// Normalise raw UI values: trim the query, drop
    /// unknown date/kind codes (never restore a filter the
    /// resolver would silently ignore), and clear the
    /// contact label unless the sender is a specific peer.
    #[must_use]
    pub fn new(query: &str, sender: &str, sender_label: &str, date: &str, kind: &str) -> Self {
        let sender = sender.trim().to_string();
        let sender_label = if sender.is_empty() || sender == "me" || sender == "others" {
            String::new()
        } else {
            sender_label.trim().to_string()
        };
        Self {
            query: query.trim().to_string(),
            sender,
            sender_label,
            date: match date {
                "today" | "week" | "month" | "year" => date.to_string(),
                _ => String::new(),
            },
            kind: match kind {
                "text" | "media" | "voice" | "files" | "polls" | "location" => kind.to_string(),
                _ => String::new(),
            },
        }
    }

    /// Nothing typed and no chip active: not a search, so
    /// it is never recorded or saved.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.query.is_empty()
            && self.sender.is_empty()
            && self.date.is_empty()
            && self.kind.is_empty()
    }

    /// Identity for dedupe: query case-insensitively (the
    /// resolver is too), chip codes exactly. The contact
    /// label is presentation, not identity — a renamed
    /// contact must not fork the same search.
    fn same_search(&self, other: &Self) -> bool {
        self.query.to_lowercase() == other.query.to_lowercase()
            && self.sender == other.sender
            && self.date == other.date
            && self.kind == other.kind
    }

    /// Stable identity key for sync tombstones.
    fn sync_key(&self) -> String {
        format!(
            "{}\0{}\0{}\0{}",
            self.query.to_lowercase(),
            self.sender,
            self.date,
            self.kind
        )
    }

    /// Human filter summary, e.g. "From Me · This week ·
    /// Voice". Empty when no chip is active.
    #[must_use]
    pub fn filter_summary(&self, bn: bool) -> String {
        let mut parts: Vec<String> = Vec::new();
        match self.sender.as_str() {
            "" => {}
            "me" => parts.push(
                if bn {
                    "প্রেরক: আমি"
                } else {
                    "From: Me"
                }
                .to_string(),
            ),
            "others" => {
                parts.push(
                    if bn {
                        "প্রেরক: অন্যরা"
                    } else {
                        "From: Others"
                    }
                    .to_string(),
                );
            }
            _ => {
                let who = if self.sender_label.is_empty() {
                    // Label lost (contact deleted): show a
                    // short peer id, never a fake name.
                    self.sender.chars().take(12).collect::<String>()
                } else {
                    self.sender_label.clone()
                };
                parts.push(format!("{}: {who}", if bn { "প্রেরক" } else { "From" }));
            }
        }
        let date = match (self.date.as_str(), bn) {
            ("today", false) => "Today",
            ("today", true) => "আজ",
            ("week", false) => "This week",
            ("week", true) => "এই সপ্তাহ",
            ("month", false) => "This month",
            ("month", true) => "এই মাস",
            ("year", false) => "This year",
            ("year", true) => "এই বছর",
            _ => "",
        };
        if !date.is_empty() {
            parts.push(date.to_string());
        }
        let kind = match (self.kind.as_str(), bn) {
            ("text", false) => "Text",
            ("text", true) => "লেখা",
            ("media", false) => "Media",
            ("media", true) => "মিডিয়া",
            ("voice", false) => "Voice",
            ("voice", true) => "ভয়েস",
            ("files", false) => "Files",
            ("files", true) => "ফাইল",
            ("polls", false) => "Polls",
            ("polls", true) => "পোল",
            ("location", false) => "Location",
            ("location", true) => "লোকেশন",
            _ => "",
        };
        if !kind.is_empty() {
            parts.push(kind.to_string());
        }
        parts.join(" · ")
    }

    /// Row label: the query when typed, else the filter
    /// summary (a filter-only browse still names itself).
    #[must_use]
    pub fn label(&self, bn: bool) -> String {
        if self.query.is_empty() {
            self.filter_summary(bn)
        } else {
            self.query.clone()
        }
    }

    /// Row detail under the label: the filter summary when
    /// the label already carries the query, else empty.
    #[must_use]
    pub fn detail(&self, bn: bool) -> String {
        if self.query.is_empty() {
            String::new()
        } else {
            self.filter_summary(bn)
        }
    }
}

/// A deliberately kept, named search.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedSearch {
    pub id: String,
    /// User name; empty = fall back to the spec label.
    #[serde(default)]
    pub name: String,
    pub spec: SearchSpec,
    #[serde(default)]
    pub created_millis: u64,
    #[serde(default)]
    pub last_used_millis: u64,
    #[serde(default)]
    pub use_count: u64,
    /// Last local change (create/rename/use), for sync LWW.
    #[serde(default)]
    pub updated_millis: u64,
}

/// One automatically recorded committed search.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecentSearch {
    pub id: String,
    pub spec: SearchSpec,
    #[serde(default)]
    pub last_used_millis: u64,
    #[serde(default)]
    pub use_count: u64,
    /// Last local change, for sync LWW.
    #[serde(default)]
    pub updated_millis: u64,
}

/// A deleted entry, kept so a stale snapshot from another
/// own device cannot resurrect it. Matched by id and by
/// spec identity (the same search may carry different ids
/// on different devices).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SearchTombstone {
    pub id: String,
    #[serde(default)]
    pub spec_key: String,
    /// True for a saved search, false for a recent.
    #[serde(default)]
    pub saved: bool,
    #[serde(default)]
    pub deleted_millis: u64,
}

/// The whole book, persisted as one encrypted record.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SearchHistoryBook {
    #[serde(default)]
    pub saved: Vec<SavedSearch>,
    #[serde(default)]
    pub recents: Vec<RecentSearch>,
    #[serde(default)]
    pub tombstones: Vec<SearchTombstone>,
    /// When recents were last cleared here; synced recents
    /// last used at or before this stay cleared.
    #[serde(default)]
    pub recents_cleared_millis: u64,
}

impl SearchHistoryBook {
    /// Record a committed search: dedupe to the front of
    /// recents, and bump the matching saved search too.
    /// Empty specs record nothing. Returns whether the
    /// book changed.
    pub fn record(&mut self, spec: &SearchSpec, now_millis: u64, new_id: &str) -> bool {
        if spec.is_empty() {
            return false;
        }
        if let Some(saved) = self.saved.iter_mut().find(|s| s.spec.same_search(spec)) {
            // Refresh the contact label snapshot as well.
            saved.spec.sender_label.clone_from(&spec.sender_label);
            saved.last_used_millis = now_millis;
            saved.updated_millis = now_millis;
            saved.use_count = saved.use_count.saturating_add(1);
        }
        if let Some(at) = self.recents.iter().position(|r| r.spec.same_search(spec)) {
            let mut recent = self.recents.remove(at);
            recent.spec = spec.clone();
            recent.last_used_millis = now_millis;
            recent.updated_millis = now_millis;
            recent.use_count = recent.use_count.saturating_add(1);
            self.recents.insert(0, recent);
        } else {
            self.recents.insert(
                0,
                RecentSearch {
                    id: new_id.to_string(),
                    spec: spec.clone(),
                    last_used_millis: now_millis,
                    use_count: 1,
                    updated_millis: now_millis,
                },
            );
        }
        true
    }

    /// Save a spec (also records it as a recent). Saving
    /// an already-saved spec keeps its id/name and just
    /// bumps use; a non-empty `name` renames it.
    pub fn save(&mut self, spec: &SearchSpec, name: &str, now_millis: u64, new_id: &str) -> bool {
        if spec.is_empty() {
            return false;
        }
        self.record(spec, now_millis, new_id);
        if let Some(saved) = self.saved.iter_mut().find(|s| s.spec.same_search(spec)) {
            if !name.trim().is_empty() {
                saved.name = name.trim().to_string();
                saved.updated_millis = now_millis;
            }
            return true;
        }
        self.saved.insert(
            0,
            SavedSearch {
                id: new_id.to_string(),
                name: name.trim().to_string(),
                spec: spec.clone(),
                created_millis: now_millis,
                last_used_millis: now_millis,
                use_count: 1,
                updated_millis: now_millis,
            },
        );
        true
    }

    /// Pin a recent as saved (by recent id).
    pub fn save_recent(&mut self, recent_id: &str, now_millis: u64, new_id: &str) -> bool {
        let Some(recent) = self.recents.iter().find(|r| r.id == recent_id) else {
            return false;
        };
        let spec = recent.spec.clone();
        self.save(&spec, "", now_millis, new_id)
    }

    /// Whether this exact spec is already saved (drives
    /// the "Save this search" / "Saved" button state).
    #[must_use]
    pub fn is_saved(&self, spec: &SearchSpec) -> bool {
        !spec.is_empty() && self.saved.iter().any(|s| s.spec.same_search(spec))
    }

    /// Spec behind a saved/recent row id, for applying.
    #[must_use]
    pub fn spec_for(&self, id: &str) -> Option<SearchSpec> {
        self.saved
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.spec.clone())
            .or_else(|| {
                self.recents
                    .iter()
                    .find(|r| r.id == id)
                    .map(|r| r.spec.clone())
            })
    }

    pub fn rename_saved(&mut self, id: &str, name: &str, now_millis: u64) -> bool {
        let Some(saved) = self.saved.iter_mut().find(|s| s.id == id) else {
            return false;
        };
        saved.name = name.trim().to_string();
        saved.updated_millis = now_millis;
        true
    }

    fn tombstone(&mut self, id: &str, spec: &SearchSpec, saved: bool, now_millis: u64) {
        let key = spec.sync_key();
        if let Some(t) = self
            .tombstones
            .iter_mut()
            .find(|t| t.saved == saved && (t.id == id || t.spec_key == key))
        {
            t.deleted_millis = t.deleted_millis.max(now_millis);
            return;
        }
        self.tombstones.push(SearchTombstone {
            id: id.to_string(),
            spec_key: key,
            saved,
            deleted_millis: now_millis,
        });
    }

    pub fn delete_saved(&mut self, id: &str, now_millis: u64) -> bool {
        let Some(at) = self.saved.iter().position(|s| s.id == id) else {
            return false;
        };
        let gone = self.saved.remove(at);
        self.tombstone(&gone.id, &gone.spec, true, now_millis);
        true
    }

    pub fn delete_recent(&mut self, id: &str, now_millis: u64) -> bool {
        let Some(at) = self.recents.iter().position(|r| r.id == id) else {
            return false;
        };
        let gone = self.recents.remove(at);
        self.tombstone(&gone.id, &gone.spec, false, now_millis);
        true
    }

    /// Clear the automatic trail; saved searches are the
    /// user's deliberate keeps and survive.
    pub fn clear_recents(&mut self, now_millis: u64) -> bool {
        self.recents.clear();
        self.recents_cleared_millis = self.recents_cleared_millis.max(now_millis);
        true
    }

    fn tombstoned(&self, id: &str, spec: &SearchSpec, saved: bool, updated: u64) -> bool {
        let key = spec.sync_key();
        self.tombstones.iter().any(|t| {
            t.saved == saved && (t.id == id || t.spec_key == key) && t.deleted_millis >= updated
        })
    }

    /// Merge a snapshot from an own linked device.
    /// Per-entry last-writer-wins by `updated_millis`
    /// (falling back to last-used for pre-sync books),
    /// tombstones and the clear-recents watermark stop
    /// stale snapshots resurrecting deleted entries, and
    /// specs are re-normalised so a malformed snapshot
    /// cannot plant a filter the resolver would ignore.
    /// Returns whether anything changed. Applying the
    /// merged result must not echo a sync frame back.
    #[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
    pub fn merge_synced(&mut self, other: &SearchHistoryBook) -> bool {
        let before = serde_json::to_string(self).unwrap_or_default();
        for t in &other.tombstones {
            if let Some(mine) = self.tombstones.iter_mut().find(|m| {
                m.saved == t.saved
                    && (m.id == t.id || (!t.spec_key.is_empty() && m.spec_key == t.spec_key))
            }) {
                mine.deleted_millis = mine.deleted_millis.max(t.deleted_millis);
            } else {
                self.tombstones.push(t.clone());
            }
        }
        self.recents_cleared_millis = self
            .recents_cleared_millis
            .max(other.recents_cleared_millis);
        for entry in &other.saved {
            let spec = SearchSpec::new(
                &entry.spec.query,
                &entry.spec.sender,
                &entry.spec.sender_label,
                &entry.spec.date,
                &entry.spec.kind,
            );
            let updated = entry.updated_millis.max(entry.last_used_millis);
            if spec.is_empty()
                || entry.id.is_empty()
                || self.tombstoned(&entry.id, &spec, true, updated)
            {
                continue;
            }
            if let Some(mine) = self
                .saved
                .iter_mut()
                .find(|s| s.id == entry.id || s.spec.same_search(&spec))
            {
                let my_updated = mine.updated_millis.max(mine.last_used_millis);
                if updated > my_updated {
                    mine.name.clone_from(&entry.name);
                    mine.spec = spec;
                    mine.created_millis = mine.created_millis.min(entry.created_millis);
                    mine.last_used_millis = entry.last_used_millis;
                    mine.updated_millis = updated;
                }
                mine.use_count = mine.use_count.max(entry.use_count);
            } else {
                let mut fresh = entry.clone();
                fresh.spec = spec;
                fresh.updated_millis = updated;
                self.saved.push(fresh);
            }
        }
        for entry in &other.recents {
            let spec = SearchSpec::new(
                &entry.spec.query,
                &entry.spec.sender,
                &entry.spec.sender_label,
                &entry.spec.date,
                &entry.spec.kind,
            );
            let updated = entry.updated_millis.max(entry.last_used_millis);
            if spec.is_empty()
                || entry.id.is_empty()
                || entry.last_used_millis <= self.recents_cleared_millis
                    && updated <= self.recents_cleared_millis
                || self.tombstoned(&entry.id, &spec, false, updated)
            {
                continue;
            }
            if let Some(mine) = self
                .recents
                .iter_mut()
                .find(|r| r.id == entry.id || r.spec.same_search(&spec))
            {
                let my_updated = mine.updated_millis.max(mine.last_used_millis);
                if updated > my_updated {
                    mine.spec = spec;
                    mine.last_used_millis = entry.last_used_millis;
                    mine.updated_millis = updated;
                }
                mine.use_count = mine.use_count.max(entry.use_count);
            } else {
                let mut fresh = entry.clone();
                fresh.spec = spec;
                fresh.updated_millis = updated;
                self.recents.push(fresh);
            }
        }
        // Apply merged tombstones/watermark to local rows.
        let saved_tombs: Vec<SearchTombstone> = self
            .tombstones
            .iter()
            .filter(|t| t.saved)
            .cloned()
            .collect();
        self.saved.retain(|s| {
            let updated = s.updated_millis.max(s.last_used_millis);
            !saved_tombs.iter().any(|t| {
                (t.id == s.id || t.spec_key == s.spec.sync_key()) && t.deleted_millis >= updated
            })
        });
        let recent_tombs: Vec<SearchTombstone> = self
            .tombstones
            .iter()
            .filter(|t| !t.saved)
            .cloned()
            .collect();
        let cleared = self.recents_cleared_millis;
        self.recents.retain(|r| {
            let updated = r.updated_millis.max(r.last_used_millis);
            updated > cleared
                && !recent_tombs.iter().any(|t| {
                    (t.id == r.id || t.spec_key == r.spec.sync_key()) && t.deleted_millis >= updated
                })
        });
        self.recents
            .sort_by_key(|recent| std::cmp::Reverse(recent.last_used_millis));
        serde_json::to_string(self).unwrap_or_default() != before
    }

    /// Saved rows for display: most recently used first.
    #[must_use]
    pub fn saved_display(&self) -> Vec<&SavedSearch> {
        let mut rows: Vec<&SavedSearch> = self.saved.iter().collect();
        rows.sort_by(|a, b| {
            b.last_used_millis
                .cmp(&a.last_used_millis)
                .then_with(|| b.created_millis.cmp(&a.created_millis))
        });
        rows
    }
}

/// Load the book; a missing/corrupt record is an empty
/// book (history is a convenience, never a blocker).
#[must_use]
pub fn load(store: &Store) -> SearchHistoryBook {
    store
        .get_app_state(APP_STATE_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Persist the book. Failure loses only history, so the
/// caller does not surface it as a chat error.
pub fn persist(store: &Store, book: &SearchHistoryBook) {
    let _ = store.put_app_state(APP_STATE_KEY, book);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(query: &str) -> SearchSpec {
        SearchSpec::new(query, "", "", "", "")
    }

    #[test]
    fn spec_normalises_and_rejects_unknown_codes() {
        let s = SearchSpec::new("  report ", "me", "Ignored", "bogus", "voice");
        assert_eq!(s.query, "report");
        assert_eq!(s.sender_label, "");
        assert_eq!(s.date, "");
        assert_eq!(s.kind, "voice");
        assert!(!s.is_empty());
        assert!(SearchSpec::new("  ", "", "", "", "").is_empty());
        // Filter-only browse is a real search.
        assert!(!SearchSpec::new("", "others", "", "week", "").is_empty());
    }

    #[test]
    fn record_dedupes_case_insensitively_to_front() {
        let mut book = SearchHistoryBook::default();
        assert!(book.record(&spec("Report"), 100, "r1"));
        assert!(book.record(&spec("invoice"), 200, "r2"));
        assert!(book.record(&spec("report"), 300, "r3"));
        assert_eq!(book.recents.len(), 2);
        assert_eq!(book.recents[0].id, "r1");
        assert_eq!(book.recents[0].spec.query, "report");
        assert_eq!(book.recents[0].use_count, 2);
        assert_eq!(book.recents[0].last_used_millis, 300);
        // Empty spec records nothing.
        assert!(!book.record(&spec(""), 400, "r4"));
        assert_eq!(book.recents.len(), 2);
    }

    #[test]
    fn save_pin_rename_delete_and_clear() {
        let mut book = SearchHistoryBook::default();
        let voice_week = SearchSpec::new("", "me", "", "week", "voice");
        assert!(book.save(&voice_week, "My voice notes", 100, "s1"));
        assert!(book.is_saved(&voice_week));
        // Saving again keeps one entry; rename applies.
        assert!(book.save(&voice_week, "", 200, "s2"));
        assert_eq!(book.saved.len(), 1);
        assert_eq!(book.saved[0].name, "My voice notes");
        // Pinning a recent saves its spec.
        book.record(&spec("invoice"), 300, "r1");
        assert!(book.save_recent("r1", 400, "s3"));
        assert!(book.is_saved(&spec("invoice")));
        assert!(book.rename_saved("s3", "Invoices", 450));
        assert_eq!(book.spec_for("s3"), Some(spec("invoice")));
        // Clearing recents keeps saved; deletes are exact.
        assert!(book.clear_recents(500));
        assert_eq!(book.recents.len(), 0);
        assert_eq!(book.saved.len(), 2);
        assert!(book.delete_saved("s1", 600));
        assert!(!book.delete_saved("s1", 600));
        assert!(!book.delete_recent("nope", 600));
    }

    #[test]
    fn labels_summarise_filters_en_bn() {
        let s = SearchSpec::new("report", "peer-abcdef0123456789", "Alice", "week", "media");
        assert_eq!(s.label(false), "report");
        assert_eq!(s.detail(false), "From: Alice · This week · Media");
        assert_eq!(s.detail(true), "প্রেরক: Alice · এই সপ্তাহ · মিডিয়া");
        let browse = SearchSpec::new("", "others", "", "", "voice");
        assert_eq!(browse.label(false), "From: Others · Voice");
        assert_eq!(browse.detail(false), "");
        // Lost contact label falls back to a short peer id.
        let orphan = SearchSpec::new("", "peer-abcdef0123456789", "", "", "");
        assert_eq!(orphan.label(false), "From: peer-abcdef0");
    }

    #[test]
    fn merge_synced_lww_tombstone_and_clear() {
        // Phone: saved + recent, then deletes saved, clears.
        let mut phone = SearchHistoryBook::default();
        phone.save(&spec("invoice"), "Invoices", 100, "s1");
        phone.record(&spec("report"), 110, "r1");
        let stale = phone.clone();
        phone.delete_saved("s1", 200);
        phone.clear_recents(210);
        // Tablet still holds the stale snapshot; merging it
        // must not resurrect the deleted/cleared entries.
        assert!(!phone.merge_synced(&stale) || phone.saved.is_empty());
        assert_eq!(phone.saved.len(), 0);
        assert_eq!(phone.recents.len(), 0);
        // Tablet merges phone's book: deletions propagate.
        let mut tablet = stale.clone();
        tablet.merge_synced(&phone);
        assert_eq!(tablet.saved.len(), 0);
        assert_eq!(tablet.recents.len(), 0);
        // Newer rename wins; concurrent new saved unions.
        let mut a = SearchHistoryBook::default();
        a.save(&spec("invoice"), "Old", 100, "s1");
        let mut b = a.clone();
        b.rename_saved("s1", "New name", 300);
        b.save(&spec("tax"), "", 310, "s2");
        a.merge_synced(&b);
        assert_eq!(a.saved.len(), 2);
        assert_eq!(
            a.saved
                .iter()
                .find(|s| s.id == "s1")
                .map(|s| s.name.as_str()),
            Some("New name")
        );
        // Idempotent: merging again changes nothing.
        assert!(!a.merge_synced(&b));
    }
}
