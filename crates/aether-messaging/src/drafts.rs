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
//!
//! The story composer has the same treatment
//! ([`StoryDraft`]): one half-written story (text/caption
//! plus background colour, and optionally one staged
//! photo/video with a small preview) autosaves and syncs
//! to own devices, and posting or discarding it anywhere
//! clears it everywhere via the same tombstone rule. The
//! staged media bytes stay on the device that picked
//! them; the synced preview lets a sibling show the same
//! caption-over-media draft and say honestly that the
//! original is on the other device.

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

/// One staged photo/video in the story draft: descriptor
/// plus a small re-encoded preview (JPEG, metadata-free
/// by construction — it is encoded from decoded pixels,
/// never copied from the picked file). The media bytes
/// themselves stay in the picking device's app data; this
/// descriptor + preview is what syncs, so a sibling can
/// show the caption over the same picture and say the
/// original lives on the other device instead of faking
/// a postable copy. Debug shows kind/size only.
#[derive(Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct StoryDraftMedia {
    /// "photo" or "video".
    pub kind: String,
    /// MIME type of the staged file.
    pub mime_type: String,
    /// Generic outgoing file name (privacy rename already
    /// applied — never the picked file's real name).
    pub file_name: String,
    /// Staged file size in bytes.
    pub size_bytes: u64,
    /// Pixel width when known (photos; 0 = unknown).
    pub width: u32,
    /// Pixel height when known (photos; 0 = unknown).
    pub height: u32,
    /// Base64 JPEG preview thumbnail; empty when no frame
    /// could be decoded (desktop video) — the composer
    /// then shows an honest placeholder, never a fake.
    #[serde(default)]
    pub preview_b64: String,
    /// Video duration in milliseconds (0 = unknown/photo).
    #[serde(default)]
    pub duration_ms: u64,
    /// Trim start in milliseconds (video only).
    #[serde(default)]
    pub trim_start_ms: u64,
    /// Trim end in milliseconds; 0 = to the end.
    #[serde(default)]
    pub trim_end_ms: u64,
}

/// Preview bound: a 256px JPEG thumbnail is tens of KiB;
/// anything past this is not a thumbnail and is refused
/// on receipt (anti-DoS for the sync frame, not a media
/// size cap — the staged file itself is unlimited).
pub const STORY_DRAFT_PREVIEW_MAX_B64: usize = 512 * 1024;

impl StoryDraftMedia {
    /// Shape check for a descriptor received from an own
    /// device: known kind/MIME pair, non-empty generic
    /// name without path separators, non-zero size,
    /// bounded preview. Anything else is dropped by the
    /// receiver (the caption still applies).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let mime_ok = match self.kind.as_str() {
            "photo" => matches!(
                self.mime_type.as_str(),
                "image/jpeg" | "image/png" | "image/webp" | "image/gif"
            ),
            "video" => matches!(
                self.mime_type.as_str(),
                "video/mp4" | "video/webm" | "video/quicktime"
            ),
            _ => false,
        };
        let trim_ok = if self.kind == "video" {
            (self.trim_end_ms == 0 || self.trim_start_ms < self.trim_end_ms)
                && (self.duration_ms == 0
                    || (self.trim_start_ms < self.duration_ms
                        && self.trim_end_ms <= self.duration_ms))
        } else {
            self.duration_ms == 0 && self.trim_start_ms == 0 && self.trim_end_ms == 0
        };
        mime_ok
            && trim_ok
            && self.size_bytes > 0
            && !self.file_name.is_empty()
            && !self.file_name.contains(['/', '\\'])
            && self.preview_b64.len() <= STORY_DRAFT_PREVIEW_MAX_B64
    }

    /// Deterministic ordering key for same-millisecond
    /// merge ties (descriptor identity, preview excluded:
    /// two previews of the same staged file converge).
    fn tie_key(&self) -> (&str, &str, u64, u32, u32, u64, u64, u64) {
        (
            self.kind.as_str(),
            self.file_name.as_str(),
            self.size_bytes,
            self.width,
            self.height,
            self.duration_ms,
            self.trim_start_ms,
            self.trim_end_ms,
        )
    }

    /// Effective trim range `(start_ms, end_ms)` when the
    /// user actually cut the video; `None` posts whole.
    #[must_use]
    pub fn trim_range_ms(&self) -> Option<(u64, u64)> {
        if self.kind != "video" || self.duration_ms == 0 {
            return None;
        }
        let end = if self.trim_end_ms == 0 {
            self.duration_ms
        } else {
            self.trim_end_ms.min(self.duration_ms)
        };
        let start = self.trim_start_ms.min(end);
        (start > 0 || end < self.duration_ms).then_some((start, end))
    }
}

impl std::fmt::Debug for StoryDraftMedia {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "StoryDraftMedia({}, {} bytes, preview {} b64 chars redacted)",
            self.kind,
            self.size_bytes,
            self.preview_b64.len()
        )
    }
}

impl Drop for StoryDraftMedia {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.preview_b64);
        zeroize::Zeroize::zeroize(&mut self.file_name);
    }
}

/// The one story-composer draft for this identity: the
/// half-written story text (or media caption) plus its
/// background colour and optionally one staged
/// photo/video. An empty `body` with no media is the
/// clear tombstone (posted or discarded), carrying
/// `updated_millis` so an older synced copy cannot
/// resurrect a story already posted. Persisted in the
/// encrypted store's `app_state` by the app layer; synced
/// to own devices as `SyncStoryDraft`. Debug shows byte
/// length only — draft text is unsent plaintext.
#[derive(Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct StoryDraft {
    /// Draft text/caption; empty with no media = cleared.
    pub body: String,
    /// Background colour index (wraps into the palette).
    pub color_index: u8,
    /// Staged photo/video, if the draft is a media story.
    /// `serde(default)`: pre-media rows/frames still parse.
    #[serde(default)]
    pub media: Option<StoryDraftMedia>,
    /// Edit/clear time (Unix millis); newer wins.
    pub updated_millis: u64,
}

impl std::fmt::Debug for StoryDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "StoryDraft([{} bytes redacted], color {}, media {:?}, at {})",
            self.body.len(),
            self.color_index,
            self.media,
            self.updated_millis
        )
    }
}

impl Drop for StoryDraft {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.body);
    }
}

impl StoryDraft {
    /// Whether this row is the clear tombstone. A
    /// media-only draft (empty caption, staged photo) is
    /// a real draft, not a clear.
    #[must_use]
    pub fn is_cleared(&self) -> bool {
        self.body.is_empty() && self.media.is_none()
    }

    /// A local caption/colour edit of `existing`: stamped
    /// strictly newer than the row it replaces, so
    /// actively typing here wins the merge even under
    /// clock skew. Staged media carries over — editing
    /// the caption (even deleting it whole) never unstages
    /// the photo/video.
    #[must_use]
    pub fn local_edit(
        existing: Option<&Self>,
        body: &str,
        color_index: u8,
        now_millis: u64,
    ) -> Self {
        let media = existing.and_then(|row| row.media.clone());
        Self::local_edit_media(existing, body, color_index, media, now_millis)
    }

    /// A local edit that also stages/replaces/removes the
    /// draft media (`None` removes it, keeping the
    /// caption as a text draft).
    #[must_use]
    pub fn local_edit_media(
        existing: Option<&Self>,
        body: &str,
        color_index: u8,
        media: Option<StoryDraftMedia>,
        now_millis: u64,
    ) -> Self {
        let updated_millis = existing.map_or(now_millis, |row| {
            now_millis.max(row.updated_millis.saturating_add(1))
        });
        Self {
            body: body.to_string(),
            color_index,
            media,
            updated_millis,
        }
    }

    /// The clear tombstone after posting/discarding:
    /// empty caption, no media, stamped strictly newer.
    #[must_use]
    pub fn local_clear(existing: Option<&Self>, now_millis: u64) -> Self {
        Self::local_edit_media(existing, "", 0, None, now_millis)
    }

    /// Whether `incoming` (synced from an own device)
    /// replaces `self`: last-writer-wins, with
    /// same-millisecond ties resolving deterministically on
    /// every device — clear beats draft, then the greater
    /// body, then the greater colour index, then staged
    /// media over none, then the greater media descriptor
    /// — so concurrent edits converge and re-delivery is
    /// a no-op. A zero timestamp never wins
    /// (malformed/pre-sync rows must not erase a draft).
    #[must_use]
    pub fn synced_wins(&self, incoming: &Self) -> bool {
        if incoming.updated_millis == 0 {
            return false;
        }
        if incoming.updated_millis != self.updated_millis {
            return incoming.updated_millis > self.updated_millis;
        }
        if incoming.is_cleared() != self.is_cleared() {
            return incoming.is_cleared();
        }
        if incoming.is_cleared() {
            return false;
        }
        if incoming.body != self.body {
            return incoming.body > self.body;
        }
        if incoming.color_index != self.color_index {
            return incoming.color_index > self.color_index;
        }
        match (&incoming.media, &self.media) {
            (Some(a), Some(b)) => a.tie_key() > b.tie_key(),
            (Some(_), None) => true,
            _ => false,
        }
    }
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

    fn cleanup(path: &std::path::Path) {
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
        assert_eq!(load_draft(&store, conv).unwrap().unwrap().body, "");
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

    #[test]
    fn story_draft_lww_tombstone_and_tie_converge() {
        let draft = StoryDraft::local_edit(None, "half a story", 2, 1_000);
        assert_eq!(draft.updated_millis, 1_000);
        assert!(!draft.is_cleared());
        // Local edit stamps strictly newer even if the
        // clock went backwards (skewed sibling row).
        let edited = StoryDraft::local_edit(Some(&draft), "half a story, more", 3, 500);
        assert_eq!(edited.updated_millis, 1_001);
        // Newer synced copy wins; older and re-delivery do not.
        let from_tablet = StoryDraft {
            body: "from tablet".into(),
            color_index: 1,
            media: None,
            updated_millis: 2_000,
        };
        assert!(edited.synced_wins(&from_tablet));
        assert!(!from_tablet.synced_wins(&edited));
        assert!(!from_tablet.synced_wins(&from_tablet.clone()));
        // Clear tombstone refuses the pre-clear copy.
        let cleared = StoryDraft::local_clear(Some(&from_tablet), 3_000);
        assert!(cleared.is_cleared());
        assert!(from_tablet.synced_wins(&cleared));
        assert!(!cleared.synced_wins(&from_tablet));
        // Same-millisecond ties: greater body, then colour,
        // then clear beats text; zero time never wins.
        let aaa = StoryDraft {
            body: "aaa".into(),
            color_index: 7,
            media: None,
            updated_millis: 4_000,
        };
        let bbb = StoryDraft {
            body: "bbb".into(),
            color_index: 0,
            media: None,
            updated_millis: 4_000,
        };
        assert!(aaa.synced_wins(&bbb));
        assert!(!bbb.synced_wins(&aaa));
        let bbb2 = StoryDraft {
            body: "bbb".into(),
            color_index: 5,
            media: None,
            updated_millis: 4_000,
        };
        assert!(bbb.synced_wins(&bbb2));
        let clear_same = StoryDraft {
            body: String::new(),
            color_index: 0,
            media: None,
            updated_millis: 4_000,
        };
        assert!(bbb2.synced_wins(&clear_same));
        let zero = StoryDraft {
            body: "zero".into(),
            color_index: 0,
            media: None,
            updated_millis: 0,
        };
        assert!(!aaa.synced_wins(&zero));
        // Debug never prints the text.
        assert!(!format!("{aaa:?}").contains("aaa"));
    }

    #[test]
    fn story_media_draft_caption_edit_keeps_media_and_clear_drops_it() {
        let media = StoryDraftMedia {
            kind: "photo".into(),
            mime_type: "image/jpeg".into(),
            file_name: "photo-abc.jpg".into(),
            size_bytes: 123_456,
            width: 3000,
            height: 2000,
            preview_b64: "aGVsbG8=".into(),
            duration_ms: 0,
            trim_start_ms: 0,
            trim_end_ms: 0,
        };
        assert!(media.is_valid());
        // Media-only draft (no caption yet) is not cleared.
        let staged = StoryDraft::local_edit_media(None, "", 0, Some(media.clone()), 1_000);
        assert!(!staged.is_cleared());
        // Caption edits — including deleting the caption
        // whole — keep the staged media.
        let captioned = StoryDraft::local_edit(Some(&staged), "sunset", 0, 2_000);
        assert_eq!(captioned.media, Some(media.clone()));
        let uncapt = StoryDraft::local_edit(Some(&captioned), "", 0, 3_000);
        assert!(!uncapt.is_cleared());
        assert_eq!(uncapt.media, Some(media));
        // Removing media keeps the caption as a text draft.
        let text_only = StoryDraft::local_edit_media(Some(&captioned), "sunset", 2, None, 4_000);
        assert!(text_only.media.is_none() && !text_only.is_cleared());
        // Clear drops both and refuses the staged copy.
        let cleared = StoryDraft::local_clear(Some(&uncapt), 5_000);
        assert!(cleared.is_cleared());
        assert!(uncapt.synced_wins(&cleared));
        assert!(!cleared.synced_wins(&uncapt));
        // Same-millisecond: media beats none, greater
        // descriptor beats lesser, identical re-delivery
        // no-ops even if preview bytes differ.
        let plain = StoryDraft::local_edit(None, "sunset", 0, 6_000);
        let mut with_media = staged.clone();
        with_media.body = "sunset".into();
        with_media.updated_millis = 6_000;
        assert!(plain.synced_wins(&with_media));
        assert!(!with_media.synced_wins(&plain));
        let mut other_preview = with_media.clone();
        other_preview.media.as_mut().unwrap().preview_b64 = "d29ybGQ=".into();
        assert!(!with_media.synced_wins(&other_preview));
        // Invalid descriptors are refused by the receiver
        // shape check: wrong MIME pair, path name, zero
        // size, oversized preview.
        let mut bad = staged.media.clone().unwrap();
        bad.mime_type = "video/mp4".into();
        assert!(!bad.is_valid());
        bad.mime_type = "image/jpeg".into();
        bad.file_name = "../evil.jpg".into();
        assert!(!bad.is_valid());
        bad.file_name = "photo.jpg".into();
        bad.size_bytes = 0;
        assert!(!bad.is_valid());
        bad.size_bytes = 10;
        bad.preview_b64 = "a".repeat(STORY_DRAFT_PREVIEW_MAX_B64 + 1);
        assert!(!bad.is_valid());
        // Debug never prints the preview or file name.
        let debug = format!("{staged:?}");
        assert!(!debug.contains("aGVsbG8") && !debug.contains("photo-abc"));
        // Pre-media rows still parse (serde default).
        // Video trim range: valid, effective, and refused
        // when inverted / past the duration / on a photo.
        let mut video = staged.media.clone().unwrap();
        video.kind = "video".into();
        video.mime_type = "video/mp4".into();
        video.duration_ms = 60_000;
        assert_eq!(video.trim_range_ms(), None);
        video.trim_start_ms = 5_000;
        video.trim_end_ms = 20_000;
        assert!(video.is_valid());
        assert_eq!(video.trim_range_ms(), Some((5_000, 20_000)));
        video.trim_end_ms = 61_000;
        assert!(!video.is_valid());
        video.trim_end_ms = 5_000;
        assert!(!video.is_valid());
        let mut photo_trim = staged.media.clone().unwrap();
        photo_trim.trim_start_ms = 1;
        assert!(!photo_trim.is_valid());
        let legacy: StoryDraft =
            serde_json::from_str(r#"{"body":"old","color_index":1,"updated_millis":7}"#).unwrap();
        assert!(legacy.media.is_none() && !legacy.is_cleared());
    }
}
