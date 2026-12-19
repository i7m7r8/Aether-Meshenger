//! Stories: Signal-style 24-hour text, photo and video stories, serverless.
//!
//! Wire: [`StoryFrame`]s ride the ratchet-encrypted
//! [`CustomFrame`] passthrough with kind `story`
//! (`MessagingSession::send_custom_frame_via_node`), fanned out
//! by the app to each accepted contact individually — there is
//! no story server and no audience the sender did not choose.
//! A story is a text card on a coloured background (Signal's
//! text story) or a photo/video with an optional caption.
//! Media bytes ride inline (base64) inside the same
//! ratchet-encrypted custom frame, so they are end-to-end
//! encrypted exactly like the text and never touch a server;
//! size caps keep one frame inside the 16 MiB protocol frame
//! cap. It expires 24 hours after it was created and is swept
//! from the book, never shown stale.
//!
//! Privacy (Signal rules):
//! - [`StoryPrivacy::Contacts`] shares with accepted contacts
//!   only and shows accepted contacts' stories.
//! - [`StoryPrivacy::Hidden`] shares with nobody and —
//!   reciprocity, like turning stories off in Signal — shows
//!   nobody else's stories either.
//! - View receipts are the viewer's choice: the app only sends
//!   a `Viewed` frame when the viewer left receipts on, so a
//!   poster sees viewers only from people who opted in.
//! - Blocked / non-contact senders are dropped by the app
//!   before a frame reaches this book.
//!
//! Frames are honoured only when `frame.peer_id` equals the
//! authenticated envelope sender, posts stamped too far in the
//! future or already expired drop, and a delete only removes
//! the deleter's own story. State is a serialisable
//! [`StoryBook`] the app persists in the encrypted store.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::envelope::CustomFrame;
use crate::{MessagingError, Result};

/// `CustomFrame.kind` for story frames.
pub const STORY_KIND: &str = "story";
/// A story lives exactly this long from creation (24 hours).
pub const STORY_TTL_MILLIS: u64 = 24 * 60 * 60 * 1_000;
/// Longest story text, in chars (a card, not an essay).
pub const MAX_STORY_TEXT_CHARS: usize = 700;
/// Background palette size; `color_index` wraps into it.
pub const STORY_COLOR_COUNT: u8 = 8;
/// Most live stories kept per author; older ones drop first so
/// one flooding peer cannot grow the book without bound.
pub const MAX_STORIES_PER_AUTHOR: usize = 30;
/// Posts stamped further than this ahead of our clock drop.
pub const STORY_MAX_FUTURE_SKEW_MILLIS: u64 = 5 * 60 * 1_000;
/// Largest photo story, decoded bytes (base64 inflates by a
/// third; the frame must stay under the 16 MiB protocol cap).
pub const MAX_STORY_PHOTO_BYTES: usize = 4 * 1024 * 1024;
/// Largest video story, decoded bytes.
pub const MAX_STORY_VIDEO_BYTES: usize = 8 * 1024 * 1024;
/// Total live media bytes kept in the book across all authors;
/// oldest media stories drop first beyond it, so a flooding
/// peer cannot fill the encrypted store.
pub const MAX_STORY_MEDIA_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Who may see my stories, and whose I may see.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StoryPrivacy {
    /// Accepted contacts only, both directions.
    #[default]
    Contacts,
    /// Share with nobody; see nobody (reciprocity).
    Hidden,
}

impl StoryPrivacy {
    /// Whether a story may be sent to this peer.
    #[must_use]
    pub fn may_share(self, peer_is_contact: bool) -> bool {
        match self {
            Self::Contacts => peer_is_contact,
            Self::Hidden => false,
        }
    }

    /// Whether this peer's stories may be shown.
    #[must_use]
    pub fn may_see(self, peer_is_contact: bool) -> bool {
        self.may_share(peer_is_contact)
    }
}

/// One live story card.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Story {
    /// Story id (author-chosen, unique per story).
    pub id: Uuid,
    /// Author peer id (the authenticated sender, or ourselves).
    pub author: String,
    /// Card text, trimmed, at most [`MAX_STORY_TEXT_CHARS`].
    pub text: String,
    /// Background palette index, `< STORY_COLOR_COUNT`.
    pub color_index: u8,
    /// Unix millis when the author created it; expiry basis.
    pub created_millis: u64,
    /// Photo/video payload; `None` for a text card. `text`
    /// is the caption when media is present (may be empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<StoryMedia>,
}

/// Whether a story medium is a photo or a video.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StoryMediaKind {
    /// Still image (jpeg/png/webp/gif).
    Photo,
    /// Video clip (mp4/webm/mov).
    Video,
}

/// One photo/video story payload. `data_b64` is the whole
/// medium, base64-encoded, carried inside the
/// ratchet-encrypted frame and persisted only inside the
/// encrypted store; `blake3_hex` is verified on receipt so a
/// corrupted or substituted payload drops instead of showing.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoryMedia {
    /// Photo or video.
    pub kind: StoryMediaKind,
    /// MIME type, from the allowlist for `kind`.
    pub mime_type: String,
    /// Original file name (display only, never a path).
    pub file_name: String,
    /// Decoded byte length; must match `data_b64`.
    pub size_bytes: u64,
    /// BLAKE3 hex of the decoded bytes.
    pub blake3_hex: String,
    /// Pixel width when known (0 = unknown).
    #[serde(default)]
    pub width: u32,
    /// Pixel height when known (0 = unknown).
    #[serde(default)]
    pub height: u32,
    /// Video duration when known (0 = unknown / photo).
    #[serde(default)]
    pub duration_millis: u64,
    /// Base64 of the whole medium.
    pub data_b64: String,
}

impl StoryMedia {
    /// Build from raw bytes, computing size + hash.
    #[must_use]
    pub fn from_bytes(
        kind: StoryMediaKind,
        mime_type: &str,
        file_name: &str,
        width: u32,
        height: u32,
        duration_millis: u64,
        bytes: &[u8],
    ) -> Self {
        Self {
            kind,
            mime_type: mime_type.to_string(),
            file_name: file_name.to_string(),
            size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            blake3_hex: aether_crypto::hash::blake3_hex(bytes),
            width,
            height,
            duration_millis,
            data_b64: base64_encode(bytes),
        }
    }

    /// Decoded bytes, verified against size + hash.
    ///
    /// # Errors
    ///
    /// Returns an error when the payload is malformed,
    /// oversized for its kind, an unlisted MIME type, or the
    /// size/hash does not match the bytes.
    pub fn decoded(&self) -> Result<Vec<u8>> {
        validate_media(self)?;
        base64_decode(&self.data_b64)
    }
}

fn validate_media(media: &StoryMedia) -> Result<()> {
    let (cap, mimes): (usize, &[&str]) = match media.kind {
        StoryMediaKind::Photo => (
            MAX_STORY_PHOTO_BYTES,
            &["image/jpeg", "image/png", "image/webp", "image/gif"],
        ),
        StoryMediaKind::Video => (
            MAX_STORY_VIDEO_BYTES,
            &["video/mp4", "video/webm", "video/quicktime"],
        ),
    };
    if !mimes.contains(&media.mime_type.as_str()) {
        return Err(MessagingError::Invalid(format!(
            "story media type {} is not allowed",
            media.mime_type
        )));
    }
    if media.file_name.is_empty()
        || media.file_name.len() > 128
        || media.file_name.contains(['/', '\\'])
    {
        return Err(MessagingError::Invalid(
            "story media file name is invalid".to_string(),
        ));
    }
    let bytes = base64_decode(&media.data_b64)?;
    if bytes.is_empty() || bytes.len() > cap {
        return Err(MessagingError::Invalid(format!(
            "story media is {} bytes (max {cap})",
            bytes.len()
        )));
    }
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != media.size_bytes
        || aether_crypto::hash::blake3_hex(&bytes) != media.blake3_hex
    {
        return Err(MessagingError::Invalid(
            "story media size/hash mismatch".to_string(),
        ));
    }
    Ok(())
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(char::from(B64[(n >> 18) as usize & 63]));
        out.push(char::from(B64[(n >> 12) as usize & 63]));
        out.push(if chunk.len() > 1 {
            char::from(B64[(n >> 6) as usize & 63])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(B64[n as usize & 63])
        } else {
            '='
        });
    }
    out
}

fn base64_decode(text: &str) -> Result<Vec<u8>> {
    let bad = || MessagingError::Invalid("story media is not valid base64".to_string());
    let raw = text.as_bytes();
    if raw.is_empty() || !raw.len().is_multiple_of(4) {
        return Err(bad());
    }
    let val = |c: u8| -> Result<u32> {
        match c {
            b'A'..=b'Z' => Ok(u32::from(c - b'A')),
            b'a'..=b'z' => Ok(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Ok(u32::from(c - b'0') + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(bad()),
        }
    };
    let mut out = Vec::with_capacity(raw.len() / 4 * 3);
    for (i, chunk) in raw.chunks(4).enumerate() {
        let last = i == raw.len() / 4 - 1;
        let pad = chunk
            .iter()
            .fold(0usize, |n, &c| n + usize::from(c == b'='));
        if pad > 0 && (!last || pad > 2 || chunk[4 - pad..].iter().any(|&c| c != b'=')) {
            return Err(bad());
        }
        let mut n: u32 = 0;
        for &c in chunk {
            n = (n << 6) | if c == b'=' { 0 } else { val(c)? };
        }
        out.push(u8::try_from(n >> 16).map_err(|_| bad())?);
        if pad < 2 {
            out.push(u8::try_from((n >> 8) & 0xff).map_err(|_| bad())?);
        }
        if pad < 1 {
            out.push(u8::try_from(n & 0xff).map_err(|_| bad())?);
        }
    }
    Ok(out)
}

impl Story {
    /// When this story stops being shown.
    #[must_use]
    pub fn expires_millis(&self) -> u64 {
        self.created_millis.saturating_add(STORY_TTL_MILLIS)
    }

    /// Whether the story is still live at `now_millis`.
    #[must_use]
    pub fn is_live(&self, now_millis: u64) -> bool {
        now_millis < self.expires_millis()
    }
}

/// What a story frame does.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum StoryAction {
    /// Publish a new story card.
    Post {
        /// Card text.
        text: String,
        /// Background palette index.
        color_index: u8,
        /// Unix millis when created (author clock).
        created_millis: u64,
        /// Photo/video payload; absent for text cards and for
        /// frames from older builds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media: Option<StoryMedia>,
    },
    /// Delete one of the sender's own stories early.
    Delete,
    /// The sender viewed our story (view receipt, opt-in).
    Viewed {
        /// Unix millis when viewed (viewer clock).
        viewed_millis: u64,
    },
    /// An action from a newer build (forward compatibility):
    /// parses, applies as `Ignored`, never an error.
    #[serde(other)]
    Unknown,
}

/// One story wire frame (JSON payload of a [`CustomFrame`]).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoryFrame {
    /// Sender peer id; must equal the envelope sender.
    pub peer_id: String,
    /// Story the frame is about.
    pub story_id: Uuid,
    /// Post / delete / viewed.
    #[serde(flatten)]
    pub action: StoryAction,
}

impl StoryFrame {
    /// Wrap as a [`CustomFrame`] for the session passthrough.
    ///
    /// # Errors
    ///
    /// Returns an error if serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: STORY_KIND.to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Parse a [`CustomFrame`]; `Ok(None)` for other kinds.
    ///
    /// # Errors
    ///
    /// Returns an error when a story kind carries bad JSON.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != STORY_KIND {
            return Ok(None);
        }
        let parsed: Self = serde_json::from_str(&frame.payload_json)
            .map_err(|e| MessagingError::Invalid(format!("bad story frame: {e}")))?;
        Ok(Some(parsed))
    }
}

/// What applying a remote frame changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoryOutcome {
    /// A new story was stored.
    Posted,
    /// A story was deleted by its author.
    Deleted,
    /// A view receipt for our story was recorded.
    Viewed,
    /// Dropped: forgery, expired, duplicate, or not ours.
    Ignored,
}

/// One ring in the stories row: an author with live stories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoryRing {
    /// Author peer id.
    pub author: String,
    /// Live story count for this author.
    pub count: usize,
    /// True while any live story is unseen (gradient ring).
    pub has_unseen: bool,
    /// Newest live story's creation time (row ordering).
    pub latest_millis: u64,
}

/// All live stories (ours + received), seen marks, and the
/// viewers of our own stories. Serialisable for the encrypted
/// store; expiry is enforced on every read and by
/// [`StoryBook::sweep`].
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoryBook {
    stories: Vec<Story>,
    seen: BTreeSet<Uuid>,
    /// Our story id -> viewer peer id -> first viewed millis.
    viewers: BTreeMap<Uuid, BTreeMap<String, u64>>,
}

impl StoryBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create one of our own stories and the frame to fan out.
    ///
    /// # Errors
    ///
    /// Returns an error when the text is empty or too long.
    pub fn post_own(
        &mut self,
        local_peer_id: &str,
        text: &str,
        color_index: u8,
        now_millis: u64,
    ) -> Result<StoryFrame> {
        let text = validate_text(text)?;
        let story = Story {
            id: Uuid::now_v7(),
            author: local_peer_id.to_string(),
            text: text.clone(),
            color_index: color_index % STORY_COLOR_COUNT,
            created_millis: now_millis,
            media: None,
        };
        let frame = StoryFrame {
            peer_id: local_peer_id.to_string(),
            story_id: story.id,
            action: StoryAction::Post {
                text,
                color_index: story.color_index,
                created_millis: now_millis,
                media: None,
            },
        };
        self.insert(story, now_millis);
        Ok(frame)
    }

    /// Create one of our own photo/video stories (caption may
    /// be empty) and the frame to fan out. The medium is
    /// validated (allowlist, cap, size/hash) before anything
    /// is stored or sent.
    ///
    /// # Errors
    ///
    /// Returns an error when the caption is too long or the
    /// medium fails validation.
    pub fn post_own_media(
        &mut self,
        local_peer_id: &str,
        caption: &str,
        media: StoryMedia,
        now_millis: u64,
    ) -> Result<StoryFrame> {
        validate_media(&media)?;
        let caption = validate_caption(caption)?;
        let story = Story {
            id: Uuid::now_v7(),
            author: local_peer_id.to_string(),
            text: caption.clone(),
            color_index: 0,
            created_millis: now_millis,
            media: Some(media.clone()),
        };
        let frame = StoryFrame {
            peer_id: local_peer_id.to_string(),
            story_id: story.id,
            action: StoryAction::Post {
                text: caption,
                color_index: 0,
                created_millis: now_millis,
                media: Some(media),
            },
        };
        self.insert(story, now_millis);
        Ok(frame)
    }

    /// Delete one of our own stories; returns the frame to fan
    /// out, or `None` when it is not ours / already gone.
    pub fn delete_own(&mut self, local_peer_id: &str, story_id: Uuid) -> Option<StoryFrame> {
        let before = self.stories.len();
        self.stories
            .retain(|story| !(story.id == story_id && story.author == local_peer_id));
        if self.stories.len() == before {
            return None;
        }
        self.seen.remove(&story_id);
        self.viewers.remove(&story_id);
        Some(StoryFrame {
            peer_id: local_peer_id.to_string(),
            story_id,
            action: StoryAction::Delete,
        })
    }

    /// Apply a frame from `envelope_sender` (authenticated).
    /// `local_peer_id` identifies our own stories for view
    /// receipts. Anything forged, expired, duplicated, or
    /// about someone else's story is [`StoryOutcome::Ignored`].
    pub fn apply_remote(
        &mut self,
        envelope_sender: &str,
        local_peer_id: &str,
        frame: &StoryFrame,
        now_millis: u64,
    ) -> StoryOutcome {
        if frame.peer_id != envelope_sender || envelope_sender == local_peer_id {
            return StoryOutcome::Ignored;
        }
        match &frame.action {
            StoryAction::Post {
                text,
                color_index,
                created_millis,
                media,
            } => {
                if *created_millis > now_millis.saturating_add(STORY_MAX_FUTURE_SKEW_MILLIS) {
                    return StoryOutcome::Ignored;
                }
                // Media stories may carry an empty caption;
                // text cards may not be empty. A medium that
                // fails validation drops the whole story.
                let text = if media.is_some() {
                    if media.as_ref().is_some_and(|m| validate_media(m).is_err()) {
                        return StoryOutcome::Ignored;
                    }
                    match validate_caption(text) {
                        Ok(caption) => caption,
                        Err(_) => return StoryOutcome::Ignored,
                    }
                } else {
                    match validate_text(text) {
                        Ok(text) => text,
                        Err(_) => return StoryOutcome::Ignored,
                    }
                };
                let story = Story {
                    id: frame.story_id,
                    author: envelope_sender.to_string(),
                    text,
                    color_index: color_index % STORY_COLOR_COUNT,
                    created_millis: *created_millis,
                    media: media.clone(),
                };
                if !story.is_live(now_millis) {
                    return StoryOutcome::Ignored;
                }
                if self
                    .stories
                    .iter()
                    .any(|existing| existing.id == story.id && existing.author == story.author)
                {
                    return StoryOutcome::Ignored;
                }
                self.insert(story, now_millis);
                StoryOutcome::Posted
            }
            StoryAction::Unknown => StoryOutcome::Ignored,
            StoryAction::Delete => {
                let before = self.stories.len();
                self.stories.retain(|story| {
                    !(story.id == frame.story_id && story.author == envelope_sender)
                });
                if self.stories.len() == before {
                    return StoryOutcome::Ignored;
                }
                self.seen.remove(&frame.story_id);
                StoryOutcome::Deleted
            }
            StoryAction::Viewed { viewed_millis } => {
                let ours = self.stories.iter().any(|story| {
                    story.id == frame.story_id
                        && story.author == local_peer_id
                        && story.is_live(now_millis)
                });
                if !ours || *viewed_millis > now_millis.saturating_add(STORY_MAX_FUTURE_SKEW_MILLIS)
                {
                    return StoryOutcome::Ignored;
                }
                let entry = self
                    .viewers
                    .entry(frame.story_id)
                    .or_default()
                    .entry(envelope_sender.to_string())
                    .or_insert(*viewed_millis);
                *entry = (*entry).min(*viewed_millis);
                StoryOutcome::Viewed
            }
        }
    }

    /// Mark a story seen; `true` only the first time (the app
    /// sends at most one view receipt per story).
    pub fn mark_seen(&mut self, story_id: Uuid) -> bool {
        self.seen.insert(story_id)
    }

    /// Whether a story was already seen on this device.
    #[must_use]
    pub fn is_seen(&self, story_id: Uuid) -> bool {
        self.seen.contains(&story_id)
    }

    /// Drop every expired story (and its seen/viewer marks).
    /// Returns how many stories expired.
    pub fn sweep(&mut self, now_millis: u64) -> usize {
        let before = self.stories.len();
        let live: BTreeSet<Uuid> = self
            .stories
            .iter()
            .filter(|story| story.is_live(now_millis))
            .map(|story| story.id)
            .collect();
        self.stories.retain(|story| live.contains(&story.id));
        self.seen.retain(|id| live.contains(id));
        self.viewers.retain(|id, _| live.contains(id));
        before - self.stories.len()
    }

    /// Live stories by one author, oldest first (viewer order).
    #[must_use]
    pub fn stories_of(&self, author: &str, now_millis: u64) -> Vec<Story> {
        let mut stories: Vec<Story> = self
            .stories
            .iter()
            .filter(|story| story.author == author && story.is_live(now_millis))
            .cloned()
            .collect();
        stories.sort_by_key(|story| story.created_millis);
        stories
    }

    /// Our own live stories, oldest first.
    #[must_use]
    pub fn own_stories(&self, local_peer_id: &str, now_millis: u64) -> Vec<Story> {
        self.stories_of(local_peer_id, now_millis)
    }

    /// Rings for the stories row (other authors only; our own
    /// tile is separate): unseen first, then newest first —
    /// Signal's row order.
    #[must_use]
    pub fn rings(&self, local_peer_id: &str, now_millis: u64) -> Vec<StoryRing> {
        let mut by_author: BTreeMap<String, StoryRing> = BTreeMap::new();
        for story in &self.stories {
            if story.author == local_peer_id || !story.is_live(now_millis) {
                continue;
            }
            let ring = by_author
                .entry(story.author.clone())
                .or_insert_with(|| StoryRing {
                    author: story.author.clone(),
                    count: 0,
                    has_unseen: false,
                    latest_millis: 0,
                });
            ring.count += 1;
            ring.has_unseen |= !self.seen.contains(&story.id);
            ring.latest_millis = ring.latest_millis.max(story.created_millis);
        }
        let mut rings: Vec<StoryRing> = by_author.into_values().collect();
        rings.sort_by(|a, b| {
            b.has_unseen
                .cmp(&a.has_unseen)
                .then_with(|| b.latest_millis.cmp(&a.latest_millis))
                .then_with(|| a.author.cmp(&b.author))
        });
        rings
    }

    /// Viewers of one of our stories, earliest first:
    /// `(viewer peer id, first viewed millis)`. Only viewers
    /// who left view receipts on ever appear here.
    #[must_use]
    pub fn viewers_of(&self, story_id: Uuid) -> Vec<(String, u64)> {
        let mut viewers: Vec<(String, u64)> = self
            .viewers
            .get(&story_id)
            .map_or_default(|map| map.iter().map(|(peer, at)| (peer.clone(), *at)).collect());
        viewers.sort_by_key(|(_, at)| *at);
        viewers
    }

    fn insert(&mut self, story: Story, now_millis: u64) {
        self.sweep(now_millis);
        let author = story.author.clone();
        self.stories.push(story);
        // Per-author cap: drop that author's oldest beyond it.
        let mine: Vec<Uuid> = self
            .stories
            .iter()
            .filter(|existing| existing.author == author)
            .map(|existing| existing.id)
            .collect();
        if mine.len() > MAX_STORIES_PER_AUTHOR {
            self.stories.sort_by_key(|existing| existing.created_millis);
            let excess = mine.len() - MAX_STORIES_PER_AUTHOR;
            let drop_ids: BTreeSet<Uuid> = self
                .stories
                .iter()
                .filter(|existing| existing.author == author)
                .take(excess)
                .map(|existing| existing.id)
                .collect();
            self.stories
                .retain(|existing| !drop_ids.contains(&existing.id));
            self.seen.retain(|id| !drop_ids.contains(id));
            self.viewers.retain(|id, _| !drop_ids.contains(id));
        }
        // Total live media cap: drop oldest media stories
        // (never the one just inserted, which is newest).
        loop {
            let total: usize = self
                .stories
                .iter()
                .filter_map(|story| story.media.as_ref())
                .map(|media| usize::try_from(media.size_bytes).unwrap_or(usize::MAX))
                .sum();
            if total <= MAX_STORY_MEDIA_TOTAL_BYTES {
                break;
            }
            let Some(oldest) = self
                .stories
                .iter()
                .filter(|story| story.media.is_some())
                .min_by_key(|story| story.created_millis)
                .map(|story| story.id)
            else {
                break;
            };
            self.stories.retain(|story| story.id != oldest);
            self.seen.remove(&oldest);
            self.viewers.remove(&oldest);
        }
    }
}

fn validate_caption(text: &str) -> Result<String> {
    let trimmed = text.trim();
    if trimmed.chars().count() > MAX_STORY_TEXT_CHARS {
        return Err(MessagingError::Invalid(format!(
            "story caption is longer than {MAX_STORY_TEXT_CHARS} characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_text(text: &str) -> Result<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(MessagingError::Invalid("story text is empty".to_string()));
    }
    if trimmed.chars().count() > MAX_STORY_TEXT_CHARS {
        return Err(MessagingError::Invalid(format!(
            "story text is longer than {MAX_STORY_TEXT_CHARS} characters"
        )));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post_frame(peer: &str, text: &str, created: u64) -> StoryFrame {
        StoryFrame {
            peer_id: peer.to_string(),
            story_id: Uuid::now_v7(),
            action: StoryAction::Post {
                text: text.to_string(),
                color_index: 1,
                created_millis: created,
                media: None,
            },
        }
    }

    #[test]
    fn post_expires_after_exactly_24_hours() {
        let mut book = StoryBook::new();
        let frame = book.post_own("me", "  hello  ", 9, 1_000).unwrap();
        let own = book.own_stories("me", 1_000);
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].text, "hello", "text is trimmed");
        assert_eq!(own[0].color_index, 1, "colour wraps into palette");
        assert_eq!(frame.story_id, own[0].id);
        assert_eq!(
            book.own_stories("me", 1_000 + STORY_TTL_MILLIS - 1).len(),
            1
        );
        assert_eq!(book.own_stories("me", 1_000 + STORY_TTL_MILLIS), Vec::new());
        assert_eq!(book.sweep(1_000 + STORY_TTL_MILLIS), 1);
        assert!(book.post_own("me", "   ", 0, 0).is_err());
        assert!(
            book.post_own("me", &"x".repeat(MAX_STORY_TEXT_CHARS + 1), 0, 0)
                .is_err()
        );
    }

    #[test]
    fn remote_post_forgery_future_expired_and_duplicate_drop() {
        let mut book = StoryBook::new();
        let frame = post_frame("bob", "hi", 10_000);
        assert_eq!(
            book.apply_remote("mallory", "me", &frame, 10_000),
            StoryOutcome::Ignored,
            "forged sender"
        );
        assert_eq!(
            book.apply_remote("bob", "me", &frame, 10_000),
            StoryOutcome::Posted
        );
        assert_eq!(
            book.apply_remote("bob", "me", &frame, 10_001),
            StoryOutcome::Ignored,
            "duplicate"
        );
        let future = post_frame("bob", "future", 10_000 + STORY_MAX_FUTURE_SKEW_MILLIS + 1);
        assert_eq!(
            book.apply_remote("bob", "me", &future, 10_000),
            StoryOutcome::Ignored
        );
        let stale = post_frame("bob", "old", 10_000);
        assert_eq!(
            book.apply_remote("bob", "me", &stale, 10_000 + STORY_TTL_MILLIS),
            StoryOutcome::Ignored,
            "already expired on arrival"
        );
        assert_eq!(book.stories_of("bob", 10_000).len(), 1);
    }

    #[test]
    fn delete_only_by_author_and_view_receipts_only_for_own() {
        let mut book = StoryBook::new();
        let mine = book.post_own("me", "mine", 0, 1_000).unwrap();
        let bobs = post_frame("bob", "bobs", 1_000);
        book.apply_remote("bob", "me", &bobs, 1_000);
        // Mallory cannot delete Bob's story; Bob can.
        let forged_delete = StoryFrame {
            peer_id: "mallory".into(),
            story_id: bobs.story_id,
            action: StoryAction::Delete,
        };
        assert_eq!(
            book.apply_remote("mallory", "me", &forged_delete, 1_100),
            StoryOutcome::Ignored
        );
        let delete = StoryFrame {
            peer_id: "bob".into(),
            story_id: bobs.story_id,
            action: StoryAction::Delete,
        };
        assert_eq!(
            book.apply_remote("bob", "me", &delete, 1_100),
            StoryOutcome::Deleted
        );
        // View receipt for our story records once, earliest wins.
        for viewed in [2_000, 1_500] {
            let frame = StoryFrame {
                peer_id: "bob".into(),
                story_id: mine.story_id,
                action: StoryAction::Viewed {
                    viewed_millis: viewed,
                },
            };
            assert_eq!(
                book.apply_remote("bob", "me", &frame, 2_000),
                StoryOutcome::Viewed
            );
        }
        assert_eq!(
            book.viewers_of(mine.story_id),
            vec![("bob".to_string(), 1_500)]
        );
        // A receipt about Bob's (deleted) story is not ours.
        let frame = StoryFrame {
            peer_id: "bob".into(),
            story_id: bobs.story_id,
            action: StoryAction::Viewed {
                viewed_millis: 2_000,
            },
        };
        assert_eq!(
            book.apply_remote("bob", "me", &frame, 2_000),
            StoryOutcome::Ignored
        );
        assert!(book.delete_own("me", mine.story_id).is_some());
        assert_eq!(book.viewers_of(mine.story_id), Vec::new());
    }

    #[test]
    fn rings_unseen_first_then_newest_and_seen_marks() {
        let mut book = StoryBook::new();
        let old = post_frame("alice", "old", 1_000);
        let new = post_frame("bob", "new", 5_000);
        book.apply_remote("alice", "me", &old, 5_000);
        book.apply_remote("bob", "me", &new, 5_000);
        let rings = book.rings("me", 5_000);
        assert_eq!(rings[0].author, "bob", "newest unseen first");
        assert!(rings.iter().all(|ring| ring.has_unseen));
        assert!(book.mark_seen(new.story_id));
        assert!(!book.mark_seen(new.story_id), "seen only first time");
        let rings = book.rings("me", 5_000);
        assert_eq!(rings[0].author, "alice", "unseen before seen");
        assert!(!rings[1].has_unseen);
    }

    #[test]
    fn privacy_reciprocity_and_wire_round_trip() {
        assert!(StoryPrivacy::Contacts.may_share(true));
        assert!(!StoryPrivacy::Contacts.may_share(false));
        assert!(!StoryPrivacy::Hidden.may_share(true));
        assert!(!StoryPrivacy::Hidden.may_see(true), "hide mine, see nobody");
        let frame = post_frame("bob", "hi", 7);
        let custom = frame.to_custom_frame().unwrap();
        assert_eq!(custom.kind, STORY_KIND);
        assert_eq!(StoryFrame::from_custom_frame(&custom).unwrap(), Some(frame));
        let other = CustomFrame {
            kind: "presence".into(),
            payload_json: "{}".into(),
        };
        assert_eq!(StoryFrame::from_custom_frame(&other).unwrap(), None);
    }

    #[test]
    fn per_author_cap_drops_oldest() {
        let mut book = StoryBook::new();
        for i in 0..(MAX_STORIES_PER_AUTHOR + 5) {
            let created = 1_000 + u64::try_from(i).unwrap();
            let frame = post_frame("bob", "spam", created);
            book.apply_remote("bob", "me", &frame, created);
        }
        let stories = book.stories_of("bob", 2_000);
        assert_eq!(stories.len(), MAX_STORIES_PER_AUTHOR);
        assert_eq!(stories[0].created_millis, 1_005, "oldest dropped");
    }

    #[test]
    fn media_story_round_trip_and_validation() {
        let bytes = vec![0xffu8, 0xd8, 0xff, 1, 2, 3, 4, 5];
        let media = StoryMedia::from_bytes(
            StoryMediaKind::Photo,
            "image/jpeg",
            "pic.jpg",
            2,
            2,
            0,
            &bytes,
        );
        assert_eq!(media.decoded().unwrap(), bytes);
        let mut book = StoryBook::new();
        let frame = book
            .post_own_media("me", "  caption  ", media.clone(), 1_000)
            .unwrap();
        let own = book.own_stories("me", 1_000);
        assert_eq!(own[0].text, "caption");
        assert_eq!(own[0].media.as_ref().unwrap().kind, StoryMediaKind::Photo);
        // Remote book accepts it; expiry still 24h.
        let mut peer = StoryBook::new();
        assert_eq!(
            peer.apply_remote("me", "bob", &frame, 1_000),
            StoryOutcome::Posted
        );
        assert_eq!(peer.stories_of("me", 1_000 + STORY_TTL_MILLIS), Vec::new());
        // Empty caption is fine for media.
        assert!(book.post_own_media("me", "", media.clone(), 1_100).is_ok());
        // Tampered payload / bad mime / oversize drop.
        let mut tampered = media.clone();
        tampered.data_b64 = base64_encode(&[9u8; 8]);
        assert!(tampered.decoded().is_err(), "hash mismatch");
        let mut bad_mime = media.clone();
        bad_mime.mime_type = "application/x-msdownload".into();
        assert!(bad_mime.decoded().is_err());
        let big = StoryMedia::from_bytes(
            StoryMediaKind::Photo,
            "image/png",
            "big.png",
            0,
            0,
            0,
            &vec![0u8; MAX_STORY_PHOTO_BYTES + 1],
        );
        assert!(big.decoded().is_err(), "over photo cap");
        let bad_frame = StoryFrame {
            peer_id: "bob".into(),
            story_id: Uuid::now_v7(),
            action: StoryAction::Post {
                text: String::new(),
                color_index: 0,
                created_millis: 1_000,
                media: Some(tampered),
            },
        };
        assert_eq!(
            peer.apply_remote("bob", "me", &bad_frame, 1_000),
            StoryOutcome::Ignored
        );
        // Base64 codec edge cases.
        for data in [&b""[..], b"a", b"ab", b"abc", b"abcd", &[0u8, 255, 128, 64]] {
            if data.is_empty() {
                assert!(base64_decode("").is_err());
            } else {
                assert_eq!(base64_decode(&base64_encode(data)).unwrap(), data);
            }
        }
        assert!(base64_decode("a===").is_err());
        assert!(base64_decode("ab=c").is_err());
    }

    #[test]
    fn old_text_frame_without_media_field_still_parses() {
        let json = format!(
            r#"{{"peer_id":"bob","story_id":"{}","action":"post","text":"hi","color_index":1,"created_millis":1000}}"#,
            Uuid::now_v7()
        );
        let custom = CustomFrame {
            kind: STORY_KIND.into(),
            payload_json: json,
        };
        let frame = StoryFrame::from_custom_frame(&custom).unwrap().unwrap();
        let mut book = StoryBook::new();
        assert_eq!(
            book.apply_remote("bob", "me", &frame, 1_000),
            StoryOutcome::Posted
        );
    }
}
