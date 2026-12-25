//! Stories: Signal-style 24-hour text, photo and video stories, serverless.
//!
//! Wire: [`StoryFrame`]s ride the ratchet-encrypted
//! [`CustomFrame`] passthrough with kind `story`
//! (`MessagingSession::send_custom_frame_via_node`), fanned out
//! by the app to each accepted contact individually — there is
//! no story server and no audience the sender did not choose.
//! A story is a text card on a coloured background (Signal's
//! text story) or a photo/video with an optional caption.
//! Small media may ride inline (base64) inside the same
//! ratchet-encrypted custom frame; large media streams as
//! 64 KiB [`StoryAction::MediaChunk`] frames spooled to disk
//! by the receiver, so story media size is unlimited
//! (Jami-style) and never buffered whole in RAM. Either way
//! it is end-to-end encrypted and never touches a server. It expires 24 hours after it was created and is swept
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
//! PQ audit note: there is no standalone story signature
//! (classical or otherwise) to downgrade — authentication is
//! the ratchet envelope itself, whose session root mixes the
//! hybrid-KEM handshake secret and whose establishment is
//! hybrid-signed; the DHT story deposit inherits the mailbox
//! manifest properties (see `crate::dht_mailbox`). Frames are honoured only when `frame.peer_id` equals the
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
/// Story text/caption have no fixed length limit
/// (Jami-style); the transport frame bound is the ceiling.
/// Background palette size; `color_index` wraps into it.
pub const STORY_COLOR_COUNT: u8 = 8;
/// Live stories per author have no fixed count limit; the
/// 24-hour expiry and the total live-media byte budget below
/// are the resource bounds.
/// Posts stamped further than this ahead of our clock drop.
pub const STORY_MAX_FUTURE_SKEW_MILLIS: u64 = 5 * 60 * 1_000;
/// Largest *inline* photo story, decoded bytes: base64 in
/// one ratchet frame must fit the transport frame bound.
/// Larger media uses the chunked path, which has no size
/// limit. Legacy constant, kept for source compatibility.
pub const MAX_STORY_PHOTO_BYTES: usize = 11 * 1024 * 1024;
/// Largest *inline* video story (same rationale).
pub const MAX_STORY_VIDEO_BYTES: usize = 11 * 1024 * 1024;
/// Legacy total-media constant, kept for source
/// compatibility; no longer enforced — live media is bounded
/// by the 24 h expiry and device storage, not a fixed cap.
pub const MAX_STORY_MEDIA_TOTAL_BYTES: usize = 512 * 1024 * 1024;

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
    /// Card text, trimmed; no fixed length limit.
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
    /// Base64 of the whole medium (inline path only; empty
    /// when `chunked`).
    #[serde(default)]
    pub data_b64: String,
    /// True when the medium streams as `MediaChunk` frames
    /// and spools to a local file (unlimited size).
    #[serde(default)]
    pub chunked: bool,
    /// Local file holding the medium on this device (own
    /// post or completed download). Never sent on the wire:
    /// the app strips it from outgoing frames.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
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
            chunked: false,
            local_path: None,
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
        if let Some(path) = &self.local_path {
            // Chunked media size is unlimited on the wire,
            // so this read must be capped itself: a peer's
            // multi-GB chunked photo story was read whole
            // into RAM on the UI thread before any decode
            // cap applied. 128 MiB matches the viewer cap.
            use std::io::Read as _;
            const MAX_DECODED_BYTES: u64 = 128 * 1024 * 1024;
            if self.size_bytes > MAX_DECODED_BYTES {
                return Err(MessagingError::Invalid(
                    "story media too large to decode inline".to_string(),
                ));
            }
            let file = std::fs::File::open(path)
                .map_err(|e| MessagingError::Invalid(format!("story media file: {e}")))?;
            let mut bytes = Vec::new();
            file.take(MAX_DECODED_BYTES + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| MessagingError::Invalid(format!("story media file: {e}")))?;
            if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_DECODED_BYTES {
                return Err(MessagingError::Invalid(
                    "story media too large to decode inline".to_string(),
                ));
            }
            if self.size_bytes != 0
                && u64::try_from(bytes.len()).unwrap_or(u64::MAX) != self.size_bytes
            {
                return Err(MessagingError::Invalid(
                    "story media size mismatch".to_string(),
                ));
            }
            if !self.blake3_hex.is_empty()
                && aether_crypto::hash::blake3_hex(&bytes) != self.blake3_hex
            {
                return Err(MessagingError::Invalid(
                    "story media hash mismatch".to_string(),
                ));
            }
            return Ok(bytes);
        }
        if self.chunked {
            return Err(MessagingError::Invalid(
                "story media is still downloading".to_string(),
            ));
        }
        base64_decode(&self.data_b64)
    }

    /// Descriptor for the chunked path: metadata + hash, no
    /// inline bytes, no local path. Size is unlimited.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn chunked_descriptor(
        kind: StoryMediaKind,
        mime_type: &str,
        file_name: &str,
        width: u32,
        height: u32,
        duration_millis: u64,
        size_bytes: u64,
        blake3_hex: String,
    ) -> Self {
        Self {
            kind,
            mime_type: mime_type.to_string(),
            file_name: file_name.to_string(),
            size_bytes,
            blake3_hex,
            width,
            height,
            duration_millis,
            data_b64: String::new(),
            chunked: true,
            local_path: None,
        }
    }

    /// Number of 64 KiB chunks the chunked path needs.
    #[must_use]
    pub fn chunk_count(&self) -> u64 {
        self.size_bytes.div_ceil(STORY_CHUNK_BYTES as u64).max(1)
    }
}

/// Raw bytes per story media chunk frame.
pub const STORY_CHUNK_BYTES: usize = 64 * 1024;

/// Encode one raw chunk for a `MediaChunk` frame.
#[must_use]
pub fn story_chunk_b64(bytes: &[u8]) -> String {
    base64_encode(bytes)
}

/// Decode one `MediaChunk` frame's payload.
///
/// # Errors
/// When the payload is not valid base64 or exceeds one chunk.
pub fn story_chunk_bytes(data_b64: &str) -> Result<Vec<u8>> {
    let bytes = base64_decode(data_b64)?;
    if bytes.len() > STORY_CHUNK_BYTES {
        return Err(MessagingError::Invalid(
            "story media chunk too large".to_string(),
        ));
    }
    Ok(bytes)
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
    if media.file_name.is_empty() || media.file_name.contains(['/', '\\']) {
        return Err(MessagingError::Invalid(
            "story media file name is invalid".to_string(),
        ));
    }
    if media.chunked {
        // Descriptor only: bytes arrive as MediaChunk frames
        // and are hash-verified from the spool file on
        // completion, so size here is unlimited.
        if media.size_bytes == 0
            || !media.data_b64.is_empty()
            || media.blake3_hex.len() != 64
            || !media.blake3_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(MessagingError::Invalid(
                "chunked story media descriptor is invalid".to_string(),
            ));
        }
        return Ok(());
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
    /// One 64 KiB piece of a chunked medium, base64 inside
    /// the ratchet frame. The receiver spools it to disk at
    /// `index * STORY_CHUNK_BYTES`; the story appears only
    /// once every chunk arrived and the hash verified.
    MediaChunk {
        /// Chunk index (0-based).
        index: u64,
        /// Total chunks.
        total: u64,
        /// Base64 of this chunk's raw bytes.
        data_b64: String,
    },
    /// Delete one of the sender's own stories early.
    Delete,
    /// The sender viewed our story (view receipt, opt-in).
    Viewed {
        /// Unix millis when viewed (viewer clock).
        viewed_millis: u64,
    },
    /// Signal story reply: text sent only to the author,
    /// bound to this story id (never a group/public post).
    Reply {
        /// Reply text.
        text: String,
        /// Unix millis when replied (sender clock).
        replied_millis: u64,
    },
    /// Signal story reaction: one emoji per viewer per
    /// story; empty `emoji` removes the sender's reaction.
    Reaction {
        /// Reaction emoji, or empty to remove.
        emoji: String,
        /// Unix millis when reacted (sender clock).
        reacted_millis: u64,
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
    /// A reply to our story was recorded.
    Replied,
    /// A reaction to our story was recorded/removed.
    Reacted,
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
    /// Our story id -> reactor peer id -> emoji.
    #[serde(default)]
    reactions: BTreeMap<Uuid, BTreeMap<String, String>>,
    /// Other author's story id -> our own reaction emoji.
    #[serde(default)]
    my_reactions: BTreeMap<Uuid, String>,
    /// Replies to our stories, oldest first.
    #[serde(default)]
    replies: Vec<StoryReply>,
    /// Author-bound delete tombstones, kept until the story
    /// would have expired. A DHT-mailbox post can arrive
    /// after its delete deposit; without this it would
    /// resurrect a story the author already deleted.
    #[serde(default)]
    deleted: Vec<DeletedStory>,
}

/// One reply to one of our stories.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoryReply {
    /// Story replied to.
    pub story_id: Uuid,
    /// Replying peer id (authenticated sender).
    pub peer_id: String,
    /// Reply text.
    pub text: String,
    /// Unix millis when replied.
    pub replied_millis: u64,
}

/// One author-bound story delete tombstone.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct DeletedStory {
    author: String,
    story_id: Uuid,
    expires_millis: u64,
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
    /// Returns an error when the text is empty.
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
    /// Returns an error when the
    /// medium fails validation.
    pub fn post_own_media(
        &mut self,
        local_peer_id: &str,
        caption: &str,
        media: StoryMedia,
        now_millis: u64,
    ) -> Result<StoryFrame> {
        validate_media(&media)?;
        let caption = trim_caption(caption);
        let story = Story {
            id: Uuid::now_v7(),
            author: local_peer_id.to_string(),
            text: caption.clone(),
            color_index: 0,
            created_millis: now_millis,
            media: Some(media.clone()),
        };
        let mut wire_media = media;
        wire_media.local_path = None; // device-local, never on the wire
        let frame = StoryFrame {
            peer_id: local_peer_id.to_string(),
            story_id: story.id,
            action: StoryAction::Post {
                text: caption,
                color_index: 0,
                created_millis: now_millis,
                media: Some(wire_media),
            },
        };
        self.insert(story, now_millis);
        Ok(frame)
    }

    /// Delete one of our own stories; returns the frame to fan
    /// out, or `None` when it is not ours / already gone.
    pub fn delete_own(&mut self, local_peer_id: &str, story_id: Uuid) -> Option<StoryFrame> {
        let expires_millis = self
            .stories
            .iter()
            .find(|story| story.id == story_id && story.author == local_peer_id)
            .map(|story| story.created_millis.saturating_add(STORY_TTL_MILLIS))?;
        self.stories
            .retain(|story| !(story.id == story_id && story.author == local_peer_id));
        self.seen.remove(&story_id);
        self.viewers.remove(&story_id);
        self.reactions.remove(&story_id);
        self.replies.retain(|r| r.story_id != story_id);
        self.deleted
            .retain(|entry| !(entry.author == local_peer_id && entry.story_id == story_id));
        self.deleted.push(DeletedStory {
            author: local_peer_id.to_string(),
            story_id,
            expires_millis,
        });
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
    #[expect(clippy::too_many_lines)]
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
                    trim_caption(text)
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
                if !story.is_live(now_millis)
                    || self.deleted.iter().any(|entry| {
                        entry.author == envelope_sender
                            && entry.story_id == frame.story_id
                            && now_millis <= entry.expires_millis
                    })
                {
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
            StoryAction::MediaChunk { .. } | StoryAction::Unknown => StoryOutcome::Ignored,
            StoryAction::Delete => {
                // Record an author-bound tombstone even when
                // the post has not arrived yet (DHT deposits
                // can land out of order); a delete from anyone
                // else only tombstones their own author name
                // and cannot block the real author's post.
                if self.deleted.iter().any(|entry| {
                    entry.author == envelope_sender
                        && entry.story_id == frame.story_id
                        && now_millis <= entry.expires_millis
                }) {
                    return StoryOutcome::Ignored;
                }
                // Only the author can delete a live story: a delete
                // naming another author's story is ignored, not a
                // Deleted outcome.
                if self
                    .stories
                    .iter()
                    .any(|story| story.id == frame.story_id && story.author != envelope_sender)
                {
                    return StoryOutcome::Ignored;
                }
                self.stories.retain(|story| {
                    !(story.id == frame.story_id && story.author == envelope_sender)
                });
                self.seen.remove(&frame.story_id);
                self.deleted.push(DeletedStory {
                    author: envelope_sender.to_string(),
                    story_id: frame.story_id,
                    expires_millis: now_millis.saturating_add(STORY_TTL_MILLIS),
                });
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
            StoryAction::Reply {
                text,
                replied_millis,
            } => {
                let ours = self.stories.iter().any(|story| {
                    story.id == frame.story_id
                        && story.author == local_peer_id
                        && story.is_live(now_millis)
                });
                let text = text.trim();
                if !ours
                    || text.is_empty()
                    || *replied_millis > now_millis.saturating_add(STORY_MAX_FUTURE_SKEW_MILLIS)
                    || self.replies.iter().any(|r| {
                        r.story_id == frame.story_id
                            && r.peer_id == envelope_sender
                            && r.replied_millis == *replied_millis
                            && r.text == text
                    })
                {
                    return StoryOutcome::Ignored;
                }
                self.replies.push(StoryReply {
                    story_id: frame.story_id,
                    peer_id: envelope_sender.to_string(),
                    text: text.to_string(),
                    replied_millis: *replied_millis,
                });
                StoryOutcome::Replied
            }
            StoryAction::Reaction {
                emoji,
                reacted_millis,
            } => {
                let ours = self.stories.iter().any(|story| {
                    story.id == frame.story_id
                        && story.author == local_peer_id
                        && story.is_live(now_millis)
                });
                if !ours
                    || emoji.chars().count() > 8
                    || *reacted_millis > now_millis.saturating_add(STORY_MAX_FUTURE_SKEW_MILLIS)
                {
                    return StoryOutcome::Ignored;
                }
                if emoji.is_empty() {
                    if let Some(map) = self.reactions.get_mut(&frame.story_id) {
                        map.remove(envelope_sender);
                    }
                } else {
                    self.reactions
                        .entry(frame.story_id)
                        .or_default()
                        .insert(envelope_sender.to_string(), emoji.clone());
                }
                StoryOutcome::Reacted
            }
        }
    }

    /// Record our own reaction to another author's story
    /// (empty removes); returns the frame to send the author.
    pub fn react_own(
        &mut self,
        local_peer_id: &str,
        story_id: Uuid,
        emoji: &str,
        now_millis: u64,
    ) -> StoryFrame {
        if emoji.is_empty() {
            self.my_reactions.remove(&story_id);
        } else {
            self.my_reactions.insert(story_id, emoji.to_string());
        }
        StoryFrame {
            peer_id: local_peer_id.to_string(),
            story_id,
            action: StoryAction::Reaction {
                emoji: emoji.to_string(),
                reacted_millis: now_millis,
            },
        }
    }

    /// Our reaction to a story, if any.
    #[must_use]
    pub fn my_reaction(&self, story_id: Uuid) -> Option<&str> {
        self.my_reactions.get(&story_id).map(String::as_str)
    }

    /// Reactions to one of our stories: `(peer, emoji)`.
    #[must_use]
    pub fn reactions_of(&self, story_id: Uuid) -> Vec<(String, String)> {
        self.reactions
            .get(&story_id)
            .map_or_default(|map| map.iter().map(|(p, e)| (p.clone(), e.clone())).collect())
    }

    /// Replies to one of our stories, oldest first.
    #[must_use]
    pub fn replies_of(&self, story_id: Uuid) -> Vec<StoryReply> {
        self.replies
            .iter()
            .filter(|r| r.story_id == story_id)
            .cloned()
            .collect()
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
        self.reactions.retain(|id, _| live.contains(id));
        self.my_reactions.retain(|id, _| live.contains(id));
        self.replies.retain(|r| live.contains(&r.story_id));
        self.deleted
            .retain(|entry| now_millis <= entry.expires_millis);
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

    /// Ids of all live stories (for media-file cleanup).
    #[must_use]
    pub fn live_story_ids(&self, now_millis: u64) -> std::collections::HashSet<Uuid> {
        self.stories
            .iter()
            .filter(|story| story.is_live(now_millis))
            .map(|story| story.id)
            .collect()
    }

    /// Local media files of all live stories (for cleanup:
    /// a spool file's name need not be the story id — own
    /// posts spool under a fresh name before the story id
    /// exists — so cleanup must keep referenced paths, not
    /// just id-named files).
    #[must_use]
    pub fn live_story_media_paths(
        &self,
        now_millis: u64,
    ) -> std::collections::HashSet<std::path::PathBuf> {
        self.stories
            .iter()
            .filter(|story| story.is_live(now_millis))
            .filter_map(|story| story.media.as_ref())
            .filter_map(|media| media.local_path.as_ref())
            .map(std::path::PathBuf::from)
            .collect()
    }

    fn insert(&mut self, story: Story, now_millis: u64) {
        self.sweep(now_millis);
        // No fixed count/total-media cap: the 24 h expiry and
        // device storage are the bounds (Jami-style unlimited).
        self.stories.push(story);
    }
}

fn trim_caption(text: &str) -> String {
    text.trim().to_string()
}

fn validate_text(text: &str) -> Result<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(MessagingError::Invalid("story text is empty".to_string()));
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
        // No fixed story-text length limit.
        assert!(book.post_own("me", &"x".repeat(100_000), 0, 0).is_ok());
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
    fn per_author_stories_have_no_fixed_count_limit() {
        let mut book = StoryBook::new();
        for i in 0..64 {
            let created = 1_000 + u64::try_from(i).unwrap();
            let frame = post_frame("bob", "many", created);
            book.apply_remote("bob", "me", &frame, created);
        }
        let stories = book.stories_of("bob", 2_000);
        assert_eq!(stories.len(), 64);
        assert_eq!(stories[0].created_millis, 1_000);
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
    fn chunked_descriptor_has_no_size_bound_and_chunks_round_trip() {
        // Far past the old 11 MiB inline frame bound: the
        // descriptor validates, chunk count scales, and no
        // inline bytes ride the frame.
        let size = 5 * 1024 * 1024 * 1024u64;
        let media = StoryMedia::chunked_descriptor(
            StoryMediaKind::Video,
            "video/mp4",
            "huge.mp4",
            0,
            0,
            0,
            size,
            "ab".repeat(32),
        );
        assert!(validate_media(&media).is_ok());
        assert_eq!(media.chunk_count(), size.div_ceil(STORY_CHUNK_BYTES as u64));
        assert_eq!(media.data_b64, "");
        let mut book = StoryBook::new();
        let frame = book.post_own_media("me", "", media, 1_000).unwrap();
        let custom = frame.to_custom_frame().unwrap();
        assert!(
            custom.payload_json.len() < 1024,
            "descriptor frame stays tiny at any media size"
        );
        // Chunk codec: full chunk round-trips, oversize rejects.
        let chunk = vec![7u8; STORY_CHUNK_BYTES];
        assert_eq!(story_chunk_bytes(&story_chunk_b64(&chunk)).unwrap(), chunk);
        let oversize = vec![7u8; STORY_CHUNK_BYTES + 1];
        assert!(story_chunk_bytes(&story_chunk_b64(&oversize)).is_err());
        // Live media paths keep own spool files referenced.
        let own = book.own_stories("me", 1_000);
        assert_eq!(own.len(), 1);
        assert!(book.live_story_media_paths(1_000).is_empty());
    }

    #[test]
    fn delete_before_post_tombstones_only_that_author() {
        let mut book = StoryBook::new();
        let post = post_frame("bob", "later", 1_000);
        // Mallory's delete cannot block Bob's post.
        let forged = StoryFrame {
            peer_id: "mallory".into(),
            story_id: post.story_id,
            action: StoryAction::Delete,
        };
        book.apply_remote("mallory", "me", &forged, 1_100);
        assert_eq!(
            book.apply_remote("bob", "me", &post, 1_200),
            StoryOutcome::Posted
        );
        // Bob's own delete arriving before a re-delivered
        // post (DHT out-of-order) keeps it deleted.
        let mut book = StoryBook::new();
        let delete = StoryFrame {
            peer_id: "bob".into(),
            story_id: post.story_id,
            action: StoryAction::Delete,
        };
        assert_eq!(
            book.apply_remote("bob", "me", &delete, 1_100),
            StoryOutcome::Deleted
        );
        assert_eq!(
            book.apply_remote("bob", "me", &post, 1_200),
            StoryOutcome::Ignored
        );
        assert_eq!(book.stories_of("bob", 1_200), Vec::new());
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
    #[test]
    fn reply_and_reaction_bind_to_own_story_only() {
        let mut mine = StoryBook::new();
        let frame = mine.post_own("me", "hello", 1, 1_000).unwrap();
        let reply = StoryFrame {
            peer_id: "bob".into(),
            story_id: frame.story_id,
            action: StoryAction::Reply {
                text: " nice ".into(),
                replied_millis: 2_000,
            },
        };
        assert_eq!(
            mine.apply_remote("bob", "me", &reply, 2_000),
            StoryOutcome::Replied
        );
        assert_eq!(
            mine.apply_remote("bob", "me", &reply, 2_000),
            StoryOutcome::Ignored
        );
        assert_eq!(
            mine.apply_remote("mallory", "me", &reply, 2_000),
            StoryOutcome::Ignored
        );
        assert_eq!(mine.replies_of(frame.story_id)[0].text, "nice");
        let react = StoryFrame {
            peer_id: "bob".into(),
            story_id: frame.story_id,
            action: StoryAction::Reaction {
                emoji: "❤️".into(),
                reacted_millis: 2_100,
            },
        };
        assert_eq!(
            mine.apply_remote("bob", "me", &react, 2_100),
            StoryOutcome::Reacted
        );
        assert_eq!(mine.reactions_of(frame.story_id).len(), 1);
        let remove = StoryFrame {
            peer_id: "bob".into(),
            story_id: frame.story_id,
            action: StoryAction::Reaction {
                emoji: String::new(),
                reacted_millis: 2_200,
            },
        };
        assert_eq!(
            mine.apply_remote("bob", "me", &remove, 2_200),
            StoryOutcome::Reacted
        );
        assert_eq!(
            mine.reactions_of(frame.story_id),
            [] as [(String, String); 0]
        );
    }
}
