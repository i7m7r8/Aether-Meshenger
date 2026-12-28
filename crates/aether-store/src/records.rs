//! Record types stored in the local database.
//!
//! These are the *stored* shapes. The messaging layer defines its own
//! wire types and converts to/from these records, so storage can evolve
//! without changing the protocol.

use std::fmt;

use aether_crypto::SecretString;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// A reaction to a message.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReactionRecord {
    /// Message id (UUID string) the reaction is on.
    pub message_id: String,
    /// Peer id that reacted.
    pub peer_id: String,
    /// Emoji (one grapheme cluster in practice; stored as given).
    pub emoji: String,
    /// Unix millis when the reaction was added.
    pub created_millis: u64,
}

/// A reaction we applied locally but have not yet confirmed one
/// recipient received: the retry queue for reaction delivery.
/// One row per (message, peer, emoji) — a group reaction fans
/// out to every member, each with an independent row, however
/// large the group; toggling the same reaction again supersedes
/// each member's own row (the `added` flag flips) instead of
/// queueing a second delivery to that member. `attempts` counts
/// failed sends; `next_retry_millis` is when the retry driver
/// may try again (0 = due now); `last_error` is the most recent
/// failure, for honest surfacing. Online-only: retries expire
/// after the short online window and the row is dropped; until
/// then the UI marks it not delivered.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingReactionRecord {
    /// Message id (UUID string) the reaction is on.
    pub message_id: String,
    /// Conversation id (UUID string) the message belongs to.
    pub conversation_id: String,
    /// Peer id the reaction must be delivered to.
    pub peer_id: String,
    /// Emoji reaction.
    pub emoji: String,
    /// `true` = add the reaction, `false` = remove it.
    pub added: bool,
    /// Failed send attempts so far.
    pub attempts: u32,
    /// Unix millis of the next retry (0 = due immediately).
    pub next_retry_millis: u64,
    /// Unix millis when the row was created.
    pub created_millis: u64,
    /// Most recent send failure, if any.
    pub last_error: Option<String>,
}

/// One member's undelivered copy of a group text message: the
/// fan-out queue that makes group messaging solid for members who
/// had no dialable address, or whose dial failed, when the message
/// was sent. The plaintext is stored (encrypted, like every other
/// value in the store) and re-encrypted under the group's current
/// key at retry time, so a key rotation between send and retry
/// cannot deliver a message the member cannot decrypt. A row is
/// dropped when the group no longer exists, the member left, or
/// the retry budget is spent.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingGroupDeliveryRecord {
    /// Group id (UUID string).
    pub group_id: String,
    /// Message id (UUID string) of the sender's stored copy.
    pub message_id: String,
    /// Member peer id the copy must be delivered to.
    pub member_id: String,
    /// Plaintext of the group text message.
    pub text: String,
    /// Channel comment target (post id) when this copy is a
    /// subscriber comment; the retry re-seals with it so the
    /// receiver's comment gate sees the same classification.
    /// `#[serde(default)]` for rows stored before comments.
    #[serde(default)]
    pub comment_on: Option<String>,
    /// Failed send attempts so far.
    pub attempts: u32,
    /// Unix millis of the next retry (0 = due immediately).
    pub next_retry_millis: u64,
    /// Unix millis when the row was created.
    pub created_millis: u64,
    /// Most recent send failure, if any.
    pub last_error: Option<String>,
}

/// A contact (a peer we know).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContactRecord {
    /// Peer fingerprint / endpoint id hex.
    pub peer_id: String,
    /// Display name (user-editable, unverified).
    pub display_name: String,
    /// Safety number, if verified out of band.
    pub safety_number: Option<String>,
    /// Whether the safety number has been verified.
    pub verified: bool,
    /// Whether the peer is blocked: incoming frames from a blocked
    /// peer are dropped and the contact is shown as blocked.
    /// `#[serde(default)]` so contacts stored before blocking
    /// existed still deserialize (as unblocked).
    #[serde(default)]
    pub blocked: bool,
    /// The peer's push endpoint, compact encoding
    /// (`yzpush1;up=…` / `yzpush1;fcm=…`, see `aether-push`),
    /// learned from their invite or DHT record. `None` means the
    /// peer published no push endpoint, so they can only be
    /// reached over P2P directly. `#[serde(default)]` so contacts
    /// stored before push existed still deserialize (as no
    /// endpoint).
    #[serde(default)]
    pub push_endpoint: Option<String>,
    /// Unix millis of first contact.
    pub created_millis: u64,
}

/// A conversation (1:1, group or channel).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConversationRecord {
    /// Conversation id (UUID string).
    pub id: String,
    /// Kind: "direct", "group" or "channel".
    pub kind: String,
    /// Display title.
    pub title: String,
    /// Peer ids / member ids.
    pub members: Vec<String>,
    /// Unix millis of the last message.
    pub last_message_millis: u64,
    /// Number of unread messages.
    pub unread_count: u32,
    /// Whether the conversation is muted.
    pub muted: bool,
    /// Chat folder this conversation belongs to ("work",
    /// "friends", ...), if any. `#[serde(default)]` so
    /// conversations stored before folders existed still
    /// deserialize (as unfiled).
    #[serde(default)]
    pub folder: Option<String>,
    /// Whether the conversation is archived (hidden from the
    /// main list until a new message arrives).
    #[serde(default)]
    pub archived: bool,
    /// Disappearing-messages timer in seconds for this
    /// conversation, if any: new messages expire that long
    /// after they are sent.
    #[serde(default)]
    pub disappearing_timer_secs: Option<u64>,
    /// Whether this is the Saved Messages self-chat: messages
    /// the user sends to themselves.
    #[serde(default)]
    pub is_saved_messages: bool,
    /// Ids of pinned messages in this conversation, in pin order.
    #[serde(default)]
    pub pinned_message_ids: Vec<String>,
}

/// A stored message.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageRecord {
    /// Message id (UUID string).
    pub id: String,
    /// Conversation id.
    pub conversation_id: String,
    /// Sender peer id.
    pub sender_id: String,
    /// Message kind: "text", "image", "video", "voice",
    /// "`video_note`", "file", "gif", "sticker", "reply", "system",
    /// "poll" (a poll message; its body is the question and its
    /// options, votes and closed flag live in the linked
    /// `PollRecord`).
    pub kind: String,
    /// Plaintext body (for text / caption). Media messages store the
    /// caption here and the media reference in `media_id`.
    pub body: String,
    /// Id of the message this replies to, if any.
    pub reply_to: Option<String>,
    /// Media record id, if any.
    pub media_id: Option<String>,
    /// Unix millis when the message was sent.
    pub sent_millis: u64,
    /// Delivery status: "queued", "sent", "delivered", "read", "failed".
    pub status: String,
    /// Unix millis of the last edit, if the message was edited.
    #[serde(default)]
    pub edited_millis: Option<u64>,
    /// Forward source as JSON (`ForwardInfo`), if this message
    /// was forwarded from another conversation.
    #[serde(default)]
    pub forwarded_from: Option<String>,
    /// Unix millis when this message expires (disappearing
    /// messages), if any.
    #[serde(default)]
    pub expires_at_millis: Option<u64>,
}

/// A group / channel.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupRecord {
    /// Group id (UUID string).
    pub id: String,
    /// Group name.
    pub name: String,
    /// Member peer ids.
    pub members: Vec<String>,
    /// Admin peer ids.
    pub admins: Vec<String>,
    /// Owner peer id (group creator). `#[serde(default)]` so
    /// groups created before owners were tracked still
    /// deserialize (as ownerless).
    #[serde(default)]
    pub owner_id: Option<String>,
    /// Whether this is a broadcast channel (only admins post).
    pub is_channel: bool,
    /// Unix millis of creation.
    pub created_millis: u64,
}

/// A message scheduled to send later: stored locally and sent
/// by the scheduler when `send_at_millis` arrives. The body
/// is the plaintext the user typed; media sends store the
/// media reference in `media_id` and the kind in `kind`.
/// A row is deleted once its send is confirmed (or fails
/// permanently, in which case the failure is surfaced and the
/// row is kept as failed for the user to retry or discard).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScheduledMessageRecord {
    /// Schedule id (UUID string).
    pub id: String,
    /// Conversation id (UUID string) to send into.
    pub conversation_id: String,
    /// Message kind: "text", "image", "video", "voice",
    /// "`video_note`", "file", "gif", "sticker".
    pub kind: String,
    /// Plaintext body / caption.
    pub body: String,
    /// Media record id, if any.
    pub media_id: Option<String>,
    /// Id of the message this replies to, if any.
    pub reply_to: Option<String>,
    /// Unix millis when the message must be sent.
    pub send_at_millis: u64,
    /// Unix millis when the schedule was created.
    pub created_millis: u64,
    /// Status: "pending", "sent", "failed".
    pub status: String,
    /// Most recent send failure, if any.
    pub last_error: Option<String>,
}

/// An unsent message draft for one conversation: the text the
/// user typed but has not sent yet. One row per conversation;
/// saving a draft replaces the previous one, sending or
/// clearing deletes it. Drafts survive app restarts.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DraftRecord {
    /// Conversation id (UUID string).
    pub conversation_id: String,
    /// Draft text.
    pub body: String,
    /// Unix millis when the draft was last edited.
    pub updated_millis: u64,
}

/// An installed sticker pack: a named set of stickers the
/// user can send. Packs are local-first — a pack is installed
/// from a received pack file or a bundled pack — never fetched
/// from a server. `sticker_media_ids` are the media ids of
/// the pack's stickers, in display order.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StickerPackRecord {
    /// Pack id (stable, e.g. "aether-classic").
    pub pack_id: String,
    /// Display name.
    pub name: String,
    /// Pack author, if known.
    pub author: Option<String>,
    /// Media ids of the pack's stickers, in display order.
    pub sticker_media_ids: Vec<String>,
    /// Unix millis when the pack was installed.
    pub installed_millis: u64,
}

/// A custom reaction emoji set: a user-defined, named set of
/// unicode emoji for the reaction picker. Sets are local-only
/// data — the emoji themselves travel to the peer over the
/// existing `ReactionFrame` (a free-form string), so a set never
/// leaves the device and needs no wire change. The built-in set
/// (`BUILTIN_EMOJI_SET_ID`) holds the six default emoji and can
/// never be deleted or renamed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmojiSetRecord {
    /// Set id (stable; `"builtin"` for the built-in set).
    pub set_id: String,
    /// Display name.
    pub name: String,
    /// Emoji in picker order (unicode emoji strings).
    pub emoji: Vec<String>,
    /// `true` only for the built-in set.
    pub builtin: bool,
    /// Unix millis when the set was created.
    pub created_millis: u64,
}

/// Id of the built-in reaction emoji set (the six default emoji).
pub const BUILTIN_EMOJI_SET_ID: &str = "builtin";

/// Display name of the built-in reaction emoji set.
pub const BUILTIN_EMOJI_SET_NAME: &str = "Default";

/// The built-in reaction emoji, in picker order — the six the
/// reaction picker showed before custom sets existed.
pub const BUILTIN_EMOJI: [&str; 6] = ["❤", "👍", "😂", "😮", "😢", "🙏"];

/// One voter's ballot in a poll: the peer and the option
/// indexes they chose. A voter has at most one ballot per poll;
/// voting again replaces it (a vote change), it never adds a
/// second ballot. Single-choice polls hold exactly one index;
/// multiple-choice polls hold one or more.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PollVoteRecord {
    /// Peer id of the voter.
    pub peer_id: String,
    /// Option indexes chosen, in option order.
    pub option_indexes: Vec<usize>,
}

/// A poll: the question, options, ballots and closed flag for
/// one poll message. The poll id is the id of the poll message
/// (a `MessageRecord` with kind `"poll"` whose body is the
/// question), so the message list and the poll state stay linked
/// without a second id. Votes are stored here, not on the
/// message record, so a vote never rewrites the message body or
/// its `sent_millis`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PollRecord {
    /// Poll id (UUID string, equal to the poll message id).
    pub poll_id: String,
    /// Conversation id (UUID string).
    pub conversation_id: String,
    /// Peer id of the poll creator. Only the creator may close
    /// the poll.
    pub creator_id: String,
    /// The poll question.
    pub question: String,
    /// Option labels, in display order (2..=10).
    pub options: Vec<String>,
    /// Whether a voter may pick more than one option.
    pub multiple_choice: bool,
    /// Whether voting is closed.
    pub closed: bool,
    /// Unix millis when the poll was closed, if closed.
    pub closed_millis: Option<u64>,
    /// One ballot per voter, in first-vote order.
    pub votes: Vec<PollVoteRecord>,
}

// Plaintext-bearing records: manual `Debug` never prints the
// body/question/options (only byte length), and `Drop` zeroizes
// the plaintext buffer so a decrypted message does not linger in
// freed heap after the record leaves scope. The store encrypts at
// rest; this closes the RAM copy. Reassignment sites must zeroize
// the old body before replacing it (see edit/schedule paths).
macro_rules! plaintext_record_debug_drop {
    ($name:ident, $field:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field(
                        stringify!($field),
                        &format_args!("[{} bytes redacted]", self.$field.len()),
                    )
                    .finish_non_exhaustive()
            }
        }
        impl Drop for $name {
            fn drop(&mut self) {
                self.$field.zeroize();
            }
        }
    };
}
plaintext_record_debug_drop!(PendingGroupDeliveryRecord, text);
plaintext_record_debug_drop!(MessageRecord, body);
plaintext_record_debug_drop!(ScheduledMessageRecord, body);
plaintext_record_debug_drop!(DraftRecord, body);

impl fmt::Debug for PollRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PollRecord")
            .field("poll_id", &self.poll_id)
            .field(
                "question",
                &format_args!("[{} bytes redacted]", self.question.len()),
            )
            .field(
                "options",
                &format_args!("[{} options redacted]", self.options.len()),
            )
            .finish_non_exhaustive()
    }
}
impl Drop for PollRecord {
    fn drop(&mut self) {
        self.question.zeroize();
        for option in &mut self.options {
            option.zeroize();
        }
    }
}

/// A media item (file, image, video, voice note, GIF, sticker).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaRecord {
    /// Media id (UUID string, also the blob content hash in v1).
    pub id: String,
    /// Media kind: "image", "video", "voice", "file", "gif", "sticker".
    pub kind: String,
    /// Original file name, if any.
    pub file_name: Option<String>,
    /// MIME type, if known.
    pub mime_type: Option<String>,
    /// Size in bytes.
    pub size_bytes: u64,
    /// BLAKE3 hash of the (decrypted) bytes, hex.
    pub blake3_hex: String,
    /// Local path where the encrypted blob is stored, if downloaded.
    pub local_path: Option<String>,
}

// Contact/media records: manual `Debug` never prints the
// push endpoint (a bearer-style wake address), safety
// number, file name or local path — derived Debug put all
// of them in any log line that formatted the record.
impl fmt::Debug for ContactRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactRecord")
            .field("peer_id", &self.peer_id)
            .field("verified", &self.verified)
            .field("blocked", &self.blocked)
            .field("has_push_endpoint", &self.push_endpoint.is_some())
            .finish_non_exhaustive()
    }
}
impl Drop for ContactRecord {
    fn drop(&mut self) {
        if let Some(endpoint) = &mut self.push_endpoint {
            endpoint.zeroize();
        }
    }
}
impl fmt::Debug for MediaRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaRecord")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("size_bytes", &self.size_bytes)
            .finish_non_exhaustive()
    }
}

/// App settings.
#[expect(clippy::struct_excessive_bools)]
// The booleans are independent user settings, not a state machine;
// an enum per toggle would be noise.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SettingsRecord {
    /// Display name for this identity.
    pub display_name: String,
    /// Whether to use the opt-in n0 relay for NAT traversal.
    pub use_n0_relay: bool,
    /// TURN server URL for WebRTC relay (empty = none configured).
    /// TURN credentials live here, in the encrypted store — never
    /// in the plaintext `app-settings.json`.
    #[serde(default)]
    pub turn_url: String,
    /// TURN username (empty = none configured).
    #[serde(default)]
    pub turn_username: String,
    /// TURN credential / password (empty = none configured).
    #[serde(default)]
    pub turn_credential: SecretString,
    /// Force relay-only ICE candidates when a TURN server is set.
    #[serde(default)]
    pub turn_relay_only: bool,
    /// Whether to enable read receipts.
    pub read_receipts: bool,
    /// Whether to enable typing indicators.
    pub typing_indicators: bool,
    /// Maximum video quality: "720p", "1080p", "4k", "4k60".
    pub max_video_quality: String,
    /// UI theme: "light" (white default) or "dark".
    /// // white-default
    #[serde(default = "default_theme")]
    pub theme: String,
    /// // white-default: true once the user picks a theme
    /// in-app (or a linked device syncs one). While false,
    /// `theme` is only the implicit default and resolves to
    /// light — including a legacy stored "dark" written when
    /// dark was the old default. Legacy records carry no
    /// marker, so an explicitly-chosen legacy dark is
    /// indistinguishable from that implicit default and
    /// migrates to white once; re-picking Dark sets this
    /// marker and is preserved thereafter (same chosen-marker
    /// pattern as language/font-scale).
    #[serde(default)]
    pub theme_chosen: bool,
    /// UI accent colour, hex ("#2C6BED" Signal cobalt default).
    #[serde(default = "default_accent")]
    pub accent: String,
    /// Id of the reaction emoji set the picker shows
    /// (`"builtin"` = the built-in six). `#[serde(default)]` so
    /// settings saved before custom emoji sets existed still
    /// deserialize (as the built-in set).
    #[serde(default = "default_active_emoji_set_id")]
    pub active_emoji_set_id: String,
}

/// Default theme: white/light. // white-default
fn default_theme() -> String {
    "light".to_string()
}

impl SettingsRecord {
    /// // white-default: dark only for an explicit choice;
    /// first-run / implicit / unknown values are light.
    #[must_use]
    pub fn theme_dark(&self) -> bool {
        self.theme_chosen && self.theme == "dark"
    }

    /// // white-default: normalise an implicit or invalid
    /// theme to light. Returns whether anything changed, so
    /// the caller can persist the one-time migration. An
    /// explicit dark/light choice is never touched.
    pub fn normalize_theme(&mut self) -> bool {
        if self.theme_dark() || (self.theme_chosen && self.theme == "light") {
            return false;
        }
        if self.theme == "light" && !self.theme_chosen {
            // Already the white default (first-run default or
            // legacy explicit light): nothing to rewrite.
            return false;
        }
        self.theme = default_theme();
        true
    }
}

/// Default accent (relay-teal).
fn default_accent() -> String {
    "#2C6BED".to_string()
}

/// Default active emoji set (the built-in six).
fn default_active_emoji_set_id() -> String {
    BUILTIN_EMOJI_SET_ID.to_string()
}

impl Default for SettingsRecord {
    fn default() -> Self {
        Self {
            display_name: String::new(),
            use_n0_relay: false,
            turn_url: "turn:openrelay.metered.ca:80".to_string(),
            turn_username: "openrelayproject".to_string(),
            turn_credential: "openrelayproject".into(),
            turn_relay_only: false,
            read_receipts: true,
            typing_indicators: true,
            max_video_quality: "1080p".to_string(),
            theme: default_theme(),
            theme_chosen: false, // white-default
            accent: default_accent(),
            active_emoji_set_id: default_active_emoji_set_id(),
        }
    }
}

// slice3: conversation-DAG persistence records. The store stays
// protocol-agnostic: a commit payload is the messaging layer's
// serialised commit JSON, stored AEAD-encrypted like every value.

/// One persisted conversation-DAG commit, keyed in the store by
/// `conversation_id:commit_id`. `payload_json` is opaque here;
/// the messaging layer validates signature/ancestry on load, so a
/// tampered row can never inject history (and the AEAD already
/// rejects tampering at rest).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DagCommitRecord {
    /// DAG conversation id (genesis commit id, hex).
    pub conversation_id: String,
    /// Commit id (content hash, hex).
    pub commit_id: String,
    /// Lamport clock of the commit (load ordering hint only).
    pub lamport: u64,
    /// Author peer id.
    pub author: String,
    /// Serialised commit JSON (messaging-layer shape).
    pub payload_json: String,
}

impl fmt::Debug for DagCommitRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DagCommitRecord")
            .field("conversation_id", &self.conversation_id)
            .field("commit_id", &self.commit_id)
            .field("lamport", &self.lamport)
            .field("author", &self.author)
            .field("payload_json", &"[redacted]")
            .finish()
    }
}

/// Per-group DAG bookkeeping: maps the app conversation (UUID)
/// to the DAG conversation (genesis hash) and tracks sync/clone
/// progress so the UI can show it across restarts.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DagMetaRecord {
    /// App conversation id (UUID string); the store key.
    pub app_conversation_id: String,
    /// DAG conversation id (genesis commit id), once known.
    #[serde(default)]
    pub dag_conversation_id: String,
    /// Current DAG heads (commit ids).
    #[serde(default)]
    pub heads: Vec<String>,
    /// Commits held locally.
    #[serde(default)]
    pub commit_count: u64,
    /// Latest signed checkpoint commit id, if any.
    #[serde(default)]
    pub checkpoint_id: Option<String>,
    /// Commits the clone source advertised (0 = unknown/done).
    #[serde(default)]
    pub clone_total: u64,
    /// Unix millis of the last DAG write.
    #[serde(default)]
    pub updated_millis: u64,
    /// Membership-ancestry epoch binding (hex), once computed:
    /// binds the live group-key epoch to DAG membership history.
    #[serde(default)]
    pub epoch_binding_hex: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_record_parses_without_turn_fields() {
        // Records written before TURN settings existed have no
        // turn_* fields; they must still parse, with TURN off.
        let old = serde_json::json!({
            "display_name": "Ada",
            "use_n0_relay": false,
            "read_receipts": true,
            "typing_indicators": true,
            "max_video_quality": "1080p",
        });
        let settings: SettingsRecord = serde_json::from_value(old).unwrap();
        assert_eq!(settings.display_name, "Ada");
        assert_eq!(settings.turn_url, "");
        assert_eq!(settings.turn_username, "");
        assert_eq!(settings.turn_credential, "");
        assert!(!settings.turn_relay_only);
        // And a record with TURN configured round-trips.
        let settings = SettingsRecord {
            turn_url: "turn:turn.example.org:3478".to_string(),
            turn_username: "ada".to_string(),
            turn_credential: "secret".into(),
            turn_relay_only: true,
            ..SettingsRecord::default()
        };
        let back: SettingsRecord =
            serde_json::from_value(serde_json::to_value(&settings).unwrap()).unwrap();
        assert_eq!(back, settings);
    }
    // white-default: first-run / implicit / explicit resolution.
    #[test]
    fn theme_default_first_run_is_white() {
        let settings = SettingsRecord::default();
        assert_eq!(settings.theme, "light");
        assert!(!settings.theme_chosen);
        assert!(!settings.theme_dark());
        // A record with no theme key at all also parses light.
        let parsed: SettingsRecord = serde_json::from_value(serde_json::json!({
            "display_name": "Ada",
            "use_n0_relay": false,
            "read_receipts": true,
            "typing_indicators": true,
            "max_video_quality": "1080p",
        }))
        .unwrap();
        assert_eq!(parsed.theme, "light");
        assert!(!parsed.theme_dark());
    }

    #[test]
    fn theme_implicit_legacy_dark_migrates_to_white() {
        // Legacy record: stored "dark", no chosen marker (the
        // old implicit default; an explicit legacy dark is
        // indistinguishable and migrates the same way, once).
        let mut settings: SettingsRecord = serde_json::from_value(serde_json::json!({
            "display_name": "Ada",
            "use_n0_relay": false,
            "read_receipts": true,
            "typing_indicators": true,
            "max_video_quality": "1080p",
            "theme": "dark",
        }))
        .unwrap();
        assert!(!settings.theme_chosen);
        assert!(!settings.theme_dark());
        assert!(settings.normalize_theme());
        assert_eq!(settings.theme, "light");
        assert!(!settings.normalize_theme());
    }

    #[test]
    fn theme_explicit_dark_and_light_are_preserved() {
        for (theme, dark) in [("dark", true), ("light", false)] {
            let mut settings = SettingsRecord {
                theme: theme.to_string(),
                theme_chosen: true,
                ..SettingsRecord::default()
            };
            assert_eq!(settings.theme_dark(), dark);
            assert!(!settings.normalize_theme());
            assert_eq!(settings.theme, theme);
            let back: SettingsRecord =
                serde_json::from_value(serde_json::to_value(&settings).unwrap()).unwrap();
            assert_eq!(back.theme_dark(), dark);
            assert!(back.theme_chosen);
        }
        // Legacy explicit light (no marker) stays light.
        let mut legacy_light = SettingsRecord {
            theme: "light".to_string(),
            ..SettingsRecord::default()
        };
        assert!(!legacy_light.theme_dark());
        assert!(!legacy_light.normalize_theme());
        // Garbage never resolves dark.
        let mut garbage = SettingsRecord {
            theme: "sepia".to_string(),
            theme_chosen: true,
            ..SettingsRecord::default()
        };
        assert!(!garbage.theme_dark());
        assert!(garbage.normalize_theme());
        assert_eq!(garbage.theme, "light");
    }

    #[test]
    fn plaintext_record_debug_never_prints_body() {
        let record = MessageRecord {
            id: "m1".into(),
            conversation_id: "c1".into(),
            sender_id: "peer".into(),
            kind: "text".into(),
            body: "secret hello".into(),
            reply_to: None,
            media_id: None,
            sent_millis: 1,
            status: "sent".into(),
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        };
        let printed = format!("{record:?}");
        assert!(!printed.contains("secret hello"), "leaked: {printed}");
        assert!(printed.contains("redacted"));
        let draft = DraftRecord {
            conversation_id: "c1".into(),
            body: "half typed secret".into(),
            updated_millis: 1,
        };
        assert!(!format!("{draft:?}").contains("half typed"));
        let contact = ContactRecord {
            peer_id: "peer".into(),
            display_name: "Ada".into(),
            safety_number: Some("12345 67890".into()),
            verified: true,
            blocked: false,
            push_endpoint: Some("yzpush1;fcm=secret-token".into()),
            created_millis: 1,
        };
        let printed = format!("{contact:?}");
        assert!(!printed.contains("secret-token"), "leaked: {printed}");
        assert!(!printed.contains("12345"), "leaked: {printed}");
        let media = MediaRecord {
            id: "m".into(),
            kind: "photo".into(),
            file_name: Some("private-name.jpg".into()),
            mime_type: None,
            size_bytes: 1,
            blake3_hex: "abc".into(),
            local_path: Some("/home/ada/private-name.jpg".into()),
        };
        assert!(!format!("{media:?}").contains("private-name"));
    }
}
