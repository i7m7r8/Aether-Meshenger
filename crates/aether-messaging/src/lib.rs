#![allow(clippy::result_large_err)]
// MessagingError wraps StoreError, which wraps redb::TransactionError
// (~160 bytes); boxing it would churn every messaging API for no benefit.
//! Messaging for aether.
//!
//! A message is a JSON envelope, encrypted with the Double Ratchet
//! session for its conversation (see `aether-crypto`), then sent as a
//! single P2P frame (see `aether-p2p`). There is no message server:
//! if the peer is offline, the message stays in the local offline
//! queue (persisted in `aether-store`) and is retried when the peer
//! is reachable again.
//!
//! Feature scope in v1:
//! - Text, replies, reactions, images/video, voice notes, files,
//!   GIFs and stickers — all as message kinds, with media referenced
//!   by BLAKE3 content hash and transferred peer-to-peer.
//! - 1:1 conversations, groups and broadcast channels. Groups in v1
//!   are small (fan-out to each member directly, with a shared group
//!   key distributed over each member's 1:1 ratchet — see
//!   `group.rs`); large Telegram-scale groups (thousands of members,
//!   with a server fan-out) are a known limitation — see README.md.
//! - Delivery / read receipts, typing indicators, offline queue.
//!
//! Message editing / deletion propagation and disappearing messages
//! are implemented in `edit`, `delete`, `pins` and `disappearing` (Telegram
//! round, 2026-12-02).

pub mod channels;
pub mod channels_v2;
pub mod contact;
pub mod delete;
pub mod disappearing;
pub mod drafts;
pub mod edit;
pub mod envelope;
pub mod folders;
pub mod forward;
pub mod group;
pub mod location;
pub mod media;
pub mod mesh_vpn;
pub mod mute;
pub mod pins;
pub mod polls;
pub mod queue;
pub mod roles;
pub mod saved;
pub mod schedule;
pub mod seen;
pub mod session;
pub mod transfer;
pub mod types;
pub mod typing;

pub use aether_crypto::noise::{
    EstablishedSession, InitiatorSessionHandshake, SessionHandshakeMessage1,
    SessionHandshakeMessage2, SESSION_PROLOGUE,
};
pub use aether_p2p::HandshakeFrame;
pub use contact::{
    ContactAction, ContactBook, ContactEntry, ContactFrame, ContactOutcome, ContactState,
    CONTACT_ACCEPT_KIND, CONTACT_BLOCK_KIND, CONTACT_DECLINE_KIND, CONTACT_REQUEST_KIND,
};
pub use delete::{delete_for_everyone, delete_for_me, DeleteScope};
pub use disappearing::{
    assign_expiry, expired_message_ids, expiry_for, is_expired, set_timer, sweep_expired,
    timer_for, DISAPPEARING_TIMER_PRESETS_SECS, MAX_DISAPPEARING_TIMER_SECS,
};
pub use edit::{can_edit, within_edit_window, EDIT_WINDOW_MILLIS};
pub use envelope::{decrypt_envelope, encrypt_envelope, envelope_aad, Envelope, ReactionFrame};
pub use folders::{
    archive_conversation, delete_folder, list_archived, list_folders, move_conversation,
    rename_folder, validate_folder_name, FolderSummary, FOLDER_NAME_MAX_LEN,
};
pub use group::GroupSession;
pub use location::{
    LiveLocationShare, LiveLocationTracker, LIVE_LOCATION_DURATIONS_SECS, LIVE_LOCATION_FRAME_KIND,
    MAX_LOCATION_ACCURACY_METERS,
};
pub use media::{
    decrypt_media_frame, derive_group_media_key, derive_media_key, encrypt_media_frame,
    media_frame_aad, MediaFrame, MediaKind, MediaReceiver, REPLAY_WINDOW,
};
pub use mute::{MuteBook, MuteDuration, MuteState};
pub use polls::{
    apply_remote_close, apply_remote_poll_create, apply_remote_vote, cast_vote, close_poll,
    create_poll, percentages, tally, total_ballots, voter_choices, PollOutcome, MAX_POLL_OPTIONS,
    MAX_POLL_OPTION_CHARS, MAX_POLL_QUESTION_CHARS, MIN_POLL_OPTIONS,
};
pub use queue::OfflineQueue;
pub use saved::{
    ensure_saved_conversation, get_saved_conversation, list_saved, send_to_saved,
    SAVED_MESSAGES_TITLE,
};
pub use seen::{
    can_see_read_times, may_send_seen, ReadReceiptPrivacy, SeenBook, SeenEventFrame, SeenState,
    SeenStatus, SEEN_EVENT_KIND,
};
pub use session::{HandledFrame, MessagingSession};
pub use transfer::{
    chunk_media, reassemble_media, Chunk, DownloadState, FileTransfer, Reassembler, ResumeState,
    TransferProgress, CHUNK_SIZE, MAX_CHUNKS, MAX_FILE_BYTES,
};
pub use types::{
    Conversation, ConversationKind, DeliveryStatus, Group, Message, MessageKind, Receipt,
    TypingIndicator,
};
pub use typing::{
    ActiveTyping, TypingAction, TypingFrame, TypingThrottle, TypingTracker, TYPING_ACTION_KIND,
    TYPING_TTL_MILLIS,
};

/// Errors returned by this crate.
#[derive(Debug, thiserror::Error)]
pub enum MessagingError {
    /// The envelope or message was malformed.
    #[error("invalid message: {0}")]
    Invalid(String),
    /// Crypto failed (decryption / verification).
    #[error("crypto error: {0}")]
    Crypto(#[from] aether_crypto::CryptoError),
    /// Storage failed.
    #[error("store error: {0}")]
    Store(#[from] aether_store::StoreError),
    /// Transport failed.
    #[error("transport error: {0}")]
    Transport(#[from] aether_p2p::P2pError),
    /// JSON failed.
    #[error("serialisation error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Result type for this crate.
pub type Result<T> = std::result::Result<T, MessagingError>;

/// Current Unix time in milliseconds.
#[must_use]
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
