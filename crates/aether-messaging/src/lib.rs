#![expect(clippy::result_large_err)]
// MessagingError wraps StoreError, which wraps redb::TransactionError
// (~160 bytes); boxing it would churn every messaging API for no benefit.
//! Messaging for aether.
//!
//! A message is a JSON envelope, encrypted with the Double Ratchet
//! session for its conversation (see `aether-crypto`), then sent as a
//! single P2P frame (see `aether-p2p`). There is no message server
//! and no peer-custody offline delivery (owner directive,
//! 2026-12-19): no carrier holds a deposit for a later peer.
//! The public DHT mailbox IS preserved (owner directive,
//! 2026-12-19 latest): an unreachable recipient's sealed
//! envelope is deposited as BEP 44 records on the public
//! mainline DHT (`dht_mailbox`), kept seeded by the expiry
//! auto-seed helper (`dht_storage_check`) while the sender
//! is online, fetched when the recipient next comes online,
//! and marked failed — never delivered — at mailbox expiry.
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
//! - Delivery / read receipts, typing indicators, online retry,
//!   public-DHT mailbox delivery for unreachable recipients.
//!
//! Message editing / deletion propagation and disappearing messages
//! are implemented in `edit`, `delete`, `pins` and `disappearing` (Telegram
//! round, 2026-12-02).

pub mod call_history;
pub mod capabilities;
pub mod channels;
pub mod channels_v2;
pub mod contact;
pub mod cover;
pub mod delete;
pub mod delivery_planner;
pub mod dht_mailbox;
pub mod dht_seed_keeper;
pub mod dht_storage_check;
pub mod disappearing;
pub mod drafts;
pub mod edit;
pub mod envelope;
pub mod ephemeral_room;
pub mod folders;
pub mod forward;
pub mod group;
pub mod group_media_mailbox;
pub mod key_rotation;
pub mod linked_devices;
pub mod location;
pub mod location_trail;
pub mod media;
pub mod media_mailbox;
// Mesh VPN lives in `aether_media::vpn` (AEAD-sealed core);
// the unauthenticated encapsulation duplicate that used to be
// `mesh_vpn` here was deleted — do not re-add a second core.
pub mod mute;
pub mod notification_profiles;
pub mod pins;
pub mod polls;
pub mod prekey_dht;
pub mod prekeys;
pub mod presence;
pub mod queue;
pub mod roles;
pub mod route_hops;
pub mod saved;
pub mod schedule;
pub mod seen;
pub mod session;
pub mod sos;
pub mod sos_mailbox;
pub mod stories;
pub mod story_dht_mailbox;
pub mod transfer;
pub mod types;
pub mod typing;
pub mod username;
pub mod username_dht;
pub mod view_once;
pub mod whiteboard;

pub use aether_crypto::noise::{
    EstablishedSession, InitiatorSessionHandshake, SESSION_PROLOGUE, SessionHandshakeMessage1,
    SessionHandshakeMessage2,
};
pub use aether_p2p::HandshakeFrame;
pub use call_history::{
    CallEndReason, CallHistoryBook, CallOutcome, CallRecord, HistoryDirection, HistoryMedia,
    MAX_CALL_HISTORY_RECORDS, derive_outcome,
};
pub use capabilities::{
    CAPABILITIES_FRAME_KIND, CAPABILITY_PROTOCOL, CapabilityFrame, CapabilityGate,
    LOCAL_CAPABILITIES, PeerCapabilityBook,
};
pub use contact::{
    CONTACT_ACCEPT_KIND, CONTACT_BLOCK_KIND, CONTACT_DECLINE_KIND, CONTACT_REQUEST_KIND,
    ContactAction, ContactBook, ContactEntry, ContactFrame, ContactOutcome, ContactState,
};
pub use cover::{
    COVER_DECOY_KIND, CoverGates, CoverLevel, CoverScheduler, decoy_payload_json, is_cover_decoy,
};
pub use delete::{DeleteScope, delete_for_everyone, delete_for_me};
pub use dht_mailbox::{
    DEFAULT_MAILBOX_TTL_MILLIS, MAILBOX_EPOCH_MILLIS, MAILBOX_POLL_INTERVAL_MILLIS,
    MAILBOX_REPUBLISH_INTERVAL_MILLIS, MANIFEST_SLOTS, MAX_MAILBOX_PAYLOAD_BYTES,
    MAX_MAILBOX_TTL_MILLIS, MailboxError, MailboxInboxBook, MailboxManifest, MailboxOutboxBook,
    MailboxOutboxEntry, MailboxPayloadKind, MailboxPublishReceipt, ManifestSlotState,
    SealedPayload, ack_manifest_slot, fetch_payload, mailbox_epoch, publish_payload,
    read_manifest_slot, seal_payload,
};
pub use dht_mailbox::{
    DEFAULT_MAILBOX_TTL_MILLIS, MAILBOX_EPOCH_MILLIS, MAILBOX_POLL_INTERVAL_MILLIS,
    MAILBOX_REPUBLISH_INTERVAL_MILLIS, MANIFEST_SLOTS, MAX_MAILBOX_TTL_MILLIS, MailboxError,
    MailboxInboxBook, MailboxManifest, MailboxOutboxBook, MailboxOutboxEntry, MailboxPayloadKind,
    MailboxPublishReceipt, MailboxRecordReceipt, MailboxRecordRole, MailboxSegmentManifest,
    MailboxStreamingDeposit, ManifestSlotState, SEGMENT_CHUNKS, SEGMENT_PLAINTEXT_BYTES,
    SEGMENT_SEALED_BYTES, SealedPayload, SealedSegment, ack_manifest_slot, fetch_payload,
    fetch_payload_to_writer, mailbox_epoch, publish_payload, publish_payload_streaming,
    read_manifest_slot, seal_payload,
};
pub use dht_storage_check::{
    SeedEntry, StorageAction, StorageCheckEnv, StorageHealth, StorageHealthBook,
    StorageHealthSummary, assess as assess_storage, ensure_seeded, health_summary, summarise,
};
pub use dht_storage_check::{
    SeedEntry, StorageAction, StorageCheckEnv, StorageHealth, StorageHealthBook,
    StorageHealthSummary, assess as assess_storage, ensure_seeded, health_summary, summarise,
};
pub use disappearing::{
    DISAPPEARING_TIMER_FRAME_KIND, DISAPPEARING_TIMER_PRESETS_SECS, DisappearingTimerFrame,
    assign_expiry, expired_message_ids, expiry_for, is_expired, set_timer, sweep_expired,
    timer_for,
};
pub use edit::{can_edit, within_edit_window};
pub use envelope::{Envelope, ReactionFrame, decrypt_envelope, encrypt_envelope, envelope_aad};
pub use ephemeral_room::{
    DEFAULT_ROOM_TTL_MILLIS, EPHEMERAL_ROOM_PREFIX, EPHEMERAL_ROOM_REDEEM_KIND, EphemeralRoomBook,
    EphemeralRoomError, EphemeralRoomInvite, EphemeralRoomOutcome, EphemeralRoomRecord,
    EphemeralRoomRedeemFrame, EphemeralRoomState, MAX_ROOM_TTL_MILLIS, MIN_ROOM_TTL_MILLIS,
    ROOM_TTL_PRESETS_MILLIS, is_room_ttl_preset, room_pseudonym,
};
pub use folders::{
    FILTER_CHANNELS, FILTER_GROUPS, FILTER_PERSONAL, FILTER_UNREAD, FOLDER_NAME_MAX_LEN,
    FOLDER_TABLE_KEY, FolderDef, FolderRules, FolderSummary, FolderTable, add_to_folder,
    archive_conversation, create_folder, delete_folder, list_archived, list_folders,
    load_folder_table, matches_filter, matches_filter_in_table, move_conversation, move_folder_to,
    remove_from_folder, rename_folder, reorder_folder, save_folder_table, set_folder_pinned,
    set_folder_rules, validate_folder_name,
};
pub use group::GroupSession;
pub use key_rotation::{
    AppliedKeyRotation, DEFAULT_ROTATION_TTL_MILLIS, KEY_ROTATION_REQUEST_PREFIX,
    KEY_ROTATION_STATEMENT_PREFIX, KEY_ROTATION_VERSION, KeyRotationBook, KeyRotationDecision,
    KeyRotationRequest, KeyRotationStatement, MAX_ROTATION_TEXT_LEN, MAX_ROTATION_TTL_MILLIS,
    ROTATION_FUTURE_SKEW_MILLIS, VerifiedKeyRotation,
};
pub use location::{
    LIVE_LOCATION_DURATIONS_SECS, LIVE_LOCATION_FRAME_KIND, LiveLocationShare, LiveLocationTracker,
    MAX_LOCATION_ACCURACY_METERS,
};
pub use location_trail::{
    ElevationProfile, ElevationSample, Geofence, GeofenceAlert, GeofenceSide, GeofenceTrigger,
    GeofenceWatch, GpxExportError, GpxExportOptions, GpxExportStats, LocationTrail, SharePrecision,
    TrailMapProjection, TrailPoint, bearing_deg, compass_label, elevation_profile, haversine_m,
    trail_map_projection, trail_to_gpx, write_gpx,
};
pub use media::{
    MediaFrame, MediaKind, MediaReceiver, REPLAY_WINDOW, decrypt_media_frame,
    derive_group_media_key, derive_media_key, encrypt_media_frame, media_frame_aad,
};
pub use media_mailbox::{
    MAX_MEDIA_MAILBOX_HEADER_BYTES, MEDIA_MAILBOX_KINDS, MailboxMediaSource, MediaMailboxHeader,
    MediaMailboxReader, read_media_mailbox_header, verify_media_source,
};
pub use mute::{MuteBook, MuteDuration, MuteState};
pub use notification_profiles::{NotificationProfile, NotificationProfileBook};
pub use polls::{
    MAX_POLL_OPTION_CHARS, MAX_POLL_QUESTION_CHARS, MIN_POLL_OPTIONS, PollOutcome,
    apply_remote_close, apply_remote_poll_create, apply_remote_vote, cast_vote, close_poll,
    create_poll, percentages, tally, total_ballots, voter_choices,
};
pub use prekey_dht::{
    PrekeyDhtError, RENDEZVOUS_REANNOUNCE_MILLIS, announce_rendezvous, announce_secret_rendezvous,
    is_lan_candidate, lookup_rendezvous, lookup_secret_rendezvous,
    rendezvous_reannounce_delay_millis,
};
pub use prekeys::{
    INFOHASH_LEN, MAX_ONE_TIME_PREKEYS, OneTimePrekey, PrekeyBundle, PrekeyEncapsulation,
    PrekeyError, PrekeyStore, RENDEZVOUS_EPOCH_MILLIS, RendezvousPurpose, SignedPrekey,
    announce_infohashes, encapsulate_to_bundle, lookup_infohashes, rendezvous_epoch,
    rendezvous_infohash, secret_announce_infohashes, secret_lookup_infohashes,
    secret_rendezvous_infohash,
};
pub use presence::{
    PRESENCE_HEARTBEAT_MILLIS, PRESENCE_KIND, PRESENCE_TTL_MILLIS, PresenceFrame,
    PresenceHeartbeat, PresencePrivacy, PresenceState, PresenceStatus, PresenceTracker,
};
pub use queue::{ONLINE_RETRY_WINDOW_MILLIS, OnlineRetryQueue};
pub use route_hops::{
    HOP_RETENTION_MILLIS, HopOutcome, HopScope, MAX_HOPS_PER_MESSAGE, MAX_TRACKED_MESSAGES,
    MessageHops, RouteHop, RouteHopBook,
};
pub use saved::{
    SAVED_MESSAGES_TITLE, ensure_saved_conversation, get_saved_conversation, list_saved,
    send_to_saved,
};
pub use seen::{
    ReadReceiptPrivacy, SEEN_EVENT_KIND, SeenBook, SeenEventFrame, SeenState, SeenStatus,
    can_see_read_times, may_send_seen,
};
pub use session::{HandledFrame, MessagingSession};
pub use sos::{
    SOS_ACK_DEFAULT_HOPS, SOS_ACK_FRAME_KIND, SOS_ALERT_FRAME_KIND, SOS_CANCEL_FRAME_KIND,
    SOS_DEFAULT_HOPS, SOS_DEFAULT_TTL_MILLIS, SOS_LOCATION_UPDATE_FRAME_KIND,
    SOS_MAX_ACCURACY_METERS, SOS_UPDATE_MIN_INTERVAL_MILLIS, SosAck, SosAckRoute, SosAlert,
    SosBook, SosCancel, SosDecision, SosKind, SosLocation, SosLocationUpdate, SosRecord,
    SosUpdateDecision, TrustedCircle,
};
pub use stories::{
    MAX_STORY_MEDIA_TOTAL_BYTES, MAX_STORY_PHOTO_BYTES, MAX_STORY_VIDEO_BYTES, STORY_CHUNK_BYTES,
    STORY_COLOR_COUNT, STORY_KIND, STORY_MAX_FUTURE_SKEW_MILLIS, STORY_TTL_MILLIS, Story,
    StoryAction, StoryBook, StoryFrame, StoryMedia, StoryMediaKind, StoryOutcome, StoryPrivacy,
    StoryRing, story_chunk_b64, story_chunk_bytes,
};
pub use transfer::{
    CHUNK_SIZE, Chunk, ChunkReader, DownloadState, FileTransfer, Reassembler, ResumeState,
    TransferProgress, chunk_media, reassemble_media, reassemble_media_to_writer,
};
pub use types::{
    Conversation, ConversationKind, DeliveryStatus, Group, Message, MessageKind, Receipt,
    TypingIndicator,
};
pub use typing::{
    ActiveTyping, TYPING_ACTION_KIND, TYPING_TTL_MILLIS, TypingAction, TypingFrame, TypingThrottle,
    TypingTracker,
};
pub use username::{
    USERNAME_LINK_PREFIX, USERNAME_MAX_LEN, USERNAME_MIN_LEN, Username, UsernameError,
    UsernameLink, UsernamePrivacy, is_username_link, parse_username_link, username_link,
};
pub use username_dht::{
    USERNAME_CLAIM_TTL_MILLIS, USERNAME_CLAIM_VERSION, UsernameClaim, UsernameDhtError,
    UsernameLookup, lookup_username, lookup_username_candidates, publish_username_claim,
    username_infohash,
};
pub use view_once::{
    MAX_VIEW_ONCE_ENTRIES, VIEW_ONCE_FRAME_KIND, ViewOnceBook, ViewOnceEntry, ViewOnceOpenedFrame,
    ViewOnceState, view_once_eligible,
};
pub use whiteboard::{
    CANVAS_CAPABILITY, CANVAS_COORD_MAX, CANVAS_FRAME_KIND, CANVAS_TEXT_SIZE_MAX,
    CANVAS_TEXT_SIZE_MIN, CANVAS_WIDTH_MAX, CanvasBoard, CanvasBook, CanvasImage,
    CanvasImageFormat, CanvasImageTransform, CanvasOp, CanvasOutcome, CanvasPoint, CanvasShape,
    CanvasShapeKind, CanvasShapeTransform, CanvasStroke, CanvasText, CanvasTextTransform,
    IMAGE_BYTES_PER_PIECE, POINTS_PER_SEGMENT, SNAPSHOT_IMAGE_CHARS_PER_CHUNK,
    SNAPSHOT_POINTS_PER_CHUNK, SNAPSHOT_SHAPES_PER_CHUNK, SNAPSHOT_TEXT_CHARS_PER_CHUNK,
    SNAPSHOT_TOMBSTONES_PER_CHUNK, TEXT_CHARS_PER_PIECE, canvas_base64_decode,
    canvas_base64_encode, canvas_image_geometry_ok, canvas_image_metadata_ok,
    canvas_shape_geometry_ok, canvas_text_char_ok, canvas_text_piece_ok, clamp_point,
    image_hit_distance_sq, image_ops, image_transform_op, moved_shape_geometry,
    resized_shape_geometry, segment_ops, shape_hit_distance_sq, shape_op, shape_outline_polylines,
    shape_path_commands, shape_transform_op, simplify_points, text_ops, text_transform_op,
};
/// Secret buffers handed across this crate's API boundary are
/// wrapped so they are wiped on drop; re-exported so callers
/// need no direct `zeroize` dependency to name the type.
pub use zeroize::Zeroizing;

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
