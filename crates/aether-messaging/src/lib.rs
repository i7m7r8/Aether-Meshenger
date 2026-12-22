//! Messaging for aether.
//!
//! A message is a JSON envelope, encrypted with the Double Ratchet
//! session for its conversation (see `aether-crypto`), then sent as a
//! single P2P frame (see `aether-p2p`). There is no message server
//! and no offline delivery (owner directive, 2026-12-19): a
//! message moves only while the recipient is reachable now —
//! direct, LAN, or a live peer relay — with a short in-session
//! online retry, then it is marked failed for manual resend.
//! Nothing is published to a DHT mailbox, deposited with a
//! carrier, or held for a peer who returns later.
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
pub mod channel_dht;
pub mod channel_history;
pub mod channels;
pub mod channels_v2;
pub mod chat_export;
pub mod chat_organization;
pub mod contact;
pub mod content_index;
pub mod conversation_dag;
pub mod cover;
pub mod dag_checkpoint;
pub mod delete;
pub mod delivery_planner;
pub mod device_membership_dht;
pub mod dht_mailbox;
pub mod dht_seed_keeper;
pub mod dht_storage_check;
pub mod disappearing;
pub mod drafts;
pub mod edit;
pub mod envelope;
pub mod ephemeral_room;
pub mod first_contact_dht;
pub mod folders;
pub mod forward;
pub mod group;
pub mod group_leave;
pub mod group_media_mailbox;
pub mod key_rotation;
pub mod linked_devices;
pub mod location;
pub mod location_trail;
pub mod media;
pub mod media_album;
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
pub mod read_state;
pub mod revocation_dht; // slice4:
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
pub mod swarm_transport;
pub mod sync_watermark;
pub mod transfer;
pub mod transfer_control;
pub mod trust;
pub mod types;
pub mod typing;
pub mod unread_reminders;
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
    ANSWERED_ELSEWHERE_MATCH_WINDOW_MILLIS, AnsweredElsewhereEvent, CallEndReason, CallHistoryBook,
    CallHistoryExportRow, CallHistoryExportStats, CallOutcome, CallRecord, HistoryDirection,
    HistoryMedia, MAX_CALL_HISTORY_RECORDS, derive_outcome, record_matches_call_search,
    utc_iso_millis, write_call_history_csv,
};
pub use capabilities::{
    CAPABILITIES_FRAME_KIND, CAPABILITY_PROTOCOL, CapabilityFrame, CapabilityGate,
    LOCAL_CAPABILITIES, PeerCapabilityBook,
};
pub use chat_export::{
    CHAT_EXPORT_FORMAT, CHAT_EXPORT_VERSION, ChatExportAttachment, ChatExportHeader,
    ChatExportMessage, ChatExportOmission, ChatExportPoll, ChatExportStats, ChatExportZipWriter,
    is_safe_bundle_name, write_chat_export,
};
pub use contact::{
    CONTACT_ACCEPT_KIND, CONTACT_BLOCK_KIND, CONTACT_DECLINE_KIND, CONTACT_REQUEST_KIND,
    ContactAction, ContactBook, ContactEntry, ContactFrame, ContactOutcome, ContactState,
};
pub use cover::{
    COVER_DECOY_KIND, CoverGates, CoverLevel, CoverScheduler, decoy_payload_json, is_cover_decoy,
};
pub use delete::{DeleteScope, delete_for_everyone, delete_for_me};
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
pub use group::{
    EpochKeyBinding, GroupSession, ReceivedEpochKey, group_message_signing_bytes,
    group_message_signing_bytes_v2,
};
pub use key_rotation::{
    AppliedKeyRotation, DEFAULT_ROTATION_TTL_MILLIS, KEY_ROTATION_GOSSIP_KIND,
    KEY_ROTATION_MAILBOX_KIND, KEY_ROTATION_REQUEST_PREFIX, KEY_ROTATION_STATEMENT_PREFIX,
    KEY_ROTATION_VERSION, KeyRotationBook, KeyRotationDecision, KeyRotationGossipBook,
    KeyRotationGossipFrame, KeyRotationRequest, KeyRotationStatement, MAX_ROTATION_GOSSIP_HOPS,
    MAX_ROTATION_TEXT_LEN, MAX_ROTATION_TTL_MILLIS, ROTATION_FUTURE_SKEW_MILLIS,
    VerifiedKeyRotation, key_rotation_deposit_ttl_millis, key_rotation_mailbox_payload,
    parse_key_rotation_mailbox_payload,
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
pub use notification_profiles::{
    NotificationProfile, NotificationProfileBook, NotificationProfileSyncBook,
    SyncedManualActivation, SyncedNotificationProfile,
};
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
pub use revocation_dht::{
    CachedRevocation, FanoutDecision, MAX_REVOKED_ENTRIES, REVOCATION_CACHE_TTL_MILLIS,
    REVOCATION_LIST_TTL_MILLIS, REVOCATION_SLOT, RevocationCache, RevocationFetch, RevocationList,
    RevokedEntry, build_revocation_list, fetch_revocation_list, parse_revocation_list,
    publish_revocation_list,
};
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
    StoryReply, StoryRing, story_chunk_b64, story_chunk_bytes,
};
pub use sync_watermark::{
    MAX_SYNC_DEVICE_ID_LEN, MAX_SYNC_TRACKED_DEVICES, SyncDomain, SyncPlan, SyncWatermarkBook,
};
pub use transfer::{
    CHUNK_SIZE, Chunk, ChunkReader, DownloadState, FileTransfer, Reassembler, ResumeState,
    TransferProgress, chunk_media, reassemble_media, reassemble_media_to_writer,
};
pub use trust::{
    CredentialStatus, DEVICE_CREDENTIAL_MAX_SKEW_MILLIS, DEVICE_CREDENTIAL_MAX_TTL_MILLIS,
    DEVICE_CREDENTIAL_RENEWAL_WINDOW_MILLIS, DEVICE_CREDENTIAL_TTL_MILLIS, DeviceCredential,
    DeviceCredentialWindow, DeviceDecision, DeviceListOutcome, DiscardReason, GroupMemberGate,
    MAX_AUTHORIZED_DEVICES_PER_IDENTITY, MAX_BANNED_DEVICES_PER_IDENTITY,
    MAX_DEVICE_CREDENTIALS_PER_IDENTITY, MAX_REVOKED_DEVICES_PER_IDENTITY,
    MAX_TRUST_FINGERPRINT_LEN, MAX_TRUST_ID_LEN, MAX_TRUST_RECORDS, ObserveOutcome,
    RequestAdmission, RevocationOutcome, RevokedDevice, TRUST_REQUEST_MAX_FUTURE_SKEW_MILLIS,
    TrustBook, TrustLevel, TrustRecord, TrustSyncSnapshot, credential_status,
    revocation_content_hash,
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
    USERNAME_CLAIM_CACHE_TTL_MILLIS, USERNAME_CLAIM_TTL_MILLIS, USERNAME_CLAIM_VERSION,
    UsernameClaim, UsernameDhtError, UsernameLookup, lookup_username, lookup_username_candidates,
    publish_username_claim, username_infohash,
};
pub use view_once::{
    MAX_VIEW_ONCE_ENTRIES, VIEW_ONCE_FRAME_KIND, ViewOnceBook, ViewOnceEntry, ViewOnceOpenedFrame,
    ViewOnceState, view_once_eligible,
};
pub use whiteboard::{
    CANVAS_CAPABILITY, CANVAS_COORD_MAX, CANVAS_FRAME_KIND, CANVAS_IMAGE_CROP_ASPECT_PRESETS,
    CANVAS_IMAGE_CROP_MIN_PERMILLE, CANVAS_IMAGE_CROP_STEP_PERMILLE,
    CANVAS_ROTATION_FULL_MILLIDEGREES, CANVAS_STROKE_SCALE_MAX_PERMILLE,
    CANVAS_STROKE_SCALE_MIN_PERMILLE, CANVAS_TEXT_SIZE_MAX, CANVAS_TEXT_SIZE_MIN, CANVAS_WIDTH_MAX,
    CANVAS_Z_KEY_MAX_LEN, CanvasBoard, CanvasBook, CanvasImage, CanvasImageCrop,
    CanvasImageCropEntry, CanvasImageCropRegister, CanvasImageFormat, CanvasImageTransform,
    CanvasItemKind, CanvasItemRef, CanvasOp, CanvasOutcome, CanvasPoint, CanvasRotation,
    CanvasRotationEntry, CanvasShape, CanvasShapeKind, CanvasShapeTransform, CanvasStroke,
    CanvasStrokeTransform, CanvasText, CanvasTextTransform, CanvasZDirection, CanvasZOrder,
    CanvasZOrderEntry, IMAGE_BYTES_PER_PIECE, POINTS_PER_SEGMENT, SNAPSHOT_IMAGE_CHARS_PER_CHUNK,
    SNAPSHOT_IMAGE_CROPS_PER_CHUNK, SNAPSHOT_POINTS_PER_CHUNK, SNAPSHOT_ROTATIONS_PER_CHUNK,
    SNAPSHOT_SHAPES_PER_CHUNK, SNAPSHOT_TEXT_CHARS_PER_CHUNK, SNAPSHOT_TOMBSTONES_PER_CHUNK,
    SNAPSHOT_Z_ORDERS_PER_CHUNK, TEXT_CHARS_PER_PIECE, aspect_image_crop, box_centre,
    canvas_base64_decode, canvas_base64_encode, canvas_image_crop_ok, canvas_image_geometry_ok,
    canvas_image_metadata_ok, canvas_rotation_ok, canvas_shape_geometry_ok,
    canvas_stroke_transform_ok, canvas_text_box_size, canvas_text_centre, canvas_text_char_ok,
    canvas_text_piece_ok, canvas_z_key_between, canvas_z_key_ok, clamp_point, image_crop_op,
    image_hit_distance_sq, image_ops, image_transform_op, moved_shape_geometry,
    moved_stroke_transform, normalize_rotation_millidegrees, resized_shape_geometry,
    resized_stroke_transform, rotated_point, rotated_point_unclamped, rotation_op, segment_ops,
    shape_hit_distance_sq, shape_op, shape_outline_polylines, shape_outline_polylines_rotated,
    shape_path_commands, shape_path_commands_rotated, shape_transform_op, simplify_points,
    stepped_image_crop, stroke_hit_distance_sq, stroke_transform_op, text_ops, text_transform_op,
    unrotated_point, z_order_op,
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
    // urgent-rx-p13: typed handshake outcomes, classified
    // exactly at the `accept_session` source sites so a
    // first-contact deposit consumer can decide
    // processed/retry by matching the variant (or
    // [`MessagingError::handshake_failure_class`]), never by
    // matching the Display string. No wire change.
    /// An Initiate already accepted from this peer was
    /// re-delivered after a newer handshake superseded it
    /// (a retransmission of the most recent Initiate is
    /// not an error: it returns the cached Respond). The
    /// installed session already converged past this
    /// frame; re-delivering it can never succeed.
    #[error("replayed initiate handshake frame from peer {peer_id} refused")]
    ReplayedInitiate {
        /// Peer whose older Initiate was replayed.
        peer_id: String,
    },
    /// An Initiate refused in glare (this side's
    /// initiation won) was re-delivered after the winning
    /// handshake converged. The installed session is the
    /// converged one; re-delivering the refused frame can
    /// never succeed and must not reinstall the loser's
    /// ratchet.
    #[error("glare-refused initiate handshake frame from peer {peer_id} refused after convergence")]
    GlareConverged {
        /// Peer whose glare-refused Initiate was re-delivered.
        peer_id: String,
    },
    /// The operation failed for a local, potentially
    /// temporary reason — no prekey store installed yet,
    /// trial-decapsulation against a prekey secret this
    /// store does not currently hold, no local identity
    /// installed yet, or a poisoned session lock — so
    /// retrying the identical frame later may succeed
    /// without the peer changing anything. Never use for
    /// a frame that is itself malformed or unauthenticated.
    #[error("transient error: {0}")]
    Transient(String),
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

/// urgent-rx-p13: retry classification of a handshake
/// failure (`accept_session` / `complete_session` /
/// `handle_handshake_frame`), for consumers deciding
/// whether a deposited handshake frame is processed,
/// must be re-ingested later, or is permanently dead.
/// Derived only from the typed [`MessagingError`]
/// variant, which is set exactly at the failure site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeFailureClass {
    /// The frame belongs to a handshake this side already
    /// converged past (older accepted replay, or
    /// glare-refused after convergence). No reply is owed
    /// for this frame; whether the deposit counts as
    /// processed additionally depends on the consumer
    /// holding a live session / surfaced contact.
    ReplayConverged,
    /// A local temporary condition (see
    /// [`MessagingError::Transient`]); re-ingesting the
    /// identical frame later may succeed, so it must not
    /// be marked processed yet.
    Transient,
    /// The frame itself is malformed, unauthenticated, or
    /// otherwise can never succeed as-is (bad signature /
    /// Noise failure, malformed trailer, wrong frame
    /// kind, self-peer, no/expired pending handshake for
    /// a Respond).
    PermanentInvalid,
}

impl MessagingError {
    /// urgent-rx-p13: classify a handshake failure for
    /// deposit processed/retry decisions. Exact by
    /// variant; never inspects the message string.
    #[must_use]
    pub fn handshake_failure_class(&self) -> HandshakeFailureClass {
        match self {
            Self::ReplayedInitiate { .. } | Self::GlareConverged { .. } => {
                HandshakeFailureClass::ReplayConverged
            }
            Self::Transient(_)
            | Self::Store(_)
            | Self::Transport(aether_p2p::P2pError::Transport(_)) => {
                HandshakeFailureClass::Transient
            }
            // A malformed handshake frame surfaces as
            // `Transport(P2pError::Frame(..))` from
            // `HandshakeFrame::from_bytes`; that frame can
            // never parse, unlike a live transport failure.
            Self::Transport(
                aether_p2p::P2pError::Frame(_)
                | aether_p2p::P2pError::InvalidAddress(_)
                | aether_p2p::P2pError::UnsupportedOperation(_),
            ) => HandshakeFailureClass::PermanentInvalid,
            Self::Invalid(_) | Self::Crypto(_) | Self::Serde(_) => {
                HandshakeFailureClass::PermanentInvalid
            }
        }
    }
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
