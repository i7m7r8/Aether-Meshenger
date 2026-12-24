//! Push notifications for aether: `UnifiedPush`, FCM (sender-side),
//! local notifications, and the incoming-call ringtone — plus the
//! delta update client ([`update`]: GitHub Releases check,
//! `AEDLT001` patch apply, SHA-256 + signing-certificate
//! verification, fail-closed), which lives here because this crate
//! already owns the app's sender-side HTTPS.
//!
//! # Why this crate exists
//!
//! aether is serverless: there is no application server to hold a
//! push credential or to decide who gets woken. Push therefore has
//! two halves, both implemented here:
//!
//! - **Receiving (this device):** a `UnifiedPush` registration with
//!   a distributor the user already runs (ntfy, `NextPush`, …). The
//!   distributor gives this device a capability URL — the push
//!   endpoint — which is published to contacts (in the v2 invite
//!   and in the signed DHT record's user data, see
//!   [`PushEndpoint`]) so a peer can wake this device.
//! - **Sending (to a peer):** when a message cannot be delivered
//!   directly, the sender POSTs an opaque wake-up ping to the
//!   peer's endpoint. The ping carries **only** the sender's public
//!   endpoint id (`aether-wake-v1:<hex>`, see [`WakePing`]) — never
//!   message content, never a sender name, never a timestamp. On
//!   receipt the app dials the sender over P2P and fetches the real
//!   message through the existing encrypted session.
//!
//! # FCM, honestly
//!
//! Google push (FCM) is implemented as far as pure Rust allows —
//! see `fcm` for the full gap analysis. The short version: the
//! *token* can only be minted by the Firebase Messaging SDK (a
//! Java AAR), which the cargo-apk2 build cannot package, and the
//! *sender side* needs the recipient's Firebase project
//! service-account credential, which has no safe distribution
//! story in a serverless app. Everything that does not need the
//! SDK is implemented (token storage/exchange types, FCM v1 send
//! over HTTPS, service-account `OAuth2` minting), and the missing
//! piece is documented, not faked. So that notifications still
//! auto-register on a phone with no distributor app installed,
//! `embedded` adds a built-in fallback: an account-free topic on
//! the public FOSS instance `ntfy.sh`, published like a
//! `UnifiedPush` endpoint and subscribed to in-app. A real
//! distributor replaces it whenever one is installed.
//!
//! # What this crate does not do
//!
//! - It never sends message content to any push service. The only
//!   bytes that leave the device toward a distributor / FCM are the
//!   wake ping (sender endpoint id) and, for FCM, the recipient's
//!   own registration token, which the recipient published.
//! - It never invents a push endpoint. A peer is only woken when a
//!   real endpoint was learned from that peer (invite, DHT record)
//!   and stored on their contact.
//! - It has no Android code: platform bridges (JNI, the Java
//!   `PushReceiver` / `PushNotifications` helpers) live in
//!   `aether-app/src/push.rs` and call into this crate through the
//!   [`LocalNotifier`] / [`RingtonePlayer`] traits.

mod embedded;
mod endpoint;
mod fcm;
mod gms;
mod notifier;
mod ringtone;
mod rotation; // slice10
mod sender;
mod state;
mod unifiedpush;
pub mod update;
mod watch; // slice10

pub use embedded::{
    EMBEDDED_DISTRIBUTOR, EMBEDDED_PUSH_BASE, EmbeddedEvent, embedded_endpoint,
    embedded_http_client, embedded_reconnect_backoff_secs, is_embedded_endpoint,
    new_embedded_topic_secret, parse_embedded_line, run_embedded_subscription,
    validate_embedded_endpoint,
};
pub use endpoint::{
    MAX_PUSH_USER_DATA_BYTES, PUSH_USER_DATA_PREFIX, PushEndpoint, UP_ENDPOINT_MAX_BYTES,
};
pub use fcm::{
    AccessToken, FCM_GAP, FCM_V1_BASE_URL, FcmSender, FcmServiceAccount, FcmToken,
    GOOGLE_OAUTH2_TOKEN_URL,
};
pub use gms::{
    GMS_ENDPOINT_PREFIX, GMS_PUSH_ORIGIN, GMS_VAPID_EXP_SECS, GMS_VAPID_SUBJECT, GmsKeys,
    GmsSender, GmsWakeKeys, encrypt_webpush, vapid_authorization,
};
pub use notifier::{
    CommandNotifier, IncomingCallLabels, IncomingCallRequest, LocalNotifier, MissedCallLabels,
    MissedCallRequest, NoopNotifier, NotificationKind, NotificationLabels, NotificationRequest,
    missed_call_key,
};
pub use ringtone::{NoopRingtone, RingtoneController, RingtonePlayer};
pub use sender::{
    CALL_WAKE_PING_MIN_INTERVAL, CALL_WAKE_PING_RETRY_INTERVAL, NotificationContext,
    NotificationDecision, NotificationPostOutcome, PushManager, PushStatePersister,
    WAKE_PING_MIN_INTERVAL, WAKE_PING_RETRY_INTERVAL, WakeBlocker, WakeOutcome,
    decide_notification, should_notify,
};
pub use state::{PUSH_STATE_FILE_NAME, PushState, load_push_state, save_push_state};
pub use unifiedpush::{
    PUSH_MESSAGE_MAX_BYTES, RegistrationFailureReason, UnifiedPushSender, WAKE_PING_TTL_SECS,
    WAKE_PING_URGENCY, WakeKind, WakeKindMode, WakePing,
};
// slice10: volunteer key-watch + endpoint rotation.
pub use rotation::{
    ENDPOINT_EXCHANGE_KIND, ENDPOINT_REEXCHANGE_MILLIS, EndpointExchange, ExchangeBook,
    ExchangeTransport, RotationReport, drive_rotation, is_rotation,
};
pub use unifiedpush::{
    UP_ACTION_MESSAGE, UP_ACTION_MESSAGE_ACK, UP_ACTION_NEW_ENDPOINT,
    UP_ACTION_RAISE_TO_FOREGROUND, UP_ACTION_REGISTER, UP_ACTION_REGISTRATION_FAILED,
    UP_ACTION_TEMP_UNAVAILABLE, UP_ACTION_UNREGISTER, UP_ACTION_UNREGISTERED, UP_DUMMY_APP_PACKAGE,
    UP_REGISTRATION_DESCRIPTION,
};
pub use update::{
    DELTA_MAGIC, DeltaAsset, GITHUB_API_BASE, InstalledApp, MAX_APK_BYTES, MAX_MANIFEST_BYTES,
    UPDATE_MANIFEST_NAME, UpdateAsset, UpdateClient, UpdateError, UpdateManifest, UpdateOffer,
    apk_cert_sha256_fingerprints, apply_delta, sha256_hex, verify_apk,
};
pub use watch::{
    KEY_WATCH_LEASE_TTL_MILLIS, KEY_WATCH_MAX_LEASES, KEY_WATCH_MAX_REVOKED,
    KEY_WATCH_MAX_SEEN_DEPOSITS, KEY_WATCH_POLL_MILLIS, KEY_WATCH_REFRESH_MILLIS,
    KEY_WATCH_WAKE_MIN_INTERVAL_MILLIS, KeyWatchLease, KeyWatchRevoke, KeyWatcher, WatchAction,
    deposit_hash,
};

/// Errors from the push layer.
#[derive(Debug, thiserror::Error)]
pub enum PushError {
    /// The endpoint (`UnifiedPush` URL or FCM token) is malformed.
    #[error("invalid push endpoint: {0}")]
    InvalidEndpoint(String),
    /// The HTTP request to a distributor / FCM failed.
    #[error("push HTTP request failed: {0}")]
    Http(reqwest::Error),
    /// The push service rejected the request (non-2xx).
    #[error("push service rejected the request (HTTP {status})")]
    Rejected {
        /// HTTP status code.
        status: u16,
    },
    /// An FCM operation needs the Firebase Messaging SDK, which
    /// this build cannot package (see [`FCM_GAP`]).
    #[error("FCM needs the Firebase Messaging SDK: {0}")]
    FcmSdkRequired(String),
    /// An FCM send needs a service-account credential for the
    /// recipient's Firebase project, and none was supplied (see
    /// [`FCM_GAP`]).
    #[error("FCM send needs the recipient project credential: {0}")]
    FcmCredentialsMissing(String),
    /// A stored push credential could not be parsed.
    #[error("invalid push credential: {0}")]
    InvalidCredential(String),
    /// The push state file could not be read or written.
    #[error("push state storage failed: {0}")]
    Storage(#[from] std::io::Error),
    /// The push state file could not be parsed.
    #[error("push state file is not valid JSON: {0}")]
    InvalidState(#[from] serde_json::Error),
}

impl From<reqwest::Error> for PushError {
    fn from(error: reqwest::Error) -> Self {
        // reqwest Display embeds request URL: GMS token / UP capability. Never log it.
        Self::Http(error.without_url())
    }
}
