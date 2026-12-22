//! `UnifiedPush` (spec `AND_3.1.0`, <https://unifiedpush.org/developers/spec/android/>).
//!
//! The distributor is an app the user already runs (ntfy,
//! `NextPush`, …). It owns a push server and gives this app a
//! capability URL (the push endpoint). A peer wakes this device by
//! `POSTing` an opaque ping to that URL; the distributor delivers the
//! bytes to the app as a `MESSAGE` broadcast, and the app fetches
//! the real message over P2P.
//!
//! # Protocol summary (connector side — this app)
//!
//! - **Discovery:** `PackageManager.queryBroadcastReceivers` for
//!   the `org.unifiedpush.android.distributor.REGISTER` intent
//!   lists installed distributors. (The JNI call lives in
//!   `aether-app/src/push.rs` via the Java `PushConnector`.)
//! - **Registration:** send a `REGISTER` broadcast to the chosen
//!   distributor (explicit package), extra `token` (a fresh `UUIDv4`
//!   per registration, max 100 bytes). On SDK ≥ 34 the broadcast
//!   uses `BroadcastOptions.FLAG_SHARE_IDENTITY`; below 34 it
//!   carries an extra `pi` — an immutable `PendingIntent` for a
//!   broadcast to the dummy app `org.unifiedpush.dummy_app` — so
//!   the distributor can learn our package. Optional extras:
//!   `vapid` (not sent: aether has no P-256 key; distributors
//!   that require VAPID answer `VAPID_REQUIRED`, see
//!   [`RegistrationFailureReason`]) and `message` (a ≤100-char
//!   description, `"aether"`).
//! - **New endpoint:** the distributor answers `NEW_ENDPOINT`
//!   (extras `token`, `endpoint`, optional `id`). When `id` is
//!   present the connector MUST ack with `MESSAGE_ACK` (extras
//!   `token`, `id`) within 30 s or the distributor may drop the
//!   endpoint.
//! - **Message:** the distributor sends `MESSAGE` (extras `token`,
//!   `bytesMessage`, optional `id`). The bytes are the raw POST
//!   body the sender sent to the endpoint — for aether, a
//!   [`WakePing`]. Ack the same way when `id` is present.
//! - **Unregister:** `UNREGISTER` (extra `token`); the
//!   distributor answers `UNREGISTERED` (extra `token`, optional
//!   `useDistributor`).
//! - **Failures:** `REGISTRATION_FAILED` (extras `token`,
//!   optional `reason`). On failure the token MUST be changed
//!   before the next registration attempt.
//!
//! # What the sender POSTs
//!
//! The wake ping is [`WakePing`]: `aether-wake-v1:<sender
//! endpoint-id-hex>`. It is 1–4096 bytes (the spec range for a
//! push message), carries no content, and identifies only *who*
//! to fetch from. A distributor that sees it learns nothing but
//! that two endpoint ids talked — the ids are public by design
//! (they are also in the signed DHT record).

use crate::{PushEndpoint, PushError};

/// Distributor action: register for push.
pub const UP_ACTION_REGISTER: &str = "org.unifiedpush.android.distributor.REGISTER";
/// Distributor action: unregister.
pub const UP_ACTION_UNREGISTER: &str = "org.unifiedpush.android.distributor.UNREGISTER";
/// Distributor action: acknowledge a message / new endpoint.
pub const UP_ACTION_MESSAGE_ACK: &str = "org.unifiedpush.android.distributor.MESSAGE_ACK";
/// Connector action: a new endpoint was issued.
pub const UP_ACTION_NEW_ENDPOINT: &str = "org.unifiedpush.android.connector.NEW_ENDPOINT";
/// Connector action: registration failed.
pub const UP_ACTION_REGISTRATION_FAILED: &str =
    "org.unifiedpush.android.connector.REGISTRATION_FAILED";
/// Connector action: a push message arrived.
pub const UP_ACTION_MESSAGE: &str = "org.unifiedpush.android.connector.MESSAGE";
/// Connector action: the distributor unregistered us.
pub const UP_ACTION_UNREGISTERED: &str = "org.unifiedpush.android.connector.UNREGISTERED";
/// Connector action: the push server is temporarily down.
pub const UP_ACTION_TEMP_UNAVAILABLE: &str = "org.unifiedpush.android.connector.TEMP_UNAVAILABLE";
/// Connector action: the distributor may bind to this service to
/// raise the app to foreground importance while delivering a
/// message. Declared on `RaiseToForegroundService` in the manifest.
pub const UP_ACTION_RAISE_TO_FOREGROUND: &str =
    "org.unifiedpush.android.connector.RAISE_TO_FOREGROUND";
/// Dummy application package used for the pre-34 registration
/// `PendingIntent` (spec: the intent requests a broadcast to a
/// dummy application with this package).
pub const UP_DUMMY_APP_PACKAGE: &str = "org.unifiedpush.dummy_app";
/// Short description sent with the registration, shown by the
/// distributor's UI. Spec limit: 100 bytes.
pub const UP_REGISTRATION_DESCRIPTION: &str = "aether";
/// Maximum push-message size in bytes (spec: 1–4096 inclusive).
pub const PUSH_MESSAGE_MAX_BYTES: usize = 4096;
/// RFC 8030 `TTL` sent with every wake ping: how long the push
/// service may store the ping for an offline device. A wake ping
/// is only a hint to fetch queued mail, so it stays useful for a
/// day; without a TTL some services drop it immediately, others
/// store it indefinitely and wake the device for stale mail.
pub const WAKE_PING_TTL_SECS: u32 = 24 * 60 * 60;
/// RFC 8030 `Urgency` sent with every wake ping. A queued
/// message is waiting, so the distributor should deliver now
/// rather than batch for battery.
pub const WAKE_PING_URGENCY: &str = "high";

/// Why a `UnifiedPush` registration failed (`REGISTRATION_FAILED`
/// `reason` extra).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationFailureReason {
    /// Generic error: retry the registration directly.
    InternalError,
    /// No network: retry when the network is back.
    Network,
    /// The distributor needs a user action (e.g. log in):
    /// retry when the user is back in the app.
    ActionRequired,
    /// The distributor requires a VAPID key and aether sends
    /// none (no P-256 key in the pure-Rust stack). This
    /// distributor cannot be used until VAPID support is added;
    /// pick another distributor.
    VapidRequired,
    /// A reason string the spec does not define. Kept verbatim
    /// for the status text, never acted on.
    Unknown,
}

impl RegistrationFailureReason {
    /// Parse the `reason` extra. `None` (no reason sent) and any
    /// unrecognised reason map to [`Self::Unknown`].
    #[must_use]
    pub fn from_reason(reason: Option<&str>) -> Self {
        match reason {
            Some("INTERNAL_ERROR") => Self::InternalError,
            Some("NETWORK") => Self::Network,
            Some("ACTION_REQUIRED") => Self::ActionRequired,
            Some("VAPID_REQUIRED") => Self::VapidRequired,
            Some(_) | None => Self::Unknown,
        }
    }

    /// What the user should do, for the Settings status line.
    #[must_use]
    pub fn advice(&self) -> &'static str {
        match self {
            Self::InternalError => "registration failed — will retry",
            Self::Network => "registration failed (no network) — will retry when online",
            Self::ActionRequired => {
                "the push distributor needs you to open it and log in, then try again"
            }
            Self::VapidRequired => {
                "this distributor requires VAPID, which aether does not support — pick another distributor"
            }
            Self::Unknown => "registration failed for an unknown reason — will retry",
        }
    }
}

/// The opaque wake-up ping a sender POSTs to a peer's `UnifiedPush`
/// endpoint, and the app receives as a `MESSAGE` broadcast.
///
/// Format: `aether-wake-v1:<sender-endpoint-id-hex>` (64 hex
/// chars). The sender's endpoint id is public — it is also the
/// key of their signed DHT record — and it is the only thing the
/// recipient needs: on receipt the app dials that id over P2P and
/// the sender's queued messages flow through the existing
/// encrypted session. No message content, no sender name, no
/// timestamp ever transits the distributor.
pub struct WakePing;

/// Why a peer is being woken. A call wake is distinct on the
/// wire so the receiver's Java layer can raise the app (launch
/// the activity + hold a foreground service) before any Rust
/// code runs — a frozen/killed callee otherwise only queues
/// the ping and the 45 s ring window expires — and so the
/// sender never lets the 30 s message-wake throttle swallow
/// a call wake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeKind {
    /// Queued message / DHT mailbox deposit to fetch.
    Message,
    /// Live call offer/answer deposited; fetch urgently.
    Call,
    /// slice10: a volunteer key-watcher saw a new sealed
    /// deposit in the owner's first-contact inbox slots.
    /// Wake-only: the ping names the *watcher* (an accepted
    /// contact), carries no deposit bytes and no requester
    /// identity; the owner polls their own inbox and
    /// unseals/verifies as usual, so a forged ping can cause
    /// at most one rate-limited poll.
    FirstContact,
    /// slice10 (for slice9): a file-transfer accept / resume
    /// / fetch could not reach the author device live, so
    /// wake exactly that peer. Wake-only and opaque: the
    /// ping names only the waker's endpoint id — no file
    /// name, size, hash, offer id or content — and the
    /// receiver just runs the usual `WakeFetch`; the transfer
    /// itself still moves over the sealed P2P session after
    /// the usual offer/accept gates, so a forged ping can
    /// cause at most one rate-limited fetch.
    Transfer,
}

/// slice10: wake-kind metadata mode (Settings choice).
///
/// # Documented decision
///
/// The default is [`WakeKindMode::Distinct`]: call wakes use
/// their own prefix because the receiver's Java layer must
/// raise a frozen/killed callee *before* any Rust runs, or
/// the 45 s ring window expires — collapsing call into the
/// message kind would silently break killed-app ringing.
/// The cost is metadata: the distributor (and GMS) learns
/// that a wake was a call vs a message vs a first-contact
/// deposit, though never content or names.
///
/// [`WakeKindMode::Opaque`] is the opt-in single-kind mode:
/// every wake is encoded as the plain message kind, so the
/// distributor sees one opaque kind only. The trade-off is
/// stated in Settings (EN/BN): a killed app may not ring in
/// time for calls, and first-contact wakes fetch like
/// message wakes (the fetch polls the inbox either way).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WakeKindMode {
    /// Distinct wire kinds (message / call / first-contact /
    /// transfer).
    #[default]
    Distinct,
    /// One opaque kind for every wake.
    Opaque,
}

impl WakeKindMode {
    /// The kind actually put on the wire for `kind`.
    #[must_use]
    pub const fn wire_kind(self, kind: WakeKind) -> WakeKind {
        match self {
            Self::Distinct => kind,
            Self::Opaque => WakeKind::Message,
        }
    }
}

impl WakePing {
    /// Prefix of a message wake ping.
    pub const PREFIX: &'static str = "aether-wake-v1:";
    /// Prefix of a call wake ping. Kept in sync with the
    /// prefix check in `PushReceiver.java`, which must
    /// recognise it without loading the native library.
    pub const CALL_PREFIX: &'static str = "aether-call-wake-v1:";
    /// Prefix of a first-contact key-watch wake ping
    /// (slice10). Distinct so Java can raise a killed app
    /// to poll the inbox; under [`WakeKindMode::Opaque`] it is
    /// never sent (the message prefix is used instead).
    pub const FIRST_CONTACT_PREFIX: &'static str = "aether-fc-wake-v1:";
    /// Prefix of a transfer wake ping (slice10 for slice9).
    /// Java raises a killed app for it as a fetch wake
    /// (generic notice, never rings); under
    /// [`WakeKindMode::Opaque`] it collapses to the message
    /// prefix like every other non-call kind.
    pub const TRANSFER_PREFIX: &'static str = "aether-transfer-wake-v1:";

    /// Encode a message wake ping for `sender_endpoint_id_hex`.
    #[must_use]
    pub fn encode(sender_endpoint_id_hex: &str) -> Option<Vec<u8>> {
        Self::encode_kind(sender_endpoint_id_hex, WakeKind::Message)
    }

    /// Encode a call wake ping for `sender_endpoint_id_hex`.
    #[must_use]
    pub fn encode_call(sender_endpoint_id_hex: &str) -> Option<Vec<u8>> {
        Self::encode_kind(sender_endpoint_id_hex, WakeKind::Call)
    }

    /// Encode a wake ping. Returns `None` when the id is not
    /// 64 hex characters — a ping for a malformed id would be
    /// undeliverable anyway, and must never be sent.
    #[must_use]
    pub fn encode_kind(sender_endpoint_id_hex: &str, kind: WakeKind) -> Option<Vec<u8>> {
        if sender_endpoint_id_hex.len() != 64
            || !sender_endpoint_id_hex
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        {
            return None;
        }
        let prefix = match kind {
            WakeKind::Message => Self::PREFIX,
            WakeKind::Call => Self::CALL_PREFIX,
            WakeKind::FirstContact => Self::FIRST_CONTACT_PREFIX,
            WakeKind::Transfer => Self::TRANSFER_PREFIX,
        };
        Some(format!("{prefix}{sender_endpoint_id_hex}").into_bytes())
    }

    /// slice10: encode under a [`WakeKindMode`]: opaque mode
    /// collapses every kind to the single message kind.
    #[must_use]
    pub fn encode_mode(
        sender_endpoint_id_hex: &str,
        kind: WakeKind,
        mode: WakeKindMode,
    ) -> Option<Vec<u8>> {
        Self::encode_kind(sender_endpoint_id_hex, mode.wire_kind(kind))
    }

    /// Decode a received push message: returns the sender's
    /// endpoint id hex when the bytes are a well-formed wake
    /// ping (either kind), `None` otherwise (wrong prefix,
    /// wrong length, non-hex — including random / spam POSTs
    /// to the endpoint, which the distributor delivers
    /// verbatim and must be ignored).
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<String> {
        Self::decode_kind(bytes).map(|(id, _)| id)
    }

    /// Decode a received push message with its kind.
    #[must_use]
    pub fn decode_kind(bytes: &[u8]) -> Option<(String, WakeKind)> {
        if bytes.len() > PUSH_MESSAGE_MAX_BYTES || bytes.is_empty() {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?;
        let (id, kind) = if let Some(id) = text.strip_prefix(Self::CALL_PREFIX) {
            (id, WakeKind::Call)
        } else if let Some(id) = text.strip_prefix(Self::FIRST_CONTACT_PREFIX) {
            (id, WakeKind::FirstContact)
        } else if let Some(id) = text.strip_prefix(Self::TRANSFER_PREFIX) {
            (id, WakeKind::Transfer)
        } else {
            (text.strip_prefix(Self::PREFIX)?, WakeKind::Message)
        };
        if id.len() != 64 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        Some((id.to_ascii_lowercase(), kind))
    }
}

/// Sender side of `UnifiedPush`: POST the wake ping to a peer's
/// distributor endpoint.
///
/// A distributor endpoint is an RFC 8030 push resource: the POST
/// body is delivered verbatim to the app, and a 2xx response
/// (ntfy returns 200, generic `WebPush` servers 201) means the
/// distributor accepted it. The ping is the only thing `POSTed` —
/// never message content.
#[derive(Clone, Debug)]
pub struct UnifiedPushSender {
    client: reqwest::Client,
}

impl UnifiedPushSender {
    /// Build a sender over the given HTTP client (shared with the
    /// rest of the push layer, so connections pool).
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self { client }
    }

    /// Build a sender with a fresh default client.
    #[must_use]
    pub fn with_default_client() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }

    /// POST `ping` to the peer's `UnifiedPush` `endpoint_url`.
    /// Returns `Ok(())` on any 2xx response. A non-2xx response
    /// returns [`PushError::Rejected`] with the status and a
    /// truncated body, so a dead endpoint is visible instead of
    /// silently retried forever.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is not an http(s) URL, the
    /// request fails, or the distributor rejects it.
    pub async fn send_wake_ping(&self, endpoint_url: &str, ping: &[u8]) -> Result<(), PushError> {
        if ping.is_empty() || ping.len() > PUSH_MESSAGE_MAX_BYTES {
            return Err(PushError::InvalidEndpoint(format!(
                "wake ping must be 1–{PUSH_MESSAGE_MAX_BYTES} bytes, got {}",
                ping.len()
            )));
        }
        PushEndpoint::validate_unifiedpush_url(endpoint_url)?;
        let response = self
            .client
            .post(endpoint_url)
            .header("Content-Type", "application/octet-stream")
            .header("TTL", WAKE_PING_TTL_SECS.to_string())
            .header("Urgency", WAKE_PING_URGENCY)
            .body(ping.to_vec())
            .send()
            .await?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let body = response.text().await.unwrap_or_default();
        let body: String = body.chars().take(200).collect();
        Err(PushError::Rejected {
            status: status.as_u16(),
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn wake_ping_round_trip() {
        let ping = WakePing::encode(SENDER_ID).unwrap();
        assert!(ping.len() <= PUSH_MESSAGE_MAX_BYTES);
        assert_eq!(WakePing::decode(&ping).unwrap(), SENDER_ID);
    }

    #[test]
    fn wake_ping_rejects_garbage() {
        for bad in [
            Vec::new(),
            b"hello".to_vec(),
            b"aether-wake-v1:".to_vec(),
            b"aether-wake-v1:xyz".to_vec(),
            format!("aether-wake-v1:{SENDER_ID}extra").into_bytes(),
            format!("AETHER-WAKE-V1:{SENDER_ID}").into_bytes(),
            vec![0xff, 0xfe, 0x00],
            vec![b'x'; PUSH_MESSAGE_MAX_BYTES + 1],
        ] {
            assert_eq!(WakePing::decode(&bad), None, "{bad:?}");
        }
        assert_eq!(WakePing::encode("not-hex"), None);
        assert_eq!(WakePing::encode(&"a".repeat(63)), None);
        assert_eq!(WakePing::encode(&"a".repeat(65)), None);
    }

    #[test]
    fn call_wake_ping_round_trip_and_kind() {
        let ping = WakePing::encode_call(SENDER_ID).unwrap();
        assert_eq!(
            WakePing::decode_kind(&ping).unwrap(),
            (SENDER_ID.to_string(), WakeKind::Call)
        );
        // Plain decode still yields the id (old callers).
        assert_eq!(WakePing::decode(&ping).unwrap(), SENDER_ID);
        let message = WakePing::encode(SENDER_ID).unwrap();
        assert_eq!(
            WakePing::decode_kind(&message).unwrap(),
            (SENDER_ID.to_string(), WakeKind::Message)
        );
        assert_eq!(WakePing::encode_call("not-hex"), None);
    }

    #[test]
    fn wake_ping_decode_lowercases_the_id() {
        let upper = SENDER_ID.to_ascii_uppercase();
        let ping = WakePing::encode(&upper).unwrap();
        assert_eq!(WakePing::decode(&ping).unwrap(), SENDER_ID);
    }

    #[test]
    fn first_contact_wake_and_opaque_mode() {
        // slice10: transfer kind round-trips distinctly and
        // carries nothing but prefix + waker id (no file
        // name/size/hash/offer id can fit the format).
        let ping = WakePing::encode_kind(SENDER_ID, WakeKind::Transfer).unwrap();
        assert_eq!(
            ping,
            format!("aether-transfer-wake-v1:{SENDER_ID}").into_bytes()
        );
        assert_eq!(
            WakePing::decode_kind(&ping),
            Some((SENDER_ID.to_string(), WakeKind::Transfer))
        );
        // slice10: distinct first-contact kind round-trips;
        // opaque mode collapses call + first-contact to the
        // single message kind on the wire.
        let ping = WakePing::encode_kind(SENDER_ID, WakeKind::FirstContact).unwrap();
        assert_eq!(
            WakePing::decode_kind(&ping).unwrap(),
            (SENDER_ID.to_string(), WakeKind::FirstContact)
        );
        for kind in [
            WakeKind::Call,
            WakeKind::FirstContact,
            WakeKind::Transfer,
            WakeKind::Message,
        ] {
            let opaque = WakePing::encode_mode(SENDER_ID, kind, WakeKindMode::Opaque).unwrap();
            assert_eq!(WakePing::decode_kind(&opaque).unwrap().1, WakeKind::Message);
            let distinct = WakePing::encode_mode(SENDER_ID, kind, WakeKindMode::Distinct).unwrap();
            assert_eq!(WakePing::decode_kind(&distinct).unwrap().1, kind);
        }
    }

    #[test]
    fn failure_reasons_parse_and_advise() {
        assert_eq!(
            RegistrationFailureReason::from_reason(Some("VAPID_REQUIRED")),
            RegistrationFailureReason::VapidRequired
        );
        assert_eq!(
            RegistrationFailureReason::from_reason(Some("NETWORK")),
            RegistrationFailureReason::Network
        );
        assert_eq!(
            RegistrationFailureReason::from_reason(None),
            RegistrationFailureReason::Unknown
        );
        assert_ne!(RegistrationFailureReason::VapidRequired.advice(), "");
    }

    /// A fake distributor: reads one POST, replies 201, and
    /// records the body. Proves the sender POSTs exactly the ping
    /// bytes to the endpoint URL, with no extra payload.
    #[tokio::test]
    async fn send_wake_ping_posts_exactly_the_ping() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            socket
                .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            request
        });
        let sender = UnifiedPushSender::with_default_client();
        let ping = WakePing::encode(SENDER_ID).unwrap();
        sender
            .send_wake_ping(&format!("http://{addr}/push/abc"), &ping)
            .await
            .unwrap();
        let request = server.await.unwrap();
        assert!(
            request.starts_with("POST /push/abc HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(request.contains("aether-wake-v1:"), "{request}");
        // RFC 8030 delivery headers ride along (header names are
        // case-insensitive on the wire).
        let lower = request.to_ascii_lowercase();
        assert!(lower.contains("ttl: 86400"), "{request}");
        assert!(lower.contains("urgency: high"), "{request}");
        assert!(!request.contains("hello"), "{request}");
    }

    #[tokio::test]
    async fn send_wake_ping_rejection_is_reported() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await;
            socket
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found")
                .await
                .unwrap();
        });
        let sender = UnifiedPushSender::with_default_client();
        let ping = WakePing::encode(SENDER_ID).unwrap();
        let error = sender
            .send_wake_ping(&format!("http://{addr}/push/abc"), &ping)
            .await
            .unwrap_err();
        match error {
            PushError::Rejected { status, .. } => assert_eq!(status, 404),
            other => panic!("unexpected error: {other}"),
        }
    }
}
