//! Built-in auto-registration fallback: no distributor app, no
//! FCM project, no manual step.
//!
//! # Why this exists
//!
//! `UnifiedPush` auto-registration only works when a distributor
//! app (ntfy, `NextPush`, …) is already installed — on a phone
//! without one, registration silently never happens and a closed
//! app can never be woken. Google FCM cannot fill that gap in
//! this build (see [`crate::FCM_GAP`]: no Firebase project, the
//! token needs the Firebase SDK AAR, and a sender would need the
//! recipient project's service-account key). The user asked for
//! "FCM, or notifications that auto-register" — this module is
//! the auto-register half, implemented for real:
//!
//! - On first launch with notifications on and no distributor
//!   installed, the app generates a high-entropy topic
//!   (two `UUIDv4`s, 244 bits) and registers itself with the
//!   public FOSS push instance `ntfy.sh` under
//!   `https://ntfy.sh/aether-<topic>`. Topic creation is implicit
//!   on ntfy — there is no account, no sign-up, nothing for the
//!   user to do. That URL is published exactly like a
//!   `UnifiedPush` endpoint (invite / signed DHT record), and a
//!   peer's existing wake-ping `POST` to it works unchanged: the
//!   ping text becomes the ntfy message body.
//! - The app holds a streaming subscription
//!   (`GET <endpoint>/json?since=…`) with reconnect backoff and
//!   `since=<last-message-id>` resume, so pings published while
//!   the connection was down (ntfy caches ~12 h) are replayed on
//!   reconnect instead of lost. A received ping is handed to the
//!   same wake path as a distributor `MESSAGE` broadcast: dial
//!   the named peer over P2P / poll the DHT mailbox. The ping
//!   still carries only the sender's public endpoint id — ntfy
//!   learns that *someone* woke this topic and when, never
//!   message content, exactly the metadata a `UnifiedPush`
//!   distributor would learn.
//! - A real distributor, when one is (later) installed, replaces
//!   this fallback: it can wake a killed app through its own
//!   FCM/websocket channel, which an in-app subscription cannot
//!   do once Android kills the process. The app therefore keeps
//!   the subscription only while the embedded endpoint is the
//!   current registration, and holds a low-importance foreground
//!   service while it is active so Android does not freeze/kill
//!   the subscription in the background (the same trade Signal's
//!   websocket mode makes on non-FCM builds).
//!
//! # Honest limits
//!
//! - `ntfy.sh` is a public instance with anonymous rate limits;
//!   wake pings are throttled on the sender side, so normal use
//!   stays far below them, but a flood against a leaked topic
//!   can exhaust the quota — the topic is a capability URL and
//!   is treated like one (never logged, stored encrypted).
//! - Force-stop / swipe-kill with the foreground service denied
//!   still stops delivery until the next launch; cached pings
//!   then replay via `since=`, and the DHT mailbox remains the
//!   durable copy. This is a wake hint, never the message path.

use std::time::Duration;

use crate::PushError;

/// Distributor sentinel stored in the push state when the
/// registration is the built-in fallback, not an installed app.
/// Deliberately shaped like a package name so existing status /
/// storage code treats it uniformly, and never equal to a real
/// discovered package.
pub const EMBEDDED_DISTRIBUTOR: &str = "org.aether.embedded";

/// Public FOSS push instance the built-in fallback registers
/// with. Topic creation is implicit and account-free.
pub const EMBEDDED_PUSH_BASE: &str = "https://ntfy.sh";

/// Topic prefix, so an embedded endpoint is recognisable (and
/// only ever subscribed to) by shape.
const TOPIC_PREFIX: &str = "aether-";
/// Topic secret length: two `UUIDv4`s as hex (64 chars).
const TOPIC_SECRET_HEX_LEN: usize = 64;
/// How far back the first subscription replays cached pings.
/// A wake ping is a hint to fetch queued mail; ten minutes
/// covers a just-missed contact request / call without
/// replaying stale wakes all day.
const INITIAL_SINCE: &str = "10m";
/// A healthy ntfy stream sends a keepalive about every 45 s.
/// No bytes for this long means a silently dead connection
/// (NAT mapping dropped, network switched): reconnect.
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(100);

/// Generate a fresh embedded topic secret: two `UUIDv4`s as
/// 64 hex characters (244 bits of entropy — the topic is a
/// capability URL, so it must be unguessable).
#[must_use]
pub fn new_embedded_topic_secret() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// The endpoint URL for a topic secret, or `None` when the
/// secret is not 64 hex characters.
#[must_use]
pub fn embedded_endpoint(topic_secret_hex: &str) -> Option<String> {
    if topic_secret_hex.len() != TOPIC_SECRET_HEX_LEN
        || !topic_secret_hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    Some(format!(
        "{EMBEDDED_PUSH_BASE}/{TOPIC_PREFIX}{}",
        topic_secret_hex.to_ascii_lowercase()
    ))
}

/// Whether `url` is an embedded-fallback endpoint this build
/// may subscribe to: exactly
/// `https://ntfy.sh/aether-<64 hex>` (or the same shape on a
/// loopback http origin, for tests). Anything else is refused,
/// so a peer-supplied or corrupted endpoint can never aim the
/// subscription at an arbitrary server.
#[must_use]
pub fn is_embedded_endpoint(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    let host_ok = match (parsed.scheme(), parsed.host_str()) {
        ("https", Some("ntfy.sh")) => true,
        ("http", Some("127.0.0.1" | "localhost" | "::1")) => true,
        _ => false,
    };
    if !host_ok || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(topic) = parsed.path().strip_prefix('/') else {
        return false;
    };
    let Some(secret) = topic.strip_prefix(TOPIC_PREFIX) else {
        return false;
    };
    secret.len() == TOPIC_SECRET_HEX_LEN && secret.chars().all(|c| c.is_ascii_hexdigit())
}

/// One parsed ntfy stream event that carries a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmbeddedEvent {
    /// ntfy message id, for `since=` resume.
    pub id: String,
    /// Message body — for aether, the wake-ping text.
    pub message: String,
}

/// Parse one JSON line from the ntfy stream. Returns the event
/// only for `event == "message"` lines with an id and a body;
/// `open` / `keepalive` / garbage lines return `None` (they are
/// liveness signals, not pings, and must never wake the app).
#[must_use]
pub fn parse_embedded_line(line: &str) -> Option<EmbeddedEvent> {
    let value: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    if value.get("event")?.as_str()? != "message" {
        return None;
    }
    Some(EmbeddedEvent {
        id: value.get("id")?.as_str()?.to_string(),
        message: value.get("message")?.as_str()?.to_string(),
    })
}

/// Whether a stream line proves the connection is live (any
/// well-formed ntfy event, including keepalive). Used to reset
/// the reconnect backoff only on a genuinely healthy stream.
fn is_live_line(line: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(line.trim())
        .ok()
        .and_then(|value| {
            value
                .get("event")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .is_some()
}

/// Reconnect delay by consecutive failed rounds: quick at first
/// (network flap), capped so a dead instance is not hammered.
/// Pure, tested.
#[must_use]
pub fn embedded_reconnect_backoff_secs(failed_rounds: u32) -> u64 {
    match failed_rounds {
        0 => 5,
        1 => 15,
        2 => 30,
        3 => 60,
        4 => 120,
        _ => 300,
    }
}

/// HTTP client for the embedded subscription: no total timeout
/// (the stream is long-lived; liveness is the idle timeout in
/// the stream loop), a bounded connect, and no redirects (the
/// endpoint shape is pinned, a redirect would leave it).
#[must_use]
pub fn embedded_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Hold the embedded subscription until `should_continue`
/// returns `false` (checked before every reconnect and while
/// streaming): connect, stream JSON lines, hand each message
/// body to `on_ping`, reconnect with backoff on any failure,
/// resuming from the last message id so cached pings replay.
///
/// The endpoint is validated with [`is_embedded_endpoint`]
/// first; an invalid endpoint returns immediately instead of
/// subscribing anywhere.
pub async fn run_embedded_subscription(
    client: &reqwest::Client,
    endpoint: &str,
    mut should_continue: impl FnMut() -> bool,
    mut on_ping: impl FnMut(&[u8]),
) {
    if !is_embedded_endpoint(endpoint) {
        return;
    }
    let mut since = INITIAL_SINCE.to_string();
    let mut failed_rounds: u32 = 0;
    while should_continue() {
        match stream_once(client, endpoint, &since, &mut should_continue, &mut on_ping).await {
            Ok((last_id, saw_live)) => {
                if let Some(id) = last_id {
                    since = id;
                }
                if saw_live {
                    failed_rounds = 0;
                }
            }
            Err(()) => {}
        }
        if !should_continue() {
            return;
        }
        let delay = embedded_reconnect_backoff_secs(failed_rounds);
        failed_rounds = failed_rounds.saturating_add(1);
        tokio::time::sleep(Duration::from_secs(delay)).await;
    }
}

/// One subscription connection. Returns the last message id
/// seen and whether any live event arrived; `Err(())` on a
/// transport / HTTP failure (the caller backs off and resumes).
async fn stream_once(
    client: &reqwest::Client,
    endpoint: &str,
    since: &str,
    should_continue: &mut impl FnMut() -> bool,
    on_ping: &mut impl FnMut(&[u8]),
) -> Result<(Option<String>, bool), ()> {
    let url = format!("{endpoint}/json?since={since}");
    let mut response = client
        .get(&url)
        .header("Accept", "application/x-ndjson")
        .send()
        .await
        .map_err(|_| ())?;
    if !response.status().is_success() {
        return Err(());
    }
    let mut last_id: Option<String> = None;
    let mut saw_live = false;
    let mut buffer: Vec<u8> = Vec::new();
    loop {
        if !should_continue() {
            return Ok((last_id, saw_live));
        }
        let chunk = tokio::time::timeout(STREAM_IDLE_TIMEOUT, response.chunk()).await;
        let bytes = match chunk {
            Ok(Ok(Some(bytes))) => bytes,
            // Clean close, transport error, or idle timeout:
            // reconnect (resuming from `last_id`) either way.
            Ok(Ok(None) | Err(_)) | Err(_) => return Ok((last_id, saw_live)),
        };
        buffer.extend_from_slice(&bytes);
        // Bound the line buffer: a wake ping line is a few
        // hundred bytes; anything unbounded is a broken or
        // hostile stream, so drop the connection.
        if buffer.len() > 64 * 1024 {
            return Err(());
        }
        while let Some(newline) = buffer.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = buffer.drain(..=newline).collect();
            let Ok(line) = std::str::from_utf8(&line) else {
                continue;
            };
            if is_live_line(line) {
                saw_live = true;
            }
            if let Some(event) = parse_embedded_line(line) {
                last_id = Some(event.id);
                on_ping(event.message.as_bytes());
            }
        }
    }
}

/// Validate an embedded endpoint for storage/publication,
/// reusing the `UnifiedPush` URL rules (https, host, length).
///
/// # Errors
///
/// Returns [`PushError::InvalidEndpoint`] when the URL is not
/// an embedded endpoint shape or fails the URL rules.
pub fn validate_embedded_endpoint(url: &str) -> Result<(), PushError> {
    if !is_embedded_endpoint(url) {
        return Err(PushError::InvalidEndpoint(
            "not an embedded auto-register endpoint".to_string(),
        ));
    }
    crate::PushEndpoint::validate_unifiedpush_url(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_secret_and_endpoint_shape() {
        let secret = new_embedded_topic_secret();
        assert_eq!(secret.len(), 64);
        assert!(secret.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(secret, new_embedded_topic_secret());
        let endpoint = embedded_endpoint(&secret).unwrap();
        assert!(endpoint.starts_with("https://ntfy.sh/aether-"));
        assert!(is_embedded_endpoint(&endpoint));
        assert!(validate_embedded_endpoint(&endpoint).is_ok());
        // The published form fits the DHT user-data budget.
        let published = crate::PushEndpoint::UnifiedPush {
            url: endpoint.into(),
        };
        assert!(published.to_user_data_string().is_some());
        assert_eq!(embedded_endpoint("short"), None);
        assert_eq!(embedded_endpoint(&"z".repeat(64)), None);
    }

    #[test]
    fn only_the_embedded_shape_is_subscribable() {
        let secret = "a".repeat(64);
        assert!(is_embedded_endpoint(&format!(
            "https://ntfy.sh/aether-{secret}"
        )));
        assert!(is_embedded_endpoint(&format!(
            "http://127.0.0.1:8080/aether-{secret}"
        )));
        // Other hosts, cleartext, wrong prefix, extra path,
        // userinfo: all refused.
        for bad in [
            format!("https://evil.example/aether-{secret}"),
            format!("http://ntfy.sh/aether-{secret}"),
            format!("https://ntfy.sh/other-{secret}"),
            format!("https://ntfy.sh/aether-{secret}/extra"),
            format!("https://user@ntfy.sh/aether-{secret}"),
            "https://ntfy.sh/aether-short".to_string(),
            "not a url".to_string(),
        ] {
            assert!(!is_embedded_endpoint(&bad), "{bad}");
        }
    }

    #[test]
    fn stream_lines_parse_only_messages() {
        let ping = format!("aether-wake-v1:{}", "b".repeat(64));
        let line =
            format!(r#"{{"id":"msg1","time":1,"event":"message","topic":"t","message":"{ping}"}}"#);
        let event = parse_embedded_line(&line).unwrap();
        assert_eq!(event.id, "msg1");
        assert_eq!(event.message, ping);
        assert!(is_live_line(&line));
        for quiet in [
            r#"{"id":"x","event":"open","topic":"t"}"#,
            r#"{"id":"x","event":"keepalive","topic":"t"}"#,
            r#"{"event":"message","message":"no id"}"#,
            "garbage",
            "",
        ] {
            assert_eq!(parse_embedded_line(quiet), None, "{quiet}");
        }
        assert!(is_live_line(r#"{"event":"keepalive"}"#));
        assert!(!is_live_line("garbage"));
    }

    #[test]
    fn reconnect_backoff_is_capped() {
        assert_eq!(embedded_reconnect_backoff_secs(0), 5);
        assert_eq!(embedded_reconnect_backoff_secs(3), 60);
        assert_eq!(embedded_reconnect_backoff_secs(99), 300);
    }

    /// End to end against a local stand-in ntfy stream: the
    /// subscription GETs `<endpoint>/json?since=10m`, delivers
    /// only message bodies to the callback, and stops when
    /// `should_continue` flips false.
    #[tokio::test]
    async fn subscription_delivers_pings_and_stops() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ping = format!("aether-call-wake-v1:{}", "c".repeat(64));
        let body = format!(
            "{{\"id\":\"1\",\"event\":\"open\",\"topic\":\"t\"}}\n\
             {{\"id\":\"2\",\"event\":\"keepalive\",\"topic\":\"t\"}}\n\
             {{\"id\":\"3\",\"event\":\"message\",\"topic\":\"t\",\"message\":\"{ping}\"}}\n"
        );
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            request
        });
        let endpoint = format!("http://{addr}/aether-{}", "d".repeat(64));
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stop_in_callback = stop.clone();
        let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let received_in_callback = received.clone();
        run_embedded_subscription(
            &reqwest::Client::new(),
            &endpoint,
            || !stop.load(Ordering::SeqCst),
            move |bytes| {
                received_in_callback
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(bytes).into_owned());
                stop_in_callback.store(true, Ordering::SeqCst);
            },
        )
        .await;
        let request = server.await.unwrap();
        assert!(
            request.starts_with(&format!(
                "GET /aether-{}/json?since=10m HTTP/1.1\r\n",
                "d".repeat(64)
            )),
            "{request}"
        );
        assert_eq!(received.lock().unwrap().as_slice(), [ping]);
    }

    #[tokio::test]
    async fn subscription_refuses_a_foreign_endpoint() {
        // Must return at once, never connect anywhere.
        run_embedded_subscription(
            &reqwest::Client::new(),
            "https://evil.example/aether-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            || true,
            |_| panic!("no ping may arrive from a refused endpoint"),
        )
        .await;
    }
}
