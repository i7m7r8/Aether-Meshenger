//! Nostr WSS relay transport: the store-and-forward network
//! that replaced the public BitTorrent mainline DHT
//! (owner directive 2026-12-26).
//!
//! Design, honestly stated:
//! - Relays are public federated servers run by independent
//!   operators, not an Aether server. A relay sees the
//!   connecting IP, timing, event kind, hashed topic tag and
//!   size; it never sees plaintext (every payload this crate
//!   publishes is sealed or inner-signed by callers) and it
//!   cannot forge a record (inner Ed25519 envelope verified
//!   on read, see `rendezvous`).
//! - Events are regular (stored) kind 1078-1081 with a
//!   hashed `t` topic tag and a NIP-40 `expiration` tag.
//!   Regular kinds keep every version, so client-side
//!   highest-`seq` selection keeps the exact semantics the
//!   BEP 44 slot had; addressable/replaceable kinds were
//!   rejected because relay replacement keys on
//!   `created_at` seconds and a squatter who can derive a
//!   public slot could evict the genuine record.
//! - Author keys are per-slot secp256k1 keys derived with
//!   BLAKE3 `derive_key` from the slot seed + topic, never
//!   the seed itself (no cross-protocol key reuse, no
//!   identity-key leak). Lookup cannot derive the author,
//!   so queries filter by hashed topic only and authority
//!   is the inner envelope signature.
//! - Publish quorum: an event is sent to every configured
//!   relay; the OK count is the receipt (`stored_at`).
//!   Lookup absence is only claimed after EOSE from a
//!   quorum of relays; fewer answers means unknown, never
//!   absent — the same distinction the DHT path made.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use futures::{SinkExt as _, StreamExt as _};
// NIP-01 signatures are BIP-340 over the 32-byte event id
// itself: sign/verify the id as a prehash. The plain
// `Signer`/`Verifier` impls in k256 0.14 SHA-256 the input
// first, so they produced events every relay rejected with
// "invalid: bad signature" while our own read-back passed.
use k256::schnorr::signature::hazmat::{PrehashSigner as _, PrehashVerifier as _};
use sha2::{Digest as _, Sha256};
use tokio::sync::{mpsc, oneshot};

/// Default public relays: diverse operators, free read/write.
/// Probed 2026-12-26 with a real kind-1078/1081 event
/// (8.3 KiB envelope, `t` tag, +8d expiration): every relay
/// below answered OK + EOSE and served the event back, except
/// damus (intermittent WS 503, then OK) and offchain (OK but
/// sometimes served 0 events). `nostr.oxtr.dev` was dropped:
/// OK false "blocked" in 4/4 probes. Users can replace the
/// whole list in Settings (empty = these defaults).
pub const DEFAULT_NOSTR_RELAYS: [&str; 8] = [
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://relay.snort.social",
    "wss://relay.nostr.net",
    "wss://nostr.mom",
    "wss://offchain.pub",
    "wss://nostr.sathoarder.com",
];

/// Event kind: mutable record (identity/deposit/mailbox chunk).
pub const KIND_RECORD: u64 = 1078;
/// Event kind: rendezvous announce (candidate addresses).
pub const KIND_ANNOUNCE: u64 = 1079;
/// Event kind: immutable record.
pub const KIND_IMMUTABLE: u64 = 1080;
/// Event kind: signed endpoint record (pkarr packet bytes).
pub const KIND_ENDPOINT: u64 = 1081;

/// Healthy publish threshold: OKs from at least this many
/// relays. 4 of 8, not 5: probed 2026-12-26, a realistic
/// run loses 1-2 relays (503, blocked, slow), so 5 left a
/// margin of one and publish "never healthy" on device.
/// Invariant with `quorum`: healthy + quorum > relay count,
/// so a healthy publish and a quorum query always overlap
/// on at least one relay.
pub const HEALTHY_RELAY_OKS: u32 = 4;

/// Total publish budget across connect + OK wait. Attempts
/// run in parallel and publish returns as soon as the
/// healthy threshold is met, so this only bounds the tail
/// when relays hang (previously connect 8 s + OK 8 s
/// sequential per relay, and `join_all` waited for the
/// slowest of 8 even after enough OKs had arrived).
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(10);
/// Extra wait for pending relays after an empty EOSE
/// quorum before absence is claimed (degraded copies).
const ABSENCE_GRACE: Duration = Duration::from_secs(2);
/// Extra wait for sibling copies after at least one relay
/// delivered events. A record stored on only a few relays
/// (see the publish receipt's `stored_at`) must not wait
/// out the whole lookup budget for EOSE quorum from relays
/// that will never answer: the found copy is verified by
/// the caller's inner envelope signature anyway, and a
/// short grace still lets newer copies from faster relays
/// join the highest-seq selection.
const EVENT_GRACE: Duration = Duration::from_millis(1_200);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// Writer ping cadence; reader treats 3 missed pongs
/// (`READ_IDLE_TIMEOUT`) as a dead/half-open connection.
/// Without this a NAT-dropped socket stayed "connected"
/// forever and every publish/query burned its full timeout
/// into the void instead of reconnecting.
const PING_INTERVAL: Duration = Duration::from_secs(25);
const READ_IDLE_TIMEOUT: Duration = Duration::from_secs(75);
const MAX_EVENT_CONTENT_BYTES: usize = 64 * 1024;

static CRYPTO_PROVIDER: Once = Once::new();

fn install_crypto_provider() {
    CRYPTO_PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Unix seconds now (0 before epoch, never panics).
#[must_use]
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Lowercase hex encoding.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// Hex decoding; `None` on any malformed input.
#[must_use]
pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = char::from(pair[0]).to_digit(16)?;
        let lo = char::from(pair[1]).to_digit(16)?;
        out.push(u8::try_from((hi << 4) | lo).ok()?);
    }
    Some(out)
}

/// Hashed topic tag for a domain + key material. The relay
/// sees only this hash; anyone who can derive the slot can
/// compute it (same dictionary exposure as a BEP 44 target).
#[must_use]
pub fn topic_tag(domain: &str, parts: &[&[u8]]) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("aether nostr topic v1");
    hasher.update(domain.as_bytes());
    for part in parts {
        hasher.update(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(part);
    }
    hex_encode(hasher.finalize().as_bytes())
}

/// Derive the per-slot Nostr author signing key from a slot
/// seed. The seed itself is never used as a secp256k1 key.
fn author_key(seed: &[u8; 32], topic: &str) -> k256::schnorr::SigningKey {
    for counter in 0u8..=255 {
        let mut material = Vec::with_capacity(32 + topic.len() + 1);
        material.extend_from_slice(seed);
        material.extend_from_slice(topic.as_bytes());
        material.push(counter);
        let derived = blake3::derive_key("aether nostr author v1", &material);
        if let Ok(key) = k256::schnorr::SigningKey::from_bytes(&derived.into()) {
            return key;
        }
    }
    // Unreachable in practice (255 invalid scalars in a row);
    // fall back to a fixed valid key rather than panic.
    k256::schnorr::SigningKey::from_bytes(&[1u8; 32].into())
        .expect("scalar 1 is a valid secp256k1 key")
}

/// One signed Nostr event ready to publish.
#[derive(Clone, Debug)]
pub struct SignedEvent {
    /// Event id (hex SHA-256 of the NIP-01 serialization).
    pub id: String,
    /// Full event JSON value.
    pub json: serde_json::Value,
}

/// Build and sign an event. `content` is base64 of the
/// opaque envelope bytes; tags are the hashed topic and
/// the NIP-40 expiration only.
///
/// # Panics
///
/// Only if BIP-340 prehash signing fails for every aux
/// value, which is cryptographically unreachable.
#[must_use]
pub fn build_event(
    author_seed: &[u8; 32],
    kind: u64,
    topic: &str,
    envelope: &[u8],
    expires_secs: u64,
) -> SignedEvent {
    let key = author_key(author_seed, topic);
    let pubkey = hex_encode(&key.verifying_key().to_bytes());
    let created_at = now_secs();
    let tags = serde_json::json!([["t", topic], ["expiration", expires_secs.to_string()]]);
    let content = base64::engine::general_purpose::STANDARD.encode(envelope);
    let serialized = serde_json::json!([0, pubkey, created_at, kind, tags, content]);
    let id_bytes = Sha256::digest(serialized.to_string().as_bytes());
    let id = hex_encode(&id_bytes);
    let signature = key
        .sign_prehash(&id_bytes)
        .expect("BIP-340 prehash signing cannot fail for a valid key");
    let json = serde_json::json!({
        "id": id,
        "pubkey": pubkey,
        "created_at": created_at,
        "kind": kind,
        "tags": tags,
        "content": content,
        "sig": hex_encode(&signature.to_bytes()),
    });
    SignedEvent { id, json }
}

/// Verify an event received from a relay: id hash, Schnorr
/// signature, kind/topic/expiry shape. Returns the decoded
/// envelope bytes. Authority still comes from the inner
/// envelope checks in the caller.
#[must_use]
pub fn verify_event(event: &serde_json::Value, kind: u64, topic: &str) -> Option<Vec<u8>> {
    let id = event.get("id")?.as_str()?;
    let pubkey = event.get("pubkey")?.as_str()?;
    let created_at = event.get("created_at")?.as_u64()?;
    if event.get("kind")?.as_u64()? != kind {
        return None;
    }
    let tags = event.get("tags")?;
    let content = event.get("content")?.as_str()?;
    if content.len() > MAX_EVENT_CONTENT_BYTES {
        return None;
    }
    let tag_list = tags.as_array()?;
    let mut topic_ok = false;
    let mut expired = false;
    for tag in tag_list {
        let parts = tag.as_array()?;
        if parts.len() >= 2 && parts[0].as_str() == Some("t") {
            topic_ok |= parts[1].as_str() == Some(topic);
        }
        if parts.len() >= 2
            && parts[0].as_str() == Some("expiration")
            && let Some(exp) = parts[1].as_str().and_then(|s| s.parse::<u64>().ok())
        {
            expired = exp <= now_secs();
        }
    }
    if !topic_ok || expired {
        return None;
    }
    let serialized = serde_json::json!([0, pubkey, created_at, kind, tags, content]);
    let id_bytes = Sha256::digest(serialized.to_string().as_bytes());
    if hex_encode(&id_bytes) != id {
        return None;
    }
    let pubkey_bytes: [u8; 32] = hex_decode(pubkey)?.try_into().ok()?;
    let sig_bytes: [u8; 64] = hex_decode(event.get("sig")?.as_str()?)?.try_into().ok()?;
    let verifying = k256::schnorr::VerifyingKey::from_bytes(&pubkey_bytes.into()).ok()?;
    let signature = k256::schnorr::Signature::from_bytes(&sig_bytes).ok()?;
    verifying.verify_prehash(&id_bytes, &signature).ok()?;
    base64::engine::general_purpose::STANDARD
        .decode(content)
        .ok()
}

/// Validate a user-configured relay URL: `wss://` with a
/// host, no credentials. `ws://` only for loopback (tests /
/// a relay on the same device).
#[must_use]
pub fn is_valid_relay_url(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    if parsed.username() != "" || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    match parsed.scheme() {
        "wss" => !host.is_empty(),
        "ws" => matches!(host, "127.0.0.1" | "localhost" | "::1"),
        _ => false,
    }
}

/// Sanitize a relay list: valid URLs only, deduplicated,
/// capped. Empty input yields the defaults; a non-empty
/// list with no valid entry yields empty (never a silent
/// fallback to public relays the user tried to replace).
#[must_use]
pub fn sanitize_relays(list: &[String]) -> Vec<String> {
    if list.is_empty() {
        return DEFAULT_NOSTR_RELAYS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
    }
    let mut out: Vec<String> = Vec::new();
    for entry in list {
        let trimmed = entry.trim().trim_end_matches('/');
        if is_valid_relay_url(trimmed) && !out.iter().any(|r| r == trimmed) {
            out.push(trimmed.to_owned());
        }
        if out.len() >= 16 {
            break;
        }
    }
    out
}

/// Subscriptions registered by in-flight query attempts.
type PendingSubs = Arc<Mutex<Vec<(Arc<RelayConn>, String)>>>;

enum RelayMsg {
    Event(serde_json::Value),
    Eose,
    Closed,
}

#[derive(Default)]
struct RelayHealth {
    connected: AtomicBool,
    /// Generation of the current connection; a replaced
    /// conn's reader/writer must not clear `connected`
    /// for its successor when it finally exits.
    conn_gen: AtomicU64,
    ok_count: AtomicU64,
    eose_count: AtomicU64,
    failures: AtomicU64,
    last_success_secs: AtomicU64,
}

struct RelayConn {
    tx: mpsc::Sender<String>,
    subs: Arc<Mutex<HashMap<String, mpsc::Sender<RelayMsg>>>>,
    oks: Arc<Mutex<HashMap<String, Vec<oneshot::Sender<bool>>>>>,
    /// False once reader or writer exits; `conn` never
    /// hands out a conn whose tasks are gone.
    alive: Arc<AtomicBool>,
}

/// Health snapshot for one relay (constellation/status UI).
#[derive(Clone, Debug)]
pub struct RelayHealthSnapshot {
    /// Relay URL.
    pub url: String,
    /// Whether a live connection exists right now.
    pub connected: bool,
    /// Events this relay accepted (OK true).
    pub ok_count: u64,
    /// Queries this relay completed (EOSE).
    pub eose_count: u64,
    /// Connect/query failures.
    pub failures: u64,
    /// Last successful OK/EOSE, unix secs (0 = never).
    pub last_success_secs: u64,
}

/// Outcome of a topic query across the pool.
#[derive(Debug, Default)]
pub struct QueryOutcome {
    /// Verified-shape events with the relay that served
    /// each (for corroboration counting).
    pub events: Vec<(String, serde_json::Value)>,
    /// Relays that answered EOSE.
    pub eose_count: usize,
    /// Relays configured in the pool.
    pub relay_count: usize,
}

impl QueryOutcome {
    /// EOSE quorum reached: absence may be claimed.
    #[must_use]
    pub fn quorum_reached(&self) -> bool {
        self.relay_count > 0 && self.eose_count >= quorum(self.relay_count)
    }
}

/// EOSE quorum for claiming absence: strict majority.
/// 5 of 8 (was 6): with 1-2 relays realistically down or
/// slow, 6 made absence almost never claimable (device:
/// `inbox_poll` `timed_out`=22 vs `not_found`=2). Majority keeps
/// the overlap invariant with `HEALTHY_RELAY_OKS`.
#[must_use]
pub fn quorum(relay_count: usize) -> usize {
    relay_count / 2 + usize::from(relay_count > 0)
}

/// Pure query early-exit predicate: a quorum of EOSE answers
/// is in (absence claimable, or enough corroboration), or
/// events arrived and a quorum can no longer form (waiting
/// for the rest only burns the caller's budget). A found
/// record with quorum still reachable waits only the short
/// [`EVENT_GRACE`] for sibling copies, never the full budget.
fn query_should_finish(
    events: usize,
    eose_count: usize,
    still_pending: usize,
    needed: usize,
) -> bool {
    (events > 0 && eose_count >= needed)
        || (eose_count >= needed && still_pending == 0)
        || (events > 0 && eose_count + still_pending < needed)
}

/// Persistent multi-relay WSS pool with subscription
/// multiplexing. Connections are opened lazily and
/// re-opened on demand after a drop (the next publish or
/// query reconnects; poll cadences above this layer are
/// the retry loop, with their own backoff).
pub struct NostrPool {
    relays: Vec<String>,
    conns: Arc<Mutex<HashMap<String, Arc<RelayConn>>>>,
    health: Arc<Mutex<HashMap<String, Arc<RelayHealth>>>>,
    /// Per-relay connect gates: concurrent publish/query/
    /// warm calls used to each open their own socket to the
    /// same relay and orphan all but the last.
    connect_gates: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    sub_counter: AtomicU64,
}

impl std::fmt::Debug for NostrPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NostrPool")
            .field("relays", &self.relays)
            .finish_non_exhaustive()
    }
}

impl NostrPool {
    /// Pool over `relays` (sanitized; empty = defaults).
    #[must_use]
    pub fn new(relays: &[String]) -> Self {
        install_crypto_provider();
        Self {
            relays: sanitize_relays(relays),
            conns: Arc::new(Mutex::new(HashMap::new())),
            health: Arc::new(Mutex::new(HashMap::new())),
            connect_gates: Arc::new(Mutex::new(HashMap::new())),
            sub_counter: AtomicU64::new(0),
        }
    }

    /// Configured relay URLs.
    #[must_use]
    pub fn relays(&self) -> &[String] {
        &self.relays
    }

    /// Whether any relay is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.relays.is_empty()
    }

    fn health_for(&self, url: &str) -> Arc<RelayHealth> {
        let mut map = self.health.lock().expect("health mutex");
        Arc::clone(map.entry(url.to_owned()).or_default())
    }

    /// Health snapshot for every configured relay.
    #[must_use]
    pub fn health(&self) -> Vec<RelayHealthSnapshot> {
        self.relays
            .iter()
            .map(|url| {
                let health = self.health_for(url);
                RelayHealthSnapshot {
                    url: url.clone(),
                    connected: health.connected.load(Ordering::Relaxed),
                    ok_count: health.ok_count.load(Ordering::Relaxed),
                    eose_count: health.eose_count.load(Ordering::Relaxed),
                    failures: health.failures.load(Ordering::Relaxed),
                    last_success_secs: health.last_success_secs.load(Ordering::Relaxed),
                }
            })
            .collect()
    }

    fn live_conn(&self, url: &str) -> Option<Arc<RelayConn>> {
        let conns = self.conns.lock().expect("conns mutex");
        conns
            .get(url)
            .filter(|conn| conn.alive.load(Ordering::Relaxed))
            .cloned()
    }

    /// Connect (or reuse) one relay, bounded by `deadline`:
    /// the caller's total budget includes connect time, so a
    /// 5 s query can no longer take 8 s connect + 5 s query.
    async fn conn(&self, url: &str, deadline: tokio::time::Instant) -> Option<Arc<RelayConn>> {
        if let Some(conn) = self.live_conn(url) {
            return Some(conn);
        }
        // Spawned single-flight connect: handshake runs in
        // its own task with a full CONNECT_TIMEOUT, never
        // inherited from (or cancelled by) a short-deadline
        // caller. Early-exit/deadline dropping a waiter
        // must not abort a slow relay's handshake round
        // after round (cold-connect starvation).
        let (tx, rx) = oneshot::channel();
        let pool = NostrPool {
            relays: self.relays.clone(),
            conns: Arc::clone(&self.conns),
            health: Arc::clone(&self.health),
            connect_gates: Arc::clone(&self.connect_gates),
            sub_counter: AtomicU64::new(0),
        };
        let url_owned = url.to_owned();
        tokio::spawn(async move {
            let _ = tx.send(pool.conn_inner(&url_owned).await);
        });
        tokio::time::timeout_at(deadline, rx).await.ok()?.ok()?
    }

    #[expect(clippy::too_many_lines)] // cohesive connect + reader/writer spawn
    async fn conn_inner(&self, url: &str) -> Option<Arc<RelayConn>> {
        if let Some(conn) = self.live_conn(url) {
            return Some(conn);
        }
        let gate = {
            let mut gates = self.connect_gates.lock().expect("connect gates mutex");
            Arc::clone(gates.entry(url.to_owned()).or_default())
        };
        let _guard = gate.lock().await;
        if let Some(conn) = self.live_conn(url) {
            return Some(conn);
        }
        let health = self.health_for(url);
        let uri: http::Uri = url.parse().ok()?;
        let builder = tokio_websockets::ClientBuilder::from_uri(uri);
        let connect = builder.connect();
        let budget = CONNECT_TIMEOUT;
        let Ok(Ok((ws, _response))) = tokio::time::timeout(budget, connect).await else {
            health.failures.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let (mut write, mut read) = ws.split();
        let (tx, mut rx) = mpsc::channel::<String>(256);
        let subs: Arc<Mutex<HashMap<String, mpsc::Sender<RelayMsg>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let oks: Arc<Mutex<HashMap<String, Vec<oneshot::Sender<bool>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let generation = health.conn_gen.fetch_add(1, Ordering::Relaxed) + 1;
        health.connected.store(true, Ordering::Relaxed);
        let conn = Arc::new(RelayConn {
            tx,
            subs: Arc::clone(&subs),
            oks: Arc::clone(&oks),
            alive: Arc::clone(&alive),
        });
        let writer_alive = Arc::clone(&alive);
        let writer_health = Arc::clone(&health);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    text = rx.recv() => {
                        let Some(text) = text else { break };
                        if !matches!(
                            tokio::time::timeout(
                                Duration::from_secs(5),
                                write.send(tokio_websockets::Message::text(text)),
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                    () = tokio::time::sleep(PING_INTERVAL) => {
                        if !writer_alive.load(Ordering::Relaxed)
                            || !matches!(
                                tokio::time::timeout(
                                    Duration::from_secs(5),
                                    write.send(tokio_websockets::Message::ping(Vec::new())),
                                )
                                .await,
                                Ok(Ok(()))
                            )
                        {
                            break;
                        }
                    }
                }
            }
            writer_alive.store(false, Ordering::Relaxed);
            if writer_health.conn_gen.load(Ordering::Relaxed) == generation {
                writer_health.connected.store(false, Ordering::Relaxed);
            }
            let _ = tokio::time::timeout(Duration::from_secs(5), write.close()).await;
        });
        let reader_health = Arc::clone(&health);
        tokio::spawn(async move {
            loop {
                // Any frame (incl. pong to our ping) resets
                // the idle clock; silence past the timeout
                // means half-open/dead, so drop and let the
                // next publish/query reconnect.
                let Ok(Some(frame)) = tokio::time::timeout(READ_IDLE_TIMEOUT, read.next()).await
                else {
                    break;
                };
                let Ok(message) = frame else { break };
                let Some(text) = message.as_text() else {
                    continue;
                };
                let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
                    continue;
                };
                let Some(parts) = value.as_array() else {
                    continue;
                };
                match parts.first().and_then(|v| v.as_str()) {
                    Some("EVENT") if parts.len() >= 3 => {
                        if let Some(sub) = parts[1].as_str() {
                            let sender = subs.lock().expect("subs mutex").get(sub).cloned();
                            if let Some(sender) = sender {
                                let _ = sender.try_send(RelayMsg::Event(parts[2].clone()));
                            }
                        }
                    }
                    Some("EOSE") if parts.len() >= 2 => {
                        reader_health.eose_count.fetch_add(1, Ordering::Relaxed);
                        reader_health
                            .last_success_secs
                            .store(now_secs(), Ordering::Relaxed);
                        if let Some(sub) = parts[1].as_str() {
                            let sender = subs.lock().expect("subs mutex").get(sub).cloned();
                            if let Some(sender) = sender {
                                let _ = sender.try_send(RelayMsg::Eose);
                            }
                        }
                    }
                    Some("CLOSED") if parts.len() >= 2 => {
                        if let Some(sub) = parts[1].as_str() {
                            let sender = subs.lock().expect("subs mutex").get(sub).cloned();
                            if let Some(sender) = sender {
                                let _ = sender.try_send(RelayMsg::Closed);
                            }
                        }
                    }
                    Some("OK") if parts.len() >= 3 => {
                        if let Some(id) = parts[1].as_str() {
                            let accepted = parts[2].as_bool().unwrap_or(false);
                            if accepted {
                                reader_health.ok_count.fetch_add(1, Ordering::Relaxed);
                                reader_health
                                    .last_success_secs
                                    .store(now_secs(), Ordering::Relaxed);
                            }
                            let waiters = oks.lock().expect("oks mutex").remove(id);
                            if let Some(waiters) = waiters {
                                for waiter in waiters {
                                    let _ = waiter.send(accepted);
                                }
                            }
                        }
                    }
                    // AUTH challenges and NOTICEs need no
                    // reply: probed relays accept our kinds
                    // unauthenticated.
                    _ => {}
                }
            }
            alive.store(false, Ordering::Relaxed);
            if reader_health.conn_gen.load(Ordering::Relaxed) == generation {
                reader_health.connected.store(false, Ordering::Relaxed);
                reader_health.failures.fetch_add(1, Ordering::Relaxed);
            }
            // Dropping waiters/subscribers wakes pending
            // publish/query attempts immediately instead of
            // leaving them to their timeouts.
            subs.lock().expect("subs mutex").clear();
            oks.lock().expect("oks mutex").clear();
        });
        self.conns
            .lock()
            .expect("conns mutex")
            .insert(url.to_owned(), Arc::clone(&conn));
        Some(conn)
    }

    /// Publish one event to every relay; returns the OK
    /// count (the receipt). 0 = stored nowhere, retry.
    /// Returns early once `HEALTHY_RELAY_OKS` relays accept
    /// (or healthy is unreachable but something stored);
    /// the total budget is `PUBLISH_TIMEOUT` including
    /// connect, never connect + OK sequential tails.
    ///
    /// # Panics
    ///
    /// Panics if an internal pool mutex is poisoned.
    pub async fn publish(&self, event: &SignedEvent) -> u32 {
        use futures::stream::FuturesUnordered;
        let frame = serde_json::json!(["EVENT", event.json]).to_string();
        let deadline = tokio::time::Instant::now() + PUBLISH_TIMEOUT;
        // Waiters registered by in-flight attempts, so an
        // early return can drop the pending ones instead of
        // leaking an entry per abandoned publish.
        let pending: Arc<Mutex<Vec<Arc<RelayConn>>>> = Arc::new(Mutex::new(Vec::new()));
        let mut attempts: FuturesUnordered<_> = self
            .relays
            .iter()
            .map(|url| {
                let frame = frame.clone();
                let id = event.id.clone();
                let pending = Arc::clone(&pending);
                async move {
                    let conn = self.conn(url, deadline).await?;
                    let (waiter_tx, waiter_rx) = oneshot::channel();
                    // Duplicate publish of same event id
                    // must not overwrite another attempt's
                    // waiter (its OK would be lost).
                    conn.oks
                        .lock()
                        .expect("oks mutex")
                        .entry(id.clone())
                        .or_default()
                        .push(waiter_tx);
                    pending
                        .lock()
                        .expect("pending mutex")
                        .push(Arc::clone(&conn));
                    if !matches!(
                        tokio::time::timeout_at(deadline, conn.tx.send(frame)).await,
                        Ok(Ok(()))
                    ) {
                        if let Some(waiters) = conn.oks.lock().expect("oks mutex").get_mut(&id) {
                            waiters.retain(|w| !w.is_closed());
                        }
                        return None;
                    }
                    if tokio::time::timeout_at(deadline, waiter_rx).await == Ok(Ok(true)) {
                        Some(())
                    } else {
                        if let Some(waiters) = conn.oks.lock().expect("oks mutex").get_mut(&id) {
                            waiters.retain(|w| !w.is_closed());
                        }
                        None
                    }
                }
            })
            .collect();
        let target = usize::try_from(HEALTHY_RELAY_OKS)
            .unwrap_or(usize::MAX)
            .min(self.relays.len());
        let mut ok_count = 0usize;
        let mut resolved = 0usize;
        while let Ok(Some(result)) = tokio::time::timeout_at(deadline, attempts.next()).await {
            resolved += 1;
            if result.is_some() {
                ok_count += 1;
            }
            let still_pending = self.relays.len() - resolved;
            if ok_count >= target || (ok_count > 0 && ok_count + still_pending < target) {
                break;
            }
        }
        drop(attempts);
        for conn in pending.lock().expect("pending mutex").drain(..) {
            // Only own (closed) waiters: a concurrent
            // duplicate publish's waiter must survive.
            if let Some(waiters) = conn.oks.lock().expect("oks mutex").get_mut(&event.id) {
                waiters.retain(|w| !w.is_closed());
            }
        }
        u32::try_from(ok_count).unwrap_or(u32::MAX)
    }

    /// Query one kind+topic across every relay. `timeout`
    /// is the total budget including connect. Returns early
    /// once an EOSE quorum answered (absence claimable,
    /// corroboration sufficient) instead of waiting for the
    /// slowest relay; a found event with quorum unreachable
    /// also returns early.
    ///
    /// # Panics
    ///
    /// Panics if an internal pool mutex is poisoned.
    #[expect(clippy::too_many_lines)] // one cohesive relay fan-out with absence grace
    pub async fn query(
        &self,
        kind: u64,
        topic: &str,
        since_secs: u64,
        limit: usize,
        timeout: Duration,
    ) -> QueryOutcome {
        use futures::stream::FuturesUnordered;
        let deadline = tokio::time::Instant::now() + timeout;
        // Subscriptions registered by in-flight attempts,
        // for cleanup on early return (previously a caller
        // timeout dropped the query and leaked the sub on
        // the relay until disconnect).
        let pending: PendingSubs = Arc::new(Mutex::new(Vec::new()));
        let mut attempts: FuturesUnordered<_> = self
            .relays
            .iter()
            .map(|url| {
                let pending = Arc::clone(&pending);
                async move {
                    let conn = self.conn(url, deadline).await?;
                    let sub = format!("a{}", self.sub_counter.fetch_add(1, Ordering::Relaxed));
                    let (msg_tx, mut msg_rx) = mpsc::channel::<RelayMsg>(512);
                    conn.subs
                        .lock()
                        .expect("subs mutex")
                        .insert(sub.clone(), msg_tx);
                    pending
                        .lock()
                        .expect("pending mutex")
                        .push((Arc::clone(&conn), sub.clone()));
                    let filter = serde_json::json!({
                        "kinds": [kind],
                        "#t": [topic],
                        "since": since_secs,
                        "until": now_secs() + 300,
                        "limit": limit,
                    });
                    let req = serde_json::json!(["REQ", sub, filter]).to_string();
                    if !matches!(
                        tokio::time::timeout_at(deadline, conn.tx.send(req)).await,
                        Ok(Ok(()))
                    ) {
                        conn.subs.lock().expect("subs mutex").remove(&sub);
                        return None;
                    }
                    let mut events = Vec::new();
                    let mut eose = false;
                    loop {
                        match tokio::time::timeout_at(deadline, msg_rx.recv()).await {
                            Ok(Some(RelayMsg::Event(event))) => {
                                if events.len() < limit {
                                    events.push((url.clone(), event));
                                }
                            }
                            Ok(Some(RelayMsg::Eose)) => {
                                eose = true;
                                break;
                            }
                            Ok(Some(RelayMsg::Closed) | None) | Err(_) => break,
                        }
                    }
                    let close = serde_json::json!(["CLOSE", sub]).to_string();
                    let _ = conn.tx.try_send(close);
                    conn.subs.lock().expect("subs mutex").remove(&sub);
                    Some((events, eose))
                }
            })
            .collect();
        let mut outcome = QueryOutcome {
            relay_count: self.relays.len(),
            ..QueryOutcome::default()
        };
        let needed = quorum(self.relays.len());
        let mut resolved = 0usize;
        // Degraded-copy grace: a record stored on fewer
        // relays than `HEALTHY_RELAY_OKS` (weak publish)
        // can sit only on relays that answer EOSE last.
        // Breaking the instant an empty EOSE quorum lands
        // claims absence while the copy is still in
        // flight from a pending relay (device
        // `identity_not_found` with a degraded identity
        // publish). Once quorum is reached with no events,
        // give pending relays a short grace inside the
        // caller's deadline before claiming absence.
        let mut absence_grace_deadline: Option<tokio::time::Instant> = None;
        // Found-event grace: once any relay delivered events, wait
        // at most EVENT_GRACE for sibling copies instead of the
        // full budget for an EOSE quorum that hanging relays may
        // never give. A degraded publish (stored on one relay)
        // otherwise timed out on every lookup even though the
        // record was in hand, so deposits, identity records and
        // address announces never reached the other device.
        let mut events_grace_deadline: Option<tokio::time::Instant> = None;
        loop {
            let mut wait_until = deadline;
            if let Some(grace) = absence_grace_deadline {
                wait_until = wait_until.min(grace);
            }
            if let Some(grace) = events_grace_deadline {
                wait_until = wait_until.min(grace);
            }
            let Ok(Some(result)) = tokio::time::timeout_at(wait_until, attempts.next()).await
            else {
                break;
            };
            resolved += 1;
            if let Some((events, eose)) = result {
                outcome.events.extend(events);
                if eose {
                    outcome.eose_count += 1;
                }
            }
            let still_pending = self.relays.len() - resolved;
            if !outcome.events.is_empty() && events_grace_deadline.is_none() {
                events_grace_deadline = Some(tokio::time::Instant::now() + EVENT_GRACE);
            }
            if query_should_finish(
                outcome.events.len(),
                outcome.eose_count,
                still_pending,
                needed,
            ) {
                break;
            }
            if outcome.eose_count >= needed && absence_grace_deadline.is_none() {
                absence_grace_deadline = Some(tokio::time::Instant::now() + ABSENCE_GRACE);
            }
        }
        drop(attempts);
        for (conn, sub) in pending.lock().expect("pending mutex").drain(..) {
            if conn.subs.lock().expect("subs mutex").remove(&sub).is_some() {
                let close = serde_json::json!(["CLOSE", sub]).to_string();
                let _ = conn.tx.try_send(close);
            }
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_round_trip_verifies_and_tamper_fails() {
        let seed = [7u8; 32];
        let topic = topic_tag("record", &[b"pubkey", b"salt"]);
        let event = build_event(
            &seed,
            KIND_RECORD,
            &topic,
            b"envelope-bytes",
            now_secs() + 3600,
        );
        let decoded = verify_event(&event.json, KIND_RECORD, &topic).expect("valid event");
        assert_eq!(decoded, b"envelope-bytes");
        assert!(verify_event(&event.json, KIND_ANNOUNCE, &topic).is_none());
        let mut tampered = event.json.clone();
        tampered["content"] = serde_json::json!("AAAA");
        assert!(verify_event(&tampered, KIND_RECORD, &topic).is_none());
    }

    #[test]
    fn signature_is_bip340_prehash_over_event_id() {
        // BIP-340 official test vector 0: the signature is
        // over the 32-byte message itself (here the event id
        // role), never over a second hash of it.
        let pubkey: [u8; 32] =
            hex_decode("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
                .expect("vector pubkey hex")
                .try_into()
                .expect("vector pubkey length");
        let sig: [u8; 64] = hex_decode(
            "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215\
             25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
        )
        .expect("vector sig hex")
        .try_into()
        .expect("vector sig length");
        let verifying =
            k256::schnorr::VerifyingKey::from_bytes((&pubkey).into()).expect("vector pubkey");
        let signature = k256::schnorr::Signature::from_bytes(&sig).expect("vector sig");
        assert!(verifying.verify_prehash(&[0u8; 32], &signature).is_ok());
    }

    #[test]
    fn expired_event_rejected() {
        let topic = topic_tag("record", &[b"x"]);
        let event = build_event(
            &[1u8; 32],
            KIND_RECORD,
            &topic,
            b"v",
            now_secs().saturating_sub(10),
        );
        assert!(verify_event(&event.json, KIND_RECORD, &topic).is_none());
    }

    #[test]
    fn author_derivation_is_per_slot_and_not_the_seed() {
        let seed = [9u8; 32];
        let a = author_key(&seed, "topic-a").verifying_key().to_bytes();
        let b = author_key(&seed, "topic-b").verifying_key().to_bytes();
        assert_ne!(a, b);
        assert_ne!(a.as_slice(), seed.as_slice());
    }

    #[test]
    fn relay_sanitization_rules() {
        assert_eq!(sanitize_relays(&[]).len(), DEFAULT_NOSTR_RELAYS.len());
        assert_eq!(
            sanitize_relays(&["https://example.com".into()]),
            Vec::<String>::new()
        );
        assert_eq!(
            sanitize_relays(&[
                "wss://relay.example.com/".into(),
                "wss://relay.example.com".into()
            ]),
            vec!["wss://relay.example.com".to_owned()]
        );
        assert!(is_valid_relay_url("ws://127.0.0.1:7777"));
        assert!(!is_valid_relay_url("ws://relay.example.com"));
        assert!(!is_valid_relay_url("wss://user:pass@relay.example.com"));
    }

    #[test]
    fn query_stops_waiting_for_found_events() {
        // Found record on one degraded relay, quorum still
        // reachable: the grace deadline (not the full budget)
        // ends the wait.
        assert!(!query_should_finish(1, 1, 7, 5));
        // Found record, quorum impossible: stop at once.
        assert!(query_should_finish(1, 0, 3, 5));
        // Found record, quorum answered: stop at once.
        assert!(query_should_finish(1, 5, 3, 5));
        // Absence: only after quorum and every relay resolved.
        assert!(!query_should_finish(0, 5, 3, 5));
        assert!(query_should_finish(0, 5, 0, 5));
    }

    #[test]
    fn quorum_math() {
        assert_eq!(quorum(8), 5);
        assert_eq!(quorum(3), 2);
        assert_eq!(quorum(2), 2);
        assert_eq!(quorum(1), 1);
        assert_eq!(quorum(0), 0);
        // Healthy publish + quorum query always overlap.
        assert!(
            usize::try_from(HEALTHY_RELAY_OKS).unwrap_or(0) + quorum(DEFAULT_NOSTR_RELAYS.len())
                > DEFAULT_NOSTR_RELAYS.len()
        );
    }
}
