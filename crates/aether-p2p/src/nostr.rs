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
use k256::schnorr::signature::{Signer as _, Verifier as _};
use sha2::{Digest as _, Sha256};
use tokio::sync::{mpsc, oneshot};

/// Default public relays: diverse operators, free read/write,
/// checked Oct/Nov 2026 relay lists. Users can replace the
/// whole list in Settings (empty = these defaults).
pub const DEFAULT_NOSTR_RELAYS: [&str; 8] = [
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://relay.snort.social",
    "wss://relay.nostr.net",
    "wss://nostr.mom",
    "wss://offchain.pub",
    "wss://nostr.oxtr.dev",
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
/// relays (same number the DHT path used for storing nodes,
/// so caller degraded/healthy logic is unchanged).
pub const HEALTHY_RELAY_OKS: u32 = 5;

const PUBLISH_TIMEOUT: Duration = Duration::from_secs(8);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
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
    let signature = key.sign(&id_bytes);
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
        if parts.len() >= 2 && parts[0].as_str() == Some("expiration") {
            if let Some(exp) = parts[1].as_str().and_then(|s| s.parse::<u64>().ok()) {
                expired = exp <= now_secs();
            }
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
    let signature = k256::schnorr::Signature::from_bytes(&sig_bytes.into()).ok()?;
    verifying.verify(&id_bytes, &signature).ok()?;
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

enum RelayMsg {
    Event(serde_json::Value),
    Eose,
    Closed,
}

#[derive(Default)]
struct RelayHealth {
    connected: AtomicBool,
    ok_count: AtomicU64,
    eose_count: AtomicU64,
    failures: AtomicU64,
    last_success_secs: AtomicU64,
}

struct RelayConn {
    tx: mpsc::Sender<String>,
    subs: Arc<Mutex<HashMap<String, mpsc::Sender<RelayMsg>>>>,
    oks: Arc<Mutex<HashMap<String, oneshot::Sender<bool>>>>,
    health: Arc<RelayHealth>,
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

/// EOSE quorum for claiming absence.
#[must_use]
pub fn quorum(relay_count: usize) -> usize {
    relay_count.min(3.max((relay_count * 2).div_ceil(3)))
}

/// Persistent multi-relay WSS pool with subscription
/// multiplexing. Connections are opened lazily and
/// re-opened on demand after a drop (the next publish or
/// query reconnects; poll cadences above this layer are
/// the retry loop, with their own backoff).
pub struct NostrPool {
    relays: Vec<String>,
    conns: Mutex<HashMap<String, Arc<RelayConn>>>,
    health: Mutex<HashMap<String, Arc<RelayHealth>>>,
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
            conns: Mutex::new(HashMap::new()),
            health: Mutex::new(HashMap::new()),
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

    async fn conn(&self, url: &str) -> Option<Arc<RelayConn>> {
        {
            let conns = self.conns.lock().expect("conns mutex");
            if let Some(conn) = conns.get(url)
                && conn.health.connected.load(Ordering::Relaxed)
            {
                return Some(Arc::clone(conn));
            }
        }
        let health = self.health_for(url);
        let uri: http::Uri = url.parse().ok()?;
        let builder = tokio_websockets::ClientBuilder::from_uri(uri);
        let connect = builder.connect();
        let (ws, _response) = match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
            Ok(Ok(pair)) => pair,
            _ => {
                health.failures.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        let (mut write, mut read) = ws.split();
        let (tx, mut rx) = mpsc::channel::<String>(256);
        let subs: Arc<Mutex<HashMap<String, mpsc::Sender<RelayMsg>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let oks: Arc<Mutex<HashMap<String, oneshot::Sender<bool>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        health.connected.store(true, Ordering::Relaxed);
        let conn = Arc::new(RelayConn {
            tx,
            subs: Arc::clone(&subs),
            oks: Arc::clone(&oks),
            health: Arc::clone(&health),
        });
        tokio::spawn(async move {
            while let Some(text) = rx.recv().await {
                if write
                    .send(tokio_websockets::Message::text(text))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _ = write.close().await;
        });
        let reader_health = Arc::clone(&health);
        tokio::spawn(async move {
            while let Some(frame) = read.next().await {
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
                                let _ = sender.send(RelayMsg::Event(parts[2].clone())).await;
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
                                let _ = sender.send(RelayMsg::Eose).await;
                            }
                        }
                    }
                    Some("CLOSED") if parts.len() >= 2 => {
                        if let Some(sub) = parts[1].as_str() {
                            let sender = subs.lock().expect("subs mutex").get(sub).cloned();
                            if let Some(sender) = sender {
                                let _ = sender.send(RelayMsg::Closed).await;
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
                            let waiter = oks.lock().expect("oks mutex").remove(id);
                            if let Some(waiter) = waiter {
                                let _ = waiter.send(accepted);
                            }
                        }
                    }
                    _ => {}
                }
            }
            reader_health.connected.store(false, Ordering::Relaxed);
            reader_health.failures.fetch_add(1, Ordering::Relaxed);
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
    pub async fn publish(&self, event: &SignedEvent) -> u32 {
        let frame = serde_json::json!(["EVENT", event.json]).to_string();
        let attempts = self.relays.iter().map(|url| {
            let frame = frame.clone();
            let id = event.id.clone();
            async move {
                let conn = self.conn(url).await?;
                let (waiter_tx, waiter_rx) = oneshot::channel();
                conn.oks
                    .lock()
                    .expect("oks mutex")
                    .insert(id.clone(), waiter_tx);
                if conn.tx.send(frame).await.is_err() {
                    conn.oks.lock().expect("oks mutex").remove(&id);
                    return None;
                }
                match tokio::time::timeout(PUBLISH_TIMEOUT, waiter_rx).await {
                    Ok(Ok(true)) => Some(()),
                    _ => {
                        conn.oks.lock().expect("oks mutex").remove(&id);
                        None
                    }
                }
            }
        });
        let results = futures::future::join_all(attempts).await;
        u32::try_from(results.iter().filter(|r| r.is_some()).count()).unwrap_or(u32::MAX)
    }

    /// Query one kind+topic across every relay until EOSE
    /// or `timeout` per relay.
    pub async fn query(
        &self,
        kind: u64,
        topic: &str,
        since_secs: u64,
        limit: usize,
        timeout: Duration,
    ) -> QueryOutcome {
        let attempts = self.relays.iter().map(|url| async move {
            let conn = self.conn(url).await?;
            let sub = format!("a{}", self.sub_counter.fetch_add(1, Ordering::Relaxed));
            let (msg_tx, mut msg_rx) = mpsc::channel::<RelayMsg>(512);
            conn.subs
                .lock()
                .expect("subs mutex")
                .insert(sub.clone(), msg_tx);
            let filter = serde_json::json!({
                "kinds": [kind],
                "#t": [topic],
                "since": since_secs,
                "until": now_secs() + 300,
                "limit": limit,
            });
            let req = serde_json::json!(["REQ", sub, filter]).to_string();
            if conn.tx.send(req).await.is_err() {
                conn.subs.lock().expect("subs mutex").remove(&sub);
                return None;
            }
            let mut events = Vec::new();
            let mut eose = false;
            let deadline = tokio::time::Instant::now() + timeout;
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
            let _ = conn.tx.send(close).await;
            conn.subs.lock().expect("subs mutex").remove(&sub);
            Some((events, eose))
        });
        let results = futures::future::join_all(attempts).await;
        let mut outcome = QueryOutcome {
            relay_count: self.relays.len(),
            ..QueryOutcome::default()
        };
        for result in results.into_iter().flatten() {
            outcome.events.extend(result.0);
            if result.1 {
                outcome.eose_count += 1;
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
        assert!(sanitize_relays(&["https://example.com".into()]).is_empty());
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
    fn quorum_math() {
        assert_eq!(quorum(8), 6);
        assert_eq!(quorum(3), 3);
        assert_eq!(quorum(1), 1);
        assert_eq!(quorum(0), 0);
    }
}
