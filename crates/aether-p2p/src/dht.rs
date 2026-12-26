//! Worldwide endpoint discovery over public Nostr WSS
//! relays (replaced pkarr-over-mainline-DHT, owner
//! directive 2026-12-26).
//!
//! The signed endpoint record (direct addresses, relay
//! URLs, push/relay user-data) is published as a Nostr
//! event under a hashed topic derived from the endpoint
//! id, signed inside the envelope by the endpoint key
//! itself. Relays see the topic hash, timing and size;
//! anyone who knows the endpoint id can fetch the record
//! (that is the point of discovery), and nobody can forge
//! one. Freshness is enforced from the authored timestamp
//! inside the signed envelope, so a replayed old record
//! is rejected, exactly as with the pkarr packet before.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::Signer as _;
use futures::StreamExt as _;
use iroh::{
    EndpointAddr, EndpointId, SecretKey,
    address_lookup::{
        AddrFilter, AddressLookup, EndpointData, Error as AddressLookupError,
        Item as AddressLookupItem,
    },
    endpoint_info::EndpointInfo,
};
use n0_future::boxed::BoxStream;
use tracing::{debug, warn};

use crate::dht_value_policy::DhtValueClass;
use crate::presence_gate::{PublishGate, PublishKind};

/// Default public Nostr relays (see `nostr` module).
pub const DHT_BOOTSTRAP_NODES: [&str; 8] = crate::nostr::DEFAULT_NOSTR_RELAYS;
/// Relays queried per lookup (all defaults).
pub const DHT_BOOTSTRAP_WINDOW: usize = 8;
/// Default lookup timeout.
pub const DEFAULT_DHT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(20);
/// Per-relay request timeout budget.
pub const DHT_REQUEST_TIMEOUT: Duration = Duration::from_millis(900);
/// Retained for API compatibility; WSS uses ephemeral ports.
pub const DHT_SOCKET_PORT: u16 = 42421;
/// Retained for API compatibility; WSS uses ephemeral ports.
pub const RENDEZVOUS_SOCKET_PORT: u16 = 42422;
/// Endpoint record TTL, seconds.
pub const DHT_RECORD_TTL_SECS: u32 = 3600;
/// Longest a resolved record is served from local cache.
pub const DHT_CACHE_MAX_TTL_SECS: u32 = 60;
const MAX_DHT_LOOKUP_TIMEOUT: Duration = Duration::from_mins(2);
const MAX_PUBLISHED_RELAYS: usize = 8;
const MAX_RECORD_CLOCK_SKEW_SECS: u64 = 300;
const REPUBLISH_DELAY: Duration = Duration::from_mins(15);
/// Longest republish interval the battery policy may select.
pub const MAX_REPUBLISH_DELAY: Duration = Duration::from_mins(30);
/// Shortest republish interval.
pub const MIN_REPUBLISH_DELAY: Duration = Duration::from_secs(60);
const MIN_HEALTHY_PUBLISH_NODES: u32 = crate::nostr::HEALTHY_RELAY_OKS;
const MAX_PENDING_OBSERVATION_AGE_MILLIS: u64 = (DHT_RECORD_TTL_SECS as u64) * 1000;
const PUBLISH_DEBOUNCE_DELAY: Duration = Duration::from_millis(50);

/// Clamp a requested republish interval into the safe range.
#[must_use]
pub fn clamp_republish_delay(requested: Duration) -> Duration {
    requested.clamp(MIN_REPUBLISH_DELAY, MAX_REPUBLISH_DELAY)
}

/// Delay before retrying a failed publish.
#[must_use]
pub fn publish_retry_delay(consecutive_failures: u32, interval: Duration) -> Duration {
    if consecutive_failures == 0 {
        return interval;
    }
    let shift = (consecutive_failures - 1).min(3);
    Duration::from_secs(2_u64 << shift)
        .min(Duration::from_secs(15))
        .min(interval)
}

fn publish_is_degraded(nodes: u32) -> bool {
    (1..MIN_HEALTHY_PUBLISH_NODES).contains(&nodes)
}

fn degraded_publish_retry_delay(consecutive_degraded: u32) -> Duration {
    if consecutive_degraded <= 1 {
        Duration::from_mins(1)
    } else {
        Duration::from_mins(2)
    }
}

fn pending_observation_is_stale(observed_at_millis: u64, now_millis: u64) -> bool {
    now_millis.saturating_sub(observed_at_millis) > MAX_PENDING_OBSERVATION_AGE_MILLIS
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn format_ago_millis(millis: u64) -> String {
    let secs = now_millis().saturating_sub(millis) / 1000;
    if secs < 5 {
        "just now".to_string()
    } else if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    }
}

/// Per-relay health snapshot (constellation UI). Field
/// names retained from the bootstrap-router era.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootstrapNodeHealth {
    /// Relay URL.
    pub node: &'static str,
    /// Probes attempted.
    pub probes: u64,
    /// Probes answered.
    pub successes: u64,
    /// Probes failed.
    pub failures: u64,
    /// Failures since last success.
    pub consecutive_failures: u64,
    /// Last successful probe RTT millis.
    pub last_rtt_millis: Option<u64>,
    /// Last success, unix millis.
    pub last_success_millis: Option<u64>,
    /// Last failure, unix millis.
    pub last_failure_millis: Option<u64>,
}

/// Default relay health table (unprobed until a pool
/// connects; live health comes from the pool itself).
#[must_use]
pub fn bootstrap_health() -> Vec<BootstrapNodeHealth> {
    DHT_BOOTSTRAP_NODES
        .iter()
        .map(|node| BootstrapNodeHealth {
            node,
            ..BootstrapNodeHealth::default()
        })
        .collect()
}

/// Whether an entry is a valid relay URL.
#[must_use]
pub fn is_valid_bootstrap_entry(entry: &str) -> bool {
    crate::nostr::is_valid_relay_url(entry.trim())
}

/// The default relay list.
#[must_use]
pub fn rotated_bootstrap_nodes() -> Vec<String> {
    DHT_BOOTSTRAP_NODES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// Probe default relays by connecting and querying a
/// throwaway topic; reports measured health.
pub async fn probe_bootstrap_health(timeout: Duration) -> Vec<BootstrapNodeHealth> {
    let pool = crate::nostr::NostrPool::new(&[]);
    let topic = crate::nostr::topic_tag("warm", &[b"aether"]);
    let _ = pool
        .query(
            crate::nostr::KIND_ANNOUNCE,
            &topic,
            crate::nostr::now_secs().saturating_sub(60),
            1,
            timeout.min(Duration::from_secs(5)),
        )
        .await;
    pool.health()
        .into_iter()
        .map(|relay| BootstrapNodeHealth {
            node: DHT_BOOTSTRAP_NODES
                .iter()
                .find(|node| **node == relay.url)
                .copied()
                .unwrap_or("wss://relay.invalid"),
            probes: 1,
            successes: relay.eose_count,
            failures: relay.failures,
            consecutive_failures: u64::from(!relay.connected && relay.eose_count == 0),
            last_rtt_millis: None,
            last_success_millis: (relay.last_success_secs > 0)
                .then_some(relay.last_success_secs * 1000),
            last_failure_millis: None,
        })
        .collect()
}

/// Outcome of an endpoint lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DhtLookup {
    /// Verified record found: ranked address + authored millis.
    Found(EndpointAddr, u64),
    /// Relays answered (EOSE quorum); no record exists.
    NotFound,
    /// Relays unreachable / timed out; reason for display.
    Unavailable(String),
}

impl DhtLookup {
    /// Whether a verified address was found.
    #[must_use]
    pub fn is_found(&self) -> bool {
        matches!(self, Self::Found(..))
    }
    /// Found address, or `None` (never invented).
    #[must_use]
    pub fn into_endpoint_addr(self) -> Option<EndpointAddr> {
        match self {
            Self::Found(addr, _) => Some(addr),
            Self::NotFound | Self::Unavailable(_) => None,
        }
    }
    /// Authored millis of a found record.
    #[must_use]
    pub fn authored_at_millis(&self) -> Option<u64> {
        match self {
            Self::Found(_, authored) => Some(*authored),
            Self::NotFound | Self::Unavailable(_) => None,
        }
    }
}

/// Honest status of relay discovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DhtStatus {
    /// Discovery off.
    Disabled,
    /// On, nothing attempted yet.
    NotStarted,
    /// A relay query/publish demonstrably worked.
    Ready,
    /// Not working; reason for display.
    Unavailable {
        /// Why discovery is unavailable.
        reason: String,
    },
}

impl DhtStatus {
    /// One-line user-facing description.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Disabled => {
                "Relay discovery is off — worldwide lookup by endpoint id is unavailable; use an invite/QR code instead".to_string()
            }
            Self::NotStarted => {
                "Relay discovery is starting — no relay lookup has been attempted yet".to_string()
            }
            Self::Ready => "Relay discovery is working".to_string(),
            Self::Unavailable { reason } => format!("Relay discovery unavailable — {reason}"),
        }
    }
    /// Whether a lookup is expected to work now.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        matches!(self, Self::Ready | Self::NotStarted)
    }
}

impl std::fmt::Display for DhtStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

/// Live diagnostics for relay discovery.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhtDiagnostics {
    /// Lookups attempted.
    pub lookups_attempted: u64,
    /// Lookups that found a verified record.
    pub lookups_found: u64,
    /// Lookups relays answered with no record.
    pub lookups_not_found: u64,
    /// Lookups that could not reach relays.
    pub lookups_unavailable: u64,
    /// Publishes attempted.
    pub publishes_attempted: u64,
    /// Publishes stored on at least one relay.
    pub publishes_succeeded: u64,
    /// Publishes that failed outright.
    pub publishes_failed: u64,
    /// Relays that stored our record at last success.
    pub last_publish_nodes: Option<u32>,
    /// Unix millis of last successful publish.
    pub last_publish_millis: Option<u64>,
    /// Why the last publish failed.
    pub last_publish_error: Option<String>,
    /// Why the last lookup failed.
    pub last_lookup_error: Option<String>,
    /// Pool reconnects (retained field; always 0 — the
    /// pool reconnects per relay on demand).
    pub client_rebuilds: u64,
    /// Last rebuild millis (always `None`).
    pub last_rebuild_millis: Option<u64>,
    /// Listen-only (hidden presence) right now.
    pub listen_only: bool,
}

impl DhtDiagnostics {
    /// Whether anything has happened yet.
    #[must_use]
    pub fn has_activity(&self) -> bool {
        self.lookups_attempted > 0 || self.publishes_attempted > 0
    }
    /// One-line summary for Settings.
    #[must_use]
    pub fn summary(&self) -> String {
        if !self.has_activity() {
            return if self.listen_only {
                "Listen-only (hidden presence): endpoint record not published; lookups still work."
                    .to_string()
            } else {
                "No relay lookups or publishes yet.".to_string()
            };
        }
        let mut parts: Vec<String> = Vec::new();
        if self.listen_only {
            parts.push("listen-only (hidden presence, not publishing)".to_string());
        }
        if self.publishes_succeeded > 0 {
            let nodes = self
                .last_publish_nodes
                .map_or("?".to_string(), |n| n.to_string());
            let when = self
                .last_publish_millis
                .map_or("unknown time".to_string(), format_ago_millis);
            parts.push(format!("published to {nodes} relays {when}"));
        } else if self.publishes_attempted > 0 {
            parts.push(format!(
                "publish attempted {} time{} (none stored yet)",
                self.publishes_attempted,
                if self.publishes_attempted == 1 {
                    ""
                } else {
                    "s"
                }
            ));
        }
        if self.lookups_attempted > 0 {
            parts.push(format!(
                "{} lookup{}: {} found, {} no record, {} failed",
                self.lookups_attempted,
                if self.lookups_attempted == 1 { "" } else { "s" },
                self.lookups_found,
                self.lookups_not_found,
                self.lookups_unavailable
            ));
        }
        let mut summary = parts.join(" · ");
        if let Some(error) = self
            .last_publish_error
            .as_ref()
            .or(self.last_lookup_error.as_ref())
        {
            use std::fmt::Write as _;
            let _ = write!(summary, " · last error: {error}");
        }
        summary
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Clone, Debug)]
enum ResolveOutcome {
    Found(EndpointInfo, u64),
    NotFound,
    Unreachable(String),
    Invalid(String),
}

fn outcome_to_lookup(outcome: ResolveOutcome) -> DhtLookup {
    match outcome {
        ResolveOutcome::Found(info, authored) => {
            let ranked = crate::endpoints::rank_endpoint_addr(
                &info.to_endpoint_addr(),
                crate::endpoints::AddrSource::Dht,
                &crate::discovery::local_ipv4_addrs(),
            );
            if ranked.ip_addrs().next().is_none() && ranked.relay_urls().next().is_none() {
                DhtLookup::NotFound
            } else {
                DhtLookup::Found(ranked, authored)
            }
        }
        ResolveOutcome::NotFound => DhtLookup::NotFound,
        ResolveOutcome::Invalid(reason) | ResolveOutcome::Unreachable(reason) => {
            DhtLookup::Unavailable(reason)
        }
    }
}

/// Endpoint record envelope:
/// `0x01 || authored_millis:u64BE || ed_sig:64 || json`.
fn endpoint_signable(peer: &EndpointId, authored_millis: u64, json: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + json.len());
    out.extend_from_slice(b"aether-nostr-endpoint-v1\0");
    out.extend_from_slice(peer.as_bytes());
    out.extend_from_slice(&authored_millis.to_be_bytes());
    out.extend_from_slice(json);
    out
}

fn build_endpoint_envelope(
    secret: &SecretKey,
    data: &EndpointData,
) -> std::result::Result<Vec<u8>, String> {
    let probe = EndpointAddr::from_parts(secret.public(), data.addrs().cloned());
    let mut sockets = crate::endpoints::publishable_addrs(&probe);
    let mut relays: Vec<String> = data
        .relay_urls()
        .take(MAX_PUBLISHED_RELAYS)
        .map(ToString::to_string)
        .collect();
    let mut user_data = data.user_data().map(ToString::to_string);
    loop {
        if sockets.is_empty() && relays.is_empty() {
            return Err("signed endpoint record has no publishable addresses".to_string());
        }
        let json = serde_json::json!({
            "addrs": sockets.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "relays": relays,
            "user_data": user_data,
        })
        .to_string()
        .into_bytes();
        // Relay events comfortably hold this; shrink only
        // past a conservative cap some relays enforce.
        if json.len() <= 8192 {
            let authored = now_millis();
            let signing = ed25519_dalek::SigningKey::from_bytes(&secret.to_bytes());
            let signature = signing.sign(&endpoint_signable(&secret.public(), authored, &json));
            let mut envelope = vec![1u8];
            envelope.extend_from_slice(&authored.to_be_bytes());
            envelope.extend_from_slice(&signature.to_bytes());
            envelope.extend_from_slice(&json);
            return Ok(envelope);
        }
        if sockets.len() > 1 {
            sockets.pop();
        } else if user_data.take().is_none() && relays.pop().is_none() {
            return Err("signed endpoint record does not fit relay event cap".to_string());
        }
    }
}

fn parse_endpoint_envelope(
    envelope: &[u8],
    peer: EndpointId,
) -> std::result::Result<(EndpointInfo, u64), String> {
    if envelope.len() < 1 + 8 + 64 + 2 || envelope[0] != 1 {
        return Err("endpoint record envelope malformed".to_string());
    }
    let authored = u64::from_be_bytes(
        envelope[1..9]
            .try_into()
            .map_err(|_| "endpoint record authored time malformed".to_string())?,
    );
    let now = now_millis();
    let skew_millis = MAX_RECORD_CLOCK_SKEW_SECS * 1000;
    let max_age_millis = (u64::from(DHT_RECORD_TTL_SECS) + MAX_RECORD_CLOCK_SKEW_SECS) * 1000;
    if authored > now.saturating_add(skew_millis) || now > authored.saturating_add(max_age_millis) {
        return Err("relay returned an expired or future-dated endpoint record".to_string());
    }
    let signature: [u8; 64] = envelope[9..73]
        .try_into()
        .map_err(|_| "endpoint record signature malformed".to_string())?;
    let json = &envelope[73..];
    if !crate::strict_verify::verify_strict_ed25519(
        peer.as_bytes(),
        &endpoint_signable(&peer, authored, json),
        &signature,
    ) {
        return Err(
            "relay returned an endpoint record that failed strict signature verification"
                .to_string(),
        );
    }
    let value: serde_json::Value =
        serde_json::from_slice(json).map_err(|e| format!("endpoint record JSON invalid: {e}"))?;
    let mut sockets: Vec<std::net::SocketAddr> = Vec::new();
    if let Some(addrs) = value.get("addrs").and_then(|v| v.as_array()) {
        for addr in addrs.iter().take(64) {
            if let Some(parsed) = addr.as_str().and_then(|s| s.parse().ok()) {
                sockets.push(parsed);
            }
        }
    }
    let mut data = EndpointData::from_iter(crate::endpoints::transport_addrs(&sockets));
    if let Some(relays) = value.get("relays").and_then(|v| v.as_array()) {
        for relay in relays.iter().take(MAX_PUBLISHED_RELAYS) {
            if let Some(url) = relay.as_str().and_then(|s| s.parse().ok()) {
                data.add_relay_url(url);
            }
        }
    }
    if let Some(user_data) = value
        .get("user_data")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<iroh::endpoint_info::UserData>().ok())
    {
        data.set_user_data(Some(user_data));
    }
    Ok((EndpointInfo::from_parts(peer, data), authored))
}

/// Build the endpoint data to publish for `addr`.
#[must_use]
pub fn endpoint_data_for(addr: &EndpointAddr) -> EndpointData {
    let mut data = EndpointData::from_iter(crate::endpoints::transport_addrs(
        &crate::endpoints::publishable_addrs(addr),
    ));
    for relay in addr.relay_urls().take(MAX_PUBLISHED_RELAYS) {
        data.add_relay_url(relay.clone());
    }
    data
}

#[derive(Debug)]
struct Inner {
    pool: Arc<crate::nostr::NostrPool>,
    relays: Vec<String>,
    secret_key: Option<SecretKey>,
    status: Mutex<DhtStatus>,
    last_success: Mutex<Option<std::time::Instant>>,
    diagnostics: Mutex<DhtDiagnostics>,
    publish_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pending_publish: Mutex<Option<(EndpointData, u64)>>,
    publish_notify: tokio::sync::Notify,
    republish_interval_millis: AtomicU64,
    republish_notify: tokio::sync::Notify,
    publish_gate: PublishGate,
    shutdown: AtomicBool,
    cache: Mutex<Option<(EndpointId, EndpointInfo, u64, std::time::Instant)>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(handle) = lock(&self.publish_task).as_ref() {
            handle.abort();
        }
    }
}

/// Worldwide endpoint discovery over Nostr relays. Name
/// retained from the DHT era for API compatibility.
#[derive(Clone, Debug)]
pub struct DhtDiscovery {
    inner: Arc<Inner>,
}

impl DhtDiscovery {
    fn from_parts(relays: &[String], secret_key: Option<SecretKey>, hidden_presence: bool) -> Self {
        let pool = Arc::new(crate::nostr::NostrPool::new(relays));
        Self {
            inner: Arc::new(Inner {
                relays: pool.relays().to_vec(),
                pool,
                secret_key,
                status: Mutex::new(DhtStatus::NotStarted),
                last_success: Mutex::new(None),
                diagnostics: Mutex::new(DhtDiagnostics {
                    listen_only: hidden_presence,
                    ..DhtDiagnostics::default()
                }),
                publish_task: Mutex::new(None),
                pending_publish: Mutex::new(None),
                publish_notify: tokio::sync::Notify::new(),
                republish_interval_millis: AtomicU64::new(
                    u64::try_from(REPUBLISH_DELAY.as_millis()).unwrap_or(900_000),
                ),
                republish_notify: tokio::sync::Notify::new(),
                publish_gate: PublishGate::starting_hidden(hidden_presence),
                shutdown: AtomicBool::new(false),
                cache: Mutex::new(None),
            }),
        }
    }

    fn relay_list(cached: &[String], custom: &[String]) -> Vec<String> {
        // Custom relays replace defaults entirely (entering
        // your own relay must not silently keep public ones);
        // cached relays are last-known-good from before.
        let custom_valid: Vec<String> = custom
            .iter()
            .take(16)
            .filter(|entry| is_valid_bootstrap_entry(entry))
            .cloned()
            .collect();
        if !custom_valid.is_empty() {
            return custom_valid;
        }
        let cached_valid = crate::rendezvous::sanitize_cached_bootstrap(cached);
        if !cached_valid.is_empty() {
            return cached_valid;
        }
        rotated_bootstrap_nodes()
    }

    /// Production constructor: custom relays (replace
    /// defaults) + cached relays + hidden-presence gate
    /// born in its persisted state.
    ///
    /// # Errors
    ///
    /// Never currently; kept for constructor compatibility.
    pub fn with_secret_cached_and_custom(
        secret: SecretKey,
        cached: &[String],
        custom: &[String],
        hidden_presence: bool,
    ) -> crate::Result<Self> {
        Ok(Self::from_parts(
            &Self::relay_list(cached, custom),
            Some(secret),
            hidden_presence,
        ))
    }

    /// Resolve-only handle on default relays.
    ///
    /// # Errors
    ///
    /// Never currently.
    pub fn new() -> crate::Result<Self> {
        Self::new_with_cached(&[])
    }

    /// Publishing handle on default relays.
    ///
    /// # Errors
    ///
    /// Never currently.
    pub fn with_secret(secret: SecretKey, hidden_presence: bool) -> crate::Result<Self> {
        Self::with_secret_and_cached(secret, &[], hidden_presence)
    }

    /// Resolve-only, plus cached relay URLs.
    ///
    /// # Errors
    ///
    /// Never currently.
    pub fn new_with_cached(cached: &[String]) -> crate::Result<Self> {
        Ok(Self::from_parts(
            &Self::relay_list(cached, &[]),
            None,
            false,
        ))
    }

    /// Publishing, plus cached relay URLs.
    ///
    /// # Errors
    ///
    /// Never currently.
    pub fn with_secret_and_cached(
        secret: SecretKey,
        cached: &[String],
        hidden_presence: bool,
    ) -> crate::Result<Self> {
        Ok(Self::from_parts(
            &Self::relay_list(cached, &[]),
            Some(secret),
            hidden_presence,
        ))
    }

    /// Resolve-only over exactly `bootstrap` relay URLs
    /// (empty = defaults; all-invalid = no relays).
    ///
    /// # Errors
    ///
    /// Never currently.
    pub fn with_bootstrap(bootstrap: &[String]) -> crate::Result<Self> {
        Ok(Self::from_parts(bootstrap, None, false))
    }

    /// Publishing over exactly `bootstrap` relay URLs.
    ///
    /// # Errors
    ///
    /// Never currently.
    pub fn with_secret_and_bootstrap(
        secret: SecretKey,
        bootstrap: &[String],
        hidden_presence: bool,
    ) -> crate::Result<Self> {
        Ok(Self::from_parts(bootstrap, Some(secret), hidden_presence))
    }

    /// Configured relay URLs.
    #[must_use]
    pub fn bootstrap_nodes(&self) -> Vec<String> {
        self.inner.relays.clone()
    }

    /// Feed last-known-good relay URLs (persisted by the
    /// app). Live pool list is fixed at construction;
    /// this is retained for call-site compatibility.
    pub fn update_cached_bootstrap(&self, _nodes: &[String]) {}

    /// Current status.
    #[must_use]
    pub fn status(&self) -> DhtStatus {
        lock(&self.inner.status).clone()
    }

    /// Live diagnostics.
    #[must_use]
    pub fn diagnostics(&self) -> DhtDiagnostics {
        let mut diagnostics = lock(&self.inner.diagnostics).clone();
        diagnostics.listen_only = self.listen_only();
        diagnostics
    }

    /// Set listen-only (hidden presence).
    pub fn set_listen_only(&self, listen_only: bool) {
        let _ = self.inner.publish_gate.set_hidden(listen_only);
        self.inner.publish_notify.notify_one();
    }

    /// Whether listen-only right now.
    #[must_use]
    pub fn listen_only(&self) -> bool {
        self.inner.publish_gate.is_hidden()
    }

    /// The hidden-presence publish gate.
    #[must_use]
    pub fn publish_gate(&self) -> PublishGate {
        self.inner.publish_gate.clone()
    }

    fn may_publish_endpoint(&self) -> bool {
        self.inner
            .publish_gate
            .may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh)
    }

    fn set_status(&self, status: DhtStatus) {
        *lock(&self.inner.status) = status;
    }

    fn record_lookup(&self, outcome: &DhtLookup) {
        let mut diagnostics = lock(&self.inner.diagnostics);
        diagnostics.lookups_attempted += 1;
        match outcome {
            DhtLookup::Found(..) => {
                diagnostics.lookups_found += 1;
                diagnostics.last_lookup_error = None;
            }
            DhtLookup::NotFound => {
                diagnostics.lookups_not_found += 1;
                diagnostics.last_lookup_error = None;
            }
            DhtLookup::Unavailable(reason) => {
                diagnostics.lookups_unavailable += 1;
                diagnostics.last_lookup_error = Some(reason.clone());
            }
        }
    }

    fn note_lookup(&self, outcome: &DhtLookup) {
        match outcome {
            DhtLookup::Found(..) | DhtLookup::NotFound => {
                *lock(&self.inner.last_success) = Some(std::time::Instant::now());
                self.set_status(DhtStatus::Ready);
            }
            DhtLookup::Unavailable(reason) => {
                let recent_success = lock(&self.inner.last_success)
                    .is_some_and(|at| at.elapsed() < Duration::from_mins(5));
                if !recent_success {
                    self.set_status(DhtStatus::Unavailable {
                        reason: reason.clone(),
                    });
                }
            }
        }
    }

    /// Count an attempt when it starts, not when the
    /// relay round-trip ends: a publish to unreachable
    /// relays runs to `PUBLISH_TIMEOUT` (10s), and
    /// diagnostics (and the unhide-wake test) must see
    /// the attempt while it is in flight, not 10s later.
    fn record_publish_attempt(&self) {
        lock(&self.inner.diagnostics).publishes_attempted += 1;
    }

    fn record_publish(&self, result: &std::result::Result<u32, String>) {
        let mut diagnostics = lock(&self.inner.diagnostics);
        match result {
            Ok(nodes) if *nodes > 0 => {
                diagnostics.publishes_succeeded += 1;
                diagnostics.last_publish_nodes = Some(*nodes);
                diagnostics.last_publish_millis = Some(now_millis());
                diagnostics.last_publish_error = None;
            }
            Ok(_) => {
                diagnostics.publishes_failed += 1;
                diagnostics.last_publish_error =
                    Some("endpoint record stored on no relay".to_string());
            }
            Err(error) => {
                diagnostics.publishes_failed += 1;
                diagnostics.last_publish_error = Some(error.clone());
            }
        }
    }

    /// Stop the publish task.
    pub fn shutdown(&self) {
        self.inner.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = lock(&self.inner.publish_task).take() {
            handle.abort();
        }
    }

    /// Queue endpoint data for publish (coalesced,
    /// debounced, republished at cadence).
    pub fn publish(&self, data: &EndpointData) {
        if self.inner.secret_key.is_none() {
            debug!("relay publish skipped: no secret key (resolve-only handle)");
            return;
        }
        let data = data.apply_filter(&AddrFilter::unfiltered()).into_owned();
        *lock(&self.inner.pending_publish) = Some((data, now_millis()));
        self.ensure_publish_task();
        self.inner.publish_notify.notify_one();
    }

    fn ensure_publish_task(&self) {
        let mut slot = lock(&self.inner.publish_task);
        let alive = slot.as_ref().is_some_and(|handle| !handle.is_finished());
        if !alive && tokio::runtime::Handle::try_current().is_ok() {
            *slot = Some(tokio::spawn(publish_task_loop(self.clone())));
        }
    }

    /// Set the battery-policy republish cadence.
    pub fn set_republish_interval(&self, interval: Duration) {
        self.inner.republish_interval_millis.store(
            u64::try_from(clamp_republish_delay(interval).as_millis()).unwrap_or(900_000),
            Ordering::Relaxed,
        );
        self.inner.republish_notify.notify_one();
    }

    /// Current republish cadence.
    #[must_use]
    pub fn republish_interval(&self) -> Duration {
        Duration::from_millis(self.inner.republish_interval_millis.load(Ordering::Relaxed))
    }

    /// Look up a peer with the default timeout.
    pub async fn lookup(&self, peer: EndpointId) -> DhtLookup {
        self.lookup_with_timeout(peer, DEFAULT_DHT_LOOKUP_TIMEOUT)
            .await
    }

    /// Look up a peer, network-only (dial path).
    pub async fn lookup_with_timeout(&self, peer: EndpointId, timeout: Duration) -> DhtLookup {
        let outcome = self.resolve_with_timeout(peer, timeout, true).await;
        let lookup = outcome_to_lookup(outcome);
        self.record_lookup(&lookup);
        self.note_lookup(&lookup);
        lookup
    }

    /// Cache-first endpoint info lookup.
    pub async fn lookup_info_with_timeout(
        &self,
        peer: EndpointId,
        timeout: Duration,
    ) -> Option<EndpointInfo> {
        self.lookup_info_inner(peer, timeout, false)
            .await
            .map(|(info, _)| info)
    }

    /// Endpoint info + authored millis.
    pub async fn lookup_info_authored_with_timeout(
        &self,
        peer: EndpointId,
        timeout: Duration,
        fresh: bool,
    ) -> Option<(EndpointInfo, u64)> {
        self.lookup_info_inner(peer, timeout, fresh).await
    }

    /// Network-only endpoint info lookup.
    pub async fn lookup_info_fresh_with_timeout(
        &self,
        peer: EndpointId,
        timeout: Duration,
    ) -> Option<EndpointInfo> {
        self.lookup_info_inner(peer, timeout, true)
            .await
            .map(|(info, _)| info)
    }

    async fn lookup_info_inner(
        &self,
        peer: EndpointId,
        timeout: Duration,
        network_only: bool,
    ) -> Option<(EndpointInfo, u64)> {
        let outcome = self.resolve_with_timeout(peer, timeout, network_only).await;
        let lookup = outcome_to_lookup(outcome.clone());
        self.record_lookup(&lookup);
        self.note_lookup(&lookup);
        match outcome {
            ResolveOutcome::Found(info, authored) => Some((info, authored)),
            _ => None,
        }
    }

    async fn resolve_with_timeout(
        &self,
        peer: EndpointId,
        timeout: Duration,
        network_only: bool,
    ) -> ResolveOutcome {
        let timeout = timeout.min(MAX_DHT_LOOKUP_TIMEOUT);
        if !network_only {
            let cache = lock(&self.inner.cache);
            if let Some((cached_peer, info, authored, at)) = cache.as_ref()
                && *cached_peer == peer
                && at.elapsed() < Duration::from_secs(u64::from(DHT_CACHE_MAX_TTL_SECS))
            {
                return ResolveOutcome::Found(info.clone(), *authored);
            }
        }
        match tokio::time::timeout(timeout, self.resolve_info(peer)).await {
            Ok(outcome) => outcome,
            Err(_) => ResolveOutcome::Unreachable(format!(
                "relay lookup timed out after {}s — relays unreachable",
                timeout.as_secs()
            )),
        }
    }

    async fn resolve_info(&self, peer: EndpointId) -> ResolveOutcome {
        if self.inner.pool.is_empty() {
            return ResolveOutcome::Unreachable("no relays configured".to_string());
        }
        let topic = crate::nostr::topic_tag("endpoint", &[peer.as_bytes()]);
        let outcome = self
            .inner
            .pool
            .query(
                crate::nostr::KIND_ENDPOINT,
                &topic,
                crate::nostr::now_secs()
                    .saturating_sub(u64::from(DHT_RECORD_TTL_SECS) + MAX_RECORD_CLOCK_SKEW_SECS),
                16,
                DEFAULT_DHT_LOOKUP_TIMEOUT,
            )
            .await;
        let mut best: Option<(EndpointInfo, u64)> = None;
        let mut invalid: Option<String> = None;
        for (_relay, event) in &outcome.events {
            let Some(envelope) =
                crate::nostr::verify_event(event, crate::nostr::KIND_ENDPOINT, &topic)
            else {
                continue;
            };
            match parse_endpoint_envelope(&envelope, peer) {
                Ok((info, authored)) => {
                    if best.as_ref().is_none_or(|(_, at)| authored > *at) {
                        best = Some((info, authored));
                    }
                }
                Err(error) => invalid = Some(error),
            }
        }
        if let Some((info, authored)) = best {
            *lock(&self.inner.cache) =
                Some((peer, info.clone(), authored, std::time::Instant::now()));
            return ResolveOutcome::Found(info, authored);
        }
        if outcome.quorum_reached() {
            if let Some(error) = invalid {
                ResolveOutcome::Invalid(error)
            } else {
                ResolveOutcome::NotFound
            }
        } else {
            ResolveOutcome::Unreachable("relays did not answer (no EOSE quorum)".to_string())
        }
    }

    async fn attempt_publish(&self, data: &EndpointData) -> std::result::Result<u32, String> {
        let Some(secret) = self.inner.secret_key.clone() else {
            return Err("no secret key".to_string());
        };
        let envelope = build_endpoint_envelope(&secret, data)?;
        let topic = crate::nostr::topic_tag("endpoint", &[secret.public().as_bytes()]);
        let event = crate::nostr::build_event(
            &secret.to_bytes(),
            crate::nostr::KIND_ENDPOINT,
            &topic,
            &envelope,
            crate::nostr::now_secs() + u64::from(DHT_RECORD_TTL_SECS) + 300,
        );
        Ok(self.inner.pool.publish(&event).await)
    }
}

async fn publish_task_loop(this: DhtDiscovery) {
    let mut consecutive_failures = 0u32;
    let mut consecutive_degraded = 0u32;
    loop {
        if this.inner.shutdown.load(Ordering::Relaxed) {
            return;
        }
        // Wait for pending data or cadence tick.
        let pending = lock(&this.inner.pending_publish).clone();
        let Some((data, observed_at)) = pending else {
            tokio::select! {
                () = this.inner.publish_notify.notified() => continue,
                () = tokio::time::sleep(this.republish_interval()) => continue,
            }
        };
        if pending_observation_is_stale(observed_at, now_millis()) {
            *lock(&this.inner.pending_publish) = None;
            continue;
        }
        if !this.may_publish_endpoint() {
            // Listen-only: retain pending, publish on unhide.
            tokio::select! {
                () = this.inner.publish_notify.notified() => continue,
                () = tokio::time::sleep(Duration::from_mins(1)) => continue,
            }
        }
        tokio::time::sleep(PUBLISH_DEBOUNCE_DELAY).await;
        // Coalesce: take newest pending.
        let (data, observed_at) = lock(&this.inner.pending_publish)
            .clone()
            .unwrap_or((data, observed_at));
        if pending_observation_is_stale(observed_at, now_millis()) {
            *lock(&this.inner.pending_publish) = None;
            continue;
        }
        // Re-check the gate after the debounce: a flip to
        // hidden landing inside the debounce window must
        // park this publish, not leak one last record.
        // Pending data is retained for the unhide wake.
        if !this.may_publish_endpoint() {
            continue;
        }
        this.record_publish_attempt();
        let result = this.attempt_publish(&data).await;
        let stored = result.clone().unwrap_or(0);
        let healthy = stored >= MIN_HEALTHY_PUBLISH_NODES;
        let degraded = publish_is_degraded(stored);
        this.record_publish(&result);
        if healthy {
            consecutive_failures = 0;
            consecutive_degraded = 0;
            *lock(&this.inner.last_success) = Some(std::time::Instant::now());
            this.set_status(DhtStatus::Ready);
        } else if degraded {
            consecutive_failures = 0;
            consecutive_degraded = consecutive_degraded.saturating_add(1);
            warn!(
                "relay publish degraded: stored on only {stored} relay(s); retrying soon, not claiming Ready"
            );
        } else {
            consecutive_failures = consecutive_failures.saturating_add(1);
            consecutive_degraded = 0;
        }
        let wait = if healthy {
            this.republish_interval()
        } else if degraded {
            degraded_publish_retry_delay(consecutive_degraded)
        } else {
            publish_retry_delay(consecutive_failures, this.republish_interval())
        };
        tokio::select! {
            () = this.inner.publish_notify.notified() => {}
            () = this.inner.republish_notify.notified() => {}
            () = tokio::time::sleep(wait) => {}
        }
    }
}

impl AddressLookup for DhtDiscovery {
    fn publish(&self, data: &EndpointData) {
        DhtDiscovery::publish(self, data);
    }

    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<BoxStream<Result<AddressLookupItem, AddressLookupError>>> {
        let this = self.clone();
        let stream = futures::stream::once(async move {
            let outcome = this
                .resolve_with_timeout(endpoint_id, DEFAULT_DHT_LOOKUP_TIMEOUT, true)
                .await;
            match outcome {
                ResolveOutcome::Found(info, _) => {
                    let ranked = crate::endpoints::rank_endpoint_addr(
                        &info.to_endpoint_addr(),
                        crate::endpoints::AddrSource::Dht,
                        &crate::discovery::local_ipv4_addrs(),
                    );
                    if ranked.ip_addrs().next().is_none() && ranked.relay_urls().next().is_none() {
                        None
                    } else {
                        let sockets: Vec<std::net::SocketAddr> =
                            ranked.ip_addrs().copied().collect();
                        let mut data =
                            EndpointData::from_iter(crate::endpoints::transport_addrs(&sockets));
                        for relay in ranked.relay_urls() {
                            data.add_relay_url(relay.clone());
                        }
                        data.set_user_data(info.user_data().cloned());
                        let info = EndpointInfo::from_parts(info.endpoint_id, data);
                        Some(Ok(AddressLookupItem::new(info, "nostr-relay", None)))
                    }
                }
                ResolveOutcome::NotFound => None,
                ResolveOutcome::Unreachable(reason) | ResolveOutcome::Invalid(reason) => Some(Err(
                    AddressLookupError::from_err("nostr-relay", std::io::Error::other(reason)),
                )),
            }
        })
        .filter_map(|item| async move { item })
        .boxed();
        Some(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn born_hidden_discovery_never_attempts_publish() {
        // All-invalid bootstrap = no relays. Empty would
        // mean the default public relays (sanitize_relays),
        // which a unit test must never publish to.
        let discovery = DhtDiscovery::with_secret_and_bootstrap(
            SecretKey::generate(),
            &["not-a-relay".to_string()],
            true,
        )
        .expect("discovery builds");
        assert_eq!(discovery.bootstrap_nodes(), [] as [String; 0]);
        assert!(discovery.listen_only());
        assert!(discovery.diagnostics().listen_only);
        let data =
            EndpointData::from_iter(crate::endpoints::transport_addrs(&["103.234.202.15:42420"
                .parse()
                .unwrap()]));
        discovery.publish(&data);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(discovery.diagnostics().publishes_attempted, 0);
        discovery.shutdown();
    }

    #[tokio::test]
    async fn flip_hidden_before_first_tick_then_unhide_wakes_publish() {
        // Born visible, flipped hidden before any publish:
        // zero attempts while hidden; unhide wakes the
        // parked task and the retained data is attempted
        // at once. No relays (all-invalid bootstrap), so
        // the attempt completes without network and the
        // count cannot depend on relay reachability or
        // the 10s publish deadline.
        let discovery = DhtDiscovery::with_secret_and_bootstrap(
            SecretKey::generate(),
            &["not-a-relay".to_string()],
            false,
        )
        .expect("discovery builds");
        assert_eq!(discovery.bootstrap_nodes(), [] as [String; 0]);
        discovery.set_listen_only(true);
        let data =
            EndpointData::from_iter(crate::endpoints::transport_addrs(&["103.234.202.15:42420"
                .parse()
                .unwrap()]));
        discovery.publish(&data);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(discovery.diagnostics().publishes_attempted, 0);
        discovery.set_listen_only(false);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            discovery.diagnostics().publishes_attempted >= 1,
            "unhide must wake immediate republish"
        );
        discovery.shutdown();
    }

    #[tokio::test(start_paused = true)]
    async fn flip_hidden_during_debounce_parks_publish() {
        // Paused clock: the task enters its 50ms debounce,
        // the flip lands inside that window, and the
        // post-debounce gate re-check must park the
        // publish instead of leaking one record.
        let discovery = DhtDiscovery::with_secret_and_bootstrap(
            SecretKey::generate(),
            &["not-a-relay".to_string()],
            false,
        )
        .expect("discovery builds");
        let data =
            EndpointData::from_iter(crate::endpoints::transport_addrs(&["103.234.202.15:42420"
                .parse()
                .unwrap()]));
        discovery.publish(&data);
        // Let the task run up to the debounce sleep, but
        // not past it.
        tokio::time::advance(Duration::from_millis(10)).await;
        discovery.set_listen_only(true);
        tokio::time::advance(Duration::from_millis(500)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            discovery.diagnostics().publishes_attempted,
            0,
            "hide during debounce must park the publish"
        );
        discovery.set_listen_only(false);
        for _ in 0..20 {
            tokio::time::advance(Duration::from_millis(100)).await;
            tokio::task::yield_now().await;
            if discovery.diagnostics().publishes_attempted >= 1 {
                break;
            }
        }
        assert!(
            discovery.diagnostics().publishes_attempted >= 1,
            "unhide must publish the retained data"
        );
        discovery.shutdown();
    }

    #[test]
    fn default_relays_are_named_explicitly() {
        assert_eq!(DHT_BOOTSTRAP_NODES, crate::nostr::DEFAULT_NOSTR_RELAYS);
        assert_eq!(bootstrap_health().len(), DHT_BOOTSTRAP_NODES.len());
    }

    #[test]
    fn endpoint_envelope_round_trip_and_forgery_rejected() {
        let secret = SecretKey::generate();
        let data =
            EndpointData::from_iter(crate::endpoints::transport_addrs(&["103.234.202.15:42420"
                .parse()
                .unwrap()]));
        let envelope = build_endpoint_envelope(&secret, &data).expect("envelope");
        let (info, authored) = parse_endpoint_envelope(&envelope, secret.public()).expect("parse");
        assert_eq!(info.endpoint_id, secret.public());
        assert!(authored > 0);
        let other = SecretKey::generate();
        assert!(parse_endpoint_envelope(&envelope, other.public()).is_err());
        let mut forged = envelope.clone();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(parse_endpoint_envelope(&forged, secret.public()).is_err());
    }

    #[test]
    fn custom_relays_replace_defaults() {
        let relays = DhtDiscovery::relay_list(&[], &["wss://relay.example.com".to_string()]);
        assert_eq!(relays, vec!["wss://relay.example.com".to_string()]);
        let legacy = DhtDiscovery::relay_list(&["1.2.3.4:6881".to_string()], &[]);
        assert_eq!(legacy.len(), DHT_BOOTSTRAP_NODES.len());
    }
}
