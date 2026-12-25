//! An iroh endpoint bound to the aether protocol.

use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use std::net::SocketAddr;

use iroh::{
    EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey,
    endpoint::{BindOpts, Connection, Endpoint, presets},
    protocol::Router,
};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::connection_manager::{
    ChannelPurpose, DialDecision, InboundAdmission, PUNCH_BACKOFF_CAP_MILLIS,
};
use crate::{
    P2pError, Result,
    dht::{DhtDiagnostics, DhtDiscovery, DhtLookup, DhtStatus, endpoint_data_for},
    protocol::{
        ALPN, AetherProtocol, HandshakeFrame, InboundTrustGate, IncomingFrame,
        PeerConnectionDirection, PeerConnectionEvent, write_frame, write_purpose_header,
    },
};

/// Why a dial is happening (slice2 backoff enforcement).
/// `User` (a send/call tap) forces past reconnect backoff;
/// `Background` (presence, queue flush, sync) respects
/// `BackoffUntil`; `Speculative` (warm pool) also respects
/// backoff and never queues for a dial slot. `Punch` is a
/// coordinated simultaneous-open dial: it must force past
/// backoff (the epoch window is the whole point — a punch
/// deferred by an earlier failed dial never overlaps the
/// peer's burst), but stays speculative for dial-gate and
/// timeout purposes so it can never starve a real send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialIntent {
    User,
    Background,
    Speculative,
    Punch,
}

impl DialIntent {
    const fn force(self) -> bool {
        matches!(self, Self::User | Self::Punch)
    }
    const fn speculative(self) -> bool {
        matches!(self, Self::Speculative | Self::Punch)
    }
}

/// Millis to wait before a punch dial may start, or
/// `None` when the epoch window has already passed: a
/// late punch dial is not a punch at all, it only burns
/// the dial gate and re-arms backoff, so the caller must
/// skip it and let the next boundary round fire.
fn punch_wait_millis(now_millis: u64, start_millis: u64, window_millis: u64) -> Option<u64> {
    if now_millis <= start_millis {
        Some(start_millis - now_millis)
    } else if now_millis <= start_millis.saturating_add(window_millis) {
        Some(0)
    } else {
        None
    }
}

/// Millis a punch may still wait for the per-peer dial
/// lock, or `None` at/past window end.
fn punch_lock_wait_millis(now_millis: u64, deadline_millis: u64) -> Option<u64> {
    (now_millis < deadline_millis).then(|| deadline_millis - now_millis)
}

/// How long a user-intent mark keeps background plumbing
/// for the same peer forcing past backoff (the session /
/// media layers dial through background APIs on behalf of
/// the tap; see [`Node::note_user_intent`]).
pub const USER_INTENT_WINDOW: Duration = Duration::from_secs(30);

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// How a node reaches the network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeMode {
    /// Direct + LAN only. No relay, no DNS/Pkarr lookup, no n0 servers.
    /// This is the mode when the user turns DHT discovery off in
    /// Settings; it publishes nothing anywhere, and it is the only
    /// mode that contacts no well-known host at all.
    Local,
    /// Direct + LAN + worldwide discovery over the `BitTorrent`
    /// mainline DHT (see `crate::dht`). No relay, no n0 servers:
    /// our direct addresses are published as a signed pkarr record
    /// to the DHT, and peers are found by endpoint id from the
    /// DHT. The DHT is a peer network, not a server; the only
    /// well-known hosts are the nine public DHT bootstrap routers
    /// (joined through a rotating health-ordered window)
    /// (see `crate::dht::DHT_BOOTSTRAP_NODES`), used solely to
    /// join the network. Trade-off: our direct IP addresses are
    /// visible in a public signed record to anyone who knows our
    /// endpoint id — that is the price of being findable without
    /// a server. This is the default mode: DHT discovery is on
    /// unless the user turns it off in Settings.
    WithDht,
    /// Opt-in: iroh's public (n0) relay + lookup, for NAT traversal.
    /// The relay forwards encrypted QUIC packets only; it cannot read
    /// messages or calls. Use only if you accept that trade-off.
    WithN0Relay,
    /// Opt-in: a user-run relay at the given URL, used instead of n0's.
    /// The relay forwards encrypted QUIC packets only; it cannot read
    /// messages or calls.
    CustomRelay {
        /// Relay server URL, for example `https://relay.example.com`.
        url: String,
    },
}

/// Build the `RelayMap` for a user-supplied relay URL.
///
/// The URL must parse and use the `http` or `https` scheme with a host.
/// Anything else is an `InvalidAddress` error: the caller supplied a
/// bad relay address, not a transport failure.
fn relay_map_for(relay_url: &str) -> Result<RelayMap> {
    // Never echo the supplied URL in the error: a pasted relay
    // URL can carry credentials in userinfo/query, and errors
    // land in logs and UI.
    let parsed = url::Url::parse(relay_url)
        .map_err(|e| P2pError::InvalidAddress(format!("invalid relay URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(P2pError::InvalidAddress(
            "invalid relay URL: scheme must be http or https".to_string(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(P2pError::InvalidAddress(
            "invalid relay URL: missing host".to_string(),
        ));
    }
    // Userinfo/query/fragment have no meaning for a relay
    // endpoint (iroh strips them for handshake signing); a URL
    // carrying them is either a paste mistake or a credential
    // leak waiting to happen. Refuse it instead of silently
    // dialing a different authority than the user reviewed.
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(P2pError::InvalidAddress(
            "invalid relay URL: userinfo, query and fragment are not allowed".to_string(),
        ));
    }
    RelayMap::try_from_iter([relay_url])
        .map_err(|e| P2pError::InvalidAddress(format!("invalid relay URL: {e}")))
}

/// Whether dialing through `relay_url` is within what the user
/// consented to in `mode`. A peer's address can carry any relay
/// URL (invite, DHT record, lookup result), and iroh's relay
/// transport will happily connect to a relay outside the
/// configured map — so without this filter, choosing a
/// user-run relay (or n0's) would not stop an invite from
/// routing our connection metadata through an attacker's
/// relay server. Local/DHT modes allow no relay URL at all
/// (their relay transport is disabled; this is defence in
/// depth so the dial set itself never carries one).
fn relay_url_allowed(mode: &NodeMode, relay_url: &RelayUrl) -> bool {
    use std::str::FromStr as _;
    let Some(candidate) = relay_url.signature_canonical() else {
        return false;
    };
    match mode {
        NodeMode::Local | NodeMode::WithDht => false,
        NodeMode::CustomRelay { url } => RelayUrl::from_str(url)
            .ok()
            .and_then(|configured| configured.signature_canonical())
            .is_some_and(|configured| configured == candidate),
        NodeMode::WithN0Relay => iroh::endpoint::default_relay_mode()
            .relay_map()
            .urls::<Vec<RelayUrl>>()
            .iter()
            .any(|allowed| allowed.signature_canonical().as_deref() == Some(candidate.as_str())),
    }
}

/// A running aether node: an iroh endpoint + a router for the aether ALPN.
/// Real-dial budget. Seven seconds is dozens of mobile
/// RTTs of QUIC Initial retransmits and past one 4 s
/// call-offer retransmit, so a live peer that can be
/// punched has answered; longer only delays the relay /
/// DHT-mailbox fallback that actually reaches a CGNAT
/// peer. Id-only DHT-lookup dials keep their own 25 s
/// budget in `connect_from_inner`.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(7);
/// Speculative warm-dial budget: a warm success lands in
/// a couple of RTTs; past this the peer is offline or
/// unpunchable and the slot must free for real sends.
/// Enforced inside the dial (not by caller cancellation)
/// so the failure is recorded cleanly and never poisons
/// a queued real send (see `DialSlot`).
pub const WARM_CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
pub const SEND_DRAIN_TIMEOUT: Duration = Duration::from_millis(1200);
/// Largest frame whose send is only reported successful once
/// the peer's handler confirms receipt (clean stream finish
/// inside [`SEND_DRAIN_TIMEOUT`]). Call signalling, messages
/// and handshakes are far below this; file chunks (64 `KiB` of
/// payload, hex/JSON-expanded on the wire) and media frames
/// are above it, and for those a drain timeout stays
/// unconfirmed-but-not-failed (the peer may still be reading
/// a large frame off a slow link). Without the confirmation,
/// a small frame written into a silently-dead pooled QUIC
/// connection buffers locally, `write_all` + `finish` succeed
/// into the void, and every retransmit reuses the same dead
/// connection reporting success until the 60 s QUIC idle
/// timeout — longer than the 45 s call ring timeout.
pub const DRAIN_CONFIRM_MAX_BYTES: usize = 64 * 1024;
/// Bound on opening one stream on an established connection.
/// Normally instant; the bound only bites when the peer has
/// exhausted stream credit and never accepts, or the path
/// died without the connection noticing — either way the
/// sending task must fail honestly instead of pinning
/// forever. 1.5 s, not ten: opening a stream on a
/// live QUIC connection is local and instant, so any wait
/// at all means dead path or exhausted credit — and the
/// app node loop processes sends sequentially, so every
/// second here stalls every queued frame (call
/// offer/answer/ICE included) behind a silently-dead
/// pooled connection before the honest redial. A burst
/// that cannot open a stream in 1.5 s fails honestly and
/// the outbox/retransmit retries on a fresh dial.
pub const OPEN_STREAM_TIMEOUT: Duration = Duration::from_millis(1500);
/// Bound on [`Node::shutdown`]'s router/endpoint close.
/// iroh's close waits for every connection's close frame to
/// be acknowledged or drain (3xPTO); a half-open spray /
/// dead-path connection can stretch that to the 60 s QUIC
/// idle timeout, hanging app restart, network-change
/// rebind and test teardown for a minute on a node that is
/// being discarded anyway. Five seconds is past iroh's own
/// ~3 s bad-connectivity estimate; past it, teardown
/// proceeds and the sockets die with the endpoint clones.
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Happy-eyeballs delay before the predicted-port spray
/// dial starts *in parallel* with the exact dial (see
/// `connect_from`). The old serial phase burned 40% of
/// the connect budget (4 s) waiting on exact candidates
/// before symmetric-NAT spray even began — pure latency
/// on exactly the CGNAT path that needs help. 300 ms is
/// a few mobile RTTs (RFC 8305 happy-eyeballs order): a
/// working exact path (cone/global) wins inside it and
/// no spray traffic is sent; a dead exact path overlaps
/// the spray instead of preceding it.
pub const SPRAY_HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(300);

/// Default simultaneous outbound dials before the app's
/// battery policy sets a tighter limit (see
/// [`Node::set_max_concurrent_dials`]). Generous so a large
/// group/backlog sync is never dial-starved by default; the
/// battery policy tightens it on metered/low-battery.
pub const DEFAULT_MAX_CONCURRENT_DIALS: usize = 64;

/// Gate on simultaneous outbound dials. Every P2P dial in
/// this crate funnels through `Node::connect_from`, so
/// acquiring a permit there caps radio wakeups from parallel
/// dead-endpoint dials (each can burn the full
/// [`CONNECT_TIMEOUT`]) without touching established
/// connections or inbound traffic.
///
/// The limit is dynamic: the battery policy tightens it on
/// low battery / metered data and relaxes it when charging.
/// A limit of zero (policy: offline) still allows one probe
/// dial — a user-initiated send must fail honestly or
/// succeed, never deadlock behind a stale offline verdict.
#[derive(Debug)]
struct DialGate {
    state: Mutex<DialGateState>,
    freed: tokio::sync::Notify,
}

#[derive(Debug)]
struct DialGateState {
    limit: usize,
    in_flight: usize,
}

/// RAII dial permit: releasing it wakes queued dials.
#[derive(Debug)]
struct DialPermit {
    gate: Arc<DialGate>,
}

impl DialGate {
    fn new(limit: usize) -> Self {
        Self {
            state: Mutex::new(DialGateState {
                limit,
                in_flight: 0,
            }),
            freed: tokio::sync::Notify::new(),
        }
    }

    fn set_limit(&self, limit: usize) {
        if let Ok(mut state) = self.state.lock() {
            state.limit = limit;
        }
        // A raised limit may admit queued dials at once.
        self.freed.notify_waiters();
    }

    fn limit(&self) -> usize {
        self.state.lock().map_or(0, |state| state.limit)
    }

    fn in_flight(&self) -> usize {
        self.state.lock().map_or(0, |state| state.in_flight)
    }

    /// Wait for a dial slot, at most [`CONNECT_TIMEOUT`]:
    /// queueing longer than one dead dial's lifetime only
    /// delays the honest failure the caller's queue retry
    /// already handles.
    /// Speculative (warm-pool) dial slot: take one only if
    /// free right now, never queue. A queued warm dial
    /// would sit ahead of the next real message/call dial
    /// in the gate and add its whole dead-dial lifetime to
    /// that send; warming is by definition deferrable to
    /// the next round, a user tap is not.
    fn try_acquire_speculative(self: &Arc<Self>) -> Result<DialPermit> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::Transport("dial gate poisoned".to_string()))?;
        if state.in_flight < state.limit.max(1) {
            state.in_flight += 1;
            Ok(DialPermit {
                gate: Arc::clone(self),
            })
        } else {
            Err(P2pError::Transport(
                "warm dial deferred: dial slots busy with real traffic".to_string(),
            ))
        }
    }

    async fn acquire(self: &Arc<Self>) -> Result<DialPermit> {
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        loop {
            // Register for wakeup before checking, so a permit
            // freed between the check and the wait is not lost.
            let notified = self.freed.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| P2pError::Transport("dial gate poisoned".to_string()))?;
                if state.in_flight < state.limit.max(1) {
                    state.in_flight += 1;
                    return Ok(DialPermit {
                        gate: Arc::clone(self),
                    });
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(P2pError::Transport(format!(
                    "dial deferred: {} concurrent dial(s) already in flight (battery/network limit); queued send will retry",
                    self.in_flight()
                )));
            }
        }
    }
}

impl Drop for DialPermit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.gate.state.lock() {
            state.in_flight = state.in_flight.saturating_sub(1);
        }
        self.gate.freed.notify_waiters();
    }
}

/// Per-peer dial single-flight state (see `Node::dial_locks`).
/// `last_failure` is shared with callers that queued behind
/// the failed dial: without it, N concurrent sends to a dead
/// peer would each redial serially (N × connect timeout)
/// instead of failing together like the parallel dials did.
/// A caller arriving *after* the failure completed dials
/// fresh — only queued waiters inherit the result.
#[derive(Debug, Default)]
struct DialSlot {
    /// When the dial failed, why, and the exact address set
    /// it dialled. A queued waiter only inherits the failure
    /// when it was going to dial that same set: a waiter
    /// carrying a fresher address (DHT refresh mid-ring) must
    /// dial its own candidates, not inherit a stale set's
    /// failure without ever trying them.
    /// The `bool` marks a speculative (warm) failure: a
    /// real send queued behind a warm dial must never
    /// inherit its short-budget failure without dialing
    /// itself — that turned every warm miss into a lost
    /// first message/call attempt.
    last_failure: Option<(std::time::Instant, String, EndpointAddr, bool)>,
}

/// Published STUN reflexive state (see `Node::reflexive`).
#[derive(Debug, Default)]
struct ReflexiveState {
    addr: Option<SocketAddr>,
    /// Every sample currently published via
    /// `add_external_addr`, so a refresh can remove exactly
    /// the stale set.
    published: Vec<SocketAddr>,
    /// dial-p0: timestamped samples behind `published`
    /// (bound-socket vs ephemeral, expiry). Refresh
    /// replaces ephemeral samples and expires bound ones;
    /// it never unions stale ports into the published set.
    samples: Vec<crate::endpoints::ReflexiveSample>,
    nat_kind: crate::stun::NatMapping,
    port_allocation: crate::stun::PortAllocation,
    /// Bumped on network change. A refresh that started
    /// before the change must not re-apply the old
    /// network's samples after invalidation.
    generation: u64,
}

/// Background tasks owned by the node (STUN retry +
/// periodic reflexive refresh). Aborted on drop: the
/// periodic loop previously held an endpoint clone
/// forever, so every dropped node kept probing STUN
/// every 60 s and kept its socket alive for the life
/// of the process.
#[derive(Debug, Default)]
struct AbortOnDrop(Vec<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

pub struct Node {
    endpoint: Endpoint,
    router: Router,
    /// Behind an async mutex so `Node` is shareable (`Arc<Node>`):
    /// the app spawns one task per outbound request instead of
    /// serialising every send behind the slowest dial, while the
    /// single receiver still has exactly one consumer at a time.
    receiver: tokio::sync::Mutex<mpsc::Receiver<IncomingFrame>>,
    /// slice2: new-peer-connection events (see protocol).
    peer_event_receiver: tokio::sync::Mutex<Option<mpsc::Receiver<PeerConnectionEvent>>>,
    /// slice2: peers with a fresh user-intent mark.
    user_intent: Mutex<HashMap<EndpointId, std::time::Instant>>,
    handler: AetherProtocol,
    mode: NodeMode,
    /// Mainline DHT discovery handle, present only in
    /// `NodeMode::WithDht` when the DHT node started successfully.
    dht: Option<DhtDiscovery>,
    /// Actual bound UDP port (canonical 42420, or the ephemeral
    /// fallback when 42420 was taken). Advertised addresses carry
    /// this port — never an assumed one.
    bound_port: u16,
    /// STUN reflexive state for the canonical socket, shared
    /// with the network-change refresh task: a WiFi<->mobile
    /// handover invalidates the bind-time mapping, so the
    /// watchdog re-probes and swaps the published external
    /// addresses instead of leaving a stale reflexive address
    /// in the DHT record for the whole session.
    reflexive: std::sync::Arc<std::sync::Mutex<ReflexiveState>>,
    /// Why DHT discovery is unavailable in `WithDht` mode when
    /// `dht` is `None`: the DHT node itself failed to start (e.g.
    /// no UDP socket could be bound). `None` in any other mode.
    dht_error: Option<String>,
    /// Simultaneous outbound dial cap (battery policy).
    dial_gate: Arc<DialGate>,
    /// Warm outbound connections by peer, reused across
    /// sends. Before this pool every `send_to` paid a
    /// fresh QUIC handshake + slow-start from a 14 `KiB`
    /// initial window, so a chat burst or a chunked file
    /// re-proved the path for every frame. The protocol
    /// handler already accepts many streams per
    /// connection; reuse keeps the congestion window,
    /// RTT estimate and NAT path warm. Entries are
    /// validated on checkout (`close_reason`) and evicted
    /// on stream-open failure, with one honest redial.
    connections: Mutex<HashMap<EndpointId, Connection>>,
    /// Per-peer dial single-flight locks: parallel sends to
    /// one peer (group fan-out, media chunks, backlog sync)
    /// must share one dial, not each pay a QUIC handshake and
    /// overwrite each other's pooled connection. Weak entries
    /// are pruned when the last dialer finishes, so the map
    /// cannot grow past the peers currently being dialed.
    dial_locks: Mutex<HashMap<EndpointId, std::sync::Weak<tokio::sync::Mutex<DialSlot>>>>,
    /// Connection-manager state (generation fencing,
    /// reconnect backoff, channel-purpose gate): bumped on
    /// every network change so a dial that started on the
    /// old network cannot pool its connection afterwards.
    conn_mgr: Mutex<crate::connection_manager::ConnectionManager>,
    /// Live `UPnP`/NAT-PMP router mapping for the bound port
    /// (DHT mode only, home-Wi-Fi case): a stable public
    /// candidate published via `add_external_addr`, renewed
    /// before lease expiry, released on network change /
    /// shutdown. `None` on CGNAT/mobile data — honest, the
    /// STUN/spray/relay paths carry those.
    // slice8: generation-atomic slot store (bound + DHT +
    // rendezvous + relay-discovery + media ports).
    mapped: Arc<Mutex<crate::port_mapping::MappingSlots>>,
    /// `UPnP`/NAT-PMP/PCP user toggle (Network settings).
    port_mapping_enabled: Arc<AtomicBool>,
    /// `WebRTC` media ports to map alongside (set by app when
    /// a call binds media sockets; empty otherwise).
    media_mapping_ports: Arc<Mutex<Vec<u16>>>,
    /// slice8 R2: volunteer relay addrs fed by app discovery
    /// so dial plan Relay stage/counts are real, not empty.
    relay_candidate_addrs: Mutex<Vec<SocketAddr>>,
    /// Last connectivity-check stage per peer (see
    /// `crate::connectivity_checks`): which fallback stage
    /// the most recent dial reached, with our ICE role, so
    /// diagnostics name DIRECT/SPRAY instead of a generic
    /// dial failure. Bounded like the observed map.
    dial_stages: Mutex<HashMap<EndpointId, DialStageRecord>>,
    /// dial-p0: exact candidates that just failed a dial,
    /// demoted on the next dial instead of re-probed first.
    negative_candidates: Mutex<crate::endpoints::NegativeCandidateCache>,
    /// dial-p0 falsification: per-peer provenanced
    /// candidates carried to every dial.
    peer_candidates: Mutex<HashMap<EndpointId, Vec<crate::endpoints::ProvenancedCandidate>>>,
    /// Our identity fingerprint (64 hex), set by the app via
    /// [`Node::set_identity_fingerprint`] and published as the
    /// last user-data segment of the signed DHT record (see
    /// `crate::relay::combine_user_data_with_fingerprint`), so a
    /// peer who finds us by endpoint id alone learns the
    /// fingerprint a v2 invite would have carried. `None` until
    /// set: records then publish exactly as before.
    identity_fingerprint: Mutex<Option<String>>,
    /// STUN retry / periodic refresh tasks; aborted
    /// when the node drops (see `AbortOnDrop`).
    _reflexive_tasks: AbortOnDrop,
}

/// One peer's last dial stage (see `Node::dial_stage`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DialStageRecord {
    /// Our ICE role for that dial.
    pub role: crate::connectivity_checks::Role,
    /// Furthest fallback stage reached.
    pub stage: crate::connectivity_checks::FallbackStage,
    /// Whether that dial connected.
    pub connected: bool,
    // slice8: candidate counts + live route for diagnostics.
    /// Remote candidate counts by kind for that dial.
    pub candidates: crate::connectivity_checks::CandidateCounts,
    /// Route that carried it (or Deposit/Unknown on failure).
    pub route: crate::connectivity_checks::LiveRouteKind,
}

/// Warm-connection pool bound. Memory-safety only: each
/// entry is one QUIC connection's state, and 512 peers is
/// far beyond a phone's active conversations. Over the
/// bound, closed entries are pruned first, then arbitrary
/// live ones — an evicted peer simply redials on its
/// next send, so this never caps legitimate use.
pub const MAX_POOLED_CONNECTIONS: usize = 512;

/// Actual bound IPv4 port from the endpoint's sockets.
/// The advertised addr set can be empty (or v6-only) at
/// bind time, which made the old derivation 0 and
/// panicked announce callers indexing an empty port
/// list. Falls back to the advertised set, then 0
/// (honest unknown; announce plans handle it).
fn bound_ipv4_port(endpoint: &Endpoint) -> u16 {
    endpoint
        .bound_sockets()
        .iter()
        .find(|addr| addr.is_ipv4() && addr.port() != 0)
        .map_or_else(
            || crate::endpoints::canonical_advertise_port(&endpoint.addr()),
            SocketAddr::port,
        )
}

/// dial-p0: stamp raw STUN answers as timestamped
/// samples. `bound_socket` only for the pre-bind canonical
/// probe when the endpoint actually bound that port.
fn stamp_samples(
    addrs: &[SocketAddr],
    bound_socket: bool,
    now_millis: u64,
) -> Vec<crate::endpoints::ReflexiveSample> {
    addrs
        .iter()
        .map(|addr| crate::endpoints::ReflexiveSample {
            addr: *addr,
            observed_at_millis: now_millis,
            bound_socket,
        })
        .collect()
}

/// dial-p0: merge a fresh ephemeral probe into the sample
/// set: old ephemeral samples are replaced (their ports
/// were a throwaway socket's mappings — unioning them was
/// the port-churn/stale-base bug), bound-socket samples
/// survive only until their expiry and only when
/// `retain_bound` — a network change invalidates them
/// even on the same egress IP, because the mapping
/// belonged to the old network.
fn merge_reflexive_samples(
    old: &[crate::endpoints::ReflexiveSample],
    fresh_ephemeral: Vec<crate::endpoints::ReflexiveSample>,
    now_millis: u64,
    retain_bound: bool,
) -> Vec<crate::endpoints::ReflexiveSample> {
    let mut out: Vec<_> = if retain_bound {
        old.iter()
            .copied()
            .filter(|sample| sample.bound_socket && sample.is_fresh(now_millis))
            .collect()
    } else {
        Vec::new()
    };
    out.extend(fresh_ephemeral);
    out
}

/// Invalidate every reflexive sample synchronously on
/// network change and return the published set to
/// withdraw. Waiting for the re-probe left the old
/// network's bound sample published for the whole probe
/// (and for its full TTL when the probe went
/// unanswered). Bumps the generation so an in-flight
/// pre-change refresh cannot resurrect the old set.
fn invalidate_reflexive(state: &mut ReflexiveState) -> Vec<SocketAddr> {
    state.generation = state.generation.wrapping_add(1);
    state.addr = None;
    state.samples.clear();
    state.nat_kind = crate::stun::NatMapping::Unknown;
    state.port_allocation = crate::stun::PortAllocation::Unknown;
    std::mem::take(&mut state.published)
}

/// One ephemeral STUN re-probe + published-set swap, shared
/// by the network-change hook and the periodic refresh.
/// Ephemeral, never canonical: the endpoint already holds
/// 42420, so a canonical probe socket fails `EADDRINUSE`
/// deterministically. The samples still reveal the current
/// egress IP and allocator step; the derived
/// `egress:bound_port` candidate is cone-exact and the
/// raw samples feed a dialer's port prediction. An
/// unanswered probe keeps only the still-fresh subset:
/// partial expiry withdraws exactly the expired
/// addresses instead of re-signing them until every
/// sample has expired. A network change during the
/// probe fences the result by generation.
async fn refresh_reflexive(
    endpoint: &Endpoint,
    reflexive: &std::sync::Arc<std::sync::Mutex<ReflexiveState>>,
    bound_port: u16,
    reason: &str,
) {
    let generation = reflexive.lock().map_or(0, |state| state.generation);
    let probed =
        crate::stun::discover_reflexive_ephemeral_classified(Duration::from_millis(2500)).await;
    let now = now_millis();
    let Some(probed) = probed else {
        let stale = reflexive.lock().map_or_else(
            |_| Vec::new(),
            |mut state| {
                if state.generation != generation {
                    return Vec::new();
                }
                let fresh =
                    crate::endpoints::publishable_reflexive(&state.samples, bound_port, now);
                let stale = crate::endpoints::reflexive_withdrawals(&state.published, &fresh);
                if !stale.is_empty() || fresh.len() != state.published.len() {
                    state.addr = fresh.first().copied();
                    state.samples.retain(|sample| sample.is_fresh(now));
                    state.published = fresh;
                }
                stale
            },
        );
        for addr in &stale {
            endpoint.remove_external_addr(addr).await;
        }
        if stale.is_empty() {
            warn!("{reason}: STUN re-probe unanswered, keeping fresh reflexive subset");
        } else {
            warn!("{reason}: STUN re-probe unanswered; withdrew expired reflexive {stale:?}");
        }
        return;
    };
    let mut raw = probed.samples.clone();
    if raw.is_empty() {
        raw.push(probed.addr);
    }
    // dial-p0: ephemeral samples replace, never union;
    // network change retains no bound sample.
    let Some(samples) = reflexive.lock().ok().and_then(|state| {
        (state.generation == generation).then(|| {
            merge_reflexive_samples(
                &state.samples,
                stamp_samples(&raw, false, now),
                now,
                reason != "network change",
            )
        })
    }) else {
        return;
    };
    let fresh = crate::endpoints::publishable_reflexive(&samples, bound_port, now);
    for addr in &fresh {
        endpoint.add_external_addr(*addr).await;
    }
    let applied = reflexive.lock().ok().and_then(|mut state| {
        if state.generation != generation {
            return None;
        }
        state.addr = fresh.first().copied();
        state.samples = samples;
        state.nat_kind = probed.nat;
        state.port_allocation = probed.allocation;
        Some(std::mem::replace(&mut state.published, fresh.clone()))
    });
    let Some(stale) = applied else {
        // Network changed while publishing: withdraw
        // anything the invalidation did not already own.
        let current = reflexive
            .lock()
            .map_or_else(|_| Vec::new(), |state| state.published.clone());
        for addr in crate::endpoints::reflexive_withdrawals(&fresh, &current) {
            endpoint.remove_external_addr(&addr).await;
        }
        return;
    };
    for addr in crate::endpoints::reflexive_withdrawals(&stale, &fresh) {
        endpoint.remove_external_addr(&addr).await;
    }
    info!(
        "{reason}: reflexive refreshed to {:?} (NAT {:?})",
        fresh.first(),
        probed.nat
    );
}

/// Background router-mapping lifecycle (slice8): PCP /
/// NAT-PMP / `UPnP` for the bound port plus auxiliary ports
/// (DHT, rendezvous, relay-discovery, `WebRTC` media).
/// Only a *public* bound-port mapping is published via
/// `add_external_addr`; a private/CGNAT external address
/// (double NAT) is kept in the slot for status/demoted
/// ranking but never advertised first. Installs are
/// generation-atomic (`MappingSlots`): a task from before
/// a network change cannot resurrect a stale mapping.
fn spawn_port_mapping(
    endpoint: Endpoint,
    mapped: Arc<Mutex<crate::port_mapping::MappingSlots>>,
    enabled: Arc<AtomicBool>,
    media_ports: Arc<Mutex<Vec<u16>>>,
    bound_port: u16,
) {
    if bound_port == 0 {
        // No proven bound port: mapping port 0 (or an
        // assumed canonical port) would forward to a
        // socket nobody holds.
        return;
    }
    let my_generation = mapped.lock().map_or(0, |slots| slots.generation());
    tokio::spawn(async move {
        loop {
            if !enabled.load(Ordering::SeqCst)
                || mapped
                    .lock()
                    .map_or(true, |slots| slots.generation() != my_generation)
            {
                return;
            }
            let gateway = crate::port_mapping::default_gateway_ipv4();
            let client =
                crate::port_mapping::lan_client_for(gateway, &crate::discovery::local_ipv4_addrs());
            let mut ports = vec![bound_port];
            let media = media_ports
                .lock()
                .map_or_else(|_| Vec::new(), |g| g.clone());
            for port in crate::port_mapping::auxiliary_mapping_ports(&media) {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
            let managed_list = if client.is_some() {
                crate::port_mapping::map_ports_managed(
                    gateway,
                    client,
                    &ports,
                    Duration::from_secs(6),
                )
                .await
            } else {
                Vec::new()
            };
            if managed_list.is_empty() {
                tokio::time::sleep(Duration::from_secs(120)).await;
                continue;
            }
            let mut live: Vec<crate::port_mapping::ManagedMapping> = Vec::new();
            for managed in managed_list {
                let external = managed.mapping.external;
                let publish = managed.mapping.internal_port == bound_port
                    && managed.mapping.external_class().is_publishable();
                let installed = mapped
                    .lock()
                    .is_ok_and(|mut slots| slots.install(my_generation, managed.clone()));
                if !installed {
                    managed.unmap().await;
                    return;
                }
                if publish {
                    endpoint.add_external_addr(external).await;
                }
                info!(
                    "router port mapping {} -> {external} via {:?} class={} (lease {}s)",
                    managed.mapping.internal_port,
                    managed.mapping.protocol,
                    managed.mapping.external_class().code(),
                    managed.mapping.lease_secs
                );
                live.push(managed);
            }
            if !renew_port_mappings(
                &endpoint,
                &mapped,
                &enabled,
                my_generation,
                bound_port,
                live,
            )
            .await
            {
                return;
            }
        }
    });
}

// Renewal loop: renew all mappings at the shortest delay.
// Returns `true` when every mapping died and the caller
// should re-map from scratch, `false` when the task must
// stop (disabled, stale generation, install refused).
async fn renew_port_mappings(
    endpoint: &Endpoint,
    mapped: &Arc<Mutex<crate::port_mapping::MappingSlots>>,
    enabled: &Arc<AtomicBool>,
    my_generation: u64,
    bound_port: u16,
    mut live: Vec<crate::port_mapping::ManagedMapping>,
) -> bool {
    // Renewal loop: renew all at the shortest delay.
    loop {
        let delay = live
            .iter()
            .map(|m| m.mapping.renewal_delay())
            .min()
            .unwrap_or(Duration::from_secs(120));
        tokio::time::sleep(delay).await;
        if !enabled.load(Ordering::SeqCst)
            || mapped
                .lock()
                .map_or(true, |slots| slots.generation() != my_generation)
        {
            return false;
        }
        let mut survivors = Vec::new();
        for mut managed in live {
            let old_external = managed.mapping.external;
            if let Some(now_external) = managed.renew(Duration::from_secs(6)).await {
                let installed = mapped
                    .lock()
                    .is_ok_and(|mut slots| slots.install(my_generation, managed.clone()));
                if !installed {
                    managed.unmap().await;
                    return false;
                }
                if managed.mapping.internal_port == bound_port {
                    if managed.mapping.external_class().is_publishable() {
                        endpoint.add_external_addr(now_external).await;
                    }
                    if now_external != old_external {
                        endpoint.remove_external_addr(&old_external).await;
                    }
                }
                survivors.push(managed);
            } else {
                warn!(
                    "router port mapping renewal failed for {}; withdrawing {old_external}",
                    managed.mapping.internal_port
                );
                if let Ok(mut slots) = mapped.lock() {
                    slots.remove_if(managed.mapping.internal_port, old_external);
                }
                if managed.mapping.internal_port == bound_port {
                    endpoint.remove_external_addr(&old_external).await;
                }
            }
        }
        live = survivors;
        if live.is_empty() {
            return true;
        }
    }
}

// slice2: remote-candidate classification lives in
// `endpoints::unify_candidates` (scope-based: private /
// loopback / link-local / ULA / CGNAT demoted, global
// reflexive, predicted/relay by caller). The former
// node-local classifier duplicated it with weaker scope
// rules (no CGNAT/ULA demotion) and had no caller; removed
// rather than wired into a second, divergent path.

/// A dial expressed as a connectivity-check plan: ICE role
/// (deterministic from both endpoint ids), candidate pairs
/// in priority order, and the exact/spray address sets the
/// stages dial. iroh still probes paths inside one
/// `connect` call; the plan orders the exact set by pair
/// priority, decides the simultaneous-open spray timing by
/// role, and names the stage diagnostics report — the
/// coordination layer the flat address list lacked.
struct DialPlan {
    role: crate::connectivity_checks::Role,
    session: crate::connectivity_checks::FallbackPlan, // slice8
    exact: Vec<SocketAddr>,
}

/// The remote address sets one dial plan is built from:
/// ranked candidates, the exact dial set (canonical-port
/// variants included), predicted spray addresses, the
/// peer's mapped address when provenance is known, and
/// consented relay addresses (last resort).
struct RemoteDialSets<'a> {
    ranked: &'a [SocketAddr],
    candidates: &'a [SocketAddr],
    predicted: &'a [SocketAddr],
    mapped_remote: Option<SocketAddr>,
    relay_addrs: &'a [SocketAddr],
}

/// Order `addrs` by the check pairs the plan selected
/// (remote address, pair-priority order), appending any
/// address the plan did not pair (no local candidate to
/// pair it with) in its original ranked order. This is
/// what makes `next_checks` load-bearing in the dial
/// path instead of discarded bookkeeping: iroh probes
/// paths in candidate order, so check order is wire order.
fn order_by_checks(
    checks: &[crate::connectivity_checks::CandidatePair],
    addrs: &[SocketAddr],
) -> Vec<SocketAddr> {
    let mut ordered: Vec<SocketAddr> = Vec::with_capacity(addrs.len());
    for check in checks {
        if addrs.contains(&check.remote.addr) && !ordered.contains(&check.remote.addr) {
            ordered.push(check.remote.addr);
        }
    }
    for addr in addrs {
        if !ordered.contains(addr) {
            ordered.push(*addr);
        }
    }
    ordered
}

/// Spray dial endpoint: predicted ports first in check
/// order, then the freshest exact head.
fn spray_endpoint(
    peer: EndpointId,
    relay_urls: &[RelayUrl],
    predicted: &[SocketAddr],
    ranked: &[SocketAddr],
) -> EndpointAddr {
    let mut dial = EndpointAddr::new(peer);
    for relay in relay_urls.iter().take(16) {
        dial = dial.with_relay_url(relay.clone());
    }
    for socket in predicted.iter().take(crate::endpoints::MAX_SPRAY_PATHS) {
        dial = dial.with_ip_addr(*socket);
    }
    for socket in ranked.iter().take(crate::endpoints::MAX_SPRAY_EXACT_HEAD) {
        dial = dial.with_ip_addr(*socket);
    }
    dial
}

/// Rank the dial set with observed routes stamped at
/// their real last-seen time. `endpoints::rank_dial_set`
/// takes bare observed addresses and stamps them at dial
/// time, so a route observed 9 minutes ago ranked as
/// just-proven and outlived its 10-minute TTL in the
/// ranker; this mirrors its merge (registered provenance
/// kept, bare claimed = Stored unknown-age, DHT scope
/// rules when any registered claim is signed/rendezvous)
/// with the honest stamp. Keep the two merges in step.
fn rank_dial_candidates(
    observed: &[(SocketAddr, u64)],
    claimed: &[SocketAddr],
    registered: &[crate::endpoints::ProvenancedCandidate],
    local_ipv4: &[std::net::Ipv4Addr],
    now_millis: u64,
) -> Vec<crate::endpoints::ProvenancedCandidate> {
    use crate::endpoints::{AddrSource, CandidateProvenance, ProvenancedCandidate};
    let source = if registered.iter().any(|c| {
        matches!(
            c.provenance,
            CandidateProvenance::SignedRecord | CandidateProvenance::Rendezvous
        )
    }) {
        AddrSource::Dht
    } else {
        AddrSource::Invite
    };
    let mut all: Vec<ProvenancedCandidate> = Vec::new();
    all.extend(observed.iter().map(|(addr, seen_at)| {
        ProvenancedCandidate::new(*addr, CandidateProvenance::Observed, *seen_at)
    }));
    all.extend(registered.iter().copied());
    all.extend(
        claimed
            .iter()
            .map(|addr| ProvenancedCandidate::new(*addr, CandidateProvenance::Stored, 0)),
    );
    crate::endpoints::rank_provenanced(
        all,
        now_millis,
        source,
        local_ipv4,
        crate::endpoints::MAX_RANKED_DIAL_CANDIDATES,
    )
}

fn build_dial_plan(
    local_id: &[u8],
    remote_id: &[u8],
    local: &[crate::connectivity_checks::Candidate],
    remote: &RemoteDialSets<'_>,
    now_millis: u64,
) -> DialPlan {
    use crate::connectivity_checks::{CheckSession, FallbackPlan, form_pairs, role_for};
    let role = role_for(local_id, remote_id);
    // slice8: unified candidate model (scope-classified,
    // demoted double-NAT/CGNAT, predicted, relay last).
    // Pairs form over the exact dial set (`candidates`),
    // not bare `ranked`: canonical-port variants live only
    // in `candidates`, so pairing from `ranked` gave every
    // variant priority 0 and the exact sort sank the
    // reserved variants behind the whole ranked tail —
    // the restarted-peer-on-42420 route starved again.
    // Index preference in `unify_candidates` now keeps a
    // variant right behind the exact head it derives
    // from. `ranked` is the fallback when no exact set
    // was built.
    let remote_set = if remote.candidates.is_empty() {
        remote.ranked
    } else {
        remote.candidates
    };
    let remote_candidates = crate::endpoints::unify_candidates(
        remote_set,
        remote.mapped_remote,
        remote.predicted,
        remote.relay_addrs,
    ); // slice8 R2
    let pairs = form_pairs(role, local, &remote_candidates, 96);
    let mut exact: Vec<SocketAddr> = remote.candidates.to_vec();
    let best_priority = |addr: &SocketAddr| {
        pairs
            .iter()
            .filter(|pair| pair.remote.addr == *addr)
            .map(|pair| pair.priority)
            .max()
            .unwrap_or(0)
    };
    exact.sort_by_key(|addr| std::cmp::Reverse(best_priority(addr)));
    DialPlan {
        role,
        session: FallbackPlan::new(CheckSession::new(role, pairs), now_millis),
        exact,
    }
}

/// Simultaneous-open spray timing by role, derived from
/// the coordinated epoch window
/// (`connectivity_checks::simultaneous_window`) instead of
/// ad-hoc literals: the exact dial starts at our window
/// offset, so spray starts at `offset - head_start` —
/// immediately for the controlled side (its burst must
/// open NAT filtering before the controlling side's checks
/// land) and one head-start later for the controlling
/// side, still inside the shared window and close to the
/// happy-eyeballs delay so a working exact path on a cone
/// NAT wins before spray traffic is sent. Both sides
/// derive opposite roles from the same id pair, so the
/// asymmetry needs no round trip. The app's coordinated
/// punch scheduler aligns dial starts to epoch boundaries
/// plus these same offsets; this delay is the intra-dial half
/// of that coordination.
fn spray_delay(role: crate::connectivity_checks::Role) -> Duration {
    use crate::connectivity_checks::{CONTROLLED_HEAD_START_MILLIS, simultaneous_window};
    let offset = simultaneous_window(role).start_offset_millis;
    Duration::from_millis(offset.saturating_sub(CONTROLLED_HEAD_START_MILLIS))
        .min(SPRAY_HAPPY_EYEBALLS_DELAY)
}

/// Router port-mapping handles created at bind time and
/// owned by [`Node`] for the node's lifetime: the mapping
/// slot store, the user toggle, and the `WebRTC` media
/// ports mapped alongside the bound port.
struct PortMappingHandles {
    mapped: Arc<Mutex<crate::port_mapping::MappingSlots>>,
    enabled: Arc<AtomicBool>,
    media_ports: Arc<Mutex<Vec<u16>>>,
}

impl Node {
    async fn bind(
        mode: NodeMode,
        secret: Option<SecretKey>,
        cached_bootstrap: &[String],
    ) -> Result<Self> {
        Self::bind_network(mode, secret, cached_bootstrap, &[], true, None, false).await
    }

    /// Bind in `mode` with the app's cached inbound trust
    /// gate installed before the router spawns, so the very
    /// first inbound connection is already gated (banned /
    /// only-accepted peers never learn a route). `secret`
    /// is `None` only for the opt-in n0 mode's ephemeral
    /// identity, matching [`Self::bind_with_n0`].
    ///
    /// # Errors
    /// Returns an error if the endpoint cannot bind.
    pub async fn bind_with_trust_gate(
        mode: NodeMode,
        secret: Option<SecretKey>,
        cached_bootstrap: &[String],
        trust_gate: InboundTrustGate,
    ) -> Result<Self> {
        Self::bind_network(
            mode,
            secret,
            cached_bootstrap,
            &[],
            true,
            Some(trust_gate),
            false,
        )
        .await
    }

    // slice8: bind with user custom bootstrap + UPnP toggle.
    async fn bind_network(
        mode: NodeMode,
        secret: Option<SecretKey>,
        cached_bootstrap: &[String],
        custom_bootstrap: &[String],          // slice8
        port_mapping_enabled: bool,           // slice8
        trust_gate: Option<InboundTrustGate>, // slice2
        hidden_presence: bool,                // slice1
    ) -> Result<Self> {
        let (handler, receiver, relay_url) = Self::bind_handler(&mode, trust_gate)?;
        let (nat_kind, port_allocation, reflexive_samples, reflexive) =
            Self::probe_bind_reflexive(&mode).await;
        let (endpoint, bound_port) =
            Self::bind_endpoint_canonical(&mode, secret.as_ref(), relay_url.as_ref()).await?;
        // Publish reflexive candidates for the socket the
        // endpoint actually holds. On the canonical port the
        // probe mapped that very socket, so the samples are
        // exact. On ephemeral fallback the samples mapped a
        // different (now closed) socket; publishing them raw
        // would advertise a dead port, and publishing nothing
        // (the old behaviour) left a private/CGNAT-only DHT
        // record no remote peer could dial all session. The
        // derived `egress_ip:bound_port` candidate is exact
        // under cone / port-preserved NAT, and the samples
        // still feed a dialer's port prediction.
        let (published_reflexive, reflexive_samples_stamped, reflexive_addr) =
            Self::publish_reflexive_candidates(
                &endpoint,
                &reflexive_samples,
                reflexive,
                bound_port,
            )
            .await;
        // In DHT mode, attach one shared DHT node to the endpoint.
        // The endpoint's address-lookup services publish our current
        // addresses to it automatically (including on every address
        // change — `add` publishes the last-known data immediately),
        // and `Node::find_peer` resolves through the same handle, so
        // there is exactly one DHT node per process. If the DHT node
        // itself cannot start (no UDP socket), the node still binds:
        // direct dial and invites keep working, and
        // `dht_status` reports the failure honestly instead of the
        // bind failing or the DHT silently pretending to work.
        let (dht, dht_error) = Self::attach_dht_discovery(
            &mode,
            &endpoint,
            cached_bootstrap,
            custom_bootstrap,
            hidden_presence,
        );
        let reflexive_state = std::sync::Arc::new(std::sync::Mutex::new(ReflexiveState {
            addr: reflexive_addr,
            published: published_reflexive.clone(),
            samples: reflexive_samples_stamped, // dial-p0
            nat_kind,
            port_allocation,
            generation: 0,
        }));
        let reflexive_tasks = Self::spawn_reflexive_tasks(
            &mode,
            &endpoint,
            &reflexive_state,
            bound_port,
            published_reflexive.is_empty(),
        );
        let port_mapping =
            Self::bind_port_mapping(&mode, &endpoint, bound_port, port_mapping_enabled);
        let router = Router::builder(endpoint.clone())
            .accept(ALPN, handler.clone())
            .spawn();
        Ok(Self {
            endpoint,
            router,
            receiver: tokio::sync::Mutex::new(receiver),
            peer_event_receiver: tokio::sync::Mutex::new(handler.take_peer_event_receiver()),
            user_intent: Mutex::new(HashMap::new()),
            handler,
            mode,
            dht,
            bound_port,
            reflexive: reflexive_state,
            dht_error,
            dial_gate: Arc::new(DialGate::new(DEFAULT_MAX_CONCURRENT_DIALS)),
            connections: Mutex::new(HashMap::new()),
            conn_mgr: Mutex::new(crate::connection_manager::ConnectionManager::new()),
            dial_locks: Mutex::new(HashMap::new()),
            mapped: port_mapping.mapped,
            port_mapping_enabled: port_mapping.enabled,
            media_mapping_ports: port_mapping.media_ports,
            relay_candidate_addrs: Mutex::new(Vec::new()),
            dial_stages: Mutex::new(HashMap::new()),
            negative_candidates: Mutex::new(crate::endpoints::NegativeCandidateCache::default()), // dial-p0
            peer_candidates: Mutex::new(HashMap::new()),
            identity_fingerprint: Mutex::new(None),
            _reflexive_tasks: AbortOnDrop(reflexive_tasks),
        })
    }

    // Protocol handler with the trust gate installed before
    // the router spawns, plus the validated custom relay map
    // (see `bind_network`).
    fn bind_handler(
        mode: &NodeMode,
        trust_gate: Option<InboundTrustGate>,
    ) -> Result<(
        AetherProtocol,
        mpsc::Receiver<IncomingFrame>,
        Option<RelayMap>,
    )> {
        let (handler, receiver) = AetherProtocol::new(128);
        // slice2: gate installed before the router spawns
        // (handler clones share it), so no inbound
        // connection can slip in ungated during bind.
        if let Some(gate) = trust_gate {
            handler.set_trust_gate(gate);
        }
        // Validate the relay URL before any network contact, so
        // a malformed URL fails without probing anything.
        let relay_url = match mode {
            NodeMode::CustomRelay { url } => Some(relay_map_for(url)?),
            _ => None,
        };
        Ok((handler, receiver, relay_url))
    }

    // Router port-mapping slot store + toggle + media ports,
    // spawning the mapping task in DHT mode when enabled
    // (see `bind_network`).
    fn bind_port_mapping(
        mode: &NodeMode,
        endpoint: &Endpoint,
        bound_port: u16,
        enabled: bool,
    ) -> PortMappingHandles {
        // Router port mapping (UPnP IGD / NAT-PMP), DHT mode
        // only like STUN: on home Wi-Fi this publishes a
        // stable public candidate (`egress:42420` the router
        // actually forwards) instead of relying on
        // hole-punch timing against a cone NAT we own. The
        // task renews before lease expiry and re-discovers
        // after failure; network change fences it by
        // generation. CGNAT/mobile data finds no IGD and
        // honestly publishes nothing extra.
        // slice8: slot store + toggle + media ports.
        let mapped: Arc<Mutex<crate::port_mapping::MappingSlots>> =
            Arc::new(Mutex::new(crate::port_mapping::MappingSlots::new()));
        let port_mapping_enabled = Arc::new(AtomicBool::new(enabled));
        let media_mapping_ports: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
        if *mode == NodeMode::WithDht && port_mapping_enabled.load(Ordering::SeqCst) {
            spawn_port_mapping(
                endpoint.clone(),
                Arc::clone(&mapped),
                Arc::clone(&port_mapping_enabled),
                Arc::clone(&media_mapping_ports),
                bound_port,
            );
        }
        PortMappingHandles {
            mapped,
            enabled: port_mapping_enabled,
            media_ports: media_mapping_ports,
        }
    }

    // Spawn the bind-time reflexive background tasks: the
    // one-shot retry when nothing was published, plus the
    // periodic refresh (see `bind_network`).
    fn spawn_reflexive_tasks(
        mode: &NodeMode,
        endpoint: &Endpoint,
        reflexive_state: &Arc<Mutex<ReflexiveState>>,
        bound_port: u16,
        published_empty: bool,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let mut reflexive_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        // One-shot bind-time STUN is not enough: a cold DNS
        // lookup past the 1.5 s budget used to leave a
        // private/CGNAT-only DHT record for the whole session
        // (online on the rendezvous DHT, undialable by QUIC,
        // contact requests never arriving). Retry in the
        // background from an ephemeral socket — the endpoint
        // holds the canonical port now, so an exact re-probe
        // cannot bind — and publish the derived candidates
        // the moment a probe answers. Bounded attempts; the
        // network-change hook re-probes after that.
        if *mode == NodeMode::WithDht && published_empty {
            reflexive_tasks.push(Self::spawn_reflexive_retry(
                endpoint,
                reflexive_state,
                bound_port,
            ));
        }
        // Periodic reflexive refresh: bind-time STUN samples
        // were the only ones ever published, but a carrier
        // NAT mapping idles out in 30-120 s and the allocator
        // moves on — minutes after launch the DHT record and
        // every rendezvous announce carried sample ports no
        // mapping backed any more, so a peer's exact dial and
        // its port-prediction window both aimed at where the
        // allocator *was*, not where it is (DIAL_FAILED with
        // both phones online). Re-probe every 60 s so the
        // published egress/step samples stay inside one
        // mapping lifetime of reality. Six small UDP probes a
        // minute; DHT mode only, like every STUN contact.
        if *mode == NodeMode::WithDht {
            let endpoint = endpoint.clone();
            let reflexive_state = reflexive_state.clone();
            reflexive_tasks.push(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    refresh_reflexive(&endpoint, &reflexive_state, bound_port, "periodic").await;
                }
            }));
        }
        reflexive_tasks
    }

    // Publish reflexive candidates for the socket the
    // endpoint actually holds (see `bind_network`).
    async fn publish_reflexive_candidates(
        endpoint: &Endpoint,
        reflexive_samples: &[SocketAddr],
        reflexive: Option<SocketAddr>,
        bound_port: u16,
    ) -> (
        Vec<SocketAddr>,
        Vec<crate::endpoints::ReflexiveSample>,
        Option<SocketAddr>,
    ) {
        let mut published_reflexive: Vec<SocketAddr> = Vec::new();
        let mut raw_samples = reflexive_samples.to_vec();
        if raw_samples.is_empty()
            && let Some(addr) = reflexive
        {
            raw_samples.push(addr);
        }
        // dial-p0: bound-socket samples only when the
        // endpoint bound the probed canonical port; on
        // ephemeral fallback the raw samples are another
        // socket's mappings and only the derived candidate
        // publishes.
        let reflexive_samples_stamped = stamp_samples(
            &raw_samples,
            bound_port == crate::endpoints::CANONICAL_PORT,
            now_millis(),
        );
        for addr in crate::endpoints::publishable_reflexive(
            &reflexive_samples_stamped,
            bound_port,
            now_millis(),
        ) {
            endpoint.add_external_addr(addr).await;
            published_reflexive.push(addr);
        }
        let reflexive_addr = published_reflexive.first().copied();
        (
            published_reflexive,
            reflexive_samples_stamped,
            reflexive_addr,
        )
    }
    // Attach the shared DHT node in DHT mode; a DHT
    // start/attach failure still binds the node and is
    // reported via `dht_error` (see `bind_network`).
    fn attach_dht_discovery(
        mode: &NodeMode,
        endpoint: &Endpoint,
        cached_bootstrap: &[String],
        custom_bootstrap: &[String],
        hidden_presence: bool,
    ) -> (Option<DhtDiscovery>, Option<String>) {
        let (dht, dht_error) = if *mode == NodeMode::WithDht {
            // slice1: gate born hidden inside construction
            // from persisted settings — `add` below publishes
            // immediately and must already see listen-only.
            match DhtDiscovery::with_secret_cached_and_custom(
                endpoint.secret_key().clone(),
                cached_bootstrap,
                custom_bootstrap,
                hidden_presence,
            ) {
                Ok(dht) => match endpoint.address_lookup() {
                    Ok(services) => {
                        services.add(dht.clone());
                        dht.publish(&endpoint_data_for(&endpoint.addr()));
                        (Some(dht), None)
                    }
                    Err(e) => {
                        let reason =
                            format!("DHT node started but could not attach to endpoint: {e}");
                        warn!("{reason}");
                        (None, Some(reason))
                    }
                },
                Err(e) => {
                    let reason = format!("DHT node failed to start: {e}");
                    warn!("{reason}");
                    (None, Some(reason))
                }
            }
        } else {
            (None, None)
        };
        (dht, dht_error)
    }
    // STUN before bind (DHT mode only); see `bind_network`.
    async fn probe_bind_reflexive(
        mode: &NodeMode,
    ) -> (
        crate::stun::NatMapping,
        crate::stun::PortAllocation,
        Vec<SocketAddr>,
        Option<SocketAddr>,
    ) {
        // STUN before bind (DHT mode only): probe from the
        // canonical port so the NAT mapping matches the socket
        // iroh is about to bind. Local mode contacts nobody.
        let probed = if *mode == NodeMode::WithDht {
            crate::stun::discover_reflexive_canonical_classified(Duration::from_millis(1500)).await
        } else {
            None
        };
        let nat_kind = probed
            .as_ref()
            .map_or(crate::stun::NatMapping::Unknown, |r| r.nat);
        let port_allocation = probed
            .as_ref()
            .map_or(crate::stun::PortAllocation::Unknown, |r| r.allocation);
        let reflexive_samples: Vec<SocketAddr> =
            probed.as_ref().map_or_else(Vec::new, |r| r.samples.clone());
        let reflexive = probed.map(|r| r.addr);
        if let Some(addr) = reflexive {
            info!("STUN reflexive address {addr} (canonical port mapping, NAT {nat_kind:?})");
            if nat_kind == crate::stun::NatMapping::Symmetric {
                warn!(
                    "symmetric NAT (CGNAT): reflexive port changes per destination; \
                     direct hole-punch may fail, peer-relay/LAN fallback needed"
                );
            }
        }
        (nat_kind, port_allocation, reflexive_samples, reflexive)
    }
    // Canonical-port endpoint bind with ephemeral fallback.
    async fn bind_endpoint_canonical(
        mode: &NodeMode,
        secret: Option<&SecretKey>,
        relay_url: Option<&RelayMap>,
    ) -> Result<(Endpoint, u16)> {
        let make_builder = |secret: Option<&SecretKey>| {
            let mut builder = match mode {
                NodeMode::WithN0Relay => Endpoint::builder(presets::N0),
                _ => Endpoint::builder(presets::Minimal),
            };
            builder = builder
                .alpns(vec![ALPN.to_vec()])
                .transport_config(crate::transport::aether_transport_config());
            if let Some(key) = secret {
                builder = builder.secret_key(key.clone());
            }
            match mode {
                NodeMode::Local | NodeMode::WithDht => builder.relay_mode(RelayMode::Disabled),
                NodeMode::WithN0Relay => builder,
                NodeMode::CustomRelay { .. } => builder.relay_mode(RelayMode::Custom(
                    relay_url.cloned().expect("validated above"),
                )),
            }
        };
        // Canonical bind first: stable port across restarts keeps
        // DHT records, invites and known-peer entries valid.
        // IPv6 is optional (not every network has it); IPv4 is
        // required for the canonical attempt to count.
        let canonical = make_builder(secret)
            .clear_ip_transports()
            .bind_addr(SocketAddr::from((
                std::net::Ipv4Addr::UNSPECIFIED,
                crate::endpoints::CANONICAL_PORT,
            )))
            .and_then(|builder| {
                builder.bind_addr_with_opts(
                    SocketAddr::from((
                        std::net::Ipv6Addr::UNSPECIFIED,
                        crate::endpoints::CANONICAL_PORT,
                    )),
                    BindOpts::default().set_is_required(false),
                )
            });
        let (endpoint, bound_port) = match canonical {
            Ok(builder) => match builder.bind().await {
                Ok(endpoint) => {
                    let port = bound_ipv4_port(&endpoint);
                    let port = if port == 0 {
                        crate::endpoints::CANONICAL_PORT
                    } else {
                        port
                    };
                    (endpoint, port)
                }
                Err(e) => {
                    warn!(
                        "canonical port {} unavailable ({e}); falling back to ephemeral port — advertised addresses will carry the actual port",
                        crate::endpoints::CANONICAL_PORT
                    );
                    let endpoint = make_builder(secret)
                        .bind()
                        .await
                        .map_err(|e| P2pError::Transport(e.to_string()))?;
                    let port = bound_ipv4_port(&endpoint);
                    (endpoint, port)
                }
            },
            Err(e) => {
                warn!("canonical bind setup failed ({e}); using ephemeral port");
                let endpoint = make_builder(secret)
                    .bind()
                    .await
                    .map_err(|e| P2pError::Transport(e.to_string()))?;
                let port = bound_ipv4_port(&endpoint);
                (endpoint, port)
            }
        };
        Ok((endpoint, bound_port))
    }
    // Background STUN retry when bind-time probing found
    // no reflexive candidate (see `bind_network`).
    fn spawn_reflexive_retry(
        endpoint: &Endpoint,
        reflexive_state: &Arc<Mutex<ReflexiveState>>,
        bound_port: u16,
    ) -> tokio::task::JoinHandle<()> {
        let endpoint = endpoint.clone();
        let reflexive_state = reflexive_state.clone();
        tokio::spawn(async move {
            for delay_secs in [2_u64, 5, 15, 30, 60] {
                tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                let generation = reflexive_state.lock().map_or(0, |state| state.generation);
                let Some(probed) = crate::stun::discover_reflexive_ephemeral_classified(
                    Duration::from_millis(2500),
                )
                .await
                else {
                    continue;
                };
                let mut raw = probed.samples.clone();
                if raw.is_empty() {
                    raw.push(probed.addr);
                }
                // Ephemeral retry publishes derived +
                // fresh evidence samples, stamped.
                let now = now_millis();
                let samples = stamp_samples(&raw, false, now);
                let fresh = crate::endpoints::publishable_reflexive(&samples, bound_port, now);
                if fresh.is_empty() {
                    continue;
                }
                // Generation fence + never overwrite a
                // set a refresh already published.
                let applied = reflexive_state.lock().is_ok_and(|mut state| {
                    if state.generation != generation || !state.published.is_empty() {
                        return false;
                    }
                    state.addr = fresh.first().copied();
                    state.published.clone_from(&fresh);
                    state.samples = samples;
                    state.nat_kind = probed.nat;
                    state.port_allocation = probed.allocation;
                    true
                });
                if !applied {
                    return;
                }
                for addr in &fresh {
                    endpoint.add_external_addr(*addr).await;
                }
                info!(
                    "STUN retry published reflexive candidate(s) {fresh:?} (NAT {:?})",
                    probed.nat
                );
                return;
            }
            warn!("STUN retries exhausted; no reflexive candidate published this session");
        })
    }

    /// Bind a local-only node (default, no server).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn bind_local() -> Result<Self> {
        Self::bind(NodeMode::Local, None, &[]).await
    }

    /// Bind a local-only node with a persistent secret key.
    /// The secret must be loaded from encrypted storage; a fresh key
    /// is generated by the caller if none exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn bind_local_with_key(secret: SecretKey) -> Result<Self> {
        Self::bind(NodeMode::Local, Some(secret), &[]).await
    }

    /// Bind with iroh's public relay/lookup (opt-in, see `NodeMode`).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn bind_with_n0() -> Result<Self> {
        Self::bind(NodeMode::WithN0Relay, None, &[]).await
    }

    /// Bind with a user-run relay instead of n0's.
    ///
    /// The relay URL is validated (it must be an `http(s)` URL with a
    /// host) and wired as a custom `RelayMap` via
    /// `RelayMode::Custom`, so the endpoint uses only that relay for
    /// NAT traversal. The relay forwards encrypted QUIC packets only.
    ///
    /// # Errors
    ///
    /// Returns `InvalidAddress` for a malformed relay URL, or a
    /// transport error if the endpoint cannot bind.
    pub async fn bind_with_relay(relay_url: &str) -> Result<Self> {
        Self::bind(
            NodeMode::CustomRelay {
                url: relay_url.to_string(),
            },
            None,
            &[],
        )
        .await
    }

    /// Bind with a user-run relay and a persistent secret key.
    ///
    /// # Errors
    ///
    /// Returns `InvalidAddress` for a malformed relay URL, or a
    /// transport error if the endpoint cannot bind.
    pub async fn bind_with_relay_and_key(relay_url: &str, secret: SecretKey) -> Result<Self> {
        Self::bind(
            NodeMode::CustomRelay {
                url: relay_url.to_string(),
            },
            Some(secret),
            &[],
        )
        .await
    }

    /// Bind a node with mainline DHT discovery (see `NodeMode::WithDht`
    /// and `crate::dht`): direct + LAN, no relay, no n0 servers, and
    /// our direct addresses published as a signed pkarr record to
    /// the `BitTorrent` mainline DHT so any peer can find us by
    /// endpoint id. If the DHT node itself cannot start, the node
    /// still binds and [`Node::dht_status`] reports the failure —
    /// direct dial and invites keep working.
    ///
    /// # Errors
    ///
    /// Returns an error if the endpoint cannot bind.
    pub async fn bind_with_dht() -> Result<Self> {
        Self::bind(NodeMode::WithDht, None, &[]).await
    }

    /// Bind a node with mainline DHT discovery and a persistent
    /// secret key. The secret must be loaded from encrypted
    /// storage; a fresh key is generated by the caller if none
    /// exists. The same key signs the published DHT record, so
    /// the record is verifiably ours.
    ///
    /// # Errors
    ///
    /// Returns an error if the endpoint cannot bind.
    pub async fn bind_with_dht_and_key(secret: SecretKey) -> Result<Self> {
        Self::bind(NodeMode::WithDht, Some(secret), &[]).await
    }

    /// Like [`Self::bind_with_dht_and_key`], plus cached
    /// public-DHT routing nodes from a previous session, so
    /// pkarr publish/resolve joins even when the well-known
    /// router hostnames do not resolve at launch. Production
    /// bind path; the cache is the same sanitized list the
    /// rendezvous client persists.
    ///
    /// # Errors
    ///
    /// Returns an error if the endpoint cannot bind. A DHT
    /// join failure still binds direct-only and is reported
    /// by [`Node::dht_status`].
    pub async fn bind_with_dht_and_key_cached(
        secret: SecretKey,
        cached_bootstrap: &[String],
    ) -> Result<Self> {
        Self::bind(NodeMode::WithDht, Some(secret), cached_bootstrap).await
    }

    // slice8: production bind with Network-settings values:
    // user custom DHT bootstrap nodes (added to, never
    // replacing, the public window) and the UPnP toggle.
    /// # Errors
    /// Returns an error if the endpoint cannot bind.
    pub async fn bind_with_dht_network(
        secret: SecretKey,
        cached_bootstrap: &[String],
        custom_bootstrap: &[String],
        port_mapping_enabled: bool,
    ) -> Result<Self> {
        Self::bind_network(
            NodeMode::WithDht,
            Some(secret),
            cached_bootstrap,
            custom_bootstrap,
            port_mapping_enabled,
            None,
            false,
        )
        .await
    }

    // slice1: production bind with persisted hidden
    // presence: the publish gate is born hidden, before
    // the endpoint lookup service can publish anything.
    /// # Errors
    /// Returns an error if the endpoint cannot bind.
    pub async fn bind_with_dht_network_and_hidden_presence(
        secret: SecretKey,
        cached_bootstrap: &[String],
        custom_bootstrap: &[String],
        port_mapping_enabled: bool,
        hidden_presence: bool,
    ) -> Result<Self> {
        Self::bind_network(
            NodeMode::WithDht,
            Some(secret),
            cached_bootstrap,
            custom_bootstrap,
            port_mapping_enabled,
            None,
            hidden_presence,
        )
        .await
    }

    // slice2: DHT-network bind with the trust gate
    // installed pre-router (composition of the two).
    /// # Errors
    /// Returns an error if the endpoint cannot bind.
    pub async fn bind_with_dht_network_and_trust_gate(
        secret: SecretKey,
        cached_bootstrap: &[String],
        custom_bootstrap: &[String],
        port_mapping_enabled: bool,
        trust_gate: InboundTrustGate,
    ) -> Result<Self> {
        Self::bind_network(
            NodeMode::WithDht,
            Some(secret),
            cached_bootstrap,
            custom_bootstrap,
            port_mapping_enabled,
            Some(trust_gate),
            false,
        )
        .await
    }

    // slice2: production composition — custom bootstrap,
    // UPnP toggle, hidden-presence publish gate and the
    // inbound trust gate, all born in their persisted
    // state before the router spawns.
    /// # Errors
    /// Returns an error if the endpoint cannot bind.
    pub async fn bind_with_dht_network_hidden_and_trust_gate(
        secret: SecretKey,
        cached_bootstrap: &[String],
        custom_bootstrap: &[String],
        port_mapping_enabled: bool,
        hidden_presence: bool,
        trust_gate: InboundTrustGate,
    ) -> Result<Self> {
        Self::bind_network(
            NodeMode::WithDht,
            Some(secret),
            cached_bootstrap,
            custom_bootstrap,
            port_mapping_enabled,
            Some(trust_gate),
            hidden_presence,
        )
        .await
    }

    /// Install/replace the inbound trust gate after bind
    /// (shared with the router handler clone).
    pub fn set_trust_gate(&self, gate: InboundTrustGate) {
        self.handler.set_trust_gate(gate);
    }

    /// Mark fresh user intent toward `peer` (send/call tap):
    /// background plumbing dials for this peer force past
    /// reconnect backoff for [`USER_INTENT_WINDOW`].
    pub fn note_user_intent(&self, peer: EndpointId) {
        if let Ok(mut marks) = self.user_intent.lock() {
            let now = std::time::Instant::now();
            marks.retain(|_, at| now.duration_since(*at) < USER_INTENT_WINDOW);
            marks.insert(peer, now);
        }
    }

    fn user_intent_fresh(&self, peer: &EndpointId) -> bool {
        self.user_intent.lock().is_ok_and(|marks| {
            marks
                .get(peer)
                .is_some_and(|at| at.elapsed() < USER_INTENT_WINDOW)
        })
    }

    /// Peers whose reconnect backoff has expired (the app
    /// tick filters these to pending-work / accepted warm
    /// peers before redialling; see `due_for_redial`).
    #[must_use]
    pub fn due_for_redial(&self) -> Vec<EndpointId> {
        let now = now_millis();
        self.conn_mgr.lock().map_or_else(
            |_| Vec::new(),
            |mgr| {
                mgr.due_for_redial(now)
                    .into_iter()
                    .filter_map(|bytes| EndpointId::from_bytes(&bytes).ok())
                    .collect()
            },
        )
    }

    /// Next new-peer-connection event, if any. `None` when
    /// the handler channel closed.
    pub async fn next_peer_event(&self) -> Option<PeerConnectionEvent> {
        let mut slot = self.peer_event_receiver.lock().await;
        match slot.as_mut() {
            Some(receiver) => receiver.recv().await,
            None => None,
        }
    }

    /// This node's DHT discovery handle, when in `WithDht` mode
    /// and the DHT node started. `None` in every other mode, and
    /// in `WithDht` mode when the DHT node failed to start (see
    /// [`Node::dht_status`] for the reason).
    #[must_use]
    pub fn dht_discovery(&self) -> Option<&DhtDiscovery> {
        self.dht.as_ref()
    }

    /// Honest status of DHT discovery for this node (see
    /// [`DhtStatus`]): `Disabled` outside `WithDht` mode,
    /// `Unavailable` with the reason when the DHT node failed to
    /// start, otherwise the handle's own status.
    #[must_use]
    pub fn dht_status(&self) -> DhtStatus {
        match (&self.dht, &self.dht_error) {
            (Some(dht), _) => dht.status(),
            (None, Some(reason)) => DhtStatus::Unavailable {
                reason: reason.clone(),
            },
            (None, None) => DhtStatus::Disabled,
        }
    }

    /// Live DHT diagnostics for this node (see
    /// [`DhtDiagnostics`]): lookups and publishes so far, nodes
    /// reached, last publish time, and the last error. `None`
    /// when DHT discovery is off for this node or the DHT node
    /// failed to start.
    #[must_use]
    pub fn dht_diagnostics(&self) -> Option<DhtDiagnostics> {
        self.dht.as_ref().map(DhtDiscovery::diagnostics)
    }

    /// Find a peer by endpoint id through the mainline DHT, with
    /// the default lookup timeout. Returns
    /// [`DhtLookup::Unavailable`] (never a fake address) when DHT
    /// discovery is off for this node, when the DHT node failed to
    /// start, or when the lookup cannot reach the DHT.
    pub async fn find_peer(&self, peer: EndpointId) -> DhtLookup {
        self.find_peer_with_timeout(peer, crate::dht::DEFAULT_DHT_LOOKUP_TIMEOUT)
            .await
    }

    /// Find a peer by endpoint id through the mainline DHT, giving
    /// up after `timeout`. A short timeout keeps a UI responsive;
    /// the result is still honest — `Unavailable` on timeout,
    /// `NotFound` when the DHT answered and the id has no record.
    pub async fn find_peer_with_timeout(&self, peer: EndpointId, timeout: Duration) -> DhtLookup {
        match &self.dht {
            Some(dht) => dht.lookup_with_timeout(peer, timeout).await,
            None => match &self.dht_error {
                Some(reason) => DhtLookup::Unavailable(format!("DHT discovery unavailable — {reason}")),
                None => DhtLookup::Unavailable(
                    "DHT discovery is off for this node — bind with DHT discovery to look a peer up by endpoint id".to_string(),
                ),
            },
        }
    }

    /// Find a peer by endpoint id and read their push endpoint
    /// from the same DHT record, giving up after `timeout`.
    /// Returns the dialable address plus the push endpoint when
    /// the peer published one (in the record's user data, see
    /// `aether-push`). `None` when DHT discovery is off, the DHT
    /// cannot be reached, or the id has no record — never a
    /// fabricated address or endpoint. The address and the push
    /// endpoint come from one lookup, so the wake path does not
    /// pay for two round trips.
    pub async fn find_peer_info_with_timeout(
        &self,
        peer: EndpointId,
        timeout: Duration,
    ) -> Option<(EndpointAddr, Option<aether_push::PushEndpoint>)> {
        let (addr, push, _relay, _authored) = self
            .find_peer_relay_info_with_timeout(peer, timeout)
            .await?;
        Some((addr, push))
    }

    /// Like [`Node::find_peer_info_with_timeout`], plus the peer's
    /// relay capability when it advertises one in the same signed
    /// DHT record (see `crate::relay`): the user data may carry a
    /// push segment and a relay segment together, split here so
    /// each parser sees only its own segment. `None` capability
    /// means the peer does not volunteer as a relay (the default)
    /// or its advertisement is malformed/expired — expiry is the
    /// caller's check via `RelayCapability::is_fresh`, since only
    /// the caller knows its clock trust.
    pub async fn find_peer_relay_info_with_timeout(
        &self,
        peer: EndpointId,
        timeout: Duration,
    ) -> Option<(
        EndpointAddr,
        Option<aether_push::PushEndpoint>,
        Option<crate::relay::RelayCapability>,
        u64,
    )> {
        self.find_peer_relay_info_inner(peer, timeout, false).await
    }

    /// Like [`Node::find_peer_relay_info_with_timeout`], but
    /// bypassing the pkarr local cache (see
    /// `DhtDiscovery::lookup_info_fresh_with_timeout`): for a
    /// caller that already dialled the cached address set
    /// and failed, where re-reading that same set for the
    /// rest of its cache TTL would strand e.g. a ringing
    /// call on a stale route.
    pub async fn find_peer_relay_info_fresh_with_timeout(
        &self,
        peer: EndpointId,
        timeout: Duration,
    ) -> Option<(
        EndpointAddr,
        Option<aether_push::PushEndpoint>,
        Option<crate::relay::RelayCapability>,
        u64,
    )> {
        self.find_peer_relay_info_inner(peer, timeout, true).await
    }

    async fn find_peer_relay_info_inner(
        &self,
        peer: EndpointId,
        timeout: Duration,
        fresh: bool,
    ) -> Option<(
        EndpointAddr,
        Option<aether_push::PushEndpoint>,
        Option<crate::relay::RelayCapability>,
        u64,
    )> {
        let dht = self.dht.as_ref()?;
        let (info, authored_millis) = dht
            .lookup_info_authored_with_timeout(peer, timeout, fresh)
            .await?;
        let user_data = info.user_data().map(|data| data.as_ref().to_string());
        let (push_segment, _relay_segment) = user_data
            .as_deref()
            .map_or((None, None), crate::relay::split_user_data);
        let push = push_segment
            .as_deref()
            .and_then(aether_push::PushEndpoint::from_user_data_str);
        let relay = user_data
            .as_deref()
            .and_then(|data| crate::relay::capability_from_user_data(data, peer));
        let ranked = crate::endpoints::rank_endpoint_addr(
            &info.to_endpoint_addr(),
            crate::endpoints::AddrSource::Dht,
            &crate::discovery::local_ipv4_addrs(),
        );
        // A record whose every address filtered out (the
        // peer published only private/CGNAT/loopback — e.g.
        // its reflexive address was withdrawn) is not a
        // find: reporting `Some(empty)` made callers log
        // "DHT lookup found", skip the negative cache, and
        // re-dial the same undialable set every flush while
        // the message sat Queued. `None` surfaces honestly
        // and lets the caller's retry/negative-cache logic
        // work. Push/relay segments alone do not make the
        // peer dialable.
        if ranked.ip_addrs().next().is_none() && ranked.relay_urls().next().is_none() {
            warn!("DHT record for {peer} carries no dialable address; treating as not found");
            return None;
        }
        Some((ranked, push, relay, authored_millis))
    }

    /// Publish (or clear) our push endpoint in the signed DHT
    /// record, as user data (see `aether-push`: the compact
    /// `yzpush1` encoding, at most 245 bytes). `None` clears it.
    /// The record is re-published immediately, and the endpoint's
    /// own user data is updated too, so iroh's automatic
    /// re-publish on address changes keeps carrying it. A no-op
    /// outside `WithDht` mode (there is no record to publish to),
    /// and a no-op when the endpoint cannot be encoded (an
    /// over-long URL is dropped, never truncated into an
    /// unusable value).
    pub fn publish_push_endpoint(&self, push: Option<&aether_push::PushEndpoint>) {
        self.publish_dht_user_data(push, None);
    }

    /// Record our identity fingerprint (64 hex) for inclusion
    /// as the last user-data segment of every subsequent signed
    /// DHT record publish (see
    /// `crate::relay::combine_user_data_with_fingerprint`), so
    /// search-by-endpoint-id yields the fingerprint a v2 invite
    /// carries. Does not publish by itself: the next
    /// [`Node::publish_push_endpoint`] /
    /// [`Node::publish_dht_user_data`] carries it (the app sets
    /// it immediately before publishing push). A malformed
    /// fingerprint is refused and the previous value kept —
    /// never publish a malformed pin. Outside `WithDht` mode
    /// nothing is ever published, fingerprint included.
    pub fn set_identity_fingerprint(&self, fingerprint: &str) {
        if crate::relay::fingerprint_user_data_segment(fingerprint).is_none() {
            warn!("identity fingerprint is not 64 hex; not publishing it in DHT user data");
            return;
        }
        if let Ok(mut guard) = self.identity_fingerprint.lock() {
            *guard = Some(fingerprint.to_ascii_lowercase());
        }
    }

    /// Publish (or clear) our push endpoint and relay capability
    /// together in the signed DHT record's user data (see
    /// `crate::relay::combine_user_data`). This is the only way a
    /// capability is advertised: the caller passes one only when
    /// the user opted in to relaying, and passes `None` to stop
    /// advertising. When both segments together would exceed the
    /// record limit, nothing is published rather than a truncated
    /// value. Note [`Node::publish_push_endpoint`] republishes
    /// without a capability, so a relaying node must use this
    /// method for both.
    pub fn publish_dht_user_data(
        &self,
        push: Option<&aether_push::PushEndpoint>,
        relay: Option<&crate::relay::RelayCapability>,
    ) {
        use std::str::FromStr as _;

        // Documented no-op outside WithDht: enforce it, so a
        // push/relay segment is never parked in endpoint user
        // data where a lookup service could publish it in a
        // mode the user did not choose for discovery.
        if self.mode != NodeMode::WithDht {
            return;
        }
        // Encoding failure is a no-op, never a clear: the
        // caller asked to publish something, so wiping the
        // previously published push/relay segments (the old
        // behaviour when the combination overflowed) would
        // silently unpublish a working endpoint. Only an
        // explicit both-`None` call clears.
        let push_segment = if let Some(endpoint) = push {
            let Some(segment) = endpoint.to_user_data_string() else {
                warn!("push endpoint does not encode for DHT user data; keeping previous");
                return;
            };
            Some(segment)
        } else {
            None
        };
        // The segment does not encode an endpoint id: readers
        // bind it to the record signer (us). Publishing a
        // capability naming another relay would advertise
        // ourselves with someone else's caps, and an expired
        // capability is dead weight every resolver drops.
        // Keep the previous record instead of publishing either.
        if let Some(capability) = relay {
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs());
            if capability.relay != self.id() || !capability.is_fresh(now_unix) {
                warn!("relay capability not ours or expired; keeping previous DHT user data");
                return;
            }
        }
        let base = crate::relay::combine_user_data(push_segment.as_deref(), relay);
        if (push.is_some() || relay.is_some()) && base.is_none() {
            warn!("push + relay user data exceeds DHT record limit; keeping previous");
            return;
        }
        // Identity fingerprint rides last when set (see
        // `set_identity_fingerprint`). If push + relay already
        // fill the 245-byte record, drop only the fingerprint:
        // wakeability/relay discoverability that already worked
        // must not regress for the search pin, and the search
        // side honestly reports `fingerprint: None` then.
        let fingerprint = self
            .identity_fingerprint
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        let combined = match fingerprint.as_deref() {
            Some(fingerprint) => crate::relay::combine_user_data_with_fingerprint(
                push_segment.as_deref(),
                relay,
                Some(fingerprint),
            )
            .or_else(|| {
                warn!(
                    "identity fingerprint does not fit DHT user data alongside push/relay; publishing without it"
                );
                base
            }),
            None => base,
        };
        let user_data = match combined {
            Some(encoded) => match iroh::endpoint_info::UserData::from_str(&encoded) {
                Ok(data) => Some(data),
                Err(e) => {
                    warn!("DHT user data rejected ({e}); keeping previous");
                    return;
                }
            },
            None => None,
        };
        self.endpoint
            .set_user_data_for_address_lookup(user_data.clone());
        if let Some(dht) = &self.dht {
            let mut data = endpoint_data_for(&self.addr());
            data.set_user_data(user_data);
            dht.publish(&data);
        }
    }

    /// Connect to a peer by endpoint id alone, resolving its
    /// address through this node's address lookups (the DHT in
    /// `WithDht` mode). In modes without a lookup service this
    /// fails honestly — there is no address to dial.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer cannot be resolved or the
    /// connection cannot be established.
    pub async fn connect_by_id(&self, peer: EndpointId) -> Result<Connection> {
        self.connect(EndpointAddr::new(peer)).await
    }

    /// Warm the pooled QUIC connection to `addr` without
    /// sending any application frame: dial (or reuse the
    /// pooled connection) so the NAT mapping, RTT estimate
    /// and path are already live when the first real frame
    /// (call offer, message) goes out — that send then pays
    /// no dial handshake. The outbound dial also punches
    /// our NAT mapping open for the peer's simultaneous
    /// dial back. Best-effort: callers ignore failure, the
    /// real send redials honestly.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer cannot be reached.
    pub async fn warm_connection(&self, addr: EndpointAddr) -> Result<()> {
        self.pooled_connection_inner(
            addr,
            crate::endpoints::AddrSource::Invite,
            DialIntent::Speculative,
            None,
        )
        .await
        .map(drop)
    }

    /// Coordinated simultaneous-open punch dial starting
    /// at `start_millis` (unix epoch, the shared boundary
    /// plus role offset both phones computed). The wait lives
    /// HERE, in the node task that will emit the packets,
    /// not in the scheduling thread: queueing delay in the
    /// app (node-loop housekeeping, channel backlog) then
    /// cannot shift the burst off the epoch, because the
    /// request is queued early and the dial itself sleeps
    /// until the boundary. A request that arrives after
    /// `start + window` is refused without dialling — a
    /// late burst overlaps nothing and only re-arms
    /// backoff. Forces past reconnect backoff
    /// ([`DialIntent::Punch`]); an already-pooled live
    /// connection is success without a packet.
    ///
    /// # Errors
    /// Missed window, or the dial itself fails.
    pub async fn punch_connection_at(
        &self,
        addr: EndpointAddr,
        start_millis: u64,
        window_millis: u64,
    ) -> Result<()> {
        if self.pooled_live(&addr.id).is_some() {
            return Ok(());
        }
        let Some(wait) = punch_wait_millis(now_millis(), start_millis, window_millis) else {
            return Err(P2pError::Transport(format!(
                "punch window missed for {} (start {start_millis}, window {window_millis}ms); next boundary round will fire",
                addr.id
            )));
        };
        if wait > 0 {
            tokio::time::sleep(Duration::from_millis(wait)).await;
        }
        self.pooled_connection_inner(
            addr,
            crate::endpoints::AddrSource::Invite,
            DialIntent::Punch,
            Some(start_millis.saturating_add(window_millis)),
        )
        .await
        .map(drop)
    }

    /// This node's mode.
    #[must_use]
    pub fn mode(&self) -> &NodeMode {
        &self.mode
    }

    /// This node's endpoint id (its public key).
    #[must_use]
    pub fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// This node's dialable address (direct addresses in Local mode).
    #[must_use]
    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Connect to a peer (pooled; slice2: every outbound
    /// dial funnels through the connection manager, so
    /// backoff/coalescing cannot be bypassed). Explicit
    /// connect is user intent: it forces past backoff.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn connect(&self, addr: EndpointAddr) -> Result<Connection> {
        self.pooled_connection_inner(
            addr,
            crate::endpoints::AddrSource::Invite,
            DialIntent::User,
            None,
        )
        .await
    }

    /// Background connect: respects reconnect backoff
    /// (`BackoffUntil` is an honest error, not a dial).
    ///
    /// # Errors
    ///
    /// Returns an error if backoff is active or the dial fails.
    pub async fn connect_background(&self, addr: EndpointAddr) -> Result<Connection> {
        self.pooled_connection_inner(
            addr,
            crate::endpoints::AddrSource::Invite,
            DialIntent::Background,
            None,
        )
        .await
    }

    /// dial-p0: register provenanced candidates for a
    /// peer; every dial ranks them with real provenance/
    /// age/corroboration. Replaces zero-caller
    /// `connect_dht` — DHT claims reach real dial paths.
    /// Bounded 512 peers x 32, expired pruned on write.
    pub fn note_peer_candidates(
        &self,
        peer: EndpointId,
        candidates: Vec<crate::endpoints::ProvenancedCandidate>,
    ) {
        let now = now_millis();
        let kept: Vec<_> = candidates
            .into_iter()
            .filter(|c| !c.is_expired(now))
            .take(32)
            .collect();
        if let Ok(mut map) = self.peer_candidates.lock() {
            if map.len() >= 512
                && !map.contains_key(&peer)
                && let Some(victim) = map.keys().next().copied()
            {
                map.remove(&victim);
            }
            if kept.is_empty() {
                map.remove(&peer);
            } else {
                map.insert(peer, kept);
            }
        }
    }

    #[must_use]
    pub fn peer_candidates(&self, peer: EndpointId) -> Vec<crate::endpoints::ProvenancedCandidate> {
        self.peer_candidates.lock().map_or_else(
            |_| Vec::new(),
            |map| map.get(&peer).cloned().unwrap_or_default(),
        )
    }

    /// Set the simultaneous outbound dial cap from the app's
    /// battery/network policy. Raising it admits queued dials
    /// immediately; lowering it never cancels dials already
    /// in flight. Zero still allows one probe dial (see
    /// `DialGate`).
    pub fn set_max_concurrent_dials(&self, limit: usize) {
        self.dial_gate.set_limit(limit);
    }

    /// Current simultaneous outbound dial cap.
    #[must_use]
    pub fn max_concurrent_dials(&self) -> usize {
        self.dial_gate.limit()
    }

    /// Inbound connections currently admitted under the
    /// global/per-peer caps (diagnostics; see
    /// `crate::protocol::MAX_INBOUND_CONNECTIONS`).
    #[must_use]
    pub fn inbound_connections(&self) -> usize {
        self.handler.inbound_connections()
    }

    /// Outbound dials in flight right now (diagnostics).
    #[must_use]
    pub fn dials_in_flight(&self) -> usize {
        self.dial_gate.in_flight()
    }

    async fn connect_from_inner(
        &self,
        addr: EndpointAddr,
        source: crate::endpoints::AddrSource,
        speculative: bool,
    ) -> Result<Connection> {
        if addr.id == self.id() {
            // Self-dial (own invite) would
            // pool a connection to ourselves and deliver our
            // own frames as if from a peer.
            return Err(P2pError::InvalidAddress(
                "refusing to dial own endpoint id".to_string(),
            ));
        }
        // Battery/network dial gate: every outbound dial
        // (send, handshake, call signalling, relay) funnels
        // through here, so the cap holds for all of them.
        // The permit covers the dial only, not the transfer
        // over the established connection.
        let _dial_permit = if speculative {
            self.dial_gate.try_acquire_speculative()?
        } else {
            self.dial_gate.acquire().await?
        };
        // Observed (peer-connected-to-us) addresses are the
        // freshest route and win; then ranked candidates, then
        // canonical-port variants of stale ephemeral ports.
        // dial-p0 falsification: registered candidates
        // carry provenance/age/corroboration to dial order;
        // bare claimed = Stored unknown-age, never fresh.
        // Observed routes carry their real seen-at (and
        // expire in the handler past 10 minutes), so an
        // ageing route stops outranking fresh claims.
        let ranked = self.ranked_dial_candidates(&addr, source);
        // Cap the exact dial set: ranking keeps up to 32
        // addresses, and handing iroh all of them spends
        // the connect budget probing stale churn — the
        // fresh candidate at the head can starve behind
        // dead paths. Observed + freshest ranked first, so
        // 32 exact paths is far beyond a real multi-homed
        // peer; the spray set below still derives from the
        // full ranked samples.
        // Variants reserved inside the exact cap.
        let candidates = crate::endpoints::with_canonical_variants(&ranked);
        let mut dial = EndpointAddr::new(addr.id);
        for relay in addr.relay_urls().take(16) {
            // Only relays the user consented to in this mode;
            // see `relay_url_allowed`.
            if relay_url_allowed(&self.mode, relay) {
                dial = dial.with_relay_url(relay.clone());
            }
        }
        for socket in &candidates {
            dial = dial.with_ip_addr(*socket);
        }
        // No dialable address survived ranking and no relay
        // route is consented: an id-only connect can only
        // succeed via address lookup, which exists in DHT
        // (pkarr) and n0 modes only. In Local / CustomRelay
        // mode it has no route at all, yet iroh still waits
        // out the whole connect budget before failing — every
        // send to such a peer (loopback-only invite before the
        // ranking fix, benchmarking/fake-IP TUN address,
        // foreign-private-only record) burned 7 s, and a
        // send/recv round trip stacked those into a >60 s
        // hang. Fail fast and honestly instead; the caller's
        // fallback (relay volunteer / DHT mailbox) starts now,
        // not after a timeout that could never succeed.
        if candidates.is_empty()
            && dial.relay_urls().next().is_none()
            && matches!(self.mode, NodeMode::Local | NodeMode::CustomRelay { .. })
        {
            return Err(P2pError::Transport(
                "no dialable address for peer (all claimed addresses filtered, \
                 no relay or lookup route in this mode)"
                    .to_string(),
            ));
        }
        // Happy-eyeballs dial, online-instant first:
        // exact + canonical candidates (global, cone NAT,
        // port-preserved, same-LAN fallback — the worldwide
        // common case) start immediately; the predicted-port
        // spray for symmetric NAT/CGNAT joins *in parallel*
        // after SPRAY_HAPPY_EYEBALLS_DELAY instead of after
        // a serial 4 s phase-1 failure. The peer's mapping
        // toward us (created when it dials us for presence /
        // a message / a call offer — simultaneous open) sits
        // a small allocator step past its published reflexive
        // samples; spraying that window lands an Initial on
        // the exact mapping it opened toward us. The short
        // head start keeps cone peers and shared-CGNAT
        // neighbours free of spray traffic when the direct
        // path works, and first success wins either way —
        // neither dial is cancelled-and-restarted, so an
        // exact path completing at 1.5 s still wins.
        let spray = crate::endpoints::with_predicted_port_variants(&ranked);
        // Id-only dial (no candidate survived ranking): the
        // only route is iroh's address lookup, whose DHT
        // budget is 20 s. Wrapping it in the 10 s connect
        // timeout cancelled cold lookups deterministically
        // before they could succeed. Give the lookup its
        // budget plus handshake slack; candidate dials keep
        // the tight timeout.
        let connect_budget = if speculative {
            WARM_CONNECT_TIMEOUT
        } else if candidates.is_empty() && self.mode == NodeMode::WithDht {
            Duration::from_secs(25)
        } else {
            CONNECT_TIMEOUT
        };
        // Predicted variants are the spray entries that are
        // not already exact candidates. The old length
        // comparison (`spray.len() <= candidates.len()`)
        // misfired both ways: a full stale ranked set made
        // spray longer than the capped exact set while
        // carrying zero predicted ports (a second dial of
        // the same dead set), and canonical variants could
        // inflate the exact set past a real spray.
        let predicted: Vec<SocketAddr> = spray
            .iter()
            .copied()
            .filter(|addr| !ranked.contains(addr))
            .collect();
        let (mut plan, dial) =
            self.build_and_record_dial_plan(&addr, dial, &ranked, &candidates, &predicted);
        if predicted.is_empty() {
            return self
                .dial_exact_only(
                    addr.id,
                    dial,
                    &candidates,
                    connect_budget,
                    speculative,
                    &mut plan,
                )
                .await;
        }
        self.dial_with_spray(
            addr.id,
            dial,
            (!speculative).then_some(candidates.as_slice()),
            &predicted,
            &ranked,
            connect_budget,
            &mut plan,
        )
        .await
    }

    // Observed + registered + claimed candidates, ranked
    // and negative-demoted (see `connect_from_inner`).
    fn ranked_dial_candidates(
        &self,
        addr: &EndpointAddr,
        source: crate::endpoints::AddrSource,
    ) -> Vec<SocketAddr> {
        let now = now_millis();
        let observed = self.handler.observed_routes(&addr.id, now);
        let registered = self.peer_candidates(addr.id);
        let claimed: Vec<SocketAddr> = addr.ip_addrs().copied().collect();
        let mut ranked_candidates = rank_dial_candidates(
            &observed,
            &claimed,
            &registered,
            &crate::discovery::local_ipv4_addrs(),
            now,
        );
        if source == crate::endpoints::AddrSource::Dht {
            ranked_candidates = crate::endpoints::rank_provenanced(
                ranked_candidates,
                now,
                crate::endpoints::AddrSource::Dht,
                &crate::discovery::local_ipv4_addrs(),
                crate::endpoints::MAX_RANKED_DIAL_CANDIDATES,
            );
        }
        let ranked: Vec<SocketAddr> = ranked_candidates.into_iter().map(|c| c.addr).collect();
        if let Ok(mut negative) = self.negative_candidates.lock() {
            negative.prune(now);
            negative.demote(&addr.id.to_string(), ranked, now)
        } else {
            ranked
        }
    }
    // Connectivity-check plan + stage record + exact-set
    // re-ordering (see `connect_from_inner`).
    fn build_and_record_dial_plan(
        &self,
        addr: &EndpointAddr,
        mut dial: EndpointAddr,
        ranked: &[SocketAddr],
        candidates: &[SocketAddr],
        predicted: &[SocketAddr],
    ) -> (DialPlan, EndpointAddr) {
        // Connectivity-check plan (ICE coordination): role
        // from both endpoint ids, candidate pairs from our
        // host/mapped/reflexive set against the peer's
        // ranked + predicted set. The exact dial set is
        // re-ordered by pair priority, spray timing follows
        // the role (controlled bursts first), and the stage
        // reached is recorded for diagnostics.
        let relay_addrs = self.relay_candidate_addrs();
        let mut plan = build_dial_plan(
            self.id().as_bytes(),
            addr.id.as_bytes(),
            &self.local_candidates(),
            &RemoteDialSets {
                ranked,
                candidates,
                predicted,
                // slice8 R2: remote mapped provenance is not in
                // the announce record (peer announces mapped first
                // among reflexive, indistinguishable) — None is
                // honest; local mapped is real in local_candidates.
                mapped_remote: None,
                relay_addrs: &relay_addrs,
            },
            now_millis(),
        );
        // slice8: deadline-driven plan executed for real —
        // next_checks marks the Direct pairs in flight, stage
        // failures/deadlines advance Direct→Spray here; the
        // app layer then executes Relay→Deposit on dial
        // failure (volunteer bind, then DHT mailbox).
        let direct_checks = plan.session.next_checks(32);
        plan.exact = order_by_checks(&direct_checks, &plan.exact);
        self.record_dial_stage_full(
            addr.id,
            plan.role,
            plan.session.stage(),
            false,
            plan.session.session().remote_counts(),
            plan.session.session().route_kind(),
        );
        if plan.exact != candidates {
            let mut reordered = EndpointAddr::new(addr.id);
            for relay in dial.relay_urls().take(16) {
                reordered = reordered.with_relay_url(relay.clone());
            }
            for socket in &plan.exact {
                reordered = reordered.with_ip_addr(*socket);
            }
            dial = reordered;
        }
        (plan, dial)
    }
    // No spray candidates: one honest full attempt on
    // the exact set (see `connect_from_inner`).
    async fn dial_exact_only(
        &self,
        peer: EndpointId,
        dial: EndpointAddr,
        candidates: &[SocketAddr],
        connect_budget: Duration,
        speculative: bool,
        plan: &mut DialPlan,
    ) -> Result<Connection> {
        // No spray candidates (cone/canonical): one
        // honest full attempt on the exact set.
        // No `?` on the timeout: it bypassed negative
        // recording, so the same dead set headed every
        // retry. Timeout is a dial failure like any
        // other (speculative warm dials excepted below).
        let result =
            match tokio::time::timeout(connect_budget, self.endpoint.connect(dial, ALPN)).await {
                Ok(Ok(conn)) => Ok(conn),
                Ok(Err(e)) => Err(P2pError::Transport(e.to_string())),
                Err(_) => Err(P2pError::Transport(format!(
                    "connect timed out after {}s [stage={} role={:?}] \
                 (dead or foreign endpoint?)",
                    connect_budget.as_secs(),
                    plan.session.stage().code(),
                    plan.role
                ))),
            };
        if result.is_err() {
            if !speculative {
                self.note_dial_candidates_failed(peer, candidates); // dial-p0
            }
            // No spray candidates exist, so Direct
            // failure exhausts straight to Relay (the
            // app layer's volunteer bind / deposit),
            // stamped with the real clock.
            while plan.session.stage() != crate::connectivity_checks::FallbackStage::Relay
                && plan.session.fail_stage(now_millis()).is_some()
            {}
            self.record_dial_stage_full(
                peer,
                plan.role,
                plan.session.stage(),
                false,
                plan.session.session().remote_counts(),
                plan.session.session().route_kind(),
            );
        }
        result.map(|conn| self.finish_dial(peer, plan, conn))
    }
    // Exact dial failed fast: spray alone, full
    // remaining budget. `candidates` is `None` for
    // speculative dials (no negative recording).
    async fn dial_spray_only(
        &self,
        peer: EndpointId,
        spray_addr: EndpointAddr,
        candidates: Option<&[SocketAddr]>,
        deadline: tokio::time::Instant,
        connect_budget: Duration,
        plan: &mut DialPlan,
    ) -> Result<Connection> {
        // Exact failed fast: spray alone, full
        // remaining budget.
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let result =
            match tokio::time::timeout(remaining, self.endpoint.connect(spray_addr, ALPN)).await {
                Ok(Ok(conn)) => Ok(conn),
                Ok(Err(e)) => Err(P2pError::Transport(e.to_string())),
                Err(_) => Err(P2pError::Transport(format!(
                    "connect timed out after {}s incl. predicted-port spray \
                     [stage={} role={:?}] (dead or foreign endpoint?)",
                    connect_budget.as_secs(),
                    plan.session.stage().code(),
                    plan.role
                ))),
            };
        if result.is_err() {
            if let Some(candidates) = candidates {
                self.note_dial_candidates_failed(peer, candidates); // dial-p0
            }
            plan.session.fail_stage(now_millis());
            self.record_dial_stage_full(
                peer,
                plan.role,
                plan.session.stage(),
                false,
                plan.session.session().remote_counts(),
                plan.session.session().route_kind(),
            );
        }
        result.map(|conn| self.finish_dial(peer, plan, conn))
    }
    // Race exact vs spray; first success wins, one
    // failure never cancels the other. `candidates` is
    // `None` for speculative dials.
    async fn race_exact_vs_spray<F, E>(
        &self,
        peer: EndpointId,
        mut exact: std::pin::Pin<&mut F>,
        spray_addr: EndpointAddr,
        deadline: tokio::time::Instant,
        connect_budget: Duration,
        candidates: Option<&[SocketAddr]>,
        plan: &mut DialPlan,
    ) -> Result<Connection>
    where
        F: std::future::Future<Output = std::result::Result<Connection, E>>,
        E: std::fmt::Display,
    {
        let spray_dial = self.endpoint.connect(spray_addr, ALPN);
        tokio::pin!(spray_dial);
        let mut exact_done = false;
        let mut spray_done = false;
        let mut last_err = String::new();
        loop {
            if exact_done && spray_done {
                if let Some(candidates) = candidates {
                    self.note_dial_candidates_failed(peer, candidates); // dial-p0
                }
                // slice8: Spray exhausted; next stage is Relay
                // (executed by app volunteer bind, then Deposit).
                plan.session.fail_stage(now_millis());
                self.record_dial_stage_full(
                    peer,
                    plan.role,
                    plan.session.stage(),
                    false,
                    plan.session.session().remote_counts(),
                    plan.session.session().route_kind(),
                );
                return Err(P2pError::Transport(format!(
                    "{last_err} [stage={} role={:?}]",
                    plan.session.stage().code(),
                    plan.role
                )));
            }
            tokio::select! {
                biased;
                result = &mut exact, if !exact_done => {
                    exact_done = true;
                    match result {
                        Ok(conn) => return Ok(self.finish_dial(peer, plan, conn)),
                        Err(e) => last_err = e.to_string(),
                    }
                }
                result = &mut spray_dial, if !spray_done => {
                    spray_done = true;
                    match result {
                        Ok(conn) => return Ok(self.finish_dial(peer, plan, conn)),
                        Err(e) => last_err = e.to_string(),
                    }
                }
                () = tokio::time::sleep_until(deadline) => {
                    if let Some(candidates) = candidates {
                        self.note_dial_candidates_failed(peer, candidates); // dial-p0
                    }
                    plan.session.fail_stage(now_millis());
                    self.record_dial_stage_full(
                        peer,
                        plan.role,
                        plan.session.stage(),
                        false,
                        plan.session.session().remote_counts(),
                        plan.session.session().route_kind(),
                    );
                    return Err(P2pError::Transport(format!(
                        "connect timed out after {}s incl. predicted-port spray \
                         [stage={} role={:?}] (dead or foreign endpoint?)",
                        connect_budget.as_secs(),
                        plan.session.stage().code(),
                        plan.role
                    )));
                }
            }
        }
    }
    // Happy-eyeballs spray dial (see `connect_from_inner`).
    // `candidates` is `None` for speculative dials (no
    // negative recording on failure).
    async fn dial_with_spray(
        &self,
        peer: EndpointId,
        dial: EndpointAddr,
        candidates: Option<&[SocketAddr]>,
        predicted: &[SocketAddr],
        ranked: &[SocketAddr],
        connect_budget: Duration,
        plan: &mut DialPlan,
    ) -> Result<Connection> {
        let relay_urls: Vec<RelayUrl> = dial.relay_urls().take(16).cloned().collect();
        let deadline = tokio::time::Instant::now() + connect_budget;
        let exact = self.endpoint.connect(dial, ALPN);
        tokio::pin!(exact);
        // Head start for the exact path.
        match tokio::time::timeout(spray_delay(plan.role), &mut exact).await {
            Ok(Ok(conn)) => return Ok(self.finish_dial(peer, plan, conn)),
            Ok(Err(_)) => {
                plan.session.fail_stage(now_millis());
                let spray_checks = plan.session.next_checks(32);
                let spray_addr = spray_endpoint(
                    peer,
                    &relay_urls,
                    &order_by_checks(&spray_checks, predicted),
                    ranked,
                );
                self.record_dial_stage_full(
                    peer,
                    plan.role,
                    plan.session.stage(),
                    false,
                    plan.session.session().remote_counts(),
                    plan.session.session().route_kind(),
                );
                return self
                    .dial_spray_only(peer, spray_addr, candidates, deadline, connect_budget, plan)
                    .await;
            }
            Err(_) => {}
        }
        // Race exact vs spray; first success wins, one
        // failure never cancels the other. Entering the
        // spray stage is recorded so a failure names SPRAY,
        // not a generic dial error.
        // Deadline check on the real clock first; entering
        // spray in parallel is an advance, not a Direct
        // failure (the exact dial is still racing).
        let _ = plan.session.poll(now_millis());
        if plan.session.stage() == crate::connectivity_checks::FallbackStage::Direct {
            plan.session.advance_stage(now_millis());
        }
        let spray_checks = plan.session.next_checks(32);
        let spray_addr = spray_endpoint(
            peer,
            &relay_urls,
            &order_by_checks(&spray_checks, predicted),
            ranked,
        );
        self.record_dial_stage_full(
            peer,
            plan.role,
            plan.session.stage(),
            false,
            plan.session.session().remote_counts(),
            plan.session.session().route_kind(),
        );
        self.race_exact_vs_spray(
            peer,
            exact,
            spray_addr,
            deadline,
            connect_budget,
            candidates,
            plan,
        )
        .await
    }

    /// Whether a live pooled connection to `peer` is held
    /// right now (a closed entry is evicted on sight).
    #[must_use]
    pub fn is_warm(&self, peer: &EndpointId) -> bool {
        self.pooled_live(peer).is_some()
    }

    /// Warm pooled connections currently held (diagnostics).
    #[must_use]
    pub fn pooled_connections(&self) -> usize {
        match self.connections.lock() {
            Ok(pool) => pool.len(),
            Err(_) => 0,
        }
    }

    /// Live QUIC/BBR3 diagnostics snapshot (see
    /// [`crate::transport::QuicDiagnostics`] for the honest
    /// scope): selected-path RTT / congestion window /
    /// BBR3 bandwidth + pacing / MTU and packet totals,
    /// read straight from iroh/noq connection state.
    #[must_use]
    pub fn quic_diagnostics(&self) -> crate::transport::QuicDiagnostics {
        let pooled: Vec<Connection> = self
            .connections
            .lock()
            .map_or_else(|_| Vec::new(), |pool| pool.values().cloned().collect());
        let mut diag = crate::transport::QuicDiagnostics {
            pooled_connections: pooled.len(),
            inbound_connections: self.inbound_connections(),
            dials_in_flight: self.dials_in_flight(),
            ..crate::transport::QuicDiagnostics::default()
        };
        for conn in &pooled {
            if conn.close_reason().is_some() {
                continue;
            }
            let totals = conn.stats();
            diag.sent_packets = diag.sent_packets.saturating_add(totals.sent_packets);
            diag.lost_packets = diag.lost_packets.saturating_add(totals.lost_packets);
            diag.sent_bytes = diag.sent_bytes.saturating_add(totals.sent_bytes);
            diag.lost_bytes = diag.lost_bytes.saturating_add(totals.lost_bytes);
            for path in conn
                .paths()
                .iter()
                .filter(iroh::endpoint::Path::is_selected)
            {
                let stats = path.stats();
                diag.selected_paths += 1;
                if path.is_relay() {
                    diag.relay_paths += 1;
                } else if path.is_ip() {
                    diag.direct_paths += 1;
                }
                let rtt_ms = u64::try_from(stats.rtt.as_millis()).unwrap_or(u64::MAX);
                diag.best_rtt_ms = Some(diag.best_rtt_ms.map_or(rtt_ms, |best| best.min(rtt_ms)));
                diag.worst_rtt_ms =
                    Some(diag.worst_rtt_ms.map_or(rtt_ms, |worst| worst.max(rtt_ms)));
                diag.total_cwnd_bytes = diag.total_cwnd_bytes.saturating_add(stats.cwnd);
                if let Some(bw) = stats.bandwidth_estimate {
                    diag.max_bandwidth_bps =
                        Some(diag.max_bandwidth_bps.map_or(bw, |best| best.max(bw)));
                }
                diag.congestion_events = diag
                    .congestion_events
                    .saturating_add(stats.congestion_events);
                if stats.current_mtu > 0 {
                    diag.min_mtu = Some(
                        diag.min_mtu
                            .map_or(stats.current_mtu, |min| min.min(stats.current_mtu)),
                    );
                }
                // BBR3's own pacing rate for this path. The
                // controller is ours (Bbr3Config in
                // transport.rs); metrics() is the trait
                // surface, no downcast needed.
                if let Some(controller) = conn.congestion_state(path.id())
                    && let Some(pacing_bytes_per_sec) = controller.metrics().pacing_rate
                {
                    let pacing_bps = pacing_bytes_per_sec.saturating_mul(8);
                    diag.total_pacing_bps = Some(
                        diag.total_pacing_bps
                            .map_or(pacing_bps, |total| total.saturating_add(pacing_bps)),
                    );
                }
            }
        }
        diag
    }

    /// A live connection to `addr`'s peer: the pooled warm
    /// one when it is still open, otherwise a fresh dial
    /// that replaces it in the pool.
    async fn pooled_connection(
        &self,
        addr: EndpointAddr,
        source: crate::endpoints::AddrSource,
        intent: DialIntent,
    ) -> Result<Connection> {
        self.pooled_connection_inner(addr, source, intent, None)
            .await
    }

    /// Acquire the per-peer dial slot. On a missed punch
    /// window the error carries the caller's result: the
    /// pooled live connection if one appeared, otherwise
    /// the window-missed transport error (no backoff: a
    /// late dial is skipped, the next boundary round
    /// fires).
    async fn acquire_dial_slot<'a>(
        &self,
        peer: EndpointId,
        lock: &'a Arc<tokio::sync::Mutex<DialSlot>>,
        lock_deadline_millis: Option<u64>,
    ) -> Result<tokio::sync::MutexGuard<'a, DialSlot>, Result<Connection>> {
        // Punch lock-wait deadline: acquiring after window
        // end would dial late; skip round, no backoff.
        let locked = match lock_deadline_millis {
            Some(deadline) => match punch_lock_wait_millis(now_millis(), deadline) {
                Some(wait) => tokio::time::timeout(Duration::from_millis(wait), lock.lock())
                    .await
                    .map_err(|_| deadline),
                None => Err(deadline),
            },
            None => Ok(lock.lock().await),
        };
        match locked {
            Ok(slot) => Ok(slot),
            Err(deadline) => {
                let result = match self.pooled_live(&peer) {
                    Some(conn) => Ok(conn),
                    None => Err(P2pError::Transport(format!(
                        "punch window missed for {peer}: dial lock held past window end {deadline}; next boundary round will fire"
                    ))),
                };
                self.prune_dial_lock(peer, lock);
                Err(result)
            }
        }
    }

    /// Dial once and pool the winner (extracted from
    /// `pooled_connection_inner` for the clippy line cap).
    async fn dial_and_pool(
        &self,
        slot: &mut DialSlot,
        peer: EndpointId,
        addr: EndpointAddr,
        source: crate::endpoints::AddrSource,
        speculative: bool,
        intent: DialIntent,
        generation: u64,
    ) -> Result<Connection> {
        let dial_generation = generation;
        match self
            .connect_from_inner(addr.clone(), source, speculative)
            .await
        {
            Ok(conn) => {
                if self.generation_is_current(dial_generation) {
                    self.pool_dialed_connection(peer, dial_generation, &conn);
                    slot.last_failure = None;
                    Ok(conn)
                } else {
                    // Stale-generation success: the network
                    // changed mid-dial, so this path is
                    // already dead. Close it and fail
                    // honestly; the caller's retry redials
                    // on the new network instead of pooling
                    // a corpse that eats the next send.
                    conn.close(0u32.into(), b"stale generation");
                    slot.last_failure = Some((
                        std::time::Instant::now(),
                        "network changed during dial".to_string(),
                        addr,
                        speculative,
                    ));
                    Err(P2pError::Transport(
                        "network changed during dial".to_string(),
                    ))
                }
            }
            Err(e) => {
                if let Ok(mut mgr) = self.conn_mgr.lock() {
                    let message = e.to_string();
                    if message.contains("dial deferred") || message.contains("warm dial deferred") {
                        // Local gate deferral proves
                        // nothing about the peer: no
                        // backoff penalty, no wedge.
                        mgr.dial_aborted(*peer.as_bytes(), dial_generation);
                    } else if intent == DialIntent::Punch {
                        mgr.dial_failed_capped(
                            *peer.as_bytes(),
                            dial_generation,
                            now_millis(),
                            PUNCH_BACKOFF_CAP_MILLIS,
                        );
                    } else {
                        mgr.dial_failed(*peer.as_bytes(), dial_generation, now_millis());
                    }
                }
                slot.last_failure =
                    Some((std::time::Instant::now(), e.to_string(), addr, speculative));
                Err(e)
            }
        }
    }

    async fn pooled_connection_inner(
        &self,
        addr: EndpointAddr,
        source: crate::endpoints::AddrSource,
        intent: DialIntent,
        lock_deadline_millis: Option<u64>,
    ) -> Result<Connection> {
        let speculative = intent.speculative();
        let peer = addr.id;
        if let Some(conn) = self.pooled_live(&peer) {
            return Ok(conn);
        }
        // Single-flight per peer: concurrent senders to the
        // same peer queue on this lock and then reuse the
        // winner's pooled connection instead of dialing in
        // parallel (each parallel dial also evicted the
        // previous winner from the pool). Different peers
        // still dial fully in parallel.
        let lock = self.dial_lock_for(peer)?;
        let arrived = std::time::Instant::now();
        // slice2: user intent forces past backoff; a fresh
        // user-intent mark does the same for background
        // plumbing dialling on behalf of the tap. Speculative
        // warming never forces.
        let force =
            intent.force() || (intent == DialIntent::Background && self.user_intent_fresh(&peer));
        let mut slot = match self
            .acquire_dial_slot(peer, &lock, lock_deadline_millis)
            .await
        {
            Ok(slot) => slot,
            Err(result) => return result,
        };
        let result = {
            // The dial we queued behind may have pooled a live
            // connection for us.
            if let Some(conn) = self.pooled_live(&peer) {
                Ok(conn)
            } else if let Some(deadline) =
                lock_deadline_millis.filter(|deadline| now_millis() > *deadline)
            {
                Err(P2pError::Transport(format!(
                    "punch window missed for {peer}: dial lock acquired after window end {deadline}; next boundary round will fire"
                )))
            } else if peer == self.id() {
                Err(P2pError::InvalidAddress(
                    "refusing to dial own endpoint id".to_string(),
                ))
            } else if !force
                && let Some((failed_at, message, failed_addr, failed_speculative)) =
                    &slot.last_failure
                && *failed_at >= arrived
                && *failed_addr == addr
                && (!*failed_speculative || speculative)
            {
                // We queued behind that dial of the same
                // address set; share its failure instead of
                // serially redialing a dead peer. A different
                // (fresher) set falls through and dials. A
                // forced (user) caller never inherits: their
                // tap is exactly the retry signal.
                Err(P2pError::Transport(message.clone()))
            } else {
                // slice2: connection-manager gate. Background
                // and speculative dials respect BackoffUntil;
                // user dials force past it. JoinInFlight /
                // AlreadyConnected with an empty pool can only
                // be a cancelled dial's stale state (the
                // single-flight lock is held here), so clear
                // it and ask again instead of wedging.
                let decision = self.begin_dial_decision(peer, force);
                match decision {
                    DialDecision::BackoffUntil(deadline) => Err(P2pError::Transport(format!(
                        "reconnect backoff until {deadline} (background dial deferred; user send/call forces)"
                    ))),
                    DialDecision::RefusedFull => Err(P2pError::Transport(
                        "connection tracker full of busy peers".to_string(),
                    )),
                    DialDecision::JoinInFlight | DialDecision::AlreadyConnected => Err(
                        P2pError::Transport("dial already in flight for peer".to_string()),
                    ),
                    DialDecision::Dial { generation } => {
                        self.dial_and_pool(
                            &mut slot,
                            peer,
                            addr,
                            source,
                            speculative,
                            intent,
                            generation,
                        )
                        .await
                    }
                }
            }
        };
        // Last dialer out prunes the table entry. Waiters hold
        // their own `Arc`, so a count above one means someone
        // is still queued and the entry must stay for them;
        // a newcomer after pruning re-checks the pool first
        // (populated above before pruning), so it cannot race
        // into a duplicate dial.
        // Count check under the table lock: a newcomer upgrades
        // the weak entry only while holding that lock, so
        // checking the count outside it raced — the entry could
        // be removed while a newcomer already held the Arc,
        // letting a third caller create a second lock and dial
        // in parallel.
        self.prune_dial_lock(peer, &lock);
        result
    }

    // Last dialer out prunes the dial-lock table entry
    // (see `pooled_connection_inner`).
    fn prune_dial_lock(&self, peer: EndpointId, lock: &Arc<tokio::sync::Mutex<DialSlot>>) {
        if let Ok(mut locks) = self.dial_locks.lock()
            && Arc::strong_count(lock) == 1
            && locks
                .get(&peer)
                .is_some_and(|weak| weak.ptr_eq(&Arc::downgrade(lock)))
        {
            locks.remove(&peer);
        }
    }
    // Single-flight dial lock for `peer`, pruning dead
    // entries opportunistically (see `pooled_connection_inner`).
    fn dial_lock_for(&self, peer: EndpointId) -> Result<Arc<tokio::sync::Mutex<DialSlot>>> {
        let mut locks = self
            .dial_locks
            .lock()
            .map_err(|_| P2pError::Transport("dial lock table poisoned".to_string()))?;
        // Prune dead entries opportunistically so a long
        // session dialing many peers cannot grow the table.
        if locks.len() > MAX_POOLED_CONNECTIONS {
            locks.retain(|_, weak| weak.strong_count() > 0);
        }
        if let Some(existing) = locks.get(&peer).and_then(std::sync::Weak::upgrade) {
            Ok(existing)
        } else {
            let fresh = Arc::new(tokio::sync::Mutex::new(DialSlot::default()));
            locks.insert(peer, Arc::downgrade(&fresh));
            Ok(fresh)
        }
    }
    // Connection-manager dial gate, clearing stale
    // JoinInFlight/AlreadyConnected state and asking again
    // (see `pooled_connection_inner`).
    fn begin_dial_decision(&self, peer: EndpointId, force: bool) -> DialDecision {
        let mut decision = self
            .conn_mgr
            .lock()
            .map_or(DialDecision::RefusedFull, |mut mgr| {
                mgr.begin_dial(*peer.as_bytes(), now_millis(), force)
            });
        if matches!(
            decision,
            DialDecision::JoinInFlight | DialDecision::AlreadyConnected
        ) {
            let generation = self.network_generation();
            if let Ok(mut mgr) = self.conn_mgr.lock() {
                mgr.dial_aborted(*peer.as_bytes(), generation);
                mgr.connection_closed(*peer.as_bytes(), generation);
                decision = mgr.begin_dial(*peer.as_bytes(), now_millis(), force);
            }
        }
        decision
    }
    // Pool a successful dial: manager success, pool
    // insert with eviction, eviction closes, peer event
    // (see `pooled_connection_inner`).
    fn pool_dialed_connection(&self, peer: EndpointId, dial_generation: u64, conn: &Connection) {
        if let Ok(mut mgr) = self.conn_mgr.lock() {
            mgr.dial_succeeded(*peer.as_bytes(), dial_generation);
        }
        let mut evicted: Vec<EndpointId> = Vec::new();
        if let Ok(mut pool) = self.connections.lock() {
            pool.retain(|id, held| {
                let live = held.close_reason().is_none();
                if !live {
                    evicted.push(*id);
                }
                live
            });
            while pool.len() >= MAX_POOLED_CONNECTIONS {
                let Some(victim) = pool.keys().next().copied() else {
                    break;
                };
                if let Some(held) = pool.remove(&victim) {
                    held.close(0u32.into(), b"pool eviction");
                }
                evicted.push(victim);
            }
            pool.insert(conn.remote_id(), conn.clone());
        }
        // slice2: pool eviction/drain is a
        // connection close in the manager,
        // so state never claims Connected
        // for a peer we no longer hold.
        if let Ok(mut mgr) = self.conn_mgr.lock() {
            for victim in evicted {
                mgr.connection_closed(*victim.as_bytes(), dial_generation);
            }
        }
        let trust = match self.handler.trust_admission(peer) {
            InboundAdmission::Allow(trust) => trust,
            _ => crate::connection_manager::PeerTrust::Unknown,
        };
        self.handler
            .emit_peer_event(peer, PeerConnectionDirection::Outbound, trust);
    }

    /// The pooled connection to `peer` when it is still open;
    /// a closed entry is evicted on sight.
    fn pooled_live(&self, peer: &EndpointId) -> Option<Connection> {
        let found = {
            let mut pool = self.connections.lock().ok()?;
            match pool.get(peer) {
                Some(conn) if conn.close_reason().is_none() => {
                    return Some(conn.clone());
                }
                Some(_) => {
                    pool.remove(peer);
                    true
                }
                None => false,
            }
        };
        if found {
            // slice2: a closed pooled entry is a connection
            // close in the manager too.
            let generation = self.network_generation();
            if let Ok(mut mgr) = self.conn_mgr.lock() {
                mgr.connection_closed(*peer.as_bytes(), generation);
            }
        }
        None
    }

    /// Evict `failed` from the pool — only if it is still the
    /// pooled connection. A concurrent send may already have
    /// replaced it with a fresh dial; evicting by peer alone
    /// would throw that healthy connection away.
    fn evict_connection(&self, peer: EndpointId, failed: &Connection) {
        let mut was_pooled = false;
        if let Ok(mut pool) = self.connections.lock()
            && pool
                .get(&peer)
                .is_some_and(|held| held.stable_id() == failed.stable_id())
        {
            pool.remove(&peer);
            was_pooled = true;
        }
        if was_pooled {
            // slice2: eviction (incl. write/drain failure
            // paths that call this) closes the manager link.
            let generation = self.network_generation();
            if let Ok(mut mgr) = self.conn_mgr.lock() {
                mgr.connection_closed(*peer.as_bytes(), generation);
            }
        }
        // Close, not just unpool: dropping the handle leaves
        // the connection (and the receiver's admission slot)
        // alive until its 120 s idle close, so retry storms
        // piled up admitted connections until the per-peer
        // cap started closing fresh handshakes.
        failed.close(0u32.into(), b"evicted");
    }

    /// Open a bidirectional stream to `addr`'s peer,
    /// reusing the warm connection. If the pooled
    /// connection turns out stale at stream-open (peer
    /// restarted, path died silently), evict it and redial
    /// exactly once. Retry is safe here because nothing
    /// has been written yet; failures after writing are
    /// never retried by this layer, but the connection is
    /// returned so the caller can evict it from the pool on
    /// a write/drain failure — otherwise a silently-dead
    /// pooled connection (stream-open is local and succeeds
    /// into the void) is reused by every retry until the
    /// QUIC idle timeout notices.
    async fn open_stream(
        &self,
        addr: EndpointAddr,
        purpose: ChannelPurpose,
        intent: DialIntent,
    ) -> Result<(
        Connection,
        iroh::endpoint::SendStream,
        iroh::endpoint::RecvStream,
    )> {
        let peer = addr.id;
        // slice2: stream opens with the purpose header; a
        // header-write failure is a dead path exactly like
        // a stream-open failure (nothing was delivered, the
        // receiver discards a truncated header), so both
        // share the evict + redial-once path.
        let attempt = |conn: Connection| async move {
            let (mut send, recv) = Self::open_bi_bounded(&conn).await?;
            write_purpose_header(&mut send, purpose)
                .await
                .map_err(|e| e.to_string())?;
            Ok::<_, String>((conn, send, recv))
        };
        let conn = self
            .pooled_connection(addr.clone(), crate::endpoints::AddrSource::Invite, intent)
            .await?;
        match attempt(conn.clone()).await {
            Ok(opened) => Ok(opened),
            Err(first) => {
                self.evict_connection(peer, &conn);
                let conn = self
                    .pooled_connection(addr, crate::endpoints::AddrSource::Invite, intent)
                    .await
                    .map_err(|_| P2pError::Transport(first.clone()))?;
                attempt(conn).await.map_err(P2pError::Transport)
            }
        }
    }

    async fn open_bi_bounded(
        conn: &Connection,
    ) -> std::result::Result<(iroh::endpoint::SendStream, iroh::endpoint::RecvStream), String> {
        tokio::time::timeout(OPEN_STREAM_TIMEOUT, conn.open_bi())
            .await
            .map_err(|_| {
                format!(
                    "open stream timed out after {}ms (peer not accepting streams?)",
                    OPEN_STREAM_TIMEOUT.as_millis()
                )
            })?
            .map_err(|e| e.to_string())
    }

    /// Actual bound UDP port: canonical 42420 normally, the
    /// ephemeral fallback port when 42420 was taken. Advertise
    /// this port, never an assumed one.
    #[must_use]
    pub fn bound_port(&self) -> u16 {
        self.bound_port
    }

    /// dial-p0: ports to announce under rendezvous
    /// infohashes — bound/canonical plus publishable
    /// mapped only, never a STUN sample port (see
    /// `endpoints::announce_ports` for the Franken-
    /// candidate this prevents).
    #[must_use]
    pub fn announce_ports(&self) -> Vec<u16> {
        crate::endpoints::announce_ports(self.bound_port, self.mapped_addr())
    }

    /// Proven IPv6 listener port, from the endpoint's
    /// bound sockets. `None` when the optional v6 bind
    /// failed — announce must not assume the v4 bound
    /// port also listens on v6.
    #[must_use]
    pub fn v6_bound_port(&self) -> Option<u16> {
        self.endpoint
            .bound_sockets()
            .iter()
            .find(|addr| addr.is_ipv6() && addr.port() != 0)
            .map(SocketAddr::port)
    }

    /// Exact rendezvous announce plan `(ipv4, ipv6)`
    /// (see `endpoints::announce_plan`).
    #[must_use]
    pub fn announce_plan(&self) -> (Vec<u16>, Option<u16>) {
        crate::endpoints::announce_plan(self.bound_port, self.mapped_addr(), self.v6_bound_port())
    }

    /// dial-p0: record exact candidates that just failed
    /// a dial in the negative cache.
    fn note_dial_candidates_failed(&self, peer: EndpointId, candidates: &[SocketAddr]) {
        if let Ok(mut negative) = self.negative_candidates.lock() {
            negative.note_failures(&peer.to_string(), candidates.iter().copied(), now_millis());
        }
    }

    /// STUN reflexive address published for this node, when
    /// discovered (DHT mode, canonical bind). `None` in Local
    /// mode, when STUN did not answer, or on ephemeral fallback.
    #[must_use]
    pub fn reflexive_addr(&self) -> Option<SocketAddr> {
        // Expiry-filtered at read time: a partially
        // expired set must not keep serving its dead
        // head between refreshes.
        self.reflexive.lock().ok().and_then(|state| {
            let fresh =
                crate::endpoints::publishable_reflexive(&state.samples, self.bound_port, now_millis())
                    .first()
                    .copied();
            if state.addr != fresh {
                warn!(
                    "reflexive head cache {:?} diverged from expiry-filtered samples {fresh:?}; serving fresh",
                    state.addr
                );
            }
            fresh
        })
    }

    /// Every STUN reflexive address currently publishable
    /// for this node (up to four: derived bound-port
    /// candidate plus fresh raw evidence samples),
    /// expiry-filtered at read time so partial expiry
    /// never serves a dead sample between refreshes.
    /// Several samples let a dialer infer the allocator
    /// step for port prediction. Rendezvous announce
    /// does not use these ports (see `announce_plan`).
    #[must_use]
    pub fn reflexive_addrs(&self) -> Vec<SocketAddr> {
        let mut addrs = self.reflexive.lock().map_or_else(
            |_| Vec::new(),
            |state| {
                crate::endpoints::publishable_reflexive(
                    &state.samples,
                    self.bound_port,
                    now_millis(),
                )
            },
        );
        // The router-mapped address is the most stable
        // public candidate we own: announce it first (the
        // rendezvous announce + relay advert read this
        // list), ahead of STUN samples that expire with
        // their NAT mapping.
        // slice8: only a public mapping goes first; a
        // double-NAT/CGNAT mapping is appended last (demoted,
        // never ranked ahead of live reflexive samples).
        if let Some(mapping) = self.mapped_mapping() {
            addrs.retain(|addr| *addr != mapping.external);
            if mapping.external_class().is_publishable() {
                addrs.insert(0, mapping.external);
            }
            // slice8 R2: non-public mapping excluded from
            // announce entirely (was appended demoted — still
            // published to DHT/relay advert, dead + leaks LAN
            // topology). Status UI reads mapped_mapping().
        }
        addrs
    }

    /// Live `UPnP`/NAT-PMP router-mapped public address for
    /// the bound port, when a mapping is held (DHT mode,
    /// home Wi-Fi). `None` on CGNAT/mobile data or before
    /// discovery answers — never a guessed address.
    #[must_use]
    pub fn mapped_addr(&self) -> Option<SocketAddr> {
        // slice8: publishable (public) mapping only.
        self.mapped_mapping()
            .filter(|m| m.external_class().is_publishable())
            .map(|m| m.external)
    }

    // slice8: full bound-port mapping incl. demoted class.
    /// Live router mapping for the bound port, any class.
    #[must_use]
    pub fn mapped_mapping(&self) -> Option<crate::port_mapping::PortMapping> {
        self.mapped
            .lock()
            .ok()
            .and_then(|slots| slots.get(self.bound_port).map(|m| m.mapping.clone()))
    }

    /// All live router mappings (bound/DHT/rendezvous/
    /// relay-discovery/media) for Network status.
    #[must_use]
    pub fn port_mappings(&self) -> Vec<crate::port_mapping::PortMapping> {
        self.mapped
            .lock()
            .map_or_else(|_| Vec::new(), |slots| slots.all())
    }

    /// Whether router port mapping is enabled.
    #[must_use]
    pub fn port_mapping_enabled(&self) -> bool {
        self.port_mapping_enabled.load(Ordering::SeqCst)
    }

    /// `UPnP` toggle (Network settings), live: off fences the
    /// generation, withdraws + unmaps everything; on
    /// re-discovers immediately. No restart needed.
    pub fn set_port_mapping_enabled(&self, enabled: bool) {
        let was = self.port_mapping_enabled.swap(enabled, Ordering::SeqCst);
        if was == enabled {
            return;
        }
        if enabled {
            if self.mode == NodeMode::WithDht {
                spawn_port_mapping(
                    self.endpoint.clone(),
                    Arc::clone(&self.mapped),
                    Arc::clone(&self.port_mapping_enabled),
                    Arc::clone(&self.media_mapping_ports),
                    self.bound_port,
                );
            }
        } else {
            let old = self
                .mapped
                .lock()
                .map_or_else(|_| Vec::new(), |mut slots| slots.advance_generation().1);
            let endpoint = self.endpoint.clone();
            tokio::spawn(async move {
                for managed in old {
                    endpoint
                        .remove_external_addr(&managed.mapping.external)
                        .await;
                    managed.unmap().await;
                }
            });
        }
    }

    /// Register `WebRTC` media ports for router mapping
    /// (call binds ephemeral media sockets; mapping them
    /// gives media a stable public path on home Wi-Fi).
    /// Re-discovers so new ports map without waiting for
    /// renewal. Empty clears.
    pub fn set_media_mapping_ports(&self, ports: &[u16]) {
        let changed = self.media_mapping_ports.lock().is_ok_and(|mut guard| {
            let mut next: Vec<u16> = ports.iter().copied().filter(|p| *p != 0).collect();
            next.sort_unstable();
            next.dedup();
            next.truncate(8);
            if *guard == next {
                false
            } else {
                *guard = next;
                true
            }
        });
        if changed && self.port_mapping_enabled() && self.mode == NodeMode::WithDht {
            spawn_port_mapping(
                self.endpoint.clone(),
                Arc::clone(&self.mapped),
                Arc::clone(&self.port_mapping_enabled),
                Arc::clone(&self.media_mapping_ports),
                self.bound_port,
            );
        }
    }

    // slice8 R2: app feeds ranked volunteer addrs here.
    pub fn set_relay_candidate_addrs(&self, addrs: &[SocketAddr]) {
        if let Ok(mut guard) = self.relay_candidate_addrs.lock() {
            let mut next: Vec<SocketAddr> =
                addrs.iter().copied().filter(|a| a.port() != 0).collect();
            next.sort_unstable();
            next.dedup();
            next.truncate(16);
            *guard = next;
        }
    }
    #[must_use]
    pub fn relay_candidate_addrs(&self) -> Vec<SocketAddr> {
        self.relay_candidate_addrs
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.clone())
    }

    /// Last connectivity-check stage reached dialing
    /// `peer` (DIRECT/SPRAY/… with our ICE role and whether
    /// it connected), for diagnostics. `None` when we have
    /// not dialed this peer this session.
    #[must_use]
    pub fn dial_stage(&self, peer: &EndpointId) -> Option<DialStageRecord> {
        self.dial_stages.lock().ok()?.get(peer).copied()
    }

    // slice2: the former `record_dial_stage` wrapper had no
    // caller — every dial path records counts + route via
    // `record_dial_stage_full`; wrapper removed, not wired
    // to a fabricated counts/route record.

    // slice8: full record with candidate counts + route.
    fn record_dial_stage_full(
        &self,
        peer: EndpointId,
        role: crate::connectivity_checks::Role,
        stage: crate::connectivity_checks::FallbackStage,
        connected: bool,
        candidates: crate::connectivity_checks::CandidateCounts,
        route: crate::connectivity_checks::LiveRouteKind,
    ) {
        if let Ok(mut stages) = self.dial_stages.lock() {
            // Bounded like the observed map: endpoint ids
            // are free to mint, diagnostics must not grow
            // without limit. Arbitrary eviction is fine —
            // this is a last-stage hint, not state.
            if stages.len() >= 512
                && !stages.contains_key(&peer)
                && let Some(oldest) = stages.keys().next().copied()
            {
                stages.remove(&oldest);
            }
            stages.insert(
                peer,
                DialStageRecord {
                    role,
                    stage,
                    connected,
                    candidates,
                    route,
                },
            );
        }
    }

    /// Our local candidates for a check plan: router-mapped
    /// first, then published reflexive, then host interface
    /// addresses on the bound port.
    fn local_candidates(&self) -> Vec<crate::connectivity_checks::Candidate> {
        use crate::connectivity_checks::{Candidate, CandidateKind};
        let mut out: Vec<Candidate> = Vec::new();
        let mut push = |addr: SocketAddr, kind: CandidateKind| {
            if !out.iter().any(|c: &Candidate| c.addr == addr) {
                let index = out.len();
                out.push(Candidate {
                    addr,
                    kind,
                    local_preference: u16::try_from(60_000usize.saturating_sub(index * 100))
                        .unwrap_or(0),
                    component: 1,
                });
            }
        };
        // slice8 R2: only public mapping is a local
        // candidate; double-NAT external is not dialable
        // from outside and must not form pairs.
        if let Some(addr) = self.mapped_addr() {
            push(addr, CandidateKind::Mapped);
        }
        for addr in self.reflexive.lock().map_or_else(
            |_| Vec::new(),
            |state| {
                crate::endpoints::publishable_reflexive(
                    &state.samples,
                    self.bound_port,
                    now_millis(),
                )
            },
        ) {
            push(addr, CandidateKind::Reflexive);
        }
        if self.bound_port != 0 {
            for ip in crate::discovery::local_ipv4_addrs() {
                push(SocketAddr::from((ip, self.bound_port)), CandidateKind::Host);
            }
        }
        out.truncate(16);
        out
    }

    /// Record a connected dial in its check plan: nominate
    /// the winning pair (selected path's remote address)
    /// on the controlling side and store the final stage.
    fn finish_dial(&self, peer: EndpointId, plan: &mut DialPlan, conn: Connection) -> Connection {
        let winning = conn
            .paths()
            .iter()
            .find(iroh::endpoint::Path::is_selected)
            .and_then(|path| match path.remote_addr() {
                iroh::TransportAddr::Ip(addr) => Some(*addr),
                _ => None,
            });
        // dial-p0: proven route leaves the negative cache.
        if let Some(remote) = winning
            && let Ok(mut negative) = self.negative_candidates.lock()
        {
            negative.note_success(&peer.to_string(), remote);
        }
        if let Some(remote) = winning
            && let Some(pair) = plan
                .session
                .session()
                .pairs()
                .iter()
                .find(|pair| pair.remote.addr == remote)
                .copied()
        {
            plan.session
                .session_mut()
                .on_check_result(pair.local.addr, pair.remote.addr, true);
        }
        // slice8: nomination + counts + route recorded.
        self.record_dial_stage_full(
            peer,
            plan.role,
            plan.session.stage(),
            true,
            plan.session.session().remote_counts(),
            plan.session.session().route_kind(),
        );
        conn
    }

    /// Network-change watchdog hook: the interface set changed
    /// (WiFi<->mobile handover, VPN up/down), so every pooled
    /// QUIC connection is bound to a dead path and the
    /// bind-time STUN mapping is stale. Drop the pool at once
    /// (next send redials on the new path instead of waiting
    /// out a stream-open timeout on a silently dead
    /// connection) and re-probe STUN in the background,
    /// swapping the published external addresses so the DHT
    /// record stops advertising the old network's reflexive
    /// address. The re-probe runs from an ephemeral socket
    /// (see inside); outside DHT mode only the pool drop,
    /// the observed/negative-cache clearing and the iroh
    /// notification happen.
    pub fn on_network_change(&self) {
        // Routes and failures learned on the old network
        // say nothing about the new one: observed mappings
        // were opened toward our old egress (dead filtering
        // from here), and negative-cache demotions would
        // keep burying candidates that only failed because
        // the old path died. Clear both in every mode,
        // before the DHT-only early return below.
        self.handler.clear_observed();
        if let Ok(mut negative) = self.negative_candidates.lock() {
            *negative = crate::endpoints::NegativeCandidateCache::default();
        }
        if let Ok(mut mgr) = self.conn_mgr.lock() {
            mgr.on_network_change();
        }
        if let Ok(mut pool) = self.connections.lock() {
            for (_, conn) in pool.drain() {
                conn.close(0u32.into(), b"network change");
            }
        }
        // Tell iroh itself: on Android it cannot detect the
        // change natively, and without this its sockets /
        // address discovery keep the old network's state.
        // Harmless when nothing actually changed.
        let endpoint = self.endpoint.clone();
        tokio::spawn(async move {
            endpoint.network_change().await;
        });
        if self.mode != NodeMode::WithDht {
            return;
        }
        // Invalidate synchronously: the old network's
        // bound/ephemeral samples are withdrawn now, not
        // after the re-probe (and not kept for their TTL
        // when the probe goes unanswered).
        let withdrawn = self
            .reflexive
            .lock()
            .map_or_else(|_| Vec::new(), |mut state| invalidate_reflexive(&mut state));
        let endpoint = self.endpoint.clone();
        let reflexive = self.reflexive.clone();
        let bound_port = self.bound_port;
        tokio::spawn(async move {
            for addr in &withdrawn {
                endpoint.remove_external_addr(addr).await;
            }
            refresh_reflexive(&endpoint, &reflexive, bound_port, "network change").await;
        });
        // The old network's router mapping is meaningless
        // on the new one: fence the renewal task, withdraw
        // + release the mapping, and re-discover (home
        // Wi-Fi after mobile data gains a mapped candidate
        // without an app restart).
        // slice8: generation-atomic fence + withdraw all.
        let old = self
            .mapped
            .lock()
            .map_or_else(|_| Vec::new(), |mut slots| slots.advance_generation().1);
        if !old.is_empty() {
            let endpoint = self.endpoint.clone();
            tokio::spawn(async move {
                for managed in old {
                    endpoint
                        .remove_external_addr(&managed.mapping.external)
                        .await;
                    managed.unmap().await;
                }
            });
        }
        if self.port_mapping_enabled() {
            spawn_port_mapping(
                self.endpoint.clone(),
                Arc::clone(&self.mapped),
                Arc::clone(&self.port_mapping_enabled),
                Arc::clone(&self.media_mapping_ports),
                self.bound_port,
            );
        }
    }

    /// Current network generation (see
    /// `connection_manager`): dials stamped with an older
    /// generation are stale after a network change.
    #[must_use]
    pub fn network_generation(&self) -> u64 {
        self.conn_mgr.lock().map_or(0, |mgr| mgr.generation())
    }

    /// Whether a dial stamped `generation` may still pool
    /// its connection.
    #[must_use]
    pub fn generation_is_current(&self, generation: u64) -> bool {
        self.conn_mgr
            .lock()
            .is_ok_and(|mgr| mgr.is_current(generation))
    }

    /// NAT mapping behaviour (STUN-classified). Symmetric means
    /// CGNAT-style per-destination ports: surface it in
    /// diagnostics instead of silent queue-forever.
    #[must_use]
    pub fn nat_kind(&self) -> crate::stun::NatMapping {
        self.reflexive
            .lock()
            .map_or(crate::stun::NatMapping::Unknown, |state| state.nat_kind)
    }

    /// External-port allocation behaviour inferred from STUN
    /// samples (sequential step / random / preserved).
    #[must_use]
    pub fn port_allocation(&self) -> crate::stun::PortAllocation {
        self.reflexive
            .lock()
            .map_or(crate::stun::PortAllocation::Unknown, |state| {
                state.port_allocation
            })
    }

    /// Remote addresses observed on incoming connections from
    /// `peer`, freshest first — the route learned by accepting.
    #[must_use]
    pub fn observed_peer_addrs(&self, peer: &EndpointId) -> Vec<SocketAddr> {
        self.handler.observed_addrs(peer)
    }

    /// Drain the peer's response stream after writing.
    ///
    /// A clean finish (or a response frame) is success: the
    /// peer handler finishes its send side only after reading
    /// the whole frame, seeing our FIN, and queueing the
    /// frame to the application. A reset/stop is a definitive
    /// refusal — the peer's stream limit, a dead application
    /// channel, a truncated read — and is reported as an
    /// error so the caller's outbox retries instead of
    /// believing a dropped frame was delivered.
    ///
    /// A drain timeout on a small frame
    /// ([`DRAIN_CONFIRM_MAX_BYTES`]: call signalling, message,
    /// handshake) is also an error. It used to be success on
    /// the theory that the peer might be enqueueing behind a
    /// full channel, but on a silently-dead pooled connection
    /// (peer away, NAT mapping gone, `close_reason` still
    /// `None`) the write buffers locally and the drain
    /// timeout is the *only* signal the frame went nowhere —
    /// reporting success made every offer/ICE retransmit
    /// reuse the dead connection and "succeed" into the void
    /// for the whole ring. A genuinely queued-behind-a-full-
    /// channel frame is still delivered by the handler; the
    /// caller's retransmit is a duplicate the ratchet/replay
    /// checks drop. Large frames keep the old behaviour: the
    /// peer may legitimately still be reading one off a slow
    /// link when the drain window ends.
    async fn drain_response(
        recv: &mut iroh::endpoint::RecvStream,
        payload_len: usize,
    ) -> Result<()> {
        // Read at most one byte: the peer handler only finishes
        // (clean EOF) or resets this stream, it never sends a
        // response frame. Reading a whole frame here let a
        // peer make every send allocate up to MAX_FRAME_BYTES
        // of unsolicited response.
        let mut byte = [0u8; 1];
        match tokio::time::timeout(
            SEND_DRAIN_TIMEOUT,
            tokio::io::AsyncReadExt::read(recv, &mut byte),
        )
        .await
        {
            Ok(Err(e)) => Err(P2pError::Transport(format!("peer refused the stream: {e}"))),
            Err(_) if payload_len <= DRAIN_CONFIRM_MAX_BYTES => Err(P2pError::Transport(
                "peer did not confirm frame receipt (dead path?)".to_string(),
            )),
            // Clean EOF, or a drain timeout on a large frame
            // (confirmation is only required for small ones).
            _ => Ok(()),
        }
    }

    /// Send a payload, fragmenting only when it exceeds the
    /// whole-frame fast path (see `crate::fragment`). Small
    /// envelopes and handshakes travel as one ordinary frame.
    ///
    /// # Errors
    /// Returns an error if the payload is over the fragmented
    /// message cap or delivery fails.
    pub async fn send_to_fragmented(&self, addr: EndpointAddr, payload: &[u8]) -> Result<()> {
        self.send_to_fragmented_with(
            addr,
            payload,
            ChannelPurpose::BulkTransfer,
            DialIntent::Background,
        )
        .await
    }

    /// Fragmented send with explicit stream purpose and
    /// dial intent (slice2). Whole-frame fallback keeps
    /// the same purpose/intent.
    ///
    /// # Errors
    /// Returns an error if the payload is over the fragmented
    /// message cap or delivery fails.
    pub async fn send_to_fragmented_with(
        &self,
        addr: EndpointAddr,
        payload: &[u8],
        purpose: ChannelPurpose,
        intent: DialIntent,
    ) -> Result<()> {
        if payload.is_empty() {
            return Err(P2pError::Frame("empty frame payload".into()));
        }
        // Random 64-bit message id per send. The old
        // pid+counter id repeated after a process restart with
        // a reused pid, and the receiver's completed-id cache
        // then silently dropped the new message's fragments
        // while the sender reported success.
        let id = iroh::SecretKey::generate().to_bytes()[..8]
            .iter()
            .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
        match crate::fragment::split(payload, id)? {
            None => Box::pin(self.send_to_with(addr, payload, purpose, intent)).await,
            Some(fragments) => {
                let peer = addr.id;
                let (conn, mut send, mut recv) = self.open_stream(addr, purpose, intent).await?;
                let send_result = async {
                    for fragment in &fragments {
                        write_frame(&mut send, &fragment.to_bytes()).await?;
                    }
                    send.finish()
                        .map_err(|e| P2pError::Transport(e.to_string()))?;
                    Self::drain_response(&mut recv, payload.len()).await
                }
                .await;
                if send_result.is_err() {
                    // Never leave a connection that just failed
                    // a write/drain in the pool for the retry to
                    // reuse (see `open_stream`).
                    self.evict_connection(peer, &conn);
                }
                send_result
            }
        }
    }

    /// Send one frame to a peer over a fresh stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn send_to(&self, addr: EndpointAddr, payload: &[u8]) -> Result<()> {
        // slice2: legacy callers are background messaging
        // plumbing (session flush, presence, relay): they
        // respect reconnect backoff. User-initiated sends
        // use send_to_user / send_to_with, or mark
        // note_user_intent before the plumbing dials.
        self.send_to_with(
            addr,
            payload,
            ChannelPurpose::Messaging,
            DialIntent::Background,
        )
        .await
    }

    /// User-initiated messaging send: forces past
    /// reconnect backoff (slice2).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn send_to_user(&self, addr: EndpointAddr, payload: &[u8]) -> Result<()> {
        self.send_to_with(addr, payload, ChannelPurpose::Messaging, DialIntent::User)
            .await
    }

    /// Send one frame with explicit stream purpose and
    /// dial intent (slice2): call signalling, bulk media,
    /// relay and swarm senders classify here so the
    /// receiver's per-purpose caps and signalling reserve
    /// can protect them.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn send_to_with(
        &self,
        addr: EndpointAddr,
        payload: &[u8],
        purpose: ChannelPurpose,
        intent: DialIntent,
    ) -> Result<()> {
        // Validate before dialing: opening a stream to a peer
        // only to fail locally on an empty/oversized payload
        // wastes a handshake and looks like a peer failure.
        if payload.is_empty() || payload.len() > crate::MAX_FRAME_BYTES {
            return Err(P2pError::Frame(format!(
                "frame payload {} bytes out of range 1..={}",
                payload.len(),
                crate::MAX_FRAME_BYTES
            )));
        }
        let peer = addr.id;
        // Two attempts: a silently-dead pooled connection
        // (NAT mapping expired, peer restarted) only reveals
        // itself at drain, and the old code evicted it but
        // sacrificed this send — every mapping expiry cost a
        // full failed send and a Queued row until the outbox
        // retry. Evict + close + redial once inside the same
        // call; a duplicate frame is dropped receiver-side by
        // ratchet/replay checks, as with any retransmit.
        let mut last_err = None;
        for attempt in 0..2 {
            let (conn, mut send, mut recv) =
                match self.open_stream(addr.clone(), purpose, intent).await {
                    Ok(opened) => opened,
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                };
            // Bound the write too: on a silently-dead pooled
            // connection an unbounded write pins the sending
            // task. Size-scaled: a message/call-signalling
            // frame gets 3 s (dead path fails fast), large
            // media frames keep up to 15 s. A small write into
            // a dead connection usually buffers locally — the
            // drain confirmation, not this budget, catches it.
            let write_budget = Duration::from_secs(
                u64::try_from((3 + payload.len() / (1024 * 1024)).min(15)).unwrap_or(15),
            );
            let send_result = async {
                tokio::time::timeout(write_budget, write_frame(&mut send, payload))
                    .await
                    .map_err(|_| P2pError::Transport("frame write timed out".to_string()))??;
                send.finish()
                    .map_err(|e| P2pError::Transport(e.to_string()))?;
                Self::drain_response(&mut recv, payload.len()).await
            }
            .await;
            match send_result {
                Ok(()) => return Ok(()),
                Err(e) => {
                    self.evict_connection(peer, &conn);
                    last_err = Some(e);
                    if attempt == 1 {
                        break;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            P2pError::Transport("send failed without a recorded error".to_string())
        }))
    }

    /// Send one handshake frame to a peer over a fresh stream.
    /// This is the transport for the hybrid KEM + Noise IK session
    /// handshake: the frame bytes are the real handshake (see
    /// `aether-crypto` `noise.rs` and `MessagingSession`), only the
    /// delivery is over iroh. In environments where UDP is blocked
    /// the dial cannot complete; callers fall back to
    /// [`Node::inject_frame`] with the same frame bytes, which
    /// delivers them to the peer's receiver without a network hop.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn send_handshake(&self, addr: EndpointAddr, frame: &HandshakeFrame) -> Result<()> {
        Box::pin(self.send_to(addr, &frame.to_bytes())).await
    }

    /// User-initiated handshake send: forces past
    /// reconnect backoff (slice2).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn send_handshake_user(
        &self,
        addr: EndpointAddr,
        frame: &HandshakeFrame,
    ) -> Result<()> {
        Box::pin(self.send_to_user(addr, &frame.to_bytes())).await
    }

    /// Deliver a frame into this node's receiver as if it had arrived
    /// over iroh, from `peer`. The in-memory delivery path for
    /// environments where UDP is blocked: the payload (handshake or
    /// ratchet bytes) is unchanged, only the transport hop is local.
    /// Returns an error when the node's receiver is closed.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn inject_frame(&self, peer: EndpointId, payload: Vec<u8>) -> Result<()> {
        if self
            .handler
            .inject_frame(IncomingFrame::new(peer, payload)) // slice2
            .await
        {
            Ok(())
        } else {
            Err(P2pError::Transport(
                "node receiver is closed; cannot inject frame".into(),
            ))
        }
    }

    /// slice2: inject with an explicit stream purpose
    /// (same trust gate as the wire path).
    ///
    /// # Errors
    /// Returns an error when the node's receiver is closed
    /// or the gate refuses the peer/purpose.
    pub async fn inject_frame_with_purpose(
        &self,
        peer: EndpointId,
        payload: Vec<u8>,
        purpose: ChannelPurpose,
    ) -> Result<()> {
        if self
            .handler
            .inject_frame(IncomingFrame::with_purpose(peer, payload, purpose))
            .await
        {
            Ok(())
        } else {
            Err(P2pError::Transport(
                "node receiver is closed; cannot inject frame".into(),
            ))
        }
    }

    /// Take the next incoming frame, if any. Returns `None` when the
    /// receiver is closed.
    pub async fn next_frame(&self) -> Option<IncomingFrame> {
        self.receiver.lock().await.recv().await
    }

    /// Shut the node down.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn shutdown(self) -> Result<()> {
        // Break the DHT publish-task reference cycle first
        // so the fixed DHT port is released for a rebind.
        if let Some(dht) = &self.dht {
            dht.shutdown();
        }
        // slice2: pool drain closes manager links too.
        // Close pooled connections explicitly: dropping a
        // `Connection` handle sends no CONNECTION_CLOSE, so
        // the endpoint close below had to drain every pooled
        // (and half-open spray) connection by timeout —
        // up to the 60 s idle timeout on a dead path.
        let drained: Vec<EndpointId> = self.connections.lock().map_or_else(
            |_| Vec::new(),
            |mut pool| {
                pool.drain()
                    .map(|(peer, conn)| {
                        conn.close(0u32.into(), b"node shutdown");
                        peer
                    })
                    .collect()
            },
        );
        let generation = self.network_generation();
        if let Ok(mut mgr) = self.conn_mgr.lock() {
            for peer in drained {
                mgr.connection_closed(*peer.as_bytes(), generation);
            }
        }
        // Release the router mapping so the port is not
        // forwarded to a dead app until lease expiry, and
        // fence the renewal task.
        // slice8: fence + unmap every slot.
        self.port_mapping_enabled.store(false, Ordering::SeqCst);
        let old = self
            .mapped
            .lock()
            .map_or_else(|_| Vec::new(), |mut slots| slots.advance_generation().1);
        // Bounded like the router close below: a router that
        // never answers the unmap (UPnP/NAT-PMP/PCP) must not
        // hang shutdown/restart/test teardown unbounded.
        let unmap_all = async {
            for managed in old {
                managed.unmap().await;
            }
        };
        if tokio::time::timeout(SHUTDOWN_TIMEOUT, unmap_all)
            .await
            .is_err()
        {
            warn!(
                "node shutdown: port unmap exceeded {}s; proceeding with teardown",
                SHUTDOWN_TIMEOUT.as_secs()
            );
        }
        // Bounded close (see SHUTDOWN_TIMEOUT): router
        // shutdown closes the endpoint and drains every
        // connection, including half-open spray attempts to
        // dead predicted ports whose close acks never come.
        // Past the bound, teardown proceeds anyway — this
        // node is being discarded, and an unbounded drain
        // hung restart/test teardown past 60 s.
        match tokio::time::timeout(SHUTDOWN_TIMEOUT, self.router.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(P2pError::Transport(e.to_string())),
            Err(_) => {
                warn!(
                    "node shutdown: router close exceeded {}s; proceeding with teardown",
                    SHUTDOWN_TIMEOUT.as_secs()
                );
            }
        }
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, self.endpoint.close()).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punch_intent_forces_backoff_but_stays_speculative() {
        assert!(DialIntent::Punch.force());
        assert!(DialIntent::Punch.speculative());
        assert!(!DialIntent::Speculative.force());
        assert!(!DialIntent::Background.force());
    }

    #[test]
    fn punch_wait_missed_window_never_dials_late() {
        assert_eq!(punch_wait_millis(900, 1_000, 1_500), Some(100));
        assert_eq!(punch_wait_millis(1_200, 1_000, 1_500), Some(0));
        assert_eq!(punch_wait_millis(2_501, 1_000, 1_500), None);
    }

    #[test]
    fn fallback_plan_clock_starts_at_dial_time_not_zero() {
        use crate::connectivity_checks::{Candidate, CandidateKind};
        let local = [Candidate {
            addr: "93.184.216.9:42420".parse().unwrap(),
            kind: CandidateKind::Mapped,
            local_preference: 60_000,
            component: 1,
        }];
        let ranked: Vec<SocketAddr> = vec!["93.184.216.7:50000".parse().unwrap()];
        let mut plan = build_dial_plan(
            b"aaa",
            b"bbb",
            &local,
            &RemoteDialSets {
                ranked: &ranked,
                candidates: &ranked,
                predicted: &[],
                mapped_remote: None,
                relay_addrs: &[],
            },
            1_700_000_000_000,
        );
        assert_eq!(plan.session.elapsed_millis(1_700_000_001_000), 1_000);
        assert_eq!(plan.session.poll(1_700_000_001_000), None);
        assert!(plan.session.stage_remaining_millis(1_700_000_001_000) > 0);
    }

    #[test]
    fn rank_dial_candidates_stamps_real_observed_seen_at() {
        let now = 1_000_000_000u64;
        let observed_addr: SocketAddr = "93.184.216.7:50000".parse().unwrap();
        let claimed: Vec<SocketAddr> = vec!["93.184.216.8:42420".parse().unwrap()];
        // 9 minutes old: kept, with its real stamp — not
        // re-stamped to dial time.
        let seen_at = now - 9 * 60 * 1000;
        let ranked = rank_dial_candidates(&[(observed_addr, seen_at)], &claimed, &[], &[], now);
        let observed = ranked
            .iter()
            .find(|c| c.addr == observed_addr)
            .expect("unexpired observed route ranks");
        assert_eq!(observed.observed_at_millis, seen_at);
        // 11 minutes old: past the observed TTL, dropped
        // by the ranker instead of revived by a fresh stamp.
        let ranked = rank_dial_candidates(
            &[(observed_addr, now - 11 * 60 * 1000)],
            &claimed,
            &[],
            &[],
            now,
        );
        assert!(ranked.iter().all(|c| c.addr != observed_addr));
        assert_eq!(ranked.len(), 1, "claimed route still dials");
    }

    #[test]
    fn dial_plan_canonical_variant_sits_behind_exact_head() {
        use crate::connectivity_checks::{Candidate, CandidateKind};
        let local = [Candidate {
            addr: "93.184.216.9:42420".parse().unwrap(),
            kind: CandidateKind::Mapped,
            local_preference: 60_000,
            component: 1,
        }];
        let ranked: Vec<SocketAddr> = vec![
            "93.184.216.7:50000".parse().unwrap(),
            "192.168.1.50:42420".parse().unwrap(),
        ];
        let candidates = crate::endpoints::with_canonical_variants(&ranked);
        let plan = build_dial_plan(
            b"aaa",
            b"bbb",
            &local,
            &RemoteDialSets {
                ranked: &ranked,
                candidates: &candidates,
                predicted: &[],
                mapped_remote: None,
                relay_addrs: &[],
            },
            1_000,
        );
        // The 42420 variant of the global head outranks the
        // demoted private exact instead of sinking last
        // with pair priority 0.
        assert_eq!(
            plan.exact,
            vec![
                "93.184.216.7:50000".parse::<SocketAddr>().unwrap(),
                "93.184.216.7:42420".parse::<SocketAddr>().unwrap(),
                "192.168.1.50:42420".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn dial_plan_roles_agree_and_spray_timing_is_asymmetric() {
        use crate::connectivity_checks::{Candidate, CandidateKind, Role};
        let local = [Candidate {
            addr: "93.184.216.9:42420".parse().unwrap(),
            kind: CandidateKind::Mapped,
            local_preference: 60_000,
            component: 1,
        }];
        let ranked: Vec<SocketAddr> = vec![
            "93.184.216.7:50000".parse().unwrap(),
            "192.168.1.50:42420".parse().unwrap(),
        ];
        let predicted: Vec<SocketAddr> = vec!["93.184.216.7:50001".parse().unwrap()];
        let remote = RemoteDialSets {
            ranked: &ranked,
            candidates: &ranked,
            predicted: &predicted,
            mapped_remote: None,
            relay_addrs: &[],
        };
        let ours = build_dial_plan(b"aaa", b"bbb", &local, &remote, 1_000);
        let theirs = build_dial_plan(b"bbb", b"aaa", &local, &remote, 1_000);
        assert_eq!(ours.role, Role::Controlling);
        assert_eq!(theirs.role, Role::Controlled);
        // Controlled bursts first (simultaneous open).
        assert!(spray_delay(theirs.role) < spray_delay(ours.role));
        // Predicted pairs exist but are held out of the
        // direct stage; exact set keeps both ranked addrs.
        assert_eq!(ours.exact.len(), 2);
        assert!(
            ours.session
                .session()
                .pairs()
                .iter()
                .any(|pair| pair.remote.kind == CandidateKind::Predicted)
        );
        let mut session = ours.session;
        let checks = session.next_checks(16);
        assert!(
            checks
                .iter()
                .all(|pair| pair.remote.kind != CandidateKind::Predicted)
        );
    }

    #[test]
    fn remote_candidate_kind_classifies_host_vs_reflexive() {
        // slice2: classification is unify_candidates' scope
        // rules (the live dial-plan path), incl. CGNAT.
        use crate::connectivity_checks::CandidateKind;
        let kind = |addr: &str| {
            crate::endpoints::unify_candidates(&[addr.parse().unwrap()], None, &[], &[])[0].kind
        };
        assert_eq!(kind("192.168.1.50:42420"), CandidateKind::MappedDemoted);
        assert_eq!(kind("100.64.1.5:42420"), CandidateKind::MappedDemoted);
        assert_eq!(kind("93.184.216.7:50000"), CandidateKind::Reflexive);
    }

    #[tokio::test]
    async fn dial_gate_caps_concurrency_and_releases() {
        let gate = Arc::new(DialGate::new(1));
        let first = gate.acquire().await.unwrap();
        assert_eq!(gate.in_flight(), 1);
        // Second dial queues while the slot is held…
        let queued = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.acquire().await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!queued.is_finished(), "second dial must wait for a slot");
        // …and proceeds as soon as the permit drops.
        drop(first);
        let second = tokio::time::timeout(Duration::from_secs(2), queued)
            .await
            .expect("queued dial must wake on release")
            .unwrap()
            .unwrap();
        assert_eq!(gate.in_flight(), 1);
        drop(second);
        assert_eq!(gate.in_flight(), 0);
    }

    #[tokio::test]
    async fn speculative_dial_never_queues_behind_real_traffic() {
        let gate = Arc::new(DialGate::new(1));
        let real = gate.acquire().await.unwrap();
        // Warm dial defers instantly instead of queueing
        // ahead of the next real send.
        assert!(gate.try_acquire_speculative().is_err());
        assert_eq!(gate.in_flight(), 1);
        drop(real);
        let warm = gate.try_acquire_speculative().unwrap();
        assert_eq!(gate.in_flight(), 1);
        drop(warm);
        assert_eq!(gate.in_flight(), 0);
    }

    #[tokio::test]
    async fn dial_gate_zero_limit_still_allows_one_probe() {
        // Policy "offline" (limit 0) must not deadlock a
        // user-initiated send behind a stale verdict.
        let gate = Arc::new(DialGate::new(0));
        let probe = gate.acquire().await.unwrap();
        assert_eq!(gate.in_flight(), 1);
        drop(probe);
    }

    #[tokio::test]
    async fn dial_gate_raising_limit_admits_queued_dials() {
        let gate = Arc::new(DialGate::new(1));
        let _first = gate.acquire().await.unwrap();
        let queued = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.acquire().await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!queued.is_finished());
        gate.set_limit(4);
        let _second = tokio::time::timeout(Duration::from_secs(2), queued)
            .await
            .expect("raising the limit must wake queued dials")
            .unwrap()
            .unwrap();
        assert_eq!(gate.limit(), 4);
        assert_eq!(gate.in_flight(), 2);
    }

    #[test]
    fn reflexive_candidates_derive_bound_port_first() {
        // Derived first, then fresh raw evidence
        // (ephemeral included: spray step evidence).
        let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
        let now = 10_000_000u64;
        let ephemeral = stamp_samples(
            &[sa("93.184.216.7:50000"), sa("93.184.216.7:50016")],
            false,
            now,
        );
        assert_eq!(
            crate::endpoints::publishable_reflexive(&ephemeral, 42420, now),
            vec![
                sa("93.184.216.7:42420"),
                sa("93.184.216.7:50000"),
                sa("93.184.216.7:50016"),
            ]
        );
        let bound = stamp_samples(&[sa("93.184.216.7:50000")], true, now);
        assert_eq!(
            crate::endpoints::publishable_reflexive(&bound, 42420, now),
            vec![sa("93.184.216.7:42420"), sa("93.184.216.7:50000")]
        );
        // Merge replaces ephemeral, expires bound.
        let merged = merge_reflexive_samples(
            &bound,
            stamp_samples(&[sa("93.184.216.7:51000")], false, now + 1000),
            now + 1000,
            true,
        );
        assert_eq!(merged.len(), 2);
        // Network change: bound sample not retained even
        // though fresh and same egress. Exact count 1.
        let after_change = merge_reflexive_samples(
            &bound,
            stamp_samples(&[sa("93.184.216.7:51000")], false, now + 1000),
            now + 1000,
            false,
        );
        assert_eq!(after_change.len(), 1);
        assert_eq!(after_change[0].addr, sa("93.184.216.7:51000"));
        let expired = merge_reflexive_samples(
            &bound,
            Vec::new(),
            now + crate::endpoints::REFLEXIVE_SAMPLE_TTL_MILLIS + 1,
            true,
        );
        assert_eq!(expired, Vec::<crate::endpoints::ReflexiveSample>::new());
    }

    #[test]
    fn invalidate_reflexive_withdraws_exactly_published_set() {
        let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
        let mut state = ReflexiveState {
            addr: Some(sa("93.184.216.7:42420")),
            published: vec![sa("93.184.216.7:42420"), sa("93.184.216.7:50000")],
            samples: stamp_samples(&[sa("93.184.216.7:50000")], true, 1000),
            nat_kind: crate::stun::NatMapping::Symmetric,
            port_allocation: crate::stun::PortAllocation::Sequential(16),
            generation: 7,
        };
        let withdrawn = invalidate_reflexive(&mut state);
        assert_eq!(withdrawn.len(), 2);
        assert_eq!(state.generation, 8);
        assert!(state.addr.is_none());
        assert_eq!(
            state.samples,
            Vec::<crate::endpoints::ReflexiveSample>::new()
        );
        assert_eq!(state.published, Vec::<SocketAddr>::new());
        assert_eq!(state.nat_kind, crate::stun::NatMapping::Unknown);
    }

    #[tokio::test]
    async fn abort_on_drop_kills_refresh_task() {
        let handle = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        });
        let abort = handle.abort_handle();
        let guard = AbortOnDrop(vec![handle]);
        assert!(!abort.is_finished());
        drop(guard);
        for _ in 0..100 {
            if abort.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(abort.is_finished(), "refresh task survived owner drop");
    }

    #[test]
    fn relay_url_validation_rejects_bad_urls() {
        assert!(relay_map_for("not a url").is_err());
        assert!(relay_map_for("ftp://relay.example.com").is_err());
        assert!(relay_map_for("https://").is_err());
        assert!(relay_map_for("").is_err());
        assert!(relay_map_for("https://relay.example.com").is_ok());
        assert!(relay_map_for("http://127.0.0.1:12345").is_ok());
    }

    #[test]
    fn relay_url_validation_rejects_credentials_and_never_echoes_them() {
        for bad in [
            "https://user:secretpass@relay.example.com",
            "https://relay.example.com/?token=secretpass",
            "https://relay.example.com/#secretpass",
        ] {
            let err = relay_map_for(bad).unwrap_err().to_string();
            assert!(
                !err.contains("secretpass"),
                "error must not echo the URL: {err}"
            );
        }
    }

    #[test]
    fn dial_relay_urls_filtered_to_consented_mode() {
        let custom: RelayUrl = "https://relay.example.com".parse().unwrap();
        let foreign: RelayUrl = "https://attacker.example.net".parse().unwrap();
        // Local/DHT: no relay URL is ever dialed.
        assert!(!relay_url_allowed(&NodeMode::Local, &custom));
        assert!(!relay_url_allowed(&NodeMode::WithDht, &custom));
        // Custom: only the configured relay (equivalent
        // spellings canonicalise), never a foreign one from a
        // peer's address.
        let mode = NodeMode::CustomRelay {
            url: "https://relay.example.com/".to_string(),
        };
        assert!(relay_url_allowed(&mode, &custom));
        assert!(!relay_url_allowed(&mode, &foreign));
        // n0: a foreign relay is not in the default map.
        assert!(!relay_url_allowed(&NodeMode::WithN0Relay, &foreign));
    }

    #[tokio::test]
    async fn bind_with_relay_rejects_invalid_url() {
        let result = Node::bind_with_relay("not a url").await;
        assert!(
            matches!(result, Err(P2pError::InvalidAddress(_))),
            "expected InvalidAddress, got success"
        );
        let result = Node::bind_with_relay("ftp://relay.example.com").await;
        assert!(matches!(result, Err(P2pError::InvalidAddress(_))));
    }

    #[tokio::test]
    async fn bind_with_relay_local_address_binds_or_reports_transport() {
        // No relay is actually listening on this port. Binding the
        // endpoint itself must still succeed (the relay connection is
        // established lazily in the background) or fail with a genuine
        // transport error — never with an address validation error.
        let result = Node::bind_with_relay("https://127.0.0.1:12345").await;
        match result {
            Ok(node) => {
                assert_eq!(
                    node.mode(),
                    &NodeMode::CustomRelay {
                        url: "https://127.0.0.1:12345".to_string()
                    }
                );
                node.shutdown().await.unwrap();
            }
            Err(P2pError::Transport(_)) => {}
            Err(other) => panic!("unexpected error binding with local relay URL: {other:?}"),
        }
    }

    #[tokio::test]
    async fn tokio_udp_loopback_round_trip() {
        // Sanity check for the audio-call diagnosis: plain tokio
        // UDP sockets exchanging datagrams on loopback. If this
        // fails, the sandbox blocks UDP and no WebRTC ICE test can
        // connect here; if it passes, an ICE stall is in the
        // WebRTC stack, not the sandbox.
        let a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        a.connect(b.local_addr().unwrap()).await.unwrap();
        b.connect(a.local_addr().unwrap()).await.unwrap();
        a.send(b"ping".as_slice()).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), b.recv(&mut buf))
            .await
            .expect("loopback UDP recv timed out")
            .unwrap();
        assert_eq!(&buf[..n], b"ping");
    }

    // Same-host dial address for a test node. `Node::addr()`
    // advertises interface addresses only (no loopback), so
    // dialing it from a sibling node in the same process
    // depended on the host's interface scope: on a runner
    // whose only address is private/benchmarking/fake-IP,
    // ranking filtered every candidate (or sprayed predicted
    // ports on the host's public IP) and the send burned its
    // whole connect budget against dead paths, stacking
    // with shutdown drain into the >60 s CI hang. Loopback
    // to the actually-bound port is the deterministic
    // same-host route and still exercises the real QUIC
    // send/recv path end to end.
    fn loopback_addr(node: &Node) -> EndpointAddr {
        EndpointAddr::new(node.id()).with_ip_addr(SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            node.bound_port(),
        )))
    }

    #[tokio::test]
    async fn two_nodes_exchange_a_frame() {
        // Two in-process nodes exchanging one frame over the real
        // transport. In environments where UDP is blocked (this
        // sandbox denies UDP sendto with EPERM) the dial cannot
        // complete, so a transport timeout skips the test instead of
        // hanging CI; on a host with working UDP it verifies the
        // full send/receive path.
        let node_a = Node::bind_local().await.unwrap();
        let node_b = Node::bind_local().await.unwrap();
        let sent = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            node_a.send_to(loopback_addr(&node_b), b"hello frame"),
        )
        .await;
        let Ok(Ok(())) = sent else {
            eprintln!("skipping two-node frame test: transport unavailable (UDP blocked?)");
            node_a.shutdown().await.unwrap();
            node_b.shutdown().await.unwrap();
            return;
        };
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), node_b.next_frame())
            .await
            .expect("frame receive timed out")
            .expect("node closed");
        assert_eq!(frame.peer, node_a.id());
        assert_eq!(frame.payload, b"hello frame");
        node_a.shutdown().await.unwrap();
        node_b.shutdown().await.unwrap();
    }

    // slice2 R1: trust refresh is live in-session — block
    // refuses at the gate, accept admits, only-accepted
    // toggle flips without restart. Inject path shares the
    // wire gate, so this is deterministic without UDP.
    #[tokio::test]
    async fn trust_gate_block_accept_toggle_live_in_session() {
        use crate::connection_manager::{InboundTrustCache, PeerTrust};
        use std::collections::HashMap;
        let cache = Arc::new(InboundTrustCache::new());
        let gate_cache = Arc::clone(&cache);
        let node = Node::bind_with_trust_gate(
            NodeMode::Local,
            Some(SecretKey::generate()),
            &[],
            Arc::new(move |peer| gate_cache.admission(peer.as_bytes())),
        )
        .await
        .unwrap();
        let peer = SecretKey::generate().public();
        let stranger = SecretKey::generate().public();
        // Unknown admitted under tight budgets (toggle off).
        node.inject_frame(peer, b"hi".to_vec()).await.unwrap();
        let frame = node.next_frame().await.unwrap();
        assert_eq!(frame.purpose, ChannelPurpose::Messaging);
        // Accept in-session: admitted, purpose carried.
        cache.replace(
            HashMap::from([(*peer.as_bytes(), PeerTrust::Accepted)]),
            false,
        );
        node.inject_frame_with_purpose(peer, b"bulk".to_vec(), ChannelPurpose::BulkTransfer)
            .await
            .unwrap();
        assert_eq!(
            node.next_frame().await.unwrap().purpose,
            ChannelPurpose::BulkTransfer
        );
        // Block in-session: refused, nothing delivered.
        cache.replace(
            HashMap::from([(*peer.as_bytes(), PeerTrust::Banned)]),
            false,
        );
        assert!(node.inject_frame(peer, b"blocked".to_vec()).await.is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), node.next_frame())
                .await
                .is_err(),
            "banned frame must not be delivered"
        );
        // Toggle live: only-accepted on refuses stranger,
        // admits accepted; off admits stranger again.
        cache.replace(
            HashMap::from([(*peer.as_bytes(), PeerTrust::Accepted)]),
            true,
        );
        assert!(node.inject_frame(stranger, b"hi".to_vec()).await.is_err());
        node.inject_frame(peer, b"hi".to_vec()).await.unwrap();
        let _ = node.next_frame().await.unwrap();
        cache.replace(HashMap::new(), false);
        node.inject_frame(stranger, b"hi".to_vec()).await.unwrap();
        let _ = node.next_frame().await.unwrap();
        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn sends_reuse_one_pooled_connection() {
        // Two sends to the same peer ride one warm pooled
        // connection (one stream each), not two dials.
        // Same UDP-blocked skip pattern as the frame test.
        let node_a = Node::bind_local().await.unwrap();
        let node_b = Node::bind_local().await.unwrap();
        for payload in [b"first".as_slice(), b"second".as_slice()] {
            let sent = tokio::time::timeout(
                std::time::Duration::from_secs(8),
                node_a.send_to(loopback_addr(&node_b), payload),
            )
            .await;
            let Ok(Ok(())) = sent else {
                eprintln!("skipping pooled-connection test: transport unavailable");
                node_a.shutdown().await.unwrap();
                node_b.shutdown().await.unwrap();
                return;
            };
            let frame =
                tokio::time::timeout(std::time::Duration::from_secs(5), node_b.next_frame())
                    .await
                    .expect("frame receive timed out")
                    .expect("node closed");
            assert_eq!(frame.payload, payload);
        }
        assert_eq!(node_a.pooled_connections(), 1);
        node_a.shutdown().await.unwrap();
        node_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn dht_off_local_node_reports_disabled() {
        // DHT-off behaviour: a Local node reports Disabled, a DHT
        // lookup is honestly Unavailable (never a fake address),
        // and direct dial keeps working unchanged.
        let node = Node::bind_local().await.unwrap();
        assert_eq!(node.mode(), &NodeMode::Local);
        assert_eq!(node.dht_status(), DhtStatus::Disabled);
        assert!(node.dht_discovery().is_none());
        let unknown: EndpointId = SecretKey::generate().public();
        let outcome = node
            .find_peer_with_timeout(unknown, std::time::Duration::from_secs(1))
            .await;
        assert!(
            matches!(outcome, DhtLookup::Unavailable(_)),
            "DHT-off lookup must be Unavailable, got {outcome:?}"
        );
        assert!(outcome.into_endpoint_addr().is_none());
        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn dht_node_binds_and_unknown_peer_is_never_found() {
        // A WithDht node binds, publishes (best-effort), and looks
        // an unknown id up. The outcome is NotFound when the DHT
        // answers, or Unavailable when bootstrap is unreachable —
        // in this sandbox external UDP may be blocked, so both are
        // accepted. Found for a never-published id is never
        // accepted: that would be a fake result.
        let node = match Node::bind_with_dht().await {
            Ok(node) => node,
            Err(e) => panic!("bind_with_dht failed: {e}"),
        };
        assert_eq!(node.mode(), &NodeMode::WithDht);
        if let Some(dht) = node.dht_discovery() {
            // A rotating health-ordered window of the nine public
            // routers, pre-resolved to literal IPv4 addresses when
            // the client was built: unique, non-empty, at most the
            // whole default list, and every entry a literal
            // address (never a surprise hostname). The count
            // depends on how many router names resolve in this
            // environment, so it is bounded rather than fixed.
            let window = dht.bootstrap_nodes();
            assert!(
                !window.is_empty() && window.len() <= crate::dht::DHT_BOOTSTRAP_NODES.len(),
                "window {window:?}"
            );
            let unique: std::collections::HashSet<&String> = window.iter().collect();
            assert_eq!(unique.len(), window.len(), "window {window:?}");
            for node in window {
                assert!(
                    node.parse::<std::net::SocketAddrV4>().is_ok(),
                    "bootstrap node {node} is not a resolved IPv4 router address"
                );
            }
        }
        let unknown: EndpointId = SecretKey::generate().public();
        let outcome = node
            .find_peer_with_timeout(unknown, std::time::Duration::from_secs(8))
            .await;
        assert!(
            !outcome.is_found(),
            "unknown id must never resolve to an address, got {outcome:?}"
        );
        // After a lookup the status is Ready (DHT answered),
        // Unavailable (bootstrap unreachable / DHT failed to
        // start), or NotStarted (DHT failed to start leaves no
        // handle) — but never Disabled, and never a success the
        // lookup did not earn.
        match node.dht_status() {
            DhtStatus::Ready | DhtStatus::Unavailable { .. } | DhtStatus::NotStarted => {}
            DhtStatus::Disabled => panic!("WithDht node must not report DHT Disabled"),
        }
        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn bind_with_dht_and_key_uses_given_key() {
        let secret = SecretKey::generate();
        let node = Node::bind_with_dht_and_key(secret.clone()).await.unwrap();
        assert_eq!(node.id(), EndpointId::from(secret.public()));
        assert_eq!(node.mode(), &NodeMode::WithDht);
        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn bind_with_relay_and_key_uses_given_key() {
        let secret = SecretKey::generate();
        let node = Node::bind_with_relay_and_key("https://127.0.0.1:12346", secret.clone())
            .await
            .unwrap();
        assert_eq!(node.id(), EndpointId::from(secret.public()));
        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn self_dial_is_refused() {
        let node = Node::bind_local().await.unwrap();
        let own = node.addr();
        assert!(matches!(
            node.send_to(own, b"hello self").await,
            Err(P2pError::InvalidAddress(_))
        ));
        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn undialable_peer_fails_fast_not_after_connect_timeout() {
        // A peer whose only claimed address ranking filters
        // out (198.18.0.0/15 benchmarking / fake-IP TUN range)
        // has no route in Local mode: no relay, no lookup.
        // The dial must fail immediately, not burn the whole
        // 7 s CONNECT_TIMEOUT on an id-only connect that can
        // never succeed (stacked send/recv rounds were the
        // >60 s CI hang).
        let node = Node::bind_local().await.unwrap();
        let peer = SecretKey::generate().public();
        let addr = EndpointAddr::new(peer).with_ip_addr("198.19.0.2:42420".parse().unwrap());
        let started = std::time::Instant::now();
        let result = node.send_to(addr, b"hello nowhere").await;
        assert!(
            result.is_err(),
            "undialable peer must error, got {result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "undialable dial took {:?}; must fail fast, not after CONNECT_TIMEOUT",
            started.elapsed()
        );
        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn inject_frame_delivers_handshake_frame_locally() {
        let node = Node::bind_local().await.unwrap();
        let peer_secret = SecretKey::generate();
        let peer = EndpointId::from(peer_secret.public());
        let frame = HandshakeFrame::Initiate(vec![1, 2, 3, 4]);
        node.inject_frame(peer, frame.to_bytes()).await.unwrap();
        let received = tokio::time::timeout(std::time::Duration::from_secs(5), node.next_frame())
            .await
            .expect("injected frame timed out")
            .expect("node closed");
        assert_eq!(received.peer, peer);
        assert_eq!(
            HandshakeFrame::from_bytes(&received.payload).unwrap(),
            frame
        );
        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn two_nodes_exchange_a_handshake_frame() {
        // Same pattern as `two_nodes_exchange_a_frame`: the real
        // transport is tried first, and a transport timeout skips
        // the test in environments where UDP is blocked instead of
        // hanging CI.
        let node_a = Node::bind_local().await.unwrap();
        let node_b = Node::bind_local().await.unwrap();
        let frame = HandshakeFrame::Respond(vec![7, 7, 7]);
        let sent = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            node_a.send_handshake(loopback_addr(&node_b), &frame),
        )
        .await;
        let Ok(Ok(())) = sent else {
            eprintln!("skipping two-node handshake test: transport unavailable (UDP blocked?)");
            node_a.shutdown().await.unwrap();
            node_b.shutdown().await.unwrap();
            return;
        };
        let received = tokio::time::timeout(std::time::Duration::from_secs(5), node_b.next_frame())
            .await
            .expect("handshake frame receive timed out")
            .expect("node closed");
        assert_eq!(received.peer, node_a.id());
        assert_eq!(
            HandshakeFrame::from_bytes(&received.payload).unwrap(),
            frame
        );
        node_a.shutdown().await.unwrap();
        node_b.shutdown().await.unwrap();
    }

    #[test]
    fn dial_plan_e2e_mapped_relay_private_demoted() {
        // slice8 R2 e2e: real mapped+relay in plan, private
        // remote never first, counts include relay.
        use crate::connectivity_checks::{Candidate, CandidateKind};
        let local = [Candidate {
            addr: "93.184.216.9:42420".parse().unwrap(),
            kind: CandidateKind::Mapped,
            local_preference: 60_000,
            component: 1,
        }];
        let ranked: Vec<SocketAddr> = vec![
            "192.168.1.50:42420".parse().unwrap(),
            "93.184.216.7:50000".parse().unwrap(),
        ];
        let relay: Vec<SocketAddr> = vec!["93.184.216.20:42420".parse().unwrap()];
        let plan = build_dial_plan(
            b"aaa",
            b"bbb",
            &local,
            &RemoteDialSets {
                ranked: &ranked,
                candidates: &ranked,
                predicted: &[],
                mapped_remote: Some("93.184.216.8:42420".parse().unwrap()),
                relay_addrs: &relay,
            },
            1_000,
        );
        let counts = plan.session.session().remote_counts();
        // Two mapped entries: the healthy mapped address and the
        // private remote demoted inside the mapped count.
        assert_eq!(counts.mapped, 2);
        assert_eq!(counts.mapped_demoted, 1);
        assert_eq!(counts.relay, 1);
        assert_eq!(counts.host, 0);
        let pairs = plan.session.session().pairs();
        assert_ne!(
            pairs.first().unwrap().remote.addr,
            "192.168.1.50:42420".parse::<SocketAddr>().unwrap()
        );
        assert!(pairs.iter().any(|p| p.remote.kind == CandidateKind::Relay));
    }
}
