//! An iroh endpoint bound to the aether protocol.

use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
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

use crate::{
    P2pError, Result,
    dht::{DhtDiagnostics, DhtDiscovery, DhtLookup, DhtStatus, endpoint_data_for},
    protocol::{ALPN, AetherProtocol, HandshakeFrame, IncomingFrame, write_frame},
};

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
/// and handshakes are far below this; file chunks (64 KiB of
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
    nat_kind: crate::stun::NatMapping,
    port_allocation: crate::stun::PortAllocation,
}

pub struct Node {
    endpoint: Endpoint,
    router: Router,
    /// Behind an async mutex so `Node` is shareable (`Arc<Node>`):
    /// the app spawns one task per outbound request instead of
    /// serialising every send behind the slowest dial, while the
    /// single receiver still has exactly one consumer at a time.
    receiver: tokio::sync::Mutex<mpsc::Receiver<IncomingFrame>>,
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
    /// fresh QUIC handshake + slow-start from a 14 KiB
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
    /// Live UPnP/NAT-PMP router mapping for the bound port
    /// (DHT mode only, home-Wi-Fi case): a stable public
    /// candidate published via `add_external_addr`, renewed
    /// before lease expiry, released on network change /
    /// shutdown. `None` on CGNAT/mobile data — honest, the
    /// STUN/spray/relay paths carry those.
    mapped: Arc<Mutex<Option<crate::port_mapping::ManagedMapping>>>,
    /// Generation fence for the mapping task: a network
    /// change bumps it so a sleeping renewal task from the
    /// old network can never re-publish a stale mapping.
    mapping_generation: Arc<AtomicU64>,
    /// Last connectivity-check stage per peer (see
    /// `crate::connectivity_checks`): which fallback stage
    /// the most recent dial reached, with our ICE role, so
    /// diagnostics name DIRECT/SPRAY instead of a generic
    /// dial failure. Bounded like the observed map.
    dial_stages: Mutex<HashMap<EndpointId, DialStageRecord>>,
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
}

/// Warm-connection pool bound. Memory-safety only: each
/// entry is one QUIC connection's state, and 512 peers is
/// far beyond a phone's active conversations. Over the
/// bound, closed entries are pruned first, then arbitrary
/// live ones — an evicted peer simply redials on its
/// next send, so this never caps legitimate use.
pub const MAX_POOLED_CONNECTIONS: usize = 512;

/// Dialable reflexive candidates derived from STUN samples
/// for an endpoint bound to `bound_port`: `egress_ip:bound_port`
/// first (exact when the NAT is cone / port-preserving, the
/// common case), then the raw samples (a dialer infers the
/// allocator step from them for predicted-port spray under
/// symmetric NAT). Samples taken from the canonical socket
/// itself already carry the right port and dedupe against
/// the derived candidate. Capped at four, like every
/// published reflexive set.
fn reflexive_candidates(samples: &[SocketAddr], bound_port: u16) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    for sample in samples {
        let candidate = SocketAddr::new(sample.ip(), bound_port);
        if bound_port != 0 && !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    for sample in samples {
        if !out.contains(sample) {
            out.push(*sample);
        }
    }
    out.truncate(4);
    out
}

/// One ephemeral STUN re-probe + published-set swap, shared
/// by the network-change hook and the periodic refresh.
/// Ephemeral, never canonical: the endpoint already holds
/// 42420, so a canonical probe socket fails `EADDRINUSE`
/// deterministically. The samples still reveal the current
/// egress IP and allocator step; the derived
/// `egress:bound_port` candidate is cone-exact and the
/// samples feed a dialer's port prediction. An unanswered
/// probe keeps the previous set (stale beats withdrawn).
async fn refresh_reflexive(
    endpoint: &Endpoint,
    reflexive: &std::sync::Arc<std::sync::Mutex<ReflexiveState>>,
    bound_port: u16,
    reason: &str,
) {
    let Some(probed) =
        crate::stun::discover_reflexive_ephemeral_classified(Duration::from_millis(2500)).await
    else {
        warn!("{reason}: STUN re-probe unanswered, keeping previous reflexive");
        return;
    };
    let mut samples = probed.samples.clone();
    if samples.is_empty() {
        samples.push(probed.addr);
    }
    let mut fresh = reflexive_candidates(&samples, bound_port);
    // Same egress IP as before: the old samples may be
    // mappings of the canonical socket itself and stay
    // valid; keep them behind the fresh set.
    let old = reflexive
        .lock()
        .map(|state| state.published.clone())
        .unwrap_or_default();
    for addr in &old {
        if addr.ip() == probed.addr.ip() && !fresh.contains(addr) && fresh.len() < 4 {
            fresh.push(*addr);
        }
    }
    if fresh.is_empty() {
        return;
    }
    for addr in &fresh {
        endpoint.add_external_addr(*addr).await;
    }
    let stale = reflexive
        .lock()
        .map(|mut state| {
            state.addr = fresh.first().copied();
            state.nat_kind = probed.nat;
            state.port_allocation = probed.allocation;
            std::mem::replace(&mut state.published, fresh.clone())
        })
        .unwrap_or_default();
    for addr in stale {
        if !fresh.contains(&addr) {
            endpoint.remove_external_addr(&addr).await;
        }
    }
    info!(
        "{reason}: reflexive refreshed to {:?} (NAT {:?})",
        fresh.first(),
        probed.nat
    );
}

/// Background UPnP/NAT-PMP mapping lifecycle for the bound
/// port: discover, publish via `add_external_addr`, renew
/// at half-lease, withdraw + re-discover when renewal
/// fails, retry discovery on a slow cadence when no router
/// answers (CGNAT today, home Wi-Fi after a handover — the
/// network-change hook also respawns this immediately).
/// Generation-fenced: a task from before a network change
/// exits at its next wake instead of re-publishing the old
/// network's mapping.
fn spawn_port_mapping(
    endpoint: Endpoint,
    mapped: Arc<Mutex<Option<crate::port_mapping::ManagedMapping>>>,
    generation: Arc<AtomicU64>,
    bound_port: u16,
) {
    let my_generation = generation.load(Ordering::SeqCst);
    tokio::spawn(async move {
        loop {
            if generation.load(Ordering::SeqCst) != my_generation {
                return;
            }
            let gateway = crate::port_mapping::default_gateway_ipv4();
            let client =
                crate::port_mapping::lan_client_for(gateway, &crate::discovery::local_ipv4_addrs());
            // No LAN client = no IGD to ask (CGNAT-only /
            // public interface): skip SSDP noise entirely.
            let managed = if client.is_some() {
                crate::port_mapping::map_port_managed(
                    gateway,
                    client,
                    bound_port,
                    Duration::from_secs(6),
                )
                .await
            } else {
                None
            };
            let Some(mut managed) = managed else {
                tokio::time::sleep(Duration::from_secs(120)).await;
                continue;
            };
            if generation.load(Ordering::SeqCst) != my_generation {
                managed.unmap().await;
                return;
            }
            let external = managed.mapping.external;
            endpoint.add_external_addr(external).await;
            info!(
                "router port mapping published {external} via {:?} (lease {}s)",
                managed.mapping.protocol, managed.mapping.lease_secs
            );
            if let Ok(mut slot) = mapped.lock() {
                *slot = Some(managed.clone());
            }
            // Renewal loop for this mapping.
            let mut external = external;
            loop {
                tokio::time::sleep(managed.mapping.renewal_delay()).await;
                if generation.load(Ordering::SeqCst) != my_generation {
                    return;
                }
                match managed.renew(Duration::from_secs(6)).await {
                    Some(now_external) => {
                        if now_external != external {
                            endpoint.add_external_addr(now_external).await;
                            endpoint.remove_external_addr(&external).await;
                            info!("router port mapping moved to {now_external}");
                            external = now_external;
                        }
                        if let Ok(mut slot) = mapped.lock() {
                            *slot = Some(managed.clone());
                        }
                    }
                    None => {
                        warn!("router port mapping renewal failed; withdrawing {external}");
                        endpoint.remove_external_addr(&external).await;
                        if let Ok(mut slot) = mapped.lock() {
                            *slot = None;
                        }
                        break;
                    }
                }
            }
        }
    });
}

/// Classify a remote dial candidate for the check plan:
/// private/loopback/link-local is a host candidate,
/// everything else ranked is reflexive (published mapping
/// or sample). Predicted variants are classified by the
/// caller, which knows which addresses it invented.
fn remote_candidate_kind(addr: SocketAddr) -> crate::connectivity_checks::CandidateKind {
    use crate::connectivity_checks::CandidateKind;
    match addr.ip() {
        std::net::IpAddr::V4(v4) if v4.is_private() || v4.is_loopback() || v4.is_link_local() => {
            CandidateKind::Host
        }
        std::net::IpAddr::V6(v6) if v6.is_loopback() => CandidateKind::Host,
        _ => CandidateKind::Reflexive,
    }
}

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
    session: crate::connectivity_checks::CheckSession,
    exact: Vec<SocketAddr>,
}

fn build_dial_plan(
    local_id: &[u8],
    remote_id: &[u8],
    local: &[crate::connectivity_checks::Candidate],
    ranked: &[SocketAddr],
    candidates: &[SocketAddr],
    predicted: &[SocketAddr],
) -> DialPlan {
    use crate::connectivity_checks::{
        Candidate, CandidateKind, CheckSession, form_pairs, role_for,
    };
    let role = role_for(local_id, remote_id);
    let preference =
        |index: usize| u16::try_from(60_000usize.saturating_sub(index * 100)).unwrap_or(0);
    let mut remote: Vec<Candidate> = ranked
        .iter()
        .enumerate()
        .map(|(index, addr)| Candidate {
            addr: *addr,
            kind: remote_candidate_kind(*addr),
            local_preference: preference(index),
            component: 1,
        })
        .collect();
    remote.extend(predicted.iter().enumerate().map(|(index, addr)| Candidate {
        addr: *addr,
        kind: CandidateKind::Predicted,
        local_preference: preference(index),
        component: 1,
    }));
    let pairs = form_pairs(role, local, &remote, 96);
    // Order the exact dial set by best pair priority per
    // remote address; canonical variants (not in `ranked`,
    // so pairless) keep their relative order behind paired
    // addresses of equal priority via the stable sort.
    let mut exact: Vec<SocketAddr> = candidates.to_vec();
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
        session: CheckSession::new(role, pairs),
        exact,
    }
}

/// Simultaneous-open spray timing by role: the controlled
/// side bursts first so its outbound packets open its NAT
/// filtering before the controlling side's spray lands
/// (see `connectivity_checks::simultaneous_window`). Both
/// sides derive opposite roles from the same id pair, so
/// the asymmetry needs no round trip.
fn spray_delay(role: crate::connectivity_checks::Role) -> Duration {
    match role {
        crate::connectivity_checks::Role::Controlled => Duration::from_millis(50),
        crate::connectivity_checks::Role::Controlling => SPRAY_HAPPY_EYEBALLS_DELAY,
    }
}

impl Node {
    #[expect(clippy::too_many_lines)] // one linear bind sequence: STUN, canonical, fallback, DHT attach
    async fn bind(
        mode: NodeMode,
        secret: Option<SecretKey>,
        cached_bootstrap: &[String],
    ) -> Result<Self> {
        let (handler, receiver) = AetherProtocol::new(128);
        // Validate the relay URL before any network contact, so
        // a malformed URL fails without probing anything.
        let relay_url = match &mode {
            NodeMode::CustomRelay { url } => Some(relay_map_for(url)?),
            _ => None,
        };
        // STUN before bind (DHT mode only): probe from the
        // canonical port so the NAT mapping matches the socket
        // iroh is about to bind. Local mode contacts nobody.
        let probed = if mode == NodeMode::WithDht {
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
        let make_builder = |secret: &Option<SecretKey>| {
            let mut builder = match &mode {
                NodeMode::WithN0Relay => Endpoint::builder(presets::N0),
                _ => Endpoint::builder(presets::Minimal),
            };
            builder = builder
                .alpns(vec![ALPN.to_vec()])
                .transport_config(crate::transport::aether_transport_config());
            if let Some(key) = secret {
                builder = builder.secret_key(key.clone());
            }
            match &mode {
                NodeMode::Local | NodeMode::WithDht => builder.relay_mode(RelayMode::Disabled),
                NodeMode::WithN0Relay => builder,
                NodeMode::CustomRelay { .. } => builder.relay_mode(RelayMode::Custom(
                    relay_url.clone().expect("validated above"),
                )),
            }
        };
        // Canonical bind first: stable port across restarts keeps
        // DHT records, invites and known-peer entries valid.
        // IPv6 is optional (not every network has it); IPv4 is
        // required for the canonical attempt to count.
        let canonical = make_builder(&secret)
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
                Ok(endpoint) => (endpoint, crate::endpoints::CANONICAL_PORT),
                Err(e) => {
                    warn!(
                        "canonical port {} unavailable ({e}); falling back to ephemeral port — advertised addresses will carry the actual port",
                        crate::endpoints::CANONICAL_PORT
                    );
                    let endpoint = make_builder(&secret)
                        .bind()
                        .await
                        .map_err(|e| P2pError::Transport(e.to_string()))?;
                    let port = crate::endpoints::canonical_advertise_port(&endpoint.addr());
                    (endpoint, port)
                }
            },
            Err(e) => {
                warn!("canonical bind setup failed ({e}); using ephemeral port");
                let endpoint = make_builder(&secret)
                    .bind()
                    .await
                    .map_err(|e| P2pError::Transport(e.to_string()))?;
                let port = crate::endpoints::canonical_advertise_port(&endpoint.addr());
                (endpoint, port)
            }
        };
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
        let mut published_reflexive: Vec<SocketAddr> = Vec::new();
        let mut samples = reflexive_samples.clone();
        if samples.is_empty()
            && let Some(addr) = reflexive
        {
            samples.push(addr);
        }
        for addr in reflexive_candidates(&samples, bound_port) {
            endpoint.add_external_addr(addr).await;
            published_reflexive.push(addr);
        }
        let reflexive_addr = published_reflexive.first().copied();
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
        let (dht, dht_error) = if mode == NodeMode::WithDht {
            match DhtDiscovery::with_secret_and_cached(
                endpoint.secret_key().clone(),
                cached_bootstrap,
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
        let reflexive_state = std::sync::Arc::new(std::sync::Mutex::new(ReflexiveState {
            addr: reflexive_addr,
            published: published_reflexive.clone(),
            nat_kind,
            port_allocation,
        }));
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
        if mode == NodeMode::WithDht && published_reflexive.is_empty() {
            let endpoint = endpoint.clone();
            let reflexive_state = reflexive_state.clone();
            tokio::spawn(async move {
                for delay_secs in [2_u64, 5, 15, 30, 60] {
                    tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                    let Some(probed) = crate::stun::discover_reflexive_ephemeral_classified(
                        Duration::from_millis(2500),
                    )
                    .await
                    else {
                        continue;
                    };
                    let mut samples = probed.samples.clone();
                    if samples.is_empty() {
                        samples.push(probed.addr);
                    }
                    let fresh = reflexive_candidates(&samples, bound_port);
                    if fresh.is_empty() {
                        continue;
                    }
                    for addr in &fresh {
                        endpoint.add_external_addr(*addr).await;
                    }
                    if let Ok(mut state) = reflexive_state.lock() {
                        state.addr = fresh.first().copied();
                        state.published.clone_from(&fresh);
                        state.nat_kind = probed.nat;
                        state.port_allocation = probed.allocation;
                    }
                    info!(
                        "STUN retry published reflexive candidate(s) {fresh:?} (NAT {:?})",
                        probed.nat
                    );
                    return;
                }
                warn!("STUN retries exhausted; no reflexive candidate published this session");
            });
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
        if mode == NodeMode::WithDht {
            let endpoint = endpoint.clone();
            let reflexive_state = reflexive_state.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    refresh_reflexive(&endpoint, &reflexive_state, bound_port, "periodic").await;
                }
            });
        }
        // Router port mapping (UPnP IGD / NAT-PMP), DHT mode
        // only like STUN: on home Wi-Fi this publishes a
        // stable public candidate (`egress:42420` the router
        // actually forwards) instead of relying on
        // hole-punch timing against a cone NAT we own. The
        // task renews before lease expiry and re-discovers
        // after failure; network change fences it by
        // generation. CGNAT/mobile data finds no IGD and
        // honestly publishes nothing extra.
        let mapped: Arc<Mutex<Option<crate::port_mapping::ManagedMapping>>> =
            Arc::new(Mutex::new(None));
        let mapping_generation = Arc::new(AtomicU64::new(0));
        if mode == NodeMode::WithDht {
            spawn_port_mapping(
                endpoint.clone(),
                Arc::clone(&mapped),
                Arc::clone(&mapping_generation),
                bound_port,
            );
        }
        let router = Router::builder(endpoint.clone())
            .accept(ALPN, handler.clone())
            .spawn();
        Ok(Self {
            endpoint,
            router,
            receiver: tokio::sync::Mutex::new(receiver),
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
            mapped,
            mapping_generation,
            dial_stages: Mutex::new(HashMap::new()),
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
        let (addr, push, _relay) = self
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
    )> {
        let dht = self.dht.as_ref()?;
        let info = if fresh {
            dht.lookup_info_fresh_with_timeout(peer, timeout).await?
        } else {
            dht.lookup_info_with_timeout(peer, timeout).await?
        };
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
        Some((ranked, push, relay))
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
        let combined = crate::relay::combine_user_data(push_segment.as_deref(), relay);
        if (push.is_some() || relay.is_some()) && combined.is_none() {
            warn!("push + relay user data exceeds DHT record limit; keeping previous");
            return;
        }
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
        self.pooled_connection_inner(addr, crate::endpoints::AddrSource::Invite, true)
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

    /// Connect to a peer and open a bidirectional stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn connect(&self, addr: EndpointAddr) -> Result<Connection> {
        self.connect_from(addr, crate::endpoints::AddrSource::Invite)
            .await
    }

    /// Connect with addresses that came from a DHT record:
    /// foreign/loopback filtering applies (see `endpoints`).
    ///
    /// # Errors
    /// Returns an error if the connection cannot be established.
    pub async fn connect_dht(&self, addr: EndpointAddr) -> Result<Connection> {
        self.connect_from(addr, crate::endpoints::AddrSource::Dht)
            .await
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

    async fn connect_from(
        &self,
        addr: EndpointAddr,
        source: crate::endpoints::AddrSource,
    ) -> Result<Connection> {
        self.connect_from_inner(addr, source, false).await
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
        let observed = self.handler.observed_addrs(&addr.id);
        let ranked = crate::endpoints::rank_addrs(
            observed.into_iter().chain(addr.ip_addrs().copied()),
            source,
            &crate::discovery::local_ipv4_addrs(),
            crate::endpoints::MAX_DIAL_ADDRS,
        );
        // Cap the exact dial set: ranking keeps up to 128
        // addresses, and handing iroh all of them spends
        // the connect budget probing stale churn — the
        // fresh candidate at the head can starve behind
        // dead paths. Observed + freshest ranked first, so
        // 32 exact paths is far beyond a real multi-homed
        // peer; the spray set below still derives from the
        // full ranked samples.
        let mut candidates = crate::endpoints::with_canonical_variants(&ranked);
        candidates.truncate(32);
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
        // Connectivity-check plan (ICE coordination): role
        // from both endpoint ids, candidate pairs from our
        // host/mapped/reflexive set against the peer's
        // ranked + predicted set. The exact dial set is
        // re-ordered by pair priority, spray timing follows
        // the role (controlled bursts first), and the stage
        // reached is recorded for diagnostics.
        let mut plan = build_dial_plan(
            self.id().as_bytes(),
            addr.id.as_bytes(),
            &self.local_candidates(),
            &ranked,
            &candidates,
            &predicted,
        );
        self.record_dial_stage(addr.id, plan.role, plan.session.stage(), false);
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
        if predicted.is_empty() {
            // No spray candidates (cone/canonical): one
            // honest full attempt on the exact set.
            let result = tokio::time::timeout(connect_budget, self.endpoint.connect(dial, ALPN))
                .await
                .map_err(|_| {
                    P2pError::Transport(format!(
                        "connect timed out after {}s [stage={} role={:?}] \
                         (dead or foreign endpoint?)",
                        connect_budget.as_secs(),
                        plan.session.stage().code(),
                        plan.role
                    ))
                })?
                .map_err(|e| P2pError::Transport(e.to_string()));
            return result.map(|conn| self.finish_dial(addr.id, &mut plan, conn));
        }
        let mut dial2 = EndpointAddr::new(addr.id);
        for relay in dial.relay_urls().take(16) {
            dial2 = dial2.with_relay_url(relay.clone());
        }
        // Predicted ports first, nearest-first as generated:
        // iroh probes paths in candidate order, so burying
        // the window behind up to 128 exact/stale addresses
        // meant the Initial that completes the simultaneous
        // open was sent last or never inside the connect
        // budget. The freshest exact candidates follow (the
        // parallel exact dial already covers the full set).
        for socket in predicted.iter().take(80) {
            dial2 = dial2.with_ip_addr(*socket);
        }
        for socket in ranked.iter().take(16) {
            dial2 = dial2.with_ip_addr(*socket);
        }
        let deadline = tokio::time::Instant::now() + connect_budget;
        let exact = self.endpoint.connect(dial, ALPN);
        tokio::pin!(exact);
        // Head start for the exact path.
        match tokio::time::timeout(spray_delay(plan.role), &mut exact).await {
            Ok(Ok(conn)) => return Ok(self.finish_dial(addr.id, &mut plan, conn)),
            Ok(Err(_)) => {
                plan.session.advance_stage();
                self.record_dial_stage(addr.id, plan.role, plan.session.stage(), false);
                // Exact failed fast: spray alone, full
                // remaining budget.
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let result = tokio::time::timeout(remaining, self.endpoint.connect(dial2, ALPN))
                    .await
                    .map_err(|_| {
                        P2pError::Transport(format!(
                            "connect timed out after {}s incl. predicted-port spray \
                                 [stage={} role={:?}] (dead or foreign endpoint?)",
                            connect_budget.as_secs(),
                            plan.session.stage().code(),
                            plan.role
                        ))
                    })?
                    .map_err(|e| P2pError::Transport(e.to_string()));
                return result.map(|conn| self.finish_dial(addr.id, &mut plan, conn));
            }
            Err(_) => {}
        }
        // Race exact vs spray; first success wins, one
        // failure never cancels the other. Entering the
        // spray stage is recorded so a failure names SPRAY,
        // not a generic dial error.
        plan.session.advance_stage();
        self.record_dial_stage(addr.id, plan.role, plan.session.stage(), false);
        let spray_dial = self.endpoint.connect(dial2, ALPN);
        tokio::pin!(spray_dial);
        let mut exact_done = false;
        let mut spray_done = false;
        let mut last_err = String::new();
        loop {
            if exact_done && spray_done {
                return Err(P2pError::Transport(last_err));
            }
            tokio::select! {
                biased;
                result = &mut exact, if !exact_done => {
                    exact_done = true;
                    match result {
                        Ok(conn) => return Ok(self.finish_dial(addr.id, &mut plan, conn)),
                        Err(e) => last_err = e.to_string(),
                    }
                }
                result = &mut spray_dial, if !spray_done => {
                    spray_done = true;
                    match result {
                        Ok(conn) => return Ok(self.finish_dial(addr.id, &mut plan, conn)),
                        Err(e) => last_err = e.to_string(),
                    }
                }
                () = tokio::time::sleep_until(deadline) => {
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
    ) -> Result<Connection> {
        self.pooled_connection_inner(addr, source, false).await
    }

    async fn pooled_connection_inner(
        &self,
        addr: EndpointAddr,
        source: crate::endpoints::AddrSource,
        speculative: bool,
    ) -> Result<Connection> {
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
        let lock = {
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
                existing
            } else {
                let fresh = Arc::new(tokio::sync::Mutex::new(DialSlot::default()));
                locks.insert(peer, Arc::downgrade(&fresh));
                fresh
            }
        };
        let arrived = std::time::Instant::now();
        // Generation stamp: a network change during the dial
        // fences its result (see connection_manager).
        let dial_generation = self.network_generation();
        let result = {
            let mut slot = lock.lock().await;
            // The dial we queued behind may have pooled a live
            // connection for us.
            if let Some(conn) = self.pooled_live(&peer) {
                Ok(conn)
            } else if let Some((failed_at, message, failed_addr, failed_speculative)) =
                &slot.last_failure
                && *failed_at >= arrived
                && *failed_addr == addr
                && (!*failed_speculative || speculative)
            {
                // We queued behind that dial of the same
                // address set; share its failure instead of
                // serially redialing a dead peer. A different
                // (fresher) set falls through and dials.
                Err(P2pError::Transport(message.clone()))
            } else {
                match self
                    .connect_from_inner(addr.clone(), source, speculative)
                    .await
                {
                    Ok(conn) => {
                        // Stale-generation success: the network
                        // changed mid-dial, so this path is
                        // already dead. Close it and fail
                        // honestly; the caller's retry redials
                        // on the new network instead of pooling
                        // a corpse that eats the next send.
                        if !self.generation_is_current(dial_generation) {
                            conn.close(0u32.into(), b"stale generation");
                            slot.last_failure = Some((
                                std::time::Instant::now(),
                                "network changed during dial".to_string(),
                                addr,
                                speculative,
                            ));
                            return Err(P2pError::Transport(
                                "network changed during dial".to_string(),
                            ));
                        }
                        if let Ok(mut mgr) = self.conn_mgr.lock() {
                            mgr.dial_succeeded(*peer.as_bytes(), dial_generation);
                        }
                        if let Ok(mut pool) = self.connections.lock() {
                            pool.retain(|_, held| held.close_reason().is_none());
                            while pool.len() >= MAX_POOLED_CONNECTIONS {
                                let Some(victim) = pool.keys().next().copied() else {
                                    break;
                                };
                                pool.remove(&victim);
                            }
                            pool.insert(conn.remote_id(), conn.clone());
                        }
                        slot.last_failure = None;
                        Ok(conn)
                    }
                    Err(e) => {
                        if !speculative && let Ok(mut mgr) = self.conn_mgr.lock() {
                            // Background reconnect backoff;
                            // speculative warm failures never
                            // penalise the peer.
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                            mgr.dial_failed(*peer.as_bytes(), dial_generation, now);
                        }
                        slot.last_failure =
                            Some((std::time::Instant::now(), e.to_string(), addr, speculative));
                        Err(e)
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
        if let Ok(mut locks) = self.dial_locks.lock()
            && Arc::strong_count(&lock) == 1
            && locks
                .get(&peer)
                .is_some_and(|weak| weak.ptr_eq(&Arc::downgrade(&lock)))
        {
            locks.remove(&peer);
        }
        result
    }

    /// The pooled connection to `peer` when it is still open;
    /// a closed entry is evicted on sight.
    fn pooled_live(&self, peer: &EndpointId) -> Option<Connection> {
        let mut pool = self.connections.lock().ok()?;
        match pool.get(peer) {
            Some(conn) if conn.close_reason().is_none() => Some(conn.clone()),
            Some(_) => {
                pool.remove(peer);
                None
            }
            None => None,
        }
    }

    /// Evict `failed` from the pool — only if it is still the
    /// pooled connection. A concurrent send may already have
    /// replaced it with a fresh dial; evicting by peer alone
    /// would throw that healthy connection away.
    fn evict_connection(&self, peer: EndpointId, failed: &Connection) {
        if let Ok(mut pool) = self.connections.lock()
            && pool
                .get(&peer)
                .is_some_and(|held| held.stable_id() == failed.stable_id())
        {
            pool.remove(&peer);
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
    ) -> Result<(
        Connection,
        iroh::endpoint::SendStream,
        iroh::endpoint::RecvStream,
    )> {
        let peer = addr.id;
        let conn = self
            .pooled_connection(addr.clone(), crate::endpoints::AddrSource::Invite)
            .await?;
        match Self::open_bi_bounded(&conn).await {
            Ok((send, recv)) => Ok((conn, send, recv)),
            Err(first) => {
                self.evict_connection(peer, &conn);
                let conn = self
                    .pooled_connection(addr, crate::endpoints::AddrSource::Invite)
                    .await
                    .map_err(|_| P2pError::Transport(first.clone()))?;
                let (send, recv) = Self::open_bi_bounded(&conn)
                    .await
                    .map_err(P2pError::Transport)?;
                Ok((conn, send, recv))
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

    /// STUN reflexive address published for this node, when
    /// discovered (DHT mode, canonical bind). `None` in Local
    /// mode, when STUN did not answer, or on ephemeral fallback.
    #[must_use]
    pub fn reflexive_addr(&self) -> Option<SocketAddr> {
        self.reflexive.lock().ok().and_then(|state| state.addr)
    }

    /// Every STUN reflexive sample currently published for
    /// this node (up to four), freshest probe first. The
    /// rendezvous announce publishes each sample's port:
    /// `announce_peer` stores the DHT-observed source IP with
    /// the port it is given, so announcing the local bound
    /// port (42420) behind a NAT that does not preserve ports
    /// stores a candidate nobody can dial — the reflexive
    /// port is the mapping the NAT actually created for the
    /// canonical socket. Several samples also let a dialer
    /// infer the allocator step for port prediction.
    #[must_use]
    pub fn reflexive_addrs(&self) -> Vec<SocketAddr> {
        let mut addrs = self
            .reflexive
            .lock()
            .map_or_else(|_| Vec::new(), |state| state.published.clone());
        // The router-mapped address is the most stable
        // public candidate we own: announce it first (the
        // rendezvous announce + relay advert read this
        // list), ahead of STUN samples that expire with
        // their NAT mapping.
        if let Some(mapped) = self.mapped_addr() {
            addrs.retain(|addr| *addr != mapped);
            addrs.insert(0, mapped);
        }
        addrs
    }

    /// Live UPnP/NAT-PMP router-mapped public address for
    /// the bound port, when a mapping is held (DHT mode,
    /// home Wi-Fi). `None` on CGNAT/mobile data or before
    /// discovery answers — never a guessed address.
    #[must_use]
    pub fn mapped_addr(&self) -> Option<SocketAddr> {
        self.mapped
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(|managed| managed.mapping.external))
    }

    /// Last connectivity-check stage reached dialing
    /// `peer` (DIRECT/SPRAY/… with our ICE role and whether
    /// it connected), for diagnostics. `None` when we have
    /// not dialed this peer this session.
    #[must_use]
    pub fn dial_stage(&self, peer: &EndpointId) -> Option<DialStageRecord> {
        self.dial_stages.lock().ok()?.get(peer).copied()
    }

    fn record_dial_stage(
        &self,
        peer: EndpointId,
        role: crate::connectivity_checks::Role,
        stage: crate::connectivity_checks::FallbackStage,
        connected: bool,
    ) {
        if let Ok(mut stages) = self.dial_stages.lock() {
            // Bounded like the observed map: endpoint ids
            // are free to mint, diagnostics must not grow
            // without limit. Arbitrary eviction is fine —
            // this is a last-stage hint, not state.
            if stages.len() >= 512 && !stages.contains_key(&peer) {
                if let Some(oldest) = stages.keys().next().copied() {
                    stages.remove(&oldest);
                }
            }
            stages.insert(
                peer,
                DialStageRecord {
                    role,
                    stage,
                    connected,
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
        if let Some(mapped) = self.mapped_addr() {
            push(mapped, CandidateKind::Mapped);
        }
        for addr in self
            .reflexive
            .lock()
            .map_or_else(|_| Vec::new(), |state| state.published.clone())
        {
            push(addr, CandidateKind::Reflexive);
        }
        for ip in crate::discovery::local_ipv4_addrs() {
            push(SocketAddr::from((ip, self.bound_port)), CandidateKind::Host);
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
            .find(|path| path.is_selected())
            .and_then(|path| match path.remote_addr() {
                iroh::TransportAddr::Ip(addr) => Some(*addr),
                _ => None,
            });
        if let Some(remote) = winning
            && let Some(pair) = plan
                .session
                .pairs()
                .iter()
                .find(|pair| pair.remote.addr == remote)
                .copied()
        {
            plan.session
                .on_check_result(pair.local.addr, pair.remote.addr, true);
        }
        self.record_dial_stage(peer, plan.role, plan.session.stage(), true);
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
    /// (see inside); outside DHT mode only the pool drop and
    /// the iroh notification happen.
    pub fn on_network_change(&self) {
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
        let endpoint = self.endpoint.clone();
        let reflexive = self.reflexive.clone();
        let bound_port = self.bound_port;
        tokio::spawn(async move {
            refresh_reflexive(&endpoint, &reflexive, bound_port, "network change").await;
        });
        // The old network's router mapping is meaningless
        // on the new one: fence the renewal task, withdraw
        // + release the mapping, and re-discover (home
        // Wi-Fi after mobile data gains a mapped candidate
        // without an app restart).
        self.mapping_generation.fetch_add(1, Ordering::SeqCst);
        let old = self.mapped.lock().ok().and_then(|mut slot| slot.take());
        if let Some(old) = old {
            let endpoint = self.endpoint.clone();
            tokio::spawn(async move {
                endpoint.remove_external_addr(&old.mapping.external).await;
                old.unmap().await;
            });
        }
        spawn_port_mapping(
            self.endpoint.clone(),
            Arc::clone(&self.mapped),
            Arc::clone(&self.mapping_generation),
            self.bound_port,
        );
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
            .map_or(false, |mgr| mgr.is_current(generation))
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
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(P2pError::Transport(format!("peer refused the stream: {e}"))),
            Err(_) if payload_len <= DRAIN_CONFIRM_MAX_BYTES => Err(P2pError::Transport(
                "peer did not confirm frame receipt (dead path?)".to_string(),
            )),
            Err(_) => Ok(()),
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
            None => Box::pin(self.send_to(addr, payload)).await,
            Some(fragments) => {
                let peer = addr.id;
                let (conn, mut send, mut recv) = self.open_stream(addr).await?;
                let sent = async {
                    for fragment in &fragments {
                        write_frame(&mut send, &fragment.to_bytes()).await?;
                    }
                    send.finish()
                        .map_err(|e| P2pError::Transport(e.to_string()))?;
                    Self::drain_response(&mut recv, payload.len()).await
                }
                .await;
                if sent.is_err() {
                    // Never leave a connection that just failed
                    // a write/drain in the pool for the retry to
                    // reuse (see `open_stream`).
                    self.evict_connection(peer, &conn);
                }
                sent
            }
        }
    }

    /// Send one frame to a peer over a fresh stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn send_to(&self, addr: EndpointAddr, payload: &[u8]) -> Result<()> {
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
            let (conn, mut send, mut recv) = match self.open_stream(addr.clone()).await {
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
            let write_budget =
                Duration::from_secs((3 + payload.len() / (1024 * 1024)).min(15) as u64);
            let sent = async {
                tokio::time::timeout(write_budget, write_frame(&mut send, payload))
                    .await
                    .map_err(|_| P2pError::Transport("frame write timed out".to_string()))??;
                send.finish()
                    .map_err(|e| P2pError::Transport(e.to_string()))?;
                Self::drain_response(&mut recv, payload.len()).await
            }
            .await;
            match sent {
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
        Err(last_err.expect("two attempts always record an error"))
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
            .inject_frame(IncomingFrame { peer, payload })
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
        if let Ok(mut pool) = self.connections.lock() {
            pool.clear();
        }
        // Release the router mapping so the port is not
        // forwarded to a dead app until lease expiry, and
        // fence the renewal task.
        self.mapping_generation.fetch_add(1, Ordering::SeqCst);
        let old = self.mapped.lock().ok().and_then(|mut slot| slot.take());
        if let Some(old) = old {
            old.unmap().await;
        }
        self.router
            .shutdown()
            .await
            .map_err(|e| P2pError::Transport(e.to_string()))?;
        self.endpoint.close().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let ours = build_dial_plan(b"aaa", b"bbb", &local, &ranked, &ranked, &predicted);
        let theirs = build_dial_plan(b"bbb", b"aaa", &local, &ranked, &ranked, &predicted);
        assert_eq!(ours.role, Role::Controlling);
        assert_eq!(theirs.role, Role::Controlled);
        // Controlled bursts first (simultaneous open).
        assert!(spray_delay(theirs.role) < spray_delay(ours.role));
        // Predicted pairs exist but are held out of the
        // direct stage; exact set keeps both ranked addrs.
        assert_eq!(ours.exact.len(), 2);
        assert!(
            ours.session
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
        use crate::connectivity_checks::CandidateKind;
        assert_eq!(
            remote_candidate_kind("192.168.1.50:42420".parse().unwrap()),
            CandidateKind::Host
        );
        assert_eq!(
            remote_candidate_kind("93.184.216.7:50000".parse().unwrap()),
            CandidateKind::Reflexive
        );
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
        let _real = gate.acquire().await.unwrap();
        // Warm dial defers instantly instead of queueing
        // ahead of the next real send.
        assert!(gate.try_acquire_speculative().is_err());
        assert_eq!(gate.in_flight(), 1);
        drop(_real);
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
        let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
        // Ephemeral-probe samples: derived egress:bound_port
        // first (cone-exact), raw samples behind for spray.
        assert_eq!(
            reflexive_candidates(&[sa("93.184.216.7:50000"), sa("93.184.216.7:50016")], 42420),
            vec![
                sa("93.184.216.7:42420"),
                sa("93.184.216.7:50000"),
                sa("93.184.216.7:50016")
            ]
        );
        // Canonical-socket samples already carry the bound
        // port and dedupe.
        assert_eq!(
            reflexive_candidates(&[sa("93.184.216.7:42420")], 42420),
            vec![sa("93.184.216.7:42420")]
        );
        assert!(reflexive_candidates(&[], 42420).is_empty());
        assert!(reflexive_candidates(&[sa("93.184.216.7:50000")], 0).len() == 1);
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
            node_a.send_to(node_b.addr(), b"hello frame"),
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
                node_a.send_to(node_b.addr(), payload),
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
            // routers: exactly window-sized, unique, and every
            // entry a named default router (never a surprise host).
            let window = dht.bootstrap_nodes();
            assert_eq!(window.len(), crate::dht::DHT_BOOTSTRAP_WINDOW);
            let unique: std::collections::HashSet<&String> = window.iter().collect();
            assert_eq!(unique.len(), window.len(), "window {window:?}");
            for node in window {
                assert!(
                    crate::dht::DHT_BOOTSTRAP_NODES.contains(&node.as_str()),
                    "bootstrap node {node} is not a default router"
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
            node_a.send_handshake(node_b.addr(), &frame),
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
}
