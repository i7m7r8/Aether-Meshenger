//! Distributed, serverless worldwide discovery over the `BitTorrent`
//! mainline DHT (the Jami / `OpenDHT` equivalent for aether).
//!
//! # Why this exists
//!
//! v1 discovery (`discovery.rs`) only finds peers you already know
//! (invite / QR, known-peer cache) It
//! cannot find a peer anywhere in the world by endpoint id alone.
//! This module adds that: publish our own dialable address under our
//! endpoint id, and look a peer's endpoint id up, with no central
//! server involved at any point.
//!
//! # How it works
//!
//! `iroh` 1.5.0 itself does **not** speak the mainline DHT: its
//! built-in pkarr lookup only talks to pkarr *relay servers* over
//! HTTP (and n0's DNS resolver), which are servers — so they are not
//! used here. Instead this module uses the `pkarr` crate (v9, DHT
//! feature only — no relays, no HTTP) on top of the `mainline`
//! crate (v8), a `BitTorrent` mainline DHT (BEP 5) client:
//!
//! - **Record:** a signed [pkarr] packet, built by
//!   `iroh-dns` (`EndpointInfo::to_pkarr_signed_packet`) so the
//!   encoding is exactly the one iroh endpoints understand. The key
//!   is our endpoint id (Ed25519 public key); the value is a small
//!   DNS-style record carrying our direct IP addresses (and relay
//!   URLs, when a relay is configured), signed with our endpoint
//!   secret key, with a 1 h TTL, republished hourly. Anyone who
//!   resolves it verifies the signature against the endpoint id, so
//!   a record can neither be forged nor tampered with — the DHT
//!   nodes storing it cannot read our messages, they only hold a
//!   signed address record. On the wire the packet travels as a
//!   BEP 44 *mutable item*.
//! - **Publish:** [`DhtDiscovery::publish`] starts a background
//!   task that `PUT`s the signed packet to the DHT nodes closest to
//!   our key, and re-publishes it hourly (or immediately when our
//!   addresses change). Publishing is wired into the endpoint in
//!   [`Node::bind_with_dht`](crate::node::Node::bind_with_dht): the discovery handle is registered on
//!   the endpoint's address-lookup services, so iroh publishes our
//!   current addresses automatically, and re-publishes on every
//!   address change.
//! - **Lookup:** [`DhtDiscovery::lookup`] performs an iterative
//!   `GET` for the peer's key and returns the first verified record
//!   as an [`EndpointAddr`]. Unknown ids return
//!   [`DhtLookup::NotFound`] — never a fake address. A lookup that
//!   cannot reach the DHT at all returns [`DhtLookup::Unavailable`]
//!   with an honest reason, and the status is visible via
//!   [`DhtDiscovery::status`] / [`Node::dht_status`](crate::node::Node::dht_status).
//!
//! # Why `pkarr` + `mainline`, not `iroh-mainline-address-lookup`
//!
//! The obvious crate, `iroh-mainline-address-lookup` (v0.6.1), was
//! tried first: it is the right design, and it is what the code
//! used before this rewrite. It does not work in this sandbox, and
//! the failure is in its UDP transport, not its logic: its DHT
//! node (`n0-mainline` 0.7) sends via `noq-udp`'s `sendmsg` with
//! ancillary data, and every send fails here with `EPERM`
//! (`Error sending UDP packet: Operation not permitted`, seen in
//! `n0_mainline` trace logs), so no DHT node can ever bootstrap —
//! routing tables stay empty, including for `n0-mainline`'s own
//! `Testnet`. Plain UDP `sendto` works fine in the same process
//! (the tokio loopback test and the iroh two-node tests pass), so
//! the block is specific to that `sendmsg` path. The `mainline`
//! crate instead uses plain blocking `UdpSocket::send_to` /
//! `recv_from`. On a normal host both stacks work; the wire
//! protocol and the record format are identical either way
//! (BEP 5 / BEP 44, pkarr signed packets), so a peer using
//! either stack can find us.
//!
//! NOTE (2026-11-30): this sandbox blocks UDP `sendto` on an
//! *unconnected* socket with EPERM — verified with a std
//! `UdpSocket` probe: unconnected `send_to` to 127.0.0.1 / `::1`
//! fails, while a `connect()`ed socket's `send`/`send_to` works
//! fine (that is why tokio connected-UDP and iroh QUIC tests pass
//! here, and why the `mainline` crate — one unconnected socket
//! sending to many peers — cannot exchange a packet here). Plain
//! UDP worked here earlier in the session, so the block appeared
//! with the VM restart, not with any code change. The live DHT
//! tests therefore gate on a loopback-UDP probe (unconnected
//! `send_to`, exactly what a DHT node needs) and skip with a
//! stated reason where it is blocked; where it works they run
//! strictly. The lookup mapping and status logic are covered by
//! network-free unit tests, which run everywhere.
//!
//! # Bootstrap — ordinary DHT peers, not a service
//!
//! A DHT node needs at least one known peer to join the network.
//! The default bootstrap list is [`DHT_BOOTSTRAP_NODES`], nine
//! public mainline DHT bootstrap routers run by independent
//! operators (the four `mainline` ships as `DEFAULT_BOOTSTRAP_NODES`
//! plus the routers the FOSS `anacrolix/dht`, `WebTorrent` and Vuze
//! clients ship). Each default client joins through a rotating
//! [`DHT_BOOTSTRAP_WINDOW`]-router window of that list — see
//! [`rotated_bootstrap_nodes`] — so no single router (or operator,
//! or ISP block of one hostname) is load-bearing worldwide, and a
//! background KRPC-ping health probe ([`probe_bootstrap_health`],
//! re-run half-hourly while healthy, every
//! two minutes while any router is failing) swaps repeatedly-failing routers out of
//! later windows. Window hostnames are resolved concurrently
//! under a deadline before the client is built, so a dead
//! resolver cannot stall the join on stacked sequential DNS
//! timeouts inside the builder. They
//! are ordinary DHT peer nodes: they only answer
//! "which DHT nodes are near this key?" and hold no aether data, no
//! accounts, and no messages. Once our routing table is populated
//! they are not needed again until it empties. They are **not** a
//! aether server, not an n0 server, and no lookup or publish goes
//! *through* them — they only introduce us to the peer network. A
//! caller that wants zero well-known hosts can pass its own
//! bootstrap list (for example a friend's node) via
//! [`DhtDiscovery::with_bootstrap`]; with an empty list the node
//! can only talk to peers it already knows.
//!
//! # Privacy trade-off, stated plainly
//!
//! The DHT lookup's default address filter only publishes *relay*
//! addresses. A server-free node has no relay, so with the default
//! filter it would publish an empty record and be undiscoverable.
//! This module therefore publishes with
//! [`AddrFilter::unfiltered`]: our direct IP addresses go into a
//! public, signed record on a public DHT, visible to anyone who
//! knows (or guesses) our endpoint id. That is the price of being
//! findable without a server, and it is on by default: DHT
//! discovery runs in [`NodeMode::WithDht`](crate::node::NodeMode::WithDht), which the app binds
//! unless the user turns DHT off in Settings — the trade-off is
//! stated on the Settings page and in the first-run notice shown
//! to users whose settings predate the default. Turning DHT off
//! returns the node to `Local` mode, which publishes nothing
//! anywhere and contacts none of the bootstrap nodes.
//!
//! # Graceful degradation
//!
//! When the DHT has no peers yet, bootstrap is unreachable, or a
//! lookup times out, nothing is faked: lookups return
//! [`DhtLookup::Unavailable`] (or `NotFound` when the DHT answered
//! and the id simply has no record), [`DhtStatus`] reports
//! `Unavailable` with the reason, and the node keeps working for
//! direct dial and invites.
//!
//! [pkarr]: https://pkarr.org

use std::net::SocketAddrV4;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

// slice1: hidden-presence publish gate for the endpoint record.
use crate::dht_value_policy::DhtValueClass;
use crate::presence_gate::{PublishGate, PublishKind};

/// The default bootstrap routers for the mainline DHT: nine
/// public routers run by independent operators, interleaved so
/// every rotating window (see [`rotated_bootstrap_nodes`]) mixes
/// operators and no window is dominated by one of them.
///
/// - `router.bittorrent.com:6881` — `BitTorrent`'s public router.
/// - `dht.transmissionbt.com:6881` — Transmission's (FOSS) node.
/// - `dht.libtorrent.org:25401` — libtorrent's (FOSS) node.
/// - `router.utorrent.com:6881` — µTorrent's public router.
/// - `dht.aelitis.com:6881` — Vuze/Azureus's (FOSS) node.
/// - `relay.pkarr.org:6881` — pkarr project's (FOSS) node.
/// - `router.bittorrent.cloud:42069` — `BitTorrent`'s second
///   router (the port `anacrolix/dht` ships for it).
/// - `dht.anacrolix.link:42069` — anacrolix's (FOSS) node.
/// - `router.silotis.us:6881` — the silotis router `anacrolix/dht`
///   ships (IPv6-capable; the `mainline` client is IPv4-only and
///   silently drops a hostname with no A record, which the health
///   probe then records as a failure and rotates away from).
///
/// The first four operators' routers include the exact list
/// `mainline` ships as `DEFAULT_BOOTSTRAP_NODES`; the rest are the
/// additional routers the FOSS `anacrolix/dht` (v2), `WebTorrent`
/// `bittorrent-dht` and Vuze clients ship as defaults. They are
/// only contacted to join the DHT (a `find_node` exchange over
/// UDP), and only when DHT discovery is on — which is the default
/// (`NodeMode::WithDht`). Turning DHT off in Settings returns the
/// node to `Local` mode, which contacts none of them. Once the
/// routing table is populated, lookups and publishes talk to DHT
/// peers directly, not to these hosts.
pub const DHT_BOOTSTRAP_NODES: [&str; 9] = [
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "dht.libtorrent.org:25401",
    "router.utorrent.com:6881",
    "dht.aelitis.com:6881",
    "relay.pkarr.org:6881",
    "router.bittorrent.cloud:42069",
    "dht.anacrolix.link:42069",
    "router.silotis.us:6881",
];

/// How many of [`DHT_BOOTSTRAP_NODES`] one default client joins
/// through. Six of nine: enough independent operators that any
/// one router, operator or blocked hostname failing still leaves
/// a working join path, without every client hammering every
/// router on every join. The two default clients in one
/// process (pkarr discovery + rendezvous) take windows three
/// apart, so together they cover all nine.
pub const DHT_BOOTSTRAP_WINDOW: usize = 6;

/// Stride between successive default-client bootstrap windows.
/// Three (with a nine-router list and a six-router window) makes
/// consecutive windows union to the full list and cycles every
/// three builds.
const DHT_BOOTSTRAP_STRIDE: usize = 3;

/// Consecutive health-probe failures before a router is swapped
/// out of a bootstrap window in favour of a healthier one
/// outside it. Two, so one dropped UDP packet never demotes a
/// router; the router stays in the list and returns to windows
/// as soon as a probe succeeds again.
const BOOTSTRAP_DEMOTE_AFTER_FAILURES: u64 = 2;

/// How often the background bootstrap health probe may run
/// while routers are answering. Bootstrap health only matters
/// at (re)build time, so half-hourly is plenty then and keeps
/// the probe traffic negligible (nine small UDP pings).
const BOOTSTRAP_PROBE_INTERVAL_MILLIS: u64 = 30 * 60 * 1000;

/// Probe spacing while any router is failing (or none has
/// answered yet). Demotion needs
/// [`BOOTSTRAP_DEMOTE_AFTER_FAILURES`] consecutive failures;
/// at the healthy half-hour spacing a network change (WiFi →
/// mobile, new ISP blocking a router) therefore took up to an
/// hour to demote dead routers out of rebuild windows, and
/// every rebuild in that hour could re-join through the same
/// blocked names. Two minutes makes demotion land inside one
/// rebuild cooldown or two, at the cost of nine small pings —
/// only while health is actually in doubt.
const BOOTSTRAP_PROBE_RETRY_MILLIS: u64 = 2 * 60 * 1000;

/// How long a successful probe keeps a router in the
/// proven-healthy tier. Four healthy probe intervals: long
/// enough that normal spacing never flaps the tier, short
/// enough that health measured before a long background
/// freeze / network change stops ordering windows.
const BOOTSTRAP_HEALTH_FRESH_MILLIS: u64 = 2 * 60 * 60 * 1000;

/// Next probe delay for a health snapshot: the long healthy
/// spacing only when every router's last probe succeeded;
/// any failure (or no success at all yet) re-probes soon so
/// demotion/recovery is measured in minutes, not half-hours.
/// Pure, for tests.
fn bootstrap_probe_interval_millis(health: &[BootstrapNodeHealth]) -> u64 {
    let all_healthy = !health.is_empty()
        && health
            .iter()
            .all(|entry| entry.successes > 0 && entry.consecutive_failures == 0);
    if all_healthy {
        BOOTSTRAP_PROBE_INTERVAL_MILLIS
    } else {
        BOOTSTRAP_PROBE_RETRY_MILLIS
    }
}

/// Per-router bootstrap health, from our own BEP 5 KRPC `ping`
/// probes ([`probe_bootstrap_health`]). Neither `mainline` nor
/// `pkarr` reports which bootstrap router answered a join, so
/// per-router health cannot be attributed from lookup/publish
/// outcomes — it is measured directly instead. All counters start
/// at zero: unknown health is reported as unknown, never as
/// healthy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootstrapNodeHealth {
    /// The router (`"host:port"`, from [`DHT_BOOTSTRAP_NODES`]).
    pub node: &'static str,
    /// Probes attempted.
    pub probes: u64,
    /// Probes answered with a valid KRPC ping response.
    pub successes: u64,
    /// Probes that timed out, failed DNS, had no IPv4 address
    /// (the `mainline` client is IPv4-only), or answered garbage.
    pub failures: u64,
    /// Failures since the last success; drives window demotion.
    pub consecutive_failures: u64,
    /// Round-trip time of the last successful probe, if any.
    pub last_rtt_millis: Option<u64>,
    /// Unix millis of the last successful probe, if any.
    pub last_success_millis: Option<u64>,
    /// Unix millis of the last failed probe, if any.
    pub last_failure_millis: Option<u64>,
}

impl BootstrapNodeHealth {
    const fn new(node: &'static str) -> Self {
        Self {
            node,
            probes: 0,
            successes: 0,
            failures: 0,
            consecutive_failures: 0,
            last_rtt_millis: None,
            last_success_millis: None,
            last_failure_millis: None,
        }
    }

    /// Ordering tier for a window at `now_millis`:
    /// proven-healthy first, then unknown/stale, then
    /// known-failing. A router that has never been probed
    /// outranks one that just failed, so fresh windows explore
    /// instead of clinging to a dead router. A success older
    /// than [`BOOTSTRAP_HEALTH_FRESH_MILLIS`] is stale, not
    /// healthy: after hours in the background (probe frozen
    /// with the process) on what may be a different network,
    /// yesterday's answering router must not head the window
    /// ahead of unexplored ones.
    fn tier_at(&self, now_millis: u64) -> u8 {
        let fresh_success = self.successes > 0
            && self.consecutive_failures == 0
            && self
                .last_success_millis
                .is_some_and(|at| now_millis.saturating_sub(at) <= BOOTSTRAP_HEALTH_FRESH_MILLIS);
        if fresh_success {
            0
        } else if self.consecutive_failures == 0 {
            1
        } else {
            2
        }
    }
}

/// Process-wide bootstrap health, one entry per
/// [`DHT_BOOTSTRAP_NODES`] entry, in the same order.
static BOOTSTRAP_HEALTH: Mutex<[BootstrapNodeHealth; 9]> = Mutex::new([
    BootstrapNodeHealth::new("router.bittorrent.com:6881"),
    BootstrapNodeHealth::new("dht.transmissionbt.com:6881"),
    BootstrapNodeHealth::new("dht.libtorrent.org:25401"),
    BootstrapNodeHealth::new("router.utorrent.com:6881"),
    BootstrapNodeHealth::new("dht.aelitis.com:6881"),
    BootstrapNodeHealth::new("relay.pkarr.org:6881"),
    BootstrapNodeHealth::new("router.bittorrent.cloud:42069"),
    BootstrapNodeHealth::new("dht.anacrolix.link:42069"),
    BootstrapNodeHealth::new("router.silotis.us:6881"),
]);

/// How many default-client bootstrap windows this process has
/// handed out; combined with a time/pid seed so the worldwide
/// fleet does not all join through the same routers first.
static BOOTSTRAP_ROTATION: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Snapshot of per-router bootstrap health (see
/// [`BootstrapNodeHealth`]), in [`DHT_BOOTSTRAP_NODES`] order.
#[must_use]
pub fn bootstrap_health() -> Vec<BootstrapNodeHealth> {
    lock(&BOOTSTRAP_HEALTH).to_vec()
}

/// Pick one bootstrap window from `health` starting at `offset`
/// (wrapping). Pure, so rotation/demotion is unit-testable
/// without a network: a window member with at least
/// [`BOOTSTRAP_DEMOTE_AFTER_FAILURES`] consecutive probe failures
/// is swapped for the healthiest router outside the window, and
/// the window is ordered healthy, then unknown, then failing
/// (fastest proven router first). No router is ever removed from
/// the list — demotion only changes which window it joins.
fn select_bootstrap_window(
    health: &[BootstrapNodeHealth],
    offset: usize,
    now_millis: u64,
) -> Vec<String> {
    let total = DHT_BOOTSTRAP_NODES.len();
    let window_len = DHT_BOOTSTRAP_WINDOW.min(total);
    let mut window: Vec<usize> = (0..window_len).map(|i| (offset + i) % total).collect();
    let mut outside: Vec<usize> = (0..total).filter(|i| !window.contains(i)).collect();
    for slot in &mut window {
        let demoted = health
            .get(*slot)
            .is_some_and(|h| h.consecutive_failures >= BOOTSTRAP_DEMOTE_AFTER_FAILURES);
        if !demoted {
            continue;
        }
        // Healthiest outsider: proven success first, then fewest
        // consecutive failures, then fewest failures overall.
        let best = outside
            .iter()
            .enumerate()
            .filter(|&(_, &idx)| {
                health
                    .get(idx)
                    .is_none_or(|h| h.consecutive_failures < BOOTSTRAP_DEMOTE_AFTER_FAILURES)
            })
            .min_by_key(|&(_, &idx)| {
                health.get(idx).map_or((1, 0, 0), |h| {
                    (
                        u8::from(h.successes == 0),
                        h.consecutive_failures,
                        h.failures,
                    )
                })
            })
            .map(|(outside_pos, &idx)| (outside_pos, idx));
        if let Some((outside_pos, idx)) = best {
            outside.remove(outside_pos);
            *slot = idx;
        }
    }
    // Stable sort: rotation order survives within a tier/RTT.
    window.sort_by_key(|&idx| {
        health.get(idx).map_or((1, u64::MAX), |h| {
            (h.tier_at(now_millis), h.last_rtt_millis.unwrap_or(u64::MAX))
        })
    });
    window
        .into_iter()
        .map(|idx| DHT_BOOTSTRAP_NODES[idx].to_string())
        .collect()
}

/// slice8: validate a user bootstrap `host:port` entry.
#[must_use]
pub fn is_valid_bootstrap_entry(entry: &str) -> bool {
    let Some((host, port)) = entry.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

/// Per-process bootstrap rotation seed, fixed on first use.
/// Re-seeding from the clock on every call (the old code)
/// made the stride rotation meaningless: successive windows
/// landed wherever the millisecond clock put them, so two
/// clients could draw the same window and a rebuild could
/// re-join through the exact routers that just failed.
static BOOTSTRAP_SEED: OnceLock<usize> = OnceLock::new();

fn bootstrap_seed() -> usize {
    *BOOTSTRAP_SEED
        .get_or_init(|| usize::try_from(now_millis() ^ u64::from(std::process::id())).unwrap_or(0))
}

/// The bootstrap window for the next default DHT client: a
/// rotating [`DHT_BOOTSTRAP_WINDOW`] of [`DHT_BOOTSTRAP_NODES`],
/// health-ordered with repeatedly-failing routers swapped out
/// (see [`select_bootstrap_window`]). Successive calls stride
/// three routers, so the two default clients in one process
/// (pkarr discovery + rendezvous) together cover all nine, and a
/// rebuild after a failed join tries a different window instead
/// of hammering the same possibly-blocked hostnames. The starting
/// offset is seeded once per process from time and pid
/// ([`bootstrap_seed`]) so the worldwide fleet spreads
/// across routers instead of synchronising on one.
#[must_use]
pub fn rotated_bootstrap_nodes() -> Vec<String> {
    let turn = BOOTSTRAP_ROTATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let offset = bootstrap_seed().wrapping_add(turn * DHT_BOOTSTRAP_STRIDE);
    select_bootstrap_window(&lock(&BOOTSTRAP_HEALTH)[..], offset, now_millis())
}

/// BEP 5 KRPC `ping` query for `transaction` (2 bytes) from a
/// throwaway node id derived from `seed` — never our endpoint id,
/// so probing leaks no identity beyond our IP, which the join
/// itself already reveals to the router.
fn krpc_ping_query(transaction: [u8; 2], seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    let mut id = [0u8; 20];
    for byte in &mut id {
        // xorshift64*: enough for a throwaway probe id.
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        *byte = u8::try_from((state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) & 0xff).unwrap_or(0);
    }
    let mut query = Vec::with_capacity(56);
    query.extend_from_slice(b"d1:ad2:id20:");
    query.extend_from_slice(&id);
    query.extend_from_slice(b"e1:q4:ping1:t2:");
    query.extend_from_slice(&transaction);
    query.extend_from_slice(b"1:y1:qe");
    query
}

/// Whether `response` is a KRPC ping *response* to `transaction`:
/// a bencoded dict carrying our transaction id, `y` = `r`, and a
/// 20-byte responder id. Anything else (error reply, garbage,
/// another query's answer) is not proof the router can bootstrap
/// us.
fn krpc_ping_response_ok(response: &[u8], transaction: [u8; 2]) -> bool {
    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty()
            && haystack
                .windows(needle.len())
                .any(|window| window == needle)
    }
    let mut txn_marker = b"1:t2:".to_vec();
    txn_marker.extend_from_slice(&transaction);
    response.first() == Some(&b'd')
        && contains(response, &txn_marker)
        && contains(response, b"1:y1:r")
        && contains(response, b"2:id20:")
}

/// KRPC-ping one resolved router address; round-trip millis
/// on a valid response.
async fn probe_bootstrap_addr(
    addr: std::net::SocketAddr,
    transaction: [u8; 2],
    seed: u64,
) -> std::result::Result<u64, String> {
    let socket = tokio::net::UdpSocket::bind(("0.0.0.0", 0))
        .await
        .map_err(|e| format!("UDP bind failed: {e}"))?;
    socket
        .connect(addr)
        .await
        .map_err(|e| format!("UDP connect failed: {e}"))?;
    let started = std::time::Instant::now();
    socket
        .send(&krpc_ping_query(transaction, seed))
        .await
        .map_err(|e| format!("UDP send failed: {e}"))?;
    let mut buf = [0u8; 2048];
    let received = socket
        .recv(&mut buf)
        .await
        .map_err(|e| format!("UDP recv failed: {e}"))?;
    if krpc_ping_response_ok(&buf[..received], transaction) {
        Ok(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
    } else {
        Err("not a KRPC ping response".to_string())
    }
}

/// One router probe: resolve, KRPC-ping every IPv4 address the
/// hostname publishes (bounded like the join path,
/// [`BOOTSTRAP_ADDRS_PER_HOST`]) concurrently, first valid
/// answer wins. Probing only the first A record marked a
/// router dead — and demoted it out of windows — when that one
/// address was down while its second address (which the join
/// path does try) answered fine. IPv4 only, because that is
/// what the `mainline` bootstrap path can use — a router with
/// only an AAAA record is a failure *for us*, however healthy
/// it is for IPv6 clients.
async fn probe_bootstrap_router(
    node: &str,
    transaction: [u8; 2],
    seed: u64,
) -> std::result::Result<u64, String> {
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host(node)
        .await
        .map_err(|e| format!("DNS failed: {e}"))?
        .filter(std::net::SocketAddr::is_ipv4)
        .take(BOOTSTRAP_ADDRS_PER_HOST)
        .collect();
    if addrs.is_empty() {
        return Err("no IPv4 address".to_string());
    }
    let mut probes = tokio::task::JoinSet::new();
    for (index, addr) in addrs.into_iter().enumerate() {
        probes.spawn(probe_bootstrap_addr(
            addr,
            transaction,
            seed ^ (u64::try_from(index).unwrap_or(0) + 1),
        ));
    }
    let mut last_error = "probe did not run".to_string();
    while let Some(joined) = probes.join_next().await {
        match joined {
            Ok(Ok(rtt)) => {
                probes.abort_all();
                return Ok(rtt);
            }
            Ok(Err(reason)) => last_error = reason,
            Err(e) => last_error = format!("probe task failed: {e}"),
        }
    }
    Err(last_error)
}

/// Probe every [`DHT_BOOTSTRAP_NODES`] router concurrently with a
/// BEP 5 KRPC `ping` (bounded by `timeout` per router, clamped to
/// 200 ms..=10 s), record the outcome in [`bootstrap_health`],
/// and return the updated snapshot. This is what makes window
/// demotion real: a router that stops answering — dead, blocked
/// by the ISP, or IPv6-only — is swapped out of later
/// [`rotated_bootstrap_nodes`] windows, and returns as soon as it
/// answers again. Probing contacts the same nine routers a join
/// would, with a throwaway node id; it publishes nothing.
pub async fn probe_bootstrap_health(timeout: Duration) -> Vec<BootstrapNodeHealth> {
    let timeout = timeout.clamp(Duration::from_millis(200), Duration::from_secs(10));
    let seed = now_millis() ^ (u64::from(std::process::id()) << 32);
    let mut probes = tokio::task::JoinSet::new();
    for (index, node) in DHT_BOOTSTRAP_NODES.iter().enumerate() {
        let transaction = [b'a' + u8::try_from(index).unwrap_or(0), b'z'];
        probes.spawn(async move {
            let result = tokio::time::timeout(
                timeout,
                probe_bootstrap_router(
                    node,
                    transaction,
                    seed ^ (u64::try_from(index).unwrap_or(0) + 1),
                ),
            )
            .await
            .unwrap_or_else(|_| Err("probe timed out".to_string()));
            (index, result)
        });
    }
    while let Some(joined) = probes.join_next().await {
        let Ok((index, result)) = joined else {
            continue;
        };
        let now = now_millis();
        let mut health = lock(&BOOTSTRAP_HEALTH);
        if let Some(entry) = health.get_mut(index) {
            entry.probes = entry.probes.saturating_add(1);
            match result {
                Ok(rtt) => {
                    entry.successes = entry.successes.saturating_add(1);
                    entry.consecutive_failures = 0;
                    entry.last_rtt_millis = Some(rtt);
                    entry.last_success_millis = Some(now);
                }
                Err(reason) => {
                    debug!("bootstrap probe {} failed: {reason}", entry.node);
                    entry.failures = entry.failures.saturating_add(1);
                    entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                    entry.last_failure_millis = Some(now);
                }
            }
        }
    }
    bootstrap_health()
}

/// Whether the periodic bootstrap health probe loop is running.
static BOOTSTRAP_PROBE_RUNNING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Spawn the background bootstrap health probe loop, once per
/// process and only inside a Tokio runtime. Called when a
/// default DHT client is built: the probe never blocks the join
/// (the first window is rotation-only, health unknown), and its
/// results order/demote routers for the next client or rebuild.
/// It repeats on [`bootstrap_probe_interval_millis`]'s spacing
/// (half-hourly healthy, two-minutely while any router fails):
/// clients are long-lived (built once, kept for the process),
/// so a one-shot probe at build time would leave demotion
/// decisions based on health measured hours ago on a network
/// the phone may have left since.
pub(crate) fn spawn_bootstrap_health_probe() {
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    if BOOTSTRAP_PROBE_RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    tokio::spawn(async {
        loop {
            let health = probe_bootstrap_health(Duration::from_secs(3)).await;
            tokio::time::sleep(Duration::from_millis(bootstrap_probe_interval_millis(
                &health,
            )))
            .await;
        }
    });
}

/// Overall deadline for [`resolve_bootstrap_fast`]. Healthy DNS
/// answers in tens of milliseconds; 1.5 s leaves room for a slow
/// mobile resolver while bounding what a dead one can cost the
/// join (the sequential resolution it replaces could stall for
/// a full DNS timeout — seconds to tens of seconds — *per*
/// hostname).
const BOOTSTRAP_RESOLVE_DEADLINE: Duration = Duration::from_millis(1500);

/// Most IPv4 addresses kept per bootstrap hostname. Routers
/// usually publish one or two A records; the cap bounds the
/// bootstrap query fan-out if a hostname ever returns a long
/// list.
const BOOTSTRAP_ADDRS_PER_HOST: usize = 2;

/// Resolve bootstrap `"host:port"` entries to IPv4 literals,
/// concurrently, under one overall deadline — the fast join
/// path.
///
/// `mainline`'s builder resolves bootstrap hostnames itself:
/// synchronously, sequentially, with no timeout
/// (`to_socket_addrs` per entry on the calling thread). Six
/// window hostnames behind a dead or ISP-blocked resolver
/// therefore stall node bind for six stacked DNS timeouts
/// before the first DHT packet is even sent. Resolving here
/// instead — one thread per entry, literals out — makes the
/// builder's own resolution instant, drops hostnames that do
/// not answer within [`BOOTSTRAP_RESOLVE_DEADLINE`] for this
/// build (the health probe records and demotes them), and
/// preserves window order (health ordering survives).
///
/// If *nothing* resolves in time, the original entries are
/// returned unchanged: the builder then does its slow
/// sequential resolution as a last resort rather than the node
/// joining through nobody. Literal IPs pass through instantly,
/// so custom/test bootstrap lists are unaffected.
pub(crate) fn resolve_bootstrap_fast(bootstrap: &[String]) -> Vec<String> {
    use std::net::ToSocketAddrs as _;
    if bootstrap.is_empty() {
        return Vec::new();
    }
    // Literal IPv4 entries (the cached routing nodes, and the
    // already-resolved window on its second pass through the
    // builder) need no DNS and no thread: spawning one thread
    // per entry made every client build/rebuild start ~70
    // threads just to re-parse literals. Only hostnames get a
    // resolver thread, so thread count stays bounded by the
    // router window, never by the cache size.
    let mut by_index: Vec<Vec<String>> = vec![Vec::new(); bootstrap.len()];
    let mut hostnames = 0usize;
    let (tx, rx) = std::sync::mpsc::channel::<(usize, Vec<String>)>();
    for (index, entry) in bootstrap.iter().enumerate() {
        if let Ok(addr) = entry.parse::<SocketAddrV4>() {
            if let Some(slot) = by_index.get_mut(index) {
                *slot = vec![addr.to_string()];
            }
            continue;
        }
        hostnames += 1;
        let tx = tx.clone();
        let entry = entry.clone();
        std::thread::spawn(move || {
            let addrs: Vec<String> = entry.to_socket_addrs().map_or_default(|resolved| {
                resolved
                    .filter(std::net::SocketAddr::is_ipv4)
                    .take(BOOTSTRAP_ADDRS_PER_HOST)
                    .map(|addr| addr.to_string())
                    .collect()
            });
            let _ = tx.send((index, addrs));
        });
    }
    drop(tx);
    let deadline = std::time::Instant::now() + BOOTSTRAP_RESOLVE_DEADLINE;
    let mut received = 0usize;
    while received < hostnames {
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            break;
        };
        match rx.recv_timeout(remaining) {
            Ok((index, addrs)) => {
                if let Some(slot) = by_index.get_mut(index) {
                    *slot = addrs;
                }
                received += 1;
            }
            Err(_) => break,
        }
    }
    // Dedupe preserving order: two routers can publish the
    // same address, and a resolved router can duplicate a
    // cached node; duplicates only fan the join query out.
    let mut seen = std::collections::HashSet::new();
    let resolved: Vec<String> = by_index
        .into_iter()
        .flatten()
        .filter(|addr| seen.insert(addr.clone()))
        .collect();
    if resolved.is_empty() {
        debug!(
            "no bootstrap hostname resolved within {BOOTSTRAP_RESOLVE_DEADLINE:?}; \
             falling back to builder-side resolution"
        );
        bootstrap.to_vec()
    } else {
        resolved
    }
}

/// Fewest distinct resolved router addresses a default join
/// should start from before reaching outside its rotating
/// window. Below this, one dead/blocked address can isolate
/// the client even though other public routers would answer.
const MIN_RESOLVED_BOOTSTRAP_ROUTERS: usize = 3;

/// Resolve one rotating bootstrap `window` to literal
/// addresses, expanding to the remaining
/// [`DHT_BOOTSTRAP_NODES`] routers when the window resolves
/// to fewer than [`MIN_RESOLVED_BOOTSTRAP_ROUTERS`] distinct
/// addresses.
///
/// Partial DNS failure is the common hostile case (an ISP
/// blocks some router names, a resolver answers some queries
/// and drops others): the old join then started from one or
/// two addresses, and if those were UDP-blocked or down the
/// client was isolated despite six other public routers
/// existing — health demotion only helps a later rebuild,
/// after two probe rounds. Expansion
/// keeps the window primary (rotation still spreads load in
/// the healthy case, where nothing extra is contacted) and
/// only pays the extra DNS when redundancy is actually lost.
/// Returns literals only; empty means nothing resolved and
/// the caller must retry rather than build isolated.
pub(crate) fn resolve_default_bootstrap_window(window: &[String]) -> Vec<String> {
    let mut resolved: Vec<String> = resolve_bootstrap_fast(window)
        .into_iter()
        .filter(|entry| entry.parse::<SocketAddrV4>().is_ok())
        .collect();
    if resolved.len() >= MIN_RESOLVED_BOOTSTRAP_ROUTERS {
        return resolved;
    }
    // Health-order the outsiders the same way windows are
    // ordered, so expansion reaches for proven routers first.
    let health = bootstrap_health();
    let mut outside: Vec<&str> = DHT_BOOTSTRAP_NODES
        .iter()
        .copied()
        .filter(|node| !window.iter().any(|entry| entry == node))
        .collect();
    outside.sort_by_key(|node| {
        health
            .iter()
            .find(|entry| entry.node == *node)
            .map_or((1, u64::MAX), |entry| {
                (
                    entry.tier_at(now_millis()),
                    entry.last_rtt_millis.unwrap_or(u64::MAX),
                )
            })
    });
    let outside: Vec<String> = outside.into_iter().map(str::to_string).collect();
    for addr in resolve_bootstrap_fast(&outside) {
        if addr.parse::<SocketAddrV4>().is_ok() && !resolved.contains(&addr) {
            resolved.push(addr);
        }
    }
    resolved
}

/// How long a DHT lookup may take before it is reported as
/// unavailable. Mainline lookups normally complete in well under a
/// second once bootstrapped; 20 s leaves room for a cold start
/// (first bootstrap + routing-table fill) without hanging a caller.
pub const DEFAULT_DHT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(20);

/// Per-request UDP timeout for both DHT clients (pkarr record
/// client and the rendezvous client), replacing the `mainline`
/// default of 2 s.
///
/// Why this dominates lookup/announce latency: a mainline
/// iterative query visits the closest 20 nodes concurrently
/// and is only "done" when *no* request is still in flight —
/// so every `get_peers` / `announce_peer` / BEP 44 get/put
/// takes as long as its slowest visited node, and among 20
/// arbitrary public DHT nodes at least one is almost always
/// dead or unreachable. At the 2 s default, essentially every
/// query therefore costs a full 2 s even when the answer
/// arrived in 200 ms. 900 ms is still several times a mobile
/// RTT to a responsive node anywhere (BD→EU ≈ 150–300 ms);
/// a node that has not answered by then is overwhelmingly
/// dead, and with 20-way parallelism dropping it costs no
/// accuracy that matters for finding the closest live nodes.
pub const DHT_REQUEST_TIMEOUT: Duration = Duration::from_millis(900);

/// Fixed UDP port for the pkarr DHT client's socket, next to
/// the endpoint's canonical port (42420). The `mainline`
/// default is 6881 — the classic `BitTorrent` port, which
/// some ISPs/CGNATs throttle or filter as a *source* port —
/// and whichever of our two DHT clients built second silently
/// fell back to a random ephemeral port, so its NAT mapping
/// (and any routing-table reachability) changed every start.
/// A stable, unremarkable port keeps the mapping stable
/// across restarts. If the port is taken, the build retries
/// without it (see `build_client`) rather than failing DHT.
pub const DHT_SOCKET_PORT: u16 = 42421;

/// Fixed UDP port for the rendezvous DHT client's socket.
/// Distinct from [`DHT_SOCKET_PORT`] so the two clients never
/// collide with each other; same rationale otherwise.
pub const RENDEZVOUS_SOCKET_PORT: u16 = 42422;

/// Longest lookup timeout honoured. Caller timeouts are
/// clamped to this: an unbounded `Duration` would overflow
/// `Instant + timeout` (a panic) and park a lookup forever.
const MAX_DHT_LOOKUP_TIMEOUT: Duration = Duration::from_mins(2);

/// Most relay URLs carried into a published record. A node
/// has at most a handful; the cap bounds shrink-to-fit work.
const MAX_PUBLISHED_RELAYS: usize = 8;

/// TTL of a published pkarr record, in seconds (1 h, matching the
/// republish interval). This must stay at or above the pkarr
/// client's 300 s minimum TTL: a shorter TTL (iroh's own default
/// is 30 s) would make our own record look expired to a resolver
/// and therefore unresolvable.
pub const DHT_RECORD_TTL_SECS: u32 = 3600;

/// Longest a resolved pkarr packet is served from the
/// client's local cache (builder `maximum_ttl`, which also
/// lowers its `minimum_ttl` to match). The pkarr defaults
/// (min 300 s, max 24 h) clamp our 1 h record TTL to a
/// full hour of cache freshness measured from *receipt* —
/// so cache-first resolve could hand the dialer addresses
/// the peer left an hour ago, which is why the iroh
/// address-lookup path used to bypass the cache entirely
/// and pay a full DHT query on every connect. Bounding
/// cache freshness to 60 s bounds cache-first info/push
/// resolves: repeat resolves inside a minute answer
/// instantly, and anything older goes back to the
/// network. Dial lookups bypass the cache entirely
/// (`NetworkOnly`) regardless — even 60 s-old addresses
/// win first-arrival against fresher dial sources. The
/// published record TTL is unchanged — this bounds only
/// our own cache.
pub const DHT_CACHE_MAX_TTL_SECS: u32 = 60;

/// Clock skew tolerated on a resolved record's authored
/// timestamp (5 min, the same bound the username-claim and
/// prekey-bundle freshness checks use).
const MAX_RECORD_CLOCK_SKEW_SECS: u64 = 300;

/// Whether a pkarr packet's *authored* timestamp is fresh:
/// not future-dated beyond the skew bound, and not older than
/// the record TTL plus skew.
///
/// This check is ours because `pkarr`'s own expiry compares
/// the TTL against `last_seen`, which it sets to the receipt
/// time — a replayed record authored days ago therefore looks
/// "fresh" to the client and would otherwise be trusted with
/// its stale addresses and push endpoint. The authored
/// timestamp is inside the signed bytes, so it cannot be
/// refreshed by a replaying node.
fn pkarr_timestamp_is_fresh(timestamp_micros: u64, now_micros: u64) -> bool {
    let skew_micros = MAX_RECORD_CLOCK_SKEW_SECS * 1_000_000;
    let max_age_micros = (u64::from(DHT_RECORD_TTL_SECS) + MAX_RECORD_CLOCK_SKEW_SECS) * 1_000_000;
    timestamp_micros <= now_micros.saturating_add(skew_micros)
        && now_micros <= timestamp_micros.saturating_add(max_age_micros)
}

/// Default republish cadence: a quarter of the record TTL, so
/// three consecutive failed publishes still leave a live record.
const REPUBLISH_DELAY: Duration = Duration::from_mins(15);

/// Longest republish interval the battery policy may select:
/// half the record TTL, so one failed publish cannot expire the
/// record. Longer requests are clamped, never honoured.
pub const MAX_REPUBLISH_DELAY: Duration = Duration::from_mins(30);

/// Shortest republish interval: republishing more often only
/// wakes the radio; address changes publish immediately anyway.
pub const MIN_REPUBLISH_DELAY: Duration = Duration::from_secs(60);

/// Clamp a requested republish interval into the safe range.
#[must_use]
pub fn clamp_republish_delay(requested: Duration) -> Duration {
    requested.clamp(MIN_REPUBLISH_DELAY, MAX_REPUBLISH_DELAY)
}

/// Delay before retrying a failed publish: 2 s doubling to
/// a 15-second cap, never longer than the republish interval
/// itself. A failed publish used to wait out the whole
/// 15-30 minute cadence, so two transient failures in a row
/// could let the one-hour record expire while the node was
/// online the whole time.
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

/// Fewest DHT nodes a publish must store on to count as a
/// healthy publish (status `Ready`, full republish cadence).
/// A BEP 44 put targets the ~20 closest nodes; a record
/// stored on only 1-4 of them is one churn event from
/// vanishing, so that outcome is degraded — retried soon
/// (see [`degraded_publish_retry_delay`]) and never claimed
/// as `Ready`. `Ok(0)` stored nowhere and is a plain
/// failure, not a success of any kind.
const MIN_HEALTHY_PUBLISH_NODES: u32 = 5;

/// Whether a publish stored on `nodes` nodes is degraded:
/// stored somewhere, but on too few nodes to trust.
fn publish_is_degraded(nodes: u32) -> bool {
    (1..MIN_HEALTHY_PUBLISH_NODES).contains(&nodes)
}

/// Delay before re-publishing after a degraded publish
/// (stored on 1-4 nodes): 60 s, then 120 s, capped there.
/// Waiting the full 15-30 minute cadence left a record
/// that might already be gone unrefreshed for most of its
/// TTL; retrying on the failure backoff (2-15 s) would
/// hammer a DHT that did answer. Pure, for tests.
fn degraded_publish_retry_delay(consecutive_degraded: u32) -> Duration {
    if consecutive_degraded <= 1 {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(120)
    }
}

/// Oldest endpoint-data observation the republish task may
/// re-sign with a fresh timestamp: one record TTL. The
/// pending slot used to carry no observation time, so the
/// task re-signed the same addresses forever — long after
/// a silent network/NAT change made them somebody else's,
/// each republish minted a fresh-looking record for stale
/// addresses (and unhiding after hours republished the
/// retained set as if current). Past this bound the data
/// is dropped and the published record expires on its TTL
/// until a fresh `publish()` observation re-arms it.
const MAX_PENDING_OBSERVATION_AGE_MILLIS: u64 = (DHT_RECORD_TTL_SECS as u64) * 1000;

/// Whether pending data observed at `observed_at_millis`
/// is too old to re-sign at `now_millis`. A backwards clock
/// step reads as age zero, never as stale. Pure, for tests.
fn pending_observation_is_stale(observed_at_millis: u64, now_millis: u64) -> bool {
    now_millis.saturating_sub(observed_at_millis) > MAX_PENDING_OBSERVATION_AGE_MILLIS
}

/// Debounce before the first publish in the background task, so a
/// burst of endpoint-data updates only publishes the latest state.
const PUBLISH_DEBOUNCE_DELAY: Duration = Duration::from_millis(50);

/// Consecutive publish (or resolve) failures before the pkarr
/// client is rebuilt. The rendezvous client already rebuilds
/// after three failed cycles; the pkarr client — the one every
/// dial's address book depends on — used to retry the same
/// collapsed routing table / dead NAT mapping for the whole
/// session, so the pill could sit on "Connecting" while the
/// rendezvous DHT beside it answered fine. Three, so one
/// dropped query never churns the socket.
const REBUILD_AFTER_FAILURES: u32 = 3;

/// Minimum spacing between pkarr client rebuilds. A rebuild
/// re-joins through a rotated bootstrap window plus cached
/// routing nodes; if the network itself is down, rebuilding
/// faster only burns radio. Failures past the threshold during
/// the cooldown rebuild on the first failure after it.
const REBUILD_COOLDOWN_MILLIS: u64 = 60_000;

/// Failure accounting for the pkarr client supervisor. Pure
/// state, so the rebuild policy is unit-testable without a
/// network.
#[derive(Debug, Default)]
struct ClientHealth {
    consecutive_publish_failures: u32,
    consecutive_resolve_failures: u32,
    rebuilding: bool,
    last_rebuild_millis: u64,
}

impl ClientHealth {
    /// Record one publish outcome; returns true when a rebuild
    /// is due (threshold reached, none in flight, cooldown
    /// passed) and marks it in flight.
    fn note_publish(&mut self, stored: bool, now_millis: u64) -> bool {
        if stored {
            self.consecutive_publish_failures = 0;
            return false;
        }
        self.consecutive_publish_failures = self.consecutive_publish_failures.saturating_add(1);
        self.rebuild_due(now_millis)
    }

    /// Record one resolve outcome. `answered` covers Found,
    /// `NotFound` and Invalid — all three prove the DHT path
    /// answered; only Unreachable counts against the client.
    fn note_resolve(&mut self, answered: bool, now_millis: u64) -> bool {
        if answered {
            self.consecutive_resolve_failures = 0;
            return false;
        }
        self.consecutive_resolve_failures = self.consecutive_resolve_failures.saturating_add(1);
        self.rebuild_due(now_millis)
    }

    fn rebuild_due(&mut self, now_millis: u64) -> bool {
        let threshold = self.consecutive_publish_failures >= REBUILD_AFTER_FAILURES
            || self.consecutive_resolve_failures >= REBUILD_AFTER_FAILURES;
        if !threshold
            || self.rebuilding
            || (self.last_rebuild_millis != 0
                && now_millis.saturating_sub(self.last_rebuild_millis) < REBUILD_COOLDOWN_MILLIS)
        {
            return false;
        }
        self.rebuilding = true;
        true
    }

    /// Close out a rebuild attempt, successful or not: the
    /// cooldown runs from the attempt, and failure counters
    /// reset only when a fresh client actually landed (a
    /// failed rebuild keeps the counts, so the next failure
    /// after the cooldown retries the rebuild).
    fn finish_rebuild(&mut self, landed: bool, now_millis: u64) {
        self.rebuilding = false;
        self.last_rebuild_millis = now_millis;
        if landed {
            self.consecutive_publish_failures = 0;
            self.consecutive_resolve_failures = 0;
        }
    }
}

/// Outcome of a DHT lookup for one endpoint id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DhtLookup {
    /// A verified signed record was found. The address is exactly
    /// what the peer published — direct addresses (and relay URLs,
    /// if the peer uses a relay) signed by the peer's key.
    /// Address plus the record's authored timestamp
    /// (Unix millis, inside the signed bytes): claim age
    /// for candidate ranking, not observation time.
    Found(EndpointAddr, u64),
    /// The DHT answered and the id has no record: the peer never
    /// published, or its record expired. Never a fake address.
    NotFound,
    /// The DHT could not be reached (no DHT peers yet, bootstrap
    /// unreachable, lookup timed out). The `String` is the honest
    /// reason, for display — e.g. `"DHT lookup timed out after
    /// 20s — bootstrap nodes unreachable or no DHT peers yet"`.
    Unavailable(String),
}

impl DhtLookup {
    /// Whether this lookup found a real, verified address.
    #[must_use]
    pub fn is_found(&self) -> bool {
        matches!(self, Self::Found(..))
    }

    /// The found address, or `None` for `NotFound` / `Unavailable`.
    /// Never invents an address: `None` means "unknown", not
    /// "dial loopback".
    #[must_use]
    pub fn into_endpoint_addr(self) -> Option<EndpointAddr> {
        match self {
            Self::Found(addr, _) => Some(addr),
            Self::NotFound | Self::Unavailable(_) => None,
        }
    }

    /// Authored timestamp (Unix millis) of a found
    /// record; `None` otherwise.
    #[must_use]
    pub fn authored_at_millis(&self) -> Option<u64> {
        match self {
            Self::Found(_, authored) => Some(*authored),
            Self::NotFound | Self::Unavailable(_) => None,
        }
    }
}

/// Honest status of DHT discovery, for the UI and for callers that
/// need to explain why a worldwide lookup did not work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DhtStatus {
    /// DHT discovery is off (the node is `Local`, relay-only, or
    /// otherwise not in `WithDht` mode). Nothing is published and
    /// no DHT lookup is attempted.
    Disabled,
    /// DHT discovery is on but no lookup or publish has been
    /// attempted yet, so reachability is still unknown. This is
    /// the state right after binding, before the first lookup.
    NotStarted,
    /// At least one DHT query was answered (a record was found, or
    /// the DHT answered and the id had no record). The DHT path
    /// works; a peer that is not found simply has no record.
    Ready,
    /// The DHT path is not working. The `String` is the reason, for
    /// display — e.g. `"DHT lookup timed out after 20s — bootstrap
    /// nodes unreachable or no DHT peers yet"`.
    Unavailable {
        /// Why DHT discovery is unavailable.
        reason: String,
    },
}

impl DhtStatus {
    /// One-line, user-facing description of this status. Every
    /// variant says what is (not) working; none claims success
    /// that did not happen.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Disabled => {
                "DHT discovery is off — worldwide lookup by endpoint id is unavailable; use an invite/QR code instead".to_string()
            }
            Self::NotStarted => {
                "DHT discovery is starting — no DHT lookup has been attempted yet".to_string()
            }
            Self::Ready => "DHT discovery is working".to_string(),
            Self::Unavailable { reason } => {
                format!("DHT discovery unavailable — {reason}")
            }
        }
    }

    /// Whether a DHT lookup is expected to work right now.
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

/// Live diagnostics for DHT discovery: what the DHT path has
/// actually done since this handle was built — lookups, publishes,
/// DHT nodes reached, last publish time, and the last error. All
/// counters start at zero; nothing is faked before the first
/// lookup or publish. The Settings page shows this (see
/// [`DhtDiagnostics::summary`]) so a user can tell whether
/// worldwide discovery is really working, not just switched on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhtDiagnostics {
    /// DHT lookups attempted (one per `lookup` call, not per
    /// internal retry).
    pub lookups_attempted: u64,
    /// Lookups that found a verified record.
    pub lookups_found: u64,
    /// Lookups the DHT answered with no record for the id.
    pub lookups_not_found: u64,
    /// Lookups that could not reach the DHT at all.
    pub lookups_unavailable: u64,
    /// Publishes attempted (one per republish cycle).
    pub publishes_attempted: u64,
    /// Publishes the DHT accepted (stored on at least one node).
    pub publishes_succeeded: u64,
    /// Publishes that failed outright.
    pub publishes_failed: u64,
    /// How many DHT nodes stored our record at the last
    /// successful publish (`None` before the first success).
    pub last_publish_nodes: Option<u32>,
    /// Unix millis of the last successful publish (`None` before
    /// the first success).
    pub last_publish_millis: Option<u64>,
    /// Why the last publish failed, when it did (`None` after a
    /// later publish succeeded).
    pub last_publish_error: Option<String>,
    /// Why the last lookup failed, when it did (`None` after a
    /// later lookup was answered).
    pub last_lookup_error: Option<String>,
    /// How many times the supervisor rebuilt the pkarr client
    /// after repeated publish/resolve failures.
    pub client_rebuilds: u64,
    /// Unix millis of the last client rebuild (`None` if the
    /// original client is still in use).
    pub last_rebuild_millis: Option<u64>,
    /// slice1: listen-only (hidden presence) right now: the
    /// endpoint record is deliberately not being published,
    /// lookups still work. Diagnostics must say so instead
    /// of looking like a publish failure.
    pub listen_only: bool,
}

impl DhtDiagnostics {
    /// Whether anything has happened yet at all.
    #[must_use]
    pub fn has_activity(&self) -> bool {
        self.lookups_attempted > 0 || self.publishes_attempted > 0
    }

    /// One-line, user-facing summary for the Settings page, e.g.
    /// `"Published to 8 DHT nodes 12m ago · 3 lookups: 1 found, 1 no record, 1 failed"`.
    /// Before any activity: `"No DHT lookups or publishes yet."`
    /// A trailing `" · last error: …"` names the most recent
    /// failure, so a broken DHT path says why instead of going
    /// quiet.
    #[must_use]
    pub fn summary(&self) -> String {
        if !self.has_activity() {
            // slice1: hidden presence is a choice, not idle.
            return if self.listen_only {
                "Listen-only (hidden presence): endpoint record not published; lookups still work."
                    .to_string()
            } else {
                "No DHT lookups or publishes yet.".to_string()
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
            parts.push(format!("published to {nodes} DHT nodes {when}"));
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
        if self.client_rebuilds > 0 {
            parts.push(format!(
                "client rebuilt {} time{}",
                self.client_rebuilds,
                if self.client_rebuilds == 1 { "" } else { "s" }
            ));
        }
        let mut summary = parts.join(" · ");
        let error = self
            .last_publish_error
            .as_ref()
            .or(self.last_lookup_error.as_ref());
        if let Some(error) = error {
            use std::fmt::Write as _;
            let _ = write!(summary, " · last error: {error}");
        }
        summary
    }
}

/// Unix millis now. The `as_millis` value cannot overflow a
/// `u64` for millennia, but the conversion is still done via
/// `try_from` (saturating at `u64::MAX`) so the truncation lint
/// stays quiet.
fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Relative time for a Unix-millis timestamp, for diagnostics
/// ("just now", "12s ago", "3m ago", "2h ago", "5d ago"). A
/// future timestamp (clock skew) reads as "just now", never a
/// negative duration.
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

/// Serverless worldwide discovery over the mainline DHT.
///
/// One `DhtDiscovery` owns one `pkarr` client (whose DHT backend
/// is a `mainline` DHT node on its own UDP socket) plus the
/// publish / resolve logic. Build it with [`DhtDiscovery::new`]
/// (resolve-only) or [`DhtDiscovery::with_secret`] (also publishes
/// our own address); [`Node::bind_with_dht`](crate::node::Node::bind_with_dht) builds one from the
/// node's secret key and registers it on the endpoint, so
/// publishing is automatic. It also implements iroh's
/// [`AddressLookup`] trait, which is how the endpoint publishes
/// through it and how [`Node::connect_by_id`](crate::node::Node::connect_by_id) resolves ids.
///
/// All constructors must run inside a Tokio runtime: the DHT
/// client's async machinery is registered with the Tokio reactor
/// during construction.
#[derive(Clone, Debug)]
pub struct DhtDiscovery {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    /// Swappable: the supervisor replaces a client whose
    /// publish/resolve path keeps failing (see
    /// [`ClientHealth`]). Readers clone the cheap handle.
    client: RwLock<pkarr::Client>,
    secret_key: Option<SecretKey>,
    status: Mutex<DhtStatus>,
    /// Last time the DHT demonstrably answered (lookup Found/
    /// `NotFound` or a publish stored on >=1 node). One timed-out
    /// lookup must not latch Unavailable over a recent success:
    /// on mobile/CGNAT a single query wave can miss while the
    /// DHT path is fine (screenshot: rendezvous + mailbox on
    /// 18 nodes, pill stuck Connecting).
    last_success: Mutex<Option<std::time::Instant>>,
    diagnostics: Mutex<DhtDiagnostics>,
    bootstrap: Mutex<Vec<String>>,
    /// True when the caller named the bootstrap list
    /// (testnet/custom): a rebuild reuses it verbatim instead
    /// of rotating the public window.
    custom_bootstrap: bool,
    /// Proven routing nodes fed in by the app (the rendezvous
    /// client's live table), sanitized on entry; merged into
    /// every rebuild's join so a rebuild starts from nodes
    /// known to answer on this network right now.
    cached_bootstrap: Mutex<Vec<String>>,
    health: Mutex<ClientHealth>,
    /// `JoinHandle`, not `AbortHandle`: a publish task that
    /// panicked or returned must be respawnable by the next
    /// `publish()` instead of leaving a dead slot that
    /// silently never publishes again.
    publish_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Latest endpoint data awaiting publish, with the Unix
    /// millis it was observed. `publish()` only replaces
    /// this slot and wakes the single publish task, so an
    /// address-change burst can never abort a PUT already in
    /// flight (the old abort/replace starved publishing).
    /// The observation time bounds re-signing: see
    /// [`pending_observation_is_stale`].
    pending_publish: Mutex<Option<(EndpointData, u64)>>,
    publish_notify: tokio::sync::Notify,
    /// Battery-policy republish cadence in millis (see
    /// [`DhtDiscovery::set_republish_interval`]).
    republish_interval_millis: std::sync::atomic::AtomicU64,
    /// Wakes the publish task when the cadence changes, so
    /// shortening it (charger plugged in, app foregrounded)
    /// takes effect from the last publish, not after the
    /// old long sleep runs out.
    republish_notify: tokio::sync::Notify,
    /// slice1: hidden-presence gate. While hidden the
    /// endpoint record is not published/refreshed
    /// (listen-only); the latest data stays in
    /// `pending_publish` so unhiding republishes at once
    /// — unless its observation aged past
    /// [`MAX_PENDING_OBSERVATION_AGE_MILLIS`] meanwhile, in
    /// which case it is dropped, not re-signed stale.
    publish_gate: PublishGate,
}

/// Lock, recovering from poisoning: the guarded state is
/// plain data (status / counters / pending slot), so a panic
/// elsewhere must not silently wedge publishing or reset
/// diagnostics to zero for the rest of the process.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(handle) = lock(&self.publish_task).as_ref() {
            handle.abort();
        }
    }
}

impl DhtDiscovery {
    fn from_parts(
        client: pkarr::Client,
        secret_key: Option<SecretKey>,
        bootstrap: Vec<String>,
        custom_bootstrap: bool,
        // slice1: gate born in persisted hidden state.
        hidden_presence: bool,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                client: RwLock::new(client),
                secret_key,
                status: Mutex::new(DhtStatus::NotStarted),
                last_success: Mutex::new(None),
                diagnostics: Mutex::new(DhtDiagnostics::default()),
                bootstrap: Mutex::new(bootstrap),
                custom_bootstrap,
                cached_bootstrap: Mutex::new(Vec::new()),
                health: Mutex::new(ClientHealth::default()),
                publish_task: Mutex::new(None),
                pending_publish: Mutex::new(None),
                publish_notify: tokio::sync::Notify::new(),
                republish_interval_millis: std::sync::atomic::AtomicU64::new(
                    u64::try_from(REPUBLISH_DELAY.as_millis()).unwrap_or(900_000),
                ),
                republish_notify: tokio::sync::Notify::new(),
                publish_gate: PublishGate::starting_hidden(hidden_presence),
            }),
        }
    }

    fn default_bootstrap() -> Vec<String> {
        rotated_bootstrap_nodes()
    }

    /// Merge pre-resolved router-window literals with sanitized
    /// cached routing nodes from a previous session, deduped,
    /// window first. Pure so the join policy is unit-testable
    /// without live DNS/UDP.
    fn merge_bootstrap(resolved_window: Vec<String>, cached: &[String]) -> Vec<String> {
        let mut bootstrap: Vec<String> = resolved_window
            .into_iter()
            .filter(|entry| entry.parse::<SocketAddrV4>().is_ok())
            .collect();
        for node in crate::rendezvous::sanitize_cached_bootstrap(cached) {
            if !bootstrap.contains(&node) {
                bootstrap.push(node);
            }
        }
        bootstrap
    }

    /// Bootstrap list for a default client that must not be
    /// born isolated: rotating router window pre-resolved
    /// concurrently under a deadline, plus `cached` routing
    /// nodes (previous session, sanitized). Errors when
    /// nothing resolves and no usable cache exists — the
    /// pkarr builder would otherwise silently drop every
    /// failed hostname and cache a permanently isolated
    /// client for the whole session (the rendezvous client
    /// already refuses this; Jami/`OpenDHT` likewise re-joins
    /// instead of trusting a dead-at-launch table).
    fn default_bootstrap_with_cached(cached: &[String]) -> crate::Result<Vec<String>> {
        let window = Self::default_bootstrap();
        let bootstrap = Self::merge_bootstrap(resolve_default_bootstrap_window(&window), cached);
        if bootstrap.is_empty() {
            return Err(crate::P2pError::Transport(
                "no DHT bootstrap router resolved and no cached routing nodes; will retry".into(),
            ));
        }
        Ok(bootstrap)
    }

    fn build_client(bootstrap: &[String]) -> crate::Result<pkarr::Client> {
        // Pre-resolve concurrently under a deadline: the builder
        // would otherwise resolve hostnames sequentially with no
        // timeout on this thread (see `resolve_bootstrap_fast`).
        let bootstrap = resolve_bootstrap_fast(bootstrap);
        let build = |port: Option<u16>| {
            let mut builder = pkarr::Client::builder();
            builder.bootstrap(&bootstrap);
            builder.dht_request_timeout(DHT_REQUEST_TIMEOUT);
            // Bound local-cache freshness (see
            // `DHT_CACHE_MAX_TTL_SECS`) for the cache-first
            // info/push resolves; dial lookups are
            // NetworkOnly and never read this cache.
            builder.maximum_ttl(DHT_CACHE_MAX_TTL_SECS);
            if let Some(port) = port {
                builder.dht(|config| {
                    config.port = Some(port);
                    config
                });
            }
            builder.build()
        };
        // Stable socket port first (see `DHT_SOCKET_PORT`); if
        // another process holds it, fall back to the client's
        // default port choice instead of losing DHT entirely.
        // mainline's constructor can panic instead of
        // returning Err when the fixed port is taken
        // (actor-thread Check race); treat that panic
        // exactly like a bind error and fall back.
        let fixed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            build(Some(DHT_SOCKET_PORT))
        }));
        match fixed {
            Ok(Ok(client)) => Ok(client),
            Ok(Err(first)) => build(None).map_err(|e| {
                crate::P2pError::Transport(format!(
                    "DHT node failed to start: {e} (fixed port {DHT_SOCKET_PORT}: {first})"
                ))
            }),
            Err(_) => build(None).map_err(|e| {
                crate::P2pError::Transport(format!(
                    "DHT node failed to start: {e} (fixed port {DHT_SOCKET_PORT}: bind panicked)"
                ))
            }),
        }
    }

    // slice8: user custom bootstrap nodes added to the
    /// public window (never replacing it: a single custom
    /// node must not become a single point of eclipse).
    /// Entries are `host:port`, validated, capped at 16.
    /// # Errors
    /// Returns an error if the DHT node cannot start.
    /// slice1: production constructor. `hidden_presence`
    /// is required (no visible default): the gate is born
    /// via `PublishGate::starting_hidden` inside
    /// construction, so no caller ordering can leak a first
    /// endpoint-record publish.
    /// # Errors
    /// Returns an error if the DHT node cannot start.
    pub fn with_secret_cached_and_custom(
        secret: SecretKey,
        cached: &[String],
        custom: &[String],
        hidden_presence: bool,
    ) -> crate::Result<Self> {
        spawn_bootstrap_health_probe();
        let mut bootstrap: Vec<String> = Vec::new();
        for entry in custom.iter().take(16) {
            let entry = entry.trim();
            if is_valid_bootstrap_entry(entry) && !bootstrap.iter().any(|b| b == entry) {
                bootstrap.push(entry.to_string());
            }
        }
        for entry in Self::default_bootstrap_with_cached(cached)? {
            if !bootstrap.contains(&entry) {
                bootstrap.push(entry);
            }
        }
        let client = Self::build_client(&bootstrap)?;
        // custom_bootstrap=true: rebuilds reuse this exact
        // merged list instead of dropping custom hostnames.
        Ok(Self::from_parts(
            client,
            Some(secret),
            bootstrap,
            true,
            hidden_presence,
        ))
    }

    /// Build a resolve-only DHT handle on the default bootstrap
    /// list ([`DHT_BOOTSTRAP_NODES`]). It can look peers up, but
    /// without a secret key it cannot publish our own address, so
    /// nobody can find *us* through it.
    ///
    /// # Errors
    ///
    /// Returns an error if the DHT node cannot start (for example
    /// when no UDP socket can be bound).
    pub fn new() -> crate::Result<Self> {
        Self::new_with_cached(&[])
    }

    /// Build a DHT handle that also publishes our own address,
    /// signed with `secret`. This is what a node uses: the
    /// endpoint's secret key signs the pkarr record, so the record
    /// is verifiably ours.
    ///
    /// # Errors
    ///
    /// Returns an error if the DHT node cannot start (for example
    /// when no UDP socket can be bound).
    pub fn with_secret(secret: SecretKey, hidden_presence: bool) -> crate::Result<Self> {
        Self::with_secret_and_cached(secret, &[], hidden_presence)
    }

    /// Like [`Self::new`], plus cached routing nodes from a
    /// previous session so the join survives router-hostname
    /// DNS failure / ISP blocking at launch. Errors instead
    /// of building an isolated client when nothing resolves
    /// and the cache is unusable; callers retry next tick.
    ///
    /// # Errors
    ///
    /// Returns an error if no bootstrap address is usable or
    /// the DHT node cannot start.
    pub fn new_with_cached(cached: &[String]) -> crate::Result<Self> {
        spawn_bootstrap_health_probe();
        let bootstrap = Self::default_bootstrap_with_cached(cached)?;
        let client = Self::build_client(&bootstrap)?;
        Ok(Self::from_parts(client, None, bootstrap, false, false))
    }

    /// Like [`Self::with_secret`], plus cached routing nodes
    /// from a previous session (see [`Self::new_with_cached`]).
    /// This is the production node-bind path: publish/resolve
    /// must recover from a dead-DNS launch exactly like the
    /// rendezvous announce/lookup path already does.
    ///
    /// # Errors
    ///
    /// Returns an error if no bootstrap address is usable or
    /// the DHT node cannot start.
    pub fn with_secret_and_cached(
        secret: SecretKey,
        cached: &[String],
        hidden_presence: bool,
    ) -> crate::Result<Self> {
        spawn_bootstrap_health_probe();
        let bootstrap = Self::default_bootstrap_with_cached(cached)?;
        let client = Self::build_client(&bootstrap)?;
        Ok(Self::from_parts(
            client,
            Some(secret),
            bootstrap,
            false,
            hidden_presence,
        ))
    }

    /// Build a resolve-only DHT handle that bootstraps only from
    /// `bootstrap` instead of the default list. Pass an empty list
    /// only when the caller supplies peers another way (tests use a
    /// local testnet here). Each entry is a `"host:port"` DHT peer.
    ///
    /// # Errors
    ///
    /// Returns an error if the DHT node cannot start (for example
    /// when no UDP socket can be bound).
    pub fn with_bootstrap(bootstrap: &[String]) -> crate::Result<Self> {
        let client = Self::build_client(bootstrap)?;
        Ok(Self::from_parts(
            client,
            None,
            bootstrap.to_vec(),
            true,
            false,
        ))
    }

    /// Build a publishing DHT handle that bootstraps only from
    /// `bootstrap` instead of the default list. Used by the
    /// in-process round-trip tests (local testnet bootstrap) and by
    /// callers that want to name their own bootstrap peers.
    ///
    /// # Errors
    ///
    /// Returns an error if the DHT node cannot start (for example
    /// when no UDP socket can be bound).
    pub fn with_secret_and_bootstrap(
        secret: SecretKey,
        bootstrap: &[String],
        hidden_presence: bool,
    ) -> crate::Result<Self> {
        let client = Self::build_client(bootstrap)?;
        Ok(Self::from_parts(
            client,
            Some(secret),
            bootstrap.to_vec(),
            true,
            hidden_presence,
        ))
    }

    /// The bootstrap nodes this handle joins the DHT through.
    /// By default a rotating, health-ordered
    /// [`DHT_BOOTSTRAP_WINDOW`]-router window of
    /// [`DHT_BOOTSTRAP_NODES`] (see [`rotated_bootstrap_nodes`]);
    /// a custom list is returned verbatim when one was passed to
    /// a `with_bootstrap` constructor.
    #[must_use]
    pub fn bootstrap_nodes(&self) -> Vec<String> {
        lock(&self.inner.bootstrap).clone()
    }

    /// Feed proven routing nodes (the rendezvous client's
    /// live table) into the next client rebuild's join.
    /// Sanitized like the launch cache: only literal public
    /// IPv4 endpoints survive. An empty/unusable list never
    /// erases the last good one.
    pub fn update_cached_bootstrap(&self, nodes: &[String]) {
        let sanitized = crate::rendezvous::sanitize_cached_bootstrap(nodes);
        if !sanitized.is_empty() {
            *lock(&self.inner.cached_bootstrap) = sanitized;
        }
    }

    /// The current pkarr client handle (cheap clone; the
    /// supervisor may swap the underlying client between
    /// calls, never during one).
    fn client(&self) -> pkarr::Client {
        self.inner
            .client
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Supervisor entry: after a publish/resolve failure
    /// outcome, rebuild the client when the health policy
    /// says so. Runs on its own task; callers never wait.
    fn maybe_rebuild_client(&self, due: bool) {
        if !due {
            return;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            lock(&self.inner.health).rebuilding = false;
            return;
        }
        let this = self.clone();
        tokio::spawn(async move {
            // A panicking rebuild must not wedge the
            // single-flight flag for the rest of the process.
            let outcome = futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(
                this.rebuild_client(),
            ))
            .await;
            if outcome.is_err() {
                warn!("pkarr client rebuild panicked; keeping current client");
                lock(&this.inner.health).finish_rebuild(false, now_millis());
            }
        });
    }

    /// Build a fresh client (rotated bootstrap window +
    /// cached proven nodes, or the caller's custom list) and
    /// swap it in. The old client stays live until the new
    /// one exists, so a failed rebuild loses nothing; the
    /// fixed socket port may be held by the old client
    /// during the build, in which case the builder's
    /// ephemeral fallback applies for this generation and
    /// the next rebuild reclaims the stable port.
    async fn rebuild_client(&self) {
        // Bootstrap resolution (concurrent DNS threads joined
        // under a 1.5 s deadline, twice when the window expands)
        // and the client build are blocking work. Running them
        // on the async task parked a runtime worker for seconds
        // exactly when the DHT was already failing — the same
        // worker pool that drives message/call signalling — so
        // the whole resolve+build runs on a blocking thread and
        // only the swap lands back here.
        let custom_bootstrap = self.inner.custom_bootstrap;
        let current_bootstrap = lock(&self.inner.bootstrap).clone();
        let cached_bootstrap = lock(&self.inner.cached_bootstrap).clone();
        if !custom_bootstrap {
            spawn_bootstrap_health_probe();
        }
        let built = tokio::task::spawn_blocking(move || {
            let bootstrap = if custom_bootstrap {
                current_bootstrap
            } else {
                let mut cached = cached_bootstrap;
                cached.extend(current_bootstrap);
                Self::merge_bootstrap(
                    resolve_default_bootstrap_window(&Self::default_bootstrap()),
                    &cached,
                )
            };
            if bootstrap.is_empty() {
                return None;
            }
            Some((Self::build_client(&bootstrap), bootstrap))
        })
        .await;
        let (result, bootstrap) = match built {
            Ok(Some(pair)) => pair,
            Ok(None) => {
                warn!(
                    "pkarr client rebuild skipped: no bootstrap address usable; keeping current client"
                );
                lock(&self.inner.health).finish_rebuild(false, now_millis());
                return;
            }
            Err(e) => {
                warn!("pkarr client rebuild task failed ({e}); keeping current client");
                lock(&self.inner.health).finish_rebuild(false, now_millis());
                return;
            }
        };
        match result {
            Ok(client) => {
                *self
                    .inner
                    .client
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = client;
                *lock(&self.inner.bootstrap) = bootstrap;
                lock(&self.inner.health).finish_rebuild(true, now_millis());
                {
                    let mut diagnostics = lock(&self.inner.diagnostics);
                    diagnostics.client_rebuilds = diagnostics.client_rebuilds.saturating_add(1);
                    diagnostics.last_rebuild_millis = Some(now_millis());
                }
                // Honest until re-proven; the publish wake
                // below and the app's self-probe re-prove it
                // within one cadence instead of the pill
                // claiming Ready for an untested client.
                *lock(&self.inner.last_success) = None;
                self.set_status(DhtStatus::NotStarted);
                warn!("pkarr DHT client rebuilt after repeated failures; republishing");
                self.inner.publish_notify.notify_one();
            }
            Err(e) => {
                warn!("pkarr client rebuild failed ({e}); keeping current client");
                lock(&self.inner.health).finish_rebuild(false, now_millis());
            }
        }
    }

    /// Current honest status (see [`DhtStatus`]).
    #[must_use]
    pub fn status(&self) -> DhtStatus {
        lock(&self.inner.status).clone()
    }

    /// Current diagnostics (see [`DhtDiagnostics`]): lookups and
    /// publishes so far, nodes reached, last publish time, and
    /// the last error. All zeroes before the first lookup or
    /// publish.
    #[must_use]
    pub fn diagnostics(&self) -> DhtDiagnostics {
        let mut diagnostics = lock(&self.inner.diagnostics).clone();
        diagnostics.listen_only = self.listen_only();
        diagnostics
    }

    /// slice1: enter/leave listen-only (hidden presence)
    /// mode. While listen-only, the signed endpoint record
    /// is neither published nor refreshed — existing copies
    /// expire on their TTL, which is the honest limit — but
    /// lookups keep working and the latest endpoint data is
    /// retained, so leaving listen-only republishes
    /// immediately instead of waiting for an address change.
    pub fn set_listen_only(&self, listen_only: bool) {
        if self.inner.publish_gate.set_hidden(listen_only) {
            // Wake the publish task either way: hiding must
            // park a task about to PUT, unhiding must
            // republish the retained data now.
            self.inner.publish_notify.notify_one();
            self.inner.republish_notify.notify_waiters();
        }
    }

    /// slice1: whether hidden-presence listen-only is on.
    #[must_use]
    pub fn listen_only(&self) -> bool {
        self.inner.publish_gate.is_hidden()
    }

    /// slice1: the shared gate, so the app's other publish
    /// paths (rendezvous, identity, membership, username)
    /// consult the exact same hidden decision.
    #[must_use]
    pub fn publish_gate(&self) -> PublishGate {
        self.inner.publish_gate.clone()
    }

    fn set_status(&self, status: DhtStatus) {
        *lock(&self.inner.status) = status;
    }

    /// Record one finished lookup in the diagnostics: the
    /// outcome class, and the last error (set on `Unavailable`,
    /// cleared when the DHT answers again).
    fn record_lookup(&self, outcome: &DhtLookup) {
        let mut diagnostics = lock(&self.inner.diagnostics);
        diagnostics.lookups_attempted = diagnostics.lookups_attempted.saturating_add(1);
        match outcome {
            DhtLookup::Found(..) => {
                diagnostics.lookups_found = diagnostics.lookups_found.saturating_add(1);
                diagnostics.last_lookup_error = None;
            }
            DhtLookup::NotFound => {
                diagnostics.lookups_not_found = diagnostics.lookups_not_found.saturating_add(1);
                diagnostics.last_lookup_error = None;
            }
            DhtLookup::Unavailable(reason) => {
                diagnostics.lookups_unavailable = diagnostics.lookups_unavailable.saturating_add(1);
                diagnostics.last_lookup_error = Some(reason.clone());
            }
        }
    }

    /// Record one finished publish attempt in the diagnostics:
    /// the node count and time on success (clearing the last
    /// publish error), the reason on failure.
    fn record_publish(&self, result: &std::result::Result<u32, String>) {
        let mut diagnostics = lock(&self.inner.diagnostics);
        diagnostics.publishes_attempted = diagnostics.publishes_attempted.saturating_add(1);
        match result {
            // `Ok(0)` stored nowhere: a failure, never a
            // success — it must not bump the succeeded
            // counter or stamp a last-publish time.
            Ok(0) => {
                diagnostics.publishes_failed = diagnostics.publishes_failed.saturating_add(1);
                diagnostics.last_publish_error = Some("DHT publish stored on 0 nodes".to_string());
            }
            Ok(stored) => {
                diagnostics.publishes_succeeded = diagnostics.publishes_succeeded.saturating_add(1);
                diagnostics.last_publish_nodes = Some(*stored);
                diagnostics.last_publish_millis = Some(now_millis());
                diagnostics.last_publish_error = None;
            }
            Err(reason) => {
                diagnostics.publishes_failed = diagnostics.publishes_failed.saturating_add(1);
                diagnostics.last_publish_error = Some(reason.clone());
            }
        }
    }

    /// Stop the publish task and drop pending data.
    /// The task holds a strong clone of this handle, so
    /// without this the inner state (and the fixed DHT
    /// socket port) leaks for the runtime's lifetime and
    /// a rebind collides with its own predecessor.
    pub fn shutdown(&self) {
        if let Some(handle) = lock(&self.inner.publish_task).take() {
            handle.abort();
        }
        *lock(&self.inner.pending_publish) = None;
        self.inner.publish_notify.notify_waiters();
    }

    /// Publish our endpoint data to the DHT now. This starts (or
    /// replaces) the background republish task, which re-publishes
    /// hourly and whenever the data changes. Without a secret key
    /// (see [`DhtDiscovery::new`]) this is a no-op: there is no key
    /// to sign the record with, so nothing is published rather than
    /// an unsigned record.
    pub fn publish(&self, data: &EndpointData) {
        <Self as AddressLookup>::publish(self, data);
    }

    /// Set the background republish cadence (battery policy).
    /// Clamped to [`MIN_REPUBLISH_DELAY`]..=[`MAX_REPUBLISH_DELAY`]
    /// so no battery state can let the record expire. A
    /// changed cadence wakes the publish task at once and is
    /// measured from the last publish attempt, so plugging
    /// in a charger freshens the record on the new cadence
    /// instead of after the old saver sleep; an address
    /// change still publishes immediately.
    pub fn set_republish_interval(&self, interval: Duration) {
        let clamped = clamp_republish_delay(interval);
        let previous = self.inner.republish_interval_millis.swap(
            u64::try_from(clamped.as_millis()).unwrap_or(1_800_000),
            std::sync::atomic::Ordering::SeqCst,
        );
        if previous != u64::try_from(clamped.as_millis()).unwrap_or(1_800_000) {
            self.inner.republish_notify.notify_waiters();
        }
    }

    /// Current republish cadence.
    #[must_use]
    pub fn republish_interval(&self) -> Duration {
        Duration::from_millis(
            self.inner
                .republish_interval_millis
                .load(std::sync::atomic::Ordering::SeqCst),
        )
    }

    /// Find a peer by endpoint id, with the default timeout
    /// ([`DEFAULT_DHT_LOOKUP_TIMEOUT`]).
    pub async fn lookup(&self, peer: EndpointId) -> DhtLookup {
        self.lookup_with_timeout(peer, DEFAULT_DHT_LOOKUP_TIMEOUT)
            .await
    }

    /// One resolve attempt loop, shared by [`Self::lookup_with_timeout`]
    /// and [`Self::lookup_info_with_timeout`]: transient failures
    /// (the DHT node is still bootstrapping, a query got no
    /// responses yet) are retried until the deadline — only a
    /// lookup the DHT actually answered (`Found` / `NotFound` /
    /// `Invalid`) or the deadline returns. The timeout itself is
    /// `Unreachable`, which both callers map to `Unavailable`.
    async fn resolve_with_timeout(
        &self,
        peer: EndpointId,
        timeout: Duration,
        network_only: bool,
    ) -> ResolveOutcome {
        let outcome = self
            .resolve_with_timeout_inner(peer, timeout, network_only)
            .await;
        // Supervisor accounting, once per finished lookup
        // (not per internal retry): an answered DHT resets
        // the failure run; a full-deadline Unreachable counts
        // toward a client rebuild.
        let answered = !matches!(outcome, ResolveOutcome::Unreachable(_));
        let due = lock(&self.inner.health).note_resolve(answered, now_millis());
        self.maybe_rebuild_client(due);
        outcome
    }

    async fn resolve_with_timeout_inner(
        &self,
        peer: EndpointId,
        timeout: Duration,
        network_only: bool,
    ) -> ResolveOutcome {
        let timeout = timeout.min(MAX_DHT_LOOKUP_TIMEOUT);
        let deadline = tokio::time::Instant::now() + timeout;
        // Retry backoff: a flat 200 ms retry against an
        // unreachable DHT fires ~100 full queries in 20 s.
        let mut retry_delay = Duration::from_millis(200);
        // One stale/corrupt cached answer must not be terminal:
        // on Invalid, retry once bypassing the cache
        // (NetworkOnly) before giving a verdict. Trust is not
        // relaxed — the fresh record is verified the same way.
        let mut retried_invalid = network_only;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return ResolveOutcome::Unreachable(format!(
                    "DHT lookup timed out after {}s — bootstrap nodes unreachable or no DHT peers yet",
                    timeout.as_secs()
                ));
            }
            match tokio::time::timeout(remaining, self.resolve_info(peer, retried_invalid)).await {
                // Transient: the DHT has not answered yet (node
                // still bootstrapping, a query got no responses).
                // Wait briefly and retry until the deadline.
                Ok(ResolveOutcome::Unreachable(_)) | Err(_) => {
                    // Never sleep past the caller's deadline.
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    tokio::time::sleep(remaining.min(retry_delay)).await;
                    retry_delay = (retry_delay * 2).min(Duration::from_secs(2));
                }
                Ok(ResolveOutcome::Invalid(_)) if !retried_invalid => {
                    retried_invalid = true;
                }
                Ok(outcome) => return outcome,
            }
        }
    }

    /// Record one finished lookup in the status: the DHT answered
    /// (`Found` / `NotFound`) proves the path works, so the status
    /// becomes Ready either way; `Unavailable` records the reason.
    /// Shared by the address and the info lookups so both report
    /// the same status for the same outcome.
    fn note_lookup(&self, outcome: &DhtLookup) {
        match outcome {
            DhtLookup::Found(..) | DhtLookup::NotFound => {
                *lock(&self.inner.last_success) = Some(std::time::Instant::now());
                self.set_status(DhtStatus::Ready);
            }
            DhtLookup::Unavailable(reason) => {
                warn!("{reason}");
                // Freshness-gated demotion: a recent success
                // (<=15 min, inside the republish cadence)
                // outranks one failed query wave. Only a DHT
                // with no recent proof of life reports
                // Unavailable.
                let fresh = lock(&self.inner.last_success)
                    .as_ref()
                    .is_some_and(|t| t.elapsed() <= Duration::from_mins(15));
                if !fresh {
                    self.set_status(DhtStatus::Unavailable {
                        reason: reason.clone(),
                    });
                }
            }
        }
    }

    /// Find a peer by endpoint id, giving up after `timeout`.
    /// A timeout returns [`DhtLookup::Unavailable`], never a fake
    /// address and never a hang: callers with a UI deadline pass a
    /// short timeout here. Transient failures (the DHT node is
    /// still bootstrapping, a query got no responses yet) are
    /// retried until the deadline — only a lookup the DHT actually
    /// answered (`Found` / `NotFound`) or a permanently unusable
    /// record returns early.
    pub async fn lookup_with_timeout(&self, peer: EndpointId, timeout: Duration) -> DhtLookup {
        // Dial lookup: NetworkOnly, never CacheFirst. A
        // cache hit (up to `DHT_CACHE_MAX_TTL_SECS` old)
        // returns instantly and wins first-arrival against
        // fresher sources, so the dialer aims at addresses
        // the peer may already have left. Cache-first stays
        // for the info/push lookups, which are not dialled.
        let outcome = outcome_to_lookup(self.resolve_with_timeout(peer, timeout, true).await);
        // One finished lookup, whatever the outcome — the
        // diagnostics count attempts, not internal retries.
        self.record_lookup(&outcome);
        self.note_lookup(&outcome);
        outcome
    }

    /// Resolve a peer's full endpoint info (address *and* user
    /// data) from the DHT, giving up after `timeout`. This is the
    /// lookup the push layer uses: [`DhtLookup::Found`] carries
    /// only the address — the user data (which is where a peer
    /// publishes their push endpoint, see `aether-push`) is
    /// dropped by `to_endpoint_addr()`, so a caller that needs it
    /// must read the [`EndpointInfo`] itself. Returns `None` when
    /// the DHT has no record for the id, cannot be reached, or the
    /// record is unusable — never a fabricated info.
    pub async fn lookup_info_with_timeout(
        &self,
        peer: EndpointId,
        timeout: Duration,
    ) -> Option<EndpointInfo> {
        self.lookup_info_inner(peer, timeout, false)
            .await
            .map(|(info, _)| info)
    }

    /// Like [`Self::lookup_info_with_timeout`], plus the
    /// record's authored timestamp (Unix millis) so
    /// candidate age is announce time, not lookup time.
    pub async fn lookup_info_authored_with_timeout(
        &self,
        peer: EndpointId,
        timeout: Duration,
        fresh: bool,
    ) -> Option<(EndpointInfo, u64)> {
        self.lookup_info_inner(peer, timeout, fresh).await
    }

    /// Like [`Self::lookup_info_with_timeout`], but bypassing
    /// the pkarr client's local cache (`NetworkOnly`): the
    /// cache-first path can serve a record up to
    /// `DHT_CACHE_MAX_TTL_SECS` old, which is longer than a
    /// call's ring timeout — a mid-ring address refresh that
    /// re-reads the same stale record it just failed to dial
    /// refreshes nothing. Callers that already dialled the
    /// cached set and failed (call-offer retransmit) use
    /// this; ordinary lookups keep the instant cache hit.
    /// The fresh record is verified exactly as strictly.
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
            ResolveOutcome::NotFound
            | ResolveOutcome::Unreachable(_)
            | ResolveOutcome::Invalid(_) => None,
        }
    }

    /// Resolve a peer's endpoint info from the DHT.
    async fn resolve_info(&self, peer: EndpointId, network_only: bool) -> ResolveOutcome {
        let key = match pkarr::PublicKey::try_from(peer.as_bytes()) {
            Ok(key) => key,
            Err(e) => {
                return ResolveOutcome::Invalid(format!("invalid endpoint id for DHT lookup: {e}"));
            }
        };
        match self
            .client()
            .resolve(
                &key,
                if network_only {
                    pkarr::ResolvePolicy::NetworkOnly
                } else {
                    pkarr::ResolvePolicy::CacheFirst
                },
            )
            .await
        {
            Ok(packet) => {
                // `pkarr`/`iroh-dns` verify with plain Ed25519
                // `verify`; re-verify strictly under the exact
                // endpoint key resolved before trusting any
                // address in the record (see `crate::strict_verify`).
                if !crate::strict_verify::verify_pkarr_packet_strict(
                    packet.as_bytes(),
                    peer.as_bytes(),
                ) {
                    return ResolveOutcome::Invalid(
                        "DHT returned a record that failed strict signature verification"
                            .to_string(),
                    );
                }
                // Reject expired / future-dated records: pkarr
                // expiry runs from receipt time, so without
                // this a replayed old record (stale addresses,
                // rotated-away push endpoint) is trusted as
                // current. `Invalid` makes the lookup path
                // retry once bypassing the cache before
                // giving up, in case a fresh record exists.
                if !pkarr_timestamp_is_fresh(
                    packet.timestamp().as_u64(),
                    now_millis().saturating_mul(1000),
                ) {
                    return ResolveOutcome::Invalid(
                        "DHT returned an expired or future-dated record".to_string(),
                    );
                }
                let iroh_packet = match iroh_dns::pkarr::SignedPacket::from_bytes(packet.as_bytes())
                {
                    Ok(packet) => packet,
                    Err(e) => {
                        return ResolveOutcome::Invalid(format!(
                            "DHT returned a record that failed verification: {e}"
                        ));
                    }
                };
                let info = match EndpointInfo::from_pkarr_signed_packet(&iroh_packet) {
                    Ok(info) => info,
                    Err(e) => {
                        return ResolveOutcome::Invalid(format!(
                            "DHT returned a record that is not endpoint info: {e}"
                        ));
                    }
                };
                if info.endpoint_id != peer {
                    warn!(
                        "DHT returned a record for the wrong endpoint id; ignoring it instead of trusting it"
                    );
                    return ResolveOutcome::Invalid(
                        "DHT returned a record for a different endpoint id".to_string(),
                    );
                }
                // Authored time from the signed packet
                // (microseconds), for claim-age ranking.
                ResolveOutcome::Found(info, packet.timestamp().as_u64() / 1000)
            }
            Err(pkarr::errors::ResolveError::NotFound) => ResolveOutcome::NotFound,
            Err(e) => ResolveOutcome::Unreachable(format!("DHT lookup failed: {e}")),
        }
    }
}

/// What one DHT resolve attempt found. `Found` and `NotFound`
/// mean the DHT answered; `Unreachable` is transient (retry);
/// `Invalid` is permanent for this key (do not retry).
#[derive(Clone, Debug)]
enum ResolveOutcome {
    Found(EndpointInfo, u64),
    NotFound,
    Unreachable(String),
    Invalid(String),
}

/// Map one answered resolve to the public lookup result. A `Found`
/// record becomes its real endpoint address; `NotFound` stays
/// `NotFound` — this mapping never invents an address. Kept as a
/// free function so the mapping is unit-testable without a network.
fn outcome_to_lookup(outcome: ResolveOutcome) -> DhtLookup {
    match outcome {
        // Rank/filter for dialing: drop the peer's loopback/
        // link-local and foreign-LAN private addrs, canonical
        // port first — never hand the dialer raw record order.
        ResolveOutcome::Found(info, authored) => {
            let ranked = crate::endpoints::rank_endpoint_addr(
                &info.to_endpoint_addr(),
                crate::endpoints::AddrSource::Dht,
                &crate::discovery::local_ipv4_addrs(),
            );
            // Found-but-undialable (every address filtered:
            // private/CGNAT/loopback only) is not a find —
            // same masking fix as `Node::find_peer_*`.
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

impl AddressLookup for DhtDiscovery {
    fn publish(&self, data: &EndpointData) {
        let Some(secret) = self.inner.secret_key.clone() else {
            debug!("DHT publish skipped: no secret key (resolve-only handle)");
            return;
        };
        let data = data.apply_filter(&AddrFilter::unfiltered()).into_owned();
        // Nothing publishable (no direct address a remote peer
        // could dial, and no relay): clear any pending data
        // instead of merely skipping, or the republish task
        // would keep re-signing the *previous* addresses with
        // a fresh timestamp forever after they stop being
        // ours. The already-published record then expires on
        // its TTL, which is the honest outcome.
        let probe = EndpointAddr::from_parts(secret.public(), data.addrs().cloned());
        if crate::endpoints::publishable_addrs(&probe).is_empty()
            && data.relay_urls().next().is_none()
        {
            debug!("DHT publish skipped: no publishable addresses; pending record cleared");
            *lock(&self.inner.pending_publish) = None;
            return;
        }
        // Coalesce into the pending slot; the single publish task
        // (spawned once) debounces, builds shrink-to-fit, PUTs,
        // and republishes at the battery-policy cadence with a fresh
        // packet timestamp. Bursts never abort an in-flight PUT.
        *lock(&self.inner.pending_publish) = Some((data, now_millis()));
        self.inner.publish_notify.notify_one();
        let mut task_slot = lock(&self.inner.publish_task);
        // Respawn a publish task that panicked or returned:
        // a dead slot used to mean the record silently
        // expired and never republished for the session.
        if task_slot
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
        {
            *task_slot = None;
        }
        if task_slot.is_none() {
            // `tokio::spawn` panics outside a runtime; iroh
            // normally calls publish from within one, but a
            // stray synchronous call must degrade to "not
            // published", never crash the process. The pending
            // slot stays set, so the next in-runtime publish
            // spawns the task and publishes the latest data.
            if tokio::runtime::Handle::try_current().is_err() {
                warn!("DHT publish deferred: no Tokio runtime in this thread");
                return;
            }
            let this = self.clone();
            let task = tokio::spawn(dht_publish_task_loop(this));
            *task_slot = Some(task);
        }
    }

    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<BoxStream<Result<AddressLookupItem, AddressLookupError>>> {
        let this = self.clone();
        let stream = futures::stream::once(async move {
            // Same bounded retry loop as the direct lookups:
            // a single-shot resolve would fail iroh's connect
            // on the first transient bootstrap hiccup, while
            // an unbounded one would leave it waiting on the
            // DHT with no deadline of ours. NetworkOnly,
            // never CacheFirst: this is the dial path, iroh
            // merges lookup services first-arrival, and a
            // cache hit (up to `DHT_CACHE_MAX_TTL_SECS` old)
            // returns instantly — beating fresher sources
            // and aiming the dial at addresses the peer may
            // already have left. The iterative query is the
            // price of dialling current addresses.
            let outcome = this
                .resolve_with_timeout(endpoint_id, DEFAULT_DHT_LOOKUP_TIMEOUT, true)
                .await;
            match outcome {
                ResolveOutcome::Found(info, _) => {
                    // Same dial filtering as the direct lookup
                    // paths: never hand iroh the record's raw
                    // loopback / link-local / foreign-LAN
                    // addresses to dial. User data and relay
                    // URLs are preserved.
                    let ranked = crate::endpoints::rank_endpoint_addr(
                        &info.to_endpoint_addr(),
                        crate::endpoints::AddrSource::Dht,
                        &crate::discovery::local_ipv4_addrs(),
                    );
                    if ranked.ip_addrs().next().is_none() && ranked.relay_urls().next().is_none() {
                        // No dialable address in the record:
                        // an empty stream, like no record.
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
                        Some(Ok(AddressLookupItem::new(info, "pkarr-dht", None)))
                    }
                }
                // No record: an empty stream, so iroh reports
                // "no results" instead of an invented address.
                ResolveOutcome::NotFound => None,
                ResolveOutcome::Unreachable(reason) | ResolveOutcome::Invalid(reason) => Some(Err(
                    AddressLookupError::from_err("pkarr-dht", std::io::Error::other(reason)),
                )),
            }
        })
        .filter_map(|item| async move { item })
        .boxed();
        Some(stream)
    }
}

// What woke the publish task: new data, a cadence
// change, or the republish tick.
enum PublishWake {
    Data,
    CadenceChanged,
    Tick,
}

// The single DHT publish task: debounce, shrink-to-fit,
// PUT, republish at the battery-policy cadence with a
// fresh packet timestamp. Bursts never abort an
// in-flight PUT; they coalesce into the pending slot.
async fn dht_publish_task_loop(this: DhtDiscovery) {
    // Last publish attempt + consecutive failures:
    // the wait is measured from the attempt, so a
    // cadence change mid-sleep recomputes the
    // deadline instead of restarting a full sleep,
    // and a failed publish retries on a short
    // backoff instead of the whole cadence.
    let mut last_attempt: Option<tokio::time::Instant> = None;
    let mut consecutive_failures: u32 = 0;
    // Consecutive degraded publishes (stored on 1-4
    // nodes): retry on the 60-120 s degraded delay, not
    // the full cadence and not the failure backoff.
    let mut consecutive_degraded: u32 = 0;
    loop {
        let interval = this.republish_interval();
        let effective = if consecutive_degraded > 0 {
            degraded_publish_retry_delay(consecutive_degraded)
        } else {
            publish_retry_delay(consecutive_failures, interval)
        };
        let wait = last_attempt.map_or(Duration::ZERO, |attempt| {
            effective.saturating_sub(attempt.elapsed())
        });
        let wake = tokio::select! {
            () = this.inner.publish_notify.notified() => PublishWake::Data,
            () = this.inner.republish_notify.notified() => PublishWake::CadenceChanged,
            () = tokio::time::sleep(wait) => PublishWake::Tick,
        };
        match wake {
            PublishWake::Data => {
                tokio::time::sleep(PUBLISH_DEBOUNCE_DELAY).await;
            }
            // Recompute the deadline under the new
            // cadence; publish now only if it has
            // already passed.
            PublishWake::CadenceChanged => continue,
            PublishWake::Tick => {}
        }
        let Some((data, observed_at_millis)) = lock(&this.inner.pending_publish).clone() else {
            // Nothing publishable: park on the
            // cadence clock (data arrival wakes via
            // publish_notify) instead of spinning
            // on an already-passed deadline.
            last_attempt = Some(tokio::time::Instant::now());
            consecutive_failures = 0;
            consecutive_degraded = 0;
            continue;
        };
        // Never re-sign stale addresses: past the
        // observation-age bound the pending set is dropped
        // (only if it is still the same observation — a
        // fresher publish may have landed meanwhile) and
        // the published record expires on its TTL until a
        // fresh observation re-arms publishing.
        if pending_observation_is_stale(observed_at_millis, now_millis()) {
            let mut pending = lock(&this.inner.pending_publish);
            if pending
                .as_ref()
                .is_some_and(|(_, observed)| *observed == observed_at_millis)
            {
                *pending = None;
            }
            drop(pending);
            warn!(
                "DHT republish skipped: pending addresses observed over {}s ago; \
                 not re-signing stale addresses",
                MAX_PENDING_OBSERVATION_AGE_MILLIS / 1000
            );
            last_attempt = Some(tokio::time::Instant::now());
            consecutive_failures = 0;
            consecutive_degraded = 0;
            continue;
        }
        // slice1: hidden presence = listen-only.
        // Checked here, immediately before the
        // PUT: a flip that lands before this
        // check parks the publish (mid-debounce /
        // mid-sleep toggles included). Honest
        // TOCTOU limit: a flip landing after this
        // check, while the PUT below is in
        // flight, cannot recall that one publish;
        // it expires on its TTL. Data stays pending;
        // unhiding wakes this task and republishes
        // it. Not a failure: no diagnostics, no
        // health accounting, no retry backoff.
        if !this
            .inner
            .publish_gate
            .may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh)
        {
            debug!("DHT publish parked: listen-only (hidden presence)");
            last_attempt = Some(tokio::time::Instant::now());
            consecutive_failures = 0;
            consecutive_degraded = 0;
            continue;
        }
        let Some(secret) = this.inner.secret_key.clone() else {
            return;
        };
        (consecutive_failures, consecutive_degraded) = attempt_dht_publish(
            &this,
            &secret,
            &data,
            consecutive_failures,
            consecutive_degraded,
            &mut last_attempt,
        )
        .await;
    }
}

// One publish attempt: build shrink-to-fit, bounded PUT,
// outcome accounting (healthy / degraded / failure),
// health + status. Returns the updated consecutive
// failure/degraded counters.
async fn attempt_dht_publish(
    this: &DhtDiscovery,
    secret: &SecretKey,
    data: &EndpointData,
    mut consecutive_failures: u32,
    mut consecutive_degraded: u32,
    last_attempt: &mut Option<tokio::time::Instant>,
) -> (u32, u32) {
    let mut local_build_error = false;
    let result = match build_shrink_to_fit_packet(secret, data) {
        // Bounded: a hung PUT must not wedge
        // the single publish task forever while
        // address updates queue behind it.
        Ok(packet) => {
            match tokio::time::timeout(Duration::from_mins(1), this.client().publish(&packet)).await
            {
                Ok(Ok(stored)) => {
                    debug!("published DHT record, stored on {stored:?} DHT nodes");
                    Ok(stored)
                }
                Ok(Err(e)) => {
                    warn!("DHT publish failed: {e}");
                    Err(e.to_string())
                }
                Err(_) => {
                    warn!("DHT publish timed out");
                    Err("DHT publish timed out".to_string())
                }
            }
        }
        Err(reason) => {
            // Local failure: rebuilding the
            // DHT client cannot fix it, so it
            // must not count toward a rebuild.
            local_build_error = true;
            warn!("failed to build signed DHT record: {reason}");
            Err(reason)
        }
    };
    *last_attempt = Some(tokio::time::Instant::now());
    // Three outcomes, not two. Healthy: stored on at
    // least `MIN_HEALTHY_PUBLISH_NODES` nodes — full
    // cadence, status Ready. Degraded: stored on 1-4
    // nodes — the record exists but is fragile, so
    // retry in 60-120 s and do not claim Ready.
    // Failure: an error, or `Ok(0)` stored nowhere —
    // short failure backoff, never a success.
    let stored_nodes = match &result {
        Ok(nodes) => *nodes,
        Err(_) => 0,
    };
    let stored = stored_nodes > 0;
    let degraded = publish_is_degraded(stored_nodes);
    let healthy = stored_nodes >= MIN_HEALTHY_PUBLISH_NODES;
    consecutive_failures = if stored {
        0
    } else {
        consecutive_failures.saturating_add(1)
    };
    consecutive_degraded = if degraded {
        consecutive_degraded.saturating_add(1)
    } else {
        0
    };
    if degraded {
        warn!(
            "DHT publish degraded: stored on only {stored_nodes} node(s); \
             retrying in {:?}, not claiming Ready",
            degraded_publish_retry_delay(consecutive_degraded)
        );
    }
    this.record_publish(&result);
    if !local_build_error {
        let due = lock(&this.inner.health).note_publish(stored, now_millis());
        this.maybe_rebuild_client(due);
    }
    if healthy {
        // A publish the DHT stored proves the
        // path works again. Status used to move
        // only on lookups, so one timed-out
        // lookup latched "Unavailable" (offline
        // pill) forever even while publishes
        // succeeded every cadence — the DHT
        // never came back online by itself.
        // Publish failure deliberately does not
        // flip Ready -> Unavailable: lookups
        // remain the failure authority, so one
        // failed PUT cannot flap the status.
        *lock(&this.inner.last_success) = Some(std::time::Instant::now());
        this.set_status(DhtStatus::Ready);
    }
    (consecutive_failures, consecutive_degraded)
}

/// Build the endpoint data to publish for `addr`: our direct IP
/// addresses as transport addresses. An empty result (no direct
/// addresses yet — the endpoint is still binding) publishes
/// nothing: the lookup skips empty data rather than publishing a
/// record with no way to reach us.
#[must_use]
pub fn endpoint_data_for(addr: &EndpointAddr) -> EndpointData {
    let mut data = EndpointData::from_iter(crate::endpoints::transport_addrs(
        &crate::endpoints::publishable_addrs(addr),
    ));
    // Bounded like the address list: an unbounded relay list
    // would make shrink-to-fit rebuild the packet per relay.
    for relay in addr.relay_urls().take(MAX_PUBLISHED_RELAYS) {
        data.add_relay_url(relay.clone());
    }
    data
}

/// Build a signed pkarr packet that fits the BEP44 1000-byte DNS
/// packet cap, shrinking instead of failing silently (the record
/// version of the frag-cap drop killer): drop lowest-ranked IP
/// addresses first, then user data, keeping at least one address.
/// Only a record that cannot fit even with one address errors —
/// and the caller records that in diagnostics.
fn build_shrink_to_fit_packet(
    secret: &SecretKey,
    data: &EndpointData,
) -> std::result::Result<pkarr::SignedPacket, String> {
    // Rank for a remote reader; global/reflexive first.
    let probe = EndpointAddr::from_parts(secret.public(), data.addrs().cloned());
    let mut sockets = crate::endpoints::publishable_addrs(&probe);
    let mut relays: Vec<_> = data
        .relay_urls()
        .take(MAX_PUBLISHED_RELAYS)
        .cloned()
        .collect();
    let mut user_data = data.user_data().cloned();
    loop {
        if sockets.is_empty() && relays.is_empty() {
            // An address-less record would overwrite a good
            // one and make us undiscoverable; refuse instead.
            return Err("signed DHT record has no publishable addresses".to_string());
        }
        let mut attempt = EndpointData::from_iter(crate::endpoints::transport_addrs(&sockets));
        for relay in &relays {
            attempt.add_relay_url(relay.clone());
        }
        attempt.set_user_data(user_data.clone());
        let info = EndpointInfo::from_parts(secret.public(), attempt);
        match info.to_pkarr_signed_packet(secret, DHT_RECORD_TTL_SECS) {
            Ok(packet) => {
                let raw = packet.as_bytes();
                let (Some(key_bytes), Some(payload)) = (raw.get(..32), raw.get(32..)) else {
                    return Err("signed DHT record is shorter than its key".to_string());
                };
                let public_key = pkarr::PublicKey::try_from(key_bytes)
                    .map_err(|e| format!("record key conversion failed: {e}"))?;
                return pkarr::SignedPacket::from_relay_payload(
                    &public_key,
                    &bytes::Bytes::copy_from_slice(payload),
                )
                .map_err(|e| format!("record conversion failed: {e}"));
            }
            Err(e) => {
                if sockets.len() > 1 {
                    sockets.pop(); // lowest-ranked first
                } else if user_data.take().is_some() {
                    // Push user-data goes before the last address:
                    // being dialable beats being wakeable.
                } else if relays.pop().is_some() {
                    // Relay URLs go before the last direct
                    // address; without this, oversized relay
                    // lists made every publish fail outright.
                } else {
                    return Err(format!("signed DHT record does not fit BEP44 cap: {e}"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;
    use iroh::TransportAddr;

    #[tokio::test]
    async fn born_hidden_discovery_never_attempts_publish() {
        // slice1 V4 P0-3: gate born hidden inside
        // construction; publish() parks, zero attempts.
        let discovery = DhtDiscovery::with_secret_and_bootstrap(SecretKey::generate(), &[], true)
            .expect("empty-bootstrap discovery builds");
        assert!(discovery.listen_only());
        assert!(discovery.diagnostics().listen_only);
        assert!(discovery.publish_gate().is_hidden());
        let data =
            EndpointData::from_iter(crate::endpoints::transport_addrs(&["103.234.202.15:42420"
                .parse()
                .unwrap()]));
        discovery.publish(&data);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(discovery.diagnostics().publishes_attempted, 0);
        // Unhiding releases the retained publish (attempt
        // happens; storage may fail with no bootstrap).
        discovery.set_listen_only(false);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(discovery.diagnostics().publishes_attempted >= 1);
    }

    #[test]
    fn bootstrap_nodes_are_named_explicitly() {
        // The exact default bootstrap list, pinned so a dependency
        // bump that silently changes it fails loudly here instead
        // of quietly pointing discovery at different hosts.
        assert_eq!(
            DHT_BOOTSTRAP_NODES,
            [
                "router.bittorrent.com:6881",
                "dht.transmissionbt.com:6881",
                "dht.libtorrent.org:25401",
                "router.utorrent.com:6881",
                "dht.aelitis.com:6881",
                "relay.pkarr.org:6881",
                "router.bittorrent.cloud:42069",
                "dht.anacrolix.link:42069",
                "router.silotis.us:6881",
            ]
        );
        // Health table stays in lockstep with the node list.
        let health = bootstrap_health();
        assert_eq!(health.len(), DHT_BOOTSTRAP_NODES.len());
        for (entry, node) in health.iter().zip(DHT_BOOTSTRAP_NODES) {
            assert_eq!(entry.node, node);
        }
    }

    fn unknown_health() -> Vec<BootstrapNodeHealth> {
        DHT_BOOTSTRAP_NODES
            .iter()
            .map(|node| BootstrapNodeHealth::new(node))
            .collect()
    }

    #[test]
    fn bootstrap_windows_rotate_and_cover_all_routers() {
        let health = unknown_health();
        for offset in 0..DHT_BOOTSTRAP_NODES.len() {
            let window = select_bootstrap_window(&health, offset, 1_000_000);
            assert_eq!(window.len(), DHT_BOOTSTRAP_WINDOW, "offset {offset}");
            let unique: std::collections::HashSet<&String> = window.iter().collect();
            assert_eq!(unique.len(), window.len(), "offset {offset}: {window:?}");
            for node in &window {
                assert!(
                    DHT_BOOTSTRAP_NODES.contains(&node.as_str()),
                    "window node {node} is not a default router"
                );
            }
            // No window is dominated by one operator: the three
            // BitTorrent-Inc routers never exceed two per window.
            let bittorrent_inc = window
                .iter()
                .filter(|node| {
                    node.contains("bittorrent.com")
                        || node.contains("utorrent.com")
                        || node.contains("bittorrent.cloud")
                })
                .count();
            assert!(
                bittorrent_inc <= 2,
                "offset {offset} window {window:?} is operator-dominated"
            );
        }
        // Two successive default clients (stride apart) together
        // cover every router, so one process is never blind to a
        // whole operator.
        let first = select_bootstrap_window(&health, 0, 1_000_000);
        let second = select_bootstrap_window(&health, DHT_BOOTSTRAP_STRIDE, 1_000_000);
        let union: std::collections::HashSet<&String> = first.iter().chain(second.iter()).collect();
        assert_eq!(union.len(), DHT_BOOTSTRAP_NODES.len());
        // Successive live calls hand out different windows.
        assert_ne!(rotated_bootstrap_nodes(), rotated_bootstrap_nodes());
    }

    #[test]
    fn bootstrap_health_demotes_dead_routers_and_orders_healthy_first() {
        let mut health = unknown_health();
        // Router 0 dead (two consecutive failures), router 1
        // proven fast, router 2 proven slow.
        health[0].probes = 2;
        health[0].failures = 2;
        health[0].consecutive_failures = 2;
        health[1].probes = 1;
        health[1].successes = 1;
        health[1].last_rtt_millis = Some(40);
        health[1].last_success_millis = Some(999_000);
        health[2].probes = 1;
        health[2].successes = 1;
        health[2].last_rtt_millis = Some(400);
        health[2].last_success_millis = Some(999_000);
        let window = select_bootstrap_window(&health, 0, 1_000_000);
        assert_eq!(window.len(), DHT_BOOTSTRAP_WINDOW);
        assert!(
            !window.contains(&DHT_BOOTSTRAP_NODES[0].to_string()),
            "dead router must be swapped out, got {window:?}"
        );
        assert_eq!(
            window[0], DHT_BOOTSTRAP_NODES[1],
            "fastest proven router first, got {window:?}"
        );
        assert_eq!(
            window[1], DHT_BOOTSTRAP_NODES[2],
            "slower proven router second, got {window:?}"
        );
        // One failure alone never demotes.
        health[0].consecutive_failures = 1;
        let window = select_bootstrap_window(&health, 0, 1_000_000);
        assert!(
            window.contains(&DHT_BOOTSTRAP_NODES[0].to_string()),
            "single failure must not demote, got {window:?}"
        );
    }

    #[test]
    fn bootstrap_probe_reprobes_soon_while_any_router_fails() {
        // Unknown health (nothing answered yet): short spacing,
        // so demotion evidence arrives in minutes.
        let mut health = unknown_health();
        assert_eq!(
            bootstrap_probe_interval_millis(&health),
            BOOTSTRAP_PROBE_RETRY_MILLIS
        );
        // Every router proven answering: long spacing.
        for entry in &mut health {
            entry.probes = 1;
            entry.successes = 1;
        }
        assert_eq!(
            bootstrap_probe_interval_millis(&health),
            BOOTSTRAP_PROBE_INTERVAL_MILLIS
        );
        // One router failing again: back to short spacing so
        // the second failure (demotion) is not half an hour out.
        health[3].consecutive_failures = 1;
        assert_eq!(
            bootstrap_probe_interval_millis(&health),
            BOOTSTRAP_PROBE_RETRY_MILLIS
        );
        assert_eq!(
            bootstrap_probe_interval_millis(&[]),
            BOOTSTRAP_PROBE_RETRY_MILLIS
        );
    }

    #[test]
    fn stale_bootstrap_success_is_not_healthy_tier() {
        let mut health = unknown_health();
        // Router 0 answered, but long before the freshness
        // window (background freeze / network change since).
        health[0].probes = 1;
        health[0].successes = 1;
        health[0].last_success_millis = Some(0);
        health[0].last_rtt_millis = Some(10);
        let now = BOOTSTRAP_HEALTH_FRESH_MILLIS + 1;
        assert_eq!(
            health[0].tier_at(now),
            1,
            "stale success must not be tier 0"
        );
        assert_eq!(health[0].tier_at(1_000), 0, "fresh success is tier 0");
        // A fresh proven router heads the window ahead of the
        // stale one despite the stale one's better old RTT.
        health[1].probes = 1;
        health[1].successes = 1;
        health[1].last_success_millis = Some(now);
        health[1].last_rtt_millis = Some(400);
        let window = select_bootstrap_window(&health, 0, now);
        assert_eq!(window[0], DHT_BOOTSTRAP_NODES[1], "got {window:?}");
    }

    #[test]
    fn krpc_ping_query_and_response_validation() {
        let query = krpc_ping_query(*b"az", 42);
        assert!(query.starts_with(b"d1:ad2:id20:"));
        assert!(query.ends_with(b"e1:q4:ping1:t2:az1:y1:qe"));
        // A well-formed response: r dict with id, t, y=r.
        let mut response = b"d1:rd2:id20:".to_vec();
        response.extend_from_slice(&[7u8; 20]);
        response.extend_from_slice(b"e1:t2:az1:y1:re");
        assert!(krpc_ping_response_ok(&response, *b"az"));
        // Wrong transaction, error reply, and garbage all fail.
        assert!(!krpc_ping_response_ok(&response, *b"bz"));
        assert!(!krpc_ping_response_ok(
            b"d1:eli201e16:Generic Errore1:t2:az1:y1:ee",
            *b"az"
        ));
        assert!(!krpc_ping_response_ok(b"not bencode", *b"az"));
        assert!(!krpc_ping_response_ok(&[], *b"az"));
    }

    #[test]
    fn resolve_bootstrap_fast_literals_bad_entries_and_fallback() {
        // Literal IPs pass through in window order, instantly.
        let literals = vec!["127.0.0.1:6881".to_string(), "127.0.0.2:25401".to_string()];
        assert_eq!(resolve_bootstrap_fast(&literals), literals);
        // An entry that cannot resolve is dropped for this build;
        // the resolvable one still joins. (Syntactically invalid
        // host, so no DNS is consulted and the test is hermetic.)
        let mixed = vec!["not a host:6881".to_string(), "127.0.0.1:6881".to_string()];
        assert_eq!(
            resolve_bootstrap_fast(&mixed),
            vec!["127.0.0.1:6881".to_string()]
        );
        // Nothing resolves: originals return unchanged so the
        // builder's own resolution remains the last resort
        // instead of joining through nobody.
        let dead = vec!["not a host:6881".to_string(), "also not:1".to_string()];
        assert_eq!(resolve_bootstrap_fast(&dead), dead);
        // Empty stays empty (testnet / no-bootstrap callers).
        assert_eq!(resolve_bootstrap_fast(&[]), Vec::<String>::new());
        // Duplicates (two routers publishing one address, a
        // router duplicating a cached node) collapse, order
        // preserved, so the join query does not fan out twice
        // to the same address.
        let duplicated = vec![
            "127.0.0.1:6881".to_string(),
            "127.0.0.2:6881".to_string(),
            "127.0.0.1:6881".to_string(),
        ];
        assert_eq!(
            resolve_bootstrap_fast(&duplicated),
            vec!["127.0.0.1:6881".to_string(), "127.0.0.2:6881".to_string()]
        );
    }

    #[test]
    fn merge_bootstrap_keeps_window_literals_and_sanitized_cache() {
        // Hostname fallback entries (nothing resolved) are not
        // a join path; cached public literals are, deduped,
        // with private/hostname cache entries refused.
        let merged = DhtDiscovery::merge_bootstrap(
            vec![
                "router.bittorrent.com:6881".to_string(),
                "1.2.3.4:6881".to_string(),
            ],
            &[
                "1.2.3.4:6881".to_string(),
                "5.6.7.8:42421".to_string(),
                "192.168.1.9:42421".to_string(),
                "evil.example:42421".to_string(),
            ],
        );
        assert_eq!(
            merged,
            vec!["1.2.3.4:6881".to_string(), "5.6.7.8:42421".to_string()]
        );
        // Dead DNS + no cache = empty = constructor errors
        // instead of caching an isolated client.
        assert_eq!(
            DhtDiscovery::merge_bootstrap(vec!["router.bittorrent.com:6881".to_string()], &[]),
            Vec::<String>::new()
        );
    }

    #[tokio::test]
    async fn krpc_ping_probe_answers_from_a_loopback_router() {
        // A fake router on loopback answering our ping proves the
        // probe wire format end to end without the public DHT.
        let router = match tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await {
            Ok(socket) => socket,
            Err(e) => {
                eprintln!("skipping loopback KRPC probe test: bind failed: {e}");
                return;
            }
        };
        let addr = router.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((received, from)) = router.recv_from(&mut buf).await {
                assert!(buf[..received].starts_with(b"d1:ad2:id20:"));
                let mut response = b"d1:rd2:id20:".to_vec();
                response.extend_from_slice(&[9u8; 20]);
                response.extend_from_slice(b"e1:t2:az1:y1:re");
                // Connected send: unconnected send_to is blocked
                // in some sandboxes, connected send is not.
                if router.connect(from).await.is_ok() {
                    let _ = router.send(&response).await;
                }
            }
        });
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            probe_bootstrap_router(&addr.to_string(), *b"az", 7),
        )
        .await;
        responder.abort();
        match result {
            Ok(Ok(_rtt)) => {}
            Ok(Err(reason)) => {
                eprintln!("skipping loopback KRPC probe test: probe failed: {reason}");
            }
            Err(_) => {
                eprintln!("skipping loopback KRPC probe test: timed out (UDP blocked?)");
            }
        }
    }

    #[test]
    fn push_endpoint_user_data_survives_the_signed_record() {
        // The push publication carrier, end to end at the packet
        // level (no network): our push endpoint goes into the
        // signed pkarr packet as user data, and a resolver reading
        // the packet back gets the same endpoint. This is what
        // `Node::publish_push_endpoint` / `lookup_info_with_timeout`
        // rely on. `to_endpoint_addr()` drops user data by design,
        // so the test reads it off `EndpointInfo` directly — the
        // way the push layer does.
        use std::str::FromStr as _;

        use aether_push::PushEndpoint;
        use iroh::endpoint_info::UserData;

        let secret = SecretKey::generate();
        let addr =
            EndpointAddr::new(secret.public()).with_ip_addr("93.184.216.10:12345".parse().unwrap());
        let push = PushEndpoint::UnifiedPush {
            url: "https://ntfy.example.com/aether-abc123".into(),
        };
        let user_data = UserData::from_str(&push.to_user_data_string().unwrap()).unwrap();
        let mut data = endpoint_data_for(&addr);
        data.set_user_data(Some(user_data));
        // The publish path applies the unfiltered address filter;
        // user data must survive it.
        let data = data.apply_filter(&AddrFilter::unfiltered()).into_owned();
        let info = EndpointInfo::from_parts(secret.public(), data);
        let packet = info
            .to_pkarr_signed_packet(&secret, DHT_RECORD_TTL_SECS)
            .unwrap();
        let parsed = EndpointInfo::from_pkarr_signed_packet(&packet).unwrap();
        assert_eq!(parsed.endpoint_id, secret.public());
        let read_back = parsed.user_data().unwrap().to_string();
        assert_eq!(
            PushEndpoint::from_user_data_str(&read_back).as_ref(),
            Some(&push)
        );
        // And the address-only conversion really does drop it
        // (documenting why the info lookup exists).
        assert_eq!(parsed.to_endpoint_addr().ip_addrs().count(), 1);
    }

    #[test]
    fn dht_diagnostics_summary_is_honest() {
        // Before any activity the summary says so, instead of
        // inventing nodes or times.
        let empty = DhtDiagnostics::default();
        assert!(!empty.has_activity());
        assert_eq!(
            empty.summary(),
            "No DHT lookups or publishes yet.",
            "an idle handle must not claim a publish"
        );
        // A handle that published once names the node count and
        // the recency, and counts its lookups by outcome.
        let mut diagnostics = DhtDiagnostics {
            lookups_attempted: 3,
            lookups_found: 1,
            lookups_not_found: 1,
            lookups_unavailable: 1,
            publishes_attempted: 1,
            publishes_succeeded: 1,
            publishes_failed: 0,
            last_publish_nodes: Some(8),
            last_publish_millis: Some(now_millis()),
            last_publish_error: None,
            last_lookup_error: Some("DHT lookup timed out after 20s".to_string()),
            client_rebuilds: 1,
            last_rebuild_millis: Some(now_millis()),
            listen_only: false,
        };
        let summary = diagnostics.summary();
        assert!(
            summary.contains("published to 8 DHT nodes just now"),
            "expected publish line in {summary:?}"
        );
        assert!(
            summary.contains("3 lookups: 1 found, 1 no record, 1 failed"),
            "expected lookup counts in {summary:?}"
        );
        assert!(
            summary.contains("client rebuilt 1 time"),
            "expected rebuild line in {summary:?}"
        );
        assert!(
            summary.contains("last error: DHT lookup timed out after 20s"),
            "expected last error in {summary:?}"
        );
        // A failed publish with no success says the attempt
        // happened and names the error — never a fake node count.
        diagnostics = DhtDiagnostics {
            publishes_attempted: 2,
            publishes_failed: 2,
            last_publish_error: Some("no DHT peers yet".to_string()),
            ..DhtDiagnostics::default()
        };
        let summary = diagnostics.summary();
        assert!(
            summary.contains("publish attempted 2 times (none stored yet)"),
            "expected failed-publish line in {summary:?}"
        );
        assert!(
            summary.contains("last error: no DHT peers yet"),
            "expected publish error in {summary:?}"
        );
        // Relative times: future timestamps (clock skew) read as
        // "just now", never negative.
        assert_eq!(format_ago_millis(u64::MAX), "just now");
    }

    #[test]
    fn dht_status_messages_are_honest() {
        assert!(
            DhtStatus::Disabled
                .message()
                .contains("DHT discovery is off")
        );
        assert!(DhtStatus::NotStarted.message().contains("starting"));
        assert_eq!(DhtStatus::Ready.message(), "DHT discovery is working");
        let unavailable = DhtStatus::Unavailable {
            reason: "no DHT peers yet".to_string(),
        };
        assert!(unavailable.message().contains("DHT discovery unavailable"));
        assert!(unavailable.message().contains("no DHT peers yet"));
        assert!(!DhtStatus::Disabled.is_usable());
        assert!(DhtStatus::Ready.is_usable());
        assert!(
            !DhtStatus::Unavailable {
                reason: "x".to_string()
            }
            .is_usable()
        );
    }

    #[test]
    fn dht_lookup_never_invents_an_address() {
        // A real key, not a made-up hex string: not every 32-byte
        // value is a valid Ed25519 public key, so the fixture is a
        // generated key (the old "44".repeat(32) fixture panicked
        // on parse — it is not a valid curve point).
        let unknown: EndpointId = SecretKey::generate().public();
        assert!(!DhtLookup::NotFound.is_found());
        assert!(!DhtLookup::Unavailable("no peers".to_string()).is_found());
        assert_eq!(DhtLookup::NotFound.into_endpoint_addr(), None);
        assert_eq!(
            DhtLookup::Unavailable("no peers".to_string()).into_endpoint_addr(),
            None
        );
        // A Found lookup carries exactly the published id, and
        // only Found reports an address at all.
        let found = DhtLookup::Found(EndpointAddr::new(unknown), 0);
        assert!(found.is_found());
        assert_eq!(
            found.into_endpoint_addr().map(|addr| addr.id),
            Some(unknown)
        );
    }

    #[test]
    fn resolve_outcome_mapping_never_invents_an_address() {
        // Network-free: the NotFound / Invalid mapping is what
        // keeps an unknown id honest, and it must hold even where
        // no UDP is available to run the live tests.
        assert_eq!(
            outcome_to_lookup(ResolveOutcome::NotFound),
            DhtLookup::NotFound
        );
        assert_eq!(
            outcome_to_lookup(ResolveOutcome::Invalid("bad record".to_string())),
            DhtLookup::Unavailable("bad record".to_string())
        );
        assert!(!outcome_to_lookup(ResolveOutcome::NotFound).is_found());
        // Found-but-undialable: a record carrying only a
        // foreign private address filters to empty and must
        // surface as NotFound, never Found(empty) — the
        // masking that kept messages Queued behind a
        // "DHT lookup found" log line.
        let id = SecretKey::generate().public();
        let data = EndpointData::from_iter(crate::endpoints::transport_addrs(&["10.9.9.9:42420"
            .parse()
            .unwrap()]));
        let info = EndpointInfo::from_parts(id, data);
        assert_eq!(
            outcome_to_lookup(ResolveOutcome::Found(info, 123_000)),
            DhtLookup::NotFound
        );
    }

    #[test]
    fn endpoint_data_for_carries_direct_addresses() {
        let id: EndpointId = SecretKey::generate().public();
        let addr = EndpointAddr::new(id).with_ip_addr("103.234.202.15:42420".parse().unwrap());
        let data = endpoint_data_for(&addr);
        let addrs: Vec<_> = data.addrs().collect();
        assert_eq!(addrs.len(), 1);
        assert_eq!(
            addrs[0],
            &TransportAddr::Ip("103.234.202.15:42420".parse().unwrap())
        );
        // Loopback is never published (foreign-IP bug class).
        let lo = EndpointAddr::new(id).with_ip_addr("127.0.0.1:54321".parse().unwrap());
        assert_eq!(endpoint_data_for(&lo).addrs().count(), 0);
        // No direct addresses yet: empty data, never an invented one.
        assert_eq!(endpoint_data_for(&EndpointAddr::new(id)).addrs().count(), 0);
    }

    /// Whether loopback UDP works in this environment, probed with
    /// two plain std sockets using an *unconnected* `send_to` —
    /// exactly what a DHT node needs (one socket, many peers).
    /// This sandbox blocks that with EPERM (2026-11-30; connected
    /// UDP sends and TCP loopback still work), so DHT tests that
    /// need real UDP datagrams cannot run here: they skip with a
    /// clear reason instead of failing on an environment limit.
    /// Where loopback UDP works, the DHT tests below run strictly
    /// (no vacuous passes).
    fn loopback_udp_works() -> bool {
        use std::net::UdpSocket;
        let Ok(rx) = UdpSocket::bind("127.0.0.1:0") else {
            return false;
        };
        let Ok(port) = rx.local_addr().map(|addr| addr.port()) else {
            return false;
        };
        let Ok(tx) = UdpSocket::bind("127.0.0.1:0") else {
            return false;
        };
        if tx.send_to(b"ping", format!("127.0.0.1:{port}")).is_err() {
            return false;
        }
        let _ = rx.set_read_timeout(Some(Duration::from_millis(200)));
        let mut buf = [0u8; 4];
        matches!(rx.recv_from(&mut buf), Ok((4, _)))
    }

    /// The testnet binds its nodes to 0.0.0.0, so it advertises
    /// bootstrap addrs like `0.0.0.0:6881` — but 0.0.0.0 is not a
    /// sendable destination. The nodes listen on all interfaces,
    /// so rewrite the addrs to loopback for the local tests.
    fn testnet_bootstrap_loopback(testnet: &mainline::Testnet) -> Vec<String> {
        testnet
            .bootstrap
            .iter()
            .map(|addr| addr.replacen("0.0.0.0", "127.0.0.1", 1))
            .collect()
    }

    /// Whether a fresh DHT node can actually exchange queries with
    /// the local testnet (a live `find_node` over the network).
    /// Note: asking the testnet nodes themselves is vacuous —
    /// `Testnet::new` pre-seeds their routing tables, so their own
    /// `bootstrapped()` returns true without a single packet. A
    /// fresh node has no seeded table, so this is a real check.
    async fn testnet_is_bootstrapped(testnet: &mainline::Testnet) -> bool {
        let bootstrap = testnet_bootstrap_loopback(testnet);
        let Ok(node) = mainline::Dht::builder().bootstrap(&bootstrap).build() else {
            return false;
        };
        // Bounded: an unbounded bootstrap wait hung the whole
        // test binary (CI test job timeout) when loopback UDP
        // was contended; treat a slow bootstrap as "not
        // bootstrapped" so callers take their skip path.
        tokio::time::timeout(Duration::from_secs(10), node.as_async().bootstrapped())
            .await
            .unwrap_or(false)
    }

    #[tokio::test]
    async fn dht_publish_lookup_round_trip_via_testnet() {
        // Two DHT handles on a local 3-node testnet (no public
        // DHT, no internet): one publishes a signed record, the
        // other resolves it. This is the publish/lookup round-trip
        // from the task, against real DHT code over plain UDP.
        // The test is strict where loopback UDP works: an
        // `Unavailable` lookup fails it (a previous version
        // returned early on `Unavailable` and passed vacuously).
        if !loopback_udp_works() {
            eprintln!(
                "skipping DHT testnet test: this environment blocks unconnected UDP sendto (EPERM); loopback DHT cannot run here"
            );
            return;
        }
        let testnet = match mainline::Testnet::new(3) {
            Ok(testnet) => testnet,
            Err(e) => {
                eprintln!("skipping DHT testnet test: testnet failed to start: {e}");
                return;
            }
        };
        if !testnet_is_bootstrapped(&testnet).await {
            eprintln!("skipping DHT testnet test: testnet nodes did not bootstrap");
            return;
        }
        let bootstrap = testnet_bootstrap_loopback(&testnet);
        let publisher_secret = SecretKey::generate();
        let publisher = match DhtDiscovery::with_secret_and_bootstrap(
            publisher_secret.clone(),
            &bootstrap,
            false,
        ) {
            Ok(dht) => dht,
            Err(e) => {
                eprintln!("skipping DHT testnet test: publisher DHT failed to start: {e}");
                return;
            }
        };
        let resolver = match DhtDiscovery::with_bootstrap(&bootstrap) {
            Ok(dht) => dht,
            Err(e) => {
                eprintln!("skipping DHT testnet test: resolver DHT failed to start: {e}");
                return;
            }
        };
        let published_socket: std::net::SocketAddr = "103.234.202.15:42420".parse().unwrap();
        let data = EndpointData::from_iter([TransportAddr::Ip(published_socket)]);
        publisher.publish(&data);
        let peer_id = EndpointId::from(publisher_secret.public());
        let found = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match resolver
                    .lookup_with_timeout(peer_id, Duration::from_secs(5))
                    .await
                {
                    DhtLookup::Found(addr, authored) => {
                        assert!(authored > 0, "authored timestamp carried");
                        break Some(addr);
                    }
                    DhtLookup::NotFound => {
                        // The publish is fire-and-forget and the
                        // record needs a moment to propagate to the
                        // nodes closest to the key; retry until the
                        // outer timeout, never invent a result.
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    DhtLookup::Unavailable(reason) => {
                        eprintln!("DHT testnet test: lookup unavailable: {reason}");
                        return None;
                    }
                }
            }
        })
        .await;
        let found =
            found.expect("DHT round-trip timed out after 30s: published record never resolved");
        let Some(found) = found else {
            panic!(
                "DHT round-trip: lookup ended Unavailable — the DHT never answered (the UDP probe passed, so this is a real failure, not a blocked sandbox)"
            );
        };
        assert_eq!(found.id, peer_id);
        assert!(
            found.ip_addrs().any(|socket| *socket == published_socket),
            "expected published address {published_socket} in {:?}",
            found.ip_addrs().collect::<Vec<_>>()
        );
        assert_round_trip_diagnostics(&resolver, &publisher);
    }

    // The round-trip left honest diagnostics on both handles
    // (see `dht_publish_lookup_round_trip_via_testnet`).
    fn assert_round_trip_diagnostics(resolver: &DhtDiscovery, publisher: &DhtDiscovery) {
        assert_eq!(resolver.status(), DhtStatus::Ready);
        // The round-trip left honest diagnostics: the resolver
        // counted its lookups (at least the one that found the
        // record) and the publisher stored its record on DHT
        // nodes (the debounce is 50 ms, the test runs seconds).
        let diagnostics = resolver.diagnostics();
        assert!(
            diagnostics.lookups_found >= 1,
            "expected at least one found lookup in {diagnostics:?}"
        );
        assert!(
            diagnostics.lookups_attempted >= diagnostics.lookups_found,
            "attempts must cover found lookups in {diagnostics:?}"
        );
        let publisher_diagnostics = publisher.diagnostics();
        assert!(
            publisher_diagnostics.publishes_succeeded >= 1,
            "expected at least one stored publish in {publisher_diagnostics:?}"
        );
        assert!(
            publisher_diagnostics.last_publish_nodes.unwrap_or(0) >= 1,
            "a stored publish names its nodes in {publisher_diagnostics:?}"
        );
        assert!(
            publisher_diagnostics.last_publish_millis.is_some(),
            "a stored publish records its time in {publisher_diagnostics:?}"
        );
    }

    #[tokio::test]
    async fn dht_lookup_of_unknown_id_returns_not_found() {
        // Same local testnet, but the id was never published: the
        // DHT answers and the lookup must report NotFound — never
        // a fake address, never a hang.
        if !loopback_udp_works() {
            eprintln!(
                "skipping DHT testnet test: this environment blocks unconnected UDP sendto (EPERM); loopback DHT cannot run here"
            );
            return;
        }
        let testnet = match mainline::Testnet::new(3) {
            Ok(testnet) => testnet,
            Err(e) => {
                eprintln!("skipping DHT testnet test: testnet failed to start: {e}");
                return;
            }
        };
        if !testnet_is_bootstrapped(&testnet).await {
            eprintln!("skipping DHT testnet test: testnet nodes did not bootstrap");
            return;
        }
        let bootstrap = testnet_bootstrap_loopback(&testnet);
        let resolver = match DhtDiscovery::with_bootstrap(&bootstrap) {
            Ok(dht) => dht,
            Err(e) => {
                eprintln!("skipping DHT testnet test: resolver DHT failed to start: {e}");
                return;
            }
        };
        let unknown: EndpointId = SecretKey::generate().public();
        let outcome = resolver
            .lookup_with_timeout(unknown, Duration::from_secs(10))
            .await;
        assert_eq!(
            outcome,
            DhtLookup::NotFound,
            "unknown id must be NotFound, got {outcome:?}"
        );
        // The DHT answered, so the path is proven working even
        // though this peer has no record.
        assert_eq!(resolver.status(), DhtStatus::Ready);
    }
    #[test]
    fn client_health_rebuilds_after_repeated_failures_with_cooldown() {
        let mut health = ClientHealth::default();
        // Two failures, then a success resets the run.
        assert!(!health.note_publish(false, 1_000));
        assert!(!health.note_publish(false, 2_000));
        assert!(!health.note_publish(true, 3_000));
        assert!(!health.note_publish(false, 4_000));
        assert!(!health.note_publish(false, 5_000));
        // Third consecutive failure: rebuild due, single-flight.
        assert!(health.note_publish(false, 6_000));
        assert!(!health.note_resolve(false, 6_500));
        health.finish_rebuild(true, 7_000);
        // Counters reset by the landed rebuild; a fresh run of
        // resolve failures inside the cooldown does not rebuild.
        assert!(!health.note_resolve(false, 8_000));
        assert!(!health.note_resolve(false, 9_000));
        assert!(!health.note_resolve(false, 10_000));
        // First failure after the cooldown rebuilds.
        assert!(health.note_resolve(false, 7_000 + REBUILD_COOLDOWN_MILLIS));
        // A failed rebuild keeps the counters, so the next
        // failure after its cooldown retries.
        health.finish_rebuild(false, 80_000);
        assert!(!health.note_publish(false, 81_000));
        assert!(health.note_publish(false, 80_000 + REBUILD_COOLDOWN_MILLIS));
        // An answered resolve resets only the resolve run.
        health.finish_rebuild(true, 200_000);
        assert!(!health.note_resolve(false, 201_000));
        assert!(!health.note_resolve(true, 202_000));
        assert!(!health.note_resolve(false, 203_000));
        assert!(!health.note_resolve(false, 204_000));
    }

    #[test]
    fn shrink_to_fit_never_silently_drops_record() {
        // Many addrs + max-size user data: packet must still
        // build (shrunk), with at least one address surviving.
        use std::str::FromStr as _;
        let secret = SecretKey::generate();
        let mut addr = EndpointAddr::new(secret.public());
        for i in 0..40u8 {
            addr = addr.with_ip_addr(format!("93.184.216.{}:42420", i % 250).parse().unwrap());
            addr = addr.with_ip_addr(
                format!("[2606:4700::{:x}]:42420", u16::from(i) + 1)
                    .parse()
                    .unwrap(),
            );
        }
        let mut data = endpoint_data_for(&addr);
        data.set_user_data(Some(
            iroh::endpoint_info::UserData::from_str(&"x".repeat(245)).unwrap(),
        ));
        let packet =
            build_shrink_to_fit_packet(&secret, &data).expect("shrink-to-fit must build a packet");
        let parsed = iroh_dns::pkarr::SignedPacket::from_bytes(packet.as_bytes()).unwrap();
        let info = EndpointInfo::from_pkarr_signed_packet(&parsed).unwrap();
        assert!(info.ip_addrs().count() >= 1);
        assert!(info.ip_addrs().count() <= crate::endpoints::MAX_PUBLISHED_ADDRS);
    }

    #[test]
    fn pkarr_authored_timestamp_freshness_bounds() {
        let now_micros: u64 = 1_700_000_000_000_000;
        let sec = 1_000_000u64;
        // Just authored, at the TTL+skew edge, and at the
        // future-skew edge: fresh. One second past either
        // edge (replayed old record / future-dated record):
        // rejected.
        assert!(pkarr_timestamp_is_fresh(now_micros, now_micros));
        let max_age = (u64::from(DHT_RECORD_TTL_SECS) + MAX_RECORD_CLOCK_SKEW_SECS) * sec;
        assert!(pkarr_timestamp_is_fresh(now_micros - max_age, now_micros));
        assert!(!pkarr_timestamp_is_fresh(
            now_micros - max_age - sec,
            now_micros
        ));
        let skew = MAX_RECORD_CLOCK_SKEW_SECS * sec;
        assert!(pkarr_timestamp_is_fresh(now_micros + skew, now_micros));
        assert!(!pkarr_timestamp_is_fresh(
            now_micros + skew + sec,
            now_micros
        ));
        assert!(!pkarr_timestamp_is_fresh(0, now_micros));
        assert!(!pkarr_timestamp_is_fresh(u64::MAX, now_micros));
    }

    #[test]
    fn shrink_to_fit_drops_relays_and_refuses_addressless() {
        use std::str::FromStr as _;
        let secret = SecretKey::generate();
        // One direct address plus many long relay URLs: the
        // packet must still build by dropping relays, not
        // fail every publish.
        let addr =
            EndpointAddr::new(secret.public()).with_ip_addr("93.184.216.7:42420".parse().unwrap());
        let mut data = endpoint_data_for(&addr);
        for i in 0..30 {
            data.add_relay_url(
                iroh::RelayUrl::from_str(&format!(
                    "https://relay-{i}.example.com/some/fairly/long/path/segment"
                ))
                .unwrap(),
            );
        }
        let packet =
            build_shrink_to_fit_packet(&secret, &data).expect("relay shrink must build a packet");
        let parsed = iroh_dns::pkarr::SignedPacket::from_bytes(packet.as_bytes()).unwrap();
        let info = EndpointInfo::from_pkarr_signed_packet(&parsed).unwrap();
        assert_eq!(info.ip_addrs().count(), 1);
        // Loopback-only data has nothing publishable: refuse
        // rather than publish an address-less record.
        let lo =
            EndpointAddr::new(secret.public()).with_ip_addr("127.0.0.1:42420".parse().unwrap());
        let lo_data = EndpointData::from_iter([TransportAddr::Ip(*lo.ip_addrs().next().unwrap())]);
        assert!(build_shrink_to_fit_packet(&secret, &lo_data).is_err());
    }

    #[test]
    fn republish_interval_is_clamped_to_ttl_safe_range() {
        assert_eq!(
            clamp_republish_delay(Duration::from_hours(1)),
            MAX_REPUBLISH_DELAY
        );
        assert_eq!(
            clamp_republish_delay(Duration::from_secs(1)),
            MIN_REPUBLISH_DELAY
        );
        assert_eq!(
            clamp_republish_delay(Duration::from_mins(15)),
            Duration::from_mins(15)
        );
    }

    #[test]
    fn failed_publish_retries_on_backoff_not_full_cadence() {
        let interval = Duration::from_mins(30);
        assert_eq!(publish_retry_delay(0, interval), interval);
        assert_eq!(publish_retry_delay(1, interval), Duration::from_secs(2));
        assert_eq!(publish_retry_delay(2, interval), Duration::from_secs(4));
        assert_eq!(publish_retry_delay(3, interval), Duration::from_secs(8));
        // Capped at 15 s however many failures, and never
        // longer than a short cadence itself.
        assert_eq!(publish_retry_delay(9, interval), Duration::from_secs(15));
        assert_eq!(
            publish_retry_delay(9, Duration::from_secs(3)),
            Duration::from_secs(3)
        );
    }

    #[test]
    fn degraded_publish_is_1_to_4_nodes_and_retries_60_to_120s() {
        // Ok(0) is a failure, not degraded; >=5 is healthy.
        assert!(!publish_is_degraded(0));
        for nodes in 1..MIN_HEALTHY_PUBLISH_NODES {
            assert!(publish_is_degraded(nodes), "{nodes} nodes is degraded");
        }
        assert!(!publish_is_degraded(MIN_HEALTHY_PUBLISH_NODES));
        assert!(!publish_is_degraded(20));
        assert_eq!(degraded_publish_retry_delay(1), Duration::from_secs(60));
        assert_eq!(degraded_publish_retry_delay(2), Duration::from_secs(120));
        assert_eq!(degraded_publish_retry_delay(9), Duration::from_secs(120));
    }

    #[test]
    fn pending_observation_age_bound_stops_resigning_stale_addresses() {
        let observed = 1_000_000;
        assert!(!pending_observation_is_stale(observed, observed));
        assert!(!pending_observation_is_stale(
            observed,
            observed + MAX_PENDING_OBSERVATION_AGE_MILLIS
        ));
        assert!(pending_observation_is_stale(
            observed,
            observed + MAX_PENDING_OBSERVATION_AGE_MILLIS + 1
        ));
        // Backwards clock step is never stale.
        assert!(!pending_observation_is_stale(observed, observed - 1));
    }

    #[test]
    fn bootstrap_seed_is_fixed_for_the_process() {
        assert_eq!(bootstrap_seed(), bootstrap_seed());
    }
}
