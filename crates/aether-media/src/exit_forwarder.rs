//! Pure-Rust exit-node data plane: forwards a peer's internet
//! packets that arrived inside the mesh VPN to the real network and
//! builds the reply IP packets that [`crate::vpn::MeshVpn::seal_exit_reply`]
//! seals back to that peer.
//!
//! - **UDP**: one connected `UdpSocket` per 5-tuple flow (NAT map),
//!   or a `VLESS`/`Trojan` UDP-associate stream when an upstream
//!   proxy link is configured. Replies are rebuilt as IPv4/UDP
//!   packets (with real checksums) and handed to the reply sink.
//! - **TCP**: a bounded userspace relay per connection: SYN-ACK,
//!   sequence/acknowledgement tracking, payload forwarding, FIN/RST,
//!   duplicate suppression, and a retransmit timer for unacked
//!   server-to-client segments. The upstream leg is either a direct
//!   TCP connection or a TLS `VLESS`/`Trojan` stream with the SNI from
//!   the share link.
//!
//! Honest limits: IPv4 only (IPv6 is dropped, never leaked), no TCP
//! window scaling / SACK / congestion control (the local TUN link is
//! lossless for the peer-to-exit hop; unacked segments are resent on
//! a fixed timer), flows are capped and expire when idle, and the
//! exit node necessarily sees destination IPs and DNS. The caller
//! (mesh VPN core) authorises exit use per accepted-contact peer
//! before a packet ever reaches this module; this module still
//! re-checks, as defence in depth, that the source is a mesh address
//! and the destination is globally routable (never loopback, LAN,
//! link-local/metadata, CGNAT/mesh, documentation, or multicast),
//! verifies transport checksums, and enforces global packet/byte/
//! new-flow rate limits plus per-peer flow caps so one peer cannot
//! monopolise or flood through the volunteer's connection.
//! [`ExitForwarder::set_enabled`] / [`ExitForwarder::revoke_peer`]
//! are the consent hooks: disabling or revoking kills live flows,
//! not just future packets. The caller must wire its volunteer
//! toggle and contact-revocation paths to them.

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::tunnel::{Address, ProxyLink, ProxyStream};
use crate::vpn::{VPN_MTU, build_ipv4_packet, parse_ipv4};

/// Maximum concurrent relayed TCP connections through one exit.
pub const EXIT_TCP_MAX_FLOWS: usize = 256;
/// Maximum concurrent UDP NAT flows through one exit.
pub const EXIT_UDP_MAX_FLOWS: usize = 256;
/// Idle timeout for relayed TCP connections.
pub const EXIT_IDLE_TIMEOUT: Duration = Duration::from_mins(2);
/// Idle timeout for UDP NAT flows.
pub const EXIT_UDP_IDLE_TIMEOUT: Duration = Duration::from_mins(1);
/// Upstream connect timeout (direct or through a proxy).
pub const EXIT_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// Maximum concurrent flows of one protocol for a single peer, so
/// one peer cannot monopolise the global flow table.
pub const EXIT_MAX_FLOWS_PER_PEER: usize = 128;
/// Sustained inbound packet rate accepted from all peers combined.
pub const EXIT_MAX_PACKETS_PER_SEC: u64 = 20_000;
/// Sustained inbound+outbound payload byte rate (each direction),
/// all peers combined: bounds the volunteer's bandwidth exposure.
pub const EXIT_MAX_BYTES_PER_SEC: u64 = 16 * 1024 * 1024;
/// Sustained new-flow (TCP SYN / first UDP datagram) rate, all
/// peers combined: bounds SYN/UDP fan-out abuse through the exit.
pub const EXIT_MAX_NEW_FLOWS_PER_SEC: u64 = 10;
/// TCP payload bytes per segment (fits `VPN_MTU` with IPv4+TCP headers).
const TCP_SEGMENT_PAYLOAD: usize = 1200;
/// The same segment payload as the advertised MSS option value.
const TCP_MSS: u16 = 1200;
/// Advertised TCP receive window.
const TCP_WINDOW: u16 = 32_000;
/// Largest UDP payload that fits one `VPN_MTU` packet.
const MAX_UDP_PAYLOAD: usize = VPN_MTU - 20 - 8;
/// Retransmit interval for unacked server-to-client TCP segments.
const TCP_RETRANSMIT_AFTER: Duration = Duration::from_millis(400);
/// Blocking read slice used by relay threads so they re-check stop flags.
const RELAY_POLL: Duration = Duration::from_millis(50);

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

/// Callback the forwarder uses to hand a reply IP packet back to the
/// peer that owns `peer_id`. The mesh loop implements it by sealing
/// via `MeshVpn::seal_exit_reply` and queueing the datagram.
pub trait ExitReplySink: Send + Sync {
    /// Send one reply IPv4 packet to `peer_id`.
    fn send_reply(&self, peer_id: &str, packet: Vec<u8>);
}

/// Snapshot of exit forwarder counters (shown in diagnostics).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::module_name_repetitions,
    reason = "established public API name used by the app crate"
)]
pub struct ExitForwarderStats {
    /// Inbound UDP packets accepted for forwarding.
    pub udp_packets: u64,
    /// Reply UDP packets handed to the sink.
    pub udp_replies: u64,
    /// Inbound TCP packets accepted for forwarding.
    pub tcp_packets: u64,
    /// TCP connections whose upstream leg was established.
    pub tcp_connections: u64,
    /// Server-to-client TCP segments (data/control/retransmit) sent.
    pub tcp_replies: u64,
    /// Flows that could not be created (connect/bind/proxy failure).
    pub failed: u64,
    /// Packets dropped (unsupported protocol, malformed, full queue).
    pub dropped: u64,
    /// Inbound payload bytes actually queued/sent upstream.
    pub bytes_in: u64,
    /// Reply payload bytes handed to the sink (TCP retransmits
    /// included: they consume the volunteer's bandwidth too).
    pub bytes_out: u64,
    /// Packets/replies dropped by the rate limiter.
    pub rate_limited: u64,
    /// Packets dropped for a non-global destination or non-mesh
    /// source (SSRF / LAN-pivot attempts).
    pub blocked_destinations: u64,
    /// Whether forwarding is currently enabled (consent toggle).
    pub enabled: bool,
    /// Live TCP flows right now.
    pub active_tcp: usize,
    /// Live UDP flows right now.
    pub active_udp: usize,
}

#[derive(Default)]
struct ExitCounters {
    udp_packets: AtomicU64,
    udp_replies: AtomicU64,
    tcp_packets: AtomicU64,
    tcp_connections: AtomicU64,
    tcp_replies: AtomicU64,
    failed: AtomicU64,
    dropped: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    rate_limited: AtomicU64,
    blocked_destinations: AtomicU64,
}

fn add(counter: &AtomicU64, amount: usize) {
    counter.fetch_add(amount as u64, Ordering::Relaxed);
}

/// Integer token bucket (milli-tokens) so rate limiting needs no
/// floating point and is unit-testable with injected instants.
struct TokenBucket {
    milli_tokens: u64,
    capacity_milli: u64,
    refill_milli_per_sec: u64,
    last: Instant,
}

impl TokenBucket {
    fn new(per_sec: u64, burst: u64) -> Self {
        Self {
            milli_tokens: burst.saturating_mul(1000),
            capacity_milli: burst.saturating_mul(1000),
            refill_milli_per_sec: per_sec.saturating_mul(1000),
            last: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed_ms =
            u64::try_from(now.duration_since(self.last).as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms > 0 {
            self.last = now;
            let refill = elapsed_ms.saturating_mul(self.refill_milli_per_sec) / 1000;
            self.milli_tokens = self
                .milli_tokens
                .saturating_add(refill)
                .min(self.capacity_milli);
        }
    }

    fn can_take(&self, amount: u64) -> bool {
        self.milli_tokens >= amount.saturating_mul(1000)
    }

    fn deduct(&mut self, amount: u64) {
        self.milli_tokens -= amount.saturating_mul(1000);
    }

    fn try_take(&mut self, amount: u64, now: Instant) -> bool {
        self.refill(now);
        if self.can_take(amount) {
            self.deduct(amount);
            true
        } else {
            false
        }
    }
}

/// Global (all-peers) abuse limits for one exit node. Per-peer
/// fairness beyond the flow caps is deliberately not promised:
/// the bound that matters for consent is the volunteer's total
/// packet/byte/new-flow exposure.
struct RateLimiter {
    inbound_packets: TokenBucket,
    inbound_bytes: TokenBucket,
    outbound_bytes: TokenBucket,
    new_flows: TokenBucket,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    fn new() -> Self {
        Self {
            inbound_packets: TokenBucket::new(EXIT_MAX_PACKETS_PER_SEC, 4_000),
            inbound_bytes: TokenBucket::new(EXIT_MAX_BYTES_PER_SEC, 4 * 1024 * 1024),
            outbound_bytes: TokenBucket::new(EXIT_MAX_BYTES_PER_SEC, 4 * 1024 * 1024),
            new_flows: TokenBucket::new(EXIT_MAX_NEW_FLOWS_PER_SEC, 60),
        }
    }

    fn allow_inbound(&mut self, bytes: usize) -> bool {
        let now = Instant::now();
        // Take from both buckets or neither: charging the packet
        // bucket for a packet the byte bucket then rejects (or
        // vice versa) lets one flood shape drain the other
        // bucket and deny everyone else twice over.
        self.inbound_packets.refill(now);
        self.inbound_bytes.refill(now);
        if self.inbound_packets.can_take(1) && self.inbound_bytes.can_take(bytes as u64) {
            self.inbound_packets.deduct(1);
            self.inbound_bytes.deduct(bytes as u64);
            true
        } else {
            false
        }
    }

    fn allow_outbound(&mut self, bytes: usize) -> bool {
        self.outbound_bytes.try_take(bytes as u64, Instant::now())
    }

    fn allow_new_flow(&mut self) -> bool {
        self.new_flows.try_take(1, Instant::now())
    }
}

type SharedLimiter = Arc<Mutex<RateLimiter>>;

fn outbound_allowed(limiter: &Mutex<RateLimiter>, counters: &ExitCounters, bytes: usize) -> bool {
    let allowed = limiter
        .lock()
        .is_ok_and(|mut guard| guard.allow_outbound(bytes));
    if !allowed {
        bump(&counters.rate_limited);
    }
    allowed
}

/// Globally routable unicast IPv4 only. Mirrors (and slightly
/// widens) the mesh core's check: exit forwarding must never
/// touch loopback, LAN, link-local/metadata, CGNAT/mesh,
/// documentation/benchmarking, reserved, or multicast space,
/// even if a caller bug hands such a packet to this module.
fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(matches!(
        (a, b, c),
        (0 | 10 | 127, _, _)
            | (169, 254, _)
            | (192, 168 | 0, _)
            | (192, 88, 99)
            | (198, 51, 100)
            | (203, 0, 113)
    ) || (a == 100 && (64..=127).contains(&b))
        || (a == 172 && (16..=31).contains(&b))
        || (a == 198 && (18..=19).contains(&b))
        || a >= 224)
}

/// Mesh virtual IPs live in 100.64.0.0/10; a reply must only ever
/// be addressed back into that range.
fn is_mesh_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey {
    /// Owning peer: flows are never shared across peers, and
    /// per-peer caps / revocation key off this.
    peer_id: String,
    client_ip: Ipv4Addr,
    client_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

/// Client/destination endpoints of one relayed flow.
#[derive(Clone, Copy)]
struct FlowEndpoints {
    client_ip: Ipv4Addr,
    client_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

impl FlowEndpoints {
    /// Segment spec for a reply (destination -> client).
    fn reply_spec(self, seq: u32, ack: u32, flags: u8) -> SegmentSpec {
        SegmentSpec {
            src_ip: self.dst_ip,
            src_port: self.dst_port,
            dst_ip: self.client_ip,
            dst_port: self.client_port,
            seq,
            ack,
            flags,
        }
    }
}

/// One outbound TCP segment's header fields.
#[derive(Clone, Copy)]
struct SegmentSpec {
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
}

/// Parsed header fields of one inbound TCP segment.
#[derive(Clone, Copy)]
struct TcpSegmentInfo {
    seq: u32,
    ack_num: u32,
    flags: u8,
    client_window: usize,
}

struct TcpFlow {
    tx: SyncSender<TcpUpCmd>,
    alive: Arc<AtomicBool>,
    state: Arc<Mutex<TcpConn>>,
}

struct UdpFlow {
    alive: Arc<AtomicBool>,
    direct: Option<Arc<UdpSocket>>,
    proxy_tx: Option<SyncSender<Vec<u8>>>,
    /// Last send *or* receive; idle expiry must not kill an
    /// actively-sending one-way flow.
    last_activity: Arc<Mutex<Instant>>,
}

impl UdpFlow {
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
}

impl TcpFlow {
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
}

enum TcpUpCmd {
    Data(Vec<u8>),
    Fin,
    Reset,
}

#[derive(Clone)]
struct SentSeg {
    seq: u32,
    flags: u8,
    payload: Vec<u8>,
}

impl SentSeg {
    fn sequence_len(&self) -> u32 {
        let control = u32::from(self.flags & (TCP_SYN | TCP_FIN) != 0);
        u32::try_from(self.payload.len())
            .unwrap_or(u32::MAX)
            .wrapping_add(control)
    }
}

struct TcpConn {
    /// Our initial sequence number (SYN retransmits must resend
    /// the SYN-ACK with this, not the moving `snd_una`).
    isn: u32,
    /// Client initial sequence number, to tell a SYN retransmit
    /// from port reuse with a fresh connection.
    client_isn: u32,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    /// Client's advertised receive window (bytes). We send no
    /// window-scaling option, so the field is unscaled. Sending
    /// past it makes the client drop segments we then have to
    /// retransmit; ignoring it (the old fixed 32k) broke peers
    /// advertising less.
    peer_window: usize,
    unacked: VecDeque<SentSeg>,
    last_activity: Instant,
    last_retransmit: Instant,
    /// `CONN_*` state bits (handshake done, FINs, reset).
    flags: u8,
}

const CONN_ESTABLISHED: u8 = 0x01;
const CONN_CLIENT_FIN: u8 = 0x02;
const CONN_FIN_SENT: u8 = 0x04;
const CONN_RESET: u8 = 0x08;

impl TcpConn {
    fn new(isn: u32, rcv_nxt: u32, peer_window: usize) -> Self {
        let now = Instant::now();
        let mut unacked = VecDeque::new();
        unacked.push_back(SentSeg {
            seq: isn,
            flags: TCP_SYN | TCP_ACK,
            payload: Vec::new(),
        });
        Self {
            isn,
            client_isn: rcv_nxt.wrapping_sub(1),
            snd_una: isn,
            snd_nxt: isn.wrapping_add(1),
            rcv_nxt,
            peer_window,
            unacked,
            last_activity: now,
            last_retransmit: now,
            flags: 0,
        }
    }

    fn is_established(&self) -> bool {
        self.flags & CONN_ESTABLISHED != 0
    }

    fn set_established(&mut self) {
        self.flags |= CONN_ESTABLISHED;
    }

    fn is_client_fin(&self) -> bool {
        self.flags & CONN_CLIENT_FIN != 0
    }

    fn set_client_fin(&mut self) {
        self.flags |= CONN_CLIENT_FIN;
    }

    fn is_fin_sent(&self) -> bool {
        self.flags & CONN_FIN_SENT != 0
    }

    fn set_fin_sent(&mut self) {
        self.flags |= CONN_FIN_SENT;
    }

    fn is_reset(&self) -> bool {
        self.flags & CONN_RESET != 0
    }

    fn set_reset(&mut self) {
        self.flags |= CONN_RESET;
    }
}

/// Exit-node data plane: UDP NAT + userspace TCP relay, direct or
/// through a `VLESS`/`Trojan` upstream proxy.
pub struct ExitForwarder {
    proxy: Mutex<Option<ProxyLink>>,
    sink: Arc<dyn ExitReplySink>,
    tcp_flows: Mutex<BTreeMap<FlowKey, TcpFlow>>,
    udp_flows: Mutex<BTreeMap<FlowKey, UdpFlow>>,
    counters: Arc<ExitCounters>,
    limiter: SharedLimiter,
    /// Consent toggle. Defaults on because the mesh core only
    /// hands authorised packets here; the app must call
    /// [`Self::set_enabled`] when the volunteer toggle changes.
    enabled: AtomicBool,
    /// Test-only escape hatch for loopback echo tests. Never set
    /// in production builds (no non-test setter exists).
    allow_non_global: AtomicBool,
}

impl ExitForwarder {
    /// Create a forwarder. `proxy` optionally routes upstream TCP/UDP
    /// legs through a `VLESS`/`Trojan` TLS server instead of a direct
    /// socket; `sink` receives reply IP packets for sealing.
    #[must_use]
    pub fn new(proxy: Option<ProxyLink>, sink: Arc<dyn ExitReplySink>) -> Self {
        Self {
            proxy: Mutex::new(proxy),
            sink,
            tcp_flows: Mutex::new(BTreeMap::new()),
            udp_flows: Mutex::new(BTreeMap::new()),
            counters: Arc::new(ExitCounters::default()),
            limiter: Arc::new(Mutex::new(RateLimiter::new())),
            enabled: AtomicBool::new(true),
            allow_non_global: AtomicBool::new(false),
        }
    }

    /// Consent toggle: when disabled, new packets are dropped and
    /// every live TCP/UDP flow is killed immediately (upstream
    /// sockets close as their threads observe the stop flag), so
    /// turning volunteering off does not leave established flows
    /// relaying until idle expiry.
    pub fn set_enabled(&self, enabled: bool) {
        // Store first, then clear under the flow locks: a packet
        // that passed its enabled check under a flow lock either
        // inserted before the clear (and is removed here) or
        // checks after the store (and is dropped).
        self.enabled.store(enabled, Ordering::SeqCst);
        if !enabled {
            self.kill_flows(&|_| true);
        }
    }

    /// Whether forwarding is currently enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    /// Kill every live flow owned by `peer_id` (contact blocked /
    /// trust revoked). Future packets are the caller's policy
    /// check; this stops the already-established relaying.
    pub fn revoke_peer(&self, peer_id: &str) {
        self.kill_flows(&|key| key.peer_id == peer_id);
    }

    fn kill_flows(&self, victim: &dyn Fn(&FlowKey) -> bool) {
        if let Ok(mut flow_map) = self.tcp_flows.lock() {
            flow_map.retain(|key, flow| {
                if victim(key) {
                    flow.alive.store(false, Ordering::Relaxed);
                    let _ = flow.tx.try_send(TcpUpCmd::Reset);
                    if let Ok(mut conn) = flow.state.lock() {
                        conn.set_reset();
                    }
                    false
                } else {
                    true
                }
            });
        }
        if let Ok(mut flow_map) = self.udp_flows.lock() {
            flow_map.retain(|key, flow| {
                if victim(key) {
                    flow.alive.store(false, Ordering::Relaxed);
                    false
                } else {
                    true
                }
            });
        }
    }

    #[cfg(test)]
    fn allow_non_global_for_test(&self) {
        self.allow_non_global.store(true, Ordering::Relaxed);
    }

    fn inbound_allowed(&self, packet_len: usize) -> bool {
        let allowed = self
            .limiter
            .lock()
            .is_ok_and(|mut guard| guard.allow_inbound(packet_len));
        if !allowed {
            bump(&self.counters.rate_limited);
        }
        allowed
    }

    fn new_flow_allowed(&self) -> bool {
        let allowed = self
            .limiter
            .lock()
            .is_ok_and(|mut guard| guard.allow_new_flow());
        if !allowed {
            bump(&self.counters.rate_limited);
        }
        allowed
    }

    /// Replace the upstream proxy used by flows created from now on
    /// (existing flows keep their established connection).
    pub fn set_proxy(&self, proxy: Option<ProxyLink>) {
        if let Ok(mut guard) = self.proxy.lock() {
            *guard = proxy;
        }
    }

    fn proxy_link(&self) -> Option<ProxyLink> {
        self.proxy.lock().ok().and_then(|guard| guard.clone())
    }

    /// Forward one exit-bound IPv4 packet from `peer_id`. Never
    /// blocks the caller: UDP replies and TCP relay I/O run on
    /// bounded per-flow threads.
    ///
    /// # Panics
    ///
    /// Never panics on malformed packets: anything that does not
    /// parse as a checksummed IPv4 TCP/UDP packet for a global
    /// destination is dropped and counted.
    pub fn forward(&self, peer_id: &str, packet: &[u8]) {
        if !self.is_enabled() {
            bump(&self.counters.dropped);
            return;
        }
        let Ok(info) = parse_ipv4(packet) else {
            bump(&self.counters.dropped);
            return;
        };
        if !self.allow_non_global.load(Ordering::Relaxed)
            && (!is_mesh_ipv4(info.src) || !is_global_ipv4(info.dst))
        {
            bump(&self.counters.blocked_destinations);
            return;
        }
        let payload = &packet[20..];
        if payload.len() > VPN_MTU {
            bump(&self.counters.dropped);
            return;
        }
        if !matches!(info.protocol, 6 | 17) {
            bump(&self.counters.dropped);
            return;
        }
        // Rate limiting happens inside forward_udp/forward_tcp
        // after header/checksum validation: malformed packets
        // never reach the volunteer's network, so they must not
        // burn the packet/byte budget honest flows need.
        if info.protocol == 17 {
            self.forward_udp(peer_id, &info, payload);
        } else {
            self.forward_tcp(peer_id, &info, payload);
        }
    }

    /// Current counters and live flow counts.
    #[must_use]
    pub fn stats(&self) -> ExitForwarderStats {
        let active_tcp = self.tcp_flows.lock().map_or(0, |flow_map| {
            flow_map.values().filter(|flow| flow.is_alive()).count()
        });
        let active_udp = self.udp_flows.lock().map_or(0, |flow_map| {
            flow_map.values().filter(|flow| flow.is_alive()).count()
        });
        ExitForwarderStats {
            udp_packets: self.counters.udp_packets.load(Ordering::Relaxed),
            udp_replies: self.counters.udp_replies.load(Ordering::Relaxed),
            tcp_packets: self.counters.tcp_packets.load(Ordering::Relaxed),
            tcp_connections: self.counters.tcp_connections.load(Ordering::Relaxed),
            tcp_replies: self.counters.tcp_replies.load(Ordering::Relaxed),
            failed: self.counters.failed.load(Ordering::Relaxed),
            dropped: self.counters.dropped.load(Ordering::Relaxed),
            bytes_in: self.counters.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.counters.bytes_out.load(Ordering::Relaxed),
            rate_limited: self.counters.rate_limited.load(Ordering::Relaxed),
            blocked_destinations: self.counters.blocked_destinations.load(Ordering::Relaxed),
            enabled: self.is_enabled(),
            active_tcp,
            active_udp,
        }
    }

    fn forward_udp(&self, peer_id: &str, info: &crate::vpn::Ipv4Info, udp: &[u8]) {
        if udp.len() < 8 {
            bump(&self.counters.dropped);
            return;
        }
        let src_port = u16::from_be_bytes([udp[0], udp[1]]);
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
        if src_port == 0 || dst_port == 0 || udp_len < 8 || udp_len > udp.len() {
            bump(&self.counters.dropped);
            return;
        }
        // Verify the checksum when present (0 = none in IPv4): a
        // real stack would drop a corrupt datagram, so relaying
        // it only lets a peer inject payloads no honest client
        // could send.
        let checksum = u16::from_be_bytes([udp[6], udp[7]]);
        if checksum != 0 && transport_checksum(info.src, info.dst, 17, &udp[..udp_len]) != 0 {
            bump(&self.counters.dropped);
            return;
        }
        let payload = &udp[8..udp_len];
        // DNS: only queries may leave through the exit. Sending
        // DNS *responses* (QR=1) at a resolver is cache-poisoning
        // / amplification abuse, never a client's need.
        if dst_port == 53 && (payload.len() < 12 || payload[2] & 0x80 != 0) {
            bump(&self.counters.dropped);
            return;
        }
        if !self.inbound_allowed(udp.len() + 20) {
            return;
        }
        bump(&self.counters.udp_packets);
        let endpoints = FlowEndpoints {
            client_ip: info.src,
            client_port: src_port,
            dst_ip: info.dst,
            dst_port,
        };
        let key = FlowKey {
            peer_id: peer_id.to_string(),
            client_ip: endpoints.client_ip,
            client_port: endpoints.client_port,
            dst_ip: endpoints.dst_ip,
            dst_port: endpoints.dst_port,
        };
        let Ok(mut flow_map) = self.udp_flows.lock() else {
            bump(&self.counters.dropped);
            return;
        };
        if !self.is_enabled() {
            bump(&self.counters.dropped);
            return;
        }
        flow_map.retain(|_, flow| flow.is_alive());
        if self.try_existing_udp(&mut flow_map, &key, payload) {
            return;
        }
        if flow_map.len() >= EXIT_UDP_MAX_FLOWS
            || flow_map
                .keys()
                .filter(|candidate| candidate.peer_id == peer_id)
                .count()
                >= EXIT_MAX_FLOWS_PER_PEER
        {
            bump(&self.counters.dropped);
            return;
        }
        if !self.new_flow_allowed() {
            return;
        }
        let alive = Arc::new(AtomicBool::new(true));
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let flow = if let Some(link) = self.proxy_link() {
            self.spawn_udp_proxy_flow(link, peer_id, endpoints, payload, alive, last_activity)
        } else {
            self.spawn_udp_direct_flow(peer_id, endpoints, payload, alive, last_activity)
        };
        if let Some(flow) = flow {
            flow_map.insert(key, flow);
        }
    }

    /// Send `payload` on an existing UDP flow. Returns true when
    /// a live flow handled it; a dead flow is removed so the
    /// caller creates a fresh one.
    fn try_existing_udp(
        &self,
        flow_map: &mut BTreeMap<FlowKey, UdpFlow>,
        key: &FlowKey,
        payload: &[u8],
    ) -> bool {
        let Some(existing) = flow_map.get(key) else {
            return false;
        };
        if !existing.is_alive() {
            flow_map.remove(key);
            return false;
        }
        let sent = if let Some(socket) = &existing.direct {
            socket.send(payload).is_ok()
        } else if let Some(tx) = &existing.proxy_tx {
            tx.try_send(payload.to_vec()).is_ok()
        } else {
            false
        };
        if sent {
            if let Ok(mut last) = existing.last_activity.lock() {
                *last = Instant::now();
            }
            add(&self.counters.bytes_in, payload.len());
        } else {
            bump(&self.counters.dropped);
        }
        true
    }

    fn spawn_udp_proxy_flow(
        &self,
        link: ProxyLink,
        peer_id: &str,
        endpoints: FlowEndpoints,
        payload: &[u8],
        alive: Arc<AtomicBool>,
        last_activity: Arc<Mutex<Instant>>,
    ) -> Option<UdpFlow> {
        // Connect + TLS handshake run on the flow worker, not
        // on the packet-delivery thread: a slow upstream can
        // never stall the mesh inbound path. Early datagrams
        // queue in the bounded channel until the tunnel is up.
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(64);
        let _ = tx.try_send(payload.to_vec());
        let ctx = UdpProxyCtx {
            link,
            rx,
            alive: alive.clone(),
            sink: self.sink.clone(),
            counters: self.counters.clone(),
            limiter: self.limiter.clone(),
            peer_id: peer_id.to_string(),
            endpoints,
        };
        let spawn = std::thread::Builder::new()
            .name("aether-exit-udp-proxy".into())
            .spawn(move || udp_proxy_flow_loop(&ctx));
        if spawn.is_ok() {
            add(&self.counters.bytes_in, payload.len());
            Some(UdpFlow {
                alive,
                direct: None,
                proxy_tx: Some(tx),
                last_activity,
            })
        } else {
            bump(&self.counters.failed);
            None
        }
    }

    fn spawn_udp_direct_flow(
        &self,
        peer_id: &str,
        endpoints: FlowEndpoints,
        payload: &[u8],
        alive: Arc<AtomicBool>,
        last_activity: Arc<Mutex<Instant>>,
    ) -> Option<UdpFlow> {
        let bind = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        let target = SocketAddrV4::new(endpoints.dst_ip, endpoints.dst_port);
        let socket = UdpSocket::bind(bind).and_then(|socket| {
            socket.connect(target)?;
            socket.set_read_timeout(Some(Duration::from_millis(100)))?;
            Ok(socket)
        });
        let socket = if let Ok(socket) = socket {
            Arc::new(socket)
        } else {
            bump(&self.counters.failed);
            return None;
        };
        let ctx = UdpDirectCtx {
            socket: socket.clone(),
            alive: alive.clone(),
            last_activity: last_activity.clone(),
            sink: self.sink.clone(),
            counters: self.counters.clone(),
            limiter: self.limiter.clone(),
            peer_id: peer_id.to_string(),
            endpoints,
        };
        let spawn = std::thread::Builder::new()
            .name("aether-exit-udp".into())
            .spawn(move || udp_direct_reader_loop(&ctx));
        if spawn.is_err() {
            bump(&self.counters.failed);
            return None;
        }
        // Send only once the reader exists, so a spawn
        // failure never emits a datagram whose reply
        // nobody can receive.
        if socket.send(payload).is_ok() {
            add(&self.counters.bytes_in, payload.len());
        } else {
            bump(&self.counters.dropped);
        }
        Some(UdpFlow {
            alive,
            direct: Some(socket),
            proxy_tx: None,
            last_activity,
        })
    }

    fn forward_tcp(&self, peer_id: &str, info: &crate::vpn::Ipv4Info, segment: &[u8]) {
        if segment.len() < 20 {
            bump(&self.counters.dropped);
            return;
        }
        let data_offset = usize::from(segment[12] >> 4) * 4;
        if !(20..=segment.len()).contains(&data_offset) {
            bump(&self.counters.dropped);
            return;
        }
        let src_port = u16::from_be_bytes([segment[0], segment[1]]);
        let dst_port = u16::from_be_bytes([segment[2], segment[3]]);
        let seg_info = TcpSegmentInfo {
            seq: be_u32(&segment[4..8]),
            ack_num: be_u32(&segment[8..12]),
            flags: segment[13],
            client_window: usize::from(u16::from_be_bytes([segment[14], segment[15]])),
        };
        let payload = &segment[data_offset..];
        if src_port == 0
            || dst_port == 0
            || transport_checksum(info.src, info.dst, 6, segment) != 0
            || (seg_info.flags & TCP_SYN != 0 && seg_info.flags & TCP_FIN != 0)
        {
            bump(&self.counters.dropped);
            return;
        }
        if !self.inbound_allowed(segment.len() + 20) {
            return;
        }
        bump(&self.counters.tcp_packets);
        let endpoints = FlowEndpoints {
            client_ip: info.src,
            client_port: src_port,
            dst_ip: info.dst,
            dst_port,
        };
        let key = FlowKey {
            peer_id: peer_id.to_string(),
            client_ip: endpoints.client_ip,
            client_port: endpoints.client_port,
            dst_ip: endpoints.dst_ip,
            dst_port: endpoints.dst_port,
        };
        let Ok(mut flow_map) = self.tcp_flows.lock() else {
            bump(&self.counters.dropped);
            return;
        };
        if !self.is_enabled() {
            bump(&self.counters.dropped);
            return;
        }
        flow_map.retain(|_, flow| flow.is_alive());
        if seg_info.flags & TCP_RST != 0 {
            if let Some(existing) = flow_map.remove(&key) {
                existing.alive.store(false, Ordering::Relaxed);
                let _ = existing.tx.try_send(TcpUpCmd::Reset);
                if let Ok(mut conn) = existing.state.lock() {
                    conn.set_reset();
                }
            }
            return;
        }
        if seg_info.flags & TCP_SYN != 0 && seg_info.flags & TCP_ACK == 0 {
            self.handle_tcp_syn(peer_id, endpoints, &key, seg_info, flow_map);
        } else {
            self.handle_tcp_segment(peer_id, endpoints, &key, seg_info, payload, flow_map);
        }
    }

    fn handle_tcp_syn(
        &self,
        peer_id: &str,
        endpoints: FlowEndpoints,
        key: &FlowKey,
        seg_info: TcpSegmentInfo,
        mut flow_map: MutexGuard<'_, BTreeMap<FlowKey, TcpFlow>>,
    ) {
        if let Some(existing) = flow_map.get(key) {
            let same_connection = existing
                .state
                .lock()
                .is_ok_and(|conn| conn.client_isn == seg_info.seq);
            if existing.is_alive() && !same_connection {
                // Port reuse: a fresh SYN for a tuple whose old
                // flow is still tracked. Kill the old flow and
                // fall through to create the new one instead
                // of SYN-ACKing the old sequence space forever.
                if let Some(old) = flow_map.remove(key) {
                    old.alive.store(false, Ordering::Relaxed);
                    let _ = old.tx.try_send(TcpUpCmd::Reset);
                }
            } else if existing.is_alive() {
                // SYN retransmit: resend our SYN-ACK. Release
                // the flow-map lock before the reply sink (the
                // sink takes the mesh-loop state lock).
                let resend = existing.state.lock().ok().map(|mut conn| {
                    conn.last_activity = Instant::now();
                    if !conn.is_established() {
                        conn.peer_window = seg_info.client_window;
                    }
                    (conn.isn, conn.client_isn.wrapping_add(1))
                });
                if let Some((isn, ack)) = resend {
                    drop(flow_map);
                    send_syn_ack(
                        &*self.sink,
                        &self.counters,
                        peer_id,
                        endpoints.reply_spec(isn, ack, TCP_SYN | TCP_ACK),
                    );
                }
                return;
            } else {
                flow_map.remove(key);
            }
        }
        if flow_map.len() >= EXIT_TCP_MAX_FLOWS
            || flow_map
                .keys()
                .filter(|candidate| candidate.peer_id == peer_id)
                .count()
                >= EXIT_MAX_FLOWS_PER_PEER
        {
            bump(&self.counters.dropped);
            return;
        }
        if !self.new_flow_allowed() {
            return;
        }
        let Some((flow, isn, ack)) =
            self.spawn_tcp_flow(peer_id, endpoints, seg_info.seq, seg_info.client_window)
        else {
            return;
        };
        flow_map.insert(key.clone(), flow);
        drop(flow_map);
        // Acknowledge the handshake immediately; relay threads
        // buffer client data until the upstream connect finishes
        // and send RST if it fails.
        send_syn_ack(
            &*self.sink,
            &self.counters,
            peer_id,
            endpoints.reply_spec(isn, ack, TCP_SYN | TCP_ACK),
        );
    }

    fn spawn_tcp_flow(
        &self,
        peer_id: &str,
        endpoints: FlowEndpoints,
        client_seq: u32,
        client_window: usize,
    ) -> Option<(TcpFlow, u32, u32)> {
        let isn = next_isn();
        let conn = TcpConn::new(isn, client_seq.wrapping_add(1), client_window);
        let ack = conn.rcv_nxt;
        let state = Arc::new(Mutex::new(conn));
        let alive = Arc::new(AtomicBool::new(true));
        let (tx, rx) = mpsc::sync_channel::<TcpUpCmd>(256);
        let ctx = TcpRelayCtx {
            rx,
            shared: state.clone(),
            alive: alive.clone(),
            sink: self.sink.clone(),
            counters: self.counters.clone(),
            limiter: self.limiter.clone(),
            peer_id: peer_id.to_string(),
            endpoints,
            proxy: self.proxy_link(),
        };
        let spawn = std::thread::Builder::new()
            .name("aether-exit-tcp".into())
            .spawn(move || tcp_relay_thread(&ctx));
        if spawn.is_err() {
            bump(&self.counters.failed);
            return None;
        }
        Some((TcpFlow { tx, alive, state }, isn, ack))
    }

    fn handle_tcp_segment(
        &self,
        peer_id: &str,
        endpoints: FlowEndpoints,
        key: &FlowKey,
        seg_info: TcpSegmentInfo,
        payload: &[u8],
        mut flow_map: MutexGuard<'_, BTreeMap<FlowKey, TcpFlow>>,
    ) {
        let Some(existing) = flow_map.get(key) else {
            // No such connection (expired / never existed): RST so
            // the client fails fast and can reconnect, instead of
            // retransmitting into silence until its own timeout.
            bump(&self.counters.dropped);
            drop(flow_map);
            self.send_unknown_rst(peer_id, endpoints, seg_info, payload.len());
            return;
        };
        if !existing.is_alive() {
            flow_map.remove(key);
            bump(&self.counters.dropped);
            return;
        }
        let tx = existing.tx.clone();
        let state = existing.state.clone();
        drop(flow_map);
        let Ok(mut conn) = state.lock() else {
            return;
        };
        conn.last_activity = Instant::now();
        // Window updates arrive on pure ACKs too; without this a
        // zero/small initial window would stall downloads forever.
        conn.peer_window = seg_info.client_window;
        process_client_ack(&mut conn, seg_info);
        if !conn.is_established() {
            return;
        }
        let had_payload = !payload.is_empty();
        // Compute the fresh slice WITHOUT advancing rcv_nxt yet:
        // data must only be ACKed once it is actually queued for
        // the upstream. ACKing first and then dropping on a full
        // queue silently holes the byte stream (the client will
        // never retransmit what we acknowledged).
        let fresh = fresh_slice(payload, seg_info.seq, conn.rcv_nxt);
        let fin_end = seg_info
            .seq
            .wrapping_add(u32::try_from(payload.len()).unwrap_or(u32::MAX));
        let fresh_len = fresh.as_ref().map_or(0, Vec::len);
        let want_fin = seg_info.flags & TCP_FIN != 0
            && !conn.is_client_fin()
            && fin_end
                == conn
                    .rcv_nxt
                    .wrapping_add(u32::try_from(fresh_len).unwrap_or(u32::MAX));
        let duplicate_fin = seg_info.flags & TCP_FIN != 0
            && conn.is_client_fin()
            && fin_end.wrapping_add(1) == conn.rcv_nxt;
        let snd = conn.snd_nxt;
        let rcv_before = conn.rcv_nxt;
        drop(conn);
        let Some((queued, fin_queued)) =
            self.queue_client_data(&tx, &state, fresh, fresh_len, want_fin)
        else {
            return;
        };
        let ack = advance_rcv(&state, rcv_before, queued, fresh_len, fin_queued);
        if had_payload || want_fin || duplicate_fin {
            send_ctrl(
                &*self.sink,
                &self.counters,
                peer_id,
                endpoints.reply_spec(snd, ack, TCP_ACK),
            );
        }
    }

    fn send_unknown_rst(
        &self,
        peer_id: &str,
        endpoints: FlowEndpoints,
        seg_info: TcpSegmentInfo,
        payload_len: usize,
    ) {
        let seq_len = u32::try_from(payload_len).unwrap_or(u32::MAX)
            + u32::from(seg_info.flags & (TCP_SYN | TCP_FIN) != 0);
        if seg_info.flags & TCP_ACK != 0 {
            send_ctrl(
                &*self.sink,
                &self.counters,
                peer_id,
                endpoints.reply_spec(seg_info.ack_num, 0, TCP_RST),
            );
        } else {
            send_ctrl(
                &*self.sink,
                &self.counters,
                peer_id,
                endpoints.reply_spec(0, seg_info.seq.wrapping_add(seq_len), TCP_RST | TCP_ACK),
            );
        }
    }

    /// Queue fresh client data / FIN for the upstream relay.
    /// Returns `(data_queued, fin_queued)`, or `None` when the
    /// relay is gone (connection marked reset).
    fn queue_client_data(
        &self,
        tx: &SyncSender<TcpUpCmd>,
        state: &Mutex<TcpConn>,
        fresh: Option<Vec<u8>>,
        fresh_len: usize,
        want_fin: bool,
    ) -> Option<(bool, bool)> {
        let mut queued = true;
        if let Some(fresh) = fresh {
            match tx.try_send(TcpUpCmd::Data(fresh)) {
                Ok(()) => add(&self.counters.bytes_in, fresh_len),
                Err(TrySendError::Full(_)) => {
                    bump(&self.counters.dropped);
                    queued = false;
                }
                Err(TrySendError::Disconnected(_)) => {
                    if let Ok(mut conn) = state.lock() {
                        conn.set_reset();
                    }
                    return None;
                }
            }
        }
        let mut fin_queued = false;
        if want_fin && queued {
            match tx.try_send(TcpUpCmd::Fin) {
                Ok(()) => fin_queued = true,
                Err(TrySendError::Full(_)) => bump(&self.counters.dropped),
                Err(TrySendError::Disconnected(_)) => {
                    if let Ok(mut conn) = state.lock() {
                        conn.set_reset();
                    }
                    return None;
                }
            }
        }
        Some((queued, fin_queued))
    }
}

impl Drop for ExitForwarder {
    fn drop(&mut self) {
        self.enabled.store(false, Ordering::SeqCst);
        self.kill_flows(&|_| true);
    }
}

/// The not-yet-seen tail of a client payload segment, or
/// `None` when it is all retransmit / out of window.
fn fresh_slice(payload: &[u8], seq: u32, rcv_nxt: u32) -> Option<Vec<u8>> {
    if payload.is_empty() || !seq_le(seq, rcv_nxt) {
        return None;
    }
    let overlap = usize::try_from(rcv_nxt.wrapping_sub(seq)).unwrap_or(usize::MAX);
    (overlap < payload.len()).then(|| payload[overlap..].to_vec())
}

/// Advance the receive window for exactly what was queued.
/// Advance only, never regress: a concurrent segment for this
/// flow may already have moved `rcv_nxt` past our candidate
/// while we were queueing.
fn advance_rcv(
    state: &Mutex<TcpConn>,
    rcv_before: u32,
    queued: bool,
    fresh_len: usize,
    fin_queued: bool,
) -> u32 {
    match state.lock() {
        Ok(mut conn) => {
            let mut candidate = rcv_before;
            if queued {
                candidate = candidate.wrapping_add(u32::try_from(fresh_len).unwrap_or(u32::MAX));
            }
            if fin_queued {
                // FIN occupies the sequence number after its payload.
                candidate = candidate.wrapping_add(1);
                conn.set_client_fin();
            }
            if seq_gt(candidate, conn.rcv_nxt) {
                conn.rcv_nxt = candidate;
            }
            conn.rcv_nxt
        }
        Err(_) => rcv_before,
    }
}

/// Advance `snd_una` / the unacked queue from a client ACK and
/// mark the connection established once our SYN-ACK is acked.
fn process_client_ack(conn: &mut TcpConn, seg_info: TcpSegmentInfo) {
    if seg_info.flags & TCP_ACK != 0
        && seq_gt(seg_info.ack_num, conn.snd_una)
        && seq_le(seg_info.ack_num, conn.snd_nxt)
    {
        conn.snd_una = seg_info.ack_num;
        conn.last_retransmit = Instant::now();
        while let Some(front) = conn.unacked.front() {
            let end = front.seq.wrapping_add(front.sequence_len());
            if seq_le(end, seg_info.ack_num) {
                conn.unacked.pop_front();
            } else {
                break;
            }
        }
        if !conn.is_established() && conn.unacked.is_empty() && conn.snd_una == conn.snd_nxt {
            conn.set_established();
        }
    }
}

fn be_u32(bytes: &[u8]) -> u32 {
    let mut raw = [0u8; 4];
    if bytes.len() >= 4 {
        raw.copy_from_slice(&bytes[..4]);
    }
    u32::from_be_bytes(raw)
}

fn seq_lt(left: u32, right: u32) -> bool {
    (left.wrapping_sub(right) & 0x8000_0000) != 0
}

fn seq_gt(left: u32, right: u32) -> bool {
    seq_lt(right, left)
}

fn seq_le(left: u32, right: u32) -> bool {
    left == right || seq_lt(left, right)
}

fn next_isn() -> u32 {
    // RandomState keys are OS-random per process, so the ISN is
    // not predictable from wall-clock time alone (the previous
    // time+counter mix was). SipHash output over time+counter.
    use std::hash::{BuildHasher, Hasher};
    static NEXT_ISN: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
        });
    let counter = NEXT_ISN.fetch_add(1, Ordering::Relaxed);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(nanos);
    hasher.write_u64(counter);
    u32::try_from(hasher.finish() & u64::from(u32::MAX)).unwrap_or(0)
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn checksum_add(sum: &mut u32, data: &[u8]) {
    let mut pairs = data.chunks_exact(2);
    for pair in &mut pairs {
        *sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&odd) = pairs.remainder().first() {
        *sum += u32::from(odd) << 8;
    }
}

fn checksum_finish(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum & 0xffff).unwrap_or(0)
}

fn transport_checksum(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    checksum_add(&mut sum, &src.octets());
    checksum_add(&mut sum, &dst.octets());
    checksum_add(&mut sum, &[0, protocol]);
    let len = u16::try_from(segment.len()).unwrap_or(u16::MAX);
    checksum_add(&mut sum, &len.to_be_bytes());
    checksum_add(&mut sum, segment);
    checksum_finish(sum)
}

fn tcp_segment(spec: SegmentSpec, payload: &[u8]) -> Vec<u8> {
    tcp_segment_mss(spec, payload, None)
}

fn tcp_segment_mss(spec: SegmentSpec, payload: &[u8], mss: Option<u16>) -> Vec<u8> {
    let header_len = if mss.is_some() { 24 } else { 20 };
    let mut segment = Vec::with_capacity(header_len + payload.len());
    segment.extend_from_slice(&spec.src_port.to_be_bytes());
    segment.extend_from_slice(&spec.dst_port.to_be_bytes());
    segment.extend_from_slice(&spec.seq.to_be_bytes());
    segment.extend_from_slice(&spec.ack.to_be_bytes());
    segment.push(if mss.is_some() { 0x60 } else { 0x50 });
    segment.push(spec.flags);
    segment.extend_from_slice(&TCP_WINDOW.to_be_bytes());
    segment.extend_from_slice(&[0, 0]);
    segment.extend_from_slice(&[0, 0]);
    if let Some(mss) = mss {
        // Without an MSS option the client must assume 536-byte
        // segments (RFC 9293), needlessly halving upload
        // segment size on the mesh hop.
        segment.extend_from_slice(&[2, 4]);
        segment.extend_from_slice(&mss.to_be_bytes());
    }
    segment.extend_from_slice(payload);
    let checksum = transport_checksum(spec.src_ip, spec.dst_ip, 6, &segment);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    segment
}

fn send_ctrl(sink: &dyn ExitReplySink, counters: &ExitCounters, peer_id: &str, spec: SegmentSpec) {
    let segment = tcp_segment(spec, &[]);
    sink.send_reply(
        peer_id,
        build_ipv4_packet(spec.src_ip, spec.dst_ip, 6, &segment),
    );
    bump(&counters.tcp_replies);
}

/// SYN-ACK carrying our MSS, so the client may send full
/// mesh-MTU segments instead of the 536-byte default.
fn send_syn_ack(
    sink: &dyn ExitReplySink,
    counters: &ExitCounters,
    peer_id: &str,
    spec: SegmentSpec,
) {
    let segment = tcp_segment_mss(spec, &[], Some(TCP_MSS));
    sink.send_reply(
        peer_id,
        build_ipv4_packet(spec.src_ip, spec.dst_ip, 6, &segment),
    );
    bump(&counters.tcp_replies);
}

fn build_udp_ipv4(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    debug_assert!(payload.len() <= MAX_UDP_PAYLOAD);
    let total_len = u16::try_from(8 + payload.len()).unwrap_or(u16::MAX);
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&total_len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut checksum = transport_checksum(src_ip, dst_ip, 17, &udp);
    if checksum == 0 {
        checksum = 0xffff;
    }
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    build_ipv4_packet(src_ip, dst_ip, 17, &udp)
}

/// Owned state for one direct UDP flow's reader thread.
struct UdpDirectCtx {
    socket: Arc<UdpSocket>,
    alive: Arc<AtomicBool>,
    last_activity: Arc<Mutex<Instant>>,
    sink: Arc<dyn ExitReplySink>,
    counters: Arc<ExitCounters>,
    limiter: SharedLimiter,
    peer_id: String,
    endpoints: FlowEndpoints,
}

fn udp_direct_reader_loop(ctx: &UdpDirectCtx) {
    // One byte past the max so an oversized datagram is detected
    // and dropped whole, never silently truncated into a corrupt
    // reply (a truncated DNS answer without the TC bit is worse
    // than a drop the resolver can retry over TCP).
    let mut buf = vec![0u8; MAX_UDP_PAYLOAD + 1];
    while ctx.alive.load(Ordering::Relaxed) {
        match ctx.socket.recv(&mut buf) {
            Ok(read) => {
                if let Ok(mut last) = ctx.last_activity.lock() {
                    *last = Instant::now();
                }
                if read > MAX_UDP_PAYLOAD {
                    bump(&ctx.counters.dropped);
                    continue;
                }
                if !ctx.alive.load(Ordering::Relaxed) {
                    break;
                }
                if !outbound_allowed(&ctx.limiter, &ctx.counters, read) {
                    continue;
                }
                let reply = build_udp_ipv4(
                    ctx.endpoints.dst_ip,
                    ctx.endpoints.dst_port,
                    ctx.endpoints.client_ip,
                    ctx.endpoints.client_port,
                    &buf[..read],
                );
                ctx.sink.send_reply(&ctx.peer_id, reply);
                bump(&ctx.counters.udp_replies);
                add(&ctx.counters.bytes_out, read);
            }
            Err(error) if is_timeout(&error) => {
                let idle = !ctx
                    .last_activity
                    .lock()
                    .is_ok_and(|last| last.elapsed() < EXIT_UDP_IDLE_TIMEOUT);
                if idle {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            // e.g. ICMP port-unreachable on a connected socket:
            // recv would return this immediately forever, so the
            // old loop busy-spun a CPU until idle expiry. Kill the
            // flow; the next client datagram recreates it.
            Err(_) => break,
        }
    }
    ctx.alive.store(false, Ordering::Relaxed);
}

/// Owned state for one proxied UDP flow's worker thread.
struct UdpProxyCtx {
    link: ProxyLink,
    rx: Receiver<Vec<u8>>,
    alive: Arc<AtomicBool>,
    sink: Arc<dyn ExitReplySink>,
    counters: Arc<ExitCounters>,
    limiter: SharedLimiter,
    peer_id: String,
    endpoints: FlowEndpoints,
}

fn udp_proxy_flow_loop(ctx: &UdpProxyCtx) {
    let Ok(mut stream) = ProxyStream::connect_udp(
        &ctx.link,
        &Address::V4(ctx.endpoints.dst_ip),
        ctx.endpoints.dst_port,
        None,
        EXIT_CONNECT_TIMEOUT,
    ) else {
        bump(&ctx.counters.failed);
        ctx.alive.store(false, Ordering::Relaxed);
        return;
    };
    stream.set_read_timeout(Some(RELAY_POLL));
    let mut last = Instant::now();
    while ctx.alive.load(Ordering::Relaxed) {
        if !drain_udp_proxy_queue(ctx, &mut stream, &mut last) {
            return;
        }
        match stream.recv_udp() {
            Ok(payload) => {
                last = Instant::now();
                if payload.len() > MAX_UDP_PAYLOAD {
                    bump(&ctx.counters.dropped);
                    continue;
                }
                if !ctx.alive.load(Ordering::Relaxed) {
                    break;
                }
                if !outbound_allowed(&ctx.limiter, &ctx.counters, payload.len()) {
                    continue;
                }
                let reply = build_udp_ipv4(
                    ctx.endpoints.dst_ip,
                    ctx.endpoints.dst_port,
                    ctx.endpoints.client_ip,
                    ctx.endpoints.client_port,
                    &payload,
                );
                ctx.sink.send_reply(&ctx.peer_id, reply);
                bump(&ctx.counters.udp_replies);
                add(&ctx.counters.bytes_out, payload.len());
            }
            Err(error) if is_timeout(&error) => {
                if last.elapsed() >= EXIT_UDP_IDLE_TIMEOUT {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    ctx.alive.store(false, Ordering::Relaxed);
}

/// Forward every queued client datagram upstream. Returns false
/// when the flow is dead (send failure or channel closed).
fn drain_udp_proxy_queue(ctx: &UdpProxyCtx, stream: &mut ProxyStream, last: &mut Instant) -> bool {
    loop {
        match ctx.rx.try_recv() {
            Ok(payload) => {
                if stream.send_udp(&payload).is_err() {
                    bump(&ctx.counters.failed);
                    ctx.alive.store(false, Ordering::Relaxed);
                    return false;
                }
                *last = Instant::now();
            }
            Err(TryRecvError::Empty) => return true,
            Err(TryRecvError::Disconnected) => {
                ctx.alive.store(false, Ordering::Relaxed);
                return false;
            }
        }
    }
}

enum Upstream {
    Plain(TcpStream),
    Proxy(Box<ProxyStream>),
}

impl Upstream {
    fn as_write(&mut self) -> &mut (dyn Write + '_) {
        match self {
            Self::Plain(stream) => stream,
            Self::Proxy(stream) => &mut **stream,
        }
    }

    fn as_read(&mut self) -> &mut (dyn Read + '_) {
        match self {
            Self::Plain(stream) => stream,
            Self::Proxy(stream) => &mut **stream,
        }
    }

    fn write_some(&mut self, data: &[u8]) -> io::Result<usize> {
        self.as_write().write(data)
    }

    fn flush_some(&mut self) -> io::Result<()> {
        self.as_write().flush()
    }

    fn read_data(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.as_read().read(buf)
    }

    fn shutdown_write(&mut self) {
        match self {
            Self::Plain(stream) => {
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Write);
            }
            Self::Proxy(stream) => stream.shutdown_write(),
        }
    }
}

fn connect_upstream(
    proxy: Option<&ProxyLink>,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> Result<Upstream, String> {
    if let Some(link) = proxy {
        let mut stream = ProxyStream::connect_tcp(
            link,
            &Address::V4(dst_ip),
            dst_port,
            None,
            EXIT_CONNECT_TIMEOUT,
        )
        .map_err(|error| error.to_string())?;
        stream.set_read_timeout(Some(RELAY_POLL));
        // Short write timeout + retrying writer (below): a
        // blocking write_all under the shared upstream mutex
        // starved the reader thread for the whole connect
        // timeout, then RST the flow -- a slow-reading server
        // deadlocked downloads that were ready to flow.
        stream.set_write_timeout(Some(RELAY_POLL));
        Ok(Upstream::Proxy(Box::new(stream)))
    } else {
        let addr = std::net::SocketAddr::from((dst_ip, dst_port));
        let stream =
            TcpStream::connect_timeout(&addr, EXIT_CONNECT_TIMEOUT).map_err(|e| e.to_string())?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(RELAY_POLL));
        let _ = stream.set_write_timeout(Some(RELAY_POLL));
        Ok(Upstream::Plain(stream))
    }
}

/// Whether a relay write/flush retry may continue: flow alive,
/// not reset, and the stall budget not exhausted.
fn relay_retry_allowed(
    alive: &AtomicBool,
    shared: &Mutex<TcpConn>,
    last_progress: Instant,
) -> bool {
    alive.load(Ordering::Relaxed)
        && shared.lock().is_ok_and(|conn| !conn.is_reset())
        && last_progress.elapsed() <= EXIT_IDLE_TIMEOUT
}

/// Write all of `data` upstream in bounded slices, releasing
/// the shared upstream mutex between slices so the reader
/// thread keeps downloading while an upload stalls. A stall
/// with no progress for `EXIT_IDLE_TIMEOUT`, a reset, or a
/// killed flow aborts (caller sends RST).
fn write_upstream_all(
    upstream: &Mutex<Upstream>,
    data: &[u8],
    alive: &AtomicBool,
    shared: &Mutex<TcpConn>,
) -> bool {
    let mut offset = 0usize;
    let mut last_progress = Instant::now();
    while offset < data.len() {
        if !relay_retry_allowed(alive, shared, last_progress) {
            return false;
        }
        let result = match upstream.lock() {
            Ok(mut guard) => guard.write_some(&data[offset..]),
            Err(_) => return false,
        };
        match result {
            Ok(0) => return false,
            Ok(written) => {
                offset += written;
                last_progress = Instant::now();
            }
            Err(error) if is_timeout(&error) || error.kind() == io::ErrorKind::Interrupted => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return false,
        }
    }
    flush_upstream(upstream, alive, shared)
}

/// Flush (TLS records for the proxy leg) with the same
/// bounded-retry shape; a timed-out flush resumes where the
/// buffered remainder left off.
fn flush_upstream(upstream: &Mutex<Upstream>, alive: &AtomicBool, shared: &Mutex<TcpConn>) -> bool {
    let flush_start = Instant::now();
    loop {
        if !relay_retry_allowed(alive, shared, flush_start) {
            return false;
        }
        let result = match upstream.lock() {
            Ok(mut guard) => guard.flush_some(),
            Err(_) => return false,
        };
        match result {
            Ok(()) => return true,
            Err(error) if is_timeout(&error) || error.kind() == io::ErrorKind::Interrupted => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return false,
        }
    }
}

/// Owned state for one TCP flow's relay (writer) thread.
struct TcpRelayCtx {
    rx: Receiver<TcpUpCmd>,
    shared: Arc<Mutex<TcpConn>>,
    alive: Arc<AtomicBool>,
    sink: Arc<dyn ExitReplySink>,
    counters: Arc<ExitCounters>,
    limiter: SharedLimiter,
    peer_id: String,
    endpoints: FlowEndpoints,
    proxy: Option<ProxyLink>,
}

/// Owned state for one TCP flow's reader thread.
struct TcpReaderCtx {
    upstream: Arc<Mutex<Upstream>>,
    shared: Arc<Mutex<TcpConn>>,
    alive: Arc<AtomicBool>,
    reader_done: Arc<AtomicBool>,
    sink: Arc<dyn ExitReplySink>,
    counters: Arc<ExitCounters>,
    limiter: SharedLimiter,
    peer_id: String,
    endpoints: FlowEndpoints,
}

/// Send an RST for this flow at the current sequence state.
fn send_flow_rst(
    sink: &dyn ExitReplySink,
    counters: &ExitCounters,
    peer_id: &str,
    endpoints: FlowEndpoints,
    shared: &Mutex<TcpConn>,
) {
    let (seq, ack) = shared
        .lock()
        .map_or((0, 0), |conn| (conn.snd_nxt, conn.rcv_nxt));
    send_ctrl(
        sink,
        counters,
        peer_id,
        endpoints.reply_spec(seq, ack, TCP_RST | TCP_ACK),
    );
}

fn tcp_relay_thread(ctx: &TcpRelayCtx) {
    let upstream = if let Ok(upstream) = connect_upstream(
        ctx.proxy.as_ref(),
        ctx.endpoints.dst_ip,
        ctx.endpoints.dst_port,
    ) {
        bump(&ctx.counters.tcp_connections);
        upstream
    } else {
        bump(&ctx.counters.failed);
        send_flow_rst(
            &*ctx.sink,
            &ctx.counters,
            &ctx.peer_id,
            ctx.endpoints,
            &ctx.shared,
        );
        if let Ok(mut conn) = ctx.shared.lock() {
            conn.set_reset();
        }
        ctx.alive.store(false, Ordering::Relaxed);
        return;
    };
    let upstream = Arc::new(Mutex::new(upstream));
    let reader_done = Arc::new(AtomicBool::new(false));
    let reader_ctx = TcpReaderCtx {
        upstream: upstream.clone(),
        shared: ctx.shared.clone(),
        alive: ctx.alive.clone(),
        reader_done: reader_done.clone(),
        sink: ctx.sink.clone(),
        counters: ctx.counters.clone(),
        limiter: ctx.limiter.clone(),
        peer_id: ctx.peer_id.clone(),
        endpoints: ctx.endpoints,
    };
    let reader_handle = std::thread::Builder::new()
        .name("aether-exit-tcp-rx".into())
        .spawn(move || tcp_reader_loop(&reader_ctx));
    if reader_handle.is_err() {
        // No reader = server data can never return; fail the
        // connection loudly instead of relaying one-way forever.
        bump(&ctx.counters.failed);
        send_flow_rst(
            &*ctx.sink,
            &ctx.counters,
            &ctx.peer_id,
            ctx.endpoints,
            &ctx.shared,
        );
        ctx.alive.store(false, Ordering::Relaxed);
        return;
    }
    relay_command_loop(ctx, &upstream, &reader_done);
    ctx.alive.store(false, Ordering::Relaxed);
    if let Ok(mut conn) = ctx.shared.lock() {
        conn.set_reset();
    }
    drop(upstream);
    if let Ok(handle) = reader_handle {
        let _ = handle.join();
    }
}

fn relay_command_loop(
    ctx: &TcpRelayCtx,
    upstream: &Arc<Mutex<Upstream>>,
    reader_done: &AtomicBool,
) {
    let mut upstream_fin = false;
    loop {
        if !ctx.alive.load(Ordering::Relaxed) {
            break;
        }
        match ctx.rx.recv_timeout(RELAY_POLL) {
            Ok(cmd) => {
                if !handle_relay_command(ctx, upstream, cmd, &mut upstream_fin) {
                    break;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if relay_expired(ctx, reader_done, upstream_fin) {
            break;
        }
    }
}

/// Apply one client command. Returns false when the relay loop
/// must stop (reset or upstream write failure).
fn handle_relay_command(
    ctx: &TcpRelayCtx,
    upstream: &Mutex<Upstream>,
    cmd: TcpUpCmd,
    upstream_fin: &mut bool,
) -> bool {
    match cmd {
        TcpUpCmd::Data(data) => {
            if *upstream_fin || !ctx.alive.load(Ordering::Relaxed) {
                return true;
            }
            if !write_upstream_all(upstream, &data, &ctx.alive, &ctx.shared) {
                send_flow_rst(
                    &*ctx.sink,
                    &ctx.counters,
                    &ctx.peer_id,
                    ctx.endpoints,
                    &ctx.shared,
                );
                if let Ok(mut conn) = ctx.shared.lock() {
                    conn.set_reset();
                }
                ctx.alive.store(false, Ordering::Relaxed);
                return false;
            }
            if let Ok(mut conn) = ctx.shared.lock() {
                conn.last_activity = Instant::now();
            }
            true
        }
        TcpUpCmd::Fin => {
            if !*upstream_fin {
                *upstream_fin = true;
                if let Ok(mut guard) = upstream.lock() {
                    guard.shutdown_write();
                }
            }
            true
        }
        TcpUpCmd::Reset => {
            ctx.alive.store(false, Ordering::Relaxed);
            false
        }
    }
}

/// Whether the relay must stop: reset, idle expiry (with an RST
/// so the client socket does not look open until its next send),
/// or both directions finished.
fn relay_expired(ctx: &TcpRelayCtx, reader_done: &AtomicBool, upstream_fin: bool) -> bool {
    let (expired, idle_rst) = match ctx.shared.lock() {
        Ok(conn) => {
            let idle = conn.last_activity.elapsed() > EXIT_IDLE_TIMEOUT;
            (
                conn.is_reset()
                    || idle
                    || (conn.is_fin_sent() && reader_done.load(Ordering::Relaxed) && upstream_fin),
                (idle && !conn.is_reset() && ctx.alive.load(Ordering::Relaxed))
                    .then_some((conn.snd_nxt, conn.rcv_nxt)),
            )
        }
        Err(_) => (true, None),
    };
    if let Some((seq, ack)) = idle_rst {
        send_ctrl(
            &*ctx.sink,
            &ctx.counters,
            &ctx.peer_id,
            ctx.endpoints.reply_spec(seq, ack, TCP_RST | TCP_ACK),
        );
    }
    expired || (upstream_fin && reader_done.load(Ordering::Relaxed))
}

/// Resend the oldest unacked segments when the retransmit timer
/// is due. Returns false when the connection state is poisoned.
fn retransmit_unacked(ctx: &TcpReaderCtx) -> bool {
    let Ok(mut conn) = ctx.shared.lock() else {
        return false;
    };
    let now = Instant::now();
    if conn.unacked.is_empty() || now.duration_since(conn.last_retransmit) < TCP_RETRANSMIT_AFTER {
        return true;
    }
    let mut pending_segments = Vec::with_capacity(4);
    pending_segments.extend(conn.unacked.iter().take(4).cloned());
    let ack = conn.rcv_nxt;
    conn.last_retransmit = now;
    drop(conn);
    for pending in pending_segments {
        if !pending.payload.is_empty()
            && !outbound_allowed(&ctx.limiter, &ctx.counters, pending.payload.len())
        {
            continue;
        }
        let mss = (pending.flags & TCP_SYN != 0).then_some(TCP_MSS);
        let segment = tcp_segment_mss(
            ctx.endpoints.reply_spec(pending.seq, ack, pending.flags),
            &pending.payload,
            mss,
        );
        ctx.sink.send_reply(
            &ctx.peer_id,
            build_ipv4_packet(ctx.endpoints.dst_ip, ctx.endpoints.client_ip, 6, &segment),
        );
        bump(&ctx.counters.tcp_replies);
        add(&ctx.counters.bytes_out, pending.payload.len());
    }
    true
}

/// Bytes the reader may pull from upstream right now, bounded by
/// the client's advertised window minus unacked payload.
/// `None` when the connection is reset or poisoned.
fn reader_window(ctx: &TcpReaderCtx) -> Option<usize> {
    // Backpressure: never read more from upstream than the
    // advertised client window can hold unacked. The old
    // loop read unboundedly, sent far past the window (the
    // client drops those segments), and silently discarded
    // the oldest unacked segments past 1024, holing the
    // stream. Pausing the read lets TCP flow control on the
    // upstream leg do the buffering instead.
    match ctx.shared.lock() {
        Ok(conn) => {
            if conn.is_reset() {
                return None;
            }
            let unacked_bytes: usize = conn
                .unacked
                .iter()
                .map(|pending| pending.payload.len())
                .sum();
            Some(
                conn.peer_window
                    .saturating_sub(unacked_bytes)
                    .min(TCP_SEGMENT_PAYLOAD),
            )
        }
        Err(_) => None,
    }
}

/// Queue one upstream chunk as a client segment and send it
/// (rate-limit drop is just packet loss: the segment stays
/// unacked and retransmit retries it). Returns false when the
/// reader must stop.
fn send_reader_data(ctx: &TcpReaderCtx, chunk: &[u8]) -> bool {
    let Ok(mut conn) = ctx.shared.lock() else {
        return false;
    };
    conn.last_activity = Instant::now();
    if conn.is_fin_sent() || conn.is_reset() {
        return false;
    }
    let payload = chunk.to_vec();
    let seq = conn.snd_nxt;
    let flags = TCP_PSH | TCP_ACK;
    let segment = tcp_segment(ctx.endpoints.reply_spec(seq, conn.rcv_nxt, flags), &payload);
    conn.snd_nxt = conn
        .snd_nxt
        .wrapping_add(u32::try_from(chunk.len()).unwrap_or(u32::MAX));
    conn.unacked.push_back(SentSeg {
        seq,
        flags,
        payload,
    });
    conn.last_retransmit = Instant::now();
    drop(conn);
    if !ctx.alive.load(Ordering::Relaxed) {
        return false;
    }
    if outbound_allowed(&ctx.limiter, &ctx.counters, chunk.len()) {
        ctx.sink.send_reply(
            &ctx.peer_id,
            build_ipv4_packet(ctx.endpoints.dst_ip, ctx.endpoints.client_ip, 6, &segment),
        );
        bump(&ctx.counters.tcp_replies);
        add(&ctx.counters.bytes_out, chunk.len());
    }
    true
}

/// Send our FIN once upstream reaches EOF (unless already sent
/// or the flow was killed).
fn send_reader_fin(ctx: &TcpReaderCtx) {
    let segment = {
        let Ok(mut conn) = ctx.shared.lock() else {
            return;
        };
        if conn.is_fin_sent() || conn.is_reset() {
            return;
        }
        let seq = conn.snd_nxt;
        let segment = tcp_segment(
            ctx.endpoints
                .reply_spec(seq, conn.rcv_nxt, TCP_FIN | TCP_ACK),
            &[],
        );
        conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
        conn.set_fin_sent();
        conn.unacked.push_back(SentSeg {
            seq,
            flags: TCP_FIN | TCP_ACK,
            payload: Vec::new(),
        });
        segment
    };
    ctx.sink.send_reply(
        &ctx.peer_id,
        build_ipv4_packet(ctx.endpoints.dst_ip, ctx.endpoints.client_ip, 6, &segment),
    );
    bump(&ctx.counters.tcp_replies);
}

fn tcp_reader_loop(ctx: &TcpReaderCtx) {
    let mut buf = vec![0u8; TCP_SEGMENT_PAYLOAD];
    let mut eof = false;
    while ctx.alive.load(Ordering::Relaxed) {
        let Some(allowed) = reader_window(ctx) else {
            break;
        };
        if allowed == 0 {
            if !retransmit_unacked(ctx) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        let read_result = match ctx.upstream.lock() {
            Ok(mut guard) => guard.read_data(&mut buf[..allowed]),
            Err(_) => break,
        };
        match read_result {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(read) => {
                if !send_reader_data(ctx, &buf[..read]) {
                    break;
                }
            }
            Err(error) if is_timeout(&error) => {
                let idle = match ctx.shared.lock() {
                    Ok(conn) => conn.last_activity.elapsed() > EXIT_IDLE_TIMEOUT,
                    Err(_) => break,
                };
                if idle || !retransmit_unacked(ctx) {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                if error.kind() == io::ErrorKind::UnexpectedEof {
                    eof = true;
                    break;
                }
                send_flow_rst(
                    &*ctx.sink,
                    &ctx.counters,
                    &ctx.peer_id,
                    ctx.endpoints,
                    &ctx.shared,
                );
                if let Ok(mut conn) = ctx.shared.lock() {
                    conn.set_reset();
                }
                ctx.alive.store(false, Ordering::Relaxed);
                ctx.reader_done.store(true, Ordering::Relaxed);
                return;
            }
        }
    }
    if eof && ctx.alive.load(Ordering::Relaxed) {
        send_reader_fin(ctx);
    }
    ctx.reader_done.store(true, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CaptureSink {
        packets: Mutex<Vec<(String, Vec<u8>)>>,
    }

    impl Default for CaptureSink {
        fn default() -> Self {
            Self::new()
        }
    }

    impl CaptureSink {
        fn new() -> Self {
            Self {
                packets: Mutex::new(Vec::new()),
            }
        }

        fn shared() -> Arc<Self> {
            Arc::new(Self::new())
        }

        fn take(&self) -> Vec<(String, Vec<u8>)> {
            std::mem::take(&mut *self.packets.lock().unwrap())
        }
    }

    impl ExitReplySink for CaptureSink {
        fn send_reply(&self, peer_id: &str, packet: Vec<u8>) {
            self.packets
                .lock()
                .unwrap()
                .push((peer_id.to_string(), packet));
        }
    }

    fn udp_ipv4(
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut udp = Vec::new();
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        udp.extend_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);
        build_ipv4_packet(src, dst, 17, &udp)
    }

    fn tcp_ipv4(
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let segment = tcp_segment(
            SegmentSpec {
                src_ip: src,
                src_port,
                dst_ip: dst,
                dst_port,
                seq,
                ack,
                flags,
            },
            payload,
        );
        build_ipv4_packet(src, dst, 6, &segment)
    }

    #[test]
    fn udp_reply_packets_have_valid_checksums() {
        let packet = build_udp_ipv4(
            Ipv4Addr::new(8, 8, 8, 8),
            53,
            Ipv4Addr::new(100, 64, 1, 2),
            40_000,
            b"answer",
        );
        let info = parse_ipv4(&packet).unwrap();
        assert_eq!(info.protocol, 17);
        assert_eq!(info.src, Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(info.dst, Ipv4Addr::new(100, 64, 1, 2));
        let udp = &packet[20..];
        assert_eq!(&udp[8..], b"answer");
        // Verify the UDP checksum over pseudo-header + payload.
        let mut check = udp.to_vec();
        check[6] = 0;
        check[7] = 0;
        assert_eq!(
            transport_checksum(info.src, info.dst, 17, &check),
            u16::from_be_bytes([udp[6], udp[7]])
        );
    }

    #[test]
    fn udp_forwarder_relays_to_local_echo_and_back() {
        let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, peer) = echo.recv_from(&mut buf).unwrap();
            echo.send_to(&buf[..n], peer).unwrap();
        });
        let sink = CaptureSink::shared();
        let forwarder = ExitForwarder::new(None, sink.clone());
        forwarder.allow_non_global_for_test();
        let client = Ipv4Addr::new(100, 64, 1, 2);
        let packet = udp_ipv4(
            client,
            40_000,
            Ipv4Addr::LOCALHOST,
            echo_addr.port(),
            b"hello udp",
        );
        forwarder.forward("bob", &packet);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut captured = Vec::new();
        while Instant::now() < deadline {
            captured.extend(sink.take());
            if !captured.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        echo_thread.join().unwrap();
        assert_eq!(captured.len(), 1);
        let (peer, reply) = &captured[0];
        assert_eq!(peer, "bob");
        let info = parse_ipv4(reply).unwrap();
        assert_eq!(info.protocol, 17);
        assert_eq!(info.src, Ipv4Addr::LOCALHOST);
        assert_eq!(info.dst, client);
        let udp = &reply[20..];
        assert_eq!(&udp[0..2], &echo_addr.port().to_be_bytes());
        assert_eq!(&udp[2..4], &40_000_u16.to_be_bytes());
        assert_eq!(&udp[8..], b"hello udp");
        let stats = forwarder.stats();
        assert!(stats.udp_replies >= 1);
        assert_eq!(stats.bytes_in, 9);
        assert_eq!(stats.bytes_out, 9);
    }

    /// Poll the sink until a SYN-ACK segment arrives.
    fn wait_for_syn_ack(sink: &CaptureSink) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            for (_, captured_packet) in sink.take() {
                let info = parse_ipv4(&captured_packet).unwrap();
                if info.protocol == 6 {
                    let seg = &captured_packet[20..];
                    if seg[13] & (TCP_SYN | TCP_ACK) == (TCP_SYN | TCP_ACK) {
                        return captured_packet;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("SYN-ACK never arrived");
    }

    /// Poll the sink until the echoed payload bytes arrive.
    fn wait_for_echo(sink: &CaptureSink, expected: &[u8]) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut echoed = Vec::new();
        while Instant::now() < deadline {
            for (_, packet) in sink.take() {
                let info = parse_ipv4(&packet).unwrap();
                if info.protocol != 6 {
                    continue;
                }
                let seg = &packet[20..];
                if seg.len() > 20 && seg[13] & TCP_PSH != 0 {
                    echoed.extend_from_slice(&seg[20..]);
                }
            }
            if echoed == expected {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        echoed
    }

    #[test]
    fn tcp_forwarder_handshakes_and_relays_local_echo() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let read = stream.read(&mut buf).unwrap();
            stream.write_all(&buf[..read]).unwrap();
            stream.flush().unwrap();
            std::thread::sleep(Duration::from_millis(100));
        });
        let sink = CaptureSink::shared();
        let forwarder = ExitForwarder::new(None, sink.clone());
        forwarder.allow_non_global_for_test();
        let client = Ipv4Addr::new(100, 64, 1, 2);
        let client_port = 45_000_u16;
        let server_ip = Ipv4Addr::LOCALHOST;
        let server_port = server_addr.port();
        forwarder.forward(
            "bob",
            &tcp_ipv4(
                client,
                client_port,
                server_ip,
                server_port,
                1000,
                0,
                TCP_SYN,
                &[],
            ),
        );
        let syn_ack = wait_for_syn_ack(&sink);
        let seg = &syn_ack[20..];
        let server_seq = be_u32(&seg[4..8]);
        assert_eq!(be_u32(&seg[8..12]), 1001);
        forwarder.forward(
            "bob",
            &tcp_ipv4(
                client,
                client_port,
                server_ip,
                server_port,
                1001,
                server_seq.wrapping_add(1),
                TCP_ACK,
                &[],
            ),
        );
        forwarder.forward(
            "bob",
            &tcp_ipv4(
                client,
                client_port,
                server_ip,
                server_port,
                1001,
                server_seq.wrapping_add(1),
                TCP_PSH | TCP_ACK,
                b"ping tcp",
            ),
        );
        let echoed = wait_for_echo(&sink, b"ping tcp");
        assert_eq!(echoed, b"ping tcp");
        let _ = server.join();
        let stats = forwarder.stats();
        assert!(stats.tcp_connections >= 1);
        assert!(stats.tcp_replies >= 2);
        assert_eq!(stats.bytes_in, 8);
        assert!(stats.bytes_out >= 8);
    }
    #[test]
    fn non_global_destinations_and_non_mesh_sources_are_blocked() {
        let sink = CaptureSink::shared();
        let forwarder = ExitForwarder::new(None, sink.clone());
        let client = Ipv4Addr::new(100, 64, 1, 2);
        for dst in [
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::UNSPECIFIED,
        ] {
            forwarder.forward("bob", &udp_ipv4(client, 40_000, dst, 53, b"x"));
            forwarder.forward(
                "bob",
                &tcp_ipv4(client, 40_001, dst, 443, 1, 0, TCP_SYN, &[]),
            );
        }
        // Non-mesh source to a global destination is also refused:
        // replies must only ever go back into the mesh range.
        forwarder.forward(
            "bob",
            &udp_ipv4(
                Ipv4Addr::new(192, 168, 1, 50),
                40_000,
                Ipv4Addr::new(8, 8, 8, 8),
                53,
                b"x",
            ),
        );
        let stats = forwarder.stats();
        assert_eq!(stats.blocked_destinations, 15);
        assert_eq!(stats.dropped, 4);
        assert_eq!(stats.active_udp, 0);
        assert_eq!(stats.active_tcp, 0);
        assert_eq!(sink.take(), Vec::<(String, Vec<u8>)>::new());
        assert!(is_global_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(is_global_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn disabled_forwarder_drops_and_kills_live_flows() {
        let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let sink = CaptureSink::shared();
        let forwarder = ExitForwarder::new(None, sink.clone());
        forwarder.allow_non_global_for_test();
        let client = Ipv4Addr::new(100, 64, 1, 2);
        let packet = udp_ipv4(client, 40_000, Ipv4Addr::LOCALHOST, echo_addr.port(), b"hi");
        forwarder.forward("bob", &packet);
        assert_eq!(forwarder.stats().active_udp, 1);
        forwarder.set_enabled(false);
        assert!(!forwarder.stats().enabled);
        assert_eq!(forwarder.stats().active_udp, 0);
        forwarder.forward("bob", &packet);
        assert_eq!(forwarder.stats().active_udp, 0);
        // Revoke is per-peer: another peer's flow survives.
        forwarder.set_enabled(true);
        forwarder.forward("bob", &packet);
        assert_eq!(forwarder.stats().active_udp, 1);
        forwarder.revoke_peer("alice");
        assert_eq!(forwarder.stats().active_udp, 1);
        forwarder.revoke_peer("bob");
        assert_eq!(forwarder.stats().active_udp, 0);
    }

    #[test]
    fn bad_checksums_zero_ports_and_dns_responses_are_dropped() {
        let sink = CaptureSink::shared();
        let forwarder = ExitForwarder::new(None, sink.clone());
        forwarder.allow_non_global_for_test();
        let client = Ipv4Addr::new(100, 64, 1, 2);
        // TCP SYN with a corrupted checksum.
        let mut syn = tcp_ipv4(
            client,
            45_000,
            Ipv4Addr::LOCALHOST,
            443,
            1000,
            0,
            TCP_SYN,
            &[],
        );
        syn[20 + 16] ^= 0xff;
        // Fix the IPv4 header checksum is unnecessary (payload
        // change does not affect it); TCP checksum now invalid.
        forwarder.forward("bob", &syn);
        // UDP with a nonzero wrong checksum.
        let mut udp = Vec::new();
        udp.extend_from_slice(&40_000_u16.to_be_bytes());
        udp.extend_from_slice(&53_u16.to_be_bytes());
        udp.extend_from_slice(&9_u16.to_be_bytes());
        udp.extend_from_slice(&[0x12, 0x34]);
        udp.push(b'x');
        forwarder.forward(
            "bob",
            &build_ipv4_packet(client, Ipv4Addr::LOCALHOST, 17, &udp),
        );
        // Zero destination port.
        forwarder.forward(
            "bob",
            &udp_ipv4(client, 40_000, Ipv4Addr::LOCALHOST, 0, b"x"),
        );
        let stats = forwarder.stats();
        assert_eq!(stats.active_tcp, 0);
        assert_eq!(stats.active_udp, 0);
        assert!(stats.dropped >= 3);
        assert_eq!(sink.take(), Vec::<(String, Vec<u8>)>::new());

        // DNS response (QR=1) toward a global resolver: dropped
        // before any socket is created.
        let dns_sink = CaptureSink::shared();
        let dns_forwarder = ExitForwarder::new(None, dns_sink.clone());
        let mut dns = vec![0u8; 12];
        dns[2] = 0x80;
        dns_forwarder.forward(
            "bob",
            &udp_ipv4(client, 40_000, Ipv4Addr::new(8, 8, 8, 8), 53, &dns),
        );
        assert_eq!(dns_forwarder.stats().active_udp, 0);
        assert!(dns_forwarder.stats().dropped >= 1);
    }

    #[test]
    fn unknown_tcp_flow_gets_rst() {
        let sink = CaptureSink::shared();
        let forwarder = ExitForwarder::new(None, sink.clone());
        forwarder.allow_non_global_for_test();
        let client = Ipv4Addr::new(100, 64, 1, 2);
        forwarder.forward(
            "bob",
            &tcp_ipv4(
                client,
                45_000,
                Ipv4Addr::LOCALHOST,
                443,
                5000,
                9000,
                TCP_PSH | TCP_ACK,
                b"data",
            ),
        );
        let replies = sink.take();
        assert_eq!(replies.len(), 1);
        let seg = &replies[0].1[20..];
        assert_ne!(seg[13] & TCP_RST, 0);
        assert_eq!(be_u32(&seg[4..8]), 9000);
    }

    #[test]
    fn inbound_limiter_charges_both_buckets_or_neither() {
        let mut limiter = RateLimiter::new();
        // Freeze refill so the test cannot flake on a
        // scheduler pause between the two calls.
        limiter.inbound_packets.refill_milli_per_sec = 0;
        limiter.inbound_bytes.refill_milli_per_sec = 0;
        // Drain the byte bucket: a rejected packet must not
        // also burn a packet token.
        let burst_bytes = 4 * 1024 * 1024;
        assert!(limiter.allow_inbound(burst_bytes));
        assert!(!limiter.allow_inbound(1));
        // Packet bucket still holds its full burst minus the
        // one accepted packet.
        assert!(limiter.inbound_packets.can_take(3_999));
        assert!(!limiter.inbound_packets.can_take(4_000));
    }

    #[test]
    fn token_bucket_refills_and_caps() {
        let mut bucket = TokenBucket::new(10, 5);
        let start = Instant::now();
        assert!(bucket.try_take(5, start));
        assert!(!bucket.try_take(1, start));
        // 100 ms at 10/s refills exactly one token.
        assert!(bucket.try_take(1, start + Duration::from_millis(100)));
        assert!(!bucket.try_take(1, start + Duration::from_millis(100)));
        // Long idle refills only to burst capacity.
        assert!(bucket.try_take(5, start + Duration::from_hours(1)));
        assert!(!bucket.try_take(1, start + Duration::from_hours(1)));
    }
}
