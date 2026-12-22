#![allow(
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::module_name_repetitions,
    clippy::similar_names,
    clippy::too_many_lines
)]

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
//! before a packet ever reaches this module.

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::tunnel::{Address, ProxyLink, ProxyStream};
use crate::vpn::{VPN_MTU, build_ipv4_packet, parse_ipv4};

/// Maximum concurrent relayed TCP connections through one exit.
pub const EXIT_TCP_MAX_FLOWS: usize = 256;
/// Maximum concurrent UDP NAT flows through one exit.
pub const EXIT_UDP_MAX_FLOWS: usize = 256;
/// Idle timeout for relayed TCP connections.
pub const EXIT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Idle timeout for UDP NAT flows.
pub const EXIT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Upstream connect timeout (direct or through a proxy).
pub const EXIT_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// TCP payload bytes per segment (fits `VPN_MTU` with IPv4+TCP headers).
const TCP_SEGMENT_PAYLOAD: usize = 1200;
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
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey {
    client_ip: Ipv4Addr,
    client_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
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
        (self.payload.len() as u32).wrapping_add(control)
    }
}

struct TcpConn {
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    unacked: VecDeque<SentSeg>,
    last_activity: Instant,
    last_retransmit: Instant,
    established: bool,
    client_fin: bool,
    fin_sent: bool,
    reset: bool,
}

impl TcpConn {
    fn new(isn: u32, rcv_nxt: u32) -> Self {
        let now = Instant::now();
        let mut unacked = VecDeque::new();
        unacked.push_back(SentSeg {
            seq: isn,
            flags: TCP_SYN | TCP_ACK,
            payload: Vec::new(),
        });
        Self {
            snd_una: isn,
            snd_nxt: isn.wrapping_add(1),
            rcv_nxt,
            unacked,
            last_activity: now,
            last_retransmit: now,
            established: false,
            client_fin: false,
            fin_sent: false,
            reset: false,
        }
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
        }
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
    pub fn forward(&self, peer_id: &str, packet: &[u8]) {
        let Ok(info) = parse_ipv4(packet) else {
            bump(&self.counters.dropped);
            return;
        };
        let payload = &packet[20..];
        if payload.len() > VPN_MTU {
            bump(&self.counters.dropped);
            return;
        }
        match info.protocol {
            17 => self.forward_udp(peer_id, &info, payload),
            6 => self.forward_tcp(peer_id, &info, payload),
            _ => bump(&self.counters.dropped),
        }
    }

    /// Current counters and live flow counts.
    #[must_use]
    pub fn stats(&self) -> ExitForwarderStats {
        let active_tcp = self
            .tcp_flows
            .lock()
            .map_or(0, |flows| flows.values().filter(|f| f.is_alive()).count());
        let active_udp = self
            .udp_flows
            .lock()
            .map_or(0, |flows| flows.values().filter(|f| f.is_alive()).count());
        ExitForwarderStats {
            udp_packets: self.counters.udp_packets.load(Ordering::Relaxed),
            udp_replies: self.counters.udp_replies.load(Ordering::Relaxed),
            tcp_packets: self.counters.tcp_packets.load(Ordering::Relaxed),
            tcp_connections: self.counters.tcp_connections.load(Ordering::Relaxed),
            tcp_replies: self.counters.tcp_replies.load(Ordering::Relaxed),
            failed: self.counters.failed.load(Ordering::Relaxed),
            dropped: self.counters.dropped.load(Ordering::Relaxed),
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
        if udp_len < 8 || udp_len > udp.len() {
            bump(&self.counters.dropped);
            return;
        }
        let payload = &udp[8..udp_len];
        bump(&self.counters.udp_packets);
        let key = FlowKey {
            client_ip: info.src,
            client_port: src_port,
            dst_ip: info.dst,
            dst_port,
        };
        let Ok(mut flows) = self.udp_flows.lock() else {
            bump(&self.counters.dropped);
            return;
        };
        flows.retain(|_, flow| flow.is_alive());
        if let Some(flow) = flows.get(&key) {
            if flow.is_alive() {
                if let Some(socket) = &flow.direct {
                    let _ = socket.send(payload);
                } else if let Some(tx) = flow.proxy_tx.clone() {
                    match tx.try_send(payload.to_vec()) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                            bump(&self.counters.dropped);
                        }
                    }
                }
                return;
            }
            flows.remove(&key);
        }
        if flows.len() >= EXIT_UDP_MAX_FLOWS {
            bump(&self.counters.dropped);
            return;
        }
        let alive = Arc::new(AtomicBool::new(true));
        if let Some(link) = self.proxy_link() {
            // Connect + TLS handshake run on the flow worker, not
            // on the packet-delivery thread: a slow upstream can
            // never stall the mesh inbound path. Early datagrams
            // queue in the bounded channel until the tunnel is up.
            let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(64);
            let _ = tx.try_send(payload.to_vec());
            let worker_alive = alive.clone();
            let sink = self.sink.clone();
            let counters = self.counters.clone();
            let peer = peer_id.to_string();
            let client_ip = info.src;
            let dst_ip = info.dst;
            let spawn = std::thread::Builder::new()
                .name("aether-exit-udp-proxy".into())
                .spawn(move || {
                    udp_proxy_flow_loop(
                        link,
                        rx,
                        worker_alive,
                        sink,
                        counters,
                        &peer,
                        client_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                    );
                });
            if spawn.is_ok() {
                flows.insert(
                    key,
                    UdpFlow {
                        alive,
                        direct: None,
                        proxy_tx: Some(tx),
                    },
                );
            } else {
                bump(&self.counters.failed);
            }
            return;
        }
        let bind = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        let target = SocketAddrV4::new(info.dst, dst_port);
        let socket = UdpSocket::bind(bind).and_then(|socket| {
            socket.connect(target)?;
            socket.set_read_timeout(Some(Duration::from_millis(100)))?;
            Ok(socket)
        });
        match socket {
            Ok(socket) => {
                let socket = Arc::new(socket);
                let _ = socket.send(payload);
                let reader_socket = socket.clone();
                let reader_alive = alive.clone();
                let sink = self.sink.clone();
                let counters = self.counters.clone();
                let peer = peer_id.to_string();
                let client_ip = info.src;
                let dst_ip = info.dst;
                let spawn = std::thread::Builder::new()
                    .name("aether-exit-udp".into())
                    .spawn(move || {
                        udp_direct_reader_loop(
                            reader_socket,
                            reader_alive,
                            sink,
                            counters,
                            &peer,
                            client_ip,
                            src_port,
                            dst_ip,
                            dst_port,
                        );
                    });
                if spawn.is_ok() {
                    flows.insert(
                        key,
                        UdpFlow {
                            alive,
                            direct: Some(socket),
                            proxy_tx: None,
                        },
                    );
                } else {
                    bump(&self.counters.failed);
                }
            }
            Err(_) => bump(&self.counters.failed),
        }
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
        let seq = be_u32(&segment[4..8]);
        let ack_num = be_u32(&segment[8..12]);
        let flags = segment[13];
        let payload = &segment[data_offset..];
        bump(&self.counters.tcp_packets);

        let key = FlowKey {
            client_ip: info.src,
            client_port: src_port,
            dst_ip: info.dst,
            dst_port,
        };
        let Ok(mut flows) = self.tcp_flows.lock() else {
            bump(&self.counters.dropped);
            return;
        };
        flows.retain(|_, flow| flow.is_alive());
        if flags & TCP_RST != 0 {
            if let Some(flow) = flows.remove(&key) {
                flow.alive.store(false, Ordering::Relaxed);
                let _ = flow.tx.try_send(TcpUpCmd::Reset);
                if let Ok(mut conn) = flow.state.lock() {
                    conn.reset = true;
                }
            }
            return;
        }
        if flags & TCP_SYN != 0 && flags & TCP_ACK == 0 {
            if let Some(flow) = flows.get(&key) {
                if flow.is_alive() {
                    // SYN retransmit: resend our SYN-ACK. Release
                    // the flow-map lock before the reply sink (the
                    // sink takes the mesh-loop state lock).
                    let resend = flow.state.lock().ok().map(|mut conn| {
                        conn.last_activity = Instant::now();
                        (conn.snd_una, conn.rcv_nxt)
                    });
                    if let Some((isn, ack)) = resend {
                        drop(flows);
                        send_ctrl(
                            &self.sink,
                            &self.counters,
                            peer_id,
                            info.dst,
                            dst_port,
                            info.src,
                            src_port,
                            isn,
                            ack,
                            TCP_SYN | TCP_ACK,
                        );
                    }
                    return;
                }
                flows.remove(&key);
            }
            if flows.len() >= EXIT_TCP_MAX_FLOWS {
                bump(&self.counters.dropped);
                return;
            }
            let isn = next_isn();
            let conn = TcpConn::new(isn, seq.wrapping_add(1));
            let ack = conn.rcv_nxt;
            let state = Arc::new(Mutex::new(conn));
            let alive = Arc::new(AtomicBool::new(true));
            let (tx, rx) = mpsc::sync_channel::<TcpUpCmd>(256);
            let proxy = self.proxy_link();
            let sink = self.sink.clone();
            let counters = self.counters.clone();
            let thread_state = state.clone();
            let thread_alive = alive.clone();
            let peer = peer_id.to_string();
            let client_ip = info.src;
            let dst_ip = info.dst;
            let spawn = std::thread::Builder::new()
                .name("aether-exit-tcp".into())
                .spawn(move || {
                    tcp_relay_thread(
                        rx,
                        thread_state,
                        thread_alive,
                        sink,
                        counters,
                        &peer,
                        client_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                        proxy,
                    );
                });
            if spawn.is_err() {
                bump(&self.counters.failed);
                return;
            }
            flows.insert(key, TcpFlow { tx, alive, state });
            drop(flows);
            // Acknowledge the handshake immediately; relay threads
            // buffer client data until the upstream connect finishes
            // and send RST if it fails.
            send_ctrl(
                &self.sink,
                &self.counters,
                peer_id,
                info.dst,
                dst_port,
                info.src,
                src_port,
                isn,
                ack,
                TCP_SYN | TCP_ACK,
            );
            return;
        }
        let Some(flow) = flows.get(&key) else {
            bump(&self.counters.dropped);
            return;
        };
        if !flow.is_alive() {
            flows.remove(&key);
            bump(&self.counters.dropped);
            return;
        }
        let tx = flow.tx.clone();
        let state = flow.state.clone();
        drop(flows);
        let Ok(mut conn) = state.lock() else {
            return;
        };
        conn.last_activity = Instant::now();
        if flags & TCP_ACK != 0 && seq_gt(ack_num, conn.snd_una) && seq_le(ack_num, conn.snd_nxt) {
            conn.snd_una = ack_num;
            while let Some(front) = conn.unacked.front() {
                let end = front.seq.wrapping_add(front.sequence_len());
                if seq_le(end, ack_num) {
                    conn.unacked.pop_front();
                } else {
                    break;
                }
            }
            if !conn.established && conn.unacked.is_empty() && conn.snd_una == conn.snd_nxt {
                conn.established = true;
            }
        }
        if !conn.established {
            return;
        }
        let had_payload = !payload.is_empty();
        let mut fresh: Option<Vec<u8>> = None;
        if had_payload && seq_le(seq, conn.rcv_nxt) {
            let overlap = conn.rcv_nxt.wrapping_sub(seq) as usize;
            if overlap < payload.len() {
                let slice = &payload[overlap..];
                conn.rcv_nxt = conn.rcv_nxt.wrapping_add(slice.len() as u32);
                fresh = Some(slice.to_vec());
            }
        }
        let fin_end = seq.wrapping_add(payload.len() as u32);
        let send_fin = flags & TCP_FIN != 0 && !conn.client_fin && fin_end == conn.rcv_nxt;
        let duplicate_fin = flags & TCP_FIN != 0
            && conn.client_fin
            && fin_end.wrapping_add(1) == conn.rcv_nxt;
        if send_fin {
            // FIN occupies the sequence number after its payload.
            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
            conn.client_fin = true;
        }
        let need_ack = had_payload || send_fin || duplicate_fin;
        let ack = conn.rcv_nxt;
        let snd = conn.snd_nxt;
        drop(conn);
        if need_ack {
            send_ctrl(
                &self.sink,
                &self.counters,
                peer_id,
                info.dst,
                dst_port,
                info.src,
                src_port,
                snd,
                ack,
                TCP_ACK,
            );
        }
        if let Some(fresh) = fresh {
            match tx.try_send(TcpUpCmd::Data(fresh)) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => bump(&self.counters.dropped),
                Err(TrySendError::Disconnected(_)) => {
                    if let Ok(mut conn) = state.lock() {
                        conn.reset = true;
                    }
                }
            }
        }
        if send_fin {
            let _ = tx.try_send(TcpUpCmd::Fin);
        }
    }
}

impl Drop for ExitForwarder {
    fn drop(&mut self) {
        if let Ok(flows) = self.tcp_flows.lock() {
            for flow in flows.values() {
                flow.alive.store(false, Ordering::Relaxed);
            }
        }
        if let Ok(flows) = self.udp_flows.lock() {
            for flow in flows.values() {
                flow.alive.store(false, Ordering::Relaxed);
            }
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
    static NEXT_ISN: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos() as u64);
    let counter = NEXT_ISN.fetch_add(1, Ordering::Relaxed);
    let mixed = nanos
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(counter.wrapping_mul(1_442_695_040_888_963_407));
    (mixed >> 32) as u32
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn checksum_add(sum: &mut u32, data: &[u8]) {
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        *sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&odd) = chunks.remainder().first() {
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

fn tcp_segment(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut segment = Vec::with_capacity(20 + payload.len());
    segment.extend_from_slice(&src_port.to_be_bytes());
    segment.extend_from_slice(&dst_port.to_be_bytes());
    segment.extend_from_slice(&seq.to_be_bytes());
    segment.extend_from_slice(&ack.to_be_bytes());
    segment.push(0x50);
    segment.push(flags);
    segment.extend_from_slice(&TCP_WINDOW.to_be_bytes());
    segment.extend_from_slice(&[0, 0]);
    segment.extend_from_slice(&[0, 0]);
    segment.extend_from_slice(payload);
    let checksum = transport_checksum(src_ip, dst_ip, 6, &segment);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    segment
}

#[allow(clippy::too_many_arguments)]
fn send_ctrl(
    sink: &Arc<dyn ExitReplySink>,
    counters: &Arc<ExitCounters>,
    peer_id: &str,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) {
    let segment = tcp_segment(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, &[]);
    sink.send_reply(peer_id, build_ipv4_packet(src_ip, dst_ip, 6, &segment));
    bump(&counters.tcp_replies);
}

fn build_udp_ipv4(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let payload = &payload[..payload.len().min(MAX_UDP_PAYLOAD)];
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

#[allow(clippy::too_many_arguments)]
fn udp_direct_reader_loop(
    socket: Arc<UdpSocket>,
    alive: Arc<AtomicBool>,
    sink: Arc<dyn ExitReplySink>,
    counters: Arc<ExitCounters>,
    peer_id: &str,
    client_ip: Ipv4Addr,
    client_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) {
    let mut buf = [0u8; MAX_UDP_PAYLOAD];
    let mut last = Instant::now();
    while alive.load(Ordering::Relaxed) {
        match socket.recv(&mut buf) {
            Ok(read) => {
                last = Instant::now();
                let reply =
                    build_udp_ipv4(dst_ip, dst_port, client_ip, client_port, &buf[..read]);
                sink.send_reply(peer_id, reply);
                bump(&counters.udp_replies);
            }
            Err(error) if is_timeout(&error) => {
                if last.elapsed() >= EXIT_UDP_IDLE_TIMEOUT {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                if last.elapsed() >= EXIT_UDP_IDLE_TIMEOUT {
                    break;
                }
            }
        }
    }
    alive.store(false, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
fn udp_proxy_flow_loop(
    link: ProxyLink,
    rx: Receiver<Vec<u8>>,
    alive: Arc<AtomicBool>,
    sink: Arc<dyn ExitReplySink>,
    counters: Arc<ExitCounters>,
    peer_id: &str,
    client_ip: Ipv4Addr,
    client_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) {
    let mut stream = match link.connect_stream_udp(
        &dst_ip.to_string(),
        dst_port,
        None,
        EXIT_CONNECT_TIMEOUT,
    ) {
        Ok(stream) => stream,
        Err(_) => {
            bump(&counters.failed);
            alive.store(false, Ordering::Relaxed);
            return;
        }
    };
    stream.set_read_timeout(Some(RELAY_POLL));
    let mut last = Instant::now();
    while alive.load(Ordering::Relaxed) {
        loop {
            match rx.try_recv() {
                Ok(payload) => {
                    if stream.send_udp(&payload).is_err() {
                        alive.store(false, Ordering::Relaxed);
                        return;
                    }
                    last = Instant::now();
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    alive.store(false, Ordering::Relaxed);
                    return;
                }
            }
        }
        match stream.recv_udp() {
            Ok(payload) => {
                last = Instant::now();
                let reply = build_udp_ipv4(dst_ip, dst_port, client_ip, client_port, &payload);
                sink.send_reply(peer_id, reply);
                bump(&counters.udp_replies);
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
    alive.store(false, Ordering::Relaxed);
}

enum Upstream {
    Plain(TcpStream),
    Proxy(ProxyStream),
}

impl Upstream {
    fn write_data(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.write_all(data),
            Self::Proxy(stream) => {
                stream.write_all(data)?;
                stream.flush()
            }
        }
    }

    fn read_data(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Proxy(stream) => stream.read(buf),
        }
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
    proxy: &Option<ProxyLink>,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> Result<Upstream, String> {
    if let Some(link) = proxy {
        let mut stream = link
            .connect_stream_tcp(&dst_ip.to_string(), dst_port, None, EXIT_CONNECT_TIMEOUT)
            .map_err(|e| e.to_string())?;
        stream.set_read_timeout(Some(RELAY_POLL));
        Ok(Upstream::Proxy(stream))
    } else {
        let addr = std::net::SocketAddr::from((dst_ip, dst_port));
        let stream =
            TcpStream::connect_timeout(&addr, EXIT_CONNECT_TIMEOUT).map_err(|e| e.to_string())?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(RELAY_POLL));
        let _ = stream.set_write_timeout(Some(EXIT_CONNECT_TIMEOUT));
        Ok(Upstream::Plain(stream))
    }
}

#[allow(clippy::too_many_arguments)]
fn tcp_relay_thread(
    rx: Receiver<TcpUpCmd>,
    shared: Arc<Mutex<TcpConn>>,
    alive: Arc<AtomicBool>,
    sink: Arc<dyn ExitReplySink>,
    counters: Arc<ExitCounters>,
    peer_id: &str,
    client_ip: Ipv4Addr,
    client_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    proxy: Option<ProxyLink>,
) {
    let upstream = match connect_upstream(&proxy, dst_ip, dst_port) {
        Ok(upstream) => {
            bump(&counters.tcp_connections);
            upstream
        }
        Err(_) => {
            bump(&counters.failed);
            let (seq, ack) = shared
                .lock()
                .map_or((0, 0), |conn| (conn.snd_nxt, conn.rcv_nxt));
            send_ctrl(
                &sink,
                &counters,
                peer_id,
                dst_ip,
                dst_port,
                client_ip,
                client_port,
                seq,
                ack,
                TCP_RST | TCP_ACK,
            );
            if let Ok(mut conn) = shared.lock() {
                conn.reset = true;
            }
            alive.store(false, Ordering::Relaxed);
            return;
        }
    };
    let upstream = Arc::new(Mutex::new(upstream));
    let reader_done = Arc::new(AtomicBool::new(false));
    let reader_handle = {
        let upstream = upstream.clone();
        let shared = shared.clone();
        let alive = alive.clone();
        let reader_done = reader_done.clone();
        let sink = sink.clone();
        let counters = counters.clone();
        let peer = peer_id.to_string();
        std::thread::Builder::new()
            .name("aether-exit-tcp-rx".into())
            .spawn(move || {
                tcp_reader_loop(
                    upstream,
                    shared,
                    alive,
                    reader_done,
                    sink,
                    counters,
                    &peer,
                    client_ip,
                    client_port,
                    dst_ip,
                    dst_port,
                );
            })
    };
    let mut upstream_fin = false;
    loop {
        if !alive.load(Ordering::Relaxed) {
            break;
        }
        match rx.recv_timeout(RELAY_POLL) {
            Ok(TcpUpCmd::Data(data)) => {
                if upstream_fin {
                    continue;
                }
                let result = match upstream.lock() {
                    Ok(mut guard) => guard.write_data(&data),
                    Err(_) => Err(io::Error::other("upstream lock poisoned")),
                };
                if result.is_err() {
                    let (seq, ack) = shared
                        .lock()
                        .map_or((0, 0), |conn| (conn.snd_nxt, conn.rcv_nxt));
                    send_ctrl(
                        &sink,
                        &counters,
                        peer_id,
                        dst_ip,
                        dst_port,
                        client_ip,
                        client_port,
                        seq,
                        ack,
                        TCP_RST | TCP_ACK,
                    );
                    if let Ok(mut conn) = shared.lock() {
                        conn.reset = true;
                    }
                    alive.store(false, Ordering::Relaxed);
                    break;
                }
                if let Ok(mut conn) = shared.lock() {
                    conn.last_activity = Instant::now();
                }
            }
            Ok(TcpUpCmd::Fin) => {
                if !upstream_fin {
                    upstream_fin = true;
                    if let Ok(mut guard) = upstream.lock() {
                        guard.shutdown_write();
                    }
                }
            }
            Ok(TcpUpCmd::Reset) => {
                alive.store(false, Ordering::Relaxed);
                break;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        let expired = match shared.lock() {
            Ok(conn) => {
                conn.reset
                    || conn.last_activity.elapsed() > EXIT_IDLE_TIMEOUT
                    || (conn.fin_sent && reader_done.load(Ordering::Relaxed) && upstream_fin)
            }
            Err(_) => true,
        };
        if expired || (upstream_fin && reader_done.load(Ordering::Relaxed)) {
            break;
        }
    }
    alive.store(false, Ordering::Relaxed);
    if let Ok(mut conn) = shared.lock() {
        conn.reset = true;
    }
    drop(upstream);
    if let Ok(handle) = reader_handle {
        let _ = handle.join();
    }
}

#[allow(clippy::too_many_arguments)]
fn tcp_reader_loop(
    upstream: Arc<Mutex<Upstream>>,
    shared: Arc<Mutex<TcpConn>>,
    alive: Arc<AtomicBool>,
    reader_done: Arc<AtomicBool>,
    sink: Arc<dyn ExitReplySink>,
    counters: Arc<ExitCounters>,
    peer_id: &str,
    client_ip: Ipv4Addr,
    client_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) {
    let mut buf = vec![0u8; TCP_SEGMENT_PAYLOAD];
    let mut eof = false;
    while alive.load(Ordering::Relaxed) {
        if let Ok(conn) = shared.lock()
            && conn.reset
        {
            break;
        }
        let read_result = match upstream.lock() {
            Ok(mut guard) => guard.read_data(&mut buf),
            Err(_) => break,
        };
        match read_result {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(read) => {
                let Ok(mut conn) = shared.lock() else {
                    break;
                };
                conn.last_activity = Instant::now();
                if conn.fin_sent || conn.reset {
                    break;
                }
                let payload = buf[..read].to_vec();
                let seq = conn.snd_nxt;
                let flags = TCP_PSH | TCP_ACK;
                let segment = tcp_segment(
                    dst_ip,
                    client_ip,
                    dst_port,
                    client_port,
                    seq,
                    conn.rcv_nxt,
                    flags,
                    &payload,
                );
                conn.snd_nxt = conn.snd_nxt.wrapping_add(read as u32);
                conn.unacked.push_back(SentSeg {
                    seq,
                    flags,
                    payload,
                });
                if conn.unacked.len() > 1024 {
                    conn.unacked.pop_front();
                }
                conn.last_retransmit = Instant::now();
                drop(conn);
                sink.send_reply(peer_id, build_ipv4_packet(dst_ip, client_ip, 6, &segment));
                bump(&counters.tcp_replies);
            }
            Err(error) if is_timeout(&error) => {
                let Ok(mut conn) = shared.lock() else {
                    break;
                };
                let now = Instant::now();
                if now.duration_since(conn.last_retransmit) >= TCP_RETRANSMIT_AFTER {
                    let segments: Vec<SentSeg> =
                        conn.unacked.iter().take(4).cloned().collect();
                    let ack = conn.rcv_nxt;
                    conn.last_retransmit = now;
                    drop(conn);
                    for pending in segments {
                        let segment = tcp_segment(
                            dst_ip,
                            client_ip,
                            dst_port,
                            client_port,
                            pending.seq,
                            ack,
                            pending.flags,
                            &pending.payload,
                        );
                        sink.send_reply(
                            peer_id,
                            build_ipv4_packet(dst_ip, client_ip, 6, &segment),
                        );
                        bump(&counters.tcp_replies);
                    }
                } else if conn.last_activity.elapsed() > EXIT_IDLE_TIMEOUT {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                if error.kind() == io::ErrorKind::UnexpectedEof {
                    eof = true;
                    break;
                }
                let (seq, ack) = shared
                    .lock()
                    .map_or((0, 0), |conn| (conn.snd_nxt, conn.rcv_nxt));
                send_ctrl(
                    &sink,
                    &counters,
                    peer_id,
                    dst_ip,
                    dst_port,
                    client_ip,
                    client_port,
                    seq,
                    ack,
                    TCP_RST | TCP_ACK,
                );
                if let Ok(mut conn) = shared.lock() {
                    conn.reset = true;
                }
                alive.store(false, Ordering::Relaxed);
                reader_done.store(true, Ordering::Relaxed);
                return;
            }
        }
    }
    if eof && let Ok(mut conn) = shared.lock()
        && !conn.fin_sent
        && !conn.reset
    {
        let seq = conn.snd_nxt;
        let segment = tcp_segment(
            dst_ip,
            client_ip,
            dst_port,
            client_port,
            seq,
            conn.rcv_nxt,
            TCP_FIN | TCP_ACK,
            &[],
        );
        conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
        conn.fin_sent = true;
        conn.unacked.push_back(SentSeg {
            seq,
            flags: TCP_FIN | TCP_ACK,
            payload: Vec::new(),
        });
        drop(conn);
        sink.send_reply(peer_id, build_ipv4_packet(dst_ip, client_ip, 6, &segment));
        bump(&counters.tcp_replies);
    }
    reader_done.store(true, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    struct CaptureSink {
        packets: StdMutex<Vec<(String, Vec<u8>)>>,
    }

    impl CaptureSink {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                packets: StdMutex::new(Vec::new()),
            })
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

    fn udp_ipv4(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut udp = Vec::new();
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);
        build_ipv4_packet(src, dst, 17, &udp)
    }

    fn tcp_ipv4(
        src: Ipv4Addr,
        sport: u16,
        dst: Ipv4Addr,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let segment = tcp_segment(src, dst, sport, dport, seq, ack, flags, payload);
        build_ipv4_packet(src, dst, 6, &segment)
    }

    #[test]
    fn udp_reply_packets_have_valid_checksums() {
        let packet = build_udp_ipv4(
            Ipv4Addr::new(8, 8, 8, 8),
            53,
            Ipv4Addr::new(100, 64, 1, 2),
            40000,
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
        let sink = CaptureSink::new();
        let forwarder = ExitForwarder::new(None, sink.clone());
        let client = Ipv4Addr::new(100, 64, 1, 2);
        let packet = udp_ipv4(
            client,
            40000,
            Ipv4Addr::LOCALHOST,
            echo_addr.port(),
            b"hello udp",
        );
        forwarder.forward("bob", &packet);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut replies = Vec::new();
        while Instant::now() < deadline {
            replies.extend(sink.take());
            if !replies.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        echo_thread.join().unwrap();
        assert_eq!(replies.len(), 1);
        let (peer, reply) = &replies[0];
        assert_eq!(peer, "bob");
        let info = parse_ipv4(reply).unwrap();
        assert_eq!(info.protocol, 17);
        assert_eq!(info.src, Ipv4Addr::LOCALHOST);
        assert_eq!(info.dst, client);
        let udp = &reply[20..];
        assert_eq!(&udp[0..2], &echo_addr.port().to_be_bytes());
        assert_eq!(&udp[2..4], &40000u16.to_be_bytes());
        assert_eq!(&udp[8..], b"hello udp");
        assert!(forwarder.stats().udp_replies >= 1);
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
            // Keep the connection open briefly so the reply crosses.
            std::thread::sleep(Duration::from_millis(100));
        });
        let sink = CaptureSink::new();
        let forwarder = ExitForwarder::new(None, sink.clone());
        let client = Ipv4Addr::new(100, 64, 1, 2);
        let client_port = 45000u16;
        let server_ip = Ipv4Addr::LOCALHOST;
        let server_port = server_addr.port();
        // SYN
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
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut syn_ack = None;
        while Instant::now() < deadline {
            for (_, packet) in sink.take() {
                let info = parse_ipv4(&packet).unwrap();
                if info.protocol == 6 {
                    let seg = &packet[20..];
                    if seg[13] & (TCP_SYN | TCP_ACK) == (TCP_SYN | TCP_ACK) {
                        syn_ack = Some(packet);
                    }
                }
            }
            if syn_ack.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let syn_ack = syn_ack.expect("SYN-ACK");
        let seg = &syn_ack[20..];
        let server_seq = be_u32(&seg[4..8]);
        assert_eq!(be_u32(&seg[8..12]), 1001);
        // ACK completing the handshake.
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
        // Send payload.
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
        let mut echoed = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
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
            if echoed == b"ping tcp" {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(echoed, b"ping tcp");
        let _ = server.join();
        let stats = forwarder.stats();
        assert!(stats.tcp_connections >= 1);
        assert!(stats.tcp_replies >= 2);
    }
}
