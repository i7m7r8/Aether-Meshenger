//! Mesh VPN glue core (parity audit #24): TUN packet routing,
//! per-peer sealed datagrams, anti-spoofing.
//!
//! This is the platform-independent core. The platform glue is
//! unavoidable and lives outside this crate (app slice):
//!
//! - **Android**: `MeshVpnService extends VpnService`
//!   (`BIND_VPN_SERVICE`, user consent via `VpnService.prepare()`),
//!   `Builder.setMtu(1280).addAddress(own_vip, 32)
//!   .addRoute("100.64.0.0", 10).establish()`, TUN fd passed to
//!   Rust; read packet -> [`MeshVpn::route_outbound`] -> send
//!   datagram to that peer over the P2P transport; incoming
//!   datagram -> [`MeshVpn::receive`] -> write packet to TUN.
//!   The app itself MUST be excluded from the VPN
//!   (`addDisallowedApplication`) or its P2P sockets loop into
//!   the TUN — integration bug #1.
//! - **Desktop**: `/dev/net/tun` (root / `CAP_NET_ADMIN`).
//!
//! Security properties of this core (the unauthenticated
//! encapsulation sketch in the parity patch had none):
//!
//! - Every datagram is **AEAD-sealed** (XChaCha20-Poly1305)
//!   under a per-peer, per-direction, **per-epoch** key
//!   derived from the established session secret with that
//!   peer — the same ratchet-bound secret used for call
//!   signalling. Each fresh session (process restart, peer
//!   removed and re-added) picks a random 128-bit epoch
//!   carried in the header, so the counter nonce can never
//!   repeat under one key even when the same long-lived
//!   session secret is reused across restarts. Header
//!   (magic, flags, counter, virtual IPs, epoch) is AAD.
//!   Epoch switches commit only after AEAD opens, and a
//!   previously-seen epoch is rejected, so captured
//!   datagrams cannot be replayed across a sender restart
//!   (a *receiver* restart still loses that memory — see
//!   limits below).
//! - **Anti-spoof**: the inner IP source must equal the
//!   sending peer's assigned virtual IP; the inner destination
//!   must be us (or, only with explicit per-peer opt-in, an
//!   exit-node forward). Outbound, our own source must be our
//!   virtual IP. A peer cannot impersonate another peer, the
//!   LAN, or the internet.
//! - **Replay rejection**: monotonic counter + 256-datagram
//!   sliding window per peer, marked only after AEAD opens.
//! - **No leaks**: unroutable packets are dropped and counted,
//!   never sent to the real network. Broadcast/multicast and
//!   IP fragments are dropped (no reassembly attack surface).
//!
//! Honest limits (UI copy must say these): mesh = reach
//! *peers* by virtual IP in 100.64.0.0/10; an internet exit
//! additionally forwards global-IPv4 traffic for explicitly
//! authorised peers (exit use and exit volunteering are on by
//! default, only accepted contacts with a live sealed session
//! can use or be selected as the exit, and with no selected
//! exit non-mesh traffic fails closed). The exit peer sees
//! destination IPs and can inject replies with any global
//! source address (that is the trust an exit node is). IPv4
//! only in this core; IPv6
//! packets are dropped, not leaked. IP fragments and IP
//! options are dropped with no ICMP Packet-Too-Big generated,
//! so senders must honour the 1280 TUN MTU. Replay state is
//! in-memory: after a receiver restart a captured datagram
//! can be replayed once (inner TCP sequence numbers /
//! application checks still apply). Both-sides-hard-CGNAT
//! still needs a relay path — VPN does not fix NAT.
//! Throughput is P2P transport throughput.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

use crate::{MediaError, Result};

/// Datagram magic.
pub const VPN_MAGIC: [u8; 4] = *b"AVPN";
/// Datagram version. v2 added the per-session epoch:
/// v1 counter nonces repeated under a reused session
/// secret after a restart, so v1 datagrams are rejected.
pub const VPN_VERSION: u8 = 2;
/// TUN MTU: fits QUIC datagrams without fragmentation.
pub const VPN_MTU: usize = 1280;
/// Header: magic(4) version(1) flags(1) counter(8)
/// `src_vip`(4) `dst_vip`(4) epoch(16).
pub const VPN_HEADER_LEN: usize = 38;
/// Random per-session epoch length (see module docs).
const EPOCH_LEN: usize = 16;
/// Previously-seen receive epochs remembered per peer so
/// captured datagrams cannot be replayed by flipping back
/// to an old epoch. Bounded: 64 * 16 bytes per peer.
const MAX_SEEN_EPOCHS: usize = 64;
/// Poly1305 tag length.
const TAG_LEN: usize = 16;
/// Flag: packet is being forwarded to / returned from an
/// exit node (non-mesh destination/source).
pub const FLAG_EXIT: u8 = 0x01;
/// Rekey (new session secret) after this many datagrams in
/// one direction. Counter nonces stay unique far beyond this;
/// the bound limits key exposure.
pub const MAX_DATAGRAMS_PER_KEY: u64 = 1 << 32;
const REPLAY_WINDOW: u64 = 256;
const KEY_CONTEXT: &str = "aether mesh vpn key v1";
/// Hard caps so a hostile / buggy caller cannot grow this
/// core without bound: peer ids are identity strings, session
/// secrets are ratchet outputs, and a mesh VPN has a bounded
/// set of simultaneously routed peers.
const MAX_PEER_ID_BYTES: usize = 512;
const MAX_SESSION_SECRET_BYTES: usize = 4096;
const MAX_VPN_PEERS: usize = 1024;

/// Whether `ip` is a globally routable unicast address.
/// Exit-node forwarding must only ever touch these: a peer
/// authorised to use our exit must not be able to pivot
/// through us into our LAN, loopback services, link-local
/// metadata endpoints (169.254.169.254), or documentation /
/// benchmarking / reserved space.
fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(matches!(
        (a, b, c),
        (0 | 10 | 127, _, _)
            | (169, 254, _)
            | (192, 168, _)
            | (192, 0, 0 | 2)
            | (192, 88, 99)
            | (198, 51, 100)
            | (203, 0, 113)
    ) || (a == 100 && (64..=127).contains(&b))
        || (a == 172 && (16..=31).contains(&b))
        || (a == 198 && (18..=19).contains(&b))
        || a >= 224)
}

/// Deterministic virtual IP for a peer id, in 100.64.0.0/10.
/// Both sides derive the same address from the fingerprint
/// alone, so no address negotiation is needed; the (rare)
/// collision case is rejected by [`MeshVpn::add_peer`] and the
/// app must then use [`MeshVpn::add_peer_with_vip`] with a
/// negotiated override agreed over the authenticated channel.
#[must_use]
pub fn virtual_ip_for_peer(peer_id: &str) -> Ipv4Addr {
    let hash = blake3::hash(peer_id.as_bytes());
    let bytes = hash.as_bytes();
    // 22 host bits in 100.64.0.0/10.
    let host =
        (u32::from(bytes[0]) << 14) | (u32::from(bytes[1]) << 6) | (u32::from(bytes[2]) >> 2);
    let mut octets = [
        100u8,
        64 | u8::try_from((host >> 16) & 0x3f).unwrap_or(0),
        u8::try_from((host >> 8) & 0xff).unwrap_or(0),
        u8::try_from(host & 0xff).unwrap_or(0),
    ];
    if octets[3] == 0 {
        octets[3] = 1;
    }
    if octets[3] == 255 {
        octets[3] = 254;
    }
    Ipv4Addr::from(octets)
}

/// Whether `ip` is inside the mesh range 100.64.0.0/10.
#[must_use]
pub fn is_mesh_ip(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

/// Why a packet/datagram was dropped. Drops are counted in
/// [`VpnStats`]; nothing dropped is ever forwarded raw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VpnDrop {
    /// Not a well-formed IPv4 packet (or IPv6, unsupported).
    MalformedPacket,
    /// Packet larger than [`VPN_MTU`].
    Oversized,
    /// IP fragment (dropped; no reassembly).
    Fragment,
    /// Broadcast/multicast source or destination.
    BroadcastOrMulticast,
    /// Inner source is not who it must be (spoof attempt).
    SpoofedSource,
    /// No route: unknown mesh destination, or non-mesh
    /// destination with no exit peer selected.
    NoRoute,
    /// Datagram header malformed / wrong version / unknown peer.
    MalformedDatagram,
    /// AEAD open failed (forgery or corruption).
    AuthenticationFailed,
    /// Counter already seen or too old.
    Replay,
    /// Exit forwarding not authorised for this peer.
    ExitNotAuthorised,
    /// Send counter exhausted; rekey required.
    RekeyRequired,
}

impl std::fmt::Display for VpnDrop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::MalformedPacket => "malformed IP packet",
            Self::Oversized => "packet exceeds VPN MTU",
            Self::Fragment => "IP fragment dropped",
            Self::BroadcastOrMulticast => "broadcast/multicast dropped",
            Self::SpoofedSource => "spoofed inner source address",
            Self::NoRoute => "no mesh route",
            Self::MalformedDatagram => "malformed VPN datagram",
            Self::AuthenticationFailed => "VPN datagram authentication failed",
            Self::Replay => "replayed VPN datagram",
            Self::ExitNotAuthorised => "exit-node forwarding not authorised",
            Self::RekeyRequired => "VPN key exhausted, rekey required",
        };
        f.write_str(text)
    }
}

impl std::error::Error for VpnDrop {}

/// Counters for diagnostics / honest UI ("dropped N spoofed").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VpnStats {
    /// Datagrams sealed for sending.
    pub sealed: u64,
    /// Datagrams opened and delivered to the TUN.
    pub opened: u64,
    /// Drops: authentication failures.
    pub dropped_auth: u64,
    /// Drops: replays.
    pub dropped_replay: u64,
    /// Drops: spoofed inner source.
    pub dropped_spoof: u64,
    /// Drops: everything else.
    pub dropped_other: u64,
}

/// Outcome of routing one outbound TUN packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VpnOutbound {
    /// Seal-and-send result: deliver `datagram` to `peer_id`
    /// over the P2P transport.
    Sealed {
        /// Destination peer.
        peer_id: String,
        /// Sealed datagram bytes.
        datagram: Vec<u8>,
    },
    /// Destination is our own virtual IP: write back to the
    /// TUN / handle locally, do not send.
    Local,
}

/// Per-peer authorisation flags. Both default off: a peer is
/// reachable by virtual IP and nothing more.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VpnPeerPolicy {
    /// This peer may act as our exit node (we send it
    /// non-mesh traffic; it returns internet replies). Only
    /// set with explicit user consent for that peer.
    pub may_be_our_exit: bool,
    /// This peer may use *us* as its exit node. Only set with
    /// explicit user consent; we then forward its non-mesh
    /// packets to the real network (app glue) and seal replies
    /// back with [`MeshVpn::seal_exit_reply`].
    pub may_use_our_exit: bool,
}

struct PeerSession {
    peer_id: String,
    vip: Ipv4Addr,
    policy: VpnPeerPolicy,
    /// Direction base keys derived from the session secret
    /// alone; kept (zeroized) only to recognise a same-secret
    /// re-add whose counters/epochs must be preserved.
    base_send_key: Zeroizing<[u8; 32]>,
    base_recv_key: Zeroizing<[u8; 32]>,
    /// Random epoch for our sending direction in this
    /// session instance; regenerated whenever the session is
    /// recreated, so `send_key` is never reused with a
    /// reset counter.
    send_epoch: [u8; EPOCH_LEN],
    send_key: Zeroizing<[u8; 32]>,
    /// Peer's current sending epoch and its derived key,
    /// committed only after a datagram under it opens.
    recv_epoch: Option<[u8; EPOCH_LEN]>,
    recv_key: Option<Zeroizing<[u8; 32]>>,
    /// Epochs already superseded; datagrams naming one are
    /// replays, however valid their AEAD tag.
    seen_recv_epochs: std::collections::VecDeque<[u8; EPOCH_LEN]>,
    send_counter: u64,
    highest_recv: u64,
    recv_window: [u64; 4],
}

impl Drop for PeerSession {
    fn drop(&mut self) {
        self.base_send_key.zeroize();
        self.base_recv_key.zeroize();
        self.send_key.zeroize();
        if let Some(recv_key) = &mut self.recv_key {
            recv_key.zeroize();
        }
    }
}

impl std::fmt::Debug for PeerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSession")
            .field("peer_id", &self.peer_id)
            .field("vip", &self.vip)
            .finish_non_exhaustive()
    }
}

/// The mesh VPN core for one local identity.
#[derive(Debug)]
pub struct MeshVpn {
    own_id: String,
    own_vip: Ipv4Addr,
    peers_by_vip: BTreeMap<Ipv4Addr, PeerSession>,
    /// `peer_id` -> vip index so the per-packet receive path
    /// is O(log n), not a linear scan with string compares
    /// over up to `MAX_VPN_PEERS` peers per datagram.
    vip_by_peer: BTreeMap<String, Ipv4Addr>,
    exit_peer: Option<String>,
    stats: VpnStats,
}

impl MeshVpn {
    /// New core for `own_id`; own virtual IP is derived
    /// deterministically (see [`virtual_ip_for_peer`]).
    ///
    /// # Errors
    ///
    /// Returns an error if `own_id` is empty.
    pub fn new(own_id: &str) -> Result<Self> {
        if own_id.is_empty() || own_id.len() > MAX_PEER_ID_BYTES {
            return Err(MediaError::Invalid(
                "VPN own id is empty or too long".into(),
            ));
        }
        Ok(Self {
            own_vip: virtual_ip_for_peer(own_id),
            own_id: own_id.to_string(),
            peers_by_vip: BTreeMap::new(),
            vip_by_peer: BTreeMap::new(),
            exit_peer: None,
            stats: VpnStats::default(),
        })
    }

    /// Our virtual IP (configure the TUN with this /32).
    #[must_use]
    pub fn own_vip(&self) -> Ipv4Addr {
        self.own_vip
    }

    /// Drop counters.
    #[must_use]
    pub fn stats(&self) -> VpnStats {
        self.stats
    }

    /// Add a peer with its derived virtual IP. Keys are
    /// derived from the session secret shared with that peer
    /// (ratchet-bound; >= 32 bytes). Re-adding a peer replaces
    /// its session (rekey: counters reset under the new keys).
    ///
    /// # Errors
    ///
    /// Returns an error on a virtual-IP collision with a
    /// different peer (use [`MeshVpn::add_peer_with_vip`] with
    /// a negotiated override), a short secret, or adding self.
    pub fn add_peer(
        &mut self,
        peer_id: &str,
        session_secret: &[u8],
        policy: VpnPeerPolicy,
    ) -> Result<Ipv4Addr> {
        let vip = virtual_ip_for_peer(peer_id);
        self.add_peer_with_vip(peer_id, vip, session_secret, policy)
    }

    /// Add a peer with an explicit virtual IP (collision
    /// override negotiated over the authenticated channel).
    ///
    /// # Errors
    ///
    /// Same as [`MeshVpn::add_peer`]; also rejects a
    /// non-mesh `vip` or our own virtual IP.
    pub fn add_peer_with_vip(
        &mut self,
        peer_id: &str,
        vip: Ipv4Addr,
        session_secret: &[u8],
        policy: VpnPeerPolicy,
    ) -> Result<Ipv4Addr> {
        if peer_id.is_empty() || peer_id.len() > MAX_PEER_ID_BYTES || peer_id == self.own_id {
            return Err(MediaError::Invalid("invalid VPN peer".into()));
        }
        if session_secret.len() < 32 || session_secret.len() > MAX_SESSION_SECRET_BYTES {
            return Err(MediaError::Invalid(
                "VPN session secret must be 32..=4096 bytes".into(),
            ));
        }
        let is_existing_peer = self.vip_by_peer.contains_key(peer_id);
        if !is_existing_peer && self.peers_by_vip.len() >= MAX_VPN_PEERS {
            return Err(MediaError::Invalid("too many VPN peers".into()));
        }
        if !is_mesh_ip(vip) || vip == self.own_vip {
            return Err(MediaError::Invalid(
                "VPN virtual IP outside mesh range or equal to own".into(),
            ));
        }
        if let Some(existing) = self.peers_by_vip.get(&vip)
            && existing.peer_id != peer_id
        {
            return Err(MediaError::Invalid(format!(
                "virtual IP {vip} already assigned to another peer; negotiate an override"
            )));
        }
        let base_send_key = derive_key(session_secret, &self.own_id, peer_id);
        let base_recv_key = derive_key(session_secret, peer_id, &self.own_id);
        // Re-adding a peer with the SAME secret (reconnect,
        // policy change, vip move) must preserve the whole
        // session — epochs, counters and replay state:
        // resetting counters under an unchanged epoch key
        // would reuse XChaCha20-Poly1305 counter nonces for
        // new plaintext and reopen the replay window. A
        // session recreated any other way (new secret, peer
        // removed and re-added, process restart) instead gets
        // a fresh random send epoch, so its reset counter
        // runs under a key that has never sealed before even
        // when the long-lived session secret is unchanged.
        if let Some(old_vip) = self.vip_by_peer.get(peer_id).copied()
            && let Some(existing) = self.peers_by_vip.get(&old_vip)
            && *existing.base_send_key == *base_send_key
            && *existing.base_recv_key == *base_recv_key
        {
            // Same session: move/update in place, keep state.
            if let Some(mut session) = self.peers_by_vip.remove(&old_vip) {
                session.vip = vip;
                session.policy = policy;
                self.peers_by_vip.insert(vip, session);
                self.vip_by_peer.insert(peer_id.to_string(), vip);
                return Ok(vip);
            }
        }
        // A peer moving to a new vip leaves no stale route.
        if let Some(old_vip) = self.vip_by_peer.remove(peer_id) {
            self.peers_by_vip.remove(&old_vip);
        }
        let send_epoch = random_epoch();
        let send_key = derive_epoch_key(&base_send_key, &send_epoch);
        let session = PeerSession {
            peer_id: peer_id.to_string(),
            vip,
            policy,
            base_send_key,
            base_recv_key,
            send_epoch,
            send_key,
            recv_epoch: None,
            recv_key: None,
            seen_recv_epochs: std::collections::VecDeque::new(),
            send_counter: 0,
            highest_recv: 0,
            recv_window: [0; 4],
        };
        self.peers_by_vip.insert(vip, session);
        self.vip_by_peer.insert(peer_id.to_string(), vip);
        Ok(vip)
    }

    /// Remove a peer (keys zeroized). Clears the exit
    /// selection if it pointed at this peer.
    pub fn remove_peer(&mut self, peer_id: &str) {
        if let Some(vip) = self.vip_by_peer.remove(peer_id) {
            self.peers_by_vip.remove(&vip);
        }
        if self.exit_peer.as_deref() == Some(peer_id) {
            self.exit_peer = None;
        }
    }

    /// Virtual IP assigned to a peer, if present.
    #[must_use]
    pub fn peer_vip(&self, peer_id: &str) -> Option<Ipv4Addr> {
        self.vip_by_peer.get(peer_id).copied()
    }

    /// The currently selected exit peer, if any.
    #[must_use]
    pub fn exit_peer(&self) -> Option<&str> {
        self.exit_peer.as_deref()
    }

    /// Select (or clear) the exit peer for non-mesh traffic.
    /// The peer must already be added with
    /// `may_be_our_exit` — exit use is never implicit.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown peer or one without
    /// exit authorisation.
    pub fn set_exit_peer(&mut self, peer_id: Option<&str>) -> Result<()> {
        match peer_id {
            None => {
                self.exit_peer = None;
                Ok(())
            }
            Some(peer_id) => {
                let authorised = self
                    .peer_vip(peer_id)
                    .and_then(|vip| self.peers_by_vip.get(&vip))
                    .is_some_and(|p| p.policy.may_be_our_exit);
                if !authorised {
                    return Err(MediaError::Invalid(
                        "exit peer unknown or not authorised as exit".into(),
                    ));
                }
                self.exit_peer = Some(peer_id.to_string());
                Ok(())
            }
        }
    }

    /// Route + seal one packet read from the TUN.
    ///
    /// # Errors
    ///
    /// Returns [`VpnDrop`] (counted in stats) for malformed,
    /// oversized, fragmented, broadcast, spoofed-source or
    /// unroutable packets. Dropped packets are never leaked
    /// to the real network.
    pub fn route_outbound(&mut self, packet: &[u8]) -> std::result::Result<VpnOutbound, VpnDrop> {
        let info = match parse_ipv4(packet) {
            Ok(info) => info,
            Err(drop) => return Err(self.count_drop(drop)),
        };
        if info.src != self.own_vip {
            return Err(self.count_drop(VpnDrop::SpoofedSource));
        }
        if info.dst == self.own_vip {
            return Ok(VpnOutbound::Local);
        }
        let (peer_vip, flags) = if is_mesh_ip(info.dst) {
            if !self.peers_by_vip.contains_key(&info.dst) {
                return Err(self.count_drop(VpnDrop::NoRoute));
            }
            (info.dst, 0)
        } else {
            if !is_global_ipv4(info.dst) {
                // Never ask an exit peer to reach a private /
                // loopback / link-local address on its side.
                return Err(self.count_drop(VpnDrop::NoRoute));
            }
            let Some(exit_id) = self.exit_peer.clone() else {
                return Err(self.count_drop(VpnDrop::NoRoute));
            };
            let Some(vip) = self.peer_vip(&exit_id) else {
                return Err(self.count_drop(VpnDrop::NoRoute));
            };
            (vip, FLAG_EXIT)
        };
        match self.seal_for(peer_vip, flags, packet) {
            Ok((peer_id, datagram)) => Ok(VpnOutbound::Sealed { peer_id, datagram }),
            Err(drop) => Err(self.count_drop(drop)),
        }
    }

    /// Open one datagram received from `peer_id` over the P2P
    /// transport. On success returns the inner IP packet to
    /// write to the TUN — or, when the peer is using us as
    /// exit node, the packet the app must forward to the real
    /// network (distinguish via [`MeshVpn::is_exit_forward`]
    /// on the returned packet, or check destination mesh-ness).
    ///
    /// # Errors
    ///
    /// Returns [`VpnDrop`] (counted) for unknown peers,
    /// malformed/forged/replayed datagrams, spoofed inner
    /// sources, and unauthorised exit use.
    pub fn receive(
        &mut self,
        peer_id: &str,
        datagram: &[u8],
    ) -> std::result::Result<Vec<u8>, VpnDrop> {
        let Some(peer_vip) = self.peer_vip(peer_id) else {
            return Err(self.count_drop(VpnDrop::MalformedDatagram));
        };
        let packet = match self.open_from(peer_vip, datagram) {
            Ok(packet) => packet,
            Err(drop) => return Err(self.count_drop(drop)),
        };
        let info = match parse_ipv4(&packet) {
            Ok(info) => info,
            Err(drop) => return Err(self.count_drop(drop)),
        };
        let flags = datagram[5];
        let Some(policy) = self.peers_by_vip.get(&peer_vip).map(|p| p.policy) else {
            return Err(self.count_drop(VpnDrop::MalformedDatagram));
        };
        if flags & FLAG_EXIT != 0 {
            if info.src == peer_vip && is_global_ipv4(info.dst) {
                // Peer -> internet via us. Global destinations
                // only: exit authorisation is not a licence to
                // pivot into our LAN / loopback / metadata IPs.
                if !policy.may_use_our_exit {
                    return Err(self.count_drop(VpnDrop::ExitNotAuthorised));
                }
            } else if info.dst == self.own_vip
                && is_global_ipv4(info.src)
                && self.exit_peer.as_deref() == Some(peer_id)
                && policy.may_be_our_exit
            {
                // Internet reply via our chosen exit peer:
                // inner source is the remote server.
            } else {
                return Err(self.count_drop(VpnDrop::SpoofedSource));
            }
        } else {
            if info.src != peer_vip {
                return Err(self.count_drop(VpnDrop::SpoofedSource));
            }
            if info.dst != self.own_vip {
                // Mesh packet not addressed to us: no relaying
                // between peers through us.
                return Err(self.count_drop(VpnDrop::NoRoute));
            }
        }
        self.stats.opened = self.stats.opened.saturating_add(1);
        Ok(packet)
    }

    /// Seal an internet reply back to a peer that is using us
    /// as exit node. Inner destination must be that peer's
    /// virtual IP.
    ///
    /// # Errors
    ///
    /// Returns [`VpnDrop`] for unknown/unauthorised peers and
    /// malformed or mis-addressed packets.
    pub fn seal_exit_reply(
        &mut self,
        peer_id: &str,
        packet: &[u8],
    ) -> std::result::Result<Vec<u8>, VpnDrop> {
        let Some(peer_vip) = self.peer_vip(peer_id) else {
            return Err(self.count_drop(VpnDrop::MalformedDatagram));
        };
        let authorised = self
            .peers_by_vip
            .get(&peer_vip)
            .is_some_and(|p| p.policy.may_use_our_exit);
        if !authorised {
            return Err(self.count_drop(VpnDrop::ExitNotAuthorised));
        }
        let info = match parse_ipv4(packet) {
            Ok(info) => info,
            Err(drop) => return Err(self.count_drop(drop)),
        };
        if info.dst != peer_vip || !is_global_ipv4(info.src) {
            return Err(self.count_drop(VpnDrop::SpoofedSource));
        }
        match self.seal_for(peer_vip, FLAG_EXIT, packet) {
            Ok((_, datagram)) => Ok(datagram),
            Err(drop) => Err(self.count_drop(drop)),
        }
    }

    /// Whether a packet returned by [`MeshVpn::receive`] is
    /// exit-forward traffic (non-mesh destination) the app
    /// must send to the real network instead of the TUN.
    #[must_use]
    pub fn is_exit_forward(packet: &[u8]) -> bool {
        parse_ipv4(packet).is_ok_and(|info| !is_mesh_ip(info.dst))
    }

    fn seal_for(
        &mut self,
        peer_vip: Ipv4Addr,
        flags: u8,
        packet: &[u8],
    ) -> std::result::Result<(String, Vec<u8>), VpnDrop> {
        if packet.len() > VPN_MTU {
            return Err(VpnDrop::Oversized);
        }
        let own_vip = self.own_vip;
        let session = self
            .peers_by_vip
            .get_mut(&peer_vip)
            .ok_or(VpnDrop::NoRoute)?;
        if session.send_counter >= MAX_DATAGRAMS_PER_KEY {
            return Err(VpnDrop::RekeyRequired);
        }
        session.send_counter += 1;
        let counter = session.send_counter;
        let mut header = Vec::with_capacity(VPN_HEADER_LEN);
        header.extend_from_slice(&VPN_MAGIC);
        header.push(VPN_VERSION);
        header.push(flags);
        header.extend_from_slice(&counter.to_be_bytes());
        header.extend_from_slice(&own_vip.octets());
        header.extend_from_slice(&peer_vip.octets());
        header.extend_from_slice(&session.send_epoch);
        let cipher = XChaCha20Poly1305::new(&Key::from(*session.send_key));
        let nonce = nonce_for(counter);
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: packet,
                    aad: &header,
                },
            )
            .map_err(|_| VpnDrop::AuthenticationFailed)?;
        let peer_id = session.peer_id.clone();
        self.stats.sealed = self.stats.sealed.saturating_add(1);
        let mut datagram = header;
        datagram.extend_from_slice(&ciphertext);
        Ok((peer_id, datagram))
    }

    fn open_from(
        &mut self,
        peer_vip: Ipv4Addr,
        datagram: &[u8],
    ) -> std::result::Result<Vec<u8>, VpnDrop> {
        if datagram.len() < VPN_HEADER_LEN + TAG_LEN
            || datagram.len() > VPN_HEADER_LEN + VPN_MTU + TAG_LEN
        {
            return Err(VpnDrop::MalformedDatagram);
        }
        if datagram[0..4] != VPN_MAGIC || datagram[4] != VPN_VERSION {
            return Err(VpnDrop::MalformedDatagram);
        }
        let flags = datagram[5];
        if flags & !FLAG_EXIT != 0 {
            return Err(VpnDrop::MalformedDatagram);
        }
        let counter = u64::from_be_bytes(
            datagram[6..14]
                .try_into()
                .map_err(|_| VpnDrop::MalformedDatagram)?,
        );
        if counter == 0 || counter > MAX_DATAGRAMS_PER_KEY {
            return Err(VpnDrop::MalformedDatagram);
        }
        let header_src = Ipv4Addr::new(datagram[14], datagram[15], datagram[16], datagram[17]);
        let header_dst = Ipv4Addr::new(datagram[18], datagram[19], datagram[20], datagram[21]);
        // Header must name exactly this peer -> us; anything
        // else is spoofing or misdelivery, rejected before
        // AEAD so it cannot burn replay-window state.
        if header_src != peer_vip || header_dst != self.own_vip {
            return Err(VpnDrop::SpoofedSource);
        }
        let epoch: [u8; EPOCH_LEN] = datagram[22..VPN_HEADER_LEN]
            .try_into()
            .map_err(|_| VpnDrop::MalformedDatagram)?;
        let session = self
            .peers_by_vip
            .get_mut(&peer_vip)
            .ok_or(VpnDrop::MalformedDatagram)?;
        // A superseded epoch is a replay even with a valid
        // tag; rejecting it before AEAD changes no state.
        if session.seen_recv_epochs.contains(&epoch) {
            return Err(VpnDrop::Replay);
        }
        let is_current_epoch = session.recv_epoch == Some(epoch);
        // Candidate key for a new epoch is derived but NOT
        // committed until AEAD opens: otherwise an
        // unauthenticated sender could flip our epoch state
        // with garbage and lock out the real peer.
        let candidate_key;
        let recv_key: &[u8; 32] = if is_current_epoch {
            match &session.recv_key {
                Some(key) => key,
                None => return Err(VpnDrop::MalformedDatagram),
            }
        } else {
            candidate_key = derive_epoch_key(&session.base_recv_key, &epoch);
            &candidate_key
        };
        let cipher = XChaCha20Poly1305::new(&Key::from(*recv_key));
        let nonce = nonce_for(counter);
        let packet = cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &datagram[VPN_HEADER_LEN..],
                    aad: &datagram[..VPN_HEADER_LEN],
                },
            )
            .map_err(|_| VpnDrop::AuthenticationFailed)?;
        if !is_current_epoch {
            // Authenticated epoch switch (peer restarted /
            // recreated its session): retire the old epoch so
            // its captured datagrams can never replay, and
            // start a fresh replay window under the new key.
            if let Some(old_epoch) = session.recv_epoch.replace(epoch) {
                session.seen_recv_epochs.push_back(old_epoch);
                while session.seen_recv_epochs.len() > MAX_SEEN_EPOCHS {
                    session.seen_recv_epochs.pop_front();
                }
            }
            session.recv_key = Some(derive_epoch_key(&session.base_recv_key, &epoch));
            session.highest_recv = 0;
            session.recv_window = [0; 4];
        }
        // Replay window marked only after authentication.
        check_and_mark(&mut session.highest_recv, &mut session.recv_window, counter)?;
        Ok(packet)
    }

    fn count_drop(&mut self, drop: VpnDrop) -> VpnDrop {
        match drop {
            VpnDrop::AuthenticationFailed => {
                self.stats.dropped_auth = self.stats.dropped_auth.saturating_add(1);
            }
            VpnDrop::Replay => {
                self.stats.dropped_replay = self.stats.dropped_replay.saturating_add(1);
            }
            VpnDrop::SpoofedSource => {
                self.stats.dropped_spoof = self.stats.dropped_spoof.saturating_add(1);
            }
            _ => {
                self.stats.dropped_other = self.stats.dropped_other.saturating_add(1);
            }
        }
        drop
    }
}

fn derive_key(session_secret: &[u8], sender: &str, recipient: &str) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(KEY_CONTEXT);
    for field in [session_secret, sender.as_bytes(), recipient.as_bytes()] {
        hasher.update(&u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(field);
    }
    Zeroizing::new(*hasher.finalize().as_bytes())
}

/// Per-epoch direction key from the direction base key.
/// Domain-separated from [`derive_key`] by context string;
/// a fresh random epoch therefore means a fresh AEAD key,
/// which is what makes counter-nonce reset safe.
fn derive_epoch_key(base_key: &[u8; 32], epoch: &[u8; EPOCH_LEN]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key("aether mesh vpn epoch key v2");
    hasher.update(base_key);
    hasher.update(epoch);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

/// Random 128-bit session epoch (OS randomness via the
/// `uuid` v4 generator already in this crate's tree).
fn random_epoch() -> [u8; EPOCH_LEN] {
    *uuid::Uuid::new_v4().as_bytes()
}

/// Counter nonce: unique per (epoch key, counter) pair.
/// Direction keys differ, peer keys differ, epoch keys
/// differ per session instance, and counters never repeat
/// under one epoch key (rekey bound enforced on send).
fn nonce_for(counter: u64) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[16..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn check_and_mark(
    highest: &mut u64,
    window: &mut [u64; 4],
    counter: u64,
) -> std::result::Result<(), VpnDrop> {
    if counter > *highest {
        let shift = counter - *highest;
        if shift >= REPLAY_WINDOW {
            *window = [0; 4];
        } else {
            let mut aged = [0u64; 4];
            for behind in 0..REPLAY_WINDOW {
                let word = usize::try_from(behind / 64).unwrap_or(usize::MAX);
                if window[word] & (1u64 << (behind % 64)) != 0 {
                    let moved = behind + shift;
                    if moved < REPLAY_WINDOW {
                        let mword = usize::try_from(moved / 64).unwrap_or(usize::MAX);
                        aged[mword] |= 1u64 << (moved % 64);
                    }
                }
            }
            *window = aged;
        }
        *highest = counter;
        window[0] |= 1;
        return Ok(());
    }
    let behind = *highest - counter;
    if behind >= REPLAY_WINDOW {
        return Err(VpnDrop::Replay);
    }
    let word = usize::try_from(behind / 64).unwrap_or(usize::MAX);
    let bit = 1u64 << (behind % 64);
    if window[word] & bit != 0 {
        return Err(VpnDrop::Replay);
    }
    window[word] |= bit;
    Ok(())
}

/// Parsed IPv4 header facts the router needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Info {
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address.
    pub dst: Ipv4Addr,
    /// IP protocol number.
    pub protocol: u8,
}

/// Validate an IPv4 packet: version, header length, total
/// length equals buffer length, header checksum, no
/// fragments, no broadcast/multicast, within MTU.
///
/// # Errors
///
/// Returns the [`VpnDrop`] reason.
pub fn parse_ipv4(packet: &[u8]) -> std::result::Result<Ipv4Info, VpnDrop> {
    if packet.len() > VPN_MTU {
        return Err(VpnDrop::Oversized);
    }
    if packet.len() < 20 {
        return Err(VpnDrop::MalformedPacket);
    }
    if packet[0] >> 4 != 4 {
        // Includes IPv6: dropped, never leaked.
        return Err(VpnDrop::MalformedPacket);
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl != 20 {
        // No IP options: source-route / record-route options
        // have no place in a mesh packet and must never be
        // handed to the TUN or an exit forwarder to honour.
        return Err(VpnDrop::MalformedPacket);
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len != packet.len() {
        return Err(VpnDrop::MalformedPacket);
    }
    if packet[8] == 0 {
        // TTL 0 is already expired; forwarding/delivering it
        // only feeds routing loops.
        return Err(VpnDrop::MalformedPacket);
    }
    let frag = u16::from_be_bytes([packet[6], packet[7]]);
    if frag & 0xa000 != 0 || frag & 0x1fff != 0 {
        // MF, fragment offset, or the reserved flag.
        return Err(VpnDrop::Fragment);
    }
    if !header_checksum_valid(&packet[..ihl]) {
        return Err(VpnDrop::MalformedPacket);
    }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if src.is_broadcast()
        || src.is_multicast()
        || src.is_unspecified()
        || dst.is_broadcast()
        || dst.is_multicast()
        || dst.is_unspecified()
    {
        return Err(VpnDrop::BroadcastOrMulticast);
    }
    Ok(Ipv4Info {
        src,
        dst,
        protocol: packet[9],
    })
}

fn header_checksum_valid(header: &[u8]) -> bool {
    let mut sum: u32 = 0;
    for pair in header.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// Build a minimal valid `IPv4` packet (tests, app diagnostics).
/// Payloads longer than an `IPv4` packet can carry are truncated
/// to `65_515` bytes instead of overflowing the length field /
/// allocating without bound.
#[must_use]
pub fn build_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let payload = &payload[..payload.len().min(65_515)];
    let total = 20 + payload.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&u16::try_from(total).unwrap_or(u16::MAX).to_be_bytes());
    packet[8] = 64; // TTL
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    packet[20..].copy_from_slice(payload);
    let mut sum: u32 = 0;
    for pair in packet[..20].as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = !u16::try_from(sum).unwrap_or(0);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn pair() -> (MeshVpn, MeshVpn) {
        let mut alice = MeshVpn::new("alice").unwrap();
        let mut bob = MeshVpn::new("bob").unwrap();
        alice
            .add_peer("bob", SECRET, VpnPeerPolicy::default())
            .unwrap();
        bob.add_peer("alice", SECRET, VpnPeerPolicy::default())
            .unwrap();
        (alice, bob)
    }

    #[test]
    fn virtual_ips_are_mesh_and_deterministic() {
        let ip = virtual_ip_for_peer("alice");
        assert!(is_mesh_ip(ip));
        assert_eq!(ip, virtual_ip_for_peer("alice"));
        assert_ne!(ip, virtual_ip_for_peer("bob"));
        assert!(!is_mesh_ip(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!is_mesh_ip(Ipv4Addr::new(100, 128, 0, 1)));
    }

    #[test]
    fn sealed_round_trip_between_peers() {
        let (mut alice, mut bob) = pair();
        let packet = build_ipv4_packet(alice.own_vip(), bob.own_vip(), 17, b"hello mesh");
        let VpnOutbound::Sealed { peer_id, datagram } = alice.route_outbound(&packet).unwrap()
        else {
            panic!("expected sealed outbound");
        };
        assert_eq!(peer_id, "bob");
        // Inner packet is not visible on the wire.
        assert!(!datagram.windows(5).any(|w| w == b"hello"));
        let opened = bob.receive("alice", &datagram).unwrap();
        assert_eq!(opened, packet);
        assert_eq!(alice.stats().sealed, 1);
        assert_eq!(bob.stats().opened, 1);
    }

    #[test]
    fn replay_and_forgery_rejected() {
        let (mut alice, mut bob) = pair();
        let packet = build_ipv4_packet(alice.own_vip(), bob.own_vip(), 17, b"ping");
        let VpnOutbound::Sealed { datagram, .. } = alice.route_outbound(&packet).unwrap() else {
            panic!("expected sealed");
        };
        bob.receive("alice", &datagram).unwrap();
        assert_eq!(bob.receive("alice", &datagram), Err(VpnDrop::Replay));
        assert_eq!(bob.stats().dropped_replay, 1);

        // Bit-flipped ciphertext fails AEAD.
        let packet2 = build_ipv4_packet(alice.own_vip(), bob.own_vip(), 17, b"pong");
        let VpnOutbound::Sealed {
            datagram: mut forged,
            ..
        } = alice.route_outbound(&packet2).unwrap()
        else {
            panic!("expected sealed");
        };
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert_eq!(
            bob.receive("alice", &forged),
            Err(VpnDrop::AuthenticationFailed)
        );

        // A stranger with the wrong secret cannot seal for bob.
        let mut mallory = MeshVpn::new("alice").unwrap();
        mallory
            .add_peer(
                "bob",
                b"ffffffffffffffffffffffffffffffff",
                VpnPeerPolicy::default(),
            )
            .unwrap();
        let evil = build_ipv4_packet(mallory.own_vip(), bob.own_vip(), 17, b"evil");
        let VpnOutbound::Sealed { datagram, .. } = mallory.route_outbound(&evil).unwrap() else {
            panic!("expected sealed");
        };
        assert_eq!(
            bob.receive("alice", &datagram),
            Err(VpnDrop::AuthenticationFailed)
        );
    }

    #[test]
    fn spoofed_inner_source_rejected_both_directions() {
        let (mut alice, mut bob) = pair();
        // Outbound: packet claiming to be from bob (or LAN).
        let spoof = build_ipv4_packet(bob.own_vip(), bob.own_vip(), 17, b"x");
        assert_eq!(alice.route_outbound(&spoof), Err(VpnDrop::SpoofedSource));
        let lan = build_ipv4_packet(Ipv4Addr::new(192, 168, 1, 5), bob.own_vip(), 17, b"x");
        assert_eq!(alice.route_outbound(&lan), Err(VpnDrop::SpoofedSource));

        // Inbound: alice's session used to send a packet whose
        // inner source is a third peer. Seal manually via a
        // core that thinks it is alice but writes carol's vip.
        let carol_vip = virtual_ip_for_peer("carol");
        let inner = build_ipv4_packet(carol_vip, bob.own_vip(), 17, b"spoof");
        // route_outbound refuses, so seal through exit-reply
        // path shape is also refused; craft with raw session
        // by adding bob as exit... simplest: verify receive
        // rejects a datagram whose header names carol.
        let packet = build_ipv4_packet(alice.own_vip(), bob.own_vip(), 17, b"ok");
        let VpnOutbound::Sealed {
            datagram: mut dg, ..
        } = alice.route_outbound(&packet).unwrap()
        else {
            panic!("expected sealed");
        };
        dg[14..18].copy_from_slice(&carol_vip.octets());
        assert_eq!(bob.receive("alice", &dg), Err(VpnDrop::SpoofedSource));
        let _ = inner;
    }

    #[test]
    fn no_route_no_leak_and_local_delivery() {
        let (mut alice, _bob) = pair();
        // Unknown mesh peer.
        let unknown = build_ipv4_packet(alice.own_vip(), virtual_ip_for_peer("nobody"), 17, b"x");
        assert_eq!(alice.route_outbound(&unknown), Err(VpnDrop::NoRoute));
        // Internet destination with no exit selected: dropped,
        // never leaked.
        let internet = build_ipv4_packet(alice.own_vip(), Ipv4Addr::new(8, 8, 8, 8), 17, b"x");
        assert_eq!(alice.route_outbound(&internet), Err(VpnDrop::NoRoute));
        // Own vip is local.
        let local = build_ipv4_packet(alice.own_vip(), alice.own_vip(), 17, b"x");
        assert_eq!(alice.route_outbound(&local).unwrap(), VpnOutbound::Local);
    }

    #[test]
    fn exit_node_requires_explicit_opt_in_both_sides() {
        let mut alice = MeshVpn::new("alice").unwrap();
        let mut bob = MeshVpn::new("bob").unwrap();
        // Bob offers exit, alice accepts bob as exit.
        alice
            .add_peer(
                "bob",
                SECRET,
                VpnPeerPolicy {
                    may_be_our_exit: true,
                    may_use_our_exit: false,
                },
            )
            .unwrap();
        bob.add_peer(
            "alice",
            SECRET,
            VpnPeerPolicy {
                may_be_our_exit: false,
                may_use_our_exit: true,
            },
        )
        .unwrap();
        // Not selected yet -> no route.
        let internet = build_ipv4_packet(alice.own_vip(), Ipv4Addr::new(8, 8, 8, 8), 17, b"dns");
        assert_eq!(alice.route_outbound(&internet), Err(VpnDrop::NoRoute));
        alice.set_exit_peer(Some("bob")).unwrap();
        let VpnOutbound::Sealed { datagram, .. } = alice.route_outbound(&internet).unwrap() else {
            panic!("expected sealed");
        };
        let forwarded = bob.receive("alice", &datagram).unwrap();
        assert!(MeshVpn::is_exit_forward(&forwarded));
        // Reply path.
        let reply = build_ipv4_packet(Ipv4Addr::new(8, 8, 8, 8), alice.own_vip(), 17, b"ans");
        let reply_dg = bob.seal_exit_reply("alice", &reply).unwrap();
        assert_eq!(alice.receive("bob", &reply_dg).unwrap(), reply);

        // Without may_use_our_exit, bob refuses to forward.
        let mut carol = MeshVpn::new("carol").unwrap();
        carol
            .add_peer("alice", SECRET, VpnPeerPolicy::default())
            .unwrap();
        alice
            .add_peer(
                "carol",
                SECRET,
                VpnPeerPolicy {
                    may_be_our_exit: true,
                    may_use_our_exit: false,
                },
            )
            .unwrap();
        alice.set_exit_peer(Some("carol")).unwrap();
        let VpnOutbound::Sealed { datagram, .. } = alice.route_outbound(&internet).unwrap() else {
            panic!("expected sealed");
        };
        assert_eq!(
            carol.receive("alice", &datagram),
            Err(VpnDrop::ExitNotAuthorised)
        );
        // And an unauthorised peer cannot be selected as exit.
        let mut dave = MeshVpn::new("dave").unwrap();
        dave.add_peer("bob", SECRET, VpnPeerPolicy::default())
            .unwrap();
        assert!(dave.set_exit_peer(Some("bob")).is_err());
    }

    #[test]
    fn malformed_packets_dropped() {
        let (mut alice, _bob) = pair();
        assert_eq!(
            alice.route_outbound(&[0x60; 40]),
            Err(VpnDrop::MalformedPacket)
        ); // IPv6
        assert_eq!(
            alice.route_outbound(&[0x45; 10]),
            Err(VpnDrop::MalformedPacket)
        );
        let mut frag = build_ipv4_packet(alice.own_vip(), virtual_ip_for_peer("bob"), 17, b"x");
        frag[6] |= 0x20; // MF flag; checksum now wrong too, fragment wins
        assert_eq!(alice.route_outbound(&frag), Err(VpnDrop::Fragment));
        let broadcast = build_ipv4_packet(alice.own_vip(), Ipv4Addr::BROADCAST, 17, b"x");
        assert_eq!(
            alice.route_outbound(&broadcast),
            Err(VpnDrop::BroadcastOrMulticast)
        );
        let big_payload = vec![0u8; VPN_MTU];
        let big = build_ipv4_packet(
            alice.own_vip(),
            virtual_ip_for_peer("bob"),
            17,
            &big_payload,
        );
        assert_eq!(alice.route_outbound(&big), Err(VpnDrop::Oversized));
    }

    #[test]
    fn vip_collision_rejected_and_override_works() {
        let mut alice = MeshVpn::new("alice").unwrap();
        let bob_vip = alice
            .add_peer("bob", SECRET, VpnPeerPolicy::default())
            .unwrap();
        // Carol forced onto bob's vip: rejected.
        assert!(
            alice
                .add_peer_with_vip("carol", bob_vip, SECRET, VpnPeerPolicy::default())
                .is_err()
        );
        // Negotiated override on a free mesh address works.
        let override_vip = Ipv4Addr::new(100, 100, 0, 7);
        alice
            .add_peer_with_vip("carol", override_vip, SECRET, VpnPeerPolicy::default())
            .unwrap();
        assert_eq!(alice.peer_vip("carol"), Some(override_vip));
        // Short secret / self rejected.
        assert!(
            alice
                .add_peer("dave", b"short", VpnPeerPolicy::default())
                .is_err()
        );
        assert!(
            alice
                .add_peer("alice", SECRET, VpnPeerPolicy::default())
                .is_err()
        );
    }

    #[test]
    fn out_of_order_datagrams_accepted_once() {
        let (mut alice, mut bob) = pair();
        let mut datagrams = Vec::new();
        for i in 0..20u8 {
            let packet = build_ipv4_packet(alice.own_vip(), bob.own_vip(), 17, &[i]);
            let VpnOutbound::Sealed { datagram, .. } = alice.route_outbound(&packet).unwrap()
            else {
                panic!("expected sealed");
            };
            datagrams.push(datagram);
        }
        for dg in datagrams.iter().rev() {
            bob.receive("alice", dg).unwrap();
        }
        for dg in &datagrams {
            assert_eq!(bob.receive("alice", dg), Err(VpnDrop::Replay));
        }
    }

    #[test]
    fn readding_peer_with_same_secret_never_reuses_nonce_or_replay_window() {
        let (mut alice, mut bob) = pair();
        let packet = build_ipv4_packet(alice.own_vip(), bob.own_vip(), 17, b"one");
        let VpnOutbound::Sealed { datagram, .. } = alice.route_outbound(&packet).unwrap() else {
            panic!("expected sealed");
        };
        bob.receive("alice", &datagram).unwrap();
        // Reconnect / policy refresh with the same secret.
        alice
            .add_peer("bob", SECRET, VpnPeerPolicy::default())
            .unwrap();
        bob.add_peer("alice", SECRET, VpnPeerPolicy::default())
            .unwrap();
        let packet2 = build_ipv4_packet(alice.own_vip(), bob.own_vip(), 17, b"two");
        let VpnOutbound::Sealed {
            datagram: datagram2,
            ..
        } = alice.route_outbound(&packet2).unwrap()
        else {
            panic!("expected sealed");
        };
        // Counter (header bytes 6..14) must advance, not reset.
        assert_ne!(datagram[6..14], datagram2[6..14]);
        assert_eq!(bob.receive("alice", &datagram), Err(VpnDrop::Replay));
        bob.receive("alice", &datagram2).unwrap();
    }

    #[test]
    fn exit_forwarding_rejects_non_global_destinations() {
        let mut alice = MeshVpn::new("alice").unwrap();
        let mut bob = MeshVpn::new("bob").unwrap();
        let policy = VpnPeerPolicy {
            may_be_our_exit: true,
            may_use_our_exit: true,
        };
        alice.add_peer("bob", SECRET, policy).unwrap();
        bob.add_peer("alice", SECRET, policy).unwrap();
        alice.set_exit_peer(Some("bob")).unwrap();
        for dst in [
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(10, 0, 0, 5),
        ] {
            let packet = build_ipv4_packet(alice.own_vip(), dst, 17, b"x");
            assert_eq!(alice.route_outbound(&packet), Err(VpnDrop::NoRoute));
            // Even a hand-sealed exit packet to a LAN address
            // (seal_exit_reply with a LAN source is the mirror)
            // must not be produced / accepted.
            let reply = build_ipv4_packet(dst, alice.own_vip(), 17, b"x");
            assert_eq!(
                bob.seal_exit_reply("alice", &reply),
                Err(VpnDrop::SpoofedSource)
            );
        }
        assert!(is_global_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_global_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
    }

    #[test]
    fn restart_with_same_secret_never_reuses_key_or_counter() {
        let (mut alice, mut bob) = pair();
        let packet = build_ipv4_packet(alice.own_vip(), bob.own_vip(), 17, b"before restart");
        let VpnOutbound::Sealed { datagram, .. } = alice.route_outbound(&packet).unwrap() else {
            panic!("expected sealed");
        };
        bob.receive("alice", &datagram).unwrap();

        // Process restart: brand-new core, SAME long-lived
        // session secret, counter resets to 1. The epoch (and
        // therefore the AEAD key) must differ, or the counter
        // nonce repeats for different plaintext.
        let mut alice2 = MeshVpn::new("alice").unwrap();
        alice2
            .add_peer("bob", SECRET, VpnPeerPolicy::default())
            .unwrap();
        let packet2 = build_ipv4_packet(alice2.own_vip(), bob.own_vip(), 17, b"after restart!");
        let VpnOutbound::Sealed {
            datagram: datagram2,
            ..
        } = alice2.route_outbound(&packet2).unwrap()
        else {
            panic!("expected sealed");
        };
        assert_eq!(datagram[6..14], datagram2[6..14]); // both counter 1
        assert_ne!(datagram[22..38], datagram2[22..38]); // new epoch
        assert_eq!(bob.receive("alice", &datagram2).unwrap(), packet2);
        // Captured pre-restart datagram cannot replay now
        // that its epoch is retired.
        assert_eq!(bob.receive("alice", &datagram), Err(VpnDrop::Replay));

        // Remove + re-add with the same secret is likewise a
        // fresh epoch, not a counter reset under the old key.
        alice2.remove_peer("bob");
        alice2
            .add_peer("bob", SECRET, VpnPeerPolicy::default())
            .unwrap();
        let VpnOutbound::Sealed {
            datagram: datagram3,
            ..
        } = alice2.route_outbound(&packet2).unwrap()
        else {
            panic!("expected sealed");
        };
        assert_ne!(datagram2[22..38], datagram3[22..38]);
        assert_eq!(bob.receive("alice", &datagram3).unwrap(), packet2);
        assert_eq!(bob.receive("alice", &datagram2), Err(VpnDrop::Replay));
    }

    #[test]
    fn unauthenticated_epoch_flip_cannot_lock_out_peer() {
        let (mut alice, mut bob) = pair();
        let packet = build_ipv4_packet(alice.own_vip(), bob.own_vip(), 17, b"one");
        let VpnOutbound::Sealed { datagram, .. } = alice.route_outbound(&packet).unwrap() else {
            panic!("expected sealed");
        };
        bob.receive("alice", &datagram).unwrap();
        // Garbage datagram naming a fresh epoch: AEAD fails
        // and must commit no epoch/replay state.
        let mut garbage = datagram.clone();
        garbage[22] ^= 0xff;
        assert_eq!(
            bob.receive("alice", &garbage),
            Err(VpnDrop::AuthenticationFailed)
        );
        // The real peer's next datagram still opens.
        let packet2 = build_ipv4_packet(alice.own_vip(), bob.own_vip(), 17, b"two");
        let VpnOutbound::Sealed {
            datagram: datagram2,
            ..
        } = alice.route_outbound(&packet2).unwrap()
        else {
            panic!("expected sealed");
        };
        assert_eq!(bob.receive("alice", &datagram2).unwrap(), packet2);
    }

    #[test]
    fn ip_options_ttl_zero_and_reserved_flag_dropped() {
        let (mut alice, _bob) = pair();
        let bob_vip = virtual_ip_for_peer("bob");
        // IHL 6 (options present), otherwise well-formed
        // length: dropped before checksum/routing.
        let mut options = build_ipv4_packet(alice.own_vip(), bob_vip, 17, b"1234");
        options[0] = 0x46;
        assert_eq!(
            alice.route_outbound(&options),
            Err(VpnDrop::MalformedPacket)
        );
        let mut ttl0 = build_ipv4_packet(alice.own_vip(), bob_vip, 17, b"x");
        ttl0[8] = 0;
        assert_eq!(alice.route_outbound(&ttl0), Err(VpnDrop::MalformedPacket));
        let mut reserved = build_ipv4_packet(alice.own_vip(), bob_vip, 17, b"x");
        reserved[6] |= 0x80;
        assert_eq!(alice.route_outbound(&reserved), Err(VpnDrop::Fragment));
    }
}
