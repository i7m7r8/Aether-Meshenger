//! Mesh VPN core: virtual-IP routing over the existing P2P transport.
//!
//! Drop-in target: new `crates/aether-vpn/` (or
//! `aether-messaging/src/mesh_vpn.rs` for v1). Std-only core so it
//! tests standalone; platform glue is separate and unavoidable:
//!
//! ANDROID (required, not in tree today — no `VpnService`, no
//! `BIND_VPN_SERVICE` in AndroidManifest.xml):
//!   java/org/aether/MeshVpnService.java extends android.net.VpnService
//!     Builder().setSession("Aether Mesh").setMtu(1280)
//!       .`addAddress(virtual_ip`, 32).addRoute("100.64.0.0", 10)
//!       .`addDnsServer(..optional..).establish()` -> `ParcelFileDescriptor`
//!     pass fd to Rust via JNI (android.rs pattern); user consent via
//!     `VpnService.prepare()` activity result. Manifest:
//!     <service android:name="org.aether.MeshVpnService"
//!       android:permission="android.permission.BIND_VPN_SERVICE"
//!       android:exported="true"><intent-filter>
//!       <action android:name="android.net.VpnService"/></intent-filter>
//!       </service>  + `FOREGROUND_SERVICE` permission (already present).
//!   Rust loop: read IP packet from TUN fd -> `route_packet()` ->
//!   `encapsulate()` -> `Node::send_to(peer_addr`, frame) (aether-p2p);
//!   incoming frame -> `decapsulate()` -> write packet to TUN fd.
//!   Exclude own app from VPN (addDisallowedApplication) or the P2P
//!   sockets loop into the TUN. This is the #1 integration bug.
//! DESKTOP: tun device via `tun` crate / /dev/net/tun (`root/CAP_NET_ADMIN`).
//!
//! Honest limits (UI copy must say these):
//! - Mesh = reach *peers* by virtual IP (100.64.0.0/10 CGNAT range),
//!   NOT an internet-exit VPN. Exit-node mode (peer forwards to
//!   internet) is opt-in per peer, off by default, and that peer
//!   sees destination IPs — never enable silently.
//! - Both-sides-hard-CGNAT still needs a relay path (iroh relay
//!   opt-in / peer relay); VPN does not magically fix NAT.
//! - Throughput = P2P transport throughput; MTU 1280 avoids
//!   fragmentation over QUIC datagrams/streams.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

pub const VPN_MAGIC: &[u8; 4] = b"AVPN";
pub const VPN_VERSION: u8 = 1;
pub const TUN_MTU: usize = 1280;
/// Header: magic(4) ver(1) flags(1) src(4) dst(4) = 14 bytes.
pub const HEADER_LEN: usize = 14;
pub const FLAG_EXIT_NODE: u8 = 0x01;

/// Deterministic virtual IP from peer id (FNV-1a over the id string,
/// mapped into 100.64.0.0/10, avoiding network/broadcast-ish .0/.255
/// in the last octet). Collisions: caller checks `RouteTable::insert`
/// result and, on collision, both sides must use the negotiated
/// override from the handshake (see `assign_with_collision_check`).
#[must_use]
pub fn virtual_ip_for_peer(peer_id: &str) -> Ipv4Addr {
    let mut hash: u32 = 0x811c_9dc5;
    for b in peer_id.bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    // 100.64.0.0/10 host bits = 22 bits.
    let host = hash & 0x003f_ffff;
    let mut octets = [
        100u8,
        64 | ((host >> 16) as u8 & 0x3f),
        u8::try_from((host >> 8) & 0xff).unwrap_or(0),
        u8::try_from(host & 0xff).unwrap_or(1),
    ];
    if octets[3] == 0 {
        octets[3] = 1;
    }
    if octets[3] == 255 {
        octets[3] = 254;
    }
    Ipv4Addr::from(octets)
}

#[must_use]
pub fn is_mesh_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRoute {
    pub peer_id: String,
    pub virtual_ip: Ipv4Addr,
    /// Peer agreed to forward non-mesh traffic to the internet.
    pub exit_node: bool,
}

#[derive(Clone, Debug, Default)]
pub struct RouteTable {
    by_ip: BTreeMap<Ipv4Addr, PeerRoute>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteDecision {
    /// Deliver to this peer over P2P.
    Peer(String),
    /// Non-mesh dst and an exit node is selected: tunnel via it.
    ExitVia(String),
    /// Our own virtual IP: write back / handle locally.
    Local,
    /// No route: drop (count it; never leak to real network).
    Drop(&'static str),
}

impl RouteTable {
    /// Insert; Err(existing peer) on virtual-IP collision.
    /// # Errors
    /// Returns an error on virtual-IP collision with another peer.
    pub fn insert(&mut self, route: PeerRoute) -> Result<(), String> {
        if let Some(existing) = self.by_ip.get(&route.virtual_ip) {
            if existing.peer_id != route.peer_id {
                return Err(existing.peer_id.clone());
            }
        }
        self.by_ip.insert(route.virtual_ip, route);
        Ok(())
    }
    pub fn remove_peer(&mut self, peer_id: &str) {
        self.by_ip.retain(|_, r| r.peer_id != peer_id);
    }
    #[must_use]
    pub fn route(&self, dst: Ipv4Addr, own_ip: Ipv4Addr, exit_peer: Option<&str>) -> RouteDecision {
        if dst == own_ip {
            return RouteDecision::Local;
        }
        if let Some(r) = self.by_ip.get(&dst) {
            return RouteDecision::Peer(r.peer_id.clone());
        }
        if is_mesh_ip(dst) {
            return RouteDecision::Drop("unknown mesh peer");
        }
        match exit_peer {
            Some(peer)
                if self
                    .by_ip
                    .values()
                    .any(|r| r.peer_id == peer && r.exit_node) =>
            {
                RouteDecision::ExitVia(peer.to_string())
            }
            _ => RouteDecision::Drop("no exit node selected"),
        }
    }
}

/// Parse dst IPv4 from a raw TUN packet (None = not IPv4 / truncated).
#[must_use]
pub fn packet_dst_ipv4(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    Some(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ))
}
#[must_use]
pub fn packet_src_ipv4(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    Some(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ))
}

#[must_use]
pub fn encapsulate(src: Ipv4Addr, dst: Ipv4Addr, exit: bool, packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() > TUN_MTU {
        return None; // caller must rely on TUN MTU; never fragment here
    }
    let mut out = Vec::with_capacity(HEADER_LEN + packet.len());
    out.extend_from_slice(VPN_MAGIC);
    out.push(VPN_VERSION);
    out.push(if exit { FLAG_EXIT_NODE } else { 0 });
    out.extend_from_slice(&src.octets());
    out.extend_from_slice(&dst.octets());
    out.extend_from_slice(packet);
    Some(out)
}

/// Validate + unwrap. `expected_src` is the authenticated P2P sender's
/// virtual IP: a peer may only send packets *from itself* (anti-spoof),
/// unless it is our selected exit node returning internet traffic.
#[must_use]
pub fn decapsulate(
    frame: &[u8],
    expected_src: Ipv4Addr,
    from_exit_node: bool,
) -> Option<(Ipv4Addr, Ipv4Addr, bool, &[u8])> {
    if frame.len() < HEADER_LEN + 20 || &frame[0..4] != VPN_MAGIC || frame[4] != VPN_VERSION {
        return None;
    }
    let exit = frame[5] & FLAG_EXIT_NODE != 0;
    let src = Ipv4Addr::new(frame[6], frame[7], frame[8], frame[9]);
    let dst = Ipv4Addr::new(frame[10], frame[11], frame[12], frame[13]);
    let packet = &frame[HEADER_LEN..];
    // Inner packet must agree with the header (no header/payload swap).
    if packet_src_ipv4(packet) != Some(src) || packet_dst_ipv4(packet) != Some(dst) {
        return None;
    }
    if src != expected_src && !from_exit_node {
        return None; // spoofed source
    }
    Some((src, dst, exit, packet))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p
    }

    #[test]
    fn virtual_ips_are_mesh_and_deterministic() {
        let a = virtual_ip_for_peer("peer-alice");
        assert_eq!(a, virtual_ip_for_peer("peer-alice"));
        assert!(is_mesh_ip(a));
        assert!(!is_mesh_ip(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn routing_peer_local_exit_and_drop() {
        let own = virtual_ip_for_peer("me");
        let bob = virtual_ip_for_peer("bob");
        let mut t = RouteTable::default();
        t.insert(PeerRoute {
            peer_id: "bob".into(),
            virtual_ip: bob,
            exit_node: false,
        })
        .unwrap();
        assert_eq!(t.route(bob, own, None), RouteDecision::Peer("bob".into()));
        assert_eq!(t.route(own, own, None), RouteDecision::Local);
        assert!(matches!(
            t.route(Ipv4Addr::new(1, 1, 1, 1), own, None),
            RouteDecision::Drop(_)
        ));
        // Collision is reported, not silently overwritten.
        assert!(t
            .insert(PeerRoute {
                peer_id: "eve".into(),
                virtual_ip: bob,
                exit_node: false
            })
            .is_err());
    }

    #[test]
    fn encapsulate_round_trip_and_spoof_rejected() {
        let src = virtual_ip_for_peer("alice");
        let dst = virtual_ip_for_peer("bob");
        let frame = encapsulate(src, dst, false, &packet(src, dst)).unwrap();
        assert!(decapsulate(&frame, src, false).is_some());
        // Same frame claimed by a different authenticated peer: drop.
        assert!(decapsulate(&frame, dst, false).is_none());
    }
}
