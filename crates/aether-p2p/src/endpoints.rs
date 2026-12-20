//! Endpoint ranking / filtering / caps (NEW FILE: crates/yzchat-p2p/src/endpoints.rs)
//!
//! Kotlin v1.2.0 lessons encoded here:
//! - frag-cap drop killer  -> every size-capped container (pkarr/BEP44
//!   1000-byte DNS packet, invite text, known-peer cache) gets an
//!   explicit cap + shrink-by-dropping-lowest-rank, never silent drop.
//! - port churn            -> one canonical port (42420, same as Kotlin
//!   LAN canonical port); stale ports are ranked last, not unioned forever.
//! - foreign DHT IPs       -> a DHT record is signed (cannot be forged by
//!   a third party), but it can carry the peer's *own* private/loopback/
//!   link-local addresses, which on *our* LAN point at unrelated devices.
//!   Filter by source context before dialing; QUIC/TLS endpoint-id check
//!   prevents impersonation, not multi-second dead-endpoint timeouts.
//! - serial dead endpoints -> cap dial set, best-first order, so iroh's
//!   path selector starts from sane candidates.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

use iroh::{EndpointAddr, TransportAddr};

/// Canonical UDP port for the iroh endpoint (Kotlin parity: 42420).
/// Binding a stable port kills the "7 ephemeral ports" class: DHT
/// records, invites and known-peer entries stay valid across restarts,
/// and a LAN peer can be re-dialed at `LAN_IP:42420` even when mDNS
/// and DHT both miss. Fall back to ephemeral only if taken.
pub const CANONICAL_PORT: u16 = 42420;

/// Max IP addresses considered for one pkarr record / invite.
/// The real ceiling is the BEP44 1000-byte DNS packet
/// (iroh-dns `MAX_DNS_PACKET_SIZE`): publishing shrink-to-fits
/// by dropping lowest-ranked addresses until the packet
/// builds (see `dht.rs`), so a multi-homed device publishes
/// as many of its addresses as physically fit instead of an
/// arbitrary 8. This bound only stops pathological inputs.
pub const MAX_PUBLISHED_ADDRS: usize = 64;

/// Max IP addresses kept in a dial set / known-peer entry.
/// Ranked best-first, so stale ports fall off the end instead
/// of accumulating forever (the port-churn amplifier), while
/// a genuinely multi-homed peer keeps every useful route.
pub const MAX_DIAL_ADDRS: usize = 128;

/// Where an address set came from; decides which scopes are dialable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrSource {
    /// mDNS / same-LAN discovery: private addrs are the point.
    Lan,
    /// Mainline DHT record: loopback/link-local are never us-reachable;
    /// private addrs only help if we share that subnet (checked by caller
    /// via `local_subnets`); global addrs are the WAN path.
    Dht,
    /// Invite / QR / persisted known-peer: user handed it to us; keep
    /// private (same-LAN invite is common), drop loopback unless the
    /// peer is literally this device (tests).
    Invite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Scope {
    GlobalV4 = 0,
    GlobalV6 = 1,
    CgnatV4 = 2,   // 100.64/10: reachable only via hole-punch/relay, still try
    PrivateV4 = 3, // RFC1918
    UlaV6 = 4,     // fc00::/7
    LinkLocal = 5,
    Loopback = 6,
    Unusable = 7, // unspecified, multicast, broadcast, port 0
}

/// IPv4 ranges that are never a peer's dialable address:
/// `0.0.0.0/8` ("this network"), `192.0.0.0/29` (IETF special
/// registry), the three TEST-NET documentation ranges,
/// `198.18.0.0/15` (benchmarking) and `240.0.0.0/4`
/// (reserved, incl. broadcast). Classifying them Global
/// would spend dial timeouts on addresses no peer can own —
/// and a DHT record carrying one is foreign by construction.
fn is_non_global_v4(o: [u8; 4]) -> bool {
    matches!(o, [0 | 240..=255, ..] | [198, 18..=19, ..])
        || matches!(&o[..3], [192, 0, 2] | [198, 51, 100] | [203, 0, 113])
        || matches!(o, [192, 0, 0, 0..=7])
}

fn scope(addr: &SocketAddr) -> Scope {
    if addr.port() == 0 {
        return Scope::Unusable;
    }
    match addr.ip() {
        IpAddr::V4(v4) => {
            if v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_non_global_v4(v4.octets())
            {
                Scope::Unusable
            } else if v4.is_loopback() {
                Scope::Loopback
            } else if v4.is_link_local() {
                Scope::LinkLocal
            } else if v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]) {
                Scope::CgnatV4
            } else if v4.is_private() {
                Scope::PrivateV4
            } else {
                Scope::GlobalV4
            }
        }
        IpAddr::V6(v6) => {
            // An IPv4-mapped address (`::ffff:a.b.c.d`) dials
            // the embedded IPv4 address on a dual-stack
            // socket, so it must classify as that address —
            // otherwise `::ffff:127.0.0.1` / `::ffff:192.168.x`
            // in a DHT record bypass the loopback/foreign-
            // private filters entirely.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return scope(&SocketAddr::from((v4, addr.port())));
            }
            // Other IPv4-embedding forms classify as the
            // embedded address too, or a DHT record could reach
            // loopback/private space through a translator:
            // NAT64 well-known prefix 64:ff9b::/96, local-use
            // NAT64 64:ff9b:1::/48, and IPv4-translated
            // ::ffff:0:0/96 all carry the IPv4 in the last
            // 32 bits.
            let seg = v6.segments();
            if seg[..3] == [0x0064, 0xff9b, 0x0001] {
                // Local-use NAT64: embedding position varies by
                // prefix length, so no last-32-bits reading is
                // trustworthy; it is never a global peer address.
                return Scope::Unusable;
            }
            // ::ffff:0:0/96 is segments [0,0,0,0,0xffff,0];
            // the old check put 0xffff in segment 5, which is
            // the mapped form handled above, so translated
            // addresses classified as global v6.
            let embedded = (seg[..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
                || seg[..6] == [0, 0, 0, 0, 0xffff, 0])
            .then(|| {
                std::net::Ipv4Addr::new(
                    u8::try_from(seg[6] >> 8).unwrap_or(0),
                    u8::try_from(seg[6] & 0xff).unwrap_or(0),
                    u8::try_from(seg[7] >> 8).unwrap_or(0),
                    u8::try_from(seg[7] & 0xff).unwrap_or(0),
                )
            });
            if let Some(v4) = embedded {
                return scope(&SocketAddr::from((v4, addr.port())));
            }
            if seg[..5] == [0, 0, 0, 0, 0] && seg[5] == 0 && seg[6..] != [0, 0] && seg[6..] != [0, 1]
                // ::a.b.c.d IPv4-compatible (deprecated): embeds
                // an IPv4 (possibly loopback/private) that some
                // stacks still route as that IPv4.
                || (seg[0] == 0x2001 && seg[1] == 0)
                // 2001::/32 Teredo: embedded IPv4 is XOR-obfuscated.
                || seg[0] == 0x2002
                // 2002::/16 6to4: embeds an IPv4 in seg[1..3].
                || (seg[0] == 0x2001 && seg[1] == 0x0002)
                // 2001:2::/48 benchmarking.
                || (seg[0] == 0x2001 && matches!(seg[1] & 0xfff0, 0x0010 | 0x0020))
                // 2001:10::/28 + 2001:20::/28 ORCHID.
                || seg[0] == 0x5f00
                // 5f00::/16 SRv6 SIDs, not peer addresses.
                || v6.is_unspecified()
                || v6.is_multicast()
                // 2001:db8::/32 documentation, 100::/64 discard.
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
                || (seg[0] == 0x0100 && seg[1..4] == [0, 0, 0])
            {
                Scope::Unusable
            } else if v6.is_loopback() {
                Scope::Loopback
            } else if (seg[0] & 0xffc0) == 0xfe80 {
                Scope::LinkLocal
            } else if (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfec0 {
                // fc00::/7 ULA; fec0::/10 deprecated site-local
                // ranks with it instead of as global.
                Scope::UlaV6
            } else {
                Scope::GlobalV6
            }
        }
    }
}

/// Normalize an IPv4-mapped IPv6 socket to its IPv4 form, so
/// dedup, same-LAN checks and dialing all see one address.
fn normalize(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(addr, |v4| SocketAddr::from((v4, addr.port()))),
        IpAddr::V4(_) => addr,
    }
}

/// Rank + filter + dedup + cap a socket list for `source`.
/// `local_ipv4` = our own interface `IPv4s` (`discovery::local_ipv4_addrs`);
/// a private DHT addr is kept only when it shares a /24 with one of
/// ours (same-LAN-via-DHT), otherwise it is a foreign-LAN address that
/// would dial a stranger's device and burn the dial timeout.
/// Canonical-port addrs win ties (stable across restarts).
#[must_use]
pub fn rank_addrs(
    addrs: impl IntoIterator<Item = SocketAddr>,
    source: AddrSource,
    local_ipv4: &[std::net::Ipv4Addr],
    cap: usize,
) -> Vec<SocketAddr> {
    // Bound the scan itself: the iterator is untrusted-sized
    // (mDNS address sets, persisted cache entries), and
    // collecting it all before truncating to `cap` would let
    // its length, not `cap`, decide memory use. 4096 examined
    // is far beyond any real address set (dial cap is 128).
    const MAX_RANK_INPUT: usize = 4096;
    let mut seen = HashSet::new();
    // Input order is freshness order (callers put freshest first);
    // it is the final tiebreak so a just-learned address beats a
    // stale one of the same scope/port instead of address luck.
    let mut kept: Vec<(usize, SocketAddr)> = addrs
        .into_iter()
        .take(MAX_RANK_INPUT)
        .map(normalize)
        .enumerate()
        .filter(|(_, a)| seen.insert(*a))
        .filter(|(_, a)| match (source, scope(a)) {
            (_, Scope::Unusable)
            // ULA from the DHT is a foreign LAN's private space
            // exactly like RFC1918 (we have no local-v6 subnet
            // list to prove same-LAN), so it is dropped too;
            // Invite/Lan sources keep it.
            | (AddrSource::Dht, Scope::Loopback | Scope::LinkLocal | Scope::UlaV6)
            | (AddrSource::Invite, Scope::Loopback) => false,
            (AddrSource::Dht, Scope::PrivateV4) => match a.ip() {
                IpAddr::V4(v4) => local_ipv4
                    .iter()
                    .any(|l| l.octets()[..3] == v4.octets()[..3]),
                IpAddr::V6(_) => false,
            },
            _ => true,
        })
        .collect();
    // Same-/24 private = same WiFi: fastest, no NAT hairpin, dial
    // it before any global address. Foreign private (Invite/Lan
    // source only) keeps its low scope rank.
    let rank = |a: &SocketAddr| -> u8 {
        let same_lan = matches!(a.ip(), IpAddr::V4(v4) if v4.is_private()
            && local_ipv4.iter().any(|l| l.octets()[..3] == v4.octets()[..3]));
        if same_lan { 0 } else { scope(a) as u8 + 1 }
    };
    kept.sort_by_key(|(freshness, a)| (rank(a), a.port() != CANONICAL_PORT, *freshness));
    kept.truncate(cap);
    kept.into_iter().map(|(_, a)| a).collect()
}

/// Ranked copy of an `EndpointAddr` (relay URLs preserved, first).
#[must_use]
pub fn rank_endpoint_addr(
    addr: &EndpointAddr,
    source: AddrSource,
    local_ipv4: &[std::net::Ipv4Addr],
) -> EndpointAddr {
    let ranked = rank_addrs(addr.ip_addrs().copied(), source, local_ipv4, MAX_DIAL_ADDRS);
    let mut out = EndpointAddr::new(addr.id);
    // Cap preserved relay URLs: a signed record can carry an
    // arbitrary list, and each is a dial target.
    for relay in addr.relay_urls().take(16) {
        out = out.with_relay_url(relay.clone());
    }
    for socket in ranked {
        out = out.with_ip_addr(socket);
    }
    out
}

/// Addresses to publish: ranked for a *remote* reader, so our loopback/
/// link-local never go in, global first, LAN private kept (same-LAN
/// peer resolving via DHT), capped for the 1000-byte BEP44 packet.
#[must_use]
pub fn publishable_addrs(addr: &EndpointAddr) -> Vec<SocketAddr> {
    // Source=Lan keeps private; scope filter still drops unusable.
    // Loopback/link-local are dropped explicitly: publishing them is
    // the foreign-IP bug from the sender side.
    rank_addrs(
        addr.ip_addrs().copied(),
        AddrSource::Lan,
        &[],
        MAX_PUBLISHED_ADDRS,
    )
    .into_iter()
    .filter(|a| !matches!(scope(a), Scope::Loopback | Scope::LinkLocal))
    .collect()
}

/// Canonical advertised port: the mode (most common) non-zero IPv4 port,
/// preferring `CANONICAL_PORT`. Replaces `discovery::advertise_port`'s
/// "first IPv4 wins", which picks a VPN/CGNAT interface's port when
/// address order changes (port-churn class). Returns 0 only when the
/// endpoint has no IPv4 addr yet — caller must then NOT register mDNS
/// with port 0 (see discovery patch); it must retry after addr change.
#[must_use]
pub fn canonical_advertise_port(addr: &EndpointAddr) -> u16 {
    let mut counts: Vec<(u16, usize)> = Vec::new();
    for socket in addr.ip_addrs().filter(|s| s.is_ipv4() && s.port() != 0) {
        match counts.iter_mut().find(|(p, _)| *p == socket.port()) {
            Some((_, n)) => *n += 1,
            None => counts.push((socket.port(), 1)),
        }
    }
    counts
        .into_iter()
        // Deterministic on ties (smallest port): `max_by_key`
        // alone returns the last maximum, so equal-count ports
        // were chosen by address-set iteration order and could
        // flip between restarts (port churn).
        .max_by_key(|(port, n)| (*port == CANONICAL_PORT, *n, std::cmp::Reverse(*port)))
        .map_or(0, |(port, _)| port)
}

/// Merge fresh addresses ahead of known ones, ranked + capped.
/// Replaces union-forever: stale ports fall off the end instead of
/// accumulating (port-churn amplifier).
#[must_use]
pub fn merge_ranked(
    fresh: impl IntoIterator<Item = SocketAddr>,
    known: impl IntoIterator<Item = SocketAddr>,
    source: AddrSource,
    local_ipv4: &[std::net::Ipv4Addr],
) -> Vec<SocketAddr> {
    rank_addrs(
        fresh.into_iter().chain(known),
        source,
        local_ipv4,
        MAX_DIAL_ADDRS,
    )
}

/// Add a canonical-port variant for every non-canonical address,
/// after the originals. A peer that restarted binds 42420 again,
/// so `known_ip:42420` is often the live socket even when the
/// stored ephemeral port is dead. Ranked dial order still prefers
/// the exact known canonical address; variants are fallbacks.
#[must_use]
pub fn with_canonical_variants(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    // Exact known addresses first, variants after, total still
    // capped at MAX_DIAL_ADDRS: doubling a full dial set to 256
    // would defeat the cap the ranking just applied. Unusable
    // addresses (port 0, multicast, documentation, ...) get no
    // variant — a canonical port must not resurrect them into
    // dialable targets (e.g. `127.0.0.1:0` -> `127.0.0.1:42420`).
    let mut seen: HashSet<SocketAddr> = HashSet::new();
    let mut out: Vec<SocketAddr> = Vec::new();
    for addr in addrs {
        if out.len() >= MAX_DIAL_ADDRS {
            break;
        }
        if seen.insert(*addr) {
            out.push(*addr);
        }
    }
    for addr in addrs {
        if out.len() >= MAX_DIAL_ADDRS {
            break;
        }
        if addr.port() != CANONICAL_PORT && scope(addr) != Scope::Unusable {
            let variant = SocketAddr::new(addr.ip(), CANONICAL_PORT);
            if seen.insert(variant) {
                out.push(variant);
            }
        }
    }
    out
}

/// `TransportAddr` list for `EndpointData`, from ranked sockets.
#[must_use]
pub fn transport_addrs(sockets: &[SocketAddr]) -> Vec<TransportAddr> {
    sockets.iter().map(|s| TransportAddr::Ip(*s)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn dht_foreign_private_and_loopback_dropped_global_kept() {
        // Kotlin diag: LAN 192.168.0.111:42420 + foreign DHT IPs.
        let local = vec!["192.168.0.5".parse().unwrap()];
        let ranked = rank_addrs(
            [
                sa("127.0.0.1:42420"),
                sa("169.254.1.2:42420"),
                sa("10.9.9.9:42420"),       // foreign LAN
                sa("192.168.0.111:42420"),  // same /24: keep
                sa("188.89.110.121:42420"), // global: keep, after LAN
                sa("188.89.110.121:42420"), // dup
                sa("192.168.0.111:0"),      // port 0: drop
            ],
            AddrSource::Dht,
            &local,
            MAX_DIAL_ADDRS,
        );
        // Same-WiFi LAN first (no hairpin), global second.
        assert_eq!(
            ranked,
            vec![sa("192.168.0.111:42420"), sa("188.89.110.121:42420")]
        );
    }

    #[test]
    fn mapped_and_non_global_addrs_do_not_bypass_dht_filter() {
        let local = vec!["192.168.0.5".parse().unwrap()];
        let ranked = rank_addrs(
            [
                sa("[::ffff:127.0.0.1]:42420"),     // mapped loopback
                sa("[::ffff:10.9.9.9]:42420"),      // mapped foreign private
                sa("[::ffff:169.254.1.2]:42420"),   // mapped link-local
                sa("203.0.113.7:42420"),            // TEST-NET-3
                sa("192.0.2.7:42420"),              // TEST-NET-1
                sa("240.0.0.7:42420"),              // reserved
                sa("0.9.9.9:42420"),                // 0.0.0.0/8
                sa("[2001:db8::7]:42420"),          // v6 documentation
                sa("[64:ff9b::7f00:1]:42420"),      // NAT64 loopback
                sa("[64:ff9b:1::a09:909]:42420"),   // local NAT64 foreign private
                sa("[::ffff:0:a9fe:102]:42420"),    // translated link-local
                sa("[::ffff:192.168.0.111]:42420"), // mapped same-LAN: keep, as v4
                sa("[::ffff:93.184.216.7]:42420"),  // mapped global: keep, as v4
            ],
            AddrSource::Dht,
            &local,
            MAX_DIAL_ADDRS,
        );
        assert_eq!(
            ranked,
            vec![sa("192.168.0.111:42420"), sa("93.184.216.7:42420")]
        );
    }

    #[test]
    fn v6_embedding_and_ula_do_not_bypass_dht_filter() {
        let ranked = rank_addrs(
            [
                sa("[::7f00:1]:42420"),                             // ::127.0.0.1 compatible
                sa("[2001:0:4136:e378:8000:63bf:3fff:fdd2]:42420"), // Teredo
                sa("[2002:7f00:1::]:42420"),                        // 6to4 embedding 127.0.0.1
                sa("[fd00::1]:42420"),                              // foreign ULA
                sa("[2001:20::1]:42420"),                           // ORCHIDv2
                sa("[2606:4700:4700::1111]:42420"),                 // global v6: keep
            ],
            AddrSource::Dht,
            &[],
            MAX_DIAL_ADDRS,
        );
        assert_eq!(ranked, vec![sa("[2606:4700:4700::1111]:42420")]);
        // ULA stays dialable from an invite (same-LAN v6).
        let invited = rank_addrs([sa("[fd00::1]:42420")], AddrSource::Invite, &[], 8);
        assert_eq!(invited, vec![sa("[fd00::1]:42420")]);
        // Variants never resurrect port-0 or exceed the dial cap.
        assert_eq!(
            with_canonical_variants(&[sa("127.0.0.1:0")]),
            vec![sa("127.0.0.1:0")]
        );
        let many: Vec<SocketAddr> = (0..200u16)
            .map(|i| sa(&format!("93.184.{}.{}:55555", i / 250, i % 250)))
            .collect();
        assert!(with_canonical_variants(&many).len() <= MAX_DIAL_ADDRS);
    }

    #[test]
    fn publish_cap_and_no_loopback() {
        let id = iroh::SecretKey::generate().public();
        let mut addr = EndpointAddr::new(id);
        for i in 0..100u16 {
            addr = addr.with_ip_addr(sa(&format!("203.0.{}.{}:42420", i / 250, i % 250)));
        }
        addr = addr.with_ip_addr(sa("127.0.0.1:42420"));
        let published = publishable_addrs(&addr);
        assert_eq!(published.len(), MAX_PUBLISHED_ADDRS);
        assert!(published.iter().all(|a| !a.ip().is_loopback()));
    }

    #[test]
    fn canonical_port_is_mode_not_first() {
        let id = iroh::SecretKey::generate().public();
        let addr = EndpointAddr::new(id)
            .with_ip_addr(sa("10.0.0.2:55555")) // VPN iface listed first
            .with_ip_addr(sa("192.168.0.5:42420"))
            .with_ip_addr(sa("93.184.216.7:42420"));
        assert_eq!(canonical_advertise_port(&addr), CANONICAL_PORT);
    }

    #[test]
    fn canonical_port_wins_ties_and_freshness_breaks_rest() {
        let ranked = rank_addrs(
            [
                sa("93.184.216.7:55555"),
                sa("93.184.216.8:42420"),
                sa("93.184.216.9:55555"),
            ],
            AddrSource::Dht,
            &[],
            MAX_DIAL_ADDRS,
        );
        assert_eq!(ranked[0], sa("93.184.216.8:42420"));
        // Same scope+port class: fresher (earlier input) first.
        assert_eq!(ranked[1], sa("93.184.216.7:55555"));
    }

    #[test]
    fn merge_caps_and_canonical_variants() {
        let fresh = [sa("192.168.0.111:42420")];
        let known: Vec<SocketAddr> = (0..200u16)
            .map(|i| sa(&format!("192.168.{}.{}:55555", i / 250, 10 + i % 240)))
            .collect();
        let merged = merge_ranked(fresh, known, AddrSource::Lan, &[]);
        assert_eq!(merged.len(), MAX_DIAL_ADDRS);
        assert_eq!(merged[0], sa("192.168.0.111:42420"));
        let variants = with_canonical_variants(&[sa("192.168.0.111:55555")]);
        assert_eq!(
            variants,
            vec![sa("192.168.0.111:55555"), sa("192.168.0.111:42420")]
        );
    }
}
