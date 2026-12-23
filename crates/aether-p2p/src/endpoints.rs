//! Endpoint ranking / filtering / caps (NEW FILE: `crates/yzchat-p2p/src/endpoints.rs`)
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
/// and a peer can be re-dialed at its last address even when
/// DHT lookup misses. Fall back to ephemeral only if taken.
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

// dial-p0: real path caps. `MAX_DIAL_ADDRS` is a storage /
// ranking bound, not a licence to probe 128 paths: a real
// peer has a handful of exact candidates, and every extra
// path is a QUIC Initial retransmit series competing with
// the live candidate inside one connect budget. Exact dial
// probes at most `MAX_EXACT_DIAL_PATHS`; the spray dial at
// most `MAX_SPRAY_PATHS` predicted + `MAX_SPRAY_EXACT_HEAD`
// exact, so exact+spray in parallel stays under 96 paths.
/// Most exact candidates one connect probes.
pub const MAX_EXACT_DIAL_PATHS: usize = 24;
/// Most ranked candidates one dial considers (exact head
/// plus spray evidence). Storage cap, not 128: a 128 ranked
/// set resurrected stale addresses the 16-candidate
/// merge had evicted and starved canonical variants
/// behind exact paths that were never probed.
pub const MAX_RANKED_DIAL_CANDIDATES: usize = 32;
/// Most predicted-port variants one spray dial probes.
pub const MAX_SPRAY_PATHS: usize = 64;
/// Exact candidates repeated at the spray dial's tail.
pub const MAX_SPRAY_EXACT_HEAD: usize = 8;
/// Most egress IPs sprayed for one peer (NAT-pool fairness:
/// one group must not consume the whole spray cap).
pub const MAX_SPRAY_GROUPS: usize = 4;
/// How long a raw STUN reflexive sample stays publishable:
/// 150 s. Carrier NAT mappings idle out in 30-120 s and the
/// allocator moves on; a sample older than this is where
/// the allocator *was*, and publishing it (or basing spray
/// on it) aims dials at a dead mapping. The old 15 min TTL
/// kept dead mappings publishable for ~7 idle-outs. The
/// periodic re-probe (60 s) keeps a live sample well
/// inside 150 s (two missed re-probes expire it), and the
/// derived `egress:bound_port` candidate shares this TTL
/// via `CandidateProvenance::Derived`.
pub const REFLEXIVE_SAMPLE_TTL_MILLIS: u64 = 150 * 1000;
/// How long a dial-failed exact candidate is demoted
/// (negative cache): long enough that the retry loop does
/// not re-probe the same dead set first, short enough that
/// a peer who comes back on the same address is retried.
pub const NEGATIVE_CANDIDATE_TTL_MILLIS: u64 = 90 * 1000;

/// Where an address set came from; decides which scopes are dialable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrSource {
    /// Persisted known-peer / own publishable set: private addrs
    /// already handed to us are kept; nothing is discovered locally.
    Stored,
    /// Mainline DHT record: loopback/link-local are never us-reachable;
    /// private addrs only help if we share that subnet (checked by caller
    /// via `local_subnets`); global addrs are the WAN path.
    Dht,
    /// Invite / QR / persisted known-peer: user handed it to us; keep
    /// private (same-LAN invite is common) and loopback (same-device
    /// peer: second node in-process, emulator, desktop companion),
    /// ranked last. Only a DHT record's loopback is dropped: that
    /// record is foreign input pointing at our own host.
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
    // (persisted cache entries), and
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
            // Invite/Stored sources keep it. Loopback likewise:
            // dropped only from the DHT (foreign record naming
            // our own host); an invite's loopback is a same-device
            // peer the user handed us, kept and ranked last.
            | (AddrSource::Dht, Scope::Loopback | Scope::LinkLocal | Scope::UlaV6) => false,
            (AddrSource::Dht, Scope::PrivateV4) => match a.ip() {
                IpAddr::V4(v4) => local_ipv4
                    .iter()
                    .any(|l| l.octets()[..3] == v4.octets()[..3]),
                IpAddr::V6(_) => false,
            },
            _ => true,
        })
        .collect();
    // Online-first (owner directive 2026-12-20: LAN/offline
    // paused, instant online call + messaging is the focus).
    // A same-/24 private address used to rank first, but the
    // /24 match proves nothing worldwide: 192.168.0.0/24 is
    // every home router on Earth, so a peer who left our WiFi
    // (or was never on it) left a stale LAN candidate that
    // iroh probed ahead of the live global route. Global
    // addresses now rank first; same-LAN stays in the dial
    // set right behind them (still probed in the same
    // connect, still wins on real same-WiFi via RTT), ahead
    // of CGNAT/foreign-private fallbacks.
    let rank = |a: &SocketAddr| -> u8 {
        let same_lan = matches!(a.ip(), IpAddr::V4(v4) if v4.is_private()
            && local_ipv4.iter().any(|l| l.octets()[..3] == v4.octets()[..3]));
        match scope(a) {
            Scope::GlobalV4 => 0,
            Scope::GlobalV6 => 1,
            _ if same_lan => 2,
            Scope::CgnatV4 => 3,
            Scope::PrivateV4 => 4,
            Scope::UlaV6 => 5,
            Scope::LinkLocal => 6,
            Scope::Loopback => 7,
            Scope::Unusable => 8,
        }
    };
    // Freshness outranks the canonical port: a just-announced
    // reflexive sample (non-canonical behind CGNAT) is the
    // live mapping, while a stored `egress:42420` candidate
    // may be a stale derived guess. Canonical-first buried
    // the fresh sample behind every stale canonical entry
    // in the capped dial set. Canonical still breaks ties
    // between equally fresh inputs via input order callers
    // provide (exact before variants).
    kept.sort_by_key(|(freshness, a)| (rank(a), *freshness, a.port() != CANONICAL_PORT));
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
    // Source=Stored keeps private; scope filter still drops unusable.
    // Loopback/link-local are dropped explicitly: publishing them is
    // the foreign-IP bug from the sender side.
    rank_addrs(
        addr.ip_addrs().copied(),
        AddrSource::Stored,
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
/// endpoint has no IPv4 addr yet — caller must not advertise
/// port 0; it must retry after addr change.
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
    // dial-p0: known-set cap 32, not 128 — a 128 cap
    // resurrected every stale address the 16-candidate
    // merge had just evicted.
    rank_addrs(
        fresh.into_iter().chain(known),
        source,
        local_ipv4,
        MAX_RANKED_DIAL_CANDIDATES,
    )
}

/// Add a canonical-port variant for every non-canonical address,
/// after the originals. A peer that restarted binds 42420 again,
/// so `known_ip:42420` is often the live socket even when the
/// stored ephemeral port is dead. Ranked dial order still prefers
/// the exact known canonical address; variants are fallbacks.
#[must_use]
pub fn with_canonical_variants(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    // Exact dial set, capped at MAX_EXACT_DIAL_PATHS with
    // canonical variants reserved inside the cap: exact
    // head (16), variants of that head, then remaining
    // exact. Appending variants after a 128-address exact
    // list and truncating to 24 meant no variant was ever
    // probed when the ranked set was full — the restarted
    // peer on 42420 starved behind dead ephemeral ports.
    // Unusable addresses get no variant (a canonical port
    // must not resurrect `127.0.0.1:0` into a target).
    const EXACT_HEAD: usize = 16;
    let mut seen: HashSet<SocketAddr> = HashSet::new();
    let mut out: Vec<SocketAddr> = Vec::new();
    let mut push = |addr: SocketAddr, out: &mut Vec<SocketAddr>| {
        if out.len() < MAX_EXACT_DIAL_PATHS && seen.insert(addr) {
            out.push(addr);
        }
    };
    for addr in addrs.iter().take(EXACT_HEAD) {
        push(*addr, &mut out);
    }
    for addr in addrs.iter().take(EXACT_HEAD) {
        if addr.port() != CANONICAL_PORT && scope(addr) != Scope::Unusable {
            push(SocketAddr::new(addr.ip(), CANONICAL_PORT), &mut out);
        }
    }
    for addr in addrs.iter().skip(EXACT_HEAD) {
        push(*addr, &mut out);
    }
    out
}

/// Predicted-port variants for symmetric-NAT hole-punching
/// (simultaneous open + port prediction).
///
/// A peer behind symmetric NAT/CGNAT gets a *different*
/// external port for traffic to us than the reflexive port it
/// published, so dialing the published port alone hits a
/// mapping whose filtering only admits the STUN server. But
/// most CGNAT allocators are sequential: when the peer dials
/// us (message, presence heartbeat, call offer — the
/// simultaneous-open half), its new mapping lands a small
/// step past its published samples. Spraying that predicted
/// window makes one of our QUIC Initials arrive at the exact
/// mapping the peer just opened toward us, completing the
/// punch worldwide with no relay and no server.
///
/// Step inference: several published samples on one IP give
/// the allocator step (smallest positive port difference,
/// when every difference is a multiple of it); a single
/// non-canonical sample assumes the common step of 1.
/// Canonical-port-only peers are port-preserved/cone — exact
/// dial already works, no spray. Window: 64 steps forward
/// (mapping created after the samples; the allocator is
/// device/CGNAT-wide, so other apps' allocations between
/// the sample and the peer's dial to us consume steps too)
/// and 16 back (created just before), nearest-first
/// interleaved so the cap keeps the likeliest ports,
/// exact addresses first, total capped at
/// `MAX_DIAL_ADDRS`. Callers dial exact candidates first and
/// only fall back to this spray, so cone/LAN peers never pay
/// for it and CGNAT neighbours sharing the egress IP only
/// see Initials when the exact path already failed.
#[must_use]
pub fn with_predicted_port_variants(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    // dial-p0: spray window/base/path-cap review.
    // - Base: the max sample port was poisoned by any
    //   stale high sample unioned into the set (allocator
    //   wrapped, old network, old probe): the window then
    //   sprayed around a port the allocator left long ago.
    //   Samples are now anchored on the densest cluster
    //   for the egress IP (see
    //   `predicted_variants_per_group`): only samples
    //   within one allocator neighbourhood of that cluster
    //   join step/base inference, so a lone stale sample
    //   ahead of the fresh cluster cannot anchor the spray.
    // - Caps: predicted variants are capped at
    //   `MAX_SPRAY_PATHS` total, round-robin across egress
    //   groups, so one NAT-pool group cannot consume the
    //   whole spray and exact+spray path count stays real.
    const EXACT_HEAD: usize = 16;
    let mut seen: HashSet<SocketAddr> = HashSet::new();
    let mut out: Vec<SocketAddr> = Vec::new();
    for addr in addrs.iter().take(EXACT_HEAD) {
        if seen.insert(*addr) {
            out.push(*addr);
        }
    }
    // Group global IPv4 ports by egress IP, in input
    // (freshness) order; canonical port is never a sample
    // (see the step-inference note this replaces: grouping
    // `egress:42420` with samples destroyed inference).
    let mut groups: Vec<(std::net::Ipv4Addr, Vec<u16>)> = Vec::new();
    for addr in addrs {
        if scope(addr) != Scope::GlobalV4 || addr.port() == CANONICAL_PORT {
            continue;
        }
        let IpAddr::V4(ip) = addr.ip() else { continue };
        match groups.iter_mut().find(|(g, _)| *g == ip) {
            Some((_, ports)) => {
                if ports.len() < 8 && !ports.contains(&addr.port()) {
                    ports.push(addr.port());
                }
            }
            None => {
                if groups.len() < MAX_SPRAY_GROUPS {
                    groups.push((ip, vec![addr.port()]));
                }
            }
        }
    }
    let mut per_group = predicted_variants_per_group(addrs, groups);
    // Round-robin across groups under the spray path cap:
    // every egress gets its nearest variants before any
    // group gets its far window.
    let mut sprayed = 0usize;
    while sprayed < MAX_SPRAY_PATHS {
        let mut progressed = false;
        for (weight, variants) in &mut per_group {
            for _ in 0..*weight {
                if sprayed >= MAX_SPRAY_PATHS {
                    break;
                }
                if let Some(variant) = variants.pop_front() {
                    progressed = true;
                    if seen.insert(variant) {
                        out.push(variant);
                        sprayed += 1;
                    }
                }
            }
        }
        if !progressed {
            break;
        }
    }
    // Remaining exact addresses behind the predicted window.
    for addr in addrs {
        if out.len() >= MAX_DIAL_ADDRS {
            break;
        }
        if seen.insert(*addr) {
            out.push(*addr);
        }
    }
    out
}

// Per-group predicted variants, nearest-first, with the
// evidence weight used to share the spray cap.
fn predicted_variants_per_group(
    addrs: &[SocketAddr],
    groups: Vec<(std::net::Ipv4Addr, Vec<u16>)>,
) -> Vec<(usize, std::collections::VecDeque<SocketAddr>)> {
    // Per-group predicted variants, nearest-first.
    let mut per_group: Vec<(usize, std::collections::VecDeque<SocketAddr>)> = Vec::new(); // dial-p0: (evidence weight, variants)
    for (ip, ports) in groups {
        // One allocator neighbourhood, chosen by evidence
        // density, not input position: ranked input is
        // provenance-ordered, so a lone stale observed
        // sample can precede the fresh signed cluster, and
        // anchoring on it sprayed around a mapping the
        // allocator left long ago while the fresh cluster
        // was filtered out as the "outlier". The cluster
        // with the most samples in one neighbourhood wins
        // (a fresh probe publishes several clustered
        // samples); ties keep the earliest anchor, which
        // is the freshest under freshness-ordered input.
        let mut near: Vec<u16> = Vec::new();
        for anchor in &ports {
            let cluster: Vec<u16> = ports
                .iter()
                .copied()
                .filter(|p| (i32::from(*p) - i32::from(*anchor)).abs() <= 8192)
                .collect();
            if cluster.len() > near.len() {
                near = cluster;
            }
        }
        let step: i32 = if near.len() >= 2 {
            let mut sorted = near.clone();
            sorted.sort_unstable();
            let diffs: Vec<i32> = sorted
                .windows(2)
                .map(|w| i32::from(w[1]) - i32::from(w[0]))
                .filter(|d| *d > 0)
                .collect();
            let min = diffs.iter().copied().min().unwrap_or(0);
            if (1..=64).contains(&min) && diffs.iter().all(|d| d % min == 0) {
                min
            } else {
                1
            }
        } else {
            1
        };
        // Base is the newest allocation in the anchored
        // cluster (max near the anchor), never a far stale
        // high port.
        let base = i32::from(*near.iter().max().unwrap_or(&ports[0]));
        let mut variants = std::collections::VecDeque::new();
        for k in 1..=64i32 {
            for cand in [base + step * k, base - step * k] {
                if k > 16 && cand < base {
                    continue;
                }
                if (1024..=65535).contains(&cand) {
                    let variant = SocketAddr::from((ip, u16::try_from(cand).unwrap_or(0)));
                    if !addrs.contains(&variant) {
                        variants.push_back(variant);
                    }
                }
            }
        }
        // dial-p0: sequential multi-sample evidence outweighs
        // lone stale samples when sharing the spray cap.
        per_group.push((near.len().clamp(1, 4), variants));
    }
    per_group
}

// dial-p0: candidate provenance / age / corroboration.
//
// A bare `SocketAddr` set cannot express why an address is
// believed: a signed-record reflexive sample, an
// unauthenticated rendezvous claim, a week-old stored
// invite address and a just-observed inbound route all
// ranked by scope+input order alone, so a stale/poisoned
// claim that arrived first headed the dial set and the
// genuine corroborated candidate sat behind dead paths.
// Provenance is the missing input: where the claim came
// from, when it was observed, and how many independent
// sources agree on the exact address.

/// Where a candidate claim came from, best-trusted first.
/// Ordering is the ranking tiebreak within one scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidateProvenance {
    /// Seen as the remote address of a live inbound
    /// connection from this peer: proven reachable now.
    Observed = 0,
    /// Router-mapped (`UPnP`/NAT-PMP/PCP) public mapping.
    Mapped = 1,
    /// The peer's bound/canonical port on a known egress.
    BoundCanonical = 2,
    /// Signed pkarr record (authentic, but may be stale:
    /// the record persists while the peer is offline).
    SignedRecord = 3,
    /// Unauthenticated rendezvous `get_peers` claim.
    Rendezvous = 4,
    /// Persisted known-peer / invite address, age unknown
    /// or old.
    Stored = 5,
    /// Derived guess (`egress:canonical` from a sample IP).
    Derived = 6,
    /// Predicted-port spray variant: never an exact claim.
    Predicted = 7,
}

impl CandidateProvenance {
    /// How long a claim of this provenance stays dialable
    /// without re-observation. `None` = no expiry (bound /
    /// mapped candidates are withdrawn by their owner, not
    /// aged out here). Expired claims are dropped by
    /// [`rank_provenanced`], never silently re-served.
    #[must_use]
    pub const fn ttl_millis(self) -> Option<u64> {
        match self {
            Self::Observed => Some(10 * 60 * 1000),
            Self::Mapped | Self::BoundCanonical => None,
            // Signed records republish on a cadence and
            // announce entries expire on storing nodes in
            // ~30 min; past that the peer has churned or
            // gone offline.
            Self::SignedRecord | Self::Rendezvous => Some(30 * 60 * 1000),
            Self::Stored => Some(7 * 24 * 60 * 60 * 1000),
            Self::Derived => Some(REFLEXIVE_SAMPLE_TTL_MILLIS),
            Self::Predicted => Some(2 * 60 * 1000),
        }
    }
}

/// One candidate claim with its provenance and observation
/// time (Unix millis; 0 = unknown age, treated as oldest).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProvenancedCandidate {
    pub addr: SocketAddr,
    pub provenance: CandidateProvenance,
    pub observed_at_millis: u64,
    /// Independent sources agreeing on this exact address
    /// (filled by [`rank_provenanced`] on dedup; callers
    /// pass 1, or more when they already merged sources).
    pub corroboration: u8,
}

impl ProvenancedCandidate {
    #[must_use]
    pub const fn new(
        addr: SocketAddr,
        provenance: CandidateProvenance,
        observed_at_millis: u64,
    ) -> Self {
        Self {
            addr,
            provenance,
            observed_at_millis,
            corroboration: 1,
        }
    }

    /// Claim time to stamp for ranking/expiry. Observation
    /// time is not announce time: a signed record authored
    /// 59 minutes ago and a rendezvous announce stored up
    /// to ~30 minutes ago both looked brand-new when
    /// stamped at lookup, outranking genuinely fresh
    /// routes and living a full extra TTL. Signed claims
    /// use the record's authored timestamp when known
    /// (clamped to now for clock skew); rendezvous and
    /// unknown-authored signed claims use the midpoint
    /// of their possible announce window.
    #[must_use]
    pub fn claim_observed_at(
        provenance: CandidateProvenance,
        now_millis: u64,
        authored_millis: Option<u64>,
    ) -> u64 {
        match provenance {
            CandidateProvenance::SignedRecord => authored_millis.map_or_else(
                || now_millis.saturating_sub(15 * 60 * 1000),
                |authored| authored.min(now_millis),
            ),
            CandidateProvenance::Rendezvous => now_millis.saturating_sub(15 * 60 * 1000),
            _ => now_millis,
        }
    }

    /// Whether this claim has aged past its provenance TTL
    /// at `now_millis`. Unknown-age (0) claims of a TTL'd
    /// provenance count as expired only when the caller
    /// supplies a real clock — with `now_millis == 0` (no
    /// clock) nothing expires, so pure/offline callers keep
    /// their set instead of emptying it.
    #[must_use]
    pub fn is_expired(&self, now_millis: u64) -> bool {
        if now_millis == 0 {
            return false;
        }
        match self.provenance.ttl_millis() {
            None => false,
            // dial-p0 falsification: unknown age (0) is not
            // proof of expiry — persisted invite/stored
            // addresses carry no timestamp and must not be
            // dropped (nor re-stamped fresh at dial time).
            // They rank in the oldest age bucket instead.
            Some(ttl) => {
                self.observed_at_millis != 0
                    && now_millis.saturating_sub(self.observed_at_millis) > ttl
            }
        }
    }
}

impl CandidateProvenance {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Mapped => "mapped",
            Self::BoundCanonical => "bound",
            Self::SignedRecord => "signed",
            Self::Rendezvous => "rendezvous",
            Self::Stored => "stored",
            Self::Derived => "derived",
            Self::Predicted => "predicted",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "observed" => Self::Observed,
            "mapped" => Self::Mapped,
            "bound" => Self::BoundCanonical,
            "signed" => Self::SignedRecord,
            "rendezvous" => Self::Rendezvous,
            "stored" => Self::Stored,
            "derived" => Self::Derived,
            "predicted" => Self::Predicted,
            _ => return None,
        })
    }
}

/// dial-p0: persist provenanced candidates as
/// `addr|provenance|observed_at_millis|corroboration`
/// lines, so provenance/age/corroboration survive restart
/// instead of collapsing to a bare stored address.
#[must_use]
pub fn encode_provenanced(candidates: &[ProvenancedCandidate]) -> String {
    candidates
        .iter()
        .take(32)
        .map(|c| {
            format!(
                "{}|{}|{}|{}",
                c.addr,
                c.provenance.name(),
                c.observed_at_millis,
                c.corroboration
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Inverse of [`encode_provenanced`]; malformed lines are
/// dropped, never guessed. Bounded at 32 candidates.
#[must_use]
pub fn decode_provenanced(text: &str) -> Vec<ProvenancedCandidate> {
    text.lines()
        .take(64)
        .filter_map(|line| {
            let mut parts = line.split('|');
            let addr: SocketAddr = parts.next()?.parse().ok()?;
            let provenance = CandidateProvenance::from_name(parts.next()?)?;
            let observed_at_millis: u64 = parts.next()?.parse().ok()?;
            let corroboration: u8 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(1);
            Some(ProvenancedCandidate {
                addr,
                provenance,
                observed_at_millis,
                corroboration: corroboration.max(1),
            })
        })
        .take(32)
        .collect()
}

/// Rank provenanced candidates: scope filter as
/// [`rank_addrs`], expired claims dropped, duplicates
/// merged (best provenance kept, freshest observation
/// kept, corroboration = distinct provenances agreeing,
/// saturating). Order: scope, then provenance trust, then
/// age bucket (fresh <2 min, recent <15 min, older), then
/// corroboration (more first), then freshest, then
/// canonical port. A corroborated signed+rendezvous
/// candidate therefore beats a lone rendezvous claim of
/// the same scope even when the lone claim arrived first,
/// and a just-observed route beats both.
#[must_use]
pub fn rank_provenanced(
    candidates: impl IntoIterator<Item = ProvenancedCandidate>,
    now_millis: u64,
    source: AddrSource,
    local_ipv4: &[std::net::Ipv4Addr],
    cap: usize,
) -> Vec<ProvenancedCandidate> {
    const MAX_RANK_INPUT: usize = 4096;
    let mut merged: Vec<ProvenancedCandidate> = Vec::new();
    let mut provenances: Vec<Vec<CandidateProvenance>> = Vec::new();
    for mut cand in candidates.into_iter().take(MAX_RANK_INPUT) {
        cand.addr = normalize(cand.addr);
        if cand.is_expired(now_millis) {
            continue;
        }
        // Same scope/source filter as rank_addrs.
        let keep = match (source, scope(&cand.addr)) {
            (_, Scope::Unusable)
            | (AddrSource::Dht, Scope::Loopback | Scope::LinkLocal | Scope::UlaV6) => false,
            (AddrSource::Dht, Scope::PrivateV4) => match cand.addr.ip() {
                IpAddr::V4(v4) => local_ipv4
                    .iter()
                    .any(|l| l.octets()[..3] == v4.octets()[..3]),
                IpAddr::V6(_) => false,
            },
            _ => true,
        };
        if !keep {
            continue;
        }
        if let Some(index) = merged.iter().position(|c| c.addr == cand.addr) {
            if !provenances[index].contains(&cand.provenance) {
                provenances[index].push(cand.provenance);
            }
            let existing = &mut merged[index];
            existing.provenance = existing.provenance.min(cand.provenance);
            existing.observed_at_millis = existing.observed_at_millis.max(cand.observed_at_millis);
            existing.corroboration = u8::try_from(provenances[index].len())
                .unwrap_or(u8::MAX)
                .max(existing.corroboration)
                .max(cand.corroboration);
        } else {
            provenances.push(vec![cand.provenance]);
            merged.push(cand);
        }
    }
    let scope_rank = |a: &SocketAddr| -> u8 {
        let same_lan = matches!(a.ip(), IpAddr::V4(v4) if v4.is_private()
            && local_ipv4.iter().any(|l| l.octets()[..3] == v4.octets()[..3]));
        match scope(a) {
            Scope::GlobalV4 => 0,
            Scope::GlobalV6 => 1,
            _ if same_lan => 2,
            Scope::CgnatV4 => 3,
            Scope::PrivateV4 => 4,
            Scope::UlaV6 => 5,
            Scope::LinkLocal => 6,
            Scope::Loopback => 7,
            Scope::Unusable => 8,
        }
    };
    let age_bucket = |c: &ProvenancedCandidate| -> u8 {
        if now_millis == 0 || c.observed_at_millis == 0 {
            return 2;
        }
        let age = now_millis.saturating_sub(c.observed_at_millis);
        if age < 2 * 60 * 1000 {
            0
        } else if age < 15 * 60 * 1000 {
            1
        } else {
            2
        }
    };
    merged.sort_by_key(|c| {
        (
            scope_rank(&c.addr),
            c.provenance,
            age_bucket(c),
            std::cmp::Reverse(c.corroboration),
            std::cmp::Reverse(c.observed_at_millis),
            c.addr.port() != CANONICAL_PORT,
        )
    });
    merged.truncate(cap);
    merged
}

/// dial-p0: the dial set actually probed, in order.
/// Registered provenanced candidates (signed/rendezvous/
/// observed claims with real ages) merge with the bare
/// address set the caller holds: an address present in
/// both keeps its registered provenance/age/corroboration
/// (never re-stamped Stored-now), a bare-only address is
/// Stored with unknown age, and a registered-only address
/// still dials. Source filtering follows provenance: any
/// DHT claim in the set applies DHT scope rules to the
/// whole set (foreign-private claims dropped), otherwise
/// invite rules apply. Pure, for tests.
#[must_use]
pub fn rank_dial_set(
    observed: &[SocketAddr],
    claimed: &[SocketAddr],
    registered: &[ProvenancedCandidate],
    local_ipv4: &[std::net::Ipv4Addr],
    now_millis: u64,
) -> Vec<ProvenancedCandidate> {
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
    all.extend(
        observed.iter().map(|addr| {
            ProvenancedCandidate::new(*addr, CandidateProvenance::Observed, now_millis)
        }),
    );
    all.extend(registered.iter().copied());
    all.extend(
        claimed
            .iter()
            .map(|addr| ProvenancedCandidate::new(*addr, CandidateProvenance::Stored, 0)),
    );
    rank_provenanced(
        all,
        now_millis,
        source,
        local_ipv4,
        MAX_RANKED_DIAL_CANDIDATES,
    )
}

// dial-p0: announce only bound/canonical + mapped ports.
/// Ports worth announcing under a rendezvous infohash.
///
/// `announce_peer` stores the DHT-observed source IP with
/// the port it is given. Announcing a STUN sample port
/// therefore stored a Franken-candidate — DHT-socket
/// egress IP + a different socket's NAT mapping port —
/// which is nobody's mapping, churned on every ephemeral
/// re-probe, and (on the dual-stack announce) poisoned
/// the peers6 entry with a v4 sample port. The only ports
/// that name a socket we actually hold are the bound
/// port (canonical normally) and a publishable router
/// mapping's external port. Reflexive samples still reach
/// dialers through the signed record, where IP and port
/// travel together from the same observation.
#[must_use]
pub fn announce_ports(bound_port: u16, mapped: Option<SocketAddr>) -> Vec<u16> {
    let mut ports = Vec::new();
    if bound_port != 0 {
        ports.push(bound_port);
    }
    if let Some(mapped) = mapped
        && mapped.port() != 0
        && !ports.contains(&mapped.port())
    {
        ports.push(mapped.port());
    }
    ports
}

/// Exact announce plan: `(ipv4_ports, ipv6_port)`.
///
/// IPv6 is announced only when the caller proves a v6
/// listener exists (`v6_bound_port` from the endpoint's
/// bound sockets). Assuming the v4 bound port also
/// listens on v6 stored a peers6 candidate nobody could
/// dial whenever the optional v6 bind had failed or the
/// v4 fallback port differed. Port 0 never announces and
/// never panics a caller indexing an empty port list:
/// a mapped-only or v6-only plan is still a plan, and
/// `(vec![], None)` is the honest nothing-to-announce.
#[must_use]
pub fn announce_plan(
    bound_port: u16,
    mapped: Option<SocketAddr>,
    v6_bound_port: Option<u16>,
) -> (Vec<u16>, Option<u16>) {
    (
        announce_ports(bound_port, mapped),
        v6_bound_port.filter(|port| *port != 0),
    )
}

/// Published reflexive addresses no longer justified by
/// the fresh set — the partial-expiry withdrawal list.
/// Reconciling only when *every* sample expired left the
/// expired subset (e.g. a bound raw sample) published
/// for as long as any other sample stayed fresh.
#[must_use]
pub fn reflexive_withdrawals(published: &[SocketAddr], fresh: &[SocketAddr]) -> Vec<SocketAddr> {
    published
        .iter()
        .copied()
        .filter(|addr| !fresh.contains(addr))
        .collect()
}

// dial-p0: timestamped STUN samples with expiry.
/// One STUN reflexive observation. `bound_socket` is true
/// only when the probe ran from the endpoint's own bound
/// port (pre-bind canonical probe): that mapping belongs
/// to the socket the endpoint then holds. An ephemeral
/// re-probe sample is a mapping of a throwaway socket:
/// its raw port is not a live listener, but it *is* the
/// allocator-step evidence a dialer's spray inference
/// needs, published fresh-only and capped behind the
/// derived `egress:bound_port` candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReflexiveSample {
    pub addr: SocketAddr,
    pub observed_at_millis: u64,
    pub bound_socket: bool,
}

impl ReflexiveSample {
    #[must_use]
    pub fn is_fresh(&self, now_millis: u64) -> bool {
        now_millis == 0
            || (self.observed_at_millis != 0
                && now_millis.saturating_sub(self.observed_at_millis)
                    <= REFLEXIVE_SAMPLE_TTL_MILLIS)
    }
}

/// Publishable reflexive set from timestamped samples:
/// derived `egress:bound_port` from the freshest fresh
/// sample first (cone/port-preserved exact), then fresh
/// raw samples as spray step evidence — ephemeral raw
/// samples included, because derived-only publication
/// evaporated the evidence (a dialer saw only the
/// canonical port, which spray inference skips, so
/// symmetric-NAT prediction never ran after the first
/// refresh). Bound-socket raw samples additionally
/// require the freshest sample's egress: a bound sample
/// from before a network change names the old network's
/// mapping even inside its TTL. Expired, non-global and
/// IPv6 samples (the STUN probe is IPv4; a v6 sample
/// port is poison) never publish. No stale union: when
/// every sample expires the output is empty and the
/// caller withdraws the old set instead of re-signing
/// it forever. Capped at four (derived + at most three
/// evidence samples), so exact dials pay at most three
/// bounded evidence probes.
#[must_use]
pub fn publishable_reflexive(
    samples: &[ReflexiveSample],
    bound_port: u16,
    now_millis: u64,
) -> Vec<SocketAddr> {
    let fresh: Vec<&ReflexiveSample> = samples
        .iter()
        .filter(|s| s.is_fresh(now_millis) && scope(&s.addr) == Scope::GlobalV4)
        .collect();
    let mut out: Vec<SocketAddr> = Vec::new();
    if bound_port != 0
        && let Some(freshest) = fresh.iter().max_by_key(|s| s.observed_at_millis)
    {
        out.push(SocketAddr::new(freshest.addr.ip(), bound_port));
    }
    let freshest_ip = fresh
        .iter()
        .max_by_key(|s| s.observed_at_millis)
        .map(|s| s.addr.ip());
    let mut raw: Vec<&ReflexiveSample> = fresh
        .iter()
        .copied()
        .filter(|s| !s.bound_socket || Some(s.addr.ip()) == freshest_ip)
        .collect();
    raw.sort_by_key(|s| std::cmp::Reverse(s.observed_at_millis));
    for sample in raw {
        if out.len() >= 4 {
            break;
        }
        if !out.contains(&sample.addr) {
            out.push(sample.addr);
        }
    }
    out
}

// dial-p0: negative candidate cache (dial-failed exact
// candidates demoted, not re-probed first on every retry).
/// Bounded set of exact candidates that just failed a
/// dial, with expiry. Ranking demotes them behind
/// untried candidates of the same scope instead of
/// dropping them outright: if they are the only route,
/// they are still dialled (peer may have come back).
#[derive(Clone, Debug, Default)]
pub struct NegativeCandidateCache {
    // dial-p0 falsification: keyed per peer. A global
    // address-only cache demoted a shared CGNAT egress
    // address for every peer behind it because one peer's
    // dial failed; split caches (node vs rendezvous) also
    // disagreed. One cache type, per-peer entries, shared
    // semantics at both layers.
    entries: Vec<(String, SocketAddr, u64)>,
}

impl NegativeCandidateCache {
    pub const MAX_ENTRIES: usize = 512;

    pub fn note_failure(&mut self, peer: &str, addr: SocketAddr, now_millis: u64) {
        let addr = normalize(addr);
        self.entries.retain(|(p, a, _)| !(p == peer && *a == addr));
        self.entries.push((peer.to_string(), addr, now_millis));
        if self.entries.len() > Self::MAX_ENTRIES {
            let excess = self.entries.len() - Self::MAX_ENTRIES;
            self.entries.drain(..excess);
        }
    }

    pub fn note_failures(
        &mut self,
        peer: &str,
        addrs: impl IntoIterator<Item = SocketAddr>,
        now_millis: u64,
    ) {
        for addr in addrs {
            self.note_failure(peer, addr, now_millis);
        }
    }

    #[must_use]
    pub fn is_negative(&self, peer: &str, addr: &SocketAddr, now_millis: u64) -> bool {
        let addr = normalize(*addr);
        self.entries.iter().any(|(p, a, at)| {
            p == peer
                && *a == addr
                && (now_millis == 0
                    || now_millis.saturating_sub(*at) <= NEGATIVE_CANDIDATE_TTL_MILLIS)
        })
    }

    /// Stable partition for one peer: untried first, but
    /// only within each contiguous scope run of the ranked
    /// input. A whole-list partition demoted a failed
    /// global candidate behind every untried foreign
    /// private/loopback address, so the retry dial probed
    /// a stranger's LAN before the (possibly recovered)
    /// global route — the opposite of the same-scope
    /// demotion this cache promises. Contiguous runs keep
    /// the ranker's scope order (incl. same-LAN private
    /// ahead of CGNAT) exactly as ranked.
    #[must_use]
    pub fn demote(&self, peer: &str, addrs: Vec<SocketAddr>, now_millis: u64) -> Vec<SocketAddr> {
        let mut out: Vec<SocketAddr> = Vec::with_capacity(addrs.len());
        let mut run: Vec<SocketAddr> = Vec::new();
        let flush = |run: &mut Vec<SocketAddr>, out: &mut Vec<SocketAddr>| {
            let (untried, negative): (Vec<_>, Vec<_>) = run
                .drain(..)
                .partition(|a| !self.is_negative(peer, a, now_millis));
            out.extend(untried);
            out.extend(negative);
        };
        for addr in addrs {
            if run
                .first()
                .is_some_and(|first| scope(first) != scope(&addr))
            {
                flush(&mut run, &mut out);
            }
            run.push(addr);
        }
        flush(&mut run, &mut out);
        out
    }

    pub fn note_success(&mut self, peer: &str, addr: SocketAddr) {
        let addr = normalize(addr);
        self.entries.retain(|(p, a, _)| !(p == peer && *a == addr));
    }

    pub fn prune(&mut self, now_millis: u64) {
        if now_millis != 0 {
            self.entries.retain(|(_, _, at)| {
                now_millis.saturating_sub(*at) <= NEGATIVE_CANDIDATE_TTL_MILLIS
            });
        }
    }
}

/// `TransportAddr` list for `EndpointData`, from ranked sockets.
#[must_use]
pub fn transport_addrs(sockets: &[SocketAddr]) -> Vec<TransportAddr> {
    sockets.iter().map(|s| TransportAddr::Ip(*s)).collect()
}

// slice8: unified candidate model.
/// Build the one candidate list every dial path shares:
/// ranked exact addresses classified by scope, the router
/// mapping classified by its external class (public =
/// `Mapped`, private/CGNAT = `MappedDemoted` — never ranked
/// first), predicted variants, and relay addresses last.
/// Deduplicated by address keeping the best kind; sorted by
/// candidate priority. This replaces each caller inventing
/// its own classification (the dial path classified every
/// global address reflexive, so a dead double-NAT mapping
/// and a live reflexive sample were indistinguishable).
#[must_use]
pub fn unify_candidates(
    ranked: &[SocketAddr],
    mapped: Option<SocketAddr>,
    predicted: &[SocketAddr],
    relay_addrs: &[SocketAddr],
) -> Vec<crate::connectivity_checks::Candidate> {
    use crate::connectivity_checks::{Candidate, CandidateKind};
    let mut out: Vec<Candidate> = Vec::new();
    let push = |addr: SocketAddr, kind: CandidateKind, index: usize, out: &mut Vec<Candidate>| {
        // Unusable addresses (port 0, multicast, documentation,
        // reserved, embedded-loopback forms) are never a
        // candidate of any kind: classifying them Reflexive
        // (the old catch-all) put a dead/foreign address in
        // the Direct stage at reflexive priority. Normalize
        // v4-mapped v6 so it dedups against its v4 form
        // instead of forming a second pair for one route.
        let addr = normalize(addr);
        if scope(&addr) == Scope::Unusable {
            return;
        }
        let preference =
            u16::try_from(60_000usize.saturating_sub(index.saturating_mul(100))).unwrap_or(0);
        let candidate = Candidate {
            addr,
            kind,
            local_preference: preference,
            component: 1,
        };
        match out.iter_mut().find(|c| c.addr == addr) {
            Some(existing) => {
                if candidate.priority() > existing.priority() {
                    *existing = candidate;
                }
            }
            None => out.push(candidate),
        }
    };
    if let Some(addr) = mapped {
        // IPv6 mappings classify like IPv4: a ULA/link-local
        // "external" address is double-NAT demoted, never
        // public by default (the old `V6(_) => true` ranked
        // `[::1]`/ULA mappings as healthy Mapped/Direct).
        let publishable = match normalize(addr).ip() {
            IpAddr::V6(ip) => crate::port_mapping::classify_external_v6(ip).is_publishable(),
            IpAddr::V4(ip) => crate::port_mapping::classify_external(ip).is_publishable(),
        };
        let kind = if publishable {
            CandidateKind::Mapped
        } else {
            CandidateKind::MappedDemoted
        };
        push(addr, kind, 0, &mut out);
    }
    for (index, addr) in ranked.iter().enumerate() {
        let kind = match scope(addr) {
            // slice8 R2: a *remote* private/loopback address
            // learned via DHT is not our LAN host — ranking it
            // Host put a dead foreign-LAN address first. Demote
            // (same-LAN peer still reachable at spray stage).
            Scope::PrivateV4
            | Scope::Loopback
            | Scope::LinkLocal
            | Scope::UlaV6
            | Scope::CgnatV4 => CandidateKind::MappedDemoted,
            _ => CandidateKind::Reflexive,
        };
        push(*addr, kind, index, &mut out);
    }
    for (index, addr) in predicted.iter().enumerate() {
        push(*addr, CandidateKind::Predicted, index, &mut out);
    }
    for (index, addr) in relay_addrs.iter().enumerate() {
        push(*addr, CandidateKind::Relay, index, &mut out);
    }
    out.sort_by_key(|c| std::cmp::Reverse(c.priority()));
    out.truncate(MAX_DIAL_ADDRS);
    out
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
                sa("188.89.110.121:42420"), // global: keep, online-first
                sa("188.89.110.121:42420"), // dup
                sa("192.168.0.111:0"),      // port 0: drop
            ],
            AddrSource::Dht,
            &local,
            MAX_DIAL_ADDRS,
        );
        // Online-first: global before same-LAN (stale-LAN delay).
        assert_eq!(
            ranked,
            vec![sa("188.89.110.121:42420"), sa("192.168.0.111:42420")]
        );
    }

    #[test]
    fn invite_loopback_kept_last_dht_loopback_dropped() {
        // Same-device peer (two nodes in one process, emulator,
        // desktop companion): an invite naming loopback is the
        // only route to it. Dropping it left an empty dial set
        // and an id-only connect that burned the whole connect
        // timeout (the two-node send/recv CI hang). A DHT
        // record's loopback stays dropped: foreign input must
        // not point dials at our own host.
        let invited = rank_addrs(
            [sa("127.0.0.1:42420"), sa("93.184.216.7:42420")],
            AddrSource::Invite,
            &[],
            MAX_DIAL_ADDRS,
        );
        assert_eq!(
            invited,
            vec![sa("93.184.216.7:42420"), sa("127.0.0.1:42420")]
        );
        let from_dht = rank_addrs(
            [sa("127.0.0.1:42420")],
            AddrSource::Dht,
            &[],
            MAX_DIAL_ADDRS,
        );
        assert_eq!(from_dht, Vec::<SocketAddr>::new());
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
            vec![sa("93.184.216.7:42420"), sa("192.168.0.111:42420")]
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
        // Exact dial cap with variants reserved inside it.
        let variants = with_canonical_variants(&many);
        assert_eq!(variants.len(), MAX_EXACT_DIAL_PATHS);
        assert!(variants.contains(&sa("93.184.0.0:42420")));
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
    fn freshness_outranks_canonical_port() {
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
        // Freshest input first even when non-canonical: a
        // fresh reflexive sample beats a stale canonical
        // guess (CGNAT first-contact wedge).
        assert_eq!(ranked[0], sa("93.184.216.7:55555"));
        assert_eq!(ranked[1], sa("93.184.216.8:42420"));
    }

    #[test]
    fn predicted_port_spray_infers_step_and_skips_cone() {
        // Sequential samples step 16: predict past the max.
        let spray = with_predicted_port_variants(&[
            sa("93.184.216.7:50000"),
            sa("93.184.216.7:50016"),
            sa("93.184.216.7:50032"),
        ]);
        assert_eq!(spray[0], sa("93.184.216.7:50000"));
        assert!(spray.contains(&sa("93.184.216.7:50048")));
        assert!(spray.contains(&sa("93.184.216.7:50800"))); // dial-p0: +48 steps inside path cap
        assert!(!spray.contains(&sa("93.184.216.7:51056"))); // far window past cap
        assert!(spray.contains(&sa("93.184.216.7:49776"))); // -16 steps
        assert!(!spray.contains(&sa("93.184.216.7:50001"))); // no step-1 noise
        assert!(spray.len() <= MAX_DIAL_ADDRS);
        // Single sample: step 1 window.
        let single = with_predicted_port_variants(&[sa("93.184.216.7:50000")]);
        assert!(single.contains(&sa("93.184.216.7:50048"))); // dial-p0 path cap
        assert!(single.contains(&sa("93.184.216.7:49984")));
        assert!(!single.contains(&sa("93.184.216.7:50049")));
        // Canonical variant in the set must not destroy
        // step inference (production dial set shape).
        let mixed = with_predicted_port_variants(&[
            sa("93.184.216.7:42420"),
            sa("93.184.216.7:50000"),
            sa("93.184.216.7:50016"),
            sa("93.184.216.7:50032"),
        ]);
        assert!(mixed.contains(&sa("93.184.216.7:50048")));
        assert!(!mixed.contains(&sa("93.184.216.7:50001")));
        // A full stale ranked set must not starve the
        // predicted window out of the cap (production
        // DIAL_FAILED: spray dial carried zero variants).
        let mut full: Vec<SocketAddr> = vec![sa("93.184.216.7:50000"), sa("93.184.216.7:50016")];
        for i in 0..126u16 {
            full.push(sa(&format!("93.184.{}.{}:55555", i / 250, i % 250)));
        }
        let sprayed = with_predicted_port_variants(&full);
        assert!(sprayed.len() <= MAX_DIAL_ADDRS);
        assert!(sprayed.contains(&sa("93.184.216.7:50032")));
        assert!(sprayed.contains(&sa("93.184.216.7:50208"))); // dial-p0 weighted capped window
        // Cone/canonical and private/LAN: no spray at all.
        assert_eq!(
            with_predicted_port_variants(&[sa("93.184.216.7:42420")]),
            vec![sa("93.184.216.7:42420")]
        );
        assert_eq!(
            with_predicted_port_variants(&[sa("192.168.0.111:50000")]),
            vec![sa("192.168.0.111:50000")]
        );
    }

    #[test]
    fn merge_caps_and_canonical_variants() {
        let fresh = [sa("192.168.0.111:42420")];
        let known: Vec<SocketAddr> = (0..200u16)
            .map(|i| sa(&format!("192.168.{}.{}:55555", i / 250, 10 + i % 240)))
            .collect();
        let merged = merge_ranked(fresh, known, AddrSource::Stored, &[]);
        assert_eq!(merged.len(), 32); // storage cap, not 128
        assert_eq!(merged[0], sa("192.168.0.111:42420"));
        let variants = with_canonical_variants(&[sa("192.168.0.111:55555")]);
        assert_eq!(
            variants,
            vec![sa("192.168.0.111:55555"), sa("192.168.0.111:42420")]
        );
    }

    // slice8 test
    #[test]
    fn unified_candidates_demote_double_nat_mapping() {
        use crate::connectivity_checks::CandidateKind;
        let ranked = [sa("93.184.216.7:50000"), sa("192.168.0.111:42420")];
        // Double-NAT mapping: demoted, never first.
        let unified = unify_candidates(&ranked, Some(sa("192.168.1.1:42420")), &[], &[]);
        assert_eq!(unified[0].addr, sa("93.184.216.7:50000"));
        assert_eq!(
            unified
                .iter()
                .find(|c| c.addr == sa("192.168.1.1:42420"))
                .unwrap()
                .kind,
            CandidateKind::MappedDemoted
        );
        // CGNAT mapping demoted too; public mapping ranks mapped.
        let cgnat = unify_candidates(&ranked, Some(sa("100.64.1.5:42420")), &[], &[]);
        assert_ne!(cgnat[0].addr, sa("100.64.1.5:42420"));
        let public = unify_candidates(&ranked, Some(sa("93.184.216.8:42420")), &[], &[]);
        assert_eq!(public[0].kind, CandidateKind::Mapped);
        // Dedup: same addr as ranked+mapped keeps best kind.
        let dup = unify_candidates(&ranked, Some(sa("93.184.216.7:50000")), &[], &[]);
        assert_eq!(
            dup.iter()
                .filter(|c| c.addr == sa("93.184.216.7:50000"))
                .count(),
            1
        );
    }

    // dial-p0 tests
    #[test]
    fn provenanced_ranking_corroboration_age_expiry() {
        use CandidateProvenance as P;
        let now = 10_000_000u64;
        let ranked = rank_provenanced(
            [
                // Lone fresh rendezvous claim arrives first.
                ProvenancedCandidate::new(sa("93.184.216.9:42420"), P::Rendezvous, now - 1000),
                // Corroborated signed+rendezvous candidate.
                ProvenancedCandidate::new(sa("93.184.216.7:50000"), P::Rendezvous, now - 1000),
                ProvenancedCandidate::new(sa("93.184.216.7:50000"), P::SignedRecord, now - 2000),
                // Expired rendezvous claim: dropped, not re-served.
                ProvenancedCandidate::new(
                    sa("93.184.216.8:42420"),
                    P::Rendezvous,
                    now - 31 * 60 * 1000,
                ),
                // Just-observed route beats every claim.
                ProvenancedCandidate::new(sa("93.184.216.10:51000"), P::Observed, now - 500),
            ],
            now,
            AddrSource::Dht,
            &[],
            MAX_EXACT_DIAL_PATHS,
        );
        assert_eq!(ranked[0].addr, sa("93.184.216.10:51000"));
        assert_eq!(ranked[1].addr, sa("93.184.216.7:50000"));
        assert_eq!(ranked[1].corroboration, 2);
        assert_eq!(ranked[1].provenance, P::SignedRecord);
        assert!(!ranked.iter().any(|c| c.addr == sa("93.184.216.8:42420")));
        // Unknown-age TTL claim expires under a real clock;
        // no clock (0) keeps the set.
        let unknown = [ProvenancedCandidate::new(
            sa("93.184.216.7:42420"),
            P::Rendezvous,
            0,
        )];
        // Unknown age: kept, oldest bucket (not expired,
        // not fresh). // dial-p0 falsification
        assert_eq!(
            rank_provenanced(unknown, now, AddrSource::Dht, &[], 8).len(),
            1
        );
        assert_eq!(
            rank_provenanced(unknown, 0, AddrSource::Dht, &[], 8).len(),
            1
        );
    }

    #[test]
    fn announce_ports_bound_and_mapped_only() {
        // No STUN sample port can enter: the API cannot
        // even express one (Franken-candidate class).
        assert_eq!(announce_ports(42420, None), vec![42420]);
        assert_eq!(
            announce_ports(42420, Some(sa("93.184.216.7:62000"))),
            vec![42420, 62000]
        );
        assert_eq!(
            announce_ports(42420, Some(sa("93.184.216.7:42420"))),
            vec![42420]
        );
        assert_eq!(announce_ports(0, None), Vec::<u16>::new());
        // Bound port 0 with a mapping: mapped only, and
        // the mapped port must not be mistaken for the
        // bound port (or a v6 listener port).
        assert_eq!(
            announce_ports(0, Some(sa("93.184.216.7:62000"))),
            vec![62000]
        );
    }

    #[test]
    fn announce_plan_never_assumes_v6_listener_or_port_zero() {
        // No proven v6 listener: no v6 announce, exactly.
        assert_eq!(announce_plan(42420, None, None), (vec![42420], None));
        assert_eq!(
            announce_plan(42420, Some(sa("93.184.216.7:62000")), Some(42420)),
            (vec![42420, 62000], Some(42420))
        );
        // Bound 0: mapped-only v4 plan, no panic, no
        // canonical-port invention.
        assert_eq!(
            announce_plan(0, Some(sa("93.184.216.7:62000")), None),
            (vec![62000], None)
        );
        // V6-only listener still announces (v6 only).
        assert_eq!(announce_plan(0, None, Some(42420)), (vec![], Some(42420)));
        // Nothing proven: honest empty plan.
        assert_eq!(announce_plan(0, None, None), (vec![], None));
        assert_eq!(
            announce_plan(0, Some(sa("93.184.216.7:0")), Some(0)),
            (vec![], None)
        );
    }

    #[test]
    fn reflexive_withdrawals_cover_partial_expiry_exactly() {
        let published = [
            sa("93.184.216.7:42420"),
            sa("93.184.216.7:50000"),
            sa("93.184.216.7:50016"),
        ];
        // One of three expired: exactly that one withdraws.
        assert_eq!(
            reflexive_withdrawals(&published, &published[..2]),
            vec![sa("93.184.216.7:50016")]
        );
        assert_eq!(reflexive_withdrawals(&published, &published).len(), 0);
        assert_eq!(reflexive_withdrawals(&published, &[]).len(), 3);
    }

    #[test]
    fn reflexive_samples_ephemeral_spray_evidence_and_expired_never_publish() {
        // Raw-sample TTL is 150 s, not the old 15 min: a
        // carrier mapping idle-times-out long before that.
        assert_eq!(REFLEXIVE_SAMPLE_TTL_MILLIS, 150_000);
        let now = 10_000_000u64;
        let sample = |addr: &str, age: u64, bound: bool| ReflexiveSample {
            addr: sa(addr),
            observed_at_millis: now - age,
            bound_socket: bound,
        };
        // Ephemeral re-probe: derived egress:bound first,
        // then the fresh raw samples (freshest first) as
        // spray step evidence. Derived-only publication
        // evaporated the evidence: a dialer saw only the
        // canonical port, which spray inference skips, so
        // symmetric-NAT prediction silently never ran
        // after the first refresh. Exact count: 1 + 2.
        assert_eq!(
            publishable_reflexive(
                &[
                    sample("93.184.216.7:50000", 1000, false),
                    sample("93.184.216.7:50016", 500, false)
                ],
                42420,
                now,
            ),
            vec![
                sa("93.184.216.7:42420"),
                sa("93.184.216.7:50016"),
                sa("93.184.216.7:50000"),
            ]
        );
        // Bound-socket samples publish raw behind derived.
        assert_eq!(
            publishable_reflexive(&[sample("93.184.216.7:50000", 1000, true)], 42420, now),
            vec![sa("93.184.216.7:42420"), sa("93.184.216.7:50000")]
        );
        // Expired: empty (caller withdraws), no stale union.
        assert_eq!(
            publishable_reflexive(
                &[sample(
                    "93.184.216.7:50000",
                    REFLEXIVE_SAMPLE_TTL_MILLIS + 1,
                    true
                )],
                42420,
                now,
            ),
            Vec::<SocketAddr>::new()
        );
        // Partial expiry: the expired bound sample drops
        // while the fresh ephemeral evidence stays.
        // Exact set: derived + 1 raw.
        assert_eq!(
            publishable_reflexive(
                &[
                    sample("93.184.216.7:50000", REFLEXIVE_SAMPLE_TTL_MILLIS + 1, true),
                    sample("93.184.216.7:51000", 500, false),
                ],
                42420,
                now,
            ),
            vec![sa("93.184.216.7:42420"), sa("93.184.216.7:51000")]
        );
        // Cap is exact: derived + 3 evidence, never 5+.
        let many: Vec<ReflexiveSample> = (0..6u16)
            .map(|i| {
                sample(
                    &format!("93.184.216.7:{}", 50000 + i * 16),
                    u64::from(600 - i),
                    false,
                )
            })
            .collect();
        assert_eq!(publishable_reflexive(&many, 42420, now).len(), 4);
        // v6 / private sample poison never publishes.
        assert_eq!(
            publishable_reflexive(
                &[
                    sample("[2606:4700:4700::1111]:50000", 0, true),
                    sample("192.168.0.5:50000", 0, true)
                ],
                42420,
                now,
            ),
            Vec::<SocketAddr>::new()
        );
    }

    #[test]
    fn negative_cache_demotes_and_expires() {
        let now = 10_000_000u64;
        let mut cache = NegativeCandidateCache::default();
        cache.note_failure("peer-a", sa("93.184.216.7:42420"), now);
        let demoted = cache.demote(
            "peer-a",
            vec![sa("93.184.216.7:42420"), sa("93.184.216.8:42420")],
            now + 1000,
        );
        // Per-peer: peer-b behind the same egress is not demoted.
        assert!(!cache.is_negative("peer-b", &sa("93.184.216.7:42420"), now + 1000));
        assert_eq!(demoted[0], sa("93.184.216.8:42420"));
        assert_eq!(demoted.len(), 2); // demoted, never dropped
        assert!(!cache.is_negative(
            "peer-a",
            &sa("93.184.216.7:42420"),
            now + NEGATIVE_CANDIDATE_TTL_MILLIS + 1
        ));
        // Demotion is same-scope only: a failed global
        // candidate stays ahead of untried foreign-private
        // addresses, behind untried globals.
        let scoped = cache.demote(
            "peer-a",
            vec![
                sa("93.184.216.7:42420"),
                sa("93.184.216.8:42420"),
                sa("192.168.9.9:42420"),
            ],
            now + 1000,
        );
        assert_eq!(
            scoped,
            vec![
                sa("93.184.216.8:42420"),
                sa("93.184.216.7:42420"),
                sa("192.168.9.9:42420"),
            ]
        );
    }

    #[test]
    fn spray_anchors_on_densest_cluster_not_stale_first_sample() {
        // Lone stale observed sample first (provenance
        // order), fresh signed cluster behind it: spray
        // must predict around the fresh cluster.
        let spray = with_predicted_port_variants(&[
            sa("93.184.216.7:10000"),
            sa("93.184.216.7:50000"),
            sa("93.184.216.7:50016"),
            sa("93.184.216.7:50032"),
        ]);
        assert!(spray.contains(&sa("93.184.216.7:50048")));
        assert!(!spray.contains(&sa("93.184.216.7:50001")));
        assert!(!spray.contains(&sa("93.184.216.7:10001")));
    }

    #[test]
    fn unified_candidates_drop_unusable_and_classify_v6_mapping() {
        use crate::connectivity_checks::CandidateKind;
        // Unusable ranked/predicted/relay entries never
        // become candidates; v4-mapped dedups with v4.
        let unified = unify_candidates(
            &[
                sa("203.0.113.7:42420"),
                sa("93.184.216.7:0"),
                sa("[::ffff:93.184.216.7]:50000"),
                sa("93.184.216.7:50000"),
            ],
            Some(sa("[fd00::1]:42420")),
            &[sa("240.0.0.7:50001")],
            &[sa("[2001:db8::7]:42420")],
        );
        assert_eq!(unified.len(), 2);
        assert_eq!(unified[0].addr, sa("93.184.216.7:50000"));
        assert_eq!(unified[0].kind, CandidateKind::Reflexive);
        // ULA mapping demoted, not healthy Mapped.
        assert_eq!(unified[1].addr, sa("[fd00::1]:42420"));
        assert_eq!(unified[1].kind, CandidateKind::MappedDemoted);
        // Global v6 mapping is Mapped.
        let v6 = unify_candidates(&[], Some(sa("[2606:4700:4700::1111]:42420")), &[], &[]);
        assert_eq!(v6[0].kind, CandidateKind::Mapped);
    }

    #[test]
    fn spray_base_anchored_against_stale_high_sample() {
        // Fresh sequential samples + one stale far-high
        // unioned sample: window stays around the fresh
        // cluster, step stays 16.
        let spray = with_predicted_port_variants(&[
            sa("93.184.216.7:50000"),
            sa("93.184.216.7:50016"),
            sa("93.184.216.7:64000"),
        ]);
        assert!(spray.contains(&sa("93.184.216.7:50032")));
        assert!(!spray.contains(&sa("93.184.216.7:50001")));
        assert!(!spray.contains(&sa("93.184.216.7:64016")));
        // Path cap: predicted variants never exceed it.
        let predicted = spray
            .iter()
            .filter(|a| ![50000, 50016, 64000].contains(&a.port()))
            .count();
        assert!(predicted <= MAX_SPRAY_PATHS);
    }

    // dial-p0 falsification tests
    #[test]
    fn dial_set_carries_provenance_not_restamped_stored() {
        let now = 10_000_000u64;
        let registered = vec![
            ProvenancedCandidate {
                addr: sa("93.184.216.7:50000"),
                provenance: CandidateProvenance::SignedRecord,
                observed_at_millis: now - 60_000,
                corroboration: 2,
            },
            ProvenancedCandidate::new(
                sa("93.184.216.9:42420"),
                CandidateProvenance::Rendezvous,
                now - 1000,
            ),
            // Foreign private rendezvous claim: DHT rules drop it.
            ProvenancedCandidate::new(
                sa("10.9.9.9:42420"),
                CandidateProvenance::Rendezvous,
                now - 1000,
            ),
        ];
        let claimed = [sa("93.184.216.7:50000"), sa("93.184.216.34:42420")];
        let ranked = rank_dial_set(&[], &claimed, &registered, &[], now);
        // Signed corroborated first, provenance/age intact.
        assert_eq!(ranked[0].addr, sa("93.184.216.7:50000"));
        assert_eq!(ranked[0].provenance, CandidateProvenance::SignedRecord);
        assert_eq!(ranked[0].observed_at_millis, now - 60_000);
        assert_eq!(ranked[0].corroboration, 2);
        // Registered-only candidate still dials.
        assert!(ranked.iter().any(|c| c.addr == sa("93.184.216.9:42420")));
        // Bare claimed: Stored unknown age, last.
        let bare = ranked.last().unwrap();
        assert_eq!(bare.addr, sa("93.184.216.34:42420"));
        assert_eq!(bare.provenance, CandidateProvenance::Stored);
        assert_eq!(bare.observed_at_millis, 0);
        assert!(!ranked.iter().any(|c| c.addr == sa("10.9.9.9:42420")));
    }

    #[test]
    fn rank_dial_set_caps_at_storage_bound_exactly() {
        let now = 10_000_000u64;
        let claimed: Vec<SocketAddr> = (0..200u16)
            .map(|i| {
                SocketAddr::from((
                    std::net::Ipv4Addr::new(
                        93,
                        184,
                        u8::try_from(i / 250).unwrap_or(0),
                        u8::try_from(i % 250).unwrap_or(0),
                    ),
                    42420,
                ))
            })
            .collect();
        let ranked = rank_dial_set(&[], &claimed, &[], &[], now);
        assert_eq!(ranked.len(), MAX_RANKED_DIAL_CANDIDATES);
        assert_eq!(ranked.len(), 32);
    }

    #[test]
    fn claim_age_is_announce_not_observation() {
        use CandidateProvenance as P;
        let now = 10_000_000u64;
        // Signed: authored time wins, future skew clamps.
        assert_eq!(
            ProvenancedCandidate::claim_observed_at(P::SignedRecord, now, Some(now - 3_540_000)),
            now - 3_540_000
        );
        assert_eq!(
            ProvenancedCandidate::claim_observed_at(P::SignedRecord, now, Some(now + 60_000)),
            now
        );
        // Rendezvous / unknown-authored signed: midpoint
        // of the announce window, never lookup-fresh.
        assert_eq!(
            ProvenancedCandidate::claim_observed_at(P::Rendezvous, now, None),
            now - 900_000
        );
        assert_eq!(
            ProvenancedCandidate::claim_observed_at(P::SignedRecord, now, None),
            now - 900_000
        );
        // Observed route: observation is the claim.
        assert_eq!(
            ProvenancedCandidate::claim_observed_at(P::Observed, now, None),
            now
        );
    }

    #[test]
    fn provenanced_encode_decode_round_trip() {
        let candidates = vec![
            ProvenancedCandidate {
                addr: sa("93.184.216.7:50000"),
                provenance: CandidateProvenance::SignedRecord,
                observed_at_millis: 123,
                corroboration: 3,
            },
            ProvenancedCandidate::new(
                sa("[2606:4700:4700::1111]:42420"),
                CandidateProvenance::Rendezvous,
                456,
            ),
        ];
        assert_eq!(
            decode_provenanced(&encode_provenanced(&candidates)),
            candidates
        );
        assert_eq!(
            decode_provenanced("garbage\n93.184.216.7:1|nope|1|1"),
            Vec::<ProvenancedCandidate>::new()
        );
    }
}
