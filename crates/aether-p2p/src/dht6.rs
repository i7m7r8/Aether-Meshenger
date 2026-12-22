//! Dual-stack mainline DHT over IPv6 (BEP 32), beside the
//! IPv4-only `mainline` client.
//!
//! # Why this exists
//!
//! The `mainline` crate (and therefore pkarr discovery and the
//! rendezvous client in [`crate::rendezvous`]) is hard IPv4-only:
//! its socket layer panics on an IPv6 address, its
//! compact-node codec only knows the 26-byte IPv4 form, and it
//! never sends the BEP 32 `want` argument. On an IPv6-only or
//! IPv6-preferred network (much of the world's mobile data now)
//! that leaves the DHT reachable only through whatever IPv4
//! path the carrier still provides, and a peer whose only
//! dialable address is IPv6 can never be announced or found
//! through `announce_peer`/`get_peers` at all.
//!
//! # What this module is
//!
//! A small, real BEP 5 + BEP 32 KRPC client of our own, running
//! dual-stack:
//!
//! - one UDP socket bound `[::]:`[`DHT6_SOCKET_PORT`] (ephemeral
//!   fallback) for the IPv6 DHT, and one ephemeral IPv4 socket
//!   used only to *bridge*: asking IPv4 nodes with
//!   `want: ["n4", "n6"]` returns `nodes6`, so even a device
//!   whose bootstrap hostnames have no AAAA record can walk into
//!   the IPv6 neighbourhood, and asking IPv6 nodes the same way
//!   returns IPv4 `nodes` back. IPv4 announce/lookup proper
//!   stays with the `mainline` client; this module never
//!   duplicates its routing table.
//! - `find_node` / `get_peers` queries always carry
//!   `want: ["n4", "n6"]` (BEP 32), and responses are parsed for
//!   both `nodes` (26-byte compact) and `nodes6` (38-byte
//!   compact), plus `values` peer entries of both widths
//!   (6-byte IPv4 and 18-byte IPv6 — BEP 32 peers6).
//! - iterative lookup (Kademlia-style, closest-first, bounded
//!   concurrency and deadline) over the mixed node set, so
//!   `get_peers` reaches the nodes closest to an infohash on
//!   *both* families and collects IPv6 peer candidates a
//!   v4-only client cannot even represent.
//! - `announce_peer` over the IPv6 socket with the write token
//!   from the preceding `get_peers`, so our IPv6 address (source
//!   address + announced endpoint port) is stored by the closest
//!   nodes and returned to later `get_peers` as an 18-byte
//!   peers6 value.
//!
//! Bootstrap is the same public router list as the rest of the
//! DHT ([`crate::DHT_BOOTSTRAP_NODES`], rotating window),
//! resolved for *both* A and AAAA records concurrently under a
//! deadline. Those routers are ordinary DHT peers used only to
//! join; no server is involved at any point.
//!
//! # Honest limits
//!
//! - This is a *client* of the IPv6 DHT: it queries and
//!   announces, it does not serve other nodes' queries or hold
//!   a routing table between calls (each lookup walks from the
//!   bootstrap/seed set). That is the same posture the
//!   `mainline` client takes behind CGNAT (adaptive client
//!   mode), and it is enough for rendezvous: announce and
//!   lookup are the operations messaging/calls need.
//! - If the device/network has no IPv6 at all, the client
//!   still bridges over IPv4 (`want n6` learns
//!   `nodes6`/peers6 it cannot dial itself but can hand to
//!   the dialer). A bound `[::]` socket alone is not proof
//!   of an IPv6 route (it binds on IPv4-only networks), so
//!   [`Dht6Client::ipv6_available`] additionally requires an
//!   IPv6 bootstrap seed or an IPv6 node that has answered —
//!   never a fake dual-stack claim.
//! - `get_peers` answers are unauthenticated claims, exactly as
//!   on IPv4: candidates are filtered (global unicast only —
//!   loopback/ULA/link-local/documentation/transition-embedded
//!   forms dropped), deduplicated and capped, and identity is
//!   verified on dial by the caller.
//! - The DHT node id is random per client, not BEP 42
//!   IP-derived: some storing nodes deprioritise non-secure
//!   ids, which can reduce how many nodes store our announce.
//!   The receipt count from [`Dht6Client::announce`] is the
//!   honest signal.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tracing::debug;

/// UDP port of the IPv6 DHT socket: canonical endpoint port
/// 42420, pkarr DHT 42421, rendezvous DHT 42422, this 42423.
/// A stable port keeps the NAT/firewall mapping (where one
/// exists on IPv6) and the announced source consistent across
/// restarts; ephemeral fallback when taken.
pub const DHT6_SOCKET_PORT: u16 = 42423;

/// Most peer candidates one dual-stack lookup returns (same
/// bound as the IPv4 rendezvous lookup).
pub const MAX_DHT6_PEERS: usize = 1024;

/// Concurrent queries per iterative round. Eight walks the
/// closest set fast without a query storm; the batch also
/// ends early once answers stop arriving (see
/// [`BATCH_QUIET`]), so dead nodes do not tax every round.
const QUERY_ALPHA: usize = 8;

/// Closest nodes an iterative lookup converges on (Kademlia K).
const CLOSEST_K: usize = 20;

/// Most nodes one lookup will query before giving up: bounds
/// work against a poisoned neighbourhood that keeps inventing
/// closer nodes.
const MAX_QUERIED_NODES: usize = 64;

/// Most known nodes retained during one lookup.
const MAX_KNOWN_NODES: usize = 512;

/// Per-request timeout, matching the IPv4 DHT clients
/// (`crate::DHT_REQUEST_TIMEOUT`, 900 ms): an iterative query
/// otherwise ends at its slowest dead node's timeout.
const REQUEST_TIMEOUT: Duration = Duration::from_millis(900);

/// A query batch ends once at least one answer arrived and no
/// further answer has landed for this long, instead of waiting
/// out every dead node's full request timeout each round.
const BATCH_QUIET: Duration = Duration::from_millis(200);

/// Largest KRPC datagram accepted. A `get_peers` answer with
/// 20 nodes6 + values is ~1.5 `KiB`; 8 `KiB` bounds a hostile
/// sender's allocation without dropping real answers.
const MAX_KRPC_BYTES: usize = 8192;

/// Overall deadline for resolving bootstrap hostnames (both
/// families, concurrently), matching the IPv4 fast-join bound.
const BOOTSTRAP_RESOLVE_DEADLINE: Duration = Duration::from_millis(1500);

/// Most addresses kept per bootstrap hostname per family.
const BOOTSTRAP_ADDRS_PER_FAMILY: usize = 2;

// ----------------------------------------------------------------
// Compact node / peer codecs (BEP 5 + BEP 32)
// ----------------------------------------------------------------

/// One DHT node learned from a `nodes`/`nodes6` answer: its
/// 160-bit id and the UDP address other nodes reported for it.
/// A claim, like every DHT answer — never a contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Dht6Node {
    /// 160-bit DHT node id.
    pub id: [u8; 20],
    /// Reported UDP address (IPv4 from `nodes`, IPv6 from
    /// `nodes6`).
    pub addr: SocketAddr,
}

/// Parse compact node info: 26-byte entries for `nodes`
/// (20-byte id + IPv4 + port), 38-byte entries for `nodes6`
/// (20-byte id + IPv6 + port). A trailing partial entry is
/// ignored, never guessed at.
#[must_use]
pub fn parse_compact_nodes(bytes: &[u8], ipv6: bool) -> Vec<Dht6Node> {
    let width = if ipv6 { 38 } else { 26 };
    bytes
        .chunks_exact(width)
        .filter_map(|entry| {
            let id: [u8; 20] = entry.get(..20)?.try_into().ok()?;
            let addr = if ipv6 {
                let ip: [u8; 16] = entry.get(20..36)?.try_into().ok()?;
                let port = u16::from_be_bytes(entry.get(36..38)?.try_into().ok()?);
                SocketAddr::from((ip, port))
            } else {
                let ip: [u8; 4] = entry.get(20..24)?.try_into().ok()?;
                let port = u16::from_be_bytes(entry.get(24..26)?.try_into().ok()?);
                SocketAddr::from((ip, port))
            };
            Some(Dht6Node { id, addr })
        })
        .collect()
}

/// Encode nodes of one family as compact node info (the
/// inverse of [`parse_compact_nodes`]); nodes of the other
/// family are skipped.
#[must_use]
pub fn encode_compact_nodes(nodes: &[Dht6Node], ipv6: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for node in nodes {
        let (matches_family, octets, octets_len, port) = match node.addr {
            SocketAddr::V6(addr) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&addr.ip().octets());
                (ipv6, octets, 16, addr.port())
            }
            SocketAddr::V4(addr) => {
                let mut octets = [0u8; 16];
                octets[..4].copy_from_slice(&addr.ip().octets());
                (!ipv6, octets, 4, addr.port())
            }
        };
        if matches_family {
            out.extend_from_slice(&node.id);
            out.extend_from_slice(&octets[..octets_len]);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    out
}

/// Parse one `values` peer entry: 6 bytes is an IPv4 peer,
/// 18 bytes is a BEP 32 IPv6 peer (peers6). Anything else is
/// not a peer claim we can dial.
#[must_use]
pub fn parse_compact_peer(bytes: &[u8]) -> Option<SocketAddr> {
    match bytes.len() {
        6 => {
            let ip: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
            let port = u16::from_be_bytes(bytes.get(4..6)?.try_into().ok()?);
            Some(SocketAddr::from((ip, port)))
        }
        18 => {
            let ip: [u8; 16] = bytes.get(..16)?.try_into().ok()?;
            let port = u16::from_be_bytes(bytes.get(16..18)?.try_into().ok()?);
            Some(SocketAddr::from((ip, port)))
        }
        _ => None,
    }
}

/// Encode one peer as a compact `values` entry (6 or 18 bytes).
#[must_use]
pub fn encode_compact_peer(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(18);
    match addr {
        SocketAddr::V4(v4) => out.extend_from_slice(&v4.ip().octets()),
        SocketAddr::V6(v6) => out.extend_from_slice(&v6.ip().octets()),
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

/// Whether an IPv6 address is global unicast a peer could
/// actually own: `2000::/3` minus the special ranges inside it
/// (documentation, Teredo, benchmarking, ORCHID, AMT/AS112/
/// drone-remote-id prefixes). Everything outside `2000::/3`
/// — loopback, ULA, link-local, multicast, unspecified,
/// IPv4-mapped/translated, NAT64, 6to4, discard — is not a
/// dialable peer address, and a `values`/`nodes6` entry
/// carrying one is poison or stale LAN state. Mirrors the
/// IPv6 half of `endpoints::scope`.
#[must_use]
pub fn is_global_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    if seg[0] & 0xe000 != 0x2000 {
        return false;
    }
    // 2001:db8::/32 documentation, 3fff::/20 documentation.
    if (seg[0] == 0x2001 && seg[1] == 0x0db8) || (seg[0] == 0x3fff && seg[1] & 0xf000 == 0) {
        return false;
    }
    if seg[0] == 0x2001 {
        match seg[1] {
            // Teredo 2001::/32 (embedded IPv4, XOR-obfuscated),
            // benchmarking 2001:2::/48, AMT 2001:3::/32,
            // AS112 2001:4:112::/48, ORCHID 2001:10::/28 and
            // 2001:20::/28, drone remote ID 2001:4f::/32-ish.
            s if matches!(s, 0x0000 | 0x0002 | 0x0003 | 0x0004 | 0x004f)
                || s & 0xfff0 == 0x0010
                || s & 0xfff0 == 0x0020 =>
            {
                return false;
            }
            _ => {}
        }
    }
    // 2002::/16 6to4 embeds an IPv4 in seg[1..3].
    seg[0] != 0x2002
}

/// Whether one IPv6 candidate is dialable at all: global
/// unicast, non-zero port. (`allow_loopback` is the explicit
/// testnet mode, set only when the caller seeded loopback
/// bootstrap nodes itself.)
#[must_use]
pub fn is_dialable_peer6(addr: SocketAddrV6) -> bool {
    addr.port() != 0 && is_global_ipv6(*addr.ip())
}

fn node_addr_usable(addr: SocketAddr, allow_loopback: bool) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr {
        SocketAddr::V6(v6) => is_global_ipv6(*v6.ip()) || (allow_loopback && v6.ip().is_loopback()),
        SocketAddr::V4(v4) => {
            let ip = *v4.ip();
            !ip.is_unspecified()
                && !ip.is_broadcast()
                && !ip.is_multicast()
                && !ip.is_link_local()
                && (allow_loopback || !ip.is_loopback())
        }
    }
}

// ----------------------------------------------------------------
// Minimal bencode (KRPC only: bounded depth and size)
// ----------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum BValue {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<BValue>),
    Dict(Vec<(Vec<u8>, BValue)>),
}

impl BValue {
    fn get(&self, key: &[u8]) -> Option<&BValue> {
        match self {
            Self::Dict(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            _ => None,
        }
    }

    fn as_list(&self) -> Option<&[BValue]> {
        match self {
            Self::List(items) => Some(items),
            _ => None,
        }
    }
}

fn parse_bencode(input: &[u8]) -> Option<BValue> {
    fn parse_at(input: &[u8], pos: &mut usize, depth: usize) -> Option<BValue> {
        if depth > 8 || *pos >= input.len() {
            return None;
        }
        match input[*pos] {
            b'i' => {
                let end = input[*pos..].iter().position(|&b| b == b'e')? + *pos;
                let text = std::str::from_utf8(input.get(*pos + 1..end)?).ok()?;
                let value: i64 = text.parse().ok()?;
                *pos = end + 1;
                Some(BValue::Int(value))
            }
            b'l' => {
                *pos += 1;
                let mut items = Vec::new();
                while input.get(*pos) != Some(&b'e') {
                    if items.len() >= 1024 {
                        return None;
                    }
                    items.push(parse_at(input, pos, depth + 1)?);
                }
                *pos += 1;
                Some(BValue::List(items))
            }
            b'd' => {
                *pos += 1;
                let mut entries = Vec::new();
                while input.get(*pos) != Some(&b'e') {
                    if entries.len() >= 256 {
                        return None;
                    }
                    let BValue::Bytes(key) = parse_at(input, pos, depth + 1)? else {
                        return None;
                    };
                    let value = parse_at(input, pos, depth + 1)?;
                    entries.push((key, value));
                }
                *pos += 1;
                Some(BValue::Dict(entries))
            }
            b'0'..=b'9' => {
                let colon = input[*pos..].iter().position(|&b| b == b':')? + *pos;
                let text = std::str::from_utf8(input.get(*pos..colon)?).ok()?;
                let len: usize = text.parse().ok()?;
                let start = colon + 1;
                let end = start.checked_add(len)?;
                let bytes = input.get(start..end)?.to_vec();
                *pos = end;
                Some(BValue::Bytes(bytes))
            }
            _ => None,
        }
    }
    if input.len() > MAX_KRPC_BYTES {
        return None;
    }
    let mut pos = 0;
    let value = parse_at(input, &mut pos, 0)?;
    (pos == input.len()).then_some(value)
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(bytes);
}

/// BEP 32 `want` argument: ask for both families, always.
/// `want: ["n4", "n6"]` is what makes a dual-stack node answer
/// with `nodes` *and* `nodes6`; without it an IPv6 query only
/// ever learns IPv6 nodes and an IPv4 query never learns any.
fn push_want(out: &mut Vec<u8>) {
    out.extend_from_slice(b"4:wantl2:n42:n6e");
}

/// One KRPC query. Dict keys are emitted in bencode sorted
/// order (`a`, `q`, `t`, `v`, `y`; argument keys sorted per
/// query), as strict KRPC parsers require.
fn krpc_query(txn: [u8; 2], id: &[u8; 20], method: &str, args: &dyn Fn(&mut Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(b"d1:ad2:id20:");
    out.extend_from_slice(id);
    args(&mut out);
    out.extend_from_slice(b"e1:q");
    push_bytes(&mut out, method.as_bytes());
    out.extend_from_slice(b"1:t2:");
    out.extend_from_slice(&txn);
    // Client version (BEP 5 `v`): "AE" + protocol revision.
    out.extend_from_slice(b"1:v4:AE011:y1:qe");
    out
}

fn find_node_query(txn: [u8; 2], id: &[u8; 20], target: &[u8; 20]) -> Vec<u8> {
    krpc_query(txn, id, "find_node", &|out| {
        out.extend_from_slice(b"6:target20:");
        out.extend_from_slice(target);
        push_want(out);
    })
}

fn get_peers_query(txn: [u8; 2], id: &[u8; 20], infohash: &[u8; 20]) -> Vec<u8> {
    krpc_query(txn, id, "get_peers", &|out| {
        out.extend_from_slice(b"9:info_hash20:");
        out.extend_from_slice(infohash);
        push_want(out);
    })
}

fn announce_peer_query(
    txn: [u8; 2],
    id: &[u8; 20],
    infohash: &[u8; 20],
    port: u16,
    token: &[u8],
) -> Vec<u8> {
    krpc_query(txn, id, "announce_peer", &|out| {
        // Argument keys sorted: id (already emitted),
        // implied_port, info_hash, port, token.
        out.extend_from_slice(b"12:implied_porti0e9:info_hash20:");
        out.extend_from_slice(infohash);
        out.extend_from_slice(format!("4:porti{port}e5:token").as_bytes());
        push_bytes(out, token);
    })
}

fn ping_query(txn: [u8; 2], id: &[u8; 20]) -> Vec<u8> {
    krpc_query(txn, id, "ping", &|_| {})
}

/// A parsed KRPC response (`y = r`), or an error reply
/// (`y = e`, counted as answered-but-refused).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KrpcResponse {
    /// Responder node id.
    pub id: [u8; 20],
    /// IPv4 nodes from `nodes`.
    pub nodes: Vec<Dht6Node>,
    /// IPv6 nodes from `nodes6`.
    pub nodes6: Vec<Dht6Node>,
    /// Peer claims from `values`, both widths.
    pub peers: Vec<SocketAddr>,
    /// Write token for a later `announce_peer`, when present.
    pub token: Option<Vec<u8>>,
    /// Our external address as the responder saw it (`ip`,
    /// 6- or 18-byte compact), when present.
    pub external: Option<SocketAddr>,
}

/// Parse one KRPC datagram as the response to `txn`. Anything
/// else — a query, another transaction's answer, garbage, an
/// error reply — is `None`; callers that need the error case
/// use [`krpc_is_error_reply`].
#[must_use]
pub fn parse_krpc_response(bytes: &[u8], txn: [u8; 2]) -> Option<KrpcResponse> {
    let root = parse_bencode(bytes)?;
    if root.get(b"t")?.as_bytes()? != txn || root.get(b"y")?.as_bytes()? != b"r" {
        return None;
    }
    let args = root.get(b"r")?;
    let id: [u8; 20] = args.get(b"id")?.as_bytes()?.try_into().ok()?;
    let nodes = args
        .get(b"nodes")
        .and_then(BValue::as_bytes)
        .map_or_else(Vec::new, |bytes| parse_compact_nodes(bytes, false));
    let nodes6 = args
        .get(b"nodes6")
        .and_then(BValue::as_bytes)
        .map_or_else(Vec::new, |bytes| parse_compact_nodes(bytes, true));
    let peers = match args.get(b"values") {
        Some(BValue::List(values)) => values
            .iter()
            .filter_map(|value| value.as_bytes().and_then(parse_compact_peer))
            .collect(),
        _ => Vec::new(),
    };
    let token = args
        .get(b"token")
        .and_then(BValue::as_bytes)
        .map(<[u8]>::to_vec);
    let external = args
        .get(b"ip")
        .and_then(BValue::as_bytes)
        .and_then(parse_compact_peer);
    Some(KrpcResponse {
        id,
        nodes,
        nodes6,
        peers,
        token,
        external,
    })
}

/// Whether `bytes` is a KRPC error reply (`y = e`) to `txn`:
/// the node answered and refused (bad token, method unknown),
/// which is information, not silence.
#[must_use]
pub fn krpc_is_error_reply(bytes: &[u8], txn: [u8; 2]) -> bool {
    parse_bencode(bytes).is_some_and(|root| {
        root.get(b"t").and_then(BValue::as_bytes) == Some(&txn[..])
            && root.get(b"y").and_then(BValue::as_bytes) == Some(b"e")
            && root.get(b"e").and_then(BValue::as_list).is_some_and(|e| {
                e.len() == 2 && e[0].as_int().is_some() && e[1].as_bytes().is_some()
            })
    })
}

fn txn_of(bytes: &[u8]) -> Option<[u8; 2]> {
    parse_bencode(bytes)?.get(b"t")?.as_bytes()?.try_into().ok()
}

// ----------------------------------------------------------------
// Iterative dual-stack lookup
// ----------------------------------------------------------------

/// Outcome of a dual-stack `get_peers`: candidates of both
/// families plus how the query actually went. `completed`
/// false with no peers is "unknown", never "peer offline" —
/// same honesty contract as the IPv4 rendezvous lookup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dht6Lookup {
    /// IPv4 peer candidates (6-byte `values` entries).
    pub peers: Vec<SocketAddrV4>,
    /// IPv6 peer candidates (18-byte peers6 `values` entries).
    pub peers6: Vec<SocketAddrV6>,
    /// Closest IPv6 routing nodes seen (`nodes6`), for status
    /// surfaces that show the real neighbourhood.
    pub nodes6: Vec<Dht6Node>,
    /// Closest IPv4 routing nodes seen (`nodes`).
    pub nodes: Vec<Dht6Node>,
    /// Nodes that answered at all.
    pub answered: usize,
    /// Whether the closest set was exhausted before the
    /// deadline (the query ran to completion).
    pub completed: bool,
}

/// Outcome of a dual-stack `find_node`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dht6FindNode {
    /// Closest nodes of both families, closest first.
    pub closest: Vec<Dht6Node>,
    /// Nodes that answered at all.
    pub answered: usize,
    /// Whether the closest set was exhausted.
    pub completed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QueryKind {
    FindNode,
    GetPeers,
}

struct IterativeOutcome {
    peers: Vec<SocketAddr>,
    known: Vec<Dht6Node>,
    tokens: Vec<(SocketAddr, Vec<u8>)>,
    answered: usize,
    completed: bool,
}

fn xor_distance(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut out = [0u8; 20];
    for (slot, (x, y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
        *slot = x ^ y;
    }
    out
}

/// Random DHT node id. Not an identity — the endpoint id is
/// the identity; this only names our place in the DHT
/// keyspace for one client lifetime.
fn random_node_id() -> [u8; 20] {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher as _, Hasher as _};
    let mut out = [0u8; 20];
    for (index, chunk) in out.chunks_mut(8).enumerate() {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u64(u64::from(std::process::id()));
        hasher.write_usize(index);
        hasher.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
        );
        let bytes = hasher.finish().to_be_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

/// One in-flight query awaiting its answer: the only source
/// address whose reply may satisfy it, a generation (so a
/// dropped/aborted query's cleanup can never evict a later
/// query that reused the transaction id), and the waiter.
struct PendingQuery {
    expected: SocketAddr,
    generation: u64,
    waiter: oneshot::Sender<(SocketAddr, Vec<u8>)>,
}

type PendingQueries = Mutex<HashMap<[u8; 2], PendingQuery>>;

/// Normalize an IPv4-mapped IPv6 source (`::ffff:a.b.c.d`,
/// what a dual-stack `[::]` socket reports for IPv4 senders)
/// to its IPv4 form so source validation compares like with
/// like. Everything else passes through.
fn normalize_source(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::from((v4, v6.port())),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Removes its pending-query entry on drop — including when
/// the query future is aborted (quiet-batch early exit),
/// which previously leaked the entry (and its dead waiter)
/// for the life of the client. Generation-checked: if the
/// receiver already consumed our entry and a new query
/// reused the transaction id, that entry is not ours to drop.
struct PendingGuard {
    inner: Arc<Inner>,
    txn: [u8; 2],
    generation: u64,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.inner.pending.lock()
            && pending
                .get(&self.txn)
                .is_some_and(|query| query.generation == self.generation)
        {
            pending.remove(&self.txn);
        }
    }
}

struct Inner {
    id: [u8; 20],
    sock6: Option<Arc<UdpSocket>>,
    sock4: Option<Arc<UdpSocket>>,
    bootstrap: Vec<SocketAddr>,
    allow_loopback: bool,
    txn: AtomicU16,
    generation: AtomicU64,
    pending: PendingQueries,
    /// An IPv6 node has actually answered us: proof of a
    /// working IPv6 route, which a bound `[::]` socket alone
    /// is not (it binds happily on IPv4-only networks).
    v6_answered: AtomicBool,
}

/// Dual-stack BEP 32 DHT client. Cheap to clone (shared
/// sockets); concurrent lookups/announces are demultiplexed by
/// transaction id on the shared sockets.
#[derive(Clone)]
pub struct Dht6Client {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Dht6Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dht6Client")
            .field("ipv6_available", &self.ipv6_available())
            .field("bootstrap", &self.inner.bootstrap.len())
            .finish_non_exhaustive()
    }
}

impl Dht6Client {
    /// Join through a rotating window of the public bootstrap
    /// routers, resolved for both A and AAAA records.
    ///
    /// # Errors
    /// When no UDP socket of either family can be bound.
    pub async fn new() -> crate::Result<Self> {
        Self::with_bootstrap_hosts(&crate::rotated_bootstrap_nodes()).await
    }

    /// Join through `hosts` (`"host:port"`), resolving both
    /// address families concurrently under one deadline.
    /// Hostnames that do not resolve in time are dropped for
    /// this client; if nothing resolves the client still
    /// builds (lookups then honestly answer nothing) rather
    /// than failing the caller's whole DHT start.
    ///
    /// # Errors
    /// When no UDP socket of either family can be bound.
    pub async fn with_bootstrap_hosts(hosts: &[String]) -> crate::Result<Self> {
        let bootstrap = resolve_bootstrap_dual(hosts).await;
        Self::with_bootstrap_addrs(bootstrap).await
    }

    /// Join through already-resolved bootstrap addresses
    /// (tests seed a loopback fake node this way; a loopback
    /// seed also enables the explicit testnet mode that keeps
    /// loopback nodes/peers instead of filtering them as
    /// poison).
    ///
    /// # Errors
    /// When no UDP socket of either family can be bound.
    pub async fn with_bootstrap_addrs(bootstrap: Vec<SocketAddr>) -> crate::Result<Self> {
        let allow_loopback = bootstrap.iter().any(|addr| addr.ip().is_loopback());
        let sock6 = bind_v6().await;
        let sock4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .await
            .ok()
            .map(Arc::new);
        if sock6.is_none() && sock4.is_none() {
            return Err(crate::P2pError::Transport(
                "dual-stack DHT: no UDP socket could be bound".into(),
            ));
        }
        let id = random_node_id();
        let inner = Arc::new(Inner {
            id,
            sock6,
            sock4,
            bootstrap,
            allow_loopback,
            // Seed the transaction counter from the random
            // node id: a counter starting at 0 every launch
            // makes the first queries' ids trivially guessable
            // to anyone who wants to race a forged reply.
            txn: AtomicU16::new(u16::from_be_bytes([id[0], id[1]])),
            generation: AtomicU64::new(0),
            pending: Mutex::new(HashMap::new()),
            v6_answered: AtomicBool::new(false),
        });
        for socket in [&inner.sock6, &inner.sock4].into_iter().flatten() {
            spawn_receiver(Arc::clone(socket), Arc::downgrade(&inner));
        }
        Ok(Self { inner })
    }

    /// Whether IPv6 DHT traffic can actually flow — the
    /// honest dual-stack signal. A bound `[::]` socket alone
    /// proves nothing (it binds on IPv4-only networks too),
    /// so this also requires an IPv6 bootstrap seed to talk
    /// to or an IPv6 node that has already answered us.
    /// `false` means IPv4 bridging only (`want n6` still
    /// learns nodes6/peers6, and a learned node answering
    /// flips this true).
    #[must_use]
    pub fn ipv6_available(&self) -> bool {
        self.inner.sock6.is_some()
            && (self.inner.v6_answered.load(Ordering::Relaxed)
                || self.inner.bootstrap.iter().any(SocketAddr::is_ipv6))
    }

    /// Bootstrap addresses this client seeds lookups from,
    /// both families.
    #[must_use]
    pub fn bootstrap_addrs(&self) -> &[SocketAddr] {
        &self.inner.bootstrap
    }

    /// Our IPv6 DHT socket address, when bound.
    #[must_use]
    pub fn local_addr6(&self) -> Option<SocketAddr> {
        self.inner
            .sock6
            .as_ref()
            .and_then(|socket| socket.local_addr().ok())
    }

    fn socket_for(&self, addr: SocketAddr) -> Option<&Arc<UdpSocket>> {
        match addr {
            SocketAddr::V6(_) => self.inner.sock6.as_ref(),
            SocketAddr::V4(_) => self.inner.sock4.as_ref(),
        }
    }

    /// Send one query and wait for its response. `Ok(None)`
    /// is an error reply or a timeout — the node did not give
    /// a usable answer; the boolean in the tuple says whether
    /// it answered at all.
    async fn query(
        &self,
        addr: SocketAddr,
        build: &(dyn Fn([u8; 2]) -> Vec<u8> + Sync),
        timeout: Duration,
    ) -> (Option<KrpcResponse>, bool) {
        let Some(socket) = self.socket_for(addr) else {
            return (None, false);
        };
        // Allocate a transaction id no in-flight query holds:
        // the 16-bit space wraps under a burst of concurrent
        // lookups, and inserting over a live entry would
        // silently orphan that query's waiter.
        let generation = self.inner.generation.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        let txn = {
            let Ok(mut pending) = self.inner.pending.lock() else {
                return (None, false);
            };
            let mut txn = [0u8; 2];
            for _ in 0..=u16::MAX {
                txn = self.inner.txn.fetch_add(1, Ordering::SeqCst).to_be_bytes();
                if !pending.contains_key(&txn) {
                    break;
                }
            }
            if pending.contains_key(&txn) {
                return (None, false);
            }
            pending.insert(
                txn,
                PendingQuery {
                    expected: addr,
                    generation,
                    waiter: tx,
                },
            );
            txn
        };
        // Cleanup on every exit path, abort included.
        let _guard = PendingGuard {
            inner: Arc::clone(&self.inner),
            txn,
            generation,
        };
        let sent = socket.send_to(&build(txn), addr).await.is_ok();
        if !sent {
            return (None, false);
        }
        // The receiver only dispatches replies whose source
        // is the node we asked, so `from` is already checked;
        // keep the comparison as a belt-and-braces guard.
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok((from, bytes))) if normalize_source(from) == addr => {
                if addr.is_ipv6() {
                    self.inner.v6_answered.store(true, Ordering::Relaxed);
                }
                if let Some(response) = parse_krpc_response(&bytes, txn) {
                    (Some(response), true)
                } else {
                    (None, krpc_is_error_reply(&bytes, txn))
                }
            }
            _ => (None, false),
        }
    }

    /// KRPC `ping` one node (either family): did it answer
    /// with a valid response inside `timeout`?
    pub async fn ping(&self, addr: SocketAddr, timeout: Duration) -> bool {
        let id = self.inner.id;
        self.query(addr, &|txn| ping_query(txn, &id), timeout)
            .await
            .0
            .is_some()
    }

    /// Iterative dual-stack walk toward `target`.
    #[expect(clippy::too_many_lines)] // one cohesive Kademlia walk: seed, batch, merge, converge
    async fn iterative(
        &self,
        target: [u8; 20],
        kind: QueryKind,
        timeout: Duration,
    ) -> IterativeOutcome {
        let deadline = tokio::time::Instant::now() + timeout;
        // Known nodes by address; bootstrap seeds start with
        // no id (queried first, id learned from the answer).
        let mut known: HashMap<SocketAddr, Option<[u8; 20]>> = HashMap::new();
        // Seed from at most 8 bootstrap addresses per family:
        // a caller may hand us a long cached-routing list, and
        // querying every seed before walking would burn the
        // whole query budget on entry points. Per-family caps
        // (not one mixed cap, IPv6 first) keep the IPv4 bridge
        // seeded even when every router resolved AAAA — the
        // bridge is how a v6-dead network still learns nodes6,
        // and how a v4-dead one still learns nodes.
        let mut seeded6 = 0usize;
        let mut seeded4 = 0usize;
        for addr in self.inner.bootstrap.iter().copied() {
            if self.socket_for(addr).is_none() {
                continue;
            }
            let slot = if addr.is_ipv6() {
                &mut seeded6
            } else {
                &mut seeded4
            };
            if *slot < 8 {
                *slot += 1;
                known.insert(addr, None);
            }
        }
        let mut queried: HashSet<SocketAddr> = HashSet::new();
        let mut peers: Vec<SocketAddr> = Vec::new();
        let mut seen_peers: HashSet<SocketAddr> = HashSet::new();
        let mut tokens: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        let mut answered = 0usize;
        let mut completed = false;
        loop {
            if queried.len() >= MAX_QUERIED_NODES {
                break;
            }
            // Closest unqueried candidates: unknown-id seeds
            // first (they are how we enter the keyspace), then
            // by XOR distance to the target.
            let mut candidates: Vec<(Option<[u8; 20]>, SocketAddr)> = known
                .iter()
                .filter(|(addr, _)| !queried.contains(addr))
                .map(|(addr, id)| (*id, *addr))
                .collect();
            // Deterministic order: unknown-id seeds first
            // (IPv6 seeds before IPv4 — this client exists for
            // the v6 path), then known nodes by XOR distance.
            // The address itself breaks remaining ties so the
            // walk never depends on hash-map iteration order.
            candidates.sort_by_key(|(id, addr)| {
                (
                    u8::from(id.is_some()),
                    id.map_or([0xff; 20], |id| xor_distance(&id, &target)),
                    u8::from(addr.is_ipv4()),
                    *addr,
                )
            });
            // Completion: every one of the closest K known
            // nodes (by id) has been queried.
            let mut by_distance: Vec<([u8; 20], SocketAddr)> = known
                .iter()
                .filter_map(|(addr, id)| id.map(|id| (xor_distance(&id, &target), *addr)))
                .collect();
            by_distance.sort();
            if !by_distance.is_empty()
                && candidates.iter().all(|(id, _)| id.is_some())
                && by_distance
                    .iter()
                    .take(CLOSEST_K)
                    .all(|(_, addr)| queried.contains(addr))
            {
                completed = true;
                break;
            }
            if candidates.is_empty() {
                completed = answered > 0;
                break;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let batch: Vec<SocketAddr> = candidates
                .into_iter()
                .take(QUERY_ALPHA.max(self.inner.bootstrap.len().min(12)))
                .map(|(_, addr)| addr)
                .filter(|addr| queried.insert(*addr))
                .collect();
            if batch.is_empty() {
                break;
            }
            // Fire the batch concurrently; collect until all
            // answered, the request timeout, or answers go
            // quiet after at least one landed.
            let id = self.inner.id;
            let request_timeout = REQUEST_TIMEOUT.min(remaining);
            let mut in_flight = tokio::task::JoinSet::new();
            for addr in batch {
                let client = self.clone();
                in_flight.spawn(async move {
                    let build = |txn: [u8; 2]| match kind {
                        QueryKind::FindNode => find_node_query(txn, &id, &target),
                        QueryKind::GetPeers => get_peers_query(txn, &id, &target),
                    };
                    let (response, answered) = client.query(addr, &build, request_timeout).await;
                    (addr, response, answered)
                });
            }
            let batch_deadline = tokio::time::Instant::now() + request_timeout;
            let mut last_answer = tokio::time::Instant::now();
            let mut batch_answered = 0usize;
            while !in_flight.is_empty() {
                let wait = batch_deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .min(if batch_answered > 0 {
                        (last_answer + BATCH_QUIET)
                            .saturating_duration_since(tokio::time::Instant::now())
                    } else {
                        request_timeout
                    });
                if wait.is_zero() {
                    break;
                }
                match tokio::time::timeout(wait, in_flight.join_next()).await {
                    Ok(Some(Ok((addr, response, did_answer)))) => {
                        if did_answer {
                            answered += 1;
                            batch_answered += 1;
                            last_answer = tokio::time::Instant::now();
                        }
                        if let Some(response) = response {
                            known.insert(addr, Some(response.id));
                            if let Some(token) = response.token {
                                tokens.push((addr, token));
                            }
                            for peer in response.peers {
                                if peers.len() < MAX_DHT6_PEERS && seen_peers.insert(peer) {
                                    peers.push(peer);
                                }
                            }
                            for node in response.nodes.into_iter().chain(response.nodes6) {
                                if known.len() >= MAX_KNOWN_NODES {
                                    break;
                                }
                                if node_addr_usable(node.addr, self.inner.allow_loopback)
                                    && self.socket_for(node.addr).is_some()
                                {
                                    known.entry(node.addr).or_insert(Some(node.id));
                                }
                            }
                        }
                    }
                    Ok(Some(Err(_))) => {}
                    Ok(None) | Err(_) => break,
                }
            }
            in_flight.abort_all();
        }
        let mut known_nodes: Vec<Dht6Node> = known
            .into_iter()
            .filter_map(|(addr, id)| id.map(|id| Dht6Node { id, addr }))
            .collect();
        known_nodes.sort_by_key(|node| xor_distance(&node.id, &target));
        IterativeOutcome {
            peers,
            known: known_nodes,
            tokens,
            answered,
            completed,
        }
    }

    /// Dual-stack `find_node`: the closest nodes to `target`
    /// on both families, asking every node for `nodes` and
    /// `nodes6` (BEP 32 `want`).
    pub async fn find_node(&self, target: [u8; 20], timeout: Duration) -> Dht6FindNode {
        let outcome = self.iterative(target, QueryKind::FindNode, timeout).await;
        Dht6FindNode {
            closest: outcome.known.into_iter().take(CLOSEST_K).collect(),
            answered: outcome.answered,
            completed: outcome.completed,
        }
    }

    /// Dual-stack `get_peers`: walk to the nodes closest to
    /// `infohash` on both families and collect peer claims of
    /// both widths, filtered to dialable addresses (global
    /// IPv6; the IPv4 side keeps the rendezvous rules via the
    /// caller's filter — here only undialable forms drop).
    pub async fn get_peers(&self, infohash: [u8; 20], timeout: Duration) -> Dht6Lookup {
        let outcome = self.iterative(infohash, QueryKind::GetPeers, timeout).await;
        let mut peers = Vec::new();
        let mut peers6 = Vec::new();
        for peer in outcome.peers {
            match peer {
                SocketAddr::V4(v4) => {
                    if node_addr_usable(peer, self.inner.allow_loopback) && !v4.ip().is_private() {
                        peers.push(v4);
                    }
                }
                SocketAddr::V6(v6) => {
                    if is_dialable_peer6(v6)
                        || (self.inner.allow_loopback && v6.ip().is_loopback() && v6.port() != 0)
                    {
                        peers6.push(v6);
                    }
                }
            }
        }
        let (nodes, nodes6): (Vec<Dht6Node>, Vec<Dht6Node>) = outcome
            .known
            .into_iter()
            .take(CLOSEST_K * 2)
            .partition(|node| node.addr.is_ipv4());
        Dht6Lookup {
            peers,
            peers6,
            nodes6: nodes6.into_iter().take(CLOSEST_K).collect(),
            nodes: nodes.into_iter().take(CLOSEST_K).collect(),
            answered: outcome.answered,
            completed: outcome.completed,
        }
    }

    /// Announce this node as a peer under `infohash` on both
    /// families this client can send on: iterative
    /// `get_peers` for write tokens, then `announce_peer`
    /// (`implied_port` 0, explicit endpoint `port`) to the
    /// closest token holders. Over the IPv6 socket the stored
    /// peer is our IPv6 source address + `port` — the `peers6`
    /// entry later lookups return. Returns how many nodes
    /// acknowledged the announce; zero is an error, never a
    /// fake published.
    ///
    /// # Errors
    /// Port 0, no token holder reached, or no announce acked.
    pub async fn announce(
        &self,
        infohash: [u8; 20],
        port: u16,
        timeout: Duration,
    ) -> crate::Result<usize> {
        if port == 0 {
            return Err(crate::P2pError::InvalidAddress(
                "refusing to announce on the dual-stack DHT with port 0".into(),
            ));
        }
        let started = tokio::time::Instant::now();
        let outcome = self
            .iterative(infohash, QueryKind::GetPeers, timeout / 2)
            .await;
        if outcome.tokens.is_empty() {
            return Err(crate::P2pError::Transport(format!(
                "dual-stack DHT announce: no write token ({} nodes answered)",
                outcome.answered
            )));
        }
        // Closest token holders first, at most 8 *per family*.
        // One mixed top-8 let closer IPv4 holders crowd out
        // every IPv6 holder, so the peers6 entry — the whole
        // point of this client — was never stored on exactly
        // the networks that need it. Announcing to a v4 node
        // stores only our v4 peer; only a v6 node stores the
        // peers6 entry.
        let distance_of: HashMap<SocketAddr, [u8; 20]> = outcome
            .known
            .iter()
            .map(|node| (node.addr, xor_distance(&node.id, &infohash)))
            .collect();
        let mut holders = outcome.tokens;
        holders.sort_by_key(|(addr, _)| distance_of.get(addr).copied().unwrap_or([0xff; 20]));
        holders.dedup_by_key(|(addr, _)| *addr);
        let mut kept6 = 0usize;
        let mut kept4 = 0usize;
        holders.retain(|(addr, _)| {
            let slot = if addr.is_ipv6() {
                &mut kept6
            } else {
                &mut kept4
            };
            if *slot < 8 {
                *slot += 1;
                true
            } else {
                false
            }
        });
        let remaining = timeout
            .saturating_sub(started.elapsed())
            .max(Duration::from_millis(200));
        let id = self.inner.id;
        let mut in_flight = tokio::task::JoinSet::new();
        for (addr, token) in holders {
            let client = self.clone();
            in_flight.spawn(async move {
                client
                    .query(
                        addr,
                        &|txn| announce_peer_query(txn, &id, &infohash, port, &token),
                        remaining.min(REQUEST_TIMEOUT),
                    )
                    .await
                    .0
                    .is_some()
            });
        }
        let mut acked = 0usize;
        while let Some(joined) = in_flight.join_next().await {
            if joined.unwrap_or(false) {
                acked += 1;
            }
        }
        if acked == 0 {
            return Err(crate::P2pError::Transport(
                "dual-stack DHT announce: no node acknowledged".into(),
            ));
        }
        debug!("dual-stack DHT announce stored at {acked} node(s)");
        Ok(acked)
    }
}

async fn bind_v6() -> Option<Arc<UdpSocket>> {
    for port in [DHT6_SOCKET_PORT, 0] {
        if let Ok(socket) = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, port)).await {
            return Some(Arc::new(socket));
        }
    }
    None
}

/// Receiver demux: one task per socket, dispatching answers
/// to the waiting query by transaction id. Exits when the
/// client is dropped (weak reference, checked on a timer so
/// an idle socket does not leak the task forever).
fn spawn_receiver(socket: Arc<UdpSocket>, inner: Weak<Inner>) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_KRPC_BYTES];
        loop {
            match tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await {
                Ok(Ok((len, from))) => {
                    let Some(inner) = inner.upgrade() else {
                        return;
                    };
                    let packet = &buf[..len];
                    // Source validation happens *before* the
                    // pending entry is consumed: previously any
                    // sender who guessed the (sequential)
                    // transaction id could eat the slot with a
                    // forged packet, and the real node's reply
                    // arriving after it was dropped — a one-
                    // packet denial of every lookup.
                    if let Some(txn) = txn_of(packet)
                        && let Ok(mut pending) = inner.pending.lock()
                        && pending
                            .get(&txn)
                            .is_some_and(|query| query.expected == normalize_source(from))
                        && let Some(query) = pending.remove(&txn)
                    {
                        let _ = query.waiter.send((from, packet.to_vec()));
                    }
                }
                Ok(Err(_)) => return,
                Err(_) => {
                    if inner.upgrade().is_none() {
                        return;
                    }
                }
            }
        }
    });
}

/// Resolve bootstrap `"host:port"` entries for both families,
/// concurrently, under one deadline. Literal addresses pass
/// through. IPv6 results come first per host (this client
/// exists for the v6 path; the v4 address is the bridge).
async fn resolve_bootstrap_dual(hosts: &[String]) -> Vec<SocketAddr> {
    let mut tasks = tokio::task::JoinSet::new();
    for (index, host) in hosts.iter().enumerate() {
        let host = host.clone();
        tasks.spawn(async move {
            let resolved =
                tokio::time::timeout(BOOTSTRAP_RESOLVE_DEADLINE, tokio::net::lookup_host(&host))
                    .await;
            let mut v6 = Vec::new();
            let mut v4 = Vec::new();
            if let Ok(Ok(addrs)) = resolved {
                for addr in addrs {
                    match addr {
                        SocketAddr::V6(_) if v6.len() < BOOTSTRAP_ADDRS_PER_FAMILY => {
                            v6.push(addr);
                        }
                        SocketAddr::V4(_) if v4.len() < BOOTSTRAP_ADDRS_PER_FAMILY => {
                            v4.push(addr);
                        }
                        _ => {}
                    }
                }
            }
            v6.extend(v4);
            (index, v6)
        });
    }
    let mut per_host: Vec<(usize, Vec<SocketAddr>)> = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok(entry) = joined {
            per_host.push(entry);
        }
    }
    per_host.sort_by_key(|(index, _)| *index);
    let mut out: Vec<SocketAddr> = Vec::new();
    for (_, addrs) in per_host {
        for addr in addrs {
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

/// Filter/dedupe/cap IPv6 candidates (global unicast only),
/// preserving order. The peers6 counterpart of
/// `rendezvous::filter_candidates`.
#[must_use]
pub fn filter_candidates6(candidates: impl IntoIterator<Item = SocketAddrV6>) -> Vec<SocketAddrV6> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for addr in candidates {
        if out.len() >= MAX_DHT6_PEERS {
            break;
        }
        if is_dialable_peer6(addr) && seen.insert(addr) {
            out.push(addr);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v6(text: &str) -> SocketAddrV6 {
        text.parse().unwrap()
    }

    #[test]
    fn compact_nodes6_and_peers6_roundtrip() {
        let nodes = vec![
            Dht6Node {
                id: [7; 20],
                addr: "[2606:4700:4700::1111]:6881".parse().unwrap(),
            },
            Dht6Node {
                id: [9; 20],
                addr: "93.184.216.34:6881".parse().unwrap(),
            },
        ];
        let encoded6 = encode_compact_nodes(&nodes, true);
        assert_eq!(encoded6.len(), 38);
        assert_eq!(parse_compact_nodes(&encoded6, true), vec![nodes[0]]);
        let encoded4 = encode_compact_nodes(&nodes, false);
        assert_eq!(encoded4.len(), 26);
        assert_eq!(parse_compact_nodes(&encoded4, false), vec![nodes[1]]);
        // Trailing partial entry ignored, never guessed.
        let mut partial = encoded6.clone();
        partial.extend_from_slice(&[1, 2, 3]);
        assert_eq!(parse_compact_nodes(&partial, true), vec![nodes[0]]);

        let peer6: SocketAddr = "[2400:cb00:2049::1]:42420".parse().unwrap();
        let encoded = encode_compact_peer(peer6);
        assert_eq!(encoded.len(), 18);
        assert_eq!(parse_compact_peer(&encoded), Some(peer6));
        let peer4: SocketAddr = "103.234.202.15:42420".parse().unwrap();
        assert_eq!(encode_compact_peer(peer4).len(), 6);
        assert_eq!(parse_compact_peer(&encode_compact_peer(peer4)), Some(peer4));
        assert_eq!(parse_compact_peer(&[1, 2, 3]), None);
    }

    #[test]
    fn queries_carry_bep32_want_both_families() {
        let id = [3u8; 20];
        let target = [4u8; 20];
        for query in [
            find_node_query([1, 2], &id, &target),
            get_peers_query([1, 2], &id, &target),
        ] {
            let text = String::from_utf8_lossy(&query);
            assert!(text.contains("4:wantl2:n42:n6e"), "{text}");
            let parsed = parse_bencode(&query).unwrap();
            assert_eq!(parsed.get(b"y").and_then(BValue::as_bytes), Some(&b"q"[..]));
            let args = parsed.get(b"a").unwrap();
            assert_eq!(
                args.get(b"want"),
                Some(&BValue::List(vec![
                    BValue::Bytes(b"n4".to_vec()),
                    BValue::Bytes(b"n6".to_vec()),
                ]))
            );
        }
        let announce = announce_peer_query([5, 6], &id, &target, 42420, b"tok");
        let parsed = parse_bencode(&announce).unwrap();
        let args = parsed.get(b"a").unwrap();
        assert_eq!(args.get(b"port"), Some(&BValue::Int(42420)));
        assert_eq!(args.get(b"implied_port"), Some(&BValue::Int(0)));
        assert_eq!(
            args.get(b"token").and_then(BValue::as_bytes),
            Some(&b"tok"[..])
        );
    }

    #[test]
    fn response_parses_nodes_nodes6_values_and_token() {
        let node6 = Dht6Node {
            id: [8; 20],
            addr: "[2606:4700:4700::1001]:6881".parse().unwrap(),
        };
        let node4 = Dht6Node {
            id: [6; 20],
            addr: "93.184.216.34:6881".parse().unwrap(),
        };
        let mut packet = Vec::new();
        packet.extend_from_slice(b"d1:rd2:id20:");
        packet.extend_from_slice(&[2; 20]);
        packet.extend_from_slice(b"5:nodes");
        push_bytes(&mut packet, &encode_compact_nodes(&[node4], false));
        packet.extend_from_slice(b"6:nodes6");
        push_bytes(&mut packet, &encode_compact_nodes(&[node6], true));
        packet.extend_from_slice(b"5:token3:tok6:valuesl");
        push_bytes(
            &mut packet,
            &encode_compact_peer("[2400:cb00::1]:42420".parse().unwrap()),
        );
        push_bytes(
            &mut packet,
            &encode_compact_peer("103.234.202.15:42420".parse().unwrap()),
        );
        packet.extend_from_slice(b"ee1:t2:\x01\x02");
        packet.extend_from_slice(b"1:y1:re");
        let response = parse_krpc_response(&packet, [1, 2]).unwrap();
        assert_eq!(response.nodes, vec![node4]);
        assert_eq!(response.nodes6, vec![node6]);
        assert_eq!(response.peers.len(), 2);
        assert_eq!(response.token.as_deref(), Some(&b"tok"[..]));
        // Wrong transaction / error reply are not responses.
        assert!(parse_krpc_response(&packet, [9, 9]).is_none());
        assert!(krpc_is_error_reply(
            b"d1:eli201e9:bad tokene1:t2:\x01\x021:y1:ee",
            [1, 2]
        ));
    }

    #[test]
    fn peers6_filter_keeps_only_global_unicast() {
        let kept = filter_candidates6([
            v6("[2606:4700:4700::1111]:42420"),
            v6("[2606:4700:4700::1111]:42420"), // duplicate
            v6("[::1]:42420"),                  // loopback
            v6("[fe80::1]:42420"),              // link-local
            v6("[fd00::1]:42420"),              // ULA
            v6("[2001:db8::1]:42420"),          // documentation
            v6("[2001::1]:42420"),              // Teredo
            v6("[2002:7f00:1::1]:42420"),       // 6to4 loopback embed
            v6("[::ffff:127.0.0.1]:42420"),     // v4-mapped loopback
            v6("[64:ff9b::127.0.0.1]:42420"),   // NAT64 loopback embed
            v6("[ff02::1]:42420"),              // multicast
            v6("[2606:4700:4700::1111]:0"),     // port 0
            v6("[2400:cb00:2049::1]:42420"),
        ]);
        assert_eq!(
            kept,
            vec![
                v6("[2606:4700:4700::1111]:42420"),
                v6("[2400:cb00:2049::1]:42420"),
            ]
        );
        assert!(is_global_ipv6("2606:4700:4700::1111".parse().unwrap()));
        assert!(!is_global_ipv6(Ipv6Addr::LOCALHOST));
    }

    #[test]
    fn source_normalization_unmaps_ipv4_mapped() {
        assert_eq!(
            normalize_source("[::ffff:93.184.216.34]:6881".parse().unwrap()),
            "93.184.216.34:6881".parse::<SocketAddr>().unwrap()
        );
        let v6: SocketAddr = "[2606:4700:4700::1111]:6881".parse().unwrap();
        assert_eq!(normalize_source(v6), v6);
    }

    #[tokio::test]
    async fn ipv6_available_needs_a_v6_seed_or_answer() {
        // A bound [::] socket on an IPv4-only network is not
        // dual-stack: with only an IPv4 bootstrap seed and no
        // IPv6 answer yet, availability must report false.
        let client = Dht6Client::with_bootstrap_addrs(vec!["127.0.0.1:9".parse().unwrap()])
            .await
            .unwrap();
        assert!(!client.ipv6_available());
        // An IPv6 seed is a real path to try: available.
        let client = Dht6Client::with_bootstrap_addrs(vec!["[::1]:9".parse().unwrap()])
            .await
            .unwrap();
        assert!(client.ipv6_available());
    }

    /// Fake dual-stack DHT node on loopback: answers
    /// `get_peers` with a peers6 value + token and acks
    /// `announce_peer`, recording what it was asked. Skips
    /// (with reason) where unconnected UDP is sandbox-blocked,
    /// the same gate the other DHT tests use.
    #[tokio::test]
    async fn get_peers_and_announce_over_ipv6_loopback() {
        let Ok(server) = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await else {
            eprintln!("skipping: cannot bind IPv6 loopback");
            return;
        };
        let server_addr = server.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let seen_task = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((len, from)) = server.recv_from(&mut buf).await {
                let packet = buf[..len].to_vec();
                seen_task.lock().unwrap().push(packet.clone());
                let Some(root) = parse_bencode(&packet) else {
                    continue;
                };
                let txn = root.get(b"t").and_then(BValue::as_bytes).unwrap_or(b"??");
                let method = root.get(b"q").and_then(BValue::as_bytes).unwrap_or(b"");
                let mut reply = Vec::new();
                reply.extend_from_slice(b"d1:rd2:id20:");
                reply.extend_from_slice(&[42; 20]);
                if method == b"get_peers" {
                    reply.extend_from_slice(b"5:token4:tok!6:valuesl");
                    push_bytes(
                        &mut reply,
                        &encode_compact_peer("[::1]:42420".parse().unwrap()),
                    );
                    push_bytes(
                        &mut reply,
                        &encode_compact_peer("[2606:4700:4700::1111]:42420".parse().unwrap()),
                    );
                    reply.push(b'e');
                }
                reply.extend_from_slice(b"e1:t");
                push_bytes(&mut reply, txn);
                reply.extend_from_slice(b"1:y1:re");
                let _ = server.send_to(&reply, from).await;
            }
        });
        let client = Dht6Client::with_bootstrap_addrs(vec![server_addr])
            .await
            .unwrap();
        assert!(client.ipv6_available());
        let lookup = client.get_peers([9; 20], Duration::from_secs(3)).await;
        if lookup.answered == 0 {
            eprintln!("skipping: unconnected UDP blocked in this sandbox");
            return;
        }
        // Loopback peer kept only because the seed was
        // loopback (explicit testnet mode); global peers6 too.
        assert!(lookup.peers6.contains(&v6("[::1]:42420")), "{lookup:?}");
        assert!(
            lookup.peers6.contains(&v6("[2606:4700:4700::1111]:42420")),
            "{lookup:?}"
        );
        let acked = client
            .announce([9; 20], 42420, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(acked, 1);
        let packets = seen.lock().unwrap();
        assert!(
            packets
                .iter()
                .any(|p| String::from_utf8_lossy(p).contains("4:wantl2:n42:n6e")),
            "get_peers must carry BEP32 want"
        );
        assert!(
            packets
                .iter()
                .any(|p| String::from_utf8_lossy(p).contains("13:announce_peer")),
            "announce_peer must be sent"
        );
    }
}
