//! Rotating rendezvous and small signed records over
//! public Nostr WSS relays (replaced the BitTorrent
//! mainline DHT, owner directive 2026-12-26).
//!
//! - [`RendezvousDht::announce`] publishes candidate
//!   addresses under a hashed rotating-infohash topic, so
//!   contacts who can derive the same infohash this epoch
//!   can find a dialable address for us.
//! - [`RendezvousDht::lookup_peers`] reads those
//!   announcements back as deduplicated, bounded,
//!   *unauthenticated* candidates: anyone can announce
//!   under any topic, so candidates are only ever dialled
//!   and identity is verified in the handshake.
//! - [`RendezvousDht::publish_record`] /
//!   [`RendezvousDht::lookup_record`] are signed records
//!   (Ed25519 envelope, highest `seq` wins) under a hashed
//!   topic derived from public key + salt. Relays see the
//!   topic hash, timing and size — never the key, salt or
//!   plaintext (payloads are sealed/inner-signed above).
//! - Nothing here runs unless the caller constructs a
//!   [`RendezvousDht`]: with relay discovery off in
//!   Settings, the app must not build one.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Most peer candidates one lookup returns. `get_peers`
/// answers are unauthenticated and a poisoned infohash can
/// return thousands of foreign addresses; the caller dials
/// candidates in order (dial concurrency is gated in
/// `node.rs`) and verifies identity per dial.
// dial-p0: real cap. 1024 was a memory bound masquerading
// as a candidate cap: no dial path probes anywhere near
// that many paths (app merges 8/peer, exact dial caps at
// `endpoints::MAX_EXACT_DIAL_PATHS`), so a poisoned answer
// could fill the list and the merge/ranking downstream
// spent its budget on poison. 64 still covers a relay
// swarm lookup and every genuine announcer shape (bound +
// mapped per peer), with per-IP/per-subnet caps below so
// one cluster cannot fill even that.
pub const MAX_RENDEZVOUS_PEERS: usize = 64;

/// dial-p0: most candidates accepted from one IPv4
/// address (bound + mapped + churn fallbacks) and from
/// one /24 (a Sybil cluster's whole contribution).
pub const MAX_CANDIDATES_PER_IP: usize = 4;
/// See [`MAX_CANDIDATES_PER_IP`].
pub const MAX_CANDIDATES_PER_SUBNET: usize = 8;
/// dial-p0: most IPv6 candidates one lookup returns,
/// and most from one /64.
pub const MAX_RENDEZVOUS_PEERS6: usize = 32;
/// See [`MAX_RENDEZVOUS_PEERS6`].
pub const MAX_CANDIDATES6_PER_PREFIX: usize = 4;

/// Largest BEP 44 mutable-item value the DHT stores (1000 bytes).
/// Records larger than this are refused locally instead of being
/// silently dropped by every storing node.
pub const MAX_RECORD_VALUE_BYTES: usize = 8192;

/// Longest BEP 44 salt accepted here. Salts are epoch infohashes
/// (20 bytes); the cap stops a caller from parking a large,
/// identifying blob in the target derivation.
pub const MAX_RECORD_SALT_BYTES: usize = 64;

/// Most raw candidates one filter pass examines. Without this,
/// an endless stream of duplicates / undialable poison would
/// loop forever without ever filling the output cap.
const MAX_CANDIDATES_EXAMINED: usize = MAX_RENDEZVOUS_PEERS * 16; // dial-p0

/// Most infohashes one `lookup_peers_many` queries. Callers ask
/// for previous/current/next epoch (3); the cap stops a caller
/// (or a bug) from fanning out unbounded concurrent DHT queries.
/// Excess infohashes are not queried and `completed` reports
/// `false`, never a silently truncated "complete" answer.
const MAX_LOOKUP_INFOHASHES: usize = 16;

/// Most BEP 44 items one record lookup examines. Each queried
/// node returns at most one item, so this is far above a real
/// iterative query's response count; it bounds the work a
/// Sybil-heavy neighbourhood can make us verify.
const MAX_RECORD_ITEMS_EXAMINED: usize = 256;

/// Longest lookup timeout honoured. Caller timeouts are
/// clamped to this: an unbounded `Duration` would overflow
/// `Instant + timeout` (a panic) and park a query forever.
const MAX_LOOKUP_TIMEOUT: Duration = Duration::from_mins(2);

/// Grace kept after the first usable answer (a dialable
/// `get_peers` candidate, a selectable BEP 44 record) before
/// a lookup returns early instead of waiting out the
/// iterative query's dead-node tail. Long enough for the
/// first response wave from the closest nodes (which is
/// where a genuine announcer/record lives) to finish
/// arriving, short enough to cut most of the tail.
const LOOKUP_EARLY_EXIT_GRACE: Duration = Duration::from_millis(400);

// dial-p0: early-exit floor. Arming the 400 ms grace on
// the *first* dialable candidate let a stale/poisoned
// first batch (previous-epoch announcement still stored
// on a fast node, Sybil answer) cut the query before the
// genuine announcer's batch arrived from the closest
// nodes — the lookup returned only stale candidates,
// cached them as a partial answer, and the dial burned
// its budget on dead paths. An uncorroborated first
// batch now keeps the query open at least this long
// (one DHT request timeout: the first full response
// wave); corroboration (a second contributing batch, or
// the same candidate from two batches) arms the short
// grace immediately, so the common genuine-first case
// keeps its latency.
const LOOKUP_EARLY_EXIT_FLOOR: Duration = Duration::from_millis(900);

/// dial-p0: offset from query start at which an
/// early-exit grace expires. Pure, for tests.
fn early_exit_offset(first_candidate_elapsed: Duration, corroborated: bool) -> Duration {
    let grace_end = first_candidate_elapsed + LOOKUP_EARLY_EXIT_GRACE;
    if corroborated {
        grace_end
    } else {
        grace_end.max(LOOKUP_EARLY_EXIT_FLOOR)
    }
}

/// dial-p0: `lookup_peers_many` grace offset. Infohashes
/// arrive freshest-first (current, next, previous epoch):
/// a positive answer from a later (staler) epoch must not
/// cut off the current epoch's query, so only the primary
/// (index 0) positive — or any positive after the primary
/// has resolved — arms the short grace; a stale-epoch
/// positive alone keeps the floor. Pure, for tests.
fn many_early_exit_offset(
    first_positive_index: usize,
    first_positive_elapsed: Duration,
    primary_resolved: bool,
) -> Duration {
    early_exit_offset(
        first_positive_elapsed,
        first_positive_index == 0 || primary_resolved,
    )
}

/// How long a `get_peers` answer with candidates is served
/// from the in-memory lookup cache. Presence refresh, queue
/// flush and call setup all resolve the same rotating
/// infohashes; without a cache every one of them paid a full
/// iterative DHT query (hundreds of ms even warm) before it
/// could dial an address it had just resolved. Candidates
/// are unauthenticated claims either way — identity is
/// verified on dial — so serving a seconds-old set while a
/// background revalidation refreshes it cannot connect us to
/// the wrong peer, only (rarely) to a just-churned address
/// the dial then falls past.
const LOOKUP_CACHE_POSITIVE_TTL: Duration = Duration::from_secs(15);

/// TTL for a positive answer whose query did *not* complete
/// (the common early-exit case: grace expired after the first
/// candidate). The candidate set may be missing the genuine
/// announcer behind a poisoned first answer, so it must not
/// be re-served for the full positive TTL — a dial that fails
/// on every cached candidate would otherwise wait out 15 s
/// before a fresh query could find the real peer. Short TTL
/// plus background revalidation at half-life keeps repeat
/// resolves instant while the set converges quickly.
const LOOKUP_CACHE_PARTIAL_TTL: Duration = Duration::from_secs(4);

/// How long a *completed* empty `get_peers` answer is
/// cached. Short: a peer that just came online must be
/// found on the next retry, but retry loops (queue flush,
/// heal, call setup) must not each fire a full query at a
/// peer who is simply offline. An *incomplete* empty answer
/// (no node answered / timed out) is never cached — that is
/// "unknown", and the next caller must ask again.
const LOOKUP_CACHE_NEGATIVE_TTL: Duration = Duration::from_secs(2);

/// Most infohashes held in the lookup cache. Rotating
/// infohashes churn every epoch; the cap (with expiry
/// pruning on insert) bounds memory when many contacts /
/// relay swarms are resolved.
const LOOKUP_CACHE_MAX_ENTRIES: usize = 512;

/// Longest announce/publish PUT honoured before it is reported
/// as failed instead of hanging the caller. The `mainline`
/// put query has no overall deadline of its own. 12 s is
/// generous for an iterative put whose per-request timeout is
/// 900 ms (a healthy put lands in ~1-2 s); the previous 60 s
/// let one dead neighbourhood stall the sequential
/// port/purpose announce chain — and every message/call
/// waiting on our announcement being findable — for a full
/// minute before the app's 5 s retry could even start.
const MAX_PUT_TIMEOUT: Duration = Duration::from_secs(12);

/// Clock skew tolerated on a record `seq`, which by contract
/// here is Unix millis (see `publish_record`). The same 5 min
/// bound the pkarr/username/prekey freshness checks use. A
/// record dated further into the future is poison or a broken
/// clock: on a publicly derivable slot key (username claims)
/// anyone can sign, and a far-future `seq` would otherwise win
/// "most recent" forever and permanently squat the slot — the
/// owner can never publish a higher seq. Future-dated items
/// are therefore ignored on lookup and refused on publish.
const MAX_SEQ_CLOCK_SKEW_MILLIS: i64 = 5 * 60 * 1000;

/// Unix millis now, saturating (never panics, never wraps).
fn hex_key(infohash: &[u8; 20]) -> String {
    hex_id(infohash)
}

fn now_millis_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Whether `seq` is a plausible Unix-millis sequence number:
/// non-negative and not future-dated beyond the skew bound.
fn seq_is_plausible(seq: i64, now_millis: i64) -> bool {
    seq >= 0 && seq <= now_millis.saturating_add(MAX_SEQ_CLOCK_SKEW_MILLIS)
}

/// Outcome of a `get_peers` lookup: the candidates found, and
/// whether the DHT query actually completed. `completed == false`
/// with no peers means "unknown" (timeout / unreachable), never
/// "the peer is offline" — the two must not be conflated in UI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RendezvousLookup {
    /// Deduplicated, filtered, capped candidate addresses.
    /// Unauthenticated: verify identity on dial (see module docs).
    pub peers: Vec<SocketAddrV4>,
    /// IPv6 candidates from the dual-stack BEP 32 walk
    /// (18-byte peers6 `values` entries), filtered to global
    /// unicast. Same unauthenticated-claim contract as `peers`.
    pub peers6: Vec<SocketAddrV6>,
    /// Whether the DHT query ran to completion before the timeout.
    pub completed: bool,
}

/// One cached `get_peers` answer (see
/// [`LOOKUP_CACHE_POSITIVE_TTL`]).
#[derive(Clone, Debug)]
struct LookupCacheEntry {
    stored_at: Instant,
    lookup: RendezvousLookup,
}

/// Whether a cached answer of `age` may still be served, and
/// whether it is old enough that serving it should also kick
/// off a background revalidation (stale-while-revalidate:
/// the caller dials instantly, the next caller gets the
/// refreshed set). Pure, for tests.
fn lookup_cache_decision(age: Duration, lookup: &RendezvousLookup) -> (bool, bool) {
    let ttl = if !lookup.peers.is_empty() || !lookup.peers6.is_empty() {
        if lookup.completed {
            LOOKUP_CACHE_POSITIVE_TTL
        } else {
            LOOKUP_CACHE_PARTIAL_TTL
        }
    } else if lookup.completed {
        LOOKUP_CACHE_NEGATIVE_TTL
    } else {
        // Unknown is never served from cache.
        return (false, false);
    };
    (age < ttl, age >= ttl / 2)
}

/// A verified BEP 44 record read from the DHT. The `mainline`
/// client only yields items whose Ed25519 signature verifies
/// against the requested public key and salt, and
/// [`RendezvousDht::lookup_record`] re-verifies strictly
/// (`verify_strict`, see `crate::strict_verify`), so a returned
/// record is authentically the key owner's — though its
/// *contents* still need the caller's own validation (freshness,
/// expected values).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhtRecord {
    /// Record value bytes (≤ [`MAX_RECORD_VALUE_BYTES`]).
    pub value: Vec<u8>,
    /// BEP 44 sequence number of this version. Higher wins; a
    /// publisher must use a strictly greater seq than any previous
    /// version or storing nodes keep the old one.
    pub seq: i64,
}

/// Outcome of a BEP 44 record lookup, distinguishing "the DHT
/// answered and there is no record" from "we never got an answer".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordLookup {
    /// The most recent verified record for the key + salt.
    Found(DhtRecord),
    /// The DHT answered and no record exists for the key + salt
    /// (never published, or expired from storing nodes).
    NotFound,
    /// The lookup did not complete in time. Says nothing about
    /// whether a record exists.
    TimedOut,
}

/// Outcome of a BEP 44 immutable lookup. The `mainline`
/// client reports no valid-response count for immutable
/// gets, so "answered, absent" and "nobody answered" cannot
/// be told apart; both are `Unresolved`, never a claimed
/// absence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImmutableLookup {
    /// Value whose bencoded SHA-1 is exactly the target.
    Found(Vec<u8>),
    /// No verified value arrived before the deadline (or the
    /// query ended empty). Says nothing about existence.
    Unresolved,
}

/// BEP 44 immutable target: SHA-1 of the bencoded value
/// (`<len>:<value>`). Hand-rolled SHA-1 (FIPS 180-1) so the
/// target is verified here instead of trusting the client's
/// word; tested against the BEP 44 known vector below.
#[must_use]
pub fn immutable_target(value: &[u8]) -> [u8; 20] {
    let mut msg = format!("{}:", value.len()).into_bytes();
    msg.extend_from_slice(value);
    sha1(&msg)
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut hash_state: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bit_len = u64::try_from(data.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    let mut padded_message = data.to_vec();
    padded_message.push(0x80);
    while padded_message.len() % 64 != 56 {
        padded_message.push(0);
    }
    padded_message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded_message.chunks_exact(64) {
        let mut schedule = [0u32; 80];
        for word_index in 0..16 {
            schedule[word_index] = u32::from_be_bytes([
                chunk[word_index * 4],
                chunk[word_index * 4 + 1],
                chunk[word_index * 4 + 2],
                chunk[word_index * 4 + 3],
            ]);
        }
        for word_index in 16..80 {
            schedule[word_index] = (schedule[word_index - 3]
                ^ schedule[word_index - 8]
                ^ schedule[word_index - 14]
                ^ schedule[word_index - 16])
                .rotate_left(1);
        }
        let (mut state_a, mut state_b, mut state_c, mut state_d, mut state_e) = (
            hash_state[0],
            hash_state[1],
            hash_state[2],
            hash_state[3],
            hash_state[4],
        );
        for (round_index, schedule_word) in schedule.iter().enumerate() {
            let (round_value, round_constant) = match round_index {
                0..=19 => ((state_b & state_c) | ((!state_b) & state_d), 0x5a82_7999u32),
                20..=39 => (state_b ^ state_c ^ state_d, 0x6ed9_eba1),
                40..=59 => (
                    (state_b & state_c) | (state_b & state_d) | (state_c & state_d),
                    0x8f1b_bcdc,
                ),
                _ => (state_b ^ state_c ^ state_d, 0xca62_c1d6),
            };
            let next_state_a = state_a
                .rotate_left(5)
                .wrapping_add(round_value)
                .wrapping_add(state_e)
                .wrapping_add(round_constant)
                .wrapping_add(*schedule_word);
            state_e = state_d;
            state_d = state_c;
            state_c = state_b.rotate_left(30);
            state_b = state_a;
            state_a = next_state_a;
        }
        hash_state[0] = hash_state[0].wrapping_add(state_a);
        hash_state[1] = hash_state[1].wrapping_add(state_b);
        hash_state[2] = hash_state[2].wrapping_add(state_c);
        hash_state[3] = hash_state[3].wrapping_add(state_d);
        hash_state[4] = hash_state[4].wrapping_add(state_e);
    }
    let mut digest = [0u8; 20];
    for (state_index, state_word) in hash_state.iter().enumerate() {
        digest[state_index * 4..state_index * 4 + 4].copy_from_slice(&state_word.to_be_bytes());
    }
    digest
}

/// Receipt for a published BEP 44 record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordReceipt {
    /// DHT target the record was published under (SHA-1 of the
    /// public key and salt, per BEP 44).
    pub target: [u8; 20],
    /// How many DHT nodes acknowledged storing the record. Zero
    /// means the publish reached nobody and must be retried, not
    /// reported as published.
    pub stored_at: u32,
}

/// IPv4 ranges no peer can own as a dialable address:
/// `0.0.0.0/8`, `192.0.0.0/29`, the TEST-NET documentation
/// ranges, `198.18.0.0/15` benchmarking and `240.0.0.0/4`
/// reserved. Mirrors `endpoints::is_non_global_v4`; a poisoned
/// answer carrying one must not spend dials on it.
fn is_non_global_v4(o: [u8; 4]) -> bool {
    matches!(o, [0 | 240..=255, ..] | [198, 18..=19, ..])
        || matches!(&o[..3], [192, 0, 2] | [198, 51, 100] | [203, 0, 113])
        || matches!(o, [192, 0, 0, 0..=7])
}

/// Whether one candidate is dialable at all (see
/// [`filter_candidates`] for the rules).
fn is_dialable_candidate(addr: SocketAddrV4) -> bool {
    let ip = *addr.ip();
    addr.port() != 0
        && !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !is_non_global_v4(ip.octets())
}

/// Filter, deduplicate, and cap raw `get_peers` candidates.
///
/// Drops addresses that can never be a dialable peer: port 0, the
/// unspecified address, broadcast, multicast, loopback, and
/// link-local, and non-global ranges (TEST-NET,
/// benchmarking, reserved). Candidates are unauthenticated, so a poisoned
/// answer must not be able to aim dials at this device's own
/// loopback services or link-local neighbours (the same rule
/// `endpoints::rank_addrs` applies to DHT records).
/// Private/LAN addresses are kept here — a same-WiFi rendezvous
/// legitimately announces one; [`RendezvousDht::lookup_peers`]
/// additionally drops private addresses outside our own
/// subnets, which can only be foreign-LAN poison. Order is
/// preserved (first answer first) and the result is capped at
/// [`MAX_RENDEZVOUS_PEERS`].
#[must_use]
pub fn filter_candidates(candidates: impl IntoIterator<Item = SocketAddrV4>) -> Vec<SocketAddrV4> {
    // dial-p0: per-IP / per-/24 caps inside the filter, so
    // a poison flood from one host/subnet cannot fill the
    // whole candidate cap before a genuine announcer later
    // in the stream is even examined.
    let mut seen = HashSet::new();
    let mut per_ip: HashMap<Ipv4Addr, usize> = HashMap::new();
    let mut per_subnet: HashMap<[u8; 3], usize> = HashMap::new();
    let mut out = Vec::new();
    for addr in candidates.into_iter().take(MAX_CANDIDATES_EXAMINED) {
        if out.len() >= MAX_RENDEZVOUS_PEERS {
            break;
        }
        if !is_dialable_candidate(addr) || seen.contains(&addr) {
            continue;
        }
        let o = addr.ip().octets();
        if per_ip.get(addr.ip()).copied().unwrap_or(0) >= MAX_CANDIDATES_PER_IP
            || per_subnet.get(&[o[0], o[1], o[2]]).copied().unwrap_or(0)
                >= MAX_CANDIDATES_PER_SUBNET
        {
            continue;
        }
        seen.insert(addr);
        *per_ip.entry(*addr.ip()).or_insert(0) += 1;
        *per_subnet.entry([o[0], o[1], o[2]]).or_insert(0) += 1;
        out.push(addr);
    }
    out
}

/// dial-p0: order candidates by corroboration (how many
/// independent batches/epochs named the exact address),
/// arrival order inside one count. A candidate two DHT
/// neighbourhoods agree on is likelier genuine than a
/// lone first-batch claim. Pure, for tests.
#[must_use]
pub fn order_by_corroboration<S: std::hash::BuildHasher>(
    peers: Vec<SocketAddrV4>,
    counts: &HashMap<SocketAddrV4, u8, S>,
) -> Vec<SocketAddrV4> {
    let mut indexed: Vec<(usize, SocketAddrV4)> = peers.into_iter().enumerate().collect();
    indexed.sort_by_key(|(index, addr)| {
        (
            std::cmp::Reverse(counts.get(addr).copied().unwrap_or(1)),
            *index,
        )
    });
    indexed.into_iter().map(|(_, addr)| addr).collect()
}

/// dial-p0: cap IPv6 candidates (total + per /64), order
/// preserved. The dual-stack walk's own filter had no
/// per-prefix cap, so one v6 cluster could fill the
/// peers6 list the same way v4 poison filled `peers`.
#[must_use]
pub fn cap_candidates6(candidates: Vec<SocketAddrV6>) -> Vec<SocketAddrV6> {
    let mut seen = HashSet::new();
    let mut per_prefix: HashMap<[u16; 4], usize> = HashMap::new();
    let mut out = Vec::new();
    for addr in candidates {
        if out.len() >= MAX_RENDEZVOUS_PEERS6 {
            break;
        }
        let seg = addr.ip().segments();
        let prefix = [seg[0], seg[1], seg[2], seg[3]];
        if per_prefix.get(&prefix).copied().unwrap_or(0) >= MAX_CANDIDATES6_PER_PREFIX {
            continue;
        }
        if seen.insert(addr) {
            *per_prefix.entry(prefix).or_insert(0) += 1;
            out.push(addr);
        }
    }
    out
}

/// Reorder candidates round-robin across /24 subnets,
/// preserving arrival order inside each subnet. `get_peers`
/// answers are unauthenticated: a Sybil cluster announcing
/// hundreds of addresses from one subnet (or one host, many
/// ports) would otherwise fill the head of the dial list and
/// starve the genuine announcer behind serial dial timeouts.
/// Interleaving means the first dials always span distinct
/// subnets, so one poisoned neighbourhood costs at most one
/// early dial slot per round. Nothing is dropped — the full
/// capped list is still returned, only the order changes.
#[must_use]
pub fn diversify_candidates(peers: Vec<SocketAddrV4>) -> Vec<SocketAddrV4> {
    let mut buckets: Vec<([u8; 3], std::collections::VecDeque<SocketAddrV4>)> = Vec::new();
    for addr in peers {
        let o = addr.ip().octets();
        let subnet = [o[0], o[1], o[2]];
        match buckets.iter_mut().find(|(key, _)| *key == subnet) {
            Some((_, queue)) => queue.push_back(addr),
            None => buckets.push((subnet, std::collections::VecDeque::from([addr]))),
        }
    }
    let mut out = Vec::new();
    loop {
        let mut progressed = false;
        for (_, queue) in &mut buckets {
            if let Some(addr) = queue.pop_front() {
                out.push(addr);
                progressed = true;
            }
        }
        if !progressed {
            return out;
        }
    }
}

/// Whether `addr` is a private address outside every local
/// /24: on our LAN it would point at an unrelated device, and
/// a genuine announcer's private address is only ever stored
/// by DHT nodes on that same LAN, so a foreign private
/// candidate is poison or stale, never a route to the peer.
fn is_foreign_private(addr: SocketAddrV4, local_ipv4: &[Ipv4Addr]) -> bool {
    let ip = *addr.ip();
    if ip.is_private() {
        return !local_ipv4
            .iter()
            .any(|local| local.octets()[..3] == ip.octets()[..3]);
    }
    // CGNAT shared space (100.64.0.0/10) is private in effect:
    // an announcer's CGNAT address is only stored by nodes
    // inside that carrier NAT, so a foreign one aims dials at
    // an ISP neighbour. Keep it only when we have an interface
    // in the same /10.
    let o = ip.octets();
    o[0] == 100
        && (64..128).contains(&o[1])
        && !local_ipv4.iter().any(|local| {
            let l = local.octets();
            l[0] == 100 && (l[1] >> 6) == (o[1] >> 6)
        })
}

/// One configured Nostr relay as shown in the connection
/// constellation. `address` is retained for UI shape
/// compatibility and is always unspecified; the relay URL
/// is the identity (`id_hex` is its topic hash).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhtRoutingNode {
    /// Hash of the relay URL, lowercase hex.
    pub id_hex: String,
    /// Unspecified (relays are named by URL, not address).
    pub address: SocketAddrV4,
    /// Unused on relays; kept for UI shape.
    pub xor_distance: u8,
    /// Whether the relay connection is live.
    pub secure: bool,
    /// Whether the relay has never answered.
    pub stale: bool,
    /// Whether the relay accepted an event recently.
    pub valid_token: bool,
}

/// Live snapshot of this client's relay pool for the
/// constellation UI. Measured from the pool health
/// counters; never invented neighbours.
#[derive(Clone, Debug, PartialEq)]
pub struct DhtRoutingSnapshot {
    /// Hash of the configured relay list, hex.
    pub own_id_hex: String,
    /// Whether at least one relay is connected.
    pub own_id_secure: bool,
    /// Public address consensus does not exist on relays.
    pub public_address: Option<SocketAddrV4>,
    /// Whether no relay is connected.
    pub firewalled: bool,
    /// Always false: clients do not serve relay queries.
    pub server_mode: bool,
    /// Configured relay count.
    pub dht_size_estimate: usize,
    /// Unused; 0.0.
    pub dht_size_stddev: f64,
    /// Configured relays with measured health.
    pub nodes: Vec<DhtRoutingNode>,
}

fn hex_id(bytes: &[u8; 20]) -> String {
    crate::nostr::hex_encode(bytes)
}

/// Most cached relay URLs carried into a later launch.
pub const MAX_CACHED_BOOTSTRAP_NODES: usize = 64;

/// Validate cached relay entries from a previous session:
/// valid `wss://` URLs only, deduplicated, capped. Legacy
/// DHT bootstrap cache entries (`IPv4:port`) are refused,
/// so an upgraded install falls back to default relays
/// instead of dialling dead routers.
#[must_use]
pub fn sanitize_cached_bootstrap(cached: &[String]) -> Vec<String> {
    crate::nostr::sanitize_relays(
        &cached
            .iter()
            .filter(|entry| crate::nostr::is_valid_relay_url(entry.trim()))
            .cloned()
            .collect::<Vec<_>>(),
    )
    .into_iter()
    .take(MAX_CACHED_BOOTSTRAP_NODES)
    .collect()
}

/// Retained for API compatibility; relay lists have no
/// per-subnet cap.
pub const MAX_CACHED_BOOTSTRAP_PER_SUBNET: usize = 4;

const RECORD_EXPIRY_SECS: u64 = 8 * 24 * 3600;
const ANNOUNCE_EXPIRY_SECS: u64 = 35 * 60;
const ANNOUNCE_MAX_AGE_MILLIS: i64 = 30 * 60 * 1000;

fn record_topic(public_key: &[u8; 32], salt: Option<&[u8]>) -> String {
    crate::nostr::topic_tag("record", &[public_key, salt.unwrap_or(&[])])
}

fn record_signable(public_key: &[u8; 32], salt: Option<&[u8]>, seq: i64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + value.len());
    out.extend_from_slice(b"aether-nostr-record-v1\0");
    out.extend_from_slice(public_key);
    out.push(u8::try_from(salt.map_or(0, <[u8]>::len)).unwrap_or(u8::MAX));
    out.extend_from_slice(salt.unwrap_or(&[]));
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(value);
    out
}

/// Decode + verify one record envelope:
/// `0x01 || seq:i64BE || ed_sig:64 || value`.
fn decode_record_envelope(
    envelope: &[u8],
    public_key: &[u8; 32],
    salt: Option<&[u8]>,
    now_millis: i64,
) -> Option<DhtRecord> {
    if envelope.len() < 1 + 8 + 64 + 1 || envelope[0] != 1 {
        return None;
    }
    let seq = i64::from_be_bytes(envelope[1..9].try_into().ok()?);
    let value = &envelope[73..];
    if value.is_empty()
        || value.len() > MAX_RECORD_VALUE_BYTES
        || !seq_is_plausible(seq, now_millis)
    {
        return None;
    }
    let signature: [u8; 64] = envelope[9..73].try_into().ok()?;
    if !crate::strict_verify::verify_strict_ed25519(
        public_key,
        &record_signable(public_key, salt, seq, value),
        &signature,
    ) {
        return None;
    }
    Some(DhtRecord {
        value: value.to_vec(),
        seq,
    })
}

/// Select the winning record among verified candidates:
/// highest seq, then corroboration (distinct relays),
/// then value bytes — the BEP 44 selection rule, kept.
fn select_record(candidates: &[(String, DhtRecord)]) -> Option<DhtRecord> {
    let mut distinct: Vec<(i64, Vec<u8>, HashSet<String>)> = Vec::new();
    for (relay, record) in candidates {
        match distinct
            .iter_mut()
            .find(|(seq, value, _)| *seq == record.seq && *value == record.value)
        {
            Some((_, _, relays)) => {
                relays.insert(relay.clone());
            }
            None => distinct.push((
                record.seq,
                record.value.clone(),
                HashSet::from([relay.clone()]),
            )),
        }
    }
    distinct
        .into_iter()
        .max_by(|a, b| (a.0, a.2.len(), &a.1).cmp(&(b.0, b.2.len(), &b.1)))
        .map(|(seq, value, _)| DhtRecord { value, seq })
}

/// Whether an IPv6 candidate is dialable: global unicast
/// (2000::/3, excluding documentation/6to4), non-zero port.
#[must_use]
pub fn is_dialable_peer6(addr: SocketAddrV6) -> bool {
    let seg = addr.ip().segments();
    addr.port() != 0
        && (seg[0] & 0xe000) == 0x2000
        && !(seg[0] == 0x2001 && seg[1] == 0x0db8)
        && seg[0] != 0x2002
}

/// Nostr relay client for rotating rendezvous and small
/// signed records. Name retained from the DHT era for API
/// compatibility; transport is WSS relays (see `nostr`).
/// Only construct when relay discovery is enabled.
#[derive(Clone, Debug)]
pub struct RendezvousDht {
    pool: Arc<crate::nostr::NostrPool>,
    relays: Vec<String>,
    lookup_cache: Arc<Mutex<HashMap<[u8; 20], LookupCacheEntry>>>,
    revalidating: Arc<Mutex<HashSet<[u8; 20]>>>,
    negative_candidates: Arc<Mutex<crate::endpoints::NegativeCandidateCache>>,
}

impl RendezvousDht {
    /// Client over `relays` (wss URLs; empty = defaults,
    /// all-invalid = no relays, never a silent fallback).
    ///
    /// # Errors
    ///
    /// Never currently; kept for constructor compatibility.
    pub fn with_bootstrap(bootstrap: &[String]) -> crate::Result<Self> {
        Ok(Self::build(bootstrap))
    }

    /// Client over the default public relays.
    ///
    /// # Errors
    ///
    /// Never currently; kept for constructor compatibility.
    pub fn new() -> crate::Result<Self> {
        Self::new_with_cached(&[])
    }

    /// Client over cached relay URLs from a previous
    /// session, or defaults when the cache holds none
    /// (including legacy DHT bootstrap caches).
    ///
    /// # Errors
    ///
    /// Never currently; kept for constructor compatibility.
    pub fn new_with_cached(cached: &[String]) -> crate::Result<Self> {
        let relays = sanitize_cached_bootstrap(cached);
        Ok(Self::build(&relays))
    }

    fn build(relays: &[String]) -> Self {
        let pool = Arc::new(crate::nostr::NostrPool::new(relays));
        Self {
            relays: pool.relays().to_vec(),
            pool,
            lookup_cache: Arc::new(Mutex::new(HashMap::new())),
            revalidating: Arc::new(Mutex::new(HashSet::new())),
            negative_candidates: Arc::new(Mutex::new(
                crate::endpoints::NegativeCandidateCache::default(),
            )),
        }
    }

    /// The shared relay pool (endpoint discovery shares it
    /// so the app holds one set of WSS connections).
    #[must_use]
    pub fn pool(&self) -> Arc<crate::nostr::NostrPool> {
        Arc::clone(&self.pool)
    }

    /// Relay URLs to persist for a later launch.
    pub async fn to_bootstrap(&self) -> Vec<String> {
        self.relays.clone()
    }

    /// Whether at least one relay connection is live,
    /// bounded by `timeout` (a query would connect lazily;
    /// this only reports measured state).
    pub async fn bootstrapped(&self, _timeout: Duration) -> bool {
        self.pool.health().iter().any(|relay| relay.connected)
    }

    /// Configured relay URLs.
    #[must_use]
    pub fn bootstrap_nodes(&self) -> &[String] {
        &self.relays
    }

    /// Relay-pool snapshot for the constellation UI.
    pub async fn routing_snapshot(&self, _timeout: Duration) -> DhtRoutingSnapshot {
        let health = self.pool.health();
        let connected = health.iter().filter(|relay| relay.connected).count();
        DhtRoutingSnapshot {
            own_id_hex: crate::nostr::topic_tag("relays", &[self.relays.join(",").as_bytes()]),
            own_id_secure: connected > 0,
            public_address: None,
            firewalled: connected == 0,
            server_mode: false,
            dht_size_estimate: health.len(),
            dht_size_stddev: 0.0,
            nodes: health
                .into_iter()
                .map(|relay| DhtRoutingNode {
                    id_hex: crate::nostr::topic_tag("relay", &[relay.url.as_bytes()]),
                    address: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
                    xor_distance: 0,
                    secure: relay.connected,
                    stale: relay.last_success_secs == 0,
                    valid_token: relay.ok_count > 0,
                })
                .collect(),
        }
    }

    /// Warm relay connections by querying a throwaway
    /// topic; returns how many relays answered EOSE.
    pub async fn warm_routing(&self, timeout: Duration) -> usize {
        let topic = crate::nostr::topic_tag("warm", &[b"aether"]);
        self.pool
            .query(
                crate::nostr::KIND_ANNOUNCE,
                &topic,
                crate::nostr::now_secs().saturating_sub(60),
                1,
                timeout.min(Duration::from_secs(5)),
            )
            .await
            .eose_count
    }

    /// Constructor compatibility: bind address ignored
    /// (WSS clients bind ephemeral ports).
    ///
    /// # Errors
    ///
    /// Never currently.
    pub fn with_bootstrap_and_bind(
        bootstrap: &[String],
        _bind_address: Ipv4Addr,
    ) -> crate::Result<Self> {
        Self::with_bootstrap(bootstrap)
    }

    /// Announce candidate addresses under a rotating
    /// infohash topic. Unlike DHT `announce_peer`, a relay
    /// does not disclose our source IP to queriers, so
    /// candidates are stated explicitly: local IPv4
    /// addresses at the proven bound port. Candidates are
    /// unauthenticated claims; identity is verified on dial.
    ///
    /// # Errors
    ///
    /// No proven bound port, or no relay accepted.
    pub async fn announce(&self, infohash: [u8; 20], port: Option<u16>) -> crate::Result<()> {
        let Some(port) = port.filter(|port| *port != 0) else {
            return Err(crate::P2pError::InvalidAddress(
                "refusing to announce rendezvous without a proven bound port".into(),
            ));
        };
        self.announce_candidates(infohash, port, None, None).await
    }

    /// Announce bound/mapped/v6 candidate ports at our
    /// local addresses. Either family storing is success.
    ///
    /// # Errors
    ///
    /// Port 0, nothing proven, or no relay accepted.
    pub async fn announce_candidates(
        &self,
        infohash: [u8; 20],
        bound_port: u16,
        mapped_port: Option<u16>,
        v6_bound_port: Option<u16>,
    ) -> crate::Result<()> {
        if mapped_port == Some(0) || v6_bound_port == Some(0) {
            return Err(crate::P2pError::InvalidAddress(
                "refusing to announce rendezvous with port 0".into(),
            ));
        }
        let (ipv4_ports, ipv6_port) = crate::endpoints::announce_plan(
            bound_port,
            mapped_port.map(|port| std::net::SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))),
            v6_bound_port,
        );
        if ipv4_ports.is_empty() && ipv6_port.is_none() {
            return Err(crate::P2pError::InvalidAddress(
                "refusing to announce rendezvous without a proven bound port".into(),
            ));
        }
        let mut envelope = vec![1u8];
        envelope.extend_from_slice(&now_millis_i64().to_be_bytes());
        let mut entries: Vec<u8> = Vec::new();
        let mut count = 0u8;
        for ip in crate::discovery::local_ipv4_addrs() {
            for port in &ipv4_ports {
                entries.push(4);
                entries.extend_from_slice(&ip.octets());
                entries.extend_from_slice(&port.to_be_bytes());
                count = count.saturating_add(1);
            }
        }
        if let Some(port) = ipv6_port {
            for ip in crate::discovery::local_ipv6_addrs() {
                entries.push(6);
                entries.extend_from_slice(&ip.octets());
                entries.extend_from_slice(&port.to_be_bytes());
                count = count.saturating_add(1);
            }
        }
        if count == 0 {
            return Err(crate::P2pError::Transport(
                "no local candidate address to announce".into(),
            ));
        }
        envelope.push(count);
        envelope.extend_from_slice(&entries);
        let topic = crate::nostr::topic_tag("announce", &[&infohash]);
        // Fresh author per announce: derive from the
        // infohash + issue time so epochs stay unlinkable.
        let mut seed_material = infohash.to_vec();
        seed_material.extend_from_slice(&now_millis_i64().to_be_bytes());
        let seed = blake3::derive_key("aether nostr announce author v1", &seed_material);
        let event = crate::nostr::build_event(
            &seed,
            crate::nostr::KIND_ANNOUNCE,
            &topic,
            &envelope,
            crate::nostr::now_secs() + ANNOUNCE_EXPIRY_SECS,
        );
        if self.pool.publish(&event).await == 0 {
            return Err(crate::P2pError::Transport(
                "announce stored on no relay".into(),
            ));
        }
        Ok(())
    }

    /// Whether IPv6 candidates can be announced (a global
    /// local IPv6 address exists).
    pub async fn ipv6_dht_available(&self) -> bool {
        !crate::discovery::local_ipv6_addrs().is_empty()
    }

    async fn lookup_peers_uncached(
        &self,
        infohash: [u8; 20],
        timeout: Duration,
    ) -> RendezvousLookup {
        let topic = crate::nostr::topic_tag("announce", &[&infohash]);
        let outcome = self
            .pool
            .query(
                crate::nostr::KIND_ANNOUNCE,
                &topic,
                crate::nostr::now_secs().saturating_sub(ANNOUNCE_EXPIRY_SECS),
                64,
                timeout.min(MAX_LOOKUP_TIMEOUT),
            )
            .await;
        let now = now_millis_i64();
        let mut peers: Vec<SocketAddrV4> = Vec::new();
        let mut peers6: Vec<SocketAddrV6> = Vec::new();
        for (_relay, event) in &outcome.events {
            let Some(envelope) =
                crate::nostr::verify_event(event, crate::nostr::KIND_ANNOUNCE, &topic)
            else {
                continue;
            };
            if envelope.len() < 10 || envelope[0] != 1 {
                continue;
            }
            let Ok(issued) = envelope[1..9].try_into().map(i64::from_be_bytes) else {
                continue;
            };
            if issued > now + MAX_SEQ_CLOCK_SKEW_MILLIS || now - issued > ANNOUNCE_MAX_AGE_MILLIS {
                continue;
            }
            let mut cursor = 9usize;
            let count = envelope.get(cursor).copied().unwrap_or(0);
            cursor += 1;
            for _ in 0..count {
                match envelope.get(cursor) {
                    Some(4) if envelope.len() >= cursor + 7 => {
                        let ip = Ipv4Addr::new(
                            envelope[cursor + 1],
                            envelope[cursor + 2],
                            envelope[cursor + 3],
                            envelope[cursor + 4],
                        );
                        let port = u16::from_be_bytes([envelope[cursor + 5], envelope[cursor + 6]]);
                        peers.push(SocketAddrV4::new(ip, port));
                        cursor += 7;
                    }
                    Some(6) if envelope.len() >= cursor + 19 => {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&envelope[cursor + 1..cursor + 17]);
                        let port =
                            u16::from_be_bytes([envelope[cursor + 17], envelope[cursor + 18]]);
                        peers6.push(SocketAddrV6::new(
                            std::net::Ipv6Addr::from(octets),
                            port,
                            0,
                            0,
                        ));
                        cursor += 19;
                    }
                    _ => break,
                }
            }
        }
        let local = crate::discovery::local_ipv4_addrs();
        let peers = diversify_candidates(
            filter_candidates(peers)
                .into_iter()
                .filter(|addr| !is_foreign_private(*addr, &local))
                .collect(),
        );
        let peers6 = cap_candidates6(
            peers6
                .into_iter()
                .filter(|addr| is_dialable_peer6(*addr))
                .collect(),
        );
        RendezvousLookup {
            peers,
            peers6,
            completed: outcome.quorum_reached(),
        }
    }

    /// Look up announced candidates for one infohash,
    /// serving the short-lived answer cache with
    /// stale-while-revalidate (semantics unchanged from
    /// the DHT path).
    pub async fn lookup_peers(&self, infohash: [u8; 20], timeout: Duration) -> RendezvousLookup {
        let cached = {
            let cache = self.lookup_cache.lock().expect("lookup cache mutex");
            cache
                .get(&infohash)
                .map(|entry| (entry.stored_at.elapsed(), entry.lookup.clone()))
        };
        if let Some((age, lookup)) = cached {
            let (serve, revalidate) = lookup_cache_decision(age, &lookup);
            if serve {
                if revalidate {
                    self.spawn_revalidation(infohash, timeout);
                }
                return self.demote_negative(&infohash, lookup);
            }
        }
        let lookup = self.lookup_peers_uncached(infohash, timeout).await;
        self.store_lookup_cache(infohash, &lookup);
        self.demote_negative(&infohash, lookup)
    }

    fn store_lookup_cache(&self, infohash: [u8; 20], lookup: &RendezvousLookup) {
        let mut cache = self.lookup_cache.lock().expect("lookup cache mutex");
        cache.retain(|_, entry| entry.stored_at.elapsed() < LOOKUP_CACHE_POSITIVE_TTL);
        if cache.len() >= LOOKUP_CACHE_MAX_ENTRIES {
            cache.clear();
        }
        cache.insert(
            infohash,
            LookupCacheEntry {
                stored_at: Instant::now(),
                lookup: lookup.clone(),
            },
        );
    }

    fn spawn_revalidation(&self, infohash: [u8; 20], timeout: Duration) {
        {
            let mut revalidating = self.revalidating.lock().expect("revalidating mutex");
            if !revalidating.insert(infohash) {
                return;
            }
        }
        let client = self.clone();
        tokio::spawn(async move {
            let lookup = client.lookup_peers_uncached(infohash, timeout).await;
            client.store_lookup_cache(infohash, &lookup);
            client
                .revalidating
                .lock()
                .expect("revalidating mutex")
                .remove(&infohash);
        });
    }

    fn demote_negative(
        &self,
        infohash: &[u8; 20],
        mut lookup: RendezvousLookup,
    ) -> RendezvousLookup {
        let negative = self.negative_candidates.lock().expect("negative mutex");
        let now = u64::try_from(now_millis_i64()).unwrap_or(0);
        lookup.peers = negative
            .demote(
                &hex_key(infohash),
                lookup
                    .peers
                    .into_iter()
                    .map(std::net::SocketAddr::V4)
                    .collect(),
                now,
            )
            .into_iter()
            .filter_map(|addr| match addr {
                std::net::SocketAddr::V4(v4) => Some(v4),
                std::net::SocketAddr::V6(_) => None,
            })
            .collect();
        lookup
    }

    /// Drop a cached lookup answer.
    pub fn invalidate_lookup(&self, infohash: &[u8; 20]) {
        self.lookup_cache
            .lock()
            .expect("lookup cache mutex")
            .remove(infohash);
    }

    /// Drop several cached lookup answers.
    pub fn invalidate_lookups(&self, infohashes: &[[u8; 20]]) {
        let mut cache = self.lookup_cache.lock().expect("lookup cache mutex");
        for infohash in infohashes {
            cache.remove(infohash);
        }
    }

    /// Record a failed dial so the candidate is demoted
    /// behind untried ones in later answers.
    pub fn note_dial_failure(
        &self,
        infohashes: &[[u8; 20]],
        candidates: &[std::net::SocketAddr],
        timeout: Duration,
    ) {
        let now = u64::try_from(now_millis_i64()).unwrap_or(0);
        if let Ok(mut negative) = self.negative_candidates.lock() {
            for infohash in infohashes {
                negative.note_failures(&hex_key(infohash), candidates.iter().copied(), now);
            }
        }
        self.invalidate_lookups(infohashes);
        if tokio::runtime::Handle::try_current().is_ok() {
            for infohash in infohashes {
                self.spawn_revalidation(*infohash, timeout);
            }
        }
    }

    /// Look up several epoch infohashes concurrently and
    /// merge. `completed` only if every query reached
    /// EOSE quorum and none was truncated by the cap.
    pub async fn lookup_peers_many(
        &self,
        infohashes: &[[u8; 20]],
        timeout: Duration,
    ) -> RendezvousLookup {
        let truncated = infohashes.len() > MAX_LOOKUP_INFOHASHES;
        let queries = infohashes
            .iter()
            .take(MAX_LOOKUP_INFOHASHES)
            .map(|infohash| self.lookup_peers(*infohash, timeout));
        let results = futures::future::join_all(queries).await;
        let mut peers: Vec<SocketAddrV4> = Vec::new();
        let mut peers6: Vec<SocketAddrV6> = Vec::new();
        let mut completed = !truncated;
        for result in results {
            completed &= result.completed;
            peers.extend(result.peers);
            peers6.extend(result.peers6);
        }
        RendezvousLookup {
            peers: diversify_candidates(filter_candidates(peers)),
            peers6: cap_candidates6(peers6),
            completed,
        }
    }

    /// Publish a signed record (see module docs).
    ///
    /// # Errors
    ///
    /// Oversized/empty value, oversized salt, implausible
    /// seq, or self-verification failure. A receipt with
    /// `stored_at == 0` means no relay accepted: retry.
    pub async fn publish_record(
        &self,
        signing_key_bytes: &[u8; 32],
        salt: Option<&[u8]>,
        value: &[u8],
        seq: i64,
    ) -> crate::Result<RecordReceipt> {
        self.publish_record_cas(signing_key_bytes, salt, value, seq, None)
            .await
    }

    /// Publish with compare-and-swap emulation: relays
    /// enforce no CAS, so this pre-reads the slot and
    /// read-backs after publishing; a racing writer can
    /// still land, resolved by highest-seq selection and
    /// caller re-probe (stated, not hidden).
    ///
    /// # Errors
    ///
    /// As [`Self::publish_record`], plus a distinct
    /// CAS-conflict error to answer by re-probing.
    pub async fn publish_record_cas(
        &self,
        signing_key_bytes: &[u8; 32],
        salt: Option<&[u8]>,
        value: &[u8],
        seq: i64,
        cas: Option<i64>,
    ) -> crate::Result<RecordReceipt> {
        if value.is_empty() || value.len() > MAX_RECORD_VALUE_BYTES {
            return Err(crate::P2pError::Frame(format!(
                "record value is {} bytes, must be 1..={MAX_RECORD_VALUE_BYTES}",
                value.len()
            )));
        }
        if salt.is_some_and(|salt| salt.len() > MAX_RECORD_SALT_BYTES) {
            return Err(crate::P2pError::Frame(format!(
                "record salt exceeds {MAX_RECORD_SALT_BYTES} bytes"
            )));
        }
        if !seq_is_plausible(seq, now_millis_i64()) {
            return Err(crate::P2pError::Frame(format!(
                "record seq {seq} is not a plausible Unix-millis timestamp"
            )));
        }
        if let Some(cas) = cas
            && (cas >= seq || !seq_is_plausible(cas, now_millis_i64()))
        {
            return Err(crate::P2pError::Frame(format!(
                "record cas {cas} must be a plausible seq below {seq}"
            )));
        }
        let signing = ed25519_dalek::SigningKey::from_bytes(signing_key_bytes);
        let public_key = signing.verifying_key().to_bytes();
        if let Some(cas) = cas {
            match self
                .lookup_record(&public_key, salt, Duration::from_secs(5))
                .await
            {
                RecordLookup::Found(current) if current.seq != cas => {
                    return Err(crate::P2pError::Transport(format!(
                        "record CAS conflict (re-probe before retry): current seq {} != cas {cas}",
                        current.seq
                    )));
                }
                _ => {}
            }
        }
        use ed25519_dalek::Signer as _;
        let signature = signing.sign(&record_signable(&public_key, salt, seq, value));
        let mut envelope = vec![1u8];
        envelope.extend_from_slice(&seq.to_be_bytes());
        envelope.extend_from_slice(&signature.to_bytes());
        envelope.extend_from_slice(value);
        // Self-verify before publishing.
        if decode_record_envelope(&envelope, &public_key, salt, now_millis_i64()).is_none() {
            return Err(crate::P2pError::Transport(
                "record self-verification failed; not publishing".into(),
            ));
        }
        let topic = record_topic(&public_key, salt);
        let event = crate::nostr::build_event(
            signing_key_bytes,
            crate::nostr::KIND_RECORD,
            &topic,
            &envelope,
            crate::nostr::now_secs() + RECORD_EXPIRY_SECS,
        );
        let stored_at = self.pool.publish(&event).await;
        if cas.is_some() && stored_at > 0 {
            if let RecordLookup::Found(current) = self
                .lookup_record(&public_key, salt, Duration::from_secs(5))
                .await
                && current.seq >= seq
                && current.value != value
            {
                return Err(crate::P2pError::Transport(
                    "record CAS conflict (re-probe before retry): racing writer landed".into(),
                ));
            }
        }
        let target_hash = blake3::hash(topic.as_bytes());
        let mut target = [0u8; 20];
        target.copy_from_slice(&target_hash.as_bytes()[..20]);
        Ok(RecordReceipt { target, stored_at })
    }

    /// Publish an immutable, content-addressed record.
    /// Receipt `stored_at` is the relay OK count.
    ///
    /// # Errors
    ///
    /// Empty/oversized value.
    pub async fn publish_immutable(&self, value: &[u8]) -> crate::Result<RecordReceipt> {
        if value.is_empty() || value.len() > MAX_RECORD_VALUE_BYTES {
            return Err(crate::P2pError::Frame(format!(
                "immutable value is {} bytes, must be 1..={MAX_RECORD_VALUE_BYTES}",
                value.len()
            )));
        }
        let target = immutable_target(value);
        let topic = crate::nostr::topic_tag("immutable", &[&target]);
        let seed = blake3::derive_key("aether nostr immutable author v1", value);
        let mut envelope = vec![1u8];
        envelope.extend_from_slice(value);
        let event = crate::nostr::build_event(
            &seed,
            crate::nostr::KIND_IMMUTABLE,
            &topic,
            &envelope,
            crate::nostr::now_secs() + RECORD_EXPIRY_SECS,
        );
        let stored_at = self.pool.publish(&event).await;
        Ok(RecordReceipt { target, stored_at })
    }

    /// Read an immutable record by target; the value is
    /// re-hashed here before it is trusted.
    pub async fn lookup_immutable(&self, target: [u8; 20], timeout: Duration) -> ImmutableLookup {
        let topic = crate::nostr::topic_tag("immutable", &[&target]);
        let outcome = self
            .pool
            .query(
                crate::nostr::KIND_IMMUTABLE,
                &topic,
                crate::nostr::now_secs().saturating_sub(RECORD_EXPIRY_SECS),
                16,
                timeout.min(MAX_LOOKUP_TIMEOUT),
            )
            .await;
        for (_relay, event) in &outcome.events {
            if let Some(envelope) =
                crate::nostr::verify_event(event, crate::nostr::KIND_IMMUTABLE, &topic)
                && envelope.first() == Some(&1)
            {
                let value = &envelope[1..];
                if !value.is_empty()
                    && value.len() <= MAX_RECORD_VALUE_BYTES
                    && immutable_target(value) == target
                {
                    return ImmutableLookup::Found(value.to_vec());
                }
            }
        }
        ImmutableLookup::Unresolved
    }

    /// Read the most recent verified record for
    /// `public_key` + `salt`. `NotFound` only after EOSE
    /// quorum; fewer answers is `TimedOut` (unknown).
    pub async fn lookup_record(
        &self,
        public_key: &[u8; 32],
        salt: Option<&[u8]>,
        timeout: Duration,
    ) -> RecordLookup {
        if salt.is_some_and(|salt| salt.len() > MAX_RECORD_SALT_BYTES) {
            return RecordLookup::NotFound;
        }
        let topic = record_topic(public_key, salt);
        let outcome = self
            .pool
            .query(
                crate::nostr::KIND_RECORD,
                &topic,
                crate::nostr::now_secs().saturating_sub(RECORD_EXPIRY_SECS),
                64,
                timeout.min(MAX_LOOKUP_TIMEOUT),
            )
            .await;
        let now = now_millis_i64();
        let candidates: Vec<(String, DhtRecord)> = outcome
            .events
            .iter()
            .take(MAX_RECORD_ITEMS_EXAMINED)
            .filter_map(|(relay, event)| {
                let envelope =
                    crate::nostr::verify_event(event, crate::nostr::KIND_RECORD, &topic)?;
                let record = decode_record_envelope(&envelope, public_key, salt, now)?;
                Some((relay.clone(), record))
            })
            .collect();
        if let Some(record) = select_record(&candidates) {
            return RecordLookup::Found(record);
        }
        if outcome.quorum_reached() {
            RecordLookup::NotFound
        } else {
            RecordLookup::TimedOut
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl IfEmptyThen for String {
        fn if_empty_then(self, fallback: String) -> String {
            if self.is_empty() { fallback } else { self }
        }
    }

    #[test]
    fn record_envelope_round_trip_and_forgery_rejected() {
        let seed = [3u8; 32];
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        let seq = now_millis_i64();
        use ed25519_dalek::Signer as _;
        let signature = signing.sign(&record_signable(&public, Some(b"salt"), seq, b"value"));
        let mut envelope = vec![1u8];
        envelope.extend_from_slice(&seq.to_be_bytes());
        envelope.extend_from_slice(&signature.to_bytes());
        envelope.extend_from_slice(b"value");
        let decoded =
            decode_record_envelope(&envelope, &public, Some(b"salt"), seq).expect("valid");
        assert_eq!(decoded.value, b"value");
        assert!(decode_record_envelope(&envelope, &public, Some(b"other"), seq).is_none());
        let mut forged = envelope.clone();
        forged[80] ^= 1;
        assert!(decode_record_envelope(&forged, &public, Some(b"salt"), seq).is_none());
    }

    #[test]
    fn select_record_highest_seq_then_corroboration() {
        let candidates = vec![
            (
                "a".into(),
                DhtRecord {
                    value: b"old".to_vec(),
                    seq: 10,
                },
            ),
            (
                "a".into(),
                DhtRecord {
                    value: b"new".to_vec(),
                    seq: 20,
                },
            ),
            (
                "b".into(),
                DhtRecord {
                    value: b"new".to_vec(),
                    seq: 20,
                },
            ),
            (
                "c".into(),
                DhtRecord {
                    value: b"alt".to_vec(),
                    seq: 20,
                },
            ),
        ];
        assert_eq!(
            select_record(&candidates).map(|r| r.value),
            Some(b"new".to_vec())
        );
    }

    #[test]
    fn legacy_bootstrap_cache_refused() {
        assert!(sanitize_cached_bootstrap(&["1.2.3.4:6881".into()]).is_empty());
        assert_eq!(
            sanitize_cached_bootstrap(&["wss://relay.example.com".into()]),
            vec!["wss://relay.example.com".to_owned()]
        );
    }
}
