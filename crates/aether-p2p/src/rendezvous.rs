//! Rotating-infohash rendezvous and small signed records on the
//! mainline DHT (BEP 5 `announce_peer`/`get_peers`, BEP 44 mutable
//! items).
//!
//! This is the transport half of the rotating rendezvous design in
//! `aether_messaging::prekeys`: that module derives a fresh 20-byte
//! infohash per 6 h epoch and per purpose (presence only —
//! Aether is online-only, there is no mailbox purpose), so no
//! permanent infohash ever names a peer. This
//! module performs the actual DHT operations for those infohashes:
//!
//! - [`RendezvousDht::announce`] — `announce_peer` under an
//!   infohash, so contacts who can derive the same infohash this
//!   epoch can find a dialable IPv4 address for us.
//! - [`RendezvousDht::lookup_peers`] /
//!   [`RendezvousDht::lookup_peers_many`] — `get_peers` for one or
//!   several epoch infohashes (previous/current/next, absorbing
//!   clock skew), returning deduplicated, bounded *candidates*.
//! - [`RendezvousDht::publish_record`] /
//!   [`RendezvousDht::lookup_record`] — a BEP 44 mutable item
//!   (≤ 1000-byte value) signed by an Ed25519 key, under a
//!   caller-supplied salt. Rotating the salt per epoch rotates the
//!   record's DHT target, so the record is not parked at one
//!   permanent, watchable location either. The messaging layer
//!   uses this only for online discovery records (e.g. username
//!   claims) — never for mail: Aether is online-only and nothing
//!   is deposited on the DHT for a peer who returns later.
//!
//! # Privacy, stated plainly
//!
//! - Announcing reveals the announcing IP address (and port) to the
//!   DHT nodes storing the announcement, and to anyone who queries
//!   that infohash. Rotation limits *linkability across epochs and
//!   purposes* for observers who cannot derive the infohashes; it
//!   does not hide the IP from the nodes that serve the query.
//! - `get_peers` results are **unauthenticated claims**. Anyone can
//!   announce under any infohash (DHT poisoning: the Kotlin build
//!   saw foreign IPs returned for its own rendezvous). Candidates
//!   from here must only ever be *dialled*, and the peer's identity
//!   verified in the QUIC/identity handshake (endpoint id +
//!   fingerprint) before anything is trusted or sent. A poisoned
//!   candidate costs a failed dial, never a misdelivered message.
//! - Lookups reveal interest: DHT nodes near a target see a query
//!   for it from our IP. That is inherent to mainline DHT lookups.
//! - Nothing here runs unless the caller constructs a
//!   [`RendezvousDht`] — with DHT discovery off in Settings, the app
//!   must not build one, exactly as with [`crate::DhtDiscovery`].
//!
//! # Why a second DHT node
//!
//! [`crate::DhtDiscovery`] speaks pkarr (signed address records)
//! through the `pkarr` crate, which does not expose raw
//! `announce_peer`/`get_peers` or arbitrary BEP 44 salts. This
//! module therefore runs its own `mainline` node on its own UDP
//! socket. Both join the same public mainline DHT through
//! rotating windows of the same bootstrap list
//! ([`crate::rotated_bootstrap_nodes`]); they are two clients of
//! one peer network, not two services.
//!
//! The `mainline` client is IPv4-only, so announce/lookup here
//! also run the dual-stack BEP 32 client in [`crate::dht6`]
//! concurrently: `announce` stores our IPv6 peer entry
//! (peers6) beside the IPv4 one, and `lookup_peers` merges
//! IPv6 candidates into [`RendezvousLookup::peers6`]. Either
//! family succeeding is success; neither is faked.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::StreamExt as _;
use mainline::async_dht::AsyncDht;
use mainline::{Id, MutableItem, SigningKey};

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
pub const MAX_RECORD_VALUE_BYTES: usize = 1000;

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

/// One public mainline DHT node returned as among the closest
/// secure nodes to our own DHT id. These are real routing-table
/// neighbours reported by the `mainline` client, not invented
/// peers: the address/id pair is a claim other DHT nodes made,
/// so the UI labels it as a routing node and never as a contact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhtRoutingNode {
    /// Full 160-bit DHT node id, lowercase hex.
    pub id_hex: String,
    /// IPv4 UDP address other DHT nodes reported for it.
    pub address: SocketAddrV4,
    /// XOR distance from our DHT id (0 = us, 160 = furthest).
    pub xor_distance: u8,
    /// BEP 42 secure-id check for its reported IP.
    pub secure: bool,
    /// Not seen for over the client's stale threshold.
    pub stale: bool,
    /// Holds a still-valid BEP 44 write token.
    pub valid_token: bool,
}

/// Live snapshot of this client's place in the public
/// BitTorrent mainline DHT: our DHT id/address as the network
/// sees it, the client's DHT-size estimate, and the closest
/// secure routing nodes. Measured from the running client;
/// before bootstrap answers, `nodes` is honestly empty.
#[derive(Clone, Debug, PartialEq)]
pub struct DhtRoutingSnapshot {
    /// Our 160-bit DHT node id, lowercase hex.
    pub own_id_hex: String,
    /// Whether our id passes the BEP 42 secure-id check for
    /// our public address (the client regenerates the id
    /// from the address consensus; `false` before consensus
    /// or behind CGNAT where no public address is ours).
    /// Secure ids are what routing tables prefer and what
    /// per-IP Sybil limits key on.
    pub own_id_secure: bool,
    /// Public IPv4 address consensus from responding DHT
    /// nodes, when known.
    pub public_address: Option<SocketAddrV4>,
    /// Whether public addressability could not be confirmed.
    pub firewalled: bool,
    /// Whether this node answers other nodes' queries.
    pub server_mode: bool,
    /// Estimated total mainline DHT size (nodes).
    pub dht_size_estimate: usize,
    /// Standard deviation of that estimate, as a fraction.
    pub dht_size_stddev: f64,
    /// Closest secure routing nodes to our id (at most 20).
    pub nodes: Vec<DhtRoutingNode>,
}

fn hex_id(bytes: &[u8; 20]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(40);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Most cached routing nodes carried into a later launch's
/// bootstrap set. Enough independent neighbourhoods that churn
/// since the last session cannot kill the join, bounded so a
/// poisoned cache file cannot fan the join out unboundedly.
pub const MAX_CACHED_BOOTSTRAP_NODES: usize = 64;

/// Validate cached bootstrap entries from a previous session's
/// routing table ([`RendezvousDht::to_bootstrap`]): literal
/// public `IPv4:port` only. Hostnames are refused (a cache must
/// never become a DNS-redirect vector), as are private / CGNAT /
/// loopback / link-local / non-global addresses — a genuine
/// routing node is publicly reachable, anything else in the
/// cache is poison or stale LAN state. Deduplicated, capped at
/// [`MAX_CACHED_BOOTSTRAP_NODES`], order preserved.
#[must_use]
pub fn sanitize_cached_bootstrap(cached: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut per_subnet: HashMap<[u8; 3], usize> = HashMap::new();
    let mut out = Vec::new();
    for entry in cached {
        if out.len() >= MAX_CACHED_BOOTSTRAP_NODES {
            break;
        }
        let Ok(addr) = entry.parse::<SocketAddrV4>() else {
            continue;
        };
        if !is_dialable_candidate(addr) || addr.ip().is_private() || is_foreign_private(addr, &[]) {
            continue;
        }
        // Eclipse guard: at most a few cached nodes per /24.
        // A routing table captured while Sybils surrounded us
        // (or a poisoned cache file) must not become next
        // launch's whole view of the DHT — the join needs
        // independent neighbourhoods, and the public router
        // window is always queried alongside the cache.
        let o = addr.ip().octets();
        let subnet_count = per_subnet.entry([o[0], o[1], o[2]]).or_insert(0);
        if *subnet_count >= MAX_CACHED_BOOTSTRAP_PER_SUBNET {
            continue;
        }
        if seen.insert(addr) {
            *subnet_count += 1;
            out.push(addr.to_string());
        }
    }
    out
}

/// Most cached bootstrap nodes accepted from one /24 (see
/// [`sanitize_cached_bootstrap`]). Four leaves room for a
/// genuinely dense neighbourhood while forcing the 64-node
/// cache to span at least 16 subnets.
pub const MAX_CACHED_BOOTSTRAP_PER_SUBNET: usize = 4;

/// Candidate pool [`diversify_bootstrap_sample`] hands to
/// [`sanitize_cached_bootstrap`]: several times the cache cap,
/// so per-/24 and validity filtering still leaves a full,
/// diverse cache.
const BOOTSTRAP_SAMPLE_POOL: usize = MAX_CACHED_BOOTSTRAP_NODES * 4;

/// Evenly stride-sample a live routing table for the
/// persisted bootstrap cache.
///
/// `mainline`'s `to_bootstrap` walks buckets in ascending XOR
/// distance, so taking the first entries (what the sanitize
/// cap alone did) persisted only the closest three or four
/// buckets — one neighbourhood, however large the table was.
/// If that neighbourhood churned or was eclipsed while the
/// phone was away, the whole cache was dead weight. Striding
/// across the full list spans every populated bucket, so the
/// 64 persisted nodes are independent join paths. Pure, for
/// tests.
fn diversify_bootstrap_sample(nodes: Vec<String>) -> Vec<String> {
    if nodes.len() <= BOOTSTRAP_SAMPLE_POOL {
        return nodes;
    }
    // Integer stride: floor(index * len / pool), the exact
    // form of the float stride without precision loss.
    (0..BOOTSTRAP_SAMPLE_POOL)
        .map(|index| nodes[index * nodes.len() / BOOTSTRAP_SAMPLE_POOL].clone())
        .collect()
}

/// XOR distances whose k-buckets the warm sweep refreshes.
/// The public mainline DHT holds millions of nodes, so the
/// closest populated buckets sit around distance 136-145 and
/// every bucket from there to 160 (the opposite half of the
/// keyspace) is full; buckets below ~128 are empty in
/// practice and refreshing them only wastes queries. The
/// range starts at 128 so a much smaller DHT (or a regional
/// partition) still gets its closest buckets swept.
const BUCKET_REFRESH_DISTANCES: [u8; 33] = [
    160, 159, 158, 157, 156, 155, 154, 153, 152, 151, 150, 149, 148, 147, 146, 145, 144, 143, 142,
    141, 140, 139, 138, 137, 136, 135, 134, 133, 132, 131, 130, 129, 128,
];

/// Bucket targets refreshed per warm cycle, on top of the
/// `find_node(self)` query. At the app's ~30 s candidate
/// refresh cadence, 3 per cycle sweeps all 33 distances in
/// ~6 minutes — well inside the routing table's 15-minute
/// stale/purge horizon — for four small UDP queries a cycle.
const BUCKET_REFRESH_PER_WARM: usize = 3;

/// A random id at exactly XOR `distance` (1..=160) from
/// `own`: the bit at position `160 - distance` (from the
/// most significant bit) is flipped, every more-significant
/// bit matches `own`, and the less-significant bits are
/// filled from a xorshift64 seeded by `seed`, so successive
/// refreshes of one bucket ask for different neighbourhoods
/// inside it. Pure, for tests.
fn bucket_refresh_target(own: &[u8; 20], distance: u8, seed: u64) -> [u8; 20] {
    debug_assert!((1..=160).contains(&distance));
    let flip_bit = usize::from(160 - distance);
    let mut target = *own;
    target[flip_bit / 8] ^= 0x80 >> (flip_bit % 8);
    // xorshift64*: deterministic in-bucket spread, no RNG
    // dependency and no entropy claim — the target is a
    // public query, not a secret.
    let mut state = seed | 1;
    for bit in (flip_bit + 1)..160 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let byte = &mut target[bit / 8];
        let mask = 0x80_u8 >> (bit % 8);
        if state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 63 == 1 {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }
    target
}

/// A mainline DHT client for rotating-infohash rendezvous and
/// small signed records. See the module docs for the privacy
/// contract; in particular, only construct this when DHT discovery
/// is enabled.
#[derive(Clone, Debug)]
pub struct RendezvousDht {
    dht: AsyncDht,
    bootstrap: Vec<String>,
    /// In-memory `get_peers` answer cache, shared by clones
    /// (the app clones this client into every lookup task;
    /// a per-clone cache would never hit).
    lookup_cache: Arc<Mutex<HashMap<[u8; 20], LookupCacheEntry>>>,
    /// Infohashes with a background revalidation already
    /// running, so a burst of cache hits spawns one query,
    /// not one per caller.
    revalidating: Arc<Mutex<HashSet<[u8; 20]>>>,
    /// Rotating bucket-refresh cursor, shared by clones so
    /// successive warm cycles sweep successive XOR-distance
    /// buckets instead of re-querying the same ones.
    bucket_refresh_cursor: Arc<AtomicUsize>,
    /// Lazily built dual-stack BEP 32 client (see
    /// [`crate::dht6`]), shared by clones. Built on first
    /// announce/lookup (warmed at construction when a runtime
    /// is present); a failed build is not cached, so the next
    /// call retries with fresh DNS/sockets.
    dht6: Arc<Mutex<Option<crate::dht6::Dht6Client>>>,
    /// Bootstrap hostnames for the dual-stack client when
    /// they differ from `bootstrap`: the default join
    /// pre-resolves the router window to IPv4 literals for
    /// the `mainline` builder, which would starve the BEP 32
    /// client of AAAA seeds, so the original window
    /// hostnames are kept for it. Empty means use
    /// `bootstrap` verbatim (custom/testnet lists).
    dht6_bootstrap_hosts: Vec<String>,
    /// Consecutive dual-stack walks where no node answered
    /// at all. Three in a row drops the cached client so the
    /// next call re-resolves bootstrap DNS and rebinds —
    /// after a network change the cached seed addresses can
    /// be dead forever, and a client built while DNS was
    /// down seeds from nothing.
    dht6_silent_walks: Arc<AtomicUsize>,
    /// dial-p0: exact candidates that just failed a dial
    /// (negative cache, shared by clones). Lookup answers
    /// demote them behind untried candidates; see
    /// [`Self::note_dial_failure`].
    negative_candidates: Arc<Mutex<crate::endpoints::NegativeCandidateCache>>,
}

impl RendezvousDht {
    /// Join the DHT through `bootstrap` (`"host:port"` peers; the
    /// public list is [`crate::DHT_BOOTSTRAP_NODES`]). An empty
    /// list joins nothing — only useful when the caller supplies
    /// peers another way (tests use a local testnet).
    ///
    /// # Errors
    ///
    /// Returns an error if the DHT node cannot start (for example
    /// when no UDP socket can be bound).
    pub fn with_bootstrap(bootstrap: &[String]) -> crate::Result<Self> {
        Self::build(bootstrap, None)
    }

    /// Join the public mainline DHT through a rotating,
    /// health-ordered window of [`crate::DHT_BOOTSTRAP_NODES`]
    /// (see [`crate::rotated_bootstrap_nodes`]), and spawn the
    /// background bootstrap health probe that orders/demotes
    /// routers for later clients.
    ///
    /// # Errors
    ///
    /// Returns an error if the DHT node cannot start.
    pub fn new() -> crate::Result<Self> {
        Self::new_with_cached(&[])
    }

    /// Join the public mainline DHT through a rotating router
    /// window *plus* `cached` routing nodes from a previous
    /// session ([`Self::to_bootstrap`], sanitized by
    /// [`sanitize_cached_bootstrap`]). Cached nodes mean the
    /// join no longer depends solely on six well-known router
    /// hostnames resolving and answering: an ISP that blocks
    /// those names, or a DNS outage at launch, still leaves
    /// dozens of previously-seen public DHT nodes to join
    /// through — the same reason BitTorrent clients persist
    /// their routing table.
    ///
    /// # Errors
    ///
    /// Returns an error when *no* bootstrap address resolves
    /// (routers unresolvable and no usable cache) instead of
    /// building a permanently isolated client: callers retry
    /// on their next tick with fresh DNS. Also errors when
    /// the DHT node cannot start.
    pub fn new_with_cached(cached: &[String]) -> crate::Result<Self> {
        let window = crate::rotated_bootstrap_nodes();
        // Probe first so its DNS/UDP work overlaps the build.
        crate::dht::spawn_bootstrap_health_probe();
        // Concurrent, deadline-bounded pre-resolution (the
        // builder would resolve sequentially with no timeout
        // and silently drop failures). Only literal IPv4
        // results count as resolved: the resolver's
        // nothing-resolved fallback returns the hostnames,
        // which is exactly the dead-at-launch case that must
        // error here so the caller retries with fresh DNS.
        // Expand outside the window when partial DNS failure
        // leaves too few distinct router addresses (see
        // `resolve_default_bootstrap_window`): one surviving
        // address that is UDP-blocked must not isolate the
        // client while other public routers would answer.
        let mut bootstrap: Vec<String> = crate::dht::resolve_default_bootstrap_window(&window);
        for node in sanitize_cached_bootstrap(cached) {
            if !bootstrap.contains(&node) {
                bootstrap.push(node);
            }
        }
        if bootstrap.is_empty() {
            return Err(crate::P2pError::Transport(
                "no DHT bootstrap router resolved and no cached routing nodes; will retry".into(),
            ));
        }
        let mut client = Self::build(&bootstrap, None)?;
        client.dht6_bootstrap_hosts = window;
        Ok(client)
    }

    /// This client's routing table as bootstrap entries for a
    /// later launch (persist them; pass back to
    /// [`Self::new_with_cached`]). Sanitized and capped the
    /// same way on the way out, so what is persisted is
    /// exactly what a later join will accept. Empty before
    /// bootstrap answers — persist only a non-empty result,
    /// never overwrite a good cache with an empty one.
    pub async fn to_bootstrap(&self) -> Vec<String> {
        sanitize_cached_bootstrap(&diversify_bootstrap_sample(self.dht.to_bootstrap().await))
    }

    /// Whether the bootstrap query has completed (routing
    /// table populated), bounded by `timeout`. `false` means
    /// not yet / unreachable, never a fake ready.
    pub async fn bootstrapped(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, self.dht.bootstrapped())
            .await
            .unwrap_or(false)
    }

    /// The bootstrap routers this client joined through: by
    /// default a rotating window of [`crate::DHT_BOOTSTRAP_NODES`],
    /// verbatim when a custom list was passed.
    #[must_use]
    pub fn bootstrap_nodes(&self) -> &[String] {
        &self.bootstrap
    }

    /// Live routing snapshot for the connection constellation:
    /// our DHT identity/address/size estimate plus the closest
    /// secure routing nodes to our own id, straight from the
    /// running `mainline` client. `find_node` is a real DHT
    /// query, so callers run this on open/refresh only, never
    /// per frame; `timeout` bounds the wait and an unanswered
    /// query returns the info half with zero nodes rather than
    /// hanging or inventing neighbours.
    pub async fn routing_snapshot(&self, timeout: Duration) -> DhtRoutingSnapshot {
        let info = self.dht.info().await;
        let own_id = *info.id();
        let nodes = tokio::time::timeout(timeout, self.dht.find_node(own_id))
            .await
            .map_or_default(|found| {
                found
                    .iter()
                    .map(|node| DhtRoutingNode {
                        id_hex: hex_id(node.id().as_bytes()),
                        address: node.address(),
                        xor_distance: own_id.distance(node.id()),
                        secure: node.is_secure(),
                        stale: node.is_stale(),
                        valid_token: node.valid_token(),
                    })
                    .collect()
            });
        let (dht_size_estimate, dht_size_stddev) = info.dht_size_estimate();
        DhtRoutingSnapshot {
            own_id_hex: hex_id(own_id.as_bytes()),
            own_id_secure: info
                .public_address()
                .is_some_and(|addr| own_id.is_valid_for_ip(*addr.ip())),
            public_address: info.public_address(),
            firewalled: info.firewalled(),
            server_mode: info.server_mode(),
            dht_size_estimate,
            dht_size_stddev,
            nodes,
        }
    }

    /// Keep the routing table warm: bounded `find_node`
    /// queries for our own id plus a rotating sweep of
    /// XOR-distance buckets, concurrently. A DHT client that
    /// only queries when a message/call needs a peer pays
    /// the cold-table cost (dead buckets, stale closest
    /// nodes, no public-address consensus) on exactly that
    /// first lookup; periodic warm queries keep the buckets
    /// populated with live nodes and the NAT mapping for
    /// the DHT socket fresh, so announce/`get_peers` start
    /// from a live table.
    ///
    /// Why a sweep, not just self + opposite half: the
    /// `mainline` routing table is one k-bucket (K = 20) per
    /// XOR distance 1..=160 — already finer than classic
    /// Kademlia bucket splitting, so there is nothing to
    /// split — but its only built-in refresh is
    /// `find_node(self)` every 15 minutes, and a bucket
    /// entry's `last_seen` is never refreshed on re-add
    /// (upstream `RoutingTable::add` returns early for an
    /// already-known IP), so every entry goes stale 15
    /// minutes after insertion and is purged en masse.
    /// Querying a random target inside each populated
    /// distance bucket in rotation (classic Kademlia bucket
    /// refresh) keeps fresh candidates flowing into every
    /// bucket: stale heads get evicted on insert, purged
    /// buckets refill within one sweep, and lookups for
    /// infohashes far from our own id start from live
    /// buckets too. Returns how many routing nodes answered
    /// across all queries (0 = unreachable, never a fake
    /// warm). Callers run this on their refresh cadence in
    /// the background; `timeout` bounds each query.
    pub async fn warm_routing(&self, timeout: Duration) -> usize {
        let own_id = *self.dht.info().await.id();
        let start = self
            .bucket_refresh_cursor
            .fetch_add(BUCKET_REFRESH_PER_WARM, Ordering::Relaxed);
        let mut targets = vec![own_id];
        for step in 0..BUCKET_REFRESH_PER_WARM {
            let index = (start + step) % BUCKET_REFRESH_DISTANCES.len();
            let distance = BUCKET_REFRESH_DISTANCES[index];
            // Vary the in-bucket target every sweep so the
            // refresh explores the whole bucket range instead
            // of re-asking for the same neighbourhood.
            let seed = u64::try_from(start + step).unwrap_or(u64::MAX) ^ u64::from(distance) << 32;
            targets.push(Id::from(bucket_refresh_target(
                own_id.as_bytes(),
                distance,
                seed,
            )));
        }
        let queries = targets
            .into_iter()
            .map(|target| tokio::time::timeout(timeout, self.dht.find_node(target)));
        futures::future::join_all(queries)
            .await
            .into_iter()
            .map(|answered| answered.map_or(0, |nodes| nodes.len()))
            .sum()
    }

    /// Join through `bootstrap`, binding the DHT socket to
    /// `bind_address` (tests bind loopback so a local testnet is
    /// the only network touched).
    ///
    /// # Errors
    ///
    /// Returns an error if the DHT node cannot start.
    pub fn with_bootstrap_and_bind(
        bootstrap: &[String],
        bind_address: Ipv4Addr,
    ) -> crate::Result<Self> {
        Self::build(bootstrap, Some(bind_address))
    }

    fn build(bootstrap: &[String], bind_address: Option<Ipv4Addr>) -> crate::Result<Self> {
        // Pre-resolve concurrently under a deadline: the builder
        // would otherwise resolve hostnames sequentially with no
        // timeout on this thread (see
        // `crate::dht::resolve_bootstrap_fast`).
        let bootstrap_resolved = crate::dht::resolve_bootstrap_fast(bootstrap);
        let build = |port: Option<u16>| {
            let mut builder = mainline::Dht::builder();
            builder.bootstrap(&bootstrap_resolved);
            // 900 ms, not the 2 s default: an iterative query
            // ends only when its slowest visited node times
            // out, so the default made every announce/lookup
            // cost a full 2 s (see `crate::DHT_REQUEST_TIMEOUT`).
            builder.request_timeout(crate::DHT_REQUEST_TIMEOUT);
            if let Some(port) = port {
                builder.port(port);
            }
            if let Some(addr) = bind_address {
                builder.bind_address(addr);
            }
            builder.build()
        };
        // Stable socket port first (see
        // `crate::RENDEZVOUS_SOCKET_PORT` — not 6881, not a
        // fresh ephemeral port every start); fall back to the
        // default port choice if it is taken.
        // Same mainline constructor panic race as the
        // discovery DHT: fixed-port bind failure may
        // panic instead of returning Err; fall back.
        let fixed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            build(Some(crate::RENDEZVOUS_SOCKET_PORT))
        }));
        let dht = match fixed {
            Ok(Ok(dht)) => dht,
            Ok(Err(first)) => build(None).map_err(|e| {
                crate::P2pError::Transport(format!(
                    "rendezvous DHT failed to start: {e} \
                     (fixed port {}: {first})",
                    crate::RENDEZVOUS_SOCKET_PORT
                ))
            })?,
            Err(_) => build(None).map_err(|e| {
                crate::P2pError::Transport(format!(
                    "rendezvous DHT failed to start: {e} \
                     (fixed port {}: bind panicked)",
                    crate::RENDEZVOUS_SOCKET_PORT
                ))
            })?,
        };
        Ok(Self {
            dht: dht.as_async(),
            bootstrap: bootstrap.to_vec(),
            lookup_cache: Arc::new(Mutex::new(HashMap::new())),
            revalidating: Arc::new(Mutex::new(HashSet::new())),
            bucket_refresh_cursor: Arc::new(AtomicUsize::new(0)),
            dht6: Arc::new(Mutex::new(None)),
            dht6_bootstrap_hosts: Vec::new(),
            dht6_silent_walks: Arc::new(AtomicUsize::new(0)),
            negative_candidates: Arc::new(Mutex::new(
                crate::endpoints::NegativeCandidateCache::default(),
            )), // dial-p0
        })
    }

    /// Announce this node as a peer under `infohash` (BEP 5
    /// `announce_peer`). `port` is the UDP port contacts should
    /// dial (the node's canonical endpoint port); `None` announces
    /// the DHT socket's own port, which is only right when the
    /// dialable endpoint shares that socket — aether's does not, so
    /// callers pass the endpoint port explicitly.
    ///
    /// Announcements are stored by DHT nodes near the infohash and
    /// expire as those nodes churn; re-announce periodically while
    /// online and at every epoch boundary (the infohash rotates).
    ///
    /// # Errors
    ///
    /// Returns an error if the announce query fails outright (no
    /// DHT nodes reachable). A successful return means at least the
    /// query completed; it is not proof any particular node stored
    /// the announcement.
    pub async fn announce(&self, infohash: [u8; 20], port: Option<u16>) -> crate::Result<()> {
        // dial-p0: `port` is the bound endpoint port only.
        // Callers must never pass a STUN sample port here:
        // `announce_peer` pairs it with the DHT-observed
        // source IP, minting a Franken-candidate (and, on
        // the v6 side, a peers6 entry carrying a v4 sample
        // port). See `endpoints::announce_ports`.
        // `None` is an error, never an assumed canonical
        // port: announcing 42420 when the endpoint bound
        // something else (or nothing proven) stores a
        // candidate nobody can dial. No v6 listener is
        // proven on this path, so no v6 announce.
        let Some(port) = port.filter(|port| *port != 0) else {
            return Err(crate::P2pError::InvalidAddress(
                "refusing to announce rendezvous without a proven bound port".into(),
            ));
        };
        self.announce_candidates(infohash, port, None, None).await
    }

    /// dial-p0: announce bound/canonical + mapped
    /// candidates only. IPv4 announces `bound_port` and,
    /// when distinct, the publishable router mapping's
    /// external port (sequentially: concurrent same-
    /// infohash put queries overwrite each other in the
    /// mainline client). IPv6 announces only a proven
    /// v6 listener port (`v6_bound_port` from the
    /// endpoint's bound sockets): assuming the v4 port
    /// listens on v6 stored an undialable peers6 entry
    /// whenever the optional v6 bind had failed, and a
    /// v4 mapping/sample port on peers6 is poison.
    /// `bound_port == 0` (unknown) still announces a
    /// mapped/v6-only plan; nothing proven is an error.
    /// Either family storing us is success.
    ///
    /// # Errors
    ///
    /// Explicit port 0, nothing proven to announce, or
    /// every announce query failing outright.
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
        let announce6 = async {
            let Some(v6_port) = ipv6_port else {
                return Err(crate::P2pError::Transport(
                    "no proven IPv6 listener to announce".into(),
                ));
            };
            match self.dht6_client().await {
                Some(client) => {
                    let result = client
                        .announce(infohash, v6_port, Duration::from_secs(5))
                        .await
                        .map(|_| ());
                    self.note_dht6_walk(usize::from(result.is_ok()));
                    result
                }
                None => Err(crate::P2pError::Transport(
                    "dual-stack DHT client unavailable".into(),
                )),
            }
        };
        let announce4 = async {
            let mut last_err = None;
            let mut stored = false;
            for port in ipv4_ports {
                match self.announce_ipv4(infohash, Some(port)).await {
                    Ok(()) => stored = true,
                    Err(e) => last_err = Some(e),
                }
            }
            if stored {
                Ok(())
            } else {
                Err(last_err.unwrap_or_else(|| {
                    crate::P2pError::Transport("no proven IPv4 listener to announce".into())
                }))
            }
        };
        let (ipv4, ipv6) = tokio::join!(announce4, announce6);
        match (ipv4, ipv6) {
            (Ok(()), _) | (_, Ok(())) => Ok(()),
            (Err(ipv4_err), Err(ipv6_err)) => Err(crate::P2pError::Transport(format!(
                "{ipv4_err} (dual-stack: {ipv6_err})"
            ))),
        }
    }

    /// The dual-stack BEP 32 client, built once and shared.
    /// `None` when it cannot build right now (no socket);
    /// the next call retries instead of caching the failure.
    async fn dht6_client(&self) -> Option<crate::dht6::Dht6Client> {
        if let Ok(guard) = self.dht6.lock()
            && let Some(client) = guard.as_ref()
        {
            return Some(client.clone());
        }
        let hosts = if self.dht6_bootstrap_hosts.is_empty() {
            &self.bootstrap
        } else {
            &self.dht6_bootstrap_hosts
        };
        let client = crate::dht6::Dht6Client::with_bootstrap_hosts(hosts)
            .await
            .ok()?;
        // A client whose bootstrap resolved to nothing (DNS
        // down at first use) must not be cached: it would
        // seed every later walk from an empty set for the
        // life of the process. Use it for this call (it
        // honestly answers nothing) and rebuild next time.
        if !client.bootstrap_addrs().is_empty()
            && let Ok(mut guard) = self.dht6.lock()
        {
            *guard = Some(client.clone());
        }
        Some(client)
    }

    /// Record one dual-stack walk's outcome. Any answer
    /// resets the silence counter; three consecutive walks
    /// with zero answers drop the cached client so the next
    /// announce/lookup re-resolves bootstrap DNS and
    /// rebinds sockets (network-change recovery, mirroring
    /// the pkarr/rendezvous rebuild supervisors).
    fn note_dht6_walk(&self, answered: usize) {
        if answered > 0 {
            self.dht6_silent_walks.store(0, Ordering::Relaxed);
            return;
        }
        if self.dht6_silent_walks.fetch_add(1, Ordering::Relaxed) + 1 >= 3 {
            self.dht6_silent_walks.store(0, Ordering::Relaxed);
            if let Ok(mut guard) = self.dht6.lock() {
                *guard = None;
            }
        }
    }

    /// Whether the dual-stack client has an IPv6 socket
    /// (building it if needed): the honest signal for status
    /// surfaces, never a claimed dual-stack on a v4-only
    /// network.
    pub async fn ipv6_dht_available(&self) -> bool {
        self.dht6_client()
            .await
            .is_some_and(|client| client.ipv6_available())
    }

    async fn announce_ipv4(&self, infohash: [u8; 20], port: Option<u16>) -> crate::Result<()> {
        if port == Some(0) {
            return Err(crate::P2pError::InvalidAddress(
                "refusing to announce rendezvous with port 0".into(),
            ));
        }
        tokio::time::timeout(
            MAX_PUT_TIMEOUT,
            self.dht.announce_peer(Id::from(infohash), port),
        )
        .await
        .map_err(|_| crate::P2pError::Transport("rendezvous announce timed out".into()))?
        .map_err(|e| crate::P2pError::Transport(format!("rendezvous announce failed: {e}")))?;
        Ok(())
    }

    /// Look up peers announced under one `infohash`, collecting
    /// answers until the query completes, `timeout` passes, or
    /// a short grace after the first dialable candidate (early
    /// exit — `completed` is then false, never a claim the
    /// answer set is exhaustive). Candidates are
    /// filtered/deduplicated/capped by [`filter_candidates`]
    /// and remain unauthenticated claims.
    ///
    /// A fresh cached answer (see [`LOOKUP_CACHE_POSITIVE_TTL`]
    /// / [`LOOKUP_CACHE_NEGATIVE_TTL`]) returns immediately —
    /// presence refresh, queue flush and call setup resolve
    /// the same infohashes back to back, and only the first
    /// of them should pay the iterative query. A cache hit in
    /// the second half of its TTL also spawns one background
    /// revalidation, so the set stays current without any
    /// caller waiting on it.
    pub async fn lookup_peers(&self, infohash: [u8; 20], timeout: Duration) -> RendezvousLookup {
        if let Some((lookup, revalidate)) = self.cached_lookup(&infohash) {
            if revalidate {
                self.spawn_revalidation(infohash, timeout);
            }
            return self.demote_negative(&infohash, lookup); // dial-p0 per-peer
        }
        let lookup = self.lookup_peers_uncached(infohash, timeout).await;
        self.store_lookup(infohash, &lookup);
        self.demote_negative(&infohash, lookup)
    }

    /// dial-p0: demote dial-failed exact candidates behind
    /// untried ones in a lookup answer (negative cache).
    /// Demote, never drop: they may be the only route.
    fn demote_negative(
        &self,
        infohash: &[u8; 20],
        mut lookup: RendezvousLookup,
    ) -> RendezvousLookup {
        let peer = hex_key(infohash); // dial-p0 per-peer key
        let now = u64::try_from(now_millis_i64()).unwrap_or(0);
        if let Ok(mut negative) = self.negative_candidates.lock() {
            negative.prune(now);
            lookup.peers = negative
                .demote(
                    &peer,
                    lookup
                        .peers
                        .iter()
                        .map(|a| std::net::SocketAddr::V4(*a))
                        .collect(),
                    now,
                )
                .into_iter()
                .filter_map(|a| match a {
                    std::net::SocketAddr::V4(v4) => Some(v4),
                    std::net::SocketAddr::V6(_) => None,
                })
                .collect();
            lookup.peers6 = negative
                .demote(
                    &peer,
                    lookup
                        .peers6
                        .iter()
                        .map(|a| std::net::SocketAddr::V6(*a))
                        .collect(),
                    now,
                )
                .into_iter()
                .filter_map(|a| match a {
                    std::net::SocketAddr::V6(v6) => Some(v6),
                    std::net::SocketAddr::V4(_) => None,
                })
                .collect();
        }
        lookup
    }

    /// Drop any cached answer for `infohash`. Callers that
    /// dialled every candidate and verified none of them
    /// (all poison, or the peer churned) call this so the
    /// next lookup re-queries the DHT instead of re-serving
    /// the same poisoned set for the rest of its TTL.
    pub fn invalidate_lookup(&self, infohash: &[u8; 20]) {
        if let Ok(mut cache) = self.lookup_cache.lock() {
            cache.remove(infohash);
        }
    }

    /// dial-p0: invalidate several infohashes at once
    /// (both purposes x epoch window for one peer).
    pub fn invalidate_lookups(&self, infohashes: &[[u8; 20]]) {
        if let Ok(mut cache) = self.lookup_cache.lock() {
            for infohash in infohashes {
                cache.remove(infohash);
            }
        }
    }

    /// dial-p0: a dial over `candidates` failed. Negative-
    /// cache those exact candidates (demoted for
    /// `endpoints::NEGATIVE_CANDIDATE_TTL_MILLIS`),
    /// invalidate the cached lookup answers that produced
    /// them, and immediately requery each infohash in the
    /// background so the next resolve sees a fresh set
    /// instead of re-serving the dead one for its TTL.
    /// This existed only as a doc comment before: no caller
    /// could invalidate on dial failure because the API
    /// took one infohash and never requeries.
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

    /// Fresh cached answer for `infohash`, if any, plus
    /// whether serving it should trigger revalidation.
    fn cached_lookup(&self, infohash: &[u8; 20]) -> Option<(RendezvousLookup, bool)> {
        let cache = self.lookup_cache.lock().ok()?;
        let entry = cache.get(infohash)?;
        let (fresh, revalidate) = lookup_cache_decision(entry.stored_at.elapsed(), &entry.lookup);
        fresh.then(|| (entry.lookup.clone(), revalidate))
    }

    /// Cache a just-completed answer, pruning expired entries
    /// and bounding the map. Incomplete-empty answers are
    /// not stored (unknown must be re-asked).
    fn store_lookup(&self, infohash: [u8; 20], lookup: &RendezvousLookup) {
        if lookup.peers.is_empty() && lookup.peers6.is_empty() && !lookup.completed {
            return;
        }
        if let Ok(mut cache) = self.lookup_cache.lock() {
            let now = Instant::now();
            cache.retain(|_, entry| {
                lookup_cache_decision(now.duration_since(entry.stored_at), &entry.lookup).0
            });
            if cache.len() >= LOOKUP_CACHE_MAX_ENTRIES && !cache.contains_key(&infohash) {
                // Evict the oldest entry; rotating infohashes
                // make strict LRU bookkeeping pointless here.
                if let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.stored_at)
                    .map(|(key, _)| *key)
                {
                    cache.remove(&oldest);
                }
            }
            cache.insert(
                infohash,
                LookupCacheEntry {
                    stored_at: now,
                    lookup: lookup.clone(),
                },
            );
        }
    }

    /// One background revalidation per infohash at a time.
    fn spawn_revalidation(&self, infohash: [u8; 20], timeout: Duration) {
        let Ok(mut revalidating) = self.revalidating.lock() else {
            return;
        };
        if !revalidating.insert(infohash) {
            return;
        }
        drop(revalidating);
        let client = self.clone();
        tokio::spawn(async move {
            let lookup = client.lookup_peers_uncached(infohash, timeout).await;
            // A failed/unknown revalidation must not evict a
            // still-usable positive answer: only store when
            // the new answer says something (candidates, or a
            // completed empty).
            if !lookup.peers.is_empty() || !lookup.peers6.is_empty() || lookup.completed {
                client.store_lookup(infohash, &lookup);
            }
            if let Ok(mut revalidating) = client.revalidating.lock() {
                revalidating.remove(&infohash);
            }
        });
    }

    /// The uncached iterative `get_peers` query.
    #[expect(
        clippy::too_many_lines,
        reason = "one linear iterative query: seed, walk, filter, cache"
    )]
    async fn lookup_peers_uncached(
        &self,
        infohash: [u8; 20],
        timeout: Duration,
    ) -> RendezvousLookup {
        let timeout = timeout.min(MAX_LOOKUP_TIMEOUT);
        let local_ipv4 = crate::discovery::local_ipv4_addrs();
        // Dual-stack BEP 32 walk, concurrent with the IPv4
        // stream below: it collects peers6 (and bridging IPv4
        // claims) the v4-only client cannot represent. Spawned
        // first so its iterative rounds overlap the stream's.
        let mut dual = {
            let client = self.clone();
            tokio::spawn(async move {
                match client.dht6_client().await {
                    Some(dht6) => Some(dht6.get_peers(infohash, timeout).await),
                    None => None,
                }
            })
        };
        let mut stream = self.dht.get_peers(Id::from(infohash));
        // Filter/dedupe incrementally as batches arrive: raw
        // collection first would let duplicate / loopback /
        // foreign-private poison fill the raw cap and crowd a
        // genuine announcer out of the answer entirely.
        let mut seen = HashSet::new();
        let mut peers: Vec<SocketAddrV4> = Vec::new();
        // dial-p0: corroboration counts + per-IP/subnet caps
        // applied incrementally, same as `filter_candidates`.
        let mut counts: HashMap<SocketAddrV4, u8> = HashMap::new();
        let mut per_ip: HashMap<Ipv4Addr, usize> = HashMap::new();
        let mut per_subnet: HashMap<[u8; 3], usize> = HashMap::new();
        let mut examined = 0usize;
        let mut saw_batch = false;
        let query_start = tokio::time::Instant::now();
        let hard_deadline = query_start + timeout;
        let mut deadline = hard_deadline;
        // Early exit: once a dialable candidate is in hand,
        // only a short grace remains for further batches. The
        // stream otherwise ends when the iterative query does
        // — i.e. when its slowest visited node times out
        // (~900 ms even after the request-timeout cut) — so
        // waiting for stream end taxed every presence refresh
        // the full query tail for candidates that arrived in
        // the first wave. `completed` stays false on a grace
        // exit: the query did not run to completion, and the
        // caller must not read the result as exhaustive.
        // dial-p0: first-candidate time + corroboration
        // state for the early-exit floor (see
        // `LOOKUP_EARLY_EXIT_FLOOR`).
        let mut first_candidate_elapsed: Option<Duration> = None;
        let mut contributing_batches = 0usize;
        let mut corroborated = false;
        let completed = loop {
            if peers.len() >= MAX_RENDEZVOUS_PEERS || examined >= MAX_CANDIDATES_EXAMINED {
                // Capped by poison volume: the query did not
                // complete, and we say so.
                break false;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break false;
            }
            match tokio::time::timeout(remaining, stream.next()).await {
                Ok(Some(batch)) => {
                    saw_batch = true;
                    let mut batch_contributed = false;
                    // Corroboration is per-batch: the same
                    // address twice in one batch is one
                    // node's claim, not two.
                    let mut batch_seen: HashSet<SocketAddrV4> = HashSet::new();
                    for addr in batch {
                        examined += 1;
                        if examined > MAX_CANDIDATES_EXAMINED {
                            break;
                        }
                        if is_foreign_private(addr, &local_ipv4)
                            || !is_dialable_candidate(addr)
                            || !batch_seen.insert(addr)
                        {
                            continue;
                        }
                        if seen.contains(&addr) {
                            // dial-p0: second neighbourhood
                            // naming the same candidate.
                            corroborated = true;
                            let count = counts.entry(addr).or_insert(1);
                            *count = count.saturating_add(1);
                            continue;
                        }
                        if peers.len() >= MAX_RENDEZVOUS_PEERS {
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
                        counts.insert(addr, 1);
                        *per_ip.entry(*addr.ip()).or_insert(0) += 1;
                        *per_subnet.entry([o[0], o[1], o[2]]).or_insert(0) += 1;
                        peers.push(addr);
                        batch_contributed = true;
                    }
                    if batch_contributed {
                        contributing_batches += 1;
                        if first_candidate_elapsed.is_none() {
                            first_candidate_elapsed = Some(query_start.elapsed());
                        }
                    }
                    if let Some(first) = first_candidate_elapsed {
                        // dial-p0: stale first batch cannot
                        // cut the query at 400 ms; see floor.
                        let offset =
                            early_exit_offset(first, corroborated || contributing_batches >= 2);
                        deadline = hard_deadline.min(query_start + offset);
                    }
                }
                // Stream end with no batch at all means no DHT
                // node ever answered (empty routing table /
                // bootstrap unreachable): that is "unknown",
                // never a completed empty answer.
                Ok(None) => break saw_batch,
                Err(_) => break false,
            }
        };
        // Collect the dual-stack walk without giving back
        // the early-exit win: with IPv4 candidates already in
        // hand, peers6 is a bonus worth one grace; with none,
        // the IPv6 walk may be the only path to the peer, so
        // it gets up to one request timeout more — never past
        // the caller's hard deadline either way.
        let mut peers6: Vec<SocketAddrV6> = Vec::new();
        let mut completed = completed;
        let wait = if peers.is_empty() {
            Duration::from_millis(900)
        } else {
            LOOKUP_EARLY_EXIT_GRACE
        };
        let wait_until = (tokio::time::Instant::now() + wait).min(hard_deadline);
        let dual_wait = wait_until.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(dual_wait, &mut dual).await {
            Ok(Ok(Some(dual))) => {
                completed = completed || dual.completed;
                peers6 = cap_candidates6(crate::dht6::filter_candidates6(dual.peers6)); // dial-p0
                // Bridging IPv4 claims from the dual walk get
                // exactly the stream's filters before joining.
                for addr in dual.peers {
                    // dial-p0: bridging claims get the same
                    // caps/corroboration as stream claims;
                    // they used to bypass per-IP/subnet caps.
                    if is_foreign_private(addr, &local_ipv4) || !is_dialable_candidate(addr) {
                        continue;
                    }
                    if seen.contains(&addr) {
                        let count = counts.entry(addr).or_insert(1);
                        *count = count.saturating_add(1);
                        continue;
                    }
                    if peers.len() >= MAX_RENDEZVOUS_PEERS {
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
                    counts.insert(addr, 1);
                    *per_ip.entry(*addr.ip()).or_insert(0) += 1;
                    *per_subnet.entry([o[0], o[1], o[2]]).or_insert(0) += 1;
                    peers.push(addr);
                }
            }
            Ok(_) => {}
            Err(_) => dual.abort(),
        }
        RendezvousLookup {
            // Dial order spans subnets first (see
            // `diversify_candidates`): a Sybil cluster's
            // answers must not head the whole dial list.
            // dial-p0: corroborated candidates first, then
            // subnet diversification.
            peers: diversify_candidates(order_by_corroboration(peers, &counts)),
            peers6,
            completed,
        }
    }

    /// Look up several infohashes (previous/current/next epoch)
    /// concurrently under one shared `timeout`, merging candidates
    /// in the order the infohashes were given. `completed` is true
    /// only when every query completed.
    ///
    /// Early return: once any epoch yields candidates, only
    /// [`LOOKUP_EARLY_EXIT_GRACE`] remains for the other epochs.
    /// Waiting for the slowest epoch (an empty previous/next
    /// epoch routinely burns the caller's whole 4 s timeout)
    /// delayed every dial — message and call alike — long
    /// after the current epoch had already answered. Epochs
    /// still running at the grace deadline keep going in the
    /// background via their cache store, so the next resolve
    /// sees the full set; `completed` stays false, never a
    /// claim the answer is exhaustive.
    pub async fn lookup_peers_many(
        &self,
        infohashes: &[[u8; 20]],
        timeout: Duration,
    ) -> RendezvousLookup {
        // Dedupe (a repeated epoch is one query, not several)
        // and cap fan-out; excess infohashes are not queried.
        let mut seen = HashSet::new();
        let mut unique: Vec<[u8; 20]> = infohashes
            .iter()
            .copied()
            .filter(|infohash| seen.insert(*infohash))
            .collect();
        let truncated = unique.len() > MAX_LOOKUP_INFOHASHES;
        unique.truncate(MAX_LOOKUP_INFOHASHES);
        let total = unique.len();
        let mut pending: futures::stream::FuturesUnordered<_> = unique
            .into_iter()
            .enumerate()
            .map(|(index, infohash)| {
                let client = self.clone();
                Box::pin(async move { (index, client.lookup_peers(infohash, timeout).await) })
            })
            .collect();
        let mut slots: Vec<Option<RendezvousLookup>> = (0..total).map(|_| None).collect();
        let query_start = tokio::time::Instant::now();
        let hard_deadline = query_start + timeout.min(MAX_LOOKUP_TIMEOUT);
        let mut deadline = hard_deadline;
        // dial-p0: first positive (index, elapsed); a stale
        // epoch's positive cannot cut the primary epoch.
        let mut first_positive: Option<(usize, Duration)> = None;
        while !pending.is_empty() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, pending.next()).await {
                Ok(Some((index, lookup))) => {
                    let positive = !lookup.peers.is_empty() || !lookup.peers6.is_empty();
                    slots[index] = Some(lookup);
                    if positive && first_positive.is_none() {
                        first_positive = Some((index, query_start.elapsed()));
                    }
                    if let Some((first_index, first_elapsed)) = first_positive {
                        let offset = many_early_exit_offset(
                            first_index,
                            first_elapsed,
                            slots.first().is_some_and(Option::is_some),
                        );
                        deadline = hard_deadline.min(query_start + offset);
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
        // Epochs cut off by the grace deadline: detach them so
        // their answers still land in the lookup cache instead
        // of being dropped with this future.
        for future in pending {
            tokio::spawn(future);
        }
        // No infohashes means no query ran: that is "unknown",
        // never a completed empty answer. A truncated fan-out
        // or a grace-cut epoch likewise never reports complete.
        let completed = !truncated
            && total > 0
            && slots
                .iter()
                .all(|slot| slot.as_ref().is_some_and(|lookup| lookup.completed));
        let mut peers = Vec::new();
        let mut peers6 = Vec::new();
        // dial-p0: cross-epoch corroboration counts before
        // dedup erases them.
        let mut counts: HashMap<SocketAddrV4, u8> = HashMap::new();
        // dial-p0 epoch order: slot 0 is current epoch;
        // corroboration/diversify must not promote a
        // previous-epoch-only candidate above current.
        let mut first_slot: HashMap<SocketAddrV4, usize> = HashMap::new();
        for (slot, lookup) in slots.into_iter().enumerate() {
            let Some(lookup) = lookup else { continue };
            for peer in &lookup.peers {
                let count = counts.entry(*peer).or_insert(0);
                *count = count.saturating_add(1);
                first_slot.entry(*peer).or_insert(slot);
            }
            peers.extend(lookup.peers);
            peers6.extend(lookup.peers6);
        }
        let mut ordered = order_by_corroboration(filter_candidates(peers), &counts);
        ordered.sort_by_key(|peer| first_slot.get(peer).copied().unwrap_or(usize::MAX));
        let peers = ordered;
        // dial-p0: each slot already demoted per-infohash.
        RendezvousLookup {
            peers: diversify_candidates(peers),
            peers6: cap_candidates6(crate::dht6::filter_candidates6(peers6)),
            completed,
        }
    }

    /// Publish a BEP 44 mutable record signed by
    /// `signing_key_bytes` (the 32-byte Ed25519 secret seed — for
    /// aether, the endpoint secret key, so the record is bound to
    /// the endpoint id contacts already know) under `salt`.
    /// Rotating `salt` per epoch rotates the record's DHT target.
    ///
    /// `seq` must be strictly greater than the seq of any previous
    /// version under the same key + salt, or storing nodes keep the
    /// old version; callers use Unix millis (or previous seq + 1
    /// after a read, staying within the clock-skew bound).
    /// Negative / far-future seqs are refused: on a publicly
    /// derivable slot key anyone can sign, and a far-future seq
    /// would squat the slot forever, so lookups ignore such
    /// items and this refuses to create one. The receipt's
    /// `stored_at` count is the honest success signal: zero
    /// stored nowhere.
    ///
    /// # Errors
    ///
    /// Returns an error if `value` exceeds
    /// [`MAX_RECORD_VALUE_BYTES`], `salt` exceeds
    /// [`MAX_RECORD_SALT_BYTES`], or the publish query fails.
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

    /// [`Self::publish_record`] with BEP 44 compare-and-swap:
    /// `cas` is the seq the caller last read for this slot.
    /// Storing nodes reject the put (error 301) if their
    /// current seq differs, so a probe-then-publish caller
    /// cannot silently clobber a version that landed between
    /// its probe and its put (lost-update race). `cas` must
    /// be a plausible seq strictly below `seq`.
    ///
    /// # Errors
    ///
    /// As [`Self::publish_record`], plus a distinct
    /// CAS-conflict transport error the caller should answer
    /// by re-probing, never by blindly re-putting.
    pub async fn publish_record_cas(
        &self,
        signing_key_bytes: &[u8; 32],
        salt: Option<&[u8]>,
        value: &[u8],
        seq: i64,
        cas: Option<i64>,
    ) -> crate::Result<RecordReceipt> {
        if value.len() > MAX_RECORD_VALUE_BYTES {
            return Err(crate::P2pError::Frame(format!(
                "DHT record value is {} bytes, max {MAX_RECORD_VALUE_BYTES} (BEP 44)",
                value.len()
            )));
        }
        if salt.is_some_and(|salt| salt.len() > MAX_RECORD_SALT_BYTES) {
            return Err(crate::P2pError::Frame(format!(
                "DHT record salt exceeds {MAX_RECORD_SALT_BYTES} bytes"
            )));
        }
        if value.is_empty() {
            return Err(crate::P2pError::Frame(
                "DHT record value is empty; storing nodes drop it".into(),
            ));
        }
        // `seq` is Unix millis by contract. Refuse a negative
        // or far-future seq locally instead of squatting our
        // own slot with a version no later publish can beat
        // (or one every lookup now ignores as future-dated).
        if !seq_is_plausible(seq, now_millis_i64()) {
            return Err(crate::P2pError::Frame(format!(
                "DHT record seq {seq} is not a plausible Unix-millis timestamp"
            )));
        }
        if let Some(cas) = cas
            && (cas >= seq || !seq_is_plausible(cas, now_millis_i64()))
        {
            return Err(crate::P2pError::Frame(format!(
                "DHT record cas {cas} must be a plausible seq below {seq}"
            )));
        }
        let item = MutableItem::new(SigningKey::from_bytes(signing_key_bytes), value, seq, salt);
        // Self-verify strictly before sending: if the signable
        // encoding ever drifts from BEP 44, fail here instead
        // of publishing a record every strict reader drops.
        if !crate::strict_verify::verify_bep44_record_strict(
            item.key(),
            salt,
            item.key(),
            item.salt(),
            item.seq(),
            item.value(),
            item.signature(),
        ) {
            return Err(crate::P2pError::Transport(
                "DHT record self-verification failed; not publishing".into(),
            ));
        }
        // Write tokens are obtained by the client from the
        // get that precedes the put, but a cached closest-node
        // set can carry tokens the storing nodes no longer
        // honour (BEP 44 error 203). One identical re-put is
        // idempotent and forces a fresh token round; a CAS
        // conflict is never retried blindly.
        let mut attempt = 0;
        let outcome = loop {
            attempt += 1;
            match tokio::time::timeout(MAX_PUT_TIMEOUT, self.dht.put_mutable(item.clone(), cas))
                .await
            {
                Err(_) => {
                    return Err(crate::P2pError::Transport(
                        "DHT record publish timed out".into(),
                    ));
                }
                Ok(Ok(outcome)) => break outcome,
                Ok(Err(e)) => {
                    let text = e.to_string();
                    let concurrency =
                        matches!(e, mainline::errors::PutMutableError::Concurrency(_));
                    if concurrency {
                        return Err(crate::P2pError::Transport(format!(
                            "DHT record CAS conflict (re-probe before retry): {text}"
                        )));
                    }
                    if attempt >= 2 {
                        return Err(crate::P2pError::Transport(format!(
                            "DHT record publish failed: {text}"
                        )));
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        };
        Ok(RecordReceipt {
            target: *outcome.target.as_bytes(),
            stored_at: outcome.stored_at,
        })
    }

    /// Publish a BEP 44 immutable item: content-addressed by
    /// [`immutable_target`], no key, seq, or signature. The
    /// The client reports no stored-at count for immutable
    /// puts, so the receipt's `stored_at` is 0 (unknown) and
    /// a successful return means only that the put query
    /// completed without a query error; callers that need
    /// proof read the target back.
    ///
    /// # Errors
    ///
    /// Empty / oversized value, or the put query fails.
    pub async fn publish_immutable(&self, value: &[u8]) -> crate::Result<RecordReceipt> {
        if value.is_empty() || value.len() > MAX_RECORD_VALUE_BYTES {
            return Err(crate::P2pError::Frame(format!(
                "DHT immutable value is {} bytes, must be 1..={MAX_RECORD_VALUE_BYTES} (BEP 44)",
                value.len()
            )));
        }
        let expected = immutable_target(value);
        let mut attempt = 0;
        loop {
            attempt += 1;
            match tokio::time::timeout(MAX_PUT_TIMEOUT, self.dht.put_immutable(value)).await {
                Err(_) => {
                    return Err(crate::P2pError::Transport(
                        "DHT immutable publish timed out".into(),
                    ));
                }
                Ok(Ok(target)) => {
                    if *target.as_bytes() != expected {
                        return Err(crate::P2pError::Transport(
                            "DHT immutable target mismatch; not trusting receipt".into(),
                        ));
                    }
                    return Ok(RecordReceipt {
                        target: expected,
                        stored_at: 0,
                    });
                }
                Ok(Err(e)) => {
                    if attempt >= 2 {
                        return Err(crate::P2pError::Transport(format!(
                            "DHT immutable publish failed: {e}"
                        )));
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    }

    /// Read a BEP 44 immutable item by target, waiting at
    /// most `timeout`. A returned value is re-hashed here:
    /// only bytes whose bencoded SHA-1 is exactly `target`
    /// are `Found`, whatever any node claimed.
    pub async fn lookup_immutable(&self, target: [u8; 20], timeout: Duration) -> ImmutableLookup {
        let timeout = timeout.min(MAX_LOOKUP_TIMEOUT);
        match tokio::time::timeout(timeout, self.dht.get_immutable(Id::from(target))).await {
            Ok(Some(value))
                if !value.is_empty()
                    && value.len() <= MAX_RECORD_VALUE_BYTES
                    && immutable_target(&value) == target =>
            {
                ImmutableLookup::Found(value.into_vec())
            }
            Ok(_) | Err(_) => ImmutableLookup::Unresolved,
        }
    }

    /// Read the most recent verified BEP 44 record for
    /// `public_key` + `salt`, waiting at most `timeout`. Only
    /// signature-verified items are ever returned (the client
    /// drops forgeries); among versions, the highest plausible
    /// `seq` wins (see `select_record`).
    ///
    /// The `mainline` client verifies with plain Ed25519
    /// `verify`, so every item is re-verified with
    /// `verify_strict` (and its key/salt checked against the
    /// request) before it can be selected — see
    /// `crate::strict_verify`. Items that fail strict
    /// verification, exceed the BEP 44 size cap, are empty, or
    /// carry a negative / far-future `seq` are ignored, never
    /// trusted and never allowed to hide a genuine record
    /// behind them.
    ///
    /// `NotFound` means the DHT actually answered and no
    /// usable record exists; a query nobody answered (empty
    /// routing table, only invalid responses) is `TimedOut`
    /// ("unknown"), never conflated with absence. If the
    /// deadline passes after a verified record already
    /// arrived, that record is returned rather than discarded.
    pub async fn lookup_record(
        &self,
        public_key: &[u8; 32],
        salt: Option<&[u8]>,
        timeout: Duration,
    ) -> RecordLookup {
        if salt.is_some_and(|salt| salt.len() > MAX_RECORD_SALT_BYTES) {
            // No storing node accepts such a salt, so no record
            // can exist under it.
            return RecordLookup::NotFound;
        }
        let timeout = timeout.min(MAX_LOOKUP_TIMEOUT);
        let mut deadline = tokio::time::Instant::now() + timeout;
        let detailed = self.dht.get_mutable_detailed(public_key, salt, None);
        let mut items_stream = detailed.items;
        let mut items: Vec<MutableItem> = Vec::new();
        let mut examined = 0usize;
        let mut stream_ended = false;
        // Early exit (see `LOOKUP_EARLY_EXIT_GRACE`): once a
        // strictly-verified selectable record is in hand, only
        // the grace remains for a newer-seq copy to arrive —
        // the stream otherwise ends at the iterative query's
        // dead-node timeout, taxing every mailbox/username
        // poll the full tail after the answer already landed.
        let mut grace_armed = false;
        loop {
            if examined >= MAX_RECORD_ITEMS_EXAMINED {
                break;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, items_stream.next()).await {
                Ok(Some(item)) => {
                    examined += 1;
                    // Keep only items that could be selected;
                    // selection re-checks everything, this just
                    // bounds memory against oversized values.
                    if !item.value().is_empty()
                        && item.value().len() <= MAX_RECORD_VALUE_BYTES
                        && seq_is_plausible(item.seq(), now_millis_i64())
                    {
                        // Arm the early-exit grace only on an
                        // item that would actually be selected
                        // (strict signature + key/salt match):
                        // a forged/poison item must not cut the
                        // lookup short before the genuine
                        // record arrives.
                        if !grace_armed
                            && select_record(
                                std::slice::from_ref(&item),
                                public_key,
                                salt,
                                now_millis_i64(),
                            )
                            .is_some()
                        {
                            grace_armed = true;
                            deadline =
                                deadline.min(tokio::time::Instant::now() + LOOKUP_EARLY_EXIT_GRACE);
                        }
                        items.push(item);
                    }
                }
                Ok(None) => {
                    stream_ended = true;
                    break;
                }
                Err(_) => break,
            }
        }
        if let Some(record) = select_record(&items, public_key, salt, now_millis_i64()) {
            return RecordLookup::Found(record);
        }
        if !stream_ended {
            return RecordLookup::TimedOut;
        }
        // No usable item: `NotFound` only when at least one
        // node gave a valid answer (value / no-value). Zero
        // valid responses means nobody really answered.
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, detailed.outcome.recv()).await {
            Ok(outcome) if outcome.valid_responses() > 0 => RecordLookup::NotFound,
            Ok(_) | Err(_) => RecordLookup::TimedOut,
        }
    }
}

/// Pick the record to trust from the items a lookup collected:
/// strict-verified, size-bounded, plausible-`seq` items only;
/// highest `seq` wins, ties broken by how many nodes returned
/// that exact value (a same-seq poison value stored on one
/// Sybil node must not outvote the owner's value stored on
/// the honest neighbourhood), then by value bytes so the
/// choice is deterministic. Future-dated items are ignored
/// entirely — on a publicly derivable slot key, a far-future
/// `seq` is the permanent-squat poison (see
/// `MAX_SEQ_CLOCK_SKEW_MILLIS`).
fn select_record(
    items: &[MutableItem],
    expected_key: &[u8; 32],
    expected_salt: Option<&[u8]>,
    now_millis: i64,
) -> Option<DhtRecord> {
    let mut distinct: Vec<(i64, &[u8], usize)> = Vec::new();
    for item in items {
        if item.value().is_empty()
            || item.value().len() > MAX_RECORD_VALUE_BYTES
            || !seq_is_plausible(item.seq(), now_millis)
            || !crate::strict_verify::verify_bep44_record_strict(
                expected_key,
                expected_salt,
                item.key(),
                item.salt(),
                item.seq(),
                item.value(),
                item.signature(),
            )
        {
            continue;
        }
        match distinct
            .iter_mut()
            .find(|(seq, value, _)| *seq == item.seq() && *value == item.value())
        {
            Some((_, _, count)) => *count += 1,
            None => distinct.push((item.seq(), item.value(), 1)),
        }
    }
    distinct
        .into_iter()
        .max_by(|a, b| (a.0, a.2, a.1).cmp(&(b.0, b.2, b.1)))
        .map(|(seq, value, _)| DhtRecord {
            value: value.to_vec(),
            seq,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddrV4 {
        text.parse().unwrap()
    }

    #[test]
    fn bucket_refresh_targets_hit_exact_distance() {
        let own = [0xA5_u8; 20];
        let own_id = Id::from(own);
        for distance in 1..=160_u8 {
            for seed in [0_u64, 1, 42, u64::MAX] {
                let target = bucket_refresh_target(&own, distance, seed);
                assert_eq!(
                    own_id.distance(&Id::from(target)),
                    distance,
                    "distance {distance} seed {seed}"
                );
            }
        }
        // Successive seeds explore different neighbourhoods
        // inside one bucket, not the same target forever.
        assert_ne!(
            bucket_refresh_target(&own, 160, 1),
            bucket_refresh_target(&own, 160, 2)
        );
        // The sweep covers the populated range without gaps
        // or repeats, farthest bucket first.
        let mut swept = BUCKET_REFRESH_DISTANCES.to_vec();
        swept.sort_unstable();
        swept.dedup();
        assert_eq!(swept.len(), BUCKET_REFRESH_DISTANCES.len());
        assert_eq!(swept.first(), Some(&128));
        assert_eq!(swept.last(), Some(&160));
    }

    #[test]
    fn lookup_cache_serves_fresh_and_revalidates_stale() {
        let positive = RendezvousLookup {
            peers: vec![addr("103.234.202.15:42420")],
            peers6: Vec::new(),
            completed: true,
        };
        // Partial (early-exit) positive: short TTL, so a
        // poisoned first candidate cannot hide the genuine
        // announcer for the full positive TTL.
        let partial = RendezvousLookup {
            completed: false,
            ..positive.clone()
        };
        assert_eq!(
            lookup_cache_decision(Duration::from_secs(1), &partial),
            (true, false)
        );
        assert_eq!(
            lookup_cache_decision(Duration::from_secs(3), &partial),
            (true, true)
        );
        assert!(!lookup_cache_decision(LOOKUP_CACHE_PARTIAL_TTL, &partial).0);
        // Fresh positive: served, no revalidation yet.
        assert_eq!(
            lookup_cache_decision(Duration::from_secs(1), &positive),
            (true, false)
        );
        // Second half of the TTL: served instantly *and*
        // revalidated in the background.
        assert_eq!(
            lookup_cache_decision(Duration::from_secs(10), &positive),
            (true, true)
        );
        // Past the TTL: not served.
        assert!(!lookup_cache_decision(LOOKUP_CACHE_POSITIVE_TTL, &positive).0);
        // Completed empty: short negative cache.
        let negative = RendezvousLookup {
            peers: Vec::new(),
            peers6: Vec::new(),
            completed: true,
        };
        assert_eq!(
            lookup_cache_decision(Duration::from_millis(500), &negative),
            (true, false)
        );
        // Half-life: served + background revalidation, so a
        // just-online peer appears without a caller waiting.
        assert_eq!(
            lookup_cache_decision(Duration::from_secs(1), &negative),
            (true, true)
        );
        assert!(!lookup_cache_decision(LOOKUP_CACHE_NEGATIVE_TTL, &negative).0);
        // Incomplete empty is unknown: never cached, however
        // fresh, or a just-online peer stays invisible.
        let unknown = RendezvousLookup::default();
        assert_eq!(
            lookup_cache_decision(Duration::ZERO, &unknown),
            (false, false)
        );
    }

    #[test]
    fn filter_candidates_drops_undialable_and_dedupes() {
        let filtered = filter_candidates([
            addr("192.168.1.5:42420"),
            addr("192.168.1.5:42420"),     // duplicate
            addr("0.0.0.0:42420"),         // unspecified
            addr("255.255.255.255:42420"), // broadcast
            addr("224.0.0.251:5353"),      // multicast
            addr("127.0.0.1:42420"),       // loopback (poison aims at own device)
            addr("169.254.10.5:42420"),    // link-local
            addr("103.234.202.15:0"),      // port 0
            addr("203.0.113.7:42420"),     // TEST-NET documentation
            addr("198.18.0.7:42420"),      // benchmarking
            addr("240.0.0.7:42420"),       // reserved
            addr("0.1.2.3:42420"),         // "this network"
            addr("103.234.202.15:42420"),
        ]);
        assert_eq!(
            filtered,
            vec![addr("192.168.1.5:42420"), addr("103.234.202.15:42420")]
        );
    }

    #[test]
    fn sanitize_cached_bootstrap_keeps_only_public_literals() {
        let cached: Vec<String> = [
            "93.184.216.34:6881",         // public routing node: kept
            "93.184.216.34:6881",         // duplicate
            "router.bittorrent.com:6881", // hostname: refused
            "192.168.1.5:6881",           // private
            "100.64.0.5:6881",            // CGNAT
            "127.0.0.1:6881",             // loopback
            "169.254.1.5:6881",           // link-local
            "203.0.113.7:6881",           // TEST-NET
            "93.184.216.35:0",            // port 0
            "garbage",
            "[2001:db8::1]:6881", // IPv6: client is IPv4-only
            "8.8.8.8:25401",
        ]
        .iter()
        .map(std::string::ToString::to_string)
        .collect();
        assert_eq!(
            sanitize_cached_bootstrap(&cached),
            vec![
                "93.184.216.34:6881".to_string(),
                "8.8.8.8:25401".to_string()
            ]
        );
        // Eclipse guard: one subnet cannot fill the cache,
        // however many ports it claims.
        let flood: Vec<String> = (0..5000u16)
            .map(|i| format!("93.184.216.34:{}", 10_000 + i))
            .collect();
        assert_eq!(
            sanitize_cached_bootstrap(&flood).len(),
            MAX_CACHED_BOOTSTRAP_PER_SUBNET
        );
        // A diverse flood still hits the overall cap.
        let diverse: Vec<String> = (0..5000u32)
            .map(|i| {
                format!(
                    "{}.{}.{}.{}:6881",
                    11 + (i >> 16) % 200,
                    (i >> 8) % 256,
                    i % 256,
                    1 + i % 250
                )
            })
            .collect();
        assert_eq!(
            sanitize_cached_bootstrap(&diverse).len(),
            MAX_CACHED_BOOTSTRAP_NODES
        );
    }

    #[test]
    fn diversify_bootstrap_sample_spans_the_whole_table() {
        // mainline walks buckets closest-first; the persisted
        // cache must not be only the closest neighbourhood.
        let table: Vec<String> = (0..1280u32)
            .map(|i| format!("11.{}.{}.1:6881", (i >> 8) % 256, i % 256))
            .collect();
        let sample = diversify_bootstrap_sample(table.clone());
        assert_eq!(sample.len(), BOOTSTRAP_SAMPLE_POOL);
        assert_eq!(sample.first(), table.first());
        // The tail of the table (farthest buckets) is sampled,
        // not just the head.
        let last_index = table.iter().position(|node| node == sample.last().unwrap());
        assert!(
            last_index.is_some_and(|index| index > table.len() * 9 / 10),
            "sample must reach the far buckets, last index {last_index:?}"
        );
        // Small tables pass through untouched.
        let small = table[..10].to_vec();
        assert_eq!(diversify_bootstrap_sample(small.clone()), small);
    }

    #[test]
    fn diversify_candidates_interleaves_subnets() {
        // A Sybil cluster's batch arrives first; the genuine
        // announcer on another subnet must not sit behind
        // every poisoned address in dial order.
        let mut peers: Vec<SocketAddrV4> = (0..50u16)
            .map(|i| SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 10_000 + i))
            .collect();
        peers.push(addr("103.234.202.15:42420"));
        peers.push(addr("45.33.32.156:42420"));
        let diversified = diversify_candidates(peers);
        assert_eq!(diversified.len(), 52);
        assert_eq!(diversified[1], addr("103.234.202.15:42420"));
        assert_eq!(diversified[2], addr("45.33.32.156:42420"));
        // In-subnet arrival order is preserved.
        assert_eq!(diversified[0].port(), 10_000);
        assert_eq!(diversified[3].port(), 10_001);
        assert_eq!(diversify_candidates(Vec::new()), Vec::<SocketAddrV4>::new());
    }

    #[test]
    fn foreign_private_candidates_are_recognised() {
        let local = [Ipv4Addr::new(192, 168, 1, 20)];
        // Same /24: a legitimate same-WiFi announcer.
        assert!(!is_foreign_private(addr("192.168.1.5:42420"), &local));
        // Other private subnets, or no local LAN at all: poison.
        assert!(is_foreign_private(addr("192.168.9.5:42420"), &local));
        assert!(is_foreign_private(addr("10.0.0.5:42420"), &local));
        assert!(is_foreign_private(addr("192.168.1.5:42420"), &[]));
        // Public addresses are never foreign-private.
        assert!(!is_foreign_private(addr("103.234.202.15:42420"), &[]));
        // CGNAT shared space is foreign unless we share the /10.
        assert!(is_foreign_private(addr("100.64.0.5:42420"), &local));
        assert!(is_foreign_private(addr("100.64.0.5:42420"), &[]));
        assert!(!is_foreign_private(
            addr("100.100.0.5:42420"),
            &[Ipv4Addr::new(100, 64, 0, 20)]
        ));
    }

    #[test]
    fn filter_candidates_caps_poisoned_answers() {
        let poisoned: Vec<SocketAddrV4> = (0..5000u16)
            .map(|i| SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 10_000 + i))
            .collect();
        let filtered = filter_candidates(poisoned);
        // dial-p0: one host contributes at most the per-IP
        // cap, never the whole candidate list.
        assert_eq!(filtered.len(), MAX_CANDIDATES_PER_IP);
        // First answers win, order preserved.
        assert_eq!(filtered[0].port(), 10_000);
    }

    /// Same loopback-UDP probe as `dht.rs`: this sandbox blocks
    /// unconnected `send_to` with EPERM, so live DHT tests skip
    /// with a stated reason here and run strictly where UDP works.
    fn loopback_udp_works() -> bool {
        use std::net::UdpSocket;
        let Ok(rx) = UdpSocket::bind("127.0.0.1:0") else {
            return false;
        };
        let Ok(port) = rx.local_addr().map(|a| a.port()) else {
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

    fn testnet_bootstrap_loopback(testnet: &mainline::Testnet) -> Vec<String> {
        testnet
            .bootstrap
            .iter()
            .map(|addr| addr.replacen("0.0.0.0", "127.0.0.1", 1))
            .collect()
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one cohesive testnet round-trip scenario"
    )]
    async fn announce_lookup_and_record_round_trip_via_testnet() {
        if !loopback_udp_works() {
            eprintln!("skipping rendezvous testnet test: unconnected UDP sendto blocked here");
            return;
        }
        let testnet = match mainline::Testnet::new(5) {
            Ok(testnet) => testnet,
            Err(e) => {
                eprintln!("skipping rendezvous testnet test: testnet failed: {e}");
                return;
            }
        };
        let bootstrap = testnet_bootstrap_loopback(&testnet);
        let announcer =
            RendezvousDht::with_bootstrap_and_bind(&bootstrap, Ipv4Addr::LOCALHOST).unwrap();
        let looker =
            RendezvousDht::with_bootstrap_and_bind(&bootstrap, Ipv4Addr::LOCALHOST).unwrap();

        // Rotating infohash announce -> get_peers. The testnet
        // announcer's stored address is 127.0.0.1, which
        // candidate filtering now drops by design (poisoned
        // loopback must never be dialled), so this asserts the
        // lookup completes and returns no loopback candidate
        // rather than a found peer; the record round-trip
        // below still proves the DHT path end to end.
        let infohash = [7u8; 20];
        announcer.announce(infohash, Some(42420)).await.unwrap();
        let found = looker.lookup_peers(infohash, Duration::from_secs(3)).await;
        assert!(
            found.peers.iter().all(|peer| !peer.ip().is_loopback()),
            "loopback candidate leaked through filtering: {found:?}"
        );
        // A different epoch's infohash must not return the peer:
        // rotation actually separates epochs.
        let other = looker.lookup_peers([8u8; 20], Duration::from_secs(3)).await;
        assert!(
            !other.peers.iter().any(|peer| peer.port() == 42420),
            "peer leaked across infohashes: {other:?}"
        );

        // BEP 44 record under a rotating salt: publish, read back
        // verified; wrong salt and wrong key find nothing.
        let secret = [42u8; 32];
        let public = SigningKey::from_bytes(&secret).verifying_key().to_bytes();
        let salt = [9u8; 20];
        let receipt = announcer
            .publish_record(&secret, Some(&salt), b"prekey-advert-v1", 1000)
            .await
            .unwrap();
        assert!(receipt.stored_at >= 1, "record stored nowhere: {receipt:?}");
        let mut lookup = RecordLookup::TimedOut;
        for _ in 0..20 {
            lookup = looker
                .lookup_record(&public, Some(&salt), Duration::from_secs(2))
                .await;
            if matches!(lookup, RecordLookup::Found(_)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(
            lookup,
            RecordLookup::Found(DhtRecord {
                value: b"prekey-advert-v1".to_vec(),
                seq: 1000,
            })
        );
        // Newer seq wins.
        announcer
            .publish_record(&secret, Some(&salt), b"prekey-advert-v2", 1001)
            .await
            .unwrap();
        let mut lookup = RecordLookup::TimedOut;
        for _ in 0..20 {
            lookup = looker
                .lookup_record(&public, Some(&salt), Duration::from_secs(2))
                .await;
            if matches!(&lookup, RecordLookup::Found(record) if record.seq == 1001) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(
            lookup,
            RecordLookup::Found(DhtRecord {
                value: b"prekey-advert-v2".to_vec(),
                seq: 1001,
            })
        );
        // Next epoch's salt is a different target: nothing there.
        let wrong_salt = looker
            .lookup_record(&public, Some(&[10u8; 20]), Duration::from_secs(3))
            .await;
        assert_eq!(wrong_salt, RecordLookup::NotFound);

        // CAS put: correct cas (last read seq) stores; stale
        // cas is a conflict error, never a silent overwrite.
        announcer
            .publish_record_cas(&secret, Some(&salt), b"prekey-advert-v3", 1002, Some(1001))
            .await
            .unwrap();
        assert!(
            announcer
                .publish_record_cas(&secret, Some(&salt), b"prekey-advert-v4", 1003, Some(1001))
                .await
                .is_err(),
            "stale cas must conflict"
        );

        // Immutable put/get round-trip, content-addressed.
        let receipt = announcer
            .publish_immutable(b"immutable-chunk")
            .await
            .unwrap();
        assert_eq!(receipt.target, immutable_target(b"immutable-chunk"));
        let mut found = ImmutableLookup::Unresolved;
        for _ in 0..20 {
            found = looker
                .lookup_immutable(receipt.target, Duration::from_secs(2))
                .await;
            if matches!(found, ImmutableLookup::Found(_)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(found, ImmutableLookup::Found(b"immutable-chunk".to_vec()));
        // Unknown target never fabricates a value.
        assert_eq!(
            looker
                .lookup_immutable(immutable_target(b"never-published"), Duration::from_secs(2))
                .await,
            ImmutableLookup::Unresolved
        );
    }

    #[tokio::test]
    async fn oversized_record_and_zero_port_are_refused_locally() {
        // No network needed: validation happens before any query.
        // Bootstrap is empty so construction touches no network.
        let dht = RendezvousDht::with_bootstrap_and_bind(&[], Ipv4Addr::LOCALHOST).unwrap();
        let too_big = vec![0u8; MAX_RECORD_VALUE_BYTES + 1];
        assert!(
            dht.publish_record(&[1u8; 32], None, &too_big, 1)
                .await
                .is_err()
        );
        assert!(
            dht.publish_record(&[1u8; 32], Some(&[0u8; MAX_RECORD_SALT_BYTES + 1]), b"x", 1)
                .await
                .is_err()
        );
        assert!(dht.announce([0u8; 20], Some(0)).await.is_err());
        // Empty value, negative seq, and far-future seq are
        // refused locally, never published as slot poison.
        assert!(dht.publish_record(&[1u8; 32], None, b"", 1).await.is_err());
        assert!(
            dht.publish_record(&[1u8; 32], None, b"x", -1)
                .await
                .is_err()
        );
        assert!(
            dht.publish_record(&[1u8; 32], None, b"x", i64::MAX)
                .await
                .is_err()
        );
    }

    #[test]
    fn select_record_ignores_future_seq_poison() {
        // Publicly derivable slot key: anyone can sign. A
        // far-future-seq garbage item must not hide (or
        // permanently squat over) the owner's genuine record.
        let secret = [42u8; 32];
        let signer = SigningKey::from_bytes(&secret);
        let public = signer.verifying_key().to_bytes();
        let now: i64 = 1_700_000_000_000;
        let genuine = MutableItem::new(signer.clone(), b"owner-claim", now - 1000, None);
        let poison = MutableItem::new(signer.clone(), b"garbage", i64::MAX, None);
        let future = MutableItem::new(signer.clone(), b"garbage2", now + 86_400_000, None);
        let negative = MutableItem::new(signer, b"garbage3", -5, None);
        let selected = select_record(&[poison, future, negative, genuine], &public, None, now);
        assert_eq!(
            selected,
            Some(DhtRecord {
                value: b"owner-claim".to_vec(),
                seq: now - 1000,
            })
        );
        // Within-skew newer record still wins.
        let signer = SigningKey::from_bytes(&secret);
        let newer = MutableItem::new(signer, b"newer-claim", now + 60_000, None);
        let genuine = MutableItem::new(
            SigningKey::from_bytes(&secret),
            b"owner-claim",
            now - 1000,
            None,
        );
        assert_eq!(
            select_record(&[genuine, newer], &public, None, now).map(|r| r.value),
            Some(b"newer-claim".to_vec())
        );
    }

    #[test]
    fn select_record_same_seq_majority_and_forgery() {
        let secret = [42u8; 32];
        let public = SigningKey::from_bytes(&secret).verifying_key().to_bytes();
        let now: i64 = 1_700_000_000_000;
        let owner = || MutableItem::new(SigningKey::from_bytes(&secret), b"owner", now, None);
        // Same seq, lexicographically larger poison value from
        // one node; owner's value from three nodes wins.
        let poison = MutableItem::new(SigningKey::from_bytes(&secret), b"zzzz-poison", now, None);
        let selected = select_record(&[poison, owner(), owner(), owner()], &public, None, now);
        assert_eq!(selected.map(|r| r.value), Some(b"owner".to_vec()));
        // Forged signature (unchecked construction) never selects.
        let forged = MutableItem::new_signed_unchecked(public, [0u8; 64], b"forged", now, None);
        assert_eq!(select_record(&[forged], &public, None, now), None);
        // Wrong salt never selects.
        let salted = MutableItem::new(
            SigningKey::from_bytes(&secret),
            b"salted",
            now,
            Some(b"epoch"),
        );
        assert_eq!(select_record(&[salted], &public, None, now), None);
    }

    #[test]
    fn immutable_target_matches_bep44_vector() {
        // Known vector from BEP 44 implementations: SHA-1 of
        // the bencoded string.
        let target = immutable_target(b"From the river to the sea, Palestine will be free");
        let mut hex = String::new();
        for byte in target {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
        }
        assert_eq!(hex, "4238af8aff56cf6e0007d9d2003bf23d33eea7c3");
        // Length prefix matters: same bytes, different framing
        // is a different item.
        assert_ne!(immutable_target(b"abc"), immutable_target(b"3:abc"));
        // SHA-1 padding edge: 55/56/64-byte inputs differ.
        assert_ne!(immutable_target(&[1u8; 55]), immutable_target(&[1u8; 56]));
        assert_ne!(immutable_target(&[1u8; 64]), immutable_target(&[1u8; 65]));
    }

    #[tokio::test]
    async fn immutable_and_cas_validation_refused_locally() {
        let dht = RendezvousDht::with_bootstrap_and_bind(&[], Ipv4Addr::LOCALHOST).unwrap();
        assert!(dht.publish_immutable(b"").await.is_err());
        assert!(
            dht.publish_immutable(&vec![0u8; MAX_RECORD_VALUE_BYTES + 1])
                .await
                .is_err()
        );
        // cas must be plausible and strictly below seq.
        assert!(
            dht.publish_record_cas(&[1u8; 32], None, b"x", 100, Some(100))
                .await
                .is_err()
        );
        assert!(
            dht.publish_record_cas(&[1u8; 32], None, b"x", 100, Some(-1))
                .await
                .is_err()
        );
        assert!(
            dht.publish_record_cas(&[1u8; 32], None, b"x", 100, Some(i64::MAX))
                .await
                .is_err()
        );
    }

    #[test]
    fn filter_candidates_examined_bound_terminates() {
        // Endless duplicates / undialable poison: the examined
        // bound terminates the pass instead of looping forever.
        let filtered = filter_candidates(std::iter::repeat(addr("127.0.0.1:42420")));
        assert_eq!(filtered.len(), 0);
        let filtered = filter_candidates(std::iter::repeat(addr("93.184.216.34:42420")));
        assert_eq!(filtered, vec![addr("93.184.216.34:42420")]);
    }

    // dial-p0 tests
    #[test]
    fn early_exit_stale_first_batch_keeps_floor() {
        // Stale batch at 50 ms, uncorroborated: query stays
        // open to the 900 ms floor, not 450 ms.
        assert_eq!(
            early_exit_offset(Duration::from_millis(50), false),
            Duration::from_millis(900)
        );
        // Corroborated: short grace from first candidate.
        assert_eq!(
            early_exit_offset(Duration::from_millis(50), true),
            Duration::from_millis(450)
        );
        // Late first candidate: grace already past floor.
        assert_eq!(
            early_exit_offset(Duration::from_millis(2000), false),
            Duration::from_millis(2400)
        );
        // Many: stale epoch (index 2) positive first cannot
        // cut the primary; primary positive can.
        assert_eq!(
            many_early_exit_offset(2, Duration::from_millis(50), false),
            Duration::from_millis(900)
        );
        assert_eq!(
            many_early_exit_offset(2, Duration::from_millis(50), true),
            Duration::from_millis(450)
        );
        assert_eq!(
            many_early_exit_offset(0, Duration::from_millis(50), false),
            Duration::from_millis(450)
        );
    }

    #[test]
    fn candidate_caps_per_ip_subnet_and_prefix() {
        // Poison flood first, genuine announcer after: the
        // genuine candidate still fits.
        let mut flood: Vec<SocketAddrV4> = (0..500u16)
            .map(|i| SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 10_000 + i))
            .collect();
        flood.push(addr("103.234.202.15:42420"));
        let filtered = filter_candidates(flood);
        assert!(filtered.contains(&addr("103.234.202.15:42420")));
        assert!(filtered.len() <= MAX_CANDIDATES_PER_IP + 1);
        // /24 cap across distinct hosts in one subnet.
        let subnet: Vec<SocketAddrV4> = (0..100u8)
            .map(|i| SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, i), 42420))
            .collect();
        assert_eq!(filter_candidates(subnet).len(), MAX_CANDIDATES_PER_SUBNET);
        // v6 per-/64 cap.
        let v6: Vec<SocketAddrV6> = (0..100u16)
            .map(|i| format!("[2606:4700:4700::{i:x}]:42420").parse().unwrap())
            .collect();
        assert_eq!(cap_candidates6(v6).len(), MAX_CANDIDATES6_PER_PREFIX);
    }

    #[test]
    fn corroboration_orders_genuine_first() {
        let peers = vec![addr("93.184.216.9:42420"), addr("103.234.202.15:42420")];
        let counts = HashMap::from([(addr("103.234.202.15:42420"), 3u8)]);
        assert_eq!(
            order_by_corroboration(peers, &counts)[0],
            addr("103.234.202.15:42420")
        );
    }

    #[tokio::test]
    async fn dial_failure_invalidates_and_demotes() {
        let dht = RendezvousDht::with_bootstrap_and_bind(&[], Ipv4Addr::LOCALHOST).unwrap();
        let infohash = [3u8; 20];
        let dead = addr("93.184.216.7:42420");
        let live = addr("103.234.202.15:42420");
        dht.store_lookup(
            infohash,
            &RendezvousLookup {
                peers: vec![dead, live],
                peers6: Vec::new(),
                completed: true,
            },
        );
        // Cached answer serves dead first before failure.
        let before = dht.lookup_peers(infohash, Duration::from_secs(1)).await;
        assert_eq!(before.peers[0], dead);
        dht.note_dial_failure(
            &[infohash],
            &[std::net::SocketAddr::V4(dead)],
            Duration::from_millis(50),
        );
        // Cache invalidated (requery spawned); negative
        // cache demotes the dead candidate in any answer.
        assert!(dht.cached_lookup(&infohash).is_none());
        let demoted = dht.demote_negative(
            &infohash,
            RendezvousLookup {
                peers: vec![dead, live],
                peers6: Vec::new(),
                completed: true,
            },
        );
        assert_eq!(demoted.peers, vec![live, dead]);
        // Announce validation: explicit port 0 / nothing
        // proven refused locally, no network touched.
        // Bound 0 alone is not a panic and not an assumed
        // canonical port.
        assert!(
            dht.announce_candidates(infohash, 0, None, None)
                .await
                .is_err()
        );
        assert!(
            dht.announce_candidates(infohash, 42420, Some(0), None)
                .await
                .is_err()
        );
        assert!(
            dht.announce_candidates(infohash, 42420, None, Some(0))
                .await
                .is_err()
        );
        assert!(dht.announce(infohash, None).await.is_err());
        assert!(dht.announce(infohash, Some(0)).await.is_err());
    }
}
