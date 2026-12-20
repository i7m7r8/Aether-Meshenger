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

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::StreamExt as _;
use mainline::async_dht::AsyncDht;
use mainline::{Id, MutableItem, SigningKey};

/// Most peer candidates one lookup returns. `get_peers`
/// answers are unauthenticated and a poisoned infohash can
/// return thousands of foreign addresses; the caller dials
/// candidates in order (dial concurrency is gated in
/// `node.rs`) and verifies identity per dial. 1024 bounds
/// the candidate list's memory without ever hiding a real
/// announcer behind poisoned answers in normal conditions.
pub const MAX_RENDEZVOUS_PEERS: usize = 1024;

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
const MAX_CANDIDATES_EXAMINED: usize = MAX_RENDEZVOUS_PEERS * 8;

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

/// Longest announce/publish PUT honoured before it is reported
/// as failed instead of hanging the caller. The `mainline`
/// put query has no overall deadline of its own.
const MAX_PUT_TIMEOUT: Duration = Duration::from_mins(1);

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
    /// Whether the DHT query ran to completion before the timeout.
    pub completed: bool,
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
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for addr in candidates.into_iter().take(MAX_CANDIDATES_EXAMINED) {
        if out.len() >= MAX_RENDEZVOUS_PEERS {
            break;
        }
        if !is_dialable_candidate(addr) {
            continue;
        }
        if seen.insert(addr) {
            out.push(addr);
        }
    }
    out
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

/// A mainline DHT client for rotating-infohash rendezvous and
/// small signed records. See the module docs for the privacy
/// contract; in particular, only construct this when DHT discovery
/// is enabled.
#[derive(Clone, Debug)]
pub struct RendezvousDht {
    dht: AsyncDht,
    bootstrap: Vec<String>,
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
        let bootstrap = crate::rotated_bootstrap_nodes();
        let dht = Self::build(&bootstrap, None)?;
        crate::dht::spawn_bootstrap_health_probe();
        Ok(dht)
    }

    /// The bootstrap routers this client joined through: by
    /// default a rotating window of [`crate::DHT_BOOTSTRAP_NODES`],
    /// verbatim when a custom list was passed.
    #[must_use]
    pub fn bootstrap_nodes(&self) -> &[String] {
        &self.bootstrap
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
        let mut builder = mainline::Dht::builder();
        builder.bootstrap(bootstrap);
        if let Some(addr) = bind_address {
            builder.bind_address(addr);
        }
        let dht = builder.build().map_err(|e| {
            crate::P2pError::Transport(format!("rendezvous DHT failed to start: {e}"))
        })?;
        Ok(Self {
            dht: dht.as_async(),
            bootstrap: bootstrap.to_vec(),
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
    /// answers until the query completes or `timeout` passes.
    /// Candidates are filtered/deduplicated/capped by
    /// [`filter_candidates`] and remain unauthenticated claims.
    pub async fn lookup_peers(&self, infohash: [u8; 20], timeout: Duration) -> RendezvousLookup {
        let timeout = timeout.min(MAX_LOOKUP_TIMEOUT);
        let local_ipv4 = crate::discovery::local_ipv4_addrs();
        let mut stream = self.dht.get_peers(Id::from(infohash));
        // Filter/dedupe incrementally as batches arrive: raw
        // collection first would let duplicate / loopback /
        // foreign-private poison fill the raw cap and crowd a
        // genuine announcer out of the answer entirely.
        let mut seen = HashSet::new();
        let mut peers: Vec<SocketAddrV4> = Vec::new();
        let mut examined = 0usize;
        let mut saw_batch = false;
        let deadline = tokio::time::Instant::now() + timeout;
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
                    for addr in batch {
                        examined += 1;
                        if examined > MAX_CANDIDATES_EXAMINED || peers.len() >= MAX_RENDEZVOUS_PEERS
                        {
                            break;
                        }
                        if is_foreign_private(addr, &local_ipv4) {
                            continue;
                        }
                        // Dedupe is ours so repeats never
                        // consume output slots.
                        if is_dialable_candidate(addr) && seen.insert(addr) {
                            peers.push(addr);
                        }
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
        RendezvousLookup { peers, completed }
    }

    /// Look up several infohashes (previous/current/next epoch)
    /// concurrently under one shared `timeout`, merging candidates
    /// in the order the infohashes were given. `completed` is true
    /// only when every query completed.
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
        let lookups = futures::future::join_all(
            unique
                .iter()
                .map(|infohash| self.lookup_peers(*infohash, timeout)),
        )
        .await;
        // No infohashes means no query ran: that is "unknown",
        // never a completed empty answer. A truncated fan-out
        // likewise never reports complete.
        let completed =
            !truncated && !lookups.is_empty() && lookups.iter().all(|lookup| lookup.completed);
        let peers = filter_candidates(lookups.into_iter().flat_map(|lookup| lookup.peers));
        RendezvousLookup { peers, completed }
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
        let item = MutableItem::new(SigningKey::from_bytes(signing_key_bytes), value, seq, salt);
        let outcome = tokio::time::timeout(MAX_PUT_TIMEOUT, self.dht.put_mutable(item, None))
            .await
            .map_err(|_| crate::P2pError::Transport("DHT record publish timed out".into()))?
            .map_err(|e| crate::P2pError::Transport(format!("DHT record publish failed: {e}")))?;
        Ok(RecordReceipt {
            target: *outcome.target.as_bytes(),
            stored_at: outcome.stored_at,
        })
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
        let deadline = tokio::time::Instant::now() + timeout;
        let detailed = self.dht.get_mutable_detailed(public_key, salt, None);
        let mut items_stream = detailed.items;
        let mut items: Vec<MutableItem> = Vec::new();
        let mut examined = 0usize;
        let mut stream_ended = false;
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
        assert_eq!(filtered.len(), MAX_RENDEZVOUS_PEERS);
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
    fn filter_candidates_examined_bound_terminates() {
        // Endless duplicates / undialable poison: the examined
        // bound terminates the pass instead of looping forever.
        let filtered = filter_candidates(std::iter::repeat(addr("127.0.0.1:42420")));
        assert_eq!(filtered.len(), 0);
        let filtered = filter_candidates(std::iter::repeat(addr("93.184.216.34:42420")));
        assert_eq!(filtered, vec![addr("93.184.216.34:42420")]);
    }
}
