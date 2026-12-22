//! Fragmentation / reassembly with `DoS` caps that cannot become a
//! drop killer.
//!
//! Kotlin lesson (frag-cap 2696): a cap set below a legitimate
//! message size silently killed every handshake (4592 B). Rules here:
//! - Payloads up to [`MAX_UNFRAGMENTED_BYTES`] are never fragmented:
//!   one whole frame, zero reassembly state (fast path). That covers
//!   handshakes (~4.6 `KiB`) and ordinary envelopes.
//! - Larger payloads split into [`FRAGMENT_CHUNK_BYTES`] chunks.
//!   The fragment count uses the full wire field
//!   ([`MAX_FRAGMENTS`] = `u16::MAX`, ~2 `GiB` per message), so no
//!   legitimate text or media envelope is ever cap-rejected;
//!   the only remaining bounds are memory-safety budgets.
//! - Reassembly memory is bounded per peer and globally
//!   (buffered bytes actually arrived, never claimed sizes),
//!   but the budgets are large and *adaptive*: when room is
//!   needed, the least-progressed incomplete reassemblies
//!   (a flood's one-chunk wonders) are evicted so a legitimate
//!   message that is actually arriving can always complete.
//!   Partials expire after [`REASSEMBLY_TTL`] *idle* (sliding:
//!   a large transfer on a slow link keeps its state as long
//!   as fragments keep arriving), repeats are deduplicated,
//!   and one bad stream never poisons other reassemblies.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use crate::{P2pError, Result};

/// Magic prefix of an encoded fragment frame.
pub const FRAGMENT_MAGIC: &[u8; 6] = b"YZFRv1";
/// Payloads at or below this size travel whole, unfragmented.
/// Deliberately >> the 2696-byte Kotlin killer and the ~4592-byte
/// hybrid handshake, and large enough that ordinary envelopes
/// (including long text and small media) never fragment at all.
pub const MAX_UNFRAGMENTED_BYTES: usize = 256 * 1024;
/// Bytes of payload per fragment. Kept at 32 `KiB` for wire
/// compatibility with receivers that validate chunk size.
pub const FRAGMENT_CHUNK_BYTES: usize = 32 * 1024;
/// Max fragments per message: the full `u16` wire field.
/// `65_535` * 32 `KiB` ≈ 2 `GiB` per message — a protocol ceiling,
/// not a usage limit.
pub const MAX_FRAGMENTS: u16 = u16::MAX;
/// Max reassembled message size (~2 `GiB`; see [`MAX_FRAGMENTS`]).
/// In practice a single in-flight message is bounded by the
/// buffered-bytes budgets below, and senders chunk large
/// media at the application layer well under either bound.
pub const MAX_MESSAGE_BYTES: usize = usize::from(MAX_FRAGMENTS) * FRAGMENT_CHUNK_BYTES;
/// Concurrent incomplete reassemblies per peer before the
/// least-progressed one is evicted to make room (never a
/// rejection of the newcomer).
pub const MAX_REASSEMBLIES_PER_PEER: usize = 64;
/// Concurrent incomplete reassemblies across all peers
/// before least-progress eviction (see above).
pub const MAX_REASSEMBLIES_GLOBAL: usize = 512;
/// Total buffered fragment bytes across all peers: the hard
/// memory-safety bound. Only bytes that actually arrived are
/// counted, and least-progressed partials are evicted to let
/// arriving messages complete before this ever rejects one.
pub const MAX_BUFFERED_BYTES: usize = 512 * 1024 * 1024;
/// Buffered fragment bytes for one peer: most of the global
/// budget, so one legitimate large transfer completes, while
/// a flooding peer still cannot claim the whole pool.
pub const MAX_BUFFERED_BYTES_PER_PEER: usize = 384 * 1024 * 1024;
/// Incomplete reassemblies idle (no fragment arrived) for
/// longer than this are dropped. Sliding, not from start: a
/// multi-hundred-`MiB` transfer over a slow link may take far
/// longer than this in total and must not expire mid-flight.
pub const REASSEMBLY_TTL: Duration = Duration::from_secs(600);
/// Header: magic(6) + id(8) + index(2) + total(2).
const HEADER_BYTES: usize = 18;

/// One fragment of a larger payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fragment {
    /// Sender-chosen message id (unique per sender+message).
    pub id: u64,
    /// Zero-based fragment index.
    pub index: u16,
    /// Total fragment count (>= 2; whole payloads are not fragments).
    pub total: u16,
    /// Chunk bytes (full [`FRAGMENT_CHUNK_BYTES`] except the last).
    pub data: Vec<u8>,
}

impl Fragment {
    /// Encode as `magic || id_be || index_be || total_be || data`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_BYTES + self.data.len());
        out.extend_from_slice(FRAGMENT_MAGIC);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&self.total.to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Whether `bytes` carry the fragment magic.
    #[must_use]
    pub fn is_fragment(bytes: &[u8]) -> bool {
        bytes.len() >= FRAGMENT_MAGIC.len() && &bytes[..FRAGMENT_MAGIC.len()] == FRAGMENT_MAGIC
    }

    /// Parse and validate one encoded fragment. Validation happens
    /// before any allocation proportional to claimed sizes.
    ///
    /// # Errors
    /// Malformed header, out-of-range index/total, or chunk size
    /// that cannot belong to a legitimate split.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if !Self::is_fragment(bytes) || bytes.len() < HEADER_BYTES {
            return Err(P2pError::Frame("not a fragment frame".into()));
        }
        let bad = || P2pError::Frame("bad fragment header".into());
        let id = u64::from_be_bytes(bytes[6..14].try_into().map_err(|_| bad())?);
        let index = u16::from_be_bytes(bytes[14..16].try_into().map_err(|_| bad())?);
        let total = u16::from_be_bytes(bytes[16..18].try_into().map_err(|_| bad())?);
        let data = bytes[HEADER_BYTES..].to_vec();
        let fragment = Self {
            id,
            index,
            total,
            data,
        };
        fragment.validate()?;
        Ok(fragment)
    }

    fn validate(&self) -> Result<()> {
        if self.total < 2 {
            return Err(P2pError::Frame(format!(
                "fragment total {} out of range 2..={MAX_FRAGMENTS}",
                self.total
            )));
        }
        if self.index >= self.total {
            return Err(P2pError::Frame(format!(
                "fragment index {} >= total {}",
                self.index, self.total
            )));
        }
        if self.data.is_empty() || self.data.len() > FRAGMENT_CHUNK_BYTES {
            return Err(P2pError::Frame(format!(
                "fragment chunk {} bytes out of range 1..={FRAGMENT_CHUNK_BYTES}",
                self.data.len()
            )));
        }
        // Non-final chunks are always full in a legitimate split;
        // enforcing it bounds total size by total*chunk exactly.
        if self.index + 1 < self.total && self.data.len() != FRAGMENT_CHUNK_BYTES {
            return Err(P2pError::Frame("non-final fragment not full".into()));
        }
        Ok(())
    }
}

/// Split `payload` for sending. Returns `None` on the fast path
/// (payload fits whole — send it as one ordinary frame, no
/// reassembly state anywhere), otherwise the fragment list.
///
/// # Errors
/// Payload larger than [`MAX_MESSAGE_BYTES`].
pub fn split(payload: &[u8], id: u64) -> Result<Option<Vec<Fragment>>> {
    if payload.len() <= MAX_UNFRAGMENTED_BYTES {
        return Ok(None);
    }
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err(P2pError::Frame(format!(
            "payload {} bytes exceeds max fragmented message {MAX_MESSAGE_BYTES}",
            payload.len()
        )));
    }
    let total = u16::try_from(payload.len().div_ceil(FRAGMENT_CHUNK_BYTES))
        .map_err(|_| P2pError::Frame("too many fragments".into()))?;
    // `total` was checked against MAX_FRAGMENTS above, so
    // every index fits u16; collect through Result anyway so
    // that stays a proof, not a silent wrong index.
    let fragments = payload
        .chunks(FRAGMENT_CHUNK_BYTES)
        .enumerate()
        .map(|(i, chunk)| {
            Ok(Fragment {
                id,
                index: u16::try_from(i)
                    .map_err(|_| P2pError::Frame("too many fragments".into()))?,
                total,
                data: chunk.to_vec(),
            })
        })
        .collect::<Result<Vec<Fragment>>>()?;
    Ok(Some(fragments))
}

struct Partial {
    total: u16,
    chunks: HashMap<u16, Vec<u8>>,
    buffered: usize,
    /// Last fragment arrival (sliding expiry + eviction age).
    last_seen: Instant,
}

impl Partial {
    /// Completion progress in permille (chunks held / total).
    fn progress_permille(&self) -> usize {
        self.chunks.len() * 1000 / usize::from(self.total.max(1))
    }
}

/// Bounded reassembly pool, keyed by (peer, message id).
/// `K` is the peer key (endpoint id in production).
pub struct ReassemblyPool<K: Eq + std::hash::Hash + Clone> {
    partials: HashMap<(K, u64), Partial>,
    buffered_bytes: usize,
    /// Buffered bytes / partial count per peer, maintained
    /// incrementally: recomputing them by scanning every
    /// partial on every fragment made a 2 `GiB` message pay
    /// O(partials) per 32 `KiB` chunk.
    peer_buffered: HashMap<K, usize>,
    peer_partials: HashMap<K, usize>,
    /// Recently completed (peer, id): late duplicate fragments
    /// are ignored instead of starting a zombie reassembly.
    /// Queue for expiry order, set for O(1) membership (a linear
    /// scan of 8192 entries per fragment was a CPU amplifier).
    completed: VecDeque<(K, u64, Instant)>,
    completed_set: HashSet<(K, u64)>,
}

impl<K: Eq + std::hash::Hash + Clone> Default for ReassemblyPool<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Eq + std::hash::Hash + Clone> std::fmt::Debug for ReassemblyPool<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReassemblyPool")
            .field("in_flight", &self.partials.len())
            .field("buffered_bytes", &self.buffered_bytes)
            .field("completed", &self.completed.len())
            .field("peer_buffered", &self.peer_buffered.len())
            .field("peer_partials", &self.peer_partials.len())
            .field("completed_set", &self.completed_set.len())
            .finish()
    }
}

impl<K: Eq + std::hash::Hash + Clone> ReassemblyPool<K> {
    /// Empty pool.
    #[must_use]
    pub fn new() -> Self {
        Self {
            partials: HashMap::new(),
            buffered_bytes: 0,
            peer_buffered: HashMap::new(),
            peer_partials: HashMap::new(),
            completed: VecDeque::new(),
            completed_set: HashSet::new(),
        }
    }

    /// Number of incomplete reassemblies currently held.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.partials.len()
    }

    /// Drop every partial idle for at least [`REASSEMBLY_TTL`];
    /// returns how many were expired. Called on each accept,
    /// so no timer task is needed for the bound to hold.
    pub fn expire(&mut self, now: Instant) -> usize {
        // saturating: `accept_at`/`expire` take a caller clock,
        // and a `now` before a partial's last_seen must not
        // panic (`Instant::duration_since` panics then).
        let expired: Vec<(K, u64)> = self
            .partials
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.last_seen) >= REASSEMBLY_TTL)
            .map(|(key, _)| key.clone())
            .collect();
        let count = expired.len();
        for key in expired {
            self.remove_partial(&key);
        }
        count
    }

    /// Remove one partial, keeping every budget counter exact.
    fn remove_partial(&mut self, key: &(K, u64)) -> Option<Partial> {
        let partial = self.partials.remove(key)?;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(partial.buffered);
        if let Some(bytes) = self.peer_buffered.get_mut(&key.0) {
            *bytes = bytes.saturating_sub(partial.buffered);
            if *bytes == 0 {
                self.peer_buffered.remove(&key.0);
            }
        }
        if let Some(count) = self.peer_partials.get_mut(&key.0) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.peer_partials.remove(&key.0);
            }
        }
        Some(partial)
    }

    /// Evict the least-progressed incomplete reassembly other
    /// than `exclude` (optionally only `only_peer`'s), freeing
    /// its buffered bytes. Returns `false` when nothing is
    /// evictable. This is the adaptive half of the memory
    /// bound: a flood of one-chunk partials is sacrificed
    /// before any message that is genuinely arriving, and a
    /// newcomer is admitted by eviction instead of rejected.
    fn evict_least_progressed(&mut self, exclude: &(K, u64), only_peer: Option<&K>) -> bool {
        let candidate = self
            .partials
            .iter()
            .filter(|(key, _)| *key != exclude)
            .filter(|((peer, _), _)| only_peer.is_none_or(|only| peer == only))
            .min_by_key(|(_, part)| (part.progress_permille(), part.buffered, part.last_seen))
            .map(|(key, _)| key.clone());
        let Some(candidate) = candidate else {
            return false;
        };
        self.remove_partial(&candidate).is_some()
    }

    /// Buffered fragment bytes currently held for `peer`.
    fn peer_buffered(&self, peer: &K) -> usize {
        self.peer_buffered.get(peer).copied().unwrap_or(0)
    }

    /// Feed one fragment. Returns the complete payload exactly
    /// once, when the last missing fragment arrives; `None` while
    /// incomplete or for a duplicate. Admission and byte
    /// budgets are met by evicting least-progressed partials,
    /// never by rejecting a fragment of a message that is
    /// arriving — the only byte-budget rejection left is a
    /// single message larger than the whole memory budget.
    ///
    /// # Errors
    /// Invalid fragment, conflicting total for the same id, or
    /// one message exceeding the buffered-bytes memory bound.
    pub fn accept(&mut self, peer: &K, fragment: Fragment) -> Result<Option<Vec<u8>>> {
        self.accept_at(peer, fragment, Instant::now())
    }

    /// [`Self::accept`] with an explicit clock (tests, expiry).
    ///
    /// # Errors
    /// See [`Self::accept`].
    pub fn accept_at(
        &mut self,
        peer: &K,
        fragment: Fragment,
        now: Instant,
    ) -> Result<Option<Vec<u8>>> {
        fragment.validate()?;
        self.expire(now);
        // Completed entries expire from the front (insertion
        // order); membership is the set, not a linear scan.
        while self
            .completed
            .front()
            .is_some_and(|(_, _, at)| now.saturating_duration_since(*at) >= REASSEMBLY_TTL)
        {
            if let Some((p, id, _)) = self.completed.pop_front() {
                self.completed_set.remove(&(p, id));
            }
        }
        if self.completed_set.contains(&(peer.clone(), fragment.id)) {
            return Ok(None);
        }
        let key = (peer.clone(), fragment.id);
        self.admit_partial(peer, &key, &fragment, now);
        {
            let Some(partial) = self.partials.get_mut(&key) else {
                return Ok(None);
            };
            if partial.total != fragment.total {
                return Err(P2pError::Frame(
                    "fragment total conflicts with in-flight reassembly".into(),
                ));
            }
            // Any fragment (even a duplicate) proves the sender
            // is still transmitting: slide the idle expiry.
            partial.last_seen = now;
            if let Some(existing) = partial.chunks.get(&fragment.index) {
                // Exact duplicate: dedupe, never double-count.
                // Same index, different bytes is a sender bug or
                // an id collision between two messages; silently
                // keeping the first copy would reassemble a
                // corrupted payload and report success.
                if *existing == fragment.data {
                    return Ok(None);
                }
                return Err(P2pError::Frame(
                    "fragment index conflicts with in-flight reassembly".into(),
                ));
            }
        }
        // Make room in the byte budgets by evicting
        // least-progressed *other* partials — this peer's own
        // for its budget (evicting strangers would not help),
        // anyone's for the global budget. Only a single
        // message larger than the whole budget can still be
        // refused, which is the honest memory bound.
        while self.peer_buffered(peer) + fragment.data.len() > MAX_BUFFERED_BYTES_PER_PEER
            && self.evict_least_progressed(&key, Some(peer))
        {}
        while self.buffered_bytes + fragment.data.len() > MAX_BUFFERED_BYTES
            && self.evict_least_progressed(&key, None)
        {}
        if self.peer_buffered(peer) + fragment.data.len() > MAX_BUFFERED_BYTES_PER_PEER
            || self.buffered_bytes + fragment.data.len() > MAX_BUFFERED_BYTES
        {
            // Do not leave the empty partial behind: it would
            // hold a concurrency slot (and slide its own TTL on
            // every retry) for a message that can never fit.
            if self
                .partials
                .get(&key)
                .is_some_and(|partial| partial.chunks.is_empty())
            {
                self.remove_partial(&key);
            }
            return Err(P2pError::Frame(
                "single message exceeds reassembly memory budget".into(),
            ));
        }
        let Some(partial) = self.partials.get_mut(&key) else {
            return Ok(None);
        };
        self.buffered_bytes += fragment.data.len();
        *self.peer_buffered.entry(peer.clone()).or_insert(0) += fragment.data.len();
        partial.buffered += fragment.data.len();
        partial.chunks.insert(fragment.index, fragment.data);
        if partial.chunks.len() < usize::from(partial.total) {
            return Ok(None);
        }
        let Some(mut done) = self.remove_partial(&key) else {
            return Ok(None);
        };
        self.completed.push_back((peer.clone(), fragment.id, now));
        self.completed_set.insert((peer.clone(), fragment.id));
        while self.completed.len() > 8192 {
            if let Some((p, id, _)) = self.completed.pop_front() {
                self.completed_set.remove(&(p, id));
            }
        }
        // Consume chunks as they are copied so peak memory is
        // the output plus the not-yet-copied remainder, not the
        // output plus the whole buffered message.
        let mut out = Vec::with_capacity(done.buffered);
        for i in 0..done.total {
            if let Some(chunk) = done.chunks.remove(&i) {
                out.extend_from_slice(&chunk);
            }
        }
        Ok(Some(out))
    }

    // Admit a new partial by eviction, not rejection (see
    // `accept_at`); a no-op when the partial already exists.
    fn admit_partial(&mut self, peer: &K, key: &(K, u64), fragment: &Fragment, now: Instant) {
        if !self.partials.contains_key(key) {
            // Admit by eviction, not rejection: sacrifice the
            // least-progressed partials (this peer's first for
            // its own concurrency bound, then anyone's for the
            // global bound) so the newcomer always starts.
            while self.peer_partials.get(peer).copied().unwrap_or(0) >= MAX_REASSEMBLIES_PER_PEER
                && self.evict_least_progressed(key, Some(peer))
            {}
            while self.partials.len() >= MAX_REASSEMBLIES_GLOBAL
                && self.evict_least_progressed(key, None)
            {}
            self.partials.insert(
                key.clone(),
                Partial {
                    total: fragment.total,
                    chunks: HashMap::new(),
                    buffered: 0,
                    last_seen: now,
                },
            );
            *self.peer_partials.entry(peer.clone()).or_insert(0) += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
    }

    #[test]
    fn small_envelopes_never_fragment() {
        // The 2696 killer and the real handshake size both take
        // the whole-frame fast path: no fragments, no state.
        for len in [0, 2696, 2697, 4592, MAX_UNFRAGMENTED_BYTES] {
            assert!(split(&payload(len), 1).unwrap().is_none(), "len {len}");
        }
        assert!(
            split(&payload(MAX_UNFRAGMENTED_BYTES + 1), 1)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn reassembly_completes_shuffled_with_duplicates() {
        for len in [300_003, 1024 * 1024, 5 * 1024 * 1024 + 7] {
            let data = payload(len);
            let mut fragments = split(&data, 42).unwrap().unwrap();
            fragments.reverse(); // worst order
            let mut pool: ReassemblyPool<&str> = ReassemblyPool::new();
            let mut done = None;
            for fragment in &fragments {
                // Every fragment delivered twice (dedupe).
                for _ in 0..2 {
                    if let Some(out) = pool.accept(&"peer", fragment.clone()).unwrap() {
                        assert!(done.is_none(), "completed twice");
                        done = Some(out);
                    }
                }
            }
            assert_eq!(done.unwrap(), data, "len {len}");
            assert_eq!(pool.in_flight(), 0);
        }
    }

    #[test]
    fn fragment_wire_round_trip_and_validation() {
        let fragments = split(&payload(300_000), 7).unwrap().unwrap();
        for fragment in &fragments {
            assert_eq!(
                Fragment::from_bytes(&fragment.to_bytes()).unwrap(),
                *fragment
            );
        }
        // The full u16 total field is legitimate now (~2 GiB
        // ceiling); only a total below 2 is malformed.
        assert_eq!(MAX_FRAGMENTS, u16::MAX);
        const { assert!(MAX_MESSAGE_BYTES > 1024 * 1024 * 1024) };
        let mut evil = fragments[0].to_bytes();
        evil[16..18].copy_from_slice(&1u16.to_be_bytes());
        assert!(Fragment::from_bytes(&evil).is_err());
    }

    #[test]
    fn caps_do_not_kill_other_reassemblies() {
        let mut pool: ReassemblyPool<u32> = ReassemblyPool::new();
        let good = split(&payload(300_000), 1).unwrap().unwrap();
        assert!(pool.accept(&1, good[0].clone()).unwrap().is_none());
        // A flood of new ids from another peer is admitted by
        // evicting its own least-progressed partials…
        for id in 0..(u64::try_from(MAX_REASSEMBLIES_PER_PEER).unwrap_or(u64::MAX) + 64) {
            let flood = split(&payload(300_000), 100 + id).unwrap().unwrap();
            assert!(pool.accept(&2, flood[0].clone()).is_ok());
        }
        assert!(pool.in_flight() <= MAX_REASSEMBLIES_GLOBAL);
        // …while the first peer's message still completes.
        let mut done = None;
        for fragment in &good[1..] {
            done = pool.accept(&1, fragment.clone()).unwrap().or(done);
        }
        assert_eq!(done.unwrap(), payload(300_000));
    }

    #[test]
    fn large_message_past_old_16mib_ceiling_completes() {
        // 20 MiB in one envelope: rejected outright by the old
        // 512-fragment / 16 MiB ceiling, routine now.
        let data = payload(20 * 1024 * 1024 + 123);
        let fragments = split(&data, 5).unwrap().unwrap();
        assert!(fragments.len() > 512);
        let mut pool: ReassemblyPool<u32> = ReassemblyPool::new();
        let mut done = None;
        for fragment in fragments {
            done = pool.accept(&1, fragment).unwrap().or(done);
        }
        assert_eq!(done.unwrap(), data);
    }

    #[test]
    fn sliding_ttl_keeps_slow_transfer_alive() {
        // Fragments arriving every 9 minutes: total transfer
        // time far exceeds REASSEMBLY_TTL, idle time never does.
        let mut pool: ReassemblyPool<u32> = ReassemblyPool::new();
        let start = Instant::now();
        let fragments = split(&payload(300_000), 3).unwrap().unwrap();
        let step = Duration::from_secs(540);
        let mut done = None;
        for (i, fragment) in fragments.into_iter().enumerate() {
            let at = start + step * u32::try_from(i).unwrap();
            done = pool.accept_at(&1, fragment, at).unwrap().or(done);
        }
        assert_eq!(done.unwrap(), payload(300_000));
    }

    #[test]
    fn eviction_sacrifices_least_progressed_first() {
        let mut pool: ReassemblyPool<u32> = ReassemblyPool::new();
        let now = Instant::now();
        // A nearly-complete partial and a one-chunk flood partial.
        let mut near = Partial {
            total: 4,
            chunks: HashMap::new(),
            buffered: 0,
            last_seen: now,
        };
        for index in 0..3 {
            near.chunks.insert(index, vec![0u8; 32 * 1024]);
            near.buffered += 32 * 1024;
        }
        let mut flood = Partial {
            total: 1000,
            chunks: HashMap::new(),
            buffered: 32 * 1024,
            last_seen: now,
        };
        flood.chunks.insert(0, vec![0u8; 32 * 1024]);
        pool.buffered_bytes = near.buffered + flood.buffered;
        pool.partials.insert((1, 1), near);
        pool.partials.insert((2, 2), flood);
        assert!(pool.evict_least_progressed(&(9, 9), None));
        assert!(
            pool.partials.contains_key(&(1, 1)),
            "near-complete survives"
        );
        assert!(
            !pool.partials.contains_key(&(2, 2)),
            "flood partial evicted"
        );
        assert_eq!(pool.buffered_bytes, 3 * 32 * 1024);
    }

    #[test]
    fn conflicting_duplicate_fragment_rejected_not_silently_kept() {
        let mut pool: ReassemblyPool<u32> = ReassemblyPool::new();
        let fragments = split(&payload(300_000), 11).unwrap().unwrap();
        pool.accept(&1, fragments[0].clone()).unwrap();
        // Exact duplicate dedupes.
        assert!(pool.accept(&1, fragments[0].clone()).unwrap().is_none());
        // Same index, different bytes: id collision / corruption.
        let mut evil = fragments[0].clone();
        evil.data[0] ^= 0xff;
        assert!(pool.accept(&1, evil).is_err());
        // The original still completes byte-identical.
        let mut done = None;
        for fragment in &fragments[1..] {
            done = pool.accept(&1, fragment.clone()).unwrap().or(done);
        }
        assert_eq!(done.unwrap(), payload(300_000));
        assert_eq!(pool.buffered_bytes, 0);
        assert_eq!(pool.peer_buffered.len(), 0);
        assert_eq!(pool.peer_partials.len(), 0);
    }

    #[test]
    fn expiry_frees_budget_and_conflicts_rejected() {
        let mut pool: ReassemblyPool<u32> = ReassemblyPool::new();
        let start = Instant::now();
        let fragments = split(&payload(300_000), 9).unwrap().unwrap();
        pool.accept_at(&1, fragments[0].clone(), start).unwrap();
        // Conflicting total for same id.
        let mut conflict = fragments[1].clone();
        conflict.total += 1;
        assert!(pool.accept_at(&1, conflict, start).is_err());
        assert_eq!(pool.expire(start + REASSEMBLY_TTL), 1);
        assert_eq!(pool.in_flight(), 0);
        // After expiry the same id can restart and complete.
        let mut done = None;
        for fragment in &fragments {
            done = pool
                .accept_at(&1, fragment.clone(), start + REASSEMBLY_TTL)
                .unwrap()
                .or(done);
        }
        assert_eq!(done.unwrap(), payload(300_000));
    }
}
