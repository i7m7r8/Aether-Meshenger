//! Fragmentation / reassembly with `DoS` caps that cannot become a
//! drop killer.
//!
//! Kotlin lesson (frag-cap 2696): a cap set below a legitimate
//! message size silently killed every handshake (4592 B). Rules here:
//! - Payloads up to [`MAX_UNFRAGMENTED_BYTES`] are never fragmented:
//!   one whole frame, zero reassembly state (fast path). That covers
//!   handshakes (~4.6 KiB) and ordinary envelopes.
//! - Larger payloads split into [`FRAGMENT_CHUNK_BYTES`] chunks;
//!   caps ([`MAX_FRAGMENTS`], [`MAX_MESSAGE_BYTES`]) sit far above
//!   every legitimate sender in this codebase (64 KiB media chunks,
//!   16 MiB frame cap), so a cap rejection means abuse/corruption,
//!   never a normal message.
//! - Reassembly is bounded per peer and globally (concurrent
//!   messages + buffered bytes), expires after [`REASSEMBLY_TTL`],
//!   deduplicates repeats, and one bad/oversized stream never
//!   poisons other in-flight reassemblies.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::{P2pError, Result};

/// Magic prefix of an encoded fragment frame.
pub const FRAGMENT_MAGIC: &[u8; 6] = b"YZFRv1";
/// Payloads at or below this size travel whole, unfragmented.
/// Deliberately >> the 2696-byte Kotlin killer and the ~4592-byte
/// hybrid handshake.
pub const MAX_UNFRAGMENTED_BYTES: usize = 16 * 1024;
/// Bytes of payload per fragment.
pub const FRAGMENT_CHUNK_BYTES: usize = 32 * 1024;
/// Max fragments per message: 512 * 32 KiB = 16 MiB ceiling,
/// aligned with the protocol frame cap (`MAX_FRAME_BYTES`) so no
/// legitimate sender is ever cap-rejected.
pub const MAX_FRAGMENTS: u16 = 512;
/// Max reassembled message size.
pub const MAX_MESSAGE_BYTES: usize = MAX_FRAGMENTS as usize * FRAGMENT_CHUNK_BYTES;
/// Concurrent incomplete reassemblies per peer.
pub const MAX_REASSEMBLIES_PER_PEER: usize = 8;
/// Concurrent incomplete reassemblies across all peers.
pub const MAX_REASSEMBLIES_GLOBAL: usize = 32;
/// Total buffered fragment bytes across all peers.
pub const MAX_BUFFERED_BYTES: usize = 64 * 1024 * 1024;
/// Buffered fragment bytes for one peer: half the global budget
/// and twice the max message size, so one flooding peer can
/// never starve everyone else, while two legitimate max-size
/// (16 MiB) messages from a single peer still complete.
pub const MAX_BUFFERED_BYTES_PER_PEER: usize = 32 * 1024 * 1024;
/// Incomplete reassemblies older than this are dropped.
pub const REASSEMBLY_TTL: Duration = Duration::from_secs(60);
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
        if self.total < 2 || self.total > MAX_FRAGMENTS {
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
    Ok(Some(
        payload
            .chunks(FRAGMENT_CHUNK_BYTES)
            .enumerate()
            .map(|(i, chunk)| Fragment {
                id,
                index: u16::try_from(i).unwrap_or(u16::MAX),
                total,
                data: chunk.to_vec(),
            })
            .collect(),
    ))
}

struct Partial {
    total: u16,
    chunks: HashMap<u16, Vec<u8>>,
    buffered: usize,
    started: Instant,
}

/// Bounded reassembly pool, keyed by (peer, message id).
/// `K` is the peer key (endpoint id in production).
pub struct ReassemblyPool<K: Eq + std::hash::Hash + Clone> {
    partials: HashMap<(K, u64), Partial>,
    buffered_bytes: usize,
    /// Recently completed (peer, id): late duplicate fragments
    /// are ignored instead of starting a zombie reassembly.
    completed: VecDeque<(K, u64, Instant)>,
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
            completed: VecDeque::new(),
        }
    }

    /// Number of incomplete reassemblies currently held.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.partials.len()
    }

    /// Drop every partial older than [`REASSEMBLY_TTL`]; returns
    /// how many were expired. Called on each accept, so no timer
    /// task is needed for the bound to hold.
    pub fn expire(&mut self, now: Instant) -> usize {
        let before = self.partials.len();
        let mut freed = 0usize;
        self.partials.retain(|_, p| {
            let keep = now.duration_since(p.started) < REASSEMBLY_TTL;
            if !keep {
                freed += p.buffered;
            }
            keep
        });
        self.buffered_bytes = self.buffered_bytes.saturating_sub(freed);
        before - self.partials.len()
    }

    /// Feed one fragment. Returns the complete payload exactly
    /// once, when the last missing fragment arrives; `None` while
    /// incomplete or for a duplicate. A rejected fragment (bad
    /// shape, conflicting total, budget exhausted) errors without
    /// disturbing other in-flight reassemblies.
    ///
    /// # Errors
    /// Invalid fragment, conflicting total for the same id, or a
    /// per-peer/global/byte budget would be exceeded by *starting*
    /// a new reassembly (existing ones can always complete).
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
        self.completed
            .retain(|(_, _, at)| now.duration_since(*at) < REASSEMBLY_TTL);
        if self
            .completed
            .iter()
            .any(|(p, id, _)| p == peer && *id == fragment.id)
        {
            return Ok(None);
        }
        let key = (peer.clone(), fragment.id);
        if !self.partials.contains_key(&key) {
            let per_peer = self.partials.keys().filter(|(p, _)| p == peer).count();
            if per_peer >= MAX_REASSEMBLIES_PER_PEER {
                return Err(P2pError::Frame(
                    "too many concurrent reassemblies for peer".into(),
                ));
            }
            if self.partials.len() >= MAX_REASSEMBLIES_GLOBAL {
                return Err(P2pError::Frame("reassembly pool full".into()));
            }
            self.partials.insert(
                key.clone(),
                Partial {
                    total: fragment.total,
                    chunks: HashMap::new(),
                    buffered: 0,
                    started: now,
                },
            );
        }
        // Computed before the mutable borrow below (borrow checker:
        // peer budget reads all partials, then one is mutated).
        let peer_buffered: usize = self
            .partials
            .iter()
            .filter(|((p, _), _)| p == peer)
            .map(|(_, part)| part.buffered)
            .sum();
        let Some(partial) = self.partials.get_mut(&key) else {
            return Ok(None);
        };
        if partial.total != fragment.total {
            return Err(P2pError::Frame(
                "fragment total conflicts with in-flight reassembly".into(),
            ));
        }
        if partial.chunks.contains_key(&fragment.index) {
            return Ok(None); // duplicate: dedupe, never double-count
        }
        if self.buffered_bytes + fragment.data.len() > MAX_BUFFERED_BYTES {
            return Err(P2pError::Frame("reassembly byte budget exhausted".into()));
        }
        if peer_buffered + fragment.data.len() > MAX_BUFFERED_BYTES_PER_PEER {
            return Err(P2pError::Frame(
                "per-peer reassembly byte budget exhausted".into(),
            ));
        }
        self.buffered_bytes += fragment.data.len();
        partial.buffered += fragment.data.len();
        partial.chunks.insert(fragment.index, fragment.data);
        if partial.chunks.len() < usize::from(partial.total) {
            return Ok(None);
        }
        let Some(done) = self.partials.remove(&key) else {
            return Ok(None);
        };
        self.buffered_bytes = self.buffered_bytes.saturating_sub(done.buffered);
        self.completed.push_back((peer.clone(), fragment.id, now));
        while self.completed.len() > 128 {
            self.completed.pop_front();
        }
        let mut out = Vec::with_capacity(done.buffered);
        for i in 0..done.total {
            out.extend_from_slice(&done.chunks[&i]);
        }
        Ok(Some(out))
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
        for len in [64 * 1024, 100_003, 1024 * 1024] {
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
        let fragments = split(&payload(70_000), 7).unwrap().unwrap();
        for fragment in &fragments {
            assert_eq!(
                Fragment::from_bytes(&fragment.to_bytes()).unwrap(),
                *fragment
            );
        }
        // Claimed total beyond cap: rejected before allocation.
        let mut evil = fragments[0].to_bytes();
        evil[16..18].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(Fragment::from_bytes(&evil).is_err());
        assert!(split(&payload(MAX_MESSAGE_BYTES + 1), 1).is_err());
    }

    #[test]
    fn caps_do_not_kill_other_reassemblies() {
        let mut pool: ReassemblyPool<u32> = ReassemblyPool::new();
        let good = split(&payload(70_000), 1).unwrap().unwrap();
        assert!(pool.accept(&1, good[0].clone()).unwrap().is_none());
        // A flood of new ids from another peer hits its own cap…
        for id in 0..(MAX_REASSEMBLIES_PER_PEER as u64 + 4) {
            let flood = split(&payload(70_000), 100 + id).unwrap().unwrap();
            let _ = pool.accept(&2, flood[0].clone());
        }
        assert!(pool.in_flight() <= MAX_REASSEMBLIES_GLOBAL);
        // …while the first peer's message still completes.
        let mut done = None;
        for fragment in &good[1..] {
            done = pool.accept(&1, fragment.clone()).unwrap().or(done);
        }
        assert_eq!(done.unwrap(), payload(70_000));
    }

    #[test]
    fn expiry_frees_budget_and_conflicts_rejected() {
        let mut pool: ReassemblyPool<u32> = ReassemblyPool::new();
        let start = Instant::now();
        let fragments = split(&payload(70_000), 9).unwrap().unwrap();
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
        assert_eq!(done.unwrap(), payload(70_000));
    }
}
