//! In-flight incoming file-transfer pool with transfer-id
//! count caps.
//!
//! Before this pool, every sealed header/chunk frame with a
//! fresh transfer id created a new entry in an unbounded
//! `HashMap<Uuid, (Reassembler, Option<FileHeader>)>` — and
//! a header also created a placeholder message row in the
//! store. One peer (or a rotation of free identities) could
//! mint transfer ids forever: each entry pins its buffered
//! chunks in RAM, nothing ever expired an abandoned
//! transfer, and the store grew a queued row per id. The
//! fragment layer already caps concurrent reassemblies per
//! peer and globally (`aether_p2p::fragment`); the file
//! layer above it had no equivalent bound.
//!
//! Rules, applied only when a *new* transfer id arrives
//! (an admitted transfer can always finish, however full
//! the pool is):
//!
//! - at most [`MAX_INFLIGHT_PER_PEER`] concurrent transfers
//!   from one peer;
//! - at most [`MAX_INFLIGHT_GLOBAL`] concurrent transfers
//!   across all peers, so identity rotation does not help;
//! - a transfer idle for [`INFLIGHT_TTL`] is pruned before
//!   admission is decided, so abandoned transfers cannot
//!   squat the pool forever — a sender that goes quiet for
//!   an hour mid-file restarts that file, it does not block
//!   every later file;
//! - a transfer id is bound to the peer that opened it:
//!   another peer's header/chunk for the same id is
//!   rejected, never merged (id collision or injection
//!   cannot overwrite the header or poison the chunks);
//! - the first header wins: a duplicate header from the
//!   owning peer refreshes activity but cannot swap the
//!   file name/hash mid-transfer.
//!
//! Shape validation rides along because admission is the
//! one place every transfer passes through: the chunk
//! count must fit the app's file-size cap
//! ([`crate::MAX_FILE_BYTES`] at [`crate::FILE_CHUNK_BYTES`]
//! per chunk) and a chunk payload may not exceed one chunk.
//! A legitimate sender (`FileTransfer::chunk` after
//! `validate_file_size`) is always inside these bounds, so
//! a rejection means abuse or corruption, never a normal
//! file — the same rule the fragment caps follow.
//!
//! State is in-memory only, like the reassemblers it
//! replaces: restarting the app drops in-flight transfers
//! (their placeholder rows stay queued, as before).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use aether_messaging::{Chunk, Reassembler};
use uuid::Uuid;

/// Concurrent in-flight incoming transfers from one peer.
/// A sender streams one file's chunks sequentially, so a
/// legitimate peer is at one; eight leaves room for
/// several chats/groups sending at once.
pub const MAX_INFLIGHT_PER_PEER: usize = 8;
/// Concurrent in-flight incoming transfers across all
/// peers (identity-rotation bound), matching the fragment
/// layer's global reassembly cap.
pub const MAX_INFLIGHT_GLOBAL: usize = 32;
/// Idle time after which an in-flight transfer is pruned.
/// Activity (an accepted chunk or the header) refreshes
/// it, so a slow-but-moving large file never expires.
pub const INFLIGHT_TTL: Duration = Duration::from_secs(60 * 60);
/// Largest chunk count a transfer may declare: the app
/// file cap at one chunk per [`crate::FILE_CHUNK_BYTES`]
/// (an empty file still declares one chunk).
pub const MAX_TOTAL_CHUNKS: u32 = 1_600;

/// Why a header/chunk was refused admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// The peer already has [`MAX_INFLIGHT_PER_PEER`]
    /// transfers in flight.
    PerPeerCap,
    /// The pool already holds [`MAX_INFLIGHT_GLOBAL`]
    /// transfers.
    GlobalCap,
    /// The transfer id belongs to a different peer.
    PeerMismatch,
    /// Declared chunk count is zero or above
    /// [`MAX_TOTAL_CHUNKS`], or disagrees with the
    /// in-flight transfer.
    InvalidTotal,
    /// Chunk payload larger than one chunk.
    ChunkTooLarge,
    /// The reassembler rejected the chunk (index out of
    /// range); a just-created entry is removed again so a
    /// bad first chunk cannot squat a pool slot.
    ChunkRejected,
}

impl Reject {
    /// Short reason for logs (never shown to the peer: a
    /// refused sender learns nothing about pool state).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PerPeerCap => "per-peer in-flight transfer cap",
            Self::GlobalCap => "global in-flight transfer cap",
            Self::PeerMismatch => "transfer id owned by another peer",
            Self::InvalidTotal => "invalid total chunk count",
            Self::ChunkTooLarge => "chunk payload over one chunk",
            Self::ChunkRejected => "chunk rejected by reassembler",
        }
    }
}

/// One admitted in-flight transfer. `H` is the header
/// type (`FileHeader` in the app; a dummy in tests).
#[derive(Debug)]
pub struct InFlight<H> {
    /// Chunks received so far.
    pub reassembler: Reassembler,
    /// Header, once it has arrived (chunks can beat it).
    pub header: Option<H>,
    /// Peer that opened this transfer id.
    peer_id: String,
    /// Last accepted header/chunk, for [`INFLIGHT_TTL`].
    last_activity: Instant,
}

/// Outcome of an accepted chunk.
#[derive(Debug)]
pub struct ChunkOutcome {
    /// Bytes buffered for this transfer so far.
    pub received_bytes: u64,
    /// Transfer ids pruned as idle-expired while admitting
    /// (the caller drops their progress rows too).
    pub pruned: Vec<Uuid>,
}

/// Bounded pool of in-flight incoming transfers, keyed by
/// transfer id. See the module docs for the rules.
#[derive(Debug)]
pub struct TransferPool<H> {
    transfers: HashMap<Uuid, InFlight<H>>,
}

impl<H> Default for TransferPool<H> {
    fn default() -> Self {
        Self {
            transfers: HashMap::new(),
        }
    }
}

impl<H> TransferPool<H> {
    /// An empty pool.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Transfers currently in flight.
    #[must_use]
    pub fn len(&self) -> usize {
        self.transfers.len()
    }

    /// Whether no transfer is in flight.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.transfers.is_empty()
    }

    /// The in-flight transfer for `transfer_id`, if any.
    pub fn get_mut(&mut self, transfer_id: &Uuid) -> Option<&mut InFlight<H>> {
        self.transfers.get_mut(transfer_id)
    }

    /// Drop a transfer (finalized or failed). Returns
    /// whether one was present.
    pub fn remove(&mut self, transfer_id: &Uuid) -> bool {
        self.transfers.remove(transfer_id).is_some()
    }

    /// Drop transfers idle for [`INFLIGHT_TTL`] or more at
    /// `now`; returns their ids.
    pub fn prune_expired(&mut self, now: Instant) -> Vec<Uuid> {
        let expired: Vec<Uuid> = self
            .transfers
            .iter()
            .filter(|(_, flight)| now.duration_since(flight.last_activity) >= INFLIGHT_TTL)
            .map(|(id, _)| *id)
            .collect();
        for id in &expired {
            self.transfers.remove(id);
        }
        expired
    }

    /// Admit a header for `transfer_id` from `peer_id`, or
    /// attach it to the already-admitted transfer. Returns
    /// the ids pruned as idle-expired while admitting.
    ///
    /// # Errors
    ///
    /// [`Reject`] when the declared total is invalid, the
    /// id belongs to another peer, or a cap would be
    /// exceeded by *starting* a new transfer.
    pub fn admit_header(
        &mut self,
        peer_id: &str,
        transfer_id: Uuid,
        total_chunks: u32,
        header: H,
        now: Instant,
    ) -> Result<Vec<Uuid>, Reject> {
        if !(1..=MAX_TOTAL_CHUNKS).contains(&total_chunks) {
            return Err(Reject::InvalidTotal);
        }
        let pruned = self.prune_expired(now);
        if let Some(flight) = self.transfers.get_mut(&transfer_id) {
            if flight.peer_id != peer_id {
                return Err(Reject::PeerMismatch);
            }
            if flight.reassembler.total() != total_chunks {
                return Err(Reject::InvalidTotal);
            }
            // First header wins; a duplicate only proves
            // the sender is still alive.
            if flight.header.is_none() {
                flight.header = Some(header);
            }
            flight.last_activity = now;
            return Ok(pruned);
        }
        self.check_caps(peer_id)?;
        self.transfers.insert(
            transfer_id,
            InFlight {
                reassembler: Reassembler::new(transfer_id, total_chunks),
                header: Some(header),
                peer_id: peer_id.to_string(),
                last_activity: now,
            },
        );
        Ok(pruned)
    }

    /// Accept one chunk from `peer_id`, admitting its
    /// transfer first when the id is new (chunks can
    /// arrive before the header).
    ///
    /// # Errors
    ///
    /// [`Reject`] when the chunk shape is invalid, the id
    /// belongs to another peer, a cap would be exceeded by
    /// *starting* a new transfer, or the reassembler
    /// rejects the chunk.
    pub fn accept_chunk(
        &mut self,
        peer_id: &str,
        chunk: Chunk,
        now: Instant,
    ) -> Result<ChunkOutcome, Reject> {
        if !(1..=MAX_TOTAL_CHUNKS).contains(&chunk.total) {
            return Err(Reject::InvalidTotal);
        }
        if chunk.data.len() > crate::FILE_CHUNK_BYTES {
            return Err(Reject::ChunkTooLarge);
        }
        let transfer_id = chunk.transfer_id;
        let pruned = self.prune_expired(now);
        let is_new = !self.transfers.contains_key(&transfer_id);
        if is_new {
            self.check_caps(peer_id)?;
            self.transfers.insert(
                transfer_id,
                InFlight {
                    reassembler: Reassembler::new(transfer_id, chunk.total),
                    header: None,
                    peer_id: peer_id.to_string(),
                    last_activity: now,
                },
            );
        }
        let Some(flight) = self.transfers.get_mut(&transfer_id) else {
            return Err(Reject::ChunkRejected);
        };
        if flight.peer_id != peer_id {
            return Err(Reject::PeerMismatch);
        }
        if flight.reassembler.accept(chunk).is_err() {
            if is_new {
                self.transfers.remove(&transfer_id);
            }
            return Err(Reject::ChunkRejected);
        }
        flight.last_activity = now;
        Ok(ChunkOutcome {
            received_bytes: flight.reassembler.received_bytes(),
            pruned,
        })
    }

    /// Cap check for *starting* a transfer from `peer_id`.
    fn check_caps(&self, peer_id: &str) -> Result<(), Reject> {
        let per_peer = self
            .transfers
            .values()
            .filter(|flight| flight.peer_id == peer_id)
            .count();
        if per_peer >= MAX_INFLIGHT_PER_PEER {
            return Err(Reject::PerPeerCap);
        }
        if self.transfers.len() >= MAX_INFLIGHT_GLOBAL {
            return Err(Reject::GlobalCap);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(transfer_id: Uuid, index: u32, total: u32) -> Chunk {
        Chunk {
            transfer_id,
            index,
            total,
            data: vec![7; 16],
        }
    }

    #[test]
    fn per_peer_cap_rejects_new_ids_but_admitted_finish() {
        let now = Instant::now();
        let mut pool: TransferPool<&str> = TransferPool::new();
        let mut ids = Vec::new();
        for _ in 0..MAX_INFLIGHT_PER_PEER {
            let id = Uuid::now_v7();
            ids.push(id);
            pool.accept_chunk("alice", chunk(id, 0, 2), now).unwrap();
        }
        // The next fresh id from alice is refused, by chunk
        // and by header alike; bob is unaffected.
        assert_eq!(
            pool.accept_chunk("alice", chunk(Uuid::now_v7(), 0, 1), now)
                .unwrap_err(),
            Reject::PerPeerCap
        );
        assert_eq!(
            pool.admit_header("alice", Uuid::now_v7(), 1, "h", now)
                .unwrap_err(),
            Reject::PerPeerCap
        );
        pool.accept_chunk("bob", chunk(Uuid::now_v7(), 0, 1), now)
            .unwrap();
        // An admitted transfer still accepts its remaining
        // chunk and header while the peer is at cap.
        pool.accept_chunk("alice", chunk(ids[0], 1, 2), now)
            .unwrap();
        pool.admit_header("alice", ids[0], 2, "h", now).unwrap();
        assert!(pool.get_mut(&ids[0]).unwrap().reassembler.is_complete());
        // Finishing one frees a slot for the next file.
        assert!(pool.remove(&ids[0]));
        pool.accept_chunk("alice", chunk(Uuid::now_v7(), 0, 1), now)
            .unwrap();
    }

    #[test]
    fn global_cap_bounds_identity_rotation() {
        let now = Instant::now();
        let mut pool: TransferPool<&str> = TransferPool::new();
        for peer in 0..(MAX_INFLIGHT_GLOBAL / MAX_INFLIGHT_PER_PEER) {
            for _ in 0..MAX_INFLIGHT_PER_PEER {
                pool.accept_chunk(&format!("peer-{peer}"), chunk(Uuid::now_v7(), 0, 1), now)
                    .unwrap();
            }
        }
        assert_eq!(pool.len(), MAX_INFLIGHT_GLOBAL);
        // A brand-new identity is still refused.
        assert_eq!(
            pool.accept_chunk("peer-new", chunk(Uuid::now_v7(), 0, 1), now)
                .unwrap_err(),
            Reject::GlobalCap
        );
        assert_eq!(pool.len(), MAX_INFLIGHT_GLOBAL);
    }

    #[test]
    fn transfer_id_is_bound_to_its_peer_and_first_header() {
        let now = Instant::now();
        let mut pool: TransferPool<&str> = TransferPool::new();
        let id = Uuid::now_v7();
        pool.admit_header("alice", id, 2, "first", now).unwrap();
        // Another peer can neither inject chunks nor swap
        // the header for alice's id.
        assert_eq!(
            pool.accept_chunk("mallory", chunk(id, 0, 2), now)
                .unwrap_err(),
            Reject::PeerMismatch
        );
        assert_eq!(
            pool.admit_header("mallory", id, 2, "evil", now)
                .unwrap_err(),
            Reject::PeerMismatch
        );
        // Alice's own duplicate header cannot swap it either.
        pool.admit_header("alice", id, 2, "second", now).unwrap();
        assert_eq!(pool.get_mut(&id).unwrap().header, Some("first"));
        // A header disagreeing about the total is refused.
        assert_eq!(
            pool.admit_header("alice", id, 3, "x", now).unwrap_err(),
            Reject::InvalidTotal
        );
    }

    #[test]
    fn idle_transfers_expire_and_free_the_pool() {
        let now = Instant::now();
        let mut pool: TransferPool<&str> = TransferPool::new();
        let stale = Uuid::now_v7();
        pool.accept_chunk("alice", chunk(stale, 0, 2), now).unwrap();
        // Activity refreshes the idle clock: a chunk just
        // before the TTL keeps the transfer alive past it.
        let active = Uuid::now_v7();
        pool.accept_chunk("alice", chunk(active, 0, 2), now)
            .unwrap();
        let later = now + INFLIGHT_TTL - Duration::from_secs(1);
        pool.accept_chunk("alice", chunk(active, 1, 2), later)
            .unwrap();
        // At the TTL the stale transfer is pruned on the
        // next admission and reported for progress cleanup;
        // the refreshed one survives.
        let pruned = pool
            .admit_header("bob", Uuid::now_v7(), 1, "h", now + INFLIGHT_TTL)
            .unwrap();
        assert_eq!(pruned, vec![stale]);
        assert!(pool.get_mut(&active).is_some());
        assert!(pool.get_mut(&stale).is_none());
    }

    #[test]
    fn invalid_shapes_never_squat_a_slot() {
        let now = Instant::now();
        let mut pool: TransferPool<&str> = TransferPool::new();
        // Zero / over-cap totals, by header and by chunk.
        assert_eq!(
            pool.admit_header("alice", Uuid::now_v7(), 0, "h", now)
                .unwrap_err(),
            Reject::InvalidTotal
        );
        assert_eq!(
            pool.admit_header("alice", Uuid::now_v7(), MAX_TOTAL_CHUNKS + 1, "h", now)
                .unwrap_err(),
            Reject::InvalidTotal
        );
        assert_eq!(
            pool.accept_chunk("alice", chunk(Uuid::now_v7(), 0, 0), now)
                .unwrap_err(),
            Reject::InvalidTotal
        );
        // Oversized chunk payload.
        let mut big = chunk(Uuid::now_v7(), 0, 1);
        big.data = vec![0; crate::FILE_CHUNK_BYTES + 1];
        assert_eq!(
            pool.accept_chunk("alice", big, now).unwrap_err(),
            Reject::ChunkTooLarge
        );
        // Out-of-range first chunk: entry removed again.
        assert_eq!(
            pool.accept_chunk("alice", chunk(Uuid::now_v7(), 5, 2), now)
                .unwrap_err(),
            Reject::ChunkRejected
        );
        assert!(pool.is_empty());
        // The cap boundary itself is legitimate (a max-size
        // file), by header and chunk.
        pool.admit_header("alice", Uuid::now_v7(), MAX_TOTAL_CHUNKS, "h", now)
            .unwrap();
        assert_eq!(pool.len(), 1);
    }
}
