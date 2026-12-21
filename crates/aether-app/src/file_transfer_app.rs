//! In-flight incoming file-transfer pool: an adaptive queue,
//! never a count/size rejection.
//!
//! Legitimate transfers are unlimited (Jami-like): any number
//! of concurrent transfers, from any number of peers, of any
//! declared size the wire shape can express (a `u32` chunk
//! count at [`crate::FILE_CHUNK_BYTES`] per chunk, ~256 TiB),
//! are admitted and queued here. Nothing is refused for being
//! the 9th transfer from a peer, the 33rd overall, or larger
//! than some app-chosen file cap — those caps used to break
//! real multi-file sends and large files.
//!
//! What remains is shape/ownership validation and memory
//! adaptivity, neither of which rejects legitimate use:
//!
//! - a transfer id is bound to the peer that opened it:
//!   another peer's header/chunk for the same id is
//!   rejected, never merged (id collision or injection
//!   cannot overwrite the header or poison the chunks);
//! - the first header wins: a duplicate header from the
//!   owning peer refreshes activity but cannot swap the
//!   file name/hash mid-transfer;
//! - declared totals must be non-zero and agree between
//!   header and chunks, and a chunk payload may not exceed
//!   one chunk — a legitimate sender
//!   (`FileTransfer::chunk`) always satisfies these, so a
//!   rejection means abuse or corruption, never a normal
//!   file;
//! - a soft memory budget is derived from the device's
//!   available RAM ([`soft_budget_for`]). It never gates
//!   admission: crossing it only makes stale-transfer
//!   pruning more aggressive (see below) and is reported
//!   to the caller, so concurrency adapts to memory
//!   instead of to an arbitrary count;
//! - a transfer idle for [`INFLIGHT_TTL`] is pruned before
//!   admission is decided, so abandoned transfers cannot
//!   pin RAM forever. Under memory pressure (buffered
//!   bytes over the soft budget) the idle threshold drops
//!   to [`PRESSURE_IDLE_TTL`]: an actively-streaming
//!   transfer refreshes on every chunk and is never
//!   pruned, only silent ones are reclaimed sooner. A
//!   sender that goes quiet mid-file restarts that file;
//!   it does not block every later file.
//!
//! Flood/rate guards upstream (`message_flood_app`,
//! `incoming_flood_app`) bound noise; this pool bounds
//! nothing legitimate.
//!
//! Chunk payloads spool to disk (one sparse file per
//! transfer under the pool's spool directory), never RAM:
//! a multi-gigabyte download holds one 64 KiB chunk plus a
//! received-index set in memory. Restarting the app drops
//! in-flight transfers (their placeholder rows stay queued,
//! as before) and stale spool files are swept on pool
//! creation.

use std::collections::{HashMap, HashSet};
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use aether_messaging::Chunk;
use uuid::Uuid;

/// Idle time after which an in-flight transfer is pruned.
/// Activity (an accepted chunk or the header) refreshes
/// it, so a slow-but-moving large file never expires.
pub const INFLIGHT_TTL: Duration = Duration::from_hours(1);
/// Idle threshold while buffered bytes exceed the soft
/// memory budget: silent transfers are reclaimed sooner
/// under pressure, active ones are untouched.
pub const PRESSURE_IDLE_TTL: Duration = Duration::from_mins(5);
/// Floor for the soft budget, so a device reporting very
/// little available RAM still queues a useful amount
/// before pressure pruning engages.
const MIN_SOFT_BUDGET_BYTES: u64 = 64 * 1024 * 1024;
/// Assumed available RAM when the platform does not report
/// it (non-Linux desktop): a conservative phone-class value.
const FALLBACK_AVAILABLE_BYTES: u64 = 512 * 1024 * 1024;

/// Soft buffered-bytes budget for a device with
/// `available_bytes` of RAM available: a quarter of it,
/// floored at [`MIN_SOFT_BUDGET_BYTES`]. Crossing the
/// budget never rejects a transfer; it only tightens
/// stale pruning (see module docs).
#[must_use]
pub fn soft_budget_for(available_bytes: u64) -> u64 {
    (available_bytes / 4).max(MIN_SOFT_BUDGET_BYTES)
}

/// Suggested parallel-transfer concurrency for a soft
/// budget: roughly one active stream per 8 MiB of budget,
/// at least 4. A scheduling hint for callers that fan work
/// out — admission itself is never capped by it.
#[must_use]
pub fn adaptive_concurrency(soft_budget_bytes: u64) -> usize {
    usize::try_from(soft_budget_bytes / (8 * 1024 * 1024))
        .unwrap_or(usize::MAX)
        .max(4)
}

/// Available RAM in bytes, from `/proc/meminfo`
/// (`MemAvailable`, present on Linux and Android), or a
/// conservative fallback where that does not exist.
fn available_memory_bytes() -> u64 {
    let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") else {
        return FALLBACK_AVAILABLE_BYTES;
    };
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:")
            && let Some(kib) = rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<u64>().ok())
        {
            return kib.saturating_mul(1024);
        }
    }
    FALLBACK_AVAILABLE_BYTES
}

/// Why a header/chunk was refused admission. Count and
/// size are never reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// The transfer id belongs to a different peer.
    PeerMismatch,
    /// Declared chunk count is zero, or disagrees with the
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
            Self::PeerMismatch => "transfer id owned by another peer",
            Self::InvalidTotal => "invalid total chunk count",
            Self::ChunkTooLarge => "chunk payload over one chunk",
            Self::ChunkRejected => "chunk rejected by reassembler",
        }
    }
}

/// Disk-spooled reassembler: each accepted chunk is written
/// at its file offset in a sparse spool file, so RAM holds
/// only the received-index set — file size is bounded by
/// storage, not memory. Duplicate chunks are ignored (first
/// copy wins, matching the in-memory reassembler).
#[derive(Debug)]
pub struct DiskReassembler {
    transfer_id: Uuid,
    total: u32,
    spool_path: PathBuf,
    file: Option<std::fs::File>,
    received: HashSet<u32>,
    received_bytes: u64,
    finalized: bool,
}

impl DiskReassembler {
    /// New spool for `transfer_id` under `dir` (created lazily
    /// on the first chunk).
    #[must_use]
    pub fn new(transfer_id: Uuid, total: u32, dir: &std::path::Path) -> Self {
        Self {
            transfer_id,
            total,
            spool_path: dir.join(format!("{transfer_id}.partial")),
            file: None,
            received: HashSet::new(),
            received_bytes: 0,
            finalized: false,
        }
    }

    /// Total chunks expected.
    #[must_use]
    pub fn total(&self) -> u32 {
        self.total
    }

    /// Whether every chunk has arrived.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        u64::try_from(self.received.len()).unwrap_or(u64::MAX) == u64::from(self.total)
    }

    /// Restore the persisted received bitmap after a
    /// restart: indexes already spooled are not rewritten
    /// or double-counted. `received_bytes` is recomputed
    /// from the spool file length capped at the declared
    /// size by the caller.
    pub fn restore_received(&mut self, indexes: &[u32], received_bytes: u64) {
        self.received = indexes
            .iter()
            .copied()
            .filter(|index| *index < self.total)
            .collect();
        self.received_bytes = received_bytes;
    }

    /// Sorted received chunk indexes (persisted by the
    /// waiting book for resume).
    #[must_use]
    pub fn received_indexes(&self) -> Vec<u32> {
        let mut indexes: Vec<u32> = self.received.iter().copied().collect();
        indexes.sort_unstable();
        indexes
    }

    /// Bytes received so far (first copy of each chunk).
    #[must_use]
    pub fn received_bytes(&self) -> u64 {
        self.received_bytes
    }

    /// Spool file path (may not exist before the first chunk).
    #[must_use]
    #[allow(dead_code)]
    pub fn spool_path(&self) -> &std::path::Path {
        &self.spool_path
    }

    /// Accept one chunk, writing it to the spool at its
    /// offset. Errors on shape mismatch or spool I/O failure.
    ///
    /// # Errors
    /// Shape mismatch, or the spool cannot be written (disk
    /// full is reported, never silently buffered in RAM).
    pub fn accept(&mut self, chunk: &Chunk) -> Result<(), String> {
        if chunk.transfer_id != self.transfer_id
            || chunk.total != self.total
            || chunk.index >= self.total
        {
            return Err("chunk does not belong to this transfer".to_string());
        }
        if self.received.contains(&chunk.index) {
            return Ok(());
        }
        if self.file.is_none() {
            if let Some(parent) = self.spool_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("could not create spool dir: {e}"))?;
            }
            self.file = Some(
                std::fs::OpenOptions::new()
                    .write(true)
                    .read(true)
                    .create(true)
                    .truncate(false)
                    .open(&self.spool_path)
                    .map_err(|e| format!("could not open spool file: {e}"))?,
            );
        }
        let offset = u64::from(chunk.index) * crate::FILE_CHUNK_BYTES as u64;
        let file = self.file.as_mut().ok_or("spool file missing")?;
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.write_all(&chunk.data))
            .map_err(|e| format!("could not write spool chunk: {e}"))?;
        self.received_bytes += chunk.data.len() as u64;
        self.received.insert(chunk.index);
        Ok(())
    }

    /// Hand the spool file to the caller (finalization streams
    /// hash/copy from it and deletes it). `None` when no chunk
    /// ever wrote bytes (the empty-file transfer).
    pub fn into_partial_path(mut self) -> Option<PathBuf> {
        if let Some(mut file) = self.file.take() {
            let _ = file.flush();
        }
        self.finalized = true; // caller owns cleanup now
        if self.received_bytes == 0 {
            let _ = std::fs::remove_file(&self.spool_path);
            None
        } else {
            Some(self.spool_path.clone())
        }
    }

    /// Verify size + BLAKE3 by streaming the spool, then move
    /// it to `dest` (never overwriting: `dest` must not exist).
    /// On any mismatch the spool is deleted and an error
    /// returned — a corrupt transfer never lands in downloads.
    ///
    /// # Errors
    /// Incomplete, size/hash mismatch, or I/O failure.
    #[allow(dead_code)]
    pub fn finalize_to(
        mut self,
        dest: &std::path::Path,
        expected_size: u64,
        expected_blake3_hex: &str,
    ) -> Result<(), String> {
        if !self.is_complete() {
            return Err("transfer incomplete".to_string());
        }
        // Flush + close before hashing/renaming.
        if let Some(mut file) = self.file.take() {
            file.flush().map_err(|e| format!("spool flush: {e}"))?;
        }
        if expected_size == 0 {
            // Empty file: spool may never have been created.
            std::fs::File::create_new(dest)
                .map_err(|e| format!("could not create download: {e}"))?;
            self.finalized = true;
            return Ok(());
        }
        let actual_size = std::fs::metadata(&self.spool_path)
            .map(|m| m.len())
            .map_err(|e| format!("spool missing: {e}"))?;
        if actual_size != expected_size {
            return Err(format!(
                "size mismatch: spool {actual_size} != declared {expected_size}"
            ));
        }
        let mut spool = std::fs::File::open(&self.spool_path)
            .map_err(|e| format!("could not open spool: {e}"))?;
        let hash = aether_crypto::blake3_hex_reader(&mut spool)
            .map_err(|e| format!("could not hash spool: {e}"))?;
        drop(spool);
        if hash != expected_blake3_hex {
            return Err("hash mismatch".to_string());
        }
        if dest.exists() {
            return Err("download already exists".to_string());
        }
        std::fs::rename(&self.spool_path, dest)
            .map_err(|e| format!("could not move download into place: {e}"))?;
        self.finalized = true;
        Ok(())
    }
}

impl Drop for DiskReassembler {
    fn drop(&mut self) {
        if !self.finalized {
            let _ = std::fs::remove_file(&self.spool_path);
        }
    }
}

/// One admitted in-flight transfer. `H` is the header
/// type (`FileHeader` in the app; a dummy in tests).
#[derive(Debug)]
pub struct InFlight<H> {
    /// Chunks received so far.
    pub reassembler: DiskReassembler,
    /// Header, once it has arrived (chunks can beat it).
    pub header: Option<H>,
    /// Peer that opened this transfer id.
    peer_id: String,
    // slice9: authorised multi-source holder peers that
    // may also serve chunks/header for this transfer
    // (group members the downloader fetched from). The
    // author remains `peer_id`; holders can never swap
    // the first header.
    holder_peers: std::collections::HashSet<String>,
    /// Last accepted header/chunk, for [`INFLIGHT_TTL`].
    last_activity: Instant,
}

impl<H> InFlight<H> {
    /// Split into (header, spool partial path, received bytes)
    /// for streaming finalization.
    pub fn into_parts(self) -> (Option<H>, Option<PathBuf>, u64) {
        let received = self.reassembler.received_bytes();
        (self.header, self.reassembler.into_partial_path(), received)
    }
}

/// Outcome of an accepted chunk.
#[derive(Debug)]
#[allow(dead_code)]
pub struct ChunkOutcome {
    /// Bytes buffered for this transfer so far.
    pub received_bytes: u64,
    /// Bytes buffered across every in-flight transfer.
    pub buffered_bytes: u64,
    /// Whether buffered bytes now exceed the soft memory
    /// budget. Informational only — the chunk was still
    /// admitted; pressure only tightens stale pruning.
    pub over_soft_budget: bool,
    /// Transfer ids pruned as idle-expired while admitting
    /// (the caller drops their progress rows too).
    pub pruned: Vec<Uuid>,
}

/// Adaptive queue of in-flight incoming transfers, keyed
/// by transfer id. See the module docs for the rules:
/// unlimited count/size, peer binding, shape validation,
/// memory-adaptive stale pruning.
#[derive(Debug)]
pub struct TransferPool<H> {
    transfers: HashMap<Uuid, InFlight<H>>,
    /// Sum of `reassembler.received_bytes()` over the pool,
    /// maintained incrementally so admission stays O(1) in
    /// pool size however many transfers are queued.
    buffered_bytes: u64,
    /// Soft memory budget (see [`soft_budget_for`]).
    soft_budget_bytes: u64,
    /// Directory chunk payloads spool to.
    spool_dir: PathBuf,
}

impl<H> Default for TransferPool<H> {
    fn default() -> Self {
        Self::with_soft_budget(soft_budget_for(available_memory_bytes()))
    }
}

impl<H> TransferPool<H> {
    /// An empty pool with a soft budget derived from this
    /// device's available RAM.
    #[must_use]
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty pool with an explicit soft budget (tests,
    /// or a caller that knows the device's memory better).
    #[must_use]
    pub fn with_soft_budget(soft_budget_bytes: u64) -> Self {
        Self::in_dir(
            std::env::temp_dir().join(format!("aether-transfer-spool-{}", Uuid::now_v7())),
            soft_budget_bytes,
        )
    }

    /// Pool spooling chunks under `spool_dir` (the app passes
    /// `<data_dir>/transfer-spool`). Spool files survive
    /// restart for waiting-book resume; expiry there owns
    /// sweeping orphans.
    #[must_use]
    pub fn in_dir(spool_dir: PathBuf, soft_budget_bytes: u64) -> Self {
        Self {
            transfers: HashMap::new(),
            buffered_bytes: 0,
            soft_budget_bytes,
            spool_dir,
        }
    }

    /// Pool spooling under `dir` with a RAM-derived soft budget.
    #[must_use]
    pub fn with_dir(dir: PathBuf) -> Self {
        Self::in_dir(dir, soft_budget_for(available_memory_bytes()))
    }

    /// Restore a waiting transfer after restart with its
    /// persisted received bitmap. Existing live entry wins.
    pub fn restore(
        &mut self,
        peer_id: &str,
        transfer_id: Uuid,
        total_chunks: u32,
        header: Option<H>,
        received: &[u32],
        received_bytes: u64,
        now: Instant,
    ) {
        if total_chunks == 0 || self.transfers.contains_key(&transfer_id) {
            return;
        }
        let mut reassembler = DiskReassembler::new(transfer_id, total_chunks, &self.spool_dir);
        reassembler.restore_received(received, received_bytes);
        self.buffered_bytes = self.buffered_bytes.saturating_add(received_bytes);
        self.transfers.insert(
            transfer_id,
            InFlight {
                reassembler,
                header,
                peer_id: peer_id.to_string(),
                holder_peers: std::collections::HashSet::new(), // slice9:
                last_activity: now,
            },
        );
    }

    // slice9: authorise a group holder peer to serve
    // chunks for an in-flight transfer (multi-source).
    // Only the downloader calls this, after planning a
    // fetch from that holder's advertisement; returns
    // false when the transfer is not in flight.
    pub fn authorise_holder(&mut self, transfer_id: &Uuid, holder_peer: &str) -> bool {
        match self.transfers.get_mut(transfer_id) {
            Some(flight) => {
                flight.holder_peers.insert(holder_peer.to_string());
                true
            }
            None => false,
        }
    }

    /// Take a transfer out of the pool unconditionally
    /// (finalization after completeness was checked).
    pub fn take(&mut self, transfer_id: &Uuid) -> Option<InFlight<H>> {
        let flight = self.transfers.remove(transfer_id)?;
        self.buffered_bytes = self
            .buffered_bytes
            .saturating_sub(flight.reassembler.received_bytes());
        Some(flight)
    }

    /// Transfers currently in flight. Unbounded.
    #[must_use]
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.transfers.len()
    }

    /// Whether no transfer is in flight.
    #[must_use]
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.transfers.is_empty()
    }

    /// Bytes buffered across every in-flight transfer.
    #[must_use]
    #[allow(dead_code)]
    pub fn buffered_bytes(&self) -> u64 {
        self.buffered_bytes
    }

    /// The soft memory budget this pool adapts to.
    #[must_use]
    #[allow(dead_code)]
    pub fn soft_budget_bytes(&self) -> u64 {
        self.soft_budget_bytes
    }

    /// Whether buffered bytes exceed the soft budget.
    /// Never a rejection reason; see module docs.
    #[must_use]
    pub fn over_soft_budget(&self) -> bool {
        self.buffered_bytes > self.soft_budget_bytes
    }

    /// Suggested parallel-transfer concurrency for this
    /// device's memory (see [`adaptive_concurrency`]).
    #[must_use]
    #[expect(dead_code)] // kept for the wiring that consumes it; not yet called
    pub fn concurrency_hint(&self) -> usize {
        adaptive_concurrency(self.soft_budget_bytes)
    }

    /// Sorted received chunk indexes for `transfer_id`
    /// (waiting-book bitmap persistence), if in flight.
    #[must_use]
    pub fn received_indexes(&self, transfer_id: &Uuid) -> Option<Vec<u32>> {
        self.transfers
            .get(transfer_id)
            .map(|flight| flight.reassembler.received_indexes())
    }

    /// The in-flight transfer for `transfer_id`, if any.
    pub fn get_mut(&mut self, transfer_id: &Uuid) -> Option<&mut InFlight<H>> {
        self.transfers.get_mut(transfer_id)
    }

    /// Drop a transfer (finalized or failed). Returns
    /// whether one was present.
    pub fn remove(&mut self, transfer_id: &Uuid) -> bool {
        match self.transfers.remove(transfer_id) {
            Some(flight) => {
                self.buffered_bytes = self
                    .buffered_bytes
                    .saturating_sub(flight.reassembler.received_bytes());
                true
            }
            None => false,
        }
    }

    /// Take a transfer out of the pool when it is complete
    /// and its header has arrived (finalization). `None`
    /// leaves it in flight.
    #[allow(dead_code)]
    pub fn take_if_complete(&mut self, transfer_id: &Uuid) -> Option<InFlight<H>> {
        let ready = self
            .transfers
            .get(transfer_id)
            .is_some_and(|f| f.reassembler.is_complete() && f.header.is_some());
        if !ready {
            return None;
        }
        let flight = self.transfers.remove(transfer_id)?;
        self.buffered_bytes = self
            .buffered_bytes
            .saturating_sub(flight.reassembler.received_bytes());
        Some(flight)
    }

    /// Idle threshold in force right now: the full
    /// [`INFLIGHT_TTL`], tightened to
    /// [`PRESSURE_IDLE_TTL`] while over the soft budget.
    fn idle_ttl(&self) -> Duration {
        if self.over_soft_budget() {
            PRESSURE_IDLE_TTL
        } else {
            INFLIGHT_TTL
        }
    }

    /// Drop transfers idle past the current threshold at
    /// `now`; returns their ids.
    pub fn prune_expired(&mut self, now: Instant) -> Vec<Uuid> {
        let ttl = self.idle_ttl();
        let expired: Vec<Uuid> = self
            .transfers
            .iter()
            .filter(|(_, flight)| now.duration_since(flight.last_activity) >= ttl)
            .map(|(id, _)| *id)
            .collect();
        for id in &expired {
            self.remove(id);
        }
        expired
    }

    /// Admit a header for `transfer_id` from `peer_id`, or
    /// attach it to the already-admitted transfer. Returns
    /// the ids pruned as idle-expired while admitting.
    /// Count and declared size never refuse admission.
    ///
    /// # Errors
    ///
    /// [`Reject`] when the declared total is zero or
    /// disagrees with the in-flight transfer, or the id
    /// belongs to another peer.
    pub fn admit_header(
        &mut self,
        peer_id: &str,
        transfer_id: Uuid,
        total_chunks: u32,
        header: H,
        now: Instant,
    ) -> Result<Vec<Uuid>, Reject> {
        if total_chunks == 0 {
            return Err(Reject::InvalidTotal);
        }
        let pruned = self.prune_expired(now);
        if let Some(flight) = self.transfers.get_mut(&transfer_id) {
            // slice9: authorised holders may re-send the
            // header; first header still wins below.
            if flight.peer_id != peer_id && !flight.holder_peers.contains(peer_id) {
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
        self.transfers.insert(
            transfer_id,
            InFlight {
                reassembler: DiskReassembler::new(transfer_id, total_chunks, &self.spool_dir),
                header: Some(header),
                peer_id: peer_id.to_string(),
                holder_peers: std::collections::HashSet::new(), // slice9:
                last_activity: now,
            },
        );
        Ok(pruned)
    }

    /// Accept one chunk from `peer_id`, admitting its
    /// transfer first when the id is new (chunks can
    /// arrive before the header). Count and declared size
    /// never refuse admission, however full the pool is
    /// or however far over the soft budget it sits.
    ///
    /// # Errors
    ///
    /// [`Reject`] when the chunk shape is invalid, the id
    /// belongs to another peer, or the reassembler
    /// rejects the chunk.
    pub fn accept_chunk(
        &mut self,
        peer_id: &str,
        chunk: &Chunk,
        now: Instant,
    ) -> Result<ChunkOutcome, Reject> {
        if chunk.total == 0 {
            return Err(Reject::InvalidTotal);
        }
        if chunk.data.len() > crate::FILE_CHUNK_BYTES {
            return Err(Reject::ChunkTooLarge);
        }
        let transfer_id = chunk.transfer_id;
        let pruned = self.prune_expired(now);
        let is_new = !self.transfers.contains_key(&transfer_id);
        if is_new {
            self.transfers.insert(
                transfer_id,
                InFlight {
                    reassembler: DiskReassembler::new(transfer_id, chunk.total, &self.spool_dir),
                    header: None,
                    peer_id: peer_id.to_string(),
                    holder_peers: std::collections::HashSet::new(), // slice9:
                    last_activity: now,
                },
            );
        }
        let Some(flight) = self.transfers.get_mut(&transfer_id) else {
            return Err(Reject::ChunkRejected);
        };
        // slice9: author or authorised holder only.
        if flight.peer_id != peer_id && !flight.holder_peers.contains(peer_id) {
            return Err(Reject::PeerMismatch);
        }
        let before = flight.reassembler.received_bytes();
        if flight.reassembler.accept(chunk).is_err() {
            if is_new {
                self.transfers.remove(&transfer_id);
            }
            return Err(Reject::ChunkRejected);
        }
        flight.last_activity = now;
        let received_bytes = flight.reassembler.received_bytes();
        self.buffered_bytes = self
            .buffered_bytes
            .saturating_add(received_bytes.saturating_sub(before));
        Ok(ChunkOutcome {
            received_bytes,
            buffered_bytes: self.buffered_bytes,
            over_soft_budget: self.over_soft_budget(),
            pruned,
        })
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
    fn count_is_unlimited_per_peer_and_globally() {
        let now = Instant::now();
        let mut pool: TransferPool<&str> = TransferPool::new();
        // Far past the old 8-per-peer / 32-global caps:
        // every legitimate transfer is queued, none refused.
        for peer in 0..20 {
            for _ in 0..20 {
                pool.accept_chunk(&format!("peer-{peer}"), &chunk(Uuid::now_v7(), 0, 2), now)
                    .unwrap();
            }
        }
        assert_eq!(pool.len(), 400);
        assert_eq!(pool.buffered_bytes(), 400 * 16);
    }

    #[test]
    fn declared_size_is_unlimited() {
        let now = Instant::now();
        let mut pool: TransferPool<&str> = TransferPool::new();
        // The largest total the wire shape can declare
        // (~256 TiB at 64 KiB per chunk), by header and by
        // chunk, is admitted; only zero is invalid shape.
        let id = Uuid::now_v7();
        pool.admit_header("alice", id, u32::MAX, "h", now).unwrap();
        pool.accept_chunk("alice", &chunk(id, 0, u32::MAX), now)
            .unwrap();
        pool.accept_chunk("bob", &chunk(Uuid::now_v7(), 0, 1_000_000), now)
            .unwrap();
        assert_eq!(pool.len(), 2);
    }

    #[test]
    fn soft_budget_adapts_to_memory_and_never_rejects() {
        // Budget scales with available RAM, with a floor.
        assert_eq!(soft_budget_for(0), MIN_SOFT_BUDGET_BYTES);
        assert_eq!(soft_budget_for(4 * 1024 * 1024 * 1024), 1024 * 1024 * 1024);
        assert!(
            adaptive_concurrency(soft_budget_for(8 * 1024 * 1024 * 1024))
                > adaptive_concurrency(soft_budget_for(512 * 1024 * 1024))
        );
        assert!(adaptive_concurrency(0) >= 4);
        // Over budget: chunks still land, pressure is only
        // reported (and tightens stale pruning, below).
        let now = Instant::now();
        let mut pool: TransferPool<&str> = TransferPool::with_soft_budget(32);
        let first = pool
            .accept_chunk("alice", &chunk(Uuid::now_v7(), 0, 2), now)
            .unwrap();
        assert!(!first.over_soft_budget);
        let second = pool
            .accept_chunk("alice", &chunk(Uuid::now_v7(), 0, 2), now)
            .unwrap();
        assert_eq!(second.buffered_bytes, 32);
        let third = pool
            .accept_chunk("alice", &chunk(Uuid::now_v7(), 0, 2), now)
            .unwrap();
        assert!(third.over_soft_budget);
        assert_eq!(pool.len(), 3);
        // Removing a transfer releases its buffered bytes.
        let id = Uuid::now_v7();
        pool.accept_chunk("alice", &chunk(id, 0, 2), now).unwrap();
        assert!(pool.remove(&id));
        assert_eq!(pool.buffered_bytes(), 48);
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
            pool.accept_chunk("mallory", &chunk(id, 0, 2), now)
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
        pool.accept_chunk("alice", &chunk(stale, 0, 2), now)
            .unwrap();
        // Activity refreshes the idle clock: a chunk just
        // before the TTL keeps the transfer alive past it.
        let active = Uuid::now_v7();
        pool.accept_chunk("alice", &chunk(active, 0, 2), now)
            .unwrap();
        let later = (now + INFLIGHT_TTL)
            .checked_sub(Duration::from_secs(1))
            .unwrap();
        pool.accept_chunk("alice", &chunk(active, 1, 2), later)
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
        assert_eq!(pool.buffered_bytes(), 32);
    }

    #[test]
    fn pressure_tightens_idle_pruning_but_active_transfers_survive() {
        let now = Instant::now();
        // Tiny budget: two 16-byte chunks already exceed it.
        let mut pool: TransferPool<&str> = TransferPool::with_soft_budget(16);
        let silent = Uuid::now_v7();
        pool.accept_chunk("alice", &chunk(silent, 0, 2), now)
            .unwrap();
        let active = Uuid::now_v7();
        pool.accept_chunk("alice", &chunk(active, 0, 2), now)
            .unwrap();
        assert!(pool.over_soft_budget());
        // The active transfer keeps streaming under
        // pressure; at PRESSURE_IDLE_TTL the silent one is
        // reclaimed on the next admission, the active one
        // (refreshed inside the window) is not.
        let refresh = (now + PRESSURE_IDLE_TTL)
            .checked_sub(Duration::from_secs(1))
            .unwrap();
        pool.accept_chunk("alice", &chunk(active, 1, 2), refresh)
            .unwrap();
        let pruned = pool
            .admit_header("bob", Uuid::now_v7(), 1, "h", now + PRESSURE_IDLE_TTL)
            .unwrap();
        assert_eq!(pruned, vec![silent]);
        assert!(pool.get_mut(&active).is_some());
    }

    #[test]
    fn invalid_shapes_never_squat_a_slot() {
        let now = Instant::now();
        let mut pool: TransferPool<&str> = TransferPool::new();
        // Zero totals, by header and by chunk.
        assert_eq!(
            pool.admit_header("alice", Uuid::now_v7(), 0, "h", now)
                .unwrap_err(),
            Reject::InvalidTotal
        );
        assert_eq!(
            pool.accept_chunk("alice", &chunk(Uuid::now_v7(), 0, 0), now)
                .unwrap_err(),
            Reject::InvalidTotal
        );
        // Oversized chunk payload.
        let mut big = chunk(Uuid::now_v7(), 0, 1);
        big.data = vec![0; crate::FILE_CHUNK_BYTES + 1];
        assert_eq!(
            pool.accept_chunk("alice", &big, now).unwrap_err(),
            Reject::ChunkTooLarge
        );
        // Out-of-range first chunk: entry removed again.
        assert_eq!(
            pool.accept_chunk("alice", &chunk(Uuid::now_v7(), 5, 2), now)
                .unwrap_err(),
            Reject::ChunkRejected
        );
        assert_eq!(pool.len(), 0);
        assert_eq!(pool.buffered_bytes(), 0);
    }
    #[test]
    fn chunks_spool_to_disk_and_finalize_streaming() {
        let dir = std::env::temp_dir().join(format!("aether-spool-test-{}", Uuid::now_v7()));
        let mut pool: TransferPool<&str> = TransferPool::in_dir(dir.clone(), soft_budget_for(0));
        let id = Uuid::now_v7();
        let payload: Vec<u8> = (0..crate::FILE_CHUNK_BYTES + 5)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        pool.admit_header("alice", id, 2, "h", Instant::now())
            .unwrap();
        for (index, data) in [
            (1u32, payload[crate::FILE_CHUNK_BYTES..].to_vec()),
            (0u32, payload[..crate::FILE_CHUNK_BYTES].to_vec()),
            (0u32, payload[..crate::FILE_CHUNK_BYTES].to_vec()),
        ] {
            pool.accept_chunk(
                "alice",
                &Chunk {
                    transfer_id: id,
                    index,
                    total: 2,
                    data,
                },
                Instant::now(),
            )
            .unwrap();
        }
        let flight = pool.take_if_complete(&id).expect("complete");
        assert_eq!(flight.reassembler.received_bytes(), payload.len() as u64);
        let dest = dir.join("out.bin");
        flight
            .reassembler
            .finalize_to(
                &dest,
                payload.len() as u64,
                &aether_crypto::blake3_hex(&payload),
            )
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), payload);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn slice9_authorised_holder_can_serve_but_stranger_cannot() {
        let now = Instant::now();
        let mut pool: TransferPool<&str> = TransferPool::new();
        let id = Uuid::now_v7();
        pool.admit_header("author", id, 2, "h", now).unwrap();
        // Unauthorised peer is still refused.
        assert_eq!(
            pool.accept_chunk("mallory", &chunk(id, 0, 2), now)
                .unwrap_err(),
            Reject::PeerMismatch
        );
        assert!(pool.authorise_holder(&id, "holder"));
        pool.accept_chunk("holder", &chunk(id, 0, 2), now).unwrap();
        pool.accept_chunk("author", &chunk(id, 1, 2), now).unwrap();
        assert!(pool.take_if_complete(&id).is_some());
        assert!(!pool.authorise_holder(&Uuid::now_v7(), "holder"));
    }
}
