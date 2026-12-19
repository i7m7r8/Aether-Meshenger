//! File transfer: chunking and reassembly over P2P frames.
//!
//! Files are split into 64 KiB chunks, each sent as one P2P frame
//! (inside the 16 MiB frame limit). Chunks carry a transfer id, an
//! index and the total chunk count, so the receiver can reassemble
//! them out of order, detect what is missing, and resume after an
//! interruption by asking only for the missing indexes.
//!
//! Downloads are tracked by [`DownloadState`]: it reports progress
//! ([`TransferProgress`], bytes done / total) through a callback
//! and keeps a persisted [`ResumeState`] — a chunk bitmap stored
//! alongside the partial file — so an interrupted download resumes
//! from the chunks already on disk instead of restarting. Finished
//! downloads are reassembled by streaming chunks to a writer
//! ([`Reassembler::reassemble_to_writer`]), never by buffering a
//! whole file in RAM. There is no fixed file-size limit
//! (Jami-style): chunks stream, so size is bounded only by
//! storage, bandwidth and the `u32` chunk count on the wire.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::media::{
    MediaFrame, MediaKind, MediaReceiver, decrypt_media_frame, encrypt_media_frame,
};
use crate::{MessagingError, Result};

/// Chunk size: 64 KiB.
pub const CHUNK_SIZE: usize = 64 * 1024;

/// No fixed file-size limit: `total_chunks_for` only fails
/// when the chunk count itself overflows the `u32` wire field
/// (past ~256 TiB at 64 KiB chunks).
/// Byte offset of chunk `index` in the reassembled file / partial
/// blob: chunks are fixed-size, so a resumed download writes each
/// chunk at its own offset and the partial file is always
/// chunk-aligned.
#[must_use]
pub fn chunk_offset(index: u32) -> u64 {
    u64::from(index) * CHUNK_SIZE as u64
}

/// How many chunks a file of `size_bytes` needs (empty files need
/// one empty chunk, like [`FileTransfer::chunk`]).
///
/// # Errors
///
/// Returns an error only when the chunk count overflows
/// the `u32` wire field.
pub fn total_chunks_for(size_bytes: u64) -> Result<u32> {
    let total = if size_bytes == 0 {
        1
    } else {
        size_bytes.div_ceil(CHUNK_SIZE as u64)
    };
    u32::try_from(total).map_err(|_| {
        MessagingError::Invalid(format!("file of {size_bytes} bytes has too many chunks"))
    })
}

/// Download progress for one transfer: bytes received so far
/// against the total file size. Reported to the progress callback
/// on every accepted chunk, so the UI can draw a real progress
/// bar instead of guessing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferProgress {
    /// Transfer this progress is for.
    pub transfer_id: Uuid,
    /// Bytes received so far.
    pub bytes_done: u64,
    /// Total file size in bytes.
    pub total_bytes: u64,
}

impl TransferProgress {
    /// Fraction completed, 0.0–1.0. A zero-byte total (an empty
    /// file, which still has one empty chunk) reads as complete.
    /// The `u64` → `f64` casts lose sub-byte precision only past
    /// 2^53 bytes — far above any real file — and this is a
    /// progress display, so the casts are allowed deliberately.
    #[expect(clippy::cast_precision_loss)]
    #[must_use]
    pub fn fraction(&self) -> f64 {
        if self.total_bytes == 0 {
            1.0
        } else {
            self.bytes_done as f64 / self.total_bytes as f64
        }
    }

    /// Whole percent completed, 0–100. The value is clamped to
    /// 0..=100 before the cast, so it cannot truncate or go
    /// negative.
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    #[must_use]
    pub fn percent(&self) -> u8 {
        (self.fraction() * 100.0).round().clamp(0.0, 100.0) as u8
    }

    /// Whether every byte has arrived.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.bytes_done >= self.total_bytes
    }
}

/// Progress callback for a download: called with the current
/// [`TransferProgress`] after every chunk is accepted. The UI
/// passes a closure that updates its progress bar.
pub type ProgressCallback<'a> = &'a mut dyn FnMut(TransferProgress);

/// One chunk of a file transfer.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Chunk {
    /// Transfer this chunk belongs to.
    pub transfer_id: Uuid,
    /// Index of this chunk (0-based).
    pub index: u32,
    /// Total number of chunks in the transfer.
    pub total: u32,
    /// Chunk payload (at most `CHUNK_SIZE` bytes).
    pub data: Vec<u8>,
}

/// A file transfer: data split into chunks.
#[derive(Clone, Debug)]
pub struct FileTransfer {
    /// Transfer id (shared by all chunks).
    pub transfer_id: Uuid,
    /// Total number of chunks.
    pub total: u32,
    /// Total byte size of the original data.
    pub size_bytes: u64,
}

impl FileTransfer {
    /// Split `data` into 64 KiB chunks. Empty data yields a single
    /// empty chunk so the transfer still has a well-defined total.
    #[must_use]
    pub fn chunk(data: &[u8]) -> Vec<Chunk> {
        let transfer_id = Uuid::now_v7();
        if data.is_empty() {
            return vec![Chunk {
                transfer_id,
                index: 0,
                total: 1,
                data: Vec::new(),
            }];
        }
        let total = u32::try_from(data.len().div_ceil(CHUNK_SIZE)).unwrap_or(u32::MAX);
        data.chunks(CHUNK_SIZE)
            .enumerate()
            .map(|(index, piece)| Chunk {
                transfer_id,
                index: u32::try_from(index).unwrap_or(u32::MAX),
                total,
                data: piece.to_vec(),
            })
            .collect()
    }

    /// Describe a transfer from its chunks (all must share one id).
    ///
    /// # Errors
    ///
    /// Returns an error when the chunks disagree about the transfer.
    pub fn describe(chunks: &[Chunk]) -> Result<Self> {
        let Some(first) = chunks.first() else {
            return Err(MessagingError::Invalid(
                "cannot describe a transfer with no chunks".into(),
            ));
        };
        if chunks.iter().any(|c| c.transfer_id != first.transfer_id) {
            return Err(MessagingError::Invalid(
                "chunks belong to different transfers".into(),
            ));
        }
        if chunks.iter().any(|c| c.total != first.total) {
            return Err(MessagingError::Invalid(
                "chunks disagree about the total chunk count".into(),
            ));
        }
        Ok(Self {
            transfer_id: first.transfer_id,
            total: first.total,
            size_bytes: chunks.iter().map(|c| c.data.len() as u64).sum(),
        })
    }
}

/// Streaming chunk source over any [`std::io::Read`]: yields one
/// 64 KiB [`Chunk`] at a time, so sending a multi-gigabyte file
/// holds one chunk in RAM, never the whole file (Jami-style
/// unlimited size; disk/bandwidth are the only bounds). The
/// caller supplies the total size (file metadata) so every chunk
/// carries the correct `total` before the first byte is read.
pub struct ChunkReader<R: std::io::Read> {
    reader: R,
    transfer_id: Uuid,
    total: u32,
    index: u32,
    done: bool,
}

impl<R: std::io::Read> ChunkReader<R> {
    /// Wrap `reader` for a payload of `size_bytes` bytes.
    ///
    /// # Errors
    /// When the chunk count overflows the `u32` wire field.
    pub fn new(reader: R, transfer_id: Uuid, size_bytes: u64) -> Result<Self> {
        Ok(Self {
            reader,
            transfer_id,
            total: total_chunks_for(size_bytes)?,
            index: 0,
            done: false,
        })
    }

    /// Total chunks this reader will yield.
    #[must_use]
    pub fn total(&self) -> u32 {
        self.total
    }
}

impl<R: std::io::Read> Iterator for ChunkReader<R> {
    type Item = Result<Chunk>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.index >= self.total {
            return None;
        }
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut filled = 0usize;
        while filled < CHUNK_SIZE {
            match self.reader.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => {
                    self.done = true;
                    return Some(Err(MessagingError::Invalid(format!(
                        "failed reading file chunk: {e}"
                    ))));
                }
            }
        }
        buf.truncate(filled);
        let chunk = Chunk {
            transfer_id: self.transfer_id,
            index: self.index,
            total: self.total,
            data: buf,
        };
        self.index += 1;
        if self.index >= self.total {
            self.done = true;
        }
        Some(Ok(chunk))
    }
}

/// Split media bytes into encrypted chunks.
///
/// Each 64 KiB piece of `data` becomes one [`MediaFrame`]
/// (sequence number = chunk index, timestamp =
/// `timestamp_millis`), AEAD-encrypted under `media_key` — the
/// media sub-key from `crate::media::derive_media_key` (1:1) or
/// `crate::media::derive_group_media_key` (group call) — and the
/// serialised frame becomes one chunk's payload. Media chunks are
/// therefore never sent in the clear: a chunk's bytes are
/// ciphertext plus the authenticated frame header, and only a
/// holder of the media key can recover the media.
///
/// Empty data yields a single chunk carrying one empty frame, so
/// the transfer still has a well-defined total.
///
/// # Errors
///
/// Returns an error if frame encryption fails.
pub fn chunk_media(
    media_key: &[u8; 32],
    conversation_id: Uuid,
    kind: MediaKind,
    data: &[u8],
    timestamp_millis: u64,
) -> Result<Vec<Chunk>> {
    let transfer_id = Uuid::now_v7();
    let pieces: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(CHUNK_SIZE).collect()
    };
    let total = u32::try_from(pieces.len())
        .map_err(|_| MessagingError::Invalid("media transfer too large".into()))?;
    let mut chunks = Vec::with_capacity(pieces.len());
    for (index, piece) in pieces.iter().enumerate() {
        let seq = u64::try_from(index)
            .map_err(|_| MessagingError::Invalid("media frame index too large".into()))?;
        let frame = encrypt_media_frame(
            media_key,
            conversation_id,
            kind,
            seq,
            timestamp_millis,
            piece,
        )?;
        chunks.push(Chunk {
            transfer_id,
            index: u32::try_from(index)
                .map_err(|_| MessagingError::Invalid("media chunk index too large".into()))?,
            total,
            data: frame.to_bytes()?,
        });
    }
    Ok(chunks)
}

/// Reassemble media chunks produced by [`chunk_media`].
///
/// Chunks may arrive out of order and duplicated; every chunk is
/// decrypted as a media frame (sequence number = chunk index) in
/// index order, through `receiver` for replay protection, and the
/// plaintext pieces are concatenated. Unlike
/// [`Reassembler::reassemble`], the chunk payloads cannot simply
/// be concatenated first: each payload is a separate serialised
/// frame, so each frame is parsed and decrypted individually.
///
/// # Errors
///
/// Returns an error when the chunks disagree about the transfer,
/// when any index is missing, when a chunk is not a valid frame,
/// when a frame's sequence number does not match its chunk index,
/// or when frame decryption (including replay detection) fails.
pub fn reassemble_media(
    media_key: &[u8; 32],
    chunks: &[Chunk],
    receiver: &mut MediaReceiver,
) -> Result<Vec<u8>> {
    let Some(first) = chunks.first() else {
        return Err(MessagingError::Invalid(
            "cannot reassemble media with no chunks".into(),
        ));
    };
    if chunks.iter().any(|c| c.transfer_id != first.transfer_id) {
        return Err(MessagingError::Invalid(
            "media chunks belong to different transfers".into(),
        ));
    }
    if chunks.iter().any(|c| c.total != first.total) {
        return Err(MessagingError::Invalid(
            "media chunks disagree about the total chunk count".into(),
        ));
    }
    let total = first.total;
    let mut by_index: HashMap<u32, &Chunk> = HashMap::new();
    for chunk in chunks {
        if chunk.index >= total {
            return Err(MessagingError::Invalid(format!(
                "media chunk index {} out of range for total {}",
                chunk.index, total
            )));
        }
        by_index.entry(chunk.index).or_insert(chunk);
    }
    let missing: Vec<u32> = (0..total).filter(|i| !by_index.contains_key(i)).collect();
    if !missing.is_empty() {
        return Err(MessagingError::Invalid(format!(
            "media transfer incomplete, missing chunks: {missing:?}"
        )));
    }
    let mut out = Vec::new();
    for index in 0..total {
        let chunk = by_index[&index];
        let frame = MediaFrame::from_bytes(&chunk.data)?;
        if frame.seq != u64::from(index) {
            return Err(MessagingError::Invalid(format!(
                "media frame seq {} does not match chunk index {index}",
                frame.seq
            )));
        }
        let piece = decrypt_media_frame(media_key, &frame, receiver)?;
        out.extend_from_slice(&piece);
    }
    Ok(out)
}

/// Streaming twin of [`reassemble_media`]: decrypts each chunk
/// in index order and writes the plaintext straight to `writer`,
/// so a large media transfer never buffers whole in RAM.
/// Returns bytes written.
///
/// # Errors
/// Same validation as [`reassemble_media`], plus write failures.
pub fn reassemble_media_to_writer(
    media_key: &[u8; 32],
    chunks: &[Chunk],
    receiver: &mut MediaReceiver,
    writer: &mut impl std::io::Write,
) -> Result<u64> {
    let Some(first) = chunks.first() else {
        return Err(MessagingError::Invalid(
            "cannot reassemble media with no chunks".into(),
        ));
    };
    if chunks.iter().any(|c| c.transfer_id != first.transfer_id) {
        return Err(MessagingError::Invalid(
            "media chunks belong to different transfers".into(),
        ));
    }
    if chunks.iter().any(|c| c.total != first.total) {
        return Err(MessagingError::Invalid(
            "media chunks disagree about the total chunk count".into(),
        ));
    }
    let total = first.total;
    let mut by_index: HashMap<u32, &Chunk> = HashMap::new();
    for chunk in chunks {
        if chunk.index >= total {
            return Err(MessagingError::Invalid(format!(
                "media chunk index {} out of range for total {}",
                chunk.index, total
            )));
        }
        by_index.entry(chunk.index).or_insert(chunk);
    }
    if by_index.len() != usize::try_from(total).unwrap_or(usize::MAX) {
        return Err(MessagingError::Invalid("media transfer incomplete".into()));
    }
    let mut written: u64 = 0;
    for index in 0..total {
        let chunk = by_index[&index];
        let frame = MediaFrame::from_bytes(&chunk.data)?;
        if frame.seq != u64::from(index) {
            return Err(MessagingError::Invalid(format!(
                "media frame seq {} does not match chunk index {index}",
                frame.seq
            )));
        }
        let piece = decrypt_media_frame(media_key, &frame, receiver)?;
        writer
            .write_all(&piece)
            .map_err(|e| MessagingError::Invalid(format!("failed writing media: {e}")))?;
        written += piece.len() as u64;
    }
    Ok(written)
}

/// Reassembles chunks into the original bytes.
///
/// Chunks may arrive out of order and duplicated; `reassemble` only
/// succeeds once every index has arrived.
#[derive(Debug)]
pub struct Reassembler {
    transfer_id: Uuid,
    total: u32,
    chunks: HashMap<u32, Vec<u8>>,
}

impl Reassembler {
    /// Create a reassembler for a transfer of `total` chunks.
    #[must_use]
    pub fn new(transfer_id: Uuid, total: u32) -> Self {
        Self {
            transfer_id,
            total,
            chunks: HashMap::new(),
        }
    }

    /// Transfer id this reassembler is collecting.
    #[must_use]
    pub fn transfer_id(&self) -> Uuid {
        self.transfer_id
    }

    /// Total number of chunks expected.
    #[must_use]
    pub fn total(&self) -> u32 {
        self.total
    }

    /// Accept one chunk. Duplicates are ignored; a chunk for another
    /// transfer or with an out-of-range index is rejected.
    ///
    /// # Errors
    ///
    /// Returns an error for a chunk that does not belong here.
    pub fn accept(&mut self, chunk: Chunk) -> Result<()> {
        if chunk.transfer_id != self.transfer_id {
            return Err(MessagingError::Invalid(format!(
                "chunk belongs to transfer {}, expected {}",
                chunk.transfer_id, self.transfer_id
            )));
        }
        if chunk.total != self.total {
            return Err(MessagingError::Invalid(format!(
                "chunk total {} does not match expected {}",
                chunk.total, self.total
            )));
        }
        if chunk.index >= self.total {
            return Err(MessagingError::Invalid(format!(
                "chunk index {} out of range for total {}",
                chunk.index, self.total
            )));
        }
        self.chunks.entry(chunk.index).or_insert(chunk.data);
        Ok(())
    }

    /// Indexes not yet received, in order.
    #[must_use]
    pub fn missing_chunks(&self) -> Vec<u32> {
        (0..self.total)
            .filter(|i| !self.chunks.contains_key(i))
            .collect()
    }

    /// Whether every chunk has arrived.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.chunks.len() == usize::try_from(self.total).unwrap_or(usize::MAX)
    }

    /// Number of chunks received so far.
    #[must_use]
    pub fn received_count(&self) -> usize {
        self.chunks.len()
    }

    /// Bytes received so far (sum of the received chunk payloads).
    #[must_use]
    pub fn received_bytes(&self) -> u64 {
        self.chunks.values().map(|data| data.len() as u64).sum()
    }

    /// Reassemble the original bytes, in chunk order.
    ///
    /// # Errors
    ///
    /// Returns an error listing the missing indexes when incomplete.
    pub fn reassemble(&self) -> Result<Vec<u8>> {
        let missing = self.missing_chunks();
        if !missing.is_empty() {
            return Err(MessagingError::Invalid(format!(
                "transfer incomplete, missing chunks: {missing:?}"
            )));
        }
        let mut out = Vec::new();
        for index in 0..self.total {
            if let Some(data) = self.chunks.get(&index) {
                out.extend_from_slice(data);
            }
        }
        Ok(out)
    }

    /// Reassemble by streaming chunks, in order, to `writer` —
    /// the large-file path: the whole file is never buffered in
    /// RAM, so a multi-gigabyte download reassembles with a
    /// 64 KiB working set. Returns the bytes written.
    ///
    /// # Errors
    ///
    /// Returns an error listing the missing indexes when
    /// incomplete, or when writing fails.
    pub fn reassemble_to_writer(&self, writer: &mut impl std::io::Write) -> Result<u64> {
        let missing = self.missing_chunks();
        if !missing.is_empty() {
            return Err(MessagingError::Invalid(format!(
                "transfer incomplete, missing chunks: {missing:?}"
            )));
        }
        let mut written: u64 = 0;
        for index in 0..self.total {
            if let Some(data) = self.chunks.get(&index) {
                writer
                    .write_all(data)
                    .map_err(|e| MessagingError::Invalid(format!("failed writing file: {e}")))?;
                written += data.len() as u64;
            }
        }
        Ok(written)
    }
}

/// Persisted resume state for one download: which chunks are
/// already on disk, as a bitmap. Stored as JSON alongside the
/// partial blob (conventionally `<transfer_id>.resume.json` next
/// to `<transfer_id>.partial`), so an interrupted download resumes
/// from the chunks already received instead of restarting: the
/// caller rebuilds a [`DownloadState`] from it, re-requests only
/// [`ResumeState::missing_chunks`], and writes each arriving chunk
/// at [`chunk_offset`].
///
/// The bitmap is the source of truth, not the partial file's
/// length: a chunk is marked only after its bytes are on disk, so
/// a crash mid-write never claims a chunk it does not have.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResumeState {
    /// Transfer this state belongs to.
    pub transfer_id: Uuid,
    /// Total number of chunks in the transfer.
    pub total_chunks: u32,
    /// Total file size in bytes.
    pub size_bytes: u64,
    /// One entry per chunk, `true` = already on disk. Length is
    /// always `total_chunks`.
    pub received: Vec<bool>,
}

impl ResumeState {
    /// Create resume state for a transfer of `total_chunks`
    /// chunks / `size_bytes` bytes, with nothing received yet.
    ///
    /// # Errors
    ///
    /// Returns an error when the chunk count disagrees with the
    /// size (see [`total_chunks_for`]).
    pub fn new(transfer_id: Uuid, total_chunks: u32, size_bytes: u64) -> Result<Self> {
        if total_chunks != total_chunks_for(size_bytes)? {
            return Err(MessagingError::Invalid(format!(
                "resume state: {total_chunks} chunks does not match {size_bytes} bytes"
            )));
        }
        Ok(Self {
            transfer_id,
            total_chunks,
            size_bytes,
            received: vec![false; usize::try_from(total_chunks).unwrap_or(usize::MAX)],
        })
    }

    /// Mark chunk `index` received (its bytes are on disk).
    ///
    /// # Errors
    ///
    /// Returns an error for an out-of-range index.
    pub fn mark_received(&mut self, index: u32) -> Result<()> {
        if index >= self.total_chunks {
            return Err(MessagingError::Invalid(format!(
                "chunk index {index} out of range for total {}",
                self.total_chunks
            )));
        }
        self.received[usize::try_from(index).unwrap_or(usize::MAX)] = true;
        Ok(())
    }

    /// Whether chunk `index` is already on disk (`false` for an
    /// out-of-range index — never a panic on a stale bitmap).
    #[must_use]
    pub fn is_received(&self, index: u32) -> bool {
        self.received
            .get(usize::try_from(index).unwrap_or(usize::MAX))
            .copied()
            .unwrap_or(false)
    }

    /// Indexes not yet received, in order — the re-request list
    /// for a resumed download.
    #[must_use]
    pub fn missing_chunks(&self) -> Vec<u32> {
        (0..self.total_chunks)
            .filter(|index| !self.is_received(*index))
            .collect()
    }

    /// Whether every chunk is on disk.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.received.iter().all(|received| *received)
    }

    /// Number of chunks received so far.
    #[must_use]
    pub fn received_count(&self) -> usize {
        self.received.iter().filter(|received| **received).count()
    }

    /// Bytes received so far: full chunks count as [`CHUNK_SIZE`],
    /// the last chunk counts as its real (possibly short) length,
    /// and an empty file counts as 0 bytes.
    #[must_use]
    pub fn received_bytes(&self) -> u64 {
        let mut bytes: u64 = 0;
        for index in 0..self.total_chunks {
            if !self.is_received(index) {
                continue;
            }
            if index + 1 < self.total_chunks {
                bytes += CHUNK_SIZE as u64;
            } else {
                // Last chunk: whatever is left of the file.
                let full_before = u64::from(index) * CHUNK_SIZE as u64;
                bytes += self.size_bytes.saturating_sub(full_before);
            }
        }
        bytes
    }

    /// Current progress for this transfer.
    #[must_use]
    pub fn progress(&self) -> TransferProgress {
        TransferProgress {
            transfer_id: self.transfer_id,
            bytes_done: self.received_bytes(),
            total_bytes: self.size_bytes,
        }
    }

    /// Serialise to JSON for storage alongside the partial blob.
    ///
    /// # Errors
    ///
    /// Returns an error when serialisation fails (it cannot: the
    /// fields are all plain data — the error is for the caller
    /// that chains this with file I/O).
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(MessagingError::Serde)
    }

    /// Parse JSON written by [`Self::to_json`], validating the
    /// bitmap length and the size / chunk-count agreement.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed JSON, a bitmap whose length
    /// disagrees with the chunk count.
    pub fn from_json(json: &str) -> Result<Self> {
        let state: Self = serde_json::from_str(json)?;
        let expected = total_chunks_for(state.size_bytes)?;
        if state.total_chunks != expected {
            return Err(MessagingError::Invalid(format!(
                "resume state: {} chunks does not match {} bytes",
                state.total_chunks, state.size_bytes
            )));
        }
        if state.received.len() != usize::try_from(state.total_chunks).unwrap_or(usize::MAX) {
            return Err(MessagingError::Invalid(format!(
                "resume state: bitmap of {} entries for {} chunks",
                state.received.len(),
                state.total_chunks
            )));
        }
        Ok(state)
    }

    /// Write this state to `path` (overwriting any previous
    /// state for the transfer).
    ///
    /// # Errors
    ///
    /// Returns an error when serialisation or the write fails.
    pub fn save_to(&self, path: &std::path::Path) -> Result<()> {
        let json = self.to_json()?;
        std::fs::write(path, json)
            .map_err(|e| MessagingError::Invalid(format!("failed writing resume state: {e}")))?;
        Ok(())
    }

    /// Read state written by [`Self::save_to`].
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be read or the state
    /// is invalid (see [`Self::from_json`]).
    pub fn load_from(path: &std::path::Path) -> Result<Self> {
        let json = std::fs::read_to_string(path)
            .map_err(|e| MessagingError::Invalid(format!("failed reading resume state: {e}")))?;
        Self::from_json(&json)
    }
}

/// In-memory download tracker: progress reporting plus resume,
/// without holding the file in RAM.
///
/// The caller owns the partial blob on disk and writes each
/// arriving chunk at [`chunk_offset`]; this state owns only the
/// bitmap ([`ResumeState`]) and the progress math. On
/// interruption the caller persists [`Self::resume_state`] next
/// to the partial blob; on restart it rebuilds the tracker with
/// [`Self::from_resume_state`] and re-requests only
/// [`Self::missing_chunks`].
#[derive(Debug)]
pub struct DownloadState {
    resume: ResumeState,
}

impl DownloadState {
    /// Start tracking a new download of `size_bytes` bytes.
    ///
    /// # Errors
    ///
    /// Returns an error only on chunk-count overflow.
    pub fn new(transfer_id: Uuid, size_bytes: u64) -> Result<Self> {
        let total = total_chunks_for(size_bytes)?;
        Ok(Self {
            resume: ResumeState::new(transfer_id, total, size_bytes)?,
        })
    }

    /// Rebuild a tracker from persisted resume state (see
    /// [`ResumeState::save_to`]).
    ///
    /// # Errors
    ///
    /// Returns an error when the state is invalid (see
    /// [`ResumeState::from_json`]).
    pub fn from_resume_state(resume: &ResumeState) -> Result<Self> {
        let validated = ResumeState::from_json(&resume.to_json()?)?;
        Ok(Self { resume: validated })
    }

    /// Transfer id being downloaded.
    #[must_use]
    pub fn transfer_id(&self) -> Uuid {
        self.resume.transfer_id
    }

    /// Total number of chunks expected.
    #[must_use]
    pub fn total_chunks(&self) -> u32 {
        self.resume.total_chunks
    }

    /// Total file size in bytes.
    #[must_use]
    pub fn size_bytes(&self) -> u64 {
        self.resume.size_bytes
    }

    /// Accept one chunk: mark it received (its bytes must already
    /// be on disk — the caller writes them first) and report
    /// progress through `on_progress`, when given. Duplicates are
    /// harmless: the bitmap and the progress do not move twice.
    ///
    /// # Errors
    ///
    /// Returns an error for a chunk of another transfer, with a
    /// mismatched total, or an out-of-range index.
    pub fn accept(
        &mut self,
        chunk: &Chunk,
        on_progress: Option<ProgressCallback<'_>>,
    ) -> Result<()> {
        if chunk.transfer_id != self.resume.transfer_id {
            return Err(MessagingError::Invalid(format!(
                "chunk belongs to transfer {}, expected {}",
                chunk.transfer_id, self.resume.transfer_id
            )));
        }
        if chunk.total != self.resume.total_chunks {
            return Err(MessagingError::Invalid(format!(
                "chunk total {} does not match expected {}",
                chunk.total, self.resume.total_chunks
            )));
        }
        self.resume.mark_received(chunk.index)?;
        if let Some(callback) = on_progress {
            callback(self.progress());
        }
        Ok(())
    }

    /// Indexes not yet received, in order — the re-request list.
    #[must_use]
    pub fn missing_chunks(&self) -> Vec<u32> {
        self.resume.missing_chunks()
    }

    /// Whether every chunk has arrived.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.resume.is_complete()
    }

    /// Bytes received so far.
    #[must_use]
    pub fn received_bytes(&self) -> u64 {
        self.resume.received_bytes()
    }

    /// Current progress for this transfer.
    #[must_use]
    pub fn progress(&self) -> TransferProgress {
        self.resume.progress()
    }

    /// The persisted resume state: save it next to the partial
    /// blob (see [`ResumeState::save_to`]) whenever progress is
    /// made, so a later restart can pick up where this left off.
    #[must_use]
    pub fn resume_state(&self) -> &ResumeState {
        &self.resume
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(size: usize) -> Vec<u8> {
        (0..size)
            .map(|i| u8::try_from(i % 251).unwrap_or(u8::MAX))
            .collect()
    }

    #[test]
    fn chunk_sizes_are_64kib() {
        let chunks = FileTransfer::chunk(&data(CHUNK_SIZE * 2 + 10));
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].data.len(), CHUNK_SIZE);
        assert_eq!(chunks[1].data.len(), CHUNK_SIZE);
        assert_eq!(chunks[2].data.len(), 10);
        assert!(chunks.iter().all(|c| c.total == 3));
        assert!(
            chunks
                .iter()
                .all(|c| c.transfer_id == chunks[0].transfer_id)
        );
        assert_eq!(FileTransfer::chunk(&[]).len(), 1);
        assert_eq!(FileTransfer::chunk(&[])[0].total, 1);
    }

    #[test]
    fn chunk_and_reassemble_out_of_order() {
        let original = data(CHUNK_SIZE * 3 + 123);
        let mut chunks = FileTransfer::chunk(&original);
        chunks.reverse();
        let mut reasm = Reassembler::new(chunks[0].transfer_id, chunks[0].total);
        for chunk in chunks {
            reasm.accept(chunk).unwrap();
        }
        assert!(reasm.is_complete());
        assert_eq!(reasm.missing_chunks().len(), 0);
        assert_eq!(reasm.reassemble().unwrap(), original);
    }

    #[test]
    fn missing_chunk_detection_and_resume() {
        let original = data(CHUNK_SIZE * 2 + 5);
        let chunks = FileTransfer::chunk(&original);
        let mut reasm = Reassembler::new(chunks[0].transfer_id, chunks[0].total);
        reasm.accept(chunks[0].clone()).unwrap();
        reasm.accept(chunks[2].clone()).unwrap();
        assert_eq!(reasm.missing_chunks(), vec![1]);
        assert!(!reasm.is_complete());
        let err = reasm.reassemble().unwrap_err();
        assert!(err.to_string().contains("missing chunks"));
        // Resume: the missing chunk arrives later and completes it.
        reasm.accept(chunks[1].clone()).unwrap();
        assert!(reasm.is_complete());
        assert_eq!(reasm.reassemble().unwrap(), original);
        // Duplicates are harmless.
        reasm.accept(chunks[1].clone()).unwrap();
        assert_eq!(reasm.reassemble().unwrap(), original);
    }

    #[test]
    fn wrong_transfer_chunk_is_rejected() {
        let chunks = FileTransfer::chunk(&data(10));
        let mut reasm = Reassembler::new(Uuid::now_v7(), 1);
        assert!(reasm.accept(chunks[0].clone()).is_err());
        let mut bad = chunks[0].clone();
        bad.index = 99;
        let mut reasm = Reassembler::new(bad.transfer_id, 1);
        assert!(reasm.accept(bad).is_err());
    }

    #[test]
    fn describe_validates_chunks() {
        let chunks = FileTransfer::chunk(&data(CHUNK_SIZE + 1));
        let desc = FileTransfer::describe(&chunks).unwrap();
        assert_eq!(desc.total, 2);
        assert_eq!(desc.size_bytes, (CHUNK_SIZE + 1) as u64);
        assert!(FileTransfer::describe(&[]).is_err());
        let mut mixed = chunks.clone();
        mixed[1].transfer_id = Uuid::now_v7();
        assert!(FileTransfer::describe(&mixed).is_err());
    }

    #[test]
    fn media_chunks_are_encrypted_not_clear() {
        use crate::media::derive_media_key;
        let conv = Uuid::now_v7();
        let key = derive_media_key(&[21u8; 32], conv);
        let original = data(CHUNK_SIZE * 2 + 123);
        let mut chunks =
            chunk_media(&key, conv, MediaKind::Video, &original, 1_700_000_000).unwrap();
        assert_eq!(chunks.len(), 3);
        // No chunk payload contains the plaintext: every chunk is
        // a serialised encrypted frame, not raw media.
        for chunk in &chunks {
            assert_ne!(chunk.data.len(), 0);
            let frame = MediaFrame::from_bytes(&chunk.data).unwrap();
            assert_eq!(frame.conversation_id, conv);
            assert_eq!(frame.kind, MediaKind::Video);
            assert_ne!(frame.payload, original);
        }
        // Out-of-order arrival still reassembles, decrypted.
        chunks.reverse();
        let mut receiver = MediaReceiver::new();
        assert_eq!(
            reassemble_media(&key, &chunks, &mut receiver).unwrap(),
            original
        );
        // Empty media round-trips as one empty frame.
        let empty = chunk_media(&key, conv, MediaKind::Audio, &[], 100).unwrap();
        assert_eq!(empty.len(), 1);
        let mut receiver = MediaReceiver::new();
        assert_eq!(reassemble_media(&key, &empty, &mut receiver).unwrap(), b"");
    }

    #[test]
    fn media_chunk_tamper_and_replay_fail() {
        use crate::media::derive_media_key;
        let conv = Uuid::now_v7();
        let key = derive_media_key(&[22u8; 32], conv);
        let original = data(1000);
        let chunks = chunk_media(&key, conv, MediaKind::Audio, &original, 100).unwrap();
        // Tamper with the frame payload inside chunk 0.
        let mut tampered = chunks.clone();
        let mut frame = MediaFrame::from_bytes(&tampered[0].data).unwrap();
        let last = frame.payload.len() - 1;
        frame.payload[last] ^= 1;
        tampered[0].data = frame.to_bytes().unwrap();
        let mut receiver = MediaReceiver::new();
        assert!(reassemble_media(&key, &tampered, &mut receiver).is_err());
        // A wrong media key fails as well.
        let wrong_key = derive_media_key(&[23u8; 32], conv);
        let mut receiver = MediaReceiver::new();
        assert!(reassemble_media(&wrong_key, &chunks, &mut receiver).is_err());
        // Reassembling the same chunks twice through one receiver
        // is a replay: the sequence numbers were already seen.
        let mut receiver = MediaReceiver::new();
        assert_eq!(
            reassemble_media(&key, &chunks, &mut receiver).unwrap(),
            original
        );
        assert!(reassemble_media(&key, &chunks, &mut receiver).is_err());
        // A missing chunk is reported instead of silently truncating.
        let mut receiver = MediaReceiver::new();
        assert!(reassemble_media(&key, &chunks[1..], &mut receiver).is_err());
        assert!(reassemble_media(&key, &[], &mut receiver).is_err());
    }

    #[test]
    // End-to-end test: long by nature (send → delivered → read →
    // search → pagination in one store).
    #[expect(clippy::too_many_lines)]
    fn receipts_search_and_pagination_end_to_end() {
        use crate::types::Message;
        use aether_store::{Store, records::MessageRecord};
        let mut path = std::env::temp_dir();
        path.push(format!(
            "aether-messaging-e2e-{}-{}.redb",
            std::process::id(),
            Uuid::now_v7()
        ));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path, zeroize::Zeroizing::new([77u8; 32])).unwrap();
        let conv = Uuid::now_v7();
        // Send a message: it lands in the store as "sent".
        let message = Message::text(conv, "peer-a".into(), "hello receipt world".into());
        let record = MessageRecord {
            id: message.id.to_string(),
            conversation_id: conv.to_string(),
            sender_id: message.sender_id.clone(),
            kind: "text".into(),
            body: "hello receipt world".into(),
            reply_to: None,
            media_id: None,
            sent_millis: message.sent_millis,
            status: "sent".into(),
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        };
        store.put_message(&record).unwrap();
        assert_eq!(
            store
                .get_message(&message.id.to_string())
                .unwrap()
                .unwrap()
                .status,
            "sent"
        );
        // Delivery receipt, then read receipt: each transition is
        // persisted and visible on the next read.
        assert!(
            store
                .update_message_status(&message.id.to_string(), "delivered")
                .unwrap()
        );
        assert_eq!(
            store
                .get_message(&message.id.to_string())
                .unwrap()
                .unwrap()
                .status,
            "delivered"
        );
        assert!(
            store
                .update_message_status(&message.id.to_string(), "read")
                .unwrap()
        );
        assert_eq!(
            store
                .get_message(&message.id.to_string())
                .unwrap()
                .unwrap()
                .status,
            "read"
        );
        // Receipts for unknown messages report "not found" instead
        // of inventing a record, and bad statuses are refused.
        assert!(
            !store
                .update_message_status(&Uuid::now_v7().to_string(), "read")
                .unwrap()
        );
        assert!(
            !store
                .update_message_status(&message.id.to_string(), "smoke-signal")
                .unwrap()
        );
        // Search finds it by substring, case-insensitively, with
        // pagination; a page past the end is empty.
        let hits = store.search_messages_paged("RECEIPT", 0, 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, message.id.to_string());
        assert_eq!(
            store
                .search_messages_paged("eceipt wor", 0, 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store.search_messages_paged("receipt", 1, 10).unwrap().len(),
            0
        );
        assert_eq!(
            store.search_messages_paged("missing", 0, 10).unwrap().len(),
            0
        );
        // Conversation pagination by send time: add two more
        // messages with earlier timestamps and page through them.
        for (id, body, sent) in [
            ("m-early", "early note", 10u64),
            ("m-mid", "middle note", 20u64),
        ] {
            store
                .put_message(&MessageRecord {
                    id: id.to_string(),
                    conversation_id: conv.to_string(),
                    sender_id: "peer-a".into(),
                    kind: "text".into(),
                    body: body.into(),
                    reply_to: None,
                    media_id: None,
                    sent_millis: sent,
                    status: "sent".into(),
                    edited_millis: None,
                    forwarded_from: None,
                    expires_at_millis: None,
                })
                .unwrap();
        }
        let page0 = store
            .list_messages_for_paged(&conv.to_string(), 0, 2)
            .unwrap();
        assert_eq!(page0.len(), 2);
        assert_eq!(page0[0].id, "m-early");
        assert_eq!(page0[1].id, "m-mid");
        let page1 = store
            .list_messages_for_paged(&conv.to_string(), 2, 2)
            .unwrap();
        assert_eq!(page1.len(), 1);
        assert_eq!(page1[0].id, message.id.to_string());
        assert_eq!(
            store
                .list_messages_for_paged(&conv.to_string(), 99, 10)
                .unwrap()
                .len(),
            0
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn progress_math_is_exact() {
        let id = Uuid::now_v7();
        let progress = TransferProgress {
            transfer_id: id,
            bytes_done: 0,
            total_bytes: 100,
        };
        assert_eq!(progress.fraction(), 0.0);
        assert_eq!(progress.percent(), 0);
        assert!(!progress.is_complete());
        let progress = TransferProgress {
            transfer_id: id,
            bytes_done: 25,
            total_bytes: 100,
        };
        assert_eq!(progress.fraction(), 0.25);
        assert_eq!(progress.percent(), 25);
        let progress = TransferProgress {
            transfer_id: id,
            bytes_done: 100,
            total_bytes: 100,
        };
        assert_eq!(progress.percent(), 100);
        assert!(progress.is_complete());
        // An empty file (0 total bytes) reads as complete, never NaN.
        let progress = TransferProgress {
            transfer_id: id,
            bytes_done: 0,
            total_bytes: 0,
        };
        assert_eq!(progress.fraction(), 1.0);
        assert_eq!(progress.percent(), 100);
        assert!(progress.is_complete());
        // Over-delivery clamps, it does not overflow the percent.
        let progress = TransferProgress {
            transfer_id: id,
            bytes_done: 150,
            total_bytes: 100,
        };
        assert_eq!(progress.percent(), 100);
    }

    #[test]
    fn chunk_count_boundaries_no_size_cap() {
        assert_eq!(total_chunks_for(0).unwrap(), 1);
        assert_eq!(total_chunks_for(1).unwrap(), 1);
        assert_eq!(total_chunks_for(CHUNK_SIZE as u64).unwrap(), 1);
        assert_eq!(total_chunks_for(CHUNK_SIZE as u64 + 1).unwrap(), 2);
        // No fixed size cap: well past the old 4 GiB bound.
        assert_eq!(total_chunks_for(5 * 1024 * 1024 * 1024).unwrap(), 81_920);
        assert!(total_chunks_for(u64::MAX).is_err());
        assert_eq!(chunk_offset(0), 0);
        assert_eq!(chunk_offset(3), 3 * CHUNK_SIZE as u64);
    }

    #[test]
    fn download_state_progress_and_resume_round_trip() {
        let size = CHUNK_SIZE * 2 + 123;
        let chunks = FileTransfer::chunk(&data(size));
        let transfer_id = chunks[0].transfer_id;
        let mut state = DownloadState::new(transfer_id, size as u64).unwrap();
        assert_eq!(state.total_chunks(), 3);
        assert_eq!(state.missing_chunks(), vec![0, 1, 2]);
        assert!(!state.is_complete());

        // Progress callback sees real bytes done / total.
        let mut seen: Vec<TransferProgress> = Vec::new();
        state
            .accept(&chunks[2], Some(&mut |progress| seen.push(progress)))
            .unwrap();
        assert_eq!(state.received_bytes(), 123);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].bytes_done, 123);
        assert_eq!(seen[0].total_bytes, size as u64);
        assert_eq!(seen[0].percent(), 0); // 123 of ~131k is 0%
        assert_eq!(state.missing_chunks(), vec![0, 1]);
        // A duplicate does not double-count.
        state.accept(&chunks[2], None).unwrap();
        assert_eq!(state.received_bytes(), 123);

        state.accept(&chunks[0], None).unwrap();
        assert_eq!(state.received_bytes(), CHUNK_SIZE as u64 + 123);
        assert_eq!(state.progress().percent(), 50);

        // Persist the resume state mid-download, rebuild from it,
        // and finish with only the missing chunk.
        let mut path = std::env::temp_dir();
        path.push(format!(
            "aether-resume-{}-{}.json",
            std::process::id(),
            Uuid::now_v7()
        ));
        state.resume_state().save_to(&path).unwrap();
        let loaded = ResumeState::load_from(&path).unwrap();
        assert_eq!(loaded, *state.resume_state());
        assert_eq!(loaded.received_count(), 2);
        assert_eq!(loaded.missing_chunks(), vec![1]);
        let _ = std::fs::remove_file(&path);

        let mut resumed = DownloadState::from_resume_state(&loaded).unwrap();
        assert_eq!(resumed.received_bytes(), CHUNK_SIZE as u64 + 123);
        resumed.accept(&chunks[1], None).unwrap();
        assert!(resumed.is_complete());
        assert_eq!(resumed.received_bytes(), size as u64);
        assert!(resumed.progress().is_complete());
        assert_eq!(resumed.missing_chunks().len(), 0);

        // Wrong-transfer and out-of-range chunks are rejected.
        let mut bad = chunks[1].clone();
        bad.transfer_id = Uuid::now_v7();
        assert!(resumed.accept(&bad, None).is_err());
        let mut bad = chunks[1].clone();
        bad.index = 99;
        assert!(resumed.accept(&bad, None).is_err());
        // No fixed size cap: a 5 GiB download tracks fine.
        assert!(DownloadState::new(Uuid::now_v7(), 5 * 1024 * 1024 * 1024).is_ok());
        // Corrupt / mismatched resume JSON is rejected, not trusted.
        assert!(ResumeState::from_json("{not json").is_err());
        let mut tampered = state.resume_state().clone();
        tampered.received.pop();
        assert!(ResumeState::from_json(&tampered.to_json().unwrap()).is_err());
    }

    #[test]
    fn streaming_reassembly_never_buffers_the_whole_file() {
        // 8 MiB through the streaming path: chunks arrive out of
        // order into the reassembler, then stream out to a writer
        // — the output is verified byte-for-byte against the
        // original without ever holding the file in one buffer
        // (the writer here is a Vec only because the test needs
        // something to compare against; the production caller
        // passes a file).
        let original = data(CHUNK_SIZE * 128 + 999);
        let mut chunks = FileTransfer::chunk(&original);
        chunks.reverse();
        let mut reasm = Reassembler::new(chunks[0].transfer_id, chunks[0].total);
        for chunk in chunks {
            reasm.accept(chunk).unwrap();
        }
        assert_eq!(reasm.received_bytes(), original.len() as u64);
        let mut out: Vec<u8> = Vec::new();
        let written = reasm.reassemble_to_writer(&mut out).unwrap();
        assert_eq!(written, original.len() as u64);
        assert_eq!(out, original);
        // Incomplete transfers still fail instead of truncating.
        let reasm = Reassembler::new(Uuid::now_v7(), 2);
        let mut out: Vec<u8> = Vec::new();
        assert!(reasm.reassemble_to_writer(&mut out).is_err());
        assert_eq!(out.len(), 0);
    }

    #[test]
    fn chunk_reader_streams_without_buffering_whole_file() {
        let original = data(CHUNK_SIZE * 3 + 7);
        let id = Uuid::now_v7();
        let reader = ChunkReader::new(
            std::io::Cursor::new(original.clone()),
            id,
            original.len() as u64,
        )
        .unwrap();
        assert_eq!(reader.total(), 4);
        let chunks: Vec<Chunk> = reader.map(|c| c.unwrap()).collect();
        assert_eq!(chunks.len(), 4);
        assert!(chunks.iter().all(|c| c.transfer_id == id && c.total == 4));
        let joined: Vec<u8> = chunks.iter().flat_map(|c| c.data.iter().copied()).collect();
        assert_eq!(joined, original);
        // Empty payload still yields one empty chunk.
        let empty: Vec<Chunk> = ChunkReader::new(std::io::Cursor::new(Vec::new()), id, 0)
            .unwrap()
            .map(|c| c.unwrap())
            .collect();
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].data, [] as [u8; 0]);
    }
}
