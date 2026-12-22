//! Content index for file transfer: knowing what we already
//! have, who else has it, and how to split the rest.
//!
//! Four pure pieces, no I/O and no transport — the transfer
//! layer wires them to disk and frames:
//!
//! - [`ContentIndex`]: an in-memory `BLAKE3 hash -> blob`
//!   index. Every blob is a serialisable [`BlobRecord`]
//!   (size, chunk shape, have-bitmap, optional name / MIME /
//!   opaque local locator), so the whole index persists as
//!   one validated JSON snapshot
//!   ([`ContentIndex::to_json`] / [`ContentIndex::from_json`]).
//!   Re-inserting a known hash *merges* (bitmaps union), so
//!   a partial download and a later complete copy of the
//!   same content converge instead of duplicating.
//! - Already-have lookup: [`ContentIndex::already_have`]
//!   answers complete / partial (with the exact missing
//!   ranges) / absent for a hash, and
//!   [`ContentIndex::already_have_bytes`] hashes first —
//!   the check that lets a receiver skip re-downloading
//!   content it already holds under any name.
//! - Holder advertisements: a [`HolderAdvertisementPayload`]
//!   ("I hold these chunks of this hash until T") carried
//!   as a [`SignedHolderAdvertisement`], hybrid-signed by
//!   the holder's identity over canonical domain-separated
//!   bytes, exactly like `trust::DeviceCredential`. A
//!   [`HolderIndex`] keeps the newest verified ad per
//!   (hash, holder) and prunes expired ones. Signature
//!   verification is the caller's gate before insertion —
//!   the insert method is named `insert_verified` so that
//!   contract cannot be skipped by accident.
//! - Multi-source planner: [`plan_multi_source`] splits the
//!   locally-missing chunks across holders by their
//!   bitmaps. Rarest chunks are placed first (so a chunk
//!   only one holder has is never crowded out by per-holder
//!   caps), each chunk goes to the least-loaded eligible
//!   holder (weight-aware), and the result is coalesced
//!   back into per-holder ranges plus the ranges nobody
//!   could serve. Deterministic: same inputs, same plan.
//! - Destination naming: [`plan_destination_name`] picks a
//!   collision-free file name in a destination listing —
//!   `name.ext`, then `name (1).ext`, `name (2).ext`, … —
//!   continuing an existing `(n)` suffix instead of
//!   stacking `(1) (1)`, and reducing any supplied path to
//!   a safe basename first.
//!
//! Chunk shape follows `transfer`: 64 KiB chunks by default
//! ([`DEFAULT_CONTENT_CHUNK_SIZE`]), and an empty blob still
//! has one (empty) chunk, so `total_chunks` always agrees
//! with `transfer::total_chunks_for`. The chunk size is
//! stored per record rather than assumed, so blobs chunked
//! differently never silently mix: merging records whose
//! size or chunk size disagree is an error, not a guess.
//!
//! Honest limits: the index records what this device
//! believes it holds — a locator whose file was deleted
//! behind its back reads as "have" until the caller
//! re-verifies (`BlobRecord` carries no bytes). A holder
//! ad proves the holder *claimed* those chunks at issue
//! time; only the whole-blob BLAKE3 check at the end of a
//! transfer proves the bytes were right.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use aether_crypto::Identity;
use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};

/// Snapshot format version for [`ContentIndexSnapshot`].
pub const CONTENT_INDEX_VERSION: u32 = 1;
/// Holder-advertisement payload version.
pub const HOLDER_AD_VERSION: u32 = 1;
/// Custom-frame kind a signed holder ad travels under.
pub const HOLDER_AD_FRAME_KIND: &str = "content_holder_ad";
/// Default chunk size, matching `transfer::CHUNK_SIZE`.
pub const DEFAULT_CONTENT_CHUNK_SIZE: u32 = 64 * 1024;
/// Most blob records one index holds. Beyond this, new
/// hashes are refused rather than evicting a record whose
/// "already have" answer a pending transfer relies on.
pub const MAX_CONTENT_INDEX_RECORDS: usize = 100_000;
/// Longest blob display name a record carries.
pub const MAX_BLOB_NAME_LEN: usize = 512;
/// Longest holder id an advertisement carries.
pub const MAX_HOLDER_ID_LEN: usize = 128;
/// Most holders tracked per blob in a [`HolderIndex`].
pub const MAX_HOLDERS_PER_BLOB: usize = 64;
/// Longest validity window a holder ad may claim.
pub const MAX_HOLDER_AD_TTL_MILLIS: u64 = 24 * 60 * 60 * 1000;
/// How far ahead of our clock an ad may be issued.
pub const HOLDER_AD_FUTURE_SKEW_MILLIS: u64 = 5 * 60 * 1000;

const HOLDER_AD_DOMAIN: &[u8] = b"aether content holder ad v1";

/// Errors from the content index, holder ads and planner.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ContentIndexError {
    /// A hash string was not 64 hex characters.
    #[error("invalid blake3 hash: {0}")]
    InvalidHash(String),
    /// A record / payload / bitmap shape was inconsistent.
    #[error("invalid content record: {0}")]
    Invalid(String),
    /// Same hash, disagreeing size or chunk shape.
    #[error("conflicting record for {hash}: {detail}")]
    Conflict {
        /// Hash the conflict is about, hex.
        hash: String,
        /// What disagreed.
        detail: String,
    },
    /// A bounded collection is full.
    #[error("content index capacity exceeded: {0}")]
    Capacity(String),
}

fn invalid(detail: impl Into<String>) -> ContentIndexError {
    ContentIndexError::Invalid(detail.into())
}

/// Chunks a blob of `size_bytes` needs at `chunk_size`
/// (empty blob = one empty chunk, like `transfer`).
///
/// # Errors
/// On a zero chunk size or a chunk count past `u32`.
pub fn content_total_chunks(size_bytes: u64, chunk_size: u32) -> Result<u32, ContentIndexError> {
    if chunk_size == 0 {
        return Err(invalid("chunk size is zero"));
    }
    let total = if size_bytes == 0 {
        1
    } else {
        size_bytes.div_ceil(u64::from(chunk_size))
    };
    u32::try_from(total).map_err(|_| invalid(format!("{size_bytes} bytes needs too many chunks")))
}

/// A BLAKE3 content hash: the index key. Serialises as its
/// 64-character lowercase hex form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentHash([u8; 32]);

impl ContentHash {
    /// Hash `data` with BLAKE3.
    #[must_use]
    pub fn of_bytes(data: &[u8]) -> Self {
        Self(*blake3::hash(data).as_bytes())
    }

    /// Wrap raw digest bytes.
    #[must_use]
    pub const fn from_digest(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase hex form (the wire / storage spelling).
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    /// Parse a 64-character hex hash (either case; stored
    /// canonically, so lookups never miss on case).
    ///
    /// # Errors
    /// On any other length or a non-hex character.
    pub fn parse_hex(text: &str) -> Result<Self, ContentIndexError> {
        let bytes = hex_decode(text)
            .filter(|b| b.len() == 32)
            .ok_or_else(|| ContentIndexError::InvalidHash(text.to_string()))?;
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&bytes);
        Ok(Self(digest))
    }

    /// Whether `data` is exactly the content this hash names.
    #[must_use]
    pub fn matches(&self, data: &[u8]) -> bool {
        Self::of_bytes(data) == *self
    }
}

impl std::fmt::Display for ContentHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for ContentHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for ContentHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse_hex(&text).map_err(serde::de::Error::custom)
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// Inclusive chunk-index span `[start, end_inclusive]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkSpan {
    /// First chunk index.
    pub start: u32,
    /// Last chunk index (inclusive).
    pub end_inclusive: u32,
}

impl ChunkSpan {
    /// A span, or `None` when it is empty (`start > end`).
    #[must_use]
    pub const fn new(start: u32, end_inclusive: u32) -> Option<Self> {
        if start > end_inclusive {
            None
        } else {
            Some(Self {
                start,
                end_inclusive,
            })
        }
    }

    /// Number of chunks in the span.
    #[must_use]
    pub const fn len(&self) -> u32 {
        self.end_inclusive - self.start + 1
    }

    /// Always false for a constructed span; present so
    /// `len` never stands alone.
    #[allow(clippy::unused_self)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Byte range `[start, end_exclusive)` this span covers
    /// in a blob of `size_bytes` chunked at `chunk_size`;
    /// the final chunk is clamped to the blob size.
    #[must_use]
    pub fn byte_range(&self, size_bytes: u64, chunk_size: u32) -> ByteRange {
        let start = u64::from(self.start) * u64::from(chunk_size);
        let end = (u64::from(self.end_inclusive) + 1) * u64::from(chunk_size);
        ByteRange {
            start: start.min(size_bytes),
            end_exclusive: end.min(size_bytes),
        }
    }
}

/// Half-open byte range `[start, end_exclusive)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteRange {
    /// First byte.
    pub start: u64,
    /// One past the last byte.
    pub end_exclusive: u64,
}

impl ByteRange {
    /// Number of bytes in the range.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.end_exclusive.saturating_sub(self.start)
    }

    /// Whether the range covers no bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.end_exclusive <= self.start
    }
}

/// Which chunks of a blob are present: one bit per chunk,
/// packed into `u64` words. Serialisable as-is; methods
/// stay panic-free on a malformed (hand-edited / hostile)
/// bitmap, and [`ChunkBitmap::validate`] is the strict gate
/// record loading runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkBitmap {
    /// Total chunks the bitmap describes.
    pub total_chunks: u32,
    /// Packed bits, little-endian bit order per word.
    pub words: Vec<u64>,
}

impl ChunkBitmap {
    /// Nothing present.
    #[must_use]
    pub fn empty(total_chunks: u32) -> Self {
        Self {
            total_chunks,
            words: vec![0; word_count(total_chunks)],
        }
    }

    /// Everything present.
    #[must_use]
    pub fn full(total_chunks: u32) -> Self {
        let mut bitmap = Self::empty(total_chunks);
        bitmap.words.fill(u64::MAX);
        bitmap.mask_excess();
        bitmap
    }

    /// Build from per-chunk booleans (`true` = present).
    #[must_use]
    pub fn from_bools(present: &[bool]) -> Self {
        let total = u32::try_from(present.len()).unwrap_or(u32::MAX);
        let mut bitmap = Self::empty(total);
        for (index, have) in present.iter().enumerate() {
            if *have {
                let _ = bitmap.set(u32::try_from(index).unwrap_or(u32::MAX));
            }
        }
        bitmap
    }

    /// Strict shape check: exact word count, no bits set
    /// past `total_chunks`.
    ///
    /// # Errors
    /// On either inconsistency.
    pub fn validate(&self) -> Result<(), ContentIndexError> {
        if self.words.len() != word_count(self.total_chunks) {
            return Err(invalid(format!(
                "bitmap of {} words for {} chunks",
                self.words.len(),
                self.total_chunks
            )));
        }
        let excess = self.total_chunks % 64;
        if excess != 0
            && let Some(last) = self.words.last()
            && last >> excess != 0
        {
            return Err(invalid("bitmap has bits set past total_chunks"));
        }
        Ok(())
    }

    /// Whether chunk `index` is present (`false` out of
    /// range — never a panic on a stale bitmap).
    #[must_use]
    pub fn get(&self, index: u32) -> bool {
        if index >= self.total_chunks {
            return false;
        }
        self.words
            .get(usize::try_from(index / 64).unwrap_or(usize::MAX))
            .is_some_and(|word| word >> (index % 64) & 1 == 1)
    }

    /// Mark chunk `index` present. Returns whether it was
    /// newly set (`false` if already present or out of
    /// range).
    pub fn set(&mut self, index: u32) -> bool {
        if index >= self.total_chunks || self.get(index) {
            return false;
        }
        if let Some(word) = self
            .words
            .get_mut(usize::try_from(index / 64).unwrap_or(usize::MAX))
        {
            *word |= 1_u64 << (index % 64);
            true
        } else {
            false
        }
    }

    /// Mark every chunk in `span` present; returns how
    /// many were newly set.
    pub fn set_span(&mut self, span: ChunkSpan) -> u32 {
        let mut newly = 0;
        for index in span.start..=span.end_inclusive {
            if self.set(index) {
                newly += 1;
            }
        }
        newly
    }

    /// Chunks present.
    #[must_use]
    pub fn count(&self) -> u32 {
        // Mask excess bits defensively: a malformed bitmap
        // must not over-report what we hold.
        let mut total = 0_u32;
        for (word_index, word) in self.words.iter().enumerate() {
            let base = u32::try_from(word_index).unwrap_or(u32::MAX) * 64;
            let bits = if base + 64 <= self.total_chunks {
                *word
            } else if base < self.total_chunks {
                word & ((1_u64 << (self.total_chunks - base)) - 1)
            } else {
                0
            };
            total += bits.count_ones();
        }
        total
    }

    /// Whether every chunk is present.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.count() == self.total_chunks
    }

    /// Missing chunks as coalesced spans, in order.
    #[must_use]
    pub fn missing_spans(&self) -> Vec<ChunkSpan> {
        spans_where(self.total_chunks, |index| !self.get(index))
    }

    /// Present chunks as coalesced spans, in order.
    #[must_use]
    pub fn present_spans(&self) -> Vec<ChunkSpan> {
        spans_where(self.total_chunks, |index| self.get(index))
    }

    /// Union `other` into `self` (same chunk count only).
    ///
    /// # Errors
    /// When the chunk counts disagree.
    pub fn union(&mut self, other: &Self) -> Result<(), ContentIndexError> {
        if self.total_chunks != other.total_chunks {
            return Err(invalid(format!(
                "bitmap union of {} and {} chunks",
                self.total_chunks, other.total_chunks
            )));
        }
        if self.words.len() != word_count(self.total_chunks) {
            self.words.resize(word_count(self.total_chunks), 0);
        }
        for (word, other_word) in self.words.iter_mut().zip(&other.words) {
            *word |= other_word;
        }
        self.mask_excess();
        Ok(())
    }

    fn mask_excess(&mut self) {
        let excess = self.total_chunks % 64;
        if excess != 0
            && let Some(last) = self.words.last_mut()
        {
            *last &= (1_u64 << excess) - 1;
        }
    }
}

fn word_count(total_chunks: u32) -> usize {
    usize::try_from(total_chunks.div_ceil(64)).unwrap_or(usize::MAX)
}

fn spans_where(total_chunks: u32, mut wanted: impl FnMut(u32) -> bool) -> Vec<ChunkSpan> {
    let mut spans = Vec::new();
    let mut start: Option<u32> = None;
    for index in 0..total_chunks {
        if wanted(index) {
            if start.is_none() {
                start = Some(index);
            }
        } else if let Some(s) = start.take() {
            spans.push(ChunkSpan {
                start: s,
                end_inclusive: index - 1,
            });
        }
    }
    if let Some(s) = start {
        spans.push(ChunkSpan {
            start: s,
            end_inclusive: total_chunks - 1,
        });
    }
    spans
}

fn coalesce(mut indexes: Vec<u32>) -> Vec<ChunkSpan> {
    indexes.sort_unstable();
    indexes.dedup();
    let mut spans: Vec<ChunkSpan> = Vec::new();
    for index in indexes {
        match spans.last_mut() {
            Some(last) if index == last.end_inclusive + 1 => {
                last.end_inclusive = index;
            }
            _ => spans.push(ChunkSpan {
                start: index,
                end_inclusive: index,
            }),
        }
    }
    spans
}

/// One indexed blob: identity (hash), shape (size / chunk
/// size / chunk count), what we hold (bitmap) and optional
/// display / locator metadata. Plain serialisable data —
/// this is the persisted form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRecord {
    /// BLAKE3 of the whole blob.
    pub hash: ContentHash,
    /// Blob size in bytes.
    pub size_bytes: u64,
    /// Chunk size the bitmap indexes by.
    pub chunk_size: u32,
    /// Chunks in the blob; always agrees with size/chunk.
    pub total_chunks: u32,
    /// Chunks held locally.
    pub have: ChunkBitmap,
    /// Display file name, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// MIME type hint, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// Opaque local locator (path / store key) the caller
    /// resolves; this module never touches the filesystem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locator: Option<String>,
    /// When first indexed, Unix millis.
    pub added_millis: u64,
    /// When last confirmed / touched, Unix millis.
    pub last_seen_millis: u64,
    /// Pinned blobs are exempt from caller-side eviction.
    #[serde(default)]
    pub pinned: bool,
}

impl BlobRecord {
    /// A record holding nothing yet.
    ///
    /// # Errors
    /// On a bad chunk shape or an over-long name.
    pub fn new(
        hash: ContentHash,
        size_bytes: u64,
        chunk_size: u32,
        name: Option<String>,
        mime: Option<String>,
        now_millis: u64,
    ) -> Result<Self, ContentIndexError> {
        let total_chunks = content_total_chunks(size_bytes, chunk_size)?;
        let record = Self {
            hash,
            size_bytes,
            chunk_size,
            total_chunks,
            have: ChunkBitmap::empty(total_chunks),
            name,
            mime,
            locator: None,
            added_millis: now_millis,
            last_seen_millis: now_millis,
            pinned: false,
        };
        record.validate()?;
        Ok(record)
    }

    /// A complete record for bytes in hand: hashes them,
    /// marks every chunk present.
    ///
    /// # Errors
    /// On an over-long name (chunk shape cannot fail at
    /// the default size for in-memory data).
    pub fn for_bytes(
        data: &[u8],
        name: Option<String>,
        mime: Option<String>,
        now_millis: u64,
    ) -> Result<Self, ContentIndexError> {
        let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let mut record = Self::new(
            ContentHash::of_bytes(data),
            size,
            DEFAULT_CONTENT_CHUNK_SIZE,
            name,
            mime,
            now_millis,
        )?;
        record.have = ChunkBitmap::full(record.total_chunks);
        Ok(record)
    }

    /// Strict shape check run on load and insert.
    ///
    /// # Errors
    /// On chunk-shape disagreement, a malformed bitmap,
    /// or over-long / control-character metadata.
    pub fn validate(&self) -> Result<(), ContentIndexError> {
        if self.total_chunks != content_total_chunks(self.size_bytes, self.chunk_size)? {
            return Err(invalid(format!(
                "{} chunks does not match {} bytes at {}",
                self.total_chunks, self.size_bytes, self.chunk_size
            )));
        }
        if self.have.total_chunks != self.total_chunks {
            return Err(invalid("bitmap chunk count disagrees with record"));
        }
        self.have.validate()?;
        for (label, value) in [
            ("name", &self.name),
            ("mime", &self.mime),
            ("locator", &self.locator),
        ] {
            if let Some(value) = value
                && (value.len() > MAX_BLOB_NAME_LEN || value.chars().any(char::is_control))
            {
                return Err(invalid(format!("blob {label} out of shape")));
            }
        }
        Ok(())
    }

    /// Whether every chunk is held locally.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.have.is_complete()
    }

    /// Bytes held locally (final chunk counts its real,
    /// possibly short, length).
    #[must_use]
    pub fn have_bytes(&self) -> u64 {
        self.have
            .present_spans()
            .iter()
            .map(|span| span.byte_range(self.size_bytes, self.chunk_size).len())
            .sum()
    }

    /// Missing chunks as coalesced spans.
    #[must_use]
    pub fn missing_spans(&self) -> Vec<ChunkSpan> {
        self.have.missing_spans()
    }
}

/// What an insert did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    /// Hash was new to the index.
    Inserted,
    /// Hash was known; bitmaps/metadata merged.
    Merged {
        /// The merge completed the blob.
        became_complete: bool,
    },
}

/// Already-have answer for one hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlreadyHave {
    /// Complete / partial / absent.
    pub state: AlreadyHaveState,
    /// Chunks held (0 when absent).
    pub have_chunks: u32,
    /// Chunks in the blob (0 when absent).
    pub total_chunks: u32,
    /// Exact missing spans (empty when complete/absent).
    pub missing_spans: Vec<ChunkSpan>,
}

/// Coarse already-have state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlreadyHaveState {
    /// Every chunk held: skip the transfer entirely.
    Complete,
    /// Some chunks held: fetch only `missing_spans`.
    Partial,
    /// Nothing indexed under this hash.
    Absent,
}

impl AlreadyHave {
    /// Whether the transfer can be skipped outright.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.state, AlreadyHaveState::Complete)
    }
}

/// Serialisable snapshot of a [`ContentIndex`]: the
/// persisted form, validated as a whole on load.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentIndexSnapshot {
    /// [`CONTENT_INDEX_VERSION`] at write time.
    pub version: u32,
    /// Records, sorted by hash for stable diffs.
    pub records: Vec<BlobRecord>,
}

/// In-memory `hash -> blob` index. Deterministic
/// iteration (hash order); persistence goes through the
/// validated snapshot so a corrupt file can never load
/// into a half-trusted index.
#[derive(Clone, Debug, Default)]
pub struct ContentIndex {
    records: BTreeMap<ContentHash, BlobRecord>,
}

impl ContentIndex {
    /// An empty index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the index is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Record for `hash`, if indexed.
    #[must_use]
    pub fn get(&self, hash: &ContentHash) -> Option<&BlobRecord> {
        self.records.get(hash)
    }

    /// Every record, in hash order.
    pub fn records(&self) -> impl Iterator<Item = &BlobRecord> {
        self.records.values()
    }

    /// Insert or merge a record. Merging unions the
    /// bitmaps, keeps the earliest `added_millis`, the
    /// latest `last_seen_millis`, fills missing metadata
    /// (a present locator is replaced by a newer one),
    /// and ORs `pinned`.
    ///
    /// # Errors
    /// On a malformed record, a same-hash record whose
    /// size / chunk size disagree (two different blobs
    /// claiming one hash — never silently merged), or a
    /// full index meeting a new hash.
    pub fn insert(&mut self, record: BlobRecord) -> Result<InsertOutcome, ContentIndexError> {
        record.validate()?;
        match self.records.get_mut(&record.hash) {
            None => {
                if self.records.len() >= MAX_CONTENT_INDEX_RECORDS {
                    return Err(ContentIndexError::Capacity(format!(
                        "{MAX_CONTENT_INDEX_RECORDS} records"
                    )));
                }
                self.records.insert(record.hash, record);
                Ok(InsertOutcome::Inserted)
            }
            Some(existing) => {
                if existing.size_bytes != record.size_bytes
                    || existing.chunk_size != record.chunk_size
                {
                    return Err(ContentIndexError::Conflict {
                        hash: record.hash.to_hex(),
                        detail: format!(
                            "have {} bytes at chunk {}, got {} at {}",
                            existing.size_bytes,
                            existing.chunk_size,
                            record.size_bytes,
                            record.chunk_size
                        ),
                    });
                }
                let was_complete = existing.is_complete();
                existing.have.union(&record.have)?;
                existing.added_millis = existing.added_millis.min(record.added_millis);
                existing.last_seen_millis = existing.last_seen_millis.max(record.last_seen_millis);
                if existing.name.is_none() {
                    existing.name = record.name;
                }
                if existing.mime.is_none() {
                    existing.mime = record.mime;
                }
                if record.locator.is_some() {
                    existing.locator = record.locator;
                }
                existing.pinned |= record.pinned;
                Ok(InsertOutcome::Merged {
                    became_complete: !was_complete && existing.is_complete(),
                })
            }
        }
    }

    /// Remove and return the record for `hash`.
    pub fn remove(&mut self, hash: &ContentHash) -> Option<BlobRecord> {
        self.records.remove(hash)
    }

    /// Mark one chunk of an indexed blob present (its
    /// bytes are durably stored — call only then, exactly
    /// like `transfer::ResumeState::mark_received`).
    /// Returns whether the chunk was newly marked.
    ///
    /// # Errors
    /// When the hash is not indexed or the index is out
    /// of range.
    pub fn mark_chunk(
        &mut self,
        hash: &ContentHash,
        index: u32,
        now_millis: u64,
    ) -> Result<bool, ContentIndexError> {
        let record = self
            .records
            .get_mut(hash)
            .ok_or_else(|| invalid(format!("mark_chunk for unindexed {hash}")))?;
        if index >= record.total_chunks {
            return Err(invalid(format!(
                "chunk {index} out of range for {} chunks",
                record.total_chunks
            )));
        }
        record.last_seen_millis = record.last_seen_millis.max(now_millis);
        Ok(record.have.set(index))
    }

    /// Already-have lookup by hash.
    #[must_use]
    pub fn already_have(&self, hash: &ContentHash) -> AlreadyHave {
        match self.records.get(hash) {
            None => AlreadyHave {
                state: AlreadyHaveState::Absent,
                have_chunks: 0,
                total_chunks: 0,
                missing_spans: Vec::new(),
            },
            Some(record) => AlreadyHave {
                state: if record.is_complete() {
                    AlreadyHaveState::Complete
                } else {
                    AlreadyHaveState::Partial
                },
                have_chunks: record.have.count(),
                total_chunks: record.total_chunks,
                missing_spans: record.missing_spans(),
            },
        }
    }

    /// Already-have lookup for bytes in hand (hashes them
    /// first): the dedup check before storing a duplicate.
    #[must_use]
    pub fn already_have_bytes(&self, data: &[u8]) -> AlreadyHave {
        self.already_have(&ContentHash::of_bytes(data))
    }

    /// The validated snapshot form.
    #[must_use]
    pub fn to_snapshot(&self) -> ContentIndexSnapshot {
        ContentIndexSnapshot {
            version: CONTENT_INDEX_VERSION,
            records: self.records.values().cloned().collect(),
        }
    }

    /// Rebuild from a snapshot, validating every record
    /// and rejecting duplicate hashes outright (a snapshot
    /// is written from a map, so a duplicate means the
    /// file was tampered with or corrupted).
    ///
    /// # Errors
    /// On a wrong version, any malformed record, a
    /// duplicate hash, or an over-cap snapshot.
    pub fn from_snapshot(snapshot: ContentIndexSnapshot) -> Result<Self, ContentIndexError> {
        if snapshot.version != CONTENT_INDEX_VERSION {
            return Err(invalid(format!(
                "content index version {}",
                snapshot.version
            )));
        }
        if snapshot.records.len() > MAX_CONTENT_INDEX_RECORDS {
            return Err(ContentIndexError::Capacity(format!(
                "{} records in snapshot",
                snapshot.records.len()
            )));
        }
        let mut index = Self::new();
        for record in snapshot.records {
            record.validate()?;
            if index.records.insert(record.hash, record).is_some() {
                return Err(invalid("duplicate hash in content index snapshot"));
            }
        }
        Ok(index)
    }

    /// Serialise to JSON for storage.
    ///
    /// # Errors
    /// Only if serialisation itself fails (plain data;
    /// the error exists for caller chaining).
    pub fn to_json(&self) -> Result<String, ContentIndexError> {
        serde_json::to_string(&self.to_snapshot())
            .map_err(|e| invalid(format!("serialise content index: {e}")))
    }

    /// Parse JSON written by [`Self::to_json`], with full
    /// snapshot validation.
    ///
    /// # Errors
    /// On malformed JSON or any snapshot inconsistency.
    pub fn from_json(json: &str) -> Result<Self, ContentIndexError> {
        let snapshot: ContentIndexSnapshot =
            serde_json::from_str(json).map_err(|e| invalid(format!("parse content index: {e}")))?;
        Self::from_snapshot(snapshot)
    }
}

/// The signed-over part of a holder advertisement: "this
/// holder has these chunks of this blob, until expiry".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderAdvertisementPayload {
    /// [`HOLDER_AD_VERSION`].
    pub version: u32,
    /// Blob being advertised.
    pub hash: ContentHash,
    /// Blob size in bytes.
    pub size_bytes: u64,
    /// Chunk size the bitmap indexes by.
    pub chunk_size: u32,
    /// Chunks in the blob.
    pub total_chunks: u32,
    /// Chunks the holder claims.
    pub have: ChunkBitmap,
    /// Holder id (peer / device id, caller's namespace).
    pub holder_id: String,
    /// Issue time, Unix millis.
    pub issued_millis: u64,
    /// Expiry time, Unix millis (exclusive).
    pub expires_millis: u64,
    /// Per-holder sequence; newer ads replace older ones.
    pub seq: u64,
}

impl HolderAdvertisementPayload {
    /// Advertise what a local record holds. `ttl_millis`
    /// is capped at [`MAX_HOLDER_AD_TTL_MILLIS`].
    ///
    /// # Errors
    /// On a malformed record, an out-of-shape holder id,
    /// or a zero TTL.
    pub fn from_record(
        record: &BlobRecord,
        holder_id: &str,
        issued_millis: u64,
        ttl_millis: u64,
        seq: u64,
    ) -> Result<Self, ContentIndexError> {
        record.validate()?;
        if ttl_millis == 0 {
            return Err(invalid("holder ad ttl is zero"));
        }
        let payload = Self {
            version: HOLDER_AD_VERSION,
            hash: record.hash,
            size_bytes: record.size_bytes,
            chunk_size: record.chunk_size,
            total_chunks: record.total_chunks,
            have: record.have.clone(),
            holder_id: holder_id.to_string(),
            issued_millis,
            expires_millis: issued_millis.saturating_add(ttl_millis.min(MAX_HOLDER_AD_TTL_MILLIS)),
            seq,
        };
        payload.validate()?;
        Ok(payload)
    }

    /// Strict shape check (signature aside).
    ///
    /// # Errors
    /// On a wrong version, chunk-shape disagreement, a
    /// malformed bitmap, an out-of-shape holder id, or an
    /// empty / over-long validity window.
    pub fn validate(&self) -> Result<(), ContentIndexError> {
        if self.version != HOLDER_AD_VERSION {
            return Err(invalid(format!("holder ad version {}", self.version)));
        }
        if self.total_chunks != content_total_chunks(self.size_bytes, self.chunk_size)? {
            return Err(invalid("holder ad chunk shape disagrees with size"));
        }
        if self.have.total_chunks != self.total_chunks {
            return Err(invalid("holder ad bitmap chunk count disagrees"));
        }
        self.have.validate()?;
        if self.holder_id.is_empty()
            || self.holder_id.len() > MAX_HOLDER_ID_LEN
            || self.holder_id.chars().any(char::is_control)
        {
            return Err(invalid("holder id out of shape"));
        }
        if self.expires_millis <= self.issued_millis
            || self.expires_millis - self.issued_millis > MAX_HOLDER_AD_TTL_MILLIS
        {
            return Err(invalid("holder ad validity window out of shape"));
        }
        Ok(())
    }

    /// Whether the ad is inside its window at
    /// `now_millis`, tolerating bounded future skew on
    /// the issue time.
    #[must_use]
    pub fn is_fresh(&self, now_millis: u64) -> bool {
        self.issued_millis <= now_millis.saturating_add(HOLDER_AD_FUTURE_SKEW_MILLIS)
            && now_millis < self.expires_millis
    }

    /// Canonical bytes the signature covers: domain
    /// separated, every variable field length-prefixed,
    /// bitmap words verbatim.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = HOLDER_AD_DOMAIN.to_vec();
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(self.hash.as_bytes());
        out.extend_from_slice(&self.size_bytes.to_be_bytes());
        out.extend_from_slice(&self.chunk_size.to_be_bytes());
        out.extend_from_slice(&self.total_chunks.to_be_bytes());
        out.extend_from_slice(
            &u32::try_from(self.holder_id.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(self.holder_id.as_bytes());
        out.extend_from_slice(
            &u32::try_from(self.have.words.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for word in &self.have.words {
            out.extend_from_slice(&word.to_be_bytes());
        }
        out.extend_from_slice(&self.issued_millis.to_be_bytes());
        out.extend_from_slice(&self.expires_millis.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out
    }
}

/// A holder advertisement with its hybrid signature and
/// the signer's identity fingerprint (pinned by the
/// receiver exactly like any other identity claim).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHolderAdvertisement {
    /// The advertised claim.
    pub payload: HolderAdvertisementPayload,
    /// Signer identity fingerprint, lowercase hex.
    pub signer_fingerprint: String,
    /// Hybrid signature over `payload.signing_bytes()`, hex.
    pub signature_hex: String,
}

impl SignedHolderAdvertisement {
    /// Sign a payload with the holder's identity.
    ///
    /// # Errors
    /// On a malformed payload.
    pub fn sign(
        payload: HolderAdvertisementPayload,
        identity: &Identity,
    ) -> Result<Self, ContentIndexError> {
        payload.validate()?;
        let signature_hex = hex_encode(&identity.sign(&payload.signing_bytes()).to_bytes());
        Ok(Self {
            signer_fingerprint: identity.fingerprint(),
            payload,
            signature_hex,
        })
    }

    /// Verify shape, freshness, fingerprint pin and
    /// signature against the holder's known signing key.
    #[must_use]
    pub fn verify(
        &self,
        public: &HybridVerifyingKey,
        expected_fingerprint: &str,
        now_millis: u64,
    ) -> bool {
        if self.payload.validate().is_err()
            || !self.payload.is_fresh(now_millis)
            || self.signer_fingerprint != expected_fingerprint.to_ascii_lowercase()
        {
            return false;
        }
        let Some(bytes) = hex_decode(&self.signature_hex) else {
            return false;
        };
        let Ok(signature) = HybridSignature::from_bytes(&bytes) else {
            return false;
        };
        HybridSigningKeypair::verify(public, &self.payload.signing_bytes(), &signature).is_ok()
    }
}

/// What inserting a verified ad did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HolderAdOutcome {
    /// Stored (new holder, or a newer sequence).
    Stored,
    /// An ad with a higher (or equal) sequence is already
    /// held for this holder; the new one was dropped.
    Stale,
}

/// Newest verified holder ad per (hash, holder).
#[derive(Clone, Debug, Default)]
pub struct HolderIndex {
    ads: BTreeMap<ContentHash, BTreeMap<String, SignedHolderAdvertisement>>,
}

impl HolderIndex {
    /// An empty holder index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Store an ad the caller has already verified with
    /// [`SignedHolderAdvertisement::verify`]. Freshness is
    /// re-checked here; sequence decides replacement, so
    /// a replayed older ad can never roll a holder back.
    ///
    /// # Errors
    /// On a malformed or expired ad, or when a blob
    /// already tracks [`MAX_HOLDERS_PER_BLOB`] holders
    /// and this is a new one.
    pub fn insert_verified(
        &mut self,
        ad: SignedHolderAdvertisement,
        now_millis: u64,
    ) -> Result<HolderAdOutcome, ContentIndexError> {
        ad.payload.validate()?;
        if !ad.payload.is_fresh(now_millis) {
            return Err(invalid("holder ad is not fresh"));
        }
        let holders = self.ads.entry(ad.payload.hash).or_default();
        match holders.get(&ad.payload.holder_id) {
            Some(existing) if existing.payload.seq >= ad.payload.seq => Ok(HolderAdOutcome::Stale),
            Some(_) => {
                holders.insert(ad.payload.holder_id.clone(), ad);
                Ok(HolderAdOutcome::Stored)
            }
            None => {
                if holders.len() >= MAX_HOLDERS_PER_BLOB {
                    return Err(ContentIndexError::Capacity(format!(
                        "{MAX_HOLDERS_PER_BLOB} holders for one blob"
                    )));
                }
                holders.insert(ad.payload.holder_id.clone(), ad);
                Ok(HolderAdOutcome::Stored)
            }
        }
    }

    /// Fresh ads for `hash` at `now_millis`, holder order.
    #[must_use]
    pub fn ads_for(&self, hash: &ContentHash, now_millis: u64) -> Vec<&SignedHolderAdvertisement> {
        self.ads.get(hash).map_or_default(|holders| {
            holders
                .values()
                .filter(|ad| ad.payload.is_fresh(now_millis))
                .collect()
        })
    }

    /// Planner sources for `hash` from the fresh ads.
    #[must_use]
    pub fn sources_for(&self, hash: &ContentHash, now_millis: u64) -> Vec<HolderSource> {
        self.ads_for(hash, now_millis)
            .into_iter()
            .map(|ad| HolderSource::new(&ad.payload.holder_id, ad.payload.have.clone()))
            .collect()
    }

    /// Drop every expired ad; returns how many went.
    pub fn prune_expired(&mut self, now_millis: u64) -> usize {
        let mut removed = 0;
        self.ads.retain(|_, holders| {
            let before = holders.len();
            holders.retain(|_, ad| ad.payload.is_fresh(now_millis));
            removed += before - holders.len();
            !holders.is_empty()
        });
        removed
    }
}

/// One holder's offer to the planner: its bitmap plus
/// scheduling knobs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderSource {
    /// Holder id assignments are labelled with.
    pub holder_id: String,
    /// Chunks this holder claims.
    pub have: ChunkBitmap,
    /// Relative speed weight (1 = baseline); a holder
    /// with weight 2 is given roughly twice the chunks.
    pub weight: u32,
    /// Hard cap on chunks assigned to this holder.
    pub max_chunks: Option<u32>,
}

impl HolderSource {
    /// A baseline-weight, uncapped source.
    #[must_use]
    pub fn new(holder_id: &str, have: ChunkBitmap) -> Self {
        Self {
            holder_id: holder_id.to_string(),
            have,
            weight: 1,
            max_chunks: None,
        }
    }

    /// Set the relative speed weight (0 is rejected by
    /// the planner).
    #[must_use]
    pub const fn with_weight(mut self, weight: u32) -> Self {
        self.weight = weight;
        self
    }

    /// Cap the chunks this holder is assigned.
    #[must_use]
    pub const fn with_max_chunks(mut self, max_chunks: u32) -> Self {
        self.max_chunks = Some(max_chunks);
        self
    }
}

/// Chunks assigned to one holder, as coalesced spans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderAssignment {
    /// Holder to request from.
    pub holder_id: String,
    /// Spans to request, in order, non-overlapping.
    pub spans: Vec<ChunkSpan>,
    /// Total chunks across `spans`.
    pub chunk_count: u32,
}

/// A multi-source download plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiSourcePlan {
    /// Per-holder assignments (only holders given work),
    /// in holder-id order.
    pub assignments: Vec<HolderAssignment>,
    /// Missing spans no holder could serve (absent from
    /// every bitmap, or every eligible holder capped).
    pub unassigned_spans: Vec<ChunkSpan>,
    /// Chunks that were missing locally.
    pub missing_chunks: u32,
    /// Chunks assigned across all holders.
    pub assigned_chunks: u32,
}

impl MultiSourcePlan {
    /// Whether every missing chunk has a source.
    #[must_use]
    pub const fn is_fully_covered(&self) -> bool {
        self.unassigned_spans.is_empty()
    }
}

/// Split the chunks missing from `local` across `holders`
/// by their bitmaps.
///
/// Placement is rarest-first, then least-loaded
/// (weight-normalised), ties broken by holder id — fully
/// deterministic, and balanced: two equal full holders
/// split a contiguous missing range into interleaved
/// chunks coalesced per holder, counts differing by at
/// most one. (Interleaving is deliberate: if one holder
/// drops mid-transfer, the survivor's remaining gaps are
/// spread thin rather than one huge tail.)
///
/// # Errors
/// On a holder bitmap whose chunk count disagrees with
/// `local`, a duplicate holder id, or a zero weight.
pub fn plan_multi_source(
    local: &ChunkBitmap,
    holders: &[HolderSource],
) -> Result<MultiSourcePlan, ContentIndexError> {
    let missing: Vec<u32> = (0..local.total_chunks)
        .filter(|index| !local.get(*index))
        .collect();
    plan_for_missing(local.total_chunks, &missing, holders)
}

/// [`plan_multi_source`] for an explicit missing-span set
/// (e.g. the ranges a transfer-control resume frame
/// carries) instead of a local bitmap.
///
/// # Errors
/// On unsorted / overlapping / out-of-bounds spans, plus
/// everything [`plan_multi_source`] rejects.
pub fn plan_for_missing_spans(
    total_chunks: u32,
    missing_spans: &[ChunkSpan],
    holders: &[HolderSource],
) -> Result<MultiSourcePlan, ContentIndexError> {
    let mut missing = Vec::new();
    let mut previous_end: Option<u32> = None;
    for span in missing_spans {
        if span.start > span.end_inclusive || span.end_inclusive >= total_chunks {
            return Err(invalid(format!(
                "missing span {}..={} out of bounds for {total_chunks} chunks",
                span.start, span.end_inclusive
            )));
        }
        if let Some(prev) = previous_end
            && span.start <= prev
        {
            return Err(invalid("missing spans overlap or are unsorted"));
        }
        previous_end = Some(span.end_inclusive);
        missing.extend(span.start..=span.end_inclusive);
    }
    plan_for_missing(total_chunks, &missing, holders)
}

fn plan_for_missing(
    total_chunks: u32,
    missing: &[u32],
    holders: &[HolderSource],
) -> Result<MultiSourcePlan, ContentIndexError> {
    let mut seen = BTreeSet::new();
    for holder in holders {
        if holder.have.total_chunks != total_chunks {
            return Err(invalid(format!(
                "holder {} bitmap has {} chunks, blob has {total_chunks}",
                holder.holder_id, holder.have.total_chunks
            )));
        }
        if holder.weight == 0 {
            return Err(invalid(format!(
                "holder {} weight is zero",
                holder.holder_id
            )));
        }
        if !seen.insert(holder.holder_id.as_str()) {
            return Err(invalid(format!("duplicate holder {}", holder.holder_id)));
        }
    }
    // Deterministic order regardless of caller order.
    let mut order: Vec<usize> = (0..holders.len()).collect();
    order.sort_by(|a, b| holders[*a].holder_id.cmp(&holders[*b].holder_id));

    // Rarest first: fewest eligible holders, then index.
    let mut ranked: Vec<(usize, u32)> = missing
        .iter()
        .map(|index| {
            (
                holders.iter().filter(|h| h.have.get(*index)).count(),
                *index,
            )
        })
        .collect();
    ranked.sort_unstable();

    let mut assigned: Vec<Vec<u32>> = vec![Vec::new(); holders.len()];
    let mut unassigned: Vec<u32> = Vec::new();
    for (_, index) in ranked {
        let mut best: Option<usize> = None;
        for candidate in &order {
            let holder = &holders[*candidate];
            if !holder.have.get(index) {
                continue;
            }
            if holder
                .max_chunks
                .is_some_and(|cap| assigned[*candidate].len() >= cap as usize)
            {
                continue;
            }
            best = Some(match best {
                None => *candidate,
                Some(current) => {
                    // Least weight-normalised load wins:
                    // a/wa < b/wb  <=>  a*wb < b*wa.
                    let a = assigned[*candidate].len() as u64;
                    let b = assigned[current].len() as u64;
                    let left = a * u64::from(holders[current].weight);
                    let right = b * u64::from(holder.weight);
                    if left < right || (left == right && a < b) {
                        *candidate
                    } else {
                        current
                    }
                }
            });
        }
        match best {
            Some(holder) => assigned[holder].push(index),
            None => unassigned.push(index),
        }
    }

    let missing_chunks = u32::try_from(missing.len()).unwrap_or(u32::MAX);
    let mut assignments = Vec::new();
    let mut assigned_chunks = 0_u32;
    for holder_index in order {
        let chunks = std::mem::take(&mut assigned[holder_index]);
        if chunks.is_empty() {
            continue;
        }
        let chunk_count = u32::try_from(chunks.len()).unwrap_or(u32::MAX);
        assigned_chunks += chunk_count;
        assignments.push(HolderAssignment {
            holder_id: holders[holder_index].holder_id.clone(),
            spans: coalesce(chunks),
            chunk_count,
        });
    }
    Ok(MultiSourcePlan {
        assignments,
        unassigned_spans: coalesce(unassigned),
        missing_chunks,
        assigned_chunks,
    })
}

/// Options for [`plan_destination_name_with_options`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RenameOptions {
    /// Treat `Name.ext` and `name.ext` as the same file
    /// (case-insensitive destination filesystems).
    pub case_insensitive: bool,
}

/// Pick a collision-free destination name: `desired`
/// reduced to a safe basename, then `name (1).ext`,
/// `name (2).ext`, … until free in `existing`. A desired
/// name already ending in `(n)` continues from `n + 1`
/// rather than stacking suffixes. Dotfiles have no
/// extension (`.gitignore` → `.gitignore (1)`); only the
/// final extension is split (`archive.tar.gz` →
/// `archive.tar (1).gz`).
#[must_use]
pub fn plan_destination_name<I, S>(desired: &str, existing: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    plan_destination_name_with_options(desired, existing, RenameOptions::default())
}

/// [`plan_destination_name`] with explicit options.
#[must_use]
pub fn plan_destination_name_with_options<I, S>(
    desired: &str,
    existing: I,
    options: RenameOptions,
) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let taken: BTreeSet<String> = existing
        .into_iter()
        .map(|name| fold_name(name.as_ref(), options.case_insensitive))
        .collect();
    let base = safe_basename(desired);
    if !taken.contains(&fold_name(&base, options.case_insensitive)) {
        return base;
    }
    let (stem, extension) = split_extension(&base);
    let (stem, first) = split_counter_suffix(stem);
    // At most `taken.len() + 1` candidates can collide,
    // so this loop always terminates with a free name.
    let mut counter = first;
    loop {
        let candidate = match extension {
            Some(ext) => format!("{stem} ({counter}).{ext}"),
            None => format!("{stem} ({counter})"),
        };
        if !taken.contains(&fold_name(&candidate, options.case_insensitive)) {
            return candidate;
        }
        counter += 1;
    }
}

fn fold_name(name: &str, case_insensitive: bool) -> String {
    if case_insensitive {
        name.to_lowercase()
    } else {
        name.to_string()
    }
}

/// Reduce a supplied name to a destination-safe basename:
/// last path component, no control characters, no
/// trailing dots/spaces, never empty / `.` / `..`.
fn safe_basename(desired: &str) -> String {
    let last = desired.rsplit(['/', '\\']).next().unwrap_or(desired).trim();
    let cleaned: String = last
        .chars()
        .map(|c| if c.is_control() { '_' } else { c })
        .collect();
    let cleaned = cleaned.trim_end_matches([' ', '.']).trim().to_string();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "download".to_string()
    } else {
        cleaned
    }
}

fn split_extension(name: &str) -> (&str, Option<&str>) {
    match name.rfind('.') {
        // Leading dot = dotfile, not an extension.
        Some(0) | None => (name, None),
        Some(dot) => (&name[..dot], Some(&name[dot + 1..])),
    }
}

/// `name (3)` → (`name`, 4); anything else → (stem, 1).
fn split_counter_suffix(stem: &str) -> (&str, u64) {
    if let Some(open) = stem.rfind(" (")
        && stem.ends_with(')')
    {
        let digits = &stem[open + 2..stem.len() - 1];
        if !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && let Ok(n) = digits.parse::<u64>()
        {
            return (&stem[..open], n.saturating_add(1));
        }
    }
    (stem, 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(data: &[u8], name: &str) -> BlobRecord {
        BlobRecord::for_bytes(data, Some(name.to_string()), None, 1_000).unwrap()
    }

    #[test]
    fn hash_hex_round_trip_and_rejects_garbage() {
        let hash = ContentHash::of_bytes(b"hello");
        assert_eq!(ContentHash::parse_hex(&hash.to_hex()).unwrap(), hash);
        assert_eq!(
            ContentHash::parse_hex(&hash.to_hex().to_uppercase()).unwrap(),
            hash
        );
        assert!(hash.matches(b"hello"));
        assert!(!hash.matches(b"hellp"));
        assert!(ContentHash::parse_hex("abcd").is_err());
        assert!(ContentHash::parse_hex(&"z".repeat(64)).is_err());
        assert!(ContentHash::parse_hex(&"a".repeat(63)).is_err());
    }

    #[test]
    fn bitmap_spans_count_and_union() {
        let mut bitmap = ChunkBitmap::from_bools(&[true, true, false, true, false, false]);
        assert_eq!(bitmap.count(), 3);
        assert!(!bitmap.is_complete());
        assert_eq!(
            bitmap.missing_spans(),
            vec![ChunkSpan::new(2, 2).unwrap(), ChunkSpan::new(4, 5).unwrap()]
        );
        assert!(bitmap.set(2));
        assert!(!bitmap.set(2));
        assert!(!bitmap.set(99));
        let other = ChunkBitmap::from_bools(&[false, false, false, false, true, true]);
        bitmap.union(&other).unwrap();
        assert!(bitmap.is_complete());
        assert!(bitmap.union(&ChunkBitmap::empty(3)).is_err());
        // Malformed bitmaps never panic or over-report.
        let bad = ChunkBitmap {
            total_chunks: 3,
            words: vec![u64::MAX],
        };
        assert_eq!(bad.count(), 3);
        assert!(bad.validate().is_err());
    }

    #[test]
    fn index_insert_merge_and_already_have() {
        let mut index = ContentIndex::new();
        let data = vec![7_u8; DEFAULT_CONTENT_CHUNK_SIZE as usize * 2 + 5];
        let full = record(&data, "movie.mkv");
        let hash = full.hash;
        assert_eq!(full.total_chunks, 3);
        assert_eq!(full.have_bytes(), data.len() as u64);

        // Partial first: one chunk held.
        let mut partial =
            BlobRecord::new(hash, full.size_bytes, full.chunk_size, None, None, 500).unwrap();
        partial.have.set(0);
        assert_eq!(index.insert(partial).unwrap(), InsertOutcome::Inserted);
        let have = index.already_have(&hash);
        assert_eq!(have.state, AlreadyHaveState::Partial);
        assert_eq!(have.have_chunks, 1);
        assert_eq!(have.missing_spans, vec![ChunkSpan::new(1, 2).unwrap()]);
        assert!(!have.is_complete());

        // Merge completes it; metadata fills in.
        assert_eq!(
            index.insert(full).unwrap(),
            InsertOutcome::Merged {
                became_complete: true
            }
        );
        assert!(index.already_have(&hash).is_complete());
        assert!(index.already_have_bytes(&data).is_complete());
        assert_eq!(index.get(&hash).unwrap().name.as_deref(), Some("movie.mkv"));
        assert_eq!(index.get(&hash).unwrap().added_millis, 500);

        // Absent hash, and mark_chunk discipline.
        let absent = ContentHash::of_bytes(b"nope");
        assert_eq!(index.already_have(&absent).state, AlreadyHaveState::Absent);
        assert!(index.mark_chunk(&absent, 0, 2_000).is_err());
        assert!(index.mark_chunk(&hash, 99, 2_000).is_err());
        assert!(!index.mark_chunk(&hash, 0, 2_000).unwrap());
    }

    #[test]
    fn index_rejects_conflicting_shape_for_same_hash() {
        let mut index = ContentIndex::new();
        let hash = ContentHash::of_bytes(b"x");
        index
            .insert(BlobRecord::new(hash, 10, 64, None, None, 0).unwrap())
            .unwrap();
        let conflict = BlobRecord::new(hash, 11, 64, None, None, 0).unwrap();
        assert!(matches!(
            index.insert(conflict),
            Err(ContentIndexError::Conflict { .. })
        ));
        let rechunked = BlobRecord::new(hash, 10, 32, None, None, 0).unwrap();
        assert!(index.insert(rechunked).is_err());
    }

    #[test]
    fn snapshot_json_round_trip_and_tamper_rejection() {
        let mut index = ContentIndex::new();
        index.insert(record(b"alpha", "a.txt")).unwrap();
        index.insert(record(b"beta", "b.txt")).unwrap();
        let json = index.to_json().unwrap();
        let loaded = ContentIndex::from_json(&json).unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded.already_have_bytes(b"alpha").is_complete());

        // Duplicate hash in a snapshot is corruption.
        let mut snapshot = index.to_snapshot();
        snapshot.records.push(snapshot.records[0].clone());
        assert!(ContentIndex::from_snapshot(snapshot).is_err());
        // Wrong version and malformed JSON are refused.
        let mut snapshot = index.to_snapshot();
        snapshot.version = 99;
        assert!(ContentIndex::from_snapshot(snapshot).is_err());
        assert!(ContentIndex::from_json("{not json").is_err());
        // A record whose bitmap lies about its shape.
        let mut snapshot = index.to_snapshot();
        snapshot.records[0].have.words.push(1);
        assert!(ContentIndex::from_snapshot(snapshot).is_err());
    }

    #[test]
    fn holder_ad_sign_verify_tamper_and_expiry() {
        let identity = Identity::generate();
        let other = Identity::generate();
        let blob = record(b"shared content", "s.bin");
        let payload =
            HolderAdvertisementPayload::from_record(&blob, "peer-a", 10_000, 60_000, 1).unwrap();
        let ad = SignedHolderAdvertisement::sign(payload, &identity).unwrap();
        assert!(ad.verify(&identity.signing_public(), &identity.fingerprint(), 20_000));
        // Wrong key, wrong pin, expired: all refused.
        assert!(!ad.verify(&other.signing_public(), &identity.fingerprint(), 20_000));
        assert!(!ad.verify(&identity.signing_public(), &other.fingerprint(), 20_000));
        assert!(!ad.verify(&identity.signing_public(), &identity.fingerprint(), 70_000));
        // Tampering with the claim breaks the signature.
        let mut tampered = ad.clone();
        tampered.payload.seq = 2;
        assert!(!tampered.verify(&identity.signing_public(), &identity.fingerprint(), 20_000));
        let mut tampered = ad;
        tampered.payload.have = ChunkBitmap::empty(tampered.payload.total_chunks);
        assert!(!tampered.verify(&identity.signing_public(), &identity.fingerprint(), 20_000));
    }

    #[test]
    fn holder_index_keeps_newest_and_prunes() {
        let identity = Identity::generate();
        let blob = record(b"held", "h.bin");
        let make_ad = |seq: u64, issued: u64| {
            SignedHolderAdvertisement::sign(
                HolderAdvertisementPayload::from_record(&blob, "peer-a", issued, 10_000, seq)
                    .unwrap(),
                &identity,
            )
            .unwrap()
        };
        let mut holders = HolderIndex::new();
        assert_eq!(
            holders.insert_verified(make_ad(2, 1_000), 2_000).unwrap(),
            HolderAdOutcome::Stored
        );
        // Replay of an older sequence cannot roll back.
        assert_eq!(
            holders.insert_verified(make_ad(1, 1_500), 2_000).unwrap(),
            HolderAdOutcome::Stale
        );
        assert_eq!(holders.ads_for(&blob.hash, 2_000).len(), 1);
        assert_eq!(
            holders.sources_for(&blob.hash, 2_000)[0].holder_id,
            "peer-a"
        );
        // Expired ads neither list nor survive pruning.
        assert_eq!(
            holders.ads_for(&blob.hash, 99_000),
            [] as [&crate::content_index::SignedHolderAdvertisement; 0]
        );
        assert_eq!(holders.prune_expired(99_000), 1);
        assert!(holders.insert_verified(make_ad(3, 1_000), 99_000).is_err());
    }

    #[test]
    fn planner_splits_missing_across_full_holders() {
        let local = ChunkBitmap::from_bools(&[true, false, false, false, false, false, false]);
        let holders = vec![
            HolderSource::new("bob", ChunkBitmap::full(7)),
            HolderSource::new("alice", ChunkBitmap::full(7)),
        ];
        let plan = plan_multi_source(&local, &holders).unwrap();
        assert!(plan.is_fully_covered());
        assert_eq!(plan.missing_chunks, 6);
        assert_eq!(plan.assigned_chunks, 6);
        assert_eq!(plan.assignments.len(), 2);
        // Balanced and deterministic (holder-id order).
        assert_eq!(plan.assignments[0].holder_id, "alice");
        assert_eq!(plan.assignments[0].chunk_count, 3);
        assert_eq!(plan.assignments[1].chunk_count, 3);
        // Every missing chunk assigned exactly once.
        let mut covered: Vec<u32> = plan
            .assignments
            .iter()
            .flat_map(|a| a.spans.iter().flat_map(|s| s.start..=s.end_inclusive))
            .collect();
        covered.sort_unstable();
        assert_eq!(covered, vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn planner_respects_bitmaps_caps_weights_and_gaps() {
        // Missing 0..=5. Chunk 5 exists only on "rare";
        // chunk 4 exists nowhere.
        let local = ChunkBitmap::empty(6);
        let holders = vec![
            HolderSource::new(
                "common",
                ChunkBitmap::from_bools(&[true, true, true, true, false, false]),
            )
            .with_max_chunks(2),
            HolderSource::new(
                "rare",
                ChunkBitmap::from_bools(&[true, true, true, true, false, true]),
            ),
        ];
        let plan = plan_multi_source(&local, &holders).unwrap();
        assert_eq!(plan.unassigned_spans, vec![ChunkSpan::new(4, 4).unwrap()]);
        assert_eq!(plan.assigned_chunks, 5);
        let rare = plan
            .assignments
            .iter()
            .find(|a| a.holder_id == "rare")
            .unwrap();
        assert!(
            rare.spans
                .iter()
                .any(|s| s.start <= 5 && 5 <= s.end_inclusive)
        );
        let common = plan
            .assignments
            .iter()
            .find(|a| a.holder_id == "common")
            .unwrap();
        assert_eq!(common.chunk_count, 2, "cap honoured");

        // Weight 3 vs 1 over 8 chunks: roughly 6/2.
        let holders = vec![
            HolderSource::new("fast", ChunkBitmap::full(8)).with_weight(3),
            HolderSource::new("slow", ChunkBitmap::full(8)),
        ];
        let plan = plan_multi_source(&ChunkBitmap::empty(8), &holders).unwrap();
        let fast = plan
            .assignments
            .iter()
            .find(|a| a.holder_id == "fast")
            .unwrap();
        assert!(fast.chunk_count >= 5, "fast got {}", fast.chunk_count);

        // Shape discipline.
        assert!(
            plan_multi_source(&local, &[HolderSource::new("x", ChunkBitmap::full(3))]).is_err()
        );
        assert!(
            plan_multi_source(
                &local,
                &[
                    HolderSource::new("x", ChunkBitmap::full(6)),
                    HolderSource::new("x", ChunkBitmap::full(6)),
                ]
            )
            .is_err()
        );
        assert!(
            plan_multi_source(
                &local,
                &[HolderSource::new("x", ChunkBitmap::full(6)).with_weight(0)]
            )
            .is_err()
        );
    }

    #[test]
    fn planner_from_explicit_missing_spans() {
        let holders = vec![HolderSource::new("only", ChunkBitmap::full(10))];
        let plan = plan_for_missing_spans(
            10,
            &[ChunkSpan::new(2, 3).unwrap(), ChunkSpan::new(7, 7).unwrap()],
            &holders,
        )
        .unwrap();
        assert_eq!(plan.missing_chunks, 3);
        assert_eq!(
            plan.assignments[0].spans,
            vec![ChunkSpan::new(2, 3).unwrap(), ChunkSpan::new(7, 7).unwrap()]
        );
        // Overlapping / out-of-bounds spans refused.
        assert!(
            plan_for_missing_spans(
                10,
                &[ChunkSpan::new(2, 5).unwrap(), ChunkSpan::new(5, 6).unwrap()],
                &holders
            )
            .is_err()
        );
        assert!(plan_for_missing_spans(10, &[ChunkSpan::new(9, 10).unwrap()], &holders).is_err());
    }

    #[test]
    fn chunk_span_byte_range_clamps_to_blob() {
        let span = ChunkSpan::new(1, 2).unwrap();
        let range = span.byte_range(150, 64);
        assert_eq!(
            range,
            ByteRange {
                start: 64,
                end_exclusive: 150
            }
        );
        assert_eq!(range.len(), 86);
        assert!(!range.is_empty());
    }

    #[test]
    fn destination_name_conflict_planner() {
        let none: Vec<&str> = Vec::new();
        assert_eq!(plan_destination_name("report.pdf", none), "report.pdf");
        assert_eq!(
            plan_destination_name("report.pdf", ["report.pdf"]),
            "report (1).pdf"
        );
        assert_eq!(
            plan_destination_name("report.pdf", ["report.pdf", "report (1).pdf"]),
            "report (2).pdf"
        );
        // Existing suffix continues instead of stacking.
        assert_eq!(
            plan_destination_name("report (1).pdf", ["report (1).pdf"]),
            "report (2).pdf"
        );
        assert_eq!(
            plan_destination_name("report (1).pdf", ["report (1).pdf", "report (2).pdf"]),
            "report (3).pdf"
        );
        // No extension, dotfile, multi-dot.
        assert_eq!(plan_destination_name("README", ["README"]), "README (1)");
        assert_eq!(
            plan_destination_name(".gitignore", [".gitignore"]),
            ".gitignore (1)"
        );
        assert_eq!(
            plan_destination_name("archive.tar.gz", ["archive.tar.gz"]),
            "archive.tar (1).gz"
        );
        // Paths reduce to a safe basename; junk falls back.
        assert_eq!(
            plan_destination_name("../../etc/passwd", ["passwd"]),
            "passwd (1)"
        );
        assert_eq!(plan_destination_name("..", ["download"]), "download (1)");
        assert_eq!(plan_destination_name("", Vec::<&str>::new()), "download");
        // Case-insensitive destinations.
        assert_eq!(
            plan_destination_name_with_options(
                "Photo.JPG",
                ["photo.jpg"],
                RenameOptions {
                    case_insensitive: true
                }
            ),
            "Photo (1).JPG"
        );
        // Exact mode keeps case-distinct names free.
        assert_eq!(
            plan_destination_name("Photo.JPG", ["photo.jpg"]),
            "Photo.JPG"
        );
    }

    #[test]
    fn empty_blob_is_one_chunk_and_complete() {
        let blob = record(b"", "empty");
        assert_eq!(blob.total_chunks, 1);
        assert!(blob.is_complete());
        assert_eq!(blob.have_bytes(), 0);
        assert_eq!(content_total_chunks(0, 64).unwrap(), 1);
        assert!(content_total_chunks(10, 0).is_err());
    }
}
