//! Streaming document metadata stripping: the same
//! containers, removals and fail-closed rules as
//! [`crate::document_strip`], but the document is never held
//! in memory, however large it is.
//!
//! How each format streams:
//!
//! * **PDF / legacy OLE** edits are same-length in place, so
//!   the stripper first builds a *patch plan* from bounded
//!   reads only (one chunked scan for keys/objects, then each
//!   object's dictionary region — never its content stream),
//!   then copies input to output through one fixed buffer
//!   applying the patches. Output length equals input length,
//!   xref offsets stay valid, exactly like the whole-buffer
//!   path.
//! * **OOXML/ODF (ZIP)** is rewritten entry by entry from the
//!   central directory: untouched parts stream through the
//!   decompressor, XML parts are scrubbed with the shared
//!   whole-buffer scrubber (bounded load, see below),
//!   embedded media streams through
//!   [`crate::metadata_strip_stream`] via a temporary spool
//!   file when it is too large to hold, and each local header
//!   is patched by seeking back once the entry's real
//!   CRC/size are known.
//!
//! Two error kinds, deliberately distinct:
//! [`DocumentStreamError::Refuse`] is the fail-closed verdict
//! (encrypted/signed/malformed — the send/share must be
//! refused, never fall back to the original), while
//! [`DocumentStreamError::Fallback`] means a bounded structure
//! exceeded its streaming cap (a multi-megabyte PDF
//! dictionary, a huge XML part); the caller then runs the
//! authoritative whole-buffer stripper for that one file, so
//! behaviour is identical, just not constant-memory.
//!
//! Output is written even when nothing was removed
//! (`removed_blocks == 0` means the caller may discard the
//! copy and keep the original). On error the partial output
//! must be discarded.

use std::io::{Read, Seek, SeekFrom, Write};

use crate::document_strip::{
    ANNOT_SUBTYPES, APP_XML_EMPTY, CORE_XML_EMPTY, META_XML_EMPTY, XMP_MINIMAL, blank_pdf_value,
    crc32_update, find_all, parse_ref_after, pdf_dict_spans, pdf_name_tokens,
    remove_xml_elements_mentioning, scrub_xml, skip_ws_comments, u16le, u32le, u64le,
};
use crate::metadata_strip_stream::{
    STREAM_STRIP_BUFFER_BYTES, StreamStripOutcome, streaming_strip_format,
    strip_media_metadata_streaming,
};

/// Largest PDF object dictionary region loaded for
/// classification. Real dictionaries are kilobytes; beyond
/// this the caller falls back to the whole-buffer stripper.
pub const PDF_DICT_STREAM_CAP: u64 = 8 * 1024 * 1024;

/// Largest OOXML/ODF XML part loaded for scrubbing. Beyond
/// this the caller falls back to the whole-buffer stripper.
pub const XML_PART_STREAM_CAP: u64 = 64 * 1024 * 1024;

/// Embedded-media parts up to this size strip in memory (the
/// old behaviour); larger ones spool to a temp file and
/// stream.
pub const EMBEDDED_MEDIA_MEMORY_CAP: u64 = 8 * 1024 * 1024;

/// Structural caps (match positions, objects, ZIP entries,
/// OLE directory). Beyond them: whole-buffer fallback, never
/// a silent pass.
const MAX_STRUCTURE_ITEMS: usize = 2_000_000;

/// Why a streaming document strip did not produce output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentStreamError {
    /// Fail closed: encrypted, signed, object-stream-hidden
    /// or malformed document. Refuse the send/share.
    Refuse(String),
    /// A bounded structure exceeded its streaming cap; run
    /// the whole-buffer stripper for this file instead.
    Fallback(String),
}

impl std::fmt::Display for DocumentStreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refuse(msg) | Self::Fallback(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for DocumentStreamError {}

type StreamResult<T> = Result<T, DocumentStreamError>;

fn refuse<T>(msg: impl Into<String>) -> StreamResult<T> {
    Err(DocumentStreamError::Refuse(msg.into()))
}

fn fallback<T>(msg: impl Into<String>) -> StreamResult<T> {
    Err(DocumentStreamError::Fallback(msg.into()))
}

fn io_refuse(context: &str, err: &std::io::Error) -> DocumentStreamError {
    DocumentStreamError::Refuse(format!("{context}: {err}"))
}

fn file_len<R: Seek>(reader: &mut R) -> StreamResult<u64> {
    reader
        .seek(SeekFrom::End(0))
        .map_err(|e| io_refuse("seeking in document", &e))
}

fn read_exact_at<R: Read + Seek>(reader: &mut R, at: u64, buf: &mut [u8]) -> StreamResult<()> {
    reader
        .seek(SeekFrom::Start(at))
        .map_err(|e| io_refuse("seeking in document", &e))?;
    reader
        .read_exact(buf)
        .map_err(|e| io_refuse("reading document", &e))
}

fn read_range<R: Read + Seek>(reader: &mut R, start: u64, end: u64) -> StreamResult<Vec<u8>> {
    let len = usize::try_from(end.saturating_sub(start))
        .map_err(|_| DocumentStreamError::Fallback("document range too large".to_string()))?;
    let mut buf = vec![0u8; len];
    if len > 0 {
        read_exact_at(reader, start, &mut buf)?;
    }
    Ok(buf)
}

/// First occurrence of `needle` in `start..end`, scanning in
/// fixed chunks (overlap-safe). `None` when absent.
fn find_in_range<R: Read + Seek>(
    reader: &mut R,
    start: u64,
    end: u64,
    needle: &[u8],
) -> StreamResult<Option<u64>> {
    if needle.is_empty() || end <= start {
        return Ok(None);
    }
    let mut buffer = vec![0u8; STREAM_STRIP_BUFFER_BYTES];
    let mut tail: Vec<u8> = Vec::new();
    let mut at = start;
    while at < end {
        let want = usize::try_from((end - at).min(buffer.len() as u64))
            .map_err(|_| DocumentStreamError::Fallback("document range too large".to_string()))?;
        read_exact_at(reader, at, &mut buffer[..want])?;
        let mut window = tail.clone();
        window.extend_from_slice(&buffer[..want]);
        if let Some(rel) = find_all(&window, needle).first().copied() {
            let pos = at - tail.len() as u64 + rel as u64;
            if pos + needle.len() as u64 <= end {
                return Ok(Some(pos));
            }
        }
        let keep = (needle.len() - 1).min(window.len());
        tail = window[window.len() - keep..].to_vec();
        at += want as u64;
    }
    Ok(None)
}

// ------------------------------------------------------------ patches

/// One same-length edit applied during the copy pass.
/// Higher `tier` wins where patches overlap, mirroring the
/// whole-buffer application order (stream replacement last
/// word over an orphan-XMP fill, which wins over dictionary
/// blanking).
struct Patch {
    start: u64,
    end: u64,
    tier: u8,
    kind: PatchKind,
}

enum PatchKind {
    /// Exact replacement bytes (`end - start == len`).
    Bytes(Vec<u8>),
    /// Fill the range with one byte.
    Fill(u8),
    /// Blank PDF literal/hex strings in the range, the
    /// streaming twin of `blank_pdf_strings`.
    BlankStrings,
    /// Same-length zlib stream of spaces, generated on the
    /// fly (the streaming twin of `zlib_spaces`).
    ZlibSpaces,
    /// OLE summary-information replacement: byte at logical
    /// index `logical_start + (pos - start)`.
    OleSummary { logical_start: u64, fmtid: [u8; 16] },
}

const TIER_DICT: u8 = 1;
const TIER_ORPHAN_XMP: u8 = 2;
const TIER_STREAM: u8 = 3;

/// Streaming `blank_pdf_strings` state.
#[derive(Default)]
struct BlankStringsState {
    mode: BlankMode,
    blanked: usize,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum BlankMode {
    #[default]
    Normal,
    /// Inside `(…)`: nesting depth, previous byte escaped.
    Literal { depth: usize, escaped: bool },
    /// Saw `<`, waiting to learn whether `<<` follows.
    PendingLt,
    /// Inside `<…>` hex string.
    Hex,
}

impl BlankStringsState {
    fn apply(&mut self, chunk: &mut [u8]) {
        for byte in chunk.iter_mut() {
            match self.mode {
                BlankMode::Normal => match *byte {
                    b'(' => {
                        self.mode = BlankMode::Literal {
                            depth: 1,
                            escaped: false,
                        };
                        self.blanked += 1;
                    }
                    b'<' => self.mode = BlankMode::PendingLt,
                    _ => {}
                },
                BlankMode::PendingLt => {
                    if *byte == b'<' {
                        self.mode = BlankMode::Normal;
                    } else if *byte == b'>' {
                        // Empty hex string `<>`: the
                        // whole-buffer scan counts it.
                        self.blanked += 1;
                        self.mode = BlankMode::Normal;
                    } else {
                        self.blanked += 1;
                        self.mode = BlankMode::Hex;
                        if byte.is_ascii_hexdigit() {
                            *byte = b'0';
                        }
                    }
                }
                BlankMode::Hex => {
                    if *byte == b'>' {
                        self.mode = BlankMode::Normal;
                    } else if byte.is_ascii_hexdigit() {
                        *byte = b'0';
                    }
                }
                BlankMode::Literal { depth, escaped } => {
                    let mut depth = depth;
                    let mut escaped = escaped;
                    if escaped {
                        escaped = false;
                    } else {
                        match *byte {
                            b'\\' => escaped = true,
                            b'(' => depth += 1,
                            b')' => depth -= 1,
                            _ => {}
                        }
                    }
                    if depth == 0 {
                        // The closing paren itself stays.
                        self.mode = BlankMode::Normal;
                    } else {
                        *byte = b' ';
                        self.mode = BlankMode::Literal { depth, escaped };
                    }
                }
            }
        }
    }
}

/// Byte `index` of the same-length zlib-spaces stream for a
/// range of `len` bytes — identical layout to
/// `document_strip::zlib_spaces`, generated without holding
/// the stream. `None` when too small, like the original.
fn zlib_spaces_byte(len: u64, index: u64) -> Option<u8> {
    if len < 11 {
        return None;
    }
    let blocks = (len - 6).div_ceil(65_540).max(1);
    let payload = len.checked_sub(6 + 5 * blocks)?;
    if payload > 65_535 * blocks {
        return None;
    }
    if index >= len {
        return None;
    }
    if index == 0 {
        return Some(0x78);
    }
    if index == 1 {
        return Some(0x01);
    }
    if index >= len - 4 {
        // Adler-32 of `payload` space bytes, closed form:
        // a = 1 + 32n, b = n + 32 * n(n+1)/2 (mod 65521).
        let n = u128::from(payload);
        let a = (1 + 32 * n) % 65_521;
        let b = (n + 16 * n * (n + 1)) % 65_521;
        let adler = u32::try_from((b << 16) | a).ok()?;
        let at = usize::try_from(index - (len - 4)).ok()?;
        return Some(adler.to_be_bytes()[at]);
    }
    // Stored blocks: header byte + LEN + NLEN, then spaces.
    // Block sizes mirror zlib_spaces exactly, including the
    // non-empty-later-block adjustment.
    let mut pos = 2u64;
    let mut left = payload;
    for block in 0..blocks {
        let mut take = left.min(65_535);
        if block + 1 < blocks && take == left && left > 0 {
            take = left - 1;
        }
        if index == pos {
            return Some(u8::from(block + 1 == blocks));
        }
        if index == pos + 1 || index == pos + 2 {
            let take16 = u16::try_from(take).ok()?;
            return Some(take16.to_le_bytes()[usize::try_from(index - pos - 1).ok()?]);
        }
        if index == pos + 3 || index == pos + 4 {
            let take16 = u16::try_from(take).ok()?;
            return Some((!take16).to_le_bytes()[usize::try_from(index - pos - 3).ok()?]);
        }
        if index < pos + 5 + take {
            return Some(b' ');
        }
        pos += 5 + take;
        left -= take;
    }
    None
}

/// Whether `zlib_spaces_byte` can produce a stream of `len`.
fn zlib_spaces_possible(len: u64) -> bool {
    zlib_spaces_byte(len, 0).is_some()
}

/// OLE empty property-set byte at logical `index`.
fn ole_summary_byte(index: u64, fmtid: &[u8; 16]) -> u8 {
    match index {
        0 => 0xFE,
        1 => 0xFF,
        24 => 1,
        28..44 => fmtid[usize::try_from(index - 28).unwrap_or(0)],
        44 => 48,
        48 => 8,
        _ => 0,
    }
}

/// Copy `0..len` from reader to writer through one fixed
/// buffer, applying patches (any order; overlaps resolved
/// by tier, then insertion order). Returns bytes written.
fn copy_with_patches<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    len: u64,
    patches: &mut [Patch],
) -> StreamResult<u64> {
    // Application order: tier ascending (highest tier has
    // the last word), insertion order within a tier.
    let mut order: Vec<usize> = (0..patches.len()).collect();
    order.sort_by_key(|&i| patches[i].tier);
    // Sweep segments between patch boundaries so the active
    // set is constant inside a segment.
    let mut bounds: Vec<u64> = vec![0, len];
    for patch in patches.iter() {
        bounds.push(patch.start.min(len));
        bounds.push(patch.end.min(len));
    }
    bounds.sort_unstable();
    bounds.dedup();
    let mut states: Vec<Option<BlankStringsState>> = patches.iter().map(|_| None).collect();
    let mut buffer = vec![0u8; STREAM_STRIP_BUFFER_BYTES];
    let mut written = 0u64;
    for window in bounds.windows(2) {
        let (seg_start, seg_end) = (window[0], window[1]);
        if seg_end <= seg_start {
            continue;
        }
        let mut at = seg_start;
        while at < seg_end {
            let want = usize::try_from((seg_end - at).min(buffer.len() as u64))
                .map_err(|_| DocumentStreamError::Fallback("document too large".to_string()))?;
            read_exact_at(reader, at, &mut buffer[..want])?;
            // Apply active patches lowest tier first so the
            // highest tier has the last word per byte.
            for &index in &order {
                let patch = &mut patches[index];
                if patch.start > at || patch.end <= at {
                    continue;
                }
                let lo = usize::try_from(patch.start.max(at) - at).unwrap_or(0);
                let hi = usize::try_from(patch.end.min(at + want as u64) - at).unwrap_or(want);
                if lo >= hi {
                    continue;
                }
                match &patch.kind {
                    PatchKind::Bytes(bytes) => {
                        let offset = usize::try_from(at + lo as u64 - patch.start).unwrap_or(0);
                        buffer[lo..hi].copy_from_slice(&bytes[offset..offset + (hi - lo)]);
                    }
                    PatchKind::Fill(byte) => buffer[lo..hi].fill(*byte),
                    PatchKind::BlankStrings => {
                        let state = states[index].get_or_insert_with(BlankStringsState::default);
                        state.apply(&mut buffer[lo..hi]);
                    }
                    PatchKind::ZlibSpaces => {
                        let range_len = patch.end - patch.start;
                        for (i, byte) in buffer[lo..hi].iter_mut().enumerate() {
                            let pos = at + (lo + i) as u64 - patch.start;
                            *byte = zlib_spaces_byte(range_len, pos).unwrap_or(b' ');
                        }
                    }
                    PatchKind::OleSummary {
                        logical_start,
                        fmtid,
                    } => {
                        for (i, byte) in buffer[lo..hi].iter_mut().enumerate() {
                            let logical = logical_start + (at + (lo + i) as u64 - patch.start);
                            *byte = ole_summary_byte(logical, fmtid);
                        }
                    }
                }
            }
            writer
                .write_all(&buffer[..want])
                .map_err(|e| io_refuse("writing stripped document", &e))?;
            written += want as u64;
            at += want as u64;
        }
    }
    Ok(written)
}

/// Diff a mutated region buffer against the original into
/// byte patches (runs of changed bytes).
fn region_diff_patches(start: u64, original: &[u8], mutated: &[u8], tier: u8) -> Vec<Patch> {
    let mut patches = Vec::new();
    let mut i = 0;
    while i < original.len() {
        if original[i] == mutated[i] {
            i += 1;
            continue;
        }
        let run_start = i;
        while i < original.len() && original[i] != mutated[i] {
            i += 1;
        }
        patches.push(Patch {
            start: start + run_start as u64,
            end: start + i as u64,
            tier,
            kind: PatchKind::Bytes(mutated[run_start..i].to_vec()),
        });
    }
    patches
}

// ------------------------------------------------------------ PDF scan

/// Needles collected in one chunked pass over a PDF.
#[derive(Default)]
struct PdfScan {
    encrypt: bool,
    id_at: Vec<u64>,
    info_at: Vec<u64>,
    metadata_at: Vec<u64>,
    xmp_open_at: Vec<u64>,
    xmp_close_at: Vec<u64>,
    endobj_at: Vec<u64>,
    /// `(obj, generation, body_start)` for headers after
    /// `\n`, `\r` or at file start (`object_ranges` rule).
    headers_any: Vec<(u32, u32, u64)>,
    /// Same, line-start only (`plain_object_bodies` rule).
    headers_line: Vec<(u32, u32, u64)>,
    /// A structure exceeded its cap: whole-buffer fallback.
    overflow: bool,
}

const PDF_NEEDLES: &[(&[u8], u8)] = &[
    (b"/Encrypt", 0),
    (b"/ID", 1),
    (b"/Info", 2),
    (b"/Metadata", 3),
    (b"<x:xmpmeta", 4),
    (b"</x:xmpmeta>", 5),
    (b"endobj", 6),
];

/// Incremental `N G obj` header matcher fed byte by byte at
/// candidate starts (file start, after `\n` or `\r`).
#[derive(Default)]
struct HeaderMatcher {
    /// Bytes consumed in the current candidate; 0 = idle.
    stage: u8,
    obj: u64,
    obj_digits: usize,
    generation: u64,
    gen_digits: usize,
    line_start: bool,
}

impl HeaderMatcher {
    fn begin(&mut self, line_start: bool) {
        *self = Self {
            stage: 1,
            line_start,
            ..Self::default()
        };
    }

    /// Feed one byte at absolute `pos`. Returns
    /// `Some((obj, generation, body_start, line_start, overflow))`
    /// when `obj` completes (the delimiter byte after it is
    /// judged by the caller for the line-start rule).
    fn feed(&mut self, byte: u8, pos: u64) -> Option<(u32, u32, u64, bool, bool)> {
        match self.stage {
            1 => {
                if byte.is_ascii_digit() {
                    self.obj = self.obj.saturating_mul(10) + u64::from(byte - b'0');
                    self.obj_digits += 1;
                    if self.obj_digits > 20 {
                        self.stage = 0;
                    }
                } else if byte == b' ' && self.obj_digits > 0 {
                    self.stage = 2;
                } else {
                    self.stage = 0;
                }
                None
            }
            2 => {
                if byte.is_ascii_digit() {
                    self.generation = self.generation.saturating_mul(10) + u64::from(byte - b'0');
                    self.gen_digits += 1;
                    if self.gen_digits > 20 {
                        self.stage = 0;
                    }
                } else if byte == b' ' && self.gen_digits > 0 {
                    self.stage = 3;
                } else {
                    self.stage = 0;
                }
                None
            }
            3..=5 => {
                let want = b"obj"[usize::from(self.stage - 3)];
                if byte == want {
                    self.stage += 1;
                    if self.stage == 6 {
                        self.stage = 0;
                        let overflow = self.obj_digits > 10 || self.gen_digits > 10;
                        return Some((
                            u32::try_from(self.obj).unwrap_or(u32::MAX),
                            u32::try_from(self.generation).unwrap_or(u32::MAX),
                            pos + 1,
                            self.line_start,
                            overflow,
                        ));
                    }
                } else {
                    self.stage = 0;
                }
                None
            }
            _ => None,
        }
    }
}

struct PdfScanner {
    scan: PdfScan,
    tail: Vec<u8>,
    fed: u64,
    prev_byte: Option<u8>,
    matcher: HeaderMatcher,
    /// Header completed at the previous byte; the current
    /// byte decides the line-start delimiter rule.
    pending_line_header: Option<(u32, u32, u64)>,
}

impl PdfScanner {
    fn new() -> Self {
        Self {
            scan: PdfScan::default(),
            tail: Vec::new(),
            fed: 0,
            prev_byte: None,
            matcher: HeaderMatcher::default(),
            pending_line_header: None,
        }
    }

    fn note(&mut self, id: u8, at: u64) {
        let list = match id {
            0 => {
                self.scan.encrypt = true;
                return;
            }
            1 => &mut self.scan.id_at,
            2 => &mut self.scan.info_at,
            3 => &mut self.scan.metadata_at,
            4 => &mut self.scan.xmp_open_at,
            5 => &mut self.scan.xmp_close_at,
            _ => &mut self.scan.endobj_at,
        };
        if list.len() >= MAX_STRUCTURE_ITEMS {
            self.scan.overflow = true;
        } else {
            list.push(at);
        }
    }

    fn feed(&mut self, chunk: &[u8]) {
        let chunk_start = self.fed;
        // Needle matches ending inside this chunk (overlap
        // tail covers matches straddling the boundary).
        let mut window = self.tail.clone();
        window.extend_from_slice(chunk);
        let window_start = chunk_start - self.tail.len() as u64;
        for (needle, id) in PDF_NEEDLES {
            for rel in find_all(&window, needle) {
                let at = window_start + rel as u64;
                if at + needle.len() as u64 > chunk_start
                    && at + needle.len() as u64 <= chunk_start + chunk.len() as u64
                {
                    self.note(*id, at);
                }
            }
        }
        let keep = 11.min(window.len());
        self.tail = window[window.len() - keep..].to_vec();
        // Object headers, byte by byte.
        for (i, &byte) in chunk.iter().enumerate() {
            let pos = chunk_start + i as u64;
            if let Some(header) = self.pending_line_header.take()
                && (byte.is_ascii_whitespace() || byte == b'<')
            {
                if self.scan.headers_line.len() >= MAX_STRUCTURE_ITEMS {
                    self.scan.overflow = true;
                } else {
                    self.scan.headers_line.push(header);
                }
            }
            let candidate = pos == 0 || matches!(self.prev_byte, Some(b'\n' | b'\r'));
            if candidate && self.matcher.stage == 0 {
                self.matcher
                    .begin(pos == 0 || self.prev_byte == Some(b'\n'));
            }
            if self.matcher.stage != 0
                && let Some((obj, generation, body_start, line_start, overflow)) =
                    self.matcher.feed(byte, pos)
            {
                if overflow {
                    self.scan.overflow = true;
                }
                if self.scan.headers_any.len() >= MAX_STRUCTURE_ITEMS {
                    self.scan.overflow = true;
                } else {
                    self.scan.headers_any.push((obj, generation, body_start));
                }
                if line_start {
                    self.pending_line_header = Some((obj, generation, body_start));
                }
            }
            self.prev_byte = Some(byte);
        }
        self.fed += chunk.len() as u64;
    }

    fn finish(mut self) -> PdfScan {
        // Header at EOF: the line-start rule accepts it
        // (`is_none_or` on the missing delimiter byte).
        if let Some(header) = self.pending_line_header.take() {
            self.scan.headers_line.push(header);
        }
        self.scan
    }
}

fn scan_pdf<R: Read + Seek>(reader: &mut R, len: u64) -> StreamResult<PdfScan> {
    let mut scanner = PdfScanner::new();
    let mut buffer = vec![0u8; STREAM_STRIP_BUFFER_BYTES];
    let mut at = 0u64;
    while at < len {
        let want = usize::try_from((len - at).min(buffer.len() as u64))
            .map_err(|_| DocumentStreamError::Fallback("document too large".to_string()))?;
        read_exact_at(reader, at, &mut buffer[..want])?;
        scanner.feed(&buffer[..want]);
        at += want as u64;
    }
    Ok(scanner.finish())
}

/// Body ranges for one object ref, `object_ranges` rule.
fn pdf_object_ranges(scan: &PdfScan, obj: u32, generation: u32) -> Vec<(u64, u64)> {
    let mut ranges = Vec::new();
    for &(o, g, body_start) in &scan.headers_any {
        if o == obj && g == generation {
            let idx = scan.endobj_at.partition_point(|&e| e < body_start);
            if let Some(&end) = scan.endobj_at.get(idx) {
                ranges.push((body_start, end));
            }
        }
    }
    ranges
}

/// Refs for a key from scanned positions, `refs_for_key`
/// rule. Long whitespace runs fall back rather than guess.
fn pdf_refs<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    positions: &[u64],
    key_len: u64,
) -> StreamResult<Vec<(u32, u32)>> {
    let mut refs = Vec::new();
    for &at in positions {
        let after = at + key_len;
        if after < len {
            let byte = read_range(reader, after, after + 1)?[0];
            if byte.is_ascii_alphanumeric() {
                continue;
            }
        }
        let window_end = (after + 128).min(len);
        let window = read_range(reader, after, window_end)?;
        if let Some(r) = parse_ref_after(&window, 0) {
            if !refs.contains(&r) {
                refs.push(r);
            }
        } else {
            // Fall back only when the window is still a
            // prefix of `N G R` (long whitespace/digit
            // run); any other byte decides it finally,
            // e.g. `/Type /Metadata /Subtype …`.
            let mut stage = 0u8;
            let mut prefix = true;
            for &byte in &window {
                match (stage, byte) {
                    (0, b) if b.is_ascii_whitespace() => {}
                    (0, b) if b.is_ascii_digit() => stage = 1,
                    (1, b) if b.is_ascii_digit() => {}
                    (1, b) if b.is_ascii_whitespace() => stage = 2,
                    (2, b) if b.is_ascii_whitespace() => {}
                    (2, b) if b.is_ascii_digit() => stage = 3,
                    (3, b) if b.is_ascii_digit() => {}
                    (3, b) if b.is_ascii_whitespace() => stage = 4,
                    (4, b) if b.is_ascii_whitespace() => {}
                    _ => {
                        prefix = false;
                        break;
                    }
                }
            }
            if window_end < len && prefix {
                return fallback("pdf reference too spread out to stream");
            }
        }
    }
    Ok(refs)
}

/// Load an object's dictionary region: body start to the
/// first `stream` keyword (or body end), capped. Returns
/// `(dict_bytes, stream_keyword_at)`.
fn load_pdf_dict<R: Read + Seek>(
    reader: &mut R,
    start: u64,
    end: u64,
) -> StreamResult<(Vec<u8>, Option<u64>)> {
    let load_end = end.min(start + PDF_DICT_STREAM_CAP + 6);
    let loaded = read_range(reader, start, load_end)?;
    if let Some(rel) = find_all(&loaded, b"stream").first().copied() {
        if rel as u64 <= PDF_DICT_STREAM_CAP {
            return Ok((loaded[..rel].to_vec(), Some(start + rel as u64)));
        }
        return fallback("pdf dictionary too large to stream");
    }
    if end - start <= PDF_DICT_STREAM_CAP + 6 {
        return Ok((loaded, None));
    }
    fallback("pdf dictionary too large to stream")
}

/// Count strings `blank_pdf_strings` would blank in a
/// range, streaming. An unterminated hex string rescans in
/// the whole-buffer version, so it falls back instead of
/// diverging.
fn blank_strings_preview<R: Read + Seek>(
    reader: &mut R,
    start: u64,
    end: u64,
) -> StreamResult<usize> {
    let mut state = BlankStringsState::default();
    let mut buffer = vec![0u8; STREAM_STRIP_BUFFER_BYTES];
    let mut at = start;
    while at < end {
        let want = usize::try_from((end - at).min(buffer.len() as u64))
            .map_err(|_| DocumentStreamError::Fallback("document range too large".to_string()))?;
        read_exact_at(reader, at, &mut buffer[..want])?;
        state.apply(&mut buffer[..want]);
        at += want as u64;
    }
    if state.mode == BlankMode::Hex {
        return fallback("pdf unterminated hex string; whole-buffer strip");
    }
    Ok(state.blanked)
}

/// Stream data range of a PDF stream object, mirroring the
/// whole-buffer metadata/JS handling. `dict` is the loaded
/// dictionary region, `stream_at` the keyword position.
fn pdf_stream_data_range<R: Read + Seek>(
    reader: &mut R,
    dict: &[u8],
    stream_at: u64,
    body_end: u64,
    declared_length: bool,
) -> StreamResult<Option<(u64, u64)>> {
    let mut data_start = stream_at + 6;
    for skip in *b"\r\n" {
        if data_start < body_end && read_range(reader, data_start, data_start + 1)?[0] == skip {
            data_start += 1;
        }
    }
    let declared = if declared_length {
        find_all(dict, b"/Length").first().and_then(|at| {
            let mut i = at + b"/Length".len();
            while i < dict.len() && dict[i].is_ascii_whitespace() {
                i += 1;
            }
            let digits_start = i;
            let mut value: u64 = 0;
            while i < dict.len() && dict[i].is_ascii_digit() {
                value = value.checked_mul(10)? + u64::from(dict[i] - b'0');
                i += 1;
            }
            (i > digits_start).then_some(value)
        })
    } else {
        None
    };
    if let Some(declared_len) = declared
        && data_start + declared_len <= body_end
    {
        let probe_end = (data_start + declared_len + 11).min(body_end);
        let probe = read_range(reader, data_start + declared_len, probe_end)?;
        if find_all(&probe, b"endstream")
            .first()
            .is_some_and(|rel| *rel <= 2)
        {
            return Ok(Some((data_start, data_start + declared_len)));
        }
    }
    let Some(endstream_at) = find_in_range(reader, data_start, body_end, b"endstream")? else {
        return Ok(None);
    };
    let mut data_end = endstream_at;
    while data_end > data_start {
        let byte = read_range(reader, data_end - 1, data_end)?[0];
        if matches!(byte, b'\n' | b'\r') {
            data_end -= 1;
        } else {
            break;
        }
    }
    Ok(Some((data_start, data_end)))
}

/// Whether a range differs from the replacement the
/// whole-buffer JS neutraliser would write.
fn pdf_stream_changed<R: Read + Seek>(
    reader: &mut R,
    start: u64,
    end: u64,
    flate: bool,
) -> StreamResult<bool> {
    let mut buffer = vec![0u8; STREAM_STRIP_BUFFER_BYTES];
    let mut at = start;
    while at < end {
        let want = usize::try_from((end - at).min(buffer.len() as u64))
            .map_err(|_| DocumentStreamError::Fallback("document range too large".to_string()))?;
        read_exact_at(reader, at, &mut buffer[..want])?;
        for (i, &byte) in buffer[..want].iter().enumerate() {
            let replacement = if flate {
                zlib_spaces_byte(end - start, at + i as u64 - start).unwrap_or(b' ')
            } else {
                b' '
            };
            if byte != replacement {
                return Ok(true);
            }
        }
        at += want as u64;
    }
    Ok(false)
}

#[expect(clippy::too_many_lines)]
fn strip_pdf_streaming<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    len: u64,
) -> StreamResult<StreamStripOutcome> {
    let scan = scan_pdf(reader, len)?;
    if scan.encrypt {
        return refuse("encrypted pdf: metadata cannot be stripped safely");
    }
    if scan.overflow {
        return fallback("pdf structure too dense to stream");
    }
    let mut patches: Vec<Patch> = Vec::new();
    let mut removed = 0usize;

    // Trailer /ID [<…><…>] — a document fingerprint.
    for &at in &scan.id_at {
        let window_end = (at + 3 + 4096).min(len);
        let window = read_range(reader, at + 3, window_end)?;
        let mut i = 0;
        while i < window.len() && window[i].is_ascii_whitespace() {
            i += 1;
        }
        if i == window.len() && window_end < len {
            return fallback("pdf /ID too spread out to stream");
        }
        if window.get(i) == Some(&b'[') {
            let bracket = at + 3 + i as u64;
            let close = find_in_range(reader, bracket, len, b"]")?.unwrap_or(len);
            if blank_strings_preview(reader, bracket, close)? > 0 {
                removed += 1;
            }
            patches.push(Patch {
                start: bracket,
                end: close,
                tier: TIER_DICT,
                kind: PatchKind::BlankStrings,
            });
        }
    }

    for (obj, generation) in pdf_refs(reader, len, &scan.info_at, 5)? {
        let ranges = pdf_object_ranges(&scan, obj, generation);
        if ranges.is_empty() {
            return refuse(
                "pdf info dictionary is inside an object stream; \
                 cannot strip safely",
            );
        }
        for (start, end) in ranges {
            if blank_strings_preview(reader, start, end)? > 0 {
                removed += 1;
            }
            patches.push(Patch {
                start,
                end,
                tier: TIER_DICT,
                kind: PatchKind::BlankStrings,
            });
        }
    }

    for (obj, generation) in pdf_refs(reader, len, &scan.metadata_at, 9)? {
        let ranges = pdf_object_ranges(&scan, obj, generation);
        if ranges.is_empty() {
            return refuse(
                "pdf xmp metadata is inside an object stream; \
                 cannot strip safely",
            );
        }
        for (start, end) in ranges {
            let (dict, stream_at) = load_pdf_dict(reader, start, end)?;
            let Some(stream_at) = stream_at else {
                continue;
            };
            let Some((data_start, data_end)) =
                pdf_stream_data_range(reader, &dict, stream_at, end, true)?
            else {
                return refuse("malformed pdf: metadata stream has no end");
            };
            let flate = !find_all(&dict, b"FlateDecode").is_empty();
            let range_len = data_end - data_start;
            if flate {
                if !zlib_spaces_possible(range_len) {
                    return refuse("pdf xmp stream too small to neutralise safely");
                }
                patches.push(Patch {
                    start: data_start,
                    end: data_end,
                    tier: TIER_STREAM,
                    kind: PatchKind::ZlibSpaces,
                });
            } else if range_len >= XMP_MINIMAL.len() as u64 {
                patches.push(Patch {
                    start: data_start,
                    end: data_start + XMP_MINIMAL.len() as u64,
                    tier: TIER_STREAM,
                    kind: PatchKind::Bytes(XMP_MINIMAL.to_vec()),
                });
                patches.push(Patch {
                    start: data_start + XMP_MINIMAL.len() as u64,
                    end: data_end,
                    tier: TIER_STREAM,
                    kind: PatchKind::Fill(b' '),
                });
            } else {
                patches.push(Patch {
                    start: data_start,
                    end: data_end,
                    tier: TIER_STREAM,
                    kind: PatchKind::Fill(b' '),
                });
            }
            removed += 1;
        }
    }

    // Annotation / form / embedded-file / JavaScript
    // metadata, classified per plain object dictionary —
    // the same rules as the whole-buffer path, on loaded
    // dictionary regions only.
    let bodies: Vec<(u64, u64)> = scan
        .headers_line
        .iter()
        .filter_map(|&(_, _, body_start)| {
            let idx = scan.endobj_at.partition_point(|&e| e < body_start);
            scan.endobj_at.get(idx).map(|&end| (body_start, end))
        })
        .collect();
    let mut has_objstm = false;
    let mut has_annot_or_form = false;
    for &(start, end) in &bodies {
        let (dict, _) = load_pdf_dict(reader, start, end)?;
        let tokens = pdf_name_tokens(&dict, 0, dict.len());
        let has = |key: &str| tokens.iter().any(|t| t.name == key);
        if has("ByteRange") {
            return refuse(
                "signed pdf: stripping metadata would invalidate \
                 the signature",
            );
        }
        if has("XFA") {
            return refuse("pdf xfa form: metadata cannot be stripped safely");
        }
        has_objstm |= has("ObjStm");
        has_annot_or_form |= has("Annots") || has("AcroForm");
    }
    if has_objstm && has_annot_or_form {
        return refuse(
            "pdf annotations/form are inside an object stream; \
             cannot strip safely",
        );
    }
    let mut js_stream_refs: Vec<(u32, u32)> = Vec::new();
    for &(start, end) in &bodies {
        let (dict, _) = load_pdf_dict(reader, start, end)?;
        let mut out = dict.clone();
        let spans = pdf_dict_spans(&dict, 0, dict.len());
        let spans = if spans.is_empty() {
            vec![(0, dict.len())]
        } else {
            spans
        };
        let classify = |span: (usize, usize)| {
            let tokens = pdf_name_tokens(&dict, span.0, span.1);
            let has = |key: &str| tokens.iter().any(|t| t.name == key);
            let value_name = |key: &str| -> Option<String> {
                tokens
                    .iter()
                    .position(|t| t.name == key)
                    .and_then(|i| tokens.get(i + 1))
                    .map(|t| t.name.clone())
            };
            let subtype = value_name("Subtype");
            let obj_type = value_name("Type");
            (
                obj_type.as_deref() == Some("Annot")
                    || subtype
                        .as_deref()
                        .is_some_and(|s| ANNOT_SUBTYPES.contains(&s))
                    || has("Annots"),
                subtype.as_deref() == Some("Widget"),
                has("AcroForm") || has("FT"),
                matches!(obj_type.as_deref(), Some("Filespec" | "EmbeddedFile")) || has("EF"),
                value_name("S").as_deref() == Some("JavaScript"),
                has("PieceInfo"),
            )
        };
        for &span in &spans {
            let (mut is_annot, is_widget, mut is_form, mut is_filespec, mut is_js, mut piece) =
                classify(span);
            for &ancestor in &spans {
                if ancestor.0 <= span.0 && span.1 <= ancestor.1 && ancestor != span {
                    let (a, _, f, fs, js, p) = classify(ancestor);
                    is_annot |= a;
                    is_form |= f;
                    is_filespec |= fs;
                    is_js |= js;
                    piece |= p;
                }
            }
            if !is_annot && !is_form && !is_filespec && !is_js && !piece {
                continue;
            }
            let mut keys: Vec<&str> = Vec::new();
            if is_annot {
                if !is_widget {
                    keys.push("T");
                }
                keys.extend(["M", "CreationDate", "Subj", "NM", "Title"]);
            }
            if is_form {
                keys.extend(["TU", "TM"]);
            }
            if is_filespec {
                keys.extend(["Desc", "CreationDate", "ModDate", "CheckSum"]);
            }
            if piece {
                keys.push("LastModified");
            }
            for token in pdf_name_tokens(&dict, span.0, span.1) {
                let innermost = spans
                    .iter()
                    .filter(|s| s.0 <= token.end && token.end <= s.1)
                    .min_by_key(|s| s.1 - s.0);
                if innermost != Some(&span) {
                    continue;
                }
                let allow_name = token.name == "State" && is_annot;
                if allow_name || keys.contains(&token.name.as_str()) {
                    let at = skip_ws_comments(&dict, token.end, span.1);
                    if blank_pdf_value(&mut out, at, span.1, allow_name) {
                        removed += 1;
                    }
                }
                if is_js && token.name == "JS" {
                    let at = skip_ws_comments(&dict, token.end, span.1);
                    if let Some(r) = parse_ref_after(&dict, at) {
                        if !js_stream_refs.contains(&r) {
                            js_stream_refs.push(r);
                        }
                    } else if blank_pdf_value(&mut out, at, span.1, false) {
                        removed += 1;
                    }
                }
            }
        }
        patches.extend(region_diff_patches(start, &dict, &out, TIER_DICT));
    }
    for (obj, generation) in js_stream_refs {
        let ranges = pdf_object_ranges(&scan, obj, generation);
        if ranges.is_empty() {
            return refuse(
                "pdf javascript stream is inside an object stream; \
                 cannot strip safely",
            );
        }
        for (start, end) in ranges {
            let (dict, stream_at) = load_pdf_dict(reader, start, end)?;
            let Some(stream_at) = stream_at else {
                continue;
            };
            let Some((data_start, data_end)) =
                pdf_stream_data_range(reader, &dict, stream_at, end, false)?
            else {
                return refuse("malformed pdf: stream has no end");
            };
            if data_end <= data_start {
                continue;
            }
            let flate = !find_all(&dict, b"FlateDecode").is_empty();
            if flate && !zlib_spaces_possible(data_end - data_start) {
                return refuse("pdf javascript stream too small to neutralise safely");
            }
            if pdf_stream_changed(reader, data_start, data_end, flate)? {
                removed += 1;
            }
            patches.push(Patch {
                start: data_start,
                end: data_end,
                tier: TIER_STREAM,
                kind: if flate {
                    PatchKind::ZlibSpaces
                } else {
                    PatchKind::Fill(b' ')
                },
            });
        }
    }

    // Orphan plain-text XMP packets not referenced above.
    for &at in &scan.xmp_open_at {
        let idx = scan.xmp_close_at.partition_point(|&c| c < at);
        if let Some(&close) = scan.xmp_close_at.get(idx) {
            let packet_end = close + b"</x:xmpmeta>".len() as u64;
            if packet_end - at > 120 {
                patches.push(Patch {
                    start: at,
                    end: packet_end,
                    tier: TIER_ORPHAN_XMP,
                    kind: PatchKind::Fill(b' '),
                });
                removed += 1;
            }
        }
    }

    let written = copy_with_patches(reader, writer, len, &mut patches)?;
    Ok(StreamStripOutcome {
        format: Some("pdf"),
        removed_blocks: removed,
        bytes_written: written,
    })
}

// ------------------------------------------------------------ OLE

struct OleDirEntry {
    name: String,
    kind: u8,
    start: u32,
    size: u64,
}

/// Seek-reading twin of `strip_ole`: header, FAT, `MiniFAT`
/// and directory are read sector by sector (never the whole
/// file), summary streams become patches, then one copy
/// pass applies them.
#[expect(clippy::too_many_lines)]
fn strip_ole_streaming<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    len: u64,
) -> StreamResult<StreamStripOutcome> {
    let malformed =
        |what: &str| DocumentStreamError::Refuse(format!("malformed ole document: {what}"));
    if len < 512 {
        return Err(malformed("truncated header"));
    }
    let header = read_range(reader, 0, 512)?;
    let sector_shift = u16le(&header, 30).unwrap_or(0);
    if !(7..=12).contains(&sector_shift) {
        return Err(malformed("sector size"));
    }
    let sector_size = 1u64 << sector_shift;
    let mini_shift = u16le(&header, 32).unwrap_or(0);
    if mini_shift > 12 {
        return Err(malformed("mini sector size"));
    }
    let mini_size = 1u64 << mini_shift;
    let mini_cutoff = u64::from(u32le(&header, 56).unwrap_or(4096));
    let sector_at = |sid: u32| -> Option<u64> {
        let at = (u64::from(sid) + 1) * sector_size;
        (at + sector_size <= len).then_some(at)
    };
    let read_sector = |reader: &mut R, sid: u32| -> StreamResult<Vec<u8>> {
        let at = sector_at(sid).ok_or_else(|| malformed("sector out of range"))?;
        read_range(reader, at, at + sector_size)
    };
    // FAT sector list: DIFAT array in the header plus extra
    // DIFAT sectors, read one at a time.
    let mut fat_sectors: Vec<u32> = Vec::new();
    for i in 0..109 {
        let sid = u32le(&header, 76 + i * 4).unwrap_or(0xFFFF_FFFF);
        if sid != 0xFFFF_FFFF {
            fat_sectors.push(sid);
        }
    }
    let mut difat = u32le(&header, 68).unwrap_or(0xFFFF_FFFF);
    let mut guard = 0;
    while difat != 0xFFFF_FFFE && difat != 0xFFFF_FFFF {
        guard += 1;
        if guard > 10_000 {
            return Err(malformed("difat chain loop"));
        }
        let sector = read_sector(reader, difat).map_err(|_| malformed("difat sector"))?;
        let per = usize::try_from(sector_size / 4 - 1).unwrap_or(0);
        for i in 0..per {
            let sid = u32le(&sector, i * 4).unwrap_or(0xFFFF_FFFF);
            if sid != 0xFFFF_FFFF {
                fat_sectors.push(sid);
            }
        }
        difat = u32le(&sector, per * 4).unwrap_or(0xFFFF_FFFF);
    }
    if fat_sectors.len() > MAX_STRUCTURE_ITEMS {
        return fallback("ole fat too large to stream");
    }
    // FAT entries on demand, one cached sector.
    let mut fat_cache: Option<(u32, Vec<u8>)> = None;
    let mut fat_entry = |reader: &mut R, sid: u32| -> StreamResult<Option<u32>> {
        let per = sector_size / 4;
        let index = usize::try_from(u64::from(sid) / per).unwrap_or(usize::MAX);
        let Some(&fat_sid) = fat_sectors.get(index) else {
            return Ok(None);
        };
        if fat_cache.as_ref().map(|(cached, _)| *cached) != Some(fat_sid) {
            let sector = match sector_at(fat_sid) {
                Some(at) => read_range(reader, at, at + sector_size)?,
                None => return Ok(None),
            };
            fat_cache = Some((fat_sid, sector));
        }
        let sector = &fat_cache.as_ref().expect("cache filled").1;
        Ok(u32le(
            sector,
            usize::try_from(u64::from(sid) % per * 4).unwrap_or(0),
        ))
    };
    let chain = |reader: &mut R,
                 fat_entry: &mut dyn FnMut(&mut R, u32) -> StreamResult<Option<u32>>,
                 start: u32|
     -> StreamResult<Vec<u32>> {
        let mut out = Vec::new();
        let mut sid = start;
        while sid != 0xFFFF_FFFE {
            if sid >= 0xFFFF_FFFA || out.len() as u64 > len / sector_size + 1 {
                return Err(malformed("sector chain"));
            }
            if sector_at(sid).is_none() {
                return Err(malformed("sector out of range"));
            }
            out.push(sid);
            sid = fat_entry(reader, sid)?.ok_or_else(|| malformed("fat entry"))?;
        }
        Ok(out)
    };
    // Directory entries, sector by sector.
    let dir_start = u32le(&header, 48).unwrap_or(0xFFFF_FFFF);
    let dir_chain = chain(reader, &mut fat_entry, dir_start)?;
    if dir_chain.len() as u64 * sector_size > XML_PART_STREAM_CAP {
        return fallback("ole directory too large to stream");
    }
    let mut dir: Vec<OleDirEntry> = Vec::new();
    for sid in dir_chain {
        let sector = read_sector(reader, sid).map_err(|_| malformed("directory"))?;
        for chunk in sector.as_chunks::<128>().0 {
            let name_len = usize::from(u16le(chunk, 64).unwrap_or(0));
            if !(2..=64).contains(&name_len) {
                continue;
            }
            let units: Vec<u16> = chunk[..name_len - 2]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .collect();
            dir.push(OleDirEntry {
                name: String::from_utf16_lossy(&units),
                kind: chunk[66],
                start: u32le(chunk, 116).unwrap_or(0xFFFF_FFFF),
                size: u64le(chunk, 120).unwrap_or(0),
            });
        }
    }
    let root_start = dir.iter().find(|e| e.kind == 5).map(|e| e.start);
    // MiniFAT entries on demand, one cached sector.
    let minifat_start = u32le(&header, 60).unwrap_or(0xFFFF_FFFF);
    let minifat_chain: Vec<u32> = if minifat_start != 0xFFFF_FFFE && minifat_start != 0xFFFF_FFFF {
        chain(reader, &mut fat_entry, minifat_start)?
    } else {
        Vec::new()
    };
    let mut minifat_cache: Option<(u32, Vec<u8>)> = None;
    let mut minifat_entry = |reader: &mut R, mini_sid: u32| -> StreamResult<Option<u32>> {
        let per = sector_size / 4;
        let index = usize::try_from(u64::from(mini_sid) / per).unwrap_or(usize::MAX);
        let Some(&sector_sid) = minifat_chain.get(index) else {
            return Ok(None);
        };
        if minifat_cache.as_ref().map(|(cached, _)| *cached) != Some(sector_sid) {
            let at = sector_at(sector_sid).ok_or_else(|| malformed("minifat"))?;
            minifat_cache = Some((sector_sid, read_range(reader, at, at + sector_size)?));
        }
        let sector = &minifat_cache.as_ref().expect("cache filled").1;
        Ok(u32le(
            sector,
            usize::try_from(u64::from(mini_sid) % per * 4).unwrap_or(0),
        ))
    };
    let root_chain: Vec<u32> = match root_start {
        Some(start) if start != 0xFFFF_FFFF => chain(reader, &mut fat_entry, start)?,
        _ => Vec::new(),
    };

    let mut patches: Vec<Patch> = Vec::new();
    let mut removed = 0usize;
    for entry in &dir {
        if entry.kind != 2 {
            continue;
        }
        let fmtid: Option<[u8; 16]> = match entry.name.as_str() {
            "\u{5}SummaryInformation" => Some([
                0xE0, 0x85, 0x9F, 0xF2, 0xF9, 0x4F, 0x68, 0x10, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27,
                0xB3, 0xD9,
            ]),
            "\u{5}DocumentSummaryInformation" => Some([
                0x02, 0xD5, 0xCD, 0xD5, 0x9C, 0x2E, 0x1B, 0x10, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C,
                0xF9, 0xAE,
            ]),
            _ => None,
        };
        let Some(fmtid) = fmtid else { continue };
        let size = entry.size;
        // Logical byte ranges of the stream in the file, as
        // contiguous runs (sector / mini-sector spans).
        let mut runs: Vec<(u64, u64)> = Vec::new(); // (file_at, run_len)
        let mut covered = 0u64;
        if size < mini_cutoff && mini_cutoff > 0 {
            let mut mini_sid = entry.start;
            while covered < size {
                if mini_sid >= 0xFFFF_FFFA {
                    return Err(malformed("mini chain"));
                }
                let byte_at = u64::from(mini_sid) * mini_size;
                let root_sector = root_chain
                    .get(usize::try_from(byte_at / sector_size).unwrap_or(usize::MAX))
                    .ok_or_else(|| malformed("mini stream range"))?;
                let base = sector_at(*root_sector).ok_or_else(|| malformed("root sector"))?
                    + byte_at % sector_size;
                let run = mini_size.min(size - covered);
                runs.push((base, run));
                covered += run;
                if covered >= size {
                    break;
                }
                mini_sid =
                    minifat_entry(reader, mini_sid)?.ok_or_else(|| malformed("minifat entry"))?;
            }
        } else {
            for sid in chain(reader, &mut fat_entry, entry.start)? {
                if covered >= size {
                    break;
                }
                let base = sector_at(sid).ok_or_else(|| malformed("stream"))?;
                let run = sector_size.min(size - covered);
                runs.push((base, run));
                covered += run;
            }
        }
        if covered < size {
            return Err(malformed("summary stream truncated"));
        }
        // Changed? Compare original bytes with the empty
        // property set, run by run (whole-buffer rule: only
        // count/write when different; writing identical
        // patches would be harmless but the count matters).
        let mut changed = false;
        let mut logical = 0u64;
        for &(base, run) in &runs {
            let original = read_range(reader, base, base + run)?;
            for (i, &byte) in original.iter().enumerate() {
                // Below 56 bytes the whole-buffer replacement
                // is all zeros (no header written).
                let replacement = if size >= 56 {
                    ole_summary_byte(logical + i as u64, &fmtid)
                } else {
                    0
                };
                if byte != replacement {
                    changed = true;
                    break;
                }
            }
            logical += run;
            if changed {
                break;
            }
        }
        if changed {
            removed += 1;
            let mut logical_start = 0u64;
            for &(base, run) in &runs {
                patches.push(Patch {
                    start: base,
                    end: base + run,
                    tier: TIER_DICT,
                    kind: if size >= 56 {
                        PatchKind::OleSummary {
                            logical_start,
                            fmtid,
                        }
                    } else {
                        PatchKind::Fill(0)
                    },
                });
                logical_start += run;
            }
        }
    }
    let written = copy_with_patches(reader, writer, len, &mut patches)?;
    Ok(StreamStripOutcome {
        format: Some("ole-office"),
        removed_blocks: removed,
        bytes_written: written,
    })
}

// ------------------------------------------------------------ ZIP

struct ZipEntryMeta {
    name: String,
    flags: u16,
    method: u16,
    dos_time: u16,
    dos_date: u16,
    crc: u32,
    comp_size: u64,
    size: u64,
    local_offset: u64,
}

/// Parse the central directory by seeking, entry by entry —
/// the `read_zip` rules without loading entry data.
fn read_zip_central<R: Read + Seek>(reader: &mut R, len: u64) -> StreamResult<Vec<ZipEntryMeta>> {
    let malformed = |what: &str| DocumentStreamError::Refuse(format!("malformed zip: {what}"));
    let search_from = len.saturating_sub(65_557);
    let tail = read_range(reader, search_from, len)?;
    let mut eocd = None;
    for at in find_all(&tail, b"PK\x05\x06") {
        if at + 22 <= tail.len() {
            let comment = usize::from(u16le(&tail, at + 20).unwrap_or(0));
            if at + 22 + comment == tail.len() {
                eocd = Some(search_from + at as u64);
            }
        }
    }
    let eocd = eocd.ok_or_else(|| malformed("no end of central directory"))?;
    let eocd_bytes = read_range(reader, eocd, eocd + 22)?;
    let mut count = u64::from(u16le(&eocd_bytes, 10).unwrap_or(0));
    let mut cd_offset = u64::from(u32le(&eocd_bytes, 16).unwrap_or(0));
    if count == 0xFFFF || cd_offset == 0xFFFF_FFFF {
        if eocd < 20 {
            return Err(malformed("zip64 locator missing"));
        }
        let locator = read_range(reader, eocd - 20, eocd)?;
        if &locator[..4] != b"PK\x06\x07" {
            return Err(malformed("zip64 locator missing"));
        }
        let rec_at = u64le(&locator, 8).ok_or_else(|| malformed("zip64"))?;
        let record = read_range(reader, rec_at, rec_at + 56)
            .map_err(|_| malformed("zip64 record missing"))?;
        if &record[..4] != b"PK\x06\x06" {
            return Err(malformed("zip64 record missing"));
        }
        count = u64le(&record, 32).ok_or_else(|| malformed("zip64"))?;
        cd_offset = u64le(&record, 48).ok_or_else(|| malformed("zip64"))?;
    }
    if count > MAX_STRUCTURE_ITEMS as u64 {
        return fallback("zip entry count too large to stream");
    }
    let mut entries = Vec::new();
    let mut at = cd_offset;
    for _ in 0..count {
        let fixed =
            read_range(reader, at, at + 46).map_err(|_| malformed("central directory entry"))?;
        if &fixed[..4] != b"PK\x01\x02" {
            return Err(malformed("central directory entry"));
        }
        let flags = u16le(&fixed, 8).unwrap_or(0);
        let method = u16le(&fixed, 10).unwrap_or(0);
        let dos_time = u16le(&fixed, 12).unwrap_or(0);
        let dos_date = u16le(&fixed, 14).unwrap_or(0);
        let crc = u32le(&fixed, 16).unwrap_or(0);
        let mut comp_size = u64::from(u32le(&fixed, 20).unwrap_or(0));
        let mut size = u64::from(u32le(&fixed, 24).unwrap_or(0));
        let name_len = u64::from(u16le(&fixed, 28).unwrap_or(0));
        let extra_len = u64::from(u16le(&fixed, 30).unwrap_or(0));
        let comment_len = u64::from(u16le(&fixed, 32).unwrap_or(0));
        let mut local_offset = u64::from(u32le(&fixed, 42).unwrap_or(0));
        let name_start = at + 46;
        let name_bytes = read_range(reader, name_start, name_start + name_len)
            .map_err(|_| malformed("entry name"))?;
        let name = String::from_utf8_lossy(&name_bytes).into_owned();
        let extra_start = name_start + name_len;
        let extra = read_range(reader, extra_start, extra_start + extra_len)
            .map_err(|_| malformed("entry extra"))?;
        let mut e = 0;
        while e + 4 <= extra.len() {
            let tag = u16le(&extra, e).unwrap_or(0);
            let field_len = usize::from(u16le(&extra, e + 2).unwrap_or(0));
            let body = extra
                .get(e + 4..e + 4 + field_len)
                .ok_or_else(|| malformed("extra field"))?;
            if tag == 0x0001 {
                let mut p = 0;
                let mut take = |slot: &mut u64| {
                    if *slot == 0xFFFF_FFFF {
                        if let Some(v) = u64le(body, p) {
                            *slot = v;
                        }
                        p += 8;
                    }
                };
                take(&mut size);
                take(&mut comp_size);
                take(&mut local_offset);
            }
            e += 4 + field_len;
        }
        at = extra_start + extra_len + comment_len;
        entries.push(ZipEntryMeta {
            name,
            flags,
            method,
            dos_time,
            dos_date,
            crc,
            comp_size,
            size,
            local_offset,
        });
    }
    Ok(entries)
}

/// Decompressed entry data as a bounded reader over the
/// source file: stored entries read in place, deflated
/// entries decode streaming. CRC/size verification is the
/// caller's job as bytes flow through.
fn entry_reader<'a, R: Read + Seek>(
    reader: &'a mut R,
    entry: &ZipEntryMeta,
) -> StreamResult<Box<dyn Read + 'a>> {
    let malformed = |what: &str| DocumentStreamError::Refuse(format!("malformed zip: {what}"));
    if entry.flags & 1 != 0 {
        return refuse("encrypted office document: metadata cannot be stripped safely");
    }
    let local = entry.local_offset;
    let fixed = read_range(reader, local, local + 30).map_err(|_| malformed("local header"))?;
    if &fixed[..4] != b"PK\x03\x04" {
        return Err(malformed("local header"));
    }
    let l_name = u64::from(u16le(&fixed, 26).unwrap_or(0));
    let l_extra = u64::from(u16le(&fixed, 28).unwrap_or(0));
    let data_start = local + 30 + l_name + l_extra;
    reader
        .seek(SeekFrom::Start(data_start))
        .map_err(|e| io_refuse("seeking in document", &e))?;
    let bounded = reader.by_ref().take(entry.comp_size);
    match entry.method {
        0 => Ok(Box::new(bounded)),
        8 => Ok(Box::new(flate2::read::DeflateDecoder::new(bounded))),
        method => refuse(format!(
            "office document uses unsupported zip compression \
             method {method}; cannot strip safely"
        )),
    }
}

/// Copy a reader to the writer counting CRC and bytes.
fn copy_counting<R: Read, W: Write>(source: &mut R, writer: &mut W) -> StreamResult<(u32, u64)> {
    let mut buffer = vec![0u8; STREAM_STRIP_BUFFER_BYTES];
    let mut crc = 0xFFFF_FFFFu32;
    let mut total = 0u64;
    loop {
        let read = source
            .read(&mut buffer)
            .map_err(|e| io_refuse("reading document entry", &e))?;
        if read == 0 {
            break;
        }
        crc = crc32_update(crc, &buffer[..read]);
        writer
            .write_all(&buffer[..read])
            .map_err(|e| io_refuse("writing stripped document", &e))?;
        total += read as u64;
    }
    Ok((crc ^ 0xFFFF_FFFF, total))
}

/// Temporary spool file for a large embedded-media part,
/// deleted on drop (including error paths). The name is
/// unguessable enough for an app-private temp dir and the
/// file is created exclusively.
struct TempSpool {
    path: std::path::PathBuf,
    file: std::fs::File,
}

impl TempSpool {
    fn create() -> StreamResult<Self> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        for _ in 0..16 {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "aether-doc-strip-{}-{stamp}-{n}.tmp",
                std::process::id()
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .read(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => return Ok(Self { path, file }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(io_refuse("creating document spool", &e)),
            }
        }
        refuse("creating document spool: name collision")
    }
}

impl Drop for TempSpool {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Streaming ZIP writer mirroring `write_zip`: stored
/// entries, DOS-epoch timestamps, ZIP64 when needed, local
/// headers patched by seeking back after each entry.
struct ZipStreamWriter<W: Write + Seek> {
    writer: W,
    central: Vec<u8>,
    written: u64,
    entries: u64,
}

impl<W: Write + Seek> ZipStreamWriter<W> {
    fn new(writer: W) -> Self {
        Self {
            writer,
            central: Vec::new(),
            written: 0,
            entries: 0,
        }
    }

    fn write_raw(&mut self, bytes: &[u8]) -> StreamResult<()> {
        self.writer
            .write_all(bytes)
            .map_err(|e| io_refuse("writing stripped document", &e))?;
        self.written += bytes.len() as u64;
        Ok(())
    }

    /// Write one entry; `expected_size` is the source
    /// entry's uncompressed size (transforms only shrink,
    /// replacement constants are tiny), used only for the
    /// ZIP64 decision. `fill` streams the entry data into
    /// the writer and returns its `(crc, size)`.
    fn entry(
        &mut self,
        name: &str,
        expected_size: u64,
        fill: impl FnOnce(&mut W) -> StreamResult<(u32, u64)>,
    ) -> StreamResult<()> {
        let offset = self.written;
        let zip64 = expected_size > 0xFFFF_FFFF || offset > 0xFFFF_FFFF;
        let flags: u16 = if name.is_ascii() { 0 } else { 0x0800 };
        let mut extra = Vec::new();
        if zip64 {
            extra.extend_from_slice(&0x0001u16.to_le_bytes());
            extra.extend_from_slice(&24u16.to_le_bytes());
            extra.extend_from_slice(&[0u8; 24]); // patched below
        }
        let header_at = self.written;
        let mut header = Vec::new();
        header.extend_from_slice(b"PK\x03\x04");
        header.extend_from_slice(&if zip64 { 45u16 } else { 20 }.to_le_bytes());
        header.extend_from_slice(&flags.to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes()); // stored
        header.extend_from_slice(&0u16.to_le_bytes()); // DOS time: epoch
        header.extend_from_slice(&0x21u16.to_le_bytes()); // 1980-01-01
        header.extend_from_slice(&[0u8; 12]); // crc + sizes, patched
        header.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
        header.extend_from_slice(&u16::try_from(extra.len()).unwrap_or(0).to_le_bytes());
        header.extend_from_slice(name.as_bytes());
        header.extend_from_slice(&extra);
        self.write_raw(&header)?;
        let (crc, size) = fill(&mut self.writer)?;
        self.written += size;
        if !zip64 && size > 0xFFFF_FFFF {
            return fallback("zip entry grew past zip64 decision; whole-buffer strip");
        }
        // Patch the local header (and ZIP64 extra) in place.
        let end_at = self.written;
        self.writer
            .seek(SeekFrom::Start(header_at + 14))
            .map_err(|e| io_refuse("seeking in stripped document", &e))?;
        let fixed = if zip64 {
            0xFFFF_FFFF
        } else {
            u32::try_from(size).unwrap_or(0xFFFF_FFFF)
        };
        let mut patch = Vec::new();
        patch.extend_from_slice(&crc.to_le_bytes());
        patch.extend_from_slice(&fixed.to_le_bytes());
        patch.extend_from_slice(&fixed.to_le_bytes());
        self.writer
            .write_all(&patch)
            .map_err(|e| io_refuse("writing stripped document", &e))?;
        if zip64 {
            self.writer
                .seek(SeekFrom::Start(header_at + 30 + name.len() as u64 + 4))
                .map_err(|e| io_refuse("seeking in stripped document", &e))?;
            let mut extra_patch = Vec::new();
            extra_patch.extend_from_slice(&size.to_le_bytes());
            extra_patch.extend_from_slice(&size.to_le_bytes());
            extra_patch.extend_from_slice(&offset.to_le_bytes());
            self.writer
                .write_all(&extra_patch)
                .map_err(|e| io_refuse("writing stripped document", &e))?;
        }
        self.writer
            .seek(SeekFrom::Start(end_at))
            .map_err(|e| io_refuse("seeking in stripped document", &e))?;
        // Central directory record, same layout as write_zip.
        let central = &mut self.central;
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&45u16.to_le_bytes()); // version made by
        central.extend_from_slice(&if zip64 { 45u16 } else { 20 }.to_le_bytes());
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0x21u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&fixed.to_le_bytes());
        central.extend_from_slice(&fixed.to_le_bytes());
        central.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
        central.extend_from_slice(&u16::try_from(extra.len()).unwrap_or(0).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(
            &if zip64 {
                0xFFFF_FFFF
            } else {
                u32::try_from(offset).unwrap_or(0xFFFF_FFFF)
            }
            .to_le_bytes(),
        );
        central.extend_from_slice(name.as_bytes());
        if zip64 {
            central.extend_from_slice(&0x0001u16.to_le_bytes());
            central.extend_from_slice(&24u16.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
        }
        self.entries += 1;
        Ok(())
    }

    fn finish(mut self) -> StreamResult<u64> {
        let cd_offset = self.written;
        let central = std::mem::take(&mut self.central);
        self.write_raw(&central)?;
        let count = self.entries;
        let zip64 = count > 0xFFFF || cd_offset > 0xFFFF_FFFF || central.len() as u64 > 0xFFFF_FFFF;
        if zip64 {
            let rec_at = self.written;
            let mut record = Vec::new();
            record.extend_from_slice(b"PK\x06\x06");
            record.extend_from_slice(&44u64.to_le_bytes());
            record.extend_from_slice(&45u16.to_le_bytes());
            record.extend_from_slice(&45u16.to_le_bytes());
            record.extend_from_slice(&0u32.to_le_bytes());
            record.extend_from_slice(&0u32.to_le_bytes());
            record.extend_from_slice(&count.to_le_bytes());
            record.extend_from_slice(&count.to_le_bytes());
            record.extend_from_slice(&(central.len() as u64).to_le_bytes());
            record.extend_from_slice(&cd_offset.to_le_bytes());
            record.extend_from_slice(b"PK\x06\x07");
            record.extend_from_slice(&0u32.to_le_bytes());
            record.extend_from_slice(&rec_at.to_le_bytes());
            record.extend_from_slice(&1u32.to_le_bytes());
            self.write_raw(&record)?;
        }
        let mut eocd = Vec::new();
        eocd.extend_from_slice(b"PK\x05\x06");
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        let count16 = if zip64 {
            0xFFFF
        } else {
            u16::try_from(count).unwrap_or(0xFFFF)
        };
        eocd.extend_from_slice(&count16.to_le_bytes());
        eocd.extend_from_slice(&count16.to_le_bytes());
        let cd_size = if zip64 {
            0xFFFF_FFFF
        } else {
            u32::try_from(central.len()).unwrap_or(0xFFFF_FFFF)
        };
        let cd_off = if zip64 {
            0xFFFF_FFFF
        } else {
            u32::try_from(cd_offset).unwrap_or(0xFFFF_FFFF)
        };
        eocd.extend_from_slice(&cd_size.to_le_bytes());
        eocd.extend_from_slice(&cd_off.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes()); // comment
        self.write_raw(&eocd)?;
        self.writer
            .flush()
            .map_err(|e| io_refuse("writing stripped document", &e))?;
        Ok(self.written)
    }
}

/// Verify a streamed source entry against its central
/// directory CRC/size (the `read_zip` rule).
fn verify_source(entry: &ZipEntryMeta, crc: u32, size: u64) -> StreamResult<()> {
    if crc != entry.crc || size != entry.size {
        return refuse("malformed zip: entry size/crc mismatch");
    }
    Ok(())
}

/// Load one entry decompressed, capped; verifies CRC/size.
fn load_entry<R: Read + Seek>(
    reader: &mut R,
    entry: &ZipEntryMeta,
    cap: u64,
) -> StreamResult<Vec<u8>> {
    if entry.size > cap {
        return fallback("zip part too large to stream; whole-buffer strip");
    }
    let mut source = entry_reader(reader, entry)?;
    let mut data = Vec::new();
    source
        .by_ref()
        .take(cap + 1)
        .read_to_end(&mut data)
        .map_err(|_| DocumentStreamError::Refuse("malformed zip: deflate stream".to_string()))?;
    if data.len() as u64 > cap {
        return fallback("zip part too large to stream; whole-buffer strip");
    }
    verify_source(
        entry,
        crc32_update(0xFFFF_FFFF, &data) ^ 0xFFFF_FFFF,
        data.len() as u64,
    )?;
    Ok(data)
}

#[expect(
    clippy::too_many_lines,
    clippy::case_sensitive_file_extension_comparisons
)]
fn strip_zip_streaming<R: Read + Seek, W: Write + Seek>(
    reader: &mut R,
    writer: W,
    len: u64,
) -> StreamResult<StreamStripOutcome> {
    let entries = read_zip_central(reader, len)?;
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    let ooxml = names.contains(&"[Content_Types].xml");
    let odf = names.contains(&"META-INF/manifest.xml") && names.contains(&"mimetype");
    if !ooxml && !odf {
        // Generic ZIP: not claimed as stripped, copied
        // verbatim (the caller discards the copy).
        let mut writer = writer;
        let written = copy_with_patches(reader, &mut writer, len, &mut [])?;
        return Ok(StreamStripOutcome {
            format: None,
            removed_blocks: 0,
            bytes_written: written,
        });
    }
    // Whole-buffer read_zip refuses encrypted / unsupported
    // entries even when they would be dropped; mirror that
    // before writing anything.
    for entry in &entries {
        if entry.flags & 1 != 0 {
            return refuse("encrypted office document: metadata cannot be stripped safely");
        }
        if !matches!(entry.method, 0 | 8) {
            return refuse(format!(
                "office document uses unsupported zip compression \
                 method {}; cannot strip safely",
                entry.method
            ));
        }
    }
    let mut zip = ZipStreamWriter::new(writer);
    let mut removed = 0usize;
    for entry in &entries {
        let lower = entry.name.to_ascii_lowercase();
        let base = lower.rsplit('/').next().unwrap_or_default();
        // Thumbnails and printer settings: dropped outright
        // (still CRC-verified, like read_zip).
        if lower.starts_with("docprops/thumbnail.")
            || lower.starts_with("thumbnails/")
            || base.starts_with("printersettings")
        {
            let mut source = entry_reader(reader, entry)?;
            let (crc, size) = copy_counting(&mut source, &mut std::io::sink())?;
            verify_source(entry, crc, size)?;
            removed += 1;
            continue;
        }
        let replacement: Option<&[u8]> = match lower.as_str() {
            "docprops/core.xml" => Some(CORE_XML_EMPTY),
            "docprops/app.xml" | "docprops/custom.xml" => Some(APP_XML_EMPTY),
            "meta.xml" => Some(META_XML_EMPTY),
            _ => None,
        };
        if let Some(replacement) = replacement {
            // Verify + compare against the source, streaming.
            let mut source = entry_reader(reader, entry)?;
            let mut crc = 0xFFFF_FFFFu32;
            let mut total = 0u64;
            let mut identical = entry.size == replacement.len() as u64;
            let mut buffer = vec![0u8; STREAM_STRIP_BUFFER_BYTES];
            loop {
                let read = source
                    .read(&mut buffer)
                    .map_err(|e| io_refuse("reading document entry", &e))?;
                if read == 0 {
                    break;
                }
                crc = crc32_update(crc, &buffer[..read]);
                if identical {
                    let start = usize::try_from(total).unwrap_or(usize::MAX);
                    if replacement.get(start..start + read) != Some(&buffer[..read]) {
                        identical = false;
                    }
                }
                total += read as u64;
            }
            verify_source(entry, crc ^ 0xFFFF_FFFF, total)?;
            if !identical {
                removed += 1;
            }
            let replacement = replacement.to_vec();
            zip.entry(&entry.name, replacement.len() as u64, |out| {
                let mut slice: &[u8] = &replacement;
                copy_counting(&mut slice, out)
            })?;
            continue;
        }
        if entry.dos_time != 0 || entry.dos_date != 0x21 {
            removed += 1;
        }
        let media_part = lower.contains("/media/")
            || lower.starts_with("pictures/")
            || lower.starts_with("media/");
        let xml_part = lower.ends_with(".xml") || lower.ends_with(".rels");
        if media_part && !xml_part && entry.size > EMBEDDED_MEDIA_MEMORY_CAP {
            // Large embedded media: spool decompressed to a
            // temp file, stream-strip it (media or document
            // container), then stream it into the archive.
            let mut spool = TempSpool::create()?;
            {
                let mut source = entry_reader(reader, entry)?;
                let (crc, size) = copy_counting(&mut source, &mut spool.file)?;
                verify_source(entry, crc, size)?;
            }
            let mut stripped = TempSpool::create()?;
            spool
                .file
                .seek(SeekFrom::Start(0))
                .map_err(|e| io_refuse("seeking in document spool", &e))?;
            let mut head = [0u8; 16];
            let head_read = spool
                .file
                .read(&mut head)
                .map_err(|e| io_refuse("reading document spool", &e))?;
            let head = &head[..head_read];
            let outcome = if is_document_magic(head) {
                strip_document_metadata_streaming(&mut spool.file, &mut stripped.file)?
            } else if streaming_strip_format(head).is_some() {
                strip_media_metadata_streaming(&mut spool.file, &mut stripped.file)
                    .map_err(DocumentStreamError::Refuse)?
            } else {
                spool
                    .file
                    .seek(SeekFrom::Start(0))
                    .map_err(|e| io_refuse("seeking in document spool", &e))?;
                let (_, size) = copy_counting(&mut spool.file, &mut stripped.file)?;
                StreamStripOutcome {
                    format: None,
                    removed_blocks: 0,
                    bytes_written: size,
                }
            };
            if outcome.changed() {
                removed += outcome.removed_blocks;
            }
            stripped
                .file
                .seek(SeekFrom::Start(0))
                .map_err(|e| io_refuse("seeking in document spool", &e))?;
            zip.entry(&entry.name, entry.size, |out| {
                copy_counting(&mut stripped.file, out)
            })?;
            continue;
        }
        if xml_part || media_part {
            // Bounded load, then the exact whole-buffer
            // transform sequence (media strip, then XML
            // scrub).
            let cap = if xml_part {
                XML_PART_STREAM_CAP
            } else {
                EMBEDDED_MEDIA_MEMORY_CAP
            };
            let mut data = load_entry(reader, entry, cap)?;
            if media_part {
                let outcome = crate::metadata_strip::strip_media_metadata(&data)
                    .map_err(DocumentStreamError::Refuse)?;
                if outcome.changed() {
                    removed += outcome.removed_blocks;
                    data = outcome.bytes.into_owned();
                }
            }
            if xml_part {
                if lower.ends_with(".rels") {
                    let (scrubbed, changed) = remove_xml_elements_mentioning(
                        &data,
                        "Relationship",
                        &["thumbnail", "printerSettings"],
                    );
                    if changed {
                        removed += 1;
                        data = scrubbed;
                    }
                }
                if lower == "[content_types].xml" {
                    let (scrubbed, changed) = remove_xml_elements_mentioning(
                        &data,
                        "Override",
                        &["thumbnail", "printerSettings"],
                    );
                    if changed {
                        removed += 1;
                        data = scrubbed;
                    }
                }
                let (scrubbed, changed) = scrub_xml(&data);
                if changed {
                    removed += 1;
                    data = scrubbed;
                }
            }
            zip.entry(&entry.name, entry.size, |out| {
                let mut slice: &[u8] = &data;
                copy_counting(&mut slice, out)
            })?;
            continue;
        }
        // Untouched part: stream through, verifying source.
        let mut source = entry_reader(reader, entry)?;
        let mut source_crc_size = None;
        zip.entry(&entry.name, entry.size, |out| {
            let result = copy_counting(&mut source, out)?;
            source_crc_size = Some(result);
            Ok(result)
        })?;
        let (crc, size) = source_crc_size.expect("entry fill ran");
        verify_source(entry, crc, size)?;
    }
    let written = zip.finish()?;
    Ok(StreamStripOutcome {
        format: Some(if ooxml { "ooxml" } else { "odf" }),
        removed_blocks: removed,
        bytes_written: written,
    })
}

/// True when `head` starts a document container this
/// stripper handles (PDF, OOXML/ODF ZIP, legacy OLE).
#[must_use]
pub fn is_document_magic(head: &[u8]) -> bool {
    head.starts_with(b"%PDF-")
        || head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
        || head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
}

/// Strip document metadata from `reader` into `writer`,
/// streaming — constant memory in the document size (see
/// module docs for the bounded structures and caps).
///
/// # Errors
///
/// [`DocumentStreamError::Refuse`] for an encrypted, signed,
/// object-stream-hidden or malformed document (fail closed,
/// discard the partial output, never send the original);
/// [`DocumentStreamError::Fallback`] when a bounded
/// structure exceeds its streaming cap and the caller should
/// run the whole-buffer stripper instead.
pub fn strip_document_metadata_streaming<R: Read + Seek, W: Write + Seek>(
    reader: &mut R,
    writer: &mut W,
) -> StreamResult<StreamStripOutcome> {
    let len = file_len(reader)?;
    let head = read_range(reader, 0, len.min(16))?;
    let outcome = if head.starts_with(b"%PDF-") {
        strip_pdf_streaming(reader, writer, len)?
    } else if head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
    {
        // The ZIP writer owns the sink; hand it a reborrow
        // wrapper so the caller's writer stays usable.
        struct Reborrow<'a, W: Write + Seek>(&'a mut W);
        impl<W: Write + Seek> Write for Reborrow<'_, W> {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.0.flush()
            }
        }
        impl<W: Write + Seek> Seek for Reborrow<'_, W> {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.0.seek(pos)
            }
        }
        strip_zip_streaming(reader, Reborrow(writer), len)?
    } else if head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        strip_ole_streaming(reader, writer, len)?
    } else {
        let written = copy_with_patches(reader, writer, len, &mut [])?;
        StreamStripOutcome {
            format: None,
            removed_blocks: 0,
            bytes_written: written,
        }
    };
    writer
        .flush()
        .map_err(|e| io_refuse("writing stripped document", &e))?;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document_strip::{
        ZipEntry, blank_pdf_strings, read_zip, strip_document_metadata, write_zip, zlib_spaces,
    };
    use std::io::Cursor;

    /// Streaming output must equal the whole-buffer output
    /// byte for byte, with the same format/removed count —
    /// or, when the whole-buffer path refuses, refuse too.
    fn assert_equivalent(input: &[u8]) {
        let whole = strip_document_metadata(input);
        let mut reader = Cursor::new(input.to_vec());
        let mut out = Cursor::new(Vec::new());
        let streamed = strip_document_metadata_streaming(&mut reader, &mut out);
        match whole {
            None => {
                let outcome = streamed.expect("generic input streams verbatim");
                assert_eq!(outcome.format, None);
                assert_eq!(outcome.removed_blocks, 0);
                assert_eq!(out.into_inner(), input);
            }
            Some(Err(_)) => {
                assert!(
                    matches!(streamed, Err(DocumentStreamError::Refuse(_))),
                    "whole-buffer refuses, streaming must refuse: {streamed:?}"
                );
            }
            Some(Ok(expected)) => {
                let outcome = streamed.expect("streaming strip succeeds");
                assert_eq!(outcome.format, expected.format);
                assert_eq!(outcome.removed_blocks, expected.removed_blocks);
                assert_eq!(out.into_inner(), expected.bytes.as_ref());
            }
        }
    }

    fn pdf_fixture() -> Vec<u8> {
        let xmp = b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:Description dc:creator=\"Secret Author\"/></x:xmpmeta>";
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n");
        pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Metadata 3 0 R >>\nendobj\n");
        pdf.extend_from_slice(
            b"2 0 obj\n<< /Title (Secret Title) /Author (Secret Author) \
              /CreationDate (D:20261219000000) /Custom <DEADBEEF> >>\nendobj\n",
        );
        pdf.extend_from_slice(
            format!(
                "3 0 obj\n<< /Type /Metadata /Subtype /XML /Length {} >>\nstream\n",
                xmp.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(xmp);
        pdf.extend_from_slice(
            b"\nendstream\nendobj\ntrailer\n<< /Info 2 0 R \
              /ID [<ABCDEF0123456789><ABCDEF0123456789>] >>\n%%EOF\n",
        );
        pdf
    }

    #[test]
    fn pdf_streaming_matches_whole_buffer() {
        assert_equivalent(&pdf_fixture());
    }

    #[test]
    fn pdf_flate_xmp_and_js_stream_match() {
        let stream = zlib_spaces(200).unwrap();
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj\n<< /Metadata 2 0 R >>\nendobj\n");
        pdf.extend_from_slice(
            format!(
                "2 0 obj\n<< /Type /Metadata /Filter /FlateDecode \
                 /Length {} >>\nstream\n",
                stream.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&stream);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        assert_equivalent(&pdf);

        let js = b"var secret = 'leak';";
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj\n<< /S /JavaScript /JS 2 0 R >>\nendobj\n");
        pdf.extend_from_slice(format!("2 0 obj\n<< /Length {} >>\nstream\n", js.len()).as_bytes());
        pdf.extend_from_slice(js);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        assert_equivalent(&pdf);
    }

    #[test]
    fn pdf_annotation_form_match_and_refusals_match() {
        let pdf = b"%PDF-1.7\n\
            1 0 obj\n<< /Type /Page /Annots [4 0 R \
              << /Type /Annot /Subtype /Text /T (Inline Author) \
                 /M (D:20261219000000) /Contents (inline note) >> \
              << /Type /Annot /Subtype /Widget /FT /Tx /T (field_name) \
                 /V (filled value) /TU (secret tooltip) >>] >>\nendobj\n\
            4 0 obj\n<< /Type /Annot /Subtype /Highlight /T (Secret Author) \
              /M (D:20261219000000) /CreationDate (D:20261218000000) \
              /Subj (Secret Subject) /NM (annot-id-42) /State /Accepted \
              /Contents (keep this comment) >>\nendobj\n\
            5 0 obj\n<< /FT /Tx /T (applicant_name) /V (Imran) \
              /TU (type your name) /TM (mapping_secret) >>\nendobj\n\
            6 0 obj\n<< /Type /Filespec /F (attachment.txt) \
              /Desc (secret description) /EF << /F 7 0 R >> >>\nendobj\n\
            7 0 obj\n<< /Type /EmbeddedFile /Params \
              << /Size 3 /CreationDate (D:20261219000000) \
                 /ModDate (D:20261219000000) /CheckSum <DEADBEEF> >> \
              /Length 3 >>\nstream\nabc\nendstream\nendobj\n\
            8 0 obj\n<< /S /JavaScript /JS (app.alert\\('secret'\\)) >>\nendobj\n\
            9 0 obj\n<< /Type /Catalog /AcroForm << /Fields [5 0 R] >> \
              /PieceInfo << /App << /LastModified (D:20261219000000) >> >> \
              /OpenAction 8 0 R >>\nendobj\n%%EOF\n";
        assert_equivalent(pdf);
        assert_equivalent(b"%PDF-1.7\ntrailer\n<< /Encrypt 5 0 R /Info 2 0 R >>\n%%EOF\n");
        assert_equivalent(b"%PDF-1.7\ntrailer\n<< /Info 9 0 R >>\n%%EOF\n");
        assert_equivalent(
            b"%PDF-1.7\n1 0 obj\n<< /Type /Sig /ByteRange [0 100 200 300] \
            /Name (Secret Signer) >>\nendobj\n%%EOF\n",
        );
        assert_equivalent(b"%PDF-1.7\n1 0 obj\n<< /AcroForm << /XFA 2 0 R >> >>\nendobj\n%%EOF\n");
    }

    #[test]
    fn pdf_large_content_stream_and_boundary_needles_match() {
        // A multi-MB content stream the stripper must not
        // load, with /Info straddling the 64 KiB scan chunk.
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj\n<< /Length 3000000 >>\nstream\n");
        pdf.resize(pdf.len() + 1_500_000, b'x');
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        // Pad so "/Info" crosses a scan-buffer boundary.
        let boundary = STREAM_STRIP_BUFFER_BYTES * 24;
        if pdf.len() < boundary - 2 {
            pdf.resize(boundary - 2, b' ');
        }
        pdf.extend_from_slice(b"trailer\n<< /Info 2 0 R >>\n");
        pdf.extend_from_slice(b"2 0 obj\n<< /Author (Secret Author) >>\nendobj\n%%EOF\n");
        assert_equivalent(&pdf);
    }

    #[test]
    fn scanner_finds_needles_and_headers_across_tiny_chunks() {
        let pdf = pdf_fixture();
        let mut scanner = PdfScanner::new();
        for chunk in pdf.chunks(3) {
            scanner.feed(chunk);
        }
        let scan = scanner.finish();
        assert!(!scan.encrypt);
        assert_eq!(scan.info_at.len(), 1);
        assert_eq!(scan.metadata_at.len(), 2); // catalog ref + /Type /Metadata
        assert_eq!(scan.id_at.len(), 1);
        assert_eq!(scan.headers_line.len(), 3);
        assert_eq!(scan.endobj_at.len(), 3);
    }

    #[test]
    fn zlib_spaces_byte_matches_whole_buffer_generator() {
        for len in [11u64, 12, 100, 200, 65_535, 65_540, 70_000, 200_000] {
            let expected = zlib_spaces(usize::try_from(len).unwrap()).unwrap();
            for (i, &byte) in expected.iter().enumerate() {
                assert_eq!(
                    zlib_spaces_byte(len, i as u64),
                    Some(byte),
                    "len {len} at {i}"
                );
            }
        }
        assert_eq!(zlib_spaces_byte(10, 0), None);
    }

    #[test]
    fn blank_strings_state_matches_whole_buffer() {
        let cases: &[&[u8]] = &[
            b"<< /Title (Secret (nested) title) /Custom <DEADBEEF> >>",
            b"(esc \\(aped\\) secret) <AB12> << /X (y) >>",
            b"<< /A <> /B < > /C (unterminated",
            b"<<<AB12>>> (x)",
        ];
        for case in cases {
            let mut expected = case.to_vec();
            let expected_len = expected.len();
            let expected_count = blank_pdf_strings(&mut expected, 0, expected_len);
            // Feed byte by byte: chunk boundaries everywhere.
            let mut state = BlankStringsState::default();
            let mut got = Vec::new();
            for &byte in *case {
                let mut one = [byte];
                state.apply(&mut one);
                got.push(one[0]);
            }
            assert_eq!(got, expected, "case {case:?}");
            assert_eq!(state.blanked, expected_count, "case {case:?}");
        }
    }

    fn zip_fixture(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let entries: Vec<ZipEntry> = entries
            .iter()
            .map(|(name, data)| ZipEntry {
                name: (*name).to_string(),
                data: data.to_vec(),
                dos_time: 0x4A21,
                dos_date: 0x5C53,
            })
            .collect();
        let mut zip = write_zip(&entries);
        zip[12] = 0x21;
        zip[13] = 0x4A;
        zip[14] = 0x53;
        zip[15] = 0x5C;
        zip
    }

    #[test]
    fn ooxml_and_odf_streaming_match_whole_buffer() {
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x12];
        jpeg.extend_from_slice(b"Exif\0\0GPS-SECRET");
        jpeg.extend_from_slice(&[
            0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0, 0x11, 0xFF, 0xD9,
        ]);
        let zip = zip_fixture(&[
            ("[Content_Types].xml", b"<Types><Override PartName=\"/docProps/thumbnail.jpeg\"/></Types>"),
            ("_rels/.rels", b"<Relationships><Relationship Id=\"r1\" Target=\"docProps/thumbnail.jpeg\"/><Relationship Id=\"r2\" Target=\"word/document.xml\"/></Relationships>"),
            ("docProps/core.xml", b"<cp:coreProperties><dc:creator>Secret Author</dc:creator></cp:coreProperties>"),
            ("docProps/app.xml", b"<Properties><Company>Secret Co</Company></Properties>"),
            ("docProps/thumbnail.jpeg", &jpeg),
            ("word/document.xml", b"<w:document><w:ins w:author=\"Secret Author\" w:date=\"2026-12-19\"/></w:document>"),
            ("word/media/image1.jpg", &jpeg),
            ("word/printerSettings1.bin", b"Secret Printer"),
            ("word/embeddings/oleObject1.bin", b"\x00\x01binary"),
        ]);
        assert_equivalent(&zip);

        let zip = zip_fixture(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            ("META-INF/manifest.xml", b"<manifest/>"),
            ("meta.xml", b"<office:document-meta><office:meta><meta:initial-creator>Secret</meta:initial-creator></office:meta></office:document-meta>"),
            ("Thumbnails/thumbnail.png", b"secret-thumb"),
            ("content.xml", b"<office:document-content/>"),
        ]);
        assert_equivalent(&zip);
        assert_equivalent(&zip_fixture(&[("hello.txt", b"hello")]));
    }

    #[test]
    fn zip_deflated_entries_stream() {
        // Hand-build a deflated OOXML: document.xml deflated,
        // core.xml stored; output must match whole-buffer.
        use std::io::Write as _;
        let document = b"<w:document><w:ins w:author=\"Secret Author\"/></w:document>".repeat(50);
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(&document).unwrap();
        let deflated = encoder.finish().unwrap();
        let mut zip = Vec::new();
        let mut central = Vec::new();
        let parts: [(&str, u16, &[u8], &[u8]); 2] = [
            ("[Content_Types].xml", 0, b"<Types/>", b"<Types/>"),
            ("word/document.xml", 8, &deflated, &document),
        ];
        for (name, method, stored, plain) in parts {
            let offset = zip.len();
            let crc = crc32_update(0xFFFF_FFFF, plain) ^ 0xFFFF_FFFF;
            zip.extend_from_slice(b"PK\x03\x04");
            zip.extend_from_slice(&20u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&method.to_le_bytes());
            zip.extend_from_slice(&0x4A21u16.to_le_bytes());
            zip.extend_from_slice(&0x5C53u16.to_le_bytes());
            zip.extend_from_slice(&crc.to_le_bytes());
            zip.extend_from_slice(&u32::try_from(stored.len()).unwrap().to_le_bytes());
            zip.extend_from_slice(&u32::try_from(plain.len()).unwrap().to_le_bytes());
            zip.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(name.as_bytes());
            zip.extend_from_slice(stored);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&45u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0x4A21u16.to_le_bytes());
            central.extend_from_slice(&0x5C53u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&u32::try_from(stored.len()).unwrap().to_le_bytes());
            central.extend_from_slice(&u32::try_from(plain.len()).unwrap().to_le_bytes());
            central.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
            central.extend_from_slice(&[0u8; 12]);
            central.extend_from_slice(&u32::try_from(offset).unwrap().to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_offset = zip.len();
        zip.extend_from_slice(&central);
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&[0u8; 4]);
        zip.extend_from_slice(&2u16.to_le_bytes());
        zip.extend_from_slice(&2u16.to_le_bytes());
        zip.extend_from_slice(&u32::try_from(central.len()).unwrap().to_le_bytes());
        zip.extend_from_slice(&u32::try_from(cd_offset).unwrap().to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        assert_equivalent(&zip);
        // And the output is a readable archive.
        let mut reader = Cursor::new(zip);
        let mut out = Cursor::new(Vec::new());
        strip_document_metadata_streaming(&mut reader, &mut out).unwrap();
        let entries = read_zip(&out.into_inner()).unwrap();
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn zip_large_embedded_media_spools_and_strips() {
        // > EMBEDDED_MEDIA_MEMORY_CAP embedded JPEG with an
        // EXIF segment: spool path must strip it and match
        // the whole-buffer result.
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x12];
        jpeg.extend_from_slice(b"Exif\0\0GPS-SECRET");
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0]);
        jpeg.resize(
            usize::try_from(EMBEDDED_MEDIA_MEMORY_CAP).unwrap() + 1024,
            0x11,
        );
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        let zip = zip_fixture(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("ppt/media/image1.jpg", &jpeg),
            ("ppt/slides/slide1.xml", b"<p:sld/>"),
        ]);
        assert_equivalent(&zip);
    }

    #[test]
    fn ole_streaming_matches_whole_buffer() {
        let mut file = vec![0u8; 512 * 4];
        file[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
        file[30..32].copy_from_slice(&9u16.to_le_bytes());
        file[32..34].copy_from_slice(&6u16.to_le_bytes());
        file[48..52].copy_from_slice(&1u32.to_le_bytes());
        file[56..60].copy_from_slice(&0u32.to_le_bytes());
        file[60..64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        file[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        file[76..80].copy_from_slice(&0u32.to_le_bytes());
        for i in 1..109 {
            file[76 + i * 4..80 + i * 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        }
        let fat = 512;
        file[fat..fat + 4].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes());
        file[fat + 4..fat + 8].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        file[fat + 8..fat + 12].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        let dir = 1024;
        let write_entry =
            |file: &mut [u8], at: usize, name: &str, kind: u8, start: u32, size: u64| {
                let units: Vec<u16> = name.encode_utf16().collect();
                for (i, unit) in units.iter().enumerate() {
                    file[at + i * 2..at + i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
                }
                file[at + 64..at + 66]
                    .copy_from_slice(&u16::try_from((units.len() + 1) * 2).unwrap().to_le_bytes());
                file[at + 66] = kind;
                file[at + 116..at + 120].copy_from_slice(&start.to_le_bytes());
                file[at + 120..at + 128].copy_from_slice(&size.to_le_bytes());
            };
        write_entry(&mut file, dir, "Root Entry", 5, 0xFFFF_FFFF, 0);
        write_entry(&mut file, dir + 128, "\u{5}SummaryInformation", 2, 2, 100);
        file[1536..1536 + 13].copy_from_slice(b"Secret Author");
        assert_equivalent(&file);
    }

    #[test]
    fn unknown_input_copies_verbatim() {
        assert_equivalent(b"plain text file");
    }
}
