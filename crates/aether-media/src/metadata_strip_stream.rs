//! Streaming media metadata stripping: the same containers
//! and fail-closed rules as [`crate::metadata_strip`], but
//! the file is never held in memory. The reader is seeked
//! over metadata blocks and payloads are copied through one
//! fixed [`STREAM_STRIP_BUFFER_BYTES`] buffer, so a multi-GB
//! video strips in constant memory. Documents
//! (PDF/OOXML/OLE) stream through
//! [`crate::document_strip_stream`]; the whole-buffer path
//! remains for bytes already in memory and for the rare
//! document structure over a streaming cap.
//!
//! The writer must be seekable so the WebP RIFF size can be
//! patched once the stripped length is known; a plain file
//! is the intended sink. Output is written even when nothing
//! was removed (`removed_blocks == 0` means the copy is
//! byte-identical and the caller may discard it and keep the
//! original). A recognised but malformed container is an
//! error and the partial output must be discarded — never
//! send it, and never fall back to the unstripped original.

use std::io::{Read, Seek, SeekFrom, Write};

use crate::metadata_strip::{orientation_tiff, png_crc32};

/// Copy buffer for every streaming strip. Peak memory is
/// this plus small fixed headers, independent of file size.
pub const STREAM_STRIP_BUFFER_BYTES: usize = 64 * 1024;

/// What one streaming strip pass did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamStripOutcome {
    /// Detected format (`"jpeg"`, `"png"`, …), `None` when
    /// the magic matched nothing we handle (copied verbatim).
    pub format: Option<&'static str>,
    /// How many metadata blocks were removed/neutralised.
    pub removed_blocks: usize,
    /// Bytes written to the sink.
    pub bytes_written: u64,
}

impl StreamStripOutcome {
    /// Whether the output differs from the input.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.removed_blocks > 0
    }
}

/// Format name when `head` (first bytes of a file) starts a
/// container the streaming stripper handles, else `None`.
/// Documents return `None`: they take the document
/// streaming path. MP3 with only an `ID3v1` tail tag also
/// returns `None` here (the tag is not in the head); the
/// streaming entry point itself still detects it.
#[must_use]
pub fn streaming_strip_format(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(&[0xFF, 0xD8]) {
        Some("jpeg")
    } else if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("png")
    } else if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        Some("webp")
    } else if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        Some("gif")
    } else if head.len() >= 12 && &head[4..8] == b"ftyp" {
        Some("isobmff")
    } else if head.starts_with(b"ID3") {
        Some("mp3")
    } else if head.starts_with(b"fLaC") {
        Some("flac")
    } else {
        None
    }
}

fn io_err(context: &str, err: &std::io::Error) -> String {
    format!("{context}: {err}")
}

/// Shared state: one reusable copy buffer and the output
/// byte count.
struct Ctx {
    buffer: Vec<u8>,
    written: u64,
}

impl Ctx {
    fn new() -> Self {
        Self {
            buffer: vec![0u8; STREAM_STRIP_BUFFER_BYTES],
            written: 0,
        }
    }

    fn write<W: Write>(&mut self, writer: &mut W, bytes: &[u8]) -> Result<(), String> {
        writer
            .write_all(bytes)
            .map_err(|e| io_err("writing stripped media", &e))?;
        self.written += bytes.len() as u64;
        Ok(())
    }

    /// Copy `start..end` from the reader through the fixed
    /// buffer. This is the only payload path: no allocation
    /// scales with the range length.
    fn copy_range<R: Read + Seek, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        start: u64,
        end: u64,
    ) -> Result<(), String> {
        if end < start {
            return Err("malformed media: negative copy range".to_string());
        }
        reader
            .seek(SeekFrom::Start(start))
            .map_err(|e| io_err("seeking in media", &e))?;
        let mut remaining = end - start;
        while remaining > 0 {
            let want = usize::try_from(remaining.min(self.buffer.len() as u64))
                .map_err(|_| "media range too large".to_string())?;
            reader
                .read_exact(&mut self.buffer[..want])
                .map_err(|e| io_err("reading media", &e))?;
            // Split the borrow: write from a copied slice
            // reference without holding `self` mutably twice.
            let (buffer, written) = (&self.buffer, &mut self.written);
            writer
                .write_all(&buffer[..want])
                .map_err(|e| io_err("writing stripped media", &e))?;
            *written += want as u64;
            remaining -= want as u64;
        }
        Ok(())
    }

    fn write_zeros<W: Write>(&mut self, writer: &mut W, mut count: u64) -> Result<(), String> {
        self.buffer.fill(0);
        while count > 0 {
            let want = usize::try_from(count.min(self.buffer.len() as u64))
                .map_err(|_| "media range too large".to_string())?;
            let (buffer, written) = (&self.buffer, &mut self.written);
            writer
                .write_all(&buffer[..want])
                .map_err(|e| io_err("writing stripped media", &e))?;
            *written += want as u64;
            count -= want as u64;
        }
        Ok(())
    }
}

fn read_exact_at<R: Read + Seek>(reader: &mut R, at: u64, buf: &mut [u8]) -> Result<(), String> {
    reader
        .seek(SeekFrom::Start(at))
        .map_err(|e| io_err("seeking in media", &e))?;
    reader
        .read_exact(buf)
        .map_err(|e| io_err("reading media", &e))
}

fn read_array<const N: usize, R: Read + Seek>(reader: &mut R, at: u64) -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    read_exact_at(reader, at, &mut buf)?;
    Ok(buf)
}

fn file_len<R: Seek>(reader: &mut R) -> Result<u64, String> {
    reader
        .seek(SeekFrom::End(0))
        .map_err(|e| io_err("seeking in media", &e))
}

/// EXIF orientation from a TIFF block at `start..start+len`,
/// read entry by entry — the block itself (which can carry
/// a thumbnail) is never loaded.
fn tiff_orientation_at<R: Read + Seek>(reader: &mut R, start: u64, len: u64) -> Option<u8> {
    if len < 8 {
        return None;
    }
    let header = read_array::<8, _>(reader, start).ok()?;
    let little = match &header[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let u16_at = |bytes: &[u8]| -> u16 {
        let pair = [bytes[0], bytes[1]];
        if little {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    };
    let u32_at = |bytes: &[u8]| -> u32 {
        let quad = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if little {
            u32::from_le_bytes(quad)
        } else {
            u32::from_be_bytes(quad)
        }
    };
    if u16_at(&header[2..4]) != 42 {
        return None;
    }
    let ifd_offset = u64::from(u32_at(&header[4..8]));
    if ifd_offset + 2 > len {
        return None;
    }
    let count = u16_at(&read_array::<2, _>(reader, start + ifd_offset).ok()?);
    for index in 0..u64::from(count) {
        let entry_at = start + ifd_offset + 2 + index * 12;
        if entry_at + 12 > start + len {
            return None;
        }
        let entry = read_array::<12, _>(reader, entry_at).ok()?;
        // Orientation: tag 0x0112, SHORT, count >= 1; the
        // value sits in the first two bytes of the field.
        if u16_at(&entry[0..2]) == 0x0112 && u16_at(&entry[2..4]) == 3 && u32_at(&entry[4..8]) >= 1
        {
            return u8::try_from(u16_at(&entry[8..10]))
                .ok()
                .filter(|o| (1..=8).contains(o));
        }
    }
    None
}

/// Strip metadata from `reader` into `writer`, streaming.
///
/// # Errors
///
/// Returns an error when a recognised container is
/// malformed (fail closed, discard the partial output), or
/// when the input is a document container (PDF/OOXML/OLE),
/// which the document streaming stripper handles.
pub fn strip_media_metadata_streaming<R: Read + Seek, W: Write + Seek>(
    reader: &mut R,
    writer: &mut W,
) -> Result<StreamStripOutcome, String> {
    let len = file_len(reader)?;
    let head_len = usize::try_from(len.min(16)).unwrap_or(16);
    let mut head = vec![0u8; head_len];
    if head_len > 0 {
        read_exact_at(reader, 0, &mut head)?;
    }
    let mut ctx = Ctx::new();
    let (format, removed) = if head.starts_with(&[0xFF, 0xD8]) {
        (Some("jpeg"), strip_jpeg(reader, writer, &mut ctx, len)?)
    } else if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        (Some("png"), strip_png(reader, writer, &mut ctx, len)?)
    } else if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        (Some("webp"), strip_webp(reader, writer, &mut ctx, len)?)
    } else if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        (Some("gif"), strip_gif(reader, writer, &mut ctx, len)?)
    } else if head.len() >= 12 && &head[4..8] == b"ftyp" {
        strip_isobmff(reader, writer, &mut ctx, len, &head)?
    } else if head.starts_with(b"ID3") || mp3_tail_tag(reader, len)? {
        (Some("mp3"), strip_mp3(reader, writer, &mut ctx, len)?)
    } else if head.starts_with(b"fLaC") {
        (Some("flac"), strip_flac(reader, writer, &mut ctx, len)?)
    } else if head.starts_with(b"%PDF-")
        || head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
        || head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
    {
        return Err(
            "document metadata stripping is not streaming; use the document path".to_string(),
        );
    } else {
        ctx.copy_range(reader, writer, 0, len)?;
        (None, 0)
    };
    writer
        .flush()
        .map_err(|e| io_err("writing stripped media", &e))?;
    Ok(StreamStripOutcome {
        format,
        removed_blocks: removed,
        bytes_written: ctx.written,
    })
}

fn mp3_tail_tag<R: Read + Seek>(reader: &mut R, len: u64) -> Result<bool, String> {
    if len < 128 {
        return Ok(false);
    }
    Ok(&read_array::<3, _>(reader, len - 128)? == b"TAG")
}

/// One JPEG marker segment: `(marker, segment_start,
/// segment_end, payload_start)` where the range covers
/// `FF marker len payload`. SOS/EOI/standalone markers end
/// at the marker and have no payload.
fn jpeg_segment<R: Read + Seek>(
    reader: &mut R,
    at: u64,
    len: u64,
) -> Result<(u8, u64, u64, u64), String> {
    if at + 2 > len || read_array::<1, _>(reader, at)?[0] != 0xFF {
        return Err("malformed jpeg: expected marker".to_string());
    }
    // Skip padding 0xFF bytes before the marker code.
    let mut code_at = at + 1;
    loop {
        if code_at >= len {
            return Err("malformed jpeg: truncated marker".to_string());
        }
        let byte = read_array::<1, _>(reader, code_at)?[0];
        if byte != 0xFF {
            break;
        }
        code_at += 1;
    }
    let marker = read_array::<1, _>(reader, code_at)?[0];
    if marker == 0xDA || marker == 0xD9 || (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
        return Ok((marker, at, code_at + 1, code_at + 1));
    }
    if code_at + 3 > len {
        return Err("malformed jpeg: truncated segment".to_string());
    }
    let seg_len = u64::from(u16::from_be_bytes(read_array::<2, _>(reader, code_at + 1)?));
    if seg_len < 2 || code_at + 1 + seg_len > len {
        return Err("malformed jpeg: segment overruns file".to_string());
    }
    Ok((marker, at, code_at + 1 + seg_len, code_at + 3))
}

fn jpeg_orientation<R: Read + Seek>(reader: &mut R, len: u64) -> Option<u8> {
    let mut at = 2u64;
    loop {
        let (marker, _, end, payload_at) = jpeg_segment(reader, at, len).ok()?;
        if marker == 0xDA || marker == 0xD9 {
            return None;
        }
        if marker == 0xE1 && end - payload_at >= 6 {
            let magic = read_array::<6, _>(reader, payload_at).ok()?;
            if &magic == b"Exif\0\0" {
                return tiff_orientation_at(reader, payload_at + 6, end - payload_at - 6);
            }
        }
        at = end;
        if at >= len {
            return None;
        }
    }
}

fn strip_jpeg<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    ctx: &mut Ctx,
    len: u64,
) -> Result<usize, String> {
    let orientation = jpeg_orientation(reader, len).filter(|o| *o != 1);
    ctx.copy_range(reader, writer, 0, 2)?; // SOI
    if let Some(orientation) = orientation {
        let tiff = orientation_tiff(orientation);
        let seg_len = 2 + 6 + tiff.len();
        ctx.write(writer, &[0xFF, 0xE1])?;
        ctx.write(
            writer,
            &u16::try_from(seg_len)
                .map_err(|_| "jpeg segment too large".to_string())?
                .to_be_bytes(),
        )?;
        ctx.write(writer, b"Exif\0\0")?;
        ctx.write(writer, &tiff)?;
    }
    let mut removed = 0usize;
    let mut at = 2u64;
    loop {
        let (marker, start, end, _) = jpeg_segment(reader, at, len)?;
        if marker == 0xDA {
            // SOS: entropy-coded scan data to EOI, verbatim.
            ctx.copy_range(reader, writer, start, len)?;
            break;
        }
        if marker == 0xD9 {
            ctx.copy_range(reader, writer, start, end)?;
            break;
        }
        // Keep APP0 (JFIF) and APP14 (Adobe colour); drop
        // every other APPn and COM.
        let drop = marker == 0xFE || ((0xE1..=0xEF).contains(&marker) && marker != 0xEE);
        if drop {
            removed += 1;
        } else {
            ctx.copy_range(reader, writer, start, end)?;
        }
        at = end;
    }
    Ok(removed)
}

/// One PNG chunk header: `(kind, chunk_start, chunk_end)`.
fn png_chunk<R: Read + Seek>(
    reader: &mut R,
    at: u64,
    len: u64,
) -> Result<([u8; 4], u64, u64), String> {
    if at + 8 > len {
        return Err("malformed png: truncated chunk".to_string());
    }
    let data_len = u64::from(u32::from_be_bytes(read_array::<4, _>(reader, at)?));
    let kind = read_array::<4, _>(reader, at + 4)?;
    let end = at
        .checked_add(12 + data_len)
        .filter(|end| *end <= len)
        .ok_or_else(|| "malformed png: chunk overruns file".to_string())?;
    Ok((kind, at, end))
}

fn png_orientation<R: Read + Seek>(reader: &mut R, len: u64) -> Option<u8> {
    let mut at = 8u64;
    loop {
        let (kind, start, end) = png_chunk(reader, at, len).ok()?;
        if &kind == b"eXIf" {
            return tiff_orientation_at(reader, start + 8, end - start - 12);
        }
        if &kind == b"IDAT" || &kind == b"IEND" {
            return None;
        }
        at = end;
    }
}

fn strip_png<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    ctx: &mut Ctx,
    len: u64,
) -> Result<usize, String> {
    let orientation = png_orientation(reader, len).filter(|o| *o != 1);
    ctx.copy_range(reader, writer, 0, 8)?;
    let mut removed = 0usize;
    let mut wrote_orientation = false;
    let mut at = 8u64;
    loop {
        let (kind, start, end) = png_chunk(reader, at, len)?;
        let drop = matches!(
            &kind,
            b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt" | b"tIME" | b"iCCP" | b"sPLT"
        );
        if drop {
            removed += 1;
            if &kind == b"eXIf"
                && let Some(orientation) = orientation
                && !wrote_orientation
            {
                let tiff = orientation_tiff(orientation);
                ctx.write(
                    writer,
                    &u32::try_from(tiff.len())
                        .map_err(|_| "png chunk too large".to_string())?
                        .to_be_bytes(),
                )?;
                let mut crc_data = Vec::with_capacity(4 + tiff.len());
                crc_data.extend_from_slice(b"eXIf");
                crc_data.extend_from_slice(&tiff);
                ctx.write(writer, &crc_data)?;
                ctx.write(writer, &png_crc32(&crc_data).to_be_bytes())?;
                wrote_orientation = true;
            }
        } else {
            ctx.copy_range(reader, writer, start, end)?;
        }
        at = end;
        if &kind == b"IEND" {
            break;
        }
    }
    Ok(removed)
}

/// One WebP chunk: `(kind, chunk_start, chunk_end)`.
fn webp_chunk<R: Read + Seek>(
    reader: &mut R,
    at: u64,
    len: u64,
) -> Result<([u8; 4], u64, u64), String> {
    let kind = read_array::<4, _>(reader, at)?;
    let data_len = u64::from(u32::from_le_bytes(read_array::<4, _>(reader, at + 4)?));
    let end = at
        .checked_add(8 + data_len + (data_len & 1))
        .filter(|end| *end <= len)
        .ok_or_else(|| "malformed webp: chunk overruns file".to_string())?;
    Ok((kind, at, end))
}

fn strip_webp<R: Read + Seek, W: Write + Seek>(
    reader: &mut R,
    writer: &mut W,
    ctx: &mut Ctx,
    len: u64,
) -> Result<usize, String> {
    // Pre-scan: validate and count metadata chunks, so the
    // VP8X feature flags are only cleared when a chunk is
    // actually removed (matching the whole-buffer path).
    let mut removed = 0usize;
    let mut at = 12u64;
    while at + 8 <= len {
        let (kind, _, end) = webp_chunk(reader, at, len)?;
        if &kind == b"EXIF" || &kind == b"XMP " {
            removed += 1;
        }
        at = end;
    }
    if at != len {
        return Err("malformed webp: trailing bytes".to_string());
    }
    ctx.copy_range(reader, writer, 0, 12)?;
    let mut at = 12u64;
    while at + 8 <= len {
        let (kind, start, end) = webp_chunk(reader, at, len)?;
        if &kind != b"EXIF" && &kind != b"XMP " {
            if &kind == b"VP8X" && removed > 0 && end - start >= 9 {
                // Copy the header, clear EXIF/XMP flags in
                // the first payload byte, copy the rest.
                ctx.copy_range(reader, writer, start, start + 8)?;
                let flags = read_array::<1, _>(reader, start + 8)?[0] & !(0x08 | 0x04);
                ctx.write(writer, &[flags])?;
                ctx.copy_range(reader, writer, start + 9, end)?;
            } else {
                ctx.copy_range(reader, writer, start, end)?;
            }
        }
        at = end;
    }
    if removed > 0 {
        // Patch the RIFF size now the stripped length is
        // known, then return to the end of the output.
        let riff_len = u32::try_from(ctx.written - 8).map_err(|_| "webp too large".to_string())?;
        writer
            .seek(SeekFrom::Start(4))
            .map_err(|e| io_err("seeking in stripped media", &e))?;
        writer
            .write_all(&riff_len.to_le_bytes())
            .map_err(|e| io_err("writing stripped media", &e))?;
        writer
            .seek(SeekFrom::Start(ctx.written))
            .map_err(|e| io_err("seeking in stripped media", &e))?;
    }
    Ok(removed)
}

/// Copy or skip a GIF sub-block chain starting at `at`
/// (each block: size byte + that many bytes, 0 terminates).
/// Returns the offset just past the terminator.
fn gif_sub_blocks<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    ctx: &mut Ctx,
    mut at: u64,
    len: u64,
    copy: bool,
) -> Result<u64, String> {
    loop {
        if at >= len {
            return Err("malformed gif: truncated sub-blocks".to_string());
        }
        let size = u64::from(read_array::<1, _>(reader, at)?[0]);
        let end = at
            .checked_add(1 + size)
            .filter(|end| *end <= len)
            .ok_or_else(|| "malformed gif: sub-block overruns file".to_string())?;
        if copy {
            ctx.copy_range(reader, writer, at, end)?;
        }
        at = end;
        if size == 0 {
            return Ok(at);
        }
    }
}

fn strip_gif<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    ctx: &mut Ctx,
    len: u64,
) -> Result<usize, String> {
    if len < 13 {
        return Err("malformed gif: truncated header".to_string());
    }
    let packed = read_array::<1, _>(reader, 10)?[0];
    let mut at = 13u64;
    if packed & 0x80 != 0 {
        at += 3 * (1u64 << ((packed & 0x07) + 1));
        if at > len {
            return Err("malformed gif: colour table overruns file".to_string());
        }
    }
    ctx.copy_range(reader, writer, 0, at)?;
    let mut removed = 0usize;
    loop {
        if at >= len {
            return Err("malformed gif: missing trailer".to_string());
        }
        let introducer = read_array::<1, _>(reader, at)?[0];
        match introducer {
            0x3B => {
                ctx.write(writer, &[0x3B])?;
                break;
            }
            0x2C => {
                if at + 10 > len {
                    return Err("malformed gif: truncated image".to_string());
                }
                let image_packed = read_array::<1, _>(reader, at + 9)?[0];
                let mut end = at + 10;
                if image_packed & 0x80 != 0 {
                    end += 3 * (1u64 << ((image_packed & 0x07) + 1));
                }
                if end >= len {
                    return Err("malformed gif: truncated image data".to_string());
                }
                // Descriptor + colour table + LZW code size,
                // then the data sub-blocks verbatim.
                ctx.copy_range(reader, writer, at, end + 1)?;
                at = gif_sub_blocks(reader, writer, ctx, end + 1, len, true)?;
            }
            0x21 => {
                if at + 2 > len {
                    return Err("malformed gif: truncated extension".to_string());
                }
                let label = read_array::<1, _>(reader, at + 1)?[0];
                // Peek the first sub-block (<=255 bytes) to
                // recognise the looping application extension
                // before deciding keep vs drop.
                if at + 2 >= len {
                    return Err("malformed gif: truncated extension".to_string());
                }
                let first_size = u64::from(read_array::<1, _>(reader, at + 2)?[0]);
                let first_end = at + 3 + first_size;
                if first_end > len {
                    return Err("malformed gif: sub-block overruns file".to_string());
                }
                let mut first = vec![0u8; usize::try_from(first_size).unwrap_or(0)];
                if first_size > 0 {
                    read_exact_at(reader, at + 3, &mut first)?;
                }
                let keep = label == 0xF9
                    || (label == 0xFF
                        && first.len() >= 8
                        && (&first[..8] == b"NETSCAPE" || &first[..8] == b"ANIMEXTS"));
                if keep {
                    ctx.copy_range(reader, writer, at, first_end)?;
                    at = gif_sub_blocks(reader, writer, ctx, first_end, len, true)?;
                } else {
                    removed += 1;
                    at = gif_sub_blocks(reader, writer, ctx, first_end, len, false)?;
                }
            }
            _ => return Err("malformed gif: unknown block".to_string()),
        }
    }
    Ok(removed)
}

fn strip_mp3<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    ctx: &mut Ctx,
    len: u64,
) -> Result<usize, String> {
    let mut start = 0u64;
    let mut end = len;
    let mut removed = 0usize;
    let head = read_array::<3, _>(reader, 0)?;
    if &head == b"ID3" {
        if len < 10 {
            return Err("malformed mp3: truncated ID3v2".to_string());
        }
        let header = read_array::<10, _>(reader, 0)?;
        let size = header[6..10]
            .iter()
            .fold(0u64, |acc, b| (acc << 7) | u64::from(b & 0x7F));
        start = 10 + size;
        if header[5] & 0x10 != 0 {
            start += 10; // v2.4 footer
        }
        if start > len {
            return Err("malformed mp3: ID3v2 overruns file".to_string());
        }
        removed += 1;
    }
    if end >= start + 128 && mp3_tail_tag(reader, len)? {
        end -= 128;
        removed += 1;
    }
    ctx.copy_range(reader, writer, start, end)?;
    Ok(removed)
}

fn strip_flac<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    ctx: &mut Ctx,
    len: u64,
) -> Result<usize, String> {
    // Keep only STREAMINFO; drop comment/picture/etc.
    let mut at = 4u64;
    let mut streaminfo: Option<(u64, u64)> = None;
    let mut blocks = 0usize;
    loop {
        if at + 4 > len {
            return Err("malformed flac: truncated metadata block".to_string());
        }
        let header = read_array::<4, _>(reader, at)?;
        let last = header[0] & 0x80 != 0;
        let kind = header[0] & 0x7F;
        let block_len =
            (u64::from(header[1]) << 16) | (u64::from(header[2]) << 8) | u64::from(header[3]);
        let block_end = at
            .checked_add(4 + block_len)
            .filter(|end| *end <= len)
            .ok_or_else(|| "malformed flac: block overruns file".to_string())?;
        blocks += 1;
        if kind == 0 && streaminfo.is_none() {
            streaminfo = Some((at, block_end));
        }
        at = block_end;
        if last {
            break;
        }
    }
    let Some((info_start, info_end)) = streaminfo else {
        return Err("malformed flac: no STREAMINFO".to_string());
    };
    ctx.copy_range(reader, writer, 0, 4)?;
    // STREAMINFO header with the last-block flag set, then
    // its payload, then the audio frames verbatim.
    let mut header = read_array::<4, _>(reader, info_start)?;
    header[0] |= 0x80;
    ctx.write(writer, &header)?;
    ctx.copy_range(reader, writer, info_start + 4, info_end)?;
    ctx.copy_range(reader, writer, at, len)?;
    Ok(usize::from(blocks > 1))
}

/// One ISOBMFF box header at `at`: `(header_len, size,
/// kind)`. Size 0 means "to end of enclosing range".
fn box_header<R: Read + Seek>(
    reader: &mut R,
    at: u64,
    end: u64,
) -> Result<(u64, u64, [u8; 4]), String> {
    let size32 = u32::from_be_bytes(read_array::<4, _>(reader, at)?);
    let kind = read_array::<4, _>(reader, at + 4)?;
    let (header, size) = if size32 == 1 {
        if at + 16 > end {
            return Err("malformed isobmff: truncated largesize".to_string());
        }
        (
            16u64,
            u64::from_be_bytes(read_array::<8, _>(reader, at + 8)?),
        )
    } else if size32 == 0 {
        (8u64, end - at)
    } else {
        (8u64, u64::from(size32))
    };
    if size < header || at + size > end {
        return Err("malformed isobmff: box overruns file".to_string());
    }
    Ok((header, size, kind))
}

fn strip_isobmff<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    ctx: &mut Ctx,
    len: u64,
    _head: &[u8],
) -> Result<(Option<&'static str>, usize), String> {
    // HEIC/AVIF share the container with MP4 but their
    // `meta` describes the image and must not be neutralised
    // wholesale; brand detection decides the path.
    if let Some(format) = heif_format(reader, len) {
        Ok((Some(format), strip_heif(reader, writer, ctx, len)?))
    } else {
        let mut removed = 0usize;
        strip_mp4_boxes(reader, writer, ctx, 0, len, 0, &mut removed)?;
        Ok((Some("mp4"), removed))
    }
}

fn heif_format<R: Read + Seek>(reader: &mut R, len: u64) -> Option<&'static str> {
    let (_, size, _) = box_header(reader, 0, len).ok()?;
    let end = size.min(len);
    if end < 16 {
        return None;
    }
    let mut format = None;
    // Major brand at 8, minor version at 12, compatible
    // brands from 16. Real brand lists are short; scanning
    // is capped so a bogus giant ftyp cannot loop forever.
    let scan_end = end.min(8 + 4 * 256);
    let mut at = 8u64;
    while at + 4 <= scan_end {
        if at != 12 {
            match &read_array::<4, _>(reader, at).ok()? {
                b"avif" | b"avis" | b"avio" => return Some("avif"),
                b"heic" | b"heix" | b"hevc" | b"hevx" | b"heim" | b"heis" | b"hevm" | b"hevs"
                | b"mif1" | b"mif2" | b"msf1" => format = Some("heic"),
                _ => {}
            }
        }
        at += 4;
    }
    format
}

/// MP4/MOV: metadata boxes are neutralised in place (same
/// size, renamed `free`, payload zeroed) so `stco`/`co64`
/// chunk offsets into `mdat` stay valid; header-box times
/// are zeroed the same way. Everything else streams past.
fn strip_mp4_boxes<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    ctx: &mut Ctx,
    start: u64,
    end: u64,
    depth: usize,
    removed: &mut usize,
) -> Result<(), String> {
    if depth > 8 {
        ctx.copy_range(reader, writer, start, end)?;
        return Ok(());
    }
    let mut at = start;
    while at + 8 <= end {
        let (header, size, kind) =
            box_header(reader, at, end).map_err(|e| e.replace("isobmff", "mp4"))?;
        match &kind {
            b"udta" | b"meta" | b"uuid" | b"\xa9xyz" | b"loci" => {
                ctx.copy_range(reader, writer, at, at + 4)?;
                ctx.write(writer, b"free")?;
                if header > 8 {
                    ctx.copy_range(reader, writer, at + 8, at + header)?;
                }
                ctx.write_zeros(writer, size - header)?;
                *removed += 1;
            }
            b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" | b"edts" | b"dinf" => {
                ctx.copy_range(reader, writer, at, at + header)?;
                strip_mp4_boxes(
                    reader,
                    writer,
                    ctx,
                    at + header,
                    at + size,
                    depth + 1,
                    removed,
                )?;
            }
            b"mvhd" | b"tkhd" | b"mdhd" => {
                let body = at + header;
                if body < at + size {
                    let version = read_array::<1, _>(reader, body)?[0];
                    let times = if version == 1 { 16u64 } else { 8 };
                    let from = body + 4;
                    let to = (from + times).min(at + size);
                    // Only count (and zero) when a time is
                    // actually present, matching whole-buffer.
                    let mut nonzero = false;
                    let mut probe = from;
                    while probe < to {
                        let want = usize::try_from((to - probe).min(16)).unwrap_or(0);
                        let mut buf = [0u8; 16];
                        read_exact_at(reader, probe, &mut buf[..want])?;
                        nonzero |= buf[..want].iter().any(|b| *b != 0);
                        probe += want as u64;
                    }
                    ctx.copy_range(reader, writer, at, from)?;
                    if nonzero {
                        ctx.write_zeros(writer, to - from)?;
                        *removed += 1;
                    } else {
                        ctx.copy_range(reader, writer, from, to)?;
                    }
                    ctx.copy_range(reader, writer, to, at + size)?;
                } else {
                    ctx.copy_range(reader, writer, at, at + size)?;
                }
            }
            _ => ctx.copy_range(reader, writer, at, at + size)?,
        }
        at += size;
    }
    if at < end {
        ctx.copy_range(reader, writer, at, end)?;
    }
    Ok(())
}

/// A byte-range patch applied while copying a HEIF file:
/// zero the range, or overwrite its first bytes with `free`
/// (box-kind neutralisation, exactly 4 bytes).
enum Patch {
    Zero,
    Free,
}

fn copy_with_patches<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    ctx: &mut Ctx,
    len: u64,
    patches: &mut [(u64, u64, Patch)],
) -> Result<(), String> {
    patches.sort_by_key(|(start, _, _)| *start);
    let mut cursor = 0u64;
    for (start, end, patch) in patches.iter() {
        let (start, end) = (*start, *end);
        if end <= cursor {
            continue;
        }
        if start > cursor {
            ctx.copy_range(reader, writer, cursor, start)?;
        }
        let effective = start.max(cursor);
        match patch {
            Patch::Zero => ctx.write_zeros(writer, end - effective)?,
            Patch::Free => {
                // `free` is 4 bytes; a partially overlapped
                // patch writes only the unwritten tail.
                let skip = usize::try_from(effective - start).unwrap_or(4).min(4);
                ctx.write(writer, &b"free"[skip..])?;
                if end - effective > (4 - skip) as u64 {
                    ctx.copy_range(reader, writer, effective + (4 - skip) as u64, end)?;
                }
            }
        }
        cursor = end;
    }
    if cursor < len {
        ctx.copy_range(reader, writer, cursor, len)?;
    }
    Ok(())
}

/// Whether any byte in `start..end` is non-zero, scanned
/// through the fixed buffer.
fn range_nonzero<R: Read + Seek>(
    reader: &mut R,
    ctx: &mut Ctx,
    start: u64,
    end: u64,
) -> Result<bool, String> {
    reader
        .seek(SeekFrom::Start(start))
        .map_err(|e| io_err("seeking in media", &e))?;
    let mut remaining = end - start;
    while remaining > 0 {
        let want = usize::try_from(remaining.min(ctx.buffer.len() as u64)).unwrap_or(0);
        reader
            .read_exact(&mut ctx.buffer[..want])
            .map_err(|e| io_err("reading media", &e))?;
        if ctx.buffer[..want].iter().any(|b| *b != 0) {
            return Ok(true);
        }
        remaining -= want as u64;
    }
    Ok(false)
}

/// Item IDs of metadata items (`Exif`, XMP `mime`) in an
/// `iinf` box body. Each `infe` is read capped: the fields
/// that decide metadata-ness sit at fixed offsets, and an
/// item whose name/content-type runs past the cap fails
/// closed instead of leaking.
fn heif_metadata_items<R: Read + Seek>(
    reader: &mut R,
    start: u64,
    end: u64,
) -> Result<Vec<u32>, String> {
    const INFE_READ_CAP: u64 = 8192;
    if start + 6 > end {
        return Err("malformed heif: truncated iinf".to_string());
    }
    let version = read_array::<1, _>(reader, start)?[0];
    let (count, mut at) = if version == 0 {
        (
            u64::from(u16::from_be_bytes(read_array::<2, _>(reader, start + 4)?)),
            start + 6,
        )
    } else {
        if start + 8 > end {
            return Err("malformed heif: truncated iinf".to_string());
        }
        (
            u64::from(u32::from_be_bytes(read_array::<4, _>(reader, start + 4)?)),
            start + 8,
        )
    };
    let mut items = Vec::new();
    for _ in 0..count {
        if at + 8 > end {
            return Err("malformed heif: iinf entry missing".to_string());
        }
        let (header, size, kind) = box_header(reader, at, end)?;
        if &kind != b"infe" {
            return Err("malformed heif: iinf entry is not infe".to_string());
        }
        let body = at + header;
        let box_end = at + size;
        let read_len = (box_end - body).min(INFE_READ_CAP);
        let mut buf = vec![0u8; usize::try_from(read_len).unwrap_or(0)];
        read_exact_at(reader, body, &mut buf)?;
        let truncated = read_len < box_end - body;
        if buf.len() < 4 {
            return Err("malformed heif: truncated infe".to_string());
        }
        let infe_version = buf[0];
        let (item_id, mut cursor) = if infe_version == 3 {
            if buf.len() < 10 {
                return Err("malformed heif: truncated infe".to_string());
            }
            (
                u32::from_be_bytes(buf[4..8].try_into().map_err(|_| "malformed heif")?),
                10usize,
            )
        } else {
            if buf.len() < 8 {
                return Err("malformed heif: truncated infe".to_string());
            }
            (
                u32::from(u16::from_be_bytes(
                    buf[4..6].try_into().map_err(|_| "malformed heif")?,
                )),
                8usize,
            )
        };
        let is_metadata = if infe_version >= 2 {
            if cursor + 4 > buf.len() {
                return Err("malformed heif: truncated infe".to_string());
            }
            let item_type = &buf[cursor..cursor + 4];
            cursor += 4;
            if item_type == b"Exif" {
                true
            } else if item_type == b"mime" {
                let name_end = buf[cursor..]
                    .iter()
                    .position(|b| *b == 0)
                    .map_or(buf.len(), |p| cursor + p + 1);
                if name_end >= buf.len() && truncated {
                    return Err("malformed heif: infe name too long to verify".to_string());
                }
                let content_type = &buf[name_end.min(buf.len())..];
                content_type
                    .windows(7)
                    .any(|w| w.eq_ignore_ascii_case(b"rdf+xml"))
                    || content_type
                        .windows(3)
                        .any(|w| w.eq_ignore_ascii_case(b"xmp"))
            } else {
                false
            }
        } else {
            let name = &buf[cursor..];
            let name = &name[..name.iter().position(|b| *b == 0).unwrap_or(name.len())];
            name.eq_ignore_ascii_case(b"exif") || name.eq_ignore_ascii_case(b"xmp")
        };
        if is_metadata {
            items.push(item_id);
        }
        at = box_end;
    }
    Ok(items)
}

fn be_int_at<R: Read + Seek>(reader: &mut R, at: u64, width: u64) -> Result<u64, String> {
    if width == 0 {
        return Ok(0);
    }
    let mut buf = [0u8; 8];
    let want = usize::try_from(width).map_err(|_| "malformed heif".to_string())?;
    read_exact_at(reader, at, &mut buf[..want])?;
    Ok(buf[..want]
        .iter()
        .fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
}

/// Data-extent ranges of `item_ids` from an `iloc` box
/// body, parsed entry by entry. A metadata item with no
/// locatable extent is an error (fail closed).
fn heif_item_extents<R: Read + Seek>(
    reader: &mut R,
    start: u64,
    end: u64,
    item_ids: &[u32],
    idat: Option<(u64, u64)>,
    file_len: u64,
) -> Result<Vec<(u64, u64, u32)>, String> {
    if start + 6 > end {
        return Err("malformed heif: truncated iloc".to_string());
    }
    let header = read_array::<6, _>(reader, start)?;
    let version = header[0];
    let offset_size = u64::from(header[4] >> 4);
    let length_size = u64::from(header[4] & 0x0F);
    let base_offset_size = u64::from(header[5] >> 4);
    let index_size = if version == 1 || version == 2 {
        u64::from(header[5] & 0x0F)
    } else {
        0
    };
    if ![0, 4, 8].contains(&offset_size)
        || ![0, 4, 8].contains(&length_size)
        || ![0, 4, 8].contains(&base_offset_size)
        || ![0, 4, 8].contains(&index_size)
    {
        return Err("malformed heif: bad iloc field sizes".to_string());
    }
    let (count, mut at) = if version == 2 {
        if start + 10 > end {
            return Err("malformed heif: truncated iloc".to_string());
        }
        (
            u64::from(u32::from_be_bytes(read_array::<4, _>(reader, start + 6)?)),
            start + 10,
        )
    } else {
        (
            u64::from(u16::from_be_bytes(read_array::<2, _>(reader, start + 6)?)),
            start + 8,
        )
    };
    let mut ranges = Vec::new();
    let mut found: Vec<u32> = Vec::new();
    for _ in 0..count {
        let id_width = if version == 2 { 4 } else { 2 };
        let item_id = u32::try_from(be_int_at(reader, at, id_width)?)
            .map_err(|_| "malformed heif".to_string())?;
        at += id_width;
        let construction = if version == 1 || version == 2 {
            let value = be_int_at(reader, at, 2)?;
            at += 2;
            value
        } else {
            0
        };
        at += 2; // data_reference_index
        let base_offset = be_int_at(reader, at, base_offset_size)?;
        at += base_offset_size;
        let extent_count = be_int_at(reader, at, 2)?;
        at += 2;
        let wanted = item_ids.contains(&item_id);
        for _ in 0..extent_count {
            at += index_size;
            let extent_offset = be_int_at(reader, at, offset_size)?;
            at += offset_size;
            let extent_length = be_int_at(reader, at, length_size)?;
            at += length_size;
            if !wanted {
                continue;
            }
            if extent_length == 0 {
                return Err("malformed heif: metadata extent has no length".to_string());
            }
            let (from, to) = heif_extent_range(
                construction,
                base_offset,
                extent_offset,
                extent_length,
                idat,
                file_len,
            )?;
            ranges.push((from, to, item_id));
        }
        if at > end {
            return Err("malformed heif: iloc overruns meta".to_string());
        }
        if wanted {
            found.push(item_id);
        }
    }
    if item_ids.iter().any(|id| !found.contains(id)) {
        return Err("malformed heif: metadata item has no iloc entry".to_string());
    }
    Ok(ranges)
}

/// Resolve one `iloc` extent to a `(from, to)` file range:
/// construction 0 is file-offset based, construction 1 is
/// relative to the `idat` payload.
fn heif_extent_range(
    construction: u64,
    base_offset: u64,
    extent_offset: u64,
    extent_length: u64,
    idat: Option<(u64, u64)>,
    file_len: u64,
) -> Result<(u64, u64), String> {
    let offset = base_offset
        .checked_add(extent_offset)
        .ok_or_else(|| "malformed heif: extent too large".to_string())?;
    let from = match construction {
        0 => offset,
        1 => {
            let Some((idat_start, idat_end)) = idat else {
                return Err("malformed heif: metadata item in missing idat".to_string());
            };
            let from = idat_start + offset;
            if from > idat_end {
                return Err("malformed heif: extent overruns idat".to_string());
            }
            from
        }
        _ => return Err("unsupported heif: metadata item construction method".to_string()),
    };
    let to = from
        .checked_add(extent_length)
        .filter(|to| *to <= file_len)
        .ok_or_else(|| "malformed heif: extent overruns file".to_string())?;
    Ok((from, to))
}

/// HEIC/AVIF: neutralise in place, same size, so every
/// `iloc` offset stays valid. `meta` is preserved; the
/// `Exif`/XMP item data it points at is zeroed while
/// copying, as are top-level `uuid`/`udta` boxes.
fn strip_heif<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    ctx: &mut Ctx,
    len: u64,
) -> Result<usize, String> {
    let mut patches: Vec<(u64, u64, Patch)> = Vec::new();
    let mut removed = 0usize;
    let mut at = 0u64;
    while at + 8 <= len {
        let (header, size, kind) = box_header(reader, at, len)?;
        match &kind {
            b"uuid" | b"udta" => {
                patches.push((at + 4, at + 8, Patch::Free));
                patches.push((at + header, at + size, Patch::Zero));
                removed += 1;
            }
            b"meta" => {
                let children_start = at + header + 4;
                if children_start > at + size {
                    return Err("malformed heif: truncated meta".to_string());
                }
                let mut metadata_items = Vec::new();
                let mut iloc = None;
                let mut idat = None;
                let mut child_at = children_start;
                while child_at + 8 <= at + size {
                    let (child_header, child_size, child_kind) =
                        box_header(reader, child_at, at + size)?;
                    match &child_kind {
                        b"iinf" => {
                            metadata_items = heif_metadata_items(
                                reader,
                                child_at + child_header,
                                child_at + child_size,
                            )?;
                        }
                        b"iloc" => {
                            iloc = Some((child_at + child_header, child_at + child_size));
                        }
                        b"idat" => {
                            idat = Some((child_at + child_header, child_at + child_size));
                        }
                        _ => {}
                    }
                    child_at += child_size;
                }
                if child_at != at + size {
                    return Err("malformed heif: trailing bytes in meta".to_string());
                }
                if !metadata_items.is_empty() {
                    let Some((iloc_start, iloc_end)) = iloc else {
                        return Err("malformed heif: metadata item without iloc".to_string());
                    };
                    let extents = heif_item_extents(
                        reader,
                        iloc_start,
                        iloc_end,
                        &metadata_items,
                        idat,
                        len,
                    )?;
                    // Count an item only when its data was
                    // not already zero (whole-buffer parity).
                    let mut counted: Vec<u32> = Vec::new();
                    for (from, to, item_id) in extents {
                        if !counted.contains(&item_id) && range_nonzero(reader, ctx, from, to)? {
                            counted.push(item_id);
                            removed += 1;
                        }
                        patches.push((from, to, Patch::Zero));
                    }
                }
            }
            _ => {}
        }
        at += size;
    }
    if at != len {
        return Err("malformed heif: trailing bytes".to_string());
    }
    copy_with_patches(reader, writer, ctx, len, &mut patches)?;
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::metadata_strip::strip_media_metadata;

    fn streamed(input: &[u8]) -> Result<(StreamStripOutcome, Vec<u8>), String> {
        let mut reader = Cursor::new(input.to_vec());
        let mut writer = Cursor::new(Vec::new());
        let outcome = strip_media_metadata_streaming(&mut reader, &mut writer)?;
        Ok((outcome, writer.into_inner()))
    }

    /// Streaming output must match the whole-buffer stripper
    /// byte for byte, including the removed-block count.
    fn assert_equivalent(input: &[u8]) {
        let whole = strip_media_metadata(input).unwrap();
        let (outcome, bytes) = streamed(input).unwrap();
        assert_eq!(outcome.format, whole.format);
        assert_eq!(outcome.removed_blocks, whole.removed_blocks);
        assert_eq!(bytes, whole.bytes.as_ref());
        assert_eq!(outcome.bytes_written, bytes.len() as u64);
    }

    fn seg(v: &mut Vec<u8>, marker: u8, payload: &[u8]) {
        v.extend_from_slice(&[0xFF, marker]);
        v.extend_from_slice(&u16::try_from(payload.len() + 2).unwrap().to_be_bytes());
        v.extend_from_slice(payload);
    }

    #[test]
    fn jpeg_equivalent_with_large_scan() {
        let mut v = vec![0xFF, 0xD8];
        seg(&mut v, 0xE0, b"JFIF\0\x01\x01");
        let mut exif = b"Exif\0\0".to_vec();
        exif.extend_from_slice(&orientation_tiff(6));
        exif.extend_from_slice(b"GPS-LAT-LON-SECRET");
        seg(&mut v, 0xE1, &exif);
        seg(&mut v, 0xFE, b"shot on secret phone");
        seg(&mut v, 0xEE, b"Adobe\0\x64");
        v.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0]);
        // Scan data several times the copy buffer.
        v.extend(vec![0x5Au8; STREAM_STRIP_BUFFER_BYTES * 3 + 17]);
        v.extend_from_slice(&[0xFF, 0xD9]);
        assert_equivalent(&v);
        let (_, bytes) = streamed(&v).unwrap();
        assert!(!bytes.windows(6).any(|w| w == b"SECRET"));
        assert_eq!(crate::rotation::exif_orientation(&bytes), Some(6));
    }

    #[test]
    fn png_webp_gif_equivalent() {
        let chunk = |kind: &[u8; 4], data: &[u8]| {
            let mut v = Vec::new();
            v.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
            v.extend_from_slice(kind);
            v.extend_from_slice(data);
            let mut crc_data = kind.to_vec();
            crc_data.extend_from_slice(data);
            v.extend_from_slice(&png_crc32(&crc_data).to_be_bytes());
            v
        };
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend(chunk(b"IHDR", &[0; 13]));
        png.extend(chunk(b"tEXt", b"GPS\0secret-place"));
        png.extend(chunk(b"eXIf", &orientation_tiff(3)));
        png.extend(chunk(b"IDAT", &vec![7u8; STREAM_STRIP_BUFFER_BYTES * 2]));
        png.extend(chunk(b"IEND", &[]));
        assert_equivalent(&png);

        let wchunk = |kind: &[u8; 4], data: &[u8]| {
            let mut v = Vec::new();
            v.extend_from_slice(kind);
            v.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
            v.extend_from_slice(data);
            if data.len() & 1 == 1 {
                v.push(0);
            }
            v
        };
        let mut body = b"WEBP".to_vec();
        body.extend(wchunk(b"VP8X", &[0x0C, 0, 0, 0, 9, 0, 0, 9, 0, 0]));
        body.extend(wchunk(b"EXIF", b"gps-secret"));
        body.extend(wchunk(b"XMP ", b"<x:xmpmeta>secret</x:xmpmeta>"));
        body.extend(wchunk(b"VP8 ", &vec![0u8; STREAM_STRIP_BUFFER_BYTES + 3]));
        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
        webp.extend(body);
        assert_equivalent(&webp);

        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0]);
        gif.extend_from_slice(&[0x21, 0xFE, 6]);
        gif.extend_from_slice(b"secret");
        gif.push(0);
        gif.extend_from_slice(&[0x21, 0xFF, 11]);
        gif.extend_from_slice(b"NETSCAPE2.0");
        gif.extend_from_slice(&[3, 1, 0, 0, 0]);
        gif.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2]);
        // Many image sub-blocks, past the copy buffer.
        for _ in 0..600 {
            gif.push(255);
            gif.extend(vec![0x44u8; 255]);
        }
        gif.extend_from_slice(&[0, 0x3B]);
        assert_equivalent(&gif);
    }

    fn bx(kind: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&u32::try_from(payload.len() + 8).unwrap().to_be_bytes());
        v.extend_from_slice(&kind);
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn mp4_mp3_flac_equivalent() {
        let mut mvhd = vec![0u8; 4];
        mvhd.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        mvhd.extend_from_slice(&1_700_000_100u32.to_be_bytes());
        mvhd.extend_from_slice(&[0; 80]);
        let moov = bx(
            *b"moov",
            &[
                bx(*b"mvhd", &mvhd),
                bx(*b"udta", &bx(*b"\xa9xyz", b"+23.8103+090.4125/")),
            ]
            .concat(),
        );
        let mut mp4 = bx(*b"ftyp", b"isom\0\0\0\0isom");
        mp4.extend(bx(*b"mdat", &vec![7u8; STREAM_STRIP_BUFFER_BYTES * 2 + 5]));
        mp4.extend(moov);
        assert_equivalent(&mp4);

        let mut mp3 = b"ID3\x04\0\0\0\0\0\x06".to_vec();
        mp3.extend_from_slice(b"secret");
        mp3.extend(vec![0xFBu8; STREAM_STRIP_BUFFER_BYTES + 9]);
        let mut tag = b"TAG".to_vec();
        tag.resize(128, 0);
        mp3.extend(tag);
        assert_equivalent(&mp3);

        let mut flac = b"fLaC".to_vec();
        flac.extend_from_slice(&[0x00, 0, 0, 34]);
        flac.extend_from_slice(&[0; 34]);
        flac.extend_from_slice(&[0x84, 0, 0, 6]);
        flac.extend_from_slice(b"secret");
        flac.extend(vec![0xF8u8; STREAM_STRIP_BUFFER_BYTES + 1]);
        assert_equivalent(&flac);
    }

    #[test]
    fn heic_equivalent() {
        // Same construction as the whole-buffer HEIC test:
        // image item + Exif item in mdat, located via iloc.
        let infe = |id: u16, item_type: &[u8; 4], name: &[u8]| {
            let mut body = vec![2u8, 0, 0, 0];
            body.extend_from_slice(&id.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes());
            body.extend_from_slice(item_type);
            body.extend_from_slice(name);
            body.push(0);
            bx(*b"infe", &body)
        };
        let mut iinf_body = vec![0u8; 4];
        iinf_body.extend_from_slice(&2u16.to_be_bytes());
        iinf_body.extend(infe(1, b"hvc1", b""));
        iinf_body.extend(infe(2, b"Exif", b"Exif"));
        let iloc = |image_at: u32, exif_at: u32| {
            let mut body = vec![0u8, 0, 0, 0, 0x44, 0x00];
            body.extend_from_slice(&2u16.to_be_bytes());
            for (id, at, len) in [(1u16, image_at, 8u32), (2, exif_at, 18)] {
                body.extend_from_slice(&id.to_be_bytes());
                body.extend_from_slice(&0u16.to_be_bytes());
                body.extend_from_slice(&1u16.to_be_bytes());
                body.extend_from_slice(&at.to_be_bytes());
                body.extend_from_slice(&len.to_be_bytes());
            }
            bx(*b"iloc", &body)
        };
        let meta = |image_at: u32, exif_at: u32| {
            let mut body = vec![0u8; 4];
            body.extend(bx(*b"hdlr", &[0; 20]));
            body.extend(bx(*b"iinf", &iinf_body));
            body.extend(iloc(image_at, exif_at));
            bx(*b"meta", &body)
        };
        let mut ftyp_payload = b"heic".to_vec();
        ftyp_payload.extend_from_slice(&0u32.to_be_bytes());
        ftyp_payload.extend_from_slice(b"heic");
        ftyp_payload.extend_from_slice(b"mif1");
        let ftyp = bx(*b"ftyp", &ftyp_payload);
        let mdat_at = ftyp.len() + meta(0, 0).len() + 8;
        let mut v = ftyp;
        v.extend(meta(
            u32::try_from(mdat_at).unwrap(),
            u32::try_from(mdat_at + 8).unwrap(),
        ));
        let mut mdat_payload = b"IMAGEBYT".to_vec();
        mdat_payload.extend_from_slice(b"GPS-LAT-LON-SECRET");
        // Pad mdat past the copy buffer after the items.
        mdat_payload.extend(vec![9u8; STREAM_STRIP_BUFFER_BYTES]);
        v.extend(bx(*b"mdat", &mdat_payload));
        assert_equivalent(&v);
    }

    #[test]
    fn unknown_copies_and_malformed_and_document_fail_closed() {
        let (outcome, bytes) = streamed(b"plain text file").unwrap();
        assert_eq!(outcome.format, None);
        assert_eq!(bytes, b"plain text file");
        assert!(streamed(&[0xFF, 0xD8, 0xFF, 0xE1, 0xFF]).is_err());
        assert!(streamed(b"\x89PNG\r\n\x1a\n\0\0").is_err());
        // Documents are not silently copied unstripped.
        assert!(streamed(b"%PDF-1.7 secret").is_err());
        assert!(streamed(b"PK\x03\x04secret").is_err());
    }

    #[test]
    fn sniff_format() {
        assert_eq!(streaming_strip_format(&[0xFF, 0xD8, 0xFF]), Some("jpeg"));
        assert_eq!(streaming_strip_format(b"%PDF-1.7"), None);
        assert_eq!(streaming_strip_format(b"hello"), None);
    }
}
