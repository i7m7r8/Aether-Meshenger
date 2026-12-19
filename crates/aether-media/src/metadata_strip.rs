//! Media metadata stripping for outgoing files (privacy).
//!
//! A phone photo carries EXIF GPS coordinates, capture time,
//! device make/model and often a thumbnail of the original
//! frame; a video carries location (`©xyz`), creation times
//! and encoder tags. Sending the file as-is hands all of that
//! to the recipient — and to anyone they forward it to.
//! Signal re-encodes media so none of it survives; Aether
//! sends original-quality bytes, so instead the metadata
//! containers are removed losslessly (pixels/frames are never
//! re-encoded, so quality and size are otherwise untouched).
//!
//! One deliberate exception: EXIF *orientation*. Dropping it
//! would show portrait photos sideways, so when the original
//! orientation is not 1 a minimal orientation-only EXIF block
//! is synthesised in its place — one SHORT tag, no GPS, no
//! time, no device, no thumbnail.
//!
//! Formats handled, by magic bytes (never by file name, which
//! a sender can lie about): JPEG, PNG, WebP, GIF, MP4/MOV,
//! HEIC/AVIF, MP3 (ID3v1/v2), FLAC, and documents (PDF,
//! OOXML/ODF, legacy OLE Office — see `document_strip`).
//! Anything else passes
//! through unchanged and is reported as such — the caller
//! must not claim it was stripped. A recognised format whose
//! container structure is malformed is an error, never a
//! silent pass-through: failing closed is the point of the
//! feature.
//!
//! HEIC/AVIF need care: their `meta` box describes the image
//! itself, so it must never be neutralised wholesale (the
//! MP4 path would break the picture). Instead the `Exif`
//! and XMP `mime` items are located through `iinf`/`iloc`
//! and their data extents are zeroed in place — same size,
//! same offsets, image items untouched. A metadata item we
//! cannot locate or neutralise is an error, not a leak.

use std::borrow::Cow;

/// What one strip pass did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripOutcome<'a> {
    /// The bytes to send: borrowed when nothing changed.
    pub bytes: Cow<'a, [u8]>,
    /// Detected format (`"jpeg"`, `"png"`, …), `None` when
    /// the magic matched nothing we handle.
    pub format: Option<&'static str>,
    /// How many metadata blocks were removed/neutralised.
    pub removed_blocks: usize,
}

impl StripOutcome<'_> {
    /// Whether the bytes differ from the input.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.removed_blocks > 0
    }
}

/// Strip metadata containers from `bytes`.
///
/// # Errors
///
/// Returns an error when a recognised container is malformed
/// (truncated segment/chunk/box), so the caller can refuse
/// the send instead of leaking the original.
pub fn strip_media_metadata(bytes: &[u8]) -> Result<StripOutcome<'_>, String> {
    if bytes.starts_with(&[0xFF, 0xD8]) {
        strip_jpeg(bytes)
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        strip_png(bytes)
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        strip_webp(bytes)
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        strip_gif(bytes)
    } else if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        // HEIC/AVIF share the ISOBMFF container with MP4 but
        // must not take the MP4 path: it neutralises `meta`,
        // which for a still image describes the picture.
        match heif_format(bytes) {
            Some(format) => strip_heif(bytes, format),
            None => strip_mp4(bytes),
        }
    } else if bytes.starts_with(b"ID3")
        || (bytes.len() >= 128 && &bytes[bytes.len() - 128..bytes.len() - 125] == b"TAG")
    {
        strip_mp3(bytes)
    } else if bytes.starts_with(b"fLaC") {
        strip_flac(bytes)
    } else if let Some(document) = crate::document_strip::strip_document_metadata(bytes) {
        document
    } else {
        Ok(StripOutcome {
            bytes: Cow::Borrowed(bytes),
            format: None,
            removed_blocks: 0,
        })
    }
}

/// Minimal little-endian TIFF with a single Orientation tag.
pub(crate) fn orientation_tiff(orientation: u8) -> [u8; 26] {
    let mut tiff = [0u8; 26];
    tiff[..2].copy_from_slice(b"II");
    tiff[2..4].copy_from_slice(&42u16.to_le_bytes());
    tiff[4..8].copy_from_slice(&8u32.to_le_bytes()); // IFD0 at 8
    tiff[8..10].copy_from_slice(&1u16.to_le_bytes()); // one entry
    tiff[10..12].copy_from_slice(&0x0112u16.to_le_bytes()); // Orientation
    tiff[12..14].copy_from_slice(&3u16.to_le_bytes()); // SHORT
    tiff[14..18].copy_from_slice(&1u32.to_le_bytes()); // count 1
    tiff[18..20].copy_from_slice(&u16::from(orientation).to_le_bytes());
    // Next-IFD offset (22..26) stays 0: no thumbnail IFD.
    tiff
}

fn strip_jpeg(bytes: &[u8]) -> Result<StripOutcome<'_>, String> {
    let orientation = crate::rotation::exif_orientation(bytes).filter(|o| *o != 1);
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..2]); // SOI
    if let Some(orientation) = orientation {
        // Orientation-only APP1 in place of the full EXIF.
        let tiff = orientation_tiff(orientation);
        let len = 2 + 6 + tiff.len();
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(
            &u16::try_from(len)
                .map_err(|_| "jpeg segment too large".to_string())?
                .to_be_bytes(),
        );
        out.extend_from_slice(b"Exif\0\0");
        out.extend_from_slice(&tiff);
    }
    let mut removed = 0usize;
    let mut at = 2usize;
    loop {
        if at + 2 > bytes.len() || bytes[at] != 0xFF {
            return Err("malformed jpeg: expected marker".to_string());
        }
        // Skip padding 0xFF bytes before the marker code.
        let mut code_at = at + 1;
        while code_at < bytes.len() && bytes[code_at] == 0xFF {
            code_at += 1;
        }
        let Some(&marker) = bytes.get(code_at) else {
            return Err("malformed jpeg: truncated marker".to_string());
        };
        if marker == 0xDA {
            // SOS: scan data (entropy-coded, may contain any
            // bytes) runs to EOI — copy the rest verbatim.
            out.extend_from_slice(&bytes[at..]);
            break;
        }
        if marker == 0xD9 {
            out.extend_from_slice(&bytes[at..=code_at]);
            break;
        }
        // Standalone markers carry no length (RSTn, TEM).
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            out.extend_from_slice(&bytes[at..=code_at]);
            at = code_at + 1;
            continue;
        }
        if code_at + 3 > bytes.len() {
            return Err("malformed jpeg: truncated segment".to_string());
        }
        let len = usize::from(u16::from_be_bytes([bytes[code_at + 1], bytes[code_at + 2]]));
        if len < 2 || code_at + 1 + len > bytes.len() {
            return Err("malformed jpeg: segment overruns file".to_string());
        }
        let segment_end = code_at + 1 + len;
        // Keep APP0 (JFIF header) and APP14 (Adobe colour
        // transform — dropping it shifts colours); drop every
        // other APPn (EXIF/XMP/ICC/Photoshop/…) and COM.
        let drop = marker == 0xFE || ((0xE1..=0xEF).contains(&marker) && marker != 0xEE);
        if drop {
            removed += 1;
        } else {
            out.extend_from_slice(&bytes[at..segment_end]);
        }
        at = segment_end;
    }
    Ok(StripOutcome {
        bytes: if removed == 0 {
            Cow::Borrowed(bytes)
        } else {
            Cow::Owned(out)
        },
        format: Some("jpeg"),
        removed_blocks: removed,
    })
}

/// PNG CRC-32 (IEEE, as used by every PNG chunk).
pub(crate) fn png_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn strip_png(bytes: &[u8]) -> Result<StripOutcome<'_>, String> {
    let orientation = crate::rotation::exif_orientation(bytes).filter(|o| *o != 1);
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..8]);
    let mut removed = 0usize;
    let mut wrote_orientation = false;
    let mut at = 8usize;
    loop {
        if at + 8 > bytes.len() {
            return Err("malformed png: truncated chunk".to_string());
        }
        let len = u32::from_be_bytes(
            bytes[at..at + 4]
                .try_into()
                .map_err(|_| "malformed png".to_string())?,
        ) as usize;
        let kind = &bytes[at + 4..at + 8];
        let chunk_end = at
            .checked_add(12 + len)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| "malformed png: chunk overruns file".to_string())?;
        // Text/time/EXIF/ICC-profile-name chunks go; colour
        // rendering chunks (gAMA/cHRM/sRGB) and everything
        // structural stay.
        let drop = matches!(
            kind,
            b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt" | b"tIME" | b"iCCP" | b"sPLT"
        );
        if drop {
            removed += 1;
            if kind == b"eXIf"
                && let Some(orientation) = orientation
                && !wrote_orientation
            {
                let tiff = orientation_tiff(orientation);
                out.extend_from_slice(
                    &u32::try_from(tiff.len())
                        .map_err(|_| "png chunk too large".to_string())?
                        .to_be_bytes(),
                );
                let mut crc_data = Vec::with_capacity(4 + tiff.len());
                crc_data.extend_from_slice(b"eXIf");
                crc_data.extend_from_slice(&tiff);
                out.extend_from_slice(&crc_data);
                out.extend_from_slice(&png_crc32(&crc_data).to_be_bytes());
                wrote_orientation = true;
            }
        } else {
            out.extend_from_slice(&bytes[at..chunk_end]);
        }
        let done = kind == b"IEND";
        at = chunk_end;
        if done {
            break;
        }
    }
    Ok(StripOutcome {
        bytes: if removed == 0 {
            Cow::Borrowed(bytes)
        } else {
            Cow::Owned(out)
        },
        format: Some("png"),
        removed_blocks: removed,
    })
}

fn strip_webp(bytes: &[u8]) -> Result<StripOutcome<'_>, String> {
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..12]);
    let mut removed = 0usize;
    let mut at = 12usize;
    while at + 8 <= bytes.len() {
        let kind = &bytes[at..at + 4];
        let len = u32::from_le_bytes(
            bytes[at + 4..at + 8]
                .try_into()
                .map_err(|_| "malformed webp".to_string())?,
        ) as usize;
        // Chunks are padded to even sizes.
        let chunk_end = at
            .checked_add(8 + len + (len & 1))
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| "malformed webp: chunk overruns file".to_string())?;
        if kind == b"EXIF" || kind == b"XMP " {
            removed += 1;
        } else {
            let start = out.len();
            out.extend_from_slice(&bytes[at..chunk_end]);
            if kind == b"VP8X" && len >= 1 {
                // Clear the EXIF (0x08) and XMP (0x04) feature
                // flags so decoders don't look for the chunks
                // we removed.
                out[start + 8] &= !(0x08 | 0x04);
            }
        }
        at = chunk_end;
    }
    if at != bytes.len() {
        return Err("malformed webp: trailing bytes".to_string());
    }
    if removed > 0 {
        let riff_len = u32::try_from(out.len() - 8).map_err(|_| "webp too large".to_string())?;
        out[4..8].copy_from_slice(&riff_len.to_le_bytes());
    }
    Ok(StripOutcome {
        bytes: if removed == 0 {
            Cow::Borrowed(bytes)
        } else {
            Cow::Owned(out)
        },
        format: Some("webp"),
        removed_blocks: removed,
    })
}

/// Skip a GIF sub-block chain starting at `at`; returns the
/// offset just past the 0x00 terminator.
fn gif_sub_blocks(bytes: &[u8], mut at: usize) -> Result<usize, String> {
    loop {
        let Some(&size) = bytes.get(at) else {
            return Err("malformed gif: truncated sub-blocks".to_string());
        };
        at += 1;
        if size == 0 {
            return Ok(at);
        }
        at = at
            .checked_add(usize::from(size))
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| "malformed gif: sub-block overruns file".to_string())?;
    }
}

fn strip_gif(bytes: &[u8]) -> Result<StripOutcome<'_>, String> {
    if bytes.len() < 13 {
        return Err("malformed gif: truncated header".to_string());
    }
    let packed = bytes[10];
    let mut at = 13usize;
    if packed & 0x80 != 0 {
        at += 3 * (1usize << ((packed & 0x07) + 1));
        if at > bytes.len() {
            return Err("malformed gif: colour table overruns file".to_string());
        }
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..at]);
    let mut removed = 0usize;
    loop {
        let Some(&introducer) = bytes.get(at) else {
            return Err("malformed gif: missing trailer".to_string());
        };
        match introducer {
            0x3B => {
                out.push(0x3B);
                break;
            }
            0x2C => {
                // Image descriptor + optional local colour
                // table + LZW data sub-blocks: copy verbatim.
                if at + 10 > bytes.len() {
                    return Err("malformed gif: truncated image".to_string());
                }
                let image_packed = bytes[at + 9];
                let mut end = at + 10;
                if image_packed & 0x80 != 0 {
                    end += 3 * (1usize << ((image_packed & 0x07) + 1));
                }
                if end >= bytes.len() {
                    return Err("malformed gif: truncated image data".to_string());
                }
                end = gif_sub_blocks(bytes, end + 1)?; // + LZW min code size
                out.extend_from_slice(&bytes[at..end]);
                at = end;
            }
            0x21 => {
                let Some(&label) = bytes.get(at + 1) else {
                    return Err("malformed gif: truncated extension".to_string());
                };
                let end = gif_sub_blocks(bytes, at + 2)?;
                // Keep graphic control (timing/transparency)
                // and the NETSCAPE/ANIMEXTS looping extension;
                // drop comments, plain text and every other
                // application extension (XMP rides in one).
                let keep = label == 0xF9
                    || (label == 0xFF
                        && bytes
                            .get(at + 3..at + 11)
                            .is_some_and(|app| app == b"NETSCAPE" || app == b"ANIMEXTS"));
                if keep {
                    out.extend_from_slice(&bytes[at..end]);
                } else {
                    removed += 1;
                }
                at = end;
            }
            _ => return Err("malformed gif: unknown block".to_string()),
        }
    }
    Ok(StripOutcome {
        bytes: if removed == 0 {
            Cow::Borrowed(bytes)
        } else {
            Cow::Owned(out)
        },
        format: Some("gif"),
        removed_blocks: removed,
    })
}

/// MP4/MOV: metadata boxes are neutralised *in place* —
/// renamed to `free` and zeroed, same size — because removing
/// them would shift every `stco`/`co64` chunk offset that
/// points into `mdat`. Creation/modification times in
/// `mvhd`/`tkhd`/`mdhd` are zeroed the same way.
fn strip_mp4(bytes: &[u8]) -> Result<StripOutcome<'_>, String> {
    let mut out = bytes.to_vec();
    let mut removed = 0usize;
    strip_mp4_boxes(&mut out, 0, bytes.len(), 0, &mut removed)?;
    Ok(StripOutcome {
        bytes: if removed == 0 {
            Cow::Borrowed(bytes)
        } else {
            Cow::Owned(out)
        },
        format: Some("mp4"),
        removed_blocks: removed,
    })
}

fn strip_mp4_boxes(
    buf: &mut [u8],
    start: usize,
    end: usize,
    depth: usize,
    removed: &mut usize,
) -> Result<(), String> {
    if depth > 8 {
        return Ok(());
    }
    let mut at = start;
    while at + 8 <= end {
        let size32 = u32::from_be_bytes(
            buf[at..at + 4]
                .try_into()
                .map_err(|_| "malformed mp4".to_string())?,
        );
        let (header, size) = if size32 == 1 {
            if at + 16 > end {
                return Err("malformed mp4: truncated largesize".to_string());
            }
            let large = u64::from_be_bytes(
                buf[at + 8..at + 16]
                    .try_into()
                    .map_err(|_| "malformed mp4".to_string())?,
            );
            (
                16usize,
                usize::try_from(large).map_err(|_| "malformed mp4: box too large".to_string())?,
            )
        } else if size32 == 0 {
            (8usize, end - at)
        } else {
            (8usize, size32 as usize)
        };
        if size < header || at + size > end {
            return Err("malformed mp4: box overruns file".to_string());
        }
        let kind: [u8; 4] = buf[at + 4..at + 8]
            .try_into()
            .map_err(|_| "malformed mp4".to_string())?;
        match &kind {
            // User-data / metadata / vendor boxes: location,
            // title, encoder, device… all of it goes.
            b"udta" | b"meta" | b"uuid" | b"\xa9xyz" | b"loci" => {
                buf[at + 4..at + 8].copy_from_slice(b"free");
                buf[at + header..at + size].fill(0);
                *removed += 1;
            }
            // Containers worth descending into. `meta` is
            // handled above (its full-box header would offset
            // children anyway).
            b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" | b"edts" | b"dinf" => {
                strip_mp4_boxes(buf, at + header, at + size, depth + 1, removed)?;
            }
            // Header boxes: zero creation/modification times
            // (version 0: two u32 after version/flags;
            // version 1: two u64).
            b"mvhd" | b"tkhd" | b"mdhd" => {
                let body = at + header;
                if body < at + size {
                    let version = buf[body];
                    let times = if version == 1 { 16 } else { 8 };
                    let from = body + 4;
                    let to = (from + times).min(at + size);
                    if from < to && buf[from..to].iter().any(|b| *b != 0) {
                        buf[from..to].fill(0);
                        *removed += 1;
                    }
                }
            }
            _ => {}
        }
        at += size;
    }
    Ok(())
}

/// HEIF/AVIF still-image brands in an `ftyp` box. Returns
/// the format name when the major or a compatible brand is a
/// still-image brand, `None` for video brands (MP4/MOV).
fn heif_format(bytes: &[u8]) -> Option<&'static str> {
    let size = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
    let end = size.min(bytes.len());
    if end < 16 {
        return None;
    }
    let mut format = None;
    // Major brand at 8, minor version at 12, compatible
    // brands from 16 in 4-byte steps.
    for at in (8..end.saturating_sub(3)).step_by(4) {
        if at == 12 {
            continue; // minor version, not a brand
        }
        match &bytes[at..at + 4] {
            b"avif" | b"avis" | b"avio" => return Some("avif"),
            b"heic" | b"heix" | b"hevc" | b"hevx" | b"heim" | b"heis" | b"hevm" | b"hevs"
            | b"mif1" | b"mif2" | b"msf1" => format = Some("heic"),
            _ => {}
        }
    }
    format
}

/// One ISOBMFF box: `(start, header_len, size, kind)`.
type Mp4Box = (usize, usize, usize, [u8; 4]);

/// Parse the boxes in `buf[start..end]`. Malformed structure
/// is an error (fail closed), never a silent skip.
fn mp4_boxes(buf: &[u8], start: usize, end: usize) -> Result<Vec<Mp4Box>, String> {
    let mut boxes = Vec::new();
    let mut at = start;
    while at + 8 <= end {
        let size32 = u32::from_be_bytes(
            buf[at..at + 4]
                .try_into()
                .map_err(|_| "malformed isobmff".to_string())?,
        );
        let (header, size) = if size32 == 1 {
            if at + 16 > end {
                return Err("malformed isobmff: truncated largesize".to_string());
            }
            let large = u64::from_be_bytes(
                buf[at + 8..at + 16]
                    .try_into()
                    .map_err(|_| "malformed isobmff".to_string())?,
            );
            (
                16usize,
                usize::try_from(large)
                    .map_err(|_| "malformed isobmff: box too large".to_string())?,
            )
        } else if size32 == 0 {
            (8usize, end - at)
        } else {
            (8usize, size32 as usize)
        };
        if size < header || at + size > end {
            return Err("malformed isobmff: box overruns file".to_string());
        }
        let kind: [u8; 4] = buf[at + 4..at + 8]
            .try_into()
            .map_err(|_| "malformed isobmff".to_string())?;
        boxes.push((at, header, size, kind));
        at += size;
    }
    if at != end {
        return Err("malformed isobmff: trailing bytes".to_string());
    }
    Ok(boxes)
}

/// Read a big-endian integer of `width` bytes (0, 4 or 8 in
/// `iloc`; 0 reads as 0).
fn be_int(buf: &[u8], at: usize, width: usize) -> Result<u64, String> {
    if width == 0 {
        return Ok(0);
    }
    let slice = buf
        .get(at..at + width)
        .ok_or_else(|| "malformed heif: truncated iloc".to_string())?;
    Ok(slice.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
}

/// `iinf` header: `(entry_count, offset of first `infe`)`.
/// `iinf` is a full box: version/flags, then `entry_count`
/// (u16 in version 0, u32 later), then `infe` boxes.
fn iinf_entry_count(buf: &[u8], start: usize, end: usize) -> Result<(usize, usize), String> {
    if start + 6 > end {
        return Err("malformed heif: truncated iinf".to_string());
    }
    if buf[start] == 0 {
        Ok((
            usize::from(u16::from_be_bytes(
                buf[start + 4..start + 6]
                    .try_into()
                    .map_err(|_| "malformed heif".to_string())?,
            )),
            start + 6,
        ))
    } else {
        if start + 8 > end {
            return Err("malformed heif: truncated iinf".to_string());
        }
        Ok((
            u32::from_be_bytes(
                buf[start + 4..start + 8]
                    .try_into()
                    .map_err(|_| "malformed heif".to_string())?,
            ) as usize,
            start + 8,
        ))
    }
}

/// Item IDs of metadata items (`Exif`, XMP `mime`) declared
/// in an `iinf` box body (`start..end`, full-box header
/// already skipped by the caller offset).
fn heif_metadata_items(buf: &[u8], start: usize, end: usize) -> Result<Vec<u32>, String> {
    let (count, mut at) = iinf_entry_count(buf, start, end)?;
    let mut items = Vec::new();
    for _ in 0..count {
        let boxes = mp4_boxes(buf, at, end)?;
        let Some(&(box_at, header, size, kind)) = boxes.first() else {
            return Err("malformed heif: iinf entry missing".to_string());
        };
        if &kind != b"infe" {
            return Err("malformed heif: iinf entry is not infe".to_string());
        }
        let body = box_at + header;
        let box_end = box_at + size;
        if body + 4 > box_end {
            return Err("malformed heif: truncated infe".to_string());
        }
        let infe_version = buf[body];
        // item_ID: u32 in version 3, u16 otherwise; then
        // item_protection_index u16.
        let (item_id, mut cursor) = if infe_version == 3 {
            if body + 10 > box_end {
                return Err("malformed heif: truncated infe".to_string());
            }
            (
                u32::from_be_bytes(
                    buf[body + 4..body + 8]
                        .try_into()
                        .map_err(|_| "malformed heif".to_string())?,
                ),
                body + 10,
            )
        } else {
            if body + 8 > box_end {
                return Err("malformed heif: truncated infe".to_string());
            }
            (
                u32::from(u16::from_be_bytes(
                    buf[body + 4..body + 6]
                        .try_into()
                        .map_err(|_| "malformed heif".to_string())?,
                )),
                body + 8,
            )
        };
        let is_metadata = if infe_version >= 2 {
            // item_type, then item_name (null-terminated);
            // for `mime`, content_type follows the name.
            if cursor + 4 > box_end {
                return Err("malformed heif: truncated infe".to_string());
            }
            let item_type = &buf[cursor..cursor + 4];
            cursor += 4;
            if item_type == b"Exif" {
                true
            } else if item_type == b"mime" {
                // Skip item_name, read content_type.
                let name_end = buf[cursor..box_end]
                    .iter()
                    .position(|b| *b == 0)
                    .map_or(box_end, |p| cursor + p + 1);
                let content_type = &buf[name_end.min(box_end)..box_end];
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
            // Version 0/1 infe has no item_type; the item_name
            // is all we have. Only an explicitly named
            // metadata item is neutralised.
            let name = &buf[cursor..box_end];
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

/// Parsed `iloc` header: field widths, item count, and the
/// offset of the first item entry.
struct IlocHeader {
    version: u8,
    offset_size: usize,
    length_size: usize,
    base_offset_size: usize,
    index_size: usize,
    count: usize,
    at: usize,
}

/// Parse an `iloc` box body header (`start..end`). `iloc`
/// is a full box: version/flags, then two packed size
/// bytes, then `item_count` (u16, or u32 in version 2).
fn iloc_header(out: &[u8], start: usize, end: usize) -> Result<IlocHeader, String> {
    if start + 6 > end {
        return Err("malformed heif: truncated iloc".to_string());
    }
    let version = out[start];
    let offset_size = usize::from(out[start + 4] >> 4);
    let length_size = usize::from(out[start + 4] & 0x0F);
    let base_offset_size = usize::from(out[start + 5] >> 4);
    let index_size = if version == 1 || version == 2 {
        usize::from(out[start + 5] & 0x0F)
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
    let (count, at) = if version == 2 {
        if start + 10 > end {
            return Err("malformed heif: truncated iloc".to_string());
        }
        (
            u32::from_be_bytes(
                out[start + 6..start + 10]
                    .try_into()
                    .map_err(|_| "malformed heif".to_string())?,
            ) as usize,
            start + 10,
        )
    } else {
        (
            usize::from(u16::from_be_bytes(
                out[start + 6..start + 8]
                    .try_into()
                    .map_err(|_| "malformed heif".to_string())?,
            )),
            start + 8,
        )
    };
    Ok(IlocHeader {
        version,
        offset_size,
        length_size,
        base_offset_size,
        index_size,
        count,
        at,
    })
}

/// Resolve one `iloc` extent to a `(from, to)` byte range
/// in the file: construction 0 is file-offset based,
/// construction 1 is relative to the `idat` payload.
fn heif_extent_range(
    construction: u64,
    base_offset: u64,
    extent_offset: u64,
    extent_length: u64,
    idat: Option<(usize, usize)>,
    file_len: usize,
) -> Result<(usize, usize), String> {
    let len = usize::try_from(extent_length)
        .map_err(|_| "malformed heif: extent too large".to_string())?;
    let offset = usize::try_from(base_offset + extent_offset)
        .map_err(|_| "malformed heif: extent too large".to_string())?;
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
        _ => {
            return Err("unsupported heif: metadata item construction method".to_string());
        }
    };
    let to = from
        .checked_add(len)
        .filter(|to| *to <= file_len)
        .ok_or_else(|| "malformed heif: extent overruns file".to_string())?;
    Ok((from, to))
}

/// Zero the data extents of `item_ids` located through an
/// `iloc` box body. `idat` is the payload range of the
/// `idat` box (construction method 1), if present. Returns
/// how many items actually had non-zero bytes zeroed. A
/// metadata item with no locatable extent is an error:
/// sending it unstripped would leak exactly what the
/// setting exists to remove.
fn heif_zero_item_data(
    out: &mut [u8],
    start: usize,
    end: usize,
    item_ids: &[u32],
    idat: Option<(usize, usize)>,
) -> Result<usize, String> {
    let IlocHeader {
        version,
        offset_size,
        length_size,
        base_offset_size,
        index_size,
        count,
        mut at,
    } = iloc_header(out, start, end)?;
    let mut found: Vec<u32> = Vec::new();
    let mut zeroed = 0usize;
    for _ in 0..count {
        let (item_id, id_width) = if version == 2 {
            (
                u32::try_from(be_int(out, at, 4)?).map_err(|_| "malformed heif".to_string())?,
                4usize,
            )
        } else {
            (
                u32::try_from(be_int(out, at, 2)?).map_err(|_| "malformed heif".to_string())?,
                2usize,
            )
        };
        at += id_width;
        let construction = if version == 1 || version == 2 {
            let value = be_int(out, at, 2)?;
            at += 2;
            value
        } else {
            0
        };
        at += 2; // data_reference_index
        let base_offset = be_int(out, at, base_offset_size)?;
        at += base_offset_size;
        let extent_count =
            usize::try_from(be_int(out, at, 2)?).map_err(|_| "malformed heif".to_string())?;
        at += 2;
        let wanted = item_ids.contains(&item_id);
        let mut item_zeroed = false;
        for _ in 0..extent_count {
            if index_size > 0 {
                at += index_size; // extent_index
            }
            let extent_offset = be_int(out, at, offset_size)?;
            at += offset_size;
            let extent_length = be_int(out, at, length_size)?;
            at += length_size;
            if !wanted {
                continue;
            }
            if extent_length == 0 {
                // Length 0 means "to end of file" — zeroing
                // that would destroy the image.
                return Err("malformed heif: metadata extent has no length".to_string());
            }
            let (from, to) = heif_extent_range(
                construction,
                base_offset,
                extent_offset,
                extent_length,
                idat,
                out.len(),
            )?;
            if out[from..to].iter().any(|b| *b != 0) {
                out[from..to].fill(0);
                item_zeroed = true;
            }
        }
        if at > end {
            return Err("malformed heif: iloc overruns meta".to_string());
        }
        if wanted {
            found.push(item_id);
            if item_zeroed {
                zeroed += 1;
            }
        }
    }
    if item_ids.iter().any(|id| !found.contains(id)) {
        return Err("malformed heif: metadata item has no iloc entry".to_string());
    }
    Ok(zeroed)
}

/// HEIC/AVIF: neutralise metadata in place, same size, so
/// every `iloc` offset stays valid. The `meta` box itself
/// is preserved — it describes the image — but the `Exif`
/// and XMP item data it points at is zeroed, and top-level
/// `uuid`/`udta` boxes are neutralised like MP4's.
fn strip_heif<'a>(bytes: &'a [u8], format: &'static str) -> Result<StripOutcome<'a>, String> {
    let mut out = bytes.to_vec();
    let mut removed = 0usize;
    for (at, header, size, kind) in mp4_boxes(bytes, 0, bytes.len())? {
        match &kind {
            b"uuid" | b"udta" => {
                out[at + 4..at + 8].copy_from_slice(b"free");
                out[at + header..at + size].fill(0);
                removed += 1;
            }
            b"meta" => {
                // Full box: children after version/flags.
                let children_start = at + header + 4;
                if children_start > at + size {
                    return Err("malformed heif: truncated meta".to_string());
                }
                let children = mp4_boxes(bytes, children_start, at + size)?;
                let mut metadata_items = Vec::new();
                let mut iloc = None;
                let mut idat = None;
                for (child_at, child_header, child_size, child_kind) in children {
                    match &child_kind {
                        b"iinf" => {
                            metadata_items = heif_metadata_items(
                                bytes,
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
                }
                if !metadata_items.is_empty() {
                    let Some((iloc_start, iloc_end)) = iloc else {
                        return Err("malformed heif: metadata item without iloc".to_string());
                    };
                    removed +=
                        heif_zero_item_data(&mut out, iloc_start, iloc_end, &metadata_items, idat)?;
                }
            }
            _ => {}
        }
    }
    Ok(StripOutcome {
        bytes: if removed == 0 {
            Cow::Borrowed(bytes)
        } else {
            Cow::Owned(out)
        },
        format: Some(format),
        removed_blocks: removed,
    })
}

fn strip_mp3(bytes: &[u8]) -> Result<StripOutcome<'_>, String> {
    let mut start = 0usize;
    let mut end = bytes.len();
    let mut removed = 0usize;
    if bytes.starts_with(b"ID3") {
        if bytes.len() < 10 {
            return Err("malformed mp3: truncated ID3v2".to_string());
        }
        // Synchsafe size: 7 bits per byte.
        let size = bytes[6..10]
            .iter()
            .fold(0usize, |acc, b| (acc << 7) | usize::from(b & 0x7F));
        start = 10 + size;
        // v2.4 footer flag adds a mirrored 10-byte footer.
        if bytes[5] & 0x10 != 0 {
            start += 10;
        }
        if start > bytes.len() {
            return Err("malformed mp3: ID3v2 overruns file".to_string());
        }
        removed += 1;
    }
    if end >= start + 128 && &bytes[end - 128..end - 125] == b"TAG" {
        end -= 128;
        removed += 1;
    }
    Ok(StripOutcome {
        bytes: if removed == 0 {
            Cow::Borrowed(bytes)
        } else {
            Cow::Owned(bytes[start..end].to_vec())
        },
        format: Some("mp3"),
        removed_blocks: removed,
    })
}

fn strip_flac(bytes: &[u8]) -> Result<StripOutcome<'_>, String> {
    // Keep only STREAMINFO (mandatory first block); drop
    // VORBIS_COMMENT, PICTURE, APPLICATION, SEEKTABLE, …
    let mut at = 4usize;
    let mut kept_end = None;
    loop {
        if at + 4 > bytes.len() {
            return Err("malformed flac: truncated metadata block".to_string());
        }
        let last = bytes[at] & 0x80 != 0;
        let kind = bytes[at] & 0x7F;
        let len = (usize::from(bytes[at + 1]) << 16)
            | (usize::from(bytes[at + 2]) << 8)
            | usize::from(bytes[at + 3]);
        let block_end = at
            .checked_add(4 + len)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| "malformed flac: block overruns file".to_string())?;
        if kind == 0 && kept_end.is_none() {
            kept_end = Some(block_end);
        }
        at = block_end;
        if last {
            break;
        }
    }
    let Some(kept_end) = kept_end else {
        return Err("malformed flac: no STREAMINFO".to_string());
    };
    if at == kept_end {
        return Ok(StripOutcome {
            bytes: Cow::Borrowed(bytes),
            format: Some("flac"),
            removed_blocks: 0,
        });
    }
    let mut out = Vec::with_capacity(4 + (kept_end - 4) + (bytes.len() - at));
    out.extend_from_slice(&bytes[..kept_end]);
    out[4] |= 0x80; // STREAMINFO is now the last block
    out.extend_from_slice(&bytes[at..]);
    Ok(StripOutcome {
        bytes: Cow::Owned(out),
        format: Some("flac"),
        // Count dropped blocks loosely as one metadata region.
        removed_blocks: 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jpeg_with_exif() -> Vec<u8> {
        // SOI, APP0 JFIF, APP1 EXIF (orientation 6 + GPS-ish
        // payload), COM, DQT-ish APP14, SOS + scan + EOI.
        let mut v = vec![0xFF, 0xD8];
        let seg = |v: &mut Vec<u8>, marker: u8, payload: &[u8]| {
            v.extend_from_slice(&[0xFF, marker]);
            v.extend_from_slice(&u16::try_from(payload.len() + 2).unwrap().to_be_bytes());
            v.extend_from_slice(payload);
        };
        seg(&mut v, 0xE0, b"JFIF\0\x01\x01");
        let mut exif = b"Exif\0\0".to_vec();
        exif.extend_from_slice(&orientation_tiff(6));
        exif.extend_from_slice(b"GPS-LAT-LON-SECRET");
        seg(&mut v, 0xE1, &exif);
        seg(&mut v, 0xFE, b"shot on secret phone");
        seg(&mut v, 0xEE, b"Adobe\0\x64");
        v.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0]);
        v.extend_from_slice(&[0x11, 0x22, 0xFF, 0x00, 0x33]); // scan data
        v.extend_from_slice(&[0xFF, 0xD9]);
        v
    }

    #[test]
    fn jpeg_strips_exif_and_comment_keeps_orientation() {
        let input = jpeg_with_exif();
        let out = strip_media_metadata(&input).unwrap();
        assert_eq!(out.format, Some("jpeg"));
        assert_eq!(out.removed_blocks, 2);
        assert!(!out.bytes.windows(6).any(|w| w == b"SECRET"));
        assert!(!out.bytes.windows(6).any(|w| w == b"secret"));
        // Orientation survives, alone.
        assert_eq!(crate::rotation::exif_orientation(&out.bytes), Some(6));
        // JFIF + Adobe + scan data untouched.
        assert!(out.bytes.windows(4).any(|w| w == b"JFIF"));
        assert!(out.bytes.windows(5).any(|w| w == b"Adobe"));
        assert!(out.bytes.ends_with(&[0xFF, 0xD9]));
    }

    #[test]
    fn png_strips_text_and_exif() {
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
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        v.extend(chunk(b"IHDR", &[0; 13]));
        v.extend(chunk(b"tEXt", b"GPS\0secret-place"));
        v.extend(chunk(b"eXIf", &orientation_tiff(3)));
        v.extend(chunk(b"IDAT", &[1, 2, 3]));
        v.extend(chunk(b"IEND", &[]));
        let out = strip_media_metadata(&v).unwrap();
        assert_eq!(out.removed_blocks, 2);
        assert!(!out.bytes.windows(6).any(|w| w == b"secret"));
        assert_eq!(crate::rotation::exif_orientation(&out.bytes), Some(3));
    }

    #[test]
    fn webp_strips_exif_xmp_and_flags() {
        let chunk = |kind: &[u8; 4], data: &[u8]| {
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
        body.extend(chunk(b"VP8X", &[0x0C, 0, 0, 0, 9, 0, 0, 9, 0, 0]));
        body.extend(chunk(b"EXIF", b"gps-secret"));
        body.extend(chunk(b"XMP ", b"<x:xmpmeta>secret</x:xmpmeta>"));
        body.extend(chunk(b"VP8 ", &[0; 10]));
        let mut v = b"RIFF".to_vec();
        v.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
        v.extend(body);
        let out = strip_media_metadata(&v).unwrap();
        assert_eq!(out.removed_blocks, 2);
        assert!(!out.bytes.windows(6).any(|w| w == b"secret"));
        // VP8X flags cleared, RIFF size consistent.
        assert_eq!(out.bytes[20] & 0x0C, 0);
        let riff = u32::from_le_bytes(out.bytes[4..8].try_into().unwrap()) as usize;
        assert_eq!(riff + 8, out.bytes.len());
    }

    #[test]
    fn gif_strips_comment_keeps_loop() {
        let mut v = b"GIF89a".to_vec();
        v.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0]); // LSD, no GCT
        // Comment extension.
        v.extend_from_slice(&[0x21, 0xFE, 6]);
        v.extend_from_slice(b"secret");
        v.push(0);
        // NETSCAPE loop.
        v.extend_from_slice(&[0x21, 0xFF, 11]);
        v.extend_from_slice(b"NETSCAPE2.0");
        v.extend_from_slice(&[3, 1, 0, 0, 0]);
        // Image.
        v.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0]);
        v.push(0x3B);
        let out = strip_media_metadata(&v).unwrap();
        assert_eq!(out.removed_blocks, 1);
        assert!(!out.bytes.windows(6).any(|w| w == b"secret"));
        assert!(out.bytes.windows(8).any(|w| w == b"NETSCAPE"));
    }

    #[test]
    fn mp4_neutralises_udta_in_place() {
        let bx = |kind: &[u8; 4], payload: &[u8]| {
            let mut v = Vec::new();
            v.extend_from_slice(&u32::try_from(payload.len() + 8).unwrap().to_be_bytes());
            v.extend_from_slice(kind);
            v.extend_from_slice(payload);
            v
        };
        let mut mvhd = vec![0u8; 4];
        mvhd.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        mvhd.extend_from_slice(&1_700_000_100u32.to_be_bytes());
        mvhd.extend_from_slice(&[0; 80]);
        let moov = bx(
            b"moov",
            &[
                bx(b"mvhd", &mvhd),
                bx(b"udta", &bx(b"\xa9xyz", b"+23.8103+090.4125/")),
            ]
            .concat(),
        );
        let mut v = bx(b"ftyp", b"isom\0\0\0\0isom");
        v.extend(bx(b"mdat", &[7; 16]));
        v.extend(moov);
        let out = strip_media_metadata(&v).unwrap();
        assert_eq!(out.format, Some("mp4"));
        assert!(out.removed_blocks >= 2);
        // Same length: chunk offsets stay valid.
        assert_eq!(out.bytes.len(), v.len());
        assert!(!out.bytes.windows(7).any(|w| w == b"+23.810"));
    }

    #[test]
    fn mp3_and_flac_strip_tags() {
        let mut mp3 = b"ID3\x04\0\0\0\0\0\x06".to_vec();
        mp3.extend_from_slice(b"secret");
        mp3.extend_from_slice(&[0xFF, 0xFB, 0x90, 0]);
        let mut tag = b"TAG".to_vec();
        tag.resize(128, 0);
        mp3.extend(tag);
        let out = strip_media_metadata(&mp3).unwrap();
        assert_eq!(out.bytes.as_ref(), &[0xFF, 0xFB, 0x90, 0]);

        let mut flac = b"fLaC".to_vec();
        flac.extend_from_slice(&[0x00, 0, 0, 34]); // STREAMINFO, not last
        flac.extend_from_slice(&[0; 34]);
        flac.extend_from_slice(&[0x84, 0, 0, 6]); // VORBIS_COMMENT, last
        flac.extend_from_slice(b"secret");
        flac.extend_from_slice(&[0xFF, 0xF8]); // frame sync
        let out = strip_media_metadata(&flac).unwrap();
        assert!(!out.bytes.windows(6).any(|w| w == b"secret"));
        assert_eq!(out.bytes[4] & 0x80, 0x80);
        assert!(out.bytes.ends_with(&[0xFF, 0xF8]));
    }

    fn heif_with_exif(brand: [u8; 4]) -> Vec<u8> {
        let bx = |kind: &[u8; 4], payload: &[u8]| {
            let mut v = Vec::new();
            v.extend_from_slice(&u32::try_from(payload.len() + 8).unwrap().to_be_bytes());
            v.extend_from_slice(kind);
            v.extend_from_slice(payload);
            v
        };
        let infe = |id: u16, item_type: &[u8; 4], name: &[u8]| {
            let mut body = vec![2u8, 0, 0, 0]; // version 2
            body.extend_from_slice(&id.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes()); // protection
            body.extend_from_slice(item_type);
            body.extend_from_slice(name);
            body.push(0);
            bx(b"infe", &body)
        };
        let mut iinf_body = vec![0u8; 4];
        iinf_body.extend_from_slice(&2u16.to_be_bytes());
        iinf_body.extend(infe(1, b"hvc1", b""));
        iinf_body.extend(infe(2, b"Exif", b"Exif"));
        // iloc version 0, 4-byte offsets/lengths, no base.
        // Extent offsets are patched once the layout is known
        // (same byte width, so sizes do not move).
        let iloc = |image_at: u32, exif_at: u32| {
            let mut body = vec![0u8, 0, 0, 0, 0x44, 0x00];
            body.extend_from_slice(&2u16.to_be_bytes());
            for (id, at, len) in [(1u16, image_at, 8u32), (2, exif_at, 18)] {
                body.extend_from_slice(&id.to_be_bytes());
                body.extend_from_slice(&0u16.to_be_bytes()); // dref
                body.extend_from_slice(&1u16.to_be_bytes()); // extents
                body.extend_from_slice(&at.to_be_bytes());
                body.extend_from_slice(&len.to_be_bytes());
            }
            bx(b"iloc", &body)
        };
        let meta = |image_at: u32, exif_at: u32| {
            let mut body = vec![0u8; 4]; // full-box header
            body.extend(bx(b"hdlr", &[0; 20]));
            body.extend(bx(b"iinf", &iinf_body));
            body.extend(iloc(image_at, exif_at));
            bx(b"meta", &body)
        };
        let mut ftyp_payload = brand.to_vec();
        ftyp_payload.extend_from_slice(&0u32.to_be_bytes());
        ftyp_payload.extend_from_slice(&brand);
        ftyp_payload.extend_from_slice(b"mif1");
        let ftyp = bx(b"ftyp", &ftyp_payload);
        let mdat_at = ftyp.len() + meta(0, 0).len() + 8; // mdat header
        let mut v = ftyp;
        v.extend(meta(
            u32::try_from(mdat_at).unwrap(),
            u32::try_from(mdat_at + 8).unwrap(),
        ));
        let mut mdat_payload = b"IMAGEBYT".to_vec();
        mdat_payload.extend_from_slice(b"GPS-LAT-LON-SECRET");
        v.extend(bx(b"mdat", &mdat_payload));
        v
    }

    #[test]
    fn heic_and_avif_zero_exif_item_keep_meta_and_image() {
        for (brand, format) in [(b"heic", "heic"), (b"avif", "avif")] {
            let input = heif_with_exif(*brand);
            let out = strip_media_metadata(&input).unwrap();
            assert_eq!(out.format, Some(format));
            assert_eq!(out.removed_blocks, 1);
            // Same size: every iloc offset stays valid.
            assert_eq!(out.bytes.len(), input.len());
            assert!(!out.bytes.windows(6).any(|w| w == b"SECRET"));
            // meta (image description) and image data intact —
            // the old MP4 path zeroed meta and broke the photo.
            assert!(out.bytes.windows(4).any(|w| w == b"meta"));
            assert!(out.bytes.windows(8).any(|w| w == b"IMAGEBYT"));
        }
    }

    #[test]
    fn unknown_and_malformed() {
        let out = strip_media_metadata(b"plain text file").unwrap();
        assert_eq!(out.format, None);
        assert!(!out.changed());
        // Recognised but truncated: fail closed.
        assert!(strip_media_metadata(&[0xFF, 0xD8, 0xFF, 0xE1, 0xFF]).is_err());
        assert!(strip_media_metadata(b"\x89PNG\r\n\x1a\n\0\0").is_err());
    }
}
