//! Rotation metadata: EXIF orientation (photos) and the
//! MP4/MOV `tkhd` display matrix (videos).
//!
//! Phone cameras routinely store pixels sideways and record
//! how to turn them in metadata. A viewer that ignores it
//! shows portrait photos/videos rotated 90° — Signal applies
//! it, so we do too, in-process, for the story viewer, the
//! chat media viewer and chat bubbles. Parsers are bounded
//! and total: malformed metadata yields `None`/identity,
//! never a panic and never a guessed rotation.

/// EXIF orientation (1..=8) from JPEG APP1 `Exif\0\0` or a
/// PNG `eXIf` chunk. `None` when absent or malformed.
#[must_use]
pub fn exif_orientation(bytes: &[u8]) -> Option<u8> {
    if bytes.starts_with(&[0xFF, 0xD8]) {
        jpeg_exif_tiff(bytes).and_then(tiff_orientation)
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        png_exif_tiff(bytes).and_then(tiff_orientation)
    } else {
        None
    }
}

fn jpeg_exif_tiff(bytes: &[u8]) -> Option<&[u8]> {
    let mut at = 2usize;
    while at + 4 <= bytes.len() {
        if bytes[at] != 0xFF {
            return None;
        }
        let marker = bytes[at + 1];
        if marker == 0xDA || marker == 0xD9 {
            return None; // scan data / EOI: metadata is over
        }
        let len = usize::from(u16::from_be_bytes([bytes[at + 2], bytes[at + 3]]));
        if len < 2 || at + 2 + len > bytes.len() {
            return None;
        }
        let segment = &bytes[at + 4..at + 2 + len];
        if marker == 0xE1 && segment.starts_with(b"Exif\0\0") {
            return Some(&segment[6..]);
        }
        at += 2 + len;
    }
    None
}

fn png_exif_tiff(bytes: &[u8]) -> Option<&[u8]> {
    let mut at = 8usize;
    while at + 8 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[at..at + 4].try_into().ok()?) as usize;
        let kind = &bytes[at + 4..at + 8];
        let data_start = at + 8;
        if data_start + len > bytes.len() {
            return None;
        }
        if kind == b"eXIf" {
            return Some(&bytes[data_start..data_start + len]);
        }
        if kind == b"IDAT" || kind == b"IEND" {
            return None;
        }
        at = data_start + len + 4; // data + CRC
    }
    None
}

/// TIFF IFD0 tag 0x0112 (Orientation), SHORT, either endian.
fn tiff_orientation(tiff: &[u8]) -> Option<u8> {
    let little = match tiff.get(..2)? {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let u16_at = |at: usize| -> Option<u16> {
        let raw: [u8; 2] = tiff.get(at..at + 2)?.try_into().ok()?;
        Some(if little {
            u16::from_le_bytes(raw)
        } else {
            u16::from_be_bytes(raw)
        })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let raw: [u8; 4] = tiff.get(at..at + 4)?.try_into().ok()?;
        Some(if little {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    };
    if u16_at(2)? != 42 {
        return None;
    }
    let ifd = u32_at(4)? as usize;
    let entries = usize::from(u16_at(ifd)?);
    for i in 0..entries.min(512) {
        let entry = ifd + 2 + i * 12;
        if u16_at(entry)? == 0x0112 && u16_at(entry + 2)? == 3 {
            // SHORT value sits in the first two bytes of the
            // 4-byte value field, in file byte order.
            let value = u16_at(entry + 8)?;
            return (1..=8)
                .contains(&value)
                .then(|| u8::try_from(value).unwrap_or(0));
        }
    }
    None
}

/// Display rotation in degrees (0/90/180/270, clockwise to
/// apply) from the first video track's `tkhd` matrix in an
/// MP4/MOV container. `None` when absent/unparseable.
#[must_use]
pub fn mp4_rotation_degrees(bytes: &[u8]) -> Option<i32> {
    // Scan every trak; the video track carries the rotation
    // (audio tkhd matrices are identity, so a non-zero wins,
    // otherwise the first tkhd decides).
    let moov = find_box(bytes, *b"moov")?;
    let mut first = None;
    let mut at = 0usize;
    while at + 8 <= moov.len() {
        let size = u32::from_be_bytes(moov[at..at + 4].try_into().ok()?) as usize;
        if size < 8 || at + size > moov.len() {
            break;
        }
        if &moov[at + 4..at + 8] == b"trak"
            && let Some(degrees) =
                find_box(&moov[at + 8..at + size], *b"tkhd").and_then(tkhd_rotation)
        {
            if degrees != 0 {
                return Some(degrees);
            }
            first = first.or(Some(degrees));
        }
        at += size;
    }
    first
}

/// Payload of the first top-level box of `kind` in `bytes`.
fn find_box(bytes: &[u8], kind: [u8; 4]) -> Option<&[u8]> {
    let mut at = 0usize;
    while at + 8 <= bytes.len() {
        let size32 = u32::from_be_bytes(bytes[at..at + 4].try_into().ok()?);
        let (header, size) = if size32 == 1 {
            let large = u64::from_be_bytes(bytes.get(at + 8..at + 16)?.try_into().ok()?);
            (16usize, usize::try_from(large).ok()?)
        } else if size32 == 0 {
            (8usize, bytes.len() - at)
        } else {
            (8usize, size32 as usize)
        };
        if size < header || at + size > bytes.len() {
            return None;
        }
        if bytes[at + 4..at + 8] == kind {
            return Some(&bytes[at + header..at + size]);
        }
        at += size;
    }
    None
}

fn tkhd_rotation(tkhd: &[u8]) -> Option<i32> {
    let version = *tkhd.first()?;
    // Matrix offset: version/flags + times/ids/duration +
    // reserved/layer/alternate-group/volume/reserved.
    let matrix_at = if version == 1 { 52 } else { 40 };
    let fixed = |index: usize| -> Option<f64> {
        let at = matrix_at + index * 4;
        let raw = i32::from_be_bytes(tkhd.get(at..at + 4)?.try_into().ok()?);
        Some(f64::from(raw) / 65536.0)
    };
    let (a, b) = (fixed(0)?, fixed(1)?);
    if a == 0.0 && b == 0.0 {
        return None;
    }
    // The matrix maps stored pixels to display; the rotation
    // to apply clockwise is atan2(b, a) in display coords
    // (y down), snapped to a right angle.
    let degrees = b.atan2(a).to_degrees();
    let snapped = (degrees / 90.0).round() * 90.0;
    if (degrees - snapped).abs() > 1.0 {
        return None; // not a right-angle rotation; don't guess
    }
    // Snapped to a right angle above: within -180..=180.
    #[expect(clippy::cast_possible_truncation)]
    let snapped_degrees = snapped as i32;
    Some(snapped_degrees.rem_euclid(360))
}

/// Apply an EXIF orientation (1..=8) to an RGBA frame.
/// Returns `(pixels, width, height)`; identity orientations
/// and malformed buffers pass through unchanged.
#[must_use]
pub fn apply_orientation_rgba(
    rgba: &[u8],
    width: u32,
    height: u32,
    orientation: u8,
) -> (Vec<u8>, u32, u32) {
    let (w, h) = (width as usize, height as usize);
    if !(2..=8).contains(&orientation) || w == 0 || h == 0 || rgba.len() < w * h * 4 {
        return (rgba.to_vec(), width, height);
    }
    let swap = orientation >= 5;
    let (out_w, out_h) = if swap { (h, w) } else { (w, h) };
    let mut out = vec![0u8; out_w * out_h * 4];
    for y in 0..h {
        for x in 0..w {
            // Destination of source pixel (x, y) per EXIF spec.
            let (dx, dy) = match orientation {
                2 => (w - 1 - x, y),         // mirror horizontal
                3 => (w - 1 - x, h - 1 - y), // rotate 180
                4 => (x, h - 1 - y),         // mirror vertical
                5 => (y, x),                 // transpose
                6 => (h - 1 - y, x),         // rotate 90 CW
                7 => (h - 1 - y, w - 1 - x), // transverse
                _ => (y, w - 1 - x),         // 8: rotate 270 CW
            };
            let src = (y * w + x) * 4;
            let dst = (dy * out_w + dx) * 4;
            out[dst..dst + 4].copy_from_slice(&rgba[src..src + 4]);
        }
    }
    (
        out,
        u32::try_from(out_w).unwrap_or(width),
        u32::try_from(out_h).unwrap_or(height),
    )
}

/// Owned-buffer variant of [`apply_orientation_rgba`]:
/// identity/malformed input returns the same allocation
/// (no copy — the common upright-photo path), same-size
/// orientations (2/3/4: mirrors, 180) transform in place,
/// and only the dimension-swapping orientations (5..=8)
/// allocate the transposed output. Callers that already
/// own the decoded pixels (thumbnail/viewer/gallery/
/// export) use this instead of copying the frame just to
/// discover it was upright.
#[must_use]
pub fn apply_orientation_rgba_owned(
    mut rgba: Vec<u8>,
    width: u32,
    height: u32,
    orientation: u8,
) -> (Vec<u8>, u32, u32) {
    let (w, h) = (width as usize, height as usize);
    if !(2..=8).contains(&orientation) || w == 0 || h == 0 || rgba.len() < w * h * 4 {
        return (rgba, width, height);
    }
    // Match the borrowed variant: trailing bytes beyond
    // the frame are dropped by a real transform.
    rgba.truncate(w * h * 4);
    match orientation {
        2 => {
            // Mirror horizontal: swap pixels across the
            // vertical axis, row by row.
            for y in 0..h {
                let row = y * w * 4;
                for x in 0..w / 2 {
                    let (a, b) = (row + x * 4, row + (w - 1 - x) * 4);
                    for i in 0..4 {
                        rgba.swap(a + i, b + i);
                    }
                }
            }
            (rgba, width, height)
        }
        3 => {
            // Rotate 180: reverse pixel order in place.
            let pixels = w * h;
            for i in 0..pixels / 2 {
                let (a, b) = (i * 4, (pixels - 1 - i) * 4);
                for j in 0..4 {
                    rgba.swap(a + j, b + j);
                }
            }
            (rgba, width, height)
        }
        4 => {
            // Mirror vertical: swap whole rows.
            let row_len = w * 4;
            for y in 0..h / 2 {
                let (a, b) = (y * row_len, (h - 1 - y) * row_len);
                for i in 0..row_len {
                    rgba.swap(a + i, b + i);
                }
            }
            (rgba, width, height)
        }
        // 5..=8 swap width/height: one transposed output
        // allocation, exactly like the borrowed variant.
        _ => apply_orientation_rgba(&rgba, width, height, orientation),
    }
}

/// Rotate an RGBA frame clockwise by 0/90/180/270 degrees
/// (video `tkhd` / extractor rotation). Other values and
/// malformed buffers pass through unchanged.
#[must_use]
pub fn rotate_rgba_degrees(
    rgba: &[u8],
    width: u32,
    height: u32,
    degrees: i32,
) -> (Vec<u8>, u32, u32) {
    let orientation = match degrees.rem_euclid(360) {
        0 => 1,
        90 => 6,
        180 => 3,
        270 => 8,
        _ => return (rgba.to_vec(), width, height),
    };
    apply_orientation_rgba(rgba, width, height, orientation)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jpeg_with_orientation(orientation: u16, little: bool) -> Vec<u8> {
        // Minimal JPEG: SOI, APP1 Exif with one IFD0 entry.
        let mut tiff = Vec::new();
        if little {
            tiff.extend_from_slice(b"II");
            tiff.extend_from_slice(&42u16.to_le_bytes());
            tiff.extend_from_slice(&8u32.to_le_bytes());
            tiff.extend_from_slice(&1u16.to_le_bytes());
            tiff.extend_from_slice(&0x0112u16.to_le_bytes());
            tiff.extend_from_slice(&3u16.to_le_bytes());
            tiff.extend_from_slice(&1u32.to_le_bytes());
            tiff.extend_from_slice(&orientation.to_le_bytes());
            tiff.extend_from_slice(&[0, 0]);
            tiff.extend_from_slice(&0u32.to_le_bytes());
        } else {
            tiff.extend_from_slice(b"MM");
            tiff.extend_from_slice(&42u16.to_be_bytes());
            tiff.extend_from_slice(&8u32.to_be_bytes());
            tiff.extend_from_slice(&1u16.to_be_bytes());
            tiff.extend_from_slice(&0x0112u16.to_be_bytes());
            tiff.extend_from_slice(&3u16.to_be_bytes());
            tiff.extend_from_slice(&1u32.to_be_bytes());
            tiff.extend_from_slice(&orientation.to_be_bytes());
            tiff.extend_from_slice(&[0, 0]);
            tiff.extend_from_slice(&0u32.to_be_bytes());
        }
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        let segment_len = u16::try_from(tiff.len() + 8).unwrap();
        jpeg.extend_from_slice(&segment_len.to_be_bytes());
        jpeg.extend_from_slice(b"Exif\0\0");
        jpeg.extend_from_slice(&tiff);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        jpeg
    }

    #[test]
    fn exif_orientation_both_endians() {
        for orientation in 1..=8u16 {
            assert_eq!(
                exif_orientation(&jpeg_with_orientation(orientation, true)),
                Some(u8::try_from(orientation).unwrap())
            );
            assert_eq!(
                exif_orientation(&jpeg_with_orientation(orientation, false)),
                Some(u8::try_from(orientation).unwrap())
            );
        }
        assert_eq!(exif_orientation(b"not an image"), None);
        assert_eq!(exif_orientation(&[0xFF, 0xD8, 0xFF, 0xD9]), None);
    }

    fn mp4_with_matrix(a: i32, b: i32, c: i32, d: i32) -> Vec<u8> {
        let fixed = |v: i32| (v << 16).to_be_bytes();
        let mut tkhd = vec![0u8; 40]; // version 0 header fields
        for value in [a, b, 0, c, d, 0, 0, 0, 1] {
            tkhd.extend_from_slice(&fixed(value));
        }
        tkhd.extend_from_slice(&[0; 8]); // width/height
        let wrap = |kind: &[u8; 4], payload: &[u8]| {
            let mut out = u32::try_from(payload.len() + 8)
                .unwrap()
                .to_be_bytes()
                .to_vec();
            out.extend_from_slice(kind);
            out.extend_from_slice(payload);
            out
        };
        wrap(b"moov", &wrap(b"trak", &wrap(b"tkhd", &tkhd)))
    }

    #[test]
    fn mp4_tkhd_rotation_right_angles() {
        // Identity, 90 CW (portrait phone video), 180, 270 CW.
        assert_eq!(mp4_rotation_degrees(&mp4_with_matrix(1, 0, 0, 1)), Some(0));
        assert_eq!(
            mp4_rotation_degrees(&mp4_with_matrix(0, 1, -1, 0)),
            Some(90)
        );
        assert_eq!(
            mp4_rotation_degrees(&mp4_with_matrix(-1, 0, 0, -1)),
            Some(180)
        );
        assert_eq!(
            mp4_rotation_degrees(&mp4_with_matrix(0, -1, 1, 0)),
            Some(270)
        );
        assert_eq!(mp4_rotation_degrees(b"junk"), None);
    }

    #[test]
    fn orientation_transforms_pixels() {
        // 2x1: red, green.
        let rgba = [255, 0, 0, 255, 0, 255, 0, 255];
        let (out, w, h) = apply_orientation_rgba(&rgba, 2, 1, 6);
        assert_eq!((w, h), (1, 2));
        assert_eq!(out, rgba); // red on top after 90 CW
        let (out, w, h) = apply_orientation_rgba(&rgba, 2, 1, 3);
        assert_eq!((w, h), (2, 1));
        assert_eq!(&out[..4], &[0, 255, 0, 255]);
        let (out, w, h) = rotate_rgba_degrees(&rgba, 2, 1, 270);
        assert_eq!((w, h), (1, 2));
        assert_eq!(&out[..4], &[0, 255, 0, 255]);
        // Identity / malformed pass through.
        assert_eq!(apply_orientation_rgba(&rgba, 2, 1, 1).0, rgba);
        assert_eq!(rotate_rgba_degrees(&rgba, 2, 1, 45).0, rgba);
    }

    #[test]
    fn owned_orientation_matches_borrowed_without_identity_copy() {
        // 3x2 frame, distinct pixels (odd width exercises
        // the centre column/row of the in-place flips).
        let rgba: Vec<u8> = (0..24).collect();
        for orientation in 1..=8u8 {
            let expected = apply_orientation_rgba(&rgba, 3, 2, orientation);
            let owned = apply_orientation_rgba_owned(rgba.clone(), 3, 2, orientation);
            assert_eq!(owned, expected, "orientation {orientation}");
        }
        // Identity and malformed input keep the allocation.
        let buffer = rgba.clone();
        let ptr = buffer.as_ptr();
        let (out, w, h) = apply_orientation_rgba_owned(buffer, 3, 2, 1);
        assert_eq!((w, h), (3, 2));
        assert_eq!(out.as_ptr(), ptr);
        let short = vec![1u8, 2, 3];
        let ptr = short.as_ptr();
        let (out, _, _) = apply_orientation_rgba_owned(short, 3, 2, 6);
        assert_eq!(out.as_ptr(), ptr);
        // Same-size transforms also stay in the allocation.
        for orientation in [2u8, 3, 4] {
            let buffer = rgba.clone();
            let ptr = buffer.as_ptr();
            let (out, _, _) = apply_orientation_rgba_owned(buffer, 3, 2, orientation);
            assert_eq!(out.as_ptr(), ptr, "orientation {orientation}");
        }
    }
}
