//! Camera QR scanner: decode a QR code from a camera frame.
//!
//! The decoder is `rqrr` 0.10 (pure Rust, default features off —
//! see the dependency note in `crates/aether-app/Cargo.toml`):
//! it takes a grayscale buffer, finds the QR finder patterns and
//! decodes the payload, with no native library and nothing that
//! can break the Android build. The frame path is:
//!
//! ```text
//! camera frame (RGBA, from Android Camera2 or desktop nokhwa)
//!   -> rgba_to_grayscale (BT.601 luma)
//!   -> decode_grayscale (rqrr: full size, then half scale, then inverted)
//!   -> invite text, validated by the caller with
//!      `KnownPeerCache::parse_invite_full` before it is used
//! ```
//!
//! Nothing here opens a camera, asks for a permission, or touches
//! the UI: the scan loop that owns the camera lives in `lib.rs`
//! (`wire_qr_scan`), and this module is only the pure
//! frame-to-text step, so it is unit-testable on host — including
//! the round trip "generated invite QR decodes back to the same
//! invite" (see the tests, which build a real v2 invite, render
//! it with `invite_qr`, and decode it again here).
//!
//! Decode limits, stated honestly: `rqrr` needs the whole code in
//! frame with its three finder patterns visible, roughly square-on
//! (it tolerates perspective, not a code folded around a corner),
//! and enough contrast and light that the adaptive threshold can
//! separate black modules from white. A code smaller than ~21
//! modules across in the (possibly half-scaled) image, a code cut
//! off by the frame edge, or a badly blurred / glaring frame does
//! not decode, and this module reports that as `None` — never a
//! guessed invite.

use aether_media::VideoFrame;

/// Capture size the scan loop requests from the camera: large
/// enough for a phone-screen QR code to be readable at arm's
/// length, small enough that `rqrr` decodes a frame in a few
/// milliseconds on a phone.
pub const SCAN_CAPTURE_WIDTH: u32 = 640;
/// Capture height for the scan loop (see [`SCAN_CAPTURE_WIDTH`]).
pub const SCAN_CAPTURE_HEIGHT: u32 = 480;
/// How long the scan loop runs before it stops itself with a
/// "no QR code found" message (see `lib.rs`).
pub const SCAN_TIMEOUT_SECS: u64 = 60;
/// How often the scan loop repaints the camera preview in the UI.
pub const SCAN_PREVIEW_INTERVAL_MILLIS: u64 = 250;
/// How long the scan loop sleeps when the camera has no new frame.
pub const SCAN_POLL_INTERVAL_MILLIS: u64 = 100;

/// BT.601 luma weights, as integer thousandths (the same formula
/// `yuv420_to_rgba` inverts in `aether-media`).
const LUMA_R: u32 = 299;
/// BT.601 green weight (see [`LUMA_R`]).
const LUMA_G: u32 = 587;
/// BT.601 blue weight (see [`LUMA_R`]).
const LUMA_B: u32 = 114;

/// Luma of one RGB pixel (BT.601, integer math).
#[must_use]
pub fn luma(r: u8, g: u8, b: u8) -> u8 {
    let value = (u32::from(r) * LUMA_R + u32::from(g) * LUMA_G + u32::from(b) * LUMA_B) / 1000;
    u8::try_from(value).unwrap_or(255)
}

/// Convert an RGBA frame buffer to a grayscale (luma) buffer, one
/// byte per pixel, row-major. Returns `None` when the dimensions
/// are zero or the buffer is not exactly `width * height * 4`
/// bytes — a short or over-long buffer is a corrupt frame, not a
/// frame to decode with a guessed stride.
#[must_use]
pub fn rgba_to_grayscale(rgba: &[u8], width: u32, height: u32) -> Option<Vec<u8>> {
    let width = usize::try_from(width).ok()?;
    let height = usize::try_from(height).ok()?;
    let pixels = width.checked_mul(height)?;
    if rgba.len() != pixels.checked_mul(4)? {
        return None;
    }
    let mut gray = Vec::with_capacity(pixels);
    for pixel in rgba.as_chunks::<4>().0 {
        gray.push(luma(pixel[0], pixel[1], pixel[2]));
    }
    Some(gray)
}

/// Decode the first QR code found in a grayscale image
/// (`width * height` bytes, row-major, 0 = black, 255 = white).
/// Returns the decoded text, or `None` when no QR code is in the
/// image or none of the grids found decodes.
///
/// Three attempts, cheapest first: the image as given; a
/// half-scale copy (a code that is small in a large frame decodes
/// more reliably downscaled, and it is also faster); and the
/// inverted image (a white-on-black code, as shown by some
/// dark-mode screens — not a standard QR code, but cheap to try).
/// An empty decode is treated as no code, never returned.
#[must_use]
pub fn decode_grayscale(gray: &[u8], width: u32, height: u32) -> Option<String> {
    let width_usize = usize::try_from(width).ok()?;
    let height_usize = usize::try_from(height).ok()?;
    if width_usize == 0
        || height_usize == 0
        || gray.len() != width_usize.checked_mul(height_usize)?
    {
        return None;
    }
    if let Some(text) = decode_prepared(gray, width_usize, height_usize) {
        return Some(text);
    }
    // Half scale, only when the result is still big enough to
    // hold a QR code (the smallest version-1 code is 21 modules).
    let (small, small_width, small_height) = downscale_half(gray, width_usize, height_usize);
    if small_width >= 21
        && small_height >= 21
        && let Some(text) = decode_prepared(&small, small_width, small_height)
    {
        return Some(text);
    }
    let inverted: Vec<u8> = gray.iter().map(|byte| 255 - byte).collect();
    decode_prepared(&inverted, width_usize, height_usize)
}

/// Decode the first QR code in one RGBA camera frame. The frame
/// must be `format == "RGBA"` with `width * height * 4` bytes —
/// that is what both camera backends produce (Android Camera2
/// converts `YUV_420_888` to RGBA, desktop nokhwa decodes to
/// RGBA). Any other format returns `None`: an I420 frame must be
/// converted with `aether_media::yuv420_to_rgba` first, not
/// decoded as if it were RGBA.
#[must_use]
pub fn decode_rgba_frame(frame: &VideoFrame) -> Option<String> {
    if frame.format != "RGBA" {
        return None;
    }
    let gray = rgba_to_grayscale(&frame.data, frame.width, frame.height)?;
    decode_grayscale(&gray, frame.width, frame.height)
}

/// Rotate one camera frame upright for the scanner preview.
/// Android image-reader frames arrive in sensor orientation
/// (back sensor typically 90°), so the raw frame is sideways
/// in the portrait preview; `rotation_degrees` is the camera's
/// `upright_rotation_degrees`. Decoding does not need this
/// (`rqrr` is rotation-invariant) — only the preview the user
/// aims with does. A 0 rotation or a non-RGBA / malformed frame
/// is returned unchanged.
#[must_use]
pub fn upright_preview_frame(frame: &VideoFrame, rotation_degrees: i32) -> VideoFrame {
    if rotation_degrees.rem_euclid(360) == 0 || frame.format != "RGBA" {
        return frame.clone();
    }
    let (data, width, height) =
        aether_media::rotate_rgba_degrees(&frame.data, frame.width, frame.height, rotation_degrees);
    VideoFrame {
        width,
        height,
        format: frame.format.clone(),
        data,
    }
}

/// Decode the first QR code in a PNG image (for example an invite
/// QR PNG produced by [`crate::invite_qr::invite_qr_png`]).
/// Accepts 8-bit grayscale, RGB and RGBA PNGs; anything else
/// (16-bit, palette, interlaced data the decoder cannot serve as
/// plain rows) returns `None`.
#[must_use]
pub fn decode_qr_png(png_bytes: &[u8]) -> Option<String> {
    let decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
    let mut reader = decoder.read_info().ok()?;
    let mut buffer = vec![0u8; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buffer).ok()?;
    if info.bit_depth != png::BitDepth::Eight {
        return None;
    }
    let bytes = &buffer[..info.buffer_size()];
    let width = info.width;
    let height = info.height;
    let gray = match info.color_type {
        png::ColorType::Grayscale => bytes.to_vec(),
        png::ColorType::Rgb => bytes
            .as_chunks::<3>()
            .0
            .iter()
            .map(|pixel| luma(pixel[0], pixel[1], pixel[2]))
            .collect(),
        png::ColorType::Rgba => bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|pixel| luma(pixel[0], pixel[1], pixel[2]))
            .collect(),
        _ => return None,
    };
    decode_grayscale(&gray, width, height)
}

/// Run `rqrr` detection + decode on one grayscale buffer.
/// Returns the first grid that decodes to non-empty text.
fn decode_prepared(gray: &[u8], width: usize, height: usize) -> Option<String> {
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| gray[y * width + x]);
    let grids = prepared.detect_grids();
    for grid in &grids {
        if let Ok((_meta, text)) = grid.decode()
            && !text.is_empty()
        {
            return Some(text);
        }
    }
    None
}

/// Half-scale a grayscale image by 2x2 box averaging. Odd edge
/// rows / columns are dropped. Returns the pixels and the new
/// dimensions; an image smaller than 2x2 scales to empty.
fn downscale_half(gray: &[u8], width: usize, height: usize) -> (Vec<u8>, usize, usize) {
    let small_width = width / 2;
    let small_height = height / 2;
    if small_width == 0 || small_height == 0 {
        return (Vec::new(), 0, 0);
    }
    let mut small = Vec::with_capacity(small_width * small_height);
    for y in 0..small_height {
        for x in 0..small_width {
            let top = (2 * y) * width + 2 * x;
            let sum = u32::from(gray[top])
                + u32::from(gray[top + 1])
                + u32::from(gray[top + width])
                + u32::from(gray[top + width + 1]);
            small.push(u8::try_from(sum / 4).unwrap_or(255));
        }
    }
    (small, small_width, small_height)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::invite_qr::invite_qr_png;
    use aether_p2p::KnownPeerCache;

    /// A real v2 invite (endpoint id + 64-hex fingerprint), the
    /// same shape `format_invite` produces for the user's own node.
    /// The endpoint id is a real ed25519 public key (from a fixed
    /// test seed — `parse_invite_full` rejects arbitrary hex that
    /// is not a valid curve point), and the fingerprint is 64 hex
    /// chars, as `parse_invite_full` requires.
    fn sample_v2_invite() -> String {
        use ed25519_dalek::SigningKey;
        let verifying = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        let id_hex = crate::hex_encode(verifying.as_bytes());
        format!("aether2:{id_hex}@192.168.1.2:12345#{}", "cd".repeat(32))
    }

    /// The sample invite really is a v2 invite with the fingerprint
    /// intact — the round-trip tests below would be meaningless if
    /// the fixture itself did not parse.
    #[test]
    fn sample_v2_invite_parses_with_fingerprint() {
        let parsed = KnownPeerCache::parse_invite_full(&sample_v2_invite()).unwrap();
        assert_eq!(
            parsed.identity_fingerprint.as_deref(),
            Some("cd".repeat(32).as_str())
        );
    }

    #[test]
    fn generated_invite_qr_decodes_back_to_same_invite() {
        let invite = sample_v2_invite();
        let png_bytes = invite_qr_png(&invite).unwrap();
        let decoded = decode_qr_png(&png_bytes).expect("generated invite QR must decode");
        assert_eq!(decoded, invite);
        // And the decoded text is still a valid v2 invite with
        // the fingerprint — the QR did not lose or corrupt it.
        let parsed = KnownPeerCache::parse_invite_full(&decoded).unwrap();
        assert_eq!(
            parsed.identity_fingerprint.as_deref(),
            Some("cd".repeat(32).as_str())
        );
    }

    #[test]
    fn rgba_frame_from_generated_qr_decodes_back() {
        // The exact frame -> grayscale -> decode path the scan
        // loop uses, fed with a synthetic RGBA frame built from
        // the generated invite QR PNG (no camera needed).
        let invite = sample_v2_invite();
        let png_bytes = invite_qr_png(&invite).unwrap();
        let png_decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
        let mut reader = png_decoder.read_info().unwrap();
        let mut buffer = vec![0u8; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut buffer).unwrap();
        let (width, height) = (info.width, info.height);
        let gray = &buffer[..info.buffer_size()];
        let mut rgba = Vec::with_capacity(gray.len() * 4);
        for byte in gray {
            rgba.extend_from_slice(&[*byte, *byte, *byte, 255]);
        }
        let frame = VideoFrame {
            width,
            height,
            format: "RGBA".to_string(),
            data: rgba,
        };
        let decoded = decode_rgba_frame(&frame).expect("RGBA frame of the invite QR must decode");
        assert_eq!(decoded, invite);
    }

    #[test]
    fn inverted_qr_still_decodes() {
        // A white-on-black rendering of the same code (dark-mode
        // screens): the inverted fallback in `decode_grayscale`.
        let invite = sample_v2_invite();
        let png_bytes = invite_qr_png(&invite).unwrap();
        let png_decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
        let mut reader = png_decoder.read_info().unwrap();
        let mut buffer = vec![0u8; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut buffer).unwrap();
        let gray: Vec<u8> = buffer[..info.buffer_size()]
            .iter()
            .map(|byte| 255 - byte)
            .collect();
        let decoded = decode_grayscale(&gray, info.width, info.height)
            .expect("inverted invite QR must decode");
        assert_eq!(decoded, invite);
    }

    #[test]
    fn decode_rejects_blank_tiny_and_malformed_frames() {
        // All-white frame: no finder patterns, no code.
        assert_eq!(decode_grayscale(&vec![255u8; 640 * 480], 640, 480), None);
        // All-black frame: also no code.
        assert_eq!(decode_grayscale(&vec![0u8; 320 * 240], 320, 240), None);
        // Wrong buffer length for the claimed size.
        assert_eq!(decode_grayscale(&[255u8; 100], 640, 480), None);
        // Zero size.
        assert_eq!(decode_grayscale(&[], 0, 0), None);
        // A QR code far too small to hold even a version-1 code.
        assert_eq!(decode_grayscale(&[255u8; 10 * 10], 10, 10), None);
        // RGBA conversion rejects a short buffer; decode rejects
        // a non-RGBA frame instead of misreading it.
        assert_eq!(rgba_to_grayscale(&[0u8; 12], 2, 2), None);
        let i420 = VideoFrame {
            width: 2,
            height: 2,
            format: "I420".to_string(),
            data: vec![0u8; 6],
        };
        assert_eq!(decode_rgba_frame(&i420), None);
        // Not a PNG at all.
        assert_eq!(decode_qr_png(b"this is not a png"), None);
        assert_eq!(decode_qr_png(&[]), None);
    }

    #[test]
    fn decoded_non_invite_text_is_not_an_invite() {
        // The decoder returns text; the caller must validate it
        // before prefilling the invite field. A QR code holding
        // anything else (here: a URL) must fail invite parsing.
        let png_bytes = invite_qr_png("https://example.com/not-an-invite").unwrap();
        let decoded = decode_qr_png(&png_bytes).unwrap();
        assert_eq!(decoded, "https://example.com/not-an-invite");
        assert!(KnownPeerCache::parse_invite_full(&decoded).is_err());
    }

    #[test]
    fn upright_preview_rotates_sensor_frame_to_portrait() {
        // 2x1 landscape sensor frame (red, green) rotated 90 CW
        // for a portrait preview: 1x2, red on top. 0 and
        // non-RGBA frames pass through unchanged.
        let frame = VideoFrame {
            width: 2,
            height: 1,
            format: "RGBA".to_string(),
            data: vec![255, 0, 0, 255, 0, 255, 0, 255],
        };
        let upright = upright_preview_frame(&frame, 90);
        assert_eq!((upright.width, upright.height), (1, 2));
        assert_eq!(upright.data, frame.data);
        let upright = upright_preview_frame(&frame, 270);
        assert_eq!((upright.width, upright.height), (1, 2));
        assert_eq!(&upright.data[..4], &[0, 255, 0, 255]);
        assert_eq!(upright_preview_frame(&frame, 0).width, 2);
        let i420 = VideoFrame {
            format: "I420".to_string(),
            ..frame
        };
        assert_eq!(upright_preview_frame(&i420, 90).width, 2);
    }

    #[test]
    fn grayscale_conversion_is_bt601_luma() {
        assert_eq!(luma(255, 255, 255), 255);
        assert_eq!(luma(0, 0, 0), 0);
        assert_eq!(luma(255, 0, 0), 76);
        assert_eq!(luma(0, 255, 0), 149);
        assert_eq!(luma(0, 0, 255), 29);
        let rgba = vec![255, 0, 0, 255, 0, 255, 0, 255];
        assert_eq!(rgba_to_grayscale(&rgba, 2, 1), Some(vec![76, 149]));
    }

    #[test]
    fn downscale_half_averages_2x2_blocks() {
        let gray = vec![
            0, 100, 200, 255, //
            40, 60, 80, 90, //
            10, 20, 30, 40, //
            50, 60, 70, 80,
        ];
        let (small, width, height) = downscale_half(&gray, 4, 4);
        assert_eq!((width, height), (2, 2));
        // 2x2 box averages of the fixture above: (0+100+40+60)/4,
        // (200+255+80+90)/4, (10+20+50+60)/4, (30+40+70+80)/4.
        assert_eq!(small, vec![50, 156, 35, 55]);
        assert_eq!(downscale_half(&gray, 1, 1).1, 0);
    }
}
