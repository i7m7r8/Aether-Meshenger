//! QR code for the invite link, as a grayscale PNG.
//!
//! The UI renders the PNG bytes as the `invite-qr-image` property
//! (see `lib.rs`); this module only produces the bytes.
//! Pure Rust: `qrcode` for the matrix (default features off, so
//! the `image` crate is not pulled in) + `png` for encoding.

use png::{BitDepth, ColorType, Encoder};
use qrcode::{Color, QrCode};

/// Modules of white quiet zone around the code, on each side.
const QUIET_ZONE_MODULES: usize = 4;
/// Pixels per module: the PNG is big enough to scan from a phone
/// screen at arm's length without being a large asset.
const MODULE_PIXELS: usize = 8;

/// Render `invite_text` as a QR code PNG (grayscale, black modules
/// on white). Returns `None` when the text is empty, the data does
/// not fit in a QR code, or PNG encoding fails.
#[must_use]
pub fn invite_qr_png(invite_text: &str) -> Option<Vec<u8>> {
    if invite_text.is_empty() {
        return None;
    }
    let code = QrCode::new(invite_text.as_bytes()).ok()?;
    let modules = code.width();
    let side_modules = modules + 2 * QUIET_ZONE_MODULES;
    let side_px = side_modules.checked_mul(MODULE_PIXELS)?;
    let mut gray = vec![255u8; side_px.checked_mul(side_px)?];
    for (index, color) in code.to_colors().iter().enumerate() {
        if *color != Color::Dark {
            continue;
        }
        let x = index % modules;
        let y = index / modules;
        for dy in 0..MODULE_PIXELS {
            for dx in 0..MODULE_PIXELS {
                let px = (x + QUIET_ZONE_MODULES) * MODULE_PIXELS + dx;
                let py = (y + QUIET_ZONE_MODULES) * MODULE_PIXELS + dy;
                gray[py * side_px + px] = 0;
            }
        }
    }
    let mut out = Vec::new();
    let mut encoder = Encoder::new(
        &mut out,
        u32::try_from(side_px).ok()?,
        u32::try_from(side_px).ok()?,
    );
    encoder.set_color(ColorType::Grayscale);
    encoder.set_depth(BitDepth::Eight);
    let mut writer = encoder.write_header().ok()?;
    writer.write_image_data(&gray).ok()?;
    writer.finish().ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_gray(png_bytes: &[u8]) -> (u32, u32, Vec<u8>) {
        let decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
        let mut reader = decoder.read_info().unwrap();
        let mut buf = vec![0u8; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut buf).unwrap();
        let (width, height) = (info.width, info.height);
        (width, height, buf[..info.buffer_size()].to_vec())
    }

    #[test]
    fn qr_png_is_a_valid_grayscale_png_with_quiet_zone() {
        let png_bytes = invite_qr_png("aether://invite/test").unwrap();
        // PNG signature + IHDR: bit depth 8, color type 0 (grayscale).
        assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(png_bytes[24], 8);
        assert_eq!(png_bytes[25], 0);
        let (width, height, gray) = decode_gray(&png_bytes);
        assert_eq!(width, height);
        assert!(width >= 100, "QR PNG must be big enough to scan: {width}px");
        // Quiet zone: the top-left corner is white.
        assert_eq!(gray[0], 255);
        // And the code itself contains black modules.
        assert!(gray.contains(&0));
        assert!(gray.contains(&255));
    }

    #[test]
    fn qr_png_rejects_empty_and_oversize_text() {
        assert!(invite_qr_png("").is_none());
        // Far more than a version-40 QR code can hold.
        assert!(invite_qr_png(&"x".repeat(5000)).is_none());
    }

    #[test]
    fn qr_png_is_deterministic() {
        assert_eq!(
            invite_qr_png("aether://invite/abc"),
            invite_qr_png("aether://invite/abc")
        );
        assert_ne!(
            invite_qr_png("aether://invite/abc"),
            invite_qr_png("aether://invite/def")
        );
    }
}
