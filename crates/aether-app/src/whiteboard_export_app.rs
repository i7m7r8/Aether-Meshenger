//! Whiteboard image export: render the shared board to a
//! standalone image file the user can save or share outside
//! the chat.
//!
//! Two formats, both produced entirely on-device from the
//! local CRDT board (nothing is uploaded anywhere):
//! - PNG (default [`EXPORT_PNG_SIZE`]²): anti-aliased raster
//!   on a white "paper" background, so the near-black pen
//!   stays visible whatever theme the board was drawn in.
//! - SVG: exact vector copy (normalised coordinates are the
//!   viewBox), for lossless scaling / editing elsewhere.
//!
//! Privacy: the file name carries only a timestamp — no
//! conversation id, no member names, no peer ids — and the
//! PNG encoder writes no text/metadata chunks. Exporting is
//! always an explicit user tap (Save / Share in the board
//! overlay); strokes themselves never leave the encrypted
//! ratchet path on their own.

use aether_messaging::whiteboard::{CANVAS_COORD_MAX, CanvasBoard};

/// Side of the exported PNG, pixels. The board is square in
/// normalised coordinates (0..=10000 both axes), so the
/// export is square too — exactly what every member sees,
/// undistorted by any one window's aspect ratio.
pub const EXPORT_PNG_SIZE: u32 = 2048;
/// Smallest/largest PNG side the renderer accepts. A safety
/// bound on the allocation, not a feature cap: the UI asks
/// for [`EXPORT_PNG_SIZE`].
const PNG_SIZE_MIN: u32 = 64;
const PNG_SIZE_MAX: u32 = 8192;
/// Paper background (white), RGB.
const PAPER: [u8; 3] = [255, 255, 255];

/// File name for one export. Timestamp only — deliberately
/// no conversation/member identifier in a file that may be
/// shared outside the app.
#[must_use]
pub fn export_file_name(now_millis: u64, extension: &str) -> String {
    format!("aether-whiteboard-{now_millis}.{extension}")
}

/// Render the board as an SVG document: white paper rect +
/// one round-capped path per live stroke, in render order.
/// Coordinates/widths are the board's own normalised units.
#[must_use]
pub fn render_svg(board: &CanvasBoard) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {max} {max}\" \
         width=\"{max}\" height=\"{max}\">\n",
        max = CANVAS_COORD_MAX
    ));
    out.push_str(&format!(
        "<rect width=\"{max}\" height=\"{max}\" fill=\"#ffffff\"/>\n",
        max = CANVAS_COORD_MAX
    ));
    for stroke in board.ordered_strokes() {
        let commands = stroke.path_commands();
        if commands.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "<path d=\"{commands}\" fill=\"none\" stroke=\"#{:06x}\" \
             stroke-width=\"{}\" stroke-linecap=\"round\" \
             stroke-linejoin=\"round\"/>\n",
            stroke.color & 0xFF_FFFF,
            stroke.width
        ));
    }
    out.push_str("</svg>\n");
    out
}

/// Render the board as PNG bytes (`size`×`size`, RGB).
/// Returns `None` for an out-of-range size or an encoder
/// failure — never a partial/corrupt image.
///
/// Rasterisation stamps anti-aliased discs along each
/// segment (step ≤ radius/2, so no gaps at any width) and
/// alpha-blends them in render order, matching the round
/// caps/joins of the on-screen `Path`. Work is proportional
/// to ink area, not board area × strokes.
#[must_use]
pub fn render_png(board: &CanvasBoard, size: u32) -> Option<Vec<u8>> {
    if !(PNG_SIZE_MIN..=PNG_SIZE_MAX).contains(&size) {
        return None;
    }
    let side = usize::try_from(size).ok()?;
    let mut rgb = vec![0u8; side.checked_mul(side)?.checked_mul(3)?];
    for pixel in rgb.chunks_exact_mut(3) {
        pixel.copy_from_slice(&PAPER);
    }
    let scale = f64::from(size) / f64::from(CANVAS_COORD_MAX);
    for stroke in board.ordered_strokes() {
        let color = [
            u8::try_from((stroke.color >> 16) & 0xFF).unwrap_or(0),
            u8::try_from((stroke.color >> 8) & 0xFF).unwrap_or(0),
            u8::try_from(stroke.color & 0xFF).unwrap_or(0),
        ];
        // Width is normalised units; radius in export pixels,
        // never below half a pixel so hairlines still show.
        let radius = (f64::from(stroke.width) * scale / 2.0).max(0.5);
        let points = stroke.points();
        if points.len() == 1 {
            stamp(&mut rgb, side, to_px(points[0], scale), radius, color);
        }
        for pair in points.windows(2) {
            let from = to_px(pair[0], scale);
            let to = to_px(pair[1], scale);
            let length = (to.0 - from.0).hypot(to.1 - from.1);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let steps = ((length / (radius / 2.0).max(0.5)).ceil() as usize).max(1);
            for step in 0..=steps {
                #[allow(clippy::cast_precision_loss)]
                let t = step as f64 / steps as f64;
                let centre = (from.0 + (to.0 - from.0) * t, from.1 + (to.1 - from.1) * t);
                stamp(&mut rgb, side, centre, radius, color);
            }
        }
    }
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, size, size);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().ok()?;
    writer.write_image_data(&rgb).ok()?;
    writer.finish().ok()?;
    Some(out)
}

fn to_px(point: [i32; 2], scale: f64) -> (f64, f64) {
    (f64::from(point[0]) * scale, f64::from(point[1]) * scale)
}

/// Blend one anti-aliased disc of `color` centred at
/// `centre` (export pixels) into the RGB buffer.
fn stamp(rgb: &mut [u8], side: usize, centre: (f64, f64), radius: f64, color: [u8; 3]) {
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let min_x = ((centre.0 - radius - 1.0).floor().max(0.0) as usize).min(side - 1);
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let max_x = ((centre.0 + radius + 1.0).ceil().max(0.0) as usize).min(side - 1);
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let min_y = ((centre.1 - radius - 1.0).floor().max(0.0) as usize).min(side - 1);
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let max_y = ((centre.1 + radius + 1.0).ceil().max(0.0) as usize).min(side - 1);
    for y in min_y..=max_y {
        for x in min_x..=max_x {
            #[allow(clippy::cast_precision_loss)]
            let dx = x as f64 + 0.5 - centre.0;
            #[allow(clippy::cast_precision_loss)]
            let dy = y as f64 + 0.5 - centre.1;
            let distance = dx.hypot(dy);
            // Full coverage inside, one-pixel soft edge.
            let coverage = (radius + 0.5 - distance).clamp(0.0, 1.0);
            if coverage <= 0.0 {
                continue;
            }
            let offset = (y * side + x) * 3;
            for channel in 0..3 {
                let old = f64::from(rgb[offset + channel]);
                let new = f64::from(color[channel]);
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                {
                    rgb[offset + channel] =
                        (old + (new - old) * coverage).round().clamp(0.0, 255.0) as u8;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_messaging::whiteboard::{CanvasOp, CanvasPoint};
    use uuid::Uuid;

    fn board_with(strokes: &[(u32, u32, Vec<CanvasPoint>)]) -> CanvasBoard {
        let mut board = CanvasBoard::default();
        for (index, (color, width, points)) in strokes.iter().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let op = CanvasOp::Segment {
                conversation_id: Uuid::nil(),
                stroke_id: Uuid::new_v4(),
                author: "alice".to_string(),
                epoch: 0,
                color: *color,
                width: *width,
                segment: 0,
                points: points.clone(),
                started_millis: 1000 + index as u64,
            };
            board.apply("alice", &op);
        }
        board
    }

    fn decode_rgb(png_bytes: &[u8]) -> (u32, u32, Vec<u8>) {
        let decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
        let mut reader = decoder.read_info().unwrap();
        let mut buf = vec![0u8; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut buf).unwrap();
        (info.width, info.height, buf[..info.buffer_size()].to_vec())
    }

    #[test]
    fn png_is_valid_white_paper_with_ink_where_drawn() {
        // Horizontal cobalt line across the middle.
        let board = board_with(&[(0x2C_6BED, 130, vec![[1000, 5000], [9000, 5000]])]);
        let png_bytes = render_png(&board, 512).unwrap();
        assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");
        let (width, height, rgb) = decode_rgb(&png_bytes);
        assert_eq!((width, height), (512, 512));
        let pixel = |x: usize, y: usize| &rgb[(y * 512 + x) * 3..(y * 512 + x) * 3 + 3];
        // Corners stay paper-white; centre of the line is cobalt.
        assert_eq!(pixel(0, 0), [255, 255, 255]);
        assert_eq!(pixel(511, 511), [255, 255, 255]);
        assert_eq!(pixel(256, 256), [0x2C, 0x6B, 0xED]);
        // Above the line is still white (width honoured).
        assert_eq!(pixel(256, 100), [255, 255, 255]);
    }

    #[test]
    fn png_dot_and_empty_board_and_size_bounds() {
        let dot = board_with(&[(0xE5_39_35, 130, vec![[5000, 5000]])]);
        let (_, _, rgb) = decode_rgb(&render_png(&dot, 256).unwrap());
        let centre = &rgb[(128 * 256 + 128) * 3..(128 * 256 + 128) * 3 + 3];
        assert_eq!(centre, [0xE5, 0x39, 0x35]);
        // Empty board exports as blank paper, not an error.
        let (_, _, rgb) = decode_rgb(&render_png(&CanvasBoard::default(), 128).unwrap());
        assert!(rgb.iter().all(|byte| *byte == 255));
        assert!(render_png(&dot, 0).is_none());
        assert!(render_png(&dot, PNG_SIZE_MAX + 1).is_none());
    }

    #[test]
    fn svg_is_exact_vector_copy_without_identifiers() {
        let board = board_with(&[
            (0x11_1822, 60, vec![[0, 0], [5000, 5000]]),
            (0x00_D0_9C, 30, vec![[100, 9000]]),
        ]);
        let svg = render_svg(&board);
        assert!(svg.starts_with("<svg "));
        assert!(svg.contains("viewBox=\"0 0 10000 10000\""));
        assert!(svg.contains("stroke=\"#111822\""));
        assert!(svg.contains("stroke-width=\"60\""));
        assert!(svg.contains("d=\"M 0 0 L 5000 5000\""));
        assert!(svg.contains("stroke=\"#00d09c\""));
        // No author/peer/conversation identity in the file.
        assert!(!svg.contains("alice"));
        assert!(svg.ends_with("</svg>\n"));
        // Empty board: paper only, still a valid document.
        assert_eq!(
            render_svg(&CanvasBoard::default()).matches("<path").count(),
            0
        );
    }

    #[test]
    fn file_name_carries_no_identifiers() {
        assert_eq!(
            export_file_name(1_700_000_000_000, "png"),
            "aether-whiteboard-1700000000000.png"
        );
    }
}
