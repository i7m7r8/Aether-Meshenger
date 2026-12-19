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
//!   viewBox), strokes and text labels, for lossless
//!   scaling / editing elsewhere.
//!
//! Honest limit: the PNG rasteriser has no font engine
//! (no bundled font in the APK), so text labels appear in
//! the SVG export and on the board, but not in the PNG.
//! The audit doc states this; nothing is silently faked.
//!
//! Privacy: the file name carries only a timestamp — no
//! conversation id, no member names, no peer ids — and the
//! PNG encoder writes no text/metadata chunks. Exporting is
//! always an explicit user tap (Save / Share in the board
//! overlay); strokes themselves never leave the encrypted
//! ratchet path on their own.

use std::fmt::Write as _;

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
    let max = CANVAS_COORD_MAX;
    let _ = writeln!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {max} {max}\" \
         width=\"{max}\" height=\"{max}\">"
    );
    let _ = writeln!(
        out,
        "<rect width=\"{max}\" height=\"{max}\" fill=\"#ffffff\"/>"
    );
    for stroke in board.ordered_strokes() {
        let commands = stroke.path_commands();
        if commands.is_empty() {
            continue;
        }
        let _ = writeln!(
            out,
            "<path d=\"{commands}\" fill=\"none\" stroke=\"#{:06x}\" \
             stroke-width=\"{}\" stroke-linecap=\"round\" \
             stroke-linejoin=\"round\"/>",
            stroke.color & 0xFF_FFFF,
            stroke.width
        );
    }
    for shape in board.ordered_shapes() {
        let commands = shape.path_commands();
        if commands.is_empty() {
            continue;
        }
        let fill = if shape.filled && shape.kind.is_closed() {
            format!("#{:06x}", shape.color & 0xFF_FFFF)
        } else {
            "none".to_string()
        };
        let _ = writeln!(
            out,
            "<path d=\"{commands}\" fill=\"{fill}\" stroke=\"#{:06x}\" \
             stroke-width=\"{}\" stroke-linecap=\"round\" \
             stroke-linejoin=\"round\"/>",
            shape.color & 0xFF_FFFF,
            shape.width
        );
    }
    for text in board.ordered_texts() {
        let content = text.text();
        if content.trim().is_empty() {
            continue;
        }
        // Multi-line labels: one tspan per line, baseline
        // offset by the font size so the top-left matches
        // the on-screen label position.
        let _ = write!(
            out,
            "<text x=\"{}\" y=\"{}\" font-size=\"{}\" fill=\"#{:06x}\">",
            text.position[0],
            text.position[1].saturating_add(i32::try_from(text.size).unwrap_or(0)),
            text.size,
            text.color & 0xFF_FFFF
        );
        for (index, line) in content.lines().enumerate() {
            if index == 0 {
                let _ = write!(out, "{}", escape_xml(line));
            } else {
                let _ = write!(
                    out,
                    "<tspan x=\"{}\" dy=\"{}\">{}</tspan>",
                    text.position[0],
                    text.size,
                    escape_xml(line)
                );
            }
        }
        out.push_str("</text>\n");
    }
    out.push_str("</svg>\n");
    out
}

/// Escape text for XML content (labels are user input —
/// never let one break out of its `<text>` element).
fn escape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Render the board as PNG bytes (`dimension`², RGB).
/// Returns `None` for an out-of-range size or an encoder
/// failure — never a partial/corrupt image.
///
/// Rasterisation stamps anti-aliased discs along each
/// segment (step ≤ radius/2, so no gaps at any width) and
/// alpha-blends them in render order, matching the round
/// caps/joins of the on-screen `Path`. Work is proportional
/// to ink area, not board area × strokes.
#[must_use]
pub fn render_png(board: &CanvasBoard, dimension: u32) -> Option<Vec<u8>> {
    if !(PNG_SIZE_MIN..=PNG_SIZE_MAX).contains(&dimension) {
        return None;
    }
    let side = usize::try_from(dimension).ok()?;
    // Paper background is white in every channel.
    let mut rgb = vec![255u8; side.checked_mul(side)?.checked_mul(3)?];
    let scale = f64::from(dimension) / f64::from(CANVAS_COORD_MAX);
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
    for shape in board.ordered_shapes() {
        let color = [
            u8::try_from((shape.color >> 16) & 0xFF).unwrap_or(0),
            u8::try_from((shape.color >> 8) & 0xFF).unwrap_or(0),
            u8::try_from(shape.color & 0xFF).unwrap_or(0),
        ];
        let radius = (f64::from(shape.width) * scale / 2.0).max(0.5);
        for line in shape.outline_polylines() {
            if shape.filled && shape.kind.is_closed() {
                fill_polygon(&mut rgb, side, &line, scale, color);
            }
            for pair in line.windows(2) {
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
    }
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, dimension, dimension);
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

/// Scanline-fill one closed polygon (normalised points,
/// first repeated at the end) with a solid colour. The
/// outline stamps drawn after it soften the edge.
fn fill_polygon(rgb: &mut [u8], side: usize, points: &[[i32; 2]], scale: f64, color: [u8; 3]) {
    if points.len() < 3 {
        return;
    }
    let px: Vec<(f64, f64)> = points.iter().map(|point| to_px(*point, scale)).collect();
    let min_y = px.iter().map(|p| p.1).fold(f64::MAX, f64::min);
    let max_y = px.iter().map(|p| p.1).fold(f64::MIN, f64::max);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let y_start = (min_y.floor().max(0.0) as usize).min(side - 1);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let y_end = (max_y.ceil().max(0.0) as usize).min(side - 1);
    for y in y_start..=y_end {
        #[allow(clippy::cast_precision_loss)]
        let scan = y as f64 + 0.5;
        let mut crossings: Vec<f64> = Vec::new();
        for pair in px.windows(2) {
            let (x0, y0) = pair[0];
            let (x1, y1) = pair[1];
            if (y0 <= scan && scan < y1) || (y1 <= scan && scan < y0) {
                crossings.push(x0 + (scan - y0) * (x1 - x0) / (y1 - y0));
            }
        }
        crossings.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        for span in crossings.chunks_exact(2) {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let x_start = (span[0].ceil().max(0.0) as usize).min(side - 1);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let x_end = (span[1].floor().max(0.0) as usize).min(side - 1);
            for x in x_start..=x_end {
                let offset = (y * side + x) * 3;
                rgb[offset..offset + 3].copy_from_slice(&color);
            }
        }
    }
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
    fn svg_carries_text_labels_escaped() {
        let mut board = CanvasBoard::default();
        let ops = aether_messaging::whiteboard::text_ops(
            Uuid::nil(),
            Uuid::new_v4(),
            "alice",
            0,
            0xE5_39_35,
            420,
            [1000, 2000],
            "হ্যালো <script> & \"x\"\nদ্বিতীয় লাইন",
            5,
        );
        for op in &ops {
            board.apply("alice", op);
        }
        let svg = render_svg(&board);
        assert!(svg.contains("<text x=\"1000\" y=\"2420\" font-size=\"420\" fill=\"#e53935\">"));
        assert!(svg.contains("হ্যালো &lt;script&gt; &amp; &quot;x&quot;"));
        assert!(svg.contains("<tspan x=\"1000\" dy=\"420\">দ্বিতীয় লাইন</tspan>"));
        assert!(!svg.contains("<script>"));
        assert!(!svg.contains("alice"));
    }

    #[test]
    fn shapes_export_svg_fill_and_png_interior() {
        let mut board = CanvasBoard::default();
        let op = aether_messaging::whiteboard::shape_op(
            Uuid::nil(),
            Uuid::new_v4(),
            "alice",
            0,
            aether_messaging::whiteboard::CanvasShapeKind::Rectangle,
            0x00_D0_9C,
            60,
            true,
            [1000, 1000],
            [9000, 9000],
            5,
        );
        board.apply("alice", &op);
        let svg = render_svg(&board);
        assert!(svg.contains("fill=\"#00d09c\""));
        assert!(svg.contains("M 1000 1000 L 9000 1000 L 9000 9000 L 1000 9000 L 1000 1000 Z"));
        assert!(!svg.contains("alice"));
        let (_, _, rgb) = decode_rgb(&render_png(&board, 256).unwrap());
        let centre = &rgb[(128 * 256 + 128) * 3..(128 * 256 + 128) * 3 + 3];
        assert_eq!(centre, [0x00, 0xD0, 0x9C]);
        let corner = &rgb[0..3];
        assert_eq!(corner, [255, 255, 255]);
    }

    #[test]
    fn file_name_carries_no_identifiers() {
        assert_eq!(
            export_file_name(1_700_000_000_000, "png"),
            "aether-whiteboard-1700000000000.png"
        );
    }
}
