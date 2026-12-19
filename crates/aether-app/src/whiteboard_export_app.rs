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
//! Both formats paint in the board's unified z-order
//! (back to front), exactly as on screen.
//!
//! Honest limit: the PNG rasteriser has no font engine
//! (no bundled font in the APK), so text labels appear in
//! the SVG export and on the board, but not in the PNG.
//! The audit doc states this; nothing is silently faked.
//! Inserted images paint at their z-order layer in both
//! formats (SVG embeds the verified bytes as a data URI,
//! PNG composites the decoded first frame); an image
//! whose pieces have not all arrived is omitted, and
//! embedded bytes are metadata-stripped again here,
//! fail-closed, so a peer-supplied image can never make
//! an export leak EXIF the inserter did not strip.
//!
//! Privacy: the file name carries only a timestamp — no
//! conversation id, no member names, no peer ids — and the
//! PNG encoder writes no text/metadata chunks. Exporting is
//! always an explicit user tap (Save / Share in the board
//! overlay); strokes themselves never leave the encrypted
//! ratchet path on their own.

use std::fmt::Write as _;

use aether_messaging::whiteboard::{
    CANVAS_COORD_MAX, CanvasBoard, CanvasImage, CanvasItemKind, canvas_base64_encode,
    canvas_text_centre, rotated_point_unclamped, unrotated_point,
};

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
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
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
    for item in board.ordered_items() {
        match item.kind {
            CanvasItemKind::Image => 'item: {
                let Some(image) = board.images.get(&item.id) else {
                    break 'item;
                };
                let Some(bytes) = export_image_bytes(image) else {
                    break 'item;
                };
                let (x0, x1) = (
                    image.start[0].min(image.end[0]),
                    image.start[0].max(image.end[0]),
                );
                let (y0, y1) = (
                    image.start[1].min(image.end[1]),
                    image.start[1].max(image.end[1]),
                );
                let transform = if image.rotation_millidegrees == 0 {
                    String::new()
                } else {
                    let centre = image.centre();
                    format!(
                        " transform=\"rotate({} {} {})\"",
                        f64::from(image.rotation_millidegrees) / 1000.0,
                        centre[0],
                        centre[1]
                    )
                };
                // Crop window as a nested SVG viewBox in
                // permille of the source: the embedded
                // bytes stay whole (metadata-stripped as
                // always), only the window shows.
                let crop = image.crop;
                let _ = writeln!(
                    out,
                    "<svg x=\"{x0}\" y=\"{y0}\" width=\"{}\" height=\"{}\" \
                 viewBox=\"{} {} {} {}\" preserveAspectRatio=\"none\"{transform}>\
                 <image width=\"1000\" height=\"1000\" preserveAspectRatio=\"none\" \
                 href=\"data:{};base64,{}\"/></svg>",
                    x1 - x0,
                    y1 - y0,
                    crop.left,
                    crop.top,
                    crop.width_permille(),
                    crop.height_permille(),
                    image.format.mime(),
                    canvas_base64_encode(&bytes)
                );
            }
            CanvasItemKind::Stroke => 'item: {
                let Some(stroke) = board.strokes.get(&item.id) else {
                    break 'item;
                };
                let commands = stroke.path_commands();
                if commands.is_empty() {
                    break 'item;
                }
                let _ = writeln!(
                    out,
                    "<path d=\"{commands}\" fill=\"none\" stroke=\"#{:06x}\" \
                 stroke-width=\"{}\" stroke-linecap=\"round\" \
                 stroke-linejoin=\"round\"/>",
                    stroke.color & 0xFF_FFFF,
                    stroke.effective_width()
                );
            }
            CanvasItemKind::Shape => 'item: {
                let Some(shape) = board.shapes.get(&item.id) else {
                    break 'item;
                };
                let commands = shape.path_commands();
                if commands.is_empty() {
                    break 'item;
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
            CanvasItemKind::Text => 'item: {
                let Some(text) = board.texts.get(&item.id) else {
                    break 'item;
                };
                let content = text.text();
                if content.trim().is_empty() {
                    break 'item;
                }
                // Multi-line labels: one tspan per line, baseline
                // offset by the font size so the top-left matches
                // the on-screen label position.
                let transform = if text.rotation_millidegrees == 0 {
                    String::new()
                } else {
                    let centre = canvas_text_centre(text);
                    format!(
                        " transform=\"rotate({} {} {})\"",
                        f64::from(text.rotation_millidegrees) / 1000.0,
                        centre[0],
                        centre[1]
                    )
                };
                let _ = write!(
                    out,
                    "<text x=\"{}\" y=\"{}\" font-size=\"{}\" fill=\"#{:06x}\"{transform}>",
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
        }
    }
    out.push_str("</svg>\n");
    out
}

/// Verified image bytes safe to embed in an export:
/// complete (digest-verified in the core) and
/// metadata-stripped again, fail-closed. `None` omits
/// the image from the export rather than leaking or
/// embedding a partial file.
fn export_image_bytes(image: &CanvasImage) -> Option<Vec<u8>> {
    let bytes = image.bytes()?;
    let stripped = aether_media::strip_media_metadata(&bytes).ok()?;
    Some(stripped.bytes.to_vec())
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
    // Unified z-order, back to front (texts have no
    // PNG rendering — see module honesty note).
    for item in board.ordered_items() {
        match item.kind {
            CanvasItemKind::Image => 'item: {
                let Some(image) = board.images.get(&item.id) else {
                    break 'item;
                };
                composite_image(&mut rgb, side, scale, image);
            }
            CanvasItemKind::Stroke => 'item: {
                let Some(stroke) = board.strokes.get(&item.id) else {
                    break 'item;
                };
                let color = [
                    u8::try_from((stroke.color >> 16) & 0xFF).unwrap_or(0),
                    u8::try_from((stroke.color >> 8) & 0xFF).unwrap_or(0),
                    u8::try_from(stroke.color & 0xFF).unwrap_or(0),
                ];
                // Width is normalised units; radius in export pixels,
                // never below half a pixel so hairlines still show.
                let radius = (f64::from(stroke.effective_width()) * scale / 2.0).max(0.5);
                let points = stroke.points();
                if points.len() == 1 {
                    stamp(&mut rgb, side, to_px(points[0], scale), radius, color);
                }
                for pair in points.windows(2) {
                    let from = to_px(pair[0], scale);
                    let to = to_px(pair[1], scale);
                    let length = (to.0 - from.0).hypot(to.1 - from.1);
                    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let steps = ((length / (radius / 2.0).max(0.5)).ceil() as usize).max(1);
                    for step in 0..=steps {
                        #[expect(clippy::cast_precision_loss)]
                        let t = step as f64 / steps as f64;
                        let centre = (from.0 + (to.0 - from.0) * t, from.1 + (to.1 - from.1) * t);
                        stamp(&mut rgb, side, centre, radius, color);
                    }
                }
            }
            CanvasItemKind::Shape => 'item: {
                let Some(shape) = board.shapes.get(&item.id) else {
                    break 'item;
                };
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
                        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        let steps = ((length / (radius / 2.0).max(0.5)).ceil() as usize).max(1);
                        for step in 0..=steps {
                            #[expect(clippy::cast_precision_loss)]
                            let t = step as f64 / steps as f64;
                            let centre =
                                (from.0 + (to.0 - from.0) * t, from.1 + (to.1 - from.1) * t);
                            stamp(&mut rgb, side, centre, radius, color);
                        }
                    }
                }
            }
            CanvasItemKind::Text => {}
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

/// Composite one complete board image into the RGB
/// buffer (bilinear sample, alpha over current pixels,
/// EXIF orientation applied like the on-screen render).
/// Incomplete/undecodable images are skipped — the
/// export shows the drawing without them, never a
/// partial picture. Decode allocation is bounded
/// (anti-DoS safety).
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn composite_image(rgb: &mut [u8], side: usize, scale: f64, image: &CanvasImage) {
    let Some(bytes) = export_image_bytes(image) else {
        return;
    };
    let Ok(mut reader) =
        image::ImageReader::new(std::io::Cursor::new(&bytes)).with_guessed_format()
    else {
        return;
    };
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(256 * 1024 * 1024);
    reader.limits(limits);
    let Ok(decoded) = reader.decode() else {
        return;
    };
    let rgba = decoded.to_rgba8();
    let (src_w, src_h) = rgba.dimensions();
    if src_w == 0 || src_h == 0 {
        return;
    }
    let orientation = aether_media::exif_orientation(&bytes).unwrap_or(1);
    let (pixels, src_w, src_h) =
        aether_media::apply_orientation_rgba(rgba.as_raw(), src_w, src_h, orientation);
    let (box_x0, box_x1) = (
        f64::from(image.start[0].min(image.end[0])),
        f64::from(image.start[0].max(image.end[0])),
    );
    let (box_y0, box_y1) = (
        f64::from(image.start[1].min(image.end[1])),
        f64::from(image.start[1].max(image.end[1])),
    );
    if box_x1 <= box_x0 || box_y1 <= box_y0 {
        return;
    }
    // Destination bounds are the rotated corners; each
    // destination pixel is un-rotated back into the box
    // before sampling, so the PNG matches the board.
    let centre = image.centre();
    let corners = [
        [
            image.start[0].min(image.end[0]),
            image.start[1].min(image.end[1]),
        ],
        [
            image.start[0].max(image.end[0]),
            image.start[1].min(image.end[1]),
        ],
        [
            image.start[0].min(image.end[0]),
            image.start[1].max(image.end[1]),
        ],
        [
            image.start[0].max(image.end[0]),
            image.start[1].max(image.end[1]),
        ],
    ]
    .map(|corner| rotated_point_unclamped(corner, centre, image.rotation_millidegrees));
    let x0 = f64::from(corners.iter().map(|c| c[0]).min().unwrap_or(0)) * scale;
    let x1 = f64::from(corners.iter().map(|c| c[0]).max().unwrap_or(0)) * scale;
    let y0 = f64::from(corners.iter().map(|c| c[1]).min().unwrap_or(0)) * scale;
    let y1 = f64::from(corners.iter().map(|c| c[1]).max().unwrap_or(0)) * scale;
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let dest_x0 = (x0.floor().max(0.0) as usize).min(side - 1);
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let dest_x1 = (x1.ceil().max(0.0) as usize).min(side - 1);
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let dest_y0 = (y0.floor().max(0.0) as usize).min(side - 1);
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let dest_y1 = (y1.ceil().max(0.0) as usize).min(side - 1);
    let sample = |sx: f64, sy: f64| -> [f64; 4] {
        let max_x = f64::from(src_w - 1);
        let max_y = f64::from(src_h - 1);
        let sx = sx.clamp(0.0, max_x);
        let sy = sy.clamp(0.0, max_y);
        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let ix = sx.floor() as u32;
        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let iy = sy.floor() as u32;
        let fx = sx - f64::from(ix);
        let fy = sy - f64::from(iy);
        let at = |x: u32, y: u32| -> [f64; 4] {
            let offset = ((y.min(src_h - 1) * src_w + x.min(src_w - 1)) * 4) as usize;
            [
                f64::from(pixels[offset]),
                f64::from(pixels[offset + 1]),
                f64::from(pixels[offset + 2]),
                f64::from(pixels[offset + 3]),
            ]
        };
        let top = at(ix, iy);
        let top_right = at(ix + 1, iy);
        let bottom = at(ix, iy + 1);
        let bottom_right = at(ix + 1, iy + 1);
        let mut out = [0.0; 4];
        for channel in 0..4 {
            out[channel] = top[channel] * (1.0 - fx) * (1.0 - fy)
                + top_right[channel] * fx * (1.0 - fy)
                + bottom[channel] * (1.0 - fx) * fy
                + bottom_right[channel] * fx * fy;
        }
        out
    };
    for dest_y in dest_y0..=dest_y1 {
        for dest_x in dest_x0..=dest_x1 {
            // Board coordinates of this pixel centre,
            // un-rotated into the image box frame.
            #[expect(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
            let board_point = [
                ((dest_x as f64 + 0.5) / scale).round() as i32,
                ((dest_y as f64 + 0.5) / scale).round() as i32,
            ];
            let unrotated = if image.rotation_millidegrees == 0 {
                board_point
            } else {
                unrotated_point(board_point, centre, image.rotation_millidegrees)
            };
            let u = (f64::from(unrotated[0]) - box_x0) / (box_x1 - box_x0);
            let v = (f64::from(unrotated[1]) - box_y0) / (box_y1 - box_y0);
            if !(0.0..=1.0).contains(&u) || !(0.0..=1.0).contains(&v) {
                continue;
            }
            // Map box uv through the crop window into
            // source uv, so the PNG shows the same window
            // as the board.
            let crop = image.crop;
            let src_u = (f64::from(crop.left) + u * f64::from(crop.width_permille())) / 1000.0;
            let src_v = (f64::from(crop.top) + v * f64::from(crop.height_permille())) / 1000.0;
            let rgba = sample(
                src_u * f64::from(src_w) - 0.5,
                src_v * f64::from(src_h) - 0.5,
            );
            let alpha = rgba[3] / 255.0;
            if alpha <= 0.0 {
                continue;
            }
            let offset = (dest_y * side + dest_x) * 3;
            for channel in 0..3 {
                let old = f64::from(rgb[offset + channel]);
                #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                {
                    rgb[offset + channel] = (old + (rgba[channel] - old) * alpha)
                        .round()
                        .clamp(0.0, 255.0) as u8;
                }
            }
        }
    }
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
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let y_start = (min_y.floor().max(0.0) as usize).min(side - 1);
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let y_end = (max_y.ceil().max(0.0) as usize).min(side - 1);
    for y in y_start..=y_end {
        #[expect(clippy::cast_precision_loss)]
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
            #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let x_start = (span[0].ceil().max(0.0) as usize).min(side - 1);
            #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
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
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let min_x = ((centre.0 - radius - 1.0).floor().max(0.0) as usize).min(side - 1);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let max_x = ((centre.0 + radius + 1.0).ceil().max(0.0) as usize).min(side - 1);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let min_y = ((centre.1 - radius - 1.0).floor().max(0.0) as usize).min(side - 1);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let max_y = ((centre.1 + radius + 1.0).ceil().max(0.0) as usize).min(side - 1);
    for y in min_y..=max_y {
        for x in min_x..=max_x {
            #[expect(clippy::cast_precision_loss)]
            let dx = x as f64 + 0.5 - centre.0;
            #[expect(clippy::cast_precision_loss)]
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
                #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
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
            #[expect(clippy::cast_possible_truncation)]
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
    fn images_export_svg_data_uri_and_png_backdrop() {
        // 2x2 opaque teal PNG built with the png encoder.
        let mut png_bytes = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut png_bytes, 2, 2);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().unwrap();
            writer
                .write_image_data(&[0x00, 0xD0, 0x9C, 0xFF].repeat(4))
                .unwrap();
            writer.finish().unwrap();
        }
        let mut board = CanvasBoard::default();
        for op in aether_messaging::whiteboard::image_ops(
            Uuid::nil(),
            Uuid::new_v4(),
            "alice",
            0,
            aether_messaging::whiteboard::CanvasImageFormat::Png,
            [1000, 1000],
            [9000, 9000],
            &png_bytes,
            5,
        ) {
            board.apply("alice", &op);
        }
        // A stroke over the image stays on top in PNG.
        let stroke = CanvasOp::Segment {
            conversation_id: Uuid::nil(),
            stroke_id: Uuid::new_v4(),
            author: "alice".to_string(),
            epoch: 0,
            color: 0xE5_39_35,
            width: 130,
            segment: 0,
            points: vec![[1000, 5000], [9000, 5000]],
            started_millis: 6,
        };
        board.apply("alice", &stroke);
        let svg = render_svg(&board);
        assert!(svg.contains("<image x=\"1000\" y=\"1000\" width=\"8000\" height=\"8000\""));
        assert!(svg.contains("href=\"data:image/png;base64,"));
        assert!(!svg.contains("alice"));
        let (_, _, rgb) = decode_rgb(&render_png(&board, 256).unwrap());
        let pixel = |x: usize, y: usize| &rgb[(y * 256 + x) * 3..(y * 256 + x) * 3 + 3];
        assert_eq!(pixel(128, 60), [0x00, 0xD0, 0x9C], "image backdrop");
        assert_eq!(pixel(128, 128), [0xE5, 0x39, 0x35], "stroke over image");
        assert_eq!(pixel(0, 0), [255, 255, 255], "paper outside image");
    }

    #[test]
    fn file_name_carries_no_identifiers() {
        assert_eq!(
            export_file_name(1_700_000_000_000, "png"),
            "aether-whiteboard-1700000000000.png"
        );
    }
}
