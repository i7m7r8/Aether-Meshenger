//! Whiteboard SVG import: turn an `.svg` file the user
//! picks into ordinary board strokes, so a drawing made
//! elsewhere (including this app's own SVG export) lands
//! on the shared board and fans out over member ratchets
//! exactly like a hand-drawn stroke. The importer becomes
//! the strokes' author; undo removes the last imported
//! stroke, clear removes all of them, like any drawing.
//!
//! The parser is deliberately a safe subset, hand-rolled
//! so no XML/SVG engine (and its entity/external-resource
//! surface) enters the APK:
//! - Supported: `path` (M/L/H/V/C/S/Q/T/A/Z, absolute and
//!   relative, curves and arcs flattened adaptively),
//!   `line`, `polyline`, `polygon`, `rect` (incl. rounded
//!   corners), `circle`, `ellipse`, nested `g`/`svg`,
//!   `transform` lists, inherited `stroke`/`fill`/
//!   `stroke-width`/opacity (attributes and `style`),
//!   `#rgb`/`#rrggbb`/`#rrggbbaa`/`rgb()`/named colours,
//!   `viewBox` aspect-preserving fit into the board.
//!   Filled shapes import as outlines in their fill
//!   colour (the board model is strokes); a full-canvas
//!   white paper rect (our own export's background) is
//!   recognised and not imported as a border.
//! - Never executed or fetched: `script`, `image`, `use`,
//!   `text`, CSS `style` blocks and anything else are
//!   skipped and counted, and the status line says how
//!   many elements were skipped. `DOCTYPE`/`ENTITY`
//!   declarations are refused outright (entity-expansion
//!   attacks), as are external references — nothing in an
//!   imported file can make the app touch the network or
//!   the filesystem.
//! - Reading is bounded while reading
//!   ([`MAX_SVG_FILE_BYTES`], an anti-DoS read bound, not
//!   a feature cap: strokes/points are otherwise
//!   unlimited and travel as ordinary segment frames).
//!   An oversized or malformed file is refused whole,
//!   never half-imported.

use std::io::Read as _;
use std::path::Path;

use aether_messaging::whiteboard::{
    CANVAS_COORD_MAX, CANVAS_WIDTH_MAX, CanvasPoint, simplify_points,
};

/// Largest SVG file the picker import will read into
/// memory. Anti-DoS read bound, not a feature cap (see
/// module docs); refused whole, never truncated.
pub const MAX_SVG_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Flattened-point safety bound across one import. A
/// pathological curve file is refused whole rather than
/// exhausting memory; ordinary drawings are orders of
/// magnitude below this.
const MAX_IMPORT_POINTS: usize = 4_000_000;

/// One stroke ready to apply to the board: normalised
/// points/width, `0xRRGGBB` colour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedStroke {
    /// Stroke colour, `0xRRGGBB`.
    pub color: u32,
    /// Stroke width, normalised units (`1..=CANVAS_WIDTH_MAX`).
    pub width: u32,
    /// Normalised points in draw order (never empty).
    pub points: Vec<CanvasPoint>,
}

/// A parsed SVG: the strokes plus how many visible
/// elements were skipped as unsupported, so the UI can
/// say so honestly instead of silently dropping content.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SvgImport {
    /// Imported strokes in document order.
    pub strokes: Vec<ImportedStroke>,
    /// Unsupported/invisible elements skipped.
    pub skipped: usize,
}

/// Why an SVG import was refused. The app localises these;
/// no partial import ever happens on error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SvgImportError {
    /// Not an SVG document at all.
    NotSvg,
    /// `DOCTYPE`/`ENTITY` or another unsafe construct.
    Unsafe,
    /// Valid SVG, but nothing drawable in the subset.
    Empty,
    /// Malformed markup/path data.
    Malformed,
    /// Flattened geometry beyond the safety bound.
    TooComplex,
}

impl SvgImportError {
    /// Localised, user-facing reason.
    #[must_use]
    pub fn text(self, bn: bool) -> String {
        let (en, bn_text) = match self {
            Self::NotSvg => ("That file is not an SVG drawing.", "এই ফাইলটি SVG ড্রয়িং নয়।"),
            Self::Unsafe => (
                "That SVG declares entities and was refused for safety.",
                "ওই SVG-তে entity ঘোষণা আছে — নিরাপত্তার জন্য নেওয়া হয়নি।",
            ),
            Self::Empty => (
                "Nothing drawable was found in that SVG.",
                "ওই SVG-তে আঁকার মতো কিছু পাওয়া যায়নি।",
            ),
            Self::Malformed => (
                "That SVG could not be read (malformed).",
                "ওই SVG পড়া যায়নি (ত্রুটিপূর্ণ)।",
            ),
            Self::TooComplex => (
                "That SVG is too complex to import safely.",
                "ওই SVG নিরাপদে আমদানির পক্ষে খুব জটিল।",
            ),
        };
        if bn { bn_text } else { en }.to_string()
    }
}

/// Read a picked SVG file with the
/// [`MAX_SVG_FILE_BYTES`] bound enforced while reading,
/// then decode strict UTF-8 (SVG is XML text; a binary
/// file is refused with a localised reason, and a UTF-8
/// BOM some editors add is stripped).
///
/// # Errors
///
/// Returns a localised message ready for the status line.
pub fn read_svg_file(path: &Path, bn: bool) -> Result<String, String> {
    let file = std::fs::File::open(path).map_err(|e| {
        if bn {
            format!("SVG ফাইল খোলা যায়নি: {e}")
        } else {
            format!("Could not open the SVG file: {e}")
        }
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_SVG_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            if bn {
                format!("SVG ফাইল পড়া যায়নি: {e}")
            } else {
                format!("Could not read the SVG file: {e}")
            }
        })?;
    if bytes.len() > MAX_SVG_FILE_BYTES {
        return Err(if bn {
            format!(
                "এই SVG ফাইল পড়ার পক্ষে খুব বড় ({} MiB-এর বেশি)।",
                MAX_SVG_FILE_BYTES / (1024 * 1024)
            )
        } else {
            format!(
                "This SVG file is too large to read (over {} MiB).",
                MAX_SVG_FILE_BYTES / (1024 * 1024)
            )
        });
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        if bn {
            "এই ফাইল লেখা নয় (UTF-8 নয়), তাই এটি SVG হতে পারে না।".to_string()
        } else {
            "This file is not text (not UTF-8), so it cannot be an SVG.".to_string()
        }
    })?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text).to_string())
}

// ----------------------------------------------------------------
// Geometry in source (SVG user-unit) coordinates, before the
// aspect-preserving fit into normalised board coordinates.
// ----------------------------------------------------------------

type Pt = (f64, f64);

#[derive(Clone, Copy, Debug)]
struct Matrix {
    a: f64,
    b: f64,
    c: f64,
    d: f64,
    e: f64,
    f: f64,
}

impl Matrix {
    const IDENTITY: Self = Self {
        a: 1.0,
        b: 0.0,
        c: 0.0,
        d: 1.0,
        e: 0.0,
        f: 0.0,
    };

    fn apply(self, (x, y): Pt) -> Pt {
        (
            self.a * x + self.c * y + self.e,
            self.b * x + self.d * y + self.f,
        )
    }

    /// `self ∘ inner`: apply `inner` first, then `self`.
    fn compose(self, inner: Self) -> Self {
        Self {
            a: self.a * inner.a + self.c * inner.b,
            b: self.b * inner.a + self.d * inner.b,
            c: self.a * inner.c + self.c * inner.d,
            d: self.b * inner.c + self.d * inner.d,
            e: self.a * inner.e + self.c * inner.f + self.e,
            f: self.b * inner.e + self.d * inner.f + self.f,
        }
    }

    /// Mean axis scale, for stroke-width conversion.
    fn scale_factor(self) -> f64 {
        (self.a * self.d - self.b * self.c).abs().sqrt()
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Paint {
    None,
    /// `0xRRGGBB` plus alpha `0..=1`.
    Color(u32, f64),
}

#[derive(Clone, Copy, Debug)]
struct Style {
    stroke: Paint,
    fill: Paint,
    stroke_width: f64,
    opacity: f64,
    stroke_opacity: f64,
    fill_opacity: f64,
    hidden: bool,
}

impl Default for Style {
    fn default() -> Self {
        // SVG initial values: fill black, stroke none.
        Self {
            stroke: Paint::None,
            fill: Paint::Color(0x00_0000, 1.0),
            stroke_width: 1.0,
            opacity: 1.0,
            stroke_opacity: 1.0,
            fill_opacity: 1.0,
            hidden: false,
        }
    }
}

struct RawStroke {
    color: u32,
    /// Width in root user units (transform already applied).
    width: f64,
    points: Vec<Pt>,
}

struct Frame {
    name: String,
    style: Style,
    transform: Matrix,
    /// Inside `defs`/hidden/unsupported subtree: draw nothing.
    suppressed: bool,
}

/// Parse an SVG document into board strokes.
///
/// # Errors
///
/// [`SvgImportError`] — refused whole, never partial.
pub fn parse_svg_import(text: &str) -> Result<SvgImport, SvgImportError> {
    let upper = text.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return Err(SvgImportError::Unsafe);
    }
    let mut parser = Parser {
        text,
        pos: 0,
        view_box: None,
        raw: Vec::new(),
        skipped: 0,
        total_points: 0,
        saw_svg: false,
    };
    parser.run()?;
    if !parser.saw_svg {
        return Err(SvgImportError::NotSvg);
    }
    if parser.raw.is_empty() {
        return Err(SvgImportError::Empty);
    }
    Ok(fit_to_board(parser.raw, parser.view_box, parser.skipped))
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
    view_box: Option<(f64, f64, f64, f64)>,
    raw: Vec<RawStroke>,
    skipped: usize,
    total_points: usize,
    saw_svg: bool,
}

impl Parser<'_> {
    #[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
    fn run(&mut self) -> Result<(), SvgImportError> {
        let bytes = self.text.as_bytes();
        let mut stack: Vec<Frame> = Vec::new();
        while self.pos < bytes.len() {
            let Some(open) = find_byte(bytes, self.pos, b'<') else {
                break;
            };
            // Comments, CDATA, processing instructions.
            if self.text[open..].starts_with("<!--") {
                self.pos =
                    find_subslice(bytes, open + 4, b"-->").map_or(bytes.len(), |end| end + 3);
                continue;
            }
            if self.text[open..].starts_with("<![CDATA[") {
                self.pos =
                    find_subslice(bytes, open + 9, b"]]>").map_or(bytes.len(), |end| end + 3);
                continue;
            }
            if self.text[open..].starts_with("<?") {
                self.pos = find_subslice(bytes, open + 2, b"?>").map_or(bytes.len(), |end| end + 2);
                continue;
            }
            if self.text[open..].starts_with("<!") {
                // DOCTYPE/ENTITY already refused above; any
                // other declaration is malformed for us.
                return Err(SvgImportError::Unsafe);
            }
            let Some(close) = find_tag_close(bytes, open) else {
                return Err(SvgImportError::Malformed);
            };
            let inner = &self.text[open + 1..close];
            self.pos = close + 1;
            if let Some(name) = inner.strip_prefix('/') {
                let name = local_name(name.trim());
                // Pop to the matching open tag; tolerate
                // mismatched nesting by discarding to it.
                if let Some(index) = stack.iter().rposition(|frame| frame.name == name) {
                    stack.truncate(index);
                }
                continue;
            }
            let self_closing = inner.trim_end().ends_with('/');
            let inner = if self_closing {
                inner.trim_end().trim_end_matches('/')
            } else {
                inner
            };
            let (name, attrs) = parse_tag(inner)?;
            let name = local_name(&name).to_ascii_lowercase();
            let parent = stack.last();
            let parent_style = parent.map_or_else(Style::default, |f| f.style);
            let parent_transform = parent.map_or(Matrix::IDENTITY, |f| f.transform);
            let parent_suppressed = parent.is_some_and(|f| f.suppressed);
            let mut style = parent_style;
            apply_style_attrs(&mut style, &attrs);
            let mut transform = parent_transform;
            if let Some(value) = attr(&attrs, "transform") {
                transform = transform.compose(parse_transform(value)?);
            }
            let suppressed = parent_suppressed || style.hidden;
            match name.as_str() {
                "svg" => {
                    if !self.saw_svg {
                        self.saw_svg = true;
                        self.view_box =
                            attr(&attrs, "viewbox")
                                .and_then(parse_view_box)
                                .or_else(|| {
                                    let width = attr(&attrs, "width").and_then(parse_length);
                                    let height = attr(&attrs, "height").and_then(parse_length);
                                    match (width, height) {
                                        (Some(w), Some(h)) if w > 0.0 && h > 0.0 => {
                                            Some((0.0, 0.0, w, h))
                                        }
                                        _ => None,
                                    }
                                });
                    } else if let Some((min_x, min_y, w, h)) =
                        attr(&attrs, "viewbox").and_then(parse_view_box)
                    {
                        // Nested svg with its own viewBox.
                        let x = attr(&attrs, "x").and_then(parse_length).unwrap_or(0.0);
                        let y = attr(&attrs, "y").and_then(parse_length).unwrap_or(0.0);
                        let width = attr(&attrs, "width").and_then(parse_length).unwrap_or(w);
                        let height = attr(&attrs, "height").and_then(parse_length).unwrap_or(h);
                        let scale = (width / w).min(height / h);
                        let nested = Matrix {
                            a: scale,
                            b: 0.0,
                            c: 0.0,
                            d: scale,
                            e: x + (width - w * scale) / 2.0 - min_x * scale,
                            f: y + (height - h * scale) / 2.0 - min_y * scale,
                        };
                        transform = transform.compose(nested);
                    }
                    if !self_closing {
                        stack.push(Frame {
                            name,
                            style,
                            transform,
                            suppressed,
                        });
                    }
                }
                "g" | "a" | "switch" => {
                    if !self_closing {
                        stack.push(Frame {
                            name,
                            style,
                            transform,
                            suppressed,
                        });
                    }
                }
                "defs" | "title" | "desc" | "metadata" => {
                    if !self_closing {
                        stack.push(Frame {
                            name,
                            style,
                            transform,
                            suppressed: true,
                        });
                    }
                }
                "path" | "line" | "polyline" | "polygon" | "rect" | "circle" | "ellipse" => {
                    if suppressed {
                        self.skipped += 1;
                    } else {
                        self.import_shape(&name, &attrs, style, transform)?;
                    }
                    if !self_closing {
                        stack.push(Frame {
                            name,
                            style,
                            transform,
                            suppressed: true,
                        });
                    }
                }
                _ => {
                    // script/image/use/text/style/foreignObject
                    // and anything unknown: never executed,
                    // fetched or rendered; counted honestly.
                    if !suppressed {
                        self.skipped += 1;
                    }
                    if !self_closing {
                        stack.push(Frame {
                            name,
                            style,
                            transform,
                            suppressed: true,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    #[expect(clippy::too_many_lines)]
    fn import_shape(
        &mut self,
        name: &str,
        attrs: &[(String, String)],
        style: Style,
        transform: Matrix,
    ) -> Result<(), SvgImportError> {
        let tolerance = self
            .view_box
            .map_or(0.5, |(_, _, w, h)| (w.max(h) / 2000.0).max(1e-6));
        let subpaths: Vec<Vec<Pt>> = match name {
            "path" => {
                let Some(data) = attr(attrs, "d") else {
                    self.skipped += 1;
                    return Ok(());
                };
                parse_path_data(data, tolerance)?
            }
            "line" => {
                let p1 = (length_attr(attrs, "x1"), length_attr(attrs, "y1"));
                let p2 = (length_attr(attrs, "x2"), length_attr(attrs, "y2"));
                vec![vec![p1, p2]]
            }
            "polyline" | "polygon" => {
                let Some(points) = attr(attrs, "points") else {
                    self.skipped += 1;
                    return Ok(());
                };
                let mut points = parse_points(points)?;
                if name == "polygon"
                    && let Some(first) = points.first().copied()
                    && points.last() != Some(&first)
                {
                    points.push(first);
                }
                vec![points]
            }
            "rect" => vec![rect_points(attrs)],
            "circle" => {
                let centre = (length_attr(attrs, "cx"), length_attr(attrs, "cy"));
                let radius = length_attr(attrs, "r");
                vec![ellipse_points(centre, radius, radius)]
            }
            "ellipse" => {
                let centre = (length_attr(attrs, "cx"), length_attr(attrs, "cy"));
                vec![ellipse_points(
                    centre,
                    length_attr(attrs, "rx"),
                    length_attr(attrs, "ry"),
                )]
            }
            _ => Vec::new(),
        };
        // Our own export's paper: a full-viewBox white rect
        // with no stroke is background, not a border.
        if name == "rect"
            && matches!(style.stroke, Paint::None)
            && let (Some((min_x, min_y, w, h)), Paint::Color(color, alpha)) =
                (self.view_box, style.fill)
        {
            let x = length_attr(attrs, "x");
            let y = length_attr(attrs, "y");
            let rect_w = length_attr(attrs, "width");
            let rect_h = length_attr(attrs, "height");
            let covers = x <= min_x + w * 0.01
                && y <= min_y + h * 0.01
                && x + rect_w >= min_x + w * 0.99
                && y + rect_h >= min_y + h * 0.99;
            let white = color == 0xFF_FFFF && alpha > 0.99;
            if covers && white {
                return Ok(());
            }
        }
        let (paint, paint_opacity) = match style.stroke {
            Paint::Color(..) => (style.stroke, style.stroke_opacity),
            Paint::None => (style.fill, style.fill_opacity),
        };
        let Paint::Color(color, alpha) = paint else {
            self.skipped += 1;
            return Ok(());
        };
        let effective_alpha = (alpha * style.opacity * paint_opacity).clamp(0.0, 1.0);
        if effective_alpha <= 0.01 {
            self.skipped += 1;
            return Ok(());
        }
        let color = blend_on_white(color, effective_alpha);
        let width = (style.stroke_width * transform.scale_factor()).max(0.0);
        for subpath in subpaths {
            let points: Vec<Pt> = subpath
                .into_iter()
                .filter(|(x, y)| x.is_finite() && y.is_finite())
                .map(|point| transform.apply(point))
                .collect();
            if points.is_empty() {
                continue;
            }
            self.total_points += points.len();
            if self.total_points > MAX_IMPORT_POINTS {
                return Err(SvgImportError::TooComplex);
            }
            self.raw.push(RawStroke {
                color,
                width,
                points,
            });
        }
        Ok(())
    }
}

/// Aspect-preserving fit of raw strokes into normalised
/// board coordinates, centred, simplified like a drawn
/// stroke so frames stay small.
fn fit_to_board(
    raw: Vec<RawStroke>,
    view_box: Option<(f64, f64, f64, f64)>,
    skipped: usize,
) -> SvgImport {
    let (min_x, min_y, width, height) = view_box.unwrap_or_else(|| {
        let mut bounds = (
            f64::INFINITY,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NEG_INFINITY,
        );
        for stroke in &raw {
            for (x, y) in &stroke.points {
                bounds.0 = bounds.0.min(*x);
                bounds.1 = bounds.1.min(*y);
                bounds.2 = bounds.2.max(*x);
                bounds.3 = bounds.3.max(*y);
            }
        }
        let w = (bounds.2 - bounds.0).max(1e-9);
        let h = (bounds.3 - bounds.1).max(1e-9);
        (bounds.0, bounds.1, w, h)
    });
    let max = f64::from(CANVAS_COORD_MAX);
    let scale = (max / width).min(max / height);
    let offset_x = (max - width * scale) / 2.0;
    let offset_y = (max - height * scale) / 2.0;
    let strokes = raw
        .into_iter()
        .filter_map(|stroke| {
            let mapped: Vec<CanvasPoint> = stroke
                .points
                .iter()
                .map(|(x, y)| {
                    [
                        clamp_coord((x - min_x) * scale + offset_x),
                        clamp_coord((y - min_y) * scale + offset_y),
                    ]
                })
                .collect();
            let mut points = simplify_points(&mapped, 6);
            if points.len() < 2 && mapped.len() >= 2 {
                points = vec![mapped[0], *mapped.last().unwrap_or(&mapped[0])];
            }
            if points.is_empty() {
                return None;
            }
            #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let width = (stroke.width * scale)
                .round()
                .clamp(1.0, f64::from(CANVAS_WIDTH_MAX)) as u32;
            Some(ImportedStroke {
                color: stroke.color,
                width,
                points,
            })
        })
        .collect();
    SvgImport { strokes, skipped }
}

#[expect(clippy::cast_possible_truncation)]
fn clamp_coord(value: f64) -> i32 {
    value.round().clamp(0.0, f64::from(CANVAS_COORD_MAX)) as i32
}

fn blend_on_white(color: u32, alpha: f64) -> u32 {
    let blend = |channel: u32| -> u32 {
        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            (f64::from(channel) * alpha + 255.0 * (1.0 - alpha))
                .round()
                .clamp(0.0, 255.0) as u32
        }
    };
    (blend((color >> 16) & 0xFF) << 16) | (blend((color >> 8) & 0xFF) << 8) | blend(color & 0xFF)
}

// ----------------------------------------------------------------
// Tag / attribute scanning (no entity expansion, ever).
// ----------------------------------------------------------------

fn find_byte(bytes: &[u8], from: usize, byte: u8) -> Option<usize> {
    bytes[from..]
        .iter()
        .position(|b| *b == byte)
        .map(|index| from + index)
}

fn find_subslice(bytes: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if from >= bytes.len() {
        return None;
    }
    bytes[from..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|index| from + index)
}

/// Index of the `>` closing the tag opened at `open`,
/// honouring quoted attribute values.
fn find_tag_close(bytes: &[u8], open: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (index, byte) in bytes.iter().enumerate().skip(open + 1) {
        match quote {
            Some(q) if *byte == q => quote = None,
            None if *byte == b'"' || *byte == b'\'' => quote = Some(*byte),
            None if *byte == b'>' => return Some(index),
            Some(_) | None => {}
        }
    }
    None
}

fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn parse_tag(inner: &str) -> Result<(String, Vec<(String, String)>), SvgImportError> {
    let inner = inner.trim();
    let mut split = inner.splitn(2, char::is_whitespace);
    let name = split.next().unwrap_or_default().to_string();
    if name.is_empty() {
        return Err(SvgImportError::Malformed);
    }
    let rest = split.next().unwrap_or_default();
    let mut attrs = Vec::new();
    let bytes = rest.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        while pos < bytes.len() && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b'/') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let name_start = pos;
        while pos < bytes.len()
            && !bytes[pos].is_ascii_whitespace()
            && bytes[pos] != b'='
            && bytes[pos] != b'/'
        {
            pos += 1;
        }
        let attr_name = rest[name_start..pos].to_ascii_lowercase();
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let mut value = String::new();
        if pos < bytes.len() && bytes[pos] == b'=' {
            pos += 1;
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < bytes.len() && (bytes[pos] == b'"' || bytes[pos] == b'\'') {
                let quote = bytes[pos];
                pos += 1;
                let value_start = pos;
                while pos < bytes.len() && bytes[pos] != quote {
                    pos += 1;
                }
                value = rest[value_start..pos].to_string();
                pos = (pos + 1).min(bytes.len());
            } else {
                let value_start = pos;
                while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                value = rest[value_start..pos].to_string();
            }
        }
        if !attr_name.is_empty() {
            attrs.push((attr_name, decode_entities(&value)));
        }
    }
    Ok((name, attrs))
}

/// Decode only the five predefined XML entities and
/// numeric character references. Anything else is left
/// literal (and will fail numeric parsing if it matters);
/// no user-defined entity can ever expand.
fn decode_entities(value: &str) -> String {
    if !value.contains('&') {
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        let tail = &rest[index..];
        let Some(end) = tail.find(';') else {
            out.push_str(tail);
            return out;
        };
        let entity = &tail[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|dec| dec.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(ch) => out.push(ch),
            None => out.push_str(&tail[..=end]),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .rev()
        .find(|(key, _)| key == name || local_name(key) == name)
        .map(|(_, value)| value.as_str())
}

fn length_attr(attrs: &[(String, String)], name: &str) -> f64 {
    attr(attrs, name).and_then(parse_length).unwrap_or(0.0)
}

/// Parse an SVG length: plain number, or with a unit
/// suffix converted to user units (px). Percentages are
/// not resolvable here and return `None`.
fn parse_length(value: &str) -> Option<f64> {
    let value = value.trim();
    let (number, factor) = [
        ("px", 1.0),
        ("pt", 96.0 / 72.0),
        ("pc", 16.0),
        ("mm", 96.0 / 25.4),
        ("cm", 96.0 / 2.54),
        ("in", 96.0),
        ("em", 16.0),
        ("rem", 16.0),
    ]
    .iter()
    .find_map(|(unit, factor)| {
        value
            .strip_suffix(unit)
            .map(|number| (number.trim(), *factor))
    })
    .unwrap_or((value, 1.0));
    number.parse::<f64>().ok().map(|n| n * factor)
}

fn parse_view_box(value: &str) -> Option<(f64, f64, f64, f64)> {
    let numbers = parse_number_list(value)?;
    match numbers.as_slice() {
        [min_x, min_y, width, height] if *width > 0.0 && *height > 0.0 => {
            Some((*min_x, *min_y, *width, *height))
        }
        _ => None,
    }
}

fn parse_number_list(value: &str) -> Option<Vec<f64>> {
    let mut scanner = Scanner::new(value);
    let mut numbers = Vec::new();
    while let Some(number) = scanner.number() {
        numbers.push(number);
    }
    scanner.skip_separators();
    if scanner.at_end() {
        Some(numbers)
    } else {
        None
    }
}

fn parse_points(value: &str) -> Result<Vec<Pt>, SvgImportError> {
    let numbers = parse_number_list(value).ok_or(SvgImportError::Malformed)?;
    if numbers.len() % 2 != 0 {
        return Err(SvgImportError::Malformed);
    }
    Ok(numbers.chunks(2).map(|pair| (pair[0], pair[1])).collect())
}

// ----------------------------------------------------------------
// Style: presentation attributes + `style` declarations.
// ----------------------------------------------------------------

fn apply_style_attrs(style: &mut Style, attrs: &[(String, String)]) {
    let mut declarations: Vec<(String, String)> = attrs.to_vec();
    if let Some(css) = attr(attrs, "style") {
        for declaration in css.split(';') {
            if let Some((key, value)) = declaration.split_once(':') {
                declarations.push((key.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
        }
    }
    for (key, value) in &declarations {
        match local_name(key) {
            "stroke" => {
                if let Some(paint) = parse_paint(value) {
                    style.stroke = paint;
                }
            }
            "fill" => {
                if let Some(paint) = parse_paint(value) {
                    style.fill = paint;
                }
            }
            "stroke-width" => {
                if let Some(width) = parse_length(value) {
                    style.stroke_width = width.max(0.0);
                }
            }
            "opacity" => {
                if let Ok(opacity) = value.trim().parse::<f64>() {
                    style.opacity = opacity.clamp(0.0, 1.0);
                }
            }
            "stroke-opacity" => {
                if let Ok(opacity) = value.trim().parse::<f64>() {
                    style.stroke_opacity = opacity.clamp(0.0, 1.0);
                }
            }
            "fill-opacity" => {
                if let Ok(opacity) = value.trim().parse::<f64>() {
                    style.fill_opacity = opacity.clamp(0.0, 1.0);
                }
            }
            "display" => {
                if value.trim().eq_ignore_ascii_case("none") {
                    style.hidden = true;
                }
            }
            "visibility" => {
                let value = value.trim();
                if value.eq_ignore_ascii_case("hidden") || value.eq_ignore_ascii_case("collapse") {
                    style.hidden = true;
                }
            }
            _ => {}
        }
    }
}

fn parse_paint(value: &str) -> Option<Paint> {
    let value = value.trim().to_ascii_lowercase();
    match value.as_str() {
        "none" | "transparent" => return Some(Paint::None),
        "currentcolor" | "inherit" => return Some(Paint::Color(0x11_1822, 1.0)),
        _ => {}
    }
    if let Some(hex) = value.strip_prefix('#') {
        let digits: Vec<u32> = hex
            .chars()
            .map(|ch| ch.to_digit(16))
            .collect::<Option<Vec<_>>>()?;
        return match digits.as_slice() {
            [r, g, b] => Some(Paint::Color((r * 17) << 16 | (g * 17) << 8 | (b * 17), 1.0)),
            [r, g, b, a] => Some(Paint::Color(
                (r * 17) << 16 | (g * 17) << 8 | (b * 17),
                f64::from(*a * 17) / 255.0,
            )),
            [r1, r2, g1, g2, b1, b2] => Some(Paint::Color(
                (r1 * 16 + r2) << 16 | (g1 * 16 + g2) << 8 | (b1 * 16 + b2),
                1.0,
            )),
            [r1, r2, g1, g2, b1, b2, a1, a2] => Some(Paint::Color(
                (r1 * 16 + r2) << 16 | (g1 * 16 + g2) << 8 | (b1 * 16 + b2),
                f64::from(a1 * 16 + a2) / 255.0,
            )),
            _ => None,
        };
    }
    if let Some(inner) = value
        .strip_prefix("rgb(")
        .and_then(|rest| rest.strip_suffix(')'))
        .or_else(|| {
            value
                .strip_prefix("rgba(")
                .and_then(|rest| rest.strip_suffix(')'))
        })
    {
        let parts: Vec<&str> = inner
            .split([',', '/', ' '])
            .filter(|part| !part.is_empty())
            .collect();
        if parts.len() < 3 {
            return None;
        }
        let channel = |part: &str| -> Option<u32> {
            if let Some(percent) = part.strip_suffix('%') {
                let percent: f64 = percent.parse().ok()?;
                #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                {
                    Some((percent * 255.0 / 100.0).round().clamp(0.0, 255.0) as u32)
                }
            } else {
                part.parse::<f64>().ok().map(|n| {
                    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    {
                        n.round().clamp(0.0, 255.0) as u32
                    }
                })
            }
        };
        let alpha = parts.get(3).map_or(1.0, |part| {
            if let Some(percent) = part.strip_suffix('%') {
                percent.parse::<f64>().map_or(1.0, |p| p / 100.0)
            } else {
                part.parse::<f64>().unwrap_or(1.0)
            }
            .clamp(0.0, 1.0)
        });
        return Some(Paint::Color(
            (channel(parts[0])? << 16) | (channel(parts[1])? << 8) | channel(parts[2])?,
            alpha,
        ));
    }
    named_color(&value).map(|color| Paint::Color(color, 1.0))
}

fn named_color(name: &str) -> Option<u32> {
    Some(match name {
        "black" => 0x00_0000,
        "white" => 0xFF_FFFF,
        "red" => 0xFF_0000,
        "green" => 0x00_8000,
        "lime" => 0x00_FF00,
        "blue" => 0x00_00FF,
        "yellow" => 0xFF_FF00,
        "cyan" | "aqua" => 0x00_FFFF,
        "magenta" | "fuchsia" => 0xFF_00FF,
        "gray" | "grey" => 0x80_8080,
        "silver" => 0xC0_C0C0,
        "maroon" => 0x80_0000,
        "olive" => 0x80_8000,
        "purple" => 0x80_0080,
        "teal" => 0x00_8080,
        "navy" => 0x00_0080,
        "orange" => 0xFF_A500,
        "pink" => 0xFF_C0CB,
        "brown" => 0xA5_2A2A,
        "gold" => 0xFF_D700,
        "indigo" => 0x4B_0082,
        "violet" => 0xEE_82EE,
        "coral" => 0xFF_7F50,
        "salmon" => 0xFA_8072,
        "khaki" => 0xF0_E68C,
        "beige" => 0xF5_F5DC,
        "ivory" => 0xFF_FFF0,
        "turquoise" => 0x40_E0D0,
        "skyblue" => 0x87_CEEB,
        "crimson" => 0xDC_143C,
        "darkgray" | "darkgrey" => 0xA9_A9A9,
        "lightgray" | "lightgrey" => 0xD3_D3D3,
        "darkblue" => 0x00_008B,
        "darkgreen" => 0x00_6400,
        "darkred" => 0x8B_0000,
        "royalblue" => 0x41_69E1,
        "forestgreen" => 0x22_8B22,
        "slategray" | "slategrey" => 0x70_8090,
        _ => return None,
    })
}

// ----------------------------------------------------------------
// Transforms.
// ----------------------------------------------------------------

fn parse_transform(value: &str) -> Result<Matrix, SvgImportError> {
    let mut result = Matrix::IDENTITY;
    let mut rest = value.trim();
    while !rest.is_empty() {
        let Some(open) = rest.find('(') else {
            return Err(SvgImportError::Malformed);
        };
        let name = rest[..open].trim().to_ascii_lowercase();
        let Some(close) = rest[open..].find(')') else {
            return Err(SvgImportError::Malformed);
        };
        let args =
            parse_number_list(&rest[open + 1..open + close]).ok_or(SvgImportError::Malformed)?;
        let matrix = match (name.as_str(), args.as_slice()) {
            ("translate", [x]) => Matrix {
                e: *x,
                ..Matrix::IDENTITY
            },
            ("translate", [x, y]) => Matrix {
                e: *x,
                f: *y,
                ..Matrix::IDENTITY
            },
            ("scale", [s]) => Matrix {
                a: *s,
                d: *s,
                ..Matrix::IDENTITY
            },
            ("scale", [x, y]) => Matrix {
                a: *x,
                d: *y,
                ..Matrix::IDENTITY
            },
            ("rotate", [degrees]) => rotation(*degrees, (0.0, 0.0)),
            ("rotate", [degrees, cx, cy]) => rotation(*degrees, (*cx, *cy)),
            (
                "matrix",
                [
                    horizontal_scale,
                    vertical_skew,
                    horizontal_skew,
                    vertical_scale,
                    horizontal_shift,
                    vertical_shift,
                ],
            ) => Matrix {
                a: *horizontal_scale,
                b: *vertical_skew,
                c: *horizontal_skew,
                d: *vertical_scale,
                e: *horizontal_shift,
                f: *vertical_shift,
            },
            ("skewx", [degrees]) => Matrix {
                c: degrees.to_radians().tan(),
                ..Matrix::IDENTITY
            },
            ("skewy", [degrees]) => Matrix {
                b: degrees.to_radians().tan(),
                ..Matrix::IDENTITY
            },
            _ => return Err(SvgImportError::Malformed),
        };
        result = result.compose(matrix);
        rest = rest[open + close + 1..].trim_start_matches([',', ' ', '\t', '\n', '\r']);
    }
    Ok(result)
}

fn rotation(degrees: f64, centre: Pt) -> Matrix {
    let radians = degrees.to_radians();
    let (sin, cos) = radians.sin_cos();
    let rotate = Matrix {
        a: cos,
        b: sin,
        c: -sin,
        d: cos,
        e: 0.0,
        f: 0.0,
    };
    Matrix {
        e: centre.0,
        f: centre.1,
        ..Matrix::IDENTITY
    }
    .compose(rotate)
    .compose(Matrix {
        e: -centre.0,
        f: -centre.1,
        ..Matrix::IDENTITY
    })
}

// ----------------------------------------------------------------
// Shapes.
// ----------------------------------------------------------------

fn rect_points(attrs: &[(String, String)]) -> Vec<Pt> {
    let x = length_attr(attrs, "x");
    let y = length_attr(attrs, "y");
    let width = length_attr(attrs, "width").max(0.0);
    let height = length_attr(attrs, "height").max(0.0);
    let mut rx = attr(attrs, "rx").and_then(parse_length);
    let mut ry = attr(attrs, "ry").and_then(parse_length);
    if rx.is_none() {
        rx = ry;
    }
    if ry.is_none() {
        ry = rx;
    }
    let rx = rx.unwrap_or(0.0).clamp(0.0, width / 2.0);
    let ry = ry.unwrap_or(0.0).clamp(0.0, height / 2.0);
    if rx <= 0.0 || ry <= 0.0 {
        return vec![
            (x, y),
            (x + width, y),
            (x + width, y + height),
            (x, y + height),
            (x, y),
        ];
    }
    let mut points = Vec::new();
    let corners = [
        ((x + width - rx, y + ry), -90.0),
        ((x + width - rx, y + height - ry), 0.0),
        ((x + rx, y + height - ry), 90.0),
        ((x + rx, y + ry), 180.0),
    ];
    for ((cx, cy), start_degrees) in corners {
        for step in 0..=8 {
            let angle = (start_degrees + f64::from(step) * 90.0 / 8.0).to_radians();
            points.push((cx + rx * angle.cos(), cy + ry * angle.sin()));
        }
    }
    if let Some(first) = points.first().copied() {
        points.push(first);
    }
    points
}

fn ellipse_points(centre: Pt, rx: f64, ry: f64) -> Vec<Pt> {
    let rx = rx.abs();
    let ry = ry.abs();
    if rx <= 0.0 || ry <= 0.0 {
        return vec![centre];
    }
    let steps = 96;
    (0..=steps)
        .map(|step| {
            let angle = f64::from(step) / f64::from(steps) * std::f64::consts::TAU;
            (centre.0 + rx * angle.cos(), centre.1 + ry * angle.sin())
        })
        .collect()
}

// ----------------------------------------------------------------
// Path data.
// ----------------------------------------------------------------

struct Scanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Scanner<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn skip_separators(&mut self) {
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_whitespace() || self.bytes[self.pos] == b',')
        {
            self.pos += 1;
        }
    }

    fn at_end(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_separators();
        self.bytes.get(self.pos).copied()
    }

    fn number(&mut self) -> Option<f64> {
        self.skip_separators();
        let start = self.pos;
        if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
            self.pos += 1;
        }
        let mut digits = false;
        while matches!(self.bytes.get(self.pos), Some(b) if b.is_ascii_digit()) {
            digits = true;
            self.pos += 1;
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            while matches!(self.bytes.get(self.pos), Some(b) if b.is_ascii_digit()) {
                digits = true;
                self.pos += 1;
            }
        }
        if !digits {
            self.pos = start;
            return None;
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            let mut lookahead = self.pos + 1;
            if matches!(self.bytes.get(lookahead), Some(b'+' | b'-')) {
                lookahead += 1;
            }
            if matches!(self.bytes.get(lookahead), Some(b) if b.is_ascii_digit()) {
                self.pos = lookahead;
                while matches!(self.bytes.get(self.pos), Some(b) if b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()?
            .parse()
            .ok()
    }

    /// Arc flags are single digits and may be packed
    /// against neighbouring numbers (`A 5 5 0 0110 10`).
    fn flag(&mut self) -> Option<bool> {
        self.skip_separators();
        match self.bytes.get(self.pos) {
            Some(b'0') => {
                self.pos += 1;
                Some(false)
            }
            Some(b'1') => {
                self.pos += 1;
                Some(true)
            }
            _ => None,
        }
    }
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn parse_path_data(data: &str, tolerance: f64) -> Result<Vec<Vec<Pt>>, SvgImportError> {
    let mut scanner = Scanner::new(data);
    let mut subpaths: Vec<Vec<Pt>> = Vec::new();
    let mut current: Vec<Pt> = Vec::new();
    let mut point: Pt = (0.0, 0.0);
    let mut subpath_start: Pt = (0.0, 0.0);
    let mut last_cubic_control: Option<Pt> = None;
    let mut last_quad_control: Option<Pt> = None;
    let mut command: Option<u8> = None;
    let mut total = 0usize;
    let push = |current: &mut Vec<Pt>, next: Pt, total: &mut usize| -> Result<(), SvgImportError> {
        *total += 1;
        if *total > MAX_IMPORT_POINTS {
            return Err(SvgImportError::TooComplex);
        }
        if current.last() != Some(&next) {
            current.push(next);
        }
        Ok(())
    };
    while let Some(next) = scanner.peek() {
        if next.is_ascii_alphabetic() {
            command = Some(next);
            scanner.pos += 1;
            if next == b'Z' || next == b'z' {
                if !current.is_empty() {
                    push(&mut current, subpath_start, &mut total)?;
                    subpaths.push(std::mem::take(&mut current));
                }
                point = subpath_start;
                command = None;
                last_cubic_control = None;
                last_quad_control = None;
                continue;
            }
        }
        let Some(cmd) = command else {
            return Err(SvgImportError::Malformed);
        };
        let relative = cmd.is_ascii_lowercase();
        let base = if relative { point } else { (0.0, 0.0) };
        let read_point = |scanner: &mut Scanner<'_>| -> Result<Pt, SvgImportError> {
            let x = scanner.number().ok_or(SvgImportError::Malformed)?;
            let y = scanner.number().ok_or(SvgImportError::Malformed)?;
            Ok((base.0 + x, base.1 + y))
        };
        match cmd.to_ascii_uppercase() {
            b'M' => {
                let next_point = read_point(&mut scanner)?;
                if !current.is_empty() {
                    subpaths.push(std::mem::take(&mut current));
                }
                point = next_point;
                subpath_start = point;
                push(&mut current, point, &mut total)?;
                // Further coordinate pairs are implicit lineto.
                command = Some(if relative { b'l' } else { b'L' });
                last_cubic_control = None;
                last_quad_control = None;
            }
            b'L' => {
                point = read_point(&mut scanner)?;
                push(&mut current, point, &mut total)?;
                last_cubic_control = None;
                last_quad_control = None;
            }
            b'H' => {
                let x = scanner.number().ok_or(SvgImportError::Malformed)?;
                point.0 = base.0 + x;
                push(&mut current, point, &mut total)?;
                last_cubic_control = None;
                last_quad_control = None;
            }
            b'V' => {
                let y = scanner.number().ok_or(SvgImportError::Malformed)?;
                point.1 = base.1 + y;
                push(&mut current, point, &mut total)?;
                last_cubic_control = None;
                last_quad_control = None;
            }
            b'C' | b'S' => {
                let control1 = if cmd.eq_ignore_ascii_case(&b'C') {
                    read_point(&mut scanner)?
                } else {
                    last_cubic_control.map_or(point, |control| {
                        (2.0 * point.0 - control.0, 2.0 * point.1 - control.1)
                    })
                };
                let control2 = read_point(&mut scanner)?;
                let end = read_point(&mut scanner)?;
                flatten_cubic(point, control1, control2, end, tolerance, 0, &mut |next| {
                    push(&mut current, next, &mut total)
                })?;
                point = end;
                last_cubic_control = Some(control2);
                last_quad_control = None;
            }
            b'Q' | b'T' => {
                let control = if cmd.eq_ignore_ascii_case(&b'Q') {
                    read_point(&mut scanner)?
                } else {
                    last_quad_control.map_or(point, |control| {
                        (2.0 * point.0 - control.0, 2.0 * point.1 - control.1)
                    })
                };
                let end = read_point(&mut scanner)?;
                flatten_quad(point, control, end, tolerance, 0, &mut |next| {
                    push(&mut current, next, &mut total)
                })?;
                point = end;
                last_quad_control = Some(control);
                last_cubic_control = None;
            }
            b'A' => {
                let rx = scanner.number().ok_or(SvgImportError::Malformed)?;
                let ry = scanner.number().ok_or(SvgImportError::Malformed)?;
                let rotation = scanner.number().ok_or(SvgImportError::Malformed)?;
                let large_arc = scanner.flag().ok_or(SvgImportError::Malformed)?;
                let sweep = scanner.flag().ok_or(SvgImportError::Malformed)?;
                let end = read_point(&mut scanner)?;
                flatten_arc(
                    point,
                    rx,
                    ry,
                    rotation,
                    large_arc,
                    sweep,
                    end,
                    tolerance,
                    &mut |next| push(&mut current, next, &mut total),
                )?;
                point = end;
                last_cubic_control = None;
                last_quad_control = None;
            }
            _ => return Err(SvgImportError::Malformed),
        }
    }
    if !current.is_empty() {
        subpaths.push(current);
    }
    Ok(subpaths)
}

fn flatten_cubic(
    p0: Pt,
    p1: Pt,
    p2: Pt,
    p3: Pt,
    tolerance: f64,
    depth: u32,
    emit: &mut dyn FnMut(Pt) -> Result<(), SvgImportError>,
) -> Result<(), SvgImportError> {
    let flatness = point_line_distance(p1, p0, p3).max(point_line_distance(p2, p0, p3));
    if depth >= 20 || flatness <= tolerance {
        return emit(p3);
    }
    let midpoint = |a: Pt, b: Pt| (f64::midpoint(a.0, b.0), f64::midpoint(a.1, b.1));
    let p01 = midpoint(p0, p1);
    let p12 = midpoint(p1, p2);
    let p23 = midpoint(p2, p3);
    let left_inner = midpoint(p01, p12);
    let right_inner = midpoint(p12, p23);
    let centre = midpoint(left_inner, right_inner);
    flatten_cubic(p0, p01, left_inner, centre, tolerance, depth + 1, emit)?;
    flatten_cubic(centre, right_inner, p23, p3, tolerance, depth + 1, emit)
}

fn flatten_quad(
    p0: Pt,
    p1: Pt,
    p2: Pt,
    tolerance: f64,
    depth: u32,
    emit: &mut dyn FnMut(Pt) -> Result<(), SvgImportError>,
) -> Result<(), SvgImportError> {
    if depth >= 20 || point_line_distance(p1, p0, p2) <= tolerance {
        return emit(p2);
    }
    let midpoint = |a: Pt, b: Pt| (f64::midpoint(a.0, b.0), f64::midpoint(a.1, b.1));
    let p01 = midpoint(p0, p1);
    let p12 = midpoint(p1, p2);
    let centre = midpoint(p01, p12);
    flatten_quad(p0, p01, centre, tolerance, depth + 1, emit)?;
    flatten_quad(centre, p12, p2, tolerance, depth + 1, emit)
}

fn point_line_distance(point: Pt, from: Pt, to: Pt) -> f64 {
    let (dx, dy) = (to.0 - from.0, to.1 - from.1);
    let length = dx.hypot(dy);
    if length <= f64::EPSILON {
        return (point.0 - from.0).hypot(point.1 - from.1);
    }
    ((point.0 - from.0) * dy - (point.1 - from.1) * dx).abs() / length
}

/// SVG endpoint-parameterised arc (spec F.6.5), flattened
/// by angular step so the chord error stays near
/// `tolerance`.
#[expect(clippy::too_many_arguments)]
fn flatten_arc(
    from: Pt,
    rx: f64,
    ry: f64,
    rotation_degrees: f64,
    large_arc: bool,
    sweep: bool,
    to: Pt,
    tolerance: f64,
    emit: &mut dyn FnMut(Pt) -> Result<(), SvgImportError>,
) -> Result<(), SvgImportError> {
    if from == to {
        return Ok(());
    }
    let mut rx = rx.abs();
    let mut ry = ry.abs();
    if rx <= f64::EPSILON || ry <= f64::EPSILON {
        return emit(to);
    }
    let phi = rotation_degrees.to_radians();
    let (sin_phi, cos_phi) = phi.sin_cos();
    let half = ((from.0 - to.0) / 2.0, (from.1 - to.1) / 2.0);
    let prime = (
        cos_phi * half.0 + sin_phi * half.1,
        -sin_phi * half.0 + cos_phi * half.1,
    );
    let lambda = (prime.0 * prime.0) / (rx * rx) + (prime.1 * prime.1) / (ry * ry);
    if lambda > 1.0 {
        let scale = lambda.sqrt();
        rx *= scale;
        ry *= scale;
    }
    let numerator = rx * rx * ry * ry - rx * rx * prime.1 * prime.1 - ry * ry * prime.0 * prime.0;
    let denominator = rx * rx * prime.1 * prime.1 + ry * ry * prime.0 * prime.0;
    let factor =
        (numerator / denominator).max(0.0).sqrt() * if large_arc == sweep { -1.0 } else { 1.0 };
    let centre_prime = (factor * rx * prime.1 / ry, -factor * ry * prime.0 / rx);
    let centre = (
        cos_phi * centre_prime.0 - sin_phi * centre_prime.1 + f64::midpoint(from.0, to.0),
        sin_phi * centre_prime.0 + cos_phi * centre_prime.1 + f64::midpoint(from.1, to.1),
    );
    let angle = |point: Pt| -> f64 {
        let dx = (point.0 - centre_prime.0) / rx;
        let dy = (point.1 - centre_prime.1) / ry;
        dy.atan2(dx)
    };
    let start = angle(prime);
    let end = angle((-prime.0, -prime.1));
    let mut delta = end - start;
    if sweep && delta < 0.0 {
        delta += std::f64::consts::TAU;
    }
    if !sweep && delta > 0.0 {
        delta -= std::f64::consts::TAU;
    }
    let radius = rx.max(ry);
    let step_angle = (2.0 * (1.0 - tolerance / radius).clamp(-1.0, 1.0).acos()).max(0.01);
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let steps = ((delta.abs() / step_angle).ceil() as usize).clamp(2, 4096);
    for step in 1..=steps {
        #[expect(clippy::cast_precision_loss)]
        let theta = start + delta * step as f64 / steps as f64;
        let local = (rx * theta.cos(), ry * theta.sin());
        emit((
            cos_phi * local.0 - sin_phi * local.1 + centre.0,
            sin_phi * local.0 + cos_phi * local.1 + centre.1,
        ))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::whiteboard_export_app::render_svg;
    use aether_messaging::whiteboard::{CanvasBoard, CanvasOp};
    use uuid::Uuid;

    #[test]
    fn own_export_round_trips_without_paper_border() {
        let mut board = CanvasBoard::default();
        for (index, (color, width, points)) in [
            (0x11_1822, 60, vec![[0, 0], [5000, 5000], [10000, 0]]),
            (0x00_D0_9C, 30, vec![[100, 9000], [9000, 9000]]),
        ]
        .into_iter()
        .enumerate()
        {
            board.apply(
                "alice",
                &CanvasOp::Segment {
                    conversation_id: Uuid::nil(),
                    stroke_id: Uuid::new_v4(),
                    author: "alice".to_string(),
                    epoch: 0,
                    color,
                    width,
                    segment: 0,
                    points,
                    started_millis: 1000 + index as u64,
                },
            );
        }
        let imported = parse_svg_import(&render_svg(&board)).expect("round trip");
        assert_eq!(imported.strokes.len(), 2, "paper rect must not import");
        assert_eq!(imported.skipped, 0);
        assert_eq!(imported.strokes[0].color, 0x11_1822);
        assert_eq!(imported.strokes[0].width, 60);
        assert_eq!(imported.strokes[0].points.first(), Some(&[0, 0]));
        assert_eq!(imported.strokes[1].color, 0x00_D0_9C);
        assert_eq!(imported.strokes[1].width, 30);
    }

    #[test]
    fn path_curves_relative_arc_and_close() {
        let svg = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">
            <path d="M10 10 h80 v80 h-80 Z" fill="none" stroke="#2c6bed" stroke-width="2"/>
            <path d="M10 90 C 30 10, 70 10, 90 90" fill="none" stroke="red"/>
            <path d="M20 50 A 30 30 0 0 1 80 50" fill="none" stroke="rgb(0,208,156)"/>
            <path d="M10 10 q40 -20 80 0 t-80 20" fill="none" stroke="#fb8c00"/>
        </svg>"##;
        let imported = parse_svg_import(svg).expect("parse");
        assert_eq!(imported.strokes.len(), 4);
        // Closed square returns to its start, fitted to board.
        let square = &imported.strokes[0];
        assert_eq!(square.points.first(), Some(&[1000, 1000]));
        assert_eq!(square.points.last(), square.points.first());
        assert_eq!(square.width, 200);
        // Curves flatten to many points, endpoints exact.
        assert!(imported.strokes[1].points.len() > 8);
        assert_eq!(imported.strokes[1].color, 0xFF_0000);
        // Arc bulges above its chord (sweep=1, left to right).
        let arc = &imported.strokes[2];
        assert!(arc.points.iter().any(|point| point[1] < 2500));
        assert_eq!(arc.color, 0x00_D0_9C);
    }

    #[test]
    fn shapes_transforms_inheritance_and_fill_outline() {
        let svg = r##"<svg viewBox="0 0 200 100">
            <g transform="translate(100 0)" stroke="#111822" stroke-width="4">
              <circle cx="50" cy="50" r="40" fill="none"/>
            </g>
            <rect x="10" y="10" width="80" height="80" rx="10" fill="#8e24aa"/>
            <polygon points="0,100 50,0 100,100" style="fill:none;stroke:teal;stroke-width:2"/>
        </svg>"##;
        let imported = parse_svg_import(svg).expect("parse");
        assert_eq!(imported.strokes.len(), 3);
        // 200x100 viewBox fits width, centred vertically:
        // circle centre (150,50) -> (7500, 5000).
        let circle = &imported.strokes[0];
        assert!(circle.points.iter().all(|p| p[0] >= 5000));
        assert_eq!(circle.width, 200);
        // Filled rect imports as outline in fill colour.
        assert_eq!(imported.strokes[1].color, 0x8E_24AA);
        assert_eq!(
            imported.strokes[1].points.first(),
            imported.strokes[1].points.last()
        );
        assert_eq!(imported.strokes[2].color, 0x00_8080);
    }

    #[test]
    fn unsafe_and_unsupported_never_execute_or_fetch() {
        let doctype = r#"<?xml version="1.0"?>
            <!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            <svg viewBox="0 0 10 10"><path d="M0 0 L10 10" stroke="red"/></svg>"#;
        assert_eq!(parse_svg_import(doctype), Err(SvgImportError::Unsafe));
        let svg = r##"<svg viewBox="0 0 100 100">
            <script>alert(1)</script>
            <image href="https://example.invalid/x.png" width="100" height="100"/>
            <use href="#elsewhere"/>
            <text x="10" y="10">hello</text>
            <path d="M0 0 L100 100" stroke="black" fill="none"/>
        </svg>"##;
        let imported = parse_svg_import(svg).expect("parse");
        assert_eq!(imported.strokes.len(), 1);
        assert_eq!(imported.skipped, 4);
        assert_eq!(
            parse_svg_import("<html><body>hi</body></html>"),
            Err(SvgImportError::NotSvg)
        );
        assert_eq!(
            parse_svg_import(r#"<svg viewBox="0 0 10 10"></svg>"#),
            Err(SvgImportError::Empty)
        );
        assert_eq!(
            parse_svg_import(r#"<svg viewBox="0 0 10 10"><path d="M0" stroke="red"/></svg>"#),
            Err(SvgImportError::Malformed)
        );
    }

    #[test]
    fn opacity_blends_and_hidden_skips() {
        let svg = r##"<svg viewBox="0 0 100 100">
            <path d="M0 0 L100 0" stroke="#000000" stroke-opacity="0.5" fill="none"/>
            <g display="none"><path d="M0 50 L100 50" stroke="red"/></g>
            <path d="M0 100 L100 100" stroke="rgba(255,0,0,0.5)" fill="none"/>
        </svg>"##;
        let imported = parse_svg_import(svg).expect("parse");
        assert_eq!(imported.strokes.len(), 2);
        assert_eq!(imported.strokes[0].color, 0x80_8080);
        assert_eq!(imported.strokes[1].color, 0xFF_8080);
    }
}
