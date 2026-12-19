//! Collaborative canvas / shared whiteboard (innovation).
//!
//! One board per conversation. Every stroke, erase and clear
//! travels as a ratchet-encrypted custom frame (kind
//! [`CANVAS_FRAME_KIND`]) over each member's 1:1 ratchet —
//! the same fan-out path as a poll vote or a typing action.
//! There is no plaintext canvas path and no server: the
//! board is a small CRDT every member converges on.
//!
//! Convergence rules (no coordinator, no fixed limits —
//! Jami-style unlimited: boards, strokes and points are
//! never count-capped; only the transport frame size is
//! chunked, see [`POINTS_PER_SEGMENT`]):
//! - A stroke is identified by a random id and carries the
//!   epoch it was drawn in. Points arrive in numbered
//!   segments, so a long stroke is many frames, applied
//!   idempotently in any order.
//! - Erasing a stroke records a tombstone. A tombstoned
//!   stroke never reappears, even if its segments arrive
//!   after the erase (add-wins would resurrect drawings a
//!   member deliberately removed).
//! - Clearing bumps the epoch. Strokes from an older epoch
//!   are dropped whenever they arrive, so a clear wins over
//!   concurrent in-flight strokes from before it; strokes
//!   drawn after seeing the clear carry the new epoch and
//!   survive. Two concurrent clears converge on the higher
//!   epoch.
//! - A member who was offline (or just joined) asks for a
//!   snapshot; any member answers with the full board as
//!   bounded snapshot chunks (see
//!   [`SNAPSHOT_POINTS_PER_CHUNK`]) and the requester
//!   merges each chunk as it arrives (union of strokes
//!   and tombstones at the highest epoch). A board of any
//!   size is simply more chunks — never one oversized
//!   frame, never refused. Merging is idempotent and
//!   commutative, so chunks may arrive in any order, be
//!   duplicated, or interleave with live ops.
//!
//! - An inserted image is a first-class item too: its
//!   bytes (metadata-stripped by the inserting app) travel
//!   in numbered base64 pieces with a BLAKE3 digest of the
//!   whole file, so pieces apply idempotently in any order
//!   and the image renders only once every piece is present
//!   and the digest verifies — a partial or corrupted image
//!   is a labelled placeholder, never a broken picture.
//!   Image size and count are unlimited (more pieces, more
//!   snapshot chunks); only the piece frame is bounded.
//!
//! Coordinates are normalised to `0..=10000` on both axes,
//! so the same board renders identically on a 360px phone
//! and a desktop window. Width is in the same normalised
//! units (100 = 1% of board width).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::envelope::CustomFrame;
use crate::{MessagingError, Result};

/// Custom-frame kind for every whiteboard frame.
pub const CANVAS_FRAME_KIND: &str = "whiteboard";
/// Capability id advertised for this feature.
pub const CANVAS_CAPABILITY: &str = "whiteboard";
/// Normalised coordinate bound (both axes, inclusive).
pub const CANVAS_COORD_MAX: i32 = 10_000;
/// Points carried by one segment frame. This is a
/// transport chunk size, not a feature limit: a stroke of
/// any length is simply more segments.
pub const POINTS_PER_SEGMENT: usize = 256;
/// Widest stroke width, normalised units (5% of board).
pub const CANVAS_WIDTH_MAX: u32 = 500;
/// Stroke transform scale bounds, permille (1000 = drawn
/// size). The board is the physical bound: a resize step
/// is clamped so the transformed bounding box fits it, so
/// these only refuse forged transforms that would make
/// render arithmetic meaningless — never a legitimate
/// move/resize (100x a board-filling stroke is already
/// clamped far below the top by the fit rule).
pub const CANVAS_STROKE_SCALE_MIN_PERMILLE: u32 = 1;
/// See [`CANVAS_STROKE_SCALE_MIN_PERMILLE`].
pub const CANVAS_STROKE_SCALE_MAX_PERMILLE: u32 = 100_000;
/// Points carried by one snapshot chunk frame. A transport
/// chunk size, not a feature limit: a board of any size is
/// more chunks. At ~14 JSON bytes per point plus stroke
/// metadata this keeps every snapshot frame well under
/// 64 KiB, far inside the ratchet frame bound.
pub const SNAPSHOT_POINTS_PER_CHUNK: usize = 2048;
/// Tombstone ids carried by one snapshot chunk frame.
pub const SNAPSHOT_TOMBSTONES_PER_CHUNK: usize = 512;
/// Shapes carried by one snapshot chunk frame. A shape is
/// one small geometry record, so this keeps frames bounded
/// while board shape count stays unlimited (more chunks).
pub const SNAPSHOT_SHAPES_PER_CHUNK: usize = 160;
/// Characters carried by one text piece frame. A transport
/// chunk size, not a feature limit: a text label of any
/// length is simply more pieces (like stroke segments).
pub const TEXT_CHARS_PER_PIECE: usize = 1024;
/// Text characters carried by one snapshot chunk frame.
pub const SNAPSHOT_TEXT_CHARS_PER_CHUNK: usize = 4096;
/// Raw image bytes carried by one piece frame (32 KiB of
/// base64 on the wire). A transport chunk size, not a
/// feature limit: an image of any size is more pieces.
pub const IMAGE_BYTES_PER_PIECE: usize = 24_576;
/// Base64 image characters carried by one snapshot chunk
/// frame (one full piece). A transport chunk size, not a
/// feature limit: a board of any size is more chunks.
pub const SNAPSHOT_IMAGE_CHARS_PER_CHUNK: usize = 32_768;
/// Z-order entries carried by one snapshot chunk frame.
pub const SNAPSHOT_Z_ORDERS_PER_CHUNK: usize = 256;
/// Longest fractional z-key accepted on the wire. An
/// anti-DoS frame bound, not a layer cap: bring-to-front /
/// send-to-back renormalise to a two-element key, so any
/// item can always be re-layered however deep its key grew
/// from repeated one-step moves between the same pair.
pub const CANVAS_Z_KEY_MAX_LEN: usize = 128;
/// Full turn in millidegrees. Item rotation is stored
/// normalised to `0..CANVAS_ROTATION_FULL_MILLIDEGREES`;
/// the wire accepts one turn either way and normalises,
/// anything beyond refuses as forged.
pub const CANVAS_ROTATION_FULL_MILLIDEGREES: i32 = 360_000;
/// Rotation entries carried by one snapshot chunk frame.
pub const SNAPSHOT_ROTATIONS_PER_CHUNK: usize = 256;
/// Image-crop entries carried by one snapshot chunk frame.
pub const SNAPSHOT_IMAGE_CROPS_PER_CHUNK: usize = 256;
/// Smallest crop window edge, permille of the source
/// image (5%): below this a crop is a sliver nobody can
/// see or un-crop, so wire crops under it refuse as
/// forged. A visibility bound, not a size cap — the
/// window may cover anything from this to the full image.
pub const CANVAS_IMAGE_CROP_MIN_PERMILLE: u32 = 50;
/// One crop-button step: each side moves this many
/// permille (5% of the source) per tap.
pub const CANVAS_IMAGE_CROP_STEP_PERMILLE: u32 = 50;
/// Smallest/largest text size, normalised units (100 = 1%
/// of board width). The top is the board itself — a
/// physical bound, not a feature cap.
pub const CANVAS_TEXT_SIZE_MIN: u32 = 10;
/// See [`CANVAS_TEXT_SIZE_MIN`].
pub const CANVAS_TEXT_SIZE_MAX: u32 = 10_000;

/// One normalised point, `0..=CANVAS_COORD_MAX` per axis.
pub type CanvasPoint = [i32; 2];

/// Deserialise a `BTreeMap<u32, V>` from JSON object keys.
/// Plain derive works standalone, but `CanvasOp` is an
/// internally-tagged enum: serde buffers its content and
/// integer map keys then arrive as strings and fail
/// (`invalid type: string "0", expected u32`) — which
/// made every snapshot frame unparseable on receipt.
/// Parsing the string keys explicitly fixes the wire
/// without changing it (JSON keys were strings already).
fn de_u32_map<'de, D, V>(deserializer: D) -> std::result::Result<BTreeMap<u32, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    let raw = BTreeMap::<String, V>::deserialize(deserializer)?;
    raw.into_iter()
        .map(|(key, value)| {
            key.parse::<u32>()
                .map(|index| (index, value))
                .map_err(serde::de::Error::custom)
        })
        .collect()
}

/// One stroke on a board. Segments keyed by segment index
/// so out-of-order delivery still renders in draw order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasStroke {
    /// Stroke id (random, chosen by the author).
    pub id: Uuid,
    /// Author peer id. Only the author may erase it.
    pub author: String,
    /// Epoch the stroke was drawn in.
    pub epoch: u64,
    /// Stroke colour, `0xRRGGBB`.
    pub color: u32,
    /// Stroke width, normalised units.
    pub width: u32,
    /// Point segments by segment index, in drawn
    /// (untransformed) coordinates: a move/resize never
    /// rewrites points, it sets the affine transform
    /// below, so segments arriving after the transform
    /// land already moved and one frame carries the whole
    /// transform however long the stroke is.
    #[serde(deserialize_with = "de_u32_map")]
    pub segments: BTreeMap<u32, Vec<CanvasPoint>>,
    /// Unix millis the stroke started (render order).
    pub started_millis: u64,
    /// Unix millis of the newest applied move/resize
    /// (0 = never moved). Last-writer-wins key with a
    /// deterministic (anchor, offset, scale) tie-break,
    /// so concurrent transforms converge on every member.
    /// Defaulted so boards/snapshots from before stroke
    /// transform still load.
    #[serde(default)]
    pub transform_millis: u64,
    /// Raw-coordinate anchor the scale pivots on (the
    /// drawn bounding-box centre at first transform).
    #[serde(default)]
    pub transform_anchor: CanvasPoint,
    /// Translation applied after scaling, normalised
    /// units (may be negative).
    #[serde(default)]
    pub transform_offset: CanvasPoint,
    /// Uniform scale, permille (1000 = drawn size).
    #[serde(default = "default_stroke_scale_permille")]
    pub transform_scale_permille: u32,
    /// Rotation about the item centre, millidegrees
    /// clockwise, normalised `0..360000` (0 = unrotated).
    /// A separate last-writer-wins register from the
    /// move/resize transform, so an older build's move
    /// never silently un-rotates the item. Defaulted so
    /// boards/snapshots from before rotation still load.
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub rotation_millidegrees: i32,
    /// Unix millis of the newest applied rotation
    /// (0 = never rotated). LWW key, tie-broken by the
    /// angle itself.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub rotation_millis: u64,
}

fn default_stroke_scale_permille() -> u32 {
    1000
}

/// Serde skip for default rotation fields, so an
/// unrotated item serialises exactly as before rotation
/// existed (snapshot frame sizes unchanged).
fn is_zero_i32(value: &i32) -> bool {
    *value == 0
}

/// See [`is_zero_i32`].
fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

impl Default for CanvasStroke {
    fn default() -> Self {
        Self {
            id: Uuid::nil(),
            author: String::new(),
            epoch: 0,
            color: 0,
            width: 0,
            segments: BTreeMap::new(),
            started_millis: 0,
            transform_millis: 0,
            transform_anchor: [0, 0],
            transform_offset: [0, 0],
            transform_scale_permille: default_stroke_scale_permille(),
            rotation_millidegrees: 0,
            rotation_millis: 0,
        }
    }
}

impl CanvasStroke {
    /// The current transform as a value (author included,
    /// so pending/snapshot comparisons share one key).
    #[must_use]
    pub fn transform(&self) -> CanvasStrokeTransform {
        CanvasStrokeTransform {
            author: self.author.clone(),
            anchor: self.transform_anchor,
            offset: self.transform_offset,
            scale_permille: self.effective_scale_permille(),
            transform_millis: self.transform_millis,
        }
    }

    /// Scale actually rendered: a zero stored scale (a
    /// hand-built or pre-transform record) means drawn
    /// size, never a collapsed stroke.
    #[must_use]
    pub fn effective_scale_permille(&self) -> u32 {
        if self.transform_scale_permille == 0 {
            default_stroke_scale_permille()
        } else {
            self.transform_scale_permille
        }
    }

    /// Width actually painted: the drawn width scaled
    /// with the stroke, clamped to the board width bound
    /// so a forged scale cannot paint over the whole
    /// board with one dot.
    #[must_use]
    pub fn effective_width(&self) -> u32 {
        let scaled = u64::from(self.width) * u64::from(self.effective_scale_permille()) / 1000;
        u32::try_from(scaled)
            .unwrap_or(CANVAS_WIDTH_MAX)
            .clamp(1, CANVAS_WIDTH_MAX)
    }

    /// One drawn point under the current transform:
    /// scaled about the anchor, translated, clamped to
    /// the board. Deterministic integer rounding, so
    /// every member renders the identical stroke.
    #[must_use]
    pub fn transformed_point(&self, point: CanvasPoint) -> CanvasPoint {
        let scale = i64::from(self.effective_scale_permille());
        let axis = |value: i32, anchor: i32, offset: i32| {
            let scaled = div_round((i64::from(value) - i64::from(anchor)) * scale, 1000);
            let out = i64::from(anchor) + scaled + i64::from(offset);
            i32::try_from(out.clamp(0, i64::from(CANVAS_COORD_MAX))).unwrap_or(0)
        };
        [
            axis(point[0], self.transform_anchor[0], self.transform_offset[0]),
            axis(point[1], self.transform_anchor[1], self.transform_offset[1]),
        ]
    }

    /// Rotation pivot: centre of the move/resize
    /// transformed (unrotated) bounding box, so rotating
    /// never moves the pivot itself.
    #[must_use]
    pub fn centre(&self) -> Option<[f64; 2]> {
        let (min, max) = self.unrotated_bounds()?;
        Some(box_centre(min, max))
    }

    /// All points in draw order, under the current
    /// transform and rotation — what every renderer
    /// (screen, PNG, SVG) and hit-test sees.
    #[must_use]
    pub fn points(&self) -> Vec<CanvasPoint> {
        let centre = self.centre();
        self.segments
            .values()
            .flat_map(|s| s.iter().map(|point| self.transformed_point(*point)))
            .map(|point| match centre {
                Some(centre) if self.rotation_millidegrees != 0 => {
                    rotated_point(point, centre, self.rotation_millidegrees)
                }
                _ => point,
            })
            .collect()
    }

    /// Drawn (untransformed) bounding box, if any point
    /// has arrived.
    #[must_use]
    pub fn raw_bounds(&self) -> Option<(CanvasPoint, CanvasPoint)> {
        let mut bounds: Option<(CanvasPoint, CanvasPoint)> = None;
        for point in self.segments.values().flat_map(|s| s.iter()) {
            bounds = Some(match bounds {
                None => (*point, *point),
                Some((min, max)) => (
                    [min[0].min(point[0]), min[1].min(point[1])],
                    [max[0].max(point[0]), max[1].max(point[1])],
                ),
            });
        }
        bounds
    }

    /// Move/resize transformed (unrotated) bounding box.
    /// The transform is uniform scale + translation, so
    /// transforming the drawn corners bounds every
    /// transformed point.
    #[must_use]
    pub fn unrotated_bounds(&self) -> Option<(CanvasPoint, CanvasPoint)> {
        let (min, max) = self.raw_bounds()?;
        let (a, b) = (self.transformed_point(min), self.transformed_point(max));
        Some((
            [a[0].min(b[0]), a[1].min(b[1])],
            [a[0].max(b[0]), a[1].max(b[1])],
        ))
    }

    /// Bounding box as rendered (rotation included), if
    /// any point has arrived.
    #[must_use]
    pub fn bounds(&self) -> Option<(CanvasPoint, CanvasPoint)> {
        if self.rotation_millidegrees == 0 {
            return self.unrotated_bounds();
        }
        let mut bounds: Option<(CanvasPoint, CanvasPoint)> = None;
        for point in self.points() {
            bounds = Some(match bounds {
                None => (point, point),
                Some((min, max)) => (
                    [min[0].min(point[0]), min[1].min(point[1])],
                    [max[0].max(point[0]), max[1].max(point[1])],
                ),
            });
        }
        bounds
    }

    /// SVG-style path commands in normalised coordinates,
    /// for the UI `Path` element (viewbox 0 0 10000 10000).
    /// A single point renders as a dot (zero-length line
    /// with round caps in the UI).
    #[must_use]
    pub fn path_commands(&self) -> String {
        use std::fmt::Write as _;
        let points = self.points();
        let mut out = String::new();
        for (index, [x, y]) in points.iter().enumerate() {
            if index == 0 {
                let _ = write!(out, "M {x} {y}");
            } else {
                let _ = write!(out, " L {x} {y}");
            }
        }
        if points.len() == 1 {
            let [x, y] = points[0];
            let _ = write!(out, " L {x} {y}");
        }
        out
    }
}

/// Integer division rounding half away from zero, so
/// transform arithmetic is deterministic and symmetric
/// for negative deltas on every member.
fn div_round(numerator: i64, denominator: i64) -> i64 {
    if numerator >= 0 {
        (numerator + denominator / 2) / denominator
    } else {
        (numerator - denominator / 2) / denominator
    }
}

/// Normalise an angle to `0..360000` millidegrees.
#[must_use]
pub fn normalize_rotation_millidegrees(millidegrees: i32) -> i32 {
    millidegrees.rem_euclid(CANVAS_ROTATION_FULL_MILLIDEGREES)
}

/// Whether a wire rotation is well-formed: within one
/// turn either way (normalised on apply). Refuses forged
/// angles only; every legitimate rotation passes.
#[must_use]
pub fn canvas_rotation_ok(millidegrees: i32) -> bool {
    (-CANVAS_ROTATION_FULL_MILLIDEGREES..=CANVAS_ROTATION_FULL_MILLIDEGREES).contains(&millidegrees)
}

/// Rotate `point` about `centre` by `millidegrees`
/// clockwise (screen coordinates, y down), clamped to
/// the board. Deterministic rounding, so every member
/// renders the identical item; a rotated corner past the
/// board edge clips at the edge like every other
/// transform here.
#[must_use]
pub fn rotated_point(point: CanvasPoint, centre: [f64; 2], millidegrees: i32) -> CanvasPoint {
    let out = rotated_point_unclamped(point, centre, millidegrees);
    [
        out[0].clamp(0, CANVAS_COORD_MAX),
        out[1].clamp(0, CANVAS_COORD_MAX),
    ]
}

/// [`rotated_point`] without the board clamp, for
/// bounding-box arithmetic that must see the overhang.
#[must_use]
pub fn rotated_point_unclamped(
    point: CanvasPoint,
    centre: [f64; 2],
    millidegrees: i32,
) -> CanvasPoint {
    let angle = f64::from(normalize_rotation_millidegrees(millidegrees)).to_radians() / 1000.0;
    let (sin, cos) = angle.sin_cos();
    let dx = f64::from(point[0]) - centre[0];
    let dy = f64::from(point[1]) - centre[1];
    #[expect(clippy::cast_possible_truncation)]
    [
        (centre[0] + dx * cos - dy * sin).round() as i32,
        (centre[1] + dx * sin + dy * cos).round() as i32,
    ]
}

/// Inverse of [`rotated_point`]: where a board tap lands
/// in an item's unrotated frame, for hit-testing a
/// rotated item with its axis-aligned geometry.
#[must_use]
pub fn unrotated_point(point: CanvasPoint, centre: [f64; 2], millidegrees: i32) -> CanvasPoint {
    rotated_point_unclamped(point, centre, -millidegrees)
}

/// Centre of an axis-aligned box, for rotation pivots.
#[must_use]
pub fn box_centre(start: CanvasPoint, end: CanvasPoint) -> [f64; 2] {
    [
        f64::from(start[0] + end[0]) / 2.0,
        f64::from(start[1] + end[1]) / 2.0,
    ]
}

/// Approximate rendered size of a text label
/// (`width`, `height`) in normalised units: ~0.6em per
/// char on the longest line, 1.2em per line. The one
/// estimate hit-testing, the rotation pivot and the
/// on-screen box all share, so they never disagree
/// about where the label is. Rendering only — never on
/// the wire.
#[must_use]
pub fn canvas_text_box_size(text: &CanvasText) -> (i64, i64) {
    let label = text.text();
    let lines = label.lines().count().max(1);
    let chars = label
        .lines()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(1);
    (
        i64::from(text.size) * 3 * i64::try_from(chars).unwrap_or(1) / 5,
        i64::from(text.size) * 6 * i64::try_from(lines).unwrap_or(1) / 5,
    )
}

/// Rotation pivot of a text label: centre of its
/// approximate rendered box.
#[must_use]
pub fn canvas_text_centre(text: &CanvasText) -> [f64; 2] {
    let (width, height) = canvas_text_box_size(text);
    #[expect(clippy::cast_precision_loss)]
    [
        f64::from(text.position[0]) + width as f64 / 2.0,
        f64::from(text.position[1]) + height as f64 / 2.0,
    ]
}

/// One item's rotation register: the angle plus its
/// last-writer-wins stamp. Held on the board when it
/// arrives before its item (author must match when the
/// item lands), so rotate-before-item delivery
/// converges instead of dropping the rotation. Separate
/// from the move/resize transform register, so the two
/// never rewind each other.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasRotation {
    /// Author peer id (must equal the item author).
    pub author: String,
    /// Angle, millidegrees clockwise, normalised.
    pub millidegrees: i32,
    /// Unix millis the rotation was made (LWW key).
    pub rotation_millis: u64,
}

impl CanvasRotation {
    /// Deterministic ordering key: newest wins; equal
    /// millis break by the angle so concurrent rotations
    /// converge in any delivery order.
    fn key(&self) -> (u64, i32) {
        (self.rotation_millis, self.millidegrees)
    }
}

/// One rotation entry in a snapshot chunk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasRotationEntry {
    /// Item the rotation belongs to.
    pub item_id: Uuid,
    /// Author peer id (must equal the item author).
    pub author: String,
    /// Angle, millidegrees clockwise, normalised.
    pub millidegrees: i32,
    /// Unix millis the rotation was made (LWW key).
    pub rotation_millis: u64,
}

/// Visible window of an inserted image, in permille of
/// the source pixels (`0..=1000` per edge): the full
/// image is `0,0,1000,1000`. Cropping never touches the
/// bytes — every member keeps the whole verified file
/// and renders only this window stretched over the
/// placement box, so un-cropping is lossless and a crop
/// frame is tiny however large the image is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasImageCrop {
    /// Left edge, permille of source width.
    pub left: u32,
    /// Top edge, permille of source height.
    pub top: u32,
    /// Right edge, permille of source width.
    pub right: u32,
    /// Bottom edge, permille of source height.
    pub bottom: u32,
}

impl Default for CanvasImageCrop {
    fn default() -> Self {
        Self::FULL
    }
}

impl CanvasImageCrop {
    /// The whole image, uncropped.
    pub const FULL: Self = Self {
        left: 0,
        top: 0,
        right: 1000,
        bottom: 1000,
    };

    /// Whether this window shows the whole image.
    #[must_use]
    pub fn is_full(self) -> bool {
        self == Self::FULL
    }

    /// Window width, permille of source width.
    #[must_use]
    pub fn width_permille(self) -> u32 {
        self.right.saturating_sub(self.left)
    }

    /// Window height, permille of source height.
    #[must_use]
    pub fn height_permille(self) -> u32 {
        self.bottom.saturating_sub(self.top)
    }

    /// Deterministic ordering key parts (after the LWW
    /// stamp): concurrent crops converge in any order.
    fn key(self) -> (u32, u32, u32, u32) {
        (self.left, self.top, self.right, self.bottom)
    }
}

/// Whether a wire crop window is well-formed: edges on
/// the source, window at least the minimum visible size.
#[must_use]
pub fn canvas_image_crop_ok(crop: CanvasImageCrop) -> bool {
    crop.left < crop.right
        && crop.top < crop.bottom
        && crop.right <= 1000
        && crop.bottom <= 1000
        && crop.width_permille() >= CANVAS_IMAGE_CROP_MIN_PERMILLE
        && crop.height_permille() >= CANVAS_IMAGE_CROP_MIN_PERMILLE
}

/// Step a crop window one button tap: `direction > 0`
/// insets every side (crop tighter, clamped at the
/// minimum window, centred), `< 0` outsets toward the
/// full image, `0` resets to full. `None` when the step
/// changes nothing (already tightest/full), so the app
/// sends no no-op frame.
#[must_use]
pub fn stepped_image_crop(crop: CanvasImageCrop, direction: i32) -> Option<CanvasImageCrop> {
    if !canvas_image_crop_ok(crop) {
        return None;
    }
    let step = CANVAS_IMAGE_CROP_STEP_PERMILLE;
    let next = if direction > 0 {
        // Inset, but never past the minimum window: the
        // last tap lands exactly on it instead of refusing.
        let inset_x = step.min((crop.width_permille() - CANVAS_IMAGE_CROP_MIN_PERMILLE) / 2);
        let inset_y = step.min((crop.height_permille() - CANVAS_IMAGE_CROP_MIN_PERMILLE) / 2);
        CanvasImageCrop {
            left: crop.left + inset_x,
            top: crop.top + inset_y,
            right: crop.right - inset_x,
            bottom: crop.bottom - inset_y,
        }
    } else if direction < 0 {
        CanvasImageCrop {
            left: crop.left.saturating_sub(step),
            top: crop.top.saturating_sub(step),
            right: (crop.right + step).min(1000),
            bottom: (crop.bottom + step).min(1000),
        }
    } else {
        CanvasImageCrop::FULL
    };
    (next != crop && canvas_image_crop_ok(next)).then_some(next)
}

/// Drag one freeform crop handle: `handle` 0..=7 runs
/// clockwise from the top-left corner (0 NW, 1 N, 2 NE,
/// 3 E, 4 SE, 5 S, 6 SW, 7 W); `dx_permille` /
/// `dy_permille` are the pointer movement expressed in
/// source permille (the app converts board movement
/// through the placement box and the current window, so
/// the grabbed edge tracks the finger). Only the edges
/// the handle owns move; each clamps to the source and
/// to the minimum visible window, so a drag can neither
/// invert the window nor shrink it to a sliver. `None`
/// for an unknown handle, an invalid window, or a drag
/// that changes nothing — the app sends no no-op frame.
#[must_use]
pub fn dragged_image_crop(
    crop: CanvasImageCrop,
    handle: u8,
    dx_permille: i32,
    dy_permille: i32,
) -> Option<CanvasImageCrop> {
    if !canvas_image_crop_ok(crop) || handle > 7 {
        return None;
    }
    let min = CANVAS_IMAGE_CROP_MIN_PERMILLE;
    let shift = |edge: u32, delta: i32| -> u32 {
        u32::try_from((i64::from(edge) + i64::from(delta)).clamp(0, 1000)).unwrap_or(0)
    };
    let mut next = crop;
    // West handles (NW, SW, W) move the left edge, east
    // handles (NE, E, SE) the right; north/south alike.
    if matches!(handle, 0 | 6 | 7) {
        next.left = shift(crop.left, dx_permille).min(crop.right - min);
    }
    if matches!(handle, 2 | 3 | 4) {
        next.right = shift(crop.right, dx_permille).max(crop.left + min);
    }
    if matches!(handle, 0 | 1 | 2) {
        next.top = shift(crop.top, dy_permille).min(crop.bottom - min);
    }
    if matches!(handle, 4 | 5 | 6) {
        next.bottom = shift(crop.bottom, dy_permille).max(crop.top + min);
    }
    (next != crop && canvas_image_crop_ok(next)).then_some(next)
}

/// Aspect-ratio presets offered for image crop, as
/// `(ratio_width, ratio_height)` pixel ratios.
pub const CANVAS_IMAGE_CROP_ASPECT_PRESETS: [(u32, u32); 5] =
    [(1, 1), (4, 3), (3, 4), (16, 9), (9, 16)];

/// Fit a crop window to a pixel aspect ratio
/// (`ratio_width:ratio_height`), shrinking only: the
/// result is the largest window of that ratio inside
/// the current window, centred on the current centre,
/// so a preset never re-includes content the user
/// already cropped away (crop-out expands afterwards).
/// `source_width_px` / `source_height_px` are the
/// decoded source pixels — permille edges are relative
/// to each axis, so the true pixel ratio needs them.
/// `None` for an invalid window, zero source/ratio, a
/// result under the minimum window, or a window
/// already at that ratio (within permille rounding),
/// so the app sends no no-op frame.
#[must_use]
pub fn aspect_image_crop(
    crop: CanvasImageCrop,
    source_width_px: u32,
    source_height_px: u32,
    ratio_width: u32,
    ratio_height: u32,
) -> Option<CanvasImageCrop> {
    if !canvas_image_crop_ok(crop)
        || source_width_px == 0
        || source_height_px == 0
        || ratio_width == 0
        || ratio_height == 0
    {
        return None;
    }
    // Pixel size of the current window, scaled by 1000:
    // width_px = width_permille * source_width / 1000.
    // Wider than the ratio (w_px * rh > h_px * rw)
    // shrinks the width, taller shrinks the height.
    let w = u64::from(crop.width_permille());
    let h = u64::from(crop.height_permille());
    let sw = u64::from(source_width_px);
    let sh = u64::from(source_height_px);
    let rw = u64::from(ratio_width);
    let rh = u64::from(ratio_height);
    let (next_w, next_h) = if w * sw * rh > h * sh * rw {
        // width_permille = h * sh * rw / (sw * rh)
        (h * sh * rw / (sw * rh), h)
    } else {
        (w, w * sw * rh / (sh * rw))
    };
    let next_w = u32::try_from(next_w).ok()?;
    let next_h = u32::try_from(next_h).ok()?;
    if next_w < CANVAS_IMAGE_CROP_MIN_PERMILLE || next_h < CANVAS_IMAGE_CROP_MIN_PERMILLE {
        return None;
    }
    // Centre on the current centre, clamped on-source.
    let centre_x = (crop.left + crop.right) / 2;
    let centre_y = (crop.top + crop.bottom) / 2;
    let left = centre_x.saturating_sub(next_w / 2).min(1000 - next_w);
    let top = centre_y.saturating_sub(next_h / 2).min(1000 - next_h);
    let next = CanvasImageCrop {
        left,
        top,
        right: left + next_w,
        bottom: top + next_h,
    };
    (next != crop && canvas_image_crop_ok(next)).then_some(next)
}

/// One image's crop register: the window plus its
/// last-writer-wins stamp. Held on the board when it
/// arrives before its image's pieces (author must match
/// when the image lands), so crop-before-image delivery
/// converges instead of dropping the crop. Separate from
/// the move/resize and rotation registers, so none of
/// them rewinds another.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasImageCropRegister {
    /// Author peer id (must equal the image author).
    pub author: String,
    /// Visible window, permille of the source.
    pub crop: CanvasImageCrop,
    /// Unix millis the crop was made (LWW key).
    pub crop_millis: u64,
}

impl CanvasImageCropRegister {
    /// Deterministic ordering key: newest wins; equal
    /// millis break by the window itself.
    fn key(&self) -> (u64, u32, u32, u32, u32) {
        let (left, top, right, bottom) = self.crop.key();
        (self.crop_millis, left, top, right, bottom)
    }
}

/// One held image-crop entry in a snapshot chunk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasImageCropEntry {
    /// Image the crop belongs to.
    pub image_id: Uuid,
    /// Author peer id (must equal the image author).
    pub author: String,
    /// Visible window, permille of the source.
    pub crop: CanvasImageCrop,
    /// Unix millis the crop was made (LWW key).
    pub crop_millis: u64,
}

/// Serde skip for a full crop window, so an uncropped
/// image serialises exactly as before crop existed.
fn is_full_crop(crop: &CanvasImageCrop) -> bool {
    crop.is_full()
}

/// A stroke move/resize: uniform scale about `anchor`
/// (drawn coordinates) plus `offset` translation. One
/// frame carries the whole transform however many points
/// the stroke has, and segments arriving later land
/// already transformed. Held on the board when it
/// arrives before its stroke (author must match), so
/// transform-before-segment delivery converges instead
/// of dropping the move.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasStrokeTransform {
    /// Author peer id (must equal the stroke author).
    pub author: String,
    /// Raw-coordinate anchor the scale pivots on.
    pub anchor: CanvasPoint,
    /// Translation after scaling (may be negative).
    pub offset: CanvasPoint,
    /// Uniform scale, permille (1000 = drawn size).
    pub scale_permille: u32,
    /// Unix millis the transform was made (LWW key).
    pub transform_millis: u64,
}

impl CanvasStrokeTransform {
    /// Deterministic ordering key: newest wins; equal
    /// millis break by (anchor, offset, scale) so two
    /// members applying concurrent transforms in opposite
    /// orders land on the same stroke geometry.
    fn key(&self) -> (u64, CanvasPoint, CanvasPoint, u32) {
        (
            self.transform_millis,
            self.anchor,
            self.offset,
            self.scale_permille,
        )
    }

    /// Whether the geometry fields agree (author/millis
    /// aside) — the app's no-op check before sending.
    #[must_use]
    pub fn same_geometry(&self, other: &Self) -> bool {
        self.anchor == other.anchor
            && self.offset == other.offset
            && self.scale_permille == other.scale_permille
    }
}

/// Whether a stroke transform is well-formed: anchor on
/// the board, offset within one board width, scale
/// within the physical bounds. Refuses forged transforms
/// only; every legitimate move/resize the app computes
/// (bounding box clamped to the board) passes.
#[must_use]
pub fn canvas_stroke_transform_ok(
    anchor: CanvasPoint,
    offset: CanvasPoint,
    scale_permille: u32,
) -> bool {
    anchor
        .iter()
        .all(|value| (0..=CANVAS_COORD_MAX).contains(value))
        && offset
            .iter()
            .all(|value| (-CANVAS_COORD_MAX..=CANVAS_COORD_MAX).contains(value))
        && (CANVAS_STROKE_SCALE_MIN_PERMILLE..=CANVAS_STROKE_SCALE_MAX_PERMILLE)
            .contains(&scale_permille)
}

/// The transform that moves `stroke` by `(dx, dy)`,
/// clamped so its whole transformed bounding box stays
/// on the board (the stroke slides along the edge
/// instead of leaving or shrinking). A stroke with no
/// points yet keeps its current transform.
#[must_use]
pub fn moved_stroke_transform(stroke: &CanvasStroke, dx: i32, dy: i32) -> CanvasStrokeTransform {
    let mut transform = stroke.transform();
    let Some((min, max)) = stroke.bounds() else {
        return transform;
    };
    if transform.transform_millis == 0 {
        // First transform: pivot on the drawn centre so a
        // later resize grows about the stroke's middle,
        // wherever it has been moved to.
        if let Some((raw_min, raw_max)) = stroke.raw_bounds() {
            transform.anchor = [(raw_min[0] + raw_max[0]) / 2, (raw_min[1] + raw_max[1]) / 2];
        }
    }
    let dx = dx.clamp(-min[0], CANVAS_COORD_MAX - max[0]);
    let dy = dy.clamp(-min[1], CANVAS_COORD_MAX - max[1]);
    if dx == 0 && dy == 0 {
        // Already against the edge: no-op (an anchor-only
        // change would fan a frame that moves nothing).
        return stroke.transform();
    }
    transform.offset = [
        transform.offset[0].saturating_add(dx),
        transform.offset[1].saturating_add(dy),
    ];
    transform
}

/// The transform that resizes `stroke` by
/// `numerator / denominator` about its centre: uniform
/// scale (aspect preserved), shifted so the bounding
/// box stays on the board, and scale-clamped so the box
/// never exceeds the board. Returns the current
/// transform when the step changes nothing (already
/// board-filling, at the scale bound, or a dot already
/// at the painted-width bound), so callers send no op.
#[must_use]
pub fn resized_stroke_transform(
    stroke: &CanvasStroke,
    numerator: i32,
    denominator: i32,
) -> CanvasStrokeTransform {
    let current = stroke.transform();
    if numerator <= 0 || denominator <= 0 {
        return current;
    }
    let Some((raw_min, raw_max)) = stroke.raw_bounds() else {
        return current;
    };
    let mut transform = current.clone();
    if transform.transform_millis == 0 {
        transform.anchor = [(raw_min[0] + raw_max[0]) / 2, (raw_min[1] + raw_max[1]) / 2];
    }
    let old_scale = i64::from(current.scale_permille);
    let mut new_scale = div_round(old_scale * i64::from(numerator), i64::from(denominator));
    // A step must move the scale even at tiny sizes,
    // until the physical bound stops it.
    if new_scale == old_scale {
        new_scale += if numerator > denominator { 1 } else { -1 };
    }
    new_scale = new_scale.clamp(
        i64::from(CANVAS_STROKE_SCALE_MIN_PERMILLE),
        i64::from(CANVAS_STROKE_SCALE_MAX_PERMILLE),
    );
    // Fit rule: the scaled bounding box may not exceed
    // the board on either axis (a zero-size axis — a dot
    // or a straight line — constrains nothing; its
    // painted width is bounded by effective_width).
    for axis in 0..2 {
        let span = i64::from(raw_max[axis] - raw_min[axis]);
        if span > 0 {
            let fit = i64::from(CANVAS_COORD_MAX) * 1000 / span;
            new_scale = new_scale.min(fit.max(i64::from(CANVAS_STROKE_SCALE_MIN_PERMILLE)));
        }
    }
    if numerator > denominator && raw_min == raw_max && stroke.effective_width() >= CANVAS_WIDTH_MAX
    {
        // A dot already painting at the width bound:
        // growing the scale changes nothing visible.
        return current;
    }
    if new_scale == old_scale && numerator > denominator {
        // Growing but already board-filling: no-op, send
        // nothing.
        if stroke.bounds().is_some_and(|(min, max)| {
            max[0] - min[0] >= CANVAS_COORD_MAX || max[1] - min[1] >= CANVAS_COORD_MAX
        }) {
            return current;
        }
    }
    transform.scale_permille = u32::try_from(new_scale).unwrap_or(CANVAS_STROKE_SCALE_MAX_PERMILLE);
    // Shift the offset so the resized box stays on the
    // board (growing near an edge slides the stroke
    // inward instead of clipping it).
    // Unclamped corners: transformed_point clamps to the
    // board, which would hide how far the box overhangs.
    let corner = |point: CanvasPoint| {
        let scale = i64::from(transform.scale_permille);
        [
            i64::from(transform.anchor[0])
                + div_round(
                    (i64::from(point[0]) - i64::from(transform.anchor[0])) * scale,
                    1000,
                )
                + i64::from(transform.offset[0]),
            i64::from(transform.anchor[1])
                + div_round(
                    (i64::from(point[1]) - i64::from(transform.anchor[1])) * scale,
                    1000,
                )
                + i64::from(transform.offset[1]),
        ]
    };
    let (a, b) = (corner(raw_min), corner(raw_max));
    for axis in 0..2 {
        let (lo, hi) = (a[axis].min(b[axis]), a[axis].max(b[axis]));
        let shift = if lo < 0 {
            -lo
        } else if hi > i64::from(CANVAS_COORD_MAX) {
            i64::from(CANVAS_COORD_MAX) - hi
        } else {
            0
        };
        transform.offset[axis] =
            transform.offset[axis].saturating_add(i32::try_from(shift).unwrap_or(0));
    }
    if transform.offset == current.offset && transform.scale_permille == current.scale_permille {
        // Scale/offset unchanged (an anchor-only change
        // moves nothing): no-op.
        return current;
    }
    transform
}

/// One text label on a board: typed text placed at a
/// normalised position, a first-class board item beside
/// strokes (same author/epoch/tombstone/clear rules).
/// Content arrives in numbered pieces so a label of any
/// length is many frames, applied idempotently in any
/// order — never count- or length-capped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasText {
    /// Text id (random, chosen by the author).
    pub id: Uuid,
    /// Author peer id. Only the author may erase it.
    pub author: String,
    /// Epoch the text was placed in.
    pub epoch: u64,
    /// Text colour, `0xRRGGBB`.
    pub color: u32,
    /// Font size, normalised units (100 = 1% of board).
    pub size: u32,
    /// Top-left position, normalised coordinates.
    pub position: CanvasPoint,
    /// Content pieces by piece index.
    #[serde(deserialize_with = "de_u32_map")]
    pub pieces: BTreeMap<u32, String>,
    /// Unix millis the text was placed (render order).
    pub started_millis: u64,
    /// Unix millis of the newest applied move/resize
    /// (0 = never moved). Last-writer-wins key with a
    /// deterministic (position, size) tie-break, so
    /// concurrent transforms converge on every member.
    /// Defaulted so boards/snapshots from before the
    /// move tool still load.
    #[serde(default)]
    pub transform_millis: u64,
    /// Rotation about the item centre, millidegrees
    /// clockwise, normalised `0..360000` (0 = unrotated).
    /// A separate last-writer-wins register from the
    /// move/resize transform, so an older build's move
    /// never silently un-rotates the item. Defaulted so
    /// boards/snapshots from before rotation still load.
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub rotation_millidegrees: i32,
    /// Unix millis of the newest applied rotation
    /// (0 = never rotated). LWW key, tie-broken by the
    /// angle itself.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub rotation_millis: u64,
}

impl CanvasText {
    /// The assembled label text in piece order. Pieces
    /// still in flight simply leave a gap until they land.
    #[must_use]
    pub fn text(&self) -> String {
        self.pieces.values().cloned().collect()
    }
}

/// Whether one character may appear in a text label.
/// Newlines/tabs are layout; other control characters and
/// bidi override/isolate controls are refused (they can
/// visually reorder a label into saying something else).
/// ZWJ/ZWNJ stay: Bengali conjuncts need them.
#[must_use]
pub fn canvas_text_char_ok(ch: char) -> bool {
    if ch == '\n' || ch == '\t' {
        return true;
    }
    if ch.is_control() {
        return false;
    }
    !matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Whether a whole text piece is well-formed.
#[must_use]
pub fn canvas_text_piece_ok(piece: &str) -> bool {
    !piece.is_empty()
        && piece.chars().count() <= TEXT_CHARS_PER_PIECE
        && piece.chars().all(canvas_text_char_ok)
}

/// A move/resize that arrived before its label's pieces.
/// Held on the board and applied when the label lands
/// (author must match), so transform-before-text delivery
/// converges instead of dropping the move.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasTextTransform {
    /// Author peer id (must equal the label author).
    pub author: String,
    /// New top-left position, normalised coordinates.
    pub position: CanvasPoint,
    /// New font size, normalised units.
    pub size: u32,
    /// Unix millis the transform was made (LWW key).
    pub transform_millis: u64,
}

impl CanvasTextTransform {
    /// Deterministic ordering key: newest wins; equal
    /// millis break by (position, size) so two members
    /// applying concurrent transforms in opposite orders
    /// still land on the same label geometry.
    fn key(&self) -> (u64, CanvasPoint, u32) {
        (self.transform_millis, self.position, self.size)
    }
}

/// A move/resize that arrived before its shape. Held on
/// the board and applied when the shape lands (author
/// must match), so transform-before-shape delivery
/// converges instead of dropping the move.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasShapeTransform {
    /// Author peer id (must equal the shape author).
    pub author: String,
    /// New drag start corner, normalised coordinates.
    pub start: CanvasPoint,
    /// New drag end corner, normalised coordinates.
    pub end: CanvasPoint,
    /// Unix millis the transform was made (LWW key).
    pub transform_millis: u64,
}

impl CanvasShapeTransform {
    /// Deterministic ordering key: newest wins; equal
    /// millis break by (start, end) so two members
    /// applying concurrent transforms in opposite orders
    /// still land on the same shape geometry.
    fn key(&self) -> (u64, CanvasPoint, CanvasPoint) {
        (self.transform_millis, self.start, self.end)
    }
}

/// Geometric shape kinds the shapes tool can place. The
/// drag's start/end corners define the geometry: line and
/// arrow keep direction, rectangle/ellipse/triangle use
/// the bounding box (triangle apex centred on the top
/// edge, base on the bottom edge, whichever way the user
/// dragged).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanvasShapeKind {
    /// Straight segment start -> end.
    #[default]
    Line,
    /// Axis-aligned rectangle over the drag box.
    Rectangle,
    /// Ellipse inscribed in the drag box.
    Ellipse,
    /// Segment with a filled-style arrow head at `end`.
    Arrow,
    /// Triangle over the drag box.
    Triangle,
}

impl CanvasShapeKind {
    /// Kind by UI chip index (0 line .. 4 triangle);
    /// unknown indices fall back to line, never panic.
    #[must_use]
    pub fn from_index(index: i32) -> Self {
        match index {
            1 => Self::Rectangle,
            2 => Self::Ellipse,
            3 => Self::Arrow,
            4 => Self::Triangle,
            _ => Self::Line,
        }
    }

    /// Whether the kind encloses an area `filled` can paint.
    #[must_use]
    pub fn is_closed(self) -> bool {
        matches!(self, Self::Rectangle | Self::Ellipse | Self::Triangle)
    }
}

/// One geometric shape on a board: a first-class item
/// beside strokes and text labels (same author / epoch /
/// tombstone / clear / snapshot rules). Geometry is two
/// normalised corners, so one frame carries the whole
/// shape and any number of shapes is simply more frames —
/// never count-capped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasShape {
    /// Shape id (random, chosen by the author).
    pub id: Uuid,
    /// Author peer id. Only the author may erase it.
    pub author: String,
    /// Epoch the shape was placed in.
    pub epoch: u64,
    /// Which shape.
    pub kind: CanvasShapeKind,
    /// Stroke (and fill, when `filled`) colour, `0xRRGGBB`.
    pub color: u32,
    /// Outline width, normalised units.
    pub width: u32,
    /// Paint the enclosed area (closed kinds only; ignored
    /// for line/arrow, whose head/segment is the outline).
    pub filled: bool,
    /// Drag start corner, normalised coordinates.
    pub start: CanvasPoint,
    /// Drag end corner, normalised coordinates.
    pub end: CanvasPoint,
    /// Unix millis the shape was placed (render order).
    pub started_millis: u64,
    /// Unix millis of the newest applied move/resize
    /// (0 = never moved). Last-writer-wins key with a
    /// deterministic (start, end) tie-break, so concurrent
    /// transforms converge on every member. Defaulted so
    /// boards/snapshots from before the move tool still
    /// load.
    #[serde(default)]
    pub transform_millis: u64,
    /// Rotation about the item centre, millidegrees
    /// clockwise, normalised `0..360000` (0 = unrotated).
    /// A separate last-writer-wins register from the
    /// move/resize transform, so an older build's move
    /// never silently un-rotates the item. Defaulted so
    /// boards/snapshots from before rotation still load.
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub rotation_millidegrees: i32,
    /// Unix millis of the newest applied rotation
    /// (0 = never rotated). LWW key, tie-broken by the
    /// angle itself.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub rotation_millis: u64,
}

impl CanvasShape {
    /// Whether this geometry is well-formed: width in
    /// range, corners on the board, and non-degenerate
    /// (a tap with no drag places nothing invisible).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        canvas_shape_geometry_ok(self.kind, self.width, self.start, self.end)
    }

    /// Outline as polylines in normalised coordinates:
    /// one closed polyline (first point repeated) for
    /// rectangle/ellipse/triangle, the shaft plus two head
    /// barbs for arrow, one segment for line. Ellipse is a
    /// 48-gon — indistinguishable at board sizes and the
    /// same points drive screen, PNG and SVG, so every
    /// member renders the identical shape.
    #[must_use]
    pub fn outline_polylines(&self) -> Vec<Vec<CanvasPoint>> {
        shape_outline_polylines_rotated(self.kind, self.start, self.end, self.rotation_millidegrees)
    }

    /// Rotation pivot: centre of the drag box.
    #[must_use]
    pub fn centre(&self) -> [f64; 2] {
        box_centre(self.start, self.end)
    }

    /// SVG-style path commands in normalised coordinates,
    /// for the UI `Path` element (viewbox 0 0 10000 10000).
    /// Closed kinds end with `Z` so `fill` paints the area.
    #[must_use]
    pub fn path_commands(&self) -> String {
        shape_path_commands_rotated(self.kind, self.start, self.end, self.rotation_millidegrees)
    }
}

/// Whether shape geometry is well-formed (see
/// [`CanvasShape::is_valid`]).
#[must_use]
pub fn canvas_shape_geometry_ok(
    kind: CanvasShapeKind,
    width: u32,
    start: CanvasPoint,
    end: CanvasPoint,
) -> bool {
    if width == 0 || width > CANVAS_WIDTH_MAX {
        return false;
    }
    if [start, end]
        .iter()
        .any(|[x, y]| !(0..=CANVAS_COORD_MAX).contains(x) || !(0..=CANVAS_COORD_MAX).contains(y))
    {
        return false;
    }
    if kind.is_closed() {
        start[0] != end[0] && start[1] != end[1]
    } else {
        start != end
    }
}

/// Outline polylines for one shape geometry (see
/// [`CanvasShape::outline_polylines`]).
#[must_use]
pub fn shape_outline_polylines(
    kind: CanvasShapeKind,
    start: CanvasPoint,
    end: CanvasPoint,
) -> Vec<Vec<CanvasPoint>> {
    let (x0, x1) = (start[0].min(end[0]), start[0].max(end[0]));
    let (y0, y1) = (start[1].min(end[1]), start[1].max(end[1]));
    match kind {
        CanvasShapeKind::Line => vec![vec![start, end]],
        CanvasShapeKind::Rectangle => {
            vec![vec![[x0, y0], [x1, y0], [x1, y1], [x0, y1], [x0, y0]]]
        }
        CanvasShapeKind::Triangle => {
            let apex_x = (x0 + x1) / 2;
            vec![vec![[apex_x, y0], [x1, y1], [x0, y1], [apex_x, y0]]]
        }
        CanvasShapeKind::Ellipse => {
            #[expect(clippy::cast_precision_loss)]
            let (cx, cy) = (f64::from(x0 + x1) / 2.0, f64::from(y0 + y1) / 2.0);
            #[expect(clippy::cast_precision_loss)]
            let (rx, ry) = (f64::from(x1 - x0) / 2.0, f64::from(y1 - y0) / 2.0);
            let mut points: Vec<CanvasPoint> = (0..48)
                .map(|step| {
                    let angle = f64::from(step) * std::f64::consts::TAU / 48.0;
                    #[expect(clippy::cast_possible_truncation)]
                    [
                        (cx + rx * angle.cos()).round() as i32,
                        (cy + ry * angle.sin()).round() as i32,
                    ]
                })
                .collect();
            if let Some(first) = points.first().copied() {
                points.push(first);
            }
            vec![points]
        }
        CanvasShapeKind::Arrow => {
            let dx = f64::from(end[0] - start[0]);
            let dy = f64::from(end[1] - start[1]);
            let length = dx.hypot(dy);
            if length <= 0.0 {
                return vec![vec![start, end]];
            }
            // Head barbs: a quarter of the shaft, capped so
            // a board-wide arrow keeps a readable head.
            let head = (length / 4.0).min(700.0).max(80.0);
            let angle = dy.atan2(dx);
            let barb = |offset: f64| {
                #[expect(clippy::cast_possible_truncation)]
                [
                    (f64::from(end[0]) + head * (angle + offset).cos()).round() as i32,
                    (f64::from(end[1]) + head * (angle + offset).sin()).round() as i32,
                ]
            };
            let spread = std::f64::consts::PI * 5.0 / 6.0;
            vec![vec![start, end], vec![barb(spread), end, barb(-spread)]]
        }
    }
}

/// SVG-style path commands for one shape geometry (see
/// [`CanvasShape::path_commands`]). The app preview uses
/// this directly while the drag is still in flight.
#[must_use]
pub fn shape_path_commands(kind: CanvasShapeKind, start: CanvasPoint, end: CanvasPoint) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for line in shape_outline_polylines(kind, start, end) {
        for (index, [x, y]) in line.iter().enumerate() {
            if index == 0 {
                if !out.is_empty() {
                    out.push(' ');
                }
                let _ = write!(out, "M {x} {y}");
            } else {
                let _ = write!(out, " L {x} {y}");
            }
        }
    }
    if kind.is_closed() {
        out.push_str(" Z");
    }
    out
}

/// Outline polylines for one shape geometry rotated
/// about its box centre (see
/// [`CanvasShape::outline_polylines`]).
#[must_use]
pub fn shape_outline_polylines_rotated(
    kind: CanvasShapeKind,
    start: CanvasPoint,
    end: CanvasPoint,
    rotation_millidegrees: i32,
) -> Vec<Vec<CanvasPoint>> {
    let lines = shape_outline_polylines(kind, start, end);
    if rotation_millidegrees == 0 {
        return lines;
    }
    let centre = box_centre(start, end);
    lines
        .into_iter()
        .map(|line| {
            line.into_iter()
                .map(|point| rotated_point(point, centre, rotation_millidegrees))
                .collect()
        })
        .collect()
}

/// SVG-style path commands for one rotated shape
/// geometry. The app move-drag preview uses this so a
/// rotated shape stays rotated while it is dragged.
#[must_use]
pub fn shape_path_commands_rotated(
    kind: CanvasShapeKind,
    start: CanvasPoint,
    end: CanvasPoint,
    rotation_millidegrees: i32,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for line in shape_outline_polylines_rotated(kind, start, end, rotation_millidegrees) {
        for (index, [x, y]) in line.iter().enumerate() {
            if index == 0 {
                if !out.is_empty() {
                    out.push(' ');
                }
                let _ = write!(out, "M {x} {y}");
            } else {
                let _ = write!(out, " L {x} {y}");
            }
        }
    }
    if kind.is_closed() {
        out.push_str(" Z");
    }
    out
}

/// Squared distance from `point` to the nearest point of
/// a shape, normalised units². A filled closed shape
/// contains its interior (distance 0 inside); an unfilled
/// shape is hit near its outline only, so a tap inside a
/// big empty rectangle still reaches items under it.
/// Hit-testing for the move tool only — never on the wire.
#[must_use]
pub fn shape_hit_distance_sq(
    kind: CanvasShapeKind,
    filled: bool,
    start: CanvasPoint,
    end: CanvasPoint,
    rotation_millidegrees: i32,
    point: CanvasPoint,
) -> i64 {
    // Filled interior is tested in the unrotated frame;
    // the outline distance uses the rotated outline, so
    // both describe the shape as rendered.
    let unrotated = if rotation_millidegrees == 0 {
        point
    } else {
        unrotated_point(point, box_centre(start, end), rotation_millidegrees)
    };
    if filled && kind.is_closed() && shape_contains_point(kind, start, end, unrotated) {
        return 0;
    }
    shape_outline_polylines_rotated(kind, start, end, rotation_millidegrees)
        .iter()
        .flat_map(|line| line.windows(2))
        .map(|pair| segment_distance_sq(pair[0], pair[1], point))
        .min()
        .unwrap_or(i64::MAX)
}

/// Squared distance from `point` to a stroke's painted
/// edge: 0 anywhere on the ink (centreline distance within
/// half the stroke width), else to the nearest point of
/// the polyline minus that half width, so a tap on a thick
/// stroke's edge still grabs it and competes fairly with
/// shape/image interiors (also 0). A single-point stroke
/// is a dot; an empty stroke is never hit. Segment
/// boundaries are crossed in draw order — the split into
/// wire segments is invisible to the finger, and points
/// are measured under the stroke's move/resize transform
/// and rotation at its painted width. Hit-testing
/// for the move tool only — never on the wire.
#[must_use]
pub fn stroke_hit_distance_sq(stroke: &CanvasStroke, point: CanvasPoint) -> i64 {
    let mut centreline_sq = i64::MAX;
    let mut previous: Option<CanvasPoint> = None;
    for current in stroke.points() {
        centreline_sq = match previous {
            Some(prev) => centreline_sq.min(segment_distance_sq(prev, current, point)),
            None => {
                let dx = i64::from(current[0] - point[0]);
                let dy = i64::from(current[1] - point[1]);
                dx * dx + dy * dy
            }
        };
        previous = Some(current);
    }
    if centreline_sq == i64::MAX {
        return i64::MAX;
    }
    #[expect(clippy::cast_precision_loss)]
    let centreline = (centreline_sq as f64).sqrt();
    let edge = (centreline - f64::from(stroke.effective_width()) / 2.0).max(0.0);
    #[expect(clippy::cast_possible_truncation)]
    let out = (edge * edge).round() as i64;
    out
}

/// Whether `point` lies inside a closed shape's area
/// (bounding box for rectangle, ellipse equation,
/// half-planes for the triangle).
fn shape_contains_point(
    kind: CanvasShapeKind,
    start: CanvasPoint,
    end: CanvasPoint,
    point: CanvasPoint,
) -> bool {
    let (x0, x1) = (start[0].min(end[0]), start[0].max(end[0]));
    let (y0, y1) = (start[1].min(end[1]), start[1].max(end[1]));
    if !(x0..=x1).contains(&point[0]) || !(y0..=y1).contains(&point[1]) {
        return false;
    }
    match kind {
        CanvasShapeKind::Rectangle => true,
        CanvasShapeKind::Ellipse => {
            let (cx, cy) = (f64::from(x0 + x1) / 2.0, f64::from(y0 + y1) / 2.0);
            let (rx, ry) = (f64::from(x1 - x0) / 2.0, f64::from(y1 - y0) / 2.0);
            if rx <= 0.0 || ry <= 0.0 {
                return false;
            }
            let nx = (f64::from(point[0]) - cx) / rx;
            let ny = (f64::from(point[1]) - cy) / ry;
            nx * nx + ny * ny <= 1.0
        }
        CanvasShapeKind::Triangle => {
            // Apex centred on the top edge; at height y the
            // half-width grows linearly from 0 to (x1-x0)/2.
            let apex_x = f64::from(x0 + x1) / 2.0;
            let fraction = if y1 > y0 {
                f64::from(point[1] - y0) / f64::from(y1 - y0)
            } else {
                0.0
            };
            (f64::from(point[0]) - apex_x).abs() <= f64::from(x1 - x0) / 2.0 * fraction
        }
        CanvasShapeKind::Line | CanvasShapeKind::Arrow => false,
    }
}

/// Squared distance from `point` to segment `a`–`b`.
fn segment_distance_sq(a: CanvasPoint, b: CanvasPoint, point: CanvasPoint) -> i64 {
    let (abx, aby) = (f64::from(b[0] - a[0]), f64::from(b[1] - a[1]));
    let length_sq = abx * abx + aby * aby;
    let t = if length_sq <= 0.0 {
        0.0
    } else {
        (((f64::from(point[0] - a[0])) * abx + (f64::from(point[1] - a[1])) * aby) / length_sq)
            .clamp(0.0, 1.0)
    };
    let dx = f64::from(point[0]) - (f64::from(a[0]) + t * abx);
    let dy = f64::from(point[1]) - (f64::from(a[1]) + t * aby);
    #[expect(clippy::cast_possible_truncation)]
    let distance = (dx * dx + dy * dy).round() as i64;
    distance
}

/// Move a shape by `(dx, dy)`, clamped so the whole
/// bounding box stays on the board: size and drag
/// direction (an arrow keeps pointing the same way) are
/// preserved, the shape slides along the edge instead of
/// leaving the board or shrinking.
#[must_use]
pub fn moved_shape_geometry(
    start: CanvasPoint,
    end: CanvasPoint,
    dx: i32,
    dy: i32,
) -> (CanvasPoint, CanvasPoint) {
    let (min_x, max_x) = (start[0].min(end[0]), start[0].max(end[0]));
    let (min_y, max_y) = (start[1].min(end[1]), start[1].max(end[1]));
    let dx = dx.clamp(-min_x, CANVAS_COORD_MAX - max_x);
    let dy = dy.clamp(-min_y, CANVAS_COORD_MAX - max_y);
    ([start[0] + dx, start[1] + dy], [end[0] + dx, end[1] + dy])
}

/// Resize a shape by `numerator / denominator` about its
/// centre, clamped to the board. Returns the original
/// geometry when the step would make the shape
/// degenerate (shrunk to nothing) or change nothing
/// (already board-filling), so callers send no op then.
#[must_use]
pub fn resized_shape_geometry(
    kind: CanvasShapeKind,
    start: CanvasPoint,
    end: CanvasPoint,
    numerator: i32,
    denominator: i32,
) -> (CanvasPoint, CanvasPoint) {
    if numerator <= 0 || denominator <= 0 {
        return (start, end);
    }
    let scale = |corner: CanvasPoint, centre: [f64; 2]| {
        let scaled = |value: i32, centre: f64| {
            #[expect(clippy::cast_possible_truncation)]
            let out = (centre
                + (f64::from(value) - centre) * f64::from(numerator) / f64::from(denominator))
            .round() as i32;
            out.clamp(0, CANVAS_COORD_MAX)
        };
        [scaled(corner[0], centre[0]), scaled(corner[1], centre[1])]
    };
    let centre = [
        f64::from(start[0] + end[0]) / 2.0,
        f64::from(start[1] + end[1]) / 2.0,
    ];
    let (new_start, new_end) = (scale(start, centre), scale(end, centre));
    // Width is not part of a transform; geometry_ok with a
    // nominal width checks corners + non-degeneracy only.
    if (new_start, new_end) == (start, end)
        || !canvas_shape_geometry_ok(kind, 1, new_start, new_end)
    {
        return (start, end);
    }
    (new_start, new_end)
}

/// Raster formats an inserted board image may use: the
/// formats every member can decode on-device and the
/// metadata stripper can clean losslessly. Anything else
/// (HEIC, TIFF, SVG-as-image, ...) is refused at insert
/// with a localised reason, never silently transcoded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanvasImageFormat {
    /// PNG.
    #[default]
    Png,
    /// JPEG.
    Jpeg,
    /// GIF (first frame renders; bytes kept whole).
    Gif,
    /// WebP (first frame renders; bytes kept whole).
    WebP,
}

impl CanvasImageFormat {
    /// MIME type, for export data URIs and decoders.
    #[must_use]
    pub fn mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Gif => "image/gif",
            Self::WebP => "image/webp",
        }
    }

    /// Whether `bytes` start with this format's magic.
    /// Checked on piece 0 whenever it lands, so a forged
    /// format claim never reaches a decoder as that format.
    #[must_use]
    pub fn magic_ok(self, bytes: &[u8]) -> bool {
        match self {
            Self::Png => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
            Self::Jpeg => bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
            Self::Gif => bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
            Self::WebP => bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
        }
    }

    /// Detect the format from magic bytes, if supported.
    #[must_use]
    pub fn detect(bytes: &[u8]) -> Option<Self> {
        [Self::Png, Self::Jpeg, Self::Gif, Self::WebP]
            .into_iter()
            .find(|format| format.magic_ok(bytes))
    }
}

/// A move/resize that arrived before its image's pieces.
/// Held on the board and applied when the image lands
/// (author must match), so transform-before-image
/// delivery converges instead of dropping the move.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasImageTransform {
    /// Author peer id (must equal the image author).
    pub author: String,
    /// New top-left corner, normalised coordinates.
    pub start: CanvasPoint,
    /// New bottom-right corner, normalised coordinates.
    pub end: CanvasPoint,
    /// Unix millis the transform was made (LWW key).
    pub transform_millis: u64,
}

impl CanvasImageTransform {
    /// Deterministic ordering key: newest wins; equal
    /// millis break by (start, end) so concurrent
    /// transforms converge in any delivery order.
    fn key(&self) -> (u64, CanvasPoint, CanvasPoint) {
        (self.transform_millis, self.start, self.end)
    }
}

/// One inserted image on a board: a first-class item
/// beside strokes, texts and shapes (same author / epoch
/// / tombstone / clear / snapshot rules), rendered as the
/// backdrop layer under the drawing. Bytes arrive in
/// numbered base64 pieces; the image is complete only
/// when every piece is present and the BLAKE3 digest of
/// the assembled bytes matches — until then members show
/// a placeholder with progress, never a partial picture.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasImage {
    /// Image id (random, chosen by the author).
    pub id: Uuid,
    /// Author peer id. Only the author may erase it.
    pub author: String,
    /// Epoch the image was inserted in.
    pub epoch: u64,
    /// Raster format of the bytes.
    pub format: CanvasImageFormat,
    /// Top-left corner, normalised coordinates.
    pub start: CanvasPoint,
    /// Bottom-right corner, normalised coordinates.
    pub end: CanvasPoint,
    /// Total pieces the whole file splits into.
    pub total_pieces: u32,
    /// Total raw byte length of the whole file.
    pub total_len: u64,
    /// BLAKE3 digest of the whole file, lowercase hex.
    pub blake3: String,
    /// Base64 pieces by piece index.
    #[serde(deserialize_with = "de_u32_map")]
    pub pieces: BTreeMap<u32, String>,
    /// Unix millis the image was inserted (render order).
    pub started_millis: u64,
    /// Unix millis of the newest applied move/resize
    /// (0 = never moved). Last-writer-wins key with a
    /// deterministic (start, end) tie-break.
    #[serde(default)]
    pub transform_millis: u64,
    /// Every piece present and digest + magic verified.
    /// Recomputed locally whenever pieces merge — a
    /// sender's claimed flag is never trusted.
    #[serde(default)]
    pub verified: bool,
    /// Rotation about the item centre, millidegrees
    /// clockwise, normalised `0..360000` (0 = unrotated).
    /// A separate last-writer-wins register from the
    /// move/resize transform, so an older build's move
    /// never silently un-rotates the item. Defaulted so
    /// boards/snapshots from before rotation still load.
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub rotation_millidegrees: i32,
    /// Unix millis of the newest applied rotation
    /// (0 = never rotated). LWW key, tie-broken by the
    /// angle itself.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub rotation_millis: u64,
    /// Visible crop window (full = uncropped). A
    /// separate last-writer-wins register from the
    /// move/resize transform and rotation, so an older
    /// build's move never silently un-crops the image.
    /// Defaulted so boards/snapshots from before crop
    /// still load.
    #[serde(default, skip_serializing_if = "is_full_crop")]
    pub crop: CanvasImageCrop,
    /// Unix millis of the newest applied crop (0 = never
    /// cropped). LWW key, tie-broken by the window.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub crop_millis: u64,
}

impl CanvasImage {
    /// Rotation pivot: centre of the placement box.
    #[must_use]
    pub fn centre(&self) -> [f64; 2] {
        box_centre(self.start, self.end)
    }

    /// Whether the whole verified file is present.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.verified
    }

    /// Raw bytes received so far (sum of piece lengths),
    /// for placeholder progress. Exact: piece lengths are
    /// validated against the declared total on apply.
    #[must_use]
    pub fn received_len(&self) -> u64 {
        self.pieces
            .values()
            .map(|piece| u64::try_from(base64_decoded_len(piece)).unwrap_or(0))
            .sum()
    }

    /// The assembled file bytes, only when complete and
    /// verified. `None` for a partial/corrupt image —
    /// callers render a placeholder instead.
    #[must_use]
    pub fn bytes(&self) -> Option<Vec<u8>> {
        if !self.verified {
            return None;
        }
        let mut out = Vec::with_capacity(usize::try_from(self.total_len).ok()?);
        for index in 0..self.total_pieces {
            out.extend(canvas_base64_decode(self.pieces.get(&index)?)?);
        }
        (u64::try_from(out.len()).ok()? == self.total_len).then_some(out)
    }

    /// Recompute `verified` from the pieces present:
    /// all pieces, exact total length, magic matches the
    /// claimed format, BLAKE3 digest matches.
    fn refresh_verified(&mut self) {
        self.verified = false;
        if u32::try_from(self.pieces.len()).ok() != Some(self.total_pieces)
            || self.total_pieces == 0
        {
            return;
        }
        let Some(bytes) = self.assemble_unchecked() else {
            return;
        };
        self.verified = u64::try_from(bytes.len()).ok() == Some(self.total_len)
            && self.format.magic_ok(&bytes)
            && blake3::hash(&bytes).to_hex().as_str() == self.blake3;
    }

    fn assemble_unchecked(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        for index in 0..self.total_pieces {
            out.extend(canvas_base64_decode(self.pieces.get(&index)?)?);
        }
        Some(out)
    }
}

/// Whether image placement geometry is well-formed:
/// corners on the board and a non-degenerate box.
#[must_use]
pub fn canvas_image_geometry_ok(start: CanvasPoint, end: CanvasPoint) -> bool {
    [start, end]
        .iter()
        .all(|[x, y]| (0..=CANVAS_COORD_MAX).contains(x) && (0..=CANVAS_COORD_MAX).contains(y))
        && start[0] != end[0]
        && start[1] != end[1]
}

/// Whether declared image metadata is self-consistent:
/// geometry on the board, piece count/length agreeing
/// with the piece size, and a 64-hex-digit digest. This
/// bounds nothing about image size — any total is fine
/// as long as the arithmetic agrees, so a forged header
/// cannot make receivers expect (or allocate) nonsense.
#[must_use]
pub fn canvas_image_metadata_ok(
    start: CanvasPoint,
    end: CanvasPoint,
    total_pieces: u32,
    total_len: u64,
    blake3_hex: &str,
) -> bool {
    if !canvas_image_geometry_ok(start, end) || total_pieces == 0 || total_len == 0 {
        return false;
    }
    let piece = u64::try_from(IMAGE_BYTES_PER_PIECE).unwrap_or(u64::MAX);
    let pieces = u64::from(total_pieces);
    // (pieces-1)*piece < total_len <= pieces*piece
    if total_len <= (pieces - 1) * piece || total_len > pieces * piece {
        return false;
    }
    blake3_hex.len() == 64 && blake3_hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Expected raw length of piece `index` of an image.
fn image_piece_len(total_pieces: u32, total_len: u64, index: u32) -> Option<usize> {
    if index >= total_pieces {
        return None;
    }
    let piece = u64::try_from(IMAGE_BYTES_PER_PIECE).ok()?;
    let remaining = total_len.checked_sub(u64::from(index) * piece)?;
    usize::try_from(remaining.min(piece)).ok()
}

/// Whether one image piece is well-formed: strict
/// base64, exact expected length, and (piece 0) magic
/// matching the claimed format.
fn canvas_image_piece_ok(
    format: CanvasImageFormat,
    total_pieces: u32,
    total_len: u64,
    index: u32,
    data: &str,
) -> bool {
    let Some(expected) = image_piece_len(total_pieces, total_len, index) else {
        return false;
    };
    // Bound the decode work by the declared piece size
    // before touching the string.
    if data.len() > IMAGE_BYTES_PER_PIECE.div_ceil(3) * 4 {
        return false;
    }
    let Some(bytes) = canvas_base64_decode(data) else {
        return false;
    };
    bytes.len() == expected && (index != 0 || format.magic_ok(&bytes))
}

/// Squared distance from `point` to an image box: 0
/// inside, else to the nearest edge. Hit-testing for
/// the move tool only — never on the wire.
#[must_use]
pub fn image_hit_distance_sq(
    start: CanvasPoint,
    end: CanvasPoint,
    rotation_millidegrees: i32,
    point: CanvasPoint,
) -> i64 {
    // Tested in the unrotated frame, so the box the
    // finger grabs is the rotated box on screen.
    let point = if rotation_millidegrees == 0 {
        point
    } else {
        unrotated_point(point, box_centre(start, end), rotation_millidegrees)
    };
    let (x0, x1) = (start[0].min(end[0]), start[0].max(end[0]));
    let (y0, y1) = (start[1].min(end[1]), start[1].max(end[1]));
    let dx = i64::from((x0 - point[0]).max(point[0] - x1).max(0));
    let dy = i64::from((y0 - point[1]).max(point[1] - y1).max(0));
    dx * dx + dy * dy
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 encoding (with padding), for image
/// pieces and SVG data URIs. Hand-rolled so the core
/// crate needs no extra dependency for one codec; the
/// decoder below is strict (canonical padding and pad
/// bits), so non-canonical pieces are refused, not
/// reinterpreted.
#[must_use]
pub fn canvas_base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            u32::from(chunk[0]),
            u32::from(*chunk.get(1).unwrap_or(&0)),
            u32::from(*chunk.get(2).unwrap_or(&0)),
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        #[expect(clippy::cast_possible_truncation)]
        let pick = |shift: u32| BASE64_ALPHABET[((n >> shift) & 0x3F) as usize] as char;
        out.push(pick(18));
        out.push(pick(12));
        out.push(if chunk.len() > 1 { pick(6) } else { '=' });
        out.push(if chunk.len() > 2 { pick(0) } else { '=' });
    }
    out
}

/// Strict base64 decoding: canonical alphabet, padding
/// only at the end (max two), zero pad bits, length a
/// multiple of four. `None` for anything else.
#[must_use]
pub fn canvas_base64_decode(data: &str) -> Option<Vec<u8>> {
    let bytes = data.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let value = |byte: u8| -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let padding = bytes.iter().rev().take_while(|b| **b == b'=').count();
    if padding > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, quad) in bytes.chunks_exact(4).enumerate() {
        let last = (index + 1) * 4 == bytes.len();
        let pad = if last { padding } else { 0 };
        let mut n: u32 = 0;
        for (offset, byte) in quad.iter().enumerate() {
            n <<= 6;
            if offset < 4 - pad {
                n |= value(*byte)?;
            } else if *byte != b'=' {
                return None;
            }
        }
        // Canonical pad bits must be zero.
        if (pad == 1 && n & 0xFF != 0) || (pad == 2 && n & 0xFFFF != 0) {
            return None;
        }
        #[expect(clippy::cast_possible_truncation)]
        {
            out.push((n >> 16) as u8);
            if pad < 2 {
                out.push((n >> 8) as u8);
            }
            if pad < 1 {
                out.push(n as u8);
            }
        }
    }
    Some(out)
}

/// Decoded length of a base64 string without decoding
/// (0 when the shape is not canonical length/padding).
fn base64_decoded_len(data: &str) -> usize {
    let bytes = data.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return 0;
    }
    let padding = bytes.iter().rev().take_while(|b| **b == b'=').count();
    if padding > 2 {
        return 0;
    }
    bytes.len() / 4 * 3 - padding
}

/// Which kind of board item an id names, for the unified
/// z-order paint list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanvasItemKind {
    /// Freehand stroke.
    Stroke,
    /// Text label.
    Text,
    /// Geometric shape.
    Shape,
    /// Inserted image.
    Image,
}

/// One item's explicit layer: a fractional z-key chosen
/// between its neighbours at reorder time. Last-writer-wins
/// per item by `z_millis`, tie-broken by the key itself, so
/// concurrent reorders of the same item converge in any
/// delivery order; concurrent reorders of different items
/// both apply and the deterministic sort (key, placed time,
/// id) gives every member the identical paint order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasZOrder {
    /// Author peer id (must equal the item author).
    pub author: String,
    /// Fractional layer key, lexicographic.
    pub key: Vec<i64>,
    /// Unix millis the reorder was made (LWW key).
    pub z_millis: u64,
}

impl CanvasZOrder {
    fn order_key(&self) -> (u64, &[i64]) {
        (self.z_millis, &self.key)
    }
}

/// One z-order entry in a snapshot chunk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasZOrderEntry {
    /// Item the layer belongs to.
    pub item_id: Uuid,
    /// Author peer id (must equal the item author).
    pub author: String,
    /// Fractional layer key, lexicographic.
    pub key: Vec<i64>,
    /// Unix millis the reorder was made (LWW key).
    pub z_millis: u64,
}

/// One live item in unified paint order (back to front).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanvasItemRef {
    /// Item id.
    pub id: Uuid,
    /// Which kind of item.
    pub kind: CanvasItemKind,
    /// Author peer id.
    pub author: String,
    /// Unix millis the item was placed.
    pub started_millis: u64,
    /// Effective fractional layer key: the explicit reorder
    /// key when the author set one, else the legacy layer
    /// (images behind strokes/shapes behind texts, then
    /// placed time) so pre-z-order boards render unchanged.
    pub z_key: Vec<i64>,
}

/// A one-tap layer move for the selected item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanvasZDirection {
    /// Above every other item.
    Front,
    /// Below every other item.
    Back,
    /// One step towards the front.
    Forward,
    /// One step towards the back.
    Backward,
}

/// Whether a fractional z-key is well-formed: non-empty
/// and within the anti-DoS frame bound.
#[must_use]
pub fn canvas_z_key_ok(key: &[i64]) -> bool {
    !key.is_empty() && key.len() <= CANVAS_Z_KEY_MAX_LEN
}

/// A fractional key strictly between `before` and `after`
/// (either may be open-ended), lexicographically. Repeated
/// one-step moves between the same pair extend the key by
/// one element; front/back renormalise short again, so the
/// length bound never blocks re-layering. Equal neighbours
/// (same legacy layer + placed millis) cannot have a key
/// strictly between them — the result lands just after
/// both, still one step forward, and the (key, placed
/// time, id) sort stays deterministic on every member.
#[must_use]
pub fn canvas_z_key_between(before: Option<&[i64]>, after: Option<&[i64]>) -> Vec<i64> {
    match (before, after) {
        (None, None) => vec![1, 0],
        (Some(last), None) => {
            let mut key = last.to_vec();
            if key.len() < 2 {
                key.push(0);
            }
            let tail = key.len() - 1;
            key[tail] = key[tail].saturating_add(1);
            key
        }
        (None, Some(first)) => {
            let mut key = first.to_vec();
            if key.len() < 2 {
                key.push(0);
            }
            let tail = key.len() - 1;
            if key[tail] > i64::MIN {
                key[tail] -= 1;
            } else {
                key[0] = key[0].saturating_sub(1);
                key[tail] = 0;
            }
            key
        }
        (Some(a), Some(b)) => {
            if a >= b {
                let mut key = a.to_vec();
                key.push(0);
                return key;
            }
            let mut index = 0;
            while index < a.len().min(b.len()) && a[index] == b[index] {
                index += 1;
            }
            if index == a.len() {
                // `a` is a prefix of `b`: extend below b's
                // next element (still above `a` itself).
                let mut key = a.to_vec();
                key.push(b[index].saturating_sub(1));
                key
            } else if b[index] - a[index] > 1 {
                let mut key = a[..index].to_vec();
                key.push(a[index] + (b[index] - a[index]) / 2);
                key
            } else {
                // Adjacent at the differing element: any
                // extension of `a` stays below `b`.
                let mut key = a.to_vec();
                key.push(0);
                key
            }
        }
    }
}

/// One whiteboard operation on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CanvasOp {
    /// One segment of a stroke (segment 0 creates it).
    Segment {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Stroke id.
        stroke_id: Uuid,
        /// Author peer id (must equal the frame sender).
        author: String,
        /// Epoch the stroke was drawn in.
        epoch: u64,
        /// Stroke colour, `0xRRGGBB`.
        color: u32,
        /// Stroke width, normalised units.
        width: u32,
        /// Segment index within the stroke.
        segment: u32,
        /// Points in this segment.
        points: Vec<CanvasPoint>,
        /// Unix millis the stroke started.
        started_millis: u64,
    },
    /// Move and/or resize one stroke (author only).
    /// Carries the whole affine transform (anchor, offset,
    /// uniform scale), so one frame moves a stroke of any
    /// length and segments arriving later land already
    /// transformed; last-writer-wins by
    /// `transform_millis` with a deterministic tie-break.
    /// Points/colour/width never change here.
    StrokeTransform {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Stroke id.
        stroke_id: Uuid,
        /// Author peer id (must equal the frame sender).
        author: String,
        /// Epoch the stroke lives in.
        epoch: u64,
        /// Raw-coordinate anchor the scale pivots on.
        anchor: CanvasPoint,
        /// Translation after scaling (may be negative).
        offset: CanvasPoint,
        /// Uniform scale, permille (1000 = drawn size).
        scale_permille: u32,
        /// Unix millis the transform was made.
        transform_millis: u64,
    },
    /// One piece of a text label (piece 0 creates it).
    TextPiece {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Text id.
        text_id: Uuid,
        /// Author peer id (must equal the frame sender).
        author: String,
        /// Epoch the text was placed in.
        epoch: u64,
        /// Text colour, `0xRRGGBB`.
        color: u32,
        /// Font size, normalised units.
        size: u32,
        /// Top-left position, normalised coordinates.
        position: CanvasPoint,
        /// Piece index within the label.
        piece: u32,
        /// Characters in this piece.
        text: String,
        /// Unix millis the text was placed.
        started_millis: u64,
    },
    /// Move and/or resize one text label (author only).
    /// Carries the full new geometry, so one frame is the
    /// whole transform; last-writer-wins by
    /// `transform_millis` with a deterministic tie-break.
    TextTransform {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Text id.
        text_id: Uuid,
        /// Author peer id (must equal the frame sender).
        author: String,
        /// Epoch the label lives in.
        epoch: u64,
        /// New top-left position, normalised coordinates.
        position: CanvasPoint,
        /// New font size, normalised units.
        size: u32,
        /// Unix millis the transform was made.
        transform_millis: u64,
    },
    /// Place one geometric shape (one frame, whole shape).
    Shape {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Shape id.
        shape_id: Uuid,
        /// Author peer id (must equal the frame sender).
        author: String,
        /// Epoch the shape was placed in.
        epoch: u64,
        /// Which shape.
        kind: CanvasShapeKind,
        /// Outline/fill colour, `0xRRGGBB`.
        color: u32,
        /// Outline width, normalised units.
        width: u32,
        /// Paint the enclosed area (closed kinds).
        filled: bool,
        /// Drag start corner, normalised coordinates.
        start: CanvasPoint,
        /// Drag end corner, normalised coordinates.
        end: CanvasPoint,
        /// Unix millis the shape was placed.
        started_millis: u64,
    },
    /// Move and/or resize one shape (author only).
    /// Carries the full new corners, so one frame is the
    /// whole transform; last-writer-wins by
    /// `transform_millis` with a deterministic tie-break.
    /// Kind/colour/width/filled never change here.
    ShapeTransform {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Shape id.
        shape_id: Uuid,
        /// Author peer id (must equal the frame sender).
        author: String,
        /// Epoch the shape lives in.
        epoch: u64,
        /// New drag start corner, normalised coordinates.
        start: CanvasPoint,
        /// New drag end corner, normalised coordinates.
        end: CanvasPoint,
        /// Unix millis the transform was made.
        transform_millis: u64,
    },
    /// One piece of an inserted image (any piece creates
    /// it; every piece carries the full metadata so pieces
    /// apply in any order). The image renders only once
    /// all pieces are present and the digest verifies.
    ImagePiece {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Image id.
        image_id: Uuid,
        /// Author peer id (must equal the frame sender).
        author: String,
        /// Epoch the image was inserted in.
        epoch: u64,
        /// Raster format of the bytes.
        format: CanvasImageFormat,
        /// Top-left corner, normalised coordinates.
        start: CanvasPoint,
        /// Bottom-right corner, normalised coordinates.
        end: CanvasPoint,
        /// Piece index within the file.
        piece: u32,
        /// Total pieces in the file.
        total_pieces: u32,
        /// Total raw byte length of the file.
        total_len: u64,
        /// BLAKE3 digest of the whole file, hex.
        blake3: String,
        /// This piece, base64.
        data: String,
        /// Unix millis the image was inserted.
        started_millis: u64,
    },
    /// Move and/or resize one image (author only).
    /// Carries the full new corners; last-writer-wins by
    /// `transform_millis` with a deterministic tie-break.
    /// Bytes/format never change here.
    ImageTransform {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Image id.
        image_id: Uuid,
        /// Author peer id (must equal the frame sender).
        author: String,
        /// Epoch the image lives in.
        epoch: u64,
        /// New top-left corner, normalised coordinates.
        start: CanvasPoint,
        /// New bottom-right corner, normalised coordinates.
        end: CanvasPoint,
        /// Unix millis the transform was made.
        transform_millis: u64,
    },
    /// Crop one image (author only): set its visible
    /// window. One frame carries the whole window; the
    /// bytes never change, so un-cropping restores the
    /// full picture. Older builds drop the unknown op
    /// and keep showing the full image.
    ImageCrop {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Image id.
        image_id: Uuid,
        /// Author peer id (must equal the frame sender and
        /// the image author).
        author: String,
        /// Epoch the image lives in.
        epoch: u64,
        /// Visible window, permille of the source.
        crop: CanvasImageCrop,
        /// Unix millis the crop was made (LWW key).
        crop_millis: u64,
    },
    /// Re-layer one item (author only): set its fractional
    /// z-key. One frame carries the whole layer; older
    /// builds drop the unknown op and keep legacy order.
    ZOrder {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Item to re-layer (any kind).
        item_id: Uuid,
        /// Author peer id (must equal the frame sender and
        /// the item author).
        author: String,
        /// Epoch the item lives in.
        epoch: u64,
        /// New fractional layer key, lexicographic.
        key: Vec<i64>,
        /// Unix millis the reorder was made (LWW key).
        z_millis: u64,
    },
    /// Rotate one item about its centre (author only):
    /// set its rotation register. One frame carries the
    /// whole angle; older builds drop the unknown op and
    /// keep the item unrotated. Separate from the
    /// move/resize transform so neither register rewinds
    /// the other.
    Rotate {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Item to rotate (any kind).
        item_id: Uuid,
        /// Author peer id (must equal the frame sender and
        /// the item author).
        author: String,
        /// Epoch the item lives in.
        epoch: u64,
        /// Angle, millidegrees clockwise (normalised on
        /// apply).
        millidegrees: i32,
        /// Unix millis the rotation was made (LWW key).
        rotation_millis: u64,
    },
    /// Erase one stroke, text label, shape or image
    /// (author only).
    Erase {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Stroke to erase.
        stroke_id: Uuid,
        /// Author peer id (must equal the frame sender).
        author: String,
    },
    /// Clear the board: move to `epoch` (must be newer).
    Clear {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Who cleared (must equal the frame sender).
        author: String,
        /// New epoch.
        epoch: u64,
    },
    /// Ask members for a full snapshot (late join / resync).
    SyncRequest {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Requester peer id (must equal the frame sender).
        author: String,
    },
    /// One bounded chunk of a full-board snapshot answering
    /// a sync request. Sent to the requester only, never
    /// fanned out. Strokes may be split across chunks at
    /// segment boundaries; each chunk merges independently
    /// (idempotent, any order), so a board of any size
    /// converges chunk by chunk. `index`/`total` are
    /// progress/diagnostic only — merge never waits for
    /// the whole set.
    SnapshotChunk {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Sender peer id (must equal the frame sender).
        author: String,
        /// Board epoch every chunk of this snapshot shares.
        epoch: u64,
        /// Id shared by every chunk of one snapshot answer.
        snapshot_id: Uuid,
        /// Chunk index within the answer (`< total`).
        index: u32,
        /// Total chunks in the answer.
        total: u32,
        /// Stroke pieces in this chunk (whole segments).
        strokes: Vec<CanvasStroke>,
        /// Text pieces in this chunk (whole pieces).
        /// Defaulted so older builds' chunks still parse.
        #[serde(default)]
        texts: Vec<CanvasText>,
        /// Shapes in this chunk. Defaulted so older builds'
        /// chunks still parse.
        #[serde(default)]
        shapes: Vec<CanvasShape>,
        /// Image pieces in this chunk (whole pieces).
        /// Defaulted so older builds' chunks still parse.
        #[serde(default)]
        images: Vec<CanvasImage>,
        /// Erased item ids in this chunk (tombstones).
        tombstones: Vec<Uuid>,
        /// Explicit z-order layers in this chunk.
        /// Defaulted so older builds' chunks still parse.
        #[serde(default)]
        z_orders: Vec<CanvasZOrderEntry>,
        /// Held rotations for items not in this chunk.
        /// Defaulted so older builds' chunks still parse.
        #[serde(default)]
        rotations: Vec<CanvasRotationEntry>,
        /// Held image crops for images not in this chunk.
        /// Defaulted so older builds' chunks still parse.
        #[serde(default)]
        image_crops: Vec<CanvasImageCropEntry>,
    },
    /// Legacy whole-board snapshot in one frame, kept so
    /// older builds' answers still merge. New code answers
    /// with [`CanvasOp::SnapshotChunk`]s via
    /// [`CanvasBoard::snapshot_ops`], which has no size
    /// bound.
    Snapshot {
        /// Conversation the board belongs to.
        conversation_id: Uuid,
        /// Sender peer id (must equal the frame sender).
        author: String,
        /// Board epoch.
        epoch: u64,
        /// Live strokes at that epoch.
        strokes: Vec<CanvasStroke>,
        /// Live text labels at that epoch.
        #[serde(default)]
        texts: Vec<CanvasText>,
        /// Live shapes at that epoch.
        #[serde(default)]
        shapes: Vec<CanvasShape>,
        /// Live images at that epoch.
        #[serde(default)]
        images: Vec<CanvasImage>,
        /// Erased item ids (tombstones).
        tombstones: Vec<Uuid>,
        /// Explicit z-order layers. Defaulted so older
        /// builds' snapshots still parse.
        #[serde(default)]
        z_orders: Vec<CanvasZOrderEntry>,
        /// Held rotations. Defaulted so older builds'
        /// snapshots still parse.
        #[serde(default)]
        rotations: Vec<CanvasRotationEntry>,
        /// Held image crops for images not in this chunk.
        /// Defaulted so older builds' chunks still parse.
        #[serde(default)]
        image_crops: Vec<CanvasImageCropEntry>,
    },
}

impl CanvasOp {
    /// Conversation this op belongs to.
    #[must_use]
    pub fn conversation_id(&self) -> Uuid {
        match self {
            Self::Segment {
                conversation_id, ..
            }
            | Self::StrokeTransform {
                conversation_id, ..
            }
            | Self::TextPiece {
                conversation_id, ..
            }
            | Self::TextTransform {
                conversation_id, ..
            }
            | Self::Shape {
                conversation_id, ..
            }
            | Self::ShapeTransform {
                conversation_id, ..
            }
            | Self::ImagePiece {
                conversation_id, ..
            }
            | Self::ImageTransform {
                conversation_id, ..
            }
            | Self::ImageCrop {
                conversation_id, ..
            }
            | Self::ZOrder {
                conversation_id, ..
            }
            | Self::Rotate {
                conversation_id, ..
            }
            | Self::Erase {
                conversation_id, ..
            }
            | Self::Clear {
                conversation_id, ..
            }
            | Self::SyncRequest {
                conversation_id, ..
            }
            | Self::SnapshotChunk {
                conversation_id, ..
            }
            | Self::Snapshot {
                conversation_id, ..
            } => *conversation_id,
        }
    }

    /// Claimed author; the app checks it against the
    /// authenticated frame sender before applying.
    #[must_use]
    pub fn author(&self) -> &str {
        match self {
            Self::Segment { author, .. }
            | Self::StrokeTransform { author, .. }
            | Self::TextPiece { author, .. }
            | Self::TextTransform { author, .. }
            | Self::Shape { author, .. }
            | Self::ShapeTransform { author, .. }
            | Self::ImagePiece { author, .. }
            | Self::ImageTransform { author, .. }
            | Self::ImageCrop { author, .. }
            | Self::ZOrder { author, .. }
            | Self::Rotate { author, .. }
            | Self::Erase { author, .. }
            | Self::Clear { author, .. }
            | Self::SyncRequest { author, .. }
            | Self::SnapshotChunk { author, .. }
            | Self::Snapshot { author, .. } => author,
        }
    }

    /// Serialise into the ratchet custom frame.
    ///
    /// # Errors
    ///
    /// Returns an error when serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: CANVAS_FRAME_KIND.to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Parse a custom frame. `Ok(None)` for other kinds
    /// (forward-compatible: unknown kinds are ignored).
    ///
    /// # Errors
    ///
    /// Returns an error when the payload is malformed.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != CANVAS_FRAME_KIND {
            return Ok(None);
        }
        serde_json::from_str(&frame.payload_json)
            .map(Some)
            .map_err(|e| MessagingError::Invalid(format!("whiteboard frame: {e}")))
    }
}

/// What applying an op did. Anything but the applied
/// variants leaves the board untouched and is not an
/// error: stale, duplicate or unauthorised ops drop
/// quietly so one bad frame cannot break the receive loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanvasOutcome {
    /// A segment was stored (new stroke or continuation).
    SegmentApplied,
    /// A stroke move/resize was applied (or held pending
    /// its stroke's segments).
    StrokeTransformed,
    /// A text piece was stored (new label or continuation).
    TextApplied,
    /// A label move/resize was applied (or held pending
    /// its label's pieces).
    TextTransformed,
    /// A shape was placed.
    ShapeApplied,
    /// A shape move/resize was applied (or held pending
    /// its shape).
    ShapeTransformed,
    /// An image piece was stored (new image or
    /// continuation; complete only when verified).
    ImageApplied,
    /// An image move/resize was applied (or held pending
    /// its image).
    ImageTransformed,
    /// An image crop was applied (or held pending its
    /// image's pieces).
    ImageCropped,
    /// An item was re-layered (or the layer is held until
    /// its item arrives).
    ZOrdered,
    /// An item was rotated (or the rotation is held until
    /// its item arrives).
    Rotated,
    /// The stroke was erased (tombstone recorded).
    Erased,
    /// The board cleared to a newer epoch.
    Cleared,
    /// A snapshot merged into the board.
    SnapshotMerged,
    /// A sync request: the caller should answer with a
    /// snapshot to the requester.
    SyncRequested,
    /// Duplicate segment / already-erased / stale clear.
    Duplicate,
    /// Stroke from an older epoch than the board (a clear
    /// already won over it).
    StaleEpoch,
    /// Erase for a stroke by someone else, or an op whose
    /// claimed author is not the authenticated sender.
    NotAuthor,
    /// Malformed op (coordinates/width out of range, empty
    /// segment, oversized segment).
    Invalid,
}

/// The board for one conversation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasBoard {
    /// Current epoch; bumped by every clear.
    pub epoch: u64,
    /// Live strokes by id.
    pub strokes: HashMap<Uuid, CanvasStroke>,
    /// Live text labels by id. Defaulted so boards saved
    /// before the text tool still load.
    #[serde(default)]
    pub texts: HashMap<Uuid, CanvasText>,
    /// Live shapes by id. Defaulted so boards saved
    /// before the shapes tool still load.
    #[serde(default)]
    pub shapes: HashMap<Uuid, CanvasShape>,
    /// Live images by id. Defaulted so boards saved
    /// before image insert still load.
    #[serde(default)]
    pub images: HashMap<Uuid, CanvasImage>,
    /// Erased stroke ids. Kept so late segments of an
    /// erased stroke cannot resurrect it. Cleared with
    /// the epoch (old-epoch strokes drop by epoch anyway).
    pub tombstones: BTreeSet<Uuid>,
    /// Moves/resizes waiting for their stroke to arrive,
    /// by stroke id. Defaulted for pre-transform saved
    /// boards; cleared with the epoch and on erase.
    #[serde(default)]
    pub pending_stroke_transforms: HashMap<Uuid, CanvasStrokeTransform>,
    /// Moves/resizes waiting for their label to arrive,
    /// by text id. Defaulted for pre-move saved boards;
    /// cleared with the epoch and on erase.
    #[serde(default)]
    pub pending_transforms: HashMap<Uuid, CanvasTextTransform>,
    /// Moves/resizes waiting for their shape to arrive,
    /// by shape id. Defaulted for pre-move saved boards;
    /// cleared with the epoch and on erase.
    #[serde(default)]
    pub pending_shape_transforms: HashMap<Uuid, CanvasShapeTransform>,
    /// Moves/resizes waiting for their image to arrive,
    /// by image id. Defaulted for pre-image saved boards;
    /// cleared with the epoch and on erase.
    #[serde(default)]
    pub pending_image_transforms: HashMap<Uuid, CanvasImageTransform>,
    /// Explicit z-order layers by item id. An entry whose
    /// item has not arrived yet is held here and applies
    /// when it lands — but only when its author matches
    /// the item author, so a planted foreign layer never
    /// moves someone else's item. Defaulted for boards
    /// saved before z-order; cleared with the epoch and
    /// on erase.
    #[serde(default)]
    pub z_orders: HashMap<Uuid, CanvasZOrder>,
    /// Rotations waiting for their item to arrive, by
    /// item id. Applied on landing only when the author
    /// matches the item author, so a planted foreign
    /// rotation never turns someone else's item.
    /// Defaulted for boards saved before rotation;
    /// cleared with the epoch and on erase.
    #[serde(default)]
    pub pending_rotations: HashMap<Uuid, CanvasRotation>,
    /// Crops waiting for their image to arrive, by image
    /// id. Applied on landing only when the author
    /// matches the image author, so a planted foreign
    /// crop never windows someone else's image.
    /// Defaulted for boards saved before crop; cleared
    /// with the epoch and on erase.
    #[serde(default)]
    pub pending_image_crops: HashMap<Uuid, CanvasImageCropRegister>,
}

impl CanvasBoard {
    /// Adopt a newer epoch (a clear we missed): every
    /// pre-clear item and pending transform drops.
    fn adopt_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
        self.strokes.clear();
        self.texts.clear();
        self.shapes.clear();
        self.images.clear();
        self.tombstones.clear();
        self.pending_stroke_transforms.clear();
        self.pending_transforms.clear();
        self.pending_shape_transforms.clear();
        self.pending_image_transforms.clear();
        self.z_orders.clear();
        self.pending_rotations.clear();
        self.pending_image_crops.clear();
    }

    /// Live strokes in render order (start time, then id
    /// for a deterministic tie-break every member shares).
    #[must_use]
    pub fn ordered_strokes(&self) -> Vec<&CanvasStroke> {
        let mut strokes: Vec<&CanvasStroke> = self.strokes.values().collect();
        strokes.sort_by(|a, b| {
            a.started_millis
                .cmp(&b.started_millis)
                .then_with(|| a.id.cmp(&b.id))
        });
        strokes
    }

    /// Live text labels in render order (placed time,
    /// then id tie-break, same rule as strokes).
    #[must_use]
    pub fn ordered_texts(&self) -> Vec<&CanvasText> {
        let mut texts: Vec<&CanvasText> = self.texts.values().collect();
        texts.sort_by(|a, b| {
            a.started_millis
                .cmp(&b.started_millis)
                .then_with(|| a.id.cmp(&b.id))
        });
        texts
    }

    /// Live shapes in render order (placed time, then id
    /// tie-break, same rule as strokes and texts).
    #[must_use]
    pub fn ordered_shapes(&self) -> Vec<&CanvasShape> {
        let mut shapes: Vec<&CanvasShape> = self.shapes.values().collect();
        shapes.sort_by(|a, b| {
            a.started_millis
                .cmp(&b.started_millis)
                .then_with(|| a.id.cmp(&b.id))
        });
        shapes
    }

    /// Live images in render order (inserted time, then
    /// id tie-break, same rule as strokes).
    #[must_use]
    pub fn ordered_images(&self) -> Vec<&CanvasImage> {
        let mut images: Vec<&CanvasImage> = self.images.values().collect();
        images.sort_by(|a, b| {
            a.started_millis
                .cmp(&b.started_millis)
                .then_with(|| a.id.cmp(&b.id))
        });
        images
    }

    /// Author of a live item, whichever kind it is.
    #[must_use]
    pub fn item_author(&self, item_id: Uuid) -> Option<&str> {
        if let Some(item) = self.strokes.get(&item_id) {
            return Some(&item.author);
        }
        if let Some(item) = self.texts.get(&item_id) {
            return Some(&item.author);
        }
        if let Some(item) = self.shapes.get(&item_id) {
            return Some(&item.author);
        }
        self.images.get(&item_id).map(|item| item.author.as_str())
    }

    /// Current rotation of a live item
    /// `(millidegrees, rotation_millis)`, whichever kind.
    #[must_use]
    pub fn item_rotation(&self, item_id: Uuid) -> Option<(i32, u64)> {
        if let Some(item) = self.strokes.get(&item_id) {
            return Some((item.rotation_millidegrees, item.rotation_millis));
        }
        if let Some(item) = self.texts.get(&item_id) {
            return Some((item.rotation_millidegrees, item.rotation_millis));
        }
        if let Some(item) = self.shapes.get(&item_id) {
            return Some((item.rotation_millidegrees, item.rotation_millis));
        }
        self.images
            .get(&item_id)
            .map(|item| (item.rotation_millidegrees, item.rotation_millis))
    }

    /// Build the op that rotates our own item by
    /// `delta_millidegrees` from its current angle, or
    /// `None` when the item is not ours / the step is a
    /// whole turn. The stamp is forced past the item's
    /// current rotation version, so rapid taps in one
    /// millisecond still order.
    #[must_use]
    pub fn rotate_op_for(
        &self,
        conversation_id: Uuid,
        item_id: Uuid,
        author: &str,
        delta_millidegrees: i32,
        rotation_millis: u64,
    ) -> Option<CanvasOp> {
        if self.item_author(item_id) != Some(author) {
            return None;
        }
        let (current, version) = self.item_rotation(item_id)?;
        let angle = normalize_rotation_millidegrees(current.saturating_add(delta_millidegrees));
        if angle == normalize_rotation_millidegrees(current) {
            return None;
        }
        Some(rotation_op(
            conversation_id,
            item_id,
            author,
            self.epoch,
            angle,
            rotation_millis.max(version + 1),
        ))
    }

    /// Current crop of a live image
    /// `(window, crop_millis)`, if it exists.
    #[must_use]
    pub fn image_crop(&self, image_id: Uuid) -> Option<(CanvasImageCrop, u64)> {
        self.images
            .get(&image_id)
            .map(|image| (image.crop, image.crop_millis))
    }

    /// Build the op that steps our own image's crop one
    /// button tap (`direction > 0` tighter, `< 0` looser,
    /// `0` reset to full), or `None` when the image is
    /// not ours / the step changes nothing. The stamp is
    /// forced past the image's current crop version, so
    /// rapid taps in one millisecond still order.
    #[must_use]
    pub fn crop_op_for(
        &self,
        conversation_id: Uuid,
        image_id: Uuid,
        author: &str,
        direction: i32,
        crop_millis: u64,
    ) -> Option<CanvasOp> {
        let image = self.images.get(&image_id)?;
        if image.author != author {
            return None;
        }
        let crop = stepped_image_crop(image.crop, direction)?;
        Some(image_crop_op(
            conversation_id,
            image_id,
            author,
            self.epoch,
            crop,
            crop_millis.max(image.crop_millis + 1),
        ))
    }

    /// Build the op that sets our own image's crop to an
    /// arbitrary freeform window (a handle drag's final
    /// window), or `None` when the image is not ours, the
    /// window is invalid, or it already equals the current
    /// crop. Same stamp rule as the stepped buttons.
    #[must_use]
    pub fn crop_window_op_for(
        &self,
        conversation_id: Uuid,
        image_id: Uuid,
        author: &str,
        crop: CanvasImageCrop,
        crop_millis: u64,
    ) -> Option<CanvasOp> {
        let image = self.images.get(&image_id)?;
        if image.author != author || !canvas_image_crop_ok(crop) || crop == image.crop {
            return None;
        }
        Some(image_crop_op(
            conversation_id,
            image_id,
            author,
            self.epoch,
            crop,
            crop_millis.max(image.crop_millis + 1),
        ))
    }

    /// Build the op that fits our own image's crop to a
    /// pixel aspect ratio preset (see
    /// [`aspect_image_crop`]), or `None` when the image
    /// is not ours / already at that ratio / the source
    /// size is unknown. Same stamp rule as the buttons.
    #[must_use]
    #[expect(clippy::too_many_arguments)]
    pub fn crop_aspect_op_for(
        &self,
        conversation_id: Uuid,
        image_id: Uuid,
        author: &str,
        source_width_px: u32,
        source_height_px: u32,
        ratio_width: u32,
        ratio_height: u32,
        crop_millis: u64,
    ) -> Option<CanvasOp> {
        let image = self.images.get(&image_id)?;
        if image.author != author {
            return None;
        }
        let crop = aspect_image_crop(
            image.crop,
            source_width_px,
            source_height_px,
            ratio_width,
            ratio_height,
        )?;
        Some(image_crop_op(
            conversation_id,
            image_id,
            author,
            self.epoch,
            crop,
            crop_millis.max(image.crop_millis + 1),
        ))
    }

    /// Take a held crop for a just-landed image when it
    /// is the image author's and newer than the image's
    /// own register. A foreign held crop is dropped
    /// here, never applied.
    fn take_pending_image_crop(
        &mut self,
        image_id: Uuid,
        author: &str,
        current: (u64, u32, u32, u32, u32),
    ) -> Option<CanvasImageCropRegister> {
        let pending = self.pending_image_crops.remove(&image_id)?;
        (pending.author == author && pending.key() > current).then_some(pending)
    }

    /// Take a held rotation for a just-landed item when
    /// it is the item author's and newer than the item's
    /// own register. A foreign held rotation is dropped
    /// here, never applied.
    fn take_pending_rotation(
        &mut self,
        item_id: Uuid,
        author: &str,
        current: (u64, i32),
    ) -> Option<CanvasRotation> {
        let pending = self.pending_rotations.remove(&item_id)?;
        (pending.author == author && pending.key() > current).then_some(pending)
    }

    /// Every live item in unified paint order, back to
    /// front — the one order screen, PNG and SVG all use.
    /// Explicit author layers win; items never re-layered
    /// keep the legacy order (images, then strokes/shapes
    /// interleaved by placed time, then texts), so boards
    /// from before z-order render pixel-identical.
    #[must_use]
    pub fn ordered_items(&self) -> Vec<CanvasItemRef> {
        let legacy = |layer: i64, started_millis: u64| {
            vec![layer, i64::try_from(started_millis).unwrap_or(i64::MAX)]
        };
        let mut items: Vec<CanvasItemRef> = Vec::new();
        let mut push =
            |id: Uuid, kind: CanvasItemKind, author: &str, started_millis: u64, layer: i64| {
                // A held layer applies only from the item's own
                // author; a foreign planted entry is inert.
                let z_key = match self.z_orders.get(&id) {
                    Some(entry) if entry.author == author && canvas_z_key_ok(&entry.key) => {
                        entry.key.clone()
                    }
                    _ => legacy(layer, started_millis),
                };
                items.push(CanvasItemRef {
                    id,
                    kind,
                    author: author.to_string(),
                    started_millis,
                    z_key,
                });
            };
        for image in self.images.values() {
            push(
                image.id,
                CanvasItemKind::Image,
                &image.author,
                image.started_millis,
                0,
            );
        }
        for stroke in self.strokes.values() {
            push(
                stroke.id,
                CanvasItemKind::Stroke,
                &stroke.author,
                stroke.started_millis,
                1,
            );
        }
        for shape in self.shapes.values() {
            push(
                shape.id,
                CanvasItemKind::Shape,
                &shape.author,
                shape.started_millis,
                1,
            );
        }
        for text in self.texts.values() {
            push(
                text.id,
                CanvasItemKind::Text,
                &text.author,
                text.started_millis,
                2,
            );
        }
        items.sort_by(|a, b| {
            a.z_key
                .cmp(&b.z_key)
                .then_with(|| a.started_millis.cmp(&b.started_millis))
                .then_with(|| a.id.cmp(&b.id))
        });
        items
    }

    /// Build the op that re-layers our own item, or `None`
    /// when the item is not ours / already at that edge.
    /// The new key is chosen between the neighbours the
    /// item will sit between, so one frame moves exactly
    /// one item and concurrent moves of other items merge
    /// untouched. A key grown too deep by repeated one-step
    /// moves renormalises to the front/back short key.
    #[must_use]
    pub fn reorder_op(
        &self,
        conversation_id: Uuid,
        item_id: Uuid,
        author: &str,
        direction: CanvasZDirection,
        z_millis: u64,
    ) -> Option<CanvasOp> {
        let items = self.ordered_items();
        let index = items.iter().position(|item| item.id == item_id)?;
        if items[index].author != author || items.len() < 2 {
            return None;
        }
        let millis = i64::try_from(z_millis).unwrap_or(i64::MAX);
        let front_key = || vec![4, millis];
        let back_key = || vec![-1, millis.saturating_neg()];
        let key = match direction {
            CanvasZDirection::Front => {
                if index + 1 == items.len() {
                    return None;
                }
                let key = canvas_z_key_between(Some(&items[items.len() - 1].z_key), None);
                if canvas_z_key_ok(&key) {
                    key
                } else {
                    front_key()
                }
            }
            CanvasZDirection::Back => {
                if index == 0 {
                    return None;
                }
                let key = canvas_z_key_between(None, Some(&items[0].z_key));
                if canvas_z_key_ok(&key) {
                    key
                } else {
                    back_key()
                }
            }
            CanvasZDirection::Forward => {
                let neighbour = items.get(index + 1)?;
                let beyond = items.get(index + 2);
                let key = canvas_z_key_between(
                    Some(&neighbour.z_key),
                    beyond.map(|item| item.z_key.as_slice()),
                );
                if canvas_z_key_ok(&key) {
                    key
                } else {
                    front_key()
                }
            }
            CanvasZDirection::Backward => {
                if index == 0 {
                    return None;
                }
                let neighbour = &items[index - 1];
                let beyond = index.checked_sub(2).map(|i| &items[i]);
                let key = canvas_z_key_between(
                    beyond.map(|item| item.z_key.as_slice()),
                    Some(&neighbour.z_key),
                );
                if canvas_z_key_ok(&key) {
                    key
                } else {
                    back_key()
                }
            }
        };
        Some(z_order_op(
            conversation_id,
            item_id,
            author,
            self.epoch,
            key,
            z_millis,
        ))
    }

    /// The author's most recent live stroke, for undo.
    #[must_use]
    pub fn last_stroke_by(&self, author: &str) -> Option<Uuid> {
        self.ordered_strokes()
            .into_iter()
            .rev()
            .find(|stroke| stroke.author == author)
            .map(|stroke| stroke.id)
    }

    /// The author's most recent live item (stroke, text
    /// label, shape or image), for undo — one undo stack over
    /// every tool.
    #[must_use]
    pub fn last_item_by(&self, author: &str) -> Option<Uuid> {
        let stroke = self
            .ordered_strokes()
            .into_iter()
            .rev()
            .find(|stroke| stroke.author == author)
            .map(|stroke| (stroke.started_millis, stroke.id));
        let text = self
            .ordered_texts()
            .into_iter()
            .rev()
            .find(|text| text.author == author)
            .map(|text| (text.started_millis, text.id));
        let shape = self
            .ordered_shapes()
            .into_iter()
            .rev()
            .find(|shape| shape.author == author)
            .map(|shape| (shape.started_millis, shape.id));
        let image = self
            .ordered_images()
            .into_iter()
            .rev()
            .find(|image| image.author == author)
            .map(|image| (image.started_millis, image.id));
        [stroke, text, shape, image]
            .into_iter()
            .flatten()
            .max()
            .map(|(_, id)| id)
    }

    /// Bounded snapshot chunk ops carrying this whole
    /// board, for a sync answer of any size. Tombstone
    /// chunks come first (so an erased stroke the
    /// requester still holds dies before live pieces
    /// land), then stroke pieces split at segment
    /// boundaries, each chunk within
    /// [`SNAPSHOT_POINTS_PER_CHUNK`] points /
    /// [`SNAPSHOT_TOMBSTONES_PER_CHUNK`] tombstones. An
    /// empty board still answers with one empty chunk, so
    /// the requester adopts the epoch (a clear it missed
    /// converges). Unlimited: a bigger board is more
    /// chunks, never a refused or oversized frame.
    #[must_use]
    pub fn snapshot_ops(&self, conversation_id: Uuid, author: &str) -> Vec<CanvasOp> {
        #[expect(clippy::type_complexity)]
        let mut chunks: Vec<(
            Vec<CanvasStroke>,
            Vec<CanvasText>,
            Vec<CanvasShape>,
            Vec<CanvasImage>,
            Vec<Uuid>,
        )> = Vec::new();
        let tombstones: Vec<Uuid> = self.tombstones.iter().copied().collect();
        for group in tombstones.chunks(SNAPSHOT_TOMBSTONES_PER_CHUNK) {
            chunks.push((
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                group.to_vec(),
            ));
        }
        let mut current: Vec<CanvasStroke> = Vec::new();
        let mut current_points = 0usize;
        for stroke in self.ordered_strokes() {
            let mut piece = CanvasStroke {
                segments: BTreeMap::new(),
                ..stroke.clone()
            };
            for (index, points) in &stroke.segments {
                if current_points > 0 && current_points + points.len() > SNAPSHOT_POINTS_PER_CHUNK {
                    if !piece.segments.is_empty() {
                        current.push(std::mem::replace(
                            &mut piece,
                            CanvasStroke {
                                segments: BTreeMap::new(),
                                ..stroke.clone()
                            },
                        ));
                    }
                    chunks.push((
                        std::mem::take(&mut current),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                    ));
                    current_points = 0;
                }
                piece.segments.insert(*index, points.clone());
                current_points += points.len();
            }
            // Keep segment-less strokes (defensive; live
            // strokes always have segments) so the answer
            // is the whole board, not a filtered subset.
            if !piece.segments.is_empty() || stroke.segments.is_empty() {
                current.push(piece);
            }
        }
        if !current.is_empty() {
            chunks.push((current, Vec::new(), Vec::new(), Vec::new(), Vec::new()));
        }
        // Text labels chunk by characters, split at piece
        // boundaries, after the stroke chunks.
        let mut current_texts: Vec<CanvasText> = Vec::new();
        let mut current_chars = 0usize;
        for text in self.ordered_texts() {
            let mut piece = CanvasText {
                pieces: BTreeMap::new(),
                ..text.clone()
            };
            for (index, content) in &text.pieces {
                let chars = content.chars().count();
                if current_chars > 0 && current_chars + chars > SNAPSHOT_TEXT_CHARS_PER_CHUNK {
                    if !piece.pieces.is_empty() {
                        current_texts.push(std::mem::replace(
                            &mut piece,
                            CanvasText {
                                pieces: BTreeMap::new(),
                                ..text.clone()
                            },
                        ));
                    }
                    chunks.push((
                        Vec::new(),
                        std::mem::take(&mut current_texts),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                    ));
                    current_chars = 0;
                }
                piece.pieces.insert(*index, content.clone());
                current_chars += chars;
            }
            if !piece.pieces.is_empty() || text.pieces.is_empty() {
                current_texts.push(piece);
            }
        }
        if !current_texts.is_empty() {
            chunks.push((
                Vec::new(),
                current_texts,
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ));
        }
        // Shapes chunk by count after the text chunks.
        let shapes: Vec<CanvasShape> = self.ordered_shapes().into_iter().cloned().collect();
        for group in shapes.chunks(SNAPSHOT_SHAPES_PER_CHUNK) {
            chunks.push((
                Vec::new(),
                Vec::new(),
                group.to_vec(),
                Vec::new(),
                Vec::new(),
            ));
        }
        // Images chunk by base64 characters, split at
        // piece boundaries, after the shape chunks. An
        // incomplete image syncs its pieces too, so a
        // member who missed pieces heals from any peer.
        let mut current_images: Vec<CanvasImage> = Vec::new();
        let mut current_image_chars = 0usize;
        for image in self.ordered_images() {
            let mut piece = CanvasImage {
                pieces: BTreeMap::new(),
                verified: false,
                ..image.clone()
            };
            for (index, data) in &image.pieces {
                if current_image_chars > 0
                    && current_image_chars + data.len() > SNAPSHOT_IMAGE_CHARS_PER_CHUNK
                {
                    if !piece.pieces.is_empty() {
                        current_images.push(std::mem::replace(
                            &mut piece,
                            CanvasImage {
                                pieces: BTreeMap::new(),
                                verified: false,
                                ..image.clone()
                            },
                        ));
                    }
                    chunks.push((
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        std::mem::take(&mut current_images),
                        Vec::new(),
                    ));
                    current_image_chars = 0;
                }
                piece.pieces.insert(*index, data.clone());
                current_image_chars += data.len();
            }
            if !piece.pieces.is_empty() || image.pieces.is_empty() {
                current_images.push(piece);
            }
        }
        if !current_images.is_empty() {
            chunks.push((
                Vec::new(),
                Vec::new(),
                Vec::new(),
                current_images,
                Vec::new(),
            ));
        }
        if chunks.is_empty() {
            chunks.push((Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()));
        }
        let snapshot_id = Uuid::new_v4();
        let mut ops: Vec<CanvasOp> = chunks
            .into_iter()
            .map(
                |(strokes, texts, shapes, images, tombstones)| CanvasOp::SnapshotChunk {
                    conversation_id,
                    author: author.to_string(),
                    epoch: self.epoch,
                    snapshot_id,
                    index: 0,
                    total: 0,
                    strokes,
                    texts,
                    shapes,
                    images,
                    tombstones,
                    z_orders: Vec::new(),
                    rotations: Vec::new(),
                    image_crops: Vec::new(),
                },
            )
            .collect();
        // Explicit layers chunk after the items, so a
        // requester that already holds the items still
        // converges its paint order; entries for items in
        // later chunks would simply be held until they land.
        let mut entries: Vec<CanvasZOrderEntry> = self
            .z_orders
            .iter()
            .filter(|(id, entry)| {
                !self.tombstones.contains(id)
                    && canvas_z_key_ok(&entry.key)
                    && self
                        .item_author(**id)
                        .is_none_or(|item_author| item_author == entry.author)
            })
            .map(|(id, entry)| CanvasZOrderEntry {
                item_id: *id,
                author: entry.author.clone(),
                key: entry.key.clone(),
                z_millis: entry.z_millis,
            })
            .collect();
        entries.sort_by_key(|entry| entry.item_id);
        for group in entries.chunks(SNAPSHOT_Z_ORDERS_PER_CHUNK) {
            ops.push(CanvasOp::SnapshotChunk {
                conversation_id,
                author: author.to_string(),
                epoch: self.epoch,
                snapshot_id,
                index: 0,
                total: 0,
                strokes: Vec::new(),
                texts: Vec::new(),
                shapes: Vec::new(),
                images: Vec::new(),
                tombstones: Vec::new(),
                z_orders: group.to_vec(),
                rotations: Vec::new(),
                image_crops: Vec::new(),
            });
        }
        // Held rotations chunk after the layers, same
        // rule: a requester holding the items converges,
        // entries for absent items are held until they
        // land. Live items carry their own rotation in
        // their record, so only held ones travel here.
        let mut rotation_entries: Vec<CanvasRotationEntry> = self
            .pending_rotations
            .iter()
            .filter(|(id, entry)| {
                !self.tombstones.contains(id)
                    && canvas_rotation_ok(entry.millidegrees)
                    && self
                        .item_author(**id)
                        .is_none_or(|item_author| item_author == entry.author)
            })
            .map(|(id, entry)| CanvasRotationEntry {
                item_id: *id,
                author: entry.author.clone(),
                millidegrees: normalize_rotation_millidegrees(entry.millidegrees),
                rotation_millis: entry.rotation_millis,
            })
            .collect();
        rotation_entries.sort_by_key(|entry| entry.item_id);
        for group in rotation_entries.chunks(SNAPSHOT_ROTATIONS_PER_CHUNK) {
            ops.push(CanvasOp::SnapshotChunk {
                conversation_id,
                author: author.to_string(),
                epoch: self.epoch,
                snapshot_id,
                index: 0,
                total: 0,
                strokes: Vec::new(),
                texts: Vec::new(),
                shapes: Vec::new(),
                images: Vec::new(),
                tombstones: Vec::new(),
                z_orders: Vec::new(),
                rotations: group.to_vec(),
                image_crops: Vec::new(),
            });
        }
        // Held image crops chunk last, same rule as held
        // rotations: live images carry their own crop in
        // their record, so only held ones travel here.
        let mut crop_entries: Vec<CanvasImageCropEntry> = self
            .pending_image_crops
            .iter()
            .filter(|(id, entry)| {
                !self.tombstones.contains(id)
                    && canvas_image_crop_ok(entry.crop)
                    && self
                        .item_author(**id)
                        .is_none_or(|item_author| item_author == entry.author)
            })
            .map(|(id, entry)| CanvasImageCropEntry {
                image_id: *id,
                author: entry.author.clone(),
                crop: entry.crop,
                crop_millis: entry.crop_millis,
            })
            .collect();
        crop_entries.sort_by_key(|entry| entry.image_id);
        for group in crop_entries.chunks(SNAPSHOT_IMAGE_CROPS_PER_CHUNK) {
            ops.push(CanvasOp::SnapshotChunk {
                conversation_id,
                author: author.to_string(),
                epoch: self.epoch,
                snapshot_id,
                index: 0,
                total: 0,
                strokes: Vec::new(),
                texts: Vec::new(),
                shapes: Vec::new(),
                images: Vec::new(),
                tombstones: Vec::new(),
                z_orders: Vec::new(),
                rotations: Vec::new(),
                image_crops: group.to_vec(),
            });
        }
        let total = u32::try_from(ops.len()).unwrap_or(u32::MAX);
        for (index, op) in ops.iter_mut().enumerate() {
            if let CanvasOp::SnapshotChunk {
                index: chunk_index,
                total: chunk_total,
                ..
            } = op
            {
                *chunk_index = u32::try_from(index).unwrap_or(u32::MAX);
                *chunk_total = total;
            }
        }
        ops
    }

    /// Legacy whole-board snapshot op in one frame. Kept
    /// for wire compatibility; sync answers use
    /// [`CanvasBoard::snapshot_ops`] so board size is
    /// never bounded by one frame.
    #[must_use]
    pub fn snapshot_op(&self, conversation_id: Uuid, author: &str) -> CanvasOp {
        CanvasOp::Snapshot {
            conversation_id,
            author: author.to_string(),
            epoch: self.epoch,
            strokes: self.ordered_strokes().into_iter().cloned().collect(),
            texts: self.ordered_texts().into_iter().cloned().collect(),
            shapes: self.ordered_shapes().into_iter().cloned().collect(),
            images: self.ordered_images().into_iter().cloned().collect(),
            tombstones: self.tombstones.iter().copied().collect(),
            z_orders: self
                .z_orders
                .iter()
                .map(|(id, entry)| CanvasZOrderEntry {
                    item_id: *id,
                    author: entry.author.clone(),
                    key: entry.key.clone(),
                    z_millis: entry.z_millis,
                })
                .collect(),
            rotations: self
                .pending_rotations
                .iter()
                .map(|(id, entry)| CanvasRotationEntry {
                    item_id: *id,
                    author: entry.author.clone(),
                    millidegrees: entry.millidegrees,
                    rotation_millis: entry.rotation_millis,
                })
                .collect(),
            image_crops: self
                .pending_image_crops
                .iter()
                .map(|(id, entry)| CanvasImageCropEntry {
                    image_id: *id,
                    author: entry.author.clone(),
                    crop: entry.crop,
                    crop_millis: entry.crop_millis,
                })
                .collect(),
        }
    }

    /// Apply one op from authenticated sender `sender`.
    /// The claimed author must match the sender for every
    /// op kind: nobody draws, erases or clears as someone
    /// else.
    pub fn apply(&mut self, sender: &str, op: &CanvasOp) -> CanvasOutcome {
        if op.author() != sender {
            return CanvasOutcome::NotAuthor;
        }
        match op {
            CanvasOp::Segment {
                stroke_id,
                author,
                epoch,
                color,
                width,
                segment,
                points,
                started_millis,
                ..
            } => self.apply_segment(
                *stroke_id,
                author,
                *epoch,
                *color,
                *width,
                *segment,
                points,
                *started_millis,
            ),
            CanvasOp::StrokeTransform {
                stroke_id,
                author,
                epoch,
                anchor,
                offset,
                scale_permille,
                transform_millis,
                ..
            } => self.apply_stroke_transform(
                *stroke_id,
                author,
                *epoch,
                *anchor,
                *offset,
                *scale_permille,
                *transform_millis,
            ),
            CanvasOp::TextPiece {
                text_id,
                author,
                epoch,
                color,
                size,
                position,
                piece,
                text,
                started_millis,
                ..
            } => self.apply_text_piece(
                *text_id,
                author,
                *epoch,
                *color,
                *size,
                *position,
                *piece,
                text,
                *started_millis,
            ),
            CanvasOp::TextTransform {
                text_id,
                author,
                epoch,
                position,
                size,
                transform_millis,
                ..
            } => self.apply_text_transform(
                *text_id,
                author,
                *epoch,
                *position,
                *size,
                *transform_millis,
            ),
            CanvasOp::Shape {
                shape_id,
                author,
                epoch,
                kind,
                color,
                width,
                filled,
                start,
                end,
                started_millis,
                ..
            } => self.apply_shape(CanvasShape {
                id: *shape_id,
                author: author.clone(),
                epoch: *epoch,
                kind: *kind,
                color: *color,
                width: *width,
                filled: *filled,
                start: *start,
                end: *end,
                started_millis: *started_millis,
                transform_millis: 0,
                rotation_millidegrees: 0,
                rotation_millis: 0,
            }),
            CanvasOp::ShapeTransform {
                shape_id,
                author,
                epoch,
                start,
                end,
                transform_millis,
                ..
            } => self.apply_shape_transform(
                *shape_id,
                author,
                *epoch,
                *start,
                *end,
                *transform_millis,
            ),
            CanvasOp::ImagePiece {
                image_id,
                author,
                epoch,
                format,
                start,
                end,
                piece,
                total_pieces,
                total_len,
                blake3,
                data,
                started_millis,
                ..
            } => self.apply_image_piece(
                *image_id,
                author,
                *epoch,
                *format,
                *start,
                *end,
                *piece,
                *total_pieces,
                *total_len,
                blake3,
                data,
                *started_millis,
            ),
            CanvasOp::ImageTransform {
                image_id,
                author,
                epoch,
                start,
                end,
                transform_millis,
                ..
            } => self.apply_image_transform(
                *image_id,
                author,
                *epoch,
                *start,
                *end,
                *transform_millis,
            ),
            CanvasOp::ImageCrop {
                image_id,
                author,
                epoch,
                crop,
                crop_millis,
                ..
            } => self.apply_image_crop(*image_id, author, *epoch, *crop, *crop_millis),
            CanvasOp::ZOrder {
                item_id,
                author,
                epoch,
                key,
                z_millis,
                ..
            } => self.apply_z_order(*item_id, author, *epoch, key, *z_millis),
            CanvasOp::Rotate {
                item_id,
                author,
                epoch,
                millidegrees,
                rotation_millis,
                ..
            } => self.apply_rotation(*item_id, author, *epoch, *millidegrees, *rotation_millis),
            CanvasOp::Erase {
                stroke_id, author, ..
            } => {
                // Only the stroke's author erases it. An
                // erase for an unknown stroke still records
                // the tombstone (segments may be in flight),
                // but a known stroke by someone else is
                // refused.
                if let Some(stroke) = self.strokes.get(stroke_id)
                    && stroke.author != *author
                {
                    return CanvasOutcome::NotAuthor;
                }
                if let Some(text) = self.texts.get(stroke_id)
                    && text.author != *author
                {
                    return CanvasOutcome::NotAuthor;
                }
                if let Some(shape) = self.shapes.get(stroke_id)
                    && shape.author != *author
                {
                    return CanvasOutcome::NotAuthor;
                }
                if let Some(image) = self.images.get(stroke_id)
                    && image.author != *author
                {
                    return CanvasOutcome::NotAuthor;
                }
                self.strokes.remove(stroke_id);
                self.texts.remove(stroke_id);
                self.shapes.remove(stroke_id);
                self.images.remove(stroke_id);
                self.pending_stroke_transforms.remove(stroke_id);
                self.pending_transforms.remove(stroke_id);
                self.pending_shape_transforms.remove(stroke_id);
                self.pending_image_transforms.remove(stroke_id);
                self.z_orders.remove(stroke_id);
                self.pending_rotations.remove(stroke_id);
                self.pending_image_crops.remove(stroke_id);
                if self.tombstones.insert(*stroke_id) {
                    CanvasOutcome::Erased
                } else {
                    CanvasOutcome::Duplicate
                }
            }
            CanvasOp::Clear { epoch, .. } => {
                if *epoch <= self.epoch {
                    return CanvasOutcome::Duplicate;
                }
                self.adopt_epoch(*epoch);
                CanvasOutcome::Cleared
            }
            CanvasOp::SyncRequest { .. } => CanvasOutcome::SyncRequested,
            CanvasOp::SnapshotChunk {
                epoch,
                index,
                total,
                strokes,
                texts,
                shapes,
                images,
                tombstones,
                z_orders,
                rotations,
                image_crops,
                ..
            } => {
                if *total == 0 || index >= total {
                    return CanvasOutcome::Invalid;
                }
                self.merge_snapshot(
                    *epoch,
                    strokes,
                    texts,
                    shapes,
                    images,
                    tombstones,
                    z_orders,
                    rotations,
                    image_crops,
                )
            }
            CanvasOp::Snapshot {
                epoch,
                strokes,
                texts,
                shapes,
                images,
                tombstones,
                z_orders,
                rotations,
                image_crops,
                ..
            } => self.merge_snapshot(
                *epoch,
                strokes,
                texts,
                shapes,
                images,
                tombstones,
                z_orders,
                rotations,
                image_crops,
            ),
        }
    }

    #[expect(clippy::too_many_arguments)]
    fn apply_segment(
        &mut self,
        stroke_id: Uuid,
        author: &str,
        epoch: u64,
        color: u32,
        width: u32,
        segment: u32,
        points: &[CanvasPoint],
        started_millis: u64,
    ) -> CanvasOutcome {
        if points.is_empty()
            || points.len() > POINTS_PER_SEGMENT
            || width == 0
            || width > CANVAS_WIDTH_MAX
            || points.iter().any(|[x, y]| {
                !(0..=CANVAS_COORD_MAX).contains(x) || !(0..=CANVAS_COORD_MAX).contains(y)
            })
        {
            return CanvasOutcome::Invalid;
        }
        if epoch < self.epoch {
            return CanvasOutcome::StaleEpoch;
        }
        if epoch > self.epoch {
            // The author saw a clear we missed: adopt the
            // newer epoch (dropping pre-clear strokes)
            // rather than rejecting their drawing.
            self.adopt_epoch(epoch);
        }
        if self.tombstones.contains(&stroke_id) {
            return CanvasOutcome::Duplicate;
        }
        let is_new = !self.strokes.contains_key(&stroke_id);
        let stroke = self
            .strokes
            .entry(stroke_id)
            .or_insert_with(|| CanvasStroke {
                id: stroke_id,
                author: author.to_string(),
                epoch,
                color,
                width,
                segments: BTreeMap::new(),
                started_millis,
                transform_millis: 0,
                transform_anchor: [0, 0],
                transform_offset: [0, 0],
                transform_scale_permille: default_stroke_scale_permille(),
                rotation_millidegrees: 0,
                rotation_millis: 0,
            });
        if is_new
            && stroke.author == author
            && let Some(pending) = self.pending_stroke_transforms.remove(&stroke_id)
            && pending.author == author
            && canvas_stroke_transform_ok(pending.anchor, pending.offset, pending.scale_permille)
        {
            stroke.transform_anchor = pending.anchor;
            stroke.transform_offset = pending.offset;
            stroke.transform_scale_permille = pending.scale_permille;
            stroke.transform_millis = pending.transform_millis;
        }
        if is_new
            && stroke.author == author
            && let Some(pending) = self.pending_rotations.remove(&stroke_id)
            && pending.author == author
            && pending.key() > (stroke.rotation_millis, stroke.rotation_millidegrees)
        {
            stroke.rotation_millidegrees = pending.millidegrees;
            stroke.rotation_millis = pending.rotation_millis;
        }
        if stroke.author != author {
            return CanvasOutcome::NotAuthor;
        }
        if stroke.segments.contains_key(&segment) {
            return CanvasOutcome::Duplicate;
        }
        stroke.segments.insert(segment, points.to_vec());
        CanvasOutcome::SegmentApplied
    }

    #[expect(clippy::too_many_arguments)]
    fn apply_stroke_transform(
        &mut self,
        stroke_id: Uuid,
        author: &str,
        epoch: u64,
        anchor: CanvasPoint,
        offset: CanvasPoint,
        scale_permille: u32,
        transform_millis: u64,
    ) -> CanvasOutcome {
        if !canvas_stroke_transform_ok(anchor, offset, scale_permille) {
            return CanvasOutcome::Invalid;
        }
        if epoch < self.epoch {
            return CanvasOutcome::StaleEpoch;
        }
        if epoch > self.epoch {
            self.adopt_epoch(epoch);
        }
        if self.tombstones.contains(&stroke_id) {
            return CanvasOutcome::Duplicate;
        }
        let incoming = CanvasStrokeTransform {
            author: author.to_string(),
            anchor,
            offset,
            scale_permille,
            transform_millis,
        };
        match self.strokes.get_mut(&stroke_id) {
            Some(stroke) => {
                if stroke.author != author {
                    return CanvasOutcome::NotAuthor;
                }
                if incoming.key() <= stroke.transform().key() {
                    return CanvasOutcome::Duplicate;
                }
                stroke.transform_anchor = anchor;
                stroke.transform_offset = offset;
                stroke.transform_scale_permille = scale_permille;
                stroke.transform_millis = transform_millis;
                CanvasOutcome::StrokeTransformed
            }
            None => {
                // Segments still in flight: hold the newest
                // transform; author is re-checked against
                // the stroke when it lands, so a foreign
                // pending transform never applies.
                match self.pending_stroke_transforms.get(&stroke_id) {
                    Some(existing) if existing.key() >= incoming.key() => CanvasOutcome::Duplicate,
                    _ => {
                        self.pending_stroke_transforms.insert(stroke_id, incoming);
                        CanvasOutcome::StrokeTransformed
                    }
                }
            }
        }
    }

    #[expect(clippy::too_many_arguments)]
    fn apply_text_piece(
        &mut self,
        text_id: Uuid,
        author: &str,
        epoch: u64,
        color: u32,
        size: u32,
        position: CanvasPoint,
        piece: u32,
        text: &str,
        started_millis: u64,
    ) -> CanvasOutcome {
        if !(CANVAS_TEXT_SIZE_MIN..=CANVAS_TEXT_SIZE_MAX).contains(&size)
            || !(0..=CANVAS_COORD_MAX).contains(&position[0])
            || !(0..=CANVAS_COORD_MAX).contains(&position[1])
            || !canvas_text_piece_ok(text)
        {
            return CanvasOutcome::Invalid;
        }
        if epoch < self.epoch {
            return CanvasOutcome::StaleEpoch;
        }
        if epoch > self.epoch {
            // Same rule as segments: adopt the newer epoch
            // (a clear we missed) instead of rejecting.
            self.adopt_epoch(epoch);
        }
        if self.tombstones.contains(&text_id) {
            return CanvasOutcome::Duplicate;
        }
        let is_new = !self.texts.contains_key(&text_id);
        let label = self.texts.entry(text_id).or_insert_with(|| CanvasText {
            id: text_id,
            author: author.to_string(),
            epoch,
            color,
            size,
            position,
            pieces: BTreeMap::new(),
            started_millis,
            transform_millis: 0,
            rotation_millidegrees: 0,
            rotation_millis: 0,
        });
        if is_new
            && label.author == author
            && let Some(pending) = self.pending_transforms.remove(&text_id)
            && pending.author == author
        {
            label.position = pending.position;
            label.size = pending.size;
            label.transform_millis = pending.transform_millis;
        }
        if is_new
            && label.author == author
            && let Some(pending) = self.pending_rotations.remove(&text_id)
            && pending.author == author
            && pending.key() > (label.rotation_millis, label.rotation_millidegrees)
        {
            label.rotation_millidegrees = pending.millidegrees;
            label.rotation_millis = pending.rotation_millis;
        }
        if label.author != author {
            return CanvasOutcome::NotAuthor;
        }
        if label.pieces.contains_key(&piece) {
            return CanvasOutcome::Duplicate;
        }
        label.pieces.insert(piece, text.to_string());
        CanvasOutcome::TextApplied
    }

    fn apply_text_transform(
        &mut self,
        text_id: Uuid,
        author: &str,
        epoch: u64,
        position: CanvasPoint,
        size: u32,
        transform_millis: u64,
    ) -> CanvasOutcome {
        if !(CANVAS_TEXT_SIZE_MIN..=CANVAS_TEXT_SIZE_MAX).contains(&size)
            || !(0..=CANVAS_COORD_MAX).contains(&position[0])
            || !(0..=CANVAS_COORD_MAX).contains(&position[1])
        {
            return CanvasOutcome::Invalid;
        }
        if epoch < self.epoch {
            return CanvasOutcome::StaleEpoch;
        }
        if epoch > self.epoch {
            self.adopt_epoch(epoch);
        }
        if self.tombstones.contains(&text_id) {
            return CanvasOutcome::Duplicate;
        }
        let incoming = CanvasTextTransform {
            author: author.to_string(),
            position,
            size,
            transform_millis,
        };
        match self.texts.get_mut(&text_id) {
            Some(label) => {
                if label.author != author {
                    return CanvasOutcome::NotAuthor;
                }
                let current = CanvasTextTransform {
                    author: label.author.clone(),
                    position: label.position,
                    size: label.size,
                    transform_millis: label.transform_millis,
                };
                if incoming.key() <= current.key() {
                    return CanvasOutcome::Duplicate;
                }
                label.position = position;
                label.size = size;
                label.transform_millis = transform_millis;
                CanvasOutcome::TextTransformed
            }
            None => {
                // Label pieces still in flight: hold the
                // newest transform; author is re-checked
                // against the label when it lands, so a
                // foreign pending transform never applies.
                match self.pending_transforms.get(&text_id) {
                    Some(existing) if existing.key() >= incoming.key() => CanvasOutcome::Duplicate,
                    _ => {
                        self.pending_transforms.insert(text_id, incoming);
                        CanvasOutcome::TextTransformed
                    }
                }
            }
        }
    }

    #[expect(clippy::too_many_arguments)]
    fn merge_snapshot(
        &mut self,
        epoch: u64,
        strokes: &[CanvasStroke],
        texts: &[CanvasText],
        shapes: &[CanvasShape],
        images: &[CanvasImage],
        tombstones: &[Uuid],
        z_orders: &[CanvasZOrderEntry],
        rotations: &[CanvasRotationEntry],
        image_crops: &[CanvasImageCropEntry],
    ) -> CanvasOutcome {
        if epoch < self.epoch {
            return CanvasOutcome::StaleEpoch;
        }
        if epoch > self.epoch {
            self.adopt_epoch(epoch);
        }
        for id in tombstones {
            self.tombstones.insert(*id);
            self.strokes.remove(id);
            self.texts.remove(id);
            self.shapes.remove(id);
            self.images.remove(id);
            self.pending_stroke_transforms.remove(id);
            self.pending_transforms.remove(id);
            self.pending_shape_transforms.remove(id);
            self.pending_image_transforms.remove(id);
            self.z_orders.remove(id);
            self.pending_rotations.remove(id);
            self.pending_image_crops.remove(id);
        }
        for incoming in strokes {
            if incoming.epoch != self.epoch || self.tombstones.contains(&incoming.id) {
                continue;
            }
            // Validate like a segment: a snapshot is only
            // as trustworthy as its sender, and malformed
            // strokes must not poison the board.
            if incoming.width == 0
                || incoming.width > CANVAS_WIDTH_MAX
                || !canvas_stroke_transform_ok(
                    incoming.transform_anchor,
                    incoming.transform_offset,
                    incoming.effective_scale_permille(),
                )
                || incoming.segments.values().any(|points| {
                    points.is_empty()
                        || points.len() > POINTS_PER_SEGMENT
                        || points.iter().any(|[x, y]| {
                            !(0..=CANVAS_COORD_MAX).contains(x)
                                || !(0..=CANVAS_COORD_MAX).contains(y)
                        })
                })
            {
                continue;
            }
            match self.strokes.get_mut(&incoming.id) {
                Some(existing) => {
                    if existing.author == incoming.author {
                        for (index, points) in &incoming.segments {
                            existing
                                .segments
                                .entry(*index)
                                .or_insert_with(|| points.clone());
                        }
                        // Transform is last-writer-wins: a
                        // snapshot must not rewind a newer
                        // move/resize, and must carry one the
                        // requester missed.
                        if incoming.transform().key() > existing.transform().key() {
                            existing.transform_anchor = incoming.transform_anchor;
                            existing.transform_offset = incoming.transform_offset;
                            existing.transform_scale_permille = incoming.effective_scale_permille();
                            existing.transform_millis = incoming.transform_millis;
                        }
                        merge_rotation(
                            &mut existing.rotation_millidegrees,
                            &mut existing.rotation_millis,
                            incoming.rotation_millidegrees,
                            incoming.rotation_millis,
                        );
                    }
                }
                None => {
                    let mut stroke = incoming.clone();
                    stroke.transform_scale_permille = stroke.effective_scale_permille();
                    if let Some(pending) = self.pending_stroke_transforms.remove(&incoming.id)
                        && pending.author == stroke.author
                        && pending.key() > stroke.transform().key()
                        && canvas_stroke_transform_ok(
                            pending.anchor,
                            pending.offset,
                            pending.scale_permille,
                        )
                    {
                        stroke.transform_anchor = pending.anchor;
                        stroke.transform_offset = pending.offset;
                        stroke.transform_scale_permille = pending.scale_permille;
                        stroke.transform_millis = pending.transform_millis;
                    }
                    sanitize_rotation(
                        &mut stroke.rotation_millidegrees,
                        &mut stroke.rotation_millis,
                    );
                    if let Some(pending) = self.take_pending_rotation(
                        incoming.id,
                        &stroke.author.clone(),
                        (stroke.rotation_millis, stroke.rotation_millidegrees),
                    ) {
                        stroke.rotation_millidegrees = pending.millidegrees;
                        stroke.rotation_millis = pending.rotation_millis;
                    }
                    self.strokes.insert(incoming.id, stroke);
                }
            }
        }
        for incoming in texts {
            if incoming.epoch != self.epoch || self.tombstones.contains(&incoming.id) {
                continue;
            }
            if !(CANVAS_TEXT_SIZE_MIN..=CANVAS_TEXT_SIZE_MAX).contains(&incoming.size)
                || !(0..=CANVAS_COORD_MAX).contains(&incoming.position[0])
                || !(0..=CANVAS_COORD_MAX).contains(&incoming.position[1])
                || incoming
                    .pieces
                    .values()
                    .any(|piece| !canvas_text_piece_ok(piece))
            {
                continue;
            }
            match self.texts.get_mut(&incoming.id) {
                Some(existing) => {
                    if existing.author == incoming.author {
                        for (index, piece) in &incoming.pieces {
                            existing
                                .pieces
                                .entry(*index)
                                .or_insert_with(|| piece.clone());
                        }
                        // Geometry is last-writer-wins: a
                        // snapshot must not rewind a newer
                        // move/resize, and must carry one
                        // the requester missed.
                        let incoming_key =
                            (incoming.transform_millis, incoming.position, incoming.size);
                        let existing_key =
                            (existing.transform_millis, existing.position, existing.size);
                        if incoming_key > existing_key {
                            existing.position = incoming.position;
                            existing.size = incoming.size;
                            existing.transform_millis = incoming.transform_millis;
                        }
                        merge_rotation(
                            &mut existing.rotation_millidegrees,
                            &mut existing.rotation_millis,
                            incoming.rotation_millidegrees,
                            incoming.rotation_millis,
                        );
                    }
                }
                None => {
                    let mut label = incoming.clone();
                    if let Some(pending) = self.pending_transforms.remove(&incoming.id)
                        && pending.author == label.author
                        && pending.key() > (label.transform_millis, label.position, label.size)
                    {
                        label.position = pending.position;
                        label.size = pending.size;
                        label.transform_millis = pending.transform_millis;
                    }
                    sanitize_rotation(&mut label.rotation_millidegrees, &mut label.rotation_millis);
                    if let Some(pending) = self.take_pending_rotation(
                        incoming.id,
                        &label.author.clone(),
                        (label.rotation_millis, label.rotation_millidegrees),
                    ) {
                        label.rotation_millidegrees = pending.millidegrees;
                        label.rotation_millis = pending.rotation_millis;
                    }
                    self.texts.insert(incoming.id, label);
                }
            }
        }
        for incoming in shapes {
            if incoming.epoch != self.epoch
                || self.tombstones.contains(&incoming.id)
                || !incoming.is_valid()
                || self.strokes.contains_key(&incoming.id)
                || self.texts.contains_key(&incoming.id)
                || self.images.contains_key(&incoming.id)
            {
                continue;
            }
            match self.shapes.get_mut(&incoming.id) {
                Some(existing) => {
                    // Identity (kind/colour/width/filled)
                    // first-copy-wins; geometry is
                    // last-writer-wins so a snapshot carries
                    // a move the requester missed and never
                    // rewinds a newer one. A same-id shape
                    // by someone else changes nothing.
                    if existing.author == incoming.author {
                        let incoming_key =
                            (incoming.transform_millis, incoming.start, incoming.end);
                        let existing_key =
                            (existing.transform_millis, existing.start, existing.end);
                        if incoming_key > existing_key
                            && canvas_shape_geometry_ok(
                                existing.kind,
                                existing.width,
                                incoming.start,
                                incoming.end,
                            )
                        {
                            existing.start = incoming.start;
                            existing.end = incoming.end;
                            existing.transform_millis = incoming.transform_millis;
                        }
                        merge_rotation(
                            &mut existing.rotation_millidegrees,
                            &mut existing.rotation_millis,
                            incoming.rotation_millidegrees,
                            incoming.rotation_millis,
                        );
                    }
                }
                None => {
                    let mut shape = incoming.clone();
                    if let Some(pending) = self.pending_shape_transforms.remove(&incoming.id)
                        && pending.author == shape.author
                        && pending.key() > (shape.transform_millis, shape.start, shape.end)
                        && canvas_shape_geometry_ok(
                            shape.kind,
                            shape.width,
                            pending.start,
                            pending.end,
                        )
                    {
                        shape.start = pending.start;
                        shape.end = pending.end;
                        shape.transform_millis = pending.transform_millis;
                    }
                    sanitize_rotation(&mut shape.rotation_millidegrees, &mut shape.rotation_millis);
                    if let Some(pending) = self.take_pending_rotation(
                        incoming.id,
                        &shape.author.clone(),
                        (shape.rotation_millis, shape.rotation_millidegrees),
                    ) {
                        shape.rotation_millidegrees = pending.millidegrees;
                        shape.rotation_millis = pending.rotation_millis;
                    }
                    self.shapes.insert(incoming.id, shape);
                }
            }
        }
        for incoming in images {
            if incoming.epoch != self.epoch
                || self.tombstones.contains(&incoming.id)
                || !canvas_image_metadata_ok(
                    incoming.start,
                    incoming.end,
                    incoming.total_pieces,
                    incoming.total_len,
                    &incoming.blake3,
                )
                || self.strokes.contains_key(&incoming.id)
                || self.texts.contains_key(&incoming.id)
                || self.shapes.contains_key(&incoming.id)
                || incoming.pieces.iter().any(|(index, data)| {
                    !canvas_image_piece_ok(
                        incoming.format,
                        incoming.total_pieces,
                        incoming.total_len,
                        *index,
                        data,
                    )
                })
            {
                continue;
            }
            match self.images.get_mut(&incoming.id) {
                Some(existing) => {
                    // Identity (author/format/totals/digest)
                    // first-copy-wins; pieces union, geometry
                    // last-writer-wins. A same-id image by
                    // someone else, or with different bytes
                    // declared, changes nothing.
                    if existing.author == incoming.author
                        && existing.format == incoming.format
                        && existing.total_pieces == incoming.total_pieces
                        && existing.total_len == incoming.total_len
                        && existing.blake3 == incoming.blake3
                    {
                        for (index, data) in &incoming.pieces {
                            existing
                                .pieces
                                .entry(*index)
                                .or_insert_with(|| data.clone());
                        }
                        let incoming_key =
                            (incoming.transform_millis, incoming.start, incoming.end);
                        let existing_key =
                            (existing.transform_millis, existing.start, existing.end);
                        if incoming_key > existing_key
                            && canvas_image_geometry_ok(incoming.start, incoming.end)
                        {
                            existing.start = incoming.start;
                            existing.end = incoming.end;
                            existing.transform_millis = incoming.transform_millis;
                        }
                        merge_rotation(
                            &mut existing.rotation_millidegrees,
                            &mut existing.rotation_millis,
                            incoming.rotation_millidegrees,
                            incoming.rotation_millis,
                        );
                        merge_image_crop(
                            &mut existing.crop,
                            &mut existing.crop_millis,
                            incoming.crop,
                            incoming.crop_millis,
                        );
                        existing.refresh_verified();
                    }
                }
                None => {
                    let mut image = incoming.clone();
                    // Never trust the sender's verified flag.
                    image.refresh_verified();
                    if let Some(pending) = self.pending_image_transforms.remove(&incoming.id)
                        && pending.author == image.author
                        && pending.key() > (image.transform_millis, image.start, image.end)
                        && canvas_image_geometry_ok(pending.start, pending.end)
                    {
                        image.start = pending.start;
                        image.end = pending.end;
                        image.transform_millis = pending.transform_millis;
                    }
                    sanitize_rotation(&mut image.rotation_millidegrees, &mut image.rotation_millis);
                    if let Some(pending) = self.take_pending_rotation(
                        incoming.id,
                        &image.author.clone(),
                        (image.rotation_millis, image.rotation_millidegrees),
                    ) {
                        image.rotation_millidegrees = pending.millidegrees;
                        image.rotation_millis = pending.rotation_millis;
                    }
                    sanitize_image_crop(&mut image.crop, &mut image.crop_millis);
                    let crop_key = {
                        let (left, top, right, bottom) = image.crop.key();
                        (image.crop_millis, left, top, right, bottom)
                    };
                    if let Some(pending) =
                        self.take_pending_image_crop(incoming.id, &image.author.clone(), crop_key)
                    {
                        image.crop = pending.crop;
                        image.crop_millis = pending.crop_millis;
                    }
                    self.images.insert(incoming.id, image);
                }
            }
        }
        for entry in z_orders {
            if self.tombstones.contains(&entry.item_id) || !canvas_z_key_ok(&entry.key) {
                continue;
            }
            // Held for a not-yet-arrived item, but never
            // applied over someone else's item.
            if let Some(item_author) = self.item_author(entry.item_id)
                && item_author != entry.author
            {
                continue;
            }
            let incoming = CanvasZOrder {
                author: entry.author.clone(),
                key: entry.key.clone(),
                z_millis: entry.z_millis,
            };
            match self.z_orders.get(&entry.item_id) {
                Some(existing) if existing.order_key() >= incoming.order_key() => {}
                _ => {
                    self.z_orders.insert(entry.item_id, incoming);
                }
            }
        }
        for entry in rotations {
            if self.tombstones.contains(&entry.item_id) || !canvas_rotation_ok(entry.millidegrees) {
                continue;
            }
            // Held for a not-yet-arrived item, but never
            // applied over someone else's item.
            if let Some(item_author) = self.item_author(entry.item_id)
                && item_author != entry.author
            {
                continue;
            }
            let incoming = CanvasRotation {
                author: entry.author.clone(),
                millidegrees: normalize_rotation_millidegrees(entry.millidegrees),
                rotation_millis: entry.rotation_millis,
            };
            if self.item_author(entry.item_id).is_some() {
                self.set_item_rotation(entry.item_id, &incoming);
            } else {
                match self.pending_rotations.get(&entry.item_id) {
                    Some(existing) if existing.key() >= incoming.key() => {}
                    _ => {
                        self.pending_rotations.insert(entry.item_id, incoming);
                    }
                }
            }
        }
        for entry in image_crops {
            if self.tombstones.contains(&entry.image_id) || !canvas_image_crop_ok(entry.crop) {
                continue;
            }
            // Held for a not-yet-arrived image, but never
            // applied over someone else's image.
            if let Some(item_author) = self.item_author(entry.image_id)
                && item_author != entry.author
            {
                continue;
            }
            let incoming = CanvasImageCropRegister {
                author: entry.author.clone(),
                crop: entry.crop,
                crop_millis: entry.crop_millis,
            };
            if self.images.contains_key(&entry.image_id) {
                self.set_image_crop(entry.image_id, &incoming);
            } else {
                match self.pending_image_crops.get(&entry.image_id) {
                    Some(existing) if existing.key() >= incoming.key() => {}
                    _ => {
                        self.pending_image_crops.insert(entry.image_id, incoming);
                    }
                }
            }
        }
        CanvasOutcome::SnapshotMerged
    }

    fn apply_z_order(
        &mut self,
        item_id: Uuid,
        author: &str,
        epoch: u64,
        key: &[i64],
        z_millis: u64,
    ) -> CanvasOutcome {
        if !canvas_z_key_ok(key) {
            return CanvasOutcome::Invalid;
        }
        if epoch < self.epoch {
            return CanvasOutcome::StaleEpoch;
        }
        if epoch > self.epoch {
            self.adopt_epoch(epoch);
        }
        if self.tombstones.contains(&item_id) {
            return CanvasOutcome::Duplicate;
        }
        if let Some(item_author) = self.item_author(item_id)
            && item_author != author
        {
            return CanvasOutcome::NotAuthor;
        }
        let incoming = CanvasZOrder {
            author: author.to_string(),
            key: key.to_vec(),
            z_millis,
        };
        match self.z_orders.get(&item_id) {
            Some(existing) if existing.order_key() >= incoming.order_key() => {
                CanvasOutcome::Duplicate
            }
            _ => {
                self.z_orders.insert(item_id, incoming);
                CanvasOutcome::ZOrdered
            }
        }
    }

    /// Set a live item's rotation register when
    /// `incoming` wins LWW. Returns whether it applied.
    fn set_item_rotation(&mut self, item_id: Uuid, incoming: &CanvasRotation) -> bool {
        let Some((angle, millis)) = self.item_rotation(item_id) else {
            return false;
        };
        if incoming.key() <= (millis, angle) {
            return false;
        }
        if let Some(item) = self.strokes.get_mut(&item_id) {
            item.rotation_millidegrees = incoming.millidegrees;
            item.rotation_millis = incoming.rotation_millis;
        } else if let Some(item) = self.texts.get_mut(&item_id) {
            item.rotation_millidegrees = incoming.millidegrees;
            item.rotation_millis = incoming.rotation_millis;
        } else if let Some(item) = self.shapes.get_mut(&item_id) {
            item.rotation_millidegrees = incoming.millidegrees;
            item.rotation_millis = incoming.rotation_millis;
        } else if let Some(item) = self.images.get_mut(&item_id) {
            item.rotation_millidegrees = incoming.millidegrees;
            item.rotation_millis = incoming.rotation_millis;
        } else {
            return false;
        }
        true
    }

    fn apply_rotation(
        &mut self,
        item_id: Uuid,
        author: &str,
        epoch: u64,
        millidegrees: i32,
        rotation_millis: u64,
    ) -> CanvasOutcome {
        if !canvas_rotation_ok(millidegrees) {
            return CanvasOutcome::Invalid;
        }
        if epoch < self.epoch {
            return CanvasOutcome::StaleEpoch;
        }
        if epoch > self.epoch {
            self.adopt_epoch(epoch);
        }
        if self.tombstones.contains(&item_id) {
            return CanvasOutcome::Duplicate;
        }
        if let Some(item_author) = self.item_author(item_id)
            && item_author != author
        {
            return CanvasOutcome::NotAuthor;
        }
        let incoming = CanvasRotation {
            author: author.to_string(),
            millidegrees: normalize_rotation_millidegrees(millidegrees),
            rotation_millis,
        };
        if self.item_author(item_id).is_some() {
            if self.set_item_rotation(item_id, &incoming) {
                CanvasOutcome::Rotated
            } else {
                CanvasOutcome::Duplicate
            }
        } else {
            // Item still in flight: hold the newest
            // rotation; author is re-checked when it
            // lands, so a foreign pending rotation never
            // applies.
            match self.pending_rotations.get(&item_id) {
                Some(existing) if existing.key() >= incoming.key() => CanvasOutcome::Duplicate,
                _ => {
                    self.pending_rotations.insert(item_id, incoming);
                    CanvasOutcome::Rotated
                }
            }
        }
    }

    fn apply_shape(&mut self, shape: CanvasShape) -> CanvasOutcome {
        if !shape.is_valid() {
            return CanvasOutcome::Invalid;
        }
        if shape.epoch < self.epoch {
            return CanvasOutcome::StaleEpoch;
        }
        if shape.epoch > self.epoch {
            // Same rule as segments: adopt the newer epoch
            // (a clear we missed) instead of rejecting.
            self.adopt_epoch(shape.epoch);
        }
        if self.tombstones.contains(&shape.id)
            || self.strokes.contains_key(&shape.id)
            || self.texts.contains_key(&shape.id)
            || self.images.contains_key(&shape.id)
        {
            return CanvasOutcome::Duplicate;
        }
        match self.shapes.get(&shape.id) {
            Some(existing) if existing.author != shape.author => CanvasOutcome::NotAuthor,
            // Duplicate placement never rewinds geometry a
            // transform already moved.
            Some(_) => CanvasOutcome::Duplicate,
            None => {
                let mut shape = shape;
                if let Some(pending) = self.pending_shape_transforms.remove(&shape.id)
                    && pending.author == shape.author
                    && canvas_shape_geometry_ok(shape.kind, shape.width, pending.start, pending.end)
                {
                    shape.start = pending.start;
                    shape.end = pending.end;
                    shape.transform_millis = pending.transform_millis;
                }
                if let Some(pending) = self.take_pending_rotation(
                    shape.id,
                    &shape.author.clone(),
                    (shape.rotation_millis, shape.rotation_millidegrees),
                ) {
                    shape.rotation_millidegrees = pending.millidegrees;
                    shape.rotation_millis = pending.rotation_millis;
                }
                self.shapes.insert(shape.id, shape);
                CanvasOutcome::ShapeApplied
            }
        }
    }

    fn apply_shape_transform(
        &mut self,
        shape_id: Uuid,
        author: &str,
        epoch: u64,
        start: CanvasPoint,
        end: CanvasPoint,
        transform_millis: u64,
    ) -> CanvasOutcome {
        // Corners on the board and not a single point; the
        // stricter closed-shape rule is checked against
        // the shape's kind when it is known (here, or when
        // a pending transform lands).
        if [start, end].iter().any(|[x, y]| {
            !(0..=CANVAS_COORD_MAX).contains(x) || !(0..=CANVAS_COORD_MAX).contains(y)
        }) || start == end
        {
            return CanvasOutcome::Invalid;
        }
        if epoch < self.epoch {
            return CanvasOutcome::StaleEpoch;
        }
        if epoch > self.epoch {
            self.adopt_epoch(epoch);
        }
        if self.tombstones.contains(&shape_id) {
            return CanvasOutcome::Duplicate;
        }
        let incoming = CanvasShapeTransform {
            author: author.to_string(),
            start,
            end,
            transform_millis,
        };
        match self.shapes.get_mut(&shape_id) {
            Some(shape) => {
                if shape.author != author {
                    return CanvasOutcome::NotAuthor;
                }
                if !canvas_shape_geometry_ok(shape.kind, shape.width, start, end) {
                    return CanvasOutcome::Invalid;
                }
                let current = CanvasShapeTransform {
                    author: shape.author.clone(),
                    start: shape.start,
                    end: shape.end,
                    transform_millis: shape.transform_millis,
                };
                if incoming.key() <= current.key() {
                    return CanvasOutcome::Duplicate;
                }
                shape.start = start;
                shape.end = end;
                shape.transform_millis = transform_millis;
                CanvasOutcome::ShapeTransformed
            }
            None => {
                // Shape still in flight: hold the newest
                // transform; author and closed-shape
                // geometry are re-checked when it lands, so
                // a foreign/degenerate pending transform
                // never applies.
                match self.pending_shape_transforms.get(&shape_id) {
                    Some(existing) if existing.key() >= incoming.key() => CanvasOutcome::Duplicate,
                    _ => {
                        self.pending_shape_transforms.insert(shape_id, incoming);
                        CanvasOutcome::ShapeTransformed
                    }
                }
            }
        }
    }
}

impl CanvasBoard {
    #[expect(clippy::too_many_arguments)]
    fn apply_image_piece(
        &mut self,
        image_id: Uuid,
        author: &str,
        epoch: u64,
        format: CanvasImageFormat,
        start: CanvasPoint,
        end: CanvasPoint,
        piece: u32,
        total_pieces: u32,
        total_len: u64,
        blake3_hex: &str,
        data: &str,
        started_millis: u64,
    ) -> CanvasOutcome {
        if !canvas_image_metadata_ok(start, end, total_pieces, total_len, blake3_hex)
            || !canvas_image_piece_ok(format, total_pieces, total_len, piece, data)
        {
            return CanvasOutcome::Invalid;
        }
        if epoch < self.epoch {
            return CanvasOutcome::StaleEpoch;
        }
        if epoch > self.epoch {
            // Same rule as segments: adopt the newer epoch
            // (a clear we missed) instead of rejecting.
            self.adopt_epoch(epoch);
        }
        if self.tombstones.contains(&image_id)
            || self.strokes.contains_key(&image_id)
            || self.texts.contains_key(&image_id)
            || self.shapes.contains_key(&image_id)
        {
            return CanvasOutcome::Duplicate;
        }
        if let Some(existing) = self.images.get_mut(&image_id) {
            if existing.author != author {
                return CanvasOutcome::NotAuthor;
            }
            // Declared identity must agree with the first
            // piece; placement geometry is not compared
            // (a transform may already have moved it, and
            // late pieces carry the original corners).
            if existing.format != format
                || existing.total_pieces != total_pieces
                || existing.total_len != total_len
                || existing.blake3 != blake3_hex
            {
                return CanvasOutcome::Invalid;
            }
            if existing.pieces.contains_key(&piece) {
                return CanvasOutcome::Duplicate;
            }
            existing.pieces.insert(piece, data.to_string());
            existing.refresh_verified();
            return CanvasOutcome::ImageApplied;
        }
        let mut image = CanvasImage {
            id: image_id,
            author: author.to_string(),
            epoch,
            format,
            start,
            end,
            total_pieces,
            total_len,
            blake3: blake3_hex.to_string(),
            pieces: BTreeMap::from([(piece, data.to_string())]),
            started_millis,
            transform_millis: 0,
            verified: false,
            rotation_millidegrees: 0,
            rotation_millis: 0,
            crop: CanvasImageCrop::FULL,
            crop_millis: 0,
        };
        if let Some(pending) = self.pending_image_transforms.remove(&image_id)
            && pending.author == author
            && canvas_image_geometry_ok(pending.start, pending.end)
        {
            image.start = pending.start;
            image.end = pending.end;
            image.transform_millis = pending.transform_millis;
        }
        if let Some(pending) = self.take_pending_rotation(
            image_id,
            author,
            (image.rotation_millis, image.rotation_millidegrees),
        ) {
            image.rotation_millidegrees = pending.millidegrees;
            image.rotation_millis = pending.rotation_millis;
        }
        if let Some(pending) = self.take_pending_image_crop(image_id, author, (0, 0, 0, 1000, 1000))
        {
            image.crop = pending.crop;
            image.crop_millis = pending.crop_millis;
        }
        image.refresh_verified();
        self.images.insert(image_id, image);
        CanvasOutcome::ImageApplied
    }

    fn apply_image_transform(
        &mut self,
        image_id: Uuid,
        author: &str,
        epoch: u64,
        start: CanvasPoint,
        end: CanvasPoint,
        transform_millis: u64,
    ) -> CanvasOutcome {
        if !canvas_image_geometry_ok(start, end) {
            return CanvasOutcome::Invalid;
        }
        if epoch < self.epoch {
            return CanvasOutcome::StaleEpoch;
        }
        if epoch > self.epoch {
            self.adopt_epoch(epoch);
        }
        if self.tombstones.contains(&image_id) {
            return CanvasOutcome::Duplicate;
        }
        let incoming = CanvasImageTransform {
            author: author.to_string(),
            start,
            end,
            transform_millis,
        };
        match self.images.get_mut(&image_id) {
            Some(image) => {
                if image.author != author {
                    return CanvasOutcome::NotAuthor;
                }
                let current = CanvasImageTransform {
                    author: image.author.clone(),
                    start: image.start,
                    end: image.end,
                    transform_millis: image.transform_millis,
                };
                if incoming.key() <= current.key() {
                    return CanvasOutcome::Duplicate;
                }
                image.start = start;
                image.end = end;
                image.transform_millis = transform_millis;
                CanvasOutcome::ImageTransformed
            }
            None => {
                // Image pieces still in flight: hold the
                // newest transform; author is re-checked
                // when it lands, so a foreign pending
                // transform never applies.
                match self.pending_image_transforms.get(&image_id) {
                    Some(existing) if existing.key() >= incoming.key() => CanvasOutcome::Duplicate,
                    _ => {
                        self.pending_image_transforms.insert(image_id, incoming);
                        CanvasOutcome::ImageTransformed
                    }
                }
            }
        }
    }
}

impl CanvasBoard {
    /// Set a live image's crop register when `incoming`
    /// wins LWW. Returns whether it applied.
    fn set_image_crop(&mut self, image_id: Uuid, incoming: &CanvasImageCropRegister) -> bool {
        let Some(image) = self.images.get_mut(&image_id) else {
            return false;
        };
        let (left, top, right, bottom) = image.crop.key();
        if incoming.key() <= (image.crop_millis, left, top, right, bottom) {
            return false;
        }
        image.crop = incoming.crop;
        image.crop_millis = incoming.crop_millis;
        true
    }

    fn apply_image_crop(
        &mut self,
        image_id: Uuid,
        author: &str,
        epoch: u64,
        crop: CanvasImageCrop,
        crop_millis: u64,
    ) -> CanvasOutcome {
        if !canvas_image_crop_ok(crop) {
            return CanvasOutcome::Invalid;
        }
        if epoch < self.epoch {
            return CanvasOutcome::StaleEpoch;
        }
        if epoch > self.epoch {
            self.adopt_epoch(epoch);
        }
        if self.tombstones.contains(&image_id) {
            return CanvasOutcome::Duplicate;
        }
        if let Some(item_author) = self.item_author(image_id)
            && item_author != author
        {
            return CanvasOutcome::NotAuthor;
        }
        let incoming = CanvasImageCropRegister {
            author: author.to_string(),
            crop,
            crop_millis,
        };
        if self.images.contains_key(&image_id) {
            if self.set_image_crop(image_id, &incoming) {
                CanvasOutcome::ImageCropped
            } else {
                CanvasOutcome::Duplicate
            }
        } else {
            // Image pieces still in flight: hold the
            // newest crop; author is re-checked when it
            // lands, so a foreign pending crop never
            // applies.
            match self.pending_image_crops.get(&image_id) {
                Some(existing) if existing.key() >= incoming.key() => CanvasOutcome::Duplicate,
                _ => {
                    self.pending_image_crops.insert(image_id, incoming);
                    CanvasOutcome::ImageCropped
                }
            }
        }
    }
}

/// Merge an incoming crop register into an image's own:
/// last-writer-wins, forged windows ignored, so a
/// snapshot carries a crop the requester missed and
/// never rewinds a newer one.
fn merge_image_crop(
    crop: &mut CanvasImageCrop,
    millis: &mut u64,
    incoming_crop: CanvasImageCrop,
    incoming_millis: u64,
) {
    if !canvas_image_crop_ok(incoming_crop) {
        return;
    }
    let (left, top, right, bottom) = crop.key();
    let (i_left, i_top, i_right, i_bottom) = incoming_crop.key();
    if (incoming_millis, i_left, i_top, i_right, i_bottom) > (*millis, left, top, right, bottom) {
        *crop = incoming_crop;
        *millis = incoming_millis;
    }
}

/// Normalise a snapshot image's crop register; a forged
/// window resets to the full image rather than
/// poisoning the board.
fn sanitize_image_crop(crop: &mut CanvasImageCrop, millis: &mut u64) {
    if !canvas_image_crop_ok(*crop) {
        *crop = CanvasImageCrop::FULL;
        *millis = 0;
    }
}

/// Merge an incoming rotation register into an item's
/// own: last-writer-wins, forged angles ignored, so a
/// snapshot carries a rotation the requester missed and
/// never rewinds a newer one.
fn merge_rotation(angle: &mut i32, millis: &mut u64, incoming_angle: i32, incoming_millis: u64) {
    if !canvas_rotation_ok(incoming_angle) {
        return;
    }
    let incoming_angle = normalize_rotation_millidegrees(incoming_angle);
    if (incoming_millis, incoming_angle) > (*millis, *angle) {
        *angle = incoming_angle;
        *millis = incoming_millis;
    }
}

/// Normalise a snapshot item's rotation register; a
/// forged angle resets to unrotated rather than
/// poisoning the board.
fn sanitize_rotation(angle: &mut i32, millis: &mut u64) {
    if canvas_rotation_ok(*angle) {
        *angle = normalize_rotation_millidegrees(*angle);
    } else {
        *angle = 0;
        *millis = 0;
    }
}

/// Every board this device knows, keyed by conversation.
/// Persisted in the encrypted store (`app_state`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanvasBook {
    /// Boards by conversation id.
    pub boards: HashMap<Uuid, CanvasBoard>,
}

impl CanvasBook {
    /// The board for a conversation, if any drawing
    /// exists there yet.
    #[must_use]
    pub fn board(&self, conversation_id: Uuid) -> Option<&CanvasBoard> {
        self.boards.get(&conversation_id)
    }

    /// Apply an op, creating the board on first use.
    /// Sync requests do not create a board.
    pub fn apply(&mut self, sender: &str, op: &CanvasOp) -> CanvasOutcome {
        if matches!(op, CanvasOp::SyncRequest { .. }) {
            return if op.author() == sender {
                CanvasOutcome::SyncRequested
            } else {
                CanvasOutcome::NotAuthor
            };
        }
        self.boards
            .entry(op.conversation_id())
            .or_default()
            .apply(sender, op)
    }
}

/// Split a finished stroke's points into segment ops.
/// Unlimited length: more points, more segments.
#[must_use]
#[expect(clippy::too_many_arguments)]
pub fn segment_ops(
    conversation_id: Uuid,
    stroke_id: Uuid,
    author: &str,
    epoch: u64,
    color: u32,
    width: u32,
    points: &[CanvasPoint],
    started_millis: u64,
) -> Vec<CanvasOp> {
    points
        .chunks(POINTS_PER_SEGMENT)
        .enumerate()
        .map(|(index, chunk)| CanvasOp::Segment {
            conversation_id,
            stroke_id,
            author: author.to_string(),
            epoch,
            color,
            width,
            segment: u32::try_from(index).unwrap_or(u32::MAX),
            points: chunk.to_vec(),
            started_millis,
        })
        .collect()
}

/// Build one move/resize op for a stroke (whole affine
/// transform; author-only, last-writer-wins).
#[must_use]
#[expect(clippy::too_many_arguments)]
pub fn stroke_transform_op(
    conversation_id: Uuid,
    stroke_id: Uuid,
    author: &str,
    epoch: u64,
    anchor: CanvasPoint,
    offset: CanvasPoint,
    scale_permille: u32,
    transform_millis: u64,
) -> CanvasOp {
    CanvasOp::StrokeTransform {
        conversation_id,
        stroke_id,
        author: author.to_string(),
        epoch,
        anchor,
        offset,
        scale_permille,
        transform_millis,
    }
}

/// Split a finished text label into piece ops. Unlimited
/// length: more characters, more pieces. Splitting is on
/// character boundaries, so Bengali conjuncts and emoji
/// are never torn mid-codepoint.
#[must_use]
#[expect(clippy::too_many_arguments)]
pub fn text_ops(
    conversation_id: Uuid,
    text_id: Uuid,
    author: &str,
    epoch: u64,
    color: u32,
    size: u32,
    position: CanvasPoint,
    text: &str,
    started_millis: u64,
) -> Vec<CanvasOp> {
    let chars: Vec<char> = text.chars().collect();
    chars
        .chunks(TEXT_CHARS_PER_PIECE)
        .enumerate()
        .map(|(index, chunk)| CanvasOp::TextPiece {
            conversation_id,
            text_id,
            author: author.to_string(),
            epoch,
            color,
            size,
            position,
            piece: u32::try_from(index).unwrap_or(u32::MAX),
            text: chunk.iter().collect(),
            started_millis,
        })
        .collect()
}

/// Build one move/resize op for a label (full new
/// geometry; author-only, last-writer-wins).
#[must_use]
pub fn text_transform_op(
    conversation_id: Uuid,
    text_id: Uuid,
    author: &str,
    epoch: u64,
    position: CanvasPoint,
    size: u32,
    transform_millis: u64,
) -> CanvasOp {
    CanvasOp::TextTransform {
        conversation_id,
        text_id,
        author: author.to_string(),
        epoch,
        position,
        size,
        transform_millis,
    }
}

/// Build one shape-placement op (whole shape, one frame).
#[must_use]
#[expect(clippy::too_many_arguments)]
pub fn shape_op(
    conversation_id: Uuid,
    shape_id: Uuid,
    author: &str,
    epoch: u64,
    kind: CanvasShapeKind,
    color: u32,
    width: u32,
    filled: bool,
    start: CanvasPoint,
    end: CanvasPoint,
    started_millis: u64,
) -> CanvasOp {
    CanvasOp::Shape {
        conversation_id,
        shape_id,
        author: author.to_string(),
        epoch,
        kind,
        color,
        width,
        filled,
        start,
        end,
        started_millis,
    }
}

/// Build one move/resize op for a shape (full new
/// corners; author-only, last-writer-wins).
#[must_use]
pub fn shape_transform_op(
    conversation_id: Uuid,
    shape_id: Uuid,
    author: &str,
    epoch: u64,
    start: CanvasPoint,
    end: CanvasPoint,
    transform_millis: u64,
) -> CanvasOp {
    CanvasOp::ShapeTransform {
        conversation_id,
        shape_id,
        author: author.to_string(),
        epoch,
        start,
        end,
        transform_millis,
    }
}

/// Split an inserted image's bytes into piece ops.
/// Unlimited size: more bytes, more pieces. The digest
/// is computed here so every piece declares the same
/// whole-file BLAKE3.
#[must_use]
#[expect(clippy::too_many_arguments)]
pub fn image_ops(
    conversation_id: Uuid,
    image_id: Uuid,
    author: &str,
    epoch: u64,
    format: CanvasImageFormat,
    start: CanvasPoint,
    end: CanvasPoint,
    bytes: &[u8],
    started_millis: u64,
) -> Vec<CanvasOp> {
    let digest = blake3::hash(bytes).to_hex().to_string();
    let total_pieces =
        u32::try_from(bytes.len().div_ceil(IMAGE_BYTES_PER_PIECE)).unwrap_or(u32::MAX);
    let total_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    bytes
        .chunks(IMAGE_BYTES_PER_PIECE)
        .enumerate()
        .map(|(index, chunk)| CanvasOp::ImagePiece {
            conversation_id,
            image_id,
            author: author.to_string(),
            epoch,
            format,
            start,
            end,
            piece: u32::try_from(index).unwrap_or(u32::MAX),
            total_pieces,
            total_len,
            blake3: digest.clone(),
            data: canvas_base64_encode(chunk),
            started_millis,
        })
        .collect()
}

/// Build one move/resize op for an image (full new
/// corners; author-only, last-writer-wins).
#[must_use]
pub fn image_transform_op(
    conversation_id: Uuid,
    image_id: Uuid,
    author: &str,
    epoch: u64,
    start: CanvasPoint,
    end: CanvasPoint,
    transform_millis: u64,
) -> CanvasOp {
    CanvasOp::ImageTransform {
        conversation_id,
        image_id,
        author: author.to_string(),
        epoch,
        start,
        end,
        transform_millis,
    }
}

/// Build one crop op for an image (author-only,
/// last-writer-wins). Prefer
/// [`CanvasBoard::crop_op_for`], which steps from the
/// image's current window.
#[must_use]
pub fn image_crop_op(
    conversation_id: Uuid,
    image_id: Uuid,
    author: &str,
    epoch: u64,
    crop: CanvasImageCrop,
    crop_millis: u64,
) -> CanvasOp {
    CanvasOp::ImageCrop {
        conversation_id,
        image_id,
        author: author.to_string(),
        epoch,
        crop,
        crop_millis,
    }
}

/// Build one re-layer op for an item (author-only,
/// last-writer-wins). Prefer
/// [`CanvasBoard::reorder_op`], which chooses the key
/// between the item's current neighbours.
#[must_use]
pub fn z_order_op(
    conversation_id: Uuid,
    item_id: Uuid,
    author: &str,
    epoch: u64,
    key: Vec<i64>,
    z_millis: u64,
) -> CanvasOp {
    CanvasOp::ZOrder {
        conversation_id,
        item_id,
        author: author.to_string(),
        epoch,
        key,
        z_millis,
    }
}

/// Build one rotate op for an item (author-only,
/// last-writer-wins). Prefer
/// [`CanvasBoard::rotate_op_for`], which steps from the
/// item's current angle.
#[must_use]
pub fn rotation_op(
    conversation_id: Uuid,
    item_id: Uuid,
    author: &str,
    epoch: u64,
    millidegrees: i32,
    rotation_millis: u64,
) -> CanvasOp {
    CanvasOp::Rotate {
        conversation_id,
        item_id,
        author: author.to_string(),
        epoch,
        millidegrees,
        rotation_millis,
    }
}

/// Simplify raw pointer points: drop points closer than
/// `min_distance` (normalised units) to the last kept
/// point, always keeping the final point. Keeps frames
/// small without visibly changing the stroke.
#[must_use]
pub fn simplify_points(points: &[CanvasPoint], min_distance: i32) -> Vec<CanvasPoint> {
    let mut kept: Vec<CanvasPoint> = Vec::new();
    for point in points {
        match kept.last() {
            None => kept.push(*point),
            Some(last) => {
                let dx = i64::from(point[0] - last[0]);
                let dy = i64::from(point[1] - last[1]);
                let min = i64::from(min_distance);
                if dx * dx + dy * dy >= min * min {
                    kept.push(*point);
                }
            }
        }
    }
    if let Some(last) = points.last()
        && kept.last() != Some(last)
    {
        kept.push(*last);
    }
    kept
}

/// Clamp a raw point into the board.
#[must_use]
pub fn clamp_point(x: i32, y: i32) -> CanvasPoint {
    [x.clamp(0, CANVAS_COORD_MAX), y.clamp(0, CANVAS_COORD_MAX)]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(
        author: &str,
        stroke: Uuid,
        epoch: u64,
        index: u32,
        points: Vec<CanvasPoint>,
    ) -> CanvasOp {
        CanvasOp::Segment {
            conversation_id: Uuid::nil(),
            stroke_id: stroke,
            author: author.to_string(),
            epoch,
            color: 0x2C_6BED,
            width: 60,
            segment: index,
            points,
            started_millis: 1000,
        }
    }

    #[test]
    fn segments_apply_out_of_order_and_dedupe() {
        let mut board = CanvasBoard::default();
        let stroke = Uuid::new_v4();
        assert_eq!(
            board.apply("alice", &segment("alice", stroke, 0, 1, vec![[100, 100]])),
            CanvasOutcome::SegmentApplied
        );
        assert_eq!(
            board.apply(
                "alice",
                &segment("alice", stroke, 0, 0, vec![[0, 0], [50, 50]])
            ),
            CanvasOutcome::SegmentApplied
        );
        assert_eq!(
            board.apply("alice", &segment("alice", stroke, 0, 0, vec![[0, 0]])),
            CanvasOutcome::Duplicate
        );
        let ordered = board.ordered_strokes();
        assert_eq!(ordered[0].points(), vec![[0, 0], [50, 50], [100, 100]]);
        assert_eq!(ordered[0].path_commands(), "M 0 0 L 50 50 L 100 100");
    }

    #[test]
    fn author_mismatch_and_foreign_erase_rejected() {
        let mut board = CanvasBoard::default();
        let stroke = Uuid::new_v4();
        // Claimed author is not the authenticated sender.
        assert_eq!(
            board.apply("mallory", &segment("alice", stroke, 0, 0, vec![[0, 0]])),
            CanvasOutcome::NotAuthor
        );
        board.apply("alice", &segment("alice", stroke, 0, 0, vec![[0, 0]]));
        let erase = CanvasOp::Erase {
            conversation_id: Uuid::nil(),
            stroke_id: stroke,
            author: "bob".to_string(),
        };
        assert_eq!(board.apply("bob", &erase), CanvasOutcome::NotAuthor);
        assert_eq!(board.ordered_strokes().len(), 1);
    }

    #[test]
    fn erase_tombstone_blocks_late_segments() {
        let mut board = CanvasBoard::default();
        let stroke = Uuid::new_v4();
        let erase = CanvasOp::Erase {
            conversation_id: Uuid::nil(),
            stroke_id: stroke,
            author: "alice".to_string(),
        };
        assert_eq!(board.apply("alice", &erase), CanvasOutcome::Erased);
        assert_eq!(
            board.apply("alice", &segment("alice", stroke, 0, 0, vec![[0, 0]])),
            CanvasOutcome::Duplicate
        );
        assert!(board.ordered_strokes().is_empty());
    }

    #[test]
    fn clear_epoch_wins_and_new_epoch_strokes_survive() {
        let mut board = CanvasBoard::default();
        let old = Uuid::new_v4();
        board.apply("alice", &segment("alice", old, 0, 0, vec![[0, 0]]));
        let clear = CanvasOp::Clear {
            conversation_id: Uuid::nil(),
            author: "bob".to_string(),
            epoch: 1,
        };
        assert_eq!(board.apply("bob", &clear), CanvasOutcome::Cleared);
        assert!(board.ordered_strokes().is_empty());
        // In-flight pre-clear stroke drops by epoch.
        assert_eq!(
            board.apply(
                "alice",
                &segment("alice", Uuid::new_v4(), 0, 0, vec![[1, 1]])
            ),
            CanvasOutcome::StaleEpoch
        );
        // Post-clear stroke survives; stale clear is a no-op.
        let fresh = Uuid::new_v4();
        assert_eq!(
            board.apply("alice", &segment("alice", fresh, 1, 0, vec![[2, 2]])),
            CanvasOutcome::SegmentApplied
        );
        assert_eq!(board.apply("bob", &clear), CanvasOutcome::Duplicate);
        assert_eq!(board.ordered_strokes().len(), 1);
    }

    #[test]
    fn snapshot_merge_converges_and_respects_tombstones() {
        let conversation = Uuid::nil();
        let mut alice = CanvasBoard::default();
        let kept = Uuid::new_v4();
        let erased = Uuid::new_v4();
        alice.apply("alice", &segment("alice", kept, 0, 0, vec![[0, 0]]));
        alice.apply("alice", &segment("alice", erased, 0, 0, vec![[9, 9]]));
        alice.apply(
            "alice",
            &CanvasOp::Erase {
                conversation_id: conversation,
                stroke_id: erased,
                author: "alice".to_string(),
            },
        );
        // Bob has the erased stroke but not the kept one.
        let mut bob = CanvasBoard::default();
        bob.apply("alice", &segment("alice", erased, 0, 0, vec![[9, 9]]));
        let snapshot = alice.snapshot_op(conversation, "alice");
        assert_eq!(bob.apply("alice", &snapshot), CanvasOutcome::SnapshotMerged);
        assert_eq!(bob.ordered_strokes().len(), 1);
        assert_eq!(bob.ordered_strokes()[0].id, kept);
        // Merging again changes nothing.
        assert_eq!(bob.apply("alice", &snapshot), CanvasOutcome::SnapshotMerged);
        assert_eq!(bob.ordered_strokes().len(), 1);
    }

    #[test]
    fn invalid_segment_rejected_and_unlimited_segmentation() {
        let mut board = CanvasBoard::default();
        assert_eq!(
            board.apply(
                "alice",
                &segment(
                    "alice",
                    Uuid::new_v4(),
                    0,
                    0,
                    vec![[CANVAS_COORD_MAX + 1, 0]]
                )
            ),
            CanvasOutcome::Invalid
        );
        // A very long stroke is many segments, never refused.
        let points: Vec<CanvasPoint> = (0..5000).map(|i| [i % 10_000, i % 10_000]).collect();
        let ops = segment_ops(Uuid::nil(), Uuid::new_v4(), "alice", 0, 0, 60, &points, 1);
        assert_eq!(ops.len(), 5000usize.div_ceil(POINTS_PER_SEGMENT));
        for op in &ops {
            assert_eq!(board.apply("alice", op), CanvasOutcome::SegmentApplied);
        }
        assert_eq!(board.ordered_strokes()[0].points().len(), 5000);
    }

    #[test]
    fn snapshot_chunks_bounded_and_converge_unlimited_board() {
        let conversation = Uuid::nil();
        let mut alice = CanvasBoard::default();
        // 300 strokes x 256 points: far beyond one frame.
        for n in 0..300i32 {
            let points: Vec<CanvasPoint> = (0..256).map(|i| [(n + i) % 10_000, i]).collect();
            alice.apply("alice", &segment("alice", Uuid::new_v4(), 0, 0, points));
        }
        let ops = alice.snapshot_ops(conversation, "alice");
        assert!(ops.len() > 1, "huge board must be many chunks");
        for op in &ops {
            let CanvasOp::SnapshotChunk {
                index,
                total,
                strokes,
                tombstones,
                ..
            } = op
            else {
                panic!("sync answer must be chunks, not one frame");
            };
            assert!(index < total);
            assert_eq!(*total as usize, ops.len());
            let points: usize = strokes
                .iter()
                .flat_map(|s| s.segments.values())
                .map(Vec::len)
                .sum();
            assert!(points <= SNAPSHOT_POINTS_PER_CHUNK);
            assert!(tombstones.len() <= SNAPSHOT_TOMBSTONES_PER_CHUNK);
            let frame = op.to_custom_frame().expect("serialise");
            assert!(
                frame.payload_json.len() < 64 * 1024,
                "chunk frame stays small: {}",
                frame.payload_json.len()
            );
            // Wire round-trip keeps the chunk intact.
            assert_eq!(
                CanvasOp::from_custom_frame(&frame).expect("parse"),
                Some(op.clone())
            );
        }
        // Reverse order + duplicates still converge exactly.
        let mut bob = CanvasBoard::default();
        for op in ops.iter().rev() {
            assert_eq!(bob.apply("alice", op), CanvasOutcome::SnapshotMerged);
            assert_eq!(bob.apply("alice", op), CanvasOutcome::SnapshotMerged);
        }
        assert_eq!(bob.ordered_strokes().len(), 300);
        let total_points: usize = bob.ordered_strokes().iter().map(|s| s.points().len()).sum();
        assert_eq!(total_points, 300 * 256);
    }

    #[test]
    fn snapshot_chunks_split_huge_stroke_and_tombstones() {
        let conversation = Uuid::nil();
        let mut alice = CanvasBoard::default();
        // One stroke with 40 segments (10240 points) splits
        // across chunks at segment boundaries.
        let stroke = Uuid::new_v4();
        for index in 0..40u32 {
            alice.apply(
                "alice",
                &segment(
                    "alice",
                    stroke,
                    0,
                    index,
                    (0..256).map(|i| [i, i]).collect(),
                ),
            );
        }
        // 2000 tombstones chunk separately, first.
        let mut bob = CanvasBoard::default();
        for _ in 0..2000 {
            let erased = Uuid::new_v4();
            bob.apply("alice", &segment("alice", erased, 0, 0, vec![[1, 1]]));
            alice.apply(
                "alice",
                &CanvasOp::Erase {
                    conversation_id: conversation,
                    stroke_id: erased,
                    author: "alice".to_string(),
                },
            );
        }
        let ops = alice.snapshot_ops(conversation, "alice");
        let tombstone_chunks = ops
            .iter()
            .filter(|op| {
                matches!(op, CanvasOp::SnapshotChunk { tombstones, .. } if !tombstones.is_empty())
            })
            .count();
        assert_eq!(
            tombstone_chunks,
            2000usize.div_ceil(SNAPSHOT_TOMBSTONES_PER_CHUNK)
        );
        for op in &ops {
            assert_eq!(bob.apply("alice", op), CanvasOutcome::SnapshotMerged);
        }
        // Erased strokes died, the huge stroke is whole.
        assert_eq!(bob.ordered_strokes().len(), 1);
        assert_eq!(bob.ordered_strokes()[0].points().len(), 40 * 256);
    }

    #[test]
    fn snapshot_chunk_invalid_index_and_empty_board_epoch() {
        let mut board = CanvasBoard::default();
        board.apply(
            "alice",
            &segment("alice", Uuid::new_v4(), 0, 0, vec![[0, 0]]),
        );
        let bad = CanvasOp::SnapshotChunk {
            conversation_id: Uuid::nil(),
            author: "alice".to_string(),
            epoch: 0,
            snapshot_id: Uuid::new_v4(),
            index: 3,
            total: 3,
            strokes: Vec::new(),
            texts: Vec::new(),
            shapes: Vec::new(),
            images: Vec::new(),
            tombstones: Vec::new(),
            z_orders: Vec::new(),
            rotations: Vec::new(),
            image_crops: Vec::new(),
        };
        assert_eq!(board.apply("alice", &bad), CanvasOutcome::Invalid);
        assert_eq!(board.ordered_strokes().len(), 1);
        // Empty board at a newer epoch: one empty chunk
        // still carries the clear to the requester.
        let cleared = CanvasBoard {
            epoch: 5,
            ..CanvasBoard::default()
        };
        let ops = cleared.snapshot_ops(Uuid::nil(), "alice");
        assert_eq!(ops.len(), 1);
        assert_eq!(board.apply("alice", &ops[0]), CanvasOutcome::SnapshotMerged);
        assert_eq!(board.epoch, 5);
        assert!(board.ordered_strokes().is_empty());
    }

    fn text_op(author: &str, id: Uuid, epoch: u64, piece: u32, text: &str) -> CanvasOp {
        CanvasOp::TextPiece {
            conversation_id: Uuid::nil(),
            text_id: id,
            author: author.to_string(),
            epoch,
            color: 0x11_1822,
            size: 420,
            position: [1000, 2000],
            piece,
            text: text.to_string(),
            started_millis: 2000,
        }
    }

    #[test]
    fn text_pieces_apply_out_of_order_erase_and_clear() {
        let mut board = CanvasBoard::default();
        let id = Uuid::new_v4();
        assert_eq!(
            board.apply("alice", &text_op("alice", id, 0, 1, "বোর্ড")),
            CanvasOutcome::TextApplied
        );
        assert_eq!(
            board.apply("alice", &text_op("alice", id, 0, 0, "হ্যালো ")),
            CanvasOutcome::TextApplied
        );
        assert_eq!(
            board.apply("alice", &text_op("alice", id, 0, 0, "dup")),
            CanvasOutcome::Duplicate
        );
        assert_eq!(board.ordered_texts()[0].text(), "হ্যালো বোর্ড");
        // Foreign erase refused; author erase tombstones.
        let erase = CanvasOp::Erase {
            conversation_id: Uuid::nil(),
            stroke_id: id,
            author: "bob".to_string(),
        };
        assert_eq!(board.apply("bob", &erase), CanvasOutcome::NotAuthor);
        let erase = CanvasOp::Erase {
            conversation_id: Uuid::nil(),
            stroke_id: id,
            author: "alice".to_string(),
        };
        assert_eq!(board.apply("alice", &erase), CanvasOutcome::Erased);
        assert_eq!(
            board.apply("alice", &text_op("alice", id, 0, 2, "late")),
            CanvasOutcome::Duplicate
        );
        // Clear drops text; pre-clear text is stale.
        let fresh = Uuid::new_v4();
        board.apply("alice", &text_op("alice", fresh, 0, 0, "x"));
        board.apply(
            "bob",
            &CanvasOp::Clear {
                conversation_id: Uuid::nil(),
                author: "bob".to_string(),
                epoch: 1,
            },
        );
        assert_eq!(board.ordered_texts().len(), 0);
        assert_eq!(
            board.apply("alice", &text_op("alice", Uuid::new_v4(), 0, 0, "old")),
            CanvasOutcome::StaleEpoch
        );
    }

    #[test]
    fn text_validation_and_unlimited_pieces() {
        let mut board = CanvasBoard::default();
        // Bidi override and control chars refused.
        assert_eq!(
            board.apply(
                "alice",
                &text_op("alice", Uuid::new_v4(), 0, 0, "a\u{202e}b")
            ),
            CanvasOutcome::Invalid
        );
        assert_eq!(
            board.apply("alice", &text_op("alice", Uuid::new_v4(), 0, 0, "")),
            CanvasOutcome::Invalid
        );
        // A very long label is many pieces, never refused,
        // and Bengali text survives piece splitting whole.
        let long = "বাংলা ".repeat(2000);
        let ops = text_ops(
            Uuid::nil(),
            Uuid::new_v4(),
            "alice",
            0,
            0,
            420,
            [0, 0],
            &long,
            1,
        );
        assert!(ops.len() > 1);
        for op in &ops {
            assert_eq!(board.apply("alice", op), CanvasOutcome::TextApplied);
        }
        assert_eq!(board.ordered_texts()[0].text(), long);
        // Undo picks the newest item across both tools.
        let stroke = Uuid::new_v4();
        board.apply("alice", &segment("alice", stroke, 0, 0, vec![[0, 0]]));
        assert_eq!(board.last_item_by("alice"), Some(stroke));
    }

    #[test]
    fn text_snapshot_chunks_converge_and_old_frames_parse() {
        let conversation = Uuid::nil();
        let mut alice = CanvasBoard::default();
        let long = "x".repeat(20_000);
        for op in text_ops(
            conversation,
            Uuid::new_v4(),
            "alice",
            0,
            0,
            420,
            [500, 500],
            &long,
            7,
        ) {
            alice.apply("alice", &op);
        }
        let ops = alice.snapshot_ops(conversation, "alice");
        assert!(ops.len() > 1, "long text must be many chunks");
        let mut bob = CanvasBoard::default();
        for op in ops.iter().rev() {
            let frame = op.to_custom_frame().expect("serialise");
            assert!(frame.payload_json.len() < 64 * 1024);
            assert_eq!(bob.apply("alice", op), CanvasOutcome::SnapshotMerged);
        }
        assert_eq!(bob.ordered_texts()[0].text(), long);
        // A pre-text snapshot chunk (no `texts` field) parses.
        let old = CustomFrame {
            kind: CANVAS_FRAME_KIND.to_string(),
            payload_json: format!(
                "{{\"op\":\"snapshot_chunk\",\"conversation_id\":\"{}\",\"author\":\"alice\",\"epoch\":0,\"snapshot_id\":\"{}\",\"index\":0,\"total\":1,\"strokes\":[],\"tombstones\":[]}}",
                Uuid::nil(),
                Uuid::new_v4()
            ),
        };
        assert!(matches!(
            CanvasOp::from_custom_frame(&old).expect("parse"),
            Some(CanvasOp::SnapshotChunk { .. })
        ));
        // A pre-text saved board (no `texts` field) loads.
        let board: CanvasBoard =
            serde_json::from_str("{\"epoch\":2,\"strokes\":{},\"tombstones\":[]}")
                .expect("old board");
        assert_eq!(board.epoch, 2);
        assert!(board.texts.is_empty());
    }

    #[test]
    fn text_move_resize_lww_pending_and_author_only() {
        let id = Uuid::new_v4();
        // Transform before pieces: held, then applied.
        let mut board = CanvasBoard::default();
        let mv = text_transform_op(Uuid::nil(), id, "alice", 0, [3000, 4000], 700, 5000);
        assert_eq!(board.apply("alice", &mv), CanvasOutcome::TextTransformed);
        assert_eq!(board.apply("alice", &mv), CanvasOutcome::Duplicate);
        board.apply("alice", &text_op("alice", id, 0, 0, "লেবেল"));
        let label = board.ordered_texts()[0];
        assert_eq!(label.position, [3000, 4000]);
        assert_eq!(label.size, 700);
        // Older transform cannot rewind; newer resize wins.
        let old = text_transform_op(Uuid::nil(), id, "alice", 0, [0, 0], 260, 4000);
        assert_eq!(board.apply("alice", &old), CanvasOutcome::Duplicate);
        let resize = text_transform_op(Uuid::nil(), id, "alice", 0, [3000, 4000], 900, 6000);
        assert_eq!(
            board.apply("alice", &resize),
            CanvasOutcome::TextTransformed
        );
        assert_eq!(board.ordered_texts()[0].size, 900);
        // Foreign move refused; invalid geometry refused.
        let foreign = text_transform_op(Uuid::nil(), id, "bob", 0, [0, 0], 260, 7000);
        assert_eq!(board.apply("bob", &foreign), CanvasOutcome::NotAuthor);
        let bad = text_transform_op(Uuid::nil(), id, "alice", 0, [10_001, 0], 260, 7000);
        assert_eq!(board.apply("alice", &bad), CanvasOutcome::Invalid);
        // Concurrent same-millis transforms converge either order.
        let a = text_transform_op(Uuid::nil(), id, "alice", 0, [1000, 1000], 420, 8000);
        let b = text_transform_op(Uuid::nil(), id, "alice", 0, [2000, 1000], 420, 8000);
        let mut one = board.clone();
        let mut two = board.clone();
        one.apply("alice", &a);
        one.apply("alice", &b);
        two.apply("alice", &b);
        two.apply("alice", &a);
        assert_eq!(
            one.ordered_texts()[0].position,
            two.ordered_texts()[0].position
        );
        // Snapshot carries geometry and never rewinds newer.
        let mut fresh = CanvasBoard::default();
        for op in one.snapshot_ops(Uuid::nil(), "alice") {
            fresh.apply("alice", &op);
        }
        assert_eq!(fresh.ordered_texts()[0].position, [2000, 1000]);
        // Erased label: late transform is a duplicate.
        board.apply(
            "alice",
            &CanvasOp::Erase {
                conversation_id: Uuid::nil(),
                stroke_id: id,
                author: "alice".to_string(),
            },
        );
        assert_eq!(board.apply("alice", &resize), CanvasOutcome::Duplicate);
    }

    #[test]
    fn frame_round_trip_and_simplify() {
        let op = segment("alice", Uuid::new_v4(), 0, 0, vec![[0, 0], [10, 10]]);
        let frame = op.to_custom_frame().expect("serialise");
        assert_eq!(frame.kind, CANVAS_FRAME_KIND);
        assert_eq!(
            CanvasOp::from_custom_frame(&frame).expect("parse"),
            Some(op)
        );
        let other = CustomFrame {
            kind: "typing_action".to_string(),
            payload_json: "{}".to_string(),
        };
        assert_eq!(CanvasOp::from_custom_frame(&other).expect("parse"), None);
        let raw = vec![[0, 0], [10, 0], [20, 0], [1000, 0], [1010, 0]];
        assert_eq!(
            simplify_points(&raw, 100),
            vec![[0, 0], [1000, 0], [1010, 0]]
        );
    }

    #[test]
    fn shapes_place_erase_tombstone_and_author_only() {
        let mut board = CanvasBoard::default();
        let id = Uuid::new_v4();
        let op = shape_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            CanvasShapeKind::Rectangle,
            0x2C_6BED,
            60,
            true,
            [8000, 7000],
            [1000, 2000],
            1000,
        );
        assert_eq!(board.apply("alice", &op), CanvasOutcome::ShapeApplied);
        assert_eq!(board.apply("alice", &op), CanvasOutcome::Duplicate);
        // Drag direction does not matter for a closed shape.
        assert_eq!(
            board.ordered_shapes()[0].path_commands(),
            "M 1000 2000 L 8000 2000 L 8000 7000 L 1000 7000 L 1000 2000 Z"
        );
        assert_eq!(board.last_item_by("alice"), Some(id));
        // Foreign erase refused; author erase tombstones.
        let foreign = CanvasOp::Erase {
            conversation_id: Uuid::nil(),
            stroke_id: id,
            author: "bob".to_string(),
        };
        assert_eq!(board.apply("bob", &foreign), CanvasOutcome::NotAuthor);
        let erase = CanvasOp::Erase {
            conversation_id: Uuid::nil(),
            stroke_id: id,
            author: "alice".to_string(),
        };
        assert_eq!(board.apply("alice", &erase), CanvasOutcome::Erased);
        assert_eq!(board.apply("alice", &op), CanvasOutcome::Duplicate);
        assert!(board.ordered_shapes().is_empty());
    }

    #[test]
    fn shapes_invalid_degenerate_and_epoch_rules() {
        let mut board = CanvasBoard::default();
        // Tap with no drag: nothing invisible is placed.
        let tap = shape_op(
            Uuid::nil(),
            Uuid::new_v4(),
            "alice",
            0,
            CanvasShapeKind::Ellipse,
            0,
            60,
            false,
            [5000, 5000],
            [5000, 5000],
            1,
        );
        assert_eq!(board.apply("alice", &tap), CanvasOutcome::Invalid);
        let off_board = shape_op(
            Uuid::nil(),
            Uuid::new_v4(),
            "alice",
            0,
            CanvasShapeKind::Line,
            0,
            60,
            false,
            [0, 0],
            [10_001, 0],
            1,
        );
        assert_eq!(board.apply("alice", &off_board), CanvasOutcome::Invalid);
        // Clear wins over in-flight shapes; new epoch survives.
        let old = shape_op(
            Uuid::nil(),
            Uuid::new_v4(),
            "alice",
            0,
            CanvasShapeKind::Arrow,
            0,
            60,
            false,
            [0, 0],
            [5000, 5000],
            2,
        );
        assert_eq!(board.apply("alice", &old), CanvasOutcome::ShapeApplied);
        board.apply(
            "bob",
            &CanvasOp::Clear {
                conversation_id: Uuid::nil(),
                author: "bob".to_string(),
                epoch: 1,
            },
        );
        assert!(board.ordered_shapes().is_empty());
        assert_eq!(board.apply("alice", &old), CanvasOutcome::StaleEpoch);
        let fresh = shape_op(
            Uuid::nil(),
            Uuid::new_v4(),
            "alice",
            1,
            CanvasShapeKind::Triangle,
            0,
            60,
            false,
            [1000, 1000],
            [9000, 9000],
            3,
        );
        assert_eq!(board.apply("alice", &fresh), CanvasOutcome::ShapeApplied);
        assert_eq!(
            board.ordered_shapes()[0].path_commands(),
            "M 5000 1000 L 9000 9000 L 1000 9000 L 5000 1000 Z"
        );
    }

    #[test]
    fn shape_outlines_arrow_ellipse_and_snapshot_convergence() {
        // Arrow: shaft plus two barbs meeting at the tip.
        let lines = shape_outline_polylines(CanvasShapeKind::Arrow, [0, 5000], [10_000, 5000]);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], vec![[0, 5000], [10_000, 5000]]);
        assert_eq!(lines[1][1], [10_000, 5000]);
        assert!(lines[1][0][0] < 10_000 && lines[1][0][1] > 5000);
        assert!(lines[1][2][0] < 10_000 && lines[1][2][1] < 5000);
        // Ellipse: closed 48-gon on the drag box.
        let ellipse = shape_outline_polylines(CanvasShapeKind::Ellipse, [1000, 2000], [9000, 8000]);
        assert_eq!(ellipse[0].len(), 49);
        assert_eq!(ellipse[0].first(), ellipse[0].last());
        assert!(ellipse[0].contains(&[9000, 5000]));
        // Snapshot chunks carry shapes (many shapes, bounded
        // frames) and converge in any order.
        let mut alice = CanvasBoard::default();
        for index in 0..600u64 {
            #[expect(clippy::cast_possible_truncation)]
            let x = (index % 90) as i32 * 100;
            let op = shape_op(
                Uuid::nil(),
                Uuid::new_v4(),
                "alice",
                0,
                CanvasShapeKind::Rectangle,
                0x2C_6BED,
                30,
                index % 2 == 0,
                [x, 0],
                [x + 500, 500],
                index,
            );
            assert_eq!(alice.apply("alice", &op), CanvasOutcome::ShapeApplied);
        }
        let ops = alice.snapshot_ops(Uuid::nil(), "alice");
        assert!(ops.len() > 1, "600 shapes must be many chunks");
        let mut bob = CanvasBoard::default();
        for op in ops.iter().rev() {
            let frame = op.to_custom_frame().expect("serialise");
            assert!(frame.payload_json.len() < 64 * 1024);
            assert_eq!(bob.apply("alice", op), CanvasOutcome::SnapshotMerged);
        }
        assert_eq!(bob.ordered_shapes().len(), 600);
        assert_eq!(bob.ordered_shapes(), alice.ordered_shapes());
        // Pre-shape saved board (no `shapes` field) loads.
        let board: CanvasBoard =
            serde_json::from_str("{\"epoch\":2,\"strokes\":{},\"tombstones\":[]}")
                .expect("old board");
        assert!(board.shapes.is_empty());
        // Shape op frame round-trips.
        let op = shape_op(
            Uuid::nil(),
            Uuid::new_v4(),
            "alice",
            0,
            CanvasShapeKind::Arrow,
            1,
            60,
            false,
            [0, 0],
            [100, 100],
            9,
        );
        let frame = op.to_custom_frame().expect("serialise");
        assert_eq!(
            CanvasOp::from_custom_frame(&frame).expect("parse"),
            Some(op)
        );
    }

    #[test]
    fn shape_move_resize_lww_pending_and_author_only() {
        let id = Uuid::new_v4();
        let place = shape_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            CanvasShapeKind::Rectangle,
            0x2C_6BED,
            60,
            false,
            [1000, 1000],
            [3000, 2000],
            1000,
        );
        // Transform before the shape: held, then applied.
        let mut board = CanvasBoard::default();
        let mv = shape_transform_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            [4000, 4000],
            [6000, 5000],
            5000,
        );
        assert_eq!(board.apply("alice", &mv), CanvasOutcome::ShapeTransformed);
        assert_eq!(board.apply("alice", &mv), CanvasOutcome::Duplicate);
        assert_eq!(board.apply("alice", &place), CanvasOutcome::ShapeApplied);
        let shape = board.ordered_shapes()[0];
        assert_eq!((shape.start, shape.end), ([4000, 4000], [6000, 5000]));
        // Duplicate placement does not rewind the move.
        assert_eq!(board.apply("alice", &place), CanvasOutcome::Duplicate);
        assert_eq!(board.ordered_shapes()[0].start, [4000, 4000]);
        // Older transform cannot rewind; newer resize wins.
        let old = shape_transform_op(Uuid::nil(), id, "alice", 0, [0, 0], [1000, 1000], 4000);
        assert_eq!(board.apply("alice", &old), CanvasOutcome::Duplicate);
        let resize = shape_transform_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            [3500, 3500],
            [6500, 5500],
            6000,
        );
        assert_eq!(
            board.apply("alice", &resize),
            CanvasOutcome::ShapeTransformed
        );
        assert_eq!(board.ordered_shapes()[0].end, [6500, 5500]);
        // Foreign move refused; degenerate/off-board refused.
        let foreign = shape_transform_op(Uuid::nil(), id, "bob", 0, [0, 0], [1000, 1000], 7000);
        assert_eq!(board.apply("bob", &foreign), CanvasOutcome::NotAuthor);
        let flat = shape_transform_op(Uuid::nil(), id, "alice", 0, [0, 5000], [9000, 5000], 7000);
        assert_eq!(board.apply("alice", &flat), CanvasOutcome::Invalid);
        let off = shape_transform_op(Uuid::nil(), id, "alice", 0, [0, 0], [10_001, 1000], 7000);
        assert_eq!(board.apply("alice", &off), CanvasOutcome::Invalid);
        // Concurrent same-millis transforms converge either order.
        let a = shape_transform_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            [1000, 1000],
            [2000, 2000],
            8000,
        );
        let b = shape_transform_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            [2000, 1000],
            [3000, 2000],
            8000,
        );
        let mut one = board.clone();
        let mut two = board.clone();
        one.apply("alice", &a);
        one.apply("alice", &b);
        two.apply("alice", &b);
        two.apply("alice", &a);
        assert_eq!(one.ordered_shapes()[0].start, two.ordered_shapes()[0].start);
        // Snapshot carries geometry and never rewinds newer.
        let mut fresh = CanvasBoard::default();
        for op in one.snapshot_ops(Uuid::nil(), "alice") {
            fresh.apply("alice", &op);
        }
        assert_eq!(fresh.ordered_shapes()[0].start, [2000, 1000]);
        for op in board.snapshot_ops(Uuid::nil(), "alice") {
            one.apply("alice", &op);
        }
        assert_eq!(one.ordered_shapes()[0].start, [2000, 1000]);
        // Erased shape: late transform is a duplicate, and
        // a foreign pending transform never lands.
        board.apply(
            "alice",
            &CanvasOp::Erase {
                conversation_id: Uuid::nil(),
                stroke_id: id,
                author: "alice".to_string(),
            },
        );
        assert_eq!(board.apply("alice", &resize), CanvasOutcome::Duplicate);
        let mut board = CanvasBoard::default();
        let foreign_pending =
            shape_transform_op(Uuid::nil(), id, "bob", 0, [0, 0], [9000, 9000], 9000);
        board.apply("bob", &foreign_pending);
        board.apply("alice", &place);
        assert_eq!(board.ordered_shapes()[0].start, [1000, 1000]);
        // Wire round-trip.
        let frame = mv.to_custom_frame().expect("serialise");
        assert_eq!(
            CanvasOp::from_custom_frame(&frame).expect("parse"),
            Some(mv)
        );
    }

    #[test]
    fn shape_geometry_helpers_hit_move_resize() {
        // Filled rectangle contains its interior; unfilled
        // is outline-only so taps pass through the middle.
        let rect = (CanvasShapeKind::Rectangle, [1000, 1000], [5000, 5000]);
        assert_eq!(
            shape_hit_distance_sq(rect.0, true, rect.1, rect.2, 0, [3000, 3000]),
            0
        );
        assert!(shape_hit_distance_sq(rect.0, false, rect.1, rect.2, 0, [3000, 3000]) > 0);
        assert_eq!(
            shape_hit_distance_sq(rect.0, false, rect.1, rect.2, 0, [1000, 3000]),
            0
        );
        // Ellipse corner of the box is outside the shape.
        assert!(
            shape_hit_distance_sq(
                CanvasShapeKind::Ellipse,
                true,
                [1000, 1000],
                [5000, 5000],
                0,
                [1100, 1100]
            ) > 0
        );
        // Move clamps at the board edge, size/direction kept.
        assert_eq!(
            moved_shape_geometry([8000, 9000], [6000, 7000], 5000, -9000),
            ([10_000, 2000], [8000, 0])
        );
        // Resize scales about the centre; board-filling and
        // shrink-to-nothing steps are no-ops.
        assert_eq!(
            resized_shape_geometry(CanvasShapeKind::Rectangle, [4000, 4000], [6000, 6000], 5, 4),
            ([3750, 3750], [6250, 6250])
        );
        assert_eq!(
            resized_shape_geometry(CanvasShapeKind::Rectangle, [0, 0], [10_000, 10_000], 5, 4),
            ([0, 0], [10_000, 10_000])
        );
        assert_eq!(
            resized_shape_geometry(CanvasShapeKind::Line, [5000, 5000], [5001, 5000], 1, 100),
            ([5000, 5000], [5001, 5000])
        );
    }
    fn fake_png(len: usize) -> Vec<u8> {
        let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        bytes.resize(len.max(8), 0xAB);
        bytes
    }

    #[test]
    fn base64_codec_strict_round_trip() {
        // RFC 4648 vectors.
        for (raw, encoded) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(canvas_base64_encode(raw), encoded);
            if !encoded.is_empty() {
                assert_eq!(canvas_base64_decode(encoded).unwrap(), raw);
            }
        }
        // Non-canonical input is refused, not reinterpreted.
        for bad in [
            "Zg=", "Zg===", "Zh==", "Zm9=", "Zm9v!", "Zm 9", "====", "Z===",
        ] {
            assert!(canvas_base64_decode(bad).is_none(), "{bad}");
        }
        assert!(canvas_base64_decode("").is_none());
        let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            canvas_base64_decode(&canvas_base64_encode(&big)).unwrap(),
            big
        );
    }

    #[test]
    fn image_pieces_out_of_order_verify_and_render_only_complete() {
        let bytes = fake_png(IMAGE_BYTES_PER_PIECE * 2 + 123);
        let id = Uuid::new_v4();
        let ops = image_ops(
            Uuid::nil(),
            id,
            "alice",
            0,
            CanvasImageFormat::Png,
            [1000, 1000],
            [7000, 4000],
            &bytes,
            1000,
        );
        assert_eq!(ops.len(), 3);
        let mut board = CanvasBoard::default();
        // Reverse order: incomplete until the last piece.
        for op in ops.iter().rev().take(2) {
            assert_eq!(board.apply("alice", op), CanvasOutcome::ImageApplied);
            let image = board.ordered_images()[0];
            assert!(!image.is_complete());
            assert!(image.bytes().is_none());
            assert!(image.received_len() < image.total_len);
        }
        assert_eq!(board.apply("alice", &ops[0]), CanvasOutcome::ImageApplied);
        let image = board.ordered_images()[0];
        assert!(image.is_complete());
        assert_eq!(image.bytes().unwrap(), bytes);
        assert_eq!(image.received_len(), image.total_len);
        assert_eq!(board.last_item_by("alice"), Some(id));
        // Duplicate piece changes nothing.
        assert_eq!(board.apply("alice", &ops[0]), CanvasOutcome::Duplicate);
        // Wire round-trip.
        let frame = ops[1].to_custom_frame().expect("serialise");
        assert!(frame.payload_json.len() < 64 * 1024);
        assert_eq!(
            CanvasOp::from_custom_frame(&frame).expect("parse"),
            Some(ops[1].clone())
        );
    }

    #[test]
    fn image_forged_pieces_never_verify() {
        let bytes = fake_png(1000);
        let id = Uuid::new_v4();
        let ops = image_ops(
            Uuid::nil(),
            id,
            "alice",
            0,
            CanvasImageFormat::Png,
            [0, 0],
            [5000, 5000],
            &bytes,
            1,
        );
        // Tampered data (same length, valid base64): stored
        // but the digest never verifies, so it never renders.
        let mut board = CanvasBoard::default();
        let mut tampered = ops[0].clone();
        if let CanvasOp::ImagePiece { data, .. } = &mut tampered {
            let mut raw = canvas_base64_decode(data).unwrap();
            raw[100] ^= 0xFF;
            *data = canvas_base64_encode(&raw);
        }
        assert_eq!(board.apply("alice", &tampered), CanvasOutcome::ImageApplied);
        assert!(!board.ordered_images()[0].is_complete());
        assert!(board.ordered_images()[0].bytes().is_none());
        // Wrong magic for the claimed format: refused.
        let mut board = CanvasBoard::default();
        let wrong = image_ops(
            Uuid::nil(),
            Uuid::new_v4(),
            "alice",
            0,
            CanvasImageFormat::Jpeg,
            [0, 0],
            [5000, 5000],
            &bytes,
            1,
        );
        assert_eq!(board.apply("alice", &wrong[0]), CanvasOutcome::Invalid);
        assert!(board.ordered_images().is_empty());
        // Inconsistent totals / bad digest / degenerate box.
        for mutate in [
            |op: &mut CanvasOp| {
                if let CanvasOp::ImagePiece { total_len, .. } = op {
                    *total_len += IMAGE_BYTES_PER_PIECE as u64;
                }
            },
            |op: &mut CanvasOp| {
                if let CanvasOp::ImagePiece { blake3, .. } = op {
                    *blake3 = "zz".to_string();
                }
            },
            |op: &mut CanvasOp| {
                if let CanvasOp::ImagePiece { end, .. } = op {
                    *end = [0, 5000];
                }
            },
        ] {
            let mut board = CanvasBoard::default();
            let mut op = ops[0].clone();
            mutate(&mut op);
            assert_eq!(board.apply("alice", &op), CanvasOutcome::Invalid);
        }
        // Foreign piece for a known image: not author.
        let mut board = CanvasBoard::default();
        board.apply("alice", &ops[0]);
        let foreign = image_ops(
            Uuid::nil(),
            id,
            "bob",
            0,
            CanvasImageFormat::Png,
            [0, 0],
            [5000, 5000],
            &bytes,
            1,
        );
        assert_eq!(board.apply("bob", &foreign[0]), CanvasOutcome::NotAuthor);
    }

    #[test]
    fn image_erase_clear_epoch_and_transform_rules() {
        let bytes = fake_png(500);
        let id = Uuid::new_v4();
        let place = image_ops(
            Uuid::nil(),
            id,
            "alice",
            0,
            CanvasImageFormat::Png,
            [1000, 1000],
            [4000, 3000],
            &bytes,
            1000,
        );
        // Transform before pieces: held, then applied.
        let mut board = CanvasBoard::default();
        let mv = image_transform_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            [2000, 2000],
            [5000, 4000],
            5000,
        );
        assert_eq!(board.apply("alice", &mv), CanvasOutcome::ImageTransformed);
        assert_eq!(board.apply("alice", &place[0]), CanvasOutcome::ImageApplied);
        assert_eq!(board.ordered_images()[0].start, [2000, 2000]);
        // Older transform cannot rewind; foreign refused.
        let old = image_transform_op(Uuid::nil(), id, "alice", 0, [0, 0], [1000, 1000], 4000);
        assert_eq!(board.apply("alice", &old), CanvasOutcome::Duplicate);
        let foreign = image_transform_op(Uuid::nil(), id, "bob", 0, [0, 0], [1000, 1000], 6000);
        assert_eq!(board.apply("bob", &foreign), CanvasOutcome::NotAuthor);
        // Foreign pending transform never lands.
        let mut board2 = CanvasBoard::default();
        board2.apply("bob", &foreign);
        board2.apply("alice", &place[0]);
        assert_eq!(board2.ordered_images()[0].start, [1000, 1000]);
        // Erase tombstones: late pieces cannot resurrect.
        let erase = CanvasOp::Erase {
            conversation_id: Uuid::nil(),
            stroke_id: id,
            author: "alice".to_string(),
        };
        assert_eq!(board.apply("alice", &erase), CanvasOutcome::Erased);
        assert_eq!(board.apply("alice", &place[0]), CanvasOutcome::Duplicate);
        assert!(board.ordered_images().is_empty());
        // Clear drops images; pre-clear pieces are stale.
        board2.apply(
            "bob",
            &CanvasOp::Clear {
                conversation_id: Uuid::nil(),
                author: "bob".to_string(),
                epoch: 1,
            },
        );
        assert!(board2.ordered_images().is_empty());
        assert_eq!(board2.apply("alice", &place[0]), CanvasOutcome::StaleEpoch);
        // Hit test: inside is 0, outside measures to the box.
        assert_eq!(
            image_hit_distance_sq([1000, 1000], [4000, 3000], 0, [2000, 2000]),
            0
        );
        assert_eq!(
            image_hit_distance_sq([1000, 1000], [4000, 3000], 0, [5000, 2000]),
            1000 * 1000
        );
    }

    #[test]
    fn image_crop_lww_pending_snapshot_and_forged_rules() {
        let bytes = fake_png(500);
        let id = Uuid::new_v4();
        let place = image_ops(
            Uuid::nil(),
            id,
            "alice",
            0,
            CanvasImageFormat::Png,
            [1000, 1000],
            [4000, 3000],
            &bytes,
            1000,
        );
        let window = CanvasImageCrop {
            left: 100,
            top: 200,
            right: 900,
            bottom: 800,
        };
        // Crop before pieces: held, then applied on landing.
        let mut board = CanvasBoard::default();
        let crop = image_crop_op(Uuid::nil(), id, "alice", 0, window, 5000);
        assert_eq!(board.apply("alice", &crop), CanvasOutcome::ImageCropped);
        assert_eq!(board.apply("alice", &place[0]), CanvasOutcome::ImageApplied);
        assert_eq!(board.image_crop(id), Some((window, 5000)));
        assert!(board.pending_image_crops.is_empty());
        // Bytes are untouched: un-crop restores everything.
        assert_eq!(board.ordered_images()[0].bytes().unwrap(), bytes);
        // Older crop cannot rewind; foreign refused; forged
        // windows (sliver / off-source) invalid.
        let old = image_crop_op(Uuid::nil(), id, "alice", 0, CanvasImageCrop::FULL, 4000);
        assert_eq!(board.apply("alice", &old), CanvasOutcome::Duplicate);
        let foreign = image_crop_op(Uuid::nil(), id, "bob", 0, CanvasImageCrop::FULL, 6000);
        assert_eq!(board.apply("bob", &foreign), CanvasOutcome::NotAuthor);
        for bad in [
            CanvasImageCrop {
                left: 0,
                top: 0,
                right: 10,
                bottom: 1000,
            },
            CanvasImageCrop {
                left: 0,
                top: 0,
                right: 1001,
                bottom: 1000,
            },
            CanvasImageCrop {
                left: 600,
                top: 0,
                right: 500,
                bottom: 1000,
            },
        ] {
            let op = image_crop_op(Uuid::nil(), id, "alice", 0, bad, 7000);
            assert_eq!(board.apply("alice", &op), CanvasOutcome::Invalid);
        }
        assert_eq!(board.image_crop(id), Some((window, 5000)));
        // Foreign pending crop never lands.
        let mut board2 = CanvasBoard::default();
        board2.apply("bob", &foreign);
        board2.apply("alice", &place[0]);
        assert_eq!(board2.image_crop(id), Some((CanvasImageCrop::FULL, 0)));
        assert!(board2.pending_image_crops.is_empty());
        // Concurrent same-millis crops converge either order.
        let a = image_crop_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            CanvasImageCrop {
                left: 0,
                top: 0,
                right: 500,
                bottom: 1000,
            },
            8000,
        );
        let b = image_crop_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            CanvasImageCrop {
                left: 500,
                top: 0,
                right: 1000,
                bottom: 1000,
            },
            8000,
        );
        let mut one = board.clone();
        one.apply("alice", &a);
        one.apply("alice", &b);
        let mut two = board.clone();
        two.apply("alice", &b);
        two.apply("alice", &a);
        assert_eq!(one.image_crop(id), two.image_crop(id));
        // Snapshot carries the crop and never rewinds it;
        // a held crop travels in its own chunk too.
        let mut fresh = CanvasBoard::default();
        for op in one.snapshot_ops(Uuid::nil(), "alice") {
            assert_eq!(fresh.apply("alice", &op), CanvasOutcome::SnapshotMerged);
        }
        assert_eq!(fresh.image_crop(id), one.image_crop(id));
        for op in board.snapshot_ops(Uuid::nil(), "alice") {
            one.apply("alice", &op);
        }
        assert_eq!(one.image_crop(id), two.image_crop(id));
        let mut held = CanvasBoard::default();
        held.apply("alice", &crop);
        let mut healed = CanvasBoard::default();
        for op in held.snapshot_ops(Uuid::nil(), "alice") {
            healed.apply("alice", &op);
        }
        healed.apply("alice", &place[0]);
        assert_eq!(healed.image_crop(id), Some((window, 5000)));
        // Erase drops a held crop; clear drops the register.
        let mut board3 = CanvasBoard::default();
        board3.apply("alice", &crop);
        board3.apply(
            "alice",
            &CanvasOp::Erase {
                conversation_id: Uuid::nil(),
                stroke_id: id,
                author: "alice".to_string(),
            },
        );
        assert!(board3.pending_image_crops.is_empty());
        // Stepped helper: inset/outset/reset and the floor.
        let mut stepped = CanvasImageCrop::FULL;
        for _ in 0..30 {
            if let Some(next) = stepped_image_crop(stepped, 1) {
                stepped = next;
            }
        }
        assert_eq!(stepped.width_permille(), CANVAS_IMAGE_CROP_MIN_PERMILLE);
        assert_eq!(stepped_image_crop(stepped, 1), None);
        assert_eq!(stepped_image_crop(CanvasImageCrop::FULL, -1), None);
        assert_eq!(stepped_image_crop(stepped, 0), Some(CanvasImageCrop::FULL));
        // crop_op_for steps from current and stamps past it.
        let op = board
            .crop_op_for(Uuid::nil(), id, "alice", 1, 10)
            .expect("step op");
        assert!(matches!(
            op,
            CanvasOp::ImageCrop {
                crop_millis: 5001,
                ..
            }
        ));
        assert!(board.crop_op_for(Uuid::nil(), id, "bob", 1, 10).is_none());
        // Wire round-trip + pre-crop image JSON still loads.
        let frame = crop.to_custom_frame().expect("serialise");
        assert_eq!(
            CanvasOp::from_custom_frame(&frame).expect("parse"),
            Some(crop.clone())
        );
        let mut value = serde_json::to_value(board.ordered_images()[0]).expect("json");
        value.as_object_mut().unwrap().remove("crop");
        value.as_object_mut().unwrap().remove("crop_millis");
        let loaded: CanvasImage = serde_json::from_value(value).expect("old image");
        assert_eq!(loaded.crop, CanvasImageCrop::FULL);
    }

    #[test]
    fn image_snapshot_chunks_converge_and_old_frames_parse() {
        // ~200 KiB image: many snapshot chunks, each bounded.
        let bytes = fake_png(200_000);
        let mut alice = CanvasBoard::default();
        for op in image_ops(
            Uuid::nil(),
            Uuid::new_v4(),
            "alice",
            0,
            CanvasImageFormat::Png,
            [500, 500],
            [9500, 6000],
            &bytes,
            7,
        ) {
            alice.apply("alice", &op);
        }
        assert!(alice.ordered_images()[0].is_complete());
        let ops = alice.snapshot_ops(Uuid::nil(), "alice");
        assert!(ops.len() > 1, "large image must be many chunks");
        let mut bob = CanvasBoard::default();
        for op in ops.iter().rev() {
            let frame = op.to_custom_frame().expect("serialise");
            assert!(frame.payload_json.len() < 64 * 1024);
            assert_eq!(bob.apply("alice", op), CanvasOutcome::SnapshotMerged);
        }
        assert_eq!(bob.ordered_images(), alice.ordered_images());
        assert_eq!(bob.ordered_images()[0].bytes().unwrap(), bytes);
        // A sender claiming verified with no pieces does
        // not fool the merge.
        let mut forged = alice.ordered_images()[0].clone();
        forged.pieces.clear();
        forged.verified = true;
        let mut carol = CanvasBoard::default();
        carol.merge_snapshot(0, &[], &[], &[], &[forged], &[], &[], &[], &[]);
        assert!(!carol.ordered_images()[0].is_complete());
        // Pre-image saved board (no `images` field) loads.
        let board: CanvasBoard =
            serde_json::from_str("{\"epoch\":2,\"strokes\":{},\"tombstones\":[]}")
                .expect("old board");
        assert!(board.images.is_empty());
    }

    fn z_board() -> (CanvasBoard, Uuid, Uuid, Uuid, Uuid) {
        // Image (legacy back), stroke + shape (middle,
        // placed order), text (legacy front) — all alice.
        let mut board = CanvasBoard::default();
        let image = Uuid::new_v4();
        let stroke = Uuid::new_v4();
        let shape = Uuid::new_v4();
        let text = Uuid::new_v4();
        for op in image_ops(
            Uuid::nil(),
            image,
            "alice",
            0,
            CanvasImageFormat::Png,
            [0, 0],
            [5000, 5000],
            &fake_png(64),
            100,
        ) {
            board.apply("alice", &op);
        }
        board.apply(
            "alice",
            &CanvasOp::Segment {
                conversation_id: Uuid::nil(),
                stroke_id: stroke,
                author: "alice".to_string(),
                epoch: 0,
                color: 1,
                width: 60,
                segment: 0,
                points: vec![[0, 0], [10, 10]],
                started_millis: 200,
            },
        );
        board.apply(
            "alice",
            &shape_op(
                Uuid::nil(),
                shape,
                "alice",
                0,
                CanvasShapeKind::Rectangle,
                2,
                60,
                true,
                [0, 0],
                [1000, 1000],
                300,
            ),
        );
        for op in text_ops(Uuid::nil(), text, "alice", 0, 3, 420, [0, 0], "hi", 400) {
            board.apply("alice", &op);
        }
        (board, image, stroke, shape, text)
    }

    fn z_ids(board: &CanvasBoard) -> Vec<Uuid> {
        board.ordered_items().iter().map(|item| item.id).collect()
    }

    #[test]
    fn z_order_legacy_then_front_back_and_steps() {
        let (mut board, image, stroke, shape, text) = z_board();
        // Legacy paint order unchanged before any reorder.
        assert_eq!(z_ids(&board), vec![image, stroke, shape, text]);
        // Bring the backdrop image to the very front.
        let op = board
            .reorder_op(Uuid::nil(), image, "alice", CanvasZDirection::Front, 1000)
            .expect("front op");
        assert_eq!(board.apply("alice", &op), CanvasOutcome::ZOrdered);
        assert_eq!(z_ids(&board), vec![stroke, shape, text, image]);
        // Already front: no op. Send the text to the back.
        assert!(
            board
                .reorder_op(Uuid::nil(), image, "alice", CanvasZDirection::Front, 1001)
                .is_none()
        );
        let op = board
            .reorder_op(Uuid::nil(), text, "alice", CanvasZDirection::Back, 1002)
            .expect("back op");
        board.apply("alice", &op);
        assert_eq!(z_ids(&board), vec![text, stroke, shape, image]);
        // One step forward / backward swaps with neighbour.
        let op = board
            .reorder_op(
                Uuid::nil(),
                stroke,
                "alice",
                CanvasZDirection::Forward,
                1003,
            )
            .expect("forward op");
        board.apply("alice", &op);
        assert_eq!(z_ids(&board), vec![text, shape, stroke, image]);
        let op = board
            .reorder_op(
                Uuid::nil(),
                stroke,
                "alice",
                CanvasZDirection::Backward,
                1004,
            )
            .expect("backward op");
        board.apply("alice", &op);
        assert_eq!(z_ids(&board), vec![text, stroke, shape, image]);
        // Only the author re-layers.
        assert!(
            board
                .reorder_op(Uuid::nil(), stroke, "bob", CanvasZDirection::Front, 1005)
                .is_none()
        );
        let foreign = z_order_op(Uuid::nil(), stroke, "bob", 0, vec![9, 9], 1006);
        assert_eq!(board.apply("bob", &foreign), CanvasOutcome::NotAuthor);
        assert_eq!(z_ids(&board), vec![text, stroke, shape, image]);
    }

    #[test]
    fn z_order_converges_pending_and_snapshot() {
        let (mut alice, image, stroke, shape, text) = z_board();
        let front = alice
            .reorder_op(Uuid::nil(), image, "alice", CanvasZDirection::Front, 2000)
            .expect("front");
        let back = alice
            .reorder_op(Uuid::nil(), text, "alice", CanvasZDirection::Back, 2001)
            .expect("back");
        alice.apply("alice", &front);
        alice.apply("alice", &back);
        // Bob receives layers before items, in reverse
        // order, then the snapshot: same paint order.
        let mut bob = CanvasBoard::default();
        assert_eq!(bob.apply("alice", &back), CanvasOutcome::ZOrdered);
        assert_eq!(bob.apply("alice", &front), CanvasOutcome::ZOrdered);
        for op in alice.snapshot_ops(Uuid::nil(), "alice").iter().rev() {
            bob.apply("alice", op);
        }
        assert_eq!(z_ids(&bob), z_ids(&alice));
        assert_eq!(z_ids(&bob), vec![text, stroke, shape, image]);
        // Stale layer never rewinds a newer one.
        let stale = z_order_op(Uuid::nil(), image, "alice", 0, vec![-5], 1999);
        assert_eq!(bob.apply("alice", &stale), CanvasOutcome::Duplicate);
        assert_eq!(z_ids(&bob), vec![text, stroke, shape, image]);
        // Erase drops the layer; clear drops every layer.
        bob.apply(
            "alice",
            &CanvasOp::Erase {
                conversation_id: Uuid::nil(),
                stroke_id: image,
                author: "alice".to_string(),
            },
        );
        assert!(!bob.z_orders.contains_key(&image));
        bob.apply(
            "alice",
            &CanvasOp::Clear {
                conversation_id: Uuid::nil(),
                author: "alice".to_string(),
                epoch: 1,
            },
        );
        assert!(bob.z_orders.is_empty());
        // Foreign planted layer for a future item is inert.
        let (mut carol, image2, _, _, _) = z_board();
        let planted = z_order_op(Uuid::nil(), image2, "bob", 0, vec![99], 3000);
        // Known item, wrong author: refused outright.
        assert_eq!(carol.apply("bob", &planted), CanvasOutcome::NotAuthor);
        assert_eq!(z_ids(&carol)[0], image2);
    }

    #[test]
    fn stroke_hit_distance_ink_edge_dot_and_empty() {
        let mut stroke = CanvasStroke {
            id: Uuid::new_v4(),
            author: "alice".to_string(),
            width: 200,
            ..CanvasStroke::default()
        };
        // Empty stroke is never hit.
        assert_eq!(stroke_hit_distance_sq(&stroke, [0, 0]), i64::MAX);
        // Two wire segments; the join between them is ink.
        stroke.segments.insert(0, vec![[1000, 1000], [3000, 1000]]);
        stroke.segments.insert(1, vec![[3000, 3000], [5000, 3000]]);
        // On the centreline and on the painted edge: 0.
        assert_eq!(stroke_hit_distance_sq(&stroke, [2000, 1000]), 0);
        assert_eq!(stroke_hit_distance_sq(&stroke, [2000, 1100]), 0);
        // 300 past the centreline, half width 100: 200 out.
        assert_eq!(stroke_hit_distance_sq(&stroke, [2000, 1300]), 200 * 200);
        // The segment join (3000,1000)-(3000,3000) is ink too.
        assert_eq!(stroke_hit_distance_sq(&stroke, [3000, 2000]), 0);
        // Past the end cap measures to the endpoint.
        assert_eq!(stroke_hit_distance_sq(&stroke, [5600, 3000]), 500 * 500);
        // Single-point dot: inside its radius is 0.
        let mut dot = CanvasStroke {
            width: 200,
            ..CanvasStroke::default()
        };
        dot.segments.insert(0, vec![[5000, 5000]]);
        assert_eq!(stroke_hit_distance_sq(&dot, [5050, 5000]), 0);
        assert_eq!(stroke_hit_distance_sq(&dot, [5300, 5000]), 200 * 200);
    }

    #[test]
    fn stroke_relayer_front_over_text_and_back_under_image() {
        // The move-tool selection scenario: a stroke starts
        // between image and shape/text in legacy order and
        // the author moves it to both extremes.
        let (mut board, image, stroke, shape, text) = z_board();
        let front = board
            .reorder_op(Uuid::nil(), stroke, "alice", CanvasZDirection::Front, 5000)
            .expect("stroke front");
        assert_eq!(board.apply("alice", &front), CanvasOutcome::ZOrdered);
        assert_eq!(z_ids(&board), vec![image, shape, text, stroke]);
        let back = board
            .reorder_op(Uuid::nil(), stroke, "alice", CanvasZDirection::Back, 5001)
            .expect("stroke back");
        assert_eq!(board.apply("alice", &back), CanvasOutcome::ZOrdered);
        assert_eq!(z_ids(&board), vec![stroke, image, shape, text]);
    }

    #[test]
    fn stroke_transform_move_resize_helpers_clamp_to_board() {
        let mut stroke = CanvasStroke {
            author: "alice".to_string(),
            width: 100,
            ..CanvasStroke::default()
        };
        stroke.segments.insert(0, vec![[1000, 1000], [3000, 3000]]);
        // Move clamps the whole box to the board edge.
        let moved = moved_stroke_transform(&stroke, 99_000, -99_000);
        assert_eq!(moved.anchor, [2000, 2000]);
        assert_eq!(moved.offset, [7000, -1000]);
        assert_eq!(moved.scale_permille, 1000);
        // Resize about the centre: 5/4 grows the box
        // 2000 -> 2500 wide, centre stays put.
        let grown = resized_stroke_transform(&stroke, 5, 4);
        assert_eq!(grown.scale_permille, 1250);
        assert_eq!(grown.offset, [0, 0]);
        let mut applied = stroke.clone();
        applied.transform_anchor = grown.anchor;
        applied.transform_offset = grown.offset;
        applied.transform_scale_permille = grown.scale_permille;
        applied.transform_millis = 10;
        assert_eq!(applied.bounds(), Some(([750, 750], [3250, 3250])));
        assert_eq!(applied.effective_width(), 125);
        // Growing near an edge slides inward, never clips.
        let mut edge = stroke.clone();
        edge.segments.insert(0, vec![[0, 4000], [2000, 6000]]);
        let grown_edge = resized_stroke_transform(&edge, 5, 4);
        assert_eq!(grown_edge.offset, [250, 0]);
        // Board-filling stroke cannot grow: no-op.
        let mut full = stroke.clone();
        full.segments.insert(0, vec![[0, 0], [10_000, 5000]]);
        assert!(resized_stroke_transform(&full, 5, 4).same_geometry(&full.transform()));
        // Shrinking steps the scale down; a dot at the
        // painted-width bound cannot grow visibly.
        assert_eq!(resized_stroke_transform(&stroke, 4, 5).scale_permille, 800);
        let mut dot = CanvasStroke {
            width: 500,
            ..CanvasStroke::default()
        };
        dot.segments.insert(0, vec![[5000, 5000]]);
        assert!(resized_stroke_transform(&dot, 5, 4).same_geometry(&dot.transform()));
        // Forged transforms refuse; legitimate ones pass.
        assert!(canvas_stroke_transform_ok([0, 0], [-10_000, 10_000], 1000));
        assert!(!canvas_stroke_transform_ok([10_001, 0], [0, 0], 1000));
        assert!(!canvas_stroke_transform_ok([0, 0], [10_001, 0], 1000));
        assert!(!canvas_stroke_transform_ok([0, 0], [0, 0], 0));
        assert!(!canvas_stroke_transform_ok(
            [0, 0],
            [0, 0],
            CANVAS_STROKE_SCALE_MAX_PERMILLE + 1
        ));
    }

    #[test]
    fn stroke_transform_pending_converges_and_snapshot_carries() {
        let id = Uuid::new_v4();
        let segments = segment_ops(
            Uuid::nil(),
            id,
            "alice",
            0,
            0x112233,
            100,
            &[[1000, 1000], [3000, 1000]],
            100,
        );
        // Transform before segments: held, then applied;
        // late segments land already moved.
        let mv = stroke_transform_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            [2000, 1000],
            [500, 250],
            2000,
            5000,
        );
        let mut board = CanvasBoard::default();
        assert_eq!(board.apply("alice", &mv), CanvasOutcome::StrokeTransformed);
        for op in &segments {
            assert_eq!(board.apply("alice", op), CanvasOutcome::SegmentApplied);
        }
        assert_eq!(board.strokes[&id].points(), vec![[500, 1250], [4500, 1250]]);
        assert_eq!(board.strokes[&id].effective_width(), 200);
        // Hit-testing follows the transform, not the ink's
        // drawn position.
        assert_eq!(stroke_hit_distance_sq(&board.strokes[&id], [2500, 1250]), 0);
        assert!(stroke_hit_distance_sq(&board.strokes[&id], [2000, 1000]) > 0);
        // Older transform cannot rewind; foreign and
        // forged transforms refuse.
        let old = stroke_transform_op(Uuid::nil(), id, "alice", 0, [0, 0], [0, 0], 1000, 4000);
        assert_eq!(board.apply("alice", &old), CanvasOutcome::Duplicate);
        let foreign =
            stroke_transform_op(Uuid::nil(), id, "bob", 0, [2000, 1000], [0, 0], 1000, 6000);
        assert_eq!(board.apply("bob", &foreign), CanvasOutcome::NotAuthor);
        let forged = stroke_transform_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            [2000, 1000],
            [0, 0],
            CANVAS_STROKE_SCALE_MAX_PERMILLE + 1,
            6000,
        );
        assert_eq!(board.apply("alice", &forged), CanvasOutcome::Invalid);
        // Concurrent same-millis transforms converge in
        // either delivery order.
        let a = stroke_transform_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            [2000, 1000],
            [0, 0],
            1500,
            8000,
        );
        let b = stroke_transform_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            [2000, 1000],
            [100, 0],
            1500,
            8000,
        );
        let mut first = board.clone();
        first.apply("alice", &a);
        first.apply("alice", &b);
        let mut second = board.clone();
        second.apply("alice", &b);
        second.apply("alice", &a);
        assert_eq!(first.strokes[&id].points(), second.strokes[&id].points());
        // Snapshot carries the transform to a fresh member
        // and never rewinds a newer one.
        let mut bob = CanvasBoard::default();
        for op in first.snapshot_ops(Uuid::nil(), "alice") {
            bob.apply("alice", &op);
        }
        assert_eq!(bob.strokes[&id].points(), first.strokes[&id].points());
        for op in board.snapshot_ops(Uuid::nil(), "alice") {
            bob.apply("alice", &op);
        }
        assert_eq!(bob.strokes[&id].points(), first.strokes[&id].points());
        // Erased stroke: late transform is a duplicate and
        // the pending slot is gone; clear drops pending.
        let mut carol = CanvasBoard::default();
        carol.apply("alice", &mv);
        carol.apply(
            "alice",
            &CanvasOp::Erase {
                conversation_id: Uuid::nil(),
                stroke_id: id,
                author: "alice".to_string(),
            },
        );
        assert!(!carol.pending_stroke_transforms.contains_key(&id));
        assert_eq!(carol.apply("alice", &mv), CanvasOutcome::Duplicate);
        // Foreign pending transform never lands.
        let mut dave = CanvasBoard::default();
        let planted = stroke_transform_op(
            Uuid::nil(),
            id,
            "bob",
            0,
            [2000, 1000],
            [9000, 9000],
            1000,
            9000,
        );
        assert_eq!(
            dave.apply("bob", &planted),
            CanvasOutcome::StrokeTransformed
        );
        for op in &segments {
            dave.apply("alice", op);
        }
        assert_eq!(dave.strokes[&id].points(), vec![[1000, 1000], [3000, 1000]]);
        // Pre-transform saved stroke/board still load at
        // drawn size.
        let old_board: CanvasBoard = serde_json::from_str(
            "{\"epoch\":0,\"strokes\":{\"00000000-0000-0000-0000-000000000001\":{\"id\":\"00000000-0000-0000-0000-000000000001\",\"author\":\"alice\",\"epoch\":0,\"color\":1,\"width\":60,\"segments\":{\"0\":[[0,0],[100,100]]},\"started_millis\":5}},\"tombstones\":[]}",
        )
        .expect("old board");
        let only = old_board.strokes.values().next().expect("stroke");
        assert_eq!(only.effective_scale_permille(), 1000);
        assert_eq!(only.points(), vec![[0, 0], [100, 100]]);
    }

    #[test]
    fn z_key_between_properties_and_old_frames_parse() {
        let cases: Vec<(Option<Vec<i64>>, Option<Vec<i64>>)> = vec![
            (None, None),
            (Some(vec![2, 400]), None),
            (None, Some(vec![0, 100])),
            (Some(vec![1, 200]), Some(vec![1, 300])),
            (Some(vec![1, 200]), Some(vec![2, 400])),
            (Some(vec![1, 200, 0]), Some(vec![1, 200, 0, 5])),
            (Some(vec![1, 200]), Some(vec![1, 201])),
        ];
        for (before, after) in cases {
            let key = canvas_z_key_between(before.as_deref(), after.as_deref());
            assert!(canvas_z_key_ok(&key), "{key:?}");
            if let Some(before) = &before {
                assert!(&key > before, "{key:?} > {before:?}");
            }
            if let Some(after) = &after {
                assert!(&key < after, "{key:?} < {after:?}");
            }
        }
        assert!(!canvas_z_key_ok(&[]));
        assert!(!canvas_z_key_ok(&vec![0; CANVAS_Z_KEY_MAX_LEN + 1]));
        // Pre-z-order saved board + snapshot chunk parse.
        let board: CanvasBoard =
            serde_json::from_str("{\"epoch\":1,\"strokes\":{},\"tombstones\":[]}")
                .expect("old board");
        assert!(board.z_orders.is_empty());
        let frame = CustomFrame {
            kind: CANVAS_FRAME_KIND.to_string(),
            payload_json: "{\"op\":\"snapshot_chunk\",\"conversation_id\":\"00000000-0000-0000-0000-000000000000\",\"author\":\"alice\",\"epoch\":0,\"snapshot_id\":\"00000000-0000-0000-0000-000000000000\",\"index\":0,\"total\":1,\"strokes\":[],\"tombstones\":[]}".to_string(),
        };
        assert!(matches!(
            CanvasOp::from_custom_frame(&frame).expect("parse"),
            Some(CanvasOp::SnapshotChunk { .. })
        ));
    }

    #[test]
    fn rotation_register_pending_lww_and_snapshot() {
        let (mut board, image, stroke, shape, text) = z_board();
        // Rotate every kind; step helper normalises and
        // forces the stamp past the current version.
        for (index, item) in [image, stroke, shape, text].into_iter().enumerate() {
            let op = board
                .rotate_op_for(
                    Uuid::nil(),
                    item,
                    "alice",
                    15_000,
                    1000 + u64::try_from(index).unwrap_or(0),
                )
                .expect("rotate op");
            assert_eq!(board.apply("alice", &op), CanvasOutcome::Rotated);
            assert_eq!(
                board.item_rotation(item),
                Some((15_000, 1000 + u64::try_from(index).unwrap_or(0)))
            );
        }
        // A whole-turn step is a no-op; someone else's item
        // never rotates.
        assert!(
            board
                .rotate_op_for(Uuid::nil(), shape, "alice", 360_000, 2000)
                .is_none()
        );
        assert!(
            board
                .rotate_op_for(Uuid::nil(), shape, "bob", 15_000, 2000)
                .is_none()
        );
        let foreign = rotation_op(Uuid::nil(), shape, "bob", 0, 90_000, 2000);
        assert_eq!(board.apply("bob", &foreign), CanvasOutcome::NotAuthor);
        // Forged angle refused; negative angle normalises.
        let forged = rotation_op(Uuid::nil(), shape, "alice", 0, 360_001, 2000);
        assert_eq!(board.apply("alice", &forged), CanvasOutcome::Invalid);
        let negative = rotation_op(Uuid::nil(), shape, "alice", 0, -90_000, 2000);
        assert_eq!(board.apply("alice", &negative), CanvasOutcome::Rotated);
        assert_eq!(board.item_rotation(shape), Some((270_000, 2000)));
        // Concurrent same-millis rotations converge either
        // order (angle tie-break).
        let a = rotation_op(Uuid::nil(), text, "alice", 0, 45_000, 3000);
        let b = rotation_op(Uuid::nil(), text, "alice", 0, 90_000, 3000);
        let mut one = board.clone();
        let mut two = board.clone();
        one.apply("alice", &a);
        one.apply("alice", &b);
        two.apply("alice", &b);
        two.apply("alice", &a);
        assert_eq!(one.item_rotation(text), two.item_rotation(text));
        assert_eq!(one.item_rotation(text), Some((90_000, 3000)));
        // Snapshot carries rotations and never rewinds a
        // newer one.
        let mut fresh = CanvasBoard::default();
        for op in one.snapshot_ops(Uuid::nil(), "alice") {
            fresh.apply("alice", &op);
        }
        assert_eq!(fresh.item_rotation(shape), Some((270_000, 2000)));
        assert_eq!(fresh.item_rotation(text), Some((90_000, 3000)));
        for op in board.snapshot_ops(Uuid::nil(), "alice") {
            one.apply("alice", &op);
        }
        assert_eq!(one.item_rotation(text), Some((90_000, 3000)));
        // Wire round-trip.
        let frame = a.to_custom_frame().expect("serialise");
        assert_eq!(CanvasOp::from_custom_frame(&frame).expect("parse"), Some(a));
    }

    #[test]
    fn rotation_before_item_held_foreign_inert_and_erase_drops() {
        let id = Uuid::new_v4();
        let place = shape_op(
            Uuid::nil(),
            id,
            "alice",
            0,
            CanvasShapeKind::Rectangle,
            2,
            60,
            true,
            [1000, 1000],
            [5000, 3000],
            100,
        );
        // Rotate before the shape: held, then applied.
        let mut board = CanvasBoard::default();
        let rotate = rotation_op(Uuid::nil(), id, "alice", 0, 90_000, 5000);
        assert_eq!(board.apply("alice", &rotate), CanvasOutcome::Rotated);
        assert_eq!(board.apply("alice", &rotate), CanvasOutcome::Duplicate);
        assert_eq!(board.apply("alice", &place), CanvasOutcome::ShapeApplied);
        assert_eq!(board.item_rotation(id), Some((90_000, 5000)));
        assert!(board.pending_rotations.is_empty());
        // Foreign held rotation never lands.
        let mut board = CanvasBoard::default();
        let planted = rotation_op(Uuid::nil(), id, "bob", 0, 90_000, 5000);
        board.apply("bob", &planted);
        board.apply("alice", &place);
        assert_eq!(board.item_rotation(id), Some((0, 0)));
        assert!(board.pending_rotations.is_empty());
        // Held rotation travels in a snapshot to a member
        // who has neither item nor rotation yet.
        let mut holder = CanvasBoard::default();
        holder.apply("alice", &rotate);
        let mut fresh = CanvasBoard::default();
        for op in holder.snapshot_ops(Uuid::nil(), "alice") {
            fresh.apply("alice", &op);
        }
        fresh.apply("alice", &place);
        assert_eq!(fresh.item_rotation(id), Some((90_000, 5000)));
        // Erase drops the held rotation; a late rotate is
        // a duplicate, never a resurrection.
        let mut board = CanvasBoard::default();
        board.apply("alice", &rotate);
        board.apply(
            "alice",
            &CanvasOp::Erase {
                conversation_id: Uuid::nil(),
                stroke_id: id,
                author: "alice".to_string(),
            },
        );
        assert!(board.pending_rotations.is_empty());
        assert_eq!(board.apply("alice", &rotate), CanvasOutcome::Duplicate);
        // Pre-rotation saved board loads unrotated.
        let board: CanvasBoard =
            serde_json::from_str("{\"epoch\":0,\"strokes\":{},\"tombstones\":[]}")
                .expect("old board");
        assert!(board.pending_rotations.is_empty());
    }

    #[test]
    fn rotation_geometry_stroke_shape_image_hit() {
        // Normalise + forged bounds.
        assert_eq!(normalize_rotation_millidegrees(-90_000), 270_000);
        assert_eq!(normalize_rotation_millidegrees(360_000), 0);
        assert!(canvas_rotation_ok(-360_000));
        assert!(!canvas_rotation_ok(360_001));
        // A horizontal stroke rotated 90 degrees about its
        // centre renders vertical.
        let mut stroke = CanvasStroke {
            author: "alice".to_string(),
            width: 100,
            rotation_millidegrees: 90_000,
            rotation_millis: 10,
            ..CanvasStroke::default()
        };
        stroke.segments.insert(0, vec![[1000, 5000], [9000, 5000]]);
        assert_eq!(stroke.points(), vec![[5000, 1000], [5000, 9000]]);
        assert_eq!(stroke.bounds(), Some(([5000, 1000], [5000, 9000])));
        assert_eq!(stroke_hit_distance_sq(&stroke, [5000, 5000]), 0);
        assert!(stroke_hit_distance_sq(&stroke, [1000, 5000]) > 0);
        // Wide filled rectangle rotated 90 degrees: the
        // interior follows the rotation.
        let rect = (CanvasShapeKind::Rectangle, [1000, 4000], [9000, 6000]);
        assert_eq!(
            shape_hit_distance_sq(rect.0, true, rect.1, rect.2, 90_000, [5000, 1000]),
            0
        );
        assert!(shape_hit_distance_sq(rect.0, true, rect.1, rect.2, 90_000, [1000, 5000]) > 0);
        let outline = shape_outline_polylines_rotated(rect.0, rect.1, rect.2, 90_000);
        assert!(outline[0].contains(&[6000, 1000]));
        // Image box hit follows rotation the same way.
        assert_eq!(
            image_hit_distance_sq([1000, 4000], [9000, 6000], 90_000, [5000, 1000]),
            0
        );
        assert!(image_hit_distance_sq([1000, 4000], [9000, 6000], 90_000, [1000, 5000]) > 0);
    }

    #[test]
    fn freeform_crop_handles_move_only_owned_edges() {
        let crop = CanvasImageCrop {
            left: 100,
            top: 200,
            right: 900,
            bottom: 800,
        };
        // SE corner: right+bottom only.
        assert_eq!(
            dragged_image_crop(crop, 4, 50, -100),
            Some(CanvasImageCrop {
                left: 100,
                top: 200,
                right: 950,
                bottom: 700
            })
        );
        // W edge: left only, dy ignored.
        assert_eq!(
            dragged_image_crop(crop, 7, 300, 999),
            Some(CanvasImageCrop {
                left: 400,
                top: 200,
                right: 900,
                bottom: 800
            })
        );
        // Dragging past the opposite edge clamps at the
        // minimum window instead of inverting.
        let clamped = dragged_image_crop(crop, 7, 5000, 0).expect("clamped");
        assert_eq!(clamped.width_permille(), CANVAS_IMAGE_CROP_MIN_PERMILLE);
        assert_eq!(clamped.right, 900);
        // Outward drag clamps at the source edge; a full
        // window dragged outward changes nothing.
        assert_eq!(
            dragged_image_crop(crop, 0, -500, -500),
            Some(CanvasImageCrop {
                left: 0,
                top: 0,
                right: 900,
                bottom: 800
            })
        );
        assert_eq!(dragged_image_crop(CanvasImageCrop::FULL, 0, -10, -10), None);
        // Unknown handle / invalid window refuse.
        assert_eq!(dragged_image_crop(crop, 8, 10, 10), None);
        assert_eq!(
            dragged_image_crop(
                CanvasImageCrop {
                    left: 900,
                    top: 0,
                    right: 100,
                    bottom: 1000
                },
                3,
                10,
                0
            ),
            None
        );
        // Zero movement is a no-op.
        assert_eq!(dragged_image_crop(crop, 4, 0, 0), None);
    }
    #[test]
    fn aspect_crop_presets_shrink_centred_inside_window() {
        // 4000x3000 source, full window: 1:1 keeps the
        // full height, width permille = 3000/4000 = 750.
        assert_eq!(
            aspect_image_crop(CanvasImageCrop::FULL, 4000, 3000, 1, 1),
            Some(CanvasImageCrop {
                left: 125,
                top: 0,
                right: 875,
                bottom: 1000
            })
        );
        // Already 4:3 on a 4:3 source: no-op.
        assert_eq!(
            aspect_image_crop(CanvasImageCrop::FULL, 4000, 3000, 4, 3),
            None
        );
        // 16:9 on the same source shrinks height:
        // h = 1000*4000*9/(3000*16) = 750, centred.
        assert_eq!(
            aspect_image_crop(CanvasImageCrop::FULL, 4000, 3000, 16, 9),
            Some(CanvasImageCrop {
                left: 0,
                top: 125,
                right: 1000,
                bottom: 875
            })
        );
        // Inside an existing tight window, never expands
        // past it and stays centred on its centre.
        let tight = CanvasImageCrop {
            left: 400,
            top: 400,
            right: 600,
            bottom: 600,
        };
        let square = aspect_image_crop(tight, 4000, 3000, 1, 1).expect("square");
        assert!(square.left >= tight.left && square.right <= tight.right);
        assert!(square.top >= tight.top && square.bottom <= tight.bottom);
        assert_eq!((square.left + square.right) / 2, 500);
        // Every preset yields a valid window on a
        // portrait source; zero inputs refuse.
        for (rw, rh) in CANVAS_IMAGE_CROP_ASPECT_PRESETS {
            let next =
                aspect_image_crop(CanvasImageCrop::FULL, 1080, 2400, rw, rh).expect("preset fits");
            assert!(canvas_image_crop_ok(next));
        }
        assert_eq!(
            aspect_image_crop(CanvasImageCrop::FULL, 0, 3000, 1, 1),
            None
        );
        assert_eq!(
            aspect_image_crop(CanvasImageCrop::FULL, 4000, 3000, 0, 1),
            None
        );
    }
}
