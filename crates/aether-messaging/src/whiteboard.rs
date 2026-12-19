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
/// Points carried by one snapshot chunk frame. A transport
/// chunk size, not a feature limit: a board of any size is
/// more chunks. At ~14 JSON bytes per point plus stroke
/// metadata this keeps every snapshot frame well under
/// 64 KiB, far inside the ratchet frame bound.
pub const SNAPSHOT_POINTS_PER_CHUNK: usize = 2048;
/// Tombstone ids carried by one snapshot chunk frame.
pub const SNAPSHOT_TOMBSTONES_PER_CHUNK: usize = 512;

/// One normalised point, `0..=CANVAS_COORD_MAX` per axis.
pub type CanvasPoint = [i32; 2];

/// One stroke on a board. Segments keyed by segment index
/// so out-of-order delivery still renders in draw order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Point segments by segment index.
    pub segments: BTreeMap<u32, Vec<CanvasPoint>>,
    /// Unix millis the stroke started (render order).
    pub started_millis: u64,
}

impl CanvasStroke {
    /// All points in draw order.
    #[must_use]
    pub fn points(&self) -> Vec<CanvasPoint> {
        self.segments
            .values()
            .flat_map(|s| s.iter().copied())
            .collect()
    }

    /// SVG-style path commands in normalised coordinates,
    /// for the UI `Path` element (viewbox 0 0 10000 10000).
    /// A single point renders as a dot (zero-length line
    /// with round caps in the UI).
    #[must_use]
    pub fn path_commands(&self) -> String {
        let points = self.points();
        let mut out = String::new();
        for (index, [x, y]) in points.iter().enumerate() {
            if index == 0 {
                out.push_str(&format!("M {x} {y}"));
            } else {
                out.push_str(&format!(" L {x} {y}"));
            }
        }
        if points.len() == 1 {
            let [x, y] = points[0];
            out.push_str(&format!(" L {x} {y}"));
        }
        out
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
    /// Erase one stroke (author only).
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
        /// Erased stroke ids in this chunk (tombstones).
        tombstones: Vec<Uuid>,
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
        /// Erased stroke ids (tombstones).
        tombstones: Vec<Uuid>,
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
    /// Erased stroke ids. Kept so late segments of an
    /// erased stroke cannot resurrect it. Cleared with
    /// the epoch (old-epoch strokes drop by epoch anyway).
    pub tombstones: BTreeSet<Uuid>,
}

impl CanvasBoard {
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

    /// The author's most recent live stroke, for undo.
    #[must_use]
    pub fn last_stroke_by(&self, author: &str) -> Option<Uuid> {
        self.ordered_strokes()
            .into_iter()
            .rev()
            .find(|stroke| stroke.author == author)
            .map(|stroke| stroke.id)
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
        let mut chunks: Vec<(Vec<CanvasStroke>, Vec<Uuid>)> = Vec::new();
        let tombstones: Vec<Uuid> = self.tombstones.iter().copied().collect();
        for group in tombstones.chunks(SNAPSHOT_TOMBSTONES_PER_CHUNK) {
            chunks.push((Vec::new(), group.to_vec()));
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
                    chunks.push((std::mem::take(&mut current), Vec::new()));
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
        if !current.is_empty() || chunks.is_empty() {
            chunks.push((current, Vec::new()));
        }
        let snapshot_id = Uuid::new_v4();
        let total = u32::try_from(chunks.len()).unwrap_or(u32::MAX);
        chunks
            .into_iter()
            .enumerate()
            .map(|(index, (strokes, tombstones))| CanvasOp::SnapshotChunk {
                conversation_id,
                author: author.to_string(),
                epoch: self.epoch,
                snapshot_id,
                index: u32::try_from(index).unwrap_or(u32::MAX),
                total,
                strokes,
                tombstones,
            })
            .collect()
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
            tombstones: self.tombstones.iter().copied().collect(),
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
            CanvasOp::Erase {
                stroke_id, author, ..
            } => {
                // Only the stroke's author erases it. An
                // erase for an unknown stroke still records
                // the tombstone (segments may be in flight),
                // but a known stroke by someone else is
                // refused.
                if let Some(stroke) = self.strokes.get(stroke_id) {
                    if stroke.author != *author {
                        return CanvasOutcome::NotAuthor;
                    }
                }
                self.strokes.remove(stroke_id);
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
                self.epoch = *epoch;
                self.strokes.clear();
                self.tombstones.clear();
                CanvasOutcome::Cleared
            }
            CanvasOp::SyncRequest { .. } => CanvasOutcome::SyncRequested,
            CanvasOp::SnapshotChunk {
                epoch,
                index,
                total,
                strokes,
                tombstones,
                ..
            } => {
                if *total == 0 || index >= total {
                    return CanvasOutcome::Invalid;
                }
                self.merge_snapshot(*epoch, strokes, tombstones)
            }
            CanvasOp::Snapshot {
                epoch,
                strokes,
                tombstones,
                ..
            } => self.merge_snapshot(*epoch, strokes, tombstones),
        }
    }

    #[allow(clippy::too_many_arguments)]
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
            self.epoch = epoch;
            self.strokes.clear();
            self.tombstones.clear();
        }
        if self.tombstones.contains(&stroke_id) {
            return CanvasOutcome::Duplicate;
        }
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
            });
        if stroke.author != author {
            return CanvasOutcome::NotAuthor;
        }
        if stroke.segments.contains_key(&segment) {
            return CanvasOutcome::Duplicate;
        }
        stroke.segments.insert(segment, points.to_vec());
        CanvasOutcome::SegmentApplied
    }

    fn merge_snapshot(
        &mut self,
        epoch: u64,
        strokes: &[CanvasStroke],
        tombstones: &[Uuid],
    ) -> CanvasOutcome {
        if epoch < self.epoch {
            return CanvasOutcome::StaleEpoch;
        }
        if epoch > self.epoch {
            self.epoch = epoch;
            self.strokes.clear();
            self.tombstones.clear();
        }
        for id in tombstones {
            self.tombstones.insert(*id);
            self.strokes.remove(id);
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
                    }
                }
                None => {
                    self.strokes.insert(incoming.id, incoming.clone());
                }
            }
        }
        CanvasOutcome::SnapshotMerged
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
#[allow(clippy::too_many_arguments)]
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
    if let Some(last) = points.last() {
        if kept.last() != Some(last) {
            kept.push(*last);
        }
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
            tombstones: Vec::new(),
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
}
