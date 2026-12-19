//! Collaborative canvas / shared whiteboard wiring.
//!
//! Innovation (core + UI): a per-conversation drawing board
//! every member draws on together — Signal has no shared
//! canvas, Jami has no group whiteboard. Strokes, erases and
//! clears are CRDT ops (`aether_messaging::whiteboard`)
//! fanned out over each member's 1:1 ratchet, exactly like
//! a poll vote; the board persists in the encrypted store
//! (`app_state` key `whiteboard_book`), never a plaintext
//! side file. Opening the board asks members for a snapshot
//! so a member who was offline converges; answers go to the
//! requester only, as bounded snapshot chunks, so a board
//! of any size syncs without one oversized frame.
//!
//! Honesty: a stroke drawn while a member is offline reaches
//! them through the snapshot merge when either side next
//! opens the board — there is no server queue for canvas
//! ops, and the UI note says so. Nothing is count-capped:
//! strokes and points are unlimited, long strokes are simply
//! more segment frames.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use slint::{
    ComponentHandle, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel, Weak,
};
use tracing::warn;
use uuid::Uuid;

use aether_messaging::envelope::{CustomFrame, Envelope};
use aether_messaging::whiteboard::{
    CANVAS_IMAGE_CROP_ASPECT_PRESETS, CANVAS_TEXT_SIZE_MAX, CANVAS_TEXT_SIZE_MIN, CanvasBook,
    CanvasImageCrop, CanvasImageFormat, CanvasItemKind, CanvasOp, CanvasOutcome, CanvasPoint,
    CanvasShapeKind, CanvasStrokeTransform, CanvasZDirection, box_centre, canvas_shape_geometry_ok,
    canvas_text_box_size, canvas_text_centre, canvas_text_char_ok, clamp_point, dragged_image_crop,
    image_hit_distance_sq, image_ops, image_transform_op, moved_shape_geometry,
    moved_stroke_transform, resized_shape_geometry, resized_stroke_transform, segment_ops,
    shape_hit_distance_sq, shape_op, shape_path_commands, shape_path_commands_rotated,
    shape_transform_op, simplify_points, stroke_hit_distance_sq, stroke_transform_op, text_ops,
    text_transform_op, unrotated_point,
};

use crate::{
    AppState, AppWindow, CanvasItem, conversation_members, fan_out_envelope_with_own_devices,
    is_bn, load_image_bytes, local_file_from_picked, now_millis, open_conversation_id,
    run_picker_blocking, send_envelope_to_peer,
};

/// Encrypted-store key for the canvas book.
const BOOK_KEY: &str = "whiteboard_book";
/// Serialises load-modify-save of the book across the UI
/// thread and the node receive thread.
static BOOK_LOCK: Mutex<()> = Mutex::new(());
/// Conversation whose board is on screen, if any.
static OPEN_BOARD: Mutex<Option<Uuid>> = Mutex::new(None);
/// Stroke currently being drawn locally (raw points).
static CURRENT_STROKE: Mutex<Vec<CanvasPoint>> = Mutex::new(Vec::new());
/// Label selected with the move tool, if any. Selecting
/// a label clears the shape selection and vice versa:
/// the resize buttons act on whichever is selected.
static SELECTED_LABEL: Mutex<Option<Uuid>> = Mutex::new(None);
/// Shape selected with the move tool, if any.
static SELECTED_SHAPE: Mutex<Option<Uuid>> = Mutex::new(None);
/// Image selected with the move tool, if any.
static SELECTED_IMAGE: Mutex<Option<Uuid>> = Mutex::new(None);
/// Stroke selected with the move tool, if any: drag it
/// to move, Smaller/Bigger resize it, and the layer
/// buttons bring it to front / send it to back over
/// shapes, labels and images. Mutually exclusive with
/// the label/shape/image selections.
static SELECTED_STROKE: Mutex<Option<Uuid>> = Mutex::new(None);

/// Select exactly one item kind (or none), clearing the
/// other three selections so the layer/resize buttons can
/// never act on a stale pick.
fn select_only(
    label: Option<Uuid>,
    shape: Option<Uuid>,
    image: Option<Uuid>,
    stroke: Option<Uuid>,
) {
    if let Ok(mut selected) = SELECTED_LABEL.lock() {
        *selected = label;
    }
    if let Ok(mut selected) = SELECTED_SHAPE.lock() {
        *selected = shape;
    }
    if let Ok(mut selected) = SELECTED_IMAGE.lock() {
        *selected = image;
    }
    if let Ok(mut selected) = SELECTED_STROKE.lock() {
        *selected = stroke;
    }
}
/// In-progress image move: preview geometry only until
/// pointer-up fans one transform op out (same rule as a
/// shape drag).
static IMAGE_MOVE_DRAG: Mutex<Option<ShapeMoveDrag>> = Mutex::new(None);
/// In-progress freeform crop-handle drag: preview window
/// only until pointer-up fans one crop op out (same rule
/// as every other drag — no frame spam, a killed app
/// mid-drag changes nothing anywhere).
static CROP_DRAG: Mutex<Option<CropDrag>> = Mutex::new(None);

#[derive(Clone, Copy)]
struct CropDrag {
    id: Uuid,
    /// Handle 0..=7 clockwise from top-left (core order).
    handle: u8,
    /// Tap point at pointer-down, normalised.
    grab: CanvasPoint,
    /// Crop window at pointer-down.
    orig_crop: CanvasImageCrop,
    /// Placement box at pointer-down (movement scale).
    start: CanvasPoint,
    end: CanvasPoint,
    /// Image rotation at pointer-down (drag un-rotates).
    rotation_millidegrees: i32,
    /// Current preview window.
    current: CanvasImageCrop,
    moved: bool,
}
/// Decoded board images by id, so repainting (every
/// incoming stroke) never re-decodes a photo. Entries
/// are pruned to the open board's complete images on
/// every paint; the digest is part of the key check so
/// a replaced image can never show stale pixels.
// `slint::Image` is not `Send`; the pixel buffer is, and the
// image is rebuilt from it on every paint.
static IMAGE_CACHE: Mutex<Vec<(Uuid, String, SharedPixelBuffer<Rgba8Pixel>)>> =
    Mutex::new(Vec::new());
/// In-progress shape move: preview geometry only until
/// pointer-up fans one transform op out (same rule as a
/// label drag — no frame spam, killed app changes
/// nothing anywhere).
static SHAPE_MOVE_DRAG: Mutex<Option<ShapeMoveDrag>> = Mutex::new(None);
/// In-progress stroke move: preview transform only until
/// pointer-up fans one transform op out (same rule as a
/// shape drag).
static STROKE_MOVE_DRAG: Mutex<Option<StrokeMoveDrag>> = Mutex::new(None);

#[derive(Clone)]
struct StrokeMoveDrag {
    id: Uuid,
    /// Tap point at pointer-down, normalised.
    grab: CanvasPoint,
    /// Current preview transform.
    current: CanvasStrokeTransform,
    moved: bool,
}

#[derive(Clone, Copy)]
struct ShapeMoveDrag {
    id: Uuid,
    /// Tap point at pointer-down, normalised.
    grab: CanvasPoint,
    /// Geometry at pointer-down.
    orig_start: CanvasPoint,
    orig_end: CanvasPoint,
    /// Current preview geometry.
    start: CanvasPoint,
    end: CanvasPoint,
    moved: bool,
}
/// In-progress shape drag: start corner only until
/// pointer-up places the shape (preview is local; a killed
/// app mid-drag places nothing anywhere).
static SHAPE_DRAG: Mutex<Option<CanvasPoint>> = Mutex::new(None);
/// In-progress label drag: preview geometry only until
/// pointer-up fans one transform op out (no frame spam,
/// and a killed app mid-drag changes nothing anywhere).
static LABEL_DRAG: Mutex<Option<LabelDrag>> = Mutex::new(None);

#[derive(Clone, Copy)]
struct LabelDrag {
    id: Uuid,
    /// Tap offset from the label origin, normalised.
    grab: CanvasPoint,
    /// Current preview origin, normalised.
    position: CanvasPoint,
    moved: bool,
}
/// Palette shared with the Slint colour chips, by index.
const PALETTE: [u32; 6] = [
    0x11_1822, 0x2C_6BED, 0x00_D0_9C, 0xE5_39_35, 0xFB_8C_00, 0x8E_24_AA,
];
/// Width choices shared with the Slint width chips, by
/// index, in normalised units.
const WIDTHS: [u32; 3] = [30, 60, 130];
/// Text sizes shared with the Slint size chips, by index,
/// in normalised units (420 = 4.2% of board width).
const TEXT_SIZES: [u32; 3] = [260, 420, 700];
/// Minimum distance between kept pointer points.
const MIN_POINT_DISTANCE: i32 = 35;

fn load_book(state: &AppState) -> CanvasBook {
    match state.store.get_app_state::<CanvasBook>(BOOK_KEY) {
        Ok(Some(book)) => book,
        Ok(None) => CanvasBook::default(),
        Err(e) => {
            warn!("could not load whiteboard book: {e}");
            CanvasBook::default()
        }
    }
}

fn save_book(state: &AppState, book: &CanvasBook) {
    if let Err(e) = state.store.put_app_state(BOOK_KEY, book) {
        warn!("could not persist whiteboard book: {e}");
    }
}

/// Fan one canvas op out to the peer / every group member
/// over their 1:1 ratchets. Best-effort like a reaction:
/// the local board stands, and a member who missed the op
/// converges through the snapshot merge on next open.
fn fan_out_op(state: &AppState, op: &CanvasOp) {
    let Ok(custom) = op.to_custom_frame() else {
        return;
    };
    let envelope = Envelope::for_custom(state.local_peer_id.clone(), op.conversation_id(), custom);
    fan_out_envelope_with_own_devices(state, op.conversation_id(), &envelope);
}

/// Millidegrees as Slint degrees for `transform-rotation`.
#[expect(clippy::cast_precision_loss)]
fn rotation_degrees(millidegrees: i32) -> f32 {
    millidegrees as f32 / 1000.0
}

/// Paint the board for `conversation_id` into the overlay.
/// One unified model in CRDT z-order (back to front):
/// Slint has no z-index, so declaration order is paint
/// order and layers need a single list.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn paint(app: &AppWindow, state: &AppState, conversation_id: Uuid) {
    let book = load_book(state);
    let bn = is_bn(state);
    let (items, status) = match book.board(conversation_id) {
        Some(board) => {
            let ordered = board.ordered_items();
            let authors: std::collections::BTreeSet<&str> =
                ordered.iter().map(|item| item.author.as_str()).collect();
            let counts = (
                board.strokes.len(),
                board.texts.len(),
                board.shapes.len(),
                board.images.len(),
            );
            let selected_label = SELECTED_LABEL.lock().ok().and_then(|guard| *guard);
            let selected_shape = SELECTED_SHAPE.lock().ok().and_then(|guard| *guard);
            let selected_image = SELECTED_IMAGE.lock().ok().and_then(|guard| *guard);
            let selected_stroke = SELECTED_STROKE.lock().ok().and_then(|guard| *guard);
            let label_drag = LABEL_DRAG.lock().ok().and_then(|guard| *guard);
            let shape_drag = SHAPE_MOVE_DRAG.lock().ok().and_then(|guard| *guard);
            let image_drag = IMAGE_MOVE_DRAG.lock().ok().and_then(|guard| *guard);
            let crop_drag = CROP_DRAG.lock().ok().and_then(|guard| *guard);
            let stroke_drag = STROKE_MOVE_DRAG.lock().ok().and_then(|guard| guard.clone());
            let colour = |rgb: u32| {
                slint::Color::from_rgb_u8(
                    u8::try_from((rgb >> 16) & 0xFF).unwrap_or(0),
                    u8::try_from((rgb >> 8) & 0xFF).unwrap_or(0),
                    u8::try_from(rgb & 0xFF).unwrap_or(0),
                )
            };
            let blank = || CanvasItem {
                kind: 0,
                commands: SharedString::default(),
                color: colour(0),
                width: 0.0,
                filled: false,
                selected: false,
                text: SharedString::default(),
                x: 0.0,
                y: 0.0,
                size: 0.0,
                image: slint::Image::default(),
                has_image: false,
                img_width: 0.0,
                img_height: 0.0,
                label: SharedString::default(),
                rotation: 0.0,
                clip_x: 0,
                clip_y: 0,
                clip_width: 0,
                clip_height: 0,
            };
            let mut cache = IMAGE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            cache.retain(|(id, _, _)| {
                board
                    .images
                    .get(id)
                    .is_some_and(|image| image.is_complete())
            });
            let mut items: Vec<CanvasItem> = Vec::with_capacity(ordered.len());
            for item in &ordered {
                match item.kind {
                    CanvasItemKind::Stroke => {
                        let Some(stroke) = board.strokes.get(&item.id) else {
                            continue;
                        };
                        // Drag preview: paint the stroke
                        // under the in-flight transform; the
                        // stored stroke changes only on
                        // pointer-up's single op.
                        let preview;
                        let shown = match &stroke_drag {
                            Some(drag) if drag.id == stroke.id => {
                                preview = {
                                    let mut clone = stroke.clone();
                                    clone.transform_anchor = drag.current.anchor;
                                    clone.transform_offset = drag.current.offset;
                                    clone.transform_scale_permille = drag.current.scale_permille;
                                    clone
                                };
                                &preview
                            }
                            _ => stroke,
                        };
                        items.push(CanvasItem {
                            commands: SharedString::from(shown.path_commands()),
                            color: colour(stroke.color),
                            width: f32::from(
                                u16::try_from(shown.effective_width()).unwrap_or(u16::MAX),
                            ),
                            selected: selected_stroke == Some(stroke.id),
                            ..blank()
                        });
                    }
                    CanvasItemKind::Shape => {
                        let Some(shape) = board.shapes.get(&item.id) else {
                            continue;
                        };
                        let (start, end) = match shape_drag {
                            Some(drag) if drag.id == shape.id => (drag.start, drag.end),
                            _ => (shape.start, shape.end),
                        };
                        items.push(CanvasItem {
                            commands: SharedString::from(shape_path_commands_rotated(
                                shape.kind,
                                start,
                                end,
                                shape.rotation_millidegrees,
                            )),
                            color: colour(shape.color),
                            width: f32::from(u16::try_from(shape.width).unwrap_or(u16::MAX)),
                            filled: shape.filled && shape.kind.is_closed(),
                            selected: selected_shape == Some(shape.id),
                            ..blank()
                        });
                    }
                    CanvasItemKind::Text => {
                        let Some(text) = board.texts.get(&item.id) else {
                            continue;
                        };
                        let position = match label_drag {
                            Some(drag) if drag.id == text.id => drag.position,
                            _ => text.position,
                        };
                        // The approximate box the core hit-test
                        // and rotation pivot use, so the
                        // on-screen element rotates about the
                        // same centre every member computes.
                        let (box_width, box_height) = canvas_text_box_size(text);
                        items.push(CanvasItem {
                            kind: 1,
                            color: colour(text.color),
                            text: SharedString::from(text.text()),
                            x: f32::from(u16::try_from(position[0]).unwrap_or(0)),
                            y: f32::from(u16::try_from(position[1]).unwrap_or(0)),
                            size: f32::from(u16::try_from(text.size).unwrap_or(u16::MAX)),
                            img_width: f32::from(
                                u16::try_from(box_width.clamp(0, 10_000)).unwrap_or(0),
                            ),
                            img_height: f32::from(
                                u16::try_from(box_height.clamp(0, 10_000)).unwrap_or(0),
                            ),
                            rotation: rotation_degrees(text.rotation_millidegrees),
                            selected: selected_label == Some(text.id),
                            ..blank()
                        });
                    }
                    CanvasItemKind::Image => {
                        let Some(image) = board.images.get(&item.id) else {
                            continue;
                        };
                        let (start, end) = match image_drag {
                            Some(drag) if drag.id == image.id => (drag.start, drag.end),
                            _ => (image.start, image.end),
                        };
                        // A partial image is a labelled
                        // placeholder with received progress,
                        // never a broken picture.
                        let decoded = if image.is_complete() {
                            match cache
                                .iter()
                                .find(|(id, digest, _)| *id == image.id && *digest == image.blake3)
                            {
                                Some((_, _, decoded)) => {
                                    Some(slint::Image::from_rgba8(decoded.clone()))
                                }
                                None => {
                                    let decoded = image.bytes().and_then(|bytes| {
                                        load_image_bytes(
                                            &bytes,
                                            Some(match image.format {
                                                CanvasImageFormat::Png => "png",
                                                CanvasImageFormat::Jpeg => "jpg",
                                                CanvasImageFormat::Gif => "gif",
                                                CanvasImageFormat::WebP => "webp",
                                            }),
                                        )
                                    });
                                    if let Some(buffer) =
                                        decoded.as_ref().and_then(|d| d.to_rgba8())
                                    {
                                        cache.push((image.id, image.blake3.clone(), buffer));
                                    }
                                    decoded
                                }
                            }
                        } else {
                            None
                        };
                        let percent = if image.total_len > 0 {
                            image.received_len() * 100 / image.total_len
                        } else {
                            0
                        };
                        // Crop window in source pixels for
                        // Slint's source-clip: the full
                        // verified bytes stay cached, only
                        // the visible window is stretched
                        // over the placement box.
                        let (clip_x, clip_y, clip_width, clip_height) = match &decoded {
                            Some(decoded) => {
                                let size = decoded.size();
                                let px = |permille: u32, dim: u32| {
                                    i32::try_from(
                                        (u64::from(permille) * u64::from(dim) / 1000)
                                            .min(u64::from(dim)),
                                    )
                                    .unwrap_or(0)
                                };
                                // A live handle drag previews
                                // its window; the stored crop
                                // changes only on pointer-up.
                                let crop = match crop_drag {
                                    Some(drag) if drag.id == image.id => drag.current,
                                    _ => image.crop,
                                };
                                let x = px(crop.left, size.width);
                                let y = px(crop.top, size.height);
                                (
                                    x,
                                    y,
                                    (px(crop.right, size.width) - x).max(1),
                                    (px(crop.bottom, size.height) - y).max(1),
                                )
                            }
                            None => (0, 0, 0, 0),
                        };
                        items.push(CanvasItem {
                            kind: 2,
                            image: decoded.clone().unwrap_or_default(),
                            has_image: decoded.is_some(),
                            clip_x,
                            clip_y,
                            clip_width,
                            clip_height,
                            x: f32::from(u16::try_from(start[0].min(end[0])).unwrap_or(0)),
                            y: f32::from(u16::try_from(start[1].min(end[1])).unwrap_or(0)),
                            img_width: f32::from(
                                u16::try_from((start[0] - end[0]).abs()).unwrap_or(0),
                            ),
                            img_height: f32::from(
                                u16::try_from((start[1] - end[1]).abs()).unwrap_or(0),
                            ),
                            selected: selected_image == Some(image.id),
                            rotation: rotation_degrees(image.rotation_millidegrees),
                            label: SharedString::from(if decoded.is_some() {
                                String::new()
                            } else if image.is_complete() {
                                if bn {
                                    "ছবি পড়া যায়নি".to_string()
                                } else {
                                    "Image could not be read".to_string()
                                }
                            } else if bn {
                                format!("ছবি আসছে… {percent}%")
                            } else {
                                format!("Receiving image… {percent}%")
                            }),
                            ..blank()
                        });
                    }
                }
            }
            drop(cache);
            let status = if bn {
                format!(
                    "{}টি স্ট্রোক · {}টি লেখা · {}টি আকৃতি · {}টি ছবি · {} জন এঁকেছেন",
                    counts.0,
                    counts.1,
                    counts.2,
                    counts.3,
                    authors.len()
                )
            } else {
                format!(
                    "{} strokes · {} texts · {} shapes · {} images · {} people drew",
                    counts.0,
                    counts.1,
                    counts.2,
                    counts.3,
                    authors.len()
                )
            };
            (items, status)
        }
        None => (
            Vec::new(),
            if bn {
                "এখনো কিছু আঁকা হয়নি — আঁকা শুরু করুন".to_string()
            } else {
                "Nothing drawn yet — start drawing".to_string()
            },
        ),
    };
    app.set_canvas_items(ModelRc::new(VecModel::from(items)));
    app.set_canvas_status(SharedString::from(status));
    app.set_canvas_preview(SharedString::default());
}

/// Repaint from the receive thread when the open board
/// changed under us.
fn repaint_open_board(state: &Arc<AppState>, weak: &Weak<AppWindow>, conversation_id: Uuid) {
    let open = OPEN_BOARD.lock().ok().and_then(|guard| *guard);
    if open != Some(conversation_id) {
        return;
    }
    let weak = weak.clone();
    let state = state.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            paint(&app, &state, conversation_id);
        }
    });
}

/// Handle an incoming custom frame; `true` when it was a
/// whiteboard op (valid or not — it must not fall through).
/// Only conversation members may draw: the claimed author
/// must be the authenticated sender (core check) and a
/// member of the conversation the op names.
pub(crate) fn handle_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &CustomFrame,
) -> bool {
    let op = match CanvasOp::from_custom_frame(custom) {
        Ok(Some(op)) => op,
        Ok(None) => return false,
        Err(e) => {
            warn!("bad whiteboard frame from {peer}: {e}");
            return true;
        }
    };
    let conversation_id = op.conversation_id();
    let members = conversation_members(state, conversation_id);
    if !members.iter().any(|member| member == peer) {
        warn!("whiteboard op from non-member {peer} dropped");
        return true;
    }
    let outcome = {
        let _guard = BOOK_LOCK.lock();
        let mut book = load_book(state);
        let outcome = book.apply(peer, &op);
        if matches!(
            outcome,
            CanvasOutcome::SegmentApplied
                | CanvasOutcome::TextApplied
                | CanvasOutcome::TextTransformed
                | CanvasOutcome::ShapeApplied
                | CanvasOutcome::ShapeTransformed
                | CanvasOutcome::ImageApplied
                | CanvasOutcome::ImageTransformed
                | CanvasOutcome::StrokeTransformed
                | CanvasOutcome::ZOrdered
                | CanvasOutcome::Rotated
                | CanvasOutcome::ImageCropped
                | CanvasOutcome::Erased
                | CanvasOutcome::Cleared
                | CanvasOutcome::SnapshotMerged
        ) {
            save_book(state, &book);
        }
        outcome
    };
    match outcome {
        CanvasOutcome::SyncRequested => {
            // Answer the requester only, with our full board
            // as bounded snapshot chunks: a board of any size
            // is more frames, never one oversized frame.
            // Each send blocks until the node confirms, so
            // the answer runs on its own thread — a huge
            // board must not stall the receive loop.
            let state = state.clone();
            let peer = peer.to_string();
            std::thread::spawn(move || {
                let book = load_book(&state);
                if let Some(board) = book.board(conversation_id) {
                    for chunk in board.snapshot_ops(conversation_id, &state.local_peer_id) {
                        if let Ok(custom) = chunk.to_custom_frame() {
                            let envelope = Envelope::for_custom(
                                state.local_peer_id.clone(),
                                conversation_id,
                                custom,
                            );
                            send_envelope_to_peer(&state, &peer, &envelope);
                        }
                    }
                }
            });
        }
        CanvasOutcome::SegmentApplied
        | CanvasOutcome::TextApplied
        | CanvasOutcome::TextTransformed
        | CanvasOutcome::ShapeApplied
        | CanvasOutcome::ShapeTransformed
        | CanvasOutcome::ImageApplied
        | CanvasOutcome::ImageTransformed
        | CanvasOutcome::StrokeTransformed
        | CanvasOutcome::Erased
        | CanvasOutcome::Cleared
        | CanvasOutcome::SnapshotMerged => {
            repaint_open_board(state, weak, conversation_id);
        }
        _ => {}
    }
    true
}

/// Open the board for the current conversation: paint what
/// we have and ask members for a snapshot to converge.
fn open_board(app: &AppWindow, state: &Arc<AppState>) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    if let Ok(mut open) = OPEN_BOARD.lock() {
        *open = Some(conversation_id);
    }
    if let Ok(mut current) = CURRENT_STROKE.lock() {
        current.clear();
    }
    select_only(None, None, None, None);
    if let Ok(mut drag) = SHAPE_MOVE_DRAG.lock() {
        *drag = None;
    }
    if let Ok(mut drag) = IMAGE_MOVE_DRAG.lock() {
        *drag = None;
    }
    if let Ok(mut drag) = STROKE_MOVE_DRAG.lock() {
        *drag = None;
    }
    if let Ok(mut drag) = LABEL_DRAG.lock() {
        *drag = None;
    }
    if let Ok(mut drag) = SHAPE_DRAG.lock() {
        *drag = None;
    }
    paint(app, state, conversation_id);
    app.set_canvas_visible(true);
    fan_out_op(
        state,
        &CanvasOp::SyncRequest {
            conversation_id,
            author: state.local_peer_id.clone(),
        },
    );
}

/// Finish the locally drawn stroke: simplify, apply
/// locally, fan the segments out.
fn finish_stroke(app: &AppWindow, state: &Arc<AppState>, color_index: i32, width_index: i32) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let raw = CURRENT_STROKE
        .lock()
        .map(|mut guard| std::mem::take(&mut *guard))
        .unwrap_or_default();
    let points = simplify_points(&raw, MIN_POINT_DISTANCE);
    if points.is_empty() {
        paint(app, state, conversation_id);
        return;
    }
    let color = PALETTE
        .get(usize::try_from(color_index).unwrap_or(usize::MAX))
        .copied()
        .unwrap_or(PALETTE[1]);
    let width = WIDTHS
        .get(usize::try_from(width_index).unwrap_or(usize::MAX))
        .copied()
        .unwrap_or(WIDTHS[1]);
    let epoch = load_book(state)
        .board(conversation_id)
        .map_or(0, |board| board.epoch);
    let ops = segment_ops(
        conversation_id,
        Uuid::new_v4(),
        &state.local_peer_id,
        epoch,
        color,
        width,
        &points,
        now_millis(),
    );
    {
        let _guard = BOOK_LOCK.lock();
        let mut book = load_book(state);
        for op in &ops {
            book.apply(&state.local_peer_id, op);
        }
        save_book(state, &book);
    }
    for op in &ops {
        fan_out_op(state, op);
    }
    paint(app, state, conversation_id);
}

/// Place a typed text label where the user tapped with
/// the text tool: trim, refuse empty/control/bidi text
/// with a localised status (nothing is sent), otherwise
/// apply locally and fan the pieces out like a stroke.
/// Length is unlimited — a long label is more pieces.
#[expect(clippy::too_many_arguments)]
fn place_text(
    app: &AppWindow,
    state: &Arc<AppState>,
    text: &str,
    color_index: i32,
    size_index: i32,
    x: f32,
    y: f32,
    board_width: f32,
    board_height: f32,
) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let bn = is_bn(state);
    let trimmed = text.trim();
    if trimmed.is_empty() || !trimmed.chars().all(canvas_text_char_ok) {
        app.set_canvas_status(SharedString::from(if bn {
            "আগে লেখা লিখুন, তারপর বোর্ডে চাপ দিয়ে বসান।"
        } else {
            "Type the text first, then tap the board to place it."
        }));
        return;
    }
    if board_width <= 0.0 || board_height <= 0.0 {
        return;
    }
    #[expect(clippy::cast_possible_truncation)]
    let position = clamp_point(
        (x / board_width * 10_000.0) as i32,
        (y / board_height * 10_000.0) as i32,
    );
    let color = PALETTE
        .get(usize::try_from(color_index).unwrap_or(usize::MAX))
        .copied()
        .unwrap_or(PALETTE[1]);
    let size = TEXT_SIZES
        .get(usize::try_from(size_index).unwrap_or(usize::MAX))
        .copied()
        .unwrap_or(TEXT_SIZES[1]);
    let epoch = load_book(state)
        .board(conversation_id)
        .map_or(0, |board| board.epoch);
    let text_id = Uuid::new_v4();
    select_only(Some(text_id), None, None, None);
    let ops = text_ops(
        conversation_id,
        text_id,
        &state.local_peer_id,
        epoch,
        color,
        size,
        position,
        trimmed,
        now_millis(),
    );
    {
        let _guard = BOOK_LOCK.lock();
        let mut book = load_book(state);
        for op in &ops {
            book.apply(&state.local_peer_id, op);
        }
        save_book(state, &book);
    }
    for op in &ops {
        fan_out_op(state, op);
    }
    paint(app, state, conversation_id);
}

/// Normalised tap point from board pixels.
fn board_point(x: f32, y: f32, board_width: f32, board_height: f32) -> Option<CanvasPoint> {
    if board_width <= 0.0 || board_height <= 0.0 {
        return None;
    }
    #[expect(clippy::cast_possible_truncation)]
    Some(clamp_point(
        (x / board_width * 10_000.0) as i32,
        (y / board_height * 10_000.0) as i32,
    ))
}

/// Apply + fan out one move/resize for our own label.
/// Transform time is forced past the label's current
/// version so a fast second drag in the same millisecond
/// still wins last-writer-wins on every member.
fn send_transform(
    app: &AppWindow,
    state: &Arc<AppState>,
    conversation_id: Uuid,
    text_id: Uuid,
    position: CanvasPoint,
    size: u32,
) {
    let (epoch, version) = load_book(state)
        .board(conversation_id)
        .map_or((0, 0), |board| {
            (
                board.epoch,
                board
                    .texts
                    .get(&text_id)
                    .map_or(0, |text| text.transform_millis),
            )
        });
    let op = text_transform_op(
        conversation_id,
        text_id,
        &state.local_peer_id,
        epoch,
        position,
        size.clamp(CANVAS_TEXT_SIZE_MIN, CANVAS_TEXT_SIZE_MAX),
        now_millis().max(version + 1),
    );
    {
        let _guard = BOOK_LOCK.lock();
        let mut book = load_book(state);
        book.apply(&state.local_peer_id, &op);
        save_book(state, &book);
    }
    fan_out_op(state, &op);
    paint(app, state, conversation_id);
}

/// Apply + fan out one move/resize for our own shape.
/// Transform time is forced past the shape's current
/// version, same rule as a label transform.
fn send_shape_transform(
    app: &AppWindow,
    state: &Arc<AppState>,
    conversation_id: Uuid,
    shape_id: Uuid,
    start: CanvasPoint,
    end: CanvasPoint,
) {
    let (epoch, version) = load_book(state)
        .board(conversation_id)
        .map_or((0, 0), |board| {
            (
                board.epoch,
                board
                    .shapes
                    .get(&shape_id)
                    .map_or(0, |shape| shape.transform_millis),
            )
        });
    let op = shape_transform_op(
        conversation_id,
        shape_id,
        &state.local_peer_id,
        epoch,
        start,
        end,
        now_millis().max(version + 1),
    );
    {
        let _guard = BOOK_LOCK.lock();
        let mut book = load_book(state);
        book.apply(&state.local_peer_id, &op);
        save_book(state, &book);
    }
    fan_out_op(state, &op);
    paint(app, state, conversation_id);
}

/// Apply + fan out one move/resize for our own image.
/// Transform time is forced past the image's current
/// version, same rule as a shape transform.
fn send_image_transform(
    app: &AppWindow,
    state: &Arc<AppState>,
    conversation_id: Uuid,
    image_id: Uuid,
    start: CanvasPoint,
    end: CanvasPoint,
) {
    let (epoch, version) = load_book(state)
        .board(conversation_id)
        .map_or((0, 0), |board| {
            (
                board.epoch,
                board
                    .images
                    .get(&image_id)
                    .map_or(0, |image| image.transform_millis),
            )
        });
    let op = image_transform_op(
        conversation_id,
        image_id,
        &state.local_peer_id,
        epoch,
        start,
        end,
        now_millis().max(version + 1),
    );
    {
        let _guard = BOOK_LOCK.lock();
        let mut book = load_book(state);
        book.apply(&state.local_peer_id, &op);
        save_book(state, &book);
    }
    fan_out_op(state, &op);
    paint(app, state, conversation_id);
}

/// Apply + fan out one move/resize for our own stroke.
/// Transform time is forced past the stroke's current
/// version, same rule as a shape transform.
fn send_stroke_transform(
    app: &AppWindow,
    state: &Arc<AppState>,
    conversation_id: Uuid,
    stroke_id: Uuid,
    transform: &CanvasStrokeTransform,
) {
    let (epoch, version) = load_book(state)
        .board(conversation_id)
        .map_or((0, 0), |board| {
            (
                board.epoch,
                board
                    .strokes
                    .get(&stroke_id)
                    .map_or(0, |stroke| stroke.transform_millis),
            )
        });
    let op = stroke_transform_op(
        conversation_id,
        stroke_id,
        &state.local_peer_id,
        epoch,
        transform.anchor,
        transform.offset,
        transform.scale_permille,
        now_millis().max(version + 1),
    );
    {
        let _guard = BOOK_LOCK.lock();
        let mut book = load_book(state);
        book.apply(&state.local_peer_id, &op);
        save_book(state, &book);
    }
    fan_out_op(state, &op);
    paint(app, state, conversation_id);
}

/// Layer buttons (0 front, 1 back, 2 forward,
/// 3 backward) act on the selected own
/// stroke/label/shape/image.
/// One z-order op fans out; members converge on the same
/// paint order. Already at the edge / nothing selected
/// says so instead of sending a no-op frame.
fn z_order(app: &AppWindow, state: &Arc<AppState>, direction: i32) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let bn = is_bn(state);
    let selected = SELECTED_LABEL
        .lock()
        .ok()
        .and_then(|guard| *guard)
        .or_else(|| SELECTED_SHAPE.lock().ok().and_then(|guard| *guard))
        .or_else(|| SELECTED_IMAGE.lock().ok().and_then(|guard| *guard))
        .or_else(|| SELECTED_STROKE.lock().ok().and_then(|guard| *guard));
    let Some(item_id) = selected else {
        app.set_canvas_status(SharedString::from(if bn {
            "আগে নিজের স্ট্রোক, লেখা, আকৃতি বা ছবি বেছে নিন।"
        } else {
            "Select your own stroke, label, shape or image first."
        }));
        return;
    };
    // The selected item may have been erased/cleared
    // (locally or by a member) since it was picked: drop
    // the stale selection instead of reporting a layer
    // edge that does not exist.
    let still_ours = load_book(state)
        .board(conversation_id)
        .is_some_and(|board| {
            board
                .ordered_items()
                .iter()
                .any(|item| item.id == item_id && item.author == state.local_peer_id)
        });
    if !still_ours {
        select_only(None, None, None, None);
        paint(app, state, conversation_id);
        app.set_canvas_status(SharedString::from(if bn {
            "আগে নিজের স্ট্রোক, লেখা, আকৃতি বা ছবি বেছে নিন।"
        } else {
            "Select your own stroke, label, shape or image first."
        }));
        return;
    }
    let direction = match direction {
        0 => CanvasZDirection::Front,
        1 => CanvasZDirection::Back,
        2 => CanvasZDirection::Forward,
        _ => CanvasZDirection::Backward,
    };
    let op = {
        let _guard = BOOK_LOCK.lock();
        let mut book = load_book(state);
        let op = book.board(conversation_id).and_then(|board| {
            // Newer than any layer this item already has,
            // so rapid taps in one millisecond still order.
            let floor = board
                .z_orders
                .get(&item_id)
                .map_or(0, |entry| entry.z_millis + 1);
            board.reorder_op(
                conversation_id,
                item_id,
                &state.local_peer_id,
                direction,
                now_millis().max(floor),
            )
        });
        if let Some(op) = &op {
            book.apply(&state.local_peer_id, op);
            save_book(state, &book);
        }
        op
    };
    match op {
        Some(op) => {
            fan_out_op(state, &op);
            paint(app, state, conversation_id);
        }
        None => {
            app.set_canvas_status(SharedString::from(if bn {
                "ইতিমধ্যে সেই স্তরেই আছে।"
            } else {
                "Already at that layer."
            }));
        }
    }
}

/// Rotate buttons (-1 left, +1 right) step the selected
/// own stroke/label/shape/image by 15 degrees about its
/// centre. One rotate op fans out; members converge on
/// the same angle. Nothing selected / stale selection
/// says so instead of sending a no-op frame.
fn rotate_item(app: &AppWindow, state: &Arc<AppState>, direction: i32) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let bn = is_bn(state);
    let selected = SELECTED_LABEL
        .lock()
        .ok()
        .and_then(|guard| *guard)
        .or_else(|| SELECTED_SHAPE.lock().ok().and_then(|guard| *guard))
        .or_else(|| SELECTED_IMAGE.lock().ok().and_then(|guard| *guard))
        .or_else(|| SELECTED_STROKE.lock().ok().and_then(|guard| *guard));
    let select_first = if bn {
        "আগে নিজের স্ট্রোক, লেখা, আকৃতি বা ছবি বেছে নিন।"
    } else {
        "Select your own stroke, label, shape or image first."
    };
    let Some(item_id) = selected else {
        app.set_canvas_status(SharedString::from(select_first));
        return;
    };
    let step = if direction < 0 { -15_000 } else { 15_000 };
    let op = {
        let _guard = BOOK_LOCK.lock();
        let mut book = load_book(state);
        let op = book.board(conversation_id).and_then(|board| {
            board.rotate_op_for(
                conversation_id,
                item_id,
                &state.local_peer_id,
                step,
                now_millis(),
            )
        });
        if let Some(op) = &op {
            book.apply(&state.local_peer_id, op);
            save_book(state, &book);
        }
        op
    };
    match op {
        Some(op) => {
            fan_out_op(state, &op);
            paint(app, state, conversation_id);
            let angle = load_book(state)
                .board(conversation_id)
                .and_then(|board| board.item_rotation(item_id))
                .map_or(0, |(millidegrees, _)| millidegrees / 1000);
            app.set_canvas_status(SharedString::from(if bn {
                format!("ঘোরানো হয়েছে — এখন {angle}°।")
            } else {
                format!("Rotated — now {angle}°.")
            }));
        }
        None => {
            // Erased/cleared since it was picked, or not
            // ours: drop the stale selection.
            select_only(None, None, None, None);
            paint(app, state, conversation_id);
            app.set_canvas_status(SharedString::from(select_first));
        }
    }
}

/// Crop buttons (1 tighter, -1 looser, 0 reset) step
/// the selected own image's visible window by 5% of the
/// source per side. One crop op fans out; members
/// converge on the same window and the bytes never
/// change, so reset restores the full picture. Nothing
/// selected / already tightest or full says so instead
/// of sending a no-op frame.
fn crop_item(app: &AppWindow, state: &Arc<AppState>, direction: i32) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let bn = is_bn(state);
    let selected = SELECTED_IMAGE.lock().ok().and_then(|guard| *guard);
    let select_first = if bn {
        "আগে নিজের ছবি বেছে নিন।"
    } else {
        "Select your own image first."
    };
    let Some(image_id) = selected else {
        app.set_canvas_status(SharedString::from(select_first));
        return;
    };
    let op = {
        let _guard = BOOK_LOCK.lock();
        let mut book = load_book(state);
        let op = book.board(conversation_id).and_then(|board| {
            board.crop_op_for(
                conversation_id,
                image_id,
                &state.local_peer_id,
                direction,
                now_millis(),
            )
        });
        if let Some(op) = &op {
            book.apply(&state.local_peer_id, op);
            save_book(state, &book);
        }
        op
    };
    match op {
        Some(op) => {
            fan_out_op(state, &op);
            paint(app, state, conversation_id);
            let (width, height) = load_book(state)
                .board(conversation_id)
                .and_then(|board| board.image_crop(image_id))
                .map_or((100, 100), |(crop, _)| {
                    (crop.width_permille() / 10, crop.height_permille() / 10)
                });
            app.set_canvas_status(SharedString::from(if bn {
                format!("ক্রপ করা হয়েছে — ছবির {width}% × {height}% দেখা যাচ্ছে।")
            } else {
                format!("Cropped — showing {width}% × {height}% of the image.")
            }));
        }
        None => {
            // Erased/cleared since it was picked, not ours,
            // or already at that window: say so honestly.
            let still_ours = load_book(state)
                .board(conversation_id)
                .and_then(|board| board.images.get(&image_id))
                .is_some_and(|image| image.author == state.local_peer_id);
            if still_ours {
                app.set_canvas_status(SharedString::from(if bn {
                    "ইতিমধ্যে সেই ক্রপেই আছে।"
                } else {
                    "Already at that crop."
                }));
            } else {
                select_only(None, None, None, None);
                paint(app, state, conversation_id);
                app.set_canvas_status(SharedString::from(select_first));
            }
        }
    }
}

/// Aspect preset chips (index into
/// `CANVAS_IMAGE_CROP_ASPECT_PRESETS`): fit the
/// selected own image's crop window to that pixel
/// ratio, shrinking inside the current window around
/// its centre. The decoded source size comes from the
/// paint cache — permille edges are per-axis, so the
/// true ratio needs real pixels; an image that has
/// not decoded yet says so instead of guessing.
fn crop_aspect_item(app: &AppWindow, state: &Arc<AppState>, preset: i32) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let bn = is_bn(state);
    let Some(&(ratio_width, ratio_height)) = usize::try_from(preset)
        .ok()
        .and_then(|index| CANVAS_IMAGE_CROP_ASPECT_PRESETS.get(index))
    else {
        return;
    };
    let selected = SELECTED_IMAGE.lock().ok().and_then(|guard| *guard);
    let select_first = if bn {
        "আগে নিজের ছবি বেছে নিন।"
    } else {
        "Select your own image first."
    };
    let Some(image_id) = selected else {
        app.set_canvas_status(SharedString::from(select_first));
        return;
    };
    let source_size = IMAGE_CACHE.lock().ok().and_then(|cache| {
        cache
            .iter()
            .find(|(id, _, _)| *id == image_id)
            .map(|(_, _, image)| image.size())
    });
    let Some(source_size) = source_size else {
        app.set_canvas_status(SharedString::from(if bn {
            "ছবি এখনো তৈরি নয় — পুরো ছবি এলে অনুপাতে ক্রপ করা যাবে।"
        } else {
            "Image not ready yet — aspect crop needs the full picture."
        }));
        return;
    };
    let op = {
        let _guard = BOOK_LOCK.lock();
        let mut book = load_book(state);
        let op = book.board(conversation_id).and_then(|board| {
            board.crop_aspect_op_for(
                conversation_id,
                image_id,
                &state.local_peer_id,
                source_size.width,
                source_size.height,
                ratio_width,
                ratio_height,
                now_millis(),
            )
        });
        if let Some(op) = &op {
            book.apply(&state.local_peer_id, op);
            save_book(state, &book);
        }
        op
    };
    match op {
        Some(op) => {
            fan_out_op(state, &op);
            paint(app, state, conversation_id);
            let (width, height) = load_book(state)
                .board(conversation_id)
                .and_then(|board| board.image_crop(image_id))
                .map_or((100, 100), |(crop, _)| {
                    (crop.width_permille() / 10, crop.height_permille() / 10)
                });
            app.set_canvas_status(SharedString::from(if bn {
                format!(
                    "{ratio_width}:{ratio_height} অনুপাতে ক্রপ — ছবির {width}% × {height}% দেখা যাচ্ছে।"
                )
            } else {
                format!("Cropped to {ratio_width}:{ratio_height} — showing {width}% × {height}%.")
            }));
        }
        None => {
            let still_ours = load_book(state)
                .board(conversation_id)
                .and_then(|board| board.images.get(&image_id))
                .is_some_and(|image| image.author == state.local_peer_id);
            if still_ours {
                app.set_canvas_status(SharedString::from(if bn {
                    "ইতিমধ্যে সেই অনুপাতেই আছে।"
                } else {
                    "Already at that aspect ratio."
                }));
            } else {
                select_only(None, None, None, None);
                paint(app, state, conversation_id);
                app.set_canvas_status(SharedString::from(select_first));
            }
        }
    }
}

/// Freeform crop-handle drag (handle 0..=7 clockwise
/// from top-left; phase 0 down / 1 move / 2 up / 3
/// cancel, board px). Only the selected own image's
/// handles are on screen, and down re-checks ownership,
/// so a peer image can never be cropped here. Movement
/// converts through the placement box and the window at
/// grab time — the window is stretched over the box, so
/// dragging an edge halfway across the box moves that
/// source edge halfway across the visible window and the
/// edge tracks the finger. A rotated image un-rotates
/// the pointer into its own frame first. Preview is
/// local; pointer-up fans exactly one crop op out,
/// cancel discards the preview.
#[expect(clippy::too_many_arguments)]
fn crop_drag(
    app: &AppWindow,
    state: &Arc<AppState>,
    handle: i32,
    phase: i32,
    x: f32,
    y: f32,
    board_width: f32,
    board_height: f32,
) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let bn = is_bn(state);
    if phase == 3 {
        if let Ok(mut drag) = CROP_DRAG.lock() {
            *drag = None;
        }
        paint(app, state, conversation_id);
        return;
    }
    let Some(tap) = board_point(x, y, board_width, board_height) else {
        return;
    };
    match phase {
        0 => {
            let Ok(handle) = u8::try_from(handle) else {
                return;
            };
            if handle > 7 {
                return;
            }
            let selected = SELECTED_IMAGE.lock().ok().and_then(|guard| *guard);
            let image = selected.and_then(|id| {
                load_book(state)
                    .board(conversation_id)
                    .and_then(|board| board.images.get(&id).cloned())
                    .filter(|image| image.author == state.local_peer_id)
            });
            let Some(image) = image else {
                app.set_canvas_status(SharedString::from(if bn {
                    "আগে নিজের ছবি বেছে নিন।"
                } else {
                    "Select your own image first."
                }));
                return;
            };
            if let Ok(mut drag) = CROP_DRAG.lock() {
                *drag = Some(CropDrag {
                    id: image.id,
                    handle,
                    grab: tap,
                    orig_crop: image.crop,
                    start: image.start,
                    end: image.end,
                    rotation_millidegrees: image.rotation_millidegrees,
                    current: image.crop,
                    moved: false,
                });
            }
        }
        1 => {
            let changed = CROP_DRAG.lock().ok().and_then(|mut guard| {
                let drag = guard.as_mut()?;
                let centre = box_centre(drag.start, drag.end);
                let (grab, tap) = if drag.rotation_millidegrees == 0 {
                    (drag.grab, tap)
                } else {
                    (
                        unrotated_point(drag.grab, centre, drag.rotation_millidegrees),
                        unrotated_point(tap, centre, drag.rotation_millidegrees),
                    )
                };
                let box_width = i64::from((drag.start[0] - drag.end[0]).abs()).max(1);
                let box_height = i64::from((drag.start[1] - drag.end[1]).abs()).max(1);
                let dx = i32::try_from(
                    i64::from(tap[0] - grab[0]) * i64::from(drag.orig_crop.width_permille())
                        / box_width,
                )
                .unwrap_or(0);
                let dy = i32::try_from(
                    i64::from(tap[1] - grab[1]) * i64::from(drag.orig_crop.height_permille())
                        / box_height,
                )
                .unwrap_or(0);
                let next = dragged_image_crop(drag.orig_crop, drag.handle, dx, dy)
                    .unwrap_or(drag.orig_crop);
                if next != drag.current {
                    drag.current = next;
                    drag.moved = next != drag.orig_crop;
                    Some(())
                } else {
                    None
                }
            });
            if changed.is_some() {
                paint(app, state, conversation_id);
            }
        }
        _ => {
            let drag = CROP_DRAG.lock().ok().and_then(|mut guard| guard.take());
            let Some(drag) = drag.filter(|drag| drag.moved) else {
                paint(app, state, conversation_id);
                return;
            };
            let op = {
                let _guard = BOOK_LOCK.lock();
                let mut book = load_book(state);
                let op = book.board(conversation_id).and_then(|board| {
                    board.crop_window_op_for(
                        conversation_id,
                        drag.id,
                        &state.local_peer_id,
                        drag.current,
                        now_millis(),
                    )
                });
                if let Some(op) = &op {
                    book.apply(&state.local_peer_id, op);
                    save_book(state, &book);
                }
                op
            };
            match op {
                Some(op) => {
                    fan_out_op(state, &op);
                    paint(app, state, conversation_id);
                    let width = drag.current.width_permille() / 10;
                    let height = drag.current.height_permille() / 10;
                    app.set_canvas_status(SharedString::from(if bn {
                        format!("ক্রপ করা হয়েছে — ছবির {width}% × {height}% দেখা যাচ্ছে।")
                    } else {
                        format!("Cropped — showing {width}% × {height}% of the image.")
                    }));
                }
                None => {
                    // Erased / no longer ours since grab:
                    // preview discarded, nothing sent.
                    paint(app, state, conversation_id);
                    app.set_canvas_status(SharedString::from(if bn {
                        "আগে নিজের ছবি বেছে নিন।"
                    } else {
                        "Select your own image first."
                    }));
                }
            }
        }
    }
}

/// Move tool pointer phases (0 down, 1 move, 2 up/cancel).
/// Down selects our nearest stroke, label, shape or image
/// (only the author moves/re-layers an item — same rule
/// as erase; a filled shape is grabbed by its interior, an
/// unfilled one by its outline, a stroke by its ink, and
/// at equal distance the topmost layer wins whatever kind
/// it is); move previews locally; up fans exactly one
/// transform op out — strokes included: dragging a
/// selected stroke moves it, and the resize buttons
/// scale it about its centre.
#[expect(clippy::too_many_arguments)]
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn label_drag(
    app: &AppWindow,
    state: &Arc<AppState>,
    phase: i32,
    x: f32,
    y: f32,
    board_width: f32,
    board_height: f32,
) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let Some(tap) = board_point(x, y, board_width, board_height) else {
        return;
    };
    let bn = is_bn(state);
    match phase {
        0 => {
            let book = load_book(state);
            let board = book.board(conversation_id);
            // Paint position per item: at equal tap
            // distance the topmost layer is grabbed.
            let zpos: std::collections::HashMap<Uuid, usize> = board
                .map(|board| {
                    board
                        .ordered_items()
                        .iter()
                        .enumerate()
                        .map(|(index, item)| (item.id, index))
                        .collect()
                })
                .unwrap_or_default();
            let label_hit = board.and_then(|board| {
                board
                    .ordered_texts()
                    .into_iter()
                    .filter(|text| text.author == state.local_peer_id)
                    .map(|text| {
                        // Approximate label box (core-shared
                        // estimate); the tap is un-rotated
                        // into the label's frame first, so a
                        // rotated label is grabbed where it
                        // is drawn.
                        let (width, height) = canvas_text_box_size(text);
                        let tap = if text.rotation_millidegrees == 0 {
                            tap
                        } else {
                            unrotated_point(
                                tap,
                                canvas_text_centre(text),
                                text.rotation_millidegrees,
                            )
                        };
                        let dx = (i64::from(text.position[0]) - i64::from(tap[0]))
                            .max(i64::from(tap[0]) - i64::from(text.position[0]) - width)
                            .max(0);
                        let dy = (i64::from(text.position[1]) - i64::from(tap[1]))
                            .max(i64::from(tap[1]) - i64::from(text.position[1]) - height)
                            .max(0);
                        (
                            dx * dx + dy * dy,
                            text.id,
                            text.position,
                            zpos.get(&text.id).copied().unwrap_or(0),
                        )
                    })
                    .min_by_key(|(distance, _, _, z)| (*distance, std::cmp::Reverse(*z)))
                    .filter(|(distance, _, _, _)| *distance <= 1500 * 1500)
            });
            // Topmost own shape wins among shapes at the
            // same distance.
            let shape_hit = board.and_then(|board| {
                board
                    .ordered_shapes()
                    .into_iter()
                    .rev()
                    .filter(|shape| shape.author == state.local_peer_id)
                    .map(|shape| {
                        (
                            shape_hit_distance_sq(
                                shape.kind,
                                shape.filled,
                                shape.start,
                                shape.end,
                                shape.rotation_millidegrees,
                                tap,
                            ),
                            shape.id,
                            shape.start,
                            shape.end,
                            zpos.get(&shape.id).copied().unwrap_or(0),
                        )
                    })
                    .min_by_key(|(distance, _, _, _, z)| (*distance, std::cmp::Reverse(*z)))
                    .filter(|(distance, _, _, _, _)| *distance <= 700 * 700)
            });
            // Nearest wins; ties go to the topmost layer,
            // whatever kind it is now.
            let image_hit = board.and_then(|board| {
                board
                    .ordered_images()
                    .into_iter()
                    .rev()
                    .filter(|image| image.author == state.local_peer_id)
                    .map(|image| {
                        (
                            image_hit_distance_sq(
                                image.start,
                                image.end,
                                image.rotation_millidegrees,
                                tap,
                            ),
                            image.id,
                            image.start,
                            image.end,
                            zpos.get(&image.id).copied().unwrap_or(0),
                        )
                    })
                    .min_by_key(|(distance, _, _, _, z)| (*distance, std::cmp::Reverse(*z)))
                    .filter(|(distance, _, _, _, _)| *distance <= 700 * 700)
            });
            // Own strokes compete on the same terms: ink
            // distance (0 on the stroke), topmost wins a
            // tie. Only the author re-layers a stroke.
            let stroke_hit = board.and_then(|board| {
                board
                    .ordered_strokes()
                    .into_iter()
                    .rev()
                    .filter(|stroke| stroke.author == state.local_peer_id)
                    .map(|stroke| {
                        (
                            stroke_hit_distance_sq(stroke, tap),
                            stroke.id,
                            stroke.transform(),
                            zpos.get(&stroke.id).copied().unwrap_or(0),
                        )
                    })
                    .min_by_key(|(distance, _, _, z)| (*distance, std::cmp::Reverse(*z)))
                    .filter(|(distance, _, _, _)| *distance <= 700 * 700)
            });
            // One winner across all four kinds: nearest,
            // then topmost layer. (Kind tags: 0 label,
            // 1 shape, 2 image, 3 stroke.)
            let winner = [
                label_hit.map(|(distance, _, _, z)| (distance, z, 0_u8)),
                shape_hit.map(|(distance, _, _, _, z)| (distance, z, 1_u8)),
                image_hit.map(|(distance, _, _, _, z)| (distance, z, 2_u8)),
                stroke_hit
                    .as_ref()
                    .map(|(distance, _, _, z)| (*distance, *z, 3_u8)),
            ]
            .into_iter()
            .flatten()
            .min_by_key(|(distance, z, _)| (*distance, std::cmp::Reverse(*z)))
            .map(|(_, _, kind)| kind);
            let image_wins = winner == Some(2);
            let shape_wins = winner == Some(1);
            let stroke_wins = winner == Some(3);
            if image_wins {
                let (_, id, start, end, _) = image_hit.expect("image hit checked above");
                select_only(None, None, Some(id), None);
                if let Ok(mut drag) = IMAGE_MOVE_DRAG.lock() {
                    *drag = Some(ShapeMoveDrag {
                        id,
                        grab: tap,
                        orig_start: start,
                        orig_end: end,
                        start,
                        end,
                        moved: false,
                    });
                }
                paint(app, state, conversation_id);
            } else if shape_wins {
                let (_, id, start, end, _) = shape_hit.expect("shape hit checked above");
                select_only(None, Some(id), None, None);
                if let Ok(mut drag) = SHAPE_MOVE_DRAG.lock() {
                    *drag = Some(ShapeMoveDrag {
                        id,
                        grab: tap,
                        orig_start: start,
                        orig_end: end,
                        start,
                        end,
                        moved: false,
                    });
                }
                paint(app, state, conversation_id);
            } else if stroke_wins {
                let (_, id, transform, _) = stroke_hit.expect("stroke hit checked above");
                select_only(None, None, None, Some(id));
                if let Ok(mut drag) = STROKE_MOVE_DRAG.lock() {
                    *drag = Some(StrokeMoveDrag {
                        id,
                        grab: tap,
                        current: transform,
                        moved: false,
                    });
                }
                paint(app, state, conversation_id);
                app.set_canvas_status(SharedString::from(if bn {
                    "স্ট্রোক বেছে নেওয়া হয়েছে — টেনে সরান, ছোট/বড় বোতামে আকার, ঘোরান বোতামে কোণ, স্তরের বোতামে সামনে/পেছনে নিন।"
                } else {
                    "Stroke selected — drag to move it, Smaller/Bigger resize it, Rotate turns it, layer buttons re-layer it."
                }));
            } else if let Some((_, id, position, _)) = label_hit {
                select_only(Some(id), None, None, None);
                if let Ok(mut drag) = LABEL_DRAG.lock() {
                    *drag = Some(LabelDrag {
                        id,
                        grab: [tap[0] - position[0], tap[1] - position[1]],
                        position,
                        moved: false,
                    });
                }
                paint(app, state, conversation_id);
            } else {
                app.set_canvas_status(SharedString::from(if bn {
                    "নিজের স্ট্রোক, লেখা, আকৃতি বা ছবি টেনে সরান।"
                } else {
                    "Drag your own stroke, label, shape or image."
                }));
            }
        }
        1 => {
            let label_changed = LABEL_DRAG.lock().ok().and_then(|mut guard| {
                let drag = guard.as_mut()?;
                let position = clamp_point(tap[0] - drag.grab[0], tap[1] - drag.grab[1]);
                if position != drag.position {
                    drag.position = position;
                    drag.moved = true;
                    Some(())
                } else {
                    None
                }
            });
            let shape_changed = SHAPE_MOVE_DRAG.lock().ok().and_then(|mut guard| {
                let drag = guard.as_mut()?;
                let (start, end) = moved_shape_geometry(
                    drag.orig_start,
                    drag.orig_end,
                    tap[0] - drag.grab[0],
                    tap[1] - drag.grab[1],
                );
                if (start, end) != (drag.start, drag.end) {
                    drag.start = start;
                    drag.end = end;
                    drag.moved = true;
                    Some(())
                } else {
                    None
                }
            });
            let image_changed = IMAGE_MOVE_DRAG.lock().ok().and_then(|mut guard| {
                let drag = guard.as_mut()?;
                let (start, end) = moved_shape_geometry(
                    drag.orig_start,
                    drag.orig_end,
                    tap[0] - drag.grab[0],
                    tap[1] - drag.grab[1],
                );
                if (start, end) != (drag.start, drag.end) {
                    drag.start = start;
                    drag.end = end;
                    drag.moved = true;
                    Some(())
                } else {
                    None
                }
            });
            // Stroke preview recomputes from the stored
            // (pre-drag) stroke each move, so the clamp is
            // always against the original bounding box.
            let stroke_changed = {
                let drag = STROKE_MOVE_DRAG.lock().ok().and_then(|guard| guard.clone());
                match drag {
                    Some(drag) => {
                        let next = load_book(state)
                            .board(conversation_id)
                            .and_then(|board| board.strokes.get(&drag.id))
                            .filter(|stroke| stroke.author == state.local_peer_id)
                            .map(|stroke| {
                                moved_stroke_transform(
                                    stroke,
                                    tap[0] - drag.grab[0],
                                    tap[1] - drag.grab[1],
                                )
                            });
                        match next {
                            Some(next) if !next.same_geometry(&drag.current) => {
                                if let Ok(mut guard) = STROKE_MOVE_DRAG.lock()
                                    && let Some(active) = guard.as_mut()
                                    && active.id == drag.id
                                {
                                    active.moved = true;
                                    active.current = next;
                                }
                                Some(())
                            }
                            _ => None,
                        }
                    }
                    None => None,
                }
            };
            if label_changed.is_some()
                || shape_changed.is_some()
                || image_changed.is_some()
                || stroke_changed.is_some()
            {
                paint(app, state, conversation_id);
            }
        }
        _ => {
            let stroke_drag = STROKE_MOVE_DRAG
                .lock()
                .ok()
                .and_then(|mut guard| guard.take());
            if let Some(drag) = stroke_drag.filter(|drag| drag.moved) {
                send_stroke_transform(app, state, conversation_id, drag.id, &drag.current);
                return;
            }
            let image_drag = IMAGE_MOVE_DRAG
                .lock()
                .ok()
                .and_then(|mut guard| guard.take());
            if let Some(drag) = image_drag.filter(|drag| drag.moved) {
                send_image_transform(app, state, conversation_id, drag.id, drag.start, drag.end);
                return;
            }
            let shape_drag = SHAPE_MOVE_DRAG
                .lock()
                .ok()
                .and_then(|mut guard| guard.take());
            if let Some(drag) = shape_drag.filter(|drag| drag.moved) {
                send_shape_transform(app, state, conversation_id, drag.id, drag.start, drag.end);
                return;
            }
            let drag = LABEL_DRAG.lock().ok().and_then(|mut guard| guard.take());
            if let Some(drag) = drag.filter(|drag| drag.moved) {
                let size = load_book(state)
                    .board(conversation_id)
                    .and_then(|board| board.texts.get(&drag.id).map(|text| text.size));
                if let Some(size) = size {
                    send_transform(app, state, conversation_id, drag.id, drag.position, size);
                    return;
                }
            }
            paint(app, state, conversation_id);
        }
    }
}

/// Resize the selected item by a 5/4 step up or 4/5 step
/// down: a selected stroke or shape scales about its
/// centre
/// (clamped to the board, degenerate steps send
/// nothing); otherwise the selected (or our most recent)
/// label steps within the physical size bounds. One
/// transform op per tap.
fn label_resize(app: &AppWindow, state: &Arc<AppState>, direction: i32) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let bn = is_bn(state);
    let book = load_book(state);
    let (numerator, denominator) = if direction >= 0 { (5, 4) } else { (4, 5) };
    let selected_stroke = SELECTED_STROKE.lock().ok().and_then(|guard| *guard);
    if let Some(stroke) = selected_stroke.and_then(|id| {
        book.board(conversation_id)
            .and_then(|board| board.strokes.get(&id))
            .filter(|stroke| stroke.author == state.local_peer_id)
    }) {
        // Uniform scale about the stroke's centre, box
        // clamped to the board; a board-filling stroke
        // sends nothing.
        let next = resized_stroke_transform(stroke, numerator, denominator);
        if next.same_geometry(&stroke.transform()) {
            paint(app, state, conversation_id);
            app.set_canvas_status(SharedString::from(if bn {
                "স্ট্রোক ইতিমধ্যে বোর্ডের সর্বোচ্চ আকারে আছে।"
            } else {
                "The stroke is already at the board's size limit."
            }));
            return;
        }
        send_stroke_transform(app, state, conversation_id, stroke.id, &next);
        return;
    }
    let selected_image = SELECTED_IMAGE.lock().ok().and_then(|guard| *guard);
    if let Some(image) = selected_image.and_then(|id| {
        book.board(conversation_id)
            .and_then(|board| board.images.get(&id))
            .filter(|image| image.author == state.local_peer_id)
    }) {
        // Box scale about the centre, same geometry helper
        // as a rectangle shape (aspect preserved).
        let (start, end) = resized_shape_geometry(
            CanvasShapeKind::Rectangle,
            image.start,
            image.end,
            numerator,
            denominator,
        );
        if (start, end) == (image.start, image.end) {
            paint(app, state, conversation_id);
            return;
        }
        send_image_transform(app, state, conversation_id, image.id, start, end);
        return;
    }
    let selected_shape = SELECTED_SHAPE.lock().ok().and_then(|guard| *guard);
    if let Some(shape) = selected_shape.and_then(|id| {
        book.board(conversation_id)
            .and_then(|board| board.shapes.get(&id))
            .filter(|shape| shape.author == state.local_peer_id)
    }) {
        let (start, end) =
            resized_shape_geometry(shape.kind, shape.start, shape.end, numerator, denominator);
        if (start, end) == (shape.start, shape.end) {
            paint(app, state, conversation_id);
            return;
        }
        send_shape_transform(app, state, conversation_id, shape.id, start, end);
        return;
    }
    let selected = SELECTED_LABEL.lock().ok().and_then(|guard| *guard);
    let target = book.board(conversation_id).and_then(|board| {
        selected
            .and_then(|id| board.texts.get(&id))
            .filter(|text| text.author == state.local_peer_id)
            .or_else(|| {
                board
                    .ordered_texts()
                    .into_iter()
                    .rev()
                    .find(|text| text.author == state.local_peer_id)
            })
            .map(|text| (text.id, text.position, text.size))
    });
    let Some((id, position, size)) = target else {
        app.set_canvas_status(SharedString::from(if bn {
            "আগে নিজের একটি স্ট্রোক, লেখা, আকৃতি বা ছবি বসান, তারপর আকার বদলান।"
        } else {
            "Place your own stroke, text label, shape or image first, then resize it."
        }));
        return;
    };
    select_only(Some(id), None, None, None);
    let resized = if direction >= 0 {
        size.saturating_mul(5) / 4
    } else {
        size.saturating_mul(4) / 5
    }
    .clamp(CANVAS_TEXT_SIZE_MIN, CANVAS_TEXT_SIZE_MAX);
    if resized == size {
        paint(app, state, conversation_id);
        return;
    }
    send_transform(app, state, conversation_id, id, position, resized);
}

/// Shapes tool pointer phases (0 down, 1 move, 2 up/cancel).
/// Down records the start corner, move previews the exact
/// outline the core will store, up places the shape: apply
/// locally, fan one op out. A tap with no drag (degenerate
/// geometry) places nothing and says so EN+BN.
#[expect(clippy::too_many_arguments)]
fn shape_drag(
    app: &AppWindow,
    state: &Arc<AppState>,
    phase: i32,
    kind_index: i32,
    filled: bool,
    color_index: i32,
    width_index: i32,
    x: f32,
    y: f32,
    board_width: f32,
    board_height: f32,
) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let Some(point) = board_point(x, y, board_width, board_height) else {
        return;
    };
    let kind = CanvasShapeKind::from_index(kind_index);
    match phase {
        0 => {
            if let Ok(mut drag) = SHAPE_DRAG.lock() {
                *drag = Some(point);
            }
            app.set_canvas_preview(SharedString::from(shape_path_commands(kind, point, point)));
        }
        1 => {
            let start = SHAPE_DRAG.lock().ok().and_then(|guard| *guard);
            if let Some(start) = start {
                app.set_canvas_preview(SharedString::from(shape_path_commands(kind, start, point)));
            }
        }
        _ => {
            let start = SHAPE_DRAG.lock().ok().and_then(|mut guard| guard.take());
            let Some(start) = start else {
                paint(app, state, conversation_id);
                return;
            };
            let color = PALETTE
                .get(usize::try_from(color_index).unwrap_or(usize::MAX))
                .copied()
                .unwrap_or(PALETTE[1]);
            let width = WIDTHS
                .get(usize::try_from(width_index).unwrap_or(usize::MAX))
                .copied()
                .unwrap_or(WIDTHS[1]);
            if phase != 2 || !canvas_shape_geometry_ok(kind, width, start, point) {
                // Cancel, or a tap with no drag: nothing is
                // placed or sent; the status explains.
                paint(app, state, conversation_id);
                if phase == 2 {
                    app.set_canvas_status(SharedString::from(if is_bn(state) {
                        "আকৃতি বসাতে বোর্ডে টেনে ছাড়ুন।"
                    } else {
                        "Drag on the board and release to place the shape."
                    }));
                }
                return;
            }
            let epoch = load_book(state)
                .board(conversation_id)
                .map_or(0, |board| board.epoch);
            let shape_id = Uuid::new_v4();
            select_only(None, Some(shape_id), None, None);
            let op = shape_op(
                conversation_id,
                shape_id,
                &state.local_peer_id,
                epoch,
                kind,
                color,
                width,
                filled && kind.is_closed(),
                start,
                point,
                now_millis(),
            );
            {
                let _guard = BOOK_LOCK.lock();
                let mut book = load_book(state);
                book.apply(&state.local_peer_id, &op);
                save_book(state, &book);
            }
            fan_out_op(state, &op);
            paint(app, state, conversation_id);
        }
    }
}

/// Export the open board as an image file (`save-png`,
/// `share-png` or `save-svg` from the overlay row).
/// Rendering runs on a background thread (a full board at
/// 2048² is real work); the save/share hand-off and the
/// status line run back on the UI thread. The file lands
/// in `data_dir/whiteboard-exports/` first — the directory
/// the Android file provider serves — then Save copies it
/// to shared storage (`Download/aether/`) and Share hands
/// it to the system share sheet. On desktop there is no
/// share sheet/MediaStore, so the status honestly names
/// the saved path instead. An empty board exports nothing.
fn export_board(state: &Arc<AppState>, weak: &Weak<AppWindow>, kind: &str) {
    let bn = is_bn(state);
    let set_status = |weak: &Weak<AppWindow>, en: &str, bn_text: &str| {
        if let Some(app) = weak.upgrade() {
            app.set_canvas_status(SharedString::from(if bn { bn_text } else { en }));
        }
    };
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let board = load_book(state).board(conversation_id).cloned();
    let Some(board) = board.filter(|board| {
        !board.ordered_strokes().is_empty()
            || !board.ordered_texts().is_empty()
            || !board.ordered_shapes().is_empty()
            || !board.ordered_images().is_empty()
    }) else {
        set_status(
            weak,
            "Nothing drawn yet — draw something before exporting.",
            "এখনো কিছু আঁকা হয়নি — রপ্তানির আগে কিছু আঁকুন।",
        );
        return;
    };
    let kind = kind.to_string();
    let state = state.clone();
    let weak = weak.clone();
    std::thread::spawn(move || {
        use crate::whiteboard_export_app::{
            EXPORT_PNG_SIZE, export_file_name, render_png, render_svg,
        };
        let svg = kind == "save-svg";
        let bytes = if svg {
            Some(render_svg(&board).into_bytes())
        } else {
            render_png(&board, EXPORT_PNG_SIZE)
        };
        let written = bytes.and_then(|bytes| {
            let dir = state.data_dir.join("whiteboard-exports");
            std::fs::create_dir_all(&dir).ok()?;
            let path = dir.join(export_file_name(
                now_millis(),
                if svg { "svg" } else { "png" },
            ));
            std::fs::write(&path, bytes).ok()?;
            Some(path)
        });
        let mime = if svg { "image/svg+xml" } else { "image/png" };
        let _ = slint::invoke_from_event_loop(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let bn = is_bn(&state);
            let status = match written {
                None => {
                    if bn {
                        "ছবি তৈরি করা যায়নি।".to_string()
                    } else {
                        "The image could not be created.".to_string()
                    }
                }
                Some(path) if kind == "share-png" => {
                    #[cfg(target_os = "android")]
                    {
                        match crate::android::share_received_file(&state.data_dir, &path, mime) {
                            Ok(()) => {
                                if bn {
                                    "শেয়ার করার জন্য ছবি তৈরি।".to_string()
                                } else {
                                    "Image ready to share.".to_string()
                                }
                            }
                            Err(e) => {
                                warn!("whiteboard share failed: {e}");
                                if bn {
                                    "শেয়ার করা যায়নি।".to_string()
                                } else {
                                    "Sharing failed.".to_string()
                                }
                            }
                        }
                    }
                    #[cfg(not(target_os = "android"))]
                    {
                        let _ = mime;
                        if bn {
                            format!("ছবি সেভ হয়েছে: {}", path.display())
                        } else {
                            format!("Image saved: {}", path.display())
                        }
                    }
                }
                Some(path) => {
                    #[cfg(target_os = "android")]
                    {
                        match crate::android::export_received_file(&path, mime) {
                            Ok(location) => {
                                if bn {
                                    format!("ছবি সেভ হয়েছে: {location}")
                                } else {
                                    format!("Image saved: {location}")
                                }
                            }
                            Err(e) => {
                                warn!("whiteboard export failed: {e}");
                                if bn {
                                    "ছবি সেভ করা যায়নি।".to_string()
                                } else {
                                    "The image could not be saved.".to_string()
                                }
                            }
                        }
                    }
                    #[cfg(not(target_os = "android"))]
                    {
                        let _ = mime;
                        if bn {
                            format!("ছবি সেভ হয়েছে: {}", path.display())
                        } else {
                            format!("Image saved: {}", path.display())
                        }
                    }
                }
            };
            app.set_canvas_status(SharedString::from(status));
        });
    });
}

/// Import an SVG file onto the open board: pick, parse
/// (safe subset — see `whiteboard_import_app`), then apply
/// every stroke locally as our own and fan the segments
/// out like a hand-drawn stroke. Picker + parse + fan-out
/// run on a background thread; the status line reports how
/// many strokes landed and how many unsupported elements
/// (text/image/script/…) were skipped, EN+BN. Cancelling
/// the picker changes nothing. The conversation is the one
/// open at tap time, even if the overlay closes meanwhile.
fn import_svg(state: &Arc<AppState>, weak: &Weak<AppWindow>) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let state = state.clone();
    let weak = weak.clone();
    std::thread::spawn(move || {
        let bn = is_bn(&state);
        let outcome = (|| -> Result<Option<String>, String> {
            let dialog = robius_file_picker::FileDialog::new().add_filter("SVG drawing", &["svg"]);
            let local = run_picker_blocking(|tx| {
                dialog.pick_file(move |result| {
                    let _ = tx.send(local_file_from_picked(result));
                })
            })
            .map_err(|e| {
                if bn {
                    format!("SVG ফাইল খোলা যায়নি: {e}")
                } else {
                    format!("Could not open an SVG file: {e}")
                }
            })?;
            let Some(local) = local else {
                return Ok(None);
            };
            let text = crate::whiteboard_import_app::read_svg_file(local.path(), bn)?;
            let imported = crate::whiteboard_import_app::parse_svg_import(&text)
                .map_err(|error| error.text(bn))?;
            let stroke_count = imported.strokes.len();
            let skipped = imported.skipped;
            let started = now_millis();
            let ops: Vec<CanvasOp> = {
                let _guard = BOOK_LOCK.lock();
                let mut book = load_book(&state);
                let epoch = book.board(conversation_id).map_or(0, |board| board.epoch);
                let mut ops = Vec::new();
                for (index, stroke) in imported.strokes.into_iter().enumerate() {
                    ops.extend(segment_ops(
                        conversation_id,
                        Uuid::new_v4(),
                        &state.local_peer_id,
                        epoch,
                        stroke.color,
                        stroke.width,
                        &stroke.points,
                        started + u64::try_from(index).unwrap_or(0),
                    ));
                }
                for op in &ops {
                    book.apply(&state.local_peer_id, op);
                }
                save_book(&state, &book);
                ops
            };
            for op in &ops {
                fan_out_op(&state, op);
            }
            Ok(Some(if bn {
                if skipped > 0 {
                    format!(
                        "SVG থেকে {stroke_count}টি স্ট্রোক যোগ হয়েছে; {skipped}টি উপাদান (লেখা/ছবি/স্ক্রিপ্ট) বাদ গেছে।"
                    )
                } else {
                    format!("SVG থেকে {stroke_count}টি স্ট্রোক যোগ হয়েছে।")
                }
            } else if skipped > 0 {
                format!(
                    "Imported {stroke_count} strokes from SVG; {skipped} elements (text/image/script) were skipped."
                )
            } else {
                format!("Imported {stroke_count} strokes from SVG.")
            }))
        })();
        let _ = slint::invoke_from_event_loop(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let open = OPEN_BOARD.lock().ok().and_then(|guard| *guard);
            if open != Some(conversation_id) {
                return;
            }
            match outcome {
                Ok(Some(status)) => {
                    paint(&app, &state, conversation_id);
                    app.set_canvas_status(SharedString::from(status));
                }
                Ok(None) => {}
                Err(status) => {
                    app.set_canvas_status(SharedString::from(status));
                }
            }
        });
    });
}

/// Placement box for an inserted image: fit inside
/// 60% × 60% of the board, centred, aspect preserved
/// (oriented pixel dimensions in, normalised box out).
fn image_placement(pixel_width: u32, pixel_height: u32) -> (CanvasPoint, CanvasPoint) {
    let (w, h) = (
        f64::from(pixel_width.max(1)),
        f64::from(pixel_height.max(1)),
    );
    let scale = (6000.0 / w).min(6000.0 / h);
    #[expect(clippy::cast_possible_truncation)]
    let width = ((w * scale).round() as i32).clamp(1, 10_000);
    #[expect(clippy::cast_possible_truncation)]
    let height = ((h * scale).round() as i32).clamp(1, 10_000);
    let x = (10_000 - width) / 2;
    let y = (10_000 - height) / 2;
    ([x, y], [x + width, y + height])
}

/// Insert an image onto the open board: pick a PNG/JPEG/
/// GIF/WebP, strip its metadata (always — a board image
/// persists on every member's device, so EXIF location
/// must never ride along; strip failure refuses the
/// insert, fail-closed), verify it decodes, then apply
/// locally and fan the pieces out like a stroke. Size is
/// unlimited: a bigger image is more piece frames, sent
/// sequentially on a background thread; members show a
/// progress placeholder until the digest verifies.
/// Cancelling the picker changes nothing.
fn insert_image(state: &Arc<AppState>, weak: &Weak<AppWindow>) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let state = state.clone();
    let weak = weak.clone();
    std::thread::spawn(move || {
        let bn = is_bn(&state);
        let outcome = (|| -> Result<Option<String>, String> {
            let dialog = robius_file_picker::FileDialog::new()
                .add_filter("Image", &["png", "jpg", "jpeg", "gif", "webp"]);
            let local = run_picker_blocking(|tx| {
                dialog.pick_file(move |result| {
                    let _ = tx.send(local_file_from_picked(result));
                })
            })
            .map_err(|e| {
                if bn {
                    format!("ছবি খোলা যায়নি: {e}")
                } else {
                    format!("Could not open an image: {e}")
                }
            })?;
            let Some(local) = local else {
                return Ok(None);
            };
            let raw = std::fs::read(local.path()).map_err(|e| {
                if bn {
                    format!("ছবি পড়া যায়নি: {e}")
                } else {
                    format!("Could not read the image: {e}")
                }
            })?;
            // Metadata strip is not optional here and
            // failure refuses the insert: the alternative
            // is broadcasting EXIF (possibly GPS) to every
            // member's persistent board.
            let stripped = aether_media::strip_media_metadata(&raw).map_err(|e| {
                if bn {
                    format!("ছবির মেটাডেটা সরানো যায়নি, তাই ছবি যোগ হয়নি: {e}")
                } else {
                    format!("Image metadata could not be stripped, so it was not added: {e}")
                }
            })?;
            let bytes: Vec<u8> = stripped.bytes.to_vec();
            let Some(format) = CanvasImageFormat::detect(&bytes) else {
                return Err(if bn {
                    "শুধু PNG, JPEG, GIF বা WebP ছবি যোগ করা যায়।".to_string()
                } else {
                    "Only PNG, JPEG, GIF or WebP images can be added.".to_string()
                });
            };
            // Verify decodable + oriented dimensions before
            // anything is sent: a corrupt file never becomes
            // a board-wide placeholder. Decode allocation is
            // bounded (anti-DoS safety, not a size cap: the
            // file itself may be any size).
            let (pixel_width, pixel_height) = {
                let mut reader = image::ImageReader::new(std::io::Cursor::new(&bytes))
                    .with_guessed_format()
                    .map_err(|e| e.to_string())?;
                let mut limits = image::Limits::default();
                limits.max_alloc = Some(256 * 1024 * 1024);
                reader.limits(limits);
                let decoded = reader.decode().map_err(|e| {
                    if bn {
                        format!("ছবি পড়া যায়নি: {e}")
                    } else {
                        format!("The image could not be read: {e}")
                    }
                })?;
                let (w, h) = (decoded.width(), decoded.height());
                match aether_media::exif_orientation(&bytes) {
                    Some(5..=8) => (h, w),
                    _ => (w, h),
                }
            };
            let (start, end) = image_placement(pixel_width, pixel_height);
            let image_id = Uuid::new_v4();
            let ops: Vec<CanvasOp> = {
                let _guard = BOOK_LOCK.lock();
                let mut book = load_book(&state);
                let epoch = book.board(conversation_id).map_or(0, |board| board.epoch);
                let ops = image_ops(
                    conversation_id,
                    image_id,
                    &state.local_peer_id,
                    epoch,
                    format,
                    start,
                    end,
                    &bytes,
                    now_millis(),
                );
                for op in &ops {
                    book.apply(&state.local_peer_id, op);
                }
                save_book(&state, &book);
                ops
            };
            select_only(None, None, Some(image_id), None);
            let piece_count = ops.len();
            for op in &ops {
                fan_out_op(&state, op);
            }
            Ok(Some(if bn {
                format!("ছবি যোগ হয়েছে ({piece_count}টি অংশে পাঠানো হয়েছে)। সরাতে Move টুল ব্যবহার করুন।")
            } else {
                format!(
                    "Image added (sent in {piece_count} pieces). Use the Move tool to place it."
                )
            }))
        })();
        let _ = slint::invoke_from_event_loop(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let open = OPEN_BOARD.lock().ok().and_then(|guard| *guard);
            if open != Some(conversation_id) {
                return;
            }
            match outcome {
                Ok(Some(status)) => {
                    paint(&app, &state, conversation_id);
                    app.set_canvas_status(SharedString::from(status));
                }
                Ok(None) => {}
                Err(status) => {
                    app.set_canvas_status(SharedString::from(status));
                }
            }
        });
    });
}

/// Wire the whiteboard callbacks.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_open_whiteboard(move || {
        if let Some(app) = weak.upgrade() {
            open_board(&app, &state_clone);
        }
    });

    let weak: Weak<AppWindow> = app.as_weak();
    app.on_close_whiteboard(move || {
        if let Ok(mut open) = OPEN_BOARD.lock() {
            *open = None;
        }
        if let Ok(mut current) = CURRENT_STROKE.lock() {
            current.clear();
        }
        select_only(None, None, None, None);
        if let Ok(mut drag) = SHAPE_MOVE_DRAG.lock() {
            *drag = None;
        }
        if let Ok(mut drag) = IMAGE_MOVE_DRAG.lock() {
            *drag = None;
        }
        if let Ok(mut drag) = STROKE_MOVE_DRAG.lock() {
            *drag = None;
        }
        if let Ok(mut drag) = LABEL_DRAG.lock() {
            *drag = None;
        }
        if let Ok(mut drag) = SHAPE_DRAG.lock() {
            *drag = None;
        }
        if let Some(app) = weak.upgrade() {
            app.set_canvas_visible(false);
            app.set_canvas_preview(SharedString::default());
        }
    });

    // Pointer points arrive in board pixels; normalise,
    // distance-gate, and update the live preview path.
    let weak: Weak<AppWindow> = app.as_weak();
    app.on_canvas_point(move |x, y, board_width, board_height| {
        if board_width <= 0.0 || board_height <= 0.0 {
            return;
        }
        #[expect(clippy::cast_possible_truncation)]
        let point = clamp_point(
            (x / board_width * 10_000.0) as i32,
            (y / board_height * 10_000.0) as i32,
        );
        let preview = {
            let Ok(mut current) = CURRENT_STROKE.lock() else {
                return;
            };
            let far_enough = current.last().is_none_or(|last| {
                let dx = i64::from(point[0] - last[0]);
                let dy = i64::from(point[1] - last[1]);
                let min = i64::from(MIN_POINT_DISTANCE);
                dx * dx + dy * dy >= min * min
            });
            if !far_enough {
                return;
            }
            current.push(point);
            let mut commands = String::new();
            for (index, [px, py]) in current.iter().enumerate() {
                if index == 0 {
                    let _ = write!(commands, "M {px} {py}");
                } else {
                    let _ = write!(commands, " L {px} {py}");
                }
            }
            commands
        };
        if let Some(app) = weak.upgrade() {
            app.set_canvas_preview(SharedString::from(preview));
        }
    });

    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_stroke_end(move |color_index, width_index| {
        if let Some(app) = weak.upgrade() {
            finish_stroke(&app, &state_clone, color_index, width_index);
        }
    });

    // Text tool: tap places the typed label there.
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_text_place(
        move |text, color_index, size_index, x, y, board_width, board_height| {
            if let Some(app) = weak.upgrade() {
                place_text(
                    &app,
                    &state_clone,
                    text.as_str(),
                    color_index,
                    size_index,
                    x,
                    y,
                    board_width,
                    board_height,
                );
            }
        },
    );

    // Move tool: drag our own label; resize buttons step it.
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_label_drag(move |phase, x, y, board_width, board_height| {
        if let Some(app) = weak.upgrade() {
            label_drag(&app, &state_clone, phase, x, y, board_width, board_height);
        }
    });
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_label_resize(move |direction| {
        if let Some(app) = weak.upgrade() {
            label_resize(&app, &state_clone, direction);
        }
    });
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_z_order(move |direction| {
        if let Some(app) = weak.upgrade() {
            z_order(&app, &state_clone, direction);
        }
    });
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_rotate(move |direction| {
        if let Some(app) = weak.upgrade() {
            rotate_item(&app, &state_clone, direction);
        }
    });
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_crop(move |direction| {
        if let Some(app) = weak.upgrade() {
            crop_item(&app, &state_clone, direction);
        }
    });
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_crop_aspect(move |preset| {
        if let Some(app) = weak.upgrade() {
            crop_aspect_item(&app, &state_clone, preset);
        }
    });
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_crop_drag(move |handle, phase, x, y, board_width, board_height| {
        if let Some(app) = weak.upgrade() {
            crop_drag(
                &app,
                &state_clone,
                handle,
                phase,
                x,
                y,
                board_width,
                board_height,
            );
        }
    });

    // Shapes tool: drag places line/rect/ellipse/arrow/triangle.
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_shape_drag(
        move |phase, kind, filled, color, width, x, y, board_width, board_height| {
            if let Some(app) = weak.upgrade() {
                shape_drag(
                    &app,
                    &state_clone,
                    phase,
                    kind,
                    filled,
                    color,
                    width,
                    x,
                    y,
                    board_width,
                    board_height,
                );
            }
        },
    );

    // Undo: erase our own most recent stroke, text, shape or image.
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_undo(move || {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            return;
        };
        let stroke_id = load_book(&state_clone)
            .board(conversation_id)
            .and_then(|board| board.last_item_by(&state_clone.local_peer_id));
        let Some(stroke_id) = stroke_id else {
            return;
        };
        let op = CanvasOp::Erase {
            conversation_id,
            stroke_id,
            author: state_clone.local_peer_id.clone(),
        };
        {
            let _guard = BOOK_LOCK.lock();
            let mut book = load_book(&state_clone);
            book.apply(&state_clone.local_peer_id, &op);
            save_book(&state_clone, &book);
        }
        fan_out_op(&state_clone, &op);
        // Undo may have erased the selected item.
        let selected = SELECTED_LABEL
            .lock()
            .ok()
            .and_then(|guard| *guard)
            .or_else(|| SELECTED_SHAPE.lock().ok().and_then(|guard| *guard))
            .or_else(|| SELECTED_IMAGE.lock().ok().and_then(|guard| *guard))
            .or_else(|| SELECTED_STROKE.lock().ok().and_then(|guard| *guard));
        if selected == Some(stroke_id) {
            select_only(None, None, None, None);
        }
        if let Some(app) = weak.upgrade() {
            paint(&app, &state_clone, conversation_id);
        }
    });

    // Clear for everyone: epoch bump (Slint two-tap confirm
    // guards the tap; the op itself is the CRDT clear).
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_clear(move || {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            return;
        };
        let epoch = load_book(&state_clone)
            .board(conversation_id)
            .map_or(1, |board| board.epoch + 1);
        let op = CanvasOp::Clear {
            conversation_id,
            author: state_clone.local_peer_id.clone(),
            epoch,
        };
        {
            let _guard = BOOK_LOCK.lock();
            let mut book = load_book(&state_clone);
            book.apply(&state_clone.local_peer_id, &op);
            save_book(&state_clone, &book);
        }
        fan_out_op(&state_clone, &op);
        select_only(None, None, None, None);
        if let Some(app) = weak.upgrade() {
            paint(&app, &state_clone, conversation_id);
        }
    });

    // Image export row: Save PNG / Share image / Save SVG.
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_export(move |kind| {
        export_board(&state_clone, &weak, kind.as_str());
    });

    // SVG import row: pick a drawing, strokes join the board.
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_import_svg(move || {
        import_svg(&state_clone, &weak);
    });

    // Add image row: pick a photo, it joins the board as
    // the backdrop layer members can annotate over.
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_add_image(move || {
        insert_image(&state_clone, &weak);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_placement_fits_centred_with_aspect() {
        // Landscape 4:3 fits 6000 wide, centred.
        assert_eq!(image_placement(4000, 3000), ([2000, 2750], [8000, 7250]));
        // Portrait fits 6000 tall.
        assert_eq!(image_placement(3000, 4000), ([2750, 2000], [7250, 8000]));
        // Square and extreme panorama stay on the board.
        assert_eq!(image_placement(100, 100), ([2000, 2000], [8000, 8000]));
        let (start, end) = image_placement(10_000, 10);
        assert!(start[0] >= 0 && end[0] <= 10_000 && end[1] > start[1]);
    }

    #[test]
    fn palette_and_widths_match_slint_chips() {
        // The Slint chips hardcode these colours/widths by
        // index; keep both sides in sync.
        assert_eq!(PALETTE.len(), 6);
        assert_eq!(WIDTHS, [30, 60, 130]);
        assert_eq!(TEXT_SIZES, [260, 420, 700]);
        assert_eq!(PALETTE[1], 0x2C_6BED);
    }
}
