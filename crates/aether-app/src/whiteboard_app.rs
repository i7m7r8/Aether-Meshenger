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

use std::sync::{Arc, Mutex};

use slint::{ModelRc, SharedString, VecModel, Weak};
use tracing::warn;
use uuid::Uuid;

use aether_messaging::envelope::{CustomFrame, Envelope};
use aether_messaging::whiteboard::{
    CANVAS_TEXT_SIZE_MAX, CANVAS_TEXT_SIZE_MIN, CanvasBook, CanvasOp, CanvasOutcome, CanvasPoint,
    CanvasShapeKind, canvas_shape_geometry_ok, canvas_text_char_ok, clamp_point, segment_ops,
    shape_op, shape_path_commands, simplify_points, text_ops, text_transform_op,
};

use crate::{
    AppState, AppWindow, CanvasStrokeItem, CanvasTextItem, conversation_members, fan_out_envelope,
    is_bn, local_file_from_picked, now_millis, open_conversation_id, run_picker_blocking,
    send_envelope_to_peer,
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
/// Label selected with the move tool, if any.
static SELECTED_LABEL: Mutex<Option<Uuid>> = Mutex::new(None);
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
    fan_out_envelope(state, op.conversation_id(), &envelope);
}

/// Paint the board for `conversation_id` into the overlay.
fn paint(app: &AppWindow, state: &AppState, conversation_id: Uuid) {
    let book = load_book(state);
    let bn = is_bn(state);
    let (items, text_items, status) = match book.board(conversation_id) {
        Some(board) => {
            let strokes = board.ordered_strokes();
            let texts = board.ordered_texts();
            let shapes = board.ordered_shapes();
            let authors: std::collections::BTreeSet<&str> = strokes
                .iter()
                .map(|stroke| stroke.author.as_str())
                .chain(texts.iter().map(|text| text.author.as_str()))
                .chain(shapes.iter().map(|shape| shape.author.as_str()))
                .collect();
            // Strokes and shapes share the Path item (shape
            // outline is path commands too); `filled` paints
            // a closed shape's area. Render order interleaves
            // by placement time across both.
            let mut timed: Vec<(u64, CanvasStrokeItem)> = strokes
                .iter()
                .map(|stroke| {
                    (
                        stroke.started_millis,
                        CanvasStrokeItem {
                            commands: SharedString::from(stroke.path_commands()),
                            color: slint::Color::from_rgb_u8(
                                u8::try_from((stroke.color >> 16) & 0xFF).unwrap_or(0),
                                u8::try_from((stroke.color >> 8) & 0xFF).unwrap_or(0),
                                u8::try_from(stroke.color & 0xFF).unwrap_or(0),
                            ),
                            width: f32::from(u16::try_from(stroke.width).unwrap_or(u16::MAX)),
                            filled: false,
                        },
                    )
                })
                .chain(shapes.iter().map(|shape| {
                    (
                        shape.started_millis,
                        CanvasStrokeItem {
                            commands: SharedString::from(shape.path_commands()),
                            color: slint::Color::from_rgb_u8(
                                u8::try_from((shape.color >> 16) & 0xFF).unwrap_or(0),
                                u8::try_from((shape.color >> 8) & 0xFF).unwrap_or(0),
                                u8::try_from(shape.color & 0xFF).unwrap_or(0),
                            ),
                            width: f32::from(u16::try_from(shape.width).unwrap_or(u16::MAX)),
                            filled: shape.filled && shape.kind.is_closed(),
                        },
                    )
                }))
                .collect();
            timed.sort_by_key(|(started, _)| *started);
            let items: Vec<CanvasStrokeItem> = timed.into_iter().map(|(_, item)| item).collect();
            let selected = SELECTED_LABEL.lock().ok().and_then(|guard| *guard);
            let drag = LABEL_DRAG.lock().ok().and_then(|guard| *guard);
            let text_items: Vec<CanvasTextItem> = texts
                .iter()
                .map(|text| {
                    let position = match drag {
                        Some(drag) if drag.id == text.id => drag.position,
                        _ => text.position,
                    };
                    CanvasTextItem {
                        text: SharedString::from(text.text()),
                        color: slint::Color::from_rgb_u8(
                            u8::try_from((text.color >> 16) & 0xFF).unwrap_or(0),
                            u8::try_from((text.color >> 8) & 0xFF).unwrap_or(0),
                            u8::try_from(text.color & 0xFF).unwrap_or(0),
                        ),
                        x: f32::from(u16::try_from(position[0]).unwrap_or(0)),
                        y: f32::from(u16::try_from(position[1]).unwrap_or(0)),
                        size: f32::from(u16::try_from(text.size).unwrap_or(u16::MAX)),
                        selected: selected == Some(text.id),
                    }
                })
                .collect();
            let status = if bn {
                format!(
                    "{}টি স্ট্রোক · {}টি লেখা · {}টি আকৃতি · {} জন এঁকেছেন",
                    strokes.len(),
                    texts.len(),
                    shapes.len(),
                    authors.len()
                )
            } else {
                format!(
                    "{} strokes · {} texts · {} shapes · {} people drew",
                    strokes.len(),
                    texts.len(),
                    shapes.len(),
                    authors.len()
                )
            };
            (items, text_items, status)
        }
        None => (
            Vec::new(),
            Vec::new(),
            if bn {
                "এখনো কিছু আঁকা হয়নি — আঁকা শুরু করুন".to_string()
            } else {
                "Nothing drawn yet — start drawing".to_string()
            },
        ),
    };
    app.set_canvas_strokes(ModelRc::new(VecModel::from(items)));
    app.set_canvas_texts(ModelRc::new(VecModel::from(text_items)));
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
    if let Ok(mut selected) = SELECTED_LABEL.lock() {
        *selected = None;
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
#[allow(clippy::too_many_arguments)]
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
    #[allow(clippy::cast_possible_truncation)]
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
    if let Ok(mut selected) = SELECTED_LABEL.lock() {
        *selected = Some(text_id);
    }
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
    #[allow(clippy::cast_possible_truncation)]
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

/// Move tool pointer phases (0 down, 1 move, 2 up/cancel).
/// Down selects our nearest label (only the author moves a
/// label — same rule as erase); move previews locally;
/// up fans exactly one transform op out.
#[allow(clippy::too_many_arguments)]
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
            let hit = book.board(conversation_id).and_then(|board| {
                board
                    .ordered_texts()
                    .into_iter()
                    .filter(|text| text.author == state.local_peer_id)
                    .map(|text| {
                        // Approximate label box: ~0.6em per
                        // char on the longest line, 1.2em
                        // per line. Hit-testing only.
                        let label = text.text();
                        let lines = label.lines().count().max(1);
                        let chars = label
                            .lines()
                            .map(|line| line.chars().count())
                            .max()
                            .unwrap_or(1);
                        let width =
                            i64::from(text.size) * 3 * i64::try_from(chars).unwrap_or(1) / 5;
                        let height =
                            i64::from(text.size) * 6 * i64::try_from(lines).unwrap_or(1) / 5;
                        let dx = (i64::from(text.position[0]) - i64::from(tap[0]))
                            .max(i64::from(tap[0]) - i64::from(text.position[0]) - width)
                            .max(0);
                        let dy = (i64::from(text.position[1]) - i64::from(tap[1]))
                            .max(i64::from(tap[1]) - i64::from(text.position[1]) - height)
                            .max(0);
                        (dx * dx + dy * dy, text.id, text.position)
                    })
                    .min_by_key(|(distance, _, _)| *distance)
                    .filter(|(distance, _, _)| *distance <= 1500 * 1500)
            });
            match hit {
                Some((_, id, position)) => {
                    if let Ok(mut selected) = SELECTED_LABEL.lock() {
                        *selected = Some(id);
                    }
                    if let Ok(mut drag) = LABEL_DRAG.lock() {
                        *drag = Some(LabelDrag {
                            id,
                            grab: [tap[0] - position[0], tap[1] - position[1]],
                            position,
                            moved: false,
                        });
                    }
                    paint(app, state, conversation_id);
                }
                None => {
                    app.set_canvas_status(SharedString::from(if bn {
                        "নিজের লেখায় চাপ দিয়ে টেনে সরান।"
                    } else {
                        "Tap your own text label and drag to move it."
                    }));
                }
            }
        }
        1 => {
            let changed = LABEL_DRAG.lock().ok().and_then(|mut guard| {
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
            if changed.is_some() {
                paint(app, state, conversation_id);
            }
        }
        _ => {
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

/// Resize the selected (or our most recent) label by a
/// 5/4 step up or 4/5 step down, clamped to the board's
/// physical size bounds; one transform op per tap.
fn label_resize(app: &AppWindow, state: &Arc<AppState>, direction: i32) {
    let Some(conversation_id) = open_conversation_id(state) else {
        return;
    };
    let bn = is_bn(state);
    let book = load_book(state);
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
            "আগে নিজের একটি লেখা বসান, তারপর আকার বদলান।"
        } else {
            "Place your own text label first, then resize it."
        }));
        return;
    };
    if let Ok(mut selected) = SELECTED_LABEL.lock() {
        *selected = Some(id);
    }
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
#[allow(clippy::too_many_arguments)]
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
            let op = shape_op(
                conversation_id,
                Uuid::new_v4(),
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

/// Wire the whiteboard callbacks.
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
        if let Ok(mut selected) = SELECTED_LABEL.lock() {
            *selected = None;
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
        #[allow(clippy::cast_possible_truncation)]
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
                    commands.push_str(&format!("M {px} {py}"));
                } else {
                    commands.push_str(&format!(" L {px} {py}"));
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

    // Undo: erase our own most recent stroke, text or shape.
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
