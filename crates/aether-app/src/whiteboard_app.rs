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
//! requester only.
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
    CanvasBook, CanvasOp, CanvasOutcome, CanvasPoint, clamp_point, segment_ops, simplify_points,
};

use crate::{
    AppState, AppWindow, CanvasStrokeItem, conversation_members, fan_out_envelope, is_bn,
    now_millis, open_conversation_id, send_envelope_to_peer,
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
/// Palette shared with the Slint colour chips, by index.
const PALETTE: [u32; 6] = [
    0x11_1822, 0x2C_6BED, 0x00_D0_9C, 0xE5_39_35, 0xFB_8C_00, 0x8E_24_AA,
];
/// Width choices shared with the Slint width chips, by
/// index, in normalised units.
const WIDTHS: [u32; 3] = [30, 60, 130];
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
    let (items, status) = match book.board(conversation_id) {
        Some(board) => {
            let strokes = board.ordered_strokes();
            let authors: std::collections::BTreeSet<&str> = strokes
                .iter()
                .map(|stroke| stroke.author.as_str())
                .collect();
            let items: Vec<CanvasStrokeItem> = strokes
                .iter()
                .map(|stroke| CanvasStrokeItem {
                    commands: SharedString::from(stroke.path_commands()),
                    color: slint::Color::from_rgb_u8(
                        u8::try_from((stroke.color >> 16) & 0xFF).unwrap_or(0),
                        u8::try_from((stroke.color >> 8) & 0xFF).unwrap_or(0),
                        u8::try_from(stroke.color & 0xFF).unwrap_or(0),
                    ),
                    width: f32::from(u16::try_from(stroke.width).unwrap_or(u16::MAX)),
                })
                .collect();
            let status = if bn {
                format!("{}টি স্ট্রোক · {} জন এঁকেছেন", strokes.len(), authors.len())
            } else {
                format!("{} strokes · {} people drew", strokes.len(), authors.len())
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
    app.set_canvas_strokes(ModelRc::new(VecModel::from(items)));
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
            // Answer the requester only, with our full board.
            let book = load_book(state);
            if let Some(board) = book.board(conversation_id) {
                let snapshot = board.snapshot_op(conversation_id, &state.local_peer_id);
                if let Ok(custom) = snapshot.to_custom_frame() {
                    let envelope =
                        Envelope::for_custom(state.local_peer_id.clone(), conversation_id, custom);
                    send_envelope_to_peer(state, peer, &envelope);
                }
            }
        }
        CanvasOutcome::SegmentApplied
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

    // Undo: erase our own most recent stroke.
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_canvas_undo(move || {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            return;
        };
        let stroke_id = load_book(&state_clone)
            .board(conversation_id)
            .and_then(|board| board.last_stroke_by(&state_clone.local_peer_id));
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
        assert_eq!(PALETTE[1], 0x2C_6BED);
    }
}
