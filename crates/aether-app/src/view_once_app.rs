//! View-once media, app layer (Signal-style).
//!
//! The composer attach tray has a "View once" toggle: the
//! next photo/video sent is registered in the encrypted
//! [`ViewOnceBook`], flagged in the sealed file header, and
//! the recipient can open it exactly once. Opening burns the
//! downloaded file and sends the sender an opened receipt;
//! the sender's bubble then shows "Opened". Neither side
//! gets a thumbnail, the gallery never lists it, and the
//! sender cannot open their own copy.
//!
//! Honest limit (also in the UI note): view-once cannot stop
//! a screenshot or a modified client. It stops casual
//! re-opening, forwarding from inside the app, and media
//! lingering in the chat — nothing more is claimed.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use aether_messaging::envelope::CustomFrame;
use aether_messaging::view_once::{
    ViewOnceBook, ViewOnceEntry, ViewOnceOpenedFrame, ViewOnceState, view_once_eligible,
};
use slint::{ComponentHandle, Weak};
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::{AppState, AppWindow, NodeRequest, now_millis, refresh_messages, show_error, tr};

const APP_STATE_VIEW_ONCE_BOOK: &str = "view_once_book";

/// Composer toggle: the next eligible media send is view-once.
/// Consumed by that send, Signal-style (never sticky).
static VIEW_ONCE_NEXT: AtomicBool = AtomicBool::new(false);

/// In-memory book, loaded once from the encrypted store.
static BOOK: Mutex<Option<ViewOnceBook>> = Mutex::new(None);

fn locked_book(state: &AppState) -> std::sync::MutexGuard<'static, Option<ViewOnceBook>> {
    let mut guard = BOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.is_none() {
        *guard = Some(
            state
                .store
                .get_app_state(APP_STATE_VIEW_ONCE_BOOK)
                .ok()
                .flatten()
                .unwrap_or_default(),
        );
    }
    guard
}

fn with_book<R>(state: &AppState, f: impl FnOnce(&mut ViewOnceBook) -> R) -> R {
    let mut guard = locked_book(state);
    let book = guard.as_mut().expect("book just loaded");
    let result = f(book);
    if let Err(e) = state.store.put_app_state(APP_STATE_VIEW_ONCE_BOOK, book) {
        warn!("view-once book could not be persisted: {e}");
    }
    result
}

/// Read-only book access: no store write. The bubble hint
/// and thumbnail gate run per message row on every refresh,
/// so they must never persist the book just to look at it.
fn with_book_read<R>(state: &AppState, f: impl FnOnce(&ViewOnceBook) -> R) -> R {
    let guard = locked_book(state);
    f(guard.as_ref().expect("book just loaded"))
}

/// Set/clear the composer view-once toggle.
pub fn set_view_once_next(on: bool) {
    VIEW_ONCE_NEXT.store(on, Ordering::Relaxed);
}

/// Whether the toggle is currently armed (UI sync).
pub fn armed() -> bool {
    VIEW_ONCE_NEXT.load(Ordering::Relaxed)
}

/// Peek: would a send of `kind` be view-once? Does not
/// consume — the send path consumes only once the send is
/// known-valid, so a rejected file keeps the intent armed.
pub fn armed_for(kind: &str) -> bool {
    view_once_eligible(kind) && armed()
}

/// Consume the toggle for one media send. Only photo/video
/// consume it; other kinds leave it armed and send normally.
pub fn take_view_once_for(kind: &str) -> bool {
    view_once_eligible(kind) && VIEW_ONCE_NEXT.swap(false, Ordering::Relaxed)
}

/// Register an outgoing view-once message (sender side).
pub fn register_outgoing(
    state: &AppState,
    message_id: &str,
    conversation_id: Uuid,
    media_id: Option<String>,
) {
    with_book(state, |book| {
        book.register(
            message_id,
            ViewOnceEntry {
                conversation_id: conversation_id.to_string(),
                sender_id: state.local_peer_id.clone(),
                media_id,
                outgoing: true,
                state: ViewOnceState::Unopened,
            },
        );
    });
}

/// Register an incoming view-once message (recipient side).
pub fn register_incoming(
    state: &AppState,
    message_id: &str,
    conversation_id: &str,
    sender_id: &str,
    media_id: Option<String>,
) {
    with_book(state, |book| {
        book.register(
            message_id,
            ViewOnceEntry {
                conversation_id: conversation_id.to_string(),
                sender_id: sender_id.to_string(),
                media_id,
                outgoing: false,
                state: ViewOnceState::Unopened,
            },
        );
    });
}

/// Bubble hint for a view-once message ("View once" /
/// "Opened"), or `None` for ordinary messages. Reuses the
/// expiry-hint line so no Slint struct change is needed.
pub fn hint_for(state: &AppState, message_id: &str) -> Option<String> {
    with_book_read(state, |book| {
        book.entry(message_id).map(|entry| match entry.state {
            ViewOnceState::Unopened => tr(state, "View once", "একবার দেখা যাবে").to_string(),
            ViewOnceState::Opened { .. } => tr(state, "Opened", "খোলা হয়েছে").to_string(),
        })
    })
}

/// Whether the bubble may show a thumbnail. View-once never
/// does — a preview would defeat the point.
pub fn suppress_thumbnail(state: &AppState, message_id: &str) -> bool {
    with_book_read(state, |book| book.is_view_once(message_id))
}

/// What opening a message means for view-once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenGate {
    /// Ordinary message: open normally.
    Normal,
    /// Incoming view-once, first open: show it, then burn.
    BurnAfterOpen,
    /// Already opened (or our own copy): refuse, honestly.
    Refuse,
}

/// Gate the media viewer for one message.
pub fn open_gate(state: &AppState, message_id: &str) -> OpenGate {
    with_book_read(state, |book| {
        if !book.is_view_once(message_id) {
            OpenGate::Normal
        } else if book.can_open(message_id) {
            OpenGate::BurnAfterOpen
        } else {
            OpenGate::Refuse
        }
    })
}

/// Burn a view-once message after its one open: delete the
/// downloaded file (only under the app data directory — a
/// sender's original elsewhere is never touched), clear the
/// media path, mark opened, and send the sender the receipt.
/// Returns `false` when it was not openable.
pub fn burn_after_open(state: &Arc<AppState>, message_id: &str) -> bool {
    let receipt = with_book(state, |book| book.mark_opened(message_id, now_millis()));
    let Some(receipt) = receipt else {
        return false;
    };
    if let Ok(Some(message)) = state.store.get_message(message_id) {
        if let Some(media_id) = message.media_id.as_deref()
            && let Ok(Some(mut media)) = state.store.get_media(media_id)
        {
            if let Some(path) = media.local_path.take() {
                remove_under_data_dir(state, &path);
            }
            let _ = state.store.put_media(&media);
        }
        // The bubble becomes a tombstone label, not a preview:
        // body keeps only the kind word, never the file name.
        let mut record = message;
        record.body.zeroize();
        record.body.clone_from(&record.kind);
        let _ = state.store.put_message(&record);
    }
    send_receipt(state, &receipt);
    true
}

/// Delete a file only when it lives under the app data
/// directory (downloads). Anything else is left alone.
pub fn remove_under_data_dir(state: &AppState, path: &str) {
    let path = PathBuf::from(path);
    if under_data_dir(state, &path) {
        let _ = std::fs::remove_file(&path);
    }
}

/// Whether a path is inside the app data directory.
#[must_use]
pub fn under_data_dir(state: &AppState, path: &Path) -> bool {
    path.starts_with(&state.data_dir)
}

fn send_receipt(state: &AppState, receipt: &ViewOnceOpenedFrame) {
    let Ok(Some(message)) = state.store.get_message(&receipt.message_id.to_string()) else {
        return;
    };
    let sender = message.sender_id.clone();
    let Ok(frame) = receipt.to_custom_frame() else {
        return;
    };
    // Every known device of the sender: the burn must
    // land on the tablet copy too, not only the phone.
    let mut queued_any = false;
    for device in crate::linked_devices_app::peer_device_ids(state, &sender) {
        if let Some(addr) = state.peer_addr(&device)
            && state
                .node_tx
                .try_send(NodeRequest::SendCustom {
                    addr,
                    conversation_id: receipt.conversation_id,
                    frame: frame.clone(),
                })
                .is_ok()
        {
            queued_any = true;
        }
    }
    if !queued_any {
        warn!("view-once receipt for {sender}: no device reachable yet");
    }
}

/// Handle an incoming view-once frame. `peer` is the
/// authenticated ratchet sender; forged receipts are dropped
/// by the book's own checks. Returns `true` when consumed.
pub fn handle_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &CustomFrame,
) -> bool {
    let Ok(Some(frame)) = ViewOnceOpenedFrame::from_custom_frame(custom) else {
        return false;
    };
    // Only a participant of the message's conversation may
    // report it opened: the book alone cannot tell the real
    // recipient from any other peer who learned the message
    // id, and a forged receipt would burn our copy.
    let canonical = state.session.canonical_identity(peer);
    let participant =
        crate::conversation_record(state, frame.conversation_id).is_some_and(|record| {
            record
                .members
                .iter()
                .any(|member| member == peer || member == &canonical)
        });
    if !participant {
        warn!("view-once receipt from non-participant {peer} dropped");
        return true;
    }
    let changed = with_book(state, |book| {
        book.apply_opened_receipt(peer, &state.local_peer_id, &frame)
    });
    if changed {
        // Our copy burns too: Signal keeps no viewable sender
        // copy once the recipient has opened it.
        if let Ok(Some(message)) = state.store.get_message(&frame.message_id.to_string())
            && let Some(media_id) = message.media_id.as_deref()
            && let Ok(Some(mut media)) = state.store.get_media(media_id)
        {
            if let Some(path) = media.local_path.take() {
                remove_under_data_dir(state, &path);
            }
            let _ = state.store.put_media(&media);
        }
        let weak = weak.clone();
        let state_clone = state.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = weak.upgrade() {
                refresh_messages(&app, &state_clone);
            }
        });
    }
    true
}

/// Wire the composer toggle callback.
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_set_view_once_next(move |on| {
        // Capability gate: a peer known not to support
        // view-once would receive a plain photo while the
        // sender believes it is protected — refuse to arm
        // instead of pretending. Unknown peers keep baseline
        // behaviour with the honest note below.
        if on
            && let Some(peer) = crate::open_conversation_id(&state_clone)
                .and_then(|id| state_clone.session.peer_of_conversation(id).ok())
                && crate::capabilities_app::gate(&state_clone, &peer, "view_once")
                    == aether_messaging::capabilities::CapabilityGate::Unsupported
                {
                    set_view_once_next(false);
                    if let Some(app) = weak.upgrade() {
                        app.set_view_once_next(false);
                    }
                    show_error(
                        &weak,
                        tr(
                            &state_clone,
                            "This contact's app version does not support view once — not armed.",
                            "এই যোগাযোগের অ্যাপ সংস্করণে একবার-দেখা নেই — চালু হয়নি।",
                        ),
                    );
                    return;
                }
        set_view_once_next(on);
        if on {
            show_error(
                &weak,
                tr(
                    &state_clone,
                    "View once: the next photo or video can be opened once. Screenshots cannot be stopped.",
                    "একবার দেখা: পরের ছবি/ভিডিও একবারই খোলা যাবে। স্ক্রিনশট আটকানো যায় না।",
                ),
            );
        }
    });
    app.set_view_once_next(false);
}
