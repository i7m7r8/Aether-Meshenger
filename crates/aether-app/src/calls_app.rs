//! Calls tab + call history app wiring (Signal style).
//!
//! Core record book lives in `aether_messaging::call_history`;
//! this module persists it in the encrypted store
//! (`app_state` blob — who called whom never sits in a
//! plaintext side file), tracks each live call from dial /
//! first ring to however it ends, and drives the Calls tab:
//! All / Missed filter, red missed rows, unseen-missed badge
//! on the tab, call-back (audio / video) and clear history.
//!
//! Every exit path finishes the live entry exactly once
//! (the book also dedupes by call id): local hangup, peer
//! hangup, decline, ring timeout, setup failure, busy
//! auto-decline, group invite / accept / decline / leave.
//! A call that connected records its real duration; a call
//! that never connected records why, never a fake duration.

use std::collections::HashMap;
use std::sync::Arc;

use aether_media::{GroupCallKind, MediaKind};
use aether_messaging::call_history::{
    CallEndReason, CallHistoryBook, CallOutcome, CallRecord, HistoryDirection, HistoryMedia,
    derive_outcome,
};
use slint::{ModelRc, SharedString, VecModel};
use tracing::warn;
use uuid::Uuid;

use crate::{
    AppState, AppWindow, CallHistoryItem, avatar_index, clear_error, clear_unread,
    conversation_record, date_label_for, display_name_for, format_call_duration, format_time,
    is_bn, now_millis, open_direct_chat, peer_initial, refresh_chats, refresh_messages,
    run_in_background, show_error, start_audio_call, start_call, sync_call_ui, tr,
};

/// App-state key in the encrypted store.
const APP_STATE_CALL_HISTORY: &str = "call_history";

/// One call in progress, from dial / first ring until an
/// exit path finishes it into the book.
#[derive(Clone, Debug)]
struct LiveCall {
    peer_id: String,
    display_name: String,
    group_id: Option<Uuid>,
    direction: HistoryDirection,
    media: HistoryMedia,
    started_millis: u64,
    connected_millis: Option<u64>,
    /// The call was answered (we accepted, or the peer
    /// answered ours) even if media never connected: that
    /// is a completed call with a short/zero duration, not
    /// a missed / no-answer one.
    answered: bool,
}

/// History book + live calls, held in `AppState`.
#[derive(Debug, Default)]
pub struct CallHistoryState {
    book: CallHistoryBook,
    live: HashMap<Uuid, LiveCall>,
}

/// Load the history book from the encrypted store.
/// Missing/corrupt starts empty — history is a convenience
/// list, never worth failing startup over.
pub fn load_call_history(store: &aether_store::Store) -> CallHistoryState {
    let book: CallHistoryBook = store
        .get_app_state(APP_STATE_CALL_HISTORY)
        .ok()
        .flatten()
        .unwrap_or_default();
    CallHistoryState {
        book,
        live: HashMap::new(),
    }
}

fn save_book(state: &AppState) {
    if let Ok(history) = state.call_history.lock() {
        if let Err(e) = state
            .store
            .put_app_state(APP_STATE_CALL_HISTORY, &history.book)
        {
            warn!("could not save call history: {e}");
        }
    }
}

/// History media kind from the 1:1 media kind.
#[must_use]
pub fn history_media(kind: MediaKind) -> HistoryMedia {
    match kind {
        MediaKind::Audio => HistoryMedia::Audio,
        MediaKind::Video => HistoryMedia::Video,
    }
}

/// History media kind from the group-call kind.
#[must_use]
pub fn history_media_group(kind: GroupCallKind) -> HistoryMedia {
    match kind {
        GroupCallKind::Audio => HistoryMedia::Audio,
        GroupCallKind::Video => HistoryMedia::Video,
    }
}

/// Start tracking a live call. A second begin for the same
/// id (ICE restart, re-offer) keeps the original start
/// time and connected/answered facts.
pub fn begin(
    state: &AppState,
    id: Uuid,
    peer_id: &str,
    display_name: &str,
    group_id: Option<Uuid>,
    direction: HistoryDirection,
    media: HistoryMedia,
) {
    if let Ok(mut history) = state.call_history.lock() {
        history.live.entry(id).or_insert_with(|| LiveCall {
            peer_id: peer_id.to_string(),
            display_name: display_name.to_string(),
            group_id,
            direction,
            media,
            started_millis: now_millis(),
            connected_millis: None,
            answered: false,
        });
    }
}

/// Start tracking an incoming 1:1 call offer. Any other
/// still-ringing incoming 1:1 entry is finished as missed
/// first (a newer offer supersedes the pending one in the
/// app, so the older caller really was never answered).
pub fn begin_incoming(state: &AppState, peer_id: &str, media: HistoryMedia) {
    let superseded: Vec<Uuid> = state
        .call_history
        .lock()
        .map(|history| {
            history
                .live
                .iter()
                .filter(|(_, live)| {
                    live.direction == HistoryDirection::Incoming
                        && live.group_id.is_none()
                        && live.peer_id != peer_id
                        && !live.answered
                })
                .map(|(id, _)| *id)
                .collect()
        })
        .unwrap_or_default();
    for id in superseded {
        finish(state, id, CallEndReason::PeerHangup);
    }
    // Re-offer from the same peer keeps the original entry.
    let existing = state.call_history.lock().is_ok_and(|history| {
        history.live.values().any(|live| {
            live.direction == HistoryDirection::Incoming
                && live.group_id.is_none()
                && live.peer_id == peer_id
        })
    });
    if !existing {
        begin(
            state,
            Uuid::now_v7(),
            peer_id,
            &display_name_for(state, peer_id),
            None,
            HistoryDirection::Incoming,
            media,
        );
    }
}

/// The call with this peer was answered (either side).
pub fn note_answered(state: &AppState, peer_id: &str) {
    if let Ok(mut history) = state.call_history.lock() {
        for live in history.live.values_mut() {
            if live.peer_id == peer_id && live.group_id.is_none() {
                live.answered = true;
            }
        }
    }
}

/// Media connected for the 1:1 call with this peer: the
/// duration clock for the history record starts here, the
/// same instant the call screen's clock starts.
pub fn note_connected(state: &AppState, peer_id: &str) {
    if let Ok(mut history) = state.call_history.lock() {
        for live in history.live.values_mut() {
            if live.peer_id == peer_id && live.group_id.is_none() {
                live.answered = true;
                if live.connected_millis.is_none() {
                    live.connected_millis = Some(now_millis());
                }
            }
        }
    }
}

/// A group leg connected: the group call is a real,
/// answered call from here (duration from first leg).
pub fn note_group_connected(state: &AppState) {
    if let Ok(mut history) = state.call_history.lock() {
        for live in history.live.values_mut() {
            if live.group_id.is_some() {
                live.answered = true;
                if live.connected_millis.is_none() {
                    live.connected_millis = Some(now_millis());
                }
            }
        }
    }
}

/// The group invite was accepted by us.
pub fn note_group_answered(state: &AppState, call_id: Uuid) {
    if let Ok(mut history) = state.call_history.lock() {
        if let Some(live) = history.live.get_mut(&call_id) {
            live.answered = true;
        }
    }
}

/// Finish one live call into the book. No-op when the id is
/// unknown or already finished — racing exit paths are
/// expected and harmless.
pub fn finish(state: &AppState, id: Uuid, reason: CallEndReason) {
    {
        let Ok(mut history) = state.call_history.lock() else {
            return;
        };
        let Some(live) = history.live.remove(&id) else {
            return;
        };
        let outcome = if live.answered && live.connected_millis.is_none() {
            // Answered but media never connected: completed
            // with zero duration, not missed / no-answer.
            match reason {
                CallEndReason::SetupFailed => CallOutcome::Failed,
                _ => CallOutcome::Completed,
            }
        } else {
            derive_outcome(live.direction, live.connected_millis.is_some(), reason)
        };
        let record = CallRecord {
            id,
            peer_id: live.peer_id,
            display_name: live.display_name,
            group_id: live.group_id,
            direction: live.direction,
            media: live.media,
            outcome,
            started_millis: live.started_millis,
            connected_millis: live.connected_millis,
            ended_millis: now_millis(),
            seen: outcome != CallOutcome::Missed,
        };
        history.book.record(record);
    }
    save_book(state);
}

/// Finish the live 1:1 call with this peer, if any.
pub fn finish_peer(state: &AppState, peer_id: &str, reason: CallEndReason) {
    let ids: Vec<Uuid> = state
        .call_history
        .lock()
        .map(|history| {
            history
                .live
                .iter()
                .filter(|(_, live)| live.group_id.is_none() && live.peer_id == peer_id)
                .map(|(id, _)| *id)
                .collect()
        })
        .unwrap_or_default();
    for id in ids {
        finish(state, id, reason);
    }
}

/// Finish the live group call, if any.
pub fn finish_group(state: &AppState, reason: CallEndReason) {
    let ids: Vec<Uuid> = state
        .call_history
        .lock()
        .map(|history| {
            history
                .live
                .iter()
                .filter(|(_, live)| live.group_id.is_some())
                .map(|(id, _)| *id)
                .collect()
        })
        .unwrap_or_default();
    for id in ids {
        finish(state, id, reason);
    }
}

/// Record a call that never became live here: an incoming
/// call auto-declined because we were busy. Signal shows
/// it as missed, and so do we.
pub fn record_busy_missed(
    state: &AppState,
    id: Uuid,
    peer_id: &str,
    display_name: &str,
    group_id: Option<Uuid>,
    media: HistoryMedia,
) {
    let now = now_millis();
    if let Ok(mut history) = state.call_history.lock() {
        history.book.record(CallRecord {
            id,
            peer_id: peer_id.to_string(),
            display_name: display_name.to_string(),
            group_id,
            direction: HistoryDirection::Incoming,
            media,
            outcome: CallOutcome::Missed,
            started_millis: now,
            connected_millis: None,
            ended_millis: now,
            seen: false,
        });
    }
    save_book(state);
}

/// Unseen missed count for the Calls tab badge.
#[must_use]
pub fn unseen_missed(state: &AppState) -> i32 {
    state.call_history.lock().map_or(0, |history| {
        i32::try_from(history.book.unseen_missed_count()).unwrap_or(i32::MAX)
    })
}

/// Display name for a record: current contact / group name
/// when it still exists, else the snapshot from call time.
fn record_name(state: &AppState, record: &CallRecord) -> String {
    if let Some(group_id) = record.group_id {
        if let Some(group) = conversation_record(state, group_id) {
            if !group.title.trim().is_empty() {
                return group.title;
            }
        }
    }
    let contact_exists = state
        .store
        .get_contact(&record.peer_id)
        .ok()
        .flatten()
        .is_some();
    if contact_exists {
        return display_name_for(state, &record.peer_id);
    }
    if !record.display_name.trim().is_empty() {
        return record.display_name.clone();
    }
    if record.peer_id.is_empty() {
        return tr(state, "Group call", "গ্রুপ কল").to_string();
    }
    record.peer_id.chars().take(12).collect()
}

/// Signal subtitle line: outcome / direction + media +
/// duration, localised. Examples: "Missed · Video call",
/// "Outgoing · 02:31", "Incoming · Audio call · 1:02:03".
fn subtitle(state: &AppState, record: &CallRecord) -> String {
    let media = match record.media {
        HistoryMedia::Audio => tr(state, "Audio call", "অডিও কল"),
        HistoryMedia::Video => tr(state, "Video call", "ভিডিও কল"),
    };
    let head = match record.outcome {
        CallOutcome::Missed => tr(state, "Missed", "মিসড").to_string(),
        CallOutcome::Declined => tr(state, "Declined", "প্রত্যাখ্যাত").to_string(),
        CallOutcome::NoAnswer => tr(state, "No answer", "উত্তর নেই").to_string(),
        CallOutcome::Failed => tr(state, "Failed", "ব্যর্থ").to_string(),
        CallOutcome::Completed => match record.direction {
            HistoryDirection::Incoming => tr(state, "Incoming", "ইনকামিং").to_string(),
            HistoryDirection::Outgoing => tr(state, "Outgoing", "আউটগোয়িং").to_string(),
        },
    };
    if record.outcome == CallOutcome::Completed {
        format!(
            "{head} · {media} · {}",
            format_call_duration(record.duration_secs())
        )
    } else {
        format!("{head} · {media}")
    }
}

/// "Today · 14:32" / "Yesterday · 09:05" / "12 Dec 2026 ·
/// 14:32", localised day label.
fn time_label(state: &AppState, started_millis: u64) -> String {
    let day = date_label_for(started_millis, None, now_millis(), is_bn(state));
    format!("{day} · {}", format_time(started_millis))
}

/// Refresh the Calls tab model + missed badge from the
/// book, honouring the All / Missed filter property.
pub fn refresh_calls(app: &AppWindow, state: &AppState) {
    let missed_only = app.get_call_filter() == "missed";
    let records: Vec<CallRecord> = state
        .call_history
        .lock()
        .map(|history| {
            history
                .book
                .entries(missed_only)
                .into_iter()
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let items: Vec<CallHistoryItem> = records
        .iter()
        .map(|record| {
            let name = record_name(state, record);
            let seed = if record.peer_id.is_empty() {
                record
                    .group_id
                    .map_or_else(|| name.clone(), |id| id.to_string())
            } else {
                record.peer_id.clone()
            };
            CallHistoryItem {
                id: SharedString::from(record.id.to_string()),
                name: SharedString::from(name.clone()),
                initial: SharedString::from(peer_initial(&name)),
                avatar_index: avatar_index(&seed),
                subtitle: SharedString::from(subtitle(state, record)),
                time_label: SharedString::from(time_label(state, record.started_millis)),
                missed: record.outcome.is_missed(),
                video: record.media == HistoryMedia::Video,
                is_group: record.is_group(),
                peer_id: SharedString::from(record.peer_id.clone()),
                group_id: SharedString::from(
                    record
                        .group_id
                        .map_or_else(String::new, |id| id.to_string()),
                ),
                incoming: record.direction == HistoryDirection::Incoming,
            }
        })
        .collect();
    app.set_call_history(ModelRc::new(VecModel::from(items)));
    app.set_missed_calls(unseen_missed(state));
}

/// Cheap badge sync for `sync_call_ui`: full refresh only
/// when the badge moved or the Calls tab is showing, so a
/// new missed call badges the tab at once without
/// rebuilding the list on every call-screen tick.
pub fn sync_calls_badge(app: &AppWindow, state: &AppState) {
    if app.get_current_page() == "calls" || app.get_missed_calls() != unseen_missed(state) {
        refresh_calls(app, state);
    }
}

/// Wire the Calls tab callbacks.
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    refresh_calls(app, state);

    // Opening the tab marks missed calls seen (badge
    // clears), like Signal.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_open_calls(move || {
        if let Ok(mut history) = state_clone.call_history.lock() {
            history.book.mark_all_seen();
        }
        save_book(&state_clone);
        if let Some(app) = weak.upgrade() {
            refresh_calls(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_set_call_filter(move |filter| {
        if let Some(app) = weak.upgrade() {
            app.set_call_filter(filter);
            refresh_calls(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_clear_call_history(move || {
        if let Ok(mut history) = state_clone.call_history.lock() {
            history.book.clear();
        }
        save_book(&state_clone);
        if let Some(app) = weak.upgrade() {
            refresh_calls(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_delete_call_record(move |id| {
        if let Ok(id) = id.as_str().parse::<Uuid>() {
            if let Ok(mut history) = state_clone.call_history.lock() {
                history.book.remove(id);
            }
            save_book(&state_clone);
        }
        if let Some(app) = weak.upgrade() {
            refresh_calls(&app, &state_clone);
        }
    });

    // Row tap: open the chat (Signal behaviour), group or
    // direct.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_history_open_chat(move |peer_id, group_id| {
        let group = group_id.as_str().parse::<Uuid>().ok();
        match group {
            Some(group_id) => {
                if let Ok(mut current) = state_clone.current_conversation.lock() {
                    *current = Some(group_id);
                }
                clear_unread(&state_clone, group_id);
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    let title = conversation_record(&state_clone, group_id).map_or_else(
                        || tr(&state_clone, "Group call", "গ্রুপ কল").to_string(),
                        |record| record.title,
                    );
                    app.set_current_chat(SharedString::from(title));
                    app.set_current_page(SharedString::from("chats"));
                    refresh_chats(&app, &state_clone);
                    refresh_messages(&app, &state_clone);
                }
            }
            None => match open_direct_chat(&state_clone, peer_id.as_str()) {
                Ok(conversation_id) => {
                    if let Ok(mut current) = state_clone.current_conversation.lock() {
                        *current = Some(conversation_id);
                    }
                    clear_unread(&state_clone, conversation_id);
                    clear_error(&weak);
                    if let Some(app) = weak.upgrade() {
                        let title = conversation_record(&state_clone, conversation_id).map_or_else(
                            || display_name_for(&state_clone, peer_id.as_str()),
                            |record| record.title,
                        );
                        app.set_current_chat(SharedString::from(title));
                        app.set_current_page(SharedString::from("chats"));
                        refresh_chats(&app, &state_clone);
                        refresh_messages(&app, &state_clone);
                    }
                }
                Err(e) => show_error(&weak, &e.to_string()),
            },
        }
    });

    // Call back: audio / video icon on the row. Group rows
    // restart the group call; direct rows dial the peer.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_history_call(move |peer_id, group_id, video| {
        let peer_id = peer_id.to_string();
        let group = group_id.as_str().parse::<Uuid>().ok();
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || match group {
                Some(group_id) => {
                    if let Ok(mut current) = state_for_work.current_conversation.lock() {
                        *current = Some(group_id);
                    }
                    crate::group_call_app::start_group_call(&state_for_work, video)
                }
                None if video => start_call(&state_for_work, &peer_id),
                None => start_audio_call(&state_for_work, &peer_id),
            },
            move |app, started| {
                match started {
                    Ok(()) => clear_error(&weak_for_done),
                    Err(message) => show_error(&weak_for_done, &message),
                }
                sync_call_ui(app, &state_for_done);
                refresh_calls(app, &state_for_done);
            },
        );
    });
}
