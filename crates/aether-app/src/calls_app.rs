//! Calls tab + call history app wiring (Signal style).
//!
//! Core record book lives in `aether_messaging::call_history`;
//! this module persists it in the encrypted store
//! (`app_state` blob — who called whom never sits in a
//! plaintext side file), tracks each live call from dial /
//! first ring to however it ends, and drives the Calls tab:
//! All / Missed filter, free-text search, red missed rows,
//! unseen-missed badge on the tab, call-back (audio /
//! video), clear history, and explicit CSV export of the
//! visible selection (plaintext, generic file name,
//! scratch pruned at the next export).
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
    AnsweredElsewhereEvent, CallEndReason, CallHistoryBook, CallHistoryExportRow,
    CallHistoryTombstone, CallOutcome, CallRecord, HistoryDirection, HistoryMedia, derive_outcome,
    record_matches_call_search, write_call_history_csv,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, AppWindow, CallHistoryItem, avatar_index, clear_error, clear_unread,
    conversation_record, date_label_for, display_name_for, format_call_duration, format_time,
    is_bn, now_millis, open_direct_chat, peer_initial, refresh_chats, refresh_messages,
    run_in_background, show_error, start_audio_call, start_call, sync_call_ui, tr,
    warm_call_for_peer,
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
    if let Ok(history) = state.call_history.lock()
        && let Err(e) = state
            .store
            .put_app_state(APP_STATE_CALL_HISTORY, &history.book)
    {
        warn!("could not save call history: {e}");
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
    let superseded: Vec<Uuid> = state.call_history.lock().map_or_default(|history| {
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
    });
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
    if let Ok(mut history) = state.call_history.lock()
        && let Some(live) = history.live.get_mut(&call_id)
    {
        live.answered = true;
    }
}

/// Snapshot of a live incoming call for the own-device
/// answered-elsewhere sync frame: exactly the facts a
/// sibling needs to cancel its ring and record the call
/// honestly (see `linked_devices_app`).
#[derive(Clone, Debug)]
pub struct AnsweredSnapshot {
    /// History id here (shared call id for group calls).
    pub call_id: Uuid,
    /// Caller / host peer id.
    pub peer_id: String,
    /// Display-name snapshot.
    pub display_name: String,
    /// Group conversation id for a group call.
    pub group_id: Option<Uuid>,
    /// Audio or video.
    pub media: HistoryMedia,
    /// Ring start here (Unix millis).
    pub started_millis: u64,
}

fn snapshot_of(id: Uuid, live: &LiveCall) -> AnsweredSnapshot {
    AnsweredSnapshot {
        call_id: id,
        peer_id: live.peer_id.clone(),
        display_name: live.display_name.clone(),
        group_id: live.group_id,
        media: live.media,
        started_millis: live.started_millis,
    }
}

/// Snapshot the live incoming 1:1 call from this peer
/// (canonical-identity match, so a forked caller endpoint
/// still finds its entry).
#[must_use]
pub fn incoming_snapshot(state: &AppState, peer_id: &str) -> Option<AnsweredSnapshot> {
    let canonical = state.session.canonical_identity(peer_id);
    state.call_history.lock().ok().and_then(|history| {
        history
            .live
            .iter()
            .find(|(_, live)| {
                live.direction == HistoryDirection::Incoming
                    && live.group_id.is_none()
                    && state.session.canonical_identity(&live.peer_id) == canonical
            })
            .map(|(id, live)| snapshot_of(*id, live))
    })
}

/// Snapshot the live group call by its shared call id.
#[must_use]
pub fn group_snapshot(state: &AppState, call_id: Uuid) -> Option<AnsweredSnapshot> {
    state.call_history.lock().ok().and_then(|history| {
        history
            .live
            .get(&call_id)
            .filter(|live| live.direction == HistoryDirection::Incoming)
            .map(|live| snapshot_of(call_id, live))
    })
}

/// Apply a sibling device's answered-elsewhere fact to
/// history here. A still-ringing live entry finishes as
/// `AnsweredElsewhere` (the caller is told nothing by
/// this path); a call already answered *here* is never
/// downgraded; otherwise the book upgrades a missed /
/// declined row or inserts the row (see
/// `CallHistoryBook::apply_answered_elsewhere`). The
/// missed-call notification for the caller / group is
/// cancelled whenever the fact lands. Returns whether
/// history changed.
pub fn apply_answered_elsewhere(state: &AppState, event: &AnsweredElsewhereEvent) -> bool {
    let canonical = state.session.canonical_identity(&event.peer_id);
    let live_match: Option<(Uuid, bool)> = state.call_history.lock().ok().and_then(|history| {
        history
            .live
            .iter()
            .find(|(id, live)| {
                live.direction == HistoryDirection::Incoming
                    && ((**id == event.call_id && live.group_id == event.group_id)
                        || (event.group_id.is_none()
                            && live.group_id.is_none()
                            && state.session.canonical_identity(&live.peer_id) == canonical))
            })
            .map(|(id, live)| (*id, live.answered))
    });
    if let Some((id, answered_here)) = live_match {
        if answered_here {
            // Both devices answered in a race and this one
            // is in the call: completed history stands.
            return false;
        }
        finish(state, id, CallEndReason::AnsweredElsewhere);
        return true;
    }
    let changed = state
        .call_history
        .lock()
        .is_ok_and(|mut history| history.book.apply_answered_elsewhere(event));
    if changed {
        save_book(state);
        cancel_missed_notification(state, &event.peer_id, event.group_id);
    }
    changed
}

/// Apply a sibling device's finished outgoing call to
/// history here (see
/// `CallHistoryBook::apply_synced_outgoing` for the
/// validation/dedupe rules). No echo: applying a synced
/// record never re-syncs it. A completed outgoing call
/// settles any earlier missed-call notification from
/// that peer / group, exactly as dialling from here
/// would. Returns whether history changed.
pub fn apply_synced_outgoing(state: &AppState, record: &CallRecord) -> bool {
    let changed = state
        .call_history
        .lock()
        .is_ok_and(|mut history| history.book.apply_synced_outgoing(record));
    if changed {
        save_book(state);
        if record.outcome == CallOutcome::Completed {
            cancel_missed_notification(state, &record.peer_id, record.group_id);
        }
    }
    changed
}

/// Every outgoing record in the book, newest first — the
/// backlog resent to own devices when a new device is
/// linked, so its Calls tab starts with the calls dialled
/// from here. Application on the receiving side is
/// idempotent, so resending to devices that already hold
/// the rows is harmless.
#[must_use]
pub fn outgoing_records(state: &AppState) -> Vec<CallRecord> {
    state.call_history.lock().map_or_default(|history| {
        history
            .book
            .entries(false)
            .into_iter()
            .filter(|record| record.direction == HistoryDirection::Outgoing)
            .cloned()
            .collect()
    })
}

/// Apply a sibling device's finished incoming call to
/// history here (see
/// `CallHistoryBook::apply_synced_incoming` for the
/// validation/merge rules). No echo, and no missed-call
/// notification for a synced row: the device that rang
/// already notified, and this device only badges — a
/// stale notification for a call missed hours ago on
/// another device would be noise. A completed /
/// answered-elsewhere / now-seen row settles any
/// missed-call notification it makes stale. Returns
/// whether history changed.
pub fn apply_synced_incoming(state: &AppState, record: &CallRecord) -> bool {
    let changed = state
        .call_history
        .lock()
        .is_ok_and(|mut history| history.book.apply_synced_incoming(record));
    if changed {
        save_book(state);
        if matches!(
            record.outcome,
            CallOutcome::Completed | CallOutcome::AnsweredElsewhere
        ) || unseen_missed_for(state, &record.peer_id, record.group_id) == 0
        {
            cancel_missed_notification(state, &record.peer_id, record.group_id);
        }
    }
    changed
}

/// Apply a sibling device's call-history deletion here
/// (see `CallHistoryBook::apply_synced_delete`). No
/// echo. Cancels the caller / group's missed-call
/// notification when no unseen missed row for them
/// remains. Returns whether a row was removed.
pub fn apply_synced_call_delete(state: &AppState, tombstone: &CallHistoryTombstone) -> bool {
    let removed = state
        .call_history
        .lock()
        .is_ok_and(|mut history| history.book.apply_synced_delete(tombstone));
    // Save even when no row matched: the tombstone itself
    // is new state that must survive restart, or a later
    // backlog would resurrect the row here.
    save_book(state);
    if removed && unseen_missed_for(state, &tombstone.peer_id, tombstone.group_id) == 0 {
        cancel_missed_notification(state, &tombstone.peer_id, tombstone.group_id);
    }
    removed
}

/// Apply a sibling device's clear-history here (see
/// `CallHistoryBook::apply_synced_clear`). No echo.
/// Returns whether anything changed.
pub fn apply_synced_call_clear(state: &AppState, cleared_millis: u64) -> bool {
    let changed = state.call_history.lock().is_ok_and(|mut history| {
        history
            .book
            .apply_synced_clear(cleared_millis, now_millis())
    });
    if changed {
        save_book(state);
        if unseen_missed(state) == 0 {
            state.push.cancel_all_missed_calls();
        }
    }
    changed
}

/// Every incoming record in the book, newest first — the
/// backlog resent to own devices when a new device is
/// linked, so its Calls tab starts with the calls that
/// rang here. Application is idempotent, so resending
/// to devices that already hold the rows is harmless.
#[must_use]
pub fn incoming_records(state: &AppState) -> Vec<CallRecord> {
    state.call_history.lock().map_or_default(|history| {
        history
            .book
            .entries(false)
            .into_iter()
            .filter(|record| record.direction == HistoryDirection::Incoming)
            .cloned()
            .collect()
    })
}

/// Deleted-row tombstones + clear watermark, for the
/// link-approval backlog: a fresh device learns what
/// must stay deleted before it receives any records.
#[must_use]
pub fn call_history_deletions(state: &AppState) -> (Vec<CallHistoryTombstone>, u64) {
    state.call_history.lock().map_or_default(|history| {
        (
            history.book.tombstones().to_vec(),
            history.book.cleared_before_millis(),
        )
    })
}

/// Finish one live call into the book. No-op when the id is
/// unknown or already finished — racing exit paths are
/// expected and harmless.
pub fn finish(state: &AppState, id: Uuid, reason: CallEndReason) {
    let finished = {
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
        // Flood guard: a caller looping offer/hangup (or
        // two callers superseding each other, or a group
        // host invite/cancel looping) finishes a missed
        // call every cycle. Coalesce those into the one
        // unseen missed entry already in the book — no new
        // record, no badge growth, no notification repost,
        // no full-book re-encrypt per cycle. The call
        // itself rang / waited exactly as before; only the
        // history write is rate-limited.
        if history.book.is_deleted(&record) {
            // The user deleted this call's row (or cleared
            // history) while a replayed invite / re-offer
            // was still finishing: deleted stays deleted,
            // no row, no badge, no notification.
            return;
        }
        if missed_coalesces(&history.book.entries(false), &record) {
            info!(
                "missed call from {} coalesced into recent history entry",
                record.peer_id
            );
            return;
        }
        history.book.record(record.clone());
        record
    };
    save_book(state);
    match finished.outcome {
        CallOutcome::Missed => notify_missed(state, &finished),
        // Talking to them settles any earlier missed-call
        // notification from the same caller / group.
        // Answered on a sibling device settles it too: the
        // call was taken, just not here.
        CallOutcome::Completed | CallOutcome::AnsweredElsewhere => {
            cancel_missed_notification(state, &finished.peer_id, finished.group_id);
        }
        _ => {}
    }
    // A finished call belongs in every own device's
    // history, not only this one's: dialled / hosted
    // here, or rang here while a sibling was off.
    // `finish` runs exactly once per live call (the entry
    // is removed above), so this syncs exactly once;
    // receivers apply idempotently and never echo it
    // back. Answered-elsewhere is the one exception: it
    // finishes here only because a sibling answered, and
    // that sibling's SyncCallAnswered already carries
    // the fact to every device — re-syncing our
    // cancelled copy would only race the real record.
    match finished.direction {
        HistoryDirection::Outgoing => {
            crate::linked_devices_app::sync_outgoing_call_to_own_devices(state, &finished);
        }
        HistoryDirection::Incoming if finished.outcome != CallOutcome::AnsweredElsewhere => {
            crate::linked_devices_app::sync_incoming_call_to_own_devices(state, &finished);
        }
        HistoryDirection::Incoming => {}
    }
}

/// Finish the live 1:1 call with this peer, if any.
pub fn finish_peer(state: &AppState, peer_id: &str, reason: CallEndReason) {
    let ids: Vec<Uuid> = state.call_history.lock().map_or_default(|history| {
        history
            .live
            .iter()
            .filter(|(_, live)| live.group_id.is_none() && live.peer_id == peer_id)
            .map(|(id, _)| *id)
            .collect()
    });
    for id in ids {
        finish(state, id, reason);
    }
}

/// Finish the live group call, if any.
pub fn finish_group(state: &AppState, reason: CallEndReason) {
    let ids: Vec<Uuid> = state.call_history.lock().map_or_default(|history| {
        history
            .live
            .iter()
            .filter(|(_, live)| live.group_id.is_some())
            .map(|(id, _)| *id)
            .collect()
    });
    for id in ids {
        finish(state, id, reason);
    }
}

/// One busy auto-decline per caller / group per this
/// window lands in history. A third caller is told busy
/// (Hangup / Decline) on every attempt either way, but a
/// client that re-offers in a loop — buggy or hostile —
/// must not flood the 500-record book, the unseen badge
/// and missed-call notifications with copies of what is
/// one busy episode. A genuine redial inside the window
/// while still busy merges into the same missed entry.
pub const BUSY_MISSED_DEDUPE_WINDOW_MILLIS: u64 = 60_000;

/// Window in which repeat missed calls from one caller /
/// group coalesce into the first unseen entry (see
/// [`missed_coalesces`]). Same minute as the busy dedupe:
/// one missed episode, one history row, however the call
/// ended — caller hangup, superseded by another caller,
/// ring timeout, waiting expiry, group invite cancelled.
pub const MISSED_COALESCE_WINDOW_MILLIS: u64 = BUSY_MISSED_DEDUPE_WINDOW_MILLIS;

/// Most missed records (all callers together) that land in
/// the book inside one coalesce window. Twenty distinct
/// callers missing us inside a minute is already beyond
/// human; past it, further missed writes are dropped so
/// a many-identity flood cannot evict the whole
/// 500-record history or stack the badge. Calls still
/// ring / wait / busy-decline exactly as before.
pub const MAX_MISSED_RECORDS_PER_WINDOW: usize = 20;

/// Whether a just-finished incoming missed record should
/// coalesce into history instead of landing as a new row:
///
/// - the same call id is already recorded (a replayed /
///   re-sent invite must never reset `seen` and resurrect
///   the badge), or
/// - an *unseen* missed record from the same caller /
///   group with the same media started inside
///   [`MISSED_COALESCE_WINDOW_MILLIS`] (an offer/hangup
///   loop is one missed episode; if the user has already
///   seen the earlier entry, a new attempt is news again
///   and records + notifies normally), or
/// - [`MAX_MISSED_RECORDS_PER_WINDOW`] missed records
///   already landed inside the window (many-identity
///   flood cap).
///
/// Anything that is not an incoming missed call never
/// coalesces: completed / declined / outgoing history is
/// user-paced and always records.
#[must_use]
pub fn missed_coalesces(records: &[&CallRecord], candidate: &CallRecord) -> bool {
    if candidate.direction != HistoryDirection::Incoming || candidate.outcome != CallOutcome::Missed
    {
        return false;
    }
    let mut recent_missed = 0_usize;
    for record in records {
        if record.id == candidate.id {
            return true;
        }
        if record.direction != HistoryDirection::Incoming
            || record.outcome != CallOutcome::Missed
            || candidate
                .started_millis
                .saturating_sub(record.started_millis)
                >= MISSED_COALESCE_WINDOW_MILLIS
        {
            continue;
        }
        recent_missed += 1;
        if !record.seen
            && record.peer_id == candidate.peer_id
            && record.group_id == candidate.group_id
            && record.media == candidate.media
        {
            return true;
        }
    }
    recent_missed >= MAX_MISSED_RECORDS_PER_WINDOW
}

/// Whether a busy-missed record would duplicate one
/// already in the book: the same call id (a group invite
/// re-sent after its busy decline — re-recording it used
/// to reset `seen`, resurrecting the badge for a call the
/// user had already looked at), or an incoming missed
/// record from the same caller / group started inside
/// [`BUSY_MISSED_DEDUPE_WINDOW_MILLIS`] (a 1:1 third
/// caller has no call id on the wire, so each re-offer
/// arrived with a fresh UUID and landed as a new missed
/// call every time).
#[must_use]
pub fn busy_missed_is_duplicate(
    records: &[&CallRecord],
    id: Uuid,
    peer_id: &str,
    group_id: Option<Uuid>,
    now_millis: u64,
) -> bool {
    records.iter().any(|record| {
        record.id == id
            || (record.direction == HistoryDirection::Incoming
                && record.outcome == CallOutcome::Missed
                && record.peer_id == peer_id
                && record.group_id == group_id
                && now_millis.saturating_sub(record.started_millis)
                    < BUSY_MISSED_DEDUPE_WINDOW_MILLIS)
    })
}

/// Record a call that never became live here: an incoming
/// call auto-declined because we were busy (a third
/// caller while one call is live and another waits, or a
/// group invite in the same spot). Signal shows it as
/// missed, and so do we — once per busy episode, see
/// [`busy_missed_is_duplicate`].
pub fn record_busy_missed(
    state: &AppState,
    id: Uuid,
    peer_id: &str,
    display_name: &str,
    group_id: Option<Uuid>,
    media: HistoryMedia,
) {
    let now = now_millis();
    let record = CallRecord {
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
    };
    // Per-caller busy dedupe, plus the shared missed
    // flood guard (same-id replay + many-identity cap).
    let duplicate = state.call_history.lock().is_ok_and(|history| {
        let entries = history.book.entries(false);
        history.book.is_deleted(&record)
            || busy_missed_is_duplicate(&entries, id, peer_id, group_id, now)
            || missed_coalesces(&entries, &record)
    });
    if duplicate {
        info!("busy call from {peer_id} already in history as missed; not recording again");
        return;
    }
    if let Ok(mut history) = state.call_history.lock() {
        history.book.record(record.clone());
    }
    save_book(state);
    notify_missed(state, &record);
    // A busy-missed call is incoming history too: own
    // devices that were not busy (or were off) show the
    // same missed row; receivers merge, never echo.
    crate::linked_devices_app::sync_incoming_call_to_own_devices(state, &record);
}

/// Unseen missed count for the Calls tab badge.
#[must_use]
pub fn unseen_missed(state: &AppState) -> i32 {
    state.call_history.lock().map_or(0, |history| {
        i32::try_from(history.book.unseen_missed_count()).unwrap_or(i32::MAX)
    })
}

/// Unseen missed count for one caller / group (the
/// notification badge / "N missed calls" body).
pub(crate) fn unseen_missed_for(state: &AppState, peer_id: &str, group_id: Option<Uuid>) -> u32 {
    state.call_history.lock().map_or(0, |history| {
        let count = history
            .book
            .entries(true)
            .into_iter()
            .filter(|record| {
                !record.seen
                    && match group_id {
                        Some(group) => record.group_id == Some(group),
                        None => record.group_id.is_none() && record.peer_id == peer_id,
                    }
            })
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    })
}

/// Post (or replace) the missed-call notification for a
/// record that just landed as missed.
fn notify_missed(state: &AppState, record: &CallRecord) {
    let count = unseen_missed_for(state, &record.peer_id, record.group_id);
    crate::push::notify_missed_call(
        state,
        &record.peer_id,
        record.group_id,
        &record_name(state, record),
        record.media == HistoryMedia::Video,
        count,
    );
}

/// Cancel one caller / group's missed-call notification.
pub fn cancel_missed_notification(state: &AppState, peer_id: &str, group_id: Option<Uuid>) {
    state.push.cancel_missed_call(aether_push::missed_call_key(
        peer_id,
        &group_id.map_or_else(String::new, |id| id.to_string()),
    ));
}

/// Mark missed calls seen: all of them (`peer_id` empty and
/// no group), or only one caller / group's (notification
/// Call back / Message). Returns how many changed.
pub fn mark_missed_seen(state: &AppState, peer_id: &str, group_id: Option<Uuid>) -> usize {
    // The book only exposes mark-all; per-caller marking goes
    // through remove + re-record so the core API stays small.
    let changed: Vec<CallRecord> = state.call_history.lock().map_or_default(|history| {
        history
            .book
            .entries(true)
            .into_iter()
            .filter(|record| {
                !record.seen
                    && (peer_id.is_empty() && group_id.is_none()
                        || match group_id {
                            Some(group) => record.group_id == Some(group),
                            None => record.group_id.is_none() && record.peer_id == peer_id,
                        })
            })
            .cloned()
            .collect()
    });
    if changed.is_empty() {
        return 0;
    }
    if let Ok(mut history) = state.call_history.lock() {
        for mut record in changed.iter().cloned() {
            record.seen = true;
            history.book.record(record);
        }
    }
    save_book(state);
    // Seen is identity-level: re-sync the rows so the
    // missed badge clears on every own device, not only
    // the one the user looked at. Receivers merge seen
    // monotonically and never echo.
    for mut record in changed.iter().cloned() {
        record.seen = true;
        crate::linked_devices_app::sync_incoming_call_to_own_devices(state, &record);
    }
    changed.len()
}

/// Display name for a record: current contact / group name
/// when it still exists, else the snapshot from call time.
fn record_name(state: &AppState, record: &CallRecord) -> String {
    if let Some(group_id) = record.group_id
        && let Some(group) = conversation_record(state, group_id)
        && !group.title.trim().is_empty()
    {
        return group.title;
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
        CallOutcome::Busy => tr(state, "Busy", "ব্যস্ত").to_string(),
        CallOutcome::AnsweredElsewhere => {
            tr(state, "Answered on another device", "অন্য ডিভাইসে ধরা হয়েছে").to_string()
        }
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

/// Records visible under the current All/Missed filter
/// plus search query, each with its resolved display
/// name, and the unfiltered total. Search and export
/// share this one selection, so what the user sees is
/// exactly what an export writes.
fn visible_records(app: &AppWindow, state: &AppState) -> (Vec<(CallRecord, String)>, usize) {
    let missed_only = app.get_call_filter() == "missed";
    let query = app.get_call_search_query().to_string();
    let (records, total): (Vec<CallRecord>, usize) =
        state.call_history.lock().map_or_default(|history| {
            (
                history
                    .book
                    .entries(missed_only)
                    .into_iter()
                    .cloned()
                    .collect(),
                history.book.len(),
            )
        });
    let visible = records
        .into_iter()
        .filter_map(|record| {
            let name = record_name(state, &record);
            record_matches_call_search(&record, &name, &query).then_some((record, name))
        })
        .collect();
    (visible, total)
}

/// Refresh the Calls tab model + missed badge from the
/// book, honouring the All / Missed filter and the
/// search query.
pub fn refresh_calls(app: &AppWindow, state: &AppState) {
    let (records, total) = visible_records(app, state);
    let items: Vec<CallHistoryItem> = records
        .iter()
        .map(|(record, name)| {
            let name = name.clone();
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
    app.set_call_history_total(i32::try_from(total).unwrap_or(i32::MAX));
    app.set_call_history_visible(i32::try_from(items.len()).unwrap_or(i32::MAX));
    app.set_call_history(ModelRc::new(VecModel::from(items)));
    app.set_missed_calls(unseen_missed(state));
}

/// Generic export file name: no peer, group or date — a
/// shared file must not name whose history it is.
const CALL_EXPORT_FILE_NAME: &str = "aether-call-history.csv";
const CALL_EXPORT_MIME: &str = "text/csv";

/// Delete previous plaintext CSV scratch exports (each in
/// its own subdir of `call-history-exports/`), keeping
/// `keep`. A shared file must survive until the receiving
/// app reads it, so the newest scratch is pruned at the
/// next export instead of accumulating plaintext history.
fn prune_call_exports(state: &AppState, keep: &std::path::Path) {
    let dir = state.data_dir.join("call-history-exports");
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            if entry.path() != keep {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
}

/// Export the currently visible (filter + search) call
/// history as CSV on a background thread, then Save
/// (shared storage) or Share (system sheet) it. The
/// selection and resolved names are captured at tap
/// time. An empty selection writes no file and says so;
/// success reports the row count and that the file is
/// not encrypted (it carries names, peer ids and times —
/// the user's own explicit export, nothing is sent to
/// any peer).
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn export_call_history(
    state: &Arc<AppState>,
    weak: &slint::Weak<AppWindow>,
    rows: Vec<(CallRecord, String)>,
    filtered: bool,
    share: bool,
) {
    let bn = is_bn(state);
    if rows.is_empty() {
        if let Some(app) = weak.upgrade() {
            app.set_call_export_status(SharedString::from(if bn {
                "রপ্তানি করার মতো কোনো কল নেই — ফাইল তৈরি হয়নি।"
            } else {
                "No calls to export — no file was created."
            }));
        }
        return;
    }
    let state = state.clone();
    let weak = weak.clone();
    std::thread::spawn(move || {
        let scratch_dir = state
            .data_dir
            .join("call-history-exports")
            .join(Uuid::now_v7().to_string());
        prune_call_exports(&state, &scratch_dir);
        let path = scratch_dir.join(CALL_EXPORT_FILE_NAME);
        let written = (|| -> std::io::Result<usize> {
            std::fs::create_dir_all(&scratch_dir)?;
            let file = std::fs::File::create(&path)?;
            let mut writer = std::io::BufWriter::new(file);
            let csv_stats = write_call_history_csv(
                rows.iter().map(|(record, name)| CallHistoryExportRow {
                    record,
                    display_name: name,
                }),
                &mut writer,
            )?;
            std::io::Write::flush(&mut writer)?;
            Ok(csv_stats.rows)
        })();
        if written.is_err() {
            let _ = std::fs::remove_dir_all(&scratch_dir);
        }
        let _ = slint::invoke_from_event_loop(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let bn = is_bn(&state);
            let scope = if filtered {
                if bn { "দেখানো" } else { "shown" }
            } else if bn {
                "সব"
            } else {
                "all"
            };
            let status = match written {
                Err(error) => {
                    warn!("call history export failed: {error}");
                    if bn {
                        "কল হিস্ট্রি রপ্তানি করা যায়নি।".to_string()
                    } else {
                        "Call history could not be exported.".to_string()
                    }
                }
                Ok(count) if share => {
                    #[cfg(target_os = "android")]
                    {
                        match crate::android::share_received_file(
                            &state.data_dir,
                            &path,
                            CALL_EXPORT_MIME,
                        ) {
                            Ok(()) => {
                                if bn {
                                    format!(
                                        "{scope} {count}টি কল শেয়ারের জন্য তৈরি। ফাইলটি এনক্রিপ্ট করা নয়।"
                                    )
                                } else {
                                    format!(
                                        "{count} {scope} calls ready to share. The file is not encrypted."
                                    )
                                }
                            }
                            Err(e) => {
                                warn!("call history share failed: {e}");
                                let _ = std::fs::remove_dir_all(&scratch_dir);
                                if bn {
                                    "কল হিস্ট্রি শেয়ার করা যায়নি।".to_string()
                                } else {
                                    "Sharing call history failed.".to_string()
                                }
                            }
                        }
                    }
                    #[cfg(not(target_os = "android"))]
                    {
                        let _ = CALL_EXPORT_MIME;
                        if bn {
                            format!(
                                "{scope} {count}টি কল সেভ হয়েছে: {}। ফাইলটি এনক্রিপ্ট করা নয়।",
                                path.display()
                            )
                        } else {
                            format!(
                                "{count} {scope} calls saved: {}. The file is not encrypted.",
                                path.display()
                            )
                        }
                    }
                }
                Ok(count) => {
                    #[cfg(target_os = "android")]
                    {
                        match crate::android::export_received_file(&path, CALL_EXPORT_MIME) {
                            Ok(location) => {
                                let _ = std::fs::remove_dir_all(&scratch_dir);
                                if bn {
                                    format!(
                                        "{scope} {count}টি কল সেভ হয়েছে: {location}। ফাইলটি এনক্রিপ্ট করা নয়।"
                                    )
                                } else {
                                    format!(
                                        "{count} {scope} calls saved: {location}. The file is not encrypted."
                                    )
                                }
                            }
                            Err(e) => {
                                warn!("call history save failed: {e}");
                                let _ = std::fs::remove_dir_all(&scratch_dir);
                                if bn {
                                    "কল হিস্ট্রি সেভ করা যায়নি।".to_string()
                                } else {
                                    "Call history could not be saved.".to_string()
                                }
                            }
                        }
                    }
                    #[cfg(not(target_os = "android"))]
                    {
                        let _ = CALL_EXPORT_MIME;
                        if bn {
                            format!(
                                "{scope} {count}টি কল সেভ হয়েছে: {}। ফাইলটি এনক্রিপ্ট করা নয়।",
                                path.display()
                            )
                        } else {
                            format!(
                                "{count} {scope} calls saved: {}. The file is not encrypted.",
                                path.display()
                            )
                        }
                    }
                }
            };
            app.set_call_export_status(SharedString::from(status));
        });
    });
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
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    refresh_calls(app, state);

    // Opening the tab marks missed calls seen (badge
    // clears), like Signal.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_open_calls(move || {
        // Opening the tab here clears the missed badge on
        // every own device: collect the unseen missed
        // rows, mark seen, then re-sync them seen.
        let unseen: Vec<CallRecord> = state_clone.call_history.lock().map_or_default(|history| {
            history
                .book
                .entries(true)
                .into_iter()
                .filter(|record| !record.seen)
                .cloned()
                .collect()
        });
        if let Ok(mut history) = state_clone.call_history.lock() {
            history.book.mark_all_seen();
        }
        save_book(&state_clone);
        state_clone.push.cancel_all_missed_calls();
        for mut record in unseen {
            record.seen = true;
            crate::linked_devices_app::sync_incoming_call_to_own_devices(&state_clone, &record);
        }
        if let Some(app) = weak.upgrade() {
            refresh_calls(&app, &state_clone);
        }
        // Instant call-back: opening the Calls tab is the
        // intent signal for its top row — pre-warm session,
        // route, relay bind and ICE for the most recent
        // direct peer so the call-back tap only sends the
        // offer, exactly like opening their chat does.
        // Warm itself gates on accepted + not blocked.
        let latest_direct_peer = state_clone.call_history.lock().ok().and_then(|history| {
            history
                .book
                .entries(false)
                .into_iter()
                .filter(|record| record.group_id.is_none())
                .max_by_key(|record| record.started_millis)
                .map(|record| record.peer_id.clone())
        });
        if let Some(peer_id) = latest_direct_peer.as_deref() {
            warm_call_for_peer(&state_clone, peer_id);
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

    // Free-text search over names, ids, direction/media/
    // outcome words (EN+BN) and UTC date; combines with
    // the All/Missed filter.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_call_search_changed(move |query| {
        if let Some(app) = weak.upgrade() {
            app.set_call_search_query(query);
            refresh_calls(&app, &state_clone);
        }
    });

    // Export exactly the visible selection as CSV:
    // Save to shared storage, or Share via system sheet.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_export_call_history(move |share| {
        if let Some(app) = weak.upgrade() {
            let filtered =
                app.get_call_filter() == "missed" || !app.get_call_search_query().trim().is_empty();
            let (rows, _total) = visible_records(&app, &state_clone);
            export_call_history(&state_clone, &weak, rows, filtered, share);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_clear_call_history(move || {
        let cleared_millis = now_millis();
        if let Ok(mut history) = state_clone.call_history.lock() {
            history.book.clear(cleared_millis);
        }
        save_book(&state_clone);
        state_clone.push.cancel_all_missed_calls();
        // Clear is identity-level: siblings drop the same
        // history and raise their watermark, so a backlog
        // cannot resurrect it anywhere.
        crate::linked_devices_app::sync_call_history_clear_to_own_devices(
            &state_clone,
            cleared_millis,
        );
        if let Some(app) = weak.upgrade() {
            refresh_calls(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_delete_call_record(move |id| {
        if let Ok(id) = id.as_str().parse::<Uuid>() {
            let removed: Option<CallRecord> =
                state_clone.call_history.lock().ok().and_then(|history| {
                    history
                        .book
                        .entries(false)
                        .into_iter()
                        .find(|record| record.id == id)
                        .cloned()
                });
            let tombstone = state_clone
                .call_history
                .lock()
                .ok()
                .and_then(|mut history| history.book.remove(id, now_millis()));
            save_book(&state_clone);
            // Delete is identity-level: siblings remove
            // their copy and keep the tombstone.
            if let Some(tombstone) = tombstone {
                crate::linked_devices_app::sync_call_history_delete_to_own_devices(
                    &state_clone,
                    &tombstone,
                );
            }
            if let Some(record) = removed
                && record.outcome.is_missed()
                && unseen_missed_for(&state_clone, &record.peer_id, record.group_id) == 0
            {
                cancel_missed_notification(&state_clone, &record.peer_id, record.group_id);
            }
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
        // Calling back settles that caller / group's missed
        // notification and badge.
        mark_missed_seen(&state_clone, &peer_id, group);
        cancel_missed_notification(&state_clone, &peer_id, group);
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

#[cfg(test)]
mod tests {
    use super::{
        BUSY_MISSED_DEDUPE_WINDOW_MILLIS, MAX_MISSED_RECORDS_PER_WINDOW,
        MISSED_COALESCE_WINDOW_MILLIS, busy_missed_is_duplicate, missed_coalesces,
    };
    use aether_messaging::call_history::{CallOutcome, CallRecord, HistoryDirection, HistoryMedia};
    use uuid::Uuid;

    fn missed(id: u128, peer_id: &str, group_id: Option<Uuid>, started_millis: u64) -> CallRecord {
        CallRecord {
            id: Uuid::from_u128(id),
            peer_id: peer_id.to_string(),
            display_name: "Peer".to_string(),
            group_id,
            direction: HistoryDirection::Incoming,
            media: HistoryMedia::Audio,
            outcome: CallOutcome::Missed,
            started_millis,
            connected_millis: None,
            ended_millis: started_millis,
            seen: true,
        }
    }

    #[test]
    fn third_caller_reoffers_land_once_in_history() {
        let group = Uuid::from_u128(42);
        let records = [
            missed(1, "dave", None, 100_000),
            missed(2, "erin", Some(group), 100_000),
        ];
        let refs: Vec<&CallRecord> = records.iter().collect();
        // Same group call id re-sent after its busy
        // decline: duplicate however long ago (and the
        // seen flag on the original must survive).
        assert!(busy_missed_is_duplicate(
            &refs,
            Uuid::from_u128(2),
            "erin",
            Some(group),
            100_000 + BUSY_MISSED_DEDUPE_WINDOW_MILLIS * 10,
        ));
        // 1:1 third caller re-offering inside the window
        // with a fresh id: one busy episode, one record.
        assert!(busy_missed_is_duplicate(
            &refs,
            Uuid::from_u128(99),
            "dave",
            None,
            100_000 + BUSY_MISSED_DEDUPE_WINDOW_MILLIS - 1,
        ));
        // After the window a redial is a new missed call.
        assert!(!busy_missed_is_duplicate(
            &refs,
            Uuid::from_u128(99),
            "dave",
            None,
            100_000 + BUSY_MISSED_DEDUPE_WINDOW_MILLIS,
        ));
        // A different caller, or the same host in a
        // different group, is never deduped away.
        assert!(!busy_missed_is_duplicate(
            &refs,
            Uuid::from_u128(99),
            "frank",
            None,
            100_001,
        ));
        assert!(!busy_missed_is_duplicate(
            &refs,
            Uuid::from_u128(99),
            "erin",
            Some(Uuid::from_u128(43)),
            100_001,
        ));
        assert!(!busy_missed_is_duplicate(
            &refs,
            Uuid::from_u128(99),
            "erin",
            None,
            100_001,
        ));
    }

    #[test]
    fn only_incoming_missed_records_dedupe() {
        let mut completed = missed(1, "dave", None, 100_000);
        completed.outcome = CallOutcome::Completed;
        let mut outgoing = missed(2, "dave", None, 100_000);
        outgoing.direction = HistoryDirection::Outgoing;
        outgoing.outcome = CallOutcome::NoAnswer;
        let records = [completed, outgoing];
        let refs: Vec<&CallRecord> = records.iter().collect();
        // Talking to Dave a moment ago, or calling him,
        // never swallows a busy-missed record for his
        // new attempt.
        assert!(!busy_missed_is_duplicate(
            &refs,
            Uuid::from_u128(99),
            "dave",
            None,
            100_001,
        ));
    }

    #[test]
    fn missed_loop_coalesces_into_unseen_entry() {
        let group = Uuid::from_u128(42);
        let mut first = missed(1, "dave", None, 100_000);
        first.seen = false;
        let mut group_first = missed(2, "erin", Some(group), 100_000);
        group_first.seen = false;
        let records = [first, group_first];
        let refs: Vec<&CallRecord> = records.iter().collect();
        // Offer/hangup loop, supersede loop, group
        // invite/cancel loop: same caller / group, same
        // media, inside the window, still unseen.
        assert!(missed_coalesces(&refs, &missed(99, "dave", None, 100_500)));
        assert!(missed_coalesces(
            &refs,
            &missed(98, "erin", Some(group), 100_500)
        ));
        // A video attempt after an audio miss is a
        // different signal; a different caller or group
        // is never coalesced away.
        let mut video = missed(97, "dave", None, 100_500);
        video.media = HistoryMedia::Video;
        assert!(!missed_coalesces(&refs, &video));
        assert!(!missed_coalesces(
            &refs,
            &missed(96, "frank", None, 100_500)
        ));
        assert!(!missed_coalesces(
            &refs,
            &missed(95, "erin", Some(Uuid::from_u128(43)), 100_500)
        ));
        // After the window a redial is a new missed call.
        assert!(!missed_coalesces(
            &refs,
            &missed(94, "dave", None, 100_000 + MISSED_COALESCE_WINDOW_MILLIS)
        ));
    }

    #[test]
    fn seen_missed_entry_never_swallows_a_new_attempt() {
        // The user already looked at the earlier miss:
        // a new attempt inside the window is news again
        // (records + notifies), only the unseen entry
        // absorbs a loop.
        let records = [missed(1, "dave", None, 100_000)];
        let refs: Vec<&CallRecord> = records.iter().collect();
        assert!(!missed_coalesces(&refs, &missed(99, "dave", None, 100_500)));
        // But the same call id replayed never re-records,
        // however long ago and seen or not: re-recording
        // would reset `seen` and resurrect the badge.
        assert!(missed_coalesces(
            &refs,
            &missed(
                1,
                "dave",
                None,
                100_000 + MISSED_COALESCE_WINDOW_MILLIS * 10
            )
        ));
    }

    #[test]
    fn many_identity_missed_flood_hits_the_window_cap() {
        let records: Vec<CallRecord> = (0..MAX_MISSED_RECORDS_PER_WINDOW)
            .map(|i| {
                let mut record = missed(1000 + i as u128, "peer", None, 100_000);
                record.peer_id = format!("peer-{i}");
                record.seen = false;
                record
            })
            .collect();
        let refs: Vec<&CallRecord> = records.iter().collect();
        // One more distinct caller inside the window:
        // dropped from history so the flood cannot evict
        // the book or stack the badge.
        assert!(missed_coalesces(
            &refs,
            &missed(99, "one-more", None, 100_500)
        ));
        // Outside the window the cap resets.
        assert!(!missed_coalesces(
            &refs,
            &missed(
                99,
                "one-more",
                None,
                100_000 + MISSED_COALESCE_WINDOW_MILLIS
            )
        ));
        // Non-missed / outgoing candidates never coalesce,
        // even at the cap: user-paced history always lands.
        let mut completed = missed(98, "one-more", None, 100_500);
        completed.outcome = CallOutcome::Completed;
        assert!(!missed_coalesces(&refs, &completed));
        let mut outgoing = missed(97, "one-more", None, 100_500);
        outgoing.direction = HistoryDirection::Outgoing;
        outgoing.outcome = CallOutcome::NoAnswer;
        assert!(!missed_coalesces(&refs, &outgoing));
    }
}
