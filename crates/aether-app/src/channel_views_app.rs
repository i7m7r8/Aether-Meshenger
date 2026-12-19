//! Channel view-count wiring (core: `channels_v2` views).
//!
//! Privacy rules, end to end:
//! - A view counts per post, not per channel open: the
//!   message list reports a post only after at least half
//!   of it (or half the viewport, for taller posts) has
//!   dwelt in the viewport for 600 ms, so opening a channel
//!   no longer claims views of history never scrolled to,
//!   and a fast fling past a post does not count either.
//!   Reports batch over [`REPORT_BATCH`] before sending.
//! - A view report names the viewer, so it is sent only to
//!   channel admins (dedupe needs identity) — never fanned
//!   out to subscribers.
//! - Subscribers only ever receive the aggregate count: a
//!   coalesced admin broadcast ([`broadcast_view_count`]) or
//!   history-sync extras. No frame a subscriber receives
//!   says who viewed.
//! - Sending is gated by the read-receipts toggle, exactly
//!   like read/viewed/played receipts, and reciprocity holds
//!   for display: with the toggle off, view counts are not
//!   shown either (see `refresh_messages_inner`). Nothing is
//!   marked sent while the toggle is off, so re-opening the
//!   channel after turning it on reports that later view —
//!   never a retroactive claim about the earlier one.
//! - Counts are self-reported and deduped per subscriber;
//!   the UI labels them as such. There is no server to
//!   verify them, and a modified client can lie to admins
//!   about its own views (it cannot forge another peer's:
//!   reports are ratchet-authenticated and sender-checked).
//!
//! Broadcast coalescing: an admin does not fan a count frame
//! to every subscriber per view (that is O(subscribers) per
//! view and leaks view timing). Views within
//! [`BROADCAST_COALESCE`] collapse into one broadcast of the
//! latest count; history sync carries the same counts for
//! anyone who missed it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use aether_messaging::channels_v2::ChannelFrame;
use aether_messaging::envelope::Envelope;
use aether_store::records::MessageRecord;
use tracing::warn;
use uuid::Uuid;

use crate::{AppState, channel_app, is_blocked, read_receipts_app, send_envelope_to_peer};

/// Encrypted-store key for the view-report dedupe log:
/// `"<channel_id>:<post_id>"` entries, uncapped (one small
/// entry per channel post ever viewed; dropping old entries
/// would re-report old posts as fresh views).
const APP_STATE_CHANNEL_VIEWS_SENT: &str = "channel_views_sent";

/// How long an admin coalesces view reports before one
/// aggregate-count broadcast to subscribers.
const BROADCAST_COALESCE: Duration = Duration::from_secs(15);

/// How long viewport-visible posts collect before one
/// batched report round (one worker thread, one dedupe-log
/// write) instead of a thread + log write per post while
/// scrolling through history.
const REPORT_BATCH: Duration = Duration::from_secs(1);

/// How long a post must stay in the viewport before it
/// counts as viewed: a fast fling past it does not count,
/// reading it does. Mirrored in the Slint row geometry
/// comment (`message-viewport-visible`).
const VIEWPORT_DWELL: Duration = Duration::from_millis(600);

/// Posts a viewport dwell should report as viewed: admin
/// posts (only admins post), not our own, not deleted/
/// system rows, not already reported. Pure, for tests.
pub(crate) fn viewable_posts<'a>(
    records: &'a [MessageRecord],
    local_peer_id: &str,
    admins: &std::collections::BTreeSet<String>,
    already_sent: &HashSet<String>,
    channel_id: &str,
) -> Vec<&'a MessageRecord> {
    records
        .iter()
        .filter(|record| {
            record.sender_id != local_peer_id
                && admins.contains(&record.sender_id)
                && !matches!(record.kind.as_str(), "deleted" | "system")
                && !already_sent.contains(&format!("{channel_id}:{}", record.id))
        })
        .collect()
}

/// Viewport-visible posts waiting for the next batched
/// report round, keyed by channel. The set is the dedupe
/// guard while a post sits in the queue (the persisted log
/// is only written when the batch actually sends).
#[derive(Default)]
struct PendingViews {
    by_channel: HashMap<String, Vec<String>>,
    queued: HashSet<(String, String)>,
    flush_scheduled: bool,
}

impl PendingViews {
    /// Queue one post; false when it is already queued.
    fn enqueue(&mut self, channel_id: &str, post_id: &str) -> bool {
        if !self
            .queued
            .insert((channel_id.to_string(), post_id.to_string()))
        {
            return false;
        }
        self.by_channel
            .entry(channel_id.to_string())
            .or_default()
            .push(post_id.to_string());
        true
    }

    fn drain(&mut self) -> HashMap<String, Vec<String>> {
        self.queued.clear();
        self.flush_scheduled = false;
        std::mem::take(&mut self.by_channel)
    }
}

fn pending_views() -> &'static Mutex<PendingViews> {
    static PENDING: OnceLock<Mutex<PendingViews>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(PendingViews::default()))
}

/// In-memory copy of the persisted dedupe log, loaded once
/// per process: checking/reporting while scrolling must
/// not re-read and re-parse the whole (uncapped) log per
/// post. The persisted copy is rewritten once per batch.
fn sent_cache() -> &'static Mutex<Option<HashSet<String>>> {
    static CACHE: OnceLock<Mutex<Option<HashSet<String>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn already_sent(state: &AppState, channel_id: &str, post_id: &str) -> bool {
    let mut cache = sent_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let set = cache.get_or_insert_with(|| {
        state
            .store
            .get_app_state::<Vec<String>>(APP_STATE_CHANNEL_VIEWS_SENT)
            .ok()
            .flatten()
            .unwrap_or_default()
            .into_iter()
            .collect()
    });
    set.contains(&format!("{channel_id}:{post_id}"))
}

/// Posts currently in the viewport and when their dwell
/// completes, keyed by (channel, post). One worker thread
/// services every deadline; scrolling a post out removes
/// it, so interrupted dwells never report.
#[derive(Default)]
struct DwellingViews {
    deadlines: HashMap<(String, String), Instant>,
    worker_running: bool,
}

fn dwelling_views() -> &'static Mutex<DwellingViews> {
    static DWELLING: OnceLock<Mutex<DwellingViews>> = OnceLock::new();
    DWELLING.get_or_init(|| Mutex::new(DwellingViews::default()))
}

/// A channel post entered the message-list viewport (Slint
/// row geometry: at least half the post, or half the
/// viewport for taller posts). It counts only if it is
/// still there after [`VIEWPORT_DWELL`]. Re-entering (or a
/// model refresh recreating the row) keeps the original
/// deadline instead of starving the dwell.
pub(crate) fn note_post_visible(state: &Arc<AppState>, post_id: &str) {
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        return;
    };
    let key = (conversation_id.to_string(), post_id.to_string());
    let spawn = {
        let mut dwelling = dwelling_views()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        dwelling
            .deadlines
            .entry(key)
            .or_insert_with(|| Instant::now() + VIEWPORT_DWELL);
        if dwelling.worker_running {
            false
        } else {
            dwelling.worker_running = true;
            true
        }
    };
    if !spawn {
        return;
    }
    let state = state.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(100));
            let due: Vec<(String, String)> = {
                let mut dwelling = dwelling_views()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = Instant::now();
                let due: Vec<(String, String)> = dwelling
                    .deadlines
                    .iter()
                    .filter(|(_, deadline)| **deadline <= now)
                    .map(|(key, _)| key.clone())
                    .collect();
                for key in &due {
                    dwelling.deadlines.remove(key);
                }
                if dwelling.deadlines.is_empty() {
                    dwelling.worker_running = false;
                }
                due
            };
            let finished = due.is_empty()
                && dwelling_views()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .deadlines
                    .is_empty();
            for (channel_id, post_id) in due {
                queue_visible_post(&state, &channel_id, &post_id);
            }
            if finished {
                return;
            }
        }
    });
}

/// A post left the viewport (scrolled away, chat closed,
/// app locked): cancel its dwell.
pub(crate) fn note_post_hidden(post_id: &str) {
    let mut dwelling = dwelling_views()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // The channel is whatever is open now; a post id is a
    // UUID, so dropping every channel's entry for it is
    // exact, not a guess.
    dwelling.deadlines.retain(|(_, id), _| id != post_id);
}

/// A post completed its viewport dwell: queue it for the
/// next batched report round. Every gate is re-checked
/// here and again at send time, so a stale dwell from a
/// chat the user already left reports nothing.
fn queue_visible_post(state: &Arc<AppState>, channel_id: &str, post_id: &str) {
    if !read_receipts_app::enabled(state) {
        return;
    }
    // Still looking at that channel? A dwell that completed
    // after switching away is not a view of this post now.
    let current = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
        .map(|id| id.to_string());
    if current.as_deref() != Some(channel_id) {
        return;
    }
    let is_channel = state
        .store
        .get_conversation(channel_id)
        .ok()
        .flatten()
        .is_some_and(|conversation| conversation.kind == "channel");
    if !is_channel {
        return;
    }
    let Some(channel) = channel_app::state_for(&state.store, channel_id) else {
        return;
    };
    if !channel.subscribers.contains(&state.local_peer_id)
        || channel.banned.contains(&state.local_peer_id)
    {
        return;
    }
    // The post must belong to the open channel: a dwell
    // from a previous chat must not report into this one
    // (or into a channel it never belonged to).
    let Ok(Some(record)) = state.store.get_message(post_id) else {
        return;
    };
    if record.conversation_id != channel_id {
        return;
    }
    if already_sent(state, channel_id, post_id) {
        return;
    }
    let records = [record];
    if viewable_posts(
        &records,
        &state.local_peer_id,
        &channel.admins,
        &HashSet::new(),
        channel_id,
    )
    .is_empty()
    {
        return;
    }
    let schedule = {
        let mut pending = pending_views()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !pending.enqueue(channel_id, post_id) {
            return;
        }
        if pending.flush_scheduled {
            false
        } else {
            pending.flush_scheduled = true;
            true
        }
    };
    if !schedule {
        return;
    }
    let state = state.clone();
    std::thread::spawn(move || {
        std::thread::sleep(REPORT_BATCH);
        let batches = pending_views()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain();
        for (channel_id, picked) in batches {
            send_view_batch(&state, &channel_id, &picked);
        }
    });
}

/// Send one channel's batched view reports to every admin
/// except ourselves and blocked peers, then persist the
/// dedupe log once. Toggle/channel/subscriber gates are
/// re-checked at send time: toggling read receipts off (or
/// being banned) between dwell and batch must not leak a
/// view, and nothing is marked sent then, so a later dwell
/// with the toggle on reports that later view.
fn send_view_batch(state: &Arc<AppState>, channel_id: &str, picked: &[String]) {
    if picked.is_empty() || !read_receipts_app::enabled(state) {
        return;
    }
    let Some(channel) = channel_app::state_for(&state.store, channel_id) else {
        return;
    };
    if !channel.subscribers.contains(&state.local_peer_id)
        || channel.banned.contains(&state.local_peer_id)
    {
        return;
    }
    let Ok(conversation_id) = Uuid::parse_str(channel_id) else {
        return;
    };
    let admins: Vec<String> = channel
        .admins
        .iter()
        .filter(|admin| *admin != &state.local_peer_id && !is_blocked(state, admin))
        .cloned()
        .collect();
    // Admins record their own view locally too (identity
    // dedupe makes the report to fellow admins idempotent);
    // subscribers must not record who viewed, including
    // themselves, in a form that could sync onward.
    if channel.is_admin(&state.local_peer_id) {
        let local = state.local_peer_id.clone();
        channel_app::update(&state.store, channel_id, |channel| {
            let mut any = false;
            for post_id in picked {
                let before = channel.view_count(post_id);
                any |= channel.record_view(post_id, &local) > before;
            }
            any
        });
    }
    for post_id in picked {
        let Ok(post_uuid) = Uuid::parse_str(post_id) else {
            continue;
        };
        let frame = ChannelFrame::view(
            channel_id.to_string(),
            state.local_peer_id.clone(),
            post_uuid,
        );
        let Ok(custom) = frame.to_custom_frame() else {
            continue;
        };
        let envelope = Envelope::for_custom(state.local_peer_id.clone(), conversation_id, custom);
        for admin in &admins {
            send_envelope_to_peer(state, admin, &envelope);
        }
    }
    mark_sent(state, channel_id, picked);
}

fn mark_sent(state: &AppState, channel_id: &str, post_ids: &[String]) {
    let log: Vec<String> = {
        let mut cache = sent_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let set = cache.get_or_insert_with(|| {
            state
                .store
                .get_app_state::<Vec<String>>(APP_STATE_CHANNEL_VIEWS_SENT)
                .ok()
                .flatten()
                .unwrap_or_default()
                .into_iter()
                .collect()
        });
        for post_id in post_ids {
            set.insert(format!("{channel_id}:{post_id}"));
        }
        set.iter().cloned().collect()
    };
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_CHANNEL_VIEWS_SENT, &log)
    {
        warn!("channel view dedupe log could not be persisted: {e}");
    }
}

fn pending_broadcasts() -> &'static Mutex<HashSet<(String, String)>> {
    static PENDING: OnceLock<Mutex<HashSet<(String, String)>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Admin side: a view report grew `post_id`'s count.
/// Schedule one coalesced aggregate-count broadcast to all
/// subscribers (count only). Repeated views inside the
/// window collapse; the broadcast reads the latest count
/// from the store when it fires.
pub(crate) fn broadcast_view_count(state: &Arc<AppState>, channel_id: &str, post_id: &str) {
    let key = (channel_id.to_string(), post_id.to_string());
    {
        let mut pending = pending_broadcasts()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !pending.insert(key.clone()) {
            return;
        }
    }
    let state = state.clone();
    std::thread::spawn(move || {
        std::thread::sleep(BROADCAST_COALESCE);
        pending_broadcasts()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
        let (channel_id, post_id) = key;
        let Some(channel) = channel_app::state_for(&state.store, &channel_id) else {
            return;
        };
        if !channel.is_admin(&state.local_peer_id) {
            return;
        }
        let count = channel.view_count(&post_id) as u64;
        if count == 0 {
            return;
        }
        let Ok(conversation_id) = Uuid::parse_str(&channel_id) else {
            return;
        };
        let frame = ChannelFrame::view_count(
            channel_id.clone(),
            state.local_peer_id.clone(),
            &post_id,
            count,
        );
        let Ok(custom) = frame.to_custom_frame() else {
            return;
        };
        let envelope = Envelope::for_custom(state.local_peer_id.clone(), conversation_id, custom);
        for subscriber in &channel.subscribers {
            if subscriber != &state.local_peer_id
                && !channel.banned.contains(subscriber)
                && !is_blocked(&state, subscriber)
            {
                send_envelope_to_peer(&state, subscriber, &envelope);
            }
        }
    });
}

/// Localised per-post view label, e.g. "3 views" /
/// "3 ভিউ". Empty when the count is zero or read receipts
/// are off (reciprocity: we do not display counts we do
/// not contribute to). The channel header carries the
/// self-reported honesty note.
#[must_use]
pub(crate) fn views_label(state: &AppState, count: usize) -> String {
    if count == 0 || !read_receipts_app::enabled(state) {
        return String::new();
    }
    if crate::is_bn(state) {
        format!("{count} ভিউ")
    } else if count == 1 {
        "1 view".to_string()
    } else {
        format!("{count} views")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, sender: &str, kind: &str) -> MessageRecord {
        MessageRecord {
            id: id.to_string(),
            conversation_id: "chan".to_string(),
            sender_id: sender.to_string(),
            kind: kind.to_string(),
            body: String::new(),
            reply_to: None,
            media_id: None,
            sent_millis: 0,
            status: "read".to_string(),
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        }
    }

    #[test]
    fn viewable_posts_admin_only_deduped() {
        let records = vec![
            record("1", "owner", "text"),
            record("2", "me", "text"),
            record("3", "alice", "text"),
            record("4", "owner", "deleted"),
            record("5", "owner", "image"),
        ];
        let admins: std::collections::BTreeSet<String> =
            ["owner".to_string(), "me".to_string()].into();
        let already: HashSet<String> = ["chan:5".to_string()].into();
        let picked = viewable_posts(&records, "me", &admins, &already, "chan");
        let ids: Vec<&str> = picked.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["1"]);
    }

    #[test]
    fn pending_views_dedupe_and_drain() {
        let mut pending = PendingViews::default();
        assert!(pending.enqueue("chan", "1"));
        // Same post dwelling again while queued: no dup.
        assert!(!pending.enqueue("chan", "1"));
        assert!(pending.enqueue("chan", "2"));
        assert!(pending.enqueue("other", "1"));
        let batches = pending.drain();
        assert_eq!(batches["chan"], ["1", "2"]);
        assert_eq!(batches["other"], ["1"]);
        // After drain the same post may queue again (the
        // persisted log is what stops a re-report then).
        assert!(pending.enqueue("chan", "1"));
    }
}
