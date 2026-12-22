//! Notification profiles + per-chat mute durations, Signal
//! style — app wiring over the pure cores
//! (`aether_messaging::notification_profiles` and
//! `aether_messaging::mute`).
//!
//! Both books live in the encrypted store (`app_state` keys
//! `mute_book` / `notification_profiles`), never in a
//! plaintext side file, and are read-modify-written under one
//! lock so the notify path, the chat sheet and Settings can
//! never lose each other's update. The stored
//! `ConversationRecord.muted` bool is kept in sync from the
//! mute book (it is what folder badges and the legacy notify
//! check read), including adopting pre-existing bool-only
//! mutes as "Always" on first load.
//!
//! Decision order for an incoming message (see
//! `push::notify_for_incoming_message`): notifications toggle
//! → open conversation → blocked → per-chat mute → active
//! notification profile (allowed exceptions still notify).
//! Incoming calls ring unless an active profile silences the
//! caller (allowed exception / allow-calls still ring);
//! group-call invites follow the same rule with the group
//! chat as the exception key (see `group_call_suppressed`).
//!
//! Profiles are device-local by default. Sync between own
//! linked devices is opt-in on each device (Settings
//! toggle, default off): a device only sends after the
//! user turns it on there, and a device that has not
//! turned it on drops sync frames unstored, so a sibling
//! can never silently start silencing this device.
//! Turning it on shares the current profiles, schedules,
//! allowed-exception chats and manual activation, and
//! merges the sibling's book back (per-profile
//! last-writer-wins + tombstones); turning it off stops
//! future sync both ways but removes nothing anywhere.
//! Schedules are wall-clock in each device's *current*
//! local time: the offset is read fresh at every decision
//! (Android `TimeZone.getDefault()` over JNI), so flying
//! to another timezone moves a 22:00–07:00 sleep profile
//! with the traveller, and a synced sibling left at home
//! keeps silencing on home time. Manual bounded
//! activations and timed mutes are absolute deadlines and
//! do not move with travel. See
//! `docs/audit/notification-profile-timezone-travel.md`.

use std::sync::{Arc, Mutex};

use aether_messaging::mute::{MuteBook, MuteDuration, MuteState};
use aether_messaging::notification_profiles::{
    NotificationProfile, NotificationProfileBook, NotificationProfileSyncBook,
    SyncedNotificationProfile, format_hh_mm, parse_hh_mm,
};
use serde::{Deserialize, Serialize};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};
use tracing::warn;
use uuid::Uuid;

use crate::{
    AppState, AppWindow, ProfileChatItem, ProfileDayItem, ProfileItem, clear_error,
    conversation_record, now_millis, refresh_chats, show_error, tr,
};

const APP_STATE_MUTE_BOOK: &str = "mute_book";
const APP_STATE_NOTIFICATION_PROFILES: &str = "notification_profiles";
const APP_STATE_NOTIFICATION_PROFILE_SYNC: &str = "notification_profiles_sync";

/// Serialises read-modify-write of both books.
static BOOKS_LOCK: Mutex<()> = Mutex::new(());

fn lock_books() -> std::sync::MutexGuard<'static, ()> {
    BOOKS_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Real UTC offsets span -12:00..=+14:00. Anything outside
/// is a broken platform read, never a timezone.
fn sane_offset_minutes(offset: i32) -> Option<i32> {
    (-12 * 60..=14 * 60).contains(&offset).then_some(offset)
}

/// Device local UTC offset in minutes (east positive, DST
/// included), read fresh at every decision so travel and
/// system-timezone changes apply to the very next message
/// or call — schedules are wall-clock in the device's
/// current local time, like Signal.
///
/// Android reads `java.util.TimeZone.getDefault()` over JNI
/// (see `android::local_utc_offset_minutes`): chrono's
/// `Local` there resolves through the `TZ` variable /
/// `/etc/localtime` with a per-thread cache whose
/// invalidation key is that file's mtime, and silently
/// falls back to UTC when the zone lookup fails — a sleep
/// schedule would then silence the wrong hours with no
/// sign anything was off. Desktop uses chrono directly.
/// Schedule evaluation and scheduled-send labels are the
/// consumers.
#[must_use]
pub(crate) fn local_utc_offset_minutes() -> i32 {
    crate::android::local_utc_offset_minutes()
        .and_then(sane_offset_minutes)
        .unwrap_or_else(|| chrono::Local::now().offset().local_minus_utc() / 60)
}

/// Device local UTC offset in minutes at a given instant,
/// DST rules for *that* instant included. Scheduled-send
/// labels use this for the send time: applying today's
/// offset to a send after a DST transition (or in another
/// season) would label it an hour off from the clock the
/// device will read when it fires. Android asks
/// `TimeZone.getOffset(instant)`; desktop asks chrono's
/// local zone for the instant. Falls back to the current
/// offset if the platform read fails.
#[must_use]
pub(crate) fn local_utc_offset_minutes_at(millis: u64) -> i32 {
    crate::android::local_utc_offset_minutes_at(millis)
        .and_then(sane_offset_minutes)
        .unwrap_or_else(|| {
            let millis_i64 = i64::try_from(millis).unwrap_or(i64::MAX);
            <chrono::Local as chrono::TimeZone>::timestamp_millis_opt(&chrono::Local, millis_i64)
                .single()
                .map_or_else(local_utc_offset_minutes, |instant| {
                    instant.offset().local_minus_utc() / 60
                })
        })
}

fn load_mute_book(state: &AppState) -> MuteBook {
    let mut book: MuteBook = state
        .store
        .get_app_state(APP_STATE_MUTE_BOOK)
        .ok()
        .flatten()
        .unwrap_or_default();
    // Adopt bool-only mutes from before durations existed.
    if let Ok(conversations) = state.store.list_conversations() {
        for record in &conversations {
            book.adopt_legacy_bool(record);
        }
    }
    book
}

fn save_mute_book(state: &AppState, book: &MuteBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_MUTE_BOOK, book) {
        warn!("mute: could not persist mute book: {e}");
    }
}

fn load_profile_book(state: &AppState) -> NotificationProfileBook {
    state
        .store
        .get_app_state(APP_STATE_NOTIFICATION_PROFILES)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_profile_book(state: &AppState, book: &NotificationProfileBook) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_NOTIFICATION_PROFILES, book)
    {
        warn!("profiles: could not persist profile book: {e}");
    }
}

/// Sweep expired timed mutes / bounded profile activations,
/// resyncing stored conversation bools. Cheap enough for the
/// node tick and for every notify decision.
pub(crate) fn sweep_expired(state: &AppState) {
    let _guard = lock_books();
    let now = now_millis();
    let mut mute_book = load_mute_book(state);
    let changed = mute_book.sweep_expired(now);
    if !changed.is_empty() {
        for id in &changed {
            if let Ok(uuid) = Uuid::parse_str(id) {
                sync_record_muted(state, &mute_book, uuid, now);
            }
        }
        save_mute_book(state, &mute_book);
    }
    let mut profile_book = load_profile_book(state);
    if profile_book.sweep_expired(now) {
        save_profile_book(state, &profile_book);
    }
}

fn sync_record_muted(state: &AppState, book: &MuteBook, conversation_id: Uuid, now: u64) {
    if let Some(mut record) = conversation_record(state, conversation_id)
        && book.sync_record(&mut record, now)
        && let Err(e) = state.store.put_conversation(&record)
    {
        warn!("mute: could not sync conversation muted flag: {e}");
    }
}

/// Whether this conversation is muted right now (timed mutes
/// expire exactly at their deadline). Also resyncs the
/// stored bool when it has gone stale.
#[must_use]
pub(crate) fn conversation_muted(state: &AppState, conversation_id: Uuid) -> bool {
    let _guard = lock_books();
    let now = now_millis();
    let book = load_mute_book(state);
    let muted = book.is_muted(&conversation_id.to_string(), now);
    sync_record_muted(state, &book, conversation_id, now);
    muted
}

/// Muted flag + label for every listed conversation, from
/// ONE book load. ANR slice A: the chat-list refresh called
/// [`conversation_muted`] + [`mute_label`] per row, and each
/// reloaded the mute book AND decrypted every conversation
/// record (`load_mute_book` legacy-bool adoption) — O(rows²)
/// store decrypts on the UI thread at startup, which is how
/// the first frame stayed "Loading chats… / Starting…"
/// past Android's ANR window on a real chat list. Semantics
/// match the per-row pair exactly, including the stored-bool
/// resync.
#[must_use]
pub(crate) fn mute_snapshot(
    state: &AppState,
    conversation_ids: &[Uuid],
) -> std::collections::HashMap<Uuid, (bool, String)> {
    let _guard = lock_books();
    let now = now_millis();
    let book = load_mute_book(state);
    conversation_ids
        .iter()
        .map(|conversation_id| {
            let muted = book.is_muted(&conversation_id.to_string(), now);
            sync_record_muted(state, &book, *conversation_id, now);
            let label = mute_label_for(state, book.state(&conversation_id.to_string()), now);
            (*conversation_id, (muted, label))
        })
        .collect()
}

/// Localised mute label for the chat sheet / row tooltip:
/// empty when unmuted, "Muted" for Always, otherwise the
/// remaining time ("Muted · 37m left" / "Muted · 3h left" /
/// "Muted · 2d left").
#[must_use]
pub(crate) fn mute_label(state: &AppState, conversation_id: Uuid) -> String {
    let _guard = lock_books();
    let now = now_millis();
    let book = load_mute_book(state);
    mute_label_for(state, book.state(&conversation_id.to_string()), now)
}

fn mute_label_for(state: &AppState, mute_state: MuteState, now: u64) -> String {
    match mute_state {
        MuteState::Forever => tr(state, "Muted", "মিউট করা").to_string(),
        MuteState::Until(until) if now < until => {
            let remaining = until - now;
            let (amount, ascii_suffix, bengali_word) = if remaining < 3_600_000 {
                (remaining.div_ceil(60_000), "m", "মিনিট")
            } else if remaining < 86_400_000 {
                (remaining.div_ceil(3_600_000), "h", "ঘণ্টা")
            } else {
                (remaining.div_ceil(86_400_000), "d", "দিন")
            };
            if tr(state, "en", "bn") == "bn" {
                format!("মিউট করা · আরও {amount} {bengali_word}")
            } else {
                format!("Muted · {amount}{ascii_suffix} left")
            }
        }
        MuteState::Unmuted | MuteState::Until(_) => String::new(),
    }
}

/// Name of the active profile silencing this conversation,
/// if any (allowed exceptions return `None`).
#[must_use]
pub(crate) fn profile_suppression(state: &AppState, conversation_id: Uuid) -> Option<String> {
    let _guard = lock_books();
    let book = load_profile_book(state);
    book.suppressing_profile(
        &conversation_id.to_string(),
        now_millis(),
        local_utc_offset_minutes(),
    )
    .map(str::to_string)
}

/// Whether an incoming call from this conversation is
/// silenced by an active profile.
#[must_use]
pub(crate) fn call_suppressed(state: &AppState, conversation_id: Uuid) -> bool {
    let _guard = lock_books();
    let book = load_profile_book(state);
    book.call_suppressed(
        &conversation_id.to_string(),
        now_millis(),
        local_utc_offset_minutes(),
    )
}

/// Whether an incoming call from this peer is silenced:
/// resolved through their direct conversation (the allowed
/// exception key); a caller with no conversation yet is
/// silenced by any active profile that disallows calls.
#[must_use]
pub(crate) fn call_suppressed_for_peer(state: &AppState, peer_id: &str) -> bool {
    let conversation_id = state
        .store
        .list_conversations()
        .unwrap_or_default()
        .into_iter()
        .find(|record| {
            record.kind == "direct" && record.members.iter().any(|member| member == peer_id)
        })
        .map_or_default(|record| record.id);
    let _guard = lock_books();
    let book = load_profile_book(state);
    book.call_suppressed(&conversation_id, now_millis(), local_utc_offset_minutes())
}

/// Whether an incoming group-call invite is silenced by an
/// active profile. The allowed-exception key is the group
/// conversation itself (Signal ties a group call to its
/// group chat); an ad-hoc roster invite with no group falls
/// back to the host's direct conversation, exactly like a
/// 1:1 call from that host. Allow-calls profiles and
/// allowed exceptions still ring.
#[must_use]
pub(crate) fn group_call_suppressed(
    state: &AppState,
    group_id: Option<Uuid>,
    host_peer_id: &str,
) -> bool {
    match group_id {
        Some(group_id) => call_suppressed(state, group_id),
        None => call_suppressed_for_peer(state, host_peer_id),
    }
}

/// Current mute book snapshot (linked-device organisation
/// capture reads through this so the book lock is honoured).
#[must_use]
pub(crate) fn mute_book_snapshot(state: &AppState) -> MuteBook {
    let _guard = lock_books();
    load_mute_book(state)
}

/// Replace the mute book from linked-device organisation
/// sync and resync every stored `muted` bool. Never echoes
/// a sync frame back.
pub(crate) fn apply_synced_mute_book(state: &AppState, book: &MuteBook) {
    let _guard = lock_books();
    save_mute_book(state, book);
    let now = now_millis();
    if let Ok(conversations) = state.store.list_conversations() {
        for record in &conversations {
            if let Ok(uuid) = Uuid::parse_str(&record.id) {
                sync_record_muted(state, book, uuid, now);
            }
        }
    }
}

/// Mute one conversation for a Signal preset code
/// (`"1h" | "8h" | "1d" | "1w" | "always"`).
fn mute_chat(state: &AppState, conversation_id: Uuid, code: &str) -> Result<(), String> {
    let duration =
        MuteDuration::from_code(code).ok_or_else(|| format!("unknown mute duration: {code}"))?;
    let mute_state = {
        let _guard = lock_books();
        let now = now_millis();
        let mut book = load_mute_book(state);
        book.mute(&conversation_id.to_string(), duration, now);
        save_mute_book(state, &book);
        sync_record_muted(state, &book, conversation_id, now);
        book.state(&conversation_id.to_string())
    };
    // Muting here mutes on every own device.
    crate::chat_organization_app::note_local_change(
        state,
        Some(&crate::chat_organization_app::OrgHint::Mute(
            conversation_id,
            mute_state,
        )),
    );
    Ok(())
}

fn unmute_chat(state: &AppState, conversation_id: Uuid) {
    {
        let _guard = lock_books();
        let now = now_millis();
        let mut book = load_mute_book(state);
        book.unmute(&conversation_id.to_string(), now);
        save_mute_book(state, &book);
        sync_record_muted(state, &book, conversation_id, now);
    }
    // Unmuting here unmutes on every own device (explicit
    // tombstone, so a stale sibling mute cannot return).
    crate::chat_organization_app::note_local_change(
        state,
        Some(&crate::chat_organization_app::OrgHint::Mute(
            conversation_id,
            MuteState::Unmuted,
        )),
    );
}

/// Schedule summary for one profile row, e.g.
/// "Mon–Fri · 22:00–07:00" (day names localised).
fn schedule_text(state: &AppState, days_mask: u8, start: u16, end: u16) -> String {
    let english_day_names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let bengali_day_names = ["সোম", "মঙ্গল", "বুধ", "বৃহঃ", "শুক্র", "শনি", "রবি"];
    let bn = tr(state, "en", "bn") == "bn";
    let days = if days_mask == 0x7f {
        tr(state, "Every day", "প্রতিদিন").to_string()
    } else if days_mask == 0x1f {
        tr(state, "Mon–Fri", "সোম–শুক্র").to_string()
    } else if days_mask == 0x60 {
        tr(state, "Sat–Sun", "শনি–রবি").to_string()
    } else {
        (0..7)
            .filter(|day| days_mask & (1u8 << day) != 0)
            .map(|day| {
                if bn {
                    bengali_day_names[day]
                } else {
                    english_day_names[day]
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!("{days} · {}–{}", format_hh_mm(start), format_hh_mm(end))
}

/// Push the profile list + editor state into the UI.
pub(crate) fn refresh_profiles_ui(app: &AppWindow, state: &AppState) {
    let _guard = lock_books();
    let now = now_millis();
    let offset = local_utc_offset_minutes();
    let book = load_profile_book(state);
    let items: Vec<ProfileItem> = book
        .profiles()
        .iter()
        .map(|profile| {
            let manual = book.manual_active_id(now) == Some(profile.id.as_str());
            let active = book.is_active(&profile.id, now, offset);
            let status = if manual {
                tr(state, "On now", "এখন চালু").to_string()
            } else if active {
                tr(state, "On (schedule)", "চালু (সময়সূচি)").to_string()
            } else if profile.schedule_enabled {
                tr(state, "Scheduled", "সময়সূচি দেওয়া").to_string()
            } else {
                tr(state, "Off", "বন্ধ").to_string()
            };
            ProfileItem {
                id: SharedString::from(profile.id.as_str()),
                name: SharedString::from(profile.name.as_str()),
                active,
                manual,
                status: SharedString::from(status),
                schedule_enabled: profile.schedule_enabled,
                schedule_text: SharedString::from(schedule_text(
                    state,
                    profile.days_mask,
                    profile.start_minute,
                    profile.end_minute,
                )),
                allow_calls: profile.allow_calls,
                allowed_count: i32::try_from(profile.allowed_conversations.len()).unwrap_or(0),
            }
        })
        .collect();
    app.set_notif_profiles(ModelRc::new(VecModel::from(items)));
    app.set_notif_profile_sync(sync_opted_in(state));

    // Editor follows the selected profile; a deleted profile
    // closes the editor instead of editing a ghost.
    let editor_id = app.get_profile_editor_id().to_string();
    let Some(profile) = book.profile(&editor_id) else {
        if !editor_id.is_empty() {
            app.set_profile_editor_id(SharedString::from(""));
        }
        return;
    };
    app.set_profile_editor_name(SharedString::from(profile.name.as_str()));
    app.set_profile_editor_schedule_enabled(profile.schedule_enabled);
    app.set_profile_editor_start(SharedString::from(format_hh_mm(profile.start_minute)));
    app.set_profile_editor_end(SharedString::from(format_hh_mm(profile.end_minute)));
    app.set_profile_editor_allow_calls(profile.allow_calls);
    let english_day_names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let bengali_day_names = ["সোম", "মঙ্গল", "বুধ", "বৃহঃ", "শুক্র", "শনি", "রবি"];
    let bn = tr(state, "en", "bn") == "bn";
    let days: Vec<ProfileDayItem> = (0..7)
        .map(|day| ProfileDayItem {
            label: SharedString::from(if bn {
                bengali_day_names[day]
            } else {
                english_day_names[day]
            }),
            selected: profile.days_mask & (1u8 << day) != 0,
        })
        .collect();
    app.set_profile_editor_days(ModelRc::new(VecModel::from(days)));
    let mut conversations = state.store.list_conversations().unwrap_or_default();
    conversations.sort_by(|a, b| a.title.cmp(&b.title));
    let chats: Vec<ProfileChatItem> = conversations
        .iter()
        .filter(|record| !record.is_saved_messages)
        .map(|record| ProfileChatItem {
            id: SharedString::from(record.id.as_str()),
            name: SharedString::from(record.title.as_str()),
            allowed: profile.allows(&record.id),
        })
        .collect();
    app.set_profile_editor_chats(ModelRc::new(VecModel::from(chats)));
}

// ---------------------------------------------------------------------------
// Opt-in sync between own linked devices

/// Persisted sync state: the opt-in flag (default off),
/// whether local state has ever been captured (pre-feature
/// profiles capture as stamp-0 baseline so they union with
/// a sibling's instead of clobbering), the sync book, and
/// allowed-exception keys waiting for a conversation row
/// that has not appeared on this device yet.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ProfileSyncState {
    #[serde(default)]
    opt_in: bool,
    #[serde(default)]
    captured: bool,
    #[serde(default)]
    book: NotificationProfileSyncBook,
    #[serde(default)]
    unresolved: Vec<String>,
}

/// What a local mutation changed that capture cannot diff
/// on its own: a deleted profile is absent precisely
/// because the user deleted it, and manual activation is
/// only captured when the user actually turned a profile
/// on/off (an expired bounded activation sweeping itself
/// off must not stamp a deactivation over a sibling's
/// newer activation — the shared deadline already ends
/// it everywhere at the same moment).
#[derive(Default)]
pub(crate) struct ProfileSyncHint {
    /// Snapshot of the profile being deleted, if any.
    pub deleted: Option<NotificationProfile>,
    /// The user activated/deactivated (or deleted the
    /// active profile).
    pub manual_changed: bool,
}

fn load_sync_state(state: &AppState) -> ProfileSyncState {
    state
        .store
        .get_app_state(APP_STATE_NOTIFICATION_PROFILE_SYNC)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_sync_state(state: &AppState, sync: &ProfileSyncState) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_NOTIFICATION_PROFILE_SYNC, sync)
    {
        warn!("profiles: could not persist profile sync state: {e}");
    }
}

/// Whether the user turned profile sync on on this device.
#[must_use]
pub(crate) fn sync_opted_in(state: &AppState) -> bool {
    load_sync_state(state).opt_in
}

/// The book to send to own devices, when opted in.
#[must_use]
pub(crate) fn sync_snapshot(state: &AppState) -> Option<NotificationProfileSyncBook> {
    let sync = load_sync_state(state);
    sync.opt_in.then_some(sync.book)
}

fn next_stamp(changed_at: Option<u64>, previous: u64) -> u64 {
    changed_at.map_or(previous, |now| now.max(previous.saturating_add(1)))
}

/// Capture the local book into the sync book. With
/// `changed_at`, differing entries stamp as changed then;
/// without it this is the baseline capture (first opt-in /
/// before applying a sibling snapshot) recording
/// pre-existing state at its old stamp. Deletions are
/// never inferred from absence — only the delete hint
/// tombstones — so a profile a sibling created while this
/// device had sync off cannot be deleted by capture here.
fn capture(
    state: &AppState,
    sync: &mut ProfileSyncState,
    changed_at: Option<u64>,
    hint: &ProfileSyncHint,
) {
    let local = load_profile_book(state);
    let conversations = state.store.list_conversations().unwrap_or_default();
    for profile in local.profiles() {
        let mut canonical = profile.clone();
        canonical.allowed_conversations = profile
            .allowed_conversations
            .iter()
            .map(|id| crate::chat_organization_app::key_for_id(state, id, &conversations))
            .collect();
        match sync
            .book
            .profiles
            .iter_mut()
            .find(|entry| entry.profile.id == profile.id)
        {
            Some(entry) => {
                // Exceptions naming chats this device does
                // not have yet stay in the entry; capture
                // must not drop them just because the local
                // book cannot show them.
                for key in &entry.profile.allowed_conversations {
                    if crate::chat_organization_app::resolve_key(state, key, &conversations)
                        .is_none()
                    {
                        canonical.allowed_conversations.insert(key.clone());
                    }
                }
                if entry.deleted || entry.profile != canonical {
                    entry.updated_millis = next_stamp(changed_at, entry.updated_millis);
                    entry.profile = canonical;
                    entry.deleted = false;
                }
            }
            None => sync.book.profiles.push(SyncedNotificationProfile {
                profile: canonical,
                updated_millis: next_stamp(changed_at, 0),
                deleted: false,
            }),
        }
    }
    if let Some(deleted) = &hint.deleted {
        let mut canonical = deleted.clone();
        canonical.allowed_conversations = deleted
            .allowed_conversations
            .iter()
            .map(|id| crate::chat_organization_app::key_for_id(state, id, &conversations))
            .collect();
        match sync
            .book
            .profiles
            .iter_mut()
            .find(|entry| entry.profile.id == deleted.id)
        {
            Some(entry) => {
                entry.profile = canonical;
                entry.deleted = true;
                entry.updated_millis = next_stamp(changed_at, entry.updated_millis);
            }
            None => sync.book.profiles.push(SyncedNotificationProfile {
                profile: canonical,
                updated_millis: next_stamp(changed_at, 0),
                deleted: true,
            }),
        }
    }
    if hint.manual_changed || !sync.captured {
        let (manual_id, manual_until) = local.manual_activation();
        let differs = sync.book.manual.profile_id.as_deref() != manual_id
            || sync.book.manual.until_millis != manual_until;
        if differs || hint.manual_changed {
            sync.book.manual.profile_id = manual_id.map(str::to_string);
            sync.book.manual.until_millis = manual_until;
            sync.book.manual.updated_millis =
                next_stamp(changed_at, sync.book.manual.updated_millis);
        }
    }
    sync.captured = true;
}

/// A local profile mutation happened: capture it (always,
/// so deletions/activations made while sync is off still
/// carry their real stamp if the user opts in later) and,
/// when opted in, fan the book out to own devices.
pub(crate) fn note_local_change(state: &AppState, hint: &ProfileSyncHint) {
    let opted_in = {
        let _guard = lock_books();
        let mut sync = load_sync_state(state);
        capture(state, &mut sync, Some(now_millis()), hint);
        save_sync_state(state, &sync);
        sync.opt_in
    };
    if opted_in {
        crate::linked_devices_app::sync_notification_profiles_to_own_devices(state, false);
    }
}

/// Turn sync on/off on this device. Turning it on captures
/// current state (stamp-0 baseline the first time) and
/// asks opted-in siblings for their merged book back, so
/// both sides converge now instead of at the next edit.
/// Turning it off only stops future sync; nothing is
/// removed here or on siblings.
pub(crate) fn set_sync_opt_in(state: &AppState, enabled: bool) {
    {
        let _guard = lock_books();
        let mut sync = load_sync_state(state);
        sync.opt_in = enabled;
        if enabled {
            let changed_at = sync.captured.then(now_millis);
            capture(state, &mut sync, changed_at, &ProfileSyncHint::default());
        }
        save_sync_state(state, &sync);
    }
    if enabled {
        crate::linked_devices_app::sync_notification_profiles_to_own_devices(state, true);
    }
}

/// Write the sync book into the local profile book,
/// resolving canonical exception keys to local ids.
/// Unresolved keys are remembered for `reapply_if_needed`.
/// Caller holds the books lock.
fn apply_book_to_local(state: &AppState, sync: &mut ProfileSyncState) {
    let conversations = state.store.list_conversations().unwrap_or_default();
    let mut unresolved: Vec<String> = Vec::new();
    let profiles: Vec<NotificationProfile> = sync
        .book
        .profiles
        .iter()
        .filter(|entry| !entry.deleted)
        .map(|entry| {
            let mut profile = entry.profile.clone();
            profile.allowed_conversations = entry
                .profile
                .allowed_conversations
                .iter()
                .filter_map(|key| {
                    let resolved =
                        crate::chat_organization_app::resolve_key(state, key, &conversations);
                    if resolved.is_none() && !unresolved.contains(key) {
                        unresolved.push(key.clone());
                    }
                    resolved
                })
                .collect();
            profile
        })
        .collect();
    let book = NotificationProfileBook::from_parts(
        profiles,
        sync.book.manual.profile_id.clone(),
        sync.book.manual.until_millis,
    );
    save_profile_book(state, &book);
    sync.unresolved = unresolved;
}

/// Apply a sibling's book. Returns whether it was accepted
/// (opted in here, well-formed, not future-stamped) —
/// acceptance, not change, is what earns the one reply a
/// `request_reply` snapshot asks for. Never echoes beyond
/// that. A device that has not opted in drops the frame
/// unstored.
pub(crate) fn apply_synced(state: &AppState, remote: &NotificationProfileSyncBook) -> bool {
    let _guard = lock_books();
    let mut sync = load_sync_state(state);
    if !sync.opt_in {
        return false;
    }
    if !remote.validate() {
        warn!("profiles: malformed sync book; dropped");
        return false;
    }
    // Same clock-skew guard as privacy/organisation sync.
    if remote.newest_stamp() > now_millis().saturating_add(24 * 60 * 60 * 1_000) {
        warn!("profiles: sync book stamped in the future; dropped");
        return false;
    }
    // Baseline-capture local state first so local-only
    // profiles union instead of being replaced.
    capture(state, &mut sync, None, &ProfileSyncHint::default());
    let changed = sync.book.merge(remote);
    if changed {
        apply_book_to_local(state, &mut sync);
    }
    save_sync_state(state, &sync);
    true
}

/// Re-apply when a conversation an allowed exception was
/// waiting for has appeared. Opted-in devices only: with
/// sync off the local book is the user's alone and a stale
/// sync book must never overwrite edits made since.
pub(crate) fn reapply_if_needed(state: &AppState) {
    let sync = load_sync_state(state);
    if !sync.opt_in || sync.unresolved.is_empty() {
        return;
    }
    let conversations = state.store.list_conversations().unwrap_or_default();
    if sync
        .unresolved
        .iter()
        .any(|key| crate::chat_organization_app::resolve_key(state, key, &conversations).is_some())
    {
        let _guard = lock_books();
        let mut sync = load_sync_state(state);
        if sync.opt_in {
            apply_book_to_local(state, &mut sync);
            save_sync_state(state, &sync);
        }
    }
}

/// Snapshot of one local profile (delete hint capture).
fn profile_snapshot(state: &AppState, id: &str) -> Option<NotificationProfile> {
    let _guard = lock_books();
    load_profile_book(state).profile(id).cloned()
}

/// Register every mute/profile callback. Called once from
/// `wire_ui`; every mutation persists immediately (never via
/// the Settings Save button) and repaints the affected list.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
    // One helper for the profile mutations below: apply,
    // persist, repaint; errors surface in Settings.
    fn mutate(
        weak: &Weak<AppWindow>,
        state: &Arc<AppState>,
        hint: &ProfileSyncHint,
        change: impl FnOnce(&mut NotificationProfileBook) -> Result<(), String>,
    ) {
        let result = {
            let _guard = lock_books();
            let mut book = load_profile_book(state);
            match change(&mut book) {
                Ok(()) => {
                    save_profile_book(state, &book);
                    Ok(())
                }
                Err(e) => Err(e),
            }
        };
        match result {
            Ok(()) => {
                // Capture for opt-in sync (and fan out when
                // opted in) before repainting.
                note_local_change(state, hint);
                clear_error(weak);
                if let Some(app) = weak.upgrade() {
                    refresh_profiles_ui(&app, state);
                }
            }
            Err(e) => show_error(weak, &e),
        }
    }

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_mute_chat(move |chat_id, code| {
        let Ok(id) = Uuid::parse_str(chat_id.as_str()) else {
            show_error(&weak, "unknown chat to mute");
            return;
        };
        match mute_chat(&state_clone, id, code.as_str()) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_chats(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_unmute_chat(move |chat_id| {
        let Ok(id) = Uuid::parse_str(chat_id.as_str()) else {
            show_error(&weak, "unknown chat to unmute");
            return;
        };
        unmute_chat(&state_clone, id);
        clear_error(&weak);
        if let Some(app) = weak.upgrade() {
            refresh_chats(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_notif_profile_create(move |name| {
        let id = Uuid::new_v4().to_string();
        mutate(&weak, &state_clone, &ProfileSyncHint::default(), |book| {
            book.create(id.clone(), name.as_str())
                .map_err(|e| e.to_string())
        });
        if let Some(app) = weak.upgrade() {
            // Open the new profile's editor straight away.
            app.set_profile_editor_id(SharedString::from(id));
            app.set_notif_profile_name_input(SharedString::from(""));
            refresh_profiles_ui(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_notif_profile_delete(move |id| {
        let hint = ProfileSyncHint {
            deleted: profile_snapshot(&state_clone, id.as_str()),
            manual_changed: true,
        };
        mutate(&weak, &state_clone, &hint, |book| {
            if book.delete(id.as_str()) {
                Ok(())
            } else {
                Err("unknown notification profile".to_string())
            }
        });
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_notif_profile_activate(move |id, minutes| {
        let now = now_millis();
        // minutes <= 0 = until turned off (Signal's default).
        let until =
            (minutes > 0).then(|| now.saturating_add(u64::try_from(minutes).unwrap_or(0) * 60_000));
        mutate(
            &weak,
            &state_clone,
            &ProfileSyncHint {
                deleted: None,
                manual_changed: true,
            },
            |book| {
                book.activate(id.as_str(), until, now)
                    .map_err(|e| e.to_string())
            },
        );
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_notif_profile_deactivate(move || {
        mutate(
            &weak,
            &state_clone,
            &ProfileSyncHint {
                deleted: None,
                manual_changed: true,
            },
            |book| {
                book.deactivate();
                Ok(())
            },
        );
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_notif_profile_select(move |id| {
        if let Some(app) = weak.upgrade() {
            let current = app.get_profile_editor_id().to_string();
            let next = if current == id.as_str() {
                String::new()
            } else {
                id.to_string()
            };
            app.set_profile_editor_id(SharedString::from(next));
            refresh_profiles_ui(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_notif_profile_toggle_day(move |id, day| {
        mutate(&weak, &state_clone, &ProfileSyncHint::default(), |book| {
            let day = u8::try_from(day).map_err(|_| "unknown weekday".to_string())?;
            book.toggle_schedule_day(id.as_str(), day)
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_notif_profile_save_schedule(move |id, start, end, enabled| {
        let parsed = parse_hh_mm(start.as_str())
            .and_then(|start| parse_hh_mm(end.as_str()).map(|end| (start, end)))
            .map_err(|e| e.to_string());
        mutate(&weak, &state_clone, &ProfileSyncHint::default(), |book| {
            let (start, end) = parsed?;
            let days = book
                .profile(id.as_str())
                .map(|profile| profile.days_mask)
                .ok_or_else(|| "unknown notification profile".to_string())?;
            book.set_schedule(id.as_str(), enabled, days, start, end)
                .map_err(|e| e.to_string())
        });
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_notif_profile_allow_calls(move |id, allow| {
        mutate(&weak, &state_clone, &ProfileSyncHint::default(), |book| {
            book.set_allow_calls(id.as_str(), allow)
                .map_err(|e| e.to_string())
        });
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_notif_profile_toggle_allowed(move |id, conversation_id| {
        mutate(&weak, &state_clone, &ProfileSyncHint::default(), |book| {
            book.toggle_allowed(id.as_str(), conversation_id.as_str())
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_notif_profile_sync_changed(move |enabled| {
        set_sync_opt_in(&state_clone, enabled);
        clear_error(&weak);
        if let Some(app) = weak.upgrade() {
            refresh_profiles_ui(&app, &state_clone);
        }
    });

    refresh_profiles_ui(app, state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_offset_is_a_real_timezone_offset() {
        // Every real UTC offset is within -12:00..=+14:00 and
        // a whole number of minutes.
        let offset = local_utc_offset_minutes();
        assert!((-12 * 60..=14 * 60).contains(&offset), "offset {offset}");
    }

    #[test]
    fn sane_offset_accepts_real_zones_only() {
        // Dhaka, Kathmandu (+05:45), Kiritimati (+14:00),
        // Baker Island (-12:00) are real; anything beyond
        // the extremes is a broken platform read.
        assert_eq!(sane_offset_minutes(360), Some(360));
        assert_eq!(sane_offset_minutes(345), Some(345));
        assert_eq!(sane_offset_minutes(14 * 60), Some(14 * 60));
        assert_eq!(sane_offset_minutes(-12 * 60), Some(-12 * 60));
        assert_eq!(sane_offset_minutes(14 * 60 + 1), None);
        assert_eq!(sane_offset_minutes(-12 * 60 - 1), None);
        assert_eq!(sane_offset_minutes(i32::MAX), None);
    }

    // ANR slice A replay: the once-per-refresh snapshot
    // must answer exactly what the per-row pair answered
    // (muted flag + label), for muted and unmuted rows.
    #[test]
    fn mute_snapshot_matches_per_row_pair() {
        let dir = crate::tests::temp_dir();
        let state = crate::tests::test_state(dir.path());
        let muted = Uuid::now_v7();
        let timed = Uuid::now_v7();
        let plain = Uuid::now_v7();
        mute_chat(&state, muted, "always").unwrap();
        mute_chat(&state, timed, "1h").unwrap();
        let snapshot = mute_snapshot(&state, &[muted, timed, plain]);
        for id in [muted, timed, plain] {
            assert_eq!(
                snapshot.get(&id),
                Some(&(conversation_muted(&state, id), mute_label(&state, id))),
                "conversation {id}"
            );
        }
        assert!(snapshot[&muted].0 && !snapshot[&plain].0);
    }
}
