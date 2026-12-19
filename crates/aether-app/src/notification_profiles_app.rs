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

use std::sync::{Arc, Mutex};

use aether_messaging::mute::{MuteBook, MuteDuration, MuteState};
use aether_messaging::notification_profiles::{NotificationProfileBook, format_hh_mm, parse_hh_mm};
use slint::{ModelRc, SharedString, VecModel, Weak};
use tracing::warn;
use uuid::Uuid;

use crate::{
    AppState, AppWindow, ProfileChatItem, ProfileDayItem, ProfileItem, clear_error,
    conversation_record, now_millis, refresh_chats, show_error, tr,
};

const APP_STATE_MUTE_BOOK: &str = "mute_book";
const APP_STATE_NOTIFICATION_PROFILES: &str = "notification_profiles";

/// Serialises read-modify-write of both books.
static BOOKS_LOCK: Mutex<()> = Mutex::new(());

fn lock_books() -> std::sync::MutexGuard<'static, ()> {
    BOOKS_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Device local UTC offset in minutes (east positive), from
/// the platform timezone database via chrono — Android and
/// desktop alike. Schedule evaluation is the only consumer.
#[must_use]
pub(crate) fn local_utc_offset_minutes() -> i32 {
    chrono::Local::now().offset().local_minus_utc() / 60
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
    if let Some(mut record) = conversation_record(state, conversation_id) {
        if book.sync_record(&mut record, now) {
            if let Err(e) = state.store.put_conversation(&record) {
                warn!("mute: could not sync conversation muted flag: {e}");
            }
        }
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

/// Localised mute label for the chat sheet / row tooltip:
/// empty when unmuted, "Muted" for Always, otherwise the
/// remaining time ("Muted · 37m left" / "Muted · 3h left" /
/// "Muted · 2d left").
#[must_use]
pub(crate) fn mute_label(state: &AppState, conversation_id: Uuid) -> String {
    let _guard = lock_books();
    let now = now_millis();
    let book = load_mute_book(state);
    match book.state(&conversation_id.to_string()) {
        MuteState::Unmuted => String::new(),
        MuteState::Forever => tr(state, "Muted", "মিউট করা").to_string(),
        MuteState::Until(until) if now < until => {
            let remaining = until - now;
            let (amount, unit_en, unit_bn) = if remaining < 3_600_000 {
                (remaining.div_ceil(60_000), "m", "মিনিট")
            } else if remaining < 86_400_000 {
                (remaining.div_ceil(3_600_000), "h", "ঘণ্টা")
            } else {
                (remaining.div_ceil(86_400_000), "d", "দিন")
            };
            if tr(state, "en", "bn") == "bn" {
                format!("মিউট করা · আরও {amount} {unit_bn}")
            } else {
                format!("Muted · {amount}{unit_en} left")
            }
        }
        MuteState::Until(_) => String::new(),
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
        .map(|record| record.id)
        .unwrap_or_default();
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

/// Mute one conversation for a Signal preset code
/// (`"1h" | "8h" | "1d" | "1w" | "always"`).
fn mute_chat(state: &AppState, conversation_id: Uuid, code: &str) -> Result<(), String> {
    let duration =
        MuteDuration::from_code(code).ok_or_else(|| format!("unknown mute duration: {code}"))?;
    let _guard = lock_books();
    let now = now_millis();
    let mut book = load_mute_book(state);
    book.mute(&conversation_id.to_string(), duration, now);
    save_mute_book(state, &book);
    sync_record_muted(state, &book, conversation_id, now);
    Ok(())
}

fn unmute_chat(state: &AppState, conversation_id: Uuid) {
    let _guard = lock_books();
    let now = now_millis();
    let mut book = load_mute_book(state);
    book.unmute(&conversation_id.to_string(), now);
    save_mute_book(state, &book);
    sync_record_muted(state, &book, conversation_id, now);
}

/// Schedule summary for one profile row, e.g.
/// "Mon–Fri · 22:00–07:00" (day names localised).
fn schedule_text(state: &AppState, days_mask: u8, start: u16, end: u16) -> String {
    let names_en = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let names_bn = ["সোম", "মঙ্গল", "বুধ", "বৃহঃ", "শুক্র", "শনি", "রবি"];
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
            .map(|day| if bn { names_bn[day] } else { names_en[day] })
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
    let names_en = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let names_bn = ["সোম", "মঙ্গল", "বুধ", "বৃহঃ", "শুক্র", "শনি", "রবি"];
    let bn = tr(state, "en", "bn") == "bn";
    let days: Vec<ProfileDayItem> = (0..7)
        .map(|day| ProfileDayItem {
            label: SharedString::from(if bn { names_bn[day] } else { names_en[day] }),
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

/// Register every mute/profile callback. Called once from
/// `wire_ui`; every mutation persists immediately (never via
/// the Settings Save button) and repaints the affected list.
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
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

    // One helper for the profile mutations below: apply,
    // persist, repaint; errors surface in Settings.
    fn mutate(
        weak: &Weak<AppWindow>,
        state: &Arc<AppState>,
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
    app.on_notif_profile_create(move |name| {
        let id = Uuid::new_v4().to_string();
        mutate(&weak, &state_clone, |book| {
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
        mutate(&weak, &state_clone, |book| {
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
        mutate(&weak, &state_clone, |book| {
            book.activate(id.as_str(), until, now)
                .map_err(|e| e.to_string())
        });
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_notif_profile_deactivate(move || {
        mutate(&weak, &state_clone, |book| {
            book.deactivate();
            Ok(())
        });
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
        mutate(&weak, &state_clone, |book| {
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
        mutate(&weak, &state_clone, |book| {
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
        mutate(&weak, &state_clone, |book| {
            book.set_allow_calls(id.as_str(), allow)
                .map_err(|e| e.to_string())
        });
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_notif_profile_toggle_allowed(move |id, conversation_id| {
        mutate(&weak, &state_clone, |book| {
            book.toggle_allowed(id.as_str(), conversation_id.as_str())
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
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
}
