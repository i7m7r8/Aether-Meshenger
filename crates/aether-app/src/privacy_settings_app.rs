//! Identity-level privacy settings, synced between own
//! linked devices.
//!
//! Audit finding: every privacy choice was per-device. A
//! user could turn read receipts, typing indicators,
//! presence/story visibility, metadata stripping or
//! always-relay off on the phone while a linked tablet kept
//! the old value and kept leaking exactly what the user had
//! just opted out of. This module snapshots the identity-
//! level choices ([`PrivacySettingsSync`]) and fans them out
//! ratchet-sealed to own devices on every local change and
//! on link approval; receivers merge last-writer-wins and
//! never echo.
//!
//! Deliberately NOT synced (device-local by nature):
//! app-lock enable/timeout/biometric (the PIN verifier never
//! leaves its device, and syncing "lock on" to a device with
//! no PIN would lock the user out), notifications and push
//! registration, DHT/STUN/relay/TURN configuration and TURN
//! credentials (network consent + secrets stay where they
//! were entered; always-relay itself does sync, so a sibling
//! without TURN fails closed rather than dialling direct),
//! peer-relay volunteering / peer-help consent (battery and
//! bandwidth consent is per device), language/theme/font
//! scale (presentation), and the username itself (identity
//! profile, not a privacy toggle — only its discovery
//! privacy syncs).

use std::sync::Arc;

use aether_messaging::linked_devices::PrivacySettingsSync;
use slint::{SharedString, Weak};
use tracing::warn;

use crate::{AppState, AppWindow, ExtraSettings, now_millis, save_extra_settings};

/// Encrypted-store key: millis of the newest privacy
/// snapshot this device made or applied. Absent = never
/// synced, which is what lets a pre-sync snapshot
/// (`updated_millis == 0`, sent at link approval) land on a
/// freshly linked device exactly once.
const APP_STATE_PRIVACY_SETTINGS_UPDATED: &str = "privacy_settings_updated_millis";

/// A snapshot stamped further than this into the future is
/// refused: one sibling with a badly wrong clock must not
/// poison last-writer-wins and freeze privacy settings on
/// every other device until that date arrives.
const MAX_FUTURE_SKEW_MILLIS: u64 = 24 * 60 * 60 * 1_000;

/// Newest snapshot stamp held here (0 = never synced;
/// the link-approval snapshot carries it so it cannot
/// overwrite a newer change on the sibling).
#[must_use]
pub fn updated_millis(state: &AppState) -> u64 {
    stored_updated_millis(state).unwrap_or(0)
}

fn stored_updated_millis(state: &AppState) -> Option<u64> {
    state
        .store
        .get_app_state::<u64>(APP_STATE_PRIVACY_SETTINGS_UPDATED)
        .ok()
        .flatten()
}

fn save_updated_millis(state: &AppState, updated_millis: u64) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_PRIVACY_SETTINGS_UPDATED, &updated_millis)
    {
        warn!("could not save privacy-settings sync time: {e}");
    }
}

/// Current identity-level privacy choices as a snapshot.
/// Values are normalised to the exact wire shape, so a
/// legacy/hand-edited stored value can never produce a
/// snapshot receivers would refuse.
#[must_use]
pub fn snapshot(state: &AppState) -> PrivacySettingsSync {
    let extra = state
        .extra_settings
        .lock()
        .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
    let settings = state.store.settings().unwrap_or_default();
    PrivacySettingsSync {
        read_receipts: settings.read_receipts,
        typing_indicators: settings.typing_indicators,
        presence_privacy: match extra.presence_privacy.as_str() {
            "everyone" => "everyone",
            "hidden" => "hidden",
            _ => "contacts_only",
        }
        .to_string(),
        story_privacy: if extra.story_privacy == "hidden" {
            "hidden"
        } else {
            "contacts"
        }
        .to_string(),
        story_view_receipts: extra.story_view_receipts,
        username_privacy: match extra.username_privacy.as_str() {
            "everyone" => "everyone",
            "nobody" => "nobody",
            _ => "contacts_only",
        }
        .to_string(),
        strip_media_metadata: extra.strip_media_metadata,
        rename_attachments: extra.rename_attachments,
        cover_traffic: extra.cover_traffic.min(2),
        clipboard_clear_secs: crate::clipboard_app::normalize_clear_secs(
            extra.clipboard_clear_secs,
        ),
        always_relay_calls: settings.turn_relay_only,
        screenshot_block: extra.screenshot_block,
        incognito_keyboard: extra.incognito_keyboard,
    }
}

/// A local privacy choice just changed: stamp it (strictly
/// newer than anything this device has made or applied, so
/// same-millis changes still win) and fan the snapshot out
/// to own linked devices. Call after the change is
/// persisted; with no linked devices this only records the
/// stamp, so a later link approval sends a snapshot that
/// cannot overwrite a newer change made on the sibling.
pub fn local_change(state: &AppState) {
    let updated = now_millis().max(stored_updated_millis(state).map_or(0, |held| held + 1));
    save_updated_millis(state, updated);
    crate::linked_devices_app::sync_privacy_settings_to_own_devices(state, updated);
}

/// Apply a snapshot from an own linked device. Returns true
/// when it landed. Refused whole — never partially — when
/// the shape is invalid, the stamp is implausibly future,
/// or it is not newer than the snapshot already held
/// (replays and stale copies cannot resurrect an old,
/// weaker privacy choice). Applying never echoes.
pub fn apply_synced(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    settings: &PrivacySettingsSync,
    updated_millis: u64,
) -> bool {
    if !settings.is_valid() {
        warn!("sync-privacy-settings with invalid shape; dropped");
        return false;
    }
    if updated_millis > now_millis().saturating_add(MAX_FUTURE_SKEW_MILLIS) {
        warn!("sync-privacy-settings stamped too far in the future; dropped");
        return false;
    }
    if stored_updated_millis(state).is_some_and(|held| updated_millis <= held) {
        return false;
    }

    // SettingsRecord half (read/typing/always-relay).
    let Ok(mut record) = state.store.settings() else {
        warn!("sync-privacy-settings: settings unreadable; dropped");
        return false;
    };
    record.read_receipts = settings.read_receipts;
    record.typing_indicators = settings.typing_indicators;
    record.turn_relay_only = settings.always_relay_calls;
    if let Err(e) = state.store.put_settings(&record) {
        warn!("could not persist synced privacy settings: {e}");
        return false;
    }

    // ExtraSettings half; every non-privacy field is kept
    // exactly as this device has it.
    let mut extra = state
        .extra_settings
        .lock()
        .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
    extra
        .presence_privacy
        .clone_from(&settings.presence_privacy);
    extra.story_privacy.clone_from(&settings.story_privacy);
    extra.story_view_receipts = settings.story_view_receipts;
    extra
        .username_privacy
        .clone_from(&settings.username_privacy);
    extra.strip_media_metadata = settings.strip_media_metadata;
    extra.rename_attachments = settings.rename_attachments;
    extra.cover_traffic = settings.cover_traffic;
    extra.clipboard_clear_secs = settings.clipboard_clear_secs;
    extra.screenshot_block = settings.screenshot_block;
    extra.incognito_keyboard = settings.incognito_keyboard;
    if let Err(e) = save_extra_settings(&state.store, &state.data_dir, &extra) {
        warn!("could not persist synced privacy settings: {e}");
        return false;
    }
    if let Ok(mut guard) = state.extra_settings.lock() {
        *guard = extra;
    }
    save_updated_millis(state, updated_millis);

    // Live side effects, same as flipping the toggles here:
    // clipboard delay reschedules any pending clear,
    // presence re-announces under the new choice, and
    // typing-off sends one final stopped frame and clears
    // recorded peer typing (reciprocity applies at once).
    crate::clipboard_app::set_clear_secs(settings.clipboard_clear_secs);
    // slice1 (falsification P1-1): synced flip syncs the
    // pkarr gate + relay advert + announcement freshness
    // immediately, exactly like a local toggle — without
    // this the endpoint record could publish for ~1s
    // (until the next rendezvous tick) after a synced hide.
    crate::contact_presence::apply_hidden_flip_side_effects(
        state,
        settings.presence_privacy == "hidden",
    );
    crate::contact_presence::send_presence_heartbeats(
        state,
        if settings.presence_privacy == "hidden" {
            aether_messaging::presence::PresenceState::Offline
        } else {
            aether_messaging::presence::PresenceState::Online
        },
    );
    if !settings.typing_indicators {
        crate::send_typing_stop(state);
        if let Ok(mut guard) = state.peer_typing.lock() {
            guard.clear();
        }
    }

    // Repaint every control the snapshot owns (plus the
    // surfaces reciprocity changes: seen ticks, typing
    // headers, story row, presence) on the UI thread;
    // FLAG_SECURE / incognito keyboard must apply there too.
    let weak = weak.clone();
    let state = state.clone();
    let settings = settings.clone();
    let _ = slint::invoke_from_event_loop(move || {
        crate::apply_screenshot_block(settings.screenshot_block);
        crate::apply_incognito_keyboard(settings.incognito_keyboard);
        if let Some(app) = weak.upgrade() {
            refresh_ui(&app, &state, &settings);
            crate::refresh_chats(&app, &state);
            crate::refresh_messages(&app, &state);
            crate::refresh_contacts(&app, &state);
            crate::sync_typing_ui(&app, &state);
            crate::stories_app::refresh_stories_row(&app, &state);
        }
    });
    true
}

/// Repaint the Settings controls a privacy snapshot owns.
fn refresh_ui(app: &AppWindow, state: &Arc<AppState>, settings: &PrivacySettingsSync) {
    app.set_read_receipts(settings.read_receipts);
    app.set_typing_indicators(settings.typing_indicators);
    app.set_turn_relay_only(settings.always_relay_calls);
    app.set_presence_privacy(SharedString::from(
        match settings.presence_privacy.as_str() {
            "everyone" => "everyone",
            "hidden" => "hidden",
            _ => "contacts",
        },
    ));
    app.set_story_privacy(SharedString::from(settings.story_privacy.clone()));
    app.set_story_view_receipts(settings.story_view_receipts);
    app.set_strip_media_metadata(settings.strip_media_metadata);
    app.set_rename_attachments(settings.rename_attachments);
    app.set_cover_traffic(i32::from(settings.cover_traffic));
    app.set_clipboard_clear_secs(i32::try_from(settings.clipboard_clear_secs).unwrap_or(60));
    app.set_screenshot_block(settings.screenshot_block);
    app.set_incognito_keyboard(settings.incognito_keyboard);
    crate::refresh_username_ui(app, state);
}

#[cfg(test)]
mod tests {
    use aether_messaging::linked_devices::PrivacySettingsSync;

    fn valid() -> PrivacySettingsSync {
        PrivacySettingsSync {
            read_receipts: false,
            typing_indicators: false,
            presence_privacy: "hidden".into(),
            story_privacy: "hidden".into(),
            story_view_receipts: false,
            username_privacy: "nobody".into(),
            strip_media_metadata: true,
            rename_attachments: true,
            cover_traffic: 2,
            clipboard_clear_secs: 15,
            always_relay_calls: true,
            screenshot_block: true,
            incognito_keyboard: true,
        }
    }

    #[test]
    fn valid_snapshot_passes_and_weakening_shapes_refuse() {
        assert!(valid().is_valid());
        // Unknown enum values refuse the whole snapshot: a
        // malformed frame must never silently map to a
        // weaker (or invented) privacy choice.
        let mut bad = valid();
        bad.presence_privacy = "public".into();
        assert!(!bad.is_valid());
        let mut bad = valid();
        bad.story_privacy = "everyone".into();
        assert!(!bad.is_valid());
        let mut bad = valid();
        bad.username_privacy = "friends".into();
        assert!(!bad.is_valid());
        let mut bad = valid();
        bad.cover_traffic = 3;
        assert!(!bad.is_valid());
        let mut bad = valid();
        bad.clipboard_clear_secs = 45;
        assert!(!bad.is_valid());
        // "Never clear" is a real user choice and stays valid.
        let mut never = valid();
        never.clipboard_clear_secs = 0;
        assert!(never.is_valid());
    }
}
