//! Typing-indicator privacy, Signal style.
//!
//! The toggle (`SettingsRecord::typing_indicators`, default
//! on) governs both directions, with reciprocity:
//!
//! - On: composing in a direct or group chat sends throttled
//!   typing frames to the peer / every other group member, and peers' typing actions show in
//!   the chat header and the chat-list row.
//! - Off: no typing frame is ever sent — and other people's
//!   typing actions are not displayed either, on any surface
//!   (header line or chat-list row). Incoming active frames
//!   are dropped rather than recorded, so turning the toggle
//!   back on cannot resurrect a stale "typing…" from while it
//!   was off. You only see typing from people you share
//!   yours with.
//!
//! The toggle persists immediately on tap (never via the
//! Settings Save button), like read receipts: flipping it
//! off in Settings and leaving without saving must not keep
//! sending typing frames. Turning it off while the peer is
//! currently seeing us type sends one final stopped frame,
//! so their indicator clears at once instead of lingering
//! until its TTL (see `send_typing_stop` in `lib.rs`).

use std::time::Duration;

use tracing::warn;

use crate::AppState;

/// Whether typing indicators are enabled. Fail-closed:
/// unreadable settings send nothing and display nothing.
pub(crate) fn enabled(state: &AppState) -> bool {
    state
        .store
        .settings()
        .is_ok_and(|settings| settings.typing_indicators)
}

/// Whether a recorded peer-typing entry may be shown: only
/// while the toggle is on (reciprocity) and the entry is
/// still fresh. The canonical display gate: `peer_is_typing`
/// in `lib.rs` routes every typing surface through it.
pub(crate) fn should_show(enabled: bool, elapsed: Duration, ttl: Duration) -> bool {
    enabled && elapsed <= ttl
}

/// Whether an incoming typing frame may be recorded. Active
/// frames are dropped while the toggle is off — recording
/// them would let a later re-enable display typing that
/// happened while the user had opted out. Stopped frames
/// are always processed so any recorded entry clears. Pure,
/// for tests.
pub(crate) fn should_record(enabled: bool, active: bool) -> bool {
    enabled || !active
}

/// Persist the toggle immediately (Settings tap, never the
/// Save button) and report success.
pub(crate) fn set_enabled(state: &AppState, on: bool) -> bool {
    match state.store.settings() {
        Ok(mut settings) => {
            settings.typing_indicators = on;
            match state.store.put_settings(&settings) {
                Ok(()) => true,
                Err(e) => {
                    warn!("failed to save typing indicators: {e}");
                    false
                }
            }
        }
        Err(e) => {
            warn!("failed to load settings for typing indicators: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reciprocity_hides_peer_typing_when_off() {
        let ttl = Duration::from_secs(6);
        // On + fresh: shown. On + stale: hidden.
        assert!(should_show(true, Duration::from_secs(2), ttl));
        assert!(!should_show(true, Duration::from_secs(7), ttl));
        // Off: never shown, however fresh (reciprocity).
        assert!(!should_show(false, Duration::ZERO, ttl));
    }

    #[test]
    fn active_frames_dropped_while_off_stopped_always_clears() {
        assert!(should_record(true, true));
        assert!(should_record(true, false));
        // Off: active frames are not recorded, so re-enabling
        // cannot resurrect them; stopped frames still clear.
        assert!(!should_record(false, true));
        assert!(should_record(false, false));
    }
}
