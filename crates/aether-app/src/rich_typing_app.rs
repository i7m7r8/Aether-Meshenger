//! Rich typing-action *sending* from the composer.
//!
//! The receive side already honoured rich `typing_action`
//! frames (recording voice, sending photo, …) and rendered
//! them in the header / group rows, but this app only ever
//! *sent* the legacy boolean "typing" — so a peer never saw
//! us recording a voice note or sending a photo, and our own
//! direct-chat rows never showed a rich action either (they
//! fell back to the plain localised "typing…").
//!
//! Wire choice: plain text typing keeps the legacy boolean
//! envelope field, so older peers still see "typing…"; every
//! richer action goes out as a ratchet-encrypted
//! `typing_action` custom frame ([`TypingFrame`]), which is
//! the only shape that can carry the action. Sending both for
//! a rich action would be wrong: the legacy frame would land
//! as action `Typing` and could overwrite the rich one.
//!
//! Pure helpers only; `lib.rs` owns the state, the node queue
//! and the composer hooks. Every send still goes through the
//! typing-indicators privacy gate in `lib.rs` — with the
//! toggle off, no action frame of any kind is sent.

use std::time::Duration;

use aether_messaging::typing::TypingAction;
use uuid::Uuid;

use crate::group_typing_app;

/// Minimum gap between repeat frames for the same
/// conversation + action + active state. Matches the wire
/// module's refresh cadence and stays well inside the 6 s
/// receiver TTL, so a 4 s refresh loop never lets the
/// indicator lapse between frames.
pub(crate) const ACTION_THROTTLE: Duration = Duration::from_secs(3);

/// How often a long-running composer action (voice / video
/// recording, sticker picker open, media transfer) re-sends
/// its active frame so the peer's 6 s TTL never expires
/// mid-action.
pub(crate) const ACTION_REFRESH_MILLIS: u64 = 4_000;

/// Whether `action` travels as the legacy boolean indicator
/// (text typing only, for older peers) instead of a rich
/// `typing_action` frame.
pub(crate) fn uses_legacy_wire(action: TypingAction) -> bool {
    action == TypingAction::Typing
}

/// The rich action announced while media of `kind` is being
/// transferred, or `None` when announcing one would be a lie
/// or a duplicate: voice / video notes already announced
/// "recording …" and stop when the note is sent (a picked
/// audio file shares the `voice` kind and cannot be told
/// apart here, so it announces nothing rather than calling
/// a voice note a file). Stickers and GIFs announce their
/// own sending actions, distinct from the sticker picker's
/// earlier "choosing sticker…".
pub(crate) fn action_for_media_kind(kind: &str) -> Option<TypingAction> {
    match kind {
        "image" => Some(TypingAction::SendingPhoto),
        "video" => Some(TypingAction::SendingVideo),
        "file" | "audio" | "document" => Some(TypingAction::SendingFile),
        "sticker" => Some(TypingAction::SendingSticker),
        "gif" => Some(TypingAction::SendingGif),
        _ => None,
    }
}

/// Throttle decision for one outgoing action frame, given
/// the last frame we sent as `(conversation, action, active,
/// elapsed since)`. A change of conversation, action or
/// active state always goes out at once (start / stop /
/// switching from typing to recording must not wait); an
/// identical repeat is suppressed inside [`ACTION_THROTTLE`]
/// so keystrokes and refresh loops cannot flood the ratchet.
pub(crate) fn should_send(
    previous: Option<(Uuid, TypingAction, bool, Duration)>,
    conversation_id: Uuid,
    action: TypingAction,
    active: bool,
) -> bool {
    match previous {
        Some((prev_conv, prev_action, prev_active, elapsed)) => {
            prev_conv != conversation_id
                || prev_action != action
                || prev_active != active
                || elapsed >= ACTION_THROTTLE
        }
        None => true,
    }
}

/// Whether a long-running action should re-send its active
/// frame now, given when it last sent one (unix millis).
pub(crate) fn refresh_due(last_sent_millis: u64, now_millis: u64) -> bool {
    now_millis.saturating_sub(last_sent_millis) >= ACTION_REFRESH_MILLIS
}

/// Chat-list row line for a direct chat's rich action:
/// "recording voice…" / "ভয়েস রেকর্ড করছেন…" — no name (the
/// row title already is the name) and no "is" (Telegram /
/// Signal row style). Plain typing returns empty so the row
/// keeps the localised `S.typing` string from the UI.
pub(crate) fn row_text(action: TypingAction, bn: bool) -> String {
    // Plain typing keeps the UI string; an unknown future
    // action is ignored and shows nothing.
    if action == TypingAction::Typing || !action.is_known() {
        return String::new();
    }
    let phrase = group_typing_app::action_phrase(action, false, bn);
    phrase.strip_prefix("is ").unwrap_or(phrase).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_text_typing_uses_the_legacy_wire() {
        assert!(uses_legacy_wire(TypingAction::Typing));
        for action in [
            TypingAction::RecordingVoice,
            TypingAction::RecordingVideoNote,
            TypingAction::SendingPhoto,
            TypingAction::SendingVideo,
            TypingAction::SendingFile,
            TypingAction::ChoosingSticker,
            TypingAction::SendingSticker,
            TypingAction::SendingGif,
        ] {
            assert!(!uses_legacy_wire(action), "{action:?}");
        }
    }

    #[test]
    fn media_kinds_map_to_honest_actions() {
        assert_eq!(
            action_for_media_kind("image"),
            Some(TypingAction::SendingPhoto)
        );
        assert_eq!(
            action_for_media_kind("video"),
            Some(TypingAction::SendingVideo)
        );
        assert_eq!(
            action_for_media_kind("file"),
            Some(TypingAction::SendingFile)
        );
        assert_eq!(
            action_for_media_kind("sticker"),
            Some(TypingAction::SendingSticker)
        );
        assert_eq!(action_for_media_kind("gif"), Some(TypingAction::SendingGif));
        // Recorded notes already announced "recording …"
        // (picked audio shares the `voice` kind, so it stays
        // silent too).
        assert_eq!(action_for_media_kind("voice"), None);
        assert_eq!(action_for_media_kind("video_note"), None);
        assert_eq!(action_for_media_kind(""), None);
    }

    #[test]
    fn throttle_suppresses_repeats_but_never_changes() {
        let conv = Uuid::now_v7();
        let other = Uuid::now_v7();
        let fresh = Some((
            conv,
            TypingAction::RecordingVoice,
            true,
            Duration::from_secs(1),
        ));
        // Identical repeat inside the window: suppressed.
        assert!(!should_send(
            fresh,
            conv,
            TypingAction::RecordingVoice,
            true
        ));
        // Stop, action switch and conversation switch go out
        // at once, however fresh the last frame is.
        assert!(should_send(
            fresh,
            conv,
            TypingAction::RecordingVoice,
            false
        ));
        assert!(should_send(fresh, conv, TypingAction::Typing, true));
        assert!(should_send(
            fresh,
            other,
            TypingAction::RecordingVoice,
            true
        ));
        // A repeat after the throttle window refreshes the
        // peer's TTL.
        let stale = Some((conv, TypingAction::RecordingVoice, true, ACTION_THROTTLE));
        assert!(should_send(stale, conv, TypingAction::RecordingVoice, true));
        assert!(should_send(None, conv, TypingAction::Typing, true));
    }

    #[test]
    fn refresh_cadence_stays_inside_the_receiver_ttl() {
        assert!(!refresh_due(10_000, 10_000));
        assert!(!refresh_due(10_000, 13_999));
        assert!(refresh_due(10_000, 14_000));
        // Clock going backwards never fires early.
        assert!(!refresh_due(10_000, 9_000));
        // Refresh + throttle must both fit in the 6 s TTL.
        const { assert!(ACTION_REFRESH_MILLIS < 6_000) };
        assert!(ACTION_THROTTLE < Duration::from_secs(6));
    }

    #[test]
    fn direct_row_text_names_the_action_not_the_person() {
        assert_eq!(row_text(TypingAction::Typing, false), "");
        assert_eq!(row_text(TypingAction::Typing, true), "");
        assert_eq!(
            row_text(TypingAction::RecordingVoice, false),
            "recording voice…"
        );
        assert_eq!(
            row_text(TypingAction::SendingPhoto, false),
            "sending a photo…"
        );
        assert_eq!(
            row_text(TypingAction::ChoosingSticker, false),
            "choosing a sticker…"
        );
        assert_eq!(
            row_text(TypingAction::SendingSticker, false),
            "sending a sticker…"
        );
        assert_eq!(row_text(TypingAction::SendingGif, false), "sending a GIF…");
        assert_eq!(
            row_text(TypingAction::SendingSticker, true),
            "স্টিকার পাঠাচ্ছেন…"
        );
        assert_eq!(row_text(TypingAction::SendingGif, true), "GIF পাঠাচ্ছেন…");
        assert_eq!(
            row_text(TypingAction::RecordingVoice, true),
            "ভয়েস রেকর্ড করছেন…"
        );
    }
}
