//! Typing indicator wire + tracker.
//!
//! The legacy boolean indicator ([`TypingIndicator`], envelope
//! field `typing`, `MessagingSession::send_typing_via_node`)
//! stays for compatibility. This module adds the richer wire
//! frame — kind `typing_action` over the [`CustomFrame`]
//! passthrough — with the action (typing / recording voice /
//! sending photo ...), a send timestamp and a TTL, plus the
//! receiver-side [`TypingTracker`] that expires stale indicators
//! and the sender-side [`TypingThrottle`] that keeps keystrokes
//! from flooding the ratchet.
//!
//! Privacy: typing frames are only sent when the user enabled
//! them; [`TypingThrottle::should_send`] takes that toggle and
//! never sends when it is off. Receivers must only honour a
//! frame whose `peer_id` equals the authenticated envelope
//! sender ([`TypingTracker::record`] enforces it).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::Result;
use crate::envelope::CustomFrame;
use crate::types::TypingIndicator;

/// `CustomFrame.kind` for typing-action frames.
pub const TYPING_ACTION_KIND: &str = "typing_action";
/// Default indicator lifetime: refreshed while typing, then the
/// receiver drops it after this long with no refresh.
pub const TYPING_TTL_MILLIS: u64 = 6_000;
/// Minimum gap between repeated "still typing" frames.
pub const TYPING_REFRESH_MILLIS: u64 = 3_000;
/// Frames claiming to be from further than this in the future
/// (peer clock skew) are dropped.
pub const TYPING_MAX_FUTURE_SKEW_MILLIS: u64 = 60_000;

/// What the peer is doing in the conversation.
///
/// Forward compatibility: an action string this build does not
/// know (sent by a newer peer) deserialises as
/// [`TypingAction::Unknown`] instead of failing the whole
/// frame, and every receive path ignores it — never displayed,
/// never an error, and a stopped unknown action does not clear
/// a known indicator. `Unknown` is never sent by this build.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum TypingAction {
    /// Typing a text message.
    Typing,
    /// Recording a voice note.
    RecordingVoice,
    /// Recording a round video note.
    RecordingVideoNote,
    /// Sending a photo.
    SendingPhoto,
    /// Sending a video.
    SendingVideo,
    /// Sending a file.
    SendingFile,
    /// Choosing a sticker.
    ChoosingSticker,
    /// Sending a sticker.
    SendingSticker,
    /// Sending a GIF.
    SendingGif,
    /// An action from a newer peer that this build does not
    /// understand. Ignored on receipt; never sent.
    #[serde(other)]
    Unknown,
}

impl TypingAction {
    /// Whether this build understands the action. Unknown
    /// (future) actions are ignored everywhere.
    #[must_use]
    pub fn is_known(self) -> bool {
        !matches!(self, Self::Unknown)
    }

    /// UI label, e.g. "typing…" / "recording voice…".
    /// `Unknown` is filtered before display; it maps to the
    /// generic label only as a defensive fallback.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Typing | Self::Unknown => "typing…",
            Self::RecordingVoice => "recording voice…",
            Self::RecordingVideoNote => "recording video…",
            Self::SendingPhoto => "sending photo…",
            Self::SendingVideo => "sending video…",
            Self::SendingFile => "sending file…",
            Self::ChoosingSticker => "choosing sticker…",
            Self::SendingSticker => "sending sticker…",
            Self::SendingGif => "sending GIF…",
        }
    }
}

/// One typing-action wire frame (JSON payload of a
/// [`CustomFrame`] with kind [`TYPING_ACTION_KIND`]).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TypingFrame {
    /// Conversation the action is in.
    pub conversation_id: Uuid,
    /// Acting peer; must equal the envelope sender.
    pub peer_id: String,
    /// The action.
    pub action: TypingAction,
    /// `true` = started/continuing, `false` = stopped.
    pub active: bool,
    /// Unix millis when sent (sender clock).
    pub sent_millis: u64,
    /// How long the receiver should show it without a refresh.
    #[serde(default = "default_ttl")]
    pub ttl_millis: u64,
}

fn default_ttl() -> u64 {
    TYPING_TTL_MILLIS
}

impl TypingFrame {
    /// A "started/continuing" frame with the default TTL.
    #[must_use]
    pub fn active(
        conversation_id: Uuid,
        peer_id: String,
        action: TypingAction,
        now_millis: u64,
    ) -> Self {
        Self {
            conversation_id,
            peer_id,
            action,
            active: true,
            sent_millis: now_millis,
            ttl_millis: TYPING_TTL_MILLIS,
        }
    }

    /// A "stopped" frame.
    #[must_use]
    pub fn stopped(
        conversation_id: Uuid,
        peer_id: String,
        action: TypingAction,
        now_millis: u64,
    ) -> Self {
        Self {
            active: false,
            ..Self::active(conversation_id, peer_id, action, now_millis)
        }
    }

    /// Downgrade to the legacy boolean indicator.
    #[must_use]
    pub fn to_legacy(&self) -> TypingIndicator {
        TypingIndicator {
            conversation_id: self.conversation_id,
            peer_id: self.peer_id.clone(),
            typing: self.active,
        }
    }

    /// Upgrade a legacy boolean indicator (action = typing).
    #[must_use]
    pub fn from_legacy(indicator: &TypingIndicator, now_millis: u64) -> Self {
        Self {
            conversation_id: indicator.conversation_id,
            peer_id: indicator.peer_id.clone(),
            action: TypingAction::Typing,
            active: indicator.typing,
            sent_millis: now_millis,
            ttl_millis: TYPING_TTL_MILLIS,
        }
    }

    /// Wrap as a [`CustomFrame`] for the session passthrough.
    ///
    /// # Errors
    ///
    /// Returns an error if serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: TYPING_ACTION_KIND.to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Parse a [`CustomFrame`]; `Ok(None)` for other kinds and
    /// for a typing frame whose action this build does not
    /// know yet (forward compatibility: ignore it, never error
    /// and never display a guessed action).
    ///
    /// # Errors
    ///
    /// Returns an error when a typing kind carries bad JSON
    /// (including a non-string `action`).
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != TYPING_ACTION_KIND {
            return Ok(None);
        }
        let parsed: Self = serde_json::from_str(&frame.payload_json)?;
        if parsed.action.is_known() {
            Ok(Some(parsed))
        } else {
            Ok(None)
        }
    }
}

/// One live indicator in the tracker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveTyping {
    /// Peer acting.
    pub peer_id: String,
    /// What they are doing.
    pub action: TypingAction,
    /// Unix millis (receiver clock) when it expires.
    pub expires_millis: u64,
}

/// Receiver-side live typing indicators, per conversation+peer.
#[derive(Clone, Debug, Default)]
pub struct TypingTracker {
    active: BTreeMap<(Uuid, String), ActiveTyping>,
}

impl TypingTracker {
    /// Empty tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a frame from authenticated `envelope_sender` at
    /// receiver time `now_millis`. Returns whether the visible
    /// state changed. Forged `peer_id`s, far-future frames and
    /// already-expired frames are dropped.
    pub fn record(&mut self, envelope_sender: &str, frame: &TypingFrame, now_millis: u64) -> bool {
        // Forward compatibility: an unknown future action is
        // ignored entirely — an active one shows nothing and
        // a stopped one must not clear a known indicator.
        if !frame.action.is_known() {
            return false;
        }
        if frame.peer_id != envelope_sender {
            return false;
        }
        if frame.sent_millis > now_millis.saturating_add(TYPING_MAX_FUTURE_SKEW_MILLIS) {
            return false;
        }
        let key = (frame.conversation_id, frame.peer_id.clone());
        if !frame.active {
            return self.active.remove(&key).is_some();
        }
        // Age on the sender clock, clamped so a slightly-fast
        // peer clock cannot extend the TTL without bound.
        let age = now_millis.saturating_sub(frame.sent_millis);
        let ttl = frame.ttl_millis.min(TYPING_TTL_MILLIS * 2);
        if age >= ttl {
            return false; // arrived already expired
        }
        let entry = ActiveTyping {
            peer_id: frame.peer_id.clone(),
            action: frame.action,
            expires_millis: now_millis + (ttl - age),
        };
        let changed = self.active.get(&key) != Some(&entry);
        self.active.insert(key, entry);
        changed
    }

    /// Live indicators in a conversation at `now_millis`
    /// (expired ones are pruned).
    pub fn active_in(&mut self, conversation_id: Uuid, now_millis: u64) -> Vec<ActiveTyping> {
        self.prune(now_millis);
        self.active
            .iter()
            .filter(|((conv, _), _)| *conv == conversation_id)
            .map(|(_, typing)| typing.clone())
            .collect()
    }

    /// Whether anyone is typing/acting in a conversation.
    pub fn any_active(&mut self, conversation_id: Uuid, now_millis: u64) -> bool {
        !self.active_in(conversation_id, now_millis).is_empty()
    }

    /// Drop every expired indicator; returns how many dropped.
    pub fn prune(&mut self, now_millis: u64) -> usize {
        let before = self.active.len();
        self.active
            .retain(|_, typing| typing.expires_millis > now_millis);
        before - self.active.len()
    }

    /// Forget a peer entirely (blocked / left / chat closed).
    pub fn forget_peer(&mut self, peer_id: &str) {
        self.active.retain(|(_, peer), _| peer != peer_id);
    }
}

/// Sender-side throttle: at most one refresh per
/// [`TYPING_REFRESH_MILLIS`] per conversation+action; a stop
/// frame always goes out immediately.
#[derive(Clone, Debug, Default)]
pub struct TypingThrottle {
    last_sent: BTreeMap<(Uuid, TypingAction), u64>,
}

impl TypingThrottle {
    /// Empty throttle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Decide (and record) whether to send an active frame now.
    /// `enabled` is the user's typing-indicator privacy toggle:
    /// when off, nothing is ever sent.
    pub fn should_send(
        &mut self,
        enabled: bool,
        conversation_id: Uuid,
        action: TypingAction,
        now_millis: u64,
    ) -> bool {
        // `Unknown` is a receive-side fallback, never sent.
        if !enabled || !action.is_known() {
            return false;
        }
        let key = (conversation_id, action);
        if let Some(last) = self.last_sent.get(&key)
            && now_millis.saturating_sub(*last) < TYPING_REFRESH_MILLIS
        {
            return false;
        }
        self.last_sent.insert(key, now_millis);
        true
    }

    /// Record a stop frame: always sendable (when enabled), and
    /// resets the throttle so the next start sends immediately.
    pub fn should_send_stop(
        &mut self,
        enabled: bool,
        conversation_id: Uuid,
        action: TypingAction,
    ) -> bool {
        self.last_sent.remove(&(conversation_id, action));
        enabled && action.is_known()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_shows_refreshes_expires_and_stops() {
        let conv = Uuid::now_v7();
        let mut tracker = TypingTracker::new();
        let frame = TypingFrame::active(conv, "bob".into(), TypingAction::Typing, 1_000);
        assert!(tracker.record("bob", &frame, 1_000));
        assert_eq!(tracker.active_in(conv, 1_000).len(), 1);
        assert_eq!(tracker.active_in(conv, 1_000)[0].action.label(), "typing…");
        // Still live just before TTL, gone at expiry.
        assert!(tracker.any_active(conv, 1_000 + TYPING_TTL_MILLIS - 1));
        assert!(!tracker.any_active(conv, 1_000 + TYPING_TTL_MILLIS));
        // Refresh extends; explicit stop clears immediately.
        let frame = TypingFrame::active(conv, "bob".into(), TypingAction::RecordingVoice, 10_000);
        assert!(tracker.record("bob", &frame, 10_000));
        let stop = TypingFrame::stopped(conv, "bob".into(), TypingAction::RecordingVoice, 11_000);
        assert!(tracker.record("bob", &stop, 11_000));
        assert!(!tracker.any_active(conv, 11_000));
    }

    #[test]
    fn tracker_rejects_forgery_stale_and_future_frames() {
        let conv = Uuid::now_v7();
        let mut tracker = TypingTracker::new();
        let frame = TypingFrame::active(conv, "bob".into(), TypingAction::Typing, 1_000);
        assert!(!tracker.record("mallory", &frame, 1_000), "forged peer_id");
        let stale = TypingFrame::active(conv, "bob".into(), TypingAction::Typing, 1_000);
        assert!(
            !tracker.record("bob", &stale, 1_000 + TYPING_TTL_MILLIS + 1),
            "arrived expired"
        );
        let future = TypingFrame::active(
            conv,
            "bob".into(),
            TypingAction::Typing,
            1_000 + TYPING_MAX_FUTURE_SKEW_MILLIS + 1,
        );
        assert!(!tracker.record("bob", &future, 1_000));
        assert!(!tracker.any_active(conv, 1_000));
    }

    #[test]
    fn throttle_and_privacy_toggle() {
        let conv = Uuid::now_v7();
        let mut throttle = TypingThrottle::new();
        assert!(!throttle.should_send(false, conv, TypingAction::Typing, 0));
        assert!(throttle.should_send(true, conv, TypingAction::Typing, 0));
        assert!(!throttle.should_send(true, conv, TypingAction::Typing, 1_000));
        assert!(throttle.should_send(true, conv, TypingAction::Typing, TYPING_REFRESH_MILLIS));
        // Different action is not throttled by the first.
        assert!(throttle.should_send(true, conv, TypingAction::RecordingVoice, 1_000));
        // Stop always sends and resets.
        assert!(throttle.should_send_stop(true, conv, TypingAction::Typing));
        assert!(throttle.should_send(true, conv, TypingAction::Typing, 1_500));
        assert!(!throttle.should_send_stop(false, conv, TypingAction::Typing));
    }

    #[test]
    fn wire_round_trip_and_legacy_conversion() {
        let conv = Uuid::now_v7();
        let frame = TypingFrame::active(conv, "bob".into(), TypingAction::SendingPhoto, 42);
        let custom = frame.to_custom_frame().unwrap();
        assert_eq!(custom.kind, TYPING_ACTION_KIND);
        assert_eq!(
            TypingFrame::from_custom_frame(&custom).unwrap(),
            Some(frame.clone())
        );
        let legacy = frame.to_legacy();
        assert!(legacy.typing);
        assert_eq!(
            TypingFrame::from_legacy(&legacy, 42).action,
            TypingAction::Typing
        );
        // Old payloads without ttl_millis still parse.
        let old = CustomFrame {
            kind: TYPING_ACTION_KIND.into(),
            payload_json: format!(
                r#"{{"conversation_id":"{conv}","peer_id":"bob","action":"typing","active":true,"sent_millis":1}}"#
            ),
        };
        assert_eq!(
            TypingFrame::from_custom_frame(&old)
                .unwrap()
                .unwrap()
                .ttl_millis,
            TYPING_TTL_MILLIS
        );
    }
    #[test]
    fn sticker_and_gif_sending_actions_round_trip_on_the_wire() {
        let conv = Uuid::now_v7();
        for (action, wire, label) in [
            (
                TypingAction::SendingSticker,
                "sending_sticker",
                "sending sticker…",
            ),
            (TypingAction::SendingGif, "sending_gif", "sending GIF…"),
        ] {
            assert_eq!(action.label(), label);
            let frame = TypingFrame::active(conv, "bob".into(), action, 42);
            let custom = frame.to_custom_frame().unwrap();
            assert!(
                custom
                    .payload_json
                    .contains(&format!(r#""action":"{wire}""#)),
                "{}",
                custom.payload_json
            );
            assert_eq!(
                TypingFrame::from_custom_frame(&custom).unwrap(),
                Some(frame)
            );
        }
    }

    #[test]
    fn unknown_typing_action_is_ignored_forward_compat() {
        let conv = Uuid::now_v7();
        // A newer peer's action this build does not know, with
        // an extra future field: ignored (`Ok(None)`), never
        // an error and never a guessed display action — for
        // both the active and the stopped frame.
        for (action, active) in [("sending_location", true), ("choosing_emoji", false)] {
            let future = CustomFrame {
                kind: TYPING_ACTION_KIND.into(),
                payload_json: format!(
                    r#"{{"conversation_id":"{conv}","peer_id":"bob","action":"{action}","active":{active},"sent_millis":1000,"future_field":{{"x":1}}}}"#
                ),
            };
            assert_eq!(
                TypingFrame::from_custom_frame(&future).unwrap(),
                None,
                "unknown action {action} must be ignored"
            );
        }
        // The enum itself absorbs unknown strings as `Unknown`.
        let parsed: TypingAction = serde_json::from_str(r#""sending_location""#).unwrap();
        assert_eq!(parsed, TypingAction::Unknown);
        assert!(!parsed.is_known());
        assert!(TypingAction::Typing.is_known());

        // Tracker: an unknown active frame shows nothing, and
        // an unknown stopped frame does not clear a known
        // indicator already on screen.
        let mut tracker = TypingTracker::new();
        let unknown_active = TypingFrame::active(conv, "bob".into(), TypingAction::Unknown, 1_000);
        assert!(!tracker.record("bob", &unknown_active, 1_000));
        assert!(!tracker.any_active(conv, 1_000));
        let known = TypingFrame::active(conv, "bob".into(), TypingAction::Typing, 1_000);
        assert!(tracker.record("bob", &known, 1_000));
        let unknown_stop = TypingFrame::stopped(conv, "bob".into(), TypingAction::Unknown, 1_500);
        assert!(!tracker.record("bob", &unknown_stop, 1_500));
        assert_eq!(
            tracker.active_in(conv, 1_500)[0].action,
            TypingAction::Typing
        );

        // Sender side never emits the receive-only fallback.
        let mut throttle = TypingThrottle::new();
        assert!(!throttle.should_send(true, conv, TypingAction::Unknown, 0));
        assert!(!throttle.should_send_stop(true, conv, TypingAction::Unknown));

        // Genuinely malformed payloads still error: a
        // non-string action is not a future action.
        let malformed = CustomFrame {
            kind: TYPING_ACTION_KIND.into(),
            payload_json: format!(
                r#"{{"conversation_id":"{conv}","peer_id":"bob","action":42,"active":true,"sent_millis":1000}}"#
            ),
        };
        assert!(TypingFrame::from_custom_frame(&malformed).is_err());
    }
}
