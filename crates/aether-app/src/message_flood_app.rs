//! Incoming-message notification flood guard.
//!
//! The call path already has a ring-episode budget
//! (`incoming_flood_app`), but messages had none: every
//! accepted 1:1 / group / poll message re-posted its
//! conversation notification, and Android re-alerts (sound +
//! vibration + heads-up) on every re-post that does not set
//! `onlyAlertOnce`. One peer — or a rotation of fresh
//! identities, which are free in a serverless system —
//! sending a message a second could keep the phone buzzing
//! indefinitely, and a legitimate offline backlog arriving
//! at once did the same thing by accident.
//!
//! This guard bounds only the *alert*, never the message:
//! the message is still decrypted, stored, counted unread
//! and receipted exactly as before (dropping authenticated
//! messages would lose data the sender believes delivered,
//! and there is no server queue to retry from). What
//! changes is how often the shade is allowed to make noise:
//!
//! - at most [`PER_PEER_ALERT_LIMIT`] alerting posts per
//!   peer inside [`WINDOW_MILLIS`];
//! - at most [`GLOBAL_ALERT_LIMIT`] alerting posts across
//!   all peers inside the window, so identity rotation
//!   does not reset the phone's alert budget;
//! - over either budget, the post becomes a *silent
//!   update* (`onlyAlertOnce` on Android): the existing
//!   notification's unread count refreshes without sound
//!   or vibration, at most once per
//!   [`SILENT_UPDATE_INTERVAL_MILLIS`] per conversation,
//!   so the JNI / `notify-send` work itself is also
//!   coalesced under flood;
//! - inside that interval the post is suppressed entirely;
//!   the next message after it refreshes the count, and
//!   the in-app unread badge is always exact.
//!
//! The window slides and refused alerts are not recorded,
//! so a flooding peer alerts normally again once their
//! admitted alerts age out — there is no permanent mute to
//! get stuck in, and the user's own per-chat mute /
//! notification-profile rules still apply first (this
//! guard is consulted only for a notification that would
//! otherwise show).
//!
//! State is in-memory only, like the ring guard: restarting
//! the app resets the window. Persisting it would let a
//! flood before a restart silence real messages after it.

use std::collections::HashMap;
use std::sync::Mutex;

/// Sliding window the alert limits apply over (1 min).
pub const WINDOW_MILLIS: u64 = 60_000;
/// Alerting notification posts one peer may cause per
/// window. Three in a minute covers a person sending a
/// short burst; a backlog sync or a flood coalesces after
/// that instead of buzzing per message.
pub const PER_PEER_ALERT_LIMIT: usize = 3;
/// Alerting posts all peers together may cause per window
/// (identity-rotation bound). Twelve a minute is still a
/// busy phone; beyond it updates go silent, not missing.
pub const GLOBAL_ALERT_LIMIT: usize = 12;
/// Minimum spacing between silent count-refresh posts for
/// one conversation while over the alert budget.
pub const SILENT_UPDATE_INTERVAL_MILLIS: u64 = 5_000;
/// Cap on remembered conversations for silent-update
/// spacing, so a flood of distinct conversation ids cannot
/// grow the ledger without bound. Entries older than the
/// window are pruned first; at the cap, a new conversation
/// simply gets no silent update until space frees (its
/// alert budget is unaffected).
pub const MAX_TRACKED_CONVERSATIONS: usize = 256;

/// What the notification layer may do with one incoming
/// message that passed the user's own notification rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageAlert {
    /// Post normally: sound / vibration / heads-up.
    Alert,
    /// Re-post silently (`onlyAlertOnce`): refresh the
    /// unread count on the existing notification.
    SilentUpdate,
    /// Do not post at all this time; a later message (or
    /// opening the app) refreshes the count.
    Suppress,
}

/// Alert ledger: admitted `(peer_id, posted_millis)` alerts
/// still inside the window, plus the last post time per
/// conversation for silent-update spacing.
#[derive(Debug, Default)]
pub struct MessageFloodGuard {
    alerts: Vec<(String, u64)>,
    last_post_by_conversation: HashMap<String, u64>,
}

impl MessageFloodGuard {
    /// An empty guard.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Decide one incoming message from `peer_id` in
    /// `conversation_id` at `now_millis`. Admitted alerts
    /// and silent updates are recorded; suppressed posts
    /// record nothing, so a flood cannot extend its own
    /// silence.
    pub fn decide(
        &mut self,
        peer_id: &str,
        conversation_id: &str,
        now_millis: u64,
    ) -> MessageAlert {
        self.alerts
            .retain(|(_, posted)| now_millis.saturating_sub(*posted) < WINDOW_MILLIS);
        self.last_post_by_conversation
            .retain(|_, posted| now_millis.saturating_sub(*posted) < WINDOW_MILLIS);
        let per_peer = self
            .alerts
            .iter()
            .filter(|(peer, _)| peer == peer_id)
            .count();
        if per_peer < PER_PEER_ALERT_LIMIT && self.alerts.len() < GLOBAL_ALERT_LIMIT {
            self.alerts.push((peer_id.to_string(), now_millis));
            self.note_post(conversation_id, now_millis);
            return MessageAlert::Alert;
        }
        // Over budget: refresh the count silently, but not
        // more often than the spacing interval per chat.
        let due = self
            .last_post_by_conversation
            .get(conversation_id)
            .is_none_or(|last| now_millis.saturating_sub(*last) >= SILENT_UPDATE_INTERVAL_MILLIS);
        if due && self.note_post(conversation_id, now_millis) {
            MessageAlert::SilentUpdate
        } else {
            MessageAlert::Suppress
        }
    }

    /// Record a post for silent-update spacing. Returns
    /// `false` when the ledger is at its cap and this is a
    /// new conversation (the caller then suppresses the
    /// silent update; alerts are never refused for this).
    fn note_post(&mut self, conversation_id: &str, now_millis: u64) -> bool {
        if !self.last_post_by_conversation.contains_key(conversation_id)
            && self.last_post_by_conversation.len() >= MAX_TRACKED_CONVERSATIONS
        {
            return false;
        }
        self.last_post_by_conversation
            .insert(conversation_id.to_string(), now_millis);
        true
    }
}

/// The process-wide guard. One app process shows one
/// shade, so one ledger is the whole state; a poisoned
/// lock fails open (messages alert) rather than silencing
/// every notification.
static GUARD: Mutex<Option<MessageFloodGuard>> = Mutex::new(None);

/// Decide the alert behaviour for one incoming message.
/// Call only after the user's notification rules (toggle,
/// mute, profile, blocked, open chat) already said show.
pub fn decide_message_alert(peer_id: &str, conversation_id: &str, now_millis: u64) -> MessageAlert {
    let Ok(mut guard) = GUARD.lock() else {
        return MessageAlert::Alert;
    };
    guard
        .get_or_insert_with(MessageFloodGuard::new)
        .decide(peer_id, conversation_id, now_millis)
}

#[cfg(test)]
mod tests {
    use super::{
        GLOBAL_ALERT_LIMIT, MAX_TRACKED_CONVERSATIONS, MessageAlert, MessageFloodGuard,
        PER_PEER_ALERT_LIMIT, SILENT_UPDATE_INTERVAL_MILLIS, WINDOW_MILLIS,
    };

    #[test]
    fn burst_alerts_then_coalesces_silently() {
        let mut guard = MessageFloodGuard::new();
        for i in 0..PER_PEER_ALERT_LIMIT {
            assert_eq!(
                guard.decide("alice", "conv-a", 1_000 + i as u64),
                MessageAlert::Alert
            );
        }
        // Over budget inside the spacing interval: no post.
        assert_eq!(
            guard.decide("alice", "conv-a", 2_000),
            MessageAlert::Suppress
        );
        // After the interval: one silent count refresh.
        let due = 1_000 + PER_PEER_ALERT_LIMIT as u64 - 1 + SILENT_UPDATE_INTERVAL_MILLIS;
        assert_eq!(
            guard.decide("alice", "conv-a", due),
            MessageAlert::SilentUpdate
        );
        assert_eq!(
            guard.decide("alice", "conv-a", due + 1),
            MessageAlert::Suppress
        );
        // A different peer still alerts.
        assert_eq!(guard.decide("bob", "conv-b", due + 1), MessageAlert::Alert);
        // The window slides: alice alerts again once her
        // admitted alerts age out, however often she sent
        // in between (refusals never extend the window).
        assert_eq!(
            guard.decide("alice", "conv-a", WINDOW_MILLIS + 1_000),
            MessageAlert::Alert
        );
    }

    #[test]
    fn global_limit_bounds_identity_rotation() {
        let mut guard = MessageFloodGuard::new();
        for i in 0..GLOBAL_ALERT_LIMIT {
            assert_eq!(
                guard.decide(&format!("peer-{i}"), &format!("conv-{i}"), 1_000),
                MessageAlert::Alert
            );
        }
        // A brand-new identity gets no alert, only (after
        // spacing) a silent update.
        assert_eq!(
            guard.decide("peer-new", "conv-new", 2_000),
            MessageAlert::SilentUpdate
        );
        assert_eq!(
            guard.decide("peer-new", "conv-new", 2_001),
            MessageAlert::Suppress
        );
        // After the window the alert budget is back.
        assert_eq!(
            guard.decide("peer-new", "conv-new", WINDOW_MILLIS + 1_000),
            MessageAlert::Alert
        );
    }

    #[test]
    fn conversation_ledger_is_capped() {
        let mut guard = MessageFloodGuard::new();
        // Exhaust the global alert budget first so every
        // later decision takes the silent path.
        for i in 0..GLOBAL_ALERT_LIMIT {
            let _ = guard.decide(&format!("peer-{i}"), &format!("conv-{i}"), 1_000);
        }
        // Fill the conversation ledger with silent updates.
        let mut admitted = GLOBAL_ALERT_LIMIT;
        for i in GLOBAL_ALERT_LIMIT..MAX_TRACKED_CONVERSATIONS + 10 {
            if guard.decide("flooder", &format!("conv-{i}"), 1_000) == MessageAlert::SilentUpdate {
                admitted += 1;
            }
        }
        assert_eq!(admitted, MAX_TRACKED_CONVERSATIONS);
        // A new conversation at the cap is suppressed, not
        // remembered; an already-tracked one still updates
        // after its spacing interval.
        assert_eq!(
            guard.decide("flooder", "conv-overflow", 1_000),
            MessageAlert::Suppress
        );
        assert_eq!(
            guard.decide("flooder", "conv-0", 1_000 + SILENT_UPDATE_INTERVAL_MILLIS),
            MessageAlert::SilentUpdate
        );
    }

    #[test]
    fn clock_going_backwards_never_panics_or_alerts_forever() {
        let mut guard = MessageFloodGuard::new();
        for _ in 0..PER_PEER_ALERT_LIMIT {
            assert_eq!(
                guard.decide("alice", "conv-a", 100_000),
                MessageAlert::Alert
            );
        }
        // Saturating subtraction keeps the alerts in-window
        // instead of underflowing into a fresh budget.
        assert_eq!(
            guard.decide("alice", "conv-a", 50_000),
            MessageAlert::Suppress
        );
    }
}
