//! Presence: online / away / last-seen, Signal-style.
//!
//! Wire: [`PresenceFrame`]s ride the ratchet-encrypted
//! [`CustomFrame`] passthrough with kind `presence`
//! (`MessagingSession::send_custom_frame_via_node`). A peer is
//! only ever shown online from a fresh, authenticated heartbeat
//! — never inferred from DHT sightings or a stale cache — and
//! when heartbeats stop the status falls back to the honest
//! last-seen time of the last heartbeat
//! ([`PresenceTracker::status`]).
//!
//! Privacy reciprocity (Signal rule): if the user hides their
//! own presence ([`PresencePrivacy::Hidden`]) this device sends
//! no heartbeats AND does not display other people's
//! online/last-seen ([`PresenceTracker::status_with_privacy`]).
//! [`PresencePrivacy::ContactsOnly`] shares with, and shows,
//! accepted contacts only — the caller passes the contact
//! check, this crate owns the rule.
//!
//! Frames are honoured only when `frame.peer_id` equals the
//! authenticated envelope sender, are dropped when stamped too
//! far in the future, and an explicit offline frame wins over
//! an earlier online one. State is a serialisable
//! [`PresenceTracker`] the app persists as a JSON side record.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::envelope::CustomFrame;
use crate::{MessagingError, Result};

/// `CustomFrame.kind` for presence frames.
pub const PRESENCE_KIND: &str = "presence";
/// Heartbeat cadence while foregrounded (sender side).
pub const PRESENCE_HEARTBEAT_MILLIS: u64 = 45_000;
/// A heartbeat stays "online" this long without a refresh
/// (three missed beats); after that it is last-seen, honestly.
pub const PRESENCE_TTL_MILLIS: u64 = 180_000;
/// Frames stamped further than this ahead of our clock drop.
pub const PRESENCE_MAX_FUTURE_SKEW_MILLIS: u64 = 60_000;

/// What a peer says about itself right now.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PresenceState {
    /// App foregrounded / recently active.
    Online,
    /// Reachable but idle / backgrounded.
    Away,
    /// Explicitly going offline (app closing / share turned off).
    Offline,
    /// A state from a newer build (forward compatibility):
    /// parses, never displays as online/away (status falls
    /// back to last-seen), never an error.
    #[serde(other)]
    Unknown,
}

/// Presence privacy setting.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PresencePrivacy {
    /// Share with everyone; see everyone.
    #[default]
    Everyone,
    /// Share with accepted contacts; see accepted contacts.
    ContactsOnly,
    /// Share nothing; see nothing (reciprocity).
    Hidden,
}

impl PresencePrivacy {
    /// Whether we may send a heartbeat to this peer.
    #[must_use]
    pub fn may_share(self, peer_is_contact: bool) -> bool {
        match self {
            Self::Everyone => true,
            Self::ContactsOnly => peer_is_contact,
            Self::Hidden => false,
        }
    }

    /// Whether we may display this peer's presence.
    #[must_use]
    pub fn may_see(self, peer_is_contact: bool) -> bool {
        self.may_share(peer_is_contact)
    }
}

/// One presence wire frame (JSON payload of a [`CustomFrame`]).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PresenceFrame {
    /// Sender peer id; must equal the envelope sender.
    pub peer_id: String,
    /// Claimed state.
    pub state: PresenceState,
    /// Unix millis when sent (sender clock).
    pub sent_millis: u64,
}

impl PresenceFrame {
    /// A heartbeat frame stamped `now_millis`.
    #[must_use]
    pub fn new(peer_id: String, state: PresenceState, now_millis: u64) -> Self {
        Self {
            peer_id,
            state,
            sent_millis: now_millis,
        }
    }

    /// Wrap as a [`CustomFrame`] for the session passthrough.
    ///
    /// # Errors
    ///
    /// Returns an error if serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: PRESENCE_KIND.to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Parse a [`CustomFrame`]; `Ok(None)` for other kinds.
    ///
    /// # Errors
    ///
    /// Returns an error when a presence kind carries bad JSON.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != PRESENCE_KIND {
            return Ok(None);
        }
        let parsed: Self = serde_json::from_str(&frame.payload_json)
            .map_err(|e| MessagingError::Invalid(format!("bad presence frame: {e}")))?;
        Ok(Some(parsed))
    }
}

/// Display status for one peer. `LastSeen` carries the last
/// heartbeat time — never a fabricated "recently".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresenceStatus {
    /// Fresh online heartbeat.
    Online,
    /// Fresh away heartbeat.
    Away,
    /// No fresh heartbeat; last seen at this Unix millis.
    LastSeen(u64),
    /// Never heard from, or hidden by privacy.
    Unknown,
}

impl PresenceStatus {
    /// Header label: "online" / "away" / "last seen …" is the
    /// caller's localisation; this is the stable English form.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Away => "away",
            Self::LastSeen(_) => "last seen",
            Self::Unknown => "",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PresenceEntry {
    state: PresenceState,
    /// Receiver-clock millis of the last accepted heartbeat.
    received_millis: u64,
    /// Sender-clock millis of the last accepted heartbeat, for
    /// replay rejection. Defaulted so trackers persisted by
    /// older builds still load.
    #[serde(default)]
    sent_millis: u64,
}

/// Receiver-side presence table, keyed by peer id.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PresenceTracker {
    entries: BTreeMap<String, PresenceEntry>,
}

impl PresenceTracker {
    /// Empty tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a frame from `envelope_sender` (authenticated).
    /// Returns `false` when dropped: sender mismatch, or a
    /// timestamp implausibly far in the future. Receiver clock
    /// (`now_millis`) is what ages the entry, so a peer cannot
    /// stay "online" by lying about its clock.
    pub fn record(
        &mut self,
        envelope_sender: &str,
        frame: &PresenceFrame,
        now_millis: u64,
    ) -> bool {
        if frame.peer_id != envelope_sender {
            return false;
        }
        if frame.sent_millis > now_millis.saturating_add(PRESENCE_MAX_FUTURE_SKEW_MILLIS) {
            return false;
        }
        // A heartbeat already older than its TTL (plus skew) is
        // a replay or a badly delayed frame: accepting it at
        // receiver-now would resurrect an offline peer as
        // online for a full TTL.
        if frame.sent_millis
            < now_millis
                .saturating_sub(PRESENCE_TTL_MILLIS)
                .saturating_sub(PRESENCE_MAX_FUTURE_SKEW_MILLIS)
        {
            return false;
        }
        // Monotonic sender clock per peer: an old replayed
        // online frame must not overwrite a newer offline /
        // away state, and an exact duplicate must not extend
        // the TTL. (Entries persisted before `sent_millis`
        // existed carry 0 and accept the next frame.)
        if let Some(existing) = self.entries.get(envelope_sender)
            && ((existing.sent_millis != 0 && frame.sent_millis <= existing.sent_millis)
                || existing.received_millis > now_millis)
        {
            return false;
        }
        self.entries.insert(
            envelope_sender.to_string(),
            PresenceEntry {
                state: frame.state,
                received_millis: now_millis,
                sent_millis: frame.sent_millis,
            },
        );
        true
    }

    /// Status at `now_millis`: fresh heartbeat shows its state
    /// (offline shows as last-seen at that moment); a stale one
    /// is last-seen at its receive time. Never fake online.
    #[must_use]
    pub fn status(&self, peer_id: &str, now_millis: u64) -> PresenceStatus {
        let Some(entry) = self.entries.get(peer_id) else {
            return PresenceStatus::Unknown;
        };
        let fresh = now_millis.saturating_sub(entry.received_millis) <= PRESENCE_TTL_MILLIS;
        match (entry.state, fresh) {
            (PresenceState::Online, true) => PresenceStatus::Online,
            (PresenceState::Away, true) => PresenceStatus::Away,
            _ => PresenceStatus::LastSeen(entry.received_millis),
        }
    }

    /// [`Self::status`] gated by privacy reciprocity: hidden
    /// (or non-contact under contacts-only) shows `Unknown`,
    /// exactly as if we had never heard from them.
    #[must_use]
    pub fn status_with_privacy(
        &self,
        peer_id: &str,
        now_millis: u64,
        privacy: PresencePrivacy,
        peer_is_contact: bool,
    ) -> PresenceStatus {
        if !privacy.may_see(peer_is_contact) {
            return PresenceStatus::Unknown;
        }
        self.status(peer_id, now_millis)
    }

    /// Forget a peer (block / contact removal).
    pub fn forget(&mut self, peer_id: &str) -> bool {
        self.entries.remove(peer_id).is_some()
    }
}

/// Sender-side heartbeat throttle: send at most one heartbeat
/// per [`PRESENCE_HEARTBEAT_MILLIS`], immediately on a state
/// change, and never when privacy forbids sharing.
#[derive(Clone, Debug, Default)]
pub struct PresenceHeartbeat {
    last_sent_millis: Option<u64>,
    last_state: Option<PresenceState>,
}

impl PresenceHeartbeat {
    /// New throttle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a heartbeat for `state` should go out now.
    pub fn should_send(
        &mut self,
        state: PresenceState,
        now_millis: u64,
        privacy: PresencePrivacy,
        peer_is_contact: bool,
    ) -> bool {
        self.should_send_with_interval(
            state,
            now_millis,
            privacy,
            peer_is_contact,
            PRESENCE_HEARTBEAT_MILLIS,
        )
    }

    /// [`Self::should_send`] at a caller-chosen cadence (the
    /// battery policy stretches this on low battery / saver).
    /// A cadence longer than [`PRESENCE_TTL_MILLIS`] means peers
    /// honestly fall back to last-seen between beats — that is
    /// the visible price of saving battery, never fake online.
    /// State changes always send immediately, whatever the
    /// cadence, so going offline/hidden is never delayed.
    pub fn should_send_with_interval(
        &mut self,
        state: PresenceState,
        now_millis: u64,
        privacy: PresencePrivacy,
        peer_is_contact: bool,
        interval_millis: u64,
    ) -> bool {
        if !privacy.may_share(peer_is_contact) {
            return false;
        }
        let due = match (self.last_sent_millis, self.last_state) {
            (None, _) => true,
            (Some(_), Some(prev)) if prev != state => true,
            (Some(last), _) => now_millis.saturating_sub(last) >= interval_millis.max(1),
        };
        if due {
            self.last_sent_millis = Some(now_millis);
            self.last_state = Some(state);
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn online_then_honest_last_seen_after_ttl() {
        let mut tracker = PresenceTracker::new();
        let frame = PresenceFrame::new("bob".into(), PresenceState::Online, 1_000);
        assert!(tracker.record("bob", &frame, 1_000));
        assert_eq!(tracker.status("bob", 1_000), PresenceStatus::Online);
        assert_eq!(
            tracker.status("bob", 1_000 + PRESENCE_TTL_MILLIS),
            PresenceStatus::Online
        );
        assert_eq!(
            tracker.status("bob", 1_001 + PRESENCE_TTL_MILLIS),
            PresenceStatus::LastSeen(1_000),
            "stale heartbeat is last-seen, never fake online"
        );
        assert_eq!(tracker.status("nobody", 1_000), PresenceStatus::Unknown);
    }

    #[test]
    fn offline_frame_and_forgery_and_future_drop() {
        let mut tracker = PresenceTracker::new();
        let online = PresenceFrame::new("bob".into(), PresenceState::Online, 1_000);
        assert!(!tracker.record("mallory", &online, 1_000), "forged sender");
        let future = PresenceFrame::new(
            "bob".into(),
            PresenceState::Online,
            1_000 + PRESENCE_MAX_FUTURE_SKEW_MILLIS + 1,
        );
        assert!(!tracker.record("bob", &future, 1_000));
        assert!(tracker.record("bob", &online, 1_000));
        let offline = PresenceFrame::new("bob".into(), PresenceState::Offline, 2_000);
        assert!(tracker.record("bob", &offline, 2_000));
        assert_eq!(
            tracker.status("bob", 2_000),
            PresenceStatus::LastSeen(2_000)
        );
        // Replay of the old online frame must not resurrect bob.
        assert!(!tracker.record("bob", &online, 3_000), "replayed online");
        assert_eq!(
            tracker.status("bob", 3_000),
            PresenceStatus::LastSeen(2_000)
        );
        // A long-delayed first-seen heartbeat is not fresh online.
        let mut tracker = PresenceTracker::new();
        let stale = PresenceFrame::new("bob".into(), PresenceState::Online, 1_000);
        assert!(!tracker.record(
            "bob",
            &stale,
            1_000 + PRESENCE_TTL_MILLIS + PRESENCE_MAX_FUTURE_SKEW_MILLIS + 1
        ));
        assert_eq!(tracker.status("bob", 999_999), PresenceStatus::Unknown);
    }

    #[test]
    fn privacy_reciprocity_and_contacts_only() {
        let mut tracker = PresenceTracker::new();
        let frame = PresenceFrame::new("bob".into(), PresenceState::Online, 1_000);
        tracker.record("bob", &frame, 1_000);
        assert_eq!(
            tracker.status_with_privacy("bob", 1_000, PresencePrivacy::Hidden, true),
            PresenceStatus::Unknown,
            "hide mine, see nobody"
        );
        assert_eq!(
            tracker.status_with_privacy("bob", 1_000, PresencePrivacy::ContactsOnly, false),
            PresenceStatus::Unknown
        );
        assert_eq!(
            tracker.status_with_privacy("bob", 1_000, PresencePrivacy::ContactsOnly, true),
            PresenceStatus::Online
        );
        assert!(!PresencePrivacy::Hidden.may_share(true));
        assert!(!PresencePrivacy::ContactsOnly.may_share(false));
    }

    #[test]
    fn heartbeat_throttle_and_wire_round_trip() {
        let mut beat = PresenceHeartbeat::new();
        assert!(beat.should_send(PresenceState::Online, 0, PresencePrivacy::Everyone, false));
        assert!(!beat.should_send(
            PresenceState::Online,
            1_000,
            PresencePrivacy::Everyone,
            false
        ));
        assert!(
            beat.should_send(PresenceState::Away, 1_000, PresencePrivacy::Everyone, false),
            "state change sends immediately"
        );
        assert!(!beat.should_send(
            PresenceState::Online,
            999_999,
            PresencePrivacy::Hidden,
            true
        ));
        let frame = PresenceFrame::new("bob".into(), PresenceState::Away, 5);
        let custom = frame.to_custom_frame().unwrap();
        assert_eq!(custom.kind, PRESENCE_KIND);
        assert_eq!(
            PresenceFrame::from_custom_frame(&custom).unwrap(),
            Some(frame)
        );
        let other = CustomFrame {
            kind: "typing_action".into(),
            payload_json: "{}".into(),
        };
        assert_eq!(PresenceFrame::from_custom_frame(&other).unwrap(), None);
    }

    #[test]
    fn heartbeat_interval_stretches_but_state_change_is_immediate() {
        let mut beat = PresenceHeartbeat::new();
        let send = |beat: &mut PresenceHeartbeat, state, now| {
            beat.should_send_with_interval(state, now, PresencePrivacy::Everyone, true, 300_000)
        };
        assert!(send(&mut beat, PresenceState::Online, 0));
        // Battery-saver cadence: no beat at the old 45 s mark.
        assert!(!send(&mut beat, PresenceState::Online, 45_000));
        assert!(send(&mut beat, PresenceState::Online, 300_000));
        // Going offline is never delayed by the cadence.
        assert!(send(&mut beat, PresenceState::Offline, 300_001));
    }
}
