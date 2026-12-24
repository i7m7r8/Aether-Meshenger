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
//! PQ audit note: there is no standalone presence signature
//! (classical or otherwise) to downgrade — authentication is
//! the ratchet envelope itself, whose session root mixes the
//! hybrid-KEM handshake secret and whose establishment is
//! hybrid-signed. Frames are honoured only when `frame.peer_id` equals the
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
/// 15 s: presence should read near-instant when a peer comes
/// online, and a heartbeat is one small sealed frame; the
/// battery policy stretches this in the background.
pub const PRESENCE_HEARTBEAT_MILLIS: u64 = 15_000;
/// A heartbeat stays "online" this long without a refresh;
/// after that it is last-seen, honestly.
pub const PRESENCE_TTL_MILLIS: u64 = 180_000;
/// Frames stamped further than this ahead of our clock drop.
pub const PRESENCE_MAX_FUTURE_SKEW_MILLIS: u64 = 60_000;
/// Longest a heartbeat may keep a peer shown online/away,
/// however long the sender claims its next beat is. Battery
/// saver stretches heartbeats to minutes; the sender says
/// when the next beat is due (`next_heartbeat_millis`) so the
/// receiver does not flap online/last-seen between beats —
/// but a lying or wedged sender cannot claim online forever.
/// Sized for the battery policy's slowest real cadence
/// (critical + metered background: 10 min): two beats plus
/// the 30 s slack, so one lost beat at that cadence still
/// reads away instead of flapping to last-seen for minutes.
/// The app-side policy test pins its heartbeat ceiling to
/// this bound.
pub const PRESENCE_MAX_FRESH_MILLIS: u64 = 2 * 10 * 60_000 + 30_000;

/// How long a heartbeat stays fresh given the sender's
/// announced next-beat interval: two beats plus slack (one
/// lost beat still reads online), floored at
/// [`PRESENCE_TTL_MILLIS`] for senders that announce nothing
/// (older builds) and capped at [`PRESENCE_MAX_FRESH_MILLIS`].
#[must_use]
pub fn presence_fresh_window_millis(next_heartbeat_millis: u64) -> u64 {
    if next_heartbeat_millis == 0 {
        return PRESENCE_TTL_MILLIS;
    }
    next_heartbeat_millis
        .saturating_mul(2)
        .saturating_add(30_000)
        .clamp(PRESENCE_TTL_MILLIS, PRESENCE_MAX_FRESH_MILLIS)
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(value: &u64) -> bool {
    *value == 0
}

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
    /// Sender's current heartbeat cadence (battery policy):
    /// the next beat is due about this long after this one.
    /// `0`/absent = unannounced (older builds); receivers
    /// then use [`PRESENCE_TTL_MILLIS`]. See
    /// [`presence_fresh_window_millis`].
    #[serde(default, skip_serializing_if = "is_zero")]
    pub next_heartbeat_millis: u64,
}

impl PresenceFrame {
    /// A heartbeat frame stamped `now_millis`.
    #[must_use]
    pub fn new(peer_id: String, state: PresenceState, now_millis: u64) -> Self {
        Self {
            peer_id,
            state,
            sent_millis: now_millis,
            next_heartbeat_millis: 0,
        }
    }

    /// Announce the sender's current heartbeat cadence so
    /// receivers keep this state fresh until the next beat
    /// is due (battery-saver beats are minutes apart; without
    /// this the peer flaps to last-seen between every beat).
    #[must_use]
    pub fn with_next_heartbeat_millis(mut self, interval_millis: u64) -> Self {
        self.next_heartbeat_millis = interval_millis;
        self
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
    /// Sender-announced heartbeat cadence of the last accepted
    /// heartbeat; sizes the freshness window. Defaulted for
    /// older persisted trackers.
    #[serde(default)]
    next_heartbeat_millis: u64,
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
                .saturating_sub(presence_fresh_window_millis(frame.next_heartbeat_millis))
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
                next_heartbeat_millis: frame.next_heartbeat_millis,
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
        // `received_millis <= now_millis`: after a receiver
        // clock rewind the entry is in our future, and a
        // saturating age of 0 would read online until the
        // clock caught up — last-seen is the honest answer.
        let fresh = entry.received_millis <= now_millis
            && now_millis - entry.received_millis
                <= presence_fresh_window_millis(entry.next_heartbeat_millis);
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

    /// Demote live states after restart: online requires a
    /// heartbeat this process (which requires a session).
    pub fn age_out_live_states(&mut self) {
        for entry in self.entries.values_mut() {
            if matches!(entry.state, PresenceState::Online | PresenceState::Away) {
                entry.state = PresenceState::Offline;
            }
        }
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
    /// A beat that could not be queued (no known address,
    /// node queue full) retries at this time instead of
    /// waiting out the whole cadence — at saver cadence that
    /// was up to 10 minutes of false last-seen for one
    /// transient failure. See [`Self::note_failed`].
    retry_after_millis: Option<u64>,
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
    /// The sender announces the cadence in the frame
    /// (`next_heartbeat_millis`) so receivers stay fresh
    /// between saver beats; past the announced window they
    /// honestly fall back to last-seen, never fake online.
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
        // A fast cadence (foreground/call) outranks the retry
        // gate: the user is looking at the app now.
        if interval_millis > PRESENCE_HEARTBEAT_MILLIS
            && self.last_sent_millis.is_none_or(|last| last <= now_millis)
            && self.last_state == Some(state)
            && self
                .retry_after_millis
                .is_some_and(|retry_after| now_millis < retry_after)
        {
            return false;
        }
        let due = match (self.last_sent_millis, self.last_state) {
            (None, _) => true,
            // Clock rewound past the last beat: due now, or
            // presence sleeps until the clock catches up.
            (Some(last), _) if now_millis < last => true,
            (Some(_), Some(prev)) if prev != state => true,
            // A failed beat's retry time arrived: due whatever
            // the cadence clock says.
            _ if self
                .retry_after_millis
                .is_some_and(|retry_after| now_millis >= retry_after) =>
            {
                true
            }
            (Some(last), _) => now_millis.saturating_sub(last) >= interval_millis.max(1),
        };
        if due {
            self.last_sent_millis = Some(now_millis);
            self.last_state = Some(state);
            self.retry_after_millis = None;
        }
        due
    }

    /// Record a beat sent outside the throttle (forced:
    /// contact just accepted, peer sighted online on the
    /// DHT, network changed). The cadence clock restarts
    /// from the forced beat — receivers were told to expect
    /// the next beat one announced interval after it — so
    /// the next regular tick does not immediately duplicate
    /// it, and a failure can still [`Self::note_failed`].
    pub fn note_sent(&mut self, state: PresenceState, now_millis: u64) {
        self.last_sent_millis = Some(now_millis);
        self.last_state = Some(state);
        self.retry_after_millis = None;
    }

    /// The beat [`Self::should_send_with_interval`] approved
    /// could not actually be queued. Schedule a retry soon
    /// (a quarter of the cadence, 2-30 s) instead of treating
    /// the peer as beaten for the whole interval; a state
    /// change still sends immediately, retry or not.
    pub fn note_failed(&mut self, now_millis: u64, interval_millis: u64) {
        let retry_delay = (interval_millis / 4).clamp(2_000, 30_000);
        self.retry_after_millis = Some(now_millis.saturating_add(retry_delay));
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
    fn saver_cadence_beat_stays_fresh_until_next_beat() {
        // 5-minute saver beats: fresh through one lost beat,
        // last-seen after the capped window, never forever.
        assert_eq!(presence_fresh_window_millis(0), PRESENCE_TTL_MILLIS);
        assert_eq!(presence_fresh_window_millis(300_000), 630_000);
        assert_eq!(
            presence_fresh_window_millis(u64::MAX),
            PRESENCE_MAX_FRESH_MILLIS
        );
        let mut tracker = PresenceTracker::new();
        let frame = PresenceFrame::new("bob".into(), PresenceState::Online, 1_000)
            .with_next_heartbeat_millis(300_000);
        assert!(tracker.record("bob", &frame, 1_000));
        // Past the old fixed TTL, before the next saver beat:
        // still honestly online, no flap to last-seen.
        assert_eq!(
            tracker.status("bob", 1_000 + PRESENCE_TTL_MILLIS + 60_000),
            PresenceStatus::Online
        );
        assert_eq!(
            tracker.status("bob", 1_000 + 630_001),
            PresenceStatus::LastSeen(1_000)
        );
        // Wire: announced cadence round-trips; unannounced
        // frames from older builds still parse.
        let custom = frame.to_custom_frame().unwrap();
        assert_eq!(
            PresenceFrame::from_custom_frame(&custom).unwrap(),
            Some(frame)
        );
        let legacy = CustomFrame {
            kind: PRESENCE_KIND.to_string(),
            payload_json: r#"{"peer_id":"bob","state":"online","sent_millis":7}"#.to_string(),
        };
        assert_eq!(
            PresenceFrame::from_custom_frame(&legacy)
                .unwrap()
                .unwrap()
                .next_heartbeat_millis,
            0
        );
    }

    #[test]
    fn failed_beat_retries_soon_not_next_cadence() {
        let mut beat = PresenceHeartbeat::new();
        let send = |beat: &mut PresenceHeartbeat, state, now| {
            beat.should_send_with_interval(state, now, PresencePrivacy::Everyone, true, 300_000)
        };
        assert!(send(&mut beat, PresenceState::Online, 0));
        beat.note_failed(0, 300_000);
        // Not spinning on the 1 s tick, but retrying at 30 s,
        // not after the full 5-minute saver cadence.
        assert!(!send(&mut beat, PresenceState::Online, 1_000));
        assert!(send(&mut beat, PresenceState::Online, 30_000));
        // A state change ignores the retry gate.
        beat.note_failed(30_000, 300_000);
        assert!(send(&mut beat, PresenceState::Offline, 31_000));
    }

    #[test]
    fn slowest_battery_cadence_and_clock_rewind() {
        // Critical + metered background beats every 10 min:
        // the fresh window must cover two beats + slack, or
        // one lost beat flaps the peer to last-seen.
        assert_eq!(presence_fresh_window_millis(600_000), 1_230_000);
        assert_eq!(PRESENCE_MAX_FRESH_MILLIS, 1_230_000);
        let mut tracker = PresenceTracker::new();
        let frame = PresenceFrame::new("bob".into(), PresenceState::Away, 1_000_000)
            .with_next_heartbeat_millis(600_000);
        assert!(tracker.record("bob", &frame, 1_000_000));
        assert_eq!(
            tracker.status("bob", 1_000_000 + 1_200_000),
            PresenceStatus::Away,
            "one lost 10-minute beat still reads away"
        );
        // Receiver clock rewound before the heartbeat: never
        // online from a future-dated entry.
        assert_eq!(
            tracker.status("bob", 999_999),
            PresenceStatus::LastSeen(1_000_000)
        );
        // Sender throttle under a rewound clock: due at once
        // instead of sleeping until the clock catches up,
        // and a forced beat restarts the cadence clock.
        let mut beat = PresenceHeartbeat::new();
        assert!(beat.should_send_with_interval(
            PresenceState::Away,
            1_000_000,
            PresencePrivacy::Everyone,
            true,
            600_000
        ));
        beat.note_failed(1_000_000, 600_000);
        assert!(beat.should_send_with_interval(
            PresenceState::Away,
            500_000,
            PresencePrivacy::Everyone,
            true,
            600_000
        ));
        beat.note_sent(PresenceState::Away, 500_000);
        assert!(!beat.should_send_with_interval(
            PresenceState::Away,
            500_001,
            PresencePrivacy::Everyone,
            true,
            600_000
        ));
        assert!(beat.should_send_with_interval(
            PresenceState::Away,
            1_100_000,
            PresencePrivacy::Everyone,
            true,
            600_000
        ));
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
