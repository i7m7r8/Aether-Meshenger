//! Seen / delivered / viewed / played times for messages AND media.
//!
//! Events, in strength order: delivered -> read (text) and
//! delivered -> read -> viewed (image/video/file/gif/sticker
//! opened) -> played (voice/video/video-note actually played).
//! A stronger event implies the weaker ones. Times are the
//! *peer's* clock, clamped to not precede `sent_millis` and not
//! be >5 min in our future; a legacy status-only receipt
//! (`created_millis == 0`) never invents a time.
//!
//! Wire: delivered/read keep riding the existing
//! [`Receipt`](crate::types::Receipt) envelope field (the
//! session now surfaces it in `HandledFrame.receipt` instead of
//! discarding the time); viewed/played (and optionally
//! read/delivered) ride a [`SeenEventFrame`] `CustomFrame` of
//! kind `seen_event` over the sender's 1:1 ratchet. In groups,
//! send the receipt to the message sender only; the sender
//! aggregates per-peer times in [`SeenState`].
//!
//! Privacy reciprocity (Telegram/Signal rule): if the user
//! turns read receipts off, this device sends no read/viewed/
//! played events AND does not display other people's read
//! times ([`SeenState::summary_with_privacy`] /
//! [`can_see_read_times`]). Delivered times are not gated.
//! Contacts-only shares with contacts and only shows times
//! from contacts.
//!
//! Persistence: [`SeenBook`] is serialisable; the app stores it
//! as a JSON side record keyed by message id (no store-record
//! migration needed in this crate).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::Result;
use crate::envelope::CustomFrame;
use crate::types::{DeliveryStatus, Receipt};

/// `CustomFrame.kind` for seen-event frames.
pub const SEEN_EVENT_KIND: &str = "seen_event";
/// Max accepted peer-clock lead over our clock (5 minutes).
pub const MAX_CLOCK_SKEW_MILLIS: u64 = 5 * 60 * 1_000;

/// A seen event, weakest to strongest (`Unknown` is weakest;
/// ordering is by [`SeenStatus::strength`], not declaration
/// order, because `#[serde(other)]` must be the last variant).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SeenStatus {
    /// Message reached the peer device.
    Delivered,
    /// Message was read (conversation opened).
    Read,
    /// Media was opened/viewed full-screen.
    Viewed,
    /// Voice/video/video-note was played.
    Played,
    /// An event from a newer build (forward compatibility):
    /// weakest, never plausible, never recorded as a tick.
    #[serde(other)]
    Unknown,
}

impl Serialize for SeenStatus {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            Self::Delivered => "delivered",
            Self::Read => "read",
            Self::Viewed => "viewed",
            Self::Played => "played",
            Self::Unknown => "unknown",
        })
    }
}

impl PartialOrd for SeenStatus {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SeenStatus {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.strength().cmp(&other.strength())
    }
}

impl SeenStatus {
    /// Strength rank: `Unknown` weakest, `Played` strongest.
    #[must_use]
    pub const fn strength(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Delivered => 1,
            Self::Read => 2,
            Self::Viewed => 3,
            Self::Played => 4,
        }
    }

    /// From a legacy receipt status (`None` for queued/sent/failed,
    /// which carry no peer seen time).
    #[must_use]
    pub fn from_delivery_status(status: DeliveryStatus) -> Option<Self> {
        match status {
            DeliveryStatus::Delivered => Some(Self::Delivered),
            DeliveryStatus::Read => Some(Self::Read),
            _ => None,
        }
    }

    /// Whether this event is privacy-gated (all but delivered).
    #[must_use]
    pub fn is_privacy_gated(self) -> bool {
        self != Self::Delivered
    }
}

/// Read-receipt privacy setting.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReadReceiptPrivacy {
    /// Send read/viewed/played to everyone; see everyone's times.
    #[default]
    Everyone,
    /// Only with contacts (both directions, reciprocity).
    ContactsOnly,
    /// Send nothing beyond delivered; see no read times.
    Nobody,
}

/// Whether we may send a privacy-gated event to this peer.
#[must_use]
pub fn may_send_seen(privacy: ReadReceiptPrivacy, peer_is_contact: bool) -> bool {
    match privacy {
        ReadReceiptPrivacy::Everyone => true,
        ReadReceiptPrivacy::ContactsOnly => peer_is_contact,
        ReadReceiptPrivacy::Nobody => false,
    }
}

/// Reciprocity: whether we may *see* this peer's read/viewed/
/// played times. Same rule as sending — you only see times
/// from people you share yours with.
#[must_use]
pub fn can_see_read_times(privacy: ReadReceiptPrivacy, peer_is_contact: bool) -> bool {
    may_send_seen(privacy, peer_is_contact)
}

/// One peer's seen record for one message.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerSeen {
    /// Peer id.
    pub peer_id: String,
    /// When it reached their device.
    #[serde(default)]
    pub delivered_millis: Option<u64>,
    /// When they read it.
    #[serde(default)]
    pub read_millis: Option<u64>,
    /// When they opened the media.
    #[serde(default)]
    pub viewed_millis: Option<u64>,
    /// When they played the voice/video.
    #[serde(default)]
    pub played_millis: Option<u64>,
}

impl PeerSeen {
    /// Strongest event recorded for this peer.
    #[must_use]
    pub fn strongest(&self) -> Option<SeenStatus> {
        if self.played_millis.is_some() {
            Some(SeenStatus::Played)
        } else if self.viewed_millis.is_some() {
            Some(SeenStatus::Viewed)
        } else if self.read_millis.is_some() {
            Some(SeenStatus::Read)
        } else if self.delivered_millis.is_some() {
            Some(SeenStatus::Delivered)
        } else {
            None
        }
    }

    fn slot(&mut self, status: SeenStatus) -> &mut Option<u64> {
        match status {
            // Unknown events are rejected before recording
            // (`is_plausible`); this arm only keeps the match
            // total and must never surface as a tick.
            SeenStatus::Unknown | SeenStatus::Delivered => &mut self.delivered_millis,
            SeenStatus::Read => &mut self.read_millis,
            SeenStatus::Viewed => &mut self.viewed_millis,
            SeenStatus::Played => &mut self.played_millis,
        }
    }
}

/// Aggregated seen state for one outgoing message.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeenState {
    /// Message id (UUID string).
    pub message_id: String,
    /// When we sent it (clamp floor for peer times).
    pub sent_millis: u64,
    /// `peer_id` -> record. `BTreeMap` = deterministic order.
    pub by_peer: BTreeMap<String, PeerSeen>,
}

impl SeenState {
    /// New empty state for an outgoing message.
    #[must_use]
    pub fn new(message_id: impl Into<String>, sent_millis: u64) -> Self {
        Self {
            message_id: message_id.into(),
            sent_millis,
            by_peer: BTreeMap::new(),
        }
    }

    /// Apply one event. Returns true if state changed.
    /// Monotonic: stronger implies weaker; times never move
    /// backwards; a later duplicate never overwrites an
    /// earlier time.
    pub fn apply_receipt(
        &mut self,
        peer_id: &str,
        status: SeenStatus,
        receipt_millis: u64,
        now_millis: u64,
    ) -> bool {
        if peer_id.is_empty() || receipt_millis == 0 || status == SeenStatus::Unknown {
            return false; // legacy/status-only receipt: no honest time
        }
        let t = receipt_millis
            .max(self.sent_millis)
            .min(now_millis.saturating_add(MAX_CLOCK_SKEW_MILLIS));
        let entry = self
            .by_peer
            .entry(peer_id.to_string())
            .or_insert_with(|| PeerSeen {
                peer_id: peer_id.to_string(),
                ..PeerSeen::default()
            });
        let mut changed = false;
        // Fill this event and every weaker one it implies, at
        // the earliest known time (never before a weaker time
        // already recorded, so ordering stays honest).
        let mut floor = t;
        for weaker in [
            SeenStatus::Delivered,
            SeenStatus::Read,
            SeenStatus::Viewed,
            SeenStatus::Played,
        ] {
            if weaker > status {
                break;
            }
            let slot = entry.slot(weaker);
            if let Some(existing) = slot {
                floor = floor.max(*existing);
            } else {
                *slot = Some(floor);
                changed = true;
            }
        }
        changed
    }

    /// Apply a legacy envelope [`Receipt`]. The caller has
    /// already checked `receipt.peer_id` is the authenticated
    /// sender (the session does this in `handle_frame`).
    pub fn apply_legacy_receipt(&mut self, receipt: &Receipt, now_millis: u64) -> bool {
        match SeenStatus::from_delivery_status(receipt.status) {
            Some(status) => {
                self.apply_receipt(&receipt.peer_id, status, receipt.created_millis, now_millis)
            }
            None => false,
        }
    }

    /// Peers who received it.
    #[must_use]
    pub fn delivered_count(&self) -> usize {
        self.by_peer
            .values()
            .filter(|p| p.delivered_millis.is_some())
            .count()
    }

    /// Peers who read it (or stronger).
    #[must_use]
    pub fn read_count(&self) -> usize {
        self.by_peer
            .values()
            .filter(|p| p.read_millis.is_some())
            .count()
    }

    /// Peers who viewed the media (or played it).
    #[must_use]
    pub fn viewed_count(&self) -> usize {
        self.by_peer
            .values()
            .filter(|p| p.viewed_millis.is_some())
            .count()
    }

    /// Peers who played the voice/video.
    #[must_use]
    pub fn played_count(&self) -> usize {
        self.by_peer
            .values()
            .filter(|p| p.played_millis.is_some())
            .count()
    }

    /// Earliest read time (1:1 "Seen HH:MM" value).
    #[must_use]
    pub fn first_read_millis(&self) -> Option<u64> {
        self.by_peer.values().filter_map(|p| p.read_millis).min()
    }

    /// Latest read time.
    #[must_use]
    pub fn last_read_millis(&self) -> Option<u64> {
        self.by_peer.values().filter_map(|p| p.read_millis).max()
    }

    /// Earliest viewed time.
    #[must_use]
    pub fn first_viewed_millis(&self) -> Option<u64> {
        self.by_peer.values().filter_map(|p| p.viewed_millis).min()
    }

    /// Earliest played time.
    #[must_use]
    pub fn first_played_millis(&self) -> Option<u64> {
        self.by_peer.values().filter_map(|p| p.played_millis).min()
    }

    /// Readers sorted by read time, then peer id (message-info).
    #[must_use]
    pub fn readers_by_time(&self) -> Vec<&PeerSeen> {
        let mut v: Vec<&PeerSeen> = self
            .by_peer
            .values()
            .filter(|p| p.read_millis.is_some())
            .collect();
        v.sort_by_key(|p| (p.read_millis.unwrap_or(u64::MAX), p.peer_id.clone()));
        v
    }

    /// True when every expected recipient has read it (group ticks).
    #[must_use]
    pub fn read_by_all(&self, expected_recipients: usize) -> bool {
        expected_recipients > 0 && self.read_count() >= expected_recipients
    }

    /// Privacy-filtered copy for display: when reciprocity
    /// hides read times, read/viewed/played are stripped and
    /// only delivered remains. `peer_is_contact` decides the
    /// contacts-only case per peer.
    #[must_use]
    pub fn visible(
        &self,
        privacy: ReadReceiptPrivacy,
        peer_is_contact: impl Fn(&str) -> bool,
    ) -> Self {
        let mut copy = self.clone();
        for peer in copy.by_peer.values_mut() {
            if !can_see_read_times(privacy, peer_is_contact(&peer.peer_id)) {
                peer.read_millis = None;
                peer.viewed_millis = None;
                peer.played_millis = None;
            }
        }
        copy
    }
}

/// Seen states for many messages, keyed by message id.
/// Serialisable for app-side persistence.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeenBook {
    states: BTreeMap<String, SeenState>,
}

impl SeenBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an outgoing message so receipts can land.
    pub fn track(&mut self, message_id: &str, sent_millis: u64) {
        self.states
            .entry(message_id.to_string())
            .or_insert_with(|| SeenState::new(message_id, sent_millis));
    }

    /// State for a message, if tracked.
    #[must_use]
    pub fn get(&self, message_id: &str) -> Option<&SeenState> {
        self.states.get(message_id)
    }

    /// Apply an event; unknown messages are tracked on the fly
    /// with `sent_millis` as the clamp floor.
    pub fn apply(
        &mut self,
        message_id: &str,
        sent_millis: u64,
        peer_id: &str,
        status: SeenStatus,
        receipt_millis: u64,
        now_millis: u64,
    ) -> bool {
        self.track(message_id, sent_millis);
        self.states
            .get_mut(message_id)
            .is_some_and(|s| s.apply_receipt(peer_id, status, receipt_millis, now_millis))
    }

    /// Forget a message (deleted for everyone / chat cleared).
    pub fn forget(&mut self, message_id: &str) -> bool {
        self.states.remove(message_id).is_some()
    }
}

/// One seen-event wire frame (JSON payload of a [`CustomFrame`]
/// with kind [`SEEN_EVENT_KIND`]).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeenEventFrame {
    /// Message the event is about.
    pub message_id: Uuid,
    /// Conversation it belongs to.
    pub conversation_id: Uuid,
    /// Peer who saw it; must equal the envelope sender.
    pub peer_id: String,
    /// The event.
    pub status: SeenStatus,
    /// Stored message kind ("image", "voice", ...), so the
    /// receiver can reject a played event for a text message.
    pub message_kind: String,
    /// Unix millis when it happened (peer clock).
    pub created_millis: u64,
}

impl SeenEventFrame {
    /// Whether this event is plausible for its message kind:
    /// played only for voice/video/video-note, viewed only for
    /// media, read/delivered for anything but deleted/system.
    #[must_use]
    pub fn is_plausible(&self) -> bool {
        match self.status {
            SeenStatus::Unknown => false,
            SeenStatus::Played => is_playable_kind(&self.message_kind),
            SeenStatus::Viewed => is_media_kind(&self.message_kind),
            SeenStatus::Read | SeenStatus::Delivered => {
                !matches!(self.message_kind.as_str(), "deleted" | "system")
            }
        }
    }

    /// Wrap as a [`CustomFrame`] for the session passthrough.
    ///
    /// # Errors
    ///
    /// Returns an error if serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: SEEN_EVENT_KIND.to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Parse a [`CustomFrame`]; `Ok(None)` for other kinds.
    ///
    /// # Errors
    ///
    /// Returns an error when a seen kind carries bad JSON.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != SEEN_EVENT_KIND {
            return Ok(None);
        }
        Ok(Some(serde_json::from_str(&frame.payload_json)?))
    }

    /// Apply to a book after authenticating the sender.
    /// Returns whether state changed; forged/plausible-check
    /// failures change nothing.
    #[must_use]
    pub fn apply_to(
        &self,
        book: &mut SeenBook,
        envelope_sender: &str,
        sent_millis: u64,
        now_millis: u64,
    ) -> bool {
        if self.peer_id != envelope_sender || !self.is_plausible() {
            return false;
        }
        book.apply(
            &self.message_id.to_string(),
            sent_millis,
            &self.peer_id,
            self.status,
            self.created_millis,
            now_millis,
        )
    }
}

/// Media kinds that get a viewed time. Matches
/// `MessageRecord.kind` strings in aether-store.
#[must_use]
pub fn is_media_kind(kind: &str) -> bool {
    matches!(
        kind,
        "image" | "video" | "voice" | "video_note" | "file" | "gif" | "sticker"
    )
}

/// Kinds that get a played time.
#[must_use]
pub fn is_playable_kind(kind: &str) -> bool {
    matches!(kind, "voice" | "video" | "video_note")
}

/// Should opening this incoming message emit a read event?
/// Honours privacy reciprocity and avoids receipt spam.
#[must_use]
pub fn should_send_read_receipt(
    privacy: ReadReceiptPrivacy,
    peer_is_contact: bool,
    is_own_message: bool,
    already_read: bool,
    kind: &str,
) -> bool {
    may_send_seen(privacy, peer_is_contact)
        && !is_own_message
        && !already_read
        && kind != "deleted"
        && kind != "system"
}

/// Should opening/playing this media emit a viewed/played event?
#[must_use]
pub fn should_send_media_event(
    privacy: ReadReceiptPrivacy,
    peer_is_contact: bool,
    is_own_message: bool,
    already_reported: bool,
    status: SeenStatus,
    kind: &str,
) -> bool {
    if !may_send_seen(privacy, peer_is_contact) || is_own_message || already_reported {
        return false;
    }
    match status {
        SeenStatus::Viewed => is_media_kind(kind),
        SeenStatus::Played => is_playable_kind(kind),
        SeenStatus::Unknown | SeenStatus::Delivered | SeenStatus::Read => false,
    }
}

/// "Played 14:32" / "Viewed 14:32" / "Seen 14:32" /
/// "Seen by 3 · first 14:32" / "Delivered 14:32" / "".
/// `format_hhmm` is injected (locale/timezone live in the app).
#[must_use]
pub fn summary(state: &SeenState, format_hhmm: impl Fn(u64) -> String) -> String {
    if let Some(t) = state.first_played_millis() {
        let n = state.played_count();
        return if n > 1 {
            format!("Played by {n} · first {}", format_hhmm(t))
        } else {
            format!("Played {}", format_hhmm(t))
        };
    }
    if let Some(t) = state.first_viewed_millis() {
        let n = state.viewed_count();
        return if n > 1 {
            format!("Viewed by {n} · first {}", format_hhmm(t))
        } else {
            format!("Viewed {}", format_hhmm(t))
        };
    }
    match (state.read_count(), state.first_read_millis()) {
        (1, Some(t)) => format!("Seen {}", format_hhmm(t)),
        (n, Some(t)) if n > 1 => format!("Seen by {n} · first {}", format_hhmm(t)),
        _ => match state
            .by_peer
            .values()
            .filter_map(|p| p.delivered_millis)
            .min()
        {
            Some(t) => format!("Delivered {}", format_hhmm(t)),
            None => String::new(),
        },
    }
}

impl SeenState {
    /// [`summary`] after privacy-reciprocity filtering.
    #[must_use]
    pub fn summary_with_privacy(
        &self,
        privacy: ReadReceiptPrivacy,
        peer_is_contact: impl Fn(&str) -> bool,
        format_hhmm: impl Fn(u64) -> String,
    ) -> String {
        summary(&self.visible(privacy, peer_is_contact), format_hhmm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hhmm(t: u64) -> String {
        format!("t{t}")
    }

    #[test]
    fn read_implies_delivered_and_is_monotonic() {
        let mut s = SeenState::new("m1", 1_000);
        assert!(s.apply_receipt("bob", SeenStatus::Read, 2_000, 3_000));
        assert_eq!(s.first_read_millis(), Some(2_000));
        assert_eq!(s.delivered_count(), 1);
        assert!(!s.apply_receipt("bob", SeenStatus::Read, 2_500, 3_000));
        assert_eq!(s.first_read_millis(), Some(2_000));
        // A later weaker event never downgrades.
        assert!(!s.apply_receipt("bob", SeenStatus::Delivered, 2_600, 3_000));
        assert_eq!(s.by_peer["bob"].strongest(), Some(SeenStatus::Read));
    }

    #[test]
    fn viewed_and_played_imply_weaker_events_in_order() {
        let mut s = SeenState::new("m1", 1_000);
        assert!(s.apply_receipt("bob", SeenStatus::Delivered, 1_500, 9_000));
        assert!(s.apply_receipt("bob", SeenStatus::Played, 4_000, 9_000));
        let peer = &s.by_peer["bob"];
        assert_eq!(peer.delivered_millis, Some(1_500), "earliest kept");
        assert_eq!(peer.read_millis, Some(4_000));
        assert_eq!(peer.viewed_millis, Some(4_000));
        assert_eq!(peer.played_millis, Some(4_000));
        assert_eq!(peer.strongest(), Some(SeenStatus::Played));
        assert_eq!(summary(&s, hhmm), "Played t4000");
        // Viewed-only media.
        let mut s = SeenState::new("m2", 0);
        s.apply_receipt("bob", SeenStatus::Viewed, 700, 1_000);
        assert_eq!(summary(&s, hhmm), "Viewed t700");
        assert_eq!(s.viewed_count(), 1);
        assert_eq!(s.played_count(), 0);
    }

    #[test]
    fn legacy_zero_time_and_skew_are_not_invented() {
        let mut s = SeenState::new("m1", 1_000);
        assert!(!s.apply_receipt("bob", SeenStatus::Read, 0, 3_000));
        assert_eq!(s.read_count(), 0);
        s.apply_receipt("bob", SeenStatus::Delivered, 3_000 + 3_600_000, 3_000);
        assert_eq!(
            s.by_peer["bob"].delivered_millis,
            Some(3_000 + MAX_CLOCK_SKEW_MILLIS)
        );
        // Peer time before send is clamped up to sent_millis.
        let mut s = SeenState::new("m1", 5_000);
        s.apply_receipt("bob", SeenStatus::Read, 4_000, 9_000);
        assert_eq!(s.first_read_millis(), Some(5_000));
    }

    #[test]
    fn privacy_reciprocity_gates_sending_and_seeing() {
        use ReadReceiptPrivacy::{ContactsOnly, Everyone, Nobody};
        assert!(may_send_seen(Everyone, false));
        assert!(may_send_seen(ContactsOnly, true));
        assert!(!may_send_seen(ContactsOnly, false));
        assert!(!may_send_seen(Nobody, true));
        let mut s = SeenState::new("m1", 0);
        s.apply_receipt("bob", SeenStatus::Read, 100, 1_000);
        // Off means: no read time shown, delivered still shown.
        assert_eq!(
            s.summary_with_privacy(Nobody, |_| true, hhmm),
            "Delivered t100"
        );
        assert_eq!(
            s.summary_with_privacy(Everyone, |_| false, hhmm),
            "Seen t100"
        );
        assert_eq!(
            s.summary_with_privacy(ContactsOnly, |p| p == "bob", hhmm),
            "Seen t100"
        );
        assert_eq!(
            s.summary_with_privacy(ContactsOnly, |_| false, hhmm),
            "Delivered t100"
        );
        // Sending side honours the same rule.
        assert!(should_send_read_receipt(
            Everyone, false, false, false, "image"
        ));
        assert!(!should_send_read_receipt(
            Nobody, true, false, false, "text"
        ));
        assert!(!should_send_read_receipt(
            Everyone, true, true, false, "text"
        ));
        assert!(should_send_media_event(
            Everyone,
            false,
            false,
            false,
            SeenStatus::Played,
            "voice"
        ));
        assert!(!should_send_media_event(
            Everyone,
            false,
            false,
            false,
            SeenStatus::Played,
            "image"
        ));
        assert!(!should_send_media_event(
            Nobody,
            true,
            false,
            false,
            SeenStatus::Viewed,
            "image"
        ));
    }

    #[test]
    fn group_seen_by_all_and_media_kinds() {
        let mut s = SeenState::new("m1", 0);
        for (peer, t) in [("a", 300), ("b", 100), ("c", 200)] {
            s.apply_receipt(peer, SeenStatus::Read, t, 1_000);
        }
        assert!(s.read_by_all(3));
        assert_eq!(s.readers_by_time()[0].peer_id, "b");
        assert_eq!(summary(&s, hhmm), "Seen by 3 · first t100");
        assert!(is_media_kind("video") && is_media_kind("voice"));
        assert!(!is_media_kind("text"));
        assert!(is_playable_kind("video_note") && !is_playable_kind("image"));
    }

    #[test]
    fn wire_frame_round_trip_forgery_and_plausibility() {
        let frame = SeenEventFrame {
            message_id: Uuid::now_v7(),
            conversation_id: Uuid::now_v7(),
            peer_id: "bob".into(),
            status: SeenStatus::Played,
            message_kind: "voice".into(),
            created_millis: 500,
        };
        let custom = frame.to_custom_frame().unwrap();
        assert_eq!(custom.kind, SEEN_EVENT_KIND);
        assert_eq!(
            SeenEventFrame::from_custom_frame(&custom).unwrap(),
            Some(frame.clone())
        );
        let mut book = SeenBook::new();
        assert!(
            !frame.apply_to(&mut book, "mallory", 0, 1_000),
            "forged sender"
        );
        assert!(frame.apply_to(&mut book, "bob", 0, 1_000));
        assert_eq!(
            book.get(&frame.message_id.to_string())
                .unwrap()
                .played_count(),
            1
        );
        // Played for a text message is implausible and dropped.
        let bad = SeenEventFrame {
            message_kind: "text".into(),
            ..frame.clone()
        };
        assert!(!bad.is_plausible());
        assert!(!bad.apply_to(&mut book, "bob", 0, 1_000));
        // Book persists as JSON; legacy receipt applies too.
        let json = serde_json::to_string(&book).unwrap();
        assert_eq!(serde_json::from_str::<SeenBook>(&json).unwrap(), book);
        let receipt = Receipt {
            message_id: frame.message_id,
            peer_id: "carol".into(),
            status: DeliveryStatus::Read,
            created_millis: 600,
        };
        let mut s = SeenState::new("m", 0);
        assert!(s.apply_legacy_receipt(&receipt, 1_000));
        assert_eq!(s.first_read_millis(), Some(600));
    }
}
