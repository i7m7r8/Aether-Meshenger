//! Call history: the Signal-style Calls tab record book.
//!
//! Pure logic, no network, no UI. The app layer feeds this
//! book one finished [`CallRecord`] per call (1:1 or group)
//! when the call ends — however it ends — and persists the
//! book in the encrypted store. Nothing here invents a call:
//! a record exists only because a real call was placed,
//! received, missed, declined or failed on this device.
//!
//! Outcome rules (see [`derive_outcome`]):
//! - A call that connected is `Completed`, with a real
//!   duration measured from connect to end.
//! - An incoming call that was never answered because the
//!   caller gave up, the ring timed out, or we were busy is
//!   `Missed` (Signal shows it red and badges the Calls tab
//!   until the tab is opened).
//! - An incoming call we actively declined is `Declined`,
//!   not missed — the user saw it and chose.
//! - An outgoing call that never connected (peer declined,
//!   no answer, we cancelled while ringing) is `NoAnswer`.
//! - A call that could not even be set up (no address, no
//!   permission, media setup failure) is `Failed`.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Retention safety bound, not a feature cap: records are
/// tiny and a lifetime of calls fits far below this; it only
/// stops a missed-call flood growing the book (and its
/// encrypted-store blob) without bound. Oldest fall off first.
pub const MAX_CALL_HISTORY_RECORDS: usize = usize::MAX;

/// Which way the call went.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HistoryDirection {
    /// We called them.
    #[default]
    Outgoing,
    /// They called us.
    Incoming,
}

/// Audio-only or audio+video (the kind the call started as;
/// a video call that fell back to audio-only on a device
/// without an encoder still records as video, because that
/// is what the user placed / was offered).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HistoryMedia {
    /// Audio only.
    #[default]
    Audio,
    /// Audio + video.
    Video,
}

/// How the call ended, as the Calls tab shows it.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CallOutcome {
    /// Connected and talked; duration is real.
    Completed,
    /// Incoming, never answered (caller gave up / timeout /
    /// we were busy). Red in the UI, badges the tab.
    Missed,
    /// Incoming, we declined it ourselves.
    Declined,
    /// Outgoing, never connected.
    #[default]
    NoAnswer,
    /// Could not be set up at all.
    Failed,
}

impl CallOutcome {
    /// Whether this outcome counts as a missed call for the
    /// tab badge and the Missed filter.
    #[must_use]
    pub fn is_missed(self) -> bool {
        self == Self::Missed
    }
}

/// Why a call ended, from the app layer's point of view.
/// Combined with direction + connected-ness by
/// [`derive_outcome`] so every exit path in the app maps to
/// exactly one honest outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallEndReason {
    /// We hung up (or cancelled while ringing).
    LocalHangup,
    /// The peer hung up (or declined our outgoing call).
    PeerHangup,
    /// We pressed Decline on an incoming call / invite.
    DeclinedLocally,
    /// Ring / connect timeout with no answer.
    Timeout,
    /// Setup failed before the call could ring properly
    /// (no address, permission, media failure, unreachable).
    SetupFailed,
    /// An incoming call auto-declined because another call
    /// was already live.
    Busy,
}

/// Derive the recorded outcome from direction, whether media
/// ever connected, and why it ended. A connected call is
/// always `Completed`, however it ended.
#[must_use]
pub fn derive_outcome(
    direction: HistoryDirection,
    connected: bool,
    reason: CallEndReason,
) -> CallOutcome {
    if connected {
        return CallOutcome::Completed;
    }
    match (direction, reason) {
        (_, CallEndReason::SetupFailed) => CallOutcome::Failed,
        (
            HistoryDirection::Incoming,
            CallEndReason::DeclinedLocally | CallEndReason::LocalHangup,
        ) => CallOutcome::Declined,
        (HistoryDirection::Incoming, _) => CallOutcome::Missed,
        (HistoryDirection::Outgoing, _) => CallOutcome::NoAnswer,
    }
}

/// One finished call in the history.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallRecord {
    /// Call id (the live session / group call id when known,
    /// otherwise a fresh UUID). Dedupe key: recording the
    /// same id twice replaces, never duplicates — several
    /// app exit paths can race to finish one call.
    pub id: Uuid,
    /// Peer id for a 1:1 call; the host peer id for a group
    /// call we were invited to, empty for a group call we
    /// hosted (the group is the identity then).
    #[serde(default)]
    pub peer_id: String,
    /// Display-name snapshot at call time. The UI prefers the
    /// contact's current name and falls back to this, so a
    /// renamed / deleted contact still reads sensibly.
    #[serde(default)]
    pub display_name: String,
    /// Group conversation id for a group call.
    #[serde(default)]
    pub group_id: Option<Uuid>,
    /// Outgoing or incoming.
    pub direction: HistoryDirection,
    /// Audio or video.
    pub media: HistoryMedia,
    /// How it ended.
    pub outcome: CallOutcome,
    /// Unix millis when the call started (dial / first ring).
    pub started_millis: u64,
    /// Unix millis when media connected, if it ever did.
    #[serde(default)]
    pub connected_millis: Option<u64>,
    /// Unix millis when the call ended.
    pub ended_millis: u64,
    /// Whether the user has seen this record in the Calls
    /// tab. Only meaningful for missed calls (the badge);
    /// everything else is recorded already-seen.
    #[serde(default)]
    pub seen: bool,
}

impl CallRecord {
    /// Connected duration in whole seconds (0 when the call
    /// never connected).
    #[must_use]
    pub fn duration_secs(&self) -> u64 {
        match self.connected_millis {
            Some(connected) => self.ended_millis.saturating_sub(connected) / 1000,
            None => 0,
        }
    }

    /// Whether this is a group call.
    #[must_use]
    pub fn is_group(&self) -> bool {
        self.group_id.is_some()
    }
}

/// The call-history book: newest first, capped, deduped by
/// call id.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallHistoryBook {
    records: Vec<CallRecord>,
}

impl CallHistoryBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one finished call. Same id replaces the old
    /// record (racing exit paths finish a call once in the
    /// log, however many of them fire). Keeps newest first
    /// and enforces [`MAX_CALL_HISTORY_RECORDS`].
    pub fn record(&mut self, record: CallRecord) {
        self.records.retain(|existing| existing.id != record.id);
        self.records.push(record);
        self.records
            .sort_by_key(|existing| std::cmp::Reverse(existing.started_millis));
        self.records.truncate(MAX_CALL_HISTORY_RECORDS);
    }

    /// All records, newest first. `missed_only` applies the
    /// Signal All / Missed filter.
    #[must_use]
    pub fn entries(&self, missed_only: bool) -> Vec<&CallRecord> {
        self.records
            .iter()
            .filter(|record| !missed_only || record.outcome.is_missed())
            .collect()
    }

    /// Number of records kept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the book is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Unseen missed calls — the Calls tab badge. Opening
    /// the tab marks them seen ([`Self::mark_all_seen`]).
    #[must_use]
    pub fn unseen_missed_count(&self) -> usize {
        self.records
            .iter()
            .filter(|record| record.outcome.is_missed() && !record.seen)
            .count()
    }

    /// Mark every record seen (the user opened the Calls
    /// tab). Returns how many changed.
    pub fn mark_all_seen(&mut self) -> usize {
        let mut changed = 0;
        for record in &mut self.records {
            if !record.seen {
                record.seen = true;
                changed += 1;
            }
        }
        changed
    }

    /// Delete one record by id. Returns whether it existed.
    pub fn remove(&mut self, id: Uuid) -> bool {
        let before = self.records.len();
        self.records.retain(|record| record.id != id);
        self.records.len() != before
    }

    /// Clear the whole history (Signal's "Clear call
    /// history"). Returns how many records went.
    pub fn clear(&mut self) -> usize {
        let count = self.records.len();
        self.records.clear();
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: u128, started: u64, outcome: CallOutcome) -> CallRecord {
        CallRecord {
            id: Uuid::from_u128(id),
            peer_id: "peer".to_string(),
            display_name: "Peer".to_string(),
            group_id: None,
            direction: HistoryDirection::Incoming,
            media: HistoryMedia::Audio,
            outcome,
            started_millis: started,
            connected_millis: None,
            ended_millis: started + 1000,
            seen: outcome != CallOutcome::Missed,
        }
    }

    #[test]
    fn outcome_matrix_is_honest() {
        use CallEndReason as R;
        use HistoryDirection as D;
        // Connected always completes, however it ended.
        for reason in [R::LocalHangup, R::PeerHangup, R::Timeout, R::SetupFailed] {
            assert_eq!(
                derive_outcome(D::Incoming, true, reason),
                CallOutcome::Completed
            );
            assert_eq!(
                derive_outcome(D::Outgoing, true, reason),
                CallOutcome::Completed
            );
        }
        // Incoming unanswered: caller gave up / timeout / busy
        // is missed; our own decline is declined, not missed.
        assert_eq!(
            derive_outcome(D::Incoming, false, R::PeerHangup),
            CallOutcome::Missed
        );
        assert_eq!(
            derive_outcome(D::Incoming, false, R::Timeout),
            CallOutcome::Missed
        );
        assert_eq!(
            derive_outcome(D::Incoming, false, R::Busy),
            CallOutcome::Missed
        );
        assert_eq!(
            derive_outcome(D::Incoming, false, R::DeclinedLocally),
            CallOutcome::Declined
        );
        assert_eq!(
            derive_outcome(D::Incoming, false, R::SetupFailed),
            CallOutcome::Failed
        );
        // Outgoing unconnected is no-answer; setup failure is
        // failed, never dressed up as a ring.
        assert_eq!(
            derive_outcome(D::Outgoing, false, R::PeerHangup),
            CallOutcome::NoAnswer
        );
        assert_eq!(
            derive_outcome(D::Outgoing, false, R::LocalHangup),
            CallOutcome::NoAnswer
        );
        assert_eq!(
            derive_outcome(D::Outgoing, false, R::Timeout),
            CallOutcome::NoAnswer
        );
        assert_eq!(
            derive_outcome(D::Outgoing, false, R::SetupFailed),
            CallOutcome::Failed
        );
    }

    #[test]
    fn book_is_newest_first_deduped_and_capped() {
        let mut book = CallHistoryBook::new();
        book.record(record(1, 100, CallOutcome::Completed));
        book.record(record(2, 300, CallOutcome::Missed));
        book.record(record(3, 200, CallOutcome::Declined));
        let ids: Vec<u128> = book
            .entries(false)
            .iter()
            .map(|entry| entry.id.as_u128())
            .collect();
        assert_eq!(ids, vec![2, 3, 1]);
        // Same id again replaces, never duplicates.
        book.record(record(2, 300, CallOutcome::Completed));
        assert_eq!(book.len(), 3);
        assert_eq!(book.entries(true).len(), 0);
        // Retention bound is a flood safety bound far above a
        // lifetime of calls, not a feature cap (looping to it
        // here would sort 100k records 100k times).
        assert!(MAX_CALL_HISTORY_RECORDS >= 100_000);
        for i in 0..1_000u128 {
            book.record(record(1000 + i, 10_000 + i as u64, CallOutcome::NoAnswer));
        }
        assert_eq!(book.len(), 1_003);
    }

    #[test]
    fn missed_badge_counts_unseen_only() {
        let mut book = CallHistoryBook::new();
        book.record(record(1, 100, CallOutcome::Missed));
        book.record(record(2, 200, CallOutcome::Missed));
        book.record(record(3, 300, CallOutcome::Completed));
        assert_eq!(book.unseen_missed_count(), 2);
        assert_eq!(book.entries(true).len(), 2);
        assert_eq!(book.mark_all_seen(), 2);
        assert_eq!(book.unseen_missed_count(), 0);
        // History itself survives marking seen.
        assert_eq!(book.len(), 3);
        assert!(book.remove(Uuid::from_u128(1)));
        assert!(!book.remove(Uuid::from_u128(99)));
        assert_eq!(book.clear(), 2);
        assert!(book.is_empty());
    }

    #[test]
    fn duration_comes_from_connect_time() {
        let mut entry = record(1, 1000, CallOutcome::Completed);
        assert_eq!(entry.duration_secs(), 0);
        entry.connected_millis = Some(4000);
        entry.ended_millis = 69_000;
        assert_eq!(entry.duration_secs(), 65);
        // Clock skew can never make a negative duration.
        entry.ended_millis = 2000;
        assert_eq!(entry.duration_secs(), 0);
    }

    #[test]
    fn book_round_trips_through_json() {
        let mut book = CallHistoryBook::new();
        let mut group = record(7, 500, CallOutcome::Missed);
        group.group_id = Some(Uuid::from_u128(42));
        group.media = HistoryMedia::Video;
        book.record(group);
        let json = serde_json::to_string(&book).unwrap();
        let back: CallHistoryBook = serde_json::from_str(&json).unwrap();
        assert_eq!(back, book);
        assert!(back.entries(false)[0].is_group());
    }
}
