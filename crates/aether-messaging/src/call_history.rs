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
//! - An incoming forked call answered on another of our
//!   own linked devices is `AnsweredElsewhere` — never
//!   missed, never badged (see the own-device sync frame
//!   that carries the fact to the cancelled siblings).
//! - An outgoing call that never connected (peer declined,
//!   no answer, we cancelled while ringing) is `NoAnswer`.
//!   A finished outgoing call also syncs to our own linked
//!   devices ([`CallHistoryBook::apply_synced_outgoing`]),
//!   so the Calls tab agrees everywhere, not only on the
//!   device that dialled.
//! - A call that could not even be set up (no address, no
//!   permission, media setup failure) is `Failed`.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Call history has no fixed record limit (Jami-style);
/// kept as `usize::MAX` for API compatibility.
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
    /// Incoming, answered on another of our own linked
    /// devices (call forking: every device rang, a sibling
    /// won, this device was cancelled). Not missed: the
    /// user did take the call, just not here.
    AnsweredElsewhere,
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
    /// An incoming forked call was answered on another of
    /// our own linked devices; this device's ring was
    /// cancelled by that fact (own-device sync), not by
    /// the caller giving up.
    AnsweredElsewhere,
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
        (_, CallEndReason::AnsweredElsewhere) => CallOutcome::AnsweredElsewhere,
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

/// How far apart two devices' ring-start clocks may be
/// for an answered-elsewhere fact to match a 1:1 row
/// minted under a per-device history id. Ring timeout is
/// 45 s; two minutes covers delivery delay plus clock
/// skew without swallowing a genuine redial minutes
/// later.
pub const ANSWERED_ELSEWHERE_MATCH_WINDOW_MILLIS: u64 = 120_000;

/// The own-device fact: a sibling linked device answered
/// this incoming call at `answered_millis`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnsweredElsewhereEvent {
    /// Call id (shared for group calls; the answering
    /// device's history id for 1:1).
    pub call_id: Uuid,
    /// Caller (1:1) or host (group) peer id.
    pub peer_id: String,
    /// Display-name snapshot from the answering device.
    pub display_name: String,
    /// Group conversation id for a group call.
    pub group_id: Option<Uuid>,
    /// Audio or video.
    pub media: HistoryMedia,
    /// Ring start on the answering device (Unix millis).
    pub started_millis: u64,
    /// When the sibling answered (Unix millis).
    pub answered_millis: u64,
}

/// Upgrade one row to answered-elsewhere when its outcome
/// allows it; completed / failed / outgoing rows and an
/// already-elsewhere row never change.
fn upgrade_answered_elsewhere(record: &mut CallRecord, answered_millis: u64) -> bool {
    if record.direction != HistoryDirection::Incoming
        || !matches!(record.outcome, CallOutcome::Missed | CallOutcome::Declined)
    {
        return false;
    }
    record.outcome = CallOutcome::AnsweredElsewhere;
    record.seen = true;
    record.ended_millis = record.ended_millis.max(answered_millis);
    true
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

    /// Apply an own-device "answered elsewhere" fact: a
    /// sibling linked device answered this incoming call.
    /// Three arrival orders converge to one honest row:
    ///
    /// - the caller-cancel already landed here as `Missed`
    ///   (or we had declined this leg and a sibling then
    ///   answered): that row upgrades in place, seen, so
    ///   the badge and missed filter clear;
    /// - no row yet (this device never rang, was offline,
    ///   or the sync beat the cancel): an
    ///   `AnsweredElsewhere` row is inserted so history
    ///   agrees across devices;
    /// - already `AnsweredElsewhere` / `Completed` here
    ///   (both devices answered in a race, or a re-delivered
    ///   sync frame): no change, never a downgrade.
    ///
    /// Matching is by exact call id (group calls share it)
    /// or, for 1:1 calls whose history id is minted per
    /// device, by incoming + peer + group + media with
    /// start times inside
    /// [`ANSWERED_ELSEWHERE_MATCH_WINDOW_MILLIS`] (ring
    /// starts differ by network delay and clock skew, not
    /// by minutes). A row with the exact id but a different
    /// peer/group is refused, never rewritten. Returns
    /// whether the book changed.
    pub fn apply_answered_elsewhere(&mut self, event: &AnsweredElsewhereEvent) -> bool {
        if let Some(existing) = self.records.iter_mut().find(|r| r.id == event.call_id) {
            if existing.peer_id != event.peer_id || existing.group_id != event.group_id {
                return false;
            }
            return upgrade_answered_elsewhere(existing, event.answered_millis);
        }
        if let Some(existing) = self.records.iter_mut().find(|r| {
            r.direction == HistoryDirection::Incoming
                && r.peer_id == event.peer_id
                && r.group_id == event.group_id
                && r.media == event.media
                && r.started_millis.abs_diff(event.started_millis)
                    <= ANSWERED_ELSEWHERE_MATCH_WINDOW_MILLIS
                && matches!(r.outcome, CallOutcome::Missed | CallOutcome::Declined)
        }) {
            return upgrade_answered_elsewhere(existing, event.answered_millis);
        }
        // A completed / already-elsewhere row for this call
        // under a per-device id: the fact is already
        // represented; inserting would duplicate it.
        let already = self.records.iter().any(|r| {
            r.direction == HistoryDirection::Incoming
                && r.peer_id == event.peer_id
                && r.group_id == event.group_id
                && r.media == event.media
                && r.started_millis.abs_diff(event.started_millis)
                    <= ANSWERED_ELSEWHERE_MATCH_WINDOW_MILLIS
                && matches!(
                    r.outcome,
                    CallOutcome::AnsweredElsewhere | CallOutcome::Completed
                )
        });
        if already {
            return false;
        }
        self.record(CallRecord {
            id: event.call_id,
            peer_id: event.peer_id.clone(),
            display_name: event.display_name.clone(),
            group_id: event.group_id,
            direction: HistoryDirection::Incoming,
            media: event.media,
            outcome: CallOutcome::AnsweredElsewhere,
            started_millis: event.started_millis,
            connected_millis: None,
            ended_millis: event.answered_millis.max(event.started_millis),
            seen: true,
        });
        true
    }

    /// Apply an own-device synced outgoing-call record:
    /// a sibling linked device dialled (1:1 or hosted a
    /// group call) and the call finished there. The
    /// placing device is authoritative for its own call,
    /// so the record lands as-is (seen — outgoing history
    /// never badges) and a re-delivered copy is a no-op.
    ///
    /// Refused, never rewritten: anything not outgoing;
    /// an outcome an outgoing call cannot have (`Missed` /
    /// `Declined` / `AnsweredElsewhere` — a peer or a
    /// compromised sibling must not plant missed rows or
    /// badge state through this path); impossible times
    /// (ended before started, connected outside the call,
    /// connected but not `Completed`, or unconnected
    /// outcomes carrying a connect time); a 1:1 record
    /// with no peer. An exact-id row naming a different
    /// peer/group/direction is refused, and a stale copy
    /// (earlier end than the row held, or an unconnected
    /// outcome replayed over a completed row that ended
    /// at the same instant) never downgrades history.
    /// Distinct calls keep distinct ids, so two devices
    /// dialling the same peer at once stay two rows.
    /// Returns whether the book changed.
    pub fn apply_synced_outgoing(&mut self, record: &CallRecord) -> bool {
        let plausible = record.direction == HistoryDirection::Outgoing
            && matches!(
                record.outcome,
                CallOutcome::Completed | CallOutcome::NoAnswer | CallOutcome::Failed
            )
            && record.started_millis > 0
            && record.ended_millis >= record.started_millis
            && (record.group_id.is_some() || !record.peer_id.is_empty())
            && match record.connected_millis {
                Some(connected) => {
                    record.outcome == CallOutcome::Completed
                        && connected >= record.started_millis
                        && connected <= record.ended_millis
                }
                None => true,
            };
        if !plausible {
            return false;
        }
        let mut synced = record.clone();
        synced.seen = true;
        if let Some(existing) = self.records.iter().find(|r| r.id == synced.id) {
            if existing.direction != HistoryDirection::Outgoing
                || existing.peer_id != synced.peer_id
                || existing.group_id != synced.group_id
                || synced.ended_millis < existing.ended_millis
                || (synced.ended_millis == existing.ended_millis
                    && existing.outcome == CallOutcome::Completed
                    && synced.outcome != CallOutcome::Completed)
                || *existing == synced
            {
                return false;
            }
        }
        self.record(synced);
        true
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
        // Answered on a sibling device is its own outcome,
        // never missed and never badged.
        assert_eq!(
            derive_outcome(D::Incoming, false, R::AnsweredElsewhere),
            CallOutcome::AnsweredElsewhere
        );
        assert!(!CallOutcome::AnsweredElsewhere.is_missed());
    }

    fn elsewhere_event(id: u128, started: u64) -> AnsweredElsewhereEvent {
        AnsweredElsewhereEvent {
            call_id: Uuid::from_u128(id),
            peer_id: "peer".to_string(),
            display_name: "Peer".to_string(),
            group_id: None,
            media: HistoryMedia::Audio,
            started_millis: started,
            answered_millis: started + 5_000,
        }
    }

    #[test]
    fn answered_elsewhere_upgrades_missed_and_clears_badge() {
        let mut book = CallHistoryBook::new();
        // Caller-cancel landed first: missed, unseen, under
        // this device's own history id (1:1 ids differ per
        // device, so the match is peer + start window).
        let mut missed = record(1, 100_000, CallOutcome::Missed);
        missed.seen = false;
        book.record(missed);
        assert_eq!(book.unseen_missed_count(), 1);
        assert!(book.apply_answered_elsewhere(&elsewhere_event(99, 102_000)));
        assert_eq!(book.len(), 1);
        let row = book.entries(false)[0];
        assert_eq!(row.outcome, CallOutcome::AnsweredElsewhere);
        assert!(row.seen);
        assert_eq!(book.unseen_missed_count(), 0);
        assert!(book.entries(true).is_empty());
        // Re-delivered sync frame: no change, no duplicate.
        assert!(!book.apply_answered_elsewhere(&elsewhere_event(99, 102_000)));
        assert_eq!(book.len(), 1);
    }

    #[test]
    fn answered_elsewhere_inserts_when_this_device_never_rang() {
        let mut book = CallHistoryBook::new();
        assert!(book.apply_answered_elsewhere(&elsewhere_event(7, 100_000)));
        let row = book.entries(false)[0];
        assert_eq!(row.id, Uuid::from_u128(7));
        assert_eq!(row.outcome, CallOutcome::AnsweredElsewhere);
        assert!(row.seen);
        assert_eq!(row.ended_millis, 105_000);
    }

    #[test]
    fn answered_elsewhere_never_downgrades_or_swallows_redial() {
        let mut book = CallHistoryBook::new();
        // Both devices answered in a race: completed here
        // stays completed.
        book.record(record(1, 100_000, CallOutcome::Completed));
        assert!(!book.apply_answered_elsewhere(&elsewhere_event(99, 101_000)));
        assert_eq!(book.len(), 1);
        assert_eq!(book.entries(false)[0].outcome, CallOutcome::Completed);
        // A genuine redial minutes later that really was
        // missed is outside the match window and survives;
        // the older fact inserts its own row instead.
        let mut book = CallHistoryBook::new();
        let mut missed = record(
            2,
            100_000 + ANSWERED_ELSEWHERE_MATCH_WINDOW_MILLIS + 60_000,
            CallOutcome::Missed,
        );
        missed.seen = false;
        book.record(missed);
        assert!(book.apply_answered_elsewhere(&elsewhere_event(99, 100_000)));
        assert_eq!(book.len(), 2);
        assert_eq!(book.unseen_missed_count(), 1);
        // Exact group call id with a different host is
        // refused, never rewritten.
        let mut book = CallHistoryBook::new();
        let mut group = record(3, 100_000, CallOutcome::Missed);
        group.group_id = Some(Uuid::from_u128(42));
        book.record(group);
        let mut forged = elsewhere_event(3, 100_000);
        forged.peer_id = "mallory".to_string();
        forged.group_id = Some(Uuid::from_u128(42));
        assert!(!book.apply_answered_elsewhere(&forged));
        assert_eq!(book.entries(false)[0].outcome, CallOutcome::Missed);
    }

    fn outgoing_record(id: u128, started: u64, outcome: CallOutcome) -> CallRecord {
        let mut entry = record(id, started, outcome);
        entry.direction = HistoryDirection::Outgoing;
        entry.seen = false;
        entry
    }

    #[test]
    fn synced_outgoing_lands_seen_and_redelivery_is_noop() {
        let mut book = CallHistoryBook::new();
        let mut completed = outgoing_record(1, 100_000, CallOutcome::Completed);
        completed.connected_millis = Some(105_000);
        completed.ended_millis = 165_000;
        assert!(book.apply_synced_outgoing(&completed));
        let row = book.entries(false)[0];
        assert_eq!(row.direction, HistoryDirection::Outgoing);
        assert_eq!(row.outcome, CallOutcome::Completed);
        assert_eq!(row.duration_secs(), 60);
        // Outgoing history never badges, whatever the
        // sending device put in `seen`.
        assert!(row.seen);
        assert_eq!(book.unseen_missed_count(), 0);
        // Re-delivered sync frame / link-approval backlog
        // resend: no change, no duplicate.
        assert!(!book.apply_synced_outgoing(&completed));
        assert_eq!(book.len(), 1);
        // No-answer and failed outgoing rows sync too, and
        // a hosted group call carries no peer id.
        assert!(book.apply_synced_outgoing(&outgoing_record(2, 200_000, CallOutcome::NoAnswer)));
        let mut group = outgoing_record(3, 300_000, CallOutcome::Failed);
        group.peer_id = String::new();
        group.group_id = Some(Uuid::from_u128(42));
        assert!(book.apply_synced_outgoing(&group));
        assert_eq!(book.len(), 3);
        // Two devices dialling the same peer at once are
        // two real calls under distinct ids: both stay.
        assert!(book.apply_synced_outgoing(&outgoing_record(4, 100_000, CallOutcome::NoAnswer)));
        assert_eq!(book.len(), 4);
    }

    #[test]
    fn synced_outgoing_refuses_implausible_and_never_downgrades() {
        let mut book = CallHistoryBook::new();
        // Incoming outcomes cannot arrive through the
        // outgoing path (no planted missed rows / badges).
        for outcome in [
            CallOutcome::Missed,
            CallOutcome::Declined,
            CallOutcome::AnsweredElsewhere,
        ] {
            assert!(!book.apply_synced_outgoing(&outgoing_record(1, 100_000, outcome)));
        }
        // An incoming record is not an outgoing sync.
        assert!(!book.apply_synced_outgoing(&record(1, 100_000, CallOutcome::Completed)));
        // Impossible times / shapes.
        let mut backwards = outgoing_record(1, 100_000, CallOutcome::NoAnswer);
        backwards.ended_millis = 99_000;
        assert!(!book.apply_synced_outgoing(&backwards));
        let mut connected_no_answer = outgoing_record(1, 100_000, CallOutcome::NoAnswer);
        connected_no_answer.connected_millis = Some(100_500);
        assert!(!book.apply_synced_outgoing(&connected_no_answer));
        let mut connected_outside = outgoing_record(1, 100_000, CallOutcome::Completed);
        connected_outside.connected_millis = Some(200_000);
        assert!(!book.apply_synced_outgoing(&connected_outside));
        let mut peerless = outgoing_record(1, 100_000, CallOutcome::NoAnswer);
        peerless.peer_id = String::new();
        assert!(!book.apply_synced_outgoing(&peerless));
        assert!(book.is_empty());
        // A completed row is never downgraded by a stale
        // or same-instant unconnected replay, and an
        // exact id naming another peer is refused.
        let mut completed = outgoing_record(7, 100_000, CallOutcome::Completed);
        completed.connected_millis = Some(105_000);
        completed.ended_millis = 165_000;
        assert!(book.apply_synced_outgoing(&completed));
        let mut stale = outgoing_record(7, 100_000, CallOutcome::NoAnswer);
        stale.ended_millis = 120_000;
        assert!(!book.apply_synced_outgoing(&stale));
        let mut same_instant = outgoing_record(7, 100_000, CallOutcome::Failed);
        same_instant.ended_millis = 165_000;
        assert!(!book.apply_synced_outgoing(&same_instant));
        let mut other_peer = completed.clone();
        other_peer.peer_id = "mallory".to_string();
        other_peer.ended_millis = 200_000;
        assert!(!book.apply_synced_outgoing(&other_peer));
        assert_eq!(book.len(), 1);
        assert_eq!(book.entries(false)[0].outcome, CallOutcome::Completed);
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
