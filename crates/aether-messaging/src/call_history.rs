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
//! - slice6: a connected call that dies of a media error
//!   (MERROR) or transport loss is also `Failed` (duration
//!   kept), never a clean `Completed`. Subcall decline
//!   model (forgiving, kept): one device declining never
//!   ends a fork while another device still rings; only
//!   when every leg settles unanswered does the call end,
//!   and an explicit decline among the legs surfaces as
//!   `Declined` in history even if other legs failed.
//!
//! The whole book is identity-level, not per-device: a
//! finished incoming call syncs to our own linked devices
//! ([`CallHistoryBook::apply_synced_incoming`]) so a device
//! that never rang (offline, powered off) still shows the
//! missed / declined / completed row, and deleting a row
//! or clearing history propagates as a tombstone / clear
//! watermark ([`CallHistoryBook::apply_synced_delete`],
//! [`CallHistoryBook::apply_synced_clear`]) so a deleted
//! row cannot resurrect from a sibling's backlog resend.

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
    /// Incoming, we declined it ourselves; outgoing, the
    /// peer explicitly declined (their Decline signal).
    Declined,
    /// Outgoing, the peer was already in a call (their
    /// Busy signal). Retryable, unlike a decline.
    Busy,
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
    /// The peer explicitly declined our outgoing call
    /// (authenticated Decline signal, not a hangup guess).
    PeerDeclined,
    /// The peer was busy in another call (authenticated
    /// Busy signal).
    PeerBusy,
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
    // slice6: connected call died of a media error
    /// (MERROR) — Failed outcome, never Completed.
    /// Media pipeline/codec failure.
    MediaError,
    // slice6: transport died / reconnect window expired.
    /// Transport lost after connect (or while connecting).
    TransportLost,
    // slice6: subcall (multi-device fork) decline surface:
    /// at least one device explicitly declined and no leg
    /// answered — recorded Declined even when other legs
    /// merely failed (forgiving aggregation, see below).
    /// Every subcall leg settled; a decline was among them.
    SubcallDeclined,
}

/// Derive the recorded outcome from direction, whether media
/// ever connected, and why it ended. A connected call is
/// `Completed` — except slice6 media-error / transport-lost
/// endings, which are honestly `Failed` with their real
/// duration kept on the record.
#[must_use]
pub fn derive_outcome(
    direction: HistoryDirection,
    connected: bool,
    reason: CallEndReason,
) -> CallOutcome {
    // slice6: MERROR / transport death is Failed even
    // after media connected; a clean hangup after connect
    // stays Completed.
    if matches!(
        reason,
        CallEndReason::MediaError | CallEndReason::TransportLost
    ) {
        return CallOutcome::Failed;
    }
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
        (HistoryDirection::Outgoing, CallEndReason::PeerDeclined) => CallOutcome::Declined,
        // slice6: subcall decline surfaces as Declined.
        (HistoryDirection::Outgoing, CallEndReason::SubcallDeclined) => CallOutcome::Declined,
        (HistoryDirection::Outgoing, CallEndReason::PeerBusy) => CallOutcome::Busy,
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

/// Normalise text for call-history search: Unicode
/// lowercase, Bengali digits folded to ASCII (so `২০২৬`
/// finds a 2026 date and vice versa), and runs of
/// punctuation/whitespace collapsed to single spaces.
/// Bengali combining marks are alphanumeric-adjacent in
/// Unicode and must survive, so only characters that are
/// neither alphanumeric nor combining marks become spaces.
fn normalise_call_search(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last_was_space = true;
    for ch in text.chars() {
        let ch = match ch {
            '০'..='৯' => char::from_digit(ch as u32 - '০' as u32, 10).unwrap_or(ch),
            _ => ch,
        };
        for lowered in ch.to_lowercase() {
            if lowered.is_alphanumeric()
                || ('\u{0900}'..='\u{097f}').contains(&lowered)
                || ('\u{0980}'..='\u{09ff}').contains(&lowered)
            {
                out.push(lowered);
                last_was_space = false;
            } else if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        }
    }
    out.trim().to_string()
}

/// Whether `record` matches a free-text call-history
/// search. `resolved_name` is the name the UI currently
/// shows (current contact/group name); the snapshot name
/// stored on the record is searched too, so a renamed
/// contact is findable by either name. Every
/// whitespace-separated query token must appear
/// (substring, after normalisation) in the combined
/// searchable text: names, peer/group/call ids,
/// direction/media/outcome words in English and Bengali,
/// group marker, and the UTC start date (`2026-12-19`)
/// and time (`14:32`). An empty query matches everything.
#[must_use]
pub fn record_matches_call_search(record: &CallRecord, resolved_name: &str, query: &str) -> bool {
    let query = normalise_call_search(query);
    if query.is_empty() {
        return true;
    }
    let direction = match record.direction {
        HistoryDirection::Incoming => "incoming ইনকামিং আসা",
        HistoryDirection::Outgoing => "outgoing আউটগোয়িং যাওয়া",
    };
    let media = match record.media {
        HistoryMedia::Audio => "audio অডিও voice ভয়েস",
        HistoryMedia::Video => "video ভিডিও",
    };
    let outcome = match record.outcome {
        CallOutcome::Completed => "completed complete connected সম্পন্ন সংযুক্ত",
        CallOutcome::Missed => "missed মিসড",
        CallOutcome::Declined => "declined rejected প্রত্যাখ্যাত",
        CallOutcome::Busy => "busy ব্যস্ত",
        CallOutcome::AnsweredElsewhere => "answered elsewhere another device অন্য ডিভাইসে ধরা",
        CallOutcome::NoAnswer => "no answer unanswered উত্তর নেই",
        CallOutcome::Failed => "failed failure ব্যর্থ",
    };
    let group = if record.is_group() {
        "group গ্রুপ"
    } else {
        ""
    };
    let started = utc_iso_millis(record.started_millis);
    let haystack = normalise_call_search(&format!(
        "{resolved_name} {} {} {} {} {direction} {media} {outcome} {group} {started}",
        record.display_name,
        record.peer_id,
        record
            .group_id
            .map_or_else(String::new, |id| id.to_string()),
        record.id,
    ));
    query
        .split_whitespace()
        .all(|token| haystack.contains(token))
}

/// UTC ISO-8601 timestamp for Unix millis
/// (`2026-12-19T08:32:05.123Z`). Civil-date conversion
/// is Howard Hinnant's algorithm; no date crate needed
/// for one export format. Years outside 0000..=9999 are
/// still printed in full rather than truncated.
#[must_use]
pub fn utc_iso_millis(millis: u64) -> String {
    let secs = millis / 1000;
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
    let day_secs = secs % 86_400;
    let (hour, minute, second) = (day_secs / 3600, (day_secs % 3600) / 60, day_secs % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:03}Z",
        millis % 1000
    )
}

/// One row of a call-history CSV export: the record plus
/// the display name resolved at export time (current
/// contact/group name, falling back to the snapshot).
#[derive(Clone, Copy, Debug)]
pub struct CallHistoryExportRow<'a> {
    /// The finished call.
    pub record: &'a CallRecord,
    /// Name to write in the `display_name` column.
    pub display_name: &'a str,
}

/// What a CSV export wrote, for an honest status line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallHistoryExportStats {
    /// Data rows written (header excluded).
    pub rows: usize,
    /// Total bytes written, BOM and header included.
    pub bytes: u64,
}

fn csv_field(out: &mut String, value: &str) {
    // Spreadsheet formula injection: a contact named
    // `=cmd|...` must open as text, not a formula. A
    // leading apostrophe is the standard neutraliser;
    // leading whitespace/control before the sigil counts
    // too because some parsers trim first.
    let trimmed = value.trim_start_matches([' ', '\t', '\r', '\n']);
    let formula_like = trimmed.starts_with(['=', '+', '-', '@', '|', '%']);
    let needs_quotes = value.contains([',', '"', '\n', '\r']);
    if needs_quotes {
        out.push('"');
    }
    if formula_like {
        out.push('\'');
    }
    for ch in value.chars() {
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    if needs_quotes {
        out.push('"');
    }
}

/// Stream call history as RFC 4180 CSV (UTF-8 with BOM,
/// so spreadsheet apps render Bengali names instead of
/// mojibake). Columns: start/end/connect UTC ISO times,
/// connected duration seconds, direction, media,
/// outcome, display name, peer id, group id, call id,
/// seen. The file is plaintext by design — it is the
/// user's own explicit export — and the app says so
/// before/after writing it. Rows are written in the
/// order given (the book is newest first); an empty
/// iterator writes just the header.
///
/// # Errors
///
/// Returns the writer's IO error if writing or flushing
/// fails.
pub fn write_call_history_csv<'a, W: std::io::Write>(
    rows: impl IntoIterator<Item = CallHistoryExportRow<'a>>,
    writer: &mut W,
) -> std::io::Result<CallHistoryExportStats> {
    let mut stats = CallHistoryExportStats::default();
    let mut line = String::from(
        "\u{feff}started_utc,ended_utc,connected_utc,duration_seconds,\
         direction,media,outcome,display_name,peer_id,group_id,call_id,seen\r\n",
    );
    writer.write_all(line.as_bytes())?;
    stats.bytes += line.len() as u64;
    for row in rows {
        let record = row.record;
        line.clear();
        let direction = match record.direction {
            HistoryDirection::Incoming => "incoming",
            HistoryDirection::Outgoing => "outgoing",
        };
        let media = match record.media {
            HistoryMedia::Audio => "audio",
            HistoryMedia::Video => "video",
        };
        let outcome = match record.outcome {
            CallOutcome::Completed => "completed",
            CallOutcome::Missed => "missed",
            CallOutcome::Declined => "declined",
            CallOutcome::Busy => "busy",
            CallOutcome::AnsweredElsewhere => "answered_elsewhere",
            CallOutcome::NoAnswer => "no_answer",
            CallOutcome::Failed => "failed",
        };
        let fields: [String; 12] = [
            utc_iso_millis(record.started_millis),
            utc_iso_millis(record.ended_millis),
            record
                .connected_millis
                .map_or_else(String::new, utc_iso_millis),
            record.duration_secs().to_string(),
            direction.to_string(),
            media.to_string(),
            outcome.to_string(),
            row.display_name.to_string(),
            record.peer_id.clone(),
            record
                .group_id
                .map_or_else(String::new, |id| id.to_string()),
            record.id.to_string(),
            record.seen.to_string(),
        ];
        for (index, field) in fields.iter().enumerate() {
            if index > 0 {
                line.push(',');
            }
            csv_field(&mut line, field);
        }
        line.push_str("\r\n");
        writer.write_all(line.as_bytes())?;
        stats.bytes += line.len() as u64;
        stats.rows += 1;
    }
    writer.flush()?;
    Ok(stats)
}

/// How far apart two devices' ring-start clocks may be
/// for an answered-elsewhere fact to match a 1:1 row
/// minted under a per-device history id. Ring timeout is
/// 45 s; two minutes covers delivery delay plus clock
/// skew without swallowing a genuine redial minutes
/// later.
pub const ANSWERED_ELSEWHERE_MATCH_WINDOW_MILLIS: u64 = 120_000;

/// How far apart the ring intervals of two devices'
/// copies of one 1:1 incoming call may sit and still be
/// the same call. Copies of one call ring at overlapping
/// times (fork delivery delay and clock skew are
/// seconds); a genuine redial starts after the previous
/// call ended. Without this, syncing a redial placed a
/// minute after a decline would merge it into the
/// declined row on siblings and lose a call from
/// history.
pub const CALL_HISTORY_MATCH_GAP_MILLIS: u64 = 10_000;

/// Whether two call intervals overlap or nearly touch
/// (see [`CALL_HISTORY_MATCH_GAP_MILLIS`]).
fn intervals_near(a_started: u64, a_ended: u64, b_started: u64, b_ended: u64) -> bool {
    a_started <= b_ended.saturating_add(CALL_HISTORY_MATCH_GAP_MILLIS)
        && b_started <= a_ended.saturating_add(CALL_HISTORY_MATCH_GAP_MILLIS)
}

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

/// A deleted call-history row, kept so the deletion
/// propagates to own linked devices and a later backlog
/// resend (link approval, re-delivered sync frame) cannot
/// resurrect the row. Carries the row's matching facts,
/// not only its id: a 1:1 incoming call is minted under a
/// per-device history id on every device that rang, so a
/// sibling's copy of the same call has a different id and
/// is matched by peer + media + start window (the same
/// rule as answered-elsewhere). Outgoing and group rows
/// share their id across devices and match exactly only —
/// a fuzzy outgoing delete could otherwise erase a
/// distinct call another device dialled to the same peer
/// at nearly the same time.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallHistoryTombstone {
    /// History id of the deleted row on the deleting
    /// device (shared id for outgoing / group calls).
    pub id: Uuid,
    /// Peer id of the deleted row (empty only for a
    /// hosted group call).
    #[serde(default)]
    pub peer_id: String,
    /// Group conversation id for a group call.
    #[serde(default)]
    pub group_id: Option<Uuid>,
    /// Outgoing or incoming.
    pub direction: HistoryDirection,
    /// Audio or video.
    pub media: HistoryMedia,
    /// Unix millis when the deleted call started.
    pub started_millis: u64,
    /// Unix millis when the deleted call ended.
    pub ended_millis: u64,
    /// Unix millis when the user deleted the row.
    pub deleted_millis: u64,
}

impl CallHistoryTombstone {
    /// Tombstone for one row being deleted at
    /// `deleted_millis`.
    #[must_use]
    pub fn of(record: &CallRecord, deleted_millis: u64) -> Self {
        Self {
            id: record.id,
            peer_id: record.peer_id.clone(),
            group_id: record.group_id,
            direction: record.direction,
            media: record.media,
            started_millis: record.started_millis,
            ended_millis: record.ended_millis,
            deleted_millis,
        }
    }

    /// Whether this tombstone names `record`: exact id
    /// with agreeing identity facts, or — 1:1 incoming
    /// only, whose ids are per-device — same caller, same
    /// media, ring starts inside the match window.
    #[must_use]
    pub fn matches(&self, record: &CallRecord) -> bool {
        if self.id == record.id {
            return self.direction == record.direction
                && self.peer_id == record.peer_id
                && self.group_id == record.group_id
                && self.media == record.media;
        }
        self.direction == HistoryDirection::Incoming
            && record.direction == HistoryDirection::Incoming
            && self.group_id.is_none()
            && record.group_id.is_none()
            && self.peer_id == record.peer_id
            && self.media == record.media
            && self.started_millis.abs_diff(record.started_millis)
                <= ANSWERED_ELSEWHERE_MATCH_WINDOW_MILLIS
            && intervals_near(
                self.started_millis,
                self.ended_millis,
                record.started_millis,
                record.ended_millis,
            )
    }
}

/// How authoritative an incoming outcome is when two own
/// devices recorded the same call differently: the device
/// that actually talked wins over the one that only knows
/// a sibling answered, which wins over our own decline,
/// which wins over a ring nobody touched, which wins over
/// a setup failure on one device while another rang.
fn incoming_outcome_rank(outcome: CallOutcome) -> u8 {
    match outcome {
        CallOutcome::Completed => 5,
        CallOutcome::AnsweredElsewhere => 4,
        CallOutcome::Declined => 3,
        CallOutcome::Busy => 2,
        CallOutcome::Missed => 2,
        CallOutcome::Failed => 1,
        CallOutcome::NoAnswer => 0,
    }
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

/// The call-history book: newest first, deduped by call
/// id, plus the deletion state (row tombstones and the
/// clear watermark) that keeps deleted history deleted
/// across own linked devices. Tombstones are kept like
/// records are — no fixed limit; dropping one would let
/// a sibling's backlog resurrect that row.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallHistoryBook {
    records: Vec<CallRecord>,
    /// Deleted rows, for delete propagation and
    /// anti-resurrection. Absent in books persisted
    /// before delete sync existed.
    #[serde(default)]
    deleted: Vec<CallHistoryTombstone>,
    /// Clear watermark: every call that ended at or
    /// before this instant was cleared by the user on
    /// some own device and must never re-enter the book.
    /// Absent (0) in older books.
    #[serde(default)]
    cleared_before_millis: u64,
}

impl CallHistoryBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `record` is deleted history: a tombstone
    /// names it, or it ended at or before the clear
    /// watermark. Deleted rows never re-enter the book —
    /// not from a replayed invite, not from a sibling's
    /// backlog, not from a re-delivered sync frame.
    #[must_use]
    pub fn is_deleted(&self, record: &CallRecord) -> bool {
        (self.cleared_before_millis > 0 && record.ended_millis <= self.cleared_before_millis)
            || self.deleted.iter().any(|stone| stone.matches(record))
    }

    /// Deleted-row tombstones, for the link-approval
    /// backlog (sent before the records, so a fresh
    /// device learns what must stay deleted first).
    #[must_use]
    pub fn tombstones(&self) -> &[CallHistoryTombstone] {
        &self.deleted
    }

    /// Clear watermark (0 = never cleared), for the
    /// link-approval backlog.
    #[must_use]
    pub fn cleared_before_millis(&self) -> u64 {
        self.cleared_before_millis
    }

    /// Record one finished call. Same id replaces the old
    /// record (racing exit paths finish a call once in the
    /// log, however many of them fire). Keeps newest first
    /// and enforces [`MAX_CALL_HISTORY_RECORDS`]. A record
    /// the user already deleted (tombstone / clear
    /// watermark) is refused, never resurrected.
    pub fn record(&mut self, record: CallRecord) {
        if self.is_deleted(&record) {
            return;
        }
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
        // Deleted history stays deleted: a re-delivered
        // answered-elsewhere fact must not resurrect a row
        // the user removed (or cleared) here. (A row still
        // present above upgrades normally — presence means
        // it was not the deleted one.)
        let probe = CallRecord {
            id: event.call_id,
            peer_id: event.peer_id.clone(),
            display_name: String::new(),
            group_id: event.group_id,
            direction: HistoryDirection::Incoming,
            media: event.media,
            outcome: CallOutcome::AnsweredElsewhere,
            started_millis: event.started_millis,
            connected_millis: None,
            ended_millis: event.answered_millis.max(event.started_millis),
            seen: true,
        };
        if self.is_deleted(&probe) {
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
        if !plausible || self.is_deleted(record) {
            return false;
        }
        let mut synced = record.clone();
        synced.seen = true;
        if let Some(existing) = self.records.iter().find(|r| r.id == synced.id)
            && (existing.direction != HistoryDirection::Outgoing
                || existing.peer_id != synced.peer_id
                || existing.group_id != synced.group_id
                || synced.ended_millis < existing.ended_millis
                || (synced.ended_millis == existing.ended_millis
                    && existing.outcome == CallOutcome::Completed
                    && synced.outcome != CallOutcome::Completed)
                || *existing == synced)
        {
            return false;
        }
        self.record(synced);
        true
    }

    /// Apply an own-device synced incoming-call record:
    /// a sibling linked device rang (or was busy) and the
    /// call finished there, so this device — which may
    /// never have rung — shows the same row. Also resent
    /// as a backlog at link approval, and re-sent with
    /// `seen = true` when the user looks at the missed
    /// call on a sibling, so the badge agrees everywhere.
    ///
    /// Matching: exact call id (group calls share it), or
    /// for 1:1 calls — whose history id is minted per
    /// device — same caller + media with ring starts
    /// inside [`ANSWERED_ELSEWHERE_MATCH_WINDOW_MILLIS`],
    /// closest start first. When both devices recorded
    /// the same call differently the more authoritative
    /// outcome wins (completed > answered-elsewhere >
    /// declined > missed > failed: we declined on the
    /// phone while the tablet's ring was cancelled as
    /// missed — the identity-level truth is declined),
    /// ties keep the later end, and `seen` only ever
    /// merges towards seen. The local row id and ring
    /// start survive a merge.
    ///
    /// Refused, never rewritten: anything not incoming;
    /// `NoAnswer` (an outgoing outcome); impossible times
    /// (ended before started, connected outside the call
    /// or on an unconnected outcome); no caller id (an
    /// incoming group call still names its host); a row
    /// the user deleted here (tombstone / clear
    /// watermark); an exact id naming a different
    /// caller/group/media. Returns whether the book
    /// changed.
    pub fn apply_synced_incoming(&mut self, record: &CallRecord) -> bool {
        let plausible = record.direction == HistoryDirection::Incoming
            && record.outcome != CallOutcome::NoAnswer
            && !record.peer_id.is_empty()
            && record.started_millis > 0
            && record.ended_millis >= record.started_millis
            && match record.connected_millis {
                Some(connected) => {
                    record.outcome == CallOutcome::Completed
                        && connected >= record.started_millis
                        && connected <= record.ended_millis
                }
                None => true,
            };
        if !plausible || self.is_deleted(record) {
            return false;
        }
        let mut synced = record.clone();
        // Only a missed row can be unseen; anything else
        // lands seen whatever the sender put in the flag.
        synced.seen = synced.seen || synced.outcome != CallOutcome::Missed;
        let existing_id = if let Some(existing) = self.records.iter().find(|r| r.id == synced.id) {
            if existing.direction != HistoryDirection::Incoming
                || existing.peer_id != synced.peer_id
                || existing.group_id != synced.group_id
                || existing.media != synced.media
            {
                return false;
            }
            Some(existing.id)
        } else if synced.group_id.is_none() {
            self.records
                .iter()
                .filter(|r| {
                    r.direction == HistoryDirection::Incoming
                        && r.group_id.is_none()
                        && r.peer_id == synced.peer_id
                        && r.media == synced.media
                        && r.started_millis.abs_diff(synced.started_millis)
                            <= ANSWERED_ELSEWHERE_MATCH_WINDOW_MILLIS
                        && intervals_near(
                            r.started_millis,
                            r.ended_millis,
                            synced.started_millis,
                            synced.ended_millis,
                        )
                })
                .min_by_key(|r| r.started_millis.abs_diff(synced.started_millis))
                .map(|r| r.id)
        } else {
            None
        };
        let Some(existing_id) = existing_id else {
            self.record(synced);
            return true;
        };
        let Some(existing) = self.records.iter().find(|r| r.id == existing_id).cloned() else {
            return false;
        };
        let synced_wins = incoming_outcome_rank(synced.outcome)
            > incoming_outcome_rank(existing.outcome)
            || (synced.outcome == existing.outcome && synced.ended_millis > existing.ended_millis);
        let mut merged = existing.clone();
        if synced_wins {
            merged.outcome = synced.outcome;
            merged.connected_millis = synced.connected_millis;
            merged.ended_millis = synced.ended_millis;
        } else if merged.outcome == CallOutcome::Completed
            && synced.outcome == CallOutcome::Completed
        {
            // Both devices talked (answered race): keep the
            // earliest connect and latest end either saw.
            merged.connected_millis = match (merged.connected_millis, synced.connected_millis) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            merged.ended_millis = merged.ended_millis.max(synced.ended_millis);
        }
        merged.seen = existing.seen || synced.seen || merged.outcome != CallOutcome::Missed;
        if merged.display_name.trim().is_empty() {
            merged.display_name = synced.display_name;
        }
        if merged == existing {
            return false;
        }
        self.record(merged);
        true
    }

    /// Apply an own-device call-history deletion: the
    /// user deleted this row on a sibling. The tombstone
    /// is stored even when no row matches here (this
    /// device may receive the row later from a backlog —
    /// it must land already deleted), and the matching
    /// row — exact id, or the per-device-id 1:1 incoming
    /// copy — is removed. An exact id naming a different
    /// call is refused whole, never stored. Returns
    /// whether a row was removed.
    pub fn apply_synced_delete(&mut self, tombstone: &CallHistoryTombstone) -> bool {
        let plausible = tombstone.started_millis > 0
            && tombstone.ended_millis >= tombstone.started_millis
            && tombstone.deleted_millis > 0
            && (tombstone.group_id.is_some() || !tombstone.peer_id.is_empty());
        if !plausible {
            return false;
        }
        if let Some(existing) = self.records.iter().find(|r| r.id == tombstone.id)
            && !tombstone.matches(existing)
        {
            return false;
        }
        if !self.deleted.iter().any(|stone| stone.id == tombstone.id) {
            self.deleted.push(tombstone.clone());
        }
        let before = self.records.len();
        // Exact id first; the fuzzy 1:1 match only when
        // the exact row is not here, so one deletion can
        // never erase two distinct rows.
        if self.records.iter().any(|r| r.id == tombstone.id) {
            self.records.retain(|r| r.id != tombstone.id);
        } else if let Some(victim) = self
            .records
            .iter()
            .filter(|r| tombstone.matches(r))
            .min_by_key(|r| r.started_millis.abs_diff(tombstone.started_millis))
            .map(|r| r.id)
        {
            self.records.retain(|r| r.id != victim);
        }
        self.records.len() != before
    }

    /// Apply an own-device clear-history: the user
    /// cleared call history on a sibling at
    /// `cleared_millis`. Every row that had already ended
    /// by then goes, each leaving a tombstone (so a
    /// future-dated copy in a sibling backlog still
    /// cannot resurrect it), and the watermark rises so
    /// nothing that old ever re-enters. A call still in
    /// progress at clear time on this device ends after
    /// the watermark and survives — it was not history
    /// yet when the user cleared. `now_millis` clamps a
    /// sibling's fast clock: without it, a clear stamped
    /// an hour in the future would block this device's
    /// new history for an hour. Returns whether anything
    /// changed.
    pub fn apply_synced_clear(&mut self, cleared_millis: u64, now_millis: u64) -> bool {
        let cleared = cleared_millis.min(now_millis);
        if cleared == 0 {
            return false;
        }
        let mut changed = cleared > self.cleared_before_millis;
        self.cleared_before_millis = self.cleared_before_millis.max(cleared);
        let (gone, kept): (Vec<CallRecord>, Vec<CallRecord>) = std::mem::take(&mut self.records)
            .into_iter()
            .partition(|r| r.ended_millis <= cleared);
        self.records = kept;
        for record in &gone {
            changed = true;
            if !self.deleted.iter().any(|stone| stone.id == record.id) {
                self.deleted.push(CallHistoryTombstone::of(record, cleared));
            }
        }
        changed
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

    /// Delete one record by id at `deleted_millis`,
    /// leaving a tombstone so the deletion propagates to
    /// own linked devices and the row cannot resurrect
    /// from a backlog. Returns the tombstone to sync, or
    /// `None` when no such row exists.
    pub fn remove(&mut self, id: Uuid, deleted_millis: u64) -> Option<CallHistoryTombstone> {
        let record = self.records.iter().find(|r| r.id == id)?.clone();
        self.records.retain(|r| r.id != id);
        let tombstone = CallHistoryTombstone::of(&record, deleted_millis);
        if !self.deleted.iter().any(|stone| stone.id == id) {
            self.deleted.push(tombstone.clone());
        }
        Some(tombstone)
    }

    /// Clear the whole history (Signal's "Clear call
    /// history") at `cleared_millis`: every row goes,
    /// each leaving a tombstone, and the clear watermark
    /// rises so cleared history cannot resurrect from a
    /// sibling's backlog. Returns how many records went.
    pub fn clear(&mut self, cleared_millis: u64) -> usize {
        let count = self.records.len();
        for record in std::mem::take(&mut self.records) {
            if !self.deleted.iter().any(|stone| stone.id == record.id) {
                self.deleted
                    .push(CallHistoryTombstone::of(&record, cleared_millis));
            }
        }
        self.cleared_before_millis = self.cleared_before_millis.max(cleared_millis);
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
        // slice6: MERROR / transport loss after connect is
        // Failed, not Completed; subcall decline surfaces.
        for reason in [R::MediaError, R::TransportLost] {
            assert_eq!(
                derive_outcome(D::Outgoing, true, reason),
                CallOutcome::Failed
            );
            assert_eq!(
                derive_outcome(D::Incoming, true, reason),
                CallOutcome::Failed
            );
        }
        assert_eq!(
            derive_outcome(D::Outgoing, false, R::SubcallDeclined),
            CallOutcome::Declined
        );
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
        assert_eq!(book.entries(true).len(), 0);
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
        // No fixed retention cap: a thousand more records
        // all stay (looping to a lifetime of calls here
        // would sort them 100k times).
        for i in 0..1_000u128 {
            book.record(record(
                1000 + i,
                10_000 + u64::try_from(i).unwrap(),
                CallOutcome::NoAnswer,
            ));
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
        assert!(book.remove(Uuid::from_u128(1), 1_000).is_some());
        assert!(book.remove(Uuid::from_u128(99), 1_000).is_none());
        assert_eq!(book.clear(2_000), 2);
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
    fn synced_incoming_lands_on_device_that_never_rang() {
        let mut book = CallHistoryBook::new();
        // Missed on the phone, unseen there: the tablet
        // that was off shows the row and badges it.
        let mut missed = record(1, 100_000, CallOutcome::Missed);
        missed.seen = false;
        assert!(book.apply_synced_incoming(&missed));
        assert_eq!(book.unseen_missed_count(), 1);
        // Re-delivery is a no-op; the seen re-send (user
        // opened the Calls tab on the phone) clears the
        // badge here without touching the row otherwise.
        assert!(!book.apply_synced_incoming(&missed));
        let mut seen = missed.clone();
        seen.seen = true;
        assert!(book.apply_synced_incoming(&seen));
        assert_eq!(book.unseen_missed_count(), 0);
        assert_eq!(book.len(), 1);
        // Declined and completed incoming rows sync too;
        // completed keeps its real duration.
        assert!(book.apply_synced_incoming(&record(2, 200_000, CallOutcome::Declined)));
        let mut completed = record(3, 300_000, CallOutcome::Completed);
        completed.connected_millis = Some(305_000);
        completed.ended_millis = 365_000;
        assert!(book.apply_synced_incoming(&completed));
        assert_eq!(book.entries(false)[0].duration_secs(), 60);
        assert_eq!(book.len(), 3);
    }

    #[test]
    fn synced_incoming_merges_per_device_copies_by_rank() {
        // Declined on the phone, ring cancelled as missed
        // on the tablet under a different history id: one
        // row, declined, seen — not a missed badge.
        let mut book = CallHistoryBook::new();
        let mut missed = record(1, 100_000, CallOutcome::Missed);
        missed.seen = false;
        book.record(missed);
        assert!(book.apply_synced_incoming(&record(99, 102_000, CallOutcome::Declined)));
        assert_eq!(book.len(), 1);
        let row = book.entries(false)[0];
        assert_eq!(row.id, Uuid::from_u128(1));
        assert_eq!(row.outcome, CallOutcome::Declined);
        assert!(row.seen);
        assert_eq!(book.unseen_missed_count(), 0);
        // Reverse arrival: missed sync must not downgrade
        // the declined row, nor un-see it.
        let mut stale_missed = record(98, 101_000, CallOutcome::Missed);
        stale_missed.seen = false;
        assert!(!book.apply_synced_incoming(&stale_missed));
        assert_eq!(book.entries(false)[0].outcome, CallOutcome::Declined);
        // Completed beats answered-elsewhere beats missed,
        // same call, three devices' copies.
        let mut book = CallHistoryBook::new();
        let mut missed = record(1, 100_000, CallOutcome::Missed);
        missed.seen = false;
        book.record(missed);
        assert!(book.apply_synced_incoming(&record(97, 101_000, CallOutcome::AnsweredElsewhere)));
        assert_eq!(
            book.entries(false)[0].outcome,
            CallOutcome::AnsweredElsewhere
        );
        let mut completed = record(96, 100_500, CallOutcome::Completed);
        completed.connected_millis = Some(105_000);
        completed.ended_millis = 165_000;
        assert!(book.apply_synced_incoming(&completed));
        assert_eq!(book.len(), 1);
        assert_eq!(book.entries(false)[0].outcome, CallOutcome::Completed);
        assert_eq!(book.entries(false)[0].duration_secs(), 60);
        // A redial placed after the previous call ended
        // is a second row even inside the start window:
        // copies of one call ring at overlapping times, a
        // redial does not.
        let mut book = CallHistoryBook::new();
        book.record(record(1, 100_000, CallOutcome::Declined));
        let mut redial = record(2, 160_000, CallOutcome::Completed);
        redial.connected_millis = Some(165_000);
        redial.ended_millis = 225_000;
        assert!(book.apply_synced_incoming(&redial));
        assert_eq!(book.len(), 2);
        // A genuine redial minutes later is a second row,
        // never swallowed by the match window.
        let mut book = CallHistoryBook::new();
        book.record(record(1, 100_000, CallOutcome::Completed));
        assert!(book.apply_synced_incoming(&record(
            95,
            100_000 + ANSWERED_ELSEWHERE_MATCH_WINDOW_MILLIS + 60_000,
            CallOutcome::Missed
        )));
        assert_eq!(book.len(), 2);
    }

    #[test]
    fn synced_incoming_refuses_implausible() {
        let mut book = CallHistoryBook::new();
        // Outgoing record / outgoing outcome cannot plant
        // incoming history.
        assert!(!book.apply_synced_incoming(&outgoing_record(1, 100_000, CallOutcome::Completed)));
        assert!(!book.apply_synced_incoming(&record(1, 100_000, CallOutcome::NoAnswer)));
        // No caller, backwards time, connected-but-missed.
        let mut peerless = record(1, 100_000, CallOutcome::Missed);
        peerless.peer_id = String::new();
        assert!(!book.apply_synced_incoming(&peerless));
        let mut backwards = record(1, 100_000, CallOutcome::Missed);
        backwards.ended_millis = 99_000;
        assert!(!book.apply_synced_incoming(&backwards));
        let mut connected_missed = record(1, 100_000, CallOutcome::Missed);
        connected_missed.connected_millis = Some(100_500);
        assert!(!book.apply_synced_incoming(&connected_missed));
        assert!(book.is_empty());
        // Exact group id naming another host is refused.
        let mut group = record(3, 100_000, CallOutcome::Missed);
        group.group_id = Some(Uuid::from_u128(42));
        book.record(group.clone());
        let mut forged = group;
        forged.peer_id = "mallory".to_string();
        forged.outcome = CallOutcome::Completed;
        assert!(!book.apply_synced_incoming(&forged));
        assert_eq!(book.entries(false)[0].outcome, CallOutcome::Missed);
    }

    #[test]
    fn delete_propagates_and_blocks_resurrection() {
        // Phone deletes its missed row; the tablet holds
        // the same call under its own history id.
        let mut phone = CallHistoryBook::new();
        phone.record(record(1, 100_000, CallOutcome::Missed));
        let tombstone = phone.remove(Uuid::from_u128(1), 200_000).unwrap();
        assert!(phone.is_empty());
        let mut tablet = CallHistoryBook::new();
        let mut missed = record(2, 102_000, CallOutcome::Missed);
        missed.seen = false;
        tablet.record(missed);
        assert!(tablet.apply_synced_delete(&tombstone));
        assert!(tablet.is_empty());
        assert_eq!(tablet.unseen_missed_count(), 0);
        // Backlog resend of the row (either device's copy)
        // lands already deleted, on both devices.
        assert!(!tablet.apply_synced_incoming(&record(1, 100_000, CallOutcome::Missed)));
        assert!(!tablet.apply_synced_incoming(&record(2, 102_000, CallOutcome::Missed)));
        assert!(!phone.apply_synced_incoming(&record(2, 102_000, CallOutcome::Missed)));
        // Answered-elsewhere re-delivery cannot resurrect
        // it either.
        assert!(!tablet.apply_answered_elsewhere(&elsewhere_event(1, 100_000)));
        // A tombstone arriving before the row (fresh
        // device, backlog order) still blocks the row.
        let mut fresh = CallHistoryBook::new();
        assert!(!fresh.apply_synced_delete(&tombstone));
        assert!(!fresh.apply_synced_incoming(&record(1, 100_000, CallOutcome::Missed)));
        assert!(fresh.is_empty());
        // Outgoing delete is exact-id only: a distinct
        // call another device dialled to the same peer at
        // nearly the same time survives.
        let mut book = CallHistoryBook::new();
        book.record(outgoing_record(10, 100_000, CallOutcome::NoAnswer));
        let other = outgoing_record(11, 101_000, CallOutcome::NoAnswer);
        let stone = CallHistoryTombstone::of(&other, 200_000);
        assert!(!book.apply_synced_delete(&stone));
        assert_eq!(book.len(), 1);
        // Exact id naming a different call is refused
        // whole — not stored, row untouched.
        let mut forged =
            CallHistoryTombstone::of(&record(10, 100_000, CallOutcome::Missed), 200_000);
        forged.peer_id = "mallory".to_string();
        assert!(!book.apply_synced_delete(&forged));
        assert_eq!(book.len(), 1);
        assert!(
            book.tombstones()
                .iter()
                .all(|s| s.id != Uuid::from_u128(10))
        );
    }

    #[test]
    fn clear_propagates_and_blocks_backlog() {
        let mut phone = CallHistoryBook::new();
        phone.record(record(1, 100_000, CallOutcome::Missed));
        phone.record(outgoing_record(2, 150_000, CallOutcome::NoAnswer));
        assert_eq!(phone.clear(200_000), 2);
        assert_eq!(phone.cleared_before_millis(), 200_000);
        // Tablet: same rows plus one call still in
        // progress at clear time (ended after it) and one
        // future-dated row from a skewed sibling clock.
        let mut tablet = CallHistoryBook::new();
        tablet.record(record(1, 100_000, CallOutcome::Missed));
        tablet.record(outgoing_record(2, 150_000, CallOutcome::NoAnswer));
        let mut live_at_clear = record(3, 190_000, CallOutcome::Completed);
        live_at_clear.connected_millis = Some(195_000);
        live_at_clear.ended_millis = 260_000;
        tablet.record(live_at_clear);
        assert!(tablet.apply_synced_clear(200_000, 210_000));
        assert_eq!(tablet.len(), 1);
        assert_eq!(tablet.entries(false)[0].id, Uuid::from_u128(3));
        // Backlog copies of cleared rows stay deleted.
        assert!(!tablet.apply_synced_incoming(&record(1, 100_000, CallOutcome::Missed)));
        assert!(!tablet.apply_synced_outgoing(&outgoing_record(2, 150_000, CallOutcome::NoAnswer)));
        // A sibling clock an hour fast cannot block new
        // history here: the watermark clamps to our now.
        let mut book = CallHistoryBook::new();
        assert!(book.apply_synced_clear(200_000 + 3_600_000, 200_000));
        assert_eq!(book.cleared_before_millis(), 200_000);
        assert!(book.apply_synced_incoming(&record(9, 200_500, CallOutcome::Missed)));
        // Re-delivered clear is a no-op.
        assert!(!book.apply_synced_clear(200_000, 300_000));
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
        // A book persisted before delete sync existed (no
        // tombstone / watermark fields) still loads.
        let legacy: CallHistoryBook = serde_json::from_str(r#"{"records":[]}"#).unwrap();
        assert!(legacy.is_empty());
        assert_eq!(legacy.tombstones().len(), 0);
        assert_eq!(legacy.cleared_before_millis(), 0);
    }

    #[test]
    fn search_matches_names_terms_dates_and_bengali_digits() {
        // 2026-12-19T08:32:05.123Z
        let mut entry = record(7, 1_797_669_125_123, CallOutcome::Missed);
        entry.media = HistoryMedia::Video;
        entry.display_name = "Old Name".to_string();
        // Empty query matches; resolved and snapshot names
        // both find a renamed contact; tokens AND together.
        assert!(record_matches_call_search(&entry, "রহিম", ""));
        assert!(record_matches_call_search(&entry, "রহিম", "রহিম"));
        assert!(record_matches_call_search(&entry, "রহিম", "old name"));
        assert!(record_matches_call_search(&entry, "রহিম", "missed video"));
        assert!(record_matches_call_search(&entry, "রহিম", "মিসড ভিডিও"));
        assert!(record_matches_call_search(&entry, "রহিম", "incoming"));
        assert!(!record_matches_call_search(&entry, "রহিম", "missed audio"));
        assert!(!record_matches_call_search(&entry, "রহিম", "outgoing"));
        // UTC date/time, with Bengali digits in the query.
        assert!(record_matches_call_search(&entry, "রহিম", "2026-12-19"));
        assert!(record_matches_call_search(&entry, "রহিম", "২০২৬"));
        assert!(record_matches_call_search(&entry, "রহিম", "08:32"));
        assert!(!record_matches_call_search(&entry, "রহিম", "2025"));
        // Peer id substring still works (the fallback name
        // for unknown callers is a peer-id prefix).
        assert!(record_matches_call_search(&entry, "রহিম", "peer"));
        // Group marker only on group rows.
        assert!(!record_matches_call_search(&entry, "রহিম", "group"));
        entry.group_id = Some(Uuid::from_u128(42));
        assert!(record_matches_call_search(&entry, "রহিম", "গ্রুপ"));
    }

    #[test]
    fn csv_export_escapes_neutralises_and_stamps_utc() {
        assert_eq!(utc_iso_millis(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            utc_iso_millis(1_797_669_125_123),
            "2026-12-19T08:32:05.123Z"
        );
        // Leap day: 2024-02-29T12:00:00Z.
        assert_eq!(
            utc_iso_millis(1_709_208_000_000),
            "2024-02-29T12:00:00.000Z"
        );
        let mut entry = record(7, 1_797_669_125_123, CallOutcome::Completed);
        entry.connected_millis = Some(1_797_669_130_123);
        entry.ended_millis = 1_797_669_190_123;
        entry.media = HistoryMedia::Video;
        let mut bytes = Vec::new();
        let stats = write_call_history_csv(
            [CallHistoryExportRow {
                record: &entry,
                display_name: "=cmd,\"রহিম\"\nline",
            }],
            &mut bytes,
        )
        .unwrap();
        assert_eq!(stats.rows, 1);
        assert_eq!(stats.bytes, bytes.len() as u64);
        let csv = String::from_utf8(bytes).unwrap();
        assert!(csv.starts_with('\u{feff}'), "{csv:?}");
        assert!(csv.contains("started_utc,ended_utc,connected_utc"), "{csv}");
        assert!(
            csv.contains(
                "2026-12-19T08:32:05.123Z,2026-12-19T08:33:10.123Z,\
                 2026-12-19T08:32:10.123Z,60,incoming,video,completed,"
            ),
            "{csv}"
        );
        // Formula-like name is apostrophe-neutralised and
        // RFC 4180 quoted with doubled inner quotes.
        assert!(csv.contains("\"'=cmd,\"\"রহিম\"\"\nline\""), "{csv}");
        assert!(csv.ends_with(",true\r\n"), "{csv}");
        // Empty export is a header-only file, not an error.
        let mut bytes = Vec::new();
        let stats = write_call_history_csv([], &mut bytes).unwrap();
        assert_eq!(stats.rows, 0);
        assert!(String::from_utf8(bytes).unwrap().ends_with("seen\r\n"));
    }
}
