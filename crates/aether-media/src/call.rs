//! Call state machine (pure logic, no network).

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A call id (UUID v7).
pub type CallId = Uuid;

/// Direction of a call.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CallDirection {
    /// We called the peer.
    Outgoing,
    /// The peer called us.
    Incoming,
}

/// Audio-only or audio+video.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum MediaKind {
    /// Audio only.
    Audio,
    /// Audio + video.
    Video,
}

/// State of a call.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CallState {
    /// No call in progress.
    Idle,
    /// The peer device confirmed it is ringing (outgoing,
    /// after its authenticated `Ringing` ack) / being rung
    /// (incoming). Never entered optimistically at dial
    /// time: showing "Ringing" before the peer device even
    /// received the offer was the fake-ringing bug.
    Ringing,
    /// Dialling (outgoing, offer in flight, no ringing ack
    /// yet) or offer/answer exchanged and ICE gathering.
    Connecting,
    /// Media flowing.
    Connected,
    /// Call ended (terminal).
    Ended,
    /// Call failed (terminal).
    Failed,
}

impl CallState {
    /// Whether `self -> next` is a legal transition.
    /// Terminal states never resurrect; Connected is only
    /// reached through Connecting; Ringing only from
    /// Connecting (the peer ack) or creation. Every
    /// mutator below already enforces its own slice of
    /// this table — this is the single auditable copy.
    #[must_use]
    pub fn can_transition_to(self, next: Self) -> bool {
        use CallState::{Connected, Connecting, Ended, Failed, Idle, Ringing};
        match (self, next) {
            (_, Ended) => !matches!(self, Ended | Failed),
            // slice6: transport/media death after connect is
            // Failed, never a fake Ended.
            (Idle, Connecting | Ringing)
            | (Connecting, Ringing | Connected | Failed)
            | (Ringing, Connecting | Failed)
            | (Connected, Failed) => true,
            _ => false,
        }
    }

    /// The exact text the call screen shows for this state.
    /// One source of truth: the app's `sync_call_ui` and the
    /// call-status text both use this, so the screen can never
    /// show a state the state machine does not have.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Ringing => "Ringing",
            Self::Connecting => "Connecting",
            Self::Connected => "Connected",
            Self::Ended => "Ended",
            Self::Failed => "Failed",
        }
    }
}

/// How long a call may stay Ringing (no answer) or Connecting
/// (ICE never completing) before the app must fail it instead of
/// showing "Ringing" forever: 45 seconds. The node task polls
/// [`CallSession::is_ring_expired`] and fails the call past this.
pub const RING_TIMEOUT_MILLIS: u64 = 45_000;

/// Whether a ring that started at `started_millis` has run
/// out by `now_millis`: the one boundary every ring surface
/// shares — outgoing ring, incoming pending offer / group
/// invite, and the Connecting phase after an answer — so no
/// surface can ring longer than another. A start time in the
/// future (clock skew) never expires early.
#[must_use]
pub fn ring_timeout_expired(started_millis: u64, now_millis: u64) -> bool {
    now_millis.saturating_sub(started_millis) >= RING_TIMEOUT_MILLIS
}

/// Deterministic glare tie-break for simultaneous 1:1
/// offers (both sides dialled, or both restarted ICE, at
/// once). The lexicographically smaller peer id's offer
/// wins — the same rule group legs use
/// (`GroupCallSession::should_initiate_offer`) — so both
/// sides compute the same winner from the two ids alone,
/// with no extra round trip and no clock comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlareDecision {
    /// No local offer is outstanding to this peer: the
    /// incoming offer is a normal ring or renegotiation.
    NotGlare,
    /// Our offer wins: ignore the incoming offer and keep
    /// waiting for the answer to ours. The peer yields and
    /// answers ours, so exactly one offer/answer pair
    /// completes instead of both sides ringing to timeout.
    KeepOwnOffer,
    /// The peer's offer wins: abandon ours and answer
    /// theirs (fresh answer before connect, rollback +
    /// answer on the live connection after).
    YieldToPeerOffer,
}

/// Why a call ended or failed, modelled on the SIP final
/// response classes a mature `VoIP` stack distinguishes
/// (busy vs decline vs timeout vs unavailable are different
/// user outcomes and different retry decisions; collapsing
/// them into one "Failed" was the gap). The numeric code is
/// the SIP status the cause maps to, for logs/diagnostics
/// only — Aether signalling is not SIP.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CallCause {
    /// Hung up normally after (or before) answer.
    Normal,
    /// Peer is already in a call (SIP 486 Busy Here).
    Busy,
    /// Peer explicitly declined (SIP 603 Decline).
    Declined,
    /// Rang out with no answer (SIP 408 Request Timeout).
    NoAnswer,
    /// Peer unreachable / never confirmed ringing
    /// (SIP 480 Temporarily Unavailable).
    Unavailable,
    /// Caller cancelled before answer (SIP 487).
    Cancelled,
    /// Media/codec offer not acceptable (SIP 488).
    NotAcceptable,
    /// Local/transport error (SIP 500).
    Error,
    // slice6: media pipeline/codec failure after (or during)
    // connect — the MERROR class. Distinct from a normal
    // hangup and from transport loss so history/UI never
    // claim a clean completion for a call whose media died.
    /// Media error (MERROR): capture/codec/pipeline failure.
    MediaError,
    // slice6: ICE/transport died and reconnecting ran out.
    /// Transport lost: reconnect window expired.
    TransportLost,
}

impl CallCause {
    /// SIP final-response code this cause maps to.
    #[must_use]
    pub fn sip_code(self) -> u16 {
        match self {
            Self::Normal => 200,
            Self::Busy => 486,
            Self::Declined => 603,
            Self::NoAnswer => 408,
            Self::Unavailable => 480,
            Self::Cancelled => 487,
            Self::NotAcceptable => 488,
            Self::Error | Self::MediaError => 500,
            Self::TransportLost => 503,
        }
    }

    /// Whether an automatic retry could plausibly succeed:
    /// busy/unavailable/no-answer are transient, an explicit
    /// decline or a media rejection is not.
    #[must_use]
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::Busy | Self::NoAnswer | Self::Unavailable | Self::TransportLost
        )
    }

    // slice6: stable machine code for UI/history/diagnostics.
    /// Stable code (`merror` for [`Self::MediaError`]).
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Busy => "busy",
            Self::Declined => "declined",
            Self::NoAnswer => "no_answer",
            Self::Unavailable => "unavailable",
            Self::Cancelled => "cancelled",
            Self::NotAcceptable => "not_acceptable",
            Self::Error => "error",
            Self::MediaError => "merror",
            Self::TransportLost => "transport_lost",
        }
    }
}

// slice6: reconnecting as a first-class transport axis,
/// orthogonal to [`CallState`]: a Connected call whose ICE
/// path drops is still the same call (same id, same history
/// row, duration keeps its start) with transport
/// `Reconnecting`; media is gated off until `Live` again,
/// and only the reconnect deadline (or an explicit media
/// error) moves it to terminal `Failed`. `Dead` is the
/// transport verdict that accompanies that failure.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum TransportState {
    /// Media path is up (or not yet needed pre-connect).
    #[default]
    Live,
    /// Path dropped; ICE restart / re-gather in flight.
    Reconnecting,
    /// Path is gone for good; the call fails with cause.
    Dead,
}

impl TransportState {
    /// Stable code for UI logic (never localised text).
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Reconnecting => "reconnecting",
            Self::Dead => "dead",
        }
    }
}

/// How long a Connected call may stay `Reconnecting`
/// before it honestly fails as [`CallCause::TransportLost`]
/// instead of showing "Reconnecting…" forever.
pub const RECONNECT_TIMEOUT_MILLIS: u64 = 30_000;

// slice6: renegotiation serialization. Exactly one
/// renegotiation intent is outstanding at a time; further
/// intents (hold / camera / screen / ICE restart /
/// add-video) defer in FIFO order and apply only when the
/// outstanding one completes (answer applied / signal
/// sent). Duplicate deferred intents coalesce — toggling
/// camera twice while an offer is out is one deferred
/// camera intent, applied once, reading live state then.
/// Glare keeps the existing deterministic tie-break: the
/// queue never changes who wins, it only serialises us.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum RenegotiationKind {
    /// Hold / resume intent.
    Hold,
    /// Camera on/off intent.
    Camera,
    /// Screen-share start/stop intent.
    ScreenShare,
    /// ICE-restart offer.
    IceRestart,
    /// Add-video (media-change consent accepted) offer.
    AddVideo,
}

impl RenegotiationKind {
    /// Whether this intent puts an SDP offer on the wire
    /// (and so makes an incoming offer glare).
    #[must_use]
    pub fn is_offer_bearing(self) -> bool {
        matches!(self, Self::IceRestart | Self::AddVideo)
    }
}

/// Verdict for one renegotiation request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenegotiationDecision {
    /// Nothing outstanding: apply now.
    ApplyNow,
    /// Another intent is outstanding: queued, apply later.
    Deferred,
    /// Same intent already deferred: coalesced into it.
    Coalesced,
    // slice6 R2: not a live call — refused outright, never
    /// disguised as Coalesced (which claims it will apply).
    /// Call not live: intent refused, nothing queued.
    Refused,
}

/// One-outstanding renegotiation queue (see
/// [`RenegotiationKind`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RenegotiationQueue {
    outstanding: Option<RenegotiationKind>,
    // slice6-falsify-fix: completion token of the
    // outstanding intent. Every promotion mints a fresh
    // token, so a completion/abandon captured for an
    // earlier intent (duplicate Answer, racing glare)
    // can never complete the intent promoted after it.
    outstanding_token: u64,
    next_token: u64,
    deferred: VecDeque<RenegotiationKind>,
}

impl RenegotiationQueue {
    /// The intent currently being applied / awaiting its
    /// answer, if any.
    #[must_use]
    pub fn outstanding(&self) -> Option<RenegotiationKind> {
        self.outstanding
    }

    // slice6-falsify-fix: no `deferred()` list accessor —
    // it had zero production callers; deferred order is
    // proven by the completion sequence itself.

    /// Completion token of the outstanding intent, if
    /// any. Capture it when the completing event (Answer
    /// / glare yield) is observed, then complete/abandon
    /// by token: a duplicate event carrying the same
    /// token is a no-op once the first one promoted the
    /// next intent.
    #[must_use]
    pub fn outstanding_token(&self) -> Option<u64> {
        self.outstanding.map(|_| self.outstanding_token)
    }

    fn mint_token(&mut self) {
        self.next_token = self.next_token.wrapping_add(1);
        self.outstanding_token = self.next_token;
    }

    /// Request `kind`: starts it when idle, defers (or
    /// coalesces) it behind the outstanding intent.
    pub fn request(&mut self, kind: RenegotiationKind) -> RenegotiationDecision {
        match self.outstanding {
            None => {
                self.outstanding = Some(kind);
                self.mint_token(); // slice6-falsify-fix
                RenegotiationDecision::ApplyNow
            }
            // slice6 completion: re-asserting the in-flight
            // state intent is NOT covered by it — the
            // caller stores a new target (hold on->off)
            // that the in-flight apply already read past.
            // Coalescing stranded that target in the
            // deferred slot with no queue entry, to be
            // applied stale by a later unrelated intent.
            // Defer it like any other intent; the flush
            // after the in-flight apply promotes it.
            Some(current) if current == kind && !kind.is_offer_bearing() => {
                if self.deferred.contains(&kind) {
                    RenegotiationDecision::Coalesced
                } else {
                    self.deferred.push_back(kind);
                    RenegotiationDecision::Deferred
                }
            }
            Some(_) if self.deferred.contains(&kind) => RenegotiationDecision::Coalesced,
            Some(_) => {
                self.deferred.push_back(kind);
                RenegotiationDecision::Deferred
            }
        }
    }

    /// The outstanding intent finished (answer applied or
    /// state signal sent): promote the next deferred
    /// intent, returning it for the caller to apply now.
    pub fn complete(&mut self) -> Option<RenegotiationKind> {
        self.outstanding = self.deferred.pop_front();
        if self.outstanding.is_some() {
            self.mint_token(); // slice6-falsify-fix
        }
        self.outstanding
    }

    // slice6-falsify-fix: token-checked completion.
    /// Complete the outstanding intent only when `token`
    /// is still its token. Outer `None` = stale/duplicate
    /// completion, queue untouched; `Some(next)` = the
    /// intent completed and `next` was promoted.
    pub fn complete_token(&mut self, token: u64) -> Option<Option<RenegotiationKind>> {
        if self.outstanding_token() != Some(token) {
            return None;
        }
        Some(self.complete())
    }

    // slice6-falsify-fix: token-checked glare abandon.
    /// Abandon by token (see [`Self::complete_token`] for
    /// the return shape). Only an offer-bearing
    /// outstanding intent can be abandoned — it is the
    /// glare-losing offer that was rolled back. A
    /// non-offer intent (hold/camera/screen) is being
    /// applied by its owner and must never be dropped
    /// by a glare yield; abandoning it stranded its
    /// stored target with no queue entry.
    pub fn abandon_token(&mut self, token: u64) -> Option<Option<RenegotiationKind>> {
        if self.outstanding_token() != Some(token)
            || !self
                .outstanding
                .is_some_and(RenegotiationKind::is_offer_bearing)
        {
            return None;
        }
        Some(self.complete())
    }

    /// Abandon the outstanding intent without applying it
    /// (glare yield: our offer lost and was rolled back).
    /// Deferred intents survive — losing glare must not
    /// silently drop the user's queued camera/hold tap —
    /// and the next one is promoted for apply.
    pub fn abandon_outstanding(&mut self) -> Option<RenegotiationKind> {
        // slice6-falsify-fix: offer-bearing only (see
        // `abandon_token`); a non-offer outstanding intent
        // stays for its owner to complete.
        self.outstanding_token()
            .and_then(|token| self.abandon_token(token))
            .flatten()
    }

    /// Drop everything (call ended/failed).
    pub fn clear(&mut self) {
        self.outstanding = None;
        self.deferred.clear();
    }

    // slice6-falsify-fix: no `is_busy()` — zero
    // production callers; `outstanding_token()` is the
    // consumed busy/completion gate.
}

// slice6: media-change consent (add video to an audio
/// call). The peer must explicitly accept; refusal — or
/// silence past the deadline — leaves the call exactly as
/// it was (audio, same state). Only the matching request
/// id from the call peer can settle a request, so a stale
/// or forged response cannot upgrade a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaChangeDecision {
    /// Peer accepted: upgrade may proceed.
    Accepted,
    /// Peer refused: call unchanged.
    Refused,
    /// No answer inside the window: call unchanged.
    Expired,
}

/// Consent request lifetime.
pub const MEDIA_CHANGE_CONSENT_TIMEOUT_MILLIS: u64 = 30_000;

/// One pending media-change consent exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaChangeConsent {
    /// Request id both sides name.
    pub request_id: Uuid,
    /// True when we asked, false when the peer asked us.
    pub outgoing: bool,
    /// Unix millis the request was made/received.
    pub started_millis: u64,
}

impl MediaChangeConsent {
    /// Whether the request has run out by `now_millis`.
    #[must_use]
    pub fn is_expired(&self, now_millis: u64) -> bool {
        now_millis.saturating_sub(self.started_millis) >= MEDIA_CHANGE_CONSENT_TIMEOUT_MILLIS
    }

    /// Settle an outgoing request with the peer's answer.
    /// `None` when the id does not match (stale/forged) —
    /// the pending request stands.
    #[must_use]
    pub fn settle_outgoing(&self, request_id: Uuid, accepted: bool) -> Option<MediaChangeDecision> {
        if !self.outgoing || self.request_id != request_id {
            return None;
        }
        Some(if accepted {
            MediaChangeDecision::Accepted
        } else {
            MediaChangeDecision::Refused
        })
    }
}

// slice6: 1:1 <-> group escalation / detach planning.
/// Pure plans the app executes with the existing group
/// invite / 1:1 dial machinery; planning validates the
/// shape so a half-escalated call can never strand the
/// original peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscalationPlan {
    /// Group roster (local first, then the 1:1 peer, then
    /// added invitees, deduplicated).
    pub roster: Vec<String>,
    /// Media kind carried over from the 1:1 call.
    pub kind: MediaKind,
}

/// Plan escalating a live 1:1 call into a group call by
/// adding `added` invitees. Errors when the call is not
/// live/connected, nobody is actually added, or an added
/// id is empty/local/the existing peer.
///
/// # Errors
///
/// Returns a message describing why escalation is not
/// possible (call not connected, nobody added, or an
/// invalid invitee id).
pub fn plan_escalation(
    call: &CallSession,
    local_id: &str,
    added: &[String],
) -> std::result::Result<EscalationPlan, String> {
    if call.state != CallState::Connected {
        return Err("only a connected call can add people".to_string());
    }
    let mut roster = vec![local_id.to_string(), call.peer_id.clone()];
    for invitee in added {
        if invitee.is_empty() || invitee == local_id || invitee == &call.peer_id {
            return Err("invalid person to add to this call".to_string());
        }
        if !roster.contains(invitee) {
            roster.push(invitee.clone());
        }
    }
    if roster.len() < 3 {
        return Err("add at least one person to make this a group call".to_string());
    }
    Ok(EscalationPlan {
        roster,
        kind: call.media,
    })
}

/// Plan detaching a group call back to 1:1: only when
/// exactly one remote participant remains joined does a
/// detach target exist; with more people the honest
/// action is leaving, not silently dropping the others.
#[must_use]
pub fn plan_detach(joined_remote: &[String]) -> Option<String> {
    match joined_remote {
        [only] => Some(only.clone()),
        _ => None,
    }
}

/// Decision for a fresh incoming offer while another call
/// may be live (call-waiting / busy handling).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncomingDecision {
    /// Ring normally.
    Ring,
    /// Same peer, live call: renegotiation, not a new call.
    Renegotiation,
    /// Busy in another call: answer with Busy at once
    /// instead of ringing a second surface the user
    /// cannot take (the caller then honestly sees Busy,
    /// not endless ringing).
    ReplyBusy,
}

/// Decide an incoming offer against the currently stored
/// session, if any. A terminal stored session never makes
/// us busy; a live call with the same peer is
/// renegotiation; a live call with anyone else is busy.
#[must_use]
pub fn incoming_decision(current: Option<&CallSession>, caller_peer_id: &str) -> IncomingDecision {
    match current {
        Some(call) if call.is_live() && call.peer_id == caller_peer_id => {
            IncomingDecision::Renegotiation
        }
        Some(call) if call.is_live() => IncomingDecision::ReplyBusy,
        _ => IncomingDecision::Ring,
    }
}

/// One device leg of a multi-device outgoing call: the
/// same account rings on several devices at once and the
/// first answer wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegOutcome {
    /// Offer sent, no ringing ack yet.
    Trying,
    /// That device confirmed ringing.
    Ringing,
    /// That device answered: it wins, cancel the rest.
    Answered,
    /// That device reported busy.
    Busy,
    /// That device declined.
    Declined,
    /// That leg failed (unreachable/error).
    Failed,
}

/// Aggregate outcome of a multi-device (subcall) dial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubcallAggregate {
    /// At least one leg still trying/ringing, none answered.
    Pending { any_ringing: bool },
    /// Leg `winner` answered; cancel every other leg.
    Answered { winner: usize },
    /// Every leg finished without an answer. Cause is
    /// Busy only if every leg was busy, Declined if any
    /// device explicitly declined, else Unavailable —
    /// one dead device must not mask a real decline, and
    /// one busy device must not claim the account is busy
    /// while another device merely failed.
    Finished { cause: CallCause },
}

/// Aggregate multi-device leg outcomes (first answer wins;
/// parent fails only when the last leg finishes).
#[must_use]
pub fn aggregate_subcalls(legs: &[LegOutcome]) -> SubcallAggregate {
    if let Some(winner) = legs.iter().position(|l| *l == LegOutcome::Answered) {
        return SubcallAggregate::Answered { winner };
    }
    if legs
        .iter()
        .any(|l| matches!(l, LegOutcome::Trying | LegOutcome::Ringing))
    {
        return SubcallAggregate::Pending {
            any_ringing: legs.contains(&LegOutcome::Ringing),
        };
    }
    let cause = if !legs.is_empty() && legs.iter().all(|l| *l == LegOutcome::Busy) {
        CallCause::Busy
    } else if legs.contains(&LegOutcome::Declined) {
        CallCause::Declined
    } else {
        CallCause::Unavailable
    };
    SubcallAggregate::Finished { cause }
}

/// A call session.
#[derive(Clone, Debug)]
#[expect(clippy::struct_excessive_bools)]
pub struct CallSession {
    /// Call id.
    pub id: CallId,
    /// Peer id (fingerprint hex).
    pub peer_id: String,
    /// Direction.
    pub direction: CallDirection,
    /// Audio or video.
    pub media: MediaKind,
    /// Current state.
    pub state: CallState,
    /// Whether our microphone is muted.
    pub muted: bool,
    /// Whether our camera is off.
    pub camera_off: bool,
    /// Whether we are sharing our screen.
    pub screen_sharing: bool,
    /// The call was answered: the peer answered our offer,
    /// or we accepted theirs. Distinguishes initial-dial
    /// glare (yield = answer theirs as the call) from
    /// renegotiation glare on a live call (yield =
    /// rollback + answer, never tear the call down).
    pub answered: bool,
    /// The peer device confirmed it is ringing (outgoing:
    /// its authenticated ringing ack arrived). Kept after
    /// a timeout failure so the error can honestly say
    /// "rang, no answer" vs "never confirmed ringing".
    pub peer_ringing: bool,
    /// A local offer (initial dial or ICE restart) has
    /// been sent and no answer to it has been applied yet:
    /// the peer connection is in have-local-offer, so an
    /// incoming offer from the same peer is glare, not a
    /// plain renegotiation.
    pub local_offer_pending: bool,
    /// Unix millis when the current phase started: ringing
    /// at creation, then reset by [`Self::connect`] so the
    /// Connecting phase gets its own full timeout window (an
    /// answer at 44 s must not fail ICE at 45 s).
    pub started_millis: u64,
    /// We put the connected call on hold (media paused
    /// locally; the peer is told via renegotiation).
    pub on_hold: bool,
    /// The peer put us on hold.
    pub peer_on_hold: bool,
    /// Why the call ended/failed, once terminal.
    pub cause: Option<CallCause>,
    // slice6: transport axis (see TransportState).
    /// Live / Reconnecting / Dead, orthogonal to `state`.
    pub transport: TransportState,
    /// Unix millis the current Reconnecting episode began.
    pub reconnecting_since_millis: Option<u64>,
    /// Reconnecting episodes this call has survived/entered.
    pub reconnect_attempts: u32,
    // slice6: stepped-away / detached local presence.
    /// False while stepped away: media gate closes, the
    /// call and roster slot stay.
    pub active: bool,
    // slice6: one-outstanding renegotiation queue.
    /// Serialised renegotiation intents for this call.
    pub renegotiation: RenegotiationQueue,
    // slice6: pending add-video consent, either direction.
    /// Pending media-change consent exchange, if any.
    pub media_change: Option<MediaChangeConsent>,
}

impl CallSession {
    /// Start an outgoing call.
    #[must_use]
    pub fn outgoing(peer_id: String, media: MediaKind) -> Self {
        Self {
            id: Uuid::now_v7(),
            peer_id,
            direction: CallDirection::Outgoing,
            media,
            // Connecting ("Calling"), not Ringing: the peer
            // device has not confirmed anything yet. Only
            // its authenticated ringing ack
            // (`mark_peer_ringing`) may show "Ringing".
            state: CallState::Connecting,
            muted: false,
            camera_off: false,
            screen_sharing: false,
            answered: false,
            peer_ringing: false,
            // The dial is an offer in flight from creation:
            // the session is stored only after the offer is
            // sent, and glare must be recognised from that
            // first stored instant.
            local_offer_pending: true,
            started_millis: now_millis(),
            on_hold: false,
            peer_on_hold: false,
            cause: None,
            transport: TransportState::Live,
            reconnecting_since_millis: None,
            reconnect_attempts: 0,
            active: true,
            renegotiation: RenegotiationQueue::default(),
            media_change: None,
        }
    }

    /// Accept an incoming call.
    #[must_use]
    pub fn incoming(peer_id: String, media: MediaKind) -> Self {
        Self {
            id: Uuid::now_v7(),
            peer_id,
            direction: CallDirection::Incoming,
            media,
            state: CallState::Ringing,
            muted: false,
            camera_off: false,
            screen_sharing: false,
            answered: true,
            peer_ringing: false,
            local_offer_pending: false,
            started_millis: now_millis(),
            on_hold: false,
            peer_on_hold: false,
            cause: None,
            transport: TransportState::Live,
            reconnecting_since_millis: None,
            reconnect_attempts: 0,
            active: true,
            renegotiation: RenegotiationQueue::default(),
            media_change: None,
        }
    }

    /// The peer answered our outstanding offer (or we
    /// answered theirs): no local offer is outstanding
    /// any more, and later offers are renegotiations.
    /// The first answer also restarts the phase clock:
    /// an outgoing call enters Connecting at dial time
    /// (before the offer is even sent), so without this
    /// the 45 s ring budget is shared between waiting
    /// for the peer to pick up and ICE connecting — a
    /// slow pickup (away peer, push wake, unlock) left
    /// ICE only the leftovers and the call failed as if
    /// the connection had dropped. Connecting gets its
    /// own full window, as [`Self::connect`] documents.
    /// Later answers (renegotiation) never extend it.
    pub fn mark_answered(&mut self) {
        if matches!(self.state, CallState::Ended | CallState::Failed) {
            return;
        }
        if !self.answered {
            self.started_millis = now_millis();
        }
        self.answered = true;
        self.local_offer_pending = false;
    }

    /// A local renegotiation offer (ICE restart) was sent:
    /// until its answer is applied, an incoming offer from
    /// the same peer is glare.
    pub fn note_local_offer(&mut self) {
        if matches!(
            self.state,
            CallState::Ringing | CallState::Connecting | CallState::Connected
        ) {
            self.local_offer_pending = true;
        }
    }

    /// Glare tie-break for an incoming offer from this
    /// call's peer while our own offer is outstanding.
    /// The smaller peer id's offer wins (see
    /// [`GlareDecision`]); equal ids (a call to ourselves,
    /// refused earlier) are not glare.
    #[must_use]
    pub fn glare_decision(&self, local_peer_id: &str) -> GlareDecision {
        if !self.local_offer_pending
            || matches!(
                self.state,
                CallState::Idle | CallState::Ended | CallState::Failed
            )
        {
            return GlareDecision::NotGlare;
        }
        match local_peer_id.cmp(self.peer_id.as_str()) {
            std::cmp::Ordering::Less => GlareDecision::KeepOwnOffer,
            std::cmp::Ordering::Greater => GlareDecision::YieldToPeerOffer,
            std::cmp::Ordering::Equal => GlareDecision::NotGlare,
        }
    }

    /// Whether this session is a live call (ringing,
    /// connecting or connected). A terminal `Failed` /
    /// `Ended` session stays stored so the call screen can
    /// show the outcome, but it must never count as busy:
    /// treating it as live made the next incoming offer
    /// from the same peer a "renegotiation" against a peer
    /// connection that no longer exists (dropped, no ring)
    /// and a different caller wait behind a dead call.
    #[must_use]
    pub fn is_live(&self) -> bool {
        matches!(
            self.state,
            CallState::Ringing | CallState::Connecting | CallState::Connected
        )
    }

    /// The peer device confirmed it is ringing: its
    /// authenticated `Ringing` ack for our offer arrived.
    /// Only an unanswered outgoing call still dialling
    /// (Connecting) moves to Ringing; a late ack after the
    /// answer, a terminal call, or an incoming call is
    /// ignored. Returns whether the state changed. The
    /// phase clock is NOT reset: the callee's ring expires
    /// 45 s after it received the offer, so extending our
    /// window on ack would ring past their expiry.
    pub fn mark_peer_ringing(&mut self) -> bool {
        if self.direction == CallDirection::Outgoing
            && self.state == CallState::Connecting
            && !self.answered
        {
            self.state = CallState::Ringing;
            self.peer_ringing = true;
            true
        } else {
            false
        }
    }

    /// Transition to Connecting: from Ringing (incoming
    /// accepted, or outgoing answered after the ringing
    /// ack) or already Connecting (outgoing answered
    /// before any ack — the answer itself proves the peer
    /// device rang, no Ringing flash needed). Entering
    /// from Ringing restarts the phase clock so ICE gets
    /// its own window; already-Connecting keeps the dial
    /// clock until `mark_answered` resets it.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn connect(&mut self) -> crate::Result<()> {
        match self.state {
            CallState::Ringing => {
                self.state = CallState::Connecting;
                self.started_millis = now_millis();
                Ok(())
            }
            CallState::Connecting => Ok(()),
            other => Err(crate::MediaError::Invalid(format!(
                "cannot connect from state {other:?}"
            ))),
        }
    }

    /// Transition to Connected. Only valid from Connecting.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn mark_connected(&mut self) -> crate::Result<()> {
        if self.state != CallState::Connecting {
            return Err(crate::MediaError::Invalid(format!(
                "cannot mark connected from state {:?}",
                self.state
            )));
        }
        self.state = CallState::Connected;
        Ok(())
    }

    /// Transition to Failed, from Ringing or Connecting. Used by
    /// the ring/ICE timeout: a call that never answers or never
    /// connects must show an error, not "Ringing" forever. Returns
    /// `false` (and changes nothing) when already terminal or
    /// Connected.
    pub fn fail(&mut self) -> bool {
        if self.state == CallState::Connected {
            return false;
        }
        self.fail_with(if self.peer_ringing || self.state == CallState::Ringing {
            CallCause::NoAnswer
        } else {
            CallCause::Unavailable
        })
    }

    /// [`Self::fail`] with an explicit cause (busy,
    /// declined, not-acceptable, error…).
    pub fn fail_with(&mut self, cause: CallCause) -> bool {
        // slice6: Connected may fail too (transport death /
        // MERROR after media flowed) — that is Failed with
        // its cause, never a clean Ended. The ring-timeout
        // `fail()` above still refuses Connected.
        if matches!(
            self.state,
            CallState::Ringing | CallState::Connecting | CallState::Connected
        ) {
            self.state = CallState::Failed;
            self.cause = Some(cause);
            self.on_hold = false;
            self.peer_on_hold = false;
            self.screen_sharing = false;
            self.local_offer_pending = false;
            self.transport = TransportState::Dead;
            self.reconnecting_since_millis = None;
            self.renegotiation.clear();
            self.media_change = None;
            true
        } else {
            false
        }
    }

    /// Milliseconds in the current Ringing / Connecting phase.
    #[must_use]
    pub fn ring_elapsed_millis(&self) -> u64 {
        now_millis().saturating_sub(self.started_millis)
    }

    /// Whether this call has been Ringing or Connecting longer
    /// than [`RING_TIMEOUT_MILLIS`]. Terminal and Connected calls
    /// never expire.
    #[must_use]
    pub fn is_ring_expired(&self) -> bool {
        matches!(self.state, CallState::Ringing | CallState::Connecting)
            && ring_timeout_expired(self.started_millis, now_millis())
    }

    /// End the call (valid from any non-terminal state).
    pub fn end(&mut self) {
        self.end_with(if self.answered || self.state == CallState::Connected {
            CallCause::Normal
        } else if self.direction == CallDirection::Outgoing {
            CallCause::Cancelled
        } else {
            CallCause::Declined
        });
    }

    /// [`Self::end`] with an explicit cause; a terminal
    /// session keeps its first cause.
    pub fn end_with(&mut self, cause: CallCause) {
        if self.state != CallState::Ended && self.state != CallState::Failed {
            self.state = CallState::Ended;
            self.cause = Some(cause);
        }
        self.on_hold = false;
        self.peer_on_hold = false;
        self.screen_sharing = false;
        self.local_offer_pending = false;
        self.reconnecting_since_millis = None;
        self.renegotiation.clear();
        self.media_change = None;
    }

    // slice6: transport axis transitions. Reconnecting is
    /// only entered from a live (Ringing/Connecting/
    /// Connected) call with a Live transport; recovery
    /// returns to Live and clears the episode clock;
    /// expiry/death fails the call with its cause.
    /// Enter Reconnecting (ICE disconnected / network
    /// change). Returns whether the axis changed.
    pub fn mark_reconnecting(&mut self, now_millis: u64) -> bool {
        if !self.is_live() || self.transport != TransportState::Live {
            return false;
        }
        self.transport = TransportState::Reconnecting;
        self.reconnecting_since_millis = Some(now_millis);
        self.reconnect_attempts = self.reconnect_attempts.saturating_add(1);
        true
    }

    /// Transport recovered: back to Live.
    pub fn mark_transport_live(&mut self) -> bool {
        if !self.is_live() || self.transport == TransportState::Live {
            return false;
        }
        self.transport = TransportState::Live;
        self.reconnecting_since_millis = None;
        true
    }

    /// Whether the reconnecting episode has run out.
    #[must_use]
    pub fn is_reconnect_expired(&self, now_millis: u64) -> bool {
        self.transport == TransportState::Reconnecting
            && self
                .reconnecting_since_millis
                .is_some_and(|since| now_millis.saturating_sub(since) >= RECONNECT_TIMEOUT_MILLIS)
    }

    /// Fail from transport death / media error, including
    /// from Connected. Cause is preserved exactly
    /// (`TransportLost` vs `MediaError`/MERROR).
    pub fn fail_transport(&mut self, cause: CallCause) -> bool {
        self.fail_with(cause)
    }

    // slice6: stepped-away presence. Only a live call can
    /// step away / return; media gates on `active`.
    /// Step away (`false`) or return (`true`).
    pub fn set_active(&mut self, active: bool) -> bool {
        if !self.is_live() || self.active == active {
            return false;
        }
        self.active = active;
        true
    }

    // slice6: renegotiation queue entry points, keeping
    /// `local_offer_pending` (glare detection) in step:
    /// an offer-bearing intent applying now is an
    /// outstanding local offer; completing/abandoning it
    /// clears that until the promoted intent applies.
    /// Request a renegotiation intent (see queue docs).
    pub fn request_renegotiation(&mut self, kind: RenegotiationKind) -> RenegotiationDecision {
        if !self.is_live() {
            return RenegotiationDecision::Refused; // slice6 R2
        }
        // slice6 completion: the initial dial offer is an
        // outstanding offer the queue never knew about, so
        // the first intent during ringing/connecting
        // applied immediately instead of serialising
        // behind it. Seed the queue with that offer (as
        // IceRestart, the generic offer-bearing kind);
        // the answer flush completes it and promotes the
        // deferred intent. Only pre-answer: a connected
        // call's local_offer_pending is owned by the queue
        // itself (complete/abandon maintain it).
        if self.local_offer_pending && !self.answered && self.renegotiation.outstanding().is_none()
        {
            let _ = self.renegotiation.request(RenegotiationKind::IceRestart);
        }
        let decision = self.renegotiation.request(kind);
        if decision == RenegotiationDecision::ApplyNow && kind.is_offer_bearing() {
            self.local_offer_pending = true;
        }
        decision
    }

    /// Outstanding intent finished; returns the promoted
    /// deferred intent to apply now, if any.
    pub fn complete_renegotiation(&mut self) -> Option<RenegotiationKind> {
        let next = self.renegotiation.complete();
        self.local_offer_pending = next.is_some_and(RenegotiationKind::is_offer_bearing);
        next
    }

    // slice6-falsify-fix: completion tokens (see queue).
    /// Token of the outstanding intent, if any.
    #[must_use]
    pub fn renegotiation_token(&self) -> Option<u64> {
        self.renegotiation.outstanding_token()
    }

    /// Complete by token: outer `None` = stale/duplicate
    /// completion (queue and pending flag untouched),
    /// `Some(next)` = completed, `next` promoted.
    pub fn complete_renegotiation_token(
        &mut self,
        token: u64,
    ) -> Option<Option<RenegotiationKind>> {
        let next = self.renegotiation.complete_token(token)?;
        self.local_offer_pending = next.is_some_and(RenegotiationKind::is_offer_bearing);
        Some(next)
    }

    /// Abandon by token (glare yield, offer-bearing
    /// only): same return shape as
    /// [`Self::complete_renegotiation_token`].
    pub fn abandon_renegotiation_token(&mut self, token: u64) -> Option<Option<RenegotiationKind>> {
        let next = self.renegotiation.abandon_token(token)?;
        self.local_offer_pending = next.is_some_and(RenegotiationKind::is_offer_bearing);
        Some(next)
    }

    /// Glare yield: abandon our outstanding intent
    /// (rolled back), promote the next deferred intent.
    /// A non-offer outstanding intent is never dropped:
    /// this returns `None` and it stays outstanding.
    pub fn abandon_renegotiation(&mut self) -> Option<RenegotiationKind> {
        let token = self.renegotiation_token()?;
        self.abandon_renegotiation_token(token).flatten()
    }

    // slice6: add-video consent. Requesting is only valid
    /// on a connected audio call with no exchange already
    /// pending; accepting an incoming request upgrades
    /// the media kind, refusing leaves it untouched.
    /// Start an outgoing add-video request.
    pub fn request_add_video(&mut self, now_millis: u64) -> Option<Uuid> {
        if self.state != CallState::Connected
            || self.media != MediaKind::Audio
            || self.media_change.is_some()
        {
            return None;
        }
        let request_id = Uuid::now_v7();
        self.media_change = Some(MediaChangeConsent {
            request_id,
            outgoing: true,
            started_millis: now_millis,
        });
        Some(request_id)
    }

    /// Record an incoming add-video request from the peer.
    /// Refused (false) when already video, not connected,
    /// or an exchange is already pending — the caller
    /// answers Refused so the peer is never left guessing.
    pub fn note_add_video_request(&mut self, request_id: Uuid, now_millis: u64) -> bool {
        if self.state != CallState::Connected
            || self.media != MediaKind::Audio
            || self.media_change.is_some()
        {
            return false;
        }
        self.media_change = Some(MediaChangeConsent {
            request_id,
            outgoing: false,
            started_millis: now_millis,
        });
        true
    }

    /// Settle our outgoing request with the peer's answer.
    /// Accepted upgrades to Video; Refused/expired leaves
    /// the call exactly as it was. `None` = stale id.
    pub fn settle_add_video(
        &mut self,
        request_id: Uuid,
        accepted: bool,
        now_millis: u64,
    ) -> Option<MediaChangeDecision> {
        // slice6 R2: expiry enforced at settle time — a late
        // Accept past the 30 s window is Expired, call
        // unchanged, never an upgrade on a stale consent.
        let pending = self.media_change.as_ref()?;
        if pending.outgoing && pending.request_id == request_id && pending.is_expired(now_millis) {
            self.media_change = None;
            return Some(MediaChangeDecision::Expired);
        }
        let decision = pending.settle_outgoing(request_id, accepted)?;
        self.media_change = None;
        if decision == MediaChangeDecision::Accepted {
            self.media = MediaKind::Video;
            self.camera_off = false;
        }
        Some(decision)
    }

    /// Answer the peer's incoming request locally.
    /// Accepted upgrades to Video; refused changes
    /// nothing. Returns the request id to answer, if any.
    pub fn answer_add_video(&mut self, accepted: bool, now_millis: u64) -> Option<(Uuid, bool)> {
        let pending = self.media_change.take()?;
        if pending.outgoing {
            self.media_change = Some(pending);
            return None;
        }
        // slice6 R2: answering after the 30 s window can
        // only refuse — the requester already expired it;
        // report the effective answer so the wire agrees.
        let accepted = accepted && !pending.is_expired(now_millis);
        if accepted {
            self.media = MediaKind::Video;
            self.camera_off = false;
        }
        Some((pending.request_id, accepted))
    }

    /// Expire a pending consent exchange past its window.
    /// The call is unchanged either way.
    pub fn expire_media_change(&mut self, now_millis: u64) -> bool {
        if self
            .media_change
            .as_ref()
            .is_some_and(|pending| pending.is_expired(now_millis))
        {
            self.media_change = None;
            true
        } else {
            false
        }
    }

    /// Put a connected call on hold / resume it. Hold is
    /// only meaningful once media is flowing; requesting
    /// it while ringing/connecting/terminal is refused so
    /// the UI cannot show a held call that never connected.
    /// Returns whether the hold state changed.
    pub fn set_hold(&mut self, hold: bool) -> bool {
        if self.state != CallState::Connected || self.on_hold == hold {
            return false;
        }
        self.on_hold = hold;
        true
    }

    /// Record the peer holding/resuming us (from their
    /// renegotiation). Ignored unless connected.
    pub fn set_peer_hold(&mut self, hold: bool) -> bool {
        if self.state != CallState::Connected || self.peer_on_hold == hold {
            return false;
        }
        self.peer_on_hold = hold;
        true
    }

    /// Whether media should actually flow right now
    /// (slice6 gate). Capture/playout
    /// gate on this, not on Connected alone.
    #[must_use]
    pub fn media_flowing(&self) -> bool {
        // slice6: the full media gate — connected AND
        // active (not stepped away) AND neither side on
        // hold AND transport Live (not Reconnecting/Dead).
        self.state == CallState::Connected
            && self.active
            && !self.on_hold
            && !self.peer_on_hold
            && self.transport == TransportState::Live
    }

    /// Whether local capture (camera preview + encoded media)
    /// may run right now. This is wider than [`Self::media_flowing`]:
    /// once the call is answered, capture opens while ICE is
    /// still Connecting, so the user sees their own preview
    /// during "Connecting" and the volunteer relay has packets
    /// to carry when direct ICE is blocked by hard NAT. Before
    /// the answer (ringing / dialling) and while hold,
    /// stepped-away or reconnecting, it stays shut.
    #[must_use]
    pub fn media_capture_allowed(&self) -> bool {
        self.media_flowing()
            || (self.state == CallState::Connecting
                && self.answered
                && self.active
                && !self.on_hold
                && !self.peer_on_hold
                && self.transport == TransportState::Live)
    }

    /// Toggle mute (no-op once the call is terminal, so a
    /// late UI tap cannot mutate a finished session).
    pub fn toggle_mute(&mut self) {
        if !matches!(self.state, CallState::Ended | CallState::Failed) {
            self.muted = !self.muted;
        }
    }

    /// Toggle camera (no-op once terminal).
    pub fn toggle_camera(&mut self) {
        if !matches!(self.state, CallState::Ended | CallState::Failed) {
            self.camera_off = !self.camera_off;
        }
    }

    /// Toggle screen sharing. Only meaningful on a video call.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn toggle_screen_share(&mut self) -> crate::Result<()> {
        if self.media != MediaKind::Video {
            return Err(crate::MediaError::Invalid(
                "screen share requires a video call".into(),
            ));
        }
        if matches!(
            self.state,
            CallState::Idle | CallState::Ended | CallState::Failed
        ) {
            return Err(crate::MediaError::Invalid(
                "screen share requires a live call".into(),
            ));
        }
        self.screen_sharing = !self.screen_sharing;
        Ok(())
    }
}

/// Current Unix time in milliseconds.
#[must_use]
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_state_machine() {
        let mut call = CallSession::outgoing("peer".into(), MediaKind::Video);
        // Dialling is Connecting ("Calling"), never an
        // optimistic Ringing: only the peer's ack rings.
        assert_eq!(call.state, CallState::Connecting);
        assert!(call.mark_peer_ringing());
        assert_eq!(call.state, CallState::Ringing);
        // A duplicate ack changes nothing.
        assert!(!call.mark_peer_ringing());
        assert!(call.mark_connected().is_err());
        call.connect().unwrap();
        call.mark_connected().unwrap();
        assert_eq!(call.state, CallState::Connected);
        call.toggle_screen_share().unwrap();
        assert!(call.screen_sharing);
        call.end();
        assert_eq!(call.state, CallState::Ended);
    }

    #[test]
    fn audio_call_cannot_screen_share() {
        let mut call = CallSession::outgoing("peer".into(), MediaKind::Audio);
        assert!(call.toggle_screen_share().is_err());
    }

    #[test]
    fn glare_tie_break_agrees_on_both_sides() {
        // Alice and Bob dial each other at once. Both
        // compute the same winner (smaller id, Alice):
        // Alice keeps her offer, Bob yields and answers.
        let alice_call = CallSession::outgoing("bob".into(), MediaKind::Audio);
        let bob_call = CallSession::outgoing("alice".into(), MediaKind::Audio);
        assert_eq!(
            alice_call.glare_decision("alice"),
            GlareDecision::KeepOwnOffer
        );
        assert_eq!(
            bob_call.glare_decision("bob"),
            GlareDecision::YieldToPeerOffer
        );
        // Once answered, a peer offer is renegotiation,
        // not glare — until we send a restart offer of our
        // own, when the same tie-break applies again.
        let mut live = CallSession::outgoing("bob".into(), MediaKind::Audio);
        live.connect().unwrap();
        live.mark_answered();
        live.mark_connected().unwrap();
        assert_eq!(live.glare_decision("alice"), GlareDecision::NotGlare);
        live.note_local_offer();
        assert_eq!(live.glare_decision("alice"), GlareDecision::KeepOwnOffer);
        // An accepted incoming call has no outstanding
        // local offer; a terminal call neither.
        let incoming = CallSession::incoming("bob".into(), MediaKind::Audio);
        assert_eq!(incoming.glare_decision("alice"), GlareDecision::NotGlare);
        let mut ended = CallSession::outgoing("bob".into(), MediaKind::Audio);
        ended.end();
        assert_eq!(ended.glare_decision("alice"), GlareDecision::NotGlare);
    }

    #[test]
    fn ring_timeout_fails_ringing_and_connecting_only() {
        let mut call = CallSession::outgoing("peer".into(), MediaKind::Video);
        call.started_millis = now_millis().saturating_sub(RING_TIMEOUT_MILLIS + 1);
        assert!(call.is_ring_expired());
        assert!(call.fail());
        assert_eq!(call.state, CallState::Failed);
        assert!(!call.is_ring_expired());
        assert!(!call.fail());

        // Exactly at the boundary the ring has run out; a
        // future start (clock skew) never expires early.
        assert!(ring_timeout_expired(1_000, 1_000 + RING_TIMEOUT_MILLIS));
        assert!(!ring_timeout_expired(1_000, 999 + RING_TIMEOUT_MILLIS));
        assert!(!ring_timeout_expired(2_000, 1_000));

        let mut fresh = CallSession::outgoing("peer".into(), MediaKind::Video);
        assert!(!fresh.is_ring_expired());
        assert_eq!(fresh.ring_elapsed_millis(), fresh.ring_elapsed_millis());
        // A ringing ack never extends the dial clock.
        let mut acked = CallSession::outgoing("peer".into(), MediaKind::Audio);
        acked.started_millis = now_millis().saturating_sub(RING_TIMEOUT_MILLIS - 1_000);
        assert!(acked.mark_peer_ringing());
        assert!(!acked.is_ring_expired());
        acked.started_millis = now_millis().saturating_sub(RING_TIMEOUT_MILLIS + 1);
        assert!(acked.is_ring_expired());
        // Incoming / answered / terminal calls ignore acks.
        let mut incoming = CallSession::incoming("peer".into(), MediaKind::Audio);
        assert!(!incoming.mark_peer_ringing());
        let mut answered = CallSession::outgoing("peer".into(), MediaKind::Audio);
        answered.mark_answered();
        assert!(!answered.mark_peer_ringing());
        assert_eq!(answered.state, CallState::Connecting);
        // Answering late resets the clock: Connecting gets
        // its own full window instead of the ring's leftovers.
        // The outgoing path enters Connecting at dial time,
        // so the reset must happen at the first answer, not
        // only in `connect`.
        fresh.started_millis = now_millis().saturating_sub(RING_TIMEOUT_MILLIS - 1_000);
        fresh.connect().unwrap();
        fresh.started_millis = now_millis().saturating_sub(RING_TIMEOUT_MILLIS - 1_000);
        fresh.mark_answered();
        assert!(!fresh.is_ring_expired());
        // A renegotiation answer must not extend the window.
        fresh.started_millis = now_millis().saturating_sub(RING_TIMEOUT_MILLIS + 1);
        fresh.mark_answered();
        assert!(fresh.is_ring_expired());
        assert!(fresh.fail());
        assert_eq!(fresh.state, CallState::Failed);

        let mut connected = CallSession::outgoing("peer".into(), MediaKind::Video);
        connected.connect().unwrap();
        connected.mark_connected().unwrap();
        connected.started_millis = 0;
        assert!(!connected.is_ring_expired());
        assert!(!connected.fail());
        assert_eq!(connected.state, CallState::Connected);
    }
    #[test]
    fn hold_and_cause_and_busy_and_subcalls() {
        let mut call = CallSession::outgoing("peer".into(), MediaKind::Audio);
        assert!(!call.set_hold(true));
        call.connect().unwrap();
        call.mark_connected().unwrap();
        assert!(call.media_flowing());
        assert!(call.set_hold(true));
        assert!(!call.media_flowing());
        assert!(call.set_peer_hold(true));
        assert!(call.set_hold(false));
        assert!(!call.media_flowing());
        assert!(call.set_peer_hold(false));
        assert!(call.media_flowing());
        call.end();
        assert_eq!(call.cause, Some(CallCause::Normal));
        assert!(!call.on_hold);

        // Busy decision: live other peer -> busy, same peer
        // renegotiation, terminal never busy.
        let live = CallSession::outgoing("alice".into(), MediaKind::Audio);
        assert_eq!(
            incoming_decision(Some(&live), "bob"),
            IncomingDecision::ReplyBusy
        );
        assert_eq!(
            incoming_decision(Some(&live), "alice"),
            IncomingDecision::Renegotiation
        );
        let mut dead = CallSession::outgoing("alice".into(), MediaKind::Audio);
        dead.end();
        assert_eq!(dead.cause, Some(CallCause::Cancelled));
        assert_eq!(
            incoming_decision(Some(&dead), "bob"),
            IncomingDecision::Ring
        );
        assert_eq!(incoming_decision(None, "bob"), IncomingDecision::Ring);

        // Causes: retryable classes and SIP mapping.
        assert!(CallCause::Busy.is_retryable());
        assert!(!CallCause::Declined.is_retryable());
        assert_eq!(CallCause::Busy.sip_code(), 486);
        let mut declined = CallSession::outgoing("peer".into(), MediaKind::Audio);
        assert!(declined.fail_with(CallCause::Declined));
        assert_eq!(declined.cause, Some(CallCause::Declined));

        // Subcalls: first answer wins, parent pending while
        // any leg rings, all-busy is Busy, decline surfaces.
        assert_eq!(
            aggregate_subcalls(&[LegOutcome::Busy, LegOutcome::Ringing]),
            SubcallAggregate::Pending { any_ringing: true }
        );
        assert_eq!(
            aggregate_subcalls(&[LegOutcome::Ringing, LegOutcome::Answered]),
            SubcallAggregate::Answered { winner: 1 }
        );
        assert_eq!(
            aggregate_subcalls(&[LegOutcome::Busy, LegOutcome::Busy]),
            SubcallAggregate::Finished {
                cause: CallCause::Busy
            }
        );
        assert_eq!(
            aggregate_subcalls(&[LegOutcome::Failed, LegOutcome::Declined]),
            SubcallAggregate::Finished {
                cause: CallCause::Declined
            }
        );
        assert_eq!(
            aggregate_subcalls(&[LegOutcome::Failed]),
            SubcallAggregate::Finished {
                cause: CallCause::Unavailable
            }
        );

        // Transition table: no resurrection, no skipping ICE.
        assert!(CallState::Connecting.can_transition_to(CallState::Ringing));
        assert!(!CallState::Ringing.can_transition_to(CallState::Connected));
        assert!(!CallState::Ended.can_transition_to(CallState::Connecting));
        assert!(CallState::Connected.can_transition_to(CallState::Failed)); // slice6
    }

    // slice6 tests
    fn connected_audio() -> CallSession {
        let mut call = CallSession::outgoing("peer".into(), MediaKind::Audio);
        call.mark_answered();
        call.connect().unwrap();
        call.mark_connected().unwrap();
        call
    }

    #[test]
    fn slice6_transport_axis_and_media_gate() {
        let mut call = connected_audio();
        assert!(call.media_flowing());
        assert!(call.mark_reconnecting(10_000));
        assert_eq!(call.transport, TransportState::Reconnecting);
        assert_eq!(call.state, CallState::Connected);
        assert!(!call.media_flowing());
        assert!(!call.is_reconnect_expired(10_000 + RECONNECT_TIMEOUT_MILLIS - 1));
        assert!(call.is_reconnect_expired(10_000 + RECONNECT_TIMEOUT_MILLIS));
        assert!(call.mark_transport_live());
        assert!(call.media_flowing());
        // Hold and stepped-away each close the gate alone.
        assert!(call.set_hold(true));
        assert!(!call.media_flowing());
        assert!(call.set_hold(false));
        assert!(call.set_active(false));
        assert!(!call.media_flowing());
        assert!(call.set_active(true));
        assert!(call.set_peer_hold(true));
        assert!(!call.media_flowing());
        assert!(call.set_peer_hold(false));
        assert!(call.media_flowing());
        // Ring timeout never fails a connected call; transport
        // death does, with its exact cause.
        assert!(!call.fail());
        assert!(call.mark_reconnecting(50_000));
        assert!(call.fail_transport(CallCause::TransportLost));
        assert_eq!(call.state, CallState::Failed);
        assert_eq!(call.cause, Some(CallCause::TransportLost));
        assert_eq!(call.transport, TransportState::Dead);
        assert!(!call.mark_reconnecting(60_000));
        // MERROR is its own cause/code.
        let mut media_dead = connected_audio();
        assert!(media_dead.fail_transport(CallCause::MediaError));
        assert_eq!(media_dead.cause.map(CallCause::code), Some("merror"));
    }

    #[test]
    fn media_capture_opens_on_answer_before_ice_connects() {
        // Outgoing dial / ringing: capture stays shut.
        let mut call = CallSession::outgoing("peer".into(), MediaKind::Video);
        assert!(!call.media_capture_allowed());
        // Answered, ICE still Connecting: capture opens so the
        // local preview and the volunteer relay get media.
        call.mark_answered();
        assert_eq!(call.state, CallState::Connecting);
        assert!(!call.media_flowing());
        assert!(call.media_capture_allowed());
        // Incoming ring (not yet accepted) stays shut.
        let ring = CallSession::incoming("peer".into(), MediaKind::Video);
        assert_eq!(ring.state, CallState::Ringing);
        assert!(!ring.media_capture_allowed());
        // Connected stays open; hold / reconnecting / stepped
        // away shut it like the flowing gate.
        assert!(call.mark_connected().is_ok());
        assert!(call.media_capture_allowed());
        assert!(call.mark_reconnecting(10_000));
        assert!(!call.media_capture_allowed());
        assert!(call.mark_transport_live());
        assert!(call.set_hold(true));
        assert!(!call.media_capture_allowed());
        assert!(call.set_hold(false));
        assert!(call.set_active(false));
        assert!(!call.media_capture_allowed());
    }

    #[test]
    fn slice6_renegotiation_queue_serializes_and_coalesces() {
        let mut call = connected_audio();
        assert_eq!(
            call.request_renegotiation(RenegotiationKind::IceRestart),
            RenegotiationDecision::ApplyNow
        );
        assert!(call.local_offer_pending);
        assert_eq!(
            call.request_renegotiation(RenegotiationKind::Camera),
            RenegotiationDecision::Deferred
        );
        assert_eq!(
            call.request_renegotiation(RenegotiationKind::Camera),
            RenegotiationDecision::Coalesced
        );
        assert_eq!(
            call.request_renegotiation(RenegotiationKind::Hold),
            RenegotiationDecision::Deferred
        );
        // slice6-falsify-fix: deferred order (Camera then
        // Hold) is proven by the completion sequence
        // below; no list accessor is kept for tests.
        // Glare decision is untouched by the queue.
        assert_eq!(call.glare_decision("aaa"), GlareDecision::KeepOwnOffer);
        assert_eq!(
            call.complete_renegotiation(),
            Some(RenegotiationKind::Camera)
        );
        assert!(!call.local_offer_pending);
        // slice6-falsify-fix: glare abandon must not drop
        // a non-offer outstanding intent (Camera is being
        // applied by its owner); it stays outstanding and
        // its completion promotes Hold.
        assert_eq!(call.abandon_renegotiation(), None);
        assert_eq!(
            call.renegotiation.outstanding(),
            Some(RenegotiationKind::Camera)
        );
        assert_eq!(call.complete_renegotiation(), Some(RenegotiationKind::Hold));
        assert_eq!(call.complete_renegotiation(), None);
        assert_eq!(call.renegotiation_token(), None);
        // slice6 completion: same-kind re-assert while
        // outstanding defers (new target), never coalesces
        // into the in-flight apply that already read past it.
        assert_eq!(
            call.request_renegotiation(RenegotiationKind::Hold),
            RenegotiationDecision::ApplyNow
        );
        assert_eq!(
            call.request_renegotiation(RenegotiationKind::Hold),
            RenegotiationDecision::Deferred
        );
        assert_eq!(
            call.request_renegotiation(RenegotiationKind::Hold),
            RenegotiationDecision::Coalesced
        );
        assert_eq!(call.complete_renegotiation(), Some(RenegotiationKind::Hold));
        assert_eq!(call.complete_renegotiation(), None);
        // slice6 completion: intents during the initial
        // dial defer behind the dial offer, then promote
        // on the answer flush.
        let mut dialing = CallSession::outgoing("peer".into(), MediaKind::Video);
        assert!(dialing.local_offer_pending && !dialing.answered);
        assert_eq!(
            dialing.request_renegotiation(RenegotiationKind::Camera),
            RenegotiationDecision::Deferred
        );
        dialing.mark_answered();
        assert_eq!(
            dialing.complete_renegotiation(),
            Some(RenegotiationKind::Camera)
        );
    }

    #[test]
    fn slice6_falsify_completion_token_rejects_duplicate_complete() {
        // slice6-falsify-fix: a duplicate Answer carrying
        // the first intent's token must not complete the
        // promoted intent prematurely.
        let mut call = connected_audio();
        assert_eq!(
            call.request_renegotiation(RenegotiationKind::IceRestart),
            RenegotiationDecision::ApplyNow
        );
        assert_eq!(
            call.request_renegotiation(RenegotiationKind::AddVideo),
            RenegotiationDecision::Deferred
        );
        let answer_token = call.renegotiation_token().unwrap();
        assert_eq!(
            call.complete_renegotiation_token(answer_token),
            Some(Some(RenegotiationKind::AddVideo))
        );
        assert!(call.local_offer_pending);
        // Duplicate completion with the same token: no-op.
        assert_eq!(call.complete_renegotiation_token(answer_token), None);
        assert_eq!(
            call.renegotiation.outstanding(),
            Some(RenegotiationKind::AddVideo)
        );
        assert!(call.local_offer_pending);
        // Glare abandon by the promoted token works once;
        // its duplicate is a no-op.
        let glare_token = call.renegotiation_token().unwrap();
        assert_ne!(glare_token, answer_token);
        assert_eq!(call.abandon_renegotiation_token(glare_token), Some(None));
        assert_eq!(call.abandon_renegotiation_token(glare_token), None);
        assert!(!call.local_offer_pending);
    }

    #[test]
    fn slice6_add_video_consent_refusal_keeps_call_unchanged() {
        let mut call = connected_audio();
        let id = call.request_add_video(1_000).unwrap();
        assert!(call.request_add_video(1_000).is_none());
        // Stale id cannot settle it.
        assert_eq!(call.settle_add_video(Uuid::now_v7(), true, 1_500), None);
        assert_eq!(call.media, MediaKind::Audio);
        assert_eq!(
            call.settle_add_video(id, false, 1_500),
            Some(MediaChangeDecision::Refused)
        );
        assert_eq!(call.media, MediaKind::Audio);
        assert_eq!(call.state, CallState::Connected);
        // Accepted upgrades.
        let id = call.request_add_video(2_000).unwrap();
        assert_eq!(
            call.settle_add_video(id, true, 2_500),
            Some(MediaChangeDecision::Accepted)
        );
        assert_eq!(call.media, MediaKind::Video);
        // Incoming side: refusal unchanged, accept upgrades,
        // expiry unchanged.
        let mut peer = connected_audio();
        let incoming = Uuid::now_v7();
        assert!(peer.note_add_video_request(incoming, 0));
        assert_eq!(peer.answer_add_video(false, 1_000), Some((incoming, false)));
        assert_eq!(peer.media, MediaKind::Audio);
        assert!(peer.note_add_video_request(incoming, 0));
        assert!(peer.expire_media_change(MEDIA_CHANGE_CONSENT_TIMEOUT_MILLIS));
        assert_eq!(peer.media, MediaKind::Audio);
        assert!(peer.note_add_video_request(incoming, 0));
        assert_eq!(peer.answer_add_video(true, 1_000), Some((incoming, true)));
        assert_eq!(peer.media, MediaKind::Video);
        // slice6 R2: late accept settles Expired, unchanged;
        // late local answer can only refuse.
        let mut late = connected_audio();
        let late_id = late.request_add_video(0).unwrap();
        assert_eq!(
            late.settle_add_video(late_id, true, MEDIA_CHANGE_CONSENT_TIMEOUT_MILLIS),
            Some(MediaChangeDecision::Expired)
        );
        assert_eq!(late.media, MediaKind::Audio);
        let mut late_peer = connected_audio();
        assert!(late_peer.note_add_video_request(incoming, 0));
        assert_eq!(
            late_peer.answer_add_video(true, MEDIA_CHANGE_CONSENT_TIMEOUT_MILLIS),
            Some((incoming, false))
        );
        assert_eq!(late_peer.media, MediaKind::Audio);
        // slice6 R2: renegotiation on a dead call is Refused.
        let mut dead = connected_audio();
        dead.end();
        assert_eq!(
            dead.request_renegotiation(RenegotiationKind::Camera),
            RenegotiationDecision::Refused
        );
    }

    #[test]
    fn slice6_escalation_and_detach_plans() {
        let call = connected_audio();
        let plan = plan_escalation(&call, "me", &["carol".into(), "carol".into()]).unwrap();
        assert_eq!(plan.roster, vec!["me", "peer", "carol"]);
        assert_eq!(plan.kind, MediaKind::Audio);
        assert!(plan_escalation(&call, "me", &[]).is_err());
        assert!(plan_escalation(&call, "me", &["peer".into()]).is_err());
        let ringing = CallSession::outgoing("peer".into(), MediaKind::Audio);
        assert!(plan_escalation(&ringing, "me", &["carol".into()]).is_err());
        assert_eq!(plan_detach(&["bob".into()]).as_deref(), Some("bob"));
        assert_eq!(plan_detach(&["bob".into(), "carol".into()]), None);
        assert_eq!(plan_detach(&[]), None);
    }
}
