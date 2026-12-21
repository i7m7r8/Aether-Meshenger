//! Call state machine (pure logic, no network).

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
            (Idle, Connecting | Ringing) => true,
            (Connecting, Ringing | Connected | Failed) => true,
            (Ringing, Connecting | Failed) => true,
            (Connected, Failed) => false,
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
/// response classes a mature VoIP stack distinguishes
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
            Self::Error => 500,
        }
    }

    /// Whether an automatic retry could plausibly succeed:
    /// busy/unavailable/no-answer are transient, an explicit
    /// decline or a media rejection is not.
    #[must_use]
    pub fn is_retryable(self) -> bool {
        matches!(self, Self::Busy | Self::NoAnswer | Self::Unavailable)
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
        self.fail_with(if self.peer_ringing || self.state == CallState::Ringing {
            CallCause::NoAnswer
        } else {
            CallCause::Unavailable
        })
    }

    /// [`Self::fail`] with an explicit cause (busy,
    /// declined, not-acceptable, error…).
    pub fn fail_with(&mut self, cause: CallCause) -> bool {
        if matches!(self.state, CallState::Ringing | CallState::Connecting) {
            self.state = CallState::Failed;
            self.cause = Some(cause);
            self.on_hold = false;
            self.peer_on_hold = false;
            self.screen_sharing = false;
            self.local_offer_pending = false;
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

    /// Whether media should actually flow right now:
    /// connected and neither side holds. Capture/playout
    /// gate on this, not on Connected alone.
    #[must_use]
    pub fn media_flowing(&self) -> bool {
        self.state == CallState::Connected && !self.on_hold && !self.peer_on_hold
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
        assert!(!CallState::Connected.can_transition_to(CallState::Failed));
    }
}
