//! Call waiting (Signal style): a second incoming 1:1 call
//! while a call is already live.
//!
//! Signal does not auto-decline the second caller as busy:
//! the waiting caller rings on a banner over the live call,
//! and the user chooses — decline the waiting call, or end
//! the current call and answer the waiting one. There is no
//! hold/swap in Signal 1:1 either, so none is faked here:
//! answering the waiting call ends the current one, and the
//! banner says so.
//!
//! Only one call can wait — a 1:1 offer or a group-call
//! invite, never both. A third caller while one is
//! already waiting is busy-declined (missed in history),
//! exactly as a busy call was before this slice. A re-offer
//! from the waiting caller refreshes their SDP but keeps
//! the original ring clock, so they cannot ring forever.
//! The waiting offer expires on the same ring timeout as a
//! normal incoming call and becomes a missed call. A
//! group invite arriving while busy waits the same way
//! (see [`decide_group_invite`]) instead of being
//! busy-declined outright, and a 1:1 offer arriving while
//! a group invite is ringing waits behind it.

/// What an incoming 1:1 offer means right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitingDecision {
    /// No live call: ring normally on the incoming screen.
    RingNormally,
    /// Same peer as the live 1:1 call: ICE restart /
    /// renegotiation on the existing connection, never a
    /// new call.
    Renegotiate,
    /// A different caller while busy, nobody waiting yet:
    /// hold the offer as the waiting call and show the
    /// banner over the live call.
    Wait,
    /// The waiting caller re-offered: refresh the SDP,
    /// keep the original ring clock.
    RefreshWaiting,
    /// Busy and someone is already waiting: decline this
    /// caller as busy (missed in history).
    BusyDecline,
}

/// Decide an incoming offer's fate from live state alone.
///
/// `current_peer` is the live 1:1 call's peer, if any;
/// `group_busy` is a live group call or a group invite
/// already ringing on the incoming screen; `waiting_peer`
/// is the 1:1 caller already waiting, if any;
/// `group_waiting` is a group invite already in the one
/// waiting slot.
#[must_use]
pub fn decide(
    current_peer: Option<&str>,
    group_busy: bool,
    waiting_peer: Option<&str>,
    group_waiting: bool,
    incoming_peer: &str,
) -> WaitingDecision {
    if current_peer == Some(incoming_peer) {
        return WaitingDecision::Renegotiate;
    }
    let busy = current_peer.is_some() || group_busy;
    if !busy {
        return WaitingDecision::RingNormally;
    }
    match waiting_peer {
        Some(waiting) if waiting == incoming_peer => WaitingDecision::RefreshWaiting,
        None if !group_waiting => WaitingDecision::Wait,
        _ => WaitingDecision::BusyDecline,
    }
}

/// Decide an incoming group invite's fate from live state
/// alone, mirroring [`decide`] for 1:1 offers.
///
/// `busy` is any live call (1:1 or group) or an incoming
/// call already ringing; `waiting_occupied` is the one
/// waiting slot taken (by either kind); `same_waiting` is
/// this invite already being the waiting one (a host
/// re-invite refreshes the roster, never the ring clock).
/// [`WaitingDecision::Renegotiate`] is never returned: a
/// group invite is not a renegotiation.
#[must_use]
pub fn decide_group_invite(
    busy: bool,
    waiting_occupied: bool,
    same_waiting: bool,
) -> WaitingDecision {
    if same_waiting {
        return WaitingDecision::RefreshWaiting;
    }
    if !busy {
        return WaitingDecision::RingNormally;
    }
    if waiting_occupied {
        WaitingDecision::BusyDecline
    } else {
        WaitingDecision::Wait
    }
}

#[cfg(test)]
mod tests {
    use super::{WaitingDecision, decide, decide_group_invite};

    #[test]
    fn idle_rings_normally_and_same_peer_renegotiates() {
        assert_eq!(
            decide(None, false, None, false, "bob"),
            WaitingDecision::RingNormally
        );
        assert_eq!(
            decide(Some("bob"), false, None, false, "bob"),
            WaitingDecision::Renegotiate
        );
        // Renegotiation wins even if someone is waiting.
        assert_eq!(
            decide(Some("bob"), false, Some("carol"), false, "bob"),
            WaitingDecision::Renegotiate
        );
    }

    #[test]
    fn second_caller_waits_third_is_busy_declined() {
        assert_eq!(
            decide(Some("bob"), false, None, false, "carol"),
            WaitingDecision::Wait
        );
        assert_eq!(
            decide(Some("bob"), false, Some("carol"), false, "carol"),
            WaitingDecision::RefreshWaiting
        );
        assert_eq!(
            decide(Some("bob"), false, Some("carol"), false, "dave"),
            WaitingDecision::BusyDecline
        );
    }

    #[test]
    fn waiting_group_invite_blocks_a_second_waiting_call() {
        // A group invite in the waiting slot: a 1:1 caller
        // is busy-declined, never a second banner.
        assert_eq!(
            decide(Some("bob"), false, None, true, "carol"),
            WaitingDecision::BusyDecline
        );
        // A ringing group invite (group_busy) makes a 1:1
        // offer wait behind it instead of superseding it.
        assert_eq!(
            decide(None, true, None, false, "carol"),
            WaitingDecision::Wait
        );
    }

    #[test]
    fn group_invite_waits_while_busy() {
        assert_eq!(
            decide_group_invite(false, false, false),
            WaitingDecision::RingNormally
        );
        assert_eq!(
            decide_group_invite(true, false, false),
            WaitingDecision::Wait
        );
        assert_eq!(
            decide_group_invite(true, true, true),
            WaitingDecision::RefreshWaiting
        );
        assert_eq!(
            decide_group_invite(true, true, false),
            WaitingDecision::BusyDecline
        );
    }

    #[test]
    fn group_call_counts_as_busy() {
        assert_eq!(
            decide(None, true, None, false, "carol"),
            WaitingDecision::Wait
        );
        assert_eq!(
            decide(None, true, Some("carol"), false, "dave"),
            WaitingDecision::BusyDecline
        );
    }
}
