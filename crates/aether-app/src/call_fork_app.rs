//! Call forking to a peer identity's linked devices:
//! first answer wins.
//!
//! Dialling an identity rings every known device of that
//! identity at once (phone, tablet, desktop — unlimited,
//! from the signed device list we hold), instead of only
//! the dialled endpoint. Each device gets the same SDP
//! offer sealed under its own session; the first device to
//! answer claims the call, the caller cancels every other
//! ringing device with a Hangup, and signalling from a
//! losing device (late answer, trickled ICE, a decline tap
//! racing the cancel) can never touch the live call.
//!
//! This module is the pure fork state machine; `lib.rs`
//! owns the wire (offer fan-out, cancel hangups, ICE
//! routing). No wire change: a forked device sees an
//! ordinary 1:1 offer, so an older build rings and is
//! cancelled exactly like a new one. A decline from one
//! device only retires that leg — the other devices keep
//! ringing, and the call ends as declined/no-answer only
//! when every leg has declined (a busy auto-decline on
//! the tablet must not kill the phone's ring).
//!
//! Legs report *why* they settled (busy / declined /
//! failed / plain hangup) and the fork aggregates them
//! with `aether_media::aggregate_subcalls` (Jami subcall
//! rule): all-busy is Busy, any explicit decline surfaces
//! as Declined, otherwise Unavailable — one dead device
//! never masks a real decline, and one busy device never
//! claims the account is busy.

use aether_media::{CallCause, LegOutcome, SubcallAggregate, aggregate_subcalls};

/// One forked device leg.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LegState {
    /// Offer sent, no answer/decline yet.
    Ringing,
    /// This device answered first and owns the call.
    Winner,
    /// Declined, hung up, or cancelled after another
    /// device won. Terminal for this fork.
    Settled,
}

#[derive(Clone, Debug)]
struct Leg {
    device_id: String,
    state: LegState,
    /// Why this leg settled, for subcall aggregation.
    /// `None` while ringing or for the winner.
    outcome: Option<LegOutcome>,
}

/// What an incoming Answer means for the fork.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnswerDecision {
    /// First answer: this device wins. Cancel these
    /// still-ringing devices (Hangup each).
    Winner { cancel: Vec<String> },
    /// Another device already won; this late answerer
    /// must be told to hang up and otherwise ignored.
    LateAnswer,
    /// Not a leg of this fork (or already settled).
    NotALeg,
}

/// What an incoming Hangup means for the fork.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HangupDecision {
    /// One leg declined; these devices still ring.
    LegDeclined { still_ringing: Vec<String> },
    /// Every leg settled without an answer: the call is
    /// over with the aggregated cause (Busy only when
    /// every leg was busy, Declined when any device
    /// explicitly declined, else Unavailable).
    AllDeclined { cause: CallCause },
    /// The winning device hung up: the live call is over.
    WinnerHungUp,
    /// A settled/losing leg, or not a leg at all: ignore,
    /// never end the live call for it.
    Ignore,
}

/// Caller-side fork state for one outgoing 1:1 call.
/// `identity_id` is the dialled identity (the call's
/// `peer_id`, used for UI/history); legs are the actual
/// endpoints rung, identity device included.
#[derive(Clone, Debug)]
pub struct CallFork {
    identity_id: String,
    legs: Vec<Leg>,
}

impl CallFork {
    /// Start a fork ringing `device_ids` (deduplicated,
    /// order kept; the dialled endpoint first by caller
    /// convention). A single-device fork is just the old
    /// behaviour with the same state machine.
    #[must_use]
    pub fn new(identity_id: &str, device_ids: &[String]) -> Self {
        let mut legs: Vec<Leg> = Vec::new();
        for device_id in device_ids {
            if !legs.iter().any(|leg| &leg.device_id == device_id) {
                legs.push(Leg {
                    device_id: device_id.clone(),
                    state: LegState::Ringing,
                    outcome: None,
                });
            }
        }
        Self {
            identity_id: identity_id.to_string(),
            legs,
        }
    }

    /// The dialled identity this fork belongs to.
    #[must_use]
    pub fn identity_id(&self) -> &str {
        &self.identity_id
    }

    /// Whether this fork rings more than one device.
    #[must_use]
    #[allow(dead_code)]
    pub fn is_forked(&self) -> bool {
        self.legs.len() > 1
    }

    /// Whether `device_id` is a leg of this fork.
    #[must_use]
    pub fn is_leg(&self, device_id: &str) -> bool {
        self.legs.iter().any(|leg| leg.device_id == device_id)
    }

    /// The winning device, once one has answered.
    #[must_use]
    pub fn winner(&self) -> Option<&str> {
        self.legs
            .iter()
            .find(|leg| leg.state == LegState::Winner)
            .map(|leg| leg.device_id.as_str())
    }

    /// Devices still ringing (offer out, unsettled).
    #[must_use]
    pub fn ringing_devices(&self) -> Vec<String> {
        self.legs
            .iter()
            .filter(|leg| leg.state == LegState::Ringing)
            .map(|leg| leg.device_id.clone())
            .collect()
    }

    /// Devices a local hangup / ring timeout must tell:
    /// the winner if one answered, else every ringing leg.
    #[must_use]
    pub fn hangup_targets(&self) -> Vec<String> {
        if let Some(winner) = self.winner() {
            return vec![winner.to_string()];
        }
        self.ringing_devices()
    }

    /// Claim the call for the first answering device.
    /// Atomic under the caller's lock: a second answer,
    /// however close behind, is `LateAnswer`.
    pub fn on_answer(&mut self, device_id: &str) -> AnswerDecision {
        if let Some(winner) = self.winner() {
            // Any other leg answering now is late, whether
            // it was still ringing or already settled by
            // the winner's cancel (the cancel and the
            // answer crossed on the wire): it must be told
            // to hang up, and its later ICE/hangup ignored
            // as a loser's.
            if winner != device_id && self.is_leg(device_id) {
                return AnswerDecision::LateAnswer;
            }
            return AnswerDecision::NotALeg;
        }
        let Some(leg) = self
            .legs
            .iter_mut()
            .find(|leg| leg.device_id == device_id && leg.state == LegState::Ringing)
        else {
            return AnswerDecision::NotALeg;
        };
        leg.state = LegState::Winner;
        let cancel = self.ringing_devices();
        for leg in &mut self.legs {
            if leg.state == LegState::Ringing {
                leg.state = LegState::Settled;
            }
        }
        AnswerDecision::Winner { cancel }
    }

    /// Record a Hangup from a leg. Before a winner, that
    /// leg declined; the call lives while any leg rings.
    /// After a winner, only the winner's hangup ends the
    /// call — a loser's racing decline is ignored.
    pub fn on_hangup(&mut self, device_id: &str) -> HangupDecision {
        // A plain Hangup from a ringing leg is the old
        // decline tap (pre-Busy/Decline wire): count it as
        // a decline for aggregation.
        self.on_terminal(device_id, LegOutcome::Declined)
    }

    /// Record a Busy signal from a leg: that device is in
    /// another call. Other devices keep ringing.
    pub fn on_busy(&mut self, device_id: &str) -> HangupDecision {
        self.on_terminal(device_id, LegOutcome::Busy)
    }

    /// Record an explicit Decline from a leg. Other
    /// devices keep ringing; the decline surfaces in the
    /// aggregate cause if no leg answers.
    pub fn on_decline(&mut self, device_id: &str) -> HangupDecision {
        self.on_terminal(device_id, LegOutcome::Declined)
    }

    fn on_terminal(&mut self, device_id: &str, outcome: LegOutcome) -> HangupDecision {
        let Some(leg) = self.legs.iter_mut().find(|leg| leg.device_id == device_id) else {
            return HangupDecision::Ignore;
        };
        match leg.state {
            LegState::Winner => HangupDecision::WinnerHungUp,
            LegState::Settled => HangupDecision::Ignore,
            LegState::Ringing => {
                leg.state = LegState::Settled;
                leg.outcome = Some(outcome);
                let still_ringing = self.ringing_devices();
                if still_ringing.is_empty() {
                    HangupDecision::AllDeclined {
                        cause: self.aggregate_cause(),
                    }
                } else {
                    HangupDecision::LegDeclined { still_ringing }
                }
            }
        }
    }

    /// Aggregated cause once every leg settled unanswered
    /// (see module docs). Ringing legs count as Trying,
    /// the winner as Answered, so this is also correct
    /// mid-fork.
    #[must_use]
    pub fn aggregate_cause(&self) -> CallCause {
        let outcomes: Vec<LegOutcome> = self
            .legs
            .iter()
            .map(|leg| match leg.state {
                LegState::Winner => LegOutcome::Answered,
                LegState::Ringing => LegOutcome::Trying,
                LegState::Settled => leg.outcome.unwrap_or(LegOutcome::Failed),
            })
            .collect();
        match aggregate_subcalls(&outcomes) {
            SubcallAggregate::Finished { cause } => cause,
            SubcallAggregate::Pending { .. } | SubcallAggregate::Answered { .. } => {
                CallCause::Unavailable
            }
        }
    }

    /// Mark a leg undeliverable (offer send failed): it
    /// settles like a decline, so an all-failed fork is
    /// distinguishable from a ringing one. Returns the
    /// devices still ringing.
    pub fn on_leg_failed(&mut self, device_id: &str) -> Vec<String> {
        if let Some(leg) = self
            .legs
            .iter_mut()
            .find(|leg| leg.device_id == device_id && leg.state == LegState::Ringing)
        {
            leg.state = LegState::Settled;
            leg.outcome = Some(LegOutcome::Failed);
        }
        self.ringing_devices()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fork() -> CallFork {
        CallFork::new(
            "identity",
            &[
                "phone".to_string(),
                "tablet".to_string(),
                "desktop".to_string(),
            ],
        )
    }

    #[test]
    fn first_answer_wins_and_cancels_the_rest() {
        let mut fork = make_fork();
        assert!(fork.is_forked());
        assert_eq!(
            fork.on_answer("tablet"),
            AnswerDecision::Winner {
                cancel: vec!["phone".to_string(), "desktop".to_string()],
            }
        );
        assert_eq!(fork.winner(), Some("tablet"));
        assert_eq!(fork.ringing_devices().len(), 0);
        assert_eq!(fork.hangup_targets(), vec!["tablet".to_string()]);
    }

    #[test]
    fn second_answer_is_late_and_its_hangup_ignored() {
        let mut fork = make_fork();
        assert!(matches!(
            fork.on_answer("phone"),
            AnswerDecision::Winner { .. }
        ));
        // Tablet answered a moment later, before the cancel
        // landed: late, and its racing decline/hangup must
        // not end the live call.
        assert_eq!(fork.on_answer("tablet"), AnswerDecision::LateAnswer);
        assert_eq!(fork.on_hangup("tablet"), HangupDecision::Ignore);
        assert_eq!(fork.on_hangup("desktop"), HangupDecision::Ignore);
        assert_eq!(fork.winner(), Some("phone"));
        assert_eq!(fork.on_hangup("phone"), HangupDecision::WinnerHungUp);
    }

    #[test]
    fn one_decline_keeps_the_other_devices_ringing() {
        let mut fork = make_fork();
        assert_eq!(
            fork.on_hangup("tablet"),
            HangupDecision::LegDeclined {
                still_ringing: vec!["phone".to_string(), "desktop".to_string()],
            }
        );
        // A declined leg cannot answer afterwards.
        assert_eq!(fork.on_answer("tablet"), AnswerDecision::NotALeg);
        assert_eq!(
            fork.on_hangup("phone"),
            HangupDecision::LegDeclined {
                still_ringing: vec!["desktop".to_string()],
            }
        );
        assert_eq!(
            fork.on_hangup("desktop"),
            HangupDecision::AllDeclined {
                cause: CallCause::Declined
            }
        );
        assert!(fork.winner().is_none());
    }

    #[test]
    fn unknown_device_and_single_device_fork() {
        let mut fork = make_fork();
        assert_eq!(fork.on_answer("stranger"), AnswerDecision::NotALeg);
        assert_eq!(fork.on_hangup("stranger"), HangupDecision::Ignore);

        let mut single = CallFork::new("identity", &["identity".to_string()]);
        assert!(!single.is_forked());
        assert_eq!(
            single.on_answer("identity"),
            AnswerDecision::Winner { cancel: vec![] }
        );

        let mut single = CallFork::new("identity", &["identity".to_string()]);
        assert_eq!(
            single.on_hangup("identity"),
            HangupDecision::AllDeclined {
                cause: CallCause::Declined
            }
        );
    }

    #[test]
    fn failed_leg_settles_and_duplicates_dedupe() {
        let mut fork = CallFork::new(
            "identity",
            &[
                "phone".to_string(),
                "phone".to_string(),
                "tablet".to_string(),
            ],
        );
        assert_eq!(fork.ringing_devices().len(), 2);
        assert_eq!(fork.on_leg_failed("phone"), vec!["tablet".to_string()]);
        assert_eq!(fork.on_leg_failed("tablet"), Vec::<String>::new());
        assert_eq!(fork.hangup_targets().len(), 0);
    }

    #[test]
    fn busy_and_decline_aggregate_by_subcall_rules() {
        // Every leg busy: account is Busy.
        let mut fork = make_fork();
        assert!(matches!(
            fork.on_busy("phone"),
            HangupDecision::LegDeclined { .. }
        ));
        assert!(matches!(
            fork.on_busy("tablet"),
            HangupDecision::LegDeclined { .. }
        ));
        assert_eq!(
            fork.on_busy("desktop"),
            HangupDecision::AllDeclined {
                cause: CallCause::Busy
            }
        );
        // One busy + one failed + one decline: the explicit
        // decline surfaces, busy does not claim the account.
        let mut mixed = make_fork();
        let _ = mixed.on_busy("phone");
        let _ = mixed.on_leg_failed("tablet");
        assert_eq!(
            mixed.on_decline("desktop"),
            HangupDecision::AllDeclined {
                cause: CallCause::Declined
            }
        );
        // Busy + failed only: Unavailable, never Busy.
        let mut fork = CallFork::new("identity", &["phone".into(), "tablet".into()]);
        let _ = fork.on_busy("phone");
        assert_eq!(
            fork.on_terminal("tablet", LegOutcome::Failed),
            HangupDecision::AllDeclined {
                cause: CallCause::Unavailable
            }
        );
    }
}
