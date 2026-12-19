//! Group-call invite forking: one roster identity, many
//! ringing devices, exactly one joined device.
//!
//! The signed roster names *identities* (the primary device
//! id of each member), never devices, so the relay tree,
//! tiles, SFrame authorship pins and roster gossip all stay
//! identity-level and an identity can never occupy two
//! roster slots. The host nevertheless rings every known
//! device of every invitee identity (phone + tablet +
//! desktop, unlimited, from the signed device lists it
//! holds), exactly like the 1:1 fork in `call_fork_app`.
//! The first device of an identity to Join wins that
//! identity's slot; the host cancels the identity's other
//! ringing devices, and a second Join from another device
//! of the same identity is a duplicate that is told to
//! leave and never touches the session. A decline from one
//! device retires only that device — the identity declines
//! only when every rung device declined.
//!
//! This module is the pure state machine; `group_call_app`
//! owns the wire (invite fan-out per device, cancel
//! signals, identity -> winning-device resolution for leg
//! and roster-signal addressing). Participants who are not
//! the host keep the same book shape as a binding map: a
//! Join arriving from a device binds its canonical identity
//! to that device, so legs and signals addressed to the
//! identity reach the device that actually joined.

use uuid::Uuid;

/// What a Join from a device means for its identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinDecision {
    /// First device of this identity to join: it owns the
    /// identity's roster slot. Cancel these still-ringing
    /// devices of the same identity (host only; empty for
    /// a participant merely recording the binding).
    Winner { cancel: Vec<String> },
    /// Another device of this identity already joined (or
    /// this device already declined): duplicate join, tell
    /// it to leave, never apply it to the session.
    Duplicate,
    /// The identity is not on this call's roster at all.
    NotInvited,
}

/// What a Decline from a device means for its identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeclineDecision {
    /// One device declined; these devices still ring, so
    /// the identity has not declined.
    LegDeclined { still_ringing: Vec<String> },
    /// Every rung device declined: the identity declines.
    AllDeclined,
    /// The joined device, a settled device, or an unknown
    /// identity: ignore (a joined device leaving is a
    /// Leave, never a Decline).
    Ignore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeviceState {
    Ringing,
    Winner,
    Settled,
}

#[derive(Clone, Debug)]
struct DeviceLeg {
    device_id: String,
    state: DeviceState,
}

#[derive(Clone, Debug)]
struct IdentityFork {
    identity_id: String,
    devices: Vec<DeviceLeg>,
}

/// Fork / binding state for one group call. On the host it
/// is seeded with every invitee identity and the devices
/// rung for it; on a joiner it starts empty and records a
/// binding per identity as Join signals arrive.
#[derive(Clone, Debug)]
pub struct GroupForkBook {
    call_id: Uuid,
    identities: Vec<IdentityFork>,
}

impl GroupForkBook {
    /// Seed the host-side book: one entry per invitee
    /// identity (duplicates collapse, first wins), devices
    /// deduplicated per identity. An identity with no known
    /// device still gets its own id as the sole leg, so the
    /// old primary-only behaviour is the degenerate case.
    #[must_use]
    pub fn new(call_id: Uuid, invitees: &[(String, Vec<String>)]) -> Self {
        let mut identities: Vec<IdentityFork> = Vec::new();
        for (identity_id, devices) in invitees {
            if identity_id.is_empty() || identities.iter().any(|f| &f.identity_id == identity_id) {
                continue;
            }
            let mut legs: Vec<DeviceLeg> = Vec::new();
            for device_id in devices {
                if !device_id.is_empty() && !legs.iter().any(|leg| &leg.device_id == device_id) {
                    legs.push(DeviceLeg {
                        device_id: device_id.clone(),
                        state: DeviceState::Ringing,
                    });
                }
            }
            if legs.is_empty() {
                legs.push(DeviceLeg {
                    device_id: identity_id.clone(),
                    state: DeviceState::Ringing,
                });
            }
            identities.push(IdentityFork {
                identity_id: identity_id.clone(),
                devices: legs,
            });
        }
        Self {
            call_id,
            identities,
        }
    }

    /// Empty participant-side binding book for a call we
    /// joined (we did not ring anyone).
    #[must_use]
    pub fn binding_only(call_id: Uuid) -> Self {
        Self {
            call_id,
            identities: Vec::new(),
        }
    }

    /// Call this book belongs to.
    #[must_use]
    pub fn call_id(&self) -> Uuid {
        self.call_id
    }

    fn fork_mut(&mut self, identity_id: &str) -> Option<&mut IdentityFork> {
        self.identities
            .iter_mut()
            .find(|f| f.identity_id == identity_id)
    }

    fn fork(&self, identity_id: &str) -> Option<&IdentityFork> {
        self.identities
            .iter()
            .find(|f| f.identity_id == identity_id)
    }

    /// The device that joined for `identity_id`, if any.
    #[must_use]
    pub fn winner(&self, identity_id: &str) -> Option<&str> {
        self.fork(identity_id)?
            .devices
            .iter()
            .find(|leg| leg.state == DeviceState::Winner)
            .map(|leg| leg.device_id.as_str())
    }

    /// Devices of `identity_id` still ringing.
    #[must_use]
    pub fn ringing_devices(&self, identity_id: &str) -> Vec<String> {
        self.fork(identity_id).map_or_else(Vec::new, |fork| {
            fork.devices
                .iter()
                .filter(|leg| leg.state == DeviceState::Ringing)
                .map(|leg| leg.device_id.clone())
                .collect()
        })
    }

    /// Where frames addressed to `identity_id` must go: the
    /// joined device once one won, otherwise the identity
    /// itself (its primary endpoint). Never a ringing or
    /// declined secondary — roster signals and leg offers
    /// must not land on a device that has not joined.
    #[must_use]
    pub fn resolve(&self, identity_id: &str) -> String {
        self.winner(identity_id)
            .map_or_else(|| identity_id.to_string(), str::to_string)
    }

    /// Every device a host ending the call must tell: each
    /// identity's winner, or its still-ringing devices (so
    /// no tablet keeps ringing after the host hung up).
    #[must_use]
    pub fn cancel_targets(&self) -> Vec<String> {
        let mut out = Vec::new();
        for fork in &self.identities {
            if let Some(winner) = fork
                .devices
                .iter()
                .find(|leg| leg.state == DeviceState::Winner)
            {
                out.push(winner.device_id.clone());
            } else {
                out.extend(
                    fork.devices
                        .iter()
                        .filter(|leg| leg.state == DeviceState::Ringing)
                        .map(|leg| leg.device_id.clone()),
                );
            }
        }
        out
    }

    /// Claim `identity_id`'s roster slot for `device_id`.
    /// `invited` is whether the identity is on the signed
    /// roster (the caller checks; a participant-side book
    /// learns identities from Join signals, so an unseeded
    /// roster identity is recorded on first join). A device
    /// the host never rung (linked after the invite, learned
    /// of the call another way) may still win its identity's
    /// slot — the roster admits the identity, and dedupe is
    /// per identity, not per rung device.
    pub fn on_join(&mut self, identity_id: &str, device_id: &str, invited: bool) -> JoinDecision {
        if !invited {
            return JoinDecision::NotInvited;
        }
        if self.fork(identity_id).is_none() {
            self.identities.push(IdentityFork {
                identity_id: identity_id.to_string(),
                devices: Vec::new(),
            });
        }
        let Some(fork) = self.fork_mut(identity_id) else {
            return JoinDecision::NotInvited;
        };
        if let Some(winner) = fork
            .devices
            .iter()
            .find(|leg| leg.state == DeviceState::Winner)
        {
            // Re-join from the winning device itself is the
            // same join (signal re-sent to the whole roster);
            // any other device is a duplicate identity join.
            return if winner.device_id == device_id {
                JoinDecision::Winner { cancel: Vec::new() }
            } else {
                JoinDecision::Duplicate
            };
        }
        match fork
            .devices
            .iter_mut()
            .find(|leg| leg.device_id == device_id)
        {
            Some(leg) if leg.state == DeviceState::Ringing => {
                leg.state = DeviceState::Winner;
            }
            Some(_) => return JoinDecision::Duplicate,
            None => fork.devices.push(DeviceLeg {
                device_id: device_id.to_string(),
                state: DeviceState::Winner,
            }),
        }
        let cancel: Vec<String> = fork
            .devices
            .iter()
            .filter(|leg| leg.state == DeviceState::Ringing)
            .map(|leg| leg.device_id.clone())
            .collect();
        for leg in &mut fork.devices {
            if leg.state == DeviceState::Ringing {
                leg.state = DeviceState::Settled;
            }
        }
        JoinDecision::Winner { cancel }
    }

    /// Record a Decline from `device_id` of `identity_id`.
    /// Only a still-ringing device can decline; the identity
    /// declines only when no device is left ringing and none
    /// joined.
    pub fn on_decline(&mut self, identity_id: &str, device_id: &str) -> DeclineDecision {
        let Some(fork) = self.fork_mut(identity_id) else {
            return DeclineDecision::Ignore;
        };
        let Some(leg) = fork
            .devices
            .iter_mut()
            .find(|leg| leg.device_id == device_id)
        else {
            return DeclineDecision::Ignore;
        };
        if leg.state != DeviceState::Ringing {
            return DeclineDecision::Ignore;
        }
        leg.state = DeviceState::Settled;
        let still_ringing: Vec<String> = fork
            .devices
            .iter()
            .filter(|leg| leg.state == DeviceState::Ringing)
            .map(|leg| leg.device_id.clone())
            .collect();
        if still_ringing.is_empty() {
            DeclineDecision::AllDeclined
        } else {
            DeclineDecision::LegDeclined { still_ringing }
        }
    }

    /// Forget an identity's binding when it leaves, so a
    /// later re-join from another of its devices can win the
    /// slot afresh instead of reading as a duplicate.
    pub fn on_leave(&mut self, identity_id: &str) {
        if let Some(fork) = self.fork_mut(identity_id) {
            for leg in &mut fork.devices {
                if leg.state == DeviceState::Winner {
                    leg.state = DeviceState::Settled;
                }
            }
        }
    }
}

/// Deduplicate a roster to identities: map every member id
/// through `canonical` (device -> identity), drop empties
/// and `local_identity`, keep first-seen order. Two devices
/// of one identity in a member list become one roster slot.
#[must_use]
pub fn dedupe_roster_identities(
    members: &[String],
    local_identity: &str,
    canonical: impl Fn(&str) -> String,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for member in members {
        if member.is_empty() {
            continue;
        }
        let identity = canonical(member);
        if identity.is_empty() || identity == local_identity || out.iter().any(|id| id == &identity)
        {
            continue;
        }
        out.push(identity);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn book() -> GroupForkBook {
        GroupForkBook::new(
            Uuid::nil(),
            &[
                (
                    "alice".to_string(),
                    vec![
                        "alice".to_string(),
                        "alice-tablet".to_string(),
                        "alice-desktop".to_string(),
                    ],
                ),
                ("bob".to_string(), vec!["bob".to_string()]),
            ],
        )
    }

    #[test]
    fn first_device_join_wins_and_cancels_siblings() {
        let mut book = book();
        assert_eq!(
            book.on_join("alice", "alice-tablet", true),
            JoinDecision::Winner {
                cancel: vec!["alice".to_string(), "alice-desktop".to_string()],
            }
        );
        assert_eq!(book.winner("alice"), Some("alice-tablet"));
        assert_eq!(book.resolve("alice"), "alice-tablet");
        assert!(book.ringing_devices("alice").is_empty());
        // Bob untouched, still ringing on his primary.
        assert_eq!(book.resolve("bob"), "bob");
        assert_eq!(book.ringing_devices("bob"), vec!["bob".to_string()]);
    }

    #[test]
    fn second_device_join_is_duplicate_never_a_second_slot() {
        let mut book = book();
        assert!(matches!(
            book.on_join("alice", "alice", true),
            JoinDecision::Winner { .. }
        ));
        assert_eq!(
            book.on_join("alice", "alice-tablet", true),
            JoinDecision::Duplicate
        );
        // Winner re-joining (roster fan-out copy) is itself.
        assert_eq!(
            book.on_join("alice", "alice", true),
            JoinDecision::Winner { cancel: Vec::new() }
        );
        assert_eq!(
            book.on_join("mallory", "mallory", false),
            JoinDecision::NotInvited
        );
    }

    #[test]
    fn one_device_decline_keeps_identity_ringing() {
        let mut book = book();
        assert_eq!(
            book.on_decline("alice", "alice-tablet"),
            DeclineDecision::LegDeclined {
                still_ringing: vec!["alice".to_string(), "alice-desktop".to_string()],
            }
        );
        // A declined device cannot join afterwards.
        assert_eq!(
            book.on_join("alice", "alice-tablet", true),
            JoinDecision::Duplicate
        );
        assert!(matches!(
            book.on_decline("alice", "alice"),
            DeclineDecision::LegDeclined { .. }
        ));
        assert_eq!(
            book.on_decline("alice", "alice-desktop"),
            DeclineDecision::AllDeclined
        );
        assert_eq!(book.on_decline("alice", "alice"), DeclineDecision::Ignore);
        assert_eq!(
            book.on_decline("mallory", "mallory"),
            DeclineDecision::Ignore
        );
    }

    #[test]
    fn unknown_device_of_invited_identity_can_win() {
        let mut book = book();
        // Linked after the invite was sent: roster admits
        // the identity, dedupe is per identity.
        assert!(matches!(
            book.on_join("bob", "bob-new-tablet", true),
            JoinDecision::Winner { .. }
        ));
        assert_eq!(book.resolve("bob"), "bob-new-tablet");
    }

    #[test]
    fn participant_binding_book_learns_and_releases() {
        let mut book = GroupForkBook::binding_only(Uuid::nil());
        assert!(matches!(
            book.on_join("alice", "alice-tablet", true),
            JoinDecision::Winner { .. }
        ));
        assert_eq!(book.resolve("alice"), "alice-tablet");
        assert_eq!(
            book.on_join("alice", "alice", true),
            JoinDecision::Duplicate
        );
        book.on_leave("alice");
        assert_eq!(book.resolve("alice"), "alice");
        // Re-join from the phone after leaving wins afresh.
        assert!(matches!(
            book.on_join("alice", "alice", true),
            JoinDecision::Winner { .. }
        ));
    }

    #[test]
    fn cancel_targets_cover_winners_and_ringing() {
        let mut book = book();
        let _ = book.on_join("alice", "alice-tablet", true);
        assert_eq!(
            book.cancel_targets(),
            vec!["alice-tablet".to_string(), "bob".to_string()]
        );
    }

    #[test]
    fn roster_dedupes_devices_to_identities() {
        let members = vec![
            "alice".to_string(),
            "alice-tablet".to_string(),
            "bob".to_string(),
            "me-tablet".to_string(),
            String::new(),
            "bob".to_string(),
        ];
        let canonical = |id: &str| match id {
            "alice-tablet" => "alice".to_string(),
            "me-tablet" => "me".to_string(),
            other => other.to_string(),
        };
        assert_eq!(
            dedupe_roster_identities(&members, "me", canonical),
            vec!["alice".to_string(), "bob".to_string()]
        );
    }

    #[test]
    fn duplicate_invitee_and_device_entries_collapse() {
        let book = GroupForkBook::new(
            Uuid::nil(),
            &[
                (
                    "alice".to_string(),
                    vec!["alice".to_string(), "alice".to_string()],
                ),
                ("alice".to_string(), vec!["alice-tablet".to_string()]),
                ("bob".to_string(), Vec::new()),
            ],
        );
        assert_eq!(book.ringing_devices("alice"), vec!["alice".to_string()]);
        assert_eq!(book.ringing_devices("bob"), vec!["bob".to_string()]);
    }
}
