//! slice1: hidden-presence publish gate (listen-only mode).
//!
//! Clean-room mechanism: a user who hides their presence must
//! stop *announcing* themselves, not merely stop sending
//! heartbeat frames. On the public BitTorrent DHT every
//! periodic publish/announce is a presence signal — a
//! rendezvous announce, a pkarr endpoint record, an identity
//! record, a username claim and a relay-capability advert all
//! say "this identity is online now, at this address", to
//! anyone who knows (or guesses) the slot. Gating only the
//! ratchet heartbeat while those keep refreshing would make
//! "Nobody" a lie.
//!
//! Listen-only mode therefore blocks every own-presence
//! publish class while hidden, and keeps everything that is
//! not an announcement working: DHT lookups, inbox/mailbox
//! polling, fetching peers' records, and sealed deposits
//! *to* a peer (an outgoing message is not an announcement;
//! the recipient slot does not name us). Two change-driven
//! exceptions are deliberate and documented in the UI:
//! a device-membership *change* (link/revoke) still
//! publishes, because suppressing a revocation would leave
//! peers trusting a revoked device — the periodic refresh
//! is gated, only the change leaks its timing; and a
//! username *withdrawal* (tombstone) still publishes,
//! because it removes a claim instead of asserting presence.
//!
//! Honest limit: records published before hiding stay on the
//! DHT until their TTL/churn expires them (endpoint record
//! ~1 h, rendezvous announce ~30 min, identity/membership
//! records up to 2 days, username claim up to 1 day). The
//! gate stops refresh, it cannot recall copies other DHT
//! nodes already hold.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::dht_value_policy::DhtValueClass;

/// Why a publish is being attempted. The gate treats a
/// periodic refresh (pure presence) differently from a
/// change the user just made and a withdrawal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishKind {
    /// Periodic republish/announce keeping a live copy fresh.
    Refresh,
    /// The underlying fact changed (device linked/revoked,
    /// prekey rotated, username renamed).
    Change,
    /// Removing a previously published claim (tombstone).
    Withdrawal,
}

/// Pure gate decision: may `class` be published for `kind`
/// while presence is hidden? Not hidden = everything may.
#[must_use]
pub const fn hidden_publish_allowed(hidden: bool, class: DhtValueClass, kind: PublishKind) -> bool {
    if !hidden {
        return true;
    }
    match class {
        // Sealed deposits to a peer: outgoing mail, not an
        // announcement of us. Blocking these would break
        // messaging while hidden, which "Nobody" never meant.
        DhtValueClass::FirstContactDeposit | DhtValueClass::MailboxDeposit => true,
        // Revocation safety outranks presence hiding for the
        // change itself; the periodic refresh is gated.
        DhtValueClass::DeviceMembership | DhtValueClass::DeviceRevocation => {
            matches!(kind, PublishKind::Change)
        }
        // Withdrawing a username claim removes presence.
        DhtValueClass::UsernameClaim => matches!(kind, PublishKind::Withdrawal),
        // Pure own-presence announcements: gated outright.
        DhtValueClass::EndpointRecord
        | DhtValueClass::RendezvousAnnounce
        | DhtValueClass::IdentityRecord
        | DhtValueClass::RelayCapability => false,
    }
}

/// Shared, cloneable gate handle. One instance lives in the
/// pkarr discovery client (endpoint record) and the app
/// flips the same decision for rendezvous announce,
/// first-contact identity/membership and username publish,
/// so no publish path can disagree about hidden state.
#[derive(Debug, Clone, Default)]
pub struct PublishGate {
    hidden: Arc<AtomicBool>,
}

impl PublishGate {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// slice1: gate born in the persisted hidden state.
    /// Node build must use this (or set before the first
    /// publish): a gate that defaults visible and is synced
    /// on a later tick leaks one endpoint-record publish
    /// for a user who chose Nobody before restarting.
    #[must_use]
    pub fn starting_hidden(hidden: bool) -> Self {
        Self {
            hidden: Arc::new(AtomicBool::new(hidden)),
        }
    }

    /// Enter/leave listen-only (hidden presence) mode.
    /// Returns true when the state actually changed, so
    /// callers can wake a parked publish task exactly once.
    #[must_use]
    pub fn set_hidden(&self, hidden: bool) -> bool {
        self.hidden.swap(hidden, Ordering::SeqCst) != hidden
    }

    #[must_use]
    pub fn is_hidden(&self) -> bool {
        self.hidden.load(Ordering::SeqCst)
    }

    /// Whether this publish may go out right now.
    #[must_use]
    pub fn may_publish(&self, class: DhtValueClass, kind: PublishKind) -> bool {
        hidden_publish_allowed(self.is_hidden(), class, kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [DhtValueClass; 9] = [
        DhtValueClass::EndpointRecord,
        DhtValueClass::RendezvousAnnounce,
        DhtValueClass::IdentityRecord,
        DhtValueClass::DeviceMembership,
        DhtValueClass::FirstContactDeposit,
        DhtValueClass::MailboxDeposit,
        DhtValueClass::UsernameClaim,
        DhtValueClass::RelayCapability,
        DhtValueClass::DeviceRevocation,
    ];

    #[test]
    fn visible_publishes_everything() {
        for class in ALL {
            for kind in [
                PublishKind::Refresh,
                PublishKind::Change,
                PublishKind::Withdrawal,
            ] {
                assert!(hidden_publish_allowed(false, class, kind), "{class:?}");
            }
        }
    }

    #[test]
    fn hidden_gates_own_presence_announcements() {
        for class in [
            DhtValueClass::EndpointRecord,
            DhtValueClass::RendezvousAnnounce,
            DhtValueClass::IdentityRecord,
            DhtValueClass::RelayCapability,
        ] {
            for kind in [
                PublishKind::Refresh,
                PublishKind::Change,
                PublishKind::Withdrawal,
            ] {
                assert!(!hidden_publish_allowed(true, class, kind), "{class:?}");
            }
        }
    }

    #[test]
    fn hidden_keeps_deposits_and_safety_changes() {
        // Outgoing sealed mail still flows while hidden.
        assert!(hidden_publish_allowed(
            true,
            DhtValueClass::FirstContactDeposit,
            PublishKind::Refresh
        ));
        assert!(hidden_publish_allowed(
            true,
            DhtValueClass::MailboxDeposit,
            PublishKind::Refresh
        ));
        // Membership: change yes, periodic refresh no.
        assert!(hidden_publish_allowed(
            true,
            DhtValueClass::DeviceMembership,
            PublishKind::Change
        ));
        assert!(!hidden_publish_allowed(
            true,
            DhtValueClass::DeviceMembership,
            PublishKind::Refresh
        ));
        // Revocation (R1 P0-6): change yes, refresh no.
        assert!(hidden_publish_allowed(
            true,
            DhtValueClass::DeviceRevocation,
            PublishKind::Change
        ));
        assert!(!hidden_publish_allowed(
            true,
            DhtValueClass::DeviceRevocation,
            PublishKind::Refresh
        ));
        // Username: withdrawal yes, claim/refresh no.
        assert!(hidden_publish_allowed(
            true,
            DhtValueClass::UsernameClaim,
            PublishKind::Withdrawal
        ));
        assert!(!hidden_publish_allowed(
            true,
            DhtValueClass::UsernameClaim,
            PublishKind::Change
        ));
    }

    #[test]
    fn gate_born_hidden_from_persisted_settings() {
        // slice1: initial state, before any tick sync.
        let gate = PublishGate::starting_hidden(true);
        assert!(gate.is_hidden());
        assert!(!gate.may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh));
        assert!(!gate.may_publish(DhtValueClass::RelayCapability, PublishKind::Refresh));
        let visible = PublishGate::starting_hidden(false);
        assert!(!visible.is_hidden());
    }

    #[test]
    fn gate_handle_is_shared_and_reports_changes() {
        let gate = PublishGate::new();
        let clone = gate.clone();
        assert!(!gate.is_hidden());
        assert!(gate.set_hidden(true));
        assert!(!gate.set_hidden(true), "no change, no wake");
        assert!(clone.is_hidden(), "clones share the decision");
        assert!(!clone.may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh));
        assert!(gate.set_hidden(false));
        assert!(clone.may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh));
    }
}
