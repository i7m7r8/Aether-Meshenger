//! DHT value-type / expiry / listen policy (pure state, no I/O).
//!
//! Clean-room mechanism map from Jami/OpenDHT behaviour: every
//! DHT value belongs to a *type* carrying an expiration; a
//! `permanent` put is retained by the node and re-published on
//! reconnect/refresh before it expires; `listen` delivers both
//! new values and expiry events, and consumers reference-count
//! live value ids per owner so one expiring copy never toggles
//! presence while another copy is alive; values carry a
//! priority (normal-priority presence/CRL updates must not wake
//! peers, urgent ones may).
//!
//! Aether runs on the public BitTorrent mainline DHT (BEP
//! 5/32/44), which has no value types, no permanent-put
//! retention and no subscribe/listen. This module is the
//! single registry that emulates those semantics in our own
//! code: each public-DHT value class declares its TTL, its
//! refresh-before-expiry cadence, whether the owner/keeper
//! must keep republishing it (`permanent`), its wake
//! priority, and the poll cadence that emulates `listen`.
//! Callers ask the policy instead of scattering literals, so a
//! TTL change cannot silently desynchronise from its refresh
//! or poll cadence.

use std::collections::{HashMap, HashSet};

/// Wake priority of a value class, mirroring the observed
/// normal-vs-urgent distinction: presence/membership updates
/// must not wake peers; a first-contact deposit or mailbox
/// arrival may.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValuePriority {
    /// May trigger a wake ping / burst poll on the receiver.
    Urgent,
    /// Normal priority: never wakes a peer by itself.
    Normal,
    /// Background maintenance (revocation-style records).
    Low,
}

/// Every value class Aether publishes to the public DHT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DhtValueClass {
    /// pkarr signed endpoint record (address book for dials).
    EndpointRecord,
    /// BEP 5 rendezvous announce (peer lookup by infohash).
    RendezvousAnnounce,
    /// Signed identity/prekey record for first contact.
    IdentityRecord,
    /// Signed device-membership / revocation record.
    DeviceMembership,
    /// Sealed first-contact deposit in a recipient inbox slot.
    FirstContactDeposit,
    /// Sealed mailbox deposit (offline message copy).
    MailboxDeposit,
    /// Username claim record.
    UsernameClaim,
    /// Volunteer relay capability record.
    RelayCapability,
}

/// Policy for one value class. All durations in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhtValuePolicy {
    pub class: DhtValueClass,
    /// Stable numeric type id (registry-local, never on wire:
    /// BEP 44 has no type field; the slot key already domains
    /// each class).
    pub type_id: u16,
    pub name: &'static str,
    /// How long a published copy stays valid.
    pub ttl_millis: u64,
    /// Owner/keeper republish cadence while online. Always
    /// far below the TTL: BEP 44 copies churn out within
    /// hours regardless of the signed expiry, so refresh is
    /// about keeping live copies, not beating the expiry.
    pub refresh_millis: u64,
    /// `permanent` put emulation: the owner (or deposit
    /// keeper) retains the value and republishes it on
    /// reconnect and on cadence until it is retired, instead
    /// of fire-and-forget.
    pub permanent: bool,
    pub priority: ValuePriority,
    /// Listen-emulation poll cadence, foreground.
    pub poll_foreground_millis: u64,
    /// Listen-emulation poll cadence, background.
    pub poll_background_millis: u64,
    /// Fast poll cadence inside a wake burst window.
    pub poll_burst_millis: u64,
}

const MIN: u64 = 60_000;
const HOUR: u64 = 60 * MIN;
const DAY: u64 = 24 * HOUR;

/// The registry. TTLs are the wire TTLs already enforced by
/// the owning modules; refresh/poll cadences are the cadences
/// already shipped — this table makes them one auditable
/// place instead of scattered literals.
pub const DHT_VALUE_POLICIES: [DhtValuePolicy; 8] = [
    DhtValuePolicy {
        class: DhtValueClass::EndpointRecord,
        type_id: 1,
        name: "endpoint record",
        ttl_millis: HOUR,
        refresh_millis: 15 * MIN,
        permanent: true,
        priority: ValuePriority::Normal,
        poll_foreground_millis: 15_000,
        poll_background_millis: 120_000,
        poll_burst_millis: 4_000,
    },
    DhtValuePolicy {
        class: DhtValueClass::RendezvousAnnounce,
        type_id: 2,
        name: "rendezvous announce",
        ttl_millis: 30 * MIN,
        refresh_millis: 5 * MIN,
        permanent: true,
        priority: ValuePriority::Normal,
        poll_foreground_millis: 15_000,
        poll_background_millis: 120_000,
        poll_burst_millis: 4_000,
    },
    DhtValuePolicy {
        class: DhtValueClass::IdentityRecord,
        type_id: 3,
        name: "identity record",
        ttl_millis: 2 * DAY,
        refresh_millis: 30 * MIN,
        permanent: true,
        priority: ValuePriority::Normal,
        poll_foreground_millis: 15_000,
        poll_background_millis: 120_000,
        poll_burst_millis: 4_000,
    },
    DhtValuePolicy {
        class: DhtValueClass::DeviceMembership,
        type_id: 4,
        name: "device membership",
        ttl_millis: 2 * DAY,
        refresh_millis: 30 * MIN,
        permanent: true,
        priority: ValuePriority::Low,
        poll_foreground_millis: 30 * MIN,
        poll_background_millis: 30 * MIN,
        poll_burst_millis: 30 * MIN,
    },
    DhtValuePolicy {
        class: DhtValueClass::FirstContactDeposit,
        type_id: 5,
        name: "first-contact deposit",
        ttl_millis: 7 * DAY,
        refresh_millis: 5 * MIN,
        permanent: true,
        priority: ValuePriority::Urgent,
        poll_foreground_millis: 15_000,
        poll_background_millis: 120_000,
        poll_burst_millis: 4_000,
    },
    DhtValuePolicy {
        class: DhtValueClass::MailboxDeposit,
        type_id: 6,
        name: "mailbox deposit",
        ttl_millis: 7 * DAY,
        refresh_millis: 30 * MIN,
        permanent: true,
        priority: ValuePriority::Urgent,
        poll_foreground_millis: 4_000,
        poll_background_millis: 30_000,
        poll_burst_millis: 4_000,
    },
    DhtValuePolicy {
        class: DhtValueClass::UsernameClaim,
        type_id: 7,
        name: "username claim",
        ttl_millis: DAY,
        refresh_millis: 30 * MIN,
        permanent: true,
        priority: ValuePriority::Normal,
        poll_foreground_millis: 120_000,
        poll_background_millis: 120_000,
        poll_burst_millis: 120_000,
    },
    DhtValuePolicy {
        class: DhtValueClass::RelayCapability,
        type_id: 8,
        name: "relay capability",
        ttl_millis: HOUR,
        refresh_millis: 5 * MIN,
        permanent: true,
        priority: ValuePriority::Normal,
        poll_foreground_millis: 30_000,
        poll_background_millis: 120_000,
        poll_burst_millis: 10_000,
    },
];

impl DhtValueClass {
    #[must_use]
    pub const fn policy(self) -> &'static DhtValuePolicy {
        let mut i = 0;
        while i < DHT_VALUE_POLICIES.len() {
            if DHT_VALUE_POLICIES[i].class as u8 == self as u8 {
                return &DHT_VALUE_POLICIES[i];
            }
            i += 1;
        }
        &DHT_VALUE_POLICIES[0]
    }
}

impl DhtValuePolicy {
    /// Permanent-put refresh decision: due when never
    /// published (`last_publish_millis == 0`), when the
    /// cadence elapsed, or immediately on reconnect
    /// (`force`, the OpenDHT permanent-put retry) — a failed
    /// or pre-disconnect publish is never silently lost.
    #[must_use]
    pub const fn refresh_due(
        &self,
        last_publish_millis: u64,
        now_millis: u64,
        force: bool,
    ) -> bool {
        force
            || last_publish_millis == 0
            || now_millis.saturating_sub(last_publish_millis) >= self.refresh_millis
    }

    /// Listen-emulation cadence: burst wins while its window
    /// is live, else foreground/background.
    #[must_use]
    pub const fn poll_interval_millis(
        &self,
        foreground: bool,
        now_millis: u64,
        burst_until_millis: u64,
    ) -> u64 {
        if now_millis < burst_until_millis {
            self.poll_burst_millis
        } else if foreground {
            self.poll_foreground_millis
        } else {
            self.poll_background_millis
        }
    }

    /// Whether this class may wake a peer / open a burst.
    #[must_use]
    pub const fn may_wake(&self) -> bool {
        matches!(self.priority, ValuePriority::Urgent)
    }
}

/// Freshness of a fetched value against its signed expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueFreshness {
    Fresh,
    /// Inside the last refresh interval before expiry: usable,
    /// but the owner should already have republished; a fetch
    /// seeing only this copy should re-poll sooner.
    ExpiringSoon,
    Expired,
}

#[must_use]
pub const fn freshness(
    policy: &DhtValuePolicy,
    expires_millis: u64,
    now_millis: u64,
) -> ValueFreshness {
    if now_millis >= expires_millis {
        ValueFreshness::Expired
    } else if expires_millis - now_millis <= policy.refresh_millis {
        ValueFreshness::ExpiringSoon
    } else {
        ValueFreshness::Fresh
    }
}

/// Expiry-aware listen emulation: reference-count live value
/// ids per owner, exactly the semantics a `listen` callback
/// with an `expired` flag needs — an owner is present while
/// at least one of its values is alive, and only the last
/// expiry reports it gone. Poll-based callers feed each
/// round's observed set; the tracker diffs it into
/// appeared/expired owner changes (a value missing from a
/// *complete* round counts as expired; callers must not feed
/// partial rounds as complete).
#[derive(Debug, Default)]
pub struct ValueSetTracker {
    live: HashMap<String, HashSet<u64>>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ValueSetChanges {
    pub appeared: Vec<String>,
    pub expired: Vec<String>,
}

impl ValueSetTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one complete observed round: `(owner, value_id)`
    /// pairs currently alive. Returns owner-level changes.
    pub fn observe_complete_round(&mut self, observed: &[(String, u64)]) -> ValueSetChanges {
        let mut next: HashMap<String, HashSet<u64>> = HashMap::new();
        for (owner, value_id) in observed {
            next.entry(owner.clone()).or_default().insert(*value_id);
        }
        let mut changes = ValueSetChanges::default();
        for owner in next.keys() {
            if !self.live.contains_key(owner) {
                changes.appeared.push(owner.clone());
            }
        }
        for owner in self.live.keys() {
            if !next.contains_key(owner) {
                changes.expired.push(owner.clone());
            }
        }
        changes.appeared.sort();
        changes.expired.sort();
        self.live = next;
        changes
    }

    /// Feed an explicit expiry event for one value id (the
    /// `expired=true` listen callback): owner expires only
    /// when its last live value goes.
    pub fn observe_expiry(&mut self, owner: &str, value_id: u64) -> bool {
        let Some(ids) = self.live.get_mut(owner) else {
            return false;
        };
        ids.remove(&value_id);
        if ids.is_empty() {
            self.live.remove(owner);
            true
        } else {
            false
        }
    }

    #[must_use]
    pub fn is_present(&self, owner: &str) -> bool {
        self.live.get(owner).is_some_and(|ids| !ids.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_consistent() {
        let mut ids = HashSet::new();
        for policy in &DHT_VALUE_POLICIES {
            assert!(ids.insert(policy.type_id), "duplicate type id");
            assert!(policy.refresh_millis < policy.ttl_millis);
            assert!(policy.poll_burst_millis <= policy.poll_foreground_millis);
            assert!(policy.poll_foreground_millis <= policy.poll_background_millis);
            assert_eq!(policy.class.policy().type_id, policy.type_id);
        }
    }

    #[test]
    fn permanent_refresh_never_loses_a_publish() {
        let policy = DhtValueClass::IdentityRecord.policy();
        assert!(policy.refresh_due(0, 1_000, false), "never published");
        assert!(!policy.refresh_due(1_000, 2_000, false), "just published");
        assert!(policy.refresh_due(1_000, 2_000, true), "reconnect retry");
        assert!(policy.refresh_due(1_000, 1_000 + policy.refresh_millis, false));
    }

    #[test]
    fn only_urgent_classes_wake() {
        assert!(DhtValueClass::FirstContactDeposit.policy().may_wake());
        assert!(DhtValueClass::MailboxDeposit.policy().may_wake());
        assert!(!DhtValueClass::IdentityRecord.policy().may_wake());
        assert!(!DhtValueClass::DeviceMembership.policy().may_wake());
    }

    #[test]
    fn freshness_boundaries() {
        let policy = DhtValueClass::IdentityRecord.policy();
        let expires = 10 * DAY;
        assert_eq!(freshness(policy, expires, 0), ValueFreshness::Fresh);
        assert_eq!(
            freshness(policy, expires, expires - policy.refresh_millis),
            ValueFreshness::ExpiringSoon
        );
        assert_eq!(freshness(policy, expires, expires), ValueFreshness::Expired);
    }

    #[test]
    fn expiry_refcount_keeps_owner_present() {
        let mut tracker = ValueSetTracker::new();
        let changes = tracker.observe_complete_round(&[
            ("peer-a".to_owned(), 1),
            ("peer-a".to_owned(), 2),
            ("peer-b".to_owned(), 3),
        ]);
        assert_eq!(changes.appeared, ["peer-a", "peer-b"]);
        // One of peer-a's two copies expires: still present.
        assert!(!tracker.observe_expiry("peer-a", 1));
        assert!(tracker.is_present("peer-a"));
        // Last copy expires: gone.
        assert!(tracker.observe_expiry("peer-a", 2));
        assert!(!tracker.is_present("peer-a"));
        // Complete round without peer-b: expired change.
        let changes = tracker.observe_complete_round(&[]);
        assert_eq!(changes.expired, ["peer-b"]);
    }
}
