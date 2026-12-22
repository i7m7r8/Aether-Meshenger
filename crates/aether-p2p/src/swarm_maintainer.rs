//! Stateful swarm connection maintainer (pure Rust, no sockets).
//!
//! [`crate::swarm_topology`] decides *who* a member should be
//! connected to; this module is the missing state machine that
//! keeps a live swarm at that topology under churn, informed
//! by how mature swarm messengers structure the problem
//! (clean-room: concepts only, original code):
//!
//! - **K-bucket routing view.** Known members are bucketed by
//!   the position of the first differing bit between our id
//!   and theirs (the Kademlia-family bucket index). Each
//!   bucket keeps a small connected target, so connections
//!   spread across the id space instead of clustering on
//!   whoever happened to be online first — that spread is
//!   what makes next-hop forwarding converge in O(log n).
//! - **Mobile members are notify-only.** A phone on a metered
//!   link should not hold swarm connections for everyone
//!   else; it is gossiped about, woken by push when needed,
//!   and dials out itself. Mobile members therefore never
//!   count toward a bucket's connected target and are never
//!   in a dial plan — but they are tracked so a sender knows
//!   who to wake.
//! - **Gossip FIND/FOUND.** Connected neighbours periodically
//!   exchange "who do you know near X" queries; answers merge
//!   into the known set (bounded, self/mobile filtered), so
//!   the routing view heals after partitions without any
//!   directory server.
//! - **Dial backoff per member.** A member whose dial keeps
//!   failing is retried with exponential backoff instead of
//!   being hammered every maintenance tick, and a success
//!   clears the penalty. Dead members age out of the known
//!   set so buckets refill with live ones.
//! - **Maintenance plan, dials before drops.** Each tick
//!   produces an explicit plan the caller executes against
//!   real sockets; this module owns no I/O, timers or tasks,
//!   so it is fully unit-testable and cannot leak connections.
//!
//! Bounds are physical anti-DoS limits (known-set size,
//! gossip answer size, backoff ceiling), not product caps:
//! group size itself is unlimited.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::swarm_topology::{MemberId, xor_distance};

/// Connected target per k-bucket. Two live links per region
/// of the id space survive one simultaneous departure.
pub const BUCKET_CONNECTED_TARGET: usize = 2;
/// Most known members tracked (routing view bound).
pub const MAX_KNOWN_MEMBERS: usize = 4096;
/// Most ids in one gossip answer.
pub const MAX_GOSSIP_ANSWER: usize = 128;
/// First dial-retry delay after a failure.
pub const DIAL_BACKOFF_BASE_MILLIS: u64 = 5_000;
/// Dial-retry delay ceiling.
pub const DIAL_BACKOFF_MAX_MILLIS: u64 = 15 * 60 * 1_000;
/// Known member not seen for this long ages out.
pub const KNOWN_MEMBER_TTL_MILLIS: u64 = 24 * 60 * 60 * 1_000;

/// K-bucket index of `member` relative to `me`: position of
/// the first differing bit, 0 (farthest half) ..= 255
/// (nearest). `None` for ourselves.
#[must_use]
pub fn bucket_index(me: &MemberId, member: &MemberId) -> Option<usize> {
    let distance = xor_distance(me, member);
    for (byte_index, byte) in distance.iter().enumerate() {
        if *byte != 0 {
            return Some(
                byte_index * 8 + usize::try_from(byte.leading_zeros()).unwrap_or(usize::MAX),
            );
        }
    }
    None
}

/// Gossip wire messages, carried over an existing swarm
/// connection. Bounded on receipt by [`SwarmGossip::validate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "swarm_gossip", rename_all = "snake_case")]
pub enum SwarmGossip {
    /// "Who do you know closest to `target`?"
    Find {
        /// Id-space point being explored.
        target: MemberId,
        /// How many ids are wanted.
        count: u16,
    },
    /// Answer to a find: closest known ids + which of them
    /// are mobile (notify-only).
    Found {
        /// Closest known member ids.
        members: Vec<MemberId>,
        /// Subset of `members` that are mobile.
        mobile: Vec<MemberId>,
    },
}

impl SwarmGossip {
    /// Bound-check a received gossip message.
    ///
    /// # Errors
    /// [`SwarmError::GossipTooLarge`] beyond the bounds.
    pub fn validate(&self) -> Result<(), SwarmError> {
        let too_large = match self {
            Self::Find { count, .. } => usize::from(*count) > MAX_GOSSIP_ANSWER,
            Self::Found { members, mobile } => {
                members.len() > MAX_GOSSIP_ANSWER || mobile.len() > members.len()
            }
        };
        if too_large {
            Err(SwarmError::GossipTooLarge)
        } else {
            Ok(())
        }
    }
}

/// Why a swarm input was rejected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SwarmError {
    /// Gossip message beyond anti-DoS bounds.
    #[error("swarm gossip message too large")]
    GossipTooLarge,
}

#[derive(Clone, Debug)]
struct MemberState {
    mobile: bool,
    connected: bool,
    last_seen_millis: u64,
    dial_failures: u32,
    next_dial_millis: u64,
}

/// One maintenance tick's instructions for the caller.
/// Execute dials first, then drops.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaintainPlan {
    /// Members to dial now (bucket under target, backoff due).
    pub dial: Vec<MemberId>,
    /// Connected members to drop (mobile now, or bucket
    /// over target with closer replacements connected).
    pub drop: Vec<MemberId>,
    /// Mobile members to wake via push for pending traffic.
    pub notify_mobile: Vec<MemberId>,
}

impl MaintainPlan {
    /// True when the swarm needs no action this tick.
    #[must_use]
    pub fn is_settled(&self) -> bool {
        self.dial.is_empty() && self.drop.is_empty() && self.notify_mobile.is_empty()
    }
}

/// Live swarm routing/connection state for one group.
#[derive(Clone, Debug)]
pub struct SwarmMaintainer {
    me: MemberId,
    members: HashMap<MemberId, MemberState>,
}

impl SwarmMaintainer {
    /// Empty maintainer for our own member id.
    #[must_use]
    pub fn new(me: MemberId) -> Self {
        Self {
            me,
            members: HashMap::new(),
        }
    }

    /// Our member id.
    #[must_use]
    pub fn me(&self) -> MemberId {
        self.me
    }

    /// Learn (or refresh) a member. `mobile` members are
    /// tracked for wake-up but never dialed. Returns false
    /// when the known-set bound refuses a *new* member
    /// (refreshes always succeed).
    pub fn learn(&mut self, member: MemberId, mobile: bool, now_millis: u64) -> bool {
        if member == self.me {
            return false;
        }
        match self.members.get_mut(&member) {
            Some(state) => {
                state.mobile = mobile;
                state.last_seen_millis = now_millis;
                if mobile {
                    state.connected = false;
                }
                true
            }
            None => {
                if self.members.len() >= MAX_KNOWN_MEMBERS {
                    return false;
                }
                self.members.insert(
                    member,
                    MemberState {
                        mobile,
                        connected: false,
                        last_seen_millis: now_millis,
                        dial_failures: 0,
                        next_dial_millis: 0,
                    },
                );
                true
            }
        }
    }

    /// Mark a member connected (dial succeeded / inbound
    /// accepted). Clears dial backoff.
    pub fn mark_connected(&mut self, member: MemberId, now_millis: u64) {
        if self.learn(member, false, now_millis)
            && let Some(state) = self.members.get_mut(&member)
        {
            state.connected = true;
            state.dial_failures = 0;
            state.next_dial_millis = 0;
        }
    }

    /// Mark a member disconnected. When `dial_failed`, arm
    /// exponential backoff before the next attempt.
    pub fn mark_disconnected(&mut self, member: &MemberId, dial_failed: bool, now_millis: u64) {
        if let Some(state) = self.members.get_mut(member) {
            state.connected = false;
            if dial_failed {
                state.dial_failures = state.dial_failures.saturating_add(1);
                let shift = state.dial_failures.saturating_sub(1).min(20);
                let delay = DIAL_BACKOFF_BASE_MILLIS
                    .saturating_mul(1u64 << shift)
                    .min(DIAL_BACKOFF_MAX_MILLIS);
                state.next_dial_millis = now_millis.saturating_add(delay);
            }
        }
    }

    /// Forget a member entirely (left / banned / removed).
    pub fn forget(&mut self, member: &MemberId) {
        self.members.remove(member);
    }

    /// Currently connected member ids.
    #[must_use]
    pub fn connected(&self) -> Vec<MemberId> {
        self.members
            .iter()
            .filter(|(_, s)| s.connected)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Known mobile (notify-only) member ids.
    #[must_use]
    pub fn mobile_members(&self) -> Vec<MemberId> {
        self.members
            .iter()
            .filter(|(_, s)| s.mobile)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Answer a gossip find from our routing view: closest
    /// known ids to `target`, mobile subset flagged.
    #[must_use]
    pub fn answer_find(&self, target: &MemberId, count: usize) -> SwarmGossip {
        let mut ids: Vec<MemberId> = self.members.keys().copied().collect();
        ids.push(self.me);
        ids.sort_by_key(|id| xor_distance(id, target));
        ids.truncate(count.min(MAX_GOSSIP_ANSWER));
        let mobile = ids
            .iter()
            .filter(|id| self.members.get(*id).is_some_and(|s| s.mobile))
            .copied()
            .collect();
        SwarmGossip::Found {
            members: ids,
            mobile,
        }
    }

    /// Merge a gossip answer into the routing view.
    /// Returns how many *new* members were learned.
    ///
    /// # Errors
    /// [`SwarmError::GossipTooLarge`] on an unbounded answer.
    pub fn merge_found(
        &mut self,
        gossip: &SwarmGossip,
        now_millis: u64,
    ) -> Result<usize, SwarmError> {
        gossip.validate()?;
        let SwarmGossip::Found { members, mobile } = gossip else {
            return Ok(0);
        };
        let mobile_set: BTreeSet<MemberId> = mobile.iter().copied().collect();
        let mut learned = 0;
        for member in members {
            let is_new = !self.members.contains_key(member);
            if self.learn(*member, mobile_set.contains(member), now_millis) && is_new {
                learned += 1;
            }
        }
        Ok(learned)
    }

    /// Compute this tick's plan: refill under-target buckets
    /// with the closest due non-mobile candidates, drop
    /// mobile/over-target connections, age out stale known
    /// members, and list mobile members to wake when
    /// `has_pending_traffic`.
    pub fn maintain(&mut self, now_millis: u64, has_pending_traffic: bool) -> MaintainPlan {
        // Age out stale, unconnected known members.
        self.members.retain(|_, s| {
            s.connected || now_millis.saturating_sub(s.last_seen_millis) <= KNOWN_MEMBER_TTL_MILLIS
        });

        // Bucket -> connected members.
        let mut buckets: BTreeMap<usize, Vec<MemberId>> = BTreeMap::new();
        for (id, state) in &self.members {
            if state.connected
                && let Some(bucket) = bucket_index(&self.me, id)
            {
                buckets.entry(bucket).or_default().push(*id);
            }
        }

        let mut plan = MaintainPlan::default();

        // Drops: mobile-but-connected (defensive; learn()
        // already clears) and over-target buckets keep the
        // closest BUCKET_CONNECTED_TARGET.
        for connected in buckets.values() {
            let mut connected = connected.clone();
            connected.sort_by_key(|id| xor_distance(&self.me, id));
            for extra in connected.iter().skip(BUCKET_CONNECTED_TARGET) {
                plan.drop.push(*extra);
            }
        }
        for (id, state) in &self.members {
            if state.connected && state.mobile && !plan.drop.contains(id) {
                plan.drop.push(*id);
            }
        }

        // Dials: per bucket below target, closest due
        // non-mobile candidates first.
        let mut candidates: Vec<MemberId> = self
            .members
            .iter()
            .filter(|(_, s)| !s.connected && !s.mobile && s.next_dial_millis <= now_millis)
            .map(|(id, _)| *id)
            .collect();
        candidates.sort_by_key(|id| xor_distance(&self.me, id));
        let mut planned_per_bucket: HashMap<usize, usize> = HashMap::new();
        for candidate in candidates {
            let Some(bucket) = bucket_index(&self.me, &candidate) else {
                continue;
            };
            let connected_here = buckets.get(&bucket).map_or(0, Vec::len);
            let planned_here = planned_per_bucket.get(&bucket).copied().unwrap_or(0);
            if connected_here + planned_here < BUCKET_CONNECTED_TARGET {
                plan.dial.push(candidate);
                *planned_per_bucket.entry(bucket).or_default() += 1;
            }
        }

        if has_pending_traffic {
            plan.notify_mobile = self.mobile_members();
        }
        plan
    }

    /// True when at least one non-mobile neighbour is
    /// connected (we can reach the swarm without waking
    /// anyone).
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.members.values().any(|s| s.connected && !s.mobile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(first: u8) -> MemberId {
        let mut out = [0u8; 32];
        out[0] = first;
        out
    }

    #[test]
    fn bucket_index_spreads_by_first_differing_bit() {
        let me = id(0);
        assert_eq!(bucket_index(&me, &me), None);
        // 0x80 differs in bit 0: farthest bucket.
        assert_eq!(bucket_index(&me, &id(0x80)), Some(0));
        // 0x01 differs in bit 7.
        assert_eq!(bucket_index(&me, &id(0x01)), Some(7));
    }

    #[test]
    fn maintain_dials_per_bucket_and_never_mobile() {
        let me = id(0);
        let mut swarm = SwarmMaintainer::new(me);
        // Three in farthest bucket, one mobile, one near.
        for first in [0x80, 0x81, 0x82] {
            swarm.learn(id(first), false, 0);
        }
        swarm.learn(id(0x83), true, 0);
        swarm.learn(id(0x01), false, 0);
        let plan = swarm.maintain(0, true);
        // Bucket 0 target 2 + near bucket 1 = 3 dials, mobile excluded.
        assert_eq!(plan.dial.len(), 3);
        assert!(!plan.dial.contains(&id(0x83)));
        assert_eq!(plan.notify_mobile, vec![id(0x83)]);
    }

    #[test]
    fn dial_failure_backs_off_then_recovers() {
        let me = id(0);
        let mut swarm = SwarmMaintainer::new(me);
        swarm.learn(id(0x80), false, 0);
        swarm.mark_disconnected(&id(0x80), true, 0);
        assert!(swarm.maintain(1_000, false).dial.is_empty());
        assert_eq!(swarm.maintain(5_000, false).dial, vec![id(0x80)]);
        swarm.mark_connected(id(0x80), 5_000);
        assert!(swarm.is_connected());
        assert!(swarm.maintain(5_000, false).is_settled());
    }

    #[test]
    fn gossip_round_trip_learns_members() {
        let mut a = SwarmMaintainer::new(id(0));
        a.learn(id(0x80), false, 0);
        a.learn(id(0x40), true, 0);
        let answer = a.answer_find(&id(0xFF), 128);
        let mut b = SwarmMaintainer::new(id(0xFF));
        let learned = b.merge_found(&answer, 0).unwrap();
        assert_eq!(learned, 3); // a itself + two known
        assert_eq!(b.mobile_members(), vec![id(0x40)]);
        let plan = b.maintain(0, false);
        assert!(!plan.dial.contains(&id(0x40)));
    }

    #[test]
    fn stale_known_members_age_out() {
        let mut swarm = SwarmMaintainer::new(id(0));
        swarm.learn(id(0x80), false, 0);
        let plan = swarm.maintain(KNOWN_MEMBER_TTL_MILLIS + 1, false);
        assert!(plan.dial.is_empty());
    }
}
