//! Partial-mesh swarm topology for group conversations.
//!
//! # Why this exists
//!
//! A group where every member dials every other member is
//! O(n²) connections and collapses on phones; a group where
//! everyone dials one member is a server in all but name and
//! dies with that member. Mature swarm messengers sit in
//! between: each member keeps a *bounded* set of direct
//! connections chosen deterministically, and traffic for a
//! member you are not directly connected to is forwarded
//! hop-by-hop toward it, with the mesh repairing itself as
//! members join, leave and churn.
//!
//! Aether's group traffic previously had no topology layer:
//! sender-key frames went direct-or-mailbox per member, so a
//! large group meant either a dial storm or mailbox latency
//! for everyone. This module is the missing pure decision
//! layer (no sockets, no timers):
//!
//! - **Deterministic neighbour selection.** Given the member
//!   set, every member computes the same desired neighbour
//!   set for itself: the `degree` members closest to it by
//!   XOR distance over member ids, plus the members for
//!   whom it is among *their* closest (so links are mutual
//!   and no member is orphaned by asymmetry). Same input,
//!   same output, on every phone — no coordination traffic.
//! - **Next-hop routing.** To reach a target member, forward
//!   to the connected neighbour closest (XOR) to the target;
//!   if that is ourselves, deliver locally. XOR closeness
//!   strictly decreases each hop over a consistent member
//!   set, so forwarding terminates; a hop cap bounds damage
//!   from inconsistent views during churn.
//! - **Churn repair plan.** Diff desired vs actual
//!   connections into dial / keep / drop lists, dials first,
//!   so a repair never disconnects before its replacement
//!   exists.
//! - **Bootstrap set.** A joining member needs only a few
//!   well-spread entry points, not the whole roster: pick
//!   members spread across the id space so one dead entry
//!   point does not strand the join.
//!
//! Degree is adaptive, not capped by policy: small groups
//! are full mesh (degree ≥ members-1), large groups settle
//! at a phone-sustainable degree. The bound is physical
//! (sockets, battery), stated honestly, and the caller may
//! raise it on desktop / unmetered links.
//!
//! Clean-room note: partial-mesh neighbour selection and
//! XOR next-hop forwarding are the public Kademlia-family
//! concepts, written here from scratch. No third-party
//! messenger code was copied.

use std::collections::BTreeSet;

/// Default direct-connection degree for a phone member.
/// Groups at or below `degree + 1` members are full mesh.
pub const DEFAULT_SWARM_DEGREE: usize = 8;
/// Hard ceiling a caller may request (desktop / unmetered).
/// A physical socket bound, not a product cap: beyond this
/// a phone radio spends more time maintaining links than
/// carrying traffic.
pub const MAX_SWARM_DEGREE: usize = 64;
/// Forwarding hop cap. With XOR-decreasing hops over a
/// consistent view, real paths are O(log n); the cap only
/// bounds loops from inconsistent views during churn.
pub const MAX_FORWARD_HOPS: u8 = 16;

/// A group member id: 32-byte hash of the member identity.
/// Fixed size so XOR distance is total and comparable.
pub type MemberId = [u8; 32];

/// XOR distance between two member ids, big-endian so
/// lexicographic comparison of the result is numeric order.
#[must_use]
pub fn xor_distance(a: &MemberId, b: &MemberId) -> MemberId {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Members sorted by XOR distance from `from`, closest
/// first, excluding `from` itself. Ties (identical ids)
/// collapse: the input is treated as a set.
#[must_use]
pub fn closest_members(from: &MemberId, members: &[MemberId]) -> Vec<MemberId> {
    let mut unique: Vec<MemberId> = members
        .iter()
        .copied()
        .filter(|m| m != from)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    unique.sort_by_key(|m| xor_distance(from, m));
    unique
}

/// Desired direct neighbours for `me` within `members`.
///
/// The set is the union of (a) my `degree` closest members
/// and (b) every member whose own `degree` closest set
/// contains me. (b) is what makes links mutual and keeps a
/// member whose id sits in a sparse region connected even
/// when nobody's closest-set would otherwise include it.
/// The union can exceed `degree` in sparse regions — that
/// is the price of no orphans, and it is bounded by the
/// member count.
#[must_use]
pub fn desired_neighbours(
    me: &MemberId,
    members: &[MemberId],
    degree: usize,
) -> BTreeSet<MemberId> {
    let degree = degree.clamp(1, MAX_SWARM_DEGREE);
    let mut desired: BTreeSet<MemberId> = closest_members(me, members)
        .into_iter()
        .take(degree)
        .collect();
    for member in members.iter().filter(|m| *m != me) {
        let theirs = closest_members(member, members);
        if theirs.iter().take(degree).any(|m| m == me) {
            desired.insert(*member);
        }
    }
    desired
}

/// Where a frame for `target` goes next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextHop {
    /// Target is us: deliver locally.
    Local,
    /// Forward to this connected neighbour.
    Forward(MemberId),
    /// No connected neighbour is closer than us and the
    /// target is not us: our view is stale or the target
    /// left. Caller falls back to mailbox / re-bootstrap,
    /// never loops.
    Unreachable,
}

/// Next hop toward `target` given our currently connected
/// neighbours. Picks the neighbour with the smallest XOR
/// distance to the target, provided it is strictly closer
/// than we are — the strict decrease is the loop-freedom
/// invariant.
#[must_use]
pub fn next_hop(me: &MemberId, connected: &[MemberId], target: &MemberId) -> NextHop {
    if target == me {
        return NextHop::Local;
    }
    let my_distance = xor_distance(me, target);
    let best = connected
        .iter()
        .filter(|n| *n != me)
        .min_by_key(|n| xor_distance(n, target));
    match best {
        Some(neighbour) if xor_distance(neighbour, target) < my_distance => {
            NextHop::Forward(*neighbour)
        }
        _ => NextHop::Unreachable,
    }
}

/// A churn-repair plan: what to dial, keep and drop to move
/// from the actual connection set to the desired set.
/// Dials are listed before drops are applied by the caller;
/// applying drops first would partition the mesh during
/// repair.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepairPlan {
    /// Neighbours to connect to, closest first.
    pub dial: Vec<MemberId>,
    /// Neighbours already connected and still desired.
    pub keep: Vec<MemberId>,
    /// Neighbours to disconnect (no longer desired, or no
    /// longer members).
    pub drop: Vec<MemberId>,
}

impl RepairPlan {
    /// True when the mesh already matches the desired set.
    #[must_use]
    pub fn is_settled(&self) -> bool {
        self.dial.is_empty() && self.drop.is_empty()
    }
}

/// Diff desired vs actual into a [`RepairPlan`].
#[must_use]
pub fn repair_plan(
    me: &MemberId,
    members: &[MemberId],
    connected: &[MemberId],
    degree: usize,
) -> RepairPlan {
    let desired = desired_neighbours(me, members, degree);
    let actual: BTreeSet<MemberId> = connected.iter().copied().filter(|m| m != me).collect();
    let mut dial: Vec<MemberId> = desired.difference(&actual).copied().collect();
    dial.sort_by_key(|m| xor_distance(me, m));
    let keep: Vec<MemberId> = desired.intersection(&actual).copied().collect();
    let drop: Vec<MemberId> = actual.difference(&desired).copied().collect();
    RepairPlan { dial, keep, drop }
}

/// Bootstrap entry points for a joining member: up to
/// `count` members spread across the id space (farthest-
/// point sampling from the joiner's own id), so the join
/// survives any single entry point being offline and the
/// joiner learns the roster from several regions at once.
#[must_use]
pub fn bootstrap_set(me: &MemberId, members: &[MemberId], count: usize) -> Vec<MemberId> {
    let mut pool: Vec<MemberId> = members
        .iter()
        .copied()
        .filter(|m| m != me)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut chosen: Vec<MemberId> = Vec::new();
    while chosen.len() < count && !pool.is_empty() {
        // Farthest from everything chosen so far (and from
        // us for the first pick): maximum spread.
        let next = pool
            .iter()
            .max_by_key(|candidate| {
                let mut nearest = xor_distance(me, candidate);
                for picked in &chosen {
                    nearest = nearest.min(xor_distance(picked, candidate));
                }
                nearest
            })
            .copied();
        let Some(next) = next else { break };
        pool.retain(|m| *m != next);
        chosen.push(next);
    }
    chosen
}

/// Estimated worst-case hop count for a group of `members`
/// at `degree`: logarithmic, the reason partial mesh scales
/// where full mesh does not. Used for honest UI copy and
/// for sizing the forwarding hop cap check.
#[must_use]
pub fn estimated_max_hops(members: usize, degree: usize) -> u8 {
    if members <= degree.saturating_add(1) {
        return 1;
    }
    let mut hops = 1u8;
    let mut reach = degree.max(1);
    while reach < members && hops < MAX_FORWARD_HOPS {
        reach = reach.saturating_mul(degree.max(2));
        hops += 1;
    }
    hops
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(byte: u8) -> MemberId {
        let mut id = [0u8; 32];
        id[0] = byte;
        id
    }

    fn roster(n: u8) -> Vec<MemberId> {
        (0..n).map(|i| member(i.wrapping_mul(37))).collect()
    }

    #[test]
    fn small_group_is_full_mesh() {
        let members = roster(5);
        let desired = desired_neighbours(&members[0], &members, DEFAULT_SWARM_DEGREE);
        assert_eq!(desired.len(), 4);
    }

    #[test]
    fn neighbour_links_are_mutual() {
        let members = roster(40);
        for me in &members {
            for neighbour in desired_neighbours(me, &members, 4) {
                assert!(
                    desired_neighbours(&neighbour, &members, 4).contains(me),
                    "link must be mutual"
                );
            }
        }
    }

    #[test]
    fn degree_bounds_outbound_choice() {
        let members = roster(100);
        let desired = desired_neighbours(&members[0], &members, 4);
        // Union with inbound-closest can exceed degree, but
        // never approaches full mesh.
        assert!(desired.len() < 40);
        assert!(desired.len() >= 4);
    }

    #[test]
    fn next_hop_decreases_distance() {
        let members = roster(40);
        let me = members[0];
        let target = members[39];
        let connected: Vec<MemberId> = desired_neighbours(&me, &members, 4).into_iter().collect();
        match next_hop(&me, &connected, &target) {
            NextHop::Forward(next) => {
                assert!(xor_distance(&next, &target) < xor_distance(&me, &target));
            }
            other => panic!("expected forward, got {other:?}"),
        }
        assert_eq!(next_hop(&me, &connected, &me), NextHop::Local);
        assert_eq!(next_hop(&me, &[], &target), NextHop::Unreachable);
    }

    #[test]
    fn forwarding_terminates_over_consistent_view() {
        let members = roster(64);
        let target = members[63];
        let mut current = members[0];
        for _ in 0..MAX_FORWARD_HOPS {
            if current == target {
                return;
            }
            let connected: Vec<MemberId> = desired_neighbours(&current, &members, 4)
                .into_iter()
                .collect();
            match next_hop(&current, &connected, &target) {
                NextHop::Forward(next) => current = next,
                NextHop::Local => return,
                NextHop::Unreachable => panic!("stuck at {current:?}"),
            }
        }
        panic!("did not reach target within hop cap");
    }

    #[test]
    fn repair_plan_dials_before_drops() {
        let members = roster(20);
        let me = members[0];
        let desired = desired_neighbours(&me, &members, 4);
        let stale = member(250);
        let connected: Vec<MemberId> = desired.iter().copied().skip(1).chain([stale]).collect();
        let plan = repair_plan(&me, &members, &connected, 4);
        assert_eq!(plan.dial.len(), 1);
        assert_eq!(plan.drop, vec![stale]);
        assert!(!plan.is_settled());
        let settled = repair_plan(&me, &members, &desired.into_iter().collect::<Vec<_>>(), 4);
        assert!(settled.is_settled());
    }

    #[test]
    fn bootstrap_set_spreads_across_id_space() {
        let members = roster(50);
        let me = member(1);
        let boot = bootstrap_set(&me, &members, 4);
        assert_eq!(boot.len(), 4);
        let unique: BTreeSet<_> = boot.iter().collect();
        assert_eq!(unique.len(), 4);
    }

    #[test]
    fn hop_estimate_is_logarithmic() {
        assert_eq!(estimated_max_hops(5, 8), 1);
        assert!(estimated_max_hops(10_000, 8) <= 6);
        assert!(estimated_max_hops(1_000_000, 8) <= MAX_FORWARD_HOPS);
    }
}
