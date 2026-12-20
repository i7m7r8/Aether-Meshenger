//! SFU-like peer relay tree for group calls (no server, no
//! participant cap).
//!
//! Full mesh costs every phone `n-1` uploads, which is why
//! mesh calls used to be capped at a handful of people. A
//! relay tree removes the cap instead of raising it: the
//! roster is arranged into a deterministic tree rooted at
//! the host, each participant keeps peer connections only
//! to its tree neighbours (parent + children), and every
//! stream is forwarded along tree edges — each edge carries
//! a stream once, so a phone's *leg count* is bounded by
//! its own fan-out, independent of how many people join.
//! Upload bytes are not: an internal node forwards every
//! joined source to most neighbours, so its stream-copy
//! count (see [`RelayTree::stream_copies`]) grows with the
//! number of joined sources. Depth grows logarithmically,
//! and quality (the encode rung, see `mesh_budget`, which
//! budgets per stream copy) adapts down as copies multiply
//! instead of anyone being turned away — at very large
//! rosters that honestly means audio-only, then over
//! budget, never a rung the uplink cannot carry.
//!
//! This module is the deterministic topology core: given
//! the roster and each node's relay capacity it computes
//! the same tree on every phone (no negotiation, no
//! server), the forwarding targets for a stream arriving
//! from a neighbour, and the edge diff when the roster
//! changes (join/leave repair). Repair is *stable*: the
//! tree is a consistent-hash slot claim (see
//! [`RelayTree::build`]), so one join/leave reparents
//! only O(fan-out) participants instead of reshuffling
//! the breadth-first order — the previous BFS fill
//! reparented ~2/3 of a 1,000-person call when one early
//! relay left, tearing down hundreds of live legs at
//! once. Forwarding itself is
//! packet copy between the neighbour legs — no decode, no
//! re-encode — exactly what an SFU does, spread over the
//! participants. Nodes that cannot or will not relay
//! (metered link, low battery, user opt-out) are placed as
//! leaves; they still receive everything.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

/// Default per-node fan-out when uplink is unmeasured:
/// enough branching for logarithmic depth, small enough
/// for a phone uplink at the adaptive rung.
pub const DEFAULT_RELAY_FANOUT: usize = 3;
/// Minimum fan-out for a relaying node. Two children per
/// node already gives logarithmic depth for any roster
/// size; the encode rung drops to fit the uplink rather
/// than the roster being capped.
pub const MIN_RELAY_FANOUT: usize = 2;
/// Maximum children one phone forwards to, however fast
/// its uplink: bounds per-phone upload and leg count.
/// This bounds degree, never participants — depth absorbs
/// growth.
pub const MAX_RELAY_FANOUT: usize = 8;
/// Largest peer id placed in the tree. The source tag
/// ([`tag_payload`]) length-prefixes the id with one byte,
/// so a longer id could never be tagged or forwarded;
/// placing it anyway would create a node whose media is
/// silently dropped (or, worse, sent untagged and
/// misattributed to the leg peer). Capacities with empty
/// or longer ids are ignored, never cloned into the tree
/// maps — an anti-DoS bound on per-source allocation.
pub const MAX_RELAY_PEER_ID_BYTES: usize = 255;

/// Whether `peer_id` can be a tree node / relay source.
#[must_use]
pub fn valid_relay_peer_id(peer_id: &str) -> bool {
    !peer_id.is_empty() && peer_id.len() <= MAX_RELAY_PEER_ID_BYTES
}

/// What one participant can contribute as a relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayCapacity {
    /// Peer id.
    pub peer_id: String,
    /// Measured uplink in bit/s, if known.
    pub uplink_bps: Option<u64>,
    /// Whether this node may forward for others (false on
    /// metered links, low battery, or user opt-out; such
    /// nodes become leaves).
    pub relay_willing: bool,
}

impl RelayCapacity {
    /// Capacity with defaults (unmeasured uplink, willing).
    #[must_use]
    pub fn new(peer_id: &str) -> Self {
        Self {
            peer_id: peer_id.to_string(),
            uplink_bps: None,
            relay_willing: true,
        }
    }

    /// Children this node can forward one stream to at
    /// `stream_bps`: uplink divided by stream cost, clamped
    /// to `[MIN_RELAY_FANOUT, MAX_RELAY_FANOUT]` for willing
    /// nodes (quality adapts down to fit the minimum), 0
    /// for unwilling nodes.
    #[must_use]
    pub fn fanout(&self, stream_bps: u64) -> usize {
        if !self.relay_willing {
            return 0;
        }
        match self.uplink_bps {
            Some(uplink) if stream_bps > 0 => {
                let affordable = usize::try_from(uplink / stream_bps).unwrap_or(usize::MAX);
                affordable.clamp(MIN_RELAY_FANOUT, MAX_RELAY_FANOUT)
            }
            None | Some(_) => DEFAULT_RELAY_FANOUT,
        }
    }
}

/// Edge diff between two relay trees: `(added, removed)`,
/// each edge a `(parent, child)` pair.
pub type RelayEdgeDiff = (Vec<(String, String)>, Vec<(String, String)>);

/// Deterministic 64-bit hash (FNV-1a + splitmix64
/// finalizer) of a domain tag, the per-call seed, peer id
/// and slot index. Identical on every platform/phone —
/// the tree depends on it, so it must never change within
/// a call version.
///
/// The seed is the grind-resistance boundary: rank, slot
/// positions and claim probes are all functions of the
/// peer id, and peer ids (endpoint/identity keys) are
/// cheap to generate offline, so an unseeded tree lets
/// one ground identity sit shallow — relaying for a large
/// subtree — in *every* call, forever, for the one-time
/// cost of a few hundred key generations. Seeding with
/// the host-chosen call id (unknown before the invite)
/// makes any ground advantage per-call only: the same
/// identity's rank is re-rolled every call.
fn hash64(domain: &[u8], seed: &[u8], peer_id: &str, slot: u64) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in domain.iter().chain(seed.iter()).chain(peer_id.as_bytes()) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= slot.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^ (hash >> 31)
}

/// A computed relay tree over a roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayTree {
    root: String,
    parent: BTreeMap<String, String>,
    children: BTreeMap<String, Vec<String>>,
    depth: BTreeMap<String, usize>,
}

impl RelayTree {
    /// Build the tree for `capacities` rooted at `root`.
    /// Deterministic and repair-stable: a consistent-hash
    /// slot claim (see `assemble`) that every phone
    /// computes identically from the roster alone, where
    /// one join/leave moves only O(fan-out) edges.
    /// Unwilling nodes claim last and publish no slots, so
    /// they land as leaves. Every roster member with a
    /// valid id ([`valid_relay_peer_id`]) is placed
    /// — there is no participant limit; if willing
    /// capacity runs out the remaining nodes attach under
    /// the least-loaded node anyway (quality adapts),
    /// never rejected. A `root` absent from the roster
    /// (host left/failed) is never invented as a ghost
    /// node: the smallest roster id succeeds as root.
    #[must_use]
    pub fn build(root: &str, capacities: &[RelayCapacity], stream_bps: u64) -> Self {
        Self::build_seeded(root, capacities, stream_bps, &[])
    }

    /// Build with a per-call seed (the call id): rank,
    /// slot positions and claim probes are re-rolled per
    /// call, so a ground peer id cannot keep a shallow
    /// relay seat across calls. Every participant shares
    /// the call id from the signed invite, so all phones
    /// still compute the identical tree. Production group
    /// calls must use this; unseeded [`Self::build`] is
    /// for tests/tools only.
    #[must_use]
    pub fn build_seeded(
        root: &str,
        capacities: &[RelayCapacity],
        stream_bps: u64,
        seed: &[u8],
    ) -> Self {
        let mut by_id: BTreeMap<&str, &RelayCapacity> = BTreeMap::new();
        for capacity in capacities
            .iter()
            .filter(|capacity| valid_relay_peer_id(&capacity.peer_id))
        {
            // Duplicate roster entries resolve the same way
            // regardless of input order (willing, then larger
            // fan-out, then larger uplink), so two phones
            // holding the roster in different orders still
            // compute the identical tree.
            let replace = by_id.get(capacity.peer_id.as_str()).is_none_or(|existing| {
                (
                    capacity.relay_willing,
                    capacity.fanout(stream_bps),
                    capacity.uplink_bps,
                ) > (
                    existing.relay_willing,
                    existing.fanout(stream_bps),
                    existing.uplink_bps,
                )
            });
            if replace {
                by_id.insert(capacity.peer_id.as_str(), capacity);
            }
        }
        // The root must be a roster member. A root missing
        // from `capacities` is a host who left/failed (or was
        // never invited): inventing a default-capacity ghost
        // node for them — the previous behaviour — kept the
        // departed host in every neighbour set, so legs and
        // forwarded media kept targeting a dead peer and the
        // tree stayed rooted through it. Instead the
        // lexicographically smallest roster member succeeds
        // as root; every phone holding the same roster picks
        // the same successor with no negotiation. No valid
        // capacities at all: a root-only tree when the root
        // id itself is valid, else an empty tree.
        let root: &str = if by_id.contains_key(root) {
            root
        } else if let Some(successor) = by_id.keys().next() {
            successor
        } else if valid_relay_peer_id(root) {
            return Self {
                root: root.to_string(),
                parent: BTreeMap::new(),
                children: BTreeMap::from([(root.to_string(), Vec::new())]),
                depth: BTreeMap::from([(root.to_string(), 0)]),
            };
        } else {
            return Self {
                root: String::new(),
                parent: BTreeMap::new(),
                children: BTreeMap::new(),
                depth: BTreeMap::new(),
            };
        };
        // Placement order: root first, then willing nodes by
        // fan-out descending, then unwilling leaves; peer id
        // breaks every tie so all phones agree.
        let mut order: Vec<&RelayCapacity> = by_id.values().copied().collect();
        order.sort_by(|a, b| {
            let a_root = a.peer_id == root;
            let b_root = b.peer_id == root;
            b_root
                .cmp(&a_root)
                .then_with(|| b.relay_willing.cmp(&a.relay_willing))
                .then_with(|| b.fanout(stream_bps).cmp(&a.fanout(stream_bps)))
                .then_with(|| a.peer_id.cmp(&b.peer_id))
        });
        Self::assemble(root, &order, stream_bps, seed)
    }

    #[expect(clippy::too_many_lines)]
    fn assemble(root: &str, order: &[&RelayCapacity], stream_bps: u64, seed: &[u8]) -> Self {
        // Consistent-hash slot claim, deterministic from
        // the roster alone (a late joiner computes the
        // same tree as incumbents — no history gossip):
        //
        // * Every willing node publishes `fanout` child
        //   slots on a hash ring; claiming a slot is the
        //   only way to gain a child, so degree is hard
        //   bounded by fan-out exactly as the BFS fill
        //   bounded it.
        // * Nodes claim in hash-rank order (root rank 0,
        //   unwilling last so they land as leaves) and may
        //   only claim a slot whose owner ranks lower, so
        //   parent chains strictly descend in rank and
        //   cannot cycle; every chain ends at the root.
        // * A claim probes the ring from the node's own
        //   hash and takes the lowest-ranked owner among
        //   the first few free slots, biasing parents
        //   shallow (depth stays logarithmic) without a
        //   global sort that one join/leave would shift.
        //
        // One join inserts one node's slots and one claim;
        // one leave frees its slots and orphans only its
        // children. Either way only O(fan-out) edges move
        // (measured: <=21 of 999 edges at 1,000
        // participants, versus ~665 for breadth-first
        // refill), so repair never tears down the call.
        const PROBE_CANDIDATES: usize = 3;
        let rank = |capacity: &RelayCapacity| -> u64 {
            if capacity.peer_id == root {
                0
            } else if capacity.relay_willing {
                hash64(b"rank", seed, &capacity.peer_id, 0).saturating_add(1)
            } else {
                u64::MAX
            }
        };
        // Ring of (position, owner, owner rank).
        let mut ring: Vec<(u64, &str, u64)> = Vec::new();
        for capacity in order {
            let slots = if capacity.peer_id == root {
                capacity.fanout(stream_bps).max(MIN_RELAY_FANOUT)
            } else {
                capacity.fanout(stream_bps)
            };
            for slot in 0..slots {
                let slot = u64::try_from(slot).unwrap_or(u64::MAX);
                ring.push((
                    hash64(b"slot", seed, &capacity.peer_id, slot),
                    capacity.peer_id.as_str(),
                    rank(capacity),
                ));
            }
        }
        ring.sort_unstable();
        let positions: Vec<u64> = ring.iter().map(|(pos, _, _)| *pos).collect();
        let mut claimed = vec![false; ring.len()];
        let mut claimants: Vec<&RelayCapacity> = order.to_vec();
        claimants.sort_by(|a, b| {
            rank(a)
                .cmp(&rank(b))
                .then_with(|| a.peer_id.cmp(&b.peer_id))
        });
        let mut parent: BTreeMap<String, String> = BTreeMap::new();
        let mut children: BTreeMap<String, Vec<String>> = order
            .iter()
            .map(|c| (c.peer_id.clone(), Vec::new()))
            .collect();
        // Least-loaded *placed* node for the exhausted-
        // capacity fallback, as a lazy heap of
        // (child count, peer id). Placed-only is what keeps
        // the fallback acyclic and root-connected by
        // construction (the previous scan over every roster
        // entry could parent a node under one not yet
        // placed), and the heap keeps a large all-opted-out
        // roster near-linear instead of rescanning the whole
        // roster per fallback claim (O(n^2)).
        let mut placed: BinaryHeap<Reverse<(usize, String)>> = BinaryHeap::new();
        placed.push(Reverse((0, root.to_string())));
        for capacity in claimants.iter().filter(|c| c.peer_id != root) {
            let own_rank = rank(capacity);
            let start =
                positions.partition_point(|pos| *pos < hash64(b"pick", seed, &capacity.peer_id, 0));
            let mut best: Option<(u64, usize)> = None;
            let mut found = 0_usize;
            for step in 0..ring.len() {
                let index = (start + step) % ring.len();
                let (_, owner, owner_rank) = ring[index];
                if claimed[index] || owner == capacity.peer_id || owner_rank >= own_rank {
                    continue;
                }
                found += 1;
                if best.is_none_or(|(best_rank, _)| owner_rank < best_rank) {
                    best = Some((owner_rank, index));
                }
                if found >= PROBE_CANDIDATES {
                    break;
                }
            }
            let parent_id = match best {
                Some((_, index)) => {
                    claimed[index] = true;
                    ring[index].1.to_string()
                }
                // Willing capacity exhausted (e.g. everyone
                // opted out): attach under the least-loaded
                // placed node rather than rejecting anyone.
                // Degree may exceed fan-out only here, where
                // no willing relay exists at all.
                None => loop {
                    // Skip stale entries (child count moved
                    // since the entry was pushed); the root's
                    // current entry always remains, so this
                    // terminates.
                    match placed.pop() {
                        Some(Reverse((count, id)))
                            if children.get(&id).is_some_and(|kids| kids.len() == count) =>
                        {
                            break id;
                        }
                        Some(_) => {}
                        None => break root.to_string(),
                    }
                },
            };
            parent.insert(capacity.peer_id.clone(), parent_id.clone());
            let parent_kids = children.entry(parent_id.clone()).or_default();
            parent_kids.push(capacity.peer_id.clone());
            placed.push(Reverse((parent_kids.len(), parent_id)));
            placed.push(Reverse((0, capacity.peer_id.clone())));
        }
        for kids in children.values_mut() {
            kids.sort_unstable();
        }
        // Depths by memoized parent walk (chains descend
        // in rank, so they always terminate at the root;
        // the step bound is belt-and-braces only).
        let mut depth: BTreeMap<String, usize> = BTreeMap::new();
        depth.insert(root.to_string(), 0);
        for capacity in order {
            let mut chain: Vec<String> = Vec::new();
            let mut cursor = capacity.peer_id.clone();
            while !depth.contains_key(&cursor) && chain.len() <= order.len() {
                chain.push(cursor.clone());
                match parent.get(&cursor) {
                    Some(next) => cursor.clone_from(next),
                    None => break,
                }
            }
            let mut next_depth = depth.get(&cursor).copied().unwrap_or(0);
            for node in chain.into_iter().rev() {
                next_depth += 1;
                depth.insert(node, next_depth);
            }
        }
        Self {
            root: root.to_string(),
            parent,
            children,
            depth,
        }
    }

    /// Tree root (the call host).
    #[must_use]
    pub fn root(&self) -> &str {
        &self.root
    }

    /// Participants placed in the tree.
    #[must_use]
    pub fn len(&self) -> usize {
        self.depth.len()
    }

    /// Whether the tree is empty (never for a real call).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.depth.is_empty()
    }

    /// Parent of `peer_id` (`None` for the root/unknown).
    #[must_use]
    pub fn parent_of(&self, peer_id: &str) -> Option<&str> {
        self.parent.get(peer_id).map(String::as_str)
    }

    /// Children of `peer_id`.
    #[must_use]
    pub fn children_of(&self, peer_id: &str) -> &[String] {
        self.children.get(peer_id).map_or(&[], Vec::as_slice)
    }

    /// Depth of `peer_id` (root = 0).
    #[must_use]
    pub fn depth_of(&self, peer_id: &str) -> Option<usize> {
        self.depth.get(peer_id).copied()
    }

    /// Deepest level in the tree — grows logarithmically
    /// with roster size at any fan-out >= 2.
    #[must_use]
    pub fn max_depth(&self) -> usize {
        self.depth.values().copied().max().unwrap_or(0)
    }

    /// Tree neighbours of `peer_id`: parent + children.
    /// These are the only peer connections the participant
    /// holds, however large the call grows.
    #[must_use]
    pub fn neighbors(&self, peer_id: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if let Some(parent) = self.parent_of(peer_id) {
            out.push(parent.to_string());
        }
        out.extend(self.children_of(peer_id).iter().cloned());
        out
    }

    /// Degree (neighbour count) of `peer_id` — the bound on
    /// its leg count. (Upload *bytes* scale with
    /// [`Self::stream_copies`], not degree alone.)
    #[must_use]
    pub fn degree(&self, peer_id: &str) -> usize {
        usize::from(self.parent.contains_key(peer_id)) + self.children_of(peer_id).len()
    }

    /// Stream copies `peer_id` uploads when every tree
    /// member is a joined source: to each neighbour it
    /// sends every source outside that neighbour's
    /// component (its own stream to all neighbours, each
    /// forwarded stream to all but the side it came from).
    /// A leaf uploads 1 copy however large the call; an
    /// internal node uploads roughly
    /// `(degree - 1) * len` copies — this, not degree, is
    /// what the uplink budget must divide by. `0` for an
    /// unknown peer.
    #[must_use]
    pub fn stream_copies(&self, peer_id: &str) -> usize {
        if !self.depth.contains_key(peer_id) {
            return 0;
        }
        // Subtree sizes by descending depth (children are
        // always deeper than their parent in a tree).
        let mut by_depth: Vec<(&String, &usize)> = self.depth.iter().collect();
        by_depth.sort_by(|a, b| b.1.cmp(a.1));
        let mut subtree: BTreeMap<&str, usize> =
            self.depth.keys().map(|id| (id.as_str(), 1)).collect();
        for (id, _) in by_depth {
            if let Some(parent) = self.parent.get(id.as_str()) {
                let size = subtree.get(id.as_str()).copied().unwrap_or(1);
                *subtree.entry(parent.as_str()).or_insert(1) += size;
            }
        }
        let total = self.len();
        let own_subtree = subtree.get(peer_id).copied().unwrap_or(1);
        let mut copies = 0_usize;
        if self.parent.contains_key(peer_id) {
            // To the parent: every source in our subtree.
            copies = copies.saturating_add(own_subtree);
        }
        for child in self.children_of(peer_id) {
            // To a child: every source outside its subtree.
            let child_subtree = subtree.get(child.as_str()).copied().unwrap_or(1);
            copies = copies.saturating_add(total.saturating_sub(child_subtree));
        }
        copies
    }

    /// Largest degree in the tree.
    #[must_use]
    pub fn max_degree(&self) -> usize {
        self.depth
            .keys()
            .map(|id| self.degree(id))
            .max()
            .unwrap_or(0)
    }

    /// Edge count: always `len - 1`, versus `len*(len-1)/2`
    /// for full mesh.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.parent.len()
    }

    /// Where to forward a stream that arrived from
    /// neighbour `from` (or originated locally when `from`
    /// is `local` itself): every other neighbour. Flooding
    /// along the tree this way delivers the stream to every
    /// participant exactly once per edge.
    ///
    /// Forwarding gate: a packet arriving from a peer who
    /// is not a tree neighbour of `local` (and is not
    /// `local` originating its own stream) is forwarded
    /// nowhere. Without this, any leg peer — or a caller
    /// bug naming a stranger — could have its packets
    /// amplified to the whole neighbourhood; membership
    /// of the *source* in the signed roster and authorship
    /// verification are the caller's additional gates
    /// before this topology gate.
    #[must_use]
    pub fn forwarding_targets(&self, local: &str, from: &str) -> Vec<String> {
        let neighbors = self.neighbors(local);
        if from != local && !neighbors.iter().any(|neighbor| neighbor == from) {
            return Vec::new();
        }
        neighbors
            .into_iter()
            .filter(|neighbor| neighbor != from)
            .collect()
    }

    /// Edges added/removed moving from `self` to `next`
    /// (join/leave repair): the app opens legs for `added`
    /// and closes legs for `removed`; untouched edges keep
    /// flowing.
    #[must_use]
    pub fn repair_diff(&self, next: &RelayTree) -> RelayEdgeDiff {
        let edges = |tree: &RelayTree| -> BTreeSet<(String, String)> {
            tree.parent
                .iter()
                .map(|(child, parent)| (parent.clone(), child.clone()))
                .collect()
        };
        let before = edges(self);
        let after = edges(next);
        (
            after.difference(&before).cloned().collect(),
            before.difference(&after).cloned().collect(),
        )
    }

    /// Estimated upload for `peer_id` when every tree
    /// member sends one stream at `stream_bps`:
    /// [`Self::stream_copies`] × `stream_bps`. Leg count
    /// is degree-bounded, but forwarded copies grow with
    /// the joined-source count for internal nodes, so
    /// this estimate does too — the budget controller
    /// adapts the rung down to fit, honestly.
    #[must_use]
    pub fn estimated_upload_bps(&self, peer_id: &str, stream_bps: u64) -> u64 {
        let copies = u64::try_from(self.stream_copies(peer_id)).unwrap_or(u64::MAX);
        copies.saturating_mul(stream_bps)
    }
}

/// Magic prefix of a source-tagged relay payload. One leg
/// carries many participants' streams (its own plus every
/// stream it forwards), so each RTP payload on a tree leg
/// is prefixed with the *originating* participant's id:
/// `AER1 || u8 source_len || source || codec payload`.
/// The receiver strips the tag before decode and keeps it
/// on when forwarding, so a stream keeps its identity
/// across every hop without extra tracks or renegotiation
/// per source. Untagged payloads (the first packets before
/// relay mode is armed, or a 1:1 call) are the leg peer's
/// own stream.
pub const RELAY_TAG_MAGIC: &[u8; 4] = b"AER1";

/// Prefix `payload` with its originating participant.
/// `None` when the source id cannot be tagged (empty or
/// longer than 255 bytes) or the codec payload is empty
/// (an empty Opus/VP8 payload is never valid media;
/// forwarding it would only amplify junk around the
/// tree) — the caller must not send the packet untagged
/// in relay mode, or the receiver would attribute it to
/// the leg peer.
#[must_use]
pub fn tag_payload(source: &str, payload: &[u8]) -> Option<Vec<u8>> {
    let source = source.as_bytes();
    if source.is_empty() || source.len() > MAX_RELAY_PEER_ID_BYTES || payload.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(5 + source.len() + payload.len());
    out.extend_from_slice(RELAY_TAG_MAGIC);
    #[expect(clippy::cast_possible_truncation)]
    out.push(source.len() as u8);
    out.extend_from_slice(source);
    out.extend_from_slice(payload);
    Some(out)
}

/// Split a source-tagged payload into `(source, codec
/// payload)`. `None` for untagged / malformed payloads —
/// the caller treats those as the leg peer's own stream
/// only when relay mode is not yet armed.
#[must_use]
pub fn untag_payload(payload: &[u8]) -> Option<(&str, &[u8])> {
    if payload.len() < 5 || &payload[..4] != RELAY_TAG_MAGIC {
        return None;
    }
    let source_len = payload[4] as usize;
    // Strictly greater: a tag with no codec bytes after
    // the source is malformed, not a silent stream.
    if source_len == 0 || payload.len() <= 5 + source_len {
        return None;
    }
    let source = std::str::from_utf8(&payload[5..5 + source_len]).ok()?;
    Some((source, &payload[5 + source_len..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn roster(n: usize) -> Vec<RelayCapacity> {
        (0..n)
            .map(|i| RelayCapacity::new(&format!("peer{i:04}")))
            .collect()
    }

    #[test]
    fn thousand_participants_bounded_degree_log_depth() {
        let tree = RelayTree::build("peer0000", &roster(1_000), 1_200_000);
        assert_eq!(tree.len(), 1_000);
        assert_eq!(tree.edge_count(), 999);
        // Degree bounded by fan-out + parent, not roster.
        assert!(tree.max_degree() <= MAX_RELAY_FANOUT + 1);
        assert!(tree.max_degree() <= DEFAULT_RELAY_FANOUT + 1);
        // Logarithmic depth at fan-out 3.
        assert!(tree.max_depth() <= 12, "depth {}", tree.max_depth());
        // Every node reachable from the root.
        for i in 0..1_000 {
            assert!(tree.depth_of(&format!("peer{i:04}")).is_some());
        }
    }

    #[test]
    fn fifty_thousand_participants_still_bounded() {
        // Large-roster assembly must stay near-linear: the
        // parent queue is popped from the front, never
        // rescanned per node. Shape assertions only (no
        // timing assert to flake on a loaded CI runner).
        let tree = RelayTree::build("peer0000", &roster(50_000), 1_200_000);
        assert_eq!(tree.len(), 50_000);
        assert_eq!(tree.edge_count(), 49_999);
        assert!(tree.max_degree() <= DEFAULT_RELAY_FANOUT + 1);
        assert!(tree.max_depth() <= 24, "depth {}", tree.max_depth());
        assert!(tree.depth_of("peer49999").is_some());
    }

    #[test]
    fn forwarding_flood_reaches_everyone_exactly_once() {
        let tree = RelayTree::build("peer0000", &roster(200), 40_000);
        // Simulate a stream originating at a leaf flooding
        // along forwarding targets.
        let source = "peer0199";
        let mut delivered: HashSet<String> = HashSet::from([source.to_string()]);
        let mut frontier: Vec<(String, String)> = tree
            .forwarding_targets(source, source)
            .into_iter()
            .map(|next| (source.to_string(), next))
            .collect();
        let mut hops = 0_usize;
        while let Some((from, at)) = frontier.pop() {
            assert!(delivered.insert(at.clone()), "duplicate delivery to {at}");
            hops += 1;
            for next in tree.forwarding_targets(&at, &from) {
                frontier.push((at.clone(), next));
            }
        }
        assert_eq!(delivered.len(), 200);
        assert_eq!(hops, 199, "one traversal per tree edge");
    }

    #[test]
    fn unwilling_nodes_are_leaves_and_nobody_is_rejected() {
        let mut capacities = roster(50);
        for capacity in capacities.iter_mut().skip(25) {
            capacity.relay_willing = false;
        }
        let tree = RelayTree::build("peer0000", &capacities, 1_200_000);
        assert_eq!(tree.len(), 50);
        for i in 25..50 {
            assert!(
                tree.children_of(&format!("peer{i:04}")).is_empty(),
                "unwilling peer{i:04} must be a leaf"
            );
        }
        // Even if everyone opts out, the roster still places.
        let mut all_unwilling = roster(20);
        for capacity in &mut all_unwilling {
            capacity.relay_willing = false;
        }
        let tree = RelayTree::build("peer0000", &all_unwilling, 1_200_000);
        assert_eq!(tree.len(), 20);
    }

    #[test]
    fn exhausted_capacity_fallback_stays_root_connected() {
        // Everyone opted out (including the root): the
        // fallback must still produce one root-connected,
        // acyclic tree, and duplicate roster entries must
        // not depend on input order.
        let mut capacities = roster(500);
        for capacity in &mut capacities {
            capacity.relay_willing = false;
        }
        let tree = RelayTree::build_seeded("peer0000", &capacities, 1_200_000, b"call-x");
        assert_eq!(tree.len(), 500);
        assert_eq!(tree.edge_count(), 499);
        for i in 0..500 {
            let mut cursor = format!("peer{i:04}");
            let mut steps = 0;
            while cursor != "peer0000" {
                cursor = tree.parent_of(&cursor).expect("parent").to_string();
                steps += 1;
                assert!(steps <= 500, "cycle or disconnect at peer{i:04}");
            }
            assert_eq!(tree.depth_of(&format!("peer{i:04}")), Some(steps));
        }
        let mut dup_a = roster(20);
        dup_a.push(RelayCapacity {
            peer_id: "peer0005".into(),
            uplink_bps: Some(24_000_000),
            relay_willing: true,
        });
        let mut dup_b = dup_a.clone();
        dup_b.reverse();
        assert_eq!(
            RelayTree::build("peer0000", &dup_a, 1_200_000),
            RelayTree::build("peer0000", &dup_b, 1_200_000),
            "duplicate resolution is input-order independent"
        );
    }

    #[test]
    fn fanout_follows_uplink_and_quality_adapts() {
        let fast = RelayCapacity {
            peer_id: "fast".into(),
            uplink_bps: Some(24_000_000),
            relay_willing: true,
        };
        assert_eq!(fast.fanout(1_200_000), MAX_RELAY_FANOUT);
        let slow = RelayCapacity {
            peer_id: "slow".into(),
            uplink_bps: Some(300_000),
            relay_willing: true,
        };
        // Below one full stream: minimum fan-out, rung drops.
        assert_eq!(slow.fanout(1_200_000), MIN_RELAY_FANOUT);
        assert_eq!(
            RelayCapacity::new("x").fanout(1_200_000),
            DEFAULT_RELAY_FANOUT
        );
    }

    #[test]
    fn deterministic_and_repair_diff_on_leave() {
        let capacities = roster(100);
        let a = RelayTree::build("peer0000", &capacities, 1_200_000);
        let b = RelayTree::build("peer0000", &capacities, 1_200_000);
        assert_eq!(a, b, "every phone computes the same tree");
        // A relay near the root leaves; rebuild repairs.
        let smaller: Vec<RelayCapacity> = capacities
            .into_iter()
            .filter(|c| c.peer_id != "peer0001")
            .collect();
        let repaired = RelayTree::build("peer0000", &smaller, 1_200_000);
        assert_eq!(repaired.len(), 99);
        assert_eq!(repaired.edge_count(), 98);
        let (added, removed) = a.repair_diff(&repaired);
        assert_ne!(removed, Vec::new());
        assert!(
            removed
                .iter()
                .all(|(p, c)| p != "peer0001" || c != "peer0001")
        );
        // Untouched edges are not churned wholesale: one
        // early relay leaving moves O(fan-out) edges, not
        // the ~2/3 of the tree breadth-first refill moved.
        assert!(added.len() <= 12, "added {}", added.len());
        assert!(removed.len() <= 13, "removed {}", removed.len());
    }

    #[test]
    fn join_leave_churn_is_fanout_sized_not_roster_sized() {
        // The audit finding: breadth-first refill
        // reparented ~665 of 998 participants when one
        // early relay left a 1,000-person call (and ~665
        // when one early-sorting peer joined), tearing
        // down hundreds of legs at once. Slot-claim repair
        // must move only a fan-out-sized handful.
        let capacities = roster(1_000);
        let before = RelayTree::build("peer0000", &capacities, 1_200_000);
        let reparented = |next: &RelayTree| {
            (0..1_000)
                .map(|i| format!("peer{i:04}"))
                .filter(|id| {
                    before.parent_of(id).is_some()
                        && next.parent_of(id).is_some()
                        && before.parent_of(id) != next.parent_of(id)
                })
                .count()
        };
        for leaver in ["peer0001", "peer0500"] {
            let smaller: Vec<RelayCapacity> = capacities
                .iter()
                .filter(|c| c.peer_id != leaver)
                .cloned()
                .collect();
            let after = RelayTree::build("peer0000", &smaller, 1_200_000);
            assert!(
                reparented(&after) <= 32,
                "{leaver} leave reparented {}",
                reparented(&after)
            );
            assert!(after.max_degree() <= DEFAULT_RELAY_FANOUT + 1);
        }
        let mut bigger = capacities.clone();
        bigger.push(RelayCapacity::new("aaaa"));
        let after_join = RelayTree::build("peer0000", &bigger, 1_200_000);
        assert!(
            reparented(&after_join) <= 32,
            "join reparented {}",
            reparented(&after_join)
        );
        assert!(after_join.max_degree() <= DEFAULT_RELAY_FANOUT + 1);
    }

    #[test]
    fn ground_identity_advantage_does_not_survive_seeding() {
        // Grind audit: peer ids are cheap to generate, so
        // an attacker can search offline for one whose
        // unseeded rank is tiny and sit shallow in every
        // call. Simulate that search, then show the
        // per-call seed re-rolls the rank: the ground id
        // is not systematically shallow across calls.
        let ground = (0..200_000)
            .map(|i| format!("ground{i}"))
            .min_by_key(|id| hash64(b"rank", &[], id, 0))
            .unwrap();
        let unseeded = hash64(b"rank", &[], &ground, 0);
        assert!(
            unseeded < u64::MAX / 1_000,
            "grind finds a top-0.1% rank cheaply"
        );
        // Across 64 call seeds the same id lands in the
        // top decile only about a tenth of the time
        // (binomial mean 6.4; 20 is far in the tail), not
        // every call.
        let top_decile = (0_u64..64)
            .filter(|seed| hash64(b"rank", &seed.to_le_bytes(), &ground, 0) < u64::MAX / 10)
            .count();
        assert!(top_decile <= 20, "top-decile in {top_decile}/64 calls");
        // Seeded trees are still deterministic, bounded
        // and churn-stable.
        let capacities = roster(1_000);
        let a = RelayTree::build_seeded("peer0000", &capacities, 1_200_000, b"call-a");
        let b = RelayTree::build_seeded("peer0000", &capacities, 1_200_000, b"call-a");
        assert_eq!(a, b, "same call id, same tree on every phone");
        assert!(a.max_degree() <= DEFAULT_RELAY_FANOUT + 1);
        assert!(a.max_depth() <= 12, "depth {}", a.max_depth());
        let smaller: Vec<RelayCapacity> = capacities
            .iter()
            .filter(|c| c.peer_id != "peer0001")
            .cloned()
            .collect();
        let repaired = RelayTree::build_seeded("peer0000", &smaller, 1_200_000, b"call-a");
        let reparented = (0..1_000)
            .map(|i| format!("peer{i:04}"))
            .filter(|id| {
                a.parent_of(id).is_some()
                    && repaired.parent_of(id).is_some()
                    && a.parent_of(id) != repaired.parent_of(id)
            })
            .count();
        assert!(reparented <= 32, "seeded churn {reparented}");
        // A different call re-rolls parentage wholesale.
        let other = RelayTree::build_seeded("peer0000", &capacities, 1_200_000, b"call-b");
        let same_parent = (0..1_000)
            .map(|i| format!("peer{i:04}"))
            .filter(|id| a.parent_of(id) == other.parent_of(id))
            .count();
        assert!(same_parent < 100, "same parent across calls {same_parent}");
    }

    #[test]
    fn source_tag_round_trip_and_rejects() {
        let tagged = tag_payload("peer0042", &[1, 2, 3]).unwrap();
        let (source, payload) = untag_payload(&tagged).unwrap();
        assert_eq!(source, "peer0042");
        assert_eq!(payload, &[1, 2, 3]);
        // Untagged codec payload is not a tag.
        assert!(untag_payload(&[1, 2, 3]).is_none());
        // Truncated / zero-length source rejected.
        assert!(untag_payload(b"AER1\x05ab").is_none());
        assert!(untag_payload(b"AER1\x00xyz").is_none());
        // Untaggable sources refuse instead of sending bare.
        assert!(tag_payload("", &[1]).is_none());
        assert!(tag_payload(&"x".repeat(256), &[1]).is_none());
        // Empty codec payload is not media: never tagged,
        // never accepted as a tagged stream.
        assert!(tag_payload("peer0042", &[]).is_none());
        assert!(untag_payload(b"AER1\x02ab").is_none());
    }

    #[test]
    fn upload_copies_grow_with_sources_for_relays_not_leaves() {
        // Leg count is degree-bounded at any roster size,
        // but an internal relay forwards every joined
        // source: its stream-copy count (and therefore
        // upload at a fixed rung) grows with the roster.
        // The budget must see that, not a degree-only
        // estimate. A leaf only ever uploads its own
        // stream: one copy at any size.
        let small = RelayTree::build("peer0000", &roster(10), 1_200_000);
        let huge = RelayTree::build("peer0000", &roster(5_000), 1_200_000);
        assert_eq!(small.degree("peer0000"), huge.degree("peer0000"));
        assert!(
            huge.stream_copies("peer0000") > small.stream_copies("peer0000") * 10,
            "root copies {} -> {}",
            small.stream_copies("peer0000"),
            huge.stream_copies("peer0000")
        );
        assert_eq!(
            huge.estimated_upload_bps("peer0000", 40_000),
            u64::try_from(huge.stream_copies("peer0000")).unwrap() * 40_000
        );
        let leaf = (0..5_000)
            .map(|i| format!("peer{i:04}"))
            .find(|id| huge.children_of(id).is_empty() && id != "peer0000")
            .unwrap();
        assert_eq!(huge.stream_copies(&leaf), 1);
        assert_eq!(huge.stream_copies("stranger"), 0);
    }

    #[test]
    fn departed_root_is_never_invented_as_ghost() {
        // Host left: roster no longer contains the root.
        // The smallest roster member succeeds; the departed
        // host appears nowhere (no leg, no forwarding).
        let capacities: Vec<RelayCapacity> = ["bob", "carol", "dave"]
            .iter()
            .map(|id| RelayCapacity::new(id))
            .collect();
        let tree = RelayTree::build_seeded("alice-host", &capacities, 40_000, b"call");
        assert_eq!(tree.root(), "bob");
        assert_eq!(tree.len(), 3);
        assert!(tree.depth_of("alice-host").is_none());
        for id in ["bob", "carol", "dave"] {
            assert!(!tree.neighbors(id).iter().any(|n| n == "alice-host"));
        }
        // Invalid ids are never placed or cloned in.
        let mut capacities = roster(5);
        capacities.push(RelayCapacity::new(""));
        capacities.push(RelayCapacity::new(&"x".repeat(256)));
        let tree = RelayTree::build("peer0000", &capacities, 40_000);
        assert_eq!(tree.len(), 5);
        // No valid capacities: root-only / empty, no panic.
        assert_eq!(RelayTree::build("solo", &[], 40_000).len(), 1);
        assert!(RelayTree::build("", &[], 40_000).is_empty());
    }

    #[test]
    fn forwarding_from_non_neighbour_is_refused() {
        let tree = RelayTree::build("peer0000", &roster(50), 40_000);
        let local = "peer0000";
        // A stranger's packet amplifies nowhere.
        assert_eq!(tree.forwarding_targets(local, "stranger").len(), 0);
        // A non-neighbour roster member likewise.
        let non_neighbour = (0..50)
            .map(|i| format!("peer{i:04}"))
            .find(|id| id != local && !tree.neighbors(local).contains(id))
            .unwrap();
        assert_eq!(tree.forwarding_targets(local, &non_neighbour).len(), 0);
        // Originating locally and arriving from a neighbour
        // still flood to the other neighbours.
        assert_eq!(tree.forwarding_targets(local, local), tree.neighbors(local));
        let neighbour = tree.neighbors(local)[0].clone();
        assert!(
            !tree
                .forwarding_targets(local, &neighbour)
                .contains(&neighbour)
        );
    }
}
