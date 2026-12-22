//! Early ICE candidate buffering.
//!
//! A caller starts trickling ICE candidates the moment its
//! offer is sent, while the callee is still ringing and has
//! no peer connection yet (the offer waits for accept /
//! decline). Likewise a callee's candidates can overtake its
//! answer on the P2P signalling path, reaching the caller
//! before the remote description exists, and renegotiation
//! candidates can overtake the restart offer. In all three
//! cases `add_ice_candidate` cannot succeed yet, and the
//! candidate used to be dropped for good — on networks where
//! the lost candidate was the only reachable pair (srflx /
//! relay), the call then rang, answered, and never connected.
//!
//! This buffer holds authenticated candidates (the caller
//! only buffers after the hybrid-signed, offer-bound envelope
//! check, and only for a ringing / waiting / live call peer)
//! until the peer connection has a remote description, then
//! flushes them in arrival order.
//!
//! Bounds are anti-DoS safety, not feature caps: a real
//! trickle is a few dozen candidates, so 256 per peer /
//! 256 KiB per peer / 64 peers is far beyond legitimate use,
//! and entries expire after [`EARLY_ICE_TTL_MILLIS`] (well
//! past the 45 s ring timeout plus connect window) so a
//! stale candidate can never leak into a later call.

use std::collections::{HashMap, VecDeque};

/// Most candidates held for one peer (one call leg).
pub const MAX_EARLY_ICE_PER_PEER: usize = 256;
/// Most candidate JSON bytes held for one peer.
pub const MAX_EARLY_ICE_BYTES_PER_PEER: usize = 256 * 1024;
/// Most peers (call legs) with buffered candidates at once.
/// Only a ringing, waiting, live, or group-neighbour peer can
/// buffer, so this is unreachable in legitimate use.
pub const MAX_EARLY_ICE_PEERS: usize = 64;
/// Buffered candidates older than this are dropped, never
/// applied: they belong to a call episode that is over.
pub const EARLY_ICE_TTL_MILLIS: u64 = 120_000;

/// What happened to one candidate offered to the buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EarlyIcePush {
    /// Held for the flush.
    Buffered,
    /// Exact retransmit of a held candidate; held once.
    Duplicate,
    /// Per-peer count / byte bound or peer bound reached;
    /// the candidate is dropped (anti-DoS).
    Full,
}

struct Entry {
    json: String,
    received_millis: u64,
}

/// Per-peer early ICE candidates, in arrival order.
#[derive(Default)]
pub struct EarlyIceBuffer {
    peers: HashMap<String, VecDeque<Entry>>,
}

impl EarlyIceBuffer {
    /// Hold one candidate for `peer_id`. Expired entries are
    /// pruned first, so a fresh call episode never inherits
    /// (or is crowded out by) a dead one's candidates.
    pub fn push(&mut self, peer_id: &str, json: &str, now_millis: u64) -> EarlyIcePush {
        self.prune(now_millis);
        if !self.peers.contains_key(peer_id) && self.peers.len() >= MAX_EARLY_ICE_PEERS {
            return EarlyIcePush::Full;
        }
        let queue = self.peers.entry(peer_id.to_string()).or_default();
        if queue.iter().any(|entry| entry.json == json) {
            return EarlyIcePush::Duplicate;
        }
        let bytes: usize = queue.iter().map(|entry| entry.json.len()).sum();
        if queue.len() >= MAX_EARLY_ICE_PER_PEER
            || bytes.saturating_add(json.len()) > MAX_EARLY_ICE_BYTES_PER_PEER
        {
            return EarlyIcePush::Full;
        }
        queue.push_back(Entry {
            json: json.to_string(),
            received_millis: now_millis,
        });
        EarlyIcePush::Buffered
    }

    /// Take every unexpired candidate for `peer_id`, in
    /// arrival order, clearing the peer's queue. Called once
    /// the peer connection has a remote description.
    pub fn take(&mut self, peer_id: &str, now_millis: u64) -> Vec<String> {
        self.prune(now_millis);
        self.peers
            .remove(peer_id)
            .map_or_default(|queue| queue.into_iter().map(|entry| entry.json).collect())
    }

    /// Drop everything held for `peer_id` (hangup, decline,
    /// expiry, supersede, or a fresh call episode).
    pub fn clear(&mut self, peer_id: &str) {
        self.peers.remove(peer_id);
    }

    /// Drop every queue whose key starts with `prefix`
    /// (a whole group call's legs).
    pub fn clear_prefix(&mut self, prefix: &str) {
        self.peers.retain(|peer_id, _| !peer_id.starts_with(prefix));
    }

    /// Candidates currently held for `peer_id`.
    #[must_use]
    pub fn len(&self, peer_id: &str) -> usize {
        self.peers.get(peer_id).map_or(0, VecDeque::len)
    }

    /// Whether nothing is held for `peer_id`.
    #[must_use]
    #[allow(dead_code)] // no caller yet; -D warnings in CI
    pub fn is_empty(&self, peer_id: &str) -> bool {
        self.len(peer_id) == 0
    }

    fn prune(&mut self, now_millis: u64) {
        self.peers.retain(|_, queue| {
            queue.retain(|entry| {
                now_millis.saturating_sub(entry.received_millis) <= EARLY_ICE_TTL_MILLIS
            });
            !queue.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ringing_caller_candidates_flush_in_arrival_order() {
        let mut buffer = EarlyIceBuffer::default();
        for json in ["host", "srflx", "relay"] {
            assert_eq!(buffer.push("alice", json, 1_000), EarlyIcePush::Buffered);
        }
        assert_eq!(buffer.len("alice"), 3);
        assert_eq!(buffer.take("alice", 2_000), ["host", "srflx", "relay"]);
        assert_eq!(buffer.len("alice"), 0);
        assert_eq!(buffer.take("alice", 2_000).len(), 0);
    }

    #[test]
    fn duplicates_held_once_and_peers_isolated() {
        let mut buffer = EarlyIceBuffer::default();
        assert_eq!(buffer.push("alice", "x", 0), EarlyIcePush::Buffered);
        assert_eq!(buffer.push("alice", "x", 1), EarlyIcePush::Duplicate);
        assert_eq!(buffer.push("bob", "x", 1), EarlyIcePush::Buffered);
        assert_eq!(buffer.take("alice", 2), ["x"]);
        assert_eq!(buffer.take("bob", 2), ["x"]);
    }

    #[test]
    fn expired_candidates_never_flush() {
        let mut buffer = EarlyIceBuffer::default();
        buffer.push("alice", "stale", 0);
        buffer.push("alice", "fresh", EARLY_ICE_TTL_MILLIS);
        // At TTL+1 the first is gone, the second (age 1) stays.
        assert_eq!(buffer.take("alice", EARLY_ICE_TTL_MILLIS + 1), ["fresh"]);
    }

    #[test]
    fn clear_and_clear_prefix_drop_queues() {
        let mut buffer = EarlyIceBuffer::default();
        buffer.push("alice", "x", 0);
        buffer.push("group:call-1:alice", "y", 0);
        buffer.push("group:call-1:bob", "z", 0);
        buffer.push("group:call-2:alice", "w", 0);
        buffer.clear("alice");
        buffer.clear_prefix("group:call-1:");
        assert_eq!(buffer.len("alice"), 0);
        assert_eq!(buffer.len("group:call-1:alice"), 0);
        assert_eq!(buffer.len("group:call-1:bob"), 0);
        assert_eq!(buffer.take("group:call-2:alice", 1), ["w"]);
    }

    #[test]
    fn bounds_reject_floods_without_evicting_held_candidates() {
        let mut buffer = EarlyIceBuffer::default();
        for i in 0..MAX_EARLY_ICE_PER_PEER {
            assert_eq!(
                buffer.push("alice", &format!("c{i}"), 0),
                EarlyIcePush::Buffered
            );
        }
        assert_eq!(buffer.push("alice", "one-too-many", 0), EarlyIcePush::Full);
        assert_eq!(buffer.len("alice"), MAX_EARLY_ICE_PER_PEER);

        let mut buffer = EarlyIceBuffer::default();
        let big = "x".repeat(MAX_EARLY_ICE_BYTES_PER_PEER);
        assert_eq!(buffer.push("alice", &big, 0), EarlyIcePush::Buffered);
        assert_eq!(buffer.push("alice", "y", 0), EarlyIcePush::Full);

        let mut buffer = EarlyIceBuffer::default();
        for i in 0..MAX_EARLY_ICE_PEERS {
            assert_eq!(
                buffer.push(&format!("peer{i}"), "x", 0),
                EarlyIcePush::Buffered
            );
        }
        assert_eq!(buffer.push("one-peer-too-many", "x", 0), EarlyIcePush::Full);
        // An existing peer can still add within its own bound.
        assert_eq!(buffer.push("peer0", "y", 0), EarlyIcePush::Buffered);
    }
}
