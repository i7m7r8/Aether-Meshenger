//! Warm session/connection pool: pre-establish everything a
//! message or call would otherwise pay for at tap time.
//!
//! Before this, a ratchet session was created lazily — on
//! first send, on call preflight, or when a DHT candidate
//! refresh happened to find the peer and this side was the
//! deterministic initiator. The QUIC connection was likewise
//! dialled on first send and left to the 45 s presence
//! heartbeat to stay inside the 60 s idle timeout. So the
//! first message/call to a contact paid DHT lookup +
//! identity exchange + hybrid handshake + QUIC dial
//! serially, in front of the user ("blocked-preflight /
//! no secure session", message on the clock).
//!
//! This tick runs from the node housekeeping loop and, for
//! every accepted contact (plus our own pending-outgoing
//! requests), keeps two things warm ahead of need:
//!
//! 1. **Session** — no ratchet yet (or a PQ rekey is due):
//!    drive `establish_peer_session` on a worker thread.
//!    Deterministic-initiator rule is kept for accepted
//!    contacts so both sides do not glare-initiate; a
//!    pending-outgoing request is ours to drive either way.
//!    Establishment itself sends our identity first, which
//!    dials and pools the connection as a side effect.
//! 2. **Connection** — session exists: queue a
//!    `WarmConnection` dial so the pooled QUIC connection
//!    (congestion window, RTT estimate, NAT mapping) is
//!    live when the user taps send/call. Already-warm
//!    peers cost one pool lookup in the node task.
//!
//! Honest bounds: a round warms at most
//! [`WARM_BATCH_PER_ROUND`] peers, rotating through the
//! whole contact list over successive rounds (session-less
//! and presence-online peers always first), with at most
//! [`WARM_WORKERS`] establishment threads at once. That is
//! a radio/battery bound, not a contact cap — every
//! contact is reached, large lists just take more rounds.
//! Cadence follows the battery schedule; offline skips.
//! Nothing here claims a peer is online: a warm attempt to
//! an offline peer simply fails and retries next round,
//! exactly like the presence heartbeat already did.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use aether_messaging::contact::ContactState;
use aether_messaging::presence::PresenceStatus;
use tracing::{info, warn};

use crate::{AppState, NodeRequest, now_millis};

/// Peers warmed per round. Rotating, priority-first; see
/// module docs. 24 dials/round at the 20 s cadence covers
/// ~72 contacts/minute of rotation on top of the
/// always-first session-less/online set.
const WARM_BATCH_PER_ROUND: usize = 24;
/// Concurrent session-establishment workers per round.
/// Establishment blocks on DHT lookup + node-task sends,
/// so workers are threads, not node-task futures.
const WARM_WORKERS: usize = 8;

static LAST_ROUND_MILLIS: AtomicU64 = AtomicU64::new(0);
static ROUND_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static ROTATION_CURSOR: AtomicUsize = AtomicUsize::new(0);

/// One contact considered for warming this round.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WarmTarget {
    peer_id: String,
    /// Our request is still awaiting their accept: we drive
    /// establishment regardless of the initiator rule.
    pending_outgoing: bool,
    has_session: bool,
    online: bool,
}

impl WarmTarget {
    /// Lower sorts earlier. Presence-online first either
    /// way: a warm dial/session there will actually land
    /// and be the next message/call path. Session-less
    /// offline peers used to outrank online session peers,
    /// so a few dead contacts' DHT-lookup timeouts held
    /// all workers while reachable contacts stayed cold.
    fn priority(&self) -> u8 {
        match (self.has_session, self.online) {
            (false, true) => 0,
            (true, true) => 1,
            (false, false) => 2,
            (true, false) => 3,
        }
    }
}

/// Pick this round's batch: priority order, with the
/// low-priority tail rotated by `cursor` so a contact list
/// larger than one batch is fully covered over rounds
/// instead of the same first names winning forever.
/// Returns the batch and the cursor for the next round.
fn select_batch(
    mut targets: Vec<WarmTarget>,
    cursor: usize,
    batch: usize,
) -> (Vec<WarmTarget>, usize) {
    targets.sort_by(|a, b| {
        a.priority()
            .cmp(&b.priority())
            .then_with(|| a.peer_id.cmp(&b.peer_id))
    });
    if targets.len() <= batch {
        return (targets, 0);
    }
    // Session-less peers are never rotated out: they are
    // the ones whose first message would stall.
    let urgent = targets
        .iter()
        .take_while(|target| !target.has_session)
        .count()
        .min(batch);
    let (head, tail) = targets.split_at(urgent);
    let take_tail = batch - urgent;
    let start = if tail.is_empty() {
        0
    } else {
        cursor % tail.len()
    };
    let mut picked: Vec<WarmTarget> = head.to_vec();
    for offset in 0..take_tail.min(tail.len()) {
        picked.push(tail[(start + offset) % tail.len()].clone());
    }
    let next_cursor = if tail.is_empty() {
        0
    } else {
        (start + take_tail) % tail.len()
    };
    (picked, next_cursor)
}

/// Warm cadence for the current battery mode; `None`
/// offline (dialling is pointless and the watchdog forces
/// a round the moment the network returns).
fn cadence_millis(state: &AppState) -> Option<u64> {
    use crate::battery_node::NodeMode;
    let mode = state.node_schedule.lock().ok()?.mode;
    Some(match mode {
        NodeMode::Full | NodeMode::Balanced => 20_000,
        NodeMode::Saver => 45_000,
        NodeMode::Critical => 90_000,
        NodeMode::Offline => return None,
    })
}

/// Collect this round's targets from the contact book.
/// Accepted + pending-outgoing only: pending-incoming has
/// not been accepted by us yet (no session/connection is
/// owed), declined/blocked are never dialled.
fn collect_targets(state: &AppState) -> Vec<WarmTarget> {
    let blocked: HashSet<String> = state
        .store
        .list_contacts()
        .unwrap_or_default()
        .into_iter()
        .filter(|contact| contact.blocked)
        .map(|contact| contact.peer_id.clone())
        .collect();
    let entries: Vec<(String, ContactState)> = state.contact_book.lock().map_or_default(|book| {
        book.accepted_peers()
            .into_iter()
            .map(|peer_id| (peer_id, ContactState::Accepted))
            .chain(
                book.pending_outgoing()
                    .into_iter()
                    .map(|entry| (entry.peer_id.clone(), ContactState::PendingOutgoing)),
            )
            .collect()
    });
    let now = now_millis();
    entries
        .into_iter()
        .filter(|(peer_id, _)| peer_id != &state.local_peer_id && !blocked.contains(peer_id))
        .map(|(peer_id, contact_state)| {
            let online = state.presence_tracker.lock().is_ok_and(|tracker| {
                matches!(
                    tracker.status(&peer_id, now),
                    PresenceStatus::Online | PresenceStatus::Away
                )
            });
            WarmTarget {
                has_session: state.session.has_session(&peer_id),
                pending_outgoing: contact_state == ContactState::PendingOutgoing,
                peer_id,
                online,
            }
        })
        .collect()
}

/// Warm one peer. Runs on a worker thread: establishment
/// and DHT lookup block on the node task.
fn warm_one(state: &Arc<AppState>, target: &WarmTarget) {
    let peer_id = &target.peer_id;
    let session_due = !target.has_session || state.session.pq_rekey_due(peer_id);
    if session_due {
        // Deterministic initiator for accepted contacts
        // (lexicographically-first endpoint id), matching
        // the identity-exchange and DHT-refresh triggers,
        // so both sides never glare-initiate the same
        // ratchet. Our own pending request is always ours
        // to drive. The non-initiator still warms the
        // connection below, and the initiator's identity +
        // Initiate land on that warm path.
        let we_initiate =
            target.pending_outgoing || state.local_peer_id.as_str() < peer_id.as_str();
        if we_initiate {
            if let Err(e) = crate::establish_peer_session(state, peer_id) {
                warn!("warm session setup for {peer_id} deferred: {e}");
            }
            return;
        }
    }
    // Connection warm: dial (or confirm the pooled
    // connection) ahead of need. Address first from the
    // known set, else one DHT lookup — a peer we have no
    // route to cannot be warmed, and the lookup result is
    // cached for the real send either way.
    let addr = state
        .peer_addr(peer_id)
        .or_else(|| state.lookup_peer_via_dht(peer_id));
    let Some(addr) = addr else {
        return;
    };
    if state
        .node_tx
        .try_send(NodeRequest::WarmConnection { addr })
        .is_err()
    {
        warn!("warm connection for {peer_id}: node queue full");
    }
}

/// Housekeeping tick: one warm round when due. `force`
/// (network change) bypasses the cadence throttle — every
/// pooled path and NAT mapping just died, so re-warming
/// now is exactly the instant-reconnect the user feels.
pub fn tick(state: &Arc<AppState>, force: bool) {
    let Some(cadence) = cadence_millis(state) else {
        return;
    };
    let now = now_millis();
    let last = LAST_ROUND_MILLIS.load(Ordering::Relaxed);
    if !force && now.saturating_sub(last) < cadence {
        return;
    }
    if ROUND_IN_FLIGHT.swap(true, Ordering::Relaxed) {
        return;
    }
    LAST_ROUND_MILLIS.store(now, Ordering::Relaxed);
    let state = Arc::clone(state);
    std::thread::spawn(move || {
        let targets = collect_targets(&state);
        let total = targets.len();
        let (batch, next_cursor) = select_batch(
            targets,
            ROTATION_CURSOR.load(Ordering::Relaxed),
            WARM_BATCH_PER_ROUND,
        );
        ROTATION_CURSOR.store(next_cursor, Ordering::Relaxed);
        if !batch.is_empty() {
            info!(
                "warm pool round: {} of {total} contact(s), {} session-less",
                batch.len(),
                batch.iter().filter(|target| !target.has_session).count()
            );
            // Bounded worker fan-out: establishment blocks,
            // so each worker takes a strided slice.
            std::thread::scope(|scope| {
                for worker in 0..WARM_WORKERS.min(batch.len()) {
                    let state = &state;
                    let batch = &batch;
                    scope.spawn(move || {
                        for target in batch.iter().skip(worker).step_by(WARM_WORKERS) {
                            warm_one(state, target);
                        }
                    });
                }
            });
        }
        ROUND_IN_FLIGHT.store(false, Ordering::Relaxed);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(peer_id: &str, has_session: bool, online: bool) -> WarmTarget {
        WarmTarget {
            peer_id: peer_id.to_string(),
            pending_outgoing: false,
            has_session,
            online,
        }
    }

    #[test]
    fn session_less_and_online_warm_first() {
        let targets = vec![
            target("d", true, false),
            target("c", true, true),
            target("b", false, false),
            target("a", false, true),
        ];
        let (batch, _) = select_batch(targets, 0, 4);
        let order: Vec<&str> = batch.iter().map(|t| t.peer_id.as_str()).collect();
        assert_eq!(order, ["a", "c", "b", "d"]);
    }

    #[test]
    fn rotation_covers_tail_and_never_drops_session_less() {
        let mut targets = vec![target("urgent", false, false)];
        for index in 0..10 {
            targets.push(target(&format!("peer{index:02}"), true, false));
        }
        let mut seen = HashSet::new();
        let mut cursor = 0;
        for _ in 0..4 {
            let (batch, next) = select_batch(targets.clone(), cursor, 4);
            cursor = next;
            assert_eq!(batch.len(), 4);
            assert_eq!(batch[0].peer_id, "urgent");
            for picked in &batch[1..] {
                seen.insert(picked.peer_id.clone());
            }
        }
        assert_eq!(seen.len(), 10, "every tail contact reached by rotation");
    }

    #[test]
    fn small_list_is_one_batch() {
        let targets = vec![target("a", true, true), target("b", false, false)];
        let (batch, cursor) = select_batch(targets, 7, 24);
        assert_eq!(batch.len(), 2);
        assert_eq!(cursor, 0);
    }
}
