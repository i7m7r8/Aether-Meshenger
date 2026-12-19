//! Adaptive Delivery Planner wiring: persists the learned
//! route-health book in the encrypted store and gates queued
//! flushes per peer with the planner's adaptive retry delay.
//!
//! Before this, every flush cycle re-dialled every queued peer
//! with a 10 s timeout, however often that peer had just timed
//! out — burning battery and delaying reachable peers behind
//! unreachable ones. Now a failed flush records the outcome,
//! and the peer is not re-dialled until its learned retry time;
//! a success clears the gate immediately. The gate never drops
//! mail: the record stays queued, and a peer coming online
//! (presence/LAN sighting) can call [`clear_gate`] to flush now.
//!
//! Relay and custody outcomes feed the same book through
//! [`record_route_outcome`]: a relay `Bound` is a relay-route
//! success, `Reject`/`Closed`/bind-timeout before `Bound` is a
//! failure, a verified custody receipt is a custody-route
//! success, and a deposit expiring unreceipted is a failure.
//! Neither is ever treated as message delivery — that still
//! needs the recipient's own delivered receipt. Fallback
//! attempts consume [`planned_fallback_routes`], so a route the
//! circuit breaker has parked is skipped while the other route
//! is live, and learned health decides which is tried first.

use std::collections::BTreeMap;

use aether_messaging::delivery_planner::{
    DeliveryPlanner, PlanConstraints, RouteExplanation, RouteKind,
};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::{AppState, now_millis};

const APP_STATE_KEY: &str = "delivery_planner";

#[derive(Default, Serialize, Deserialize)]
struct PlannerBook {
    planner: DeliveryPlanner,
    /// Peer id -> earliest next flush attempt (epoch millis).
    next_retry_millis: BTreeMap<String, i64>,
    /// Peer id -> consecutive failed flushes (jitter input).
    attempts: BTreeMap<String, u32>,
}

fn load(state: &AppState) -> PlannerBook {
    state
        .store
        .get_app_state(APP_STATE_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save(state: &AppState, book: &PlannerBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_KEY, book) {
        warn!("delivery planner book could not be persisted: {e}");
    }
}

/// Whether a queued flush to `peer_id` may dial now. A gated
/// peer is skipped this cycle; its mail stays queued.
pub(crate) fn may_flush_now(state: &AppState, peer_id: &str) -> bool {
    let book = load(state);
    #[allow(clippy::cast_possible_wrap)]
    let now = now_millis() as i64;
    book.next_retry_millis
        .get(peer_id)
        .is_none_or(|&next| next <= now)
}

/// Record a direct-route flush outcome and update the retry
/// gate: success clears it, failure sets the planner's
/// adaptive delay (stretched for bulk on constrained links).
pub(crate) fn record_flush_outcome(
    state: &AppState,
    peer_id: &str,
    success: bool,
    latency_millis: u64,
    bulk_payload: bool,
    constrained_link: bool,
) {
    let mut book = load(state);
    #[allow(clippy::cast_possible_wrap)]
    let now = now_millis() as i64;
    book.planner
        .record_outcome(peer_id, RouteKind::Direct, success, latency_millis, now);
    if success {
        book.next_retry_millis.remove(peer_id);
        book.attempts.remove(peer_id);
    } else {
        let attempt = book.attempts.entry(peer_id.to_string()).or_insert(0);
        *attempt = attempt.saturating_add(1);
        let plan = book.planner.plan(
            peer_id,
            &[RouteKind::Direct, RouteKind::Relay, RouteKind::Custody],
            PlanConstraints {
                constrained_link,
                bulk_payload,
            },
            *attempt,
            now,
        );
        #[allow(clippy::cast_possible_wrap)]
        let next = now.saturating_add(plan.retry_delay_millis as i64);
        book.next_retry_millis.insert(peer_id.to_string(), next);
    }
    save(state, &book);
}

/// Record one relay/custody route outcome in the learned book.
/// Deliberately does not touch the direct-flush retry gate: a
/// relay bind or custody receipt proves that route worked, not
/// that the peer is directly dialable or the mail delivered.
pub(crate) fn record_route_outcome(
    state: &AppState,
    peer_id: &str,
    route: RouteKind,
    success: bool,
    latency_millis: u64,
) {
    let mut book = load(state);
    #[allow(clippy::cast_possible_wrap)]
    let now = now_millis() as i64;
    book.planner
        .record_outcome(peer_id, route, success, latency_millis, now);
    save(state, &book);
}

/// Pure fallback ranking, split out for tests: relay/custody in
/// learned order, parked routes dropped while a live one exists.
fn fallback_routes(
    planner: &DeliveryPlanner,
    peer_id: &str,
    attempt: u32,
    now: i64,
) -> Vec<RouteKind> {
    planner
        .plan(
            peer_id,
            &[RouteKind::Relay, RouteKind::Custody],
            PlanConstraints::default(),
            attempt,
            now,
        )
        .routes
}

/// Fallback routes to attempt after a direct flush failure, in
/// planner order. Both are attempted unless the circuit breaker
/// has parked one (then only the live route runs); when both
/// are parked the planner still returns the least-bad one, so
/// queued mail always keeps a path.
pub(crate) fn planned_fallback_routes(state: &AppState, peer_id: &str) -> Vec<RouteKind> {
    let book = load(state);
    #[allow(clippy::cast_possible_wrap)]
    let now = now_millis() as i64;
    let attempt = book.attempts.get(peer_id).copied().unwrap_or(0);
    fallback_routes(&book.planner, peer_id, attempt, now)
}

/// Routes a queued flush can actually attempt, in static
/// preference order. LAN is not listed separately: a LAN
/// address is dialled by the direct route, so inventing a
/// fourth row would claim a path the flush never takes.
pub(crate) const FLUSH_ROUTES: [RouteKind; 3] =
    [RouteKind::Direct, RouteKind::Relay, RouteKind::Custody];

/// Snapshot for the route-explanation sheet: the planner's
/// current try-order with learned evidence, plus the retry
/// gate (`Some((remaining_ms, attempts))` while this peer is
/// parked between flushes). Read-only; opening the sheet
/// never dials or changes the book.
pub(crate) fn explain_peer(
    state: &AppState,
    peer_id: &str,
) -> (Vec<RouteExplanation>, Option<(i64, u32)>) {
    let book = load(state);
    #[allow(clippy::cast_possible_wrap)]
    let now = now_millis() as i64;
    let rows = book.planner.explain(peer_id, &FLUSH_ROUTES, now);
    let gate = book
        .next_retry_millis
        .get(peer_id)
        .filter(|&&next| next > now)
        .map(|&next| (next - now, book.attempts.get(peer_id).copied().unwrap_or(0)));
    (rows, gate)
}

/// Peer sighted online (presence/LAN): drop its retry gate so
/// queued mail flushes on the next cycle instead of waiting
/// out a delay learned while it was unreachable.
pub(crate) fn clear_gate(state: &AppState, peer_id: &str) {
    let mut book = load(state);
    if book.next_retry_millis.remove(peer_id).is_some() {
        book.attempts.remove(peer_id);
        save(state, &book);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_defaults_to_relay_then_custody() {
        let planner = DeliveryPlanner::new();
        assert_eq!(
            fallback_routes(&planner, "peer-a", 0, 1_000),
            vec![RouteKind::Relay, RouteKind::Custody]
        );
    }

    #[test]
    fn relay_failures_park_relay_and_custody_successes_reorder() {
        let mut planner = DeliveryPlanner::new();
        // Three bind failures trip the relay breaker; custody
        // receipts keep succeeding, so only custody is offered.
        for i in 0..3 {
            planner.record_outcome("peer-a", RouteKind::Relay, false, 90_000, i * 1_000);
            planner.record_outcome("peer-a", RouteKind::Custody, true, 1_000, i * 1_000);
        }
        assert_eq!(
            fallback_routes(&planner, "peer-a", 1, 10_000),
            vec![RouteKind::Custody]
        );
        // After the breaker cooldown relay is probed again, but
        // learned custody health still ranks it first.
        let later = 10_000 + aether_messaging::delivery_planner::BREAKER_BASE_COOLDOWN_MILLIS + 1;
        assert_eq!(
            fallback_routes(&planner, "peer-a", 2, later),
            vec![RouteKind::Custody, RouteKind::Relay]
        );
    }

    #[test]
    fn both_parked_still_offers_least_bad_route() {
        let mut planner = DeliveryPlanner::new();
        for i in 0..3 {
            planner.record_outcome("peer-a", RouteKind::Relay, false, 90_000, i * 1_000);
            planner.record_outcome("peer-a", RouteKind::Custody, false, 90_000, i * 1_000);
        }
        let routes = fallback_routes(&planner, "peer-a", 1, 10_000);
        assert_eq!(routes.len(), 1);
    }
}
