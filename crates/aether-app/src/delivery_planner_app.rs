//! Adaptive Delivery Planner wiring for online-only P2P.
//!
//! Persists learned direct/relay route health and gates the
//! short in-session online retry per peer. There is no
//! offline queue: a failed message retries only briefly while
//! the app is running and the peer may be reachable now, then
//! it is marked failed. Relay outcomes feed the same book; a
//! relay bind is never treated as message delivery.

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
    #[expect(clippy::cast_possible_wrap)]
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
    #[expect(clippy::cast_possible_wrap)]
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
            &[RouteKind::Direct, RouteKind::Relay],
            PlanConstraints {
                constrained_link,
                bulk_payload,
            },
            *attempt,
            now,
        );
        #[expect(clippy::cast_possible_wrap)]
        let next = now.saturating_add(plan.retry_delay_millis as i64);
        book.next_retry_millis.insert(peer_id.to_string(), next);
    }
    save(state, &book);
}

/// Record one live relay route outcome in the learned book.
/// Deliberately does not touch the direct-flush retry gate: a
/// relay bind proves that route worked, not that the peer is
/// directly dialable or the mail delivered.
pub(crate) fn record_route_outcome(
    state: &AppState,
    peer_id: &str,
    route: RouteKind,
    success: bool,
    latency_millis: u64,
) {
    let mut book = load(state);
    #[expect(clippy::cast_possible_wrap)]
    let now = now_millis() as i64;
    book.planner
        .record_outcome(peer_id, route, success, latency_millis, now);
    save(state, &book);
}

/// Pure fallback ranking: live peer relay only. There is no
/// custody/store-forward fallback in online-only P2P.
fn fallback_routes(
    planner: &DeliveryPlanner,
    peer_id: &str,
    attempt: u32,
    now: i64,
) -> Vec<RouteKind> {
    planner
        .plan(
            peer_id,
            &[RouteKind::Relay],
            PlanConstraints::default(),
            attempt,
            now,
        )
        .routes
}

/// Fallback routes after a direct failure: live peer relay
/// only, unless its breaker is parked.
pub(crate) fn planned_fallback_routes(state: &AppState, peer_id: &str) -> Vec<RouteKind> {
    let book = load(state);
    #[expect(clippy::cast_possible_wrap)]
    let now = now_millis() as i64;
    let attempt = book.attempts.get(peer_id).copied().unwrap_or(0);
    fallback_routes(&book.planner, peer_id, attempt, now)
}

/// Routes a queued flush can actually attempt, in static
/// preference order. LAN is not listed separately: a LAN
/// address is dialled by the direct route, so inventing a
/// fourth row would claim a path the flush never takes.
pub(crate) const FLUSH_ROUTES: [RouteKind; 2] = [RouteKind::Direct, RouteKind::Relay];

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
    #[expect(clippy::cast_possible_wrap)]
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
/// the short online retry runs on the next cycle.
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
    fn fallback_is_live_relay_only() {
        let planner = DeliveryPlanner::new();
        assert_eq!(
            fallback_routes(&planner, "peer-a", 0, 1_000),
            vec![RouteKind::Relay]
        );
        assert_eq!(FLUSH_ROUTES, [RouteKind::Direct, RouteKind::Relay]);
    }

    #[test]
    fn parked_relay_still_offers_least_bad_online_route() {
        let mut planner = DeliveryPlanner::new();
        for i in 0..3 {
            planner.record_outcome("peer-a", RouteKind::Relay, false, 90_000, i * 1_000);
        }
        // Online-only: no custody route appears as a fallback.
        assert_eq!(
            fallback_routes(&planner, "peer-a", 1, 10_000),
            vec![RouteKind::Relay]
        );
    }
}
