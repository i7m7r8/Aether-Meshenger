//! Per-message route hop records, app wiring: persists the
//! [`RouteHopBook`] in the encrypted store and records hops
//! where attempts really end — direct outbox flush, media
//! chunk transfers, per-member group fan-out,
//! edit/delete frame fan-out and the reaction
//! pending-delivery lifecycle (`lib.rs`), relay bind
//! outcome and custody deposit/receipt/expiry
//! (`relay_forward_app.rs`).
//!
//! The book is local-only: never transmitted, so relays and
//! carriers learn nothing from it. The message-journey sheet
//! renders it as the message's real hop history; a message
//! with no record (sent before this existed, or pruned)
//! honestly shows none instead of a reconstructed path.

use aether_messaging::delivery_planner::RouteKind;
use aether_messaging::route_hops::{HopOutcome, HopScope, MessageHops, RouteHop, RouteHopBook};
use tracing::warn;

use crate::{AppState, now_millis};

const APP_STATE_KEY: &str = "route_hop_book";

fn load(state: &AppState) -> RouteHopBook {
    state
        .store
        .get_app_state(APP_STATE_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save(state: &AppState, book: &RouteHopBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_KEY, book) {
        warn!("route hop book could not be persisted: {e}");
    }
}

/// One finished route attempt to record. Group fan-out
/// builds one per member and persists them together with
/// [`record_many`], so a 200-member group is one encrypted
/// store write, not 200 load/save cycles.
pub(crate) struct HopInput {
    pub route: RouteKind,
    pub outcome: HopOutcome,
    pub scope: HopScope,
    pub peer_id: Option<String>,
    pub latency_millis: Option<u64>,
}

/// Record one finished route attempt for a message. Called
/// only at the point the attempt's outcome is known; a
/// collapsed duplicate writes nothing.
pub(crate) fn record(
    state: &AppState,
    message_id: &str,
    route: RouteKind,
    outcome: HopOutcome,
    peer_id: Option<&str>,
    latency_millis: Option<u64>,
) {
    record_many(
        state,
        message_id,
        [HopInput {
            route,
            outcome,
            scope: HopScope::Message,
            peer_id: peer_id.map(str::to_string),
            latency_millis,
        }],
    );
}

/// Record several finished attempts for one message with a
/// single load/save of the hop book. Collapsed duplicates
/// write nothing.
pub(crate) fn record_many(
    state: &AppState,
    message_id: &str,
    hops: impl IntoIterator<Item = HopInput>,
) {
    let mut book = load(state);
    let at_millis = now_millis();
    let mut recorded = false;
    for hop in hops {
        recorded |= book.record(
            message_id,
            RouteHop {
                route: hop.route,
                outcome: hop.outcome,
                scope: hop.scope,
                peer_id: hop.peer_id,
                at_millis,
                latency_millis: hop.latency_millis,
            },
        );
    }
    if recorded {
        save(state, &book);
    }
}

/// Hop record for the journey sheet, if one was kept.
pub(crate) fn hops_for(state: &AppState, message_id: &str) -> Option<MessageHops> {
    load(state).get(message_id).cloned()
}

/// Drop a deleted message's hop record with the message.
pub(crate) fn forget(state: &AppState, message_id: &str) {
    let mut book = load(state);
    if book.forget(message_id) {
        save(state, &book);
    }
}
