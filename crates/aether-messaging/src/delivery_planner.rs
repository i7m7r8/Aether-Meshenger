//! Adaptive Delivery Planner — learned, serverless route choice.
//!
//! Innovation: instead of a fixed "try direct, then relay"
//! ladder with a fixed retry timer, the planner learns
//! per-peer route health from real delivery outcomes and plans
//! each flush:
//!
//! - Every route kind (LAN, direct internet, live peer relay) keeps an EWMA of success rate and latency
//!   plus a consecutive-failure streak per peer.
//! - [`DeliveryPlanner::plan`] orders the routes the caller says
//!   are currently available by expected cost
//!   (`latency / success_probability`, with a privacy/energy
//!   surcharge per route kind), so a peer whose direct route
//!   keeps timing out behind CGNAT stops burning 10 s per flush
//!   on it and goes relay-first, while a LAN peer stays LAN-first.
//! - A circuit breaker parks a route after repeated failures for
//!   an exponentially growing cooldown; one probe is allowed
//!   after cooldown (half-open), success closes the breaker.
//! - Retry delay is adaptive: base backoff grows with the peer's
//!   overall failure streak, shrinks when any route recently
//!   succeeded, is stretched on battery-saver/metered links for
//!   bulk payloads, and is deterministically jittered per
//!   (peer, attempt) so two phones do not retry in lockstep.
//!   No AI, no server, no telemetry leaves the device: the book
//!   is local state the app persists in its encrypted store.
//!
//! Honest limits: learning needs outcomes, so a brand-new peer
//! gets the sensible static order (LAN < direct < relay). The planner never invents a route the caller did
//! not offer, never marks anything delivered, and a parked
//! route is only skipped while another route exists — if every
//! offered route is parked, the least-bad one is still tried.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Route kinds the planner can rank. The caller offers the
/// subset that is actually available right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    /// Direct internet dial (DHT/STUN-resolved address).
    Direct,
    /// Through a consenting peer relay.
    Relay,
    /// A route kind from an older/newer build (e.g. the
    /// removed offline custody route in a persisted planner
    /// book). Parses so the book still loads; it is never
    /// offered or planned — online-only P2P has no
    /// store-and-forward custody.
    #[serde(other)]
    Unknown,
}

impl RouteKind {
    /// All kinds, static preference order.
    pub const ALL: [Self; 2] = [Self::Direct, Self::Relay];

    /// Energy/privacy surcharge in expected-cost milliseconds:
    /// relay exposes metadata to a third peer, so it must
    /// *win on evidence*, not by default. `Unknown` (legacy
    /// offline routes) is priced out and filtered from plans.
    fn surcharge_ms(self) -> f64 {
        match self {
            Self::Direct => 50.0,
            Self::Relay => 400.0,
            Self::Unknown => 1_000_000.0,
        }
    }

    /// Prior latency guess before any outcome is observed.
    fn prior_latency_ms(self) -> f64 {
        match self {
            Self::Direct => 600.0,
            Self::Relay => 1_200.0,
            Self::Unknown => 5_000.0,
        }
    }
}

/// Learned health of one (peer, route) pair.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouteHealth {
    /// EWMA success probability in `0.0..=1.0`.
    pub success_ewma: f64,
    /// EWMA latency of successful attempts, milliseconds.
    pub latency_ewma_ms: f64,
    /// Outcomes observed so far.
    pub samples: u32,
    /// Consecutive failures since the last success.
    pub failure_streak: u32,
    /// Circuit-breaker: route parked until this epoch millis.
    pub parked_until_millis: i64,
}

impl RouteHealth {
    fn prior(kind: RouteKind) -> Self {
        Self {
            success_ewma: 0.7,
            latency_ewma_ms: kind.prior_latency_ms(),
            samples: 0,
            failure_streak: 0,
            parked_until_millis: 0,
        }
    }

    /// Expected cost of one attempt: latency paid per success.
    fn expected_cost_ms(&self, kind: RouteKind) -> f64 {
        // A persisted book is untrusted input on load: NaN or
        // infinite EWMA values must not poison route ordering.
        let success = if self.success_ewma.is_finite() {
            self.success_ewma
        } else {
            0.7
        };
        let latency = if self.latency_ewma_ms.is_finite() {
            self.latency_ewma_ms.clamp(0.0, 600_000.0)
        } else {
            kind.prior_latency_ms()
        };
        latency / success.clamp(0.02, 1.0) + kind.surcharge_ms()
    }
}

/// Conditions the caller reports for this flush.
#[derive(Clone, Copy, Debug, Default)]
pub struct PlanConstraints {
    /// Battery saver or metered link: stretch bulk retries.
    pub constrained_link: bool,
    /// Payload is bulk media (not text/small).
    pub bulk_payload: bool,
}

/// One flush plan: try routes in this order; if all fail, wait
/// `retry_delay_millis` before the next flush for this peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryPlan {
    /// Offered routes, best first. Never empty when the caller
    /// offered at least one route.
    pub routes: Vec<RouteKind>,
    /// Adaptive delay before retrying this peer after a fully
    /// failed flush.
    pub retry_delay_millis: u64,
}

/// Failures in a row before the circuit breaker parks a route.
pub const BREAKER_THRESHOLD: u32 = 3;
/// First breaker cooldown; doubles per extra failure, capped.
pub const BREAKER_BASE_COOLDOWN_MILLIS: i64 = 15_000;
/// Breaker cooldown cap (60 s): online retry only, never an
/// offline queue parked for later delivery.
pub const BREAKER_MAX_COOLDOWN_MILLIS: i64 = 60_000;
/// Retry delay floor / cap.
pub const RETRY_MIN_MILLIS: u64 = 2_000;
/// Retry delay cap (30 s): retries happen only inside the
/// short online window while the app is running; after that
/// the message is failed, not queued for an offline peer.
pub const RETRY_MAX_MILLIS: u64 = 30_000;
/// Most peers with learned route health held at once. The book
/// is persisted and peer ids are caller/peer influenced, so an
/// uncapped book grows without bound; outcomes for new peers
/// past the cap are simply not learned (the static order still
/// plans for them).
pub const MAX_TRACKED_PEERS: usize = 4_096;

const EWMA_ALPHA: f64 = 0.35;

/// One route row of [`DeliveryPlanner::explain`]: what the
/// planner would try, in which order, and the learned evidence
/// behind it. `rank: None` means the circuit breaker has this
/// route parked while a live route exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteExplanation {
    /// Which route this row describes.
    pub kind: RouteKind,
    /// 1-based try-order in the current plan, if planned.
    pub rank: Option<usize>,
    /// Real outcomes recorded for this peer+route.
    pub samples: u32,
    /// Learned success rate percent; `None` before any sample.
    pub success_pct: Option<u32>,
    /// Learned successful-attempt latency; `None` before any
    /// sample.
    pub latency_ms: Option<u64>,
    /// Consecutive failures since the last success.
    pub failure_streak: u32,
    /// Milliseconds until the breaker lets this route probe
    /// again; 0 when not parked.
    pub parked_remaining_ms: i64,
}

/// The planner book: per-peer, per-route learned health.
/// Persisted by the app in its encrypted store.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DeliveryPlanner {
    peers: BTreeMap<String, BTreeMap<RouteKind, RouteHealth>>,
}

/// Deadline of a reconnect-backoff deferral
/// (`DialDecision::BackoffUntil` in the connection
/// manager), if `error_message` is that deferral: the
/// background dial was refused locally and *no dial
/// happened*, so the error proves nothing about the
/// route and must never be learned as a route failure —
/// doing so parked the direct route in the breaker and
/// pushed the retry gate out on every deferred flush, a
/// self-reinforcing stall for queued mail.
///
/// The deferral reaches this layer only as error text
/// (the node flattens it to a transport error string:
/// `reconnect backoff until {deadline} (background dial
/// deferred; user send/call forces)`, possibly wrapped
/// in `transport error:` prefixes), so this matches that
/// exact shape — marker, decimal deadline, deferral
/// suffix — and nothing looser: an unrelated error that
/// merely mentions backoff is a real failure.
#[must_use]
pub fn backoff_deferred_until(error_message: &str) -> Option<u64> {
    let rest = error_message.split_once("reconnect backoff until ")?.1;
    let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 {
        return None;
    }
    let (digits, tail) = rest.split_at(digits_len);
    if !tail.starts_with(" (background dial deferred") {
        return None;
    }
    digits.parse().ok()
}

impl DeliveryPlanner {
    /// Empty planner (static order until outcomes arrive).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one flush attempt's outcome, unless it never
    /// dialled: a failed attempt whose error is a
    /// reconnect-backoff deferral (see
    /// [`backoff_deferred_until`]) records nothing — no
    /// failure streak, no breaker park, no EWMA sample —
    /// and returns `false`. The caller must likewise not
    /// advance its retry gate or attempt count for a
    /// `false` return (parking the gate at the deferral
    /// deadline itself is fine; learning a failure is
    /// not). Every other outcome records exactly like
    /// [`DeliveryPlanner::record_outcome`] and returns
    /// `true`. `error_message` is the attempt error's
    /// text, `None` on success or timeout.
    pub fn record_attempt_outcome(
        &mut self,
        peer_id: &str,
        route: RouteKind,
        success: bool,
        latency_millis: u64,
        now_millis: i64,
        error_message: Option<&str>,
    ) -> bool {
        if !success
            && error_message.is_some_and(|message| backoff_deferred_until(message).is_some())
        {
            return false;
        }
        self.record_outcome(peer_id, route, success, latency_millis, now_millis);
        true
    }

    /// Record one real attempt outcome. `latency_millis` is the
    /// measured attempt duration (success or timeout).
    /// Callers holding an attempt error should prefer
    /// [`DeliveryPlanner::record_attempt_outcome`], so a
    /// backoff deferral (no dial) is never learned as a
    /// route failure.
    pub fn record_outcome(
        &mut self,
        peer_id: &str,
        route: RouteKind,
        success: bool,
        latency_millis: u64,
        now_millis: i64,
    ) {
        if route == RouteKind::Unknown || peer_id.is_empty() || peer_id.len() > 512 {
            return;
        }
        if !self.peers.contains_key(peer_id) && self.peers.len() >= MAX_TRACKED_PEERS {
            return;
        }
        let health = self
            .peers
            .entry(peer_id.to_string())
            .or_default()
            .entry(route)
            .or_insert_with(|| RouteHealth::prior(route));
        if !health.success_ewma.is_finite() {
            health.success_ewma = 0.7;
        }
        if !health.latency_ewma_ms.is_finite() {
            health.latency_ewma_ms = route.prior_latency_ms();
        }
        let outcome = if success { 1.0 } else { 0.0 };
        health.success_ewma += EWMA_ALPHA * (outcome - health.success_ewma);
        health.success_ewma = health.success_ewma.clamp(0.0, 1.0);
        if success {
            #[expect(clippy::cast_precision_loss)]
            let sample = latency_millis.clamp(1, 600_000) as f64;
            health.latency_ewma_ms += EWMA_ALPHA * (sample - health.latency_ewma_ms);
            health.failure_streak = 0;
            health.parked_until_millis = 0;
        } else {
            health.failure_streak = health.failure_streak.saturating_add(1);
            if health.failure_streak >= BREAKER_THRESHOLD {
                let extra = health.failure_streak - BREAKER_THRESHOLD;
                let cooldown = BREAKER_BASE_COOLDOWN_MILLIS
                    .saturating_mul(1_i64 << extra.min(5))
                    .min(BREAKER_MAX_COOLDOWN_MILLIS);
                health.parked_until_millis = now_millis.saturating_add(cooldown);
            }
        }
        health.samples = health.samples.saturating_add(1);
    }

    /// Plan one flush for `peer_id` over the routes the caller
    /// can actually attempt right now.
    #[must_use]
    pub fn plan(
        &self,
        peer_id: &str,
        offered: &[RouteKind],
        constraints: PlanConstraints,
        attempt: u32,
        now_millis: i64,
    ) -> DeliveryPlan {
        let learned = self.peers.get(peer_id);
        let health_of = |kind: RouteKind| {
            learned
                .and_then(|routes| routes.get(&kind))
                .cloned()
                .unwrap_or_else(|| RouteHealth::prior(kind))
        };
        let mut seen = [false; 2];
        let mut ranked: Vec<(RouteKind, RouteHealth)> = offered
            .iter()
            .filter(|&&k| k != RouteKind::Unknown)
            .filter(|&&k| {
                // A duplicated offered route must not be tried
                // (or explained) twice.
                let slot = match k {
                    RouteKind::Direct => 0,
                    RouteKind::Relay => 1,
                    RouteKind::Unknown => 2,
                };
                slot < 2 && !std::mem::replace(&mut seen[slot], true)
            })
            .map(|&k| (k, health_of(k)))
            .collect();
        ranked.sort_by(|a, b| {
            a.1.expected_cost_ms(a.0)
                .partial_cmp(&b.1.expected_cost_ms(b.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        // Circuit breaker: skip parked routes while a live one
        // exists; if all are parked keep the least-bad single
        // route (online retry must always have a path).
        let live: Vec<RouteKind> = ranked
            .iter()
            .filter(|(_, h)| h.parked_until_millis <= now_millis)
            .map(|(k, _)| *k)
            .collect();
        let routes = if live.is_empty() {
            ranked.first().map_or_default(|(k, _)| vec![*k])
        } else {
            live
        };

        // Adaptive retry: grow with the worst current failure
        // streak among offered routes, shrink toward the floor
        // when the best route is healthy.
        let worst_streak = ranked
            .iter()
            .map(|(_, h)| h.failure_streak)
            .max()
            .unwrap_or(0);
        let best_success = ranked
            .iter()
            .map(|(_, h)| {
                if h.success_ewma.is_finite() {
                    h.success_ewma
                } else {
                    0.0
                }
            })
            .fold(0.0_f64, f64::max);
        let mut delay = RETRY_MIN_MILLIS
            .saturating_mul(1_u64 << worst_streak.min(6))
            .min(RETRY_MAX_MILLIS);
        if best_success > 0.85 && worst_streak == 0 {
            delay = RETRY_MIN_MILLIS;
        }
        if constraints.constrained_link && constraints.bulk_payload {
            delay = delay.saturating_mul(4).min(RETRY_MAX_MILLIS);
        }
        // Deterministic per-(peer, attempt) jitter ±25% so two
        // phones flushing to each other do not lockstep.
        let jitter = jitter_fraction(peer_id, attempt);
        #[expect(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let jittered = (delay as f64 * (0.75 + 0.5 * jitter)) as u64;
        DeliveryPlan {
            routes,
            retry_delay_millis: jittered.clamp(RETRY_MIN_MILLIS / 2, RETRY_MAX_MILLIS),
        }
    }

    /// Explain the current plan for `peer_id` in plain data the
    /// UI can render: every offered route, planned ones first in
    /// try-order (1-based `rank`), breaker-parked ones last with
    /// `rank: None` and how long they stay parked. Learned
    /// figures are `None` until a real outcome was recorded —
    /// the prior guess is never dressed up as evidence.
    // Casts below are safe: success is clamped to 0..=100 and
    // latency to 0..=1h before conversion.
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    #[must_use]
    pub fn explain(
        &self,
        peer_id: &str,
        offered: &[RouteKind],
        now_millis: i64,
    ) -> Vec<RouteExplanation> {
        let plan = self.plan(peer_id, offered, PlanConstraints::default(), 0, now_millis);
        let mut seen_kinds: Vec<RouteKind> = Vec::new();
        let mut rows: Vec<RouteExplanation> = offered
            .iter()
            .filter(|&&kind| kind != RouteKind::Unknown)
            .filter(|&&kind| {
                if seen_kinds.contains(&kind) {
                    false
                } else {
                    seen_kinds.push(kind);
                    true
                }
            })
            .map(|&kind| {
                let health = self.health(peer_id, kind);
                let samples = health.map_or(0, |h| h.samples);
                RouteExplanation {
                    kind,
                    rank: plan
                        .routes
                        .iter()
                        .position(|&route| route == kind)
                        .map(|index| index + 1),
                    samples,
                    success_pct: health
                        .filter(|h| h.samples > 0)
                        .map(|h| (h.success_ewma.clamp(0.0, 1.0) * 100.0).round() as u32),
                    latency_ms: health
                        .filter(|h| h.samples > 0)
                        .map(|h| h.latency_ewma_ms.round().clamp(0.0, 3_600_000.0) as u64),
                    failure_streak: health.map_or(0, |h| h.failure_streak),
                    parked_remaining_ms: health.map_or(0, |h| {
                        h.parked_until_millis.saturating_sub(now_millis).max(0)
                    }),
                }
            })
            .collect();
        // Planned routes in try-order, then parked routes in
        // static preference order.
        rows.sort_by_key(|row| row.rank.unwrap_or(usize::MAX));
        rows
    }

    /// Health snapshot for diagnostics UI (peer, route, health).
    #[must_use]
    pub fn health(&self, peer_id: &str, route: RouteKind) -> Option<&RouteHealth> {
        self.peers.get(peer_id).and_then(|r| r.get(&route))
    }

    /// Forget a peer (contact deleted / blocked).
    pub fn forget(&mut self, peer_id: &str) {
        self.peers.remove(peer_id);
    }
}

/// Stable pseudo-random fraction in `0.0..1.0` from a hash of
/// (peer, attempt) — no RNG state, reproducible in tests.
fn jitter_fraction(peer_id: &str, attempt: u32) -> f64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in peer_id.bytes().chain(attempt.to_le_bytes()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    #[expect(clippy::cast_precision_loss)]
    let fraction = (hash % 10_000) as f64 / 10_000.0;
    fraction
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[RouteKind] = &RouteKind::ALL;

    #[test]
    fn new_peer_gets_static_order() {
        let planner = DeliveryPlanner::new();
        let plan = planner.plan("peer-a", ALL, PlanConstraints::default(), 0, 1_000);
        assert_eq!(plan.routes, vec![RouteKind::Direct, RouteKind::Relay]);
    }

    #[test]
    fn learned_failures_reorder_routes() {
        let mut planner = DeliveryPlanner::new();
        // Direct keeps timing out (CGNAT), relay succeeds fast.
        for i in 0..6 {
            planner.record_outcome("peer-a", RouteKind::Direct, false, 10_000, i * 1_000);
            planner.record_outcome("peer-a", RouteKind::Relay, true, 700, i * 1_000);
        }
        let plan = planner.plan(
            "peer-a",
            &[RouteKind::Direct, RouteKind::Relay],
            PlanConstraints::default(),
            0,
            100_000,
        );
        assert_eq!(plan.routes.first(), Some(&RouteKind::Relay));
    }

    #[test]
    fn circuit_breaker_parks_then_half_opens() {
        let mut planner = DeliveryPlanner::new();
        for i in 0..BREAKER_THRESHOLD {
            planner.record_outcome(
                "peer-a",
                RouteKind::Direct,
                false,
                10_000,
                i64::from(i) * 1_000,
            );
        }
        // Parked: direct skipped while relay is live.
        let plan = planner.plan(
            "peer-a",
            &[RouteKind::Direct, RouteKind::Relay],
            PlanConstraints::default(),
            0,
            10_000,
        );
        assert_eq!(plan.routes, vec![RouteKind::Relay]);
        // After cooldown the route is offered again (probe).
        let later = 10_000 + BREAKER_BASE_COOLDOWN_MILLIS + 1;
        let plan = planner.plan(
            "peer-a",
            &[RouteKind::Direct, RouteKind::Relay],
            PlanConstraints::default(),
            1,
            later,
        );
        assert!(plan.routes.contains(&RouteKind::Direct));
        // All parked: still one least-bad route, never empty.
        let plan = planner.plan(
            "peer-a",
            &[RouteKind::Direct],
            PlanConstraints::default(),
            0,
            10_000,
        );
        assert_eq!(plan.routes, vec![RouteKind::Direct]);
    }

    #[test]
    fn retry_delay_adapts_and_jitters() {
        let mut planner = DeliveryPlanner::new();
        let healthy = planner.plan("peer-a", ALL, PlanConstraints::default(), 0, 0);
        for i in 0..5 {
            planner.record_outcome("peer-a", RouteKind::Direct, false, 10_000, i * 1_000);
        }
        let failing = planner.plan("peer-a", ALL, PlanConstraints::default(), 0, 0);
        assert!(failing.retry_delay_millis > healthy.retry_delay_millis);
        // Bulk on a constrained link waits longer.
        let bulk = planner.plan(
            "peer-a",
            ALL,
            PlanConstraints {
                constrained_link: true,
                bulk_payload: true,
            },
            0,
            0,
        );
        assert!(bulk.retry_delay_millis >= failing.retry_delay_millis);
        // Jitter is deterministic per (peer, attempt) and bounded.
        let again = planner.plan("peer-a", ALL, PlanConstraints::default(), 0, 0);
        assert_eq!(again.retry_delay_millis, failing.retry_delay_millis);
        assert!(failing.retry_delay_millis <= RETRY_MAX_MILLIS);
    }

    #[test]
    fn serde_round_trip_and_forget() {
        let mut planner = DeliveryPlanner::new();
        planner.record_outcome("peer-a", RouteKind::Direct, true, 42, 0);
        let json = serde_json::to_string(&planner).unwrap();
        let back: DeliveryPlanner = serde_json::from_str(&json).unwrap();
        assert_eq!(back.health("peer-a", RouteKind::Direct).unwrap().samples, 1);
        let mut back = back;
        back.forget("peer-a");
        assert!(back.health("peer-a", RouteKind::Direct).is_none());
    }

    #[test]
    fn duplicate_and_unknown_routes_and_huge_latency_are_sane() {
        let mut planner = DeliveryPlanner::new();
        planner.record_outcome("peer-a", RouteKind::Unknown, true, 1, 0);
        assert!(planner.health("peer-a", RouteKind::Unknown).is_none());
        planner.record_outcome("peer-a", RouteKind::Direct, true, u64::MAX, 0);
        let health = planner.health("peer-a", RouteKind::Direct).unwrap();
        assert!(health.latency_ewma_ms.is_finite());
        assert!(health.latency_ewma_ms <= 600_000.0);
        let plan = planner.plan(
            "peer-a",
            &[
                RouteKind::Direct,
                RouteKind::Direct,
                RouteKind::Unknown,
                RouteKind::Relay,
                RouteKind::Relay,
            ],
            PlanConstraints::default(),
            0,
            1_000,
        );
        assert_eq!(plan.routes.len(), 2);
        assert_eq!(
            planner
                .explain("peer-a", &[RouteKind::Direct, RouteKind::Direct], 1_000)
                .len(),
            1
        );
    }

    #[test]
    fn explain_new_peer_shows_no_learned_figures() {
        let planner = DeliveryPlanner::new();
        let rows = planner.explain("peer-a", ALL, 1_000);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].kind, RouteKind::Direct);
        assert_eq!(rows[0].rank, Some(1));
        assert!(rows.iter().all(|row| row.samples == 0));
        assert!(rows.iter().all(|row| row.success_pct.is_none()));
        assert!(rows.iter().all(|row| row.latency_ms.is_none()));
    }

    #[test]
    fn explain_parked_route_last_without_rank() {
        let mut planner = DeliveryPlanner::new();
        for i in 0..3 {
            planner.record_outcome("peer-a", RouteKind::Direct, false, 10_000, i * 1_000);
        }
        planner.record_outcome("peer-a", RouteKind::Relay, true, 900, 3_000);
        let rows = planner.explain("peer-a", &[RouteKind::Direct, RouteKind::Relay], 4_000);
        assert_eq!(rows[0].kind, RouteKind::Relay);
        assert_eq!(rows[0].rank, Some(1));
        assert!(rows[0].success_pct.is_some_and(|pct| pct > 70));
        let direct = rows.last().expect("direct row");
        assert_eq!(direct.kind, RouteKind::Direct);
        assert_eq!(direct.rank, None);
        assert_eq!(direct.failure_streak, 3);
        assert!(direct.parked_remaining_ms > 0);
    }

    #[test]
    fn backoff_deferral_parses_only_the_exact_node_shape() {
        // As wrapped by the messaging/p2p error Displays.
        assert_eq!(
            backoff_deferred_until(
                "transport error: transport error: reconnect backoff until 1735689600000 \
                 (background dial deferred; user send/call forces)"
            ),
            Some(1_735_689_600_000)
        );
        // Mentions of backoff without the deferral shape
        // are real failures, never deferrals.
        assert_eq!(backoff_deferred_until("dial failed: backoff"), None);
        assert_eq!(
            backoff_deferred_until("reconnect backoff until soon (background dial deferred)"),
            None
        );
        assert_eq!(
            backoff_deferred_until("reconnect backoff until 123 (peer unreachable)"),
            None
        );
        assert_eq!(backoff_deferred_until("connection refused"), None);
    }

    #[test]
    fn backoff_deferred_attempt_records_no_planner_failure() {
        let deferred = "transport error: reconnect backoff until 999999 \
                        (background dial deferred; user send/call forces)";
        let mut planner = DeliveryPlanner::new();
        // Repeated deferrals: no sample, no streak, no park.
        for i in 0..5 {
            assert!(!planner.record_attempt_outcome(
                "peer-a",
                RouteKind::Direct,
                false,
                0,
                i * 1_000,
                Some(deferred),
            ));
        }
        assert!(planner.health("peer-a", RouteKind::Direct).is_none());
        let plan = planner.plan("peer-a", ALL, PlanConstraints::default(), 0, 10_000);
        assert_eq!(plan.routes, vec![RouteKind::Direct, RouteKind::Relay]);

        // A deferral after real outcomes leaves them intact.
        planner.record_outcome("peer-a", RouteKind::Direct, true, 500, 10_000);
        assert!(!planner.record_attempt_outcome(
            "peer-a",
            RouteKind::Direct,
            false,
            0,
            11_000,
            Some(deferred),
        ));
        let health = planner.health("peer-a", RouteKind::Direct).unwrap();
        assert_eq!(health.samples, 1);
        assert_eq!(health.failure_streak, 0);
        assert_eq!(health.parked_until_millis, 0);

        // Real failures and timeouts still record.
        assert!(planner.record_attempt_outcome(
            "peer-a",
            RouteKind::Direct,
            false,
            10_000,
            12_000,
            Some("transport error: connection refused"),
        ));
        assert!(planner.record_attempt_outcome(
            "peer-a",
            RouteKind::Direct,
            false,
            10_000,
            13_000,
            None,
        ));
        let health = planner.health("peer-a", RouteKind::Direct).unwrap();
        assert_eq!(health.samples, 3);
        assert_eq!(health.failure_streak, 2);
    }
}
