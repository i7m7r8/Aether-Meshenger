# Innovation: Adaptive Delivery Planner

Novel serverless core feature (2026-12-19): per-peer learned
route health (EWMA success/latency for LAN/direct/relay/custody),
expected-cost route ordering, circuit breaker with half-open
probe, adaptive jittered retry delay stretched for bulk on
constrained links. No AI, no server, no telemetry: the book
lives in the encrypted store (`delivery_planner` app-state).

Wiring: queued flush records direct-route outcomes and is
gated per peer until the learned retry time; presence-Online
clears the gate. Relay/custody outcomes now feed the same
book: an initiated relay bind reaching `Bound` is a relay
success (latency = bind time), `Reject`/`Closed` before
`Bound` or 90 s without either is a relay failure and falls
back to a custody deposit; a verified custody receipt is a
custody success (latency = deposit-to-receipt) and a deposit
expiring unreceipted is a custody failure. Direct-flush
fallback consumes the planner order: relay/custody run in
learned order, a breaker-parked route is skipped while the
other is live, and both-parked still tries the least-bad one.

Honest limits: new peers get the static order; learning needs
real outcomes; a relay bind or custody receipt is route
success only, never delivery (that needs the recipient's
delivered receipt); no relay candidate at all records no
outcome (availability, not route health); the planner never
marks mail delivered and a gated peer's mail stays queued,
never dropped. Two-phone relay/custody learning proof is
still owed on device.

Route explanation UI (2026-12-19): chat long-press ->
Delivery route opens a sheet showing the planner's current
try-order (direct / peer relay / custody) with learned
success/latency from recorded outcomes only, breaker-resting
routes with remaining cooldown, and the retry-gate pause with
attempt count. No-data routes say the order is the default,
not evidence; groups show one row per member (fan-out).
Core: `DeliveryPlanner::explain`; app:
`delivery_planner_app::explain_peer` + `route_explain_app`.
Opening the sheet never dials. Device proof owed.
