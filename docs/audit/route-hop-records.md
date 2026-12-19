# Per-message route hop records

Innovation slice (core + UI), 2026-12-19.

## Gap

The delivery planner learned aggregate per-peer route health and
the message-journey sheet showed recorded receipt events, but
neither could answer "what path did *this* message take?" Direct
flush timeouts, relay bind rejects, custody deposits and carrier
receipts all happened with no per-message record; past custody
could not be claimed at all once the pending deposit was dropped.

## What shipped

- Core `crates/aether-messaging/src/route_hops.rs`:
  `RouteHopBook` — per-message ordered hops
  (`RouteKind` × `HopOutcome`: Sent / RelayBound / Failed /
  TimedOut / Deposited / CarrierAccepted / Expired), peer id,
  end time, measured latency. Bounded: 32 hops/message
  (earlier counted in `dropped_earlier`), 500 messages,
  90-day retention prune on write, identical consecutive hops
  within 2 s deduped, `forget()` on message delete.
- App `crates/aether-app/src/route_hops_app.rs`: persisted in
  the encrypted store (`app_state` key `route_hop_book`),
  local-only, never transmitted.
- Record points (only where the outcome is really known):
  direct outbox flush result in `lib.rs`; relay `Bound` /
  reject-close / bind timeout, custody deposit created,
  verified carrier receipt, deposit expiry in
  `relay_forward_app.rs`.
- Media/group scopes (2026-12-19 follow-up): hops carry a
  `HopScope` (`Message` default, `Media`, `GroupMember`;
  pre-scope records read back as `Message` and stay
  byte-identical on re-serialise) plus a `Queued` outcome
  for "no dial was possible". Recorded: immediate media
  chunk transfer sent/failed with latency, bulk-deferred
  media queued by policy, deferred chunk resend in the
  queued flush (distinct from the envelope hop after it),
  and per-member group fan-out sent/failed/queued at send
  time plus retry sent/failed/expired (TTL or retry budget
  spent) in `flush_pending_group_deliveries`. Group hops
  persist via `record_many` — one load/save for the whole
  fan-out, not one per member. Journey labels name what
  moved EN/BN ("Media transfer failed", "Group copy queued
  for member" + member name).
- UI: message-journey sheet renders hops oldest-first EN/BN
  with time, latency and peer/carrier name; dropped-earlier
  and no-record states are explicit; carrier acceptance is
  worded as not delivery; the redundant "Left this device"
  step is skipped when real hops exist.
- Privacy: hop record is dropped on delete-for-everyone and
  on disappearing-message sweep.

## Honest limits

- The 32-hop per-message cap still applies: a group larger
  than that keeps the most recent 32 member hops and counts
  the rest in `dropped_earlier` (the journey says earlier
  attempts were not kept). Media in groups is still not
  wired at all, so there is no group-media hop to record.
  Edit/delete/reaction/poll fan-out hops are not recorded —
  only the message's own copies.
- Incoming messages have no hop record on this device (the
  sender's path is theirs to record).
- Compile/test not locally proven (parallel-agent build-lock
  contention); integrator must run fmt / clippy
  `-D warnings` / workspace tests + manual CI.
- Two-phone proof owed: direct timeout → custody deposit →
  carrier accept → delivered, journey sheet shows each hop.
