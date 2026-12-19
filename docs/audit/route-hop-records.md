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
- Edit/delete/reaction scopes (2026-12-19 follow-up):
  `HopScope::{Edit, Delete, Reaction}`. Edit/delete frames
  fan out through `fan_out_envelope_with_hops` — one hop per
  recipient device (1:1 peer, group member, linked device),
  `Sent` only on node-confirmed send, `Failed` for no
  address/session or unconfirmed send; these frames have no
  retry queue, so nothing records a fake `Queued`. A
  recipient list that cannot be resolved is one peer-less
  `Failed` hop. Reactions record their real
  pending-delivery lifecycle: `Queued` at toggle (one per
  recipient), `Sent`/`Failed` from both the immediate node
  send and `flush_pending_reactions`,
  with measured latency. Journey labels EN/BN name the frame
  ("Delete frame could not reach peer" + name).
- UI: message-journey sheet renders hops oldest-first EN/BN
  with time, latency and peer/carrier name; dropped-earlier
  and no-record states are explicit; carrier acceptance is
  worded as not delivery; the redundant "Left this device"
  step is skipped when real hops exist.
- Privacy: hop record is dropped on disappearing-message
  sweep. Delete-for-everyone now *keeps* the tombstone's
  record (body wiped): the delete fan-out hops are the only
  evidence of who received the delete, and the journey sheet
  on the tombstone is where that answer lives. The record
  is still local-only, encrypted, capped and pruned.

## Honest limits

- The 32-hop per-message cap still applies: a group larger
  than that keeps the most recent 32 member hops and counts
  the rest in `dropped_earlier` (the journey says earlier
  attempts were not kept). Media in groups is still not
  wired at all, so there is no group-media hop to record.
  Edit/delete/reaction hops share the same 32-hop cap.
  Poll/pin/live-location fan-out hops are not recorded.
  Group reactions now fan out to every member (no size
  limit): `toggle_reaction` resolves all recipients, the
  pending-reaction store key is (message, peer, emoji) with
  legacy (message, emoji) rows re-keyed on store open, and
  each member's copy retries independently inside the online
  window —
  so a group reaction records each member's lifecycle,
  subject to the same 32-hop cap above.
- Incoming messages have no hop record on this device (the
  sender's path is theirs to record).
- Compile/test not locally proven (parallel-agent build-lock
  contention); integrator must run fmt / clippy
  `-D warnings` / workspace tests + manual CI.
- Two-phone proof owed: direct timeout → custody deposit →
  carrier accept → delivered, journey sheet shows each hop.
