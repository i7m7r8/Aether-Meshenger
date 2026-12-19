# Group call readiness gate

Innovation slice: the 1:1 pre-call readiness gate
(`call_readiness_app`) now has a group form. Before this,
`start_group_call` / `accept_group_invite` bypassed every
local check the 1:1 path enforces — permission off,
always-relay with no TURN (fail-closed policy silently
ignored on group legs), another call live, or a roster
where nobody could be sealed/dialled all rang locally
into legs that could never connect.

## Gate

Pure `assess_group` in `call_readiness_app.rs` over local
facts only (no probe, no per-member DHT lookup — group
`send_frame` dials known addresses only, and the gate
says so instead of promising DHT reach):

- Member reachable = not blocked + ratchet session
  (group frames and leg signalling are sealed) + known
  address. Exact `reachable/total` and known-online
  counts ride in the report and the UI pill.
- Blocked (fail fast, before hosting/history/invites on
  start; invite left pending on accept so granting a
  permission or finishing the other call allows a retry
  inside the ring window): already in a call (1:1 or
  group), mic/camera permission off, always-relay with
  no TURN, no members, zero reachable members.
- Warnings (pill, call proceeds): partial reachability
  (starts with the reachable subset, counts shown —
  never silent truncation), nobody known online, no
  STUN/TURN, constrained link, no video encoder, full
  4-person video mesh fan-out (uplink carries a packet
  copy per leg; audio suggested on constrained links).

## UI

`on_start_group_call` sets the same readiness pill as
1:1 (verdict colour + EN/BN text with exact counts)
while legs ring/connect; `sync_call_ui` clears it when
nothing is live. Blocked starts surface the specific
error with the next step.

## Honest limits

- Local facts only: a Ready verdict means nothing known
  blocks the call, not that every leg connects — far-side
  NAT is known only once ICE runs.
- Presence unknown never blocks (privacy-hidden reads
  unknown, not offline).
- Compile/test: pure assessor standalone rustc 13/13
  (8 existing 1:1 + 5 group); integrated
  fmt/clippy `-D warnings`/workspace test + manual CI is
  the verdict for the lib/group wiring. Multi-phone group
  readiness (partial roster, permission-off accept retry)
  still needs device proof.
