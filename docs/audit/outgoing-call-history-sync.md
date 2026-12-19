# Outgoing call history sync (linked devices)

Date: 2026-12-19. No solo push; coordinator integrates
(owner order: instant commit + push after the slice).

## Gap

Incoming answered-elsewhere history already synced, but a
call dialled (or a group call hosted) on the phone never
appeared in the tablet's Calls tab — outgoing history was
per-device. `answered-elsewhere-sync.md` carried this as
an owed limit.

## Behaviour

- New own-device frame
  `LinkedDeviceFrame::SyncOutgoingCall { record }` over
  the per-device ratchet, carrying the finished call's
  final `CallRecord`. Capability
  `outgoing_call_history_sync`. Trusted only from an own
  device in the signed list — a peer sending it could
  otherwise plant call history on our devices.
- Sender: `calls_app::finish` is the single exit every
  live call passes through (1:1 dialled, group hosted;
  connected, no-answer, failed, cancelled while ringing),
  and it removes the live entry before recording, so the
  sync fires exactly once per outgoing call with the real
  outcome and duration. Incoming finishes never send it.
- Link approval resends the whole outgoing backlog (one
  frame per record, no count cap), so a newly linked
  device's Calls tab starts with the calls dialled from
  the primary. Receivers dedupe by call id, so devices
  that already hold the rows are unaffected.
- Receiver (`CallHistoryBook::apply_synced_outgoing`):
  the placing device is authoritative; the row lands
  seen (outgoing history never badges) and a completed
  call settles any earlier missed-call notification for
  that peer/group, as dialling from here would. No echo.
  Refused, never rewritten: non-outgoing records;
  outcomes an outgoing call cannot have (missed /
  declined / answered-elsewhere — no planted missed rows
  or badge state through this path); impossible times
  (ended before started, connected outside the call,
  connected but not completed); a peerless 1:1 record
  (hosted group records legitimately carry no peer). An
  exact-id row naming a different peer/group/direction
  is refused, and a stale or same-instant unconnected
  replay never downgrades a completed row. Two devices
  dialling the same peer at once are two real calls
  under distinct ids and both stay.

## Honest limits

- Sync is live fan-out like the other self-sync frames:
  a sibling offline (or with no known address) at finish
  time gets the row only if the frame is delivered later
  by the existing retry paths, or at the next link
  approval backlog resend. No DHT mailbox deposit for
  this frame yet.
- Deleting a history row or clearing history on one
  device does not propagate; the row can return on that
  device only via a later backlog resend from a device
  that still holds it (link approval). Seen state is
  not synced either (outgoing rows are always seen, so
  nothing user-visible diverges).
- Incoming history beyond the answered-elsewhere fact
  (missed/declined/completed-incoming rows on a device
  that never rang) still does not sync.
- Older builds drop the unknown frame variant and keep
  per-device outgoing history, exactly as before.

## Verification

Core tests: synced completed/no-answer/failed and
hosted-group rows land seen with real duration,
re-delivery is a no-op, simultaneous dials stay two
rows; incoming outcomes/records, impossible times and
peerless 1:1 refused; stale/same-instant replays never
downgrade completed; exact-id other-peer refused. Wire
round-trip test for the new frame variant. Touched
files rustfmt edition-2024 clean; capability baseline
updated via `tools/update_capability_baseline.py`.
Integrated compile/test: see slice report —
parallel-agent build-lock contention is the usual
blocker; integrator fmt/clippy `-D warnings`/workspace
test + manual CI is the verdict.

Device proof owed (3 devices): dial from phone
(completed, no-answer, failed) → same rows with duration
on tablet, no badge; host a group call from phone →
row on tablet; link a fresh device → outgoing backlog
present; peer-sent forged frame dropped; BN 360px
Calls tab.

Push include: `crates/aether-messaging/src/call_history.rs`,
`linked_devices.rs`, `capabilities.rs`,
`tools/capability-baseline.txt`,
`crates/aether-app/src/calls_app.rs`,
`linked_devices_app.rs`, this doc,
`docs/audit/answered-elsewhere-sync.md`.
