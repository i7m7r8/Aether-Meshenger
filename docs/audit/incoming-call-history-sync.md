# Incoming call history sync + delete propagation (linked devices)

Date: 2026-12-19. No solo push; coordinator integrates
(owner order: instant commit + push after the slice).

## Gap

Outgoing history and the answered-elsewhere fact already
synced, but the rest of incoming history was per-device:
a phone that was off while the tablet rang missed never
showed the missed row, and a device that declined while
a sibling's ring was cancelled as missed kept a red
missed row and badge for a call the user had handled.
Deleting a row or clearing history also stayed local —
the row could return from a sibling's link-approval
backlog. Both were owed limits in
`outgoing-call-history-sync.md`.

## Behaviour

- New own-device frames over the per-device ratchet:
  `SyncIncomingCall { record }`,
  `SyncCallHistoryDelete { tombstone }`,
  `SyncCallHistoryClear { cleared_millis }`.
  Capabilities `incoming_call_history_sync` and
  `call_history_delete_sync` (baseline updated via
  `tools/update_capability_baseline.py`). Trusted only
  from an own device in the signed list — a peer could
  otherwise plant missed rows/badge state or erase our
  history.
- Sender: `calls_app::finish` syncs every finished
  incoming call (missed / declined / completed /
  failed) exactly once; the busy auto-decline path
  syncs its missed row too. Answered-elsewhere finishes
  do not re-sync — the answering sibling's
  `SyncCallAnswered` already carries that fact.
  Looking at a missed call re-syncs the row with
  `seen = true` (Calls tab open, notification
  call-back/message, row call-back), so the badge
  clears on every device. Row delete and clear-history
  in the Calls tab sync their tombstone / watermark.
- Receiver merge (`CallHistoryBook::apply_synced_incoming`):
  exact call id (group), or for 1:1 — whose history id
  is minted per device — same caller + media, ring
  starts within 2 minutes and ring intervals
  overlapping or within 10 s (a redial placed after the
  previous call ended is a second row, never merged
  into the first). Same call recorded differently
  merges by outcome rank: completed >
  answered-elsewhere > declined > missed > failed, ties
  keep the later end, `seen` only merges towards seen,
  local row id/ring start survive. A missed row landing
  on a device that never rang badges there but posts no
  notification (the ringing device already did; a stale
  notification hours later is noise). Refused, never
  rewritten: non-incoming records, `NoAnswer`,
  peerless, impossible times, exact id naming another
  caller/group/media, and anything the user deleted
  here.
- Delete (`apply_synced_delete`): the tombstone is
  stored even when no row matches yet, so a row
  arriving later from a backlog lands already deleted.
  Matching is exact id, or the per-device 1:1 incoming
  copy (caller + media + window + interval). Outgoing
  deletes are exact-id only, so deleting one dialled
  call cannot erase a distinct call another device
  dialled to the same peer at nearly the same time.
  One deletion removes at most one row.
- Clear (`apply_synced_clear`): every row that had
  ended by clear time goes, each leaving a tombstone;
  the clear watermark rises so nothing that old
  re-enters from any backlog. A call still in progress
  at clear time ends after the watermark and survives.
  The watermark clamps to the receiver's clock, so a
  sibling with a fast clock cannot block new history
  here. Local `clear` tombstones every row too, so
  future-dated copies cannot resurrect either.
- Anti-resurrection is in the book itself, not only the
  sync paths: `record()` refuses tombstoned /
  watermarked rows, so a replayed invite or re-offer
  after a delete produces no row, badge or
  notification; `apply_synced_outgoing` and the
  answered-elsewhere insert check the same gate.
  Books persisted before this slice load unchanged
  (serde-default tombstone/watermark fields).
- Link-approval backlog (`sync_call_history_to_own_devices`,
  replacing the outgoing-only resend): clear watermark
  first, then tombstones, then outgoing records, then
  incoming records — a fresh device learns what must
  stay deleted before any record arrives, and a device
  still holding a row deleted elsewhere drops it. One
  frame per record/tombstone, no count cap; application
  is idempotent.

## Honest limits

- Sync is live fan-out like the other self-sync frames:
  a sibling offline at finish/delete time converges
  only when a frame is delivered later by the existing
  retry paths, or at the next link-approval backlog.
  No DHT mailbox deposit for these frames yet.
- The 1:1 fuzzy match is the answered-elsewhere
  trade-off, narrowed by the interval rule: a redial
  started within 10 s of the previous call ending, same
  caller and media, can still merge into (or be deleted
  with) the previous row on a sibling. Ring starts
  differing by more than the 2-minute window (badly
  skewed device clock) record as two rows instead of
  one.
- Tombstones are kept like records are — no fixed
  limit, because dropping one lets a backlog resurrect
  that row. A lifetime of deletes is a lifetime of
  small tombstones in the encrypted book.
- A missed row synced to a device that never rang
  badges without a notification, by design; if every
  ringing device was also the one that got cleared
  before the sync arrived, the badge is the only trace
  until the tab is opened.
- Older builds drop the unknown frame variants and
  keep per-device incoming history and local deletes,
  exactly as before; their backlog resend can still
  resurrect a row on an old build, never on a new one
  (tombstone gate).

## Verification

Core: standalone harness with the real
`call_history.rs` — 15/15 tests pass, clippy
`-D warnings -W clippy::pedantic` clean. New tests:
synced missed lands + badges on a device that never
rang, seen re-send clears the badge, declined/completed
sync with real duration; per-device copies merge by
rank (declined over missed, completed over
answered-elsewhere over missed), stale missed never
downgrades or un-sees, redial after the previous call
ended stays a second row inside and outside the start
window; implausible records refused (outgoing record /
`NoAnswer` / peerless / backwards / connected-missed /
forged group host); delete propagates to the
per-device copy, blocks backlog + answered-elsewhere
resurrection, tombstone-before-row blocks the row,
outgoing delete exact-only, forged exact-id delete
refused whole; clear propagates, in-progress call
survives, backlog stays deleted, fast-clock watermark
clamps, re-delivered clear is a no-op; legacy book JSON
loads. The harness caught a real bug before landing:
a redial 100 s after a decline merged into the
declined row — the interval rule above is the fix.
Two pre-existing pedantic warnings in the same file
(collapsible-if in `apply_synced_outgoing`, constant
assert in a test) fixed in passing. Touched files
rustfmt edition-2024 clean; feature guard passes
(DHT + strings + capability baseline 62/62).
Integrated compile/test not locally proven —
`cargo check -p aether-messaging` sat on the parallel
agents' package-cache/build-directory lock for the
full timeout, compiler output never arrived;
integrator fmt/clippy `-D warnings`/workspace test +
manual CI is the verdict, especially the
`calls_app`/`linked_devices_app` wiring and the
`remove`/`clear` signature change.

Device proof owed (3 devices): tablet rings missed
while phone off → phone online shows the missed row +
badge, no stale notification; decline on phone while
tablet rings → tablet row reads declined, badge clear;
answer on tablet → phone row completed with duration;
open Calls tab on phone → tablet badge clears; delete
a row on phone → gone on tablet, and re-linking a
fresh device does not resurrect it; clear history on
phone → tablet history clears, a call in progress at
clear time still records; peer-sent forged frames
dropped; BN 360px Calls tab.

Push include: `crates/aether-messaging/src/call_history.rs`,
`linked_devices.rs`, `capabilities.rs`,
`tools/capability-baseline.txt`,
`crates/aether-app/src/calls_app.rs`,
`linked_devices_app.rs`, this doc,
`docs/audit/outgoing-call-history-sync.md` (owed
limits superseded).
