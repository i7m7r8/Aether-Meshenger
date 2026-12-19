# Call history flood / rate-limit audit

Date: 2026-12-19. Scope: can a buggy or hostile peer flood
the Calls tab history, the unseen-missed badge, missed-call
notifications, or the encrypted-store writes behind them?
No solo push; integrator includes
`crates/aether-app/src/calls_app.rs` + this doc.

## Who can reach the history at all

- Call signalling arrives sealed (ratchet) and group-call
  frames are hybrid-signed with expiry / recipient binding /
  nonce replay checks, so an offer/invite needs an
  established session peer, not an arbitrary internet host.
- Blocked peers are dropped before any frame handling
  (`handle_incoming_frame`).
- The book itself is capped at 500 records
  (`MAX_CALL_HISTORY_RECORDS`), newest first, deduped by
  call id, persisted as one encrypted `app_state` blob.
  Record fields are locally derived (peer id, local contact
  / group name snapshot, local timestamps), so a peer
  cannot inflate record size.

## What was already guarded

Busy auto-decline (third caller / third group invite) had
a per-caller 60 s dedupe (`busy_missed_is_duplicate`),
including same-call-id replay protection for group invites.

## The gap found

The normal missed path had no rate limit at all. Every
finished incoming missed call landed a new record, grew
the unseen badge, reposted the missed-call notification,
and re-encrypted the whole book (`save_book`). Loops that
finish a missed call per cycle, with no user action:

1. One caller: offer -> hang up -> offer -> hang up ...
2. Two callers alternating offers: each supersedes the
   pending one, finishing the other as missed
   (`begin_incoming`).
3. Group host: invite -> cancel (Leave) -> invite with a
   fresh call id -> cancel ...
4. Waiting-slot offers expiring / being superseded the
   same way.

At loop speed that is unbounded history churn: the whole
500-record book evicted by copies of one episode, badge
pinned at hundreds, notification reposts, and a full-book
encrypt + store write per cycle (battery / flash wear).
A many-identity variant (distinct session peers, one miss
each) evicted the book just as fast; the busy dedupe is
per-caller and did not bound the total.

Also: re-recording an already-recorded call id through
`finish` replaced the row and reset `seen`, resurrecting
the badge for a call the user had already looked at (the
busy path already guarded this; the finish path did not).

## Fix (`calls_app.rs`)

`missed_coalesces(records, candidate)`, applied in
`finish` before the record lands and in
`record_busy_missed` alongside the existing busy dedupe.
An incoming missed record coalesces (no new row, no badge
growth, no notification, no save) when:

- its call id is already recorded (replay), or
- an **unseen** missed record from the same caller /
  group with the same media started inside
  `MISSED_COALESCE_WINDOW_MILLIS` (60 s, same window as
  the busy dedupe) — one missed episode, one row. If the
  user has already seen the earlier entry, a new attempt
  is news again and records + notifies normally, or
- `MAX_MISSED_RECORDS_PER_WINDOW` (20) missed records
  already landed inside the window across all callers
  (many-identity cap; twenty distinct missed callers in
  a minute is already beyond human).

Non-missed and outgoing records never coalesce:
completed / declined / no-answer history is user-paced.
The call itself is untouched — it rings, waits,
busy-declines and expires exactly as before; only the
history write is rate-limited. Worst case history churn
is now 20 missed rows per minute, and one row per minute
per caller.

Live-call tracking needed no cap: 1:1 incoming supersedes
to one pending + one waiting slot, group invites occupy
one pending + one waiting slot (further invites are
busy-declined into the dedupe above), and outgoing entries
are local-user-paced.

## Tests

Three unit tests in `calls_app.rs`:
`missed_loop_coalesces_into_unseen_entry` (same
caller/group/media inside window; different media, caller,
group, or after-window all record),
`seen_missed_entry_never_swallows_a_new_attempt` (seen
entry does not absorb; same-id replay always coalesces),
`many_identity_missed_flood_hits_the_window_cap` (cap,
window reset, completed/outgoing never coalesce).
Pure logic also verified standalone with rustc (all
assertions pass). `rustfmt --edition 2024 --check` clean
on the touched file. Integrated cargo test / clippy not
run locally (parallel-agent build-lock contention, as in
prior slices); manual CI is the verdict.

## Honest remaining limits

- Ringtone / incoming-screen churn is not rate-limited:
  an offer/hangup loop still restarts the ringtone and
  repaints the incoming screen per cycle (notification
  profiles can silence the ring; blocking the peer stops
  it entirely). History, badge, notifications and store
  writes are now bounded, but a ring-flood guard at offer
  acceptance (e.g. suppress re-ring for a caller whose
  missed episode is already coalescing) is a separate
  slice touching `lib.rs` / `group_call_app.rs`.
- A genuine second missed attempt from the same caller
  inside 60 s, while the first is still unseen, merges
  into the first row (same trade-off the busy dedupe
  already made). The notification count therefore reads
  as episodes, not attempts, inside the window.
- Device proof owed: two-phone offer/hangup loop shows
  one missed row + one notification; redial after opening
  the Calls tab records and notifies again.
