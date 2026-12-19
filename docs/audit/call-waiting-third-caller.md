# Call waiting / third caller / history audit

Scope: a second caller while a call is live (call waiting,
Signal style), a third caller while one already waits, and
what each of them leaves in call history. No solo push —
integrator includes the files below in the next main push.

## Verified already wired

- Decision core `call_waiting_app::decide` /
  `decide_group_invite`: same peer renegotiates, second
  caller (1:1 or group invite) waits on one banner slot,
  third caller is busy-declined. 5 unit tests.
- Waiting 1:1 offer: banner over live call, re-offer
  refreshes SDP but never the ring clock, expiry records
  missed and tells the caller, decline records Declined,
  waiting caller hanging up clears only the banner and
  finishes their entry missed, answering ends the current
  call first (no fake hold/swap), promotion to normal
  ringing when the foreground frees (poll + peer-hangup
  paths), notification-profile ring suppression on
  promotion.
- Waiting group invite mirrors all of it (banner, expiry
  missed, decline, host-cancel missed, promotion).
- Third caller: 1:1 gets Hangup, group invite gets
  Decline, both record missed in history with the unseen
  badge and a missed-call notification (mute / profile /
  blocked suppression inside `notify_missed_call`).
- History book: encrypted store, dedupe by call id,
  500-record cap, All/Missed filter, badge, call-back.

## Gaps found and fixed in this slice

1. **Third-caller re-offer flood (1:1).** A 1:1 offer
   carries no call id, so every busy decline recorded
   under a fresh UUID: a client re-offering in a loop
   (buggy or hostile) flooded the 500-record book
   (evicting real history), the unseen badge and
   missed-call notifications. `record_busy_missed` now
   dedupes via `busy_missed_is_duplicate`: one incoming
   missed record per caller/group per
   `BUSY_MISSED_DEDUPE_WINDOW_MILLIS` (60 s). The caller
   is still told busy on every attempt; only the history
   copy merges. Tradeoff, stated plainly: a genuine
   redial inside 60 s while still busy merges into the
   same missed entry instead of a second one.
2. **Seen-flag resurrection (group).** Re-recording the
   same group call id replaced the record with
   `seen: false`, so a re-sent busy-declined invite
   resurrected the Calls badge after the user had opened
   the tab. Same-id busy records are now dropped
   untouched (original `seen` / start time survive, no
   repeat notification).
3. **Silent group decline race.** If the waiting slot
   filled between the group-invite decision and
   `note_waiting_invite` (or the lock was poisoned), the
   invite was Decline-d with no history record at all.
   That path now records busy-missed like every other
   busy decline and refreshes the UI badge.

Files: `crates/aether-app/src/calls_app.rs`
(`busy_missed_is_duplicate`, window const, 2 unit tests),
`crates/aether-app/src/group_call_app.rs` (waiting-Err
history), this doc.

## Honest limits

- Compile/test not locally proven: parallel-agent
  build-lock contention, manual CI is the verdict per
  owner rule. `calls_app.rs` is rustfmt edition-2024
  clean; the one fmt diff in `group_call_app.rs` is a
  parallel slice's hunk, not this one.
- A second 1:1 caller while the first is still *ringing*
  (not live, nobody waiting) supersedes the ringing
  caller (Hangup + missed) — pre-existing design, not
  changed here. Signal parity for ring-vs-ring is a
  separate decision.
- Device proof owed: three-phone test — live call,
  second caller banner, third caller busy + one missed
  entry, re-offer spam stays one entry, badge clears
  and stays cleared.
