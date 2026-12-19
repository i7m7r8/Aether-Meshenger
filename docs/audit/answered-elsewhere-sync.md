# Answered-elsewhere history sync (linked devices)

Date: 2026-12-19. No solo push; coordinator integrates
(owner order: instant commit + push after the slice).

## Gap

Call forking rings every own device; the first answer
wins and the caller cancels the siblings. The cancelled
sibling recorded the ring as **missed** — red row, unseen
badge, missed-call notification — for a call the user
actually took on their other device. Both
`call-forking.md` and `group-call-invite-forking.md`
carried this as an owed limit.

## Behaviour

- New outcome `CallOutcome::AnsweredElsewhere` (+ end
  reason) in `aether_messaging::call_history`: incoming
  only, never missed, never badged, excluded from the
  Missed filter. Calls tab subtitle EN/BN: "Answered on
  another device" / "অন্য ডিভাইসে ধরা হয়েছে".
- New own-device frame `LinkedDeviceFrame::SyncCallAnswered`
  over the per-device ratchet, sent the moment an answer
  succeeds here: 1:1 accept, waiting-call accept, and
  group-invite join. Capability `answered_elsewhere_sync`.
  Carries call id, caller/host peer, display snapshot,
  group id, media, ring start, answer time. Trusted only
  from an own device in the signed list — a peer sending
  it could otherwise silence our ring and rewrite history.
- Receiver cancels its ring **without telling the caller
  anything** (no Hangup/Decline can reach the winning
  call): group invite slots clear by shared call id, a
  1:1 pending/waiting offer clears by canonical caller
  identity, ringtone + early ICE + incoming-call
  notification settle, call screen and Calls tab repaint.
- History converges in every arrival order
  (`CallHistoryBook::apply_answered_elsewhere`):
  still-ringing live entry finishes as answered-elsewhere;
  caller-cancel already landed as missed (or this leg was
  declined and a sibling then answered) upgrades that row
  in place, seen, badge/notification cleared; device that
  never rang inserts the row so history agrees everywhere;
  both-answered race / re-delivered frame never downgrades
  a completed row and never duplicates. 1:1 rows are
  minted per device, so matching is peer + group + media
  + ring-start within 120 s; group rows match by shared
  call id, and an exact id naming a different host is
  refused.

## Honest limits

- Sync is live fan-out like the other self-sync frames: a
  sibling offline at answer time gets the fact only if the
  frame is delivered later by the existing retry paths;
  until then its row can still read missed. No DHT
  mailbox deposit for this frame yet.
- Declined-elsewhere is not synced: declining on one
  device deliberately does not silence siblings (forking
  design), and if nobody answers the call is genuinely
  missed everywhere.
- Outgoing-call history sync was owed by this slice;
  it has since landed — see
  `outgoing-call-history-sync.md`.
- Older builds drop the unknown frame variant and keep
  recording missed, exactly as before.

## Verification

Core tests: outcome matrix (answered-elsewhere not
missed), missed-row upgrade + badge clear + re-delivery
idempotence, insert-when-never-rang, completed never
downgraded, redial outside the window survives, exact-id
host mismatch refused. Touched files rustfmt edition-2024
clean. Integrated compile/test: see slice report —
parallel-agent build-lock contention is the usual blocker;
integrator fmt/clippy `-D warnings`/workspace test +
manual CI is the verdict.

Device proof owed (3 devices): caller + own phone/tablet
ring together, answer on tablet → phone ring stops, row
reads answered-elsewhere, no badge/notification; caller
cancel beats sync → missed row upgrades when sync lands;
group invite answered on tablet → phone invite clears the
same way; BN 360px subtitle.

Push include: `crates/aether-messaging/src/call_history.rs`,
`linked_devices.rs`, `capabilities.rs`, `lib.rs`,
`crates/aether-app/src/calls_app.rs`,
`linked_devices_app.rs`, `lib.rs`, `group_call_app.rs`,
this doc, `docs/audit/call-forking.md`,
`docs/audit/group-call-invite-forking.md`.
