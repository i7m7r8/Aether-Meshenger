# Channel view counts + privacy (2026-12-19)

## Gap found

Core `channels_v2` had view recording (`record_view`,
`ChannelAction::View`, dedupe, self-reported label) but the
app never sent a view frame, never displayed a count, and
history sync carried no counts — the feature was unwired.
Worse, the core recorded views on any state, so a view frame
fanned out to subscribers would have taught every subscriber
who viewed what.

## What now happens

- **Report (subscriber → admins only), per post viewport.**
  A post counts only after at least half of it (or half the
  viewport, for taller posts) has dwelt in the message-list
  viewport for 600 ms: Slint row geometry
  (`message-viewport-visible`/`-hidden`, chats page,
  unlocked, channel chats only) feeds a Rust dwell worker;
  scrolling away, locking, or switching chat cancels the
  dwell, and a fast fling past a post never counts.
  Opening a channel therefore claims no views of history
  never scrolled to (the previous open-reports-everything
  behaviour is gone). Dwelled posts batch over 1 s into one
  report round (one worker, one dedupe-log write; in-memory
  sent-cache, persisted log `channel_views_sent`, uncapped)
  to every admin except self/blocked. The report names the
  viewer — dedupe needs identity — so it never goes to
  subscribers. Capability `channel_viewport_views`.
- **Record (admins only).** `apply_remote_frame` takes the
  local peer: a non-admin state refuses view reports
  (`ignored: views go to admins only`). Only current,
  non-banned subscribers count; repeats dedupe.
- **Count sync (admin → subscribers, aggregate only).**
  `ChannelAction::ViewCount` / `channel_view_count` carries
  post id + count, nothing else (test asserts no viewer id
  on the wire). Only a current admin may send one; merges
  are monotonic (`reported_view_counts`, max wins) so stale
  snapshots never shrink a count. Admins coalesce broadcasts
  over 15 s instead of fanning out per view (traffic and
  view-timing privacy); the broadcast reads the latest count.
- **History sync.** Batches carry `view_counts` for page
  posts (count only), validated to the page, merged
  monotonically — late joiners see counts without any
  viewer identity ever leaving an admin device.
- **Privacy gate.** Sending obeys the read-receipts toggle
  (re-checked on the worker thread), and reciprocity holds
  for display: toggle off → no reports sent and no counts
  shown. Nothing is marked sent while off, so a later open
  with the toggle on reports that later view, never a
  retroactive claim.
- **UI.** Per-post `views-label` ("3 views" / "3 ভিউ"),
  TalkBack label appends the self-reported note; channel
  header summary says "views self-reported" /
  "ভিউ সাবস্ক্রাইবারদের নিজের রিপোর্ট" EN+BN.
- Capability `channel_view_counts` advertised and added to
  the feature-guard baseline; new module in the guard
  manifest.

## Honest limits

- Self-reported: no server verifies counts. A modified
  client can lie about its own views; it cannot forge
  another peer's (ratchet-authenticated, sender-checked,
  subscriber-gated).
- Admins learn who viewed (unavoidable for dedupe without a
  server/blind-token scheme); subscribers never do. A future
  blinded-token design could hide viewers from admins too.
- Viewport geometry is the row's overlap with the list in
  window coordinates, re-evaluated on scroll via
  `content-y`; a post under a sheet/overlay still counts as
  in-viewport (the dwell is short and the user is in the
  channel), and backgrounding the app mid-dwell is not
  signalled to the row — the 600 ms dwell bounds that to
  posts genuinely on screen just before. TalkBack focus
  scrolling moves rows through the viewport the same way,
  so screen-reader reading counts too.
- Counts converge via coalesced broadcast + history sync;
  if every admin is offline, counts wait — no server holds
  them. Subscriber count itself is not capped; broadcast is
  one frame per subscriber per coalesce window per post.
- Viewers who later leave/ban stay in the historical count
  (they did view); banned peers' new reports do not count.

## Verification

Core tests: dedupe, subscriber-state refusal, count wire
contains no identities, monotonic merge, non-admin count
refusal, banned viewer excluded; history extras test covers
ghost/zero count dropping. App tests: viewable-post picking
(admin-only, own/deleted/already-sent excluded) and pending
batch dedupe/drain. Integrated
fmt/clippy/test + manual CI is the verdict. Three-phone
proof owed: subscriber opens channel (only bottom posts
count) → scrolls up dwelling on old posts → admin count
grows for exactly those, fast fling counts nothing,
other subscriber sees aggregate only, read-receipts off →
no report and no label, late joiner sees counts, BN label.
