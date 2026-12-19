# Channel history sync (late joiner)

## Gap

Channel posts fan out per subscriber over 1:1 ratchets; a
subscriber who joins later never received earlier posts.
Media posts already backfilled via DHT-mailbox deposits
(`backfill_channel_media_for_subscriber`), but text history
had no protocol at all — late joiners saw an empty channel
until the next post.

## Protocol (`aether-messaging/src/channel_history.rs`)

Custom-frame kinds `channel_history_request` /
`channel_history_batch` over the existing ratchet channel.
Newest-first pages (100/page, wire bound 200) with a
`(sent_millis, id)` cursor; no total-history cap — the cursor
continues until `complete`. Capability `channel_history_sync`.

- Proactive push: on approval and on auto-join, the admin
  pushes every page to the new subscriber, beside the media
  backfill.
- Pull: on receiving an approved join decision, the joiner
  requests history from the approving admin and chains page
  requests until complete. Merge-by-id makes push/pull
  overlap harmless; pull also covers older admin builds.

## Trust rules

- Only an admin serves (a subscriber could forge admin
  attribution); only a current non-banned subscriber
  receives. Refusal is silent.
- Only admin-authored, unexpired text/reply posts sync.
  Media rows excluded (bytes+row via media backfill
  finalize), polls excluded (options/votes are a separate
  record), expired disappearing posts never replay.
- Receiver re-validates responder-is-admin, channel, author,
  expiry, and 5-minute clock skew per post; bad posts drop
  individually.
- Merge by message id; local copy wins ties, newer edit wins.
  Rows land `read` — no unread bump, no notifications.

## Honest limits

- Needs an admin peer online at some point (push at join, or
  pull later). No server archive, so history is not
  guaranteed if every admin device is lost.
- Only the serving admin's local store is the source: posts
  that admin never received (e.g. another admin's post while
  this admin was offline and never caught up) are absent
  until that admin serves or syncs.
- Reactions, pins, view counts, and poll state for old posts
  do not sync yet.
- Deleted posts are simply absent (no tombstone replay), so
  a post deleted after a partial sync can linger on the
  joiner until a delete frame reaches them.

## Verification

Core tests: page walk to complete, admin-only serve,
subscriber-only receive, banned refusal, non-admin/expired/
media exclusion, forged responder + future-dated rejection,
merge insert/update/skip, wire round-trip + page bound.
App test: history rows land read without media.
Integrated fmt/clippy/test + manual CI is the verdict;
three-phone proof owed (post history, late joiner approves →
text + media appear, pull after admin offline at approval,
BN channel header).
