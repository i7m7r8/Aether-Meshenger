# Channel media DHT mailbox for subscribers

Channels are group conversations with `is_channel`, so channel
media already rode the group-media path: live ratchet-sealed
header+chunks per subscriber device, unreachable devices get
encrypted BEP 44 DHT-mailbox deposits
(`group_media_mailbox` core + `group_media_app` keeper/fetch),
re-seeded until ack or 7-day expiry. This slice closes the
channel-specific gaps in that path.

## Gaps found and fixed

1. **Subscriber could post media into a channel.** Receiver-side
   channel enforcement existed for text only. Live media headers
   and DHT deposits checked membership, so a plain subscriber
   (modified/older build) could inject media every other
   subscriber would fetch. New `channel_media_poster_allowed`
   (owner/admin, admin's linked device via canonical identity,
   own devices for self-sync) gates both the live header path
   and `fetch_deposit`. A refused deposit is never fetched and
   never acked — no online confirmation.
2. **Late joiners missed earlier channel media.** Deposits were
   queued only for subscribers present at send time.
   `backfill_channel_media_for_subscriber` now runs on join
   approval and on open/invited auto-join: every channel media
   post we sent is queued as a deposit for each of the new
   subscriber's devices (keeper live-retries first, then
   publishes/re-seeds). No count cap. View-once posts are never
   backfilled; expired disappearing posts are skipped; another
   admin's posts are theirs to backfill (only our bytes can be
   seeded by us).
3. **Subscriber without a session burned deposit attempts.**
   A link-joined subscriber may not be a contact yet, so pair
   keys cannot be derived. Publish now defers (5-minute retry,
   no attempt burn) until the handshake lands, instead of
   backing off as a failure.
4. **Capabilities.** `group_media_dht_mailbox` and
   `channel_media_dht_mailbox` are advertised (the former was
   lost in a tombstone round).

## Honest limits

- Backfill covers only media the approving/auto-joining admin
  device itself sent and still holds verified bytes for; media
  from other admins backfills only when that admin's device
  approves a join. There is no channel-history sync protocol.
- Deposit publish still needs a 1:1 session with the
  subscriber (pair keys derive from the handshake secret); a
  subscriber who never handshakes gets the copy live or not at
  all, and the deposit expires honestly after 7 days.
- BEP 44 retention is best-effort; keeper re-seeds only while
  the sender app runs. Large media is ~900 sealed bytes per
  record, so live delivery remains the real path.
- Removed/banned subscribers: keeper drops their deposits
  (no longer a recipient) and marks the copy failed honestly.

## Verification

Test `channel_media_admin_gate_and_late_joiner_backfill`
(owner/admin allowed, subscriber refused, backfill queues
exactly our media post, idempotent). Integrated
fmt/clippy `-D warnings`/workspace test + manual CI is the
verdict (parallel-agent build-lock contention locally).
Device proof owed: offline subscriber receives channel photo
on coming online; late joiner backfills earlier posts;
subscriber-posted media refused live and via DHT; BN status.
