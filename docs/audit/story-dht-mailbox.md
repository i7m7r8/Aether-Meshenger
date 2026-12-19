# Story via public DHT mailbox chunks

Owner direction (2026-12-19): instant send, receiver sees
it as soon as they come online even if the sender is
offline by then, no server, public DHT / FOSS BitTorrent
nodes; DHT storage checked and re-seeded before expiry.
This slice applies that to stories, which previously only
fanned out live — an audience member offline for the whole
24 hours never saw the story.

## What shipped

- Core `crates/aether-messaging/src/story_dht_mailbox.rs`:
  story domain over the generic segmented mailbox
  (`dht_mailbox`, `MailboxPayloadKind::StoryFrame`).
  Direction ids are domain-separated (`story:<peer>`), so
  story manifest slots (MANIFEST_SLOTS per author→recipient direction)
  never collide with message/SOS deposits. Chained segment
  manifests cover arbitrarily large media — no artificial
  story size cap (Jami-style), bounded only by the `u32`
  chunk index (~3.7 TiB); root manifest publishes last as
  the commit point, recipient tombstones the slot as ack.
- App `crates/aether-app/src/story_dht_app.rs`: every story
  post/delete queues one deposit per audience member in the
  encrypted store (descriptor header + medium streamed from
  its spool file, never buffered whole). Node tick publishes
  due deposits in concurrent chunk batches, checks tombstone
  acks, republishes unacked deposits every 30 min and on
  epoch rollover (the storage-keeper cadence for stories),
  backs off 5 min after a failed round, and expires deposits
  with the story. Recipients poll accepted contacts' slots
  every minute (current + previous epoch), spool the
  payload to disk segment by segment with per-segment and
  whole-payload BLAKE3 verification, then ingest through
  the same blocked/non-contact/hidden-privacy gates as live
  delivery before acking. Duplicate live delivery dedupes;
  rejected deposits are never acked.
- `StoryBook` delete tombstones (author-bound, expiry-kept):
  a delete deposit landing before its post deposit cannot
  resurrect the story; another peer's delete cannot block
  the real author's post.
- Capability `story_dht_mailbox` advertised.

## Honest limits

- No retention guarantee: BEP 44 items commonly expire from
  storing nodes after ~2 h without republish. Author online
  periodically = copies refreshed; author offline for many
  hours after posting = copies may be gone before a
  recipient returns. 24 h is the recipient-enforced expiry,
  not a storage promise.
- Large media = thousands of BEP 44 records; publish/fetch
  time grows linearly, one missing chunk retries next poll
  instead of showing a partial story. MANIFEST_SLOTS unacked deposits
  per direction in
  flight; more queue locally.
- Requires an established session (pairwise secret) and DHT
  discovery enabled; hidden story privacy neither queues
  nor polls. Storing nodes see ciphertext sizes/timing/slot
  targets and publisher/lookup IPs — inherent to mainline
  DHT.
- View receipts stay live-only.

## Verification

Core unit tests: story/generic slot domain separation,
StoryFrame kind seals through the generic mailbox (whose
own suite covers chunking, chaining, tamper, expiry,
tombstone). StoryBook test: delete-before-post
tombstones only that author. Integrated fmt/clippy
`-D warnings`/workspace test + manual CI is the verdict
(parallel-agent build contention locally). Two-phone proof
owed: post with recipient offline, author goes offline,
recipient comes online and sees text/photo/video story;
delete deposit removes it; ack stops republish.
