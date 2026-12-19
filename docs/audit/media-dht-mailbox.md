# Media bytes via DHT mailbox streaming

Owner direction (2026-12-19, latest): anything sent is seen the
moment the receiver comes online, even if the sender has gone
offline by then — no server, public BitTorrent DHT (BEP 44) only.
This slice makes that true for the media bytes themselves, not
just the envelope/pointer.

## Gap before

`dht_mailbox_app::publish_queued` deposited only the sealed
envelope for every queued message. For a media message that is a
pointer the recipient cannot open: the row would arrive, the
photo/video/file/voice bytes never would. Core
`MailboxPayloadKind::MediaPointer` ingest only logged. Fetch also
loaded the whole payload into RAM (`fetch_payload`), and a failed
ingest was still dedupe-recorded + ack-tombstoned, losing mail.

## What shipped

- Core `crates/aether-messaging/src/media_mailbox.rs`:
  `MediaMailboxHeader` (transfer/message id, privacy-renamed file
  name, media kind allowlist, conversation id, exact size,
  BLAKE3, view-once, disappearing expiry, reply/forward markers,
  sent time) length-prefixed before the raw bytes.
  `MediaMailboxReader` streams header + file;
  `read_media_mailbox_header` parses the prefix from a spool and
  returns the byte offset. Header bound 64 KiB is a shape check,
  not a file cap — size is unlimited (chained segment manifests,
  `u32` chunk/segment indexes in `dht_mailbox`).
- Core `MailboxPayloadKind::MediaBytes` (byte 5; legacy
  `MediaPointer` still parses). `MailboxOutboxEntry.media:
  Option<MailboxMediaSource>` (`serde(default)`) holds only the
  local path + header — the encrypted outbox never holds media
  bytes, however large the file.
- Keeper (`dht_storage_check::ensure_seeded`): media re-seed
  re-opens the local file, re-verifies size + BLAKE3 streaming,
  then stream-publishes header + bytes. A deleted/changed file
  fails honestly instead of seeding wrong bytes under the
  promised header. Expiry auto-seed policy unchanged.
- App publish (`dht_mailbox_app::publish_queued`): a queued media
  message deposits `MediaBytes` streamed from its local file
  (size/hash verified first, bulk battery/network deferral
  honoured). Missing/changed bytes deposit nothing — never an
  envelope-only pointer. Text keeps the envelope deposit.
- App fetch: media deposits stream segment-by-segment into
  `incoming/mailbox-<id>.spool` (`fetch_payload_to_writer`), the
  header is validated against the manifest (id + exact payload
  length), already-expired disappearing media is consumed
  without a row, and the byte range finalizes through the exact
  live-transfer path (`ingest_mailbox_media` →
  `finalize_partial_inner` at offset: streaming hash verify,
  safe-name, create-new download, media + message records,
  view-once registration, reply/forward/sent-time preserved,
  notification). RAM never scales with file size on either side.
- Ack honesty: dedupe-record + tombstone ack only after a
  successful ingest (all kinds). Missing chunks, transport
  failure, or rejected ingest retry next poll until mailbox
  expiry instead of acking mail nobody received.
- Capability ids `dht_mailbox` + `media_dht_mailbox` advertised.

## Honest limits

- DHT retention is best-effort: records churn within hours
  without republication; the keeper only runs while the sender's
  app is online periodically. A deposit unacked at mailbox
  expiry (default 7 days) is marked failed, never delivered.
  No 100% guarantee exists on a public DHT.
- Cost scales linearly: ~1000 sealed bytes per BEP 44 record,
  so a 100 MiB file is ~105k records to publish/fetch/re-seed —
  unlimited means no artificial refusal, not instant or free.
  Manifest slots per contact (4) bound concurrent deposits;
  more media stays queued locally.
- Sender must keep the local file until ack/expiry for keeper
  re-seeds; deleting it stops re-seeding (existing DHT copies
  may still be fetchable until they churn out).
- Group media still has no live send path, so no group mailbox
  deposit either; 1:1 only, like the rest of the mailbox.
- Two-phone proof owed: send photo + large file with receiver
  offline, sender then offline, receiver online → bytes arrive,
  hash-verified, ack retires the deposit; view-once and
  disappearing media behave identically to live delivery.

## Verification

Core header/reader unit tests (streaming round-trip, declared-size
truncation, empty media, malformed prefix/kind rejection) and an
app spool-offset finalize test (300 kB, sent-time preserved,
hash-mismatch refused with no download). Integrated
fmt/clippy `-D warnings`/workspace test + manual CI is the
verdict; parallel slices were editing the same tree.

## Reimplemented 2026-12-19 (later same day)

Tombstoned by the online-only slice, then reimplemented per
latest owner direction: core `media_mailbox.rs`, `MediaBytes`
kind, keeper verified-file re-seed, app spool fetch +
finalize, ack only after ingest. Restore bundle:
`~/workspace/aether-media-mailbox-bundle/`.

## Reconstruction audit fixes (2026-12-19)

Parallel restore landed the slice above; audit against this
spec then fixed: dedupe-record now only after successful
ingest for every kind (refused deposits retry until expiry,
never dedupe-acked away); a media-kind queued message whose
record/media link is gone deposits nothing instead of an
envelope-only pointer; spool finalize creates the live
download placeholder row (id == transfer/message id) before
`finalize_partial_inner` at the header offset, with the real
chunk count. Two-phone proof still owed (see limits).
