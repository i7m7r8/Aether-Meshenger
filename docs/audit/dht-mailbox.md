# DHT mailbox — instant send, seen on next online, no server

User requirement (2026-12-19): anything sends instantly; the
receiver sees it as soon as they come online even if the sender
is offline by then; no server; public DHT P2P / FOSS BitTorrent
nodes. This replaces peer custody / store-and-forward carriers.

## Answer: yes, with honest limits

The public BitTorrent mainline DHT (BEP 5 + BEP 44) is a FOSS
peer network run by ordinary torrent clients. BEP 44 mutable
items (≤1000-byte signed values) are stored by the ~8 DHT nodes
closest to each item's target. That is enough to park an
encrypted message where the recipient can fetch it later,
without any server and without handing it to a volunteer
carrier who must be trusted to keep and forward it.

## Design (`aether_messaging::dht_mailbox`)

- Pairwise slot keys: both sides of an established session share
  the session handshake hash. Per direction + 24 h epoch they
  derive 8 manifest slot keypairs and per-(message, chunk) slot
  keypairs. Targets are unlinkable to identities without the
  pairwise secret; the recipient can sign the tombstone ack
  because it derives the same slot key.
- Payload: **no size cap** (chained-manifest slice,
  2026-12-19). Chunk/segment indexes are `u32` (wire bound
  `u32::MAX` chunks). Payloads ≤64 KiB keep the legacy
  single-seal shape older builds fetch; larger payloads
  chain segment manifests — each segment (128 chunk
  records, ~125 KiB plaintext) is AEAD-sealed under a
  segment-bound key, split into ≤1000-byte BEP 44 values,
  and described by a segment manifest record (chunk range,
  lengths, BLAKE3, next-segment link) in its own derived
  slot. Publish order: chunks, segment manifests, root
  manifest last (commit point, same padded slot size as
  the ack tombstone). `publish_payload_streaming` deposits
  from any reader with ≤2 segments resident;
  `fetch_payload_to_writer` fetches segment-by-segment
  into a spool writer verifying each segment first. App
  envelope/SOS deposits and keeper re-seed/verify use the
  streaming paths; receipt aggregation covers every record
  while retaining a bounded subset (weakest always kept).
- Replication: BEP 44 storage at the closest nodes; publish
  receipt `stored_at` is checked (0 = failure, never "sent").
  The DHT storage keeper (`dht_storage_check`) verifies
  copies every 30 min and instantly re-seeds missing/thin/
  ageing ones (publish age ≥90 min, before ~2 h record
  churn), refreshing copies onto currently-closest nodes.
  Seed entries + health persist encrypted with the outbox.
- Fetch: recipient polls manifest slots every 60 s while online
  (current + previous epoch), fetches chunks, verifies BLAKE3,
  ingests through the same session envelope path as live
  delivery, dedupes by message id, tombstones the slot.
- Ack: sender polls its manifest slots; tombstone = delivered,
  stops republishing. Expiry unacked = message marked failed.

## Honest limits

- **No guarantee.** DHT nodes churn; BEP 44 items are commonly
  expired after ~2 h without republish. Sender offline +
  recipient online many hours later = copies may be gone.
  7-day expiry field is a recipient-enforced upper bound, not
  retention. Instant-send/seen-on-next-online holds within
  DHT retention, typically minutes-to-hours, longer while the
  sender periodically republishes.
- Cost scales linearly: ~1000 sealed bytes per BEP 44 record,
  so a 10 MiB payload is ~10,500 records to publish, keep
  seeded and fetch; one missing chunk retries next poll,
  never a partial payload. Unlimited = no artificial
  refusal, not instant/free at any size. Media bytes still
  travel as pointers on the message path (bytes P2P when both
  online); the mailbox itself now carries any payload size
  a caller deposits.
- 4 in-flight messages per contact direction (polling-cost
  window); more queue locally, no lifetime cap.
- Requires an established session (pairwise secret) and DHT
  discovery enabled. First contact still needs live handshake.
- Storing nodes see ciphertext sizes/timing/slot targets and
  publisher/lookup IPs — inherent to mainline DHT.

## Wiring

- `dht_mailbox_app::publish_queued` from the queued flush when
  no live address / dial failure / timeout.
- `dht_mailbox_app::poll` every node tick (throttled 60 s):
  ack/expiry retire, storage-keeper tick (`due_actions` +
  `ensure_seeded`, encrypted persist after each deposit),
  incoming fetch/ingest/ack. Constellation health line
  paints the real seed/health aggregate.
- `MessagingSession::handle_envelope` extracted so mailbox
  envelopes ingest identically to ratchet-decrypted live ones.
- Legacy custody state remains purged by `relay_forward_app`;
  no custody deposit path exists anymore.

## Verification

Core unit tests: seal geometry, bad-input refusal with
>64 KiB accepted, ~300 KiB chained segment manifests
(chain links, replay-at-wrong-position refusal, segment
unseal reassembly, root/tombstone same padded size),
`u32`-index structural validity at the wire bound,
streaming reader segment bounds, receipt aggregation over
10k records, slot round-trip/state hiding, directional
targets, session-only unseal, seq advance, outbox
slots/republish/expiry, inbox dedupe/cap/prune, epoch. Integrated
fmt/clippy/workspace test + two-phone proof (sender sends,
goes offline, recipient comes online and sees it; ack returns)
owed in CI/device test.

## Restore + accepted-contact fetch gate (2026-12-19, late)

The online-only slice tombstoned the mailbox again during
this restore (generic + story + SOS + seed keeper + storage
check + app wiring, repeatedly, within minutes). Files were
restored from `~/workspace/aether-mailbox-chained/`,
`~/workspace/aether-dht-restore-bundle/`,
`~/workspace/aether-dht-keeper-wiring/` and re-wired
(mods/exports, node-tick polls, flush publish on
no-address/fail/timeout, published-deposit survival past
the online window, constellation health lines, story
fan-out deposit, SOS unreached-member deposit). Final
copies snapshot in `aether-dht-restore-bundle/final/`;
re-apply scripts in `aether-dht-restore-bundle/work/`.
Coordinator: push whole affected `src/` trees immediately
and stop the tombstoning slice, or this will recur.

Fetch gate (inbound audit follow-up): non-SOS deposits are
fetched only from accepted contacts / own linked devices /
current fellow group-channel members
(`peer_may_use_mailbox`); pending/declined/unknown deposits
are never fetched and never acked (no online confirmation)
and land on the first poll after acceptance. Envelope
ingest additionally passes `inbound_envelope_allowed`
before `handle_envelope`; ack only on landed ingest,
gate-refused deposits dedupe locally unacked. Story fetch
authors and deposit audience are accepted-only; story
ingest re-checks blocked/privacy/accepted. SOS remains
the deliberate emergency exemption (blocked excluded,
signature verified), now including location-update frames.

Lost, no backup found: 1:1 media DHT mailbox
(`media_mailbox.rs` + `MediaBytes` kind — not advertised),
story-DHT health app file (health line reimplemented in
`story_dht_app::health_summary`), mailbox-map app,
group-media DHT app wiring (core backup at
`/tmp/group_media_mailbox.rs.restore`; live group media
remains). Compile not locally proven (build-lock
contention); integrated fmt/clippy/test + manual CI is
the verdict.
