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
- Payload: envelope JSON (or a media pointer) AEAD-sealed under
  a pairwise-derived key, split into ≤1000-byte BEP 44 values
  (payload capped at 64 KiB — envelopes/media pointers fit,
  media bytes do not; oversized seals are refused honestly).
  Chunks publish first, manifest last (commit point).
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
- Cost scales linearly: ~880 payload bytes per BEP 44 record,
  so a 10 MiB payload is ~12,000 records to publish, keep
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

Core unit tests: chunking round-trip + BEP 44 value cap,
missing/tampered chunk, >112 KiB chained segment manifests
(chain links, replay-at-wrong-position refusal, root fits
one record), `u32::MAX`-chunk manifest structural validity,
legacy manifest JSON decode, streaming reader segment
bounds, receipt aggregation over 10k records, manifest
decode + tombstone + wrong secret/direction/epoch/expiry,
slot separation, media pointer fits one chunk, outbox slot
window / republish / expiry, inbox dedupe/prune. Integrated
fmt/clippy/workspace test + two-phone proof (sender sends,
goes offline, recipient comes online and sees it; ack returns)
owed in CI/device test.
