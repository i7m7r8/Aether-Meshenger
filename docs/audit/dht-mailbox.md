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
  (~880 payload bytes/chunk, up to 128 chunks ≈ 112 KiB).
  Chunks publish first, manifest last (commit point).
- Replication: BEP 44 storage at the closest nodes; publish
  receipt `stored_at` is checked (0 = failure, never "sent").
  Sender republishes every 30 min and on epoch rollover while
  online, refreshing copies onto currently-closest nodes.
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
- Media bytes never go on the DHT: pointer only, bytes P2P when
  both online. Message visible instantly, media later.
- 8 in-flight messages per contact direction (polling-cost
  window); more queue locally, no lifetime cap.
- Requires an established session (pairwise secret) and DHT
  discovery enabled. First contact still needs live handshake.
- Storing nodes see ciphertext sizes/timing/slot targets and
  publisher/lookup IPs — inherent to mainline DHT.

## Wiring

- `dht_mailbox_app::publish_queued` from the queued flush when
  no live address / dial failure / timeout.
- `dht_mailbox_app::poll` every node tick (throttled 60 s):
  outbox ack-check/republish/expiry + incoming fetch/ingest/ack.
- `MessagingSession::handle_envelope` extracted so mailbox
  envelopes ingest identically to ratchet-decrypted live ones.
- Legacy custody state remains purged by `relay_forward_app`;
  no custody deposit path exists anymore.

## Verification

Core unit tests: chunking round-trip + BEP 44 value cap,
missing/tampered chunk, manifest decode + tombstone + wrong
secret/direction/epoch/expiry, slot separation, oversized
refusal, media pointer fits one chunk, outbox slot window /
republish / expiry, inbox dedupe/prune. Integrated
fmt/clippy/workspace test + two-phone proof (sender sends,
goes offline, recipient comes online and sees it; ack returns)
owed in CI/device test.
