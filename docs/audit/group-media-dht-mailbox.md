# Group media live + DHT mailbox

Date: 2026-12-19. No solo push — integrator pushes.

## Gap found

`send_media_source_to` rejected every group/channel media
send ("media messages in groups are not wired yet"). Group
text fanned out per member; media did not exist in groups at
all. Separately, the generic DHT mailbox modules were
tombstoned by a parallel online-only slice during this work
(`dht_mailbox.rs`, `dht_mailbox_app.rs`,
`dht_storage_check.rs`, `media_mailbox.rs` are 5-line
tombstones; `aether-messaging/src/lib.rs` documents
online-only). This slice implements the task as given —
group media live + DHT mailbox — in new files
(`group_media_mailbox.rs`, `group_media_app.rs`) so it does
not resurrect or fight the tombstoned generic mailbox.
**Coordinator must reconcile the direction conflict:**
online-only docs vs the latest DHT-mailbox directive.

## Live path

- Group/channel media now sends: same metadata strip,
  rename, hash, media/message records as 1:1.
- Posting gate matches group text (channel admin-only,
  restricted-group roles).
- Fan-out is unlimited: header + 64 KiB chunks ratchet-sealed
  per member under that member's 1:1 session, group
  conversation id inside the sealed header, streamed from
  disk per member (one chunk in RAM). Per-member route hops
  (`GroupMember` scope).
- Receiver: existing sealed header/chunk admission, plus a
  new guard — a header naming a group conversation is
  refused unless the sender is a current member (no invented
  direct chat wearing a group id, no non-member injection).
- Row status: `sent` only when every member copy completed
  live; otherwise `queued` while deposits are outstanding.

## DHT mailbox path (unreachable members)

- One deposit per unreachable member, persisted in the
  encrypted store (`group_media_deposits` app-state).
- Keys derived per directed pair from the 1:1 session
  handshake secret (AEAD key, BEP 44 signing seed, derived
  salts): only the two endpoints can read or locate records;
  DHT observers see opaque ciphertext.
- Media split into 900-byte plaintext chunks, each one
  AEAD-sealed BEP 44 record (≤1000 B value). Manifest
  (sealed header: group, sender, name, kind, size, BLAKE3,
  view-once, expiry) published **last** as commit point, in
  one of 16 rotating slots per pair. Chunk count uncapped;
  cost is linear in file size (~11k records for 10 MiB) —
  live delivery is always tried first, bulk deferral applies.
- Keeper (node-loop tick, 30 s throttle): live retry first,
  ack poll, publish/re-seed when never published, ageing
  (>1 h), or near expiry; failure backoff 30 s→15 min;
  7-day deposit TTL, then the copy expires and a still-queued
  row fails honestly. Ack → manifest tombstone + deposit
  retired; last copy done → row `sent`.
- Receiver fetch (same tick): manifest slots probed
  concurrently per session peer; manifest validated (sender
  = pair peer, well-formed shape, sender is a current group
  member) before chunk fetch; chunks fetched in a 32-wide
  window to a disk spool with exact-length checks, finalized
  through the exact live path (hash verify, safe name,
  create-new download, view-once registration), then ack
  published. Already-delivered transfer acks without
  re-download (live copy won).
- Queued-flush exemption: the 1:1 online-retry flush never
  fails a group-media row while deposits are live.
- Capabilities advertised: `group_media`,
  `group_media_dht_mailbox`. EN/BN queued copy added.

## Honest limits

- DHT retention is best-effort: if storing nodes drop every
  record and the sender never re-seeds before the member
  returns, the copy is gone (marked expired, never fake
  delivered). Keeper only runs while the sender app runs.
- Large files over DHT are slow/expensive by construction
  (900 B/record). No size cap, but live is the real path.
- 16 concurrent deposits per pair; further copies queue
  locally until a slot frees (ack/expiry).
- Member primary device only (like 1:1 media); linked-device
  copies of group media are not fanned out yet.
- A member with no 1:1 session yet cannot be deposited to
  (no shared secret); the deposit retries and live delivery
  lands once a session exists. Group-key distribution has
  the same constraint.
- Compile/test not locally proven if the shared-target lock
  starves this slice; integrated fmt/clippy `-D warnings`/
  workspace test + manual CI is the verdict. Two/three-phone
  proof owed: group photo live to online member, offline
  member fetches from DHT on return, ack retires deposit,
  non-member header refused, channel subscriber cannot post
  media.
