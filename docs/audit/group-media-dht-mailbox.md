# Group media live + DHT mailbox

Date: 2026-12-19. No solo push — integrator pushes.

## Gap found

`send_media_source_to` rejected every group/channel media
send ("media messages in groups are not wired yet"). Group
text fanned out per member; media did not exist in groups at
all. Separately, the generic DHT mailbox modules were
tombstoned repeatedly by a parallel online-only slice
during this work. Latest owner directive wins: public-DHT
mailbox preserved, only peer custody removed. Restored
2026-12-19 from `/tmp/group_media_mailbox.rs.restore`
(core) with app wiring in `group_media_app.rs`;
**coordinator must stop/reconcile the online-only slice
before integration or it will re-tombstone this family.**

## Re-merge after online-only tombstone (2026-12-19, later)

Owner's latest directive confirmed: public DHT mailbox
preserved (instant send, receiver sees it on coming online
even if the sender is offline, no server, no peer custody),
unlimited everything, accepted-contact gate on inbound. A
parallel online-only slice had tombstoned the DHT files and
stripped this wiring, leaving `group_media_app.rs` as a
94-line online-only stub (`recipients` / `device_recipients`
/ `expand_device_recipients`) and `group_media_mailbox.rs`
restored but undeclared. This round merged it back:

- `crates/aether-messaging/src/lib.rs`: `pub mod
  group_media_mailbox;` declared; crate doc corrected from
  online-only to live-first + public-DHT mailbox.
- `crates/aether-app/src/group_media_app.rs`: full DHT app
  (enqueue / has_deposits / keeper tick / fetch / ack /
  re-seed) merged with the stub's linked-device semantics —
  every member device (primary + linked) plus own other
  devices, view-once primary-only with no own-device copy,
  blocked excluded, unlimited, duplicates collapsed.
  Deposits are per unreachable *device*, so an offline
  primary still gets its copy even if a linked tablet got
  the live one (and vice versa); own-device deposits never
  hold the group row at `queued`.
- Inbound gate hardened to the accepted-contact rule:
  fetch probes only peers passing `peer_may_use_mailbox`
  (accepted contact, own linked device, or fellow
  group/channel member; pending/declined/unknown never
  fetched, never acked), and a manifest is accepted only
  when `peer_is_group_member` (canonical-identity aware, so
  a member's linked device counts) also passes.
- `crates/aether-app/src/lib.rs` wiring: unreachable
  devices enqueue deposits on group media send (including
  the bulk-deferred path — keeper publish/live-retry also
  honours bulk deferral); queued-flush exemption via
  `group_media_app::has_deposits` beside the generic
  mailbox pattern, so a deposit-backed row is never failed
  by the online-retry window; `group_media_app::tick` in
  the node loop (`poll_call_and_mdns`) where the generic /
  story mailbox polls sat, flipping `messages_changed`.
- `crates/aether-app/src/rendezvous_app.rs`: added the
  missing `dht_client(state)` helper the restored mailbox
  modules call (generic, story, group media) — shared BEP
  44 client from rendezvous state, `None` when DHT is off.
- Capability `group_media_dht_mailbox` was already
  advertised; unchanged.

**Still conflicting at merge time:** while this round ran,
a parallel slice again tombstoned
`crates/aether-app/src/dht_mailbox_app.rs` and
`story_dht_app.rs` (367/364 bytes, 11:20 UTC) and stripped
their `mod` declarations, `is_published` flush exemption
and node-loop polls from `lib.rs`. Group-media DHT is
wired and self-contained; generic/story/SOS mailbox
restoration is a separate slice the coordinator must land
per the same directive — do not ship the tombstones.

## Live path

- Group/channel media now sends: same metadata strip,
  rename, hash, media/message records as 1:1.
- Posting gate matches group text (channel admin-only,
  restricted-group roles).
- Fan-out is unlimited: header + 64 KiB chunks ratchet-sealed
  per member *device* (primary + linked, plus own other
  devices; view-once primary-only) under that device's 1:1
  session, group conversation id inside the sealed header,
  streamed from disk per device (one chunk in RAM).
  Per-device route hops (`GroupMember` scope).
- Receiver: existing sealed header/chunk admission, plus a
  new guard — a header naming a group conversation is
  refused unless the sender is a current member (no invented
  direct chat wearing a group id, no non-member injection).
- Row status: `sent` only when every member copy completed
  live; otherwise `queued` while deposits are outstanding.

## DHT mailbox path (unreachable members)

- One deposit per unreachable device, persisted in the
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
- Keeper (node-loop tick, 30 s throttle, spawned off the
  node loop): live retry first,
  ack poll, publish/re-seed when never published, ageing
  (>1 h), or near expiry; failure backoff 30 s→15 min;
  7-day deposit TTL, then the copy expires and a still-queued
  row fails honestly. Ack → manifest tombstone + deposit
  retired; last copy done → row `sent`.
- Receiver fetch (same tick): manifest slots probed
  concurrently per peer passing the accepted-contact gate
  (`peer_may_use_mailbox`); manifest validated (sender
  = pair peer, well-formed shape, sender is a current group
  member via `peer_is_group_member`) before chunk fetch; chunks fetched in a 32-wide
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
- Linked devices are fanned out live and deposited to like
  primaries, but each device needs its own 1:1 session
  secret for its deposit keys; a device never sessioned
  with stays queued until live contact establishes one.
  View-once remains primary-only by design.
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
