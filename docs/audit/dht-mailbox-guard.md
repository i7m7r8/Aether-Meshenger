# DHT mailbox tombstone guard

Date: 2026-12-19. Owner directive (latest, supersedes the
earlier online-only removal for the DHT path):

- "যেকোনো কিছুই ইনস্টান্ট সেন্ড হবে, রিসিভার অনলাইন হওয়া
  মাত্রই দেখতে পাবে, সেন্ডার অফলাইন থাকলেও — server ছাড়া
  এটা সম্ভব? public dht p2p, foss bittorrent node ইউজ করে?"
  → yes: public BitTorrent mainline DHT (BEP 44) mailbox.
- "Dht storage chk helper বানাও, এক্সপায়ার হলে যেন ইনস্টান্ট
  অটো আপলোড বা সিড করে" → storage-check helper verifies
  deposits and instantly re-uploads/re-seeds on loss/expiry.

So: **no server, no peer custody, but the public-DHT
mailbox + expiry re-seed helper are preserved** for
messages, media, stories, SOS and group media. Only
peer-custody offline delivery (`store_forward.rs`,
`mesh_sync.rs` tombstones) stays removed.
`docs/audit/online-only.md` is superseded on the DHT
mailbox; do not re-tombstone from it.

## The recurring failure

A parallel online-only slice repeatedly (2026-12-19
afternoon/evening) overwrote the DHT files with 5-line
tombstones and stripped `lib.rs` wiring + capability ids,
while DHT slices restored them. Snapshot push cannot
delete files, so a tombstone pushed to the branch would
overwrite the real module there too.

## Guard

`tools/check-dht-mailbox-guard.sh` — run before every
push, and enforced in CI as the `dht-guard` job in
`.github/workflows/rust-ci.yml` (mirror:
`docs/rust-ci-workflow.yml`), which `android-apk` needs,
so a tombstoned tree can never produce a release APK.
It fails if any guarded file is a stub/tombstone,
if a module declaration vanished, if node-loop/send-path
wiring (`poll`, `publish_queued`, `deposit_sos`,
`queue_story`, `ensure_seeded`) vanished, or if a
capability id (`dht_mailbox`, `media_dht_mailbox`,
`story_dht_mailbox`, `sos_dht_mailbox`,
`group_media_dht_mailbox`) is no longer advertised.

Guarded files:

- Core: `dht_mailbox.rs`, `dht_storage_check.rs`,
  `dht_seed_keeper.rs`, `story_dht_mailbox.rs`,
  `sos_mailbox.rs`, `media_mailbox.rs`,
  `group_media_mailbox.rs` (aether-messaging)
- App: `dht_mailbox_app.rs`, `story_dht_app.rs`,
  `dht_storage_health_app.rs`, `group_media_app.rs`
  (aether-app)

Not guarded (intentional): `store_forward.rs` /
`mesh_sync.rs` (peer custody, removed), `mailbox_map_app.rs`
(renamed `relay_map_app.rs`), `story_dht_health_app.rs`
(health summary folded into
`story_dht_app::health_summary`, painted via
`set_story_dht_health`).

## Restore sources (outside the tree)

- `~/workspace/aether-dht-guard/{messaging,app}/` —
  snapshot of the restored files (2026-12-19 ~17:17 +06)
  plus `group_media_mailbox.rs` / `group_media_app.rs`
  full versions.
- `~/workspace/aether-mailbox-chained/` — chained-manifest
  `dht_mailbox.rs` (2459 lines), `dht_mailbox_app.rs`,
  `dht_storage_check.rs`, `messaging-lib.rs`.
- `~/workspace/aether-dht-restore-bundle/` — story core/app
  (seed-keeper integrated), `dht_seed_keeper.rs`.
- `~/workspace/aether-dht-keeper-wiring/` — `sos_mailbox.rs`,
  `dht_storage_health_app.rs`, keeper wiring scripts.
- `~/workspace/story-dht-backup/`, `/tmp/dht_mailbox.rs.bak`,
  `/tmp/dht_mailbox_app.rs.bak`,
  `/tmp/group_media_mailbox.rs.restore`,
  `/tmp/group_media_app.rs.bak` — older copies.

## State at guard creation (2026-12-19 ~17:20 +06)

Restored + wired: generic mailbox core/app (publish_queued
on queued flush, poll + keeper_tick + ensure_seeded in
node loop), story mailbox (queue_story from stories_app,
poll, health_summary), SOS mailbox (deposit_sos from
sos_app for unreached circle members), storage health
surface, capabilities dht/story/sos/group-media.

Still being restored when the guard was written (guard
fails on exactly these): `media_mailbox.rs` core +
`MediaBytes` kind + media publish/fetch (spec:
`media-dht-mailbox.md`) and group-media app merge +
`group_media_mailbox` module declaration + enqueue/tick
wiring (spec: `group-media-dht-mailbox.md`). The guard
must pass before the next push.

Honest limits unchanged: BEP 44 retention is best-effort
(hours without re-seeding; keeper runs only while the
sender app is online periodically), ~1000 sealed bytes
per record so large files are many records, no 100%
guarantee on a public DHT. Two-phone proof owed:
sender-offline/receiver-online for text, media, story,
SOS, group media; expiry re-seed.
