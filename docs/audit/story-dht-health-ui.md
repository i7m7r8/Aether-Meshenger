# Story DHT health UI

Owner direction (2026-12-19, latest): public DHT mailbox
preserved, DHT storage checked and re-seeded before
expiry; story deposits on the DHT (see
`story-dht-mailbox.md`). This slice makes that state
visible instead of log-only.

## What shipped

- `crates/aether-app/src/story_dht_health_app.rs`: reads
  the encrypted `story_dht_outbox` through a minimal
  mirror (unknown fields ignored; old rows without
  receipt fields still read) and aggregates measured
  counts only — live deposits, distinct stories and
  recipients, queued-to-publish, retry-backoff waiting
  (with next retry distance), published awaiting
  recipient ack, re-seed due (published ≥30 min ago, the
  mailbox republish cadence), expiring within 2 h, known
  chunk total. Replication depth is shown only when a
  publish receipt recorded `last_min_stored_at`
  (weakest copy, "measured at last publish"); without a
  receipt no replication number is claimed.
- UI: "Story DHT health / স্টোরি DHT স্বাস্থ্য" section in
  the connection constellation overlay under the general
  DHT storage-health line (`story-dht-health` property,
  EN+BN title/note in `strings.slint`, accessible label).
  Refreshed from `refresh_node_pill`, same cadence as the
  general DHT health line. Note states no-server,
  re-seed while online, best-effort retention, recipient
  fetch+ack on coming online.
- DHT-off and nothing-waiting states are stated plainly;
  queued deposits never claim DHT delivery while DHT
  discovery is off. Expired deposits are never counted
  as live.

## Coordinator note — tree conflict at slice time

While this slice was being written (2026-12-19 ~16:24
+06), a parallel online-only slice tombstoned
`story_dht_app.rs`, `dht_mailbox_app.rs`,
`dht_storage_health_app.rs` and the core
`story_dht_mailbox.rs` / `dht_mailbox.rs`, and removed
their `lib.rs` wiring — contradicting the owner's latest
DHT-mailbox directive and this slice's assignment. The
health UI therefore deliberately depends only on the
persisted outbox mirror, so it compiles either way and
reports real recorded deposits; but it is only
meaningful end-to-end once the coordinator restores the
story DHT mailbox wiring (and ideally records
`last_min_stored_at` / `chunk_count` on publish success
so replication depth appears). Do not push the DHT
tombstones if the owner's latest directive stands.
The pre-existing `dht-storage-health` Slint line is also
currently never painted after that removal.

## Verification

Unit tests written: measured counts (queued/retry/
published/re-seed/expiring/expired distinct), no-receipt
→ no replication claim, DHT-off/empty honesty EN+BN,
old outbox row shape reads through the mirror.
`rustfmt --edition 2024` clean; Slint brace balance 0;
both new string keys referenced and defined.
Integrated compile/test NOT locally proven —
`cargo test -p aether-app --lib story_dht_health`
blocked 180 s on the shared build-directory lock
(parallel agents), no compiler output. Integrator:
integrated fmt/clippy `-D warnings`/workspace test +
Slint generation (`set_story_dht_health`) + manual CI
is the verdict. No solo push.

Push include: `story_dht_health_app.rs`, app `lib.rs`,
`ui/app.slint`, `ui/strings.slint`, this doc.
Two-phone proof owed: post story with recipient offline,
open constellation — deposit shows queued→published
awaiting ack; recipient comes online, acks, line clears;
DHT off shows the plain off state.
