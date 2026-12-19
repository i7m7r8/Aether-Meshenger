# DHT storage check helper

Owner directive 2026-12-19 (latest): "DHT storage check
helper বানাও, এক্সপায়ার হলে যেন ইনস্টান্ট অটো আপলোড বা
সিড করে" — check DHT storage; on expiry, instantly
auto-upload / re-seed. Directive order resolved in favour
of the latest: public DHT mailbox + this keeper are
preserved; only peer-custody offline delivery is removed.
Earlier online-only tombstones over these files are
superseded — do not re-delete them.

## What is wired

- Core `crates/aether-messaging/src/dht_storage_check.rs`:
  - `assess`: pure keeper policy — expired stops seeding;
    measured damage (missing chunks / stored nowhere)
    re-seeds instantly; expiry within 6 h + thin
    replication (<3 storing nodes) re-seeds, otherwise
    urgent check; publish age ≥90 min re-seeds before
    BEP 44 record churn (~2 h) can lose every copy;
    routine verification every 30 min; offline / DHT-off
    waits honestly.
  - `ensure_seeded`: verify manifest + chunks fetch and
    hash-verify, then instantly re-seal + republish when
    missing/thin/ageing (chunks before manifest, strictly
    newer seq, expiry never extended). `stored_at == 0`
    records health 0 and retries next assessment — never
    claimed seeded.
  - `SeedEntry` (per-record publish receipts) +
    `StorageHealthBook` + `summarise` + EN/BN
    `health_summary`: waiting, weakest measured
    replication, at-risk, re-seeds. No invented counts;
    unmeasured says so.
- App `crates/aether-app/src/dht_mailbox_app.rs`:
  - Publish registers the deposit with the keeper in the
    same encrypted persist as the outbox: seed entries
    (`dht_mailbox_seed_entries`) and health
    (`dht_storage_health`) go through `put_app_state`
    (AEAD under the store key), like the outbox itself
    (which holds plaintext envelope payloads for
    re-sealing). No plaintext side files.
  - Node loop: `dht_mailbox_app::poll` every tick
    (throttled 60 s, spawned) runs maintain (ack tombstone
    / expiry retire, dropping seed + health) then
    `keeper_tick`: backfill seed entries for pre-keeper
    deposits, prune ghosts, `due_actions` ranking
    (re-seed > urgent check > routine > expired),
    per-deposit ack guard immediately before
    `ensure_seeded` (a tombstone or another deposit in the
    slot is never re-seeded over), encrypted persist of
    outbox + seed + health after every deposit, then
    incoming fetch.
  - Keeper env from platform facts: known-offline or
    DHT-off waits; unknown network counts as online.
  - Flush: no-address / dial-failure / timeout publishes
    to the mailbox; a published deposit stays queued past
    the 120 s online window until ack or mailbox expiry.
- App `crates/aether-app/src/dht_storage_health_app.rs`:
  constellation health line paint + `due_actions`.
  `refresh_node_pill` paints the real aggregate from the
  encrypted seed + health books.

## Honest limits

- Replication is publish-receipt `stored_at`; a later
  check proves fetchability, not copy count.
- Node expiry ~2 h is an urgency assumption, not a
  retention promise. The keeper only runs while this
  device is online periodically; a sender offline for
  many hours can still lose copies before the recipient
  returns. Mailbox expiry (7 d default) is a
  recipient-enforced upper bound, never extended by
  re-seeding.
- Superseded: payloads are uncapped (chained segment
  manifests, streaming deposit/fetch) and media bytes
  ride the DHT sealed, keeper re-seeding from the local
  file — see `media-dht-mailbox.md`.
- Two-phone proof owed: publish, sender offline,
  recipient online fetches + ack returns; keeper
  re-seed after record churn; health line counts match.
  Integrated fmt/clippy `-D warnings`/workspace test +
  manual CI is the compile verdict under parallel-agent
  build contention.
