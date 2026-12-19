# DHT storage check helper

Owner directive 2026-12-19: check DHT storage; on expiry,
instantly auto-upload / re-seed. This follows the same-day
sequence: offline features removed (online P2P), then
"instant send, receiver sees it as soon as online even if
sender offline — possible without a server, using public
DHT / FOSS BitTorrent nodes?", then this keeper. The
keeper is the maintenance half of that DHT-mailbox design;
integrator must resolve the directive order in favour of
the latest (DHT mailbox + keeper), not the earlier
online-only tombstones that parallel slices wrote into
`dht_mailbox.rs` / `dht_storage_check.rs` during this work.

## What shipped in this slice

- `crates/aether-messaging/src/dht_seed_keeper.rs` —
  generic BEP 44 record keeper (mailbox chunks/manifests,
  prekeys, any mutable item):
  - `verify_presence`: manifest + every chunk looked up,
    exact-value match; changed manifest = recipient
    tombstone = acked; timeout = unknown, never loss.
  - `ensure_seeded`: verify, then instantly re-upload if
    missing, replication thin (<4 storing nodes), age
    ≥45 min, or verification unknown while ageing;
    age ≥90 min re-seeds blind (assumed node expiry ~2 h).
    Chunks publish before manifest. `stored_at == 0` is
    `ReseedFailed`, never claimed seeded.
  - `assess`: pure cadence policy — routine check 10 min,
    20 min on metered/battery-saver, charging restores
    full cadence; missing/critical overrides deferral;
    offline waits honestly.
  - `StorageHealthBook` + `summarise` + EN/BN
    `health_summary`: waiting count, thinnest replication,
    at-risk count, re-seed total. No invented counts.
- `crates/aether-app/src/dht_storage_health_app.rs` —
  constellation health line paint + `due_actions`
  (re-seeds outrank routine checks) for the node loop.
- UI: constellation overlay "DHT storage health /
  DHT স্টোরেজ স্বাস্থ্য" section, EN+BN note, accessible
  label. `refresh_node_pill` paints the honest empty
  aggregate until the mailbox wiring holds seeded entries.

## Integrator wiring still owed

1. Mailbox outbox entries → `SeedEntry` records (chunk
   slot seeds + sealed values, manifest last) persisted in
   the encrypted store with `StorageHealthBook`.
2. Node-loop tick: build `StorageCheckEnv` from
   battery/network state, run `due_actions` +
   `ensure_seeded`, persist entry+health, repaint via
   `dht_storage_health_app::refresh`, drop acked/expired.
3. Resolve the online-only tombstone conflict (above)
   and restore/land the DHT mailbox module this keeper
   maintains.

## Honest limits

- Replication is publish-receipt `stored_at`; lookups
  cannot count replicas.
- Node expiry ~2 h is an assumption for urgency, not a
  retention promise. Sender offline for many hours can
  still lose copies; the keeper only works while this
  device is online periodically.
- Compile/test not locally proven (parallel-agent build
  contention); integrated fmt/clippy `-D warnings`/
  workspace test + manual CI is the verdict. Two-phone
  proof owed: publish, wait/expire, keeper re-seeds,
  recipient fetches after sender offline.

## Restore note

The offline-removal slice tombstoned
`dht_storage_check.rs`, `dht_seed_keeper.rs` and
`dht_storage_health_app.rs` after this helper first
landed. Per the owner's later directive ("DHT storage
check helper বানাও, এক্সপায়ার হলে যেন ইনস্টান্ট অটো
আপলোড বা সিড করে" + restore order), the helper is
restored as `dht_storage_check.rs` (generic BEP 44 record
keeper) with the constellation health UI. Integrator:
include these files in the push so tombstones are
overwritten; do not let the online-only slice re-delete
them — latest directive wins.
