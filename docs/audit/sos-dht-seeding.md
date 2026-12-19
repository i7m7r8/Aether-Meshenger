# SOS DHT helper seeding integration

Slice: SOS DHT helper seeding. No solo push; integrator owns
push + integrated fmt/clippy `-D warnings`/workspace test +
manual CI.

## Directive conflict (coordinator must resolve)

Owner's latest directives (2026-12-19): instant send,
receiver sees it on coming online even if sender offline,
public DHT/FOSS BitTorrent nodes as the store, and "DHT
storage check helper বানাও, এক্সপায়ার হলে যেন ইনস্টান্ট
অটো আপলোড বা সিড করে". A parallel online-only slice is
repeatedly tombstoning `dht_mailbox.rs`, `sos_mailbox.rs`,
`dht_mailbox_app.rs`, `dht_storage_check.rs` and reverting
`sos_app.rs` while other slices restore them. This slice
implemented the integration below twice; the online-only
slice kept overwriting it. Re-applied in the keeper wiring:
generic mailbox core restored with `SosFrame`/`StoryFrame`
kinds, `deposit_sos` + ingest arms in `dht_mailbox_app.rs`,
`fan_out_and_deposit` in `sos_app.rs`, keeper poll in the
node loop. Restore bundle:
`~/workspace/aether-dht-keeper-wiring/` (`sos_app.rs`,
`dht_mailbox_app.rs`, `apply_sos_deposit.py`, `wire_libs.py`).
Integrator: include every file below in the push so any
fresh tombstones are overwritten.

## Integration (re-applied 2026-12-19 ~16:30 +06 by keeper-wiring slice)

- Core `crates/aether-messaging/src/sos_mailbox.rs`:
  `SOS_MAILBOX_KIND = MailboxPayloadKind::SosFrame`,
  `is_sos_frame_kind`, `sos_mailbox_payload`,
  `parse_sos_mailbox_payload`, `sos_deposit_ttl_millis`
  (alert remaining life, mailbox-bounded, expired = none).
  Non-SOS frames refused at deposit and fetch. 3 unit tests.
- `dht_mailbox.rs`: `MailboxPayloadKind::SosFrame` variant
  (survived in the chained-segment core).
- `dht_mailbox_app::deposit_sos(state, frame, recipients,
  expires_millis) -> usize`: eligible = DHT on, not blocked,
  established session (pairwise secret), SOS live; publishes
  on the app runtime per recipient, registers seed entry
  (real receipt) + health in the same encrypted persist as
  the outbox; identical in-flight deposit deduped; a
  stored-nowhere deposit is registered with
  `min_stored_at = 0` so the keeper instantly re-seeds.
  Return count is eligibility, not stored proof.
- Keeper: existing `keeper_tick` + `ensure_seeded`
  (`dht_storage_check`) verify and instantly re-seed SOS
  deposits on loss/thin/churn-age/near-expiry until
  tombstone ack or alert expiry; ack guard before re-seed;
  seed/health paint the constellation DHT storage line.
- Fetch: mailbox poll ingest `SosFrame` →
  `parse_sos_mailbox_payload` → `sos_app::handle_frame`
  (same verify/dedupe/banner/notification/relay path as
  live; depositing peer is ack-return parent). `StoryFrame`
  arm logs only (story poll owns it) for exhaustiveness.
- `sos_app.rs`: `fan_out_reached` + `fan_out_and_deposit`;
  send/cancel deposit for unreached circle members, relays
  seed onward (except sender + origin), ack with no live
  route deposits to origin (`target_peer_id`), expiry =
  alert expiry. Status EN+BN: live count + deposit-queued
  count, kept-seeded wording, honest no-deposit case
  (DHT off / no session). Module docs updated from
  online-only to DHT mailbox.
- `sos.rs` core doc + `docs/audit/sos-mesh-trusted-circle.md`
  updated to pairwise-mailbox + keeper design.
- Messaging `lib.rs`: `pub mod sos_mailbox` + re-exports;
  `dht_storage_check` re-exports; duplicate `dht_mailbox`
  mod removed.

## Honest limits

- BEP 44 retention best-effort (hours); keeper re-seeds
  only while sender/relay app is online periodically.
- Deposit needs DHT on + established session with member.
- Compile/test not locally proven: cargo package-cache /
  build-directory lock contention from parallel agents
  (240 s + 120 s timeouts, no compiler output). rustfmt
  edition-2024 clean on touched files at implementation.
- Two-phone proof owed: offline recipient + sender goes
  offline → recipient online sees SOS banner; cancel and
  ack via mailbox; keeper re-seed after record expiry;
  BN status lines; health line counts.

## Location-update deposit + supersede (2026-12-19 ~17:16 +06)

- `fan_out` deposits alert/cancel/location-update frames
  for members unreached live (origin and relay updates
  both ride it; expiry = `alert_expires_millis` for
  updates). Receiver poll ingests `SosFrame` through the
  same SOS handler; an update outrunning its alert is
  held pending by the core book and applied on alert
  landing, sequence-ordered so a stale copy never rolls
  the point back.
- Supersede (the gap this slice closed): updates issue
  ~1/min but a pair has only `MANIFEST_SLOTS` (4) slots —
  depositing every update filled them with stale points
  and blocked alert/message deposits. Now
  `sos_mailbox::sos_location_update_identity` +
  `deposit_sos_one` keep at most one update deposit per
  (alert, recipient): newer sequence retires older
  deposits (outbox/seed/health) and reuses a slot with
  the superseded `last_seq`; an older sequence arriving
  after a newer deposit is dropped, never seeded.
- Capability `sos_location_update_dht_mailbox`
  advertised. Status/doc wording no longer claims
  online-only for SOS.
- Collision note: the online-only slice tombstoned all
  DHT files again at 11:12 UTC mid-slice; restore landed
  ~11:16 UTC and this slice re-applied on top. Restore
  bundle + idempotent patcher:
  `~/workspace/aether-sos-location-dht/`
  (`sos_mailbox.rs`, `apply_sos_location_deposit.py` —
  anchor/idempotence verified on scratch copies).
  Integrator: include `sos_mailbox.rs`,
  `dht_mailbox_app.rs`, `sos_app.rs`, messaging `lib.rs`,
  `capabilities.rs`, this doc in the push so any fresh
  tombstone is overwritten.
- Verification: rustfmt edition-2024 clean on touched
  files; core tests added (identity, location kind
  round-trip). Compile/test NOT locally proven —
  `cargo test -p aether-messaging --lib sos_mailbox`
  blocked 230 s on package-cache/build-directory locks
  (parallel agents), no compiler output. Integrated
  fmt/clippy `-D warnings`/workspace test + manual CI is
  the verdict. Two-phone proof owed: recipient offline,
  sender moves (updates #1..#3), sender offline,
  recipient online sees newest point only; slots stay
  free for a following message deposit; relay deposit;
  BN status.
