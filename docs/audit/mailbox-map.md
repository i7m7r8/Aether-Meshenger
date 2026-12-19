# Offline mesh mailbox map + nearby relay discovery

Innovation slice, 2026-12-19. No solo push — integrator
includes the files below in the next main push.

## Gap found

Encounter frames already carried `carry_consent` and
`relay_volunteer`. The relay flag became a dial candidate;
the carry flag was used once (deposit decision) and forgotten.
The constellation overlay plotted nearby LAN peers but said
nothing about the offline mailbox: who nearby consented to
carry sealed envelopes or relay, how much mail this device
carries for others, or how much of our own mail still waits
for a carrier. "Is there a mailbox near me?" had no answer.

## What shipped

- `crates/aether-app/src/mailbox_map_app.rs` (new): pure
  `HelperBook` of encounter sightings (latest carry/relay
  flags win, so revocation is honoured from the next
  encounter), freshness (15 min), age labels EN/BN, row
  builder (helpers first, freshest first, stable tie-break),
  honest summary builder, and the overlay refresh.
- `crates/aether-app/src/relay_forward_app.rs`: sightings
  recorded on every encounter frame and persisted in the
  encrypted store (`mailbox_helpers` app-state, pruned to
  7-day retention on load/record); `mailbox_snapshot()`
  exposes real carried/pending/candidate/bound/receipted/
  delivered-onward facts plus consent state.
- `crates/aether-app/ui/app.slint` + `strings.slint`:
  mailbox section inside the constellation overlay — summary,
  unlimited scrollable helper rows (avatar, fresh dot, role,
  contact/age detail, accessible label), empty state, honest
  note EN/BN. LAN peers with no encounter exchange yet are
  listed as "helper status unknown", never guessed.
- `crates/aether-app/src/lib.rs`: module + refresh from the
  node-pill refresh, so the map is as current as the stars;
  opening it never dials anything.

## Unlimited

No count cap on helpers, rows, carried envelopes or deposits
(Jami-style). The only bound is 7-day sighting retention so
identity rotation cannot grow the book forever — retention,
not a feature limit, and stated in the UI note's spirit.

## Honest limits

- A sighting proves the peer *said* it consents at that
  moment; it can revoke, leave, or drop envelopes.
- A custody receipt proves a carrier accepted a sealed
  envelope, never that it was delivered; the summary says
  "accepted by a carrier", never "delivered".
- Positions are not geographic; no location is collected.
- Helpers are only those encountered (LAN / known peers);
  there is still no worldwide volunteer index.
- Receipted/delivered-onward counters are per-process.

## Verification

- Pure logic standalone rustc: **4/4 tests pass** (500-helper
  no-cap + revocation + retention, row ordering/unknown LAN
  peer/BN labels, summary honesty, age labels).
- `mailbox_map_app.rs` rustfmt edition-2024 clean; Slint brace
  balance 0 in both UI files; all `S.mailbox-*` keys present.
- Integrated compile/test not locally proven (parallel-agent
  build-lock contention, as in prior slices). Integrator must
  run fmt/clippy `-D warnings`/workspace test + Slint
  generation (`MailboxHelperItem`, `set_mailbox_helpers`,
  `set_mailbox_summary`) and Android cross-check.
- Device proof owed: two phones, carry/volunteer consent on
  one, encounter, mailbox map shows the helper fresh; revoke
  and confirm the row stops claiming helper; deposit while
  recipient offline and watch pending → receipted counts.
