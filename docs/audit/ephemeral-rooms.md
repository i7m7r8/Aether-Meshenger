# Ephemeral identity rooms / one-time QR invite

Innovation slice, 2026-12-19. No solo push; integrator owns
fmt/clippy `-D warnings`/workspace test + Slint generation
(`on_create_ephemeral_room`) confirmation and the manual CI run.

## What shipped in the tree

- Core `crates/aether-messaging/src/ephemeral_room.rs`:
  `aether://room/v1/<hex JSON>` invite with fresh room id,
  `Room XXXX` pseudonym (derived from the room id only, never
  from the issuer identity), expiry (1 min–7 days, UI default
  10 min), 256-bit one-time token, bounded inner invite.
  Issuer book stores only the token's BLAKE3 hash; redeem
  burns exactly once, replay/revoked/expired/unknown are
  rejected, a wrong token does not burn the room, cap 64
  live rooms with expiry pruning. 9 unit tests.
- App `crates/aether-app/src/ephemeral_room_app.rs`: book in
  the encrypted store (`ephemeral_room_book` app-state),
  issue from the My QR panel, redemption proof as a ratchet
  custom frame (`ephemeral_room_redeem`) honoured only from
  the authenticated sender, My QR restores the permanent
  invite after a room QR replaced it.
- Wiring in `lib.rs`: `add_contact` unwraps room invites
  (expiry enforced, contact named by pseudonym, redeem proof
  sent after session establishment), QR scanner accepts room
  invites, custom-frame dispatch, EN/BN status + error text.
- UI: "One-time room QR / একবারের রুম QR" button with honest
  note in the My QR panel, accessible label included.

## Honest limits

- The scanner still learns the dialable inner invite
  (endpoint id + fingerprint): serverless dialling needs an
  address, so this is not anonymity against the scanner and
  not a second ephemeral endpoint/identity. What dies is
  the QR: expiry, one redemption, or revocation makes every
  copy worthless, and a leaked photo cannot be replayed by a
  second scanner after the first redemption.
- Redemption proof is best-effort (node queue/address); if
  it never arrives the room still dies at expiry.
- Revoke/list UI (2026-12-19 follow-up): Contacts page
  lists every issued room newest-first (live / redeemed /
  revoked tombstones until expiry, remaining-life detail,
  never a token/hash), per-room Revoke plus a revoke-all
  panic button (core `rooms_newest_first`/`revoke_all_live`,
  unit-tested), refresh on create/redeem/My QR open/first
  paint/manual refresh. Revoking the room whose QR is on
  screen restores the permanent invite QR immediately.
- Compile/test not locally proven: `cargo test
  -p aether-messaging --lib ephemeral_room` sat 240 s on the
  build-directory lock from parallel agents with no compiler
  output. rustfmt edition-2024 clean on new files and
  messaging `lib.rs`; Slint brace balance 0. Two-phone
  scan/redeem/replay proof owed on device.
