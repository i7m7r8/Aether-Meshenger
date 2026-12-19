# Signed key-rotation statement (reinstall / new phone)

## Gap found

`safety-number-change-alert.md` closed the same-endpoint key
change, but its honest limit stood: a peer who reinstalls
gets a new endpoint id *and* a new identity key, so every
contact sees a stranger. Nothing linked old → new, verified
status and the contact relationship were lost, and the only
recovery was a fresh invite + fresh safety-number comparison
with no continuity proof at all.

## What shipped

Core (`crates/aether-messaging/src/key_rotation.rs`):

- `KeyRotationRequest` (new device): endpoint id + public
  identity, hybrid-signed by the new identity key (proof of
  possession). Shareable as `aether-rotation-request1:…`.
- `KeyRotationStatement` (old device): old endpoint/identity,
  new endpoint/identity, the request signature, monotonic
  `sequence`, issue/expiry (default 30 days, max 90),
  hybrid-signed by the old identity key over canonical
  length-prefixed bytes that include the new signature, so
  neither half can be swapped or redirected. Shareable as
  `aether-rotation1:…`.
- Fingerprints are always derived from the embedded public
  identities, never from a claimed field. No-op rotations
  (same endpoint + same identity), future-dated, expired,
  oversize and badly signed statements are refused.
- Same-identity endpoint migration (backup restore: identity
  survives, endpoint changes) is the same statement with
  `same_identity = true`.
- `KeyRotationBook`: receiver replay/fork protection per old
  fingerprint — strictly higher sequence applies, identical
  replay is idempotent, rollback and same-sequence fork are
  refused.
- Capability `signed_key_rotation` advertised.

App (`crates/aether-app/src/key_rotation_app.rs`, Settings →
Profile & identity EN+BN):

1. New phone: **Copy rotation request**.
2. Old phone: paste request → **Sign statement and copy**
   (sequence persisted monotonic in the encrypted store).
3. New phone: paste statement → **Import statement**
   (refused unless it names this endpoint + identity). The
   stored statement then rides the public-identity exchange
   frame (`rotation_statement`, absent from older builds).
4. Contact side, on identity exchange or by pasting the
   statement into Add Contact: verify both signatures,
   anchor the old fingerprint to an accepted contact (or a
   blocked one — the block carries over), check the
   replay/fork book, then link: display name + created time
   inherited, fingerprint pinned, public identity stored,
   contact book accepted (request→accept is not re-run; the
   signed statement is the continuity proof), direct
   conversation ready, old push endpoint *not* carried over.

Trust rules:

- An unanchored statement links nothing and records nothing.
  Anyone can mint an "old" key and sign a successor; only the
  pinned fingerprint of an already-accepted contact anchors
  trust. Pending/declined anchors do not link either.
- Fingerprint changed → verified reset + safety-change alert
  with signed-rotation wording EN+BN (continuity proven, but
  a compromised old key could sign too; compare the new
  number out of band). System message in the new chat.
- Same identity, new endpoint → verified carries, safety
  number unchanged, system message explains the move.
- Transport peer must equal the named successor when the
  statement arrives over P2P.

## Honest limits

- Needs the old key at handover time. A wiped/lost phone
  with no backup cannot sign after the fact; that reinstall
  remains a fresh contact. Nothing here forges continuity.
- History stays in the predecessor chat; the successor gets
  a fresh direct conversation (linked by system messages),
  not a merged transcript. Group memberships are not
  rewritten to the successor endpoint — groups still name
  the old endpoint until re-added/rotated by their admins.
- The statement carries no direct addresses or push
  endpoint for the successor (they go stale); dialling
  relies on DHT/LAN lookup and the identity exchange.
- Clipboard is the handover transport (request/statement
  are ~14 KiB of public keys + signatures — too large for a
  single QR). Clipboard contents are visible to other apps
  on some platforms; the texts contain only public keys and
  signatures, no secrets, but they do link old ↔ new
  identity for anyone who copies them until expiry.
- Compile/test: see the slice report — integrated
  fmt/clippy `-D warnings`/workspace test + Slint generation
  (`copy-rotation-request`, `sign-rotation-statement`,
  `import-rotation-statement`, `key-rotation-input`) is the
  integrator's verdict. Two-phone proof owed: old+new phone
  handover, third contact links successor automatically on
  identity exchange, banner + verified reset, same-identity
  backup-restore move keeps verified, fork/rollback refused,
  BN + 360px settings rendering.
