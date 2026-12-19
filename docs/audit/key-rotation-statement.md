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
  not a merged transcript.

## Group membership successor rewrite

Applying a statement now also rewrites every group/channel
seat naming the predecessor endpoint
(`rewrite_group_memberships` in `key_rotation_app.rs`):

- Conversation + group records: members, admins and owner
  move to the successor (position kept, deduped). Channel
  state: admins, subscribers, pending, invited, banned,
  view attribution and meta owner move too — a channel ban
  follows the identity.
- The live group session replaces the member and rotates
  the group key once (`GroupSession::replace_member`), so
  the predecessor endpoint cannot read later messages and
  the successor cannot read earlier ones. Rotated key +
  rewritten roster metadata is redistributed to every
  member best-effort (next handshake for offline members)
  and to own linked devices. A system message in each
  rewritten group says what happened, EN+BN.
- Blocked predecessor: stripped, never seated. The
  successor inherits the block, gets no group key, and
  owner/admin roles are vacated (channel owner emptied),
  not transferred.
- Idempotent on replay (`groups_rewritten = 0`, no second
  rotation), so statements applied before this rewrite
  existed heal on their next presentation.

Honest limits: this device rewrites its own records and
redistributes the rotated key, but a rotation issued by a
non-admin may be refused by peers (higher-epoch key frames
require owner/admin authority) until an admin rotates or
each member applies the statement themselves. Group
history before the rotation stays unreadable to the
successor under the old epoch, by design.

## Group-member gossip

The statement now also gossips to fellow group/channel
members, so seats rewrite even for members who never
handshake with the successor directly:

- Core (`key_rotation.rs`): `KeyRotationGossipFrame`
  (ratchet custom kind `key_rotation_gossip`, group-scoped,
  hop bound 16 anti-DoS) + `KeyRotationGossipBook` dedupe
  (per statement+group+recipient sent, per
  statement+group forwarded, expiring with the statement).
  Capability `key_rotation_gossip` advertised; peers known
  to lack it are skipped, unknown peers get a copy (old
  builds ignore unknown custom kinds).
- Senders: the old device on issuing, the successor on
  importing, and any member on applying (replay included —
  dedupe makes it a no-op, unreachable members retry).
  Copies are ratchet-sealed per recipient device (linked
  devices included), never plaintext: the old↔new link is
  exactly what a passive observer must not learn. Only
  groups this device holds naming either endpoint are
  gossiped into; blocked recipients are skipped; a copy is
  marked sent only when queued live or durably queued for
  DHT deposit (DHT on + session to seal under).
- DHT mailbox deposit (offline members): each copy is
  also deposited on the recipient's pairwise public-DHT
  mailbox (`MailboxPayloadKind::KeyRotationGossipFrame`,
  byte 6; capability `key_rotation_gossip_dht_mailbox`,
  known-unsupported peers get live only). The gossip
  sender durably queues a pending deposit in the
  encrypted store (deterministic id per frame+recipient,
  survives restart, anti-DoS bound 4096); the mailbox
  poll publishes it within one interval and the storage
  keeper re-seeds it until the tombstone ack or statement
  expiry (deposit TTL = statement's remaining life,
  mailbox-max bounded). So a member offline now receives
  it on their next online even if every live gossiper
  went offline. Fetch requires the depositor to pass the
  mailbox gate (accepted / own device / fellow member)
  and then the exact live gossip gates below; only an
  applied statement earns the ack — an unanchored or
  refused copy stays unacked and retries on later polls
  until expiry, so accepting the predecessor or joining
  the group in the meantime still links. SOS and
  rotation deposits share one publish+register path.
- Receivers: statement signatures verify, the named group
  must be held locally naming the old/new endpoint, the
  sender must be a member (or a rotation endpoint), and
  linking still anchors to an accepted/blocked contact —
  gossip changes transport, not trust. An unanchored copy
  links nothing locally but forwards once, because another
  member may anchor it.
- Honest limits: a deposit needs an established session
  with the recipient (pairwise mailbox secret) and DHT
  discovery on, and occupies one of the pair's manifest
  slots until ack/expiry (pending queue retries while
  slots are full); DHT retention is best-effort and the
  keeper only re-seeds while a depositing app is online
  periodically, so a statement deposited then abandoned
  for many hours can lose copies before the recipient
  returns. Members who never accepted the predecessor
  still cannot anchor it, and every recipient learns the
  old↔new link — inherent to rewriting their seat, and
  scoped to groups the predecessor sat in.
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
