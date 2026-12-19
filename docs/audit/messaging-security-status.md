# Messaging security status UI audit

## Finding

The chat screen's security claims were scattered and static,
unlike the call screen (see `call-security-status.md`):

- The empty-chat pill said "End-to-end encrypted"
  **unconditionally** — with no chat selected at all, to a
  peer whose safety number was never compared, in a group
  whose members were never identity-checked, and in Saved
  Messages, which never leaves the device.
- The header subtitle showed only "Verified"/"Unverified"
  for direct chats and just the kind ("Group"/"Channel")
  otherwise — no encryption claim, no member-verification
  state — and typing/presence text replaced it entirely.
- `current-chat-safety`, computed by Rust on every header
  refresh, was never rendered by the Slint UI (dead string).
- Channels fell into the direct-chat header branch, so a
  channel header derived its safety text from the first
  other member as if it were a 1:1 peer.

## Fix

New `crates/aether-app/src/messaging_security_app.rs` is the
single source for the line, mirroring `call_security_app`:
Rust builds `(code, text)` in one language (EN or BN); the
code (`""` hide, `verified`, `unverified`, `no-safety`,
`group-e2e`, `group-partial`, `saved`) drives the Slint icon
(shield / alert / lock) and colour, never the localised
text. `refresh_conversation_header` sets it on every branch
(saved / group / channel / direct / missing record) and the
no-conversation refresh clears it, so it cannot go stale or
survive its chat. The header line is always visible for an
open chat (typing/presence no longer hides it); direct chats
tap through to safety-number verification. The empty-chat
pill now shows the same honest line and hides with no chat
open; Saved Messages gets its own empty-state copy.

Claims, kept to what the code enforces:

- Direct: ratchet-sealed (sealed sender) always, so
  encryption is claimed always; identity only when the
  stored verified flag is set. A peer who never exchanged a
  fingerprint is its own state ("no safety number yet"),
  distinct from "not verified" — there is nothing to
  compare yet. Safety availability also counts a known
  expected fingerprint (invite/LAN), matching
  `refresh_contacts`.
- Group/channel: encrypted under the shared group/channel
  key, plus the count of other members whose safety number
  this device verified (`1/3 members verified`); "all
  members verified" only when every other member is. A
  solo group/channel says so instead of claiming a roster.
- Saved Messages: "On this device only — never sent
  anywhere", no E2E label.
- No open chat: line and pill hidden.

## Verification / honest limits

- Unit tests in the module (5): no-chat hides, saved never
  claims E2E, direct verified/unverified/no-safety split,
  group all-verified only when every member is (stale count
  clamps), empty group/channel wording. Standalone
  `rustc --test` 5/5 pass; module + `lib.rs` rustfmt
  edition-2024 clean; Slint brace/paren balance 0.
- Integrated compile/test + Slint generation
  (`set_current_chat_security_code/text`,
  `S.saved-hello`) is the integrator's fmt/clippy
  `-D warnings`/workspace test + manual CI; parallel-agent
  build-lock contention prevented a local integrated proof
  in this slice.
- Group/channel verified count + member names are cached
  (`GroupVerifiedCountCache`, single entry for the open
  conversation): a hit — same conversation, kind, exact
  roster and store contacts generation — reads no contact
  records. The generation bumps on every contact
  put/delete and on both backup-restore paths, so a
  verified flip, rename, delete or restore never leaves a
  stale count/name. A miss reads each unique non-local
  member once (the old name path decrypted the whole
  contacts table per member: O(members × contacts) per
  refresh); duplicate roster entries still count/display
  per occurrence, and a contact read error falls back to
  short-id/unverified without being cached. Cache memory
  is O(open roster), no roster cap. Tests: cache
  exact-match/invalidation unit test, store generation
  bump test (put/flip/delete/restore ×2, unrelated write
  does not bump), app `group_header_facts` test
  (duplicates, unknown member, flip + rename freshness).
- Two-phone proof owed: unverified direct shows alert +
  compare prompt and flips to shield after marking
  verified, group shows `x/y members verified`, channel
  header no longer borrows a member's safety state, Saved
  Messages shows on-device line, no-chat shows no pill,
  BN rendering at 360px elides without pushing controls.
