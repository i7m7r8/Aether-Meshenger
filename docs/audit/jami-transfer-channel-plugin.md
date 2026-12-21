# Jami transfer / data-channel / plugin — clean-room analysis

Source studied: `~/workspace/jami-daemon` (GPL; mechanisms only,
no code copied). Implemented in pure Rust in
`crates/aether-messaging/src/transfer_control.rs`.

## What Jami does

- File transfer: offer/accept over conversation or call data
  channels, chunked streaming, resume by offset, cancel,
  progress events, whole-file hash in swarm transfers.
- Data channels: named multiplexed channels over one peer
  connection, request/accept negotiation before payload.
- Plugins: `.jpl` packages, signed manifest, native in-process
  handlers for call media, chat, preferences, WebView.
  **No sandbox and no declared permissions** — signing is the
  only gate; a plugin runs with full daemon privileges.

## Aether before this slice

Chunking, disk-spooled reassembly, persisted resume bitmap,
whole-file BLAKE3 verification and progress already existed
(`transfer.rs`, `file_transfer_app.rs`). Missing: an explicit
offer/accept/pause/cancel control protocol (chunks just
arrived), compressed missing-range resume requests, rate/ETA
estimation, channel name/version negotiation, and any plugin
model at all.

## Implemented

- `TransferOffer` (sanitised basename, size, chunk count,
  BLAKE3, MIME) + `TransferControl` frames (offer / accept /
  pause / resume / end / complete) over the ratchet
  custom-frame channel, capability-advertised as
  `transfer_control`.
- Missing-range compression from the resume bitmap with
  strict validation (sorted, non-overlapping, in-bounds,
  bounded) so a hostile peer cannot make the sender spray
  arbitrary indexes.
- Deterministic `TransferControlState`: duplicate frames
  idempotent, terminal phases final (late cancel cannot
  un-complete), conflicting re-offer refused.
- `RateEstimator`: EWMA bytes/sec + ETA, never from one
  sample.
- Channel negotiation: validated names, purpose enum,
  deterministic highest-common-version pick, honest refusal;
  capability `channel_negotiation`.
- Plugin policy core (deliberately stricter than Jami):
  signed-manifest shape with declared capabilities only,
  author-key pinning for upgrades, default-deny grants,
  per-conversation scoping for chat capabilities, and **no
  network/filesystem/key/account capability exists to
  grant**. Runtime binding is a sandboxed WASM host
  (pure-Rust `wasmi`, fuel/memory caps, trap disables the
  plugin) — the policy module cannot be widened by it.

## Honest limits

- Control frames are core-complete and capability-advertised;
  app UI wiring (offer accept/decline sheet, pause/cancel
  buttons, ETA label) and sender resend-on-accept integration
  are the next slice — do not claim the buttons exist yet.
- Plugin runtime (wasmi host, install UI, guest SDK) is not
  built; only the manifest/grant policy core is. First hook
  should be user-invoked compose transform (smallest privacy
  surface), then per-conversation chat observe/send.
- Old builds ignore the new frame kinds (unknown custom
  frames are dropped) and keep the previous chunk flow.

## Round 2 wiring (2026-12-21)

Transfer offer UI + waiting persistence + resume landed in
`crates/aether-app/src/transfer_offer_app.rs`: incoming offers
persist in the encrypted waiting book and surface as a chat-list
banner (Accept/Decline, Pause while active, Resume while paused,
Cancel always, EN/BN); declined/paused entries gate chunk
admission. Accept/Resume carry exact missing ranges from the
persisted received bitmap; the sender resends only those chunks
from its local file. Spool files survive restart (pool no longer
sweeps them; waiting-book expiry at 30 days owns cleanup) and
pool entries restore with bitmap + header on launch. Outgoing
file sends to capability-advertising peers register a waiting
entry and send the Offer (now carrying additive
conversation_id/media_kind) before chunks; legacy peers keep
the push path. Verified complete sends Complete and drops the
entry. Honest limit: chunks still follow the offer on the legacy
path, so a very fast sender can spool some chunks before a
decline lands — decline then deletes spool + gates the rest;
true hold-until-accept needs the queued-media path to park
file sends, not yet done. Multi-source serving and
already-have short-circuit remain open.
