# Linked-device fan-out audit (all features)

Date: 2026-12-19. Scope: every outbound feature path and every
inbound gate, checked for (a) peer-identity → all known devices
of that identity, (b) own identity → own linked devices
(self-sync), (c) a frame arriving *from* a linked device being
admitted as its identity. No solo push; coordinator integrates.

## Root cause found first

`peer_is_accepted_contact` / `peer_may_call` and `is_blocked`
matched exact endpoint ids only. A frame from a peer's tablet
was dropped as "not an accepted contact" even though the
identity was accepted, and blocking an identity left its
tablet unblocked. Fixed canonically: the alias map (devices
from signed lists we hold only) resolves device → identity for
acceptance, blocking, direct-conversation membership, group-key
metadata/authority, channel posting, view-once participation,
presence recording and capability recording. A device
explicitly declined/blocked in its own right stays refused.

Also found while auditing receipts: both receipt creators set
`Receipt::peer_id` to the *message sender* instead of the
receipting peer (us), so every delivered/read receipt was
dropped receiver-side as forged. Fixed at both sites.

## Fixed in this slice

- **1:1 text**: copies to every known device of the peer
  (same message id), all entry points (composer, notification
  reply, queued flush incl. forwards, scheduled). Own-device
  `SyncSent` now fires from `send_text_to_conversation` (all
  callers, per part) and carries reply reference, expiry and
  forwarded attribution — a disappearing message previously
  never expired on own linked devices.
- **Group/channel text**: member identities expand to devices,
  per-device pending-delivery rows, pending flush accepts a
  member's device row. Group frame now carries `message_id` +
  `sent_millis` (serde-default for old builds); receiver
  dedupes by id instead of minting a fresh id per copy, so
  edit/delete/reaction references match the held row.
- **Group key**: distribution expands to member devices and
  own devices (create, channel create, add/remove rotation,
  handshake redistribution for member devices and own
  devices); receiver gate accepts member-device senders and
  own-primary distribution.
- **1:1 media**: per-device streamed copies to peer devices +
  own devices (view-once stays primary-only, no own copy, as
  in group media). Queued-media flush fans out after primary
  delivery. Group media already expanded (previous slice).
- **Reactions**: already per-device + own (previous slice).
- **Edit/delete/delete-for-me**: already peer-device fan-out +
  own sync (previous slices).
- **Typing / rich composer actions**: recipient devices.
- **Presence**: heartbeats to peer devices; recorded under
  the identity. Limit: last heartbeat wins across devices —
  an offline frame from one device can transiently mark the
  identity offline until the other device's next heartbeat.
- **Stories**: audience privacy decided per identity, delivery
  expands to devices. Own-device story sync not done (below).
- **Capabilities**: advertisement to peer devices; recorded
  under device and identity.
- **SOS**: live fan-out to every device of each circle member
  plus own devices; DHT deposit still per unreached identity.
  SOS ack still goes to the origin endpoint only.
- **Disappearing timer**: envelope fan-out to peer/member
  devices + own devices (was 1:1 primary only, groups never).
- **Pins, whiteboard ops, live-location share/update/stop**:
  peer/member devices (already) + own devices (new
  `fan_out_envelope_with_own_devices`).
- **Polls**: peer/member devices already; own-device poll
  state does not sync (a vote copy would double-count;
  create/close copies are idempotent but not sent — below).
- **Receipts**: read receipts already expanded via
  `send_envelope_to_peer`; delivered/read-on-arrival now also
  copies to the sender's other devices. Viewed/played seen
  events and view-once opened receipts expand to sender
  devices.
- **Read sync**: `SyncRead` was defined and handled but never
  sent. `clear_unread` now syncs to own devices; the receiver
  applies through a no-echo path (no ping-pong, no duplicate
  read receipts) and cancels its notification.
- **Contact book sync**: new `SyncContact` frame +
  `ContactBook::apply_synced_entry` (last-writer-wins).
  Request/accept/decline/block/unblock and remote outcomes
  sync to own devices; contact request/accept frames also go
  to the peer's devices. Accept on the phone now unlocks the
  tablet; block anywhere blocks everywhere. Unblock syncs as
  a declined entry (a deletion cannot travel as an entry).
- **Contact request/accept**: to peer devices (above).

## Already correct before this slice

Reactions, edit/delete/delete-for-me, group media (+ DHT
mailbox), envelope fan-out features (polls, whiteboard,
location, pins) to peer/member devices, device-list broadcast
to accepted contacts + own devices, reaction alias map.

## Remaining gaps (honest, not claimed)

- **Call forking**: 1:1 offer rings only the dialled endpoint;
  group-call invites go to member primaries. Ringing every
  device needs first-answer-wins + cancel-others in the
  signalling book — a dedicated slice, not a fan-out tweak.
- **Own-device state sync**: drafts, folders, mute/archive,
  chat settings, profile/settings, scheduled-message list,
  story book (own stories/view receipts), poll state, call
  history, notification profiles do not sync between own
  devices.
- **DHT mailbox deposits** are per identity pair (generic,
  media, story, SOS): a deposit addressed to the primary is
  not fetchable by the tablet unless the slot derivation is
  per device. Live copies now reach devices; offline copies
  still land on the primary identity's slot.
- **Push wake** targets the peer's registered endpoint only.
- **Channel join/leave, username, relay invites, mesh VPN
  routes** are per-endpoint by design or unexpanded.
- **Presence aggregation** across devices is last-writer-wins
  (above), not any-device-online.
- A peer device linked while we were offline still receives
  nothing until we next receive its signed list (existing
  honest limit in `linked_devices_app`).
- Fan-out copies are best-effort live sends except where a
  queue already existed (text primary queue, group pending
  rows, reaction rows, group-media deposits): a device copy
  that fails live is recorded as a failed hop, not retried.

## Verification

Integrated compile/test not locally proven: `cargo check -p
aether-messaging` blocked 240 s on package-cache/build-directory
lock (parallel agents), no compiler output; `rustfmt --check`
on the 32k-line `lib.rs` OOM-killed under parallel load.
Touched non-lib files are rustfmt edition-2024 clean.
Integrator: fmt at push, clippy `-D warnings`, workspace test,
manual CI. New core test: `synced_entry_is_last_writer_wins`;
`SyncSent` round-trip extended with reply/expiry fields.

Device proof owed (3 phones / phone+tablet): text + media +
group text/key on peer tablet; own tablet shows sent text,
media, read-badge clear, contact accept/block; typing,
presence, story, SOS, timer, pin, whiteboard on tablet;
receipts converge on sender tablet; disappearing message
expires on own tablet.

Push include: `crates/aether-messaging/src/{contact,linked_devices}.rs`,
`crates/aether-app/src/{lib,linked_devices_app,contact_presence,
stories_app,capabilities_app,sos_app,read_receipts_app,
view_once_app,whiteboard_app,location_trail_app}.rs`, this doc.
