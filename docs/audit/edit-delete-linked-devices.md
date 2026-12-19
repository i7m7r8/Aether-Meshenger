# Edit/delete × linked devices audit

Date: 2026-12-19. Scope: message edit and delete-for-everyone
across linked devices (own devices and a peer's devices).

## Gaps found

1. **Own devices never synced.** `send_message_edit` /
   `send_message_delete` fanned out to the peer (expanded to
   the peer's linked devices) but sent nothing to our own
   other devices — only `SyncSent`/`SyncRead` existed. Edit
   on the phone, the tablet kept the old text; delete on the
   phone, the tablet kept showing the deleted content.
2. **Author check was per-endpoint, not per-identity.**
   Incoming edit/delete authorised the raw sending device id
   against the stored `sender_id`. A message sent from the
   peer's phone could not be edited/deleted from their
   tablet (or vice versa): dropped as `NotSender`. Reactions
   already canonicalised through the signed-list alias map;
   edit/delete did not.
3. **No stale-edit guard.** Per-device copies can race or
   repeat; an older edit arriving after a newer one rolled
   the body back.
4. **Arrival-order hole (fixed with 1).** A sync edit/delete
   can beat the `SyncSent` copy of its message: dropped as
   unknown, then the original body lands — edit lost, delete
   resurrected. Also a re-delivered `SyncSent` overwrote an
   already-edited body.

## Fixes

- New `LinkedDeviceFrame::SyncEdit` / `SyncDelete`
  (`aether-messaging/src/linked_devices.rs`), sent by
  `sync_edit_to_own_devices` / `sync_delete_to_own_devices`
  after the peer fan-out in `send_message_edit` /
  `send_message_delete` (1:1 and group/channel alike).
- Receiver (`linked_devices_app.rs`): only from an own
  device (authenticated sender in our signed list), applied
  authorised as ourselves, so a sync copy can only ever
  touch a message stored as ours — never a peer's. Applied
  delete also drops the message from the online retry queue.
  Unknown message: parked in encrypted app-state
  (`linked_sync_pending_edits`, delete beats edit, newest
  edit wins) and applied when `SyncSent` lands. `SyncSent`
  is now insert-only.
- Incoming peer edit/delete (`session.rs::authorised_author`):
  authorised when the sending device's canonical identity
  (signed-list alias map, same trust as reactions) equals
  the stored author's. Strangers and revoked devices (out
  of the alias map) are still `NotSender`.
- `apply_remote_edit`: edit at/before the stored
  `edited_millis` returns new `EditOutcome::StaleEdit` and
  changes nothing. Newest edit wins on every device.

## Tests added

- `linked_devices`: SyncEdit/SyncDelete frame round-trip.
- `edit`: older + duplicate remote edits are `StaleEdit`,
  body unchanged.
- `session::edit_delete_from_linked_device_of_author_apply`:
  tablet edit rejected before the signed list is known,
  stranger rejected after, tablet edit + delete apply.

## Honest limits

- A peer's edit/delete reaches our devices only via the
  peer's per-device fan-out (best-effort, no retry queue —
  same as the primary copy). We do not relay a peer's
  edit/delete to our own other devices: a sync frame is
  only trusted for our own messages, by design.
- Sync copies are best-effort like `SyncSent`: an own
  device offline at edit/delete time converges only if a
  later copy reaches it (no server, no queue). The parked
  pending-edit store covers reordering, not absence.
- Delete-for-me has no app UI caller yet and is not synced;
  when it ships it needs the same treatment.
- Compile/test not locally proven (parallel-agent build
  lock contention); integrated fmt/clippy/test + manual CI
  is the verdict. Two/three-device proof owed: edit/delete
  on phone A visible on own tablet B and peer phone+tablet.
