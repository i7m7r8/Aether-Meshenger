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
- Delete-for-me now ships with the same treatment (below).
- Compile/test not locally proven (parallel-agent build
  lock contention); integrated fmt/clippy/test + manual CI
  is the verdict. Two/three-device proof owed: edit/delete
  on phone A visible on own tablet B and peer phone+tablet.

## Delete-for-me UI + linked sync (2026-12-19, later round)

- UI: message sheet now offers **Delete for me** for any
  message (peer, own, tombstone placeholder — the sheet
  opens on tombstones too, with only that row) and
  **Delete for everyone** for own not-yet-deleted messages.
  Both are two-tap confirm (first tap arms, label gains
  "Tap again to confirm" EN+BN); an honest note says
  delete-for-me removes it from all your linked devices
  while the other side keeps their copy. New callback
  `delete-message-for-me(string)`.
- Local delete (`delete_message_for_me_local`): row,
  reactions, pin, online-retry queue, route-hop and seen
  records, and the media file under the data directory
  when no remaining message references it.
- Sync: new `LinkedDeviceFrame::SyncDeleteForMe`, sent to
  own devices after the local delete (even if the row was
  already gone here). Receiver trusts it only from an own
  signed-list device — a peer forging it is dropped, or
  anyone could delete messages from our devices — checks
  the conversation matches the held row, and parks it when
  the message has not landed yet (delete-for-me beats
  delete-for-everyone beats edit). A parked delete-for-me
  applies on `SyncSent` arrival and on peer delivery,
  where it also suppresses the unread bump and
  notification (delivered receipt still sent).
- Also restored: `sync_edit_to_own_devices` /
  `sync_delete_to_own_devices` existed but had no callers;
  `send_message_edit` / `send_message_delete` call them
  again after the peer fan-out.
- Tests: `SyncDeleteForMe` frame round-trip;
  `delete_for_me_local_sync_and_parked_arrival` (any-sender
  + tombstone + idempotent, peer forgery dropped, own
  device applies, park-then-arrival removes).
- Honest limits: sync copies are best-effort like the
  others (own device offline at delete time converges only
  if a later copy reaches it; parked entries have no
  expiry, same as parked edits). Old builds do not know
  the new frame variant and ignore it, so a mixed-version
  own device keeps its copy until updated. The media
  record (hash metadata) stays; only the file goes, same
  as the disappearing sweep. Two/three-device proof owed.
