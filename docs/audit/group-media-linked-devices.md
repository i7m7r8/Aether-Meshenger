# Group media linked-device fan-out

Date: 2026-12-19. No solo push — integrator pushes.

## Gap found

Group media fanned out to each member's primary device only
(`group_media_app::recipients`). A member's linked devices
never received group photos/files/voice, our own other
devices never got the self-sync copy of group media we sent,
and media sent *from* a member's linked device was refused
on receipt because the device id is not in the member list.
Reactions already fanned out per device; media did not.

## What changed

- `group_media_app::device_recipients` expands every member
  through its signed device list (primary + linked, no size
  limit) and appends our own other devices. Blocked
  identities/devices and this device are excluded,
  duplicates collapse. Live fan-out, bulk-deferred deposits
  and unreachable-device deposits all use the device list;
  each device copy is ratchet-sealed under that device's own
  1:1 session and streamed from disk, exactly like the
  primary copy. Route hops are per device.
- View-once group media stays primary-only per member with
  no own-device copy: per-device bytes would give one
  identity a fresh view on each device. Honest limit: a
  member whose primary is offline does not receive a
  view-once copy on a linked device.
- Own-device sync copies never hold the group row at
  `queued`/`failed`: the row reports group delivery, the
  sync copy resolves via its own deposit. An expired own
  copy with no group copies outstanding flips a queued row
  to `sent`, never `failed`.
- Keeper validity: a deposit whose target left the group or
  was revoked from the signed list we hold is dropped
  instead of published to an ex-member device (checked
  against the current device recipients, cached per group
  per tick).
- Fetch side probes every known device of each peer identity
  plus our own other devices, so a deposit published from a
  member's tablet — or by our own primary for us — is found.
  Membership is judged on the canonical identity.
- Receipt: `peer_is_group_member` accepts a member's linked
  device (alias map only contains devices from signed lists
  we hold). Placeholder/finalize record the canonical
  sender; an own-device copy is stored outgoing (`sent`)
  with no unread bump, no unarchive, and no view-once
  incoming registration.

## Tests

- `expand_reaches_every_linked_device_and_own_devices_once`,
  `expand_never_includes_this_device` (pure expansion).
- `group_media_device_recipients_expand_linked_and_own_devices`
  (signed peer list + own book through the real store;
  view-once primary-only asserted).

## Honest limits

- Fan-out reaches only devices whose signed list we hold and
  whose address/session we know; a device linked while we
  were offline gets nothing until we next receive the list
  (same limit as reactions/envelopes).
- Each linked device costs one more full media copy (live
  or DHT deposit); there is no shared group media key.
- A deposit to a device with no session handshake secret
  cannot be keyed and stays unpublished until a session
  exists; live delivery is retried every keeper tick first.
- Integrated compile/test + two/three-phone proof owed:
  member tablet receives group photo live and via DHT after
  coming online, own tablet shows sent group media as
  outgoing with no unread, revoked tablet stops receiving.
