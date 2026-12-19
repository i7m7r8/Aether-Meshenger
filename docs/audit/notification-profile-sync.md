# Notification profile sync (opt-in)

Profiles were device-local: a Sleep profile silenced the
phone while the linked tablet rang all night, and the
chat-organisation sync doc recorded that as deliberate.
This slice makes sync available without changing the
default: **off, per device, both directions gated**.

## What shipped

- **Opt-in toggle** (Settings → Notification profiles,
  EN+BN, default off): "Sync profiles to my devices".
  A device only sends after the user turns it on there,
  and a device that has not turned it on drops sync
  frames unstored — a sibling can never silently start
  silencing a device that never agreed. Turning it off
  stops future sync both ways and removes nothing
  anywhere.
- **Core** (`aether_messaging::notification_profiles`):
  `NotificationProfileSyncBook` — per-profile entries
  (last-writer-wins + delete tombstones) plus a separately
  stamped manual activation (`profile_id: None` is the
  turned-off tombstone). Concurrent edits to different
  profiles union; a stale snapshot never resurrects a
  deleted profile or a turned-off activation; equal-stamp
  ties resolve deterministically (tombstone, then greater
  content). Exact-shape validation refuses malformed
  books whole. Capability `notification_profile_sync`.
- **Wire**: `SyncNotificationProfiles { book_json,
  request_reply }` ratchet-sealed, own signed-list
  devices only on receipt (a peer sending this could
  otherwise silence notifications and calls), Debug
  redacted, book zeroized on drop. Turning sync on sends
  with `request_reply`, and an opted-in receiver answers
  once with its merged book, so both sides converge at
  opt-in instead of at the next edit. Link approval also
  sends when opted in; the new device defaults to off
  and drops it until it opts in too.
- **Allowed exceptions are canonical** (`direct:<peer
  identity>`, `group:<id>`, `channel:<id>`, `saved:self`)
  because direct-chat local ids differ between devices
  (same keys as chat-organisation sync). Exceptions
  naming chats a device does not have yet stay in the
  sync book and apply when the row appears.
- **Capture**: every local mutation captures into the
  sync book even while sync is off, so deletions and
  activations carry their real stamp if the user opts in
  later. Pre-feature profiles capture as stamp-0 baseline
  and union. Deletions are never inferred from absence
  (only the delete action tombstones), so a profile a
  sibling created while this device had sync off cannot
  be deleted by capture here. Manual activation is only
  captured on an actual turn on/off (or deleting the
  active profile): a bounded activation expiring is not
  a deactivation stamp — the shared deadline ends it
  everywhere at once.
- Schedules sync as wall-clock times and are evaluated
  in each device's local timezone. Clock-skew guard:
  books stamped more than 24h in the future are refused.

## Honest limits

- Sync is best-effort live fan-out: a device offline for
  every change catches up on the next change, link
  approval, or re-enabling the toggle (request/reply).
  No server archive, no DHT mailbox deposit for this
  frame.
- Two profiles with the same name created concurrently
  on two devices both survive the merge (ids differ);
  local creation still refuses duplicate names.
- Turning sync on shares the current manual activation:
  a profile left on "until turned off" here will silence
  an opted-in sibling too. That is the stated meaning of
  the toggle, and the note under it says so.
- Compile/test proof is the integrated CI run (parallel
  slice contention on the shared target dir). Device
  proof owed: opt in on phone only → tablet unchanged;
  opt in on tablet → profiles/schedule/exceptions/active
  state converge; turn Sleep on on phone → tablet
  silences, exception chat still notifies; delete on
  tablet → gone on phone, stale snapshot does not
  resurrect; opt out on tablet → phone edits no longer
  reach it; BN toggle row at 360px.
