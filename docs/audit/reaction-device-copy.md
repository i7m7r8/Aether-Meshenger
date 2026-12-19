# Reaction linked-device copy

Gap: envelope fan-out (edit/delete/poll) already sent one
ratchet copy per known linked device of a peer, but reactions
did not. `toggle_reaction` resolved recipients as bare
identities (the 1:1 peer, or group members), so a peer's
tablet never received the reaction, and our own other devices
never saw our own reaction at all. A removal sent from a
different device of the same identity also missed, because the
row was stored under the sending endpoint id.

Fix, no new wire shape (the existing `ReactionFrame` rides
each copy, so an older linked device still receives it):

- `reaction_recipients` expands every identity through
  `linked_devices_app::peer_device_ids` (primary + signed-list
  devices) and appends our own other devices as the self-sync
  copy. Each device gets its own pending-delivery row, so
  immediate send, backoff retry, hop records and the
  "not delivered" marker all work per device. Saved Messages
  reactions now sync to our own devices too.
- The session holds a device -> canonical identity alias map
  (`set_device_identity_aliases`), rebuilt by
  `linked_devices_app::refresh_reaction_aliases` at startup
  and whenever a signed list changes (approve, unlink, own or
  peer list frame). `apply_remote_reaction` canonicalises the
  authenticated sender, so one identity is one reaction row
  however many devices it has, a removal from any of its
  devices lands, and our own device's copy applies as our own
  reaction. Rows stored under a device endpoint before its
  alias was known collapse into the canonical row on the next
  apply.
- Retry validity is per device: a group row survives while
  its device belongs to a current member's signed list; our
  own devices always count. A revoked device drops out of
  both the alias map and the recipient expansion with the
  list that revoked it.
- Capability `reaction_device_copy` advertised.

Honest limits: copies reach only devices whose signed list we
hold and whose address/session we know (same limit as all
linked-device fan-out); a device linked while we were offline
gets nothing until we next receive the list. Online-only P2P:
the pending rows retry inside the existing online window and
then expire, like every reaction delivery. The self-sync copy
to a device that does not hold the message yet (e.g. a group
it never joined) is dropped by the receiver as an unknown
message, never faked. Device proof still owed: react on the
phone, see it on own tablet and on the peer's tablet; remove
from the tablet, see it clear everywhere.
