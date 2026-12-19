# Leave group / channel (owner guard)

Gap: `channels_v2` had a core `leave()` and a
`channel_leave` wire kind, and the `channel-leave` string
was reserved in the unused-strings justification — but no
UI anywhere could leave a group or a channel, groups had
no leave frame at all, and every admin receiving a channel
leave rotated the key (same-epoch fork risk).

## Rules (core, `roles.rs` / `channels_v2.rs`)

- Any member/subscriber may leave, except the **owner
  while other members remain**: transfer ownership first,
  so a group/channel is never stranded ownerless. A
  sole-member owner may leave; it dissolves.
  (`roles::can_leave` / `apply_leave`,
  `ChannelState::can_leave` / `leave`.)
- Exactly one remaining member rotates the group key: the
  deterministic rotator — owner, else lexicographically
  smallest remaining admin (`roles::leave_rotator`,
  `ChannelState::leave_rotator`). Everyone else only drops
  the leaver from their roster/session fan-out, so two
  rotations never fork the epoch. No owner/admin remaining
  → nobody may rotate (higher-epoch key frames are only
  accepted from owner/admin); the leaver is excluded from
  fan-out until an admin exists.

## Wire

- Group: new `group_leave` custom frame
  (`group_leave.rs`, capability `group_leave`), sent over
  each remaining member's 1:1 ratchet plus the leaver's
  own linked devices (every device leaves; a sibling
  device applies locally without re-notifying).
- Channel: existing `channel_leave` frame, now with a
  `ChannelFrame::leave` constructor, sent to admins + own
  devices (subscribers learn the roster on the next key
  distribution).
- Receivers re-check: envelope sender == payload peer,
  current member, owner guard against their own roster.
  Forged/stale/owner-stranding frames change nothing.
- System message in history both sides, EN+BN
  ("X left the group." / "You left the channel." …).

## Local leave (`leave_app.rs`)

- Notify first, then drop local membership: session key
  forgotten (`Session::forget_group`), channel state
  (join secret, subscribers, view records) removed, self
  removed from group record + conversation roster. Chat
  history stays on this device; rejoining needs a fresh
  invite/approval like a new member.
- UI: Groups page editing card, danger Leave group /
  Leave channel button (`S.channel-leave` finally wired,
  justification row removed as the string guard demanded),
  two-tap confirm, owner note shown when owner with
  members remaining. Enforcement is Rust/core, never
  button visibility; outcome status EN+BN including the
  owner-blocked and not-a-member cases.

## DHT mailbox deposit (offline member/admin)

- Every recipient copy (remaining members, channel
  admins, own linked devices) is also durably queued as a
  public-DHT mailbox deposit (`LeaveFrame` kind byte 7,
  capability `leave_dht_mailbox`; core payload helpers in
  `group_leave.rs`, pending queue + drain + fetch ingest
  in `dht_mailbox_app.rs`). The pending entry persists
  encrypted and survives restart; the mailbox poll
  publishes it and the storage keeper re-seeds it until
  the tombstone ack or deposit expiry — so an offline
  member drops the leaver and the deterministic rotator
  rotates the key on their next online, even if the
  leaver went offline first.
- Deposit life is bounded (7 days from frame creation,
  `LEAVE_DEPOSIT_TTL_MILLIS`): a very stale copy fetched
  after the leaver rejoined must not kick them out again.
  Fetch ingest re-checks freshness (stale/future-dated
  refused) and runs the exact live gates (sender ==
  leaver, current membership, owner guard; channel leave
  goes through the channel handler so rotation/refresh
  stay single-sourced). Only an applied or already-gone
  leave earns the ack; refused (unknown group, owner
  guard) retries on later polls until expiry. A channel
  leave carrying a join secret or other actions' fields
  never deposits or surfaces (no smuggling).
- A peer known to lack `leave_dht_mailbox` gets live
  only; unknown capability still deposits (old builds
  never fetch the kind, the deposit just expires).

## Honest limits

- The deposit needs DHT on and an established session to
  seal under; the pending entry waits for both until
  expiry. Until the rotator is online the leaver still
  holds the old key (excluded from fan-out, so nothing
  new is sent to them). DHT retention is best-effort —
  the keeper only re-seeds while the leaver's app is
  online periodically.
- A member whose build predates `group_leave` ignores the
  frame and keeps the leaver in their roster until a key
  rotation from the rotator lands.
- Device proof owed: member leaves group (owner rotates,
  leaver stops receiving, system message EN+BN), admin
  leaves channel (owner rotates, other admin does not),
  owner blocked until transfer then leaves, sole owner
  dissolves, linked tablet leaves with phone, BN 360px
  editing card. Plus deposit proof: member/admin offline
  at leave time, leaver goes offline, member comes online
  → roster drops leaver + rotator rotates + ack retires
  the deposit; live copy first → deposit acked as
  already-gone with no duplicate system message; offline
  own tablet leaves on next online.
