# Group-call invite forking + roster dedupe

Date: 2026-12-19. No solo push; coordinator integrates
(owner order: instant commit + push after the slice).

## Behaviour

Hosting a group call rings every known device of every
invitee identity at once (phone + tablet + desktop,
unlimited, from the signed device lists the host holds),
instead of only each member's primary. The signed roster
still names *identities* once — relay tree, tiles, SFrame
authorship pins and roster gossip stay identity-level, so
one person can never occupy two roster slots however many
of their devices ring or try to join.

- Member device ids in the group record collapse to their
  canonical identity before the roster is signed
  (`dedupe_roster_identities`); our own identity is the
  primary device in our signed list on every device
  (`linked_devices_app::own_identity_id`), so a tablet
  recognises an invite addressed to the identity as its
  own and hosts under the identity, not the tablet
  endpoint.
- Each rung device gets its own recipient-bound signed
  invite copy: the signature binds the exact device
  endpoint *and* the roster identity it belongs to
  (`SignedGroupInvite::sign_for_device` /
  `verify_for_device`), so alice's tablet copy cannot ring
  alice's phone or anyone else. A primary-addressed copy
  signs byte-identically to a pre-forking build's copy, so
  mixed-version primary rings keep verifying; an old build
  drops a forked secondary copy at roster validation
  (recipient not on the identity roster) — its primary
  still rings. Media key + authorship announcement go to
  every rung device over its own sealed channel, so
  whichever device joins can already decrypt and pin.
- First Join per identity wins the slot
  (`group_fork_app::GroupForkBook::on_join`); the host
  cancels the identity's other ringing devices with a
  Leave signal (their pending invite clears as missed,
  exactly like a host cancel). A second Join from another
  device of the same identity is a duplicate: told to
  leave, never applied to the session, no second tile,
  leg or tree node. A device linked after the invite may
  still win its identity's slot — dedupe is per identity,
  not per rung device.
- One device declining retires only that device; the
  identity declines only when every rung device declined.
  Signals (decline / leave / screen-share) and leg frames
  from a non-joined sibling of a joined identity are
  ignored and can never tear the slot down.
- Participants keep the same book as a binding map: a Join
  binds the identity to the device that joined, and
  roster signals, leg offers/ICE, rotated media keys and
  authorship announcements addressed to the identity are
  delivered to that device (sealed under its session).
  Join + authorship fan-out from a joiner goes to every
  device of every roster identity, so the joined device
  learns the binding whichever sibling it is. Rotated
  SFrame secrets go only to joined devices — cancelled
  siblings keep the old epoch and cannot read on.
- Host ending the call tells each identity's joined
  device plus every still-ringing device, so no forked
  tablet keeps ringing after hangup. Decline/expire from a
  ringing device is fanned out to every host device, so a
  host who rang from their tablet hears it.
- Capability `group_call_forking` advertised.

## Honest limits

- A device is rung only when the host holds its signed
  device list plus a session/address for it (same limit
  as 1:1 forking and message fan-out); a device linked
  while the host was offline is not rung until the list
  arrives. Likewise a host ringing from a secondary
  device is admitted only where receivers hold that
  device's signed list (the identity claim is bound
  through it, fail-closed otherwise).
- Roster gossip evidence signed by a secondary host
  device verifies against the host primary's signing key
  only when both share the identity key; otherwise the
  gossip copy is dropped as unverifiable (the invite
  itself still rings on the sender-device session key).
  Equivocation detection is therefore weaker for
  secondary-hosted calls until gossip carries the signing
  device binding.
- Group readiness still counts reachable *identities* by
  their primary endpoint; an identity reachable only on a
  tablet can read as unreachable in the readiness pill
  even though its tablet would ring.
- The cancelled sibling records the ring as missed;
  "answered on another device" history sync is still owed
  with own-device call-history sync (same as 1:1).
- No multi-phone group call has run on hardware yet; this
  slice is not device-proven.

## Verification

Pure state machine tests in `group_fork_app` (first-join
cancel set, duplicate join, winner re-join, per-device
decline, unknown-device win, participant binding +
re-join after leave, cancel targets, roster dedupe,
duplicate collapse) and a forked-copy signature test in
`group_roster_signature_app` (device+identity binding,
forwarding refusals, evidence verify, off-roster refusal).
Touched files rustfmt edition-2024 clean. Integrated
compile/test: see the slice report — parallel-agent
build-lock contention is the usual blocker; integrator
fmt/clippy `-D warnings`/workspace test + manual CI is
the verdict.

Device proof owed (4 devices): host + alice phone/tablet
+ bob — both alice devices ring, answer on tablet →
phone stops, one alice tile, media on tablet; decline on
tablet → phone keeps ringing, answer there; both answer
near-simultaneously → one join, other device leaves
cleanly; host hangs up while ringing → all devices stop;
alice leaves and re-joins from phone; BN/EN unchanged.

Push include: `crates/aether-app/src/group_fork_app.rs`,
`crates/aether-app/src/group_call_app.rs`,
`crates/aether-app/src/group_roster_signature_app.rs`,
`crates/aether-app/src/linked_devices_app.rs`,
`crates/aether-app/src/lib.rs`,
`crates/aether-messaging/src/capabilities.rs`, this doc,
`docs/audit/call-forking.md`.
