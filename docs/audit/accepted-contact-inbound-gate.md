# Accepted-contact gate — all inbound paths

Date: 2026-12-19. Scope: every inbound surface in
`crates/aether-app` (node frames, sealed media, group key /
group message, custom frames, relay, rendezvous, mesh VPN,
group-media DHT deposits, push wake, mDNS) plus the session
envelope application in `aether-messaging`. No solo push —
coordinator integrates; integrated fmt/clippy/test + manual CI
is the verdict.

## The rule

One canonical check, `peer_is_accepted_contact`
(`crates/aether-app/src/lib.rs`, delegating to `peer_may_call`):
accepted in the contact book, **or** a legacy non-blocked
contact row with no book entry (added before request/accept).
A pending / declined / blocked book entry overrides the row —
a row is created when a request arrives, before the user
accepts it, so a row alone proves nothing. Fails closed on a
poisoned lock. `contact_presence.rs` and `stories_app.rs` had
private copies of this rule; they now call the canonical one.

Contact request → accept is enough (owner directive): before
accept, the requester may run the contact flow itself and the
authorisation-carrying exemptions below — nothing else lands,
rings, notifies, spools to disk, or earns a delivered receipt
that would confirm this device is online. Refusal is silent.

## Gap found

Calls, group-call invites, presence/story *audience*, and
stories inbound were already gated. Everything else only
checked **blocked** at the top of `handle_incoming_frame`. A
pending / declined / unknown peer with a ratchet session (the
contact request itself creates one) could, before accept:

- send 1:1 text / poll / pin / typing / reaction / edit /
  delete / receipt frames that were applied to the store by
  `session.handle_frame` before any app check, creating the
  conversation, bumping unread, notifying, and earning a
  delivered (or read) receipt;
- send sealed media headers/chunks that spooled to disk and
  created download rows (chunk-before-header included);
- install a group key, auto-create a group containing us, and
  overwrite an existing group's members/admins/owner record —
  manufacturing the "membership" other gates trust — including
  replaying an older-epoch key over the current one;
- post group messages with a leaked/old group key without
  being a current member, auto-creating the conversation;
- set the disappearing timer on any conversation whose id
  they knew, stop someone else's live-location share by id,
  burn our view-once copy with a forged opened receipt, and
  record presence/capabilities (capability reply leaked our
  feature set + confirmed online);
- open a live relay session as initiator (any contact row
  counted as "known"), plant a linked-device list, drain
  one-time prekeys with repeated bundle requests, wake/dial
  this device with an unauthenticated push ping naming any
  peer, and poison the pinned identity fingerprint / safety
  number via unauthenticated mDNS advertisements;
- be probed for group-media DHT deposits (pending rows were
  in the probe set).

An accepted contact could also inject into a direct chat they
do not belong to by naming its conversation id.

## Fix

- **Ratchet envelopes** (`handle_ratchet_frame`): decrypt
  first, gate with `inbound_envelope_allowed`, only then
  `handle_envelope`. Direct conversation = accepted contact
  *and* participant; group/channel = current member (fellow
  members need not be personally accepted); unknown
  conversation = accepted contact only; Saved Messages =
  nothing from a peer; own linked devices always. Message-
  scoped frames (receipt/reaction/edit/delete) resolve their
  conversation from the stored message. Capabilities /
  presence / stories are accepted-only.
- **Sealed media**: header passes the same conversation gate;
  a chunk may only spool for an accepted contact, an own
  device, or a transfer whose admitted header names a
  group/channel the sender belongs to.
- **Group key**: metadata sanity (sender + us are members,
  admins/owner are members); a new group/channel only from an
  accepted contact or the owner/admin of a channel we already
  hold state for (join-approval handout); an existing group
  only from a current member, higher-epoch rotation only from
  owner/admin; `install_group_key` refuses older epochs
  (same-epoch re-distribution stays the recovery path).
- **Group message**: current membership required; a message
  alone never creates the conversation.
- **Custom frames**: disappearing-timer change requires
  participation in that conversation; live-location stop
  requires being the sharer; view-once opened receipt
  requires participation in the message's conversation;
  presence heartbeat from a non-accepted peer is not recorded
  (handler-level check as well as the central gate); a peer's
  linked-device list is accepted-only.
- **Relay**: invite initiator must be an accepted contact;
  encounter `is_contact` / candidate `trusted_contact` use the
  canonical rule, not row existence.
- **Rendezvous**: bundle handout to a non-accepted requester
  throttled to one per minute (fetch is pre-contact by design;
  accepted contacts unthrottled).
- **Mesh VPN**: routes and inbound datagrams accepted-only
  (core route + session-secret checks unchanged).
- **Group-media DHT**: deposit probing limited to accepted
  contacts, group/channel members, own devices; per-deposit
  membership check unchanged.
- **Push wake**: unauthenticated ping only wakes/dials for an
  accepted contact.
- **mDNS**: advertised fingerprint may seed an expectation
  only where none is pinned/exchanged, never overwrite; a
  safety number is only filled from an advertisement that
  agrees with the pinned/exchanged fingerprint.

## Deliberate exemptions (own authorisation, unchanged)

- Contact request/accept/decline/block frames — the flow
  itself; core state machine rejects stale/forged replies.
- Identity exchange + handshake + bundle fetch — pre-contact
  session establishment; fingerprint pinning from invite,
  bundle verification, and the anti-drain throttle above.
- Ephemeral-room redeem — one-time token proof.
- Linked-device link request — link code + approval; sync
  frames own-device only inside the handler.
- SOS alert/cancel/ack — emergency mesh by design (strangers
  up to 3 hops, disclosed in UI copy); blocked senders
  dropped, signatures verified.
- Channel join/leave/view — join secret / subscriber checks
  in the core; invite/decision frames change no local state.
- Cover decoys — dropped silently, no effect.
- Group/channel content from current members who are not
  personally accepted contacts — membership is the consent
  the user gave by joining/creating; group *creation* now
  requires an accepted creator, so membership can no longer
  be manufactured by a stranger.
- 1:1 / group call offers and renegotiation — already gated
  (`peer_may_call`, group-invite gate, live-call peer binding
  for answer/ICE/hangup/screen-share).

## Tests

- `inbound_gate_requires_accepted_contact_or_group_membership`
  (app): unknown refused; legacy row accepted; pending book
  entry overrides the row; contact request exempt, presence /
  capabilities refused; fellow group member allowed in that
  group only; accepted contact refused in a foreign direct
  chat.
- Existing group create/add/remove/send/receive test now seeds
  the accepted (legacy-row) contact the gate requires.

## Honest limits

- Integrated compile/test not locally proven at write time if
  the shared-target build lock blocks (parallel agents, as
  with other slices); integrator: fmt/clippy `-D warnings` /
  workspace test + manual CI.
- A group created *before* this fix by a then-unaccepted peer
  stays in the store with its roster; the gate stops new
  manufacture, it does not retroactively audit old groups.
  Leaving such a group is the user's remedy.
- Identity-key change by an accepted contact (reinstall) is
  still accepted silently when no invite fingerprint is
  pinned; a Signal-style safety-number-change alert is owed
  (owner decision: refuse vs warn).
- The DHT mailbox / story-DHT paths are tombstoned out of the
  build; when a mailbox returns, its fetch path must apply
  this same gate (accepted sender or group membership) before
  inserting rows, notifying, or acking — group-media deposits
  already do.
- Two-phone proof owed: pending requester sends text/photo/
  poll/location/group-key — nothing lands, no notification,
  no delivered tick on their side; after accept, the same
  sends land; fellow group member (not accepted) still posts
  in the group; channel join handout still works.

Push include: `crates/aether-app/src/lib.rs`,
`contact_presence.rs`, `stories_app.rs`,
`relay_forward_app.rs`, `linked_devices_app.rs`,
`view_once_app.rs`, `rendezvous_app.rs`,
`group_media_app.rs`, `push.rs`,
`crates/aether-messaging/src/session.rs`, this doc.

## Contact-request bootstrap route (2026-12-20)

Device report: contact request never arrives, message stuck
"Queued — DHT mailbox deposit + retry" for hours. Root cause
was architectural, not the gate above: first contact is a
four-step chain — public-identity exchange, handshake,
session, ratchet-encrypted contact request — and every step
was direct-dial only. The DHT mailbox cannot carry any of
it (sealed/keyed by the session secret that does not exist
yet), the prekey bundle is fetched over the direct
connection too, the volunteer relay refused Invite from a
non-accepted initiator, relay datagrams were routed only
to envelope parsing (identity/handshake/bundle payloads
died there), and a wake ping from a non-accepted sender
was ignored. Behind CGNAT/symmetric NAT on both phones
the chain deadlocked at step zero however long the 15 s
retransmit loop ran.

Fix (bootstrap parity with the direct path, bounded):
identity send/reply, handshake Initiate/Respond, bundle
request/response, and contact request/accept custom frames
fall back to a volunteer relay (`send_bootstrap_via_relay`)
when the direct dial fails; relay datagrams route through
the full incoming handler (nested relay frames dropped,
non-accepted remote capped at 256 KiB); a messaging relay
Invite from a non-accepted initiator is accepted under
anti-spam bounds (blocked never, 1 invite/initiator/30 s,
max 4 concurrent bootstrap sessions, call-media still
accepted-only) and every inbound gate above still applies
to what crosses it; the request retransmit round sends a
message-kind wake ping, and the receiver honours a
non-accepted message wake at most once a minute (call
wakes stay accepted-only).

Honest limits: a relay route needs an online consenting
volunteer both sides can reach — with only the two CGNAT
phones online and no volunteer, bootstrap still waits for
a direct path (same-LAN, cone NAT, port prediction) or a
volunteer to appear. Publishing the identity/prekey bundle
in the signed DHT record (offline PQXDH initiation) is the
remaining structural cure and is not in this slice.
Two-phone proof owed: both phones on mobile data (CGNAT),
add by invite/QR, request notification + banner on the
receiver, Accept, message ticks both ways; repeat with
receiver backgrounded/swipe-killed with UnifiedPush.
