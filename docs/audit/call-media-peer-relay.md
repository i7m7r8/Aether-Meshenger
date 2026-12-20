# Call media over volunteer peer relay (TURN-like, no server)

## Problem
1:1 call media was WebRTC ICE only (host/srflx, or a user-configured
TURN server). Hard CGNAT on both sides = ICE never connects, even
though messaging already had a volunteer peer-relay path
(`RelayFeatures.calls` existed but every dial asked `calls: false`).

## Design
- At call start (caller and callee) `arm_call_relay` binds a
  call-media relay session through the best known volunteer
  contacts (parallel top-3, first Bound wins, cooldown failover —
  same machinery as messaging). Both endpoints dial *out* to the
  volunteer over iroh, so neither needs a reachable address.
- Presence registration now covers messaging + calls and registers
  with every known candidate (bounded 16): the caller picks the
  volunteer from its own list, so top-3-only presence refused most
  call binds at the volunteer.
- Wire: `Bind`/`Invite` carry `features`. Messaging binds encode
  byte-identically to the original form (older volunteers accept);
  a call bind appends one feature byte (older volunteers reject,
  caller fails over — never a silent messaging downgrade). The
  volunteer refuses a call bind to messaging-only presence.
- Media: the pipeline taps locally encoded Opus/VP8 packets
  (`MediaTap`) and injects relayed packets into the same decode
  path (`inject_remote_media`). Packets are sealed end-to-end with
  `RelayPeerSession` keys derived from the peer session secret +
  random session id; the volunteer forwards ciphertext and learns
  only endpoint ids, sizes, timing.
- Path selection: direct ICE is preferred. The tap stays silent
  for a 3 s grace and stops permanently once ICE connects;
  always-relay calls use the relay from the first packet (a
  volunteer contact now satisfies always-relay without TURN).
  Exact duplicates (same packet direct + relayed) are dropped in
  the remote loop by kind+timestamp+payload hash.
- First relayed media marks the call connected (same event flag
  as ICE). The relay tick re-dials while a call is ringing/
  connecting with no session, as candidate discovery learns
  volunteers. Invite acceptance stays accepted-contact-only;
  media injection is gated on a live call with exactly that peer.

## Honest limits
- A volunteer contact must be online, known (DHT/encounter
  discovery), consenting, and reachable by both sides. With no
  volunteer, hard-CGNAT calls still fail — nothing fakes a relay.
- Relayed media costs the volunteer real bandwidth (policy caps
  apply: rate/session bytes, metered/battery gating).
- Group-call legs do not use this path yet (relay tree only).
- Device proof owed: two phones on separate CGNAT networks plus
  a third volunteer contact online; audio/video both ways, and
  always-relay with no TURN configured.
