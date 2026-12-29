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

## Signalling delivery fallback (2026-12-20 device report: call Failed)
- Root gap: offer/answer/ICE/hangup signalling was direct-dial
  only (`node.send_to` + identical-byte retransmit with DHT
  address refresh). Peer backgrounded, stale address, or hard
  CGNAT both sides meant the offer never arrived and the call
  rang to the 45 s timeout as bare "Failed" — the volunteer
  relay carried media for a call that could never be answered.
- Now every unconfirmed signalling send falls back:
  `send_signaling_via_relay` rides a messaging-purpose volunteer
  session (bound: immediate; bind in flight: queued deduped;
  none: parallel binds, first Bound wins), and the receiver
  routes sealed (`AESS01`) relay datagrams through the full
  incoming handler instead of the ratchet-envelope path, where
  a relayed offer previously would have died in envelope
  parsing. ICE candidates relay after direct retries fail.
- Offer/answer additionally deposit the identical sealed frame
  on the recipient's DHT mailbox (`CallSignalFrame` kind,
  60 s TTL) and wake-ping their UnifiedPush endpoint, on the
  first failed send and every retransmit attempt (deduped /
  throttled inside). Fetch ingest decrypts + hybrid-verifies +
  rings through the exact live gates.
- Honest limits: no volunteer online and no push endpoint and
  peer app killed still cannot ring until the peer returns
  inside the ring window; mailbox slots (4/peer) full skips the
  deposit; group-call legs unchanged. Device proof owed: peer
  backgrounded and peer on separate CGNAT networks, audio +
  video, both directions.

## 2026-12-29 device report: answer late, camera closed, relay deadlocked

Diagnostics: both sides exchanged host+srflx (`turn_configured=false`),
`stage=ice-never-connected`, answer arrived ~8 s late, incoming failed
~20 s after answering, camera never opened.

- **Media gate deadlock**: the pipeline opened capture only when the
  call was already `Connected`. Relay media is what marks a hard-NAT
  call connected, but the relay tap sits on encoded pipeline packets, so
  no packet could exist before Connected and the relay could never make
  it Connected. The gate now opens once the call is answered
  (`Connecting` or `Connected`), so local preview starts during
  Connecting and the relay tap can carry audio/video. Before answer,
  hold, stepped-away and reconnecting it stays shut. Local preview is
  refreshed during `Connecting` too.
- **ICE forwarder held behind the signalling dial**: offer and answer
  sends could block up to the 10 s dial timeout before `spawn_ice_forwarder`
  ran, so candidates arrived after ICE had failed. Offers/answers are
  now sealed, the ICE forwarder and relay tap start immediately, and the
  send runs in the background.
- **Fallback started only after the 10 s timeout**: relay + DHT mailbox
  copies of offer/answer/ICE now start after 1.5 s unconfirmed, beside
  the direct dial. Copies are deduped and replay-safe.
- **ICE Failed killed relay calls**: with relay media flowing, a dead
  ICE pair no longer fails the call; while still Connecting with a bound
  relay session, the call waits for relay media instead of failing at
  the first ICE Failed.
- Camera not opening was the same gate: once answered, the camera opens
  and the self-view refreshes while ICE/relay is still connecting.
- Honest limit unchanged: without a live TURN server or an online
  volunteer relay contact, hard/symmetric CGNAT on the mobile side still
  has no media path. Device proof of the relay path is still owed.
