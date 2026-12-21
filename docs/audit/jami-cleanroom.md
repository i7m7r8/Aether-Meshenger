# Jami clean-room analysis → Aether gap map (2026-12-21)

Method: `~/workspace/jami-daemon` (GPL-3.0) was read for
*mechanisms only*. No code, comments or text were copied.
Everything implemented from this analysis is original Rust
written against public concepts (RFC 8445 ICE roles /
candidate priorities / nomination; Kademlia-family XOR
neighbour selection). Jami's DHT (OpenDHT) and connection
layer (dhtnet) are external libraries; the daemon shows
how they are used, not their internals.

## How Jami works (paraphrased)

### Account + DHT
- Identity is a certificate hierarchy: account CA → account
  certificate (its hash is the public ID) → per-device
  certificates. Multi-device is native; revocation lists
  are published on the DHT.
- One OpenDHT node per account, persisted routing cache,
  `maintain_storage=false` on clients (phones do not store
  values for others; fuller nodes do). Bootstrap defaults
  to Jami-operated hosts (configurable), UPnP mapping for
  the DHT port.
- Presence: each device publishes a signed announcement
  value at the key = its account hash; contacts *listen*
  (subscribe) on that key with type filters and expiry
  callbacks. Online = a live announcement exists.
- Trust/contact requests: encrypted values deposited into
  a per-device inbox key derived from the device ID,
  encrypted to that device. First contact with an offline
  stranger works because cooperative storage nodes hold
  the value until the recipient listens.
- Usernames are an HTTPS name server (Jami-operated by
  default), signature-verified — not serverless.
- Mobile escape hatch: optional DHT proxy holds the
  listen subscriptions and wakes the phone via platform
  push; TURN (Jami-operated default) relays when ICE
  direct fails.

### Connectivity
- ICE candidate gathering/negotiation with the peer's
  candidates exchanged over the DHT-secured channel,
  TURN allocation as fallback, then a multiplexed
  channelled transport (many named channels over one
  TLS/ICE connection: conversation, sync, transfer,
  auth, services).

### Swarm / sync
- A conversation is a git repository; members form a
  partial mesh (swarm manager + routing table), messages
  are commits, synchronisation is fetch/merge between
  connected members. Multi-device sync uses the same
  channel machinery between sibling devices.

## Gap map vs Aether

| Mechanism | Jami | Aether before this round | Verdict |
|---|---|---|---|
| Identity publication | signed device announcements, subscribable | pkarr signed record + rendezvous announce, poll-only | polling is a mainline-DHT limit; bounded poll + wake ping already shipped |
| Offline first contact | encrypted inbox value held by cooperative nodes | DHT first-contact deposit (slot-key BEP44 records, sealed) landed same day | parity in outcome, weaker storage reliability (torrent-node churn vs cooperative nodes) — honest limit |
| Presence | listen + expiry push | announce + poll + presence frames | poll latency only; acceptable |
| Multi-device | cert hierarchy, native | linked-devices app slice exists, single identity | gap: per-device certs + revocation channel not built |
| Usernames | HTTPS name server | DHT username claim | Aether is *more* serverless here |
| Push wake | DHT proxy + FCM/APNS | GMS WebPush + embedded ntfy + wake pings | parity in outcome, no operated proxy |
| NAT traversal | ICE roles, candidate pairs, nomination, TURN | candidate ranking + port spray + volunteer relay, **no roles/pairs/nomination, no coordinated simultaneous-open timing** | **implemented this round** (`connectivity_checks.rs`) |
| Relay fallback | operated TURN | volunteer peer relay (signalling tier on metered) | no operated relay by design; hard-CGNAT pair with no volunteer still depends on deposit path |
| Group topology | swarm partial mesh + routing | direct-or-mailbox per member, no topology layer | **implemented this round** (`swarm_topology.rs`) |
| Group history sync | git repo fetch/merge | sender-key frames + mailbox + export/backup | gap: no convergent history sync for late joiners beyond mailbox retention |
| Channel multiplexing | named channels over one connection | iroh QUIC streams + frame kinds | parity |

## Implemented this round (own Rust, no GPL copy)

1. `crates/aether-p2p/src/connectivity_checks.rs` —
   candidate kinds/priorities, deterministic
   controlling/controlled roles from endpoint ids,
   candidate-pair formation (relay pairs once), per-pair
   check state + retransmit backoff, stage-gated fallback
   plan (Direct → Spray → Relay → Deposit) with deadlines
   and diagnostic codes, simultaneous-open window timing
   (controlled side bursts first), nomination semantics.
   Pure state machine, unit-tested.
2. `crates/aether-p2p/src/swarm_topology.rs` —
   deterministic partial-mesh neighbour selection
   (XOR-closest union inbound-closest, mutual links, no
   orphans), XOR next-hop forwarding with strict-decrease
   loop freedom + hop cap, churn repair plan
   (dial-before-drop), farthest-point bootstrap set,
   logarithmic hop estimate. Pure, unit-tested.

Wiring owed by integrator/app slices: feed real
candidates into `CheckSession` from the dial path and
surface `FallbackStage::code()` on the retry chip; feed
group rosters into `repair_plan`/`next_hop` from the
group send path. The modules are exported from
`aether-p2p` and compile warning-free standalone; they
change no wire format.

## Honest limits that remain

- Mainline DHT storage is best-effort: no cooperative
  nodes obliged to hold presence/inbox values, no
  subscription push. Polling + deposits approximate it.
- No operated TURN/proxy/name server by design
  (truly-no-server directive): the volunteer relay and
  deposit path are the substitutes, and a hard-CGNAT pair
  with no volunteer and expired deposits can still miss.
- Per-device certificate hierarchy + revocation and
  convergent group-history sync are real gaps, recorded
  here, not fake-fixed.

## Round 2: busy/decline/hold/subcall wire (2026-12-21)

Clean-room from Jami's SIP final-response classes and
subcall aggregation, pure Rust, public-DHT unchanged:

- Wire: `CallSignaling::Busy` (486), `Decline` (603),
  `Hold { held }`. Busy/Decline are terminal and
  offer-bound exactly like Hangup in authenticated
  signalling; Hold is in-call state bound like MediaState.
- Capability `call_busy_decline_hold` gates sending:
  peers without it get a plain Hangup refusal (never an
  unparseable variant that rings to timeout) and no Hold
  signal (their media still pauses).
- App: busy-decline and superseded callers get Busy;
  explicit decline taps get Decline; incoming Busy/Decline
  records exact history outcome (`Busy`/`Declined`, EN/BN)
  and keeps the terminal session on screen with that
  cause. Fork legs report busy/decline/failed per leg and
  aggregate via `aggregate_subcalls` (all-busy = Busy, any
  decline surfaces, else Unavailable).
- Hold: 1:1 connected toggle pauses mic+camera in the
  pipeline (resume restores the user's own mute/camera
  choices), sends Hold when supported, peer screen shows
  "Peer on hold" EN/BN. Group legs treat Busy/Decline as
  leave and ignore Hold.
- Honest limit: hold pauses capture, it does not suspend
  the peer connection or stop inbound playout; no
  call-waiting hold/swap (answering waiting still ends
  the current call, as Signal).
