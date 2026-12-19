# Innovation core: peer-relay + store-and-forward mesh

Pure Rust, no server, no Tor. Two engines already existed
(`aether-p2p::relay`, `aether-messaging::store_forward`); this
slice adds the wiring layer that makes them reachable from the
node frame channel and from peer encounters.

## Peer relay (hard CGNAT)

- `crates/aether-p2p/src/relay_router.rs`
  - `is_relay_frame(payload)` — magic-prefix routing on the
    shared aether ALPN channel, same pattern as handshake frames.
  - `RelayRouter::dispatch(from, payload, now)` — feeds the
    transport-authenticated peer id into `RelayService`,
    returns encoded outbound frames for the caller to write on
    the named peers' connections. Malformed frames and dropped
    datagrams are reported, never panicked on.
  - `RelayClient` — presence registration with half-TTL refresh
    timing, bind/accept frame builders, granted-cap tracking
    from `Bound`.
- Consent defaults off; a default-consent router grants no
  presence and forwards nothing (tested).
- Route order stays direct → hole-punch → relay
  (`FallbackPlanner`); relay is last resort only.

Remaining app-layer wiring (not faked): calling `dispatch`
from the app frame loop, dialing a ranked relay candidate,
settings UI for consent, and publishing the DHT capability
segment when the user opts in.

## Store-and-forward mesh (offline custody)

- `crates/aether-messaging/src/mesh_sync.rs` — encounter
  protocol over opaque frames (`AESY01` magic, strict decode,
  bounded lists):
  - `Hello{tags}` → `Deliver{envelopes}`: recipient present,
    custody ends, envelopes tombstoned carrier-side.
  - `Deposit{envelope}` → signed `Receipt` or coarse
    `Refused` (no quota oracle).
  - `Offer{ids}` → `Want{ids}` → `Deliver`: carrier-to-carrier
    custody transfer, one hop consumed, duplicates suppressed
    by `knows()`.
- `MeshSync::handle(peer_id, frame, now)` wraps identity +
  `CustodyStore`; `peer_id` must be the authenticated
  transport identity (Sybil quota note in `store_forward`).

Remaining wiring: encounter transport triggers (LAN/mDNS
sighting → offer/hello), deposit-on-send-failure from the
outbox, receipt verification + outbox release, snapshot
persistence scheduling. Privacy limits (tag confirmation
attack, visible metadata, carrier drop) are documented in
`store_forward` and unchanged.

## Tests

- `relay_router`: non-relay routing, malformed frame,
  default-consent refusal, presence round-trip router↔client.
- `mesh_sync`: codec round-trip/bounds, deposit→receipt→
  hello→deliver→open end-to-end, offer/want hop consumption.
