# Jami ICE/STUN/TURN/UPnP — clean-room analysis vs Aether (2026-12-21)

Source read as text only: `~/workspace/jami-daemon` (GPL) and its
ICE library `~/workspace/dhtnet` (GPL). No code copied; mechanisms
reimplemented in pure Rust.

## How Jami does it

- ICE transport lives in **dhtnet** (pjproject underneath), not in
  jami-daemon itself. `IceTransportOptions` carries: master/slave
  role, stream/component counts, STUN server list, TURN server list
  (uri + username/password/realm), UPnP enable + context, TCP
  enable, account local/public addresses (v4 + v6 for dual-stack
  srflx), per-component QoS, and a bounded UPnP mapping wait
  (default 4 s) during candidate gathering.
- Candidate types: host, server-reflexive (STUN), relayed (TURN,
  with a TURN cache for reuse), and UPnP/NAT-PMP mapped.
- UPnP: `upnp::Controller` reserves/releases mappings;
  `Mapping` is a state machine (PENDING → IN_PROGRESS → OPEN /
  FAILED) with auto-update (re-request on failure), renewal and
  expiry times, notify callback on state change, external/internal
  address+port, protocol (UPnP vs NAT-PMP), label.
- TURN is a server the account is configured with (Jami runs
  public TURN for its users). That is a central-service dependency
  Aether deliberately does not have.

## Aether before this slice

- STUN: full RFC 5389 client (`aether-p2p/src/stun.rs`) —
  parallel servers, txid + source verification, NAT cone/symmetric
  classification, port-allocation inference for spray prediction.
  Ahead of Jami here (Jami relies on pjproject ICE checks).
- ICE-like checks: `connectivity_checks.rs` (candidate pairs,
  priorities, roles, simultaneous-open window).
- Relayed candidate: consenting volunteer peer relay instead of
  TURN (serverless by design) — kept, not replaced.
- **Gap: no UPnP IGD / NAT-PMP router mapping candidate.** On home
  Wi-Fi behind a user-owned NAT, Jami gets a stable public mapping;
  Aether relied on hole-punch timing/spray even there.

## Implemented (pure Rust, no new deps)

`crates/aether-p2p/src/port_mapping.rs`:

- NAT-PMP (RFC 6886): external-address + UDP mapping request,
  retransmit backoff, strict response parsing, delete on unmap.
- UPnP IGD: SSDP M-SEARCH discovery, description fetch,
  WANIP/WANPPP control URL extraction, SOAP
  AddPortMapping/DeletePortMapping/GetExternalIPAddress.
- Safety: SSDP LOCATION authority must be a literal private/
  link-local IP (hostile reply cannot point us at a public host);
  all exchanges time-bounded, replies capped at 256 KiB.
- `PortMapping::renewal_delay()` = half lease clamped [60 s, 30 min]
  (Jami's renewal-before-expiry mechanism).
- `map_port()` tries NAT-PMP via gateway, then IGD; `None` is the
  honest CGNAT/mobile-data outcome.

## Not yet wired / honest limits

- Caller wiring (node bind → `map_port` → `add_external_addr` +
  renewal task + unmap on shutdown) is integrator work; this slice
  ships the tested mechanism + lib exports only, no push.
- Gateway/LAN address detection on Android needs the platform
  route info; `map_port` takes them as parameters.
- PCP (RFC 6887) proper is not implemented; NAT-PMP covers the
  basic gateway case. TURN server support is intentionally absent
  (volunteer relay is the serverless equivalent).
- Device proof owed: home Wi-Fi router with UPnP on → mapped
  candidate published → peer dials it directly.

## Round 2 wiring (2026-12-21, slice8)

- `ManagedMapping`: renewal + unmap keep the IGD control
  endpoint / gateway that `map_port` used to discard.
- Gateway from `/proc/net/route` (lowest-metric default
  route, pure parser + tests); LAN client = private
  address on the gateway /24. No guessed `.1` probing:
  Android denying the route table degrades to SSDP-only.
- Node (DHT mode, like STUN): mapping task at bind,
  `add_external_addr` publish, half-lease renewal,
  withdraw + re-discover on renewal failure, 120 s
  re-discovery cadence, generation-fenced release +
  respawn on network change, unmap on shutdown.
  `Node::mapped_addr()`; mapped address heads
  `reflexive_addrs()` so rendezvous announce + relay
  advert carry it first.
- Connectivity checks wired into `connect_from_inner`:
  `CandidateKind::Mapped` (direct stage, beats
  reflexive), ICE role from both endpoint ids, exact set
  ordered by candidate-pair priority, spray timing by
  role (controlled 50 ms burst vs controlling 300 ms —
  simultaneous-open asymmetry without a round trip),
  stage transitions recorded per peer
  (`Node::dial_stage`, bounded 512) and named in dial
  timeout errors (`[stage=SPRAY role=Controlled]`),
  winning pair nominated from the selected path.
- Honest limits: iroh still probes paths inside one
  `connect`; the plan is the coordination/diagnostics
  layer, not per-pair sockets. Relay/deposit stages stay
  app-level fallback (volunteer relay, DHT deposit) —
  the record shows DIRECT/SPRAY reached here. UPnP on
  the router + same-LAN client required; CGNAT publishes
  nothing extra. Device proof owed: UPnP home router →
  mapped candidate in DHT record → peer direct dial;
  two-phone CGNAT dial error naming SPRAY stage.
