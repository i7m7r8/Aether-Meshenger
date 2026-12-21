# Jami connection manager / channel mux / reconnect — round 2

Clean-room behaviour study of jami-daemon (no GPL code copied);
implementation is original pure Rust. Jami's own DHT is not used —
aether stays on the public BitTorrent DHT.

## What Jami does

- One `ConnectionManager` (in the external dhtnet library) per
  account owns every device connection. The daemon wires four
  callbacks: ICE request (authorise the peer device before any
  transport exists — certificate chain, allowed/banned trust,
  conversation authorisation), channel request (authorise by URI
  scheme through a registered handler, synchronous veto before
  payload), new-device connection, and connection-ready (dispatch
  by channel name: `sip`, `git://<device>/<conversation>`, sync,
  transfer, auth, swarm...). Banned peers are re-checked at
  connection-ready, because a ban can land while connecting.
- Channels are named streams multiplexed over one authenticated
  connection per device; the name carries routing (target device,
  conversation id) and is validated against our own device id
  before a server socket starts.
- `connectivityChanged()` fans out to conversation module, DHT
  and connection manager, and clears the published address:
  old sockets are invalidated rather than trusted, and
  reconnection starts from the new network state.

## Aether gap

QUIC already gives native stream mux (1024 bidi streams, one
ALPN) and the node had a warm pool + per-peer dial single-flight,
but: no generation fencing (a dial started before a network
change could pool its connection after it — a dead path eating
the next send), no per-peer reconnect backoff state, and no
channel-purpose authorisation unit (any stream purpose was
implicitly allowed once connected).

## Implemented

- `crates/aether-p2p/src/connection_manager.rs` — pure state
  machine: network generation with stale-completion fencing,
  dial coalescing decision, exponential reconnect backoff
  (1s→120s cap, deterministic per-peer jitter, force override
  for user-initiated sends, cleared on network change),
  channel-purpose × trust gate (unknown = first-contact
  messaging only, banned = nothing, device-sync = own devices
  only), per-peer channel bound, due-for-redial work list.
- Wired into `Node`: generation bumps in `on_network_change`,
  dials are generation-stamped in `pooled_connection_inner`,
  stale-generation successes are closed and fail honestly
  instead of pooling, real (non-speculative) failures arm
  backoff, successes clear it. `network_generation()` /
  `generation_is_current()` exposed for the app.

## Honest limits

- Channel-purpose gate is state-machine level; stream-open
  sites in the app do not yet consult it per purpose (frame
  kinds are still authorised by the existing inbound gates).
- Background reconnect driver (consuming `due_for_redial`) is
  app wiring still owed; warm-pool tick covers part of it.
- Inbound connection-ready ban re-check equivalent exists in
  the app contact gate, not yet in the node handler.
