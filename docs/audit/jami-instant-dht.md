# Jami-like instant DHT architecture audit

Jami model: OpenDHT node per account, DHT listen/put/get for
presence and call signalling, ICE for media, optional TURN.
Aether model: public BitTorrent mainline DHT (BEP 5/32/44) +
pkarr signed records + QUIC direct + volunteer peer relay.
No own DHT, no central server.

## Already at/above Jami parity (verified in tree)

- Warm everything before tap: session + pooled QUIC + ICE
  pre-gather + relay prebind on chat open; warm pool for all
  accepted contacts; parallel node requests (no serial loop).
- DHT: 900 ms request timeout, early-exit lookups, SWR lookup
  cache, bucket-refresh sweep, routing-table persistence,
  Sybil diversify + per-/24 cache cap, BEP 44 CAS + immutable,
  BEP 32 IPv6 dual-stack, relay-volunteer swarm discovery.
- Offline: DHT mailbox (parallel deposit/fetch/ack), wake ping.

## Gap closed in this slice

- pkarr `DhtDiscovery` (publish/resolve — the address book
  every dial depends on) had no cached bootstrap and no
  dead-at-launch refusal: DNS dead at bind meant a silently
  isolated client for the whole session, while the rendezvous
  client already recovered. Now `new_with_cached` /
  `with_secret_and_cached` merge the pre-resolved router
  window with sanitized cached routing nodes and error when
  nothing is usable; `Node::bind_with_dht_and_key_cached`
  is wired from the app's persisted `dht_bootstrap_cache_v1`.

## Remaining honest gaps (not faked)

- No DHT listen/push on mainline (BEP 44 has no subscribe):
  mailbox/presence are bounded polling (8 s foreground burst)
  + wake ping, not OpenDHT-style instant listen.
- pkarr routing table still has upstream mainline's 15-min
  stale-collapse cycle (no `find_node` exposed to sweep it);
  rendezvous table is swept. Cure is an upstream fix or a
  vendored mainline patch — integrator decision.
- Incoming-call answer path has no prebuilt PC (accept-time
  build, early ICE buffered); group calls have no warm slot
  and no call peer-relay legs.
- Hard CGNAT both sides still needs port prediction or an
  online consenting volunteer relay; no server means no
  absolute guarantee. Nearly-zero latency is bounded by RTT.
