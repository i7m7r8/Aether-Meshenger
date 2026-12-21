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

## OpenDHT put/get/listen clean-room map (2026-12-21)

Mechanisms observed in jami-daemon (behaviour only, no code
copied; Aether implementation is original pure Rust):

- Permanent put: device announcement + CRL are put with the
  permanent flag; OpenDHT retries on reconnect, so a failed
  put is not lost. Aether equivalent: identity-record publish
  (30 min refresh, failure leaves the due stamp unset so the
  next round retries), deposit republish keeper (5 min),
  mailbox keeper re-seed. Gap: retry cadence is round-bound
  (15 s fg / 120 s bg), not reconnect-triggered — now partly
  closed by wake_poll on network change (below).
- Listen subscriptions: account key (device announcements,
  CRL) and per-device inbox key (trust requests) are listened
  to; new values push to the callback. Mainline BEP 44 has no
  subscribe, so Aether polls. Gap closed in this slice: the
  first-contact inbox had no wake path — a wake ping or
  network change now forces an immediate round and opens a
  60 s / 4 s burst window (`first_contact_app::wake_poll`,
  wired from WakeFetch + network-change, foreground return
  included), matching the mailbox wake_poll that already
  existed. Steady state stays 15 s fg / 120 s bg.
- Encrypted inbox put: trust request/confirm are putEncrypted
  to `inbox:<device>` per discovered device, after a streaming
  get of device announcements (act per device as it arrives,
  dedupe by long id, end callback when the get completes).
  Aether equivalent: sealed first-contact deposit to a
  fingerprint-derived inbox slot (hybrid PQ seal, stronger
  than the classical device-key encryption), dedupe by
  deposit id persisted across polls. Difference: one slot
  per sender/recipient pair vs per-device fan-out — Aether
  has no multi-device account yet, so no fan-out to do.
- Node config: persisted DHT state path, cert cache, peer
  discovery/publish, optional proxy + push registration in
  the runner config, UPnP mapping for the DHT port with
  connectivityChanged on allocation. Aether equivalents:
  routing-table persistence, bootstrap health window, GMS/
  UnifiedPush/embedded wake, port-mapping slice. No DHT
  proxy server (would be a server; volunteer relay instead).

Remaining honest gap: true listen/push is impossible on
public mainline DHT; burst polling + wake ping is the bound.

## Round 2: value types / expiry / listen semantics (2026-12-21)

Deep clean-room map (behaviour only, no GPL code copied):

- Value types: OpenDHT values carry a type (id, name,
  expiration). DeviceAnnouncement and DeviceSync use the
  default user-data type, trust requests their own type, and
  the user profile a custom type with 7-day expiration.
  Expiration is a property of the type, not of each put.
- Permanent put: device announcement and CRL are put
  permanent; the node retains them and retries on reconnect,
  so a failed put is not lost. Both are normal priority —
  presence/revocation updates must not wake peers.
- Listen: callbacks receive value batches plus an `expired`
  flag. Presence reference-counts live announcement value
  ids per device: a device stays present while at least one
  announcement copy is alive and only goes offline when the
  last copy expires. Listeners are token-based
  (cancelListen), refcounted per buddy, and refresh()
  re-listens from scratch. Type filters scope a listen to
  one value type.
- Streaming get: device discovery acts per device as values
  arrive, dedupes by long id, and completes via an end
  callback; the CRL get runs alongside.

Aether gap: TTL/refresh/poll cadences were scattered
literals across p2p/messaging/app with no type registry, no
priority/wake distinction, and no expiry-refcount primitive.

Implemented (pure Rust, public DHT unchanged):
`crates/aether-p2p/src/dht_value_policy.rs` — registry of
all eight public-DHT value classes (endpoint record,
rendezvous announce, identity record, device membership,
first-contact deposit, mailbox deposit, username claim,
relay capability) with type id, wire TTL, refresh-before-
expiry cadence, permanent-put flag, wake priority (only
deposit/mailbox may wake; identity/membership never do),
and listen-emulation poll cadences (fg/bg/burst).
`refresh_due` encodes permanent-put retry (never-published
or reconnect-force republishes immediately);
`ValueSetTracker` encodes the expiry refcount semantics for
poll-based listen emulation. First-contact publish/poll
paths now read cadences from the registry (values
unchanged: identity 30 min, deposit 5 min, poll
15 s/120 s/4 s burst).

Honest limits: BEP 44 still has no subscribe, no type
field and no node-side retention — permanent/listen remain
emulated by owner/keeper republish + bounded polling +
wake ping. Other classes' call sites (mailbox, username,
relay capability, endpoint record) still use their own
constants; migrating them onto the registry is mechanical
follow-up, values already match the table.
