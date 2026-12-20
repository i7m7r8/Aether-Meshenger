# DHT IPv6 dual-stack (BEP 32 nodes6/peers6)

Date: 2026-12-20.

## Gap found

The `mainline` crate (pkarr discovery + rendezvous) is hard
IPv4-only: its socket layer `unimplemented!`s on IPv6, its
compact-node codec knows only the 26-byte IPv4 form, and it
never sends the BEP 32 `want` argument. A peer whose only
dialable address is IPv6 could not be announced or found via
`announce_peer`/`get_peers`, and on IPv6-preferred mobile
networks the DHT depended entirely on the carrier's IPv4 path.

## What shipped

- `crates/aether-p2p/src/dht6.rs`: own BEP 5 + BEP 32 KRPC
  client. Dual-stack sockets (`[::]:42423` + ephemeral IPv4
  bridge), every `find_node`/`get_peers` carries
  `want: ["n4", "n6"]`, responses parse `nodes` (26 B) and
  `nodes6` (38 B) plus `values` peers of both widths (6 B /
  18 B peers6). Iterative closest-first walk over the mixed
  node set (alpha 8, K 20, 900 ms request timeout, quiet-batch
  early round exit, bounded queried/known/peers). Bootstrap =
  rotating window of the same nine public routers, resolved
  A + AAAA concurrently under a 1.5 s deadline, IPv6 seeds
  first, at most 12 seeds. Transaction-id demux receiver per
  socket; source-address + txn validation; error replies
  counted as answered-but-refused.
- Filtering: peers6/nodes6 kept only for global unicast
  (`2000::/3` minus documentation/Teredo/benchmarking/ORCHID/
  AMT/AS112/6to4); loopback/ULA/link-local/mapped/NAT64
  dropped. Loopback kept only in explicit testnet mode
  (caller seeded loopback bootstrap).
- Wiring: `RendezvousDht::announce` now runs the IPv4 announce
  and the BEP 32 announce concurrently (either family storing
  us is success; IPv6 side bounded at 5 s).
  `lookup_peers` spawns the dual-stack walk beside the IPv4
  stream and merges `RendezvousLookup::peers6` (+ bridging
  IPv4 claims through the same filters) without giving back
  the early-exit grace. Cache positive/negative decisions
  count peers6. `lookup_peers_many` merges both families.
- Relay volunteers: discovery responder binds an IPv6 twin
  socket on the same announced port; `discover_volunteers`
  probes peers6 targets too (`probe_volunteers_dual`), same
  signed-reply verification.
- App: presence/prekey candidate merge and bare-username
  resolution carry peers6 into the dial set
  (`ResolvedUsername::candidates6`).

## Honest limits

- Client posture only: queries/announces, does not serve
  other nodes or persist a routing table between calls.
- Node id is random, not BEP 42 IP-derived; some storing
  nodes deprioritise non-secure ids. Announce ack count is
  the honest receipt.
- No IPv6 on the device/network: v6 bind fails,
  `ipv6_available()` / `RendezvousDht::ipv6_dht_available()`
  report false, and the client still bridges over IPv4
  (`want n6` learns nodes6/peers6).
- pkarr signed-record publish/resolve still rides the
  IPv4-only `mainline` client; records themselves can carry
  IPv6 addresses, but the BEP 44 put/get transport is IPv4.
  Rendezvous announce/lookup (presence, prekey, username,
  relay swarm) is the dual-stack path.
- Live public-router IPv6 join is not provable from the VM
  (UDP egress sandbox-blocked). Device proof owed: mobile
  data with IPv6, contact accept/message/call, and a
  v6-only peer found via peers6.

## Follow-up audit (2026-12-20, later)

Gaps found in the shipped client and fixed:

- **Reply-slot theft:** the receiver consumed the pending
  transaction entry before source validation, and transaction
  ids were sequential from 0 — any sender could eat a query's
  slot with a forged packet and the real reply was dropped.
  Now the receiver validates the source (IPv4-mapped forms
  normalized) before consuming, the counter is seeded from
  the random node id, and allocation skips ids still in
  flight (16-bit wrap under concurrent lookups).
- **Pending-entry leak:** quiet-batch aborts dropped query
  futures before their cleanup ran, leaking pending entries
  for the life of the client. A generation-checked drop
  guard now cleans up on every exit path without evicting a
  later query that reused the id.
- **peers6 announce crowding:** announce went to one mixed
  top-8 token holders; closer IPv4 holders could crowd out
  every IPv6 holder, so the peers6 entry was never stored.
  Now up to 8 closest holders per family.
- **Seed crowding:** one mixed 12-seed cap, IPv6 first, could
  starve the IPv4 bridge. Now 8 seeds per family, and the
  candidate order is deterministic (seeds, then XOR
  distance, address tiebreak) instead of hash-map order.
- **Fake dual-stack signal:** `ipv6_available()` was "the
  `[::]` socket bound", which is true on IPv4-only networks.
  It now also requires an IPv6 bootstrap seed or an IPv6
  node that has actually answered.
- **Cached dead client:** a dual-stack client built while
  DNS was down (empty bootstrap) was cached for the life of
  the process, and stale seed addresses after a network
  change were never refreshed. Empty-bootstrap clients are
  no longer cached, and three consecutive zero-answer walks
  drop the cached client so the next call re-resolves and
  rebinds.

Still owed: device proof on IPv6 mobile data (see above);
pkarr BEP 44 transport remains IPv4-only.
