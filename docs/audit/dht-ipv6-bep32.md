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
