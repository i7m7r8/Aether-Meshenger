# Connection constellation — real public DHT

Owner complaint (2026-12-20 screenshot): the page showed empty
rings, "Finding online peers", and no public DHT nodes at all,
although the app joins the public BitTorrent mainline DHT
through nine FOSS bootstrap routers. Fixed by plotting what
the running client actually measures:

- **Outer ring — bootstrap routers.** All nine
  `DHT_BOOTSTRAP_NODES` (BitTorrent Inc, Transmission,
  libtorrent, uTorrent, Vuze/aelitis, pkarr, anacrolix,
  silotis) with per-router KRPC ping health from
  `bootstrap_health()`: answering + RTT + probe counts, not
  answering + consecutive failures, or honestly "not probed
  yet". Unknown is never shown as healthy.
- **Middle rings — routing nodes.** On open,
  `RendezvousDht::routing_snapshot` runs a real `find_node`
  query on the running `mainline` client and returns our DHT
  id, public-address consensus, firewalled/server-mode, the
  client's DHT-size estimate, and the closest secure routing
  nodes (id prefix, IPv4 address, XOR distance, stale flag).
  Radius follows XOR distance; angle is a deterministic
  spread. Position is schematic, never geographic, and the
  note in the overlay says so in EN + BN.
- **Inner ring — online contacts.** Accepted contacts whose
  presence heartbeat says online/away, avatar initial +
  colour. Last-seen/unknown contacts are not plotted.
- Every plotted dot also appears as a labelled row under the
  map (screen-reader text per row); summaries state measured
  counts only.
- Refresh: node-pill refresh repaints bootstrap health +
  contacts + the cached routing snapshot; opening the page
  fetches a fresh routing snapshot (one `find_node`, 6 s
  bound, empty-but-honest on timeout).
- Logic: `crates/aether-app/src/constellation_app.rs`,
  `crates/aether-p2p/src/rendezvous.rs`
  (`DhtRoutingSnapshot`). Device proof owed: open the page on
  mobile data — bootstrap routers show answering/RTT, routing
  nodes appear with addresses, an online contact plots inner.
