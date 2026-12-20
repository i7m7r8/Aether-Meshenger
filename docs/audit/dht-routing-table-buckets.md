# DHT routing table: buckets, refresh, split, eviction

Date: 2026-12-20. Scope: the public mainline DHT routing table
inside `mainline` 8.0.1 (both clients: pkarr `DhtDiscovery` and
raw `RendezvousDht`), verified against the vendored crate source
in the local cargo registry.

## How the upstream table actually works

- **Buckets / split:** one k-bucket per XOR distance 1..=160,
  K = 20 each (`common/routing_table.rs`). That is already finer
  than classic Kademlia split-on-full — the near buckets are
  naturally sparse, the far buckets (distance ~140-160 at
  public-DHT size) are full. There is no split step to add.
- **Eviction:** LRU order inside a bucket; a new node entering a
  full bucket evicts the head only if the head is stale
  (>15 min). No ping-the-LRU-then-evict, no replacement cache.
  A full bucket whose head is fresh drops the newcomer even if
  other entries are stale.
- **Refresh (built in):** `find_node(self)` every 15 min
  (`REFRESH_TABLE_INTERVAL`), ping/purge every 5 min
  (`PING_TABLE_INTERVAL`): stale entries are purged, entries
  unseen for >10 s are pinged.
- **Upstream bug — `last_seen` never refreshes:**
  `RoutingTable::add` returns early when any existing entry
  `already_exists` (same IP, and existing insecure or same
  first 21 bits — always true for the same node), so the
  `KBucket::add` update path that would move the node to the
  bucket tail with a fresh `last_seen` is unreachable through
  the routing table. Every entry therefore goes stale exactly
  15 minutes after insertion no matter how often it answers,
  and the 5-minute purge then removes whole buckets en masse.
  The table collapses and rebuilds on a ~15-minute cycle;
  lookups landing in the collapse window seed from stale or
  empty buckets and pay full bootstrap-seeded queries.

## What we do about it at our layer

`RendezvousDht::warm_routing` (called every ~30 s candidate
refresh cycle from `rendezvous_app.rs`) now runs classic
Kademlia bucket refresh: `find_node(self)` plus a rotating
sweep of random in-bucket targets for XOR distances 128..=160,
3 distances per cycle, full sweep in ~6 minutes — inside the
15-minute stale horizon. Fresh candidates keep flowing into
every populated bucket, stale heads are evicted on insert,
purged buckets refill within one sweep, and far-infohash
lookups start from live buckets. Target construction is pure
and unit-tested for exact distance at every distance 1..=160.

## Honest limits / follow-ups

- The pkarr client (`DhtDiscovery`) exposes no `find_node`, so
  its table gets no bucket sweep; its publish/lookup queries
  and the upstream 15-minute self-refresh are all it has. Its
  table still collapses/rebuilds on the upstream cycle.
- The real core fix is upstream (refresh `last_seen`/LRU on
  re-add; evict any stale entry, not only a stale head) or a
  vendored `[patch.crates-io]` copy of `mainline` carrying
  that fix. Vendoring was not done in this slice: it changes
  the workspace manifest, `Cargo.lock`, and the push chunk
  shape, and needs an integrator-level decision. Until then
  the sweep above is the mitigation, not a cure.
- Live proof is device-only (UDP egress is sandbox-blocked in
  the VM): on mobile data, diagnostics DHT publish/lookup
  latency sampled across a >15-minute session should no longer
  show a periodic cold-table spike.
