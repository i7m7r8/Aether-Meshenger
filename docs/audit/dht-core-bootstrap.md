# DHT core audit — BEP 5 KRPC / bootstrap / routing / get_peers / announce_peer

Date: 2026-12-20. Scope: `aether-p2p` (`dht.rs`, `rendezvous.rs`) +
app wiring (`rendezvous_app.rs`). Owner directive: fix the DHT core,
not just the constellation screen.

## Verified sound (no change)

- Two clients of one public mainline DHT: pkarr signed records
  (`DhtDiscovery`) + raw BEP 5 `announce_peer`/`get_peers` and
  BEP 44 mutable items (`RendezvousDht`), both joining through
  rotating, health-ordered windows of nine public routers
  (BitTorrent/Transmission/libtorrent/µTorrent/Vuze/pkarr/
  anacrolix/silotis), KRPC-ping health probe with demotion.
- `mainline` adaptive mode: client until proven not firewalled,
  then server mode — correct for phones behind CGNAT.
- `announce_peer` error semantics are honest: `NoClosestNodes`
  (empty routing table) and store failures surface as errors;
  announce ports are STUN reflexive sample ports, not the local
  bound port (fixed earlier 2026-12-20).
- `get_peers` candidates are filtered/deduped/capped
  incrementally (loopback/link-local/non-global/foreign-private
  dropped); `completed=false` on timeout or no batch, never a
  fake "peer offline".
- Rotating infohashes: 6 h epoch, announce current (+next within
  10 min of boundary), lookup current/next/previous.
- BEP 44: strict re-verify, seq plausibility (future-seq squat
  refused), same-seq majority, stored_at honesty.

## Bugs found and fixed

1. **Dead-at-launch client cached forever.** The `mainline`
   builder resolves bootstrap hostnames synchronously and
   silently drops failures. A client built while DNS/network
   was not ready (Android launch, captive portal, resolver
   outage) got an empty bootstrap set, stayed isolated for the
   life of the process, and the app cached it in
   `guard.dht` — every announce/lookup failed until restart,
   however good the network became.
   Fix: `RendezvousDht::new_with_cached` pre-resolves the
   router window (concurrent, deadline-bounded
   `resolve_bootstrap_fast`) and returns an error when nothing
   resolves and no cached nodes exist, so the app tick retries
   with fresh DNS instead of caching a dead client.

2. **No routing-table persistence.** Every cold start depended
   solely on six well-known router hostnames resolving and
   answering — exactly what an ISP block or DNS outage kills,
   even though the previous session knew hundreds of public
   DHT nodes. BitTorrent clients persist their routing table;
   we did not.
   Fix: `RendezvousDht::to_bootstrap()` exports the live
   routing table (sanitized: literal public IPv4:port only,
   hostnames/private/CGNAT/loopback refused, cap 64);
   `new_with_cached` joins through window + cache. The app
   persists the table in the encrypted store
   (`dht_bootstrap_cache_v1`) after each rendezvous cycle —
   only a non-empty table overwrites — and loads it on build.

3. `RendezvousDht::bootstrapped(timeout)` exposed for honest
   readiness checks.

## Honest limits

- pkarr `DhtDiscovery` still has no cached-bootstrap or
  rebuild path: if DNS is dead at node bind, that client is
  isolated for the session (status reports it; rendezvous
  announce/get_peers now recovers, pkarr publish/resolve does
  not). Wiring the same cache through `Node::bind_with_dht`
  is the follow-up.
- Cached nodes churn; a cache older than days may join slowly
  or not at all — the router window remains primary.
- Live public-router join is not provable from the build VM
  (UDP egress blocked); device proof owed: cold start on
  mobile data, announce stored, peer get_peers finds us;
  second cold start with router hostnames blocked joins via
  cache.

## Bootstrap/routing follow-up (2026-12-20 late)

Bugs found and fixed:

1. **Partial DNS failure isolated the join.** The rotating
   window resolves concurrently and drops unresolvable
   hostnames; when an ISP/resolver answered only one or two
   of six names, the client joined through just those
   addresses — if they were UDP-blocked or down it stayed
   isolated despite other public routers existing, and
   health demotion only helped a rebuild after two probe
   rounds up to 30 minutes apart.
   Fix: `resolve_default_bootstrap_window` expands to the
   remaining routers (health-ordered) when the window
   resolves to fewer than three distinct addresses. Healthy
   joins contact nothing extra. Both clients (pkarr +
   rendezvous) use it, including pkarr rebuilds.
2. **Health probe tried only the first A record.** A router
   whose first address was down was marked failing and
   demoted even when its second address — which the join
   path does try — answered. The probe now pings every
   published IPv4 address (same bound as the join),
   concurrently, first valid answer wins.
3. **Persisted cache was one neighbourhood.** mainline's
   `to_bootstrap` walks buckets closest-first, so the
   64-node sanitize cap kept only the closest three or four
   buckets. `to_bootstrap` now stride-samples the whole
   table before sanitizing, so persisted nodes span every
   populated bucket.
4. **Resolver thread fan-out.** `resolve_bootstrap_fast`
   spawned a thread per entry, including ~64 cached
   literals (and again on the builder's second pass).
   Literals now pass through thread-free; only hostnames
   get resolver threads. Resolved output is deduped.

Honest limits unchanged: live join still not provable from
the build VM (UDP egress blocked); device proof owed —
cold start with some router hostnames blocked still joins,
second cold start joins via the diversified cache.
