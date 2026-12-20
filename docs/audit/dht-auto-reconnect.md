# DHT goes offline after a while — auto-reconnect watchdog

Device report (2026-12-20): "কিছুক্ষণ পর DHT offline হয়ে যায়, এটা যেন
অটো অনলাইন থাকে" — after a while the DHT shows offline and must come
back online by itself.

## Root causes found in code

1. **Status latch (pkarr client).** `DhtStatus` only moved on
   lookups (`note_lookup`). One timed-out lookup set `Unavailable`;
   successful publishes every cadence never flipped it back, so the
   pill stayed Offline until some unrelated lookup happened to run.
   Also `Ok(0)` (stored on zero nodes) counted as publish success
   and reset the retry backoff to the full republish cadence.
2. **No pkarr keepalive.** The rendezvous client has bucket-sweep
   warm routing; the pkarr publish/resolve client had nothing. Its
   mainline routing table goes stale after ~15 min idle, so the
   next real lookup pays the cold table — or times out on it,
   feeding root cause 1.
3. **Wedged cycle flag.** The rendezvous announce/refresh cycle
   ran unbounded on a background task guarded by `cycle_in_flight`.
   A panic (or a composition of individually-bounded waits:
   announce epochs × 60 s put timeout, username lifecycle,
   per-contact lookup chunks) held the flag forever; every later
   tick returned early and announce/refresh silently died until
   app restart.
4. **Dead client retried forever.** The rendezvous `RendezvousDht`
   was built once and cached for the process. A collapsed routing
   table / dead NAT mapping retried the same dead table forever;
   nothing ever rebuilt the client. Candidate-refresh failure also
   waited out the full battery cadence (up to 10 min saver/metered)
   before retrying.

## Fixes

- `crates/aether-p2p/src/dht.rs`: a publish stored on ≥1 node sets
  `DhtStatus::Ready`; `Ok(0)` keeps the short retry backoff.
  Publish failure does not flip Ready → Unavailable (lookups stay
  the failure authority, no status flap).
- `crates/aether-app/src/rendezvous_app.rs`:
  - **Self-probe keepalive**: resolve our own signed record
    network-only on a cadence — 45 s while not Ready (120 s
    saver/critical) so recovery flips the pill back within a
    minute; 10 min while Ready (20 min saver/critical) to warm
    the pkarr routing table + NAT mapping before they go stale.
  - **Cycle hard timeout** 150 s: a wedged cycle counts as
    failed and clears the flag.
  - **Stale-cycle takeover** at 240 s with a generation counter,
    so a panicked cycle cannot wedge the flag and a late-finishing
    dead cycle cannot clear/drop the new cycle's state.
  - **Rebuild watchdog**: 3 consecutive failed cycles (no success
    signal: announce failed and/or routing warm found no answering
    node) drop the client; next tick rebuilds it (fresh socket,
    rotated bootstrap window, cached routing nodes) and
    re-announces immediately. A single failure shortens the
    candidate-refresh retry to 30 s (120 s saver/critical).

## Honest limits

- Android Doze/app-standby can still freeze the process in the
  background; timers resume on wake/foreground and the due clocks
  (wall-time based) fire immediately then. No foreground service
  keeps the node alive (only the call service exists) — that is a
  product/battery decision, not changed here.
- If the node task itself ends (`next_frame` returns `None`), there
  is still no supervisor rebind; that path needs the endpoint to
  close, which no watchdog here resurrects.
- Device proof pending: leave both phones idle >15 min on mobile
  data, then check the pill is Connected (or recovers ≤1 min),
  peer presence returns, and a message/call goes through without
  restarting the app.
