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

## pkarr client rebuild supervisor (2026-12-20)

Device evidence: rendezvous DHT healthy (~5.1M nodes, 20 closest
routing nodes, public address known, mailbox copies on 18 nodes)
while the pkarr status sat on "Connecting" and contacts online
stayed 0. The rendezvous client already rebuilt after three
failed cycles; the pkarr client never rebuilt — publish retries
(2s..15s backoff) and the 45s self-probe kept hitting the same
collapsed routing table / dead NAT mapping for the whole session,
and a publish task that panicked or returned left a dead
AbortHandle slot that `publish()` never respawned.

Fix (`crates/aether-p2p/src/dht.rs`):

- `ClientHealth` supervisor: three consecutive publish failures
  (error, timeout, or stored-on-0-nodes; local packet-build
  errors excluded) or three consecutive Unreachable resolves
  (Found/NotFound/Invalid all prove the DHT answered and reset)
  trigger a rebuild, single-flight, 60s cooldown between
  attempts. A failed rebuild keeps the counters so the next
  failure after the cooldown retries.
- Rebuild joins through a fresh rotated bootstrap window merged
  with proven routing nodes the app feeds in from the rendezvous
  client's live table (`update_cached_bootstrap`, wired in
  `persist_bootstrap_cache`) plus the previous bootstrap
  literals. Custom/testnet bootstrap lists are reused verbatim.
  The old client stays live until the new one builds; status
  returns to NotStarted (honest until re-proven) and the publish
  task is woken to republish at once. Diagnostics count
  rebuilds and the summary names them.
- Publish task slot is a JoinHandle: `publish()` respawns it if
  it finished, instead of silently never publishing again.

Limits: iroh holds the `DhtDiscovery` handle, so AddressLookup
re-registration is unnecessary — the swap is inside the handle.
The fixed socket port may be held by the old client during the
build, so that generation can land on an ephemeral port; the
next rebuild reclaims the stable port. Device proof still owed:
pill leaves Connecting and contacts come online on the same
network where rendezvous already worked, without restart.

## Reflexive-address withdrawal (2026-12-20, contact request never arrives)

Screenshot evidence: rendezvous DHT connected (~5.1M nodes, mailbox
copy on 18 nodes) yet the contact request never arrived and the
message sat Queued for hours. Root cause was publish-side, in
`Node::on_network_change`: it re-probed STUN from the canonical
port 42420 while the iroh endpoint already held that socket.
Binding a second UDP socket there fails `EADDRINUSE`
deterministically (no SO_REUSEPORT on either side), so every
network-change event — WiFi/mobile handover, VPN, even a metered
flip from the app watchdog — took the failure branch and
*withdrew every reflexive sample*. The pkarr record then carried
only private/CGNAT interface addresses; resolvers filtered them
to empty, and `find_peer_*` / `outcome_to_lookup` reported that
empty set as Found, so callers logged "DHT lookup found" and
re-dialled an undialable set forever. Rendezvous/mailbox use
different sockets (42421/42422), which is why DHT looked healthy
while QUIC dial could never land. Only an app restart restored a
public address. The same private-only record resulted when the
one-shot 1.5s bind-time STUN probe failed (cold DNS) or the
endpoint fell back to an ephemeral port (reflexive explicitly
not published).

Fix (`crates/aether-p2p/src/{node,stun,dht}.rs`):

- Re-probe from an ephemeral socket
  (`discover_reflexive_ephemeral_classified`): samples reveal the
  current egress IP + allocator step; `reflexive_candidates`
  derives `egress_ip:bound_port` first (exact under cone /
  port-preserved NAT) and keeps raw samples behind it for
  predicted-port spray. Same-egress old samples (canonical-socket
  mappings) are retained.
- Probe failure never withdraws: previous candidates stay.
- `endpoint.network_change()` is now actually called (Android
  cannot detect changes natively for iroh).
- Bind-time STUN failure retries in the background
  (2/5/15/30/60s) and publishes derived candidates on first
  answer; ephemeral-fallback endpoints publish derived
  candidates instead of nothing.
- Found-but-undialable records surface as not-found in both
  `Node::find_peer_relay_info_inner` and `outcome_to_lookup`.

Limits: under symmetric NAT the derived `egress:42420` is a
candidate, not the canonical socket's true mapping; simultaneous
dial + predicted-port spray or a volunteer relay still carries
that case. Device proof owed: two phones, contact request after
a WiFi<->mobile switch without app restart.

Dial-side findings from the same round (fixed in p2p):

- Predicted-port spray step inference was dead in production:
  canonical variants (`egress:42420`) were grouped with STUN
  samples, diffs stopped being step multiples, inference fell
  back to step 1. Canonical port is now excluded from allocator
  inference in `with_predicted_port_variants` (regression test
  with the production dial-set shape).
- Id-only dials were wrapped in the 10s connect timeout while
  the DHT address-lookup budget is 20s, cancelling cold lookups
  before they could succeed; empty-candidate DHT dials now get
  25s.
- A silently-dead pooled connection sacrificed one send per
  death (drain failure evicted but never redialled in-call);
  `send_to` now evicts, closes, and redials once. Eviction
  closes the connection so the receiver's admission slot frees
  immediately instead of after its 120s idle close.

Still open (app/session slices, not this fix): no offline
bootstrap path for a contact request (ratchet frame only, mailbox
seal needs a session, receiver never fetches from pending peers),
and session asymmetry/glare has no reset trigger — a receiver
restart after handshake wedges the sender's retransmits until
the sender also restarts. First contact behind symmetric NAT
with no simultaneous dial still needs a volunteer relay.

## Announce/lookup/presence round (2026-12-20 late)

Root causes found by parallel audit, fixed in app/messaging:

- Concurrent multi-port announce to one infohash: mainline keys
  put queries by target only, so same-purpose port announces
  overwrote each other — one (often dead sample) port was sent,
  all tasks reported Ok. Ports now announce sequentially within
  a purpose; purposes stay parallel.
- Partial announce success (one stored port per purpose, current
  epoch stored) now counts; all-or-nothing kept `last_announce`
  unset and re-ran the full announce set every retry spacing.
- Routing-warm success no longer masks a failing announce in the
  rebuild watchdog or the pill success signal.
- Reflexive-port change after a successful announce makes the
  next tick due (STUN re-probe race at network change/startup).
- Network change drops the rendezvous client: BEP 5 write tokens
  are IP-bound and mainline reuses cached tokens up to 5 min, so
  post-IP-change announces were deterministically bad-token.
- Candidate refresh universe is now pinned fingerprints union
  accepted/pending-outgoing book entries union unblocked store
  contacts (fingerprint from recorded identity when unpinned);
  only rendezvous announcements count as "online now" for the
  heartbeat/session trigger, not the persistent signed record.
- Presence is eligible for pending-outgoing peers both ways
  (we initiated; their heartbeat proves local acceptance), so
  "online: 0" no longer holds for the whole pending window.
  Pending-incoming/declined/blocked stay gated.

Still open: either-family announce Ok can mask IPv4 failure
behind a weak dht6 ack (needs per-family outcome in p2p);
early-exit lookup grace arms on first candidate and incomplete
positives cache at full TTL; canonical-port ranking can evict
genuine reflexive samples from the 8-slot fresh cap;
`invalidate_lookup` still has no dial-failure caller; persisted
candidates are union-forever. Device proof owed: two phones,
contact request + presence after network switch, no restart.
