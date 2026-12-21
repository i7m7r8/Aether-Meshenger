# Dial/NAT/call-message fast path (2026-12-21)

Owner directive: DHT node connection more stable, no
message/call delay. This slice is the dial path only;
no UI or call-state labels touched, no feature removed.

## Delays found

1. **Warm dial poisoned real sends.** The per-peer
   single-flight shared a failed dial's result with every
   queued waiter. A speculative warm dial (short budget,
   often to an offline peer) failing therefore failed a
   real message/call send queued behind it, without that
   send ever dialing. Warm dials also queued in the
   battery dial gate ahead of real sends.
2. **Warm budget enforced by caller cancellation** (app
   4 s timeout dropping the future mid-dial): failure was
   never recorded, handshake progress was thrown away,
   and the next send redialed from zero.
3. **Predicted-port spray waited 700 ms** behind the
   exact dial, and its window (+24/-8 allocator steps)
   ignored that the CGNAT allocator is shared with every
   other app on the device — steps are consumed between
   the STUN sample and the peer's dial to us.
4. **Dead-path costs stacked:** 10 s connect before
   relay/mailbox fallback, 3 s stream-open, 2 s drain
   confirmation on a silently-dead pooled connection.
5. **Warm-pool priority:** session-less *offline*
   contacts outranked presence-online session contacts,
   so dead contacts' lookup timeouts held all 8 workers
   while reachable contacts stayed cold.

## Fixes

- `node.rs`: speculative dials take a gate slot only if
  free (`try_acquire_speculative`, never queue), run on
  an internal 4 s `WARM_CONNECT_TIMEOUT`, and their
  failure is marked speculative in `DialSlot` — real
  waiters never inherit it, they dial themselves.
- Spray happy-eyeballs delay 700 ms -> 300 ms;
  prediction window +64/-16 steps, nearest-first
  interleaved under the existing 128-address cap.
- Connect budget 10 s -> 7 s (id-only DHT-lookup dials
  keep 25 s); stream-open 3 s -> 1.5 s; drain
  confirmation 2 s -> 1.2 s. Each is still many mobile
  RTTs; the saving is relay/mailbox fallback starting
  seconds earlier on a dead direct path.
- `warm_pool_app.rs`: presence-online peers warm before
  session-less offline peers.

## Honest limits

- Zero delay is impossible: a cold peer still costs a
  DHT lookup and/or QUIC handshake RTTs, and hard
  random-allocation symmetric NAT both sides still
  depends on port prediction landing or a consenting
  volunteer relay. Nothing here guarantees connection.
- Wider spray sends more QUIC Initials toward CGNAT
  neighbours when the exact path is dead; bounded by
  the 128 cap and only after the 300 ms exact head start.
- Device proof owed: two phones, mobile data both
  sides — first message/call after idle, peer offline
  then online, warm round running during a send.
