# Online instant call/messaging latency audit (2026-12-20)

Owner directive: LAN/offline paused for now; focus online instant
call + messaging, truly serverless on public DHT / FOSS BitTorrent
nodes. This slice removes LAN-first and serial-wait delays from the
dial/send path. No feature removed: LAN candidates stay in every
dial set, just no longer ahead of the live global route.

## Delays found and removed

1. **LAN-first ranking** (`endpoints::rank_addrs`): a same-/24
   private address ranked before any global address. A /24 match
   proves nothing worldwide (192.168.0.0/24 is every home router),
   so a stale LAN candidate from a network the peer left was probed
   ahead of the live global route on every dial. Now: GlobalV4,
   GlobalV6, same-LAN, CGNAT, foreign private, ULA, link-local,
   loopback. Same-LAN still probed in the same connect and wins by
   RTT on real same-WiFi.
2. **Serial spray phase** (`node::connect_from`): exact candidates
   got 40% of the 10 s connect budget (4 s) alone before the
   predicted-port spray for symmetric NAT/CGNAT even started — pure
   latency on exactly the path that needs help. Now happy-eyeballs:
   exact starts immediately, spray joins in parallel after 700 ms
   (`SPRAY_HAPPY_EYEBALLS_DELAY`), first success wins, neither dial
   is cancelled/restarted, one failure never cancels the other.
   Cone/global peers that connect inside 700 ms send no spray.
3. **Dead pooled connection stream-open** (`OPEN_STREAM_TIMEOUT`):
   10 s → 3 s. Opening a stream on a live QUIC connection is local
   and instant; any wait means dead path/credit, and the sequential
   app node loop stalls call offer/answer/ICE behind it.
4. **Frame write bound**: flat 15 s → size-scaled (3 s for
   message/signalling frames, +1 s/MiB, cap 15 s for media).

## Already instant (verified, unchanged)

- Trickle ICE: candidates signalled as gathered, no gather-wait.
- Call offer/answer byte-identical retransmit every 4 s, ICE retry.
- DHT mailbox adaptive poll (foreground 8 s, burst on wake).
- Warm connection pool + per-peer dial single-flight.
- STUN default-on (Google + Cloudflare), 9 public DHT routers with
  health rotation, peer-relay call media for hard CGNAT.

## Honest limits

- First-ever contact still needs a DHT lookup (public mainline,
  seconds on a cold routing table) unless an invite/known address
  exists; warm contacts dial known/observed addresses directly.
- Hard symmetric NAT both sides still depends on port prediction
  or a volunteer peer relay; no server exists to guarantee it.
- Device proof owed: two phones on different mobile-data networks,
  message + audio/video call connect time, stale-LAN candidate
  present (peer previously on same WiFi).
