# Warm session/connection pool

Owner directive 2026-12-20: wire public DHT / FOSS
BitTorrent peers so call and messaging are instant with
no server. Zero latency is physically impossible
(network RTT is real); the reachable goal is paying
every setup cost *before* the user taps, so tap-to-frame
is one RTT on an already-live path.

## What was lazy before

- Ratchet session: created on first send, call
  preflight, or a DHT candidate refresh that found the
  peer while this side was deterministic initiator.
  First message/call paid DHT lookup + identity exchange
  + hybrid handshake serially ("no secure session"
  preflight block, message stuck on the clock).
- QUIC connection: dialled on first send, kept alive
  only incidentally by the 45 s presence heartbeat
  inside the 60 s idle timeout.

## What warms now (`warm_pool_app::tick`)

From node housekeeping, cadence by battery mode
(Full/Balanced 20 s, Saver 45 s, Critical 90 s, Offline
skipped; network change forces an immediate round):

- Targets: every accepted contact + our pending-outgoing
  requests; never pending-incoming/declined/blocked.
- Session-less (or PQ-rekey-due): `establish_peer_session`
  on worker threads, deterministic-initiator rule kept
  for accepted contacts, pending-outgoing always driven.
- Session present: `NodeRequest::WarmConnection` ->
  `Node::warm_connection` pools the QUIC connection
  (single-flight + battery dial gate, 4 s speculative
  bound in the node task so an offline peer cannot stall
  real sends). No known address: one DHT lookup first,
  result cached for the real send.
- Bounds: 24 peers/round rotating (session-less never
  rotated out, presence-online next), 8 establishment
  workers. Radio/battery bound only; every contact is
  reached over successive rounds.

## Honest limits

- A peer that is offline, behind random-allocation
  symmetric NAT with no volunteer relay, or on an old
  build cannot be warmed; the round fails bounded and
  retries, and message/call fall back to the existing
  retry/DHT-mailbox/relay paths.
- Warming spends battery/radio on contacts the user may
  not message today; the battery cadence and batch bound
  are the mitigation, presence heartbeat already dialled
  the same set.
- Device proof owed: cold start -> wait one round ->
  first message delivered tick and first call ring with
  no session-setup wait, on mobile data both sides.
