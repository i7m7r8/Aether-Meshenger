# Latency audit — serial waits on the message/call path

Owner directive 2026-12-20: wire public DHT / FOSS BitTorrent peers so
call and messaging are instant with no server. "Zero ms" is not
physically possible (radio + RTT + NAT punch); the honest target is
removing every *artificial* serial wait so latency is only the network.

## Root serial bottleneck found

`node_task` was one serial event loop. Every `NodeRequest`
(Send / SendText / SendHandshake / SendReaction / SendTyping /
SendCustom / LookupPeer / WakeFetch / DepositQueued /
ForceRetryQueued) was awaited inline, in queue order. One dial to a
dead peer (connect timeout, up to ~10 s caller bound) therefore
queued *everything* behind it: the next message, a call offer/ICE,
a handshake, a DHT lookup — and incoming frames were not polled
until the loop came back around. Group reactions/typing were also
serial per member (up to 8 s / 2 s each), so member N waited
N × timeout behind offline members.

## Changes

- `aether-p2p`: `Node.receiver` is behind a `tokio::sync::Mutex`,
  `next_frame(&self)` — `Node` is now shareable as `Arc<Node>`
  (single receiver consumer unchanged; `recv` stays cancel-safe in
  the `select!`).
- `aether-app` `node_task`: node held in `Arc`, each drained
  `NodeRequest` runs in its own `tokio::spawn` task. Parallelism is
  bounded by the existing dial gate (battery policy) and warm
  connection pool / per-peer dial single-flight in `aether-p2p`, so
  this does not multiply radio wakeups per peer.
- Reaction and typing fan-out: per-member `JoinSet` — all members
  dial in parallel; per-member pending-row bookkeeping unchanged.
- Incoming-frame queue flush (`flush_if_due` after a frame) spawns
  instead of awaiting inline, so a dead-peer flush dial cannot stall
  the next incoming frame / call signal.
- Call session setup (`ensure_session_for_call`): prekey-bundle
  grace poll 100 ms → 10 ms, session poll 150 ms → 25 ms,
  handshake re-drive cadence 2 s → 250 ms (identity arrival now
  starts the Initiate within ~250 ms instead of up to 2 s;
  `establish_peer_session` early-returns while a handshake is in
  flight, and DHT lookup failures are negative-cached 60 s).

## Ordering notes

Parallel sends to one peer rely on the ratchet's skipped-message-key
store (out-of-order delivery is supported) and early-ICE buffering
for call signalling. Two texts sent in the same instant can in
principle persist in swapped order; each carries its own id and
timestamp and delivery/receipts are per-id.

## Remaining serial waits (honest)

- `flush_queued_messages_forced` still walks queued records serially
  (per-record DHT deposit / dial / media chunks). It now runs off
  the request path in the common cases, but a large backlog to many
  dead peers still drains one record at a time; per-peer parallel
  flush is the follow-up.
- `poll_call` housekeeping (rendezvous tick, 15 s queue flush,
  retry/scheduled flushes, relay tick) is awaited in the loop;
  requests and incoming frames no longer queue behind outbound
  sends, but a long housekeeping pass can still delay the next
  loop iteration.
- Call setup still waits for the prekey bundle grace (≤2.5 s) before
  initiating when a bundle fetch is in flight — that wait is what
  makes the session PQXDH instead of the flagged legacy root.
- NAT: both-sides random-allocation symmetric NAT still needs port
  prediction / volunteer relay / DHT mailbox; no server means no
  absolute instant guarantee.

## Verification

- `cargo fmt --all` clean.
- Compile/device proof recorded in the integrator report for this
  round; two-phone test: message + call while a third peer is
  offline with queued mail (the old serial stall), group reaction
  with offline members.
