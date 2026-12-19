# Connection admission limit audit (2026-12-19)

Scope: who may open connections/streams to this node, and what
bounds the tasks, buffers and maps they can pin. Endpoint ids
are free to mint and our own id is published in the DHT by
design, so admission must assume strangers, not just contacts.

## Already bounded before this slice

- Outbound dials: `DialGate`, 8 concurrent by default,
  battery policy tightens it (`aether-p2p/src/node.rs`).
- Streams per connection: 32; frame cap 16 MiB with
  incremental read (no claimed-length pre-allocation) and a
  30 s whole-frame read timeout (`protocol.rs`).
- Incoming frame channel: 128, backpressure into stream tasks.
- Fragment reassembly: per-peer and global byte/count caps,
  60 s TTL (`fragment.rs`).
- Peer-relay sessions: policy caps, default 8 total / 2 per
  peer, hard ceiling 64 (`relay.rs`).

## Gaps found and fixed in this slice

1. **No inbound connection cap at all.** `AetherProtocol::accept`
   admitted every connection; the 32-stream cap multiplied by
   an unbounded connection count, so one peer (or many minted
   ids) could pin unbounded accept/stream tasks and frame
   buffers. Fix: admission permits in `protocol.rs` —
   `MAX_INBOUND_CONNECTIONS` 64 global,
   `MAX_INBOUND_CONNECTIONS_PER_PEER` 4, RAII release.
   Rejection closes only the newest connection (error code 1)
   before any route/state is recorded; established
   conversations are never evicted, and a rejected legitimate
   send falls into the existing outbox retry path.
2. **No global stream cap.** Added `MAX_INBOUND_STREAMS` 128
   across all connections. Excess streams are refused
   individually; the connection and in-flight streams survive
   (the old code tore the whole connection down when the 33rd
   stream arrived, and pre-acquired a permit while waiting,
   so idle connections held a stream slot).
3. **Streamless connections pinned slots forever.** The accept
   loop waited on `accept_bi` with no timeout. Fix:
   `CONNECTION_IDLE_TIMEOUT` 120 s — a connection with no
   active stream and no new stream in that window is closed
   (error code 2); a long transfer on one stream is never cut
   for opening no new stream. Every legitimate sender in this
   codebase opens a stream immediately after connecting.
4. **Observed-address map grew forever.** Keyed by endpoint
   id, 4 addresses per peer but no peer bound — minted ids
   leaked memory for the process lifetime. Fix:
   `MAX_OBSERVED_PEERS` 512 with least-recently-observed
   eviction; fresh routes are never the eviction victim.

Diagnostics: `Node::inbound_connections()` exposes the
admitted count. Tests: per-peer cap + release, global cap
across minted ids, observed-map eviction bound.

## Honest remaining limits (not faked, not fixed here)

- **QUIC transport defaults are iroh's.** No explicit
  `QuicTransportConfig` tuning (transport-level stream limits,
  flow-control windows, idle timeout) is set at bind; the
  admission caps above bound application tasks regardless,
  but a transport-level audit is still open.
- **Known-peer / mDNS maps in the app layer** (`lib.rs`
  `known_peers`, `KnownPeerCache`) have no peer-count bound;
  LAN strangers announcing via mDNS can grow them. Separate
  slice: cap + eviction that never drops contacts.
- **Admission is identity-blind by design.** A contact and a
  stranger compete for the same 64 slots; under a sustained
  flood a legitimate new connection can be rejected until a
  slot frees (bounded by the 120 s idle close and short-lived
  sends, and the sender retries). Priority admission for
  known contacts needs the handler to know the contact set —
  a wiring decision, not done here.
- Compile/test not locally proven for this slice: cargo sat
  on the shared build-directory lock behind parallel agents
  (240 s, zero compiler output). rustfmt clean; integrated
  fmt/clippy `-D warnings`/workspace test + manual CI is the
  verdict, especially `iroh::endpoint::VarInt` and the
  `let (Ok(..), Ok(..)) else` stream-refusal path.
