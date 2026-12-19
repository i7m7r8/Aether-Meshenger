# QUIC transport tuning audit (iroh 1.7 / noq 1.7)

Date: 2026-12-19. Scope: every QUIC transport parameter the
endpoint ran with, against the real workload — mostly small
sealed frames, occasional unlimited-size file transfers,
lossy mobile / CGNAT paths, battery and metered data matter.
Owner directive: nothing capped for legitimate use; only
memory-safety bounds may remain, far above real use.

## Finding 1 (biggest): no transport config at all

`Node::bind` never called `.transport_config(...)`, so the
endpoint ran pure iroh/noq defaults, tuned for a generic
internet application. Defaults verified in the vendored
sources (`noq-proto-1.7.0` `TransportConfig::default`,
`iroh-1.7.0` `QuicTransportConfigBuilder::new` overrides).

## Finding 2 (biggest): fresh dial per send

`Node::send_to` / `send_to_fragmented` called
`endpoint.connect(...)` for every frame: a fresh QUIC
handshake and slow-start from a ~14 KiB initial window per
message/chunk, even though the protocol handler already
accepts many streams per connection. Fixed with a warm
connection pool (below).

## Parameter-by-parameter verdict

| Parameter | Default | Now | Why |
|---|---|---|---|
| Congestion control | Cubic | **BBR3** | Loss-reactive Cubic collapses on random mobile/CGNAT loss and fills bufferbloat queues; BBR3 models bottleneck bandwidth + RTT. Needs `noq-proto = "1.7"` named directly (already in tree as iroh's transport; iroh re-exports no config type for it). |
| `max_concurrent_bidi_streams` | 100 | **1024** | App layer admits 1024 streams/connection (`MAX_STREAMS_PER_CONNECTION`); the transport silently capped a busy peer at 100. Now they match. |
| `max_concurrent_uni_streams` | 100 | **0** | Protocol is bidirectional-only (`accept_bi` is the only accept path). Refuse uni at transport instead of buffering state no legitimate peer uses. |
| `stream_receive_window` | ~1.25 MiB | **4 MiB** | Default is sized 100 Mbps @ 100 ms; at 300 ms RTT it caps one file stream at ~33 Mbps. 4 MiB keeps >100 Mbps possible — flow control never throttles a phone. |
| `receive_window` | VarInt::MAX | **16 MiB** | Parallel streams (chunks + messages) share without starving; worst-case buffered memory per connection is bounded again (MAX was an unbounded-credit promise). |
| `send_window` | 10 MiB | **16 MiB** | Match receive window; a fast LAN peer never waits on us. |
| `max_idle_timeout` | 30 s | **60 s** | Rides out a brief network switch / doze wake without redial; dead peers still reaped in a minute. |
| `initial_rtt` | 333 ms | **150 ms** | Faster first-loss recovery on LAN/mobile; replaced by the estimator after the first ACK. |
| ACK frequency | ack every 2 pkts | **every 10 pkts / 25 ms** | ~5x less reverse-path ACK traffic on bulk upload (battery, metered uplink); small bursts still ACK within 25 ms. Ignored by peers without the extension. |
| `allow_spin` | true | **false** | Spin bit lets passive observers measure our RTT. A messenger gains nothing from broadcasting it. |
| `datagram_receive_buffer_size` | ~1.25 MiB | **None (disabled)** | The protocol never uses QUIC datagrams (relay "datagrams" are sealed frames on streams). Saves the per-connection buffer; incoming datagrams refused. |
| `datagram_send_buffer_size` | 1 MiB | **64 KiB** | Same reason; buffer only needs to exist. |
| `pad_to_mtu` | false | **false (explicit)** | Padding every packet to MTU would multiply mobile data/battery for small frames. Size hiding is app-layer (ratchet padding buckets, opt-in cover traffic), bounded there. |
| keep-alive heartbeat | 5 s (iroh) | kept | iroh NAT-traversal tuning; fighting it breaks hole-punch path maintenance. |
| path idle timeout | 15 s (iroh) | kept | Same. |
| initial/min MTU | 1200 + DPLPMTUD | kept | Discovery finds the real path MTU safely; raising the floor risks black-hole loss on VPN/CGNAT paths. |
| multipath paths / QNT addrs | 8 / 32 (iroh) | kept | Already generous. |
| GSO offload, persistent-congestion threshold, crypto buffer | on / 3 / 16 KiB | kept | Correct defaults. |

Implementation: `crates/aether-p2p/src/transport.rs`
(`aether_transport_config()`), wired into every bind mode
in `node.rs`. Constants carry the rationale; tests pin the
stream bound to the app layer and the window BDP math.

## Connection reuse pool

`Node` now keeps warm outbound connections by peer
(`MAX_POOLED_CONNECTIONS = 512`, memory-safety only — an
evicted peer redials, so it never caps legitimate use).
Checkout validates `close_reason()`; a stale pooled
connection that fails at stream-open is evicted and
redialed exactly once. Retry happens only before any byte
is written, so no frame can be delivered twice by this
layer. `send_to` and `send_to_fragmented` both ride the
pool; `pooled_connections()` is the diagnostic.

Effect: chat bursts and chunked transfers keep the
congestion window, RTT estimate and NAT path warm instead
of re-proving the path per frame. The dial gate still
applies to actual dials only, so pooled sends also stop
burning dial permits.

## Honest limits

- BBR3 vs Cubic is a reasoned choice for lossy phone
  paths, not a measured one: no two-phone throughput /
  latency A/B has been run. If a device test shows BBR3
  worse on the owner's networks, flipping back is one
  line in `transport.rs`.
- Larger windows raise worst-case buffered memory per
  connection (16 MiB receive credit). The app already
  reads frames up to 64 MiB and bounds inbound
  connections/streams, so this does not change the
  memory-safety class, but it is not free.
- Pooled connections hold NAT bindings open via iroh's
  5 s heartbeat while pooled. That is the price of warm
  paths; idle pooled connections die at the 60 s idle
  timeout / peer close and are pruned on next checkout.
  Battery impact needs the owner's device test.
- `connect()` / `connect_dht()` / `connect_by_id()` still
  dial fresh (callers own those connections); only the
  send paths pool.
- Compile/test: see the slice report — parallel-agent
  cargo lock contention decides whether local proof
  landed; integrated fmt/clippy `-D warnings`/workspace
  test + manual CI is the verdict either way. Push must
  include `transport.rs`, `node.rs`, `lib.rs`,
  `crates/aether-p2p/Cargo.toml` (new `noq-proto` edge;
  Cargo.lock refresh) and this doc.
