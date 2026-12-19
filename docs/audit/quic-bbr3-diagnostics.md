# QUIC BBR3 diagnostics UI

Date: 2026-12-19. BBR3 was already the congestion
controller (`crates/aether-p2p/src/transport.rs`, see
quic-transport-tuning.md) but nothing surfaced what it
reports — the user could not see RTT, window, bandwidth
estimate, pacing or loss for live connections.

## What was added

- `aether_p2p::QuicDiagnostics` (transport.rs): snapshot
  struct + honest `loss_permille()` (`None` before any
  send, never a fake 0%).
- `Node::quic_diagnostics()`: aggregates the warm pooled
  outbound connections — selected-path count split
  direct/relay, best/worst RTT, summed congestion window,
  best BBR3 bottleneck-bandwidth estimate
  (`PathStats::bandwidth_estimate`), summed BBR3 pacing
  rate (`congestion_state(path).metrics().pacing_rate`),
  minimum path MTU, congestion events, and packet/byte
  sent+lost totals (`Connection::stats()`). Inbound
  connections and in-flight dials are counted.
- App wiring: the node task (which owns the live
  connections) refreshes `AppState::quic_diagnostics` on
  every housekeeping pass; `quic_diagnostics_app::refresh`
  formats EN/BN text during the node-pill refresh.
- UI: "QUIC · BBR3 diagnostics" section in the connection
  constellation overlay (node pill), with an honest note.

## Honest scope

- Per-path figures cover pooled outbound connections only.
  Inbound connections are counted, but the protocol handler
  does not retain their `Connection` handles, so no
  RTT/window is invented for them.
- No live pooled connection → the section says so and
  shows only inbound/dialling counts; figures appear after
  the first message or file. Missing figures are omitted,
  never shown as zero.
- Bandwidth/pacing are BBR3's own estimates, labelled as
  such ("up to"), not measured throughput claims.
- Snapshot freshness is the housekeeping cadence; it is a
  diagnostics view, not a real-time graph. No history is
  recorded or transmitted.

## Verification

- Unit tests: loss honesty + live EN/BN summary + unit
  scaling (`quic_diagnostics_app`), diagnostics loss
  (`transport.rs`).
- Integrated fmt/clippy/workspace test + Slint generation
  (`set_quic_diagnostics_summary`) is the integrator's
  pass; device proof is opening the constellation overlay
  during/after a file transfer and seeing RTT/window/
  bandwidth move.
