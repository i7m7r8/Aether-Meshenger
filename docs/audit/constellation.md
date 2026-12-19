# Connection constellation (UI innovation)

Node pill tap now opens a star map instead of jumping straight
to Settings (Settings button inside the overlay keeps that path).

- Centre star: you. Orbit rings: nearby (inner), DHT reach
  (outer, accent only when node state is really `ready`).
- Stars: peers really seen on the nearby network (`lan-peers`
  model), max 8 plotted; overflow is stated in the summary,
  never silently dropped.
- DHT peers are **not** plotted: their position is unknown and
  no fake position is shown. The note in the overlay says so
  in EN + BN.
- Accessible: summary line is the screen-reader text for the
  map; each star carries the peer name; close/settings are
  labelled buttons; static (no animation, reduced-motion safe).
- Summary logic: `crates/aether-app/src/constellation_app.rs`
  (unit-tested standalone); wired in `refresh_node_pill`.
