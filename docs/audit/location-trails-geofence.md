# Live-location trails + geofence arrival alerts

Innovation slice, 2026-12-19. No solo push; integrator owns
fmt/clippy/test + manual CI.

## Gap found

Live location sent exactly one point and then sat stale until
expiry: no periodic updates, no trail, no arrival alert, and
precision was all-or-nothing (exact GPS or manual paste).

## What shipped

- Core `crates/aether-messaging/src/location_trail.rs`:
  haversine/bearing/compass, `LocationTrail` (jitter-filtered
  distance, thinning + decimation so memory is bounded
  without capping the share), `Geofence`/`GeofenceWatch`
  (accuracy-confident inside/outside, two-reading confirm,
  exit hysteresis, manual points never prove anything),
  `SharePrecision` (Exact / Area ~500 m / City ~5 km sender-side
  grid snap with honestly inflated accuracy).
- Tracker (`location.rs`): `observe()` builds the trail and
  evaluates fences; stop/expiry destroys share + trail +
  fences + precision together. Trail/fence types have no
  `Serialize` impl — they cannot be persisted or transmitted
  by accident.
- App `location_trail_app.rs`: EN/BN trail/fence/alert text,
  arrival-alert panel wiring (fence centred on the panel
  coordinates, 250 m, Both crossings, replaces on re-arm),
  alert notification via `push::notify_geofence_alert`
  (same suppression rules as messages; fence label never in
  the notification), and the 30 s GPS update loop for our own
  shares (ends on stop/expiry/process death; failed fix sends
  nothing).
- Share handler applies the chosen precision before
  encryption; unknown picker code refuses instead of silently
  going exact. Manual shares stay one honest point.
- UI: live-location row gains trail + fence line; panel gains
  precision chips and arrival-alert set/clear with honest
  EN/BN notes. Strings in `strings.slint`.

## Privacy claims, exactly

- The trail exists only on devices that received the updates,
  in memory, for the life of the share. The sender never
  transmits history.
- The geofence exists only on the receiver's device. The
  sharer is not told it exists, where it is, or that it fired.
- Precision snapping happens before sending; the exact
  coordinate never leaves the sharer's device at Area/City.
- No false arrivals: boundary-straddling accuracy circles and
  manual points prove nothing; first proven side never alerts.

## Honest limits

- Map rendering is a schematic, not a street map: the
  trail map (below) draws the real received points on a
  grid with north-up orientation and a scale bar, but no
  roads — we have no tile source and will not fetch one.
- Arrival alerts evaluate only while the app process receives
  updates; there is no OS geofence registration, so a killed
  app does not alert. The 30 s update cadence also bounds
  alert latency.
- Panel fences are fixed 250 m / label "here"; core supports
  any radius ≥ 25 m, any label, Arrive/Leave/Both — a fence
  editor is a follow-up slice.
- City/Area precision makes geofence arrival unprovable by
  design (accuracy circle larger than the fence); the watch
  honestly stays Unknown rather than guessing.
- Compile/test not locally proven (parallel-agent build-lock
  contention); manual CI is the verdict. Two-phone proof owed:
  GPS share updates + trail growth, arrival alert fires once,
  precision snap visible as inflated accuracy, stop purges.

## Trail map rendering (offline tiles, honest)

Follow-up slice, 2026-12-19. No solo push.

- Core `trail_map_projection` (`location_trail.rs`):
  local tangent-plane projection, north-up, uniform scale
  at the viewport aspect (never stretched), antimeridian
  unwrapping, frames every trail point and the whole
  geofence circle, ~120 m minimum frame, round scale bar
  (1/2/5 steps, at most a third of the width).
- App `trail_map_render` (`location_trail_app.rs`):
  640x320 RGBA raster rendered on-device — grid, dashed
  geofence circles, current accuracy disc (manual points
  draw none), trail polyline through every kept point,
  start ring, current marker with heading tick, north
  arrow, scale bar. Transparent background for both
  themes. Wired into the live-location row (`map` /
  `has-map` / `map-note` on `LiveLocationItem`), with the
  trail text summary kept as the accessible description.
- **No tiles, ever, by design:** fetching street tiles
  for a live position would send that position (as tile
  coordinates) to a tile server — the exact leak this app
  exists to avoid — and no offline tile pack is bundled.
  The caption says so in EN+BN ("Schematic trail — no
  street-map tiles are downloaded, so this location is
  never sent to a map server. North up · scale bar … ·
  ○ start ● now"). Roads are never drawn, because we do
  not know where they are; the grid is honestly empty.
- Verification: core projection tests 2/2 pass in a
  standalone rustc harness (framing, uniform aspect,
  fence circle framed, north-up, scale bar, empty/bad
  aspect refused, antimeridian stays local, single point
  centred); full `location_trail` suite 9/9 in the same
  harness. App renderer test written (cobalt trail +
  amber fence rasterised, EN/BN honest caption, empty
  trail renders nothing). Integrated compile/test not
  locally proven (parallel-agent contention; the tree was
  mid offline-removal with `queue.rs` absent); manual CI
  is the verdict, especially Slint generation for the new
  `LiveLocationItem` fields. Two-phone proof owed: trail
  map grows with updates, fence circle + scale bar match
  the ground, dark theme legible.
