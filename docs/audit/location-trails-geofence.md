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

## Geofence editor (radius / label / trigger)

Follow-up slice, 2026-12-19. No solo push.

- The panel previously armed a fixed fence: label
  "here"/"এখানে", 250 m, trigger Both. The core already
  supported any label, any radius >= 25 m (no upper cap),
  and Arrive/Leave/Both — only the editor was missing.
- Panel editor (`app.slint` + `strings.slint`, EN+BN):
  place-label field ("this device only"), radius chips
  50 m / 100 m / 250 m / 500 m / 1 km / 5 km plus a custom
  metres field that overrides the chip when non-empty,
  and Arrive / Leave / Both trigger chips. All 44 px,
  accessible button role + checked state + labels.
  Editor values live in panel properties, so reopening the
  panel shows the last fence and re-arming edits it
  (one fence per share, replaced not stacked).
- App (`location_trail_app.rs`): pure
  `parse_geofence_editor` — empty label falls back to
  "here", custom radius must parse and meet the 25 m GPS
  minimum, unknown trigger code refused; errors are
  EN/BN status text and arm nothing. The fence is
  validated before any share is touched, so a bad edit
  never clears a working alert. Success status and the
  row's fence line now state label · radius · trigger.
- Privacy unchanged: label/radius/trigger exist only in
  the receiver's in-memory tracker, never serialised or
  sent; the sharer still learns nothing.
- Verification: editor logic passes a standalone rustc
  harness (defaults preserve old behaviour, custom
  override, 50 km radius admitted — no upper cap,
  unparseable/sub-minimum/unknown-trigger refused);
  unit test `geofence_editor_parses_label_radius_trigger`
  written; rustfmt edition-2024 clean; Slint brace
  balance 0, missing `S.*` keys 0. Integrated
  compile/test not locally proven (240 s build-directory
  lock, parallel contention) — manual CI is the verdict,
  especially Slint generation for `geofence-label` /
  `geofence-radius-m` / `geofence-radius-custom` /
  `geofence-trigger`. Two-phone proof owed: custom
  label/radius/leave-only fence fires only on leaving,
  row shows the edited values, BN rendering at 360 px.

## Multiple geofences per share

Follow-up slice, 2026-12-19. No solo push.

- Gap: core already held `Vec<GeofenceWatch>` per share and
  the map/row already rendered every fence, but the panel
  cleared before adding — one fence per share in practice.
- Core (`location.rs`): `add_geofence` appends with no cap
  and returns `false` for an exact duplicate (same label,
  centre, radius, trigger) instead of stacking a double
  alert; new `remove_geofence(share, fence_id)` removes one
  fence leaving the others watching. Clear-all unchanged.
- App (`location_trail_app.rs`): Add arms the fence on every
  incoming share without touching existing fences; status
  reports the total watching (or that the exact alert is
  already on). New `refresh_geofence_items` feeds the panel
  list (label, peer, side, radius, trigger) on the same
  cadence as live locations; `on_remove_arrival_alert`
  removes one fence by local id.
- UI (`app.slint`/`strings.slint`, EN+BN): "Add alert for
  this place", armed-alert list with per-fence 44 px Remove,
  "Clear all", note states adding never removes others.
  Privacy unchanged: fences exist only in the receiver's
  in-memory tracker, never serialised or sent.
- Tests written: core
  `multiple_geofences_per_share_alert_and_remove_independently`
  (Home arrive + Office leave fire from the same points,
  third fence coexists, duplicate refused, single remove,
  clear-all) and app `fence_text` multi-fence EN/BN.
- Verification: rustfmt edition-2024 clean on touched Rust
  files; Slint brace/paren balance 0, missing `S.*` keys 0.
  Integrated compile/test not locally proven — cargo test
  blocked 200 s on package-cache/build-directory lock
  (parallel contention), no compiler output; manual CI is
  the verdict, especially Slint generation for
  `GeofenceItem`/`geofence-items`/`remove-arrival-alert`.
  Two-phone proof owed: Home + Office on one share both
  alert, removing one leaves the other, BN list at 360 px.

## Encrypted receiver-only persistence

Follow-up slice, 2026-12-19. No solo push.

- Gap: fences lived only in the in-memory tracker, so an app
  restart or a new share silently dropped every arrival
  alert the user had set.
- App (`location_trail_app.rs`): `GeofenceBook` of
  `SavedGeofence` DTOs in the encrypted store (`app_state`
  key `geofence_book`, AEAD at rest — never a plaintext side
  file), keyed conversation+peer with a stable fence id.
  Core `Geofence` still has no `Serialize` impl, so a fence
  cannot ride a frame by accident; only this module writes
  the DTO, only to the encrypted store, never on the wire.
- Add saves for live incoming peers, or for every other chat
  member when no share is live yet (the fence waits);
  exact duplicates are not stacked; unlimited count.
  Remove deletes the saved entry first (so it cannot
  reattach) then the live watch; Clear-all clears the
  conversation's saved fences too. Panel lists saved fences
  with no live share as "saved — waiting for their next
  share" EN/BN, still removable.
- Reattach: incoming-share handler (`lib.rs`) calls
  `attach_saved_geofences` on a share's first point, before
  `observe`, so the first proven side still never alerts.
  Entries re-validate on load (centre/radius/trigger);
  corrupted or duplicate entries are dropped, never armed.
  Fence contents are never logged.
- Privacy unchanged where it matters: the sharer is still
  not told a fence exists, where it is, or that it fired;
  the trail remains in-memory only and dies with the share.
  Honest change: the fence itself now persists on the
  receiver's device (encrypted) until the user removes it.
- Tests written: book add/dedupe/remove/clear/per-peer
  lookup, invalid-entry sanitising, DTO round-trip keeping
  the stable id. Integrated compile/test verdict is the
  integrator's fmt/clippy/test + manual CI (parallel build
  contention). Two-phone proof owed: set alert, restart app,
  peer shares again, arrival fires; remove saved alert,
  next share does not alert.

## Opt-in encrypted trail persistence

Follow-up slice, 2026-12-19. No solo push.

- Default **off**: with no `location_trail_book` in the
  encrypted `app_state`, nothing is written and trails stay
  memory-only exactly as before. The location panel gains
  an Off/On chip pair with an EN/BN honesty note (encrypted
  on this device, sharer not told, off deletes everything,
  saved trails ride an encrypted backup).
- When on, each observed point (incoming share, our own
  share start, our 30 s GPS updates) snapshots the share's
  kept points through an app-local DTO (`SavedTrail`) into
  the AEAD-encrypted store — core `TrailPoint` still has no
  `Serialize` impl and nothing is sent to the sharer.
  Unchanged kept points skip the write, so thinned-only
  updates do not rewrite the book every 30 s.
- A still-live share reappearing after an app restart
  reattaches its saved trail (`restore_saved_trail` →
  tracker `seed_trail`, never over a live trail) before the
  new point is observed, so the trail continues.
- Saved trails list in the panel for the open chat, newest
  first, each with schematic map, points/distance detail,
  and its own Remove; Delete-all keeps the opt-in state.
  Turning saving **off deletes every saved trail** in the
  same write; a disabled book found holding trails is
  purged on load. Unlimited saved trails/points (thinning
  already bounded kept points); kept until deleted.
- Core `LocationTrail::restore` re-validates every point
  (range, accuracy, source/accuracy agreement, time order)
  and refuses the whole restore on any bad point, so a
  corrupted/hand-edited book entry is dropped, never drawn.
- Honest limits: snapshot is of kept points only (thinned
  jitter is not stored); a share that ended while the app
  was dead stays a saved row, it does not resurrect as a
  live share; anyone with the unlocked store/backup can
  read saved trails — that is what the opt-in means.
  Compile/test verdict is integrated fmt/clippy/test + CI;
  two-phone proof owed: enable, receive trail, kill app,
  reopen while share live (trail continues), disable
  (rows gone), saved map renders EN/BN at 360 px.

## GPX export (privacy-first)

Follow-up slice, 2026-12-19. No solo push.

- Gap: a trail could be viewed (schematic map) or saved
  encrypted, but never taken to another mapping app; a
  naive GPX dump would have exported exact coordinates,
  times, and identifiers in plaintext.
- Core (`location_trail.rs`): `write_gpx` streams GPX 1.1
  (one point at a time, unlimited trail) under
  `GpxExportOptions`. **Defaults are the private ones**:
  area ~500 m grid snap (same grid as sender-side share
  precision), no timestamps, both ends trimmed 250 m so
  home/work endpoints are cut. Exact coordinates, times
  (UTC, second precision), city snap, keep-ends, and 1 km
  trim are explicit choices. Segments split on >5 minute
  gaps; snapped duplicates without times are dropped (they
  would reveal how long the sharer stayed). Validation and
  trimming happen before the first byte — empty,
  trimmed-away, and invalid exports write nothing and are
  honest errors, never an empty "success" file.
- The file carries **no** peer/conversation/share id, no
  name, no geofence (fences never export), no accuracy or
  source, no bounds, and no export-time metadata; the
  generic file name is `aether-location-trail.gpx`.
- App (`location_trail_app.rs` + panel UI EN/BN): GPX
  section with precision / times / trim chips (private
  defaults preselected) and an honesty note (GPX is not
  encrypted; exact/times reveal route and routine; export
  someone else's trail only with their consent). Save /
  Share per live share and per saved trail, verified to
  belong to the open chat; status reports points written /
  omitted plus the privacy summary. Plaintext scratch in
  app-private `trail-exports/` is deleted after a
  shared-storage save or any failure, and pruned at the
  next export after a share (the receiving app must read
  it first).
- Tests written: core private defaults (trim/snap/no
  times/no metadata, counts add up), exact+times opt-in
  with segment split and RFC 3339 conversion, refusals
  write nothing; app option parsing/summary EN/BN.
- Honest limits: once saved/shared, the GPX is plaintext
  outside Aether's control — that is what export means,
  and the note says so. A trail whose share ended and was
  never saved cannot be exported (it no longer exists).
  Integrated compile/test verdict is the integrator's
  fmt/clippy/test + manual CI (parallel build contention);
  two-phone proof owed: default GPX opens in a mapping
  app with trimmed area points and no times, exact+times
  matches the route, BN panel at 360 px.

## GPX import

Follow-up slice, 2026-12-19. No solo push.

- Gap: GPX export existed, but a trail from another
  mapping app (or our own export) could not come back in.
- Core (`location_trail.rs`): `read_gpx` streams a GPX
  1.0/1.1 document through a bounded tokenizer — no
  DOCTYPE/ENTITY (refused outright, so no XXE or
  entity-expansion surface), no external fetches, tag/text
  buffers capped, namespace prefixes tolerated by local
  name, CDATA/comments handled. Track points win, then
  route points, then waypoints. Points are unlimited;
  the kept trail thins like a live one (10 m / 60 s)
  while distance accumulates from every point **within**
  its segment, so a segment jump never invents travel
  and a waypoint-only file imports with zero distance.
  Invalid-coordinate points are skipped and counted.
  RFC 3339 times (offsets, fractional seconds, calendar
  validation) are honoured; missing times are filled
  with the import time for ordering only and reported
  honestly (`has_timestamps`). Imported points carry
  manual/unknown accuracy, so they can never fire a
  geofence. The track/metadata name is sanitised for
  local display only.
- App (`location_trail_app.rs` + panel UI EN/BN): "Import
  GPX trail" in the location panel opens the native file
  picker (no extension filter; contents validated
  strictly), streams the parse on a worker thread, and
  saves the trail encrypted into the open chat's saved
  trails with its schematic map, Remove, and GPX
  re-export. Importing is the opt-in: it turns trail
  saving on (panel note + status say so; turning saving
  off deletes it like every saved trail). The file is
  only read on-device — never uploaded, never sent to
  the chat; cancelling changes nothing. Status reports
  name, points, distance, segments, skipped points, and
  whether times came from the file — never coordinates.
- Tests: core export→import round-trip, foreign file
  (namespaces/entities/offset times/elevation/two
  segments/invalid point/stray waypoint), route and
  waypoint fallbacks, XXE/non-GPX/empty refusals,
  calendar validation — standalone harness 16/16 for the
  whole `location_trail` suite (parallel cargo lock
  contention). App test: imported row saves, opt-in
  semantics, EN/BN status/error text.
- Honest limits: elevation is reported in stats but not
  drawn (no elevation profile yet); segment endpoints
  mid-file may thin out of the drawn line (distance
  still counts every point); integrated compile/test is
  the integrator's fmt/clippy/test + manual CI. Device
  proof owed: pick a real GPX from a mapping app, map
  renders in the saved list EN/BN at 360 px, re-export
  round-trips, cancel is silent.

## Elevation profile

Follow-up slice, 2026-12-19. No solo push. Supersedes the
"elevation reported but not drawn" limit above.

- Source of height, end to end: `GpsFixHelper.java` returns
  `Location.getAltitude()` as a fifth double (NaN when
  `hasAltitude()` is false); `android.rs` decodes 4- or
  5-element arrays and attaches it via
  `LocationFix::with_elevation` (manual fixes and
  NaN/implausible readings drop to unknown, never 0 m).
  `LiveLocationShare.elevation_m` rides the existing
  ratchet-encrypted frame as an optional field — omitted
  when unknown, absent in old payloads (decodes unknown),
  implausible or manual-claimed values dropped on decode,
  so old peers interoperate both ways. Snapped precision
  (neighbourhood/city) drops elevation sender-side, and
  GPX export writes `<ele>` only at exact precision:
  height can name a floor even when the horizontal
  position is a neighbourhood. GPX import now keeps the
  file's `<ele>` on the kept points (implausible dropped).
- Core (`location_trail.rs::elevation_profile`): samples
  are (cumulative kept-trail distance, elevation) from
  points that carried a height only — no interpolation,
  no DEM/tile lookup (that would send the position to a
  server). Gain/loss uses a 3 m hysteresis so standing
  GPS vertical jitter does not accumulate; steepest
  grade needs a ≥20 m run. Fewer than two heights returns
  `None`: nothing renders rather than a flat sea-level
  line. Coverage counts (points with height / total) are
  part of the profile and the caption.
- App: profile strip (640×160 raster, soft fill, amber
  highest / grey lowest / cobalt current) under the map
  on live rows and saved/imported rows, caption EN+BN
  with gain/loss, range, current height, steepest grade,
  coverage, and "GPS/GPX height, approximate" honesty.
  Saved-trail DTO carries elevation (`serde(default)`, old
  books decode unknown).
- Tests: core hysteresis/coverage/grade + no-height and
  one-height refusals, GPX ele round-trip exact-only,
  snapped-precision drop; wire round-trip, old-payload
  decode, forged-height drop, manual/NaN refusal; app
  render refusal + EN/BN captions. Integrated
  compile/test is the integrator's fmt/clippy/test +
  manual CI (parallel cargo lock contention).
- Honest limits: phone GPS altitude is approximate
  (ellipsoid vs sea level varies by device, vertical
  error is metres); network-provider fixes rarely carry
  altitude; imported profile rests on kept (thinned)
  points, so a thinned-out summit can understate the
  max. Device proof owed: two-phone share walking a
  slope (profile grows, gain sane), GPX with ele imported
  shows profile, neighbourhood-precision share shows no
  profile on the receiver, BN at 360 px.

## Location accuracy audit

Follow-up slice, 2026-12-19. No solo push. Every place a
stated accuracy could understate the real error was audited
end to end (Java helper → JNI → core → UI → geofence):

- **Snap accuracy is a sum, not a max**
  (`SharePrecision::apply`): the snapped point can be half a
  grid diagonal from the measured point and the true
  position a full accuracy radius beyond that, so the stated
  radius is now fix accuracy + half diagonal. The old
  `max()` understated it by up to the fix accuracy.
- **Geofence proof radius is 2x stated accuracy**
  (`GeofenceWatch::evaluate`): Android accuracy is a
  68%-confidence radius, so treating it as a hard bound
  "proved" arrival about one time in three while the sharer
  was still outside. 2x is ~99% for a 2-D Gaussian fix; the
  two-reading confirm and hysteresis are unchanged.
- **Stated accuracy rounds up everywhere**: share label
  (`source_accuracy_text`), the "Use my location" status,
  and the SOS integer on the wire all ceil instead of
  round/format-truncate (12.4 m no longer prints ±12 m,
  0.4 m never prints ±0 m). SOS also refuses a zero
  accuracy (a perfect position does not exist).
- **Speed/heading need movement beyond combined accuracy**
  (`current_speed_mps`, `heading_deg`): a segment inside
  the two fixes' accuracy radii is jitter, not motion, and
  no longer invents a speed or a heading tick.
- **Java helper picks the best fix, not the first**
  (`GpsFixHelper`): live fixes keep the most accurate per
  provider and the wait ends early only on GPS ≤ 20 m (the
  first GPS fix is often hundreds of metres while the
  receiver converges); at timeout the more accurate
  provider wins, GPS preferred unless network is over twice
  as accurate. Unusable live fixes (no accuracy, mock,
  out-of-range) no longer end the wait or poison a good
  network fix beside them — Rust previously rejected the
  whole result. Mock locations are refused outright.
- **Staleness is bounded on a monotonic clock**: last-known
  fixes age via `elapsedRealtimeNanos` (wall-clock changes
  or future timestamps previously made an ancient fix look
  fresh) and the limit drops 120 s → 30 s, matching the
  30 s share-update cadence. In the app, a fetched fix
  waiting in the panel expires after 120 s: sharing then
  refuses with "that GPS fix is stale" instead of sending
  an old position under its original accuracy, or silently
  downgrading it to manual.
- Tests: snap sum asserted, centre point at 1x-but-not-2x
  proof radius proves nothing, speed/heading jitter
  refusal, label ceil. Java has no unit harness here;
  integrated compile/test + manual CI is the verdict
  (parallel build contention). The Java helper does
  compile warning-free (`-Xlint:all`) against the local
  SDK 36 android.jar, using `isMock()` on API 31+ with the
  deprecated fallback suppressed below that.
  Two-phone proof owed: indoor first fix no longer shares
  at hundreds of metres when a better fix follows, stale
  panel fix refuses, arrival alert still fires on a real
  approach, mock-location app cannot fake a GPS share.
