# Collaborative canvas / shared whiteboard

Innovation slice: one drawing board per conversation (1:1, group,
channel, Saved Messages), opened from the chat ⋯ menu. Signal has
no shared canvas; Jami has no group whiteboard.

## How it works

- Core CRDT in `crates/aether-messaging/src/whiteboard.rs`:
  strokes are random-id, author-bound, epoch-tagged, and arrive in
  numbered point segments (256 points per frame — a transport
  chunk size, not a feature limit; stroke length, stroke count
  and board count are unlimited).
- Erase records a tombstone, so late segments cannot resurrect a
  removed stroke. Only the author may erase their stroke; undo
  erases your own most recent stroke.
- Clear bumps the epoch: pre-clear strokes drop whenever they
  arrive, post-clear strokes survive, concurrent clears converge
  on the higher epoch. UI clear is two-tap confirm.
- Opening the board sends a sync request; any member answers
  with the full board as bounded snapshot chunks
  (`SnapshotChunk`, 2048 points / 512 tombstones per frame,
  strokes split at segment boundaries, tombstone chunks first)
  to the requester only, sent sequentially on a background
  thread. Merge is union of strokes + tombstones at the
  highest epoch — idempotent and commutative, chunks merge
  independently in any order, so a board of any size syncs
  (unlimited: bigger board, more chunks, never one oversized
  frame) and an offline member converges on next open. The
  legacy whole-board `Snapshot` op still merges for older
  builds.
- Snapshot wire bug fixed with the text tool: `CanvasOp` is
  an internally-tagged enum, so serde buffers its content
  and the integer keys of stroke segment maps arrived as
  strings and failed to parse — snapshot answers were
  dropped as bad frames on receipt. Segment/text-piece
  maps now deserialise string keys explicitly
  (`de_u32_map`); the wire format is unchanged.
- Wire: ratchet-encrypted custom frames (kind `whiteboard`)
  fanned out over each member's 1:1 ratchet, same path as poll
  votes. Claimed author must equal the authenticated sender and
  be a conversation member; snapshots are validated stroke by
  stroke. Capability `whiteboard` advertised for negotiation.
- Storage: encrypted store `app_state` key `whiteboard_book`.
- UI: full-screen Signal-neutral overlay, live preview path,
  6 colours, 3 pen widths, undo, clear-for-everyone, EN+BN,
  accessible labels, normalised 0..10000 coordinates so the
  board renders identically on phone and desktop.
- Text tool: Pen/Text toggle in the overlay. Type a label,
  tap the board to place it (colour chips + 3 text sizes
  shared with the pen row). A label is a first-class CRDT
  item (`CanvasText` + `TextPiece` ops): author-bound,
  epoch-tagged, content in numbered 1024-char pieces
  (transport chunk, not a limit — any length, Bengali/emoji
  split on character boundaries), erased by the same
  tombstone op (undo covers strokes and texts as one stack,
  author-only), dropped by clear/epoch, and carried in
  snapshot chunks (4096 chars per chunk, split at piece
  boundaries) so offline members converge with text too.
  Control/bidi-override characters are refused (ZWJ/ZWNJ
  kept for Bengali); empty labels never send. Capability
  `whiteboard_text` advertised. Old saved boards and old
  snapshot frames without a `texts` field still load/merge
  (`#[serde(default)]`). SVG export carries labels as
  escaped `<text>`/`<tspan>`; PNG export has no font engine
  (no bundled font), so labels are absent from PNG — stated
  here, not faked.
- Image export (`crates/aether-app/src/whiteboard_export_app.rs`):
  explicit Save PNG / Share image / Save SVG row in the
  overlay. PNG is a 2048×2048 anti-aliased render on white
  paper (near-black pen stays visible in either theme); SVG
  is the exact vector board (normalised units = viewBox).
  Rendering is on-device on a background thread; Android
  Save copies to `Download/aether/` via MediaStore and
  Share uses the system share sheet, desktop names the
  saved path in the status line. The file name carries only
  a timestamp and the PNG has no metadata chunks — no
  conversation/member identifiers leave with the image.
  An empty board exports nothing and says so (EN+BN).

- Shapes tool: fourth overlay tool (Pen/Text/Move/Shapes).
  Line, rectangle, ellipse, arrow and triangle, dragged
  corner-to-corner with a live outline preview (nothing is
  sent until pointer-up; cancel/tap-with-no-drag places
  nothing and says so EN+BN), colour/width chips shared
  with the pen, and a Filled toggle painting closed
  shapes. A shape is a first-class CRDT item
  (`CanvasShape` + one-frame `Shape` op): author-bound,
  epoch-tagged, degenerate/off-board geometry refused,
  erased by the same tombstone op (undo covers strokes,
  texts and shapes as one stack, author-only), dropped by
  clear/epoch, and carried in snapshot chunks (256 shapes
  per chunk) so offline members converge with shapes too;
  shape count is unlimited. Ellipse renders as a 48-gon
  from the same outline points on screen, PNG (scanline
  fill + outline stamps) and SVG (`fill` on the path), so
  every member and export shows the identical shape.
  Capability `whiteboard_shapes` advertised; old saved
  boards and old snapshot frames without a `shapes` field
  still load/merge (`#[serde(default)]`), while older
  builds drop the unknown `Shape` op and ignore shapes in
  snapshot chunks (they converge on strokes/texts only).
- Image insert: "Add image" button in the overlay picks
  a PNG/JPEG/GIF/WebP photo and places it centred on the
  board (fit 60%×60%, aspect preserved, EXIF orientation
  honoured) as the backdrop layer — strokes, shapes and
  labels draw over it, so a photo can be annotated
  together. An image is a first-class CRDT item
  (`CanvasImage` + `ImagePiece` ops): author-bound,
  epoch-tagged, bytes in numbered 24 KiB base64 pieces
  (transport chunk, not a limit — any file size is more
  pieces, sent sequentially in the background), every
  piece declaring the whole-file BLAKE3 digest. Members
  render the picture only once every piece is present
  and digest + format magic verify; until then a
  labelled placeholder shows received progress, and a
  tampered/corrupt piece means it never renders (author
  erases and re-inserts). Erase tombstone, clear/epoch,
  undo (one stack over strokes/texts/shapes/images) and
  snapshot chunks (32 KiB of base64 per chunk, split at
  piece boundaries, incomplete images sync their pieces
  so any peer heals a member who missed some) all apply;
  the sender's `verified` flag is never trusted on
  merge. Metadata stripping is mandatory and
  fail-closed at insert (a board image persists on every
  member's device, so EXIF/GPS must never ride along;
  the strip setting does not apply here), the file must
  decode before anything is sent, and export re-strips
  embedded bytes fail-closed so a peer-supplied image
  cannot make an export leak EXIF. Move tool grabs your
  own image by its interior (labels/shapes on top win
  ties), drag previews locally, one `ImageTransform` op
  on pointer-up, Smaller/Bigger scale about the centre;
  author-only, LWW with pending-transform hold, same as
  shapes. SVG export embeds verified images as data
  URIs under the drawing; PNG export composites the
  decoded first frame (bilinear, alpha, orientation)
  under the drawing. Capability `whiteboard_image`
  advertised; old saved boards/snapshot frames without
  an `images` field still load/merge
  (`#[serde(default)]`), older builds drop the unknown
  ops and converge on strokes/texts/shapes only.
- SVG import (`crates/aether-app/src/whiteboard_import_app.rs`):
  Import SVG button in the overlay opens the native picker
  (`.svg` filter); the picked drawing's strokes join the board
  as the importer's own strokes and fan out like hand-drawn
  ones (undo/clear apply). Hand-rolled safe-subset parser, no
  XML/SVG engine in the APK: `path` (all commands, curves/arcs
  flattened adaptively), line/polyline/polygon/rect (rounded
  corners)/circle/ellipse, nested `g`/`svg`, transforms,
  inherited stroke/fill/width/opacity from attributes and
  `style`, hex/`rgb()`/named colours, `viewBox`
  aspect-preserving fit. Filled shapes import as outlines in
  their fill colour; our own export's white paper rect is
  recognised, so export → import round-trips. `script`,
  `image`, `use`, `text`, CSS blocks and unknown elements are
  never executed/fetched/rendered — skipped and counted in the
  status line (EN+BN). `DOCTYPE`/`ENTITY` refused outright;
  only predefined/numeric entities decode. Read bounded while
  reading (64 MiB anti-DoS bound, refused whole, never
  half-imported); flattened points safety-bounded likewise.

## Honest limits

- SVG import subset: no text rendering, no gradients/patterns
  (`url(...)` paint falls back to inherited/default), no CSS
  class selectors or `style` blocks, no `<use>` resolution, no
  raster images. Unsupported content is counted in the status
  line, never silently dropped; a file with nothing drawable
  is refused with a localised reason.

- No server queue for canvas ops: a stroke drawn while a member
  is offline reaches them via snapshot merge when either side
  next opens the board (stated in the UI note). It is not
  store-and-forward delivered like a message.
- Snapshot answers are chunked (see above); there is no board
  size bound. A chunk lost in transit is healed by the next
  sync request on board open — merge never waits for the whole
  set, and index/total are progress diagnostics only.
- Erase tombstones are kept until the next clear; a board that
  is never cleared keeps one UUID per erased stroke.
- No per-item colour change after placement (erase +
  re-place instead); labels, shapes and images
  move/resize with the Move tool (below). Inserted
  images render as the backdrop layer regardless of
  insert time (strokes always draw over them — there is
  no z-order control), animated GIF/WebP show their
  first frame on the board and in PNG export (bytes are
  kept whole, so SVG export still animates), and
  HEIC/TIFF/SVG-as-image are refused at insert (no
  on-device decoder / stripper path) rather than
  silently transcoded. An image whose pieces have not
  all arrived is omitted from exports. Insert reads the
  picked file into memory once (like an image
  attachment send) before chunking; decode verification
  allocation is bounded at 256 MiB as anti-DoS safety,
  which is not a file-size cap. Text labels
  render with the device font, so exact glyph shapes vary
  by phone; position/size/colour/content converge exactly.
  PNG export omits text labels (no font rasteriser); SVG
  export includes them.
- Export is a snapshot of this device's current board: a
  stroke still in flight from another member is not in the
  image until it arrives (same convergence rule as the
  overlay itself).
- Device proof owed: two/three-phone live drawing, offline
  member catch-up on open, clear while a stroke is in flight,
  undo (stroke, text and shape), text placement and
  shape drag (each kind, filled on/off) in BN + EN, 360px layout, PNG save to Downloads + share sheet +
  SVG open in another app, SVG import (own export round-trip
  and a foreign editor's file) reaching the other phone.
- Label move/resize: third overlay tool (Pen/Text/Move).
  Dragging your own label previews locally and fans one
  `TextTransform` op out on pointer-up (no frame spam);
  Smaller/Bigger buttons step the selected (or most
  recent own) label by 5/4 / 4/5 within the physical
  size bounds. Author-only, same rule as erase. Core is
  last-writer-wins by `transform_millis` with a
  deterministic (position, size) tie-break, so concurrent
  transforms converge in any delivery order; a transform
  arriving before its label's pieces is held in
  `pending_transforms` (author re-checked on landing)
  and snapshot merge carries geometry without rewinding
  a newer transform. Capability `whiteboard_text_transform`
  advertised; old boards/snapshots without
  `transform_millis`/`pending_transforms` still load
  (`#[serde(default)]`), and older builds ignore the new
  op kind as an unknown whiteboard op variant only if
  their parser tolerates it — in practice they drop the
  frame and converge via snapshot on next open.

- Shape move/resize: the Move tool also grabs your own
  shapes — a filled shape by its interior, an unfilled
  one by its outline (hit distance to the same outline
  polylines every renderer uses; a label on top wins a
  tie). Dragging previews locally (geometry clamped so
  the whole shape stays on the board, size/direction
  preserved) and fans one `ShapeTransform` op out on
  pointer-up; Smaller/Bigger scale the selected shape
  about its centre by 5/4 / 4/5 (board-clamped,
  degenerate steps send nothing). Placing a shape
  selects it, so resize works immediately. Author-only,
  same rule as erase; kind/colour/width/filled never
  change in a transform. Core is last-writer-wins by
  `transform_millis` with a deterministic (start, end)
  tie-break; a transform arriving before its shape is
  held in `pending_shape_transforms` (author and
  closed-shape geometry re-checked on landing, so a
  foreign/degenerate pending transform never applies),
  duplicate placement never rewinds moved geometry, and
  snapshot merge carries shape geometry without
  rewinding a newer transform. Capability
  `whiteboard_shape_transform` advertised; old
  boards/snapshots without
  `transform_millis`/`pending_shape_transforms` still
  load (`#[serde(default)]`), older builds drop the
  unknown op and converge via snapshot on next open.
  Selected shape renders with a translucent halo.
  Device proof owed: two-phone shape drag + resize
  (filled/unfilled grab, label-over-shape tie), BN+EN.
- Image insert device proof owed: two-phone photo
  insert (small + multi-MB), placeholder progress on the
  receiving phone, annotate over the photo, move/resize
  + undo + clear, offline member converging via
  snapshot, EXIF/GPS photo arriving stripped, rotated
  phone photo upright, GIF/WebP first frame, PNG/SVG
  export with the photo under the drawing, BN+EN 360px.
- Z-order layers: paint order is now one unified list
  (`CanvasBoard::ordered_items`, back to front) across
  images, strokes, shapes and texts — screen, PNG and SVG
  all render that order. Items never re-layered keep the
  legacy order (images behind strokes/shapes interleaved
  by placed time behind texts), so old boards render
  unchanged. The Move tool's Bring to front / Forward /
  Backward / Send to back buttons (EN+BN) re-layer the
  selected own label/shape/image with one `ZOrder` op
  carrying a fractional key chosen between the new
  neighbours; per-item last-writer-wins by `z_millis`
  (key tie-break), so concurrent moves of different
  items both apply and every member sorts identically
  (key, placed time, id). Author-only like erase/move;
  a layer arriving before its item is held and applies
  on landing only from the item's author (a planted
  foreign layer is inert); snapshot chunks carry layers
  (256/chunk) after the items; erase/clear drop them.
  Key length is frame-bounded (128 elements, anti-DoS);
  front/back renormalise to a short key, so the bound
  never blocks re-layering. Capability
  `whiteboard_z_order` advertised; old boards/snapshots
  without `z_orders` still load/merge
  (`#[serde(default)]`), older builds drop the unknown
  op and keep legacy order until they update. Hit-testing grabs the nearest
  item, ties to the topmost layer. Device proof owed:
  two-phone bring-image-to-front over drawing, text to
  back under a filled shape, forward/backward steps,
  offline member converging via snapshot, PNG/SVG
  export matching screen order, BN 360px layer row.

## Stroke selection for layer buttons (2026-12-19)

- Gap closed: core z-order already covered strokes, but
  the Move tool could not select one, so the layer
  buttons only ever acted on labels/shapes/images.
- Core `stroke_hit_distance_sq`: distance to the painted
  edge (0 anywhere on the ink, half-width subtracted),
  segment joins crossed in draw order, single-point dot
  and empty stroke handled. No wire change.
- App: `SELECTED_STROKE` mutually exclusive with
  label/shape/image via one `select_only` helper (every
  select/clear site goes through it, so a stale pick
  cannot survive open/close/place/undo/clear). Move-tool
  tap competes across all four kinds on the same rule —
  nearest, ties to the topmost layer — own items only.
  Selected stroke paints the same halo as a shape;
  status EN+BN says the layer buttons now act on it.
 - Honest limits (superseded by stroke transform
  below): a stroke had no transform/resize op, so
  dragging a selected stroke moved nothing.
  A selection whose item was erased/cleared remotely is
  dropped on the next layer tap with a select-first
  status. Capability `whiteboard_stroke_selection`
  advertised (baseline updated); older builds already
  converge stroke layers via `whiteboard_z_order`, they
  just cannot pick a stroke themselves.
- Tests: core ink/edge/dot/empty hit distances and
  stroke front-over-text / back-under-image re-layer.
  Device proof owed: draw under a filled shape + label,
  Move-tap the stroke where it peeks out, bring to
  front over both, send to back under the image, tap a
  peer's stroke (never selected), resize buttons on a
  selected stroke, BN 360px move hint.

## Stroke move/resize transform (2026-12-19)

- Gap closed: a selected stroke could only be
  re-layered; dragging moved nothing and Smaller/Bigger
  refused. Now the Move tool drags own strokes and the
  resize buttons scale them, same as labels/shapes/images.
- Core CRDT: points are never rewritten. `StrokeTransform`
  carries one affine transform (anchor in drawn
  coordinates + offset + uniform scale permille), so one
  frame moves a stroke of any length and segments
  arriving after the transform land already moved.
  Author-only; last-writer-wins by `transform_millis`
  with a deterministic (anchor, offset, scale) tie-break;
  a transform arriving before its segments is held in
  `pending_stroke_transforms` (author re-checked on
  landing, foreign pending never applies); snapshot
  merge carries the transform without rewinding a newer
  one; erase/clear drop pending. Forged transforms
  (anchor off-board, offset beyond one board width,
  scale outside 1..=100000 permille) refuse.
- Geometry helpers: `moved_stroke_transform` clamps the
  whole transformed bounding box to the board (slides
  along the edge); `resized_stroke_transform` scales
  about the drawn centre by 5/4 / 4/5, shifts inward so
  the box stays on the board, scale-clamps so the box
  never exceeds the board, and returns the current
  transform for no-op steps (board-filling, dot already
  at the painted-width bound) so the app sends nothing.
  Painted width scales with the stroke
  (`effective_width`, clamped to the 500 board bound);
  screen, PNG, SVG and hit-testing all use transformed
  points at the effective width.
- App: drag previews locally under the in-flight
  transform and fans exactly one op on pointer-up;
  Smaller/Bigger act on the selected stroke; status and
  move hint EN+BN updated. Capability
  `whiteboard_stroke_transform` advertised (baseline +
  guard manifest updated, guard pass); old
  boards/snapshots without the transform fields load at
  drawn size (`#[serde(default)]`, scale defaults to
  1000 permille); older builds drop the unknown op and
  keep the stroke at its drawn place until they update,
  then converge via snapshot.
- Honest limits: uniform scale only (no non-uniform
  stretch; rotation landed later, see the rotation
  section below); the anchor is the drawn centre
  at first transform, so segments arriving later that
  expand the bounding box resize about that original
  centre, not the new one; a dot's growth is bounded by
  the painted-width cap.
- Tests written: helper clamp/centre/edge-slide/
  board-filling/dot bounds + forged refusal; pending
  transform before segments, late segments transformed,
  hit-test follows transform, stale/foreign/forged
  refusal, same-millis convergence both orders,
  snapshot carry + no-rewind, erase drops pending,
  foreign pending inert, pre-transform board loads.
  Integrated compile/test not locally proven (parallel
  build-directory lock); CI is the verdict.
- Device proof owed: two-phone stroke drag (edge clamp),
  Smaller/Bigger steps, stroke under shape/label moved
  out, peer stroke never moves, offline member converges
  via snapshot, PNG/SVG export matches screen, BN 360px
  move hint + selected-stroke status.

## Item rotation CRDT (2026-12-19)

- Gap: items could move/resize/re-layer but never turn;
  the stroke-transform section above recorded "uniform
  scale only (no rotation)" as the honest limit.
- Core CRDT: rotation is its own last-writer-wins
  register per item (`rotation_millidegrees` normalised
  `0..360000` + `rotation_millis`, angle tie-break),
  separate from the move/resize transform register, so
  an older build's move never silently un-rotates an
  item and the two never rewind each other. One
  `Rotate` op carries the whole angle for any kind
  (stroke/text/shape/image), author-only; a rotation
  arriving before its item is held in
  `pending_rotations` (author re-checked on landing,
  foreign pending inert), travels in snapshot chunks as
  held entries while live items carry it in their
  record, and erase/clear drop it. Forged angles beyond
  one turn refuse; negative angles normalise. Default
  rotation fields are skip-serialised, so unrotated
  items and pre-rotation boards/snapshots are
  byte-identical to before; `SNAPSHOT_SHAPES_PER_CHUNK`
  dropped 256 -> 160 so a chunk of rotated shapes stays
  under the 64 KiB frame bound the tests assert.
- Geometry: rotation pivots on the item centre (stroke:
  move/resize-transformed bounds centre; shape/image:
  box centre; text: centre of the core-shared
  approximate label box `canvas_text_box_size`, the same
  estimate hit-testing uses). Stroke points and shape
  outlines rotate in the core, so screen, PNG, SVG and
  hit-testing all see the same rotated geometry; filled
  shape / image / label hit-tests un-rotate the tap into
  the item frame. Text and image render via Slint
  `transform-rotation` about the same centre; SVG export
  emits `transform="rotate(deg cx cy)"`; PNG image
  compositing inverse-rotates each destination pixel.
- App: Move tool gains Rotate left/right 15° buttons
  (EN+BN, accessible labels, 44px) acting on the
  selected own item of any kind, with an angle status
  line EN+BN; nothing selected / stale selection says
  so and sends nothing. Capability `whiteboard_rotation`
  advertised (baseline + string baseline + guard
  manifest updated); older builds drop the unknown op
  and keep the item unrotated until they update, then
  converge via snapshot.
- Honest limits: 15° steps from the buttons (the wire
  register itself is millidegree-exact); a rotated
  corner past the board edge clips at the edge like
  every other transform here; text pivot uses the
  approximate label box, so a label whose rendered
  glyphs differ from the estimate rotates about a
  slightly offset centre; stroke resize fit-clamp is
  computed on the unrotated box.
- Tests: standalone harness over the real
  `whiteboard.rs` (stub envelope/error): **34/34 pass**,
  including 3 new rotation tests (register
  pending/LWW/snapshot for all four kinds, foreign
  held inert + erase drops + pre-rotation board loads,
  geometry: 90° stroke renders vertical, filled
  rectangle/image hit follows rotation, forged angle
  refusal). Integrated compile/test not locally proven
  (parallel build-directory lock + `/tmp` full); the
  integrator must run fmt/clippy `-D warnings`/workspace
  test + Slint generation (`CanvasItem.rotation`,
  `on_canvas_rotate`) + manual CI.
- Device proof owed: two-phone rotate each kind in 15°
  steps to 90/180/270 and back to 0, rotated item
  grab/drag/resize/re-layer, peer item never rotates,
  offline member converges via snapshot, PNG/SVG export
  matches screen, BN 360px rotate row + angle status,
  TalkBack rotate buttons.

## Image crop (2026-12-19)

- Core: `CanvasImageCrop` visible window in permille of
  the source pixels (full = `0,0,1000,1000`, minimum
  window 5% per edge) as a separate LWW register on the
  image (`crop` + `crop_millis`, defaulted/skipped when
  full so pre-crop boards and snapshots load and
  serialise unchanged). New `ImageCrop` op
  (`ImageCropped` outcome), author-only, epoch/tombstone
  rules as every other op; crop-before-pieces is held in
  `pending_image_crops` and applied on landing only from
  the image author (foreign held crop inert, erase/clear
  drop it). Snapshot chunks and the legacy snapshot carry
  held crops (`image_crops`, defaulted; live images carry
  their own register); merge is LWW with a window
  tie-break and never rewinds, forged windows
  (sliver/off-source/inverted) refuse or sanitise to
  full. Bytes never change — un-crop/reset is lossless.
  `stepped_image_crop` insets/outsets 5% per side per tap
  (clamped at the minimum window) and resets to full;
  `CanvasBoard::crop_op_for` stamps past the current
  version so rapid taps order. Capability
  `whiteboard_image_crop` advertised (baseline updated).
- App: Move tool gains Crop in / Crop out / Full image
  buttons (EN+BN, accessible labels, 44px) acting on the
  selected own image, with a showing-percent status line
  EN+BN; nothing selected / already at that crop says so
  and sends nothing. Screen render uses Slint
  `source-clip-*` in source pixels computed from the
  decoded size (full verified bytes stay in the decode
  cache); SVG export nests the image in a permille
  `viewBox` (bytes whole, metadata strip unchanged); PNG
  composite maps box uv through the crop window. Older
  builds drop the unknown op and show the full image
  until they update, then converge via snapshot.
- Freeform handles (2026-12-19): the selected own image
  shows 8 drag handles (corners + edges, move tool,
  positions rotate with the image) over the board
  TouchArea. Core `dragged_image_crop` moves only the
  edges a handle owns, clamping to the source and the
  minimum window (never inverts, never slivers);
  `crop_window_op_for` sends the arbitrary final window
  as the same crop op. The app converts pointer
  movement through the placement box and the grab-time
  window (edge tracks the finger), un-rotates the
  pointer for a rotated image, previews locally, and
  fans exactly one op on pointer-up (cancel discards).
  Capability `whiteboard_freeform_crop` advertised.
  Buttons remain for stepped/accessible cropping.
- Aspect presets (2026-12-19): move-tool chips
  1:1 / 4:3 / 3:4 / 16:9 / 9:16 (`canvas-crop-aspect`,
  EN+BN accessible label). Core
  `CANVAS_IMAGE_CROP_ASPECT_PRESETS` +
  `aspect_image_crop` fits the largest window of that
  pixel ratio *inside* the current window, centred on
  its centre — a preset never re-includes cropped-away
  content; crop-out/handle drag expands afterwards.
  Permille edges are per-axis, so the app passes the
  decoded source pixel size from the paint cache; an
  image not decoded yet says so instead of guessing a
  ratio. Same crop op/register, author-only,
  already-at-ratio sends no frame. Capability
  `whiteboard_crop_aspect` advertised.
- Honest limits: the window
  stretches over the placement box, so a tight crop
  upscales; animated GIF/WebP crop applies to the first
  frame on screen/PNG like every other render here.
- Tests: standalone harness over the real
  `whiteboard.rs` (stub envelope/error): **35/35 pass**,
  including the new crop test (pending-before-pieces,
  LWW no-rewind, foreign + forged refusal, foreign
  pending inert, same-millis convergence, snapshot +
  held-chunk carry, erase drops held, stepped floor /
  reset, wire round-trip, pre-crop image JSON loads).
  Feature guard pass (prepush `--check`: manifest /
  capabilities 75/75 / strings clean, DHT + feature
  guard OK). Integrated compile/test not locally proven
  (parallel build contention; `cargo test -p
  aether-messaging` timed out compiling dependencies) —
  the integrator must run fmt/clippy `-D warnings`/
  workspace test + Slint generation (`CanvasItem.clip-*`,
  `on_canvas_crop`, `source-clip-*`) + manual CI.
- Device proof owed: two-phone crop in steps to the
  floor, crop out, reset to full (bytes identical),
  peer image never crops, crop before pieces arrive,
  offline member converges via snapshot, PNG/SVG export
  matches screen, BN 360px crop row + percent status,
  TalkBack crop buttons; freeform: each corner/edge
  handle drags only its edges, edge tracks finger on a
  tight crop and on a rotated image, cancel discards,
  peer image shows no handles, BN handle labels;
  aspect: each preset on landscape + portrait own
  image, preset inside a tight crop never expands,
  already-at-ratio status, peer image unaffected,
  BN 360px preset row, TalkBack preset chips.
