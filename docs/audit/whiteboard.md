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
- Honest limits: a stroke has no transform/resize op
  (its points are the drawing), so dragging a selected
  stroke moves nothing and the resize buttons say so
  EN+BN instead of silently resizing a label underneath.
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
