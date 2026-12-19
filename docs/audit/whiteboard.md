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

## Honest limits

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
- Drawing is pointer-only; there is no text/shape tool and no
  per-stroke colour change after the fact.
- Export is a snapshot of this device's current board: a
  stroke still in flight from another member is not in the
  image until it arrives (same convergence rule as the
  overlay itself).
- Device proof owed: two/three-phone live drawing, offline
  member catch-up on open, clear while a stroke is in flight,
  undo, 360px layout, PNG save to Downloads + share sheet +
  SVG open in another app.
