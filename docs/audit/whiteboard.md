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
  with a full snapshot to the requester only. Merge is union of
  strokes + tombstones at the highest epoch — idempotent and
  commutative, so an offline member converges on next open.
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

## Honest limits

- No server queue for canvas ops: a stroke drawn while a member
  is offline reaches them via snapshot merge when either side
  next opens the board (stated in the UI note). It is not
  store-and-forward delivered like a message.
- Snapshot answers carry the whole board; a very large board is
  one large frame (frame padding buckets apply). Segment frames
  keep live drawing small.
- Erase tombstones are kept until the next clear; a board that
  is never cleared keeps one UUID per erased stroke.
- Drawing is pointer-only; there is no text/shape tool and no
  per-stroke colour change after the fact.
- Device proof owed: two/three-phone live drawing, offline
  member catch-up on open, clear while a stroke is in flight,
  undo, 360px layout.
