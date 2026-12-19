# Media album: multi-pick with per-item captions

The caption preview sheet staged exactly one file
(`media-caption-preview.md` honest limit: "no
multi-select album"). Picking ten photos meant ten
separate pick → preview → send rounds, and the receiver
got ten ungrouped messages.

## What changed

- **Multi-pick.** Desktop uses the native multi-select
  (`rfd::pick_files`, unlimited count) and Android uses
  the system document picker with `EXTRA_ALLOW_MULTIPLE`
  (`org.aether.MultiPickActivity`, unlimited count; the
  robius-file-picker backend behind the single-file picks
  has no multi-select, so the album path has its own Java
  glue). The sheet's **Add more** appends further picks
  on every platform. Every pick is stream-copied into
  staging (64 KiB blocks, size unlimited); Android temp
  copies (cache dir, sanitised display name kept for
  kind/MIME derivation) stay alive until staging
  finishes, then are deleted. A failed copy of any item
  fails the whole pick with the partial copies deleted —
  items are never silently dropped from an album.
- **Album sheet.** Thumbnail strip (preview re-encoded
  from decoded pixels, metadata-free, honest placeholder
  otherwise) with position/kind/size, a caption marker
  (✎) and a sent marker per item. Tap a thumbnail to
  select it; the caption field edits that item only, and
  switching items saves the field first, so no caption
  edit is lost by tapping around. The composer text
  starts as the first item's caption. **Remove this**
  drops the selected item (last item closes the sheet
  like Cancel); **Replace file** re-picks the selected
  item keeping its caption. Count + total size label,
  EN+BN strings, TalkBack labels on strip items and all
  buttons.
- **Send.** Items go sequentially in pick order through
  the existing pipeline (media quality, metadata strip,
  filename rename, view-once armed state, group/channel
  posting gate), each with its own caption; the armed
  reply quote rides the first item only. With two or
  more items every transfer carries an `AlbumRef`
  (shared album id + zero-based index + total) in the
  sealed live `FileHeader`, the DHT mailbox header and
  the group-media manifest alike — capability
  `media_album`. A lone pick sends exactly as before,
  with no album field. Older builds ignore the field
  and receive the items as separate media messages with
  their captions intact.
- **Partial failure.** A mid-album failure keeps the
  sheet open: sent items are marked and their staged
  copies deleted, only the remainder stays staged, and
  retry never re-sends a sent item. Numbering is
  committed at the first attempt, so removing an unsent
  item before retrying keeps the positions the receiver
  already saw (a gap, honestly, rather than renumbering
  under them). The error names the failed position.
- **Receiver / resend.** Album membership is recorded
  in an encrypted `app_state` book keyed by message id
  (`media_album_app`), on send and on header arrival
  (live, DHT mailbox and group manifest paths all funnel
  through the download placeholder). Rows label
  consecutive image/gif items from one sender collapse
  into one Signal-style photo-grid bubble (2 columns up
  to four cells, 3 after, position pill per cell, tap
  opens that item's viewer, captions numbered under the
  grid, TalkBack grid position per cell; items still in
  flight show as "Album 3/5 arrived", never invented
  cells). Video/file/voice album items, forwarded or
  deleted items, live multi-select and channels (view
  counts are per post) keep per-item rows labelled
  "Album 2/5" / "অ্যালবাম 2/5"; queued resends, relay
  forwards and DHT/group deposits rebuild the same
  reference from the book, so grouping survives retry.
  Forged references (non-UUID id, total < 2, index out
  of range) are refused at header validation and never
  stored or painted.
- **Caption display fix.** A media row's text is now
  its caption when one exists (file name otherwise);
  video/file/voice rows, which render only the media
  label, carry the caption in that label. Before this,
  a received caption was stored but not shown.

## Verification

- Unit tests: `AlbumRef` construction/validation/wire
  round-trip (messaging), album book JSON round-trip
  (app), send plan captions/reply/positions, lone-item
  no-ref, retry skips sent + committed numbering
  (caption sheet).
- Feature guard pass (manifest/capability/string
  baselines updated by `prepush_guard.py`, including
  `media_album` and the two new strings).
- Integrated compile/test and Slint generation
  (`MediaCaptionItem`, `set_media_caption_items/count`,
  `on_add/remove/select_media_caption`) are the
  integrator's fmt/clippy `-D warnings`/workspace test
  + manual CI verdict — local cargo and the Slint
  harness both sat on parallel-agent build locks.

## Honest limits / device proof owed

- Android native multi-select landed after this slice
  (`MultiPickActivity`: `ACTION_OPEN_DOCUMENT` +
  `EXTRA_ALLOW_MULTIPLE`, stream-copy to cache, Rust
  polls the result and deletes the temp copies after
  staging). It is compile-checked only where CI builds
  the Java + Android target; the picker itself is proven
  only by a device run (below). Some OEM document
  pickers ignore `EXTRA_ALLOW_MULTIPLE` and return one
  file — that still works, it just stages a one-item
  album, and Add more remains.
- The grid groups only consecutive image/gif items in
  the loaded history window; an album split by the
  page boundary or interleaved with other messages
  renders as a smaller grid plus labelled rows until
  the rest loads. Cell thumbnails are cover-cropped;
  the viewer shows the full frame.
- Scheduled media and story picks remain single-file.
- Two-phone proof: desktop multi-pick 5 photos with
  captions on items 1 and 3 → receiver sees order,
  captions and one 5-cell grid bubble (tap cell 3 opens it); Android one-visit
  multi-pick ×5 and Add more ×3 → same; cancel in the
  Android picker stages nothing; a pick with two files
  sharing a display name keeps both, in order; remove/replace before send; mid-album failure
  (peer offline after item 2) → retry sends only the
  remainder with original numbering; album into a group
  and a channel; view-once album; BN sheet at 360px;
  TalkBack strip labels.
