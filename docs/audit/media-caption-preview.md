# Immediate media caption composer preview

Picking a file in a chat used to send it immediately with
`caption: None` — no preview, no caption, no chance to
notice a wrong pick (the scheduled-media path already
carried the composer text as caption; the immediate path
did not).

## What changed

- `pick_and_send` now stages the pick instead of sending:
  the file is stream-copied (64 KiB blocks, size unlimited)
  into `data_dir/media-caption-stage/`, because the Android
  picker's cache temp file dies with its handle. The
  conversation id and armed reply target are captured at
  pick time, so switching chats behind the sheet cannot
  redirect the send.
- New `media_caption_app` module + full-screen sheet in
  `app.slint`: photo/GIF thumbnail or video first frame
  (re-encoded from decoded pixels via the gallery preview
  path, so EXIF/GPS/container metadata never reaches the
  preview image), kind + size label (the original file
  name is not shown — rename-attachments privacy), caption
  editor prefilled with the composer text and overlaid on
  the preview, Replace / Cancel / Send. Audio, generic
  files and desktop video get an honest no-preview
  placeholder, never a fake frame.
- Send runs the existing `send_media_path_to` pipeline
  (media quality, metadata strip, filename rename,
  view-once armed state, group/channel posting gate) with
  the sheet caption in `MediaSendMeta`; the sealed
  `FileHeader.caption` wire field already existed
  (`media_caption` capability), so no wire change. On
  success the staged copy is deleted, the armed reply is
  consumed, and the composer text + draft are cleared
  only if the composer still holds the caption text. On
  failure the sheet stays open with the staged file intact
  for retry — no silent drop, no fallback send.
- Cancel deletes the staged copy and changes nothing else
  (composer text, reply quote, view-once toggle kept).
  Replace re-picks keeping caption/conversation/reply; a
  cancelled picker keeps the current preview. A second
  Send tap or Cancel during an in-flight send is refused
  (the transcode banner owns cancelling that send).
- Strings EN+BN (`media-caption-title/note/replace/
  no-preview`, caption hint reused); TalkBack labels on
  preview, caption field and all three buttons.

## Verification

- Unit tests: extension sanitising, streaming copy over
  multiple blocks, empty pending slot.
- Integrated compile/test and Slint generation
  (`set_media_caption_*`, `on_send/cancel/replace_media_caption`)
  are the integrator's fmt/clippy `-D warnings`/workspace
  test + manual CI verdict (parallel build-lock contention
  locally, as with sibling slices).

## Honest limits / device proof owed

- One file per pick (the picker is single-file); no
  multi-select album, no in-sheet trim/crop/filter.
  (Superseded: multi-pick album with per-item captions
  landed in `media-album.md`; trim/crop/filter still
  absent.)
- The staged copy is app-private plaintext like the
  story-draft staged medium and `media-sent/` copies; it
  is deleted on send/cancel/replace, but a process kill
  with the sheet open leaves it until a later pick
  replaces the slot (no startup sweep yet).
- Desktop video has no first-frame decoder, so it shows
  the placeholder (Android decodes the real frame).
- Two-phone proof: photo pick → preview + composer caption
  → edit → Send (caption arrives, composer cleared);
  Cancel keeps text/reply; Replace keeps caption; video
  first frame on Android; generic file placeholder;
  wrong-chat switch behind sheet cannot redirect; failed
  send keeps sheet for retry; BN sheet at 360px; TalkBack
  labels.
