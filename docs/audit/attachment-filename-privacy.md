# Attachment filename privacy rename

## Gap

Metadata stripping (EXIF GPS/time/device, document author/…)
never touched the file **name**, and the name travels to the
recipient in the sealed media header, onward on forward, in
the story descriptor, and into other apps / shared storage on
share/export. Names leak on their own:

- `IMG_20261219_143022.jpg` — capture date + time
- `Screenshot_2026-12-19-…-com.bank.app.png` — source app
- `passport-scan.pdf`, `bank-statement-december.pdf` — subject

## What was done

New setting **Rename attachments** (Settings → Messages &
privacy, next to Strip media metadata), **on by default**,
persisted in the encrypted `ExtraSettings`
(`rename_attachments`, serde default `true` so settings saved
before the toggle existed rename too — old settings must not
start leaking names). Fail-closed: an unreadable settings
lock renames. EN + BN toggle label and honest note.

When on, outgoing attachments travel under a generic name —
`photo-<token>.jpg`, `video-<token>.mp4`,
`audio-<token>.m4a`, `animation-<token>.gif`,
`document-<token>.pdf`, `file-<token>.zip` — where the token
is 12 hex chars of a random UUID v4 (never derived from the
time, the original name, or the content hash, so re-sending
the same file does not reuse a name). Only a sanitised final
extension survives (1–10 ASCII alphanumerics, lowercased;
`report.pdf.exe` keeps only `.exe`; dotfiles / trailing dots /
hostile extensions keep none), so the file still opens on the
recipient's device. Pure logic + tests:
`crates/aether-app/src/attachment_privacy_app.rs`.

Paths covered, all through `outgoing_file_name` in `lib.rs`:

- **Send** (`send_media_source_to`): renamed before anything
  is hashed/stored/sent, so the media record, message body,
  wire header, queued resend, relay forward and any stripped
  copy on disk all carry the generic name. Scheduled media
  re-enters this path and is renamed there too.
- **Forward** (`forward_message_stripped`): a replacement
  media record under the generic name is created even when
  stripping is off or nothing was stripped (same bytes, new
  name — no file copy), and the auto-generated body line
  (`<name> (n chunks)` / bare received name) is rewritten; a
  real caption is left alone. A received `passport-scan.pdf`
  therefore does not keep that name into the next chat.
- **Story** (`stories_app::post_media_story`): the descriptor
  file name is generic before fan-out.
- **Share / export** (`stripped_share_copy`): the copy handed
  to another app or written to shared storage is exactly the
  generic name, including rename-only copies when stripping
  is off or changed nothing (OS-streamed copy, never
  whole-buffer). The stored original is never modified.

Stickers are exempt in-app: their file name is the pack's
own asset name, not user data (sharing a sticker externally
still renames, via the share path). Voice/video notes are
renamed like everything else — a picked audio file travels
as `audio-<token>…` instead of its picked name.

## Honest limits

- The extension still reveals the file type — deliberately,
  the file must open. Size and send time are visible to the
  recipient as with any messenger.
- The sender's own chat also shows the generic name (the
  record itself is renamed, which is what makes queued
  resend / relay / forward safe without re-deriving names).
- Opening a received file in a system viewer
  (`open_message_file`) now goes through the same
  renamed/stripped copy as share/export (see
  `system-viewer-privacy.md`); the viewer still gets the
  plaintext content itself.
- Turning the setting off sends the original name exactly as
  picked, on every path above.
- Compile/test not locally proven in the slice (parallel
  build-lock contention, as with the other slices); the pure
  module's tests were run standalone. Integrator: integrated
  fmt / clippy `-D warnings` / workspace test + Slint
  generation (`set_rename_attachments`,
  `on_rename_attachments_changed`, `S.rename-attachments`,
  `S.rename-attachments-note`). Two-phone proof owed: photo +
  PDF arrive as `photo-…` / `document-…`, forward of a
  received named file renames, story descriptor renamed,
  share/export lands generic in Downloads, toggle off
  restores original names, BN rendering at 360px.
