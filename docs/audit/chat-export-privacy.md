# Chat export privacy + format

## Gap

There was no chat export at all. Backup is whole-account
and encrypted; message copy/forward/share operate one
message at a time. A readable transcript of one chat —
the thing users ask for when leaving a group, keeping a
record, or moving a conversation to paper — did not
exist, and the external-handoffs audit listed that as a
verified absence rather than a feature.

## Format

- Chat long-press sheet: **Export chat** (Save) and
  **Share chat export** (system sheet), with an EN+BN
  note before either is tapped: plain-text, not
  encrypted, what is excluded, what is omitted.
- Core writer `aether_messaging::chat_export::
  write_chat_export` streams UTF-8 text (BOM so Bengali
  renders in Windows editors), format tag
  `aether-chat-export v1`, chat title/type, UTC export
  time, and the privacy statement in the header itself.
- Each entry is `[#ordinal] UTC-ISO sender (kind):` with
  indented continuation lines. Reply references use the
  transcript ordinal, never a message id. Pinned,
  edited and forwarded markers are included; forwarded
  origin is a display name + original time only.
- Names/titles are flattened to one line and bidi /
  invisible formatting controls are stripped everywhere,
  so a crafted name or body cannot forge another entry
  or visually reorder the transcript.

## Privacy rules (enforced in preparation + writer)

- **No identifiers**: peer, conversation, message and
  media ids never enter the prepared structure. Unknown
  senders/reactors are "Unknown participant", not the
  UI's id-prefix fallback.
- **No attachment metadata leak**: media rows store the
  file name as the body, so media bodies are never
  copied. Attachments are described by kind, MIME type
  and size only — no file name, local path, content
  hash, or bytes.
- **Polls are aggregate**: question, options and vote
  counts; voter identities are not prepared.
- **Deleted / view-once / disappearing content is
  omitted**, including disappearing messages whose
  deadline has not passed yet and expired rows the sweep
  has not removed. The writer refuses to print a body,
  attachment, poll or reactions for an omitted entry
  even if a caller bug prepares them.
- **Unknown/future kinds export no body**: their body
  may be structured JSON with ids or coordinates, and a
  transcript must not guess that it is prose.
- Generic file name `aether-chat.txt` (no title,
  participant or date), scratch under
  `chat-exports/<uuid>/` pruned at the next export,
  covered by the one-hour external-handoff residue
  sweep and the storage manager's exports bucket.
  Android Save copies to shared storage then deletes
  the scratch; Share uses the system sheet (the
  FileProvider allowlist now includes `chat-exports`,
  and `call-history-exports`, which was missing);
  desktop keeps the file and reports its path.
- History is paged from the encrypted store on a worker
  thread (256 rows/page, ordinal pre-pass, lazy
  iterator): an unlimited conversation is not loaded
  into RAM. A mid-export store error deletes the
  partial plaintext file rather than presenting a
  truncated transcript as complete. Empty chat writes
  no file and says so. Status reports written + omitted
  counts and repeats that the file is not encrypted.
  Nothing is sent to any peer.

## Opt-in media bundle (ZIP)

- Chat sheet toggle **Include media (ZIP bundle)**,
  default off, EN+BN, checkbox accessibility. Off is
  exactly the plain-text export above. On produces
  `aether-chat.zip` (generic name, `application/zip`)
  containing `chat.txt` plus `media/<ordinal>-<kind>.<ext>`
  entries; the transcript references those generic names
  with the bundled (post-strip) size. Extension comes
  from the MIME type or a sanitised original extension;
  the original file name, path, hash and ids never enter
  the bundle or transcript. The core writer only prints
  bundle names matching that safe shape.
- Same omission rules: deleted, view-once and
  disappearing attachments are never bundled. The same
  media referenced by several messages is bundled once.
  Attachments not downloaded, whose file is gone, or
  whose metadata strip refuses (malformed/signed/
  encrypted container, with the strip setting on) stay
  "not included" in the transcript and are counted in
  the status line — a strip failure never falls back to
  bundling the unstripped original. Voice/video-note/
  sticker kinds skip stripping exactly as on send.
  Stripping is the streaming stripper (constant memory),
  with the whole-buffer document fallback over its caps,
  exactly like a forward.
- ZIP writer is hand-rolled in
  `aether_messaging::chat_export::ChatExportZipWriter`
  (no new dependency): stored entries (media is already
  compressed), streamed through a fixed buffer with data
  descriptors, ZIP64 records when size/offset/count
  require them, fixed 1980-01-01 entry timestamps (no
  file-time leak), `0600` permissions, unsafe/duplicate
  entry names refused. Verified standalone against
  Python `zipfile` and `unzip -t`, including a
  buffer-crossing entry and the view-once omission.
- Scratch transcript/staging copies are deleted once the
  bundle is written; the bundle itself follows the same
  scratch/prune/sweep/save/share rules as the text file.
  Status reports messages, omitted, media included and
  media that could not be included, and repeats that
  the file is not encrypted.
- Honest limits: the bundle is plaintext like the
  transcript — anyone with the ZIP has the media.
  Stored entries mean the ZIP is roughly the media size,
  not smaller. Device proof owed: bundle on/off for
  direct/group/channel, EXIF photo arrives stripped
  under a generic name, view-once/disappearing media
  absent from the ZIP, not-downloaded media counted as
  not included, Android Save/Share of the ZIP, BN
  toggle + status at 360px, TalkBack checkbox state.

## Opt-in passphrase encryption

- Chat sheet toggle **Encrypt with a passphrase**,
  default off, EN+BN, checkbox accessibility, with
  passphrase + confirm password fields (incognito
  keyboard marker, cleared in the UI at submit on every
  outcome). Minimum 12 characters (counted as
  characters, so Bengali passphrases are not penalised),
  confirm must match; a short/mismatched pair exports
  nothing and says so. The note before export is blunt:
  lose the passphrase and nobody can open the file.
- On, the finished plain export (text, or the media ZIP
  when that toggle is also on) is stream-sealed into
  `aether-chat.aetherenc` (generic name,
  `application/octet-stream`) and the plaintext scratch
  is deleted before Save/Share — only the sealed
  container leaves. Status wording switches from "not
  encrypted" to the passphrase warning.
- Container (`chat_export_app::encrypt_export_file`):
  `AETHER-CHAT-EXPORT-ENC-V1 || salt (16) || inner kind
  (1=text, 2=zip) || frame*`; 256 KiB chunks sealed with
  ChaCha20-Poly1305 under the Argon2id-derived key (same
  19 MiB / t=2 / p=1 parameters as backup/store), AAD
  binding magic, salt, inner kind, chunk sequence and a
  final-chunk flag; terminating empty final chunk, then
  EOF. Truncation, reordering, duplication, trailing
  bytes and text/ZIP relabelling all fail decryption.
  Peak memory is one chunk at any export size.
- **Open encrypted export** (same sheet, toggle on):
  passphrase field + system file picker (no extension
  filter — a renamed export stays pickable; magic/AEAD
  is the validation), stream-decrypt to the generic
  inner name, then the usual Android Save / desktop
  path report. Wrong passphrase, corrupt file and
  not-an-export are one indistinguishable failure and
  leave no partial plaintext. Nothing is imported into
  the store and nothing is sent to any peer — decrypt
  only recovers the transcript/ZIP file.
- Tests: round-trip with plaintext-absence check,
  wrong passphrase / inner-kind tamper / truncation /
  trailing bytes all fail with no partial file,
  passphrase validation counts characters.
- Honest limits: passphrase strength is the user's —
  Argon2id slows guessing, it does not make a weak
  passphrase safe. The sealed file still reveals its
  approximate size and that it is an Aether chat export
  (magic + generic name). Device proof owed: encrypted
  text and ZIP-bundle export save/share, decrypt both
  back, wrong passphrase, short/mismatched passphrase
  exports nothing, fields cleared after submit, BN
  toggle/fields/note at 360px, TalkBack checkbox +
  password labels.

## Verification

- Core tests: omission cannot leak body/reactions,
  forged-entry newlines are indented, bidi controls
  stripped, Bengali title/body intact, attachment and
  poll aggregate rendering, header-only empty export,
  byte-count honesty.
- String baseline + feature-guard manifest updated for
  the new EN+BN keys and modules.
- Integrated compile/test and Slint generation
  (`set_chat_export_status`, `on_export_chat`) are the
  integrator/CI verdict; parallel build-lock contention
  prevented a local integrated proof at slice time.

## Honest limits / device proof owed

- Plaintext by default; anyone with the file can read
  the transcript unless the passphrase toggle above is
  on. Export is not a backup and cannot be imported
  into the store either way.
- Attachment bytes are included only with the opt-in
  media bundle below; otherwise save/share the
  individual file from its message if needed.
- Timestamps are UTC ISO in the file, while bubbles
  show local time.
- Device: export a direct chat, group and channel;
  BN title/body render; deleted/view-once/disappearing
  rows show only the omission line; media row has no
  file name; poll counts without voters; reply ordinal
  resolves; empty chat creates no file; Android Save
  lands in shared storage and Share sheet opens the
  text; BN sheet note + status at 360px; TalkBack
  reads both rows and the status.
