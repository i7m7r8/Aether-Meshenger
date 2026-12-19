# Backup streaming (v4) — no RAM cap

## Problem

Backup v1–v3 held the whole payload in RAM several times over:
media file bytes, base64 (+33%), the JSON payload, the
ciphertext, and the save-picker byte buffer on export; the
whole file, plaintext JSON and the decrypted pending payload
on import. A backup with gigabytes of video could OOM the
phone — a hard RAM cap on backup size, against the unlimited
directive.

## Format v4 (`crates/aether-app/src/backup_stream_app.rs`)

```text
MAGIC "AETHER-BACKUP-V4" (16) || salt (16) || frame*
frame = u32 BE length || ChaCha20-Poly1305 chunk (256 KiB plaintext)
```

- Key: Argon2id from the backup passphrase, as before.
- Per-chunk AAD binds magic, salt, sequence number and a
  final-chunk flag; a terminating empty final chunk plus EOF
  is required. Truncation, reordering, duplication and
  trailing garbage are all rejected. Frame length is bounded
  by the chunk size, so a hostile file cannot force a large
  allocation (chunking constant, not a size cap).
- Plaintext record stream: `Meta` JSON (identity, settings,
  extra settings) → `Media` records (header JSON + raw bytes,
  no base64) → `Row` records (one store row each) → `End`
  counts, verified against the observed stream.

## Streaming paths

- Export: media hash-verified streaming, then copied through
  a 64 KiB buffer with a second hash over the copied bytes (a
  file changing mid-export fails the export; missing or
  hash-mismatched media is skipped and logged, never faked).
  Rows stream via `Store::for_each_backup_row`. The picker's
  `save_data` byte buffer would put the backup back in RAM,
  and `save_to_downloads` shows no dialog, so desktop export
  (`backup_save_app.rs`) opens the native save dialog first
  (rfd, gated to Linux/macOS/Windows; cancelling costs no
  Argon2id run) and streams straight to the chosen path —
  no temp copy, no silent Downloads drop. Mobile still
  streams to a temp file in the data directory and copies
  it to Downloads by path (`save_to_downloads`, MediaStore
  on Android).
- Verify/preview: one streaming pass authenticates every
  chunk and hash-verifies every media file, discarding bytes.
  Only the picked file handle, registration-lock record and
  passphrase (wiped on drop) wait for confirm — no plaintext
  payload in RAM.
- Restore: media streams to `downloads/` via a `.partial-`
  sibling renamed only after hash verification, then rows
  stream into one store transaction
  (`Store::import_backup_rows`) that replaces current data;
  any failure rolls the store back untouched. Media-record
  paths are rewritten as rows arrive. Registration-lock PIN
  gate and lockout-counter persistence behave as before.
- `export_backup` writes a UUID-unique hidden partial
  sibling (`create_new`, same directory so the rename is
  atomic), fsyncs, and renames on success only — a failed
  export over an old backup leaves the old backup intact
  and no partial behind. `export_backup_bytes` remains as
  an in-memory compatibility wrapper for small
  backups/tests.

## Import picker audit

- The pick streams: robius-file-picker 0.3.1
  `into_local_file` copies an Android `content://` URI to a
  cache-dir temp file in 64 KiB blocks (verified in the
  vendored Java `copyUriToFile`) and returns the real path on
  desktop/iOS. No extension filter, deliberately — desktop
  export allows any file name, so a renamed backup must stay
  pickable; magic + AEAD validation after picking is the real
  check. Cancel is silent and changes nothing.
- Preview→confirm binding: the pending slot holds a path, so
  the file could change between preview and confirm (swap,
  sync overwrite, truncation) and be restored under the
  previewed counts and registration-lock gate. The preview
  summary is now bound into the apply pass
  (`ExpectedBackup`: identity hash, creation time, all
  counts, registration-lock record) and checked inside the
  store transaction — identity/creation mismatch fails on the
  meta record before any media is written; a count/lock
  mismatch rolls the store back (media already written are
  hash-named orphans, as with any failed restore). Error is
  localised EN+BN: "backup file changed since it was
  previewed — pick it again".
- Verify-only no longer clobbers a pending restore. It used
  to hide the confirm UI while the pending slot (passphrase,
  Android temp copy, or legacy plaintext payload) stayed
  stashed with no confirm/cancel path. Verify now reports its
  own dated summary line and leaves preview/pending state
  untouched; with nothing pending it shows the preview as
  before.
- A failed confirm apply (disk full, swapped file, identity
  save error after the store replaced) re-stashes the pending
  backup for retry/cancel, like the wrong-PIN path. Before,
  the slot was already taken, the confirm UI stayed up over
  an empty slot, and Android's temp copy was deleted.
- Record payload reads no longer allocate the claimed length:
  the buffer grows only as authenticated bytes arrive, so a
  crafted backup cannot force a huge allocation with a huge
  length prefix. Payloads and the chunk reader's last
  plaintext chunk are wiped on drop.
- Honest limits: preview and confirm are two full streaming
  passes (Argon2id twice) — the price of preview-then-restore
  without holding plaintext. The Android temp copy is the
  encrypted backup in the app cache dir; process death while
  a restore is pending orphans it there until the system
  clears cache. Upstream robius joins the
  provider display name into the temp path unsanitised
  (`dir.join(file_name)`), so a hostile content provider
  could steer the temp copy outside its directory; there is
  no public streaming alternative in robius 0.3.1
  (`read_bytes` buffers the whole file), so this needs an
  upstream fix. Legacy v1–v3 import remains whole-file in RAM
  (picker temp copy + ciphertext + JSON + base64 media +
  pending plaintext payload) — format-bound, as above.

## Restore free-space pre-check

- Preview computes a space estimate during the same streaming
  pass (`inspect_streaming_for_restore`): media bytes that
  will actually be written (a file already in `downloads/`
  under its restored hash name is not rewritten and does not
  count; duplicates count once; per-file allocation slack
  included), plus estimated store growth (row payload counted
  fourfold for the encrypted values and derived word/trigram/
  conversation indexes, per-message and per-record allowances,
  1 MiB base), plus margin (5%, at least 2 MiB).
- Free space is probed on the data directory's filesystem:
  `statvfs` `f_bavail` on unix/Android/iOS/macOS,
  `GetDiskFreeSpaceExW` on Windows, no new dependency. A
  failed/unavailable probe never blocks a restore — the store
  transaction still rolls back on a real disk-full.
- Preview warns in the preview line (EN+BN, both figures)
  but still stashes the pending restore, so freeing space
  and tapping Restore again needs no re-pick. Confirm
  re-checks before the registration-PIN attempt (a refusal
  burns no PIN try) and keeps the pending backup on refusal.
  Direct `import_backup_to` inspects first and checks before
  writing anything. Legacy v1–v3 gets the same estimate from
  its payload (existing media excluded, JSON size estimated
  without re-serializing) at preview, confirm and direct
  import.
- Honest limits: the estimate is not exact — redb page reuse
  and index sizes vary, so a restore can still hit disk-full
  mid-way (store rolls back; hash-named media orphans can
  remain, as before) or, rarely, be refused when it would
  just have fit. `statvfs` reports filesystem free space, not
  an Android per-app quota below it. Space consumed by other
  apps between confirm and the last media file is only caught
  by the write itself. Device proof owed: nearly-full phone
  preview warning EN+BN, free space then confirm succeeds
  without re-pick, wrong-PIN counter untouched by a space
  refusal.

## Peak memory

One 256 KiB AEAD chunk plus the largest single store record
(one message body) plus media metadata list. Independent of
total backup size, media size and history size.

## Compatibility / honest limits

- Legacy v1–v3 files still import and verify through the old
  whole-file path; that format is inherently memory-bound.
  New exports are always v4, so an older build cannot read a
  new backup (it reports an unsupported/corrupt file rather
  than restoring wrong data).
- Export reads each media file twice (hash-verify, then copy
  with hash) to keep skip-missing/mismatched semantics
  without embedding wrong bytes. Disk IO, not RAM.
- A restore that fails after media files were written leaves
  hash-named orphan files in `downloads/`; no record points
  at them and the store is rolled back.
- A single store record (e.g. one enormous message body) is
  still one JSON value in RAM, as it is in the store itself.
- Two-phone proof owed: export with >RAM-sized media on a
  real device, restore on the second phone, wrong-passphrase
  and truncated-file rejection in the UI. Desktop proof
  owed: save dialog choose/cancel/overwrite on
  Linux/macOS/Windows (dialog runs from the export worker
  thread; macOS main-thread behaviour unproven here).
