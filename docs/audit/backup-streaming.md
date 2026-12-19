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
