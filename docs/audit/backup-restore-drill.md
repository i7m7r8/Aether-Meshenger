# Backup verify + restore drill

## Gap

"Verify backup" only decrypted the file and checked its
end-record counts were self-consistent
(`inspect_streaming` / legacy decrypt). It never proved the
rows import into a store, the store reopens, indexes
rebuild, or media lands on disk — the failures that surface
on a new phone, after the old one is gone. There was also
no record of when a backup was last proven restorable.

## What shipped

- **Restore drill** (`crates/aether-app/src/backup_drill_app.rs`,
  Settings → Backup & security → "Run restore drill /
  রিস্টোর ড্রিল চালান", EN+BN note): pick a backup file,
  enter its passphrase (cleared at submit like every backup
  path), and the app runs the *real* restore
  (`import_backup_to`, v4 streaming and legacy v1–v3 alike)
  into a throwaway scratch store at
  `<data_dir>/backup-drill/<uuid>/` (0700 on Unix, random
  store key), drops and **reopens** that store, reads back
  contact/conversation/message counts, measures media files
  and bytes that landed in `downloads/`, compares the
  backup identity against the current identity by hash
  (secret never retained), then **deletes the scratch tree
  on every path** (success, error, panic via `Drop`).
- **Honest report** EN+BN: restored counts, media landed
  `n/m`, records, duration; explicit warnings when counts
  do not match the backup's claims, when the backup holds
  a different identity, or when the scratch copy could not
  be deleted (with the folder to remove manually). The
  report reuses the backup preview line; live data and any
  pending restore are untouched, and no registration-lock
  PIN attempt is burned — a drill is not a restore.
- **Last-drill record**: `last_drill_at_millis` +
  `last_drill_counts_matched` in extra settings
  (serde-defaulted, travels in backups like
  `last_backup_*`), shown next to "Last backup" in
  Settings, including a counts-mismatch flag.

## Verification

- Unit tests in `backup_drill_app`: counts-match requires
  every count including media; report line flags mismatch /
  different identity / wipe failure in EN and BN;
  nested-tree measurement.
- Integration test
  `restore_drill_restores_into_scratch_and_wipes_it`:
  media-bearing v4 export → drill passes with counts
  matched and media on disk, identity match true, other
  identity flagged, wrong passphrase fails, and zero
  scratch leftovers in all three runs.

## Honest limits

- The drill needs free space for a second copy of the
  restored data (store + media) while it runs; on a nearly
  full phone it fails with the restore space error instead
  of proving anything. It says so rather than passing.
- It proves this file restores into this build's store; it
  cannot prove a future build, a different phone's
  filesystem, or that the passphrase will be remembered.
- Legacy v1–v3 drills are whole-file in RAM like legacy
  restore itself.
- Device proof owed: drill on a real exported backup
  (same identity), drill on another identity's backup,
  wrong passphrase, BN 360px button/note/report, TalkBack
  label, last-drill line after restart.
