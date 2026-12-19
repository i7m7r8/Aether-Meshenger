# Automatic local encrypted backup

Settings → Backup & security. Opt-in, off by default.

## What it does

- Schedule presets: off / daily / weekly / monthly
  (`auto_backup_days` in extra settings; a foreign stored
  value normalizes to off, never to a wild interval).
- Retention presets: keep 1 / 3 (default) / 5 / 10 copies.
  Shrinking retention prunes immediately; pruning only
  ever removes this module's own
  `aether-auto-<millis>.aetherbak` files in the
  app-private `auto-backups/` folder (0700 on Unix).
- Each run is the same encrypted v4 streaming backup a
  manual export produces (`export_backup`: partial sibling
  + rename, peak memory independent of size), on a worker
  thread, one run at a time. A failed run leaves previous
  copies untouched, records `last_auto_backup_failed_at_millis`,
  shows in the status line (EN/BN), and retries at most
  hourly.
- "Back up now" runs the same path on demand.
- No OS alarm and no server: the housekeeping tick checks
  (60 s throttle) and an overdue backup catches up on
  next launch.

## Passphrase handling

Unattended backup needs the passphrase without asking.
The user sets it once (minimum 12 characters, cleared
from the field at submit). It is stored only in
`auto-backup-passphrase.sealed` in the data dir —
ChaCha20-Poly1305 under the store key, 0600 on Unix —
never in extra settings, so it never travels inside a
backup file. Clearing it deletes the file and turns the
schedule off in the same action. If the store key
changes, the sealed file no longer decrypts: the run
fails honestly and the status line tells the user to
set the passphrase again.

Honest trade-off, stated in the UI note (EN/BN): anyone
who can unlock this device's store can recover the
auto-backup passphrase. This protects against accidental
deletion and store corruption, not against a stolen or
compromised phone. That is also why an auto backup does
**not** reset the backup-reminder schedule — the copy
that survives losing the phone is still a manual export
to somewhere else.

## Verification

- Unit tests in `auto_backup_app`: preset normalization
  (foreign → off), due anchoring, retention pruning
  (newest kept, foreign files never touched), sealed
  passphrase round-trip + plaintext absence + wrong-key
  failure, status line states in EN and BN.
- Integrated compile/test and device proof are the
  integrator/CI/owner steps: enable weekly, set
  passphrase, "Back up now", confirm the status line and
  that a restore drill opens the auto-backup file;
  retention shrink prunes; clear passphrase turns the
  schedule off; BN 360 px chip rows; TalkBack labels.
