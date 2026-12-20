//! Automatic local encrypted backup schedule —
//! Settings → Backup & security.
//!
//! Opt-in (off by default): daily, weekly or monthly,
//! Aether writes the same encrypted v4 streaming backup
//! a manual export produces into the app-private
//! `auto-backups/` folder and prunes older copies to a
//! user-chosen retention count. Nothing leaves the
//! device and no server is involved; the point is a
//! restorable copy after accidental deletion or store
//! corruption, and a file the user can copy out later.
//!
//! An unattended backup needs its passphrase without
//! asking, so the user sets one once (minimum 12
//! characters, like a manual export). It is stored only
//! in a device-local file sealed with the store key
//! (`auto-backup-passphrase.sealed`, ChaCha20-Poly1305,
//! 0600 where the OS supports it) — never in extra
//! settings, so it never travels inside a backup, and
//! clearing it deletes the file and turns the schedule
//! off. Honest trade-off, stated in the UI: anyone who
//! can unlock this device's store can also recover the
//! auto-backup passphrase, so an auto backup protects
//! against data loss, not against a compromised device.
//! A manual export to somewhere else is still the copy
//! that survives losing the phone — which is why an
//! auto backup deliberately does **not** reset the
//! backup-reminder schedule.
//!
//! Honest limits: there is no OS alarm; the check runs
//! from the housekeeping tick while the process lives
//! and catches up on next launch. A failed run (full
//! disk, passphrase file undecryptable after a store
//! rekey) is recorded, shown in the status line, and
//! retried at most hourly — never silently claimed as
//! success. Retention is the user's own pick; pruning
//! only ever removes files matching this module's own
//! `aether-auto-<millis>.aetherbak` naming.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::{AppState, ExtraSettings, now_millis, save_extra_settings};

/// Schedule presets in days; 0 = off (default).
pub(crate) const AUTO_PRESET_DAYS: [u32; 4] = [0, 1, 7, 30];
/// Retention presets: how many auto backups to keep.
pub(crate) const AUTO_KEEP_PRESETS: [u32; 4] = [1, 3, 5, 10];
pub(crate) const DEFAULT_AUTO_KEEP: u32 = 3;
const DAY_MILLIS: u64 = 86_400_000;
const TICK_INTERVAL_MILLIS: u64 = 60_000;
/// A failed run retries at most hourly, not every tick.
const FAILURE_RETRY_MILLIS: u64 = 3_600_000;
const PASSPHRASE_FILE: &str = "auto-backup-passphrase.sealed";
const PASSPHRASE_AAD: &[u8] = b"aether auto-backup passphrase v1";
static LAST_TICK_MILLIS: AtomicU64 = AtomicU64::new(0);
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Snap a stored/UI value to a preset; anything foreign
/// falls back to off — an unknown value must never
/// start unattended backups by itself.
pub(crate) fn normalize_days(days: u32) -> u32 {
    if AUTO_PRESET_DAYS.contains(&days) {
        days
    } else {
        0
    }
}

pub(crate) fn normalize_keep(keep: u32) -> u32 {
    if AUTO_KEEP_PRESETS.contains(&keep) {
        keep
    } else {
        DEFAULT_AUTO_KEEP
    }
}

/// When the next auto backup falls due, or `None` when
/// off. Never run = due immediately once a passphrase
/// is set, so enabling the schedule proves itself.
pub(crate) fn due_at_millis(extra: &ExtraSettings) -> Option<u64> {
    let days = normalize_days(extra.auto_backup_days);
    if days == 0 {
        return None;
    }
    if extra.last_auto_backup_at_millis == 0 {
        return Some(0);
    }
    Some(
        extra
            .last_auto_backup_at_millis
            .saturating_add(u64::from(days) * DAY_MILLIS),
    )
}

pub(crate) fn is_due(extra: &ExtraSettings, now: u64) -> bool {
    due_at_millis(extra).is_some_and(|due| now >= due)
}

fn passphrase_path(data_dir: &Path) -> PathBuf {
    data_dir.join(PASSPHRASE_FILE)
}

pub(crate) fn has_passphrase(data_dir: &Path) -> bool {
    passphrase_path(data_dir).is_file()
}

/// Seal and store the auto-backup passphrase, replacing
/// any previous one. Written to a sibling then renamed,
/// so a crash never leaves a half-written secret file.
pub(crate) fn store_passphrase(
    data_dir: &Path,
    store_key: &[u8; 32],
    passphrase: &str,
) -> anyhow::Result<()> {
    let sealed = aether_crypto::aead::encrypt(store_key, passphrase.as_bytes(), PASSPHRASE_AAD)
        .map_err(|e| anyhow::anyhow!("could not seal auto-backup passphrase: {e}"))?;
    std::fs::create_dir_all(data_dir)?;
    let path = passphrase_path(data_dir);
    let partial = path.with_extension("sealed.partial");
    std::fs::write(&partial, &sealed)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&partial, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&partial, &path)?;
    Ok(())
}

/// Load and unseal the passphrase. `Ok(None)` = none
/// stored; an undecryptable file (store rekeyed since)
/// is an error the caller surfaces, never a guess.
pub(crate) fn load_passphrase(
    data_dir: &Path,
    store_key: &[u8; 32],
) -> anyhow::Result<Option<Zeroizing<String>>> {
    let path = passphrase_path(data_dir);
    let sealed = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let plain = Zeroizing::new(aether_crypto::aead::decrypt(store_key, &sealed, PASSPHRASE_AAD).map_err(|_| {
        anyhow::anyhow!(
            "stored auto-backup passphrase no longer decrypts (store key changed?) — set it again"
        )
    })?);
    let text = String::from_utf8(plain.to_vec())
        .map_err(|_| anyhow::anyhow!("stored auto-backup passphrase is corrupt — set it again"))?;
    Ok(Some(Zeroizing::new(text)))
}

/// Delete the stored passphrase (turning auto backup
/// off is the caller's job, in the same user action).
pub(crate) fn clear_passphrase(data_dir: &Path) {
    let _ = std::fs::remove_file(passphrase_path(data_dir));
}

fn auto_backup_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("auto-backups")
}

fn backup_file_name(millis: u64) -> String {
    format!("aether-auto-{millis}.aetherbak")
}

/// Parse our own naming back to its timestamp; anything
/// else in the folder is not ours to prune.
fn backup_file_millis(name: &str) -> Option<u64> {
    name.strip_prefix("aether-auto-")?
        .strip_suffix(".aetherbak")?
        .parse()
        .ok()
}

/// Which of `names` to delete so the newest `keep`
/// survive. Pure, so retention is testable without a
/// filesystem; foreign names are never returned.
pub(crate) fn files_to_prune(names: &[String], keep: u32) -> Vec<String> {
    let mut ours: Vec<(u64, &String)> = names
        .iter()
        .filter_map(|name| backup_file_millis(name).map(|millis| (millis, name)))
        .collect();
    ours.sort_by_key(|(millis, _)| *millis);
    let excess = ours.len().saturating_sub(keep as usize);
    ours.into_iter()
        .take(excess)
        .map(|(_, name)| name.clone())
        .collect()
}

fn prune(data_dir: &Path, keep: u32) {
    let dir = auto_backup_dir(data_dir);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    let names: Vec<String> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    for name in files_to_prune(&names, keep) {
        if let Err(e) = std::fs::remove_file(dir.join(&name)) {
            warn!("auto backup: could not prune {name}: {e}");
        }
    }
}

fn update_extra(state: &AppState, change: impl FnOnce(&mut ExtraSettings)) {
    let mut extra = state
        .extra_settings
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    change(&mut extra);
    if let Err(e) = save_extra_settings(&state.store, &state.data_dir, &extra) {
        warn!("auto backup: could not persist settings: {e}");
    }
    *state
        .extra_settings
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = extra;
}

pub(crate) fn set_schedule(state: &AppState, days: u32) {
    let days = normalize_days(days);
    update_extra(state, |extra| extra.auto_backup_days = days);
}

pub(crate) fn set_keep(state: &AppState, keep: u32) {
    let keep = normalize_keep(keep);
    update_extra(state, |extra| extra.auto_backup_keep = keep);
    // Shrinking retention applies at once, not next run.
    prune(&state.data_dir, keep);
}

/// Status line for the Backup section (EN/BN): schedule,
/// last run, or the honest failure state.
pub(crate) fn status_line(extra: &ExtraSettings, bn: bool, has_passphrase: bool) -> String {
    let days = normalize_days(extra.auto_backup_days);
    if days == 0 {
        return if bn {
            "স্বয়ংক্রিয় লোকাল ব্যাকআপ বন্ধ।".to_string()
        } else {
            "Automatic local backup is off.".to_string()
        };
    }
    if !has_passphrase {
        return if bn {
            "স্বয়ংক্রিয় ব্যাকআপ চালু আছে কিন্তু পাসফ্রেজ দেওয়া নেই — আগে পাসফ্রেজ দিন।".to_string()
        } else {
            "Automatic backup is on but no passphrase is set — set one first.".to_string()
        };
    }
    if extra.last_auto_backup_failed_at_millis > extra.last_auto_backup_at_millis {
        return if bn {
            "শেষ স্বয়ংক্রিয় ব্যাকআপ ব্যর্থ হয়েছে — জায়গা খালি আছে কিনা দেখুন, অথবা পাসফ্রেজ আবার দিন।".to_string()
        } else {
            "The last automatic backup failed — check free space, or set the passphrase again."
                .to_string()
        };
    }
    if extra.last_auto_backup_at_millis == 0 {
        return if bn {
            "স্বয়ংক্রিয় ব্যাকআপ চালু — প্রথমটি শীঘ্রই হবে।".to_string()
        } else {
            "Automatic backup is on — the first one runs shortly.".to_string()
        };
    }
    let day = i64::try_from(extra.last_auto_backup_at_millis / DAY_MILLIS).unwrap_or(i64::MAX);
    let (year, month, date) = crate::civil_date(day);
    let kib = extra.last_auto_backup_bytes.div_ceil(1024);
    if bn {
        format!("শেষ স্বয়ংক্রিয় ব্যাকআপ: {year:04}-{month:02}-{date:02} · {kib} KiB (এই ডিভাইসেই থাকে)।")
    } else {
        format!(
            "Last automatic backup: {year:04}-{month:02}-{date:02} · {kib} KiB (stays on this device)."
        )
    }
}

/// One backup run on a worker thread. The export
/// streams (peak memory independent of size) and the
/// destination is replaced atomically by
/// `export_backup`, so a failed run leaves the previous
/// copies untouched.
fn run_backup(state: Arc<AppState>) {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        let result = (|| -> anyhow::Result<u64> {
            let passphrase = load_passphrase(&state.data_dir, &state.store_key)?
                .ok_or_else(|| anyhow::anyhow!("no auto-backup passphrase set"))?;
            let dir = auto_backup_dir(&state.data_dir);
            std::fs::create_dir_all(&dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            }
            let extra = state
                .extra_settings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let path = dir.join(backup_file_name(now_millis()));
            crate::export_backup(&state.store, &state.identity, &extra, &path, &passphrase)?;
            let bytes = std::fs::metadata(&path).map_or(0, |meta| meta.len());
            prune(&state.data_dir, normalize_keep(extra.auto_backup_keep));
            Ok(bytes)
        })();
        match result {
            Ok(bytes) => {
                info!("auto backup written ({bytes} bytes)");
                update_extra(&state, |extra| {
                    extra.last_auto_backup_at_millis = now_millis();
                    extra.last_auto_backup_bytes = bytes;
                    extra.last_auto_backup_failed_at_millis = 0;
                });
            }
            Err(e) => {
                warn!("auto backup failed: {e}");
                update_extra(&state, |extra| {
                    extra.last_auto_backup_failed_at_millis = now_millis();
                });
            }
        }
        RUNNING.store(false, Ordering::SeqCst);
    });
}

/// "Back up now" from Settings: same run, due or not.
pub(crate) fn run_now(state: &Arc<AppState>) {
    run_backup(state.clone());
}

/// Housekeeping tick: run when due, throttled, with an
/// hourly floor after a failure.
pub(crate) fn tick(state: &Arc<AppState>) {
    let now = now_millis();
    let last = LAST_TICK_MILLIS.load(Ordering::Relaxed);
    if now.saturating_sub(last) < TICK_INTERVAL_MILLIS {
        return;
    }
    LAST_TICK_MILLIS.store(now, Ordering::Relaxed);
    let extra = state
        .extra_settings
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if !is_due(&extra, now) || !has_passphrase(&state.data_dir) {
        return;
    }
    if extra.last_auto_backup_failed_at_millis > extra.last_auto_backup_at_millis
        && now.saturating_sub(extra.last_auto_backup_failed_at_millis) < FAILURE_RETRY_MILLIS
    {
        return;
    }
    run_backup(state.clone());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extra(days: u32, last: u64) -> ExtraSettings {
        ExtraSettings {
            auto_backup_days: days,
            last_auto_backup_at_millis: last,
            ..ExtraSettings::default()
        }
    }

    #[test]
    fn presets_normalize_foreign_to_off() {
        assert_eq!(normalize_days(0), 0);
        assert_eq!(normalize_days(1), 1);
        assert_eq!(normalize_days(45), 0);
        assert_eq!(normalize_keep(5), 5);
        assert_eq!(normalize_keep(2), DEFAULT_AUTO_KEEP);
        assert_eq!(due_at_millis(&extra(0, 0)), None);
    }

    #[test]
    fn due_immediately_then_anchored_on_last_run() {
        assert_eq!(due_at_millis(&extra(7, 0)), Some(0));
        let e = extra(7, 10 * DAY_MILLIS);
        assert_eq!(due_at_millis(&e), Some(17 * DAY_MILLIS));
        assert!(!is_due(&e, 17 * DAY_MILLIS - 1));
        assert!(is_due(&e, 17 * DAY_MILLIS));
    }

    #[test]
    fn prune_keeps_newest_and_never_touches_foreign_files() {
        let names: Vec<String> = [
            "aether-auto-3000.aetherbak",
            "aether-auto-1000.aetherbak",
            "notes.txt",
            "aether-auto-2000.aetherbak",
            "aether-auto-x.aetherbak",
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            files_to_prune(&names, 2),
            vec!["aether-auto-1000.aetherbak".to_string()]
        );
        assert_eq!(files_to_prune(&names, 10).len(), 0);
        assert_eq!(files_to_prune(&names, 1).len(), 2);
    }

    #[test]
    fn passphrase_seals_round_trip_and_wrong_key_fails() {
        let dir = std::env::temp_dir().join(format!("aether-auto-bak-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key = [7u8; 32];
        assert!(!has_passphrase(&dir));
        store_passphrase(&dir, &key, "correct horse battery").unwrap();
        assert!(has_passphrase(&dir));
        let loaded = load_passphrase(&dir, &key).unwrap().unwrap();
        assert_eq!(&*loaded, "correct horse battery");
        // The sealed file never contains the passphrase.
        let raw = std::fs::read(passphrase_path(&dir)).unwrap();
        assert!(
            !raw.windows(7).any(|w| w == b"correct"),
            "passphrase must not sit in plaintext"
        );
        assert!(load_passphrase(&dir, &[9u8; 32]).is_err());
        clear_passphrase(&dir);
        assert!(!has_passphrase(&dir));
        assert!(load_passphrase(&dir, &key).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_line_covers_states_in_both_languages() {
        assert!(status_line(&extra(0, 0), false, false).contains("off"));
        assert!(status_line(&extra(0, 0), true, false).contains("বন্ধ"));
        assert!(status_line(&extra(7, 0), false, false).contains("no passphrase"));
        assert!(status_line(&extra(7, 0), true, false).contains("পাসফ্রেজ"));
        assert!(status_line(&extra(7, 0), false, true).contains("first one"));
        let mut failed = extra(7, 10 * DAY_MILLIS);
        failed.last_auto_backup_failed_at_millis = 11 * DAY_MILLIS;
        assert!(status_line(&failed, false, true).contains("failed"));
        assert!(status_line(&failed, true, true).contains("ব্যর্থ"));
        let mut done = extra(7, 10 * DAY_MILLIS);
        done.last_auto_backup_bytes = 2048;
        assert!(status_line(&done, false, true).contains("Last automatic backup:"));
        assert!(status_line(&done, true, true).contains("শেষ স্বয়ংক্রিয়"));
    }
}
