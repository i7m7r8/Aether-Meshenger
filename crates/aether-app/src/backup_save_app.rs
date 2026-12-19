//! Backup export destination: a real save dialog on desktop,
//! Downloads on mobile — streaming either way.
//!
//! The picker library (`robius-file-picker`) has no
//! "show a save dialog and give me the chosen path" call:
//! `save_data` takes the whole file as a byte buffer (the
//! backup back in RAM — exactly what format v4 exists to
//! avoid) and `save_to_downloads` copies a source file into
//! Downloads with no dialog at all. Desktop therefore used
//! to export to a temp file in the data directory and then
//! silently copy it into `~/Downloads` under an auto-uniquified
//! name: double disk usage, no choice of location or name,
//! and a user who looked where they expected found nothing.
//!
//! On desktop (Linux/macOS/Windows) this module now opens
//! the native save dialog (`rfd`, the same backend the
//! picker library wraps on desktop) *before* exporting —
//! cancelling costs no Argon2id run and no streaming — and
//! then streams the v4 backup straight to the chosen path
//! via [`crate::export_backup`], which writes a unique
//! partial sibling and renames over the destination only on
//! success. Peak memory stays one AEAD chunk plus the
//! largest single record, however large the backup, and no
//! temp copy exists. Overwriting an existing backup is the
//! dialog's own native confirmation; a failed export leaves
//! that old backup untouched.
//!
//! Android/iOS keep the previous path: stream to a temp file
//! in the data directory, then hand it to the platform by
//! path (`save_to_downloads`: MediaStore on Android), never
//! as bytes.

use std::path::{Path, PathBuf};

use aether_store::Store;

use crate::{ExtraSettings, PersistedIdentity, civil_date, export_backup, now_millis};

/// Default file name offered by the save dialog and used
/// for the mobile Downloads copy: `aether-backup-YYYY-MM-DD.yzbak`
/// (UTC date, as before).
pub(crate) fn default_backup_file_name() -> String {
    #[expect(clippy::cast_possible_wrap)] // days since epoch fits i64
    let (year, month, date) = civil_date((now_millis() / 86_400_000) as i64);
    format!("aether-backup-{year:04}-{month:02}-{date:02}.yzbak")
}

/// Unique partial sibling for an in-progress export to
/// `path`: hidden, in the same directory (so the final
/// rename is atomic and never crosses filesystems), and
/// UUID-suffixed so it can never clobber a file the user
/// already has — the old fixed `*.yzbak.partial` name could
/// overwrite a same-named file sitting next to the chosen
/// destination. Callers create it with `create_new`.
pub(crate) fn partial_sibling(path: &Path) -> PathBuf {
    let name = path.file_name().map_or_else(
        || "aether-backup.yzbak".to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    let partial_name = format!(".{name}.partial-{}", uuid::Uuid::new_v4());
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(partial_name),
        _ => PathBuf::from(partial_name),
    }
}

/// Show the native desktop save dialog and return the path
/// the user chose, or `None` when they cancelled. The
/// chosen path is used exactly as returned — no extension
/// is appended behind the dialog's back, because appending
/// `.yzbak` after the native overwrite confirmation could
/// silently replace a different existing file than the one
/// the user confirmed. The default name already carries
/// the extension, and backup import accepts any name.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn pick_backup_save_path() -> Option<PathBuf> {
    let mut dialog = rfd::FileDialog::new()
        .set_title("Save Aether backup")
        .set_file_name(default_backup_file_name())
        .add_filter("Aether backup", &["yzbak"]);
    if let Some(downloads) = dirs::download_dir().filter(|dir| dir.is_dir()) {
        dialog = dialog.set_directory(downloads);
    }
    dialog.save_file()
}

/// Export an encrypted v4 backup to a user-chosen
/// destination, streaming end to end. Returns `Ok(Some(len))`
/// with the saved size, or `Ok(None)` when the user
/// cancelled the dialog. Runs on a worker thread: the
/// dialog blocks for as long as the user spends in it and
/// the export streams for as long as the backup takes.
///
/// # Errors
///
/// Returns an error if the store cannot be read or the
/// destination cannot be written; a failed export leaves
/// any pre-existing file at the destination untouched.
pub(crate) fn export_backup_with_save_dialog(
    store: &Store,
    identity: &PersistedIdentity,
    extra: &ExtraSettings,
    passphrase: &str,
    data_dir: &Path,
) -> anyhow::Result<Option<u64>> {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _ = data_dir;
        let Some(path) = pick_backup_save_path() else {
            return Ok(None);
        };
        export_backup(store, identity, extra, &path, passphrase)?;
        Ok(Some(std::fs::metadata(&path)?.len()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        // Mobile: stream to a temp file in the data
        // directory, then copy it out by path (MediaStore
        // on Android). The byte-buffer save would put the
        // whole backup back in RAM.
        let temp = data_dir.join(format!(
            "backup-export-{}.yzbak.partial",
            uuid::Uuid::new_v4()
        ));
        let result = (|| -> anyhow::Result<Option<u64>> {
            export_backup(store, identity, extra, &temp, passphrase)?;
            let len = std::fs::metadata(&temp)?.len();
            if crate::save_backup_file(&temp)? {
                Ok(Some(len))
            } else {
                Ok(None)
            }
        })();
        let _ = std::fs::remove_file(&temp);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_name_is_dated_yzbak() {
        let name = default_backup_file_name();
        assert!(name.starts_with("aether-backup-"), "{name}");
        assert!(name.to_ascii_lowercase().ends_with(".yzbak"), "{name}");
        // aether-backup- + YYYY-MM-DD + .yzbak
        assert_eq!(name.len(), "aether-backup-".len() + 10 + ".yzbak".len());
        let date = &name["aether-backup-".len()..name.len() - ".yzbak".len()];
        assert_eq!(date.as_bytes()[4], b'-');
        assert_eq!(date.as_bytes()[7], b'-');
        assert!(
            date.bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'-'),
            "{date}"
        );
    }

    #[test]
    fn partial_sibling_is_unique_hidden_and_beside_destination() {
        let dest = Path::new("/home/user/backups/my backup.yzbak");
        let first = partial_sibling(dest);
        let second = partial_sibling(dest);
        assert_ne!(first, second);
        assert_eq!(first.parent(), dest.parent());
        let name = first.file_name().unwrap().to_string_lossy();
        assert!(name.starts_with(".my backup.yzbak.partial-"), "{name}");
        // Never the old fixed name that could clobber a
        // user's own file next to the destination.
        assert_ne!(first, dest.with_extension("yzbak.partial"));
    }

    #[test]
    fn partial_sibling_handles_bare_file_name() {
        let partial = partial_sibling(Path::new("backup.yzbak"));
        assert!(
            partial
                .parent()
                .is_none_or(|parent| parent.as_os_str().is_empty())
        );
        assert!(
            partial
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".backup.yzbak.partial-")
        );
    }
}
