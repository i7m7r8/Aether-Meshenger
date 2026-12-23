//! Backup restore drill: prove a backup actually restores,
//! without touching live data.
//!
//! Verify (`inspect_streaming` / legacy decrypt) only proves
//! the file decrypts and its end-record counts are
//! self-consistent. It does not prove the rows import into a
//! store, the store reopens, the indexes rebuild, or the
//! media lands on disk hash-verified — the exact things that
//! fail on a new phone at the worst moment. The drill runs
//! the real restore (`import_backup_to`) into a throwaway
//! scratch store under `<data_dir>/backup-drill/<uuid>/`
//! with a random key, reopens that store, cross-checks the
//! live counts against the backup's own summary, measures
//! the media that landed, then deletes the scratch tree
//! whatever happened. Live data, the pending-restore slot
//! and the registration-lock gate are never touched: a drill
//! is not a restore and must not burn a PIN attempt.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use aether_store::Store;
use rand::{TryRng, rngs::SysRng};
use zeroize::Zeroizing;

use crate::BackupSummary;

/// What a finished drill proved. Counts are the backup's own
/// summary; `*_restored` are read back from the reopened
/// scratch store, so a mismatch is visible instead of
/// assumed away.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DrillReport {
    /// Streaming v4 (`true`) or legacy v1–v3 (`false`).
    pub streaming: bool,
    /// Backup creation time (millis; 0 = legacy unknown).
    pub created_at_millis: u64,
    /// Contacts the backup claims / the scratch store holds.
    pub contacts: usize,
    /// Contacts read back after reopen.
    pub contacts_restored: usize,
    /// Conversations the backup claims.
    pub conversations: usize,
    /// Conversations read back after reopen.
    pub conversations_restored: usize,
    /// Messages the backup claims.
    pub messages: usize,
    /// Messages read back after reopen.
    pub messages_restored: usize,
    /// Total records the backup claims.
    pub records: usize,
    /// Media files embedded in the backup.
    pub media_files: usize,
    /// Media files found on disk in the scratch tree.
    pub media_files_on_disk: usize,
    /// Bytes of media found on disk in the scratch tree.
    pub media_bytes_on_disk: u64,
    /// Whether the backup's identity is this device's current
    /// identity. Compared by hash; the identity secret itself
    /// is never retained in the report.
    pub identity_matches_current: bool,
    /// Wall time of the whole drill.
    pub duration_millis: u64,
    /// Whether the scratch tree (decrypted rows + media) was
    /// fully deleted afterwards. `false` is reported, never
    /// hidden: plaintext must not linger silently.
    pub scratch_wiped: bool,
}

impl DrillReport {
    /// Every claimed count read back exactly, and every
    /// embedded media file landed. Media that was never
    /// embedded (not downloaded on the old phone) is not
    /// counted by the summary, so it cannot fail this.
    #[must_use]
    pub(crate) fn counts_match(&self) -> bool {
        self.contacts == self.contacts_restored
            && self.conversations == self.conversations_restored
            && self.messages == self.messages_restored
            && self.media_files == self.media_files_on_disk
    }
}

/// Deletes the scratch tree on drop, including on error and
/// panic paths, so decrypted backup contents never outlive
/// the drill by accident.
struct ScratchTree {
    root: PathBuf,
    wiped: bool,
}

impl ScratchTree {
    fn wipe(&mut self) -> bool {
        if self.wiped {
            return true;
        }
        self.wiped = std::fs::remove_dir_all(&self.root).is_ok() || !self.root.exists();
        self.wiped
    }
}

impl Drop for ScratchTree {
    fn drop(&mut self) {
        let _ = self.wipe();
    }
}

/// Count files and bytes under `dir` (media lands in
/// `<scratch>/downloads/`). Missing dir = nothing landed.
fn measure_tree(dir: &Path) -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(meta) = entry.metadata() {
                files += 1;
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    (files, bytes)
}

/// Run the drill against the picked backup file. The current
/// identity is passed as the BLAKE3 hex of its `to_hex()`
/// form — the same binding `ExpectedBackup` uses — so no
/// secret material enters this module.
///
/// # Errors
///
/// Returns an error if the backup cannot be decrypted or
/// restored into the scratch store (wrong passphrase,
/// truncation, malformed rows), or the scratch store cannot
/// be created/reopened. The scratch tree is deleted either
/// way; live data is never written.
pub(crate) fn run_restore_drill(
    backup_path: &Path,
    passphrase: &str,
    data_dir: &Path,
    current_identity_hash: &str,
) -> anyhow::Result<DrillReport> {
    let started = Instant::now();
    let streaming = crate::backup_stream_app::is_streaming_backup(backup_path)?;
    let root = data_dir
        .join("backup-drill")
        .join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Decrypted rows and media sit here briefly: owner-only.
        let _ = std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700));
    }
    let mut scratch = ScratchTree {
        root: root.clone(),
        wiped: false,
    };

    let mut key = Zeroizing::new([0u8; 32]);
    SysRng
        .try_fill_bytes(&mut *key)
        .map_err(|e| anyhow::anyhow!("random source failed: {e}"))?;
    let db_path = root.join("aether.redb");
    let summary: BackupSummary = {
        let store = Store::open(&db_path, Zeroizing::new(*key))
            .map_err(|e| anyhow::anyhow!("drill store: {e}"))?;
        crate::import_backup_to(&store, backup_path, passphrase, Some(&root))?
        // Store drops here so the reopen below proves the
        // restored database stands on its own, exactly like
        // first launch on a new phone.
    };
    let (contacts_restored, conversations_restored, messages_restored) = {
        let store = Store::open(&db_path, Zeroizing::new(*key))
            .map_err(|e| anyhow::anyhow!("drill store reopen: {e}"))?;
        (
            store
                .list_contacts()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .len(),
            store
                .list_conversations()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .len(),
            store
                .list_messages()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .len(),
        )
    };
    let (media_files_on_disk, media_bytes_on_disk) = measure_tree(&root.join("downloads"));
    let identity_matches_current =
        aether_crypto::blake3_hex(summary.identity.to_hex().as_bytes()) == current_identity_hash;
    let scratch_wiped = scratch.wipe();
    Ok(DrillReport {
        streaming,
        created_at_millis: summary.created_at_millis,
        contacts: summary.contacts,
        contacts_restored,
        conversations: summary.conversations,
        conversations_restored,
        messages: summary.messages,
        messages_restored,
        records: summary.records,
        media_files: summary.media_files,
        media_files_on_disk,
        media_bytes_on_disk,
        identity_matches_current,
        duration_millis: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        scratch_wiped,
    })
}

/// Human drill result, EN/BN. Says what was proved (real
/// restore into a scratch store, reopen, counts, media on
/// disk, scratch deleted) and flags a different identity or
/// a count mismatch instead of a blanket "OK".
#[must_use]
pub(crate) fn drill_report_line(report: &DrillReport, bn: bool) -> String {
    let secs = report.duration_millis.div_ceil(1000);
    let mut line = if bn {
        format!(
            "রিস্টোর ড্রিল সফল: ব্যাকআপটি আলাদা অস্থায়ী স্টোরে সত্যিই ফিরিয়ে আনা হয়েছে ও আবার খোলা হয়েছে — {} যোগাযোগ · {} কথোপকথন · {} বার্তা · {}/{} মিডিয়া ফাইল ডিস্কে · মোট {} রেকর্ড · {secs} সেকেন্ড।",
            report.contacts_restored,
            report.conversations_restored,
            report.messages_restored,
            report.media_files_on_disk,
            report.media_files,
            report.records
        )
    } else {
        format!(
            "Restore drill passed: the backup was really restored into a separate scratch store and reopened — {} contacts · {} conversations · {} messages · {}/{} media files on disk · {} records total · {secs}s.",
            report.contacts_restored,
            report.conversations_restored,
            report.messages_restored,
            report.media_files_on_disk,
            report.media_files,
            report.records
        )
    };
    // Format + measured media bytes: a legacy whole-file
    // backup and a streaming v4 backup drill differently,
    // and the byte count is what the scratch tree held.
    let media_bytes = crate::backup_stream_app::format_bytes(report.media_bytes_on_disk);
    if bn {
        let _ = write!(
            line,
            " ফরম্যাট: {} · ডিস্কে মিডিয়া {media_bytes}।",
            if report.streaming {
                "স্ট্রিমিং v4"
            } else {
                "লিগ্যাসি v1–v3"
            }
        );
    } else {
        let _ = write!(
            line,
            " Format: {} · media on disk {media_bytes}.",
            if report.streaming {
                "streaming v4"
            } else {
                "legacy v1–v3"
            }
        );
    }
    if !report.counts_match() {
        line.push_str(if bn {
            " সতর্কতা: ব্যাকআপের দাবি করা সংখ্যার সঙ্গে ফিরিয়ে আনা সংখ্যা মেলেনি।"
        } else {
            " Warning: restored counts do not match the backup's claimed counts."
        });
    }
    if !report.identity_matches_current {
        line.push_str(if bn {
            " এই ব্যাকআপে অন্য পরিচয় আছে — ফিরিয়ে আনলে বর্তমান পরিচয় বদলে যাবে।"
        } else {
            " This backup holds a different identity — restoring it would replace the current one."
        });
    }
    if report.scratch_wiped {
        line.push_str(if bn {
            " অস্থায়ী কপি মুছে ফেলা হয়েছে; আপনার আসল ডেটা ছোঁয়া হয়নি।"
        } else {
            " The scratch copy was deleted; your real data was not touched."
        });
    } else {
        line.push_str(if bn {
            " সতর্কতা: অস্থায়ী কপি মুছতে পারা যায়নি — অ্যাপের ডেটা ফোল্ডারে backup-drill মুছে ফেলুন।"
        } else {
            " Warning: the scratch copy could not be deleted — remove backup-drill from the app data folder."
        });
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> DrillReport {
        DrillReport {
            streaming: true,
            created_at_millis: 1,
            contacts: 2,
            contacts_restored: 2,
            conversations: 3,
            conversations_restored: 3,
            messages: 4,
            messages_restored: 4,
            records: 9,
            media_files: 1,
            media_files_on_disk: 1,
            media_bytes_on_disk: 10,
            identity_matches_current: true,
            duration_millis: 1500,
            scratch_wiped: true,
        }
    }

    #[test]
    fn counts_match_requires_every_count() {
        assert!(report().counts_match());
        let mut short = report();
        short.messages_restored = 3;
        assert!(!short.counts_match());
        let mut media_short = report();
        media_short.media_files_on_disk = 0;
        assert!(!media_short.counts_match());
    }

    #[test]
    fn report_line_flags_mismatch_identity_and_wipe() {
        let ok = drill_report_line(&report(), false);
        assert!(ok.contains("Restore drill passed"));
        assert!(!ok.contains("Warning"));
        let mut bad = report();
        bad.messages_restored = 0;
        bad.identity_matches_current = false;
        bad.scratch_wiped = false;
        let line = drill_report_line(&bad, false);
        assert!(line.contains("do not match"));
        assert!(line.contains("different identity"));
        assert!(line.contains("could not be deleted"));
        let bn = drill_report_line(&bad, true);
        assert!(bn.contains("রিস্টোর ড্রিল"));
        assert!(bn.contains("অন্য পরিচয়"));
    }

    #[test]
    fn measure_tree_counts_nested_files() {
        let dir =
            std::env::temp_dir().join(format!("aether-drill-measure-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.bin"), b"12345").unwrap();
        std::fs::write(dir.join("sub/b.bin"), b"123").unwrap();
        assert_eq!(measure_tree(&dir), (2, 8));
        assert_eq!(measure_tree(&dir.join("missing")), (0, 0));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
