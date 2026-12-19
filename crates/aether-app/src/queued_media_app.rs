//! Queued-media chunk resend (`src/queued_media_app.rs`).
//!
//! A media message whose first chunk transfer failed (peer
//! offline, no address, no session yet) stays `queued` with
//! its media record persisted. The offline-queue flush must
//! re-send the header + chunks before the envelope for
//! *every* size: bulk transfers were already resent once
//! battery/network deferral lifted, but small media
//! (< 1 MiB — most photos, stickers, voice notes) used to
//! flush envelope-only, so the row was marked sent while
//! the recipient never received a single chunk.
//!
//! Two halves:
//! - [`queued_media_action`]: the pure flush decision.
//!   Media with no local bytes to resend from stays queued
//!   (honest), never envelope-only "sent".
//! - [`persist_outgoing_bytes`]: media that arrives as bare
//!   bytes with no on-disk path (shipped sticker/GIF assets,
//!   a voice note whose first write failed) is written
//!   under `data_dir/outgoing-media/` at send time, so a
//!   later flush always has bytes to resend.

use std::path::Path;

/// What the offline-queue flush does with one queued row's
/// media before (or instead of) the envelope resend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QueuedMediaAction {
    /// No media on the row: envelope-only flush (text).
    EnvelopeOnly,
    /// Re-send header + chunks from the local file first,
    /// then the envelope. Any size, small included.
    ResendChunks,
    /// Bulk transfer still under battery/network deferral:
    /// wait for better conditions (forced Send-now wins).
    DeferBulk,
    /// Media row whose bytes are not on disk (record gone
    /// or no local path): leave queued, never fake a send.
    LeaveQueuedMissingBytes,
}

/// Decide the flush action for one queued row.
///
/// `media_local_path` is `None` when the row references
/// media but the media record is missing, `Some(false)`
/// when the record exists without a local path, and
/// `Some(true)` when bytes are on disk. It is ignored when
/// `has_media_id` is false.
#[must_use]
pub(crate) fn queued_media_action(
    has_media_id: bool,
    media_local_path: Option<bool>,
    size_bytes: u64,
    bulk_threshold_bytes: u64,
    bulk_deferred: bool,
    forced: bool,
) -> QueuedMediaAction {
    if !has_media_id {
        return QueuedMediaAction::EnvelopeOnly;
    }
    if media_local_path != Some(true) {
        return QueuedMediaAction::LeaveQueuedMissingBytes;
    }
    if size_bytes >= bulk_threshold_bytes && bulk_deferred && !forced {
        return QueuedMediaAction::DeferBulk;
    }
    QueuedMediaAction::ResendChunks
}

/// Write outgoing media bytes under
/// `data_dir/outgoing-media/<media_id>-<safe name>` and
/// return the path for the media record. `None` when the
/// write fails — the caller keeps the old no-path record
/// and the flush will honestly leave the row queued.
#[must_use]
pub(crate) fn persist_outgoing_bytes(
    data_dir: &Path,
    media_id: &str,
    file_name: &str,
    bytes: &[u8],
) -> Option<String> {
    let dir = data_dir.join("outgoing-media");
    std::fs::create_dir_all(&dir).ok()?;
    let path = dir.join(format!("{media_id}-{}", safe_file_name(file_name)));
    std::fs::write(&path, bytes).ok()?;
    Some(path.to_string_lossy().into_owned())
}

/// Basename-only, filesystem-safe version of `file_name`:
/// directory components and anything outside
/// `[A-Za-z0-9._-]` are dropped/replaced, leading dots are
/// stripped, and an empty result falls back to `file`.
fn safe_file_name(file_name: &str) -> String {
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    let safe: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    let trimmed = safe.trim_start_matches('.');
    if trimmed.is_empty() {
        "file".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::{QueuedMediaAction, persist_outgoing_bytes, queued_media_action, safe_file_name};

    const BULK: u64 = 1024 * 1024;

    #[test]
    fn small_queued_media_resends_chunks_not_envelope_only() {
        // The regression: a 200 KiB photo queued while the
        // peer was offline must resend its chunks on flush.
        assert_eq!(
            queued_media_action(true, Some(true), 200 * 1024, BULK, false, false),
            QueuedMediaAction::ResendChunks
        );
        // Even under saver/metered deferral, small media is
        // never bulk-deferred.
        assert_eq!(
            queued_media_action(true, Some(true), 200 * 1024, BULK, true, false),
            QueuedMediaAction::ResendChunks
        );
        // Empty/smallest media still has a header + one chunk.
        assert_eq!(
            queued_media_action(true, Some(true), 0, BULK, false, false),
            QueuedMediaAction::ResendChunks
        );
    }

    #[test]
    fn bulk_deferral_and_force_still_apply() {
        assert_eq!(
            queued_media_action(true, Some(true), BULK, BULK, true, false),
            QueuedMediaAction::DeferBulk
        );
        assert_eq!(
            queued_media_action(true, Some(true), BULK, BULK, true, true),
            QueuedMediaAction::ResendChunks
        );
        assert_eq!(
            queued_media_action(true, Some(true), BULK, BULK, false, false),
            QueuedMediaAction::ResendChunks
        );
    }

    #[test]
    fn missing_bytes_leave_queued_and_text_is_envelope_only() {
        assert_eq!(
            queued_media_action(true, None, 10, BULK, false, false),
            QueuedMediaAction::LeaveQueuedMissingBytes
        );
        assert_eq!(
            queued_media_action(true, Some(false), 10, BULK, false, true),
            QueuedMediaAction::LeaveQueuedMissingBytes
        );
        assert_eq!(
            queued_media_action(false, None, 0, BULK, false, false),
            QueuedMediaAction::EnvelopeOnly
        );
    }

    #[test]
    fn persist_outgoing_bytes_round_trips_inside_data_dir() {
        let dir =
            std::env::temp_dir().join(format!("aether-queued-media-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = persist_outgoing_bytes(&dir, "media-1", "../../etc/passwd", b"sticker")
            .expect("persist succeeds");
        let path = std::path::PathBuf::from(path);
        assert!(path.starts_with(dir.join("outgoing-media")));
        assert_eq!(std::fs::read(&path).expect("read back"), b"sticker");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_file_name_strips_paths_and_dots() {
        assert_eq!(safe_file_name("photo.jpg"), "photo.jpg");
        assert_eq!(safe_file_name("/tmp/evil.sh"), "evil.sh");
        assert_eq!(safe_file_name("..\\..\\win.exe"), "win.exe");
        assert_eq!(safe_file_name("..."), "file");
        assert_eq!(safe_file_name("my photo (1).png"), "my_photo__1_.png");
    }
}
