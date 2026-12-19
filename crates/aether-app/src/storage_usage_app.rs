//! Storage usage manager (Settings → Data & storage): what
//! Aether actually holds on this device, and safe cleanup.
//!
//! Signal's storage screen answers three questions — how much,
//! where, and what can go — so this does the same from measured
//! facts only:
//!
//! * **How much / where**: a recursive walk of the data
//!   directory (symlinks never followed), bucketed by the
//!   top-level entry that owns the bytes: encrypted database,
//!   received media, sent media, stories, voice/video notes,
//!   cache & temporary files, exports, identity & keys, and
//!   everything else. Device free space comes from `statvfs`
//!   where the platform exposes it; when it does not, the UI
//!   says so instead of inventing a number.
//! * **Which chats**: per-conversation attribution from the
//!   store — message-body bytes plus the recorded size of the
//!   media each chat references (a medium forwarded into two
//!   chats is attributed to both; the category totals above
//!   are the on-disk truth and never double-count).
//! * **What can go** (each behind a two-tap confirm in the UI,
//!   each reporting the measured bytes actually freed):
//!   - cache & temporary files (decrypted story-video cache,
//!     share-sheet copies, incoming partials older than a day);
//!   - export copies (proof / whiteboard / trail exports —
//!     the receiving app already has its copy);
//!   - orphaned media files under `downloads/`, `media-sent/`
//!     and `outgoing-media/` that no media record references
//!     and that are at least an hour old, so an in-flight
//!     finalize or a just-queued deposit is never swept;
//!   - one chat's media files, leaving the messages in place.
//!     A file is deleted only when it lives inside the data
//!     directory and nothing else references it (another
//!     chat's message, a sticker pack, a scheduled send);
//!     a sent original outside the data directory — the
//!     user's own gallery file — is never touched.
//!
//! Identity, keys and the database are measured but never
//! offered for deletion here. Scans and cleanups run on a
//! background thread; the UI thread only paints results.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::{
    AppState, AppWindow, ExtraSettings, StorageCategoryItem, StorageChatItem, format_file_size,
    is_bn, now_millis, run_in_background, save_extra_settings, tr,
};

/// One measured bucket of the data directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CategoryUsage {
    /// Stable machine code (never localised).
    pub code: &'static str,
    /// Total bytes of regular files in the bucket.
    pub bytes: u64,
    /// Number of regular files in the bucket.
    pub files: u64,
}

/// Result of walking the whole data directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StorageScan {
    /// Sum of every category.
    pub total_bytes: u64,
    /// Non-empty categories, largest first.
    pub categories: Vec<CategoryUsage>,
    /// Entries that could not be read (counted, never hidden:
    /// the total is then a floor, and the UI says so).
    pub unreadable: u64,
}

/// Per-conversation attribution from the store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ChatUsage {
    /// Conversation id.
    pub conversation_id: String,
    /// Display title.
    pub title: String,
    /// Messages stored for the chat.
    pub messages: u64,
    /// Distinct media items the chat references.
    pub media_count: u64,
    /// Recorded bytes of those media items.
    pub media_bytes: u64,
    /// Message-body bytes plus `media_bytes`.
    pub total_bytes: u64,
}

/// What a cleanup actually freed (measured, not estimated).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CleanupReport {
    /// Files deleted.
    pub files: u64,
    /// Bytes those files held.
    pub bytes: u64,
    /// Files that could not be deleted.
    pub errors: u64,
    /// Candidates deliberately kept (still referenced, or
    /// outside the data directory).
    pub kept: u64,
}

/// Category codes in display order before sorting by size.
const CATEGORIES: &[&str] = &[
    "database",
    "received-media",
    "sent-media",
    "stories",
    "notes",
    "cache",
    "exports",
    "identity",
    "other",
];

/// Which bucket a top-level data-dir entry belongs to.
fn category_of(name: &str) -> &'static str {
    match name {
        "aether.redb" => "database",
        "downloads" => "received-media",
        "media-sent" | "outgoing-media" => "sent-media",
        "story-media" | "story-dht" => "stories",
        "voice-notes" | "video-notes" => "notes",
        "story-cache" | "incoming" | "media-shared" => "cache",
        "proof-exports"
        | "whiteboard-exports"
        | "trail-exports"
        | "chat-exports"
        | "call-history-exports" => "exports",
        "identity.bin" | "store-key.bin" | "key-wrap.bin" | "key-salt.bin" => "identity",
        _ if name
            .get(name.len().saturating_sub(5)..)
            .is_some_and(|ext| ext.eq_ignore_ascii_case(".redb")) =>
        {
            "database"
        }
        _ => "other",
    }
}

/// EN/BN label for a category code.
fn category_label(code: &str, bn: bool) -> &'static str {
    match (code, bn) {
        ("database", false) => "Messages database (encrypted)",
        ("database", true) => "বার্তার ডেটাবেস (এনক্রিপ্টেড)",
        ("received-media", false) => "Received photos, videos & files",
        ("received-media", true) => "পাওয়া ছবি, ভিডিও ও ফাইল",
        ("sent-media", false) => "Sent media copies",
        ("sent-media", true) => "পাঠানো মিডিয়ার কপি",
        ("stories", false) => "Stories",
        ("stories", true) => "স্টোরি",
        ("notes", false) => "Voice & video notes",
        ("notes", true) => "ভয়েস ও ভিডিও নোট",
        ("cache", false) => "Cache & temporary files",
        ("cache", true) => "ক্যাশ ও অস্থায়ী ফাইল",
        ("exports", false) => "Export copies",
        ("exports", true) => "রপ্তানির কপি",
        ("identity", false) => "Identity & keys (never deleted here)",
        ("identity", true) => "পরিচয় ও চাবি (এখান থেকে কখনো মোছা হয় না)",
        (_, false) => "Other app data",
        (_, true) => "অন্যান্য অ্যাপ ডেটা",
    }
}

/// Walk `data_dir` iteratively (no recursion limit, no symlink
/// following) and bucket every regular file by its top-level
/// entry. Unreadable entries are counted, not silently skipped.
pub(crate) fn scan_data_dir(data_dir: &Path) -> StorageScan {
    let mut by_code: HashMap<&'static str, CategoryUsage> = HashMap::new();
    let mut unreadable = 0_u64;
    // (path, category) — category is fixed by the top-level
    // entry, so nested files inherit it.
    let mut stack: Vec<(PathBuf, &'static str)> = Vec::new();
    match std::fs::read_dir(data_dir) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(entry) => {
                        let code = category_of(&entry.file_name().to_string_lossy());
                        stack.push((entry.path(), code));
                    }
                    Err(_) => unreadable += 1,
                }
            }
        }
        Err(_) => unreadable += 1,
    }
    while let Some((path, code)) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            unreadable += 1;
            continue;
        };
        if meta.is_dir() {
            match std::fs::read_dir(&path) {
                Ok(entries) => {
                    for entry in entries {
                        match entry {
                            Ok(entry) => stack.push((entry.path(), code)),
                            Err(_) => unreadable += 1,
                        }
                    }
                }
                Err(_) => unreadable += 1,
            }
        } else {
            // Regular file or symlink: count the entry's own
            // size; a symlink target outside the data dir is
            // not Aether's storage and is never followed.
            let bucket = by_code.entry(code).or_insert(CategoryUsage {
                code,
                bytes: 0,
                files: 0,
            });
            bucket.bytes += meta.len();
            bucket.files += 1;
        }
    }
    let mut categories: Vec<CategoryUsage> = CATEGORIES
        .iter()
        .filter_map(|code| by_code.remove(code))
        .filter(|bucket| bucket.files > 0)
        .collect();
    categories.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.code.cmp(b.code)));
    StorageScan {
        total_bytes: categories.iter().map(|bucket| bucket.bytes).sum(),
        categories,
        unreadable,
    }
}

/// Delete every regular file under `dir` (recursively, symlink
/// targets untouched), keeping the directory skeleton. When
/// `only_stale_partials` is set, only `*.partial` files older
/// than a day go — an active transfer's spool is never swept.
fn clear_dir(dir: &Path, only_stale_partials: bool, now: SystemTime) -> CleanupReport {
    let mut report = CleanupReport::default();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(path) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
                report.errors += 1;
                continue;
            };
            if meta.is_dir() {
                stack.push(entry_path);
                continue;
            }
            if only_stale_partials {
                let is_partial = entry_path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("partial"));
                let stale = meta.modified().is_ok_and(|modified| {
                    now.duration_since(modified)
                        .is_ok_and(|age| age >= Duration::from_hours(24))
                });
                if !is_partial || !stale {
                    report.kept += 1;
                    continue;
                }
            }
            match std::fs::remove_file(&entry_path) {
                Ok(()) => {
                    report.files += 1;
                    report.bytes += meta.len();
                }
                Err(_) => report.errors += 1,
            }
        }
    }
    report
}

fn merge(into: &mut CleanupReport, other: CleanupReport) {
    into.files += other.files;
    into.bytes += other.bytes;
    into.errors += other.errors;
    into.kept += other.kept;
}

/// Clear cache & temporary files: decrypted story-video cache,
/// share-sheet copies, and day-old incoming partials.
pub(crate) fn clear_cache(data_dir: &Path, now: SystemTime) -> CleanupReport {
    let mut report = CleanupReport::default();
    merge(
        &mut report,
        clear_dir(&data_dir.join("story-cache"), false, now),
    );
    merge(
        &mut report,
        clear_dir(&data_dir.join("media-shared"), false, now),
    );
    merge(
        &mut report,
        clear_dir(&data_dir.join("incoming"), true, now),
    );
    report
}

/// Delete export copies (proof / whiteboard / trail). The
/// receiving app already has its copy; ours is residue.
pub(crate) fn clear_exports(data_dir: &Path, now: SystemTime) -> CleanupReport {
    let mut report = CleanupReport::default();
    for dir in [
        "proof-exports",
        "whiteboard-exports",
        "trail-exports",
        "chat-exports",
        "call-history-exports",
    ] {
        merge(&mut report, clear_dir(&data_dir.join(dir), false, now));
    }
    report
}

/// Normalise a path for reference comparison: canonical when
/// the file exists, absolute-lexical otherwise.
fn normalised(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    }
}

/// Every local path a media record points at.
fn referenced_paths(state: &AppState) -> HashSet<PathBuf> {
    state
        .store
        .list_media()
        .unwrap_or_default()
        .iter()
        .filter_map(|media| media.local_path.as_deref())
        .map(|path| normalised(Path::new(path)))
        .collect()
}

/// Media files no record references, at least an hour old (an
/// in-flight finalize writes the file before its record, and a
/// queued deposit's record is written first — the hour covers
/// both orderings with room to spare), partials excluded.
pub(crate) fn orphan_files(
    data_dir: &Path,
    referenced: &HashSet<PathBuf>,
    now: SystemTime,
) -> Vec<(PathBuf, u64)> {
    let mut orphans = Vec::new();
    for dir in ["downloads", "media-sent", "outgoing-media"] {
        let mut stack = vec![data_dir.join(dir)];
        while let Some(path) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&path) else {
                continue;
            };
            for entry in entries.flatten() {
                let entry_path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
                    continue;
                };
                if meta.is_dir() {
                    stack.push(entry_path);
                    continue;
                }
                let is_partial = entry_path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("partial"));
                let old_enough = meta.modified().is_ok_and(|modified| {
                    now.duration_since(modified)
                        .is_ok_and(|age| age >= Duration::from_hours(1))
                });
                if is_partial || !old_enough {
                    continue;
                }
                if referenced.contains(&normalised(&entry_path)) {
                    continue;
                }
                orphans.push((entry_path, meta.len()));
            }
        }
    }
    orphans.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    orphans
}

/// Delete the orphaned media files [`orphan_files`] finds.
pub(crate) fn delete_orphans(state: &AppState, now: SystemTime) -> CleanupReport {
    let referenced = referenced_paths(state);
    let mut report = CleanupReport::default();
    for (path, bytes) in orphan_files(&state.data_dir, &referenced, now) {
        match std::fs::remove_file(&path) {
            Ok(()) => {
                report.files += 1;
                report.bytes += bytes;
            }
            Err(_) => report.errors += 1,
        }
    }
    report
}

/// Per-chat attribution, largest first. Message bodies are
/// decrypted to measure them, so this runs in the background.
pub(crate) fn chat_usage(state: &AppState) -> Vec<ChatUsage> {
    let conversations = state.store.list_conversations().unwrap_or_default();
    let media: HashMap<String, u64> = state
        .store
        .list_media()
        .unwrap_or_default()
        .into_iter()
        .map(|record| (record.id, record.size_bytes))
        .collect();
    let mut by_chat: HashMap<String, ChatUsage> = conversations
        .into_iter()
        .map(|conversation| {
            (
                conversation.id.clone(),
                ChatUsage {
                    conversation_id: conversation.id,
                    title: conversation.title,
                    ..ChatUsage::default()
                },
            )
        })
        .collect();
    let mut counted_media: HashMap<String, HashSet<String>> = HashMap::new();
    for message in state.store.list_messages().unwrap_or_default() {
        let usage = by_chat
            .entry(message.conversation_id.clone())
            .or_insert_with(|| ChatUsage {
                conversation_id: message.conversation_id.clone(),
                title: message.conversation_id.clone(),
                ..ChatUsage::default()
            });
        usage.messages += 1;
        usage.total_bytes += message.body.len() as u64;
        if let Some(media_id) = &message.media_id {
            let seen = counted_media
                .entry(message.conversation_id.clone())
                .or_default();
            if seen.insert(media_id.clone())
                && let Some(size) = media.get(media_id)
            {
                usage.media_count += 1;
                usage.media_bytes += size;
                usage.total_bytes += size;
            }
        }
    }
    let mut chats: Vec<ChatUsage> = by_chat.into_values().collect();
    chats.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| a.title.cmp(&b.title))
    });
    chats
}

/// Delete one chat's media files, keeping its messages. Only
/// files inside the data directory that nothing else
/// references are removed; the media record then honestly
/// shows no local copy. Anything kept is counted, not hidden.
pub(crate) fn delete_chat_media(state: &AppState, conversation_id: &str) -> CleanupReport {
    let mut report = CleanupReport::default();
    let messages = state.store.list_messages().unwrap_or_default();
    let mut wanted: HashSet<String> = HashSet::new();
    let mut referenced_elsewhere: HashSet<String> = HashSet::new();
    for message in &messages {
        if let Some(media_id) = &message.media_id {
            if message.conversation_id == conversation_id {
                wanted.insert(media_id.clone());
            } else {
                referenced_elsewhere.insert(media_id.clone());
            }
        }
    }
    // A scheduled send or a sticker pack still needs its bytes.
    for scheduled in state.store.list_scheduled_messages().unwrap_or_default() {
        if let Some(media_id) = scheduled.media_id.clone() {
            referenced_elsewhere.insert(media_id);
        }
    }
    for pack in state.store.list_sticker_packs().unwrap_or_default() {
        referenced_elsewhere.extend(pack.sticker_media_ids);
    }
    let data_root = normalised(&state.data_dir);
    // Two records can point at one file (dedupe); deleting for
    // this chat must not pull the file from under the other.
    let mut path_refs: HashMap<PathBuf, u64> = HashMap::new();
    let records = state.store.list_media().unwrap_or_default();
    for record in &records {
        if let Some(path) = &record.local_path {
            *path_refs.entry(normalised(Path::new(path))).or_default() += 1;
        }
    }
    for record in records.iter().filter(|record| wanted.contains(&record.id)) {
        if referenced_elsewhere.contains(&record.id) {
            report.kept += 1;
            continue;
        }
        let Some(path) = &record.local_path else {
            continue;
        };
        let path = PathBuf::from(path);
        let normalised_path = normalised(&path);
        if !normalised_path.starts_with(&data_root)
            || path_refs.get(&normalised_path).copied().unwrap_or(0) > 1
        {
            // The user's own file outside the data dir, or a
            // file another record still points at: keep both
            // the file and the record exactly as they are.
            report.kept += 1;
            continue;
        }
        let bytes = std::fs::symlink_metadata(&path).map_or(0, |meta| meta.len());
        match std::fs::remove_file(&path) {
            Ok(()) => {
                report.files += 1;
                report.bytes += bytes;
                let mut cleared = record.clone();
                cleared.local_path = None;
                if state.store.put_media(&cleared).is_err() {
                    report.errors += 1;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Already gone: clear the stale pointer so the
                // chat stops claiming a local copy.
                let mut cleared = record.clone();
                cleared.local_path = None;
                let _ = state.store.put_media(&cleared);
            }
            Err(_) => report.errors += 1,
        }
    }
    report
}

/// Auto-delete choices (days); 0 = never (Signal default).
pub(crate) const AUTO_DELETE_CHOICES: [u32; 5] = [0, 30, 90, 180, 365];

/// Snap any stored/UI value to a real choice; unknown values
/// mean never, so a corrupt setting can never delete media.
pub(crate) fn sanitise_auto_delete_days(days: u32) -> u32 {
    if AUTO_DELETE_CHOICES.contains(&days) {
        days
    } else {
        0
    }
}

/// One sweep a day at most, however often the node ticks.
const AUTO_DELETE_INTERVAL_MILLIS: u64 = 24 * 3600 * 1000;
const APP_STATE_AUTO_DELETE_LAST_RUN: &str = "auto_delete_media_last_run";

/// Signal-style auto-delete: remove this device's media files
/// whose newest referencing message AND whose file on disk
/// are both older than `days`. The message stays; only the
/// local copy goes (the record then honestly shows no local
/// file). Never swept: sticker-pack / scheduled-send /
/// pinned-message media, media no message references (the
/// orphan cleanup owns those), files outside the data
/// directory (the user's own gallery originals), and a file
/// another record still points at. A just re-downloaded old
/// photo survives until its file is itself old.
pub(crate) fn auto_delete_old_media(
    state: &AppState,
    days: u32,
    now_millis_value: u64,
) -> CleanupReport {
    let mut report = CleanupReport::default();
    let days = sanitise_auto_delete_days(days);
    if days == 0 {
        return report;
    }
    let cutoff = now_millis_value.saturating_sub(u64::from(days) * 24 * 3600 * 1000);
    let messages = state.store.list_messages().unwrap_or_default();
    let mut newest_ref: HashMap<String, u64> = HashMap::new();
    let mut pinned_media: HashSet<String> = HashSet::new();
    let pinned_ids: HashSet<String> = state
        .store
        .list_conversations()
        .unwrap_or_default()
        .into_iter()
        .flat_map(|conversation| conversation.pinned_message_ids)
        .collect();
    for message in &messages {
        if let Some(media_id) = &message.media_id {
            let entry = newest_ref.entry(media_id.clone()).or_default();
            *entry = (*entry).max(message.sent_millis);
            if pinned_ids.contains(&message.id) {
                pinned_media.insert(media_id.clone());
            }
        }
    }
    let mut protected: HashSet<String> = pinned_media;
    for scheduled in state.store.list_scheduled_messages().unwrap_or_default() {
        if let Some(media_id) = scheduled.media_id.clone() {
            protected.insert(media_id);
        }
    }
    for pack in state.store.list_sticker_packs().unwrap_or_default() {
        protected.extend(pack.sticker_media_ids);
    }
    let data_root = normalised(&state.data_dir);
    let records = state.store.list_media().unwrap_or_default();
    let mut path_refs: HashMap<PathBuf, u64> = HashMap::new();
    for record in &records {
        if let Some(path) = &record.local_path {
            *path_refs.entry(normalised(Path::new(path))).or_default() += 1;
        }
    }
    for record in &records {
        let Some(path) = &record.local_path else {
            continue;
        };
        let Some(&newest) = newest_ref.get(&record.id) else {
            continue;
        };
        if newest >= cutoff {
            continue;
        }
        if protected.contains(&record.id) {
            report.kept += 1;
            continue;
        }
        let path = PathBuf::from(path);
        let normalised_path = normalised(&path);
        if !normalised_path.starts_with(&data_root)
            || path_refs.get(&normalised_path).copied().unwrap_or(0) > 1
        {
            report.kept += 1;
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let file_old = meta.modified().is_ok_and(|modified| {
            modified
                .duration_since(SystemTime::UNIX_EPOCH)
                .is_ok_and(|age| age.as_millis() < u128::from(cutoff))
        });
        if !file_old {
            report.kept += 1;
            continue;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => {
                report.files += 1;
                report.bytes += meta.len();
                let mut cleared = record.clone();
                cleared.local_path = None;
                if state.store.put_media(&cleared).is_err() {
                    report.errors += 1;
                }
            }
            Err(_) => report.errors += 1,
        }
    }
    report
}

/// Node-tick housekeeping: when the setting is on and a day
/// has passed since the last sweep, run one on a worker
/// thread (never the node loop) and stamp the run first, so
/// a crash mid-sweep cannot loop deletions every tick.
pub(crate) fn auto_delete_tick(state: &Arc<AppState>) {
    let days = state.extra_settings.lock().map_or(0, |guard| {
        sanitise_auto_delete_days(guard.auto_delete_media_days)
    });
    if days == 0 {
        return;
    }
    let now = now_millis();
    let last: u64 = state
        .store
        .get_app_state(APP_STATE_AUTO_DELETE_LAST_RUN)
        .ok()
        .flatten()
        .unwrap_or(0);
    if now.saturating_sub(last) < AUTO_DELETE_INTERVAL_MILLIS {
        return;
    }
    if state
        .store
        .put_app_state(APP_STATE_AUTO_DELETE_LAST_RUN, &now)
        .is_err()
    {
        return;
    }
    let state = state.clone();
    std::thread::spawn(move || {
        let report = auto_delete_old_media(&state, days, now_millis());
        if report.files > 0 || report.errors > 0 {
            tracing::info!(
                files = report.files,
                bytes = report.bytes,
                errors = report.errors,
                "auto-delete old media sweep"
            );
        }
    });
}

/// Everything the Settings section paints, gathered off the
/// UI thread.
struct StorageSnapshot {
    scan: StorageScan,
    chats: Vec<ChatUsage>,
    orphan_count: u64,
    orphan_bytes: u64,
    free_bytes: Option<u64>,
}

fn snapshot(state: &AppState) -> StorageSnapshot {
    let scan = scan_data_dir(&state.data_dir);
    let referenced = referenced_paths(state);
    let orphans = orphan_files(&state.data_dir, &referenced, SystemTime::now());
    StorageSnapshot {
        scan,
        chats: chat_usage(state),
        orphan_count: orphans.len() as u64,
        orphan_bytes: orphans.iter().map(|(_, bytes)| bytes).sum(),
        free_bytes: crate::backup_stream_app::available_space_bytes(&state.data_dir),
    }
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn paint(app: &AppWindow, state: &AppState, snap: &StorageSnapshot) {
    let bn = is_bn(state);
    let total = snap.scan.total_bytes;
    app.set_storage_total_text(SharedString::from(if bn {
        format!(
            "মোট {} · {}টি ফাইল",
            format_file_size(total),
            snap.scan.categories.iter().map(|c| c.files).sum::<u64>()
        )
    } else {
        format!(
            "{} total · {} files",
            format_file_size(total),
            snap.scan.categories.iter().map(|c| c.files).sum::<u64>()
        )
    }));
    app.set_storage_free_text(SharedString::from(match snap.free_bytes {
        Some(free) if bn => format!("ডিভাইসে খালি আছে {}", format_file_size(free)),
        Some(free) => format!("{} free on this device", format_file_size(free)),
        None if bn => "ডিভাইসে খালি জায়গা জানা যায়নি".to_string(),
        None => "Free space on this device is unknown".to_string(),
    }));
    if snap.scan.unreadable > 0 {
        app.set_storage_status(SharedString::from(if bn {
            format!(
                "{}টি জিনিস পড়া যায়নি — মোট হিসাব তার চেয়ে কম হতে পারে।",
                snap.scan.unreadable
            )
        } else {
            format!(
                "{} item(s) could not be read — the total may be higher.",
                snap.scan.unreadable
            )
        }));
    }
    let categories: Vec<StorageCategoryItem> = snap
        .scan
        .categories
        .iter()
        .map(|bucket| {
            #[expect(clippy::cast_precision_loss)]
            // A bar fraction; precision above 2^24 bytes is
            // irrelevant to the display.
            let fraction = if total == 0 {
                0.0
            } else {
                bucket.bytes as f32 / total as f32
            };
            StorageCategoryItem {
                label: SharedString::from(category_label(bucket.code, bn)),
                detail: SharedString::from(if bn {
                    format!(
                        "{} · {}টি ফাইল",
                        format_file_size(bucket.bytes),
                        bucket.files
                    )
                } else {
                    format!(
                        "{} · {} files",
                        format_file_size(bucket.bytes),
                        bucket.files
                    )
                }),
                fraction,
            }
        })
        .collect();
    app.set_storage_categories(ModelRc::new(VecModel::from(categories)));
    let chats: Vec<StorageChatItem> = snap
        .chats
        .iter()
        .map(|chat| StorageChatItem {
            chat_id: SharedString::from(chat.conversation_id.clone()),
            title: SharedString::from(chat.title.clone()),
            detail: SharedString::from(if bn {
                format!(
                    "{} · {}টি বার্তা",
                    format_file_size(chat.total_bytes),
                    chat.messages
                )
            } else {
                format!(
                    "{} · {} messages",
                    format_file_size(chat.total_bytes),
                    chat.messages
                )
            }),
            media_detail: SharedString::from(if chat.media_count == 0 {
                String::new()
            } else if bn {
                format!(
                    "মিডিয়া {} · {}টি",
                    format_file_size(chat.media_bytes),
                    chat.media_count
                )
            } else {
                format!(
                    "Media {} · {} items",
                    format_file_size(chat.media_bytes),
                    chat.media_count
                )
            }),
            has_media: chat.media_count > 0,
        })
        .collect();
    app.set_storage_chats(ModelRc::new(VecModel::from(chats)));
    let bucket_bytes = |code: &str| {
        snap.scan
            .categories
            .iter()
            .find(|bucket| bucket.code == code)
            .map_or(0, |bucket| bucket.bytes)
    };
    app.set_storage_cache_text(SharedString::from(format_file_size(bucket_bytes("cache"))));
    app.set_storage_exports_text(SharedString::from(format_file_size(bucket_bytes(
        "exports",
    ))));
    app.set_storage_orphan_text(SharedString::from(if bn {
        format!(
            "{} · {}টি ফাইল",
            format_file_size(snap.orphan_bytes),
            snap.orphan_count
        )
    } else {
        format!(
            "{} · {} files",
            format_file_size(snap.orphan_bytes),
            snap.orphan_count
        )
    }));
}

/// Re-measure and repaint (background scan, UI paint).
pub(crate) fn refresh(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_for_work = state.clone();
    let state_for_paint = state.clone();
    run_in_background(
        weak,
        move || snapshot(&state_for_work),
        move |app, snap| paint(app, &state_for_paint, &snap),
    );
}

/// Wire the Settings → Data & storage section.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_refresh_storage_usage(move || {
        if let Some(app) = weak.upgrade() {
            app.set_storage_status(SharedString::from(tr(
                &state_clone,
                "Measuring…",
                "মাপা হচ্ছে…",
            )));
            refresh(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_storage_cleanup(move |kind| {
        let kind = kind.to_string();
        let state_for_work = state_clone.clone();
        let state_for_paint = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || {
                let now = SystemTime::now();
                let report = match kind.as_str() {
                    "cache" => clear_cache(&state_for_work.data_dir, now),
                    "exports" => clear_exports(&state_for_work.data_dir, now),
                    "orphans" => delete_orphans(&state_for_work, now),
                    _ => kind
                        .strip_prefix("chat-media:")
                        .map_or_else(CleanupReport::default, |chat_id| {
                            delete_chat_media(&state_for_work, chat_id)
                        }),
                };
                (report, snapshot(&state_for_work))
            },
            move |app, (report, snap)| {
                let bn = is_bn(&state_for_paint);
                let mut status = if report.files == 0 && report.errors == 0 {
                    if bn {
                        "মোছার মতো কিছু ছিল না।".to_string()
                    } else {
                        "Nothing to delete.".to_string()
                    }
                } else if bn {
                    format!(
                        "{} খালি হয়েছে · {}টি ফাইল মোছা হয়েছে।",
                        format_file_size(report.bytes),
                        report.files
                    )
                } else {
                    format!(
                        "Freed {} · {} files deleted.",
                        format_file_size(report.bytes),
                        report.files
                    )
                };
                if report.kept > 0 {
                    if bn {
                        let _ = write!(status, " {}টি রাখা হয়েছে (এখনো দরকার)।", report.kept);
                    } else {
                        let _ = write!(status, " {} kept (still in use).", report.kept);
                    }
                }
                if report.errors > 0 {
                    if bn {
                        let _ = write!(status, " {}টি মোছা যায়নি।", report.errors);
                    } else {
                        let _ = write!(status, " {} could not be deleted.", report.errors);
                    }
                }
                // Paint first (it may set the unreadable-items
                // note), then the cleanup result wins the line.
                paint(app, &state_for_paint, &snap);
                app.set_storage_status(SharedString::from(status));
                app.set_storage_armed(SharedString::from(""));
                crate::refresh_messages_targeted(app, &state_for_paint);
            },
        );
    });

    // Auto-delete old media (Signal style): persist at once;
    // turning it on (or shortening it) sweeps immediately in
    // the background and reports measured freed bytes, so the
    // user sees the effect of the choice they just made.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_auto_delete_media_changed(move |days| {
        let days = sanitise_auto_delete_days(u32::try_from(days).unwrap_or(0));
        let mut extra = state_clone
            .extra_settings
            .lock()
            .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
        extra.auto_delete_media_days = days;
        if let Err(e) = save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra) {
            tracing::warn!("failed to save auto-delete media: {e}");
        }
        if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
        if days == 0 {
            return;
        }
        let state_for_work = state_clone.clone();
        let state_for_paint = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || {
                let report = auto_delete_old_media(&state_for_work, days, now_millis());
                let _ = state_for_work
                    .store
                    .put_app_state(APP_STATE_AUTO_DELETE_LAST_RUN, &now_millis());
                (report, snapshot(&state_for_work))
            },
            move |app, (report, snap)| {
                paint(app, &state_for_paint, &snap);
                let bn = is_bn(&state_for_paint);
                app.set_storage_status(SharedString::from(if report.files == 0 {
                    if bn {
                        "স্বয়ংক্রিয় মোছা চালু — এখন মোছার মতো পুরনো মিডিয়া নেই।".to_string()
                    } else {
                        "Auto-delete on — no old media to remove right now.".to_string()
                    }
                } else if bn {
                    format!(
                        "স্বয়ংক্রিয় মোছা: {} খালি হয়েছে · {}টি পুরনো মিডিয়া ফাইল মোছা হয়েছে। বার্তাগুলো আছে।",
                        format_file_size(report.bytes),
                        report.files
                    )
                } else {
                    format!(
                        "Auto-delete freed {} · {} old media files removed. Messages kept.",
                        format_file_size(report.bytes),
                        report.files
                    )
                }));
                crate::refresh_messages_targeted(app, &state_for_paint);
            },
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, bytes: usize) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, vec![7_u8; bytes]).unwrap();
    }

    #[test]
    fn scan_buckets_by_top_level_entry() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir.path().join("aether.redb"), 100);
        write(&dir.path().join("downloads/photo.jpg"), 50);
        write(&dir.path().join("downloads/nested/clip.mp4"), 25);
        write(&dir.path().join("identity.bin"), 10);
        write(&dir.path().join("mystery/blob"), 5);
        let scan = scan_data_dir(dir.path());
        assert_eq!(scan.total_bytes, 190);
        assert_eq!(scan.unreadable, 0);
        let by_code: HashMap<&str, u64> = scan
            .categories
            .iter()
            .map(|bucket| (bucket.code, bucket.bytes))
            .collect();
        assert_eq!(by_code["database"], 100);
        assert_eq!(by_code["received-media"], 75);
        assert_eq!(by_code["identity"], 10);
        assert_eq!(by_code["other"], 5);
        // Largest first.
        assert_eq!(scan.categories[0].code, "database");
    }

    #[test]
    fn clear_cache_keeps_fresh_incoming_partial() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir.path().join("story-cache/story.mp4"), 40);
        write(&dir.path().join("media-shared/copy.jpg"), 30);
        write(&dir.path().join("incoming/live.partial"), 20);
        // "Now" a day later: the partial is stale and goes.
        let later = SystemTime::now() + Duration::from_hours(25);
        let report = clear_cache(dir.path(), later);
        assert_eq!(report.files, 3);
        assert_eq!(report.bytes, 90);
        assert!(!dir.path().join("incoming/live.partial").exists());
        // A fresh partial is an active transfer: kept.
        write(&dir.path().join("incoming/live2.partial"), 20);
        let report = clear_cache(dir.path(), SystemTime::now());
        assert_eq!(report.files, 0);
        assert_eq!(report.kept, 1);
        assert!(dir.path().join("incoming/live2.partial").exists());
    }

    #[test]
    fn orphans_skip_referenced_fresh_and_partial_files() {
        let dir = tempfile::tempdir().unwrap();
        let kept = dir.path().join("downloads/kept.jpg");
        let orphan = dir.path().join("downloads/orphan.jpg");
        let fresh = dir.path().join("media-sent/fresh.jpg");
        write(&kept, 10);
        write(&orphan, 20);
        write(&fresh, 30);
        write(&dir.path().join("downloads/spool.partial"), 40);
        let referenced: HashSet<PathBuf> = std::iter::once(normalised(&kept)).collect();
        // Two hours later the hour-old rule passes for the
        // files written above; the partial still never counts.
        let later = SystemTime::now() + Duration::from_hours(2);
        let orphans = orphan_files(dir.path(), &referenced, later);
        let names: Vec<String> = orphans
            .iter()
            .map(|(path, _)| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["fresh.jpg", "orphan.jpg"]);
        // Right now, everything is too fresh to sweep.
        assert_eq!(
            orphan_files(dir.path(), &referenced, SystemTime::now()).len(),
            0
        );
    }

    #[test]
    fn auto_delete_choices_sanitise_to_never() {
        for days in AUTO_DELETE_CHOICES {
            assert_eq!(sanitise_auto_delete_days(days), days);
        }
        // A corrupt/unknown value must never delete media.
        assert_eq!(sanitise_auto_delete_days(1), 0);
        assert_eq!(sanitise_auto_delete_days(9999), 0);
    }

    #[test]
    fn category_labels_exist_in_both_languages() {
        for code in CATEGORIES {
            assert_ne!(category_label(code, false), "");
            assert_ne!(category_label(code, true), "");
        }
    }
}
