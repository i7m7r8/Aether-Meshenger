//! Immediate media caption composer preview + album.
//!
//! Picking files in a chat used to send one file at once
//! with no caption. Now every pick is stream-copied into
//! app-private staging and a preview sheet shows the
//! photo / video first frame (or an honest placeholder),
//! with the composer text as the first item's editable
//! caption. Nothing is sent until Send; Cancel deletes
//! the staged copies and keeps composer text, reply quote
//! and view-once toggle as they were.
//!
//! Album: the desktop picker multi-selects natively and
//! Android multi-selects through the system document
//! picker with `EXTRA_ALLOW_MULTIPLE`
//! (`org.aether.MultiPickActivity`); "Add more" appends
//! further picks on every platform. Item count is
//! unlimited. Each item carries its own caption: tap a
//! thumbnail to select it, the caption field edits that
//! item, and a caption marker shows which items have one.
//! Remove drops one item, Replace re-picks the selected
//! one. Send runs the existing per-file pipeline
//! sequentially in pick order with an album reference
//! (shared id + position) on every item when there are
//! two or more; the reply quote rides the first item
//! only. A failure mid-album keeps the sheet open with
//! the sent items marked and only the remainder staged
//! for retry — sent items are never re-sent, and the
//! original numbering is kept even if an unsent item is
//! removed before retrying.
//!
//! The staged copies exist because the Android picker
//! hands back cache temp files that die with their
//! handles; staging streams in fixed blocks, so file size
//! is unlimited (storage is the only bound). Conversation
//! and reply target are captured at pick time, so
//! switching chats behind the sheet can never redirect
//! the send.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use slint::{ModelRc, SharedString, VecModel, Weak};
use uuid::Uuid;

use crate::{
    AppState, AppWindow, MediaCaptionItem, MediaSendMeta, clear_busy, clear_error,
    format_file_size, kind_for_path, load_image_bytes, localise_ui, pick_files_to_send,
    refresh_chats, refresh_messages, run_in_background, send_media_path_to, set_busy, show_error,
    tr, view_once_app,
};

/// One picked file waiting in the caption preview sheet.
#[derive(Clone)]
struct PendingItem {
    staged_path: PathBuf,
    original_name: String,
    kind: String,
    size_bytes: u64,
    /// This item's own caption ("" = none).
    caption: String,
    /// Re-encoded preview JPEG (metadata-free), or `None`
    /// for the honest placeholder.
    preview_jpeg: Option<Vec<u8>>,
    /// Already sent in an earlier attempt of this album;
    /// kept in the strip (marked) so positions stay true,
    /// never re-sent on retry.
    sent: bool,
}

/// The staged album (one item = the old single pick).
#[derive(Clone)]
struct PendingAlbum {
    conversation_id: Uuid,
    reply_to: Option<Uuid>,
    album_id: Uuid,
    items: Vec<PendingItem>,
    selected: usize,
    /// True while a send worker owns this album; a second
    /// Send tap (or Cancel/Add/Remove) must not
    /// double-send or delete files under the worker.
    sending: bool,
    /// Album size committed at the first send attempt, so
    /// retry numbering matches what already went out even
    /// after removing an unsent item. `None` until then.
    committed_total: Option<usize>,
    /// Composer text captured at pick time (the first
    /// item's initial caption); cleared from the composer
    /// after a fully successful send only if unchanged.
    initial_caption: String,
}

fn pending_slot() -> &'static Mutex<Option<PendingAlbum>> {
    static PENDING: OnceLock<Mutex<Option<PendingAlbum>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(None))
}

/// Stream-copy `source` to `dest` in fixed blocks; returns
/// bytes copied. Never buffers the file, however large.
fn stream_copy(source: &Path, dest: &Path) -> anyhow::Result<u64> {
    let mut input = std::fs::File::open(source)?;
    let mut output = std::fs::File::create(dest)?;
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        output.write_all(&buffer[..read])?;
        total = total.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
    output.sync_all()?;
    Ok(total)
}

/// Sanitised extension for the staged copy (the send path
/// derives kind/MIME from it, so it must survive; anything
/// non-alphanumeric is dropped rather than trusted).
fn safe_extension(path: &Path) -> String {
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .map(|ext| {
            ext.chars()
                .filter(char::is_ascii_alphanumeric)
                .take(16)
                .collect::<String>()
                .to_lowercase()
        })
        .filter(|ext| !ext.is_empty())
        .unwrap_or_else(|| "bin".to_string())
}

/// Kind label for the sheet (EN/BN). The original file name
/// is deliberately not shown: rename-attachments privacy
/// means it never travels, and the sheet needs only what
/// will be sent — kind and size.
fn kind_label(state: &AppState, kind: &str) -> &'static str {
    match kind {
        "image" => tr(state, "Photo", "ছবি"),
        "video" => tr(state, "Video", "ভিডিও"),
        "gif" => "GIF",
        "voice" => tr(state, "Audio", "অডিও"),
        _ => tr(state, "File", "ফাইল"),
    }
}

/// Sniff the real container from magic bytes. Android
/// document providers often hand back display names with
/// no extension (or a wrong one), and kind/MIME derivation
/// is extension-based — without this a picked photo staged
/// as `.bin`, kind `file`, with no preview and no image
/// pipeline. Returns `(kind, extension)` when recognised.
fn sniff_kind(path: &Path) -> Option<(&'static str, &'static str)> {
    let mut head = [0_u8; 16];
    let read = std::fs::File::open(path)
        .and_then(|mut file| file.read(&mut head))
        .unwrap_or(0);
    let head = &head[..read];
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(("image", "jpg"))
    } else if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(("image", "png"))
    } else if head.starts_with(b"GIF8") {
        Some(("gif", "gif"))
    } else if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        Some(("image", "webp"))
    } else if head.len() >= 12 && &head[4..8] == b"ftyp" {
        // MP4/MOV/HEIC family: brand decides image vs video.
        let brand = &head[8..12];
        if matches!(
            brand,
            b"heic" | b"heix" | b"hevc" | b"mif1" | b"mif2" | b"avif"
        ) {
            Some(("image", "heic"))
        } else if brand == b"M4A " {
            Some(("voice", "m4a"))
        } else {
            Some(("video", "mp4"))
        }
    } else if head.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        Some(("video", "webm"))
    } else if head.starts_with(b"ID3") || head.starts_with(&[0xFF, 0xFB]) {
        Some(("voice", "mp3"))
    } else if head.starts_with(b"OggS") {
        Some(("voice", "ogg"))
    } else if head.starts_with(b"fLaC") {
        Some(("voice", "flac"))
    } else {
        None
    }
}

/// Stage one picked file into app-private staging and
/// decode its preview. Nothing is sent here.
fn stage_one(state: &AppState, picked_path: &Path) -> anyhow::Result<PendingItem> {
    // Extension first, magic bytes as the authority when
    // the name carries no usable extension (kind `file`).
    let by_name = kind_for_path(picked_path);
    let (kind, extension) = if by_name == "file" {
        match sniff_kind(picked_path) {
            Some((kind, ext)) => (kind.to_string(), ext.to_string()),
            None => (by_name.to_string(), safe_extension(picked_path)),
        }
    } else {
        (by_name.to_string(), safe_extension(picked_path))
    };
    let original_name = picked_path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("file")
        .to_string();
    // The send path re-derives kind from the staged name,
    // so a sniffed pick also needs a name with the real
    // extension, not the provider's extensionless one.
    let original_name = if Path::new(&original_name).extension().is_none() && extension != "bin" {
        format!("{original_name}.{extension}")
    } else {
        original_name
    };
    let dir = state.data_dir.join("media-caption-stage");
    std::fs::create_dir_all(&dir)?;
    let staged_path = dir.join(format!("{}.{}", Uuid::now_v7(), extension));
    let size_bytes = match stream_copy(picked_path, &staged_path) {
        Ok(size) => size,
        Err(e) => {
            let _ = std::fs::remove_file(&staged_path);
            return Err(e);
        }
    };
    let preview_jpeg = crate::media_gallery_app::media_caption_preview_jpeg(&kind, &staged_path);
    Ok(PendingItem {
        staged_path,
        original_name,
        kind,
        size_bytes,
        caption: String::new(),
        preview_jpeg,
        sent: false,
    })
}

fn delete_staged(items: &[PendingItem]) {
    for item in items {
        let _ = std::fs::remove_file(&item.staged_path);
    }
}

/// Stage a fresh pick (one or many files) as the pending
/// album, replacing — and deleting — any previous unsent
/// album. The composer text becomes the first item's
/// caption. Runs on a worker thread.
pub(crate) fn stage_picked_album(
    state: &AppState,
    picked_paths: &[PathBuf],
    conversation_id: Uuid,
    reply_to: Option<Uuid>,
    initial_caption: &str,
) -> anyhow::Result<()> {
    let mut items = Vec::with_capacity(picked_paths.len());
    for path in picked_paths {
        match stage_one(state, path) {
            Ok(item) => items.push(item),
            Err(e) => {
                delete_staged(&items);
                return Err(e);
            }
        }
    }
    if items.is_empty() {
        anyhow::bail!("no file was picked");
    }
    items[0].caption = initial_caption.trim().to_string();
    let previous = pending_slot().lock().ok().and_then(|mut slot| {
        slot.replace(PendingAlbum {
            conversation_id,
            reply_to,
            album_id: Uuid::now_v7(),
            items,
            selected: 0,
            sending: false,
            committed_total: None,
            initial_caption: initial_caption.to_string(),
        })
    });
    if let Some(previous) = previous {
        delete_staged(&previous.items);
    }
    Ok(())
}

/// Append further picks to the staged album (Add more).
/// Returns how many were added. A staging failure deletes
/// the copies made in this call and leaves the existing
/// album untouched.
fn append_picked(state: &AppState, picked_paths: &[PathBuf]) -> anyhow::Result<usize> {
    let mut items = Vec::with_capacity(picked_paths.len());
    for path in picked_paths {
        match stage_one(state, path) {
            Ok(item) => items.push(item),
            Err(e) => {
                delete_staged(&items);
                return Err(e);
            }
        }
    }
    let added = items.len();
    if let Ok(mut slot) = pending_slot().lock()
        && let Some(album) = slot.as_mut()
        && !album.sending
    {
        album.items.extend(items);
        album.selected = album.items.len() - added.max(1);
        return Ok(added);
    }
    delete_staged(&items);
    Ok(0)
}

/// Save the caption field's current text into the
/// selected item (called before selection changes, Add,
/// Remove, Replace and Send, so no edit is ever lost by
/// tapping around the sheet).
fn save_field_caption(text: &str) {
    if let Ok(mut slot) = pending_slot().lock()
        && let Some(album) = slot.as_mut()
        && let Some(item) = album.items.get_mut(album.selected)
        && !item.sent
    {
        item.caption = text.trim().to_string();
    }
}

/// Paint the staged album into the sheet and open it:
/// selected item's big preview, thumbnail strip with
/// position / caption / sent markers, count + total size
/// label, and the selected item's caption in the field.
pub(crate) fn show_caption_preview(app: &AppWindow, state: &AppState) {
    let Some(album) = pending_slot().lock().ok().and_then(|slot| slot.clone()) else {
        return;
    };
    let total = album.items.len();
    let total_bytes: u64 = album.items.iter().map(|item| item.size_bytes).sum();
    let strip: Vec<MediaCaptionItem> = album
        .items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let image = item
                .preview_jpeg
                .as_deref()
                .and_then(|bytes| load_image_bytes(bytes, Some("jpg")));
            MediaCaptionItem {
                label: SharedString::from(format!(
                    "{} {}/{} · {} · {}{}",
                    kind_label(state, &item.kind),
                    index + 1,
                    total,
                    format_file_size(item.size_bytes),
                    if item.caption.trim().is_empty() {
                        ""
                    } else {
                        "✎ "
                    },
                    if item.sent {
                        tr(state, "sent", "পাঠানো হয়েছে")
                    } else {
                        ""
                    },
                )),
                image: image.clone().unwrap_or_default(),
                has_image: image.is_some(),
                selected: index == album.selected,
                sent: item.sent,
            }
        })
        .collect();
    app.set_media_caption_items(ModelRc::new(VecModel::from(strip)));
    app.set_media_caption_count(i32::try_from(total).unwrap_or(i32::MAX));
    let Some(item) = album.items.get(album.selected) else {
        return;
    };
    app.set_media_caption_label(SharedString::from(if total > 1 {
        format!(
            "{} {}/{} · {} · {} {} · {}",
            tr(state, "Album", "অ্যালবাম"),
            album.selected + 1,
            total,
            kind_label(state, &item.kind),
            total,
            tr(state, "items", "টি আইটেম"),
            format_file_size(total_bytes),
        )
    } else {
        format!(
            "{} · {}",
            kind_label(state, &item.kind),
            format_file_size(item.size_bytes)
        )
    }));
    app.set_media_caption_is_video(item.kind == "video");
    if let Some(image) = item
        .preview_jpeg
        .as_deref()
        .and_then(|bytes| load_image_bytes(bytes, Some("jpg")))
    {
        app.set_media_caption_preview(image);
        app.set_media_caption_has_preview(true);
    } else {
        app.set_media_caption_preview(slint::Image::default());
        app.set_media_caption_has_preview(false);
    }
    app.set_media_caption_text(SharedString::from(item.caption.clone()));
    app.set_media_caption_visible(true);
}

/// Close the sheet and clear its painted state.
fn hide_caption_preview(app: &AppWindow) {
    app.set_media_caption_visible(false);
    app.set_media_caption_has_preview(false);
    app.set_media_caption_preview(slint::Image::default());
    app.set_media_caption_label(SharedString::from(""));
    app.set_media_caption_text(SharedString::from(""));
    app.set_media_caption_items(ModelRc::new(VecModel::from(Vec::<MediaCaptionItem>::new())));
    app.set_media_caption_count(0);
}

/// Cancel: delete every staged copy, close the sheet. The
/// composer text, armed reply and view-once toggle are
/// untouched. A send already in flight is not cancelled
/// here (the transcode banner owns that).
pub(crate) fn cancel_caption_preview(app: &AppWindow) {
    let taken = pending_slot().lock().ok().and_then(|mut slot| {
        if slot.as_ref().is_some_and(|album| album.sending) {
            None
        } else {
            slot.take()
        }
    });
    if let Some(album) = taken {
        delete_staged(&album.items);
        hide_caption_preview(app);
    }
}

/// Select another album item, saving the field's caption
/// into the previously selected item first.
pub(crate) fn select_caption_item(app: &AppWindow, state: &AppState, index: i32, field_text: &str) {
    save_field_caption(field_text);
    if let Ok(mut slot) = pending_slot().lock()
        && let Some(album) = slot.as_mut()
        && !album.sending
        && let Ok(index) = usize::try_from(index)
        && index < album.items.len()
    {
        album.selected = index;
    }
    show_caption_preview(app, state);
}

/// Remove the selected item (its staged copy is deleted).
/// Removing the last remaining item closes the sheet like
/// Cancel. Sent items cannot be removed — they already
/// went out; the strip keeps them for true positions.
pub(crate) fn remove_caption_item(app: &AppWindow, state: &AppState, field_text: &str) {
    save_field_caption(field_text);
    let mut close = false;
    if let Ok(mut slot) = pending_slot().lock()
        && let Some(album) = slot.as_mut()
        && !album.sending
        && album
            .items
            .get(album.selected)
            .is_some_and(|item| !item.sent)
    {
        let removed = album.items.remove(album.selected);
        let _ = std::fs::remove_file(&removed.staged_path);
        if album.items.is_empty() {
            close = true;
        } else if album.selected >= album.items.len() {
            album.selected = album.items.len() - 1;
        }
    }
    if close {
        if let Ok(mut slot) = pending_slot().lock() {
            *slot = None;
        }
        hide_caption_preview(app);
    } else {
        show_caption_preview(app, state);
    }
}

/// One item's send plan inside an album attempt: album
/// position (committed numbering), its caption, and
/// whether the reply quote rides it (first item only).
struct ItemPlan {
    index: usize,
    caption: Option<String>,
    reply: bool,
    album: Option<aether_messaging::media_album::AlbumRef>,
}

/// Pure send plan for the unsent items of an album.
/// `committed_total` freezes numbering after the first
/// attempt; before that the current item count is the
/// total. A lone item gets no album reference.
fn send_plan(album: &PendingAlbum) -> Vec<ItemPlan> {
    let total = album.committed_total.unwrap_or(album.items.len());
    album
        .items
        .iter()
        .enumerate()
        .filter(|(_, item)| !item.sent)
        .map(|(index, item)| ItemPlan {
            index,
            caption: Some(item.caption.trim().to_string()).filter(|caption| !caption.is_empty()),
            reply: index == 0,
            album: aether_messaging::media_album::AlbumRef::for_item(album.album_id, index, total),
        })
        .collect()
}

/// Send the staged album with per-item captions. Items go
/// sequentially in pick order through the existing
/// pipeline (quality, strip, rename, view-once, posting
/// gate). On a mid-album failure the sheet stays open:
/// sent items are marked, the remainder stays staged for
/// retry, and nothing already sent goes again.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub(crate) fn send_caption_preview(
    weak: &Weak<AppWindow>,
    state: &Arc<AppState>,
    field_text: &str,
) {
    save_field_caption(field_text);
    let album = pending_slot().lock().ok().and_then(|mut slot| {
        let album = slot.as_mut()?;
        if album.sending || album.items.iter().all(|item| item.sent) {
            return None;
        }
        album.sending = true;
        if album.committed_total.is_none() {
            album.committed_total = Some(album.items.len());
        }
        Some(album.clone())
    });
    let Some(album) = album else {
        return;
    };
    set_busy(weak, "Sending…");
    let weak_for_done = weak.clone();
    let state_for_work = state.clone();
    let state_for_done = state.clone();
    run_in_background(
        weak.clone(),
        move || -> Result<(), (usize, String)> {
            for plan in send_plan(&album) {
                let item = &album.items[plan.index];
                let meta = MediaSendMeta {
                    caption: plan.caption.clone(),
                    reply_to: plan
                        .reply
                        .then(|| album.reply_to.map(|id| id.to_string()))
                        .flatten(),
                    album: plan.album.clone(),
                };
                let view_once = view_once_app::armed_for(&item.kind);
                send_media_path_to(
                    &state_for_work,
                    album.conversation_id,
                    &item.original_name,
                    &item.staged_path,
                    &item.kind,
                    view_once,
                    &meta,
                )
                .map_err(|e| (plan.index, e.to_string()))?;
                // Mark sent + drop the staged copy at once,
                // so a later failure cannot re-send it.
                if let Ok(mut slot) = pending_slot().lock()
                    && let Some(current) = slot.as_mut()
                    && let Some(done) = current.items.get_mut(plan.index)
                {
                    done.sent = true;
                    let _ = std::fs::remove_file(&done.staged_path);
                }
            }
            Ok(())
        },
        move |app, result| {
            clear_busy(&weak_for_done);
            if let Ok(mut slot) = pending_slot().lock()
                && let Some(album) = slot.as_mut()
            {
                album.sending = false;
            }
            match result {
                Ok(()) => {
                    if let Some(done) = pending_slot().lock().ok().and_then(|mut slot| slot.take())
                    {
                        delete_staged(&done.items);
                        if done.reply_to.is_some() {
                            if let Ok(mut guard) = state_for_done.reply_to.lock() {
                                *guard = None;
                            }
                            if let Ok(mut context) = state_for_done.reply_context.lock() {
                                context.clear();
                            }
                            app.set_reply_context(SharedString::from(localise_ui("")));
                            // slice11: consumed reply draft.
                            crate::navigation_app::persist_reply_target(
                                &state_for_done,
                                Some(done.conversation_id),
                                None,
                            );
                        }
                        // The composer text became the first
                        // caption: clear it and its draft only
                        // when the composer still holds it — a
                        // newer draft typed behind the sheet
                        // is never eaten.
                        if !done.initial_caption.trim().is_empty()
                            && app.get_message_input().trim() == done.initial_caption.trim()
                        {
                            app.set_message_input(SharedString::from(""));
                            app.set_composer_sendable(false);
                            let _ = aether_messaging::drafts::clear_draft(
                                &state_for_done.store,
                                done.conversation_id,
                            );
                            crate::linked_devices_app::sync_draft_to_own_devices(
                                &state_for_done,
                                done.conversation_id,
                            );
                        }
                    }
                    app.set_view_once_next(view_once_app::armed());
                    hide_caption_preview(app);
                    clear_error(&weak_for_done);
                    refresh_chats(app, &state_for_done);
                    refresh_messages(app, &state_for_done);
                }
                Err((index, message)) => {
                    // Partial album: repaint with sent marks,
                    // keep the remainder for retry.
                    show_caption_preview(app, &state_for_done);
                    refresh_chats(app, &state_for_done);
                    refresh_messages(app, &state_for_done);
                    show_error(
                        &weak_for_done,
                        &format!(
                            "{} {}/{}: {message}",
                            tr(&state_for_done, "Album item", "অ্যালবামের আইটেম"),
                            index + 1,
                            pending_slot()
                                .lock()
                                .ok()
                                .and_then(|slot| slot.as_ref().map(|album| {
                                    album.committed_total.unwrap_or(album.items.len())
                                }))
                                .unwrap_or(index + 1),
                        ),
                    );
                }
            }
        },
    );
}

/// Add more picks to the staged album, keeping captions,
/// conversation and reply target. A cancelled picker
/// keeps the sheet exactly as it was.
pub(crate) fn add_caption_items(weak: &Weak<AppWindow>, state: &Arc<AppState>, field_text: &str) {
    save_field_caption(field_text);
    if pending_slot()
        .lock()
        .ok()
        .and_then(|slot| slot.as_ref().map(|album| album.sending))
        .unwrap_or(true)
    {
        return;
    }
    set_busy(weak, "Picking file…");
    let weak_for_done = weak.clone();
    let state_for_work = state.clone();
    let state_for_done = state.clone();
    run_in_background(
        weak.clone(),
        move || -> anyhow::Result<usize> {
            let picked = pick_files_to_send(false)?;
            if picked.is_empty() {
                return Ok(0);
            }
            append_picked(&state_for_work, &picked.paths())
        },
        move |app, result| {
            clear_busy(&weak_for_done);
            match result {
                Ok(_) => {
                    clear_error(&weak_for_done);
                    show_caption_preview(app, &state_for_done);
                }
                Err(e) => show_error(&weak_for_done, &e.to_string()),
            }
        },
    );
}

/// Replace the selected item: re-pick keeping its caption
/// slot, the album, conversation and reply target. A
/// cancelled picker keeps the current preview exactly.
pub(crate) fn replace_caption_preview(
    weak: &Weak<AppWindow>,
    state: &Arc<AppState>,
    field_text: &str,
) {
    save_field_caption(field_text);
    let Some(selected) = pending_slot().lock().ok().and_then(|slot| {
        slot.as_ref()
            .filter(|album| !album.sending)
            .filter(|album| {
                album
                    .items
                    .get(album.selected)
                    .is_some_and(|item| !item.sent)
            })
            .map(|album| album.selected)
    }) else {
        return;
    };
    set_busy(weak, "Picking file…");
    let weak_for_done = weak.clone();
    let state_for_work = state.clone();
    let state_for_done = state.clone();
    run_in_background(
        weak.clone(),
        move || -> anyhow::Result<bool> {
            let picked = pick_files_to_send(false)?;
            let paths = picked.paths();
            let Some(path) = paths.first() else {
                return Ok(false);
            };
            let mut item = stage_one(&state_for_work, path)?;
            if let Ok(mut slot) = pending_slot().lock()
                && let Some(album) = slot.as_mut()
                && !album.sending
                && let Some(old) = album.items.get_mut(selected)
                && !old.sent
            {
                item.caption = std::mem::take(&mut old.caption);
                let old_path = std::mem::replace(&mut old.staged_path, item.staged_path);
                old.original_name = item.original_name;
                old.kind = item.kind;
                old.size_bytes = item.size_bytes;
                old.preview_jpeg = item.preview_jpeg;
                let _ = std::fs::remove_file(&old_path);
                return Ok(true);
            }
            let _ = std::fs::remove_file(&item.staged_path);
            Ok(false)
        },
        move |app, result| {
            clear_busy(&weak_for_done);
            match result {
                Ok(_) => {
                    clear_error(&weak_for_done);
                    show_caption_preview(app, &state_for_done);
                }
                Err(e) => show_error(&weak_for_done, &e.to_string()),
            }
        },
    );
}

/// True while an album is staged (sheet open or sending).
#[cfg(test)]
fn has_pending() -> bool {
    pending_slot().lock().is_ok_and(|slot| slot.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(caption: &str, sent: bool) -> PendingItem {
        PendingItem {
            staged_path: PathBuf::from("/tmp/staged"),
            original_name: "photo.jpg".to_string(),
            kind: "image".to_string(),
            size_bytes: 10,
            caption: caption.to_string(),
            preview_jpeg: None,
            sent,
        }
    }

    fn album(items: Vec<PendingItem>, committed_total: Option<usize>) -> PendingAlbum {
        PendingAlbum {
            conversation_id: Uuid::now_v7(),
            reply_to: Some(Uuid::now_v7()),
            album_id: Uuid::now_v7(),
            items,
            selected: 0,
            sending: false,
            committed_total,
            initial_caption: String::new(),
        }
    }

    #[test]
    fn safe_extension_keeps_media_ext_and_drops_junk() {
        assert_eq!(safe_extension(Path::new("IMG_1.JPG")), "jpg");
        assert_eq!(safe_extension(Path::new("clip.mp4")), "mp4");
        assert_eq!(safe_extension(Path::new("noext")), "bin");
        assert_eq!(safe_extension(Path::new("x.j-pg!")), "jpg");
        assert_eq!(
            safe_extension(Path::new("x.aaaaaaaaaaaaaaaaaaaaaaaa")),
            "aaaaaaaaaaaaaaaa"
        );
    }

    #[test]
    fn stream_copy_round_trips_and_counts() {
        let dir = std::env::temp_dir().join(format!("aether-caption-test-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let source = dir.join("src.bin");
        let dest = dir.join("dst.bin");
        // Larger than one 64 KiB block: the copy must loop.
        let bytes: Vec<u8> = (0..200_000_u32)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        std::fs::write(&source, &bytes).expect("write source");
        let copied = stream_copy(&source, &dest).expect("copy");
        assert_eq!(copied, bytes.len() as u64);
        assert_eq!(std::fs::read(&dest).expect("read dest"), bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sniff_kind_recognises_extensionless_picks() {
        let dir = std::env::temp_dir().join(format!("aether-sniff-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        type SniffCase<'a> = (&'a str, &'a [u8], Option<(&'a str, &'a str)>);
        let cases: [SniffCase<'_>; 4] = [
            ("photo", b"\xFF\xD8\xFF\xE0rest", Some(("image", "jpg"))),
            ("clip", b"\0\0\0\x18ftypmp42rest", Some(("video", "mp4"))),
            ("shot", b"\0\0\0\x18ftypheicrest", Some(("image", "heic"))),
            ("doc", b"%PDF-1.7 rest", None),
        ];
        for (name, bytes, expected) in cases {
            let path = dir.join(name);
            std::fs::write(&path, bytes).expect("write");
            assert_eq!(sniff_kind(&path), expected, "{name}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_slot_starts_empty() {
        assert!(!has_pending());
    }

    #[test]
    fn album_plan_captions_reply_and_positions() {
        let plan = send_plan(&album(
            vec![
                item("first", false),
                item("", false),
                item(" third ", false),
            ],
            None,
        ));
        assert_eq!(plan.len(), 3);
        assert_eq!(plan[0].caption.as_deref(), Some("first"));
        assert!(plan[0].reply);
        assert_eq!(plan[1].caption, None);
        assert!(!plan[1].reply);
        assert_eq!(plan[2].caption.as_deref(), Some("third"));
        for (index, step) in plan.iter().enumerate() {
            let album = step.album.as_ref().expect("album ref");
            assert_eq!(album.index, u32::try_from(index).unwrap());
            assert_eq!(album.total, 3);
        }
        // One shared album id across the plan.
        assert_eq!(
            plan[0].album.as_ref().unwrap().album_id,
            plan[2].album.as_ref().unwrap().album_id
        );
    }

    #[test]
    fn lone_item_plan_has_no_album_ref() {
        let plan = send_plan(&album(vec![item("only", false)], None));
        assert_eq!(plan.len(), 1);
        assert!(plan[0].album.is_none());
        assert!(plan[0].reply);
    }

    #[test]
    fn retry_plan_skips_sent_and_keeps_committed_numbering() {
        // First item sent, third removed before retry: the
        // remaining item keeps position 2 of the committed
        // 3, and is never re-planned with the sent one.
        let plan = send_plan(&album(vec![item("a", true), item("b", false)], Some(3)));
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].index, 1);
        assert!(!plan[0].reply);
        let album = plan[0].album.as_ref().expect("album ref");
        assert_eq!((album.index, album.total), (1, 3));
    }
}
