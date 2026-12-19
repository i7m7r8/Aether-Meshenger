//! Immediate media caption composer preview.
//!
//! Picking a file in a chat used to send it at once with no
//! caption and no chance to check the pick. Now the picked
//! file is stream-copied into app-private staging, a preview
//! sheet shows the photo / video first frame (or an honest
//! placeholder for files with no decodable frame), and the
//! composer text rides in as an editable caption. Nothing is
//! sent until Send; Cancel deletes the staged copy and keeps
//! the composer text, reply quote and view-once toggle as
//! they were. Replace re-picks while keeping the caption.
//!
//! The staged copy exists because the Android picker hands
//! back a cache temp file that is deleted when its handle
//! drops; staging streams in fixed blocks, so file size is
//! unlimited (storage is the only bound, as everywhere).
//! The conversation and reply target are captured at pick
//! time, so switching chats behind the sheet can never
//! redirect the send. A failed send keeps the sheet open
//! with the staged file intact for a retry.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use slint::{SharedString, Weak};
use uuid::Uuid;

use crate::{
    AppState, AppWindow, MediaSendMeta, clear_busy, clear_error, format_file_size, kind_for_path,
    load_image_bytes, localise_ui, pick_file_to_send, refresh_chats, refresh_messages,
    run_in_background, send_media_path_to, set_busy, show_error, tr, view_once_app,
};

/// One picked file waiting in the caption preview sheet.
#[derive(Clone)]
struct PendingMedia {
    conversation_id: Uuid,
    staged_path: PathBuf,
    original_name: String,
    kind: String,
    reply_to: Option<Uuid>,
    /// True while a send worker owns this pick; a second
    /// Send tap (or Cancel) must not double-send or delete
    /// the file under the worker.
    sending: bool,
}

fn pending_slot() -> &'static Mutex<Option<PendingMedia>> {
    static PENDING: OnceLock<Mutex<Option<PendingMedia>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(None))
}

/// What the sheet paints for one staged pick. The preview
/// JPEG is re-encoded from decoded pixels (gallery path),
/// so EXIF/GPS/container metadata never reaches the UI
/// image; `None` is the honest placeholder (desktop video,
/// undecodable or non-visual file).
pub(crate) struct StagedPreview {
    label: String,
    is_video: bool,
    preview_jpeg: Option<Vec<u8>>,
}

/// Stream-copy `source` to `dest` in fixed blocks; returns
/// bytes copied. Never buffers the file, however large.
fn stream_copy(source: &Path, dest: &Path) -> anyhow::Result<u64> {
    let mut input = std::fs::File::open(source)?;
    let mut output = std::fs::File::create(dest)?;
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        output.write_all(&buffer[..read])?;
        total += read as u64;
    }
    output.sync_all()?;
    Ok(total)
}

/// Sanitised extension for the staged copy (the send path
/// derives kind/MIME from it, so it must survive; anything
/// non-alphanumeric is dropped rather than trusted).
fn safe_extension(path: &Path) -> String {
    path.extension()
        .and_then(|ext| ext.to_str())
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

/// Stage one picked file for the caption sheet: stream-copy
/// it under `data_dir/media-caption-stage/`, decode its
/// preview, and park it in the pending slot (replacing —
/// and deleting — any previous unsent pick). Runs on a
/// worker thread; the returned preview paints on the UI
/// thread. Nothing is sent here.
pub(crate) fn stage_picked_media(
    state: &AppState,
    picked_path: &Path,
    conversation_id: Uuid,
    reply_to: Option<Uuid>,
) -> anyhow::Result<StagedPreview> {
    let kind = kind_for_path(picked_path).to_string();
    let original_name = picked_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file")
        .to_string();
    let dir = state.data_dir.join("media-caption-stage");
    std::fs::create_dir_all(&dir)?;
    let staged_path = dir.join(format!(
        "{}.{}",
        Uuid::now_v7(),
        safe_extension(picked_path)
    ));
    let size_bytes = match stream_copy(picked_path, &staged_path) {
        Ok(size) => size,
        Err(e) => {
            let _ = std::fs::remove_file(&staged_path);
            return Err(e);
        }
    };
    let preview_jpeg = crate::media_gallery_app::media_caption_preview_jpeg(&kind, &staged_path);
    let label = format!(
        "{} · {}",
        kind_label(state, &kind),
        format_file_size(size_bytes)
    );
    let is_video = kind == "video";
    let previous = pending_slot().lock().ok().and_then(|mut slot| {
        slot.replace(PendingMedia {
            conversation_id,
            staged_path,
            original_name,
            kind,
            reply_to,
            sending: false,
        })
    });
    if let Some(previous) = previous {
        let _ = std::fs::remove_file(&previous.staged_path);
    }
    Ok(StagedPreview {
        label,
        is_video,
        preview_jpeg,
    })
}

/// Paint the staged preview into the sheet and open it.
/// `caption` is the composer text at pick time (editable in
/// the sheet; the composer itself is only cleared after a
/// successful send, so Cancel loses nothing).
pub(crate) fn show_caption_preview(app: &AppWindow, preview: &StagedPreview, caption: &str) {
    app.set_media_caption_label(SharedString::from(preview.label.clone()));
    app.set_media_caption_is_video(preview.is_video);
    match preview
        .preview_jpeg
        .as_deref()
        .and_then(|bytes| load_image_bytes(bytes, Some("jpg")))
    {
        Some(image) => {
            app.set_media_caption_preview(image);
            app.set_media_caption_has_preview(true);
        }
        None => {
            app.set_media_caption_preview(slint::Image::default());
            app.set_media_caption_has_preview(false);
        }
    }
    app.set_media_caption_text(SharedString::from(caption));
    app.set_media_caption_visible(true);
}

/// Close the sheet and clear its painted state.
fn hide_caption_preview(app: &AppWindow) {
    app.set_media_caption_visible(false);
    app.set_media_caption_has_preview(false);
    app.set_media_caption_preview(slint::Image::default());
    app.set_media_caption_label(SharedString::from(""));
    app.set_media_caption_text(SharedString::from(""));
}

/// Cancel: delete the staged copy, close the sheet. The
/// composer text, armed reply and view-once toggle are
/// untouched — cancelling a preview changes nothing else.
/// A send already in flight is not cancelled here (the
/// transcode banner owns that); the sheet stays until the
/// worker reports.
pub(crate) fn cancel_caption_preview(app: &AppWindow) {
    let taken = pending_slot().lock().ok().and_then(|mut slot| {
        if slot.as_ref().is_some_and(|pending| pending.sending) {
            None
        } else {
            slot.take()
        }
    });
    if let Some(pending) = taken {
        let _ = std::fs::remove_file(&pending.staged_path);
        hide_caption_preview(app);
    }
}

/// Send the staged pick with the sheet's caption. The send
/// runs on a worker (quality transcode, metadata strip,
/// chunk dials); on success the staged copy is deleted,
/// the sheet closes, the composer text that became the
/// caption is cleared with its draft, and the armed reply
/// is consumed. On failure the sheet stays open with the
/// staged file intact so the user can retry or cancel —
/// never a silent drop, never a fallback send.
pub(crate) fn send_caption_preview(weak: &Weak<AppWindow>, state: &Arc<AppState>, caption: String) {
    let pending = pending_slot().lock().ok().and_then(|mut slot| {
        let pending = slot.as_mut()?;
        if pending.sending {
            return None;
        }
        pending.sending = true;
        Some(pending.clone())
    });
    let Some(pending) = pending else {
        return;
    };
    let caption = caption.trim().to_string();
    set_busy(weak, "Sending…");
    let weak_for_done = weak.clone();
    let state_for_work = state.clone();
    let state_for_done = state.clone();
    run_in_background(
        weak.clone(),
        move || -> anyhow::Result<()> {
            let meta = MediaSendMeta {
                caption: (!caption.is_empty()).then_some(caption),
                reply_to: pending.reply_to.map(|id| id.to_string()),
            };
            let view_once = view_once_app::armed_for(&pending.kind);
            send_media_path_to(
                &state_for_work,
                pending.conversation_id,
                &pending.original_name,
                &pending.staged_path,
                &pending.kind,
                view_once,
                &meta,
            )
        },
        move |app, result| {
            clear_busy(&weak_for_done);
            match result {
                Ok(()) => {
                    if let Some(done) = pending_slot().lock().ok().and_then(|mut slot| slot.take())
                    {
                        let _ = std::fs::remove_file(&done.staged_path);
                        if done.reply_to.is_some() {
                            if let Ok(mut guard) = state_for_done.reply_to.lock() {
                                *guard = None;
                            }
                            if let Ok(mut context) = state_for_done.reply_context.lock() {
                                context.clear();
                            }
                            app.set_reply_context(SharedString::from(localise_ui("")));
                        }
                        // The composer text became the caption:
                        // clear it and its draft (with the
                        // linked-device tombstone) only when
                        // the composer still holds that text —
                        // a newer draft typed behind the sheet
                        // is never eaten.
                        if app.get_message_input().trim() == app.get_media_caption_text().trim() {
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
                Err(e) => {
                    if let Ok(mut slot) = pending_slot().lock()
                        && let Some(pending) = slot.as_mut()
                    {
                        pending.sending = false;
                    }
                    show_error(&weak_for_done, &e.to_string());
                }
            }
        },
    );
}

/// Replace the staged pick: re-open the picker keeping the
/// sheet's caption, conversation and reply target. A
/// cancelled picker keeps the current preview exactly.
pub(crate) fn replace_caption_preview(weak: &Weak<AppWindow>, state: &Arc<AppState>) {
    let Some(current) = pending_slot()
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
        .filter(|pending| !pending.sending)
    else {
        return;
    };
    let caption = weak
        .upgrade()
        .map(|app| app.get_media_caption_text().to_string())
        .unwrap_or_default();
    set_busy(weak, "Picking file…");
    let weak_for_done = weak.clone();
    let state_for_work = state.clone();
    run_in_background(
        weak.clone(),
        move || -> anyhow::Result<Option<StagedPreview>> {
            let Some(local) = pick_file_to_send(None)? else {
                return Ok(None);
            };
            stage_picked_media(
                &state_for_work,
                local.path(),
                current.conversation_id,
                current.reply_to,
            )
            .map(Some)
        },
        move |app, result| {
            clear_busy(&weak_for_done);
            match result {
                Ok(Some(preview)) => {
                    clear_error(&weak_for_done);
                    show_caption_preview(app, &preview, &caption);
                }
                Ok(None) => {}
                Err(e) => show_error(&weak_for_done, &e.to_string()),
            }
        },
    );
}

/// True while a pick is staged (sheet open or sending).
/// Used by tests and future guards; the UI state is the
/// `media-caption-visible` property.
#[cfg(test)]
fn has_pending() -> bool {
    pending_slot().lock().is_ok_and(|slot| slot.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let bytes: Vec<u8> = (0..200_000_u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&source, &bytes).expect("write source");
        let copied = stream_copy(&source, &dest).expect("copy");
        assert_eq!(copied, bytes.len() as u64);
        assert_eq!(std::fs::read(&dest).expect("read dest"), bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_slot_starts_empty() {
        // No pick staged in a fresh process; the sheet must
        // never open on stale state.
        assert!(!has_pending());
    }
}
