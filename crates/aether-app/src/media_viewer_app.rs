//! Chat media viewer: Signal-style full-screen photo/video
//! viewer for chat attachments.
//!
//! Tapping a photo or video bubble opens it full-screen
//! in-app. Videos play through the exact same in-app player
//! as stories (`stories_app::play_video_path` — in-process
//! decode, Signal controls, rotation metadata applied),
//! never a system player app. Photos are decoded with EXIF
//! orientation applied. Open/Share/Save stay on the bubble —
//! nothing is removed.

use std::path::PathBuf;
use std::sync::Arc;

use slint::{ComponentHandle, SharedString, Weak};

use aether_messaging::SeenStatus;

use crate::{
    AppState, AppWindow, display_name_for, format_time, load_image_bytes, media_label,
    read_receipts_app, refresh_messages, stories_app, tr, view_once_app,
};

/// Video currently open in the viewer (for replay).
static CURRENT_VIDEO: std::sync::Mutex<Option<(PathBuf, String)>> = std::sync::Mutex::new(None);

/// View-once video awaiting burn on viewer close (burning
/// immediately would delete the file under the player).
static PENDING_BURN: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn close(app: &AppWindow, state: &Arc<AppState>) {
    stories_app::stop_player(Some(app));
    if let Ok(mut guard) = CURRENT_VIDEO.lock() {
        *guard = None;
    }
    let pending = PENDING_BURN.lock().ok().and_then(|mut guard| guard.take());
    if let Some(message_id) = pending {
        view_once_app::burn_after_open(state, &message_id);
        refresh_messages(app, state);
    }
    app.set_media_viewer_visible(false);
    app.set_media_viewer_is_video(false);
    app.set_media_viewer_has_image(false);
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn open(app: &AppWindow, state: &Arc<AppState>, message_id: &str) {
    // View-once gate: already-opened (or our own) media is
    // refused honestly; a first open shows it, then burns it.
    let gate = view_once_app::open_gate(state, message_id);
    if gate == view_once_app::OpenGate::Refuse {
        app.set_media_viewer_title(SharedString::from(tr(state, "View once", "একবার দেখা")));
        app.set_media_viewer_subtitle(SharedString::from(""));
        app.set_media_viewer_label(SharedString::from(""));
        app.set_media_viewer_has_image(false);
        app.set_media_viewer_is_video(false);
        app.set_media_viewer_error(SharedString::from(tr(
            state,
            "This view-once media was already opened and is gone.",
            "এই একবার-দেখা মিডিয়া ইতিমধ্যে খোলা হয়েছে এবং আর নেই।",
        )));
        app.set_media_viewer_visible(true);
        return;
    }
    let Ok(Some(message)) = state.store.get_message(message_id) else {
        return;
    };
    if !matches!(message.kind.as_str(), "image" | "gif" | "video") {
        return;
    }
    let Some(media) = message
        .media_id
        .as_deref()
        .and_then(|id| state.store.get_media(id).ok().flatten())
    else {
        return;
    };
    let Some(path) = media.local_path.as_deref().map(PathBuf::from) else {
        return;
    };
    let file_name = media.file_name.clone().unwrap_or_else(|| {
        path.file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
    });
    app.set_media_viewer_title(SharedString::from(display_name_for(
        state,
        &message.sender_id,
    )));
    app.set_media_viewer_subtitle(SharedString::from(format_time(message.sent_millis)));
    app.set_media_viewer_label(SharedString::from(media_label(
        &message.kind,
        &file_name,
        media.size_bytes,
    )));
    app.set_media_viewer_error(SharedString::from(""));
    if message.kind == "video" {
        app.set_media_viewer_is_video(true);
        app.set_media_viewer_has_image(false);
        app.set_media_viewer_visible(true);
        if let Ok(mut guard) = CURRENT_VIDEO.lock() {
            *guard = Some((path.clone(), message_id.to_string()));
        }
        // Opened full-screen: viewed now; played only when
        // the first frame actually renders.
        read_receipts_app::send_media_seen(state, message_id, SeenStatus::Viewed);
        let state_for_played = state.clone();
        let message_id_for_played = message_id.to_string();
        // Signal autoplays on open.
        stories_app::play_video_path_on_played(
            app,
            state,
            path,
            Some(Box::new(move || {
                read_receipts_app::send_media_seen(
                    &state_for_played,
                    &message_id_for_played,
                    SeenStatus::Played,
                );
            })),
        );
        if gate == view_once_app::OpenGate::BurnAfterOpen
            && let Ok(mut guard) = PENDING_BURN.lock()
        {
            *guard = Some(message_id.to_string());
        }
        return;
    }
    // Photo/GIF: decode with EXIF orientation applied.
    let ext = path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("jpeg")
        .to_ascii_lowercase();
    let image = std::fs::metadata(&path)
        .ok()
        .filter(|m| m.len() <= 128 * 1024 * 1024)
        .and_then(|_| std::fs::read(&path).ok())
        .and_then(|bytes| load_image_bytes(&bytes, Some(&ext)));
    if let Some(image) = image {
        app.set_media_viewer_image(image);
        app.set_media_viewer_has_image(true);
        app.set_media_viewer_is_video(false);
        app.set_media_viewer_visible(true);
        // Decoded and on screen: viewed (dedupe inside).
        read_receipts_app::send_media_seen(state, message_id, SeenStatus::Viewed);
        if gate == view_once_app::OpenGate::BurnAfterOpen {
            view_once_app::burn_after_open(state, message_id);
            refresh_messages(app, state);
        }
    } else {
        app.set_media_viewer_has_image(false);
        app.set_media_viewer_is_video(false);
        app.set_media_viewer_error(SharedString::from(tr(
            state,
            "This photo could not be decoded on this device.",
            "এই ডিভাইসে ছবিটি ডিকোড করা যায়নি।",
        )));
        app.set_media_viewer_visible(true);
    }
}

/// Wire the chat media viewer callbacks.
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_open_media_viewer(move |id| {
        if let Some(app) = weak.upgrade() {
            open(&app, &state_clone, id.as_str());
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_play_media_video(move || {
        if let Some(app) = weak.upgrade() {
            let current = CURRENT_VIDEO.lock().ok().and_then(|guard| guard.clone());
            if let Some((path, message_id)) = current {
                let state_for_played = state_clone.clone();
                stories_app::play_video_path_on_played(
                    &app,
                    &state_clone,
                    path,
                    Some(Box::new(move || {
                        read_receipts_app::send_media_seen(
                            &state_for_played,
                            &message_id,
                            SeenStatus::Played,
                        );
                    })),
                );
            }
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_close_media_viewer(move || {
        if let Some(app) = weak.upgrade() {
            close(&app, &state_clone);
        }
    });
}
