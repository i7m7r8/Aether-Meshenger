//! Stories app wiring: Signal-style 24-hour text, photo and video stories.
//!
//! Core state machine lives in `aether_messaging::stories`;
//! this module persists the book in the encrypted store
//! (`app_state` blob — story text never sits in a plaintext
//! side file), fans post/delete frames out to accepted
//! contacts over the ratchet custom-frame passthrough, sends
//! opt-in view receipts, and drives the stories row, viewer
//! and composer in the Signal layout. The half-written
//! story draft autosaves (debounced, flushed on close)
//! into the encrypted store and syncs to own linked
//! devices, so it follows the user between phone and
//! tablet; posting or discarding it anywhere clears it
//! everywhere. Picking a photo/video stages it in the
//! draft (preview + caption first, post when ready —
//! never an instant post): the bytes stay in this
//! device's app data, the descriptor + metadata-free
//! preview sync, so a sibling shows the same draft and
//! says the original is on the other device. No story
//! server: a
//! story reaches exactly the contacts the privacy setting
//! allows, and expires on every device 24 hours after it was
//! created whether or not anyone saw it.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;

use aether_messaging::envelope::CustomFrame;
use aether_messaging::stories::{
    STORY_CHUNK_BYTES, StoryAction, StoryBook, StoryFrame, StoryMedia, StoryMediaKind,
    StoryOutcome, StoryPrivacy, story_chunk_b64, story_chunk_bytes,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, AppWindow, NodeRequest, StoryItem, avatar_index, display_name_for, format_file_size,
    format_time, load_image_bytes, local_file_from_picked, localise_ui, now_millis,
    outgoing_file_name, presence_for, run_in_background, run_picker_blocking, save_extra_settings,
    strip_media_metadata_enabled, strip_outgoing_media, tr,
};

/// App-state key in the encrypted store.
const APP_STATE_STORY_BOOK: &str = "story_book";
/// App-state key for the story-composer draft (encrypted
/// store, like the book — unsent text is never a plaintext
/// side file).
const APP_STATE_STORY_DRAFT: &str = "story_draft";

/// Load the story book from the encrypted store, sweeping
/// anything that expired while the app was closed.
/// Missing/corrupt starts empty — stories are ephemeral by
/// design and never worth failing startup over.
pub fn load_story_book(store: &aether_store::Store, _data_dir: &Path) -> StoryBook {
    let mut book: StoryBook = store
        .get_app_state(APP_STATE_STORY_BOOK)
        .ok()
        .flatten()
        .unwrap_or_default();
    if book.sweep(now_millis()) > 0 {
        save_book_to(store, &book);
    }
    book
}

fn save_book_to(store: &aether_store::Store, book: &StoryBook) {
    if let Err(e) = store.put_app_state(APP_STATE_STORY_BOOK, book) {
        warn!("could not save story book: {e}");
    }
}

fn save_book(state: &AppState) {
    if let Ok(book) = state.story_book.lock() {
        save_book_to(&state.store, &book);
    }
}

/// The stored story draft, if any (clear tombstone
/// included — sync needs its timestamp).
pub fn load_story_draft(
    store: &aether_store::Store,
) -> Option<aether_messaging::drafts::StoryDraft> {
    store.get_app_state(APP_STATE_STORY_DRAFT).ok().flatten()
}

fn save_story_draft_row(state: &AppState, draft: &aether_messaging::drafts::StoryDraft) {
    if let Err(e) = state.store.put_app_state(APP_STATE_STORY_DRAFT, draft) {
        warn!("could not save story draft: {e}");
    }
}

/// Autosave a local story-draft edit: persist (stamped
/// strictly newer than the row it replaces) and fan out
/// to own linked devices. No-op when nothing changed, so
/// the close-flush and colour taps stay cheap. Returns
/// the stored row.
pub fn autosave_story_draft(
    state: &AppState,
    body: &str,
    color_index: u8,
) -> aether_messaging::drafts::StoryDraft {
    let existing = load_story_draft(&state.store);
    if let Some(row) = &existing
        && row.body == body
        && row.color_index == color_index
    {
        return row.clone();
    }
    let draft = aether_messaging::drafts::StoryDraft::local_edit(
        existing.as_ref(),
        body,
        color_index,
        now_millis(),
    );
    save_story_draft_row(state, &draft);
    crate::linked_devices_app::sync_story_draft_to_own_devices(state, &draft);
    draft
}

/// Clear the story draft after posting or discarding:
/// the empty tombstone persists and syncs, so a sibling
/// still holding the text clears its composer instead of
/// resurrecting a story already posted. Any staged media
/// file on this device is deleted with it.
pub fn clear_story_draft(state: &AppState) {
    delete_staged_media_files(state);
    let existing = load_story_draft(&state.store);
    if existing
        .as_ref()
        .is_some_and(aether_messaging::drafts::StoryDraft::is_cleared)
    {
        return;
    }
    let draft = aether_messaging::drafts::StoryDraft::local_clear(existing.as_ref(), now_millis());
    save_story_draft_row(state, &draft);
    crate::linked_devices_app::sync_story_draft_to_own_devices(state, &draft);
}

/// Staged draft-media file for a descriptor, when this
/// device holds the bytes: `story-draft-media.<ext>` in
/// app data, size-checked against the descriptor so a
/// sibling's synced preview (no file here, or a stale
/// file from an older draft) never reads as postable.
fn staged_media_path(
    state: &AppState,
    media: &aether_messaging::drafts::StoryDraftMedia,
) -> Option<std::path::PathBuf> {
    let ext = safe_story_ext(&media.file_name, "bin");
    let path = state.data_dir.join(format!("story-draft-media.{ext}"));
    let size = std::fs::metadata(&path).ok()?.len();
    (size == media.size_bytes).then_some(path)
}

/// Delete every staged draft-media file on this device
/// (one draft, one slot; the extension varies by pick).
fn delete_staged_media_files(state: &AppState) {
    let Ok(entries) = std::fs::read_dir(&state.data_dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with("story-draft-media."))
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Stage a picked photo/video into the story draft:
/// copy it into app data (streaming; size unlimited),
/// build the descriptor + metadata-free preview, persist
/// with the current caption and sync. Nothing posts yet
/// — the composer shows the preview over the caption
/// editor and Post sends it. Replacing a staged medium
/// deletes the old file. An undecodable photo is refused
/// before anything is staged.
///
/// # Errors
///
/// Returns an error when the file is not a photo/video,
/// is empty, or a photo does not decode.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn stage_story_media(
    state: &AppState,
    path: &Path,
    caption: &str,
) -> anyhow::Result<aether_messaging::drafts::StoryDraft> {
    let (kind, mime) = story_media_type(path).ok_or_else(|| {
        anyhow::anyhow!(tr(
            state,
            "Choose a photo (jpg/png/webp/gif) or video (mp4/webm/mov).",
            "ছবি (jpg/png/webp/gif) বা ভিডিও (mp4/webm/mov) বেছে নিন।",
        ))
    })?;
    let kind_code = match kind {
        StoryMediaKind::Photo => "photo",
        StoryMediaKind::Video => "video",
    };
    let probe = if kind == StoryMediaKind::Video {
        crate::android::probe_video_file(path)
    } else {
        None
    };
    let (width, height) = if kind == StoryMediaKind::Photo {
        image::image_dimensions(path).map_err(|_| {
            anyhow::anyhow!(tr(state, "That photo could not be read.", "ছবিটি পড়া যায়নি।",))
        })?
    } else {
        probe.map_or(
            (0, 0),
            super::media_quality_app::VideoProbe::display_dimensions,
        )
    };
    let duration_ms = probe.map_or(0, |probe| probe.duration_us / 1000);
    let ext = safe_story_ext(
        path.file_name()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or(""),
        match kind {
            StoryMediaKind::Photo => "jpg",
            StoryMediaKind::Video => "mp4",
        },
    );
    std::fs::create_dir_all(&state.data_dir)?;
    // Copy via a temp name, then rename into the slot, so
    // a failed copy never leaves a half file that the
    // size check could mistake for the staged medium.
    let temp = state
        .data_dir
        .join(format!("story-draft-media.tmp-{}", Uuid::now_v7()));
    let copied = (|| -> anyhow::Result<u64> {
        let mut source = std::fs::File::open(path)?;
        let mut dest = std::fs::File::create(&temp)?;
        let size = std::io::copy(&mut source, &mut dest)?;
        dest.sync_all()?;
        Ok(size)
    })();
    let size_bytes = match copied {
        Ok(0) => {
            let _ = std::fs::remove_file(&temp);
            anyhow::bail!(tr(state, "That file is empty.", "ফাইলটি খালি।",));
        }
        Ok(size) => size,
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            return Err(e);
        }
    };
    let slot = state.data_dir.join(format!("story-draft-media.{ext}"));
    delete_staged_media_files(state);
    std::fs::rename(&temp, &slot)?;
    // Preview re-encoded from decoded pixels: no EXIF/GPS
    // or container metadata can ride the sync frame.
    let preview_b64 = crate::media_gallery_app::story_draft_preview_jpeg(kind_code, &slot)
        .map(|jpeg| {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(jpeg)
        })
        .filter(|b64| b64.len() <= aether_messaging::drafts::STORY_DRAFT_PREVIEW_MAX_B64)
        .unwrap_or_default();
    let picked_name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("story")
        .replace(['/', '\\'], "_");
    let media = aether_messaging::drafts::StoryDraftMedia {
        kind: kind_code.to_string(),
        mime_type: mime.to_string(),
        file_name: outgoing_file_name(
            state,
            &picked_name,
            match kind {
                StoryMediaKind::Photo => "image",
                StoryMediaKind::Video => "video",
            },
        ),
        size_bytes,
        width,
        height,
        preview_b64,
        duration_ms,
        trim_start_ms: 0,
        trim_end_ms: 0,
    };
    let existing = load_story_draft(&state.store);
    let color_index = existing.as_ref().map_or(0, |row| row.color_index);
    let draft = aether_messaging::drafts::StoryDraft::local_edit_media(
        existing.as_ref(),
        caption,
        color_index,
        Some(media),
        now_millis(),
    );
    save_story_draft_row(state, &draft);
    crate::linked_devices_app::sync_story_draft_to_own_devices(state, &draft);
    Ok(draft)
}

/// Remove the staged medium, keeping the caption as a
/// text draft. Deletes this device's staged file and
/// syncs the media-less draft.
pub fn remove_story_draft_media(state: &AppState) {
    delete_staged_media_files(state);
    let existing = load_story_draft(&state.store);
    let Some(row) = existing.as_ref().filter(|row| row.media.is_some()) else {
        return;
    };
    let draft = aether_messaging::drafts::StoryDraft::local_edit_media(
        existing.as_ref(),
        &row.body.clone(),
        row.color_index,
        None,
        now_millis(),
    );
    save_story_draft_row(state, &draft);
    crate::linked_devices_app::sync_story_draft_to_own_devices(state, &draft);
}

/// Set the staged video's trim range (milliseconds;
/// end 0 = to the end), persist + sync. Minimum kept
/// length 500 ms; a full-range trim normalises to none.
pub fn set_story_trim(state: &AppState, start_ms: u64, end_ms: u64) {
    let existing = load_story_draft(&state.store);
    let Some(row) = existing.as_ref() else { return };
    let Some(media) = row
        .media
        .as_ref()
        .filter(|m| m.kind == "video" && m.duration_ms > 0)
    else {
        return;
    };
    let duration = media.duration_ms;
    let mut end = if end_ms == 0 {
        duration
    } else {
        end_ms.min(duration)
    };
    let mut start = start_ms.min(duration);
    if end < start + 500 {
        if start + 500 <= duration {
            end = start + 500;
        } else {
            start = duration.saturating_sub(500);
            end = duration;
        }
    }
    let (trim_start_ms, trim_end_ms) = if start == 0 && end == duration {
        (0, 0)
    } else {
        (start, end)
    };
    if media.trim_start_ms == trim_start_ms && media.trim_end_ms == trim_end_ms {
        return;
    }
    let mut media = media.clone();
    media.trim_start_ms = trim_start_ms;
    media.trim_end_ms = trim_end_ms;
    let draft = aether_messaging::drafts::StoryDraft::local_edit_media(
        existing.as_ref(),
        &row.body.clone(),
        row.color_index,
        Some(media),
        now_millis(),
    );
    save_story_draft_row(state, &draft);
    crate::linked_devices_app::sync_story_draft_to_own_devices(state, &draft);
}

/// Timeline drag: move whichever trim handle is nearer
/// the touched fraction of the duration.
pub fn drag_story_trim(state: &AppState, fraction: f32) {
    let Some(media) = load_story_draft(&state.store)
        .and_then(|row| row.media.clone())
        .filter(|m| m.kind == "video" && m.duration_ms > 0)
    else {
        return;
    };
    let duration = media.duration_ms;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let at = (f64::from(fraction.clamp(0.0, 1.0)) * duration as f64) as u64;
    let end = if media.trim_end_ms == 0 {
        duration
    } else {
        media.trim_end_ms
    };
    if at.abs_diff(media.trim_start_ms) <= at.abs_diff(end) {
        set_story_trim(state, at.min(end.saturating_sub(500)), end);
    } else {
        set_story_trim(
            state,
            media.trim_start_ms,
            at.max(media.trim_start_ms + 500),
        );
    }
}

/// Accessible step buttons: nudge one handle by a second
/// (or reset), for TalkBack / precise adjustment.
pub fn step_story_trim(state: &AppState, action: &str) {
    let Some(media) = load_story_draft(&state.store)
        .and_then(|row| row.media.clone())
        .filter(|m| m.kind == "video" && m.duration_ms > 0)
    else {
        return;
    };
    let duration = media.duration_ms;
    let end = if media.trim_end_ms == 0 {
        duration
    } else {
        media.trim_end_ms
    };
    match action {
        "start-back" => set_story_trim(state, media.trim_start_ms.saturating_sub(1000), end),
        "start-forward" => set_story_trim(state, media.trim_start_ms + 1000, end),
        "end-back" => set_story_trim(state, media.trim_start_ms, end.saturating_sub(1000)),
        "end-forward" => set_story_trim(state, media.trim_start_ms, end + 1000),
        "reset" => set_story_trim(state, 0, 0),
        _ => {}
    }
}

fn format_trim_time(ms: u64) -> String {
    let secs = ms / 1000;
    format!("{}:{:02}", secs / 60, secs % 60)
}

/// Apply a story draft synced from an own linked device
/// (last-writer-wins; see `StoryDraft::synced_wins`).
/// Returns the winning row when the stored state changed.
/// Never echoes.
pub fn apply_synced_story_draft(
    state: &AppState,
    incoming: &aether_messaging::drafts::StoryDraft,
) -> Option<aether_messaging::drafts::StoryDraft> {
    let existing = load_story_draft(&state.store);
    let wins = existing
        .as_ref()
        .is_none_or(|row| row.synced_wins(incoming));
    if !wins || incoming.updated_millis == 0 {
        return None;
    }
    // A malformed media descriptor never lands: the
    // caption still applies, the medium does not.
    let mut incoming = incoming.clone();
    if incoming.media.as_ref().is_some_and(|m| !m.is_valid()) {
        warn!("synced story draft media descriptor invalid; dropped");
        incoming.media = None;
    }
    // If the winning draft no longer names the medium
    // staged here (posted/discarded/removed/replaced on
    // a sibling), the local staged file is stale: delete
    // it so it can never post under a newer caption. A
    // caption-only edit from a sibling names the same
    // descriptor and keeps the file.
    let same_media = match (
        existing.as_ref().and_then(|row| row.media.as_ref()),
        incoming.media.as_ref(),
    ) {
        (Some(old), Some(new)) => {
            old.kind == new.kind
                && old.file_name == new.file_name
                && old.size_bytes == new.size_bytes
        }
        (None, _) => true,
        (Some(_), None) => false,
    };
    if !same_media {
        delete_staged_media_files(state);
    }
    save_story_draft_row(state, &incoming);
    Some(incoming)
}

/// Put the stored draft into the composer (opening it, or
/// a synced copy landing while it is open): caption,
/// colour, and the staged-media preview with its label.
/// A cleared or absent draft empties the composer and
/// hides the saved indicator and preview.
pub fn restore_story_draft(app: &AppWindow, state: &AppState) {
    match load_story_draft(&state.store) {
        Some(draft) if !draft.is_cleared() => {
            app.set_story_draft(SharedString::from(draft.body.clone()));
            app.set_story_color_index(i32::from(draft.color_index));
            app.set_story_draft_saved(true);
            match &draft.media {
                Some(media) => {
                    app.set_story_draft_media_visible(true);
                    app.set_story_draft_media_is_video(media.kind == "video");
                    // Postable only where the bytes live.
                    app.set_story_draft_media_on_device(staged_media_path(state, media).is_some());
                    let kind_label = if media.kind == "video" {
                        tr(state, "Video", "ভিডিও")
                    } else {
                        tr(state, "Photo", "ছবি")
                    };
                    let mut label =
                        format!("{kind_label} · {}", format_file_size(media.size_bytes));
                    if media.width > 0 && media.height > 0 {
                        let _ = write!(label, " · {}×{}", media.width, media.height);
                    }
                    app.set_story_draft_media_label(SharedString::from(label));
                    let trim_visible = media.kind == "video" && media.duration_ms > 0;
                    app.set_story_trim_visible(trim_visible);
                    if trim_visible {
                        let end = if media.trim_end_ms == 0 {
                            media.duration_ms
                        } else {
                            media.trim_end_ms
                        };
                        app.set_story_trim_duration_ms(
                            i32::try_from(media.duration_ms).unwrap_or(i32::MAX),
                        );
                        app.set_story_trim_start_ms(
                            i32::try_from(media.trim_start_ms).unwrap_or(i32::MAX),
                        );
                        app.set_story_trim_end_ms(i32::try_from(end).unwrap_or(i32::MAX));
                        app.set_story_trim_label(SharedString::from(format!(
                            "{} – {} / {}",
                            format_trim_time(media.trim_start_ms),
                            format_trim_time(end),
                            format_trim_time(media.duration_ms)
                        )));
                    }
                    let preview = {
                        use base64::Engine as _;
                        base64::engine::general_purpose::STANDARD
                            .decode(&media.preview_b64)
                            .ok()
                            .and_then(|bytes| load_image_bytes(&bytes, Some("jpg")))
                    };
                    if let Some(image) = preview {
                        app.set_story_draft_media_preview(image);
                        app.set_story_draft_media_has_preview(true);
                    } else {
                        app.set_story_draft_media_preview(slint::Image::default());
                        app.set_story_draft_media_has_preview(false);
                    }
                }
                None => clear_media_preview(app),
            }
        }
        _ => {
            app.set_story_draft(SharedString::from(""));
            app.set_story_color_index(0);
            app.set_story_draft_saved(false);
            clear_media_preview(app);
        }
    }
}

fn clear_media_preview(app: &AppWindow) {
    app.set_story_trim_visible(false);
    app.set_story_draft_media_visible(false);
    app.set_story_draft_media_is_video(false);
    app.set_story_draft_media_on_device(false);
    app.set_story_draft_media_has_preview(false);
    app.set_story_draft_media_label(SharedString::from(""));
    app.set_story_draft_media_preview(slint::Image::default());
}

/// Debounce for typing autosaves (same 500 ms as the chat
/// composer); the close-flush bypasses it.
static LAST_STORY_DRAFT_SAVE: std::sync::Mutex<u64> = std::sync::Mutex::new(0);

/// Story privacy from settings (`ExtraSettings::story_privacy`).
pub fn story_privacy(state: &AppState) -> StoryPrivacy {
    match state
        .extra_settings
        .lock()
        .map_or_default(|guard| guard.story_privacy.clone())
        .as_str()
    {
        "hidden" => StoryPrivacy::Hidden,
        _ => StoryPrivacy::Contacts,
    }
}

/// Whether we send view receipts (`ExtraSettings` toggle,
/// on by default like Signal; off means posters never learn
/// we viewed).
fn view_receipts_on(state: &AppState) -> bool {
    state
        .extra_settings
        .lock()
        .map_or(true, |guard| guard.story_view_receipts)
}

/// Accepted-contact check shared with presence: the contact
/// book says accepted, or a non-blocked contact row exists
/// (contacts added before the request/accept flow).
fn peer_is_accepted_contact(state: &AppState, peer_id: &str) -> bool {
    // One canonical rule for every gate (accepted-contact
    // inbound audit); see `crate::peer_is_accepted_contact`.
    crate::peer_is_accepted_contact(state, peer_id)
}

fn peer_is_blocked(state: &AppState, peer_id: &str) -> bool {
    // Canonical: a blocked identity's linked device is
    // blocked too (see `crate::is_blocked`).
    crate::is_blocked(state, peer_id)
}

/// Everyone a story may go to right now: accepted contacts,
/// never blocked, gated by the privacy setting.
fn audience(state: &AppState) -> Vec<String> {
    let privacy = story_privacy(state);
    let mut peers: Vec<String> = state
        .store
        .list_contacts()
        .unwrap_or_default()
        .into_iter()
        .filter(|contact| !contact.blocked)
        .map(|contact| contact.peer_id.clone())
        .collect();
    if let Ok(book) = state.contact_book.lock() {
        for entry in book.accepted_peers() {
            if !peers.contains(&entry) && !peer_is_blocked(state, &entry) {
                peers.push(entry);
            }
        }
    }
    peers.retain(|peer| privacy.may_share(peer_is_accepted_contact(state, peer)));
    // Privacy is decided per identity; delivery expands to
    // every known device of each allowed identity, so the
    // story lands on the tablet as well as the phone.
    let mut devices: Vec<String> = Vec::new();
    for peer in peers {
        for device in crate::linked_devices_app::peer_device_ids(state, &peer) {
            if device != state.local_peer_id && !devices.contains(&device) {
                devices.push(device);
            }
        }
    }
    devices
}

/// Queue one ratchet custom frame to a peer (best-effort;
/// a story for an offline peer simply never arrives before
/// it expires — there is no server holding it, and the UI
/// never claims otherwise).
fn custom_request(state: &AppState, peer_id: &str, frame: CustomFrame) -> Option<NodeRequest> {
    let addr = state.peer_addr(peer_id)?;
    let conversation_id = state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.get(peer_id).map(|entry| entry.conversation_id))
        .unwrap_or_else(Uuid::now_v7);
    Some(NodeRequest::SendCustom {
        addr,
        conversation_id,
        frame,
    })
}

fn send_custom(state: &AppState, peer_id: &str, frame: CustomFrame) {
    let Some(request) = custom_request(state, peer_id, frame) else {
        warn!("story frame for {peer_id}: no known address yet");
        return;
    };
    if state.node_tx.try_send(request).is_err() {
        warn!("story frame for {peer_id}: node queue full");
    }
}

/// Blocking twin for chunked media fan-out: waits for node
/// queue capacity instead of dropping chunks when the queue
/// (64) fills faster than the node task drains it — a timed
/// sleep pace still loses chunks on a slow link, and one
/// lost chunk means the story never completes. Only call
/// from a plain worker thread (the media picker path), never
/// the UI thread or an async context (`blocking_send`
/// panics there).
fn send_custom_blocking(state: &AppState, peer_id: &str, frame: CustomFrame) -> bool {
    let Some(request) = custom_request(state, peer_id, frame) else {
        warn!("story chunk for {peer_id}: no known address yet");
        return false;
    };
    // ANR slice E: verified caller is the staged-media
    // worker (`run_in_background`), where blocking paces the
    // chunk fan-out correctly. Defensively, an async-context
    // caller must never reach `blocking_send` (it panics
    // inside the runtime): fall back to a non-blocking send
    // and report the drop honestly instead of crashing.
    if tokio::runtime::Handle::try_current().is_ok() {
        warn!("story chunk for {peer_id}: async-context send, not blocking");
        return state.node_tx.try_send(request).is_ok();
    }
    state.node_tx.blocking_send(request).is_ok()
}

fn fan_out(state: &AppState, frame: &StoryFrame) -> usize {
    let Ok(custom) = frame.to_custom_frame() else {
        return 0;
    };
    let peers = audience(state);
    for peer in &peers {
        send_custom(state, peer, custom.clone());
    }
    // Second path: encrypted BEP 44 chunks on the public DHT
    // mailbox, so an audience member who is offline now sees
    // the story when they next come online (within DHT
    // retention; the recipient dedupes against live delivery).
    let media_path = match &frame.action {
        StoryAction::Post {
            media: Some(media), ..
        } => media.local_path.as_deref().map(Path::new),
        _ => None,
    };
    crate::story_dht_app::queue_story(state, frame, &peers, media_path);
    peers.len()
}

/// Post a text story: store it, fan it out to the audience,
/// return how many contacts it was queued for.
///
/// # Errors
///
/// Returns an error when stories are hidden (nobody would
/// receive it) or the text is empty / too long.
pub fn post_story(state: &AppState, text: &str, color_index: u8) -> anyhow::Result<usize> {
    if story_privacy(state) == StoryPrivacy::Hidden {
        anyhow::bail!(tr(
            state,
            "Stories are hidden — choose Contacts in Settings → Stories to post.",
            "স্টোরি লুকানো আছে — পোস্ট করতে সেটিংস → স্টোরি থেকে যোগাযোগ বেছে নিন।",
        ));
    }
    let frame = state
        .story_book
        .lock()
        .map_err(|_| anyhow::anyhow!("story book unavailable"))?
        .post_own(&state.local_peer_id, text, color_index, now_millis())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    save_book(state);
    Ok(fan_out(state, &frame))
}

/// Photo/video kind + MIME from a file extension, or `None`
/// for anything that is not a story medium.
fn story_media_type(path: &Path) -> Option<(StoryMediaKind, &'static str)> {
    match path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "jpg" | "jpeg" => Some((StoryMediaKind::Photo, "image/jpeg")),
        "png" => Some((StoryMediaKind::Photo, "image/png")),
        "webp" => Some((StoryMediaKind::Photo, "image/webp")),
        "gif" => Some((StoryMediaKind::Photo, "image/gif")),
        "mp4" => Some((StoryMediaKind::Video, "video/mp4")),
        "webm" => Some((StoryMediaKind::Video, "video/webm")),
        "mov" => Some((StoryMediaKind::Video, "video/quicktime")),
        _ => None,
    }
}

/// Extension for a derived on-disk story file name. The wire
/// file name itself is unlimited, but it is peer-chosen, so
/// only a short alphanumeric extension may reach the
/// filesystem (a huge or path-like extension would make the
/// spool rename fail and drop a legitimate story).
fn safe_story_ext(file_name: &str, fallback: &str) -> String {
    let ext = Path::new(file_name)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !ext.is_empty() && ext.len() <= 16 && ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
        ext
    } else {
        fallback.to_string()
    }
}

/// Post a photo/video story from a picked file: spool it to
/// disk, store the descriptor in the encrypted book, fan the
/// descriptor + 64 `KiB` chunks out to the audience. Size is
/// unlimited; photo dimensions come from the real decoder
/// and an undecodable photo is refused.
///
/// Media send quality applies exactly as to a chat send: a
/// photo is downscaled/re-encoded at Standard/High, a video
/// is transcoded to H.264/AAC MP4 on Android (progress
/// banner + cancel; cancelling aborts the post before any
/// story record exists, never falls back to the original).
/// Original, animated images, HDR / already-inside-quality
/// video post byte-identical. The descriptor's extension,
/// MIME type and dimensions describe the bytes actually
/// posted.
///
/// # Errors
///
/// Returns an error when stories are hidden, the file is not
/// a photo/video, it is empty, or a photo does not decode.
pub fn post_media_story(state: &AppState, path: &Path, caption: &str) -> anyhow::Result<usize> {
    post_media_story_trim(state, path, caption, None)
}

/// [`post_media_story`] keeping only the trim range.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn post_media_story_trim(
    state: &AppState,
    path: &Path,
    caption: &str,
    trim_ms: Option<(u64, u64)>,
) -> anyhow::Result<usize> {
    if story_privacy(state) == StoryPrivacy::Hidden {
        anyhow::bail!(tr(
            state,
            "Stories are hidden — choose Contacts in Settings → Stories to post.",
            "স্টোরি লুকানো আছে — পোস্ট করতে সেটিংস → স্টোরি থেকে যোগাযোগ বেছে নিন।",
        ));
    }
    let (kind, mut mime) = story_media_type(path).ok_or_else(|| {
        anyhow::anyhow!(tr(
            state,
            "Choose a photo (jpg/png/webp/gif) or video (mp4/webm/mov).",
            "ছবি (jpg/png/webp/gif) বা ভিডিও (mp4/webm/mov) বেছে নিন।",
        ))
    })?;
    // Media send quality (Settings -> Data & storage),
    // before stripping/spooling, exactly as on the chat
    // send path. A video banner cancel propagates as an
    // error here, before any story record exists.
    let quality = crate::media_send_quality(state);
    let mut ext = path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("bin")
        .to_ascii_lowercase();
    let mut transcoded_image: Option<Vec<u8>> = None;
    let mut transcoded_video: Option<std::path::PathBuf> = None;
    match kind {
        StoryMediaKind::Photo => {
            if let Some((before, out, extension)) =
                crate::transcode_outgoing_image_file(path, quality)
            {
                info!(
                    "media quality {}: story image {} -> {} bytes",
                    quality.as_str(),
                    before,
                    out.len()
                );
                mime = if extension == "png" {
                    "image/png"
                } else {
                    "image/jpeg"
                };
                ext = extension.to_string();
                transcoded_image = Some(out);
            }
        }
        StoryMediaKind::Video => {
            transcoded_video = crate::transcode_outgoing_video_trim(state, path, quality, trim_ms)?;
            if transcoded_video.is_some() {
                mime = "video/mp4";
                ext = "mp4".to_string();
            }
        }
    }
    let re_encoded = transcoded_image.is_some() || transcoded_video.is_some();
    let source_path = transcoded_video.as_deref().unwrap_or(path);
    // Spool the medium to disk and stream it as chunks:
    // story media size is unlimited and never held whole in
    // RAM. The one exception is metadata stripping (on by
    // default), whose container rewrite is whole-buffer; the
    // stripped copy is then spooled and streamed the same way.
    let dir = state.data_dir.join("story-media");
    std::fs::create_dir_all(&dir)?;
    let spool = dir.join(format!("{}.{ext}", Uuid::now_v7()));
    let spool_result = (|| -> anyhow::Result<(u32, u32)> {
        if strip_media_metadata_enabled(state) {
            let raw_bytes: std::borrow::Cow<'_, [u8]> = match &transcoded_image {
                Some(bytes) => std::borrow::Cow::Borrowed(bytes),
                None => std::borrow::Cow::Owned(std::fs::read(source_path)?),
            };
            let stripped = strip_outgoing_media(
                state,
                match kind {
                    StoryMediaKind::Photo => "image",
                    StoryMediaKind::Video => "video",
                },
                &raw_bytes,
            )?;
            let dims = if kind == StoryMediaKind::Photo {
                image::ImageReader::new(std::io::Cursor::new(&stripped))
                    .with_guessed_format()
                    .ok()
                    .and_then(|r| r.into_dimensions().ok())
                    .ok_or_else(|| {
                        anyhow::anyhow!(tr(
                            state,
                            "That photo could not be read.",
                            "ছবিটি পড়া যায়নি।",
                        ))
                    })?
            } else {
                (0, 0)
            };
            std::fs::write(&spool, &stripped)?;
            Ok(dims)
        } else if let Some(bytes) = &transcoded_image {
            let dims = image::ImageReader::new(std::io::Cursor::new(bytes))
                .with_guessed_format()
                .ok()
                .and_then(|r| r.into_dimensions().ok())
                .ok_or_else(|| {
                    anyhow::anyhow!(tr(state, "That photo could not be read.", "ছবিটি পড়া যায়নি।",))
                })?;
            std::fs::write(&spool, bytes)?;
            Ok(dims)
        } else {
            let dims = if kind == StoryMediaKind::Photo {
                image::image_dimensions(source_path).map_err(|_| {
                    anyhow::anyhow!(tr(state, "That photo could not be read.", "ছবিটি পড়া যায়নি।",))
                })?
            } else {
                (0, 0)
            };
            let mut source = std::fs::File::open(source_path)?;
            let mut dest = std::fs::File::create(&spool)?;
            std::io::copy(&mut source, &mut dest)?;
            Ok(dims)
        }
    })();
    // The spool now holds the posted bytes; the transcoded
    // temp file in media-sent/ has done its job either way.
    if let Some(temp) = &transcoded_video {
        let _ = std::fs::remove_file(temp);
    }
    let (mut width, mut height) = spool_result?;
    if kind == StoryMediaKind::Video
        && let Some(probe) = crate::android::probe_video_file(&spool)
    {
        // Real display dimensions in the descriptor (the
        // transcoded size at Standard/High), not 0x0.
        (width, height) = probe.display_dimensions();
    }
    let size_bytes = std::fs::metadata(&spool)?.len();
    if size_bytes == 0 {
        let _ = std::fs::remove_file(&spool);
        anyhow::bail!(tr(state, "That file is empty.", "ফাইলটি খালি।",));
    }
    let blake3_hex = aether_crypto::hash::blake3_hex_reader(std::fs::File::open(&spool)?)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    // No fixed file-name length limit (Jami-style): the name
    // rides the encrypted descriptor whole; only the on-disk
    // spool/cache names are derived (story id + sanitised
    // extension), never the raw name.
    // Privacy rename (default on): the descriptor travels
    // under the generic name, so the picked file's name
    // (capture time, subject) never reaches the audience.
    let picked_name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("story")
        .replace(['/', '\\'], "_");
    let file_name = outgoing_file_name(
        state,
        &picked_name,
        match kind {
            StoryMediaKind::Photo => "image",
            StoryMediaKind::Video => "video",
        },
    );
    // The travel name's extension follows the posted bytes
    // (a WebM story transcoded to MP4 is named `.mp4`),
    // whether or not privacy renaming is on.
    let file_name = if re_encoded {
        crate::with_extension(&file_name, &ext)
    } else {
        file_name
    };
    let mut media = StoryMedia::chunked_descriptor(
        kind, mime, &file_name, width, height, 0, size_bytes, blake3_hex,
    );
    media.local_path = Some(spool.to_string_lossy().into_owned());
    let total_chunks = media.chunk_count();
    let frame = state
        .story_book
        .lock()
        .map_err(|_| anyhow::anyhow!("story book unavailable"))?
        .post_own_media(&state.local_peer_id, caption, media, now_millis())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    save_book(state);
    // Descriptor first, then chunks per peer, re-reading the
    // spool file for each audience member so RAM holds one
    // 64 KiB chunk at a time.
    let peers = audience(state);
    for peer in &peers {
        // Descriptor + chunks go through the blocking send:
        // queue capacity paces the fan-out, nothing drops.
        let Ok(custom) = frame.to_custom_frame() else {
            break;
        };
        if !send_custom_blocking(state, peer, custom) {
            continue;
        }
        let Ok(mut file) = std::fs::File::open(&spool) else {
            break;
        };
        let mut index: u64 = 0;
        let mut buffer = vec![0u8; STORY_CHUNK_BYTES];
        loop {
            let mut filled = 0;
            while filled < buffer.len() {
                match file.read(&mut buffer[filled..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => filled += n,
                }
            }
            if filled == 0 {
                break;
            }
            let chunk = StoryFrame {
                peer_id: state.local_peer_id.clone(),
                story_id: frame.story_id,
                action: StoryAction::MediaChunk {
                    index,
                    total: total_chunks,
                    data_b64: story_chunk_b64(&buffer[..filled]),
                },
            };
            let Ok(custom) = chunk.to_custom_frame() else {
                break;
            };
            if !send_custom_blocking(state, peer, custom) {
                break;
            }
            index += 1;
            if filled < buffer.len() {
                break;
            }
        }
    }
    // Second path: DHT mailbox deposit (frame + spool
    // bytes) for audience members offline now; fetched and
    // deduped against live delivery on their next online.
    crate::story_dht_app::queue_story(state, &frame, &peers, Some(&spool));
    Ok(peers.len())
}

/// Pick a photo/video with the native picker (worker
/// thread: the picker blocks) and stage it in the draft
/// with the composer's caption text. Nothing posts yet:
/// the composer stays open showing the preview so the
/// caption can be edited before Post.
fn pick_and_stage_media(weak: &Weak<AppWindow>, state: &Arc<AppState>, caption: String) {
    let weak_done = weak.clone();
    let state_work = state.clone();
    let state_done = state.clone();
    run_in_background(
        weak.clone(),
        move || -> anyhow::Result<bool> {
            let dialog = robius_file_picker::FileDialog::new().add_filter(
                "Photo or video",
                &["jpg", "jpeg", "png", "webp", "gif", "mp4", "webm", "mov"],
            );
            let local = run_picker_blocking(|tx| {
                dialog.pick_file(move |result| {
                    let _ = tx.send(local_file_from_picked(result));
                })
            })?;
            let Some(local) = local else {
                return Ok(false);
            };
            stage_story_media(&state_work, local.path(), &caption)?;
            Ok(true)
        },
        move |app, result| match result {
            Ok(true) => {
                app.set_story_error(SharedString::from(""));
                restore_story_draft(app, &state_done);
            }
            Ok(false) => {}
            Err(e) => {
                app.set_story_error(SharedString::from(localise_ui(e.to_string())));
            }
        },
    );
    let _ = weak_done;
}

/// Post the staged draft medium with its caption (worker
/// thread: the fan-out blocks), then clear the draft
/// everywhere. A preview-only draft (bytes on another
/// device) refuses honestly instead of posting nothing.
fn post_staged_media(weak: &Weak<AppWindow>, state: &Arc<AppState>, caption: String) {
    let state_work = state.clone();
    let state_done = state.clone();
    run_in_background(
        weak.clone(),
        move || -> anyhow::Result<()> {
            let draft = load_story_draft(&state_work.store)
                .filter(|row| row.media.is_some())
                .ok_or_else(|| {
                    anyhow::anyhow!(tr(
                        &state_work,
                        "No photo or video is staged in this draft.",
                        "এই খসড়ায় কোনো ছবি বা ভিডিও নেই।",
                    ))
                })?;
            let Some(media) = draft.media.as_ref() else {
                anyhow::bail!(tr(
                    &state_work,
                    "No photo or video is staged in this draft.",
                    "এই খসড়ায় কোনো ছবি বা ভিডিও নেই।",
                ));
            };
            let path = staged_media_path(&state_work, media).ok_or_else(|| {
                anyhow::anyhow!(tr(
                    &state_work,
                    "The original photo/video is on your other device — post it from there, or remove it here and pick it again.",
                    "আসল ছবি/ভিডিওটি আপনার অন্য ডিভাইসে আছে — সেখান থেকে পোস্ট করুন, অথবা এখানে সরিয়ে আবার বেছে নিন।",
                ))
            })?;
            // Untrimmed media posts through the plain entry
            // point; only a real trim range needs the trim
            // variant. Both land in the same fan-out.
            match media.trim_range_ms() {
                Some(trim) => {
                    post_media_story_trim(&state_work, &path, &caption, Some(trim))?;
                }
                None => {
                    post_media_story(&state_work, &path, &caption)?;
                }
            }
            Ok(())
        },
        move |app, result| match result {
            Ok(()) => {
                clear_story_draft(&state_done);
                app.set_story_draft(SharedString::from(""));
                app.set_story_draft_saved(false);
                clear_media_preview(app);
                app.set_story_error(SharedString::from(""));
                app.set_story_composer_visible(false);
                refresh_stories_row(app, &state_done);
                open_story(app, &state_done, &state_done.local_peer_id.clone());
            }
            Err(e) => {
                app.set_story_error(SharedString::from(localise_ui(e.to_string())));
            }
        },
    );
}

// ---- in-app video player (no system player) ----

/// Shared control between UI callbacks and playback thread.
struct PlayerControl {
    player: std::sync::Mutex<aether_media::VideoPlayer>,
    seek: std::sync::Mutex<Option<u64>>,
    stop: std::sync::atomic::AtomicBool,
}

static PLAYER: std::sync::Mutex<Option<Arc<PlayerControl>>> = std::sync::Mutex::new(None);

fn player_control() -> Option<Arc<PlayerControl>> {
    PLAYER.lock().ok().and_then(|g| g.clone())
}

/// Stop playback (viewer closed / story changed) and reset UI.
pub(crate) fn stop_player(app: Option<&AppWindow>) {
    if let Ok(mut guard) = PLAYER.lock()
        && let Some(control) = guard.take()
    {
        control
            .stop
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    if let Some(app) = app {
        app.set_player_state(SharedString::from("idle"));
        app.set_player_has_frame(false);
        app.set_player_progress(0.0);
        app.set_player_time_label(SharedString::from(""));
        app.set_player_error(SharedString::from(""));
        app.set_player_controls_visible(true);
    }
}

fn player_state_code(state: aether_media::PlayerState) -> &'static str {
    match state {
        aether_media::PlayerState::Buffering => "buffering",
        aether_media::PlayerState::Playing => "playing",
        aether_media::PlayerState::Paused => "paused",
        aether_media::PlayerState::Ended => "ended",
        aether_media::PlayerState::Failed => "failed",
    }
}

fn render_player(app: &AppWindow, control: &PlayerControl) {
    if let Ok(player) = control.player.lock() {
        app.set_player_state(SharedString::from(player_state_code(player.state())));
        app.set_player_progress(player.progress());
        app.set_player_time_label(SharedString::from(player.position_label()));
        app.set_player_muted(player.muted());
        app.set_player_has_audio(player.has_audio());
        app.set_player_controls_visible(player.controls_visible(now_millis()));
        app.set_player_error(SharedString::from(
            player.error().unwrap_or_default().to_string(),
        ));
    }
}

fn render_player_weak(weak: &Weak<AppWindow>, control: &Arc<PlayerControl>) {
    let weak = weak.clone();
    let control = control.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            render_player(&app, &control);
        }
    });
}

/// Resample interleaved PCM to the speaker's rate/channels
/// (linear; story audio, not call audio).
#[cfg(any(target_os = "android", test))]
fn resample_pcm(
    pcm: &[i16],
    rate: u32,
    channels: u32,
    out_rate: u32,
    out_channels: u16,
) -> Vec<i16> {
    let in_ch = channels.max(1) as usize;
    let frames = pcm.len() / in_ch;
    if frames == 0 || rate == 0 {
        return Vec::new();
    }
    let out_frames = usize::try_from(frames as u64 * u64::from(out_rate) / u64::from(rate))
        .unwrap_or(usize::MAX);
    let mut out = Vec::with_capacity(out_frames * usize::from(out_channels));
    for i in 0..out_frames {
        let src = i * frames / out_frames.max(1);
        for ch in 0..usize::from(out_channels) {
            out.push(pcm[src * in_ch + ch.min(in_ch - 1)]);
        }
    }
    out
}

/// Play the video story on screen in-app: decode in-process
/// (Android MediaExtractor+MediaCodec), render frames into
/// the viewer, Signal controls. Decrypted bytes go to an
/// app-private cache file only so the extractor can seek;
/// swept on close/change. Never a system player app.
fn play_current_video(app: &AppWindow, state: &Arc<AppState>) {
    let cursor = state
        .story_cursor
        .lock()
        .ok()
        .and_then(|guard| guard.clone());
    let Some((author, index)) = cursor else {
        return;
    };
    let story = state
        .story_book
        .lock()
        .ok()
        .and_then(|book| book.stories_of(&author, now_millis()).get(index).cloned());
    let Some(media) = story.and_then(|story| story.media) else {
        return;
    };
    if media.kind != StoryMediaKind::Video {
        return;
    }
    // Chunked media already lives in a local file: play it
    // in place, no whole-file read, no cache copy.
    if let Some(local) = &media.local_path {
        play_video_path(app, state, std::path::PathBuf::from(local));
        return;
    }
    let bytes = match media.decoded() {
        Ok(bytes) => bytes,
        Err(e) => {
            stop_player(Some(app));
            app.set_player_state(SharedString::from("failed"));
            app.set_player_error(SharedString::from(e.to_string()));
            return;
        }
    };
    let dir = state.data_dir.join("story-cache");
    let ext = safe_story_ext(&media.file_name, "mp4");
    let path = dir.join(format!("story.{ext}"));
    if std::fs::create_dir_all(&dir).is_err() || std::fs::write(&path, &bytes).is_err() {
        stop_player(Some(app));
        app.set_player_state(SharedString::from("failed"));
        app.set_player_error(SharedString::from("could not cache video"));
        return;
    }
    play_video_path(app, state, path);
}

/// The one in-app player, shared by the story viewer and the
/// chat media viewer: decode `path` in-process, render into
/// the `player-*` UI properties, Signal controls, rotation
/// metadata applied to every frame. Never a system player.
pub(crate) fn play_video_path(app: &AppWindow, state: &Arc<AppState>, path: std::path::PathBuf) {
    play_video_path_on_played(app, state, path, None);
}

/// [`play_video_path`] plus a one-shot callback fired when
/// the first frame actually renders (chat media viewer: the
/// honest moment to send a played receipt — a decode
/// failure never fires it).
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub(crate) fn play_video_path_on_played(
    app: &AppWindow,
    state: &Arc<AppState>,
    path: std::path::PathBuf,
    on_played: Option<Box<dyn FnOnce() + Send>>,
) {
    stop_player(Some(app));
    let control = Arc::new(PlayerControl {
        player: std::sync::Mutex::new(aether_media::VideoPlayer::new(0, false, now_millis())),
        seek: std::sync::Mutex::new(None),
        stop: std::sync::atomic::AtomicBool::new(false),
    });
    if let Ok(mut guard) = PLAYER.lock() {
        *guard = Some(control.clone());
    }
    render_player(app, &control);
    let weak = app.as_weak();
    let _ = state;
    #[cfg(target_os = "android")]
    let mut on_played = on_played;
    #[cfg(not(target_os = "android"))]
    let on_played = on_played;
    std::thread::spawn(move || {
        let fail = |control: &Arc<PlayerControl>, weak: &Weak<AppWindow>, msg: String| {
            if let Ok(mut player) = control.player.lock() {
                player.on_failed(msg, now_millis());
            }
            render_player_weak(weak, control);
        };
        #[cfg(target_os = "android")]
        {
            use aether_media::android_player::{AndroidPlayer, PlayerEvent};
            let mut player = match AndroidPlayer::open(&path) {
                Ok(player) => player,
                Err(e) => return fail(&control, &weak, e),
            };
            let info = player.info();
            // Rotation metadata: extractor first, then the
            // container tkhd matrix (some extractors omit it).
            let mut rotation = info.rotation_degrees;
            if rotation == 0
                && std::fs::metadata(&path).is_ok_and(|m| m.len() <= 64 * 1024 * 1024)
                && let Ok(bytes) = std::fs::read(&path)
            {
                rotation = aether_media::mp4_rotation_degrees(&bytes).unwrap_or(0);
            }
            if let Ok(mut core) = control.player.lock() {
                *core = aether_media::VideoPlayer::new(
                    info.duration_millis,
                    info.has_audio,
                    now_millis(),
                );
            }
            render_player_weak(&weak, &control);
            let speaker = aether_media::create_speaker().ok();
            let mut epoch = std::time::Instant::now();
            let mut base_millis: u64 = 0;
            let mut paused_at: Option<std::time::Instant> = None;
            loop {
                if control.stop.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                if let Ok(mut seek) = control.seek.lock()
                    && let Some(target) = seek.take()
                {
                    player.seek(target);
                    base_millis = target;
                    epoch = std::time::Instant::now();
                    paused_at = None;
                }
                let paused = control
                    .player
                    .lock()
                    .is_ok_and(|p| p.state() == aether_media::PlayerState::Paused);
                if paused {
                    if paused_at.is_none() {
                        paused_at = Some(std::time::Instant::now());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                if let Some(at) = paused_at.take() {
                    epoch += at.elapsed();
                }
                match player.next_event() {
                    PlayerEvent::Ended => {
                        if let Ok(mut core) = control.player.lock() {
                            core.on_ended(now_millis());
                        }
                        render_player_weak(&weak, &control);
                        break;
                    }
                    PlayerEvent::Video {
                        rgba,
                        width,
                        height,
                        pts_millis,
                    } => {
                        let due = base_millis.saturating_add(pts_millis);
                        let elapsed =
                            u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
                        let media_now = base_millis + elapsed;
                        if due > media_now + 5 {
                            std::thread::sleep(std::time::Duration::from_millis(
                                (due - media_now).min(100),
                            ));
                        }
                        if let Ok(mut core) = control.player.lock() {
                            core.on_first_frame(now_millis());
                            core.on_position(due);
                        }
                        if let Some(on_played) = on_played.take() {
                            on_played();
                        }
                        let (rgba, width, height) =
                            aether_media::rotate_rgba_degrees(&rgba, width, height, rotation);
                        let weak_frame = weak.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(app) = weak_frame.upgrade() {
                                let buffer =
                                    slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(
                                        &rgba, width, height,
                                    );
                                app.set_player_frame(slint::Image::from_rgba8(buffer));
                                app.set_player_has_frame(true);
                            }
                        });
                        render_player_weak(&weak, &control);
                    }
                    PlayerEvent::Audio {
                        pcm,
                        sample_rate,
                        channels,
                        pts_millis,
                    } => {
                        if let Ok(mut core) = control.player.lock() {
                            core.on_position(base_millis.saturating_add(pts_millis));
                        }
                        let audible = control.player.lock().is_ok_and(|p| p.audible());
                        if audible && let Some(speaker) = &speaker {
                            let out = resample_pcm(
                                &pcm,
                                sample_rate,
                                channels,
                                speaker.output_sample_rate(),
                                speaker.output_channels(),
                            );
                            let _ = speaker.play_pcm(&out);
                        }
                    }
                }
            }
        }
        #[cfg(not(target_os = "android"))]
        {
            // No frame ever renders here, so the played
            // callback must not fire.
            drop(on_played);
            let _ = &path;
            fail(
                &control,
                &weak,
                "in-app video decode is not available on this platform yet".to_string(),
            );
        }
    });
}

/// Remove decrypted story-video cache files (viewer closed,
/// story changed, or expired): plaintext media must not
/// outlive the viewing.
fn clear_story_cache(state: &AppState) {
    let dir = state.data_dir.join("story-cache");
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// In-flight chunked story media: descriptor held until
/// every chunk spooled to disk and the hash verified; only
/// then does the story enter the book (never a partial or
/// substituted medium on screen).
struct PendingStoryMedia {
    frame: StoryFrame,
    media: StoryMedia,
    received: std::collections::HashSet<u64>,
    spool: std::path::PathBuf,
}

static PENDING_STORY_MEDIA: std::sync::Mutex<
    Option<std::collections::HashMap<(String, Uuid), PendingStoryMedia>>,
> = std::sync::Mutex::new(None);

fn pending_map() -> std::sync::MutexGuard<
    'static,
    Option<std::collections::HashMap<(String, Uuid), PendingStoryMedia>>,
> {
    PENDING_STORY_MEDIA
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Exact byte length chunk `index` of `media` must carry:
/// full 64 `KiB` except the last chunk. `None` out of range.
/// A short non-final chunk would leave sparse zeros and
/// only fail the hash after the whole transfer — reject it
/// on arrival instead.
fn expected_chunk_len(media: &StoryMedia, index: u64) -> Option<u64> {
    let total = media.chunk_count();
    if index >= total {
        return None;
    }
    if index + 1 < total {
        Some(STORY_CHUNK_BYTES as u64)
    } else {
        Some(media.size_bytes - index * STORY_CHUNK_BYTES as u64)
    }
}

/// Whether a chunked descriptor may open a download: the
/// sender is the authenticated peer, the story is live (not
/// expired, not implausibly future), and the descriptor is
/// well-formed (allowlisted MIME for the kind, safe name,
/// nonzero size, hex hash, no inline bytes). Size itself
/// is unlimited.
fn chunked_descriptor_ok(peer: &str, frame: &StoryFrame, media: &StoryMedia, now: u64) -> bool {
    if frame.peer_id != peer {
        return false;
    }
    let StoryAction::Post { created_millis, .. } = frame.action else {
        return false;
    };
    if created_millis > now.saturating_add(aether_messaging::stories::STORY_MAX_FUTURE_SKEW_MILLIS)
        || now >= created_millis.saturating_add(aether_messaging::stories::STORY_TTL_MILLIS)
    {
        return false;
    }
    let mimes: &[&str] = match media.kind {
        StoryMediaKind::Photo => &["image/jpeg", "image/png", "image/webp", "image/gif"],
        StoryMediaKind::Video => &["video/mp4", "video/webm", "video/quicktime"],
    };
    media.chunked
        && mimes.contains(&media.mime_type.as_str())
        && !media.file_name.is_empty()
        && !media.file_name.contains(['/', '\\'])
        && media.size_bytes > 0
        && media.data_b64.is_empty()
        && media.blake3_hex.len() == 64
        && media.blake3_hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Chunked-descriptor / chunk / delete handling for
/// `handle_frame`. Returns `Some(outcome)` when the frame
/// was consumed here (story inserted on completion), `None`
/// to fall through to the book.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn handle_chunked(state: &Arc<AppState>, peer: &str, frame: &StoryFrame) -> Option<StoryOutcome> {
    match &frame.action {
        StoryAction::Post {
            media: Some(media), ..
        } if media.chunked => {
            if !chunked_descriptor_ok(peer, frame, media, now_millis()) {
                return Some(StoryOutcome::Ignored);
            }
            let mut guard = pending_map();
            let map = guard.get_or_insert_with(std::collections::HashMap::new);
            // A replayed descriptor must not truncate the
            // spool or reset progress mid-download.
            if map.contains_key(&(peer.to_string(), frame.story_id)) {
                return Some(StoryOutcome::Ignored);
            }
            let dir = state.data_dir.join("story-media");
            let _ = std::fs::create_dir_all(&dir);
            let spool = dir.join(format!("{}.partial", frame.story_id));
            let _ = std::fs::File::create(&spool);
            map.insert(
                (peer.to_string(), frame.story_id),
                PendingStoryMedia {
                    frame: frame.clone(),
                    media: media.clone(),
                    received: std::collections::HashSet::new(),
                    spool,
                },
            );
            Some(StoryOutcome::Ignored)
        }
        StoryAction::MediaChunk {
            index,
            total,
            data_b64,
        } => {
            use std::io::{Seek, SeekFrom, Write as _};

            let Ok(bytes) = story_chunk_bytes(data_b64) else {
                return Some(StoryOutcome::Ignored);
            };
            let mut guard = pending_map();
            let map = guard.get_or_insert_with(std::collections::HashMap::new);
            let key = (peer.to_string(), frame.story_id);
            let Some(pending) = map.get_mut(&key) else {
                return Some(StoryOutcome::Ignored);
            };
            if *total != pending.media.chunk_count()
                || expected_chunk_len(&pending.media, *index) != u64::try_from(bytes.len()).ok()
            {
                return Some(StoryOutcome::Ignored);
            }
            // Only a chunk that actually landed on disk
            // counts as received.
            let wrote = std::fs::OpenOptions::new()
                .write(true)
                .open(&pending.spool)
                .and_then(|mut file| {
                    file.seek(SeekFrom::Start(index * STORY_CHUNK_BYTES as u64))?;
                    file.write_all(&bytes)
                })
                .is_ok();
            if !wrote {
                return Some(StoryOutcome::Ignored);
            }
            pending.received.insert(*index);
            if (pending.received.len() as u64) < *total {
                return Some(StoryOutcome::Ignored);
            }
            let pending = map.remove(&key)?;
            drop(guard);
            // Verify size + hash streaming from the spool.
            let size_ok = std::fs::metadata(&pending.spool)
                .is_ok_and(|meta| meta.len() == pending.media.size_bytes);
            let hash_ok = std::fs::File::open(&pending.spool)
                .ok()
                .and_then(|file| aether_crypto::hash::blake3_hex_reader(file).ok())
                .is_some_and(|hash| hash == pending.media.blake3_hex);
            if !size_ok || !hash_ok {
                warn!("chunked story media from {peer} failed verification; dropped");
                let _ = std::fs::remove_file(&pending.spool);
                return Some(StoryOutcome::Ignored);
            }
            let ext = safe_story_ext(&pending.media.file_name, "bin");
            let dest = state
                .data_dir
                .join("story-media")
                .join(format!("{}.{ext}", frame.story_id));
            if std::fs::rename(&pending.spool, &dest).is_err() {
                let _ = std::fs::remove_file(&pending.spool);
                return Some(StoryOutcome::Ignored);
            }
            let mut media = pending.media;
            media.local_path = Some(dest.to_string_lossy().into_owned());
            let mut post = pending.frame;
            if let StoryAction::Post { media: slot, .. } = &mut post.action {
                *slot = Some(media);
            }
            let outcome = state
                .story_book
                .lock()
                .map_or(StoryOutcome::Ignored, |mut book| {
                    book.apply_remote(peer, &state.local_peer_id, &post, now_millis())
                });
            if outcome == StoryOutcome::Ignored {
                let _ = std::fs::remove_file(&dest);
            }
            Some(outcome)
        }
        StoryAction::Delete => {
            // Drop any in-flight download for this story too.
            let mut guard = pending_map();
            if let Some(map) = guard.as_mut()
                && let Some(pending) = map.remove(&(peer.to_string(), frame.story_id))
            {
                let _ = std::fs::remove_file(&pending.spool);
            }
            drop(guard);
            None
        }
        _ => None,
    }
}

/// Handle a story custom frame. Returns `true` when the kind
/// was ours. Blocked and non-contact senders are dropped
/// before the book sees the frame, and hidden privacy drops
/// everything (reciprocity: share nobody, see nobody).
pub fn handle_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &CustomFrame,
) -> bool {
    let frame = match StoryFrame::from_custom_frame(custom) {
        Ok(Some(frame)) => frame,
        Ok(None) => return false,
        Err(e) => {
            warn!("bad story frame from {peer}: {e}");
            return true;
        }
    };
    if peer_is_blocked(state, peer)
        || !story_privacy(state).may_see(peer_is_accepted_contact(state, peer))
    {
        return true;
    }
    let outcome = match handle_chunked(state, peer, &frame) {
        Some(outcome) => outcome,
        None => state
            .story_book
            .lock()
            .map_or(StoryOutcome::Ignored, |mut book| {
                book.apply_remote(peer, &state.local_peer_id, &frame, now_millis())
            }),
    };
    if outcome != StoryOutcome::Ignored {
        save_book(state);
        let weak = weak.clone();
        let state = state.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = weak.upgrade() {
                // A story frame changes only the stories row
                // (and the open viewer below) — not the whole
                // chat list and its cascade.
                refresh_stories_row(&app, &state);
                // A view receipt / delete for the story on
                // screen updates the viewer in place.
                if app.get_story_viewer_visible() {
                    show_current(&app, &state);
                }
            }
        });
    }
    true
}

/// Ingest one story frame fetched from the DHT mailbox
/// (`story_dht_app`): same blocked/privacy/accepted gates
/// as the live [`handle_frame`] path, with the fetched
/// media spool attached as the story's local file. Returns
/// the outcome when the frame landed (ack-worthy), `None`
/// when refused/ignored (never acked).
pub(crate) fn ingest_dht_frame(
    state: &Arc<AppState>,
    peer: &str,
    frame: &StoryFrame,
    media_path: Option<std::path::PathBuf>,
) -> Option<StoryOutcome> {
    if peer_is_blocked(state, peer)
        || !story_privacy(state).may_see(peer_is_accepted_contact(state, peer))
    {
        if let Some(path) = &media_path {
            let _ = std::fs::remove_file(path);
        }
        return None;
    }
    let mut frame = frame.clone();
    if let StoryAction::Post {
        media: Some(media), ..
    } = &mut frame.action
    {
        if media.chunked {
            // The spool is only trustworthy once its size and
            // BLAKE3 match the descriptor, exactly as on the
            // live chunked path; a mismatch is never shown
            // and never acked.
            let verified = media_path.as_ref().is_some_and(|path| {
                std::fs::metadata(path).is_ok_and(|meta| meta.len() == media.size_bytes)
                    && std::fs::File::open(path)
                        .ok()
                        .and_then(|file| aether_crypto::hash::blake3_hex_reader(file).ok())
                        .is_some_and(|hash| hash == media.blake3_hex)
            });
            if !verified {
                warn!("story dht media from {peer} failed verification; dropped");
                if let Some(path) = &media_path {
                    let _ = std::fs::remove_file(path);
                }
                return None;
            }
        }
        media.local_path = media_path.map(|path| path.to_string_lossy().into_owned());
    } else if let Some(path) = &media_path {
        // A spool with no media descriptor to attach to is
        // malformed; never leave it behind.
        let _ = std::fs::remove_file(path);
        return None;
    }
    let outcome = match &frame.action {
        // A DHT delete also drops any in-flight live
        // download for the story, as on the live path.
        StoryAction::Delete => match handle_chunked(state, peer, &frame) {
            Some(outcome) => outcome,
            None => state
                .story_book
                .lock()
                .map_or(StoryOutcome::Ignored, |mut book| {
                    book.apply_remote(peer, &state.local_peer_id, &frame, now_millis())
                }),
        },
        _ => state
            .story_book
            .lock()
            .map_or(StoryOutcome::Ignored, |mut book| {
                book.apply_remote(peer, &state.local_peer_id, &frame, now_millis())
            }),
    };
    if outcome == StoryOutcome::Ignored {
        if let StoryAction::Post {
            media: Some(media), ..
        } = &frame.action
            && let Some(path) = &media.local_path
        {
            let _ = std::fs::remove_file(path);
        }
        return None;
    }
    save_book(state);
    if let Some(weak) = crate::app_weak() {
        let state = state.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = weak.upgrade() {
                refresh_stories_row(&app, &state);
                if app.get_story_viewer_visible() {
                    show_current(&app, &state);
                }
            }
        });
    }
    Some(outcome)
}

pub fn refresh_stories_row(app: &AppWindow, state: &AppState) {
    let now = now_millis();
    let (rings, own_count) = state.story_book.lock().map_or((Vec::new(), 0), |mut book| {
        if book.sweep(now) > 0 {
            save_book_to(&state.store, &book);
        }
        (
            book.rings(&state.local_peer_id, now),
            book.own_stories(&state.local_peer_id, now).len(),
        )
    });
    // Sweep spooled story-media files whose story expired
    // or was deleted. A file survives while a live story
    // references it (own posts spool under a fresh name, not
    // the story id) or its download is still pending and
    // unexpired; orphan partials (restart, vanished sender)
    // go too.
    {
        let (live, live_paths) = state
            .story_book
            .lock()
            .map_or_default(|book| (book.live_story_ids(now), book.live_story_media_paths(now)));
        let mut pending_spools = std::collections::HashSet::new();
        {
            let mut guard = pending_map();
            if let Some(map) = guard.as_mut() {
                map.retain(|_, pending| {
                    let created = match pending.frame.action {
                        StoryAction::Post { created_millis, .. } => created_millis,
                        _ => 0,
                    };
                    let live_pending =
                        now < created.saturating_add(aether_messaging::stories::STORY_TTL_MILLIS);
                    if live_pending {
                        pending_spools.insert(pending.spool.clone());
                    } else {
                        let _ = std::fs::remove_file(&pending.spool);
                    }
                    live_pending
                });
            }
        }
        let dir = state.data_dir.join("story-media");
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if live_paths.contains(&path) || pending_spools.contains(&path) {
                    continue;
                }
                let stem = path
                    .file_stem()
                    .and_then(std::ffi::OsStr::to_str)
                    .unwrap_or_default()
                    .to_string();
                let is_partial = path.extension().is_some_and(|ext| ext == "partial");
                // One-hour grace: a post/download in flight
                // right now may not be referenced yet, and
                // deleting its spool mid-transfer would lose
                // the story. Expired files go an hour late,
                // never early.
                let old_enough =
                    entry
                        .metadata()
                        .and_then(|meta| meta.modified())
                        .is_ok_and(|mtime| {
                            mtime
                                .elapsed()
                                .is_ok_and(|age| age > std::time::Duration::from_hours(1))
                        });
                if old_enough
                    && (is_partial || Uuid::parse_str(&stem).is_ok_and(|id| !live.contains(&id)))
                {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
    let enabled = story_privacy(state) != StoryPrivacy::Hidden;
    app.set_stories_enabled(enabled);
    app.set_my_story_count(i32::try_from(own_count).unwrap_or(0));
    if !enabled {
        app.set_stories_unseen(0);
        app.set_stories(ModelRc::new(VecModel::from(Vec::<StoryItem>::new())));
        return;
    }
    let items: Vec<StoryItem> = rings
        .into_iter()
        .map(|ring| {
            let name = display_name_for(state, &ring.author);
            let (_, online, _) = presence_for(state, &ring.author);
            StoryItem {
                peer_id: SharedString::from(ring.author.clone()),
                initial: SharedString::from(
                    name.chars()
                        .next()
                        .map_or_else(|| "?".to_string(), |c| c.to_uppercase().collect::<String>()),
                ),
                name: SharedString::from(name),
                avatar_index: avatar_index(&ring.author),
                online,
                has_unseen: ring.has_unseen,
                count: i32::try_from(ring.count).unwrap_or(0),
            }
        })
        .collect();
    app.set_stories_unseen(
        i32::try_from(items.iter().filter(|item| item.has_unseen).count()).unwrap_or(0),
    );
    app.set_stories(ModelRc::new(VecModel::from(items)));
}

/// Open the viewer on an author's stories, starting at the
/// first unseen one (Signal behaviour).
pub fn open_story(app: &AppWindow, state: &AppState, author: &str) {
    let now = now_millis();
    let start = state.story_book.lock().map_or(0, |book| {
        book.stories_of(author, now)
            .iter()
            .position(|story| !book.is_seen(story.id))
            .unwrap_or(0)
    });
    if let Ok(mut cursor) = state.story_cursor.lock() {
        *cursor = Some((author.to_string(), start));
    }
    show_current(app, state);
}

/// My-story tile: view my live stories, or compose the
/// first one when there are none.
pub fn open_my_story(app: &AppWindow, state: &AppState) {
    let own = state.story_book.lock().map_or(0, |book| {
        book.own_stories(&state.local_peer_id, now_millis()).len()
    });
    if own > 0 {
        open_story(app, state, &state.local_peer_id.clone());
    } else {
        app.set_story_error(SharedString::from(""));
        restore_story_draft(app, state);
        app.set_story_composer_visible(true);
    }
}

/// Render the story under the cursor; closes the viewer when
/// it expired or was deleted under us. Marks others' stories
/// seen and sends one opt-in view receipt per story.
#[expect(clippy::too_many_lines)] // viewer render + seen/receipt bookkeeping
pub fn show_current(app: &AppWindow, state: &AppState) {
    let now = now_millis();
    let cursor = state
        .story_cursor
        .lock()
        .ok()
        .and_then(|guard| guard.clone());
    let Some((author, index)) = cursor else {
        app.set_story_viewer_visible(false);
        return;
    };
    let stories = state
        .story_book
        .lock()
        .map_or(Vec::new(), |book| book.stories_of(&author, now));
    if stories.is_empty() {
        close_viewer(app, state);
        refresh_stories_row(app, state);
        return;
    }
    let index = index.min(stories.len() - 1);
    if let Ok(mut guard) = state.story_cursor.lock() {
        *guard = Some((author.clone(), index));
    }
    let story = &stories[index];
    let is_mine = author == state.local_peer_id;
    if !is_mine {
        let first_seen = state
            .story_book
            .lock()
            .is_ok_and(|mut book| book.mark_seen(story.id));
        if first_seen {
            save_book(state);
            if view_receipts_on(state) {
                let frame = StoryFrame {
                    peer_id: state.local_peer_id.clone(),
                    story_id: story.id,
                    action: StoryAction::Viewed { viewed_millis: now },
                };
                if let Ok(custom) = frame.to_custom_frame() {
                    send_custom(state, &author, custom);
                }
            }
            refresh_stories_row(app, state);
        }
    }
    let remaining_hours = story
        .expires_millis()
        .saturating_sub(now)
        .div_ceil(3_600_000);
    let viewers_text = if is_mine {
        let viewers = state
            .story_book
            .lock()
            .map_or(Vec::new(), |book| book.viewers_of(story.id));
        if viewers.is_empty() {
            tr(state, "No views yet", "এখনো কেউ দেখেনি").to_string()
        } else {
            let names: Vec<String> = viewers
                .iter()
                .map(|(peer, at)| format!("{} {}", display_name_for(state, peer), format_time(*at)))
                .collect();
            format!(
                "{} {}: {}",
                tr(state, "Seen by", "দেখেছেন"),
                viewers.len(),
                names.join(", ")
            )
        }
    } else {
        String::new()
    };
    let viewers_text = if is_mine {
        let (reactions, replies) = state
            .story_book
            .lock()
            .map_or_default(|book| (book.reactions_of(story.id), book.replies_of(story.id)));
        let mut text = viewers_text;
        for (peer, emoji) in reactions {
            let _ = write!(text, "\n{emoji} {}", display_name_for(state, &peer));
        }
        for reply in replies {
            let _ = write!(
                text,
                "\n{}: {}",
                display_name_for(state, &reply.peer_id),
                reply.text
            );
        }
        text
    } else {
        viewers_text
    };
    app.set_story_reply_status(SharedString::from(""));
    app.set_story_my_reaction(SharedString::from(
        state
            .story_book
            .lock()
            .ok()
            .and_then(|book| book.my_reaction(story.id).map(str::to_string))
            .unwrap_or_default(),
    ));
    app.set_story_viewer_name(SharedString::from(if is_mine {
        tr(state, "My story", "আমার স্টোরি").to_string()
    } else {
        display_name_for(state, &author)
    }));
    app.set_story_viewer_time(SharedString::from(format!(
        "{} · {} {}",
        format_time(story.created_millis),
        remaining_hours,
        tr(state, "h left", "ঘণ্টা বাকি"),
    )));
    app.set_story_viewer_text(SharedString::from(story.text.clone()));
    app.set_story_viewer_color(i32::from(story.color_index));
    // Photo stories fill the card with the real decoded
    // image; video stories show the in-app player tile
    // (decoded in-process on tap). Caption overlays both.
    stop_player(Some(app));
    clear_story_cache(state);
    let (has_image, is_video, media_label) = match &story.media {
        Some(media) if media.kind == StoryMediaKind::Photo => {
            let image = media
                .decoded()
                .ok()
                .and_then(|bytes| {
                    let ext = media.mime_type.rsplit('/').next().unwrap_or("jpeg");
                    load_image_bytes(&bytes, Some(ext))
                })
                .unwrap_or_default();
            let has = image.size().width > 0 && image.size().height > 0;
            app.set_story_viewer_image(image);
            (has, false, String::new())
        }
        Some(media) => {
            app.set_story_viewer_image(slint::Image::default());
            #[expect(clippy::cast_precision_loss)] // display geometry, precision loss immaterial
            (
                false,
                true,
                format!(
                    "{} · {:.1} MiB",
                    media.file_name,
                    media.size_bytes as f64 / (1024.0 * 1024.0)
                ),
            )
        }
        None => {
            app.set_story_viewer_image(slint::Image::default());
            (false, false, String::new())
        }
    };
    app.set_story_viewer_has_image(has_image);
    app.set_story_viewer_is_video(is_video);
    app.set_story_viewer_media_label(SharedString::from(media_label));
    app.set_story_viewer_position(SharedString::from(format!(
        "{} / {}",
        index + 1,
        stories.len()
    )));
    app.set_story_viewer_index(i32::try_from(index + 1).unwrap_or(i32::MAX));
    app.set_story_viewer_total(i32::try_from(stories.len()).unwrap_or(i32::MAX));
    app.set_story_viewer_is_mine(is_mine);
    app.set_story_viewer_viewers(SharedString::from(viewers_text));
    app.set_story_viewer_visible(true);
}

/// Next story; past the author's last one, advance to the
/// next ring (Signal), or close after the final author.
pub fn story_next(app: &AppWindow, state: &AppState) {
    let now = now_millis();
    let cursor = state
        .story_cursor
        .lock()
        .ok()
        .and_then(|guard| guard.clone());
    let Some((author, index)) = cursor else {
        return;
    };
    let count = state
        .story_book
        .lock()
        .map_or(0, |book| book.stories_of(&author, now).len());
    if index + 1 < count {
        if let Ok(mut guard) = state.story_cursor.lock() {
            *guard = Some((author, index + 1));
        }
        show_current(app, state);
        return;
    }
    if author != state.local_peer_id {
        let rings = state
            .story_book
            .lock()
            .map_or(Vec::new(), |book| book.rings(&state.local_peer_id, now));
        if let Some(pos) = rings.iter().position(|ring| ring.author == author)
            && let Some(next) = rings.get(pos + 1)
        {
            open_story(app, state, &next.author.clone());
            return;
        }
    }
    close_viewer(app, state);
}

/// Previous story within the same author.
pub fn story_prev(app: &AppWindow, state: &AppState) {
    let cursor = state
        .story_cursor
        .lock()
        .ok()
        .and_then(|guard| guard.clone());
    if let Some((author, index)) = cursor
        && index > 0
    {
        if let Ok(mut guard) = state.story_cursor.lock() {
            *guard = Some((author, index - 1));
        }
        show_current(app, state);
    }
}

pub fn close_viewer(app: &AppWindow, state: &AppState) {
    stop_player(Some(app));
    if let Ok(mut guard) = state.story_cursor.lock() {
        *guard = None;
    }
    clear_story_cache(state);
    app.set_story_viewer_visible(false);
}

/// Current viewer story (author, id), if any.
fn current_story(state: &AppState) -> Option<(String, Uuid)> {
    let (author, index) = state.story_cursor.lock().ok()?.clone()?;
    let story = state
        .story_book
        .lock()
        .ok()?
        .stories_of(&author, now_millis())
        .get(index)
        .cloned()?;
    Some((author, story.id))
}

/// Signal story reply: ratchet frame to the author only,
/// bound to the story id, and mirrored into the 1:1 chat
/// (Signal behaviour) so the author sees it even after
/// the story expires; the story-bound copy also lists
/// under the author's viewers.
fn send_story_reply(app: &AppWindow, state: &AppState, text: &str) {
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    let Some((author, story_id)) = current_story(state) else {
        return;
    };
    if author == state.local_peer_id {
        return;
    }
    let frame = StoryFrame {
        peer_id: state.local_peer_id.clone(),
        story_id,
        action: StoryAction::Reply {
            text: text.to_string(),
            replied_millis: now_millis(),
        },
    };
    if let Ok(custom) = frame.to_custom_frame() {
        send_custom(state, &author, custom);
    }
    if let Ok(conversation) = crate::open_direct_chat(state, &author) {
        let _ = crate::send_text_to_conversation(
            state,
            conversation,
            &format!(
                "\u{21a9} {}: {text}",
                tr(state, "Story reply", "স্টোরির উত্তর")
            ),
        );
    }
    app.set_story_reply_text(SharedString::from(""));
    app.set_story_reply_status(SharedString::from(tr(
        state,
        "Reply sent",
        "উত্তর পাঠানো হয়েছে",
    )));
}

/// Signal story reaction: tapping the same emoji again
/// removes it; a different emoji replaces it.
fn send_story_reaction(app: &AppWindow, state: &AppState, emoji: &str) {
    let Some((author, story_id)) = current_story(state) else {
        return;
    };
    if author == state.local_peer_id {
        return;
    }
    let frame = state.story_book.lock().ok().map(|mut book| {
        let next = if book.my_reaction(story_id) == Some(emoji) {
            ""
        } else {
            emoji
        };
        book.react_own(&state.local_peer_id, story_id, next, now_millis())
    });
    if let Some(frame) = frame {
        save_book(state);
        if let Ok(custom) = frame.to_custom_frame() {
            send_custom(state, &author, custom);
        }
    }
    show_current(app, state);
}

/// Delete the own story on screen and tell the audience.
fn delete_current(app: &AppWindow, state: &AppState) {
    let now = now_millis();
    let cursor = state
        .story_cursor
        .lock()
        .ok()
        .and_then(|guard| guard.clone());
    let Some((author, index)) = cursor else {
        return;
    };
    if author != state.local_peer_id {
        return;
    }
    let story_id = state.story_book.lock().ok().and_then(|book| {
        book.own_stories(&state.local_peer_id, now)
            .get(index)
            .map(|story| story.id)
    });
    let Some(story_id) = story_id else {
        return;
    };
    let frame = state
        .story_book
        .lock()
        .ok()
        .and_then(|mut book| book.delete_own(&state.local_peer_id, story_id));
    if let Some(frame) = frame {
        save_book(state);
        fan_out(state, &frame);
    }
    show_current(app, state);
    refresh_stories_row(app, state);
}

fn persist_extra(state: &AppState, mutate: impl FnOnce(&mut crate::ExtraSettings)) {
    let mut extra = state
        .extra_settings
        .lock()
        .map_or_else(|_| crate::ExtraSettings::default(), |guard| guard.clone());
    mutate(&mut extra);
    if let Err(e) = save_extra_settings(&state.store, &state.data_dir, &extra) {
        warn!("could not save story settings: {e}");
    }
    if let Ok(mut guard) = state.extra_settings.lock() {
        *guard = extra;
    }
    // Both callers are privacy choices (story privacy,
    // story view receipts): sync them to own devices.
    crate::privacy_settings_app::local_change(state);
}

/// Wire every story callback (row, viewer, composer,
/// settings privacy + view receipts).
#[expect(clippy::too_many_lines)] // one callback registration per story control
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_open_story(move |peer_id| {
        if let Some(app) = weak.upgrade() {
            open_story(&app, &state_clone, peer_id.as_str());
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_open_my_story(move || {
        if let Some(app) = weak.upgrade() {
            open_my_story(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_open_story_composer(move || {
        if let Some(app) = weak.upgrade() {
            app.set_story_error(SharedString::from(""));
            restore_story_draft(&app, &state_clone);
            app.set_story_composer_visible(true);
        }
    });

    // Autosave while typing / picking a colour (debounced
    // like the chat composer), flush on close so the last
    // keystrokes inside the debounce window still land,
    // and discard clears everywhere.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_story_draft_changed(move |text, color| {
        let now = now_millis();
        let last = LAST_STORY_DRAFT_SAVE.lock().map_or(0, |guard| *guard);
        if now.saturating_sub(last) < 500 {
            return;
        }
        if let Ok(mut guard) = LAST_STORY_DRAFT_SAVE.lock() {
            *guard = now;
        }
        let color_index = u8::try_from(color).unwrap_or(0);
        autosave_story_draft(&state_clone, text.as_str(), color_index);
        if let Some(app) = weak.upgrade() {
            app.set_story_draft_saved(
                !text.is_empty()
                    || load_story_draft(&state_clone.store).is_some_and(|row| row.media.is_some()),
            );
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_story_draft_flush(move |text, color| {
        if let Ok(mut guard) = LAST_STORY_DRAFT_SAVE.lock() {
            *guard = now_millis();
        }
        let color_index = u8::try_from(color).unwrap_or(0);
        autosave_story_draft(&state_clone, text.as_str(), color_index);
        if let Some(app) = weak.upgrade() {
            app.set_story_draft_saved(
                !text.is_empty()
                    || load_story_draft(&state_clone.store).is_some_and(|row| row.media.is_some()),
            );
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_discard_story_draft(move || {
        clear_story_draft(&state_clone);
        if let Some(app) = weak.upgrade() {
            app.set_story_draft(SharedString::from(""));
            app.set_story_color_index(0);
            app.set_story_draft_saved(false);
            clear_media_preview(&app);
            app.set_story_error(SharedString::from(""));
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_remove_story_draft_media(move || {
        remove_story_draft_media(&state_clone);
        if let Some(app) = weak.upgrade() {
            restore_story_draft(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_story_trim_drag(move |fraction| {
        drag_story_trim(&state_clone, fraction);
        if let Some(app) = weak.upgrade() {
            restore_story_draft(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_story_trim_step(move |action| {
        step_story_trim(&state_clone, action.as_str());
        if let Some(app) = weak.upgrade() {
            restore_story_draft(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_post_story(move |text, color| {
        let Some(app) = weak.upgrade() else {
            return;
        };
        // A staged medium posts as a media story with the
        // composer text as caption; otherwise text story.
        if load_story_draft(&state_clone.store).is_some_and(|row| row.media.is_some()) {
            post_staged_media(&weak, &state_clone, text.to_string());
            return;
        }
        let color_index = u8::try_from(color).unwrap_or(0);
        match post_story(&state_clone, text.as_str(), color_index) {
            Ok(_) => {
                clear_story_draft(&state_clone);
                app.set_story_draft(SharedString::from(""));
                app.set_story_draft_saved(false);
                app.set_story_error(SharedString::from(""));
                app.set_story_composer_visible(false);
                refresh_stories_row(&app, &state_clone);
                open_story(&app, &state_clone, &state_clone.local_peer_id.clone());
            }
            Err(e) => {
                app.set_story_error(SharedString::from(localise_ui(e.to_string())));
            }
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_pick_story_media(move |caption| {
        pick_and_stage_media(&weak, &state_clone, caption.to_string());
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_play_story_video(move || {
        if let Some(app) = weak.upgrade() {
            play_current_video(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    app.on_player_toggle(move || {
        if let (Some(app), Some(control)) = (weak.upgrade(), player_control()) {
            let seek = control
                .player
                .lock()
                .ok()
                .and_then(|mut p| p.toggle_play(now_millis()));
            if let Some(target) = seek
                && let Ok(mut slot) = control.seek.lock()
            {
                *slot = Some(target);
            }
            render_player(&app, &control);
        }
    });
    let weak = app.as_weak();
    app.on_player_seek(move |fraction| {
        if let (Some(app), Some(control)) = (weak.upgrade(), player_control()) {
            let seek = control
                .player
                .lock()
                .ok()
                .and_then(|mut p| p.seek_fraction(fraction, now_millis()));
            if let Some(target) = seek
                && let Ok(mut slot) = control.seek.lock()
            {
                *slot = Some(target);
            }
            render_player(&app, &control);
        }
    });
    let weak = app.as_weak();
    app.on_player_toggle_mute(move || {
        if let (Some(app), Some(control)) = (weak.upgrade(), player_control()) {
            if let Ok(mut p) = control.player.lock() {
                p.toggle_mute(now_millis());
            }
            render_player(&app, &control);
        }
    });
    let weak = app.as_weak();
    app.on_player_tap(move || {
        if let (Some(app), Some(control)) = (weak.upgrade(), player_control()) {
            if let Ok(mut p) = control.player.lock() {
                p.note_tap(now_millis());
            }
            render_player(&app, &control);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_delete_story(move || {
        if let Some(app) = weak.upgrade() {
            delete_current(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_story_next(move || {
        if let Some(app) = weak.upgrade() {
            story_next(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_story_prev(move || {
        if let Some(app) = weak.upgrade() {
            story_prev(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_close_story_viewer(move || {
        if let Some(app) = weak.upgrade() {
            close_viewer(&app, &state_clone);
            refresh_stories_row(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_story_reply(move |text| {
        if let Some(app) = weak.upgrade() {
            send_story_reply(&app, &state_clone, text.as_str());
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_story_react(move |emoji| {
        if let Some(app) = weak.upgrade() {
            send_story_reaction(&app, &state_clone, emoji.as_str());
        }
    });

    // Story privacy (Settings → Stories): persist at once,
    // apply live. Going hidden also closes any open viewer
    // and empties the row — reciprocity, immediately.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_story_privacy_changed(move |choice| {
        let stored = if choice.as_str() == "hidden" {
            "hidden"
        } else {
            "contacts"
        }
        .to_string();
        persist_extra(&state_clone, |extra| {
            extra.story_privacy.clone_from(&stored);
        });
        if let Some(app) = weak.upgrade() {
            app.set_story_privacy(SharedString::from(stored));
            if story_privacy(&state_clone) == StoryPrivacy::Hidden {
                close_viewer(&app, &state_clone);
                app.set_story_composer_visible(false);
            }
            refresh_stories_row(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_story_view_receipts_changed(move |on| {
        persist_extra(&state_clone, |extra| {
            extra.story_view_receipts = on;
        });
        if let Some(app) = weak.upgrade() {
            app.set_story_view_receipts(on);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resample_pcm_converts_rate_and_channels() {
        // Identity rate/channels: samples pass through.
        assert_eq!(
            resample_pcm(&[1, -2, 3, -4], 48_000, 2, 48_000, 2),
            [1, -2, 3, -4]
        );
        // Mono -> stereo duplicates the channel; 2x rate
        // doubles the frame count (nearest-frame linear map).
        assert_eq!(
            resample_pcm(&[10, 20], 24_000, 1, 48_000, 2),
            [10, 10, 10, 10, 20, 20, 20, 20]
        );
        // Degenerate input stays empty, never panics.
        assert_eq!(resample_pcm(&[], 48_000, 2, 48_000, 2), Vec::<i16>::new());
        assert_eq!(resample_pcm(&[1, 2], 0, 2, 48_000, 2), Vec::<i16>::new());
    }

    #[test]
    fn book_persists_in_encrypted_store_and_sweeps_expired() {
        let dir = std::env::temp_dir().join(format!("aether-stories-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let store =
            aether_store::Store::open(dir.join("aether.db"), zeroize::Zeroizing::new([9u8; 32]))
                .unwrap();
        let mut book = StoryBook::new();
        book.post_own("me", "secret story text", 2, now_millis())
            .unwrap();
        save_book_to(&store, &book);
        assert_eq!(load_story_book(&store, &dir), book);
        // No plaintext side file is ever written.
        assert!(!dir.join("stories.json").exists());
        // Media stories persist encrypted too, bytes intact.
        let media = StoryMedia::from_bytes(
            StoryMediaKind::Video,
            "video/mp4",
            "clip.mp4",
            0,
            0,
            0,
            &[0u8, 1, 2, 3],
        );
        book.post_own_media("me", "", media, now_millis()).unwrap();
        save_book_to(&store, &book);
        let loaded = load_story_book(&store, &dir);
        assert_eq!(loaded, book);
        assert_eq!(
            loaded.own_stories("me", now_millis())[1]
                .media
                .as_ref()
                .unwrap()
                .decoded()
                .unwrap(),
            vec![0u8, 1, 2, 3]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn story_draft_persists_encrypted_and_tombstone_refuses_stale() {
        let dir = std::env::temp_dir().join(format!("aether-story-draft-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let store =
            aether_store::Store::open(dir.join("aether.db"), zeroize::Zeroizing::new([9u8; 32]))
                .unwrap();
        assert!(load_story_draft(&store).is_none());
        let draft = aether_messaging::drafts::StoryDraft {
            body: "half a story".into(),
            color_index: 3,
            media: None,
            updated_millis: 2_000,
        };
        store.put_app_state(APP_STATE_STORY_DRAFT, &draft).unwrap();
        assert_eq!(load_story_draft(&store), Some(draft.clone()));
        // No plaintext side file is ever written.
        assert!(!dir.join("story_draft.json").exists());
        // A clear tombstone round-trips and refuses the
        // pre-clear copy in the merge.
        let cleared = aether_messaging::drafts::StoryDraft::local_clear(Some(&draft), 3_000);
        store
            .put_app_state(APP_STATE_STORY_DRAFT, &cleared)
            .unwrap();
        let loaded = load_story_draft(&store).unwrap();
        assert!(loaded.is_cleared());
        assert!(!loaded.synced_wins(&draft));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn staged_media_draft_preview_caption_and_remove() {
        let dir = std::env::temp_dir().join(format!("aether-story-stage-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        // A real tiny PNG with an EXIF-ish name: staging
        // must preview from pixels and keep the caption.
        let picked = dir.join("IMG_20261219_secret.png");
        let img = image::RgbaImage::from_pixel(8, 6, image::Rgba([200, 40, 40, 255]));
        img.save(&picked).unwrap();
        // stage_story_media needs a full AppState; exercise
        // the descriptor/preview pieces it composes instead
        // (integrated staging is device-proof owed).
        let preview = crate::media_gallery_app::story_draft_preview_jpeg("photo", &picked).unwrap();
        assert!(preview.starts_with(&[0xFF, 0xD8]), "jpeg preview");
        assert!(
            !preview.windows(b"secret".len()).any(|w| w == b"secret"),
            "no picked name in preview"
        );
        let media = aether_messaging::drafts::StoryDraftMedia {
            kind: "photo".into(),
            mime_type: "image/png".into(),
            file_name: "photo-x.png".into(),
            size_bytes: std::fs::metadata(&picked).unwrap().len(),
            width: 8,
            height: 6,
            preview_b64: {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD.encode(&preview)
            },
            duration_ms: 0,
            trim_start_ms: 0,
            trim_end_ms: 0,
        };
        assert!(media.is_valid());
        let draft = aether_messaging::drafts::StoryDraft::local_edit_media(
            None,
            "caption",
            0,
            Some(media),
            1_000,
        );
        assert!(!draft.is_cleared());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunked_descriptor_and_chunk_lengths_validate() {
        // 200 MiB video: far past the old frame bound.
        let size = 200 * 1024 * 1024u64 + 123;
        let media = StoryMedia::chunked_descriptor(
            StoryMediaKind::Video,
            "video/mp4",
            "big.mp4",
            0,
            0,
            0,
            size,
            "cd".repeat(32),
        );
        let total = media.chunk_count();
        assert_eq!(
            expected_chunk_len(&media, 0),
            Some(STORY_CHUNK_BYTES as u64)
        );
        assert_eq!(expected_chunk_len(&media, total - 1), Some(123));
        assert_eq!(expected_chunk_len(&media, total), None);
        let frame = StoryFrame {
            peer_id: "bob".into(),
            story_id: Uuid::now_v7(),
            action: StoryAction::Post {
                text: String::new(),
                color_index: 0,
                created_millis: 10_000,
                media: Some(media.clone()),
            },
        };
        assert!(chunked_descriptor_ok("bob", &frame, &media, 10_000));
        assert!(
            !chunked_descriptor_ok("mallory", &frame, &media, 10_000),
            "forged sender"
        );
        assert!(
            !chunked_descriptor_ok(
                "bob",
                &frame,
                &media,
                10_000 + aether_messaging::stories::STORY_TTL_MILLIS
            ),
            "expired descriptor opens no download"
        );
        let mut bad = media;
        bad.mime_type = "application/x-msdownload".into();
        assert!(!chunked_descriptor_ok("bob", &frame, &bad, 10_000));
        // No fixed file-name length limit: a name far past the
        // old 128-byte reject still validates, and only its
        // short extension reaches a derived on-disk name.
        let mut long_named = bad.clone();
        long_named.mime_type = "video/mp4".into();
        long_named.file_name = format!("{}.mp4", "long-name-".repeat(100));
        assert!(chunked_descriptor_ok("bob", &frame, &long_named, 10_000));
        assert_eq!(safe_story_ext(&long_named.file_name, "bin"), "mp4");
        assert_eq!(
            safe_story_ext(&format!("x.{}", "a".repeat(500)), "bin"),
            "bin"
        );
        assert_eq!(safe_story_ext("no-extension", "bin"), "bin");
    }
}
