//! Shared-media gallery: Signal-style "All media" per chat.
//!
//! Opened from the chat header ⋯ menu or the profile overlay.
//! Four tabs: Media (photos / videos / GIFs in a 3-column
//! grid, newest first, grouped by month), Links (URLs shared
//! in text messages), Docs (documents/files) and Audio
//! (voice notes) — Signal's All-media tabs with docs and
//! audio split out instead of one mixed Files list. Everything comes from the encrypted store
//! for the open conversation only — nothing is fetched, and
//! media that has not downloaded yet shows as an honest
//! placeholder tile instead of a fake thumbnail. Tapping a
//! downloaded tile opens the existing full-screen media
//! viewer on top of the gallery; closing it returns here.
//! The media grid paginates ([`PAGE_TILES`] per page, "Show
//! more" appends) instead of capping: all media is reachable.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use slint::{
    ComponentHandle, Image, Model as _, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString,
    VecModel, Weak,
};

use crate::{
    AppState, AppWindow, GalleryFileItem, GalleryLinkItem, GalleryRow, GalleryTile, MONTH_NAMES,
    civil_date, conversation_record, copy_text_to_clipboard, day_number, display_name_for,
    format_file_size, format_time, is_bn, now_millis, tr,
};

/// Media tiles rendered (and thumbnails decoded) per page.
/// This is pagination, not a cap: every tile in the chat is
/// reachable — "Show more" appends the next page — while
/// opening a chat with years of media stays instant and
/// thumbnail decoding stays bounded to what is on screen.
/// The status line always says how many of how many show.
const PAGE_TILES: usize = 240;
/// Decoded-thumbnail cache bound (entries). A cache, not a
/// user cap: evicted thumbnails simply re-decode on demand.
/// At most 256x256x4 bytes per entry, so the cache pins at
/// most ~60 MiB worst-case and usually far less.
const THUMB_CACHE_TILES: usize = 240;
/// Thumbnail edge in pixels: grid tiles are ~120px on a phone,
/// 256 keeps them crisp on hidpi without decoding full photos
/// into memory for every tile.
const THUMB_EDGE: u32 = 256;

const MONTH_NAMES_BN: [&str; 12] = [
    "জানুয়ারি",
    "ফেব্রুয়ারি",
    "মার্চ",
    "এপ্রিল",
    "মে",
    "জুন",
    "জুলাই",
    "আগস্ট",
    "সেপ্টেম্বর",
    "অক্টোবর",
    "নভেম্বর",
    "ডিসেম্বর",
];

/// Which gallery tab a message belongs to, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tab {
    Media,
    Docs,
    Audio,
}

fn tab_for_kind(kind: &str) -> Option<Tab> {
    match kind {
        // Stickers are excluded, as in Signal's All media.
        "image" | "video" | "gif" | "video_note" => Some(Tab::Media),
        "file" => Some(Tab::Docs),
        "voice" => Some(Tab::Audio),
        _ => None,
    }
}

/// Extract http(s) / www. links from a message body. Trailing
/// sentence punctuation and unmatched closing brackets are
/// trimmed, as chat clients do.
fn extract_links(body: &str) -> Vec<String> {
    let mut links = Vec::new();
    for token in body.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        let start = ["https://", "http://", "www."]
            .iter()
            .filter_map(|prefix| lower.find(prefix))
            .min();
        let Some(start) = start else { continue };
        let mut link = &token[start..];
        while let Some(last) = link.chars().last() {
            let trim = matches!(last, '.' | ',' | ';' | ':' | '!' | '?' | '"' | '\'')
                || (last == ')' && !link.contains('('))
                || (last == ']' && !link.contains('['))
                || (last == '}' && !link.contains('{'));
            if !trim {
                break;
            }
            link = &link[..link.len() - last.len_utf8()];
        }
        // A bare scheme / "www." with no host is not a link.
        let host = link
            .split("://")
            .nth(1)
            .unwrap_or(link)
            .trim_start_matches("www.");
        if host.contains('.') && !host.starts_with('.') {
            links.push(link.to_string());
        }
    }
    links
}

/// "December 2026" / "ডিসেম্বর ২০২৬"-style month header label
/// (digits stay ASCII, matching the date separators).
fn month_label(sent_millis: u64, bn: bool) -> String {
    let (year, month, _day) = civil_date(day_number(sent_millis));
    let name = if bn {
        MONTH_NAMES_BN[(month - 1) as usize]
    } else {
        MONTH_NAMES[(month - 1) as usize]
    };
    format!("{name} {year}")
}

/// Decoded thumbnail pixels. `slint::Image` is not `Send`, so
/// decoding happens on a worker thread into this plain buffer
/// and the UI thread wraps it into an `Image` on arrival.
#[derive(Clone)]
struct ThumbPixels {
    rgba: Vec<u8>,
    width: u32,
    height: u32,
}

impl ThumbPixels {
    fn to_image(&self) -> Image {
        let buffer =
            SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&self.rgba, self.width, self.height);
        Image::from_rgba8(buffer)
    }
}

/// Downscale an RGBA frame to the thumbnail edge, preserving
/// aspect. Already-small frames pass through unchanged.
fn downscale(rgba: Vec<u8>, width: u32, height: u32) -> Option<ThumbPixels> {
    if width == 0 || height == 0 || rgba.len() != (width as usize) * (height as usize) * 4 {
        return None;
    }
    if width <= THUMB_EDGE && height <= THUMB_EDGE {
        return Some(ThumbPixels {
            rgba,
            width,
            height,
        });
    }
    let frame = image::RgbaImage::from_raw(width, height, rgba)?;
    let thumb = image::DynamicImage::ImageRgba8(frame)
        .thumbnail(THUMB_EDGE, THUMB_EDGE)
        .to_rgba8();
    let (width, height) = thumb.dimensions();
    Some(ThumbPixels {
        rgba: thumb.into_raw(),
        width,
        height,
    })
}

/// Photo/GIF thumbnail pixels, EXIF orientation applied.
fn photo_thumbnail(path: &Path) -> Option<ThumbPixels> {
    // Bounded read + decode: a huge/hostile file in the
    // gallery must be a placeholder tile, not an OOM crash
    // on reopen (the worker decodes every tile).
    if std::fs::metadata(path).is_ok_and(|meta| meta.len() > 128 * 1024 * 1024) {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let _permit = crate::acquire_image_decode_permit(&bytes);
    let decoded = crate::decode_image_bounded(&bytes)?;
    let thumb = decoded.thumbnail(THUMB_EDGE, THUMB_EDGE).into_rgba8();
    let (width, height) = thumb.dimensions();
    if width == 0 || height == 0 {
        return None;
    }
    let orientation = aether_media::exif_orientation(&bytes).unwrap_or(1);
    let (rgba, width, height) =
        aether_media::apply_orientation_rgba_owned(thumb.into_raw(), width, height, orientation);
    Some(ThumbPixels {
        rgba,
        width,
        height,
    })
}

/// First-frame thumbnail of a video note (VP8 keyframe).
fn video_note_thumbnail(path: &Path) -> Option<ThumbPixels> {
    if std::fs::metadata(path).is_ok_and(|meta| meta.len() > 128 * 1024 * 1024) {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let mut player = aether_media::VideoNotePlayer::from_bytes(&bytes).ok()?;
    let frame = player.decode_next().ok().flatten()?;
    let rgba = if frame.format == "RGBA" {
        frame
    } else if frame.format == "I420" {
        aether_media::i420_to_rgba_frame(&frame)?
    } else {
        return None;
    };
    downscale(rgba.data, rgba.width, rgba.height)
}

/// First-frame thumbnail of a regular video. Android decodes
/// the first frame with the in-process extractor/codec player
/// (rotation metadata applied); desktop has no container
/// decoder yet, so the tile honestly keeps its placeholder
/// there instead of showing a fake frame.
#[cfg(target_os = "android")]
fn video_thumbnail(path: &Path) -> Option<ThumbPixels> {
    use aether_media::android_player::{AndroidPlayer, PlayerEvent};
    let mut player = AndroidPlayer::open(path).ok()?;
    let rotation = player.info().rotation_degrees;
    // Skip audio events until the first video frame; the cap
    // keeps a pathological clip from spinning the worker.
    for _ in 0..512 {
        match player.next_event() {
            PlayerEvent::Video {
                rgba,
                width,
                height,
                ..
            } => {
                let (rgba, width, height) =
                    aether_media::rotate_rgba_degrees(&rgba, width, height, rotation);
                return downscale(rgba, width, height);
            }
            PlayerEvent::Audio { .. } => {}
            PlayerEvent::Ended => return None,
        }
    }
    None
}

#[cfg(not(target_os = "android"))]
fn video_thumbnail(_path: &Path) -> Option<ThumbPixels> {
    None
}

/// Decode one tile's thumbnail on the worker thread. `None`
/// when missing/undecodable — placeholder, never fake.
fn decode_thumbnail(kind: &str, path: &Path) -> Option<ThumbPixels> {
    match kind {
        "image" | "gif" => photo_thumbnail(path),
        "video_note" => video_note_thumbnail(path),
        "video" => video_thumbnail(path),
        _ => None,
    }
}

/// JPEG preview bytes for a staged story-media draft:
/// the same first-frame/photo thumbnail the gallery
/// decodes, re-encoded from pixels so no EXIF/GPS or
/// container metadata can ride along. `None` when no
/// frame decodes (desktop video) — the draft then shows
/// an honest placeholder instead of a fake preview.
/// Runs on a worker thread (decode blocks).
pub(crate) fn story_draft_preview_jpeg(kind: &str, path: &Path) -> Option<Vec<u8>> {
    preview_jpeg(
        match kind {
            "photo" => "image",
            "video" => "video",
            _ => return None,
        },
        path,
    )
}

/// JPEG preview bytes for the immediate media caption
/// sheet: photo/GIF thumbnail or video first frame,
/// re-encoded from pixels exactly like the story draft
/// preview. `None` for audio/files/desktop video — the
/// sheet shows its honest placeholder.
pub(crate) fn media_caption_preview_jpeg(kind: &str, path: &Path) -> Option<Vec<u8>> {
    preview_jpeg(
        match kind {
            "image" | "gif" | "video" => kind,
            _ => return None,
        },
        path,
    )
}

fn preview_jpeg(kind: &str, path: &Path) -> Option<Vec<u8>> {
    let thumb = decode_thumbnail(kind, path)?;
    let frame = image::RgbaImage::from_raw(thumb.width, thumb.height, thumb.rgba)?;
    let mut out = Vec::new();
    image::DynamicImage::ImageRgba8(frame)
        .to_rgb8()
        .write_to(
            &mut std::io::Cursor::new(&mut out),
            image::ImageFormat::Jpeg,
        )
        .ok()?;
    Some(out)
}

/// Thumbnail cache by media id, so reopening the gallery (or
/// returning from the viewer) does not re-decode. Bounded:
/// cleared wholesale when full, tiles re-decode on demand.
fn thumb_cache() -> &'static Mutex<HashMap<String, ThumbPixels>> {
    static CACHE: OnceLock<Mutex<HashMap<String, ThumbPixels>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Gallery generation: bumped on every open/close so a stale
/// worker stops decoding and never paints into a newer (or
/// closed) gallery.
static GALLERY_GENERATION: AtomicU64 = AtomicU64::new(0);

struct ThumbJob {
    message_id: String,
    media_id: String,
    kind: String,
    path: PathBuf,
}

/// Paint one decoded thumbnail into its tile in place.
fn paint_thumbnail(app: &AppWindow, message_id: &str, pixels: &ThumbPixels) {
    let rows = app.get_gallery_rows();
    for row_index in 0..rows.row_count() {
        let Some(row) = rows.row_data(row_index) else {
            continue;
        };
        for tile_index in 0..row.tiles.row_count() {
            let Some(mut tile) = row.tiles.row_data(tile_index) else {
                continue;
            };
            if tile.message_id.as_str() == message_id {
                tile.image = pixels.to_image();
                tile.has_image = true;
                row.tiles.set_row_data(tile_index, tile);
                return;
            }
        }
    }
}

/// Decode tile thumbnails newest-first on one worker thread,
/// painting each into the grid as it lands. The gallery is
/// already visible with honest placeholders; the UI thread
/// never blocks on a decode.
fn spawn_thumbnail_worker(weak: Weak<AppWindow>, generation: u64, jobs: Vec<ThumbJob>) {
    if jobs.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        for job in jobs {
            if GALLERY_GENERATION.load(Ordering::SeqCst) != generation {
                return;
            }
            let cached = thumb_cache()
                .lock()
                .ok()
                .and_then(|cache| cache.get(&job.media_id).cloned());
            let pixels = if let Some(pixels) = cached {
                Some(pixels)
            } else {
                let decoded = decode_thumbnail(&job.kind, &job.path);
                if let Some(pixels) = &decoded
                    && let Ok(mut cache) = thumb_cache().lock()
                {
                    if cache.len() >= THUMB_CACHE_TILES {
                        cache.clear();
                    }
                    cache.insert(job.media_id.clone(), pixels.clone());
                }
                decoded
            };
            let Some(pixels) = pixels else { continue };
            let message_id = job.message_id;
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if GALLERY_GENERATION.load(Ordering::SeqCst) != generation {
                    return;
                }
                if let Some(app) = weak.upgrade() {
                    paint_thumbnail(&app, &message_id, &pixels);
                }
            });
        }
    });
}

/// One media tile's plain metadata (no `slint::Image`, so the
/// full list can wait in a static while pages render).
#[derive(Clone)]
struct TileMeta {
    month: String,
    message_id: String,
    kind: String,
    downloaded: bool,
    label: String,
    media_id: Option<String>,
    path: Option<PathBuf>,
}

/// Pagination state for the open gallery: every media tile in
/// the chat (newest first), how many are rendered so far, the
/// last month header emitted (so a page boundary inside one
/// month does not repeat it), and the thumbnail-worker
/// generation pages share.
#[derive(Default)]
struct GalleryPages {
    tiles: Vec<TileMeta>,
    shown: usize,
    last_month: String,
    bn: bool,
    generation: u64,
}

fn gallery_pages() -> &'static Mutex<GalleryPages> {
    static PAGES: OnceLock<Mutex<GalleryPages>> = OnceLock::new();
    PAGES.get_or_init(|| Mutex::new(GalleryPages::default()))
}

/// Render the next page of tiles and append its rows to the
/// grid (or replace the grid when `replace`, on open).
/// Cached thumbnails paint instantly; the rest decode on the
/// worker thread and paint in as they land.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn append_page(app: &AppWindow, replace: bool) {
    let (page, shown, total, bn, generation, last_month) = {
        let Ok(mut pages) = gallery_pages().lock() else {
            return;
        };
        let end = (pages.shown + PAGE_TILES).min(pages.tiles.len());
        let page: Vec<TileMeta> = pages.tiles[pages.shown..end].to_vec();
        pages.shown = end;
        (
            page,
            pages.shown,
            pages.tiles.len(),
            pages.bn,
            pages.generation,
            pages.last_month.clone(),
        )
    };
    let mut thumb_jobs: Vec<ThumbJob> = Vec::new();
    let mut tiles: Vec<(String, GalleryTile)> = Vec::new();
    for meta in &page {
        let cached = if meta.downloaded {
            meta.media_id.as_deref().and_then(|id| {
                thumb_cache()
                    .lock()
                    .ok()
                    .and_then(|cache| cache.get(id).cloned())
            })
        } else {
            None
        };
        if meta.downloaded
            && cached.is_none()
            && let (Some(media_id), Some(path)) = (&meta.media_id, &meta.path)
        {
            thumb_jobs.push(ThumbJob {
                message_id: meta.message_id.clone(),
                media_id: media_id.clone(),
                kind: meta.kind.clone(),
                path: path.clone(),
            });
        }
        let (image, has_image) = cached.map_or((Image::default(), false), |pixels| {
            (pixels.to_image(), true)
        });
        tiles.push((
            meta.month.clone(),
            GalleryTile {
                message_id: SharedString::from(meta.message_id.clone()),
                kind: SharedString::from(meta.kind.clone()),
                image,
                has_image,
                downloaded: meta.downloaded,
                label: SharedString::from(meta.label.clone()),
            },
        ));
    }
    // Chunk tiles into month-headed rows of three (Signal
    // grid), continuing the previous page's month.
    let mut rows: Vec<GalleryRow> = Vec::new();
    let mut current_month = last_month;
    let mut chunk: Vec<GalleryTile> = Vec::new();
    for (month, tile) in tiles {
        if month != current_month {
            if !chunk.is_empty() {
                rows.push(GalleryRow {
                    header: SharedString::from(""),
                    tiles: ModelRc::new(VecModel::from(std::mem::take(&mut chunk))),
                });
            }
            current_month.clone_from(&month);
            rows.push(GalleryRow {
                header: SharedString::from(month),
                tiles: ModelRc::new(VecModel::from(Vec::<GalleryTile>::new())),
            });
        }
        chunk.push(tile);
        if chunk.len() == 3 {
            rows.push(GalleryRow {
                header: SharedString::from(""),
                tiles: ModelRc::new(VecModel::from(std::mem::take(&mut chunk))),
            });
        }
    }
    if !chunk.is_empty() {
        rows.push(GalleryRow {
            header: SharedString::from(""),
            tiles: ModelRc::new(VecModel::from(chunk)),
        });
    }
    if let Ok(mut pages) = gallery_pages().lock() {
        pages.last_month = current_month;
    }
    if replace {
        app.set_gallery_rows(ModelRc::new(VecModel::from(rows)));
    } else {
        // Append to the rows already on screen (their painted
        // thumbnails ride along in the clone).
        let existing = app.get_gallery_rows();
        let mut all: Vec<GalleryRow> = (0..existing.row_count())
            .filter_map(|index| existing.row_data(index))
            .collect();
        all.extend(rows);
        app.set_gallery_rows(ModelRc::new(VecModel::from(all)));
    }
    app.set_gallery_has_more(shown < total);
    app.set_gallery_status(SharedString::from(if total > PAGE_TILES {
        if bn {
            format!("{shown}টি দেখানো হচ্ছে · মোট {total}টি")
        } else {
            format!("Showing {shown} of {total}")
        }
    } else {
        String::new()
    }));
    spawn_thumbnail_worker(app.as_weak(), generation, thumb_jobs);
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn open(app: &AppWindow, state: &Arc<AppState>) {
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        return;
    };
    let bn = is_bn(state);
    let title =
        conversation_record(state, conversation_id).map_or_else(String::new, |record| record.title);
    let mut messages = state
        .store
        .list_messages_for(&conversation_id.to_string())
        .unwrap_or_default();
    // Newest first, like Signal. Deleted-for-everyone and
    // expired disappearing messages never appear.
    let now = now_millis();
    messages.retain(|message| {
        message.kind != "deleted"
            && message.body != aether_messaging::delete::DELETED_PLACEHOLDER
            && message.expires_at_millis.is_none_or(|expiry| expiry > now)
            // View-once media never appears in All media.
            && !crate::view_once_app::suppress_thumbnail(state, &message.id)
    });
    messages.sort_by_key(|message| std::cmp::Reverse(message.sent_millis));

    // Every media tile in the chat, uncapped: pagination
    // renders them a page at a time (see `append_page`).
    let mut tiles: Vec<TileMeta> = Vec::new();
    let mut file_items: Vec<GalleryFileItem> = Vec::new();
    let mut audio_items: Vec<GalleryFileItem> = Vec::new();
    let mut links: Vec<GalleryLinkItem> = Vec::new();
    for message in &messages {
        for link in extract_links(&message.body) {
            links.push(GalleryLinkItem {
                url: SharedString::from(link),
                detail: SharedString::from(format!(
                    "{} · {} {}",
                    display_name_for(state, &message.sender_id),
                    month_label(message.sent_millis, bn),
                    format_time(message.sent_millis)
                )),
            });
        }
        let Some(tab) = tab_for_kind(&message.kind) else {
            continue;
        };
        let media = message
            .media_id
            .as_deref()
            .and_then(|id| state.store.get_media(id).ok().flatten());
        let downloaded = media
            .as_ref()
            .and_then(|record| record.local_path.as_deref())
            .is_some_and(|path| Path::new(path).exists());
        match tab {
            Tab::Media => {
                tiles.push(TileMeta {
                    month: month_label(message.sent_millis, bn),
                    message_id: message.id.clone(),
                    kind: message.kind.clone(),
                    downloaded,
                    label: media
                        .as_ref()
                        .map_or_else(String::new, |r| format_file_size(r.size_bytes)),
                    media_id: message.media_id.clone(),
                    path: media
                        .as_ref()
                        .and_then(|record| record.local_path.clone())
                        .map(PathBuf::from),
                });
            }
            Tab::Docs | Tab::Audio => {
                let name = media
                    .as_ref()
                    .and_then(|record| record.file_name.clone())
                    .unwrap_or_else(|| {
                        if message.kind == "voice" {
                            tr(state, "Voice note", "ভয়েস নোট").to_string()
                        } else {
                            tr(state, "File", "ফাইল").to_string()
                        }
                    });
                let item = GalleryFileItem {
                    message_id: SharedString::from(message.id.clone()),
                    name: SharedString::from(name),
                    detail: SharedString::from(format!(
                        "{} · {} · {}",
                        media
                            .as_ref()
                            .map_or_else(String::new, |r| format_file_size(r.size_bytes)),
                        display_name_for(state, &message.sender_id),
                        month_label(message.sent_millis, bn)
                    )),
                    icon: SharedString::from(if message.kind == "voice" {
                        "mic"
                    } else {
                        "file"
                    }),
                    downloaded,
                };
                if tab == Tab::Audio {
                    audio_items.push(item);
                } else {
                    file_items.push(item);
                }
            }
        }
    }

    let media_total = tiles.len();
    let generation = GALLERY_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    if let Ok(mut pages) = gallery_pages().lock() {
        *pages = GalleryPages {
            tiles,
            shown: 0,
            last_month: String::new(),
            bn,
            generation,
        };
    }
    app.set_gallery_title(SharedString::from(title));
    app.set_gallery_media_count(i32::try_from(media_total).unwrap_or(i32::MAX));
    app.set_gallery_files_count(i32::try_from(file_items.len()).unwrap_or(i32::MAX));
    app.set_gallery_audio_count(i32::try_from(audio_items.len()).unwrap_or(i32::MAX));
    app.set_gallery_links_count(i32::try_from(links.len()).unwrap_or(i32::MAX));
    app.set_gallery_files(ModelRc::new(VecModel::from(file_items)));
    app.set_gallery_audio(ModelRc::new(VecModel::from(audio_items)));
    app.set_gallery_links(ModelRc::new(VecModel::from(links)));
    app.set_gallery_tab(SharedString::from("media"));
    app.set_gallery_visible(true);
    append_page(app, true);
}

/// Wire the shared-media gallery callbacks.
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_open_media_gallery(move || {
        if let Some(app) = weak.upgrade() {
            open(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    app.on_gallery_load_more(move || {
        if let Some(app) = weak.upgrade() {
            append_page(&app, false);
        }
    });

    let weak = app.as_weak();
    app.on_close_media_gallery(move || {
        // Stop the thumbnail worker painting into a closed
        // gallery; cached pixels survive for the next open.
        GALLERY_GENERATION.fetch_add(1, Ordering::SeqCst);
        if let Some(app) = weak.upgrade() {
            app.set_gallery_visible(false);
        }
    });

    // No URL opener exists yet; tapping a link copies it (the
    // status line says so) rather than pretending to open it.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_gallery_copy_link(move |url| {
        if let Some(app) = weak.upgrade() {
            let copied = copy_text_to_clipboard(url.as_str());
            app.set_gallery_status(SharedString::from(if copied {
                tr(&state_clone, "Link copied.", "লিংক কপি হয়েছে।")
            } else {
                tr(
                    &state_clone,
                    "Could not copy the link on this device.",
                    "এই ডিভাইসে লিংক কপি করা যায়নি।",
                )
            }));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{Tab, decode_thumbnail, downscale, extract_links, tab_for_kind};
    use std::path::Path;

    #[test]
    fn downscale_caps_edge_and_rejects_malformed() {
        let big = vec![7u8; 512 * 256 * 4];
        let thumb = downscale(big, 512, 256).expect("valid frame");
        assert_eq!((thumb.width, thumb.height), (256, 128));
        assert_eq!(thumb.rgba.len(), 256 * 128 * 4);
        let small = downscale(vec![1u8; 4 * 4 * 4], 4, 4).expect("small frame");
        assert_eq!((small.width, small.height), (4, 4));
        assert!(downscale(vec![0u8; 10], 4, 4).is_none());
        assert!(downscale(Vec::new(), 0, 0).is_none());
    }

    #[test]
    fn decode_thumbnail_missing_file_is_placeholder() {
        for kind in ["image", "gif", "video", "video_note", "file"] {
            assert!(decode_thumbnail(kind, Path::new("/nonexistent/aether-thumb")).is_none());
        }
    }

    #[test]
    fn kinds_map_to_signal_tabs() {
        assert_eq!(tab_for_kind("image"), Some(Tab::Media));
        assert_eq!(tab_for_kind("video"), Some(Tab::Media));
        assert_eq!(tab_for_kind("gif"), Some(Tab::Media));
        assert_eq!(tab_for_kind("video_note"), Some(Tab::Media));
        assert_eq!(tab_for_kind("file"), Some(Tab::Docs));
        assert_eq!(tab_for_kind("voice"), Some(Tab::Audio));
        assert_eq!(tab_for_kind("sticker"), None);
        assert_eq!(tab_for_kind("text"), None);
        assert_eq!(tab_for_kind("poll"), None);
    }

    #[test]
    fn links_extract_and_trim_punctuation() {
        assert_eq!(
            extract_links("see https://example.com/a_(b), and www.test.org/x."),
            vec![
                "https://example.com/a_(b)".to_string(),
                "www.test.org/x".to_string()
            ]
        );
        assert_eq!(
            extract_links("(https://example.com/page)"),
            vec!["https://example.com/page".to_string()]
        );
        assert_eq!(
            extract_links("no links here, just www. and https://").len(),
            0
        );
        assert_eq!(extract_links("plain text").len(), 0);
    }
}
