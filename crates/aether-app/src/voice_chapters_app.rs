//! Voice-note waveform chapters (innovation, core + UI).
//!
//! Long voice notes are hard to navigate: Signal/Telegram give
//! a waveform and nothing else, so finding "the part about the
//! address" means scrubbing blind. Here the note's own pauses
//! become tappable chapters (`aether_media::voice_chapters`):
//! tap `2 · 0:42` and playback starts at that speech span.
//!
//! Where the waveform comes from, honestly:
//! - Own recordings already measure 100 ms peaks while
//!   recording; they are now stored in the **encrypted** store
//!   (the old plaintext JSON sidecar is imported once and
//!   deleted).
//! - Received notes carry no waveform on the wire. This device
//!   derives one locally by decoding the Opus packets (or WAV
//!   PCM) it already holds — background thread, cached in the
//!   encrypted store, nothing leaves the device.
//! - Formats the in-app player cannot decode get no chapters,
//!   never invented ones.
//!
//! This is not transcription and never claims to be: no speech
//! model is bundled, chapter labels are times only, and the
//! bubble note says so in EN+BN. The pause boundaries double
//! as recogniser-ready segments
//! (`aether_media::transcription_segments`) for a future
//! on-device model; until one ships with a licence and size
//! the app can honestly carry, boundaries are the feature.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};

use crate::{AppState, AppWindow, MessageItem, VoiceChapterItem, is_bn};

const APP_STATE_KEY: &str = "voice_waveform_chapters_v1";
/// Display bars across the bubble, whatever the note length:
/// max-pooled, so loud moments survive downsampling.
const DISPLAY_BARS: usize = 56;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StoredChapter {
    start_millis: u64,
    end_millis: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Entry {
    /// 100 ms peaks, one byte each. Empty = analysed and
    /// unsupported / no speech structure (never retried).
    peaks: Vec<u8>,
    chapters: Vec<StoredChapter>,
}

type CacheKey = (PathBuf, String);

fn cache() -> &'static Mutex<HashMap<CacheKey, Entry>> {
    static CACHE: OnceLock<Mutex<HashMap<CacheKey, Entry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn loaded_dirs() -> &'static Mutex<HashSet<PathBuf>> {
    static LOADED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    LOADED.get_or_init(|| Mutex::new(HashSet::new()))
}

fn inflight() -> &'static Mutex<HashSet<CacheKey>> {
    static INFLIGHT: OnceLock<Mutex<HashSet<CacheKey>>> = OnceLock::new();
    INFLIGHT.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Legacy sidecars are only ever read, never written, by this
/// build — a miss cannot turn into a hit later in the process,
/// so remember misses instead of re-reading the filesystem on
/// every row build / 1 s patch tick for uncached media.
fn sidecar_misses() -> &'static Mutex<HashSet<CacheKey>> {
    static MISSES: OnceLock<Mutex<HashSet<CacheKey>>> = OnceLock::new();
    MISSES.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Negative cache for voice rows whose chapters cannot settle
/// yet (message/media record missing, media not downloaded).
/// Without it the 1 s patch tick re-ran an encrypted-store
/// `get_message` + sidecar read + `get_media` per unready row
/// every second, forever, on the UI thread. Entries carry the
/// media id once known so a due recheck skips `get_message`.
struct Unready {
    media_id: Option<String>,
    attempts: u32,
    retry_after_millis: u64,
}

fn unready() -> &'static Mutex<HashMap<String, Unready>> {
    static UNREADY: OnceLock<Mutex<HashMap<String, Unready>>> = OnceLock::new();
    UNREADY.get_or_init(|| Mutex::new(HashMap::new()))
}

const UNREADY_BASE_MILLIS: u64 = 5_000;
const UNREADY_MAX_MILLIS: u64 = 60_000;
/// Derivation is running; only recheck for the landed entry.
const INFLIGHT_RECHECK_MILLIS: u64 = 2_000;
const UNREADY_CAP: usize = 1024;

fn unready_backoff_millis(attempts: u32) -> u64 {
    UNREADY_BASE_MILLIS
        .saturating_mul(1u64 << attempts.min(4))
        .min(UNREADY_MAX_MILLIS)
}

#[derive(Debug, PartialEq, Eq)]
enum UnreadyGate {
    Skip,
    Due(Option<String>),
}

/// `Skip` = still inside the negative-cache window, skip the
/// row. `Due(media_id)` = due (or never noted); `media_id` is
/// the id learned on an earlier attempt, if any.
fn unready_gate(message_id: &str, now_millis: u64) -> UnreadyGate {
    let Ok(guard) = unready().lock() else {
        return UnreadyGate::Skip;
    };
    match guard.get(message_id) {
        Some(entry) if now_millis < entry.retry_after_millis => UnreadyGate::Skip,
        Some(entry) => UnreadyGate::Due(entry.media_id.clone()),
        None => UnreadyGate::Due(None),
    }
}

/// Record an unavailable row with exponential backoff
/// (5 s → 60 s cap). A landed download is therefore picked up
/// within a minute, while a never-arriving one costs one store
/// probe per minute instead of one per second.
fn note_unready(message_id: &str, media_id: Option<String>, now_millis: u64) {
    if let Ok(mut guard) = unready().lock() {
        if guard.len() >= UNREADY_CAP && !guard.contains_key(message_id) {
            guard.retain(|_, entry| entry.retry_after_millis > now_millis);
            if guard.len() >= UNREADY_CAP {
                guard.clear();
            }
        }
        let entry = guard.entry(message_id.to_string()).or_insert(Unready {
            media_id: None,
            attempts: 0,
            retry_after_millis: 0,
        });
        if media_id.is_some() {
            entry.media_id = media_id;
        }
        entry.retry_after_millis =
            now_millis.saturating_add(unready_backoff_millis(entry.attempts));
        entry.attempts = entry.attempts.saturating_add(1);
    }
}

/// Derivation is in flight: recheck soon, without burning a
/// backoff attempt (the media is present, just not analysed).
fn note_inflight(message_id: &str, media_id: String, now_millis: u64) {
    if let Ok(mut guard) = unready().lock() {
        let entry = guard.entry(message_id.to_string()).or_insert(Unready {
            media_id: None,
            attempts: 0,
            retry_after_millis: 0,
        });
        entry.media_id = Some(media_id);
        entry.retry_after_millis = now_millis.saturating_add(INFLIGHT_RECHECK_MILLIS);
    }
}

fn clear_unready(message_id: &str) {
    if let Ok(mut guard) = unready().lock() {
        guard.remove(message_id);
    }
}

/// Load the persisted cache for this data dir once per process.
fn ensure_loaded(state: &AppState) {
    let first = loaded_dirs()
        .lock()
        .is_ok_and(|mut guard| guard.insert(state.data_dir.clone()));
    if !first {
        return;
    }
    if let Ok(Some(map)) = state
        .store
        .get_app_state::<HashMap<String, Entry>>(APP_STATE_KEY)
        && let Ok(mut guard) = cache().lock()
    {
        for (media_id, entry) in map {
            guard
                .entry((state.data_dir.clone(), media_id))
                .or_insert(entry);
        }
    }
}

fn persist(state: &AppState) {
    let map: HashMap<String, Entry> = cache().lock().map_or_default(|guard| {
        guard
            .iter()
            .filter(|((dir, _), _)| dir == &state.data_dir)
            .map(|((_, media_id), entry)| (media_id.clone(), entry.clone()))
            .collect()
    });
    if let Err(error) = state.store.put_app_state(APP_STATE_KEY, &map) {
        tracing::warn!("voice chapter cache persist failed: {error}");
    }
}

fn entry_from_peaks(peaks: Vec<u8>) -> Entry {
    let chapters = aether_media::analyse_waveform(&peaks, aether_media::CHAPTER_BUCKET_MILLIS)
        .into_iter()
        .map(|chapter| StoredChapter {
            start_millis: chapter.start_millis,
            end_millis: chapter.end_millis,
        })
        .collect();
    Entry { peaks, chapters }
}

fn insert_entry(state: &AppState, media_id: &str, entry: Entry) {
    ensure_loaded(state);
    if let Ok(mut guard) = cache().lock() {
        guard.insert((state.data_dir.clone(), media_id.to_string()), entry);
    }
    persist(state);
}

/// Cached entry for a media id, importing (and deleting) the
/// legacy plaintext waveform sidecar on first sight.
fn cached(state: &AppState, media_id: &str) -> Option<Entry> {
    ensure_loaded(state);
    if let Ok(guard) = cache().lock()
        && let Some(entry) = guard.get(&(state.data_dir.clone(), media_id.to_string()))
    {
        return Some(entry.clone());
    }
    let key = (state.data_dir.clone(), media_id.to_string());
    if sidecar_misses()
        .lock()
        .is_ok_and(|guard| guard.contains(&key))
    {
        return None;
    }
    let sidecar = state
        .data_dir
        .join("voice-notes")
        .join(format!("{media_id}.waveform.json"));
    let Some(peaks) = std::fs::read(&sidecar)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Vec<u8>>(&bytes).ok())
        .filter(|peaks| !peaks.is_empty())
    else {
        if let Ok(mut guard) = sidecar_misses().lock() {
            if guard.len() >= 4096 {
                guard.clear();
            }
            guard.insert(key);
        }
        return None;
    };
    let entry = entry_from_peaks(peaks);
    insert_entry(state, media_id, entry.clone());
    // The peaks now live in the encrypted store; the plaintext
    // copy has no reason to stay on disk.
    let _ = std::fs::remove_file(sidecar);
    Some(entry)
}

/// Store the peaks measured while recording an own note, keyed
/// by the media id the send path just created. Replaces the
/// old plaintext sidecar write.
pub(crate) fn store_recorded(
    state: &AppState,
    conversation_id: uuid::Uuid,
    file_name: &str,
    waveform: &[u8],
) {
    if waveform.is_empty() {
        return;
    }
    let Ok(messages) = state.store.list_messages_for(&conversation_id.to_string()) else {
        return;
    };
    let Some(media_id) = messages.iter().rev().find_map(|message| {
        if message.kind == "voice" && message.body.starts_with(file_name) {
            message.media_id.clone()
        } else {
            None
        }
    }) else {
        return;
    };
    insert_entry(state, &media_id, entry_from_peaks(waveform.to_vec()));
}

/// Derive 100 ms peaks from note bytes this device holds:
/// framed Opus (decoded locally) or PCM WAV. Anything else is
/// honestly unsupported (empty peaks).
fn derive_peaks(bytes: &[u8]) -> Vec<u8> {
    if bytes.starts_with(crate::VOICE_MAGIC) {
        let Ok((channels, packets)) = crate::decode_voice_frames(bytes) else {
            return Vec::new();
        };
        let Ok(mut opus) = crate::OpusAudio::with_channels(if channels == 1 {
            opus::Channels::Mono
        } else {
            opus::Channels::Stereo
        }) else {
            return Vec::new();
        };
        // One peak per packet (20 ms), max-pooled to 100 ms.
        let mut frame_peaks = Vec::with_capacity(packets.len());
        for packet in &packets {
            let Ok(pcm) = opus.decode_frame(packet) else {
                return Vec::new();
            };
            let peak = pcm
                .iter()
                .map(|sample| sample.unsigned_abs())
                .max()
                .unwrap_or(0);
            frame_peaks.push(u8::try_from(u32::from(peak) * 255 / 32_768).unwrap_or(u8::MAX));
        }
        return frame_peaks
            .chunks(5)
            .map(|frames| frames.iter().copied().max().unwrap_or(0))
            .collect();
    }
    if bytes.starts_with(b"RIFF") {
        let Ok((samples, rate, channels)) = crate::parse_wav_pcm16(bytes) else {
            return Vec::new();
        };
        let bucket = (usize::try_from(rate).unwrap_or(0) / 10)
            .saturating_mul(usize::from(channels))
            .max(1);
        return samples
            .chunks(bucket)
            .map(|slice| {
                let peak = slice
                    .iter()
                    .map(|sample| sample.unsigned_abs())
                    .max()
                    .unwrap_or(0);
                u8::try_from(u32::from(peak) * 255 / 32_768).unwrap_or(u8::MAX)
            })
            .collect();
    }
    Vec::new()
}

enum ScheduleOutcome {
    /// Cached, already deriving, or derivation just spawned:
    /// the entry will land on its own.
    Pending,
    /// No media record or no downloaded file yet: nothing will
    /// land until the media arrives, so the caller negative-
    /// caches the row instead of re-probing every tick.
    Unavailable,
}

/// Schedule local derivation for one media id if it is not
/// cached or already running. Background thread: decoding a
/// long note never stalls the UI.
fn schedule(state: &Arc<AppState>, media_id: &str) -> ScheduleOutcome {
    if cached(state, media_id).is_some() {
        return ScheduleOutcome::Pending;
    }
    let key = (state.data_dir.clone(), media_id.to_string());
    let claimed = inflight()
        .lock()
        .is_ok_and(|mut guard| guard.insert(key.clone()));
    if !claimed {
        return ScheduleOutcome::Pending;
    }
    let Ok(Some(media)) = state.store.get_media(media_id) else {
        if let Ok(mut guard) = inflight().lock() {
            guard.remove(&key);
        }
        return ScheduleOutcome::Unavailable;
    };
    let Some(path) = media.local_path else {
        if let Ok(mut guard) = inflight().lock() {
            guard.remove(&key);
        }
        return ScheduleOutcome::Unavailable;
    };
    let state = state.clone();
    let media_id = media_id.to_string();
    std::thread::spawn(move || {
        let peaks = std::fs::read(&path).map_or_default(|bytes| derive_peaks(&bytes));
        insert_entry(&state, &media_id, entry_from_peaks(peaks));
        if let Ok(mut guard) = inflight().lock() {
            guard.remove(&key);
        }
    });
    ScheduleOutcome::Pending
}

/// Bubble fields for one voice row: display bars, chapter
/// chips (only when there are at least two — one span needs no
/// navigation), the honesty note, and whether analysis has
/// settled (so the 1 s patch tick stops asking).
pub(crate) fn ui_for(
    state: &AppState,
    media_id: Option<&str>,
) -> (Vec<f32>, Vec<VoiceChapterItem>, String, bool) {
    let Some(media_id) = media_id else {
        return (Vec::new(), Vec::new(), String::new(), true);
    };
    let Some(entry) = cached(state, media_id) else {
        return (Vec::new(), Vec::new(), String::new(), false);
    };
    let bars = aether_media::display_bars(&entry.peaks, DISPLAY_BARS);
    if entry.chapters.len() < 2 {
        return (bars, Vec::new(), String::new(), true);
    }
    let chapters = entry
        .chapters
        .iter()
        .enumerate()
        .map(|(index, chapter)| VoiceChapterItem {
            label: SharedString::from(format!(
                "{} · {}",
                index + 1,
                aether_media::chapter_time_label(chapter.start_millis)
            )),
            start_seconds: i32::try_from(chapter.start_millis / 1000).unwrap_or(i32::MAX),
        })
        .collect();
    let note = if is_bn(state) {
        "অধ্যায়গুলো এই ডিভাইসে বিরতি থেকে বানানো — লেখা (ট্রান্সক্রিপ্ট) নয়"
    } else {
        "Chapters from pauses on this device — not a transcript"
    };
    (bars, chapters, note.to_string(), true)
}

/// Last full scan that found no unready voice row, keyed by
/// (row count, first id, last id). Message kinds are immutable
/// and new rows append/prepend, so an unchanged signature
/// cannot have gained an unready voice row; skip re-cloning
/// every row each second in chats with no pending voice notes.
fn settled_scan() -> &'static Mutex<Option<(usize, String, String)>> {
    static SETTLED: OnceLock<Mutex<Option<(usize, String, String)>>> = OnceLock::new();
    SETTLED.get_or_init(|| Mutex::new(None))
}

/// One-second tick while a conversation is open: schedule
/// derivation for voice rows that lack it and patch rows whose
/// chapters have landed, in place. Unready rows are negative-
/// cached with backoff (see `note_unready`), and a settled
/// scan is not repeated while the row signature is unchanged.
fn patch(app: &AppWindow, state: &Arc<AppState>) {
    let model = app.get_messages();
    let row_count = model.row_count();
    if row_count == 0 {
        return;
    }
    let signature = (
        row_count,
        model.row_data(0).map_or_default(|item| item.id.to_string()),
        model
            .row_data(row_count - 1)
            .map_or_default(|item| item.id.to_string()),
    );
    if settled_scan()
        .lock()
        .is_ok_and(|guard| guard.as_ref() == Some(&signature))
    {
        return;
    }
    let now_millis = crate::now_millis();
    let mut had_unready = false;
    for row in 0..row_count {
        let Some(item) = model.row_data(row) else {
            continue;
        };
        if item.kind != "voice" || item.voice_chapters_ready {
            continue;
        }
        had_unready = true;
        let UnreadyGate::Due(known_media_id) = unready_gate(item.id.as_str(), now_millis) else {
            continue;
        };
        let media_id = if let Some(media_id) = known_media_id {
            media_id
        } else {
            let media_id = state
                .store
                .get_message(item.id.as_str())
                .ok()
                .flatten()
                .and_then(|message| message.media_id.clone());
            let Some(media_id) = media_id else {
                note_unready(item.id.as_str(), None, now_millis);
                continue;
            };
            media_id
        };
        if cached(state, &media_id).is_none() {
            match schedule(state, &media_id) {
                ScheduleOutcome::Pending => {
                    note_inflight(item.id.as_str(), media_id, now_millis);
                }
                ScheduleOutcome::Unavailable => {
                    note_unready(item.id.as_str(), Some(media_id), now_millis);
                }
            }
            continue;
        }
        clear_unready(item.id.as_str());
        let (bars, chapters, note, ready) = ui_for(state, Some(&media_id));
        let mut item: MessageItem = item;
        item.voice_waveform = ModelRc::new(VecModel::from(bars));
        item.voice_chapters = ModelRc::new(VecModel::from(chapters));
        item.voice_chapter_note = SharedString::from(note);
        item.voice_chapters_ready = ready;
        model.set_row_data(row, item);
    }
    if let Ok(mut guard) = settled_scan().lock() {
        *guard = if had_unready { None } else { Some(signature) };
    }
}

/// Wire the chapter tap (seek playback to the chapter) and the
/// 1 s derivation/patch tick.
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_play_voice_chapter(move |message_id, start_seconds| {
        let start_millis = u64::try_from(start_seconds.max(0)).unwrap_or(0) * 1000;
        crate::play_voice_from(&weak, &state_clone, message_id.as_str(), start_millis);
    });
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_refresh_voice_chapters(move || {
        if let Some(app) = weak.upgrade() {
            patch(&app, &state_clone);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_peaks_from_wav_and_reject_unknown() {
        // Minimal PCM WAV: 0.2 s loud, 0.2 s silent at 8 kHz mono.
        let mut samples = vec![16_000i16; 1_600];
        samples.extend(std::iter::repeat_n(0i16, 1_600));
        let data: Vec<u8> = samples
            .iter()
            .flat_map(|sample| sample.to_le_bytes())
            .collect();
        let mut wav = Vec::new();
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&u32::try_from(36 + data.len()).unwrap().to_le_bytes());
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&8_000u32.to_le_bytes());
        wav.extend_from_slice(&16_000u32.to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        wav.extend_from_slice(&data);
        let peaks = derive_peaks(&wav);
        assert_eq!(peaks.len(), 4, "{peaks:?}");
        assert!(peaks[0] > 100 && peaks[3] == 0);
        assert_eq!(derive_peaks(b"not audio at all").len(), 0);
    }

    #[test]
    fn unready_backoff_doubles_to_cap() {
        assert_eq!(unready_backoff_millis(0), 5_000);
        assert_eq!(unready_backoff_millis(1), 10_000);
        assert_eq!(unready_backoff_millis(2), 20_000);
        assert_eq!(unready_backoff_millis(3), 40_000);
        assert_eq!(unready_backoff_millis(4), UNREADY_MAX_MILLIS);
        assert_eq!(unready_backoff_millis(99), UNREADY_MAX_MILLIS);
    }

    #[test]
    fn unready_gate_skips_until_due_and_keeps_media_id() {
        let id = "voice-negative-cache-test";
        clear_unready(id);
        // Never noted: due, no media id known yet.
        assert_eq!(unready_gate(id, 1_000), UnreadyGate::Due(None));
        note_unready(id, Some("media-1".to_string()), 1_000);
        // Inside the 5 s window: skipped, no store probe.
        assert_eq!(unready_gate(id, 5_999), UnreadyGate::Skip);
        // Due again, and the learned media id rides along so
        // the recheck skips `get_message`.
        assert_eq!(
            unready_gate(id, 6_000),
            UnreadyGate::Due(Some("media-1".to_string()))
        );
        // In-flight recheck is short and does not consume the
        // next backoff step's media id.
        note_inflight(id, "media-1".to_string(), 6_000);
        assert_eq!(unready_gate(id, 7_999), UnreadyGate::Skip);
        assert_eq!(
            unready_gate(id, 8_000),
            UnreadyGate::Due(Some("media-1".to_string()))
        );
        clear_unready(id);
        assert_eq!(unready_gate(id, 8_000), UnreadyGate::Due(None));
    }
}
