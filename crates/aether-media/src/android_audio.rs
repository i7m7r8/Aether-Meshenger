//! Android audio via AAudio (raw `ndk-sys`): the `MicSource` /
//! `SpeakerSink` backends used on Android, where `cpal` has no
//! host (cpal 0.18 ships no Android backend).
//!
//! - Input: an AAudio input stream, 48 kHz stereo i16 when the
//!   device allows it. `capture_frame` does blocking
//!   `AAudioStream_read` calls with a 200 ms deadline, exactly
//!   like the cpal backend's `recv_timeout`.
//! - Output: an AAudio output stream. `play_pcm` writes the
//!   samples with a blocking `AAudioStream_write`, paced by the
//!   device.
//!
//! slice12: streams are built with the raw `ndk-sys`
//! builder and request voice-communication usage/content
//! (and the voice-communication input preset) through
//! `dlsym`-resolved API-28 setters, gated on a runtime
//! SDK check (`ro.build.version.sdk`), with readback
//! diagnostics — see `VoiceAudioReadback`. The `ndk`
//! `api-level-28` feature stays off: enabling it would
//! make the binary require API-28 symbols at load time
//! and break API 26/27 (minSdk 26). On API 26/27 the
//! setters do not exist and the streams open degraded
//! (no platform AEC preset), labelled as such instead of
//! claimed; there is deliberately no Java
//! `AudioRecord`/`AudioTrack` fallback in this crate (no
//! JNI audio path here), so degraded means exactly that.
//! A preferred device id (`AudioDeviceInfo` id, set by
//! the route layer) is applied through the API-28
//! `AAudioStreamBuilder_setDeviceId` when present. The
//! app additionally puts
//! `AudioManager` into `MODE_IN_COMMUNICATION` and drives
//! the route (earpiece/speaker/wired/Bluetooth) from Rust.
//!
//! Both streams negotiate their real sample rate / channel count
//! at open time; the call pipeline resamples to 48 kHz stereo
//! when the device gives something else, so a device that only
//! does 44.1 kHz mono still works.
//!
//! A stream that dies mid-call (route change, device switch,
//! Bluetooth connect) is reopened once per `capture_frame` /
//! `play_pcm` call and the read / write retried — a dead
//! stream must not silence the rest of the call. The
//! microphone walks a fallback ladder of configurations,
//! probe-reading each rung, because a fixed low-latency stereo
//! request opens cleanly on HALs that then never deliver a
//! sample for it; a reopen may therefore negotiate a different
//! format, and callers re-read the reported rate / channels
//! per frame.
//!
//! This module is Android-only (`#[cfg(target_os = "android")]`
//! in `lib.rs`); it cannot be exercised on a host build, and the
//! app must surface its errors instead of faking audio.

use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, AtomicU16, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use crate::audio::{
    AUDIO_FRAME_MILLIS,
    MicSource,
    OPUS_SAMPLE_RATE,
    ROUTE_REOPEN_BACKOFF_MILLIS,
    SpeakerSink,
    route_reopen_due, // slice7:
};
use crate::{MediaError, Result};

/// Timeout for one `capture_frame` call: matches the cpal
/// backend's 200 ms `recv_timeout`.
const CAPTURE_TIMEOUT: Duration = Duration::from_millis(200);
/// Frames per AAudio FFI call. The frame count handed to
/// AAudio must never exceed the buffer actually backing it
/// (the old `unwrap_or(i32::MAX)` did exactly that for huge
/// inputs), so reads/writes are chunked to this bound.
const MAX_FFI_FRAMES: usize = 8192;

/// slice12: voice-communication stream configuration.
///
/// The `ndk` crate gates usage/content-type/input-preset
/// behind its `api-level-28` feature, and enabling that
/// feature would make the whole binary require API 28
/// symbols at load time (minSdk is 26). So streams are built
/// with the raw `ndk-sys` builder (API-26 symbols linked
/// directly) and the API-28 voice setters/getters are
/// resolved with `dlsym` at runtime: on API 28+ both
/// streams request `AAUDIO_USAGE_VOICE_COMMUNICATION` +
/// `AAUDIO_CONTENT_TYPE_SPEECH` and the input additionally
/// `AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION` (the preset
/// that enables the platform echo canceller / noise
/// suppressor path); on API 26/27 those symbols do not
/// exist, the stream opens without them, and the readback
/// diagnostics say so honestly instead of claiming AEC.
/// Readback (`AAudioStream_getUsage` etc.) is recorded on
/// every open: what the HAL actually granted, not what was
/// requested, is what diagnostics report.
/// Which voice-configuration path a stream open took,
/// decided by [`voice_audio_path`] from the runtime SDK
/// level and the presence of the API-28 `dlsym` symbols.
/// Anything but `VoiceCommunication` is degraded and must
/// never be reported as platform echo cancellation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VoiceAudioPath {
    /// API 28+ with the voice setters present: usage /
    /// content type / input preset were requested.
    VoiceCommunication,
    /// API 26/27: the setters do not exist on this
    /// platform; the stream opened without them.
    DegradedPreApi28,
    /// SDK unknown or 28+ but the API-28 symbols could not
    /// be resolved (unexpected `libaaudio`); degraded.
    #[default]
    DegradedSymbolsMissing,
}

impl VoiceAudioPath {
    /// Short honest label for diagnostics / stream info.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::VoiceCommunication => "voice-communication",
            Self::DegradedPreApi28 => "degraded (API 26/27, no voice preset)",
            Self::DegradedSymbolsMissing => "degraded (API-28 voice symbols unavailable)",
        }
    }
}

/// First SDK level with the AAudio voice setters/getters
/// (`setUsage`/`setContentType`/`setInputPreset`/
/// `setDeviceId` and their getters all arrived in API 28).
pub const VOICE_AUDIO_MIN_SDK: i32 = 28;

/// Pure policy: SDK level + symbol presence -> path.
///
/// Both gates must pass before any API-28 setter is
/// called: the SDK check keeps API 26/27 honest even if a
/// vendor `libaaudio` exported the names, and the symbol
/// check keeps an unexpected library from being called
/// through a null pointer. An unreadable SDK property
/// (`None`) falls back to symbol presence alone — the
/// symbols only exist in an API-28+ `libaaudio`, so their
/// presence is itself proof the calls are safe, while
/// their absence with unknown SDK is labelled
/// symbols-missing, never guessed as 26/27.
#[must_use]
pub fn voice_audio_path(sdk_int: Option<i32>, symbols_present: bool) -> VoiceAudioPath {
    match sdk_int {
        Some(sdk) if sdk < VOICE_AUDIO_MIN_SDK => VoiceAudioPath::DegradedPreApi28,
        _ if symbols_present => VoiceAudioPath::VoiceCommunication,
        _ => VoiceAudioPath::DegradedSymbolsMissing,
    }
}

/// Pure policy: the device id to hand the builder, if
/// any. `setDeviceId` is an API-28 symbol, so selection
/// only applies on the voice path; a non-positive id is
/// `AAUDIO_UNSPECIFIED`/invalid and means system default.
#[must_use]
pub fn device_id_to_apply(preferred: Option<i32>, path: VoiceAudioPath) -> Option<i32> {
    match preferred {
        Some(id) if id > 0 && path == VoiceAudioPath::VoiceCommunication => Some(id),
        _ => None,
    }
}

/// Pure parse of the `ro.build.version.sdk` value.
#[must_use]
pub fn parse_sdk_property(value: &str) -> Option<i32> {
    value.trim().parse::<i32>().ok().filter(|sdk| *sdk > 0)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VoiceAudioReadback {
    /// Granted `aaudio_usage_t` (2 = voice communication),
    /// `None` when the getter does not exist (API 26/27).
    pub usage: Option<i32>,
    /// Granted `aaudio_content_type_t` (1 = speech).
    pub content_type: Option<i32>,
    /// Granted `aaudio_input_preset_t` (7 = voice
    /// communication); input streams only.
    pub input_preset: Option<i32>,
    /// Granted device id (`AAudioStream_getDeviceId`,
    /// API 28+; 0 = system default routing).
    pub device_id: Option<i32>,
    /// Runtime SDK level the open decision was based on.
    pub sdk_int: Option<i32>,
    /// Path the open took (see [`VoiceAudioPath`]).
    pub path: VoiceAudioPath,
}

impl VoiceAudioReadback {
    /// Whether the granted configuration is the voice-
    /// communication one this module requests.
    #[must_use]
    pub fn is_voice_communication(&self, input: bool) -> bool {
        self.usage == Some(AAUDIO_USAGE_VOICE_COMMUNICATION)
            && self.content_type == Some(AAUDIO_CONTENT_TYPE_SPEECH)
            && (!input || self.input_preset == Some(AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION))
    }

    fn describe(&self, direction: &str) -> String {
        let sdk = self
            .sdk_int
            .map_or_else(|| "unknown".to_string(), |sdk| sdk.to_string());
        let device = self
            .device_id
            .map_or_else(|| "n/a".to_string(), |id| id.to_string());
        match (self.path, self.usage, self.content_type) {
            (VoiceAudioPath::VoiceCommunication, Some(usage), Some(content)) => format!(
                "{direction}: {} usage={usage} content={content} preset={} \
                 device={device} sdk={sdk}",
                self.path.label(),
                self.input_preset
                    .map_or_else(|| "n/a".to_string(), |preset| preset.to_string())
            ),
            _ => format!(
                "{direction}: {} device={device} sdk={sdk}; \
                 no platform AEC preset claimed",
                self.path.label()
            ),
        }
    }
}

/// `AAUDIO_USAGE_VOICE_COMMUNICATION`.
const AAUDIO_USAGE_VOICE_COMMUNICATION: i32 = 2;
/// `AAUDIO_CONTENT_TYPE_SPEECH`.
const AAUDIO_CONTENT_TYPE_SPEECH: i32 = 1;
/// `AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION`.
const AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION: i32 = 7;
/// `AAUDIO_DIRECTION_OUTPUT` / `AAUDIO_DIRECTION_INPUT`.
const AAUDIO_DIRECTION_OUTPUT: i32 = 0;
const AAUDIO_DIRECTION_INPUT: i32 = 1;
/// `AAUDIO_FORMAT_PCM_I16`.
const AAUDIO_FORMAT_PCM_I16: i32 = 1;
/// `AAUDIO_SHARING_MODE_SHARED`.
const AAUDIO_SHARING_MODE_SHARED: i32 = 1;
/// `AAUDIO_PERFORMANCE_MODE_NONE` / `_LOW_LATENCY`.
const AAUDIO_PERFORMANCE_MODE_NONE: i32 = 10;
const AAUDIO_PERFORMANCE_MODE_LOW_LATENCY: i32 = 12;
/// Stream states this module branches on.
const AAUDIO_STATE_STARTED: i32 = 4;
const AAUDIO_STATE_STOPPED: i32 = 10;
const AAUDIO_STATE_CLOSING: i32 = 11;
const AAUDIO_STATE_CLOSED: i32 = 12;
const AAUDIO_STATE_DISCONNECTED: i32 = 13;

static LAST_INPUT_READBACK: Mutex<Option<VoiceAudioReadback>> = Mutex::new(None);
static LAST_OUTPUT_READBACK: Mutex<Option<VoiceAudioReadback>> = Mutex::new(None);

/// Preferred `AudioDeviceInfo` ids set by the route
/// layer (earpiece/speaker/wired/Bluetooth selection);
/// 0 = no preference, system default routing. Applied on
/// the next stream open/reopen, API 28+ only (see
/// [`device_id_to_apply`]); on API 26/27 routing is
/// whatever `AudioManager` mode/route gives the default
/// stream, and diagnostics say so via the degraded label.
static PREFERRED_INPUT_DEVICE: AtomicI32 = AtomicI32::new(0);
static PREFERRED_OUTPUT_DEVICE: AtomicI32 = AtomicI32::new(0);
/// slice7: bumped on every preferred-device change so live
/// streams reopen onto the newly selected route instead of
/// waiting for a disconnect that may never come.
static PREFERRED_DEVICE_GENERATION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

fn preferred_device_generation() -> u64 {
    PREFERRED_DEVICE_GENERATION.load(Ordering::Acquire)
}

/// Set (or clear, with `None`) the preferred input
/// device id for the next microphone open/reopen.
pub fn set_preferred_input_device_id(device_id: Option<i32>) {
    // slice7: bump only on an actual change — re-selecting
    // the same route (or clearing an already-clear
    // preference at call end) must not reopen live streams.
    let next = device_id.filter(|id| *id > 0).unwrap_or(0);
    if PREFERRED_INPUT_DEVICE.swap(next, Ordering::AcqRel) != next {
        PREFERRED_DEVICE_GENERATION.fetch_add(1, Ordering::AcqRel);
    }
}

/// Set (or clear, with `None`) the preferred output
/// device id for the next speaker open/reopen.
pub fn set_preferred_output_device_id(device_id: Option<i32>) {
    let next = device_id.filter(|id| *id > 0).unwrap_or(0);
    if PREFERRED_OUTPUT_DEVICE.swap(next, Ordering::AcqRel) != next {
        PREFERRED_DEVICE_GENERATION.fetch_add(1, Ordering::AcqRel); // slice7:
    }
}

/// slice7: wall-clock millis for route-reopen backoff.
fn wall_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn preferred_device_id(input: bool) -> Option<i32> {
    let slot = if input {
        &PREFERRED_INPUT_DEVICE
    } else {
        &PREFERRED_OUTPUT_DEVICE
    };
    match slot.load(Ordering::Acquire) {
        0 => None,
        id => Some(id),
    }
}

/// Readback from the most recent open in one direction,
/// for stream-info surfaces; `None` before first open.
#[must_use]
pub fn last_voice_audio_readback(input: bool) -> Option<VoiceAudioReadback> {
    let slot = if input {
        &LAST_INPUT_READBACK
    } else {
        &LAST_OUTPUT_READBACK
    };
    slot.lock().ok().and_then(|guard| *guard)
}

/// Honest voice-audio diagnostics from the last stream
/// opens: granted usage/content/preset per direction, or
/// the API 26/27 degraded note. Never claims echo
/// cancellation the readback does not prove.
#[must_use]
pub fn voice_audio_diagnostics() -> String {
    let input = LAST_INPUT_READBACK.lock().ok().and_then(|guard| *guard);
    let output = LAST_OUTPUT_READBACK.lock().ok().and_then(|guard| *guard);
    match (input, output) {
        (None, None) => "AAudio voice config: no stream opened yet".to_string(),
        _ => format!(
            "AAudio voice config: {}; {}",
            input.map_or_else(
                || "input: not opened".to_string(),
                |readback| readback.describe("input")
            ),
            output.map_or_else(
                || "output: not opened".to_string(),
                |readback| readback.describe("output")
            )
        ),
    }
}

type BuilderSetter = unsafe extern "C" fn(*mut ndk_sys::AAudioStreamBuilder, i32);
type StreamGetter = unsafe extern "C" fn(*mut ndk_sys::AAudioStream) -> i32;

/// API-28 voice setters/getters resolved via `dlsym`;
/// `None` on API 26/27 (symbols absent) — the degraded
/// path, reported as such.
struct VoiceSymbols {
    set_usage: Option<BuilderSetter>,
    set_content_type: Option<BuilderSetter>,
    set_input_preset: Option<BuilderSetter>,
    set_device_id: Option<BuilderSetter>,
    get_usage: Option<StreamGetter>,
    get_content_type: Option<StreamGetter>,
    get_input_preset: Option<StreamGetter>,
    get_device_id: Option<StreamGetter>,
}

impl VoiceSymbols {
    /// Whether every setter this direction needs resolved.
    fn setters_present(&self, input: bool) -> bool {
        self.set_usage.is_some()
            && self.set_content_type.is_some()
            && (!input || self.set_input_preset.is_some())
    }
}

/// Runtime SDK level from `ro.build.version.sdk`, read
/// once via `dlsym`-resolved `__system_property_get`
/// (resolved, not linked, so nothing here can break
/// loading on API 26/27). `None` when unreadable; the
/// policy then falls back to symbol presence.
fn android_sdk_int() -> Option<i32> {
    static SDK: std::sync::OnceLock<Option<i32>> = std::sync::OnceLock::new();
    *SDK.get_or_init(|| {
        // Safety: dlopen/dlsym with NUL-terminated names;
        // the resolved function is only called with the
        // documented `__system_property_get` signature and
        // a 92-byte (PROP_VALUE_MAX) live buffer.
        unsafe {
            unsafe extern "C" {
                fn dlopen(filename: *const std::ffi::c_char, flag: i32) -> *mut c_void;
                fn dlsym(handle: *mut c_void, symbol: *const std::ffi::c_char) -> *mut c_void;
            }
            const RTLD_NOW: i32 = 2;
            let handle = dlopen(c"libc.so".as_ptr(), RTLD_NOW);
            if handle.is_null() {
                return None;
            }
            let ptr = dlsym(handle, c"__system_property_get".as_ptr());
            if ptr.is_null() {
                return None;
            }
            let get_property = std::mem::transmute::<
                *mut c_void,
                unsafe extern "C" fn(*const std::ffi::c_char, *mut std::ffi::c_char) -> i32,
            >(ptr);
            let mut buf = [0u8; 92];
            let len = get_property(
                c"ro.build.version.sdk".as_ptr(),
                buf.as_mut_ptr().cast::<std::ffi::c_char>(),
            );
            let len = usize::try_from(len).unwrap_or(0).min(buf.len());
            parse_sdk_property(&String::from_utf8_lossy(&buf[..len]))
        }
    })
}

fn voice_symbols() -> &'static VoiceSymbols {
    static SYMBOLS: std::sync::OnceLock<VoiceSymbols> = std::sync::OnceLock::new();
    SYMBOLS.get_or_init(|| {
        // Safety: dlopen/dlsym with NUL-terminated names;
        // resolved pointers are only called with the exact
        // AAudio signatures declared above, and only when
        // non-null.
        unsafe {
            unsafe extern "C" {
                fn dlopen(filename: *const std::ffi::c_char, flag: i32) -> *mut c_void;
                fn dlsym(handle: *mut c_void, symbol: *const std::ffi::c_char) -> *mut c_void;
            }
            const RTLD_NOW: i32 = 2;
            let handle = dlopen(c"libaaudio.so".as_ptr(), RTLD_NOW);
            let resolve = |name: &std::ffi::CStr| -> *mut c_void {
                if handle.is_null() {
                    std::ptr::null_mut()
                } else {
                    dlsym(handle, name.as_ptr())
                }
            };
            let setter = |name: &std::ffi::CStr| -> Option<BuilderSetter> {
                let ptr = resolve(name);
                if ptr.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<*mut c_void, BuilderSetter>(ptr))
                }
            };
            let getter = |name: &std::ffi::CStr| -> Option<StreamGetter> {
                let ptr = resolve(name);
                if ptr.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<*mut c_void, StreamGetter>(ptr))
                }
            };
            VoiceSymbols {
                set_usage: setter(c"AAudioStreamBuilder_setUsage"),
                set_content_type: setter(c"AAudioStreamBuilder_setContentType"),
                set_input_preset: setter(c"AAudioStreamBuilder_setInputPreset"),
                set_device_id: setter(c"AAudioStreamBuilder_setDeviceId"),
                get_usage: getter(c"AAudioStream_getUsage"),
                get_content_type: getter(c"AAudioStream_getContentType"),
                get_input_preset: getter(c"AAudioStream_getInputPreset"),
                get_device_id: getter(c"AAudioStream_getDeviceId"),
            }
        }
    })
}

/// Map an AAudio result code into the media error type,
/// with the platform's own text.
fn aaudio_error(code: i32) -> MediaError {
    // Safety: AAudio_convertResultToText returns a static
    // NUL-terminated string for every result code.
    let text = unsafe {
        let ptr = ndk_sys::AAudio_convertResultToText(code);
        if ptr.is_null() {
            format!("AAudio error {code}")
        } else {
            std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    };
    MediaError::AudioUnavailable(text)
}

fn check(code: i32) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(aaudio_error(code))
    }
}

/// An opened AAudio stream (raw `ndk-sys` handle; the
/// `ndk` wrapper cannot wrap a raw-built stream, and its
/// builder cannot set voice usage without the API-28
/// feature). Closed on drop.
struct RawStream {
    ptr: std::ptr::NonNull<ndk_sys::AAudioStream>,
    readback: VoiceAudioReadback,
}

// Safety: as for AndroidMic/AndroidSpeaker below — AAudio
// stream I/O is thread-safe, owners serialise access.
unsafe impl Send for RawStream {}

impl Drop for RawStream {
    fn drop(&mut self) {
        // Safety: ptr is a live stream this struct owns;
        // close is the documented teardown and runs once.
        unsafe {
            ndk_sys::AAudioStream_close(self.ptr.as_ptr());
        }
    }
}

impl RawStream {
    fn format(&self) -> i32 {
        // Safety: live owned stream.
        unsafe { ndk_sys::AAudioStream_getFormat(self.ptr.as_ptr()) }
    }

    fn sample_rate(&self) -> i32 {
        // Safety: live owned stream.
        unsafe { ndk_sys::AAudioStream_getSampleRate(self.ptr.as_ptr()) }
    }

    fn channel_count(&self) -> i32 {
        // Safety: live owned stream.
        unsafe { ndk_sys::AAudioStream_getChannelCount(self.ptr.as_ptr()) }
    }

    fn state(&self) -> i32 {
        // Safety: live owned stream.
        unsafe { ndk_sys::AAudioStream_getState(self.ptr.as_ptr()) }
    }

    fn request_start(&self) -> Result<()> {
        // Safety: live owned stream.
        check(unsafe { ndk_sys::AAudioStream_requestStart(self.ptr.as_ptr()) })
    }

    fn wait_for_state_change(&self, state: i32, timeout_nanos: i64) {
        let mut next = state;
        // Safety: live owned stream; `next` is a live i32.
        unsafe {
            ndk_sys::AAudioStream_waitForStateChange(
                self.ptr.as_ptr(),
                state,
                &mut next,
                timeout_nanos,
            );
        }
    }

    /// Blocking read of at most `frames` frames into `buf`.
    ///
    /// # Safety
    /// `buf` must hold at least `frames * channels` i16
    /// samples and stay live for the call.
    unsafe fn read(&self, buf: *mut c_void, frames: i32, timeout_nanos: i64) -> Result<i32> {
        // Safety: caller guarantees the buffer; stream is live.
        let read =
            unsafe { ndk_sys::AAudioStream_read(self.ptr.as_ptr(), buf, frames, timeout_nanos) };
        if read < 0 {
            Err(aaudio_error(read))
        } else {
            Ok(read)
        }
    }

    /// Blocking write of at most `frames` frames from `buf`.
    ///
    /// # Safety
    /// `buf` must hold at least `frames * channels` i16
    /// samples and stay live for the call.
    unsafe fn write(&self, buf: *const c_void, frames: i32, timeout_nanos: i64) -> Result<i32> {
        // Safety: caller guarantees the buffer; stream is live.
        let written =
            unsafe { ndk_sys::AAudioStream_write(self.ptr.as_ptr(), buf, frames, timeout_nanos) };
        if written < 0 {
            Err(aaudio_error(written))
        } else {
            Ok(written)
        }
    }
}

/// Open one stream through the raw builder with the voice-
/// communication configuration (dlsym setters when the
/// platform has them), then read back what was granted.
fn open_raw_stream(
    direction: i32,
    sample_rate: Option<i32>,
    channels: Option<i32>,
    performance: i32,
) -> Result<RawStream> {
    // Safety: builder/stream handles are checked non-null
    // before use, the builder is deleted on every path, and
    // the opened stream is owned by the returned RawStream.
    unsafe {
        let mut builder: *mut ndk_sys::AAudioStreamBuilder = std::ptr::null_mut();
        check(ndk_sys::AAudio_createStreamBuilder(&mut builder))?;
        if builder.is_null() {
            return Err(MediaError::AudioUnavailable(
                "AAudio builder creation returned null".to_string(),
            ));
        }
        ndk_sys::AAudioStreamBuilder_setDirection(builder, direction);
        ndk_sys::AAudioStreamBuilder_setFormat(builder, AAUDIO_FORMAT_PCM_I16);
        ndk_sys::AAudioStreamBuilder_setSharingMode(builder, AAUDIO_SHARING_MODE_SHARED);
        ndk_sys::AAudioStreamBuilder_setPerformanceMode(builder, performance);
        if let Some(rate) = sample_rate {
            ndk_sys::AAudioStreamBuilder_setSampleRate(builder, rate);
        }
        if let Some(channels) = channels {
            ndk_sys::AAudioStreamBuilder_setChannelCount(builder, channels);
        }
        let input = direction == AAUDIO_DIRECTION_INPUT;
        let symbols = voice_symbols();
        let sdk_int = android_sdk_int();
        let path = voice_audio_path(sdk_int, symbols.setters_present(input));
        // API-28 setters are called only on the voice path:
        // runtime SDK check AND resolved symbols (see
        // `voice_audio_path`). Degraded opens skip them
        // entirely and are labelled, never claimed as AEC.
        if path == VoiceAudioPath::VoiceCommunication {
            if let Some(set_usage) = symbols.set_usage {
                set_usage(builder, AAUDIO_USAGE_VOICE_COMMUNICATION);
            }
            if let Some(set_content_type) = symbols.set_content_type {
                set_content_type(builder, AAUDIO_CONTENT_TYPE_SPEECH);
            }
            if input && let Some(set_input_preset) = symbols.set_input_preset {
                set_input_preset(builder, AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION);
            }
            if let Some(device_id) = device_id_to_apply(preferred_device_id(input), path)
                && let Some(set_device_id) = symbols.set_device_id
            {
                set_device_id(builder, device_id);
            }
        }
        let mut stream: *mut ndk_sys::AAudioStream = std::ptr::null_mut();
        let opened = ndk_sys::AAudioStreamBuilder_openStream(builder, &mut stream);
        ndk_sys::AAudioStreamBuilder_delete(builder);
        check(opened)?;
        let Some(ptr) = std::ptr::NonNull::new(stream) else {
            return Err(MediaError::AudioUnavailable(
                "AAudio open returned a null stream".to_string(),
            ));
        };
        // Readback only where the getters exist and the
        // path allows calling them: granted values, not
        // requested ones, are what diagnostics report.
        let voice = path == VoiceAudioPath::VoiceCommunication;
        let readback = VoiceAudioReadback {
            usage: if voice {
                symbols.get_usage.map(|get| get(stream))
            } else {
                None
            },
            content_type: if voice {
                symbols.get_content_type.map(|get| get(stream))
            } else {
                None
            },
            input_preset: if voice && input {
                symbols.get_input_preset.map(|get| get(stream))
            } else {
                None
            },
            device_id: if voice {
                symbols.get_device_id.map(|get| get(stream))
            } else {
                None
            },
            sdk_int,
            path,
        };
        let slot = if input {
            &LAST_INPUT_READBACK
        } else {
            &LAST_OUTPUT_READBACK
        };
        if let Ok(mut guard) = slot.lock() {
            *guard = Some(readback);
        }
        eprintln!(
            "aether-media: {}",
            readback.describe(if input {
                "AAudio input"
            } else {
                "AAudio output"
            })
        );
        Ok(RawStream { ptr, readback })
    }
}

/// How long stream start may take before the stream counts as
/// dead. `request_start` is asynchronous: reading before the
/// stream reaches `Started` fails with `InvalidState` on some
/// HALs, and a stream stuck in `Starting` never delivers a
/// sample — both used to surface as an endless capture-error
/// count with no recovery.
const START_TIMEOUT: Duration = Duration::from_millis(500);
/// How long the open-time probe waits for the first samples.
/// A stream that opens and starts but delivers nothing (a
/// route / preset / performance-mode combination the HAL
/// accepts on paper and then starves) is exactly the
/// "microphone failing, nothing sent" device report, so open
/// success alone is not proof the microphone works.
const PROBE_TIMEOUT: Duration = Duration::from_millis(300);
/// Frames the probe asks for: 10 ms at 48 kHz, small enough
/// that a delivering stream answers immediately.
const PROBE_FRAMES: usize = 480;

/// Start a stream and wait until it is actually `Started`.
fn start_stream(stream: &RawStream) -> Result<()> {
    stream.request_start()?;
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        match stream.state() {
            AAUDIO_STATE_STARTED => return Ok(()),
            AAUDIO_STATE_DISCONNECTED
            | AAUDIO_STATE_STOPPED
            | AAUDIO_STATE_CLOSED
            | AAUDIO_STATE_CLOSING => {
                return Err(MediaError::AudioUnavailable(format!(
                    "audio stream entered state {} on start",
                    stream.state()
                )));
            }
            state => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(MediaError::AudioUnavailable(format!(
                        "audio stream stuck in state {state} on start"
                    )));
                }
                let wait_nanos = i64::try_from(remaining.as_nanos()).unwrap_or(i64::MAX);
                // A timeout here just means "still starting";
                // the deadline above bounds the loop.
                stream.wait_for_state_change(state, wait_nanos);
            }
        }
    }
}

/// One rung of the input fallback ladder. `None` leaves the
/// choice to the device, which is the most compatible request
/// AAudio accepts.
#[derive(Clone, Copy)]
struct InputConfig {
    sample_rate: Option<i32>,
    channels: Option<i32>,
    performance: i32,
}

/// Input configurations tried in order, best first.
///
/// The single fixed request this replaces (48 kHz stereo,
/// low-latency) opens cleanly on hardware whose HAL then never
/// delivers a sample for it — many phones only run their
/// low-latency capture path mono, and some starve a stereo
/// low-latency input entirely — so every rung is probe-read
/// before it is accepted, and the ladder ends at a fully
/// device-chosen stream. The pipeline resamples whatever
/// format wins to 48 kHz stereo, so a mono or 44.1 kHz winner
/// loses nothing for a voice call.
const INPUT_LADDER: [InputConfig; 4] = [
    InputConfig {
        sample_rate: Some(OPUS_SAMPLE_RATE as i32),
        channels: Some(2),
        performance: AAUDIO_PERFORMANCE_MODE_LOW_LATENCY,
    },
    InputConfig {
        sample_rate: Some(OPUS_SAMPLE_RATE as i32),
        channels: Some(1),
        performance: AAUDIO_PERFORMANCE_MODE_LOW_LATENCY,
    },
    InputConfig {
        sample_rate: Some(OPUS_SAMPLE_RATE as i32),
        channels: Some(1),
        performance: AAUDIO_PERFORMANCE_MODE_NONE,
    },
    InputConfig {
        sample_rate: None,
        channels: None,
        performance: AAUDIO_PERFORMANCE_MODE_NONE,
    },
];

/// An opened input stream plus the samples its probe read
/// already captured (kept, so no audio is dropped) and the
/// ladder rung that produced it.
struct OpenedInput {
    stream: RawStream,
    probe_samples: Vec<i16>,
    config_index: usize,
    /// slice7: preferred-device generation this stream was
    /// opened under; a route change bumps it and the next
    /// capture reopens onto the selected device.
    device_generation: u64,
}

/// Open and start one ladder rung (raw builder with the
/// voice-communication configuration, slice12).
fn try_open_input(config: InputConfig) -> Result<RawStream> {
    let stream = open_raw_stream(
        AAUDIO_DIRECTION_INPUT,
        config.sample_rate,
        config.channels,
        config.performance,
    )?;
    if stream.format() != AAUDIO_FORMAT_PCM_I16 {
        return Err(MediaError::AudioUnavailable(format!(
            "microphone negotiated non-i16 format {}",
            stream.format()
        )));
    }
    // Buffers are sized from negotiated channels; a HAL
    // granting >8ch would overflow them. Reject the rung.
    if !(1..=8).contains(&stream.channel_count())
        || !(8_000..=192_000).contains(&stream.sample_rate())
    {
        return Err(MediaError::AudioUnavailable(format!(
            "microphone negotiated unsupported {} Hz / {} channels",
            stream.sample_rate(),
            stream.channel_count()
        )));
    }
    start_stream(&stream)?;
    Ok(stream)
}

/// Read the first samples from a freshly started input
/// stream, proving it actually delivers. Silence counts:
/// a muted or permission-silenced microphone still delivers
/// frames, and that is a working stream.
fn probe_input(stream: &RawStream, channels: u16) -> Result<Vec<i16>> {
    let channels = usize::from(channels.max(1));
    let deadline = Instant::now() + PROBE_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(MediaError::AudioUnavailable(
                "microphone stream delivered no samples".to_string(),
            ));
        }
        let mut buf = vec![0i16; PROBE_FRAMES.saturating_mul(channels)];
        let timeout_nanos = i64::try_from(remaining.as_nanos()).unwrap_or(i64::MAX);
        // Safety: `buf` holds exactly `PROBE_FRAMES * channels`
        // samples and AAudio writes at most that many.
        let read = unsafe {
            stream.read(
                buf.as_mut_ptr().cast::<c_void>(),
                i32::try_from(PROBE_FRAMES).unwrap_or(0),
                timeout_nanos,
            )
        };
        match read {
            Ok(0) => std::thread::sleep(Duration::from_millis(1)),
            Ok(frames) => {
                let got = usize::try_from(frames)
                    .unwrap_or(0)
                    .min(PROBE_FRAMES)
                    .saturating_mul(channels);
                buf.truncate(got);
                return Ok(buf);
            }
            Err(error) => return Err(error),
        }
    }
}

/// Open the microphone, walking the fallback ladder from
/// `start_index` (wrapping) until a rung probe-reads
/// successfully.
///
/// If every rung opens but none delivers (microphone held by
/// another app, route not ready yet), the first opened stream
/// is returned anyway: the capture loop's reopen path keeps
/// retrying the ladder, so a transient blockage recovers
/// mid-call instead of failing the call at setup. Only when
/// no rung even opens is this an error.
fn open_input_stream(start_index: usize) -> Result<OpenedInput> {
    // slice7: capture the generation BEFORE opening: a
    // route change landing during the probe ladder must
    // leave this stream stamped with the old generation
    // so the next capture reopens onto the new device.
    // Stamping after the probe (the old code) silently
    // kept the old route for the rest of the call.
    let device_generation = preferred_device_generation();
    let mut first_opened_index: Option<usize> = None;
    let mut last_error: Option<MediaError> = None;
    for step in 0..INPUT_LADDER.len() {
        let config_index = (start_index + step) % INPUT_LADDER.len();
        let stream = match try_open_input(INPUT_LADDER[config_index]) {
            Ok(stream) => stream,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        };
        let (_, channels) = negotiated(&stream);
        match probe_input(&stream, channels) {
            Ok(probe_samples) => {
                return Ok(OpenedInput {
                    stream,
                    probe_samples,
                    config_index,
                    device_generation,
                });
            }
            Err(error) => {
                // mic-close-before-open: never probe next
                // rung while a started stream is alive.
                last_error = Some(error);
                first_opened_index.get_or_insert(config_index);
                drop(stream);
            }
        }
    }
    match first_opened_index {
        Some(index) => try_open_input(INPUT_LADDER[index]).map(|stream| OpenedInput {
            stream,
            probe_samples: Vec::new(),
            config_index: index,
            device_generation,
        }),
        None => Err(last_error.unwrap_or_else(|| {
            MediaError::AudioUnavailable("no microphone stream could be opened".to_string())
        })),
    }
}

/// Open an AAudio output stream for the speaker (raw
/// builder, voice-communication usage/content, slice12).
/// Falls back from low-latency stereo to a device-chosen
/// stream when the preferred request cannot open or start.
///
/// # Errors
///
/// Returns `MediaError::AudioUnavailable` when no output
/// stream can be opened or started.
fn open_output_stream() -> Result<RawStream> {
    let mut last_error: Option<MediaError> = None;
    for (rate, channels, performance) in [
        (
            Some(OPUS_SAMPLE_RATE as i32),
            Some(2),
            AAUDIO_PERFORMANCE_MODE_LOW_LATENCY,
        ),
        (None, None, AAUDIO_PERFORMANCE_MODE_NONE),
    ] {
        match open_raw_stream(AAUDIO_DIRECTION_OUTPUT, rate, channels, performance) {
            Ok(stream) if stream.format() == AAUDIO_FORMAT_PCM_I16 => match start_stream(&stream) {
                Ok(()) => return Ok(stream),
                Err(error) => last_error = Some(error),
            },
            Ok(stream) => {
                last_error = Some(MediaError::AudioUnavailable(format!(
                    "speaker negotiated non-i16 format {}",
                    stream.format()
                )));
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        MediaError::AudioUnavailable("no speaker stream could be opened".to_string())
    }))
}

/// Negotiated (rate, channels) of an open stream, with sane
/// fallbacks when the stream reports something unusable.
fn negotiated(stream: &RawStream) -> (u32, u16) {
    let rate = stream.sample_rate();
    let channels = stream.channel_count();
    // Clamp to sane audio bounds: these numbers size frame
    // buffers, so a driver reporting an absurd rate/channel
    // count must not turn into an absurd allocation.
    let rate = u32::try_from(rate).unwrap_or(OPUS_SAMPLE_RATE);
    let rate = if (8_000..=192_000).contains(&rate) {
        rate
    } else {
        OPUS_SAMPLE_RATE
    };
    let channels = u16::try_from(channels).unwrap_or(2);
    let channels = if (1..=8).contains(&channels) {
        channels
    } else {
        2
    };
    (rate, channels)
}

/// Android microphone via AAudio.
pub struct AndroidMic {
    stream: Option<RawStream>,
    pending: VecDeque<i16>,
    sample_rate: u32,
    channels: u16,
    /// Ladder rung the current stream came from; a reopen
    /// starts walking from the next rung so a configuration
    /// that just starved is not retried first.
    config_index: usize,
    /// Preferred-device generation the current stream was
    /// opened under; a route change bumps the generation
    /// and the next capture reopens onto the selected
    /// device (slice7).
    device_generation: u64,
    /// slice7: earliest wall millis for the next route
    /// reopen attempt after a failure (backoff, so a dead
    /// route cannot stall every capture frame with the
    /// full probe ladder).
    route_retry_millis: u64,
}

// Safety: `AAudioStream` is an opaque handle; AAudio stream I/O
// is safe to call from any thread, and this struct is only ever
// used from the single capture thread that owns it (created there
// by the call pipeline, dropped there too). The raw handle
// wrapper does not declare `Send` because it holds a raw
// pointer, so this is declared here with that justification.
unsafe impl Send for AndroidMic {}

impl AndroidMic {
    /// Open the microphone.
    ///
    /// # Errors
    ///
    /// Returns `MediaError::AudioUnavailable` when no AAudio
    /// input stream can be opened at all. A stream that opens
    /// but does not deliver yet is not an error here — the
    /// capture loop keeps reopening down the ladder.
    pub fn new() -> Result<Self> {
        let opened = open_input_stream(0)?;
        let (sample_rate, channels) = negotiated(&opened.stream);
        Ok(Self {
            stream: Some(opened.stream),
            pending: opened.probe_samples.into(),
            sample_rate,
            channels,
            config_index: opened.config_index,
            device_generation: opened.device_generation,
            route_retry_millis: 0, // slice7:
        })
    }

    /// Voice-configuration readback of the current
    /// stream (granted usage/content/preset/device, SDK,
    /// path) for stream-info surfaces.
    #[must_use]
    pub fn voice_readback(&self) -> VoiceAudioReadback {
        self.stream
            .as_ref()
            .map_or_else(Default::default, |stream| stream.readback)
    }

    /// Replace the current stream with the next ladder rung
    /// that delivers (or the first that opens). The negotiated
    /// format may change; pending samples from the old format
    /// are dropped and callers re-read
    /// `input_sample_rate` / `input_channels` per frame.
    fn reopen(&mut self) -> Result<()> {
        // mic-close-before-open
        drop(self.stream.take());
        let opened = open_input_stream(self.config_index + 1)?;
        let (sample_rate, channels) = negotiated(&opened.stream);
        self.stream = Some(opened.stream);
        self.sample_rate = sample_rate;
        self.channels = channels;
        self.config_index = opened.config_index;
        self.device_generation = opened.device_generation;
        self.pending.clear();
        self.pending.extend(opened.probe_samples);
        Ok(())
    }
}

impl MicSource for AndroidMic {
    fn capture_frame(&mut self) -> Result<Vec<i16>> {
        // slice7: route selection changed the preferred
        // device: reopen (same ladder rung) so the mic
        // actually moves to the selected earpiece/speaker/
        // wired/Bluetooth path. A failed reopen keeps the
        // old stream and backs off — retrying the probe
        // ladder on every frame would stall capture.
        if route_reopen_due(
            self.device_generation,
            preferred_device_generation(),
            wall_millis(),
            self.route_retry_millis,
        ) {
            drop(self.stream.take());
            match open_input_stream(self.config_index) {
                Ok(opened) => {
                    let (sample_rate, channels) = negotiated(&opened.stream);
                    self.stream = Some(opened.stream);
                    self.sample_rate = sample_rate;
                    self.channels = channels;
                    self.config_index = opened.config_index;
                    self.device_generation = opened.device_generation;
                    self.route_retry_millis = 0;
                    self.pending.clear();
                    self.pending.extend(opened.probe_samples);
                }
                Err(_) => {
                    self.route_retry_millis =
                        wall_millis().saturating_add(ROUTE_REOPEN_BACKOFF_MILLIS);
                }
            }
        }
        let mut deadline = Instant::now() + CAPTURE_TIMEOUT;
        // One reopen per call: a stream that dies on every read
        // must not spin stream opens until the deadline. The
        // reopen walks the fallback ladder, so a configuration
        // the HAL starves is replaced, not retried forever —
        // and a plain read timeout reopens too, because a
        // started stream that delivers nothing for a whole
        // capture window is dead in every way that matters
        // (route change, preset starvation, device switch),
        // even when AAudio never reports an error for it.
        let mut reopened = false;
        loop {
            let want = self.frame_len();
            if self.pending.len() >= want {
                return Ok(self.pending.drain(..want).collect());
            }
            let channels = usize::from(self.channels);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                if reopened {
                    return Err(MediaError::AudioUnavailable(
                        "timed out waiting for audio input".to_string(),
                    ));
                }
                reopened = true;
                self.reopen()?;
                deadline = Instant::now() + CAPTURE_TIMEOUT;
                continue;
            }
            let need_frames = ((want - self.pending.len()) / channels).min(MAX_FFI_FRAMES);
            if need_frames == 0 {
                // A partial frame is pending and the format
                // changed under it; drop it rather than return
                // a short frame the resampler would pad wrong.
                self.pending.clear();
                continue;
            }
            let mut buf = vec![0i16; need_frames.saturating_mul(channels)];
            let timeout_nanos = i64::try_from(remaining.as_nanos()).unwrap_or(i64::MAX);
            // Safety: `buf` is a live i16 buffer of exactly
            // `need_frames * channels` samples, and AAudio writes
            // at most that many; the stream is open and owned by
            // this struct.
            let Some(stream) = self.stream.as_ref() else {
                self.reopen()?;
                continue;
            };
            let read = unsafe {
                stream.read(
                    buf.as_mut_ptr().cast::<c_void>(),
                    i32::try_from(need_frames).unwrap_or(0),
                    timeout_nanos,
                )
            };
            match read {
                Ok(0) => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Ok(frames) => {
                    // Never trust the HAL to stay inside the
                    // buffer it was given.
                    let got = usize::try_from(frames)
                        .unwrap_or(0)
                        .min(need_frames)
                        .saturating_mul(channels);
                    self.pending.extend(buf.iter().take(got).copied());
                }
                Err(error) => {
                    if reopened {
                        return Err(error);
                    }
                    reopened = true;
                    self.reopen()?;
                    deadline = Instant::now() + CAPTURE_TIMEOUT;
                }
            }
        }
    }

    fn frame_len(&self) -> usize {
        let per_channel = self.sample_rate / 1000 * AUDIO_FRAME_MILLIS;
        usize::try_from(per_channel)
            .unwrap_or(usize::MAX)
            .saturating_mul(usize::from(self.channels))
    }

    fn input_sample_rate(&self) -> u32 {
        self.sample_rate
    }

    fn input_channels(&self) -> u16 {
        self.channels
    }

    fn input_name(&self) -> Option<&str> {
        Some("Android microphone (AAudio)")
    }
}

/// Android speaker via AAudio.
pub struct AndroidSpeaker {
    /// Behind a mutex so a failed write can reopen the stream
    /// (see `play_pcm`): the stream handle itself is replaced
    /// on a route change, under the same `write_lock` that
    /// serialises all writes.
    stream: Mutex<RawStream>,
    /// Negotiated format; atomics because a reopen may land
    /// on a different format and `play_pcm` takes `&self`.
    sample_rate: AtomicU32,
    channels: AtomicU16,
    /// Serialises `write` calls: `play_pcm` may be called from
    /// the remote-audio task and (for the ringtone) from another
    /// thread, and AAudio writes must not interleave.
    write_lock: Mutex<()>,
    device_generation: std::sync::atomic::AtomicU64, // slice7:
    /// slice7: route-reopen backoff (wall millis).
    route_retry_millis: std::sync::atomic::AtomicU64,
}

// Safety: as for `AndroidMic`, AAudio stream I/O is safe from any
// thread; every `write` here is serialised by `write_lock`, and
// the stream is closed by `RawStream`'s `Drop` only when the
// last owner goes away. The stream mutex itself is only ever
// locked while `write_lock` is already held (in `play_pcm`), so
// no second lock ordering exists. The raw handle does
// not declare `Send`/`Sync` because it holds a raw pointer, so
// both are declared here with that justification.
unsafe impl Send for AndroidSpeaker {}
unsafe impl Sync for AndroidSpeaker {}

impl AndroidSpeaker {
    /// Open the speaker.
    ///
    /// # Errors
    ///
    /// Returns `MediaError::AudioUnavailable` when the AAudio
    /// output stream cannot be opened or started.
    pub fn new() -> Result<Self> {
        // slice7: generation captured before the open, so
        // a route change during it reopens on first play.
        let device_generation = preferred_device_generation();
        let stream = open_output_stream()?;
        let (sample_rate, channels) = negotiated(&stream);
        Ok(Self {
            stream: Mutex::new(stream),
            sample_rate: AtomicU32::new(sample_rate),
            channels: AtomicU16::new(channels),
            write_lock: Mutex::new(()),
            device_generation: std::sync::atomic::AtomicU64::new(device_generation),
            route_retry_millis: std::sync::atomic::AtomicU64::new(0),
        })
    }
}

impl AndroidSpeaker {
    /// Voice-configuration readback of the current
    /// stream; falls back to the last recorded output
    /// readback if the stream lock is contended/poisoned.
    #[must_use]
    pub fn voice_readback(&self) -> VoiceAudioReadback {
        self.stream.try_lock().map_or_else(
            |_| last_voice_audio_readback(false).unwrap_or_default(),
            |stream| stream.readback,
        )
    }
}

impl SpeakerSink for AndroidSpeaker {
    fn play_pcm(&self, samples: &[i16]) -> Result<()> {
        if samples.is_empty() {
            return Ok(());
        }
        let Ok(_guard) = self.write_lock.lock() else {
            return Err(MediaError::AudioUnavailable(
                "playback lock poisoned".to_string(),
            ));
        };
        let Ok(mut stream) = self.stream.lock() else {
            return Err(MediaError::AudioUnavailable(
                "playback stream lock poisoned".to_string(),
            ));
        };
        // slice7: route change -> reopen output onto the
        // preferred device before writing. The generation
        // is stamped only after a successful open (the old
        // code stamped first, so one failed open stranded
        // playback on the old device for the whole call);
        // failures back off instead of opening per frame.
        // A format-changing reopen drops this frame: the
        // samples were resampled to the old format, and
        // writing them to the new stream would garble
        // pitch/channels — the next frame is resampled
        // from the reported format.
        if route_reopen_due(
            self.device_generation.load(Ordering::Acquire),
            preferred_device_generation(),
            wall_millis(),
            self.route_retry_millis.load(Ordering::Acquire),
        ) {
            let generation = preferred_device_generation();
            match open_output_stream() {
                Ok(new_stream) => {
                    let (sample_rate, channels) = negotiated(&new_stream);
                    let same_format = sample_rate == self.sample_rate.load(Ordering::Acquire)
                        && channels == self.channels.load(Ordering::Acquire);
                    *stream = new_stream;
                    self.sample_rate.store(sample_rate, Ordering::Release);
                    self.channels.store(channels, Ordering::Release);
                    self.device_generation.store(generation, Ordering::Release);
                    self.route_retry_millis.store(0, Ordering::Release);
                    if !same_format {
                        return Err(MediaError::AudioUnavailable(
                            "audio route changed format; frame dropped".to_string(),
                        ));
                    }
                }
                Err(_) => {
                    self.route_retry_millis.store(
                        wall_millis().saturating_add(ROUTE_REOPEN_BACKOFF_MILLIS),
                        Ordering::Release,
                    );
                }
            }
        }
        // The pipeline resamples decoded audio to this sink's
        // negotiated rate/channels (see `output_sample_rate` /
        // `output_channels` below), so the frames written here
        // are in the stream's own format.
        let channels = usize::from(self.channels.load(Ordering::Acquire));
        let total_frames = samples.len() / channels;
        let mut written_frames = 0usize;
        // One reopen per call, as for the microphone: a dead
        // stream (route change, device switch) is reopened
        // once and the write retried when the format held — a
        // stream that dies on every write must not spin opens.
        let mut reopened = false;
        while written_frames < total_frames {
            let offset = written_frames.saturating_mul(channels);
            let frames_left = (total_frames - written_frames).min(MAX_FFI_FRAMES);
            // Per-chunk write timeout: the chunk's own duration
            // plus 50 ms slack, so a slow device cannot stall
            // the caller for the whole slice's duration per chunk.
            let duration_nanos = i64::try_from(frames_left)
                .unwrap_or(i64::MAX)
                .saturating_mul(1_000_000_000)
                / i64::from(self.sample_rate.load(Ordering::Acquire).max(1));
            let timeout_nanos = 50_000_000i64.saturating_add(duration_nanos);
            // Safety: `samples[offset..]` is live for the whole
            // call and holds at least `frames_left * channels`
            // samples; the stream is open and owned by this struct.
            let written = unsafe {
                stream.write(
                    samples[offset..].as_ptr().cast::<c_void>(),
                    i32::try_from(frames_left).unwrap_or(0),
                    timeout_nanos,
                )
            };
            match written {
                Ok(0) => {
                    return Err(MediaError::AudioUnavailable(
                        "audio output write timed out".to_string(),
                    ));
                }
                Ok(frames) => {
                    written_frames += usize::try_from(frames).unwrap_or(0).min(frames_left);
                }
                Err(error) => {
                    if reopened {
                        return Err(error);
                    }
                    reopened = true;
                    // Install whatever reopened, even at a
                    // different format: the caller resamples
                    // per call from the reported format, so
                    // the next `play_pcm` is correct. Only a
                    // same-format reopen may retry this call —
                    // `samples` are in the old format.
                    let same_format = open_output_stream().is_ok_and(|new_stream| {
                        let (rate, stream_channels) = negotiated(&new_stream);
                        let same = rate == self.sample_rate.load(Ordering::Acquire)
                            && usize::from(stream_channels) == channels;
                        *stream = new_stream;
                        self.sample_rate.store(rate, Ordering::Release);
                        self.channels.store(stream_channels, Ordering::Release);
                        same
                    });
                    if same_format {
                        continue;
                    }
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    fn output_name(&self) -> Option<&str> {
        Some("Android speaker (AAudio)")
    }

    fn output_sample_rate(&self) -> u32 {
        self.sample_rate.load(Ordering::Acquire)
    }

    fn output_channels(&self) -> u16 {
        self.channels.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        VoiceAudioPath, VoiceAudioReadback, device_id_to_apply, parse_sdk_property,
        voice_audio_path,
    };

    #[test]
    fn sdk_matrix_selects_path() {
        // API 26/27: degraded even if symbols somehow exist.
        assert_eq!(
            voice_audio_path(Some(26), true),
            VoiceAudioPath::DegradedPreApi28
        );
        assert_eq!(
            voice_audio_path(Some(27), false),
            VoiceAudioPath::DegradedPreApi28
        );
        // API 28+ with symbols: voice path.
        assert_eq!(
            voice_audio_path(Some(28), true),
            VoiceAudioPath::VoiceCommunication
        );
        assert_eq!(
            voice_audio_path(Some(35), true),
            VoiceAudioPath::VoiceCommunication
        );
        // API 28+ without symbols: degraded, not claimed.
        assert_eq!(
            voice_audio_path(Some(34), false),
            VoiceAudioPath::DegradedSymbolsMissing
        );
        // Unknown SDK: symbol presence is the proof.
        assert_eq!(
            voice_audio_path(None, true),
            VoiceAudioPath::VoiceCommunication
        );
        assert_eq!(
            voice_audio_path(None, false),
            VoiceAudioPath::DegradedSymbolsMissing
        );
    }

    #[test]
    fn device_id_only_on_voice_path() {
        assert_eq!(
            device_id_to_apply(Some(7), VoiceAudioPath::VoiceCommunication),
            Some(7)
        );
        assert_eq!(
            device_id_to_apply(Some(7), VoiceAudioPath::DegradedPreApi28),
            None
        );
        assert_eq!(
            device_id_to_apply(Some(7), VoiceAudioPath::DegradedSymbolsMissing),
            None
        );
        assert_eq!(
            device_id_to_apply(None, VoiceAudioPath::VoiceCommunication),
            None
        );
        assert_eq!(
            device_id_to_apply(Some(0), VoiceAudioPath::VoiceCommunication),
            None
        );
        assert_eq!(
            device_id_to_apply(Some(-1), VoiceAudioPath::VoiceCommunication),
            None
        );
    }

    #[test]
    fn sdk_property_parsing() {
        assert_eq!(parse_sdk_property("28"), Some(28));
        assert_eq!(parse_sdk_property(" 34\n"), Some(34));
        assert_eq!(parse_sdk_property(""), None);
        assert_eq!(parse_sdk_property("0"), None);
        assert_eq!(parse_sdk_property("unknown"), None);
    }

    #[test]
    fn degraded_readback_never_claims_voice() {
        let degraded = VoiceAudioReadback {
            sdk_int: Some(27),
            path: VoiceAudioPath::DegradedPreApi28,
            ..VoiceAudioReadback::default()
        };
        assert!(!degraded.is_voice_communication(true));
        let text = degraded.describe("input");
        assert!(text.contains("degraded"), "{text}");
        assert!(text.contains("no platform AEC preset claimed"), "{text}");
        assert!(text.contains("sdk=27"), "{text}");
    }

    #[test]
    fn voice_readback_reports_granted_values() {
        let granted = VoiceAudioReadback {
            usage: Some(2),
            content_type: Some(1),
            input_preset: Some(7),
            device_id: Some(3),
            sdk_int: Some(34),
            path: VoiceAudioPath::VoiceCommunication,
        };
        assert!(granted.is_voice_communication(true));
        let text = granted.describe("input");
        assert!(text.contains("usage=2"), "{text}");
        assert!(text.contains("preset=7"), "{text}");
        assert!(text.contains("device=3"), "{text}");
        // A HAL that granted something else is not voice,
        // whatever was requested.
        let other = VoiceAudioReadback {
            usage: Some(1),
            ..granted
        };
        assert!(!other.is_voice_communication(true));
    }
}
