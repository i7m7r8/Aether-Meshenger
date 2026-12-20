//! Android audio via AAudio (`ndk::audio`): the `MicSource` /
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
//! Only AAudio calls available from API 26 (the app's minSdk)
//! are used: the `VoiceCommunication` input preset and the
//! usage / content-type setters are API 28 in the `ndk` crate,
//! so they are deliberately not requested (see
//! `open_input_stream` / `open_output_stream`).
//!
//! Both streams negotiate their real sample rate / channel count
//! at open time; the call pipeline resamples to 48 kHz stereo
//! when the device gives something else, so a device that only
//! does 44.1 kHz mono still works.
//!
//! Routing, as the API-26 AAudio surface leaves it: the output
//! stream requests no usage, so Android plays remote audio with
//! the `Media` usage — through the loudspeaker at the media
//! volume, not the earpiece — and the input stream takes the
//! default `VoiceRecognition` preset, which has no echo
//! cancellation. Neither the `VoiceCommunication` usage /
//! preset nor the content-type setters exist below API 28 in
//! the `ndk` crate, so this crate cannot request call routing
//! itself. The app must put `AudioManager` into
//! `MODE_IN_COMMUNICATION` and drive the speakerphone from the
//! Java side for true call routing (earpiece by default,
//! speakerphone on request, echo-cancelled mic); until it does,
//! a call held to the ear plays through the loudspeaker, and a
//! phone with its media volume at zero plays nothing at all.
//! This module only guarantees the streams themselves open,
//! start, and move samples.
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
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use ndk::audio::{
    AudioDirection, AudioFormat, AudioPerformanceMode, AudioSharingMode, AudioStream,
    AudioStreamBuilder, AudioStreamState,
};

use crate::audio::{AUDIO_FRAME_MILLIS, MicSource, OPUS_SAMPLE_RATE, SpeakerSink};
use crate::{MediaError, Result};

/// Timeout for one `capture_frame` call: matches the cpal
/// backend's 200 ms `recv_timeout`.
const CAPTURE_TIMEOUT: Duration = Duration::from_millis(200);
/// Frames per AAudio FFI call. The frame count handed to
/// AAudio must never exceed the buffer actually backing it
/// (the old `unwrap_or(i32::MAX)` did exactly that for huge
/// inputs), so reads/writes are chunked to this bound.
const MAX_FFI_FRAMES: usize = 8192;

/// Map an AAudio error into the media error type.
fn audio_unavailable(error: ndk::audio::AudioError) -> MediaError {
    MediaError::AudioUnavailable(error.to_string())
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
fn start_stream(stream: &AudioStream) -> Result<()> {
    stream.request_start().map_err(audio_unavailable)?;
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        match stream.state() {
            AudioStreamState::Started => return Ok(()),
            AudioStreamState::Disconnected
            | AudioStreamState::Stopped
            | AudioStreamState::Closed
            | AudioStreamState::Closing => {
                return Err(MediaError::AudioUnavailable(format!(
                    "audio stream entered {:?} state on start",
                    stream.state()
                )));
            }
            state => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(MediaError::AudioUnavailable(format!(
                        "audio stream stuck in {state:?} state on start"
                    )));
                }
                let wait_nanos = i64::try_from(remaining.as_nanos()).unwrap_or(i64::MAX);
                // A timeout here just means "still starting";
                // the deadline above bounds the loop.
                let _ = stream.wait_for_state_change(state, wait_nanos);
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
    performance: AudioPerformanceMode,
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
        performance: AudioPerformanceMode::LowLatency,
    },
    InputConfig {
        sample_rate: Some(OPUS_SAMPLE_RATE as i32),
        channels: Some(1),
        performance: AudioPerformanceMode::LowLatency,
    },
    InputConfig {
        sample_rate: Some(OPUS_SAMPLE_RATE as i32),
        channels: Some(1),
        performance: AudioPerformanceMode::None,
    },
    InputConfig {
        sample_rate: None,
        channels: None,
        performance: AudioPerformanceMode::None,
    },
];

/// An opened input stream plus the samples its probe read
/// already captured (kept, so no audio is dropped) and the
/// ladder rung that produced it.
struct OpenedInput {
    stream: AudioStream,
    probe_samples: Vec<i16>,
    config_index: usize,
}

/// Open and start one ladder rung. Only API-26 AAudio calls
/// are used (see the module docs): no input preset, usage or
/// content type.
fn try_open_input(config: InputConfig) -> Result<AudioStream> {
    let mut builder = AudioStreamBuilder::new()
        .map_err(audio_unavailable)?
        .direction(AudioDirection::Input)
        .format(AudioFormat::PCM_I16)
        .sharing_mode(AudioSharingMode::Shared)
        .performance_mode(config.performance);
    if let Some(rate) = config.sample_rate {
        builder = builder.sample_rate(rate);
    }
    if let Some(channels) = config.channels {
        builder = builder.channel_count(channels);
    }
    let stream = builder.open_stream().map_err(audio_unavailable)?;
    if stream.format() != AudioFormat::PCM_I16 {
        return Err(MediaError::AudioUnavailable(format!(
            "microphone negotiated non-i16 format {:?}",
            stream.format()
        )));
    }
    start_stream(&stream)?;
    Ok(stream)
}

/// Read the first samples from a freshly started input
/// stream, proving it actually delivers. Silence counts:
/// a muted or permission-silenced microphone still delivers
/// frames, and that is a working stream.
fn probe_input(stream: &AudioStream, channels: u16) -> Result<Vec<i16>> {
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
            Err(error) => return Err(audio_unavailable(error)),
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
    let mut first_opened: Option<OpenedInput> = None;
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
                });
            }
            Err(error) => {
                last_error = Some(error);
                if first_opened.is_none() {
                    first_opened = Some(OpenedInput {
                        stream,
                        probe_samples: Vec::new(),
                        config_index,
                    });
                }
            }
        }
    }
    match first_opened {
        Some(opened) => Ok(opened),
        None => Err(last_error.unwrap_or_else(|| {
            MediaError::AudioUnavailable("no microphone stream could be opened".to_string())
        })),
    }
}

/// Open an AAudio output stream for the speaker.
///
/// Same API-26 restriction as the input ladder: no usage /
/// content-type setters (API 28), so the stream is plain
/// playback; the call pipeline still routes remote audio to
/// it. Falls back from low-latency stereo to a device-chosen
/// stream when the preferred request cannot open or start.
///
/// # Errors
///
/// Returns `MediaError::AudioUnavailable` when no output
/// stream can be opened or started.
fn open_output_stream() -> Result<AudioStream> {
    let mut last_error: Option<MediaError> = None;
    for (rate, channels, performance) in [
        (
            Some(OPUS_SAMPLE_RATE as i32),
            Some(2),
            AudioPerformanceMode::LowLatency,
        ),
        (None, None, AudioPerformanceMode::None),
    ] {
        let mut builder = AudioStreamBuilder::new()
            .map_err(audio_unavailable)?
            .direction(AudioDirection::Output)
            .format(AudioFormat::PCM_I16)
            .sharing_mode(AudioSharingMode::Shared)
            .performance_mode(performance);
        if let Some(rate) = rate {
            builder = builder.sample_rate(rate);
        }
        if let Some(channels) = channels {
            builder = builder.channel_count(channels);
        }
        match builder.open_stream().map_err(audio_unavailable) {
            Ok(stream) if stream.format() == AudioFormat::PCM_I16 => match start_stream(&stream) {
                Ok(()) => return Ok(stream),
                Err(error) => last_error = Some(error),
            },
            Ok(stream) => {
                last_error = Some(MediaError::AudioUnavailable(format!(
                    "speaker negotiated non-i16 format {:?}",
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
fn negotiated(stream: &AudioStream) -> (u32, u16) {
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
    stream: AudioStream,
    pending: VecDeque<i16>,
    sample_rate: u32,
    channels: u16,
    /// Ladder rung the current stream came from; a reopen
    /// starts walking from the next rung so a configuration
    /// that just starved is not retried first.
    config_index: usize,
}

// Safety: `AAudioStream` is an opaque handle; AAudio stream I/O
// is safe to call from any thread, and this struct is only ever
// used from the single capture thread that owns it (created there
// by the call pipeline, dropped there too). The `ndk::audio`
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
            stream: opened.stream,
            pending: opened.probe_samples.into(),
            sample_rate,
            channels,
            config_index: opened.config_index,
        })
    }

    /// Replace the current stream with the next ladder rung
    /// that delivers (or the first that opens). The negotiated
    /// format may change; pending samples from the old format
    /// are dropped and callers re-read
    /// `input_sample_rate` / `input_channels` per frame.
    fn reopen(&mut self) -> Result<()> {
        let opened = open_input_stream(self.config_index + 1)?;
        let (sample_rate, channels) = negotiated(&opened.stream);
        self.stream = opened.stream;
        self.sample_rate = sample_rate;
        self.channels = channels;
        self.config_index = opened.config_index;
        self.pending.clear();
        self.pending.extend(opened.probe_samples);
        Ok(())
    }
}

impl MicSource for AndroidMic {
    fn capture_frame(&mut self) -> Result<Vec<i16>> {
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
            let channels = usize::from(self.channels.load(Ordering::Acquire));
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
            let read = unsafe {
                self.stream.read(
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
                        return Err(audio_unavailable(error));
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
    stream: Mutex<AudioStream>,
    /// Negotiated format; atomics because a reopen may land
    /// on a different format and `play_pcm` takes `&self`.
    sample_rate: AtomicU32,
    channels: AtomicU16,
    /// Serialises `write` calls: `play_pcm` may be called from
    /// the remote-audio task and (for the ringtone) from another
    /// thread, and AAudio writes must not interleave.
    write_lock: Mutex<()>,
}

// Safety: as for `AndroidMic`, AAudio stream I/O is safe from any
// thread; every `write` here is serialised by `write_lock`, and
// the stream is closed by `ndk::audio`'s `Drop` only when the
// last owner goes away. The stream mutex itself is only ever
// locked while `write_lock` is already held (in `play_pcm`), so
// no second lock ordering exists. The `ndk::audio` wrapper does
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
        let stream = open_output_stream()?;
        let (sample_rate, channels) = negotiated(&stream);
        Ok(Self {
            stream: Mutex::new(stream),
            sample_rate: AtomicU32::new(sample_rate),
            channels: AtomicU16::new(channels),
            write_lock: Mutex::new(()),
        })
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
                        return Err(audio_unavailable(error));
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
                    return Err(audio_unavailable(error));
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
