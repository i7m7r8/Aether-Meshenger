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
//! `play_pcm` call, same negotiated format, and the read /
//! write retried — a dead stream must not silence the rest of
//! the call, and a reopen that negotiates a different format
//! is refused (the pipeline resamples from the format reported
//! at open).
//!
//! This module is Android-only (`#[cfg(target_os = "android")]`
//! in `lib.rs`); it cannot be exercised on a host build, and the
//! app must surface its errors instead of faking audio.

use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ndk::audio::{
    AudioDirection, AudioFormat, AudioPerformanceMode, AudioStream, AudioStreamBuilder,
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

/// Open an AAudio input stream for the microphone.
///
/// Deliberately uses only the AAudio calls available from API 26
/// (the app's minSdk): the `VoiceCommunication` input preset and
/// the usage / content-type setters are API 28 in the `ndk`
/// crate, so requesting them would break the stream open (or the
/// library load) on API 26/27 devices. The pipeline resamples
/// whatever the device negotiates, so the stream still works;
/// device echo cancellation is simply not requested.
///
/// # Errors
///
/// Returns `MediaError::AudioUnavailable` when the stream cannot
/// be opened or started.
fn open_input_stream() -> Result<AudioStream> {
    let stream = AudioStreamBuilder::new()
        .map_err(audio_unavailable)?
        .direction(AudioDirection::Input)
        .sample_rate(OPUS_SAMPLE_RATE as i32)
        .channel_count(2)
        .format(AudioFormat::PCM_I16)
        .performance_mode(AudioPerformanceMode::LowLatency)
        .open_stream()
        .map_err(audio_unavailable)?;
    stream.request_start().map_err(audio_unavailable)?;
    Ok(stream)
}

/// Open an AAudio output stream for the speaker.
///
/// Same API-26 restriction as [`open_input_stream`]: no usage /
/// content-type setters (API 28), so the stream is plain
/// playback; the call pipeline still routes remote audio to it.
///
/// # Errors
///
/// Returns `MediaError::AudioUnavailable` when the stream cannot
/// be opened or started.
fn open_output_stream() -> Result<AudioStream> {
    let stream = AudioStreamBuilder::new()
        .map_err(audio_unavailable)?
        .direction(AudioDirection::Output)
        .sample_rate(OPUS_SAMPLE_RATE as i32)
        .channel_count(2)
        .format(AudioFormat::PCM_I16)
        .performance_mode(AudioPerformanceMode::LowLatency)
        .open_stream()
        .map_err(audio_unavailable)?;
    stream.request_start().map_err(audio_unavailable)?;
    Ok(stream)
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
    /// Returns `MediaError::AudioUnavailable` when the AAudio
    /// input stream cannot be opened or started.
    pub fn new() -> Result<Self> {
        let stream = open_input_stream()?;
        let (sample_rate, channels) = negotiated(&stream);
        Ok(Self {
            stream,
            pending: VecDeque::new(),
            sample_rate,
            channels,
        })
    }
}

impl MicSource for AndroidMic {
    fn capture_frame(&mut self) -> Result<Vec<i16>> {
        let want = self.frame_len();
        let deadline = Instant::now() + CAPTURE_TIMEOUT;
        let channels = usize::from(self.channels);
        // One reopen per call: a stream that dies on every read
        // must not spin stream opens until the deadline.
        let mut reopened = false;
        while self.pending.len() < want {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(MediaError::AudioUnavailable(
                    "timed out waiting for audio input".to_string(),
                ));
            }
            let need_frames = ((want - self.pending.len()) / channels).min(MAX_FFI_FRAMES);
            if need_frames == 0 {
                break;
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
                    continue;
                }
                Ok(frames) if frames < 0 => {
                    return Err(MediaError::AudioUnavailable(
                        "audio input read returned a negative frame count".to_string(),
                    ));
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
                // A dead stream (route change, device switch,
                // Bluetooth connect) must not silence the rest
                // of the call: reopen once, same format, and
                // retry the read. A reopen that negotiates a
                // different rate / channel count is refused —
                // the pipeline resamples from the format this
                // mic reported at open, and the pending samples
                // are in that format — so the error stands and
                // the mic loop retries on the next frame.
                Err(error) => {
                    if reopened {
                        return Err(audio_unavailable(error));
                    }
                    reopened = true;
                    let same_format = open_input_stream().is_ok_and(|stream| {
                        let (rate, stream_channels) = negotiated(&stream);
                        if rate == self.sample_rate && stream_channels == self.channels {
                            self.stream = stream;
                            true
                        } else {
                            false
                        }
                    });
                    if same_format {
                        continue;
                    }
                    return Err(audio_unavailable(error));
                }
            }
        }
        let take = want.min(self.pending.len());
        Ok(self.pending.drain(..take).collect())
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
    sample_rate: u32,
    channels: u16,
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
            sample_rate,
            channels,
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
        let channels = usize::from(self.channels);
        let total_frames = samples.len() / channels;
        let mut written_frames = 0usize;
        // One reopen per call, as for the microphone: a dead
        // stream (route change, device switch) is reopened
        // once, same format, and the write retried — a stream
        // that dies on every write must not spin stream opens.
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
                / i64::from(self.sample_rate.max(1));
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
                Ok(frames) if frames < 0 => {
                    return Err(MediaError::AudioUnavailable(
                        "audio output write returned a negative frame count".to_string(),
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
                    let same_format = open_output_stream().is_ok_and(|new_stream| {
                        let (rate, stream_channels) = negotiated(&new_stream);
                        if rate == self.sample_rate && stream_channels == self.channels {
                            *stream = new_stream;
                            true
                        } else {
                            false
                        }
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
        self.sample_rate
    }

    fn output_channels(&self) -> u16 {
        self.channels
    }
}
