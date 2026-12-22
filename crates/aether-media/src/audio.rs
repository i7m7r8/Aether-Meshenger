//! Opus audio: 48 kHz, crystal-clear voice calls.
//!
//! Opus at 48 kHz stereo, `VoIP` application, is the audio codec for
//! calls. The encoder/decoder here are thin wrappers over the `opus`
//! crate — no audio is faked: `encode_pcm` really encodes, and
//! `decode_frame` really decodes.
//!
//! Device I/O is `AudioDevice` over the `cpal` crate: the default
//! input stream feeds 20 ms frames of i16 PCM into a channel, and
//! `play_pcm` queues i16 PCM for the default output stream. When
//! no device exists, construction returns
//! `MediaError::AudioUnavailable` with the real error text.

use std::collections::VecDeque;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{Sample, SampleFormat, Stream, StreamConfig, SupportedStreamConfigRange};
use opus::{Application, Bitrate, Channels, Decoder, Encoder};

use crate::{MediaError, Result};

/// Opus sample rate (Hz). All call audio is 48 kHz.
pub const OPUS_SAMPLE_RATE: u32 = 48_000;

/// Maximum Opus frame: 120 ms at 48 kHz stereo = `11_520` samples.
pub const MAX_FRAME_SAMPLES: usize = 11_520;

/// Length of one capture/playback frame in milliseconds.
pub const AUDIO_FRAME_MILLIS: u32 = 20;

/// Largest Opus packet accepted for decode. A 120 ms frame at
/// the encoder's 128 kbit/s ceiling is under 2 KiB; 8 KiB is
/// generous headroom and keeps a remote peer from handing the
/// native decoder (whose Rust wrapper panics on lengths that
/// do not fit `c_int`) an unbounded slice.
pub const MAX_OPUS_PACKET_BYTES: usize = 8192;

/// Bounded capture channel depth (chunks). The realtime input
/// callback must never queue without bound behind a stalled
/// consumer: a full channel drops the chunk.
const CAPTURE_CHANNEL_CHUNKS: usize = 50;
/// Playback queue ceiling, in seconds of negotiated audio.
/// `play_pcm` callers pace frames in real time; anything
/// beyond this is a flooding peer / stalled device, and the
/// oldest samples are dropped instead of growing latency and
/// memory without bound.
const MAX_PLAYBACK_SECONDS: usize = 2;

// slice7: loss-driven Opus encoder policy, pure so the
// table is unit-testable without libopus state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpusLossSettings {
    /// Expected packet-loss percent handed to libopus.
    pub expected_loss_percent: u8,
    /// In-band FEC on (any expected loss).
    pub inband_fec: bool,
    /// DTX on (clean link only).
    pub dtx: bool,
    /// Encoder complexity 0..=10.
    pub complexity: i32,
}

/// slice7: map a loss estimate (percent) to encoder
/// settings. FEC from the first percent of expected loss;
/// DTX only while loss is negligible (<2%); complexity
/// steps down as loss climbs.
#[must_use]
pub const fn opus_loss_settings(percent: u8) -> OpusLossSettings {
    let percent = if percent > 100 { 100 } else { percent };
    OpusLossSettings {
        expected_loss_percent: percent,
        inband_fec: percent > 0,
        dtx: percent < 2,
        complexity: match percent {
            0..=4 => 10,
            5..=9 => 8,
            10..=19 => 6,
            _ => 4,
        },
    }
}

/// slice7: loss permille -> expected-loss percent for the
/// encoder. Unknown loss (`None`: no receiver report yet, or
/// counters reset) must NOT read as a clean link — that
/// turned FEC off and DTX on exactly when the link state
/// was unproven. Hold the last measured percent instead;
/// the caller seeds it with a protective non-zero value so
/// the first packets of a call carry FEC until a report
/// proves the link clean. Rounding, not truncation: 15
/// permille is 2% expected loss, not 1%.
#[must_use]
pub fn opus_loss_percent(loss_permille: Option<u16>, last_percent: u8) -> u8 {
    match loss_permille {
        Some(permille) => u8::try_from(((u32::from(permille) + 5) / 10).min(100)).unwrap_or(100),
        None => last_percent.min(100),
    }
}

/// slice7: `AAudio` route-reopen policy (pure, host-tested;
/// the Android backend is not compiled on the host). A
/// preferred-device generation change makes a reopen due,
/// but a failed reopen must back off instead of retrying
/// the full stream-open ladder on every 20 ms frame (mic)
/// or stamping the generation and never retrying (speaker
/// — the old code did one in each direction, so a route
/// change could either stall capture or silently stay on
/// the old device for the rest of the call).
#[must_use]
pub fn route_reopen_due(
    opened_generation: u64,
    preferred_generation: u64,
    now_millis: u64,
    next_retry_millis: u64,
) -> bool {
    opened_generation != preferred_generation && now_millis >= next_retry_millis
}

/// slice7: backoff after a failed route reopen.
pub const ROUTE_REOPEN_BACKOFF_MILLIS: u64 = 1_000;

/// Opus encoder + decoder pair.
pub struct OpusAudio {
    encoder: Encoder,
    decoder: Decoder,
    channels: Channels,
}

impl OpusAudio {
    /// Create a new Opus pair (48 kHz, stereo, `VoIP`).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn new() -> std::result::Result<Self, opus::Error> {
        Self::with_channels(Channels::Stereo)
    }

    /// Create a new Opus pair with the given channel count.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn with_channels(channels: Channels) -> std::result::Result<Self, opus::Error> {
        Ok(Self {
            encoder: Encoder::new(OPUS_SAMPLE_RATE, channels, Application::Voip)?,
            decoder: Decoder::new(OPUS_SAMPLE_RATE, channels)?,
            channels,
        })
    }

    /// Set the encoder target bitrate (adaptive call quality
    /// drives this from the ladder: 12–48 kbit/s for voice).
    /// Clamped to Opus's sane voice range so a bad decision
    /// can never make audio unintelligible or absurd.
    ///
    /// # Errors
    ///
    /// Returns an error if the encoder rejects the value.
    pub fn set_bitrate_bps(&mut self, bps: u32) -> std::result::Result<(), opus::Error> {
        let clamped = i32::try_from(bps.clamp(6_000, 128_000)).unwrap_or(32_000);
        self.encoder.set_bitrate(Bitrate::Bits(clamped))
    }

    /// Current encoder target bitrate, when it is a fixed
    /// value (`None` for Opus auto/max).
    pub fn bitrate_bps(&mut self) -> Option<u32> {
        match self.encoder.get_bitrate() {
            Ok(Bitrate::Bits(bits)) => u32::try_from(bits).ok(),
            _ => None,
        }
    }

    /// Tell the encoder the expected packet-loss percentage
    /// (0–100): above zero, in-band FEC is enabled so the
    /// peer can reconstruct a lost frame from the next one —
    /// the loss response that costs a little bitrate instead
    /// of a gap in speech.
    ///
    /// # Errors
    ///
    /// Returns an error if the encoder rejects the value.
    pub fn set_expected_loss_percent(
        &mut self,
        percent: u8,
    ) -> std::result::Result<(), opus::Error> {
        let settings = opus_loss_settings(percent);
        self.encoder
            .set_packet_loss_perc(i32::from(settings.expected_loss_percent))?;
        self.encoder.set_inband_fec(settings.inband_fec)?;
        // slice7: DTX + complexity follow the same loss
        // estimate. DTX only on a clean link: with loss,
        // DTX's sparse packets leave the decoder nothing
        // to conceal with and talk-spurt starts clip; on a
        // clean link it saves the uplink for video. (The
        // mic path's own VAD gate already silences most
        // pauses; DTX additionally stops Opus spending
        // bits describing that silence.) Complexity drops
        // as loss rises: at high loss the encoder CPU is
        // better spent on FEC redundancy than on squeezing
        // a clean-channel optimum the link will discard,
        // and lower complexity also cuts encode latency on
        // weak phones exactly when the call is struggling.
        self.encoder.set_dtx(settings.dtx)?;
        self.encoder.set_complexity(settings.complexity)
    }

    // slice7: read back the loss-driven encoder settings
    // (diagnostics + tests): `(fec, dtx, complexity,
    // expected_loss_percent)`.
    pub fn loss_settings(&mut self) -> (bool, bool, i32, i32) {
        (
            self.encoder.get_inband_fec().unwrap_or(false),
            self.encoder.get_dtx().unwrap_or(false),
            self.encoder.get_complexity().unwrap_or(-1),
            self.encoder.get_packet_loss_perc().unwrap_or(-1),
        )
    }

    /// Encode PCM samples (interleaved i16) into an Opus packet.
    /// `pcm` must be a multiple of the channel count.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    /// An `opus::Error` for inputs rejected before the native
    /// call. The `opus` crate exposes no error constructor, so
    /// elicit `OPUS_BAD_ARG` with an empty encode, which
    /// libopus rejects without touching encoder state.
    fn bad_arg(&mut self) -> opus::Error {
        let mut out = [0u8; 1];
        match self.encoder.encode(&[], &mut out) {
            Ok(_) => unreachable!("empty Opus encode must be rejected"),
            Err(error) => error,
        }
    }

    /// Encode PCM samples into an Opus packet.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn encode_pcm(&mut self, pcm: &[i16]) -> std::result::Result<Vec<u8>, opus::Error> {
        if pcm.len() > MAX_FRAME_SAMPLES {
            return Err(self.bad_arg());
        }
        let mut out = vec![0u8; 4096];
        let len = self.encoder.encode(pcm, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    /// Decode an Opus packet into PCM samples.
    /// Returns the decoded samples (interleaved i16).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn decode_frame(&mut self, packet: &[u8]) -> std::result::Result<Vec<i16>, opus::Error> {
        if packet.len() > MAX_OPUS_PACKET_BYTES {
            return Err(self.bad_arg());
        }
        let channel_count = match self.channels {
            Channels::Mono => 1,
            Channels::Stereo => 2,
        };
        let mut out = vec![0i16; MAX_FRAME_SAMPLES];
        // `decode` returns samples per channel.
        let decoded_per_channel = self.decoder.decode(packet, &mut out, false)?;
        out.truncate(decoded_per_channel * channel_count);
        Ok(out)
    }

    /// Conceal one lost 20 ms frame with Opus packet-loss
    /// concealment: the decoder extrapolates from its
    /// history instead of leaving a 20 ms hole (or worse,
    /// a click) in speech. The jitter buffer asks for
    /// this when a packet misses its playout deadline
    /// and no FEC data is available.
    ///
    /// # Errors
    ///
    /// Returns an error if the decoder rejects the
    /// concealment request.
    pub fn decode_plc(&mut self) -> std::result::Result<Vec<i16>, opus::Error> {
        let channel_count = match self.channels {
            Channels::Mono => 1,
            Channels::Stereo => 2,
        };
        let mut out = vec![0i16; MAX_FRAME_SAMPLES];
        // Empty input is libopus's PLC request; the output
        // length fixes the concealed duration at 20 ms.
        let frame_samples = 960 * channel_count;
        let decoded_per_channel = self.decoder.decode(&[], &mut out[..frame_samples], false)?;
        out.truncate(decoded_per_channel * channel_count);
        Ok(out)
    }

    /// Reconstruct one lost 20 ms frame from the *next*
    /// packet's in-band FEC data (the encoder embeds it
    /// whenever expected loss is above zero — see
    /// [`Self::set_expected_loss_percent`]). Better than
    /// PLC when available because it uses real transmitted
    /// data about the lost frame. The next packet itself
    /// must still be decoded normally afterwards; FEC
    /// decoding does not consume it.
    ///
    /// # Errors
    ///
    /// Returns an error if the packet carries no usable
    /// FEC data or the decoder rejects it — the caller
    /// then falls back to [`Self::decode_plc`].
    pub fn decode_fec(&mut self, next_packet: &[u8]) -> std::result::Result<Vec<i16>, opus::Error> {
        if next_packet.len() > MAX_OPUS_PACKET_BYTES {
            return Err(self.bad_arg());
        }
        let channel_count = match self.channels {
            Channels::Mono => 1,
            Channels::Stereo => 2,
        };
        let mut out = vec![0i16; MAX_FRAME_SAMPLES];
        let frame_samples = 960 * channel_count;
        let decoded_per_channel =
            self.decoder
                .decode(next_packet, &mut out[..frame_samples], true)?;
        out.truncate(decoded_per_channel * channel_count);
        Ok(out)
    }
}

/// Source of microphone PCM for a call: one 20 ms frame at a
/// time. Implemented by [`AudioInput`] (cpal, desktop) and by the
/// Android `AAudio` backend (`AndroidMic`, `android_audio.rs`).
/// The call pipeline owns the source on its capture thread; it
/// must be `Send` so it can move there.
pub trait MicSource: Send {
    /// Read one 20 ms frame of interleaved i16 PCM.
    ///
    /// # Errors
    ///
    /// Returns `MediaError::AudioUnavailable` when there is no
    /// input, the stream ends, or no samples arrive in time.
    fn capture_frame(&mut self) -> Result<Vec<i16>>;
    /// Samples in one `capture_frame` result.
    fn frame_len(&self) -> usize;
    /// Negotiated input sample rate in Hz.
    fn input_sample_rate(&self) -> u32;
    /// Negotiated input channel count.
    fn input_channels(&self) -> u16;
    /// Name of the input device, if any.
    fn input_name(&self) -> Option<&str>;
}

/// Sink for speaker PCM for a call. Implemented by
/// [`AudioOutput`] (cpal, desktop) and by the Android `AAudio`
/// backend (`AndroidSpeaker`, `android_audio.rs`). `Send + Sync`
/// so the pipeline can share it between the remote-audio task
/// and the ringtone thread. Callers hand it 48 kHz stereo PCM
/// unless they first read [`SpeakerSink::output_sample_rate`] /
/// [`SpeakerSink::output_channels`] and resample to match.
pub trait SpeakerSink: Send + Sync {
    /// Queue interleaved i16 PCM for playback. Returns
    /// immediately; the device drains the queue.
    ///
    /// # Errors
    ///
    /// Returns `MediaError::AudioUnavailable` when there is no
    /// output stream.
    fn play_pcm(&self, samples: &[i16]) -> Result<()>;
    /// Name of the output device, if any.
    fn output_name(&self) -> Option<&str>;
    /// Negotiated output sample rate in Hz (48 kHz when the
    /// backend does not negotiate one).
    fn output_sample_rate(&self) -> u32 {
        OPUS_SAMPLE_RATE
    }
    /// Negotiated output channel count (2 when the backend does
    /// not negotiate one).
    fn output_channels(&self) -> u16 {
        2
    }
}

/// Open the default microphone as a boxed [`MicSource`]: cpal on
/// desktop, `AAudio` on Android.
///
/// # Errors
///
/// Returns `MediaError::AudioUnavailable` when no microphone
/// exists or it cannot be opened.
pub fn create_mic() -> Result<Box<dyn MicSource>> {
    create_mic_named(None)
}

/// Open the microphone with the enumerated `name` (slice13
/// Settings picker), or the system default for `None`/empty.
/// Desktop (cpal) matches the exact enumerated name and
/// errors when it is gone, so the caller can fall back
/// honestly. Android exposes no named routing yet and the
/// Settings picker only offers the system default there, so
/// a name is never set on Android.
///
/// # Errors
///
/// Returns `MediaError::AudioUnavailable` when no microphone
/// exists or it cannot be opened.
pub fn create_mic_named(name: Option<&str>) -> Result<Box<dyn MicSource>> {
    #[cfg(target_os = "android")]
    {
        // slice7: honest — named routing not wired on
        // Android; never pretend the named device opened.
        if name.is_some_and(|name| !name.is_empty()) {
            eprintln!(
                "aether-media: named mic routing unavailable on Android, using system default"
            );
        }
        Ok(Box::new(crate::android_audio::AndroidMic::new()?))
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(Box::new(AudioInput::new_named(name)?))
    }
}

/// Open the default speaker as a boxed [`SpeakerSink`]: cpal on
/// desktop, `AAudio` on Android.
///
/// # Errors
///
/// Returns `MediaError::AudioUnavailable` when no speaker exists
/// or it cannot be opened.
pub fn create_speaker() -> Result<Box<dyn SpeakerSink>> {
    create_speaker_named(None)
}

/// Speaker counterpart of [`create_mic_named`].
///
/// # Errors
///
/// Returns `MediaError::AudioUnavailable` when no speaker
/// exists or it cannot be opened.
pub fn create_speaker_named(name: Option<&str>) -> Result<Box<dyn SpeakerSink>> {
    #[cfg(target_os = "android")]
    {
        if name.is_some_and(|name| !name.is_empty()) {
            eprintln!(
                "aether-media: named speaker routing unavailable on Android, using system default"
            );
        }
        Ok(Box::new(crate::android_audio::AndroidSpeaker::new()?))
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(Box::new(AudioOutput::new_named(name)?))
    }
}

/// Human-readable name of a cpal device, if the host reports one.
fn device_name(device: &cpal::Device) -> Option<String> {
    device
        .description()
        .ok()
        .map(|description| description.name().to_string())
}

/// Names of the input devices the default host reports.
/// Empty when there are none; enumeration never fails.
#[must_use]
pub fn list_input_devices() -> Vec<String> {
    let host = cpal::default_host();
    host.input_devices().map_or_else(
        |_| Vec::new(),
        |devices| devices.filter_map(|device| device_name(&device)).collect(),
    )
}

/// Names of the output devices the default host reports.
/// Empty when there are none; enumeration never fails.
#[must_use]
pub fn list_output_devices() -> Vec<String> {
    let host = cpal::default_host();
    host.output_devices().map_or_else(
        |_| Vec::new(),
        |devices| devices.filter_map(|device| device_name(&device)).collect(),
    )
}

/// Reject negotiated formats outside sane audio bounds. A
/// device (or driver) reporting e.g. a 4 GHz rate or 65k
/// channels would otherwise size frame buffers / queues from
/// those numbers.
fn validate_stream_format(sample_rate: u32, channels: u16) -> std::result::Result<(), MediaError> {
    if !(8_000..=192_000).contains(&sample_rate) || !(1..=8).contains(&channels) {
        return Err(MediaError::AudioUnavailable(format!(
            "unsupported audio format: {sample_rate} Hz, {channels} channels"
        )));
    }
    Ok(())
}

/// Pick a stream config for a device: 48 kHz when the device
/// reports a supported config that covers it, otherwise the
/// device's default config. Only i16/f32/u16 sample formats are
/// considered, since those are the ones this crate converts.
fn pick_config(
    device: &cpal::Device,
    input: bool,
) -> std::result::Result<(StreamConfig, SampleFormat), MediaError> {
    let default = if input {
        device
            .default_input_config()
            .map_err(|e| MediaError::AudioUnavailable(e.to_string()))?
    } else {
        device
            .default_output_config()
            .map_err(|e| MediaError::AudioUnavailable(e.to_string()))?
    };
    let ranges: Vec<SupportedStreamConfigRange> = {
        let mut collected = Vec::new();
        if input {
            if let Ok(configs) = device.supported_input_configs() {
                collected.extend(configs);
            }
        } else if let Ok(configs) = device.supported_output_configs() {
            collected.extend(configs);
        }
        collected
    };
    for range in ranges {
        let format = range.sample_format();
        let covers_48k = range.min_sample_rate() <= OPUS_SAMPLE_RATE
            && OPUS_SAMPLE_RATE <= range.max_sample_rate();
        let convertible = matches!(
            format,
            SampleFormat::I16 | SampleFormat::F32 | SampleFormat::U16
        );
        if covers_48k
            && convertible
            && let Some(chosen) = range.try_with_sample_rate(OPUS_SAMPLE_RATE)
        {
            return Ok((chosen.config(), chosen.sample_format()));
        }
    }
    Ok((default.config(), default.sample_format()))
}

/// Open the default input stream, feeding i16 chunks into `tx`.
/// Returns the stream plus its negotiated sample rate and channel
/// count.
fn open_input(
    device: &cpal::Device,
    tx: mpsc::SyncSender<Vec<i16>>,
) -> std::result::Result<(Stream, u32, u16), MediaError> {
    let (config, sample_format) = pick_config(device, true)?;
    let sample_rate = config.sample_rate;
    let channels = config.channels;
    let stream = match sample_format {
        SampleFormat::I16 => device.build_input_stream(
            config,
            move |data: &[i16], _| {
                let _ = tx.try_send(data.to_vec());
            },
            |_err| {},
            None,
        ),
        SampleFormat::F32 => device.build_input_stream(
            config,
            move |data: &[f32], _| {
                let converted: Vec<i16> = data
                    .iter()
                    .map(|sample| sample.to_sample::<i16>())
                    .collect();
                let _ = tx.try_send(converted);
            },
            |_err| {},
            None,
        ),
        SampleFormat::U16 => device.build_input_stream(
            config,
            move |data: &[u16], _| {
                let converted: Vec<i16> = data
                    .iter()
                    .map(|sample| i16::try_from(i32::from(*sample) - 32_768).unwrap_or(0))
                    .collect();
                let _ = tx.try_send(converted);
            },
            |_err| {},
            None,
        ),
        other => {
            return Err(MediaError::AudioUnavailable(format!(
                "unsupported input sample format: {other:?}"
            )));
        }
    }
    .map_err(|e| MediaError::AudioUnavailable(e.to_string()))?;
    stream
        .play()
        .map_err(|e| MediaError::AudioUnavailable(e.to_string()))?;
    Ok((stream, sample_rate, channels))
}

/// Open the default output stream, draining i16 samples from
/// `queue` (silence when the queue is empty).
fn open_output(
    device: &cpal::Device,
    queue: Arc<Mutex<VecDeque<i16>>>,
) -> std::result::Result<Stream, MediaError> {
    let (config, sample_format) = pick_config(device, false)?;
    let next_sample = move || -> i16 {
        queue
            .lock()
            .ok()
            .and_then(|mut guard| guard.pop_front())
            .unwrap_or(0)
    };
    let stream = match sample_format {
        SampleFormat::I16 => {
            let next = next_sample;
            device.build_output_stream(
                config,
                move |data: &mut [i16], _| {
                    for sample in data.iter_mut() {
                        *sample = next();
                    }
                },
                |_err| {},
                None,
            )
        }
        SampleFormat::F32 => {
            let next = next_sample;
            device.build_output_stream(
                config,
                move |data: &mut [f32], _| {
                    for sample in data.iter_mut() {
                        *sample = next().to_sample::<f32>();
                    }
                },
                |_err| {},
                None,
            )
        }
        SampleFormat::U16 => {
            let next = next_sample;
            device.build_output_stream(
                config,
                move |data: &mut [u16], _| {
                    for sample in data.iter_mut() {
                        *sample = next().to_sample::<u16>();
                    }
                },
                |_err| {},
                None,
            )
        }
        other => {
            return Err(MediaError::AudioUnavailable(format!(
                "unsupported output sample format: {other:?}"
            )));
        }
    }
    .map_err(|e| MediaError::AudioUnavailable(e.to_string()))?;
    stream
        .play()
        .map_err(|e| MediaError::AudioUnavailable(e.to_string()))?;
    Ok(stream)
}

/// Microphone capture via `cpal`: the default input stream.
///
/// The input callback pushes raw chunks into a channel;
/// `capture_frame` assembles them into 20 ms frames at the
/// negotiated sample rate (48 kHz when the device supports it).
pub struct AudioInput {
    stream: Option<Stream>,
    capture_rx: mpsc::Receiver<Vec<i16>>,
    pending: VecDeque<i16>,
    sample_rate: u32,
    channels: u16,
    name: Option<String>,
}

impl AudioInput {
    /// Open the default input stream.
    ///
    /// # Errors
    ///
    /// Returns `MediaError::AudioUnavailable` when no input
    /// device exists or it cannot be opened, with the underlying
    /// error text.
    pub fn new() -> Result<Self> {
        Self::new_named(None)
    }

    /// Open the input device with the enumerated `name`, or
    /// the default for `None`/empty (slice13).
    ///
    /// # Errors
    ///
    /// `AudioUnavailable` when the named device is gone or
    /// cannot be opened.
    pub fn new_named(name: Option<&str>) -> Result<Self> {
        let host = cpal::default_host();
        let device = match name.filter(|n| !n.is_empty()) {
            Some(wanted) => host
                .input_devices()
                .ok()
                .and_then(|mut devices| devices.find(|d| device_name(d).as_deref() == Some(wanted)))
                .ok_or_else(|| {
                    MediaError::AudioUnavailable(format!("microphone '{wanted}' is not available"))
                })?,
            None => host.default_input_device().ok_or_else(|| {
                MediaError::AudioUnavailable("no default audio input device".to_string())
            })?,
        };
        let name = device_name(&device);
        let (capture_tx, capture_rx) = mpsc::sync_channel(CAPTURE_CHANNEL_CHUNKS);
        let (stream, sample_rate, channels) = open_input(&device, capture_tx)?;
        validate_stream_format(sample_rate, channels)?;
        Ok(Self {
            stream: Some(stream),
            capture_rx,
            pending: VecDeque::new(),
            sample_rate,
            channels,
            name,
        })
    }

    /// Whether an input stream is open.
    #[must_use]
    pub fn has_input(&self) -> bool {
        self.stream.is_some()
    }
}

impl MicSource for AudioInput {
    fn capture_frame(&mut self) -> Result<Vec<i16>> {
        if self.stream.is_none() {
            return Err(MediaError::AudioUnavailable(
                "no audio input device".to_string(),
            ));
        }
        let want = self.frame_len();
        if want == 0 {
            return Err(MediaError::AudioUnavailable(
                "audio input frame length is zero".to_string(),
            ));
        }
        // Drop stale audio if the consumer stalled: capture is
        // live voice, not a recording to catch up on.
        while self.pending.len() > want.saturating_mul(10) {
            self.pending.drain(..want);
        }
        while self.pending.len() < want {
            match self.capture_rx.recv_timeout(Duration::from_millis(200)) {
                Ok(chunk) => {
                    // A single chunk larger than ~10 frames is
                    // a misbehaving backend; keep only its tail.
                    let skip = chunk.len().saturating_sub(want.saturating_mul(10));
                    self.pending.extend(chunk.into_iter().skip(skip));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(MediaError::AudioUnavailable(
                        "timed out waiting for audio input".to_string(),
                    ));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(MediaError::AudioUnavailable(
                        "audio input stream ended".to_string(),
                    ));
                }
            }
        }
        Ok(self.pending.drain(..want).collect())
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
        self.name.as_deref()
    }
}

/// Speaker playback via `cpal`: the default output stream.
///
/// `play_pcm` queues decoded PCM for the output callback, which
/// plays silence when the queue runs dry.
pub struct AudioOutput {
    stream: Option<Stream>,
    playback: Arc<Mutex<VecDeque<i16>>>,
    name: Option<String>,
    sample_rate: u32,
    channels: u16,
}

impl AudioOutput {
    /// Open the default output stream.
    ///
    /// # Errors
    ///
    /// Returns `MediaError::AudioUnavailable` when no output
    /// device exists or it cannot be opened, with the underlying
    /// error text.
    pub fn new() -> Result<Self> {
        Self::new_named(None)
    }

    /// Open the output device with the enumerated `name`, or
    /// the default for `None`/empty (slice13).
    ///
    /// # Errors
    ///
    /// `AudioUnavailable` when the named device is gone or
    /// cannot be opened.
    pub fn new_named(name: Option<&str>) -> Result<Self> {
        let host = cpal::default_host();
        let device = match name.filter(|n| !n.is_empty()) {
            Some(wanted) => host
                .output_devices()
                .ok()
                .and_then(|mut devices| devices.find(|d| device_name(d).as_deref() == Some(wanted)))
                .ok_or_else(|| {
                    MediaError::AudioUnavailable(format!("speaker '{wanted}' is not available"))
                })?,
            None => host.default_output_device().ok_or_else(|| {
                MediaError::AudioUnavailable("no default audio output device".to_string())
            })?,
        };
        let name = device_name(&device);
        let (config, _format) = pick_config(&device, false)?;
        validate_stream_format(config.sample_rate, config.channels)?;
        let playback = Arc::new(Mutex::new(VecDeque::new()));
        let stream = open_output(&device, Arc::clone(&playback))?;
        Ok(Self {
            stream: Some(stream),
            playback,
            name,
            sample_rate: config.sample_rate,
            channels: config.channels,
        })
    }

    /// Whether an output stream is open.
    #[must_use]
    pub fn has_output(&self) -> bool {
        self.stream.is_some()
    }
}

impl SpeakerSink for AudioOutput {
    fn play_pcm(&self, samples: &[i16]) -> Result<()> {
        if self.stream.is_none() {
            return Err(MediaError::AudioUnavailable(
                "no audio output device".to_string(),
            ));
        }
        let mut queue = self.playback.lock().map_err(|_| {
            MediaError::AudioUnavailable("playback queue lock poisoned".to_string())
        })?;
        let cap = usize::try_from(self.sample_rate)
            .unwrap_or(48_000)
            .saturating_mul(usize::from(self.channels.max(1)))
            .saturating_mul(MAX_PLAYBACK_SECONDS)
            .max(1);
        // Keep only the newest `cap` samples: a flooding peer
        // or stalled device drops old audio instead of growing
        // the queue (and its latency) without bound.
        let samples = &samples[samples.len().saturating_sub(cap)..];
        let overflow = (queue.len() + samples.len()).saturating_sub(cap);
        if overflow > 0 {
            let drain_count = overflow.min(queue.len());
            queue.drain(..drain_count);
        }
        queue.extend(samples.iter().copied());
        Ok(())
    }

    fn output_name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    fn output_sample_rate(&self) -> u32 {
        self.sample_rate
    }

    fn output_channels(&self) -> u16 {
        self.channels
    }
}

/// A split audio device: owned microphone half and speaker half,
/// either of which may be absent.
pub type SplitAudioDevice = (Option<Box<dyn MicSource>>, Option<Box<dyn SpeakerSink>>);

/// Real audio device: default input + output streams.
///
/// On desktop this is `cpal` (`AudioInput` / `AudioOutput`); on
/// Android it is `AAudio` (`android_audio.rs`). A device may have
/// only an input or only an output: the missing side stays `None`
/// and its methods return `MediaError::AudioUnavailable`.
/// Construction fails only when neither default device exists or
/// a present device cannot be opened.
pub struct AudioDevice {
    mic: Option<Box<dyn MicSource>>,
    speaker: Option<Box<dyn SpeakerSink>>,
    input_sample_rate: u32,
    input_channels: u16,
    input_name: Option<String>,
    output_name: Option<String>,
}

impl AudioDevice {
    /// Open the default input and output streams.
    ///
    /// # Errors
    ///
    /// Returns `MediaError::AudioUnavailable` when no audio
    /// device exists or a present device cannot be opened, with
    /// the underlying error text.
    pub fn new() -> Result<Self> {
        let mic = create_mic().ok();
        let speaker = create_speaker().ok();
        if mic.is_none() && speaker.is_none() {
            return Err(MediaError::AudioUnavailable(
                "no default audio input or output device".to_string(),
            ));
        }
        let (input_sample_rate, input_channels, input_name) =
            mic.as_ref().map_or((OPUS_SAMPLE_RATE, 1, None), |mic| {
                (
                    mic.input_sample_rate(),
                    mic.input_channels(),
                    mic.input_name().map(str::to_string),
                )
            });
        let output_name = speaker
            .as_ref()
            .and_then(|speaker| speaker.output_name())
            .map(str::to_string);
        Ok(Self {
            mic,
            speaker,
            input_sample_rate,
            input_channels,
            input_name,
            output_name,
        })
    }

    /// Split the device into its owned microphone and speaker
    /// halves, for call pipelines that run capture and playback
    /// on different threads.
    #[must_use]
    pub fn split(self) -> SplitAudioDevice {
        (self.mic, self.speaker)
    }

    /// Whether an input stream is open.
    #[must_use]
    pub fn has_input(&self) -> bool {
        self.mic.is_some()
    }

    /// Whether an output stream is open.
    #[must_use]
    pub fn has_output(&self) -> bool {
        self.speaker.is_some()
    }

    /// Name of the default input device, if any.
    #[must_use]
    pub fn input_name(&self) -> Option<&str> {
        self.input_name.as_deref()
    }

    /// Name of the default output device, if any.
    #[must_use]
    pub fn output_name(&self) -> Option<&str> {
        self.output_name.as_deref()
    }

    /// Negotiated input sample rate in Hz. Live from the
    /// microphone: a reopen (route change, fallback ladder)
    /// may renegotiate mid-stream, and a cached rate would
    /// resample every later frame wrong.
    #[must_use]
    pub fn input_sample_rate(&self) -> u32 {
        self.mic
            .as_ref()
            .map_or(self.input_sample_rate, |mic| mic.input_sample_rate())
    }

    /// Negotiated input channel count, live like
    /// [`Self::input_sample_rate`].
    #[must_use]
    pub fn input_channels(&self) -> u16 {
        self.mic
            .as_ref()
            .map_or(self.input_channels, |mic| mic.input_channels())
    }

    /// Samples in one `capture_frame` result: 20 ms of interleaved
    /// i16 at the negotiated rate and channel count.
    #[must_use]
    pub fn frame_len(&self) -> usize {
        let per_channel = self.input_sample_rate() / 1000 * AUDIO_FRAME_MILLIS;
        usize::try_from(per_channel)
            .unwrap_or(usize::MAX)
            .saturating_mul(usize::from(self.input_channels()))
    }

    /// Read one 20 ms frame of interleaved i16 PCM from the input.
    ///
    /// # Errors
    ///
    /// Returns `MediaError::AudioUnavailable` when there is no
    /// input stream, the stream ends, or no samples arrive within
    /// 200 ms.
    pub fn capture_frame(&mut self) -> Result<Vec<i16>> {
        let Some(mic) = self.mic.as_mut() else {
            return Err(MediaError::AudioUnavailable(
                "no audio input device".to_string(),
            ));
        };
        mic.capture_frame()
    }

    /// Queue interleaved i16 PCM for playback on the output
    /// stream. Returns immediately; the stream callback drains
    /// the queue.
    ///
    /// # Errors
    ///
    /// Returns `MediaError::AudioUnavailable` when there is no
    /// output stream or the playback queue is unusable.
    pub fn play_pcm(&self, samples: &[i16]) -> Result<()> {
        let Some(speaker) = self.speaker.as_ref() else {
            return Err(MediaError::AudioUnavailable(
                "no audio output device".to_string(),
            ));
        };
        speaker.play_pcm(samples)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opus_round_trip_silence() {
        let mut audio = OpusAudio::new().unwrap();
        // 20 ms of stereo silence at 48 kHz = 960 samples/channel.
        let pcm = vec![0i16; 960 * 2];
        let packet = audio.encode_pcm(&pcm).unwrap();
        assert_ne!(packet, [] as [u8; 0]);
        let decoded = audio.decode_frame(&packet).unwrap();
        assert_ne!(decoded, [] as [i16; 0]);
        // Silence should decode to (near-)silence.
        assert!(decoded.iter().all(|&s| s.abs() < 1000));
    }

    #[test]
    fn opus_round_trip_sine_wave() {
        let mut audio = OpusAudio::new().unwrap();
        // 20 ms of a real 440 Hz stereo sine at 48 kHz.
        let pcm: Vec<i16> = (0i16..960)
            .flat_map(|n| {
                let phase = f32::from(n) * 440.0 * 2.0 * std::f32::consts::PI / 48_000.0;
                // Bounded to +/-12_000 by construction, so the
                // float-to-int cast below cannot overflow.
                #[expect(clippy::cast_possible_truncation)]
                let sample = (phase.sin() * 12_000.0) as i16;
                [sample, sample]
            })
            .collect();
        assert_eq!(pcm.len(), 960 * 2);
        let input_rms = rms(pcm.as_slice());
        assert!(input_rms > 5000.0, "input RMS was {input_rms}");
        let packet = audio.encode_pcm(&pcm).unwrap();
        assert_ne!(packet.len(), 0);
        let decoded = audio.decode_frame(&packet).unwrap();
        assert_eq!(decoded.len(), 960 * 2);
        let decoded_rms = rms(decoded.as_slice());
        // The tone must survive the round trip at real amplitude,
        // not collapse to silence or noise.
        assert!(decoded_rms > 1000.0, "decoded RMS was {decoded_rms}");
        assert!(decoded.iter().any(|&s| s.abs() > 5000));
    }

    /// Root-mean-square amplitude of i16 samples.
    fn rms(samples: &[i16]) -> f64 {
        let count = f64::from(u32::try_from(samples.len()).unwrap_or(u32::MAX));
        (samples.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>() / count).sqrt()
    }

    #[test]
    fn opus_encode_rejects_nonstandard_frame_size() {
        // 957 samples per channel is not a valid Opus frame
        // (only 120/240/480/960/1920/2880 are): this is the size
        // a 22 050 Hz mic resamples 20 ms to, so the pipeline
        // normalises frames to 20 ms before encoding (see
        // `crate::pipeline::opus_frame_20ms`). A 960-sample
        // frame encodes; a 957-sample one must fail loudly
        // here, never silently in a call.
        let mut audio = OpusAudio::new().unwrap();
        assert!(audio.encode_pcm(&vec![0i16; 957 * 2]).is_err());
        assert!(audio.encode_pcm(&vec![0i16; 960 * 2]).is_ok());
    }

    #[test]
    fn opus_plc_and_fec_conceal_a_lost_frame() {
        // Sender with FEC on (loss expected), receiver
        // loses frame 2 of a loud tone: FEC from frame 3
        // must reconstruct real audio, and PLC must
        // produce a full frame — neither may return
        // silence-sized output or error.
        let mut sender = OpusAudio::new().unwrap();
        sender.set_expected_loss_percent(20).unwrap();
        let tone: Vec<i16> = (0i16..960)
            .flat_map(|n| {
                let phase = f32::from(n) * 440.0 * 2.0 * std::f32::consts::PI / 48_000.0;
                #[expect(clippy::cast_possible_truncation)]
                let sample = (phase.sin() * 12_000.0) as i16;
                [sample, sample]
            })
            .collect();
        let packets: Vec<Vec<u8>> = (0..5).map(|_| sender.encode_pcm(&tone).unwrap()).collect();
        let mut receiver = OpusAudio::new().unwrap();
        for packet in &packets[..2] {
            assert_eq!(receiver.decode_frame(packet).unwrap().len(), 960 * 2);
        }
        // Frame 2 lost; frame 3 carries its FEC.
        let fec = receiver.decode_fec(&packets[3]).unwrap();
        assert_eq!(fec.len(), 960 * 2);
        assert!(rms(&fec) > 500.0, "FEC RMS {}", rms(&fec));
        // Frame 3 itself still decodes normally after FEC.
        assert_eq!(receiver.decode_frame(&packets[3]).unwrap().len(), 960 * 2);
        let plc = receiver.decode_plc().unwrap();
        assert_eq!(plc.len(), 960 * 2);
    }

    #[test]
    fn list_audio_devices_never_fails() {
        // May be empty on a headless machine; it must not panic.
        let inputs = list_input_devices();
        let outputs = list_output_devices();
        assert!(inputs.iter().all(|name| !name.is_empty()));
        assert!(outputs.iter().all(|name| !name.is_empty()));
    }

    #[test]
    fn audio_device_open_or_reports_unavailable() {
        match AudioDevice::new() {
            Ok(device) => {
                assert!(device.has_input() || device.has_output());
                let expected = usize::try_from(device.input_sample_rate() / 50)
                    .unwrap_or(0)
                    .saturating_mul(usize::from(device.input_channels()));
                assert_eq!(device.frame_len(), expected);
            }
            Err(err) => {
                assert!(matches!(err, MediaError::AudioUnavailable(_)));
                assert_ne!(err.to_string(), "");
            }
        }
    }
    #[test]
    fn opus_bitrate_and_loss_settings_apply() {
        let mut audio = OpusAudio::new().unwrap();
        audio.set_bitrate_bps(12_000).unwrap();
        assert_eq!(audio.bitrate_bps(), Some(12_000));
        audio.set_expected_loss_percent(15).unwrap();
        // slice7: FEC on, DTX off, complexity stepped down.
        assert_eq!(audio.loss_settings(), (true, false, 6, 15));
        audio.set_expected_loss_percent(0).unwrap();
        assert_eq!(audio.loss_settings(), (false, true, 10, 0));
        audio.set_expected_loss_percent(30).unwrap();
        assert_eq!(audio.loss_settings(), (true, false, 4, 30));
        // Clamped, never absurd.
        audio.set_bitrate_bps(10_000_000).unwrap();
        assert_eq!(audio.bitrate_bps(), Some(128_000));
        let packet = audio.encode_pcm(&vec![0i16; 960 * 2]).unwrap();
        assert_ne!(packet, [] as [u8; 0]);
    }

    #[test]
    fn opus_rejects_oversized_inputs_without_panicking() {
        let mut audio = OpusAudio::new().unwrap();
        assert!(
            audio
                .encode_pcm(&vec![0i16; MAX_FRAME_SAMPLES + 2])
                .is_err()
        );
        assert!(
            audio
                .decode_frame(&vec![0u8; MAX_OPUS_PACKET_BYTES + 1])
                .is_err()
        );
        assert!(
            audio
                .decode_fec(&vec![0u8; MAX_OPUS_PACKET_BYTES + 1])
                .is_err()
        );
        // Still usable afterwards.
        let packet = audio.encode_pcm(&vec![0i16; 960 * 2]).unwrap();
        assert_eq!(audio.decode_frame(&packet).unwrap().len(), 960 * 2);
    }

    #[test]
    fn slice7_unknown_loss_holds_last_percent_not_clean() {
        // Measured loss rounds and clamps.
        assert_eq!(opus_loss_percent(Some(0), 5), 0);
        assert_eq!(opus_loss_percent(Some(15), 5), 2);
        assert_eq!(opus_loss_percent(Some(149), 5), 15);
        assert_eq!(opus_loss_percent(Some(1000), 5), 100);
        assert_eq!(opus_loss_percent(Some(u16::MAX), 5), 100);
        // Unknown loss holds the last measured percent:
        // FEC stays on, DTX stays off, until a report
        // proves the link clean.
        assert_eq!(opus_loss_percent(None, 5), 5);
        assert!(opus_loss_settings(opus_loss_percent(None, 5)).inband_fec);
        assert!(!opus_loss_settings(opus_loss_percent(None, 5)).dtx);
        assert_eq!(opus_loss_percent(None, 200), 100);
    }

    #[test]
    fn slice7_route_reopen_backs_off_after_failure() {
        // No generation change: never due.
        assert!(!route_reopen_due(3, 3, 10_000, 0));
        // Generation changed and no backoff pending: due.
        assert!(route_reopen_due(3, 4, 10_000, 0));
        // Failed reopen backs off, then retries — it must
        // neither storm every frame nor give up forever.
        assert!(!route_reopen_due(3, 4, 10_500, 11_000));
        assert!(route_reopen_due(3, 4, 11_000, 11_000));
    }
}
