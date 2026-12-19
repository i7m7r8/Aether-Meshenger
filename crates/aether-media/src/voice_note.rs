//! Voice notes: record from the microphone, play back through the
//! speaker, and frame the Opus packets for the media transfer path.
//!
//! A voice note is a sequence of 20 ms Opus packets at 48 kHz,
//! recorded from the default microphone through the existing
//! [`crate::audio::MicSource`] / [`crate::audio::OpusAudio`] APIs
//! and played back through the existing
//! [`crate::audio::SpeakerSink`]. Recording normalises everything
//! to 48 kHz stereo (the pipeline's
//! [`crate::pipeline::resample_to_48k_stereo`] + `opus_frame_20ms`
//! helpers), so a mono mic or a 44.1 kHz device still produces a
//! standard note.
//!
//! # File format
//!
//! The framed bytes are byte-for-byte the format the app already
//! reads and writes (`encode_voice_frames` / `decode_voice_frames`
//! in `aether-app`):
//!
//! ```text
//! magic "YZOPUS1\n" (8 bytes) | channels u8 | frames:
//! u32 LE length + Opus packet, repeated.
//! ```
//!
//! Keeping the format shared means a note recorded by this module
//! plays in the app's existing player and vice versa; there is no
//! second voice-note container to keep in sync.
//!
//! # Sending
//!
//! A finished [`VoiceNote`] is sent through the app's existing
//! media path — `send_media_bytes(state, &note.file_name(),
//! &note.to_bytes(), note.transfer_kind(), Some(path))` — which
//! stores the `MediaRecord`, the `MessageRecord` (kind
//! `"voice"`), and transfers the bytes in 64 KiB chunks over P2P.
//! The in-memory message kind for the note is
//! `MessageKind::Voice { media_id, duration_secs }` (see
//! `INTEGRATION-media.md` for the exact wiring). The transfer
//! itself is the app's existing path; the ratchet-encrypted media
//! frame path (`aether-messaging::media`) covers live call frames,
//! and wiring stored-note bytes through it is a coordinator
//! follow-up, not something this module can do — it has no access
//! to the conversation's ratchet root.
//!
//! # Waveform
//!
//! While recording, the peak amplitude of each 100 ms slice of the
//! resampled 48 kHz stereo PCM is kept as one byte (0 = silence,
//! 255 = full scale) in [`VoiceNote::waveform`]. The UI draws those
//! peaks as the note's waveform; a note parsed back from bytes
//! ([`VoiceNote::from_bytes`]) has no waveform, because the framed
//! format carries packets, not PCM — the app should keep the
//! waveform alongside the media record when it stores a note it
//! just recorded (see `INTEGRATION-media.md`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use opus::Channels;

use crate::audio::{MicSource, OpusAudio, SpeakerSink, create_mic, create_speaker};
use crate::pipeline::{opus_frame_20ms, resample_from_48k_stereo, resample_to_48k_stereo};
use crate::{MediaError, Result};

/// Legacy sentinel kept for source compatibility: voice
/// notes have **no fixed duration cap** — the recorder runs
/// until the user stops it (bounded only by storage/memory).
/// One year of seconds, so legacy arithmetic on it cannot
/// overflow and any UI auto-stop keyed on it never fires in
/// practice. Do not use it as a recording limit.
pub const MAX_VOICE_NOTE_SECONDS: u64 = 365 * 24 * 60 * 60;

/// Legacy frame-count counterpart of
/// [`MAX_VOICE_NOTE_SECONDS`]; not enforced anywhere.
#[expect(clippy::cast_possible_truncation)]
// 31_536_000 s * 1000 ms / 20 ms = 1_576_800_000 frames,
// which fits even a 32-bit usize: the casts cannot truncate.
pub const MAX_VOICE_NOTE_FRAMES: usize =
    MAX_VOICE_NOTE_SECONDS as usize * 1000 / VOICE_FRAME_MILLIS as usize;

/// Length of one voice-note frame in milliseconds.
pub const VOICE_FRAME_MILLIS: u64 = 20;

/// Magic bytes at the start of a framed voice-note file.
/// Identical to the app's `VOICE_MAGIC`, by design (see the
/// module docs).
pub const VOICE_NOTE_MAGIC: &[u8; 8] = b"YZOPUS1\n";

/// Waveform buckets per second: one peak amplitude per 100 ms.
pub const WAVEFORM_BUCKETS_PER_SECOND: usize = 10;

/// Interleaved 48 kHz stereo samples in one 100 ms waveform
/// bucket: 5 frames of 20 ms, 960 samples per channel.
pub const WAVEFORM_BUCKET_SAMPLES: usize = 48_000 / WAVEFORM_BUCKETS_PER_SECOND * 2;

/// MIME type reported for a voice-note file.
pub const VOICE_NOTE_MIME: &str = "audio/opus";

/// Kind string the app's media path stores for a voice note
/// (`MediaRecord.kind` / `MessageRecord.kind`).
pub const VOICE_NOTE_KIND: &str = "voice";

/// Peak amplitude of 100 ms slices of 48 kHz stereo PCM, one
/// byte per slice (0 = silence, 255 = full scale).
///
/// `pcm` is interleaved i16 at 48 kHz stereo. A trailing partial
/// slice still produces a bucket, so the result length is
/// `ceil(pcm.len() / WAVEFORM_BUCKET_SAMPLES)`.
#[must_use]
pub fn waveform_peaks(pcm: &[i16]) -> Vec<u8> {
    let mut peaks = Vec::new();
    for slice in pcm.chunks(WAVEFORM_BUCKET_SAMPLES) {
        let peak = slice
            .iter()
            .map(|sample| sample.unsigned_abs())
            .max()
            .unwrap_or(0);
        let scaled = u32::from(peak) * 255 / 32_768;
        peaks.push(u8::try_from(scaled).unwrap_or(u8::MAX));
    }
    peaks
}

/// A finished voice note: framed Opus packets plus the metadata
/// the UI and the send path need.
#[derive(Clone, Debug)]
pub struct VoiceNote {
    /// One Opus packet per 20 ms frame, in order.
    packets: Vec<Vec<u8>>,
    /// Channel count the packets were encoded with (1 or 2).
    channels: u8,
    /// Waveform peaks (see [`waveform_peaks`]); empty for a note
    /// parsed back from bytes, which carries no PCM.
    waveform: Vec<u8>,
}

impl VoiceNote {
    /// Build a note from encoded packets. `waveform` is the peaks
    /// recorded alongside the packets (see [`waveform_peaks`]);
    /// pass an empty vec when none was recorded.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when there are no packets,
    /// a packet is empty, or `channels` is not 1 or 2.
    pub fn from_packets(packets: Vec<Vec<u8>>, channels: u8, waveform: Vec<u8>) -> Result<Self> {
        if packets.is_empty() {
            return Err(MediaError::Invalid(
                "voice note has no Opus packets".to_string(),
            ));
        }
        if channels != 1 && channels != 2 {
            return Err(MediaError::Invalid(format!(
                "voice-note channel count must be 1 or 2, got {channels}"
            )));
        }
        if packets.iter().any(Vec::is_empty) {
            return Err(MediaError::Invalid(
                "voice note contains an empty Opus packet".to_string(),
            ));
        }
        Ok(Self {
            packets,
            channels,
            waveform,
        })
    }

    /// Parse framed voice-note bytes (see the module docs) back
    /// into a note. The parsed note has no waveform — the framed
    /// format carries packets, not PCM.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when the bytes are not a
    /// voice-note file or a frame is truncated.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < VOICE_NOTE_MAGIC.len() + 1
            || &bytes[..VOICE_NOTE_MAGIC.len()] != VOICE_NOTE_MAGIC
        {
            return Err(MediaError::Invalid(
                "not a aether voice-note file".to_string(),
            ));
        }
        let channels = bytes[VOICE_NOTE_MAGIC.len()];
        if channels != 1 && channels != 2 {
            return Err(MediaError::Invalid(format!(
                "voice-note channel count must be 1 or 2, got {channels}"
            )));
        }
        let mut packets = Vec::new();
        let mut offset = VOICE_NOTE_MAGIC.len() + 1;
        while offset < bytes.len() {
            if offset + 4 > bytes.len() {
                return Err(MediaError::Invalid(
                    "voice-note frame header is truncated".to_string(),
                ));
            }
            let len = u32::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ]) as usize;
            offset += 4;
            if offset + len > bytes.len() {
                return Err(MediaError::Invalid(
                    "voice-note frame is truncated".to_string(),
                ));
            }
            packets.push(bytes[offset..offset + len].to_vec());
            offset += len;
        }
        Self::from_packets(packets, channels, Vec::new())
    }

    /// Frame the note's packets into voice-note file bytes (see
    /// the module docs). Byte-for-byte the app's
    /// `encode_voice_frames` output for the same packets.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(VOICE_NOTE_MAGIC);
        out.push(self.channels);
        for packet in &self.packets {
            out.extend_from_slice(
                &u32::try_from(packet.len())
                    .unwrap_or(u32::MAX)
                    .to_le_bytes(),
            );
            out.extend_from_slice(packet);
        }
        out
    }

    /// Opus packets, one per 20 ms frame, in order.
    #[must_use]
    pub fn packets(&self) -> &[Vec<u8>] {
        &self.packets
    }

    /// Channel count the packets were encoded with (1 or 2).
    #[must_use]
    pub fn channels(&self) -> u8 {
        self.channels
    }

    /// Number of 20 ms frames in the note.
    #[must_use]
    pub fn frame_count(&self) -> usize {
        self.packets.len()
    }

    /// Duration in milliseconds: one 20 ms frame per packet.
    #[must_use]
    pub fn duration_millis(&self) -> u64 {
        u64::try_from(self.packets.len()).unwrap_or(u64::MAX) * VOICE_FRAME_MILLIS
    }

    /// Duration in whole seconds, rounded to the nearest second
    /// (at least 1 for a non-empty note). This is the
    /// `duration_secs` of `MessageKind::Voice`.
    #[must_use]
    pub fn duration_secs(&self) -> u64 {
        ((self.duration_millis() + 500) / 1000).max(1)
    }

    /// Waveform peaks, one byte per 100 ms (see
    /// [`waveform_peaks`]). Empty for a note parsed from bytes.
    #[must_use]
    pub fn waveform(&self) -> &[u8] {
        &self.waveform
    }

    /// File name for storing / sending the note.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("voice-note-{}.opus", uuid::Uuid::now_v7())
    }

    /// Kind string for the app's media path (see
    /// [`VOICE_NOTE_KIND`]).
    #[must_use]
    pub fn transfer_kind(&self) -> &'static str {
        VOICE_NOTE_KIND
    }
}

/// Records a voice note from the microphone: one 20 ms frame at a
/// time, Opus-encoded at 48 kHz stereo, with waveform peaks kept
/// alongside. The caller drives the loop (so the UI thread can
/// stop it on a tap) and calls [`Self::finish`] to get the note.
///
/// The recorder owns the microphone for its whole lifetime; drop
/// it (or finish it) to release the device.
pub struct VoiceNoteRecorder {
    mic: Box<dyn MicSource>,
    opus: OpusAudio,
    packets: Vec<Vec<u8>>,
    waveform: Vec<u8>,
    /// Resampled PCM not yet folded into a waveform bucket.
    pending_waveform: Vec<i16>,
}

impl VoiceNoteRecorder {
    /// Open the default microphone and start a recording.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::AudioUnavailable`] when no
    /// microphone exists or it cannot be opened, and
    /// [`MediaError::Media`] when the Opus encoder cannot be
    /// created.
    pub fn new() -> Result<Self> {
        Self::from_mic(create_mic()?)
    }

    /// Start a recording from an already-opened microphone. Used
    /// by the app when it already holds a device, and by tests
    /// with a fake source.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Media`] when the Opus encoder cannot
    /// be created.
    pub fn from_mic(mic: Box<dyn MicSource>) -> Result<Self> {
        let opus = OpusAudio::new().map_err(|e| MediaError::Media(e.to_string()))?;
        Ok(Self {
            mic,
            opus,
            packets: Vec::new(),
            waveform: Vec::new(),
            pending_waveform: Vec::new(),
        })
    }

    /// Capture and encode one 20 ms frame. Always returns
    /// `Ok(true)` on success: there is no duration cap, so
    /// recording continues until the caller calls
    /// [`Self::finish`]. A frame that
    /// arrives while the microphone is momentarily silent still
    /// encodes (Opus encodes silence as a tiny packet); only a
    /// capture error ends the loop early, as an `Err`.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::AudioUnavailable`] when the
    /// microphone stops delivering frames, and
    /// [`MediaError::Media`] when Opus encoding fails.
    pub fn record_frame(&mut self) -> Result<bool> {
        let frame = self.mic.capture_frame()?;
        let rate_in = self.mic.input_sample_rate();
        let channels_in = self.mic.input_channels();
        let resampled = resample_to_48k_stereo(&frame, rate_in, channels_in);
        self.pending_waveform.extend_from_slice(&resampled);
        while self.pending_waveform.len() >= WAVEFORM_BUCKET_SAMPLES {
            let bucket: Vec<i16> = self
                .pending_waveform
                .drain(..WAVEFORM_BUCKET_SAMPLES)
                .collect();
            self.waveform.extend_from_slice(&waveform_peaks(&bucket));
        }
        let pcm = opus_frame_20ms(resampled);
        let packet = self
            .opus
            .encode_pcm(&pcm)
            .map_err(|e| MediaError::Media(e.to_string()))?;
        self.packets.push(packet);
        Ok(true)
    }

    /// Frames recorded so far.
    #[must_use]
    pub fn frames_recorded(&self) -> usize {
        self.packets.len()
    }

    /// Duration recorded so far, in milliseconds.
    #[must_use]
    pub fn duration_millis(&self) -> u64 {
        u64::try_from(self.packets.len()).unwrap_or(u64::MAX) * VOICE_FRAME_MILLIS
    }

    /// Waveform peaks recorded so far, one byte per 100 ms.
    #[must_use]
    pub fn waveform(&self) -> &[u8] {
        &self.waveform
    }

    /// Finish the recording and return the note. Any trailing
    /// partial waveform bucket is folded in first, so the
    /// waveform covers the whole note.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when nothing was recorded.
    pub fn finish(mut self) -> Result<VoiceNote> {
        if !self.pending_waveform.is_empty() {
            let pending = std::mem::take(&mut self.pending_waveform);
            self.waveform.extend_from_slice(&waveform_peaks(&pending));
        }
        VoiceNote::from_packets(self.packets, 2, self.waveform)
    }
}

/// Plays a voice note back through a speaker: decodes the Opus
/// packets and queues the PCM, paced at one 20 ms frame per frame
/// so the note plays in real time.
pub struct VoiceNotePlayer {
    note: VoiceNote,
    opus: OpusAudio,
    position: usize,
}

impl VoiceNotePlayer {
    /// Open a player for framed voice-note bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when the bytes are not a voice-note file
    /// or the Opus decoder cannot be created.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let note = VoiceNote::from_bytes(bytes)?;
        Self::from_note(note)
    }

    /// Open a player for an already-parsed note.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Media`] when the Opus decoder cannot
    /// be created.
    pub fn from_note(note: VoiceNote) -> Result<Self> {
        let channels = if note.channels() == 1 {
            Channels::Mono
        } else {
            Channels::Stereo
        };
        let opus =
            OpusAudio::with_channels(channels).map_err(|e| MediaError::Media(e.to_string()))?;
        Ok(Self {
            note,
            opus,
            position: 0,
        })
    }

    /// Number of 20 ms frames in the note.
    #[must_use]
    pub fn frame_count(&self) -> usize {
        self.note.frame_count()
    }

    /// Duration in milliseconds.
    #[must_use]
    pub fn duration_millis(&self) -> u64 {
        self.note.duration_millis()
    }

    /// Frames already played.
    #[must_use]
    pub fn position(&self) -> usize {
        self.position
    }

    /// Decode one packet to 48 kHz PCM (interleaved i16, in the
    /// note's channel count). Advances the play position.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Media`] when the packet cannot be
    /// decoded, and [`MediaError::Invalid`] past the last frame.
    pub fn decode_next(&mut self) -> Result<Vec<i16>> {
        let Some(packet) = self.note.packets().get(self.position) else {
            return Err(MediaError::Invalid(
                "voice-note playback is past the last frame".to_string(),
            ));
        };
        let packet = packet.clone();
        let pcm = self
            .opus
            .decode_frame(&packet)
            .map_err(|e| MediaError::Media(e.to_string()))?;
        self.position += 1;
        Ok(pcm)
    }

    /// Play the whole note through `sink`, one 20 ms frame per
    /// frame, until the note ends or `stop` is set. Returns
    /// `Ok(true)` when the note played to the end, `Ok(false)`
    /// when stopped early. The sink's negotiated rate / channel
    /// count is honoured (the 48 kHz stereo PCM is resampled to
    /// match); a sink that reports 48 kHz stereo gets the PCM
    /// untouched.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::AudioUnavailable`] when the speaker
    /// rejects the PCM, and [`MediaError::Media`] when a packet
    /// cannot be decoded.
    pub fn play(&mut self, sink: &dyn SpeakerSink, stop: &AtomicBool) -> Result<bool> {
        let out_rate = sink.output_sample_rate();
        let out_channels = sink.output_channels();
        while self.position < self.note.frame_count() {
            if stop.load(Ordering::SeqCst) {
                return Ok(false);
            }
            let started = Instant::now();
            let pcm = self.decode_next()?;
            // The decoder returns the note's channel count; the
            // resampler expects 48 kHz stereo in, so a mono note
            // is widened to stereo first.
            let stereo = if self.note.channels() == 1 {
                let mut widened = Vec::with_capacity(pcm.len() * 2);
                for sample in pcm {
                    widened.push(sample);
                    widened.push(sample);
                }
                widened
            } else {
                pcm
            };
            let out = resample_from_48k_stereo(&stereo, out_rate, out_channels);
            sink.play_pcm(&out)?;
            let frame = Duration::from_millis(VOICE_FRAME_MILLIS);
            std::thread::sleep(frame.saturating_sub(started.elapsed()));
        }
        Ok(true)
    }
}

/// Open the default speaker as a boxed [`SpeakerSink`]: the
/// playback side of a voice note. Thin wrapper over
/// [`create_speaker`] so callers of this module need only one
/// import.
///
/// # Errors
///
/// Returns [`MediaError::AudioUnavailable`] when no speaker
/// exists or it cannot be opened.
pub fn open_voice_speaker() -> Result<Box<dyn SpeakerSink>> {
    create_speaker()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::OPUS_SAMPLE_RATE;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// Fake microphone: replays canned 20 ms frames.
    struct TestMic {
        frames: VecDeque<Vec<i16>>,
        rate: u32,
        channels: u16,
    }

    impl TestMic {
        fn sine_frames(count: usize, rate: u32, channels: u16) -> Self {
            let per_channel = rate as usize / 50;
            let mut frames = VecDeque::new();
            for n in 0..count {
                let mut frame = Vec::with_capacity(per_channel * channels as usize);
                for i in 0..per_channel {
                    // Test helper on small frame counts: the
                    // usize/u32 -> f32 casts cannot lose precision
                    // here.
                    #[expect(clippy::cast_precision_loss)]
                    let phase = (n * per_channel + i) as f32 * 440.0 * 2.0 * std::f32::consts::PI
                        / rate as f32;
                    #[expect(clippy::cast_possible_truncation)]
                    let sample = (phase.sin() * 12_000.0) as i16;
                    for _ in 0..channels {
                        frame.push(sample);
                    }
                }
                frames.push_back(frame);
            }
            Self {
                frames,
                rate,
                channels,
            }
        }

        fn silence_frames(count: usize) -> Self {
            Self {
                frames: (0..count).map(|_| vec![0i16; 960 * 2]).collect(),
                rate: OPUS_SAMPLE_RATE,
                channels: 2,
            }
        }
    }

    impl MicSource for TestMic {
        fn capture_frame(&mut self) -> Result<Vec<i16>> {
            self.frames
                .pop_front()
                .ok_or_else(|| MediaError::AudioUnavailable("test mic out of frames".to_string()))
        }

        fn frame_len(&self) -> usize {
            (self.rate as usize / 50) * self.channels as usize
        }

        fn input_sample_rate(&self) -> u32 {
            self.rate
        }

        fn input_channels(&self) -> u16 {
            self.channels
        }

        fn input_name(&self) -> Option<&str> {
            Some("test mic")
        }
    }

    /// Fake speaker: collects everything queued for playback.
    struct TestSink {
        samples: Mutex<Vec<i16>>,
        rate: u32,
        channels: u16,
    }

    impl TestSink {
        fn new(rate: u32, channels: u16) -> Self {
            Self {
                samples: Mutex::new(Vec::new()),
                rate,
                channels,
            }
        }

        fn samples(&self) -> Vec<i16> {
            self.samples
                .lock()
                .map_or_else(|_| Vec::new(), |guard| guard.clone())
        }
    }

    impl SpeakerSink for TestSink {
        fn play_pcm(&self, samples: &[i16]) -> Result<()> {
            if let Ok(mut guard) = self.samples.lock() {
                guard.extend_from_slice(samples);
            }
            Ok(())
        }

        fn output_name(&self) -> Option<&str> {
            Some("test sink")
        }

        fn output_sample_rate(&self) -> u32 {
            self.rate
        }

        fn output_channels(&self) -> u16 {
            self.channels
        }
    }

    #[test]
    fn waveform_peaks_shape() {
        // Silence: every bucket is 0.
        let silence = vec![0i16; WAVEFORM_BUCKET_SAMPLES * 3];
        assert_eq!(waveform_peaks(&silence), vec![0, 0, 0]);
        // Full-scale constant: i16::MAX scales to 254 (floor of
        // 32767 * 255 / 32768); i16::MIN is the exact full-scale
        // peak at 255.
        let loud = vec![i16::MAX; WAVEFORM_BUCKET_SAMPLES];
        assert_eq!(waveform_peaks(&loud), vec![254]);
        let full = vec![i16::MIN; WAVEFORM_BUCKET_SAMPLES];
        assert_eq!(waveform_peaks(&full), vec![255]);
        // Half-scale constant: ~127.
        let half = vec![16_384i16; WAVEFORM_BUCKET_SAMPLES];
        assert_eq!(waveform_peaks(&half), vec![127]);
        // A trailing partial bucket still produces a peak.
        let partial = vec![i16::MAX; 100];
        assert_eq!(waveform_peaks(&partial), vec![254]);
        // Empty input: no buckets.
        assert_eq!(waveform_peaks(&[]).len(), 0);
        // A quiet-then-loud note has a rising shape.
        let mut mixed = vec![100i16; WAVEFORM_BUCKET_SAMPLES];
        mixed.extend_from_slice(&vec![20_000i16; WAVEFORM_BUCKET_SAMPLES]);
        let peaks = waveform_peaks(&mixed);
        assert_eq!(peaks.len(), 2);
        assert!(peaks[0] < peaks[1]);
        assert!(peaks[0] < 10);
        assert!(peaks[1] > 100);
    }

    #[test]
    fn duration_math() {
        // 50 frames of 20 ms = 1000 ms = 1 s.
        let packets = vec![vec![1u8; 10]; 50];
        let note = VoiceNote::from_packets(packets, 2, Vec::new()).unwrap();
        assert_eq!(note.frame_count(), 50);
        assert_eq!(note.duration_millis(), 1000);
        assert_eq!(note.duration_secs(), 1);
        // 25 frames = 500 ms rounds to 1 s (nearest, min 1).
        let packets = vec![vec![1u8; 10]; 25];
        let note = VoiceNote::from_packets(packets, 2, Vec::new()).unwrap();
        assert_eq!(note.duration_millis(), 500);
        assert_eq!(note.duration_secs(), 1);
        // 75 frames = 1500 ms = 2 s (nearest: 1.5 -> 2).
        let packets = vec![vec![1u8; 10]; 75];
        let note = VoiceNote::from_packets(packets, 2, Vec::new()).unwrap();
        assert_eq!(note.duration_secs(), 2);
        // 10 frames = 200 ms still reports 1 s, never 0.
        let packets = vec![vec![1u8; 10]; 10];
        let note = VoiceNote::from_packets(packets, 2, Vec::new()).unwrap();
        assert_eq!(note.duration_secs(), 1);
    }

    #[test]
    fn framing_round_trip_matches_app_format() {
        let packets = vec![vec![1u8, 2, 3], vec![4u8; 100], vec![5u8; 7]];
        let note = VoiceNote::from_packets(packets.clone(), 1, vec![9, 8, 7]).unwrap();
        let bytes = note.to_bytes();
        // Magic + channels + (4 + len) per frame.
        assert_eq!(&bytes[..8], VOICE_NOTE_MAGIC);
        assert_eq!(bytes[8], 1);
        assert_eq!(bytes.len(), 9 + (4 + 3) + (4 + 100) + (4 + 7));
        let parsed = VoiceNote::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.packets(), &packets);
        assert_eq!(parsed.channels(), 1);
        assert_eq!(parsed.duration_millis(), 60);
        // Waveform does not survive the framed format (no PCM).
        assert_eq!(parsed.waveform().len(), 0);
        // But the in-memory note keeps it.
        assert_eq!(note.waveform(), &[9, 8, 7]);
        assert_eq!(note.transfer_kind(), "voice");
        assert_eq!(
            std::path::Path::new(&note.file_name())
                .extension()
                .and_then(|ext| ext.to_str()),
            Some("opus")
        );
    }

    #[test]
    fn framing_rejects_bad_bytes() {
        assert!(VoiceNote::from_bytes(&[]).is_err());
        assert!(VoiceNote::from_bytes(b"NOPE").is_err());
        // Bad magic.
        let mut bytes = VoiceNote::from_packets(vec![vec![1u8; 4]], 2, Vec::new())
            .unwrap()
            .to_bytes();
        bytes[0] = b'X';
        assert!(VoiceNote::from_bytes(&bytes).is_err());
        // Bad channel count.
        let mut bytes = VoiceNote::from_packets(vec![vec![1u8; 4]], 2, Vec::new())
            .unwrap()
            .to_bytes();
        bytes[8] = 3;
        assert!(VoiceNote::from_bytes(&bytes).is_err());
        // Truncated frame header.
        let mut bytes = VoiceNote::from_packets(vec![vec![1u8; 4]], 2, Vec::new())
            .unwrap()
            .to_bytes();
        bytes.truncate(bytes.len() - 2);
        assert!(VoiceNote::from_bytes(&bytes).is_err());
        // Truncated frame body.
        let mut bytes = VoiceNote::from_packets(vec![vec![1u8; 4]], 2, Vec::new())
            .unwrap()
            .to_bytes();
        bytes.truncate(bytes.len() - 1);
        assert!(VoiceNote::from_bytes(&bytes).is_err());
        // Empty note rejected.
        assert!(VoiceNote::from_packets(Vec::new(), 2, Vec::new()).is_err());
        assert!(VoiceNote::from_packets(vec![Vec::new()], 2, Vec::new()).is_err());
        assert!(VoiceNote::from_packets(vec![vec![1u8; 4]], 0, Vec::new()).is_err());
    }

    #[test]
    fn recorder_encodes_real_opus_and_keeps_waveform() {
        let mic = TestMic::sine_frames(10, OPUS_SAMPLE_RATE, 2);
        let mut recorder = VoiceNoteRecorder::from_mic(Box::new(mic)).unwrap();
        for _ in 0..10 {
            assert!(recorder.record_frame().unwrap());
        }
        assert_eq!(recorder.frames_recorded(), 10);
        assert_eq!(recorder.duration_millis(), 200);
        // 10 frames = 200 ms = 2 waveform buckets.
        assert_eq!(recorder.waveform().len(), 2);
        // A 440 Hz tone at amplitude 12000 is clearly audible.
        assert!(recorder.waveform().iter().all(|peak| *peak > 50));
        let note = recorder.finish().unwrap();
        assert_eq!(note.frame_count(), 10);
        assert_eq!(note.channels(), 2);
        assert_eq!(note.duration_millis(), 200);
        assert_eq!(note.waveform().len(), 2);
        // The packets are real Opus: they decode back to a tone.
        let mut player = VoiceNotePlayer::from_note(note).unwrap();
        let pcm = player.decode_next().unwrap();
        assert_eq!(pcm.len(), 960 * 2);
        assert!(pcm.iter().any(|sample| sample.abs() > 5000));
    }

    #[test]
    fn recorder_handles_mono_44k_mic() {
        // A mono 44.1 kHz mic: resampled to 48 kHz stereo, still
        // 20 ms frames, still real Opus.
        let mic = TestMic::sine_frames(5, 44_100, 1);
        let mut recorder = VoiceNoteRecorder::from_mic(Box::new(mic)).unwrap();
        for _ in 0..5 {
            assert!(recorder.record_frame().unwrap());
        }
        let note = recorder.finish().unwrap();
        assert_eq!(note.frame_count(), 5);
        assert_eq!(note.channels(), 2);
        let mut player = VoiceNotePlayer::from_note(note).unwrap();
        let pcm = player.decode_next().unwrap();
        assert_eq!(pcm.len(), 960 * 2);
    }

    #[test]
    fn recorder_rejects_empty_recording() {
        let mic = TestMic::silence_frames(0);
        let recorder = VoiceNoteRecorder::from_mic(Box::new(mic)).unwrap();
        assert!(recorder.finish().is_err());
    }

    #[test]
    fn player_plays_through_fake_sink() {
        let mic = TestMic::sine_frames(5, OPUS_SAMPLE_RATE, 2);
        let mut recorder = VoiceNoteRecorder::from_mic(Box::new(mic)).unwrap();
        for _ in 0..5 {
            assert!(recorder.record_frame().unwrap());
        }
        let note = recorder.finish().unwrap();
        let bytes = note.to_bytes();
        let mut player = VoiceNotePlayer::from_bytes(&bytes).unwrap();
        assert_eq!(player.frame_count(), 5);
        assert_eq!(player.duration_millis(), 100);
        let sink = TestSink::new(OPUS_SAMPLE_RATE, 2);
        let stop = AtomicBool::new(false);
        assert!(player.play(&sink, &stop).unwrap());
        assert_eq!(player.position(), 5);
        // 5 frames of stereo PCM reached the sink.
        assert_eq!(sink.samples().len(), 5 * 960 * 2);
        assert!(sink.samples().iter().any(|sample| sample.abs() > 1000));
    }

    #[test]
    fn player_stops_early_on_flag() {
        let mic = TestMic::sine_frames(50, OPUS_SAMPLE_RATE, 2);
        let mut recorder = VoiceNoteRecorder::from_mic(Box::new(mic)).unwrap();
        for _ in 0..50 {
            assert!(recorder.record_frame().unwrap());
        }
        let note = recorder.finish().unwrap();
        let mut player = VoiceNotePlayer::from_note(note).unwrap();
        let sink = TestSink::new(OPUS_SAMPLE_RATE, 2);
        let stop = AtomicBool::new(true);
        assert!(!player.play(&sink, &stop).unwrap());
        assert_eq!(player.position(), 0);
        assert_eq!(sink.samples().len(), 0);
    }

    #[test]
    fn player_resamples_to_sink_format() {
        let mic = TestMic::sine_frames(2, OPUS_SAMPLE_RATE, 2);
        let mut recorder = VoiceNoteRecorder::from_mic(Box::new(mic)).unwrap();
        for _ in 0..2 {
            assert!(recorder.record_frame().unwrap());
        }
        let note = recorder.finish().unwrap();
        let mut player = VoiceNotePlayer::from_note(note).unwrap();
        // Mono 16 kHz sink: 2 frames -> 2 * 320 mono samples.
        let sink = TestSink::new(16_000, 1);
        let stop = AtomicBool::new(false);
        assert!(player.play(&sink, &stop).unwrap());
        assert_eq!(sink.samples().len(), 2 * 320);
    }

    #[test]
    fn no_fixed_duration_cap() {
        // Legacy sentinels are effectively unreachable, and a
        // note far past the old 10-minute / 30_000-frame cap
        // builds and frames whole.
        const _: () = assert!(MAX_VOICE_NOTE_SECONDS > 600);
        const _: () = assert!(MAX_VOICE_NOTE_FRAMES > 30_000);
        let packets = vec![vec![0xf8, 0xff, 0xfe]; 200_000];
        let note = VoiceNote::from_packets(packets, 2, Vec::new()).unwrap();
        assert_eq!(note.frame_count(), 200_000);
        assert!(note.duration_millis() > 600_000);
        assert_eq!(WAVEFORM_BUCKET_SAMPLES, 9600);
    }
}
