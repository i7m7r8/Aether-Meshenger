//! Microphone voice processing: voice-activity detection,
//! noise-floor tracking with a soft noise gate, and slow
//! automatic gain control with a limiter.
//!
//! Why this exists (Jami core analysis, clean-room): Jami's
//! audio path runs capture through WebRTC-style audio
//! processing (noise suppression, gain control, voice
//! activity) before encoding. Aether previously encoded the
//! raw microphone (plus residual echo suppression only), so
//! a quiet talker stayed quiet, a loud talker clipped, and
//! steady fan/traffic noise was encoded and sent at full
//! level in every silence gap. This module is Aether's own
//! pure-Rust equivalent for the 20 ms / 48 kHz stereo Opus
//! frame the pipeline already produces.
//!
//! Honest limits: this is envelope-domain processing, not
//! spectral noise suppression and not a neural denoiser. It
//! attenuates steady noise *between* speech (soft gate
//! driven by a tracked noise floor) and normalises speech
//! level slowly; it does not remove noise that overlaps
//! speech, and every threshold errs toward preserving
//! speech — a gated syllable is a worse failure than a
//! little audible room tone.
//!
//! Order in the pipeline: residual echo suppression first
//! (it needs the un-gated mic), then this processor, then
//! Opus encode. The speaking level the UI shows is measured
//! after processing, so the indicator matches what the peer
//! actually hears.

/// Target speech RMS the AGC steers toward, as a fraction
/// of full scale (about -20 dBFS: headroom for peaks).
pub const TARGET_RMS: f32 = 0.10;
/// Largest AGC boost: +12 dB. Beyond this a quiet room's
/// noise floor would be amplified into audibility.
pub const MAX_AGC_GAIN: f32 = 4.0;
/// Smallest AGC gain: -12 dB for a very loud talker.
pub const MIN_AGC_GAIN: f32 = 0.25;
/// Soft-limiter ceiling, fraction of full scale.
pub const LIMITER_CEILING: f32 = 0.98;
/// Frames of hangover after speech ends before the gate may
/// close (10 x 20 ms = 200 ms, covers inter-word gaps).
pub const VAD_HANGOVER_FRAMES: u32 = 10;
/// Gate attenuation floor for steady noise between speech:
/// -18 dB, not silence — full muting sounds like a dropped
/// call and destroys comfort-noise continuity.
pub const GATE_FLOOR_GAIN: f32 = 0.125;

/// What the processor decided about one frame (diagnostics
/// and tests; the pipeline only needs the processed PCM).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VoiceFrameInfo {
    /// Frame RMS before processing, fraction of full scale.
    pub input_rms: f32,
    /// Tracked steady-noise floor, fraction of full scale.
    pub noise_floor_rms: f32,
    /// Whether the frame counts as speech (incl. hangover).
    pub speech: bool,
    /// Total gain applied (AGC x gate), linear.
    pub applied_gain: f32,
}

/// slice7: user voice-processing toggles (settings UI ->
/// pipeline). All default on, matching the pre-toggle
/// behaviour. `aec` gates the pipeline's residual echo
/// suppressor (the platform AEC preset is separate and
/// not user-toggleable here); `ns` the noise gate, `vad`
/// speech detection/hangover, `agc` gain control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four independent user settings toggles, one per processing stage"
)]
pub struct VoiceProcessingToggles {
    pub ns: bool,
    pub agc: bool,
    pub vad: bool,
    pub aec: bool,
}

impl Default for VoiceProcessingToggles {
    fn default() -> Self {
        Self {
            ns: true,
            agc: true,
            vad: true,
            aec: true,
        }
    }
}

/// Stateful per-call microphone processor. One instance per
/// mic loop; `process` is called once per 20 ms frame.
#[derive(Debug)]
pub struct VoiceProcessor {
    /// Slow-tracked steady noise floor (RMS, 0..=1).
    noise_floor_rms: f32,
    /// Current AGC gain, slewed slowly toward its target.
    agc_gain: f32,
    /// Gate gain currently applied, ramped to avoid clicks.
    gate_gain: f32,
    /// Remaining hangover frames.
    hangover: u32,
    /// Frames processed (warm-up: floor learns fast at first).
    frames: u64,
    /// Frames classified speech (incl. hangover).
    speech_frames: u64,
    toggles: VoiceProcessingToggles, // slice7:
}

impl Default for VoiceProcessor {
    fn default() -> Self {
        Self::new()
    }
}

impl VoiceProcessor {
    /// A fresh processor: unity gain, gate open, floor at a
    /// quiet-room guess that adapts within the first second.
    #[must_use]
    pub fn new() -> Self {
        Self::with_toggles(VoiceProcessingToggles::default())
    }

    /// slice7: processor honouring the user's toggles.
    #[must_use]
    pub fn with_toggles(toggles: VoiceProcessingToggles) -> Self {
        Self {
            noise_floor_rms: 0.004,
            agc_gain: 1.0,
            gate_gain: 1.0,
            hangover: 0,
            frames: 0,
            speech_frames: 0,
            toggles,
        }
    }

    /// Current AGC gain (linear).
    #[must_use]
    pub fn agc_gain(&self) -> f32 {
        self.agc_gain
    }

    /// Tracked noise floor (RMS fraction of full scale).
    #[must_use]
    pub fn noise_floor_rms(&self) -> f32 {
        self.noise_floor_rms
    }

    /// Frames classified as speech so far.
    #[must_use]
    pub fn speech_frames(&self) -> u64 {
        self.speech_frames
    }

    /// Process one interleaved-stereo (or mono) i16 frame in
    /// place: update VAD/floor/AGC, apply gate+AGC with a
    /// per-frame gain ramp, soft-limit peaks.
    pub fn process(&mut self, pcm: &mut [i16]) -> VoiceFrameInfo {
        let input_rms = frame_rms(pcm);
        self.frames = self.frames.saturating_add(1);

        // Speech if clearly above the tracked floor. The
        // absolute term keeps a near-silent room from making
        // the threshold so low that breathing counts.
        let speech_threshold = (self.noise_floor_rms * 3.0).max(0.012);
        let voiced = input_rms > speech_threshold && zero_crossing_rate(pcm) < 0.45;
        if voiced {
            self.hangover = VAD_HANGOVER_FRAMES;
        } else if self.hangover > 0 {
            self.hangover -= 1;
        }
        let speech = !self.toggles.vad || voiced || self.hangover > 0; // slice7:
        if speech {
            self.speech_frames = self.speech_frames.saturating_add(1);
        }

        // Noise floor: learn only from non-speech, fast at
        // warm-up, slow after; fall faster than rise so a
        // noise source stopping is noticed, while speech
        // leaking into the estimate cannot pump it up.
        if !speech {
            let alpha = if self.frames < 50 {
                0.10
            } else if input_rms < self.noise_floor_rms {
                0.02
            } else {
                0.005
            };
            self.noise_floor_rms += (input_rms - self.noise_floor_rms) * alpha;
            self.noise_floor_rms = self.noise_floor_rms.clamp(0.000_5, 0.25);
        }

        // AGC: steer speech RMS toward target, slew-limited
        // (about +/-0.5 dB per frame max, slower in
        // practice) so level changes are inaudible as pumping.
        if !self.toggles.agc {
            self.agc_gain = 1.0; // slice7:
        } else if voiced && input_rms > 0.001 {
            let wanted = (TARGET_RMS / input_rms).clamp(MIN_AGC_GAIN, MAX_AGC_GAIN);
            let ratio = (wanted / self.agc_gain).clamp(0.97, 1.03);
            self.agc_gain = (self.agc_gain * ratio).clamp(MIN_AGC_GAIN, MAX_AGC_GAIN);
        }

        // Gate: open for speech, floor gain for steady
        // noise, ramped across the frame to avoid clicks.
        let gate_target = if speech || !self.toggles.ns {
            1.0
        } else {
            GATE_FLOOR_GAIN
        }; // slice7:
        let gate_from = self.gate_gain;
        // Attack fast (open within a frame), release slow
        // (close over ~5 frames after hangover expires).
        let gate_to = if gate_target > gate_from {
            gate_target
        } else {
            gate_from + (gate_target - gate_from) * 0.2
        };
        self.gate_gain = gate_to;

        let gain_from = self.agc_gain * gate_from;
        let gain_to = self.agc_gain * gate_to;
        apply_gain_limited(pcm, gain_from, gain_to);

        VoiceFrameInfo {
            input_rms,
            noise_floor_rms: self.noise_floor_rms,
            speech,
            applied_gain: gain_to,
        }
    }
}

/// RMS of an i16 frame as a fraction of full scale.
#[must_use]
pub fn frame_rms(pcm: &[i16]) -> f32 {
    if pcm.is_empty() {
        return 0.0;
    }
    let sum: f64 = pcm
        .iter()
        .map(|&s| {
            let v = f64::from(s) / 32_768.0;
            v * v
        })
        .sum();
    // Frame lengths are far below u32::MAX samples; saturate
    // rather than cast usize (precision loss on 64-bit).
    let count = f64::from(u32::try_from(pcm.len()).unwrap_or(u32::MAX));
    #[allow(clippy::cast_possible_truncation)]
    let rms = (sum / count).sqrt() as f32;
    rms
}

/// Fraction of adjacent sample pairs that change sign.
/// Voiced speech sits well below white noise (~0.5).
#[must_use]
pub fn zero_crossing_rate(pcm: &[i16]) -> f32 {
    if pcm.len() < 2 {
        return 0.0;
    }
    let crossings = pcm
        .windows(2)
        .filter(|pair| (pair[0] < 0) != (pair[1] < 0))
        .count();
    #[allow(clippy::cast_precision_loss)]
    let rate = crossings as f32 / (pcm.len() - 1) as f32;
    rate
}

/// Apply a linear gain ramp across the frame with a soft
/// limiter: below the ceiling the signal is untouched,
/// above it peaks compress asymptotically toward full
/// scale instead of hard-clipping.
fn apply_gain_limited(pcm: &mut [i16], gain_from: f32, gain_to: f32) {
    if pcm.is_empty() {
        return;
    }
    #[allow(clippy::cast_precision_loss)]
    let len = pcm.len() as f32;
    for (index, sample) in pcm.iter_mut().enumerate() {
        #[allow(clippy::cast_precision_loss)]
        let t = index as f32 / len;
        let gain = gain_from + (gain_to - gain_from) * t;
        let mut v = f32::from(*sample) / 32_768.0 * gain;
        let magnitude = v.abs();
        if magnitude > LIMITER_CEILING {
            // Soft knee: excess compresses 4:1 toward 1.0.
            let excess = magnitude - LIMITER_CEILING;
            let compressed = LIMITER_CEILING + excess / (1.0 + excess * 4.0);
            v = compressed.copysign(v);
        }
        #[allow(clippy::cast_possible_truncation)]
        let out = (v.clamp(-1.0, 1.0) * 32_767.0) as i16;
        *sample = out;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sine_frame(amplitude: f32, hz: f32) -> Vec<i16> {
        // 20 ms stereo at 48 kHz = 960 frames x 2 channels.
        let mut pcm = Vec::with_capacity(1920);
        for n in 0..960 {
            #[allow(clippy::cast_precision_loss)]
            let t = n as f32 / 48_000.0;
            #[allow(clippy::cast_possible_truncation)]
            let sample =
                (amplitude * (2.0 * std::f32::consts::PI * hz * t).sin() * 32_767.0) as i16;
            pcm.push(sample);
            pcm.push(sample);
        }
        pcm
    }

    #[test]
    fn quiet_speech_is_boosted_toward_target() {
        let mut processor = VoiceProcessor::new();
        // RMS ~0.014 (amplitude 0.02 sine): well under target.
        let mut last = None;
        for _ in 0..200 {
            let mut frame = sine_frame(0.02, 200.0);
            last = Some(processor.process(&mut frame));
            if processor.frames == 200 {
                assert!(frame_rms(&frame) > 0.05, "boosted toward 0.10 RMS");
            }
        }
        assert!(last.unwrap().speech);
        assert!(processor.agc_gain() > 2.0);
        assert!(processor.agc_gain() <= MAX_AGC_GAIN);
    }

    #[test]
    fn loud_speech_is_attenuated_and_limited() {
        let mut processor = VoiceProcessor::new();
        for _ in 0..200 {
            let mut frame = sine_frame(0.95, 200.0);
            processor.process(&mut frame);
            assert!(frame.iter().all(|&s| s.unsigned_abs() <= 32_767));
        }
        assert!(processor.agc_gain() < 0.5);
    }

    #[test]
    fn steady_noise_between_speech_is_gated_not_silenced() {
        let mut processor = VoiceProcessor::new();
        // Learn a noise floor with quiet steady tone.
        for _ in 0..100 {
            let mut frame = sine_frame(0.006, 120.0);
            processor.process(&mut frame);
        }
        // Speech burst, then noise again: after hangover the
        // gate must attenuate but not fully mute.
        for _ in 0..20 {
            let mut frame = sine_frame(0.3, 200.0);
            assert!(processor.process(&mut frame).speech);
        }
        let mut gated_rms = 0.0;
        for _ in 0..40 {
            let mut frame = sine_frame(0.006, 120.0);
            let info = processor.process(&mut frame);
            if !info.speech {
                gated_rms = frame_rms(&frame);
            }
        }
        assert!(gated_rms > 0.0, "comfort level kept, not silence");
        assert!(gated_rms < 0.004, "steady noise attenuated: {gated_rms}");
    }

    #[test]
    fn silence_stays_silence_and_floor_bounded() {
        let mut processor = VoiceProcessor::new();
        for _ in 0..100 {
            let mut frame = vec![0_i16; 1920];
            let info = processor.process(&mut frame);
            assert!(!info.speech);
            assert!(frame.iter().all(|&s| s == 0));
        }
        assert!(processor.noise_floor_rms() >= 0.000_5);
    }

    #[test]
    fn hangover_bridges_short_gaps() {
        let mut processor = VoiceProcessor::new();
        let mut frame = sine_frame(0.3, 200.0);
        assert!(processor.process(&mut frame).speech);
        // Next frame silent but inside hangover: still speech,
        // gate stays open for the next word.
        let mut quiet = vec![0_i16; 1920];
        assert!(processor.process(&mut quiet).speech);
    }
}
