//! Call quality coach + local PiP audio ring (innovation
//! slice): turns the pipeline's own measured counters into
//! one honest grade and at most one actionable tip, instead
//! of a raw stats dump nobody reads mid-call. Every input is
//! measured (`PipelineStats`, applied adaptation loss, local
//! mic RMS); nothing is invented, and "unknown" stays
//! unknown — before packets flow the coach says so rather
//! than grading a call that has not started.
//!
//! The local ring mirrors the group-tile ring for the 1:1
//! PiP / audio avatar: sqrt curve, muted is exactly dark,
//! fast attack and slow decay so a syllable pulses instead
//! of flickering at the 8 Hz repaint cadence.

use std::sync::Mutex;

/// Measured inputs for one coach sample.
#[derive(Clone, Copy, Debug, Default)]
#[expect(clippy::struct_excessive_bools)] // measured facts, each bool independent
pub struct CoachInput {
    pub connected: bool,
    pub muted: bool,
    pub has_mic: bool,
    pub sent_audio_packets: u64,
    pub remote_audio_frames: u64,
    /// Local mic RMS 0.0..1.0 (0 while muted by construction).
    pub local_level: f32,
    /// Measured packet loss permille, when adaptation knows.
    pub loss_permille: Option<u16>,
    /// Measured remote-audio jitter, ms (0 until packets).
    pub jitter_ms: f32,
    pub video_on: bool,
    /// Adaptive VP8 target; 0 = audio-only rung / unknown.
    pub video_bps: u64,
    pub speakerphone: bool,
    /// Cumulative echo-suppressed mic frames this call.
    pub echo_suppressed_frames: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoachGrade {
    /// Not enough measured signal to grade honestly.
    Measuring,
    Excellent,
    Good,
    Fair,
    Poor,
}

impl CoachGrade {
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Measuring => "measuring",
            Self::Excellent => "excellent",
            Self::Good => "good",
            Self::Fair => "fair",
            Self::Poor => "poor",
        }
    }
}

/// One actionable tip, most important first. `None` means
/// the call needs nothing from the user right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoachTip {
    None,
    Measuring,
    NoMic,
    Muted,
    MicQuiet,
    LossyTurnVideoOff,
    LossyMoveCloser,
    Jittery,
    EchoUseEarphones,
    VideoReducedForAudio,
    WaitingPeerAudio,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoachAdvice {
    pub grade: CoachGrade,
    pub tip: CoachTip,
}

/// Pure assessment of one sample. `quiet_samples` is how
/// many consecutive unmuted samples the mic stayed near
/// silence (the caller counts; ~8 Hz, so 32 ≈ 4 s) — a
/// single quiet sample is just a pause between words.
#[must_use]
pub fn assess(input: &CoachInput, quiet_samples: u32) -> CoachAdvice {
    if !input.connected || (input.sent_audio_packets == 0 && input.remote_audio_frames == 0) {
        return CoachAdvice {
            grade: CoachGrade::Measuring,
            tip: CoachTip::Measuring,
        };
    }
    if !input.has_mic {
        return CoachAdvice {
            grade: CoachGrade::Poor,
            tip: CoachTip::NoMic,
        };
    }
    let loss = input.loss_permille.unwrap_or(0);
    let jitter = if input.jitter_ms.is_finite() {
        input.jitter_ms.max(0.0)
    } else {
        0.0
    };
    // Score from measured impairments only.
    let grade = if loss >= 80 || jitter >= 120.0 {
        CoachGrade::Poor
    } else if loss >= 30 || jitter >= 60.0 {
        CoachGrade::Fair
    } else if loss >= 10 || jitter >= 30.0 {
        CoachGrade::Good
    } else {
        CoachGrade::Excellent
    };
    let tip = if input.muted {
        CoachTip::Muted
    } else if quiet_samples >= 32 && input.local_level < 0.02 {
        CoachTip::MicQuiet
    } else if loss >= 30 && input.video_on {
        CoachTip::LossyTurnVideoOff
    } else if loss >= 30 {
        CoachTip::LossyMoveCloser
    } else if jitter >= 60.0 {
        CoachTip::Jittery
    } else if input.speakerphone && input.echo_suppressed_frames >= 50 {
        CoachTip::EchoUseEarphones
    } else if input.video_on && input.video_bps > 0 && input.video_bps < 200_000 {
        CoachTip::VideoReducedForAudio
    } else if input.remote_audio_frames == 0 {
        CoachTip::WaitingPeerAudio
    } else {
        CoachTip::None
    };
    CoachAdvice { grade, tip }
}

/// Smoothing state: grade changes need 3 consecutive
/// samples (a single loss spike must not flash "Poor"),
/// except dropping to Poor, which is immediate — hiding a
/// real collapse for half a second helps nobody. Recovery
/// is always gradual. The ring attacks fast, decays slow.
#[derive(Debug, Default)]
pub struct CallCoach {
    shown: Option<CoachGrade>,
    pending: Option<(CoachGrade, u8)>,
    quiet_samples: u32,
    ring: f32,
}

impl CallCoach {
    /// Clear all smoothing/ring state for the next call:
    /// no grade, quiet count or ring level may leak from
    /// the previous episode into a fresh one.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Feed one sample; returns (advice to show, ring 0..1).
    pub fn sample(&mut self, input: &CoachInput) -> (CoachAdvice, f32) {
        if input.connected && !input.muted && input.has_mic && input.local_level < 0.02 {
            self.quiet_samples = self.quiet_samples.saturating_add(1);
        } else {
            self.quiet_samples = 0;
        }
        let raw = assess(input, self.quiet_samples);
        let shown = match self.shown {
            None => raw.grade,
            Some(current) if current == raw.grade => {
                self.pending = None;
                current
            }
            Some(current) if raw.grade == CoachGrade::Poor && current != CoachGrade::Measuring => {
                self.pending = None;
                raw.grade
            }
            Some(current) => {
                let count = match self.pending {
                    Some((grade, n)) if grade == raw.grade => n + 1,
                    _ => 1,
                };
                if count >= 3 || current == CoachGrade::Measuring {
                    self.pending = None;
                    raw.grade
                } else {
                    self.pending = Some((raw.grade, count));
                    current
                }
            }
        };
        self.shown = Some(shown);
        // Ring: sqrt curve like group tiles; muted dark.
        let target = if input.muted || !input.local_level.is_finite() {
            0.0
        } else {
            input.local_level.clamp(0.0, 1.0).sqrt()
        };
        self.ring = if target > self.ring {
            target
        } else {
            self.ring * 0.72
        };
        if self.ring < 0.01 {
            self.ring = 0.0;
        }
        (
            CoachAdvice {
                grade: shown,
                tip: raw.tip,
            },
            self.ring,
        )
    }
}

/// Process-wide coach (one call at a time, UI-thread fed).
static COACH: Mutex<Option<CallCoach>> = Mutex::new(None);

/// Sample the shared coach; `None` input resets it (call
/// ended) and returns the measuring advice with a dark ring.
pub fn sample_shared(input: Option<&CoachInput>) -> (CoachAdvice, f32) {
    let Ok(mut guard) = COACH.lock() else {
        return (
            CoachAdvice {
                grade: CoachGrade::Measuring,
                tip: CoachTip::Measuring,
            },
            0.0,
        );
    };
    if let Some(input) = input {
        guard.get_or_insert_with(CallCoach::default).sample(input)
    } else {
        // Call ended: reset in place so the next episode
        // starts from a clean coach, not this call's
        // grade/quiet/ring state.
        guard.get_or_insert_with(CallCoach::default).reset();
        (
            CoachAdvice {
                grade: CoachGrade::Measuring,
                tip: CoachTip::Measuring,
            },
            0.0,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live() -> CoachInput {
        CoachInput {
            connected: true,
            has_mic: true,
            sent_audio_packets: 500,
            remote_audio_frames: 480,
            local_level: 0.3,
            loss_permille: Some(2),
            jitter_ms: 8.0,
            ..CoachInput::default()
        }
    }

    #[test]
    fn measuring_until_packets_flow() {
        let mut input = live();
        input.sent_audio_packets = 0;
        input.remote_audio_frames = 0;
        assert_eq!(assess(&input, 0).grade, CoachGrade::Measuring);
        input.connected = false;
        input.sent_audio_packets = 10;
        assert_eq!(assess(&input, 0).tip, CoachTip::Measuring);
    }

    #[test]
    fn grades_follow_measured_impairments() {
        assert_eq!(assess(&live(), 0).grade, CoachGrade::Excellent);
        let mut input = live();
        input.loss_permille = Some(15);
        assert_eq!(assess(&input, 0).grade, CoachGrade::Good);
        input.loss_permille = Some(40);
        input.video_on = true;
        let advice = assess(&input, 0);
        assert_eq!(advice.grade, CoachGrade::Fair);
        assert_eq!(advice.tip, CoachTip::LossyTurnVideoOff);
        input.loss_permille = Some(120);
        assert_eq!(assess(&input, 0).grade, CoachGrade::Poor);
        let mut input = live();
        input.jitter_ms = 90.0;
        assert_eq!(assess(&input, 0).tip, CoachTip::Jittery);
    }

    #[test]
    fn mic_tips_need_sustained_quiet_and_mute_wins() {
        let mut input = live();
        input.local_level = 0.0;
        assert_eq!(assess(&input, 10).tip, CoachTip::None);
        assert_eq!(assess(&input, 40).tip, CoachTip::MicQuiet);
        input.muted = true;
        assert_eq!(assess(&input, 40).tip, CoachTip::Muted);
        input.has_mic = false;
        input.muted = false;
        assert_eq!(assess(&input, 0).tip, CoachTip::NoMic);
    }

    #[test]
    fn grade_hysteresis_and_ring_decay() {
        let mut coach = CallCoach::default();
        let (advice, ring) = coach.sample(&live());
        assert_eq!(advice.grade, CoachGrade::Excellent);
        assert!(ring > 0.5);
        // One fair sample must not flash the grade down...
        let mut fair = live();
        fair.loss_permille = Some(40);
        fair.local_level = 0.0;
        assert_eq!(coach.sample(&fair).0.grade, CoachGrade::Excellent);
        assert_eq!(coach.sample(&fair).0.grade, CoachGrade::Excellent);
        // ...the third consecutive one does.
        assert_eq!(coach.sample(&fair).0.grade, CoachGrade::Fair);
        // Poor is immediate.
        let mut poor = live();
        poor.loss_permille = Some(200);
        assert_eq!(coach.sample(&poor).0.grade, CoachGrade::Poor);
        // Ring decays instead of snapping off, muted is dark.
        let mut quiet = live();
        quiet.local_level = 0.0;
        let (_, ring1) = coach.sample(&quiet);
        assert!(ring1 > 0.0 && ring1 < ring);
        quiet.muted = true;
        let mut last = ring1;
        for _ in 0..20 {
            last = coach.sample(&quiet).1;
        }
        assert_eq!(last, 0.0);
        // Reset (call ended): the next episode grades from
        // its own first sample, with no hysteresis or ring
        // carried over from the previous call.
        coach.reset();
        let (advice, ring) = coach.sample(&fair);
        assert_eq!(advice.grade, CoachGrade::Fair);
        assert_eq!(ring, 0.0);
    }
}
