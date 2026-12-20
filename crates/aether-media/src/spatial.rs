//! Spatial audio rooms: seat each group-call participant
//! at a fixed position on a stereo arc so voices come
//! from different directions instead of one mono pile.
//!
//! Real DSP, no model and no server: each peer's stereo
//! frame is downmixed to mono, then rendered at its seat
//! with an equal-power pan law (constant perceived
//! loudness across the arc) plus a small interaural time
//! difference — the far ear's copy is delayed by up to
//! [`MAX_ITD_SAMPLES`] samples (~0.7 ms at 48 kHz, the
//! physical maximum for a human head). Pan ramps across
//! each 20 ms frame so a seat change (someone joining /
//! leaving re-seats the arc) never clicks.
//!
//! Honest limits: this is stereo placement, not HRTF
//! binaural rendering — no elevation, no head tracking,
//! and on a phone loudspeaker the effect mostly
//! disappears (headphones are where it works; the UI
//! note says so). Seats are assigned by sorted peer id,
//! so every participant hears the same layout for the
//! same roster, and a seat only moves when the roster
//! changes.

use std::collections::VecDeque;

/// Widest seat angle, degrees either side of centre.
/// ±60° keeps voices separated without the hard-left /
/// hard-right extremes that sound unnatural for speech.
pub const MAX_SEAT_ANGLE_DEG: f32 = 60.0;

/// Maximum interaural delay in samples at 48 kHz:
/// 34 samples ≈ 0.71 ms, the physical ITD ceiling.
pub const MAX_ITD_SAMPLES: usize = 34;

/// One participant's seat on the arc.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Seat {
    /// Stereo pan, -1.0 hard left … 1.0 hard right.
    pub pan: f32,
    /// Delay applied to the far ear, in samples.
    pub itd_samples: usize,
    /// True when the left ear is the far (delayed) one,
    /// i.e. the seat is on the right side.
    pub delay_left: bool,
}

/// Seat for participant `index` of `count` on the arc.
/// One participant sits centre; two sit at ±30°; more
/// spread evenly out to ±[`MAX_SEAT_ANGLE_DEG`]. Pan is
/// `sin(angle)`, the standard projection for a source
/// on a circle around the listener.
#[must_use]
pub fn seat_for(index: usize, count: usize) -> Seat {
    if count <= 1 {
        return Seat {
            pan: 0.0,
            itd_samples: 0,
            delay_left: false,
        };
    }
    // An out-of-range index seats at the arc end rather
    // than wrapping the pan law past it.
    let index = index.min(count - 1);
    #[expect(clippy::cast_precision_loss)]
    let fraction = index as f32 / (count - 1) as f32; // 0..=1
    let spread = if count == 2 { 30.0 } else { MAX_SEAT_ANGLE_DEG };
    let angle_deg = (fraction * 2.0 - 1.0) * spread;
    let pan = angle_deg.to_radians().sin();
    // MAX_ITD_SAMPLES is 34, exact in f32.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let itd = (pan.abs() * MAX_ITD_SAMPLES as f32).round() as usize;
    Seat {
        pan,
        itd_samples: itd.min(MAX_ITD_SAMPLES),
        delay_left: pan > 0.0,
    }
}

/// Equal-power pan gains for `pan` in -1..=1: left² +
/// right² stays 1, so a voice keeps its loudness as it
/// moves across the arc (a linear law dips in the
/// centre).
#[must_use]
pub fn equal_power_gains(pan: f32) -> (f32, f32) {
    // Non-finite pan is centre, never NaN gains.
    let pan = if pan.is_finite() {
        pan.clamp(-1.0, 1.0)
    } else {
        0.0
    };
    let angle = (pan + 1.0) * std::f32::consts::FRAC_PI_4; // 0..=π/2
    (angle.cos(), angle.sin())
}

/// Per-peer spatial rendering state: the delay line for
/// the far ear and the pan the last frame ended at (for
/// click-free ramps when the seat moves).
#[derive(Debug, Default)]
pub struct SpatialVoice {
    delay: VecDeque<i16>,
    previous_pan: Option<f32>,
}

impl SpatialVoice {
    /// Empty voice, no delay history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Render one interleaved-stereo frame in place at
    /// `seat`: downmix to mono, apply the far-ear delay,
    /// then pan with a ramp from the previous frame's
    /// pan. Centre seat with no delay is a mono sum at
    /// equal power — deliberately not a pass-through, so
    /// toggling spatial on/off does not change timbre
    /// per peer, only placement.
    pub fn render(&mut self, frame: &mut [i16], seat: Seat) {
        // Seat fields are public: cap the delay at the
        // physical maximum so a bogus `itd_samples` cannot
        // grow the delay line without bound, and sanitise
        // the pan so NaN cannot poison `previous_pan` and
        // silence the voice for every later frame.
        let seat = Seat {
            pan: if seat.pan.is_finite() {
                seat.pan.clamp(-1.0, 1.0)
            } else {
                0.0
            },
            itd_samples: seat.itd_samples.min(MAX_ITD_SAMPLES),
            delay_left: seat.delay_left,
        };
        let from_pan = self
            .previous_pan
            .filter(|pan| pan.is_finite())
            .unwrap_or(seat.pan);
        // Interleaved stereo is even-length by definition;
        // an odd trailing sample has no pair and is silenced
        // rather than left as a stale full-scale click.
        if frame.len() % 2 == 1
            && let Some(last) = frame.last_mut()
        {
            *last = 0;
        }
        let pairs = frame.len() / 2;
        for pair in 0..pairs {
            let left = f32::from(frame[pair * 2]);
            let right = f32::from(frame[pair * 2 + 1]);
            // Mono downmix at -3 dB so a centred voice
            // keeps its level through the pan law.
            let mono = f32::midpoint(left, right);
            #[expect(clippy::cast_possible_truncation)]
            let mono_sample = mono.clamp(f32::from(i16::MIN), f32::from(i16::MAX)) as i16;
            self.delay.push_back(mono_sample);
            let delayed = if self.delay.len() > seat.itd_samples {
                self.delay.pop_front().unwrap_or(0)
            } else {
                0
            };
            // Keep the line bounded if the seat's delay
            // shrank (roster change): drop the excess.
            while self.delay.len() > seat.itd_samples {
                self.delay.pop_front();
            }
            #[expect(clippy::cast_precision_loss)] // pairs <= 960
            let t = if pairs > 1 {
                pair as f32 / (pairs - 1) as f32
            } else {
                1.0
            };
            let pan = from_pan + (seat.pan - from_pan) * t;
            let (gain_left, gain_right) = equal_power_gains(pan);
            // √2 restores the -3 dB downmix at centre
            // (gains 0.707 each), so spatial on/off is
            // loudness-neutral for a centred voice.
            let boost = std::f32::consts::SQRT_2;
            // The far ear hears the delayed copy; the
            // near ear hears the voice now.
            let (sample_left, sample_right) = if seat.delay_left {
                (
                    f32::from(delayed) * gain_left,
                    f32::from(mono_sample) * gain_right,
                )
            } else {
                (
                    f32::from(mono_sample) * gain_left,
                    f32::from(delayed) * gain_right,
                )
            };
            #[expect(clippy::cast_possible_truncation)]
            {
                frame[pair * 2] =
                    (sample_left * boost).clamp(f32::from(i16::MIN), f32::from(i16::MAX)) as i16;
                frame[pair * 2 + 1] =
                    (sample_right * boost).clamp(f32::from(i16::MIN), f32::from(i16::MAX)) as i16;
            }
        }
        self.previous_pan = Some(seat.pan);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seats_spread_symmetrically_and_centre_is_centre() {
        assert_eq!(seat_for(0, 1).pan, 0.0);
        let two_left = seat_for(0, 2);
        let two_right = seat_for(1, 2);
        assert!(two_left.pan < 0.0 && two_right.pan > 0.0);
        assert!((two_left.pan + two_right.pan).abs() < 1e-6);
        // 7 remote legs (audio cap 8 total): ends at ±60°.
        let first = seat_for(0, 7);
        let middle = seat_for(3, 7);
        let last = seat_for(6, 7);
        assert!((first.pan + 0.866).abs() < 0.01, "{}", first.pan);
        assert!(middle.pan.abs() < 1e-6);
        assert!((last.pan - 0.866).abs() < 0.01);
        assert!(first.itd_samples > 0 && first.itd_samples <= MAX_ITD_SAMPLES);
        assert!(!first.delay_left && last.delay_left);
    }

    #[test]
    fn equal_power_law_keeps_power_constant() {
        for pan in [-1.0, -0.5, 0.0, 0.5, 1.0] {
            let (l, r) = equal_power_gains(pan);
            assert!((l * l + r * r - 1.0).abs() < 1e-6, "pan {pan}");
        }
        let (l, r) = equal_power_gains(-1.0);
        assert!(l > 0.99 && r.abs() < 1e-6);
    }

    #[test]
    fn render_places_voice_and_delays_far_ear() {
        // Constant tone, seat hard right: right ear gets
        // it immediately, left ear only after the ITD.
        let mut voice = SpatialVoice::new();
        let mut frame = vec![10_000i16; 1920];
        voice.render(&mut frame, seat_for(6, 7));
        let right_first = frame[1];
        let left_first = frame[0];
        assert!(right_first > 5_000, "near ear loud: {right_first}");
        assert_eq!(left_first, 0, "far ear still in delay line");
        // By frame end the far ear has the tone too,
        // quieter than the near ear (pan law).
        let left_last = frame[frame.len() - 2];
        let right_last = frame[frame.len() - 1];
        assert!(left_last > 0 && left_last < right_last);
    }

    #[test]
    fn bogus_seat_values_are_bounded_and_do_not_poison() {
        assert_eq!(seat_for(99, 2), seat_for(1, 2));
        let mut voice = SpatialVoice::new();
        let mut frame = vec![10_000i16; 1920];
        voice.render(
            &mut frame,
            Seat {
                pan: f32::NAN,
                itd_samples: usize::MAX,
                delay_left: true,
            },
        );
        assert!(frame.iter().all(|sample| *sample != 0) || frame[frame.len() - 1] != 0);
        // The next, valid frame renders normally again.
        let mut frame = vec![8_000i16; 1920];
        voice.render(&mut frame, seat_for(0, 1));
        assert!((i32::from(frame[0]) - 8_000).abs() < 50, "{}", frame[0]);
        assert_eq!(equal_power_gains(f32::NAN), equal_power_gains(0.0));
    }

    #[test]
    fn odd_trailing_sample_is_silenced_not_left_stale() {
        let mut voice = SpatialVoice::new();
        let mut frame = vec![10_000i16; 1921];
        voice.render(&mut frame, seat_for(0, 1));
        assert_eq!(*frame.last().unwrap(), 0);
    }

    #[test]
    fn centre_seat_is_loudness_neutral() {
        let mut voice = SpatialVoice::new();
        let mut frame = vec![8_000i16; 1920];
        voice.render(&mut frame, seat_for(0, 1));
        // Mono 8000 -> both ears ~8000 (downmix -3dB,
        // pan 0.707, boost √2).
        assert!((i32::from(frame[0]) - 8_000).abs() < 50, "{}", frame[0]);
        assert!((i32::from(frame[1]) - 8_000).abs() < 50, "{}", frame[1]);
    }
}
