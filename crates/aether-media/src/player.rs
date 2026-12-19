//! In-app video player core: Signal-style playback controls
//! state machine, platform independent and unit tested.
//!
//! The app never hands a received video to a system player:
//! frames are decoded in-process (Android: `AMediaExtractor` +
//! `AMediaCodec`, see `android_player.rs`) and rendered into
//! the story / media viewer. This module owns everything the
//! controls need — play/pause, seek, mute, progress, buffering,
//! ended/replay, auto-hiding chrome — so the UI is a pure
//! projection of [`VideoPlayer`] and every transition is
//! testable without a device.

/// Playback state shown by the controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlayerState {
    /// Opened, first frame not decoded yet.
    Buffering,
    /// Playing.
    Playing,
    /// Paused by the user (or by leaving the viewer).
    Paused,
    /// Reached the end; the centre button becomes replay.
    Ended,
    /// Decode failed; `error` carries the honest reason.
    Failed,
}

/// How long the control chrome stays visible after a tap
/// while playing (Signal hides it after ~3 s).
pub const CONTROLS_HIDE_AFTER_MILLIS: u64 = 3_000;

/// One in-app video playback session's control state.
#[derive(Clone, Debug)]
pub struct VideoPlayer {
    state: PlayerState,
    position_millis: u64,
    duration_millis: u64,
    muted: bool,
    has_audio: bool,
    error: Option<String>,
    controls_shown_at_millis: u64,
}

impl VideoPlayer {
    /// A freshly opened video: buffering until the first frame.
    #[must_use]
    pub fn new(duration_millis: u64, has_audio: bool, now_millis: u64) -> Self {
        Self {
            state: PlayerState::Buffering,
            position_millis: 0,
            duration_millis,
            muted: false,
            has_audio,
            error: None,
            controls_shown_at_millis: now_millis,
        }
    }

    /// Current state.
    #[must_use]
    pub fn state(&self) -> PlayerState {
        self.state
    }

    /// Whether audio should be audible right now.
    #[must_use]
    pub fn audible(&self) -> bool {
        self.has_audio && !self.muted
    }

    /// Mute toggle state.
    #[must_use]
    pub fn muted(&self) -> bool {
        self.muted
    }

    /// Whether the clip has an audio track at all (the mute
    /// button is hidden when it does not — never a dead button).
    #[must_use]
    pub fn has_audio(&self) -> bool {
        self.has_audio
    }

    /// Failure reason, when [`PlayerState::Failed`].
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Playback position in milliseconds.
    #[must_use]
    pub fn position_millis(&self) -> u64 {
        self.position_millis
    }

    /// Clip duration in milliseconds (0 until known).
    #[must_use]
    pub fn duration_millis(&self) -> u64 {
        self.duration_millis
    }

    /// Progress 0.0..=1.0 for the seek bar.
    #[must_use]
    pub fn progress(&self) -> f32 {
        if self.duration_millis == 0 {
            return 0.0;
        }
        // Millisecond counts: f32 resolution is far finer
        // than a seek bar can show.
        #[expect(clippy::cast_precision_loss)]
        let progress = self.position_millis as f32 / self.duration_millis as f32;
        progress.clamp(0.0, 1.0)
    }

    /// First frame decoded: buffering ends, playback runs.
    pub fn on_first_frame(&mut self, now_millis: u64) {
        if self.state == PlayerState::Buffering {
            self.state = PlayerState::Playing;
            self.controls_shown_at_millis = now_millis;
        }
    }

    /// Decoder reported the real duration (extractor metadata
    /// can be missing up front).
    pub fn on_duration(&mut self, duration_millis: u64) {
        if duration_millis > 0 {
            self.duration_millis = duration_millis;
            self.position_millis = self.position_millis.min(duration_millis);
        }
    }

    /// A decoded frame/audio chunk advanced the clock.
    pub fn on_position(&mut self, position_millis: u64) {
        if self.state == PlayerState::Failed {
            return;
        }
        self.position_millis = if self.duration_millis > 0 {
            position_millis.min(self.duration_millis)
        } else {
            position_millis
        };
        if self.state == PlayerState::Buffering {
            self.state = PlayerState::Playing;
        }
    }

    /// Centre-button / tap behaviour: play ⇄ pause, and
    /// replay from the start after the end. Returns the seek
    /// target when the backend must jump (replay), else `None`.
    pub fn toggle_play(&mut self, now_millis: u64) -> Option<u64> {
        self.controls_shown_at_millis = now_millis;
        match self.state {
            PlayerState::Playing | PlayerState::Buffering => {
                self.state = PlayerState::Paused;
                None
            }
            PlayerState::Paused => {
                self.state = PlayerState::Playing;
                None
            }
            PlayerState::Ended => {
                self.position_millis = 0;
                self.state = PlayerState::Playing;
                Some(0)
            }
            PlayerState::Failed => None,
        }
    }

    /// Pause without toggling (viewer hidden, call started).
    pub fn pause(&mut self) {
        if matches!(self.state, PlayerState::Playing | PlayerState::Buffering) {
            self.state = PlayerState::Paused;
        }
    }

    /// Seek to a fraction of the duration (seek-bar tap/drag).
    /// Returns the clamped target for the backend. Seeking
    /// back from the end resumes paused-at-position, Signal
    /// style: it plays if it was playing, stays paused if not.
    pub fn seek_fraction(&mut self, fraction: f32, now_millis: u64) -> Option<u64> {
        if self.duration_millis == 0 || self.state == PlayerState::Failed {
            return None;
        }
        self.controls_shown_at_millis = now_millis;
        // Fraction is clamped to 0..=1 first, so the product
        // is a non-negative millisecond count within duration.
        #[expect(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let target = (fraction.clamp(0.0, 1.0) * self.duration_millis as f32) as u64;
        self.position_millis = target;
        if self.state == PlayerState::Ended && target < self.duration_millis {
            self.state = PlayerState::Paused;
        }
        Some(target)
    }

    /// Toggle mute; returns the new audible state.
    pub fn toggle_mute(&mut self, now_millis: u64) -> bool {
        self.controls_shown_at_millis = now_millis;
        if self.has_audio {
            self.muted = !self.muted;
        }
        self.audible()
    }

    /// Stream ended.
    pub fn on_ended(&mut self, now_millis: u64) {
        if self.state != PlayerState::Failed {
            self.state = PlayerState::Ended;
            if self.duration_millis > 0 {
                self.position_millis = self.duration_millis;
            }
            self.controls_shown_at_millis = now_millis;
        }
    }

    /// Decode/open failure: honest error, controls stay up.
    pub fn on_failed(&mut self, error: String, now_millis: u64) {
        self.state = PlayerState::Failed;
        self.error = Some(error);
        self.controls_shown_at_millis = now_millis;
    }

    /// A tap on the video surface: show the chrome (the
    /// caller decides whether the tap also toggles play —
    /// Signal: tap shows controls, centre button toggles).
    pub fn note_tap(&mut self, now_millis: u64) {
        self.controls_shown_at_millis = now_millis;
    }

    /// Whether the control chrome should be visible: always
    /// when paused/ended/failed/buffering, auto-hidden while
    /// playing after [`CONTROLS_HIDE_AFTER_MILLIS`].
    #[must_use]
    pub fn controls_visible(&self, now_millis: u64) -> bool {
        match self.state {
            PlayerState::Playing => {
                now_millis.saturating_sub(self.controls_shown_at_millis)
                    < CONTROLS_HIDE_AFTER_MILLIS
            }
            _ => true,
        }
    }

    /// `m:ss` label for a millisecond position.
    #[must_use]
    pub fn time_label(millis: u64) -> String {
        let secs = millis / 1000;
        format!("{}:{:02}", secs / 60, secs % 60)
    }

    /// `position / duration` label for the control bar.
    #[must_use]
    pub fn position_label(&self) -> String {
        format!(
            "{} / {}",
            Self::time_label(self.position_millis),
            Self::time_label(self.duration_millis)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffering_then_playing_then_auto_hide() {
        let mut p = VideoPlayer::new(60_000, true, 0);
        assert_eq!(p.state(), PlayerState::Buffering);
        assert!(p.controls_visible(10_000));
        p.on_first_frame(100);
        assert_eq!(p.state(), PlayerState::Playing);
        assert!(p.controls_visible(100 + CONTROLS_HIDE_AFTER_MILLIS - 1));
        assert!(!p.controls_visible(100 + CONTROLS_HIDE_AFTER_MILLIS));
        p.note_tap(5_000);
        assert!(p.controls_visible(5_100));
    }

    #[test]
    fn toggle_pause_resume_and_replay() {
        let mut p = VideoPlayer::new(10_000, false, 0);
        p.on_first_frame(0);
        assert_eq!(p.toggle_play(0), None);
        assert_eq!(p.state(), PlayerState::Paused);
        assert!(p.controls_visible(999_999));
        assert_eq!(p.toggle_play(0), None);
        assert_eq!(p.state(), PlayerState::Playing);
        p.on_ended(0);
        assert_eq!(p.state(), PlayerState::Ended);
        assert_eq!(p.position_millis(), 10_000);
        assert_eq!(p.toggle_play(0), Some(0));
        assert_eq!(p.state(), PlayerState::Playing);
        assert_eq!(p.position_millis(), 0);
    }

    #[test]
    fn seek_clamps_and_unends() {
        let mut p = VideoPlayer::new(20_000, true, 0);
        p.on_first_frame(0);
        assert_eq!(p.seek_fraction(0.5, 0), Some(10_000));
        assert_eq!(p.seek_fraction(2.0, 0), Some(20_000));
        assert_eq!(p.seek_fraction(-1.0, 0), Some(0));
        p.on_ended(0);
        assert_eq!(p.seek_fraction(0.25, 0), Some(5_000));
        assert_eq!(p.state(), PlayerState::Paused);
        let mut unknown = VideoPlayer::new(0, true, 0);
        assert_eq!(unknown.seek_fraction(0.5, 0), None);
        assert_eq!(unknown.progress(), 0.0);
    }

    #[test]
    fn mute_only_with_audio_and_failure_is_sticky() {
        let mut silent = VideoPlayer::new(5_000, false, 0);
        assert!(!silent.toggle_mute(0));
        assert!(!silent.muted());
        let mut p = VideoPlayer::new(5_000, true, 0);
        assert!(p.audible());
        assert!(!p.toggle_mute(0));
        assert!(p.toggle_mute(0));
        p.on_failed("no decoder".to_string(), 0);
        assert_eq!(p.state(), PlayerState::Failed);
        assert_eq!(p.error(), Some("no decoder"));
        p.on_position(1_000);
        p.on_ended(0);
        assert_eq!(p.state(), PlayerState::Failed);
        assert_eq!(p.toggle_play(0), None);
    }

    #[test]
    fn labels_and_progress() {
        let mut p = VideoPlayer::new(125_000, true, 0);
        p.on_position(65_000);
        assert_eq!(p.position_label(), "1:05 / 2:05");
        assert!((p.progress() - 0.52).abs() < 0.01);
        assert_eq!(VideoPlayer::time_label(0), "0:00");
        assert_eq!(VideoPlayer::time_label(3_600_000), "60:00");
    }
}
