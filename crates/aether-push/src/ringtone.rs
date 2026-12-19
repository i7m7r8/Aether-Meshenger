//! Incoming-call ringtone.
//!
//! The ringtone is deliberately separate from message
//! notifications: a call is time-sensitive like a phone call, so
//! it rings even when message notifications are off — but it
//! still respects the device's ringer mode (the Android backend
//! stays silent in silent / vibrate mode) and it always stops:
//! on accept, on decline, on hangup, on call end, and on a
//! [`RING_TIMEOUT`] safety cap so a lost Hangup can never ring
//! forever.
//!
//! [`RingtoneController`] is the state machine the app drives;
//! [`RingtonePlayer`] is the platform seam (Android: the Java
//! `PushNotifications` helper playing the default ringtone on
//! loop through `MediaPlayer`; everything else: [`NoopRingtone`]).

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long an incoming call rings before the ringtone stops
/// itself (45 s: the caller's side times the unanswered call out
/// and sends Hangup around the same time, so this is only a
/// safety net for a lost Hangup).
pub const RING_TIMEOUT: Duration = Duration::from_secs(45);

/// Platform ringtone playback. Best-effort like the notifier:
/// `false` means "could not ring" (silent mode, no ringtone
/// configured), never an error that breaks the call flow.
pub trait RingtonePlayer: Send + Sync {
    /// Start ringing for an incoming call from `caller_name`.
    /// The controller never calls this while already ringing
    /// (see [`RingtoneController::start_ringing`]), so an
    /// implementation only ever starts from silence.
    fn start(&self, caller_name: &str) -> bool;
    /// Stop ringing. Safe to call when not ringing.
    fn stop(&self);
}

/// A ringtone player that does nothing (non-Android platforms,
/// tests).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopRingtone;

impl RingtonePlayer for NoopRingtone {
    fn start(&self, _caller_name: &str) -> bool {
        false
    }

    fn stop(&self) {}
}

/// Who is ringing, and since when. The controller owns the
/// "ringing" state so the app has exactly one place that decides
/// whether a ringtone is playing: `start_ringing` /
/// `stop_ringing` / `stop_if_expired`. (No `Debug`: the player is
/// a `dyn` trait object without one.)
pub struct RingtoneController {
    player: std::sync::Arc<dyn RingtonePlayer>,
    ringing: Mutex<Option<(String, Instant)>>,
}

impl RingtoneController {
    /// Build a controller over a platform player.
    #[must_use]
    pub fn new(player: std::sync::Arc<dyn RingtonePlayer>) -> Self {
        Self {
            player,
            ringing: Mutex::new(None),
        }
    }

    /// Start ringing for a call from `caller_name`. Returns
    /// `false` when the platform could not ring (silent mode, no
    /// ringtone) — the incoming-call UI still shows, so the call
    /// is not missed silently by the app, only unheard.
    ///
    /// Already ringing: the tone is *not* restarted and the
    /// `RING_TIMEOUT` clock is *not* reset — only the
    /// caller label follows the newest offer. A re-offer
    /// every few seconds (or a chain of superseding callers)
    /// used to restart the player and push the safety cap
    /// out on every frame, so the phone could ring without
    /// bound; now one continuous ring never exceeds the cap
    /// however many offers arrive during it.
    #[must_use]
    pub fn start_ringing(&self, caller_name: &str) -> bool {
        if let Ok(mut guard) = self.ringing.lock()
            && let Some((caller, _since)) = guard.as_mut()
        {
            caller.clear();
            caller.push_str(caller_name);
            return true;
        }
        let ringing = self.player.start(caller_name);
        if let Ok(mut guard) = self.ringing.lock() {
            if ringing {
                *guard = Some((caller_name.to_string(), Instant::now()));
            } else {
                *guard = None;
            }
        }
        ringing
    }

    /// Stop ringing. Safe to call when not ringing, and
    /// idempotent: ending a call twice never double-stops.
    pub fn stop_ringing(&self) {
        self.player.stop();
        if let Ok(mut guard) = self.ringing.lock() {
            *guard = None;
        }
    }

    /// Whether the ringtone is currently playing (according to
    /// this controller, not the platform — the two agree unless
    /// the platform stopped the tone itself).
    #[must_use]
    pub fn is_ringing(&self) -> bool {
        self.ringing.lock().is_ok_and(|guard| guard.is_some())
    }

    /// Who is ringing, if anyone.
    #[must_use]
    pub fn ringing_caller(&self) -> Option<String> {
        self.ringing
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|(caller, _)| caller.clone()))
    }

    /// Stop the ringtone when it has rung past
    /// `RING_TIMEOUT`. Returns `true` when it stopped one.
    /// The app calls this from its once-a-second call poll, so a
    /// lost Hangup cannot ring forever.
    #[must_use]
    pub fn stop_if_expired(&self) -> bool {
        let expired = self.ringing.lock().is_ok_and(|guard| {
            guard
                .as_ref()
                .is_some_and(|(_, since)| since.elapsed() >= RING_TIMEOUT)
        });
        if expired {
            self.stop_ringing();
        }
        expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Default)]
    struct RecordingPlayer {
        started: Mutex<Vec<String>>,
        stops: Mutex<u32>,
    }

    impl RingtonePlayer for RecordingPlayer {
        fn start(&self, caller_name: &str) -> bool {
            self.started.lock().unwrap().push(caller_name.to_string());
            true
        }

        fn stop(&self) {
            *self.stops.lock().unwrap() += 1;
        }
    }

    #[test]
    fn ringtone_starts_stops_and_is_idempotent() {
        let player = Arc::new(RecordingPlayer::default());
        let controller = RingtoneController::new(player.clone());
        assert!(!controller.is_ringing());
        assert!(controller.start_ringing("Alice"));
        assert!(controller.is_ringing());
        assert_eq!(controller.ringing_caller().as_deref(), Some("Alice"));
        controller.stop_ringing();
        assert!(!controller.is_ringing());
        // Stopping twice is safe and still calls the player (the
        // player itself is idempotent; the controller never
        // assumes).
        controller.stop_ringing();
        assert_eq!(*player.stops.lock().unwrap(), 2);
    }

    #[test]
    fn ringtone_restart_replaces_the_caller() {
        let player = Arc::new(RecordingPlayer::default());
        let controller = RingtoneController::new(player.clone());
        let _ = controller.start_ringing("Alice");
        let _ = controller.start_ringing("Bob");
        assert_eq!(controller.ringing_caller().as_deref(), Some("Bob"));
        // Flood guard: the second start neither restarted
        // the player nor reset the ring clock — one
        // continuous ring is capped however many offers
        // arrive during it.
        assert_eq!(player.started.lock().unwrap().len(), 1);
        controller.stop_ringing();
        let _ = controller.start_ringing("Carol");
        assert_eq!(player.started.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_failed_start_is_not_remembered_as_ringing() {
        struct FailingPlayer;
        impl RingtonePlayer for FailingPlayer {
            fn start(&self, _caller_name: &str) -> bool {
                false
            }
            fn stop(&self) {}
        }
        let controller = RingtoneController::new(Arc::new(FailingPlayer));
        assert!(!controller.start_ringing("Alice"));
        assert!(!controller.is_ringing());
    }
}
