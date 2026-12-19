//! Call state machine (pure logic, no network).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A call id (UUID v7).
pub type CallId = Uuid;

/// Direction of a call.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CallDirection {
    /// We called the peer.
    Outgoing,
    /// The peer called us.
    Incoming,
}

/// Audio-only or audio+video.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum MediaKind {
    /// Audio only.
    Audio,
    /// Audio + video.
    Video,
}

/// State of a call.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CallState {
    /// No call in progress.
    Idle,
    /// Ringing the peer (outgoing) / being rung (incoming).
    Ringing,
    /// Offer/answer exchanged, ICE gathering.
    Connecting,
    /// Media flowing.
    Connected,
    /// Call ended (terminal).
    Ended,
    /// Call failed (terminal).
    Failed,
}

impl CallState {
    /// The exact text the call screen shows for this state.
    /// One source of truth: the app's `sync_call_ui` and the
    /// call-status text both use this, so the screen can never
    /// show a state the state machine does not have.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Ringing => "Ringing",
            Self::Connecting => "Connecting",
            Self::Connected => "Connected",
            Self::Ended => "Ended",
            Self::Failed => "Failed",
        }
    }
}

/// How long a call may stay Ringing (no answer) or Connecting
/// (ICE never completing) before the app must fail it instead of
/// showing "Ringing" forever: 45 seconds. The node task polls
/// [`CallSession::is_ring_expired`] and fails the call past this.
pub const RING_TIMEOUT_MILLIS: u64 = 45_000;

/// Whether a ring that started at `started_millis` has run
/// out by `now_millis`: the one boundary every ring surface
/// shares — outgoing ring, incoming pending offer / group
/// invite, and the Connecting phase after an answer — so no
/// surface can ring longer than another. A start time in the
/// future (clock skew) never expires early.
#[must_use]
pub fn ring_timeout_expired(started_millis: u64, now_millis: u64) -> bool {
    now_millis.saturating_sub(started_millis) >= RING_TIMEOUT_MILLIS
}

/// A call session.
#[derive(Clone, Debug)]
pub struct CallSession {
    /// Call id.
    pub id: CallId,
    /// Peer id (fingerprint hex).
    pub peer_id: String,
    /// Direction.
    pub direction: CallDirection,
    /// Audio or video.
    pub media: MediaKind,
    /// Current state.
    pub state: CallState,
    /// Whether our microphone is muted.
    pub muted: bool,
    /// Whether our camera is off.
    pub camera_off: bool,
    /// Whether we are sharing our screen.
    pub screen_sharing: bool,
    /// Unix millis when the current phase started: ringing
    /// at creation, then reset by [`Self::connect`] so the
    /// Connecting phase gets its own full timeout window (an
    /// answer at 44 s must not fail ICE at 45 s).
    pub started_millis: u64,
}

impl CallSession {
    /// Start an outgoing call.
    #[must_use]
    pub fn outgoing(peer_id: String, media: MediaKind) -> Self {
        Self {
            id: Uuid::now_v7(),
            peer_id,
            direction: CallDirection::Outgoing,
            media,
            state: CallState::Ringing,
            muted: false,
            camera_off: false,
            screen_sharing: false,
            started_millis: now_millis(),
        }
    }

    /// Accept an incoming call.
    #[must_use]
    pub fn incoming(peer_id: String, media: MediaKind) -> Self {
        Self {
            id: Uuid::now_v7(),
            peer_id,
            direction: CallDirection::Incoming,
            media,
            state: CallState::Ringing,
            muted: false,
            camera_off: false,
            screen_sharing: false,
            started_millis: now_millis(),
        }
    }

    /// Transition to Connecting. Only valid from Ringing.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn connect(&mut self) -> crate::Result<()> {
        if self.state != CallState::Ringing {
            return Err(crate::MediaError::Invalid(format!(
                "cannot connect from state {:?}",
                self.state
            )));
        }
        self.state = CallState::Connecting;
        self.started_millis = now_millis();
        Ok(())
    }

    /// Transition to Connected. Only valid from Connecting.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn mark_connected(&mut self) -> crate::Result<()> {
        if self.state != CallState::Connecting {
            return Err(crate::MediaError::Invalid(format!(
                "cannot mark connected from state {:?}",
                self.state
            )));
        }
        self.state = CallState::Connected;
        Ok(())
    }

    /// Transition to Failed, from Ringing or Connecting. Used by
    /// the ring/ICE timeout: a call that never answers or never
    /// connects must show an error, not "Ringing" forever. Returns
    /// `false` (and changes nothing) when already terminal or
    /// Connected.
    pub fn fail(&mut self) -> bool {
        if matches!(self.state, CallState::Ringing | CallState::Connecting) {
            self.state = CallState::Failed;
            self.screen_sharing = false;
            true
        } else {
            false
        }
    }

    /// Milliseconds in the current Ringing / Connecting phase.
    #[must_use]
    pub fn ring_elapsed_millis(&self) -> u64 {
        now_millis().saturating_sub(self.started_millis)
    }

    /// Whether this call has been Ringing or Connecting longer
    /// than [`RING_TIMEOUT_MILLIS`]. Terminal and Connected calls
    /// never expire.
    #[must_use]
    pub fn is_ring_expired(&self) -> bool {
        matches!(self.state, CallState::Ringing | CallState::Connecting)
            && ring_timeout_expired(self.started_millis, now_millis())
    }

    /// End the call (valid from any non-terminal state).
    pub fn end(&mut self) {
        if self.state != CallState::Ended && self.state != CallState::Failed {
            self.state = CallState::Ended;
        }
        self.screen_sharing = false;
    }

    /// Toggle mute.
    pub fn toggle_mute(&mut self) {
        self.muted = !self.muted;
    }

    /// Toggle camera.
    pub fn toggle_camera(&mut self) {
        self.camera_off = !self.camera_off;
    }

    /// Toggle screen sharing. Only meaningful on a video call.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn toggle_screen_share(&mut self) -> crate::Result<()> {
        if self.media != MediaKind::Video {
            return Err(crate::MediaError::Invalid(
                "screen share requires a video call".into(),
            ));
        }
        self.screen_sharing = !self.screen_sharing;
        Ok(())
    }
}

/// Current Unix time in milliseconds.
#[must_use]
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_state_machine() {
        let mut call = CallSession::outgoing("peer".into(), MediaKind::Video);
        assert_eq!(call.state, CallState::Ringing);
        assert!(call.mark_connected().is_err());
        call.connect().unwrap();
        call.mark_connected().unwrap();
        assert_eq!(call.state, CallState::Connected);
        call.toggle_screen_share().unwrap();
        assert!(call.screen_sharing);
        call.end();
        assert_eq!(call.state, CallState::Ended);
    }

    #[test]
    fn audio_call_cannot_screen_share() {
        let mut call = CallSession::outgoing("peer".into(), MediaKind::Audio);
        assert!(call.toggle_screen_share().is_err());
    }

    #[test]
    fn ring_timeout_fails_ringing_and_connecting_only() {
        let mut call = CallSession::outgoing("peer".into(), MediaKind::Video);
        call.started_millis = now_millis().saturating_sub(RING_TIMEOUT_MILLIS + 1);
        assert!(call.is_ring_expired());
        assert!(call.fail());
        assert_eq!(call.state, CallState::Failed);
        assert!(!call.is_ring_expired());
        assert!(!call.fail());

        // Exactly at the boundary the ring has run out; a
        // future start (clock skew) never expires early.
        assert!(ring_timeout_expired(1_000, 1_000 + RING_TIMEOUT_MILLIS));
        assert!(!ring_timeout_expired(1_000, 999 + RING_TIMEOUT_MILLIS));
        assert!(!ring_timeout_expired(2_000, 1_000));

        let mut fresh = CallSession::outgoing("peer".into(), MediaKind::Video);
        assert!(!fresh.is_ring_expired());
        assert_eq!(fresh.ring_elapsed_millis(), fresh.ring_elapsed_millis());
        // Answering late resets the clock: Connecting gets
        // its own full window instead of the ring's leftovers.
        fresh.started_millis = now_millis().saturating_sub(RING_TIMEOUT_MILLIS - 1_000);
        fresh.connect().unwrap();
        assert!(!fresh.is_ring_expired());
        fresh.started_millis = now_millis().saturating_sub(RING_TIMEOUT_MILLIS + 1);
        assert!(fresh.is_ring_expired());
        assert!(fresh.fail());
        assert_eq!(fresh.state, CallState::Failed);

        let mut connected = CallSession::outgoing("peer".into(), MediaKind::Video);
        connected.connect().unwrap();
        connected.mark_connected().unwrap();
        connected.started_millis = 0;
        assert!(!connected.is_ring_expired());
        assert!(!connected.fail());
        assert_eq!(connected.state, CallState::Connected);
    }
}
