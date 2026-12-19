//! Group calls: honest full-mesh core (parity audit #23).
//!
//! There is no SFU and no call server — a group call is a mesh
//! of the existing 1:1 WebRTC peer connections, one leg per
//! remote participant, signalled pairwise over the
//! authenticated 1:1 channel ([`crate::auth_signaling`]) after
//! a group-fan-out invite. That topology has hard physical
//! limits and this module states them instead of hiding them:
//!
//! - **Video: at most [`MAX_GROUP_VIDEO_PARTICIPANTS`]
//!   participants total** (including you). Every participant
//!   uploads one copy of their video to every other
//!   participant, so uplink and encode/decode CPU grow with
//!   n-1. Four is the tested-honest cap for phones.
//! - **Audio: at most [`MAX_GROUP_AUDIO_PARTICIPANTS`]
//!   participants total.** Opus is cheap; the cap is about
//!   mesh connection count and mixing sanity, not bandwidth.
//! - **Never "unlimited".** [`GroupCallSession::limit_notice`]
//!   returns the exact copy the UI must show, and joins past
//!   the cap are rejected with an error the UI can display —
//!   not silently dropped, not queued into a fake lobby.
//!
//! What lives here is the deterministic core the app drives:
//! roster + leg states, glare-free offer direction (the
//! lexicographically smaller peer id offers, so two sides
//! never offer simultaneously), active-speaker detection with
//! hysteresis, tile ordering, active-speaker video
//! subscription selection (decode only the tiles that matter),
//! uplink estimation against a budget, and single-sharer
//! screen-share arbitration. Creating the actual
//! `PeerConnection` per leg reuses
//! [`crate::create_peer_connection_configured`] and the 1:1
//! pipeline in the app; this module owns no sockets.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{MediaError, Result};

/// Hard cap on total participants (including local) in a
/// video group call. Full mesh: each phone uploads n-1 video
/// streams. Do not raise without device proof.
pub const MAX_GROUP_VIDEO_PARTICIPANTS: usize = 4;
/// Hard cap on total participants (including local) in an
/// audio-only group call.
pub const MAX_GROUP_AUDIO_PARTICIPANTS: usize = 8;
/// Assumed per-stream video bitrate for uplink estimation
/// (720p VP8, matches the pipeline's mid tier).
pub const VIDEO_STREAM_BITRATE_BPS: u64 = 1_200_000;
/// Assumed per-stream audio bitrate (Opus).
pub const AUDIO_STREAM_BITRATE_BPS: u64 = 40_000;
/// Audio level (0.0..=1.0 RMS-ish) above which a participant
/// counts as speaking.
pub const SPEAKING_LEVEL_THRESHOLD: f32 = 0.08;
/// How long the current speaker keeps the floor against a
/// slightly louder challenger (avoids tile flicker).
pub const SPEAKER_HOLD_MILLIS: u64 = 1_500;

/// Audio-only or audio+video group call. The kind fixes the
/// participant cap for the whole call: upgrading an 8-person
/// audio call to video is not possible in mesh, and this type
/// makes the UI say so instead of failing mid-call.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum GroupCallKind {
    /// Audio only, cap [`MAX_GROUP_AUDIO_PARTICIPANTS`].
    Audio,
    /// Audio + video, cap [`MAX_GROUP_VIDEO_PARTICIPANTS`].
    Video,
}

impl GroupCallKind {
    /// Total participant cap (including local) for this kind.
    #[must_use]
    pub fn participant_cap(self) -> usize {
        match self {
            Self::Audio => MAX_GROUP_AUDIO_PARTICIPANTS,
            Self::Video => MAX_GROUP_VIDEO_PARTICIPANTS,
        }
    }
}

/// State of one mesh leg (one remote participant).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum LegState {
    /// Invited, no answer yet.
    Invited,
    /// Offer/answer exchanged, ICE gathering.
    Connecting,
    /// Media flowing.
    Connected,
    /// Leg failed (ICE timeout etc.); may be re-invited.
    Failed,
    /// Participant left (terminal for this call).
    Left,
}

/// One participant in the roster.
#[derive(Clone, Debug, PartialEq)]
pub struct Participant {
    /// Peer id (fingerprint hex); the local participant uses
    /// the local peer id.
    pub peer_id: String,
    /// Unix millis when they joined (or were invited).
    pub joined_millis: u64,
    /// Mesh leg state (local participant: always Connected).
    pub leg: LegState,
    /// Microphone muted.
    pub muted: bool,
    /// Camera on (video calls).
    pub video_on: bool,
    /// Smoothed audio level, 0.0..=1.0.
    pub audio_level: f32,
    /// Unix millis of the last above-threshold level.
    pub last_spoke_millis: Option<u64>,
}

/// Group-call signalling carried over the group fan-out /
/// pairwise authenticated channel. Offer/answer/ICE themselves
/// stay in [`crate::auth_signaling`] per leg; this enum is the
/// roster-level protocol around them.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum GroupCallSignal {
    /// Host invites the group to a call.
    Invite {
        /// Call id (shared by every leg).
        call_id: Uuid,
        /// Audio or video (fixes the cap).
        kind: GroupCallKind,
    },
    /// Sender is joining.
    Join,
    /// Sender is leaving.
    Leave,
    /// Sender declined the invite.
    Decline,
    /// Sender started/stopped screen sharing.
    ScreenShare {
        /// Whether sharing is now on.
        sharing: bool,
    },
}

/// What the app should do after applying a signal / change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupCallEvent {
    /// A participant joined; create a leg (offer if
    /// [`GroupCallSession::should_initiate_offer`] says so).
    PeerJoined {
        /// Joining peer.
        peer_id: String,
        /// Whether we offer to them (glare-free rule).
        we_offer: bool,
    },
    /// A participant left or declined; tear the leg down.
    PeerLeft {
        /// Leaving peer.
        peer_id: String,
    },
    /// Screen sharer changed (`None` = nobody sharing).
    ScreenShareChanged {
        /// Current sharer, if any.
        sharer: Option<String>,
    },
}

/// A group call: roster, legs, speaker tracking, limits.
#[derive(Clone, Debug)]
pub struct GroupCallSession {
    id: Uuid,
    kind: GroupCallKind,
    local_id: String,
    host_id: String,
    participants: BTreeMap<String, Participant>,
    screen_sharer: Option<String>,
    active_speaker: Option<String>,
    active_since_millis: u64,
    ended: bool,
}

impl GroupCallSession {
    /// Start a group call as host. The local participant is
    /// counted against the cap from the start.
    ///
    /// # Errors
    ///
    /// Returns an error if `local_id` is empty.
    pub fn new(id: Uuid, kind: GroupCallKind, local_id: &str, now_millis: u64) -> Result<Self> {
        Self::with_host(id, kind, local_id, local_id, now_millis)
    }

    /// Join an existing group call hosted by `host_id` (from a
    /// verified [`GroupCallSignal::Invite`]).
    ///
    /// # Errors
    ///
    /// Returns an error if an id is empty.
    pub fn join_existing(
        id: Uuid,
        kind: GroupCallKind,
        local_id: &str,
        host_id: &str,
        now_millis: u64,
    ) -> Result<Self> {
        Self::with_host(id, kind, local_id, host_id, now_millis)
    }

    fn with_host(
        id: Uuid,
        kind: GroupCallKind,
        local_id: &str,
        host_id: &str,
        now_millis: u64,
    ) -> Result<Self> {
        if local_id.is_empty() || host_id.is_empty() {
            return Err(MediaError::Invalid("group call peer id is empty".into()));
        }
        let mut participants = BTreeMap::new();
        participants.insert(
            local_id.to_string(),
            Participant {
                peer_id: local_id.to_string(),
                joined_millis: now_millis,
                leg: LegState::Connected,
                muted: false,
                video_on: kind == GroupCallKind::Video,
                audio_level: 0.0,
                last_spoke_millis: None,
            },
        );
        if host_id != local_id {
            participants.insert(
                host_id.to_string(),
                Participant {
                    peer_id: host_id.to_string(),
                    joined_millis: now_millis,
                    leg: LegState::Connecting,
                    muted: false,
                    video_on: kind == GroupCallKind::Video,
                    audio_level: 0.0,
                    last_spoke_millis: None,
                },
            );
        }
        Ok(Self {
            id,
            kind,
            local_id: local_id.to_string(),
            host_id: host_id.to_string(),
            participants,
            screen_sharer: None,
            active_speaker: None,
            active_since_millis: 0,
            ended: false,
        })
    }

    /// Call id shared by every leg.
    #[must_use]
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// Audio or video.
    #[must_use]
    pub fn kind(&self) -> GroupCallKind {
        self.kind
    }

    /// Local peer id.
    #[must_use]
    pub fn local_id(&self) -> &str {
        &self.local_id
    }

    /// Host peer id.
    #[must_use]
    pub fn host_id(&self) -> &str {
        &self.host_id
    }

    /// Whether the call has ended locally.
    #[must_use]
    pub fn is_ended(&self) -> bool {
        self.ended
    }

    /// Participants currently in the call (invited, connecting
    /// or connected; left/failed excluded), including local.
    #[must_use]
    pub fn participant_count(&self) -> usize {
        self.participants
            .values()
            .filter(|p| {
                matches!(
                    p.leg,
                    LegState::Invited | LegState::Connecting | LegState::Connected
                )
            })
            .count()
    }

    /// Remote participants the app should hold legs for.
    #[must_use]
    pub fn remote_peers(&self) -> Vec<&Participant> {
        self.participants
            .values()
            .filter(|p| p.peer_id != self.local_id && p.leg != LegState::Left)
            .collect()
    }

    /// One participant by peer id.
    #[must_use]
    pub fn participant(&self, peer_id: &str) -> Option<&Participant> {
        self.participants.get(peer_id)
    }

    /// The honest limit copy the UI must show for this call.
    /// Never claim unlimited: mesh cost is n-1 uploads each.
    #[must_use]
    pub fn limit_notice(&self) -> String {
        match self.kind {
            GroupCallKind::Video => format!(
                "Group video calls are peer-to-peer mesh (no server): up to {MAX_GROUP_VIDEO_PARTICIPANTS} people total. Each phone uploads its video to everyone else, so larger calls need a server this app does not use."
            ),
            GroupCallKind::Audio => format!(
                "Group audio calls are peer-to-peer mesh (no server): up to {MAX_GROUP_AUDIO_PARTICIPANTS} people total."
            ),
        }
    }

    /// Whether one more participant fits under the cap.
    #[must_use]
    pub fn can_admit(&self) -> bool {
        !self.ended && self.participant_count() < self.kind.participant_cap()
    }

    /// Invite / admit a remote participant.
    ///
    /// # Errors
    ///
    /// Returns an error — with the limit copy — when the call
    /// is full or ended, or the peer is already in the call.
    /// A participant who left may rejoin if a seat is free.
    pub fn admit(&mut self, peer_id: &str, now_millis: u64) -> Result<GroupCallEvent> {
        if peer_id.is_empty() || peer_id == self.local_id {
            return Err(MediaError::Invalid("invalid group call peer".into()));
        }
        if self.ended {
            return Err(MediaError::Invalid("group call has ended".into()));
        }
        if let Some(existing) = self.participants.get(peer_id)
            && existing.leg != LegState::Left
            && existing.leg != LegState::Failed
        {
            return Err(MediaError::Invalid(
                "peer is already in the group call".into(),
            ));
        }
        if !self.can_admit() {
            return Err(MediaError::Invalid(format!(
                "group call is full: {}",
                self.limit_notice()
            )));
        }
        self.participants.insert(
            peer_id.to_string(),
            Participant {
                peer_id: peer_id.to_string(),
                joined_millis: now_millis,
                leg: LegState::Invited,
                muted: false,
                video_on: self.kind == GroupCallKind::Video,
                audio_level: 0.0,
                last_spoke_millis: None,
            },
        );
        Ok(GroupCallEvent::PeerJoined {
            peer_id: peer_id.to_string(),
            we_offer: self.should_initiate_offer(peer_id),
        })
    }

    /// Glare-free offer direction: the lexicographically
    /// smaller peer id offers. Both sides compute the same
    /// answer from the two ids alone, so simultaneous offers
    /// cannot happen.
    #[must_use]
    pub fn should_initiate_offer(&self, peer_id: &str) -> bool {
        self.local_id.as_str() < peer_id
    }

    /// Update a leg's state (ICE connected/failed, ...).
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown peer or the local leg.
    pub fn set_leg(&mut self, peer_id: &str, leg: LegState) -> Result<()> {
        if peer_id == self.local_id {
            return Err(MediaError::Invalid("local leg state is fixed".into()));
        }
        let participant = self
            .participants
            .get_mut(peer_id)
            .ok_or_else(|| MediaError::Invalid("unknown group call peer".into()))?;
        participant.leg = leg;
        if leg == LegState::Left || leg == LegState::Failed {
            self.clear_sharer_if(peer_id);
        }
        Ok(())
    }

    /// A participant leaves (or declines). Returns the event
    /// for the app, or `None` if they were not in the call.
    pub fn leave(&mut self, peer_id: &str) -> Option<GroupCallEvent> {
        let participant = self.participants.get_mut(peer_id)?;
        if participant.leg == LegState::Left {
            return None;
        }
        participant.leg = LegState::Left;
        participant.audio_level = 0.0;
        self.clear_sharer_if(peer_id);
        if self.active_speaker.as_deref() == Some(peer_id) {
            self.active_speaker = None;
        }
        Some(GroupCallEvent::PeerLeft {
            peer_id: peer_id.to_string(),
        })
    }

    /// End the call locally (all legs torn down by the app).
    pub fn end(&mut self) {
        self.ended = true;
        self.screen_sharer = None;
        self.active_speaker = None;
    }

    /// Set mute / camera flags for any participant (local
    /// toggles and remote state announcements).
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown peer.
    pub fn set_media_flags(&mut self, peer_id: &str, muted: bool, video_on: bool) -> Result<()> {
        let participant = self
            .participants
            .get_mut(peer_id)
            .ok_or_else(|| MediaError::Invalid("unknown group call peer".into()))?;
        participant.muted = muted;
        participant.video_on = video_on && self.kind == GroupCallKind::Video;
        if muted {
            participant.audio_level = 0.0;
        }
        Ok(())
    }

    /// Feed one audio-level sample (0.0..=1.0) for a
    /// participant, local included. Levels are EMA-smoothed;
    /// muted participants never count as speaking.
    pub fn observe_audio_level(&mut self, peer_id: &str, level: f32, now_millis: u64) {
        let Some(participant) = self.participants.get_mut(peer_id) else {
            return;
        };
        if participant.leg == LegState::Left {
            return;
        }
        let level = if participant.muted {
            0.0
        } else {
            level.clamp(0.0, 1.0)
        };
        participant.audio_level = participant.audio_level * 0.65 + level * 0.35;
        if participant.audio_level >= SPEAKING_LEVEL_THRESHOLD {
            participant.last_spoke_millis = Some(now_millis);
        }
    }

    /// Current active speaker with hysteresis: a challenger
    /// must be clearly louder than the incumbent, or the
    /// incumbent must have been silent past the hold time.
    /// Returns `None` when nobody is above threshold.
    pub fn active_speaker(&mut self, now_millis: u64) -> Option<String> {
        let challenger = self
            .participants
            .values()
            .filter(|p| {
                p.leg == LegState::Connected
                    && !p.muted
                    && p.audio_level >= SPEAKING_LEVEL_THRESHOLD
            })
            .max_by(|a, b| {
                a.audio_level
                    .partial_cmp(&b.audio_level)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|p| (p.peer_id.clone(), p.audio_level));
        let incumbent = self.active_speaker.clone().and_then(|id| {
            self.participants
                .get(&id)
                .filter(|p| p.leg == LegState::Connected && !p.muted)
                .map(|p| (id, p.audio_level, p.last_spoke_millis))
        });
        let next = match (incumbent, challenger) {
            (None, None) => None,
            (None, Some((id, _))) => Some(id),
            (Some((id, _, _)), None) => {
                // Keep showing the last speaker briefly rather
                // than flickering to nobody between words.
                if now_millis.saturating_sub(self.active_since_millis) <= SPEAKER_HOLD_MILLIS {
                    Some(id)
                } else {
                    None
                }
            }
            (Some((inc_id, inc_level, _)), Some((chal_id, chal_level))) => {
                if chal_id == inc_id {
                    Some(inc_id)
                } else if chal_level > inc_level * 1.5 + 0.05
                    || (now_millis.saturating_sub(self.active_since_millis) > SPEAKER_HOLD_MILLIS
                        && chal_level > inc_level)
                {
                    Some(chal_id)
                } else {
                    Some(inc_id)
                }
            }
        };
        if next != self.active_speaker {
            self.active_since_millis = now_millis;
            self.active_speaker.clone_from(&next);
        }
        next
    }

    /// Remote tile order for the UI: active speaker first,
    /// then most recent speakers, then join order. Local
    /// preview is rendered separately and excluded.
    pub fn tile_order(&mut self, now_millis: u64) -> Vec<String> {
        let active = self.active_speaker(now_millis);
        let mut remotes: Vec<&Participant> = self
            .participants
            .values()
            .filter(|p| p.peer_id != self.local_id && p.leg != LegState::Left)
            .collect();
        remotes.sort_by(|a, b| {
            let a_active = active.as_deref() == Some(a.peer_id.as_str());
            let b_active = active.as_deref() == Some(b.peer_id.as_str());
            b_active
                .cmp(&a_active)
                .then_with(|| b.last_spoke_millis.cmp(&a.last_spoke_millis))
                .then_with(|| a.joined_millis.cmp(&b.joined_millis))
                .then_with(|| a.peer_id.cmp(&b.peer_id))
        });
        remotes.into_iter().map(|p| p.peer_id.clone()).collect()
    }

    /// Which remote videos to actually decode/display (at most
    /// `max_tiles`): active/recent speakers with camera on, in
    /// tile order. Everyone else's video leg stays connected
    /// but undecoded — that is how a 4-way mesh stays usable
    /// on a phone, and the UI should say video is paused for
    /// non-speakers rather than pretending all tiles are live.
    pub fn video_subscriptions(&mut self, now_millis: u64, max_tiles: usize) -> Vec<String> {
        if self.kind == GroupCallKind::Audio || max_tiles == 0 {
            return Vec::new();
        }
        self.tile_order(now_millis)
            .into_iter()
            .filter(|peer_id| {
                self.participants
                    .get(peer_id)
                    .is_some_and(|p| p.video_on && p.leg == LegState::Connected)
            })
            .take(max_tiles)
            .collect()
    }

    /// Estimated local uplink: one stream copy per remote
    /// participant. This is the number that makes mesh caps
    /// real — surface it when it exceeds the user's budget.
    #[must_use]
    pub fn estimated_uplink_bps(&self) -> u64 {
        let remotes = u64::try_from(self.participant_count().saturating_sub(1)).unwrap_or(0);
        let per_stream = match self.kind {
            GroupCallKind::Video => VIDEO_STREAM_BITRATE_BPS + AUDIO_STREAM_BITRATE_BPS,
            GroupCallKind::Audio => AUDIO_STREAM_BITRATE_BPS,
        };
        remotes.saturating_mul(per_stream)
    }

    /// Fan-out uplink budget for the live legs: audio
    /// reserved per leg, video divided by copy count, weak
    /// legs frame-dropped instead of dragging the encode
    /// rung. `uplink_bps: None` = unmeasured (conservative
    /// assumption, flagged in the result). Legs that left or
    /// failed cost nothing and are excluded.
    #[must_use]
    pub fn fanout_budget(&self, uplink_bps: Option<u64>) -> crate::mesh_budget::MeshBudget {
        crate::mesh_budget::allocate_mesh_budget(uplink_bps, &self.leg_demands())
    }

    /// Live legs as budget demands, without health: legs
    /// that left or failed cost nothing and are excluded.
    /// The app stamps measured [`crate::mesh_budget::LegHealth`]
    /// onto these before handing them to the budget
    /// controller, so a weak leg frame-drops its own copy
    /// instead of dragging everyone's encode rung.
    #[must_use]
    pub fn leg_demands(&self) -> Vec<crate::mesh_budget::LegDemand> {
        // We send video when *our* camera is on; a remote
        // participant's camera flag describes their stream.
        let sending_video = self.kind == GroupCallKind::Video
            && self
                .participants
                .get(&self.local_id)
                .is_some_and(|p| p.video_on);
        self.participants
            .values()
            .filter(|p| {
                p.peer_id != self.local_id
                    && matches!(
                        p.leg,
                        LegState::Invited | LegState::Connecting | LegState::Connected
                    )
            })
            .map(|p| crate::mesh_budget::LegDemand {
                peer_id: p.peer_id.clone(),
                connected: p.leg == LegState::Connected,
                wants_video: sending_video,
                packet_loss_permille: None,
                round_trip_ms: None,
            })
            .collect()
    }

    /// Whether the estimated uplink fits `budget_bps`
    /// (0 = no budget set, always fits).
    #[must_use]
    pub fn uplink_fits(&self, budget_bps: u64) -> bool {
        budget_bps == 0 || self.estimated_uplink_bps() <= budget_bps
    }

    /// Claim screen share. One sharer at a time; first claim
    /// wins and later claims are rejected (not queued) until
    /// the sharer releases or leaves.
    ///
    /// # Errors
    ///
    /// Returns an error on an audio call, for an unknown /
    /// not-connected participant, or when someone else is
    /// already sharing.
    pub fn claim_screen_share(&mut self, peer_id: &str) -> Result<GroupCallEvent> {
        if self.kind == GroupCallKind::Audio {
            return Err(MediaError::Invalid(
                "screen share requires a video group call".into(),
            ));
        }
        let participant = self
            .participants
            .get(peer_id)
            .ok_or_else(|| MediaError::Invalid("unknown group call peer".into()))?;
        if participant.leg != LegState::Connected {
            return Err(MediaError::Invalid(
                "screen sharer must be connected".into(),
            ));
        }
        match &self.screen_sharer {
            Some(current) if current != peer_id => Err(MediaError::Invalid(format!(
                "{current} is already sharing their screen"
            ))),
            _ => {
                self.screen_sharer = Some(peer_id.to_string());
                Ok(GroupCallEvent::ScreenShareChanged {
                    sharer: self.screen_sharer.clone(),
                })
            }
        }
    }

    /// Release screen share (no-op for a non-sharer).
    pub fn release_screen_share(&mut self, peer_id: &str) -> Option<GroupCallEvent> {
        if self.screen_sharer.as_deref() == Some(peer_id) {
            self.screen_sharer = None;
            Some(GroupCallEvent::ScreenShareChanged { sharer: None })
        } else {
            None
        }
    }

    /// Current screen sharer, if any.
    #[must_use]
    pub fn screen_sharer(&self) -> Option<&str> {
        self.screen_sharer.as_deref()
    }

    fn clear_sharer_if(&mut self, peer_id: &str) {
        if self.screen_sharer.as_deref() == Some(peer_id) {
            self.screen_sharer = None;
        }
    }

    /// Apply a roster signal from `sender`. The app must only
    /// pass signals that arrived authenticated (group-key or
    /// ratchet channel) from a group member; this core still
    /// rejects unknown senders for join/leave/share and
    /// enforces the cap on join.
    ///
    /// # Errors
    ///
    /// Returns an error for a mismatched invite, a join past
    /// the cap, or a signal from a non-participant.
    pub fn apply_signal(
        &mut self,
        sender: &str,
        signal: &GroupCallSignal,
        now_millis: u64,
    ) -> Result<Option<GroupCallEvent>> {
        match signal {
            GroupCallSignal::Invite { call_id, kind } => {
                if *call_id != self.id || *kind != self.kind {
                    return Err(MediaError::Invalid(
                        "group call invite does not match this call".into(),
                    ));
                }
                Ok(None)
            }
            GroupCallSignal::Join => Ok(Some(self.admit(sender, now_millis)?)),
            GroupCallSignal::Leave | GroupCallSignal::Decline => {
                if !self.participants.contains_key(sender) {
                    return Err(MediaError::Invalid(
                        "group call signal from non-participant".into(),
                    ));
                }
                Ok(self.leave(sender))
            }
            GroupCallSignal::ScreenShare { sharing } => {
                if *sharing {
                    Ok(Some(self.claim_screen_share(sender)?))
                } else {
                    Ok(self.release_screen_share(sender))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn video_call() -> GroupCallSession {
        GroupCallSession::new(Uuid::now_v7(), GroupCallKind::Video, "me", 1_000).unwrap()
    }

    #[test]
    fn video_cap_is_four_total_and_rejection_is_honest() {
        let mut call = video_call();
        for peer in ["a", "b", "c"] {
            call.admit(peer, 1_100).unwrap();
        }
        assert_eq!(call.participant_count(), MAX_GROUP_VIDEO_PARTICIPANTS);
        assert!(!call.can_admit());
        let err = call.admit("d", 1_200).unwrap_err().to_string();
        assert!(err.contains("full"), "{err}");
        assert!(err.contains("up to 4 people"), "{err}");
        assert!(!call.limit_notice().to_lowercase().contains("unlimited"));
        // A seat frees when someone leaves.
        call.leave("c").unwrap();
        call.admit("d", 1_300).unwrap();
    }

    #[test]
    fn audio_cap_is_eight_total() {
        let mut call =
            GroupCallSession::new(Uuid::now_v7(), GroupCallKind::Audio, "me", 0).unwrap();
        for i in 0..7 {
            call.admit(&format!("p{i}"), 0).unwrap();
        }
        assert_eq!(call.participant_count(), MAX_GROUP_AUDIO_PARTICIPANTS);
        assert!(call.admit("one-too-many", 0).is_err());
        assert!(call.limit_notice().contains("up to 8 people"));
    }

    #[test]
    fn glare_free_offer_direction_agrees_both_sides() {
        let alice =
            GroupCallSession::new(Uuid::now_v7(), GroupCallKind::Video, "alice", 0).unwrap();
        let bob = GroupCallSession::new(Uuid::now_v7(), GroupCallKind::Video, "bob", 0).unwrap();
        assert!(alice.should_initiate_offer("bob"));
        assert!(!bob.should_initiate_offer("alice"));
    }

    #[test]
    fn active_speaker_hysteresis_and_tile_order() {
        let mut call = video_call();
        for peer in ["a", "b"] {
            call.admit(peer, 1_000).unwrap();
            call.set_leg(peer, LegState::Connected).unwrap();
        }
        // a speaks loudly, becomes active.
        for _ in 0..5 {
            call.observe_audio_level("a", 0.9, 2_000);
        }
        assert_eq!(call.active_speaker(2_000).as_deref(), Some("a"));
        // b slightly louder does not steal the floor inside
        // the hold window.
        for _ in 0..5 {
            call.observe_audio_level("b", 0.95, 2_500);
            call.observe_audio_level("a", 0.9, 2_500);
        }
        assert_eq!(call.active_speaker(2_500).as_deref(), Some("a"));
        // a goes silent, b keeps talking: floor moves.
        for _ in 0..10 {
            call.observe_audio_level("a", 0.0, 5_000);
            call.observe_audio_level("b", 0.9, 5_000);
        }
        assert_eq!(call.active_speaker(5_000).as_deref(), Some("b"));
        assert_eq!(call.tile_order(5_000), vec!["b", "a"]);
        // Muted participants never become speaker.
        call.set_media_flags("b", true, true).unwrap();
        for _ in 0..5 {
            call.observe_audio_level("b", 1.0, 9_000);
        }
        assert_ne!(call.active_speaker(9_000).as_deref(), Some("b"));
    }

    #[test]
    fn video_subscriptions_pick_speakers_only() {
        let mut call = video_call();
        for peer in ["a", "b", "c"] {
            call.admit(peer, 1_000).unwrap();
            call.set_leg(peer, LegState::Connected).unwrap();
        }
        for _ in 0..5 {
            call.observe_audio_level("c", 0.9, 2_000);
        }
        assert_eq!(call.video_subscriptions(2_000, 1), vec!["c"]);
        assert_eq!(call.video_subscriptions(2_000, 2).len(), 2);
        // Camera-off peers are not subscribed.
        call.set_media_flags("c", false, false).unwrap();
        assert!(
            !call
                .video_subscriptions(2_000, 3)
                .contains(&"c".to_string())
        );
    }

    #[test]
    fn uplink_estimate_scales_with_mesh() {
        let mut call = video_call();
        assert_eq!(call.estimated_uplink_bps(), 0);
        call.admit("a", 0).unwrap();
        call.admit("b", 0).unwrap();
        call.admit("c", 0).unwrap();
        assert_eq!(
            call.estimated_uplink_bps(),
            3 * (VIDEO_STREAM_BITRATE_BPS + AUDIO_STREAM_BITRATE_BPS)
        );
        assert!(!call.uplink_fits(1_000_000));
        assert!(call.uplink_fits(10_000_000));
        assert!(call.uplink_fits(0));
    }

    #[test]
    fn one_screen_sharer_at_a_time() {
        let mut call = video_call();
        call.admit("a", 0).unwrap();
        call.set_leg("a", LegState::Connected).unwrap();
        call.claim_screen_share("me").unwrap();
        assert!(call.claim_screen_share("a").is_err());
        // Sharer leaving frees the floor.
        call.leave("me").unwrap();
        assert_eq!(call.screen_sharer(), None);
        call.claim_screen_share("a").unwrap();
        call.release_screen_share("a").unwrap();
        assert_eq!(call.screen_sharer(), None);
    }

    #[test]
    fn signals_enforce_membership_and_cap() {
        let id = Uuid::now_v7();
        let mut call = GroupCallSession::new(id, GroupCallKind::Audio, "me", 0).unwrap();
        // Mismatched invite rejected.
        assert!(
            call.apply_signal(
                "a",
                &GroupCallSignal::Invite {
                    call_id: Uuid::now_v7(),
                    kind: GroupCallKind::Audio
                },
                0
            )
            .is_err()
        );
        let event = call
            .apply_signal("a", &GroupCallSignal::Join, 0)
            .unwrap()
            .unwrap();
        assert!(matches!(event, GroupCallEvent::PeerJoined { .. }));
        // Duplicate join rejected; stranger leave rejected.
        assert!(call.apply_signal("a", &GroupCallSignal::Join, 0).is_err());
        assert!(
            call.apply_signal("stranger", &GroupCallSignal::Leave, 0)
                .is_err()
        );
        call.apply_signal("a", &GroupCallSignal::Leave, 0).unwrap();
        assert_eq!(call.participant_count(), 1);
    }
}
