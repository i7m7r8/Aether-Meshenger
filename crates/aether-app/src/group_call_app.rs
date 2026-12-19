//! Group-call app wiring: the manager that drives
//! [`aether_media::GroupCallSession`] from the app.
//!
//! The deterministic core (roster, caps, glare-free offer
//! direction, active speaker) lives in `aether-media`; this
//! module owns the app-side state around it:
//!
//! - the wire frame ([`GroupCallFrame`]) carried over the P2P
//!   envelope channel, distinct from 1:1 `CallSignaling` JSON
//!   so a group leg offer can never be mistaken for a 1:1 call;
//! - invite planning: who gets invited, with the honest caps
//!   (video 4 / audio 8 total) enforced *before* any invite is
//!   sent — an over-cap group is told to pick fewer people,
//!   never silently truncated;
//! - the per-leg `PeerConnection` registry (one leg per remote
//!   participant) and each leg's ICE-connected flag;
//! - roster text for the call screen (tile order from the
//!   core, leg states, active speaker marker).
//!
//! Media: one capture pipeline, fanned out. The first leg
//! runs through it exactly like a 1:1 call; every extra
//! leg's tracks join the pipeline's capture fan-out (encode
//! once, packet copies per leg), its remote Opus decodes
//! into the group mixer (all voices, one speaker tick) and
//! its remote VP8 decodes into its own tile. Audio levels
//! from the mixer + mic feed the core's active-speaker
//! tracking, which orders the tiles. Still not
//! device-proven: no multi-phone group call has run on
//! hardware yet, and the UI must not claim otherwise.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use aether_media::{
    CallSignaling, GroupCallEvent, GroupCallKind, GroupCallSession, GroupCallSignal, LegState,
    PeerConnection, ring_timeout_expired,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Wire frame for group calls, JSON over the P2P envelope
/// channel. The `kind` tag keeps it disjoint from 1:1
/// `CallSignaling`, media chunks and messaging envelopes.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GroupCallFrame {
    /// Host invites a group member. `members` is the full
    /// roster (peer ids, host included) so the invitee can
    /// build the same session and mesh with everyone, not
    /// only the host.
    Invite {
        /// Call id shared by every leg.
        call_id: Uuid,
        /// Group conversation id, when known.
        group_id: Option<Uuid>,
        /// Audio (cap 8) or video (cap 4).
        call_kind: GroupCallKind,
        /// Host peer id.
        host_id: String,
        /// Full roster peer ids (host included).
        members: Vec<String>,
    },
    /// Roster-level signal (join / leave / decline / share).
    Signal {
        /// Call id.
        call_id: Uuid,
        /// The roster signal.
        signal: GroupCallSignal,
    },
    /// Per-leg WebRTC signalling (offer / answer / ICE /
    /// hangup) for the leg between sender and receiver.
    Leg {
        /// Call id.
        call_id: Uuid,
        /// The leg signalling payload.
        signal: CallSignaling,
    },
}

impl GroupCallFrame {
    /// Call id this frame belongs to.
    #[must_use]
    pub fn call_id(&self) -> Uuid {
        match self {
            Self::Invite { call_id, .. }
            | Self::Signal { call_id, .. }
            | Self::Leg { call_id, .. } => *call_id,
        }
    }

    /// Serialise for the envelope channel.
    ///
    /// # Errors
    ///
    /// Returns the serde error text; callers treat a frame
    /// that cannot serialise as a failed send, never a panic.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(self).map_err(|e| e.to_string())
    }

    /// Parse an incoming payload; `None` when it is not a
    /// group-call frame (the common case for other traffic).
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes).ok()
    }
}

/// A pending incoming group-call invite, waiting for the
/// user's accept / decline on the call screen. Never
/// auto-joined.
#[derive(Clone, Debug)]
pub struct PendingGroupInvite {
    /// Host peer id (frame sender, verified by caller).
    pub host_id: String,
    /// Group conversation id, when the host sent one.
    pub group_id: Option<Uuid>,
    /// Call id.
    pub call_id: Uuid,
    /// Audio or video.
    pub call_kind: GroupCallKind,
    /// Full roster peer ids.
    pub members: Vec<String>,
    /// Unix millis when the invite first arrived. The
    /// invite auto-expires one ring timeout after this
    /// (see [`PendingGroupInvite::is_expired`]); a re-invite
    /// for the same call refreshes the roster but never
    /// this clock, so a host cannot ring forever by
    /// re-sending the invite.
    pub received_millis: u64,
}

impl PendingGroupInvite {
    /// Whether the ring timeout has run out by
    /// `now_millis`: the invite becomes a missed call
    /// instead of waiting for accept / decline forever.
    #[must_use]
    pub fn is_expired(&self, now_millis: u64) -> bool {
        ring_timeout_expired(self.received_millis, now_millis)
    }
}

/// One mesh leg's app-side handles.
pub struct GroupLeg {
    /// The leg's peer connection, once created.
    pub pc: Option<Arc<dyn PeerConnection>>,
    /// Set by the WebRTC layer at ICE Connected.
    pub connected: Arc<AtomicBool>,
}

impl GroupLeg {
    fn new() -> Self {
        Self {
            pc: None,
            connected: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// App-side group-call state: at most one group call at a
/// time (and never alongside a 1:1 call — the app enforces
/// that at start/accept).
#[derive(Default)]
pub struct GroupCallManager {
    session: Option<GroupCallSession>,
    legs: HashMap<String, GroupLeg>,
    pending_invite: Option<PendingGroupInvite>,
}

impl GroupCallManager {
    /// Empty manager (no call, no invite).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a group call is live.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.session.as_ref().is_some_and(|s| !s.is_ended())
    }

    /// Live session, if any.
    #[must_use]
    pub fn session(&self) -> Option<&GroupCallSession> {
        self.session.as_ref()
    }

    /// Mutable live session, if any.
    pub fn session_mut(&mut self) -> Option<&mut GroupCallSession> {
        self.session.as_mut()
    }

    /// Pending invite, if any.
    #[must_use]
    pub fn pending_invite(&self) -> Option<&PendingGroupInvite> {
        self.pending_invite.as_ref()
    }

    /// Plan an outgoing group call: validate the roster
    /// against the cap and return the invitee peer ids
    /// (everyone except local, deduplicated, sorted for
    /// deterministic fan-out).
    ///
    /// # Errors
    ///
    /// Human-readable reason when the roster is empty or
    /// over the cap — with the exact cap, never a silent
    /// truncation to fit.
    pub fn plan_invite(
        local_id: &str,
        members: &[String],
        kind: GroupCallKind,
    ) -> Result<Vec<String>, String> {
        let mut invitees: Vec<String> = members
            .iter()
            .filter(|m| !m.is_empty() && m.as_str() != local_id)
            .cloned()
            .collect();
        invitees.sort();
        invitees.dedup();
        if invitees.is_empty() {
            return Err("This group has no other members to call.".to_string());
        }
        let total = invitees.len() + 1;
        let cap = kind.participant_cap();
        if total > cap {
            let label = match kind {
                GroupCallKind::Video => "video",
                GroupCallKind::Audio => "audio",
            };
            return Err(format!(
                "Group {label} calls are peer-to-peer mesh (no server): up to {cap} people total, this group has {total}. Start the call from a smaller group."
            ));
        }
        Ok(invitees)
    }

    /// Start hosting: build the session, admit every invitee
    /// (cap already validated by [`Self::plan_invite`]) and
    /// register a leg slot per invitee. Returns the events
    /// (who we offer to, per the glare-free rule).
    ///
    /// # Errors
    ///
    /// Reason text when a call is already live or the core
    /// rejects the roster.
    pub fn start_hosting(
        &mut self,
        call_id: Uuid,
        kind: GroupCallKind,
        local_id: &str,
        invitees: &[String],
        now_millis: u64,
    ) -> Result<Vec<GroupCallEvent>, String> {
        if self.is_active() {
            return Err("A group call is already in progress.".to_string());
        }
        let mut session = GroupCallSession::new(call_id, kind, local_id, now_millis)
            .map_err(|e| e.to_string())?;
        let mut events = Vec::new();
        for invitee in invitees {
            events.push(
                session
                    .admit(invitee, now_millis)
                    .map_err(|e| e.to_string())?,
            );
        }
        self.legs = invitees
            .iter()
            .map(|id| (id.clone(), GroupLeg::new()))
            .collect();
        self.session = Some(session);
        self.pending_invite = None;
        Ok(events)
    }

    /// Record an incoming invite (not auto-joined). Rejected
    /// when a call is already live or the roster is over cap
    /// — the caller declines on our behalf then.
    ///
    /// # Errors
    ///
    /// Reason text for the decline log/UI.
    pub fn note_invite(&mut self, mut invite: PendingGroupInvite) -> Result<(), String> {
        if self.is_active() {
            return Err("already in a group call".to_string());
        }
        if invite.members.len() > invite.call_kind.participant_cap() {
            return Err("invite roster exceeds the mesh cap".to_string());
        }
        // A re-invite for the same call refreshes the roster
        // but keeps the original ring clock (see
        // `received_millis`); a different call starts fresh.
        if let Some(existing) = &self.pending_invite {
            if existing.call_id == invite.call_id && existing.host_id == invite.host_id {
                invite.received_millis = existing.received_millis;
            }
        }
        self.pending_invite = Some(invite);
        Ok(())
    }

    /// Take the pending invite when its ring timeout has
    /// run out by `now_millis` (a missed group call);
    /// `None` while it is still ringable or absent. The
    /// caller stops the ringtone, records the missed call
    /// and tells the host — see `expire_group_invite`.
    pub fn expire_invite(&mut self, now_millis: u64) -> Option<PendingGroupInvite> {
        if self
            .pending_invite
            .as_ref()
            .is_some_and(|invite| invite.is_expired(now_millis))
        {
            self.pending_invite.take()
        } else {
            None
        }
    }

    /// Accept the pending invite: build the session as a
    /// joiner, admit the rest of the roster, register legs.
    /// Returns the invite (for the Join fan-out) and events.
    ///
    /// # Errors
    ///
    /// Reason text when there is no invite or the core
    /// rejects the roster.
    pub fn accept_invite(
        &mut self,
        local_id: &str,
        now_millis: u64,
    ) -> Result<(PendingGroupInvite, Vec<GroupCallEvent>), String> {
        let invite = self
            .pending_invite
            .take()
            .ok_or_else(|| "No group call invite to accept.".to_string())?;
        if invite.is_expired(now_millis) {
            // The ring ran out before the tap landed: joining
            // now would mesh into a call the host already
            // timed out. The app records it as missed.
            return Err(
                "That group call invite expired — it is in your call history as missed."
                    .to_string(),
            );
        }
        let mut session = GroupCallSession::join_existing(
            invite.call_id,
            invite.call_kind,
            local_id,
            &invite.host_id,
            now_millis,
        )
        .map_err(|e| e.to_string())?;
        let mut events = Vec::new();
        for member in &invite.members {
            if member == local_id || member == &invite.host_id {
                continue;
            }
            // A roster member may already be present via the
            // host slot; admit errors for duplicates are not
            // fatal to joining.
            if let Ok(event) = session.admit(member, now_millis) {
                events.push(event);
            }
        }
        self.legs = session
            .remote_peers()
            .iter()
            .map(|p| (p.peer_id.clone(), GroupLeg::new()))
            .collect();
        self.session = Some(session);
        Ok((invite, events))
    }

    /// Decline / clear the pending invite.
    pub fn decline_invite(&mut self) -> Option<PendingGroupInvite> {
        self.pending_invite.take()
    }

    /// Apply a roster signal from an authenticated sender.
    /// Leg slots follow join/leave events.
    ///
    /// # Errors
    ///
    /// Core rejection text (unknown sender, cap, mismatch).
    pub fn apply_signal(
        &mut self,
        sender: &str,
        signal: &GroupCallSignal,
        now_millis: u64,
    ) -> Result<Option<GroupCallEvent>, String> {
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| "no live group call".to_string())?;
        let event = session
            .apply_signal(sender, signal, now_millis)
            .map_err(|e| e.to_string())?;
        match &event {
            Some(GroupCallEvent::PeerJoined { peer_id, .. }) => {
                self.legs
                    .entry(peer_id.clone())
                    .or_insert_with(GroupLeg::new);
            }
            Some(GroupCallEvent::PeerLeft { peer_id }) => {
                self.legs.remove(peer_id);
            }
            _ => {}
        }
        Ok(event)
    }

    /// Store a created leg peer connection.
    pub fn set_leg_pc(&mut self, peer_id: &str, pc: Arc<dyn PeerConnection>) {
        self.legs
            .entry(peer_id.to_string())
            .or_insert_with(GroupLeg::new)
            .pc = Some(pc);
    }

    /// A leg's peer connection, if created.
    #[must_use]
    pub fn leg_pc(&self, peer_id: &str) -> Option<Arc<dyn PeerConnection>> {
        self.legs.get(peer_id).and_then(|leg| leg.pc.clone())
    }

    /// A leg's ICE-connected flag (shared with the WebRTC
    /// handler at creation).
    #[must_use]
    pub fn leg_connected_flag(&self, peer_id: &str) -> Option<Arc<AtomicBool>> {
        self.legs.get(peer_id).map(|leg| leg.connected.clone())
    }

    /// Peer ids with a leg slot, sorted.
    #[must_use]
    pub fn leg_peers(&self) -> Vec<String> {
        let mut peers: Vec<String> = self.legs.keys().cloned().collect();
        peers.sort();
        peers
    }

    /// End the call: drop every leg and the session.
    /// Returns the peer ids to send Leave to.
    pub fn end(&mut self) -> Vec<String> {
        let peers = self.leg_peers();
        if let Some(session) = self.session.as_mut() {
            session.end();
        }
        self.session = None;
        self.legs.clear();
        self.pending_invite = None;
        peers
    }

    /// Roster lines for the call screen: tile order from the
    /// core (active speaker first), `name · state` per line,
    /// local participant first. `name_of` resolves display
    /// names; unknown peers show a short id.
    pub fn roster_text(&mut self, now_millis: u64, name_of: impl Fn(&str) -> String) -> String {
        let Some(session) = self.session.as_mut() else {
            return String::new();
        };
        let active = session.active_speaker(now_millis);
        let local_id = session.local_id().to_string();
        let mut lines = vec![format!(
            "{} (you){}",
            name_of(&local_id),
            if active.as_deref() == Some(local_id.as_str()) {
                " · speaking"
            } else {
                ""
            }
        )];
        for peer_id in session.tile_order(now_millis) {
            let Some(participant) = session.participant(&peer_id) else {
                continue;
            };
            let state = match participant.leg {
                LegState::Invited => "invited",
                LegState::Connecting => "connecting",
                LegState::Connected => "connected",
                LegState::Failed => "failed",
                LegState::Left => "left",
            };
            let mut line = format!("{} · {state}", name_of(&peer_id));
            if participant.muted {
                line.push_str(" · muted");
            }
            if active.as_deref() == Some(peer_id.as_str()) {
                line.push_str(" · speaking");
            }
            lines.push(line);
        }
        lines.join("\n")
    }

    /// The honest cap notice for the live call (empty when
    /// no call is live).
    #[must_use]
    pub fn limit_notice(&self) -> String {
        self.session
            .as_ref()
            .map_or_else(String::new, GroupCallSession::limit_notice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn plan_invite_enforces_caps_honestly() {
        // Video: 4 total.
        let ok = GroupCallManager::plan_invite(
            "me",
            &members(&["me", "a", "b", "c"]),
            GroupCallKind::Video,
        )
        .unwrap();
        assert_eq!(ok, members(&["a", "b", "c"]));
        let err = GroupCallManager::plan_invite(
            "me",
            &members(&["me", "a", "b", "c", "d"]),
            GroupCallKind::Video,
        )
        .unwrap_err();
        assert!(err.contains("up to 4 people"), "{err}");
        // Audio: 8 total, same roster fits.
        assert!(
            GroupCallManager::plan_invite(
                "me",
                &members(&["me", "a", "b", "c", "d"]),
                GroupCallKind::Audio
            )
            .is_ok()
        );
        // Empty / self-only roster is an error, not a call.
        assert!(
            GroupCallManager::plan_invite("me", &members(&["me"]), GroupCallKind::Audio).is_err()
        );
    }

    #[test]
    fn frame_round_trips_and_is_disjoint_from_1to1() {
        let frame = GroupCallFrame::Invite {
            call_id: Uuid::now_v7(),
            group_id: None,
            call_kind: GroupCallKind::Video,
            host_id: "host".into(),
            members: members(&["host", "me"]),
        };
        let bytes = frame.to_bytes().unwrap();
        assert_eq!(GroupCallFrame::from_bytes(&bytes), Some(frame));
        // A 1:1 signalling payload is not a group frame.
        let one_to_one = serde_json::to_vec(&CallSignaling::Hangup).unwrap();
        assert_eq!(GroupCallFrame::from_bytes(&one_to_one), None);
    }

    #[test]
    fn host_invite_accept_leave_lifecycle() {
        let call_id = Uuid::now_v7();
        let mut host = GroupCallManager::new();
        let invitees = members(&["alice", "bob"]);
        let events = host
            .start_hosting(call_id, GroupCallKind::Audio, "me", &invitees, 1_000)
            .unwrap();
        assert_eq!(events.len(), 2);
        assert!(host.is_active());
        assert_eq!(host.leg_peers(), invitees);
        assert!(host.limit_notice().contains("up to 8 people"));
        // Second start while live is refused.
        assert!(
            host.start_hosting(Uuid::now_v7(), GroupCallKind::Audio, "me", &invitees, 1_100)
                .is_err()
        );

        // Alice accepts the invite and meshes with host + bob.
        let mut alice = GroupCallManager::new();
        alice
            .note_invite(PendingGroupInvite {
                host_id: "me".into(),
                group_id: None,
                call_id,
                call_kind: GroupCallKind::Audio,
                members: members(&["me", "alice", "bob"]),
                received_millis: 1_100,
            })
            .unwrap();
        let (_invite, _events) = alice.accept_invite("alice", 1_200).unwrap();
        assert_eq!(alice.leg_peers(), members(&["bob", "me"]));

        // Bob leaves on the host: leg slot is dropped.
        host.apply_signal("bob", &GroupCallSignal::Leave, 1_300)
            .unwrap();
        assert_eq!(host.leg_peers(), members(&["alice"]));
        let roster = host.roster_text(1_400, |id| id.to_string());
        assert!(roster.contains("me (you)"), "{roster}");
        assert!(roster.contains("alice"), "{roster}");

        // End returns Leave recipients and clears state.
        assert_eq!(host.end(), members(&["alice"]));
        assert!(!host.is_active());
    }

    #[test]
    fn pending_invite_expires_and_reinvite_keeps_the_clock() {
        let call_id = Uuid::now_v7();
        let invite = |received_millis: u64| PendingGroupInvite {
            host_id: "host".into(),
            group_id: None,
            call_id,
            call_kind: GroupCallKind::Audio,
            members: members(&["host", "me"]),
            received_millis,
        };
        let mut manager = GroupCallManager::new();
        manager.note_invite(invite(1_000)).unwrap();
        // Re-invite 40 s later: roster refresh, clock kept.
        manager.note_invite(invite(41_000)).unwrap();
        assert_eq!(manager.pending_invite().unwrap().received_millis, 1_000);
        // Still ringable just before the boundary, gone at it.
        assert!(manager.expire_invite(1_000 + 44_999).is_none());
        assert!(manager.pending_invite().is_some());
        let expired = manager.expire_invite(1_000 + 45_000).unwrap();
        assert_eq!(expired.call_id, call_id);
        assert!(manager.pending_invite().is_none());
        // Accepting after expiry is refused, not joined.
        manager.note_invite(invite(1_000)).unwrap();
        let err = manager.accept_invite("me", 1_000 + 45_000).unwrap_err();
        assert!(err.contains("expired"), "{err}");
        assert!(manager.pending_invite().is_none());
        assert!(!manager.is_active());
    }

    #[test]
    fn over_cap_invite_is_rejected_not_truncated() {
        let mut manager = GroupCallManager::new();
        let invite = PendingGroupInvite {
            host_id: "host".into(),
            group_id: None,
            call_id: Uuid::now_v7(),
            call_kind: GroupCallKind::Video,
            members: members(&["host", "a", "b", "c", "d"]),
            received_millis: 1_000,
        };
        assert!(manager.note_invite(invite).is_err());
        assert!(manager.pending_invite().is_none());
    }
}

// ---------------------------------------------------------------------
// App wiring (AppState, envelope fan-out, per-leg PeerConnections)
// ---------------------------------------------------------------------

use std::sync::atomic::Ordering;

use aether_media::webrtc::{
    add_audio_track, add_video_track, create_answer, create_offer,
    create_peer_connection_configured, handle_answer, handle_ice_candidate,
};
use aether_media::{MediaKind, RemoteTrackSink};
use tracing::{info, warn};

use crate::{AppState, display_name_for, ice_config_from_settings, now_millis, setup_call_media};

/// Send one group-call frame to a peer; `false` only on a
/// definite delivery failure.
async fn send_frame(state: &AppState, peer_id: &str, frame: &GroupCallFrame) -> bool {
    let Some(addr) = state.peer_addr(peer_id) else {
        warn!("group call frame to {peer_id}: no address known");
        return false;
    };
    // Sealed sender: roster/host/group/SDP never plaintext.
    let Some(bytes) = frame
        .to_bytes()
        .ok()
        .and_then(|plain| crate::seal_frame(state, peer_id, &plain))
    else {
        return false;
    };
    state.send_envelope_async_outcome(&addr, &bytes).await != crate::SendOutcome::Failed
}

/// Forward one leg's gathered ICE candidates as group leg
/// frames until the channel closes.
fn spawn_leg_ice_forwarder(
    state: &Arc<AppState>,
    mut receiver: tokio::sync::mpsc::Receiver<CallSignaling>,
    peer_id: String,
    call_id: Uuid,
) {
    let state = state.clone();
    state.runtime.handle().spawn(async move {
        while let Some(signal) = receiver.recv().await {
            let frame = GroupCallFrame::Leg { call_id, signal };
            send_frame(&state, &peer_id, &frame).await;
        }
    });
}

/// Create the PeerConnection for one leg. The first leg of
/// the call runs through the shared media pipeline (mic /
/// camera / speaker, exactly like a 1:1 call); further legs
/// negotiate real PeerConnections with tracks, but capture
/// fan-out / remote mixing for them is not wired yet — see
/// the module honesty note. Offers are created only when the
/// glare-free rule says we offer.
async fn create_leg(
    state: &Arc<AppState>,
    peer_id: &str,
    call_id: Uuid,
    kind: GroupCallKind,
    we_offer: bool,
    first_leg: bool,
) -> Result<(), String> {
    let (signalling_tx, signalling_rx) = tokio::sync::mpsc::channel::<CallSignaling>(32);
    let media_kind = match kind {
        GroupCallKind::Video => MediaKind::Video,
        GroupCallKind::Audio => MediaKind::Audio,
    };
    let pc = if first_leg {
        let pc = setup_call_media(state, signalling_tx, media_kind)
            .await
            .map_err(|e| e.to_string())?;
        if let Some(pipeline) = state
            .media_pipeline
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
        {
            pipeline.set_primary_peer(peer_id);
        }
        pc
    } else {
        let connected = state
            .group_call
            .lock()
            .ok()
            .and_then(|manager| manager.leg_connected_flag(peer_id));
        let sink = RemoteTrackSink::new();
        let pc = create_peer_connection_configured(
            Some(signalling_tx),
            Some(sink.clone()),
            connected,
            &ice_config_from_settings(state),
        )
        .await
        .map_err(|e| e.to_string())?;
        let audio_track = add_audio_track(&pc).await.map_err(|e| e.to_string())?;
        let video_track = if kind == GroupCallKind::Video {
            match add_video_track(&pc).await {
                Ok(track) => Some(track),
                Err(e) => {
                    warn!(
                        "group leg video track failed for {peer_id}: {e}; leg continues audio-only"
                    );
                    None
                }
            }
        } else {
            None
        };
        // Wire the leg into the shared pipeline: capture
        // fan-out to its tracks, remote media into the
        // mixer + its tile. Without a pipeline (first leg
        // failed to start) the leg negotiates but carries
        // no media — say so, never fake it.
        match state
            .media_pipeline
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
        {
            Some(pipeline) => {
                pipeline.add_fanout_audio_track(audio_track).await;
                if let Some(track) = video_track {
                    pipeline.add_fanout_video_track(track).await;
                }
                pipeline.attach_remote_leg(state.runtime.handle(), peer_id, sink);
            }
            None => {
                warn!("group leg for {peer_id} has no media pipeline; media not wired");
            }
        }
        pc
    };
    if let Ok(mut manager) = state.group_call.lock() {
        manager.set_leg_pc(peer_id, pc.clone());
    }
    spawn_leg_ice_forwarder(state, signalling_rx, peer_id.to_string(), call_id);
    if we_offer {
        let offer = create_offer(&pc).await.map_err(|e| e.to_string())?;
        let frame = GroupCallFrame::Leg {
            call_id,
            signal: CallSignaling::Offer(offer),
        };
        if !send_frame(state, peer_id, &frame).await {
            return Err(format!("could not deliver group leg offer to {peer_id}"));
        }
    }
    Ok(())
}

/// Start a group call in the current group conversation:
/// validate caps, fan the invite out to every member, admit
/// them, and create a leg per member (offering where the
/// glare-free rule says so).
///
/// # Errors
///
/// Human reason: not a group, over cap, already in a call,
/// or no member reachable.
pub fn start_group_call(state: &Arc<AppState>, video: bool) -> Result<(), String> {
    if state.call.lock().is_ok_and(|guard| guard.is_some()) {
        return Err("Finish the current call first.".to_string());
    }
    let conversation_id = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
        .ok_or_else(|| "Open a group chat first.".to_string())?;
    if crate::conversation_kind(state, conversation_id).as_deref() != Some("group") {
        return Err("Group calls start from a group chat.".to_string());
    }
    let members = state
        .session
        .group_members(conversation_id)
        .map_err(|e| e.to_string())?;
    let kind = if video {
        GroupCallKind::Video
    } else {
        GroupCallKind::Audio
    };
    let invitees = GroupCallManager::plan_invite(&state.local_peer_id, &members, kind)?;
    let call_id = Uuid::now_v7();
    let events = state
        .group_call
        .lock()
        .map_err(|_| "group call state unavailable".to_string())?
        .start_hosting(call_id, kind, &state.local_peer_id, &invitees, now_millis())?;
    // Call history: track the group call from hosting;
    // end / failure paths finish it.
    crate::calls_app::begin(
        state,
        call_id,
        "",
        &crate::conversation_record(state, conversation_id)
            .map_or_else(|| "Group call".to_string(), |record| record.title),
        Some(conversation_id),
        aether_messaging::call_history::HistoryDirection::Outgoing,
        crate::calls_app::history_media_group(kind),
    );
    let mut roster = vec![state.local_peer_id.clone()];
    roster.extend(invitees.iter().cloned());
    let invite = GroupCallFrame::Invite {
        call_id,
        group_id: Some(conversation_id),
        call_kind: kind,
        host_id: state.local_peer_id.clone(),
        members: roster,
    };
    let state_for_work = state.clone();
    state.runtime.block_on(async move {
        let mut reached = 0usize;
        for invitee in &invitees {
            if send_frame(&state_for_work, invitee, &invite).await {
                reached += 1;
            }
        }
        if reached == 0 {
            crate::calls_app::finish(
                &state_for_work,
                call_id,
                aether_messaging::call_history::CallEndReason::SetupFailed,
            );
            return Err(
                "Couldn't reach any group member — they may be offline. Try again when they're online."
                    .to_string(),
            );
        }
        let mut first = true;
        for event in events {
            if let GroupCallEvent::PeerJoined { peer_id, we_offer } = event {
                if let Err(e) =
                    create_leg(&state_for_work, &peer_id, call_id, kind, we_offer, first).await
                {
                    warn!("group leg setup failed for {peer_id}: {e}");
                    if let Ok(mut manager) = state_for_work.group_call.lock() {
                        if let Some(session) = manager.session_mut() {
                            let _ = session.set_leg(&peer_id, LegState::Failed);
                        }
                    }
                }
                first = false;
            }
        }
        info!("group call started ({kind:?}, {} invitees)", invitees.len());
        Ok(())
    })
}

/// Expire a pending group invite whose ring timeout ran
/// out: stop the ringtone, record it as a missed call and
/// tell the host (Decline) so their side stops ringing us.
/// Returns `true` when an invite expired. Called from the
/// node-task call poll and from the accept / decline paths
/// (a tap landing after the boundary is a missed call,
/// never a late join or a decline).
pub fn expire_group_invite(state: &Arc<AppState>) -> bool {
    let invite = state
        .group_call
        .lock()
        .ok()
        .and_then(|mut manager| manager.expire_invite(now_millis()));
    let Some(invite) = invite else {
        return false;
    };
    state.push.ringtone().stop_ringing();
    crate::calls_app::finish(
        state,
        invite.call_id,
        aether_messaging::call_history::CallEndReason::Timeout,
    );
    info!(
        "group call invite from {} expired unanswered",
        invite.host_id
    );
    let frame = GroupCallFrame::Signal {
        call_id: invite.call_id,
        signal: GroupCallSignal::Decline,
    };
    let state_for_work = state.clone();
    state.runtime.spawn(async move {
        send_frame(&state_for_work, &invite.host_id, &frame).await;
    });
    true
}

/// Accept a pending group invite: join the session, fan
/// `Join` out to the roster, create legs (offering where the
/// glare-free rule says so; the host leg is answered when
/// their offer arrives).
///
/// # Errors
///
/// Human reason when there is no invite or joining fails.
pub fn accept_group_invite(state: &Arc<AppState>) -> Result<bool, String> {
    if expire_group_invite(state) {
        return Err(
            "That group call invite expired — it is in your call history as missed.".to_string(),
        );
    }
    let has_invite = state
        .group_call
        .lock()
        .is_ok_and(|manager| manager.pending_invite().is_some());
    if !has_invite {
        return Ok(false);
    }
    state.push.ringtone().stop_ringing();
    let (invite, events) = match state
        .group_call
        .lock()
        .map_err(|_| "group call state unavailable".to_string())?
        .accept_invite(&state.local_peer_id, now_millis())
    {
        Ok(pair) => pair,
        Err(e) => {
            // The boundary crossed between the expiry
            // pre-check and here: still a missed call in
            // history, never a dangling live entry.
            if e.contains("expired") {
                crate::calls_app::finish_group(
                    state,
                    aether_messaging::call_history::CallEndReason::Timeout,
                );
            }
            return Err(e);
        }
    };
    crate::calls_app::note_group_answered(state, invite.call_id);
    let state_for_work = state.clone();
    state.runtime.block_on(async move {
        let join = GroupCallFrame::Signal {
            call_id: invite.call_id,
            signal: GroupCallSignal::Join,
        };
        for member in &invite.members {
            if member != &state_for_work.local_peer_id {
                send_frame(&state_for_work, member, &join).await;
            }
        }
        // Host leg first (pipeline), then the rest of the mesh.
        let host_we_offer = state_for_work.local_peer_id < invite.host_id;
        if let Err(e) = create_leg(
            &state_for_work,
            &invite.host_id,
            invite.call_id,
            invite.call_kind,
            host_we_offer,
            true,
        )
        .await
        {
            warn!("group host leg setup failed: {e}");
        }
        for event in events {
            if let GroupCallEvent::PeerJoined { peer_id, we_offer } = event {
                if let Err(e) = create_leg(
                    &state_for_work,
                    &peer_id,
                    invite.call_id,
                    invite.call_kind,
                    we_offer,
                    false,
                )
                .await
                {
                    warn!("group leg setup failed for {peer_id}: {e}");
                }
            }
        }
        Ok(true)
    })
}

/// Decline a pending group invite (tells the host).
pub fn decline_group_invite(state: &Arc<AppState>) -> bool {
    // A decline tap after the ring ran out is a missed
    // call, not a decline.
    if expire_group_invite(state) {
        return true;
    }
    let invite = state
        .group_call
        .lock()
        .ok()
        .and_then(|mut manager| manager.decline_invite());
    let Some(invite) = invite else {
        return false;
    };
    crate::calls_app::finish(
        state,
        invite.call_id,
        aether_messaging::call_history::CallEndReason::DeclinedLocally,
    );
    state.push.ringtone().stop_ringing();
    let frame = GroupCallFrame::Signal {
        call_id: invite.call_id,
        signal: GroupCallSignal::Decline,
    };
    let state_for_work = state.clone();
    state.runtime.spawn(async move {
        send_frame(&state_for_work, &invite.host_id, &frame).await;
    });
    true
}

/// End the live group call: `Leave` fan-out, leg teardown,
/// media cleanup. Returns `true` when a call was live.
pub fn end_group_call(state: &Arc<AppState>) -> bool {
    let (peers, call_id, pending_id) = state.group_call.lock().map_or_else(
        |_| (Vec::new(), Uuid::nil(), None),
        |mut manager| {
            let call_id = manager.session().map_or_else(Uuid::nil, |s| s.id());
            let pending_id = manager.pending_invite().map(|invite| invite.call_id);
            (manager.end(), call_id, pending_id)
        },
    );
    if call_id != Uuid::nil() {
        crate::calls_app::finish(
            state,
            call_id,
            aether_messaging::call_history::CallEndReason::LocalHangup,
        );
    } else if let Some(pending_id) = pending_id {
        // Ending from the invite screen is a decline.
        crate::calls_app::finish(
            state,
            pending_id,
            aether_messaging::call_history::CallEndReason::DeclinedLocally,
        );
    }
    if peers.is_empty() {
        return call_id != Uuid::nil() || pending_id.is_some();
    }
    let state_for_work = state.clone();
    state.runtime.spawn(async move {
        for peer in &peers {
            if let Some(addr) = state_for_work.peer_addr(peer) {
                let frame = GroupCallFrame::Signal {
                    call_id,
                    signal: GroupCallSignal::Leave,
                };
                if let Some(bytes) = frame
                    .to_bytes()
                    .ok()
                    .and_then(|plain| crate::seal_frame(&state_for_work, peer, &plain))
                {
                    state_for_work.send_envelope_async(&addr, &bytes).await;
                }
            }
        }
    });
    crate::end_call_cleanup(state);
    info!("group call ended");
    true
}

/// Handle one incoming group-call frame. Returns `true`
/// when the UI should refresh.
pub async fn handle_group_call_frame(
    state: &Arc<AppState>,
    peer_id: &str,
    frame: GroupCallFrame,
) -> bool {
    match frame {
        GroupCallFrame::Invite {
            call_id,
            group_id,
            call_kind,
            host_id,
            members,
        } => {
            // The frame sender must be the claimed host, and
            // we must actually be on the roster.
            if host_id != peer_id || !members.iter().any(|m| m == &state.local_peer_id) {
                warn!("rejected group invite from {peer_id}: host/roster mismatch");
                return false;
            }
            if state.call.lock().is_ok_and(|guard| guard.is_some()) {
                let decline = GroupCallFrame::Signal {
                    call_id,
                    signal: GroupCallSignal::Decline,
                };
                send_frame(state, peer_id, &decline).await;
                crate::calls_app::record_busy_missed(
                    state,
                    call_id,
                    peer_id,
                    &group_id
                        .and_then(|id| crate::conversation_record(state, id))
                        .map_or_else(|| display_name_for(state, peer_id), |record| record.title),
                    group_id,
                    crate::calls_app::history_media_group(call_kind),
                );
                return true;
            }
            let invite = PendingGroupInvite {
                host_id,
                group_id,
                call_id,
                call_kind,
                members,
                received_millis: now_millis(),
            };
            let noted = state
                .group_call
                .lock()
                .map_or_else(|_| Err("lock".to_string()), |mut m| m.note_invite(invite));
            match noted {
                Ok(()) => {
                    crate::calls_app::begin(
                        state,
                        call_id,
                        peer_id,
                        &group_id
                            .and_then(|id| crate::conversation_record(state, id))
                            .map_or_else(
                                || display_name_for(state, peer_id),
                                |record| record.title,
                            ),
                        group_id,
                        aether_messaging::call_history::HistoryDirection::Incoming,
                        crate::calls_app::history_media_group(call_kind),
                    );
                    info!("incoming group call invite from {peer_id}");
                    state
                        .push
                        .ringtone()
                        .start_ringing(&display_name_for(state, peer_id));
                    true
                }
                Err(reason) => {
                    warn!("declined group invite from {peer_id}: {reason}");
                    if reason.contains("already in a group call") {
                        crate::calls_app::record_busy_missed(
                            state,
                            call_id,
                            peer_id,
                            &group_id
                                .and_then(|id| crate::conversation_record(state, id))
                                .map_or_else(
                                    || display_name_for(state, peer_id),
                                    |record| record.title,
                                ),
                            group_id,
                            crate::calls_app::history_media_group(call_kind),
                        );
                    }
                    let decline = GroupCallFrame::Signal {
                        call_id,
                        signal: GroupCallSignal::Decline,
                    };
                    send_frame(state, peer_id, &decline).await;
                    false
                }
            }
        }
        GroupCallFrame::Signal { call_id, signal } => {
            // Host cancelling while our invite is still
            // pending: a missed group call, invite cleared.
            let pending_host = state.group_call.lock().ok().and_then(|manager| {
                manager
                    .pending_invite()
                    .filter(|invite| invite.call_id == call_id)
                    .map(|invite| invite.host_id.clone())
            });
            if let Some(host_id) = pending_host {
                if host_id == peer_id && matches!(signal, GroupCallSignal::Leave) {
                    if let Ok(mut manager) = state.group_call.lock() {
                        let _ = manager.decline_invite();
                    }
                    state.push.ringtone().stop_ringing();
                    crate::calls_app::finish(
                        state,
                        call_id,
                        aether_messaging::call_history::CallEndReason::PeerHangup,
                    );
                    return true;
                }
            }
            let event = state.group_call.lock().ok().and_then(|mut manager| {
                manager
                    .apply_signal(peer_id, &signal, now_millis())
                    .map_err(|e| warn!("group signal from {peer_id} rejected: {e}"))
                    .ok()
                    .flatten()
            });
            if let Some(GroupCallEvent::PeerLeft { peer_id: left }) = &event {
                if let Some(pipeline) = state
                    .media_pipeline
                    .lock()
                    .ok()
                    .and_then(|guard| guard.clone())
                {
                    pipeline.detach_remote_leg(left);
                }
            }
            if let Some(GroupCallEvent::PeerJoined {
                peer_id: joined,
                we_offer,
            }) = event
            {
                let kind = state
                    .group_call
                    .lock()
                    .ok()
                    .and_then(|m| m.session().map(|s| s.kind()))
                    .unwrap_or(GroupCallKind::Audio);
                let call_id = state
                    .group_call
                    .lock()
                    .ok()
                    .and_then(|m| m.session().map(|s| s.id()))
                    .unwrap_or_else(Uuid::nil);
                if let Err(e) = create_leg(state, &joined, call_id, kind, we_offer, false).await {
                    warn!("group leg setup failed for {joined}: {e}");
                }
            }
            true
        }
        GroupCallFrame::Leg { call_id, signal } => {
            handle_leg_signal(state, peer_id, call_id, signal).await
        }
    }
}

/// Apply one per-leg WebRTC signal from `peer_id`.
async fn handle_leg_signal(
    state: &Arc<AppState>,
    peer_id: &str,
    call_id: Uuid,
    signal: CallSignaling,
) -> bool {
    let live_call = state
        .group_call
        .lock()
        .ok()
        .and_then(|m| m.session().map(|s| (s.id(), s.kind())));
    let Some((live_id, kind)) = live_call else {
        warn!("group leg signal from {peer_id} with no live group call");
        return false;
    };
    if live_id != call_id {
        warn!("group leg signal from {peer_id} for a different call");
        return false;
    }
    match signal {
        CallSignaling::Offer(offer) => {
            // Ensure a leg exists, then answer on it.
            let existing = state.group_call.lock().ok().and_then(|m| m.leg_pc(peer_id));
            let pc = match existing {
                Some(pc) => pc,
                None => {
                    if let Err(e) = create_leg(state, peer_id, call_id, kind, false, false).await {
                        warn!("group leg create failed for {peer_id}: {e}");
                        return false;
                    }
                    let Some(pc) = state.group_call.lock().ok().and_then(|m| m.leg_pc(peer_id))
                    else {
                        return false;
                    };
                    pc
                }
            };
            match create_answer(&pc, &offer).await {
                Ok(answer) => {
                    if let Ok(mut manager) = state.group_call.lock() {
                        if let Some(session) = manager.session_mut() {
                            let _ = session.set_leg(peer_id, LegState::Connecting);
                        }
                    }
                    let frame = GroupCallFrame::Leg {
                        call_id,
                        signal: CallSignaling::Answer(answer),
                    };
                    send_frame(state, peer_id, &frame).await;
                    true
                }
                Err(e) => {
                    warn!("group leg answer failed for {peer_id}: {e}");
                    false
                }
            }
        }
        CallSignaling::Answer(answer) => {
            let Some(pc) = state.group_call.lock().ok().and_then(|m| m.leg_pc(peer_id)) else {
                return false;
            };
            match handle_answer(&pc, &answer).await {
                Ok(()) => {
                    if let Ok(mut manager) = state.group_call.lock() {
                        if let Some(session) = manager.session_mut() {
                            let _ = session.set_leg(peer_id, LegState::Connecting);
                        }
                    }
                    true
                }
                Err(e) => {
                    warn!("group leg answer apply failed for {peer_id}: {e}");
                    false
                }
            }
        }
        CallSignaling::IceCandidate(json) => {
            let Some(pc) = state.group_call.lock().ok().and_then(|m| m.leg_pc(peer_id)) else {
                return false;
            };
            handle_ice_candidate(&pc, &json).await.is_ok()
        }
        CallSignaling::Hangup => {
            if let Some(pipeline) = state
                .media_pipeline
                .lock()
                .ok()
                .and_then(|guard| guard.clone())
            {
                pipeline.detach_remote_leg(peer_id);
            }
            if let Ok(mut manager) = state.group_call.lock() {
                let _ = manager.apply_signal(peer_id, &GroupCallSignal::Leave, now_millis());
            }
            true
        }
        CallSignaling::ScreenShare(sharing) => {
            if let Ok(mut manager) = state.group_call.lock() {
                let _ = manager.apply_signal(
                    peer_id,
                    &GroupCallSignal::ScreenShare { sharing },
                    now_millis(),
                );
            }
            true
        }
    }
}

/// Poll leg ICE flags into leg states (called from the node
/// task tick): a leg whose flag flipped is Connected.
/// Also feeds mixer/mic audio levels into the core's
/// active-speaker tracking, so tile order and the speaking
/// marker follow real voices.
pub fn poll_group_legs(state: &AppState) {
    if let Some(pipeline) = state
        .media_pipeline
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
    {
        if pipeline.group_mixing() {
            let levels = pipeline.audio_levels();
            let local_level = pipeline.local_audio_level();
            if let Ok(mut manager) = state.group_call.lock() {
                if let Some(session) = manager.session_mut() {
                    let now = now_millis();
                    let local_id = session.local_id().to_string();
                    session.observe_audio_level(&local_id, local_level, now);
                    for (peer_id, level) in levels {
                        session.observe_audio_level(&peer_id, level, now);
                    }
                }
            }
        }
    }
    let mut any_connected = false;
    {
        let Ok(mut manager) = state.group_call.lock() else {
            return;
        };
        let peers = manager.leg_peers();
        for peer in peers {
            let connected = manager
                .leg_connected_flag(&peer)
                .is_some_and(|flag| flag.load(Ordering::SeqCst));
            if connected {
                if let Some(session) = manager.session_mut() {
                    if session
                        .participant(&peer)
                        .is_some_and(|p| p.leg == LegState::Connecting)
                    {
                        let _ = session.set_leg(&peer, LegState::Connected);
                        any_connected = true;
                    }
                }
            }
        }
    }
    if any_connected {
        crate::calls_app::note_group_connected(state);
    }
}

/// Roster + limit text for the call screen (empty when no
/// group call / invite).
pub fn group_call_ui_text(state: &AppState) -> (String, String) {
    let Ok(mut manager) = state.group_call.lock() else {
        return (String::new(), String::new());
    };
    if let Some(invite) = manager
        .pending_invite()
        .filter(|invite| !invite.is_expired(now_millis()))
    {
        let roster = invite
            .members
            .iter()
            .map(|m| display_name_for(state, m))
            .collect::<Vec<_>>()
            .join(", ");
        return (roster, String::new());
    }
    let limit = manager.limit_notice();
    let roster = manager.roster_text(now_millis(), |id| display_name_for(state, id));
    (roster, limit)
}

/// Tile grid model for the call screen: `(peer_id, name,
/// speaking)` in the core's tile order (active speaker
/// first). Images come from the pipeline's tile store;
/// a peer with no decoded frame yet renders as a name
/// tile, never a fake image.
pub fn group_tiles(state: &AppState) -> Vec<(String, String, bool)> {
    let Ok(mut manager) = state.group_call.lock() else {
        return Vec::new();
    };
    let Some(session) = manager.session_mut() else {
        return Vec::new();
    };
    let now = now_millis();
    let active = session.active_speaker(now);
    session
        .tile_order(now)
        .into_iter()
        .map(|peer_id| {
            let speaking = active.as_deref() == Some(peer_id.as_str());
            let name = display_name_for(state, &peer_id);
            (peer_id, name, speaking)
        })
        .collect()
}
