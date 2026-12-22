//! Group calls: serverless relay-tree core.
//!
//! There is no SFU server and no call server - participants
//! themselves form the SFU: the roster is arranged into a
//! deterministic relay tree ([`crate::relay_tree`]) rooted at
//! the host, each phone holds WebRTC legs only to its tree
//! neighbours, and streams are forwarded along tree edges
//! (packet copy, no re-encode). Per-phone *leg count* is
//! bounded by its own fan-out and depth grows
//! logarithmically; upload bytes still grow with the
//! joined-source count for internal relays (each forwards
//! every source), which `mesh_budget` accounts per stream
//! copy. There is **no participant cap** - quality adapts
//! to each device and network instead of anyone being
//! turned away, Jami-style. Signalling stays pairwise
//! over the authenticated 1:1 channel
//! ([`crate::auth_signaling`]) after a group-fan-out invite.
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
/// Largest peer id accepted into the roster (fingerprint
/// hex is 64 chars). Bounded by the relay source tag,
/// which length-prefixes the id with one byte
/// (`relay_tree::MAX_RELAY_PEER_ID_BYTES`): a longer id
/// could join the roster but its media could never be
/// tagged or forwarded, so it is refused up front
/// instead of silently dropped per packet.
pub const MAX_GROUP_PEER_ID_BYTES: usize = crate::relay_tree::MAX_RELAY_PEER_ID_BYTES;
/// Departed-participant tombstones retained. A `Left`
/// entry is what makes a bare re-`Join` (without a fresh
/// invite) refuse, but retaining every leaver for the
/// life of a long, churny call is unbounded state: past
/// this many, the oldest tombstones are pruned. A pruned
/// leaver is still refused a bare Join (unknown sender)
/// and still needs a fresh invite to return, so pruning
/// changes no gate — only `participant()` lookup of a
/// long-departed peer.
pub const MAX_LEFT_TOMBSTONES: usize = 1024;

/// Audio-only or audio+video group call. Neither kind has a
/// participant cap; video adapts its encode rung to each
/// phone's fan-out as the roster grows.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum GroupCallKind {
    /// Audio only.
    Audio,
    /// Audio + video.
    Video,
}

/// State of one mesh leg (one remote participant).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum LegState {
    /// Invited, no confirmation yet (invite in flight).
    Invited,
    /// Their device confirmed it is ringing (authenticated
    /// ringing ack); nobody has joined yet. Never entered
    /// optimistically at invite time.
    Ringing,
    /// Offer/answer exchanged, ICE gathering.
    Connecting,
    /// Media flowing.
    Connected,
    /// Leg failed (ICE timeout etc.); may be re-invited.
    Failed,
    /// Participant left (terminal for this call).
    Left,
}

// slice6: detached / stepped-away roster presence,
/// orthogonal to leg state: a stepped-away participant
/// keeps their slot and legs but sends no media; a
/// detached participant has left the group media (e.g.
/// detached to a 1:1) while the roster still names them
/// until they leave/rejoin — never silently vanished.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum ParticipantPresence {
    /// Present and media-active.
    #[default]
    Active,
    /// Stepped away: in the call, media gated, shown so.
    SteppedAway,
    /// Detached from group media (1:1 detach / parked).
    Detached,
}

impl ParticipantPresence {
    /// Stable code for UI logic.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::SteppedAway => "stepped_away",
            Self::Detached => "detached",
        }
    }
}

// slice6: group moderation orders. Authorization is
/// checked in the core before any apply: only a roster
/// moderator (host-signed moderator set from the invite,
/// host always included) may order, never against
/// themselves or the host (kick), and `MuteRequest` is
/// target-enforced — the target's own client mutes
/// visibly and announces it; nobody silently mutes
/// another participant's roster entry.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ModerationOrder {
    /// Ask `target`'s client to mute itself (visible).
    MuteRequest {
        /// Participant asked to mute.
        target: String,
    },
    /// Remove `target`: roster removal, plus epoch
    /// rotation by the host on `PeerLeft`.
    /// slice6-falsify-fix (P0-4): cryptographic exclusion
    /// is complete only once that host rotation lands; a
    /// non-host moderator's kick with the host offline
    /// queues/surfaces the rotation and must not claim
    /// the kicked participant already cannot read on.
    Kick {
        /// Participant removed.
        target: String,
    },
    /// Lower `target`'s raised hand.
    LowerHand {
        /// Participant whose hand is lowered.
        target: String,
    },
    /// Pin/unpin `target` for everyone (spotlight pin).
    Pin {
        /// Participant pinned/unpinned.
        target: String,
        /// True = pin, false = unpin.
        pinned: bool,
    },
}

impl ModerationOrder {
    /// The participant the order acts on.
    #[must_use]
    pub fn target(&self) -> &str {
        match self {
            Self::MuteRequest { target }
            | Self::Kick { target }
            | Self::LowerHand { target }
            | Self::Pin { target, .. } => target,
        }
    }
}

/// One participant in the roster.
#[derive(Clone, Debug, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "roster state fields are independent announced flags read across the app"
)]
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
    /// Hand raised (conference presence; announced by the
    /// participant themselves, never set by anyone else).
    pub hand_raised: bool,
    /// This participant is recording the call locally.
    /// Announced so the roster can show it — recording
    /// without the room knowing is not a feature.
    pub recording: bool,
    // slice6: presence + moderation-visible state.
    /// Active / stepped away / detached.
    pub presence: ParticipantPresence,
    /// Pinned by a moderator for everyone.
    pub pinned: bool,
    /// Transport axis for this participant's leg(s).
    pub transport: crate::call::TransportState,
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
        /// Audio or video.
        kind: GroupCallKind,
    },
    /// Sender's device is ringing for this invite (the
    /// group counterpart of the 1:1 ringing ack): the host
    /// roster may show "ringing" only after this arrives.
    Ringing,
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
    /// Sender's own media/presence state changed: mute,
    /// camera, hand raised, local recording. Self-announced
    /// only — the core applies it to the sender's roster
    /// entry and nobody else's, so one participant cannot
    /// mute, unmute or fake-record another. (A host
    /// mute-*request* would be a separate signal the
    /// target's client honours visibly; silently muting
    /// someone else is not implemented on purpose.)
    MediaState {
        /// Microphone muted.
        muted: bool,
        /// Camera on.
        video_on: bool,
        /// Hand raised.
        hand_raised: bool,
        /// Recording the call locally.
        recording: bool,
    },
    // slice6: moderator order (see ModerationOrder);
    /// core authorizes sender ∈ signed moderator set
    /// before applying anything.
    /// A moderation order from a moderator.
    Moderation {
        /// The order.
        order: ModerationOrder,
    },
    // slice6: self-announced presence change.
    /// Sender stepped away / detached / returned.
    Presence {
        /// New presence for the sender only.
        presence: ParticipantPresence,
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
    /// A participant's media/presence state changed;
    /// repaint the roster/tile badges.
    MediaStateChanged {
        /// Participant whose state changed.
        peer_id: String,
    },
    // slice6: a mute request addressed to the local
    /// participant: the app mutes locally (visibly) and
    /// announces `MediaState`; the roster entry is never
    /// flipped by the moderator directly.
    /// Moderator asked us to mute; enforce locally.
    MuteRequested {
        /// Moderator who asked.
        by: String,
    },
    // slice6-falsify-fix (P0-4): we were kicked by a
    /// moderator: leave the call. The epoch excludes us
    /// only once the host completes its rotation.
    /// A moderator removed the local participant.
    Kicked {
        /// Moderator who removed us.
        by: String,
    },
    // slice6: presence / pin changed; repaint roster.
    /// A participant's presence or pin changed.
    PresenceChanged {
        /// Participant whose presence/pin changed.
        peer_id: String,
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
    // slice6: roster-signed moderator set (host included
    /// by construction; set from the signed invite).
    moderators: std::collections::BTreeSet<String>,
    screen_sharer: Option<String>,
    active_speaker: Option<String>,
    active_since_millis: u64,
    ended: bool,
}

impl GroupCallSession {
    /// Start a group call as host.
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
        if local_id.is_empty()
            || host_id.is_empty()
            || local_id.len() > MAX_GROUP_PEER_ID_BYTES
            || host_id.len() > MAX_GROUP_PEER_ID_BYTES
        {
            return Err(MediaError::Invalid("group call peer id is invalid".into()));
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
                hand_raised: false,
                recording: false,
                presence: ParticipantPresence::Active, // slice6-compile-fix: dup fields removed
                pinned: false,
                transport: crate::call::TransportState::Live,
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
                    hand_raised: false,
                    recording: false,
                    presence: ParticipantPresence::Active, // slice6-compile-fix: dup fields removed
                    pinned: false,
                    transport: crate::call::TransportState::Live,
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
            moderators: std::collections::BTreeSet::from([host_id.to_string()]), // slice6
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
                    LegState::Invited
                        | LegState::Ringing
                        | LegState::Connecting
                        | LegState::Connected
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

    // slice6-compile-fix: roster-signal broadcast recipients.
    /// Remote peer ids a roster signal must reach:
    /// `remote_peers` plus an explicitly included peer.
    /// Kick applies locally first (target leg becomes
    /// `Left`, so `remote_peers` excludes them); without
    /// the explicit include the kicked peer would never
    /// receive the Kick order and would stay in the call.
    /// The included peer is added only when they are a
    /// remote roster participant (never local, never a
    /// stranger), and never duplicated.
    #[must_use]
    pub fn roster_broadcast_recipients(&self, include: Option<&str>) -> Vec<String> {
        let mut recipients: Vec<String> = self
            .remote_peers()
            .iter()
            .map(|p| p.peer_id.clone())
            .collect();
        if let Some(extra) = include
            && extra != self.local_id
            && self.participants.contains_key(extra)
            && !recipients.iter().any(|r| r == extra)
        {
            recipients.push(extra.to_string());
        }
        recipients
    }

    /// One participant by peer id.
    #[must_use]
    pub fn participant(&self, peer_id: &str) -> Option<&Participant> {
        self.participants.get(peer_id)
    }

    /// Whether `peer_id` has actually joined (connecting
    /// or connected) — as opposed to merely invited,
    /// failed, or left. This is the roster/authorship
    /// gate for media: only joined peers may be accepted
    /// as a relay media source or have an authorship key
    /// pinned. An invitee who never joined holds the
    /// invite (and possibly the epoch secret) but has not
    /// been admitted to the live call; a failed/left peer
    /// must not keep injecting or forwarding media under
    /// its source tag. `remote_peers` deliberately
    /// includes invited/failed peers for signalling and
    /// Leave fan-out and must not be used as that gate.
    #[must_use]
    pub fn is_joined(&self, peer_id: &str) -> bool {
        // slice6: a detached participant is not joined for
        // media/authorship purposes until they return.
        self.participants.get(peer_id).is_some_and(|p| {
            matches!(p.leg, LegState::Connecting | LegState::Connected)
                && p.presence != ParticipantPresence::Detached
        })
    }

    /// Remote peer ids that have actually joined — the
    /// allowed media-source / authorship-pin set for the
    /// pipeline (see [`Self::is_joined`]).
    #[must_use]
    pub fn joined_peer_ids(&self) -> Vec<String> {
        self.participants
            .values()
            .filter(|p| {
                p.peer_id != self.local_id
                    && matches!(p.leg, LegState::Connecting | LegState::Connected)
                    && p.presence != ParticipantPresence::Detached // slice6
            })
            .map(|p| p.peer_id.clone())
            .collect()
    }

    /// Capacity copy the UI shows: no fixed limit, quality
    /// adapts. Never a people cap.
    #[must_use]
    pub fn limit_notice(&self) -> String {
        let people = self.participant_count();
        format!(
            "{people} people in this relay-tree call - no fixed limit, quality adapts to device and network"
        )
    }

    /// Whether one more participant may join: always, while
    /// the call is live. There is no participant cap; the
    /// relay tree absorbs growth in depth.
    #[must_use]
    pub fn can_admit(&self) -> bool {
        !self.ended
    }

    /// Relay tree over the current roster (host-rooted),
    /// using default capacities unless the app supplies
    /// measured ones. Neighbours in this tree are the only
    /// legs a participant needs, however large the call.
    ///
    /// Supplied capacities are intersected with the live
    /// roster: an entry naming a non-participant (or a
    /// left/failed one) is ignored, and a roster member
    /// with no supplied entry gets the default capacity.
    /// Capacities may arrive from peer gossip, so trusting
    /// the slice as the roster would let a peer inject
    /// strangers into the tree (legs and forwarded media
    /// to non-members) or drop members from it. If the
    /// host has left/failed, the tree re-roots at the
    /// smallest live roster id (see
    /// `relay_tree::RelayTree::build_seeded`) instead of
    /// routing through the departed host.
    #[must_use]
    pub fn relay_tree(
        &self,
        capacities: &[crate::relay_tree::RelayCapacity],
    ) -> crate::relay_tree::RelayTree {
        let stream_bps = match self.kind {
            GroupCallKind::Video => VIDEO_STREAM_BITRATE_BPS + AUDIO_STREAM_BITRATE_BPS,
            GroupCallKind::Audio => AUDIO_STREAM_BITRATE_BPS,
        };
        let live: std::collections::BTreeSet<&str> = self
            .participants
            .values()
            .filter(|p| {
                p.leg != LegState::Left
                    && p.leg != LegState::Failed
                    // slice6: a detached participant left the
                    // group media; routing a subtree through
                    // them strands it behind a non-forwarder.
                    && p.presence != ParticipantPresence::Detached
            })
            .map(|p| p.peer_id.as_str())
            .collect();
        let mut owned: Vec<crate::relay_tree::RelayCapacity> = capacities
            .iter()
            .filter(|capacity| live.contains(capacity.peer_id.as_str()))
            .cloned()
            .collect();
        let supplied: std::collections::BTreeSet<String> =
            owned.iter().map(|c| c.peer_id.clone()).collect();
        for peer_id in &live {
            if !supplied.contains(*peer_id) {
                owned.push(crate::relay_tree::RelayCapacity::new(peer_id));
            }
        }
        let capacities = &owned;
        // Seed with the call id: rank/slot/pick re-roll
        // every call, so a ground peer id cannot keep a
        // shallow relay seat across calls (see
        // `relay_tree::hash64`). All participants share
        // the call id from the signed invite, so every
        // phone still computes the identical tree.
        crate::relay_tree::RelayTree::build_seeded(
            &self.host_id,
            capacities,
            stream_bps,
            self.id.as_bytes(),
        )
    }

    /// Invite / admit a remote participant. No roster size
    /// is refused.
    ///
    /// # Errors
    ///
    /// Returns an error when the call has ended or the peer
    /// is already in the call. A participant who left may
    /// rejoin.
    pub fn admit(&mut self, peer_id: &str, now_millis: u64) -> Result<GroupCallEvent> {
        if peer_id.is_empty() || peer_id.len() > MAX_GROUP_PEER_ID_BYTES || peer_id == self.local_id
        {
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
        self.participants.insert(
            peer_id.to_string(),
            Participant {
                peer_id: peer_id.to_string(),
                joined_millis: now_millis,
                leg: LegState::Invited,
                muted: false,
                video_on: self.kind == GroupCallKind::Video,
                hand_raised: false,
                recording: false,
                presence: ParticipantPresence::Active, // slice6-compile-fix: dup fields removed
                pinned: false,
                transport: crate::call::TransportState::Live,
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
        if self.ended {
            return Err(MediaError::Invalid("group call has ended".into()));
        }
        if peer_id == self.local_id {
            return Err(MediaError::Invalid("local leg state is fixed".into()));
        }
        let participant = self
            .participants
            .get_mut(peer_id)
            .ok_or_else(|| MediaError::Invalid("unknown group call peer".into()))?;
        // Left is terminal: a leg event must not resurrect
        // a participant who left/declined back into the
        // roster (and thus the relay tree / epoch-secret
        // distribution) without a fresh invite (`admit`).
        if participant.leg == LegState::Left && leg != LegState::Left {
            return Err(MediaError::Invalid(
                "group call peer has left; rejoin requires a new invite".into(),
            ));
        }
        participant.leg = leg;
        if leg == LegState::Left || leg == LegState::Failed {
            self.clear_sharer_if(peer_id);
            if self.active_speaker.as_deref() == Some(peer_id) {
                self.active_speaker = None;
            }
        }
        if leg == LegState::Left {
            self.prune_left_tombstones();
        }
        Ok(())
    }

    /// Bound retained `Left` tombstones (see
    /// [`MAX_LEFT_TOMBSTONES`]): evict oldest-joined first.
    fn prune_left_tombstones(&mut self) {
        let mut left: Vec<(u64, String)> = self
            .participants
            .values()
            .filter(|p| p.leg == LegState::Left)
            .map(|p| (p.joined_millis, p.peer_id.clone()))
            .collect();
        if left.len() <= MAX_LEFT_TOMBSTONES {
            return;
        }
        left.sort();
        let excess = left.len() - MAX_LEFT_TOMBSTONES;
        for (_, peer_id) in left.into_iter().take(excess) {
            self.participants.remove(&peer_id);
        }
    }

    /// A participant leaves (or declines). Returns the event
    /// for the app, or `None` if they were not in the call.
    pub fn leave(&mut self, peer_id: &str) -> Option<GroupCallEvent> {
        if self.ended {
            return None;
        }
        let participant = self.participants.get_mut(peer_id)?;
        if participant.leg == LegState::Left {
            return None;
        }
        participant.leg = LegState::Left;
        participant.audio_level = 0.0;
        participant.hand_raised = false;
        participant.recording = false;
        participant.pinned = false; // slice6
        participant.presence = ParticipantPresence::Active;
        self.clear_sharer_if(peer_id);
        if self.active_speaker.as_deref() == Some(peer_id) {
            self.active_speaker = None;
        }
        self.prune_left_tombstones();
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
        if self.ended {
            return Err(MediaError::Invalid("group call has ended".into()));
        }
        let participant = self
            .participants
            .get_mut(peer_id)
            .ok_or_else(|| MediaError::Invalid("unknown group call peer".into()))?;
        if participant.leg == LegState::Left {
            return Err(MediaError::Invalid("group call peer has left".into()));
        }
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
        if self.ended {
            return;
        }
        let Some(participant) = self.participants.get_mut(peer_id) else {
            return;
        };
        // Only joined participants can be speaking: an
        // invited/failed/left peer's level (stale mixer
        // state, or a crafted announcement) must not move
        // the active-speaker floor or tile order.
        if !matches!(participant.leg, LegState::Connecting | LegState::Connected)
            || participant.presence != ParticipantPresence::Active
        {
            // slice6: stepped-away/detached send no media;
            // a stale mixer level must not resurrect them
            // as active speaker.
            return;
        }
        // A non-finite sample must not poison the EMA:
        // NaN would stick forever and silently remove the
        // participant from speaker detection.
        let level = if participant.muted || !level.is_finite() {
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
        // A level sample is only evidence while fresh: if
        // the feed stops (leg died without a state change,
        // mixer entry went stale), the last EMA value must
        // not keep its owner on the floor forever.
        let fresh = |p: &Participant| {
            p.last_spoke_millis
                .is_some_and(|spoke| now_millis.saturating_sub(spoke) <= SPEAKER_HOLD_MILLIS)
        };
        let challenger = self
            .participants
            .values()
            .filter(|p| {
                p.leg == LegState::Connected
                    && p.presence == ParticipantPresence::Active // slice6
                    && !p.muted
                    && p.audio_level >= SPEAKING_LEVEL_THRESHOLD
                    && fresh(p)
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
                .filter(|p| {
                    p.leg == LegState::Connected
                        && p.presence == ParticipantPresence::Active // slice6
                        && !p.muted
                        && fresh(p)
                })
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
            // slice6: moderator-pinned tiles lead, then the
            // active speaker.
            let a_active = active.as_deref() == Some(a.peer_id.as_str());
            let b_active = active.as_deref() == Some(b.peer_id.as_str());
            b.pinned
                .cmp(&a.pinned)
                .then_with(|| b_active.cmp(&a_active))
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
                    .is_some_and(|p| p.video_on && self.media_gate_open(peer_id)) // slice6
            })
            .take(max_tiles)
            .collect()
    }

    /// Estimated local uplink under the relay tree at the
    /// assumed per-stream bitrate: stream copies actually
    /// uploaded (our own stream to every neighbour, plus
    /// every joined source forwarded to the neighbours
    /// outside its component) × per-stream bitrate. Leg
    /// count is fan-out-bounded; copy count grows with
    /// joined sources for internal relays, and this
    /// estimate says so instead of hiding it.
    #[must_use]
    pub fn estimated_uplink_bps(&self) -> u64 {
        if self.ended {
            return 0;
        }
        let per_stream = match self.kind {
            GroupCallKind::Video => VIDEO_STREAM_BITRATE_BPS + AUDIO_STREAM_BITRATE_BPS,
            GroupCallKind::Audio => AUDIO_STREAM_BITRATE_BPS,
        };
        let copies: usize = self.leg_demands().iter().fold(0_usize, |total, leg| {
            total.saturating_add(leg.stream_copies.max(1))
        });
        u64::try_from(copies)
            .unwrap_or(u64::MAX)
            .saturating_mul(per_stream)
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
        if self.ended {
            return Vec::new();
        }
        // We send video when *our* camera is on; a remote
        // participant's camera flag describes their stream.
        let sending_video = self.kind == GroupCallKind::Video
            && self
                .participants
                .get(&self.local_id)
                .is_some_and(|p| p.video_on);
        // Only tree neighbours are legs, but each leg
        // carries every joined source outside that
        // neighbour's component (our own stream plus
        // forwarded streams). `stream_copies` states that
        // count per leg so the budget divides the uplink
        // by copies actually uploaded — dividing by leg
        // count alone oversubscribes an internal relay by
        // roughly the joined-source count. Invited peers
        // are not sources yet and do not inflate copies;
        // the leg itself still reserves its own copy.
        let tree = self.relay_tree(&[]);
        let neighbors = tree.neighbors(&self.local_id);
        let joined: std::collections::BTreeSet<&str> = self
            .participants
            .values()
            .filter(|p| {
                matches!(p.leg, LegState::Connecting | LegState::Connected)
                    && p.presence != ParticipantPresence::Detached // slice6
            })
            .map(|p| p.peer_id.as_str())
            .collect();
        neighbors
            .into_iter()
            .filter_map(|neighbor| {
                let participant = self.participants.get(&neighbor)?;
                if !matches!(
                    participant.leg,
                    LegState::Invited
                        | LegState::Ringing
                        | LegState::Connecting
                        | LegState::Connected
                ) {
                    return None;
                }
                // Joined sources in the neighbour's
                // component when the local–neighbour edge
                // is cut: those streams arrive from that
                // side and are never sent back to it.
                let mut component_joined = 0_usize;
                let mut visited: std::collections::BTreeSet<String> =
                    std::collections::BTreeSet::from([self.local_id.clone()]);
                let mut stack = vec![neighbor.clone()];
                while let Some(node) = stack.pop() {
                    if !visited.insert(node.clone()) {
                        continue;
                    }
                    if joined.contains(node.as_str()) {
                        component_joined += 1;
                    }
                    stack.extend(tree.neighbors(&node));
                }
                let copies = joined.len().saturating_sub(component_joined).max(1);
                Some(crate::mesh_budget::LegDemand {
                    peer_id: neighbor,
                    connected: participant.leg == LegState::Connected,
                    wants_video: sending_video,
                    stream_copies: copies,
                    packet_loss_permille: None,
                    round_trip_ms: None,
                })
            })
            .collect()
    }

    /// Whether the estimated uplink fits `budget_bps`
    /// (0 = no budget set, always fits).
    #[must_use]
    pub fn uplink_fits(&self, budget_bps: u64) -> bool {
        budget_bps == 0 || self.estimated_uplink_bps() <= budget_bps
    }

    /// Claim screen share. One sharer at a time.
    ///
    /// Arbitration is deterministic — the lexicographically
    /// smaller peer id wins — not first-claim-wins: two
    /// participants claiming simultaneously each win on
    /// their own phone under first-wins, the crossed claim
    /// signals are then rejected on both sides, and the
    /// call split-brains into two sharers with no way to
    /// converge. Under smaller-id-wins every phone that
    /// has seen both claims agrees on the same sharer
    /// regardless of arrival order; the losing claim is
    /// rejected (not queued) and a winning claim preempts
    /// the current sharer, who must stop streaming on
    /// seeing the change event.
    ///
    /// # Errors
    ///
    /// Returns an error on an audio call, for an unknown /
    /// not-connected participant, or when a smaller-id
    /// participant is already sharing.
    pub fn claim_screen_share(&mut self, peer_id: &str) -> Result<GroupCallEvent> {
        if self.ended {
            return Err(MediaError::Invalid("group call has ended".into()));
        }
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
        // slice6: stepped-away/detached/reconnecting may
        // not claim the share floor — their media gate is
        // shut, so a claim would block everyone else while
        // sending nothing (or bypass the gate entirely).
        if !self.media_gate_open(peer_id) {
            return Err(MediaError::Invalid(
                "screen sharer must be present with live transport".into(),
            ));
        }
        match &self.screen_sharer {
            Some(current) if current.as_str() < peer_id => Err(MediaError::Invalid(format!(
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

    // slice6: moderator set from the roster-signed invite.
    /// Replace the moderator set with the host-signed set
    /// from the invite. The host is always a moderator;
    /// ids not on the roster are dropped, so a signed set
    /// naming strangers grants them nothing here.
    pub fn set_moderators(&mut self, moderators: &[String]) {
        self.moderators = moderators
            .iter()
            .filter(|id| self.participants.contains_key(id.as_str()))
            .cloned()
            .collect();
        self.moderators.insert(self.host_id.clone());
    }

    /// Whether `peer_id` may issue moderation orders.
    #[must_use]
    pub fn is_moderator(&self, peer_id: &str) -> bool {
        self.moderators.contains(peer_id)
    }

    // slice6: no `moderators()` list accessor — it had
    // zero callers; `is_moderator`/`local_is_moderator`
    // are the consumed gates, and enumerating the set
    // for display would need a real UI consumer first.

    // slice6-falsify-fix: one sender-eligibility
    /// predicate shared by authorization and the UI
    /// gate: moderator set membership alone is not
    /// enough — the sender must be joined (connecting /
    /// connected leg) and present (Active; a
    /// stepped-away or detached moderator is not in the
    /// room and cannot order it around). The moderator
    /// set outlives departure (tombstone roster entry),
    /// so this is checked on every order.
    #[must_use]
    pub fn moderation_sender_eligible(&self, sender: &str) -> bool {
        !self.ended
            && self.is_moderator(sender)
            && self.participants.get(sender).is_some_and(|p| {
                matches!(p.leg, LegState::Connecting | LegState::Connected)
                    && p.presence == ParticipantPresence::Active
            })
    }

    /// Whether the local participant may moderate (UI gate
    /// for showing moderator controls — the core still
    /// authorizes every order on receipt).
    /// slice6-falsify-fix: same predicate as
    /// authorization, so the UI never shows controls
    /// whose orders would be refused (stepped away /
    /// detached / leg not joined).
    #[must_use]
    pub fn local_is_moderator(&self) -> bool {
        self.moderation_sender_eligible(&self.local_id.clone())
    }

    // slice6: authorization checked before apply, for both
    /// locally issued and remotely received orders: sender
    /// must be a moderator on the roster, target must be a
    /// joined roster participant, nobody moderates
    /// themselves, and the host cannot be kicked (a host
    /// removal is a call end, not a kick).
    /// Authorize one moderation order; error = refuse.
    ///
    /// # Errors
    /// Reason text when the order is not authorized.
    pub fn authorize_moderation(&self, sender: &str, order: &ModerationOrder) -> Result<()> {
        if self.ended {
            return Err(MediaError::Invalid("group call has ended".into()));
        }
        // slice6-falsify-fix: sender presence + joined
        // leg, not membership alone (see
        // `moderation_sender_eligible`).
        if !self.moderation_sender_eligible(sender) {
            return Err(MediaError::Invalid(
                "moderation order from a moderator who is not present in the call".into(),
            ));
        }
        let target = order.target();
        if target == sender {
            return Err(MediaError::Invalid(
                "moderators cannot moderate themselves".into(),
            ));
        }
        let participant = self
            .participants
            .get(target)
            .ok_or_else(|| MediaError::Invalid("moderation target not on roster".into()))?;
        // slice6-falsify-fix: target eligibility is per
        // order, not just "not Left": a mute/pin/hand
        // order against someone who has not joined, has
        // failed/detached, or is already in the ordered
        // state is refused instead of silently applying
        // to a tombstone or no-oping as success. Kick is
        // the one order that also cancels a pending
        // invite / removes a detached slot.
        let joined = matches!(participant.leg, LegState::Connecting | LegState::Connected);
        let eligible = match order {
            ModerationOrder::MuteRequest { .. } => {
                joined && participant.presence == ParticipantPresence::Active && !participant.muted
            }
            ModerationOrder::Kick { .. } => {
                matches!(
                    participant.leg,
                    LegState::Invited
                        | LegState::Ringing
                        | LegState::Connecting
                        | LegState::Connected
                ) && target != self.host_id
            }
            ModerationOrder::LowerHand { .. } => joined && participant.hand_raised,
            ModerationOrder::Pin { pinned, .. } => {
                joined
                    && participant.presence != ParticipantPresence::Detached
                    && participant.pinned != *pinned
            }
        };
        if !eligible {
            return Err(MediaError::Invalid(
                "moderation target is not eligible for that order".into(),
            ));
        }
        Ok(())
    }

    // slice6: apply an authorized order. MuteRequest on a
    /// remote target changes nothing in our roster (their
    /// client enforces + announces); addressed to us it
    /// returns `MuteRequested` for local enforcement. Kick
    /// removes the target (`PeerLeft` → app rotates epoch);
    /// kicked local participant returns Kicked.
    fn apply_moderation(
        &mut self,
        sender: &str,
        order: &ModerationOrder,
    ) -> Result<Option<GroupCallEvent>> {
        self.authorize_moderation(sender, order)?;
        let target = order.target().to_string();
        match order {
            ModerationOrder::MuteRequest { .. } => {
                if target == self.local_id {
                    Ok(Some(GroupCallEvent::MuteRequested {
                        by: sender.to_string(),
                    }))
                } else {
                    // Target-enforced: never flip their entry.
                    Ok(None)
                }
            }
            ModerationOrder::Kick { .. } => {
                if target == self.local_id {
                    Ok(Some(GroupCallEvent::Kicked {
                        by: sender.to_string(),
                    }))
                } else {
                    Ok(self.leave(&target))
                }
            }
            ModerationOrder::LowerHand { .. } => {
                if let Some(participant) = self.participants.get_mut(&target) {
                    participant.hand_raised = false;
                }
                Ok(Some(GroupCallEvent::MediaStateChanged { peer_id: target }))
            }
            ModerationOrder::Pin { pinned, .. } => {
                if let Some(participant) = self.participants.get_mut(&target) {
                    participant.pinned = *pinned;
                }
                Ok(Some(GroupCallEvent::PresenceChanged { peer_id: target }))
            }
        }
    }

    // slice6: local presence change (step away / detach /
    /// return), broadcast by the app as a Presence signal.
    /// Set the local participant's presence.
    ///
    /// # Errors
    /// When the call has ended.
    pub fn set_local_presence_state(
        &mut self,
        presence: ParticipantPresence,
    ) -> Result<GroupCallSignal> {
        if self.ended {
            return Err(MediaError::Invalid("group call has ended".into()));
        }
        if let Some(local) = self.participants.get_mut(&self.local_id.clone()) {
            local.presence = presence;
            if presence != ParticipantPresence::Active {
                local.audio_level = 0.0;
            }
        }
        // slice6: stepping away while sharing releases
        // the floor instead of holding it hostage.
        if presence != ParticipantPresence::Active {
            let local_id = self.local_id.clone();
            self.clear_sharer_if(&local_id);
        }
        Ok(GroupCallSignal::Presence { presence })
    }

    // slice6: per-participant media gate: joined leg AND
    /// presence Active AND transport Live. Stepped-away /
    /// detached / reconnecting participants send no media
    /// and are not accepted as media sources.
    /// Whether `peer_id`'s media may flow / be accepted.
    #[must_use]
    pub fn media_gate_open(&self, peer_id: &str) -> bool {
        self.participants.get(peer_id).is_some_and(|p| {
            matches!(p.leg, LegState::Connecting | LegState::Connected)
                && p.presence == ParticipantPresence::Active
                && p.transport == crate::call::TransportState::Live
        })
    }

    // slice6-compile-fix: local capture gate for a
    /// group-only call (no 1:1 session): session live
    /// (not ended) AND the local participant's own gate
    /// open (joined leg, presence Active, transport
    /// Live). Stepped-away/detached/reconnecting/ended
    /// all keep capture shut; nothing is synthesised.
    #[must_use]
    pub fn local_media_gate_open(&self) -> bool {
        !self.ended && self.media_gate_open(&self.local_id)
    }

    // slice6-falsify-fix (P0-3): allowed media-source set
    /// for the pipeline roster gate. `remote_peers`
    /// includes invited/failed/stepped-away/detached peers
    /// for signalling and must never be the source gate
    /// (it was, via `roster_peer_ids`).
    ///
    /// Policy, decided explicitly:
    ///
    /// - **Joined + Active is the admission test.**
    ///   `Connecting` counts as joined, deliberately: a
    ///   non-neighbour participant never reaches `Connected`
    ///   in our roster (only direct legs are polled to
    ///   `Connected`), so excluding `Connecting` would drop
    ///   every forwarded stream. `Connecting` means an
    ///   authenticated Join was received; leg establishment
    ///   is a delivery property, not admission — media
    ///   physically cannot arrive on an unconnected leg, and
    ///   forwarded arrival over the tree is legitimate.
    ///   Invited / ringing / failed / left never pass.
    /// - **Stepped-away and detached never pass**, whatever
    ///   their leg state: presence is self-announced and
    ///   they send no media while away.
    /// - **Transport gates only direct neighbours.** The
    ///   transport field is measured only on legs we hold;
    ///   for a non-neighbour it is unmeasured — a default
    ///   `Live` that was never observed, or a stale
    ///   `Reconnecting` left over from before tree repair
    ///   reparented them away. Gating forwarded media on it
    ///   both claimed a `Live` nobody measured and dropped
    ///   a reparented peer's forwarded stream forever (no
    ///   leg remained to flip it back). So: a *neighbour*
    ///   whose leg is reconnecting/dead is excluded (its
    ///   direct media is neither decoded nor forwarded
    ///   while the leg is down; forwarded sources behind it
    ///   stay eligible and simply cannot arrive until the
    ///   leg recovers, then pass without a rejoin), while a
    ///   *non-neighbour's* transport value is ignored —
    ///   eligibility rests on joined + Active, which is not
    ///   a claim that their transport is live.
    #[must_use]
    pub fn media_source_peer_ids(&self) -> Vec<String> {
        if self.ended {
            return Vec::new();
        }
        let neighbors: std::collections::BTreeSet<String> = self
            .relay_tree(&[])
            .neighbors(&self.local_id)
            .into_iter()
            .collect();
        self.participants
            .values()
            .filter(|p| {
                p.peer_id != self.local_id
                    && matches!(p.leg, LegState::Connecting | LegState::Connected)
                    && p.presence == ParticipantPresence::Active
                    && (p.transport == crate::call::TransportState::Live
                        || !neighbors.contains(&p.peer_id))
            })
            .map(|p| p.peer_id.clone())
            .collect()
    }

    // slice6-falsify-fix (P0-4): recipients of a rotated
    /// `SFrame` epoch secret: joined (connecting /
    /// connected), non-detached remote participants only.
    /// The old recipient set was `remote_peers` — every
    /// non-left roster entry — so invited, ringing, failed
    /// and detached participants received each new secret
    /// and a kick/leave rotation excluded nobody who had
    /// not already left.
    ///
    /// **Stepped-away participants are recipients,
    /// deliberately.** Stepping away keeps the roster slot
    /// and the participant returns without a rejoin or a
    /// rekey trigger; they are still members, merely
    /// media-gated while away (see
    /// [`Self::media_source_peer_ids`]). Excluding them
    /// from the epoch would strand them on the old secret
    /// on return. Detached participants are *not*
    /// recipients: they have left the group media, and on
    /// return to Active the host rekeys/redistributes (app
    /// presence path) before their media is accepted
    /// again. Invited/ringing/failed participants receive
    /// no rotated secret; if they later join, the Join
    /// rotation includes them then.
    #[must_use]
    pub fn epoch_recipient_peer_ids(&self) -> Vec<String> {
        if self.ended {
            return Vec::new();
        }
        self.participants
            .values()
            .filter(|p| {
                p.peer_id != self.local_id
                    && matches!(p.leg, LegState::Connecting | LegState::Connected)
                    && p.presence != ParticipantPresence::Detached
            })
            .map(|p| p.peer_id.clone())
            .collect()
    }

    /// Record a leg transport transition (reconnecting /
    /// live / dead) for the roster + media gate.
    pub fn set_participant_transport(
        &mut self,
        peer_id: &str,
        transport: crate::call::TransportState,
    ) {
        if let Some(participant) = self.participants.get_mut(peer_id) {
            participant.transport = transport;
        }
    }

    fn apply_join_signal(
        &mut self,
        sender: &str,
        now_millis: u64,
    ) -> Result<Option<GroupCallEvent>> {
        // Join is a roster transition, never an
        // admission: only a participant the signed
        // invite already named (invited, or failed
        // and retrying) may join. A stranger who
        // learns the call id, and a decliner/leaver
        // (Left) without a fresh invite, are refused
        // — otherwise either could trigger the host's
        // epoch rotation and be sent the new secret.
        if sender == self.local_id || self.ended {
            return Err(MediaError::Invalid(
                "group call join from local peer or after end".into(),
            ));
        }
        let participant = self
            .participants
            .get_mut(sender)
            .ok_or_else(|| MediaError::Invalid("group call join from non-participant".into()))?;
        match participant.leg {
            LegState::Invited | LegState::Ringing | LegState::Failed => {
                participant.leg = LegState::Connecting;
                participant.joined_millis = now_millis;
                Ok(Some(GroupCallEvent::PeerJoined {
                    peer_id: sender.to_string(),
                    we_offer: self.should_initiate_offer(sender),
                }))
            }
            LegState::Connecting | LegState::Connected => Ok(None),
            LegState::Left => Err(MediaError::Invalid(
                "group call join after leave requires a new invite".into(),
            )),
        }
    }

    fn apply_ringing_signal(&mut self, sender: &str) -> Result<Option<GroupCallEvent>> {
        if sender == self.local_id || self.ended {
            return Err(MediaError::Invalid(
                "group ringing ack from local peer or after end".into(),
            ));
        }
        let participant = self
            .participants
            .get_mut(sender)
            .ok_or_else(|| MediaError::Invalid("group ringing ack from non-participant".into()))?;
        match participant.leg {
            LegState::Invited | LegState::Failed => {
                participant.leg = LegState::Ringing;
                Ok(None)
            }
            // Duplicate ack, or ack racing the join:
            // already past ringing, nothing changes.
            LegState::Ringing | LegState::Connecting | LegState::Connected => Ok(None),
            LegState::Left => Err(MediaError::Invalid(
                "group ringing ack after leave requires a new invite".into(),
            )),
        }
    }

    fn apply_screen_share_signal(
        &mut self,
        sender: &str,
        sharing: bool,
    ) -> Result<Option<GroupCallEvent>> {
        // A remote signal can never claim/release
        // the *local* participant's share, and a
        // release is only honoured from a joined
        // participant (the claim path already
        // requires Connected).
        if sender == self.local_id || self.ended {
            return Err(MediaError::Invalid(
                "group call screen-share signal from local peer or after end".into(),
            ));
        }
        if sharing {
            Ok(Some(self.claim_screen_share(sender)?))
        } else if self.is_joined(sender) {
            Ok(self.release_screen_share(sender))
        } else {
            Err(MediaError::Invalid(
                "group call screen-share release from non-joined peer".into(),
            ))
        }
    }

    /// Apply a roster signal from `sender`. The app must only
    /// pass signals that arrived authenticated (group-key or
    /// ratchet channel) from a group member; this core still
    /// rejects unknown senders for join/leave/share and
    /// admits joins without a participant cap.
    ///
    /// # Errors
    ///
    /// Returns an error for a mismatched invite or a signal
    /// from a non-participant.
    pub fn apply_signal(
        &mut self,
        sender: &str,
        signal: &GroupCallSignal,
        now_millis: u64,
    ) -> Result<Option<GroupCallEvent>> {
        match signal {
            GroupCallSignal::Invite { call_id, kind } => {
                // Only the host invites. A matching call id
                // is not authorship: any roster member (or a
                // stranger who learned the id) re-sending an
                // Invite must not be accepted as the host's
                // invite, and a remote signal can never be
                // the local participant inviting themselves.
                if *call_id != self.id
                    || *kind != self.kind
                    || sender != self.host_id
                    || sender == self.local_id
                    || self.ended
                {
                    return Err(MediaError::Invalid(
                        "group call invite does not match this call or its host".into(),
                    ));
                }
                Ok(None)
            }
            GroupCallSignal::Join => self.apply_join_signal(sender, now_millis),
            GroupCallSignal::Ringing => self.apply_ringing_signal(sender),
            GroupCallSignal::Leave | GroupCallSignal::Decline => {
                // A remote signal can never be the local
                // participant leaving their own call, and
                // no signal mutates an ended call (a late
                // Leave must not re-trigger epoch rotation
                // or leg teardown on a dead session).
                if sender == self.local_id || self.ended || !self.participants.contains_key(sender)
                {
                    return Err(MediaError::Invalid(
                        "group call signal from non-participant".into(),
                    ));
                }
                Ok(self.leave(sender))
            }
            GroupCallSignal::ScreenShare { sharing } => {
                self.apply_screen_share_signal(sender, *sharing)
            }
            GroupCallSignal::MediaState {
                muted,
                video_on,
                hand_raised,
                recording,
            } => {
                // Self-announced state only: applied to the
                // sender's own entry, never a third party's.
                // Unknown/left senders and ended calls are
                // refused; the local participant announcing
                // its own state is the normal toggle path.
                if self.ended {
                    return Err(MediaError::Invalid("group call has ended".into()));
                }
                let kind = self.kind;
                let participant = self.participants.get_mut(sender).ok_or_else(|| {
                    MediaError::Invalid("group call media state from non-participant".into())
                })?;
                if participant.leg == LegState::Left {
                    return Err(MediaError::Invalid(
                        "group call media state after leave".into(),
                    ));
                }
                participant.muted = *muted;
                participant.video_on = *video_on && kind == GroupCallKind::Video;
                participant.hand_raised = *hand_raised;
                participant.recording = *recording;
                if *muted {
                    participant.audio_level = 0.0;
                }
                Ok(Some(GroupCallEvent::MediaStateChanged {
                    peer_id: sender.to_string(),
                }))
            }
            // slice6: moderation — authorized in the core
            // before anything applies; a non-moderator order
            // is an error, never a partial apply. The local
            // participant issuing its own order goes through
            // the same authorization (sender == local).
            GroupCallSignal::Moderation { order } => self.apply_moderation(sender, order),
            // slice6: presence is self-announced only.
            GroupCallSignal::Presence { presence } => {
                if self.ended {
                    return Err(MediaError::Invalid("group call has ended".into()));
                }
                let participant = self.participants.get_mut(sender).ok_or_else(|| {
                    MediaError::Invalid("group presence from non-participant".into())
                })?;
                if participant.leg == LegState::Left {
                    return Err(MediaError::Invalid("group presence after leave".into()));
                }
                // slice6: presence is a joined participant's
                // state; an invitee pre-setting stepped-away
                // would join with the gate shut and no UI
                // explanation. Local sender is always joined.
                if sender != self.local_id
                    && !matches!(participant.leg, LegState::Connecting | LegState::Connected)
                {
                    return Err(MediaError::Invalid(
                        "group presence from a participant who has not joined".into(),
                    ));
                }
                participant.presence = *presence;
                if *presence != ParticipantPresence::Active {
                    participant.audio_level = 0.0;
                    participant.hand_raised = false;
                }
                if *presence != ParticipantPresence::Active {
                    self.clear_sharer_if(sender);
                }
                Ok(Some(GroupCallEvent::PresenceChanged {
                    peer_id: sender.to_string(),
                }))
            }
        }
    }

    /// The local participant's current media/presence
    /// state as a signal to broadcast after a toggle.
    #[must_use]
    pub fn local_media_state_signal(&self) -> Option<GroupCallSignal> {
        let local = self.participants.get(&self.local_id)?;
        Some(GroupCallSignal::MediaState {
            muted: local.muted,
            video_on: local.video_on,
            hand_raised: local.hand_raised,
            recording: local.recording,
        })
    }

    /// Set the local participant's hand-raised / recording
    /// flags (the app broadcasts
    /// [`Self::local_media_state_signal`] afterwards).
    ///
    /// # Errors
    /// Returns an error when the call has ended.
    pub fn set_local_presence(&mut self, hand_raised: bool, recording: bool) -> Result<()> {
        if self.ended {
            return Err(MediaError::Invalid("group call has ended".into()));
        }
        if let Some(local) = self.participants.get_mut(&self.local_id.clone()) {
            local.hand_raised = hand_raised;
            local.recording = recording;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn video_call() -> GroupCallSession {
        GroupCallSession::new(Uuid::now_v7(), GroupCallKind::Video, "me", 1_000).unwrap()
    }

    #[test]
    fn no_participant_cap_video_or_audio() {
        for kind in [GroupCallKind::Video, GroupCallKind::Audio] {
            let mut call = GroupCallSession::new(Uuid::now_v7(), kind, "me", 1_000).unwrap();
            for i in 0..200 {
                call.admit(&format!("peer{i}"), 1_100).unwrap();
            }
            assert_eq!(call.participant_count(), 201);
            assert!(call.can_admit());
            assert!(call.limit_notice().contains("no fixed limit"));
            assert!(call.relay_tree(&[]).max_degree() <= crate::relay_tree::MAX_RELAY_FANOUT + 1);
        }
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
        // Invitees are not sources yet: one copy (our own
        // stream) per tree neighbour. Neighbour count
        // itself depends on the call-id-seeded tree shape,
        // so assert the accounting identity, not a degree.
        let neighbors = call.relay_tree(&[]).neighbors("me").len() as u64;
        assert!((1..=3).contains(&neighbors));
        assert_eq!(
            call.estimated_uplink_bps(),
            neighbors * (VIDEO_STREAM_BITRATE_BPS + AUDIO_STREAM_BITRATE_BPS)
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
        // Smaller id wins deterministically ("a" < "me"):
        // a later larger-id claim is rejected...
        call.claim_screen_share("a").unwrap();
        assert!(call.claim_screen_share("me").is_err());
        // ...and a smaller-id claim preempts, so two phones
        // that claimed simultaneously converge on the same
        // sharer whichever order the claims arrive in.
        let mut other =
            GroupCallSession::new(Uuid::now_v7(), GroupCallKind::Video, "a", 0).unwrap();
        other.admit("me", 0).unwrap();
        other.set_leg("me", LegState::Connected).unwrap();
        other.claim_screen_share("me").unwrap();
        other.claim_screen_share("a").unwrap();
        assert_eq!(other.screen_sharer(), Some("a"));
        assert_eq!(call.screen_sharer(), Some("a"));
        // Sharer leaving frees the floor.
        call.leave("a").unwrap();
        assert_eq!(call.screen_sharer(), None);
        call.claim_screen_share("me").unwrap();
        call.release_screen_share("me").unwrap();
        assert_eq!(call.screen_sharer(), None);
        // A remote signal cannot claim/release the local
        // participant's share.
        assert!(
            call.apply_signal("me", &GroupCallSignal::ScreenShare { sharing: true }, 0)
                .is_err()
        );
    }

    #[test]
    fn left_is_terminal_and_local_signal_cannot_leave() {
        let mut call = video_call();
        call.admit("a", 0).unwrap();
        call.set_leg("a", LegState::Connected).unwrap();
        // A remote Leave naming the local peer is refused.
        assert!(call.apply_signal("me", &GroupCallSignal::Leave, 0).is_err());
        assert_eq!(call.participant_count(), 2);
        call.apply_signal("a", &GroupCallSignal::Leave, 0).unwrap();
        // A stray leg event cannot resurrect the leaver;
        // only a fresh admit (new invite) can.
        assert!(call.set_leg("a", LegState::Connected).is_err());
        assert_eq!(call.participant_count(), 1);
        call.admit("a", 1).unwrap();
        assert_eq!(call.participant_count(), 2);
        // Oversized peer ids and NaN levels are bounded.
        assert!(
            call.admit(&"x".repeat(MAX_GROUP_PEER_ID_BYTES + 1), 1)
                .is_err()
        );
        call.set_leg("a", LegState::Connected).unwrap();
        call.observe_audio_level("a", f32::NAN, 2);
        assert!(call.participant("a").unwrap().audio_level.is_finite());
        // No screen-share claim after the call ends.
        call.end();
        assert!(call.claim_screen_share("me").is_err());
    }

    #[test]
    fn capacities_cannot_inject_strangers_or_drop_roster() {
        let mut call = video_call();
        call.admit("a", 0).unwrap();
        call.admit("b", 0).unwrap();
        // Gossiped capacities naming a stranger and omitting
        // roster members: stranger ignored, members placed
        // with defaults.
        let capacities = vec![
            crate::relay_tree::RelayCapacity::new("stranger"),
            crate::relay_tree::RelayCapacity::new("a"),
        ];
        let tree = call.relay_tree(&capacities);
        assert_eq!(tree.len(), 3);
        assert!(tree.depth_of("stranger").is_none());
        assert!(tree.depth_of("b").is_some());
        // Host leaves: tree re-roots at the smallest live
        // roster id, never through the departed host.
        let mut guest = GroupCallSession::join_existing(
            Uuid::now_v7(),
            GroupCallKind::Video,
            "guest",
            "host",
            0,
        )
        .unwrap();
        guest.admit("zed", 0).unwrap();
        guest.leave("host").unwrap();
        let tree = guest.relay_tree(&[]);
        assert!(tree.depth_of("host").is_none());
        assert_eq!(tree.root(), "guest");
        assert!(
            !tree
                .neighbors("guest")
                .iter()
                .any(|neighbor| neighbor == "host")
        );
        // Joined gate: invited/failed/left are not media
        // sources; connecting/connected are.
        assert!(!guest.is_joined("zed"));
        guest.set_leg("zed", LegState::Connecting).unwrap();
        assert!(guest.is_joined("zed"));
        assert_eq!(guest.joined_peer_ids(), vec!["zed".to_string()]);
        guest.set_leg("zed", LegState::Failed).unwrap();
        assert!(!guest.is_joined("zed"));
        assert_eq!(guest.joined_peer_ids().len(), 0);
    }

    #[test]
    fn leg_demands_count_forwarded_stream_copies() {
        // Tree shape is seeded by call id; pick (determin-
        // istically) a call where the host is an internal
        // relay with at least two neighbours.
        let mut call = (1_u128..100)
            .find_map(|seed| {
                let mut call =
                    GroupCallSession::new(Uuid::from_u128(seed), GroupCallKind::Video, "me", 0)
                        .unwrap();
                for i in 0..9 {
                    call.admit(&format!("peer{i}"), 0).unwrap();
                }
                (call.relay_tree(&[]).neighbors("me").len() >= 2).then_some(call)
            })
            .expect("some seed gives the host two neighbours");
        // Invitees are not sources yet: one copy per leg.
        assert!(call.leg_demands().iter().all(|leg| leg.stream_copies == 1));
        // All joined: per-leg copies are the joined sources
        // outside each neighbour's component, summing to
        // the tree's exact stream-copy count for the host
        // — strictly more than the leg count, because the
        // host forwards other participants' streams.
        for i in 0..9 {
            call.set_leg(&format!("peer{i}"), LegState::Connected)
                .unwrap();
        }
        let demands = call.leg_demands();
        let total_copies: usize = demands.iter().map(|leg| leg.stream_copies).sum();
        assert_eq!(total_copies, call.relay_tree(&[]).stream_copies("me"));
        assert!(
            total_copies > demands.len(),
            "copies {total_copies} vs legs {}",
            demands.len()
        );
        assert_eq!(
            call.estimated_uplink_bps(),
            total_copies as u64 * (VIDEO_STREAM_BITRATE_BPS + AUDIO_STREAM_BITRATE_BPS)
        );
        let budget = call.fanout_budget(Some(8_000_000));
        assert_eq!(budget.copies, demands.len());
        assert_eq!(budget.stream_copies, total_copies);
    }

    #[test]
    fn left_tombstones_are_bounded_under_churn() {
        let mut call = video_call();
        for i in 0..(MAX_LEFT_TOMBSTONES + 50) {
            let peer = format!("peer{i:05}");
            call.admit(&peer, i as u64).unwrap();
            call.leave(&peer).unwrap();
        }
        // Oldest tombstones pruned, recent ones retained;
        // either way a bare Join is refused.
        assert!(call.participant("peer00000").is_none());
        let recent = format!("peer{:05}", MAX_LEFT_TOMBSTONES + 49);
        assert!(call.participant(&recent).is_some());
        assert!(
            call.apply_signal("peer00000", &GroupCallSignal::Join, 0)
                .is_err()
        );
        assert_eq!(call.participant_count(), 1);
    }

    #[test]
    fn signals_enforce_membership() {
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
        // Only the host's Invite is accepted: a stranger
        // (or roster member) replaying the matching call
        // id/kind is not the host. Here local "me" is host,
        // so a remote Invite naming this call is refused.
        assert!(
            call.apply_signal(
                "a",
                &GroupCallSignal::Invite {
                    call_id: id,
                    kind: GroupCallKind::Audio
                },
                0
            )
            .is_err()
        );
        // A stranger who learns the call id cannot join:
        // Join never admits, it only transitions a roster
        // participant the signed invite already named.
        assert!(
            call.apply_signal("stranger", &GroupCallSignal::Join, 0)
                .is_err()
        );
        call.admit("a", 0).unwrap();
        // Invited is not ringing: only their device's ack
        // moves the roster to Ringing, duplicates are
        // idempotent, strangers cannot ack.
        assert_eq!(call.participant("a").unwrap().leg, LegState::Invited);
        assert!(
            call.apply_signal("stranger", &GroupCallSignal::Ringing, 0)
                .is_err()
        );
        assert_eq!(
            call.apply_signal("a", &GroupCallSignal::Ringing, 0)
                .unwrap(),
            None
        );
        assert_eq!(call.participant("a").unwrap().leg, LegState::Ringing);
        assert_eq!(
            call.apply_signal("a", &GroupCallSignal::Ringing, 0)
                .unwrap(),
            None
        );
        let event = call
            .apply_signal("a", &GroupCallSignal::Join, 0)
            .unwrap()
            .unwrap();
        assert!(matches!(event, GroupCallEvent::PeerJoined { .. }));
        // Duplicate join is an idempotent no-op; stranger
        // leave rejected.
        assert_eq!(
            call.apply_signal("a", &GroupCallSignal::Join, 0).unwrap(),
            None
        );
        assert!(
            call.apply_signal("stranger", &GroupCallSignal::Leave, 0)
                .is_err()
        );
        call.apply_signal("a", &GroupCallSignal::Leave, 0).unwrap();
        assert_eq!(call.participant_count(), 1);
        // After leaving/declining, rejoin needs a fresh
        // invite (host re-admit), not a bare Join signal.
        assert!(call.apply_signal("a", &GroupCallSignal::Join, 0).is_err());
    }

    #[test]
    fn media_state_is_self_announced_only() {
        let mut call = video_call();
        call.admit("a", 1_000).unwrap();
        call.apply_signal("a", &GroupCallSignal::Join, 1_100)
            .unwrap();
        let event = call
            .apply_signal(
                "a",
                &GroupCallSignal::MediaState {
                    muted: true,
                    video_on: false,
                    hand_raised: true,
                    recording: true,
                },
                1_200,
            )
            .unwrap()
            .unwrap();
        assert!(matches!(
            event,
            GroupCallEvent::MediaStateChanged { peer_id } if peer_id == "a"
        ));
        let participant = call.participant("a").unwrap();
        assert!(participant.muted);
        assert!(!participant.video_on);
        assert!(participant.hand_raised);
        assert!(participant.recording);
        assert_eq!(participant.audio_level, 0.0);
        // Local entry untouched by a peer's announcement.
        assert!(!call.participant("me").unwrap().muted);
        // Stranger and post-leave announcements refused.
        assert!(
            call.apply_signal(
                "stranger",
                &GroupCallSignal::MediaState {
                    muted: false,
                    video_on: true,
                    hand_raised: false,
                    recording: false,
                },
                1_300,
            )
            .is_err()
        );
        call.apply_signal("a", &GroupCallSignal::Leave, 1_400)
            .unwrap();
        let left = call.participant("a").unwrap();
        assert!(!left.hand_raised && !left.recording);
        assert!(
            call.apply_signal(
                "a",
                &GroupCallSignal::MediaState {
                    muted: false,
                    video_on: true,
                    hand_raised: true,
                    recording: false,
                },
                1_500,
            )
            .is_err()
        );
        // Local presence + broadcast signal round-trip.
        call.set_local_presence(true, false).unwrap();
        assert_eq!(
            call.local_media_state_signal(),
            Some(GroupCallSignal::MediaState {
                muted: false,
                video_on: true,
                hand_raised: true,
                recording: false,
            })
        );
    }

    // slice6 tests
    fn moderated_call() -> GroupCallSession {
        let mut call = video_call(); // local "me" is host
        for peer in ["alice", "bob"] {
            call.admit(peer, 1_000).unwrap();
            call.set_leg(peer, LegState::Connected).unwrap();
        }
        call.set_moderators(&["me".into(), "alice".into(), "mallory".into()]);
        call
    }

    #[test]
    fn slice6_moderation_authorization_and_target_enforced_mute() {
        let mut call = moderated_call();
        assert!(call.is_moderator("alice"));
        assert!(!call.is_moderator("mallory")); // not on roster
        assert!(!call.is_moderator("bob"));
        // Non-moderator order refused before apply.
        let kick = GroupCallSignal::Moderation {
            order: ModerationOrder::Kick {
                target: "alice".into(),
            },
        };
        assert!(call.apply_signal("bob", &kick, 2_000).is_err());
        assert!(call.is_joined("alice"));
        // Self-moderation and host-kick refused.
        let self_kick = GroupCallSignal::Moderation {
            order: ModerationOrder::Kick {
                target: "alice".into(),
            },
        };
        assert!(call.apply_signal("alice", &self_kick, 2_000).is_err());
        let host_kick = GroupCallSignal::Moderation {
            order: ModerationOrder::Kick {
                target: "me".into(),
            },
        };
        assert!(call.apply_signal("alice", &host_kick, 2_000).is_err());
        // MuteRequest on a remote target flips nothing here.
        let mute_bob = GroupCallSignal::Moderation {
            order: ModerationOrder::MuteRequest {
                target: "bob".into(),
            },
        };
        assert_eq!(call.apply_signal("alice", &mute_bob, 2_000).unwrap(), None);
        assert!(!call.participant("bob").unwrap().muted);
        // MuteRequest addressed to us: local enforcement event.
        let mute_me = GroupCallSignal::Moderation {
            order: ModerationOrder::MuteRequest {
                target: "me".into(),
            },
        };
        assert_eq!(
            call.apply_signal("alice", &mute_me, 2_000).unwrap(),
            Some(GroupCallEvent::MuteRequested { by: "alice".into() })
        );
        // LowerHand + Pin apply; pin leads tile order.
        call.participants.get_mut("bob").unwrap().hand_raised = true;
        let lower = GroupCallSignal::Moderation {
            order: ModerationOrder::LowerHand {
                target: "bob".into(),
            },
        };
        assert!(call.apply_signal("alice", &lower, 2_000).is_ok());
        assert!(!call.participant("bob").unwrap().hand_raised);
        let pin = GroupCallSignal::Moderation {
            order: ModerationOrder::Pin {
                target: "bob".into(),
                pinned: true,
            },
        };
        assert!(call.apply_signal("me", &pin, 2_000).is_ok());
        assert_eq!(
            call.tile_order(2_000).first().map(String::as_str),
            Some("bob")
        );
        // Kick removes (PeerLeft drives epoch rotation in app).
        let kick_bob = GroupCallSignal::Moderation {
            order: ModerationOrder::Kick {
                target: "bob".into(),
            },
        };
        assert_eq!(
            call.apply_signal("alice", &kick_bob, 2_000).unwrap(),
            Some(GroupCallEvent::PeerLeft {
                peer_id: "bob".into()
            })
        );
        assert!(!call.is_joined("bob"));
        // Kicked local participant gets Kicked, not PeerLeft.
        let mut guest = GroupCallSession::join_existing(
            Uuid::now_v7(),
            GroupCallKind::Video,
            "guest",
            "host",
            0,
        )
        .unwrap();
        guest.set_leg("host", LegState::Connected).unwrap();
        let kick_guest = GroupCallSignal::Moderation {
            order: ModerationOrder::Kick {
                target: "guest".into(),
            },
        };
        assert_eq!(
            guest.apply_signal("host", &kick_guest, 1).unwrap(),
            Some(GroupCallEvent::Kicked { by: "host".into() })
        );
    }

    #[test]
    fn slice6_falsify_moderation_sender_presence_and_target_eligibility() {
        // slice6-falsify-fix: stepped-away moderator
        // cannot order; UI predicate agrees.
        let mut call = moderated_call(); // me=host, alice moderator, bob
        call.participants.get_mut("alice").unwrap().presence = ParticipantPresence::SteppedAway;
        let mute_bob = GroupCallSignal::Moderation {
            order: ModerationOrder::MuteRequest {
                target: "bob".into(),
            },
        };
        assert!(call.apply_signal("alice", &mute_bob, 2_000).is_err());
        call.participants.get_mut("alice").unwrap().presence = ParticipantPresence::Active;
        assert!(call.local_is_moderator());
        call.participants.get_mut("me").unwrap().presence = ParticipantPresence::SteppedAway;
        assert!(!call.local_is_moderator(), "UI gate uses sender predicate");
        call.participants.get_mut("me").unwrap().presence = ParticipantPresence::Active;
        // Per-order target eligibility: invited target
        // cannot be muted/pinned/hand-lowered, but kick
        // cancels the invite.
        call.admit("carol", 1_000).unwrap();
        for order in [
            ModerationOrder::MuteRequest {
                target: "carol".into(),
            },
            ModerationOrder::LowerHand {
                target: "carol".into(),
            },
            ModerationOrder::Pin {
                target: "carol".into(),
                pinned: true,
            },
        ] {
            assert!(
                call.authorize_moderation("me", &order).is_err(),
                "invited target ineligible: {order:?}"
            );
        }
        assert!(
            call.authorize_moderation(
                "me",
                &ModerationOrder::Kick {
                    target: "carol".into()
                }
            )
            .is_ok()
        );
        // Already-in-state orders refused: muted target,
        // hand already down, already pinned / unpinned.
        call.participants.get_mut("bob").unwrap().muted = true;
        assert!(call.authorize_moderation("me", &mute_bob_order()).is_err());
        call.participants.get_mut("bob").unwrap().muted = false;
        assert!(
            call.authorize_moderation(
                "me",
                &ModerationOrder::LowerHand {
                    target: "bob".into()
                }
            )
            .is_err()
        );
        assert!(
            call.authorize_moderation(
                "me",
                &ModerationOrder::Pin {
                    target: "bob".into(),
                    pinned: false
                }
            )
            .is_err()
        );
        // Failed / detached targets refuse mute; kick of
        // a detached slot still removes it.
        call.participants.get_mut("bob").unwrap().leg = LegState::Failed;
        assert!(call.authorize_moderation("me", &mute_bob_order()).is_err());
        call.participants.get_mut("bob").unwrap().leg = LegState::Connected;
        call.participants.get_mut("bob").unwrap().presence = ParticipantPresence::Detached;
        assert!(call.authorize_moderation("me", &mute_bob_order()).is_err());
        assert!(
            call.authorize_moderation(
                "me",
                &ModerationOrder::Kick {
                    target: "bob".into()
                }
            )
            .is_ok()
        );
    }

    fn mute_bob_order() -> ModerationOrder {
        ModerationOrder::MuteRequest {
            target: "bob".into(),
        }
    }

    #[test]
    fn slice6_presence_and_media_gate() {
        let mut call = moderated_call();
        assert!(call.media_gate_open("alice"));
        let away = GroupCallSignal::Presence {
            presence: ParticipantPresence::SteppedAway,
        };
        assert!(call.apply_signal("alice", &away, 2_000).is_ok());
        assert!(!call.media_gate_open("alice"));
        assert!(call.is_joined("alice")); // slot kept
        let detached = GroupCallSignal::Presence {
            presence: ParticipantPresence::Detached,
        };
        assert!(call.apply_signal("alice", &detached, 2_000).is_ok());
        assert!(!call.is_joined("alice"));
        assert!(!call.joined_peer_ids().contains(&"alice".to_string()));
        let back = GroupCallSignal::Presence {
            presence: ParticipantPresence::Active,
        };
        assert!(call.apply_signal("alice", &back, 2_000).is_ok());
        assert!(call.media_gate_open("alice"));
        // Reconnecting leg closes the gate.
        call.set_participant_transport("alice", crate::call::TransportState::Reconnecting);
        assert!(!call.media_gate_open("alice"));
        // Presence from a stranger refused.
        assert!(call.apply_signal("mallory", &away, 2_000).is_err());
        // Local step-away signal shape.
        let signal = call
            .set_local_presence_state(ParticipantPresence::SteppedAway)
            .unwrap();
        assert_eq!(
            signal,
            GroupCallSignal::Presence {
                presence: ParticipantPresence::SteppedAway
            }
        );
        assert!(!call.media_gate_open("me"));
    }

    // slice6-compile-fix: kick broadcast must reach the
    // kicked target (already `Left` after local apply),
    // and the local group gate must follow presence /
    // transport / ended for group-only calls.
    #[test]
    fn slice6_compile_fix_kick_recipient_and_local_gate() {
        let mut call = moderated_call();
        assert!(call.local_media_gate_open());
        let kick_bob = GroupCallSignal::Moderation {
            order: ModerationOrder::Kick {
                target: "bob".into(),
            },
        };
        assert_eq!(
            call.apply_signal("me", &kick_bob, 2_000).unwrap(),
            Some(GroupCallEvent::PeerLeft {
                peer_id: "bob".into()
            })
        );
        // Plain remote_peers excludes the Left target...
        assert!(
            !call
                .roster_broadcast_recipients(None)
                .contains(&"bob".to_string())
        );
        // ...but the explicit kick include reaches them,
        // exactly once, alongside remaining peers.
        let recipients = call.roster_broadcast_recipients(Some("bob"));
        assert_eq!(
            recipients.iter().filter(|r| *r == "bob").count(),
            1,
            "{recipients:?}"
        );
        assert!(recipients.contains(&"alice".to_string()));
        // No stranger / local injection via the include.
        assert!(
            !call
                .roster_broadcast_recipients(Some("mallory"))
                .contains(&"mallory".to_string())
        );
        assert!(
            !call
                .roster_broadcast_recipients(Some("me"))
                .contains(&"me".to_string())
        );
        // Local gate: stepped away / reconnecting / ended
        // shut it; returning Active + Live reopens it.
        call.set_local_presence_state(ParticipantPresence::SteppedAway)
            .unwrap();
        assert!(!call.local_media_gate_open());
        call.set_local_presence_state(ParticipantPresence::Active)
            .unwrap();
        assert!(call.local_media_gate_open());
        call.set_participant_transport("me", crate::call::TransportState::Reconnecting);
        assert!(!call.local_media_gate_open());
        call.set_participant_transport("me", crate::call::TransportState::Live);
        assert!(call.local_media_gate_open());
        call.end();
        assert!(!call.local_media_gate_open());
    }

    // slice6 completion: departed moderator cannot order,
    // media-source gate excludes non-joined/away peers,
    // screen-share claim respects the media gate and
    // stepping away releases the floor, detached peers
    // leave the relay tree.
    #[test]
    fn slice6_completion_moderator_presence_and_source_gates() {
        let mut call = moderated_call(); // me host, alice moderator, bob
        // Alice leaves: still in the moderator set, but an
        // order from outside the call is refused.
        call.leave("alice").unwrap();
        let kick_bob = GroupCallSignal::Moderation {
            order: ModerationOrder::Kick {
                target: "bob".into(),
            },
        };
        assert!(call.apply_signal("alice", &kick_bob, 2_000).is_err());
        assert!(call.is_joined("bob"));
        // Source gate: only bob (connected, active, live).
        call.admit("carol", 2_000).unwrap(); // invited only
        assert_eq!(call.media_source_peer_ids(), vec!["bob".to_string()]);
        let away = GroupCallSignal::Presence {
            presence: ParticipantPresence::SteppedAway,
        };
        // Presence before joining is refused.
        assert!(call.apply_signal("carol", &away, 2_000).is_err());
        assert!(call.apply_signal("bob", &away, 2_000).is_ok());
        assert_eq!(call.media_source_peer_ids(), Vec::<String>::new());
        // Stepped-away bob cannot claim screen share.
        assert!(call.claim_screen_share("bob").is_err());
        let back = GroupCallSignal::Presence {
            presence: ParticipantPresence::Active,
        };
        assert!(call.apply_signal("bob", &back, 2_100).is_ok());
        call.claim_screen_share("bob").unwrap();
        // Stepping away releases the floor for others.
        assert!(call.apply_signal("bob", &away, 2_200).is_ok());
        assert_eq!(call.screen_sharer(), None);
        // Detached bob leaves the relay tree entirely.
        let detached = GroupCallSignal::Presence {
            presence: ParticipantPresence::Detached,
        };
        assert!(call.apply_signal("bob", &detached, 2_300).is_ok());
        assert!(call.relay_tree(&[]).depth_of("bob").is_none());
        assert_eq!(call.media_source_peer_ids(), Vec::<String>::new());
    }

    // slice6-falsify-fix (P0-3): Connecting is joined for
    // source admission (forwarded non-neighbours never
    // reach Connected in our roster); transport gates
    // only measured direct neighbours, never a
    // non-neighbour's unmeasured/stale value.
    #[test]
    fn slice6_falsify_fix_source_policy_connecting_and_transport() {
        let mut call =
            GroupCallSession::new(Uuid::now_v7(), GroupCallKind::Video, "me", 0).unwrap();
        // Enough peers that the relay tree has both
        // neighbours and non-neighbours of "me" whatever
        // the call-id seed picks.
        let peers: Vec<String> = (0..24).map(|i| format!("peer{i:02}")).collect();
        for peer in &peers {
            call.admit(peer, 1_000).unwrap();
            // Joined via authenticated Join: Connecting, the
            // state a forwarded non-neighbour stays in.
            call.set_leg(peer, LegState::Connecting).unwrap();
        }
        let neighbors = call.relay_tree(&[]).neighbors("me");
        assert!(
            !neighbors.is_empty() && neighbors.len() < peers.len(),
            "{neighbors:?}"
        );
        let neighbor = neighbors[0].clone();
        let non_neighbor = peers
            .iter()
            .find(|peer| !neighbors.contains(peer))
            .unwrap()
            .clone();
        // Connecting + Active + Live: both pass.
        let sources = call.media_source_peer_ids();
        assert!(sources.contains(&neighbor), "{sources:?}");
        assert!(sources.contains(&non_neighbor), "{sources:?}");
        // Neighbour leg reconnecting (measured): excluded.
        call.set_participant_transport(&neighbor, crate::call::TransportState::Reconnecting);
        assert!(!call.media_source_peer_ids().contains(&neighbor));
        // Non-neighbour transport is unmeasured/stale (e.g.
        // left Reconnecting by reparenting): forwarded
        // media is not gated on it.
        call.set_participant_transport(&non_neighbor, crate::call::TransportState::Reconnecting);
        assert!(
            call.media_source_peer_ids().contains(&non_neighbor),
            "stale non-neighbour transport must not drop forwarded media"
        );
        call.set_participant_transport(&non_neighbor, crate::call::TransportState::Dead);
        assert!(call.media_source_peer_ids().contains(&non_neighbor));
        // Presence still gates both, whatever transport says.
        for peer in [&neighbor, &non_neighbor] {
            call.participants.get_mut(peer).unwrap().presence = ParticipantPresence::SteppedAway;
        }
        let sources = call.media_source_peer_ids();
        assert!(!sources.contains(&neighbor) && !sources.contains(&non_neighbor));
        // Invited/failed never pass even when Active+Live.
        call.admit("invited", 1_000).unwrap();
        call.admit("failed", 1_000).unwrap();
        call.set_leg("failed", LegState::Failed).unwrap();
        let sources = call.media_source_peer_ids();
        assert!(!sources.contains(&"invited".to_string()));
        assert!(!sources.contains(&"failed".to_string()));
    }

    // slice6-falsify-fix (P0-4): epoch recipients are
    // joined + non-detached only; stepped-away members
    // keep receiving the secret (they return without a
    // rekey), invited/ringing/failed/detached/left do not.
    #[test]
    fn slice6_falsify_fix_epoch_recipients() {
        let mut call = moderated_call(); // me host, alice + bob connected
        for peer in ["carol", "dave", "erin", "frank", "grace", "heidi"] {
            call.admit(peer, 1_000).unwrap();
        }
        // bob stepped away: still a recipient.
        call.participants.get_mut("bob").unwrap().presence = ParticipantPresence::SteppedAway;
        // carol invited, dave failed, erin detached,
        // frank ringing, grace left, heidi connecting.
        call.set_leg("dave", LegState::Failed).unwrap();
        call.set_leg("erin", LegState::Connected).unwrap();
        call.participants.get_mut("erin").unwrap().presence = ParticipantPresence::Detached;
        call.set_leg("frank", LegState::Ringing).unwrap();
        call.set_leg("grace", LegState::Connected).unwrap();
        call.leave("grace").unwrap();
        call.set_leg("heidi", LegState::Connecting).unwrap();
        assert_eq!(
            call.epoch_recipient_peer_ids(),
            vec!["alice".to_string(), "bob".to_string(), "heidi".to_string()]
        );
        // Ended call: no recipients, no secret distribution.
        call.end();
        assert_eq!(call.epoch_recipient_peer_ids(), Vec::<String>::new());
        assert_eq!(call.media_source_peer_ids(), Vec::<String>::new());
    }
}
