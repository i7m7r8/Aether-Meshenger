//! Group-call app wiring: the manager that drives
//! [`aether_media::GroupCallSession`] from the app.
//!
//! The deterministic core (roster, glare-free offer
//! direction, active speaker) lives in `aether-media`; this
//! module owns the app-side state around it:
//!
//! - the wire frame ([`GroupCallFrame`]) carried over the P2P
//!   envelope channel, distinct from 1:1 `CallSignaling` JSON
//!   so a group leg offer can never be mistaken for a 1:1 call;
//!   leg payloads are hybrid-signed authenticated envelopes
//!   (MAC + Ed25519/ML-DSA signature + replay window + offer
//!   binding, envelope call id = group call id), never bare
//!   `CallSignaling` — see `call_signaling_app`; invite and
//!   roster-signal frames are likewise recipient-bound
//!   hybrid-signed (host / roster / kind / signal, expiry,
//!   nonce) — see `group_roster_signature_app`;
//! - invite planning: who gets invited — no fixed people
//!   limit (Jami-style); capacity is dynamic and quality
//!   adapts to device and network as the roster grows;
//! - the per-leg `PeerConnection` registry (one leg per
//!   relay-tree neighbour — parent + children — never one
//!   per roster member, however large the call) and each
//!   leg's ICE-connected flag;
//! - roster text for the call screen (tile order from the
//!   core, leg states, active speaker marker).
//!
//! Media: one capture pipeline over the relay tree. The
//! first neighbour leg runs through it exactly like a 1:1
//! call; every other neighbour leg's tracks join the
//! pipeline's capture fan-out (encode once, packet copies
//! per neighbour). Streams are source-tagged (see
//! `aether_media::relay_tree::tag_payload`): a leg carries
//! its peer's own stream plus everything forwarded for the
//! subtree behind it, the pipeline demuxes per source into
//! the mixer / tiles, and forwards each packet to every
//! other neighbour — packet copy, no re-encode. Audio
//! levels from the mixer + mic feed the core's
//! active-speaker tracking, which orders the tiles. Still
//! not device-proven: no multi-phone group call has run on
//! hardware yet, and the UI must not claim otherwise.

use aether_crypto::SecretString;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering}; // slice6-falsify-fix

use aether_media::{
    AuthenticatedSignaling, CallSignaling, CounterSnapshot, GroupCallEvent, GroupCallKind,
    GroupCallSession, GroupCallSignal, LegHealth, LegState, MeshBudget, MeshBudgetController,
    ModerationOrder, ParticipantPresence, PeerConnection, TransportState, ring_timeout_expired,
}; // slice6
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::group_fork_app::{
    DeclineDecision, GroupForkBook, JoinDecision, dedupe_roster_identities,
};
use crate::group_roster_signature_app::{
    SignedAuthorshipKey, SignedGroupInvite, SignedGroupSignal,
};
use crate::roster_gossip_app::{EquivocationProof, GossipVerdict, RosterGossipBook};

/// Wire frame for group calls, JSON over the P2P envelope
/// channel. The `kind` tag keeps it disjoint from 1:1
/// `CallSignaling`, media chunks and messaging envelopes.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GroupCallFrame {
    /// Host invites a group member. The invite is signed per
    /// recipient over the full roster (peer ids, host
    /// included) so the invitee can build the same session
    /// and mesh with everyone, not only the host — and so
    /// nobody can rewrite that roster or forward the invite.
    /// An unsigned invite (pre-signature builds) does not
    /// parse as this variant and is dropped, never rung.
    Invite {
        /// The hybrid-signed invite.
        invite: SignedGroupInvite,
    },
    /// Roster-level signal (join / leave / decline / share),
    /// hybrid-signed per recipient like the invite.
    Signal {
        /// The hybrid-signed roster signal.
        signal: SignedGroupSignal,
    },
    /// Per-leg WebRTC signalling (offer / answer / ICE /
    /// hangup) for the leg between sender and receiver, as
    /// a hybrid-signed authenticated envelope whose call
    /// id is this group call id. A bare `CallSignaling`
    /// leg frame (pre-signature builds) does not parse as
    /// this variant and is dropped, never acted on.
    Leg {
        /// Call id.
        call_id: Uuid,
        /// The hybrid-signed leg envelope.
        envelope: AuthenticatedSignaling,
    },
    /// Roster gossip: a member forwards its own host-signed
    /// invite copy to the other roster members so everyone
    /// can cross-check the roster the host claimed. The copy
    /// is self-authenticating evidence (host signature
    /// untouched, recipient = the forwarder); a conflicting
    /// roster for the same call is equivocation proof — see
    /// `roster_gossip_app`. Never re-signed by the forwarder.
    RosterGossip {
        /// The forwarder's own signed invite copy.
        invite: SignedGroupInvite,
    },
    /// `SFrame` call secret for one epoch, host -> member.
    /// Travels only inside the ratchet-sealed envelope
    /// channel (never in the signed invite, which gossip
    /// forwards and equivocation proofs export), and is
    /// accepted only from the call's host for the live /
    /// pending call at a newer epoch. Members derive
    /// per-sender `SFrame` keys from it; relay forwarders
    /// then copy ciphertext (see `aether_media::sframe`).
    MediaKey {
        /// Call id.
        call_id: Uuid,
        /// Key epoch (host rotates on join / leave).
        epoch: u32,
        /// 32-byte call secret, hex.
        secret_hex: SecretString,
    },
    /// `SFrame` authorship key announcement, member -> member:
    /// the sender's per-call ephemeral Ed25519 public key,
    /// hybrid-signed per recipient over call / sender /
    /// recipient / key. Receivers pin it and then require a
    /// valid per-frame authorship signature from that author
    /// (see `aether_media::sframe`); a roster member holding
    /// the call secret can no longer seal media as someone
    /// else. An unsigned announcement does not parse as this
    /// variant and is dropped, never pinned.
    AuthorshipKey {
        /// The hybrid-signed announcement.
        announcement: SignedAuthorshipKey,
    },
}

impl GroupCallFrame {
    /// Call id this frame belongs to.
    #[must_use]
    pub fn call_id(&self) -> Uuid {
        match self {
            Self::Invite { invite } | Self::RosterGossip { invite } => invite.call_id,
            Self::Signal { signal } => signal.call_id,
            Self::Leg { call_id, .. } | Self::MediaKey { call_id, .. } => *call_id,
            Self::AuthorshipKey { announcement } => announcement.call_id,
        }
    }

    /// Unsigned invite template; `send_frame` signs a fresh
    /// recipient-bound copy for every invitee and never sends
    /// this template itself.
    #[must_use]
    pub fn invite(
        call_id: Uuid,
        group_id: Option<Uuid>,
        call_kind: GroupCallKind,
        host_id: String,
        members: Vec<String>,
    ) -> Self {
        Self::Invite {
            invite: SignedGroupInvite::unsigned(call_id, group_id, call_kind, host_id, members),
        }
    }

    // slice6: invite template carrying the roster-signed
    /// moderator set (host + group owner/admins).
    /// Unsigned invite template with moderators.
    #[must_use]
    pub fn invite_with_moderators(
        call_id: Uuid,
        group_id: Option<Uuid>,
        call_kind: GroupCallKind,
        host_id: String,
        members: Vec<String>,
        moderators: Vec<String>,
    ) -> Self {
        let mut frame = Self::invite(call_id, group_id, call_kind, host_id, members);
        if let Self::Invite { invite } = &mut frame {
            invite.moderators = moderators;
        }
        frame
    }

    /// Unsigned roster-signal template; `send_frame` signs a
    /// fresh recipient-bound copy per recipient.
    #[must_use]
    pub fn signal(call_id: Uuid, signal: GroupCallSignal) -> Self {
        Self::Signal {
            signal: SignedGroupSignal::unsigned(call_id, signal),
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
    // slice6: roster-signed moderator set from the invite.
    /// Moderators named in the signed invite.
    pub moderators: Vec<String>,
    /// Joining-device pin snapshot: per roster identity
    /// (ours excluded), the devices our signed lists named
    /// when the invite first arrived. A device linked
    /// after that — after the call id / relay-tree seed was
    /// disclosed, so its endpoint could have been ground
    /// against the seed — may not join this call. Empty
    /// only on invites constructed without a snapshot
    /// (tests / legacy paths), which fall back to learned
    /// bindings. A re-invite refresh never widens it.
    pub pinned_devices: Vec<(String, Vec<String>)>,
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
    // slice6: transport axis for this leg (0 Live /
    /// 1 Reconnecting / 2 Dead), shared with the handler.
    /// Transport flag shared with the WebRTC handler.
    pub transport: Arc<AtomicU8>,
}

impl GroupLeg {
    fn new() -> Self {
        Self {
            pc: None,
            connected: Arc::new(AtomicBool::new(false)),
            transport: Arc::new(AtomicU8::new(0)), // slice6
        }
    }
}

/// Latched equivocation warning for the global banner.
/// Structured, not a pre-baked string: the banner is built
/// localised (EN *or* BN, never both concatenated) with
/// display names at render time, and dismissing it is a
/// user action — it must not silently vanish with the
/// invite it dropped, nor linger stale into the next call
/// once dismissed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivocationWarning {
    /// Host who signed both conflicting rosters.
    pub host_id: String,
    /// Short roster-commitment fingerprints, one per copy.
    pub commitments: (String, String),
    /// Members shown in exactly one roster, per side.
    pub only_first: Vec<String>,
    /// Members shown in exactly one roster, per side.
    pub only_second: Vec<String>,
    /// The transferable proof itself, kept with the warning
    /// so the banner can copy/share it (see
    /// `roster_gossip_app` export). Dismissing the banner
    /// drops this copy; the gossip book keeps its own.
    pub proof: EquivocationProof,
    /// Host signing key the proof verified against (the
    /// session-established key, never a frame-carried one),
    /// bundled into the export so anyone can re-verify.
    pub host_signing_public: aether_crypto::sig::HybridVerifyingKey,
}

/// App-side group-call state: at most one group call at a
/// time (and never alongside a 1:1 call — the app enforces
/// that at start/accept).
#[derive(Default)]
pub struct GroupCallManager {
    session: Option<GroupCallSession>,
    legs: HashMap<String, GroupLeg>,
    /// Peer connections of legs tree repair removed,
    /// awaiting close by `reconcile_legs`. `sync_legs_to_tree`
    /// runs inside `apply_signal`, before the async
    /// reconcile; dropping the `Arc` there never closed
    /// the connection (audit: reparented-away legs leaked
    /// and kept forwarding), so they queue here and
    /// reconcile closes them *after* replacement legs are
    /// created (make-before-break).
    retired_leg_pcs: Vec<(String, Arc<dyn PeerConnection>)>,
    pending_invite: Option<PendingGroupInvite>,
    /// A group invite held while another call is live or
    /// ringing (call waiting, Signal style): it banners
    /// over the live call until the user declines it, ends
    /// the current call to join it, the host cancels, or
    /// the ring timeout expires it as missed. At most one
    /// call waits across both kinds — the app enforces
    /// that against the 1:1 waiting slot.
    waiting_invite: Option<PendingGroupInvite>,
    /// Accepted signed invite / roster-signal nonces, keyed
    /// by (sender, nonce) with their expiry: a signed frame
    /// replayed inside its validity window is dropped.
    seen_signed_nonces: std::collections::HashMap<(String, Uuid), u64>,
    /// Verified invite copies cross-checked for host roster
    /// equivocation (see `roster_gossip_app`).
    roster_gossip: RosterGossipBook,
    /// Invite-fork / identity-binding book for the live
    /// call (see `group_fork_app`): the host seeds it with
    /// every device rung per invitee identity and a joiner
    /// with the snapshot pinned at invite receipt — either
    /// way the pinned joining-device set for this call.
    /// The roster itself stays identity-level, so
    /// one identity can never occupy two slots however many
    /// of its devices ring or try to join.
    group_fork: Option<GroupForkBook>,
    /// Latched equivocation warning for the global banner,
    /// set when a proof lands; cleared only by the user's
    /// dismiss (proofs themselves stay in the gossip book,
    /// so a late invite for that call is still refused).
    equivocation_warning: Option<EquivocationWarning>,
    /// Mesh fan-out budget controller: smoothed uplink +
    /// rung hysteresis over the live legs (see
    /// `aether_media::mesh_budget`). Fed by the adaptive
    /// loop's reported-uplink ticks; its per-copy cap is
    /// the encode ceiling, its weak legs shed frames.
    budget_controller: MeshBudgetController,
    /// Latest measured health per leg (loss / RTT from the
    /// per-leg stats poll). Absent = unmeasured, not weak.
    leg_health: HashMap<String, LegHealth>,
    /// Previous cumulative counters per leg, for deriving
    /// loss permille from snapshot deltas.
    leg_counters: HashMap<String, CounterSnapshot>,
    /// Latest budget decision, for the call-screen status
    /// line and the weak-leg shed list.
    last_budget: Option<MeshBudget>,
    /// Last per-leg stats poll (unix millis), throttling
    /// the async health feed to one sweep per 2 s.
    last_health_poll_millis: u64,
    /// `SFrame` call secrets by call id: generated by the
    /// host at hosting, received from the host otherwise,
    /// rotated by the host on join/leave. Keyed by call so
    /// a waiting/pending invite's key can never overwrite
    /// the live call's secret. Cleared with its call;
    /// never persisted.
    media_keys: HashMap<Uuid, MediaKeyState>,
    /// Local per-call ephemeral `SFrame` authorship keypair
    /// (secret + public), generated at hosting / accept and
    /// cleared when the call ends; never persisted.
    authorship: Option<AuthorshipState>,
    /// Pinned peer authorship keys by call, then peer. Keyed
    /// by call so announcements arriving while an invite is
    /// still ringing/waiting (host + early joiners) pin
    /// before accept, without touching a live call's pins.
    /// First key wins per (call, peer): a conflicting second
    /// announcement is refused, never a silent re-pin.
    pinned_authorship: HashMap<Uuid, HashMap<String, [u8; 32]>>,
    /// Per-leg failure diagnostics for the latest group
    /// call (see `call_diagnostics_app::GroupLegDiagBook`):
    /// which neighbour leg failed, at which stage, with
    /// candidate-type counts. Survives `end()` so the
    /// post-call panel can show it; replaced whole by the
    /// next call. In-memory only, never persisted.
    leg_diag: crate::call_diagnostics_app::GroupLegDiagBook,
    // slice6-falsify-fix (P0-4): a roster removal (kick /
    /// leave / decline) whose `SFrame` epoch rotation has
    /// not completed — we are not the host (only the host
    /// may rotate; a non-host moderator's kick with the
    /// host offline excluded nobody cryptographically),
    /// or our own host rotation failed. While this is
    /// set the removed participant may still hold the
    /// current secret, so no surface may claim exclusion
    /// is complete; the queue retries (host: rotate;
    /// moderator: re-send the authorized kick order to
    /// the host) until a newer epoch is installed.
    epoch_rotation_pending: Option<PendingEpochRotation>,
    // slice6-falsify-fix (P0-4): removed peers for whom
    /// this host has already completed a post-removal
    /// rotation in the live call. A moderator's retry for
    /// one of these gets the current epoch re-sent, never
    /// another rotation — retries cannot churn the epoch.
    epoch_rotations_satisfied: std::collections::HashSet<String>,
}

/// slice6-falsify-fix (P0-4): queued epoch rotation; see
/// `GroupCallManager::epoch_rotation_pending`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingEpochRotation {
    call_id: Uuid,
    /// Participant whose removal needs the rotation, when
    /// the queue came from a removal (`None` for a host
    /// join/detached-return rotation that failed).
    removed_peer: Option<String>,
    /// Epoch held when the removal was observed (0 = no
    /// key held yet). Cleared only by an installed epoch
    /// newer than this and newer than epoch 1, so the
    /// pre-removal secret arriving late cannot clear it.
    epoch_at_queue: u32,
    /// Authorized kick order a local moderator may re-send
    /// to the host as the rotation retry. `None` when the
    /// local participant may not moderate (surface only)
    /// or the queue is a host-local rotation.
    retry_order: Option<ModerationOrder>,
    last_retry_millis: u64,
}

/// slice6-falsify-fix (P0-4): one due retry of a queued
/// epoch rotation, claimed from the poll tick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EpochRotationRetry {
    /// We are the host: rotate now and distribute.
    RotateLocal {
        /// Removed participant the rotation excludes.
        removed_peer: Option<String>,
    },
    /// We are a non-host moderator: re-send the authorized
    /// kick order to the host only. The host verifies the
    /// target is already `Left` on its roster and either
    /// rotates or re-sends the current epoch to us.
    ResendToHost {
        /// Host identity to address.
        host_id: String,
        /// Live call id.
        call_id: Uuid,
        /// The authorized kick order to re-send.
        order: ModerationOrder,
    },
}

/// Minimum spacing between queued-rotation retries: the
/// first attempt already rode the kick/leave broadcast,
/// and a host coming back online is not a sub-second
/// event worth signalling at poll rate.
const EPOCH_ROTATION_RETRY_INTERVAL_MILLIS: u64 = 15_000;

/// Local ephemeral authorship keypair for one call.
struct AuthorshipState {
    call_id: Uuid,
    secret: zeroize::Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl Drop for AuthorshipState {
    fn drop(&mut self) {
        // Best-effort wipe; the pipeline config zeroizes its
        // own copy on drop too.
        zeroize::Zeroize::zeroize(&mut self.secret);
    }
}

/// Generate a fresh ephemeral authorship keypair. RNG
/// failure is an error: authorship under a weak/predictable
/// key would be a false claim.
fn generate_authorship(call_id: Uuid) -> Result<AuthorshipState, String> {
    let mut secret = zeroize::Zeroizing::new([0_u8; 32]);
    {
        use rand::{TryRng, rngs::SysRng};
        SysRng
            .try_fill_bytes(&mut *secret)
            .map_err(|_| "secure RNG unavailable for authorship key".to_string())?;
    }
    let public = ed25519_dalek::SigningKey::from_bytes(&secret)
        .verifying_key()
        .to_bytes();
    Ok(AuthorshipState {
        call_id,
        secret,
        public,
    })
}

/// Host-distributed `SFrame` call secret (one epoch).
#[derive(Clone)]
struct MediaKeyState {
    call_id: Uuid,
    epoch: u32,
    secret: zeroize::Zeroizing<[u8; 32]>,
}

impl Drop for MediaKeyState {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.secret);
    }
}

impl GroupCallManager {
    /// Empty manager (no call, no invite).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Forget budget/health state: a new call (or a network
    /// change) must not inherit the old uplink estimate or
    /// another roster's leg health.
    fn reset_budget_state(&mut self) {
        self.budget_controller.reset();
        self.leg_health.clear();
        self.leg_counters.clear();
        self.last_budget = None;
        self.last_health_poll_millis = 0;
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

    /// Record one verified signed-frame nonce. Returns
    /// `false` when this exact (sender, nonce) was already
    /// accepted and has not expired — a replay. Expired
    /// entries are pruned on every call, so the cache stays
    /// bounded by the signature validity window.
    pub fn accept_signed_nonce(
        &mut self,
        sender_id: &str,
        nonce: Uuid,
        expires_millis: u64,
        now_millis: u64,
    ) -> bool {
        self.seen_signed_nonces
            .retain(|_, expiry| *expiry > now_millis);
        let key = (sender_id.to_string(), nonce);
        if self.seen_signed_nonces.contains_key(&key) {
            return false;
        }
        self.seen_signed_nonces.insert(key, expires_millis);
        true
    }

    /// Cross-check one verified invite copy (ours or a
    /// gossiped member copy) against every copy seen for
    /// this call. On equivocation the warning is latched
    /// for the call screen; the caller drops the invite /
    /// ends the call.
    pub fn observe_roster(
        &mut self,
        invite: SignedGroupInvite,
        host_public: &aether_crypto::sig::HybridVerifyingKey,
        now_millis: u64,
        local_peer_id: &str,
    ) -> GossipVerdict {
        // Local id decides the admission tier: our own
        // invite is pinned in the gossip book, foreign
        // gossip floods can never evict it.
        let verdict = self.roster_gossip.observe_for_local(
            invite,
            host_public,
            now_millis,
            Some(local_peer_id),
        );
        if let GossipVerdict::Equivocation(proof) = &verdict {
            warn!("{}", proof.warning_text());
            let (only_first, only_second) = proof.differing_members();
            self.equivocation_warning = Some(EquivocationWarning {
                host_id: proof.host_id.clone(),
                commitments: proof.commitment_pair(),
                only_first,
                only_second,
                proof: (**proof).clone(),
                host_signing_public: host_public.clone(),
            });
        }
        verdict
    }

    /// Whether this exact gossip copy was already observed:
    /// a byte-identical replay is dropped before the hybrid
    /// signature verification, so re-sending one copy cannot
    /// force a verify (or a repeated equivocation action)
    /// per frame.
    #[must_use]
    pub fn is_gossip_replay(&self, invite: &SignedGroupInvite, now_millis: u64) -> bool {
        self.roster_gossip.is_seen_copy(invite, now_millis)
    }

    /// Whether this `(call, host)` already equivocated.
    #[must_use]
    pub fn roster_equivocated(&self, call_id: Uuid, host_id: &str) -> bool {
        self.roster_gossip.is_equivocated(call_id, host_id)
    }

    /// Latched equivocation warning, if any.
    #[must_use]
    pub fn equivocation_warning(&self) -> Option<&EquivocationWarning> {
        self.equivocation_warning.as_ref()
    }

    /// Dismiss the latched warning banner. The proof stays
    /// in the gossip book — dismissing the banner never
    /// re-admits the equivocated call.
    pub fn dismiss_equivocation_warning(&mut self) {
        self.equivocation_warning = None;
    }

    /// Share text for the latched proof (human summary +
    /// verifiable JSON bundle), for the banner's copy
    /// action. `None` when no warning is latched.
    #[must_use]
    pub fn equivocation_share_text(
        &self,
        bn: bool,
        now_millis: u64,
    ) -> Option<Result<String, String>> {
        self.equivocation_warning.as_ref().map(|warning| {
            warning
                .proof
                .share_text(bn, &warning.host_signing_public, now_millis)
        })
    }

    /// `(file name, JSON)` for the latched proof, for the
    /// banner's share-file action. The name carries the
    /// call id so two proofs never collide on disk.
    /// `None` when no warning is latched.
    #[must_use]
    pub fn equivocation_export_file(
        &self,
        now_millis: u64,
    ) -> Option<Result<(String, String), String>> {
        self.equivocation_warning.as_ref().map(|warning| {
            warning
                .proof
                .export_json(&warning.host_signing_public, now_millis)
                .map(|json| {
                    (
                        format!(
                            "aether-equivocation-proof-{}.json",
                            warning.proof.call_id.simple()
                        ),
                        json,
                    )
                })
        })
    }

    /// Pending invite, if any.
    #[must_use]
    pub fn pending_invite(&self) -> Option<&PendingGroupInvite> {
        self.pending_invite.as_ref()
    }

    /// Waiting (call-waiting) invite, if any.
    #[must_use]
    pub fn waiting_invite(&self) -> Option<&PendingGroupInvite> {
        self.waiting_invite.as_ref()
    }

    /// Whether this exact `(host, call)` is already engaged
    /// here: ringing, waiting, or live. A refresh / re-invite
    /// for an engaged call is not a new ring, so the
    /// accepted-contact gate exempts it — a contact-state
    /// change mid-ring or mid-call must not strand a call
    /// the user already sees or joined (the same exemption
    /// 1:1 renegotiation gets). A different call from the
    /// same host, or the same call id claimed by a different
    /// host, is never engaged.
    #[must_use]
    pub fn invite_already_engaged(&self, host_id: &str, call_id: Uuid) -> bool {
        let invite_matches =
            |invite: &PendingGroupInvite| invite.host_id == host_id && invite.call_id == call_id;
        self.pending_invite.as_ref().is_some_and(invite_matches)
            || self.waiting_invite.as_ref().is_some_and(invite_matches)
            || self
                .session
                .as_ref()
                .is_some_and(|s| !s.is_ended() && s.id() == call_id && s.host_id() == host_id)
    }

    /// Seed the host-side fork book for a call we are about
    /// to ring (every device per invitee identity).
    pub fn note_host_fork(&mut self, book: GroupForkBook) {
        self.group_fork = Some(book);
    }

    /// Where frames addressed to a roster identity go: its
    /// joined device, or the identity (primary) itself.
    #[must_use]
    pub fn fork_resolve(&self, identity_id: &str) -> String {
        self.group_fork
            .as_ref()
            .map_or_else(|| identity_id.to_string(), |book| book.resolve(identity_id))
    }

    /// The joined device for an identity, if one won.
    #[must_use]
    pub fn fork_winner(&self, identity_id: &str) -> Option<String> {
        self.group_fork
            .as_ref()
            .and_then(|book| book.winner(identity_id).map(str::to_string))
    }

    /// Claim an identity's slot for a joining device.
    /// `invited` is roster membership of the identity.
    pub fn fork_on_join(
        &mut self,
        call_id: Uuid,
        identity_id: &str,
        device_id: &str,
        invited: bool,
    ) -> JoinDecision {
        if self
            .group_fork
            .as_ref()
            .is_none_or(|book| book.call_id() != call_id)
        {
            self.group_fork = Some(GroupForkBook::binding_only(call_id));
        }
        match self.group_fork.as_mut() {
            Some(book) => book.on_join(identity_id, device_id, invited),
            None => JoinDecision::NotInvited,
        }
    }

    /// Record a device decline against its identity.
    pub fn fork_on_decline(&mut self, identity_id: &str, device_id: &str) -> DeclineDecision {
        self.group_fork
            .as_mut()
            .map_or(DeclineDecision::Ignore, |book| {
                book.on_decline(identity_id, device_id)
            })
    }

    /// Release an identity's binding when it leaves.
    pub fn fork_on_leave(&mut self, identity_id: &str) {
        if let Some(book) = self.group_fork.as_mut() {
            book.on_leave(identity_id);
        }
    }

    /// Plan an outgoing group call: return the invitee peer
    /// ids (everyone except local, deduplicated, sorted for
    /// deterministic fan-out). No fixed people limit: any
    /// roster size is invited, quality adapts dynamically.
    ///
    /// # Errors
    ///
    /// Human-readable reason when the roster is empty.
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
        // No fixed people limit (Jami-style): any roster may
        // be invited; capacity is dynamic — the mesh budget
        // adapts quality to device and network as people join.
        let _ = kind;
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
    #[cfg(test)]
    pub fn start_hosting(
        &mut self,
        call_id: Uuid,
        kind: GroupCallKind,
        local_id: &str,
        invitees: &[String],
        now_millis: u64,
    ) -> Result<Vec<GroupCallEvent>, String> {
        self.start_hosting_with_moderators(call_id, kind, local_id, invitees, &[], now_millis)
    }

    // slice6: hosting with the roster-signed moderator set
    /// (host + group owner/admins on the roster).
    /// Start hosting with a moderator set.
    ///
    /// # Errors
    /// Same as `start_hosting` (test helper).
    pub fn start_hosting_with_moderators(
        &mut self,
        call_id: Uuid,
        kind: GroupCallKind,
        local_id: &str,
        invitees: &[String],
        moderators: &[String],
        now_millis: u64,
    ) -> Result<Vec<GroupCallEvent>, String> {
        if self.is_active() {
            return Err("A group call is already in progress.".to_string());
        }
        // Generate before mutating state: RNG failure must
        // not leave a half-hosted session behind.
        let authorship = generate_authorship(call_id)?;
        // Fresh SFrame call secret for epoch 1, also before
        // mutating state; distributed to each invitee over
        // their ratchet-sealed channel right after the
        // invite. RNG failure refuses the call rather than
        // sealing media under a weak key.
        let mut secret = zeroize::Zeroizing::new([0_u8; 32]);
        {
            use rand::{TryRng, rngs::SysRng};
            SysRng
                .try_fill_bytes(&mut *secret)
                .map_err(|_| "secure RNG unavailable for call media key".to_string())?;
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
        session.set_moderators(moderators); // slice6
        // slice6-falsify-fix: rotation queue is call-scoped.
        self.epoch_rotation_pending = None;
        self.epoch_rotations_satisfied.clear();
        self.session = Some(session);
        // Legs only to tree neighbours; the rest of the
        // roster is reached by forwarding.
        self.legs.clear();
        self.sync_legs_to_tree();
        if let Some(pending) = self.pending_invite.take() {
            self.pinned_authorship.remove(&pending.call_id);
            self.media_keys.remove(&pending.call_id);
        }
        self.reset_budget_state();
        self.media_keys.insert(
            call_id,
            MediaKeyState {
                call_id,
                epoch: 1,
                secret,
            },
        );
        // Fresh ephemeral authorship keypair for this call;
        // the public half is distributed hybrid-signed to
        // every invitee right after the invite + media key.
        self.authorship = Some(authorship);
        Ok(events)
    }

    /// Record an incoming invite (not auto-joined), whatever
    /// the roster size. Rejected when a call is already live
    /// — the caller declines on our behalf then.
    ///
    /// # Errors
    ///
    /// Reason text for the decline log/UI.
    pub fn note_invite(&mut self, mut invite: PendingGroupInvite) -> Result<(), String> {
        if self.is_active() {
            return Err("already in a group call".to_string());
        }
        // A re-invite for the same call refreshes the roster
        // but keeps the original ring clock (see
        // `received_millis`). A different invite never
        // silently overwrites the ringing one — the caller
        // routes it to the waiting slot or busy-declines it.
        if let Some(existing) = &self.pending_invite {
            if existing.call_id == invite.call_id && existing.host_id == invite.host_id {
                invite.received_millis = existing.received_millis;
                // Pinning is from first receipt: a refresh
                // (or a device linked since) never widens
                // the eligible joining-device set.
                invite.pinned_devices.clone_from(&existing.pinned_devices);
            } else {
                return Err("another group invite already ringing".to_string());
            }
        }
        self.roster_gossip.pin_call(invite.call_id, &invite.host_id);
        self.pending_invite = Some(invite);
        Ok(())
    }

    /// Record an invite in the waiting slot while another
    /// call is live or ringing (not auto-joined, no ring
    /// over the live call). A host re-invite for the same
    /// call refreshes the roster but keeps the original
    /// ring clock.
    ///
    /// # Errors
    ///
    /// Reason text when a different invite already waits.
    pub fn note_waiting_invite(&mut self, mut invite: PendingGroupInvite) -> Result<(), String> {
        if let Some(existing) = &self.waiting_invite {
            if existing.call_id == invite.call_id && existing.host_id == invite.host_id {
                invite.received_millis = existing.received_millis;
                invite.pinned_devices.clone_from(&existing.pinned_devices);
            } else {
                return Err("another group invite already waiting".to_string());
            }
        }
        self.roster_gossip.pin_call(invite.call_id, &invite.host_id);
        self.waiting_invite = Some(invite);
        Ok(())
    }

    /// Take the waiting invite when its ring timeout has
    /// run out by `now_millis` (a missed group call);
    /// `None` while it is still ringable or absent. The
    /// live call is untouched — the waiting invite never
    /// rang over it.
    pub fn expire_waiting_invite(&mut self, now_millis: u64) -> Option<PendingGroupInvite> {
        if self
            .waiting_invite
            .as_ref()
            .is_some_and(|invite| invite.is_expired(now_millis))
        {
            let invite = self.waiting_invite.take();
            if let Some(invite) = &invite {
                self.pinned_authorship.remove(&invite.call_id);
                self.media_keys.remove(&invite.call_id);
            }
            invite
        } else {
            None
        }
    }

    /// Move the waiting invite to the ringing pending slot
    /// once nothing is live or ringing any more. Returns
    /// the promoted invite, or `None` when nobody waits, a
    /// call/invite still occupies the foreground, or the
    /// waiting invite already expired (the caller expires
    /// it as missed instead).
    pub fn promote_waiting_invite(&mut self, now_millis: u64) -> Option<PendingGroupInvite> {
        if self.is_active() || self.pending_invite.is_some() {
            return None;
        }
        if self
            .waiting_invite
            .as_ref()
            .is_none_or(|invite| invite.is_expired(now_millis))
        {
            return None;
        }
        let invite = self.waiting_invite.take()?;
        self.pending_invite = Some(invite.clone());
        Some(invite)
    }

    /// Decline / clear the waiting invite.
    pub fn decline_waiting_invite(&mut self) -> Option<PendingGroupInvite> {
        let invite = self.waiting_invite.take();
        if let Some(invite) = &invite {
            self.pinned_authorship.remove(&invite.call_id);
            self.media_keys.remove(&invite.call_id);
        }
        invite
    }

    /// Take the waiting invite out (the accept-waiting path
    /// ends the current call first, then re-notes it as
    /// pending so `end` cannot clear it on the way).
    pub fn take_waiting_invite(&mut self) -> Option<PendingGroupInvite> {
        self.waiting_invite.take()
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
            let invite = self.pending_invite.take();
            if let Some(invite) = &invite {
                self.pinned_authorship.remove(&invite.call_id);
                self.media_keys.remove(&invite.call_id);
            }
            invite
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
        // Generate before mutating state: RNG failure must
        // not leave a half-joined session behind.
        let authorship = generate_authorship(invite.call_id)?;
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
        session.set_moderators(&invite.moderators); // slice6 signed set
        // slice6-falsify-fix: rotation queue is call-scoped.
        self.epoch_rotation_pending = None;
        self.epoch_rotations_satisfied.clear();
        self.session = Some(session);
        self.legs.clear();
        self.sync_legs_to_tree();
        self.reset_budget_state();
        // Participant-side pinned book: seeded with the
        // device snapshot from invite receipt, so a Join
        // binds an identity only to a device that was
        // eligible before the tree seed was disclosed to
        // its owner. No snapshot (legacy/test invite) falls
        // back to learned bindings.
        self.group_fork = Some(if invite.pinned_devices.is_empty() {
            GroupForkBook::binding_only(invite.call_id)
        } else {
            GroupForkBook::new(invite.call_id, &invite.pinned_devices)
        });
        // Fresh ephemeral authorship keypair for this call;
        // distributed hybrid-signed to the whole roster with
        // the Join fan-out. Pins collected while ringing stay.
        self.authorship = Some(authorship);
        Ok((invite, events))
    }

    /// Decline / clear the pending invite.
    pub fn decline_invite(&mut self) -> Option<PendingGroupInvite> {
        let invite = self.pending_invite.take();
        if let Some(invite) = &invite {
            self.pinned_authorship.remove(&invite.call_id);
            self.media_keys.remove(&invite.call_id);
        }
        invite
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
        // Join / leave reshapes the tree: leg slots follow
        // the neighbour set (repair), not the roster. The
        // app reconciles actual peer connections from
        // `sync_legs_to_tree`'s diff via `reconcile_legs`.
        // slice6-falsify-fix (P0-3): presence reshapes the
        // tree too — a detached participant leaves the
        // relay tree (routing a subtree through them would
        // strand it) and returning re-enters it — so leg
        // slots follow PresenceChanged exactly like
        // join/leave. The app reconciles + re-arms the
        // pipeline on the same event; without that the
        // pipeline kept the stale neighbour/source sets.
        if matches!(
            event,
            Some(
                GroupCallEvent::PeerJoined { .. }
                    | GroupCallEvent::PeerLeft { .. }
                    | GroupCallEvent::PresenceChanged { .. }
            )
        ) {
            self.sync_legs_to_tree();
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

    // slice6: a leg's transport flag (shared at creation).
    /// A leg's transport flag.
    #[must_use]
    pub fn leg_transport_flag(&self, peer_id: &str) -> Option<Arc<AtomicU8>> {
        self.legs.get(peer_id).map(|leg| leg.transport.clone())
    }

    /// slice6-falsify-fix (P1-6): mint FRESH connected /
    /// transport flags for a leg about to be (re)created
    /// and install them in its slot. The primary leg gets
    /// its own flags through `setup_call_media` exactly
    /// like extra legs; the old code folded the shared
    /// 1:1 flags into the primary slot every poll, so a
    /// stale/warm 1:1 PC (or a previous leg PC reusing
    /// the slot) could poison this leg's state. Replacing
    /// the `Arc`s orphans every previous handler.
    pub fn fresh_leg_flags(&mut self, peer_id: &str) -> (Arc<AtomicBool>, Arc<AtomicU8>) {
        let leg = self
            .legs
            .entry(peer_id.to_string())
            .or_insert_with(GroupLeg::new);
        leg.connected = Arc::new(AtomicBool::new(false));
        leg.transport = Arc::new(AtomicU8::new(0));
        (leg.connected.clone(), leg.transport.clone())
    }

    /// slice6-falsify-fix (P1-5): whether local capture
    /// may flow into this group call. The old verdict
    /// used only the LOCAL participant, whose leg is
    /// always Connected and whose transport was never
    /// written (always Live), so the gate opened with
    /// zero remote legs. Now: local presence Active AND
    /// at least one remote leg that is gate-open in the
    /// roster (joined, present, transport Live) AND
    /// whose own handler flags prove ICE connected with
    /// live transport — real local transport, not the
    /// roster default.
    #[must_use]
    pub fn local_capture_flowing(&self) -> bool {
        let Some(session) = self.session.as_ref() else {
            return false;
        };
        if session.is_ended() {
            return false;
        }
        let local_active = session
            .participant(session.local_id())
            .is_some_and(|local| local.presence == ParticipantPresence::Active);
        if !local_active {
            return false;
        }
        session.remote_peers().iter().any(|peer| {
            session.media_gate_open(&peer.peer_id)
                && self.legs.get(&peer.peer_id).is_some_and(|leg| {
                    leg.connected.load(Ordering::SeqCst)
                        && leg.transport.load(Ordering::SeqCst) == 0
                })
        })
    }

    /// Peer ids with a leg slot, sorted.
    #[must_use]
    pub fn leg_peers(&self) -> Vec<String> {
        let mut peers: Vec<String> = self.legs.keys().cloned().collect();
        peers.sort();
        peers
    }

    /// Tree neighbours of the local participant (parent +
    /// children) in the current session — the only peers
    /// legs are held for. Empty without a live session.
    /// Deterministic from the signed roster with default
    /// capacities, so every phone computes the same tree
    /// and the same neighbour sets without negotiation.
    #[must_use]
    pub fn tree_neighbors(&self) -> Vec<String> {
        self.session.as_ref().map_or_else(Vec::new, |session| {
            session.relay_tree(&[]).neighbors(session.local_id())
        })
    }

    /// Whether `peer_id` is a current tree neighbour.
    #[must_use]
    pub fn is_tree_neighbor(&self, peer_id: &str) -> bool {
        self.tree_neighbors().iter().any(|n| n == peer_id)
    }

    /// Current `SFrame` key as a distribution frame, when we
    /// hold one for the live call.
    #[must_use]
    pub fn media_key_frame(&self) -> Option<GroupCallFrame> {
        let call_id = self.session.as_ref()?.id();
        self.media_keys
            .get(&call_id)
            .map(|key| GroupCallFrame::MediaKey {
                call_id: key.call_id,
                epoch: key.epoch,
                secret_hex: to_hex(&*key.secret).into(),
            })
    }

    /// `(call_id, epoch, secret)` for arming the pipeline,
    /// when a key is held.
    #[must_use]
    pub fn media_key(&self) -> Option<(Uuid, u32, zeroize::Zeroizing<[u8; 32]>)> {
        // Only the live session's secret ever arms the
        // pipeline; a ringing/waiting invite's key waits in
        // the map until that call is accepted.
        let call_id = self.session.as_ref()?.id();
        self.media_keys
            .get(&call_id)
            .map(|key| (key.call_id, key.epoch, key.secret.clone()))
    }

    /// Allowed media-source peer ids for the pipeline
    /// roster gate: media claiming any other source —
    /// including the leg peer's own tag while excluded —
    /// is refused before decode/forwarding.
    #[must_use]
    pub fn roster_peer_ids(&self) -> Vec<String> {
        // slice6-falsify-fix (P0-3): allowed sources are
        // exactly `media_source_peer_ids` (joined + Active,
        // transport gating direct neighbours only; see its
        // policy). `remote_peers` includes invited/failed/
        // stepped-away/detached participants, so using it
        // here let a peer who never joined (or stepped
        // away) inject/forward media under their source
        // tag, and the pipeline's old leg-peer bypass let
        // an excluded neighbour do the same.
        self.session.as_ref().map_or_else(
            Vec::new,
            aether_media::GroupCallSession::media_source_peer_ids,
        )
    }

    /// Local authorship announcement as a distribution frame
    /// template (`send_frame` hybrid-signs a fresh
    /// recipient-bound copy per peer), when we hold a keypair
    /// for the live call.
    #[must_use]
    pub fn authorship_frame(&self) -> Option<GroupCallFrame> {
        self.authorship
            .as_ref()
            .map(|authorship| GroupCallFrame::AuthorshipKey {
                announcement: SignedAuthorshipKey::unsigned(authorship.call_id, authorship.public),
            })
    }

    /// Pin a peer's authorship key for a call. Accepted only
    /// when the sender is on that call's roster — the live
    /// session, or the ringing/waiting invite (announcements
    /// arrive before accept) — and is not us. First key wins:
    /// the same key again is a harmless `true` (re-sent
    /// announcements), a different key for the same peer and
    /// call is refused so a member cannot re-pin themselves
    /// (or be re-pinned) mid-call. The caller has already
    /// hybrid-verified the announcement against the sender's
    /// session identity key.
    pub fn pin_authorship_key(
        &mut self,
        sender_id: &str,
        call_id: Uuid,
        key: [u8; 32],
        local_id: &str,
    ) -> bool {
        if sender_id == local_id {
            return false;
        }
        // Refuse weak/invalid keys at pin time: one bad pin
        // would otherwise poison the whole authorship
        // config at pipeline arm time and silently leave
        // the call membership-only.
        if !matches!(
            ed25519_dalek::VerifyingKey::from_bytes(&key),
            Ok(verifying) if !verifying.is_weak()
        ) {
            return false;
        }
        let on_roster = self.session.as_ref().is_some_and(|session| {
            session.id() == call_id
                && session
                    .participant(sender_id)
                    .is_some_and(|p| p.leg != LegState::Left)
        }) || self.pending_invite.as_ref().is_some_and(|invite| {
            invite.call_id == call_id && invite.members.iter().any(|m| m == sender_id)
        }) || self.waiting_invite.as_ref().is_some_and(|invite| {
            invite.call_id == call_id && invite.members.iter().any(|m| m == sender_id)
        });
        if !on_roster {
            return false;
        }
        let pins = self.pinned_authorship.entry(call_id).or_default();
        if let Some(existing) = pins.get(sender_id) {
            *existing == key
        } else {
            pins.insert(sender_id.to_string(), key);
            true
        }
    }

    /// Pipeline authorship configuration for the live call:
    /// our ephemeral signer, pinned keys for current
    /// non-left roster peers only, and `require` once every
    /// participant who has actually joined (connecting /
    /// connected) is pinned — an invitee who never joins
    /// must not keep the membership-only window open for
    /// the whole call, and a late joiner's media is refused
    /// until their announcement pins. Before that, pinned
    /// authors are still signature-checked. `None` without
    /// a local keypair for the live session.
    #[must_use]
    pub fn authorship_config(&self) -> Option<aether_media::SframeAuthorshipConfig> {
        let authorship = self.authorship.as_ref()?;
        let session = self.session.as_ref()?;
        if session.id() != authorship.call_id {
            return None;
        }
        let pins = self.pinned_authorship.get(&authorship.call_id);
        let verifiers: Vec<(String, [u8; 32])> = session
            .remote_peers()
            .iter()
            .filter_map(|peer| {
                pins.and_then(|pins| pins.get(&peer.peer_id))
                    .map(|key| (peer.peer_id.clone(), *key))
            })
            .collect();
        // slice6: detached participants are not joined
        // (joined_peer_ids) — an unpinned detached peer
        // must not keep the membership-only window open.
        let require = session
            .joined_peer_ids()
            .iter()
            .all(|peer_id| pins.is_some_and(|pins| pins.contains_key(peer_id)));
        Some(aether_media::SframeAuthorshipConfig {
            signer_secret: Some(authorship.secret.clone()),
            verifiers,
            require,
        })
    }

    /// Authorship status snapshot for the call screen:
    /// whether our ephemeral signer is armed for the live
    /// session, how many *joined* (connecting / connected)
    /// remote participants have a pinned authorship key out
    /// of how many joined, and whether pinned authorship is
    /// required of every author. Mirrors
    /// [`Self::authorship_config`]'s accounting exactly, so
    /// the UI can never claim more than the pipeline
    /// enforces. `None` outside a live session (a ringing
    /// invite has no signer yet and shows nothing).
    #[must_use]
    pub fn authorship_status(&self) -> Option<AuthorshipStatus> {
        let session = self.session.as_ref()?;
        let signing = self
            .authorship
            .as_ref()
            .is_some_and(|authorship| authorship.call_id == session.id());
        let pins = self.pinned_authorship.get(&session.id());
        let joined: Vec<String> = session.joined_peer_ids(); // slice6: excludes detached
        let pinned = joined
            .iter()
            .filter(|peer_id| pins.is_some_and(|pins| pins.contains_key(peer_id.as_str())))
            .count();
        Some(AuthorshipStatus {
            signing,
            pinned,
            joined: joined.len(),
            require: signing && pinned == joined.len(),
        })
    }

    /// Install a host-distributed `SFrame` secret. Accepted
    /// only from the host of the live session or the
    /// pending/waiting invite for exactly this call, at an
    /// epoch newer than the one held (same-epoch repeat is
    /// a harmless no-op `true`, so a re-sent frame cannot
    /// reset counters). Anyone else — including a roster
    /// member trying to rekey the call — is refused.
    pub fn install_media_key(
        &mut self,
        sender_id: &str,
        call_id: Uuid,
        epoch: u32,
        secret: zeroize::Zeroizing<[u8; 32]>,
    ) -> bool {
        let host_matches = self
            .session
            .as_ref()
            .is_some_and(|s| s.id() == call_id && s.host_id() == sender_id)
            || self
                .pending_invite
                .as_ref()
                .is_some_and(|i| i.call_id == call_id && i.host_id == sender_id)
            || self
                .waiting_invite
                .as_ref()
                .is_some_and(|i| i.call_id == call_id && i.host_id == sender_id);
        if !host_matches || epoch == 0 {
            return false;
        }
        if let Some(held) = self.media_keys.get(&call_id) {
            if epoch < held.epoch {
                return false;
            }
            if epoch == held.epoch {
                return held.secret == secret;
            }
        }
        self.media_keys.insert(
            call_id,
            MediaKeyState {
                call_id,
                epoch,
                secret,
            },
        );
        // slice6-falsify-fix (P0-4): a newer epoch than the
        // one held at removal completes the queued
        // rotation; the pre-removal epoch arriving late
        // (epoch_at_queue, or epoch 1 when no key was held
        // at queue time) never clears it.
        if self.epoch_rotation_pending.as_ref().is_some_and(|pending| {
            pending.call_id == call_id && epoch > pending.epoch_at_queue.max(1)
        }) {
            self.epoch_rotation_pending = None;
        }
        true
    }

    /// Host-only epoch rotation on roster change (join /
    /// leave / decline — a decliner held the old secret).
    /// Returns the new distribution frame and the
    /// recipients to send it to; `None` when we are not
    /// the host, no call/key is live, or the RNG fails
    /// (the old epoch then stays in force rather than
    /// sealing under a weak secret, and the caller queues
    /// the rotation — see `queue_epoch_rotation`).
    ///
    /// slice6-falsify-fix (P0-4): recipients are joined,
    /// non-detached participants only
    /// (`epoch_recipient_peer_ids` — stepped-away members
    /// included, invited/ringing/failed/detached/left
    /// excluded). The old `remote_peers` set handed every
    /// new secret to people who had never joined or had
    /// detached, so rotation excluded nobody.
    #[cfg(test)]
    pub fn rotate_media_key(&mut self, local_id: &str) -> Option<(GroupCallFrame, Vec<String>)> {
        self.rotate_media_key_for_removal(local_id, None)
    }

    /// `rotate_media_key` for a named removal:
    /// records the removal as rotation-satisfied on this
    /// host (so a moderator retry re-sends the current
    /// epoch instead of rotating again) and clears any
    /// queued rotation for the call.
    pub fn rotate_media_key_for_removal(
        &mut self,
        local_id: &str,
        removed_peer: Option<&str>,
    ) -> Option<(GroupCallFrame, Vec<String>)> {
        let session = self.session.as_ref()?;
        if session.host_id() != local_id {
            return None;
        }
        let held = self.media_keys.get(&session.id())?;
        let mut secret = zeroize::Zeroizing::new([0_u8; 32]);
        {
            use rand::{TryRng, rngs::SysRng};
            SysRng.try_fill_bytes(&mut *secret).ok()?;
        }
        let epoch = held.epoch.checked_add(1)?;
        let call_id = held.call_id;
        let recipients: Vec<String> = session.epoch_recipient_peer_ids();
        self.media_keys.insert(
            call_id,
            MediaKeyState {
                call_id,
                epoch,
                secret,
            },
        );
        if let Some(removed) = removed_peer {
            self.epoch_rotations_satisfied.insert(removed.to_string());
        }
        if self
            .epoch_rotation_pending
            .as_ref()
            .is_some_and(|pending| pending.call_id == call_id)
        {
            self.epoch_rotation_pending = None;
        }
        self.media_key_frame().map(|frame| (frame, recipients))
    }

    // slice6-falsify-fix (P0-4): queue an epoch rotation
    /// that could not complete now. A non-host can never
    /// rotate (`install_media_key` is host-only by design:
    /// the host signs the roster, so only the host rekeys
    /// it), so a moderator kick with the host offline is
    /// queued + surfaced, never claimed as cryptographic
    /// exclusion. Merging keeps the earliest observed
    /// epoch, so a second removal cannot let an
    /// intermediate epoch clear the first one's queue.
    pub fn queue_epoch_rotation(
        &mut self,
        removed_peer: Option<&str>,
        retry_order: Option<ModerationOrder>,
        now_millis: u64,
    ) {
        let Some(session) = self.session.as_ref() else {
            return;
        };
        if session.is_ended() {
            return;
        }
        let call_id = session.id();
        let epoch_at_queue = self.media_keys.get(&call_id).map_or(0, |held| held.epoch);
        match &mut self.epoch_rotation_pending {
            Some(pending) if pending.call_id == call_id => {
                pending.epoch_at_queue = pending.epoch_at_queue.min(epoch_at_queue);
                if pending.removed_peer.is_none() {
                    pending.removed_peer = removed_peer.map(str::to_string);
                }
                if pending.retry_order.is_none() {
                    pending.retry_order = retry_order;
                }
            }
            _ => {
                self.epoch_rotation_pending = Some(PendingEpochRotation {
                    call_id,
                    removed_peer: removed_peer.map(str::to_string),
                    epoch_at_queue,
                    retry_order,
                    last_retry_millis: now_millis,
                });
            }
        }
    }

    /// Whether an epoch rotation is queued incomplete:
    /// a removed participant may still hold the current
    /// secret and exclusion must not be claimed.
    #[must_use]
    pub fn epoch_rotation_pending(&self) -> bool {
        self.epoch_rotation_pending.as_ref().is_some_and(|pending| {
            self.session
                .as_ref()
                .is_some_and(|session| session.id() == pending.call_id && !session.is_ended())
        })
    }

    /// Claim one due retry of the queued rotation (poll
    /// tick). Host rotates locally; a non-host moderator
    /// re-sends the authorized kick order to the host; a
    /// non-moderator has no authorized retry and the
    /// queue stays surfaced until the host's epoch lands.
    pub fn claim_epoch_rotation_retry(
        &mut self,
        local_id: &str,
        now_millis: u64,
    ) -> Option<EpochRotationRetry> {
        if !self.epoch_rotation_pending() {
            return None;
        }
        let session = self.session.as_ref()?;
        let host_id = session.host_id().to_string();
        let local_is_moderator = session.local_is_moderator();
        let pending = self.epoch_rotation_pending.as_mut()?;
        if now_millis
            < pending
                .last_retry_millis
                .saturating_add(EPOCH_ROTATION_RETRY_INTERVAL_MILLIS)
        {
            return None;
        }
        let retry = if host_id == local_id {
            EpochRotationRetry::RotateLocal {
                removed_peer: pending.removed_peer.clone(),
            }
        } else if local_is_moderator {
            EpochRotationRetry::ResendToHost {
                host_id,
                call_id: pending.call_id,
                order: pending.retry_order.clone()?,
            }
        } else {
            return None;
        };
        pending.last_retry_millis = now_millis;
        Some(retry)
    }

    // slice6-falsify-fix (P0-4): host side of a moderator's
    /// rotation retry — the authorized kick order for a
    /// target already `Left` on our roster. The core
    /// refuses to re-apply a kick to a left target, so the
    /// app routes it here instead: if this removal's
    /// rotation already completed, re-send the current
    /// epoch to the requester only (they missed the
    /// distribution; no new rotation, no churn); otherwise
    /// rotate now and distribute to the epoch recipients.
    /// `None` unless we are the host, the requester is a
    /// joined moderator, and the target really is `Left`
    /// here — a retry can never rotate a still-joined
    /// participant out or hand them the new secret.
    pub fn epoch_rotation_retry_action(
        &mut self,
        local_id: &str,
        requester: &str,
        removed_peer: &str,
    ) -> Option<(GroupCallFrame, Vec<String>)> {
        let session = self.session.as_ref()?;
        if session.host_id() != local_id
            || !session.is_moderator(requester)
            || !session.is_joined(requester)
            || session
                .participant(removed_peer)
                .is_none_or(|p| p.leg != LegState::Left)
        {
            return None;
        }
        if self.epoch_rotations_satisfied.contains(removed_peer) {
            return self
                .media_key_frame()
                .map(|frame| (frame, vec![requester.to_string()]));
        }
        self.rotate_media_key_for_removal(local_id, Some(removed_peer))
    }

    /// Begin leg-diagnostics records for a group call
    /// (hosting or accept). Settings facts are attached
    /// by the app wiring right after; legs are noted as
    /// they are created.
    pub fn diag_begin_call(&mut self, call_id: Uuid, video: bool, roster_size: Option<usize>) {
        self.leg_diag
            .begin_call(call_id.as_u128(), video, roster_size);
    }

    /// Attach STUN / TURN / always-relay settings facts
    /// to the leg-diagnostics book (read once per call).
    pub fn diag_set_settings(&mut self, use_stun: bool, turn_configured: bool, always_relay: bool) {
        self.leg_diag.use_stun = use_stun;
        self.leg_diag.turn_configured = turn_configured;
        self.leg_diag.always_relay = always_relay;
    }

    /// Record how many invitees the invite reached (host).
    pub fn diag_note_invite_reached(&mut self, reached: usize) {
        self.leg_diag.invite_reached = Some(reached);
    }

    /// Note a leg episode starting (see
    /// `GroupLegDiagBook::note_leg`).
    pub fn diag_note_leg(
        &mut self,
        peer_id: &str,
        we_offer: bool,
        first_leg: bool,
        now_millis: u64,
    ) {
        self.leg_diag
            .note_leg(peer_id, we_offer, first_leg, now_millis);
    }

    /// Mutate one leg's diagnostics record.
    pub fn diag_with_leg(
        &mut self,
        peer_id: &str,
        now_millis: u64,
        f: impl FnOnce(&mut crate::call_diagnostics_app::GroupLegDiag),
    ) {
        self.leg_diag.with_leg(peer_id, now_millis, f);
    }

    /// Record a leg failure and mirror it into the
    /// session leg state, so roster, tiles and panel can
    /// never disagree about a failed leg.
    pub fn diag_fail_leg(
        &mut self,
        peer_id: &str,
        stage: crate::call_diagnostics_app::LegFailureStage,
        error: Option<String>,
        now_millis: u64,
    ) {
        self.leg_diag.fail_leg(peer_id, stage, error, now_millis);
        if let Some(session) = self.session.as_mut()
            && session.participant(peer_id).is_some_and(|p| {
                matches!(
                    p.leg,
                    LegState::Invited | LegState::Ringing | LegState::Connecting
                )
            })
        {
            // A connected leg keeps its state: the book
            // already refused to reclassify it.

            let _ = session.set_leg(peer_id, LegState::Failed);
        }
    }

    /// Whether join/leave repair should re-offer on the
    /// leg to `peer_id`: we are the offering side, the
    /// leg exists but is unconnected and unanswered, and
    /// the diagnostics record says the outstanding offer
    /// cannot land (peer just joined past it, leg failed,
    /// or no offer ever went out). Connected / left /
    /// answering legs never re-offer.
    #[must_use]
    pub fn leg_needs_reoffer(
        &self,
        peer_id: &str,
        peer_just_joined: bool,
        now_millis: u64,
    ) -> bool {
        if !self.local_peer_id_is_offerer(peer_id) {
            return false;
        }
        let Some(session) = self.session.as_ref() else {
            return false;
        };
        let leg_ok = session.participant(peer_id).is_some_and(|p| {
            matches!(
                p.leg,
                LegState::Invited | LegState::Ringing | LegState::Connecting | LegState::Failed
            )
        });
        leg_ok
            && self
                .leg_connected_flag(peer_id)
                .is_none_or(|flag| !flag.load(std::sync::atomic::Ordering::SeqCst))
            && self
                .leg_diag
                .leg_needs_reoffer(peer_id, peer_just_joined, now_millis)
    }

    /// Glare-free offering rule for a leg: the
    /// lexicographically smaller peer id offers.
    fn local_peer_id_is_offerer(&self, peer_id: &str) -> bool {
        self.session
            .as_ref()
            .is_some_and(|session| session.local_id() < peer_id)
    }

    /// Retire one leg's diagnostics record (peer left).
    pub fn diag_retire_leg(&mut self, peer_id: &str) {
        self.leg_diag.retire_leg(peer_id);
    }

    /// Classify stuck legs past their deadline (offer
    /// never arrived / no answer / ICE never connected)
    /// and mirror them into session leg states. Legs
    /// whose participant already left or connected are
    /// retired / skipped, never failed after the fact.
    /// Returns the peer ids newly failed.
    pub fn diag_expire_legs(&mut self, now_millis: u64) -> Vec<String> {
        // Retire legs that can no longer fail: participant
        // gone/left, or leg slot already repaired away.
        let leg_peers: Vec<String> = self.legs.keys().cloned().collect();
        if let Some(session) = self.session.as_ref() {
            for peer in &leg_peers {
                let gone = session
                    .participant(peer)
                    .is_none_or(|p| p.leg == LegState::Left);
                if gone {
                    self.leg_diag.retire_leg(peer);
                }
            }
        }
        let newly = self.leg_diag.expire(now_millis);
        if let Some(session) = self.session.as_mut() {
            for peer in &newly {
                if session.participant(peer).is_some_and(|p| {
                    matches!(
                        p.leg,
                        LegState::Invited | LegState::Ringing | LegState::Connecting
                    )
                }) {
                    let _ = session.set_leg(peer, LegState::Failed);
                }
            }
        }
        newly
    }

    /// Panel state for leg diagnostics: (stage code,
    /// localised summary), both empty when no leg failed.
    #[must_use]
    pub fn leg_diag_panel(
        &self,
        bn: bool,
        name_of: impl Fn(&str) -> String,
    ) -> (&'static str, String) {
        (
            self.leg_diag.first_failure_code(),
            self.leg_diag.summary_text(bn, name_of),
        )
    }

    /// Copyable anonymised leg-diagnostics report, when a
    /// leg failed.
    #[must_use]
    pub fn leg_diag_report(&self, bn: bool) -> Option<String> {
        self.leg_diag.report_text(bn)
    }

    /// Sync leg slots to the current tree neighbours
    /// (join / leave repair): retained neighbours keep
    /// their leg (and its peer connection), new neighbours
    /// get a fresh slot, departed / reparented-away peers
    /// lose theirs. Returns `(added, removed)` peer ids so
    /// the app creates / closes exactly those legs.
    pub fn sync_legs_to_tree(&mut self) -> (Vec<String>, Vec<String>) {
        let neighbors = self.tree_neighbors();
        let removed: Vec<String> = self
            .legs
            .keys()
            .filter(|peer| !neighbors.contains(peer))
            .cloned()
            .collect();
        for peer in &removed {
            if let Some(leg) = self.legs.remove(peer)
                && let Some(pc) = leg.pc
            {
                self.retired_leg_pcs.push((peer.clone(), pc));
            }
            self.leg_health.remove(peer);
            self.leg_counters.remove(peer);
            // Tree repair moved this leg away: it ended
            // without failing, so its diagnostics record
            // must never expire into a false failure.
            self.leg_diag.retire_leg(peer);
        }
        let mut added = Vec::new();
        for neighbor in &neighbors {
            if !self.legs.contains_key(neighbor) {
                self.legs.insert(neighbor.clone(), GroupLeg::new());
                added.push(neighbor.clone());
            }
        }
        (added, removed)
    }

    /// Drain peer connections tree repair retired, for
    /// `reconcile_legs` to close after replacements exist.
    pub fn take_retired_leg_pcs(&mut self) -> Vec<(String, Arc<dyn PeerConnection>)> {
        std::mem::take(&mut self.retired_leg_pcs)
    }

    /// End the call: drop every leg and the session.
    /// Returns the roster peer ids to send Leave to (the
    /// whole roster, not only tree neighbours — everyone
    /// must hear we left, or their tree keeps a dead node).
    pub fn end(&mut self) -> Vec<String> {
        // slice6-falsify-fix: rotation queue/satisfied set
        // are call-scoped and never leak into the next call.
        self.epoch_rotation_pending = None;
        self.epoch_rotations_satisfied.clear();
        // Leave goes to devices, not identities: each
        // identity's joined device, plus (host side) every
        // still-ringing device so no forked tablet keeps
        // ringing after the call ends. Identities with no
        // fork entry resolve to their primary.
        let peers: Vec<String> = match (&self.session, &self.group_fork) {
            (Some(session), Some(book)) if book.call_id() == session.id() => {
                let mut targets = book.cancel_targets();
                for peer in session.remote_peers() {
                    let resolved = book.resolve(&peer.peer_id);
                    if !targets.contains(&resolved) {
                        targets.push(resolved);
                    }
                }
                targets
            }
            _ => self.session.as_ref().map_or_else(Vec::new, |session| {
                session
                    .remote_peers()
                    .iter()
                    .map(|p| p.peer_id.clone())
                    .collect()
            }),
        };
        self.group_fork = None;
        if let Some(session) = self.session.as_mut() {
            session.end();
            self.media_keys.remove(&session.id());
            self.pinned_authorship.remove(&session.id());
        }
        self.session = None;
        self.legs.clear();
        self.retired_leg_pcs.clear();
        if let Some(pending) = self.pending_invite.take() {
            self.pinned_authorship.remove(&pending.call_id);
            self.media_keys.remove(&pending.call_id);
        }
        if let Some(authorship) = self.authorship.take() {
            self.pinned_authorship.remove(&authorship.call_id);
            self.media_keys.remove(&authorship.call_id);
        }
        self.reset_budget_state();
        // Leg diagnostics survive the call (post-call
        // panel); unfailed legs retire so none can expire
        // into a failure after a normal hangup.
        self.leg_diag.retire_all();
        // The waiting invite survives ending the live call:
        // it promotes to ringing next (or was taken out by
        // the accept-waiting path before this ran).
        peers
    }

    /// Roster lines for the call screen: tile order from the
    /// core (active speaker first), `name · state` per line,
    /// local participant first. `name_of` resolves display
    /// names; unknown peers show a short id.
    pub fn roster_text(
        &mut self,
        now_millis: u64,
        bn: bool,
        name_of: impl Fn(&str) -> String,
    ) -> String {
        // slice6 R2: localised
        let Some(session) = self.session.as_mut() else {
            return String::new();
        };
        let active = session.active_speaker(now_millis);
        let local_id = session.local_id().to_string();
        let local_presence = session
            .participant(&local_id)
            .map_or(ParticipantPresence::Active, |p| p.presence);
        // slice6 R2: every roster annotation localises —
        // no English fragments leak into the BN roster.
        let label = |en: &'static str, bn_text: &'static str| if bn { bn_text } else { en };
        let mut lines = vec![format!(
            "{} ({}){}{}{}",
            name_of(&local_id),
            label("you", "আপনি"),
            if active.as_deref() == Some(local_id.as_str()) {
                label(" · speaking", " · বলছেন")
            } else {
                ""
            },
            match local_presence {
                ParticipantPresence::SteppedAway => label(" · stepped away", " · সরে গেছেন"),
                ParticipantPresence::Detached => label(" · detached", " · বিচ্ছিন্ন"),
                ParticipantPresence::Active => "",
            },
            if session.is_moderator(&local_id) {
                label(" · moderator", " · মডারেটর")
            } else {
                ""
            }
        )];
        for peer_id in session.tile_order(now_millis) {
            let Some(participant) = session.participant(&peer_id) else {
                continue;
            };
            let state = match participant.leg {
                LegState::Invited => label("invited", "আমন্ত্রিত"),
                LegState::Ringing => label("ringing", "রিং হচ্ছে"),
                LegState::Connecting => label("connecting", "সংযোগ হচ্ছে"),
                LegState::Connected => label("connected", "সংযুক্ত"),
                LegState::Failed => label("failed", "ব্যর্থ"),
                LegState::Left => label("left", "চলে গেছেন"),
            };
            let mut line = format!("{} · {state}", name_of(&peer_id));
            if participant.muted {
                line.push_str(label(" · muted", " · নিঃশব্দ"));
            }
            if !participant.video_on && session.kind() == GroupCallKind::Video {
                line.push_str(label(" · camera off", " · ক্যামেরা বন্ধ"));
            }
            if participant.hand_raised {
                line.push_str(label(" · hand raised", " · হাত তুলেছেন"));
            }
            if participant.recording {
                line.push_str(label(" · recording", " · রেকর্ড হচ্ছে"));
            }
            // slice6: presence / pin / moderator / transport
            // annotations (roster honesty; localised labels
            // ride the tile/snapshot fields for slice7 UI).
            match participant.presence {
                ParticipantPresence::SteppedAway => {
                    line.push_str(label(" · stepped away", " · সরে গেছেন"));
                }
                ParticipantPresence::Detached => line.push_str(label(" · detached", " · বিচ্ছিন্ন")),
                ParticipantPresence::Active => {}
            }
            if participant.pinned {
                line.push_str(label(" · pinned", " · পিন করা"));
            }
            if session.is_moderator(&peer_id) {
                line.push_str(label(" · moderator", " · মডারেটর"));
            }
            if participant.transport == TransportState::Reconnecting {
                line.push_str(label(" · reconnecting", " · আবার সংযোগ হচ্ছে…"));
            }
            if active.as_deref() == Some(peer_id.as_str()) {
                line.push_str(label(" · speaking", " · বলছেন"));
            }
            lines.push(line);
        }
        lines.join("\n")
    }

    /// Mesh fan-out budget status for the call screen:
    /// what rung the shared uplink can carry to everyone,
    /// naming the mesh tax when fan-out is what reduced it.
    /// `uplink_bps: None` until a stats tick measures it.
    /// Empty when no call is live or nobody else is in it.
    #[must_use]
    pub fn uplink_status_text(&self, uplink_bps: Option<u64>) -> String {
        if let Some(budget) = &self.last_budget {
            return budget.status_line();
        }
        self.session.as_ref().map_or_else(String::new, |session| {
            session.fanout_budget(uplink_bps).status_line()
        })
    }

    /// Record one leg's cumulative stats snapshot: loss
    /// permille from the counter delta since the previous
    /// snapshot of the same leg (counters that went
    /// backwards — a restarted transport — yield unknown
    /// loss, never a wrapped figure), RTT as reported.
    pub fn record_leg_snapshot(&mut self, peer_id: &str, snapshot: CounterSnapshot) {
        let loss = self.leg_counters.get(peer_id).and_then(|previous| {
            match (
                snapshot.packets_sent.checked_sub(previous.packets_sent),
                snapshot.packets_lost.checked_sub(previous.packets_lost),
            ) {
                (Some(sent), Some(lost)) => aether_media::loss_permille(sent, lost),
                _ => None,
            }
        });
        self.leg_counters.insert(peer_id.to_string(), snapshot);
        self.leg_health.insert(
            peer_id.to_string(),
            LegHealth {
                packet_loss_permille: loss,
                round_trip_ms: snapshot.round_trip_ms,
            },
        );
    }

    /// One budget tick: live leg demands stamped with the
    /// measured health, through the smoothing/hysteresis
    /// controller. `uplink_bps` is the transport-reported
    /// total-uplink estimate (`None` = unreported; the
    /// controller keeps its smoothed estimate, or the
    /// conservative assumption before any measurement).
    /// `None` when no group call is live.
    pub fn budget_tick(&mut self, uplink_bps: Option<u64>, now_millis: u64) -> Option<MeshBudget> {
        let session = self.session.as_ref()?;
        if session.is_ended() {
            return None;
        }
        let mut demands = session.leg_demands();
        for demand in &mut demands {
            if let Some(health) = self.leg_health.get(&demand.peer_id) {
                demand.apply_health(*health);
            }
        }
        let budget = self
            .budget_controller
            .update(uplink_bps, &demands, now_millis);
        self.last_budget = Some(budget.clone());
        Some(budget)
    }

    /// Per-copy encode budget cap for the adaptive
    /// controller (`user_max_bitrate_bps`): total uplink
    /// divided by fan-out, audio reserved per leg, weak
    /// legs shed instead of dragging the rung. Ticks the
    /// budget controller, so the cap carries the smoothing
    /// plus hysteresis. `None` when no group call is live
    /// (1:1 keeps full budget).
    pub fn per_copy_budget_cap_bps(
        &mut self,
        uplink_bps: Option<u64>,
        now_millis: u64,
    ) -> Option<u64> {
        self.budget_tick(uplink_bps, now_millis)
            .map(|budget| budget.per_copy_budget_bps)
            .filter(|cap| *cap > 0)
    }

    /// Weak legs and their frame-shed fractions from the
    /// latest budget decision (empty when healthy / no
    /// decision yet). The pipeline applies these per leg.
    #[must_use]
    pub fn weak_leg_drops(&self) -> Vec<(String, u16)> {
        self.last_budget
            .as_ref()
            .map_or_else(Vec::new, |budget| budget.weak_legs.clone())
    }

    /// Claim the per-leg health poll slot: `true` at most
    /// once per 2 s while a group call is live, so the
    /// node tick can spawn one stats sweep without
    /// overlapping sweeps piling up.
    pub fn claim_health_poll(&mut self, now_millis: u64) -> bool {
        if !self.is_active()
            || (self.last_health_poll_millis != 0
                && now_millis.saturating_sub(self.last_health_poll_millis) < 2_000)
        {
            return false;
        }
        self.last_health_poll_millis = now_millis;
        true
    }

    /// Dynamic-capacity line for the live call (empty when
    /// no call is live): current headcount, no fixed limit,
    /// quality adapting to device and network (Jami-style).
    #[must_use]
    pub fn capacity_notice(&self, bn: bool) -> String {
        self.session.as_ref().map_or_else(String::new, |session| {
            let people = session.participant_count();
            if bn {
                format!(
                    "এই মেশ কলে {people} জন · কোনো নির্দিষ্ট সীমা নেই — ডিভাইস ও নেটওয়ার্ক অনুযায়ী মান মানিয়ে নেয়"
                )
            } else {
                format!(
                    "{people} people in this mesh call · no fixed limit — quality adapts to device and network"
                )
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|s| (*s).to_string()).collect()
    }

    /// Real Ed25519 public key for a seed byte: pinning
    /// refuses weak/invalid points, so fixtures must be
    /// genuine keys, not repeated-byte patterns (most of
    /// those are not on the curve at all).
    fn authorship_key(seed: u8) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    }

    // slice6-falsify-fix (P0-4): rotated epoch secret goes
    // only to joined, non-detached participants — never
    // invited/ringing/failed/detached/left — while a
    // stepped-away member (still in the call) receives it.
    #[test]
    fn slice6_falsify_fix_rotate_recipients_joined_non_detached() {
        let call_id = Uuid::now_v7();
        let mut host = GroupCallManager::new();
        host.start_hosting(
            call_id,
            GroupCallKind::Audio,
            "me",
            &members(&[
                "alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi",
            ]),
            1_000,
        )
        .unwrap();
        {
            let session = host.session_mut().unwrap();
            session.set_leg("alice", LegState::Connected).unwrap();
            session.set_leg("bob", LegState::Connecting).unwrap();
            // carol stays Invited.
            session.set_leg("dave", LegState::Failed).unwrap();
            session.set_leg("erin", LegState::Connected).unwrap();
            session.set_leg("frank", LegState::Ringing).unwrap();
            session.set_leg("grace", LegState::Connected).unwrap();
            session.set_leg("heidi", LegState::Connected).unwrap();
        }
        // Presence via authenticated signals: bob stepped
        // away (recipient), erin detached (not), grace left.
        for (peer, presence) in [
            ("bob", ParticipantPresence::SteppedAway),
            ("erin", ParticipantPresence::Detached),
        ] {
            host.apply_signal(peer, &GroupCallSignal::Presence { presence }, 1_100)
                .unwrap();
        }
        host.apply_signal("grace", &GroupCallSignal::Leave, 1_100)
            .unwrap();
        let (frame, recipients) = host.rotate_media_key("me").unwrap();
        assert_eq!(
            recipients,
            members(&["alice", "bob", "heidi"]),
            "stepped-away bob included; invited/failed/detached/ringing/left excluded"
        );
        assert!(matches!(frame, GroupCallFrame::MediaKey { epoch: 2, .. }));
        // Non-host rotation is refused outright.
        assert!(host.rotate_media_key("alice").is_none());
    }

    // slice6-falsify-fix (P0-4): non-host moderator kick
    // with the host offline queues + surfaces the epoch
    // rotation and claims no exclusion; the retry reaches
    // the host, which rotates (or re-sends the current
    // epoch), and only the newer epoch clears the queue.
    #[test]
    #[expect(clippy::too_many_lines)] // one cohesive scenario; splitting hurts locality
    fn slice6_falsify_fix_non_host_kick_host_offline_queues_rotation() {
        let call_id = Uuid::now_v7();
        // "me" is a non-host moderator; alice is the target.
        let mut me = GroupCallManager::new();
        me.note_invite(PendingGroupInvite {
            host_id: "host".into(),
            group_id: None,
            call_id,
            call_kind: GroupCallKind::Audio,
            members: members(&["host", "me", "alice", "bob"]),
            moderators: members(&["host", "me"]),
            received_millis: 1_000,
            pinned_devices: Vec::new(),
        })
        .unwrap();
        me.accept_invite("me", 1_100).unwrap();
        assert!(me.install_media_key("host", call_id, 1, zeroize::Zeroizing::new([7_u8; 32])));
        {
            let session = me.session_mut().unwrap();
            session.set_leg("host", LegState::Connected).unwrap();
            session.set_leg("alice", LegState::Connected).unwrap();
            session.set_leg("bob", LegState::Connected).unwrap();
        }
        let order = ModerationOrder::Kick {
            target: "alice".into(),
        };
        let event = me
            .apply_signal(
                "me",
                &GroupCallSignal::Moderation {
                    order: order.clone(),
                },
                2_000,
            )
            .unwrap();
        assert_eq!(
            event,
            Some(GroupCallEvent::PeerLeft {
                peer_id: "alice".into()
            })
        );
        // Host offline: we cannot rotate, epoch stays 1,
        // alice may still hold it — queue + surface, and
        // the text must not claim exclusion.
        assert!(me.rotate_media_key("me").is_none());
        me.queue_epoch_rotation(Some("alice"), Some(order.clone()), 2_000);
        assert!(me.epoch_rotation_pending());
        assert_eq!(me.media_key().unwrap().1, 1);
        let line = epoch_rotation_pending_text(false, me.epoch_rotation_pending());
        assert!(line.contains("not complete yet"), "{line}");
        assert!(epoch_rotation_pending_text(true, true).contains("সম্পূর্ণ হয়নি"));
        assert_eq!(epoch_rotation_pending_text(false, false), "");
        // Retry is throttled, then addressed to the host
        // with the authorized order.
        assert!(me.claim_epoch_rotation_retry("me", 2_001).is_none());
        assert_eq!(
            me.claim_epoch_rotation_retry("me", 2_000 + EPOCH_ROTATION_RETRY_INTERVAL_MILLIS),
            Some(EpochRotationRetry::ResendToHost {
                host_id: "host".into(),
                call_id,
                order: order.clone(),
            })
        );
        // The pre-removal epoch arriving late never clears
        // the queue.
        assert!(me.install_media_key("host", call_id, 1, zeroize::Zeroizing::new([7_u8; 32])));
        assert!(me.epoch_rotation_pending());

        // Host comes back: it applies the kick, rotates to
        // epoch 2 for joined non-detached recipients only
        // (alice excluded), and a moderator retry after
        // that re-sends epoch 2 without rotating again.
        let mut host = GroupCallManager::new();
        host.start_hosting_with_moderators(
            call_id,
            GroupCallKind::Audio,
            "host",
            &members(&["me", "alice", "bob"]),
            &members(&["host", "me"]),
            1_000,
        )
        .unwrap();
        {
            let session = host.session_mut().unwrap();
            session.set_leg("me", LegState::Connected).unwrap();
            session.set_leg("alice", LegState::Connected).unwrap();
            session.set_leg("bob", LegState::Connected).unwrap();
        }
        host.apply_signal(
            "me",
            &GroupCallSignal::Moderation {
                order: order.clone(),
            },
            20_000,
        )
        .unwrap();
        let (frame, recipients) = host
            .rotate_media_key_for_removal("host", Some("alice"))
            .unwrap();
        assert_eq!(recipients, members(&["bob", "me"]));
        assert!(matches!(frame, GroupCallFrame::MediaKey { epoch: 2, .. }));
        let (resent, resent_to) = host
            .epoch_rotation_retry_action("host", "me", "alice")
            .unwrap();
        assert_eq!(resent_to, members(&["me"]));
        assert!(matches!(resent, GroupCallFrame::MediaKey { epoch: 2, .. }));
        assert_eq!(
            host.media_key().unwrap().1,
            2,
            "retry must not churn the epoch"
        );
        // A retry naming a still-joined peer, or from a
        // non-moderator, is refused.
        assert!(
            host.epoch_rotation_retry_action("host", "me", "bob")
                .is_none()
        );
        assert!(
            host.epoch_rotation_retry_action("host", "bob", "alice")
                .is_none()
        );

        // Newer epoch installs on our side: queue clears,
        // exclusion is now effective.
        assert!(me.install_media_key("host", call_id, 2, zeroize::Zeroizing::new([9_u8; 32])));
        assert!(!me.epoch_rotation_pending());
        // Ending the call clears any queue for the next call.
        me.queue_epoch_rotation(Some("bob"), None, 30_000);
        assert!(me.epoch_rotation_pending());
        me.end();
        assert!(!me.epoch_rotation_pending());
    }

    #[test]
    fn plan_invite_has_no_people_limit() {
        let ok = GroupCallManager::plan_invite(
            "me",
            &members(&["me", "a", "b", "c"]),
            GroupCallKind::Video,
        )
        .unwrap();
        assert_eq!(ok, members(&["a", "b", "c"]));
        // Large rosters invite fine on video and audio alike;
        // capacity adapts dynamically, nobody is turned away
        // by a fixed cap.
        let big: Vec<String> = std::iter::once("me".to_string())
            .chain((0..60).map(|i| format!("peer{i}")))
            .collect();
        for kind in [GroupCallKind::Video, GroupCallKind::Audio] {
            let invitees = GroupCallManager::plan_invite("me", &big, kind).unwrap();
            assert_eq!(invitees.len(), 60);
        }
        // Empty / self-only roster is an error, not a call.
        assert!(
            GroupCallManager::plan_invite("me", &members(&["me"]), GroupCallKind::Audio).is_err()
        );
    }

    #[test]
    fn budget_cap_divides_uplink_and_health_feeds_weak_legs() {
        let mut manager = GroupCallManager::new();
        // No group call: no cap, 1:1 keeps the full budget.
        assert_eq!(manager.per_copy_budget_cap_bps(Some(8_000_000), 0), None);
        manager
            .start_hosting(
                Uuid::now_v7(),
                GroupCallKind::Video,
                "me",
                &members(&["alice", "bob", "carol"]),
                1_000,
            )
            .unwrap();
        // The budget divides over the copies we actually
        // upload: our relay-tree neighbours (1..=3 of the
        // roster, seeded by call id), so the per-copy cap
        // is a share of the headroomed uplink, never the
        // whole thing per copy.
        let copies = manager.leg_peers().len();
        assert!((1..=3).contains(&copies), "copies {copies}");
        let cap = manager
            .per_copy_budget_cap_bps(Some(8_000_000), 1_000)
            .unwrap();
        assert!(
            cap < 8_000_000 / u64::try_from(copies).unwrap(),
            "cap {cap} copies {copies}"
        );
        assert!(cap > 1_000_000, "cap {cap}");
        assert_eq!(manager.weak_leg_drops().len(), 0);
        // Health feed: a direct leg loses 25% between
        // snapshots. (Only tree neighbours have legs, so
        // pick one instead of assuming a roster member is
        // a direct leg.)
        let weak = manager.leg_peers()[0].clone();
        let snap = |sent: u64, lost: u64, rtt: u32| CounterSnapshot {
            taken_at_ms: 0,
            bytes_sent: sent * 100,
            packets_sent: sent,
            packets_lost: lost,
            round_trip_ms: Some(rtt),
            jitter_ms: None,
            available_outgoing_bps: None,
        };
        manager.record_leg_snapshot(&weak, snap(1_000, 0, 80));
        manager.record_leg_snapshot(&weak, snap(2_000, 250, 80));
        if let Some(healthy) = manager.leg_peers().get(1).cloned() {
            manager.record_leg_snapshot(&healthy, snap(1_000, 0, 60));
            manager.record_leg_snapshot(&healthy, snap(2_000, 0, 60));
        }
        let budget = manager.budget_tick(Some(8_000_000), 2_000).unwrap();
        assert_eq!(budget.weak_legs, vec![(weak.clone(), 600)]);
        assert_eq!(manager.weak_leg_drops(), budget.weak_legs);
        // Status line comes from the live decision now.
        assert!(manager.uplink_status_text(None).contains("Sending"));
        // Counter reset (transport restart): loss unknown,
        // the leg stops being weak instead of wrapping.
        manager.record_leg_snapshot(&weak, snap(10, 0, 80));
        let budget = manager.budget_tick(Some(8_000_000), 3_000).unwrap();
        assert_eq!(budget.weak_legs.len(), 0);
        // Health poll claims throttle to one sweep per 2 s.
        assert!(manager.claim_health_poll(10_000));
        assert!(!manager.claim_health_poll(11_000));
        assert!(manager.claim_health_poll(12_000));
        // End clears budget + health for the next call.
        manager.end();
        assert_eq!(
            manager.per_copy_budget_cap_bps(Some(8_000_000), 13_000),
            None
        );
        assert_eq!(manager.weak_leg_drops().len(), 0);
    }

    #[test]
    fn authorship_keys_pin_first_wins_and_require_for_joined_peers() {
        let call_id = Uuid::now_v7();
        let mut host = GroupCallManager::new();
        host.start_hosting(
            call_id,
            GroupCallKind::Audio,
            "me",
            &members(&["alice", "bob"]),
            1_000,
        )
        .unwrap();
        // Local ephemeral keypair exists and announces.
        let frame = host.authorship_frame().unwrap();
        assert_eq!(frame.call_id(), call_id);
        // Nobody pinned or joined yet: signer armed, and
        // require already on — a joiner's media is refused
        // until their announcement pins, so an invitee who
        // never joins cannot hold the window open.
        let config = host.authorship_config().unwrap();
        assert!(config.signer_secret.is_some());
        assert_eq!(config.verifiers.len(), 0);
        assert!(config.require);
        // Pin alice; same key again ok, conflicting re-pin
        // and non-roster / self pins refused.
        assert!(host.pin_authorship_key("alice", call_id, authorship_key(3), "me"));
        assert!(host.pin_authorship_key("alice", call_id, authorship_key(3), "me"));
        assert!(!host.pin_authorship_key("alice", call_id, authorship_key(4), "me"));
        assert!(!host.pin_authorship_key("mallory", call_id, authorship_key(5), "me"));
        assert!(!host.pin_authorship_key("me", call_id, authorship_key(6), "me"));
        assert!(!host.pin_authorship_key("bob", Uuid::now_v7(), authorship_key(7), "me"));
        // Bob unpinned but only invited: require stays on,
        // alice enforced; a weak key never pins.
        assert!(!host.pin_authorship_key("bob", call_id, [0_u8; 32], "me"));
        let config = host.authorship_config().unwrap();
        assert_eq!(
            config.verifiers,
            vec![("alice".to_string(), authorship_key(3))]
        );
        assert!(config.require);
        // Whole roster pinned: require on.
        assert!(host.pin_authorship_key("bob", call_id, authorship_key(8), "me"));
        let config = host.authorship_config().unwrap();
        assert_eq!(config.verifiers.len(), 2);
        assert!(config.require);
        // End clears keypair + pins.
        host.end();
        assert!(host.authorship_frame().is_none());
        assert!(host.authorship_config().is_none());
    }

    #[test]
    fn authorship_status_counts_joined_pins_and_text_stays_honest() {
        // No live session: no status, no line.
        let idle = GroupCallManager::new();
        assert_eq!(idle.authorship_status(), None);
        assert_eq!(authorship_status_text(false, None, 0), "");
        assert_eq!(authorship_status_text(true, None, 9), "");

        let call_id = Uuid::now_v7();
        let mut host = GroupCallManager::new();
        host.start_hosting(
            call_id,
            GroupCallKind::Audio,
            "me",
            &members(&["alice", "bob"]),
            1_000,
        )
        .unwrap();
        // Hosting arms the signer; nobody joined yet.
        let status = host.authorship_status().unwrap();
        assert!(status.signing);
        assert_eq!((status.pinned, status.joined), (0, 0));
        assert!(authorship_status_text(false, Some(status), 0).contains("signing on"));
        assert!(authorship_status_text(true, Some(status), 0).contains("স্বাক্ষর চালু"));

        // Alice joins pinned, bob joins unpinned: partial,
        // and the line must name the membership-only window
        // instead of claiming verified authorship.
        assert!(host.pin_authorship_key("alice", call_id, authorship_key(3), "me"));
        host.session_mut()
            .unwrap()
            .set_leg("alice", LegState::Connected)
            .unwrap();
        host.session_mut()
            .unwrap()
            .set_leg("bob", LegState::Connecting)
            .unwrap();
        let status = host.authorship_status().unwrap();
        assert_eq!((status.pinned, status.joined), (1, 2));
        assert!(!status.require);
        let line = authorship_status_text(false, Some(status), 42);
        assert!(line.contains("partial"), "{line}");
        assert!(line.contains("1/2"), "{line}");
        assert!(line.contains("membership-checked only"), "{line}");
        assert!(line.contains("42 packets signature-verified"), "{line}");
        assert!(authorship_status_text(true, Some(status), 0).contains("আংশিক"));

        // Bob pins: every joined author enforced.
        assert!(host.pin_authorship_key("bob", call_id, authorship_key(8), "me"));
        let status = host.authorship_status().unwrap();
        assert_eq!((status.pinned, status.joined), (2, 2));
        assert!(status.require);
        let line = authorship_status_text(false, Some(status), 0);
        assert!(line.contains("verified"), "{line}");
        assert!(!line.contains("signature-verified"), "{line}");
        assert!(authorship_status_text(true, Some(status), 7).contains("2/2"));

        // Unsigned state is named, never dressed up.
        let unsigned = AuthorshipStatus {
            signing: false,
            pinned: 0,
            joined: 1,
            require: false,
        };
        assert!(authorship_status_text(false, Some(unsigned), 5).contains("not armed"));
        assert!(authorship_status_text(true, Some(unsigned), 5).contains("চালু হয়নি"));
    }

    #[test]
    fn authorship_key_pins_while_invite_rings() {
        let call_id = Uuid::now_v7();
        let mut manager = GroupCallManager::new();
        manager
            .note_invite(PendingGroupInvite {
                host_id: "host".into(),
                group_id: None,
                call_id,
                call_kind: GroupCallKind::Audio,
                members: members(&["host", "me", "alice"]),
                moderators: Vec::new(), // slice6
                received_millis: 1_000,
                pinned_devices: Vec::new(),
            })
            .unwrap();
        // Host + early joiner announcements pin pre-accept;
        // a stranger does not.
        assert!(manager.pin_authorship_key("host", call_id, authorship_key(1), "me"));
        assert!(manager.pin_authorship_key("alice", call_id, authorship_key(2), "me"));
        assert!(!manager.pin_authorship_key("mallory", call_id, authorship_key(3), "me"));
        // Accept keeps the pins and generates our keypair:
        // roster complete, require on from the start.
        manager.accept_invite("me", 2_000).unwrap();
        assert!(manager.authorship_frame().is_some());
        let config = manager.authorship_config().unwrap();
        assert_eq!(config.verifiers.len(), 2);
        assert!(config.require);
    }

    #[test]
    fn joining_device_pinning_survives_refresh_and_accept() {
        // Snapshot pinned at first receipt: alice's phone
        // only. A re-invite refresh carrying a wider
        // snapshot (device linked after the seed was
        // disclosed) must not widen eligibility.
        let call_id = Uuid::now_v7();
        let mut manager = GroupCallManager::new();
        let invite =
            |pinned: Vec<(String, Vec<String>)>, received_millis: u64| PendingGroupInvite {
                host_id: "host".into(),
                group_id: None,
                call_id,
                call_kind: GroupCallKind::Audio,
                members: members(&["host", "me", "alice"]),
                moderators: Vec::new(), // slice6
                received_millis,
                pinned_devices: pinned,
            };
        manager
            .note_invite(invite(
                vec![
                    ("host".into(), vec!["host".into()]),
                    ("alice".into(), vec!["alice".into()]),
                ],
                1_000,
            ))
            .unwrap();
        manager
            .note_invite(invite(
                vec![
                    ("host".into(), vec!["host".into()]),
                    (
                        "alice".into(),
                        vec!["alice".into(), "alice-ground-tablet".into()],
                    ),
                ],
                2_000,
            ))
            .unwrap();
        let pending = manager.pending_invite().unwrap();
        assert_eq!(pending.received_millis, 1_000);
        assert_eq!(
            pending.pinned_devices[1].1,
            vec!["alice".to_string()],
            "refresh must not widen the pinned set"
        );
        manager.accept_invite("me", 3_000).unwrap();
        // Ground / late-linked device refused; pinned wins.
        assert_eq!(
            manager.fork_on_join(call_id, "alice", "alice-ground-tablet", true),
            JoinDecision::UnpinnedDevice
        );
        assert!(matches!(
            manager.fork_on_join(call_id, "alice", "alice", true),
            JoinDecision::Winner { .. }
        ));
        assert_eq!(manager.fork_winner("alice").as_deref(), Some("alice"));
    }

    #[test]
    fn waiting_invite_media_key_never_overwrites_live_call_key() {
        let live_call = Uuid::now_v7();
        let waiting_call = Uuid::now_v7();
        let mut manager = GroupCallManager::new();
        manager
            .start_hosting(
                live_call,
                GroupCallKind::Audio,
                "me",
                &members(&["alice"]),
                1_000,
            )
            .unwrap();
        let live_key = manager.media_key().unwrap();
        assert_eq!(live_key.0, live_call);
        manager
            .note_waiting_invite(PendingGroupInvite {
                host_id: "mallory".into(),
                group_id: None,
                call_id: waiting_call,
                call_kind: GroupCallKind::Audio,
                members: members(&["mallory", "me"]),
                moderators: Vec::new(), // slice6
                received_millis: 1_100,
                pinned_devices: Vec::new(),
            })
            .unwrap();
        // The waiting host's key installs for its own call
        // only; the live pipeline key is untouched.
        assert!(manager.install_media_key(
            "mallory",
            waiting_call,
            9,
            zeroize::Zeroizing::new([9_u8; 32])
        ));
        assert_eq!(manager.media_key(), Some(live_key.clone()));
        // A non-host cannot rekey either call, and a stale
        // epoch for the waiting call is refused.
        assert!(!manager.install_media_key(
            "alice",
            waiting_call,
            10,
            zeroize::Zeroizing::new([1_u8; 32])
        ));
        assert!(!manager.install_media_key(
            "mallory",
            waiting_call,
            8,
            zeroize::Zeroizing::new([2_u8; 32])
        ));
        assert_eq!(manager.media_key(), Some(live_key));
    }

    #[test]
    fn frame_round_trips_and_is_disjoint_from_1to1() {
        let frame = GroupCallFrame::invite(
            Uuid::now_v7(),
            None,
            GroupCallKind::Video,
            "host".into(),
            members(&["host", "me"]),
        );
        let bytes = frame.to_bytes().unwrap();
        assert_eq!(GroupCallFrame::from_bytes(&bytes), Some(frame));
        // A 1:1 signalling payload is not a group frame.
        let one_to_one = serde_json::to_vec(&CallSignaling::Hangup).unwrap();
        assert_eq!(GroupCallFrame::from_bytes(&one_to_one), None);
        // A pre-signature invite / roster signal (bare roster
        // fields, no signed envelope) does not parse and is
        // dropped, never rung or applied.
        let legacy_invite = br#"{"kind":"invite","call_id":"00000000-0000-7000-8000-000000000001","group_id":null,"call_kind":"Audio","host_id":"host","members":["host","me"]}"#;
        assert_eq!(GroupCallFrame::from_bytes(legacy_invite), None);
        let legacy_signal = br#"{"kind":"signal","call_id":"00000000-0000-7000-8000-000000000001","signal":"Leave"}"#;
        assert_eq!(GroupCallFrame::from_bytes(legacy_signal), None);
    }

    #[test]
    fn host_invite_accept_leave_lifecycle() {
        // Fixed call id: it seeds the relay tree
        // (`relay_tree::hash64`), and this test asserts the
        // shape where both invitees are direct children of
        // the host. A fresh `Uuid::now_v7()` re-rolls the
        // tree per run — in roughly one run in nine the
        // second invitee instead parents under the first
        // (a valid tree: legs are tree neighbours only, so
        // the host then holds one leg, not two) and the
        // assertions below fail spuriously. This seed
        // deterministically yields host children
        // `alice` + `bob`.
        let call_id = Uuid::from_u128(0x0198_0000_0000_7000_8000_0000_0000_0000);
        let mut host = GroupCallManager::new();
        let invitees = members(&["alice", "bob"]);
        let events = host
            .start_hosting(call_id, GroupCallKind::Audio, "me", &invitees, 1_000)
            .unwrap();
        assert_eq!(events.len(), 2);
        assert!(host.is_active());
        assert_eq!(host.leg_peers(), invitees);
        assert!(host.capacity_notice(false).contains("no fixed limit"));
        assert!(host.capacity_notice(true).contains("কোনো নির্দিষ্ট সীমা নেই"));
        // Second start while live is refused.
        assert!(
            host.start_hosting(Uuid::now_v7(), GroupCallKind::Audio, "me", &invitees, 1_100)
                .is_err()
        );

        // Alice accepts: her only leg is to the host (her
        // tree parent); bob's stream reaches her forwarded
        // through the host, not over a direct leg.
        let mut alice = GroupCallManager::new();
        alice
            .note_invite(PendingGroupInvite {
                host_id: "me".into(),
                group_id: None,
                call_id,
                call_kind: GroupCallKind::Audio,
                members: members(&["me", "alice", "bob"]),
                moderators: Vec::new(), // slice6
                received_millis: 1_100,
                pinned_devices: Vec::new(),
            })
            .unwrap();
        let (_invite, _events) = alice.accept_invite("alice", 1_200).unwrap();
        assert_eq!(alice.leg_peers(), members(&["me"]));
        assert!(alice.is_tree_neighbor("me"));
        assert!(!alice.is_tree_neighbor("bob"));

        // Bob leaves on the host: leg slot is dropped.
        host.apply_signal("bob", &GroupCallSignal::Leave, 1_300)
            .unwrap();
        assert_eq!(host.leg_peers(), members(&["alice"]));
        let roster = host.roster_text(1_400, false, ToString::to_string);
        assert!(roster.contains("me (you)"), "{roster}");
        assert!(roster.contains("alice"), "{roster}");

        // End returns Leave recipients and clears state.
        assert_eq!(host.end(), members(&["alice"]));
        assert!(!host.is_active());
    }

    #[test]
    fn leg_diagnostics_expire_mirrors_into_session_and_panel() {
        use crate::call_diagnostics_app::LegFailureStage;
        let call_id = Uuid::now_v7();
        let mut host = GroupCallManager::new();
        let invitees = members(&["alice", "bob"]);
        host.start_hosting(call_id, GroupCallKind::Audio, "me", &invitees, 1_000)
            .unwrap();
        host.diag_begin_call(call_id, false, Some(3));
        // Alice's leg: offered, never answered.
        host.diag_note_leg("alice", true, true, 1_000);
        host.diag_with_leg("alice", 1_000, |leg| leg.offer_millis = Some(2_000));
        // Bob's leg: setup failed immediately.
        host.diag_note_leg("bob", true, false, 1_000);
        host.diag_fail_leg(
            "bob",
            LegFailureStage::SetupFailed,
            Some("no mic".to_string()),
            1_500,
        );
        assert_eq!(
            host.session().unwrap().participant("bob").unwrap().leg,
            LegState::Failed
        );
        // Before the deadline alice is untouched.
        assert_eq!(host.diag_expire_legs(30_000).len(), 0);
        let newly = host.diag_expire_legs(63_000);
        assert_eq!(newly, members(&["alice"]));
        assert_eq!(
            host.session().unwrap().participant("alice").unwrap().leg,
            LegState::Failed
        );
        let (code, panel) = host.leg_diag_panel(false, ToString::to_string);
        assert_eq!(code, "leg-no-answer");
        assert!(panel.contains("2 of 2 leg(s) failed"), "{panel}");
        assert!(panel.contains("alice · leg-no-answer"), "{panel}");
        assert!(panel.contains("bob · leg-setup-failed"), "{panel}");
        let report = host.leg_diag_report(false).expect("report");
        assert!(!report.contains("alice"), "{report}");
        assert!(!report.contains("bob"), "{report}");
        // Ending the call keeps the failure panel.
        host.end();
        assert!(host.leg_diag_report(false).is_some());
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
            moderators: Vec::new(), // slice6
            received_millis,
            pinned_devices: Vec::new(),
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
    fn waiting_invite_refresh_promote_expire_and_end_preserves() {
        let call_id = Uuid::now_v7();
        let invite = |received_millis: u64| PendingGroupInvite {
            host_id: "host".into(),
            group_id: None,
            call_id,
            call_kind: GroupCallKind::Audio,
            members: members(&["host", "me"]),
            moderators: Vec::new(), // slice6
            received_millis,
            pinned_devices: Vec::new(),
        };
        let mut manager = GroupCallManager::new();
        manager.note_waiting_invite(invite(1_000)).unwrap();
        // Host re-invite refreshes roster, keeps ring clock.
        manager.note_waiting_invite(invite(41_000)).unwrap();
        assert_eq!(manager.waiting_invite().unwrap().received_millis, 1_000);
        // A different invite cannot take the waiting slot.
        let other = PendingGroupInvite {
            call_id: Uuid::now_v7(),
            ..invite(2_000)
        };
        assert!(manager.note_waiting_invite(other).is_err());
        // Ending the live call preserves the waiting invite,
        // then it promotes to ringing.
        let _ = manager.end();
        assert!(manager.waiting_invite().is_some());
        let promoted = manager.promote_waiting_invite(2_000).unwrap();
        assert_eq!(promoted.call_id, call_id);
        assert!(manager.waiting_invite().is_none());
        assert!(manager.pending_invite().is_some());
        // A different invite never overwrites the ringing one.
        let other = PendingGroupInvite {
            call_id: Uuid::now_v7(),
            ..invite(3_000)
        };
        assert!(manager.note_invite(other).is_err());
        assert_eq!(manager.pending_invite().unwrap().call_id, call_id);
        // Waiting expiry is its own boundary.
        let mut manager = GroupCallManager::new();
        manager.note_waiting_invite(invite(1_000)).unwrap();
        assert!(manager.expire_waiting_invite(1_000 + 44_999).is_none());
        assert!(manager.promote_waiting_invite(1_000 + 45_000).is_none());
        assert_eq!(
            manager
                .expire_waiting_invite(1_000 + 45_000)
                .unwrap()
                .call_id,
            call_id
        );
    }

    #[test]
    fn signed_frame_nonce_replay_is_rejected_until_expiry() {
        let mut manager = GroupCallManager::new();
        let nonce = Uuid::now_v7();
        assert!(manager.accept_signed_nonce("host", nonce, 61_000, 1_000));
        // Same sender + nonce inside the window: replay.
        assert!(!manager.accept_signed_nonce("host", nonce, 61_000, 2_000));
        // Another sender may use the same nonce value.
        assert!(manager.accept_signed_nonce("alice", nonce, 61_000, 2_000));
        // After expiry the entry is pruned (the frame itself
        // is dead by then; this only bounds the cache).
        assert!(manager.accept_signed_nonce("host", nonce, 122_000, 61_000));
    }

    #[test]
    fn legs_are_tree_neighbors_not_the_whole_roster() {
        // 200-person call: the host holds legs only to its
        // fan-out children, a deep leaf only to its parent.
        // Nobody is capped; degree is bounded, depth grows.
        let invitees: Vec<String> = (0..199).map(|i| format!("peer{i:03}")).collect();
        let mut host = GroupCallManager::new();
        host.start_hosting(
            Uuid::now_v7(),
            GroupCallKind::Video,
            "host",
            &invitees,
            1_000,
        )
        .unwrap();
        assert!(
            host.leg_peers().len() <= aether_media::MAX_RELAY_FANOUT,
            "host legs {}",
            host.leg_peers().len()
        );
        assert_eq!(host.tree_neighbors(), host.leg_peers());
        // A leaf joiner from the same roster: one leg (its
        // parent), however large the call.
        let mut roster = vec!["host".to_string()];
        roster.extend(invitees.iter().cloned());
        let mut leaf = GroupCallManager::new();
        leaf.note_invite(PendingGroupInvite {
            host_id: "host".into(),
            group_id: None,
            call_id: Uuid::now_v7(),
            call_kind: GroupCallKind::Video,
            members: roster,
            moderators: Vec::new(), // slice6
            received_millis: 1_000,
            pinned_devices: Vec::new(),
        })
        .unwrap();
        leaf.accept_invite("peer198", 1_100).unwrap();
        assert!(
            leaf.leg_peers().len() <= aether_media::MAX_RELAY_FANOUT + 1,
            "leaf legs {:?}",
            leaf.leg_peers()
        );
        // Leave repair: a neighbour leaving re-syncs slots
        // to the rebuilt tree, never back to full mesh.
        let neighbor = host.leg_peers()[0].clone();
        host.apply_signal(&neighbor, &GroupCallSignal::Leave, 1_200)
            .unwrap();
        assert_eq!(host.tree_neighbors(), host.leg_peers());
        assert!(!host.leg_peers().contains(&neighbor));
        // End still tells the whole roster (minus the
        // leaver), not only neighbours.
        assert_eq!(host.end().len(), 198);
    }

    #[test]
    fn large_invite_is_accepted_not_truncated() {
        // No fixed people limit: a big video roster rings
        // as-is; capacity adapts dynamically in the mesh.
        let mut manager = GroupCallManager::new();
        let roster: Vec<String> = std::iter::once("host".to_string())
            .chain((0..40).map(|i| format!("peer{i}")))
            .collect();
        let invite = PendingGroupInvite {
            host_id: "host".into(),
            group_id: None,
            call_id: Uuid::now_v7(),
            call_kind: GroupCallKind::Video,
            members: roster,
            moderators: Vec::new(), // slice6
            received_millis: 1_000,
            pinned_devices: Vec::new(),
        };
        assert!(manager.note_invite(invite).is_ok());
        assert_eq!(manager.pending_invite().map(|i| i.members.len()), Some(41));
    }

    #[test]
    fn invite_engaged_only_for_exact_host_and_call() {
        // The accepted-contact gate's one exemption: a
        // refresh of the exact (host, call) already ringing,
        // waiting, or live. Anything else — a new call from
        // the same host, or the same call id claimed by
        // another host — is a new ring and must pass the
        // gate on its own.
        let call_id = Uuid::now_v7();
        let other_call = Uuid::now_v7();
        let mut manager = GroupCallManager::new();
        assert!(!manager.invite_already_engaged("host", call_id));

        // Ringing.
        manager
            .note_invite(PendingGroupInvite {
                host_id: "host".into(),
                group_id: None,
                call_id,
                call_kind: GroupCallKind::Audio,
                members: members(&["host", "me", "alice"]),
                moderators: Vec::new(), // slice6
                received_millis: 1_000,
                pinned_devices: Vec::new(),
            })
            .unwrap();
        assert!(manager.invite_already_engaged("host", call_id));
        assert!(!manager.invite_already_engaged("host", other_call));
        assert!(!manager.invite_already_engaged("mallory", call_id));

        // Live after accept: still engaged for refresh /
        // repair re-invites from the same host.
        manager.accept_invite("me", 1_100).unwrap();
        assert!(manager.invite_already_engaged("host", call_id));
        assert!(!manager.invite_already_engaged("alice", call_id));
        assert!(!manager.invite_already_engaged("host", other_call));

        // Waiting slot engages the same way, without
        // engaging any other host or call.
        let waiting_call = Uuid::now_v7();
        manager
            .note_waiting_invite(PendingGroupInvite {
                host_id: "carol".into(),
                group_id: None,
                call_id: waiting_call,
                call_kind: GroupCallKind::Video,
                members: members(&["carol", "me"]),
                moderators: Vec::new(), // slice6
                received_millis: 1_200,
                pinned_devices: Vec::new(),
            })
            .unwrap();
        assert!(manager.invite_already_engaged("carol", waiting_call));
        assert!(!manager.invite_already_engaged("carol", call_id));
        assert!(!manager.invite_already_engaged("host", waiting_call));
    }
}

// ---------------------------------------------------------------------
// App wiring (AppState, envelope fan-out, per-leg PeerConnections)
// ---------------------------------------------------------------------

use aether_media::webrtc::{
    add_audio_track,
    add_video_track,
    collect_counter_snapshot,
    create_answer,
    create_offer,
    handle_answer,
    handle_ice_candidate,
    rollback_local_offer, // slice6
};
use aether_media::{MediaKind, RemoteTrackSink};
use tracing::{info, warn};

use crate::{AppState, display_name_for, ice_config_from_settings, now_millis, setup_call_media};

/// Lowercase hex for the media-key frame secret.
fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// Parse a 32-byte secret from hex; `None` on any
/// malformed input (wrong length, non-hex).
fn secret_from_hex(text: &str) -> Option<zeroize::Zeroizing<[u8; 32]>> {
    if text.len() != 64 {
        return None;
    }
    let mut out = zeroize::Zeroizing::new([0_u8; 32]);
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        out[index] = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(out)
}

/// Our canonical identity id (primary device), the id
/// rosters name us by on every device.
fn own_identity(state: &AppState) -> String {
    crate::linked_devices_app::own_identity_id(state)
}

/// Canonical identity a device endpoint belongs to, from
/// the signed device lists we hold (itself when unknown).
fn canonical(state: &AppState, device_id: &str) -> String {
    state.session.canonical_identity(device_id)
}

/// Every known device of an identity (primary + linked,
/// unlimited), blocked devices excluded, never ourselves.
fn identity_devices(state: &AppState, identity_id: &str) -> Vec<String> {
    crate::linked_devices_app::peer_device_ids(state, identity_id)
        .into_iter()
        .filter(|device| device != &state.local_peer_id && !crate::is_blocked(state, device))
        .collect()
}

/// Joining-device pin snapshot for an incoming invite:
/// per roster identity (ours excluded), the devices our
/// signed lists name *now*, at first receipt. The call id
/// (relay-tree seed) is disclosed by this very invite, so
/// a device linked afterwards could have been ground
/// against that seed; pinning the eligible set here — and
/// never widening it on a re-invite refresh — keeps such
/// an endpoint out of this call. Blocked devices are
/// excluded by `identity_devices`, so they are unpinned
/// by construction.
fn pinned_device_snapshot(state: &AppState, members: &[String]) -> Vec<(String, Vec<String>)> {
    let own = own_identity(state);
    members
        .iter()
        .filter(|member| *member != &own)
        .map(|member| (member.clone(), identity_devices(state, member)))
        .collect()
}

/// Send one frame to every known device of an identity
/// (invite / Join / Decline fan-out). Returns how many
/// devices it reached.
async fn send_frame_expanded(state: &AppState, identity_id: &str, frame: &GroupCallFrame) -> usize {
    let mut reached = 0;
    for device in identity_devices(state, identity_id) {
        if send_frame(state, &device, frame).await {
            reached += 1;
        }
    }
    reached
}

/// Send one frame to a roster identity's joined device
/// (or its primary before anyone joined): roster signals,
/// media keys and authorship announcements must land on
/// the device in the call, never a ringing sibling.
async fn send_frame_to_identity(
    state: &AppState,
    identity_id: &str,
    frame: &GroupCallFrame,
) -> bool {
    let device = state
        .group_call
        .lock()
        .map_or_else(|_| identity_id.to_string(), |m| m.fork_resolve(identity_id));
    send_frame(state, &device, frame).await
}

/// Announce the local participant's media/presence state
/// (mute / camera / hand / recording) to every roster
/// identity's joined device, after a local toggle. Updates
/// the local roster entry first so our own tile badges and
/// the broadcast can never disagree. No live group call =
/// no-op. Best effort per recipient (signed roster signal;
/// a lost copy is healed by the next toggle's announce).
pub fn broadcast_local_media_state(state: &Arc<AppState>, muted: bool, video_on: bool) {
    let (call_id, signal, recipients) = {
        let Ok(mut manager) = state.group_call.lock() else {
            return;
        };
        let Some(session) = manager.session_mut() else {
            return;
        };
        if session.is_ended() {
            return;
        }
        let local_id = session.local_id().to_string();
        let _ = session.set_media_flags(&local_id, muted, video_on);
        let Some(signal) = session.local_media_state_signal() else {
            return;
        };
        let recipients: Vec<String> = session
            .remote_peers()
            .iter()
            .map(|participant| participant.peer_id.clone())
            .collect();
        (session.id(), signal, recipients)
    };
    if recipients.is_empty() {
        return;
    }
    let frame = GroupCallFrame::signal(call_id, signal);
    let state_for_work = state.clone();
    let runtime = state.runtime.handle().clone();
    std::thread::spawn(move || {
        runtime.block_on(async move {
            for recipient in &recipients {
                send_frame_to_identity(&state_for_work, recipient, &frame).await;
            }
        });
    });
}

/// Sign one invite / roster-signal frame for exactly this
/// recipient. Leg frames already carry their hybrid-signed
/// envelope and pass through. `None` — and nothing is sent —
/// when the local identity is unavailable or the roster /
/// ids are invalid: an unsigned invite or roster signal is
/// never sent as a fallback.
fn sign_frame_for(
    state: &AppState,
    peer_id: &str,
    frame: &GroupCallFrame,
) -> Option<GroupCallFrame> {
    let mut signed = frame.clone();
    match &mut signed {
        GroupCallFrame::Invite { invite } => {
            // The signer is the host: refuse to sign an invite
            // claiming anyone else, even our own template bug.
            if invite.host_id != own_identity(state) {
                warn!("group invite not sent: host is not the local identity");
                return None;
            }
            let identity = state.identity.identity().ok()?;
            // Forked copy: bound to this device endpoint,
            // roster identity named once (see
            // `SignedGroupInvite::sign_for_device`).
            let recipient_identity = canonical(state, peer_id);
            // A recipient whose device is its identity
            // needs no fork binding; sign the plain
            // recipient-bound copy. A linked device gets
            // the forked copy naming its identity.
            let signed = if recipient_identity == peer_id {
                invite.sign_for(&identity, peer_id, now_millis())
            } else {
                invite.sign_for_device(&identity, peer_id, &recipient_identity, now_millis())
            };
            if let Err(e) = signed {
                warn!("group invite to {peer_id} not sent: {e}");
                return None;
            }
        }
        GroupCallFrame::Signal { signal } => {
            let identity = state.identity.identity().ok()?;
            if let Err(e) = signal.sign_for(&identity, &state.local_peer_id, peer_id, now_millis())
            {
                warn!("group roster signal to {peer_id} not sent: {e}");
                return None;
            }
        }
        GroupCallFrame::AuthorshipKey { announcement } => {
            // The hybrid identity binds our ephemeral
            // authorship key to this call and recipient; an
            // unsigned announcement is never sent.
            let identity = state.identity.identity().ok()?;
            if let Err(e) =
                announcement.sign_for(&identity, &state.local_peer_id, peer_id, now_millis())
            {
                warn!("authorship key to {peer_id} not sent: {e}");
                return None;
            }
        }
        // Gossip evidence keeps the host signature exactly
        // as issued; re-signing would destroy the proof.
        // MediaKey rides the ratchet-sealed envelope channel
        // (sender authenticated there) and is host-checked
        // on receipt; it is never signed into an invite.
        GroupCallFrame::Leg { .. }
        | GroupCallFrame::RosterGossip { .. }
        | GroupCallFrame::MediaKey { .. } => {}
    }
    Some(signed)
}

/// Whether an incoming group invite from `peer_id` may ring
/// (or wait): only an accepted contact may host a group
/// call that takes over this screen — the same rule 1:1
/// offers already follow (`crate::peer_may_call`: accepted
/// in the contact book, or a legacy non-blocked contact row
/// with no book entry). A pending / declined requester has
/// a session (the request itself needs one) and could
/// otherwise ring at will, learn the device is online from
/// a busy-decline, and make this device gossip-forward
/// their roster to arbitrary members. Local group
/// membership is deliberately *not* a substitute: a
/// group-key frame auto-creates the local group record, so
/// a stranger can manufacture "membership" without consent.
/// The one exemption is a refresh of the exact `(host,
/// call)` already ringing / waiting / live here. Refusal is
/// silent — no ring, no history, no decline, no gossip —
/// and happens before hybrid verification, so a stranger
/// cannot burn ML-DSA verifies or consume a nonce either:
/// if the user then accepts the contact request, a re-sent
/// invite inside its validity window can still ring.
fn group_invite_may_ring(state: &AppState, peer_id: &str, invite: &SignedGroupInvite) -> bool {
    // The claimed host must be the authenticated frame
    // sender before anything else is read from the invite:
    // the engaged exemption keys on the invite's call id,
    // and a stranger must not borrow an engaged call's
    // exemption by naming its host. (`verify` enforces the
    // same binding, but only after the signature check this
    // gate exists to precede.)
    // The claimed host identity must be the identity the
    // authenticated sender device belongs to (a host
    // ringing from their tablet names their identity, not
    // the tablet endpoint; the alias map only contains
    // devices from signed lists we hold, so this cannot be
    // spoofed by claiming someone else's identity).
    if invite.host_id != canonical(state, peer_id) {
        return false;
    }
    crate::peer_may_call(state, peer_id)
        || state
            .group_call
            .lock()
            .is_ok_and(|manager| manager.invite_already_engaged(&invite.host_id, invite.call_id))
}

/// Verify one incoming invite / roster-signal frame against
/// the peer signing key the session was established with,
/// then record its nonce against replay. Leg envelopes are
/// verified by their own book. `false` drops the frame: an
/// unsigned, wrongly-signed, expired, forwarded or replayed
/// invite never rings and a roster signal never applies.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn verify_frame_from(state: &AppState, peer_id: &str, frame: &GroupCallFrame) -> bool {
    let (nonce, expires_millis) = match frame {
        GroupCallFrame::Invite { invite } => {
            // Accepted-contact gate first, before the hybrid
            // signature verification and before the nonce is
            // recorded (see `group_invite_may_ring`): a
            // pending / declined requester must not ring,
            // wait, enter history, be gossip-forwarded, or
            // learn from a decline that this device is online.
            if !group_invite_may_ring(state, peer_id, invite) {
                info!("group invite from {peer_id} dropped: not an accepted contact");
                return false;
            }
            let Some(public) = state.session.peer_signing_public(peer_id).ok() else {
                warn!("rejected group invite from {peer_id}: no session signing key");
                return false;
            };
            // When this device is the identity, the plain
            // recipient-bound verify is the exact check; a
            // linked device must also match its identity.
            let own = own_identity(state);
            let verified = if own == state.local_peer_id {
                invite.verify(&public, &invite.host_id, &state.local_peer_id, now_millis())
            } else {
                invite.verify_for_device(
                    &public,
                    &invite.host_id,
                    &state.local_peer_id,
                    &own,
                    now_millis(),
                )
            };
            if let Err(e) = verified {
                warn!("rejected group invite from {peer_id}: {e}");
                return false;
            }
            (invite.nonce, invite.expires_millis)
        }
        GroupCallFrame::Signal { signal } => {
            let Some(public) = state.session.peer_signing_public(peer_id).ok() else {
                warn!("rejected group roster signal from {peer_id}: no session signing key");
                return false;
            };
            if let Err(e) = signal.verify(&public, peer_id, &state.local_peer_id, now_millis()) {
                warn!("rejected group roster signal from {peer_id}: {e}");
                return false;
            }
            (signal.nonce, signal.expires_millis)
        }
        GroupCallFrame::RosterGossip { invite } => {
            // Evidence, not a claim by the forwarder: the
            // copy must be the forwarder's own (recipient =
            // sender) and verify against the *host* key.
            if invite.recipient_id != peer_id || invite.host_id == canonical(state, peer_id) {
                warn!("rejected roster gossip from {peer_id}: not their own copy");
                return false;
            }
            // Exact-copy replay cache, checked before the
            // hybrid verify: re-gossip of a copy already
            // observed carries no new evidence, and dropping
            // it here stops a member forcing an Ed25519 +
            // ML-DSA verification (and, for a conflicting
            // copy, a repeated equivocation action) per
            // replayed frame. The fingerprint covers the
            // signed bytes + signature, so a different roster
            // under a reused nonce is never suppressed.
            if state
                .group_call
                .lock()
                .is_ok_and(|manager| manager.is_gossip_replay(invite, now_millis()))
            {
                return false;
            }
            let Some(public) = state.session.peer_signing_public(&invite.host_id).ok() else {
                warn!("rejected roster gossip from {peer_id}: no host signing key");
                return false;
            };
            if let Err(e) = invite.verify_evidence(&public) {
                warn!("rejected roster gossip from {peer_id}: {e}");
                return false;
            }
            return true;
        }
        GroupCallFrame::AuthorshipKey { announcement } => {
            let Some(public) = state.session.peer_signing_public(peer_id).ok() else {
                warn!("rejected authorship key from {peer_id}: no session signing key");
                return false;
            };
            if let Err(e) =
                announcement.verify(&public, peer_id, &state.local_peer_id, now_millis())
            {
                warn!("rejected authorship key from {peer_id}: {e}");
                return false;
            }
            (announcement.nonce, announcement.expires_millis)
        }
        // Host/call/epoch checks happen in the handler;
        // the sealed envelope already authenticated sender.
        GroupCallFrame::Leg { .. } | GroupCallFrame::MediaKey { .. } => return true,
    };
    let accepted = state.group_call.lock().is_ok_and(|mut manager| {
        manager.accept_signed_nonce(peer_id, nonce, expires_millis, now_millis())
    });
    if !accepted {
        warn!("rejected replayed group frame from {peer_id}");
        return false;
    }
    // Authorship keys pin only now — after the hybrid
    // signature, recipient binding, expiry and nonce replay
    // checks above. Pinning earlier would let any sealed-
    // sender peer first-win a weak/conflicting key for
    // themselves and poison the authorship config.
    if let GroupCallFrame::AuthorshipKey { announcement } = frame {
        let Some(key) = announcement.authorship_key() else {
            warn!("rejected malformed authorship key from {peer_id}");
            return false;
        };
        // Pin under the author's identity, whichever of
        // their devices announced it: media authorship is
        // per identity in the roster.
        let author_identity = canonical(state, peer_id);
        let pinned = state.group_call.lock().is_ok_and(|mut manager| {
            manager.pin_authorship_key(
                &author_identity,
                announcement.call_id,
                key,
                &own_identity(state),
            )
        });
        if !pinned {
            warn!(
                "rejected authorship key from {peer_id}: not on this call's roster, weak key, or conflicting re-pin"
            );
            return false;
        }
        arm_relay_tree(state);
        info!("SFrame authorship key pinned for {peer_id}");
    }
    true
}

/// Begin leg-diagnostics records for this call and attach
/// the settings facts (STUN / TURN / always-relay) read
/// once, exactly like the 1:1 diagnostics record.
fn diag_begin_call(state: &AppState, call_id: Uuid, video: bool, roster_size: usize) {
    let prefs_snapshot = state.store.settings().ok();
    let use_stun = state
        .extra_settings
        .lock()
        .is_ok_and(|guard| guard.use_stun);
    let turn_configured = prefs_snapshot
        .as_ref()
        .is_some_and(|stored| !stored.turn_url.trim().is_empty());
    let always_relay = prefs_snapshot
        .as_ref()
        .is_some_and(|stored| stored.turn_relay_only);
    if let Ok(mut manager) = state.group_call.lock() {
        manager.diag_begin_call(call_id, video, Some(roster_size));
        manager.diag_set_settings(use_stun, turn_configured, always_relay);
    }
}

/// Mutate one leg's diagnostics record, if the manager
/// lock is available (diagnostics never block signalling).
fn diag_with_leg(
    state: &AppState,
    peer_id: &str,
    f: impl FnOnce(&mut crate::call_diagnostics_app::GroupLegDiag),
) {
    if let Ok(mut manager) = state.group_call.lock() {
        manager.diag_with_leg(peer_id, now_millis(), f);
    }
}

/// Record a leg failure (book + session leg state move
/// together inside the manager).
fn diag_fail_leg(
    state: &AppState,
    peer_id: &str,
    failure_stage: crate::call_diagnostics_app::LegFailureStage,
    error: Option<String>,
) {
    if let Ok(mut manager) = state.group_call.lock() {
        manager.diag_fail_leg(peer_id, failure_stage, error, now_millis());
    }
}

/// Send one group-call frame to a peer; `false` only on a
/// definite delivery failure. Invite / roster-signal frames
/// are hybrid-signed for this recipient first.
async fn send_frame(state: &AppState, peer_id: &str, frame: &GroupCallFrame) -> bool {
    let Some(addr) = state.peer_addr(peer_id) else {
        warn!("group call frame to {peer_id}: no address known");
        return false;
    };
    let Some(signed) = sign_frame_for(state, peer_id, frame) else {
        return false;
    };
    // Sealed sender: roster/host/group/SDP never plaintext.
    let Some(bytes) = signed
        .to_bytes()
        .ok()
        .and_then(|plain| crate::seal_frame(state, peer_id, &plain))
    else {
        return false;
    };
    // slice2: group-call signalling reserve.
    state
        .send_envelope_async_outcome_with(
            &addr,
            &bytes,
            aether_p2p::ChannelPurpose::CallSignalling,
            aether_p2p::DialIntent::User,
        )
        .await
        != crate::SendOutcome::Failed
}

/// Seal + send one leg signalling message hybrid-signed.
/// `false` when sealing is impossible (no session / no leg
/// state for a non-offer) or delivery definitely failed —
/// the bare signal is never sent as a fallback.
async fn send_leg_signal(
    state: &AppState,
    peer_id: &str,
    call_id: Uuid,
    signal: &CallSignaling,
) -> bool {
    // Legs are addressed by roster identity; the wire goes
    // to the device that joined for that identity, sealed
    // under that device's session.
    let device = state
        .group_call
        .lock()
        .map_or_else(|_| peer_id.to_string(), |m| m.fork_resolve(peer_id));
    let Some(envelope) = crate::seal_group_leg_envelope(state, &device, call_id, signal) else {
        warn!("group leg signal to {peer_id} not sent: could not seal hybrid-signed envelope");
        return false;
    };
    send_frame(state, &device, &GroupCallFrame::Leg { call_id, envelope }).await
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
    let handle = state.runtime.handle().clone();
    handle.spawn(async move {
        while let Some(signal) = receiver.recv().await {
            // ICE candidates carry IP addresses: hybrid-signed
            // envelope inside the ratchet-sealed frame, same
            // as every other leg message. A candidate gathered
            // before the leg offer is known cannot seal (no
            // offer binding yet) and is dropped, not sent bare.
            // Diagnostics count candidate types only; the
            // candidate string itself is never stored.
            if let CallSignaling::IceCandidate(json) = &signal {
                diag_with_leg(&state, &peer_id, |leg| leg.note_local_candidate(json));
            }
            if !send_leg_signal(&state, &peer_id, call_id, &signal).await {
                diag_with_leg(&state, &peer_id, |leg| leg.local_send_failed += 1);
            }
        }
    });
}

/// Create the `PeerConnection` for one tree-neighbour leg.
/// The first neighbour leg runs through the shared media
/// pipeline (mic / camera / speaker, exactly like a 1:1
/// call); further neighbour legs join the pipeline's
/// capture fan-out and remote demux. Offers are created
/// only when the glare-free rule says we offer. Legs are
/// never created for non-neighbours — their streams arrive
/// forwarded along tree edges.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn create_leg(
    state: &Arc<AppState>,
    peer_id: &str,
    call_id: Uuid,
    kind: GroupCallKind,
    we_offer: bool,
    first_leg: bool,
) -> Result<(), String> {
    if let Ok(mut manager) = state.group_call.lock() {
        manager.diag_note_leg(peer_id, we_offer, first_leg, now_millis());
    }
    // Setup failure stage depends on our role: failing to
    // build a leg we must answer on is an answer failure.
    let setup_stage = if we_offer {
        crate::call_diagnostics_app::LegFailureStage::SetupFailed
    } else {
        crate::call_diagnostics_app::LegFailureStage::AnswerSetupFailed
    };
    // slice6-falsify-fix (P1-6): every leg creation mints
    // fresh handler flags; the primary leg's handler
    // writes THESE, never the shared 1:1 flags.
    let (leg_connected, leg_transport) = {
        let Ok(mut manager) = state.group_call.lock() else {
            return Err("group call state unavailable".to_string());
        };
        manager.fresh_leg_flags(peer_id)
    };
    let (signalling_tx, signalling_rx) = tokio::sync::mpsc::channel::<CallSignaling>(32);
    let media_kind = match kind {
        GroupCallKind::Video => MediaKind::Video,
        GroupCallKind::Audio => MediaKind::Audio,
    };
    let pc = if first_leg {
        let pc = match setup_call_media(
            state,
            signalling_tx,
            media_kind,
            None,
            Some((leg_connected, leg_transport)),
            None,
        )
        .await
        {
            Ok((pc, _, _)) => pc,
            Err(e) => {
                let error = e.to_string();
                diag_fail_leg(state, peer_id, setup_stage, Some(error.clone()));
                return Err(error);
            }
        };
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
        let connected = Some(leg_connected);
        let sink = RemoteTrackSink::new();
        // slice6-falsify-fix: fresh per-leg transport flag.
        let transport = Some(leg_transport);
        let pc = match Box::pin(
            aether_media::create_peer_connection_configured_with_transport(
                Some(signalling_tx),
                Some(sink.clone()),
                connected,
                transport,
                &ice_config_from_settings(state),
            ),
        )
        .await
        {
            Ok(pc) => pc,
            Err(e) => {
                let error = e.to_string();
                diag_fail_leg(state, peer_id, setup_stage, Some(error.clone()));
                return Err(error);
            }
        };
        let audio_track = match add_audio_track(&pc).await {
            Ok(track) => track,
            Err(e) => {
                let error = e.to_string();
                diag_fail_leg(state, peer_id, setup_stage, Some(error.clone()));
                return Err(error);
            }
        };
        let video_track = if kind == GroupCallKind::Video {
            match add_video_track(&pc).await {
                Ok(track) => Some(track),
                Err(e) => {
                    warn!(
                        "group leg video track failed for {peer_id}: {e}; leg continues audio-only"
                    );
                    diag_with_leg(state, peer_id, |leg| leg.degraded_audio_only = true);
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
        if let Some(pipeline) = state
            .media_pipeline
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
        {
            pipeline.add_fanout_audio_track(peer_id, audio_track).await;
            if let Some(track) = video_track {
                pipeline.add_fanout_video_track(peer_id, track).await;
            }
            pipeline.attach_remote_leg(state.runtime.handle(), peer_id, sink);
        } else {
            warn!("group leg for {peer_id} has no media pipeline; media not wired");
            diag_with_leg(state, peer_id, |leg| leg.media_unwired = true);
        }
        pc
    };
    if let Ok(mut manager) = state.group_call.lock() {
        manager.set_leg_pc(peer_id, pc.clone());
    }
    arm_relay_tree(state);
    spawn_leg_ice_forwarder(state, signalling_rx, peer_id.to_string(), call_id);
    if we_offer {
        let offer = match create_offer(&pc).await {
            Ok(offer) => offer,
            Err(e) => {
                let error = e.to_string();
                diag_fail_leg(
                    state,
                    peer_id,
                    crate::call_diagnostics_app::LegFailureStage::SetupFailed,
                    Some(error.clone()),
                );
                return Err(error);
            }
        };
        if send_leg_signal(state, peer_id, call_id, &CallSignaling::Offer(offer)).await {
            diag_with_leg(state, peer_id, |leg| {
                if leg.offer_millis.is_none() {
                    leg.offer_millis = Some(now_millis());
                }
            });
        } else {
            diag_fail_leg(
                state,
                peer_id,
                crate::call_diagnostics_app::LegFailureStage::OfferUndeliverable,
                None,
            );
            return Err("could not deliver group leg offer".to_string());
        }
    }
    Ok(())
}

/// Arm the pipeline's relay-tree forwarding from the
/// manager's current neighbour set. Safe to call after
/// every leg creation / tree repair; a no-op without a
/// pipeline or a live session.
fn arm_relay_tree(state: &AppState) {
    let (neighbors, roster, media_key, authorship) = state.group_call.lock().map_or_else(
        |_| (Vec::new(), Vec::new(), None, None),
        |manager| {
            (
                manager.tree_neighbors(),
                manager.roster_peer_ids(),
                manager.media_key(),
                manager.authorship_config(),
            )
        },
    );
    if let Some(pipeline) = state
        .media_pipeline
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
    {
        pipeline.set_relay_neighbors(&own_identity(state), &neighbors);
        pipeline.set_relay_roster(&roster);
        // SFrame: seal local media and refuse unsealed
        // remote media once the host secret is held. Until
        // it arrives payloads are tagged-only inside
        // per-leg DTLS-SRTP (the honest pre-key window).
        if let Some((call_id, epoch, secret)) = media_key {
            if !pipeline.arm_sframe(*call_id.as_bytes(), epoch, secret) {
                warn!("SFrame arm refused by pipeline");
            }
        }
        // Authorship: sign our media with the per-call
        // ephemeral key (distributed hybrid-signed before
        // legs were created) and signature-check pinned
        // authors; `require` inside the config turns on once
        // the whole roster is pinned. Re-armed on every tree
        // repair / key arrival so late pins take effect.
        if let Some(config) = authorship
            && !pipeline.arm_sframe_authorship(config)
        {
            warn!("SFrame authorship config refused by pipeline");
        }
    }
}

/// Re-offer on an existing leg peer connection (join
/// repair). The previous local offer — dropped before
/// the peer joined, undeliverable, or expired unanswered
/// — is rolled back first so the new offer negotiates
/// from stable; a rollback refusal (already stable) is
/// not fatal. On delivery the leg is Connecting again
/// and its failure record clears; on failure the leg is
/// classified exactly like a first-offer failure, and
/// the next join/leave repair may try again (rate-spaced
/// in the diagnostics record, never count-capped).
async fn reoffer_leg(
    state: &Arc<AppState>,
    peer_id: &str,
    call_id: Uuid,
    pc: &Arc<dyn PeerConnection>,
) {
    let _ = rollback_local_offer(pc).await;
    let offer = match create_offer(pc).await {
        Ok(offer) => offer,
        Err(e) => {
            warn!("group leg re-offer setup failed for {peer_id}: {e}");
            diag_fail_leg(
                state,
                peer_id,
                crate::call_diagnostics_app::LegFailureStage::SetupFailed,
                Some(e.to_string()),
            );
            return;
        }
    };
    if send_leg_signal(state, peer_id, call_id, &CallSignaling::Offer(offer)).await {
        diag_with_leg(state, peer_id, |leg| leg.note_reoffer(now_millis()));
        if let Ok(mut manager) = state.group_call.lock()
            && let Some(session) = manager.session_mut()
        {
            let _ = session.set_leg(peer_id, LegState::Connecting);
        }
        info!("group leg to {peer_id} re-offered by join repair");
    } else {
        diag_fail_leg(
            state,
            peer_id,
            crate::call_diagnostics_app::LegFailureStage::OfferUndeliverable,
            None,
        );
    }
}

/// Reconcile actual peer connections with the tree
/// neighbour set after join / leave repair: create legs
/// for new neighbours that have none, re-offer on legs
/// whose outstanding offer cannot land (it predates the
/// neighbour joining, the leg failed, or no offer ever
/// went out), close and detach legs that are no longer
/// neighbours. The primary (pipeline) leg is never
/// closed here — if repair ever reparents it away, its
/// media keeps flowing and the tree simply has one extra
/// edge until the call ends; closing it would kill
/// capture for everyone. `joined_peer` is the member
/// whose Join triggered this repair, when there is one.
async fn reconcile_legs(
    state: &Arc<AppState>,
    call_id: Uuid,
    kind: GroupCallKind,
    joined_peer: Option<&str>,
) {
    let neighbors = state
        .group_call
        .lock()
        .map_or_else(|_| Vec::new(), |manager| manager.tree_neighbors());
    // Make-before-break: replacement neighbour legs are
    // created/re-offered first (below), and only then are
    // the legs repair retired closed. Closing first left
    // the subtree behind a reparented leg with no path
    // for the whole ICE negotiation of its replacement.
    // Retired connections queue in the manager because
    // `sync_legs_to_tree` already removed their slots
    // inside `apply_signal` — looking them up by peer
    // here (the old code) found nothing and leaked them.
    // Create legs for neighbours that have none yet;
    // re-offer on existing legs whose offer cannot land.
    // The host creates legs (and offers) at invite time,
    // before invitees join — that offer reaches a ringing
    // phone with no session and is dropped, so without
    // this re-offer on Join the leg sits unanswered until
    // its deadline classifies it failed.
    for neighbor in &neighbors {
        let existing_pc = state
            .group_call
            .lock()
            .ok()
            .and_then(|manager| manager.leg_pc(neighbor));
        if let Some(pc) = existing_pc {
            let just_joined = joined_peer == Some(neighbor.as_str());
            let needs = state.group_call.lock().is_ok_and(|manager| {
                manager.leg_needs_reoffer(neighbor, just_joined, now_millis())
            });
            if needs {
                reoffer_leg(state, neighbor, call_id, &pc).await;
            }
            continue;
        }
        let we_offer = own_identity(state).as_str() < neighbor.as_str();
        // Extra leg once the pipeline exists; if the first
        // leg never got created (setup failure), this
        // neighbour becomes the pipeline leg instead of
        // negotiating media-less.
        let first_leg = state
            .media_pipeline
            .lock()
            .is_ok_and(|guard| guard.is_none());
        if let Err(e) = Box::pin(create_leg(
            state, neighbor, call_id, kind, we_offer, first_leg,
        ))
        .await
        {
            warn!("group neighbour leg setup failed for {neighbor}: {e}");
            if let Ok(mut manager) = state.group_call.lock()
                && let Some(session) = manager.session_mut()
            {
                let _ = session.set_leg(neighbor, LegState::Failed);
            }
        }
    }
    // Replacements exist: now close retired legs —
    // except the primary pipeline leg, whose closure
    // would kill capture for the whole call. If repair
    // reparented the primary away, restore its slot so
    // signalling keeps resolving; the tree simply has
    // one extra edge until the call ends.
    let primary_peer = state
        .media_pipeline
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .map_or_else(String::new, |pipeline| pipeline.primary_peer_id());
    let retired = state
        .group_call
        .lock()
        .map_or_else(|_| Vec::new(), |mut manager| manager.take_retired_leg_pcs());
    for (peer, pc) in retired {
        if peer == primary_peer {
            if let Ok(mut manager) = state.group_call.lock() {
                manager.set_leg_pc(&peer, pc);
            }
            continue;
        }
        if neighbors.contains(&peer)
            && let Ok(mut manager) = state.group_call.lock()
            && manager.leg_pc(&peer).is_none()
        {
            // Repair moved this peer away and back before
            // reconcile ran; its slot was recreated empty.
            // Keep the live connection instead of closing
            // and renegotiating from scratch.

            manager.set_leg_pc(&peer, pc);
            continue;
        }
        if let Some(pipeline) = state
            .media_pipeline
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
        {
            pipeline.detach_remote_leg(&peer);
        }
        let _ = pc.close().await;
        info!("group leg to {peer} closed by relay-tree repair");
    }
    arm_relay_tree(state);
}

// slice6-falsify-fix: regression tests for the hosted
// start verdicts (escalation vs normal group), leg-setup
// accounting and failed-start teardown. The helpers they
// exercise are the exact ones both start paths call.
#[cfg(test)]
mod slice6_falsify_fix_tests {
    use super::*;

    fn ids(list: &[&str]) -> Vec<String> {
        list.iter().map(|id| (*id).to_string()).collect()
    }

    #[test]
    fn slice6_falsify_escalation_added_reachable_current_unreachable_fails() {
        // Roster is [local, current 1:1 peer, added]. The
        // added person getting the invite must not count
        // as success while the current peer never did:
        // the caller would hang up the 1:1 and strand
        // that peer outside both calls.
        let roster = ids(&["me", "current", "added"]);
        assert!(!hosted_group_reach_ok(
            HostedGroupStart::Escalation,
            &roster,
            &ids(&["added"]),
        ));
        assert!(!hosted_group_reach_ok(
            HostedGroupStart::Escalation,
            &roster,
            &[],
        ));
        assert!(hosted_group_reach_ok(
            HostedGroupStart::Escalation,
            &roster,
            &ids(&["current", "added"]),
        ));
    }

    #[test]
    fn slice6_falsify_normal_group_first_invitee_unreachable_others_reached_starts() {
        // A normal group call has no privileged first
        // invitee: any reached member starts it, and only
        // reaching nobody fails it.
        let roster = ids(&["me", "first", "second"]);
        assert!(hosted_group_reach_ok(
            HostedGroupStart::Normal,
            &roster,
            &ids(&["second"]),
        ));
        assert!(!hosted_group_reach_ok(
            HostedGroupStart::Normal,
            &roster,
            &[],
        ));
    }

    #[test]
    fn slice6_falsify_all_legs_fail_is_not_success_and_first_leg_retries() {
        // Every leg attempt fails: zero legs created is
        // never a success, and each retry is still the
        // pipeline-owning first leg.
        let mut tracker = LegSetupTracker::new();
        for _ in 0..3 {
            assert!(tracker.next_is_first());
            tracker.record(false);
        }
        assert_eq!(tracker.created(), 0);
        assert!(!tracker.any_created());
        // First leg fails, second succeeds as first, the
        // rest are fan-out legs.
        let mut tracker = LegSetupTracker::new();
        assert!(tracker.next_is_first());
        tracker.record(false);
        assert!(tracker.next_is_first());
        tracker.record(true);
        assert!(!tracker.next_is_first());
        tracker.record(true);
        assert_eq!(tracker.created(), 2);
        assert!(tracker.any_created());
    }

    #[test]
    fn slice6_falsify_teardown_plan_closes_legs_and_preserves_one_to_one() {
        // Escalation failure after a leg replaced the 1:1
        // pipeline: close leg PCs, stop the replacement,
        // restore the 1:1 pipeline, and never stop the
        // call service / restore audio under the live 1:1.
        let plan = hosted_teardown_plan(true, true);
        assert!(plan.close_leg_pcs);
        assert!(plan.stop_current_pipeline);
        assert!(plan.restore_previous_pipeline);
        assert!(!plan.stop_call_service);
        assert!(!plan.restore_audio);
        // Escalation failure before any replacement: the
        // 1:1 pipeline stays exactly as it was.
        let plan = hosted_teardown_plan(true, false);
        assert!(plan.close_leg_pcs);
        assert!(!plan.stop_current_pipeline);
        assert!(!plan.restore_previous_pipeline);
        assert!(!plan.stop_call_service);
        assert!(!plan.restore_audio);
        // Normal group failure: no 1:1 to preserve, so
        // the group pipeline, foreground service and call
        // audio mode all come down with the session.
        let plan = hosted_teardown_plan(false, true);
        assert!(plan.close_leg_pcs);
        assert!(plan.stop_current_pipeline);
        assert!(plan.stop_previous_pipeline);
        assert!(!plan.restore_previous_pipeline);
        assert!(plan.stop_call_service);
        assert!(plan.restore_audio);
        let plan = hosted_teardown_plan(false, false);
        assert!(plan.stop_current_pipeline);
        assert!(plan.stop_call_service);
        assert!(plan.restore_audio);
    }
}

// slice6-falsify-fix: hosted-start verdicts, shared by
// `start_group_call` (normal group) and
// `host_escalated_group` (1:1 escalation) so the two can
// never swap rules again. Escalation must reach roster[1]
// (the current 1:1 peer) specifically; a normal group
// starts when any invitee is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostedGroupStart {
    Normal,
    Escalation,
}

fn hosted_group_reach_ok(start: HostedGroupStart, roster: &[String], reached: &[String]) -> bool {
    match start {
        HostedGroupStart::Normal => !reached.is_empty(),
        HostedGroupStart::Escalation => roster
            .get(1)
            .is_some_and(|peer| reached.iter().any(|identity| identity == peer)),
    }
}

// slice6-falsify-fix: leg-setup accounting. Only a
// successful leg clears the pipeline-owning first slot,
// so a failed first leg retries the next neighbour as
// first; zero created legs is never a started call.
#[derive(Debug)]
struct LegSetupTracker {
    first_pending: bool,
    created: usize,
}

impl LegSetupTracker {
    const fn new() -> Self {
        Self {
            first_pending: true,
            created: 0,
        }
    }

    const fn next_is_first(&self) -> bool {
        self.first_pending
    }

    const fn record(&mut self, success: bool) {
        if success {
            self.created += 1;
            self.first_pending = false;
        }
    }

    // Test-only count check: production only needs
    // `any_created` / `next_is_first` for the retry verdict.
    #[cfg(test)]
    const fn created(&self) -> usize {
        self.created
    }

    const fn any_created(&self) -> bool {
        self.created > 0
    }
}

// slice6-falsify-fix: what a failed hosted start must
// tear down. Leg PCs always close. With a live 1:1 to
// preserve (escalation), a replacement group pipeline is
// stopped and the 1:1 pipeline restored, and the call
// service / audio mode stay up for the 1:1. Without one
// (normal group), the group pipeline (and any pipeline
// it replaced), the foreground service and call audio
// mode all come down instead of leaking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools)] // independent teardown decisions, not a state machine
struct HostedTeardownPlan {
    close_leg_pcs: bool,
    stop_current_pipeline: bool,
    stop_previous_pipeline: bool,
    restore_previous_pipeline: bool,
    stop_call_service: bool,
    restore_audio: bool,
}

const fn hosted_teardown_plan(keep_one_to_one: bool, pipeline_changed: bool) -> HostedTeardownPlan {
    HostedTeardownPlan {
        close_leg_pcs: true,
        stop_current_pipeline: pipeline_changed || !keep_one_to_one,
        stop_previous_pipeline: pipeline_changed && !keep_one_to_one,
        restore_previous_pipeline: pipeline_changed && keep_one_to_one,
        stop_call_service: !keep_one_to_one,
        restore_audio: !keep_one_to_one,
    }
}

// slice6-falsify-fix: tear a failed hosted group session
// down completely: Leave to everyone who got the invite
// (no ringing stranded group), close every leg peer
// connection (manager `end` alone only drops the
// handles), stop/restore pipelines per the plan above,
// stop the foreground service and restore audio when no
// 1:1 call remains, and finish call history as failed.
async fn teardown_failed_hosted_group(
    state: &Arc<AppState>,
    call_id: Uuid,
    fork_seed: &[(String, Vec<String>)],
    reached: &[String],
    previous_pipeline: Option<&Arc<aether_media::MediaPipeline>>,
    keep_one_to_one: bool,
) {
    let current_pipeline = state
        .media_pipeline
        .lock()
        .ok()
        .and_then(|guard| guard.clone());
    let pipeline_changed = match (previous_pipeline, &current_pipeline) {
        (Some(previous), Some(current)) => !Arc::ptr_eq(previous, current),
        (None, None) => false,
        _ => true,
    };
    let plan = hosted_teardown_plan(keep_one_to_one, pipeline_changed);
    let leave = GroupCallFrame::signal(call_id, GroupCallSignal::Leave);
    for (invitee, devices) in fork_seed {
        if reached.contains(invitee) {
            for device in devices {
                send_frame(state, device, &leave).await;
            }
        }
    }
    if plan.close_leg_pcs {
        let leg_pcs: Vec<Arc<dyn PeerConnection>> = state.group_call.lock().map_or_else(
            |_| Vec::new(),
            |mut manager| {
                let mut pcs: Vec<Arc<dyn PeerConnection>> = manager
                    .legs
                    .values_mut()
                    .filter_map(|leg| leg.pc.take())
                    .collect();
                pcs.extend(manager.retired_leg_pcs.drain(..).map(|(_peer, pc)| pc));
                let _ = manager.end();
                pcs
            },
        );
        for pc in leg_pcs {
            let _ = pc.close().await;
        }
    } else if let Ok(mut manager) = state.group_call.lock() {
        let _ = manager.end();
    }
    if let Ok(mut buffer) = state.early_ice.lock() {
        buffer.clear_prefix(&format!("group:{call_id}:"));
    }
    if let Ok(mut book) = state.pending_in_call.lock() {
        book.forget_call(call_id);
    }
    // Swap the pipeline slot only if it still holds the
    // pipeline this start left there; a newer call's
    // pipeline is never touched.
    let pipeline_to_stop = state.media_pipeline.lock().ok().and_then(|mut guard| {
        let still_current = match (&*guard, &current_pipeline) {
            (Some(slot), Some(current)) => Arc::ptr_eq(slot, current),
            (None, None) => true,
            _ => false,
        };
        if !still_current {
            return None;
        }
        let taken = guard.take();
        if plan.restore_previous_pipeline {
            *guard = previous_pipeline.cloned();
        } else if !plan.stop_current_pipeline {
            guard.clone_from(&taken);
        }
        taken
    });
    if plan.stop_current_pipeline
        && let Some(pipeline) = pipeline_to_stop
    {
        pipeline.set_media_tap(None);
        pipeline.stop();
    }
    if plan.stop_previous_pipeline
        && let Some(previous) = previous_pipeline
    {
        previous.set_media_tap(None);
        previous.stop();
    }
    #[cfg(target_os = "android")]
    {
        if plan.stop_call_service {
            let _ = crate::android::stop_call_service();
        }
        if plan.restore_audio {
            let _ = crate::android::restore_audio_mode();
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = (plan.stop_call_service, plan.restore_audio);
    crate::calls_app::finish(
        state,
        call_id,
        aether_messaging::call_history::CallEndReason::SetupFailed,
    );
}

// slice6-falsify-fix: on a successful hosted start, stop
// the pipeline the first group leg replaced (the 1:1
// pipeline on escalation, any stale pipeline on a normal
// start): it has no Drop-stop, so its capture loops
// would keep sending to the old track.
fn stop_replaced_pipeline(
    state: &AppState,
    previous_pipeline: Option<&Arc<aether_media::MediaPipeline>>,
) {
    let Some(previous) = previous_pipeline else {
        return;
    };
    let current = state
        .media_pipeline
        .lock()
        .ok()
        .and_then(|guard| guard.clone());
    if current.is_some_and(|pipeline| !Arc::ptr_eq(&pipeline, previous)) {
        previous.set_media_tap(None);
        previous.stop();
    }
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
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn start_group_call(state: &Arc<AppState>, video: bool) -> Result<(), String> {
    // Whole call surface, not just a live 1:1: hosting
    // over a ringing/waiting invite (either kind) stranded
    // it behind the new session, and a second group dial
    // relied on the manager rejecting it later, after
    // readiness/history side effects.
    if crate::call_surface_busy(state, false) {
        return Err(
            "Finish the current call first, or answer/decline the ringing call.".to_string(),
        );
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
    // Roster is identity-level: member device ids collapse
    // to their identity, so one person is one slot however
    // many of their devices the group record names.
    let local_identity = own_identity(state);
    let member_identities =
        dedupe_roster_identities(&members, &local_identity, |id| canonical(state, id));
    let invitees = GroupCallManager::plan_invite(&local_identity, &member_identities, kind)?;
    // Request mic/camera and wait for the dialog decision:
    // granting starts this same group call (see
    // `wait_for_call_permissions`).
    let _ = crate::android::wait_for_call_permissions(video);
    // Group readiness gate (local facts, no probe): a
    // blocked verdict — permission off, always-relay with
    // no TURN, another call live, or zero reachable
    // members — fails here, before hosting/history/invites,
    // instead of ringing locally into legs that can never
    // seal or dial. A partial roster starts with the
    // reachable subset; the pill already showed the counts.
    let readiness = crate::group_call_readiness(state, &invitees, video);
    info!(
        "group call readiness: {:?} reachable {}/{} online {} blocker={:?} warning={:?}",
        readiness.verdict,
        readiness.reachable,
        readiness.total,
        readiness.online,
        readiness.blocker,
        readiness.top_warning
    );
    if let Some(error) = crate::group_call_readiness_error(&readiness, video) {
        warn!("group call refused by readiness check: {error}");
        return Err(error);
    }
    // slice6: roster-signed moderator set = host + group
    // owner/admins who are on this roster (canonical
    // identities, deduplicated).
    let moderators: Vec<String> = {
        let mut set = vec![local_identity.clone()];
        if let Some(record) = state
            .store
            .get_group_record(&conversation_id.to_string())
            .ok()
            .flatten()
        {
            let mut candidates: Vec<String> = record.admins.clone();
            if let Some(owner) = &record.owner_id {
                candidates.push(owner.clone());
            }
            for candidate in candidates {
                let identity = canonical(state, &candidate);
                if invitees.contains(&identity) && !set.contains(&identity) {
                    set.push(identity);
                }
            }
        }
        set
    };
    let call_id = Uuid::now_v7();
    let events = state
        .group_call
        .lock()
        .map_err(|_| "group call state unavailable".to_string())?
        .start_hosting_with_moderators(
            call_id,
            kind,
            &local_identity,
            &invitees,
            &moderators,
            now_millis(),
        )?;
    diag_begin_call(state, call_id, video, invitees.len() + 1);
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
    let mut roster = vec![local_identity.clone()];
    roster.extend(invitees.iter().cloned());
    let invite = GroupCallFrame::invite_with_moderators(
        call_id,
        Some(conversation_id),
        kind,
        local_identity.clone(),
        roster.clone(),     // slice6-falsify-fix: kept for the reach verdict
        moderators.clone(), // slice6 signed set
    );
    // Invite forking + joining-device pinning: ring every
    // known device of every invitee identity and pin that
    // exact set as the only devices that may join — the
    // seed below is taken before any invitee learns the
    // call id / tree seed, so an endpoint ground against
    // the seed and linked mid-invite is refused. First
    // Join per identity wins its roster slot, siblings are
    // cancelled (see `group_fork_app`).
    let fork_seed: Vec<(String, Vec<String>)> = invitees
        .iter()
        .map(|invitee| (invitee.clone(), identity_devices(state, invitee)))
        .collect();
    if let Ok(mut manager) = state.group_call.lock() {
        manager.note_host_fork(GroupForkBook::new(call_id, &fork_seed));
    }
    // Foreground call service, same as a 1:1 call: without
    // it a group call backgrounded mid-call loses mic/camera
    // access and has no ongoing-call notification. Started
    // now, while the hosting tap still has the app in the
    // foreground (Android 14+ refuses a mic/camera service
    // created from the background); stopped by
    // `end_call_cleanup` on every end path, and below when
    // no member was reached.
    #[cfg(target_os = "android")]
    {
        let _ = crate::android::start_call_service(video);
        // slice7: group calls get the same call audio mode
        // + default route as 1:1 (previously zero callers:
        // group audio ran in media mode on the loudspeaker).
        // Pre-call mode/speaker are saved by
        // `set_call_audio_mode` and restored by
        // `end_call_cleanup` / `end_group_call`.
        if !crate::android::set_call_audio_mode() {
            warn!("could not set Android call audio mode for group call");
        }
        let route = crate::android::apply_default_call_route(video);
        state.call_speakerphone.store(
            route == Some("speaker"),
            std::sync::atomic::Ordering::SeqCst,
        );
    }
    let state_for_work = state.clone();
    state.runtime.block_on(async move {
        // slice6-falsify-fix: normal group start. Reach is
        // tracked per identity and any reached invitee
        // starts the call — there is no privileged first
        // invitee here (that rule belongs to escalation,
        // where roster[1] is the live 1:1 peer). The
        // pipeline present before legs are created is
        // remembered so a replaced/stale pipeline is
        // stopped instead of leaking capture.
        let previous_pipeline = state_for_work
            .media_pipeline
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        let media_key = state_for_work
            .group_call
            .lock()
            .ok()
            .and_then(|manager| manager.media_key_frame());
        let authorship = state_for_work
            .group_call
            .lock()
            .ok()
            .and_then(|manager| manager.authorship_frame());
        let mut reached_identities: Vec<String> = Vec::new();
        for (invitee, devices) in &fork_seed {
            let mut identity_reached = false;
            for device in devices {
                if send_frame(&state_for_work, device, &invite).await {
                    identity_reached = true;
                    if let Some(frame) = &media_key {
                        send_frame(&state_for_work, device, frame).await;
                    }
                    if let Some(frame) = &authorship {
                        send_frame(&state_for_work, device, frame).await;
                    }
                }
            }
            if identity_reached {
                reached_identities.push(invitee.clone());
            }
        }
        if let Ok(mut manager) = state_for_work.group_call.lock() {
            manager.diag_note_invite_reached(reached_identities.len());
        }
        if !hosted_group_reach_ok(HostedGroupStart::Normal, &roster, &reached_identities) {
            // Nobody reached: tear the hosted session
            // down fully — leg PCs closed, pipeline
            // stopped, foreground service stopped and
            // call audio restored (no 1:1 remains).
            teardown_failed_hosted_group(
                &state_for_work,
                call_id,
                &fork_seed,
                &reached_identities,
                previous_pipeline.as_ref(),
                false,
            )
            .await;
            return Err(
                "Couldn't reach any group member — they may be offline. Try again when they're online."
                    .to_string(),
            );
        }
        let neighbors = state_for_work
            .group_call
            .lock()
            .map_or_else(|_| Vec::new(), |manager| manager.tree_neighbors());
        let mut legs = LegSetupTracker::new();
        for event in events {
            if let GroupCallEvent::PeerJoined { peer_id, we_offer } = event {
                if !neighbors.contains(&peer_id) {
                    continue;
                }
                let created = match Box::pin(create_leg(
                    &state_for_work,
                    &peer_id,
                    call_id,
                    kind,
                    we_offer,
                    legs.next_is_first(),
                ))
                .await
                {
                    Ok(()) => true,
                    Err(e) => {
                        warn!("group leg setup failed for {peer_id}: {e}");
                        false
                    }
                };
                legs.record(created);
            }
        }
        if !legs.any_created() {
            // Invites landed but no leg could be created:
            // a media-less hosted session must not strand
            // everyone who got the invite. Full teardown,
            // service/audio included.
            teardown_failed_hosted_group(
                &state_for_work,
                call_id,
                &fork_seed,
                &reached_identities,
                previous_pipeline.as_ref(),
                false,
            )
            .await;
            return Err(
                "Call couldn't start — the call setup failed on this device. Try again, and if it keeps failing, restart the app."
                    .to_string(),
            );
        }
        stop_replaced_pipeline(&state_for_work, previous_pipeline.as_ref());
        arm_relay_tree(&state_for_work);
        info!("group call started ({kind:?}, {} invitees)", invitees.len());
        Ok(())
    })
}

// slice6: host a group call escalated from a live 1:1
/// call. `roster` is the validated plan (local first,
/// then the 1:1 peer, then added invitees); moderators =
/// host only (no group record to take admins from). The
/// 1:1 call is untouched until the invite reaches the
/// current peer (roster[1]) and at least one leg is
/// created: otherwise the hosted session is torn down
/// here (slice6-falsify-fix) and the caller keeps the
/// 1:1 call, its pipeline, service and audio mode.
/// On success the caller ends the 1:1 leg (hangup) — the
/// peer rejoins through the group invite, never stranded
/// between the two.
///
/// # Errors
/// Human reason; the 1:1 call remains live on error.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn host_escalated_group(
    state: &Arc<AppState>,
    roster: &[String],
    kind: GroupCallKind,
) -> Result<Uuid, String> {
    let local_identity = own_identity(state);
    if roster.len() < 3 || roster.first() != Some(&local_identity) {
        return Err("Add at least one person to make this a group call.".to_string());
    }
    let invitees: Vec<String> = roster[1..].to_vec();
    // Capability gate: the current 1:1 peer and every
    // added invitee must understand escalation invites
    // (group invite itself is older, but the detach /
    // presence / moderation surface rides with it).
    for invitee in &invitees {
        if crate::capabilities_app::gate(state, invitee, "call_escalation")
            != aether_messaging::capabilities::CapabilityGate::Supported
        {
            return Err(format!(
                "{}'s app version does not support adding people to a call yet.",
                display_name_for(state, invitee)
            ));
        }
    }
    let call_id = Uuid::now_v7();
    let moderators = vec![local_identity.clone()];
    let events = state
        .group_call
        .lock()
        .map_err(|_| "group call state unavailable".to_string())?
        .start_hosting_with_moderators(
            call_id,
            kind,
            &local_identity,
            &invitees,
            &moderators,
            now_millis(),
        )?;
    diag_begin_call(state, call_id, kind == GroupCallKind::Video, roster.len());
    crate::calls_app::begin(
        state,
        call_id,
        "",
        "Group call",
        None,
        aether_messaging::call_history::HistoryDirection::Outgoing,
        crate::calls_app::history_media_group(kind),
    );
    let invite = GroupCallFrame::invite_with_moderators(
        call_id,
        None,
        kind,
        local_identity.clone(),
        roster.to_vec(),
        moderators,
    );
    let fork_seed: Vec<(String, Vec<String>)> = invitees
        .iter()
        .map(|invitee| (invitee.clone(), identity_devices(state, invitee)))
        .collect();
    if let Ok(mut manager) = state.group_call.lock() {
        manager.note_host_fork(GroupForkBook::new(call_id, &fork_seed));
    }
    // slice6-falsify-fix: owned roster for the async
    // reach verdict (roster[1] is the current 1:1 peer).
    let roster = roster.to_vec();
    let state_for_work = state.clone();
    state.runtime.block_on(async move {
        // slice6-falsify-fix: escalation rules live here,
        // not in `start_group_call` (which refuses a live
        // 1:1 and could never run them). Reach is tracked
        // per identity and the current 1:1 peer
        // (roster[1]) must be reached: reaching only the
        // added person used to count as success, then the
        // caller hung up the 1:1 and stranded that peer
        // outside both calls. The 1:1 pipeline is
        // remembered so it is stopped once a group leg
        // replaces it, and restored if setup fails after
        // a replacement.
        let previous_pipeline = state_for_work
            .media_pipeline
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        let media_key = state_for_work
            .group_call
            .lock()
            .ok()
            .and_then(|manager| manager.media_key_frame());
        let authorship = state_for_work
            .group_call
            .lock()
            .ok()
            .and_then(|manager| manager.authorship_frame());
        let mut reached_identities: Vec<String> = Vec::new();
        for (invitee, devices) in &fork_seed {
            let mut identity_reached = false;
            for device in devices {
                if send_frame(&state_for_work, device, &invite).await {
                    identity_reached = true;
                    if let Some(frame) = &media_key {
                        send_frame(&state_for_work, device, frame).await;
                    }
                    if let Some(frame) = &authorship {
                        send_frame(&state_for_work, device, frame).await;
                    }
                }
            }
            if identity_reached {
                reached_identities.push(invitee.clone());
            }
        }
        if let Ok(mut manager) = state_for_work.group_call.lock() {
            manager.diag_note_invite_reached(reached_identities.len());
        }
        if !hosted_group_reach_ok(HostedGroupStart::Escalation, &roster, &reached_identities) {
            // Current peer not reached: tear the hosted
            // session down (Leave to anyone who did get
            // the invite, leg PCs closed) and keep the
            // live 1:1 — pipeline, service and audio —
            // untouched.
            teardown_failed_hosted_group(
                &state_for_work,
                call_id,
                &fork_seed,
                &reached_identities,
                previous_pipeline.as_ref(),
                true,
            )
            .await;
            return Err(
                "Couldn't reach your current call peer to add people — the current call is unchanged."
                    .to_string(),
            );
        }
        let neighbors = state_for_work
            .group_call
            .lock()
            .map_or_else(|_| Vec::new(), |manager| manager.tree_neighbors());
        let mut legs = LegSetupTracker::new();
        for event in events {
            if let GroupCallEvent::PeerJoined { peer_id, we_offer } = event {
                if !neighbors.contains(&peer_id) {
                    continue;
                }
                // Only a successful first leg owns the
                // pipeline; a failed first leg retries the
                // next neighbour as first instead of
                // fanning out onto the 1:1 pipeline with
                // no primary.
                let created = match Box::pin(create_leg(
                    &state_for_work,
                    &peer_id,
                    call_id,
                    kind,
                    we_offer,
                    legs.next_is_first(),
                ))
                .await
                {
                    Ok(()) => true,
                    Err(e) => {
                        warn!("escalated group leg setup failed for {peer_id}: {e}");
                        false
                    }
                };
                legs.record(created);
            }
        }
        if !legs.any_created() {
            // No leg could be created: the group call
            // would strand everyone media-less while the
            // caller ended the working 1:1. Tear down,
            // tell reached invitees, restore the 1:1
            // pipeline if a failed leg replaced it, and
            // keep the 1:1 call itself.
            teardown_failed_hosted_group(
                &state_for_work,
                call_id,
                &fork_seed,
                &reached_identities,
                previous_pipeline.as_ref(),
                true,
            )
            .await;
            return Err(
                "Couldn't set up the group call — the current call is unchanged.".to_string(),
            );
        }
        // A group leg now owns a fresh pipeline: stop the
        // replaced 1:1 pipeline so its capture loops do
        // not keep sending to the hung-up 1:1 track.
        stop_replaced_pipeline(&state_for_work, previous_pipeline.as_ref());
        arm_relay_tree(&state_for_work);
        info!("1:1 call escalated to group call {call_id}");
        Ok(call_id)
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
    let frame = GroupCallFrame::signal(invite.call_id, GroupCallSignal::Decline);
    let state_for_work = state.clone();
    state.runtime.spawn(async move {
        send_frame_expanded(&state_for_work, &invite.host_id, &frame).await;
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
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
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
    // Group readiness gate on join, same local facts as
    // hosting: permission off / always-relay with no TURN /
    // another call live / no reachable roster member fails
    // fast and leaves the invite pending (grant the
    // permission or finish the other call, then accept
    // again inside the ring window) instead of consuming
    // the invite into legs that can never connect.
    let peek = state.group_call.lock().ok().and_then(|manager| {
        manager.pending_invite().map(|invite| {
            (
                invite
                    .members
                    .iter()
                    .filter(|m| m.as_str() != own_identity(state))
                    .cloned()
                    .collect::<Vec<_>>(),
                invite.call_kind == GroupCallKind::Video,
            )
        })
    });
    if let Some((roster, video)) = peek {
        // Request mic/camera and wait: granting joins this
        // same invite instead of refusing it.
        let _ = crate::android::wait_for_call_permissions(video);
        let readiness = crate::group_call_readiness_with_busy(
            state,
            &roster,
            video,
            crate::call_surface_busy_excluding(state, false, true),
        );
        info!(
            "group join readiness: {:?} reachable {}/{} blocker={:?} warning={:?}",
            readiness.verdict,
            readiness.reachable,
            readiness.total,
            readiness.blocker,
            readiness.top_warning
        );
        if let Some(error) = crate::group_call_readiness_error(&readiness, video) {
            warn!("group join refused by readiness check: {error}");
            return Err(error);
        }
    }
    state.push.ringtone().stop_ringing();
    let (invite, events) = match state
        .group_call
        .lock()
        .map_err(|_| "group call state unavailable".to_string())?
        .accept_invite(&own_identity(state), now_millis())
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
    diag_begin_call(
        state,
        invite.call_id,
        invite.call_kind == GroupCallKind::Video,
        invite.members.len(),
    );
    crate::calls_app::note_group_answered(state, invite.call_id);
    // Forked siblings stop ringing and record
    // answered-elsewhere, never missed.
    if let Some(snapshot) = crate::calls_app::group_snapshot(state, invite.call_id) {
        crate::linked_devices_app::sync_call_answered_to_own_devices(state, &snapshot);
    }
    // Foreground call service on join, same as hosting
    // above and 1:1 answering.
    #[cfg(target_os = "android")]
    {
        let _ = crate::android::start_call_service(invite.call_kind == GroupCallKind::Video);
        // slice7: call audio mode + default route on join,
        // same as hosting / 1:1 answering.
        if !crate::android::set_call_audio_mode() {
            warn!("could not set Android call audio mode for group call");
        }
        let route =
            crate::android::apply_default_call_route(invite.call_kind == GroupCallKind::Video);
        state.call_speakerphone.store(
            route == Some("speaker"),
            std::sync::atomic::Ordering::SeqCst,
        );
    }
    let state_for_work = state.clone();
    state.runtime.block_on(async move {
        let join = GroupCallFrame::signal(invite.call_id, GroupCallSignal::Join);
        let authorship = state_for_work
            .group_call
            .lock()
            .ok()
            .and_then(|manager| manager.authorship_frame());
        // Join + authorship to every device of every roster
        // identity: whichever device joined for an identity
        // learns our binding and pins our key, and a still-
        // ringing sibling that later wins already holds
        // both. Duplicate joins are deduped per identity by
        // each receiver's fork book.
        for member in &invite.members {
            if member != &own_identity(&state_for_work) {
                send_frame_expanded(&state_for_work, member, &join).await;
                if let Some(frame) = &authorship {
                    send_frame_expanded(&state_for_work, member, frame).await;
                }
            }
        }
        // Legs only to tree neighbours: parent first (the
        // pipeline leg — for a deep node that is not the
        // host), then children. The rest of the roster is
        // reached by forwarding.
        let neighbors = state_for_work
            .group_call
            .lock()
            .map_or_else(|_| Vec::new(), |manager| manager.tree_neighbors());
        let mut offers: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
        offers.insert(
            invite.host_id.clone(),
            own_identity(&state_for_work) < invite.host_id,
        );
        for event in events {
            if let GroupCallEvent::PeerJoined { peer_id, we_offer } = event {
                offers.insert(peer_id, we_offer);
            }
        }
        let mut first = true;
        for neighbor in &neighbors {
            let we_offer = offers
                .get(neighbor)
                .copied()
                .unwrap_or_else(|| own_identity(&state_for_work).as_str() < neighbor.as_str());
            if let Err(e) = Box::pin(create_leg(
                &state_for_work,
                neighbor,
                invite.call_id,
                invite.call_kind,
                we_offer,
                first,
            ))
            .await
            {
                warn!("group neighbour leg setup failed for {neighbor}: {e}");
            }
            first = false;
        }
        arm_relay_tree(&state_for_work);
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
    let frame = GroupCallFrame::signal(invite.call_id, GroupCallSignal::Decline);
    let state_for_work = state.clone();
    state.runtime.spawn(async move {
        send_frame_expanded(&state_for_work, &invite.host_id, &frame).await;
    });
    true
}

/// Expire a waiting group invite whose ring timeout ran
/// out: record it as a missed call and tell the host
/// (Decline). No ringtone stops — the waiting invite
/// never rang over the live call. Returns `true` when an
/// invite expired.
pub fn expire_waiting_group_invite(state: &Arc<AppState>) -> bool {
    let invite = state
        .group_call
        .lock()
        .ok()
        .and_then(|mut manager| manager.expire_waiting_invite(now_millis()));
    let Some(invite) = invite else {
        return false;
    };
    crate::calls_app::finish(
        state,
        invite.call_id,
        aether_messaging::call_history::CallEndReason::Timeout,
    );
    info!(
        "waiting group call invite from {} expired unanswered",
        invite.host_id
    );
    let frame = GroupCallFrame::signal(invite.call_id, GroupCallSignal::Decline);
    let state_for_work = state.clone();
    state.runtime.spawn(async move {
        send_frame_expanded(&state_for_work, &invite.host_id, &frame).await;
    });
    true
}

/// Decline the waiting group invite (tells the host),
/// leaving the live call untouched. Returns `true` when
/// an invite was waiting.
pub fn decline_waiting_group_invite(state: &Arc<AppState>) -> bool {
    if expire_waiting_group_invite(state) {
        return true;
    }
    let invite = state
        .group_call
        .lock()
        .ok()
        .and_then(|mut manager| manager.decline_waiting_invite());
    let Some(invite) = invite else {
        return false;
    };
    crate::calls_app::finish(
        state,
        invite.call_id,
        aether_messaging::call_history::CallEndReason::DeclinedLocally,
    );
    let frame = GroupCallFrame::signal(invite.call_id, GroupCallSignal::Decline);
    info!("declined waiting group call invite from {}", invite.host_id);
    let state_for_work = state.clone();
    state.runtime.spawn(async move {
        send_frame_expanded(&state_for_work, &invite.host_id, &frame).await;
    });
    true
}

/// The foreground freed up while a group invite was
/// waiting: it becomes the normal ringing invite (unless
/// a notification profile silences the ring, exactly like
/// a fresh invite). Returns `true` when one promoted.
pub fn promote_waiting_group_invite(state: &Arc<AppState>) -> bool {
    if expire_waiting_group_invite(state) {
        return false;
    }
    let invite = state
        .group_call
        .lock()
        .ok()
        .and_then(|mut manager| manager.promote_waiting_invite(now_millis()));
    let Some(invite) = invite else {
        return false;
    };
    if crate::notification_profiles_app::group_call_suppressed(
        state,
        invite.group_id,
        &invite.host_id,
    ) {
        info!("promoted waiting group call ring silenced by notification profile");
    } else {
        let _ = state
            .push
            .ringtone()
            .start_ringing(&display_name_for(state, &invite.host_id));
    }
    crate::push::sync_incoming_call_notification(state);
    // Now actually ringing (waiting never acked): tell
    // the host, with retransmits while still pending.
    spawn_group_ringing_ack(state, &invite.host_id, invite.call_id);
    info!(
        "waiting group call invite from {} promoted to incoming",
        invite.host_id
    );
    true
}

/// Ack the host that this device is ringing for their
/// group invite, retransmitting while the invite is still
/// pending here: a single lost ack would leave the host
/// roster on "invited" for the whole ring (their invite
/// retransmit is replay-rejected here and cannot re-trigger
/// an ack). Each attempt is freshly signed (new nonce), so
/// duplicates are idempotent on the host, never replay
/// drops that matter. Stops when the invite settles.
fn spawn_group_ringing_ack(state: &Arc<AppState>, host_id: &str, call_id: Uuid) {
    let state = state.clone();
    let host_id = host_id.to_string();
    let runtime = state.runtime.handle().clone();
    runtime.spawn(async move {
        for delay_secs in [0_u64, 2, 4, 8, 15] {
            if delay_secs > 0 {
                tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
            }
            let still_ringing = state.group_call.lock().is_ok_and(|manager| {
                manager
                    .pending_invite()
                    .is_some_and(|invite| invite.call_id == call_id && invite.host_id == host_id)
            });
            if !still_ringing {
                return;
            }
            let frame = GroupCallFrame::signal(call_id, GroupCallSignal::Ringing);
            send_frame_expanded(&state, &host_id, &frame).await;
        }
    });
}

/// End the live group call: `Leave` fan-out, leg teardown,
/// media cleanup. Returns `true` when a call was live.
pub fn end_group_call(state: &Arc<AppState>) -> bool {
    let (peers, call_id, pending_id) = state.group_call.lock().map_or_else(
        |_| (Vec::new(), Uuid::nil(), None),
        |mut manager| {
            let call_id = manager
                .session()
                .map_or_else(Uuid::nil, aether_media::GroupCallSession::id);
            let pending_id = manager.pending_invite().map(|invite| invite.call_id);
            (manager.end(), call_id, pending_id)
        },
    );
    if let Ok(mut buffer) = state.early_ice.lock() {
        buffer.clear_prefix(&format!("group:{call_id}:"));
        if let Some(pending_id) = pending_id {
            buffer.clear_prefix(&format!("group:{pending_id}:"));
        }
    }
    // slice6: in-call replay book forgets this call —
    // leg-change replay must not fire for a dead call
    // (detach replays before ending; see lib).
    if call_id != Uuid::nil()
        && let Ok(mut book) = state.pending_in_call.lock()
    {
        book.forget_call(call_id);
    }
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
        // slice7: still restore audio mode/route (and stop
        // the pipeline/service) when ending a group call
        // nobody else had joined yet.
        if call_id != Uuid::nil() {
            crate::end_call_cleanup(state);
        }
        return call_id != Uuid::nil() || pending_id.is_some();
    }
    let state_for_work = state.clone();
    state.runtime.spawn(async move {
        for peer in &peers {
            // Signed per recipient like every roster signal;
            // the old direct-seal path bypassed send_frame.
            let frame = GroupCallFrame::signal(call_id, GroupCallSignal::Leave);
            send_frame(&state_for_work, peer, &frame).await;
        }
    });
    crate::end_call_cleanup(state);
    info!("group call ended");
    true
}

/// Handle one incoming group-call frame. Returns `true`
/// when the UI should refresh.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub async fn handle_group_call_frame(
    state: &Arc<AppState>,
    peer_id: &str,
    frame: GroupCallFrame,
) -> bool {
    // Hybrid signature + expiry + recipient binding + nonce
    // replay, before any invite rings or roster signal
    // applies. Leg envelopes verify in their own arm.
    if !verify_frame_from(state, peer_id, &frame) {
        return false;
    }
    let frame_call_id = frame.call_id();
    match frame {
        GroupCallFrame::Invite { invite } => {
            // Second layer of the accepted-contact gate
            // (the first is in `verify_frame_from`, before
            // signature verification): nothing below — roster
            // gossip forwarding, busy-decline, history, ring —
            // may run for a host who may not ring this device.
            if !group_invite_may_ring(state, peer_id, &invite) {
                info!("group invite from {peer_id} dropped: not an accepted contact");
                return false;
            }
            // A host already proven to have equivocated on
            // this call never rings us again, even if the
            // gossip cross-check below cannot run (host key
            // unavailable): the tombstone alone refuses.
            if state
                .group_call
                .lock()
                .is_ok_and(|manager| manager.roster_equivocated(frame_call_id, &invite.host_id))
            {
                warn!(
                    "group invite from {peer_id} dropped: host equivocated on roster {frame_call_id}"
                );
                let decline = GroupCallFrame::signal(frame_call_id, GroupCallSignal::Decline);
                send_frame(state, peer_id, &decline).await;
                return true;
            }
            // Roster gossip: cross-check our copy against
            // every gossiped copy for this call, then forward
            // our copy to the other members so they can do
            // the same. A host who signed a different roster
            // for someone else is caught here (or when their
            // gossip reaches us) instead of meshing split.
            if let Ok(public) = state.session.peer_signing_public(peer_id) {
                let verdict = state
                    .group_call
                    .lock()
                    .map_or(GossipVerdict::Consistent, |mut m| {
                        m.observe_roster(
                            invite.clone(),
                            &public,
                            now_millis(),
                            &own_identity(state),
                        )
                    });
                if matches!(
                    verdict,
                    GossipVerdict::Equivocation(_) | GossipVerdict::AlreadyEquivocated
                ) {
                    warn!(
                        "group invite from {peer_id} dropped: host equivocated on roster {}",
                        invite.call_id
                    );
                    let decline = GroupCallFrame::signal(invite.call_id, GroupCallSignal::Decline);
                    send_frame(state, peer_id, &decline).await;
                    return true;
                }
                let gossip = GroupCallFrame::RosterGossip {
                    invite: invite.clone(),
                };
                // Gossip to every device of every other
                // roster identity, so the device that joins
                // for an identity can cross-check too.
                let targets: Vec<String> = invite
                    .members
                    .iter()
                    .filter(|m| *m != &invite.host_id && *m != &own_identity(state))
                    .flat_map(|m| identity_devices(state, m))
                    .collect();
                let state_for_gossip = state.clone();
                state.runtime.spawn(async move {
                    for target in &targets {
                        send_frame(&state_for_gossip, target, &gossip).await;
                    }
                });
            }
            let SignedGroupInvite {
                call_id,
                group_id,
                call_kind,
                host_id,
                members,
                moderators, // slice6 signed set
                ..
            } = invite;
            // The frame sender must be the claimed host, and
            // we must actually be on the roster.
            if host_id != canonical(state, peer_id)
                || !members.iter().any(|m| m == &own_identity(state))
            {
                warn!("rejected group invite from {peer_id}: host/roster mismatch");
                return false;
            }
            // Call waiting: while a call is live (1:1 or
            // group) or an incoming call is already ringing,
            // the invite waits on a banner over it instead of
            // being busy-declined — the same choice a second
            // 1:1 caller gets. Only one call waits across
            // both kinds; a further invite is busy-declined
            // (missed in history).
            let busy = crate::has_live_call(state)
                || state
                    .pending_call_offer
                    .lock()
                    .is_ok_and(|guard| guard.is_some())
                || state
                    .group_call
                    .lock()
                    .is_ok_and(|manager| manager.is_active() || manager.pending_invite().is_some());
            let same_waiting = state.group_call.lock().is_ok_and(|manager| {
                manager
                    .waiting_invite()
                    .is_some_and(|invite| invite.call_id == call_id && invite.host_id == host_id)
            });
            let waiting_occupied = state
                .waiting_call_offer
                .lock()
                .is_ok_and(|guard| guard.is_some())
                || state
                    .group_call
                    .lock()
                    .is_ok_and(|manager| manager.waiting_invite().is_some());
            // Pin eligible joining devices at first receipt
            // (see `pinned_device_snapshot`); a refresh
            // keeps the original snapshot in `note_*_invite`.
            let pinned_devices = pinned_device_snapshot(state, &members);
            let mut decision =
                crate::call_waiting_app::decide_group_invite(busy, waiting_occupied, same_waiting);
            // Flood guard, shared with 1:1 offers: a new
            // ring/wait episode needs budget; refreshing the
            // waiting invite never counts. Over budget the
            // invite is busy-declined below — missed in
            // history, no ring, no screen takeover.
            let new_episode = matches!(
                decision,
                crate::call_waiting_app::WaitingDecision::RingNormally
                    | crate::call_waiting_app::WaitingDecision::Wait
            );
            if new_episode && !state.admit_incoming_episode(peer_id) {
                info!("incoming group call from {peer_id} suppressed by flood guard");
                decision = crate::call_waiting_app::WaitingDecision::BusyDecline;
            }
            if decision == crate::call_waiting_app::WaitingDecision::BusyDecline {
                let decline = GroupCallFrame::signal(call_id, GroupCallSignal::Decline);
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
            if matches!(
                decision,
                crate::call_waiting_app::WaitingDecision::Wait
                    | crate::call_waiting_app::WaitingDecision::RefreshWaiting
            ) {
                let invite = PendingGroupInvite {
                    host_id,
                    group_id,
                    call_id,
                    call_kind,
                    members,
                    moderators: moderators.clone(), // slice6
                    received_millis: now_millis(),
                    pinned_devices,
                };
                let noted = state.group_call.lock().map_or_else(
                    |_| Err("lock".to_string()),
                    |mut m| m.note_waiting_invite(invite),
                );
                return match noted {
                    Ok(()) => {
                        if decision == crate::call_waiting_app::WaitingDecision::Wait {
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
                        }
                        // No ringtone over a live call: the
                        // banner + history entry are the
                        // signal, exactly like a waiting 1:1
                        // caller.
                        info!("waiting group call invite from {peer_id} — banner over live call");
                        true
                    }
                    Err(reason) => {
                        // The waiting slot filled between the
                        // decision and here (or the lock was
                        // poisoned): this invite is a third
                        // caller, busy-declined — and, like
                        // every busy decline, missed in
                        // history. It used to be declined
                        // silently with no record at all.
                        warn!("declined waiting group invite from {peer_id}: {reason}");
                        let decline = GroupCallFrame::signal(call_id, GroupCallSignal::Decline);
                        send_frame(state, peer_id, &decline).await;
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
                        true
                    }
                };
            }
            let invite = PendingGroupInvite {
                host_id: host_id.clone(),
                group_id,
                call_id,
                call_kind,
                members,
                moderators, // slice6
                // A re-invite after this process died mid-ring
                // keeps the persisted episode's ring clock.
                received_millis: crate::push::recovered_ring_received(
                    state,
                    peer_id,
                    &group_id.map_or_else(String::new, |id| id.to_string()),
                    &call_id.to_string(),
                )
                .unwrap_or_else(now_millis),
                pinned_devices,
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
                    // An active notification profile silences
                    // the group-call ring exactly like a 1:1
                    // call (the group chat as allowed
                    // exception, or allow-calls, still rings);
                    // the invite itself still waits on the
                    // incoming-call screen and expires as
                    // missed as usual.
                    if crate::notification_profiles_app::group_call_suppressed(
                        state, group_id, peer_id,
                    ) {
                        info!("incoming group call ring silenced by notification profile");
                    } else {
                        let _ = state
                            .push
                            .ringtone()
                            .start_ringing(&display_name_for(state, peer_id));
                    }
                    // Backgrounded: CallStyle + full-screen
                    // notification, exactly like a 1:1 ring.
                    crate::push::sync_incoming_call_notification(state);
                    // Ring surface is up: ack the host so
                    // their roster may show "ringing" for us
                    // (never before this confirmation).
                    spawn_group_ringing_ack(state, &host_id, call_id);
                    true
                }
                Err(reason) => {
                    warn!("declined group invite from {peer_id}: {reason}");
                    if reason.contains("already in a group call")
                        || reason.contains("already ringing")
                    {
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
                    let decline = GroupCallFrame::signal(call_id, GroupCallSignal::Decline);
                    send_frame(state, peer_id, &decline).await;
                    false
                }
            }
        }
        GroupCallFrame::Signal { signal: signed } => {
            let call_id = signed.call_id;
            let signal = signed.signal;
            // Host cancelling while our invite is still
            // pending: a missed group call, invite cleared.
            let pending_host = state.group_call.lock().ok().and_then(|manager| {
                manager
                    .pending_invite()
                    .filter(|invite| invite.call_id == call_id)
                    .map(|invite| invite.host_id.clone())
            });
            if let Some(host_id) = pending_host
                && host_id == canonical(state, peer_id)
                && matches!(signal, GroupCallSignal::Leave)
            {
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
            // Host cancelling while the invite is in the
            // waiting slot: banner clears, missed in
            // history, live call untouched (no ringtone to
            // stop — it never rang).
            let waiting_host = state.group_call.lock().ok().and_then(|manager| {
                manager
                    .waiting_invite()
                    .filter(|invite| invite.call_id == call_id)
                    .map(|invite| invite.host_id.clone())
            });
            if let Some(host_id) = waiting_host
                && host_id == canonical(state, peer_id)
                && matches!(signal, GroupCallSignal::Leave)
            {
                if let Ok(mut manager) = state.group_call.lock() {
                    let _ = manager.decline_waiting_invite();
                }
                crate::calls_app::finish(
                    state,
                    call_id,
                    aether_messaging::call_history::CallEndReason::PeerHangup,
                );
                return true;
            }
            // Identity-level dedupe (invite forking): the
            // roster slot belongs to the sender's identity,
            // whichever device signals. First Join wins and
            // the host cancels the identity's other ringing
            // devices; a duplicate Join is told to leave and
            // never applied; one device declining keeps the
            // identity ringing on its other devices; signals
            // from a non-joined sibling of a joined identity
            // can never tear the slot down.
            let sender_identity = canonical(state, peer_id);
            let winner = state
                .group_call
                .lock()
                .ok()
                .and_then(|m| m.fork_winner(&sender_identity));
            if let Some(winner_device) = &winner
                && winner_device != peer_id
                && !matches!(signal, GroupCallSignal::Join)
            {
                info!(
                    "group signal from {peer_id} ignored: {sender_identity} joined on another device"
                );
                return false;
            }
            match &signal {
                GroupCallSignal::Join => {
                    let invited = state.group_call.lock().is_ok_and(|m| {
                        m.session().is_some_and(|session| {
                            session.id() == call_id
                                && session.participant(&sender_identity).is_some()
                        })
                    });
                    let decision = state
                        .group_call
                        .lock()
                        .map_or(JoinDecision::NotInvited, |mut m| {
                            m.fork_on_join(call_id, &sender_identity, peer_id, invited)
                        });
                    match decision {
                        JoinDecision::Winner { cancel } => {
                            let we_host = state.group_call.lock().is_ok_and(|m| {
                                m.session()
                                    .is_some_and(|session| session.host_id() == own_identity(state))
                            });
                            if we_host {
                                let cancel_frame =
                                    GroupCallFrame::signal(call_id, GroupCallSignal::Leave);
                                for device in &cancel {
                                    send_frame(state, device, &cancel_frame).await;
                                }
                            }
                            let already_joined = state.group_call.lock().is_ok_and(|m| {
                                m.session().is_some_and(|session| {
                                    session.participant(&sender_identity).is_some_and(|p| {
                                        matches!(p.leg, LegState::Connecting | LegState::Connected)
                                    })
                                })
                            });
                            if already_joined && cancel.is_empty() {
                                return false;
                            }
                        }
                        JoinDecision::Duplicate => {
                            info!(
                                "duplicate group join from {peer_id}: {sender_identity} already joined on another device"
                            );
                            let leave = GroupCallFrame::signal(call_id, GroupCallSignal::Leave);
                            send_frame(state, peer_id, &leave).await;
                            return true;
                        }
                        JoinDecision::UnpinnedDevice => {
                            // Linked after the invite pinned
                            // the eligible set (the tree seed
                            // was already disclosed): never
                            // applied, no epoch rotation, the
                            // identity keeps ringing on its
                            // pinned devices.
                            info!(
                                "group join from {peer_id} refused: device not pinned at invite time for {sender_identity}"
                            );
                            let leave = GroupCallFrame::signal(call_id, GroupCallSignal::Leave);
                            send_frame(state, peer_id, &leave).await;
                            return true;
                        }
                        JoinDecision::NotInvited => return false,
                    }
                }
                GroupCallSignal::Decline => {
                    let decision = state
                        .group_call
                        .lock()
                        .map_or(DeclineDecision::Ignore, |mut m| {
                            m.fork_on_decline(&sender_identity, peer_id)
                        });
                    if matches!(decision, DeclineDecision::LegDeclined { .. }) {
                        info!(
                            "group decline from {peer_id}: {sender_identity} still ringing on other devices"
                        );
                        return true;
                    }
                }
                GroupCallSignal::Leave => {
                    if let Ok(mut manager) = state.group_call.lock() {
                        manager.fork_on_leave(&sender_identity);
                    }
                }
                _ => {}
            }
            // slice6-falsify-fix (P0-4): a moderator's
            // epoch-rotation retry is the authorized kick
            // order re-sent to the host for a target already
            // Left here. The core refuses to re-apply it, so
            // route it to the host retry action first: rotate
            // if this removal never got its rotation, else
            // re-send the current epoch to the requester.
            // A kick for a still-joined target falls through
            // to normal authorized apply below.
            if let GroupCallSignal::Moderation {
                order: ModerationOrder::Kick { target },
            } = &signal
            {
                let action = state.group_call.lock().ok().and_then(|mut manager| {
                    manager.epoch_rotation_retry_action(
                        &own_identity(state),
                        &sender_identity,
                        target,
                    )
                });
                if let Some((frame, recipients)) = action {
                    for recipient in &recipients {
                        send_frame_to_identity(state, recipient, &frame).await;
                    }
                    arm_relay_tree(state);
                    info!("epoch rotation retry from {peer_id} for removed {target} answered");
                    return true;
                }
            }
            // slice6-falsify-fix (P0-3/P0-4): presence before
            // apply, so a detached participant returning to
            // Active is recognised below (they were excluded
            // from epoch distribution while detached).
            let previous_presence = state.group_call.lock().ok().and_then(|manager| {
                manager
                    .session()
                    .and_then(|session| session.participant(&sender_identity))
                    .map(|participant| participant.presence)
            });
            let event = state.group_call.lock().ok().and_then(|mut manager| {
                manager
                    .apply_signal(&sender_identity, &signal, now_millis())
                    .map_err(|e| warn!("group signal from {peer_id} rejected: {e}"))
                    .ok()
                    .flatten()
            });
            // slice6: moderation addressed to us.
            // MuteRequest is target-enforced here: mute
            // locally (visibly, pipeline + roster) and
            // announce MediaState so every roster shows the
            // mute we actually applied — the moderator
            // never flipped our entry directly.
            if let Some(GroupCallEvent::MuteRequested { by }) = &event {
                info!("moderator {by} asked us to mute; muting locally");
                if let Some(pipeline) = state
                    .media_pipeline
                    .lock()
                    .ok()
                    .and_then(|guard| guard.clone())
                {
                    pipeline.set_muted(true);
                }
                let video_on = state.group_call.lock().is_ok_and(|m| {
                    m.session().is_some_and(|session| {
                        session
                            .participant(session.local_id())
                            .is_some_and(|local| local.video_on)
                    })
                });
                broadcast_local_media_state(state, true, video_on);
            }
            // slice6: kicked by a moderator: leave now.
            // slice6-falsify-fix (P0-4): the epoch excludes
            // us only once the host completes the rotation;
            // until then the remaining members queue/surface
            // it and must not claim otherwise. History ends
            // as a peer-ended call.
            if let Some(GroupCallEvent::Kicked { by }) = &event {
                info!("removed from group call by moderator {by}");
                end_group_call(state);
                return true;
            }
            if let Some(GroupCallEvent::PeerLeft { peer_id: left }) = &event
                && let Some(pipeline) = state
                    .media_pipeline
                    .lock()
                    .ok()
                    .and_then(|guard| guard.clone())
            {
                pipeline.detach_remote_leg(left);
            }
            // slice6-falsify-fix (P0-3): presence changes
            // reshape the relay tree and the allowed-source
            // roster, so re-arm the pipeline on every
            // PresenceChanged — the old path never armed
            // here, leaving a stepped-away/detached peer in
            // the pipeline roster (and a returned peer out
            // of it) until some unrelated join/leave. A
            // presence signal also reconciles legs to the
            // reshaped tree; a pin (same event) only re-arms.
            if matches!(event, Some(GroupCallEvent::PresenceChanged { .. })) {
                if let GroupCallSignal::Presence { presence } = &signal {
                    let (kind, call_id) = state.group_call.lock().map_or_else(
                        |_| (GroupCallKind::Audio, Uuid::nil()),
                        |m| {
                            m.session()
                                .map_or((GroupCallKind::Audio, Uuid::nil()), |s| (s.kind(), s.id()))
                        },
                    );
                    if call_id != Uuid::nil() {
                        Box::pin(reconcile_legs(state, call_id, kind, None)).await;
                    }
                    arm_relay_tree(state);
                    // Detached return: epoch distribution
                    // excluded them while detached, so the
                    // host re-sends the current epoch to the
                    // returner only. Stepped-away members were
                    // recipients all along and need nothing.
                    // A non-host does nothing here — the host
                    // received the same Presence broadcast.
                    if previous_presence == Some(ParticipantPresence::Detached)
                        && *presence == ParticipantPresence::Active
                    {
                        let frame = state.group_call.lock().ok().and_then(|manager| {
                            manager
                                .session()
                                .filter(|session| session.host_id() == own_identity(state))
                                .and_then(|_| manager.media_key_frame())
                        });
                        if let Some(frame) = frame {
                            send_frame_to_identity(state, &sender_identity, &frame).await;
                            info!("current epoch re-sent to returned participant {peer_id}");
                        }
                    }
                } else {
                    arm_relay_tree(state);
                }
            }
            if matches!(
                event,
                Some(GroupCallEvent::PeerJoined { .. } | GroupCallEvent::PeerLeft { .. })
            ) {
                // Tree repair: create legs for new
                // neighbours (a joiner may become our child,
                // a leaver's children may reparent to us),
                // close legs repair moved away.
                let (kind, call_id) = state.group_call.lock().map_or_else(
                    |_| (GroupCallKind::Audio, Uuid::nil()),
                    |m| {
                        m.session()
                            .map_or((GroupCallKind::Audio, Uuid::nil()), |s| (s.kind(), s.id()))
                    },
                );
                if call_id != Uuid::nil() {
                    // The joiner is named so repair re-offers
                    // on their leg: our invite-time offer
                    // reached them while ringing, with no
                    // session to answer on, and was dropped.
                    let joined = match &event {
                        Some(GroupCallEvent::PeerJoined { peer_id, .. }) => Some(peer_id.as_str()),
                        _ => None,
                    };
                    Box::pin(reconcile_legs(state, call_id, kind, joined)).await;
                }
                // SFrame epoch rotation: a joiner must not
                // read pre-join media and a leaver/decliner
                // (who held the old secret) must not read
                // what follows. Host rotates and redistributes
                // to joined, non-detached recipients over
                // each member's sealed channel.
                // slice6-falsify-fix (P0-4): when rotation
                // cannot complete here — we are not the host
                // (kick/leave with the host offline) or host
                // rotation failed — queue it for retry and
                // surface it; exclusion is not complete and
                // no comment/UI may claim it is.
                let removed_peer = match &event {
                    Some(GroupCallEvent::PeerLeft { peer_id }) => Some(peer_id.clone()),
                    _ => None,
                };
                let rotated = state.group_call.lock().ok().and_then(|mut manager| {
                    manager
                        .rotate_media_key_for_removal(&own_identity(state), removed_peer.as_deref())
                });
                if rotated.is_none() {
                    let we_host = state.group_call.lock().is_ok_and(|manager| {
                        manager
                            .session()
                            .is_some_and(|session| session.host_id() == own_identity(state))
                    });
                    if removed_peer.is_some() || we_host {
                        let retry_order = removed_peer.as_ref().and_then(|left| {
                            state.group_call.lock().ok().and_then(|manager| {
                                manager.session().and_then(|session| {
                                    session.local_is_moderator().then(|| ModerationOrder::Kick {
                                        target: left.clone(),
                                    })
                                })
                            })
                        });
                        if let Ok(mut manager) = state.group_call.lock() {
                            manager.queue_epoch_rotation(
                                removed_peer.as_deref(),
                                retry_order,
                                now_millis(),
                            );
                        }
                        warn!(
                            "epoch rotation queued incomplete (removed={removed_peer:?}, we_host={we_host}); exclusion not yet effective"
                        );
                    }
                }
                if let Some((frame, recipients)) = rotated {
                    // Re-announce our authorship key with the
                    // rotation: a joiner who missed earlier
                    // announcements (or whose copy expired
                    // while ringing) pins it now; same key, so
                    // existing pins are untouched.
                    let authorship = state
                        .group_call
                        .lock()
                        .ok()
                        .and_then(|manager| manager.authorship_frame());
                    for recipient in &recipients {
                        // Rotated secret only to each identity's
                        // joined device: cancelled siblings keep
                        // the old epoch and cannot read on.
                        send_frame_to_identity(state, recipient, &frame).await;
                        if let Some(frame) = &authorship {
                            send_frame_to_identity(state, recipient, frame).await;
                        }
                    }
                    arm_relay_tree(state);
                }
            }
            true
        }
        GroupCallFrame::MediaKey {
            call_id,
            epoch,
            secret_hex,
        } => {
            let Some(secret) = secret_from_hex(&secret_hex) else {
                warn!("rejected malformed group media key from {peer_id}");
                return false;
            };
            let installed = state.group_call.lock().is_ok_and(|mut manager| {
                manager.install_media_key(&canonical(state, peer_id), call_id, epoch, secret)
            });
            if !installed {
                warn!(
                    "rejected group media key from {peer_id}: not the host of this call, or stale epoch"
                );
                return false;
            }
            arm_relay_tree(state);
            info!("group call media key epoch {epoch} installed (SFrame armed)");
            true
        }
        GroupCallFrame::RosterGossip { invite } => {
            // Verified as host-signed evidence in
            // `verify_frame_from`; now cross-check it.
            let Some(public) = state.session.peer_signing_public(&invite.host_id).ok() else {
                return false;
            };
            let call_id = invite.call_id;
            let host_id = invite.host_id.clone();
            let verdict = state
                .group_call
                .lock()
                .map_or(GossipVerdict::Consistent, |mut m| {
                    m.observe_roster(invite, &public, now_millis(), &own_identity(state))
                });
            match verdict {
                GossipVerdict::Equivocation(_) | GossipVerdict::AlreadyEquivocated => {
                    warn!("roster equivocation by {host_id} on call {call_id}");
                    // Never mesh into a split roster: drop a
                    // ringing/waiting invite for this call, or
                    // leave the live call if we already joined.
                    let live = state
                        .group_call
                        .lock()
                        .is_ok_and(|m| m.session().is_some_and(|s| s.id() == call_id));
                    if live {
                        end_group_call(state);
                    } else {
                        let dropped = state.group_call.lock().is_ok_and(|mut m| {
                            let mut any = false;
                            if m.pending_invite().is_some_and(|i| i.call_id == call_id) {
                                any = m.decline_invite().is_some();
                            }
                            if m.waiting_invite().is_some_and(|i| i.call_id == call_id) {
                                any = m.decline_waiting_invite().is_some() || any;
                            }
                            any
                        });
                        if dropped {
                            state.push.ringtone().stop_ringing();
                            crate::calls_app::finish(
                                state,
                                call_id,
                                aether_messaging::call_history::CallEndReason::DeclinedLocally,
                            );
                            let decline = GroupCallFrame::signal(call_id, GroupCallSignal::Decline);
                            send_frame(state, &host_id, &decline).await;
                        }
                    }
                    true
                }
                // Consistent or an exact replay: no new
                // evidence, no action, no UI refresh.
                GossipVerdict::Consistent | GossipVerdict::Duplicate => false,
                GossipVerdict::Rejected(reason) => {
                    warn!("roster gossip from {peer_id} rejected: {reason}");
                    false
                }
            }
        }
        GroupCallFrame::AuthorshipKey { .. } => {
            // Verified + pinned in `verify_frame_from`;
            // nothing to render.
            false
        }
        GroupCallFrame::Leg { call_id, envelope } => {
            // Hybrid signature + MAC + replay + offer binding
            // verified before the leg signal is acted on; an
            // unsigned / wrongly-signed / replayed leg frame
            // is dropped here.
            match crate::open_group_leg_envelope(state, peer_id, call_id, &envelope) {
                Some(signal) => {
                    let identity = canonical(state, peer_id);
                    let winner = state
                        .group_call
                        .lock()
                        .ok()
                        .and_then(|m| m.fork_winner(&identity));
                    if let Some(winner_device) = winner
                        && winner_device != peer_id
                    {
                        warn!(
                            "group leg signal from {peer_id} dropped: {identity} joined on another device"
                        );
                        return false;
                    }
                    Box::pin(handle_leg_signal(state, &identity, call_id, signal)).await
                }
                None => false,
            }
        }
    }
}

/// Apply one per-leg WebRTC signal from `peer_id`.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn handle_leg_signal(
    state: &Arc<AppState>,
    peer_id: &str,
    call_id: Uuid,
    signal: CallSignaling,
) -> bool {
    let live_call = state.group_call.lock().ok().and_then(|m| {
        m.session().and_then(|s| {
            // Only a roster participant who has not left may
            // signal on a leg of this call.
            s.participant(peer_id)
                .filter(|p| p.leg != LegState::Left)
                .map(|_| (s.id(), s.kind()))
        })
    });
    let Some((live_id, kind)) = live_call else {
        warn!("group leg signal from {peer_id} with no live group call / not a participant");
        return false;
    };
    if live_id != call_id {
        warn!("group leg signal from {peer_id} for a different call");
        return false;
    }
    // Legs exist only between tree neighbours (the tree is
    // deterministic from the signed roster, so both sides
    // agree). A leg signal from a non-neighbour with no
    // existing leg is a stale-roster / protocol error:
    // drop it instead of meshing back to full mesh. An
    // existing leg (repair in flight) still signals.
    let neighbor_or_existing = state.group_call.lock().is_ok_and(|manager| {
        manager.is_tree_neighbor(peer_id) || manager.leg_pc(peer_id).is_some()
    });
    if !neighbor_or_existing {
        warn!("group leg signal from non-neighbour {peer_id} dropped");
        return false;
    }
    match signal {
        CallSignaling::Offer(offer) => {
            diag_with_leg(state, peer_id, |leg| {
                if leg.offer_millis.is_none() {
                    leg.offer_millis = Some(now_millis());
                }
            });
            // Ensure a leg exists, then answer on it.
            let existing = state.group_call.lock().ok().and_then(|m| m.leg_pc(peer_id));
            let pc = if let Some(pc) = existing {
                pc
            } else {
                if let Err(e) =
                    Box::pin(create_leg(state, peer_id, call_id, kind, false, false)).await
                {
                    // create_leg recorded the failure
                    // stage; refresh so the panel shows.
                    warn!("group leg create failed for {peer_id}: {e}");
                    return true;
                }
                let Some(pc) = state.group_call.lock().ok().and_then(|m| m.leg_pc(peer_id)) else {
                    return false;
                };
                pc
            };
            match create_answer(&pc, &offer).await {
                Ok(answer) => {
                    if let Ok(mut manager) = state.group_call.lock()
                        && let Some(session) = manager.session_mut()
                    {
                        let _ = session.set_leg(peer_id, LegState::Connecting);
                    }
                    // Candidates that overtook the leg offer
                    // apply now its remote description is set.
                    let (applied, total) = crate::flush_early_ice_to(
                        state,
                        &format!("group:{call_id}:{peer_id}"),
                        &pc,
                    )
                    .await;
                    if total > applied {
                        diag_with_leg(state, peer_id, |leg| {
                            leg.remote_apply_failed +=
                                u32::try_from(total - applied).unwrap_or(u32::MAX);
                        });
                    }
                    if send_leg_signal(state, peer_id, call_id, &CallSignaling::Answer(answer))
                        .await
                    {
                        diag_with_leg(state, peer_id, |leg| {
                            if leg.answer_millis.is_none() {
                                leg.answer_millis = Some(now_millis());
                            }
                        });
                    } else {
                        diag_fail_leg(
                            state,
                            peer_id,
                            crate::call_diagnostics_app::LegFailureStage::AnswerUndeliverable,
                            None,
                        );
                    }
                    true
                }
                Err(e) => {
                    warn!("group leg answer failed for {peer_id}: {e}");
                    diag_fail_leg(
                        state,
                        peer_id,
                        crate::call_diagnostics_app::LegFailureStage::AnswerSetupFailed,
                        Some(e.to_string()),
                    );
                    true
                }
            }
        }
        CallSignaling::Answer(answer) => {
            let Some(pc) = state.group_call.lock().ok().and_then(|m| m.leg_pc(peer_id)) else {
                return false;
            };
            match handle_answer(&pc, &answer).await {
                Ok(()) => {
                    diag_with_leg(state, peer_id, |leg| {
                        if leg.answer_millis.is_none() {
                            leg.answer_millis = Some(now_millis());
                        }
                    });
                    if let Ok(mut manager) = state.group_call.lock()
                        && let Some(session) = manager.session_mut()
                    {
                        let _ = session.set_leg(peer_id, LegState::Connecting);
                    }
                    // Candidates that overtook the leg answer
                    // were held; apply them now.
                    let (applied, total) = crate::flush_early_ice_to(
                        state,
                        &format!("group:{call_id}:{peer_id}"),
                        &pc,
                    )
                    .await;
                    if total > applied {
                        diag_with_leg(state, peer_id, |leg| {
                            leg.remote_apply_failed +=
                                u32::try_from(total - applied).unwrap_or(u32::MAX);
                        });
                    }
                    true
                }
                Err(e) => {
                    warn!("group leg answer apply failed for {peer_id}: {e}");
                    diag_fail_leg(
                        state,
                        peer_id,
                        crate::call_diagnostics_app::LegFailureStage::AnswerApplyFailed,
                        Some(e.to_string()),
                    );
                    true
                }
            }
        }
        CallSignaling::IceCandidate(json) => {
            // Early leg ICE: the neighbour trickles from its
            // offer, which this candidate may have overtaken,
            // or it overtakes the answer to our leg offer.
            // Hold it for the flush on offer-answer / answer
            // instead of dropping the pair the leg may need.
            let key = format!("group:{call_id}:{peer_id}");
            // Candidate types counted for diagnostics; the
            // string (with its IP) is never stored.
            let note_remote = |held: bool| {
                diag_with_leg(state, peer_id, |leg| {
                    leg.note_remote_candidate(&json, held);
                });
            };
            let Some(pc) = state.group_call.lock().ok().and_then(|m| m.leg_pc(peer_id)) else {
                let held = crate::buffer_early_ice(state, &key, &json);
                note_remote(held);
                if !held {
                    diag_with_leg(state, peer_id, |leg| leg.remote_dropped += 1);
                }
                return held;
            };
            if matches!(handle_ice_candidate(&pc, &json).await, Ok(())) {
                note_remote(false);
                true
            } else {
                let held = crate::buffer_early_ice(state, &key, &json);
                note_remote(held);
                if !held {
                    diag_with_leg(state, peer_id, |leg| leg.remote_dropped += 1);
                }
                held
            }
        }
        // Busy/Decline on a group leg mean the same as
        // Hangup: that peer is not joining this leg.
        CallSignaling::Hangup | CallSignaling::Busy | CallSignaling::Decline => {
            // Peer left this leg: retire its diagnostics
            // record so it can never expire into a failure.
            if let Ok(mut manager) = state.group_call.lock() {
                manager.diag_retire_leg(peer_id);
            }
            crate::clear_early_ice(state, &format!("group:{call_id}:{peer_id}"));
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
            // Their departure reshapes the tree: repair legs
            // (failed / never-offered neighbour legs also
            // re-offer here; nobody just joined).
            Box::pin(reconcile_legs(state, call_id, kind, None)).await;
            true
        }
        // 1:1-only leg signals change nothing on a group leg:
        // ringing ack (group legs auto-answer, no ringing
        // surface), hold (mute/camera rides MediaState),
        // media-change consent (call kind is fixed by the
        // signed invite), and stepped-away (presence rides
        // the roster Presence signal, which also reconciles
        // legs / re-arms the pipeline; the 1:1 leg signal
        // must not fold presence in behind that path's back).
        CallSignaling::Ringing
        | CallSignaling::Hold { .. }
        | CallSignaling::MediaChangeRequest { .. }
        | CallSignaling::MediaChangeResponse { .. }
        | CallSignaling::SteppedAway(_) => false,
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
        // A leg neighbour's decoder lost its reference
        // frame: force a keyframe (pipeline rate-limits).
        // This recovers our own stream on this leg; a
        // forwarded source's keyframe still comes from its
        // periodic keyframe or its own leg's request.
        CallSignaling::KeyframeRequest => {
            if let Some(pipeline) = state
                .media_pipeline
                .lock()
                .ok()
                .and_then(|guard| guard.clone())
            {
                let _ = pipeline.request_local_keyframe(now_millis());
            }
            true
        }
        // Leg-level media state: fold into the roster
        // entry (hand/recording keep their roster-signal
        // values; this channel carries mute/camera only).
        CallSignaling::MediaState { muted, video_on } => {
            if let Ok(mut manager) = state.group_call.lock()
                && let Some(session) = manager.session_mut()
            {
                let (hand_raised, recording) = session
                    .participant(peer_id)
                    .map_or((false, false), |p| (p.hand_raised, p.recording));
                let _ = session.apply_signal(
                    peer_id,
                    &GroupCallSignal::MediaState {
                        muted,
                        video_on,
                        hand_raised,
                        recording,
                    },
                    now_millis(),
                );
            }
            true
        }
    }
}

/// Poll leg ICE flags into leg states (called from the node
/// task tick): a leg whose flag flipped is Connected, and
/// a leg stuck past its connect deadline is classified
/// failed with its diagnostics stage. Returns `true` when
/// the call UI should refresh.
/// Also feeds mixer/mic audio levels into the core's
/// active-speaker tracking, so tile order and the speaking
/// marker follow real voices.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn poll_group_legs(state: &Arc<AppState>) -> bool {
    if let Some(pipeline) = state
        .media_pipeline
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        && pipeline.group_mixing()
    {
        let levels = pipeline.audio_levels();
        let local_level = pipeline.local_audio_level();
        if let Ok(mut manager) = state.group_call.lock()
            && let Some(session) = manager.session_mut()
        {
            let now = now_millis();
            let local_id = session.local_id().to_string();
            session.observe_audio_level(&local_id, local_level, now);
            for (peer_id, level) in levels {
                session.observe_audio_level(&peer_id, level, now);
            }
        }
    }
    // slice6-falsify-fix (P1-6): NO fold of the shared
    // 1:1 flags into the primary leg. The primary leg's
    // handler writes its own fresh flags (create_leg ->
    // setup_call_media leg_flags), so nothing unowned —
    // stale warm PC, previous 1:1, previous leg PC — can
    // write this leg's connected/transport state.
    let mut any_connected = false;
    // slice6-falsify-fix (P0-3): transport transitions
    // change the allowed-source roster (a reconnecting
    // neighbour is excluded, a recovered one re-included),
    // so they must re-arm the pipeline — the old poll
    // folded transport into the roster and never armed,
    // leaving the pipeline gate stale in both directions.
    let mut transport_changed = false;
    let newly_failed = {
        let Ok(mut manager) = state.group_call.lock() else {
            return false;
        };
        let peers = manager.leg_peers();
        for peer in peers {
            // slice6: leg transport axis into the roster.
            if let Some(flag) = manager.leg_transport_flag(&peer) {
                let transport = match flag.load(Ordering::SeqCst) {
                    1 => TransportState::Reconnecting,
                    2 => TransportState::Dead,
                    _ => TransportState::Live,
                };
                if let Some(session) = manager.session_mut() {
                    if session
                        .participant(&peer)
                        .is_some_and(|participant| participant.transport != transport)
                    {
                        transport_changed = true;
                    }
                    session.set_participant_transport(&peer, transport);
                }
            }
            let connected = manager
                .leg_connected_flag(&peer)
                .is_some_and(|flag| flag.load(Ordering::SeqCst));
            if connected {
                manager.diag_with_leg(&peer, now_millis(), |leg| {
                    if leg.connected_millis.is_none() {
                        leg.connected_millis = Some(now_millis());
                    }
                });
                if let Some(session) = manager.session_mut()
                    && session.participant(&peer).is_some_and(|p| {
                        matches!(
                            p.leg,
                            LegState::Invited | LegState::Ringing | LegState::Connecting
                        )
                    })
                {
                    let _ = session.set_leg(&peer, LegState::Connected);
                    any_connected = true;
                }
            }
        }
        // Stuck legs classify here instead of sitting at
        // "connecting" forever: offer never arrived / no
        // answer / ICE never connected, mirrored into the
        // session leg state and the diagnostics panel.
        manager.diag_expire_legs(now_millis())
    };
    for peer in &newly_failed {
        warn!("group leg to {peer} failed: stuck past its connect deadline");
    }
    if any_connected {
        crate::calls_app::note_group_connected(state);
    }
    // slice6-falsify-fix (P0-3): any source-gate-relevant
    // transition this tick — transport, leg Connected,
    // leg Failed expiry — re-arms neighbours + roster +
    // authorship on the pipeline immediately.
    if transport_changed || any_connected || !newly_failed.is_empty() {
        arm_relay_tree(state);
    }
    // slice6-falsify-fix (P0-4): drive the queued epoch
    // rotation. Host rotates + distributes; a non-host
    // moderator re-sends the authorized kick order to the
    // host only (host answers with rotation or the
    // current epoch). Until a newer epoch installs the
    // queue stays set and the UI surface stays honest.
    let rotation_retry = state.group_call.lock().ok().and_then(|mut manager| {
        manager.claim_epoch_rotation_retry(&own_identity(state), now_millis())
    });
    match rotation_retry {
        Some(EpochRotationRetry::RotateLocal { removed_peer }) => {
            let rotated = state.group_call.lock().ok().and_then(|mut manager| {
                manager.rotate_media_key_for_removal(&own_identity(state), removed_peer.as_deref())
            });
            if let Some((frame, recipients)) = rotated {
                let state_for_work = state.clone();
                state.runtime.spawn(async move {
                    for recipient in &recipients {
                        send_frame_to_identity(&state_for_work, recipient, &frame).await;
                    }
                });
                arm_relay_tree(state);
            }
        }
        Some(EpochRotationRetry::ResendToHost {
            host_id,
            call_id,
            order,
        }) => {
            let frame = GroupCallFrame::signal(call_id, GroupCallSignal::Moderation { order });
            let state_for_work = state.clone();
            state.runtime.spawn(async move {
                send_frame_to_identity(&state_for_work, &host_id, &frame).await;
            });
        }
        None => {}
    }
    // Leg-health feed: one stats sweep per 2 s across every
    // leg peer connection. Loss/RTT land in the manager,
    // the budget re-ticks (weak legs refresh), and the
    // pipeline sheds delta frames on weak copies. The cap
    // itself is ticked by the adaptive loop with the
    // reported uplink; this sweep never invents one.
    let sweep = state.group_call.lock().ok().and_then(|mut manager| {
        if !manager.claim_health_poll(now_millis()) {
            return None;
        }
        let legs: Vec<(String, Arc<dyn PeerConnection>)> = manager
            .leg_peers()
            .into_iter()
            .filter_map(|peer| manager.leg_pc(&peer).map(|pc| (peer, pc)))
            .collect();
        if legs.is_empty() { None } else { Some(legs) }
    });
    if let Some(legs) = sweep {
        let state = state.clone();
        let handle = state.runtime.handle().clone();
        handle.spawn(async move {
            let mut snapshots = Vec::with_capacity(legs.len());
            for (peer_id, pc) in legs {
                let snapshot = collect_counter_snapshot(&pc, now_millis()).await;
                snapshots.push((peer_id, snapshot));
            }
            let weak_legs = state.group_call.lock().ok().map(|mut manager| {
                for (peer_id, snapshot) in snapshots {
                    manager.record_leg_snapshot(&peer_id, snapshot);
                }
                manager.budget_tick(None, now_millis());
                manager.weak_leg_drops()
            });
            if let (Some(weak_legs), Some(pipeline)) = (
                weak_legs,
                state
                    .media_pipeline
                    .lock()
                    .ok()
                    .and_then(|guard| guard.clone()),
            ) {
                pipeline.set_leg_frame_drops(&weak_legs);
            }
        });
    }
    any_connected || transport_changed || !newly_failed.is_empty()
}

/// slice6-falsify-fix (P0-4): honest surface for a queued
/// epoch rotation, EN or BN. A removed participant may
/// still hold the current media secret until the host
/// rotates; the line says exclusion is incomplete instead
/// of claiming the kick already cut them off. Empty when
/// no rotation is pending.
#[must_use]
pub fn epoch_rotation_pending_text(bn: bool, pending: bool) -> String {
    if !pending {
        return String::new();
    }
    if bn {
        "একজন সরানো অংশগ্রহণকারী এখনো বর্তমান মিডিয়া কী ধরে থাকতে পারেন — হোস্টের কী বদলের অপেক্ষা; বাদ দেওয়া এখনো সম্পূর্ণ হয়নি।"
            .to_string()
    } else {
        "A removed participant may still hold the current media key — waiting for the host to rotate it; exclusion is not complete yet."
            .to_string()
    }
}

/// Localised equivocation banner body. Pure so both
/// languages and the name-capping are unit-testable.
/// Names are capped at three per side (+N more): a banner
/// is a warning, not a roster dump, and peer ids never
/// reach it (display names are resolved by the caller).
#[must_use]
pub fn equivocation_banner_text(
    bn: bool,
    host_name: &str,
    commitments: &(String, String),
    only_first_names: &[String],
    only_second_names: &[String],
) -> String {
    fn cap(names: &[String], bn: bool) -> String {
        let shown: Vec<&str> = names.iter().take(3).map(String::as_str).collect();
        let extra = names.len().saturating_sub(3);
        if extra == 0 {
            shown.join(", ")
        } else if bn {
            format!("{} ও আরও {extra} জন", shown.join(", "))
        } else {
            format!("{} and {extra} more", shown.join(", "))
        }
    }
    let mut lines = vec![if bn {
        format!(
            "{host_name} এই কলের জন্য দুটি ভিন্ন অংশগ্রহণকারী-তালিকায় সই করেছে। নিরাপত্তার জন্য এই কলটি যোগ দেওয়া/চালিয়ে যাওয়া হয়নি — হোস্টকে নতুন কল শুরু করতে বলুন।"
        )
    } else {
        format!(
            "{host_name} signed two different participant lists for this call. For safety this call was not joined or was left — ask the host to start a new call."
        )
    }];
    if !only_first_names.is_empty() || !only_second_names.is_empty() {
        lines.push(if bn {
            format!(
                "এক তালিকায় ছিল: {} · অন্য তালিকায় ছিল: {}",
                cap(only_first_names, true),
                cap(only_second_names, true)
            )
        } else {
            format!(
                "In one list: {} · In the other: {}",
                cap(only_first_names, false),
                cap(only_second_names, false)
            )
        });
    }
    lines.push(if bn {
        format!("প্রমাণ: {} বনাম {}", commitments.0, commitments.1)
    } else {
        format!("Proof: {} vs {}", commitments.0, commitments.1)
    });
    lines.join("\n")
}

/// Roster + limit text for the call screen, plus the
/// equivocation banner body (empty when none latched).
/// The warning is a separate channel on purpose: it used
/// to be appended to the small limit line inside the call
/// header, where dropping the invite / ending the call
/// hid it exactly when the user needed to see it, and a
/// pending invite suppressed it entirely.
/// `SFrame` authorship status for the call screen (see
/// [`GroupCallManager::authorship_status`]). Counts cover
/// joined remote participants only: an invitee who never
/// joins neither dilutes nor inflates the claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorshipStatus {
    /// Our per-call ephemeral signer is armed: outgoing
    /// media carries a per-frame authorship signature.
    pub signing: bool,
    /// Joined remote participants with a pinned authorship
    /// key (their media is signature-checked).
    pub pinned: usize,
    /// Joined (connecting / connected) remote participants.
    pub joined: usize,
    /// Pinned authorship required of every author: unpinned
    /// authors are refused, not membership-checked only.
    pub require: bool,
}

/// One honest authorship line for the group-call header,
/// EN or BN. Empty outside a live session. Never claims
/// full authorship while a joined participant is unpinned:
/// that window is named (membership-checked only), because
/// a relay/member could still forge that author. The
/// verified-packet count is the pipeline's own counter of
/// signature-checked payloads, shown only once non-zero —
/// never an invented zero-state claim.
#[must_use]
pub fn authorship_status_text(
    bn: bool,
    status: Option<AuthorshipStatus>,
    verified_packets: u64,
) -> String {
    let Some(status) = status else {
        return String::new();
    };
    let verified = if verified_packets > 0 {
        if bn {
            format!(" · {verified_packets} প্যাকেট স্বাক্ষর-যাচাই হয়েছে")
        } else {
            format!(" · {verified_packets} packets signature-verified")
        }
    } else {
        String::new()
    };
    if !status.signing {
        return if bn {
            "মিডিয়া লেখকত্ব এখনো চালু হয়নি — স্বাক্ষর ছাড়া পাঠানো হচ্ছে".to_string()
        } else {
            "Media authorship not armed yet — sending unsigned".to_string()
        };
    }
    if status.joined == 0 {
        return if bn {
            format!("মিডিয়া লেখকত্ব স্বাক্ষর চালু · অংশগ্রহণকারীর কী পিনের অপেক্ষায়{verified}")
        } else {
            format!("Media authorship signing on · waiting for participants to pin{verified}")
        };
    }
    if status.require {
        if bn {
            format!(
                "মিডিয়া লেখকত্ব যাচাই চালু · যোগ দেওয়া {}/{} জনের কী পিন করা{verified}",
                status.pinned, status.joined
            )
        } else {
            format!(
                "Media authorship verified · {}/{} joined pinned{verified}",
                status.pinned, status.joined
            )
        }
    } else if bn {
        format!(
            "মিডিয়া লেখকত্ব আংশিক · যোগ দেওয়া {}/{} জনের কী পিন করা — বাকিরা শুধু সদস্যপদ-যাচাই{verified}",
            status.pinned, status.joined
        )
    } else {
        format!(
            "Media authorship partial · {}/{} joined pinned — the rest membership-checked only{verified}",
            status.pinned, status.joined
        )
    }
}

pub fn group_call_ui_text(state: &AppState) -> (String, String, String, String) {
    // Pipeline counter first, before the manager lock: the
    // two locks are never held together here, so no lock
    // ordering with the media-arming path can form.
    let verified_packets = state
        .media_pipeline
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|pipeline| pipeline.stats()))
        .map_or(0, |stats| stats.sframe_authorship_verified_packets);
    let Ok(mut manager) = state.group_call.lock() else {
        return (String::new(), String::new(), String::new(), String::new());
    };
    let warning = manager
        .equivocation_warning()
        .map_or_else(String::new, |w| {
            let names = |ids: &[String]| {
                ids.iter()
                    .map(|id| display_name_for(state, id))
                    .collect::<Vec<_>>()
            };
            equivocation_banner_text(
                crate::is_bn(state),
                &display_name_for(state, &w.host_id),
                &w.commitments,
                &names(&w.only_first),
                &names(&w.only_second),
            )
        });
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
        return (roster, String::new(), warning, String::new());
    }
    let mut limit = manager.capacity_notice(crate::is_bn(state));
    // Mesh fan-out honesty: the rung everyone gets is the
    // uplink divided by copy count. Unmeasured uplink uses
    // the conservative assumption until stats land.
    let uplink_status = manager.uplink_status_text(None);
    if !uplink_status.is_empty() {
        if !limit.is_empty() {
            limit.push('\n');
        }
        limit.push_str(&uplink_status);
    }
    // slice6-falsify-fix (P0-4): queued epoch rotation is
    // surfaced in the call header limit line — a removed
    // participant may still hold the current secret and
    // exclusion must not be claimed until the host rotates.
    let rotation_pending =
        epoch_rotation_pending_text(crate::is_bn(state), manager.epoch_rotation_pending());
    if !rotation_pending.is_empty() {
        if !limit.is_empty() {
            limit.push('\n');
        }
        limit.push_str(&rotation_pending);
    }
    let roster = manager.roster_text(now_millis(), crate::is_bn(state), |id| {
        display_name_for(state, id)
    }); // slice6 R2
    let authorship = authorship_status_text(
        crate::is_bn(state),
        manager.authorship_status(),
        verified_packets,
    );
    (roster, limit, warning, authorship)
}

/// Leg-diagnostics panel state for the call screen:
/// (stage code, localised summary), both empty when no
/// leg of the latest group call failed.
#[must_use]
pub fn group_leg_diagnostics_text(state: &AppState) -> (&'static str, String) {
    state
        .group_call
        .lock()
        .map_or(("", String::new()), |manager| {
            manager.leg_diag_panel(crate::is_bn(state), |id| display_name_for(state, id))
        })
}

/// Copyable anonymised leg-diagnostics report for the
/// latest group call, when a leg failed.
#[must_use]
pub fn group_leg_diagnostics_report(state: &AppState) -> Option<String> {
    state
        .group_call
        .lock()
        .ok()
        .and_then(|manager| manager.leg_diag_report(crate::is_bn(state)))
}

/// One remote tile as the call screen renders it: identity,
/// live audio level, the level-ring intensity derived from
/// it, and whether this tile holds the spotlight.
#[derive(Clone, Debug, PartialEq)]
#[expect(clippy::struct_excessive_bools)] // UI snapshot flags rendered independently per tile
pub struct GroupTileView {
    /// Remote peer id.
    pub peer_id: String,
    /// Display name.
    pub name: String,
    /// This peer is the hysteresis-held active speaker.
    pub speaking: bool,
    /// Smoothed RMS level 0.0..=1.0 from the core.
    pub level: f32,
    /// Ring intensity 0.0..=1.0 (see [`ring_intensity`]).
    pub ring: f32,
    /// Spotlight tile: the active speaker, enlarged, when
    /// at least two remote tiles compete for the stage. A
    /// lone remote tile is already the whole stage, so it
    /// never spotlights (no pointless resize churn).
    pub spotlight: bool,
    /// Peer muted: ring stays dark whatever the level says.
    pub muted: bool,
    // slice6: moderation/presence tile facts for the UI.
    /// Pinned by a moderator.
    pub pinned: bool,
    /// Hand raised (moderator `LowerHand` target).
    pub hand_raised: bool,
    /// This participant may moderate.
    pub moderator: bool,
    /// Presence code: `active`/`stepped_away`/`detached`.
    pub presence: &'static str,
    /// Transport code: live/reconnecting/dead.
    pub transport: &'static str,
}

/// Audio level ring intensity from a smoothed RMS level.
/// Square-root curve: speech RMS lives low (0.05..0.4), so
/// a linear ring would barely move; sqrt makes a normal
/// voice clearly visible while a shout still reads louder.
/// Muted or non-finite levels are exactly dark — the ring
/// must never imply sound that is not there.
#[must_use]
pub fn ring_intensity(level: f32, muted: bool) -> f32 {
    if muted || !level.is_finite() {
        return 0.0;
    }
    level.clamp(0.0, 1.0).sqrt()
}

/// Which peer (if any) gets the spotlight tile: a
/// moderator-pinned peer first (slice6: `pinned_peer`
/// had no consumer — pinning reordered tiles but never
/// took the stage), else the active speaker, only when
/// two or more remote tiles are shown. Nobody pinned or
/// speaking means an even grid — the stage never
/// enlarges a silent tile on a guess.
#[must_use]
pub fn spotlight_peer<'a>(
    pinned: Option<&'a str>,
    active: Option<&'a str>,
    remote_tiles: usize,
) -> Option<&'a str> {
    if remote_tiles >= 2 {
        pinned.or(active)
    } else {
        None
    }
}

// wire-gate: capability a roster signal needs from each
/// recipient, if any. Moderation and Presence are slice6
/// variants an older build drops (silently diverging its
/// roster); the baseline signals broadcast here
/// (`ScreenShare` release) predate them and stay ungated.
fn roster_signal_capability(signal: &GroupCallSignal) -> Option<&'static str> {
    match signal {
        GroupCallSignal::Moderation { .. } => Some("group_call_moderation"),
        GroupCallSignal::Presence { .. } => Some("call_stepped_away"),
        _ => None,
    }
}

// wire-gate: per-recipient filter for a roster broadcast.
/// A gated signal goes only to recipients known
/// `Supported`: `Unsupported` builds would drop the
/// variant, and `Unknown` (no advertisement yet) is
/// suppressed rather than assumed — the same
/// Supported-only policy as the media-change consent and
/// 1:1 stepped-away gates. The kicked target is already
/// gated `Supported` in `issue_moderation_order` before
/// local apply, so filtering keeps their `include`
/// delivery intact while dropping non-supporting roster
/// members; epoch rotation/exclusion is a separate path
/// and is untouched here.
fn filter_roster_recipients(
    recipients: Vec<String>,
    signal: &GroupCallSignal,
    gate: impl Fn(&str, &str) -> aether_messaging::capabilities::CapabilityGate,
) -> Vec<String> {
    let Some(feature) = roster_signal_capability(signal) else {
        return recipients;
    };
    recipients
        .into_iter()
        .filter(|recipient| {
            gate(recipient, feature) == aether_messaging::capabilities::CapabilityGate::Supported
        })
        .collect()
}

// slice6: broadcast one roster signal to every remote
/// roster identity's joined device. slice6-compile-fix:
/// `include` names one extra recipient who must receive
/// the signal even though local apply already removed
/// them from `remote_peers` — the kicked target, whose
/// leg is `Left` by broadcast time.
/// wire-gate: gated variants (Moderation, Presence) are
/// then filtered per recipient to known-`Supported`
/// peers only; see `filter_roster_recipients`.
fn broadcast_roster_signal(
    state: &Arc<AppState>,
    call_id: Uuid,
    signal: GroupCallSignal,
    include: Option<&str>,
) {
    let recipients: Vec<String> = state.group_call.lock().map_or_else(
        |_| Vec::new(),
        |manager| {
            manager.session().map_or_else(Vec::new, |session| {
                session.roster_broadcast_recipients(include)
            })
        },
    );
    // wire-gate: never emit a slice6 variant to a roster
    // member not known to parse it.
    let recipients = filter_roster_recipients(recipients, &signal, |peer, feature| {
        crate::capabilities_app::gate(state, peer, feature)
    });
    if recipients.is_empty() {
        return;
    }
    let frame = GroupCallFrame::signal(call_id, signal);
    let state_for_work = state.clone();
    let runtime = state.runtime.handle().clone();
    std::thread::spawn(move || {
        runtime.block_on(async move {
            for recipient in &recipients {
                send_frame_to_identity(&state_for_work, recipient, &frame).await;
            }
        });
    });
}

#[cfg(test)]
mod wire_gate_roster_broadcast_tests {
    use super::{
        GroupCallSignal, ModerationOrder, ParticipantPresence, filter_roster_recipients,
        roster_signal_capability,
    };
    use aether_messaging::capabilities::CapabilityGate;

    fn gate(peer: &str, _feature: &str) -> CapabilityGate {
        match peer {
            "supported" | "kick-target" => CapabilityGate::Supported,
            "old" => CapabilityGate::Unsupported,
            _ => CapabilityGate::Unknown,
        }
    }

    fn roster() -> Vec<String> {
        ["supported", "old", "unknown", "kick-target"]
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn moderation_broadcast_supported_only_kick_target_kept() {
        // wire-gate: whole-roster Moderation used to reach
        // old/unknown members who drop it and diverge.
        // The kick target (pre-gated Supported, present via
        // `include`) must still receive the order.
        let signal = GroupCallSignal::Moderation {
            order: ModerationOrder::Kick {
                target: "kick-target".to_string(),
            },
        };
        assert_eq!(
            roster_signal_capability(&signal),
            Some("group_call_moderation")
        );
        assert_eq!(
            filter_roster_recipients(roster(), &signal, gate),
            vec!["supported".to_string(), "kick-target".to_string()]
        );
    }

    #[test]
    fn presence_broadcast_supported_only_unknown_suppressed() {
        // wire-gate: Presence was ungated; Unknown is
        // suppressed, matching media-change/stepped-away
        // Supported-only policy (never assume support).
        let signal = GroupCallSignal::Presence {
            presence: ParticipantPresence::SteppedAway,
        };
        assert_eq!(roster_signal_capability(&signal), Some("call_stepped_away"));
        assert_eq!(
            filter_roster_recipients(roster(), &signal, gate),
            vec!["supported".to_string(), "kick-target".to_string()]
        );
    }

    #[test]
    fn baseline_roster_signal_stays_ungated() {
        // ScreenShare release predates slice6: every roster
        // member must still hear it, whatever their gate.
        let signal = GroupCallSignal::ScreenShare { sharing: false };
        assert_eq!(filter_roster_recipients(roster(), &signal, gate), roster());
    }
}

// slice6: issue a moderation order as the local
/// participant. Authorization is checked by the core
/// before anything applies locally or is broadcast — a
/// non-moderator tap errors and sends nothing. Kick
/// removes the target locally and broadcasts the order;
/// the host rotates the `SFrame` epoch and redistributes
/// only to joined, non-detached members. A non-host
/// moderator cannot rotate: with the host offline the
/// rotation is queued + surfaced and exclusion is not
/// claimed until the host's new epoch lands
/// (slice6-falsify-fix P0-4). The target's own client
/// leaves on receipt.
/// `MuteRequest` only asks: the target's client enforces
/// and announces, we never flip their roster entry.
///
/// # Errors
/// Human reason when not authorized / no live call.
pub fn issue_moderation_order(state: &Arc<AppState>, order: ModerationOrder) -> Result<(), String> {
    // Capability gate: only order peers whose build
    // understands moderation; an old build would drop the
    // signal and the roster would silently diverge.
    let target = order.target().to_string();
    if crate::capabilities_app::gate(state, &target, "group_call_moderation")
        != aether_messaging::capabilities::CapabilityGate::Supported
    {
        return Err("That person's app version does not support group moderation yet.".to_string());
    }
    let (call_id, event) = {
        let mut manager = state
            .group_call
            .lock()
            .map_err(|_| "group call state unavailable".to_string())?;
        let local_id = manager
            .session()
            .map(|s| s.local_id().to_string())
            .ok_or_else(|| "No group call is live.".to_string())?;
        let call_id = manager
            .session()
            .map_or(Uuid::nil(), aether_media::GroupCallSession::id);
        let event = manager.apply_signal(
            &local_id,
            &GroupCallSignal::Moderation {
                order: order.clone(),
            },
            now_millis(),
        )?;
        (call_id, event)
    };
    // slice6-compile-fix: a Kick target is already `Left`
    // locally, so name them explicitly or they never
    // receive the order; other orders' targets are still
    // remote peers and need no include.
    let include = matches!(order, ModerationOrder::Kick { .. }).then_some(target.as_str());
    broadcast_roster_signal(
        state,
        call_id,
        GroupCallSignal::Moderation {
            order: order.clone(),
        },
        include,
    );
    if let Some(GroupCallEvent::PeerLeft { peer_id: left }) = event {
        // Kick: same epoch-removal path as a leave. Host
        // rotates now; a non-host moderator queues the
        // rotation for the host (retry + surface) — the
        // kicked participant keeps the current epoch and
        // exclusion is not effective until the host's
        // rotation lands.
        if let Some(pipeline) = state
            .media_pipeline
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
        {
            pipeline.detach_remote_leg(&left);
        }
        let rotated = state.group_call.lock().ok().and_then(|mut manager| {
            manager.rotate_media_key_for_removal(&own_identity(state), Some(&left))
        });
        if let Some((frame, recipients)) = rotated {
            let state_for_work = state.clone();
            state.runtime.spawn(async move {
                for recipient in &recipients {
                    send_frame_to_identity(&state_for_work, recipient, &frame).await;
                }
            });
        } else if let Ok(mut manager) = state.group_call.lock() {
            // slice6-falsify-fix (P0-4): non-host kick (or
            // host rotation failure) — queue, do not claim
            // exclusion. The poll tick retries to the host.
            manager.queue_epoch_rotation(Some(&left), Some(order), now_millis());
            warn!("kick of {left}: epoch rotation queued, exclusion not yet effective");
        }
        // slice6-falsify-fix (P0-3): re-arm immediately so
        // the kicked peer leaves the pipeline source
        // roster now, not only when tree repair lands.
        arm_relay_tree(state);
        // Tree repair after removal.
        let kind = state.group_call.lock().map_or(GroupCallKind::Audio, |m| {
            m.session()
                .map_or(GroupCallKind::Audio, aether_media::GroupCallSession::kind)
        });
        let state_for_work = state.clone();
        state.runtime.spawn(async move {
            Box::pin(reconcile_legs(&state_for_work, call_id, kind, None)).await;
        });
    }
    Ok(())
}

// slice6: step away / detach / return in the group call.
/// Presence is self-announced to the roster; the local
/// media gate follows it (capture sends nothing while
/// stepped away or detached), and returning reopens it.
///
/// # Errors
/// Human reason when no group call is live.
pub fn set_group_presence(
    state: &Arc<AppState>,
    presence: ParticipantPresence,
) -> Result<(), String> {
    // slice6-falsify-fix (P1-8): stepping away / detaching
    // while sharing must stop the pipeline source, drop
    // the Android capture and broadcast the release.
    // The core clears the roster sharer, but the old app
    // path left `pipeline.screen_sharing` latched, so
    // returning resumed our share alongside whoever
    // claimed the floor meanwhile (two sharers).
    let was_sharing = state.group_call.lock().is_ok_and(|manager| {
        manager
            .session()
            .is_some_and(|session| session.screen_sharer() == Some(session.local_id()))
    }) || state
        .media_pipeline
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .is_some_and(|pipeline| pipeline.is_screen_sharing());
    let (call_id, kind, signal) = {
        let mut manager = state
            .group_call
            .lock()
            .map_err(|_| "group call state unavailable".to_string())?;
        let session = manager
            .session_mut()
            .ok_or_else(|| "No group call is live.".to_string())?;
        let signal = session
            .set_local_presence_state(presence)
            .map_err(|e| e.to_string())?;
        let (call_id, kind) = (session.id(), session.kind());
        // slice6-falsify-fix (P0-3): local presence
        // reshapes our relay tree (detached leaves it,
        // returning re-enters); leg slots follow now.
        manager.sync_legs_to_tree();
        (call_id, kind, signal)
    };
    // slice6-compile-fix: recompute the shared gate
    // (1:1 OR group) instead of forcing it from group
    // presence alone, which could shut a flowing 1:1
    // call's capture until the next poll.
    if presence != ParticipantPresence::Active && was_sharing {
        if let Ok(pipeline) = state.media_pipeline.lock()
            && let Some(pipeline) = pipeline.as_ref()
        {
            let _ = pipeline.set_screen_sharing(false);
        }
        #[cfg(target_os = "android")]
        crate::android::stop_android_screen_capture();
        broadcast_roster_signal(
            state,
            call_id,
            GroupCallSignal::ScreenShare { sharing: false },
            None,
        );
    }
    crate::apply_call_media_gate(state);
    // slice6-falsify-fix (P0-3): re-arm neighbours +
    // source roster immediately — the old path left the
    // pipeline armed for the pre-presence tree until an
    // unrelated join/leave — then reconcile actual legs.
    arm_relay_tree(state);
    broadcast_roster_signal(state, call_id, signal, None);
    let state_for_work = state.clone();
    state.runtime.spawn(async move {
        Box::pin(reconcile_legs(&state_for_work, call_id, kind, None)).await;
    });
    Ok(())
}

/// Tile grid model for the call screen, in the core's tile
/// order (active speaker first), with live levels for the
/// audio rings and the spotlight flag on the speaker.
/// Images come from the pipeline's tile store; a peer with
/// no decoded frame yet renders as a name tile, never a
/// fake image.
pub fn group_tiles(state: &AppState) -> Vec<GroupTileView> {
    let Ok(mut manager) = state.group_call.lock() else {
        return Vec::new();
    };
    let Some(session) = manager.session_mut() else {
        return Vec::new();
    };
    let now = now_millis();
    let active = session.active_speaker(now);
    let order = session.tile_order(now);
    // slice6: moderator pin takes the spotlight stage.
    let pinned = order.iter().find(|peer_id| {
        session
            .participant(peer_id)
            .is_some_and(|participant| participant.pinned)
    });
    let spotlight = spotlight_peer(pinned.map(String::as_str), active.as_deref(), order.len())
        .map(str::to_string);
    order
        .into_iter()
        .map(|peer_id| {
            let participant = session.participant(&peer_id);
            let level = participant.map_or(0.0, |p| p.audio_level);
            let muted = participant.is_some_and(|p| p.muted);
            GroupTileView {
                speaking: active.as_deref() == Some(peer_id.as_str()),
                spotlight: spotlight.as_deref() == Some(peer_id.as_str()),
                ring: ring_intensity(level, muted),
                name: display_name_for(state, &peer_id),
                // slice6
                pinned: participant.is_some_and(|p| p.pinned),
                hand_raised: participant.is_some_and(|p| p.hand_raised),
                moderator: session.is_moderator(&peer_id),
                presence: participant.map_or("active", |p| p.presence.code()),
                transport: participant.map_or("live", |p| p.transport.code()),
                peer_id,
                level,
                muted,
            }
        })
        .collect()
}

/// Whether a group-call session is live (ring/spotlight
/// repaint cadence gate for the node loop).
pub fn group_call_live(state: &AppState) -> bool {
    state
        .group_call
        .lock()
        .is_ok_and(|manager| manager.is_active())
}

/// slice7: the group call's own UI state source. The call
/// screen used to read only the 1:1 `CallSession`, so a
/// live group call (no 1:1 session) rendered "Idle" with
/// dead controls. This snapshot is taken under the manager
/// lock and the lock is dropped before any pipeline/UI
/// call, so lock ordering with the media paths cannot
/// form. No fake 1:1 session is ever synthesised.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools)] // UI snapshot flags rendered independently
pub struct GroupCallUiState {
    pub kind: GroupCallKind,
    pub local_muted: bool,
    pub local_video_on: bool,
    /// Peer id currently sharing their screen, if any.
    pub screen_sharer: Option<String>,
    pub local_sharing: bool,
    pub remote_sharing: bool,
    /// At least one remote leg is media-connected. The UI
    /// may say "Connected" only when this is true.
    pub any_leg_connected: bool,
    /// Participants in the call (invited..connected),
    /// including local.
    pub joined_count: usize,
    pub local_joined_millis: u64,
    pub host_id: String,
    pub local_id: String,
    /// Pipeline `SFrame` sealing actually armed (media
    /// key held and arm accepted), not merely key-held.
    pub sframe_armed: bool,
    // slice6: moderation/presence/transport snapshot.
    /// Local participant may issue moderation orders.
    pub local_is_moderator: bool,
    /// Local presence code.
    pub local_presence: &'static str,
    /// Any joined leg is reconnecting (UI: Reconnecting…).
    pub any_reconnecting: bool,
    /// Moderator-pinned peer, if any.
    pub pinned_peer: Option<String>,
    // slice6 completion: exactly one joined remote, so
    /// detach-to-1:1 can actually plan. The button used
    /// `joined_count == 2`, which counts invitees: it
    /// showed when the sole remote had not joined (tap
    /// refused) and hid when one joined peer plus
    /// invitees made detach possible.
    /// Whether detach back to 1:1 is currently possible.
    pub detachable: bool,
    // slice6-falsify-fix (P0-4): an epoch rotation is
    /// queued incomplete (removed participant may still
    /// hold the current secret; exclusion not complete).
    /// Set by `group_call_ui_state` from the manager;
    /// `from_session` alone cannot know it.
    pub epoch_rotation_pending: bool,
}

impl GroupCallUiState {
    /// Pure snapshot from a session (host-tested).
    #[must_use]
    pub fn from_session(session: &GroupCallSession, sframe_armed: bool) -> Option<Self> {
        if session.is_ended() {
            return None;
        }
        let local = session.participant(session.local_id())?;
        let screen_sharer = session.screen_sharer().map(str::to_string);
        Some(Self {
            kind: session.kind(),
            local_muted: local.muted,
            local_video_on: local.video_on,
            local_sharing: screen_sharer.as_deref() == Some(session.local_id()),
            remote_sharing: screen_sharer
                .as_deref()
                .is_some_and(|sharer| sharer != session.local_id()),
            screen_sharer,
            any_leg_connected: session
                .remote_peers()
                .iter()
                .any(|peer| peer.leg == LegState::Connected),
            joined_count: session.participant_count(),
            local_joined_millis: local.joined_millis,
            host_id: session.host_id().to_string(),
            local_id: session.local_id().to_string(),
            sframe_armed,
            // slice6
            local_is_moderator: session.local_is_moderator(),
            local_presence: local.presence.code(),
            any_reconnecting: session.remote_peers().iter().any(|peer| {
                peer.transport == TransportState::Reconnecting
                    && matches!(peer.leg, LegState::Connecting | LegState::Connected)
            }),
            pinned_peer: session
                .remote_peers()
                .iter()
                .find(|peer| peer.pinned)
                .map(|peer| peer.peer_id.clone()),
            detachable: session.joined_peer_ids().len() == 1,
            epoch_rotation_pending: false,
        })
    }
}

/// slice7: live group-call UI snapshot, or `None` when no
/// group call is live. Takes and drops the manager lock;
/// callers must not hold it across pipeline/UI calls.
#[must_use]
pub fn group_call_ui_state(state: &AppState) -> Option<GroupCallUiState> {
    // Pipeline first, manager second: never hold both.
    // UI may claim SFrame armed only when the pipeline
    // actually armed it — a held media key whose arm was
    // refused (direct-mode pipeline, stale epoch, bad
    // authorship config) must not read as sealed.
    let pipeline_armed = state
        .media_pipeline
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|pipeline| pipeline.sframe_armed()))
        .unwrap_or(false);
    let manager = state.group_call.lock().ok()?;
    let session = manager.session()?;
    let mut snapshot =
        GroupCallUiState::from_session(session, pipeline_armed && manager.media_key().is_some())?;
    snapshot.epoch_rotation_pending = manager.epoch_rotation_pending();
    Some(snapshot)
}

/// slice7: broadcast the local screen-share state to the
/// roster (signed `GroupCallSignal::ScreenShare` per
/// recipient, same fan-out as `broadcast_local_media_state`).
/// Returns whether the claim/release was accepted by the
/// session arbitration — the UI may show "sharing" only
/// when this returns true, i.e. the outbound signal exists.
pub fn broadcast_local_screen_share(state: &Arc<AppState>, sharing: bool) -> bool {
    let (call_id, recipients) = {
        let Ok(mut manager) = state.group_call.lock() else {
            return false;
        };
        // slice6-falsify-fix (P1-8): a share claim needs a
        // flowing group gate (joined connected leg, local
        // present), not merely the local roster default.
        // Release is always allowed.
        if sharing && !manager.local_capture_flowing() {
            return false;
        }
        let Some(session) = manager.session_mut() else {
            return false;
        };
        if session.is_ended() {
            return false;
        }
        let local_id = session.local_id().to_string();
        let accepted = if sharing {
            session.claim_screen_share(&local_id).is_ok()
        } else {
            session.release_screen_share(&local_id);
            true
        };
        if !accepted {
            return false;
        }
        let recipients: Vec<String> = session
            .remote_peers()
            .iter()
            .map(|participant| participant.peer_id.clone())
            .collect();
        (session.id(), recipients)
    };
    if recipients.is_empty() {
        return true;
    }
    let frame = GroupCallFrame::signal(call_id, GroupCallSignal::ScreenShare { sharing });
    let state_for_work = state.clone();
    let runtime = state.runtime.handle().clone();
    std::thread::spawn(move || {
        runtime.block_on(async move {
            for peer_id in recipients {
                send_frame_to_identity(&state_for_work, &peer_id, &frame).await;
            }
        });
    });
    true
}

/// `(session live, SFrame media key held)` for the call
/// security status line: the E2E group-media claim is
/// allowed only while a key for the live session is held.
pub fn group_call_security_facts(state: &AppState) -> (bool, bool) {
    let pipeline_armed = state
        .media_pipeline
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|pipeline| pipeline.sframe_armed()))
        .unwrap_or(false);
    state.group_call.lock().map_or((false, false), |manager| {
        (
            manager.is_active(),
            pipeline_armed && manager.media_key().is_some(),
        )
    })
}

#[cfg(test)]
mod slice7_ui_state_tests {
    use super::{GroupCallKind, GroupCallSession, GroupCallUiState, LegState};
    use uuid::Uuid;

    #[test]
    fn snapshot_connecting_then_connected_then_ended() {
        let mut call =
            GroupCallSession::new(Uuid::now_v7(), GroupCallKind::Video, "me", 1_000).unwrap();
        call.admit("peer", 1_100).unwrap();
        // Invited/connecting leg: UI must say connecting,
        // never connected, never idle.
        let snap = GroupCallUiState::from_session(&call, true).unwrap();
        assert!(!snap.any_leg_connected);
        assert_eq!(snap.joined_count, 2);
        assert_eq!(snap.local_joined_millis, 1_000);
        assert!(snap.sframe_armed);
        assert!(!snap.local_muted);
        assert!(snap.local_video_on);
        call.set_leg("peer", LegState::Connected).unwrap();
        let snap = GroupCallUiState::from_session(&call, false).unwrap();
        assert!(snap.any_leg_connected);
        assert!(!snap.sframe_armed);
        // Mute/camera flags ride the snapshot (handler path).
        call.set_media_flags("me", true, false).unwrap();
        let snap = GroupCallUiState::from_session(&call, false).unwrap();
        assert!(snap.local_muted);
        assert!(!snap.local_video_on);
        // Screen-share claim is visible only after arbitration.
        call.claim_screen_share("me").unwrap();
        let snap = GroupCallUiState::from_session(&call, false).unwrap();
        assert!(snap.local_sharing);
        assert!(!snap.remote_sharing);
        // Ended session: no snapshot (UI returns to idle).
        call.end();
        assert!(GroupCallUiState::from_session(&call, false).is_none());
    }
}

#[cfg(test)]
mod spotlight_tests {
    use super::{equivocation_banner_text, ring_intensity, spotlight_peer};

    #[test]
    fn ring_is_dark_when_muted_or_broken_and_curved_when_live() {
        assert_eq!(ring_intensity(0.9, true), 0.0);
        assert_eq!(ring_intensity(f32::NAN, false), 0.0);
        assert_eq!(ring_intensity(0.0, false), 0.0);
        assert_eq!(ring_intensity(1.0, false), 1.0);
        assert_eq!(ring_intensity(4.0, false), 1.0);
        // Speech-level RMS must be clearly visible, and a
        // louder voice must still read louder.
        let quiet = ring_intensity(0.04, false);
        let voice = ring_intensity(0.25, false);
        assert!(quiet > 0.15 && voice > quiet && voice < 1.0);
    }

    #[test]
    fn equivocation_banner_is_one_language_with_proof_pair() {
        let commitments = ("aaaa1111".to_string(), "bbbb2222".to_string());
        let en = equivocation_banner_text(
            false,
            "Host",
            &commitments,
            &["Alice".to_string()],
            &["Mallory".to_string()],
        );
        assert!(en.contains("Host signed two different"));
        assert!(en.contains("Alice") && en.contains("Mallory"));
        assert!(en.contains("aaaa1111 vs bbbb2222"));
        assert!(!en.contains('হ'));
        let bn = equivocation_banner_text(
            true,
            "Host",
            &commitments,
            &["Alice".to_string()],
            &["Mallory".to_string()],
        );
        assert!(bn.contains("দুটি ভিন্ন"));
        assert!(!bn.contains("signed two"));
        // Name cap: banner never dumps a whole roster.
        let many: Vec<String> = (0..6).map(|i| format!("P{i}")).collect();
        let capped = equivocation_banner_text(false, "H", &commitments, &many, &[]);
        assert!(capped.contains("and 3 more"));
        assert!(!capped.contains("P5"));
    }

    #[test]
    fn spotlight_needs_a_speaker_and_a_crowd() {
        assert_eq!(spotlight_peer(None, Some("a"), 3), Some("a"));
        assert_eq!(spotlight_peer(None, Some("a"), 1), None);
        assert_eq!(spotlight_peer(None, Some("a"), 0), None);
        assert_eq!(spotlight_peer(None, None, 4), None);
        // slice6: pin beats speaker for the stage.
        assert_eq!(spotlight_peer(Some("b"), Some("a"), 3), Some("b"));
        assert_eq!(spotlight_peer(Some("b"), None, 3), Some("b"));
    }
}

#[cfg(test)]
mod slice6_falsify_gate_flags_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn hosting_manager() -> GroupCallManager {
        let mut manager = GroupCallManager::new();
        manager
            .start_hosting(
                Uuid::now_v7(),
                GroupCallKind::Video,
                "me",
                &["peer-b".to_string()],
                1_000,
            )
            .unwrap();
        manager
    }

    #[test]
    fn flowing_needs_gate_open_joined_leg_with_real_transport() {
        // P1-5: invited-only / zero joined legs = shut,
        // however present the local participant is.
        let mut manager = hosting_manager();
        assert!(!manager.local_capture_flowing());
        manager
            .session_mut()
            .unwrap()
            .set_leg("peer-b", LegState::Connecting)
            .unwrap();
        let (connected, transport) = manager.fresh_leg_flags("peer-b");
        assert!(!manager.local_capture_flowing(), "ICE not connected");
        connected.store(true, Ordering::SeqCst);
        assert!(manager.local_capture_flowing());
        transport.store(1, Ordering::SeqCst);
        assert!(!manager.local_capture_flowing(), "reconnecting");
        transport.store(0, Ordering::SeqCst);
        // Remote stepped away: leg no longer gate-open.
        manager
            .session_mut()
            .unwrap()
            .set_participant_transport("peer-b", TransportState::Live);
        assert!(manager.local_capture_flowing());
        manager
            .session_mut()
            .unwrap()
            .set_local_presence_state(ParticipantPresence::SteppedAway)
            .unwrap();
        assert!(!manager.local_capture_flowing(), "local away");
    }

    #[test]
    fn fresh_leg_flags_orphan_previous_handler() {
        // P1-6: recreating a leg (incl. the primary)
        // orphans the previous PC's flags; no fold from
        // any shared slot exists to re-poison them.
        let mut manager = hosting_manager();
        let (old_connected, old_transport) = manager.fresh_leg_flags("peer-b");
        old_connected.store(true, Ordering::SeqCst);
        old_transport.store(2, Ordering::SeqCst);
        let (connected, transport) = manager.fresh_leg_flags("peer-b");
        assert!(!connected.load(Ordering::SeqCst));
        assert_eq!(transport.load(Ordering::SeqCst), 0);
        // Late writes from the old handler stay orphaned.
        old_connected.store(false, Ordering::SeqCst);
        old_transport.store(1, Ordering::SeqCst);
        assert_eq!(transport.load(Ordering::SeqCst), 0);
        assert!(Arc::ptr_eq(
            &manager.leg_connected_flag("peer-b").unwrap(),
            &connected
        ));
    }

    #[test]
    fn stepped_away_clears_local_sharer_for_release() {
        // P1-8 core half: presence change clears the
        // roster sharer (app half stops pipeline +
        // broadcasts release in set_group_presence), and
        // returning does not restore the claim.
        let mut manager = hosting_manager();
        manager
            .session_mut()
            .unwrap()
            .set_leg("peer-b", LegState::Connected)
            .unwrap();
        // Local leg is Connected by construction.
        manager
            .session_mut()
            .unwrap()
            .claim_screen_share("me")
            .unwrap();
        assert_eq!(manager.session().unwrap().screen_sharer(), Some("me"));
        manager
            .session_mut()
            .unwrap()
            .set_local_presence_state(ParticipantPresence::SteppedAway)
            .unwrap();
        assert_eq!(manager.session().unwrap().screen_sharer(), None);
        manager
            .session_mut()
            .unwrap()
            .set_local_presence_state(ParticipantPresence::Active)
            .unwrap();
        assert_eq!(manager.session().unwrap().screen_sharer(), None);
        // Another participant may now claim the floor.
        manager
            .session_mut()
            .unwrap()
            .claim_screen_share("peer-b")
            .unwrap();
        assert_eq!(manager.session().unwrap().screen_sharer(), Some("peer-b"));
    }
}
