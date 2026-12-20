//! Pre-call connection check / call readiness (innovation
//! slice): before the camera opens and WebRTC setup burns
//! seconds, assess everything this device already knows
//! about whether the call can work — peer address / DHT
//! route, ratchet session (signalling is sealed, so no
//! session means the offer can never be sent), presence,
//! blocked state, Android permissions, always-relay TURN
//! fail-closed state, metered/battery schedule and video
//! encoder availability.
//!
//! Honest scope: this is a *pre-flight* over local facts,
//! not a probe. It never pings the peer (that would leak
//! "about to call" and cost battery), never invents a
//! percentage, and a `Ready` verdict means "nothing known
//! blocks this call", not "the call will connect" — NAT
//! behaviour on the far side is only known once ICE runs.
//! Blocked verdicts fail fast in `start_call_with_kind`
//! before any capture starts; warnings ride along on the
//! call screen as one pill while ringing/connecting.

/// Peer presence as the readiness check sees it (from
/// authenticated heartbeats; `Unknown` also covers
/// privacy-hidden, which must never read as "offline").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerPresence {
    Online,
    Away,
    LastSeen,
    Unknown,
}

/// Measured/local inputs for one readiness assessment.
/// Every field is a fact the app already holds; nothing
/// here requires a network round trip.
#[derive(Clone, Copy, Debug)]
#[expect(clippy::struct_excessive_bools)]
pub struct ReadinessInput {
    /// Video call requested (audio otherwise).
    pub video: bool,
    /// A call is already ringing/connecting/connected.
    pub already_in_call: bool,
    /// The peer is blocked in the contact record.
    pub blocked: bool,
    /// A ratchet session exists, so sealed signalling
    /// (offer/ICE) can actually be sent.
    pub has_session: bool,
    /// No session yet, but one can be set up automatically
    /// before dialling (a route to the peer is known, so
    /// the identity exchange + handshake can run and the
    /// call waits for it). True on the pre-call pill, where
    /// "no session yet" is a setup warning, not a block —
    /// telling the user to message first and wait for a
    /// reply was the old dead end (device report
    /// 2026-12-20: blocked-preflight, blocker=Session, on a
    /// reachable peer). False once that automatic setup
    /// was tried and timed out, or when there is no route
    /// to run it over: then the missing session really is
    /// the blocker.
    pub session_setup_possible: bool,
    /// A dialable address is already known (invite/LAN/
    /// cached DHT). False + DHT on means a lookup will run.
    pub has_known_addr: bool,
    /// DHT discovery enabled (dial-by-ID lookup possible).
    pub dht_enabled: bool,
    /// The DHT lookup already ran and found nothing (the
    /// dial path, after `call_peer_addr`). False on the
    /// pre-lookup pill, where "no address yet + DHT on" is
    /// honestly a lookup warning; true once the lookup is
    /// exhausted, when there is no route at all and the
    /// route — not a downstream check like the missing
    /// session the unreachable peer also lacks — is the
    /// blocker the user must hear about.
    pub route_lookup_exhausted: bool,
    pub presence: PeerPresence,
    /// Android mic (+camera for video) permission.
    /// `None` = platform has no runtime permission model.
    pub permissions_granted: Option<bool>,
    /// Signal-style "always relay calls" is on.
    pub always_relay: bool,
    /// A user TURN relay is configured.
    pub turn_configured: bool,
    /// Public STUN is on (public-address discovery).
    pub use_stun: bool,
    /// Battery/metered schedule is deferring bulk traffic:
    /// video will compete with a constrained link.
    pub constrained_link: bool,
    /// This device can encode/send video. `None` = not
    /// checked (audio call).
    pub video_send_available: Option<bool>,
}

impl Default for ReadinessInput {
    fn default() -> Self {
        Self {
            video: false,
            already_in_call: false,
            blocked: false,
            has_session: true,
            session_setup_possible: false,
            has_known_addr: true,
            dht_enabled: true,
            route_lookup_exhausted: false,
            presence: PeerPresence::Unknown,
            permissions_granted: None,
            always_relay: false,
            turn_configured: false,
            use_stun: false,
            constrained_link: false,
            video_send_available: None,
        }
    }
}

/// One check in the pre-flight list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    NotInCall,
    NotBlocked,
    Session,
    Route,
    Presence,
    Permissions,
    RelayPolicy,
    NatDiscovery,
    LinkBudget,
    VideoEncoder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    /// Cannot be known locally; shown as unknown, never
    /// silently counted as a pass.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckResult {
    pub check: Check,
    pub status: CheckStatus,
}

/// How the offer/media is expected to travel, from local
/// facts only. `Direct` is an attempt, not a guarantee:
/// symmetric NAT on either side can still defeat it, which
/// is exactly why the no-STUN/no-TURN case warns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpectedRoute {
    /// Known address, direct ICE attempt.
    DirectKnownAddr,
    /// No address yet; DHT lookup runs first.
    DhtLookupThenDirect,
    /// Always-relay with a configured TURN relay.
    RelayOnly,
    /// No address and no DHT: nothing to dial.
    NoRoute,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Ready,
    ReadyWithWarnings,
    Blocked,
}

impl Verdict {
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::ReadyWithWarnings => "warnings",
            Self::Blocked => "blocked",
        }
    }
}

/// Full pre-flight report: verdict, expected route, the
/// checklist, and the single most important blocker /
/// warning (for the pill + fail-fast error).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessReport {
    pub verdict: Verdict,
    pub route: ExpectedRoute,
    pub checks: Vec<CheckResult>,
    /// First failing check, in priority order.
    pub blocker: Option<Check>,
    /// First warning check, in priority order.
    pub top_warning: Option<Check>,
    /// Video was requested but audio is the honest
    /// recommendation (constrained link / no encoder).
    pub suggest_audio_only: bool,
}

fn result(check: Check, status: CheckStatus) -> CheckResult {
    CheckResult { check, status }
}

/// Pure assessment. Priority order for blocker/warning is
/// the order checks are pushed: hard local blockers first,
/// then route, then quality warnings.
#[must_use]
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn assess(input: &ReadinessInput) -> ReadinessReport {
    let mut checks = Vec::with_capacity(10);

    checks.push(result(
        Check::NotInCall,
        if input.already_in_call {
            CheckStatus::Fail
        } else {
            CheckStatus::Pass
        },
    ));
    checks.push(result(
        Check::NotBlocked,
        if input.blocked {
            CheckStatus::Fail
        } else {
            CheckStatus::Pass
        },
    ));
    checks.push(result(
        Check::Permissions,
        match input.permissions_granted {
            Some(true) => CheckStatus::Pass,
            Some(false) => CheckStatus::Fail,
            None => CheckStatus::Unknown,
        },
    ));
    // Always-relay is fail-closed by design: on with no
    // TURN configured the call can never connect and must
    // never silently fall back to direct.
    checks.push(result(
        Check::RelayPolicy,
        if input.always_relay && !input.turn_configured {
            CheckStatus::Fail
        } else {
            CheckStatus::Pass
        },
    ));

    let route = if input.always_relay && input.turn_configured {
        ExpectedRoute::RelayOnly
    } else if input.has_known_addr {
        ExpectedRoute::DirectKnownAddr
    } else if input.dht_enabled && !input.route_lookup_exhausted {
        ExpectedRoute::DhtLookupThenDirect
    } else {
        ExpectedRoute::NoRoute
    };
    checks.push(result(
        Check::Route,
        match route {
            ExpectedRoute::DirectKnownAddr | ExpectedRoute::RelayOnly => CheckStatus::Pass,
            ExpectedRoute::DhtLookupThenDirect => CheckStatus::Warn,
            ExpectedRoute::NoRoute => CheckStatus::Fail,
        },
    ));
    // Sealed signalling: without a ratchet session the
    // offer cannot even be sealed. But a missing session
    // is not automatically a block: when a route is known
    // the dial path sets the session up itself (identity
    // exchange + handshake, bounded wait) and only fails
    // here if that setup timed out — so pre-setup this is
    // a warning ("session will be set up"), and a hard
    // fail only when setup is impossible or exhausted.
    checks.push(result(
        Check::Session,
        if input.has_session {
            CheckStatus::Pass
        } else if input.session_setup_possible {
            CheckStatus::Warn
        } else {
            CheckStatus::Fail
        },
    ));

    // NAT discovery: direct attempt with neither STUN nor
    // TURN only gathers host candidates — same-LAN works,
    // across the internet it often cannot. Relay-only and
    // STUN-on both answer this check.
    checks.push(result(
        Check::NatDiscovery,
        if input.always_relay || input.turn_configured || input.use_stun {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
    ));

    checks.push(result(
        Check::LinkBudget,
        if input.constrained_link {
            CheckStatus::Warn
        } else {
            CheckStatus::Pass
        },
    ));

    if input.video {
        checks.push(result(
            Check::VideoEncoder,
            match input.video_send_available {
                Some(true) => CheckStatus::Pass,
                Some(false) => CheckStatus::Warn,
                None => CheckStatus::Unknown,
            },
        ));
    }

    checks.push(result(
        Check::Presence,
        match input.presence {
            PeerPresence::Online => CheckStatus::Pass,
            // Away / last-seen / unknown is not "offline":
            // the peer may simply hide presence. Warn, never block.
            PeerPresence::Away | PeerPresence::LastSeen | PeerPresence::Unknown => {
                CheckStatus::Warn
            }
        },
    ));

    let blocker = checks
        .iter()
        .find(|c| c.status == CheckStatus::Fail)
        .map(|c| c.check);
    let top_warning = checks
        .iter()
        .find(|c| c.status == CheckStatus::Warn)
        .map(|c| c.check);
    let verdict = if blocker.is_some() {
        Verdict::Blocked
    } else if top_warning.is_some() {
        Verdict::ReadyWithWarnings
    } else {
        Verdict::Ready
    };
    let suggest_audio_only =
        input.video && (input.constrained_link || input.video_send_available == Some(false));

    ReadinessReport {
        verdict,
        route,
        checks,
        blocker,
        top_warning,
        suggest_audio_only,
    }
}

/// One group member as the group readiness gate sees them.
/// `reachable` needs all three local facts: not blocked, a
/// ratchet session (group frames + leg signalling are
/// sealed, so no session means the invite can never be
/// sealed), and a known address (`send_frame` dials known
/// addresses only — DHT lookup is not run per member, so
/// claiming DHT would reach them would be a fake promise).
#[derive(Clone, Copy, Debug)]
pub struct GroupMemberInput {
    /// Blocked in the contact record.
    pub blocked: bool,
    /// Ratchet session exists for sealed group frames.
    pub has_session: bool,
    /// Dialable address already known.
    pub has_known_addr: bool,
    /// Authenticated presence, if visible.
    pub presence: PeerPresence,
}

impl GroupMemberInput {
    /// Whether an invite leg can actually be attempted.
    #[must_use]
    pub fn reachable(self) -> bool {
        !self.blocked && self.has_session && self.has_known_addr
    }
}

/// Local facts for one group-call readiness assessment.
/// Member facts are per invitee (host excluded).
#[derive(Clone, Copy, Debug)]
#[expect(clippy::struct_excessive_bools)]
pub struct GroupReadinessInput<'a> {
    /// Video call requested (audio otherwise).
    pub video: bool,
    /// A 1:1 or group call is already live.
    pub already_in_call: bool,
    /// Android mic (+camera for video) permission.
    pub permissions_granted: Option<bool>,
    /// Signal-style "always relay calls" is on.
    pub always_relay: bool,
    /// A user TURN relay is configured.
    pub turn_configured: bool,
    /// Public STUN is on (public-address discovery).
    pub use_stun: bool,
    /// Battery/metered schedule constrains the link.
    pub constrained_link: bool,
    /// This device can encode/send video.
    pub video_send_available: Option<bool>,
    /// Per-invitee local facts.
    pub members: &'a [GroupMemberInput],
}

/// Why a group call must not start at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupBlocker {
    /// Another call is live; never overwrite it.
    AlreadyInCall,
    /// Mic/camera permission is off.
    Permissions,
    /// Always-relay on with no TURN: fail-closed, every
    /// leg would leak direct or never connect.
    RelayPolicy,
    /// Nobody to invite.
    NoMembers,
    /// Members exist but none is reachable (all blocked,
    /// session-less, or address-less): ringing locally
    /// would be a fake call.
    NoReachableMember,
}

/// Why a group call may start but deserves a warning pill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupWarning {
    /// Some invitees cannot be reached; the call starts
    /// with the reachable subset and says so (never a
    /// silent truncation — counts ride in the report).
    PartialReachability,
    /// No reachable member is known online.
    PresenceUnknown,
    /// No STUN/TURN: legs may only connect same-network.
    NatDiscovery,
    /// Metered/battery-saver link under mesh fan-out.
    LinkBudget,
    /// Video requested, this device cannot send it.
    VideoEncoder,
    /// Full video mesh: our uplink carries a packet copy
    /// per leg, so quality drops first on this device.
    MeshFanout,
}

/// Group pre-flight report. Counts are exact local facts,
/// never a predicted answer rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupReadinessReport {
    /// Overall verdict (same codes as the 1:1 pill).
    pub verdict: Verdict,
    /// First hard blocker, priority order.
    pub blocker: Option<GroupBlocker>,
    /// First warning, priority order.
    pub top_warning: Option<GroupWarning>,
    /// Invitees assessed (host excluded).
    pub total: usize,
    /// Invitees an invite leg can be attempted to.
    pub reachable: usize,
    /// Reachable invitees known online right now.
    pub online: usize,
    /// Video requested but audio is the honest pick.
    pub suggest_audio_only: bool,
}

/// Pure group assessment. Hard local blockers first, then
/// reachability, then quality warnings. A partial roster
/// warns instead of blocking: mesh calls degrade to the
/// reachable subset honestly, as long as at least one leg
/// can ring.
#[must_use]
pub fn assess_group(input: &GroupReadinessInput<'_>) -> GroupReadinessReport {
    let total = input.members.len();
    let reachable = input.members.iter().filter(|m| m.reachable()).count();
    let online = input
        .members
        .iter()
        .filter(|m| m.reachable() && m.presence == PeerPresence::Online)
        .count();

    let blocker = if input.already_in_call {
        Some(GroupBlocker::AlreadyInCall)
    } else if input.permissions_granted == Some(false) {
        Some(GroupBlocker::Permissions)
    } else if input.always_relay && !input.turn_configured {
        Some(GroupBlocker::RelayPolicy)
    } else if total == 0 {
        Some(GroupBlocker::NoMembers)
    } else if reachable == 0 {
        Some(GroupBlocker::NoReachableMember)
    } else {
        None
    };

    let top_warning = if reachable < total {
        Some(GroupWarning::PartialReachability)
    } else if online == 0 {
        Some(GroupWarning::PresenceUnknown)
    } else if !input.always_relay && !input.turn_configured && !input.use_stun {
        Some(GroupWarning::NatDiscovery)
    } else if input.constrained_link {
        Some(GroupWarning::LinkBudget)
    } else if input.video && input.video_send_available == Some(false) {
        Some(GroupWarning::VideoEncoder)
    } else if input.video && reachable >= 3 {
        // 4-person video mesh = 3 uplink copies of every
        // packet from this device.
        Some(GroupWarning::MeshFanout)
    } else {
        None
    };

    let verdict = if blocker.is_some() {
        Verdict::Blocked
    } else if top_warning.is_some() {
        Verdict::ReadyWithWarnings
    } else {
        Verdict::Ready
    };
    let suggest_audio_only =
        input.video && (input.constrained_link || input.video_send_available == Some(false));

    GroupReadinessReport {
        verdict,
        blocker,
        top_warning,
        total,
        reachable,
        online,
        suggest_audio_only,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready() -> ReadinessInput {
        ReadinessInput {
            presence: PeerPresence::Online,
            use_stun: true,
            ..ReadinessInput::default()
        }
    }

    #[test]
    fn clean_local_facts_are_ready() {
        let report = assess(&ready());
        assert_eq!(report.verdict, Verdict::Ready);
        assert_eq!(report.route, ExpectedRoute::DirectKnownAddr);
        assert_eq!(report.blocker, None);
        assert_eq!(report.top_warning, None);
    }

    #[test]
    fn hard_blockers_fail_in_priority_order() {
        let mut input = ready();
        input.blocked = true;
        input.has_session = false;
        assert_eq!(assess(&input).blocker, Some(Check::NotBlocked));
        input.blocked = false;
        let report = assess(&input);
        assert_eq!(report.verdict, Verdict::Blocked);
        assert_eq!(report.blocker, Some(Check::Session));
        input.has_session = true;
        input.already_in_call = true;
        assert_eq!(assess(&input).blocker, Some(Check::NotInCall));
        input.already_in_call = false;
        input.permissions_granted = Some(false);
        assert_eq!(assess(&input).blocker, Some(Check::Permissions));
    }

    #[test]
    fn missing_session_warns_when_setup_is_possible_blocks_when_exhausted() {
        // Device report 2026-12-20: reachable peer, no
        // session yet — the call must set the session up
        // itself, not dead-end at blocked-preflight.
        let mut input = ready();
        input.has_session = false;
        input.session_setup_possible = true;
        let report = assess(&input);
        assert_eq!(report.verdict, Verdict::ReadyWithWarnings);
        assert_eq!(report.blocker, None);
        assert_eq!(report.top_warning, Some(Check::Session));
        // Setup tried and timed out (or no route to run it
        // over): now the missing session is the blocker.
        input.session_setup_possible = false;
        let report = assess(&input);
        assert_eq!(report.verdict, Verdict::Blocked);
        assert_eq!(report.blocker, Some(Check::Session));
    }

    #[test]
    fn always_relay_without_turn_is_blocked_never_direct() {
        let mut input = ready();
        input.always_relay = true;
        let report = assess(&input);
        assert_eq!(report.verdict, Verdict::Blocked);
        assert_eq!(report.blocker, Some(Check::RelayPolicy));
        input.turn_configured = true;
        let report = assess(&input);
        assert_eq!(report.route, ExpectedRoute::RelayOnly);
        assert_ne!(report.verdict, Verdict::Blocked);
    }

    #[test]
    fn route_matrix() {
        let mut input = ready();
        input.has_known_addr = false;
        let report = assess(&input);
        assert_eq!(report.route, ExpectedRoute::DhtLookupThenDirect);
        assert_eq!(report.verdict, Verdict::ReadyWithWarnings);
        input.dht_enabled = false;
        let report = assess(&input);
        assert_eq!(report.route, ExpectedRoute::NoRoute);
        assert_eq!(report.blocker, Some(Check::Route));
        // Dial path: the DHT lookup already ran and found
        // nothing. No route at all — and the route, not the
        // session the unreachable peer also lacks, is the
        // blocker reported.
        input.dht_enabled = true;
        input.route_lookup_exhausted = true;
        input.has_session = false;
        let report = assess(&input);
        assert_eq!(report.route, ExpectedRoute::NoRoute);
        assert_eq!(report.verdict, Verdict::Blocked);
        assert_eq!(report.blocker, Some(Check::Route));
    }

    #[test]
    fn presence_unknown_warns_but_never_blocks() {
        let mut input = ready();
        input.presence = PeerPresence::Unknown;
        let report = assess(&input);
        assert_eq!(report.verdict, Verdict::ReadyWithWarnings);
        assert_eq!(report.top_warning, Some(Check::Presence));
        input.presence = PeerPresence::LastSeen;
        assert_ne!(assess(&input).verdict, Verdict::Blocked);
    }

    #[test]
    fn no_stun_no_turn_warns_about_nat() {
        let mut input = ready();
        input.use_stun = false;
        let report = assess(&input);
        assert_eq!(report.top_warning, Some(Check::NatDiscovery));
        input.turn_configured = true;
        assert_eq!(assess(&input).verdict, Verdict::Ready);
    }

    #[test]
    fn video_on_constrained_link_suggests_audio() {
        let mut input = ready();
        input.video = true;
        input.video_send_available = Some(true);
        input.constrained_link = true;
        let report = assess(&input);
        assert!(report.suggest_audio_only);
        assert_eq!(report.verdict, Verdict::ReadyWithWarnings);
        input.constrained_link = false;
        input.video_send_available = Some(false);
        assert!(assess(&input).suggest_audio_only);
        // Audio calls never get the suggestion.
        input.video = false;
        assert!(!assess(&input).suggest_audio_only);
    }

    #[test]
    fn desktop_permissions_are_unknown_not_pass() {
        let report = assess(&ready());
        let permissions = report
            .checks
            .iter()
            .find(|c| c.check == Check::Permissions)
            .expect("permissions check present");
        assert_eq!(permissions.status, CheckStatus::Unknown);
        // Unknown alone does not downgrade the verdict.
        assert_eq!(report.verdict, Verdict::Ready);
    }
    fn member(reachable: bool, presence: PeerPresence) -> GroupMemberInput {
        GroupMemberInput {
            blocked: !reachable,
            has_session: reachable,
            has_known_addr: reachable,
            presence,
        }
    }

    fn group(members: &[GroupMemberInput]) -> GroupReadinessInput<'_> {
        GroupReadinessInput {
            video: false,
            already_in_call: false,
            permissions_granted: None,
            always_relay: false,
            turn_configured: false,
            use_stun: true,
            constrained_link: false,
            video_send_available: None,
            members,
        }
    }

    #[test]
    fn group_all_reachable_online_is_ready() {
        let members = [member(true, PeerPresence::Online); 3];
        let report = assess_group(&group(&members));
        assert_eq!(report.verdict, Verdict::Ready);
        assert_eq!((report.total, report.reachable, report.online), (3, 3, 3));
    }

    #[test]
    fn group_partial_roster_warns_with_exact_counts() {
        let members = [
            member(true, PeerPresence::Online),
            member(false, PeerPresence::Unknown),
            GroupMemberInput {
                blocked: false,
                has_session: false,
                has_known_addr: true,
                presence: PeerPresence::Online,
            },
        ];
        let report = assess_group(&group(&members));
        assert_eq!(report.verdict, Verdict::ReadyWithWarnings);
        assert_eq!(report.top_warning, Some(GroupWarning::PartialReachability));
        assert_eq!((report.total, report.reachable), (3, 1));
    }

    #[test]
    fn group_no_reachable_member_blocks() {
        let members = [member(false, PeerPresence::Online); 2];
        let report = assess_group(&group(&members));
        assert_eq!(report.verdict, Verdict::Blocked);
        assert_eq!(report.blocker, Some(GroupBlocker::NoReachableMember));
        let empty: [GroupMemberInput; 0] = [];
        assert_eq!(
            assess_group(&group(&empty)).blocker,
            Some(GroupBlocker::NoMembers)
        );
    }

    #[test]
    fn group_hard_blockers_beat_reachability() {
        let members = [member(true, PeerPresence::Online)];
        let mut input = group(&members);
        input.always_relay = true;
        assert_eq!(
            assess_group(&input).blocker,
            Some(GroupBlocker::RelayPolicy)
        );
        input.turn_configured = true;
        input.permissions_granted = Some(false);
        assert_eq!(
            assess_group(&input).blocker,
            Some(GroupBlocker::Permissions)
        );
        input.already_in_call = true;
        assert_eq!(
            assess_group(&input).blocker,
            Some(GroupBlocker::AlreadyInCall)
        );
    }

    #[test]
    fn group_full_video_mesh_warns_fanout() {
        let members = [member(true, PeerPresence::Online); 3];
        let mut input = group(&members);
        input.video = true;
        input.video_send_available = Some(true);
        let report = assess_group(&input);
        assert_eq!(report.top_warning, Some(GroupWarning::MeshFanout));
        input.constrained_link = true;
        assert!(assess_group(&input).suggest_audio_only);
    }
}
