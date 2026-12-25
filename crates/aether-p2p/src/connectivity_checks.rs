//! Coordinated connectivity checks: candidate pairs, roles,
//! simultaneous-open timing and nomination.
//!
//! # Why this exists
//!
//! Aether already gathers candidates (host / reflexive /
//! predicted-port / volunteer-relay), ranks them
//! ([`crate::endpoints`]) and sprays predicted ports while
//! dialing. What it lacked — and what mature P2P stacks treat
//! as the core of NAT traversal — is *coordination* between
//! the two sides:
//!
//! 1. **Roles.** Exactly one side is controlling, the other
//!    controlled, decided deterministically from both endpoint
//!    ids so the two phones agree without a round trip. The
//!    controlling side nominates the winning pair; the
//!    controlled side never nominates, so the pair cannot
//!    flap between two "winners".
//! 2. **Candidate pairs, not a flat address list.** Checks run
//!    per (local, remote) pair in priority order with their
//!    own state, retransmit backoff and failure accounting,
//!    instead of one opaque dial over a merged address set
//!    where a dead pair burns the whole budget invisibly.
//! 3. **Simultaneous-open window.** Address-dependent NAT
//!    filtering only admits the peer's packets after we have
//!    sent toward the peer. Spray therefore has to overlap
//!    the peer's own sending. Both sides derive the same
//!    rendezvous instant from a shared epoch (the DHT record
//!    / deposit timestamp both already see) and burst inside
//!    a bounded window around it, the controlled side
//!    starting slightly earlier so its mapping is open when
//!    the controlling side's checks arrive.
//! 4. **Ordered fallback with deadlines.** Direct pairs,
//!    then predicted-port spray, then volunteer relay, then
//!    DHT mailbox deposit — each stage gets a deadline and
//!    the plan reports which stage is active, so the UI can
//!    name the exact blocker instead of a generic failure.
//!
//! This module is a pure state machine: no sockets, no
//! timers, no allocation beyond the pair list. The caller
//! feeds it check outcomes and asks what to send next. That
//! keeps it unit-testable on the host and reusable from the
//! dial path, the call path and the relay binder.
//!
//! Clean-room note: the mechanisms (candidate priorities,
//! controlling/controlled roles, nomination, simultaneous
//! open) are the public ICE concepts from RFC 8445, written
//! here from scratch for Aether's iroh/QUIC transport. No
//! third-party messenger code was copied.

use std::net::SocketAddr;
use std::time::Duration;

/// How a candidate address was learned. Ordering is the
/// preference order: earlier variants are tried first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidateKind {
    /// Interface address, directly reachable.
    Host,
    /// Router-mapped (`UPnP` IGD / NAT-PMP): a stable public
    /// mapping the router forwards to us. Beats reflexive:
    /// no mapping-expiry or filtering guesswork.
    Mapped,
    /// Server-reflexive: our public mapping as seen by STUN /
    /// a DHT peer.
    Reflexive,
    /// Predicted next NAT mapping (port-prediction window).
    Predicted,
    // slice8: router mapping whose external address is
    // private/CGNAT (double NAT): real on the parent LAN,
    // dead from the internet. Demoted below reflexive and
    // predicted so it is never ranked first, kept above
    // relay because a same-parent-LAN peer can still use it
    // without spending a volunteer's bandwidth.
    MappedDemoted,
    /// Volunteer peer relay (the TURN-equivalent stage).
    Relay,
}

impl CandidateKind {
    /// Type preference used by the priority formula. Host
    /// beats reflexive beats predicted beats relay, matching
    /// the fallback order: relay is a last resort because it
    /// spends a third party's bandwidth.
    #[must_use]
    pub const fn type_preference(self) -> u32 {
        match self {
            Self::Host => 126,
            Self::Mapped => 110,
            Self::Reflexive => 100,
            Self::Predicted => 60,
            Self::MappedDemoted => 40, // slice8
            Self::Relay => 0,
        }
    }
}

/// One reachable-address candidate for one side.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Candidate {
    /// Socket address to check.
    pub addr: SocketAddr,
    /// How it was learned.
    pub kind: CandidateKind,
    /// Local preference 0..=65535 (interface / freshness
    /// ranking from the caller; higher is better).
    pub local_preference: u16,
    /// Component: 1 = primary stream, 2+ = extra components
    /// (kept for parity with multi-component sessions).
    pub component: u8,
}

impl Candidate {
    /// Candidate priority: type preference dominates, then
    /// local preference, then component. Wider than the
    /// classic 32-bit formula so freshness ranking cannot
    /// overflow into the type field.
    #[must_use]
    pub fn priority(self) -> u64 {
        let type_part = u64::from(self.kind.type_preference()) << 48;
        let local_part = u64::from(self.local_preference) << 16;
        let component_part = (256 - u64::from(self.component)) & 0xff;
        type_part | local_part | component_part
    }
}

/// Which side nominates the winning pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Sends checks and nominates the first pair that works.
    Controlling,
    /// Sends checks, accepts the peer's nomination.
    Controlled,
}

/// Decide roles deterministically from both endpoint ids.
/// Both sides compute the same answer from the same pair of
/// ids; the lexicographically smaller id controls. Equal ids
/// (self-dial) resolve to controlling so the state machine
/// still terminates.
#[must_use]
pub fn role_for(local_id: &[u8], remote_id: &[u8]) -> Role {
    if local_id <= remote_id {
        Role::Controlling
    } else {
        Role::Controlled
    }
}

/// Lifecycle of one candidate pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairState {
    /// Not checked yet.
    Waiting,
    /// A check is in flight.
    InProgress,
    /// A check round trip succeeded; eligible to nominate.
    Succeeded,
    /// Checks exhausted; pair is dead for this session.
    Failed,
    /// Selected for traffic.
    Nominated,
}

/// One (local, remote) candidate pair and its check state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidatePair {
    /// Our candidate.
    pub local: Candidate,
    /// Peer's candidate.
    pub remote: Candidate,
    /// Pair priority (controlling side's candidate weighted
    /// higher, per the classic formula).
    pub priority: u64,
    /// Check lifecycle.
    pub state: PairState,
    /// Checks sent for this pair so far.
    pub checks_sent: u32,
}

/// Compact 31-bit candidate key for pair ordering: type
/// preference (7 bits), local preference (16), component.
fn candidate_pair_key(candidate: Candidate) -> u64 {
    (u64::from(candidate.kind.type_preference()) << 24)
        | (u64::from(candidate.local_preference) << 8)
        | ((256 - u64::from(candidate.component)) & 0xff)
}

/// Pair priority: the controlling candidate dominates so both
/// sides order the same pairs the same way. Lexicographic
/// (min, max, controlling-stronger) per RFC 8445 §6.1.2.3,
/// packed without overlap: the old `(min << 1) | tie |
/// (max >> 32)` OR-mixed the max term into the min term's
/// local-preference bits (and the tie bit), so a weaker-min
/// pair with a strong max could outrank a stronger-min
/// pair and the tie-break was corrupted by max's low bit.
#[must_use]
pub fn pair_priority(role: Role, local: Candidate, remote: Candidate) -> u64 {
    let (controlling, controlled) = match role {
        Role::Controlling => (candidate_pair_key(local), candidate_pair_key(remote)),
        Role::Controlled => (candidate_pair_key(remote), candidate_pair_key(local)),
    };
    let min = controlling.min(controlled);
    let max = controlling.max(controlled);
    (min << 33) | (max << 1) | u64::from(controlling > controlled)
}

/// Form pairs from both candidate sets, best first, capped.
/// Duplicate (local, remote) combinations collapse; relay
/// remotes pair only with our best local candidate (a relay
/// does not care which of our mappings reaches it, and
/// pairing it with everything wastes check budget).
#[must_use]
pub fn form_pairs(
    role: Role,
    local: &[Candidate],
    remote: &[Candidate],
    cap: usize,
) -> Vec<CandidatePair> {
    let mut pairs: Vec<CandidatePair> = Vec::new();
    let best_local = local.iter().max_by_key(|c| c.priority()).copied();
    for &l in local {
        for &r in remote {
            if r.kind == CandidateKind::Relay && Some(l) != best_local {
                continue;
            }
            if l.component != r.component {
                continue;
            }
            if pairs.iter().any(|p| p.local == l && p.remote == r) {
                continue;
            }
            pairs.push(CandidatePair {
                local: l,
                remote: r,
                priority: pair_priority(role, l, r),
                state: PairState::Waiting,
                checks_sent: 0,
            });
        }
    }
    pairs.sort_by_key(|pair| std::cmp::Reverse(pair.priority));
    pairs.truncate(cap);
    pairs
}

/// Retransmit schedule for one pair: first check immediate,
/// then doubling backoff with a ceiling. A pair is declared
/// failed after [`MAX_CHECKS_PER_PAIR`] unanswered checks.
pub const MAX_CHECKS_PER_PAIR: u32 = 5;
/// First retransmit delay.
pub const CHECK_BASE_DELAY: Duration = Duration::from_millis(300);
/// Retransmit delay ceiling.
pub const CHECK_MAX_DELAY: Duration = Duration::from_millis(2400);

/// Delay before check number `checks_sent + 1` (0 = send now).
#[must_use]
pub fn check_delay(checks_sent: u32) -> Duration {
    if checks_sent == 0 {
        return Duration::ZERO;
    }
    let shift = (checks_sent - 1).min(3);
    (CHECK_BASE_DELAY * (1u32 << shift)).min(CHECK_MAX_DELAY)
}

/// Fallback stages in order, each with its own deadline.
/// The stage is what the UI names while connecting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FallbackStage {
    /// Host/reflexive candidate pairs.
    Direct,
    /// Predicted-port spray inside the simultaneous window.
    Spray,
    /// Volunteer peer relay bind.
    Relay,
    /// DHT mailbox / first-contact deposit (store-and-forward).
    Deposit,
}

impl FallbackStage {
    /// Budget for this stage before falling through.
    #[must_use]
    pub const fn deadline(self) -> Duration {
        match self {
            Self::Direct => Duration::from_secs(4),
            Self::Spray => Duration::from_secs(6),
            Self::Relay => Duration::from_secs(8),
            Self::Deposit => Duration::from_secs(30),
        }
    }

    /// Next stage, or `None` when the plan is exhausted.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::Direct => Some(Self::Spray),
            Self::Spray => Some(Self::Relay),
            Self::Relay => Some(Self::Deposit),
            Self::Deposit => None,
        }
    }

    /// Stable machine-readable name for diagnostics chips.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Direct => "DIRECT",
            Self::Spray => "SPRAY",
            Self::Relay => "RELAY",
            Self::Deposit => "DEPOSIT",
        }
    }
}

/// Simultaneous-open timing derived from a shared epoch.
///
/// Both sides know an epoch instant (for example the
/// timestamp inside the signed DHT record or the deposit
/// they just exchanged). The burst window opens at
/// `epoch + offset(role)` and lasts [`SIMULTANEOUS_WINDOW`]. The
/// controlled side starts first so its outbound packets
/// open its NAT filtering before the controlling side's
/// checks land.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimultaneousWindow {
    /// Milliseconds from the shared epoch until our burst.
    pub start_offset_millis: u64,
    /// Burst length.
    pub window: Duration,
}

/// Burst length for one simultaneous-open round.
pub const SIMULTANEOUS_WINDOW: Duration = Duration::from_millis(1500);
/// Controlled side head start.
pub const CONTROLLED_HEAD_START_MILLIS: u64 = 250;
/// Controlling side delay after the epoch.
pub const CONTROLLING_OFFSET_MILLIS: u64 = 500;

/// Window for our role in a round anchored at a shared epoch.
#[must_use]
pub const fn simultaneous_window(role: Role) -> SimultaneousWindow {
    let start_offset_millis = match role {
        Role::Controlled => CONTROLLING_OFFSET_MILLIS - CONTROLLED_HEAD_START_MILLIS,
        Role::Controlling => CONTROLLING_OFFSET_MILLIS,
    };
    SimultaneousWindow {
        start_offset_millis,
        window: SIMULTANEOUS_WINDOW,
    }
}

/// The check session: pairs, role, stage and nomination.
///
/// Feed outcomes with [`CheckSession::on_check_result`];
/// ask [`CheckSession::next_checks`] what to send. The
/// session nominates automatically on the controlling side
/// (first succeeded pair wins — waiting for a "better" pair
/// is what makes calls feel slow) and accepts nomination on
/// the controlled side via [`CheckSession::on_nomination`].
#[derive(Clone, Debug)]
pub struct CheckSession {
    role: Role,
    pairs: Vec<CandidatePair>,
    stage: FallbackStage,
    nominated: Option<usize>,
}

impl CheckSession {
    /// Start a session over formed pairs.
    #[must_use]
    pub fn new(role: Role, pairs: Vec<CandidatePair>) -> Self {
        Self {
            role,
            pairs,
            stage: FallbackStage::Direct,
            nominated: None,
        }
    }

    /// Our role.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// Current fallback stage.
    #[must_use]
    pub const fn stage(&self) -> FallbackStage {
        self.stage
    }

    /// All pairs, best first.
    #[must_use]
    pub fn pairs(&self) -> &[CandidatePair] {
        &self.pairs
    }

    /// The nominated pair, once selected.
    #[must_use]
    pub fn nominated(&self) -> Option<&CandidatePair> {
        self.nominated.map(|i| &self.pairs[i])
    }

    /// Pairs whose next check should be sent now, best
    /// first, at most `parallel` of them. Marks them
    /// in-progress and counts the check. Pairs belonging to
    /// a later stage (predicted/relay remotes) are held
    /// until the session reaches that stage, so a relay
    /// bind never races a direct pair that would have won.
    pub fn next_checks(&mut self, parallel: usize) -> Vec<CandidatePair> {
        let stage = self.stage;
        let mut out = Vec::new();
        for pair in &mut self.pairs {
            if out.len() >= parallel {
                break;
            }
            if pair.state != PairState::Waiting {
                continue;
            }
            if !stage_allows(stage, pair.remote.kind) {
                continue;
            }
            pair.state = PairState::InProgress;
            pair.checks_sent += 1;
            out.push(*pair);
        }
        out
    }

    fn stage_allows(&self, kind: CandidateKind) -> bool {
        stage_allows(self.stage, kind)
    }

    /// Record a check outcome for the pair identified by its
    /// addresses. Success nominates immediately on the
    /// controlling side. Failure returns the pair to waiting
    /// until its checks are exhausted, then fails it; when
    /// every pair of the current stage has failed, the
    /// session advances to the next stage. Returns the new
    /// stage if it changed.
    pub fn on_check_result(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
        succeeded: bool,
    ) -> Option<FallbackStage> {
        let idx = self
            .pairs
            .iter()
            .position(|p| p.local.addr == local && p.remote.addr == remote)?;
        if succeeded {
            self.pairs[idx].state = PairState::Succeeded;
            if self.role == Role::Controlling && self.nominated.is_none() {
                self.pairs[idx].state = PairState::Nominated;
                self.nominated = Some(idx);
            }
            return None;
        }
        self.pairs[idx].state = if self.pairs[idx].checks_sent >= MAX_CHECKS_PER_PAIR {
            PairState::Failed
        } else {
            PairState::Waiting
        };
        self.advance_stage_if_exhausted()
    }

    /// Controlled side: accept the peer's nomination of the
    /// pair with this remote address (our local side is
    /// whichever candidate the check arrived on). Returns
    /// false when no such pair exists — a nomination for an
    /// unknown pair is ignored, never trusted blindly.
    pub fn on_nomination(&mut self, remote: SocketAddr) -> bool {
        if self.role != Role::Controlled || self.nominated.is_some() {
            return false;
        }
        let Some(idx) = self.pairs.iter().position(|p| p.remote.addr == remote) else {
            return false;
        };
        self.pairs[idx].state = PairState::Nominated;
        self.nominated = Some(idx);
        true
    }

    /// Force-advance to the next fallback stage (deadline
    /// expiry). Returns the new stage, or `None` when the
    /// plan is exhausted and the caller should deposit /
    /// report the honest failure.
    pub fn advance_stage(&mut self) -> Option<FallbackStage> {
        self.stage = self.stage.next()?;
        Some(self.stage)
    }

    fn advance_stage_if_exhausted(&mut self) -> Option<FallbackStage> {
        if self.nominated.is_some() {
            return None;
        }
        let stage_pairs_live = self.pairs.iter().any(|p| {
            self.stage_allows(p.remote.kind)
                && matches!(
                    p.state,
                    PairState::Waiting | PairState::InProgress | PairState::Succeeded
                )
        });
        if stage_pairs_live {
            return None;
        }
        self.advance_stage()
    }

    /// True when every pair failed and no stage remains:
    /// the honest end of the plan.
    #[must_use]
    pub fn exhausted(&self) -> bool {
        self.nominated.is_none()
            && self.stage == FallbackStage::Deposit
            && self.pairs.iter().all(|p| p.state == PairState::Failed)
    }
}

fn stage_allows(stage: FallbackStage, kind: CandidateKind) -> bool {
    match stage {
        FallbackStage::Direct => matches!(
            kind,
            CandidateKind::Host | CandidateKind::Mapped | CandidateKind::Reflexive
        ),
        FallbackStage::Spray => kind != CandidateKind::Relay,
        // slice8: MappedDemoted only joins at Spray stage
        // (stage_allows Direct excludes it by construction).
        FallbackStage::Relay | FallbackStage::Deposit => true,
    }
}

// slice8: candidate counts, route kind, deadline-driven plan.
/// Candidate counts by kind (diagnostics: stage + counts,
/// never addresses).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CandidateCounts {
    pub host: u32,
    pub mapped: u32,
    /// Subset of `mapped` whose external address is
    /// private/CGNAT (double NAT, demoted). Diagnostics can
    /// name double-NAT instead of reporting a healthy mapped
    /// candidate; not added into `total` (already in mapped).
    pub mapped_demoted: u32,
    pub reflexive: u32,
    pub predicted: u32,
    pub relay: u32,
}

impl CandidateCounts {
    #[must_use]
    pub fn total(self) -> u32 {
        self.host + self.mapped + self.reflexive + self.predicted + self.relay
    }
    fn note(&mut self, kind: CandidateKind) {
        match kind {
            CandidateKind::Host => self.host += 1,
            CandidateKind::Mapped => self.mapped += 1,
            CandidateKind::MappedDemoted => {
                self.mapped += 1;
                self.mapped_demoted += 1;
            }
            CandidateKind::Reflexive => self.reflexive += 1,
            CandidateKind::Predicted => self.predicted += 1,
            CandidateKind::Relay => self.relay += 1,
        }
    }
}

/// Live route actually carrying traffic (UI indicator).
/// `Turn` is only ever a user-configured TURN server —
/// Aether operates none; `PeerRelay` is a consenting
/// volunteer. (slice8)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveRouteKind {
    Direct,
    Turn,
    PeerRelay,
    Deposit,
    Unknown,
}

impl LiveRouteKind {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Turn => "turn",
            Self::PeerRelay => "peer-relay",
            Self::Deposit => "deposit",
            Self::Unknown => "unknown",
        }
    }
}

impl CheckSession {
    /// Remote candidate counts by kind, deduplicated by
    /// address (pairs multiply addresses; counts must not).
    #[must_use]
    pub fn remote_counts(&self) -> CandidateCounts {
        let mut counts = CandidateCounts::default();
        let mut seen: Vec<SocketAddr> = Vec::new();
        for pair in &self.pairs {
            if !seen.contains(&pair.remote.addr) {
                seen.push(pair.remote.addr);
                counts.note(pair.remote.kind);
            }
        }
        counts
    }

    /// Route of the nominated pair, if any.
    #[must_use]
    pub fn route_kind(&self) -> LiveRouteKind {
        match self.nominated() {
            Some(pair) if pair.remote.kind == CandidateKind::Relay => LiveRouteKind::PeerRelay,
            Some(_) => LiveRouteKind::Direct,
            None if self.stage == FallbackStage::Deposit => LiveRouteKind::Deposit,
            None => LiveRouteKind::Unknown,
        }
    }

    /// Mark every live pair of the current stage failed
    /// (the transport reported the whole stage's dial dead;
    /// iroh probes paths inside one connect, so per-pair
    /// outcomes are not individually observable — this is
    /// the honest granularity). Advances the stage.
    pub fn fail_current_stage(&mut self) -> Option<FallbackStage> {
        let stage = self.stage;
        for pair in &mut self.pairs {
            if stage_allows(stage, pair.remote.kind)
                && matches!(pair.state, PairState::Waiting | PairState::InProgress)
            {
                pair.state = PairState::Failed;
            }
        }
        self.advance_stage_if_exhausted()
    }
}

/// Deadline-driven fallback executor: wraps a
/// [`CheckSession`] with per-stage deadlines on a
/// caller-supplied monotonic clock (millis). `poll` is the
/// single decision point the dial loop calls: it advances
/// Direct → Spray → Relay → Deposit when a stage deadline
/// expires or its pairs exhaust, and reports exhaustion
/// honestly instead of hanging. This replaces ad-hoc
/// stage bookkeeping in the dial path. (slice8)
#[derive(Clone, Debug)]
pub struct FallbackPlan {
    session: CheckSession,
    stage_started_millis: u64,
    started_millis: u64,
    /// Deposit stage itself failed/expired (it has no pairs,
    /// so pair state alone cannot report its outcome).
    deposit_exhausted: bool,
}

impl FallbackPlan {
    #[must_use]
    pub fn new(session: CheckSession, now_millis: u64) -> Self {
        Self {
            session,
            stage_started_millis: now_millis,
            started_millis: now_millis,
            deposit_exhausted: false,
        }
    }
    #[must_use]
    pub const fn session(&self) -> &CheckSession {
        &self.session
    }
    pub fn session_mut(&mut self) -> &mut CheckSession {
        &mut self.session
    }
    #[must_use]
    pub const fn stage(&self) -> FallbackStage {
        self.session.stage()
    }
    /// Millis left in the current stage (0 = expired).
    #[must_use]
    pub fn stage_remaining_millis(&self, now_millis: u64) -> u64 {
        let budget = u64::try_from(self.session.stage().deadline().as_millis()).unwrap_or(0);
        budget.saturating_sub(now_millis.saturating_sub(self.stage_started_millis))
    }
    /// Advance if the stage deadline expired. Returns the
    /// new stage, or `None` when nothing changed / plan
    /// exhausted (check [`Self::exhausted`]).
    pub fn poll(&mut self, now_millis: u64) -> Option<FallbackStage> {
        if self.session.nominated().is_some() || self.stage_remaining_millis(now_millis) > 0 {
            return None;
        }
        if self.session.stage() == FallbackStage::Deposit {
            self.deposit_exhausted = true;
            return None;
        }
        let next = self.session.advance_stage()?;
        self.stage_started_millis = now_millis;
        Some(next)
    }
    /// Enter the next stage in parallel (happy-eyeballs
    /// spray joining a still-running direct dial): pairs
    /// of the current stage are NOT marked failed, unlike
    /// [`Self::fail_stage`]. Real clock, like every plan
    /// transition.
    pub fn advance_stage(&mut self, now_millis: u64) -> Option<FallbackStage> {
        let next = self.session.advance_stage()?;
        self.stage_started_millis = now_millis;
        Some(next)
    }
    /// Record a stage failure (transport-dead) and advance.
    /// Failing the Deposit stage marks the plan exhausted
    /// (returns `None`: there is no next stage).
    pub fn fail_stage(&mut self, now_millis: u64) -> Option<FallbackStage> {
        if self.session.stage() == FallbackStage::Deposit {
            self.session.fail_current_stage();
            self.deposit_exhausted = true;
            return None;
        }
        let next = self.session.fail_current_stage()?;
        self.stage_started_millis = now_millis;
        Some(next)
    }
    /// Checks to send now for the current stage (wires
    /// `next_checks` into the dial path for real).
    pub fn next_checks(&mut self, parallel: usize) -> Vec<CandidatePair> {
        self.session.next_checks(parallel)
    }
    /// True only when the Deposit stage itself has failed or
    /// expired and no nomination exists. Entering Deposit is
    /// *not* exhaustion: it is a stage with its own deadline
    /// and work (the DHT mailbox write), and reporting
    /// exhausted on entry would let a caller skip it and
    /// declare failure early.
    #[must_use]
    pub fn exhausted(&self) -> bool {
        self.deposit_exhausted && self.session.nominated().is_none()
    }
    #[must_use]
    pub const fn elapsed_millis(&self, now_millis: u64) -> u64 {
        now_millis.saturating_sub(self.started_millis)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), port)
    }

    fn cand(port: u16, kind: CandidateKind) -> Candidate {
        Candidate {
            addr: addr(port),
            kind,
            local_preference: 1000,
            component: 1,
        }
    }

    #[test]
    fn roles_agree_on_both_sides() {
        assert_eq!(role_for(b"aaa", b"bbb"), Role::Controlling);
        assert_eq!(role_for(b"bbb", b"aaa"), Role::Controlled);
        assert_eq!(role_for(b"same", b"same"), Role::Controlling);
    }

    #[test]
    fn candidate_priority_orders_by_kind() {
        assert!(
            cand(1, CandidateKind::Host).priority() > cand(1, CandidateKind::Reflexive).priority()
        );
        assert!(
            cand(1, CandidateKind::Host).priority() > cand(1, CandidateKind::Mapped).priority()
        );
        assert!(
            cand(1, CandidateKind::Mapped).priority()
                > cand(1, CandidateKind::Reflexive).priority()
        );
        assert!(
            cand(1, CandidateKind::Reflexive).priority()
                > cand(1, CandidateKind::Predicted).priority()
        );
        assert!(
            cand(1, CandidateKind::Predicted).priority() > cand(1, CandidateKind::Relay).priority()
        );
    }

    #[test]
    fn pair_priority_min_dominates_max_and_roles_agree() {
        let strong = Candidate {
            local_preference: 60_000,
            ..cand(1000, CandidateKind::Host)
        };
        let weak_min = cand(2000, CandidateKind::Reflexive);
        let better_min = Candidate {
            local_preference: 1001,
            ..cand(2001, CandidateKind::Reflexive)
        };
        // Stronger min wins even against the strongest max;
        // both roles compute the identical pair priority.
        assert!(
            pair_priority(Role::Controlling, better_min, better_min)
                > pair_priority(Role::Controlling, strong, weak_min)
        );
        assert_eq!(
            pair_priority(Role::Controlling, strong, weak_min),
            pair_priority(Role::Controlled, weak_min, strong)
        );
        // Controlling-stronger breaks an exact min/max tie.
        assert!(
            pair_priority(Role::Controlling, strong, weak_min)
                > pair_priority(Role::Controlling, weak_min, strong)
        );
    }

    #[test]
    fn pairs_are_best_first_and_relay_pairs_once() {
        let local = [
            cand(1000, CandidateKind::Host),
            cand(1001, CandidateKind::Reflexive),
        ];
        let remote = [
            cand(2000, CandidateKind::Reflexive),
            cand(2001, CandidateKind::Relay),
        ];
        let pairs = form_pairs(Role::Controlling, &local, &remote, 32);
        // 2 locals x reflexive + 1 best local x relay.
        assert_eq!(pairs.len(), 3);
        assert!(pairs.windows(2).all(|w| w[0].priority >= w[1].priority));
        assert_eq!(pairs.last().unwrap().remote.kind, CandidateKind::Relay);
    }

    #[test]
    fn controlling_nominates_first_success() {
        let local = [cand(1000, CandidateKind::Host)];
        let remote = [cand(2000, CandidateKind::Reflexive)];
        let mut session = CheckSession::new(
            Role::Controlling,
            form_pairs(Role::Controlling, &local, &remote, 8),
        );
        let checks = session.next_checks(4);
        assert_eq!(checks.len(), 1);
        session.on_check_result(addr(1000), addr(2000), true);
        assert_eq!(session.nominated().unwrap().remote.addr, addr(2000));
    }

    #[test]
    fn controlled_waits_for_nomination() {
        let local = [cand(1000, CandidateKind::Host)];
        let remote = [cand(2000, CandidateKind::Reflexive)];
        let mut session = CheckSession::new(
            Role::Controlled,
            form_pairs(Role::Controlled, &local, &remote, 8),
        );
        session.next_checks(4);
        session.on_check_result(addr(1000), addr(2000), true);
        assert!(session.nominated().is_none());
        assert!(!session.on_nomination(addr(9999)));
        assert!(session.on_nomination(addr(2000)));
        assert!(session.nominated().is_some());
    }

    #[test]
    fn stage_holds_relay_until_direct_and_spray_fail() {
        let local = [cand(1000, CandidateKind::Host)];
        let remote = [
            cand(2000, CandidateKind::Reflexive),
            cand(2001, CandidateKind::Predicted),
            cand(2002, CandidateKind::Relay),
        ];
        let mut session = CheckSession::new(
            Role::Controlling,
            form_pairs(Role::Controlling, &local, &remote, 8),
        );
        // Direct stage: only the reflexive pair is checked.
        let checks = session.next_checks(8);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].remote.kind, CandidateKind::Reflexive);
        // Exhaust it; session must advance to Spray, not Relay.
        for _ in 0..MAX_CHECKS_PER_PAIR {
            session.on_check_result(addr(1000), addr(2000), false);
            session.next_checks(8);
        }
        assert_eq!(session.stage(), FallbackStage::Spray);
        let checks = session.next_checks(8);
        assert!(checks.iter().all(|p| p.remote.kind != CandidateKind::Relay));
    }

    #[test]
    fn mapped_pair_is_a_direct_stage_check() {
        let local = [cand(1000, CandidateKind::Mapped)];
        let remote = [
            cand(2000, CandidateKind::Mapped),
            cand(2001, CandidateKind::Predicted),
        ];
        let mut session = CheckSession::new(
            Role::Controlling,
            form_pairs(Role::Controlling, &local, &remote, 8),
        );
        let checks = session.next_checks(8);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].remote.kind, CandidateKind::Mapped);
    }

    #[test]
    fn check_delay_backs_off_with_ceiling() {
        assert_eq!(check_delay(0), Duration::ZERO);
        assert_eq!(check_delay(1), CHECK_BASE_DELAY);
        assert!(check_delay(2) > check_delay(1));
        assert_eq!(check_delay(99), CHECK_MAX_DELAY);
    }

    #[test]
    fn controlled_bursts_before_controlling() {
        let controlled = simultaneous_window(Role::Controlled);
        let controlling = simultaneous_window(Role::Controlling);
        assert!(controlled.start_offset_millis < controlling.start_offset_millis);
        assert_eq!(controlled.window, controlling.window);
    }

    // slice8 tests
    #[test]
    fn demoted_mapped_never_outranks_reflexive() {
        assert!(
            cand(1, CandidateKind::Reflexive).priority()
                > cand(1, CandidateKind::MappedDemoted).priority()
        );
        assert!(
            cand(1, CandidateKind::MappedDemoted).priority()
                > cand(1, CandidateKind::Relay).priority()
        );
        // Direct stage holds demoted pairs back.
        let local = [cand(1000, CandidateKind::Host)];
        let remote = [
            cand(2000, CandidateKind::MappedDemoted),
            cand(2001, CandidateKind::Reflexive),
        ];
        let mut session = CheckSession::new(
            Role::Controlling,
            form_pairs(Role::Controlling, &local, &remote, 8),
        );
        let checks = session.next_checks(8);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].remote.kind, CandidateKind::Reflexive);
        assert_eq!(session.remote_counts().total(), 2);
        assert_eq!(session.remote_counts().mapped, 1);
        // Demoted is a named subset of mapped, not double-counted.
        assert_eq!(session.remote_counts().mapped_demoted, 1);
    }

    #[test]
    fn fallback_plan_advances_on_deadline_and_failure() {
        let local = [cand(1000, CandidateKind::Host)];
        let remote = [
            cand(2000, CandidateKind::Reflexive),
            cand(2001, CandidateKind::Predicted),
            cand(2002, CandidateKind::Relay),
        ];
        let session = CheckSession::new(
            Role::Controlling,
            form_pairs(Role::Controlling, &local, &remote, 8),
        );
        let mut plan = FallbackPlan::new(session, 0);
        assert_eq!(plan.stage(), FallbackStage::Direct);
        assert_eq!(plan.poll(1_000), None);
        // Direct deadline (4s) expires -> Spray.
        assert_eq!(plan.poll(4_000), Some(FallbackStage::Spray));
        // Spray transport-dead -> Relay.
        assert_eq!(plan.fail_stage(5_000), Some(FallbackStage::Relay));
        let checks = plan.next_checks(8);
        assert!(checks.iter().any(|p| p.remote.kind == CandidateKind::Relay));
        assert_eq!(plan.fail_stage(6_000), Some(FallbackStage::Deposit));
        assert_eq!(plan.session().route_kind(), LiveRouteKind::Deposit);
        // Entering Deposit is not exhaustion: the deposit
        // itself still has to run (and can still succeed).
        assert!(!plan.exhausted());
        assert_eq!(plan.poll(7_000), None);
        assert!(!plan.exhausted());
        // Deposit deadline (30 s from entry) expires: exhausted.
        assert_eq!(plan.poll(36_000), None);
        assert!(plan.exhausted());
    }

    #[test]
    fn deposit_failure_exhausts_plan() {
        let local = [cand(1000, CandidateKind::Host)];
        let remote = [cand(2000, CandidateKind::Reflexive)];
        let session = CheckSession::new(
            Role::Controlling,
            form_pairs(Role::Controlling, &local, &remote, 8),
        );
        let mut plan = FallbackPlan::new(session, 0);
        assert_eq!(plan.advance_stage(0), Some(FallbackStage::Spray));
        assert_eq!(plan.advance_stage(0), Some(FallbackStage::Relay));
        assert_eq!(plan.advance_stage(0), Some(FallbackStage::Deposit));
        assert!(!plan.exhausted());
        assert_eq!(plan.fail_stage(1_000), None);
        assert!(plan.exhausted());
    }
}
