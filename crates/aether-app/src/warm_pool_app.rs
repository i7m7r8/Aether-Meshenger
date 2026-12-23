//! Warm session/connection pool: pre-establish everything a
//! message or call would otherwise pay for at tap time.
//!
//! Before this, a ratchet session was created lazily — on
//! first send, on call preflight, or when a DHT candidate
//! refresh happened to find the peer and this side was the
//! deterministic initiator. The QUIC connection was likewise
//! dialled on first send and left to the 45 s presence
//! heartbeat to stay inside the 60 s idle timeout. So the
//! first message/call to a contact paid DHT lookup +
//! identity exchange + hybrid handshake + QUIC dial
//! serially, in front of the user ("blocked-preflight /
//! no secure session", message on the clock).
//!
//! This tick runs from the node housekeeping loop and, for
//! every accepted contact (plus our own pending-outgoing
//! requests), keeps two things warm ahead of need:
//!
//! 1. **Session** — no ratchet yet (or a PQ rekey is due):
//!    drive `establish_peer_session` on a worker thread.
//!    Deterministic-initiator rule is kept for accepted
//!    contacts so both sides do not glare-initiate; a
//!    pending-outgoing request is ours to drive either way.
//!    Establishment itself sends our identity first, which
//!    dials and pools the connection as a side effect.
//! 2. **Connection** — session exists: queue a
//!    `WarmConnection` dial so the pooled QUIC connection
//!    (congestion window, RTT estimate, NAT mapping) is
//!    live when the user taps send/call. Already-warm
//!    peers cost one pool lookup in the node task.
//!
//! Honest bounds: a round warms at most
//! [`WARM_BATCH_PER_ROUND`] peers, rotating through the
//! whole contact list over successive rounds (session-less
//! and presence-online peers always first), with at most
//! [`WARM_WORKERS`] establishment threads at once. That is
//! a radio/battery bound, not a contact cap — every
//! contact is reached, large lists just take more rounds.
//! Cadence follows the battery schedule; offline skips.
//! Nothing here claims a peer is online: a warm attempt to
//! an offline peer simply fails and retries next round,
//! exactly like the presence heartbeat already did.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use aether_messaging::contact::ContactState;
use aether_messaging::presence::PresenceStatus;
use tracing::{info, warn};

use crate::{AppState, NodeRequest, now_millis};

/// Peers warmed per round. Rotating, priority-first; see
/// module docs. 24 dials/round at the 20 s cadence covers
/// ~72 contacts/minute of rotation on top of the
/// always-first session-less/online set.
const WARM_BATCH_PER_ROUND: usize = 24;
/// Concurrent session-establishment workers per round.
/// Establishment blocks on DHT lookup + node-task sends,
/// so workers are threads, not node-task futures.
const WARM_WORKERS: usize = 8;

static LAST_ROUND_MILLIS: AtomicU64 = AtomicU64::new(0);
static ROUND_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static ROTATION_CURSOR: AtomicUsize = AtomicUsize::new(0);

/// One contact considered for warming this round.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WarmTarget {
    peer_id: String,
    /// Our request is still awaiting their accept: we drive
    /// establishment regardless of the initiator rule.
    pending_outgoing: bool,
    has_session: bool,
    online: bool,
}

impl WarmTarget {
    /// Lower sorts earlier. Presence-online first either
    /// way: a warm dial/session there will actually land
    /// and be the next message/call path. Session-less
    /// offline peers used to outrank online session peers,
    /// so a few dead contacts' DHT-lookup timeouts held
    /// all workers while reachable contacts stayed cold.
    fn priority(&self) -> u8 {
        match (self.has_session, self.online) {
            (false, true) => 0,
            (true, true) => 1,
            (false, false) => 2,
            (true, false) => 3,
        }
    }
}

/// Pick this round's batch: priority order, with the
/// low-priority tail rotated by `cursor` so a contact list
/// larger than one batch is fully covered over rounds
/// instead of the same first names winning forever.
/// Returns the batch and the cursor for the next round.
fn select_batch(
    mut targets: Vec<WarmTarget>,
    cursor: usize,
    batch: usize,
) -> (Vec<WarmTarget>, usize) {
    targets.sort_by(|a, b| {
        a.priority()
            .cmp(&b.priority())
            .then_with(|| a.peer_id.cmp(&b.peer_id))
    });
    if targets.len() <= batch {
        return (targets, 0);
    }
    // Session-less peers are never rotated out: they are
    // the ones whose first message would stall.
    let urgent = targets
        .iter()
        .take_while(|target| !target.has_session)
        .count()
        .min(batch);
    let (head, tail) = targets.split_at(urgent);
    let take_tail = batch - urgent;
    let start = if tail.is_empty() {
        0
    } else {
        cursor % tail.len()
    };
    let mut picked: Vec<WarmTarget> = head.to_vec();
    for offset in 0..take_tail.min(tail.len()) {
        picked.push(tail[(start + offset) % tail.len()].clone());
    }
    let next_cursor = if tail.is_empty() {
        0
    } else {
        (start + take_tail) % tail.len()
    };
    (picked, next_cursor)
}

/// Warm cadence for the current battery mode; `None`
/// offline (dialling is pointless and the watchdog forces
/// a round the moment the network returns).
fn cadence_millis(state: &AppState) -> Option<u64> {
    use crate::battery_node::NodeMode;
    let mode = state.node_schedule.lock().ok()?.mode;
    Some(match mode {
        NodeMode::Full | NodeMode::Balanced => 20_000,
        NodeMode::Saver => 45_000,
        NodeMode::Critical => 90_000,
        NodeMode::Offline => return None,
    })
}

/// Collect this round's targets from the contact book.
/// Accepted + pending-outgoing only for session/connection
/// warming; pending-incoming is warmed separately as a
/// rate-limited coordinated punch (connection only, never
/// a session before accept — see `schedule_punch`), and
/// declined/blocked are never dialled.
fn collect_targets(state: &AppState) -> Vec<WarmTarget> {
    let blocked: HashSet<String> = state
        .store
        .list_contacts()
        .unwrap_or_default()
        .into_iter()
        .filter(|contact| contact.blocked)
        .map(|contact| contact.peer_id.clone())
        .collect();
    let entries: Vec<(String, ContactState)> = state.contact_book.lock().map_or_default(|book| {
        book.accepted_peers()
            .into_iter()
            .map(|peer_id| (peer_id, ContactState::Accepted))
            .chain(
                book.pending_outgoing()
                    .into_iter()
                    .map(|entry| (entry.peer_id.clone(), ContactState::PendingOutgoing)),
            )
            .collect()
    });
    let now = now_millis();
    entries
        .into_iter()
        .filter(|(peer_id, _)| peer_id != &state.local_peer_id && !blocked.contains(peer_id))
        .map(|(peer_id, contact_state)| {
            let online = state.presence_tracker.lock().is_ok_and(|tracker| {
                matches!(
                    tracker.status(&peer_id, now),
                    PresenceStatus::Online | PresenceStatus::Away
                )
            });
            WarmTarget {
                has_session: state.session.has_session(&peer_id),
                pending_outgoing: contact_state == ContactState::PendingOutgoing,
                peer_id,
                online,
            }
        })
        .collect()
}

/// Warm one peer. Runs on a worker thread: establishment
/// and DHT lookup block on the node task.
fn warm_one(state: &Arc<AppState>, target: &WarmTarget) {
    let peer_id = &target.peer_id;
    let session_due = !target.has_session || state.session.pq_rekey_due(peer_id);
    if session_due {
        // Deterministic initiator for accepted contacts
        // (lexicographically-first endpoint id), matching
        // the identity-exchange and DHT-refresh triggers,
        // so both sides never glare-initiate the same
        // ratchet. Our own pending request is always ours
        // to drive. The non-initiator still warms the
        // connection below, and the initiator's identity +
        // Initiate land on that warm path.
        let we_initiate =
            target.pending_outgoing || state.local_peer_id.as_str() < peer_id.as_str();
        if we_initiate {
            if let Err(e) = crate::establish_peer_session(state, peer_id) {
                warn!("warm session setup for {peer_id} deferred: {e}");
            }
            return;
        }
    }
    // Connection warm: dial (or confirm the pooled
    // connection) ahead of need. Address first from the
    // known set, else one DHT lookup — a peer we have no
    // route to cannot be warmed, and the lookup result is
    // cached for the real send either way.
    let addr = state
        .peer_addr(peer_id)
        .or_else(|| state.lookup_peer_via_dht(peer_id));
    let Some(addr) = addr else {
        return;
    };
    if state
        .node_tx
        .try_send(NodeRequest::WarmConnection { addr })
        .is_err()
    {
        warn!("warm connection for {peer_id}: node queue full");
    }
}

/// Housekeeping tick: one warm round when due. `force`
/// (network change) bypasses the cadence throttle — every
/// pooled path and NAT mapping just died, so re-warming
/// now is exactly the instant-reconnect the user feels.
pub fn tick(state: &Arc<AppState>, force: bool) {
    let Some(cadence) = cadence_millis(state) else {
        return;
    };
    let now = now_millis();
    let last = LAST_ROUND_MILLIS.load(Ordering::Relaxed);
    if !force && now.saturating_sub(last) < cadence {
        return;
    }
    if ROUND_IN_FLIGHT.swap(true, Ordering::Relaxed) {
        return;
    }
    LAST_ROUND_MILLIS.store(now, Ordering::Relaxed);
    let state = Arc::clone(state);
    std::thread::spawn(move || {
        // Coordinated punch: fresh pending-incoming requests
        // dial back on epoch boundaries (rate-limited inside
        // `schedule_punch`), so simultaneous open is finally
        // two-sided even when no arrival trigger fired (e.g.
        // request landed while the app was backgrounded).
        let fresh_pending: Vec<(String, u64)> = state.contact_book.lock().map_or_default(|book| {
            book.pending_incoming()
                .into_iter()
                .map(|entry| (entry.peer_id.clone(), entry.updated_millis))
                .collect()
        });
        let (selected, deferred) = select_pending_punch(fresh_pending, now_millis());
        if deferred > 0 {
            warn!(
                "coordinated punch tick: {deferred} fresh pending-incoming peer(s) deferred past the anti-abuse cap; oldest first, retried next round"
            );
        }
        for peer_id in &selected {
            schedule_punch(&state, peer_id, PunchTrigger::ContactRequest);
        }
        let targets = collect_targets(&state);
        let total = targets.len();
        let (batch, next_cursor) = select_batch(
            targets,
            ROTATION_CURSOR.load(Ordering::Relaxed),
            WARM_BATCH_PER_ROUND,
        );
        ROTATION_CURSOR.store(next_cursor, Ordering::Relaxed);
        if !batch.is_empty() {
            info!(
                "warm pool round: {} of {total} contact(s), {} session-less",
                batch.len(),
                batch.iter().filter(|target| !target.has_session).count()
            );
            // Bounded worker fan-out: establishment blocks,
            // so each worker takes a strided slice.
            std::thread::scope(|scope| {
                for worker in 0..WARM_WORKERS.min(batch.len()) {
                    let state = &state;
                    let batch = &batch;
                    scope.spawn(move || {
                        for target in batch.iter().skip(worker).step_by(WARM_WORKERS) {
                            warm_one(state, target);
                        }
                    });
                }
            });
        }
        ROUND_IN_FLIGHT.store(false, Ordering::Relaxed);
    });
}

// --- coordinated punch (DIAL P0) -------------------------------------
//
// Root cause of the two-CGNAT DIAL_FAILED: simultaneous open
// was one-sided. The requester dialled (identity exchange /
// warm pool), the receiver never dialled back — warm targets
// excluded pending-incoming, and no trigger fired on contact
// request / presence / deposit arrival — so the receiver's
// NAT filtering never opened for the requester's packets and
// the epoch window in `connectivity_checks` was never used.
//
// Fix: both sides schedule warm dials on shared wall-clock
// epoch boundaries (`PUNCH_EPOCH_MILLIS`, unix-aligned, so
// no round trip is needed to agree), offset by ICE role via
// `simultaneous_window` (controlled bursts 250 ms before
// controlling), repeated for several successive boundaries.
// Repetition is what makes alignment robust: triggers land
// seconds-to-minutes apart (deposit poll vs request send),
// so a single aligned dial can still miss; overlapping
// multi-boundary schedules guarantee shared boundaries while
// both sides are in their punch window. The dial itself is
// the existing speculative warm dial (exact + predicted-port
// spray, role-timed in the node), so each boundary burst
// also sprays the peer's predicted mappings.
//
// Pending-incoming peers get connection warming only — never
// session establishment before accept — under anti-abuse
// caps (`PunchLimiter`): a stranger who can make us dial
// arbitrary candidates at will is an amplification/battery
// vector, so per-peer cooldown plus a small global budget
// bound it. Blocked/declined/unknown peers never punch.

/// Shared punch epoch: boundaries are unix-time multiples,
/// identical on both phones up to clock skew (seconds of
/// skew still overlap inside the 1.5 s window + NAT mapping
/// lifetime; the multi-round schedule absorbs the rest).
pub const PUNCH_EPOCH_MILLIS: u64 = 10_000;
/// Successive epoch boundaries per admission: 18 x 10 s =
/// 3 minutes on BOTH sides. Falsification of the first cut
/// (6/3 rounds): a 25 s trigger lag (one deposit-poll /
/// retransmit cycle) already left zero shared boundaries —
/// overlap was not guaranteed. Equal 3-minute schedules
/// share boundaries for any trigger lag under ~3 minutes,
/// and the retriggering callers (request retransmit 15 s,
/// warm tick, presence heartbeat, deposit poll) re-admit
/// at cooldown expiry, extending coverage for as long as
/// the contact stays pending. Cost is bounded: one
/// speculative warm dial per boundary, dial-gate capped,
/// and the schedule stops early on decline/block.
const PUNCH_ROUNDS_PENDING_INCOMING: u64 = 18;
const PUNCH_ROUNDS_OTHER: u64 = 18;
/// Per-peer re-admission cooldowns, matched to the
/// schedule length so a retrigger admits the NEXT schedule
/// exactly as the previous ends — no gap, no double dial.
const PUNCH_COOLDOWN_PENDING_MILLIS: u64 = PUNCH_ROUNDS_PENDING_INCOMING * PUNCH_EPOCH_MILLIS;
const PUNCH_COOLDOWN_OTHER_MILLIS: u64 = PUNCH_ROUNDS_OTHER * PUNCH_EPOCH_MILLIS;
/// Rolling admission window for the global caps.
const PUNCH_ADMISSION_WINDOW_MILLIS: u64 = 600_000;
/// Anti-abuse: at most this many pending-incoming punch
/// schedules admitted per window, however many strangers ask.
const PUNCH_PENDING_GLOBAL_CAP: usize = 8;
/// Bound on punch threads admitted per window overall.
const PUNCH_TOTAL_GLOBAL_CAP: usize = 32;
/// Warm-round pending-incoming punches only for requests
/// this fresh; an old unanswered request is not a live
/// simultaneous-open partner.
const PUNCH_PENDING_FRESH_MILLIS: u64 = 24 * 60 * 60 * 1_000;

/// What fired a coordinated punch. Logged for diagnostics;
/// admission and timing are identical for every trigger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PunchTrigger {
    ContactRequest,
    Presence,
    Deposit,
    Accept,
    Call,
}

impl PunchTrigger {
    const fn code(self) -> &'static str {
        match self {
            Self::ContactRequest => "contact-request",
            Self::Presence => "presence",
            Self::Deposit => "deposit",
            Self::Accept => "accept",
            Self::Call => "call",
        }
    }
}

/// ICE role from the two endpoint ids, derived from the
/// RAW id bytes exactly as the node derives its spray
/// role (`role_for`). The canonical display string is
/// fixed-length hex, whose lexicographic order currently
/// coincides with byte order, but the byte derivation is
/// the contract: it stays correct whatever string
/// representation a peer id arrives in, so both phones
/// always land in opposite role offsets and the
/// controlled-first asymmetry holds. Unparseable ids
/// (never a real endpoint) fall back to string order so
/// the schedule still terminates deterministically.
fn punch_role(local_peer_id: &str, peer_id: &str) -> aether_p2p::Role {
    match (
        local_peer_id.parse::<iroh::EndpointId>(),
        peer_id.parse::<iroh::EndpointId>(),
    ) {
        (Ok(local), Ok(peer)) => aether_p2p::role_for(local.as_bytes(), peer.as_bytes()),
        _ if local_peer_id <= peer_id => aether_p2p::Role::Controlling,
        _ => aether_p2p::Role::Controlled,
    }
}

/// Fresh pending-incoming peers for one tick, oldest
/// request first, up to the anti-abuse cap. Returns the
/// selection and how many fresh peers were deferred
/// (logged by the caller, retried next round as admitted
/// schedules expire) — never the old silent `take(2)`,
/// which starved every peer past the first two for the
/// whole cooldown because the same two kept winning.
fn select_pending_punch(mut pending: Vec<(String, u64)>, now_millis: u64) -> (Vec<String>, usize) {
    pending.retain(|(_, updated)| now_millis.saturating_sub(*updated) < PUNCH_PENDING_FRESH_MILLIS);
    pending.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    let deferred = pending.len().saturating_sub(PUNCH_PENDING_GLOBAL_CAP);
    pending.truncate(PUNCH_PENDING_GLOBAL_CAP);
    (
        pending.into_iter().map(|(peer_id, _)| peer_id).collect(),
        deferred,
    )
}

/// What a successful punch dial must drive next. A pooled
/// connection alone does not deliver a contact request,
/// message or call: accepted / pending-outgoing peers
/// still need identity exchange + session (or a queued
/// flush over the fresh path). Pending-incoming gets the
/// connection only — session establishment before the
/// user's accept would pre-empt that decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PunchSuccessAction {
    EstablishSession,
    FlushQueued,
    ConnectionOnly,
    Ignore,
}

fn punch_success_action(
    contact_state: Option<ContactState>,
    has_session: bool,
) -> PunchSuccessAction {
    match contact_state {
        Some(ContactState::Accepted | ContactState::PendingOutgoing) => {
            if has_session {
                PunchSuccessAction::FlushQueued
            } else {
                PunchSuccessAction::EstablishSession
            }
        }
        Some(ContactState::PendingIncoming) => PunchSuccessAction::ConnectionOnly,
        _ => PunchSuccessAction::Ignore,
    }
}

/// Drive identity/session/flush after a punch dial pooled
/// a live connection (called by the node task). Session
/// establishment blocks on the node task, so it runs on
/// its own thread; the flush goes through the node queue.
pub fn on_punch_success(state: &Arc<AppState>, peer_id: &str) {
    let contact_state = state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.state(peer_id));
    match punch_success_action(contact_state, state.session.has_session(peer_id)) {
        PunchSuccessAction::EstablishSession => {
            let state = Arc::clone(state);
            let peer_id = peer_id.to_string();
            std::thread::spawn(move || {
                if let Err(e) = crate::establish_peer_session(&state, &peer_id) {
                    warn!("punch success session setup for {peer_id} deferred: {e}");
                }
            });
        }
        PunchSuccessAction::FlushQueued => {
            let conversation_id = state
                .contact_book
                .lock()
                .ok()
                .and_then(|book| book.get(peer_id).map(|entry| entry.conversation_id));
            if let Some(conversation_id) = conversation_id {
                let _ = state
                    .node_tx
                    .try_send(NodeRequest::ForceRetryQueued { conversation_id });
            }
            crate::contact_presence::resend_pending_requests(state);
        }
        PunchSuccessAction::ConnectionOnly => {
            info!(
                "coordinated punch pooled a connection to pending-incoming {peer_id}; session waits for accept"
            );
        }
        PunchSuccessAction::Ignore => {}
    }
}

/// First punch start at/after `now_millis` for `role`: the
/// current epoch boundary + role offset when that window is
/// still ahead or open (start immediately if already inside
/// it), else the next boundary + offset.
fn punch_start_millis(now_millis: u64, role: aether_p2p::Role) -> u64 {
    let window = aether_p2p::simultaneous_window(role);
    let window_millis = u64::try_from(window.window.as_millis()).unwrap_or(0);
    let boundary = now_millis - now_millis % PUNCH_EPOCH_MILLIS;
    let start = boundary + window.start_offset_millis;
    if now_millis <= start {
        start
    } else if now_millis <= start + window_millis {
        now_millis
    } else {
        start + PUNCH_EPOCH_MILLIS
    }
}

/// The `rounds` successive boundary starts of one schedule.
/// Both sides' sets are boundary-aligned, so any two
/// schedules overlapping in time share boundaries (offset
/// only by the 250 ms role head start).
fn punch_round_starts(now_millis: u64, role: aether_p2p::Role, rounds: u64) -> Vec<u64> {
    let first = punch_start_millis(now_millis, role);
    // Anchor successors to boundaries even when the first
    // start was "now, inside the window".
    let window = aether_p2p::simultaneous_window(role);
    let first_boundary = first - first % PUNCH_EPOCH_MILLIS;
    (0..rounds)
        .map(|round| {
            if round == 0 {
                first
            } else {
                first_boundary + round * PUNCH_EPOCH_MILLIS + window.start_offset_millis
            }
        })
        .collect()
}

/// Anti-abuse admission for punch schedules. Pure and
/// clock-injected for tests.
#[derive(Default)]
struct PunchLimiter {
    last_admitted: HashMap<String, u64>,
    pending_admissions: Vec<u64>,
    admissions: Vec<u64>,
}

impl PunchLimiter {
    fn admit(&mut self, peer_id: &str, pending_incoming: bool, now_millis: u64) -> bool {
        let cutoff = now_millis.saturating_sub(PUNCH_ADMISSION_WINDOW_MILLIS);
        self.pending_admissions.retain(|&at| at > cutoff);
        self.admissions.retain(|&at| at > cutoff);
        self.last_admitted.retain(|_, &mut at| at > cutoff);
        let cooldown = if pending_incoming {
            PUNCH_COOLDOWN_PENDING_MILLIS
        } else {
            PUNCH_COOLDOWN_OTHER_MILLIS
        };
        if self
            .last_admitted
            .get(peer_id)
            .is_some_and(|&at| now_millis.saturating_sub(at) < cooldown)
        {
            return false;
        }
        if pending_incoming && self.pending_admissions.len() >= PUNCH_PENDING_GLOBAL_CAP {
            return false;
        }
        if self.admissions.len() >= PUNCH_TOTAL_GLOBAL_CAP {
            return false;
        }
        self.last_admitted.insert(peer_id.to_string(), now_millis);
        self.admissions.push(now_millis);
        if pending_incoming {
            self.pending_admissions.push(now_millis);
        }
        true
    }

    /// Give back an admission that never produced a dial
    /// (no dialable candidate resolved, node queue full
    /// before the first round, eligibility lost first).
    /// Admission is taken before dialability is known —
    /// resolve can take seconds and must not serialise
    /// triggers — so without release a peer with a stale
    /// address burned its whole 3-minute cooldown and a
    /// global cap slot on zero packets. Only the exact
    /// admission stamp is released; a newer admission for
    /// the same peer is never touched.
    fn release(&mut self, peer_id: &str, pending_incoming: bool, admitted_at: u64) {
        if self.last_admitted.get(peer_id) != Some(&admitted_at) {
            return;
        }
        self.last_admitted.remove(peer_id);
        if let Some(index) = self.admissions.iter().rposition(|&at| at == admitted_at) {
            self.admissions.remove(index);
        }
        if pending_incoming
            && let Some(index) = self
                .pending_admissions
                .iter()
                .rposition(|&at| at == admitted_at)
        {
            self.pending_admissions.remove(index);
        }
    }
}

fn release_punch_admission(peer_id: &str, pending_incoming: bool, admitted_at: u64) {
    if let Ok(mut limiter) = punch_limiter().lock() {
        limiter.release(peer_id, pending_incoming, admitted_at);
    }
}

fn punch_limiter() -> &'static Mutex<PunchLimiter> {
    static LIMITER: OnceLock<Mutex<PunchLimiter>> = OnceLock::new();
    LIMITER.get_or_init(|| Mutex::new(PunchLimiter::default()))
}

/// `Some(pending_incoming)` when `peer_id` may be punched:
/// accepted, pending-outgoing or pending-incoming, not
/// blocked, not ourselves. Declined/blocked/unknown: never.
fn punch_eligible(state: &AppState, peer_id: &str) -> Option<bool> {
    if peer_id == state.local_peer_id {
        return None;
    }
    if state
        .store
        .get_contact(peer_id)
        .ok()
        .flatten()
        .is_some_and(|contact| contact.blocked)
    {
        return None;
    }
    match state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.state(peer_id))
    {
        Some(ContactState::PendingIncoming) => Some(true),
        Some(ContactState::Accepted | ContactState::PendingOutgoing) => Some(false),
        _ => None,
    }
}

/// Schedule coordinated-punch warm dials toward `peer_id`
/// on successive epoch boundaries. Called from contact-
/// request, presence and deposit-arrival triggers on BOTH
/// sides; the limiter makes duplicate triggers harmless.
/// Returns whether a schedule was admitted. Never blocks
/// the caller (address lookup + boundary sleeps run on the
/// punch thread) and never establishes a session — for
/// pending-incoming that would pre-empt the user's accept;
/// the outbound dial alone opens our NAT filtering and
/// pools a connection the peer's identity exchange can land
/// on / answer through.
pub fn schedule_punch(state: &Arc<AppState>, peer_id: &str, trigger: PunchTrigger) -> bool {
    let Some(pending_incoming) = punch_eligible(state, peer_id) else {
        return false;
    };
    let now = now_millis();
    let admitted = punch_limiter()
        .lock()
        .is_ok_and(|mut limiter| limiter.admit(peer_id, pending_incoming, now));
    if !admitted {
        return false;
    }
    let role = punch_role(&state.local_peer_id, peer_id);
    let rounds = if pending_incoming {
        PUNCH_ROUNDS_PENDING_INCOMING
    } else {
        PUNCH_ROUNDS_OTHER
    };
    info!(
        "coordinated punch scheduled for {peer_id}: trigger={} role={role:?} \
         pending_incoming={pending_incoming} rounds={rounds}",
        trigger.code()
    );
    let admitted_at = now;
    let state = Arc::clone(state);
    let peer_id = peer_id.to_string();
    std::thread::spawn(move || {
        // Resolve BEFORE aligning to the epoch: a DHT lookup
        // can take seconds and must not eat the burst window.
        // The address is cached for the whole schedule and
        // only re-resolved between rounds while it carries
        // no dialable candidate; each round's start is then
        // computed AFTER any resolve, so a slow lookup shifts
        // that round to the next aligned boundary instead of
        // dialling late inside (or past) the window.
        let resolve = |state: &AppState| {
            state
                .peer_addr(&peer_id)
                .filter(|addr| {
                    addr.ip_addrs().next().is_some() || addr.relay_urls().next().is_some()
                })
                .or_else(|| state.lookup_peer_via_dht(&peer_id))
                .or_else(|| state.peer_addr(&peer_id))
        };
        let mut addr = resolve(&state);
        let mut queued_any = false;
        // Explicit successive boundary starts, computed
        // AFTER the first resolve. Recomputing "next start"
        // each round collapses every round into the first
        // window (inside the window, start == now), so the
        // 18-boundary schedule was really one burst.
        let starts = punch_round_starts(now_millis(), role, rounds);
        let window_millis =
            u64::try_from(aether_p2p::simultaneous_window(role).window.as_millis()).unwrap_or(0);
        for (round, start) in starts.into_iter().enumerate() {
            if now_millis() > start.saturating_add(window_millis) {
                continue; // resolve ate this boundary; next one fires
            }
            // Re-check every round: a decline/block during
            // the schedule stops the dials at once.
            if punch_eligible(&state, &peer_id).is_none() {
                if !queued_any {
                    release_punch_admission(&peer_id, pending_incoming, admitted_at);
                }
                return;
            }
            if addr.as_ref().is_none_or(|addr| {
                addr.ip_addrs().next().is_none() && addr.relay_urls().next().is_none()
            }) {
                addr = resolve(&state);
            }
            let Some(dial_addr) = addr.clone().filter(|addr| {
                addr.ip_addrs().next().is_some() || addr.relay_urls().next().is_some()
            }) else {
                // Not dialable this round; keep resolving on
                // later rounds, release at schedule end if
                // no round ever queued a dial.
                let wait = start.saturating_sub(now_millis());
                if wait > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(wait));
                }
                continue;
            };
            // Queue EARLY with the absolute epoch start: the
            // node task sleeps until the boundary and emits
            // packets then, so app queueing delay cannot
            // shift the burst (the old thread slept, then
            // queued a speculative warm dial behind whatever
            // the serial node loop was doing, and backoff
            // refused it anyway).
            info!(
                "coordinated punch queue {peer_id}: round {round} trigger={} role={role:?} start={start}",
                trigger.code()
            );
            if state
                .node_tx
                .try_send(NodeRequest::PunchConnection {
                    addr: dial_addr,
                    start_millis: start,
                    window_millis,
                })
                .is_ok()
            {
                queued_any = true;
            } else {
                warn!("coordinated punch for {peer_id}: node queue full");
                if !queued_any {
                    release_punch_admission(&peer_id, pending_incoming, admitted_at);
                    return;
                }
            }
            // Sleep until this round's boundary before
            // queueing the next, so at most one punch
            // request per peer waits in the node queue.
            let wait = start.saturating_sub(now_millis());
            if wait > 0 {
                std::thread::sleep(std::time::Duration::from_millis(wait));
            }
        }
        if !queued_any {
            warn!(
                "coordinated punch for {peer_id}: no dialable candidate in {rounds} rounds; admission released"
            );
            release_punch_admission(&peer_id, pending_incoming, admitted_at);
        }
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(peer_id: &str, has_session: bool, online: bool) -> WarmTarget {
        WarmTarget {
            peer_id: peer_id.to_string(),
            pending_outgoing: false,
            has_session,
            online,
        }
    }

    #[test]
    fn session_less_and_online_warm_first() {
        let targets = vec![
            target("d", true, false),
            target("c", true, true),
            target("b", false, false),
            target("a", false, true),
        ];
        let (batch, _) = select_batch(targets, 0, 4);
        let order: Vec<&str> = batch.iter().map(|t| t.peer_id.as_str()).collect();
        assert_eq!(order, ["a", "c", "b", "d"]);
    }

    #[test]
    fn rotation_covers_tail_and_never_drops_session_less() {
        let mut targets = vec![target("urgent", false, false)];
        for index in 0..10 {
            targets.push(target(&format!("peer{index:02}"), true, false));
        }
        let mut seen = HashSet::new();
        let mut cursor = 0;
        for _ in 0..4 {
            let (batch, next) = select_batch(targets.clone(), cursor, 4);
            cursor = next;
            assert_eq!(batch.len(), 4);
            assert_eq!(batch[0].peer_id, "urgent");
            for picked in &batch[1..] {
                seen.insert(picked.peer_id.clone());
            }
        }
        assert_eq!(seen.len(), 10, "every tail contact reached by rotation");
    }

    #[test]
    fn small_list_is_one_batch() {
        let targets = vec![target("a", true, true), target("b", false, false)];
        let (batch, cursor) = select_batch(targets, 7, 24);
        assert_eq!(batch.len(), 2);
        assert_eq!(cursor, 0);
    }
    #[test]
    fn punch_both_sides_schedule_overlapping_epoch_windows() {
        // Same pair, opposite roles, triggers 25 s apart
        // (deposit-poll lag): schedules must still share
        // epoch boundaries, controlled 250 ms earlier.
        let role_a = punch_role("aaa", "bbb");
        let role_b = punch_role("bbb", "aaa");
        assert_ne!(role_a, role_b);
        let base = 1_700_000_000_000_u64; // not boundary-aligned
        let starts_a = punch_round_starts(base, role_a, PUNCH_ROUNDS_OTHER);
        let starts_b = punch_round_starts(base + 25_000, role_b, PUNCH_ROUNDS_PENDING_INCOMING);
        let boundaries_a: Vec<u64> = starts_a
            .iter()
            .map(|s| s - s % PUNCH_EPOCH_MILLIS)
            .collect();
        let shared: Vec<u64> = starts_b
            .iter()
            .map(|s| s - s % PUNCH_EPOCH_MILLIS)
            .filter(|b| boundaries_a.contains(b))
            .collect();
        assert!(!shared.is_empty(), "schedules share an epoch boundary");
        // On a shared boundary the controlled side starts
        // first and both bursts overlap inside the window.
        let boundary = shared[0];
        let a_start = starts_a
            .iter()
            .copied()
            .find(|s| s - s % PUNCH_EPOCH_MILLIS == boundary)
            .unwrap();
        let b_start = starts_b
            .iter()
            .copied()
            .find(|s| s - s % PUNCH_EPOCH_MILLIS == boundary)
            .unwrap();
        let (controlled, controlling) = if role_a == aether_p2p::Role::Controlled {
            (a_start, b_start)
        } else {
            (b_start, a_start)
        };
        assert_eq!(controlling - controlled, 250);
        let window = aether_p2p::simultaneous_window(role_a).window;
        assert!(controlling < controlled + u64::try_from(window.as_millis()).unwrap());
    }

    #[test]
    fn punch_epoch_window_alignment() {
        let boundary = 1_700_000_010_000_u64;
        assert_eq!(boundary % PUNCH_EPOCH_MILLIS, 0);
        // Before the window: wait for boundary + role offset.
        assert_eq!(
            punch_start_millis(boundary - 3_000, aether_p2p::Role::Controlled),
            boundary + 250
        );
        assert_eq!(
            punch_start_millis(boundary - 3_000, aether_p2p::Role::Controlling),
            boundary + 500
        );
        // Inside the window: start now, never wait a full epoch.
        assert_eq!(
            punch_start_millis(boundary + 600, aether_p2p::Role::Controlling),
            boundary + 600
        );
        // Past the window: next boundary + offset.
        assert_eq!(
            punch_start_millis(boundary + 3_000, aether_p2p::Role::Controlled),
            boundary + PUNCH_EPOCH_MILLIS + 250
        );
        // Successive rounds stay boundary-aligned.
        let starts = punch_round_starts(boundary + 600, aether_p2p::Role::Controlling, 3);
        assert_eq!(starts[1], boundary + PUNCH_EPOCH_MILLIS + 500);
        assert_eq!(starts[2], boundary + 2 * PUNCH_EPOCH_MILLIS + 500);
    }

    #[test]
    fn punch_pending_incoming_warm_dial_rate_limited() {
        let mut limiter = PunchLimiter::default();
        let now = 1_700_000_000_000_u64;
        assert!(limiter.admit("stranger", true, now));
        // Duplicate triggers inside the cooldown: refused.
        assert!(!limiter.admit("stranger", true, now + 1_000));
        assert!(!limiter.admit("stranger", true, now + PUNCH_COOLDOWN_PENDING_MILLIS - 1));
        // Global anti-abuse cap: a flood of distinct
        // strangers cannot make us dial unboundedly.
        for stranger in ["s2", "s3", "s4", "s5", "s6", "s7", "s8"] {
            assert!(limiter.admit(stranger, true, now));
        }
        assert!(!limiter.admit("s9", true, now));
        // Accepted/pending-outgoing punches are not starved
        // by the pending-incoming cap.
        assert!(limiter.admit("friend", false, now));
        // After the rolling window, pending admission opens
        // again (cooldown also long past).
        assert!(limiter.admit("stranger", true, now + PUNCH_ADMISSION_WINDOW_MILLIS + 1));
    }

    #[test]
    fn punch_admission_released_when_not_dialable() {
        let mut limiter = PunchLimiter::default();
        let now = 1_700_000_000_000_u64;
        assert!(limiter.admit("peer", true, now));
        assert!(!limiter.admit("peer", true, now + 1));
        limiter.release("peer", true, now);
        assert!(limiter.admit("peer", true, now + 1));
        limiter.release("peer", true, now + 1);
        for index in 0..PUNCH_PENDING_GLOBAL_CAP {
            assert!(limiter.admit(&format!("s{index}"), true, now + 2));
        }
        assert!(!limiter.admit("overflow", true, now + 2));
    }

    #[test]
    fn punch_tick_selects_oldest_pending_not_first_two() {
        let pending: Vec<(String, u64)> = (0_u64..12)
            .map(|index| (format!("peer{index:02}"), 12_000 - index * 1_000))
            .collect();
        let (selected, deferred) = select_pending_punch(pending, 10_000);
        assert_eq!(selected.len(), PUNCH_PENDING_GLOBAL_CAP);
        assert_eq!(deferred, 4);
        assert_eq!(selected[0], "peer11");
        assert_eq!(selected[1], "peer10");
    }

    #[test]
    fn punch_role_uses_endpoint_bytes_not_string_order() {
        // Canonical endpoint ids display as fixed-length
        // hex, so string order and byte order coincide for
        // every pair — no disagreement pair exists to find
        // (the old search premise was a base32 display).
        // Pin that equivalence, and pin the real contract:
        // the role is the byte-derived `role_for`, opposite
        // on the two phones, whatever the string form.
        for seed in 0u8..=255 {
            let a = iroh::SecretKey::from_bytes(&[seed; 32]).public();
            let b = iroh::SecretKey::from_bytes(&[seed ^ 0xff; 32]).public();
            assert_ne!(a.as_bytes(), b.as_bytes());
            assert_eq!(
                a.to_string() < b.to_string(),
                a.as_bytes() < b.as_bytes(),
                "canonical hex order matches byte order for seed {seed}"
            );
            assert_eq!(
                punch_role(&a.to_string(), &b.to_string()),
                aether_p2p::role_for(a.as_bytes(), b.as_bytes())
            );
            assert_eq!(
                punch_role(&b.to_string(), &a.to_string()),
                aether_p2p::role_for(b.as_bytes(), a.as_bytes())
            );
            assert_ne!(
                punch_role(&a.to_string(), &b.to_string()),
                punch_role(&b.to_string(), &a.to_string()),
                "opposite roles on the two phones for seed {seed}"
            );
        }
        // Unparseable ids (never a real endpoint) fall back
        // to deterministic string order.
        assert_eq!(punch_role("aaa", "bbb"), aether_p2p::Role::Controlling);
        assert_eq!(punch_role("bbb", "aaa"), aether_p2p::Role::Controlled);
        assert_eq!(punch_role("aaa", "aaa"), aether_p2p::Role::Controlling);
    }

    #[test]
    fn punch_success_action_never_sessions_pending_incoming() {
        assert_eq!(
            punch_success_action(Some(ContactState::PendingIncoming), false),
            PunchSuccessAction::ConnectionOnly
        );
        assert_eq!(
            punch_success_action(Some(ContactState::PendingOutgoing), false),
            PunchSuccessAction::EstablishSession
        );
        assert_eq!(
            punch_success_action(Some(ContactState::Accepted), false),
            PunchSuccessAction::EstablishSession
        );
        assert_eq!(
            punch_success_action(Some(ContactState::Accepted), true),
            PunchSuccessAction::FlushQueued
        );
        assert_eq!(
            punch_success_action(Some(ContactState::Declined), false),
            PunchSuccessAction::Ignore
        );
        assert_eq!(
            punch_success_action(None, false),
            PunchSuccessAction::Ignore
        );
    }

    #[test]
    fn punch_overlap_survives_trigger_lag_and_retrigger() {
        // Falsification simulation: sweep trigger lag both
        // directions. One 3-minute schedule each side must
        // share a boundary for lag < schedule length; beyond
        // that, retriggering callers (retransmit/warm tick)
        // re-admit at cooldown expiry, so a side that keeps
        // retriggering overlaps a late trigger up to 10 min.
        let base = 1_700_000_000_000_u64;
        let boundaries = |starts: &[u64]| -> Vec<u64> {
            starts.iter().map(|s| s - s % PUNCH_EPOCH_MILLIS).collect()
        };
        for lag in [0_u64, 5_000, 25_000, 60_000, 120_000, 170_000] {
            let a = punch_round_starts(base, punch_role("aaa", "bbb"), PUNCH_ROUNDS_OTHER);
            let b = punch_round_starts(
                base + lag,
                punch_role("bbb", "aaa"),
                PUNCH_ROUNDS_PENDING_INCOMING,
            );
            let shared = boundaries(&b)
                .into_iter()
                .filter(|x| boundaries(&a).contains(x))
                .count();
            assert!(shared > 0, "lag {lag} ms must share a boundary");
        }
        // Retrigger model: side A re-admits every cooldown
        // (its retransmit tick fires far more often; the
        // limiter admits exactly at expiry). Side B triggers
        // once, late. Overlap must hold to 10 minutes.
        for lag in [200_000_u64, 400_000, 590_000] {
            let mut a = Vec::new();
            let mut trigger = base;
            while trigger <= base + lag {
                a.extend(punch_round_starts(
                    trigger,
                    punch_role("aaa", "bbb"),
                    PUNCH_ROUNDS_OTHER,
                ));
                trigger += PUNCH_COOLDOWN_OTHER_MILLIS;
            }
            let b = punch_round_starts(
                base + lag,
                punch_role("bbb", "aaa"),
                PUNCH_ROUNDS_PENDING_INCOMING,
            );
            let shared = boundaries(&b)
                .into_iter()
                .filter(|x| boundaries(&a).contains(x))
                .count();
            assert!(shared > 0, "retriggered lag {lag} ms must share a boundary");
        }
        // Resolve-latency accounting: a start computed after
        // a slow resolve is always aligned and never in the
        // past, however long the lookup took.
        for resolve_millis in [0_u64, 900, 4_000, 11_000, 37_000] {
            let after_resolve = base + resolve_millis;
            let start = punch_start_millis(after_resolve, aether_p2p::Role::Controlled);
            assert!(start >= after_resolve);
            assert!(
                start % PUNCH_EPOCH_MILLIS == 250 || start == after_resolve,
                "start {start} aligned or immediate-in-window"
            );
        }
    }
}
