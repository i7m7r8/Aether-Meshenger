//! Online peer-relay app wiring.
//!
//! Aether is an online P2P messenger: there is no offline
//! mailbox, no store-and-forward custody, and no deposit left
//! with a carrier for later delivery. A message moves only
//! while the recipient is reachable now — directly, on the LAN,
//! or through a consenting peer relay that binds a live session
//! to the recipient. If nobody is reachable, the sender keeps
//! the message in a short in-session online retry and then it
//! is marked failed; it is never handed to a third peer to
//! carry until the recipient appears.
//!
//! This module is the app glue for `aether_p2p::{relay,
//! relay_router}`: volunteer consent, relay candidate discovery
//! (signed DHT records + live encounters), presence
//! registration, live bind/datagram handling, and the online
//! relay map sightings. Legacy custody state from older builds
//! is purged on load and legacy store-forward frames are not
//! parsed or honoured.
//!
//! Honest limits: the relay sees both endpoint ids, sizes and
//! timing (the payload itself is the E2E ratchet frame). A
//! relay can only help while both endpoints are online; it
//! cannot deliver to an offline peer.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use aether_messaging::delivery_planner::RouteKind;
use aether_messaging::envelope::Envelope;
use aether_messaging::route_hops::HopOutcome;
use aether_p2p::relay_router::{RelayClient, RelayRouter, is_relay_frame};
use aether_p2p::{
    IncomingFrame, Node, RelayAdvert, RelayAudience, RelayCandidate, RelayCapability, RelayConsent,
    RelayControl, RelayDiscoveryResponder, RelayFeatures, RelayFrame, RelayPayloadKind,
    RelayPeerSession, RelayPolicy, RelayRole, RelaySessionId, RelaySessionKeys, SealedDatagram,
    announce_volunteer, discover_volunteers, rank_relay_candidates,
};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::relay_map_app::{HelperBook, HelperSighting, RelayMapFacts};
use crate::session_blocker_app::{self, SessionBlocker};
use crate::{AppState, Message, NodeRequest, hex_decode, hex_encode, now_millis};
use crate::{delivery_planner_app, route_hops_app};

/// Wire `kind` tag for live relay-encounter frames. This is
/// deliberately not the legacy store-forward kind: old custody
/// frames must fall through and be dropped.
pub const RELAY_ENCOUNTER_KIND: &str = "aether-relay-encounter-v1";
/// Persisted relay-helper sightings. The key string keeps its
/// legacy name so existing stores keep their sightings; it
/// holds live-relay presence facts only, never mail.
const APP_STATE_RELAY_HELPERS: &str = "mailbox_helpers";
// slice8: persisted ranked volunteer cache (signed-source
// candidates only; see VolunteerCacheEntry).
const APP_STATE_VOLUNTEER_CACHE: &str = "relay_volunteer_cache_v1";
/// Presence pre-registration breadth on refresh triggers.
const PREWARM_TOP_K: usize = 8;
/// Bootstrap payload cap for a non-accepted remote: identity,
/// bundle and handshake frames are tens of KiB at most, so a
/// relay session must not become a bulk pipe before the user
/// accepts the contact.
const BOOTSTRAP_MAX_PAYLOAD_BYTES: usize = 256 * 1024;
/// Minimum spacing between bootstrap invites from one
/// initiator, and the cap on concurrent bootstrap sessions.
const BOOTSTRAP_INVITE_SPACING_MILLIS: u64 = 30_000;
const MAX_BOOTSTRAP_SESSIONS: usize = 4;
/// Persisted volunteer cache cap (ranked, freshest kept).
const VOLUNTEER_CACHE_CAP: usize = 64;
/// Legacy offline-custody app-state keys, purged on load.
const LEGACY_CUSTODY_KEYS: [&str; 2] = ["custody_store", "pending_deposits"];
/// First-Bound route outcome: (remote peer, session created
/// millis, message id) when this bind was ours to learn from.
type BoundOutcome = Option<(String, u64, Option<String>)>;
const ENCOUNTER_THROTTLE_MILLIS: u64 = 60_000;
/// Housekeeping cadence. 10 s (was 30 s): presence
/// registration and swarm discovery are on the first-contact
/// critical path — a target that has not yet registered
/// presence with the volunteer the initiator binds through
/// cannot be invited, so a 30 s tick added up to half a
/// minute of dead time to every CGNAT first contact. The
/// expensive sub-tasks keep their own longer clocks below.
const TICK_INTERVAL_MILLIS: u64 = 10_000;
/// Capability republish / swarm re-announce cadence.
const PUBLISH_INTERVAL_MILLIS: u64 = 300_000;
const CAPABILITY_TTL_SECS: u64 = 3_600;
/// An initiated live relay bind with no `Bound`/`Reject`
/// inside this window is a relay-route failure. There is no
/// custody fallback.
const RELAY_BIND_TIMEOUT_MILLIS: u64 = 12_000;
/// How long a relay that rejected/timed out a bind is skipped
/// for new binds (failover to the next candidate meanwhile).
const RELAY_COOLDOWN_MILLIS: u64 = 2 * 60 * 1000;
/// Parallel binds per message: first `Bound` wins, the rest are
/// cancelled locally. One dead/slow volunteer must not strand
/// a CGNAT message for the whole online-retry window.
const RELAY_PARALLEL_BINDS: usize = 3;

/// One live relay-encounter frame: "I am online now and I
/// volunteer as a relay" (or not). It carries no delivery
/// tags, no envelopes, and no carry consent.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayEncounterFrame {
    pub kind: String,
    pub relay_volunteer: bool,
    /// True when this frame answers an encounter, so the peer
    /// learns our volunteering too without a reply ping-pong.
    /// Serde-defaulted: older builds omit it and never reply.
    #[serde(default)]
    pub reply: bool,
}

impl RelayEncounterFrame {
    fn new(relay_volunteer: bool) -> Self {
        Self {
            kind: RELAY_ENCOUNTER_KIND.to_string(),
            relay_volunteer,
            reply: false,
        }
    }

    fn reply(relay_volunteer: bool) -> Self {
        Self {
            kind: RELAY_ENCOUNTER_KIND.to_string(),
            relay_volunteer,
            reply: true,
        }
    }

    #[must_use]
    pub fn from_bytes(payload: &[u8]) -> Option<Self> {
        let frame: Self = serde_json::from_slice(payload).ok()?;
        (frame.kind == RELAY_ENCOUNTER_KIND).then_some(frame)
    }

    fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
}

// slice8: one persisted volunteer-cache entry. Only
// candidates learned from signed sources (signed DHT
// record capability / signed swarm probe reply) are ever
// noted, so the cache inherits that authentication; the
// capability segment is stored verbatim and re-validated
// (expiry + binding to the relay id) on load.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct VolunteerCacheEntry {
    relay_id: String,
    capability_segment: String,
    addrs: Vec<String>,
    trusted_contact: bool,
    seen_millis: u64,
    /// slice8 R2 provenance: "signed-dht" | "signed-swarm"
    /// | "encounter" (unsigned). Old entries default to
    /// encounter and are pruned, never persisted again.
    #[serde(default = "default_provenance")]
    provenance: String,
}
fn default_provenance() -> String {
    "encounter".to_string()
}
/// slice8 R2: signed provenance outranks encounter.
fn provenance_rank(provenance: &str) -> u8 {
    match provenance {
        "signed-dht" | "signed-swarm" => 2,
        _ => 1,
    }
}

impl VolunteerCacheEntry {
    #[cfg(test)]
    fn from_candidate(candidate: &RelayCandidate, seen_millis: u64) -> Self {
        Self::from_candidate_prov(candidate, seen_millis, "signed-dht")
    }
    fn from_candidate_prov(candidate: &RelayCandidate, seen_millis: u64, provenance: &str) -> Self {
        Self {
            relay_id: candidate.capability.relay.to_string(),
            capability_segment: candidate.capability.to_user_data_segment(),
            addrs: candidate
                .addr
                .ip_addrs()
                .take(8)
                .map(ToString::to_string)
                .collect(),
            trusted_contact: candidate.trusted_contact,
            seen_millis,
            provenance: provenance.to_string(),
        }
    }
    fn to_candidate(&self, now_unix: u64) -> Option<RelayCandidate> {
        let relay: iroh::EndpointId = self.relay_id.parse().ok()?;
        let capability =
            aether_p2p::RelayCapability::from_user_data_segment(&self.capability_segment, relay)?;
        if !capability.is_fresh(now_unix) {
            return None;
        }
        let mut addr = iroh::EndpointAddr::new(relay);
        for text in &self.addrs {
            if let Ok(socket) = text.parse::<std::net::SocketAddr>() {
                addr = addr.with_ip_addr(socket);
            }
        }
        Some(RelayCandidate {
            capability,
            addr,
            trusted_contact: self.trusted_contact,
            rtt_ms: None,
        })
    }
}

/// Rank + cap cache entries for persistence: fresh only,
/// ranked by the same policy dialing uses, newest first
/// among equals. Pure for tests. (slice8)
fn prune_volunteer_cache(
    entries: Vec<VolunteerCacheEntry>,
    now_unix: u64,
) -> Vec<VolunteerCacheEntry> {
    // slice8 R2: encounter (unsigned) never persists;
    // stale seen (>7d) pruned even if capability fresh.
    let entries: Vec<VolunteerCacheEntry> = entries
        .into_iter()
        .filter(|e| {
            provenance_rank(&e.provenance) >= 2 && e.seen_millis / 1000 + 7 * 24 * 3600 >= now_unix
        })
        .collect();
    let candidates: Vec<RelayCandidate> = entries
        .iter()
        .filter_map(|e| e.to_candidate(now_unix))
        .collect();
    let ranked = rank_relay_candidates(
        candidates,
        now_unix,
        RelayFeatures {
            messaging: true,
            calls: false,
        },
        1,
        None,
        VOLUNTEER_CACHE_CAP,
    );
    ranked
        .iter()
        .filter_map(|candidate| {
            entries
                .iter()
                .find(|e| e.relay_id == candidate.capability.relay.to_string())
                .cloned()
        })
        .collect()
}

/// What one live relay session carries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum RelayPurpose {
    /// Ratchet-sealed messaging frames.
    #[default]
    Messaging,
    /// Sealed call-media packets (volunteer TURN-like path
    /// when ICE cannot connect, e.g. hard CGNAT both sides).
    CallMedia,
}

/// A live relay bind in flight / bound, keyed by session id.
struct RelaySession {
    relay: iroh::EndpointId,
    remote: iroh::EndpointId,
    we_initiated: bool,
    bound: bool,
    next_seq: u64,
    /// Ratchet frames waiting for `Bound` in this live session.
    queued_payloads: Vec<Vec<u8>>,
    created_millis: u64,
    message_id: Option<String>,
    outcome_recorded: bool,
    purpose: RelayPurpose,
    /// E2E sealing for call-media sessions (keys derived
    /// from the peer session secret; the volunteer forwards
    /// ciphertext only). `None` for messaging, whose payload
    /// is already a ratchet-sealed frame.
    peer_session: Option<RelayPeerSession>,
}

/// Online relay state held in one `AppState` field. No
/// custody store and no pending deposits exist here.
pub struct RelayForwardState {
    router: RelayRouter,
    helpers: HelperBook,
    candidates: HashMap<String, RelayCandidate>,
    clients: HashMap<String, RelayClient>,
    sessions: HashMap<String, RelaySession>,
    /// Relay endpoint id -> cooldown-until millis after a
    /// rejected/timed-out bind (failover, see dial).
    relay_cooldown_until: HashMap<String, u64>,
    /// Contact peer id -> last DHT relay-capability lookup
    /// millis (candidate discovery round-robin in `tick`).
    last_candidate_lookup_millis: HashMap<String, u64>,
    last_encounter_millis: HashMap<String, u64>,
    /// Non-accepted initiator id -> last bootstrap relay
    /// invite accepted millis (anti-spam throttle; see the
    /// Invite gate in `handle_client_control`).
    last_bootstrap_invite_millis: HashMap<String, u64>,
    last_tick_millis: u64,
    applied_tier: VolunteerTier,
    last_publish_millis: u64,
    /// Public-swarm discovery responder (started lazily while
    /// volunteering; advert cleared when consent pauses).
    discovery: Option<Arc<RelayDiscoveryResponder>>,
    last_swarm_announce_millis: u64,
    last_swarm_lookup_millis: u64,
    swarm_lookup_in_flight: bool,
    // slice8: last advertised load bucket + refresh flag.
    last_advertised_load: u8,
    refresh_requested: bool,
    pub relay_datagrams_sent: u64,
    /// slice8 R2: relay id -> (provenance, `seen_millis`).
    candidate_provenance: HashMap<String, (String, u64)>,
    /// slice8: peer -> (millis, known, ranked) last
    /// `RELAY_NO_CANDIDATE` refusal for the chip.
    last_relay_no_candidate: HashMap<String, (u64, usize, usize)>,
}

impl RelayForwardState {
    /// Fresh online-relay state. Legacy custody/deposit state
    /// from older builds is overwritten empty so no sealed
    /// offline mail survives the upgrade.
    #[must_use]
    pub fn load(store: &aether_store::Store) -> Self {
        for key in LEGACY_CUSTODY_KEYS {
            let _ = store.put_app_state(key, &"");
        }
        let mut helpers = store
            .get_app_state::<HelperBook>(APP_STATE_RELAY_HELPERS)
            .ok()
            .flatten()
            .unwrap_or_default();
        helpers.prune(now_millis());
        helpers.clear_carry_flags();
        // slice8: instant parallel bind from cache — ranked
        // signed volunteers from last session are dialable
        // (and presence-pre-registered) before any DHT
        // lookup answers. Expired entries are dropped here.
        let now_unix = now_millis() / 1000;
        let cached: Vec<VolunteerCacheEntry> = store
            .get_app_state::<Vec<VolunteerCacheEntry>>(APP_STATE_VOLUNTEER_CACHE)
            .ok()
            .flatten()
            .unwrap_or_default();
        let mut candidates: HashMap<String, RelayCandidate> = HashMap::new();
        let mut candidate_provenance: HashMap<String, (String, u64)> = HashMap::new();
        for entry in prune_volunteer_cache(cached, now_unix) {
            if let Some(candidate) = entry.to_candidate(now_unix) {
                candidate_provenance.insert(
                    entry.relay_id.clone(),
                    (entry.provenance.clone(), entry.seen_millis),
                );
                candidates.insert(entry.relay_id, candidate);
            }
        }
        Self {
            router: RelayRouter::new(RelayConsent::default(), Instant::now()),
            helpers,
            candidates, // slice8: from persisted cache
            clients: HashMap::new(),
            sessions: HashMap::new(),
            relay_cooldown_until: HashMap::new(),
            last_candidate_lookup_millis: HashMap::new(),
            last_encounter_millis: HashMap::new(),
            last_bootstrap_invite_millis: HashMap::new(),
            last_tick_millis: 0,
            applied_tier: VolunteerTier::Off,
            last_publish_millis: 0,
            discovery: None,
            last_swarm_announce_millis: 0,
            last_swarm_lookup_millis: 0,
            swarm_lookup_in_flight: false,
            last_advertised_load: 0,
            refresh_requested: true, // slice8: refresh on first tick (DHT-ready)
            relay_datagrams_sent: 0,
            candidate_provenance,
            last_relay_no_candidate: HashMap::new(),
        }
    }

    // slice8: persist ranked volunteer cache.
    fn persist_volunteer_cache(&self, store: &aether_store::Store) {
        let now = now_millis();
        let entries: Vec<VolunteerCacheEntry> = self
            .candidates
            .values()
            .map(|c| {
                let prov = self
                    .candidate_provenance
                    .get(&c.capability.relay.to_string())
                    .map_or("encounter", |(p, _)| p.as_str());
                VolunteerCacheEntry::from_candidate_prov(c, now, prov)
            })
            .collect();
        let pruned = prune_volunteer_cache(entries, now / 1000);
        if let Err(e) = store.put_app_state(APP_STATE_VOLUNTEER_CACHE, &pruned) {
            warn!("could not persist volunteer cache: {e}");
        }
    }

    fn persist(&self, store: &aether_store::Store) {
        if let Err(e) = store.put_app_state(APP_STATE_RELAY_HELPERS, &self.helpers) {
            warn!("could not persist relay helpers: {e}");
        }
    }

    /// `(known relay candidates, bound live relay sessions)`.
    #[must_use]
    pub fn status_counts(&self) -> (usize, usize) {
        (
            self.candidates.len(),
            self.sessions.values().filter(|s| s.bound).count(),
        )
    }
}

/// Online peer-help consent switches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayForwardConsent {
    /// Volunteer as a live peer relay for others.
    pub volunteer: bool,
    /// Use a live peer relay for our own online delivery.
    pub use_help: bool,
}

#[must_use]
pub fn consent(state: &AppState) -> RelayForwardConsent {
    state
        .extra_settings
        .lock()
        .map_or_default(|guard| RelayForwardConsent {
            volunteer: guard.peer_relay_volunteer,
            use_help: guard.use_peer_help,
        })
}

/// How much this node volunteers as a relay right now.
///
/// `Full` (unmetered, energy to spare) relays messaging and
/// call media under the generous default policy.
/// `Signalling` relays first-contact bootstrap, contact
/// request/accept and small sealed messaging under a
/// hard-capped policy, and stays on over metered links and
/// in Saver: gating volunteering off on mobile data (the
/// old single `may_help_peers` gate) meant no phone on a
/// carrier network ever volunteered, so the public relay
/// swarm was empty exactly where CGNAT makes relay
/// necessary and a dial-failed contact request had no
/// carrier at all. A bootstrap exchange is a few KiB; the
/// caps below bound the worst case a stranger can spend.
/// Explicit battery-saver, critical battery and offline
/// still stop all volunteering, and the user's switch is
/// never silently flipped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum VolunteerTier {
    #[default]
    Off,
    Signalling,
    Full,
}

impl VolunteerTier {
    fn features(self) -> RelayFeatures {
        match self {
            Self::Full => RelayFeatures::all(),
            Self::Signalling | Self::Off => RelayFeatures {
                messaging: true,
                calls: false,
            },
        }
    }

    fn policy(self) -> RelayPolicy {
        match self {
            Self::Full | Self::Off => RelayPolicy::default(),
            // Hard caps, enforced relay-side at bind/forward:
            // 16 sessions, 64 KiB/s each, 256 KiB/s aggregate,
            // 16 MiB and 1 h per session. Enough for identity
            // + handshake + contact request + messaging;
            // useless as a free bulk/call-media pipe on a
            // metered plan.
            Self::Signalling => RelayPolicy {
                max_sessions: 16,
                max_sessions_per_peer: 4,
                max_pending_invites_per_peer: 4,
                max_presence: 1024,
                bytes_per_sec_per_session: 64 * 1024,
                burst_bytes: 256 * 1024,
                global_bytes_per_sec: 256 * 1024,
                max_session_bytes: 16 * 1024 * 1024,
                max_session_duration: std::time::Duration::from_hours(1),
                idle_timeout: std::time::Duration::from_secs(300),
                ..RelayPolicy::default()
            },
        }
    }
}

/// Effective volunteering tier: user consent AND the battery
/// policy tier for current conditions.
fn volunteer_tier(state: &AppState, consent: RelayForwardConsent) -> VolunteerTier {
    // slice8 (quality evidence 4): hidden presence gates
    // volunteering entirely — a Hidden user must not
    // advertise as a relay volunteer on the public swarm,
    // publish a relay capability, or answer discovery
    // probes (each announces "online + reachable here").
    // Uses slice1's single gate, no duplicated matrix.
    let hidden = crate::contact_presence::hidden_presence(state);
    let (may_help, may_signalling) = state.node_schedule.lock().map_or((false, false), |guard| {
        (guard.may_help_peers, guard.may_help_signalling)
    });
    volunteer_tier_for(consent, may_help, may_signalling, hidden)
}

/// Pure tier decision (slice8): hidden presence overrides
/// volunteer consent; visible resumes the battery tier.
fn volunteer_tier_for(
    consent: RelayForwardConsent,
    may_help_peers: bool,
    may_help_signalling: bool,
    hidden_presence: bool,
) -> VolunteerTier {
    if !consent.volunteer || hidden_presence {
        VolunteerTier::Off
    } else if may_help_peers {
        VolunteerTier::Full
    } else if may_help_signalling {
        VolunteerTier::Signalling
    } else {
        VolunteerTier::Off
    }
}

fn volunteer_active(state: &AppState, consent: RelayForwardConsent) -> bool {
    volunteer_tier(state, consent) != VolunteerTier::Off
}

/// slice1: capability segment allowed at publish time.
/// The tick computes its tier once, then awaits close-frame
/// sends before publishing; a flip to Hidden in that window
/// must clear the segment (publish `None`) instead of
/// retaining a stale volunteer advert in endpoint user
/// data, where it would republish on unhide. Same live
/// recheck the swarm advert/announce paths already do.
fn capability_for_publish(
    hidden_presence: bool,
    capability: Option<RelayCapability>,
) -> Option<RelayCapability> {
    if hidden_presence { None } else { capability }
}

/// Our advertised relay capability for `tier`, or `None`
/// when not volunteering.
fn own_capability(
    state: &AppState,
    tier: VolunteerTier,
    now_millis: u64,
) -> Option<RelayCapability> {
    if tier == VolunteerTier::Off {
        return None;
    }
    let id = state.local_peer_id.parse::<iroh::EndpointId>().ok()?;
    // slice8: advertised load is the router's real load,
    // never hardcoded 0 (a full volunteer advertising idle
    // attracted binds it then rejected).
    let load = state
        .relay_forward
        .lock()
        .map_or(0, |guard| guard.router.load_percent());
    tier.policy()
        .capability(
            id,
            tier.features(),
            load,
            now_millis / 1000 + CAPABILITY_TTL_SECS,
        )
        .ok()
}

/// Apply volunteer consent to the router. Returns close frames
/// that must still be delivered when consent is revoked.
/// Audience is public: volunteering announces on the public
/// DHT relay swarm, so any peer may initiate through us
/// (blocked contacts excluded; the target must still accept
/// every invite, and policy caps bound the cost).
pub fn apply_consent(state: &AppState) -> Vec<(iroh::EndpointId, Vec<u8>)> {
    let consent = consent(state);
    let tier = volunteer_tier(state, consent);
    let relay_consent = if tier == VolunteerTier::Off {
        RelayConsent::default()
    } else {
        let blocked: std::collections::HashSet<iroh::EndpointId> = state
            .store
            .list_contacts()
            .unwrap_or_default()
            .iter()
            .filter(|contact| contact.blocked)
            .filter_map(|contact| contact.peer_id.parse().ok())
            .collect();
        let mut consent =
            RelayConsent::opt_in(tier.policy(), RelayAudience::Anyone).unwrap_or_default();
        // The signalling tier is designed for metered links;
        // its caps are the spend bound. Full tier never runs
        // metered (the battery policy gates it), so it keeps
        // the metered refusal as defence in depth.
        consent.allow_on_metered = tier == VolunteerTier::Signalling;
        consent.blocked = blocked;
        consent
    };
    let Ok(mut guard) = state.relay_forward.lock() else {
        return Vec::new();
    };
    guard.applied_tier = tier;
    guard
        .router
        .set_consent(relay_consent, Instant::now())
        .into_iter()
        .map(|outbound| (outbound.peer, outbound.frame))
        .collect()
}

// slice8 V4: immediate hidden-flip stop (no 10s tick lag):
// stop responder task+sockets now, revoke router consent
// (close frames returned for delivery), and force the next
// tick to republish/resume at once when unhidden.
pub fn on_presence_privacy_changed(state: &AppState) -> Vec<(iroh::EndpointId, Vec<u8>)> {
    if crate::contact_presence::hidden_presence(state) {
        if let Ok(mut guard) = state.relay_forward.lock()
            && let Some(responder) = guard.discovery.take()
        {
            responder.stop();
        }
        info!("hidden presence: relay volunteer advert stopped immediately");
        apply_consent(state)
    } else {
        if let Ok(mut guard) = state.relay_forward.lock() {
            guard.last_tick_millis = 0;
            guard.last_publish_millis = 0;
            guard.last_swarm_announce_millis = 0;
            guard.refresh_requested = true;
        }
        request_refresh(state, "presence unhidden");
        apply_consent(state)
    }
}

/// Record a relay candidate learned from a signed DHT record or
/// an encounter. Stale/full candidates are filtered at dial time
/// by `rank_relay_candidates`, not here.
pub fn note_candidate(state: &AppState, candidate: RelayCandidate) {
    // slice8 R2: default provenance is encounter (unsigned)
    // — signed call sites use note_candidate_signed.
    note_candidate_prov(state, candidate, "encounter");
}
pub fn note_candidate_signed(state: &AppState, candidate: RelayCandidate, provenance: &str) {
    note_candidate_prov(state, candidate, provenance);
}
fn note_candidate_prov(state: &AppState, mut candidate: RelayCandidate, provenance: &str) {
    let relay_id = candidate.capability.relay.to_string();
    if relay_id == state.local_peer_id || !candidate.capability.is_fresh(now_millis() / 1000) {
        return;
    }
    // slice8 R2 trust recheck: never trust the caller's flag.
    candidate.trusted_contact = crate::peer_is_accepted_contact(state, &relay_id);
    if let Ok(mut guard) = state.relay_forward.lock() {
        // Freshness arbitration: signed beats encounter;
        // within a class, later capability expiry wins.
        if let Some(existing) = guard.candidates.get(&relay_id) {
            let existing_rank = guard
                .candidate_provenance
                .get(&relay_id)
                .map_or(1, |(p, _)| provenance_rank(p));
            let new_rank = provenance_rank(provenance);
            let existing_fresh = existing.capability.is_fresh(now_millis() / 1000);
            if existing_fresh
                && (new_rank < existing_rank
                    || (new_rank == existing_rank
                        && candidate.capability.valid_until_unix
                            < existing.capability.valid_until_unix))
            {
                return;
            }
        }
        guard
            .candidate_provenance
            .insert(relay_id.clone(), (provenance.to_string(), now_millis()));
        guard.candidates.insert(relay_id, candidate);
        guard.persist_volunteer_cache(&state.store);
    }
}

// slice8: RELAY_NO_CANDIDATE record + chip text. Two CGNAT
// phones cannot relay each other; zero ranked volunteers is
// expected, and the chip must say so with counts instead of
// a generic dial failure.
/// Typed relay refusal. Relay entry points historically
/// returned a bare `bool`, so consent-off, oversize,
/// no-candidate, reject and timeout were indistinguishable
/// to callers and the chip — every refusal now carries its
/// exact cause and is recorded in the session-blocker
/// relay slot at the site that observed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayRefusal {
    ConsentOff,
    PayloadTooLarge,
    InvalidPeer,
    /// Payload could not be built (media missing/hash, no
    /// session to seal under): not a relay-stage blocker.
    PayloadUnavailable,
    NoCandidate {
        known: usize,
        ranked: usize,
    },
    CallNoCandidate {
        known: usize,
        ranked: usize,
    },
    Rejected(aether_p2p::RelayRejectReason),
    Closed(aether_p2p::RelayCloseReason),
    BindTimeout,
}

impl RelayRefusal {
    const fn blocker(self) -> Option<SessionBlocker> {
        match self {
            Self::ConsentOff => Some(SessionBlocker::RelayConsentOff),
            Self::PayloadTooLarge => Some(SessionBlocker::RelayPayloadTooLarge),
            Self::NoCandidate { .. } => Some(SessionBlocker::RelayNoCandidate),
            Self::CallNoCandidate { .. } => Some(SessionBlocker::RelayCallNoCandidate),
            Self::Rejected(aether_p2p::RelayRejectReason::TargetOffline)
            | Self::Closed(aether_p2p::RelayCloseReason::InviteExpired) => {
                Some(SessionBlocker::RelayTargetOffline)
            }
            Self::Rejected(_) | Self::Closed(_) => Some(SessionBlocker::RelayBindRejected),
            Self::BindTimeout => Some(SessionBlocker::RelayBindTimeout),
            Self::InvalidPeer | Self::PayloadUnavailable => None,
        }
    }

    const fn counts(self) -> Option<(usize, usize)> {
        match self {
            Self::NoCandidate { known, ranked } | Self::CallNoCandidate { known, ranked } => {
                Some((known, ranked))
            }
            _ => None,
        }
    }
}

/// Whether this refusal cools the volunteer for
/// [`RELAY_COOLDOWN_MILLIS`]. `TargetOffline` / invite-expired
/// indict the target's presence registration at that
/// volunteer, not the volunteer: cooling it for 2 min
/// removed possibly the only volunteer and stranded the
/// payload with no re-drive. Those re-drive at once
/// through other volunteers + discovery instead.
const fn refusal_cools_relay(refusal: RelayRefusal) -> bool {
    matches!(
        refusal,
        RelayRefusal::Rejected(_) | RelayRefusal::Closed(_) | RelayRefusal::BindTimeout
    ) && !matches!(
        refusal,
        RelayRefusal::Rejected(aether_p2p::RelayRejectReason::TargetOffline)
            | RelayRefusal::Closed(aether_p2p::RelayCloseReason::InviteExpired)
    )
}

/// Pure re-drive rule: our unbound bind died, no parallel
/// bind/bound session still carries a copy, and there is
/// work (queued payloads, or a live call-media session).
const fn redrive_due(we_initiated_unbound: bool, other_carrier: bool, work: usize) -> bool {
    we_initiated_unbound && !other_carrier && work > 0
}

/// Record a typed refusal in the blocker relay slot with
/// exact known/ranked counts. `ranked` for reject/timeout
/// is the candidate count at refusal time (the bind did
/// rank); `retry_at` is the cooldown end when one applies.
fn record_refusal(state: &AppState, peer_id: &str, refusal: RelayRefusal) {
    let Some(blocker) = refusal.blocker() else {
        return;
    };
    let (known, ranked) = refusal.counts().unwrap_or_else(|| {
        state.relay_forward.lock().map_or((0, 0), |guard| {
            let known = guard
                .candidates
                .values()
                .filter(|c| c.capability.relay.to_string() != peer_id)
                .count();
            // Ranked is unknown on this path; never
            // fabricate ranked == known.
            (known, 0)
        })
    });
    let retry_at =
        refusal_cools_relay(refusal).then(|| now_millis().saturating_add(RELAY_COOLDOWN_MILLIS));
    session_blocker_app::record_relay(peer_id, blocker, known, ranked, retry_at);
    if matches!(
        refusal,
        RelayRefusal::NoCandidate { .. } | RelayRefusal::CallNoCandidate { .. }
    ) {
        kick_relay_discovery(state);
    }
}

pub fn record_relay_no_candidate(state: &AppState, peer_id: &str, known: usize, ranked: usize) {
    if let Ok(mut guard) = state.relay_forward.lock() {
        guard
            .last_relay_no_candidate
            .insert(peer_id.to_string(), (now_millis(), known, ranked));
    }
    // Wire the typed recorder (zero production callers
    // before): the chip reads the relay slot, counts exact.
    record_refusal(state, peer_id, RelayRefusal::NoCandidate { known, ranked });
}
#[must_use]
pub fn relay_no_candidate_chip(state: &AppState, peer_id: &str, bn: bool) -> Option<String> {
    let (millis, known, ranked) = state
        .relay_forward
        .lock()
        .ok()?
        .last_relay_no_candidate
        .get(peer_id)
        .copied()?;
    if now_millis().saturating_sub(millis) > 10 * 60 * 1000 {
        return None;
    }
    Some(if bn {
        format!(
            "RELAY_NO_CANDIDATE — ব্যবহারযোগ্য স্বেচ্ছাসেবী রিলে ranked হয়নি (জানা {known}, ranked {ranked}); খোঁজ চলছে"
        )
    } else {
        format!(
            "RELAY_NO_CANDIDATE — no usable volunteer relay ranked (known {known}, ranked {ranked}); discovering"
        )
    })
}

// slice8: refresh trigger (DHT-ready / network change /
// incoming relay request): force swarm lookup next tick
// and presence-pre-register top-K from cache right now, so
// a bind through any of them can invite us immediately.
pub fn request_refresh(state: &AppState, reason: &str) {
    info!("relay volunteer refresh requested ({reason})");
    if let Ok(mut guard) = state.relay_forward.lock() {
        guard.refresh_requested = true;
        guard.last_swarm_lookup_millis = 0;
    }
    prewarm_presence(state);
}

/// Presence-pre-register with the top-K ranked cached
/// volunteers now (not next tick). (slice8)
pub fn prewarm_presence(state: &AppState) {
    if !consent(state).use_help {
        return;
    }
    let ranked = {
        let Ok(guard) = state.relay_forward.lock() else {
            return;
        };
        rank_relay_candidates(
            guard.candidates.values().cloned(),
            now_millis() / 1000,
            RelayFeatures {
                messaging: true,
                calls: false,
            },
            1,
            None,
            PREWARM_TOP_K,
        )
    };
    for candidate in &ranked {
        register_presence_now(state, candidate);
    }
}

/// Register (or refresh) our presence with one volunteer
/// right now, fire-and-forget via the node task. Presence is
/// what lets the volunteer invite us when a peer binds a
/// session to us: a first-contact target that only registers
/// on the next housekeeping tick cannot be reached through
/// a volunteer it discovered seconds ago, however willing
/// both sides are. Registration is one small frame; the
/// client's refresh clock bounds repeats.
// slice8 V4: background relay presence registration is a
// presence announcement to the volunteer — gated while
// hidden. Explicit user-initiated dial binds still register
// (that contact is the user's own action, in the dial
// paths, not here).
fn background_presence_allowed(hidden_presence: bool, use_help: bool) -> bool {
    use_help && !hidden_presence
}

fn register_presence_now(state: &AppState, candidate: &RelayCandidate) {
    if !background_presence_allowed(
        crate::contact_presence::hidden_presence(state),
        consent(state).use_help,
    ) {
        return;
    }
    let frame = {
        let Ok(mut guard) = state.relay_forward.lock() else {
            return;
        };
        let relay = candidate.capability.relay;
        let client = guard
            .clients
            .entry(relay.to_string())
            .or_insert_with(|| RelayClient::new(relay, RelayFeatures::all()));
        client
            .presence_refresh_due(Instant::now())
            .then(|| client.register_presence_frame())
    };
    if let Some(frame) = frame {
        // Fire-and-forget: presence refresh retries on the
        // next tick if the node queue refused this frame.
        let _ = send_raw(state, candidate.addr.clone(), frame);
    }
}

/// Whether a non-blocking `done` check proves the node task
/// will not send the frame: it reported failure, or it
/// dropped the sender without reporting. `Empty` proves
/// nothing (the dial may still be running) and `Ok(true)`
/// is confirmed sent — neither is a definite failure.
fn done_definitely_failed(
    result: &Result<bool, tokio::sync::oneshot::error::TryRecvError>,
) -> bool {
    matches!(
        result,
        Ok(false) | Err(tokio::sync::oneshot::error::TryRecvError::Closed)
    )
}

/// Send one raw frame via the node task. Returns `true`
/// only when the node queue accepted the frame and a
/// non-blocking `done` check shows no definite failure.
/// Queue acceptance is not delivery confirmation — the
/// node task may still be dialling, so `done` is normally
/// still pending here — but a refused queue (full/closed)
/// means the frame never left this process, and callers
/// must not report it as sent/delivered or suppress their
/// deposit/retry fallback on its behalf.
fn send_raw(state: &AppState, addr: iroh::EndpointAddr, payload: Vec<u8>) -> bool {
    let (done, mut done_rx) = tokio::sync::oneshot::channel();
    // slice2: relay frames ride Relay purpose.
    if state
        .node_tx
        .try_send(NodeRequest::SendPurpose {
            addr,
            payload,
            purpose: aether_p2p::ChannelPurpose::Relay,
            intent: aether_p2p::DialIntent::Background,
            done,
        })
        .is_err()
    {
        return false;
    }
    !done_definitely_failed(&done_rx.try_recv())
}

/// Roll back the optimistic `relay_datagrams_sent` count
/// for frames the node queue refused, so diagnostics never
/// claim datagrams that never left this process.
fn uncount_sent_datagrams(state: &AppState, count: u64) {
    if count > 0
        && let Ok(mut guard) = state.relay_forward.lock()
    {
        guard.relay_datagrams_sent = guard.relay_datagrams_sent.saturating_sub(count);
    }
}

/// Drop a just-inserted bind session whose bind frame the
/// node queue refused. Keeping it would strand its queued
/// payloads on a bind that was never sent and block the
/// retry flush's duplicate-bind check until session expiry;
/// removing it lets the next attempt bind (or deposit) at
/// once.
fn drop_unstarted_session(state: &AppState, session_bytes: &[u8; 16]) {
    if let Ok(mut guard) = state.relay_forward.lock() {
        guard.sessions.remove(&hex_encode(session_bytes));
    }
}

fn addr_for(state: &AppState, peer: iroh::EndpointId) -> iroh::EndpointAddr {
    state
        .peer_addr(&peer.to_string())
        .unwrap_or_else(|| iroh::EndpointAddr::new(peer))
}

/// Encounter trigger: a peer is reachable now. Throttled per
/// peer; advertises only live relay volunteering. No-op unless
/// relay volunteering or relay use is enabled.
pub fn on_encounter(state: &AppState, peer_id: &str) {
    // slice8 V4: no encounter frame while hidden — it
    // announces online + volunteering to the peer.
    if crate::contact_presence::hidden_presence(state) {
        return;
    }
    let consent = consent(state);
    if !consent.volunteer && !consent.use_help {
        return;
    }
    if peer_id == state.local_peer_id {
        return;
    }
    let now = now_millis();
    let Ok(mut guard) = state.relay_forward.lock() else {
        return;
    };
    let last = guard
        .last_encounter_millis
        .get(peer_id)
        .copied()
        .unwrap_or(0);
    if now.saturating_sub(last) < ENCOUNTER_THROTTLE_MILLIS {
        return;
    }
    guard.last_encounter_millis.insert(peer_id.to_string(), now);
    drop(guard);
    let Some(addr) = state.peer_addr(peer_id) else {
        return;
    };
    let frame = RelayEncounterFrame::new(volunteer_active(state, consent));
    // Fire-and-forget advertisement; the next encounter
    // re-sends it if the node queue refused this one.
    let _ = send_raw(state, addr, frame.to_bytes());
}

/// Handle one live relay-encounter frame. Records relay
/// volunteering for the online relay map and learns a dial
/// candidate. It never accepts, claims, or delivers mail.
pub fn handle_relay_encounter_frame(
    state: &std::sync::Arc<AppState>,
    peer_id: &str,
    frame: &RelayEncounterFrame,
) -> bool {
    let now = now_millis();
    // Gate candidate noting on the recorded sighting: only a
    // peer the helper book confirms as a fresh live volunteer
    // becomes a relay candidate. If the book lock is poisoned
    // the frame's own claim stands (previous behaviour).
    let mut recorded_helper = frame.relay_volunteer;
    if let Ok(mut guard) = state.relay_forward.lock() {
        guard.helpers.record(
            HelperSighting {
                peer_id: peer_id.to_string(),
                carry: false,
                relay: frame.relay_volunteer,
                flags_known: true,
                is_contact: crate::peer_is_accepted_contact(state, peer_id),
                last_seen_millis: now,
            },
            now,
        );
        recorded_helper = guard.helpers.is_fresh_helper(peer_id, now);
        guard.persist(&state.store);
    }
    if recorded_helper
        && let Ok(peer) = peer_id.parse::<iroh::EndpointId>()
        && let Some(addr) = state.peer_addr(peer_id)
        // Encounter says only "I volunteer", not the tier:
        // record the signalling floor every tier offers, not
        // full call-media rates we have not verified. The
        // signed swarm/DHT capability replaces this with the
        // real tier when discovery reaches the peer.
        && let Ok(capability) = RelayCapability::new(
            peer,
            RelayFeatures {
                messaging: true,
                calls: false,
            },
            VolunteerTier::Signalling
                .policy()
                .bytes_per_sec_per_session,
            VolunteerTier::Signalling.policy().max_session_bytes,
            0,
            now / 1000 + CAPABILITY_TTL_SECS,
        )
    {
        note_candidate(
            state,
            RelayCandidate {
                capability,
                addr,
                trusted_contact: crate::peer_is_accepted_contact(state, peer_id),
                rtt_ms: None,
            },
        );
    }
    // Answer once so the sender learns whether *we* volunteer:
    // encounter was one-way, so a reachable volunteer was never
    // discovered by the peers who needed it. Reply-flagged
    // frames are never answered (no ping-pong), and only
    // accepted contacts get a reply.
    if !frame.reply
        && !crate::contact_presence::hidden_presence(state) // slice8 V4
        && crate::peer_is_accepted_contact(state, peer_id)
        && let Some(addr) = state.peer_addr(peer_id)
    {
        let consent = consent(state);
        if consent.volunteer || consent.use_help {
            // slice8 V4: volunteer_active already hidden-gated;
            // reply itself suppressed while hidden below.
            let reply = RelayEncounterFrame::reply(volunteer_active(state, consent));
            // Fire-and-forget reply, as above.
            let _ = send_raw(state, addr, reply.to_bytes());
        }
    }
    false
}

/// Measured attempt latency for planner learning.
fn elapsed_millis(created_millis: u64, now: u64) -> u64 {
    now.saturating_sub(created_millis).max(1)
}

/// Record a relay bind outcome against the target peer.
fn record_relay_outcome(state: &AppState, session: &RelaySession, outcome: HopOutcome) {
    if session.we_initiated && !session.outcome_recorded {
        delivery_planner_app::record_route_outcome(
            state,
            &session.remote.to_string(),
            RouteKind::Relay,
            false,
            elapsed_millis(session.created_millis, now_millis()),
        );
        if let Some(message_id) = &session.message_id {
            route_hops_app::record(
                state,
                message_id,
                RouteKind::Relay,
                outcome,
                Some(&session.remote.to_string()),
                Some(elapsed_millis(session.created_millis, now_millis())),
            );
        }
    }
}

/// Payloads for one live relay session, in direct-send order:
/// media header + every chunk frame first, then the message
/// envelope. `None` when media bytes are missing/hash-mismatched
/// or a frame exceeds one relay datagram — relaying the envelope
/// alone would fake a media delivery the recipient cannot
/// reconstruct. File size is unlimited: more chunk datagrams in
/// the live session, never a size refusal.
fn relay_payloads(state: &AppState, message: &Message, peer_id: &str) -> Option<Vec<Vec<u8>>> {
    let mut payloads = Vec::new();
    if let Some(media_id) = aether_messaging::forward::media_id_of(&message.kind) {
        let record = state
            .store
            .get_message(&message.id.to_string())
            .ok()
            .flatten()?;
        let media = state.store.get_media(&media_id).ok().flatten()?;
        let bytes = std::fs::read(media.local_path.as_deref()?).ok()?;
        if aether_crypto::blake3_hex(&bytes) != media.blake3_hex {
            warn!(
                "relay media {}: local file hash mismatch; not relaying",
                message.id
            );
            return None;
        }
        payloads.extend(crate::chunk_frames(
            state,
            peer_id,
            message.conversation_id,
            &bytes,
            media.file_name.as_deref().unwrap_or("file"),
            &record.kind,
            &media.blake3_hex,
            message.id,
            crate::view_once_app::suppress_thumbnail(state, &record.id),
            record.expires_at_millis,
            &crate::MediaSendMeta::from_record(
                &record,
                media.file_name.as_deref().unwrap_or("file"),
                crate::media_album_app::lookup(state, &record.id),
            ),
        )?);
    }
    let envelope = Envelope::for_message(state.local_peer_id.clone(), message.clone());
    payloads.push(
        state
            .session
            .encrypt_envelope_for_peer(peer_id, &envelope)
            .ok()?,
    );
    payloads
        .iter()
        .all(|payload| payload.len() <= aether_p2p::MAX_RELAY_PLAINTEXT_BYTES)
        .then_some(payloads)
}

/// Relay candidate dial on direct failure: rank known candidates,
/// register presence with the best, and bind a session to the
/// target with the ratchet frame held only until `Bound` in this live session.
/// Returns `true` when a bind was started. The message stays
/// in online retry until the recipient's delivered receipt — starting a
/// bind is not delivery.
pub fn dial_relay_for_message(state: &AppState, message: &Message) -> bool {
    dial_relay_for_message_excluding(state, message, None, true)
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn dial_relay_for_message_excluding(
    state: &AppState,
    message: &Message,
    exclude: Option<iroh::EndpointId>,
    record: bool,
) -> bool {
    let Ok(peer_id) = state.session.peer_of_conversation(message.conversation_id) else {
        return false;
    };
    if !consent(state).use_help {
        if record {
            record_refusal(state, &peer_id, RelayRefusal::ConsentOff);
        }
        return false;
    }
    let Ok(target) = peer_id.parse::<iroh::EndpointId>() else {
        record_refusal(state, &peer_id, RelayRefusal::InvalidPeer);
        return false;
    };
    let Some(payloads) = relay_payloads(state, message, &peer_id) else {
        // Oversize is a relay refusal; missing media / no
        // session is not (relay_payloads conflates them, so
        // only claim oversize when a payload exists to size:
        // it returns None on size only after building all).
        if record {
            record_refusal(state, &peer_id, RelayRefusal::PayloadUnavailable);
        }
        return false;
    };
    let now_unix = now_millis() / 1000;
    let (known, ranked) = {
        let Ok(guard) = state.relay_forward.lock() else {
            return false;
        };
        let known = guard
            .candidates
            .values()
            .filter(|c| c.capability.relay != target)
            .count();
        let ranked = rank_relay_candidates(
            guard
                .candidates
                .values()
                .filter(|c| Some(c.capability.relay) != exclude)
                .cloned(),
            now_unix,
            RelayFeatures {
                messaging: true,
                calls: false,
            },
            1,
            Some(target),
            RELAY_PARALLEL_BINDS,
        );
        // Failover: relays that just rejected/timed out a bind
        // are skipped while any alternative exists; if every
        // candidate is cooling down, the best is still tried
        // (a cooled relay beats no relay for a CGNAT peer).
        let now = now_millis();
        let warm: Vec<_> = ranked
            .iter()
            .filter(|candidate| {
                guard
                    .relay_cooldown_until
                    .get(&candidate.capability.relay.to_string())
                    .is_none_or(|until| *until <= now)
            })
            .cloned()
            .collect();
        (known, if warm.is_empty() { ranked } else { warm })
    };
    // Fast path: an existing bound session to the target.
    let bound_send: Option<(iroh::EndpointId, Vec<Vec<u8>>)> = {
        let Ok(mut guard) = state.relay_forward.lock() else {
            return false;
        };
        let mut found = None;
        for (session_hex, session) in &mut guard.sessions {
            if session.remote == target && session.bound {
                let session_id = RelaySessionId(
                    <[u8; 16]>::try_from(hex_decode(session_hex).unwrap_or_default().as_slice())
                        .unwrap_or([0u8; 16]),
                );
                let mut frames = Vec::with_capacity(payloads.len());
                for payload in &payloads {
                    let datagram = SealedDatagram {
                        session_id,
                        seq: session.next_seq,
                        from_responder: !session.we_initiated,
                        ciphertext: payload.clone(),
                    };
                    session.next_seq += 1;
                    frames.push(RelayFrame::Datagram(datagram).to_bytes());
                }
                found = Some((session.relay, frames));
                break;
            }
        }
        if let Some((_, frames)) = &found {
            guard.relay_datagrams_sent += frames.len() as u64;
        }
        found
    };
    if let Some((relay, frames)) = bound_send {
        // Every frame must reach the node queue: a partial
        // send (e.g. media chunks without the envelope) is
        // not a relayed message, so report failure and let
        // the caller's retry/deposit fallback run. Frames
        // already accepted are deduped receiver-side.
        let mut refused = 0_u64;
        for frame in frames {
            if !send_raw(state, addr_for(state, relay), frame) {
                refused += 1;
            }
        }
        if refused > 0 {
            uncount_sent_datagrams(state, refused);
            warn!(
                "relay bound send for message {} refused {refused} frame(s) at the node queue",
                message.id
            );
            return false;
        }
        session_blocker_app::clear_relay(&peer_id);
        return true;
    }
    if ranked.is_empty() {
        if record {
            record_relay_no_candidate(state, &peer_id, known, 0);
        }
        return false;
    }
    // Parallel binds to the top candidates: first Bound wins
    // and cancels the rest (see handle_client_control). A
    // single dead volunteer previously stranded the message
    // for the whole bind timeout with no failover.
    let mut started = false;
    for candidate in ranked {
        let relay = candidate.capability.relay;
        let mut session_bytes = [0u8; 16];
        {
            use rand::TryRng;
            if rand::rngs::SysRng
                .try_fill_bytes(&mut session_bytes)
                .is_err()
            {
                continue;
            }
        }
        let session_id = RelaySessionId(session_bytes);
        let (presence_frame, bind_frame) = {
            let Ok(mut guard) = state.relay_forward.lock() else {
                return started;
            };
            // Already binding this message through this relay:
            // a retry flush must not stack duplicate binds.
            if guard.sessions.values().any(|session| {
                session.relay == relay
                    && session.remote == target
                    && session.we_initiated
                    && session.message_id.as_deref() == Some(message.id.to_string().as_str())
            }) {
                // A bind for this message is already in
                // flight: that is started, not refused.
                // Yield no frames for this candidate and
                // still try the remaining ranked relays.
                (None, None)
            } else {
                let client = guard
                    .clients
                    .entry(relay.to_string())
                    .or_insert_with(|| RelayClient::new(relay, RelayFeatures::all()));
                let presence = client
                    .presence_refresh_due(Instant::now())
                    .then(|| client.register_presence_frame());
                let bind = client.bind_frame(session_id, target, 0, 0);
                guard.sessions.insert(
                    hex_encode(&session_bytes),
                    RelaySession {
                        relay,
                        remote: target,
                        we_initiated: true,
                        bound: false,
                        next_seq: 0,
                        queued_payloads: payloads.clone(),
                        created_millis: now_millis(),
                        message_id: Some(message.id.to_string()),
                        outcome_recorded: false,
                        purpose: RelayPurpose::Messaging,
                        peer_session: None,
                    },
                );
                (presence, Some(bind))
            }
        };
        let addr = candidate.addr;
        if let Some(frame) = presence_frame {
            let _ = send_raw(state, addr.clone(), frame);
        }
        match bind_frame {
            Some(bind_frame) => {
                if send_raw(state, addr, bind_frame) {
                    info!(
                        "relay bind started via {relay} for online message {}",
                        message.id
                    );
                    started = true;
                } else {
                    // The bind never left this process: do
                    // not claim it started, and drop the
                    // session so a retry can re-bind instead
                    // of queueing behind a dead bind.
                    drop_unstarted_session(state, &session_bytes);
                    warn!(
                        "relay bind via {relay} for online message {} refused at the node queue",
                        message.id
                    );
                }
            }
            // Duplicate bind already in flight for this
            // message through this relay: genuinely started
            // by the earlier attempt.
            None => started = true,
        }
    }
    started
}

/// Relay one sealed call-signalling frame (offer / answer /
/// ICE / hangup, `AESS01` ratchet bytes) to `peer_id` through
/// a consenting volunteer when the direct dial failed — the
/// hard-CGNAT / stale-address case where signalling never
/// arrived and the call rang to timeout. Rides a messaging-
/// purpose live session (the payload is already ratchet-
/// sealed; the volunteer sees ciphertext only): a bound
/// session carries it at once, an in-flight bind queues it
/// (deduped by identical bytes, so offer retransmits never
/// stack copies), otherwise parallel binds start with the
/// frame queued for `Bound`. Returns `true` when the frame
/// was sent or queued on a bind — not delivery; the direct
/// retransmit loop keeps running either way and duplicates
/// are dropped by the ratchet/signalling replay checks.
pub fn send_signaling_via_relay(state: &AppState, peer_id: &str, payload: &[u8]) -> bool {
    // Signalling keeps the old contract: queued on a bind
    // counts, because the offer/answer retransmit loop and
    // the mailbox copy run regardless of this return.
    send_payload_via_relay(state, peer_id, payload, "call-signaling").queued_or_delivered()
}

/// What one relay payload attempt actually established.
/// Queued/bind-started is NOT delivery: the bind can be
/// refused, time out, or the volunteer can vanish, and
/// treating it as delivered suppressed the caller's
/// store-forward deposit / keeper fallback — the frame
/// then existed only in a dead bind's queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayPayloadOutcome {
    /// Sent now over an already-bound session.
    DeliveredBound,
    /// Queued on an in-flight bind, or parallel binds were
    /// started with the frame queued. The copy is retained
    /// and flushes on `Bound`; it just is not delivered yet.
    Queued,
    /// Nothing queued or sent (consent off, no candidate,
    /// oversize, invalid peer).
    Refused,
}

impl RelayPayloadOutcome {
    fn delivered(self) -> bool {
        self == Self::DeliveredBound
    }

    fn queued_or_delivered(self) -> bool {
        self != Self::Refused
    }
}

/// Outcome of a bound-session send attempt. `DeliveredBound`
/// requires the node queue to have accepted the frame: a
/// refused queue means the frame never left this process,
/// so claiming delivery kept the handshake caller's
/// inflight entry alive and suppressed its deposit
/// fallback. A copy also queued on an in-flight bind is
/// honestly `Queued`; with no copy retained anywhere it is
/// `Refused`. Either way `delivered()` is false and the
/// deposit fallback fires.
fn bound_send_outcome(queue_accepted: bool, queued_copy: bool) -> RelayPayloadOutcome {
    if queue_accepted {
        RelayPayloadOutcome::DeliveredBound
    } else if queued_copy {
        RelayPayloadOutcome::Queued
    } else {
        RelayPayloadOutcome::Refused
    }
}

/// Relay one pre-session bootstrap frame (public-identity
/// exchange, handshake Initiate/Respond, prekey-bundle
/// request/response, ratchet-sealed contact request/accept)
/// to `peer_id` through a consenting volunteer when the
/// direct dial failed. Bootstrap used to be direct-dial
/// only: identity exchange needs a dial, the handshake
/// needs the identity, and the contact request is
/// ratchet-encrypted so it needs the session — under
/// CGNAT/symmetric NAT on both phones every step failed
/// silently and the request never arrived, however long
/// the retransmit loop ran. The payloads are public keys,
/// KEM-sealed handshake bytes, or ratchet ciphertext, so
/// the volunteer learns nothing the direct path would not
/// expose to the network. Same bound/queue/bind mechanics
/// as [`send_signaling_via_relay`], stricter honesty:
/// `true` means sent over a bound session only. A frame
/// merely queued on an in-flight/just-started bind returns
/// `false` (the queued copy is retained and still flushes
/// on `Bound`) so the caller's deposit / keeper fallback
/// runs too instead of being suppressed by a bind that may
/// never complete; duplicates are deduped receiver-side.
pub fn send_bootstrap_via_relay(state: &AppState, peer_id: &str, payload: &[u8]) -> bool {
    send_payload_via_relay(state, peer_id, payload, "bootstrap").delivered()
}

/// Bootstrap/signalling relay was needed but no volunteer
/// candidate is known: make the next relay tick (node loop,
/// ~1 s) run swarm discovery at once instead of waiting
/// out the 30 s tick + 15 s lookup clocks. Bounded by the
/// lookup clock itself — once a lookup starts it stamps
/// `last_swarm_lookup_millis`, so repeated failures inside
/// 15 s do not re-kick.
fn kick_relay_discovery(state: &AppState) {
    if let Ok(mut guard) = state.relay_forward.lock() {
        let now = now_millis();
        if guard.last_swarm_lookup_millis == 0
            || now.saturating_sub(guard.last_swarm_lookup_millis) >= 15_000
        {
            guard.last_tick_millis = 0;
            guard.last_swarm_lookup_millis = 0;
        }
    }
}

fn send_payload_via_relay(
    state: &AppState,
    peer_id: &str,
    payload: &[u8],
    tag_prefix: &str,
) -> RelayPayloadOutcome {
    send_payload_via_relay_excluding(state, peer_id, payload, tag_prefix, None, true)
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn send_payload_via_relay_excluding(
    state: &AppState,
    peer_id: &str,
    payload: &[u8],
    tag_prefix: &str,
    exclude: Option<iroh::EndpointId>,
    record: bool,
) -> RelayPayloadOutcome {
    if !consent(state).use_help {
        if record {
            record_refusal(state, peer_id, RelayRefusal::ConsentOff);
        }
        return RelayPayloadOutcome::Refused;
    }
    if payload.len() > aether_p2p::MAX_RELAY_PLAINTEXT_BYTES {
        if record {
            record_refusal(state, peer_id, RelayRefusal::PayloadTooLarge);
        }
        return RelayPayloadOutcome::Refused;
    }
    let Ok(target) = peer_id.parse::<iroh::EndpointId>() else {
        record_refusal(state, peer_id, RelayRefusal::InvalidPeer);
        return RelayPayloadOutcome::Refused;
    };
    let tag = format!("{tag_prefix}:{peer_id}");
    // Bound session: send now. In-flight bind(s): queue on
    // every one (first Bound wins and cancels the losers, so
    // the winner must hold a copy), deduped by bytes.
    let (bound_frame, queued): (Option<(iroh::EndpointId, Vec<u8>)>, bool) = {
        let Ok(mut guard) = state.relay_forward.lock() else {
            return RelayPayloadOutcome::Refused;
        };
        let mut bound_frame = None;
        let mut queued = false;
        for (session_hex, session) in &mut guard.sessions {
            if session.remote != target || session.purpose != RelayPurpose::Messaging {
                continue;
            }
            if session.bound {
                if bound_frame.is_none() {
                    let session_id = RelaySessionId(
                        <[u8; 16]>::try_from(
                            hex_decode(session_hex).unwrap_or_default().as_slice(),
                        )
                        .unwrap_or([0u8; 16]),
                    );
                    let datagram = SealedDatagram {
                        session_id,
                        seq: session.next_seq,
                        from_responder: !session.we_initiated,
                        ciphertext: payload.to_vec(),
                    };
                    session.next_seq += 1;
                    bound_frame = Some((session.relay, RelayFrame::Datagram(datagram).to_bytes()));
                }
            } else if session.we_initiated
                && !session.queued_payloads.iter().any(|held| held == payload)
            {
                session.queued_payloads.push(payload.to_vec());
                queued = true;
            } else if session.we_initiated {
                queued = true;
            }
        }
        if bound_frame.is_some() {
            guard.relay_datagrams_sent += 1;
        }
        (bound_frame, queued)
    };
    if let Some((relay, frame)) = bound_frame {
        let queue_accepted = send_raw(state, addr_for(state, relay), frame);
        let outcome = bound_send_outcome(queue_accepted, queued);
        match outcome {
            RelayPayloadOutcome::DeliveredBound => {
                session_blocker_app::clear_relay(peer_id);
                info!("{tag_prefix} frame relayed via bound session to {peer_id}");
            }
            RelayPayloadOutcome::Queued | RelayPayloadOutcome::Refused => {
                uncount_sent_datagrams(state, 1);
                warn!(
                    "{tag_prefix} bound-session frame to {peer_id} refused at the node queue \
                     (queued copy retained: {queued}); not delivered"
                );
            }
        }
        return outcome;
    }
    if queued {
        info!("{tag_prefix} frame queued on in-flight relay bind to {peer_id}");
        return RelayPayloadOutcome::Queued;
    }
    // No session at all: parallel binds, frame queued.
    let (known, ranked) = {
        let Ok(guard) = state.relay_forward.lock() else {
            return RelayPayloadOutcome::Refused;
        };
        let known = guard
            .candidates
            .values()
            .filter(|c| c.capability.relay != target)
            .count();
        let ranked = rank_relay_candidates(
            guard
                .candidates
                .values()
                .filter(|c| Some(c.capability.relay) != exclude)
                .cloned(),
            now_millis() / 1000,
            RelayFeatures {
                messaging: true,
                calls: false,
            },
            1,
            Some(target),
            RELAY_PARALLEL_BINDS,
        );
        let now = now_millis();
        let warm: Vec<_> = ranked
            .iter()
            .filter(|candidate| {
                guard
                    .relay_cooldown_until
                    .get(&candidate.capability.relay.to_string())
                    .is_none_or(|until| *until <= now)
            })
            .cloned()
            .collect();
        (known, if warm.is_empty() { ranked } else { warm })
    };
    if ranked.is_empty() {
        // No volunteer ranked yet: discovery was on a 30 s
        // tick, so a first-contact bootstrap failure could
        // sit relay-less for half a minute per attempt.
        // Record exact known/ranked (known>0, ranked=0 is a
        // different bug than an empty swarm).
        if record {
            record_relay_no_candidate(state, peer_id, known, 0);
        } else {
            kick_relay_discovery(state);
        }
        return RelayPayloadOutcome::Refused;
    }
    let mut started = false;
    for candidate in ranked {
        let relay = candidate.capability.relay;
        let mut session_bytes = [0u8; 16];
        {
            use rand::TryRng;
            if rand::rngs::SysRng
                .try_fill_bytes(&mut session_bytes)
                .is_err()
            {
                continue;
            }
        }
        let session_id = RelaySessionId(session_bytes);
        let (presence_frame, bind_frame) = {
            let Ok(mut guard) = state.relay_forward.lock() else {
                return if started {
                    RelayPayloadOutcome::Queued
                } else {
                    RelayPayloadOutcome::Refused
                };
            };
            let client = guard
                .clients
                .entry(relay.to_string())
                .or_insert_with(|| RelayClient::new(relay, RelayFeatures::all()));
            let presence = client
                .presence_refresh_due(Instant::now())
                .then(|| client.register_presence_frame());
            let bind = client.bind_frame(session_id, target, 0, 0);
            guard.sessions.insert(
                hex_encode(&session_bytes),
                RelaySession {
                    relay,
                    remote: target,
                    we_initiated: true,
                    bound: false,
                    next_seq: 0,
                    queued_payloads: vec![payload.to_vec()],
                    created_millis: now_millis(),
                    // Shared tag: first Bound cancels the
                    // parallel loser binds (see
                    // `handle_client_control`).
                    message_id: Some(tag.clone()),
                    outcome_recorded: true,
                    purpose: RelayPurpose::Messaging,
                    peer_session: None,
                },
            );
            (presence, bind)
        };
        if let Some(frame) = presence_frame {
            let _ = send_raw(state, candidate.addr.clone(), frame);
        }
        if send_raw(state, candidate.addr, bind_frame) {
            info!("{tag_prefix} relay bind started via {relay} for {peer_id}");
            started = true;
        } else {
            // Bind never sent: its queued copy would strand
            // on a dead bind and later attempts would queue
            // behind it as `Queued`. Drop the session so
            // this attempt honestly reports `Refused` (when
            // no parallel bind started) and the deposit
            // fallback / next retry starts clean.
            drop_unstarted_session(state, &session_bytes);
            warn!("{tag_prefix} relay bind via {relay} for {peer_id} refused at the node queue");
        }
    }
    // Bind-started is queued, not delivered (see
    // RelayPayloadOutcome): bootstrap callers must still
    // run their deposit/keeper fallback.
    if started {
        RelayPayloadOutcome::Queued
    } else {
        RelayPayloadOutcome::Refused
    }
}

/// Inner call-media frame inside the sealed relay datagram:
/// `AECM1` + kind(1: 1=audio, 2=video) + seq(2 BE) +
/// timestamp(4 BE) + marker(1) + encoded payload. The
/// volunteer sees only the outer sealed datagram.
const CALL_MEDIA_MAGIC: &[u8; 5] = b"AECM1";

fn encode_call_media(packet: &aether_media::RelayMediaPacket) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + packet.payload.len());
    out.extend_from_slice(CALL_MEDIA_MAGIC);
    out.push(if packet.kind == "video" { 2 } else { 1 });
    out.extend_from_slice(&packet.sequence.to_be_bytes());
    out.extend_from_slice(&packet.timestamp.to_be_bytes());
    out.push(u8::from(packet.marker));
    out.extend_from_slice(&packet.payload);
    out
}

fn decode_call_media(bytes: &[u8]) -> Option<(&'static str, u16, u32, bool, Vec<u8>)> {
    if bytes.len() < 13 || &bytes[..5] != CALL_MEDIA_MAGIC {
        return None;
    }
    let kind = match bytes[5] {
        1 => "audio",
        2 => "video",
        _ => return None,
    };
    let sequence = u16::from_be_bytes([bytes[6], bytes[7]]);
    let timestamp = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let marker = match bytes[12] {
        0 => false,
        1 => true,
        _ => return None,
    };
    Some((kind, sequence, timestamp, marker, bytes[13..].to_vec()))
}

/// Derive the E2E sealing session for one call-media relay
/// session. Keys come from the peer session secret bound to
/// this random session id; the volunteer never sees them.
fn call_peer_session(
    state: &AppState,
    remote: iroh::EndpointId,
    we_initiated: bool,
    session_id: RelaySessionId,
    granted_session_bytes: u64,
    ttl_secs: u32,
) -> Option<RelayPeerSession> {
    let secret = state
        .session
        .session_handshake_hash(&remote.to_string())
        .ok()?;
    let local: iroh::EndpointId = state.local_peer_id.parse().ok()?;
    let (initiator, responder, role) = if we_initiated {
        (local, remote, RelayRole::Initiator)
    } else {
        (remote, local, RelayRole::Responder)
    };
    let keys = RelaySessionKeys::derive_for_session(&secret, &initiator, &responder, session_id);
    Some(RelayPeerSession::new(
        keys,
        role,
        granted_session_bytes,
        std::time::Duration::from_secs(u64::from(ttl_secs.max(60))),
        Instant::now(),
    ))
}

/// Whether a bound call-media relay session to `peer_id`
/// exists right now.
#[must_use]
pub fn call_relay_bound(state: &AppState, peer_id: &str) -> bool {
    state.relay_forward.lock().is_ok_and(|guard| {
        guard.sessions.values().any(|session| {
            session.purpose == RelayPurpose::CallMedia
                && session.bound
                && session.remote.to_string() == peer_id
        })
    })
}

/// Bind a call-media relay session to `peer_id` through the
/// best known volunteer contacts (parallel top-3, first
/// `Bound` wins — same failover as messaging). This is the
/// TURN-like path for hard CGNAT: both endpoints dial out
/// to the volunteer over iroh, so neither needs a reachable
/// address. Returns `true` when a bind was started or a
/// session already exists. No candidate yet is not fatal:
/// the relay tick re-dials while the call is live as
/// candidate discovery learns volunteers.
pub fn dial_relay_for_call(state: &AppState, peer_id: &str) -> bool {
    dial_relay_for_call_excluding(state, peer_id, None, true)
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn dial_relay_for_call_excluding(
    state: &AppState,
    peer_id: &str,
    exclude: Option<iroh::EndpointId>,
    record: bool,
) -> bool {
    if !consent(state).use_help {
        // Call path previously recorded nothing at all:
        // a CGNAT call with relay help off / no volunteer
        // rang to timeout with no exact blocker anywhere.
        if record {
            record_refusal(state, peer_id, RelayRefusal::ConsentOff);
        }
        return false;
    }
    let Ok(target) = peer_id.parse::<iroh::EndpointId>() else {
        record_refusal(state, peer_id, RelayRefusal::InvalidPeer);
        return false;
    };
    // Already bound or binding to this peer: one media
    // session is enough, duplicates only burn volunteer
    // bandwidth.
    if state.relay_forward.lock().is_ok_and(|guard| {
        guard
            .sessions
            .values()
            .any(|session| session.purpose == RelayPurpose::CallMedia && session.remote == target)
    }) {
        return true;
    }
    let (known, ranked) = {
        let Ok(guard) = state.relay_forward.lock() else {
            return false;
        };
        let known = guard
            .candidates
            .values()
            .filter(|c| c.capability.relay != target)
            .count();
        let ranked = rank_relay_candidates(
            guard
                .candidates
                .values()
                .filter(|c| Some(c.capability.relay) != exclude)
                .cloned(),
            now_millis() / 1000,
            RelayFeatures {
                messaging: false,
                calls: true,
            },
            64 * 1024,
            Some(target),
            RELAY_PARALLEL_BINDS,
        );
        let now = now_millis();
        let warm: Vec<_> = ranked
            .iter()
            .filter(|candidate| {
                guard
                    .relay_cooldown_until
                    .get(&candidate.capability.relay.to_string())
                    .is_none_or(|until| *until <= now)
            })
            .cloned()
            .collect();
        (known, if warm.is_empty() { ranked } else { warm })
    };
    if ranked.is_empty() {
        if record {
            record_refusal(
                state,
                peer_id,
                RelayRefusal::CallNoCandidate { known, ranked: 0 },
            );
            if let Ok(mut guard) = state.relay_forward.lock() {
                guard
                    .last_relay_no_candidate
                    .insert(peer_id.to_string(), (now_millis(), known, 0));
            }
        } else {
            kick_relay_discovery(state);
        }
        return false;
    }
    let mut started = false;
    for candidate in ranked {
        let relay = candidate.capability.relay;
        let mut session_bytes = [0u8; 16];
        {
            use rand::TryRng;
            if rand::rngs::SysRng
                .try_fill_bytes(&mut session_bytes)
                .is_err()
            {
                continue;
            }
        }
        let session_id = RelaySessionId(session_bytes);
        let (presence_frame, bind_frame) = {
            let Ok(mut guard) = state.relay_forward.lock() else {
                return started;
            };
            let client = guard
                .clients
                .entry(relay.to_string())
                .or_insert_with(|| RelayClient::new(relay, RelayFeatures::all()));
            client.set_features(RelayFeatures::all());
            let presence = client.register_presence_frame();
            let bind = client.bind_frame_with_features(
                session_id,
                target,
                0,
                0,
                RelayFeatures {
                    messaging: false,
                    calls: true,
                },
            );
            guard.sessions.insert(
                hex_encode(&session_bytes),
                RelaySession {
                    relay,
                    remote: target,
                    we_initiated: true,
                    bound: false,
                    next_seq: 0,
                    queued_payloads: Vec::new(),
                    created_millis: now_millis(),
                    message_id: None,
                    outcome_recorded: true,
                    purpose: RelayPurpose::CallMedia,
                    peer_session: None,
                },
            );
            (presence, bind)
        };
        let _ = send_raw(state, candidate.addr.clone(), presence_frame);
        if send_raw(state, candidate.addr, bind_frame) {
            info!("call-media relay bind started via {relay} for {peer_id}");
            started = true;
        } else {
            // Bind never sent: drop the session so the
            // relay tick re-dials instead of seeing a
            // phantom binding session and standing down.
            drop_unstarted_session(state, &session_bytes);
            warn!("call-media relay bind via {relay} for {peer_id} refused at the node queue");
        }
    }
    started
}

/// Seal and send one encoded call-media packet over the
/// bound volunteer session to `peer_id`. Dropped (live
/// media, never queued) when no session is bound yet.
fn send_call_media(state: &AppState, peer_id: &str, packet: &aether_media::RelayMediaPacket) {
    let frame = {
        let Ok(mut guard) = state.relay_forward.lock() else {
            return;
        };
        let Some(session) = guard.sessions.values_mut().find(|session| {
            session.purpose == RelayPurpose::CallMedia
                && session.bound
                && session.remote.to_string() == peer_id
                && session.peer_session.is_some()
        }) else {
            return;
        };
        let relay = session.relay;
        let Some(peer_session) = session.peer_session.as_mut() else {
            return;
        };
        match peer_session.seal(
            RelayPayloadKind::Data,
            &encode_call_media(packet),
            Instant::now(),
        ) {
            Ok(datagram) => {
                guard.relay_datagrams_sent += 1;
                (relay, RelayFrame::Datagram(datagram).to_bytes())
            }
            Err(error) => {
                warn!("call-media relay seal failed: {error}");
                return;
            }
        }
    };
    // Live media is dropped, never queued, when the node
    // queue refuses it; only the sent counter must stay
    // honest about the refusal.
    if !send_raw(state, addr_for(state, frame.0), frame.1) {
        uncount_sent_datagrams(state, 1);
    }
}

/// Arm the volunteer call-relay path for one 1:1 call:
/// start the bind and tap the pipeline's encoded packets.
/// The tap stays silent while ICE connects (3 s grace,
/// direct is always preferred and volunteers are not
/// loaded for calls that never needed them), then carries
/// media until ICE connects. Always-relay calls use it
/// from the first packet — that is the privacy promise,
/// and a volunteer contact replaces the TURN server.
pub fn arm_call_relay(state: &std::sync::Arc<AppState>, peer_id: &str) {
    // Proactive arm: direct ICE may still win, so a refusal
    // here is not yet the call's blocker. The relay tick
    // re-dials (and records) while the call is ringing /
    // connecting with ICE unconnected.
    dial_relay_for_call_excluding(state, peer_id, None, false);
    let relay_only = crate::ice_config_from_settings(state).relay_only;
    let weak = std::sync::Arc::downgrade(state);
    let peer = peer_id.to_string();
    let armed_at = Instant::now();
    let tap: aether_media::MediaTap = std::sync::Arc::new(move |packet| {
        let Some(state) = weak.upgrade() else { return };
        if state
            .call_ice_connected
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        if !relay_only && armed_at.elapsed() < std::time::Duration::from_secs(3) {
            return;
        }
        // Never relay mic/camera before the call is answered:
        // WebRTC media cannot reach the peer pre-answer, and
        // the relay path must not become the one that does.
        let answered = state.call.lock().is_ok_and(|guard| {
            guard
                .as_ref()
                .is_some_and(|call| call.peer_id == peer && call.answered)
        });
        if !answered {
            return;
        }
        send_call_media(&state, &peer, &packet);
    });
    if let Ok(guard) = state.media_pipeline.lock()
        && let Some(pipeline) = guard.as_ref()
    {
        pipeline.set_media_tap(Some(tap));
    }
}

/// Frame-loop dispatch for relay frames. Returns `Some(changed)`
/// when the payload was a relay frame (handled here), `None`
/// when it is not one and the caller routes it elsewhere.
// slice2: purpose for a relay-carried inner frame.
fn inner_frame_purpose(payload: &[u8]) -> aether_p2p::ChannelPurpose {
    if payload.starts_with(crate::SEALED_MEDIA_MAGIC.as_slice()) {
        return aether_p2p::ChannelPurpose::BulkTransfer;
    }
    if crate::mesh_vpn_app::decode_vpn_frame(payload).is_some() {
        return aether_p2p::ChannelPurpose::Plugin;
    }
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(payload)
        && let Some(kind) = value.get("kind").and_then(|kind| kind.as_str())
        // Prekey-bundle kinds fall through to Messaging
        // below (pre-session bootstrap); only DAG sync
        // is SwarmSync.
        && kind == crate::group_dag_app::DAG_SYNC_KIND
    {
        return aether_p2p::ChannelPurpose::SwarmSync;
    }
    aether_p2p::ChannelPurpose::Messaging
}

pub async fn handle_relay_frame(
    state: &std::sync::Arc<AppState>,
    node: &Node,
    weak: &slint::Weak<crate::AppWindow>,
    frame: &IncomingFrame,
) -> Option<bool> {
    if !is_relay_frame(&frame.payload) {
        return None;
    }
    let from = frame.peer;
    let decoded = RelayFrame::from_bytes(&frame.payload).ok();
    // slice8: an incoming relay invite/bind means volunteers
    // are actively needed — refresh cache + prewarm presence.
    if matches!(
        decoded.as_ref(),
        Some(RelayFrame::Control(
            RelayControl::Invite { .. } | RelayControl::Bind { .. }
        ))
    ) {
        request_refresh(state, "incoming relay request");
    }
    match decoded {
        // Client-bound control: we are an endpoint of the session.
        Some(RelayFrame::Control(
            control @ (RelayControl::PresenceRegistered { .. }
            | RelayControl::Invite { .. }
            | RelayControl::Bound { .. }
            | RelayControl::Reject { .. }
            | RelayControl::Closed { .. }),
        )) => Some(handle_client_control(state, node, from, control).await),
        // Datagram for a session we are an endpoint of: open the
        // inner ratchet frame. Otherwise it is volunteer traffic.
        Some(RelayFrame::Datagram(datagram)) => {
            let session_hex = hex_encode(&datagram.session_id.0);
            let endpoint = {
                let Ok(guard) = state.relay_forward.lock() else {
                    return Some(false);
                };
                guard
                    .sessions
                    .get(&session_hex)
                    .filter(|session| {
                        session.bound
                            && session.relay == from
                            // The remote party is the responder iff
                            // we initiated; a datagram claiming our
                            // own direction is a reflection, never
                            // the remote party's frame.
                            && datagram.from_responder == session.we_initiated
                    })
                    .map(|session| (session.remote, session.purpose))
            };
            match endpoint {
                Some((remote, RelayPurpose::CallMedia)) => Some(handle_call_media_datagram(
                    state,
                    &session_hex,
                    remote,
                    &datagram,
                )),
                Some((remote, RelayPurpose::Messaging)) => {
                    // Route through the full incoming handler
                    // exactly like a direct frame: a sealed
                    // (`AESS01`) payload is call signalling /
                    // media, a bootstrap payload is a public
                    // identity / handshake / bundle frame, and
                    // a ratchet envelope (message, contact
                    // request) falls through to the ratchet
                    // path there. Routing only `AESS01` here
                    // and everything else straight to envelope
                    // parsing killed relayed bootstrap frames
                    // — the contact request could never cross
                    // a relay, so CGNAT pairs never connected.
                    // A nested relay frame is never legitimate
                    // inner payload; drop it instead of letting
                    // it re-enter relay dispatch as the remote.
                    // A non-accepted remote is capped at
                    // bootstrap size (see
                    // `BOOTSTRAP_MAX_PAYLOAD_BYTES`).
                    if is_relay_frame(&datagram.ciphertext)
                        || (!crate::peer_is_accepted_contact(state, &remote.to_string())
                            && datagram.ciphertext.len() > BOOTSTRAP_MAX_PAYLOAD_BYTES)
                    {
                        return Some(false);
                    }
                    Some(
                        Box::pin(crate::handle_incoming_frame(
                            state,
                            node,
                            // slice2: inner purpose classified
                            // locally by payload class (sealed
                            // bulk/signalling cannot be split
                            // without decrypting; Bulk is the
                            // cap-conservative label).
                            IncomingFrame::with_purpose(
                                remote,
                                datagram.ciphertext.clone(),
                                inner_frame_purpose(&datagram.ciphertext),
                            ),
                            weak,
                        ))
                        .await
                        .is_handled(),
                    )
                }
                None => Some(dispatch_volunteer(state, node, frame).await),
            }
        }
        // Volunteer-bound control (register/bind/accept/…) and
        // malformed relay frames: the router decides; default
        // consent forwards nothing.
        _ => Some(dispatch_volunteer(state, node, frame).await),
    }
}

/// Open one sealed call-media datagram and inject it into
/// the live call's pipeline. Gated on a live call with
/// exactly this peer: a bound session alone never plays
/// audio into a call that ended or never started.
fn handle_call_media_datagram(
    state: &std::sync::Arc<AppState>,
    session_hex: &str,
    remote: iroh::EndpointId,
    datagram: &SealedDatagram,
) -> bool {
    let opened = {
        let Ok(mut guard) = state.relay_forward.lock() else {
            return false;
        };
        let Some(session) = guard.sessions.get_mut(session_hex) else {
            return false;
        };
        let Some(peer_session) = session.peer_session.as_mut() else {
            return false;
        };
        match peer_session.open(datagram, Instant::now()) {
            Ok((RelayPayloadKind::Data, plain)) => plain,
            _ => return false,
        }
    };
    let Some((kind, sequence, timestamp, marker, payload)) = decode_call_media(&opened) else {
        return false;
    };
    let live = state.call.lock().is_ok_and(|guard| {
        guard.as_ref().is_some_and(|call| {
            call.peer_id == remote.to_string()
                && call.answered
                && matches!(
                    call.state,
                    crate::CallState::Ringing
                        | crate::CallState::Connecting
                        | crate::CallState::Connected
                )
        })
    });
    if !live {
        return false;
    }
    if let Ok(guard) = state.media_pipeline.lock()
        && let Some(pipeline) = guard.as_ref()
    {
        pipeline.inject_remote_media(kind, payload, sequence, timestamp, marker);
    }
    // First relayed media proves the path both ways are
    // being carried: mark the call connected (the poll
    // loop consumes this event flag exactly like ICE).
    state
        .call_relay_media_live
        .store(true, std::sync::atomic::Ordering::SeqCst);
    state
        .call_connected
        .store(true, std::sync::atomic::Ordering::SeqCst);
    true
}

async fn dispatch_volunteer(
    state: &std::sync::Arc<AppState>,
    node: &Node,
    frame: &IncomingFrame,
) -> bool {
    let dispatch = {
        let Ok(mut guard) = state.relay_forward.lock() else {
            return false;
        };
        guard
            .router
            .dispatch(frame.peer, &frame.payload, Instant::now())
    };
    if let Some(dispatch) = dispatch {
        for outbound in dispatch.outbound {
            let addr = addr_for(state, outbound.peer);
            let _ = node
                .send_to_with(
                    addr,
                    &outbound.frame,
                    aether_p2p::ChannelPurpose::Relay,
                    aether_p2p::DialIntent::Background,
                ) /* slice2 */
                .await;
        }
    }
    false
}

/// One bind refused/closed by its relay: remove the
/// session (only its own relay may do this), record the
/// exact typed refusal, cool the relay only when the
/// refusal indicts it, and re-drive stranded work.
fn handle_bind_refusal(
    state: &AppState,
    relay: iroh::EndpointId,
    control: &RelayControl,
    session_id: RelaySessionId,
    refusal: RelayRefusal,
) {
    let removed = {
        let Ok(mut guard) = state.relay_forward.lock() else {
            return;
        };
        let sender_owns_session = match guard.sessions.get(&hex_encode(&session_id.0)) {
            Some(session) => session.relay == relay,
            None => true,
        };
        if !sender_owns_session {
            return;
        }
        let removed = guard.sessions.remove(&hex_encode(&session_id.0));
        if let Some(client) = guard.clients.get_mut(&relay.to_string()) {
            client.on_control(control, Instant::now());
        }
        removed
    };
    let Some(session) = removed else {
        return;
    };
    if session.bound {
        // Close after Bound already recorded its success;
        // media/messaging re-drive is the call/flush loop's.
        return;
    }
    if session.we_initiated {
        if refusal_cools_relay(refusal)
            && let Ok(mut guard) = state.relay_forward.lock()
        {
            guard.relay_cooldown_until.insert(
                relay.to_string(),
                now_millis().saturating_add(RELAY_COOLDOWN_MILLIS),
            );
        }
        record_refusal(state, &session.remote.to_string(), refusal);
        redrive_after_refusal(state, &session);
    }
    record_relay_outcome(state, &session, HopOutcome::Failed);
}

/// Re-drive work stranded by a rejected/closed/timed-out
/// bind at once through other volunteers (excluding the
/// refusing relay), instead of dropping queued payloads
/// and waiting for the next flush/tick — with the refusing
/// relay cooled 2 min, that wait was the whole story for
/// `TargetOffline`. Parallel binds still carrying a copy
/// suppress the re-drive (first Bound wins). The original
/// refusal stays recorded; the re-drive does not overwrite
/// it with a secondary no-candidate.
fn redrive_after_refusal(state: &AppState, session: &RelaySession) {
    let peer_id = session.remote.to_string();
    let work = match session.purpose {
        RelayPurpose::CallMedia => 1,
        RelayPurpose::Messaging => session.queued_payloads.len(),
    };
    let other_carrier = state.relay_forward.lock().is_ok_and(|guard| {
        guard.sessions.values().any(|other| {
            other.remote == session.remote
                && other.purpose == session.purpose
                && (other.bound || other.we_initiated)
        })
    });
    if !redrive_due(session.we_initiated && !session.bound, other_carrier, work) {
        return;
    }
    match session.purpose {
        RelayPurpose::CallMedia => {
            let live = state.call.lock().is_ok_and(|guard| {
                guard.as_ref().is_some_and(|call| {
                    call.peer_id == peer_id
                        && matches!(
                            call.state,
                            crate::CallState::Ringing
                                | crate::CallState::Connecting
                                | crate::CallState::Connected
                        )
                })
            });
            if live {
                dial_relay_for_call_excluding(state, &peer_id, Some(session.relay), false);
            }
        }
        RelayPurpose::Messaging => {
            // Tag prefix from the shared bind tag
            // ("bootstrap:<peer>" / "call-signaling:<peer>");
            // a real message id re-drives as bootstrap-tagged
            // payloads — identical bytes, deduped on queue.
            let tag = session
                .message_id
                .as_deref()
                .and_then(|id| id.split_once(':').map(|(prefix, _)| prefix))
                .filter(|prefix| matches!(*prefix, "bootstrap" | "call-signaling"))
                .unwrap_or("bootstrap");
            for payload in &session.queued_payloads {
                send_payload_via_relay_excluding(
                    state,
                    &peer_id,
                    payload,
                    tag,
                    Some(session.relay),
                    false,
                );
            }
        }
    }
    // Presence/discovery refresh so the target can be
    // invited through the next volunteer (TargetOffline
    // means it was not registered at the refusing one).
    request_refresh(state, "relay refusal re-drive");
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn handle_client_control(
    state: &std::sync::Arc<AppState>,
    node: &Node,
    relay: iroh::EndpointId,
    control: RelayControl,
) -> bool {
    let consent = consent(state);
    match control {
        RelayControl::PresenceRegistered { .. } => {
            if let Ok(mut guard) = state.relay_forward.lock()
                && let Some(client) = guard.clients.get_mut(&relay.to_string())
            {
                client.on_control(&control, Instant::now());
            }
            false
        }
        RelayControl::Invite {
            session_id,
            initiator,
            granted_bytes_per_sec,
            granted_session_bytes,
            features,
        } => {
            // Accept only with use-help consent. Call-media
            // sessions still need an *accepted-contact*
            // initiator. A messaging session may also be
            // opened by a not-yet-accepted initiator for
            // bootstrap (identity / handshake / bundle /
            // contact request): the direct path already
            // accepts exactly those frames from a stranger,
            // and refusing them here made first contact
            // impossible whenever both phones sat behind
            // CGNAT/symmetric NAT — the requester could
            // never become accepted because the request
            // itself had no route. Bootstrap parity is
            // bounded instead of open: blocked initiators
            // never, one accepted invite per initiator per
            // 30 s, at most 4 concurrent non-accepted
            // sessions, and datagrams from a non-accepted
            // remote are size-capped and still pass every
            // inbound gate (only contact_* ratchet frames
            // act before acceptance; messages/media/calls
            // stay dropped).
            // The sender must also be a relay we registered
            // presence with (a client entry exists): a real relay
            // can only invite us for a presence registration it
            // holds, so an Invite from anyone else is forged —
            // `initiator` is merely claimed inside the frame and
            // accepting would let the forger pose as that contact
            // for the session. Zero session ids/caps are never
            // granted by a real relay either.
            let initiator_id = initiator.to_string();
            let known = crate::peer_is_accepted_contact(state, &initiator_id);
            if !consent.use_help
                || (features.calls && !known)
                || crate::is_blocked(state, &initiator_id)
                || session_id.0 == [0u8; 16]
                || granted_bytes_per_sec == 0
                || granted_session_bytes == 0
                || initiator == relay
                || initiator_id == state.local_peer_id
            {
                return false;
            }
            // Set when the spacing/cap checks pass; the stamp
            // itself lands only after the client/session
            // checks below also pass (see accept block).
            let mut stamp_bootstrap_invite = false;
            if !known {
                let now = now_millis();
                let Ok(guard) = state.relay_forward.lock() else {
                    return false;
                };
                // A retransmitted identical invite (same
                // session, still pending) is not a new
                // bootstrap attempt and must not trip the
                // throttle it already passed.
                let retransmit =
                    guard
                        .sessions
                        .get(&hex_encode(&session_id.0))
                        .is_some_and(|existing| {
                            existing.relay == relay
                                && existing.remote == initiator
                                && !existing.we_initiated
                                && !existing.bound
                        });
                if !retransmit {
                    if guard
                        .last_bootstrap_invite_millis
                        .get(&initiator_id)
                        .is_some_and(|at| now.saturating_sub(*at) < BOOTSTRAP_INVITE_SPACING_MILLIS)
                    {
                        return false;
                    }
                    let bootstrap_sessions = guard
                        .sessions
                        .values()
                        .filter(|session| {
                            !session.we_initiated
                                && !crate::peer_is_accepted_contact(
                                    state,
                                    &session.remote.to_string(),
                                )
                        })
                        .count();
                    if bootstrap_sessions >= MAX_BOOTSTRAP_SESSIONS {
                        return false;
                    }
                    // Do NOT stamp here: the client-entry and
                    // session-conflict checks below can still
                    // refuse this invite, and stamping first
                    // burned the initiator's 30 s window on a
                    // forged/unregistered-relay invite — the
                    // genuine invite right after was throttled.
                    stamp_bootstrap_invite = true;
                }
            }
            let accept = {
                let Ok(mut guard) = state.relay_forward.lock() else {
                    return false;
                };
                // No client entry = we never registered presence
                // with this sender, so it cannot be relaying an
                // invite to us.
                if !guard.clients.contains_key(&relay.to_string()) {
                    return false;
                }
                // Never overwrite an existing session: a forged or
                // replayed Invite reusing a live session id would
                // drop its queued payloads and rebind the remote
                // party. Only an identical still-pending invite
                // may re-accept (relay retransmit).
                if let Some(existing) = guard.sessions.get(&hex_encode(&session_id.0))
                    && (existing.relay != relay
                        || existing.remote != initiator
                        || existing.we_initiated
                        || existing.bound)
                {
                    return false;
                }
                if stamp_bootstrap_invite {
                    // All refusal checks passed: stamp now.
                    // Re-check spacing under this lock so two
                    // concurrent invites that both passed the
                    // first check cannot both accept.
                    let now = now_millis();
                    if guard
                        .last_bootstrap_invite_millis
                        .get(&initiator_id)
                        .is_some_and(|at| now.saturating_sub(*at) < BOOTSTRAP_INVITE_SPACING_MILLIS)
                    {
                        return false;
                    }
                    guard
                        .last_bootstrap_invite_millis
                        .retain(|_, at| now.saturating_sub(*at) < 3_600_000);
                    guard
                        .last_bootstrap_invite_millis
                        .insert(initiator_id.clone(), now);
                }
                guard
                    .sessions
                    .entry(hex_encode(&session_id.0))
                    .or_insert_with(|| RelaySession {
                        relay,
                        remote: initiator,
                        we_initiated: false,
                        bound: false,
                        next_seq: 0,
                        queued_payloads: Vec::new(),
                        created_millis: now_millis(),
                        message_id: None,
                        outcome_recorded: false,
                        purpose: if features.calls {
                            RelayPurpose::CallMedia
                        } else {
                            RelayPurpose::Messaging
                        },
                        peer_session: None,
                    });
                // accept_frame_for (not the static accept_frame)
                // records the pending session on the client, so
                // the relay's Bound is recognised as ours by
                // on_control instead of ignored as a forgery.
                guard
                    .clients
                    .get_mut(&relay.to_string())
                    .map(|client| client.accept_frame_for(session_id))
            };
            if let Some(accept) = accept {
                let _ = node
                    .send_to_with(
                        addr_for(state, relay),
                        &accept,
                        aether_p2p::ChannelPurpose::Relay,
                        aether_p2p::DialIntent::Background,
                    ) /* slice2 */
                    .await;
            }
            false
        }
        RelayControl::Bound {
            session_id,
            granted_bytes_per_sec,
            granted_session_bytes,
            ttl_secs,
        } => {
            // A real relay never grants zero caps/TTL.
            if granted_bytes_per_sec == 0 || granted_session_bytes == 0 || ttl_secs == 0 {
                return false;
            }
            let (queued, bound_outcome): (Vec<Vec<u8>>, BoundOutcome) = {
                let Ok(mut guard) = state.relay_forward.lock() else {
                    return false;
                };
                // Sender check before any state change: only the
                // relay this session was bound/accepted through
                // may declare it Bound. Anyone else naming the
                // session id must not mark the route live, flush
                // queued payloads to themselves, or consume the
                // client's pending-session expectation.
                if guard
                    .sessions
                    .get(&hex_encode(&session_id.0))
                    .is_none_or(|session| session.relay != relay)
                {
                    return false;
                }
                if let Some(client) = guard.clients.get_mut(&relay.to_string()) {
                    client.on_control(&control, Instant::now());
                }
                let (queued, bound_outcome, winner_message, call_winner) =
                    match guard.sessions.get_mut(&hex_encode(&session_id.0)) {
                        Some(session) => {
                            // First Bound on a bind we initiated is the
                            // relay route succeeding; duplicates and
                            // accepted invites teach the planner nothing.
                            let outcome =
                                (session.we_initiated && !session.outcome_recorded).then(|| {
                                    (
                                        session.remote.to_string(),
                                        session.created_millis,
                                        session.message_id.clone(),
                                    )
                                });
                            session.outcome_recorded = true;
                            session.bound = true;
                            let queued = std::mem::take(&mut session.queued_payloads);
                            let winner_message = session.message_id.clone();
                            let call_winner = (session.purpose == RelayPurpose::CallMedia)
                                .then_some(session.remote);
                            (queued, outcome, winner_message, call_winner)
                        }
                        None => (Vec::new(), None, None, None),
                    };
                // First Bound wins: cancel the parallel loser binds
                // for this message so their queued copies never
                // double-send and volunteers' session slots free up.
                if let Some(message_id) = &winner_message {
                    let winner = hex_encode(&session_id.0);
                    guard.sessions.retain(|hex, other| {
                        hex == &winner
                            || !(other.we_initiated
                                && !other.bound
                                && other.message_id.as_deref() == Some(message_id.as_str()))
                    });
                }
                // Same first-Bound-wins for call media: cancel
                // parallel loser binds to this peer so media
                // never duplicates across volunteers.
                if let Some(remote) = call_winner {
                    let winner = hex_encode(&session_id.0);
                    guard.sessions.retain(|hex, other| {
                        hex == &winner
                            || !(other.purpose == RelayPurpose::CallMedia
                                && other.we_initiated
                                && !other.bound
                                && other.remote == remote)
                    });
                }
                (queued, bound_outcome)
            };
            // Call-media session: derive E2E sealing keys now
            // that granted caps/TTL are known (outside the
            // relay lock — derivation reads the session store).
            {
                let call_session = state.relay_forward.lock().ok().and_then(|guard| {
                    guard
                        .sessions
                        .get(&hex_encode(&session_id.0))
                        .filter(|session| {
                            session.purpose == RelayPurpose::CallMedia
                                && session.bound
                                && session.peer_session.is_none()
                        })
                        .map(|session| (session.remote, session.we_initiated))
                });
                if let Some((remote, we_initiated)) = call_session
                    && let Some(peer_session) = call_peer_session(
                        state,
                        remote,
                        we_initiated,
                        session_id,
                        granted_session_bytes,
                        ttl_secs,
                    )
                    && let Ok(mut guard) = state.relay_forward.lock()
                    && let Some(session) = guard.sessions.get_mut(&hex_encode(&session_id.0))
                {
                    session.peer_session = Some(peer_session);
                    info!("call-media relay session bound via {relay} for {remote}");
                }
            }
            session_blocker_app::clear_relay(&{
                // Bound proves a relay route to the remote.
                state
                    .relay_forward
                    .lock()
                    .ok()
                    .and_then(|guard| {
                        guard
                            .sessions
                            .get(&hex_encode(&session_id.0))
                            .map(|session| session.remote.to_string())
                    })
                    .unwrap_or_default()
            });
            if let Some((remote, created_millis, message_id)) = bound_outcome {
                delivery_planner_app::record_route_outcome(
                    state,
                    &remote,
                    RouteKind::Relay,
                    true,
                    elapsed_millis(created_millis, now_millis()),
                );
                // Hop record: relay bound (not delivery).
                if let Some(message_id) = &message_id {
                    route_hops_app::record(
                        state,
                        message_id,
                        RouteKind::Relay,
                        HopOutcome::RelayBound,
                        Some(&remote),
                        Some(elapsed_millis(created_millis, now_millis())),
                    );
                }
            }
            for payload in queued {
                let datagram = {
                    let Ok(mut guard) = state.relay_forward.lock() else {
                        break;
                    };
                    let Some(session) = guard
                        .sessions
                        .get_mut(&hex_encode(&session_id.0))
                        .filter(|session| session.relay == relay && session.bound)
                    else {
                        break;
                    };
                    let datagram = SealedDatagram {
                        session_id,
                        seq: session.next_seq,
                        from_responder: !session.we_initiated,
                        ciphertext: payload,
                    };
                    session.next_seq += 1;
                    datagram
                };
                if let Ok(mut guard) = state.relay_forward.lock() {
                    guard.relay_datagrams_sent += 1;
                }
                let frame = RelayFrame::Datagram(datagram).to_bytes();
                let _ = node
                    .send_to_with(
                        addr_for(state, relay),
                        &frame,
                        aether_p2p::ChannelPurpose::Relay,
                        aether_p2p::DialIntent::Background,
                    ) /* slice2 */
                    .await;
            }
            false
        }
        RelayControl::Reject { session_id, reason } => {
            handle_bind_refusal(
                state,
                relay,
                &control,
                session_id,
                RelayRefusal::Rejected(reason),
            );
            false
        }
        RelayControl::Closed { session_id, reason } => {
            handle_bind_refusal(
                state,
                relay,
                &control,
                session_id,
                RelayRefusal::Closed(reason),
            );
            false
        }
        _ => false,
    }
}

/// Node-task housekeeping, throttled: publish/refresh or clear
/// the DHT relay capability with volunteer consent (preserving
/// the push segment), refresh presence with known candidates,
/// drop stale live sessions and re-run
/// encounters with currently reachable LAN peers.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub async fn tick(state: &std::sync::Arc<AppState>, node: &Node) {
    let now = now_millis();
    let consent_now = consent(state);
    let tier = volunteer_tier(state, consent_now);
    let volunteering = tier != VolunteerTier::Off;
    let (publish_due, candidates, timed_out_binds) = {
        let Ok(mut guard) = state.relay_forward.lock() else {
            return;
        };
        if now.saturating_sub(guard.last_tick_millis) < TICK_INTERVAL_MILLIS {
            return;
        }
        guard.last_tick_millis = now;
        // Initiated binds still unbound past the timeout are
        // relay-route failures; bound/accepted sessions keep
        // the existing 30-minute idle drop.
        let timed_out_binds: Vec<RelaySession> = guard
            .sessions
            .extract_if(|_, session| {
                session.we_initiated
                    && !session.bound
                    && now.saturating_sub(session.created_millis) >= RELAY_BIND_TIMEOUT_MILLIS
            })
            .map(|(_, session)| session)
            .collect();
        guard.sessions.retain(|_, session| {
            // Bound call-media sessions live as long as the
            // call (volunteer TTL is the real bound); other
            // sessions keep the 30-minute idle drop.
            let limit = if session.bound && session.purpose == RelayPurpose::CallMedia {
                12 * 60 * 60 * 1000
            } else {
                30 * 60 * 1000
            };
            now.saturating_sub(session.created_millis) < limit
        });
        // slice8: republish when real load moved materially.
        let load_now = guard.router.load_percent();
        let publish_due = guard.applied_tier != tier
            || load_now.abs_diff(guard.last_advertised_load) >= 25
            || now.saturating_sub(guard.last_publish_millis) >= PUBLISH_INTERVAL_MILLIS;
        if publish_due {
            guard.last_advertised_load = load_now;
        }
        if publish_due {
            guard.last_publish_millis = now;
        }
        (
            publish_due,
            guard.candidates.values().cloned().collect::<Vec<_>>(),
            timed_out_binds,
        )
    };
    if !timed_out_binds.is_empty()
        && let Ok(mut guard) = state.relay_forward.lock()
    {
        for session in &timed_out_binds {
            guard.relay_cooldown_until.insert(
                session.relay.to_string(),
                now.saturating_add(RELAY_COOLDOWN_MILLIS),
            );
        }
    }
    for session in &timed_out_binds {
        record_relay_outcome(state, session, HopOutcome::TimedOut);
        // Exact blocker + immediate re-drive through other
        // volunteers: queued payloads used to die with the
        // timed-out bind and wait for the next flush cycle
        // (or forever, for bootstrap/call-signalling tags).
        record_refusal(
            state,
            &session.remote.to_string(),
            RelayRefusal::BindTimeout,
        );
        redrive_after_refusal(state, session);
    }
    // slice8 R2: feed ranked volunteer addrs to node dial
    // plan (Relay stage/counts real) + trust recheck.
    {
        let ranked = rank_relay_candidates(
            candidates.clone(),
            now / 1000,
            RelayFeatures {
                messaging: true,
                calls: false,
            },
            1,
            None,
            16,
        );
        let addrs: Vec<std::net::SocketAddr> = ranked
            .iter()
            .flat_map(|c| c.addr.ip_addrs().copied().collect::<Vec<_>>())
            .collect();
        node.set_relay_candidate_addrs(&addrs);
        if let Ok(mut guard) = state.relay_forward.lock() {
            for candidate in guard.candidates.values_mut() {
                candidate.trusted_contact =
                    crate::peer_is_accepted_contact(state, &candidate.capability.relay.to_string());
            }
        }
    }
    if publish_due {
        // Re-apply consent (contacts may have changed) and
        // publish or clear the capability segment.
        for (peer, frame) in apply_consent(state) {
            let _ = node
                .send_to_with(
                    addr_for(state, peer),
                    &frame,
                    aether_p2p::ChannelPurpose::Relay,
                    aether_p2p::DialIntent::Background,
                ) /* slice2 */
                .await;
        }
        // slice1: live hidden recheck at publish time (the
        // tier above may predate a flip to Nobody).
        let capability = capability_for_publish(
            crate::contact_presence::hidden_presence(state),
            own_capability(state, tier, now),
        );
        node.publish_dht_user_data(state.push.our_endpoint().as_ref(), capability.as_ref());
    }
    // Public relay swarm (mainline DHT BEP 5): volunteers
    // announce under the rotating swarm infohash and answer
    // signed discovery probes; peers who use help look the
    // swarm up and probe candidates, so volunteers are found
    // worldwide without already knowing one. Announce/lookup
    // queries run on background tasks — the node loop never
    // waits on DHT round-trips.
    if state.dht_enabled() {
        if volunteering {
            let responder = {
                let existing = state
                    .relay_forward
                    .lock()
                    .ok()
                    .and_then(|guard| guard.discovery.clone());
                if let Some(responder) = existing {
                    Some(responder)
                } else {
                    let secret = crate::rendezvous_app::endpoint_secret(&state.store_key);
                    match RelayDiscoveryResponder::start(&secret).await {
                        Ok(responder) => {
                            if let Ok(mut guard) = state.relay_forward.lock() {
                                guard.discovery = Some(Arc::clone(&responder));
                            }
                            Some(responder)
                        }
                        Err(e) => {
                            warn!("relay discovery responder failed to start: {e}");
                            None
                        }
                    }
                }
            };
            if let Some(responder) = responder {
                let mut dial_addrs: Vec<std::net::SocketAddr> = node.reflexive_addrs();
                for addr in node.addr().ip_addrs() {
                    if !dial_addrs.contains(addr) {
                        dial_addrs.push(*addr);
                    }
                }
                // slice8 R2: aux mappings are not status-only:
                // public mapped addrs (DHT/relay-discovery/
                // media) join the advert dial set.
                for mapping in node.port_mappings() {
                    if mapping.external_class().is_publishable()
                        && !dial_addrs.contains(&mapping.external)
                    {
                        dial_addrs.push(mapping.external);
                    }
                }
                // slice8 V4: recheck hidden at advert time
                // (flip may land between tier compute and here).
                // slice1: stop the responder outright, not just
                // advert-off — a flip during the start await
                // above must not leave a live discovery socket
                // running until the next tick.
                if crate::contact_presence::hidden_presence(state) {
                    responder.stop();
                    if let Ok(mut guard) = state.relay_forward.lock() {
                        guard.discovery = None;
                    }
                } else if let Some(capability) = own_capability(state, tier, now) {
                    responder.set_advert(Some(RelayAdvert {
                        capability,
                        dial_addrs,
                    }));
                }
                let announce_due = state.relay_forward.lock().is_ok_and(|guard| {
                    guard.last_swarm_announce_millis == 0
                        || now.saturating_sub(guard.last_swarm_announce_millis)
                            >= PUBLISH_INTERVAL_MILLIS
                });
                if announce_due && let Some(dht) = crate::rendezvous_app::dht_client(state) {
                    if let Ok(mut guard) = state.relay_forward.lock() {
                        guard.last_swarm_announce_millis = now;
                    }
                    let port = responder.announce_port();
                    let state = Arc::clone(state);
                    tokio::spawn(async move {
                        // slice8 V4: recheck inside the spawn —
                        // a hidden flip after scheduling must not
                        // announce on the public swarm.
                        if crate::contact_presence::hidden_presence(&state)
                            || !volunteer_active(&state, consent(&state))
                        {
                            info!("relay swarm announce skipped (hidden/no longer volunteering)");
                            return;
                        }
                        match announce_volunteer(&dht, port, now).await {
                            Ok(()) => {
                                info!("announced on public DHT relay swarm (port {port})");
                            }
                            Err(e) => warn!("relay swarm announce failed: {e}"),
                        }
                    });
                }
            }
        } else if let Ok(mut guard) = state.relay_forward.lock()
            && let Some(responder) = guard.discovery.take()
        {
            // slice8: stop task+sockets, not just advert off
            // (the socket/task leaked for the process life).
            responder.stop();
        }
        if consent_now.use_help {
            let lookup_due = state.relay_forward.lock().is_ok_and(|mut guard| {
                // slice8: explicit refresh (DHT-ready/network/
                // incoming) bypasses the 15s cadence once.
                let due = !guard.swarm_lookup_in_flight
                    && (guard.refresh_requested
                        || guard.last_swarm_lookup_millis == 0
                        || now.saturating_sub(guard.last_swarm_lookup_millis) >= 15_000);
                if due {
                    guard.refresh_requested = false;
                    guard.swarm_lookup_in_flight = true;
                    guard.last_swarm_lookup_millis = now;
                }
                due
            });
            if lookup_due {
                if let Some(dht) = crate::rendezvous_app::dht_client(state) {
                    let state = Arc::clone(state);
                    tokio::spawn(async move {
                        let found =
                            discover_volunteers(&dht, now, std::time::Duration::from_secs(3)).await;
                        if !found.is_empty() {
                            info!(
                                "public DHT relay swarm: {} verified volunteer(s)",
                                found.len()
                            );
                        }
                        for mut candidate in found {
                            let peer_id = candidate.capability.relay.to_string();
                            candidate.trusted_contact =
                                crate::peer_is_accepted_contact(&state, &peer_id);
                            if let Ok(mut guard) = state.relay_forward.lock() {
                                guard.helpers.record(
                                    HelperSighting {
                                        peer_id: peer_id.clone(),
                                        carry: false,
                                        relay: true,
                                        flags_known: true,
                                        is_contact: candidate.trusted_contact,
                                        last_seen_millis: now_millis(),
                                    },
                                    now_millis(),
                                );
                                guard.persist(&state.store);
                            }
                            // Presence at once, not next tick:
                            // the initiator may bind through
                            // this volunteer within seconds.
                            register_presence_now(&state, &candidate);
                            note_candidate_signed(&state, candidate, "signed-swarm"); // slice8 R2
                        }
                        if let Ok(mut guard) = state.relay_forward.lock() {
                            guard.swarm_lookup_in_flight = false;
                        }
                    });
                } else if let Ok(mut guard) = state.relay_forward.lock() {
                    guard.swarm_lookup_in_flight = false;
                }
            }
        }
    }
    // slice8: DHT off stops the discovery responder too.
    if !state.dht_enabled()
        && let Ok(mut guard) = state.relay_forward.lock()
        && let Some(responder) = guard.discovery.take()
    {
        responder.stop();
    }
    // Candidate discovery: one accepted contact per tick is
    // DHT-looked-up for a relay capability when we have no
    // fresh candidate for them. Without this, volunteers were
    // only learned from LAN encounters or an explicit dial-by-id
    // lookup, so the CGNAT relay mesh never formed. Bounded:
    // a single short lookup per 30 s tick, round-robin by
    // last-lookup time, only while we use peer help.
    if consent_now.use_help {
        let stale_before = now / 1000 + 600;
        // Contact/acceptance reads happen before taking the
        // relay lock (never hold it across store/session locks).
        let accepted: Vec<String> = state
            .store
            .list_contacts()
            .unwrap_or_default()
            .into_iter()
            .filter(|contact| !contact.blocked)
            .filter(|contact| contact.peer_id != state.local_peer_id)
            .filter(|contact| crate::peer_is_accepted_contact(state, &contact.peer_id))
            .map(|contact| contact.peer_id.clone())
            .collect();
        let next_lookup = state.relay_forward.lock().ok().and_then(|guard| {
            accepted
                .into_iter()
                .filter(|peer_id| {
                    guard.candidates.get(peer_id).is_none_or(|candidate| {
                        candidate.capability.valid_until_unix < stale_before
                    })
                })
                .min_by_key(|peer_id| {
                    guard
                        .last_candidate_lookup_millis
                        .get(peer_id)
                        .copied()
                        .unwrap_or(0)
                })
        });
        if let Some(peer_id) = next_lookup
            && let Ok(peer) = peer_id.parse::<iroh::EndpointId>()
        {
            if let Ok(mut guard) = state.relay_forward.lock() {
                guard
                    .last_candidate_lookup_millis
                    .insert(peer_id.clone(), now);
            }
            if let Some((addr, _push, capability, _authored)) = node
                .find_peer_relay_info_with_timeout(peer, std::time::Duration::from_millis(1_200))
                .await
            {
                state.remember_peer_addr(&peer_id, &addr);
                if let Some(capability) = capability {
                    note_candidate_signed(
                        state,
                        RelayCandidate {
                            capability,
                            addr,
                            trusted_contact: true,
                            rtt_ms: None,
                        },
                        "signed-dht", // slice8 R2
                    );
                }
            }
        }
    }
    // Presence refresh with ranked candidates so targets can be
    // invited through them when a peer binds to us. Breadth
    // matters: the initiator binds through its own top-3, so
    // the target must already hold presence with that same
    // volunteer; registering with the top 32 (one small frame
    // each, refreshed at presence half-life) makes the two
    // sides' sets overlap even when their rankings differ.
    // slice8 V4: background presence refresh gated hidden.
    if background_presence_allowed(
        crate::contact_presence::hidden_presence(state),
        consent_now.use_help,
    ) {
        let ranked = rank_relay_candidates(
            candidates,
            now / 1000,
            RelayFeatures {
                messaging: true,
                calls: false,
            },
            1,
            None,
            32,
        );
        for candidate in ranked {
            let frame = {
                let Ok(mut guard) = state.relay_forward.lock() else {
                    break;
                };
                let relay = candidate.capability.relay;
                let client = guard
                    .clients
                    .entry(relay.to_string())
                    .or_insert_with(|| RelayClient::new(relay, RelayFeatures::all()));
                client
                    .presence_refresh_due(Instant::now())
                    .then(|| client.register_presence_frame())
            };
            if let Some(frame) = frame {
                let _ = node
                    .send_to_with(
                        candidate.addr,
                        &frame,
                        aether_p2p::ChannelPurpose::Relay,
                        aether_p2p::DialIntent::Background,
                    ) /* slice2 */
                    .await;
            }
        }
        // Live call with no relay session yet (no candidate
        // was known at dial time, or every bind was refused):
        // re-dial as discovery learns volunteers, while ICE
        // has not connected. This is what makes the relay
        // path arrive mid-ring instead of never.
        let live_call_peer = state.call.lock().ok().and_then(|guard| {
            guard.as_ref().and_then(|call| {
                matches!(
                    call.state,
                    crate::CallState::Ringing | crate::CallState::Connecting
                )
                .then(|| call.peer_id.clone())
            })
        });
        if let Some(peer_id) = live_call_peer
            && !state
                .call_ice_connected
                .load(std::sync::atomic::Ordering::SeqCst)
            && !call_relay_bound(state, &peer_id)
        {
            dial_relay_for_call(state, &peer_id);
        }
    }
}

/// Peer-relay snapshot: live relay facts plus recorded
/// relay-volunteer sightings. Read-only.
#[must_use]
pub fn relay_snapshot(state: &AppState) -> (RelayMapFacts, HelperBook) {
    state.relay_forward.lock().map_or_default(|guard| {
        let (candidates, bound) = guard.status_counts();
        (
            RelayMapFacts {
                candidates,
                bound_sessions: bound,
            },
            guard.helpers.clone(),
        )
    })
}

/// Settings status line (EN/BN): online relay only.
#[must_use]
pub fn status_text(state: &AppState) -> (String, String) {
    let (candidates, bound) = state
        .relay_forward
        .lock()
        .map_or_default(|guard| guard.status_counts());
    // Own tier too: "0 volunteers known" while we ourselves
    // are paused by battery policy is a different problem
    // from an empty swarm, and the screenshot should say so.
    // slice8: name the hidden-presence pause honestly.
    let hidden = crate::contact_presence::hidden_presence(state);
    let (tier_en, tier_bangla) = if hidden && consent(state).volunteer {
        (
            "volunteering paused (hidden presence)",
            "স্বেচ্ছাসেবা বিরত (লুকানো উপস্থিতি)",
        )
    } else {
        match volunteer_tier(state, consent(state)) {
            VolunteerTier::Full => ("volunteering (full)", "স্বেচ্ছাসেবী (পূর্ণ)"),
            VolunteerTier::Signalling => ("volunteering (signalling)", "স্বেচ্ছাসেবী (signalling)"),
            VolunteerTier::Off => ("not volunteering", "স্বেচ্ছাসেবী নয়"),
        }
    };
    (
        format!(
            "Public DHT relay swarm · {candidates} volunteer(s) known · {bound} live relay session(s) bound · {tier_en}"
        ),
        format!(
            "পাবলিক DHT রিলে swarm · {candidates}জন স্বেচ্ছাসেবী জানা · {bound}টি লাইভ রিলে সেশন যুক্ত · {tier_bangla}"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_encounter_round_trips_and_legacy_custody_is_rejected() {
        let frame = RelayEncounterFrame::new(true);
        assert_eq!(
            RelayEncounterFrame::from_bytes(&frame.to_bytes()),
            Some(frame)
        );
        let reply = RelayEncounterFrame::reply(false);
        assert_eq!(
            RelayEncounterFrame::from_bytes(&reply.to_bytes()),
            Some(reply)
        );
        // Older builds omit `reply`: parses as a plain encounter.
        let legacy = RelayEncounterFrame::from_bytes(
            br#"{"kind":"aether-relay-encounter-v1","relay_volunteer":true}"#,
        )
        .unwrap();
        assert!(legacy.relay_volunteer && !legacy.reply);
        assert!(
            RelayEncounterFrame::from_bytes(
                br#"{"kind":"aether-store-forward-v1","action":"deposit"}"#
            )
            .is_none()
        );
        assert!(RelayEncounterFrame::from_bytes(b"not json").is_none());
    }

    #[test]
    fn relay_payload_outcome_queued_is_not_delivered() {
        // Bootstrap contract: only a bound-session send
        // counts as delivered, so a queued/bind-started
        // frame cannot suppress the deposit fallback.
        assert!(RelayPayloadOutcome::DeliveredBound.delivered());
        assert!(!RelayPayloadOutcome::Queued.delivered());
        assert!(!RelayPayloadOutcome::Refused.delivered());
        // Signalling contract unchanged: queued counts.
        assert!(RelayPayloadOutcome::DeliveredBound.queued_or_delivered());
        assert!(RelayPayloadOutcome::Queued.queued_or_delivered());
        assert!(!RelayPayloadOutcome::Refused.queued_or_delivered());
    }

    #[test]
    fn bound_send_refused_by_node_queue_is_not_delivered() {
        // Queue accepted the bound-session frame: delivered,
        // with or without a queued copy elsewhere.
        assert_eq!(
            bound_send_outcome(true, false),
            RelayPayloadOutcome::DeliveredBound
        );
        assert_eq!(
            bound_send_outcome(true, true),
            RelayPayloadOutcome::DeliveredBound
        );
        // Queue refused it but an in-flight bind holds a
        // copy: queued, not delivered, so the bootstrap
        // deposit fallback still fires.
        let queued = bound_send_outcome(false, true);
        assert_eq!(queued, RelayPayloadOutcome::Queued);
        assert!(!queued.delivered());
        assert!(queued.queued_or_delivered());
        // Queue refused it and nothing retained a copy:
        // refused, so every fallback fires.
        let refused = bound_send_outcome(false, false);
        assert_eq!(refused, RelayPayloadOutcome::Refused);
        assert!(!refused.delivered());
        assert!(!refused.queued_or_delivered());
    }

    #[test]
    fn done_check_only_definite_failure_downgrades() {
        use tokio::sync::oneshot::error::TryRecvError;
        // Confirmed sent and still-dialling both keep the
        // queue-accepted verdict.
        assert!(!done_definitely_failed(&Ok(true)));
        assert!(!done_definitely_failed(&Err(TryRecvError::Empty)));
        // Node reported failure, or dropped the sender
        // without reporting: the frame will not be sent.
        assert!(done_definitely_failed(&Ok(false)));
        assert!(done_definitely_failed(&Err(TryRecvError::Closed)));
    }

    #[test]
    fn call_media_frame_round_trips_and_rejects_garbage() {
        let packet = aether_media::RelayMediaPacket {
            kind: "video",
            sequence: 513,
            timestamp: 90_000,
            marker: true,
            payload: vec![1, 2, 3, 4],
        };
        let (kind, sequence, timestamp, marker, payload) =
            decode_call_media(&encode_call_media(&packet)).unwrap();
        assert_eq!(
            (kind, sequence, timestamp, marker, payload),
            ("video", 513, 90_000, true, vec![1, 2, 3, 4])
        );
        assert!(decode_call_media(b"AECM1").is_none());
        assert!(decode_call_media(b"XXXXX\x01\0\0\0\0\0\0\0").is_none());
        let mut bad_marker = encode_call_media(&packet);
        bad_marker[12] = 7;
        assert!(decode_call_media(&bad_marker).is_none());
    }

    #[test]
    fn elapsed_millis_is_saturating_and_at_least_one() {
        assert_eq!(elapsed_millis(1_000, 2_500), 1_500);
        assert_eq!(elapsed_millis(1_000, 1_000), 1);
        assert_eq!(elapsed_millis(2_000, 1_000), 1);
    }

    #[test]
    fn signalling_tier_policy_is_capped_and_valid() {
        let policy = VolunteerTier::Signalling.policy();
        assert!(policy.validate().is_ok());
        // Metered-safe bounds: no bulk/call-media pipe.
        assert!(policy.global_bytes_per_sec <= 256 * 1024);
        assert!(policy.max_session_bytes <= 16 * 1024 * 1024);
        assert!(!VolunteerTier::Signalling.features().calls);
        assert!(VolunteerTier::Signalling.features().messaging);
        assert!(VolunteerTier::Full.features().calls);
        assert!(VolunteerTier::Full.policy().validate().is_ok());
    }

    #[test]
    fn consent_defaults_off() {
        assert_eq!(
            RelayForwardConsent::default(),
            RelayForwardConsent {
                volunteer: false,
                use_help: false
            }
        );
    }

    // slice8 tests
    #[test]
    fn volunteer_cache_round_trips_and_prunes_expired() {
        let relay = iroh::SecretKey::generate().public();
        let capability = RelayCapability::new(
            relay,
            RelayFeatures {
                messaging: true,
                calls: true,
            },
            64 * 1024,
            16 * 1024 * 1024,
            42,
            2_000_000_000,
        )
        .unwrap();
        let candidate = RelayCandidate {
            capability,
            addr: iroh::EndpointAddr::new(relay)
                .with_ip_addr("93.184.216.9:42420".parse().unwrap()),
            trusted_contact: true,
            rtt_ms: None,
        };
        let entry = VolunteerCacheEntry::from_candidate(&candidate, 1_000);
        let back = entry.to_candidate(1_900_000_000).unwrap();
        assert_eq!(back.capability.load_percent, 42);
        assert!(back.trusted_contact);
        // Expired advertisement never resurrects from cache.
        assert!(entry.to_candidate(2_000_000_001).is_none());
        assert_eq!(prune_volunteer_cache(vec![entry], 2_000_000_001).len(), 0);
    }

    // slice8 quality-evidence-4 test
    #[test]
    fn hidden_presence_gates_volunteer_advert() {
        // Hidden + volunteer + battery allows: no advert tier.
        assert_eq!(
            volunteer_tier_for(
                RelayForwardConsent {
                    volunteer: true,
                    use_help: true
                },
                true,
                true,
                true
            ),
            VolunteerTier::Off
        );
        assert_eq!(
            volunteer_tier_for(
                RelayForwardConsent {
                    volunteer: true,
                    use_help: true
                },
                false,
                true,
                true
            ),
            VolunteerTier::Off
        );
        // Visible + volunteer: advert tier resumes.
        assert_eq!(
            volunteer_tier_for(
                RelayForwardConsent {
                    volunteer: true,
                    use_help: true
                },
                true,
                true,
                false
            ),
            VolunteerTier::Full
        );
        assert_eq!(
            volunteer_tier_for(
                RelayForwardConsent {
                    volunteer: true,
                    use_help: true
                },
                false,
                true,
                false
            ),
            VolunteerTier::Signalling
        );
        // Consent off stays off either way.
        assert_eq!(
            volunteer_tier_for(
                RelayForwardConsent {
                    volunteer: false,
                    use_help: true
                },
                true,
                true,
                false
            ),
            VolunteerTier::Off
        );
    }

    #[test]
    fn slice1_hidden_flip_drops_capability_at_publish_time() {
        // slice1: tier is computed at tick start and the
        // publish block awaits close-frame sends first, so a
        // flip to Hidden mid-tick must still clear the DHT
        // capability segment instead of retaining a stale
        // volunteer advert in endpoint user data.
        let relay = iroh::SecretKey::generate().public();
        let capability = RelayCapability::new(
            relay,
            RelayFeatures {
                messaging: true,
                calls: true,
            },
            64 * 1024,
            16 * 1024 * 1024,
            0,
            2_000_000_000,
        )
        .unwrap();
        assert!(capability_for_publish(true, Some(capability)).is_none());
        assert!(capability_for_publish(false, Some(capability)).is_some());
        assert!(capability_for_publish(false, None).is_none());
    }

    #[test]
    fn typed_refusals_map_to_exact_blockers_and_redrive_rules() {
        use crate::session_blocker_app::SessionBlocker;
        assert_eq!(
            RelayRefusal::ConsentOff.blocker(),
            Some(SessionBlocker::RelayConsentOff)
        );
        assert_eq!(
            RelayRefusal::PayloadTooLarge.blocker(),
            Some(SessionBlocker::RelayPayloadTooLarge)
        );
        assert_eq!(
            RelayRefusal::NoCandidate {
                known: 3,
                ranked: 0
            }
            .blocker(),
            Some(SessionBlocker::RelayNoCandidate)
        );
        assert_eq!(
            RelayRefusal::CallNoCandidate {
                known: 2,
                ranked: 0
            }
            .blocker(),
            Some(SessionBlocker::RelayCallNoCandidate)
        );
        assert_eq!(
            RelayRefusal::Rejected(aether_p2p::RelayRejectReason::TargetOffline).blocker(),
            Some(SessionBlocker::RelayTargetOffline)
        );
        assert_eq!(
            RelayRefusal::Rejected(aether_p2p::RelayRejectReason::AtCapacity).blocker(),
            Some(SessionBlocker::RelayBindRejected)
        );
        assert_eq!(
            RelayRefusal::BindTimeout.blocker(),
            Some(SessionBlocker::RelayBindTimeout)
        );
        // TargetOffline indicts target presence at that
        // volunteer, not the volunteer: no 2 min cooldown,
        // immediate re-drive elsewhere. Other rejects and
        // timeouts cool the relay for exactly 2 min.
        assert!(!refusal_cools_relay(RelayRefusal::Rejected(
            aether_p2p::RelayRejectReason::TargetOffline
        )));
        assert!(refusal_cools_relay(RelayRefusal::Rejected(
            aether_p2p::RelayRejectReason::AtCapacity
        )));
        assert!(refusal_cools_relay(RelayRefusal::BindTimeout));
        assert_eq!(RELAY_COOLDOWN_MILLIS, 120_000);
        // Re-drive only when no parallel bind/bound session
        // still carries a copy.
        assert!(redrive_due(true, false, 1));
        assert!(!redrive_due(true, true, 1));
        assert!(!redrive_due(false, false, 1));
        assert!(!redrive_due(true, false, 0));
    }

    // slice8 V4 test
    #[test]
    fn hidden_gates_background_presence_and_encounter_decision() {
        assert!(!background_presence_allowed(true, true));
        assert!(background_presence_allowed(false, true));
        assert!(!background_presence_allowed(false, false));
    }
}
