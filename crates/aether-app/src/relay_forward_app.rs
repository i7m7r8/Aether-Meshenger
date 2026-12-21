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
    pub relay_datagrams_sent: u64,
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
        Self {
            router: RelayRouter::new(RelayConsent::default(), Instant::now()),
            helpers,
            candidates: HashMap::new(),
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
            relay_datagrams_sent: 0,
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
    if !consent.volunteer {
        return VolunteerTier::Off;
    }
    state
        .node_schedule
        .lock()
        .map_or(VolunteerTier::Off, |guard| {
            if guard.may_help_peers {
                VolunteerTier::Full
            } else if guard.may_help_signalling {
                VolunteerTier::Signalling
            } else {
                VolunteerTier::Off
            }
        })
}

fn volunteer_active(state: &AppState, consent: RelayForwardConsent) -> bool {
    volunteer_tier(state, consent) != VolunteerTier::Off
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
    tier.policy()
        .capability(
            id,
            tier.features(),
            0,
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
    let relay_consent = if tier != VolunteerTier::Off {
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
    } else {
        RelayConsent::default()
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

/// Record a relay candidate learned from a signed DHT record or
/// an encounter. Stale/full candidates are filtered at dial time
/// by `rank_relay_candidates`, not here.
pub fn note_candidate(state: &AppState, candidate: RelayCandidate) {
    if candidate.capability.relay.to_string() == state.local_peer_id {
        return;
    }
    if let Ok(mut guard) = state.relay_forward.lock() {
        guard
            .candidates
            .insert(candidate.capability.relay.to_string(), candidate);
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
fn register_presence_now(state: &AppState, candidate: &RelayCandidate) {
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
        send_raw(state, candidate.addr.clone(), frame);
    }
}

/// Send one raw frame via the node task (fire-and-forget).
fn send_raw(state: &AppState, addr: iroh::EndpointAddr, payload: Vec<u8>) {
    let (done, _rx) = tokio::sync::oneshot::channel();
    let _ = state.node_tx.try_send(NodeRequest::Send {
        addr,
        payload,
        done,
    });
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
    send_raw(state, addr, frame.to_bytes());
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
        && crate::peer_is_accepted_contact(state, peer_id)
        && let Some(addr) = state.peer_addr(peer_id)
    {
        let consent = consent(state);
        if consent.volunteer || consent.use_help {
            let reply = RelayEncounterFrame::reply(volunteer_active(state, consent));
            send_raw(state, addr, reply.to_bytes());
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
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn dial_relay_for_message(state: &AppState, message: &Message) -> bool {
    let consent = consent(state);
    if !consent.use_help {
        return false;
    }
    let Ok(peer_id) = state.session.peer_of_conversation(message.conversation_id) else {
        return false;
    };
    let Ok(target) = peer_id.parse::<iroh::EndpointId>() else {
        return false;
    };
    let Some(payloads) = relay_payloads(state, message, &peer_id) else {
        return false;
    };
    let now_unix = now_millis() / 1000;
    let ranked = {
        let Ok(guard) = state.relay_forward.lock() else {
            return false;
        };
        let ranked = rank_relay_candidates(
            guard.candidates.values().cloned(),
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
        if warm.is_empty() { ranked } else { warm }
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
        for frame in frames {
            send_raw(state, addr_for(state, relay), frame);
        }
        return true;
    }
    if ranked.is_empty() {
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
                continue;
            }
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
            (presence, bind)
        };
        let addr = candidate.addr;
        if let Some(frame) = presence_frame {
            send_raw(state, addr.clone(), frame);
        }
        send_raw(state, addr, bind_frame);
        info!(
            "relay bind started via {relay} for online message {}",
            message.id
        );
        started = true;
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
    send_payload_via_relay(state, peer_id, payload, "call-signaling")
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
/// and honesty as [`send_signaling_via_relay`]: `true`
/// means sent or queued on a bind, not delivered.
pub fn send_bootstrap_via_relay(state: &AppState, peer_id: &str, payload: &[u8]) -> bool {
    send_payload_via_relay(state, peer_id, payload, "bootstrap")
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
) -> bool {
    let consent = consent(state);
    if !consent.use_help || payload.len() > aether_p2p::MAX_RELAY_PLAINTEXT_BYTES {
        return false;
    }
    let Ok(target) = peer_id.parse::<iroh::EndpointId>() else {
        return false;
    };
    let tag = format!("{tag_prefix}:{peer_id}");
    // Bound session: send now. In-flight bind(s): queue on
    // every one (first Bound wins and cancels the losers, so
    // the winner must hold a copy), deduped by bytes.
    let queued_or_sent: Option<Option<(iroh::EndpointId, Vec<u8>)>> = {
        let Ok(mut guard) = state.relay_forward.lock() else {
            return false;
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
            Some(bound_frame)
        } else if queued {
            Some(None)
        } else {
            None
        }
    };
    match queued_or_sent {
        Some(Some((relay, frame))) => {
            send_raw(state, addr_for(state, relay), frame);
            info!("{tag_prefix} frame relayed via bound session to {peer_id}");
            return true;
        }
        Some(None) => {
            info!("{tag_prefix} frame queued on in-flight relay bind to {peer_id}");
            return true;
        }
        None => {}
    }
    // No session at all: parallel binds, frame queued.
    let ranked = {
        let Ok(guard) = state.relay_forward.lock() else {
            return false;
        };
        let ranked = rank_relay_candidates(
            guard.candidates.values().cloned(),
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
        if warm.is_empty() { ranked } else { warm }
    };
    if ranked.is_empty() {
        // No volunteer known yet: discovery was on a 30 s
        // tick, so a first-contact bootstrap failure could
        // sit relay-less for half a minute per attempt.
        kick_relay_discovery(state);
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
            send_raw(state, candidate.addr.clone(), frame);
        }
        send_raw(state, candidate.addr, bind_frame);
        info!("{tag_prefix} relay bind started via {relay} for {peer_id}");
        started = true;
    }
    started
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
    let consent = consent(state);
    if !consent.use_help {
        return false;
    }
    let Ok(target) = peer_id.parse::<iroh::EndpointId>() else {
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
    let ranked = {
        let Ok(guard) = state.relay_forward.lock() else {
            return false;
        };
        let ranked = rank_relay_candidates(
            guard.candidates.values().cloned(),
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
        if warm.is_empty() { ranked } else { warm }
    };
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
        send_raw(state, candidate.addr.clone(), presence_frame);
        send_raw(state, candidate.addr, bind_frame);
        info!("call-media relay bind started via {relay} for {peer_id}");
        started = true;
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
    send_raw(state, addr_for(state, frame.0), frame.1);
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
    dial_relay_for_call(state, peer_id);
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
                    // bootstrap size (identity/bundle/handshake
                    // are tens of KiB at most): the session
                    // must not become a bulk pipe before the
                    // user accepts the contact.
                    const BOOTSTRAP_MAX_PAYLOAD_BYTES: usize = 256 * 1024;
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
                            IncomingFrame {
                                peer: remote,
                                payload: datagram.ciphertext,
                            },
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
            let _ = node.send_to(addr, &outbound.frame).await;
        }
    }
    false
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
            if !known {
                const BOOTSTRAP_INVITE_SPACING_MILLIS: u64 = 30_000;
                const MAX_BOOTSTRAP_SESSIONS: usize = 4;
                let now = now_millis();
                let Ok(mut guard) = state.relay_forward.lock() else {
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
                    guard
                        .last_bootstrap_invite_millis
                        .retain(|_, at| now.saturating_sub(*at) < 3_600_000);
                    guard.last_bootstrap_invite_millis.insert(initiator_id, now);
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
                match guard.sessions.get(&hex_encode(&session_id.0)) {
                    Some(existing)
                        if existing.relay != relay
                            || existing.remote != initiator
                            || existing.we_initiated
                            || existing.bound =>
                    {
                        return false;
                    }
                    Some(_) => {}
                    None => {
                        guard.sessions.insert(
                            hex_encode(&session_id.0),
                            RelaySession {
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
                            },
                        );
                    }
                }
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
                let _ = node.send_to(addr_for(state, relay), &accept).await;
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
                let _ = node.send_to(addr_for(state, relay), &frame).await;
            }
            false
        }
        RelayControl::Reject { session_id, .. } | RelayControl::Closed { session_id, .. } => {
            let removed = {
                let Ok(mut guard) = state.relay_forward.lock() else {
                    return false;
                };
                // Only the session's own relay may reject/close
                // it: a forged Reject/Closed from anyone else
                // naming the session id must not tear the session
                // down or clear the client's bound caps. With no
                // live session, on_control is still client-gated
                // (it only acts on its own pending/bound session).
                let sender_owns_session = match guard.sessions.get(&hex_encode(&session_id.0)) {
                    Some(session) => session.relay == relay,
                    None => true,
                };
                if !sender_owns_session {
                    return false;
                }
                let removed = guard.sessions.remove(&hex_encode(&session_id.0));
                if let Some(client) = guard.clients.get_mut(&relay.to_string()) {
                    client.on_control(&control, Instant::now());
                }
                removed
            };
            // Reject/close before Bound is a relay-route failure;
            // close after Bound already recorded its success.
            if let Some(session) = removed
                && !session.bound
            {
                if session.we_initiated
                    && let Ok(mut guard) = state.relay_forward.lock()
                {
                    guard.relay_cooldown_until.insert(
                        relay.to_string(),
                        now_millis().saturating_add(RELAY_COOLDOWN_MILLIS),
                    );
                }
                record_relay_outcome(state, &session, HopOutcome::Failed);
            }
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
    let consent = consent(state);
    let tier = volunteer_tier(state, consent);
    let volunteer_active = tier != VolunteerTier::Off;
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
        let publish_due = guard.applied_tier != tier
            || now.saturating_sub(guard.last_publish_millis) >= PUBLISH_INTERVAL_MILLIS;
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
    }
    if publish_due {
        // Re-apply consent (contacts may have changed) and
        // publish or clear the capability segment.
        for (peer, frame) in apply_consent(state) {
            let _ = node.send_to(addr_for(state, peer), &frame).await;
        }
        let capability = own_capability(state, tier, now);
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
        if volunteer_active {
            let responder = {
                let existing = state
                    .relay_forward
                    .lock()
                    .ok()
                    .and_then(|guard| guard.discovery.clone());
                match existing {
                    Some(responder) => Some(responder),
                    None => {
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
                }
            };
            if let Some(responder) = responder {
                let mut dial_addrs: Vec<std::net::SocketAddr> = node.reflexive_addrs();
                for addr in node.addr().ip_addrs() {
                    if !dial_addrs.contains(addr) {
                        dial_addrs.push(*addr);
                    }
                }
                if let Some(capability) = own_capability(state, tier, now) {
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
                    tokio::spawn(async move {
                        match announce_volunteer(&dht, port, now).await {
                            Ok(()) => {
                                info!("announced on public DHT relay swarm (port {port})");
                            }
                            Err(e) => warn!("relay swarm announce failed: {e}"),
                        }
                    });
                }
            }
        } else if let Ok(guard) = state.relay_forward.lock()
            && let Some(responder) = &guard.discovery
        {
            responder.set_advert(None);
        }
        if consent.use_help {
            let lookup_due = state.relay_forward.lock().is_ok_and(|mut guard| {
                let due = !guard.swarm_lookup_in_flight
                    && (guard.last_swarm_lookup_millis == 0
                        || now.saturating_sub(guard.last_swarm_lookup_millis) >= 15_000);
                if due {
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
                            note_candidate(&state, candidate);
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
    // Candidate discovery: one accepted contact per tick is
    // DHT-looked-up for a relay capability when we have no
    // fresh candidate for them. Without this, volunteers were
    // only learned from LAN encounters or an explicit dial-by-id
    // lookup, so the CGNAT relay mesh never formed. Bounded:
    // a single short lookup per 30 s tick, round-robin by
    // last-lookup time, only while we use peer help.
    if consent.use_help {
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
            if let Some((addr, _push, capability)) = node
                .find_peer_relay_info_with_timeout(peer, std::time::Duration::from_millis(1_200))
                .await
            {
                state.remember_peer_addr(&peer_id, &addr);
                if let Some(capability) = capability {
                    note_candidate(
                        state,
                        RelayCandidate {
                            capability,
                            addr,
                            trusted_contact: true,
                            rtt_ms: None,
                        },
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
    if consent.use_help {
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
                let _ = node.send_to(candidate.addr, &frame).await;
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
    let (tier_en, tier_bn) = match volunteer_tier(state, consent(state)) {
        VolunteerTier::Full => ("volunteering (full)", "স্বেচ্ছাসেবী (পূর্ণ)"),
        VolunteerTier::Signalling => ("volunteering (signalling)", "স্বেচ্ছাসেবী (signalling)"),
        VolunteerTier::Off => ("not volunteering", "স্বেচ্ছাসেবী নয়"),
    };
    (
        format!(
            "Public DHT relay swarm · {candidates} volunteer(s) known · {bound} live relay session(s) bound · {tier_en}"
        ),
        format!(
            "পাবলিক DHT রিলে swarm · {candidates}জন স্বেচ্ছাসেবী জানা · {bound}টি লাইভ রিলে সেশন যুক্ত · {tier_bn}"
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
}
