//! Peer-relay + offline store-and-forward app wiring.
//!
//! Cores: `aether_p2p::{relay, relay_router}` (consenting-volunteer
//! relay for hard CGNAT) and `aether_messaging::store_forward`
//! (sealed-envelope custody via nearby peers). This module is the
//! app glue the cores deliberately left out:
//!
//! - frame-loop dispatch: relay frames are routed by magic prefix
//!   before every JSON/ratchet path; client-bound control frames
//!   (invite/bound/reject/closed/presence-registered) are handled
//!   here, volunteer-bound frames go to [`RelayRouter`];
//! - relay candidate dial: candidates learned from signed DHT
//!   records (`Node::find_peer_relay_info_with_timeout`) and from
//!   encounters are ranked with `rank_relay_candidates`; on direct
//!   outbox failure we register presence, bind through the best
//!   candidate, and send the queued ratchet frame as the relay
//!   datagram payload once `Bound` arrives;
//! - consent: three independent opt-ins in `ExtraSettings`, all
//!   off by default — volunteer as a relay, carry sealed custody
//!   envelopes, and use peer relay / custody for our own queued
//!   mail. Revoking volunteer consent tears sessions down and
//!   stops the DHT capability advertisement on the next node tick;
//! - encounters: a newly seen LAN peer (and any peer that sends us
//!   an encounter frame) triggers a throttled encounter exchange —
//!   delivery tags for claiming, custody deposits we owe, and
//!   forward copies we carry;
//! - deposit on outbox failure: a queued 1:1 text whose direct
//!   flush fails is sealed to the recipient and held as a pending
//!   deposit until a carry-consenting peer receipts it. The
//!   message stays `queued` in the store until the recipient's
//!   own delivered receipt arrives — a custody receipt proves a
//!   carrier accepted it, never that it was delivered.
//!
//! Honest limits:
//! - The relay datagram payload is the already-E2E-encrypted
//!   ratchet frame itself. The core's extra `RelayPeerSession`
//!   seal needs a ratchet-session secret export that does not
//!   exist yet; the ratchet AEAD (directional keys, replay
//!   rejection) is what keeps the relay blind in the meantime.
//!   The relay still learns both endpoint ids, sizes and timing.
//! - Candidate discovery only covers peers we already resolve
//!   (contacts / known peers / LAN encounters). There is no
//!   worldwide volunteer index — BEP 44 cannot express one.
//! - Custody carriers can drop or delay envelopes; receipts prove
//!   acceptance only. Nothing here is device-proven yet.

use std::collections::HashMap;
use std::time::Instant;

use aether_messaging::envelope::Envelope;
use aether_messaging::store_forward::{
    CustodyPolicy, CustodyReceipt, CustodyStore, DEFAULT_TTL_MILLIS, DeliveryTag, SealedEnvelope,
    delivery_tags_for, open as open_sealed, seal as seal_envelope,
};
use aether_p2p::relay_router::{RelayClient, RelayRouter, is_relay_frame};
use aether_p2p::{
    IncomingFrame, Node, RelayAudience, RelayCandidate, RelayCapability, RelayConsent,
    RelayControl, RelayFeatures, RelayFrame, RelayPolicy, RelaySessionId, SealedDatagram,
    rank_relay_candidates,
};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use aether_messaging::delivery_planner::RouteKind;

use aether_messaging::route_hops::HopOutcome;

use crate::{AppState, Message, NodeRequest, hex_decode, hex_encode, now_millis};
use crate::{delivery_planner_app, route_hops_app};

/// Wire `kind` tag for store-and-forward app frames (JSON, like
/// the group-call and mesh-VPN frames; disjoint from ratchet
/// bytes, which are not JSON).
pub const STORE_FORWARD_KIND: &str = "aether-store-forward-v1";
/// Encrypted-store app-state keys.
const APP_STATE_CUSTODY: &str = "custody_store";
const APP_STATE_PENDING_DEPOSITS: &str = "pending_deposits";
/// Encounter exchanges with one peer at most this often.
const ENCOUNTER_THROTTLE_MILLIS: u64 = 60_000;
/// Node-tick cadence for publish/presence/expiry housekeeping.
const TICK_INTERVAL_MILLIS: u64 = 30_000;
/// Capability advertisement lifetime (refreshed every tick).
const CAPABILITY_TTL_SECS: u64 = 3_600;
/// Most custody envelopes moved in one encounter, each way.
const MAX_ENCOUNTER_ENVELOPES: usize = 8;
/// Hops minted for a fresh deposit.
const DEPOSIT_HOPS: u8 = 4;
/// An initiated relay bind with no `Bound`/`Reject` inside this
/// window is a learned relay-route failure (and falls back to a
/// custody deposit); the session is dropped so a late `Bound`
/// cannot resurrect a payload the planner already gave up on.
const RELAY_BIND_TIMEOUT_MILLIS: u64 = 90_000;

/// One store-and-forward app frame.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreForwardFrame {
    /// Always [`STORE_FORWARD_KIND`].
    pub kind: String,
    /// `encounter` | `deposit` | `receipt` | `deliver`.
    pub action: String,
    /// Sealed envelope bytes, hex (deposit/deliver).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub envelope_hex: String,
    /// Custody receipt bytes, hex (receipt).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub receipt_hex: String,
    /// Envelope id, hex (receipt).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub envelope_id_hex: String,
    /// Our delivery tags, hex (encounter: claim what is ours).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags_hex: Vec<String>,
    /// Sender will carry custody envelopes (encounter).
    #[serde(default)]
    pub carry_consent: bool,
    /// Sender volunteers as a peer relay (encounter): the
    /// receiver may record it as a relay candidate.
    #[serde(default)]
    pub relay_volunteer: bool,
}

impl StoreForwardFrame {
    fn new(action: &str) -> Self {
        Self {
            kind: STORE_FORWARD_KIND.to_string(),
            action: action.to_string(),
            envelope_hex: String::new(),
            receipt_hex: String::new(),
            envelope_id_hex: String::new(),
            tags_hex: Vec::new(),
            carry_consent: false,
            relay_volunteer: false,
        }
    }

    /// Parse a frame; `None` for anything else (ratchet bytes,
    /// other JSON kinds), so the caller falls through.
    #[must_use]
    pub fn from_bytes(payload: &[u8]) -> Option<Self> {
        let frame: Self = serde_json::from_slice(payload).ok()?;
        (frame.kind == STORE_FORWARD_KIND).then_some(frame)
    }

    fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
}

/// A sealed deposit we owe a carrier: created on outbox failure,
/// dropped only when a carrier's signed receipt verifies.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingDeposit {
    envelope_hex: String,
    recipient_peer_id: String,
    message_id: String,
    created_millis: u64,
}

/// A relay bind in flight / bound, keyed by session id hex.
struct RelaySession {
    relay: iroh::EndpointId,
    /// The peer at the other end (target when we initiated,
    /// initiator when we accepted).
    remote: iroh::EndpointId,
    we_initiated: bool,
    bound: bool,
    next_seq: u64,
    /// Ratchet frames waiting for `Bound` (initiator side).
    queued_payloads: Vec<Vec<u8>>,
    created_millis: u64,
    /// Queued message this bind carries (initiator side), so a
    /// rejected/timed-out bind can fall back to custody.
    message_id: Option<String>,
    /// Planner outcome already recorded for this bind, so a
    /// duplicate `Bound`/`Closed` never double-counts.
    outcome_recorded: bool,
}

/// All relay + custody app state, held in one `AppState` field.
pub struct RelayForwardState {
    router: RelayRouter,
    custody: CustodyStore,
    pending_deposits: Vec<PendingDeposit>,
    candidates: HashMap<String, RelayCandidate>,
    clients: HashMap<String, RelayClient>,
    sessions: HashMap<String, RelaySession>,
    last_encounter_millis: HashMap<String, u64>,
    last_tick_millis: u64,
    /// Consent last applied to the router / DHT advertisement,
    /// so the tick only republishes on change or refresh.
    applied_volunteer: bool,
    last_publish_millis: u64,
    /// Honest counters for the Settings status line.
    pub deposits_receipted: u64,
    pub custody_delivered: u64,
    pub relay_datagrams_sent: u64,
}

impl RelayForwardState {
    /// Fresh state from persisted custody + pending deposits.
    /// Consent starts revoked; [`apply_consent`] runs at startup
    /// and on every settings change.
    #[must_use]
    pub fn load(store: &aether_store::Store) -> Self {
        let custody = store
            .get_app_state::<String>(APP_STATE_CUSTODY)
            .ok()
            .flatten()
            .and_then(|hex| hex_decode(&hex).ok())
            .and_then(|bytes| {
                CustodyStore::from_bytes(&bytes, CustodyPolicy::default(), now_millis()).ok()
            })
            .map_or_else(
                || CustodyStore::new(CustodyPolicy::default()),
                |(store, _report)| store,
            );
        let pending_deposits = store
            .get_app_state::<Vec<PendingDeposit>>(APP_STATE_PENDING_DEPOSITS)
            .ok()
            .flatten()
            .unwrap_or_default();
        Self {
            router: RelayRouter::new(RelayConsent::default(), Instant::now()),
            custody,
            pending_deposits,
            candidates: HashMap::new(),
            clients: HashMap::new(),
            sessions: HashMap::new(),
            last_encounter_millis: HashMap::new(),
            last_tick_millis: 0,
            applied_volunteer: false,
            last_publish_millis: 0,
            deposits_receipted: 0,
            custody_delivered: 0,
            relay_datagrams_sent: 0,
        }
    }

    fn persist(&self, store: &aether_store::Store) {
        if let Err(e) =
            store.put_app_state(APP_STATE_CUSTODY, &hex_encode(&self.custody.to_bytes()))
        {
            warn!("could not persist custody store: {e}");
        }
        if let Err(e) = store.put_app_state(APP_STATE_PENDING_DEPOSITS, &self.pending_deposits) {
            warn!("could not persist pending deposits: {e}");
        }
    }

    /// Settings status line facts: (carried envelopes, pending
    /// deposits, known relay candidates, bound relay sessions).
    #[must_use]
    pub fn status_counts(&self) -> (usize, usize, usize, usize) {
        (
            self.custody.len(),
            self.pending_deposits.len(),
            self.candidates.len(),
            self.sessions.values().filter(|s| s.bound).count(),
        )
    }

    /// Creation time of the pending custody deposit for one
    /// message, if a sealed copy is still waiting for a
    /// carrier. `None` once a carrier receipts it (the deposit
    /// is dropped) — past custody is not claimed afterwards.
    /// Used by the message-journey timeline.
    #[must_use]
    pub fn pending_deposit_created(&self, message_id: &str) -> Option<u64> {
        self.pending_deposits
            .iter()
            .find(|deposit| deposit.message_id == message_id)
            .map(|deposit| deposit.created_millis)
    }
}

/// The three consent switches, read from extra settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayForwardConsent {
    /// Volunteer as a peer relay for others.
    pub volunteer: bool,
    /// Carry sealed custody envelopes for nearby peers.
    pub carry: bool,
    /// Use peer relay / custody for our own queued mail.
    pub use_help: bool,
}

/// Current consent from settings (all off unless opted in).
#[must_use]
pub fn consent(state: &AppState) -> RelayForwardConsent {
    state
        .extra_settings
        .lock()
        .map(|guard| RelayForwardConsent {
            volunteer: guard.peer_relay_volunteer,
            carry: guard.custody_carry,
            use_help: guard.use_peer_help,
        })
        .unwrap_or_default()
}

/// Effective volunteering: user consent AND the battery
/// policy allows helping peers right now. On low battery /
/// battery-saver / metered, volunteering pauses (capability
/// unpublished, sessions closed) and resumes automatically
/// when conditions recover; the user's switch is never
/// silently flipped.
fn volunteer_active(state: &AppState, consent: &RelayForwardConsent) -> bool {
    consent.volunteer
        && state
            .node_schedule
            .lock()
            .is_ok_and(|guard| guard.may_help_peers)
}

/// Apply volunteer consent to the router. Returns close frames
/// that must still be delivered when consent is revoked.
/// Audience is contacts-only: only known contacts may initiate
/// through us (the target must still accept every invite).
pub fn apply_consent(state: &AppState) -> Vec<(iroh::EndpointId, Vec<u8>)> {
    let consent = consent(state);
    let volunteer_active = volunteer_active(state, &consent);
    let relay_consent = if volunteer_active {
        let contacts: std::collections::HashSet<iroh::EndpointId> = state
            .store
            .list_contacts()
            .unwrap_or_default()
            .iter()
            .filter(|contact| !contact.blocked)
            .filter_map(|contact| contact.peer_id.parse().ok())
            .collect();
        RelayConsent::opt_in(
            RelayPolicy::default(),
            RelayAudience::ContactsOnly(contacts),
        )
        .unwrap_or_default()
    } else {
        RelayConsent::default()
    };
    let Ok(mut guard) = state.relay_forward.lock() else {
        return Vec::new();
    };
    guard.applied_volunteer = volunteer_active;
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

/// Encounter trigger: a peer became reachable (new LAN peer, or
/// any authenticated frame from them). Throttled per peer; sends
/// our encounter frame (delivery tags + consent flags) so the
/// other side can deliver our custody mail and deposit theirs.
/// No-op unless at least one consent switch is on — with all
/// three off we neither claim, carry, nor advertise.
pub fn on_encounter(state: &AppState, peer_id: &str) {
    let consent = consent(state);
    if !consent.volunteer && !consent.carry && !consent.use_help {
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
    let Ok(identity) = state.identity.identity() else {
        return;
    };
    let tags = if consent.use_help {
        delivery_tags_for(&identity.to_public_identity(), now, DEFAULT_TTL_MILLIS)
            .into_iter()
            .map(|(_, tag)| hex_encode(&tag))
            .collect()
    } else {
        Vec::new()
    };
    let mut frame = StoreForwardFrame::new("encounter");
    frame.tags_hex = tags;
    frame.carry_consent = consent.carry;
    frame.relay_volunteer = volunteer_active(state, &consent);
    send_raw(state, addr, frame.to_bytes());
}

/// Handle one store-and-forward app frame from transport-
/// authenticated `peer_id`. Returns `true` when the UI should
/// refresh (custody mail delivered into a conversation).
pub async fn handle_store_forward_frame(
    state: &std::sync::Arc<AppState>,
    node: &Node,
    weak: &slint::Weak<crate::AppWindow>,
    peer_id: &str,
    frame: StoreForwardFrame,
) -> bool {
    let consent = consent(state);
    let now = now_millis();
    match frame.action.as_str() {
        "encounter" => {
            // Learn a relay candidate from a volunteering peer we
            // can already dial (encounter discovery; the DHT
            // record remains the signed source for strangers).
            if frame.relay_volunteer
                && let Ok(peer) = peer_id.parse::<iroh::EndpointId>()
                && let Some(addr) = state.peer_addr(peer_id)
                && let Ok(capability) = RelayCapability::new(
                    peer,
                    RelayFeatures::all(),
                    RelayPolicy::default().bytes_per_sec_per_session,
                    RelayPolicy::default().max_session_bytes,
                    0,
                    now / 1000 + CAPABILITY_TTL_SECS,
                )
            {
                note_candidate(
                    state,
                    RelayCandidate {
                        capability,
                        addr,
                        trusted_contact: state.store.get_contact(peer_id).ok().flatten().is_some(),
                        rtt_ms: None,
                    },
                );
            }
            // Deliver custody mail claimable by their tags.
            if consent.carry {
                let tags: Vec<DeliveryTag> = frame
                    .tags_hex
                    .iter()
                    .filter_map(|hex| hex_decode(hex).ok())
                    .filter_map(|bytes| <[u8; 16]>::try_from(bytes.as_slice()).ok())
                    .collect();
                if !tags.is_empty() {
                    let delivered = {
                        let Ok(mut guard) = state.relay_forward.lock() else {
                            return false;
                        };
                        let delivered = guard.custody.deliver(&tags, now, MAX_ENCOUNTER_ENVELOPES);
                        if !delivered.is_empty() {
                            guard.custody_delivered += delivered.len() as u64;
                            guard.persist(&state.store);
                        }
                        delivered
                    };
                    if let Some(addr) = state.peer_addr(peer_id) {
                        for envelope in delivered {
                            let mut out = StoreForwardFrame::new("deliver");
                            out.envelope_hex = hex_encode(&envelope.to_bytes());
                            let _ = node.send_to(addr.clone(), &out.to_bytes()).await;
                        }
                    }
                }
            }
            // Deposit what we owe / forward what we carry, only
            // to a peer that consented to carry.
            if frame.carry_consent && (consent.use_help || consent.carry) {
                let mut envelopes: Vec<Vec<u8>> = Vec::new();
                if let Ok(guard) = state.relay_forward.lock() {
                    if consent.use_help {
                        envelopes.extend(
                            guard
                                .pending_deposits
                                .iter()
                                .take(MAX_ENCOUNTER_ENVELOPES)
                                .filter_map(|deposit| hex_decode(&deposit.envelope_hex).ok()),
                        );
                    }
                    if consent.carry && envelopes.len() < MAX_ENCOUNTER_ENVELOPES {
                        envelopes.extend(
                            guard
                                .custody
                                .forward_copies(now, MAX_ENCOUNTER_ENVELOPES - envelopes.len())
                                .iter()
                                .map(SealedEnvelope::to_bytes),
                        );
                    }
                }
                if let Some(addr) = state.peer_addr(peer_id) {
                    for envelope in envelopes {
                        let mut out = StoreForwardFrame::new("deposit");
                        out.envelope_hex = hex_encode(&envelope);
                        let _ = node.send_to(addr.clone(), &out.to_bytes()).await;
                    }
                }
            }
            false
        }
        "deposit" => {
            if !consent.carry {
                return false;
            }
            let Some(envelope) = hex_decode(&frame.envelope_hex)
                .ok()
                .and_then(|bytes| SealedEnvelope::from_bytes(&bytes).ok())
            else {
                return false;
            };
            // Is it for us? Open directly instead of carrying our
            // own mail around.
            if let Ok(identity) = state.identity.identity()
                && open_sealed(&identity, &envelope, now).is_ok()
            {
                return deliver_opened(state, node, weak, &envelope).await;
            }
            let Ok(identity) = state.identity.identity() else {
                return false;
            };
            let outcome = {
                let Ok(mut guard) = state.relay_forward.lock() else {
                    return false;
                };
                match guard.custody.accept(&identity, peer_id, envelope, now) {
                    Ok(outcome) => {
                        guard.persist(&state.store);
                        Some(outcome)
                    }
                    Err(e) => {
                        warn!("custody deposit from {peer_id} refused: {e}");
                        None
                    }
                }
            };
            if let Some(outcome) = outcome
                && let Some(addr) = state.peer_addr(peer_id)
            {
                let mut out = StoreForwardFrame::new("receipt");
                out.receipt_hex = hex_encode(&outcome.receipt.to_bytes());
                out.envelope_id_hex = hex_encode(&outcome.receipt.envelope_id);
                let _ = node.send_to(addr, &out.to_bytes()).await;
            }
            false
        }
        "receipt" => {
            // Verify the carrier's signature before dropping our
            // pending copy: the carrier identity must be one we
            // already exchanged keys with.
            let Some(receipt) = hex_decode(&frame.receipt_hex)
                .ok()
                .and_then(|bytes| CustodyReceipt::from_bytes(&bytes).ok())
            else {
                return false;
            };
            let carrier = state
                .peer_identities
                .lock()
                .ok()
                .and_then(|guard| guard.get(peer_id).cloned());
            let Some(carrier) = carrier else {
                warn!("custody receipt from {peer_id} without exchanged identity; keeping deposit");
                return false;
            };
            if receipt.verify(&carrier).is_err() {
                warn!("custody receipt from {peer_id} failed verification; keeping deposit");
                return false;
            }
            let envelope_id = hex_encode(&receipt.envelope_id);
            let mut receipted: Vec<(String, String, u64)> = Vec::new();
            if let Ok(mut guard) = state.relay_forward.lock() {
                let mut kept = Vec::with_capacity(guard.pending_deposits.len());
                for deposit in std::mem::take(&mut guard.pending_deposits) {
                    let matches = hex_decode(&deposit.envelope_hex)
                        .ok()
                        .and_then(|bytes| SealedEnvelope::from_bytes(&bytes).ok())
                        .is_some_and(|envelope| hex_encode(&envelope.envelope_id) == envelope_id);
                    if matches {
                        receipted.push((
                            deposit.message_id,
                            deposit.recipient_peer_id,
                            deposit.created_millis,
                        ));
                    } else {
                        kept.push(deposit);
                    }
                }
                guard.pending_deposits = kept;
                if !receipted.is_empty() {
                    guard.deposits_receipted += receipted.len() as u64;
                    guard.persist(&state.store);
                    info!("custody deposit receipted by {peer_id}");
                }
            }
            // A verified receipt is the custody route succeeding
            // for that recipient (carrier accepted; delivery is
            // still the recipient receipt's job). Latency is
            // deposit-to-receipt, so carriers that actually move
            // mail rank ahead of routes that only look available.
            for (message_id, recipient, created_millis) in receipted {
                delivery_planner_app::record_route_outcome(
                    state,
                    &recipient,
                    RouteKind::Custody,
                    true,
                    elapsed_millis(created_millis, now),
                );
                // Hop record: carrier accepted (not delivery).
                route_hops_app::record(
                    state,
                    &message_id,
                    RouteKind::Custody,
                    HopOutcome::CarrierAccepted,
                    Some(peer_id),
                    Some(elapsed_millis(created_millis, now)),
                );
            }
            false
        }
        "deliver" => {
            let Some(envelope) = hex_decode(&frame.envelope_hex)
                .ok()
                .and_then(|bytes| SealedEnvelope::from_bytes(&bytes).ok())
            else {
                return false;
            };
            deliver_opened(state, node, weak, &envelope).await
        }
        _ => false,
    }
}

/// Open a custody envelope addressed to us and feed its payload
/// (a ratchet frame) into the normal ratchet path. The sender
/// identity inside the seal must match the identity we exchanged
/// with the claimed sender peer — sealed-sender authentication
/// plus contact binding, never either alone.
async fn deliver_opened(
    state: &std::sync::Arc<AppState>,
    node: &Node,
    weak: &slint::Weak<crate::AppWindow>,
    envelope: &SealedEnvelope,
) -> bool {
    let Ok(identity) = state.identity.identity() else {
        return false;
    };
    let opened = match open_sealed(&identity, envelope, now_millis()) {
        Ok(opened) => opened,
        Err(e) => {
            warn!("custody envelope not opened: {e}");
            return false;
        }
    };
    // Payload: JSON {peer_id, frame_hex} sealed by the sender.
    #[derive(Deserialize)]
    struct CustodyPayload {
        peer_id: String,
        frame_hex: String,
    }
    let Ok(payload) = serde_json::from_slice::<CustodyPayload>(&opened.payload) else {
        return false;
    };
    let expected = state
        .peer_identities
        .lock()
        .ok()
        .and_then(|guard| guard.get(&payload.peer_id).cloned());
    match expected {
        Some(public) if public.fingerprint() == opened.sender_fingerprint => {}
        _ => {
            warn!(
                "custody mail sender {} does not match exchanged identity; dropped",
                payload.peer_id
            );
            return false;
        }
    }
    let Ok(peer) = payload.peer_id.parse::<iroh::EndpointId>() else {
        return false;
    };
    let Ok(frame_bytes) = hex_decode(&payload.frame_hex) else {
        return false;
    };
    // Custody delivery is rare (offline mail arriving), so
    // it keeps the legacy full-refresh outcome at this
    // boundary instead of the targeted row patch.
    crate::handle_ratchet_frame(
        state,
        node,
        weak,
        IncomingFrame {
            peer,
            payload: frame_bytes,
        },
    )
    .await
    .is_handled()
}

/// Measured attempt latency for planner learning, at least 1 ms
/// and immune to a backwards clock step.
fn elapsed_millis(created_millis: u64, now: u64) -> u64 {
    now.saturating_sub(created_millis).max(1)
}

/// Record a relay bind outcome against the target peer. Only
/// binds we initiated teach the planner: an invite we accepted
/// says nothing about our route to that peer.
fn record_relay_outcome(state: &AppState, session: &RelaySession, outcome: HopOutcome) {
    if session.we_initiated && !session.outcome_recorded {
        delivery_planner_app::record_route_outcome(
            state,
            &session.remote.to_string(),
            RouteKind::Relay,
            false,
            elapsed_millis(session.created_millis, now_millis()),
        );
        // Hop record for the message this bind carried.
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

/// Relay bind failed (reject/close/timeout): keep the mail
/// moving via custody when the message is still queued.
/// Deposit creation dedupes, so this is a no-op when the
/// planner already ran custody alongside the relay attempt.
fn deposit_after_relay_failure(state: &AppState, session: &RelaySession) {
    let Some(message_id) = &session.message_id else {
        return;
    };
    let Ok(Some(record)) = state.store.get_message(message_id) else {
        return;
    };
    if record.status != "queued" {
        return;
    }
    if let Some(message) = Message::from_record(&record) {
        deposit_queued_message(state, &message);
    }
}

/// Deposit on outbox failure: seal a queued 1:1 message to its
/// recipient and hold it as a pending deposit for the next
/// carry-consenting encounter. Also kicks an encounter with
/// every known LAN peer so a carrier nearby gets it now.
/// Returns `true` when a deposit was created (or already held).
pub fn deposit_queued_message(state: &AppState, message: &Message) -> bool {
    let consent = consent(state);
    if !consent.use_help {
        return false;
    }
    let Ok(peer_id) = state.session.peer_of_conversation(message.conversation_id) else {
        return false;
    };
    if peer_id == state.local_peer_id {
        return false;
    }
    let recipient = state
        .peer_identities
        .lock()
        .ok()
        .and_then(|guard| guard.get(&peer_id).cloned());
    let Some(recipient) = recipient else {
        return false;
    };
    // Already deposited for this message: keep one copy.
    if let Ok(guard) = state.relay_forward.lock()
        && guard
            .pending_deposits
            .iter()
            .any(|deposit| deposit.message_id == message.id.to_string())
    {
        return true;
    }
    let envelope = Envelope::for_message(state.local_peer_id.clone(), message.clone());
    let Ok(ratchet_bytes) = state.session.encrypt_envelope_for_peer(&peer_id, &envelope) else {
        return false;
    };
    let payload = serde_json::json!({
        "peer_id": state.local_peer_id,
        "frame_hex": hex_encode(&ratchet_bytes),
    });
    let Ok(sender) = state.identity.identity() else {
        return false;
    };
    let sealed = match seal_envelope(
        &sender,
        &recipient,
        payload.to_string().as_bytes(),
        now_millis(),
        DEFAULT_TTL_MILLIS,
        DEPOSIT_HOPS,
    ) {
        Ok(sealed) => sealed,
        Err(e) => {
            warn!("could not seal custody deposit: {e}");
            return false;
        }
    };
    if let Ok(mut guard) = state.relay_forward.lock() {
        guard.pending_deposits.push(PendingDeposit {
            envelope_hex: hex_encode(&sealed.to_bytes()),
            recipient_peer_id: peer_id.clone(),
            message_id: message.id.to_string(),
            created_millis: now_millis(),
        });
        guard.persist(&state.store);
    }
    // Hop record: sealed copy created, waiting for a carrier.
    route_hops_app::record(
        state,
        &message.id.to_string(),
        RouteKind::Custody,
        HopOutcome::Deposited,
        Some(&peer_id),
        None,
    );
    // A carrier may already be on the LAN.
    let lan_peers: Vec<String> = state
        .lan_peers
        .lock()
        .map(|guard| guard.keys().cloned().collect())
        .unwrap_or_default();
    for lan_peer in lan_peers {
        on_encounter(state, &lan_peer);
    }
    true
}

/// Relay candidate dial on direct failure: rank known candidates,
/// register presence with the best, and bind a session to the
/// target with the queued ratchet frame held until `Bound`.
/// Returns `true` when a bind was started. The message stays
/// queued until the recipient's delivered receipt — starting a
/// bind is not delivery.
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
    let envelope = Envelope::for_message(state.local_peer_id.clone(), message.clone());
    let Ok(ratchet_bytes) = state.session.encrypt_envelope_for_peer(&peer_id, &envelope) else {
        return false;
    };
    if ratchet_bytes.len() > aether_p2p::MAX_RELAY_PLAINTEXT_BYTES {
        return false;
    }
    let now_unix = now_millis() / 1000;
    let ranked = {
        let Ok(guard) = state.relay_forward.lock() else {
            return false;
        };
        // Already bound to this target: send straight away.
        rank_relay_candidates(
            guard.candidates.values().cloned(),
            now_unix,
            RelayFeatures {
                messaging: true,
                calls: false,
            },
            1,
            Some(target),
            3,
        )
    };
    // Fast path: an existing bound session to the target.
    let bound_send: Option<(iroh::EndpointId, Vec<u8>)> = {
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
                let datagram = SealedDatagram {
                    session_id,
                    seq: session.next_seq,
                    from_responder: !session.we_initiated,
                    ciphertext: ratchet_bytes.clone(),
                };
                session.next_seq += 1;
                found = Some((session.relay, RelayFrame::Datagram(datagram).to_bytes()));
                break;
            }
        }
        if found.is_some() {
            guard.relay_datagrams_sent += 1;
        }
        found
    };
    if let Some((relay, frame)) = bound_send {
        send_raw(state, addr_for(state, relay), frame);
        return true;
    }
    let Some(candidate) = ranked.into_iter().next() else {
        return false;
    };
    let relay = candidate.capability.relay;
    let mut session_bytes = [0u8; 16];
    {
        use rand::TryRng;
        if rand::rngs::SysRng
            .try_fill_bytes(&mut session_bytes)
            .is_err()
        {
            return false;
        }
    }
    let session_id = RelaySessionId(session_bytes);
    let (presence_frame, bind_frame) = {
        let Ok(mut guard) = state.relay_forward.lock() else {
            return false;
        };
        let client = guard.clients.entry(relay.to_string()).or_insert_with(|| {
            RelayClient::new(
                relay,
                RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            )
        });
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
                queued_payloads: vec![ratchet_bytes],
                created_millis: now_millis(),
                message_id: Some(message.id.to_string()),
                outcome_recorded: false,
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
        "relay bind started via {relay} for queued message {}",
        message.id
    );
    true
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
            let remote = {
                let Ok(guard) = state.relay_forward.lock() else {
                    return Some(false);
                };
                guard
                    .sessions
                    .get(&session_hex)
                    .filter(|session| session.bound && session.relay == from)
                    .map(|session| session.remote)
            };
            match remote {
                Some(remote) => Some(
                    crate::handle_ratchet_frame(
                        state,
                        node,
                        weak,
                        IncomingFrame {
                            peer: remote,
                            payload: datagram.ciphertext,
                        },
                    )
                    .await
                    .is_handled(),
                ),
                None => Some(dispatch_volunteer(state, node, frame).await),
            }
        }
        // Volunteer-bound control (register/bind/accept/…) and
        // malformed relay frames: the router decides; default
        // consent forwards nothing.
        _ => Some(dispatch_volunteer(state, node, frame).await),
    }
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
            ..
        } => {
            // Accept only with use-help consent and a known,
            // unblocked initiator: a relay session is never
            // forced on us.
            let known = state
                .store
                .get_contact(&initiator.to_string())
                .ok()
                .flatten()
                .is_some_and(|contact| !contact.blocked);
            if !consent.use_help || !known {
                return false;
            }
            if let Ok(mut guard) = state.relay_forward.lock() {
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
                    },
                );
            }
            let accept = RelayClient::accept_frame(session_id);
            let _ = node.send_to(addr_for(state, relay), &accept).await;
            false
        }
        RelayControl::Bound { session_id, .. } => {
            let (queued, bound_outcome): (Vec<Vec<u8>>, Option<(String, u64, Option<String>)>) = {
                let Ok(mut guard) = state.relay_forward.lock() else {
                    return false;
                };
                if let Some(client) = guard.clients.get_mut(&relay.to_string()) {
                    client.on_control(&control, Instant::now());
                }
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
                        (std::mem::take(&mut session.queued_payloads), outcome)
                    }
                    None => (Vec::new(), None),
                }
            };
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
                    let Some(session) = guard.sessions.get_mut(&hex_encode(&session_id.0)) else {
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
                record_relay_outcome(state, &session, HopOutcome::Failed);
                deposit_after_relay_failure(state, &session);
            }
            false
        }
        _ => false,
    }
}

/// Node-task housekeeping, throttled: publish/refresh or clear
/// the DHT relay capability with volunteer consent (preserving
/// the push segment), refresh presence with known candidates,
/// expire custody, drop stale sessions/deposits, and re-run
/// encounters with LAN peers.
pub async fn tick(state: &std::sync::Arc<AppState>, node: &Node) {
    let now = now_millis();
    let consent = consent(state);
    let volunteer_active = volunteer_active(state, &consent);
    let (publish_due, candidates, route_failures, timed_out_binds) = {
        let Ok(mut guard) = state.relay_forward.lock() else {
            return;
        };
        if now.saturating_sub(guard.last_tick_millis) < TICK_INTERVAL_MILLIS {
            return;
        }
        guard.last_tick_millis = now;
        let expired = guard.custody.expire(now);
        // Deposits expiring unreceipted are custody-route
        // failures for their recipient: no carrier ever took
        // them, so custody health must not keep its prior.
        let mut route_failures: Vec<(RouteKind, String, String, u64)> = Vec::new();
        let mut kept_deposits = Vec::with_capacity(guard.pending_deposits.len());
        for deposit in std::mem::take(&mut guard.pending_deposits) {
            if now.saturating_sub(deposit.created_millis) < DEFAULT_TTL_MILLIS {
                kept_deposits.push(deposit);
            } else {
                route_failures.push((
                    RouteKind::Custody,
                    deposit.message_id,
                    deposit.recipient_peer_id,
                    deposit.created_millis,
                ));
            }
        }
        let deposits_expired = !route_failures.is_empty();
        guard.pending_deposits = kept_deposits;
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
        guard
            .sessions
            .retain(|_, session| now.saturating_sub(session.created_millis) < 30 * 60 * 1000);
        if !expired.is_empty() || deposits_expired {
            guard.persist(&state.store);
        }
        let publish_due = guard.applied_volunteer != volunteer_active
            || now.saturating_sub(guard.last_publish_millis) >= TICK_INTERVAL_MILLIS * 10;
        if publish_due {
            guard.last_publish_millis = now;
        }
        (
            publish_due,
            guard.candidates.values().cloned().collect::<Vec<_>>(),
            route_failures,
            timed_out_binds,
        )
    };
    for (route, message_id, peer_id, created_millis) in route_failures {
        delivery_planner_app::record_route_outcome(
            state,
            &peer_id,
            route,
            false,
            elapsed_millis(created_millis, now),
        );
        // Hop record: deposit expired unreceipted.
        route_hops_app::record(
            state,
            &message_id,
            route,
            HopOutcome::Expired,
            Some(&peer_id),
            Some(elapsed_millis(created_millis, now)),
        );
    }
    for session in &timed_out_binds {
        record_relay_outcome(state, session, HopOutcome::TimedOut);
        deposit_after_relay_failure(state, session);
    }
    if publish_due {
        // Re-apply consent (contacts may have changed) and
        // publish or clear the capability segment.
        for (peer, frame) in apply_consent(state) {
            let _ = node.send_to(addr_for(state, peer), &frame).await;
        }
        let capability = if volunteer_active {
            state
                .local_peer_id
                .parse::<iroh::EndpointId>()
                .ok()
                .and_then(|id| {
                    RelayCapability::new(
                        id,
                        RelayFeatures::all(),
                        RelayPolicy::default().bytes_per_sec_per_session,
                        RelayPolicy::default().max_session_bytes,
                        0,
                        now / 1000 + CAPABILITY_TTL_SECS,
                    )
                    .ok()
                })
        } else {
            None
        };
        node.publish_dht_user_data(state.push.our_endpoint().as_ref(), capability.as_ref());
    }
    // Presence refresh with ranked candidates so targets can be
    // invited through them when a peer binds to us.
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
            3,
        );
        for candidate in ranked {
            let frame = {
                let Ok(mut guard) = state.relay_forward.lock() else {
                    break;
                };
                let relay = candidate.capability.relay;
                let client = guard.clients.entry(relay.to_string()).or_insert_with(|| {
                    RelayClient::new(
                        relay,
                        RelayFeatures {
                            messaging: true,
                            calls: false,
                        },
                    )
                });
                client
                    .presence_refresh_due(Instant::now())
                    .then(|| client.register_presence_frame())
            };
            if let Some(frame) = frame {
                let _ = node.send_to(candidate.addr, &frame).await;
            }
        }
        let lan_peers: Vec<String> = state
            .lan_peers
            .lock()
            .map(|guard| guard.keys().cloned().collect())
            .unwrap_or_default();
        for lan_peer in lan_peers {
            on_encounter(state, &lan_peer);
        }
    }
}

/// Settings status line (EN/BN via the caller's `tr`): honest
/// counts only, never a claim of delivery.
#[must_use]
pub fn status_text(state: &AppState) -> (String, String) {
    let (carried, pending, candidates, bound) = state
        .relay_forward
        .lock()
        .map(|guard| guard.status_counts())
        .unwrap_or_default();
    (
        format!(
            "Carrying {carried} sealed envelope(s) · {pending} deposit(s) waiting for a carrier · {candidates} relay volunteer(s) known · {bound} relay session(s) bound"
        ),
        format!(
            "{carried}টি সিল করা খাম বহন করছেন · {pending}টি জমা বাহকের অপেক্ষায় · {candidates}জন রিলে স্বেচ্ছাসেবী জানা · {bound}টি রিলে সেশন যুক্ত"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_forward_frame_round_trips_and_rejects_other_kinds() {
        let mut frame = StoreForwardFrame::new("encounter");
        frame.carry_consent = true;
        frame.tags_hex = vec![hex_encode(&[7u8; 16])];
        let parsed = StoreForwardFrame::from_bytes(&frame.to_bytes()).unwrap();
        assert_eq!(parsed, frame);
        assert!(StoreForwardFrame::from_bytes(b"{\"kind\":\"other\"}").is_none());
        assert!(StoreForwardFrame::from_bytes(b"not json").is_none());
    }

    #[test]
    fn elapsed_millis_is_saturating_and_at_least_one() {
        assert_eq!(elapsed_millis(1_000, 2_500), 1_500);
        assert_eq!(elapsed_millis(1_000, 1_000), 1);
        // Backwards clock step never yields a huge latency.
        assert_eq!(elapsed_millis(2_000, 1_000), 1);
    }

    #[test]
    fn consent_defaults_off() {
        assert_eq!(
            RelayForwardConsent::default(),
            RelayForwardConsent {
                volunteer: false,
                carry: false,
                use_help: false,
            }
        );
    }
}
