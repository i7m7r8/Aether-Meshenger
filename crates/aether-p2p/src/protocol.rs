//! The aether wire protocol over iroh.
//!
//! One ALPN, one frame format (slice2 wire break: ALPN
//! `aether/2`, every stream opens with a purpose header —
//! older `aether/1` builds cannot connect at all, which is
//! the honest failure for a header they would misread as a
//! frame length):
//! ```text
//! stream = purpose_header || frame*
//! purpose_header = "AEP2" || purpose_byte (see `ChannelPurpose`)
//! frame = length_u32_be (payload length, max 64 `MiB`) || payload
//! payload = JSON envelope (see aether-messaging) or raw media bytes,
//!           already end-to-end encrypted by the crypto layer
//! ```
//! The transport itself is also QUIC/TLS encrypted (iroh), so payloads
//! are encrypted twice in v1 — transport encryption plus the
//! application-level Double Ratchet. That is intentional: a relay that
//! forwards QUIC packets cannot read application payloads even if the
//! transport layer were compromised.
//!
//! Handshake frames (see [`HandshakeFrame`]) carry the hybrid KEM +
//! Noise IK session handshake (`aether-crypto` `noise.rs`) over the
//! same transport. They are distinguished from ratchet-encrypted
//! message frames by a magic prefix, so the messaging layer can route
//! them to the handshake state machine instead of the ratchet.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use iroh::{
    EndpointId, TransportAddr,
    endpoint::{Connection, VarInt},
    protocol::{AcceptError, ProtocolHandler},
};
use tokio::sync::mpsc;
use tracing::warn;

use crate::connection_manager::{ChannelPurpose, InboundAdmission, PeerTrust, channel_allowed};
use crate::fragment::{Fragment, ReassemblyPool};
use crate::{MAX_FRAME_BYTES, P2pError, Result};

/// Max concurrent bidirectional streams accepted per
/// connection. Anti-DoS task bound only, far above any
/// legitimate fan-out (group relay legs, parallel media
/// chunks and message streams share connections).
pub const MAX_STREAMS_PER_CONNECTION: usize = 1024;
/// Max simultaneous inbound connections across all peers.
/// Endpoint ids are free to mint, so without a global bound
/// any stranger who learns our endpoint id (it is published
/// in the DHT by design) could pin unbounded accept tasks.
/// 1024 is far above real concurrency — a large group call,
/// a busy group backlog sync and many simultaneous senders
/// included — while bounding worst-case task/memory use.
pub const MAX_INBOUND_CONNECTIONS: usize = 1024;
/// Max simultaneous inbound connections from one endpoint
/// id: simultaneous dials, reconnects, relay legs and
/// parallel transfers from one busy peer fit easily, without
/// letting one peer fill the global budget.
pub const MAX_INBOUND_CONNECTIONS_PER_PEER: usize = 64;
/// Max concurrent inbound stream tasks across all
/// connections (per-connection bound alone multiplies by
/// connection count). Anti-DoS bound only.
pub const MAX_INBOUND_STREAMS: usize = 8192;
/// Peers kept in the observed-address map. The map is keyed
/// by unauthenticated-at-admission endpoint id, so it must
/// evict (least recently observed first) instead of growing
/// forever; 8192 entries is a few hundred `KiB`.
pub const MAX_OBSERVED_PEERS: usize = 8192;
/// An admitted connection that opens no stream for this long
/// (and has none active) is closed, freeing its admission
/// slot. Every legitimate sender opens a stream immediately;
/// a connection held open streamless is a slow-loris slot pin.
pub const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Idle window between frame bytes: a stream that delivers
/// nothing for this long is a slow-loris and is dropped.
/// Per-read, not per-frame — a large frame arriving steadily
/// over a slow link is never cut for its total duration.
pub const FRAME_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Idle window between frame bytes written: a peer that stops
/// reading (flow window full, app wedged) must not pin the
/// sending task forever. Per chunk, not per frame — a large
/// frame draining steadily over a slow link is never cut for
/// its total duration.
pub const FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
/// Observed peer addresses kept per peer (freshest first).
const MAX_OBSERVED_PER_PEER: usize = 32;
/// How long an observed route stays dialable without
/// re-observation. Matches the `Observed` provenance TTL
/// in `crate::endpoints`: past this the NAT mapping the
/// peer opened toward us is gone or reassigned, and
/// dialing it first only burns the connect budget (and
/// can land on a stranger now holding the mapping).
pub const OBSERVED_ROUTE_TTL: Duration = Duration::from_mins(10);
/// Global inbound payload byte budget, in 64 `KiB` units
/// (4096 units = 256 `MiB`). Stream/connection count caps alone
/// do not bound memory: 8192 admitted streams could each buffer
/// a 64 `MiB` frame. Permits are acquired incrementally as frame
/// bytes actually arrive (never for the claimed length, so a
/// header alone cannot reserve the budget) and held until the
/// frame is queued to the application; excess senders get
/// honest backpressure/reset instead of unbounded buffering.
pub const MAX_INBOUND_BUFFERED_BYTES: usize = 256 * 1024 * 1024;
const BUDGET_UNIT_BYTES: usize = 64 * 1024;
/// Handshake frames carry one Noise/KEM message (~5 `KiB`);
/// anything near this bound is not a handshake, and routing it
/// to the handshake parser would waste its work on garbage.
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = 1024 * 1024;

/// ALPN identifying the aether protocol. Bumped to
/// `aether/2` with the stream purpose header (slice2):
/// mixed-version peers fail at connect instead of
/// misreading each other's streams.
pub const ALPN: &[u8] = b"aether/2";

/// Stream purpose header magic + one purpose byte.
pub const STREAM_PURPOSE_MAGIC: &[u8; 4] = b"AEP2";
/// Purpose header length on the wire.
pub const STREAM_PURPOSE_HEADER_BYTES: usize = 5;
/// Aggregate inbound stream slots reserved for call
/// signalling on one connection: non-signalling purposes
/// together may use at most
/// `MAX_STREAMS_PER_CONNECTION - this`, so a bulk/messaging
/// flood can never starve a ringing call's streams.
pub const SIGNALLING_RESERVED_STREAMS_PER_CONNECTION: usize = 64;
/// Same reserve across all connections.
pub const SIGNALLING_RESERVED_STREAMS_GLOBAL: usize = 512;
/// Unknown (not accepted) peers: concurrent streams per
/// connection. First contact needs identity + handshake +
/// contact request — a handful of streams, never a flood.
pub const MAX_UNKNOWN_STREAMS_PER_CONNECTION: usize = 4;
/// Unknown peers: largest single frame. Identity exchange,
/// handshake and contact request are all far below this;
/// anything bigger waits for acceptance (the sender's
/// outbox retries, nothing is silently accepted).
pub const MAX_UNKNOWN_FRAME_BYTES: usize = 1024 * 1024;
/// Unknown peers: global buffered-byte sub-budget, a small
/// slice of [`MAX_INBOUND_BUFFERED_BYTES`] so strangers
/// cannot crowd accepted contacts out of the byte budget.
pub const MAX_UNKNOWN_BUFFERED_BYTES: usize = 4 * 1024 * 1024;
/// Minimum gap between new-peer-connection events for one
/// peer (reconnect storms must not spam the app).
pub const PEER_EVENT_DEBOUNCE: Duration = Duration::from_secs(30);

/// App-supplied cached trust callback: given an endpoint
/// id, decide admission from the app's cached snapshot
/// (see `connection_manager::InboundTrustCache`). Called
/// at accept and again before every frame is delivered,
/// so a block that lands mid-connection takes effect on
/// the next frame, not the next reconnect.
pub type InboundTrustGate = Arc<dyn Fn(EndpointId) -> InboundAdmission + Send + Sync>;

/// Direction of a [`PeerConnectionEvent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerConnectionDirection {
    Inbound,
    Outbound,
}

/// A peer connection was just established (inbound accept
/// admitted, or outbound dial pooled). Debounced per peer
/// in the handler; the app debounces its actions again.
#[derive(Clone, Debug)]
pub struct PeerConnectionEvent {
    pub peer: EndpointId,
    pub direction: PeerConnectionDirection,
    /// Trust at event time (outbound: gate's current view).
    pub trust: PeerTrust,
    /// Observed remote socket addresses, freshest first.
    pub observed_addrs: Vec<SocketAddr>,
}

/// Per-purpose concurrent-stream budget with a signalling
/// reserve: each purpose has its own cap, non-signalling
/// purposes share an aggregate cap below the total, and
/// call signalling may use the reserved remainder.
#[derive(Debug)]
struct PurposeBudget {
    state: Mutex<PurposeBudgetState>,
    total_cap: usize,
    non_signalling_cap: usize,
    per_purpose_cap: fn(ChannelPurpose) -> usize,
}

#[derive(Debug, Default)]
struct PurposeBudgetState {
    total: usize,
    non_signalling: usize,
    per_purpose: HashMap<ChannelPurpose, usize>,
}

/// RAII purpose slot; dropping it frees the slot.
#[derive(Debug)]
struct PurposePermit {
    budget: Arc<PurposeBudget>,
    purpose: ChannelPurpose,
}

impl PurposeBudget {
    fn per_connection(trust: PeerTrust) -> Arc<Self> {
        if trust.is_tight() {
            return Arc::new(Self {
                state: Mutex::new(PurposeBudgetState::default()),
                total_cap: MAX_UNKNOWN_STREAMS_PER_CONNECTION,
                non_signalling_cap: MAX_UNKNOWN_STREAMS_PER_CONNECTION,
                per_purpose_cap: |_| MAX_UNKNOWN_STREAMS_PER_CONNECTION,
            });
        }
        Arc::new(Self {
            state: Mutex::new(PurposeBudgetState::default()),
            total_cap: MAX_STREAMS_PER_CONNECTION,
            non_signalling_cap: MAX_STREAMS_PER_CONNECTION
                - SIGNALLING_RESERVED_STREAMS_PER_CONNECTION,
            per_purpose_cap: ChannelPurpose::max_streams_per_connection,
        })
    }

    fn global() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(PurposeBudgetState::default()),
            total_cap: MAX_INBOUND_STREAMS,
            non_signalling_cap: MAX_INBOUND_STREAMS - SIGNALLING_RESERVED_STREAMS_GLOBAL,
            per_purpose_cap: ChannelPurpose::max_streams_global,
        })
    }

    fn try_acquire(self: &Arc<Self>, purpose: ChannelPurpose) -> Option<PurposePermit> {
        let mut state = self.state.lock().ok()?;
        if state.total >= self.total_cap {
            return None;
        }
        if purpose != ChannelPurpose::CallSignalling
            && state.non_signalling >= self.non_signalling_cap
        {
            return None;
        }
        let count = state.per_purpose.get(&purpose).copied().unwrap_or(0);
        if count >= (self.per_purpose_cap)(purpose) {
            return None;
        }
        state.total += 1;
        if purpose != ChannelPurpose::CallSignalling {
            state.non_signalling += 1;
        }
        state.per_purpose.insert(purpose, count + 1);
        Some(PurposePermit {
            budget: Arc::clone(self),
            purpose,
        })
    }
}

impl Drop for PurposePermit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.budget.state.lock() {
            state.total = state.total.saturating_sub(1);
            if self.purpose != ChannelPurpose::CallSignalling {
                state.non_signalling = state.non_signalling.saturating_sub(1);
            }
            if let Some(count) = state.per_purpose.get_mut(&self.purpose) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.per_purpose.remove(&self.purpose);
                }
            }
        }
    }
}

/// Serialise a stream purpose header.
#[must_use]
pub fn purpose_header(purpose: ChannelPurpose) -> [u8; STREAM_PURPOSE_HEADER_BYTES] {
    let mut header = [0u8; STREAM_PURPOSE_HEADER_BYTES];
    header[..4].copy_from_slice(STREAM_PURPOSE_MAGIC);
    header[4] = purpose.to_wire_byte();
    header
}

/// Parse a stream purpose header. Bad magic or an unknown
/// purpose byte is refused, never guessed.
#[must_use]
pub fn parse_purpose_header(header: &[u8; STREAM_PURPOSE_HEADER_BYTES]) -> Option<ChannelPurpose> {
    if &header[..4] != STREAM_PURPOSE_MAGIC {
        return None;
    }
    ChannelPurpose::from_wire_byte(header[4])
}

/// Inbound connection admission: global + per-peer caps with
/// RAII permits. Rejection is immediate (the newest connection
/// is closed, established ones are never evicted), so a flood
/// cannot displace conversations already in progress, and a
/// legitimate peer whose send is rejected still has its
/// outbox retry — the same honest-failure path as a dead
/// endpoint, never a silent drop of an accepted frame.
#[derive(Debug, Default)]
struct Admission {
    state: Mutex<AdmissionState>,
}

#[derive(Debug, Default)]
struct AdmissionState {
    total: usize,
    per_peer: HashMap<EndpointId, usize>,
}

/// RAII admission slot; dropping it readmits the next peer.
#[derive(Debug)]
struct AdmissionPermit {
    admission: Arc<Admission>,
    peer: EndpointId,
}

impl Admission {
    fn try_admit(self: &Arc<Self>, peer: EndpointId) -> Option<AdmissionPermit> {
        let mut state = self.state.lock().ok()?;
        if state.total >= MAX_INBOUND_CONNECTIONS {
            return None;
        }
        let count = state.per_peer.get(&peer).copied().unwrap_or(0);
        if count >= MAX_INBOUND_CONNECTIONS_PER_PEER {
            return None;
        }
        state.total += 1;
        state.per_peer.insert(peer, count + 1);
        Some(AdmissionPermit {
            admission: Arc::clone(self),
            peer,
        })
    }

    fn in_use(&self) -> usize {
        self.state.lock().map_or(0, |state| state.total)
    }
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.admission.state.lock() {
            state.total = state.total.saturating_sub(1);
            if let Some(count) = state.per_peer.get_mut(&self.peer) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.per_peer.remove(&self.peer);
                }
            }
        }
    }
}

/// Magic prefix of every handshake frame payload (see
/// [`HandshakeFrame`]). A ratchet-encrypted message frame starts with
/// a random AEAD nonce, so it does not carry this prefix.
pub const HANDSHAKE_FRAME_MAGIC: &[u8; 6] = b"YZHSv1";

/// A session-handshake frame: one Noise/KEM handshake message carried
/// over iroh, instead of a ratchet-encrypted application message.
///
/// Wire layout: `HANDSHAKE_FRAME_MAGIC (6 bytes) || kind (1 byte:
/// 1 = initiate, 2 = respond) || handshake message bytes` (see
/// `aether-crypto` `noise::SessionHandshakeMessage1` /
/// `SessionHandshakeMessage2`). The handshake bytes themselves are
/// authenticated (Noise AEAD plus hybrid signatures); this frame only
/// routes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandshakeFrame {
    /// First handshake message, sent by the initiator.
    Initiate(Vec<u8>),
    /// Second handshake message, sent by the responder.
    Respond(Vec<u8>),
}

impl HandshakeFrame {
    /// Whether `bytes` look like a handshake frame (magic prefix).
    /// Used by the messaging layer to route a frame to the handshake
    /// state machine instead of the ratchet.
    #[must_use]
    pub fn is_handshake_frame(bytes: &[u8]) -> bool {
        bytes.len() >= HANDSHAKE_FRAME_MAGIC.len()
            && &bytes[..HANDSHAKE_FRAME_MAGIC.len()] == HANDSHAKE_FRAME_MAGIC
    }

    /// The handshake message bytes carried by this frame.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        match self {
            Self::Initiate(payload) | Self::Respond(payload) => payload,
        }
    }

    /// Serialise as `magic || kind || payload`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = HANDSHAKE_FRAME_MAGIC.to_vec();
        match self {
            Self::Initiate(payload) => {
                out.push(1);
                out.extend_from_slice(payload);
            }
            Self::Respond(payload) => {
                out.push(2);
                out.extend_from_slice(payload);
            }
        }
        out
    }

    /// Parse from [`HandshakeFrame::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes lack the magic prefix, have an
    /// unknown kind, or carry no payload.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if !Self::is_handshake_frame(bytes) {
            return Err(P2pError::Frame(
                "not a handshake frame: missing YZHSv1 magic".into(),
            ));
        }
        if bytes.len() > MAX_HANDSHAKE_FRAME_BYTES {
            return Err(P2pError::Frame("handshake frame too large".into()));
        }
        if bytes.len() < HANDSHAKE_FRAME_MAGIC.len() + 2 {
            return Err(P2pError::Frame(
                "handshake frame too short for kind + payload".into(),
            ));
        }
        let kind = bytes[HANDSHAKE_FRAME_MAGIC.len()];
        let payload = bytes[HANDSHAKE_FRAME_MAGIC.len() + 1..].to_vec();
        match kind {
            1 => Ok(Self::Initiate(payload)),
            2 => Ok(Self::Respond(payload)),
            other => Err(P2pError::Frame(format!(
                "unknown handshake frame kind {other}"
            ))),
        }
    }
}

/// An incoming frame received from a peer.
#[derive(Clone, Debug)]
pub struct IncomingFrame {
    /// The peer that sent the frame.
    pub peer: iroh::EndpointId,
    /// Raw frame payload.
    pub payload: Vec<u8>,
    /// slice2: stream purpose the frame arrived on, so the
    /// app can cross-check payload kind vs purpose (a peer
    /// mislabelling bulk as signalling to eat the reserve
    /// is dropped app-side, not just capped).
    pub purpose: ChannelPurpose,
}

impl IncomingFrame {
    /// Messaging-purpose frame (local injection paths).
    #[must_use]
    pub fn new(peer: iroh::EndpointId, payload: Vec<u8>) -> Self {
        Self {
            peer,
            payload,
            purpose: ChannelPurpose::Messaging,
        }
    }

    /// Frame with an explicit purpose.
    #[must_use]
    pub fn with_purpose(peer: iroh::EndpointId, payload: Vec<u8>, purpose: ChannelPurpose) -> Self {
        Self {
            peer,
            payload,
            purpose,
        }
    }
}

/// Protocol handler installed in the iroh `Router`. It accepts
/// bidirectional streams, reads length-prefixed frames and forwards
/// them to the application over an mpsc channel.
/// Per peer, freshest first; each address carries its own
/// last-seen instant so a fresh route never extends the
/// life of a stale sibling from an older connection.
type ObservedAddrs = Arc<Mutex<HashMap<EndpointId, Vec<(Instant, SocketAddr)>>>>;

#[derive(Clone)]
pub struct AetherProtocol {
    sender: mpsc::Sender<IncomingFrame>,
    /// Remote socket addresses observed on live connections,
    /// freshest first per peer. This is the peer's reflexive
    /// address as the NAT presented it — dialing it back is the
    /// serverless hole-punch path, and it updates the route on
    /// every incoming connection (accept = route learned).
    observed: ObservedAddrs,
    /// Fragment reassembly state (bounded; see `crate::fragment`).
    fragments: Arc<Mutex<ReassemblyPool<EndpointId>>>,
    /// Inbound connection admission caps (see [`Admission`]).
    admission: Arc<Admission>,
    /// Global inbound stream-task cap.
    stream_permits: Arc<tokio::sync::Semaphore>,
    /// Global inbound payload byte budget (see
    /// [`MAX_INBOUND_BUFFERED_BYTES`]).
    byte_budget: Arc<tokio::sync::Semaphore>,
    /// slice2: app-supplied cached trust gate, queried at
    /// accept and before every frame delivery. Default
    /// admits everyone as unknown (standalone/test nodes);
    /// the app installs its cache-backed gate at bind.
    trust_gate: Arc<RwLock<InboundTrustGate>>,
    /// slice2: unknown-peer byte sub-budget (see
    /// [`MAX_UNKNOWN_BUFFERED_BYTES`]), charged in addition
    /// to the global budget.
    unknown_byte_budget: Arc<tokio::sync::Semaphore>,
    /// slice2: global per-purpose stream budget with the
    /// signalling reserve.
    purpose_budget: Arc<PurposeBudget>,
    /// slice2: new-peer-connection events to the app.
    peer_events: mpsc::Sender<PeerConnectionEvent>,
    peer_event_receiver: Arc<Mutex<Option<mpsc::Receiver<PeerConnectionEvent>>>>,
    /// Last event emitted per peer (debounce), bounded.
    peer_event_last: Arc<Mutex<HashMap<EndpointId, Instant>>>,
}

// slice2: manual Debug (the trust-gate closure is not
// Debug); iroh's ProtocolHandler requires Debug.
impl std::fmt::Debug for AetherProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AetherProtocol").finish_non_exhaustive()
    }
}

impl AetherProtocol {
    /// Create a handler and the receiving end of its frame channel.
    #[must_use]
    pub fn new(buffer: usize) -> (Self, mpsc::Receiver<IncomingFrame>) {
        let (sender, receiver) = mpsc::channel(buffer);
        let (peer_events, peer_event_receiver) = mpsc::channel(256);
        (
            Self {
                sender,
                observed: Arc::new(Mutex::new(HashMap::new())),
                fragments: Arc::new(Mutex::new(ReassemblyPool::new())),
                admission: Arc::new(Admission::default()),
                stream_permits: Arc::new(tokio::sync::Semaphore::new(MAX_INBOUND_STREAMS)),
                byte_budget: Arc::new(tokio::sync::Semaphore::new(
                    MAX_INBOUND_BUFFERED_BYTES / BUDGET_UNIT_BYTES,
                )),
                trust_gate: Arc::new(RwLock::new(Arc::new(|_| {
                    InboundAdmission::Allow(PeerTrust::Unknown)
                }))),
                unknown_byte_budget: Arc::new(tokio::sync::Semaphore::new(
                    MAX_UNKNOWN_BUFFERED_BYTES / BUDGET_UNIT_BYTES,
                )),
                purpose_budget: PurposeBudget::global(),
                peer_events,
                peer_event_receiver: Arc::new(Mutex::new(Some(peer_event_receiver))),
                peer_event_last: Arc::new(Mutex::new(HashMap::new())),
            },
            receiver,
        )
    }

    /// Install the app's cached trust gate. Shared through
    /// every handler clone (the router's included), so
    /// installing after bind still governs the next accept.
    pub fn set_trust_gate(&self, gate: InboundTrustGate) {
        if let Ok(mut slot) = self.trust_gate.write() {
            *slot = gate;
        }
    }

    /// Current admission decision for `peer`. A poisoned
    /// gate lock fails to unknown (tightest budget), never
    /// to accepted.
    #[must_use]
    pub fn trust_admission(&self, peer: EndpointId) -> InboundAdmission {
        let gate = self
            .trust_gate
            .read()
            .map_or_else(|_| None, |slot| Some(Arc::clone(&slot)));
        gate.map_or(InboundAdmission::Allow(PeerTrust::Unknown), |gate| {
            gate(peer)
        })
    }

    /// Take the peer-event receiver (once; the node owns
    /// it and forwards events to the app).
    #[must_use]
    pub fn take_peer_event_receiver(&self) -> Option<mpsc::Receiver<PeerConnectionEvent>> {
        self.peer_event_receiver
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }

    /// Emit a debounced new-peer-connection event. Drops
    /// silently when the app is not draining (bounded
    /// channel): presence/sync catch-up also runs on the
    /// app tick, an event is a prompt, never the only path.
    pub fn emit_peer_event(
        &self,
        peer: EndpointId,
        direction: PeerConnectionDirection,
        trust: PeerTrust,
    ) {
        {
            let Ok(mut last) = self.peer_event_last.lock() else {
                return;
            };
            let now = Instant::now();
            if last
                .get(&peer)
                .is_some_and(|at| now.duration_since(*at) < PEER_EVENT_DEBOUNCE)
            {
                return;
            }
            if last.len() >= MAX_OBSERVED_PEERS
                && !last.contains_key(&peer)
                && let Some(oldest) = last.iter().min_by_key(|(_, at)| *at).map(|(id, _)| *id)
            {
                last.remove(&oldest);
            }
            last.insert(peer, now);
        }
        let _ = self.peer_events.try_send(PeerConnectionEvent {
            peer,
            direction,
            trust,
            observed_addrs: self.observed_addrs(&peer),
        });
    }

    /// Forget a peer's observed route (trust re-check found
    /// them banned after accept: the route learned from
    /// that connection must not stay dialable).
    fn forget_observed(&self, peer: &EndpointId) {
        if let Ok(mut map) = self.observed.lock() {
            map.remove(peer);
        }
    }

    /// Drop every observed route (network change: mappings
    /// peers opened toward our old egress do not admit
    /// traffic from the new one, so keeping them only
    /// heads the next dial with dead paths).
    pub fn clear_observed(&self) {
        if let Ok(mut map) = self.observed.lock() {
            map.clear();
        }
    }

    /// Unexpired observed routes for `peer`, freshest
    /// first, pruning expired entries (and the peer entry
    /// itself once empty) so stale routes neither dial
    /// nor linger in the bounded map.
    fn fresh_observed(&self, peer: &EndpointId) -> Vec<(Instant, SocketAddr)> {
        let Ok(mut map) = self.observed.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        let Some(entry) = map.get_mut(peer) else {
            return Vec::new();
        };
        entry.retain(|(seen, _)| now.duration_since(*seen) < OBSERVED_ROUTE_TTL);
        let fresh = entry.clone();
        if fresh.is_empty() {
            map.remove(peer);
        }
        fresh
    }

    /// Freshest observed remote addresses for `peer` (empty when
    /// the peer has never connected to us, or every route
    /// it opened toward us has expired).
    #[must_use]
    pub fn observed_addrs(&self, peer: &EndpointId) -> Vec<SocketAddr> {
        self.fresh_observed(peer)
            .into_iter()
            .map(|(_, addr)| addr)
            .collect()
    }

    /// Unexpired observed routes with their real last-seen
    /// time as epoch millis, freshest first. Ranking must
    /// stamp this, not dial time: re-stamping a 9-minute
    /// route as just-observed made it outrank genuinely
    /// fresh routes and live a second TTL in the ranker.
    #[must_use]
    pub fn observed_routes(&self, peer: &EndpointId, now_millis: u64) -> Vec<(SocketAddr, u64)> {
        let now = Instant::now();
        self.fresh_observed(peer)
            .into_iter()
            .map(|(seen, addr)| {
                let age_millis =
                    u64::try_from(now.duration_since(seen).as_millis()).unwrap_or(u64::MAX);
                (addr, now_millis.saturating_sub(age_millis))
            })
            .collect()
    }

    fn note_observed(&self, peer: EndpointId, connection: &Connection) {
        let addrs: Vec<SocketAddr> = connection
            .paths()
            .iter()
            .filter_map(|path| match path.remote_addr() {
                TransportAddr::Ip(addr) => Some(*addr),
                _ => None,
            })
            .collect();
        self.note_observed_addrs(peer, addrs);
    }

    fn note_observed_addrs(&self, peer: EndpointId, addrs: Vec<SocketAddr>) {
        if addrs.is_empty() {
            return;
        }
        if let Ok(mut map) = self.observed.lock() {
            let now = Instant::now();
            // Bound the map: a new peer at capacity first
            // sheds fully-expired entries, then evicts the
            // least recently observed entry, never a fresh
            // route.
            if !map.contains_key(&peer) && map.len() >= MAX_OBSERVED_PEERS {
                map.retain(|_, entry| {
                    entry
                        .iter()
                        .any(|(seen, _)| now.duration_since(*seen) < OBSERVED_ROUTE_TTL)
                });
                if map.len() >= MAX_OBSERVED_PEERS
                    && let Some(oldest) = map
                        .iter()
                        .min_by_key(|(_, entry)| entry.first().map(|(seen, _)| *seen))
                        .map(|(id, _)| *id)
                {
                    map.remove(&oldest);
                }
            }
            let entry = map.entry(peer).or_default();
            // Expired siblings die here too: this connection
            // re-proves only the addresses it arrived on.
            entry.retain(|(seen, _)| now.duration_since(*seen) < OBSERVED_ROUTE_TTL);
            for addr in addrs {
                entry.retain(|(_, a)| *a != addr);
                entry.insert(0, (now, addr));
            }
            entry.truncate(MAX_OBSERVED_PER_PEER);
        }
    }

    /// Inbound connections currently admitted (diagnostics).
    #[must_use]
    pub fn inbound_connections(&self) -> usize {
        self.admission.in_use()
    }

    /// Deliver a frame into the same channel the transport uses, as
    /// if it had arrived over iroh. This is the in-memory delivery
    /// path for environments where UDP is blocked (the handshake
    /// bytes themselves are still the real Noise/KEM handshake; only
    /// the transport hop is local). Returns `false` when the
    /// application has dropped the receiver.
    pub async fn inject_frame(&self, frame: IncomingFrame) -> bool {
        // Same bounds as the wire path: an injected frame must
        // not bypass the trust gate, the size cap or the
        // byte budget.
        let trust = match self.trust_admission(frame.peer) {
            InboundAdmission::Allow(trust) => trust,
            InboundAdmission::RefuseBanned | InboundAdmission::RefuseOnlyAccepted => {
                return false;
            }
        };
        // slice2: purpose must be allowed for this trust.
        if !channel_allowed(trust, frame.purpose) {
            return false;
        }
        if frame.payload.is_empty()
            || frame.payload.len() > crate::fragment::MAX_MESSAGE_BYTES
            || (trust.is_tight() && frame.payload.len() > MAX_UNKNOWN_FRAME_BYTES)
        {
            return false;
        }
        let units = budget_units(frame.payload.len());
        let Ok(_permit) = acquire_budget(&self.byte_budget, units).await else {
            return false;
        };
        self.sender.send(frame).await.is_ok()
    }
}

/// Budget units for `bytes`, clamped to the whole budget so a
/// single legitimate payload larger than the budget (a
/// reassembled message up to the per-peer fragment cap) can
/// still proceed once the budget is empty instead of waiting
/// for permits that can never exist.
fn budget_units(bytes: usize) -> u32 {
    let units = bytes.div_ceil(BUDGET_UNIT_BYTES);
    u32::try_from(units.min(MAX_INBOUND_BUFFERED_BYTES / BUDGET_UNIT_BYTES)).unwrap_or(u32::MAX)
}

/// Acquire `units` of inbound byte budget, waiting at most
/// [`FRAME_READ_TIMEOUT`] — backpressure first, honest reset
/// after, never unbounded buffering.
async fn acquire_budget(
    budget: &Arc<tokio::sync::Semaphore>,
    units: u32,
) -> Result<tokio::sync::OwnedSemaphorePermit> {
    if units == 0 {
        // Still return a permit-shaped guard with no units.
        return budget
            .clone()
            .acquire_many_owned(0)
            .await
            .map_err(|_| P2pError::Frame("inbound byte budget closed".into()));
    }
    tokio::time::timeout(FRAME_READ_TIMEOUT, budget.clone().acquire_many_owned(units))
        .await
        .map_err(|_| P2pError::Frame("inbound byte budget exhausted".into()))?
        .map_err(|_| P2pError::Frame("inbound byte budget closed".into()))
}

impl ProtocolHandler for AetherProtocol {
    #[expect(
        clippy::too_many_lines,
        reason = "one linear accept loop: trust gate, admission, purpose budget, reassembly, delivery"
    )]
    async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
        let peer = connection.remote_id();
        // slice2 trust gate first, before admission state or
        // route learning: a banned peer (or, with "only
        // accepted contacts can connect" on, a stranger) is
        // closed at accept and note_observed never runs, so
        // their reflexive address is not learned or dialled.
        let trust = match self.trust_admission(peer) {
            InboundAdmission::Allow(trust) => trust,
            InboundAdmission::RefuseBanned => {
                warn!("inbound connection from {peer} refused: banned");
                connection.close(VarInt::from_u32(5), b"banned");
                return Ok(());
            }
            InboundAdmission::RefuseOnlyAccepted => {
                warn!("inbound connection from {peer} refused: only accepted contacts can connect");
                connection.close(VarInt::from_u32(6), b"only accepted contacts");
                return Ok(());
            }
        };
        // Admission before any per-connection state: over the
        // global or per-peer cap the newest connection is
        // closed at once and learns no route into our maps.
        let Some(_admission) = self.admission.try_admit(peer) else {
            warn!(
                "inbound connection from {peer} rejected: admission limit ({MAX_INBOUND_CONNECTIONS} total / {MAX_INBOUND_CONNECTIONS_PER_PEER} per peer)"
            );
            connection.close(VarInt::from_u32(1), b"admission limit");
            return Ok(());
        };
        self.note_observed(peer, &connection);
        self.emit_peer_event(peer, PeerConnectionDirection::Inbound, trust);
        // Multi-stream: one connection, many streams (connection
        // reuse / simultaneous dial both need this). Bounded per
        // connection and globally so a peer cannot pin unbounded
        // tasks; excess streams are refused individually, the
        // connection and its in-flight streams survive. Unknown
        // peers get the tighter per-connection budget.
        let stream_cap = if trust.is_tight() {
            MAX_UNKNOWN_STREAMS_PER_CONNECTION
        } else {
            MAX_STREAMS_PER_CONNECTION
        };
        let semaphore = Arc::new(tokio::sync::Semaphore::new(stream_cap));
        let purpose_budget = PurposeBudget::per_connection(trust);
        loop {
            let accepted =
                tokio::time::timeout(CONNECTION_IDLE_TIMEOUT, connection.accept_bi()).await;
            let (mut send, mut recv) = match accepted {
                Ok(Ok(streams)) => streams,
                Ok(Err(_)) => break,
                Err(_) => {
                    // Idle: close only when no stream is active,
                    // so a long transfer on one stream is never
                    // cut for opening no new stream.
                    if semaphore.available_permits() >= stream_cap {
                        connection.close(VarInt::from_u32(2), b"idle");
                        break;
                    }
                    continue;
                }
            };
            let (Ok(permit), Ok(global_permit)) = (
                semaphore.clone().try_acquire_owned(),
                self.stream_permits.clone().try_acquire_owned(),
            ) else {
                warn!("peer {peer} stream refused: stream limit reached");
                // Refuse explicitly (reset + stop) so the
                // sender's write/drain fails honestly instead
                // of buffering into a dropped stream and
                // reporting success for a frame nobody read.
                let _ = send.reset(VarInt::from_u32(3));
                let _ = recv.stop(VarInt::from_u32(3));
                continue;
            };
            self.note_observed(peer, &connection);
            let handler = self.clone();
            let purpose_budget = Arc::clone(&purpose_budget);
            tokio::spawn(async move {
                let _permit = permit;
                let _global_permit = global_permit;
                // Clean EOF finishes our send side; a read
                // error or a dead application channel resets
                // it, so the sender's drain sees the failure
                // instead of a clean finish for a frame that
                // was never delivered.
                let mut clean = false;
                // slice2: purpose header first. A stream with
                // no/invalid header, a purpose this trust level
                // may not open, or no purpose-budget slot is
                // refused before any frame byte is buffered.
                let purpose = match read_purpose_header(&mut recv).await {
                    Ok(Some(purpose)) => purpose,
                    Ok(None) => {
                        // Opened and closed with nothing: clean.
                        let _ = send.finish();
                        return;
                    }
                    Err(e) => {
                        warn!("peer {peer} stream refused: {e}");
                        let _ = send.reset(VarInt::from_u32(7));
                        let _ = recv.stop(VarInt::from_u32(7));
                        return;
                    }
                };
                let trust_now = match handler.trust_admission(peer) {
                    InboundAdmission::Allow(trust) => trust,
                    InboundAdmission::RefuseBanned | InboundAdmission::RefuseOnlyAccepted => {
                        handler.forget_observed(&peer);
                        let _ = send.reset(VarInt::from_u32(5));
                        let _ = recv.stop(VarInt::from_u32(5));
                        return;
                    }
                };
                if !channel_allowed(trust_now, purpose) {
                    warn!(
                        "peer {peer} stream refused: purpose {purpose:?} not allowed for {trust_now:?}"
                    );
                    let _ = send.reset(VarInt::from_u32(8));
                    let _ = recv.stop(VarInt::from_u32(8));
                    return;
                }
                let (Some(_purpose_permit), Some(_global_purpose_permit)) = (
                    purpose_budget.try_acquire(purpose),
                    handler.purpose_budget.try_acquire(purpose),
                ) else {
                    warn!("peer {peer} stream refused: purpose {purpose:?} cap reached");
                    let _ = send.reset(VarInt::from_u32(9));
                    let _ = recv.stop(VarInt::from_u32(9));
                    return;
                };
                loop {
                    // Trust is re-checked before every frame
                    // (the first frame included): a block or
                    // setting change that lands mid-connection
                    // stops delivery on the next frame.
                    let trust = match handler.trust_admission(peer) {
                        InboundAdmission::Allow(trust) => trust,
                        InboundAdmission::RefuseBanned | InboundAdmission::RefuseOnlyAccepted => {
                            handler.forget_observed(&peer);
                            break;
                        }
                    };
                    if !channel_allowed(trust, purpose) {
                        break;
                    }
                    let unknown = trust.is_tight();
                    let budgets: Vec<Arc<tokio::sync::Semaphore>> = if unknown {
                        vec![
                            Arc::clone(&handler.byte_budget),
                            Arc::clone(&handler.unknown_byte_budget),
                        ]
                    } else {
                        vec![Arc::clone(&handler.byte_budget)]
                    };
                    let max_frame = if unknown {
                        MAX_UNKNOWN_FRAME_BYTES
                    } else {
                        MAX_FRAME_BYTES
                    };
                    let (frame, mut budget_permit) =
                        match Box::pin(read_frame_budgeted(&mut recv, &budgets, max_frame)).await {
                            Ok(Some(frame)) => frame,
                            Ok(None) => {
                                clean = true;
                                break;
                            }
                            Err(_) => break,
                        };
                    if frame.is_empty() {
                        continue; // empty frames carry nothing; drop
                    }
                    // Re-check after the read, before delivery:
                    // the block may have landed while the frame
                    // was in flight.
                    match handler.trust_admission(peer) {
                        InboundAdmission::Allow(trust) if channel_allowed(trust, purpose) => {}
                        _ => {
                            handler.forget_observed(&peer);
                            break;
                        }
                    }
                    // Fragmented payloads are reassembled here;
                    // whole frames (the fast path) pass through.
                    // Unknown peers may not fragment: first
                    // contact frames travel whole, and reassembly
                    // state is exactly what a stranger flood
                    // would pin.
                    let payload = if Fragment::is_fragment(&frame) {
                        if unknown {
                            warn!("fragment from unknown peer {peer} refused");
                            break;
                        }
                        let fragment = match Fragment::from_bytes(&frame) {
                            Ok(fragment) => fragment,
                            Err(e) => {
                                warn!("bad fragment from {peer}: {e}");
                                continue;
                            }
                        };
                        let complete = handler
                            .fragments
                            .lock()
                            .map_err(|_| P2pError::Frame("reassembly lock poisoned".into()))
                            .and_then(|mut pool| pool.accept(&peer, fragment));
                        match complete {
                            Ok(Some(payload)) => {
                                // The fragment frame's permit is
                                // released; the completed payload
                                // (far larger) takes its own budget
                                // before queueing to the app.
                                drop(budget_permit);
                                match acquire_budget(
                                    &handler.byte_budget,
                                    budget_units(payload.len()),
                                )
                                .await
                                {
                                    Ok(permit) => {
                                        budget_permit = vec![permit];
                                        payload
                                    }
                                    Err(e) => {
                                        warn!("reassembled payload from {peer}: {e}");
                                        break;
                                    }
                                }
                            }
                            Ok(None) => continue,
                            Err(e) => {
                                warn!("fragment reassembly from {peer}: {e}");
                                continue;
                            }
                        }
                    } else {
                        frame
                    };
                    let delivered = handler
                        .sender
                        .send(IncomingFrame {
                            peer,
                            payload,
                            purpose,
                        }) // slice2
                        .await
                        .is_ok();
                    drop(budget_permit);
                    if !delivered {
                        break;
                    }
                }
                if clean {
                    let _ = send.finish();
                } else {
                    let _ = send.reset(VarInt::from_u32(4));
                    let _ = recv.stop(VarInt::from_u32(4));
                }
            });
        }
        let _ = connection.closed().await;
        Ok(())
    }
}

/// Read a stream purpose header. `Ok(None)` is a clean EOF
/// before any header byte (stream opened and closed empty).
async fn read_purpose_header(
    recv: &mut iroh::endpoint::RecvStream,
) -> Result<Option<ChannelPurpose>> {
    let mut header = [0u8; STREAM_PURPOSE_HEADER_BYTES];
    let first = tokio::time::timeout(
        FRAME_READ_TIMEOUT,
        tokio::io::AsyncReadExt::read(&mut *recv, &mut header[..1]),
    )
    .await
    .map_err(|_| P2pError::Frame("purpose header timed out".into()))?
    .map_err(|e| P2pError::Frame(e.to_string()))?;
    if first == 0 {
        return Ok(None);
    }
    tokio::time::timeout(
        FRAME_READ_TIMEOUT,
        tokio::io::AsyncReadExt::read_exact(&mut *recv, &mut header[1..]),
    )
    .await
    .map_err(|_| P2pError::Frame("purpose header timed out".into()))?
    .map_err(|e| P2pError::Frame(format!("purpose header truncated: {e}")))?;
    parse_purpose_header(&header)
        .map(Some)
        .ok_or_else(|| P2pError::Frame("bad stream purpose header".into()))
}

/// Write a stream purpose header (sender side, first bytes
/// on every stream).
///
/// # Errors
/// On write failure or stall.
pub async fn write_purpose_header(
    send: &mut iroh::endpoint::SendStream,
    purpose: ChannelPurpose,
) -> Result<()> {
    tokio::time::timeout(
        FRAME_WRITE_TIMEOUT,
        send.write_all(&purpose_header(purpose)),
    )
    .await
    .map_err(|_| P2pError::Transport("purpose header write timed out".into()))?
    .map_err(|e| P2pError::Transport(e.to_string()))
}

/// Read one length-prefixed frame from a stream.
/// Returns `Ok(None)` on clean EOF before any frame bytes.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn read_frame(recv: &mut iroh::endpoint::RecvStream) -> Result<Option<Vec<u8>>> {
    Box::pin(read_frame_inner(recv, &[], MAX_FRAME_BYTES))
        .await
        .map(|frame| frame.map(|(payload, _permit)| payload))
}

/// [`read_frame`] charging every budget in `budgets`
/// incrementally as payload bytes arrive (global, plus the
/// unknown-peer sub-budget for strangers); the returned
/// permits must be held until the payload is queued to
/// the application. `max_frame_bytes` is the trust-level
/// frame cap.
async fn read_frame_budgeted(
    recv: &mut iroh::endpoint::RecvStream,
    budgets: &[Arc<tokio::sync::Semaphore>],
    max_frame_bytes: usize,
) -> Result<Option<(Vec<u8>, Vec<tokio::sync::OwnedSemaphorePermit>)>> {
    Box::pin(read_frame_inner(recv, budgets, max_frame_bytes)).await
}

async fn read_frame_inner(
    recv: &mut iroh::endpoint::RecvStream,
    budgets: &[Arc<tokio::sync::Semaphore>],
    max_frame_bytes: usize,
) -> Result<Option<(Vec<u8>, Vec<tokio::sync::OwnedSemaphorePermit>)>> {
    // Idle timeout per read (see FRAME_READ_TIMEOUT): total
    // frame duration is unbounded while bytes keep arriving.
    // The first header byte is read separately so a clean EOF
    // between frames (`Ok(None)`) is never confused with a
    // truncated header (1-3 bytes then FIN), which is an
    // error: `read_exact` reports both as UnexpectedEof.
    let mut len_buf = [0u8; 4];
    let first = tokio::time::timeout(
        FRAME_READ_TIMEOUT,
        tokio::io::AsyncReadExt::read(&mut *recv, &mut len_buf[..1]),
    )
    .await
    .map_err(|_| P2pError::Frame("frame read timed out (slow-loris?)".into()))?
    .map_err(|e| P2pError::Frame(e.to_string()))?;
    if first == 0 {
        return Ok(None);
    }
    tokio::time::timeout(
        FRAME_READ_TIMEOUT,
        tokio::io::AsyncReadExt::read_exact(&mut *recv, &mut len_buf[1..]),
    )
    .await
    .map_err(|_| P2pError::Frame("frame read timed out (slow-loris?)".into()))?
    .map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            P2pError::Frame("frame header truncated by peer".into())
        } else {
            P2pError::Frame(e.to_string())
        }
    })?;
    let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
    if len > max_frame_bytes {
        return Err(P2pError::Frame(format!(
            "frame too large: {len} bytes (max {max_frame_bytes})"
        )));
    }
    // Incremental read: never pre-allocate the claimed length, so
    // a header claiming 64 MiB costs only what actually arrives.
    // Budget permits are likewise acquired per 64 KiB actually
    // about to be buffered, never for the claimed length.
    let mut payload = Vec::with_capacity(len.min(64 * 1024));
    let mut permits: Vec<tokio::sync::OwnedSemaphorePermit> = Vec::new();
    let mut units_acquired = 0usize;
    let mut remaining = len;
    let mut chunk = vec![0u8; 64 * 1024].into_boxed_slice();
    let started = Instant::now();
    while remaining > 0 {
        // Minimum-progress floor: the per-read idle timeout
        // alone lets a peer trickle 1 byte per 119 s and pin a
        // stream task (and its budget) for years. After a
        // FRAME_READ_TIMEOUT grace, the frame must average at
        // least 1 KiB/s — far below any real link, far above a
        // trickle. Large frames on slow links still pass: the
        // allowance scales with bytes delivered.
        let elapsed = started.elapsed();
        if elapsed > FRAME_READ_TIMEOUT {
            let required = usize::try_from(
                elapsed
                    .saturating_sub(FRAME_READ_TIMEOUT)
                    .as_secs()
                    .saturating_mul(1024),
            )
            .unwrap_or(usize::MAX);
            if payload.len() < required.min(len) {
                return Err(P2pError::Frame(
                    "frame read below minimum progress rate (slow-loris?)".into(),
                ));
            }
        }
        let want = remaining.min(chunk.len());
        if !budgets.is_empty() {
            let units_needed = (payload.len() + want).div_ceil(BUDGET_UNIT_BYTES);
            while units_acquired < units_needed {
                for budget in budgets {
                    permits.push(acquire_budget(budget, 1).await?);
                }
                units_acquired += 1;
            }
        }
        let n = tokio::time::timeout(
            FRAME_READ_TIMEOUT,
            tokio::io::AsyncReadExt::read(&mut *recv, &mut chunk[..want]),
        )
        .await
        .map_err(|_| P2pError::Frame("frame read timed out (slow-loris?)".into()))?
        .map_err(|e| P2pError::Frame(e.to_string()))?;
        if n == 0 {
            return Err(P2pError::Frame("frame truncated by peer".into()));
        }
        payload.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }
    Ok(Some((payload, permits)))
}

/// Write one length-prefixed frame to a stream.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn write_frame(send: &mut iroh::endpoint::SendStream, payload: &[u8]) -> Result<()> {
    // Empty frames are dropped by the receiving handler, so
    // writing one would report success for a payload that is
    // never delivered. Reject it here, honestly.
    if payload.is_empty() {
        return Err(P2pError::Frame("empty frame payload".into()));
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(P2pError::Frame(format!(
            "frame too large: {} bytes (max {MAX_FRAME_BYTES})",
            payload.len()
        )));
    }
    let len =
        u32::try_from(payload.len()).map_err(|_| P2pError::Frame("frame too large".into()))?;
    // Chunked with a per-chunk stall timeout (see
    // FRAME_WRITE_TIMEOUT): one `write_all` of a large frame
    // to a peer that stopped reading would otherwise block
    // the sending task forever, while a steadily draining
    // slow link never trips the per-chunk bound.
    let started = Instant::now();
    let mut written = 0usize;
    for chunk in std::iter::once(&len.to_be_bytes()[..]).chain(payload.chunks(64 * 1024)) {
        // Same minimum-progress floor as the read side: a peer
        // draining 1 byte per timeout window must not pin the
        // sending task indefinitely.
        let elapsed = started.elapsed();
        if elapsed > FRAME_WRITE_TIMEOUT {
            let required = usize::try_from(
                elapsed
                    .saturating_sub(FRAME_WRITE_TIMEOUT)
                    .as_secs()
                    .saturating_mul(1024),
            )
            .unwrap_or(usize::MAX);
            if written < required.min(payload.len()) {
                return Err(P2pError::Transport(
                    "frame write below minimum progress rate (peer not reading?)".into(),
                ));
            }
        }
        written += chunk.len();
        tokio::time::timeout(FRAME_WRITE_TIMEOUT, send.write_all(chunk))
            .await
            .map_err(|_| P2pError::Transport("frame write timed out (peer not reading?)".into()))?
            .map_err(|e| P2pError::Transport(e.to_string()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_frame_round_trips_both_kinds() {
        let initiate = HandshakeFrame::Initiate(vec![1, 2, 3]);
        let respond = HandshakeFrame::Respond(vec![9, 8, 7, 6]);
        assert_eq!(
            HandshakeFrame::from_bytes(&initiate.to_bytes()).unwrap(),
            initiate
        );
        assert_eq!(
            HandshakeFrame::from_bytes(&respond.to_bytes()).unwrap(),
            respond
        );
        assert_eq!(initiate.payload(), &[1, 2, 3]);
        assert_eq!(respond.payload(), &[9, 8, 7, 6]);
        assert!(HandshakeFrame::is_handshake_frame(&initiate.to_bytes()));
        assert!(HandshakeFrame::is_handshake_frame(&respond.to_bytes()));
        // Ordinary payloads are not handshake frames.
        assert!(!HandshakeFrame::is_handshake_frame(b"hello frame"));
        assert!(!HandshakeFrame::is_handshake_frame(&[]));
        assert!(!HandshakeFrame::is_handshake_frame(b"YZHSv"));
    }

    #[test]
    fn handshake_frame_rejects_bad_bytes() {
        assert!(HandshakeFrame::from_bytes(b"hello frame").is_err());
        assert!(HandshakeFrame::from_bytes(&[]).is_err());
        // Magic only, no kind or payload.
        assert!(HandshakeFrame::from_bytes(HANDSHAKE_FRAME_MAGIC).is_err());
        let mut bad_kind = HANDSHAKE_FRAME_MAGIC.to_vec();
        bad_kind.push(7);
        bad_kind.push(0);
        assert!(HandshakeFrame::from_bytes(&bad_kind).is_err());
        // Magic + kind, but no payload.
        let mut no_payload = HANDSHAKE_FRAME_MAGIC.to_vec();
        no_payload.push(1);
        assert!(HandshakeFrame::from_bytes(&no_payload).is_err());
    }

    fn peer_id(byte: u8) -> EndpointId {
        // EndpointId is an Ed25519 public key; arbitrary bytes
        // may not be a valid point, so derive from a secret.
        iroh::SecretKey::from_bytes(&[byte; 32]).public()
    }

    #[test]
    fn admission_caps_per_peer_and_releases_on_drop() {
        let admission = Arc::new(Admission::default());
        let peer = peer_id(1);
        let mut permits = Vec::new();
        for _ in 0..MAX_INBOUND_CONNECTIONS_PER_PEER {
            permits.push(admission.try_admit(peer).expect("within per-peer cap"));
        }
        assert_eq!(permits.len(), MAX_INBOUND_CONNECTIONS_PER_PEER);
        assert!(admission.try_admit(peer).is_none(), "per-peer cap holds");
        let _other = admission
            .try_admit(peer_id(2))
            .expect("other peer admitted");
        assert_eq!(admission.in_use(), MAX_INBOUND_CONNECTIONS_PER_PEER + 1);
        permits.pop();
        assert!(admission.try_admit(peer).is_some(), "dropped slot readmits");
    }

    #[test]
    fn admission_caps_globally_across_peers() {
        let admission = Arc::new(Admission::default());
        let mut permits = Vec::new();
        // Fill the global budget with distinct peers, each under
        // the per-peer cap: minting fresh ids must not help.
        for i in 0..MAX_INBOUND_CONNECTIONS {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&u64::try_from(i + 1).unwrap().to_be_bytes());
            let peer = iroh::SecretKey::from_bytes(&seed).public();
            permits.push(admission.try_admit(peer).expect("within global cap"));
        }
        assert_eq!(permits.len(), MAX_INBOUND_CONNECTIONS);
        assert!(
            admission.try_admit(peer_id(200)).is_none(),
            "global cap holds"
        );
        permits.clear();
        assert_eq!(admission.in_use(), 0);
        assert!(admission.try_admit(peer_id(200)).is_some());
    }

    #[test]
    fn observed_map_evicts_oldest_at_capacity() {
        let (handler, _receiver) = AetherProtocol::new(8);
        let addr: SocketAddr = "192.0.2.1:42420".parse().unwrap();
        for i in 0..MAX_OBSERVED_PEERS {
            let byte = u8::try_from(i % 251 + 1).unwrap();
            // Distinct ids via secret bytes are limited to 256;
            // vary two bytes for uniqueness.
            let mut seed = [0u8; 32];
            seed[0] = byte;
            seed[1] = u8::try_from(i / 251).unwrap();
            let peer = iroh::SecretKey::from_bytes(&seed).public();
            handler.note_observed_addrs(peer, vec![addr]);
        }
        let extra = peer_id(77);
        handler.note_observed_addrs(extra, vec![addr]);
        let map = handler.observed.lock().unwrap();
        assert_eq!(map.len(), MAX_OBSERVED_PEERS, "map stays bounded");
        assert!(map.contains_key(&extra), "newest route kept");
    }

    #[test]
    fn observed_routes_expire_per_address_and_clear() {
        let (handler, _receiver) = AetherProtocol::new(8);
        let peer = peer_id(9);
        let fresh: SocketAddr = "192.0.2.1:42420".parse().unwrap();
        let stale: SocketAddr = "192.0.2.2:50000".parse().unwrap();
        handler.note_observed_addrs(peer, vec![stale, fresh]);
        // Backdate only the stale sibling past the TTL: the
        // fresh route must survive, the stale one must not
        // be served (or kept) on the fresh one's credit.
        let Some(expired) = Instant::now().checked_sub(OBSERVED_ROUTE_TTL + Duration::from_secs(1))
        else {
            return; // monotonic clock younger than the TTL
        };
        {
            let mut map = handler.observed.lock().unwrap();
            for (seen, addr) in map.get_mut(&peer).unwrap() {
                if *addr == stale {
                    *seen = expired;
                }
            }
        }
        assert_eq!(handler.observed_addrs(&peer), vec![fresh]);
        assert_eq!(handler.observed.lock().unwrap()[&peer].len(), 1);
        // Real seen-at: a route observed a minute ago
        // reports ~a minute ago, never dial time.
        let Some(minute_ago) = Instant::now().checked_sub(Duration::from_secs(60)) else {
            return;
        };
        handler.observed.lock().unwrap().get_mut(&peer).unwrap()[0].0 = minute_ago;
        let routes = handler.observed_routes(&peer, 1_000_000);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].0, fresh);
        assert!(
            (939_000..=940_000).contains(&routes[0].1),
            "seen_at is real: {}",
            routes[0].1
        );
        handler.clear_observed();
        assert_eq!(handler.observed_addrs(&peer), Vec::<SocketAddr>::new());
    }

    #[tokio::test]
    async fn protocol_inject_frame_delivers_to_receiver() {
        let (handler, mut receiver) = AetherProtocol::new(8);
        let peer = iroh::EndpointId::from_bytes(&[3u8; 32]).unwrap();
        assert!(
            handler
                .inject_frame(IncomingFrame {
                    peer,
                    payload: HandshakeFrame::Initiate(vec![1, 2, 3]).to_bytes(),
                    purpose: ChannelPurpose::Messaging, // slice2
                })
                .await
        );
        let frame = receiver.recv().await.expect("injected frame arrives");
        assert_eq!(frame.peer, peer);
        assert_eq!(
            HandshakeFrame::from_bytes(&frame.payload).unwrap(),
            HandshakeFrame::Initiate(vec![1, 2, 3])
        );
    }

    #[test]
    fn purpose_header_round_trips_and_refuses_garbage() {
        for purpose in ChannelPurpose::ALL {
            assert_eq!(
                parse_purpose_header(&purpose_header(purpose)),
                Some(purpose)
            );
        }
        // Old aether/1 stream: first frame length bytes are
        // not a purpose header.
        assert_eq!(parse_purpose_header(&[0, 0, 0, 5, b'h']), None);
        let mut bad = purpose_header(ChannelPurpose::Messaging);
        bad[4] = 99;
        assert_eq!(parse_purpose_header(&bad), None);
        assert_eq!(ALPN, b"aether/2");
    }

    #[test]
    fn purpose_budget_signalling_reserve_and_caps() {
        // Small budget with the same shape as production:
        // non-signalling aggregate below total.
        let budget = Arc::new(PurposeBudget {
            state: Mutex::new(PurposeBudgetState::default()),
            total_cap: 6,
            non_signalling_cap: 4,
            per_purpose_cap: |purpose| match purpose {
                ChannelPurpose::BulkTransfer => 3,
                _ => 6,
            },
        });
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(budget.try_acquire(ChannelPurpose::BulkTransfer).unwrap());
        }
        // Per-purpose cap: a fourth bulk stream is refused
        // even though aggregate room remains.
        assert!(budget.try_acquire(ChannelPurpose::BulkTransfer).is_none());
        held.push(budget.try_acquire(ChannelPurpose::Messaging).unwrap());
        // Non-signalling aggregate full: more messaging refused…
        assert!(budget.try_acquire(ChannelPurpose::Messaging).is_none());
        // …but signalling still has its reserved slots.
        held.push(budget.try_acquire(ChannelPurpose::CallSignalling).unwrap());
        held.push(budget.try_acquire(ChannelPurpose::CallSignalling).unwrap());
        // Total cap binds signalling too.
        assert!(budget.try_acquire(ChannelPurpose::CallSignalling).is_none());
        // Dropping frees exactly one slot.
        held.pop();
        assert!(budget.try_acquire(ChannelPurpose::CallSignalling).is_some());
    }

    #[test]
    fn unknown_peer_budget_is_tighter() {
        let budget = PurposeBudget::per_connection(PeerTrust::Unknown);
        let mut held = Vec::new();
        for _ in 0..MAX_UNKNOWN_STREAMS_PER_CONNECTION {
            held.push(budget.try_acquire(ChannelPurpose::Messaging).unwrap());
        }
        assert!(budget.try_acquire(ChannelPurpose::Messaging).is_none());
        const {
            assert!(MAX_UNKNOWN_FRAME_BYTES < MAX_FRAME_BYTES);
            assert!(MAX_UNKNOWN_BUFFERED_BYTES < MAX_INBOUND_BUFFERED_BYTES);
        }
    }

    #[tokio::test]
    async fn trust_gate_refuses_banned_and_only_accepted_inject() {
        let (handler, mut receiver) = AetherProtocol::new(8);
        let peer = peer_id(9);
        handler.set_trust_gate(Arc::new(move |id| {
            if id == peer {
                InboundAdmission::RefuseBanned
            } else {
                InboundAdmission::Allow(PeerTrust::Unknown)
            }
        }));
        assert!(
            !handler
                .inject_frame(IncomingFrame {
                    peer,
                    payload: vec![1],
                    purpose: ChannelPurpose::Messaging, // slice2
                })
                .await,
            "banned peer frame must not be delivered"
        );
        assert!(receiver.try_recv().is_err());
        // Unknown oversized frame refused under the sub-budget cap.
        let stranger = peer_id(10);
        assert!(
            !handler
                .inject_frame(IncomingFrame {
                    peer: stranger,
                    payload: vec![0u8; MAX_UNKNOWN_FRAME_BYTES + 1],
                    purpose: ChannelPurpose::Messaging, // slice2
                })
                .await
        );
    }

    // slice2/slice9: bulk-transfer tag gate at transport
    // depth — unknown peer BulkTransfer refused before
    // payload, accepted admitted with purpose carried.
    #[tokio::test]
    async fn bulk_purpose_gate_refuses_unknown_admits_accepted() {
        let (handler, mut receiver) = AetherProtocol::new(8);
        let accepted = peer_id(21);
        handler.set_trust_gate(Arc::new(move |id| {
            if id == accepted {
                InboundAdmission::Allow(PeerTrust::Accepted)
            } else {
                InboundAdmission::Allow(PeerTrust::Unknown)
            }
        }));
        let stranger = peer_id(22);
        assert!(
            !handler
                .inject_frame(IncomingFrame::with_purpose(
                    stranger,
                    vec![1],
                    ChannelPurpose::BulkTransfer,
                ))
                .await,
            "unknown bulk stream must be refused"
        );
        assert!(receiver.try_recv().is_err());
        assert!(
            handler
                .inject_frame(IncomingFrame::with_purpose(
                    accepted,
                    vec![1],
                    ChannelPurpose::BulkTransfer,
                ))
                .await
        );
        assert_eq!(
            receiver.recv().await.unwrap().purpose,
            ChannelPurpose::BulkTransfer
        );
    }

    #[tokio::test]
    async fn peer_events_debounce_per_peer() {
        let (handler, _receiver) = AetherProtocol::new(8);
        let mut events = handler.take_peer_event_receiver().unwrap();
        let peer = peer_id(11);
        handler.emit_peer_event(peer, PeerConnectionDirection::Inbound, PeerTrust::Accepted);
        handler.emit_peer_event(peer, PeerConnectionDirection::Inbound, PeerTrust::Accepted);
        let event = events.recv().await.expect("first event");
        assert_eq!(event.peer, peer);
        assert_eq!(event.direction, PeerConnectionDirection::Inbound);
        assert!(events.try_recv().is_err(), "second event debounced");
    }
}
