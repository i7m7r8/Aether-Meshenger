//! The aether wire protocol over iroh.
//!
//! One ALPN, one frame format:
//! ```text
//! frame = length_u32_be (payload length, max 64 MiB) || payload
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
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iroh::{
    EndpointId, TransportAddr,
    endpoint::{Connection, VarInt},
    protocol::{AcceptError, ProtocolHandler},
};
use tokio::sync::mpsc;
use tracing::warn;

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
/// forever; 8192 entries is a few hundred KiB.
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
pub const FRAME_READ_TIMEOUT: Duration = Duration::from_secs(120);
/// Idle window between frame bytes written: a peer that stops
/// reading (flow window full, app wedged) must not pin the
/// sending task forever. Per chunk, not per frame — a large
/// frame draining steadily over a slow link is never cut for
/// its total duration.
pub const FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(120);
/// Observed peer addresses kept per peer (freshest first).
const MAX_OBSERVED_PER_PEER: usize = 32;
/// Global inbound payload byte budget, in 64 KiB units
/// (4096 units = 256 MiB). Stream/connection count caps alone
/// do not bound memory: 8192 admitted streams could each buffer
/// a 64 MiB frame. Permits are acquired incrementally as frame
/// bytes actually arrive (never for the claimed length, so a
/// header alone cannot reserve the budget) and held until the
/// frame is queued to the application; excess senders get
/// honest backpressure/reset instead of unbounded buffering.
pub const MAX_INBOUND_BUFFERED_BYTES: usize = 256 * 1024 * 1024;
const BUDGET_UNIT_BYTES: usize = 64 * 1024;
/// Handshake frames carry one Noise/KEM message (~5 KiB);
/// anything near this bound is not a handshake, and routing it
/// to the handshake parser would waste its work on garbage.
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = 1024 * 1024;

/// ALPN identifying the aether protocol.
pub const ALPN: &[u8] = b"aether/1";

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
}

/// Protocol handler installed in the iroh `Router`. It accepts
/// bidirectional streams, reads length-prefixed frames and forwards
/// them to the application over an mpsc channel.
type ObservedAddrs = Arc<Mutex<HashMap<EndpointId, (Instant, Vec<SocketAddr>)>>>;

#[derive(Debug, Clone)]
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
}

impl AetherProtocol {
    /// Create a handler and the receiving end of its frame channel.
    #[must_use]
    pub fn new(buffer: usize) -> (Self, mpsc::Receiver<IncomingFrame>) {
        let (sender, receiver) = mpsc::channel(buffer);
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
            },
            receiver,
        )
    }

    /// Freshest observed remote addresses for `peer` (empty when
    /// the peer has never connected to us).
    #[must_use]
    pub fn observed_addrs(&self, peer: &EndpointId) -> Vec<SocketAddr> {
        self.observed.lock().map_or_else(
            |_| Vec::new(),
            |map| {
                map.get(peer)
                    .map_or_else(Vec::new, |(_, addrs)| addrs.clone())
            },
        )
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
            // Bound the map: a new peer at capacity evicts the
            // least recently observed entry, never a fresh route.
            if !map.contains_key(&peer)
                && map.len() >= MAX_OBSERVED_PEERS
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, (seen, _))| *seen)
                    .map(|(id, _)| *id)
            {
                map.remove(&oldest);
            }
            let entry = &mut map
                .entry(peer)
                .or_insert_with(|| (Instant::now(), Vec::new()))
                .1;
            for addr in addrs {
                entry.retain(|a| *a != addr);
                entry.insert(0, addr);
            }
            entry.truncate(MAX_OBSERVED_PER_PEER);
            if let Some((seen, _)) = map.get_mut(&peer) {
                *seen = Instant::now();
            }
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
        // not bypass the size cap or the byte budget.
        if frame.payload.is_empty() || frame.payload.len() > crate::fragment::MAX_MESSAGE_BYTES {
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
        reason = "one linear accept loop: admission, stream spawn, reassembly, delivery"
    )]
    async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
        let peer = connection.remote_id();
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
        // Multi-stream: one connection, many streams (connection
        // reuse / simultaneous dial both need this). Bounded per
        // connection and globally so a peer cannot pin unbounded
        // tasks; excess streams are refused individually, the
        // connection and its in-flight streams survive.
        let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_STREAMS_PER_CONNECTION));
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
                    if semaphore.available_permits() >= MAX_STREAMS_PER_CONNECTION {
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
            tokio::spawn(async move {
                let _permit = permit;
                let _global_permit = global_permit;
                // Clean EOF finishes our send side; a read
                // error or a dead application channel resets
                // it, so the sender's drain sees the failure
                // instead of a clean finish for a frame that
                // was never delivered.
                let mut clean = false;
                loop {
                    let (frame, mut budget_permit) = match Box::pin(read_frame_budgeted(
                        &mut recv,
                        &handler.byte_budget,
                    ))
                    .await
                    {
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
                    // Fragmented payloads are reassembled here;
                    // whole frames (the fast path) pass through.
                    let payload = if Fragment::is_fragment(&frame) {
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
                        .send(IncomingFrame { peer, payload })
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

/// Read one length-prefixed frame from a stream.
/// Returns `Ok(None)` on clean EOF before any frame bytes.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn read_frame(recv: &mut iroh::endpoint::RecvStream) -> Result<Option<Vec<u8>>> {
    Box::pin(read_frame_inner(recv, None))
        .await
        .map(|frame| frame.map(|(payload, _permit)| payload))
}

/// [`read_frame`] charging the inbound byte budget incrementally
/// as payload bytes arrive; the returned permit must be held
/// until the payload is queued to the application.
async fn read_frame_budgeted(
    recv: &mut iroh::endpoint::RecvStream,
    budget: &Arc<tokio::sync::Semaphore>,
) -> Result<Option<(Vec<u8>, Vec<tokio::sync::OwnedSemaphorePermit>)>> {
    Box::pin(read_frame_inner(recv, Some(budget))).await
}

async fn read_frame_inner(
    recv: &mut iroh::endpoint::RecvStream,
    budget: Option<&Arc<tokio::sync::Semaphore>>,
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
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(P2pError::Frame(format!(
            "frame too large: {len} bytes (max {MAX_FRAME_BYTES})"
        )));
    }
    // Incremental read: never pre-allocate the claimed length, so
    // a header claiming 64 MiB costs only what actually arrives.
    // Budget permits are likewise acquired per 64 KiB actually
    // about to be buffered, never for the claimed length.
    let mut payload = Vec::with_capacity(len.min(64 * 1024));
    let mut permits: Vec<tokio::sync::OwnedSemaphorePermit> = Vec::new();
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
        if let Some(budget) = budget {
            let units_needed = (payload.len() + want).div_ceil(BUDGET_UNIT_BYTES);
            while permits.len() < units_needed {
                permits.push(acquire_budget(budget, 1).await?);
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

    #[tokio::test]
    async fn protocol_inject_frame_delivers_to_receiver() {
        let (handler, mut receiver) = AetherProtocol::new(8);
        let peer = iroh::EndpointId::from_bytes(&[3u8; 32]).unwrap();
        assert!(
            handler
                .inject_frame(IncomingFrame {
                    peer,
                    payload: HandshakeFrame::Initiate(vec![1, 2, 3]).to_bytes(),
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
}
