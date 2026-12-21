//! Public relay-volunteer discovery on the BitTorrent mainline
//! DHT (BEP 5 `announce_peer`/`get_peers`).
//!
//! Volunteers announce under a rotating, publicly derivable
//! infohash — the "relay swarm" — so any peer can find live
//! volunteers without already knowing one. `get_peers` answers
//! are bare `IP:port` claims with no identity, so discovery is
//! two steps:
//!
//! 1. `get_peers` on the swarm infohash (previous/current/next
//!    epoch) returns candidate discovery-socket addresses.
//! 2. Each candidate is sent a UDP probe; a real volunteer
//!    answers with a statement signed by its endpoint key
//!    (endpoint id, capability, dial addresses, expiry, echoing
//!    the probe nonce). Only a valid `verify_strict` signature
//!    from the claimed endpoint id becomes a
//!    [`RelayCandidate`] — a poisoned DHT answer can waste a
//!    probe, never invent a volunteer.
//!
//! The discovery socket is separate from the iroh endpoint
//! socket ([`RELAY_DISCOVERY_PORT`]). The volunteer STUN-probes it
//! from the same socket so the announced port is the NAT
//! mapping a prober can actually reach, and re-probes
//! periodically to keep that mapping alive. A volunteer behind
//! a random-allocation symmetric NAT may still be unreachable
//! for probes; it then simply is not discovered this way (its
//! signed pkarr capability remains for contacts).
//!
//! Privacy: announcing reveals the volunteer's IP and that it
//! volunteers — that is the point of a public swarm, and it
//! happens only with explicit volunteer consent. Probing
//! reveals the prober's IP to candidates it probes.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering}; // slice8
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use tokio::net::UdpSocket;

use crate::relay::{RelayCandidate, RelayCapability, RelayFeatures};
use crate::rendezvous::RendezvousDht;
use crate::stun::{binding_request, effective_stun_servers, parse_binding_response};

/// UDP port of the volunteer discovery socket. It must not
/// collide with the other fixed sockets — canonical endpoint
/// 42420, pkarr DHT 42421, rendezvous DHT 42422, DHT6 42423 —
/// so it takes canonical + 4. (It used to be canonical + 1 =
/// 42421, the DHT socket's port: the bind always lost to the
/// DHT client, the responder fell back to an ephemeral port,
/// and the auxiliary port mapping for 42421 forwarded to the
/// DHT socket, never to this one.) Falls back to an ephemeral
/// port when taken; the announced port is always the real one.
pub const RELAY_DISCOVERY_PORT: u16 = crate::endpoints::CANONICAL_PORT + 4;
/// Swarm infohash rotation epoch.
pub const RELAY_SWARM_EPOCH_MILLIS: u64 = 60 * 60 * 1000;
const PROBE_MAGIC: &[u8; 6] = b"AERD1Q";
const REPLY_MAGIC: &[u8; 6] = b"AERD1R";
const NONCE_LEN: usize = 16;
const MAX_DIAL_ADDRS: usize = 8;
const MAX_PROBE_TARGETS: usize = 64;
const MAX_REPLY_BYTES: usize = 1024;
/// Minimum spacing between replies to one source IP: the reply
/// is ~4x the probe, so an unthrottled responder would be a
/// UDP amplifier.
const REPLY_SPACING: Duration = Duration::from_secs(2);

/// Swarm infohash for one epoch: first 20 bytes of
/// BLAKE3(domain || epoch), publicly derivable by design.
#[must_use]
pub fn relay_swarm_infohash(epoch: u64) -> [u8; 20] {
    let mut ikm = b"aether relay volunteer swarm v1".to_vec();
    ikm.extend_from_slice(&epoch.to_be_bytes());
    let hex = aether_crypto::hash::blake3_hex(&ikm);
    let mut out = [0u8; 20];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    out
}

/// Previous/current/next epoch infohashes for `now_millis`
/// (clock-skew absorption, same shape as rendezvous lookup).
#[must_use]
pub fn relay_swarm_infohashes(now_millis: u64) -> [[u8; 20]; 3] {
    let epoch = now_millis / RELAY_SWARM_EPOCH_MILLIS;
    [
        relay_swarm_infohash(epoch.saturating_sub(1)),
        relay_swarm_infohash(epoch),
        relay_swarm_infohash(epoch.saturating_add(1)),
    ]
}

/// What a volunteer advertises in a signed probe reply.
#[derive(Clone, Debug)]
pub struct RelayAdvert {
    /// Capability caps/features/expiry being offered.
    pub capability: RelayCapability,
    /// Dialable endpoint addresses (reflexive first).
    pub dial_addrs: Vec<SocketAddr>,
}

struct ResponderInner {
    signing: SigningKey,
    advert: Option<RelayAdvert>,
    last_reply: HashMap<IpAddr, Instant>,
}

/// Live volunteer discovery responder: owns the discovery UDP
/// socket and answers signed probe replies while an advert is
/// set. Dropping the handle does not stop the task; call
/// [`RelayDiscoveryResponder::set_advert`] with `None` to stop
/// answering (consent revoked / battery pause).
pub struct RelayDiscoveryResponder {
    socket: Arc<UdpSocket>,
    /// IPv6 twin of the discovery socket, bound to the same
    /// port so the single announced swarm port answers probes
    /// on both families (the dual-stack DHT announce stores a
    /// peers6 entry for it). `None` on an IPv4-only network.
    socket6: Option<Arc<UdpSocket>>,
    inner: Arc<Mutex<ResponderInner>>,
    // slice8: real stop (task + sockets), not just advert off.
    stopped: Arc<AtomicBool>,
    stop_notify: Arc<tokio::sync::Notify>,
}

impl RelayDiscoveryResponder {
    /// Bind the discovery socket and spawn the responder task.
    /// `endpoint_secret` is the endpoint Ed25519 seed, so probe
    /// replies are signed by the endpoint id itself.
    ///
    /// # Errors
    /// When no UDP socket can be bound at all.
    pub async fn start(endpoint_secret: &[u8; 32]) -> crate::Result<Arc<Self>> {
        let socket =
            match UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, RELAY_DISCOVERY_PORT)).await {
                Ok(socket) => socket,
                Err(_) => UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
                    .await
                    .map_err(|e| {
                        crate::P2pError::Transport(format!("relay discovery bind failed: {e}"))
                    })?,
            };
        let bound_port = socket
            .local_addr()
            .map_or(RELAY_DISCOVERY_PORT, |a| a.port());
        let socket6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, bound_port))
            .await
            .ok()
            .map(Arc::new);
        let responder = Arc::new(Self {
            socket: Arc::new(socket),
            socket6,
            inner: Arc::new(Mutex::new(ResponderInner {
                signing: SigningKey::from_bytes(endpoint_secret),
                advert: None,
                last_reply: HashMap::new(),
            })),
            stopped: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(tokio::sync::Notify::new()),
        });
        let task = Arc::clone(&responder);
        tokio::spawn(async move { task.run().await });
        Ok(responder)
    }

    /// Set/clear the advertised capability. `None` stops probe
    /// replies immediately. A stopped responder ignores new
    /// adverts: consent revoked once must not be resurrectable
    /// by a stale caller racing the stop.
    pub fn set_advert(&self, advert: Option<RelayAdvert>) {
        if self.stopped.load(Ordering::SeqCst) {
            return;
        }
        if let Ok(mut inner) = self.inner.lock() {
            inner.advert = advert;
        }
    }

    // slice8: stop the responder task and release sockets.
    /// Stop answering, exit the task, drop the sockets.
    /// Idempotent. A stopped responder cannot restart —
    /// create a fresh one when volunteering resumes.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Ok(mut inner) = self.inner.lock() {
            inner.advert = None;
        }
        // `notify_one`, not `notify_waiters`: when the task is
        // between select iterations (a STUN lookup/send), no
        // waiter is registered yet and `notify_waiters` would
        // be lost until the next tick/packet (up to 45 s of
        // sockets held after consent was revoked). The stored
        // permit makes the next `notified()` return at once.
        self.stop_notify.notify_one();
    }

    /// Whether `stop` was called.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Port to announce on the swarm: the STUN reflexive port
    /// when known (the NAT mapping probers can reach), else the
    /// bound port.
    #[must_use]
    pub fn announce_port(&self) -> u16 {
        // dial-p0: bound socket port only. Announcing the
        // STUN reflexive sample port paired it with the
        // DHT-observed source IP (Franken-candidate) and
        // poisoned the peers6 entry with a v4 port.
        self.socket.local_addr().map_or(0, |addr| addr.port())
    }

    async fn run(&self) {
        let mut buf = [0u8; MAX_REPLY_BYTES];
        let mut buf6 = [0u8; MAX_REPLY_BYTES];
        let mut stun_tick = tokio::time::interval(Duration::from_secs(45));
        let mut stun_txid = [0u8; 12];
        loop {
            if self.stopped.load(Ordering::SeqCst) {
                return;
            }
            tokio::select! {
                () = self.stop_notify.notified() => return, // slice8
                _ = stun_tick.tick() => {
                    // Keep the NAT mapping for this socket alive
                    // and learn its reflexive address, from the
                    // socket itself (a probe from another socket
                    // would learn a different mapping).
                    let active = self.inner.lock().is_ok_and(|inner| inner.advert.is_some());
                    if active {
                        stun_txid = random_bytes();
                        // Effective list, not the defaults: a
                        // user who set custom STUN (or set only
                        // invalid entries) was promised only
                        // those servers are asked.
                        for server in effective_stun_servers().iter().take(2) {
                            if let Ok(mut addrs) = tokio::net::lookup_host(server.as_str()).await
                                && let Some(addr) = addrs.next()
                            {
                                let _ = self.socket.send_to(&binding_request(stun_txid), addr).await;
                            }
                        }
                    }
                }
                received = self.socket.recv_from(&mut buf) => {
                    let Ok((len, from)) = received else { continue };
                    let packet = &buf[..len];
                    if parse_binding_response(packet, &stun_txid).is_some() {
                        // STUN keepalive answer: consumed. The
                        // reflexive sample is not stored or
                        // announced (see `announce_port`).
                        continue;
                    }
                    let Some(reply) = self.reply_for(packet, from) else { continue };
                    let _ = self.socket.send_to(&reply, from).await;
                }
                received6 = async {
                    match &self.socket6 {
                        Some(socket6) => socket6.recv_from(&mut buf6).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let Ok((len, from)) = received6 else { continue };
                    let Some(reply) = self.reply_for(&buf6[..len], from) else { continue };
                    if let Some(socket6) = &self.socket6 {
                        let _ = socket6.send_to(&reply, from).await;
                    }
                }
            }
        }
    }

    fn reply_for(&self, packet: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
        if self.stopped.load(Ordering::SeqCst)
            || packet.len() != PROBE_MAGIC.len() + NONCE_LEN
            || !packet.starts_with(PROBE_MAGIC)
        {
            return None;
        }
        let nonce = &packet[PROBE_MAGIC.len()..];
        let mut inner = self.inner.lock().ok()?;
        let advert = inner.advert.clone()?;
        let now = Instant::now();
        if inner
            .last_reply
            .get(&from.ip())
            .is_some_and(|last| now.duration_since(*last) < REPLY_SPACING)
        {
            return None;
        }
        if inner.last_reply.len() > 1024 {
            inner
                .last_reply
                .retain(|_, last| now.duration_since(*last) < Duration::from_mins(5));
        }
        inner.last_reply.insert(from.ip(), now);
        Some(build_reply(&inner.signing, &advert, nonce))
    }
}

// slice8: unpredictable nonce/txid.
/// Unpredictable bytes for STUN transaction ids and probe
/// nonces, from the OS RNG (via a throwaway secret key, as in
/// `stun`). The old time+pid derivation was guessable: a LAN
/// attacker who knew roughly when the app started could
/// pre-fetch a signed volunteer reply for the predicted probe
/// nonce, or forge the STUN answer that keeps this socket's
/// mapping classified.
fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&iroh::SecretKey::generate().to_bytes()[..N]);
    out
}

fn build_reply(signing: &SigningKey, advert: &RelayAdvert, nonce: &[u8]) -> Vec<u8> {
    let cap = &advert.capability;
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(REPLY_MAGIC);
    out.extend_from_slice(nonce);
    out.extend_from_slice(cap.relay.as_bytes());
    out.extend_from_slice(&cap.valid_until_unix.to_be_bytes());
    out.push(u8::from(cap.features.messaging) | (u8::from(cap.features.calls) << 1));
    out.extend_from_slice(&cap.max_bytes_per_sec.to_be_bytes());
    out.extend_from_slice(&cap.max_session_bytes.to_be_bytes());
    out.push(cap.load_percent);
    let addrs: Vec<&SocketAddr> = advert.dial_addrs.iter().take(MAX_DIAL_ADDRS).collect();
    out.push(u8::try_from(addrs.len()).unwrap_or(0));
    for addr in addrs {
        match addr {
            SocketAddr::V4(v4) => {
                out.push(4);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                out.push(6);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
    }
    let signature = signing.sign(&out);
    out.extend_from_slice(&signature.to_bytes());
    out
}

/// Parse + verify one probe reply. `None` for anything
/// malformed, mis-signed, nonce-mismatched or expired — never
/// a guessed candidate.
#[must_use]
pub fn parse_reply(
    packet: &[u8],
    nonce: &[u8],
    now_unix: u64,
    trusted_contact: bool,
) -> Option<RelayCandidate> {
    if packet.len() < REPLY_MAGIC.len() + NONCE_LEN + 32 + 8 + 1 + 4 + 8 + 1 + 1 + 64
        || packet.len() > MAX_REPLY_BYTES
        || !packet.starts_with(REPLY_MAGIC)
    {
        return None;
    }
    let (body, signature) = packet.split_at(packet.len() - 64);
    let mut offset = REPLY_MAGIC.len();
    if body.get(offset..offset + NONCE_LEN)? != nonce {
        return None;
    }
    offset += NONCE_LEN;
    let relay_bytes: [u8; 32] = body.get(offset..offset + 32)?.try_into().ok()?;
    offset += 32;
    let relay = iroh::EndpointId::from_bytes(&relay_bytes).ok()?;
    // The signature must verify strictly under the claimed
    // endpoint id before any field is trusted.
    let verifying = VerifyingKey::from_bytes(&relay_bytes).ok()?;
    let signature = Signature::from_bytes(signature.try_into().ok()?);
    verifying.verify_strict(body, &signature).ok()?;
    let valid_until = u64::from_be_bytes(body.get(offset..offset + 8)?.try_into().ok()?);
    offset += 8;
    let features_byte = *body.get(offset)?;
    offset += 1;
    let max_bytes_per_sec = u32::from_be_bytes(body.get(offset..offset + 4)?.try_into().ok()?);
    offset += 4;
    let max_session_bytes = u64::from_be_bytes(body.get(offset..offset + 8)?.try_into().ok()?);
    offset += 8;
    let load_percent = *body.get(offset)?;
    offset += 1;
    let addr_count = usize::from(*body.get(offset)?);
    offset += 1;
    if addr_count > MAX_DIAL_ADDRS {
        return None;
    }
    let mut addr = iroh::EndpointAddr::new(relay);
    for _ in 0..addr_count {
        let family = *body.get(offset)?;
        offset += 1;
        let socket = match family {
            4 => {
                let ip: [u8; 4] = body.get(offset..offset + 4)?.try_into().ok()?;
                offset += 4;
                let port = u16::from_be_bytes(body.get(offset..offset + 2)?.try_into().ok()?);
                offset += 2;
                SocketAddr::from((ip, port))
            }
            6 => {
                let ip: [u8; 16] = body.get(offset..offset + 16)?.try_into().ok()?;
                offset += 16;
                let port = u16::from_be_bytes(body.get(offset..offset + 2)?.try_into().ok()?);
                offset += 2;
                SocketAddr::from((ip, port))
            }
            _ => return None,
        };
        if socket.port() != 0 {
            addr = addr.with_ip_addr(socket);
        }
    }
    if offset != body.len() {
        return None;
    }
    let capability = RelayCapability::new(
        relay,
        RelayFeatures {
            messaging: features_byte & 1 != 0,
            calls: features_byte & 2 != 0,
        },
        max_bytes_per_sec,
        max_session_bytes,
        load_percent,
        valid_until,
    )
    .ok()?;
    if !capability.is_fresh(now_unix) {
        return None;
    }
    Some(RelayCandidate {
        capability,
        addr,
        trusted_contact,
        rtt_ms: None,
    })
}

/// Announce this volunteer on the public relay swarm
/// (current epoch, plus next when near the boundary).
///
/// # Errors
/// When every announce query fails.
pub async fn announce_volunteer(
    dht: &RendezvousDht,
    port: u16,
    now_millis: u64,
) -> crate::Result<()> {
    let epoch = now_millis / RELAY_SWARM_EPOCH_MILLIS;
    let mut epochs = vec![epoch];
    if now_millis % RELAY_SWARM_EPOCH_MILLIS > RELAY_SWARM_EPOCH_MILLIS * 3 / 4 {
        epochs.push(epoch + 1);
    }
    let mut last_err = None;
    let mut announced = false;
    for epoch in epochs {
        match dht.announce(relay_swarm_infohash(epoch), Some(port)).await {
            Ok(()) => announced = true,
            Err(e) => last_err = Some(e),
        }
    }
    if announced {
        Ok(())
    } else {
        Err(last_err.unwrap_or_else(|| {
            crate::P2pError::Transport("relay swarm announce failed".to_string())
        }))
    }
}

/// Look up swarm candidate addresses and probe them for signed
/// volunteer statements. Returns only verified candidates.
pub async fn discover_volunteers(
    dht: &RendezvousDht,
    now_millis: u64,
    timeout: Duration,
) -> Vec<RelayCandidate> {
    let lookup = dht
        .lookup_peers_many(&relay_swarm_infohashes(now_millis), timeout)
        .await;
    probe_volunteers_dual(&lookup.peers, &lookup.peers6, timeout).await
}

// slice8: probe target dedup/cap.
/// Deduplicate probe targets (first occurrence wins), drop
/// port-0 claims and cap the fan-out. A poisoned DHT answer
/// repeating one address 64 times must not crowd every real
/// volunteer out of the probe budget.
fn dedup_probe_targets<T: Copy + PartialEq>(targets: &[T], port: impl Fn(T) -> u16) -> Vec<T> {
    let mut out: Vec<T> = Vec::new();
    for target in targets {
        if out.len() >= MAX_PROBE_TARGETS {
            break;
        }
        if port(*target) != 0 && !out.contains(target) {
            out.push(*target);
        }
    }
    out
}

/// Probe candidate discovery addresses for signed volunteer
/// replies (also usable directly in tests / LAN-free checks).
pub async fn probe_volunteers(targets: &[SocketAddrV4], timeout: Duration) -> Vec<RelayCandidate> {
    probe_volunteers_dual(targets, &[], timeout).await
}

/// Probe volunteer candidates of both families: IPv4 targets
/// from `nodes`/`values`, IPv6 targets from BEP 32 peers6.
/// Replies are verified identically (signed statement, nonce
/// echo) whichever family they arrive on.
pub async fn probe_volunteers_dual(
    targets: &[SocketAddrV4],
    targets6: &[SocketAddrV6],
    timeout: Duration,
) -> Vec<RelayCandidate> {
    let socket = match UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).await {
        Ok(socket) => socket,
        Err(_) => match UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await {
            Ok(socket) => socket,
            Err(_) => return Vec::new(),
        },
    };
    let socket6 = if targets6.is_empty() {
        None
    } else {
        UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.ok()
    };
    let nonce = random_bytes::<NONCE_LEN>();
    let mut probe = Vec::with_capacity(PROBE_MAGIC.len() + NONCE_LEN);
    probe.extend_from_slice(PROBE_MAGIC);
    probe.extend_from_slice(&nonce);
    for target in dedup_probe_targets(targets, |t| t.port()) {
        let _ = socket.send_to(&probe, target).await;
    }
    if let Some(socket6) = &socket6 {
        for target in dedup_probe_targets(targets6, |t| t.port()) {
            let _ = socket6.send_to(&probe, target).await;
        }
    }
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut found: Vec<RelayCandidate> = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; MAX_REPLY_BYTES];
    let mut buf6 = [0u8; MAX_REPLY_BYTES];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let received = tokio::time::timeout(remaining, async {
            tokio::select! {
                received = socket.recv_from(&mut buf) => {
                    received.map(|(len, from)| (len, from, false))
                }
                received6 = async {
                    match &socket6 {
                        Some(socket6) => socket6.recv_from(&mut buf6).await,
                        None => std::future::pending().await,
                    }
                } => received6.map(|(len, from)| (len, from, true)),
            }
        })
        .await;
        match received {
            Ok(Ok((len, _from, via6))) => {
                let packet = if via6 { &buf6[..len] } else { &buf[..len] };
                if let Some(candidate) = parse_reply(packet, &nonce, now_unix, false)
                    && !found
                        .iter()
                        .any(|c| c.capability.relay == candidate.capability.relay)
                {
                    found.push(candidate);
                }
            }
            _ => break,
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn advert(secret: &[u8; 32]) -> RelayAdvert {
        let relay = iroh::SecretKey::from_bytes(secret).public();
        RelayAdvert {
            capability: RelayCapability::new(
                relay,
                RelayFeatures::all(),
                1_000_000,
                100_000_000,
                0,
                4_102_444_800,
            )
            .unwrap(),
            dial_addrs: vec!["203.0.113.7:42420".parse().unwrap()],
        }
    }

    #[test]
    fn swarm_infohash_rotates_by_epoch() {
        assert_eq!(relay_swarm_infohash(7), relay_swarm_infohash(7));
        assert_ne!(relay_swarm_infohash(7), relay_swarm_infohash(8));
        let hashes = relay_swarm_infohashes(RELAY_SWARM_EPOCH_MILLIS * 7);
        assert_eq!(hashes[1], relay_swarm_infohash(7));
    }

    #[test]
    fn signed_reply_verifies_and_forgery_is_rejected() {
        let secret = [9u8; 32];
        let signing = SigningKey::from_bytes(&secret);
        let nonce = [3u8; NONCE_LEN];
        let reply = build_reply(&signing, &advert(&secret), &nonce);
        let candidate = parse_reply(&reply, &nonce, 1_000, false).unwrap();
        assert_eq!(
            candidate.capability.relay,
            iroh::SecretKey::from_bytes(&secret).public()
        );
        assert_eq!(candidate.addr.ip_addrs().count(), 1);
        // Wrong nonce, tampered body and expired all reject.
        assert!(parse_reply(&reply, &[4u8; NONCE_LEN], 1_000, false).is_none());
        let mut tampered = reply.clone();
        tampered[40] ^= 1;
        assert!(parse_reply(&tampered, &nonce, 1_000, false).is_none());
        assert!(parse_reply(&reply, &nonce, 4_102_444_801, false).is_none());
    }

    #[tokio::test]
    async fn responder_answers_only_with_advert() {
        // Socket-level loopback UDP is blocked in some
        // sandboxes, so this drives `reply_for` directly: the
        // signed-reply logic is what discovery trusts.
        let secret = [11u8; 32];
        let responder = RelayDiscoveryResponder::start(&secret).await.unwrap();
        let from: SocketAddr = "198.51.100.9:5000".parse().unwrap();
        let mut probe = PROBE_MAGIC.to_vec();
        probe.extend_from_slice(&[7u8; NONCE_LEN]);
        assert!(responder.reply_for(&probe, from).is_none());
        responder.set_advert(Some(advert(&secret)));
        let reply = responder.reply_for(&probe, from).unwrap();
        let candidate = parse_reply(&reply, &[7u8; NONCE_LEN], 1_000, false).unwrap();
        assert_eq!(
            candidate.capability.relay,
            iroh::SecretKey::from_bytes(&secret).public()
        );
        // Rate limit: immediate second probe from same IP is
        // not answered (amplification guard).
        assert!(responder.reply_for(&probe, from).is_none());
        responder.set_advert(None);
    }

    #[test]
    fn discovery_port_collides_with_no_fixed_socket() {
        // slice8: 42421 is the pkarr DHT socket; binding the
        // responder there always lost and fell back ephemeral.
        assert_ne!(RELAY_DISCOVERY_PORT, crate::endpoints::CANONICAL_PORT);
        assert_ne!(RELAY_DISCOVERY_PORT, crate::dht::DHT_SOCKET_PORT);
        assert_ne!(RELAY_DISCOVERY_PORT, crate::dht::RENDEZVOUS_SOCKET_PORT);
        assert_ne!(RELAY_DISCOVERY_PORT, crate::dht6::DHT6_SOCKET_PORT);
        assert_eq!(RELAY_DISCOVERY_PORT, 42424);
    }

    #[tokio::test]
    async fn stopped_responder_never_answers_or_rearms() {
        let secret = [13u8; 32];
        let responder = RelayDiscoveryResponder::start(&secret).await.unwrap();
        responder.set_advert(Some(advert(&secret)));
        responder.stop();
        assert!(responder.is_stopped());
        // A stale caller re-arming after stop must not revive it.
        responder.set_advert(Some(advert(&secret)));
        let from: SocketAddr = "198.51.100.10:5000".parse().unwrap();
        let mut probe = PROBE_MAGIC.to_vec();
        probe.extend_from_slice(&[8u8; NONCE_LEN]);
        assert!(responder.reply_for(&probe, from).is_none());
        responder.stop(); // idempotent
    }

    #[test]
    fn probe_targets_deduped_capped_and_port_zero_dropped() {
        let a: SocketAddrV4 = "93.184.216.9:42424".parse().unwrap();
        let b: SocketAddrV4 = "93.184.216.10:42424".parse().unwrap();
        let zero: SocketAddrV4 = "93.184.216.11:0".parse().unwrap();
        let targets = [a, a, zero, b, a];
        assert_eq!(dedup_probe_targets(&targets, |t| t.port()), vec![a, b]);
        assert_ne!(random_bytes::<16>(), random_bytes::<16>());
    }
}
