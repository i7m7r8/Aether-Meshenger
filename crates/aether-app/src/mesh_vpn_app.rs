//! Mesh VPN app wiring: the TUN fd packet loop around
//! [`aether_media::vpn::MeshVpn`].
//!
//! The AEAD/anti-spoof/replay core lives in `aether-media`;
//! this module is the platform loop the Android
//! `MeshVpnService` (and a desktop `/dev/net/tun`) feeds:
//!
//! - read thread: packet from TUN fd ->
//!   [`MeshVpn::route_outbound`] -> sealed datagram handed to
//!   the app's P2P send channel as `(peer_id, datagram)`;
//!   `Local` packets are written straight back;
//! - write path: [`MeshVpnLoop::deliver_inbound`] opens a
//!   datagram from a peer and writes the inner packet to the
//!   TUN fd. Authorised exit-forward packets (non-mesh
//!   destination) are handed to the pure-Rust
//!   [`ExitForwarder`] (UDP NAT + userspace TCP relay, direct
//!   or through a `VLESS`/`Trojan` TLS upstream with SNI); its
//!   replies are sealed back through [`MeshVpn::seal_exit_reply`].
//!   The core enforces per-peer exit authorisation and
//!   global-IPv4-only destinations before any packet reaches
//!   the forwarder.
//!
//! Peer session secrets are supplied by the caller (the
//! session handshake hash shared with that peer). There is no
//! default or derived-from-public-data key: a peer without a
//! supplied secret simply has no route. Honest limit: that
//! hash is static for the life of a session, so VPN keys are
//! session-static — recorded datagrams have no forward
//! secrecy against a later handshake-hash compromise. A
//! rekey changes the hash; the peer gate below then re-keys
//! the route on the next packet (and the settings refresh
//! reconciles the whole route set), instead of the old
//! stop/start dance. Secret copies in this module are
//! `Zeroizing` so every drop wipes them; the one plain
//! `Vec<u8>` copy handed to `crate::start_mesh_vpn` is wiped
//! by the caller immediately after the core derives keys.
//!
//! The fd is duplicated on start; the service keeps owning
//! its `ParcelFileDescriptor`. The read thread `poll(2)`s
//! with a bounded timeout and re-checks the stop flag, so
//! stopping always joins promptly: closing a duplicated fd
//! does NOT interrupt a blocking `read(2)` already in flight
//! on another duplicate of the same TUN/socket, so a plain
//! blocking read would hang `stop`/`Drop` forever whenever
//! no packet arrives.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex, Weak};

use aether_media::exit_forwarder::{ExitForwarder, ExitReplySink};
use aether_media::tunnel::ProxyLink;
use aether_media::vpn::{
    MeshVpn, VPN_HEADER_LEN, VPN_MTU, VpnDrop, VpnOutbound, VpnPeerPolicy, VpnStats,
    virtual_ip_for_peer,
};
use slint::{ComponentHandle, SharedString};
use tracing::{info, warn};

use crate::{
    AppState, AppWindow, ExtraSettings, display_name_for, peer_is_accepted_contact,
    run_in_background, save_extra_settings, tr,
};

/// One sealed datagram to send to a peer over P2P transport.
pub type VpnOutboundDatagram = (String, Vec<u8>);

/// Settings snapshot that decides per-peer exit policy and the
/// exit upstream for a running mesh VPN loop.
#[derive(Clone, Debug, Default)]
pub struct MeshVpnExitConfig {
    /// Allow trusted accepted contacts to use us as exit node.
    pub volunteer_exit: bool,
    /// Route our non-mesh internet traffic through an exit peer.
    pub use_exit_node: bool,
    /// Preferred exit peer endpoint id; empty = first routable.
    pub exit_peer_id: String,
    /// Optional `VLESS`/`Trojan` TLS upstream for forwarded
    /// exit traffic (real TLS with the SNI from the share link).
    pub proxy_link: Option<ProxyLink>,
}

/// Build the exit configuration from persisted settings. An
/// invalid proxy link is an explicit error, never silently
/// ignored (the caller surfaces it instead of claiming exit
/// forwarding works).
///
/// # Errors
///
/// Settings lock poisoning or an invalid `vless://` /
/// `trojan://` share link.
pub(crate) fn exit_config_from_settings(state: &AppState) -> Result<MeshVpnExitConfig, String> {
    let extra = state
        .extra_settings
        .lock()
        .map_err(|_| "settings lock poisoned".to_string())?
        .clone();
    let proxy_link = if extra.proxy_link.trim().is_empty() {
        None
    } else {
        Some(
            ProxyLink::parse(&extra.proxy_link)
                .map_err(|error| format!("proxy link is invalid: {error}"))?,
        )
    };
    Ok(MeshVpnExitConfig {
        volunteer_exit: extra.volunteer_exit,
        use_exit_node: extra.use_exit_node,
        exit_peer_id: extra.exit_peer_id.clone(),
        proxy_link,
    })
}

/// Choose the exit peer for the current routable set. An
/// explicitly selected peer that is not routable yields `None`
/// (fail closed: never silently switch the user's traffic to a
/// different exit node). With no explicit selection, the first
/// routable accepted contact is used.
fn chosen_exit_peer(config: &MeshVpnExitConfig, routable_ids: &[&str]) -> Option<String> {
    if !config.use_exit_node {
        return None;
    }
    if config.exit_peer_id.is_empty() {
        return routable_ids.first().map(|id| (*id).to_string());
    }
    if routable_ids.iter().any(|id| *id == config.exit_peer_id) {
        Some(config.exit_peer_id.clone())
    } else {
        None
    }
}

fn route_policy_for(
    config: &MeshVpnExitConfig,
    peer_id: &str,
    chosen_exit: Option<&str>,
) -> VpnPeerPolicy {
    VpnPeerPolicy {
        may_be_our_exit: config.use_exit_node && chosen_exit == Some(peer_id),
        may_use_our_exit: config.volunteer_exit,
    }
}

/// Per-peer policy for `peer_id` given the current exit config
/// and the ids of all peers being routed. Used at start and on
/// every settings refresh (`sync_peers`) so both paths agree.
#[must_use]
pub fn route_policy(
    config: &MeshVpnExitConfig,
    peer_id: &str,
    routable_ids: &[&str],
) -> VpnPeerPolicy {
    let chosen = chosen_exit_peer(config, routable_ids);
    route_policy_for(config, peer_id, chosen.as_deref())
}

/// Wire frame for VPN datagrams over the P2P envelope
/// channel: JSON with the datagram hex-encoded (datagrams are
/// at most `VPN_MTU + header + tag`, so hex overhead is
/// bounded and the frame stays disjoint from other kinds).
pub const VPN_FRAME_KIND: &str = "mesh-vpn";

/// Largest legitimate frame: hex of a max datagram
/// (`VPN_MTU` + header + tag) plus JSON overhead. Anything
/// larger is rejected *before* JSON parsing so a peer
/// cannot force unbounded allocation/CPU with a giant
/// payload that merely claims to be a VPN frame.
const MAX_VPN_FRAME_BYTES: usize = 4096;
/// Smallest legitimate datagram: header + tag + minimal
/// IPv4 packet.
const MIN_VPN_DATAGRAM_BYTES: usize = VPN_HEADER_LEN + 16 + 20;

/// Encode one datagram as an envelope payload. Oversized
/// input (never produced by the core) encodes as empty,
/// which every decoder rejects, instead of allocating a
/// hex string without bound.
#[must_use]
pub fn encode_vpn_frame(datagram: &[u8]) -> Vec<u8> {
    use std::fmt::Write as _;
    if datagram.len() > VPN_MTU + 64 {
        return Vec::new();
    }
    let hex = datagram.iter().fold(
        String::with_capacity(datagram.len() * 2),
        |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        },
    );
    serde_json::json!({ "kind": VPN_FRAME_KIND, "datagram": hex })
        .to_string()
        .into_bytes()
}

/// Decode an envelope payload; `None` when it is not a VPN
/// frame or the hex is malformed/oversized.
#[must_use]
pub fn decode_vpn_frame(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() > MAX_VPN_FRAME_BYTES {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    if value.get("kind")?.as_str()? != VPN_FRAME_KIND {
        return None;
    }
    let hex = value.get("datagram")?.as_str()?;
    if hex.len() % 2 != 0 || hex.len() / 2 > VPN_MTU + 64 || hex.len() / 2 < MIN_VPN_DATAGRAM_BYTES
    {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    for pair in raw.as_chunks::<2>().0 {
        let hi = char::from(pair[0]).to_digit(16)?;
        let lo = char::from(pair[1]).to_digit(16)?;
        out.push(u8::try_from(hi * 16 + lo).ok()?);
    }
    Some(out)
}

/// Loop counters beyond the core's [`VpnStats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VpnLoopStats {
    /// Core counters (sealed/opened/drops).
    pub core: VpnStats,
    /// Packets read from the TUN fd.
    pub tun_read: u64,
    /// Packets written to the TUN fd.
    pub tun_written: u64,
    /// Exit-forward packets rejected (unauthorised peer, or a
    /// peer revoked between forwarding a packet and sealing
    /// its reply).
    pub exit_dropped: u64,
    /// Exit-forward packets opened from an authorised peer and
    /// handed to the exit forwarder.
    pub exit_forwarded: u64,
    /// Exit replies sealed back to the peer and queued.
    pub exit_replies: u64,
    /// Whether this loop routes non-mesh traffic through an
    /// exit peer (live since the last config refresh).
    pub exit_use: bool,
    /// Whether an exit peer is actually selected in the core
    /// right now (false = exit enabled but fail-closed).
    pub exit_selected: bool,
    /// Whether this loop accepts exit traffic from trusted
    /// contacts (live since the last config refresh).
    pub exit_volunteer: bool,
    /// Sealed datagrams dropped because the bounded
    /// outbound queue was full (forwarder slower than the
    /// TUN; dropping beats unbounded memory growth).
    pub outbound_dropped: u64,
    /// Sealed datagrams actually queued for the forwarder.
    /// `core.sealed` alone overclaims "sent": it counts
    /// datagrams later dropped by a full queue or a
    /// revocation, and queuing is still not delivery.
    pub queued: u64,
    /// Packets dropped (and route removed) because the peer
    /// stopped being an accepted contact with this session
    /// after the VPN started: block/decline/trust change.
    pub revoked_dropped: u64,
    /// TUN read/write errors (including would-block drops).
    pub io_errors: u64,
}

/// Current-secret lookup for one peer, installed by the
/// settings start flow: `Some(secret)` only while the peer
/// is still an accepted contact with a completed session.
/// Checked per packet (cached briefly by the installer), so
/// a block/decline/rekey after start takes effect on the
/// next packet in either direction instead of at the next
/// manual restart. `None` gate (tests, direct callers)
/// trusts the configured routes as before.
type PeerGate = Arc<dyn Fn(&str) -> Option<zeroize::Zeroizing<Vec<u8>>> + Send + Sync>;

static PEER_GATE: Mutex<Option<PeerGate>> = Mutex::new(None);

fn installed_peer_gate() -> Option<PeerGate> {
    PEER_GATE.lock().ok().and_then(|guard| guard.clone())
}

/// Fingerprint of a session secret for route-identity
/// comparison. The secret itself is never stored in the
/// loop; a 32-byte random handshake hash cannot be
/// recovered from its SHA-256.
fn secret_fingerprint(secret: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(secret).into()
}

/// Reply sink for the exit forwarder: seals each reply with the
/// core (`seal_exit_reply` re-checks per-peer exit
/// authorisation) and queues it on the P2P outbound channel.
struct LoopExitSink {
    inner: Weak<Mutex<Inner>>,
    outbound: SyncSender<VpnOutboundDatagram>,
}

impl ExitReplySink for LoopExitSink {
    fn send_reply(&self, peer_id: &str, packet: Vec<u8>) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let Ok(mut guard) = inner.lock() else {
            return;
        };
        match guard.core.seal_exit_reply(peer_id, &packet) {
            Ok(datagram) => match self.outbound.try_send((peer_id.to_string(), datagram)) {
                Ok(()) => {
                    guard.stats.exit_replies = guard.stats.exit_replies.saturating_add(1);
                }
                Err(TrySendError::Full(_)) => {
                    guard.stats.outbound_dropped =
                        guard.stats.outbound_dropped.saturating_add(1);
                }
                Err(TrySendError::Disconnected(_)) => {
                    guard.stats.exit_dropped = guard.stats.exit_dropped.saturating_add(1);
                }
            },
            Err(_) => {
                guard.stats.exit_dropped = guard.stats.exit_dropped.saturating_add(1);
            }
        }
    }
}

struct Inner {
    core: MeshVpn,
    stats: VpnLoopStats,
    /// peer id -> (secret fingerprint, policy) per route.
    routes: BTreeMap<String, ([u8; 32], VpnPeerPolicy)>,
    gate: Option<PeerGate>,
    exit_config: MeshVpnExitConfig,
    exit_forwarder: Arc<ExitForwarder>,
}

/// Running TUN loop. Dropping or [`MeshVpnLoop::stop`]
/// signals the read thread, closes our write-side fd copy,
/// and joins the read thread (bounded by its poll timeout).
pub struct MeshVpnLoop {
    inner: Arc<Mutex<Inner>>,
    stop: Arc<AtomicBool>,
    /// Write half of the TUN (shared with the read thread's
    /// local-packet echo).
    tun_write: Arc<Mutex<Option<std::fs::File>>>,
    read_thread: Option<std::thread::JoinHandle<()>>,
}

impl MeshVpnLoop {
    /// Start the loop on a TUN fd (Android `MeshVpnService`
    /// `tunFd()`, or a desktop tun device fd). The fd is
    /// duplicated; the caller keeps ownership of theirs.
    /// Sealed datagrams go to `outbound` for the app to send
    /// over P2P transport. The channel must be bounded
    /// (`sync_channel`): the read thread `try_send`s and
    /// drops+counts when full, so a slow/unreachable peer
    /// can never grow an unbounded queue of sealed packets.
    /// The fd is put in non-blocking mode (shared with the
    /// caller's duplicate) so TUN writes can never block
    /// the inbound path or `stop`/`Drop` indefinitely.
    /// `exit_config` supplies the per-peer exit policy and
    /// optional `VLESS`/`Trojan` upstream used by the exit
    /// forwarder (replies are sealed and sent through the same
    /// `outbound` channel).
    ///
    /// # Errors
    ///
    /// Reason text when the identity is invalid or the fd
    /// cannot be duplicated / set non-blocking.
    #[cfg(unix)]
    pub fn start(
        own_id: &str,
        tun_fd: std::os::unix::io::RawFd,
        outbound: SyncSender<VpnOutboundDatagram>,
        exit_config: MeshVpnExitConfig,
    ) -> Result<Self, String> {
        use std::os::unix::io::FromRawFd;
        let core = MeshVpn::new(own_id).map_err(|e| e.to_string())?;
        // SAFETY: dup(2) of a caller-owned live TUN fd; the
        // duplicated fd is owned by the File below and closed
        // exactly once when it drops.
        let dup_fd = unsafe { libc_dup(tun_fd) };
        if dup_fd < 0 {
            return Err("could not duplicate the TUN fd".to_string());
        }
        // SAFETY: dup_fd is a fresh owned fd from dup(2).
        let tun_read = unsafe { std::fs::File::from_raw_fd(dup_fd) };
        // A stale fd number can have been reused for a
        // regular file / directory / fifo between the service
        // closing its TUN and our dup: writing sealed IP
        // packets into such a file (or reading its contents
        // as packets) must be refused, not routed. A real
        // TUN is a character device; the test socketpair is
        // a socket. Those three shapes are rejected.
        validate_tun_fd(&tun_read)?;
        set_nonblocking(&tun_read)
            .map_err(|e| format!("could not set the TUN fd non-blocking: {e}"))?;
        let tun_write_file = tun_read
            .try_clone()
            .map_err(|e| format!("could not clone the TUN fd: {e}"))?;
        let inner: Arc<Mutex<Inner>> = Arc::new_cyclic(|weak| {
            let sink = Arc::new(LoopExitSink {
                inner: weak.clone(),
                outbound: outbound.clone(),
            });
            let forwarder = Arc::new(ExitForwarder::new(
                exit_config.proxy_link.clone(),
                sink,
            ));
            Mutex::new(Inner {
                core,
                stats: VpnLoopStats::default(),
                routes: BTreeMap::new(),
                gate: installed_peer_gate(),
                exit_config,
                exit_forwarder: forwarder,
            })
        });
        let stop = Arc::new(AtomicBool::new(false));
        let tun_write = Arc::new(Mutex::new(Some(tun_write_file)));
        let read_thread = {
            let inner = inner.clone();
            let stop = stop.clone();
            let tun_write = tun_write.clone();
            std::thread::Builder::new()
                .name("aether-mesh-vpn-tun".into())
                .spawn(move || {
                    read_loop(tun_read, &inner, &stop, &tun_write, &outbound);
                })
                .map_err(|e| format!("could not spawn the TUN read thread: {e}"))?
        };
        Ok(Self {
            inner,
            stop,
            tun_write,
            read_thread: Some(read_thread),
        })
    }

    /// Our virtual IP (the TUN address).
    #[must_use]
    pub fn own_vip(&self) -> Ipv4Addr {
        self.inner
            .lock()
            .map_or(Ipv4Addr::UNSPECIFIED, |inner| inner.core.own_vip())
    }

    /// Add a peer route with the session secret shared with
    /// that peer. Returns its virtual IP.
    ///
    /// # Errors
    ///
    /// Core rejection text (short secret, vip collision...).
    pub fn add_peer(
        &self,
        peer_id: &str,
        session_secret: &[u8],
        policy: VpnPeerPolicy,
    ) -> Result<Ipv4Addr, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "VPN state lock poisoned".to_string())?;
        let vip = inner
            .core
            .add_peer(peer_id, session_secret, policy)
            .map_err(|e| e.to_string())?;
        inner.routes.insert(
            peer_id.to_string(),
            (secret_fingerprint(session_secret), policy),
        );
        if policy.may_be_our_exit {
            inner
                .core
                .set_exit_peer(Some(peer_id))
                .map_err(|e| e.to_string())?;
        }
        Ok(vip)
    }

    /// Remove a peer route (keys zeroized in the core).
    pub fn remove_peer(&self, peer_id: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.core.remove_peer(peer_id);
            inner.routes.remove(peer_id);
        }
    }

    /// Peer ids with a live route right now, sorted. The
    /// settings peer list reads this while running, so the
    /// list can never claim routes the loop does not hold
    /// (or hide routes it does).
    #[must_use]
    pub fn peer_ids(&self) -> Vec<String> {
        self.inner.lock().map_or_else(
            |_| Vec::new(),
            |inner| inner.routes.keys().cloned().collect(),
        )
    }

    /// Replace the exit settings for the running loop: peer
    /// policies are applied on the next [`Self::sync_peers`]
    /// refresh and the forwarder's upstream proxy is swapped for
    /// flows created from now on.
    pub fn set_exit_config(&self, config: MeshVpnExitConfig) {
        if let Ok(mut inner) = self.inner.lock() {
            let proxy = config.proxy_link.clone();
            inner.exit_config = config;
            inner.exit_forwarder.set_proxy(proxy);
        }
    }

    /// Reconcile live routes with the currently routable
    /// set: routes for peers who are no longer accepted /
    /// sessionless are removed, new peers are added, and a
    /// peer whose session rekeyed or whose exit policy changed
    /// is re-added under the new secret/policy (drop old keys
    /// first so counters/epochs never carry across). Also
    /// re-selects the exit peer from the live policy. Returns
    /// (live routes, peers that failed to add). Called from the
    /// settings refresh; the per-packet gate covers revocation
    /// between refreshes.
    #[must_use]
    fn sync_peers(&self, desired: &[RoutablePeer]) -> (usize, usize) {
        let Ok(mut inner) = self.inner.lock() else {
            return (0, desired.len());
        };
        let desired_ids: BTreeSet<&str> = desired.iter().map(|p| p.peer_id.as_str()).collect();
        let stale: Vec<String> = inner
            .routes
            .keys()
            .filter(|peer_id| !desired_ids.contains(peer_id.as_str()))
            .cloned()
            .collect();
        for peer_id in stale {
            inner.core.remove_peer(&peer_id);
            inner.routes.remove(&peer_id);
        }
        let ids: Vec<&str> = desired.iter().map(|p| p.peer_id.as_str()).collect();
        let chosen = chosen_exit_peer(&inner.exit_config, &ids);
        let mut failed = 0usize;
        for peer in desired {
            let fingerprint = secret_fingerprint(&peer.secret);
            let policy = route_policy_for(&inner.exit_config, &peer.peer_id, chosen.as_deref());
            let unchanged = inner
                .routes
                .get(&peer.peer_id)
                .is_some_and(|(current, current_policy)| {
                    *current == fingerprint && *current_policy == policy
                });
            if unchanged {
                continue;
            }
            if inner.routes.contains_key(&peer.peer_id) {
                inner.core.remove_peer(&peer.peer_id);
                inner.routes.remove(&peer.peer_id);
            }
            if inner
                .core
                .add_peer(&peer.peer_id, &peer.secret, policy)
                .is_ok()
            {
                inner
                    .routes
                    .insert(peer.peer_id.clone(), (fingerprint, policy));
            } else {
                failed += 1;
            }
        }
        let chosen = chosen_exit_peer(&inner.exit_config, &ids);
        if inner.core.set_exit_peer(chosen.as_deref()).is_err() {
            // The chosen exit could not be selected (for
            // example its route failed to add): clear it so
            // non-mesh traffic is dropped instead of being
            // sent to the wrong peer.
            let _ = inner.core.set_exit_peer(None);
        }
        (inner.routes.len(), failed)
    }

    /// Per-packet revocation/rekey gate for one routed
    /// peer (inbound form: a rekeyed peer is re-added under
    /// the new secret and the datagram, sealed under it,
    /// proceeds). See the free `ensure_route_current`.
    fn ensure_route_current(&self, peer_id: &str) -> bool {
        ensure_route_current(&self.inner, peer_id, None)
    }

    /// Deliver one inbound datagram from `peer_id`: open it
    /// in the core, write a mesh packet to the TUN, or hand an
    /// authorised exit-forward packet to the exit forwarder.
    /// Returns `true` when a packet reached the TUN.
    /// Forged/replayed/spoofed datagrams and unauthorised
    /// exit attempts are dropped and counted, never written.
    pub fn deliver_inbound(&self, peer_id: &str, datagram: &[u8]) -> bool {
        if !self.ensure_route_current(peer_id) {
            return false;
        }
        let packet = {
            let Ok(mut inner) = self.inner.lock() else {
                return false;
            };
            match inner.core.receive(peer_id, datagram) {
                Ok(packet) => packet,
                Err(VpnDrop::ExitNotAuthorised) => {
                    inner.stats.exit_dropped = inner.stats.exit_dropped.saturating_add(1);
                    return false;
                }
                Err(_) => return false,
            }
        };
        if MeshVpn::is_exit_forward(&packet) {
            let forwarder = {
                let Ok(mut inner) = self.inner.lock() else {
                    return false;
                };
                inner.stats.exit_forwarded = inner.stats.exit_forwarded.saturating_add(1);
                inner.exit_forwarder.clone()
            };
            // Never call the forwarder under the state lock:
            // it may spawn a relay thread or open a proxy
            // connection, and reply threads take the same lock
            // to seal + queue the response.
            forwarder.forward(peer_id, &packet);
            return false;
        }
        self.write_tun(&packet)
    }

    /// Current counters (core + loop).
    #[must_use]
    pub fn stats(&self) -> VpnLoopStats {
        self.inner.lock().map_or_else(
            |_| VpnLoopStats::default(),
            |inner| {
                let mut stats = inner.stats;
                stats.core = inner.core.stats();
                stats.exit_use = inner.exit_config.use_exit_node;
                stats.exit_selected = inner.core.exit_peer().is_some();
                stats.exit_volunteer = inner.exit_config.volunteer_exit;
                stats
            },
        )
    }

    /// Snapshot of the exit forwarder counters (UDP/TCP flows,
    /// failures) independent of the loop stats.
    #[must_use]
    pub fn exit_forwarder_stats(&self) -> aether_media::exit_forwarder::ExitForwarderStats {
        let forwarder = self
            .inner
            .lock()
            .ok()
            .map(|inner| inner.exit_forwarder.clone());
        forwarder.map_or_else(
            || aether_media::exit_forwarder::ExitForwarderStats::default(),
            |forwarder| forwarder.stats(),
        )
    }

    /// Whether the TUN read thread is still running. It
    /// exits on TUN error/HUP (e.g. the system revoked the
    /// VPN or another VPN replaced ours), so the settings
    /// UI checks this instead of claiming "on" forever
    /// after a revoke.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.read_thread
            .as_ref()
            .is_some_and(|thread| !thread.is_finished())
    }

    /// Stop the loop: signal the read thread (it wakes at
    /// least every poll timeout), close our write-side TUN
    /// fd copy, and join it.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.tun_write.lock() {
            *guard = None;
        }
        if let Some(thread) = self.read_thread.take() {
            let _ = thread.join();
        }
    }

    fn write_tun(&self, packet: &[u8]) -> bool {
        let written = {
            let Ok(mut guard) = self.tun_write.lock() else {
                return false;
            };
            let Some(file) = guard.as_mut() else {
                return false;
            };
            write_packet_once(file, packet)
        };
        if let Ok(mut inner) = self.inner.lock() {
            if written {
                inner.stats.tun_written = inner.stats.tun_written.saturating_add(1);
            } else {
                inner.stats.io_errors = inner.stats.io_errors.saturating_add(1);
            }
        }
        written
    }
}

impl Drop for MeshVpnLoop {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Refuse an fd that cannot be a TUN: a regular file,
/// directory or fifo (the shapes a reused stale fd number
/// takes). Character devices (real TUN) and sockets (the
/// test stand-in) pass.
#[cfg(unix)]
fn validate_tun_fd(file: &std::fs::File) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: fstat on a live owned fd; writes only `stat`.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &raw mut stat) } != 0 {
        return Err(format!(
            "could not stat the TUN fd: {}",
            std::io::Error::last_os_error()
        ));
    }
    let kind = stat.st_mode & libc::S_IFMT;
    if kind == libc::S_IFREG || kind == libc::S_IFDIR || kind == libc::S_IFIFO {
        return Err(
            "TUN fd is not a TUN device (stale or reused fd); refusing to route on it".to_string(),
        );
    }
    Ok(())
}

/// Put the TUN fd in non-blocking mode. `O_NONBLOCK` lives
/// on the open file description, so this also affects the
/// caller's duplicate; the Android service never reads or
/// writes its copy, and the read loop already polls.
#[cfg(unix)]
fn set_nonblocking(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: fcntl on a live owned fd; F_GETFL reads flags,
    // F_SETFL writes them back with O_NONBLOCK added.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: same live fd, flag word derived from F_GETFL.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Write exactly one packet with a single `write(2)`.
/// `write_all` on a packet device can partial-write then
/// retry the remainder as a second, corrupt packet; a
/// non-blocking TUN either takes the whole packet or
/// returns `EAGAIN`, in which case the packet is dropped
/// and counted by the caller.
fn write_packet_once(file: &mut std::fs::File, packet: &[u8]) -> bool {
    matches!(file.write(packet), Ok(n) if n == packet.len())
}

/// Free-function form of the per-packet gate, shared by
/// the read thread (which holds only the inner state) and
/// [`MeshVpnLoop::ensure_route_current`].
fn ensure_route_current(
    inner: &Arc<Mutex<Inner>>,
    peer_id: &str,
    sealed_under: Option<[u8; 32]>,
) -> bool {
    let (gate, stored) = {
        let Ok(guard) = inner.lock() else {
            return false;
        };
        (guard.gate.clone(), guard.routes.get(peer_id).copied())
    };
    let Some(gate) = gate else {
        return stored.is_some();
    };
    let Some((stored_fingerprint, policy)) = stored else {
        return false;
    };
    match gate(peer_id) {
        None => {
            if let Ok(mut guard) = inner.lock() {
                guard.core.remove_peer(peer_id);
                guard.routes.remove(peer_id);
                guard.stats.revoked_dropped = guard.stats.revoked_dropped.saturating_add(1);
            }
            false
        }
        Some(secret) if secret_fingerprint(&secret) == stored_fingerprint => true,
        Some(secret) => {
            // Rekeyed: re-add under the new secret. An
            // inbound datagram was sealed under the new
            // secret and proceeds; an outbound packet sealed
            // under the old one (`sealed_under` names it) is
            // dropped — the peer could not open it anyway.
            let fingerprint = secret_fingerprint(&secret);
            let Ok(mut guard) = inner.lock() else {
                return false;
            };
            if guard
                .routes
                .get(peer_id)
                .is_some_and(|(current, _)| *current == fingerprint)
            {
                return true;
            }
            guard.core.remove_peer(peer_id);
            guard.routes.remove(peer_id);
            if guard.core.add_peer(peer_id, &secret, policy).is_ok() {
                guard
                    .routes
                    .insert(peer_id.to_string(), (fingerprint, policy));
                sealed_under.is_none_or(|sealed| sealed == fingerprint)
            } else {
                false
            }
        }
    }
}

#[cfg(unix)]
fn read_loop(
    mut tun: std::fs::File,
    inner: &Arc<Mutex<Inner>>,
    stop: &Arc<AtomicBool>,
    tun_write: &Arc<Mutex<Option<std::fs::File>>>,
    outbound: &std::sync::mpsc::SyncSender<VpnOutboundDatagram>,
) {
    use std::os::unix::io::AsRawFd;
    let mut buf = vec![0u8; VPN_MTU + 64];
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        // Bounded poll instead of a bare blocking read:
        // shutdown closes only the write-side duplicate, and
        // close(2) never interrupts a read(2) blocked on
        // another duplicate of the same TUN/socket — that
        // hung stop()/Drop (and CI) forever on an idle link.
        // The timeout re-checks `stop`, bounding join latency
        // to ~200 ms; this thread is the sole reader, so a
        // readable fd still has its packet when we read.
        let mut pfd = libc::pollfd {
            fd: tun.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a live local pollfd for the TUN
        // fd owned by `tun`; poll writes only `revents`.
        let ready = unsafe { libc::poll(&raw mut pfd, 1, 200) };
        if ready == 0 {
            continue;
        }
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if let Ok(mut guard) = inner.lock() {
                guard.stats.io_errors = guard.stats.io_errors.saturating_add(1);
            }
            return;
        }
        if pfd.revents & (libc::POLLIN | libc::POLLHUP) == 0 {
            // POLLERR/POLLNVAL (or nothing readable): never
            // fall through to a read that could block.
            if pfd.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                if let Ok(mut guard) = inner.lock() {
                    guard.stats.io_errors = guard.stats.io_errors.saturating_add(1);
                }
                return;
            }
            continue;
        }
        match tun.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                let packet = &buf[..n];
                let (outcome, sealed_under) = {
                    let Ok(mut guard) = inner.lock() else {
                        return;
                    };
                    guard.stats.tun_read = guard.stats.tun_read.saturating_add(1);
                    let routes_before: BTreeMap<String, [u8; 32]> = guard
                        .routes
                        .iter()
                        .map(|(peer, (fingerprint, _))| (peer.clone(), *fingerprint))
                        .collect();
                    let outcome = guard.core.route_outbound(packet);
                    let sealed_under = match &outcome {
                        Ok(VpnOutbound::Sealed { peer_id, .. }) => {
                            routes_before.get(peer_id).copied()
                        }
                        _ => None,
                    };
                    (outcome, sealed_under)
                };
                match outcome {
                    Ok(VpnOutbound::Sealed { peer_id, datagram }) => {
                        // Revocation/rekey gate: this packet
                        // was sealed under the route's secret;
                        // if the peer was blocked/declined or
                        // rekeyed since, drop it (the route is
                        // removed or re-keyed inside) instead
                        // of sending to a revoked peer.
                        if !ensure_route_current(inner, &peer_id, sealed_under) {
                            continue;
                        }
                        match outbound.try_send((peer_id, datagram)) {
                            Ok(()) => {
                                if let Ok(mut guard) = inner.lock() {
                                    guard.stats.queued = guard.stats.queued.saturating_add(1);
                                }
                            }
                            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                                // Bounded queue full: drop and
                                // count, never grow without bound
                                // behind a slow forwarder.
                                if let Ok(mut guard) = inner.lock() {
                                    guard.stats.outbound_dropped =
                                        guard.stats.outbound_dropped.saturating_add(1);
                                }
                            }
                            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => return,
                        }
                    }
                    Ok(VpnOutbound::Local) => {
                        let written = match tun_write.lock() {
                            Ok(mut guard) => guard
                                .as_mut()
                                .is_some_and(|file| write_packet_once(file, packet)),
                            Err(_) => false,
                        };
                        if let Ok(mut guard) = inner.lock() {
                            if written {
                                guard.stats.tun_written = guard.stats.tun_written.saturating_add(1);
                            } else {
                                guard.stats.io_errors = guard.stats.io_errors.saturating_add(1);
                            }
                        }
                    }
                    Err(_drop) => {
                        // Counted in core stats; never leaked.
                    }
                }
            }
            Err(error) => {
                if error.kind() == std::io::ErrorKind::WouldBlock {
                    // Spurious poll wakeup on the non-blocking
                    // fd; loop back to poll/stop check.
                    continue;
                }
                if error.kind() == std::io::ErrorKind::Interrupted && !stop.load(Ordering::SeqCst) {
                    continue;
                }
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                if let Ok(mut guard) = inner.lock() {
                    guard.stats.io_errors = guard.stats.io_errors.saturating_add(1);
                }
                return;
            }
        }
    }
}

/// `dup(2)` without a libc dependency in the app crate:
/// declared directly, same audited-FFI pattern as the other
/// Android bridges.
///
/// # Safety
///
/// `fd` must be a live file descriptor; the returned fd is
/// a new owned descriptor the caller must close.
#[cfg(unix)]
unsafe fn libc_dup(fd: std::os::unix::io::RawFd) -> std::os::unix::io::RawFd {
    unsafe extern "C" {
        fn dup(oldfd: i32) -> i32;
    }
    // SAFETY: dup(2) on a caller-guaranteed live fd.
    unsafe { dup(fd) }
}

// ---- Settings UI entry (Settings -> Network) ----
//
// Until now the core, the Android `MeshVpnService` and the
// consent bridge existed with no caller: the capability was
// advertised but a user could never turn the mesh VPN on.
// This section is that entry point: one Start/Stop button,
// an honest status line, and the peer mesh addresses.
//
// Start flow (Android): collect routable peers first (no
// consent prompt for an empty mesh), then
// `start_mesh_vpn_service` — which launches the system
// `VpnService.prepare` consent dialog when approval is
// missing — poll `mesh_vpn_consent_granted` while the user
// decides, start the service, poll for the TUN fd, and hand
// it to `crate::start_mesh_vpn`. Every step runs on a
// worker thread; the button becomes Stop/Cancel meanwhile.
// A generation counter plus a lifecycle lock cancel a
// stale worker when the user stops mid-consent/mid-start:
// the superseded worker exits without tearing anything
// down, and the queued stop/newer-start worker (which
// re-checks its generation under the lock) owns teardown
// or replacement — a stale worker can never kill a newer
// VPN, and a queued stop can never kill a restarted one.
//
// Peer routes: accepted contacts only, keyed by the session
// handshake hash shared with that peer (the same
// ratchet-bound secret call signalling uses; nothing secret
// travels). A contact with no completed session has no
// route and is counted as skipped in the status, never
// silently included. Post-start changes are enforced: a
// per-packet gate drops (and unroutes) a peer who is
// blocked/declined after start, re-keys a rekeyed peer on
// the next packet, and the settings refresh reconciles
// additions/removals and lists the live routes.
//
// Exit node: enabled by default (both offering this phone
// and using a selected trusted accepted contact), pure Rust
// in aether-media (`vpn.rs` + `exit_forwarder.rs` +
// `tunnel.rs` VLESS/Trojan over rustls TLS with SNI). Full
// IPv4 + DNS route through the Android TUN; IPv6 is captured
// and dropped, fail closed. Honest limits stated in the UI:
// exit nodes see destination IPs/DNS, no anonymity or
// leak-proof claim, session-static keys, IPv4 only. Desktop
// has no TUN glue wired, so Start there reports unavailable
// instead of pretending.

/// UI phase of the mesh VPN. `Failed` carries the (EN, BN)
/// reason shown verbatim in the status line.
#[derive(Clone, Debug, PartialEq, Eq)]
enum MeshVpnPhase {
    Off,
    AwaitingConsent,
    Starting,
    Running { peers: usize, own_vip: Ipv4Addr },
    Failed(String, String),
}

impl MeshVpnPhase {
    /// Button shows Stop/Cancel in every non-off phase, so
    /// a stuck consent/start is always cancellable.
    fn is_active(&self) -> bool {
        matches!(
            self,
            Self::AwaitingConsent | Self::Starting | Self::Running { .. }
        )
    }
}

/// Process-wide UI state (one app, one mesh VPN — same
/// pattern as the saved call-audio state in `android.rs`).
/// The authoritative "is traffic moving" check is always
/// the loop itself (`MeshVpnLoop::is_alive`); this only
/// remembers the phase the user asked for.
static UI_PHASE: Mutex<MeshVpnPhase> = Mutex::new(MeshVpnPhase::Off);
/// Bumped on every start/stop; a worker whose generation
/// no longer matches must not start anything — and must
/// not tear anything down either: teardown belongs to the
/// stop/newer-start worker queued behind it on
/// [`LIFECYCLE`]. (The old code let a stale start worker
/// call `stop_mesh_vpn`/`stop_mesh_vpn_service`
/// unconditionally, killing a newer VPN the user had
/// already turned on, and a queued stop worker could do
/// the same after a quick stop->start.)
static UI_GENERATION: AtomicU64 = AtomicU64::new(0);
/// Serialises start workers and stop teardowns. A start
/// worker holds it for its whole sequence (consent wait
/// included; it polls the generation and exits promptly
/// on cancel), so no newer start/stop teardown can run
/// concurrently with it. Mutex order is not fair, so every
/// queued worker re-checks its generation after acquiring:
/// a superseded stop skips teardown (the newer start
/// replaces the old loop/service itself), a superseded
/// start exits without touching anything.
static LIFECYCLE: Mutex<()> = Mutex::new(());

fn phase() -> MeshVpnPhase {
    UI_PHASE
        .lock()
        .map_or(MeshVpnPhase::Off, |guard| guard.clone())
}

/// Bump the generation and set the phase atomically under
/// the phase lock, so a worker's check-then-set transition
/// (`set_phase_if_current`) can never land after a stop's
/// Off / a newer start's Starting.
fn begin_transition(next: MeshVpnPhase) -> u64 {
    let generation = UI_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    if let Ok(mut guard) = UI_PHASE.lock() {
        *guard = next;
    }
    generation
}

fn set_phase_if_current(generation: u64, next: MeshVpnPhase) -> bool {
    if let Ok(mut guard) = UI_PHASE.lock()
        && generation_current(generation)
    {
        *guard = next;
        return true;
    }
    false
}

fn generation_current(generation: u64) -> bool {
    UI_GENERATION.load(Ordering::SeqCst) == generation
}

/// Install the per-packet peer gate (see [`PeerGate`]) for
/// loops started from now on. The lookup is cached for
/// 250 ms per peer: revocation lands within that plus one
/// packet, without a store read per packet.
fn install_peer_gate(state: &Arc<AppState>) {
    let state = state.clone();
    let cache: Mutex<BTreeMap<String, (std::time::Instant, Option<zeroize::Zeroizing<Vec<u8>>>)>> =
        Mutex::new(BTreeMap::new());
    let gate: PeerGate = Arc::new(move |peer_id: &str| {
        if let Ok(guard) = cache.lock()
            && let Some((at, cached)) = guard.get(peer_id)
            && at.elapsed() < std::time::Duration::from_millis(250)
        {
            return cached
                .as_ref()
                .map(|secret| zeroize::Zeroizing::new(secret.to_vec()));
        }
        let fresh = if peer_is_accepted_contact(&state, peer_id) {
            state
                .session
                .session_handshake_hash(peer_id)
                .ok()
                .map(|secret| zeroize::Zeroizing::new(secret.to_vec()))
        } else {
            None
        };
        if let Ok(mut guard) = cache.lock() {
            guard.insert(
                peer_id.to_string(),
                (
                    std::time::Instant::now(),
                    fresh
                        .as_ref()
                        .map(|secret| zeroize::Zeroizing::new(secret.to_vec())),
                ),
            );
        }
        fresh
    });
    if let Ok(mut guard) = PEER_GATE.lock() {
        *guard = Some(gate);
    }
}

/// One routable peer: endpoint id (the route key — a
/// linked device routes under its own endpoint id, whose
/// hash is the mesh IP that device actually owns), its
/// canonical identity, session secret, mesh IP.
struct RoutablePeer {
    peer_id: String,
    canonical: String,
    secret: zeroize::Zeroizing<Vec<u8>>,
    vip: Ipv4Addr,
}

/// One candidate endpoint for [`select_routable`].
struct Candidate {
    peer_id: String,
    canonical: String,
    accepted: bool,
    secret: Option<zeroize::Zeroizing<Vec<u8>>>,
}

/// Select routable endpoints from candidates, grouped by
/// canonical identity. The accepted gate is per identity
/// (a linked device of an accepted contact is accepted),
/// but routes/sessions/mesh IPs are per endpoint — the old
/// flat list mixed the two: a book-accepted identity with
/// its session on a linked tablet counted as "skipped"
/// even when the tablet endpoint was routable, and legacy
/// rows double-counted. Here an identity counts as skipped
/// only when it is accepted and no endpoint of it has a
/// session; every accepted endpoint with a session routes.
/// Our own identity (incl. own linked devices) never
/// routes and never counts as skipped. Virtual-IP
/// collisions drop the later endpoint and count as skipped.
fn select_routable(
    candidates: Vec<Candidate>,
    own_canonical: &str,
    own_vip: Ipv4Addr,
) -> (Vec<RoutablePeer>, usize) {
    // Dedupe endpoints, merging facts (a candidate seen via
    // the book and via a legacy row is one endpoint).
    let mut by_peer: BTreeMap<String, Candidate> = BTreeMap::new();
    for candidate in candidates {
        match by_peer.get_mut(&candidate.peer_id) {
            Some(existing) => {
                existing.accepted |= candidate.accepted;
                if existing.secret.is_none() {
                    existing.secret = candidate.secret;
                }
            }
            None => {
                by_peer.insert(candidate.peer_id.clone(), candidate);
            }
        }
    }
    let mut accepted_identities: BTreeSet<String> = BTreeSet::new();
    let mut routable_identities: BTreeSet<String> = BTreeSet::new();
    let mut seen_vips = BTreeSet::new();
    seen_vips.insert(own_vip);
    let mut routable = Vec::new();
    let mut collisions = 0usize;
    for candidate in by_peer.into_values() {
        if candidate.canonical == own_canonical || !candidate.accepted {
            continue;
        }
        accepted_identities.insert(candidate.canonical.clone());
        let Some(secret) = candidate.secret else {
            continue;
        };
        let vip = virtual_ip_for_peer(&candidate.peer_id);
        if !seen_vips.insert(vip) {
            collisions += 1;
            continue;
        }
        routable_identities.insert(candidate.canonical.clone());
        routable.push(RoutablePeer {
            peer_id: candidate.peer_id,
            canonical: candidate.canonical,
            secret,
            vip,
        });
    }
    let skipped = accepted_identities.difference(&routable_identities).count() + collisions;
    (routable, skipped)
}

/// Accepted contacts with a completed session, as routable
/// endpoints, plus how many accepted identities were
/// skipped (no endpoint session yet, or a mesh-IP
/// collision). Candidates come from the contact book,
/// every contact row (legacy rows and linked-device
/// endpoints), and conversation rosters (a linked device
/// met only in a group); the canonical accepted gate
/// decides each one, so widening the candidate set cannot
/// admit a stranger.
fn collect_routable_peers(state: &AppState) -> (Vec<RoutablePeer>, usize) {
    let mut candidate_ids: Vec<String> = state
        .contact_book
        .lock()
        .map(|book| book.accepted_peers())
        .unwrap_or_default();
    for contact in state.store.list_contacts().unwrap_or_default() {
        candidate_ids.push(contact.peer_id.clone());
    }
    for conversation in state.store.list_conversations().unwrap_or_default() {
        candidate_ids.extend(conversation.members);
    }
    candidate_ids.sort();
    candidate_ids.dedup();
    let own_canonical = state.session.canonical_identity(&state.local_peer_id);
    let candidates = candidate_ids
        .into_iter()
        .filter(|peer_id| peer_id != &state.local_peer_id)
        .map(|peer_id| {
            let canonical = state.session.canonical_identity(&peer_id);
            let accepted = peer_is_accepted_contact(state, &peer_id);
            let secret = if accepted {
                state
                    .session
                    .session_handshake_hash(&peer_id)
                    .ok()
                    .map(|secret| zeroize::Zeroizing::new(secret.to_vec()))
            } else {
                None
            };
            Candidate {
                peer_id,
                canonical,
                accepted,
                secret,
            }
        })
        .collect();
    let own_vip = virtual_ip_for_peer(&state.local_peer_id);
    select_routable(candidates, &own_canonical, own_vip)
}

/// (EN, BN) status line for a running loop: queue/TUN
/// counters, the three-state exit description and the honest
/// privacy limits.
fn running_status_text(
    own_vip: Ipv4Addr,
    peers: usize,
    stats: Option<VpnLoopStats>,
) -> (String, String) {
    // Honest labels: sealed != sent (queue-full and
    // revocation drops happen after sealing, and
    // queuing is not delivery), opened != delivered.
    // Show the queue, TUN-write and exit counters that
    // actually moved.
    let (
        queued,
        dropped,
        written,
        exit_dropped,
        exit_forwarded,
        exit_replies,
        exit_use,
        exit_selected,
    ) = stats.map_or((0, 0, 0, 0, 0, 0, false, false), |s| {
        (
            s.queued,
            s.outbound_dropped + s.revoked_dropped,
            s.tun_written,
            s.exit_dropped,
            s.exit_forwarded,
            s.exit_replies,
            s.exit_use,
            s.exit_selected,
        )
    });
    let (exit_en, exit_bn) = if exit_use && exit_selected {
        (
            "on — this phone uses a selected exit peer for non-mesh traffic",
            "চালু — মেশ নয় এমন ট্রাফিকের জন্য এই ফোন নির্বাচিত এক্সিট পিয়ার ব্যবহার করে",
        )
    } else if exit_use {
        (
            "enabled but no exit peer is selected right now — non-mesh traffic is blocked (fail closed), never leaked",
            "চালু কিন্তু এখন কোনো এক্সিট পিয়ার নির্বাচিত নেই — মেশ নয় এমন ট্রাফিক বন্ধ থাকে (fail closed), কখনো লিক করে না",
        )
    } else {
        (
            "off — only peer mesh addresses are routed",
            "বন্ধ — শুধু পিয়ারদের মেশ ঠিকানাই রুট হয়",
        )
    };
    let (volunteer_en, volunteer_bn) = if stats.is_some_and(|s| s.exit_volunteer) {
        (
            " This phone also accepts exit traffic from trusted contacts.",
            " এই ফোন বিশ্বস্ত যোগাযোগদের এক্সিট ট্রাফিকও গ্রহণ করে।",
        )
    } else {
        ("", "")
    };
    (
        format!(
            "On. Your mesh address is {own_vip}; {peers} peer route(s). Queued {queued} packet(s) for sending ({dropped} dropped), wrote {written} received packet(s) to the mesh. Internet exit: {exit_en}.{volunteer_en} Forwarded {exit_forwarded} exit packet(s), returned {exit_replies} exit reply packet(s), refused {exit_dropped} exit packet(s). Exit nodes can see destination IPs and DNS; IPv4 only (IPv6 is dropped, never leaked); keys are session-static: recorded packets have no forward secrecy."
        ),
        format!(
            "চালু। আপনার মেশ ঠিকানা {own_vip}; {peers}টি পিয়ার রুট। পাঠানোর জন্য {queued}টি প্যাকেট সারিতে গেছে ({dropped}টি বাদ পড়েছে), পাওয়া {written}টি প্যাকেট মেশে লেখা হয়েছে। ইন্টারনেট এক্সিট: {exit_bn}।{volunteer_bn} {exit_forwarded}টি এক্সিট প্যাকেট ফরওয়ার্ড ও {exit_replies}টি এক্সিট রিপ্লাই পাঠানো হয়েছে, {exit_dropped}টি প্রত্যাখ্যাত। এক্সিট নোড গন্তব্যের IP ও DNS দেখতে পায়; শুধু IPv4 (IPv6 বাদ পড়ে, কখনো লিক করে না); কী সেশন-স্থির: রেকর্ড করা প্যাকেটের ফরওয়ার্ড সিক্রেসি নেই।"
        ),
    )
}

/// (EN, BN) status line for a phase. `routable`/`skipped`
/// describe the current peer set for the Off line;
/// `stats` is the live loop counters for the Running line.
fn status_text(
    phase: &MeshVpnPhase,
    routable: usize,
    skipped: usize,
    stats: Option<VpnLoopStats>,
) -> (String, String) {
    match phase {
        MeshVpnPhase::Off => {
            if routable == 0 {
                (
                    "Off. No accepted contact has a completed session yet, so there is no peer to route to. Message a contact first, then start Mesh VPN on both phones."
                        .to_string(),
                    "বন্ধ। কোনো গৃহীত যোগাযোগের সঙ্গে এখনো সম্পূর্ণ সেশন নেই, তাই রুট করার মতো পিয়ার নেই। আগে কোনো যোগাযোগকে বার্তা পাঠান, তারপর দুই ফোনেই মেশ VPN চালু করুন।"
                        .to_string(),
                )
            } else {
                let skipped_en = if skipped > 0 {
                    format!(" {skipped} accepted contact(s) skipped (no session yet or address collision).")
                } else {
                    String::new()
                };
                let skipped_bn = if skipped > 0 {
                    format!(" {skipped} জন গৃহীত যোগাযোগ বাদ পড়েছেন (এখনো সেশন নেই বা ঠিকানার সংঘর্ষ)।")
                } else {
                    String::new()
                };
                (
                    format!(
                        "Off. {routable} accepted contact(s) can be routed. Both phones must start Mesh VPN.{skipped_en}"
                    ),
                    format!(
                        "বন্ধ। {routable} জন গৃহীত যোগাযোগকে রুট করা যাবে। দুই ফোনেই মেশ VPN চালু করতে হবে।{skipped_bn}"
                    ),
                )
            }
        }
        MeshVpnPhase::AwaitingConsent => (
            "Waiting for Android VPN consent — approve the system dialog to continue, or tap Stop to cancel."
                .to_string(),
            "Android VPN অনুমতির অপেক্ষায় — চালিয়ে যেতে সিস্টেম ডায়ালগে অনুমতি দিন, অথবা বাতিল করতে বন্ধ করুন চাপুন।"
                .to_string(),
        ),
        MeshVpnPhase::Starting => (
            "Starting Mesh VPN…".to_string(),
            "মেশ VPN চালু হচ্ছে…".to_string(),
        ),
        MeshVpnPhase::Running { peers, own_vip } => {
            running_status_text(*own_vip, *peers, stats)
        }
        MeshVpnPhase::Failed(en, bn) => (en.clone(), bn.clone()),
    }
}

/// Repaint the settings Mesh VPN block from the real loop
/// state. A Running phase whose read thread died (system
/// revoke, another VPN took over) is corrected to a failed
/// status and cleaned up here — never left claiming "On".
pub(crate) fn refresh(app: &AppWindow, state: &AppState) {
    let generation = UI_GENERATION.load(Ordering::SeqCst);
    let mut current = phase();
    let (loop_alive, mut stats) = state.mesh_vpn.lock().map_or((false, None), |guard| {
        guard
            .as_ref()
            .map_or((false, None), |vpn| (vpn.is_alive(), Some(vpn.stats())))
    });
    if matches!(current, MeshVpnPhase::Running { .. }) && !loop_alive {
        // Dead-loop cleanup only under the lifecycle lock:
        // if a start/stop worker is in flight it owns the
        // loop/service, and stopping here could kill the
        // newer VPN it is bringing up. The next refresh
        // after that worker finishes reconciles.
        if let Ok(_lifecycle) = LIFECYCLE.try_lock()
            && generation_current(generation)
            && matches!(phase(), MeshVpnPhase::Running { .. })
        {
            let _ = crate::stop_mesh_vpn(state);
            #[cfg(target_os = "android")]
            let _ = crate::android::stop_mesh_vpn_service();
            current = MeshVpnPhase::Failed(
                "Mesh VPN stopped — Android revoked it or another VPN replaced it. Tap Start to try again."
                    .to_string(),
                "মেশ VPN বন্ধ হয়ে গেছে — Android অনুমতি তুলে নিয়েছে বা অন্য VPN তার জায়গা নিয়েছে। আবার চেষ্টা করতে চালু করুন চাপুন।"
                    .to_string(),
            );
            set_phase_if_current(generation, current.clone());
        }
    }
    let (routable, skipped) = collect_routable_peers(state);
    let exit_config = exit_config_from_settings(state);
    let exit_error = exit_config.as_ref().err().cloned();
    // While running, apply the current exit settings, reconcile
    // live routes with the current routable set (revocations,
    // new sessions, rekeys, exit policy changes) and list the
    // routes the loop actually holds — the list and the route
    // set must never disagree.
    let mut route_ids: Option<Vec<String>> = None;
    if let MeshVpnPhase::Running { own_vip, .. } = current
        && loop_alive
        && let Ok(guard) = state.mesh_vpn.lock()
        && let Some(vpn) = guard.as_ref()
    {
        if let Ok(config) = &exit_config {
            vpn.set_exit_config(config.clone());
        }
        let (routes, _failed) = vpn.sync_peers(&routable);
        route_ids = Some(vpn.peer_ids());
        stats = Some(vpn.stats());
        if set_phase_if_current(
            generation,
            MeshVpnPhase::Running {
                peers: routes,
                own_vip,
            },
        ) {
            current = phase();
        }
    }
    let peer_lines: Vec<String> = match &route_ids {
        Some(ids) => ids
            .iter()
            .take(20)
            .map(|peer_id| {
                let vip = virtual_ip_for_peer(peer_id);
                let canonical = state.session.canonical_identity(peer_id);
                if canonical == *peer_id {
                    format!("{} — {}", display_name_for(state, peer_id), vip)
                } else {
                    // Linked-device endpoint of an accepted
                    // identity: name the device so two routes
                    // for one person are distinguishable.
                    let short: String = peer_id
                        .chars()
                        .rev()
                        .take(6)
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect();
                    format!(
                        "{} — {} ({})",
                        display_name_for(state, &canonical),
                        vip,
                        tr(
                            state,
                            &format!("device …{short}"),
                            &format!("ডিভাইস …{short}")
                        )
                    )
                }
            })
            .collect(),
        None => routable
            .iter()
            .take(20)
            .map(|peer| {
                if peer.canonical == peer.peer_id {
                    format!("{} — {}", display_name_for(state, &peer.peer_id), peer.vip)
                } else {
                    let short: String = peer
                        .peer_id
                        .chars()
                        .rev()
                        .take(6)
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect();
                    format!(
                        "{} — {} ({})",
                        display_name_for(state, &peer.canonical),
                        peer.vip,
                        tr(
                            state,
                            &format!("device …{short}"),
                            &format!("ডিভাইস …{short}")
                        )
                    )
                }
            })
            .collect(),
    };
    let listed_total = route_ids.as_ref().map_or(routable.len(), Vec::len);
    let mut peers_text = peer_lines.join("\n");
    if listed_total > peer_lines.len() {
        let more = listed_total - peer_lines.len();
        peers_text.push_str(&format!(
            "\n{}",
            tr(state, &format!("+{more} more"), &format!("আরও {more} জন"),)
        ));
    }
    let routable_count = routable.len();
    // Routable secrets are Zeroizing: dropping wipes them.
    drop(routable);
    let (en, bn) = status_text(&current, routable_count, skipped, stats);
    app.set_mesh_vpn_running(current.is_active());
    app.set_mesh_vpn_status(SharedString::from(tr(state, &en, &bn).to_string()));
    app.set_mesh_vpn_peers(SharedString::from(peers_text));
    apply_exit_settings_ui(app, state, exit_error.as_deref());
}

/// Push persisted exit settings and any validation error into
/// the Mesh VPN settings block.
fn apply_exit_settings_ui(app: &AppWindow, state: &AppState, exit_error: Option<&str>) {
    if let Ok(extra) = state.extra_settings.lock() {
        app.set_mesh_use_exit(extra.use_exit_node);
        app.set_mesh_exit_volunteer(extra.volunteer_exit);
        app.set_mesh_proxy_link(SharedString::from(extra.proxy_link.clone()));
    }
    let proxy_error = exit_error.map_or_else(String::new, |error| {
        let en = format!("Exit settings problem: {error}");
        let bn = format!("এক্সিট সেটিংসের সমস্যা: {error}");
        tr(state, &en, &bn).to_string()
    });
    app.set_mesh_proxy_link_error(SharedString::from(proxy_error));
}

/// Wire the Settings -> Network Mesh VPN controls.
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
    refresh(app, state);
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_mesh_vpn_toggle(move || {
        if phase().is_active() {
            stop_from_ui(&weak, &state_clone);
        } else {
            start_from_ui(&weak, &state_clone);
        }
    });
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_mesh_exit_changed(move |which, enabled| {
        let mut extra = state_clone
            .extra_settings
            .lock()
            .ok()
            .map_or_else(ExtraSettings::default, |guard| guard.clone());
        let route_changed = match which.as_str() {
            "use" => {
                extra.use_exit_node = enabled;
                true
            }
            "volunteer" => {
                extra.volunteer_exit = enabled;
                false
            }
            _ => return,
        };
        extra.mesh_exit_defaults_migrated = true;
        if let Err(e) = save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra) {
            warn!("could not persist mesh exit setting: {e}");
            return;
        }
        if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
        settings_changed(&weak, &state_clone, route_changed);
    });
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_mesh_proxy_link_changed(move |text| {
        let link = text.trim().to_string();
        if !link.is_empty()
            && let Err(error) = ProxyLink::parse(&link)
        {
            if let Some(app) = weak.upgrade() {
                let en = format!("Proxy link not saved: {error}");
                let bn = format!("প্রক্সি লিংক সংরক্ষণ হয়নি: {error}");
                app.set_mesh_proxy_link_error(SharedString::from(
                    tr(&state_clone, &en, &bn).to_string(),
                ));
            }
            return;
        }
        let mut extra = state_clone
            .extra_settings
            .lock()
            .ok()
            .map_or_else(ExtraSettings::default, |guard| guard.clone());
        extra.proxy_link = link;
        extra.mesh_exit_defaults_migrated = true;
        if let Err(e) = save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra) {
            warn!("could not persist mesh proxy link: {e}");
            return;
        }
        if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
        settings_changed(&weak, &state_clone, false);
    });
}

#[cfg(target_os = "android")]
fn repaint(weak: &slint::Weak<AppWindow>, state: &Arc<AppState>) {
    let state = state.clone();
    let _ = weak.upgrade_in_event_loop(move |app| refresh(&app, &state));
}

fn start_from_ui(weak: &slint::Weak<AppWindow>, state: &Arc<AppState>) {
    let generation = begin_transition(MeshVpnPhase::Starting);
    if let Some(app) = weak.upgrade() {
        refresh(&app, state);
    }
    let weak_for_work = weak.clone();
    let state_for_work = state.clone();
    let state_for_done = state.clone();
    run_in_background(
        weak.clone(),
        move || run_start(&weak_for_work, &state_for_work, generation),
        move |app, ()| refresh(app, &state_for_done),
    );
}

fn stop_from_ui(weak: &slint::Weak<AppWindow>, state: &Arc<AppState>) {
    // Invalidate any in-flight start first. Teardown runs
    // under the lifecycle lock and only if this stop is
    // still the newest transition: after a quick
    // stop->start, the newer start worker owns replacing
    // the old loop/service, and this queued stop must not
    // kill the VPN the user just turned back on.
    let generation = begin_transition(MeshVpnPhase::Off);
    let state_for_work = state.clone();
    let state_for_done = state.clone();
    run_in_background(
        weak.clone(),
        move || {
            let Ok(_lifecycle) = LIFECYCLE.lock() else {
                return;
            };
            if !generation_current(generation) {
                return;
            }
            let _ = crate::stop_mesh_vpn(&state_for_work);
            #[cfg(target_os = "android")]
            let _ = crate::android::stop_mesh_vpn_service();
            info!("mesh VPN stopped from settings");
        },
        move |app, ()| refresh(app, &state_for_done),
    );
    if let Some(app) = weak.upgrade() {
        refresh(&app, state);
    }
}

/// Called by the settings callbacks after persisting an exit
/// setting. A route-changing toggle (`use_exit_node`) while
/// the VPN is active restarts it so the Android TUN route and
/// core exit selection match the new setting immediately;
/// other changes are applied live by [`refresh`].
pub(crate) fn settings_changed(
    weak: &slint::Weak<AppWindow>,
    state: &Arc<AppState>,
    route_changed: bool,
) {
    if route_changed && phase().is_active() {
        restart_from_ui(weak, state);
    } else if let Some(app) = weak.upgrade() {
        refresh(&app, state);
    }
}

#[cfg(target_os = "android")]
fn restart_from_ui(weak: &slint::Weak<AppWindow>, state: &Arc<AppState>) {
    let generation = begin_transition(MeshVpnPhase::Starting);
    if let Some(app) = weak.upgrade() {
        refresh(&app, state);
    }
    let weak_for_work = weak.clone();
    let state_for_work = state.clone();
    let state_for_done = state.clone();
    run_in_background(
        weak.clone(),
        move || {
            {
                let Ok(_lifecycle) = LIFECYCLE.lock() else {
                    return;
                };
                if !generation_current(generation) {
                    return;
                }
                let _ = crate::stop_mesh_vpn(&state_for_work);
                let _ = crate::android::stop_mesh_vpn_service();
                info!("mesh VPN restarting after exit setting change");
            }
            if !generation_current(generation) {
                return;
            }
            run_start(&weak_for_work, &state_for_work, generation);
        },
        move |app, ()| refresh(app, &state_for_done),
    );
}

#[cfg(not(target_os = "android"))]
fn restart_from_ui(weak: &slint::Weak<AppWindow>, state: &Arc<AppState>) {
    if let Some(app) = weak.upgrade() {
        refresh(&app, state);
    }
}

fn fail(generation: u64, en: String, bn: String) {
    if set_phase_if_current(generation, MeshVpnPhase::Failed(en.clone(), bn)) {
        warn!("mesh VPN start failed: {en}");
    }
}

/// Worker-thread start sequence. See the section docs for
/// the flow and the generation-cancellation contract. The
/// whole sequence runs under [`LIFECYCLE`]: a stop or newer
/// start queued behind it re-checks its generation when it
/// acquires the lock, and this worker, once superseded,
/// exits WITHOUT tearing anything down (teardown is the
/// queued worker's job — doing it here killed newer VPNs).
#[cfg(target_os = "android")]
fn run_start(weak: &slint::Weak<AppWindow>, state: &Arc<AppState>, generation: u64) {
    use crate::android::MeshVpnServiceStart;
    let Ok(_lifecycle) = LIFECYCLE.lock() else {
        return;
    };
    if !generation_current(generation) {
        return;
    }
    let exit_config = match exit_config_from_settings(state) {
        Ok(config) => config,
        Err(error) => {
            fail(
                generation,
                format!("Mesh VPN not started: {error}"),
                format!("মেশ VPN চালু হয়নি: {error}"),
            );
            return;
        }
    };
    let (routable, _skipped) = collect_routable_peers(state);
    if routable.is_empty() {
        fail(
            generation,
            "Mesh VPN not started: no accepted contact has a completed session yet. Message a contact first, then start Mesh VPN on both phones."
                .to_string(),
            "মেশ VPN চালু হয়নি: কোনো গৃহীত যোগাযোগের সঙ্গে এখনো সম্পূর্ণ সেশন নেই। আগে কোনো যোগাযোগকে বার্তা পাঠান, তারপর দুই ফোনেই মেশ VPN চালু করুন।"
                .to_string(),
        );
        return;
    }
    let own_vip = virtual_ip_for_peer(&state.local_peer_id);
    // A dead loop from a previous revoke must not block a
    // fresh start (start_mesh_vpn would replace it, but
    // stopping first also joins its read thread cleanly).
    let _ = crate::stop_mesh_vpn(state);
    // Drain any previous service instance and wait for its
    // TUN to actually close before starting ours: polling
    // tunFd() while the old service is still up returns the
    // OLD fd, which the service then closes under our dup
    // (and whose number may be reused for an unrelated
    // file). Only an fd that appears after a confirmed -1
    // is the new TUN.
    let _ = crate::android::stop_mesh_vpn_service();
    let mut drained = false;
    for _ in 0..50 {
        if !generation_current(generation) {
            return;
        }
        if crate::android::mesh_vpn_tun_fd() < 0 {
            drained = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if !drained {
        fail(
            generation,
            "Mesh VPN not started: the previous Android VPN interface did not close. Tap Stop, wait a moment, then Start again."
                .to_string(),
            "মেশ VPN চালু হয়নি: আগের Android VPN ইন্টারফেস বন্ধ হয়নি। বন্ধ করুন চেপে কিছুক্ষণ অপেক্ষা করে আবার চালু করুন।"
                .to_string(),
        );
        return;
    }
    match crate::android::start_mesh_vpn_service(
        &own_vip.to_string(),
        exit_config.use_exit_node,
    ) {
        MeshVpnServiceStart::Started => {}
        MeshVpnServiceStart::ConsentRequested => {
            if !set_phase_if_current(generation, MeshVpnPhase::AwaitingConsent) {
                return;
            }
            repaint(weak, state);
            if !wait_for_consent(generation) {
                fail(
                    generation,
                    "Mesh VPN not started: Android VPN consent was not granted. Tap Start and approve the system dialog."
                        .to_string(),
                    "মেশ VPN চালু হয়নি: Android VPN অনুমতি দেওয়া হয়নি। চালু করুন চেপে সিস্টেম ডায়ালগে অনুমতি দিন।"
                        .to_string(),
                );
                return;
            }
            if !set_phase_if_current(generation, MeshVpnPhase::Starting) {
                return;
            }
            repaint(weak, state);
            match crate::android::start_mesh_vpn_service(
                &own_vip.to_string(),
                exit_config.use_exit_node,
            ) {
                MeshVpnServiceStart::Started => {}
                MeshVpnServiceStart::ConsentRequested | MeshVpnServiceStart::Unavailable => {
                    fail(
                        generation,
                        "Mesh VPN not started: Android would not start the VPN service after consent."
                            .to_string(),
                        "মেশ VPN চালু হয়নি: অনুমতির পরও Android VPN সার্ভিস চালু করেনি।"
                            .to_string(),
                    );
                    return;
                }
            }
        }
        MeshVpnServiceStart::Unavailable => {
            fail(
                generation,
                "Mesh VPN not started: the Android VPN service is unavailable on this device."
                    .to_string(),
                "মেশ VPN চালু হয়নি: এই ডিভাইসে Android VPN সার্ভিস পাওয়া যাচ্ছে না।".to_string(),
            );
            return;
        }
    }
    if !generation_current(generation) {
        // Superseded after the service started: the queued
        // stop/newer-start worker owns teardown/replacement.
        return;
    }
    // Poll for the established TUN fd (establish() runs on
    // the service's start command, asynchronously).
    let mut tun_fd = -1;
    for _ in 0..100 {
        if !generation_current(generation) {
            return;
        }
        tun_fd = crate::android::mesh_vpn_tun_fd();
        if tun_fd >= 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if tun_fd < 0 {
        if generation_current(generation) {
            let _ = crate::android::stop_mesh_vpn_service();
        }
        fail(
            generation,
            "Mesh VPN not started: Android did not establish the TUN interface (consent may have been revoked)."
                .to_string(),
            "মেশ VPN চালু হয়নি: Android TUN ইন্টারফেস তৈরি করেনি (অনুমতি তুলে নেওয়া হয়ে থাকতে পারে)।"
                .to_string(),
        );
        return;
    }
    // Per-packet revocation/rekey gate for the loop we are
    // about to start (installed before start so no packet
    // can slip through ungated).
    install_peer_gate(state);
    let mut peers: Vec<(String, Vec<u8>)> = routable
        .into_iter()
        .map(|peer| (peer.peer_id, peer.secret.to_vec()))
        .collect();
    let result = crate::start_mesh_vpn(state, tun_fd, &peers);
    // The core derived its keys; wipe our plain secret
    // copies (the Zeroizing originals wiped on drop).
    for (_, secret) in &mut peers {
        zeroize::Zeroize::zeroize(secret);
    }
    drop(peers);
    match result {
        Ok(vip) => {
            if !generation_current(generation) {
                // Superseded while starting: queued worker
                // owns teardown/replacement. Never stop the
                // loop/service from here — it may already be
                // the newer start's.
                return;
            }
            if crate::android::mesh_vpn_tun_fd() != tun_fd {
                // Revoked/replaced between poll and dup: the
                // loop holds a dead (or reused) fd. Tear down
                // our own start and say so.
                let _ = crate::stop_mesh_vpn(state);
                let _ = crate::android::stop_mesh_vpn_service();
                fail(
                    generation,
                    "Mesh VPN not started: Android replaced the TUN interface during start (consent may have been revoked). Tap Start to try again."
                        .to_string(),
                    "মেশ VPN চালু হয়নি: চালু হওয়ার সময় Android TUN ইন্টারফেস বদলে দিয়েছে (অনুমতি তুলে নেওয়া হয়ে থাকতে পারে)। আবার চেষ্টা করতে চালু করুন চাপুন।"
                        .to_string(),
                );
                return;
            }
            let peer_count = state
                .mesh_vpn
                .lock()
                .ok()
                .and_then(|guard| guard.as_ref().map(|vpn| vpn.peer_ids().len()))
                .unwrap_or(0);
            info!("mesh VPN on from settings ({peer_count} peer routes, {vip})");
            set_phase_if_current(
                generation,
                MeshVpnPhase::Running {
                    peers: peer_count,
                    own_vip: vip,
                },
            );
        }
        Err(error) => {
            if generation_current(generation) {
                let _ = crate::android::stop_mesh_vpn_service();
            }
            fail(
                generation,
                format!("Mesh VPN not started: {error}"),
                format!("মেশ VPN চালু হয়নি: {error}"),
            );
        }
    }
}

/// Poll `VpnService.prepare` until consent is granted,
/// the user cancels (generation change), or ~2 minutes
/// pass. `None` (JNI unavailable) counts as not granted
/// for that tick, never as consent.
#[cfg(target_os = "android")]
fn wait_for_consent(generation: u64) -> bool {
    for _ in 0..240 {
        if !generation_current(generation) {
            return false;
        }
        if crate::android::mesh_vpn_consent_granted() == Some(true) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    false
}

/// Desktop has no TUN glue wired: say so, never fake it.
#[cfg(not(target_os = "android"))]
fn run_start(_weak: &slint::Weak<AppWindow>, _state: &Arc<AppState>, generation: u64) {
    let Ok(_lifecycle) = LIFECYCLE.lock() else {
        return;
    };
    fail(
        generation,
        "Mesh VPN is Android-only in this build: no desktop TUN interface is wired, so nothing was started."
            .to_string(),
        "এই বিল্ডে মেশ VPN শুধু Android-এর জন্য: ডেস্কটপ TUN ইন্টারফেস যুক্ত নেই, তাই কিছুই চালু হয়নি।"
            .to_string(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        // Core builder: valid header checksum (the hand-rolled
        // version here omitted it, so the core rightly dropped
        // every packet this test fed the loop).
        aether_media::vpn::build_ipv4_packet(src, dst, 17, payload)
    }

    #[test]
    fn vpn_frame_round_trips_and_rejects_others() {
        let datagram = vec![0xde; MIN_VPN_DATAGRAM_BYTES];
        assert_eq!(
            decode_vpn_frame(&encode_vpn_frame(&datagram)),
            Some(datagram)
        );
        assert_eq!(decode_vpn_frame(b"{\"kind\":\"typing\"}"), None);
        assert_eq!(decode_vpn_frame(b"not json"), None);
        // Oversized payloads are rejected before JSON parsing,
        // and oversized datagrams never encode.
        let huge = vec![b'a'; MAX_VPN_FRAME_BYTES + 1];
        assert_eq!(decode_vpn_frame(&huge), None);
        assert_eq!(encode_vpn_frame(&vec![0u8; VPN_MTU + 65]).len(), 0);
        // Undersized datagrams cannot be legitimate.
        assert_eq!(decode_vpn_frame(&encode_vpn_frame(&[1, 2, 3, 4])), None);
    }

    #[cfg(unix)]
    #[test]
    fn tun_loop_seals_outbound_and_opens_inbound() {
        use std::os::unix::io::{AsRawFd, FromRawFd};
        // A SOCK_DGRAM socketpair stands in for the TUN fd:
        // like a real TUN it preserves packet boundaries.
        // A stream socketpair does not — the loop could read
        // a partial packet, the core would rightly drop it,
        // and the test would hang until the CI timeout.
        let mut fds = [0; 2];
        // SAFETY: socketpair writes two fresh owned fds into
        // `fds`; each is wrapped exactly once below.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair: {}", std::io::Error::last_os_error());
        // SAFETY: both fds are fresh and owned from socketpair.
        let tun_side = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fds[0]) };
        // SAFETY: same, second end.
        let app_side = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fds[1]) };
        let (tx, rx) = std::sync::mpsc::sync_channel::<VpnOutboundDatagram>(16);
        let secret = [7u8; 32];
        let alice = MeshVpnLoop::start(
            "alice",
            tun_side.as_raw_fd(),
            tx,
            MeshVpnExitConfig::default(),
        )
        .unwrap();
        let bob_vip = alice
            .add_peer("bob", &secret, VpnPeerPolicy::default())
            .unwrap();
        assert_eq!(bob_vip, virtual_ip_for_peer("bob"));

        // Outbound: TUN packet alice -> bob is sealed.
        let packet = ipv4_packet(alice.own_vip(), bob_vip, b"hello mesh");
        let mut writer = app_side.try_clone().unwrap();
        writer.write_all(&packet).unwrap();
        let (peer_id, datagram) = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(peer_id, "bob");

        // Bob's core opens it; bob replies; alice's loop
        // writes the reply back to the TUN.
        let mut bob = MeshVpn::new("bob").unwrap();
        bob.add_peer("alice", &secret, VpnPeerPolicy::default())
            .unwrap();
        assert_eq!(bob.receive("alice", &datagram).unwrap(), packet);
        let reply = ipv4_packet(bob_vip, alice.own_vip(), b"hi alice");
        let sealed = match bob.route_outbound(&reply).unwrap() {
            VpnOutbound::Sealed { datagram, .. } => datagram,
            VpnOutbound::Local => panic!("reply must seal"),
        };
        assert!(alice.deliver_inbound("bob", &sealed));
        let mut reader = app_side.try_clone().unwrap();
        reader
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut buf = vec![0u8; 256];
        let n = reader.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], &reply[..]);

        // Forged datagram never reaches the TUN.
        let mut forged = sealed.clone();
        let last = forged.len() - 1;
        forged[last] ^= 0xff;
        assert!(!alice.deliver_inbound("bob", &forged));
        assert_eq!(alice.stats().core.dropped_auth, 1);
        alice.stop();
    }

    fn candidate(peer_id: &str, canonical: &str, accepted: bool, secret: Option<u8>) -> Candidate {
        Candidate {
            peer_id: peer_id.to_string(),
            canonical: canonical.to_string(),
            accepted,
            secret: secret.map(|byte| zeroize::Zeroizing::new(vec![byte; 32])),
        }
    }

    #[test]
    fn select_routable_groups_legacy_and_linked_endpoints() {
        let own_vip = virtual_ip_for_peer("me");
        // Bob: book-accepted identity, session only on his
        // linked tablet endpoint. Carol: legacy row, accepted,
        // no session. Dave: pending (not accepted) with a
        // session — never routes. Own tablet: never routes,
        // never counts as skipped.
        let (routable, skipped) = select_routable(
            vec![
                candidate("bob", "bob", true, None),
                candidate("bob-tablet", "bob", true, Some(7)),
                candidate("bob-tablet", "bob", false, None),
                candidate("carol", "carol", true, None),
                candidate("dave", "dave", false, Some(9)),
                candidate("me-tablet", "me", true, Some(3)),
            ],
            "me",
            own_vip,
        );
        let ids: Vec<&str> = routable.iter().map(|p| p.peer_id.as_str()).collect();
        assert_eq!(ids, ["bob-tablet"], "linked endpoint routes");
        assert_eq!(routable[0].canonical, "bob");
        assert_eq!(routable[0].vip, virtual_ip_for_peer("bob-tablet"));
        // Exactly one skipped identity (carol); bob is not
        // skipped just because his identity endpoint has no
        // session, and dave/me-tablet never count.
        assert_eq!(skipped, 1);
    }

    #[test]
    fn select_routable_counts_vip_collisions_as_skipped() {
        let own_vip = virtual_ip_for_peer("me");
        // An endpoint hashing to our own VIP collides.
        let (routable, skipped) = select_routable(
            vec![
                candidate("me", "someone-else", true, Some(7)),
                candidate("carol", "carol", true, Some(7)),
            ],
            "me",
            own_vip,
        );
        let ids: Vec<&str> = routable.iter().map(|p| p.peer_id.as_str()).collect();
        assert_eq!(ids, ["carol"]);
        assert_eq!(skipped, 1, "own-VIP collision counted");
    }

    #[cfg(unix)]
    fn socketpair_loop(
        own_id: &str,
    ) -> (
        MeshVpnLoop,
        std::os::unix::net::UnixStream,
        std::sync::mpsc::Receiver<VpnOutboundDatagram>,
    ) {
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let mut fds = [0; 2];
        // SAFETY: socketpair writes two fresh owned fds.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair: {}", std::io::Error::last_os_error());
        // SAFETY: both fds are fresh and owned from socketpair.
        let tun_side = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fds[0]) };
        // SAFETY: same, second end.
        let app_side = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fds[1]) };
        let (tx, rx) = std::sync::mpsc::sync_channel::<VpnOutboundDatagram>(16);
        let vpn = MeshVpnLoop::start(
            own_id,
            tun_side.as_raw_fd(),
            tx,
            MeshVpnExitConfig::default(),
        )
        .unwrap();
        (vpn, app_side, rx)
    }

    #[cfg(unix)]
    #[test]
    fn gate_revocation_and_rekey_take_effect_per_packet() {
        // Install a controllable gate before starting the
        // loop (the loop captures it at start).
        let current: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(Some(vec![7u8; 32])));
        let current_for_gate = current.clone();
        {
            let mut guard = PEER_GATE.lock().unwrap();
            *guard = Some(Arc::new(move |peer_id: &str| {
                // Peer-specific so a parallel test loop that
                // captures this gate is never revoked by it.
                if peer_id != "bob-gate" {
                    return Some(zeroize::Zeroizing::new(vec![7u8; 32]));
                }
                current_for_gate
                    .lock()
                    .unwrap()
                    .clone()
                    .map(zeroize::Zeroizing::new)
            }));
        }
        let (alice, _app_side, _rx) = socketpair_loop("alice-gate");
        {
            let mut guard = PEER_GATE.lock().unwrap();
            *guard = None;
        }
        let secret = [7u8; 32];
        alice
            .add_peer("bob-gate", &secret, VpnPeerPolicy::default())
            .unwrap();
        let mut bob = MeshVpn::new("bob-gate").unwrap();
        bob.add_peer("alice-gate", &secret, VpnPeerPolicy::default())
            .unwrap();
        let packet = ipv4_packet(
            virtual_ip_for_peer("bob-gate"),
            alice.own_vip(),
            b"before revoke",
        );
        let sealed = match bob.route_outbound(&packet).unwrap() {
            VpnOutbound::Sealed { datagram, .. } => datagram,
            VpnOutbound::Local => panic!("must seal"),
        };
        assert!(alice.deliver_inbound("bob-gate", &sealed));

        // Revoked after start (blocked/declined): next
        // packet is dropped, route removed, counter exact.
        *current.lock().unwrap() = None;
        let packet2 = ipv4_packet(
            virtual_ip_for_peer("bob-gate"),
            alice.own_vip(),
            b"after revoke",
        );
        let sealed2 = match bob.route_outbound(&packet2).unwrap() {
            VpnOutbound::Sealed { datagram, .. } => datagram,
            VpnOutbound::Local => panic!("must seal"),
        };
        assert!(!alice.deliver_inbound("bob-gate", &sealed2));
        assert!(alice.peer_ids().is_empty(), "route removed on revoke");
        assert_eq!(alice.stats().revoked_dropped, 1);

        // Re-add, then rekey: gate reports the new secret,
        // bob seals under it, delivery proceeds without a
        // VPN restart and the route fingerprint follows.
        alice
            .add_peer("bob-gate", &secret, VpnPeerPolicy::default())
            .unwrap();
        let new_secret = [9u8; 32];
        *current.lock().unwrap() = Some(new_secret.to_vec());
        let mut bob_rekeyed = MeshVpn::new("bob-gate").unwrap();
        bob_rekeyed
            .add_peer("alice-gate", &new_secret, VpnPeerPolicy::default())
            .unwrap();
        let packet3 = ipv4_packet(
            virtual_ip_for_peer("bob-gate"),
            alice.own_vip(),
            b"after rekey",
        );
        let sealed3 = match bob_rekeyed.route_outbound(&packet3).unwrap() {
            VpnOutbound::Sealed { datagram, .. } => datagram,
            VpnOutbound::Local => panic!("must seal"),
        };
        assert!(alice.deliver_inbound("bob-gate", &sealed3));
        assert_eq!(alice.peer_ids(), ["bob-gate"]);
        alice.stop();
    }

    #[cfg(unix)]
    #[test]
    fn sync_peers_reconciles_routes_exactly() {
        let (alice, _app_side, _rx) = socketpair_loop("alice-sync");
        alice
            .add_peer("bob", &[7u8; 32], VpnPeerPolicy::default())
            .unwrap();
        let desired = vec![
            RoutablePeer {
                peer_id: "carol".to_string(),
                canonical: "carol".to_string(),
                secret: zeroize::Zeroizing::new(vec![8u8; 32]),
                vip: virtual_ip_for_peer("carol"),
            },
            RoutablePeer {
                peer_id: "bob".to_string(),
                canonical: "bob".to_string(),
                secret: zeroize::Zeroizing::new(vec![9u8; 32]),
                vip: virtual_ip_for_peer("bob"),
            },
        ];
        // Bob rekeyed (7 -> 9), carol added: exactly 2
        // routes, 0 failures, list matches routes.
        assert_eq!(alice.sync_peers(&desired), (2, 0));
        assert_eq!(alice.peer_ids(), ["bob", "carol"]);
        // Empty desired set removes every route.
        assert_eq!(alice.sync_peers(&[]), (0, 0));
        assert!(alice.peer_ids().is_empty());
        alice.stop();
    }

    #[cfg(unix)]
    #[test]
    fn exit_attempt_counts_and_regular_file_fd_is_refused() {
        use std::os::unix::io::AsRawFd;
        let (alice, _app_side, _rx) = socketpair_loop("alice-exit");
        let secret = [7u8; 32];
        alice
            .add_peer("bob", &secret, VpnPeerPolicy::default())
            .unwrap();
        // Bob tries to use alice as an exit node (policy
        // never authorises it in the app): dropped and the
        // exit counter — previously dead — counts exactly 1.
        let mut bob = MeshVpn::new("bob").unwrap();
        bob.add_peer(
            "alice-exit",
            &secret,
            VpnPeerPolicy {
                may_be_our_exit: false,
                may_use_our_exit: true,
            },
        )
        .unwrap();
        bob.set_exit_peer(Some("alice-exit")).unwrap_err();
        // set_exit_peer requires may_be_our_exit on bob's
        // side; use a peer authorised as exit there instead.
        let mut bob = MeshVpn::new("bob").unwrap();
        bob.add_peer(
            "alice-exit",
            &secret,
            VpnPeerPolicy {
                may_be_our_exit: true,
                may_use_our_exit: false,
            },
        )
        .unwrap();
        bob.set_exit_peer(Some("alice-exit")).unwrap();
        let packet = ipv4_packet(
            virtual_ip_for_peer("bob"),
            Ipv4Addr::new(8, 8, 8, 8),
            b"exit please",
        );
        let sealed = match bob.route_outbound(&packet).unwrap() {
            VpnOutbound::Sealed { datagram, .. } => datagram,
            VpnOutbound::Local => panic!("must seal"),
        };
        assert!(!alice.deliver_inbound("bob", &sealed));
        assert_eq!(alice.stats().exit_dropped, 1);
        assert_eq!(alice.stats().tun_written, 0);
        alice.stop();

        // A regular file fd (stale/reused TUN fd number)
        // is refused, never routed on.
        let file = tempfile::NamedTempFile::new().unwrap();
        let (tx, _rx) = std::sync::mpsc::sync_channel::<VpnOutboundDatagram>(1);
        let result =
            MeshVpnLoop::start("alice-file", file.as_raw_fd(), tx, MeshVpnExitConfig::default());
        assert!(result.is_err(), "regular file must not start a VPN loop");
    }

    #[test]
    fn exit_policy_selects_trusted_peer_and_fails_closed() {
        let mut config = MeshVpnExitConfig {
            volunteer_exit: true,
            use_exit_node: true,
            ..MeshVpnExitConfig::default()
        };
        let ids = ["bob", "carol"];
        assert_eq!(chosen_exit_peer(&config, &ids).as_deref(), Some("bob"));
        let bob_policy = route_policy(&config, "bob", &ids);
        assert!(bob_policy.may_be_our_exit);
        assert!(bob_policy.may_use_our_exit);
        assert!(!route_policy(&config, "carol", &ids).may_be_our_exit);
        assert!(route_policy(&config, "carol", &ids).may_use_our_exit);
        config.exit_peer_id = "carol".to_string();
        assert_eq!(chosen_exit_peer(&config, &ids).as_deref(), Some("carol"));
        assert!(!route_policy(&config, "bob", &ids).may_be_our_exit);
        assert!(route_policy(&config, "carol", &ids).may_be_our_exit);
        // Explicit exit that is not routable: fail closed,
        // never silently switch to another peer.
        config.exit_peer_id = "dave".to_string();
        assert_eq!(chosen_exit_peer(&config, &ids), None);
        assert!(!route_policy(&config, "bob", &ids).may_be_our_exit);
        config.use_exit_node = false;
        config.exit_peer_id.clear();
        assert_eq!(chosen_exit_peer(&config, &ids), None);
        let off = route_policy(&config, "bob", &ids);
        assert!(!off.may_be_our_exit);
        // Offering this phone as exit is independent from using
        // an exit.
        assert!(off.may_use_our_exit);
    }

    #[cfg(unix)]
    #[test]
    fn sync_peers_applies_exit_policy_and_fails_closed() {
        let (alice, _app_side, _rx) = socketpair_loop("alice-exit-policy");
        alice.set_exit_config(MeshVpnExitConfig {
            volunteer_exit: true,
            use_exit_node: true,
            exit_peer_id: String::new(),
            proxy_link: None,
        });
        let desired = vec![
            RoutablePeer {
                peer_id: "bob".to_string(),
                canonical: "bob".to_string(),
                secret: zeroize::Zeroizing::new(vec![7u8; 32]),
                vip: virtual_ip_for_peer("bob"),
            },
            RoutablePeer {
                peer_id: "carol".to_string(),
                canonical: "carol".to_string(),
                secret: zeroize::Zeroizing::new(vec![8u8; 32]),
                vip: virtual_ip_for_peer("carol"),
            },
        ];
        assert_eq!(alice.sync_peers(&desired), (2, 0));
        let stats = alice.stats();
        assert!(stats.exit_use);
        assert!(stats.exit_selected);
        assert!(stats.exit_volunteer);
        // Explicit selection of a peer not in the routable set
        // clears the exit peer (non-mesh traffic fails closed).
        alice.set_exit_config(MeshVpnExitConfig {
            volunteer_exit: false,
            use_exit_node: true,
            exit_peer_id: "missing".to_string(),
            proxy_link: None,
        });
        assert_eq!(alice.sync_peers(&desired), (2, 0));
        let stats = alice.stats();
        assert!(stats.exit_use);
        assert!(!stats.exit_selected);
        assert!(!stats.exit_volunteer);
        alice.set_exit_config(MeshVpnExitConfig {
            volunteer_exit: true,
            use_exit_node: false,
            exit_peer_id: String::new(),
            proxy_link: None,
        });
        assert_eq!(alice.sync_peers(&desired), (2, 0));
        let stats = alice.stats();
        assert!(!stats.exit_use);
        assert!(!stats.exit_selected);
        assert!(stats.exit_volunteer);
        alice.stop();
    }

    #[test]
    fn status_text_is_honest_in_en_and_bn() {
        // Off with no routable peer: says why, both sides.
        let (en, bn) = status_text(&MeshVpnPhase::Off, 0, 0, None);
        assert!(en.contains("no peer to route to"), "{en}");
        assert!(bn.contains("মেশ VPN"), "{bn}");
        // Off with peers + skipped: counts both.
        let (en, bn) = status_text(&MeshVpnPhase::Off, 2, 1, None);
        assert!(
            en.contains("2 accepted") && en.contains("1 accepted"),
            "{en}"
        );
        assert!(bn.contains('2') && bn.contains('1'), "{bn}");
        // Consent: names the system dialog and the cancel.
        let (en, bn) = status_text(&MeshVpnPhase::AwaitingConsent, 1, 0, None);
        assert!(en.contains("consent") && en.contains("Stop"), "{en}");
        assert!(bn.contains("অনুমতি"), "{bn}");
        // Running: address, routes, counters, and the
        // exit-forwarding limit — never an internet-VPN
        // claim.
        let stats = VpnLoopStats {
            core: VpnStats {
                sealed: 9,
                opened: 8,
                ..VpnStats::default()
            },
            queued: 5,
            outbound_dropped: 2,
            revoked_dropped: 1,
            tun_written: 4,
            exit_dropped: 3,
            exit_forwarded: 7,
            exit_replies: 6,
            exit_use: true,
            exit_selected: true,
            exit_volunteer: true,
            ..VpnLoopStats::default()
        };
        let vip = virtual_ip_for_peer("me");
        let (en, bn) = status_text(
            &MeshVpnPhase::Running {
                peers: 2,
                own_vip: vip,
            },
            2,
            0,
            Some(stats),
        );
        assert!(en.contains(&vip.to_string()), "{en}");
        // Honest labels: queued (not "sent"), dropped sum,
        // TUN-written (not "received"), exit limit, and the
        // session-static / no-forward-secrecy limit.
        assert!(en.contains("Queued 5"), "{en}");
        assert!(en.contains("3 dropped"), "{en}");
        assert!(en.contains("wrote 4"), "{en}");
        assert!(!en.contains("Sent 9"), "{en}");
        assert!(en.contains("uses a selected exit peer"), "{en}");
        assert!(en.contains("Forwarded 7 exit packet(s)"), "{en}");
        assert!(en.contains("returned 6 exit reply packet(s)"), "{en}");
        assert!(en.contains("refused 3 exit packet(s)"), "{en}");
        assert!(en.contains("accepts exit traffic"), "{en}");
        assert!(en.contains("no forward secrecy"), "{en}");
        assert!(en.contains("IPv4 only"), "{en}");
        assert!(bn.contains("নির্বাচিত এক্সিট পিয়ার"), "{bn}");
        assert!(bn.contains("ফরওয়ার্ড সিক্রেসি নেই"), "{bn}");
        // Exit enabled but no peer selected: fail closed, not
        // silently leaked.
        let unselected = VpnLoopStats {
            exit_use: true,
            exit_selected: false,
            ..VpnLoopStats::default()
        };
        let (en, bn) = status_text(
            &MeshVpnPhase::Running {
                peers: 1,
                own_vip: vip,
            },
            1,
            0,
            Some(unselected),
        );
        assert!(en.contains("fail closed"), "{en}");
        assert!(en.contains("never leaked"), "{en}");
        assert!(bn.contains("fail closed"), "{bn}");
        // Explicitly off: only mesh addresses are routed.
        let off = VpnLoopStats {
            exit_use: false,
            ..VpnLoopStats::default()
        };
        let (en, bn) = status_text(
            &MeshVpnPhase::Running {
                peers: 1,
                own_vip: vip,
            },
            1,
            0,
            Some(off),
        );
        assert!(en.contains("only peer mesh addresses are routed"), "{en}");
        assert!(bn.contains("শুধু পিয়ারদের মেশ ঠিকানাই রুট হয়"), "{bn}");
        // Failed passes the reason through untouched.
        let (en, bn) = status_text(
            &MeshVpnPhase::Failed("nope".into(), "হয়নি".into()),
            0,
            0,
            None,
        );
        assert_eq!((en.as_str(), bn.as_str()), ("nope", "হয়নি"));
    }

    #[test]
    fn active_phases_show_stop_so_start_is_cancellable() {
        assert!(!MeshVpnPhase::Off.is_active());
        assert!(MeshVpnPhase::AwaitingConsent.is_active());
        assert!(MeshVpnPhase::Starting.is_active());
        assert!(
            MeshVpnPhase::Running {
                peers: 1,
                own_vip: virtual_ip_for_peer("me"),
            }
            .is_active()
        );
        assert!(!MeshVpnPhase::Failed("x".into(), "x".into()).is_active());
    }
}
