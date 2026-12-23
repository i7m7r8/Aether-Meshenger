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
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex, Weak};

use aether_media::exit_forwarder::{ExitForwarder, ExitForwarderStats, ExitReplySink};
use aether_media::tunnel::{ProxyLink, ProxyProtocol};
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
    /// exit traffic (real TLS; SNI from the share link, or
    /// the explicit override below when set).
    pub proxy_link: Option<ProxyLink>,
    /// Normalised explicit SNI override (empty = none).
    /// Already applied over `proxy_link.sni` by
    /// [`exit_config_from_settings`], so the exit forwarder
    /// only ever sees the effective SNI; kept here so the
    /// UI can say the SNI came from the override, not the
    /// link.
    pub proxy_sni_override: String,
}

/// Validate and normalise an explicit upstream-proxy SNI
/// override. Empty (after trimming) is valid and means "no
/// override: use the link SNI, else the proxy host".
/// Otherwise the value must be a DNS hostname (or an IP
/// literal, matching what a link SNI may be): ASCII only
/// (punycode `xn--…` for IDN), labels of 1-63
/// letters/digits/hyphens not starting or ending with a
/// hyphen, total at most 253 bytes, no scheme/port/path/
/// spaces/wildcard. Normalisation mirrors the link parser
/// (`normalize_sni` in `aether-media`): trimmed, trailing
/// root dot stripped, lowercased — so what is persisted is
/// exactly what is sent in the `ClientHello`.
///
/// # Errors
///
/// A short reason naming the problem; the caller shows it
/// EN/BN in `mesh-sni-error` and does not persist.
pub(crate) fn validate_sni_override(raw: &str) -> Result<String, String> {
    let sni = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if sni.is_empty() {
        return Ok(String::new());
    }
    if !sni.is_ascii() {
        return Err(
            "SNI must be an ASCII DNS hostname (use punycode xn--… for an international name)"
                .to_string(),
        );
    }
    if sni.len() > 253 {
        return Err("SNI hostname is too long (253 characters at most)".to_string());
    }
    if sni.parse::<Ipv4Addr>().is_ok() || sni.parse::<Ipv6Addr>().is_ok() {
        return Ok(sni);
    }
    let invalid = || {
        format!(
            "{raw:?} is not a valid DNS hostname — use a name like proxy.example.com, with no scheme, port, path, spaces or wildcard"
        )
    };
    // An all-numeric final label is a malformed IPv4
    // literal (999.1.1.1), not a DNS name rustls accepts.
    if sni
        .rsplit('.')
        .next()
        .is_some_and(|label| label.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(invalid());
    }
    for label in sni.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(invalid());
        }
    }
    Ok(sni)
}

/// Apply the persisted SNI override over a parsed proxy
/// link: the returned link's `sni` is the effective SNI
/// the exit forwarder sends. The override is validated
/// even with no link, so a corrupt persisted value is an
/// explicit error instead of lying dormant until a link
/// appears; a valid override with no link changes nothing
/// (the UI note says so).
///
/// # Errors
///
/// The [`validate_sni_override`] reason.
fn apply_sni_override(
    proxy_link: Option<ProxyLink>,
    raw_override: &str,
) -> Result<(Option<ProxyLink>, String), String> {
    let sni_override = validate_sni_override(raw_override)?;
    let proxy_link = proxy_link.map(|mut link| {
        if !sni_override.is_empty() {
            link.sni.clone_from(&sni_override);
        }
        link
    });
    Ok((proxy_link, sni_override))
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
    let (proxy_link, proxy_sni_override) = apply_sni_override(proxy_link, &extra.proxy_sni)
        .map_err(|error| format!("SNI override is invalid: {error}"))?;
    Ok(MeshVpnExitConfig {
        volunteer_exit: extra.volunteer_exit,
        use_exit_node: extra.use_exit_node,
        exit_peer_id: extra.exit_peer_id.clone(),
        proxy_link,
        proxy_sni_override,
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
        return routable_ids.first().copied().map(String::from);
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
    for pair in raw.chunks_exact(2) {
        let hi = char::from(pair[0]).to_digit(16)?;
        let lo = char::from(pair[1]).to_digit(16)?;
        out.push(u8::try_from(hi * 16 + lo).ok()?);
    }
    Some(out)
}

/// Loop counters beyond the core's [`VpnStats`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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
    /// Endpoint id of the exit peer selected in the core
    /// right now, if any. The UI resolves it to a display
    /// name; the id itself is never shown as a name.
    pub exit_peer_id: Option<String>,
    /// Exit-forwarder counters (active/failed/dropped flows)
    /// folded in here so the status line can show them
    /// without a second, easily-forgotten accessor.
    pub exit_forwarder: ExitForwarderStats,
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
                    guard.stats.outbound_dropped = guard.stats.outbound_dropped.saturating_add(1);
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
            let forwarder = Arc::new(ExitForwarder::new(exit_config.proxy_link.clone(), sink));
            // Consent gate from the first packet: a loop
            // started with volunteering off must not forward
            // until set_exit_config turns it on.
            forwarder.set_enabled(exit_config.volunteer_exit);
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
        if policy.may_be_our_exit
            && let Err(error) = inner.core.set_exit_peer(Some(peer_id))
        {
            // Roll the route back: returning an error while
            // keeping a half-configured route would let a
            // caller that keeps the loop route to a peer it
            // believes was rejected.
            inner.core.remove_peer(peer_id);
            inner.routes.remove(peer_id);
            let forwarder = inner.exit_forwarder.clone();
            drop(inner);
            forwarder.revoke_peer(peer_id);
            return Err(error.to_string());
        }
        Ok(vip)
    }

    /// Remove a peer route (keys zeroized in the core).
    /// Removing the selected exit peer also clears the exit
    /// selection in the core, so non-mesh traffic fails
    /// closed instead of following a removed route. Used by
    /// [`Self::sync_peers`] for stale routes and available
    /// to the UI tab for an explicit per-peer removal.
    pub fn remove_peer(&self, peer_id: &str) {
        let forwarder = match self.inner.lock() {
            Ok(mut inner) => {
                inner.core.remove_peer(peer_id);
                inner.routes.remove(peer_id);
                inner.exit_forwarder.clone()
            }
            Err(_) => return,
        };
        // Kill live exit flows too: removing the route stops
        // new packets, but established TCP/UDP relaying would
        // otherwise continue until idle expiry. Outside the
        // state lock (reply threads take it to seal).
        forwarder.revoke_peer(peer_id);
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
        let volunteer_exit = config.volunteer_exit;
        let forwarder = match self.inner.lock() {
            Ok(mut inner) => {
                let proxy = config.proxy_link.clone();
                inner.exit_config = config;
                inner.exit_forwarder.set_proxy(proxy);
                inner.exit_forwarder.clone()
            }
            Err(_) => return,
        };
        // Consent toggle applies now, not on next refresh:
        // disabling kills every live exit flow immediately.
        forwarder.set_enabled(volunteer_exit);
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
        let desired_ids: BTreeSet<&str> = desired.iter().map(|p| p.peer_id.as_str()).collect();
        // Stale routes go through `remove_peer` (the same
        // path an explicit UI removal takes) instead of a
        // second open-coded removal. The lock is dropped
        // between collecting and removing; a packet for a
        // stale peer in that window is still gated exactly
        // as it was before this refresh started, and after
        // removal the gate has no stored route to pass.
        let stale: Vec<String> = match self.inner.lock() {
            Ok(inner) => inner
                .routes
                .keys()
                .filter(|peer_id| !desired_ids.contains(peer_id.as_str()))
                .cloned()
                .collect(),
            Err(_) => return (0, desired.len()),
        };
        for peer_id in &stale {
            self.remove_peer(peer_id);
        }
        let Ok(mut inner) = self.inner.lock() else {
            return (0, desired.len());
        };
        let ids: Vec<&str> = desired.iter().map(|p| p.peer_id.as_str()).collect();
        let chosen = chosen_exit_peer(&inner.exit_config, &ids);
        let mut failed = 0usize;
        let mut revoke: Vec<String> = Vec::new();
        for peer in desired {
            let fingerprint = secret_fingerprint(&peer.secret);
            let policy = route_policy_for(&inner.exit_config, &peer.peer_id, chosen.as_deref());
            let unchanged =
                inner
                    .routes
                    .get(&peer.peer_id)
                    .is_some_and(|(current, current_policy)| {
                        *current == fingerprint && *current_policy == policy
                    });
            if unchanged {
                continue;
            }
            if let Some((_, old_policy)) = inner.routes.get(&peer.peer_id).copied() {
                // Policy lost exit use (or route is being
                // replaced under a new secret): established
                // flows must not outlive the old authorisation.
                if old_policy.may_use_our_exit && !policy.may_use_our_exit {
                    revoke.push(peer.peer_id.clone());
                }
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
                revoke.push(peer.peer_id.clone());
                failed += 1;
            }
        }
        let forwarder = inner.exit_forwarder.clone();
        let chosen = chosen_exit_peer(&inner.exit_config, &ids);
        if inner.core.set_exit_peer(chosen.as_deref()).is_err() {
            // The chosen exit could not be selected (for
            // example its route failed to add): clear it so
            // non-mesh traffic is dropped instead of being
            // sent to the wrong peer.
            let _ = inner.core.set_exit_peer(None);
        }
        let result = (inner.routes.len(), failed);
        drop(inner);
        for peer_id in &revoke {
            forwarder.revoke_peer(peer_id);
        }
        result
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
                let mut stats = inner.stats.clone();
                stats.core = inner.core.stats();
                stats.exit_use = inner.exit_config.use_exit_node;
                stats.exit_selected = inner.core.exit_peer().is_some();
                stats.exit_peer_id = inner.core.exit_peer().map(str::to_string);
                stats.exit_volunteer = inner.exit_config.volunteer_exit;
                stats.exit_forwarder = inner.exit_forwarder.stats();
                stats
            },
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
        match (self.inner.lock(), written) {
            (Ok(mut inner), true) => {
                inner.stats.tun_written = inner.stats.tun_written.saturating_add(1);
            }
            (Ok(mut inner), false) => {
                inner.stats.io_errors = inner.stats.io_errors.saturating_add(1);
            }
            (Err(_), _) => {}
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
            let forwarder = match inner.lock() {
                Ok(mut guard) => {
                    guard.core.remove_peer(peer_id);
                    guard.routes.remove(peer_id);
                    guard.stats.revoked_dropped = guard.stats.revoked_dropped.saturating_add(1);
                    Some(guard.exit_forwarder.clone())
                }
                Err(_) => None,
            };
            if let Some(forwarder) = forwarder {
                forwarder.revoke_peer(peer_id);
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
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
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
                    let sealed_under = if let Ok(VpnOutbound::Sealed { peer_id, .. }) = &outcome {
                        routes_before.get(peer_id).copied()
                    } else {
                        None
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
                        match (inner.lock(), written) {
                            (Ok(mut guard), true) => {
                                guard.stats.tun_written = guard.stats.tun_written.saturating_add(1);
                            }
                            (Ok(mut guard), false) => {
                                guard.stats.io_errors = guard.stats.io_errors.saturating_add(1);
                            }
                            (Err(_), _) => {}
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
// Exit node: the exit *settings* are enabled by default
// (both offering this phone and using a selected trusted
// accepted contact) and the Off status states that, but
// the VPN itself never auto-starts: Start always goes
// through the Android consent dialog above, and toggling
// an exit setting while Off only persists it. Pure Rust
// in aether-media (`vpn.rs` + `exit_forwarder.rs` +
// `tunnel.rs` VLESS/Trojan over rustls TLS with SNI). Full
// IPv4 + DNS (1.1.1.1, via the exit peer) route through the
// Android TUN; IPv6 is captured and dropped while exit is
// on. Honest limits stated in the UI: exit nodes see
// destination IPs/DNS, no anonymity claim, session-static
// keys, IPv4 only, and no kill switch — a revoke/stop/kill
// can send traffic direct unless the user enabled Android
// Always-on VPN + Block connections without VPN, which
// this app cannot set. Aether's own traffic bypasses the
// TUN by design (`addDisallowedApplication`). Desktop
// has no TUN glue wired, so Start there reports unavailable
// instead of pretending.

/// UI phase of the mesh VPN. `Failed` carries the (EN, BN)
/// reason shown verbatim in the status line.
#[derive(Clone, Debug, PartialEq, Eq)]
enum MeshVpnPhase {
    Off,
    /// Android VPN consent dialog is up. Android-only in
    /// production (desktop has no TUN/consent flow and
    /// `run_start` fails honestly there); kept in test
    /// builds so the status/state-code contract for the
    /// consent wait stays pinned on host.
    AwaitingConsent,
    Starting,
    Running {
        peers: usize,
        own_vip: Ipv4Addr,
    },
    /// Stop tapped; teardown is queued/running. Claiming
    /// Off here would lie while the TUN may still route.
    Stopping,
    Failed(String, String),
}

impl MeshVpnPhase {
    /// Machine-readable code for the Slint status pill
    /// (`mesh-vpn-state-code`): `"off" | "starting" | "on"
    /// | "error"`. Consent-wait counts as starting;
    /// stopping counts as on, because the TUN may still
    /// route until teardown finishes — claiming off (or
    /// starting) there would lie about live traffic.
    fn state_code(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::AwaitingConsent | Self::Starting => "starting",
            Self::Running { .. } | Self::Stopping => "on",
            Self::Failed(..) => "error",
        }
    }

    /// Button shows Stop/Cancel in every non-off phase, so
    /// a stuck consent/start is always cancellable.
    fn is_active(&self) -> bool {
        if matches!(self, Self::AwaitingConsent) {
            return true;
        }
        matches!(self, Self::Starting | Self::Running { .. } | Self::Stopping)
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
#[cfg(target_os = "android")]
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
    for endpoint in candidates {
        match by_peer.get_mut(&endpoint.peer_id) {
            Some(existing) => {
                existing.accepted |= endpoint.accepted;
                if existing.secret.is_none() {
                    existing.secret = endpoint.secret;
                }
            }
            None => {
                by_peer.insert(endpoint.peer_id.clone(), endpoint);
            }
        }
    }
    let mut accepted_identities: BTreeSet<String> = BTreeSet::new();
    let mut routable_identities: BTreeSet<String> = BTreeSet::new();
    let mut seen_vips = BTreeSet::new();
    seen_vips.insert(own_vip);
    let mut routable = Vec::new();
    let mut collision_identities: BTreeSet<String> = BTreeSet::new();
    for endpoint in by_peer.into_values() {
        if endpoint.canonical == own_canonical || !endpoint.accepted {
            continue;
        }
        accepted_identities.insert(endpoint.canonical.clone());
        let Some(secret) = endpoint.secret else {
            continue;
        };
        let vip = virtual_ip_for_peer(&endpoint.peer_id);
        if !seen_vips.insert(vip) {
            collision_identities.insert(endpoint.canonical.clone());
            continue;
        }
        routable_identities.insert(endpoint.canonical.clone());
        routable.push(RoutablePeer {
            peer_id: endpoint.peer_id,
            canonical: endpoint.canonical,
            secret,
            vip,
        });
    }
    // Skipped is an identity set, not a sum: an identity
    // whose only endpoint collided is already in
    // accepted-minus-routable, so adding a collision count
    // on top double-counted it. Union keeps a collision on
    // an otherwise-routable identity (a second endpoint
    // dropped) counted once, as before.
    let mut skipped_identities: BTreeSet<String> = accepted_identities
        .difference(&routable_identities)
        .cloned()
        .collect();
    skipped_identities.extend(collision_identities);
    let skipped = skipped_identities.len();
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
        .map_or_default(|book| book.accepted_peers());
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

/// Everything [`status_text`] needs beyond the phase, so
/// the Off line can state the (default-on) exit settings
/// and the Running line can name the selected exit peer
/// and any routes that failed to sync.
#[derive(Default)]
struct StatusContext<'a> {
    /// Routable accepted contacts right now (Off line).
    routable: usize,
    /// Accepted identities skipped (no session/collision).
    skipped: usize,
    /// Desired routes that failed to add on the last sync.
    sync_failed: usize,
    /// Live loop counters (Running line).
    stats: Option<&'a VpnLoopStats>,
    /// Display name of the selected exit peer, if any.
    exit_peer_label: Option<&'a str>,
    /// Persisted (use-exit, offer-exit) settings; `None`
    /// when they could not be read. Both default ON (see
    /// the migration in `lib.rs`), which the Off line must
    /// state plainly: default-on exit settings are not
    /// consent to run the VPN, and the VPN itself never
    /// auto-starts.
    exit_settings: Option<(bool, bool)>,
}

/// (EN, BN) exit-settings summary for the Off line:
/// visible auto-enable state plus the consent boundary.
fn exit_settings_text(settings: Option<(bool, bool)>) -> (String, String) {
    let Some((use_exit, volunteer)) = settings else {
        return (
            " Exit settings could not be read; fix the problem below before starting.".to_string(),
            " এক্সিট সেটিংস পড়া যায়নি; চালু করার আগে নিচের সমস্যাটি ঠিক করুন।".to_string(),
        );
    };
    let on_off = |on: bool| if on { "ON" } else { "OFF" };
    let on_off_bn = |on: bool| if on { "চালু" } else { "বন্ধ" };
    (
        format!(
            " Exit settings: use an exit node {}, offer this phone as exit {} (both ON by default; changing them does not start the VPN). Mesh VPN never starts by itself — tap Start and approve the Android VPN consent dialog; both phones must do this.",
            on_off(use_exit),
            on_off(volunteer)
        ),
        format!(
            " এক্সিট সেটিংস: এক্সিট নোড ব্যবহার {}, এই ফোনকে এক্সিট হিসেবে দেওয়া {} (দুটোই ডিফল্টে চালু; এগুলো বদলালে VPN চালু হয় না)। মেশ VPN নিজে থেকে কখনো চালু হয় না — চালু করুন চেপে Android VPN অনুমতির ডায়ালগে অনুমতি দিন; দুই ফোনেই এটি করতে হবে।",
            on_off_bn(use_exit),
            on_off_bn(volunteer)
        ),
    )
}

/// (EN, BN) status line for a running loop: queue/TUN
/// counters, the three-state exit description and the honest
/// TUN/DNS/kill-switch limits. "Fail closed" is only ever
/// claimed while the TUN stays up: Android has no app-set
/// kill switch, so a revoke/stop/process kill can send
/// traffic direct unless the user enabled Always-on VPN +
/// Block connections without VPN in Android settings.
fn running_status_text(
    own_vip: Ipv4Addr,
    peers: usize,
    ctx: &StatusContext<'_>,
) -> (String, String) {
    // Honest labels: sealed != sent (queue-full and
    // revocation drops happen after sealing, and
    // queuing is not delivery), opened != delivered.
    // Show the queue, TUN-write and exit counters that
    // actually moved.
    let stats = ctx.stats;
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
    let exit_label_en = ctx
        .exit_peer_label
        .map_or_else(String::new, |label| format!(" ({label})"));
    let (exit_en, exit_bangla) = if exit_use && exit_selected {
        (
            format!(
                "on — this phone uses the selected exit peer{exit_label_en} for non-mesh traffic; DNS is set to 1.1.1.1 and queries travel via that exit peer, which can see them unless the app uses encrypted DNS"
            ),
            format!(
                "চালু — মেশ নয় এমন ট্রাফিকের জন্য এই ফোন নির্বাচিত এক্সিট পিয়ার{exit_label_en} ব্যবহার করে; DNS 1.1.1.1 করা আছে এবং কোয়েরি ওই এক্সিট পিয়ারের মাধ্যমে যায়, অ্যাপ এনক্রিপ্ট করা DNS না ব্যবহার করলে সে তা দেখতে পায়"
            ),
        )
    } else if exit_use {
        (
            "enabled but no exit peer is selected right now — non-mesh traffic is blocked inside the TUN while it stays up (fail closed), not sent direct".to_string(),
            "চালু কিন্তু এখন কোনো এক্সিট পিয়ার নির্বাচিত নেই — TUN চালু থাকা পর্যন্ত মেশ নয় এমন ট্রাফিক তার ভিতরে বন্ধ থাকে (fail closed), সরাসরি পাঠানো হয় না".to_string(),
        )
    } else {
        (
            "off — only peer mesh addresses are routed; internet traffic, DNS and IPv6 go direct, outside the mesh".to_string(),
            "বন্ধ — শুধু পিয়ারদের মেশ ঠিকানাই রুট হয়; ইন্টারনেট ট্রাফিক, DNS ও IPv6 মেশের বাইরে সরাসরি যায়".to_string(),
        )
    };
    let (volunteer_en, volunteer_bangla) = if stats.is_some_and(|s| s.exit_volunteer) {
        (
            " This phone also accepts exit traffic from trusted contacts.",
            " এই ফোন বিশ্বস্ত যোগাযোগদের এক্সিট ট্রাফিকও গ্রহণ করে।",
        )
    } else {
        ("", "")
    };
    let forwarder = stats.map_or_else(ExitForwarderStats::default, |s| s.exit_forwarder);
    let active_flows = forwarder.active_tcp + forwarder.active_udp;
    let sync_en = if ctx.sync_failed > 0 {
        format!(
            " {} peer route(s) failed to add on the last refresh and are not routed.",
            ctx.sync_failed
        )
    } else {
        String::new()
    };
    let sync_bangla = if ctx.sync_failed > 0 {
        format!(
            " শেষ হালনাগাদে {}টি পিয়ার রুট যোগ হয়নি, সেগুলো রুট হচ্ছে না।",
            ctx.sync_failed
        )
    } else {
        String::new()
    };
    (
        format!(
            "On. Your mesh address is {own_vip}; {peers} peer route(s).{sync_en} Queued {queued} packet(s) for sending ({dropped} dropped), wrote {written} received packet(s) to the mesh. Internet exit: {exit_en}.{volunteer_en} Forwarded {exit_forwarded} exit packet(s), returned {exit_replies} exit reply packet(s), refused {exit_dropped} exit packet(s); exit forwarder: {active_flows} active flow(s), {} failed, {} dropped. No kill switch: if Android revokes, stops or kills this VPN, traffic can go direct unless you enable Always-on VPN and Block connections without VPN in Android settings (this app cannot set that). Aether's own traffic bypasses the TUN by design. Exit nodes can see destination IPs and DNS; IPv4 only (with exit on, IPv6 is captured by the TUN and dropped); keys are session-static: recorded packets have no forward secrecy.",
            forwarder.failed, forwarder.dropped
        ),
        format!(
            "চালু। আপনার মেশ ঠিকানা {own_vip}; {peers}টি পিয়ার রুট।{sync_bangla} পাঠানোর জন্য {queued}টি প্যাকেট সারিতে গেছে ({dropped}টি বাদ পড়েছে), পাওয়া {written}টি প্যাকেট মেশে লেখা হয়েছে। ইন্টারনেট এক্সিট: {exit_bangla}।{volunteer_bangla} {exit_forwarded}টি এক্সিট প্যাকেট ফরওয়ার্ড ও {exit_replies}টি এক্সিট রিপ্লাই পাঠানো হয়েছে, {exit_dropped}টি প্রত্যাখ্যাত; এক্সিট ফরওয়ার্ডার: {active_flows}টি সক্রিয় ফ্লো, {}টি ব্যর্থ, {}টি বাদ। কোনো kill switch নেই: Android এই VPN-এর অনুমতি তুলে নিলে, বন্ধ করলে বা মেরে ফেললে ট্রাফিক সরাসরি যেতে পারে, যদি না Android সেটিংসে Always-on VPN ও Block connections without VPN চালু করেন (এই অ্যাপ তা সেট করতে পারে না)। Aether-এর নিজের ট্রাফিক নকশা অনুযায়ী TUN-এর বাইরে যায়। এক্সিট নোড গন্তব্যের IP ও DNS দেখতে পায়; শুধু IPv4 (এক্সিট চালু থাকলে IPv6 TUN-এ ধরা হয় ও বাদ পড়ে); কী সেশনের জন্য স্থির: রেকর্ড করা প্যাকেটের ফরওয়ার্ড সিক্রেসি নেই।",
            forwarder.failed, forwarder.dropped
        ),
    )
}

/// (EN, BN) status line for a phase.
fn status_text(phase: &MeshVpnPhase, ctx: &StatusContext<'_>) -> (String, String) {
    match phase {
        MeshVpnPhase::Off => {
            let (settings_en, settings_bangla) = exit_settings_text(ctx.exit_settings);
            if ctx.routable == 0 {
                (
                    format!(
                        "Off. No accepted contact has a completed session yet, so there is no peer to route to. Message a contact first, then start Mesh VPN on both phones.{settings_en}"
                    ),
                    format!(
                        "বন্ধ। কোনো গৃহীত যোগাযোগের সঙ্গে এখনো সম্পূর্ণ সেশন নেই, তাই রুট করার মতো পিয়ার নেই। আগে কোনো যোগাযোগকে বার্তা পাঠান, তারপর দুই ফোনেই মেশ VPN চালু করুন।{settings_bangla}"
                    ),
                )
            } else {
                let skipped_en = if ctx.skipped > 0 {
                    format!(
                        " {} accepted contact(s) skipped (no session yet or address collision).",
                        ctx.skipped
                    )
                } else {
                    String::new()
                };
                let skipped_bangla = if ctx.skipped > 0 {
                    format!(
                        " {} জন গৃহীত যোগাযোগ বাদ পড়েছেন (এখনো সেশন নেই বা ঠিকানার সংঘর্ষ)।",
                        ctx.skipped
                    )
                } else {
                    String::new()
                };
                (
                    format!(
                        "Off. {} accepted contact(s) can be routed. Both phones must start Mesh VPN.{skipped_en}{settings_en}",
                        ctx.routable
                    ),
                    format!(
                        "বন্ধ। {} জন গৃহীত যোগাযোগকে রুট করা যাবে। দুই ফোনেই মেশ VPN চালু করতে হবে।{skipped_bangla}{settings_bangla}",
                        ctx.routable
                    ),
                )
            }
        }
        MeshVpnPhase::AwaitingConsent => (
            "Waiting for Android VPN consent — approve the system dialog within about 2 minutes to continue, or tap Stop to cancel. Nothing is routed until you approve."
                .to_string(),
            "Android VPN অনুমতির অপেক্ষায় — প্রায় ২ মিনিটের মধ্যে সিস্টেম ডায়ালগে অনুমতি দিন, অথবা বাতিল করতে বন্ধ করুন চাপুন। অনুমতি না দেওয়া পর্যন্ত কিছুই রুট হয় না।"
                .to_string(),
        ),
        MeshVpnPhase::Starting => (
            "Starting Mesh VPN…".to_string(),
            "মেশ VPN চালু হচ্ছে…".to_string(),
        ),
        MeshVpnPhase::Stopping => (
            "Stopping Mesh VPN… traffic may still route until teardown finishes.".to_string(),
            "মেশ VPN বন্ধ হচ্ছে… বন্ধ শেষ না হওয়া পর্যন্ত ট্রাফিক রুট হতে পারে।".to_string(),
        ),
        MeshVpnPhase::Running { peers, own_vip } => {
            running_status_text(*own_vip, *peers, ctx)
        }
        MeshVpnPhase::Failed(en, bn) => (en.clone(), bn.clone()),
    }
}

/// (EN, BN) exit-node status line for `mesh-exit-status`:
/// the concise companion to the long phase line — whether
/// this phone uses an exit peer (named when selected,
/// fail-closed when enabled but unselected), whether it
/// offers itself as exit, and the upstream the forwarder
/// will use for new flows, with the effective SNI and
/// whether it came from the explicit override. Live loop
/// stats win over persisted settings when running; with
/// no loop it states the settings that will apply, never
/// claiming traffic is moving. A settings error is shown
/// as-is instead of a fabricated status.
fn exit_status_text(
    config: Option<&MeshVpnExitConfig>,
    stats: Option<&VpnLoopStats>,
    exit_peer_label: Option<&str>,
    exit_error: Option<&str>,
) -> (String, String) {
    if let Some(error) = exit_error {
        return (
            format!(
                "Exit settings problem: {error}. Live exit changes are not applied until it is fixed or cleared."
            ),
            format!(
                "এক্সিট সেটিংসের সমস্যা: {error}। এটি ঠিক বা মুছে না ফেলা পর্যন্ত চলমান এক্সিট পরিবর্তন কার্যকর হবে না।"
            ),
        );
    }
    let Some(config) = config else {
        return (String::new(), String::new());
    };
    let label_en = exit_peer_label.map_or_else(String::new, |label| format!(" ({label})"));
    let (use_en, use_bangla) = match stats {
        Some(stats) if stats.exit_use && stats.exit_selected => (
            format!("Using the selected exit peer{label_en} for non-mesh traffic."),
            format!("মেশ নয় এমন ট্রাফিকের জন্য নির্বাচিত এক্সিট পিয়ার{label_en} ব্যবহার হচ্ছে।"),
        ),
        Some(stats) if stats.exit_use => (
            "Exit use is on but no exit peer is selected — non-mesh traffic is blocked (fail closed), not sent direct.".to_string(),
            "এক্সিট ব্যবহার চালু কিন্তু কোনো এক্সিট পিয়ার নির্বাচিত নেই — মেশ নয় এমন ট্রাফিক বন্ধ থাকে (fail closed), সরাসরি পাঠানো হয় না।".to_string(),
        ),
        Some(_) => (
            "Exit use is off — only peer mesh addresses are routed; internet traffic goes direct.".to_string(),
            "এক্সিট ব্যবহার বন্ধ — শুধু পিয়ারদের মেশ ঠিকানা রুট হয়; ইন্টারনেট ট্রাফিক সরাসরি যায়।".to_string(),
        ),
        None if config.use_exit_node => (
            "Exit use is on: while Mesh VPN runs, non-mesh traffic goes through a selected trusted exit peer, or is blocked (fail closed) if none is selected.".to_string(),
            "এক্সিট ব্যবহার চালু: মেশ VPN চলার সময় মেশ নয় এমন ট্রাফিক নির্বাচিত বিশ্বস্ত এক্সিট পিয়ার দিয়ে যাবে, অথবা কেউ নির্বাচিত না থাকলে বন্ধ থাকবে (fail closed)।".to_string(),
        ),
        None => (
            "Exit use is off: while Mesh VPN runs, only peer mesh addresses are routed.".to_string(),
            "এক্সিট ব্যবহার বন্ধ: মেশ VPN চলার সময় শুধু পিয়ারদের মেশ ঠিকানাই রুট হবে।".to_string(),
        ),
    };
    let volunteer = stats.map_or(config.volunteer_exit, |stats| stats.exit_volunteer);
    let (volunteer_en, volunteer_bangla) = if volunteer {
        let flows = stats.map_or_else(String::new, |stats| {
            let active = stats.exit_forwarder.active_tcp + stats.exit_forwarder.active_udp;
            format!(" ({active} active forwarded flow(s))")
        });
        let flows_bn = stats.map_or_else(String::new, |stats| {
            let active = stats.exit_forwarder.active_tcp + stats.exit_forwarder.active_udp;
            format!(" ({active}টি সক্রিয় ফরওয়ার্ড ফ্লো)")
        });
        (
            format!(" This phone offers itself as exit node for trusted contacts{flows}."),
            format!(" এই ফোন বিশ্বস্ত যোগাযোগদের জন্য এক্সিট নোড হিসেবে নিজেকে দেয়{flows_bn}।"),
        )
    } else {
        (
            " This phone does not offer itself as exit node.".to_string(),
            " এই ফোন এক্সিট নোড হিসেবে নিজেকে দেয় না।".to_string(),
        )
    };
    let (upstream_en, upstream_bangla) = match &config.proxy_link {
        Some(link) => {
            let source_en = if config.proxy_sni_override.is_empty() {
                "from the proxy link"
            } else {
                "explicit SNI override"
            };
            let source_bangla = if config.proxy_sni_override.is_empty() {
                "প্রক্সি লিংক থেকে"
            } else {
                "স্পষ্ট SNI ওভাররাইড"
            };
            (
                format!(
                    " Forwarded exit traffic goes via {} for new flows. SNI source: {source_en}.",
                    proxy_link_summary(link, &config.proxy_sni_override)
                ),
                format!(
                    " নতুন ফ্লোতে ফরওয়ার্ড করা এক্সিট ট্রাফিক {} দিয়ে যাবে। SNI-এর উৎস: {source_bangla}।",
                    proxy_link_summary(link, &config.proxy_sni_override)
                ),
            )
        }
        None if !config.proxy_sni_override.is_empty() => (
            format!(
                " Forwarded exit traffic connects directly; the saved SNI override ({}) has no effect without an upstream proxy link.",
                config.proxy_sni_override
            ),
            format!(
                " ফরওয়ার্ড করা এক্সিট ট্রাফিক সরাসরি সংযোগ করে; আপস্ট্রিম প্রক্সি লিংক ছাড়া সংরক্ষিত SNI ওভাররাইডের ({}) কোনো প্রভাব নেই।",
                config.proxy_sni_override
            ),
        ),
        None => (
            " Forwarded exit traffic connects directly (no upstream proxy).".to_string(),
            " ফরওয়ার্ড করা এক্সিট ট্রাফিক সরাসরি সংযোগ করে (আপস্ট্রিম প্রক্সি নেই)।".to_string(),
        ),
    };
    (
        format!("{use_en}{volunteer_en}{upstream_en}"),
        format!("{use_bangla}{volunteer_bangla}{upstream_bangla}"),
    )
}

/// Repaint the settings Mesh VPN block from the real loop
/// state. A Running phase whose read thread died (system
/// revoke, another VPN took over) is corrected to a failed
/// status and cleaned up here — never left claiming "On".
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub(crate) fn refresh(app: &AppWindow, state: &AppState) {
    let generation = UI_GENERATION.load(Ordering::SeqCst);
    let mut current = phase();
    let (loop_alive, mut loop_stats) = state.mesh_vpn.lock().map_or((false, None), |guard| {
        guard
            .as_ref()
            .map_or((false, None), |vpn| (vpn.is_alive(), Some(vpn.stats())))
    });
    if matches!(current, MeshVpnPhase::Running { .. }) && !loop_alive {
        // The displayed phase is corrected immediately: a
        // dead loop must never keep claiming "On" just
        // because cleanup is deferred (refresh is not
        // periodic, so "the next refresh" might be never).
        // Cleanup itself only runs under the lifecycle
        // lock: if a start/stop worker is in flight it owns
        // the loop/service, and stopping here could kill
        // the newer VPN it is bringing up.
        let dead = MeshVpnPhase::Failed(
            "Mesh VPN stopped — Android revoked it or another VPN replaced it, so traffic is no longer routed through the mesh. Tap Start to try again."
                .to_string(),
            "মেশ VPN বন্ধ হয়ে গেছে — Android অনুমতি তুলে নিয়েছে বা অন্য VPN তার জায়গা নিয়েছে, তাই ট্রাফিক আর মেশ দিয়ে যাচ্ছে না। আবার চেষ্টা করতে চালু করুন চাপুন।"
                .to_string(),
        );
        if let Ok(_lifecycle) = LIFECYCLE.try_lock()
            && generation_current(generation)
            && matches!(phase(), MeshVpnPhase::Running { .. })
        {
            let _ = crate::stop_mesh_vpn(state);
            #[cfg(target_os = "android")]
            let _ = crate::android::stop_mesh_vpn_service();
            set_phase_if_current(generation, dead.clone());
        }
        current = dead;
        loop_stats = None;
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
    let mut sync_failed = 0usize;
    if let MeshVpnPhase::Running { own_vip, .. } = current
        && loop_alive
        && let Ok(guard) = state.mesh_vpn.lock()
        && let Some(vpn) = guard.as_ref()
    {
        if let Ok(config) = &exit_config {
            vpn.set_exit_config(config.clone());
        }
        let (routes, failed) = vpn.sync_peers(&routable);
        sync_failed = failed;
        route_ids = Some(vpn.peer_ids());
        loop_stats = Some(vpn.stats());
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
        use std::fmt::Write as _;

        let more = listed_total - peer_lines.len();
        let _ = write!(
            peers_text,
            "\n{}",
            tr(state, &format!("+{more} more"), &format!("আরও {more} জন"),)
        );
    }
    let routable_count = routable.len();
    // Routable secrets are Zeroizing: dropping wipes them.
    drop(routable);
    // Name the selected exit peer (canonical display name,
    // never the raw endpoint id) so "selected exit peer"
    // is a person the user can recognise and revoke.
    let exit_peer_label = loop_stats
        .as_ref()
        .and_then(|s| s.exit_peer_id.as_deref())
        .map(|peer_id| {
            let canonical = state.session.canonical_identity(peer_id);
            display_name_for(state, &canonical)
        });
    let ctx = StatusContext {
        routable: routable_count,
        skipped,
        sync_failed,
        stats: loop_stats.as_ref(),
        exit_peer_label: exit_peer_label.as_deref(),
        exit_settings: exit_config
            .as_ref()
            .ok()
            .map(|config| (config.use_exit_node, config.volunteer_exit)),
    };
    let (en, bn) = status_text(&current, &ctx);
    let (exit_en, exit_bangla) = exit_status_text(
        exit_config.as_ref().ok(),
        loop_stats.as_ref(),
        exit_peer_label.as_deref(),
        exit_error.as_deref(),
    );
    app.set_mesh_vpn_running(current.is_active());
    app.set_mesh_vpn_state_code(SharedString::from(current.state_code()));
    app.set_mesh_vpn_status(SharedString::from(tr(state, &en, &bn).to_string()));
    app.set_mesh_vpn_peers(SharedString::from(peers_text));
    app.set_mesh_exit_status(SharedString::from(
        tr(state, &exit_en, &exit_bangla).to_string(),
    ));
    apply_exit_settings_ui(app, state, exit_error.as_deref());
}

/// Last proxy-link value this module itself pushed into
/// the text field. A field value that differs from it is
/// an unsaved user edit: refresh must never clobber it
/// (the old code reset the field to the persisted link on
/// every refresh, silently eating a half-typed SNI link
/// and clearing its validation error).
static LAST_APPLIED_PROXY_LINK: Mutex<Option<String>> = Mutex::new(None);

/// Whether the field holds an unsaved edit: it differs
/// from both the persisted link and the last value we
/// applied. A field equal to the persisted link (modulo
/// surrounding whitespace, trimmed on save) is saved
/// state, however it got there.
fn proxy_field_unsaved(last_applied: Option<&str>, field: &str, persisted: &str) -> bool {
    field.trim() != persisted && last_applied.is_some_and(|last| last != field)
}

/// Credential-free summary of a parsed proxy link: the
/// protocol, host:port and the TLS SNI that will actually
/// be sent — the explicit override when one is saved,
/// else the link's own SNI. The credential is never
/// echoed back.
fn proxy_link_summary(link: &ProxyLink, sni_override: &str) -> String {
    let protocol = match link.protocol {
        ProxyProtocol::Vless => "VLESS",
        ProxyProtocol::Trojan => "Trojan",
    };
    let sni = if sni_override.is_empty() {
        link.sni.as_str()
    } else {
        sni_override
    };
    format!("{protocol} via {}:{}, SNI {sni}", link.host, link.port)
}

/// (EN, BN) settings-state line under the proxy field:
/// persisted-invalid, unsaved-invalid, unsaved-valid and
/// saved are four different states and must not collapse
/// into one silent field. Empty saved link = direct exit
/// forwarding (already stated in the static note), so no
/// line. Third element: true = error line
/// (`mesh-proxy-link-error`, amber), false = neutral info
/// (`mesh-proxy-link-info`) for saved / unsaved-valid.
fn proxy_link_state_text(
    persisted: &str,
    field: &str,
    unsaved: bool,
    exit_error: Option<&str>,
    sni_override: &str,
) -> (String, String, bool) {
    let is_error = exit_error.is_some()
        || (unsaved && !field.trim().is_empty() && ProxyLink::parse(field.trim()).is_err())
        || (!unsaved && !persisted.trim().is_empty() && ProxyLink::parse(persisted).is_err());
    let (en, bn) = proxy_link_state_text_inner(persisted, field, unsaved, exit_error, sni_override);
    (en, bn, is_error)
}

fn proxy_link_state_text_inner(
    persisted: &str,
    field: &str,
    unsaved: bool,
    exit_error: Option<&str>,
    sni_override: &str,
) -> (String, String) {
    if let Some(error) = exit_error {
        return (
            format!(
                "Exit settings problem: {error}. The saved link is not used; live exit changes are not applied until it is fixed or cleared."
            ),
            format!(
                "এক্সিট সেটিংসের সমস্যা: {error}। সংরক্ষিত লিংকটি ব্যবহার হচ্ছে না; এটি ঠিক বা মুছে না ফেলা পর্যন্ত চলমান এক্সিট পরিবর্তন কার্যকর হবে না।"
            ),
        );
    }
    if unsaved {
        let trimmed = field.trim();
        if trimmed.is_empty() {
            return (
                "Unsaved change: tap Save proxy link to clear the upstream (exit forwarding will connect directly).".to_string(),
                "সংরক্ষণ হয়নি: আপস্ট্রিম মুছতে প্রক্সি লিংক সংরক্ষণ করুন চাপুন (এক্সিট ফরওয়ার্ডিং সরাসরি সংযোগ করবে)।".to_string(),
            );
        }
        return match ProxyLink::parse(trimmed) {
            Ok(link) => (
                format!(
                    "Unsaved change: tap Save proxy link to use {}. Until then the saved setting stays in effect.",
                    proxy_link_summary(&link, sni_override)
                ),
                format!(
                    "সংরক্ষণ হয়নি: {} ব্যবহার করতে প্রক্সি লিংক সংরক্ষণ করুন চাপুন। ততক্ষণ সংরক্ষিত সেটিংসই কার্যকর থাকবে।",
                    proxy_link_summary(&link, sni_override)
                ),
            ),
            Err(error) => (
                format!("Proxy link not saved: {error}"),
                format!("প্রক্সি লিংক সংরক্ষণ হয়নি: {error}"),
            ),
        };
    }
    if persisted.trim().is_empty() {
        return (String::new(), String::new());
    }
    match ProxyLink::parse(persisted) {
        Ok(link) => (
            format!(
                "Saved: {}. Used for new exit flows when this phone forwards; existing flows keep the previous upstream until they expire.",
                proxy_link_summary(&link, sni_override)
            ),
            format!(
                "সংরক্ষিত: {}। এই ফোন ফরওয়ার্ড করার সময় নতুন এক্সিট ফ্লোতে ব্যবহৃত হয়; বিদ্যমান ফ্লো মেয়াদ শেষ না হওয়া পর্যন্ত আগের আপস্ট্রিমই রাখে।",
                proxy_link_summary(&link, sni_override)
            ),
        ),
        // Unreachable when exit_error is None (same parse),
        // but never claim a saved link we cannot describe.
        Err(error) => (
            format!("Exit settings problem: proxy link is invalid: {error}"),
            format!("এক্সিট সেটিংসের সমস্যা: প্রক্সি লিংকটি অবৈধ: {error}"),
        ),
    }
}

/// Last SNI-override value this module itself pushed
/// into the SNI field; same no-clobber contract as
/// [`LAST_APPLIED_PROXY_LINK`].
static LAST_APPLIED_MESH_SNI: Mutex<Option<String>> = Mutex::new(None);

/// Whether the SNI field holds an unsaved edit. A field
/// that normalises to the persisted override (case or a
/// trailing root dot differ) is saved state, so refresh
/// may normalise it in place; anything else divergent
/// from both the persisted value and the last applied
/// value is typing refresh must not clobber.
fn sni_field_unsaved(last_applied: Option<&str>, field: &str, persisted: &str) -> bool {
    if validate_sni_override(field).is_ok_and(|normalised| normalised == persisted) {
        return false;
    }
    last_applied.is_some_and(|last| last != field)
}

/// (EN, BN, `is_error`) validation line for the SNI field:
/// unsaved-invalid and persisted-invalid are errors
/// (`mesh-sni-error`, amber); unsaved-valid is neutral
/// info (`mesh-sni-info`); a saved valid override (or
/// none) needs no line — the exit-status line names the
/// effective SNI instead.
fn mesh_sni_state_text(persisted: &str, field: &str, unsaved: bool) -> (String, String, bool) {
    let is_error = if unsaved {
        validate_sni_override(field).is_err()
    } else {
        validate_sni_override(persisted).is_err()
    };
    let (en, bn) = mesh_sni_state_text_inner(persisted, field, unsaved);
    (en, bn, is_error)
}

fn mesh_sni_state_text_inner(persisted: &str, field: &str, unsaved: bool) -> (String, String) {
    if unsaved {
        return match validate_sni_override(field) {
            Ok(normalised) if normalised.is_empty() => (
                "Unsaved change: tap Save SNI to clear the override (the proxy link SNI will be used).".to_string(),
                "সংরক্ষণ হয়নি: ওভাররাইড মুছতে SNI সংরক্ষণ করুন চাপুন (প্রক্সি লিংকের SNI ব্যবহৃত হবে)।".to_string(),
            ),
            Ok(normalised) => (
                format!(
                    "Unsaved change: tap Save SNI to use {normalised} as the upstream SNI. Until then the saved setting stays in effect."
                ),
                format!(
                    "সংরক্ষণ হয়নি: আপস্ট্রিম SNI হিসেবে {normalised} ব্যবহার করতে SNI সংরক্ষণ করুন চাপুন। ততক্ষণ সংরক্ষিত সেটিংসই কার্যকর থাকবে।"
                ),
            ),
            Err(error) => (
                format!("SNI not saved: {error}. The saved SNI stays in effect."),
                format!("SNI সংরক্ষণ হয়নি: {error}। সংরক্ষিত SNI-ই কার্যকর থাকবে।"),
            ),
        };
    }
    match validate_sni_override(persisted) {
        Ok(_) => (String::new(), String::new()),
        Err(error) => (
            format!(
                "Saved SNI override is invalid: {error}. Live exit changes are not applied until it is fixed or cleared."
            ),
            format!(
                "সংরক্ষিত SNI ওভাররাইড অবৈধ: {error}। এটি ঠিক বা মুছে না ফেলা পর্যন্ত চলমান এক্সিট পরিবর্তন কার্যকর হবে না।"
            ),
        ),
    }
}

/// Set exactly one of the proxy-link info/error lines.
fn set_proxy_link_line(app: &AppWindow, text: SharedString, is_error: bool) {
    if is_error {
        app.set_mesh_proxy_link_info(SharedString::new());
        app.set_mesh_proxy_link_error(text);
    } else {
        app.set_mesh_proxy_link_error(SharedString::new());
        app.set_mesh_proxy_link_info(text);
    }
}

/// Set exactly one of the SNI info/error lines.
fn set_sni_line(app: &AppWindow, text: SharedString, is_error: bool) {
    if is_error {
        app.set_mesh_sni_info(SharedString::new());
        app.set_mesh_sni_error(text);
    } else {
        app.set_mesh_sni_error(SharedString::new());
        app.set_mesh_sni_info(text);
    }
}

/// Push persisted exit settings, the proxy-link state and
/// the SNI override into the Mesh VPN block, preserving
/// any unsaved proxy-link or SNI edit.
fn apply_exit_settings_ui(app: &AppWindow, state: &AppState, exit_error: Option<&str>) {
    let (persisted, persisted_sni) = if let Ok(extra) = state.extra_settings.lock() {
        app.set_mesh_use_exit(extra.use_exit_node);
        app.set_mesh_exit_volunteer(extra.volunteer_exit);
        (extra.proxy_link.clone(), extra.proxy_sni.clone())
    } else {
        // Poisoned settings lock: leave the toggles as
        // they are and say so, instead of silently
        // presenting stale state as current.
        let en = "Exit settings problem: settings lock poisoned";
        let bn = "এক্সিট সেটিংসের সমস্যা: সেটিংস লক নষ্ট";
        let text = SharedString::from(tr(state, en, bn).to_string());
        set_proxy_link_line(app, text.clone(), true);
        set_sni_line(app, text, true);
        return;
    };
    let field = app.get_mesh_proxy_link().to_string();
    let last_applied = LAST_APPLIED_PROXY_LINK
        .lock()
        .ok()
        .and_then(|guard| guard.clone());
    let unsaved = proxy_field_unsaved(last_applied.as_deref(), &field, &persisted);
    if !unsaved {
        app.set_mesh_proxy_link(SharedString::from(persisted.clone()));
        if let Ok(mut guard) = LAST_APPLIED_PROXY_LINK.lock() {
            *guard = Some(persisted.clone());
        }
    }
    let (en, bn, is_error) =
        proxy_link_state_text(&persisted, &field, unsaved, exit_error, &persisted_sni);
    set_proxy_link_line(
        app,
        SharedString::from(tr(state, &en, &bn).to_string()),
        is_error,
    );
    let sni_field = app.get_mesh_sni().to_string();
    let sni_last_applied = LAST_APPLIED_MESH_SNI
        .lock()
        .ok()
        .and_then(|guard| guard.clone());
    let sni_unsaved = sni_field_unsaved(sni_last_applied.as_deref(), &sni_field, &persisted_sni);
    if !sni_unsaved {
        app.set_mesh_sni(SharedString::from(persisted_sni.clone()));
        if let Ok(mut guard) = LAST_APPLIED_MESH_SNI.lock() {
            *guard = Some(persisted_sni.clone());
        }
    }
    let (en, bn, is_error) = mesh_sni_state_text(&persisted_sni, &sni_field, sni_unsaved);
    set_sni_line(
        app,
        SharedString::from(tr(state, &en, &bn).to_string()),
        is_error,
    );
}

/// Which field a settings failure is reported under, so
/// an SNI save failure lands in `mesh-sni-error` (next to
/// the field the user just saved) instead of only under
/// the proxy link.
#[derive(Clone, Copy)]
enum SettingsField {
    ProxyLink,
    Sni,
}

/// Show a settings persistence failure after repainting
/// from persisted state, so a flipped toggle reverts to
/// the truth and the user sees why. (The old callbacks
/// only logged: the toggle stayed flipped until the next
/// refresh silently reverted it, and a poisoned settings
/// lock fell back to `ExtraSettings::default()`, which
/// would have wiped every other setting on save.)
fn report_settings_failure(
    weak: &slint::Weak<AppWindow>,
    state: &Arc<AppState>,
    field: SettingsField,
    error: &str,
) {
    warn!("mesh exit setting not persisted: {error}");
    if let Some(app) = weak.upgrade() {
        refresh(&app, state);
        let en = format!("Exit setting not saved: {error}");
        let bn = format!("এক্সিট সেটিংস সংরক্ষণ হয়নি: {error}");
        let text = SharedString::from(tr(state, &en, &bn).to_string());
        match field {
            SettingsField::ProxyLink => set_proxy_link_line(&app, text, true),
            SettingsField::Sni => set_sni_line(&app, text, true),
        }
    }
}

/// Persist one exit-settings mutation. `apply` returns
/// `Some(route_changed)` to save, or `None` for an
/// unknown control (ignored). Never substitutes default
/// settings for an unreadable current state.
fn update_exit_settings(
    weak: &slint::Weak<AppWindow>,
    state: &Arc<AppState>,
    field: SettingsField,
    apply: impl FnOnce(&mut ExtraSettings) -> Option<bool>,
) {
    let mut extra = if let Ok(guard) = state.extra_settings.lock() {
        guard.clone()
    } else {
        report_settings_failure(weak, state, field, "settings lock poisoned");
        return;
    };
    let Some(route_changed) = apply(&mut extra) else {
        return;
    };
    extra.mesh_exit_defaults_migrated = true;
    if let Err(error) = save_extra_settings(&state.store, &state.data_dir, &extra) {
        report_settings_failure(weak, state, field, &error.to_string());
        return;
    }
    if let Ok(mut guard) = state.extra_settings.lock() {
        *guard = extra;
    } else {
        report_settings_failure(weak, state, field, "settings lock poisoned");
        return;
    }
    settings_changed(weak, state, route_changed);
}

/// Wire the Mesh VPN tab and Settings -> Network Mesh
/// VPN controls (both surfaces share the same properties
/// and callbacks).
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
    refresh(app, state);
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_open_mesh_vpn(move || {
        // Tab opened: repaint running/state-code/status/
        // peers/exit-status and the persisted SNI from the
        // real loop and settings. Refresh preserves any
        // unsaved proxy-link/SNI typing (see
        // `apply_exit_settings_ui`).
        if let Some(app) = weak.upgrade() {
            refresh(&app, &state_clone);
        }
    });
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
        update_exit_settings(
            &weak,
            &state_clone,
            SettingsField::ProxyLink,
            |extra| match which.as_str() {
                // Route-changing: the Android TUN route set
                // differs, so a running VPN restarts (consent
                // flow included) instead of half-applying.
                "use" => {
                    extra.use_exit_node = enabled;
                    Some(true)
                }
                // Live-applied by refresh/sync_peers; toggling
                // while Off only persists, it never starts
                // the VPN (stated in the Off status line).
                "volunteer" => {
                    extra.volunteer_exit = enabled;
                    Some(false)
                }
                _ => None,
            },
        );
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
                set_proxy_link_line(
                    &app,
                    SharedString::from(tr(&state_clone, &en, &bn).to_string()),
                    true,
                );
            }
            return;
        }
        update_exit_settings(&weak, &state_clone, SettingsField::ProxyLink, |extra| {
            extra.proxy_link = link;
            Some(false)
        });
    });
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_mesh_sni_changed(move |text| {
        // Validate as a DNS hostname before persisting;
        // an invalid value is reported EN/BN in
        // mesh-sni-error and the field is left exactly as
        // typed so the user can fix it. A valid value is
        // persisted normalised and live-applied to the
        // running loop by refresh (set_exit_config swaps
        // the forwarder upstream for new flows; existing
        // flows keep the previous SNI until they expire).
        let sni = match validate_sni_override(&text) {
            Ok(sni) => sni,
            Err(error) => {
                if let Some(app) = weak.upgrade() {
                    let en = format!("SNI not saved: {error}");
                    let bn = format!("SNI সংরক্ষণ হয়নি: {error}");
                    set_sni_line(
                        &app,
                        SharedString::from(tr(&state_clone, &en, &bn).to_string()),
                        true,
                    );
                }
                return;
            }
        };
        update_exit_settings(&weak, &state_clone, SettingsField::Sni, |extra| {
            extra.proxy_sni = sni;
            Some(false)
        });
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
    // Stopping, not Off: teardown is queued behind any
    // in-flight start, and the TUN may route until it
    // finishes. The worker sets Off when it is done.
    let generation = begin_transition(MeshVpnPhase::Stopping);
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
            set_phase_if_current(generation, MeshVpnPhase::Off);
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

fn fail(generation: u64, en: &str, bn: String) {
    if set_phase_if_current(generation, MeshVpnPhase::Failed(en.to_string(), bn)) {
        warn!("mesh VPN start failed: {en}");
    }
}

/// Put the start into the phase its platform consent gate
/// dictates — the one mapping both platform start paths
/// share, so the phase means the same thing everywhere and
/// [`MeshVpnPhase::AwaitingConsent`] stays part of the
/// production state machine on every build, not
/// Android-only code the host compiler rightly calls dead.
/// Android maps `MeshVpnServiceStart` onto it
/// (`ConsentRequested` -> awaiting, `Started` -> granted,
/// `Unavailable` -> reason); desktop has no TUN/consent
/// mechanism in this build, so its gate always carries the
/// unavailable reason. Returns whether the start may
/// continue (granted/awaiting and still the current
/// generation); an unavailable gate fails the start with
/// its honest per-platform (EN, BN) reason — Android
/// service missing vs desktop TUN not wired are different
/// failures and must not share a message.
fn apply_consent_gate(
    generation: u64,
    awaiting_user: bool,
    unavailable: Option<(String, String)>,
) -> bool {
    let phase = if let Some((en, bn)) = unavailable {
        MeshVpnPhase::Failed(en, bn)
    } else if awaiting_user {
        MeshVpnPhase::AwaitingConsent
    } else {
        MeshVpnPhase::Starting
    };
    if let MeshVpnPhase::Failed(en, bn) = phase {
        fail(generation, &en, bn);
        false
    } else {
        set_phase_if_current(generation, phase)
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
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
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
                &format!("Mesh VPN not started: {error}"),
                format!("মেশ VPN চালু হয়নি: {error}"),
            );
            return;
        }
    };
    let (routable, _skipped) = collect_routable_peers(state);
    if routable.is_empty() {
        fail(
            generation,
            "Mesh VPN not started: no accepted contact has a completed session yet. Message a contact first, then start Mesh VPN on both phones.",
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
            "Mesh VPN not started: the previous Android VPN interface did not close. Tap Stop, wait a moment, then Start again.",
            "মেশ VPN চালু হয়নি: আগের Android VPN ইন্টারফেস বন্ধ হয়নি। বন্ধ করুন চেপে কিছুক্ষণ অপেক্ষা করে আবার চালু করুন।"
                .to_string(),
        );
        return;
    }
    match crate::android::start_mesh_vpn_service(&own_vip.to_string(), exit_config.use_exit_node) {
        MeshVpnServiceStart::Started => {}
        MeshVpnServiceStart::ConsentRequested => {
            if !apply_consent_gate(generation, true, None) {
                return;
            }
            repaint(weak, state);
            if !wait_for_consent(generation) {
                fail(
                    generation,
                    "Mesh VPN not started: Android VPN consent was not granted. Tap Start and approve the system dialog.",
                    "মেশ VPN চালু হয়নি: Android VPN অনুমতি দেওয়া হয়নি। চালু করুন চেপে সিস্টেম ডায়ালগে অনুমতি দিন।"
                        .to_string(),
                );
                return;
            }
            if !apply_consent_gate(generation, false, None) {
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
                        "Mesh VPN not started: Android would not start the VPN service after consent.",
                        "মেশ VPN চালু হয়নি: অনুমতির পরও Android VPN সার্ভিস চালু করেনি।".to_string(),
                    );
                    return;
                }
            }
        }
        MeshVpnServiceStart::Unavailable => {
            apply_consent_gate(
                generation,
                false,
                Some((
                    "Mesh VPN not started: the Android VPN service is unavailable on this device."
                        .to_string(),
                    "মেশ VPN চালু হয়নি: এই ডিভাইসে Android VPN সার্ভিস পাওয়া যাচ্ছে না।".to_string(),
                )),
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
            "Mesh VPN not started: Android did not establish the TUN interface (consent may have been revoked).",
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
                    "Mesh VPN not started: Android replaced the TUN interface during start (consent may have been revoked). Tap Start to try again.",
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
                &format!("Mesh VPN not started: {error}"),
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
/// Routed through the same consent gate as Android — the
/// gate is `Unavailable` here because there is no desktop
/// TUN/consent mechanism to grant or await.
#[cfg(not(target_os = "android"))]
fn run_start(_weak: &slint::Weak<AppWindow>, _state: &Arc<AppState>, generation: u64) {
    let Ok(_lifecycle) = LIFECYCLE.lock() else {
        return;
    };
    apply_consent_gate(
        generation,
        false,
        Some((
            "Mesh VPN is Android-only in this build: no desktop TUN interface is wired, so nothing was started."
                .to_string(),
            "এই বিল্ডে মেশ VPN শুধু Android-এর জন্য: ডেস্কটপ TUN ইন্টারফেস যুক্ত নেই, তাই কিছুই চালু হয়নি।"
                .to_string(),
        )),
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
        assert_eq!(encode_vpn_frame(&[0u8; VPN_MTU + 65]), Vec::<u8>::new());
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
        let revoked_packet = ipv4_packet(
            virtual_ip_for_peer("bob-gate"),
            alice.own_vip(),
            b"after revoke",
        );
        let revoked_sealed = match bob.route_outbound(&revoked_packet).unwrap() {
            VpnOutbound::Sealed { datagram, .. } => datagram,
            VpnOutbound::Local => panic!("must seal"),
        };
        assert!(!alice.deliver_inbound("bob-gate", &revoked_sealed));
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
        let rekeyed_packet = ipv4_packet(
            virtual_ip_for_peer("bob-gate"),
            alice.own_vip(),
            b"after rekey",
        );
        let rekeyed_sealed = match bob_rekeyed.route_outbound(&rekeyed_packet).unwrap() {
            VpnOutbound::Sealed { datagram, .. } => datagram,
            VpnOutbound::Local => panic!("must seal"),
        };
        assert!(alice.deliver_inbound("bob-gate", &rekeyed_sealed));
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
        assert_eq!(alice.peer_ids(), Vec::<String>::new());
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
        let result = MeshVpnLoop::start(
            "alice-file",
            file.as_raw_fd(),
            tx,
            MeshVpnExitConfig::default(),
        );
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
            proxy_sni_override: String::new(),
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
            proxy_sni_override: String::new(),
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
            proxy_sni_override: String::new(),
        });
        assert_eq!(alice.sync_peers(&desired), (2, 0));
        let stats = alice.stats();
        assert!(!stats.exit_use);
        assert!(!stats.exit_selected);
        assert!(stats.exit_volunteer);
        alice.stop();
    }

    #[test]
    #[expect(clippy::too_many_lines)] // one scenario; splitting scatters the assertions
    fn status_text_is_honest_in_en_and_bn() {
        // Off with no routable peer: says why, states the
        // default-on exit settings, and the consent
        // boundary (the VPN never auto-starts).
        let ctx = StatusContext {
            exit_settings: Some((true, true)),
            ..StatusContext::default()
        };
        let (en, bn) = status_text(&MeshVpnPhase::Off, &ctx);
        assert!(en.contains("no peer to route to"), "{en}");
        assert!(en.contains("use an exit node ON"), "{en}");
        assert!(en.contains("both ON by default"), "{en}");
        assert!(en.contains("never starts by itself"), "{en}");
        assert!(en.contains("Android VPN consent"), "{en}");
        assert!(bn.contains("মেশ VPN"), "{bn}");
        assert!(bn.contains("ডিফল্টে চালু"), "{bn}");
        // Off with peers + skipped + exit settings off:
        // counts both and shows OFF, not the default.
        let ctx = StatusContext {
            routable: 2,
            skipped: 1,
            exit_settings: Some((false, false)),
            ..StatusContext::default()
        };
        let (en, bn) = status_text(&MeshVpnPhase::Off, &ctx);
        assert!(
            en.contains("2 accepted") && en.contains("1 accepted"),
            "{en}"
        );
        assert!(en.contains("use an exit node OFF"), "{en}");
        assert!(bn.contains('2') && bn.contains('1'), "{bn}");
        // Consent: names the system dialog, the window and
        // the cancel; nothing routes before approval.
        let (en, bn) = status_text(&MeshVpnPhase::AwaitingConsent, &StatusContext::default());
        assert!(en.contains("consent") && en.contains("Stop"), "{en}");
        assert!(en.contains("Nothing is routed until you approve"), "{en}");
        assert!(bn.contains("অনুমতি"), "{bn}");
        // Stopping never claims Off while teardown runs.
        let (en, _) = status_text(&MeshVpnPhase::Stopping, &StatusContext::default());
        assert!(en.contains("may still route"), "{en}");
        // Running: address, routes, counters, named exit
        // peer, DNS/kill-switch honesty.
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
            exit_peer_id: Some("bob".to_string()),
            exit_forwarder: ExitForwarderStats {
                active_tcp: 2,
                active_udp: 1,
                failed: 4,
                dropped: 5,
                ..ExitForwarderStats::default()
            },
            exit_volunteer: true,
            ..VpnLoopStats::default()
        };
        let vip = virtual_ip_for_peer("me");
        let ctx = StatusContext {
            routable: 2,
            sync_failed: 1,
            stats: Some(&stats),
            exit_peer_label: Some("Bob"),
            ..StatusContext::default()
        };
        let (en, bn) = status_text(
            &MeshVpnPhase::Running {
                peers: 2,
                own_vip: vip,
            },
            &ctx,
        );
        assert!(en.contains(&vip.to_string()), "{en}");
        assert!(en.contains("Queued 5"), "{en}");
        assert!(en.contains("3 dropped"), "{en}");
        assert!(en.contains("wrote 4"), "{en}");
        assert!(!en.contains("Sent 9"), "{en}");
        assert!(en.contains("selected exit peer (Bob)"), "{en}");
        assert!(en.contains("DNS is set to 1.1.1.1"), "{en}");
        assert!(en.contains("1 peer route(s) failed to add"), "{en}");
        assert!(en.contains("Forwarded 7 exit packet(s)"), "{en}");
        assert!(en.contains("returned 6 exit reply packet(s)"), "{en}");
        assert!(en.contains("refused 3 exit packet(s)"), "{en}");
        assert!(en.contains("3 active flow(s), 4 failed, 5 dropped"), "{en}");
        assert!(en.contains("accepts exit traffic"), "{en}");
        assert!(en.contains("No kill switch"), "{en}");
        assert!(en.contains("Block connections without VPN"), "{en}");
        assert!(en.contains("bypasses the TUN"), "{en}");
        assert!(!en.contains("never leaked"), "{en}");
        assert!(en.contains("no forward secrecy"), "{en}");
        assert!(en.contains("IPv4 only"), "{en}");
        assert!(bn.contains("নির্বাচিত এক্সিট পিয়ার"), "{bn}");
        assert!(bn.contains("kill switch নেই"), "{bn}");
        assert!(bn.contains("ফরওয়ার্ড সিক্রেসি নেই"), "{bn}");
        // Exit enabled but no peer selected: fail closed
        // only while the TUN stays up.
        let unselected = VpnLoopStats {
            exit_use: true,
            exit_selected: false,
            ..VpnLoopStats::default()
        };
        let ctx = StatusContext {
            routable: 1,
            stats: Some(&unselected),
            ..StatusContext::default()
        };
        let (en, bn) = status_text(
            &MeshVpnPhase::Running {
                peers: 1,
                own_vip: vip,
            },
            &ctx,
        );
        assert!(en.contains("fail closed"), "{en}");
        assert!(en.contains("while it stays up"), "{en}");
        assert!(!en.contains("never leaked"), "{en}");
        assert!(bn.contains("fail closed"), "{bn}");
        // Explicitly off: internet/DNS/IPv6 go direct.
        let off = VpnLoopStats {
            exit_use: false,
            ..VpnLoopStats::default()
        };
        let ctx = StatusContext {
            routable: 1,
            stats: Some(&off),
            ..StatusContext::default()
        };
        let (en, bn) = status_text(
            &MeshVpnPhase::Running {
                peers: 1,
                own_vip: vip,
            },
            &ctx,
        );
        assert!(en.contains("only peer mesh addresses are routed"), "{en}");
        assert!(en.contains("DNS and IPv6 go direct"), "{en}");
        assert!(bn.contains("শুধু পিয়ারদের মেশ ঠিকানাই রুট হয়"), "{bn}");
        // Failed passes the reason through untouched.
        let (en, bn) = status_text(
            &MeshVpnPhase::Failed("nope".into(), "হয়নি".into()),
            &StatusContext::default(),
        );
        assert_eq!((en.as_str(), bn.as_str()), ("nope", "হয়নি"));
    }

    #[test]
    fn proxy_link_state_distinguishes_saved_unsaved_and_invalid() {
        let saved = "trojan://pw@proxy.example:443?sni=cdn.example";
        // Saved: protocol/host/SNI shown, credential never.
        let (en, bn, is_error) = proxy_link_state_text(saved, saved, false, None, "");
        assert!(
            en.contains("Saved: Trojan via proxy.example:443, SNI cdn.example"),
            "{en}"
        );
        assert!(!en.contains("pw@"), "{en}");
        assert!(en.contains("new exit flows"), "{en}");
        assert!(bn.contains("সংরক্ষিত"), "{bn}");
        assert!(!is_error, "saved line is info, not error");
        // Unsaved valid edit: names what Save would apply
        // and that the saved setting still governs.
        let edited =
            "vless://123e4567-e89b-12d3-a456-426614174000@exit.example:8443?sni=front.example";
        let (en, _, _is_error) = proxy_link_state_text(saved, edited, true, None, "");
        assert!(en.contains("Unsaved change"), "{en}");
        assert!(
            en.contains("VLESS via exit.example:8443, SNI front.example"),
            "{en}"
        );
        assert!(en.contains("saved setting stays in effect"), "{en}");
        // Unsaved invalid / unsaved clear / saved-empty.
        let (en, _, _is_error) = proxy_link_state_text(saved, "https://nope", true, None, "");
        assert!(en.contains("not saved"), "{en}");
        let (en, _, _is_error) = proxy_link_state_text(saved, "", true, None, "");
        assert!(en.contains("clear the upstream"), "{en}");
        assert_eq!(
            proxy_link_state_text("", "", false, None, ""),
            (String::new(), String::new(), false)
        );
        // Persisted-invalid wins over everything and says
        // live changes are not applied.
        let (en, _, is_error) =
            proxy_link_state_text("junk", "junk", false, Some("proxy link is invalid: x"), "");
        assert!(en.contains("not applied until it is fixed"), "{en}");
        assert!(is_error, "persisted-invalid line is an error");
        // Field-edit detection: refresh clobbers only when
        // the field still holds what we applied (or the
        // persisted value); a divergent edit is preserved.
        assert!(!proxy_field_unsaved(None, "", ""));
        assert!(!proxy_field_unsaved(Some(saved), saved, saved));
        assert!(!proxy_field_unsaved(Some("old"), saved, saved));
        assert!(proxy_field_unsaved(Some(saved), edited, saved));
        assert!(proxy_field_unsaved(Some(saved), "", saved));
    }

    #[cfg(unix)]
    #[test]
    fn remove_peer_clears_route_and_exit_selection() {
        let (alice, _app_side, _rx) = socketpair_loop("alice-remove");
        alice.set_exit_config(MeshVpnExitConfig {
            volunteer_exit: false,
            use_exit_node: true,
            exit_peer_id: String::new(),
            proxy_link: None,
            proxy_sni_override: String::new(),
        });
        alice
            .add_peer(
                "bob",
                &[7u8; 32],
                VpnPeerPolicy {
                    may_be_our_exit: true,
                    may_use_our_exit: false,
                },
            )
            .unwrap();
        let stats = alice.stats();
        assert!(stats.exit_selected);
        assert_eq!(stats.exit_peer_id.as_deref(), Some("bob"));
        alice.remove_peer("bob");
        assert_eq!(alice.peer_ids(), Vec::<String>::new());
        let stats = alice.stats();
        assert!(!stats.exit_selected, "exit selection cleared with route");
        assert_eq!(stats.exit_peer_id, None);
        // Removing an unknown peer is a no-op, not a panic.
        alice.remove_peer("bob");
        alice.stop();
    }

    #[test]
    fn sni_override_validates_dns_and_wins_over_link_sni() {
        // Empty = no override; valid names normalise like
        // the link parser (trim, root dot, lowercase).
        assert_eq!(validate_sni_override("").unwrap(), "");
        assert_eq!(validate_sni_override("  ").unwrap(), "");
        assert_eq!(
            validate_sni_override(" CDN.Example.COM. ").unwrap(),
            "cdn.example.com"
        );
        assert_eq!(validate_sni_override("proxy").unwrap(), "proxy");
        assert_eq!(
            validate_sni_override("xn--bcher-kva.example").unwrap(),
            "xn--bcher-kva.example"
        );
        // Not DNS hostnames: scheme, port, path, spaces,
        // wildcard, underscore, empty/hyphen-edge labels,
        // malformed IPv4, non-ASCII, oversized label.
        for bad in [
            "https://cdn.example",
            "cdn.example:443",
            "cdn.example/path",
            "cdn example.com",
            "*.example.com",
            "cdn_example.com",
            "-cdn.example",
            "cdn-.example",
            "cdn..example",
            "999.1.1.1",
            "বাংলা.example",
        ] {
            assert!(validate_sni_override(bad).is_err(), "{bad}");
        }
        assert!(validate_sni_override(&format!("{}.example", "a".repeat(64))).is_err());
        // Override replaces the link SNI in the effective
        // link the exit forwarder receives; empty keeps it.
        let link = ProxyLink::parse("trojan://pw@proxy.example:443?sni=link.example").unwrap();
        let (effective, applied) = apply_sni_override(Some(link.clone()), "CDN.example").unwrap();
        assert_eq!(applied, "cdn.example");
        assert_eq!(effective.unwrap().sni, "cdn.example");
        let (effective, applied) = apply_sni_override(Some(link), "").unwrap();
        assert_eq!(applied, "");
        assert_eq!(effective.unwrap().sni, "link.example");
        // Valid override with no link: nothing to apply to,
        // but the value is kept for the UI to explain.
        let (effective, applied) = apply_sni_override(None, "cdn.example").unwrap();
        assert!(effective.is_none());
        assert_eq!(applied, "cdn.example");
        // Invalid persisted override errors even with no
        // link, never silently dormant.
        assert!(apply_sni_override(None, "not a host").is_err());
    }

    #[test]
    fn sni_field_preserves_typing_and_reports_states() {
        // Refresh may apply/normalise only saved state.
        assert!(!sni_field_unsaved(None, "", ""));
        assert!(!sni_field_unsaved(
            Some("cdn.example"),
            "cdn.example",
            "cdn.example"
        ));
        // Typed value that normalises to the persisted one
        // is saved state (refresh normalises it in place).
        assert!(!sni_field_unsaved(
            Some("old.example"),
            "CDN.example.",
            "cdn.example"
        ));
        // Divergent typing is preserved, including a
        // half-typed invalid value and an unsaved clear.
        assert!(sni_field_unsaved(
            Some("cdn.example"),
            "other.example",
            "cdn.example"
        ));
        assert!(sni_field_unsaved(Some("cdn.example"), "", "cdn.example"));
        assert!(sni_field_unsaved(Some(""), "not a host", ""));
        // State line: unsaved valid/invalid/clear, saved
        // invalid, saved valid = silent.
        let (en, bn, is_error) = mesh_sni_state_text("", "cdn.example", true);
        assert!(
            en.contains("Unsaved change") && en.contains("cdn.example"),
            "{en}"
        );
        assert!(bn.contains("সংরক্ষণ হয়নি"), "{bn}");
        assert!(!is_error, "unsaved-valid SNI line is info");
        let (en, _, is_error) = mesh_sni_state_text("cdn.example", "not a host", true);
        assert!(en.contains("SNI not saved"), "{en}");
        assert!(is_error, "unsaved-invalid SNI line is an error");
        let (en, _, _is_error) = mesh_sni_state_text("cdn.example", "", true);
        assert!(en.contains("clear the override"), "{en}");
        let (en, _, _is_error) = mesh_sni_state_text("not a host", "not a host", false);
        assert!(en.contains("Saved SNI override is invalid"), "{en}");
        assert_eq!(
            mesh_sni_state_text("cdn.example", "cdn.example", false),
            (String::new(), String::new(), false)
        );
        // Proxy summary names the effective (override) SNI.
        let saved = "trojan://pw@proxy.example:443?sni=link.example";
        let (en, _, _is_error) = proxy_link_state_text(saved, saved, false, None, "cdn.example");
        assert!(en.contains("SNI cdn.example"), "{en}");
        assert!(!en.contains("link.example"), "{en}");
    }

    #[test]
    fn state_codes_and_exit_status_are_honest() {
        assert_eq!(MeshVpnPhase::Off.state_code(), "off");
        assert_eq!(MeshVpnPhase::AwaitingConsent.state_code(), "starting");
        assert_eq!(MeshVpnPhase::Starting.state_code(), "starting");
        assert_eq!(
            MeshVpnPhase::Running {
                peers: 1,
                own_vip: virtual_ip_for_peer("me"),
            }
            .state_code(),
            "on"
        );
        // Stopping may still route: never "off" early.
        assert_eq!(MeshVpnPhase::Stopping.state_code(), "on");
        assert_eq!(
            MeshVpnPhase::Failed("x".into(), "x".into()).state_code(),
            "error"
        );
        // Not running: settings stated, no traffic claimed;
        // override without a link is called out as inert.
        let config = MeshVpnExitConfig {
            volunteer_exit: true,
            use_exit_node: true,
            proxy_sni_override: "cdn.example".to_string(),
            ..MeshVpnExitConfig::default()
        };
        let (en, bn) = exit_status_text(Some(&config), None, None, None);
        assert!(en.contains("Exit use is on"), "{en}");
        assert!(en.contains("offers itself as exit"), "{en}");
        assert!(
            en.contains("has no effect without an upstream proxy link"),
            "{en}"
        );
        assert!(bn.contains("এক্সিট ব্যবহার চালু"), "{bn}");
        // With a link, the effective SNI and its source show.
        let link = ProxyLink::parse("trojan://pw@proxy.example:443?sni=link.example").unwrap();
        let (link, applied) = apply_sni_override(Some(link), "cdn.example").unwrap();
        let config = MeshVpnExitConfig {
            proxy_link: link,
            proxy_sni_override: applied,
            ..config
        };
        let (en, _) = exit_status_text(Some(&config), None, None, None);
        assert!(
            en.contains("Trojan via proxy.example:443, SNI cdn.example"),
            "{en}"
        );
        assert!(en.contains("explicit SNI override"), "{en}");
        assert!(!en.contains("pw@"), "{en}");
        // Settings error wins over any fabricated status.
        let (en, _) = exit_status_text(None, None, None, Some("SNI override is invalid: x"));
        assert!(en.contains("Exit settings problem"), "{en}");
    }

    #[test]
    fn active_phases_show_stop_so_start_is_cancellable() {
        assert!(!MeshVpnPhase::Off.is_active());
        assert!(MeshVpnPhase::AwaitingConsent.is_active());
        assert!(MeshVpnPhase::Starting.is_active());
        assert!(MeshVpnPhase::Stopping.is_active());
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
