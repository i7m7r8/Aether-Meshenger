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
//!   TUN fd. Exit-forward packets (non-mesh destination) are
//!   dropped and counted — exit-node forwarding to the real
//!   network is not wired, and pretending otherwise would be
//!   a fake VPN. The core still enforces per-peer exit
//!   authorisation before a packet can even reach that drop.
//!
//! Peer session secrets are supplied by the caller (the
//! ratchet-bound secret shared with that peer). There is no
//! default or derived-from-public-data key: a peer without a
//! supplied secret simply has no route.
//!
//! The fd is duplicated on start; the service keeps owning
//! its `ParcelFileDescriptor`. The read thread `poll(2)`s
//! with a bounded timeout and re-checks the stop flag, so
//! stopping always joins promptly: closing a duplicated fd
//! does NOT interrupt a blocking `read(2)` already in flight
//! on another duplicate of the same TUN/socket, so a plain
//! blocking read would hang `stop`/`Drop` forever whenever
//! no packet arrives.

use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use aether_media::vpn::{MeshVpn, VPN_HEADER_LEN, VPN_MTU, VpnOutbound, VpnPeerPolicy, VpnStats};

/// One sealed datagram to send to a peer over P2P transport.
pub type VpnOutboundDatagram = (String, Vec<u8>);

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
    /// Exit-forward packets dropped (forwarding not wired).
    pub exit_dropped: u64,
    /// Sealed datagrams dropped because the bounded
    /// outbound queue was full (forwarder slower than the
    /// TUN; dropping beats unbounded memory growth).
    pub outbound_dropped: u64,
    /// TUN read/write errors (including would-block drops).
    pub io_errors: u64,
}

struct Inner {
    core: MeshVpn,
    stats: VpnLoopStats,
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
    ///
    /// # Errors
    ///
    /// Reason text when the identity is invalid or the fd
    /// cannot be duplicated / set non-blocking.
    #[cfg(unix)]
    pub fn start(
        own_id: &str,
        tun_fd: std::os::unix::io::RawFd,
        outbound: std::sync::mpsc::SyncSender<VpnOutboundDatagram>,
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
        set_nonblocking(&tun_read)
            .map_err(|e| format!("could not set the TUN fd non-blocking: {e}"))?;
        let tun_write_file = tun_read
            .try_clone()
            .map_err(|e| format!("could not clone the TUN fd: {e}"))?;
        let inner = Arc::new(Mutex::new(Inner {
            core,
            stats: VpnLoopStats::default(),
        }));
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

    /// Add a peer route with the ratchet-bound session secret
    /// shared with that peer. Returns its virtual IP.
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
        inner
            .core
            .add_peer(peer_id, session_secret, policy)
            .map_err(|e| e.to_string())
    }

    /// Remove a peer route (keys zeroized in the core).
    #[allow(dead_code)]
    pub fn remove_peer(&self, peer_id: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.core.remove_peer(peer_id);
        }
    }

    /// Deliver one inbound datagram from `peer_id`: open it
    /// in the core and write the inner packet to the TUN.
    /// Returns `true` when a packet reached the TUN.
    /// Forged/replayed/spoofed datagrams and exit-forward
    /// packets are dropped and counted, never written.
    pub fn deliver_inbound(&self, peer_id: &str, datagram: &[u8]) -> bool {
        let packet = {
            let Ok(mut inner) = self.inner.lock() else {
                return false;
            };
            match inner.core.receive(peer_id, datagram) {
                Ok(packet) => {
                    if MeshVpn::is_exit_forward(&packet) {
                        inner.stats.exit_dropped = inner.stats.exit_dropped.saturating_add(1);
                        return false;
                    }
                    packet
                }
                Err(_) => return false,
            }
        };
        self.write_tun(&packet)
    }

    /// Current counters (core + loop).
    #[must_use]
    #[allow(dead_code)]
    pub fn stats(&self) -> VpnLoopStats {
        self.inner.lock().map_or_else(
            |_| VpnLoopStats::default(),
            |inner| {
                let mut stats = inner.stats;
                stats.core = inner.core.stats();
                stats
            },
        )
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
                let outcome = {
                    let Ok(mut guard) = inner.lock() else {
                        return;
                    };
                    guard.stats.tun_read = guard.stats.tun_read.saturating_add(1);
                    guard.core.route_outbound(packet)
                };
                match outcome {
                    Ok(VpnOutbound::Sealed { peer_id, datagram }) => {
                        match outbound.try_send((peer_id, datagram)) {
                            Ok(()) => {}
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

#[cfg(test)]
mod tests {
    use super::*;
    use aether_media::vpn::virtual_ip_for_peer;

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
        let alice = MeshVpnLoop::start("alice", tun_side.as_raw_fd(), tx).unwrap();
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
}
