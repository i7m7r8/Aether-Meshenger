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
//! The fd is duplicated on start; stopping closes our copy,
//! which unblocks the read thread. The service keeps owning
//! its `ParcelFileDescriptor`.

use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use aether_media::vpn::{MeshVpn, VPN_MTU, VpnOutbound, VpnPeerPolicy, VpnStats};

/// One sealed datagram to send to a peer over P2P transport.
pub type VpnOutboundDatagram = (String, Vec<u8>);

/// Wire frame for VPN datagrams over the P2P envelope
/// channel: JSON with the datagram hex-encoded (datagrams are
/// at most `VPN_MTU + header + tag`, so hex overhead is
/// bounded and the frame stays disjoint from other kinds).
pub const VPN_FRAME_KIND: &str = "mesh-vpn";

/// Encode one datagram as an envelope payload.
#[must_use]
pub fn encode_vpn_frame(datagram: &[u8]) -> Vec<u8> {
    let hex: String = datagram.iter().map(|b| format!("{b:02x}")).collect();
    serde_json::json!({ "kind": VPN_FRAME_KIND, "datagram": hex })
        .to_string()
        .into_bytes()
}

/// Decode an envelope payload; `None` when it is not a VPN
/// frame or the hex is malformed/oversized.
#[must_use]
pub fn decode_vpn_frame(bytes: &[u8]) -> Option<Vec<u8>> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    if value.get("kind")?.as_str()? != VPN_FRAME_KIND {
        return None;
    }
    let hex = value.get("datagram")?.as_str()?;
    if hex.len() % 2 != 0 || hex.len() / 2 > VPN_MTU + 64 {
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
    /// TUN read/write errors.
    pub io_errors: u64,
}

struct Inner {
    core: MeshVpn,
    stats: VpnLoopStats,
}

/// Running TUN loop. Dropping or [`MeshVpnLoop::stop`]
/// closes our fd copy and joins the read thread.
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
    /// over P2P transport.
    ///
    /// # Errors
    ///
    /// Reason text when the identity is invalid or the fd
    /// cannot be duplicated.
    #[cfg(unix)]
    pub fn start(
        own_id: &str,
        tun_fd: std::os::unix::io::RawFd,
        outbound: std::sync::mpsc::Sender<VpnOutboundDatagram>,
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

    /// Stop the loop: close our TUN fd copy (unblocks the
    /// read thread) and join it.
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
        let Ok(mut guard) = self.tun_write.lock() else {
            return false;
        };
        let Some(file) = guard.as_mut() else {
            return false;
        };
        match file.write_all(packet) {
            Ok(()) => {
                if let Ok(mut inner) = self.inner.lock() {
                    inner.stats.tun_written = inner.stats.tun_written.saturating_add(1);
                }
                true
            }
            Err(_) => {
                if let Ok(mut inner) = self.inner.lock() {
                    inner.stats.io_errors = inner.stats.io_errors.saturating_add(1);
                }
                false
            }
        }
    }
}

impl Drop for MeshVpnLoop {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(unix)]
fn read_loop(
    mut tun: std::fs::File,
    inner: &Arc<Mutex<Inner>>,
    stop: &Arc<AtomicBool>,
    tun_write: &Arc<Mutex<Option<std::fs::File>>>,
    outbound: &std::sync::mpsc::Sender<VpnOutboundDatagram>,
) {
    let mut buf = vec![0u8; VPN_MTU + 64];
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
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
                        if outbound.send((peer_id, datagram)).is_err() {
                            return;
                        }
                    }
                    Ok(VpnOutbound::Local) => {
                        if let Ok(mut guard) = tun_write.lock() {
                            if let Some(file) = guard.as_mut() {
                                let _ = file.write_all(packet);
                            }
                        }
                    }
                    Err(_drop) => {
                        // Counted in core stats; never leaked.
                    }
                }
            }
            Err(_) => {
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
        let total = 20 + payload.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        packet[20..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn vpn_frame_round_trips_and_rejects_others() {
        let datagram = vec![0xde, 0xad, 0xbe, 0xef];
        assert_eq!(
            decode_vpn_frame(&encode_vpn_frame(&datagram)),
            Some(datagram)
        );
        assert_eq!(decode_vpn_frame(b"{\"kind\":\"typing\"}"), None);
        assert_eq!(decode_vpn_frame(b"not json"), None);
    }

    #[cfg(unix)]
    #[test]
    fn tun_loop_seals_outbound_and_opens_inbound() {
        use std::os::unix::io::AsRawFd;
        // A socketpair stands in for the TUN fd: packets we
        // write to one end are read by the loop on the other.
        let (tun_side, app_side) = std::os::unix::net::UnixStream::pair().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<VpnOutboundDatagram>();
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
