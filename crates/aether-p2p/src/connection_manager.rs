//! Per-peer connection manager state: generation fencing,
//! channel-purpose authorisation and reconnect backoff.
//!
//! Clean-room mechanism study of Jami's daemon (behaviour
//! only, no GPL code): one connection manager per account
//! owns every device connection; inbound ICE is authorised
//! before any channel exists, each named channel is then
//! authorised by scheme before payload flows, and a
//! connectivity change invalidates the old sockets so stale
//! completions cannot resurrect them. Aether's transport is
//! QUIC (native stream mux, one ALPN), so the equivalent
//! layer is this pure state machine: the node records dial
//! outcomes here, bumps the generation on network change,
//! and asks it whether a completion is still current,
//! whether a channel purpose may open, and when a failed
//! peer may be redialled. No socket or timer lives inside;
//! callers pass monotonic milliseconds.

use std::collections::HashMap;

/// First redial delay after a failed dial.
pub const RECONNECT_BASE_MILLIS: u64 = 1_000;
/// Redial delay ceiling: a dead peer is retried at most
/// this often by background reconnect, never abandoned.
pub const RECONNECT_MAX_MILLIS: u64 = 120_000;
/// Peers tracked at once (memory-safety bound only).
pub const MAX_TRACKED_PEERS: usize = 4_096;
/// Named channels open per peer at once.
pub const MAX_CHANNELS_PER_PEER: usize = 64;

/// What a stream/channel is for. Jami authorises by URI
/// scheme (`sip`, `git://`, `sync://`, ...); aether streams
/// carry one sealed frame each, so the purpose is the
/// authorisation unit the app checks before opening or
/// accepting work for a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChannelPurpose {
    /// Sealed message / contact / handshake frames.
    Messaging,
    /// Call signalling frames.
    CallSignalling,
    /// Bulk media / file chunks.
    BulkTransfer,
    /// Group / swarm synchronisation.
    SwarmSync,
    /// Own-device synchronisation.
    DeviceSync,
    /// Volunteer relay forwarding.
    Relay,
}

/// Trust the app has in a peer, as the connection manager
/// needs it. Mirrors the ICE-request gate: unknown peers
/// may not open anything except a first-contact messaging
/// channel; banned peers may open nothing at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerTrust {
    /// Never seen / not accepted yet.
    Unknown,
    /// Accepted contact.
    Accepted,
    /// Own linked device.
    OwnDevice,
    /// Blocked or banned: fail closed.
    Banned,
}

/// Whether a channel purpose may open for a trust level.
/// Decided before any payload, exactly like a channel
/// handler veto: refusal costs no stream.
#[must_use]
pub const fn channel_allowed(trust: PeerTrust, purpose: ChannelPurpose) -> bool {
    match trust {
        PeerTrust::Banned => false,
        PeerTrust::OwnDevice => true,
        PeerTrust::Accepted => !matches!(purpose, ChannelPurpose::DeviceSync),
        // First contact must be able to arrive; everything
        // else waits for acceptance.
        PeerTrust::Unknown => matches!(purpose, ChannelPurpose::Messaging),
    }
}

/// Lifecycle of one peer connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerLinkState {
    /// No connection, none being attempted.
    Idle,
    /// A dial is in flight in the current generation.
    Dialing,
    /// A live connection is pooled.
    Connected,
    /// Last dial failed; redial not before the deadline.
    Backoff,
}

#[derive(Clone, Debug)]
struct PeerLink {
    state: PeerLinkState,
    /// Generation the current dial/connection belongs to.
    generation: u64,
    consecutive_failures: u32,
    redial_not_before_millis: u64,
    channels: HashMap<ChannelPurpose, u32>,
}

/// The manager: one per node.
#[derive(Debug)]
pub struct ConnectionManager {
    generation: u64,
    peers: HashMap<[u8; 32], PeerLink>,
}

impl Default for ConnectionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            generation: 1,
            peers: HashMap::new(),
        }
    }

    /// Current network generation. Every dial and pooled
    /// connection is stamped with it; a network change
    /// bumps it and everything stamped older is stale.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Network changed: fence every in-flight dial and
    /// pooled connection. Returns the new generation.
    /// Backoff is cleared too — the failure was the old
    /// network's, and Jami redials immediately on
    /// connectivity change rather than serving the old
    /// penalty on a fresh path.
    pub fn on_network_change(&mut self) -> u64 {
        self.generation = self.generation.saturating_add(1);
        for link in self.peers.values_mut() {
            link.state = PeerLinkState::Idle;
            link.generation = self.generation;
            link.consecutive_failures = 0;
            link.redial_not_before_millis = 0;
            link.channels.clear();
        }
        self.generation
    }

    /// Whether a completion stamped `generation` is still
    /// current. A dial that started before a network
    /// change and finishes after it must not pool its
    /// connection: the path it punched no longer exists.
    #[must_use]
    pub const fn is_current(&self, generation: u64) -> bool {
        generation == self.generation
    }

    fn link_mut(&mut self, peer: [u8; 32]) -> Option<&mut PeerLink> {
        if !self.peers.contains_key(&peer) && self.peers.len() >= MAX_TRACKED_PEERS {
            // Evict an idle peer rather than refuse a live
            // one; refuse only when every slot is busy.
            let victim = self
                .peers
                .iter()
                .find(|(_, link)| link.state == PeerLinkState::Idle)
                .map(|(id, _)| *id)?;
            self.peers.remove(&victim);
        }
        Some(self.peers.entry(peer).or_insert_with(|| PeerLink {
            state: PeerLinkState::Idle,
            generation: self.generation,
            consecutive_failures: 0,
            redial_not_before_millis: 0,
            channels: HashMap::new(),
        }))
    }

    /// Ask to dial `peer` now. Coalescing rule (the
    /// connection-manager core): if a dial is already in
    /// flight or a connection is live, the caller joins
    /// that attempt instead of starting a second one.
    /// `force` (user-initiated send/call) ignores backoff
    /// but never duplicates a live/in-flight connection.
    pub fn begin_dial(&mut self, peer: [u8; 32], now_millis: u64, force: bool) -> DialDecision {
        let generation = self.generation;
        let Some(link) = self.link_mut(peer) else {
            return DialDecision::RefusedFull;
        };
        match link.state {
            PeerLinkState::Connected if link.generation == generation => {
                DialDecision::AlreadyConnected
            }
            PeerLinkState::Dialing if link.generation == generation => DialDecision::JoinInFlight,
            PeerLinkState::Backoff if !force && now_millis < link.redial_not_before_millis => {
                DialDecision::BackoffUntil(link.redial_not_before_millis)
            }
            _ => {
                link.state = PeerLinkState::Dialing;
                link.generation = generation;
                DialDecision::Dial { generation }
            }
        }
    }

    /// Record a dial success. Stale-generation successes
    /// are refused so the caller closes that connection
    /// instead of pooling a dead path.
    pub fn dial_succeeded(&mut self, peer: [u8; 32], generation: u64) -> bool {
        if !self.is_current(generation) {
            return false;
        }
        if let Some(link) = self.link_mut(peer) {
            link.state = PeerLinkState::Connected;
            link.generation = generation;
            link.consecutive_failures = 0;
            link.redial_not_before_millis = 0;
            true
        } else {
            false
        }
    }

    /// Record a dial failure and arm exponential backoff
    /// with deterministic per-peer jitter (peers do not
    /// retry in lockstep after a shared outage). Returns
    /// the redial deadline. Stale failures are ignored:
    /// they say nothing about the new network.
    pub fn dial_failed(&mut self, peer: [u8; 32], generation: u64, now_millis: u64) -> Option<u64> {
        if !self.is_current(generation) {
            return None;
        }
        let link = self.link_mut(peer)?;
        link.consecutive_failures = link.consecutive_failures.saturating_add(1);
        let shift = link.consecutive_failures.saturating_sub(1).min(7);
        let base = (RECONNECT_BASE_MILLIS << shift).min(RECONNECT_MAX_MILLIS);
        // Jitter up to +25% from the peer id: stable per
        // peer, spread across peers.
        let jitter = base / 4 * u64::from(peer[0]) / 255;
        let deadline = now_millis.saturating_add(base + jitter);
        link.state = PeerLinkState::Backoff;
        link.redial_not_before_millis = deadline;
        Some(deadline)
    }

    /// A pooled connection died. Only the current
    /// generation's death moves the state; a stale close
    /// event must not tear down its replacement.
    pub fn connection_closed(&mut self, peer: [u8; 32], generation: u64) {
        if !self.is_current(generation) {
            return;
        }
        if let Some(link) = self.peers.get_mut(&peer)
            && link.generation == generation
            && link.state == PeerLinkState::Connected
        {
            link.state = PeerLinkState::Idle;
            link.channels.clear();
        }
    }

    /// Open one named channel to a peer: trust gate first,
    /// then the per-peer channel bound. Returns false on
    /// refusal; nothing is allocated for a refused open.
    pub fn open_channel(
        &mut self,
        peer: [u8; 32],
        trust: PeerTrust,
        purpose: ChannelPurpose,
    ) -> bool {
        if !channel_allowed(trust, purpose) {
            return false;
        }
        let Some(link) = self.link_mut(peer) else {
            return false;
        };
        let total: u32 = link.channels.values().sum();
        if total as usize >= MAX_CHANNELS_PER_PEER {
            return false;
        }
        *link.channels.entry(purpose).or_insert(0) += 1;
        true
    }

    /// Close one named channel; closing more than opened
    /// is a no-op, never an underflow.
    pub fn close_channel(&mut self, peer: [u8; 32], purpose: ChannelPurpose) {
        if let Some(link) = self.peers.get_mut(&peer)
            && let Some(count) = link.channels.get_mut(&purpose)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                link.channels.remove(&purpose);
            }
        }
    }

    /// State of one peer link (diagnostics / retry chip).
    #[must_use]
    pub fn state(&self, peer: &[u8; 32]) -> PeerLinkState {
        self.peers
            .get(peer)
            .map_or(PeerLinkState::Idle, |link| link.state)
    }

    /// Peers whose backoff has expired and who are not
    /// connected: the background reconnect work list.
    #[must_use]
    pub fn due_for_redial(&self, now_millis: u64) -> Vec<[u8; 32]> {
        self.peers
            .iter()
            .filter(|(_, link)| {
                link.state == PeerLinkState::Backoff && now_millis >= link.redial_not_before_millis
            })
            .map(|(id, _)| *id)
            .collect()
    }
}

/// What a caller asking to dial should do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialDecision {
    /// Start the dial, stamped with this generation.
    Dial { generation: u64 },
    /// A dial is already in flight: join it.
    JoinInFlight,
    /// A live connection exists: use it.
    AlreadyConnected,
    /// Background redial too early; retry at the deadline.
    BackoffUntil(u64),
    /// Tracker full of busy peers (memory bound).
    RefusedFull,
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: [u8; 32] = [7; 32];

    #[test]
    fn dials_coalesce_and_stale_completions_are_fenced() {
        let mut mgr = ConnectionManager::new();
        let DialDecision::Dial { generation } = mgr.begin_dial(PEER, 0, false) else {
            panic!("first dial");
        };
        assert_eq!(mgr.begin_dial(PEER, 0, false), DialDecision::JoinInFlight);
        // Network change fences the in-flight dial.
        mgr.on_network_change();
        assert!(!mgr.dial_succeeded(PEER, generation));
        assert_eq!(mgr.dial_failed(PEER, generation, 10), None);
        // Fresh dial on the new generation succeeds at once
        // (backoff was cleared with the old network).
        let DialDecision::Dial { generation } = mgr.begin_dial(PEER, 10, false) else {
            panic!("redial after change");
        };
        assert!(mgr.dial_succeeded(PEER, generation));
        assert_eq!(
            mgr.begin_dial(PEER, 20, false),
            DialDecision::AlreadyConnected
        );
        // A stale close must not tear down the replacement.
        mgr.connection_closed(PEER, generation - 1);
        assert_eq!(mgr.state(&PEER), PeerLinkState::Connected);
        mgr.connection_closed(PEER, generation);
        assert_eq!(mgr.state(&PEER), PeerLinkState::Idle);
    }

    #[test]
    fn backoff_grows_caps_and_force_overrides() {
        let mut mgr = ConnectionManager::new();
        let mut now = 0;
        let mut last = 0;
        for _ in 0..12 {
            let DialDecision::Dial { generation } = mgr.begin_dial(PEER, now, true) else {
                panic!("forced dial");
            };
            let deadline = mgr.dial_failed(PEER, generation, now).expect("deadline");
            assert!(deadline > now);
            assert!(deadline - now <= RECONNECT_MAX_MILLIS + RECONNECT_MAX_MILLIS / 4);
            last = deadline - now;
            // Background redial before the deadline is held.
            assert_eq!(
                mgr.begin_dial(PEER, now, false),
                DialDecision::BackoffUntil(deadline)
            );
            assert!(mgr.due_for_redial(deadline).contains(&PEER));
            now = deadline;
        }
        assert!(last >= RECONNECT_MAX_MILLIS);
    }

    #[test]
    fn channel_gate_fails_closed() {
        assert!(channel_allowed(
            PeerTrust::Unknown,
            ChannelPurpose::Messaging
        ));
        assert!(!channel_allowed(
            PeerTrust::Unknown,
            ChannelPurpose::BulkTransfer
        ));
        assert!(!channel_allowed(
            PeerTrust::Banned,
            ChannelPurpose::Messaging
        ));
        assert!(channel_allowed(
            PeerTrust::Accepted,
            ChannelPurpose::CallSignalling
        ));
        assert!(!channel_allowed(
            PeerTrust::Accepted,
            ChannelPurpose::DeviceSync
        ));
        assert!(channel_allowed(
            PeerTrust::OwnDevice,
            ChannelPurpose::DeviceSync
        ));

        let mut mgr = ConnectionManager::new();
        assert!(!mgr.open_channel(PEER, PeerTrust::Banned, ChannelPurpose::Messaging));
        for _ in 0..MAX_CHANNELS_PER_PEER {
            assert!(mgr.open_channel(PEER, PeerTrust::Accepted, ChannelPurpose::Messaging));
        }
        assert!(!mgr.open_channel(PEER, PeerTrust::Accepted, ChannelPurpose::Messaging));
        mgr.close_channel(PEER, ChannelPurpose::Messaging);
        assert!(mgr.open_channel(PEER, PeerTrust::Accepted, ChannelPurpose::Messaging));
    }
}
