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
use std::sync::{Arc, RwLock};

/// First redial delay after a failed dial.
pub const RECONNECT_BASE_MILLIS: u64 = 1_000;
/// Redial delay ceiling: a dead peer is retried at most
/// this often by background reconnect, never abandoned.
pub const RECONNECT_MAX_MILLIS: u64 = 120_000;
/// Ceiling on backoff armed by a coordinated punch failure
/// (one punch epoch): punch probes must not max the ladder.
pub const PUNCH_BACKOFF_CAP_MILLIS: u64 = 10_000;
/// Peers tracked at once (memory-safety bound only).
pub const MAX_TRACKED_PEERS: usize = 4_096;
/// Named channels open per peer at once.
pub const MAX_CHANNELS_PER_PEER: usize = 64;

/// What a stream/channel is for. Jami authorises by URI
/// scheme (`sip`, `git://`, `sync://`, ...); aether streams
/// carry one sealed frame each, so the purpose is the
/// authorisation unit the app checks before opening or
/// accepting work for a peer.
/// Canonical purpose type for the whole workspace
/// (slice2: `aether-messaging::transfer_control` re-exports
/// this enum instead of defining a second one). Serialised
/// names are stable `snake_case`; the two legacy
/// transfer-control names (`file_transfer`, `call_data`)
/// still parse via serde aliases, but new serialisation
/// emits `bulk_transfer` / `call_signalling` — a documented
/// wire break for channel-negotiation frames read by older
/// builds, shipped together with the stream purpose header
/// and the `aether/2` ALPN bump (see `protocol`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelPurpose {
    /// Sealed message / contact / handshake frames.
    Messaging,
    /// Call signalling frames (legacy name `call_data`
    /// parses via alias).
    #[serde(alias = "call_data")]
    CallSignalling,
    /// Bulk media / file chunks (legacy name
    /// `file_transfer` parses via alias).
    #[serde(alias = "file_transfer")]
    BulkTransfer,
    /// Group / swarm synchronisation.
    SwarmSync,
    /// Own-device synchronisation.
    DeviceSync,
    /// Volunteer relay forwarding.
    Relay,
    /// Plugin-scoped channel (capability-gated separately
    /// by the messaging plugin grant book).
    Plugin,
}

impl ChannelPurpose {
    /// Every purpose, for cap tables and tests.
    pub const ALL: [Self; 7] = [
        Self::Messaging,
        Self::CallSignalling,
        Self::BulkTransfer,
        Self::SwarmSync,
        Self::DeviceSync,
        Self::Relay,
        Self::Plugin,
    ];

    /// Stream-header wire byte (see `protocol`). Stable:
    /// never renumber, only append.
    #[must_use]
    pub const fn to_wire_byte(self) -> u8 {
        match self {
            Self::Messaging => 1,
            Self::CallSignalling => 2,
            Self::BulkTransfer => 3,
            Self::SwarmSync => 4,
            Self::DeviceSync => 5,
            Self::Relay => 6,
            Self::Plugin => 7,
        }
    }

    /// Parse a stream-header wire byte. Unknown bytes are
    /// refused, never guessed as a known purpose.
    #[must_use]
    pub const fn from_wire_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Messaging),
            2 => Some(Self::CallSignalling),
            3 => Some(Self::BulkTransfer),
            4 => Some(Self::SwarmSync),
            5 => Some(Self::DeviceSync),
            6 => Some(Self::Relay),
            7 => Some(Self::Plugin),
            _ => None,
        }
    }

    /// Concurrent inbound streams of this purpose allowed
    /// on one connection. Call signalling additionally has
    /// reserved aggregate slots (see `protocol`), so a bulk
    /// flood can never starve a ringing call.
    #[must_use]
    pub const fn max_streams_per_connection(self) -> usize {
        match self {
            Self::Messaging => 64,
            Self::CallSignalling | Self::SwarmSync | Self::Relay => 32,
            Self::BulkTransfer => 128,
            Self::DeviceSync | Self::Plugin => 16,
        }
    }

    /// Concurrent inbound streams of this purpose allowed
    /// across all connections.
    #[must_use]
    pub const fn max_streams_global(self) -> usize {
        match self {
            Self::Messaging | Self::BulkTransfer => 4096,
            Self::CallSignalling | Self::SwarmSync | Self::Relay => 1024,
            Self::DeviceSync | Self::Plugin => 512,
        }
    }
}

/// Trust the app has in a peer, as the connection manager
/// needs it. Mirrors the ICE-request gate: unknown peers
/// may open only first-contact messaging and bounded
/// volunteer-relay channels; banned peers may open
/// nothing at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerTrust {
    /// Never seen / not accepted yet.
    Unknown,
    /// Contact request pending in either direction. The
    /// user (outgoing) or the surfaced request (incoming)
    /// already authorised first-contact messaging, so
    /// "only accepted contacts" must not close the punch /
    /// identity / accept path; every other non-relay purpose and the
    /// tight unknown budgets still apply until accept.
    Pending,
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
        // First contact must be able to arrive, and a
        // volunteer relay must be usable before acceptance
        // (relay peers are strangers by design); Relay is
        // bounded by its per-connection/global stream caps
        // and the tight unknown-tier budgets. Everything
        // else waits for acceptance.
        PeerTrust::Unknown | PeerTrust::Pending => {
            matches!(purpose, ChannelPurpose::Messaging | ChannelPurpose::Relay)
        }
    }
}

impl PeerTrust {
    /// Tight unknown-tier budgets (streams/bytes/frame
    /// size) apply until acceptance, pending included.
    #[must_use]
    pub const fn is_tight(self) -> bool {
        matches!(self, Self::Unknown | Self::Pending)
    }
}

/// What the inbound trust gate decides for one peer at
/// accept time (and again at first frame).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundAdmission {
    /// Admit under this trust level (budgets follow it).
    Allow(PeerTrust),
    /// Banned/blocked: close at accept, learn no route.
    RefuseBanned,
    /// "Only accepted contacts can connect" is on and this
    /// peer is not accepted: close at accept; their contact
    /// request must arrive via the DHT deposit/mailbox.
    RefuseOnlyAccepted,
}

/// App-supplied cached trust snapshot the protocol accept
/// path queries. The app rebuilds it from its contact book
/// / block list / own-device list / settings (cheap map
/// swap); accept never touches the store, so a flood of
/// inbound connections cannot turn into store reads. Peers
/// absent from the map are [`PeerTrust::Unknown`].
#[derive(Clone, Debug, Default)]
pub struct InboundTrustCache {
    inner: Arc<RwLock<InboundTrustState>>,
}

#[derive(Debug, Default)]
struct InboundTrustState {
    peers: HashMap<[u8; 32], PeerTrust>,
    only_accepted_contacts: bool,
}

impl InboundTrustCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the whole snapshot atomically: a refresh can
    /// never leave a half-updated map where a just-blocked
    /// peer still reads accepted.
    pub fn replace(&self, peers: HashMap<[u8; 32], PeerTrust>, only_accepted_contacts: bool) {
        if let Ok(mut state) = self.inner.write() {
            state.peers = peers;
            state.only_accepted_contacts = only_accepted_contacts;
        }
    }

    /// Flip only the setting (settings toggle path; the
    /// next full refresh re-derives the map anyway).
    pub fn set_only_accepted_contacts(&self, on: bool) {
        if let Ok(mut state) = self.inner.write() {
            state.only_accepted_contacts = on;
        }
    }

    #[must_use]
    pub fn only_accepted_contacts(&self) -> bool {
        self.inner
            .read()
            .is_ok_and(|state| state.only_accepted_contacts)
    }

    /// Cached trust for one peer (unknown when absent or
    /// when the lock is poisoned — fail to the tightest
    /// budget, never to accepted).
    #[must_use]
    pub fn trust_for(&self, peer: &[u8; 32]) -> PeerTrust {
        self.inner.read().map_or(PeerTrust::Unknown, |state| {
            state.peers.get(peer).copied().unwrap_or(PeerTrust::Unknown)
        })
    }

    /// Admission decision for one inbound connection.
    #[must_use]
    pub fn admission(&self, peer: &[u8; 32]) -> InboundAdmission {
        let Ok(state) = self.inner.read() else {
            return InboundAdmission::Allow(PeerTrust::Unknown);
        };
        let trust = state.peers.get(peer).copied().unwrap_or(PeerTrust::Unknown);
        match trust {
            PeerTrust::Banned => InboundAdmission::RefuseBanned,
            PeerTrust::Unknown if state.only_accepted_contacts => {
                InboundAdmission::RefuseOnlyAccepted
            }
            _ => InboundAdmission::Allow(trust),
        }
    }
}

/// Authenticated heartbeat presence, as the app maps it
/// from its presence tracker for fusion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeartbeatPresence {
    Online,
    Away,
    LastSeen(u64),
    Unknown,
}

/// Presence after fusing the socket hint under the
/// heartbeat. `Reachable` is deliberately weaker than
/// `Online`: a live/recent socket proves the device is
/// reachable now, not that the user is looking at the app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FusedPresence {
    Online,
    Away,
    Reachable,
    LastSeen(u64),
    Unknown,
}

/// How long a socket sighting stays a presence hint.
pub const SOCKET_PRESENCE_HINT_MILLIS: u64 = 90_000;

/// Fuse a socket-derived hint under heartbeat presence:
/// a fresh authenticated heartbeat always wins (online and
/// away are the peer's own statement); the socket only
/// fills the gap when the heartbeat is stale/absent and
/// the socket sighting is newer than the last heartbeat.
/// `eligible` is the privacy/trust gate (accepted contact,
/// presence sharing on): ineligible peers get no hint at
/// all, so a stranger's connection can never paint a dot.
#[must_use]
pub fn fuse_presence(
    heartbeat: HeartbeatPresence,
    socket_seen_millis: Option<u64>,
    now_millis: u64,
    eligible: bool,
) -> FusedPresence {
    if !eligible {
        return FusedPresence::Unknown;
    }
    match heartbeat {
        HeartbeatPresence::Online => FusedPresence::Online,
        HeartbeatPresence::Away => FusedPresence::Away,
        HeartbeatPresence::LastSeen(at) => {
            if socket_hint_fresh(socket_seen_millis, now_millis)
                && socket_seen_millis.is_some_and(|seen| seen > at)
            {
                FusedPresence::Reachable
            } else {
                FusedPresence::LastSeen(at)
            }
        }
        HeartbeatPresence::Unknown => {
            if socket_hint_fresh(socket_seen_millis, now_millis) {
                FusedPresence::Reachable
            } else {
                FusedPresence::Unknown
            }
        }
    }
}

fn socket_hint_fresh(seen: Option<u64>, now_millis: u64) -> bool {
    seen.is_some_and(|seen| seen <= now_millis && now_millis - seen <= SOCKET_PRESENCE_HINT_MILLIS)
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
        self.dial_failed_inner(peer, generation, now_millis, None)
    }

    /// Like [`Self::dial_failed`], but delay and ladder
    /// escalation are capped (punch probes); a longer
    /// pre-existing real deadline is never shortened.
    pub fn dial_failed_capped(
        &mut self,
        peer: [u8; 32],
        generation: u64,
        now_millis: u64,
        cap_millis: u64,
    ) -> Option<u64> {
        self.dial_failed_inner(peer, generation, now_millis, Some(cap_millis))
    }

    fn dial_failed_inner(
        &mut self,
        peer: [u8; 32],
        generation: u64,
        now_millis: u64,
        cap_millis: Option<u64>,
    ) -> Option<u64> {
        if !self.is_current(generation) {
            return None;
        }
        let link = self.link_mut(peer)?;
        let previous_deadline = link.redial_not_before_millis;
        link.consecutive_failures = match cap_millis {
            Some(cap) => {
                let mut ceiling = 1u32;
                while ceiling < 8 && (RECONNECT_BASE_MILLIS << ceiling) <= cap {
                    ceiling += 1;
                }
                link.consecutive_failures
                    .saturating_add(1)
                    .min(ceiling.max(link.consecutive_failures))
            }
            None => link.consecutive_failures.saturating_add(1),
        };
        let shift = link.consecutive_failures.saturating_sub(1).min(7);
        let base = (RECONNECT_BASE_MILLIS << shift)
            .min(RECONNECT_MAX_MILLIS)
            .min(cap_millis.unwrap_or(RECONNECT_MAX_MILLIS));
        let jitter = base / 4 * u64::from(peer[0]) / 255;
        let delay = (base + jitter).min(cap_millis.unwrap_or(u64::MAX));
        let deadline = now_millis.saturating_add(delay).max(previous_deadline);
        link.state = PeerLinkState::Backoff;
        link.redial_not_before_millis = deadline;
        Some(deadline)
    }

    /// A dial was abandoned before it could prove anything
    /// about the peer (dial-gate deferral, local refusal):
    /// back to idle with no backoff penalty. Without this a
    /// `Dialing` state would wedge the peer into
    /// `JoinInFlight` forever.
    pub fn dial_aborted(&mut self, peer: [u8; 32], generation: u64) {
        if !self.is_current(generation) {
            return;
        }
        if let Some(link) = self.peers.get_mut(&peer)
            && link.generation == generation
            && link.state == PeerLinkState::Dialing
        {
            link.state = PeerLinkState::Idle;
        }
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
        if usize::try_from(total).unwrap_or(usize::MAX) >= MAX_CHANNELS_PER_PEER {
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

    #[test]
    fn purpose_wire_bytes_and_legacy_serde_names() {
        for purpose in ChannelPurpose::ALL {
            assert_eq!(
                ChannelPurpose::from_wire_byte(purpose.to_wire_byte()),
                Some(purpose)
            );
        }
        assert_eq!(ChannelPurpose::from_wire_byte(0), None);
        assert_eq!(ChannelPurpose::from_wire_byte(255), None);
        // Legacy serde names are covered by the messaging
        // transfer-control tests (serde_json lives there).
        assert!(!channel_allowed(PeerTrust::Unknown, ChannelPurpose::Plugin));
        assert!(channel_allowed(PeerTrust::Accepted, ChannelPurpose::Plugin));
        assert!(channel_allowed(
            PeerTrust::OwnDevice,
            ChannelPurpose::Plugin
        ));
    }

    #[test]
    fn trust_cache_admission_banned_and_only_accepted() {
        let cache = InboundTrustCache::new();
        let accepted = [1u8; 32];
        let banned = [2u8; 32];
        let stranger = [3u8; 32];
        cache.replace(
            HashMap::from([(accepted, PeerTrust::Accepted), (banned, PeerTrust::Banned)]),
            false,
        );
        assert_eq!(
            cache.admission(&accepted),
            InboundAdmission::Allow(PeerTrust::Accepted)
        );
        assert_eq!(cache.admission(&banned), InboundAdmission::RefuseBanned);
        assert_eq!(
            cache.admission(&stranger),
            InboundAdmission::Allow(PeerTrust::Unknown)
        );
        cache.set_only_accepted_contacts(true);
        assert_eq!(
            cache.admission(&stranger),
            InboundAdmission::RefuseOnlyAccepted
        );
        // Banned stays banned (not relabelled) and accepted
        // still connects with the setting on.
        assert_eq!(cache.admission(&banned), InboundAdmission::RefuseBanned);
        assert_eq!(
            cache.admission(&accepted),
            InboundAdmission::Allow(PeerTrust::Accepted)
        );
    }

    #[test]
    fn punch_pending_trust_admitted_under_only_accepted_messaging_and_relay() {
        let cache = InboundTrustCache::new();
        let pending = [9u8; 32];
        cache.replace(HashMap::from([(pending, PeerTrust::Pending)]), true);
        assert_eq!(
            cache.admission(&pending),
            InboundAdmission::Allow(PeerTrust::Pending)
        );
        assert!(channel_allowed(
            PeerTrust::Pending,
            ChannelPurpose::Messaging
        ));
        assert!(!channel_allowed(
            PeerTrust::Pending,
            ChannelPurpose::CallSignalling
        ));
        // Relay is allowed pre-acceptance (bounded caps +
        // tight budgets); other purposes still wait.
        assert!(channel_allowed(PeerTrust::Pending, ChannelPurpose::Relay));
        assert!(channel_allowed(PeerTrust::Unknown, ChannelPurpose::Relay));
        assert!(!channel_allowed(
            PeerTrust::Unknown,
            ChannelPurpose::SwarmSync
        ));
    }

    #[test]
    fn presence_fusion_heartbeat_wins_socket_fills_gap() {
        let now = 1_000_000;
        // Fresh heartbeat wins over any socket hint.
        assert_eq!(
            fuse_presence(HeartbeatPresence::Away, Some(now), now, true),
            FusedPresence::Away
        );
        assert_eq!(
            fuse_presence(HeartbeatPresence::Online, None, now, true),
            FusedPresence::Online
        );
        // Stale heartbeat + fresh socket = reachable, not online.
        assert_eq!(
            fuse_presence(
                HeartbeatPresence::LastSeen(now - 600_000),
                Some(now - 1_000),
                now,
                true
            ),
            FusedPresence::Reachable
        );
        // Socket older than the last heartbeat proves nothing new.
        assert_eq!(
            fuse_presence(
                HeartbeatPresence::LastSeen(now - 1_000),
                Some(now - 2_000),
                now,
                true
            ),
            FusedPresence::LastSeen(now - 1_000)
        );
        // Expired hint and ineligible peer: no dot.
        assert_eq!(
            fuse_presence(
                HeartbeatPresence::Unknown,
                Some(now - SOCKET_PRESENCE_HINT_MILLIS - 1),
                now,
                true
            ),
            FusedPresence::Unknown
        );
        assert_eq!(
            fuse_presence(HeartbeatPresence::Online, Some(now), now, false),
            FusedPresence::Unknown
        );
    }

    #[test]
    fn dial_aborted_clears_dialing_without_backoff() {
        let mut mgr = ConnectionManager::new();
        let DialDecision::Dial { generation } = mgr.begin_dial(PEER, 0, false) else {
            panic!("first dial");
        };
        mgr.dial_aborted(PEER, generation);
        assert_eq!(mgr.state(&PEER), PeerLinkState::Idle);
        assert!(matches!(
            mgr.begin_dial(PEER, 0, false),
            DialDecision::Dial { .. }
        ));
    }
}
