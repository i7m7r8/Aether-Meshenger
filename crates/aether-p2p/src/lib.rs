//! Peer-to-peer transport for aether, built on iroh (QUIC).
//!
//! Principles (v1):
//! - **No message server.** There is no account, no message store and
//!   no call server. Peers dial each other by endpoint id
//!   (a public key) and exchange end-to-end encrypted streams.
//! - **Direct first.** The default mode is `presets::Minimal`: no relay,
//!   no DNS/Pkarr lookup, no n0 servers. Dialing works on a LAN
//!   and anywhere a direct address is known (invite link / QR code
//!   carrying an `EndpointAddr`).
//! - **Relay is opt-in and user-run.** `Node::bind_with_n0` enables
//!   iroh's public relay + lookup *only* for NAT traversal; the relay
//!   forwards encrypted QUIC packets and cannot read messages. A
//!   self-hosted relay can be used instead — see `Node::bind_with_relay`,
//!   which builds a custom `RelayMap` from the user's relay URL.
//! - **Discovery is online only.** `Discovery` is a trait: manual
//!   peer exchange + a local known-peer cache + public-DHT lookup.
//!   There is no LAN/`mDNS` discovery.
//! - **Worldwide discovery is DHT, not a server.** `NodeMode::WithDht`
//!   (see `dht`) publishes our direct addresses as a signed pkarr
//!   record to the `BitTorrent` mainline DHT and resolves peers by
//!   endpoint id from it — no relay, no n0 servers, no central
//!   directory. The only well-known hosts are the nine public DHT
//!   bootstrap routers (`dht::DHT_BOOTSTRAP_NODES`, joined through
//!   a rotating health-ordered window), ordinary DHT peers used
//!   solely to join the network. DHT discovery is
//!   opt-in; the default `Local` mode publishes nothing anywhere.
//! - **Peer relay for hard CGNAT.** `relay` lets a consenting
//!   peer (opt-in, capped, revocable — never a server) forward
//!   sealed datagrams between two peers that direct dial and
//!   hole-punching cannot connect. Volunteers advertise a
//!   capability segment in their signed DHT record; the relay
//!   forwards ciphertext it cannot read. Fallback order is
//!   direct, then hole-punch, then relay.
//! - **Identity = public key.** `PeerId` is the iroh endpoint id hex.
//!   Safety numbers come from `aether-crypto`.

pub mod connection_manager;
pub mod connectivity_checks;
pub mod dht;
pub mod dht6;
pub mod dht_value_policy;
pub mod discovery;
pub mod endpoints;
pub mod fragment;
pub mod identity;
pub mod node;
pub mod port_mapping;
// slice1: hidden-presence publish gate (listen-only mode).
/// BEP 44 record-store seam + fake store (simulation gate).
pub mod dht_store;
pub mod presence_gate;
pub mod protocol;
pub mod relay;
pub mod relay_discovery;
pub mod relay_router;
pub mod rendezvous;
pub mod search;
mod strict_verify;
pub mod stun;
pub mod swarm_maintainer;
pub mod swarm_topology;
pub mod transport;

// slice2: canonical purpose enum, trust cache/gate types,
// socket-presence fusion.
pub use connection_manager::{
    ChannelPurpose, ConnectionManager, DialDecision, FusedPresence, HeartbeatPresence,
    InboundAdmission, InboundTrustCache, PeerLinkState, PeerTrust, SOCKET_PRESENCE_HINT_MILLIS,
    channel_allowed, fuse_presence,
};
pub use connectivity_checks::{
    Candidate, CandidateCounts, CandidateKind, CandidatePair, CheckSession, FallbackPlan,
    FallbackStage, LiveRouteKind, PairState, Role, SimultaneousWindow, check_delay, form_pairs,
    pair_priority, role_for, simultaneous_window,
}; // slice8
pub use dht::{
    BootstrapNodeHealth, DEFAULT_DHT_LOOKUP_TIMEOUT, DHT_BOOTSTRAP_NODES, DHT_BOOTSTRAP_WINDOW,
    DHT_CACHE_MAX_TTL_SECS, DHT_RECORD_TTL_SECS, DHT_REQUEST_TIMEOUT, DHT_SOCKET_PORT,
    DhtDiagnostics, DhtDiscovery, DhtLookup, DhtStatus, RENDEZVOUS_SOCKET_PORT, bootstrap_health,
    endpoint_data_for, probe_bootstrap_health, rotated_bootstrap_nodes,
};
pub use dht_value_policy::{
    DHT_VALUE_POLICIES, DhtValueClass, DhtValuePolicy, PresenceRefcount, RefreshLedger,
    ValueFreshness, ValuePriority, ValueSetChanges, ValueSetTracker, freshness, wake_burst_allowed,
};
// slice1: hidden-presence gate exports.
pub use dht_store::{DhtRecordStore, DhtStoreFuture, FakeDhtStats, FakeDhtStore, SharedDhtStore};
pub use dht6::{
    DHT6_SOCKET_PORT, Dht6Client, Dht6FindNode, Dht6Lookup, Dht6Node, KrpcResponse, MAX_DHT6_PEERS,
    encode_compact_nodes, encode_compact_peer, filter_candidates6, is_dialable_peer6,
    is_global_ipv6, krpc_is_error_reply, parse_compact_nodes, parse_compact_peer,
    parse_krpc_response,
};
pub use discovery::{Discovery, KnownPeerCache, PeerInfo};
pub use identity::{
    PeerId, fingerprint_of, safety_number_for, safety_number_for_invite,
    safety_number_from_fingerprints, safety_number_from_public_identity,
};
pub use iroh::{EndpointAddr, EndpointId};
pub use node::{DialIntent, DialStageRecord, Node, NodeMode, USER_INTENT_WINDOW}; // slice2
pub use port_mapping::{
    ExternalClass, IgdControl, ManagedMapping, MappingProtocol, MappingSlots, PortMapping,
    auxiliary_mapping_ports, classify_external, default_gateway_ipv4, lan_client_for, map_port,
    map_port_managed, map_ports_managed, parse_default_gateway,
}; // slice8
pub use presence_gate::{PublishGate, PublishKind, hidden_publish_allowed};
pub use protocol::{
    ALPN, AetherProtocol, CONNECTION_IDLE_TIMEOUT, HANDSHAKE_FRAME_MAGIC, HandshakeFrame,
    InboundTrustGate, IncomingFrame, MAX_INBOUND_CONNECTIONS, MAX_INBOUND_CONNECTIONS_PER_PEER,
    MAX_INBOUND_STREAMS, MAX_OBSERVED_PEERS, MAX_STREAMS_PER_CONNECTION,
    MAX_UNKNOWN_BUFFERED_BYTES, MAX_UNKNOWN_FRAME_BYTES, MAX_UNKNOWN_STREAMS_PER_CONNECTION,
    PeerConnectionDirection, PeerConnectionEvent, SIGNALLING_RESERVED_STREAMS_GLOBAL,
    SIGNALLING_RESERVED_STREAMS_PER_CONNECTION, STREAM_PURPOSE_HEADER_BYTES, STREAM_PURPOSE_MAGIC,
    parse_purpose_header, purpose_header, write_purpose_header,
}; // slice2
pub use relay::{
    FallbackPlanner, MAX_RELAY_DATAGRAM_BYTES, MAX_RELAY_PLAINTEXT_BYTES, NatKind,
    RELAY_PROTOCOL_VERSION, RelayAction, RelayAudience, RelayCandidate, RelayCapability,
    RelayCloseReason, RelayConsent, RelayControl, RelayDropReason, RelayError, RelayFeatures,
    RelayForward, RelayFrame, RelayPayloadKind, RelayPeerSession, RelayPolicy, RelayRejectReason,
    RelayRole, RelayService, RelaySessionId, RelaySessionKeys, RelayStats, RouteAttempt, RouteKind,
    RoutePlanInput, SealedDatagram, capability_from_user_data, combine_user_data,
    rank_relay_candidates, split_user_data,
};
pub use relay_discovery::{
    RELAY_DISCOVERY_PORT, RELAY_SWARM_EPOCH_MILLIS, RelayAdvert, RelayDiscoveryResponder,
    announce_volunteer, discover_volunteers, probe_volunteers, probe_volunteers_dual,
    relay_swarm_infohash, relay_swarm_infohashes,
};
pub use rendezvous::{
    DhtRecord, DhtRoutingNode, DhtRoutingSnapshot, ImmutableLookup, MAX_CACHED_BOOTSTRAP_NODES,
    MAX_CACHED_BOOTSTRAP_PER_SUBNET, MAX_RECORD_SALT_BYTES, MAX_RECORD_VALUE_BYTES,
    MAX_RENDEZVOUS_PEERS, RecordLookup, RecordReceipt, RendezvousDht, RendezvousLookup,
    diversify_candidates, filter_candidates, immutable_target, sanitize_cached_bootstrap,
};
pub use search::{
    EndpointIdResolver, EndpointSearchResult, parse_endpoint_id, search_by_endpoint_id,
    search_by_endpoint_id_text, search_by_endpoint_id_with_timeout, search_with_resolver,
};
pub use swarm_maintainer::{
    BUCKET_CONNECTED_TARGET, DIAL_BACKOFF_BASE_MILLIS, DIAL_BACKOFF_MAX_MILLIS,
    KNOWN_MEMBER_TTL_MILLIS, MAX_GOSSIP_ANSWER, MAX_KNOWN_MEMBERS, MaintainPlan, SwarmError,
    SwarmGossip, SwarmMaintainer, bucket_index,
};
pub use swarm_topology::{
    DEFAULT_SWARM_DEGREE, MAX_FORWARD_HOPS, MAX_SWARM_DEGREE, MemberId, NextHop, RepairPlan,
    bootstrap_set, closest_members, desired_neighbours, estimated_max_hops, next_hop, repair_plan,
    xor_distance,
};
pub use transport::QuicDiagnostics;

/// Errors returned by this crate.
#[derive(Debug, thiserror::Error)]
pub enum P2pError {
    /// The peer address was malformed or missing.
    #[error("invalid peer address: {0}")]
    InvalidAddress(String),
    /// The transport (iroh / QUIC) reported an error.
    #[error("transport error: {0}")]
    Transport(String),
    /// A frame was too large or malformed.
    #[error("frame error: {0}")]
    Frame(String),
    /// The requested operation is not supported in this configuration.
    #[error("unsupported operation: {0}")]
    UnsupportedOperation(String),
}

/// Result type for this crate. The error type defaults to
/// [`P2pError`], so `Result<T>` is the crate result while
/// `Result<T, E>` names an explicit error type (for callers
/// that import this alias and thereby shadow the prelude
/// `Result`).
pub type Result<T, E = P2pError> = std::result::Result<T, E>;

/// Maximum frame payload: 64 `MiB`. A memory-safety bound only
/// (frames are read incrementally, never pre-allocated from
/// the claimed length): large text/media envelopes pass
/// whole, and anything bigger travels fragmented
/// (`fragment::MAX_MESSAGE_BYTES`, ~2 `GiB`) or chunked by the
/// caller.
pub const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
