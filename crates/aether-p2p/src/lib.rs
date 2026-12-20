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
//! - **Discovery is local first.** `Discovery` is a trait: the v1
//!   implementation is manual peer exchange + a local known-peer cache,
//!   plus mDNS discovery on the LAN via `MdnsDiscovery`.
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

pub mod dht;
pub mod discovery;
pub mod endpoints;
pub mod fragment;
pub mod identity;
pub mod node;
pub mod protocol;
pub mod relay;
pub mod relay_router;
pub mod rendezvous;
pub mod search;
mod strict_verify;
pub mod stun;
pub mod transport;

pub use dht::{
    BootstrapNodeHealth, DEFAULT_DHT_LOOKUP_TIMEOUT, DHT_BOOTSTRAP_NODES, DHT_BOOTSTRAP_WINDOW,
    DHT_RECORD_TTL_SECS, DhtDiagnostics, DhtDiscovery, DhtLookup, DhtStatus, bootstrap_health,
    endpoint_data_for, probe_bootstrap_health, rotated_bootstrap_nodes,
};
pub use discovery::{
    Discovery, KnownPeerCache, MDNS_SERVICE_TYPE, MdnsDiscovery, MdnsEvent, MdnsStatus, PeerInfo,
    advertise_port,
};
pub use identity::{
    PeerId, fingerprint_of, safety_number_for, safety_number_for_invite,
    safety_number_from_fingerprints, safety_number_from_public_identity,
};
pub use iroh::{EndpointAddr, EndpointId};
pub use node::{Node, NodeMode};
pub use protocol::{
    ALPN, AetherProtocol, CONNECTION_IDLE_TIMEOUT, HANDSHAKE_FRAME_MAGIC, HandshakeFrame,
    IncomingFrame, MAX_INBOUND_CONNECTIONS, MAX_INBOUND_CONNECTIONS_PER_PEER, MAX_INBOUND_STREAMS,
    MAX_OBSERVED_PEERS, MAX_STREAMS_PER_CONNECTION,
};
pub use relay::{
    FallbackPlanner, MAX_RELAY_DATAGRAM_BYTES, MAX_RELAY_PLAINTEXT_BYTES, NatKind,
    RELAY_PROTOCOL_VERSION, RelayAction, RelayAudience, RelayCandidate, RelayCapability,
    RelayCloseReason, RelayConsent, RelayControl, RelayDropReason, RelayError, RelayFeatures,
    RelayForward, RelayFrame, RelayPayloadKind, RelayPeerSession, RelayPolicy, RelayRejectReason,
    RelayRole, RelayService, RelaySessionId, RelaySessionKeys, RelayStats, RouteAttempt, RouteKind,
    RoutePlanInput, SealedDatagram, capability_from_user_data, combine_user_data,
    rank_relay_candidates, split_user_data,
};
pub use rendezvous::{
    DhtRecord, MAX_RECORD_SALT_BYTES, MAX_RECORD_VALUE_BYTES, MAX_RENDEZVOUS_PEERS, RecordLookup,
    RecordReceipt, RendezvousDht, RendezvousLookup, filter_candidates,
};
pub use search::{
    EndpointIdResolver, EndpointSearchResult, parse_endpoint_id, search_by_endpoint_id,
    search_by_endpoint_id_text, search_by_endpoint_id_with_timeout, search_with_resolver,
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

/// Result type for this crate.
pub type Result<T> = std::result::Result<T, P2pError>;

/// Maximum frame payload: 64 MiB. A memory-safety bound only
/// (frames are read incrementally, never pre-allocated from
/// the claimed length): large text/media envelopes pass
/// whole, and anything bigger travels fragmented
/// (`fragment::MAX_MESSAGE_BYTES`, ~2 GiB) or chunked by the
/// caller.
pub const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
