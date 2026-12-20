//! Peer discovery: local-first, no central directory.
//!
//! v1 discovery is:
//! 1. **Manual exchange** — a peer shares an invite (an `EndpointAddr`
//!    encoded as text / QR code). The recipient pastes it and dials
//!    directly. This works on any network, with no server at all.
//! 2. **Known-peer cache** — peers you have talked to before are kept
//!    locally (in `aether-store`) with their last-known direct addresses.
//! 3. **mDNS on the LAN** — `MdnsDiscovery` advertises this node as a
//!    `_aether._tcp.local.` service and browses for other aether nodes
//!    on the same network, carrying the endpoint id in a TXT record
//!    and, when shared, the identity fingerprint in a second TXT
//!    record so a discovered peer gets a real safety number.
//!
//! DHT-style lookup via Pkarr/DNS is only used when the user opts into
//! a relay/lookup. `Discovery::find` returns only peers it actually
//! knows about; nothing here is faked.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aether_push::PushEndpoint;
use iroh::{EndpointAddr, EndpointId};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{info, warn};

/// mDNS service type advertised and browsed for aether nodes.
pub const MDNS_SERVICE_TYPE: &str = "_aether._tcp.local.";
/// TXT record key carrying the endpoint id hex.
const MDNS_TXT_ENDPOINT_ID: &str = "endpoint_id";
/// TXT record key carrying the identity fingerprint hex (v2 invites /
/// mDNS), when the advertiser shares it.
const MDNS_TXT_FINGERPRINT: &str = "identity_fingerprint";
/// Prefix marking a v2 invite (carries the identity fingerprint).
pub const INVITE_V2_PREFIX: &str = "aether2:";

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Whether `text` is a 64-hex-character identity fingerprint.
fn is_valid_fingerprint(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// List this device's non-loopback IPv4 addresses from the OS
/// interface table (`getifaddrs` on Unix/Android, the adapter list
/// on Windows — the same mechanism on every platform, Android
/// included). Returns an empty list when the table cannot be read
/// or no usable interface exists.
#[must_use]
pub fn local_ipv4_addrs() -> Vec<Ipv4Addr> {
    // Cached for 2s: this is called on every peer merge and
    // every dial ranking, and `getifaddrs` per mDNS event is
    // a battery/CPU amplifier on a hostile LAN. 2s of staleness
    // after a network switch only affects address ranking,
    // never correctness of the dial set.
    static CACHE: std::sync::Mutex<Option<(std::time::Instant, Vec<Ipv4Addr>)>> =
        std::sync::Mutex::new(None);
    if let Ok(cache) = CACHE.lock()
        && let Some((at, addrs)) = &*cache
        && at.elapsed() < Duration::from_secs(2)
    {
        return addrs.clone();
    }
    let addrs = local_ipv4_addrs_uncached();
    if let Ok(mut cache) = CACHE.lock() {
        *cache = Some((std::time::Instant::now(), addrs.clone()));
    }
    addrs
}

fn local_ipv4_addrs_uncached() -> Vec<Ipv4Addr> {
    match if_addrs::get_if_addrs() {
        Ok(interfaces) => interfaces
            .into_iter()
            .filter(|iface| !iface.is_loopback())
            .filter_map(|iface| match iface.addr {
                if_addrs::IfAddr::V4(v4) => Some(v4.ip),
                if_addrs::IfAddr::V6(_) => None,
            })
            .collect(),
        Err(e) => {
            warn!("could not list local interfaces: {e}");
            Vec::new()
        }
    }
}

/// Pick the address to advertise in the mDNS service record from a
/// list of local IPv4 addresses. Private LAN ranges win, in the
/// order 192.168/16, 10/8, 172.16/12; then any other non-loopback
/// address (a public address is still dialable from the LAN);
/// link-local 169.254/16 after that; loopback only when the list
/// has nothing else. Kept separate from [`local_ipv4_addrs`] so
/// the choice is unit-testable with a fake interface list.
#[must_use]
pub fn pick_advertise_addr(addrs: &[Ipv4Addr]) -> Ipv4Addr {
    fn score(addr: Ipv4Addr) -> u8 {
        let o = addr.octets();
        if o[0] == 192 && o[1] == 168 {
            0
        } else if o[0] == 10 {
            1
        } else if o[0] == 172 && (16..32).contains(&o[1]) {
            2
        } else if addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast() {
            7
        } else if addr.is_loopback() {
            6
        } else if addr.is_link_local() {
            5
        } else if o[0] == 100 && (64..128).contains(&o[1]) {
            // CGNAT interface address: not reachable from the
            // LAN, so it must not beat a real LAN/public addr.
            4
        } else {
            3
        }
    }
    addrs
        .iter()
        .min_by_key(|addr| score(**addr))
        .copied()
        .unwrap_or(Ipv4Addr::LOCALHOST)
}

/// The IPv4 address to advertise in the mDNS service record: the
/// device's real LAN address when one exists, so LAN peers dial a
/// reachable address instead of loopback. Falls back to 127.0.0.1
/// only when no LAN address exists, and logs that fallback so a
/// loopback-only advertisement is visible instead of silently
/// unreachable.
#[must_use]
pub fn advertise_addr() -> Ipv4Addr {
    let addr = pick_advertise_addr(&local_ipv4_addrs());
    if addr.is_loopback() {
        warn!(
            "no LAN IPv4 address found; advertising loopback 127.0.0.1 — LAN peers will not be able to dial this node"
        );
    } else {
        info!("advertising LAN address {addr} in mDNS");
    }
    addr
}

/// The UDP port to advertise in the mDNS service record: the port
/// of the first IPv4 direct address in the node's endpoint address.
/// A node binds one UDP socket, so every direct address carries the
/// same port — the first IPv4 one is enough, and it pairs with the
/// LAN address from [`advertise_addr`] so LAN peers learn a
/// dialable `LAN_IP:port` instead of `LAN_IP:0`. Returns `0` when
/// the endpoint has no IPv4 direct address yet (its direct
/// addresses are populated asynchronously after bind, so this can
/// happen at startup in relay mode); the caller logs that fallback
/// instead of inventing a port. Kept separate from [`Node::addr`](crate::node::Node::addr)
/// so the choice is unit-testable with a fake endpoint address.
#[must_use]
pub fn advertise_port(addr: &EndpointAddr) -> u16 {
    crate::endpoints::canonical_advertise_port(addr)
}

/// Information about a known peer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerInfo {
    /// Peer endpoint id.
    pub id: EndpointId,
    /// Last-known direct addresses (IP sockets), if any.
    pub direct_addresses: Vec<std::net::SocketAddr>,
    /// Display name the peer gave us (unverified, user-editable).
    pub display_name: Option<String>,
    /// Identity fingerprint of the peer (BLAKE3 of its hybrid signing
    /// + KEM public keys), when shared via a v2 invite or mDNS TXT.
    ///   `None` means no fingerprint was exchanged yet, so no safety
    ///   number can be computed for this peer.
    #[serde(default)]
    pub identity_fingerprint: Option<String>,
    /// Unix millis when this peer was last seen.
    pub last_seen_millis: u64,
}

/// A parsed invite: the dialable address plus, for v2 invites, the
/// inviter's identity fingerprint (needed for a safety number).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedInvite {
    /// Dialable address of the peer.
    pub addr: EndpointAddr,
    /// Identity fingerprint from a v2 invite, or `None` for a v1
    /// invite (endpoint id only).
    pub identity_fingerprint: Option<String>,
    /// The inviter's push endpoint, when a v2 invite carries one
    /// (`;push=<base64url>` after the fingerprint). `None` for v1
    /// invites and for v2 invites without a push segment: the peer
    /// simply has no push endpoint to wake, and must be reached
    /// over P2P directly.
    pub push_endpoint: Option<PushEndpoint>,
}

impl ParsedInvite {
    /// Safety number against this invite's inviter, computed from
    /// the inviter's identity fingerprint carried by a v2 invite.
    /// Returns `None` for a v1 invite (endpoint id only): the safety
    /// number is unavailable until the fingerprint is exchanged, and
    /// is never invented.
    #[must_use]
    pub fn safety_number_against(&self, local_fingerprint: &str) -> Option<String> {
        crate::identity::safety_number_for_invite(
            local_fingerprint,
            self.identity_fingerprint.as_deref(),
        )
    }
}

/// Discovery: find a peer's dialable address, if known.
pub trait Discovery {
    /// Return dialable information for `peer`, or `None` if unknown.
    fn find(&self, peer: &EndpointId) -> Option<EndpointAddr>;
    /// Record a peer we have seen (address may be learned from a
    /// successful connection).
    fn note_seen(&mut self, peer: PeerInfo);
}

/// Peers kept in the known-peer cache. `mDNS` ids are free to
/// mint, so an unbounded cache is a memory/persistence `DoS` on
/// a hostile LAN; 8192 is far beyond a phone's contacts, and
/// the least recently seen entry is evicted first.
pub const MAX_KNOWN_PEERS: usize = 8192;

/// In-memory known-peer cache. The app persists this via `aether-store`.
#[derive(Default, Debug)]
pub struct KnownPeerCache {
    peers: HashMap<EndpointId, PeerInfo>,
}

impl KnownPeerCache {
    /// Create an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// All known peers.
    #[must_use]
    pub fn peers(&self) -> Vec<PeerInfo> {
        self.peers.values().cloned().collect()
    }

    /// Merge a peer found via mDNS into the cache. An existing entry
    /// keeps its display name; direct addresses are unioned and the
    /// last-seen time is refreshed.
    pub fn merge_mdns_peer(&mut self, info: PeerInfo) {
        self.merge_peer(info);
    }

    /// Merge `info` into the cache: an existing entry keeps
    /// its display name and identity fingerprint when the new
    /// sighting lacks them (a sighting without a fingerprint
    /// must never wipe the one the safety number is computed
    /// from), addresses are unioned fresh-first/ranked/capped,
    /// and last-seen only moves forward. New entries are
    /// bounded by [`MAX_KNOWN_PEERS`], evicting the least
    /// recently seen peer — and a stale newcomer never evicts
    /// a fresher entry.
    fn merge_peer(&mut self, mut info: PeerInfo) {
        // Sanitize untrusted sightings (mDNS is unauthenticated;
        // persisted entries are only as trustworthy as the file):
        // - fingerprint must be 64 hex, stored lowercase, or it
        //   would mint safety numbers from garbage;
        // - display name is bounded (it is persisted);
        // - last_seen cannot be in the future, or a poisoned
        //   entry (u64::MAX) would be unevictable forever.
        info.identity_fingerprint = info
            .identity_fingerprint
            .filter(|fingerprint| is_valid_fingerprint(fingerprint))
            .map(|fingerprint| fingerprint.to_ascii_lowercase());
        if info
            .display_name
            .as_ref()
            .is_some_and(|name| name.len() > 256)
        {
            info.display_name = None;
        }
        info.last_seen_millis = info.last_seen_millis.min(now_millis());
        if let Some(existing) = self.peers.get_mut(&info.id) {
            // Fresh first, ranked, capped: stale ports fall
            // off instead of unioning forever.
            existing.direct_addresses = crate::endpoints::merge_ranked(
                info.direct_addresses.iter().copied(),
                existing.direct_addresses.iter().copied(),
                crate::endpoints::AddrSource::Lan,
                &local_ipv4_addrs(),
            );
            if existing.display_name.is_none() {
                existing.display_name.clone_from(&info.display_name);
            }
            match (&existing.identity_fingerprint, &info.identity_fingerprint) {
                (None, Some(_)) => {
                    existing
                        .identity_fingerprint
                        .clone_from(&info.identity_fingerprint);
                }
                (Some(known), Some(seen)) if known != seen => {
                    // Conflicting fingerprints for one endpoint
                    // id: at most one is the peer's. Keeping the
                    // first forever lets a LAN attacker who
                    // advertised the victim's id first poison the
                    // safety number permanently; trusting the
                    // newest lets them overwrite a verified one.
                    // Drop to unknown — no safety number is
                    // better than a wrong one, and a fresh
                    // invite/handshake can re-establish it.
                    warn!(
                        "conflicting identity fingerprints for peer {}; clearing until re-exchanged",
                        info.id
                    );
                    existing.identity_fingerprint = None;
                }
                _ => {}
            }
            existing.last_seen_millis = existing.last_seen_millis.max(info.last_seen_millis);
            return;
        }
        if self.peers.len() >= MAX_KNOWN_PEERS {
            let Some((oldest_id, oldest_seen)) = self
                .peers
                .iter()
                .min_by_key(|(_, peer)| peer.last_seen_millis)
                .map(|(id, peer)| (*id, peer.last_seen_millis))
            else {
                return;
            };
            if info.last_seen_millis < oldest_seen {
                return;
            }
            self.peers.remove(&oldest_id);
        }
        info.direct_addresses = crate::endpoints::merge_ranked(
            info.direct_addresses.iter().copied(),
            [],
            crate::endpoints::AddrSource::Lan,
            &local_ipv4_addrs(),
        );
        self.peers.insert(info.id, info);
    }

    /// Parse an invite string into an `EndpointAddr`.
    ///
    /// Invite formats:
    /// - v1 (endpoint id only, still accepted):
    ///   `<endpoint-id-hex>` or `<endpoint-id-hex>@<ip:port>,<ip:port>`.
    /// - v2 (carries the inviter's identity fingerprint, so the
    ///   recipient can compute a real safety number immediately):
    ///   `aether2:<endpoint-id-hex>[@<ip:port>,<ip:port>]#<fingerprint-hex>`
    ///   where `<fingerprint-hex>` is the 64-hex-char BLAKE3
    ///   fingerprint of the inviter's hybrid signing + KEM public
    ///   keys (`Identity::fingerprint`). Build one with
    ///   [`KnownPeerCache::format_invite`] and parse the full form
    ///   with [`KnownPeerCache::parse_invite_full`].
    ///   Returns an error for malformed invites instead of guessing.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn parse_invite(invite: &str) -> crate::Result<EndpointAddr> {
        Ok(Self::parse_invite_full(invite)?.addr)
    }

    /// Parse an invite string into its address and, for v2 invites,
    /// the inviter's identity fingerprint. A v1 invite (endpoint id
    /// only) parses with `identity_fingerprint` set to `None`: the
    /// caller must treat the safety number as unavailable until the
    /// fingerprint is exchanged, and must never invent one.
    ///
    /// # Errors
    ///
    /// Returns an error if the invite is malformed, a v2 invite
    /// lacks a fingerprint, or the fingerprint is not 64 hex chars.
    pub fn parse_invite_full(invite: &str) -> crate::Result<ParsedInvite> {
        // An invite is untrusted pasted text; bound it before
        // any splitting/scanning. A maximal legitimate invite
        // (64 addresses + fingerprint + push segment) is ~4 KiB.
        if invite.len() > 16 * 1024 {
            return Err(crate::P2pError::InvalidAddress(
                "invite too long".to_string(),
            ));
        }
        let invite = invite.trim();
        let (body, is_v2) = match invite.strip_prefix(INVITE_V2_PREFIX) {
            Some(rest) => (rest, true),
            None => (invite, false),
        };
        let (main, fingerprint_part) = match body.split_once('#') {
            Some((main, fingerprint)) => (main, Some(fingerprint)),
            None => (body, None),
        };
        // The `#` section is the fingerprint plus optional
        // `;key=value` segments (currently only `push=` — the
        // inviter's push endpoint, base64url of the compact
        // `yzpush1` encoding, see `PushEndpoint`). Unknown
        // segments are ignored so a future segment cannot break
        // this parser; a malformed `push=` value is warned about
        // and dropped, never allowed to invalidate the invite —
        // the address and fingerprint are what matter, and a peer
        // without a usable push endpoint is simply woken over
        // P2P directly.
        let (fingerprint_text, push_segment) = match fingerprint_part {
            Some(part) => match part.split_once(';') {
                Some((fingerprint, rest)) => (Some(fingerprint), Some(rest)),
                None => (Some(part), None),
            },
            None => (None, None),
        };
        // The first `push=` segment is authoritative: scanning
        // past a malformed one to a later duplicate would let
        // an appended segment silently replace the inviter's
        // push endpoint.
        let push_endpoint = push_segment.and_then(|segments| {
            let value = segments
                .split(';')
                .find_map(|segment| segment.strip_prefix("push="))?;
            let endpoint = PushEndpoint::from_invite_segment(value);
            if endpoint.is_none() {
                warn!("invite has a malformed push endpoint segment; ignoring it");
            }
            endpoint
        });
        let identity_fingerprint = match (is_v2, fingerprint_text) {
            (true, Some(fingerprint)) => {
                if !is_valid_fingerprint(fingerprint) {
                    return Err(crate::P2pError::InvalidAddress(
                        "invalid v2 invite fingerprint: expected 64 hex characters".to_string(),
                    ));
                }
                Some(fingerprint.to_ascii_lowercase())
            }
            (true, None) => {
                return Err(crate::P2pError::InvalidAddress(
                    "v2 invite is missing its identity fingerprint after '#'".to_string(),
                ));
            }
            (false, Some(_)) => {
                return Err(crate::P2pError::InvalidAddress(
                    "invite has a '#' fingerprint section but no 'aether2:' prefix".to_string(),
                ));
            }
            (false, None) => None,
        };
        let (id_part, addrs_part) = match main.split_once('@') {
            Some((id, addrs)) => (id, Some(addrs)),
            None => (main, None),
        };
        if id_part.is_empty() {
            return Err(crate::P2pError::InvalidAddress(
                "invalid invite endpoint id: empty".to_string(),
            ));
        }
        // iroh's hex decoder is lowercase-only; an uppercase
        // paste of a valid invite must not be rejected (the
        // search box already normalises the same way).
        let id: EndpointId = id_part.to_ascii_lowercase().parse().map_err(|e| {
            crate::P2pError::InvalidAddress(format!("invalid invite endpoint id: {e}"))
        })?;
        let mut addr = EndpointAddr::new(id);
        if let Some(addrs) = addrs_part {
            // Cap parsed addresses: an invite is untrusted text,
            // not an unbounded dial list. Reject rather than
            // silently truncate, so filler addresses cannot push
            // the real ones past the cap unnoticed.
            if addrs.split(',').count() > crate::endpoints::MAX_DIAL_ADDRS {
                return Err(crate::P2pError::InvalidAddress(
                    "invite has too many addresses".to_string(),
                ));
            }
            for part in addrs.split(',') {
                let socket: std::net::SocketAddr = part.parse().map_err(|e| {
                    crate::P2pError::InvalidAddress(format!("invalid invite address: {e}"))
                })?;
                addr = addr.with_ip_addr(socket);
            }
        }
        Ok(ParsedInvite {
            addr,
            identity_fingerprint,
            push_endpoint,
        })
    }

    /// Build an invite string for `addr`. With a fingerprint this
    /// produces the v2 format (`aether2:<id>[@addrs]#<fingerprint>`);
    /// without one it produces the v1 format (endpoint id only).
    /// The fingerprint must be 64 hex characters; any other value
    /// is ignored and a v1 invite is produced instead, so a bad
    /// fingerprint can never produce a malformed v2 invite.
    #[must_use]
    pub fn format_invite(addr: &EndpointAddr, identity_fingerprint: Option<&str>) -> String {
        Self::format_invite_with_push(addr, identity_fingerprint, None)
    }

    /// Build an invite string for `addr`, carrying the inviter's
    /// push endpoint when one is given:
    /// `aether2:<id>[@addrs]#<fingerprint>;push=<base64url>`.
    /// The push segment is only added to v2 invites (it hangs off
    /// the `#` section, which v1 invites do not have) and only
    /// when the endpoint encodes (see
    /// [`PushEndpoint::to_invite_segment`]) — an unencodable
    /// endpoint is silently omitted rather than producing a
    /// malformed invite, and the peer is then reachable over P2P
    /// directly. Old parsers (this build included, before the
    /// push segment existed) reject the whole invite when the
    /// fingerprint section is malformed, so a push segment is
    /// only ever added to invites this build also parses.
    #[must_use]
    pub fn format_invite_with_push(
        addr: &EndpointAddr,
        identity_fingerprint: Option<&str>,
        push: Option<&PushEndpoint>,
    ) -> String {
        let id = addr.id.to_string();
        let direct: Vec<String> = crate::endpoints::rank_addrs(
            addr.ip_addrs().copied(),
            crate::endpoints::AddrSource::Lan,
            &[],
            crate::endpoints::MAX_PUBLISHED_ADDRS,
        )
        .iter()
        .map(ToString::to_string)
        .collect();
        let base = if direct.is_empty() {
            id
        } else {
            format!("{id}@{}", direct.join(","))
        };
        match identity_fingerprint {
            Some(fingerprint) if is_valid_fingerprint(fingerprint) => {
                let push_suffix = push
                    .and_then(PushEndpoint::to_invite_segment)
                    .map_or_else(String::new, |segment| format!(";push={segment}"));
                format!(
                    "{INVITE_V2_PREFIX}{base}#{}{push_suffix}",
                    fingerprint.to_ascii_lowercase()
                )
            }
            _ => base,
        }
    }
}

impl Discovery for KnownPeerCache {
    fn find(&self, peer: &EndpointId) -> Option<EndpointAddr> {
        let info = self.peers.get(peer)?;
        let mut addr = EndpointAddr::new(*peer);
        for socket in &info.direct_addresses {
            addr = addr.with_ip_addr(*socket);
        }
        Some(addr)
    }

    fn note_seen(&mut self, peer: PeerInfo) {
        // Merge, never overwrite: a sighting that carries no
        // display name / fingerprint must not erase the ones
        // already known for this peer.
        self.merge_peer(peer);
    }
}

/// mDNS discovery of aether nodes on the local network.
///
/// One `MdnsDiscovery` owns an `mdns-sd` daemon. `register` advertises
/// this node under the `_aether._tcp.local.` service type with the
/// endpoint id hex in a TXT record; `browse` returns a channel that
/// yields a `PeerInfo` for every aether service resolved on the LAN.
/// The daemon runs in the background until this struct is dropped.
pub struct MdnsDiscovery {
    daemon: ServiceDaemon,
}

impl MdnsDiscovery {
    /// Create a discovery handle (starts the mDNS daemon).
    ///
    /// # Errors
    ///
    /// Returns an error if the mDNS daemon cannot start (for example
    /// when multicast is unavailable).
    pub fn new() -> crate::Result<Self> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| crate::P2pError::Transport(format!("mDNS daemon failed to start: {e}")))?;
        Ok(Self { daemon })
    }

    /// Advertise this node on the LAN.
    ///
    /// `endpoint_id` is this node's endpoint id; `port` is the port
    /// peers should dial — callers pass
    /// [`advertise_port`](crate::discovery::advertise_port) of their
    /// node's [`EndpointAddr`](crate::EndpointAddr), or `0` when the
    /// endpoint has no direct address yet and only the id matters.
    /// Returns the registered service full name. No identity
    /// fingerprint is advertised.
    ///
    /// # Errors
    ///
    /// Returns an error if the service cannot be registered.
    pub fn register(&self, endpoint_id: EndpointId, port: u16) -> crate::Result<String> {
        self.register_with_fingerprint(endpoint_id, port, None)
    }

    /// Advertise this node on the LAN, also sharing its identity
    /// fingerprint in a TXT record so LAN peers that discover it
    /// can compute a real safety number without a separate exchange.
    /// `identity_fingerprint` is the 64-hex-char fingerprint of the
    /// node's hybrid signing + KEM public keys, or `None` to omit
    /// it (same as [`MdnsDiscovery::register`]).
    ///
    /// # Errors
    ///
    /// Returns an error if the service cannot be registered.
    pub fn register_with_fingerprint(
        &self,
        endpoint_id: EndpointId,
        port: u16,
        identity_fingerprint: Option<&str>,
    ) -> crate::Result<String> {
        if port == 0 {
            return Err(crate::P2pError::InvalidAddress(
                "refusing to advertise mDNS with port 0; retry when the endpoint address is known"
                    .into(),
            ));
        }
        let id_hex = endpoint_id.to_string();
        let instance = format!("aether-{}", &id_hex[..12.min(id_hex.len())]);
        let host = format!("{instance}.local.");
        let fingerprint = identity_fingerprint
            .filter(|fingerprint| is_valid_fingerprint(fingerprint))
            .map(str::to_ascii_lowercase);
        let mut properties: Vec<(&str, &str)> = vec![(MDNS_TXT_ENDPOINT_ID, id_hex.as_str())];
        if let Some(fingerprint) = &fingerprint {
            properties.push((MDNS_TXT_FINGERPRINT, fingerprint.as_str()));
        }
        let info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance,
            &host,
            advertise_addr().to_string(),
            port,
            &properties[..],
        )
        .map_err(|e| crate::P2pError::Transport(format!("mDNS service info error: {e}")))?;
        let fullname = info.get_fullname().to_string();
        self.daemon
            .register(info)
            .map_err(|e| crate::P2pError::Transport(format!("mDNS register failed: {e}")))?;
        Ok(fullname)
    }

    /// Browse for aether nodes on the LAN.
    ///
    /// Returns a receiver that yields a `PeerInfo` for each resolved
    /// aether service. Events are bridged from the `mdns-sd` daemon
    /// on a background thread; dropping the receiver stops delivery.
    ///
    /// # Errors
    ///
    /// Returns an error if browsing cannot start.
    pub fn browse(&self) -> crate::Result<mpsc::Receiver<PeerInfo>> {
        let mut events = self.browse_events()?;
        let (tx, rx) = mpsc::channel(32);
        std::thread::spawn(move || {
            while let Some(event) = events.blocking_recv() {
                if let MdnsEvent::Found(info) = event
                    && tx.blocking_send(info).is_err()
                {
                    break;
                }
            }
        });
        Ok(rx)
    }

    /// Browse with removal events: a departed peer is reported
    /// (`Removed(fullname)`) instead of staying dialable forever.
    ///
    /// # Errors
    /// Returns an error if browsing cannot start.
    pub fn browse_events(&self) -> crate::Result<mpsc::Receiver<MdnsEvent>> {
        let events = self
            .daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| crate::P2pError::Transport(format!("mDNS browse failed: {e}")))?;
        let (tx, rx) = mpsc::channel(32);
        std::thread::spawn(move || {
            while let Ok(event) = events.recv() {
                let mapped = match event {
                    ServiceEvent::ServiceResolved(resolved) => {
                        peer_info_from_resolved(&resolved).map(MdnsEvent::Found)
                    }
                    ServiceEvent::ServiceRemoved(_, fullname) => Some(MdnsEvent::Removed(fullname)),
                    _ => None,
                };
                if let Some(mapped) = mapped
                    && tx.blocking_send(mapped).is_err()
                {
                    break;
                }
            }
        });
        Ok(rx)
    }

    /// Stop advertising the service with this full name.
    ///
    /// # Errors
    ///
    /// Returns an error if the service cannot be unregistered.
    pub fn unregister(&self, fullname: &str) -> crate::Result<()> {
        self.daemon
            .unregister(fullname)
            .map_err(|e| crate::P2pError::Transport(format!("mDNS unregister failed: {e}")))?;
        Ok(())
    }

    /// Snapshot the daemon's socket and multicast-group state (see
    /// [`MdnsStatus`]). Returns `None` when the daemon does not
    /// answer within 2 s — its thread is stuck, or its command
    /// channel is closed. A snapshot is the only way to see the
    /// failure class that matters on Android: the daemon can be
    /// running, `register` and `browse` can both have returned
    /// `Ok`, and still no interface has joined 224.0.0.251, in
    /// which case no peer can ever be found.
    #[must_use]
    pub fn daemon_status(&self) -> Option<MdnsStatus> {
        let receiver = self.daemon.status().ok()?;
        let status = receiver.recv_timeout(Duration::from_secs(2)).ok()?;
        let mdns_sd::DaemonStatus::Running(running) = status else {
            return Some(MdnsStatus {
                ipv4_bound: false,
                ipv6_bound: false,
                ipv4_bind_error: None,
                ipv6_bind_error: None,
                joined_lan_ipv4_interfaces: Vec::new(),
                ipv4_join_errors: Vec::new(),
                daemon_shutdown: true,
            });
        };
        let mut joined_lan_ipv4_interfaces = Vec::new();
        let mut ipv4_join_errors = Vec::new();
        for intf in running.enabled_intfs() {
            match intf.ipv4() {
                Some(membership) if membership.is_joined() => {
                    let has_lan_addr = membership.addrs().iter().any(|ip| match ip {
                        std::net::IpAddr::V4(v4) => !v4.is_loopback(),
                        std::net::IpAddr::V6(_) => false,
                    });
                    if has_lan_addr {
                        joined_lan_ipv4_interfaces.push(intf.name().to_string());
                    }
                }
                Some(membership) => {
                    if let Some(error) = membership.join_error() {
                        ipv4_join_errors.push(format!("{}: {error}", intf.name()));
                    }
                }
                None => {}
            }
        }
        Some(MdnsStatus {
            ipv4_bound: running.ipv4_socket().is_bound(),
            ipv6_bound: running.ipv6_socket().is_bound(),
            ipv4_bind_error: running.ipv4_socket().bind_error().map(str::to_string),
            ipv6_bind_error: running.ipv6_socket().bind_error().map(str::to_string),
            joined_lan_ipv4_interfaces,
            ipv4_join_errors,
            daemon_shutdown: false,
        })
    }
}

/// One mDNS browse event.
#[derive(Clone, Debug)]
pub enum MdnsEvent {
    /// A peer service resolved on the LAN.
    Found(PeerInfo),
    /// A previously advertised service went away (full name).
    Removed(String),
}

/// A plain-data snapshot of the mDNS daemon's own setup, from
/// `ServiceDaemon::status` (see [`MdnsDiscovery::daemon_status`]).
///
/// Why this exists: `mdns-sd` 0.22 reports failures at different
/// layers, and the layers that matter on Android report *nothing*
/// to `new` / `register` / `browse`:
/// - `ServiceDaemon::new` only fails when *both* the IPv4 and IPv6
///   sockets fail to bind UDP 5353.
/// - `register` and `browse` only enqueue a command; they return
///   `Ok` even when no interface ever joined the multicast group.
/// - Joining 224.0.0.251 on an interface happens inside the daemon
///   thread; a failed join is recorded per interface and is only
///   visible through `status`.
/// - On Android, joining can *succeed* at the kernel level while
///   the Wi-Fi stack still drops every multicast packet because no
///   `WifiManager.MulticastLock` is held — that failure is invisible
///   even here, which is why the lock state (see
///   `aether_app::android::multicast_lock_held`) must be reported
///   alongside this snapshot. Together the two tell the app which
///   of the three LAN states it is in: daemon down, daemon up but
///   no LAN interface joined, or daemon up and joined (and then the
///   lock decides whether packets actually flow).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MdnsStatus {
    /// The IPv4 socket bound to UDP 5353.
    pub ipv4_bound: bool,
    /// The IPv6 socket bound to UDP 5353.
    pub ipv6_bound: bool,
    /// Why the IPv4 socket failed to bind, when it did.
    pub ipv4_bind_error: Option<String>,
    /// Why the IPv6 socket failed to bind, when it did.
    pub ipv6_bind_error: Option<String>,
    /// Names of interfaces that joined the IPv4 mDNS group on a
    /// non-loopback address — the only interfaces LAN peers can be
    /// found on. Loopback-only membership does not count: it can
    /// never discover another device.
    pub joined_lan_ipv4_interfaces: Vec<String>,
    /// Join failures, one `"iface: error"` string per interface
    /// whose IPv4 membership failed.
    pub ipv4_join_errors: Vec<String>,
    /// The daemon thread has exited; no discovery is possible.
    pub daemon_shutdown: bool,
}

impl MdnsStatus {
    /// Whether LAN discovery can work at the socket level: the IPv4
    /// socket is bound and at least one non-loopback interface
    /// joined the multicast group. This says nothing about the
    /// Android multicast lock — on Android that is a separate,
    /// additional requirement.
    #[must_use]
    pub fn usable_for_lan(&self) -> bool {
        !self.daemon_shutdown && self.ipv4_bound && !self.joined_lan_ipv4_interfaces.is_empty()
    }
}

/// Build a `PeerInfo` from a resolved mDNS service, or `None` when the
/// TXT record carries no parseable endpoint id.
fn peer_info_from_resolved(resolved: &mdns_sd::ResolvedService) -> Option<PeerInfo> {
    let id_hex = resolved.get_property_val_str(MDNS_TXT_ENDPOINT_ID)?;
    let id: EndpointId = id_hex.parse().ok()?;
    let port = resolved.get_port();
    if port == 0 {
        return None;
    }
    let direct_addresses: Vec<SocketAddr> = crate::endpoints::rank_addrs(
        resolved.get_addresses().iter().filter_map(|scoped| {
            let ip = scoped.to_ip_addr();
            // Link-local v6 needs a scope id we do not carry;
            // everything else (v4 + global/ULA v6) is dialable.
            let link_local_v6 = matches!(ip, std::net::IpAddr::V6(v6)
                if (v6.segments()[0] & 0xffc0) == 0xfe80);
            if link_local_v6 {
                None
            } else {
                Some(SocketAddr::new(ip, port))
            }
        }),
        crate::endpoints::AddrSource::Lan,
        &local_ipv4_addrs(),
        crate::endpoints::MAX_DIAL_ADDRS,
    );
    let identity_fingerprint = resolved
        .get_property_val_str(MDNS_TXT_FINGERPRINT)
        .filter(|fingerprint| is_valid_fingerprint(fingerprint))
        .map(str::to_ascii_lowercase);
    Some(PeerInfo {
        id,
        direct_addresses,
        display_name: None,
        identity_fingerprint,
        last_seen_millis: now_millis(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, timeout};

    #[test]
    fn cache_round_trip() {
        let mut cache = KnownPeerCache::new();
        let id: EndpointId = "00".repeat(32).parse().unwrap();
        cache.note_seen(PeerInfo {
            id,
            direct_addresses: vec!["127.0.0.1:12345".parse().unwrap()],
            display_name: Some("Alice".into()),
            identity_fingerprint: None,
            last_seen_millis: 0,
        });
        let addr = cache.find(&id).unwrap();
        assert_eq!(addr.id, id);
        assert!(cache.find(&"11".repeat(32).parse().unwrap()).is_none());
    }

    #[test]
    fn invite_v2_round_trip_carries_push_endpoint() {
        let fingerprint = "cd".repeat(32);
        let addr = EndpointAddr::new("00".repeat(32).parse().unwrap())
            .with_ip_addr("127.0.0.1:12345".parse().unwrap());
        let push = PushEndpoint::UnifiedPush {
            url: "https://ntfy.example.com/aether-abc123".into(),
        };
        let invite =
            KnownPeerCache::format_invite_with_push(&addr, Some(&fingerprint), Some(&push));
        assert!(invite.contains(";push="), "{invite}");
        let parsed = KnownPeerCache::parse_invite_full(&invite).unwrap();
        assert_eq!(parsed.push_endpoint.as_ref(), Some(&push));
        assert_eq!(
            parsed.identity_fingerprint.as_deref(),
            Some(fingerprint.as_str())
        );
        // Without a push endpoint the invite is byte-identical to
        // the old v2 form, so old builds still parse it.
        let plain = KnownPeerCache::format_invite(&addr, Some(&fingerprint));
        assert!(!plain.contains(";push="));
        assert_eq!(
            KnownPeerCache::parse_invite_full(&plain)
                .unwrap()
                .push_endpoint,
            None
        );
        // A v1 invite (no fingerprint) cannot carry a push
        // segment: the segment hangs off the `#` section.
        let v1 = KnownPeerCache::format_invite_with_push(&addr, None, Some(&push));
        assert!(!v1.contains(";push="));
        // A malformed push segment does not invalidate the
        // invite: the address and fingerprint survive, the
        // endpoint is dropped.
        let broken = format!(
            "aether2:{}@127.0.0.1:12345#{fingerprint};push=!!!not-base64!!!",
            "00".repeat(32)
        );
        let parsed_broken = KnownPeerCache::parse_invite_full(&broken).unwrap();
        assert_eq!(parsed_broken.push_endpoint, None);
        assert_eq!(
            parsed_broken.identity_fingerprint.as_deref(),
            Some(fingerprint.as_str())
        );
        // An unknown `;` segment is ignored (forward compat).
        let future = format!("{invite};carrier=pigeon");
        assert_eq!(
            KnownPeerCache::parse_invite_full(&future)
                .unwrap()
                .push_endpoint
                .as_ref(),
            Some(&push)
        );
    }

    #[test]
    fn invite_parse_rejects_garbage() {
        assert!(KnownPeerCache::parse_invite("not an invite").is_err());
    }

    #[test]
    fn invite_v2_round_trip_carries_fingerprint() {
        let fingerprint = "cd".repeat(32);
        let addr = EndpointAddr::new("00".repeat(32).parse().unwrap())
            .with_ip_addr("127.0.0.1:12345".parse().unwrap());
        let invite = KnownPeerCache::format_invite(&addr, Some(&fingerprint));
        assert!(invite.starts_with("aether2:"));
        assert!(invite.ends_with(&format!("#{fingerprint}")));
        let parsed = KnownPeerCache::parse_invite_full(&invite).unwrap();
        assert_eq!(parsed.addr.id, addr.id);
        assert_eq!(
            parsed.addr.ip_addrs().collect::<Vec<_>>(),
            addr.ip_addrs().collect::<Vec<_>>()
        );
        assert_eq!(
            parsed.identity_fingerprint.as_deref(),
            Some(fingerprint.as_str())
        );
        // The legacy parser still accepts the v2 text (address only).
        assert_eq!(KnownPeerCache::parse_invite(&invite).unwrap().id, addr.id);
        // The safety number from the invite fingerprint equals the
        // one computed directly from the identity that produced it.
        let local = aether_crypto::Identity::generate();
        let remote = aether_crypto::Identity::generate();
        let remote_invite = KnownPeerCache::format_invite(
            &EndpointAddr::new("11".repeat(32).parse().unwrap()),
            Some(&remote.fingerprint()),
        );
        let parsed_remote = KnownPeerCache::parse_invite_full(&remote_invite).unwrap();
        let remote_fp = parsed_remote.identity_fingerprint.as_deref().unwrap();
        assert_eq!(remote_fp, remote.fingerprint().as_str());
        assert_eq!(
            crate::identity::safety_number_from_fingerprints(&local.fingerprint(), remote_fp),
            local.safety_number_against(&remote.fingerprint())
        );
        // The same number via the parsed invite itself.
        assert_eq!(
            parsed_remote.safety_number_against(&local.fingerprint()),
            Some(local.safety_number_against(&remote.fingerprint()))
        );
    }

    #[test]
    fn pick_advertise_addr_prefers_lan_ranges() {
        // A fake interface list: public, 10/8, 172.16/12,
        // 192.168/16 and loopback. 192.168/16 wins.
        let addrs: Vec<Ipv4Addr> = [
            "8.8.8.8",
            "10.0.0.5",
            "172.16.0.9",
            "192.168.1.2",
            "127.0.0.1",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        assert_eq!(pick_advertise_addr(&addrs).to_string(), "192.168.1.2");
        // Without 192.168, 10/8 wins over 172.16/12.
        let addrs: Vec<Ipv4Addr> = ["172.16.0.9", "10.0.0.5"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(pick_advertise_addr(&addrs).to_string(), "10.0.0.5");
        // A public address is still dialable, so it beats loopback.
        let addrs: Vec<Ipv4Addr> = ["127.0.0.1", "8.8.8.8"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(pick_advertise_addr(&addrs).to_string(), "8.8.8.8");
    }

    #[test]
    fn pick_advertise_addr_falls_back_to_loopback() {
        assert_eq!(pick_advertise_addr(&[]).to_string(), "127.0.0.1");
        let addrs: Vec<Ipv4Addr> = ["127.0.0.1", "127.0.0.2"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(pick_advertise_addr(&addrs).to_string(), "127.0.0.1");
    }

    #[test]
    fn advertise_port_comes_from_first_ipv4_direct_address() {
        let id: EndpointId = "00".repeat(32).parse().unwrap();
        // The first IPv4 direct address wins; the port is the same
        // bound UDP port on every address, so order does not matter
        // for the value, only that an IPv4 address is used.
        let addr = EndpointAddr::from_parts(
            id,
            [
                iroh::TransportAddr::Ip("192.168.1.2:54321".parse().unwrap()),
                iroh::TransportAddr::Ip("[::1]:9999".parse().unwrap()),
            ],
        );
        assert_eq!(advertise_port(&addr), 54321);
        // IPv6-only direct addresses carry no IPv4 port to advertise.
        let addr =
            EndpointAddr::from_parts(id, [iroh::TransportAddr::Ip("[::1]:9999".parse().unwrap())]);
        assert_eq!(advertise_port(&addr), 0);
        // No direct addresses yet (endpoint still binding): 0, never
        // an invented port — the caller logs the fallback.
        assert_eq!(advertise_port(&EndpointAddr::new(id)), 0);
    }

    #[test]
    fn invite_v1_still_parses_with_no_fingerprint() {
        let invite = format!("{}@127.0.0.1:12345", "00".repeat(32));
        let parsed = KnownPeerCache::parse_invite_full(&invite).unwrap();
        assert_eq!(parsed.identity_fingerprint, None);
        assert_eq!(KnownPeerCache::format_invite(&parsed.addr, None), invite);
        let bare = "00".repeat(32);
        assert_eq!(
            KnownPeerCache::parse_invite_full(&bare)
                .unwrap()
                .identity_fingerprint,
            None
        );
        // An old-format invite carries no key material, so the safety
        // number is unavailable — never a fake number.
        assert_eq!(parsed.safety_number_against(&"cd".repeat(32)), None);
    }

    #[test]
    fn garbage_invites_are_rejected() {
        // The user typed "Hdhsbsb" as an invite and it created a
        // dead peer with no address; a garbage string must never
        // parse as an invite. The endpoint id is 64 hex chars, so
        // anything shorter, non-hex, or empty fails the parse.
        for garbage in [
            "Hdhsbsb",
            "not an invite",
            "",
            "   ",
            "aether2:",
            "aether2:not-hex",
            // 62 hex chars: valid hex, but one byte short of an
            // endpoint id (64 hex chars).
            "00000000000000000000000000000000000000000000000000000000000000",
        ] {
            assert!(
                KnownPeerCache::parse_invite_full(garbage).is_err(),
                "garbage invite {garbage:?} must be rejected"
            );
        }
    }

    #[test]
    fn invite_v2_rejects_bad_fingerprints() {
        let id = "00".repeat(32);
        // Missing fingerprint after '#'.
        assert!(KnownPeerCache::parse_invite_full(&format!("aether2:{id}#")).is_err());
        // No fingerprint at all in a v2 invite.
        assert!(KnownPeerCache::parse_invite_full(&format!("aether2:{id}")).is_err());
        // Too short, too long, and non-hex fingerprints.
        assert!(KnownPeerCache::parse_invite_full(&format!("aether2:{id}#abcd")).is_err());
        assert!(
            KnownPeerCache::parse_invite_full(&format!("aether2:{id}#{}", "ab".repeat(33)))
                .is_err()
        );
        assert!(
            KnownPeerCache::parse_invite_full(&format!("aether2:{id}#{}", "zz".repeat(32)))
                .is_err()
        );
        // A '#' section without the v2 prefix is rejected, not guessed.
        assert!(KnownPeerCache::parse_invite_full(&format!("{id}#{}", "ab".repeat(32))).is_err());
        // An invalid fingerprint never produces a v2 invite: the
        // builder falls back to v1 instead of emitting bad text.
        let addr = EndpointAddr::new(id.parse().unwrap());
        assert_eq!(KnownPeerCache::format_invite(&addr, Some("too-short")), id);
    }

    #[test]
    fn note_seen_never_erases_name_or_fingerprint() {
        let mut cache = KnownPeerCache::new();
        let id = iroh::SecretKey::from_bytes(&[44u8; 32]).public();
        cache.note_seen(PeerInfo {
            id,
            direct_addresses: vec!["192.168.1.9:42420".parse().unwrap()],
            display_name: Some("Bob".into()),
            identity_fingerprint: Some("ab".repeat(32)),
            last_seen_millis: 100,
        });
        // A later sighting with no name/fingerprint and an
        // older timestamp merges addresses only.
        cache.note_seen(PeerInfo {
            id,
            direct_addresses: vec!["192.168.1.10:42420".parse().unwrap()],
            display_name: None,
            identity_fingerprint: None,
            last_seen_millis: 50,
        });
        let peers = cache.peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].display_name.as_deref(), Some("Bob"));
        assert_eq!(
            peers[0].identity_fingerprint.as_deref(),
            Some("ab".repeat(32).as_str())
        );
        assert_eq!(peers[0].last_seen_millis, 100);
        assert_eq!(peers[0].direct_addresses.len(), 2);
    }

    #[test]
    fn known_peer_cache_evicts_least_recently_seen_at_cap() {
        let mut cache = KnownPeerCache::new();
        // Fill directly: merging MAX_KNOWN_PEERS peers would
        // re-list interfaces per insert for no extra coverage.
        for i in 0..MAX_KNOWN_PEERS {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&u64::try_from(i + 1).unwrap().to_be_bytes());
            let id = iroh::SecretKey::from_bytes(&seed).public();
            cache.peers.insert(
                id,
                PeerInfo {
                    id,
                    direct_addresses: Vec::new(),
                    display_name: None,
                    identity_fingerprint: None,
                    last_seen_millis: u64::try_from(i).unwrap(),
                },
            );
        }
        let fresh: EndpointId = "55".repeat(32).parse().unwrap();
        cache.note_seen(PeerInfo {
            id: fresh,
            direct_addresses: Vec::new(),
            display_name: None,
            identity_fingerprint: None,
            last_seen_millis: u64::MAX,
        });
        assert_eq!(cache.peers.len(), MAX_KNOWN_PEERS);
        assert!(cache.find(&fresh).is_some());
        // A stale newcomer does not evict fresher entries.
        let stale: EndpointId = "66".repeat(32).parse().unwrap();
        cache.note_seen(PeerInfo {
            id: stale,
            direct_addresses: Vec::new(),
            display_name: None,
            identity_fingerprint: None,
            last_seen_millis: 0,
        });
        assert_eq!(cache.peers.len(), MAX_KNOWN_PEERS);
        assert!(cache.find(&stale).is_none());
    }

    #[tokio::test]
    async fn mdns_browse_starts_and_handles_no_peers_gracefully() {
        // The browser must start and report an empty result (a short
        // timeout with no peer) instead of failing or hanging when
        // no aether service is on the LAN — the normal case in this
        // sandbox, where multicast is blocked. Nothing is invented:
        // a peer is only reported if one is actually resolved.
        let discovery = match MdnsDiscovery::new() {
            Ok(discovery) => discovery,
            Err(e) => {
                eprintln!("skipping mDNS empty-browse test: daemon unavailable: {e}");
                return;
            }
        };
        let mut rx = match discovery.browse() {
            Ok(rx) => rx,
            Err(e) => {
                eprintln!("skipping mDNS empty-browse test: browse failed: {e}");
                return;
            }
        };
        let found = timeout(Duration::from_millis(1500), rx.recv()).await;
        match found {
            // Timed out with no peer, or channel closed with no peer:
            // both are the expected empty path.
            Err(_) | Ok(None) => {}
            Ok(Some(info)) => {
                // A real peer was resolved; it must carry a real id.
                assert_ne!(info.id.to_string().len(), 0);
            }
        }
    }

    #[test]
    fn conflicting_fingerprint_clears_instead_of_poisoning() {
        let mut cache = KnownPeerCache::new();
        let id = iroh::SecretKey::from_bytes(&[44u8; 32]).public();
        let peer = |fingerprint: Option<String>, seen: u64| PeerInfo {
            id,
            direct_addresses: Vec::new(),
            display_name: None,
            identity_fingerprint: fingerprint,
            last_seen_millis: seen,
        };
        cache.note_seen(peer(Some("ab".repeat(32)), 10));
        // Attacker sighting with a different fingerprint.
        cache.note_seen(peer(Some("cd".repeat(32)), 20));
        assert_eq!(cache.peers()[0].identity_fingerprint, None);
        // Garbage fingerprints and future timestamps never stick.
        cache.note_seen(peer(Some("garbage".into()), u64::MAX));
        assert_eq!(cache.peers()[0].identity_fingerprint, None);
        assert!(cache.peers()[0].last_seen_millis < u64::MAX);
        // A fresh exchange re-establishes it (lowercased).
        cache.note_seen(peer(Some("AB".repeat(32)), 30));
        assert_eq!(
            cache.peers()[0].identity_fingerprint.as_deref(),
            Some("ab".repeat(32).as_str())
        );
    }

    #[test]
    fn merge_mdns_peer_unions_addresses() {
        let mut cache = KnownPeerCache::new();
        let id: EndpointId = "22".repeat(32).parse().unwrap();
        cache.note_seen(PeerInfo {
            id,
            direct_addresses: vec!["127.0.0.1:1111".parse().unwrap()],
            display_name: Some("Bob".into()),
            identity_fingerprint: None,
            last_seen_millis: 10,
        });
        cache.merge_mdns_peer(PeerInfo {
            id,
            direct_addresses: vec![
                "127.0.0.1:1111".parse().unwrap(),
                "127.0.0.1:2222".parse().unwrap(),
            ],
            display_name: None,
            identity_fingerprint: Some("ab".repeat(32)),
            last_seen_millis: 20,
        });
        let peers = cache.peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].direct_addresses.len(), 2);
        assert_eq!(peers[0].display_name.as_deref(), Some("Bob"));
        assert_eq!(
            peers[0].identity_fingerprint.as_deref(),
            Some("ab".repeat(32).as_str())
        );
        assert_eq!(peers[0].last_seen_millis, 20);
        assert!(cache.find(&id).is_some());
    }

    #[tokio::test]
    async fn mdns_register_and_browse_finds_service_on_loopback() {
        // Two daemons: one advertises, one browses. The whole discovery
        // is bounded so the test can never hang CI: if mDNS multicast
        // is unavailable in this environment the test reports that
        // instead of waiting forever.
        let advertiser = match MdnsDiscovery::new() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("skipping mDNS test: daemon unavailable: {e}");
                return;
            }
        };
        let browser = match MdnsDiscovery::new() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("skipping mDNS test: daemon unavailable: {e}");
                return;
            }
        };
        let id: EndpointId = "33".repeat(32).parse().unwrap();
        let fingerprint = "ef".repeat(32);
        advertiser
            .register_with_fingerprint(id, 54321, Some(&fingerprint))
            .unwrap();
        let mut rx = browser.browse().unwrap();
        let found = timeout(Duration::from_secs(10), async {
            loop {
                let Some(info) = rx.recv().await else {
                    break None;
                };
                if info.id == id {
                    break Some(info);
                }
            }
        })
        .await;
        let found = match found {
            Ok(Some(info)) => info,
            Ok(None) => {
                eprintln!("skipping mDNS test: browse channel closed without a result");
                return;
            }
            Err(_) => {
                eprintln!(
                    "skipping mDNS test: service not discovered within 10s (multicast may be blocked)"
                );
                return;
            }
        };
        assert_eq!(found.id, id);
        assert_eq!(
            found.identity_fingerprint.as_deref(),
            Some(fingerprint.as_str())
        );
        assert!(
            found.direct_addresses.iter().any(|a| a.port() == 54321),
            "expected a 54321 address in {:?}",
            found.direct_addresses
        );
    }

    #[test]
    fn mdns_status_lan_usable_needs_a_joined_lan_interface() {
        // Pure mapping logic: usable only when the daemon is alive,
        // the IPv4 socket is bound, and a non-loopback interface
        // joined the group. Each missing piece alone makes it
        // unusable — this is the three-state distinction the UI
        // needs ("daemon down" vs "up but joined nowhere" vs "up
        // and joined").
        let base = MdnsStatus {
            ipv4_bound: true,
            ipv6_bound: true,
            ipv4_bind_error: None,
            ipv6_bind_error: None,
            joined_lan_ipv4_interfaces: vec!["wlan0".to_string()],
            ipv4_join_errors: Vec::new(),
            daemon_shutdown: false,
        };
        assert!(base.usable_for_lan());
        assert!(
            !MdnsStatus {
                joined_lan_ipv4_interfaces: Vec::new(),
                ..base.clone()
            }
            .usable_for_lan()
        );
        assert!(
            !MdnsStatus {
                ipv4_bound: false,
                ipv4_bind_error: Some("socket bind to 0.0.0.0:5353 failed".to_string()),
                ..base.clone()
            }
            .usable_for_lan()
        );
        assert!(
            !MdnsStatus {
                daemon_shutdown: true,
                ..base.clone()
            }
            .usable_for_lan()
        );
        // IPv6 alone never makes LAN discovery usable: peer
        // addresses are IPv4.
        assert!(
            !MdnsStatus {
                ipv4_bound: false,
                ipv6_bound: true,
                ..base.clone()
            }
            .usable_for_lan()
        );
    }

    #[test]
    fn mdns_status_snapshot_reports_bound_socket() {
        // A live daemon answers a status snapshot, and — because
        // `MdnsDiscovery::new` only succeeds when at least one of
        // the IPv4/IPv6 sockets bound — at least one socket reports
        // bound. A second snapshot works too (the request is
        // one-shot, not a subscription). Skipped, like the other
        // mDNS tests, when the daemon cannot start here.
        let discovery = match MdnsDiscovery::new() {
            Ok(discovery) => discovery,
            Err(e) => {
                eprintln!("skipping mDNS status test: daemon unavailable: {e}");
                return;
            }
        };
        for _ in 0..2 {
            let Some(status) = discovery.daemon_status() else {
                panic!("mDNS daemon did not answer a status snapshot within 2s");
            };
            assert!(!status.daemon_shutdown);
            assert!(
                status.ipv4_bound || status.ipv6_bound,
                "expected a bound socket in {status:?}"
            );
            assert_eq!(
                status.usable_for_lan(),
                status.ipv4_bound && !status.joined_lan_ipv4_interfaces.is_empty()
            );
        }
    }
}
