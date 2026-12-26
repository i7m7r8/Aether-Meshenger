//! Peer discovery: online-first, no central directory.
//!
//! Discovery is:
//! 1. **Manual exchange** — a peer shares an invite (an `EndpointAddr`
//!    encoded as text / QR code). The recipient pastes it and dials
//!    directly. This works on any network, with no server at all.
//! 2. **Known-peer cache** — peers you have talked to before are kept
//!    locally (in `aether-store`) with their last-known direct addresses.
//! 3. **Public DHT** — worldwide lookup by endpoint id over the
//!    BitTorrent mainline DHT (see `crate::dht` / `crate::rendezvous`).
//!    There is no LAN/`mDNS` discovery: the app is online-only.
//!
//! `Discovery::find` returns only peers it actually knows about;
//! nothing here is faked.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aether_push::PushEndpoint;
use iroh::{EndpointAddr, EndpointId};
use serde::{Deserialize, Serialize};
use tracing::warn;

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
    // every dial ranking, and `getifaddrs` per dial is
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

/// Global IPv6 addresses of local interfaces (for relay
/// announce candidates). Empty when none / unreadable.
#[must_use]
pub fn local_ipv6_addrs() -> Vec<std::net::Ipv6Addr> {
    match if_addrs::get_if_addrs() {
        Ok(interfaces) => interfaces
            .into_iter()
            .filter(|iface| !iface.is_loopback())
            .filter_map(|iface| match iface.addr {
                if_addrs::IfAddr::V6(v6) => Some(v6.ip),
                if_addrs::IfAddr::V4(_) => None,
            })
            .filter(|ip| (ip.segments()[0] & 0xe000) == 0x2000)
            .collect(),
        Err(_) => Vec::new(),
    }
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
    /// plus KEM public keys), when shared via a v2 invite.
    /// `None` means no fingerprint was exchanged yet, so no safety
    /// number can be computed for this peer.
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

/// Peers kept in the known-peer cache. Endpoint ids are free to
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
        // Sanitize untrusted sightings (discovery sightings are unauthenticated;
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
                crate::endpoints::AddrSource::Stored,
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
            crate::endpoints::AddrSource::Stored,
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
    ///   `aether2:<endpoint-id-hex>[@<ip:port>,<ip:port>]?fp=<fingerprint-hex>`
    ///   (legacy `#<fingerprint-hex>` still parses)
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
        // Fingerprint section: current form is `?fp=<hex>`
        // (fragment-safe: a `#<hex>` tail is a URL fragment and
        // messengers/linkifiers that URL-ify shared text can
        // strip it, which used to make the whole v2 invite
        // unparseable). The legacy `#<hex>` form still parses
        // (invites already shared / persisted in known-peers).
        // Both present must agree — a disagreement is tampering,
        // never a choice between two pins.
        let (before_fragment, fragment_part) = match body.split_once('#') {
            Some((main, fingerprint)) => (main, Some(fingerprint)),
            None => (body, None),
        };
        let (main, query_part) = match before_fragment.split_once("?fp=") {
            Some((main, fingerprint)) => (main, Some(fingerprint)),
            None => (before_fragment, None),
        };
        let fingerprint_part = match (query_part, fragment_part) {
            (Some(query), Some(fragment)) => {
                let query_fp = query.split(';').next().unwrap_or_default();
                let fragment_fp = fragment.split(';').next().unwrap_or_default();
                if !query_fp.eq_ignore_ascii_case(fragment_fp) {
                    return Err(crate::P2pError::InvalidAddress(
                        "invite carries two different identity fingerprints".to_string(),
                    ));
                }
                Some(query)
            }
            (Some(query), None) => Some(query),
            (None, fragment) => fragment,
        };
        // The fingerprint section is the fingerprint plus optional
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
                    "v2 invite is missing its identity fingerprint (?fp= or legacy #)".to_string(),
                ));
            }
            (false, Some(_)) => {
                return Err(crate::P2pError::InvalidAddress(
                    "invite has a fingerprint section but no 'aether2:' prefix".to_string(),
                ));
            }
            (false, None) => None,
        };
        let addr = Self::parse_invite_addr(main)?;
        Ok(ParsedInvite {
            addr,
            identity_fingerprint,
            push_endpoint,
        })
    }

    // Endpoint id + optional `@addr,addr` tail of an invite.
    fn parse_invite_addr(main: &str) -> crate::Result<EndpointAddr> {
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
        Ok(addr)
    }

    /// Build an invite string for `addr`. With a fingerprint this
    /// produces the v2 format (`aether2:<id>[@addrs]?fp=<fingerprint>`,
    /// fragment-safe; legacy `#<fingerprint>` still parses);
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
    /// `aether2:<id>[@addrs]?fp=<fingerprint>;push=<base64url>`.
    /// The push segment is only added to v2 invites (it hangs off
    /// the fingerprint section, which v1 invites do not have) and only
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
            crate::endpoints::AddrSource::Stored,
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
                // `?fp=`, never `#<fp>`: `#` starts a URL
                // fragment, and share paths that URL-ify the
                // invite text can strip the fragment — losing
                // the fingerprint (and the whole v2 parse).
                // Legacy `#` invites still parse above.
                format!(
                    "{INVITE_V2_PREFIX}{base}?fp={}{push_suffix}",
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

#[cfg(test)]
mod tests {
    use super::*;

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
        // Without a push endpoint there is no push segment.
        let plain = KnownPeerCache::format_invite(&addr, Some(&fingerprint));
        assert!(!plain.contains(";push="));
        assert_eq!(
            KnownPeerCache::parse_invite_full(&plain)
                .unwrap()
                .push_endpoint,
            None
        );
        // A v1 invite (no fingerprint) cannot carry a push
        // segment: the segment hangs off the fingerprint section.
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
        assert!(invite.ends_with(&format!("?fp={fingerprint}")));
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
    fn invite_fingerprint_survives_fragment_stripping_and_legacy_parses() {
        // Regression guard: the fingerprint used to ride in a
        // `#<hex>` URL fragment; a messenger/linkifier that
        // URL-ifies shared invite text can strip the fragment,
        // after which the v2 invite no longer parses at all.
        // Emitted invites must contain no '#' and must parse
        // identically after a fragment-stripper has run.
        let fingerprint = "cd".repeat(32);
        let addr = EndpointAddr::new("00".repeat(32).parse().unwrap())
            .with_ip_addr("127.0.0.1:12345".parse().unwrap());
        let invite = KnownPeerCache::format_invite(&addr, Some(&fingerprint));
        assert!(!invite.contains('#'), "{invite}");
        let stripped = invite.split('#').next().unwrap();
        assert_eq!(
            KnownPeerCache::parse_invite_full(stripped)
                .unwrap()
                .identity_fingerprint
                .as_deref(),
            Some(fingerprint.as_str())
        );
        // Legacy `#<hex>` invites (already shared/persisted)
        // still parse with the same fingerprint.
        let legacy = format!("aether2:{}@127.0.0.1:12345#{fingerprint}", "00".repeat(32));
        assert_eq!(
            KnownPeerCache::parse_invite_full(&legacy)
                .unwrap()
                .identity_fingerprint
                .as_deref(),
            Some(fingerprint.as_str())
        );
        // A fragment-stripped legacy invite fails loudly (v2
        // without fingerprint), never silently fingerprint-less.
        let stripped_legacy = legacy.split('#').next().unwrap();
        assert!(KnownPeerCache::parse_invite_full(stripped_legacy).is_err());
        // Both sections present but disagreeing = tampering.
        let both = format!("{invite}#{}", "ab".repeat(32));
        assert!(KnownPeerCache::parse_invite_full(&both).is_err());
        // Fingerprint section without the v2 prefix is rejected
        // in the new form too.
        assert!(
            KnownPeerCache::parse_invite_full(&format!("{}?fp={fingerprint}", "00".repeat(32)))
                .is_err()
        );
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
    fn merge_peer_unions_addresses() {
        let mut cache = KnownPeerCache::new();
        let id: EndpointId = "22".repeat(32).parse().unwrap();
        cache.note_seen(PeerInfo {
            id,
            direct_addresses: vec!["127.0.0.1:1111".parse().unwrap()],
            display_name: Some("Bob".into()),
            identity_fingerprint: None,
            last_seen_millis: 10,
        });
        cache.merge_peer(PeerInfo {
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
}
