//! Global peer search: find a peer anywhere in the world by
//! endpoint id, over the mainline DHT (Telegram round, 2026-12-02).
//!
//! This is the search box behind "find a peer by endpoint id": the
//! user pastes or types an endpoint id (64 hex characters), and this
//! module resolves it through the existing [`DhtDiscovery`] — the
//! same signed-pkarr lookup [`Node::find_peer`] uses — to a dialable
//! address, plus the peer's push endpoint when they published one
//! (see `aether-push`). There is no central directory and no server
//! anywhere in this path: the DHT holds signed address records, the
//! lookup verifies the signature against the endpoint id, and all
//! messaging afterwards stays ratchet-encrypted over P2P.
//!
//! Results are honest: an id with no record, or a DHT that cannot
//! be reached, returns `None` — never a fake address, never an
//! error the UI has to explain. Callers that need to distinguish
//! "no record" from "DHT unreachable" should call
//! [`DhtDiscovery::lookup_with_timeout`] directly and read the
//! [`DhtLookup`] outcome; this module is the "give me the peer or
//! nothing" convenience layer for the search UI.
//!
//! [`Node::find_peer`]: crate::node::Node::find_peer
//! [`DhtLookup`]: crate::dht::DhtLookup

use std::str::FromStr as _;
use std::time::Duration;

use aether_push::PushEndpoint;
use iroh::{EndpointAddr, EndpointId, endpoint_info::EndpointInfo};

use crate::dht::{DEFAULT_DHT_LOOKUP_TIMEOUT, DhtDiscovery};

/// What a global search found: the peer's verified dialable
/// address, plus their push endpoint when they published one in
/// the same signed DHT record (so the caller can wake them without
/// a second lookup).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointSearchResult {
    /// The endpoint id that was searched for.
    pub endpoint_id: EndpointId,
    /// Dialable address from the peer's verified signed record.
    pub addr: EndpointAddr,
    /// Push endpoint from the record's user data, when the peer
    /// published one. `None` means they published no push
    /// endpoint, so they can only be reached over P2P directly.
    pub push_endpoint: Option<PushEndpoint>,
    /// Identity fingerprint (64 lowercase hex) from the record's
    /// user data, when the peer published one. The record is
    /// signed by the endpoint key, so this is the endpoint
    /// holder's own assertion — the same trust as a v2 invite's
    /// `?fp=`, unverified until the safety number is checked.
    /// `None` for records published by older builds (or when a
    /// long push segment left no room for the segment).
    pub fingerprint: Option<String>,
}

/// Something that can resolve an endpoint id to its full signed
/// endpoint info (address *and* user data). [`DhtDiscovery`]
/// implements this over the mainline DHT; tests use a fake.
///
/// The trait exists so the search logic is unit-testable without a
/// network: the real path is [`search_by_endpoint_id`], the test
/// path is [`search_with_resolver`].
pub trait EndpointIdResolver {
    /// Resolve `peer` to its endpoint info, giving up after
    /// `timeout`. Returns `None` when the id has no record, the
    /// record is unusable, or the DHT cannot be reached — never a
    /// fabricated info.
    fn resolve_info(
        &self,
        peer: EndpointId,
        timeout: Duration,
    ) -> impl std::future::Future<Output = Option<EndpointInfo>> + Send;
}

impl EndpointIdResolver for DhtDiscovery {
    async fn resolve_info(&self, peer: EndpointId, timeout: Duration) -> Option<EndpointInfo> {
        self.lookup_info_with_timeout(peer, timeout).await
    }
}

/// Parse user input into an endpoint id: 64 hex characters
/// (either case), with surrounding whitespace ignored. Returns
/// `None` for anything else — the search field shows "not
/// found" instead of an error.
#[must_use]
pub fn parse_endpoint_id(text: &str) -> Option<EndpointId> {
    let text = text.trim();
    // Length first: lowercasing an unbounded paste allocates a
    // copy of it before the decoder can reject it.
    if text.len() != 64 {
        return None;
    }
    // iroh's hex decoder is lowercase-only; normalise first so
    // an uppercase paste is not rejected as invalid.
    EndpointId::from_str(&text.to_ascii_lowercase()).ok()
}

/// Search for a peer by endpoint id through `resolver`, giving up
/// after `timeout`. Returns the verified address (+ push endpoint
/// when published), or `None` when the id has no record, the
/// record is unusable, or the DHT cannot be reached.
pub async fn search_with_resolver(
    resolver: &(impl EndpointIdResolver + Sync),
    peer: EndpointId,
    timeout: Duration,
) -> Option<EndpointSearchResult> {
    // Enforce the deadline here, not only in the resolver: a
    // resolver that ignores its timeout must not hang the
    // search UI (or a queued send) forever.
    let info = tokio::time::timeout(timeout, resolver.resolve_info(peer, timeout))
        .await
        .ok()??;
    if info.endpoint_id != peer {
        // The DHT returned a record for a different id: ignore it
        // instead of trusting it (a resolver that verifies
        // signatures should never do this, but the search must not
        // hand the UI an address for the wrong peer).
        return None;
    }
    // User data is dot-joined segments (push, relay capability,
    // identity fingerprint); split before parsing so a relay or
    // fingerprint segment cannot poison the push parse (the
    // whole-value parse this replaces lost the push endpoint
    // whenever a relay segment rode along).
    let user_data = info.user_data().map(|data| data.as_ref().to_string());
    let (push_segment, _relay_segment) = user_data
        .as_deref()
        .map_or((None, None), crate::relay::split_user_data);
    let push_endpoint = push_segment
        .as_deref()
        .and_then(PushEndpoint::from_user_data_str);
    let fingerprint = user_data
        .as_deref()
        .and_then(crate::relay::fingerprint_from_user_data);
    // Rank/filter exactly like the direct DHT lookup: the
    // record is signed, but it can carry the peer's own
    // loopback / link-local / foreign-LAN addresses, which on
    // our network point at unrelated devices. The result is
    // turned into an invite by the caller, so raw addresses
    // must never leave this layer. A record with no dialable
    // address and no relay is a not-found, not a hit.
    let addr = crate::endpoints::rank_endpoint_addr(
        &info.to_endpoint_addr(),
        crate::endpoints::AddrSource::Dht,
        &crate::discovery::local_ipv4_addrs(),
    );
    if addr.ip_addrs().next().is_none() && addr.relay_urls().next().is_none() {
        return None;
    }
    Some(EndpointSearchResult {
        endpoint_id: peer,
        addr,
        push_endpoint,
        fingerprint,
    })
}

/// Search for a peer by endpoint id through the mainline DHT, with
/// the default lookup timeout ([`DEFAULT_DHT_LOOKUP_TIMEOUT`]).
/// Returns the verified address (+ push endpoint when published),
/// or `None` when the id has no record or the DHT cannot be
/// reached — a clean not-found, never an error and never a fake
/// address.
pub async fn search_by_endpoint_id(
    dht: &DhtDiscovery,
    peer: EndpointId,
) -> Option<EndpointSearchResult> {
    search_by_endpoint_id_with_timeout(dht, peer, DEFAULT_DHT_LOOKUP_TIMEOUT).await
}

/// Search for a peer by endpoint id through the mainline DHT,
/// giving up after `timeout`. A short timeout keeps a UI
/// responsive; the result is still honest — `None` on timeout,
/// on no record, or when the DHT cannot be reached.
pub async fn search_by_endpoint_id_with_timeout(
    dht: &DhtDiscovery,
    peer: EndpointId,
    timeout: Duration,
) -> Option<EndpointSearchResult> {
    search_with_resolver(dht, peer, timeout).await
}

/// Search for a peer from the raw text of the search field: parse
/// the endpoint id, then search through `resolver` with the default
/// timeout. Unparseable text is a clean not-found (`None`), not an
/// error.
pub async fn search_by_endpoint_id_text(
    resolver: &(impl EndpointIdResolver + Sync),
    text: &str,
) -> Option<EndpointSearchResult> {
    let peer = parse_endpoint_id(text)?;
    search_with_resolver(resolver, peer, DEFAULT_DHT_LOOKUP_TIMEOUT).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_push::PushEndpoint;
    use iroh::SecretKey;

    /// A fake resolver for network-free unit tests: returns the
    /// info it was built with (or `None`, for the not-found case).
    struct FakeResolver {
        info: Option<EndpointInfo>,
    }

    impl EndpointIdResolver for FakeResolver {
        fn resolve_info(
            &self,
            _peer: EndpointId,
            _timeout: Duration,
        ) -> impl std::future::Future<Output = Option<EndpointInfo>> + Send {
            std::future::ready(self.info.clone())
        }
    }

    fn info_for(secret: &SecretKey, push: Option<&PushEndpoint>) -> EndpointInfo {
        info_with_user_data(
            secret,
            push.and_then(PushEndpoint::to_user_data_string).as_deref(),
        )
    }

    fn info_with_user_data(secret: &SecretKey, user_data: Option<&str>) -> EndpointInfo {
        use std::str::FromStr as _;

        use iroh::{address_lookup::EndpointData, endpoint_info::UserData};
        let addr =
            EndpointAddr::new(secret.public()).with_ip_addr("93.184.216.10:12345".parse().unwrap());
        let mut data = EndpointData::from_iter(
            addr.ip_addrs()
                .map(|socket| iroh::TransportAddr::Ip(*socket)),
        );
        if let Some(user_data) = user_data {
            data.set_user_data(Some(UserData::from_str(user_data).unwrap()));
        }
        EndpointInfo::from_parts(secret.public(), data)
    }

    #[test]
    fn parse_endpoint_id_accepts_hex_and_trims() {
        let secret = SecretKey::generate();
        let hex = secret.public().to_string();
        assert_eq!(parse_endpoint_id(&hex), Some(secret.public()));
        assert_eq!(
            parse_endpoint_id(&format!("  {hex}\n")),
            Some(secret.public())
        );
        assert_eq!(
            parse_endpoint_id(&hex.to_ascii_uppercase()),
            Some(secret.public())
        );
        assert_eq!(parse_endpoint_id(""), None);
        assert_eq!(parse_endpoint_id("not-an-id"), None);
        assert_eq!(parse_endpoint_id(&"zz".repeat(32)), None);
        assert_eq!(parse_endpoint_id(&"00".repeat(31)), None);
    }

    #[tokio::test]
    async fn search_returns_address_and_push_endpoint() {
        let secret = SecretKey::generate();
        let push = PushEndpoint::UnifiedPush {
            url: "https://ntfy.example.com/aether-abc123".into(),
        };
        let resolver = FakeResolver {
            info: Some(info_for(&secret, Some(&push))),
        };
        let found = search_with_resolver(&resolver, secret.public(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(found.endpoint_id, secret.public());
        assert_eq!(found.addr.ip_addrs().count(), 1);
        assert_eq!(found.push_endpoint.as_ref(), Some(&push));
    }

    #[tokio::test]
    async fn search_without_push_endpoint_is_still_a_hit() {
        let secret = SecretKey::generate();
        let resolver = FakeResolver {
            info: Some(info_for(&secret, None)),
        };
        let found = search_with_resolver(&resolver, secret.public(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(found.push_endpoint, None);
        // Old record (no fingerprint segment): None, never
        // invented.
        assert_eq!(found.fingerprint, None);
        assert_eq!(found.addr.ip_addrs().count(), 1);
    }

    #[tokio::test]
    async fn search_returns_fingerprint_alongside_push() {
        let secret = SecretKey::generate();
        let push = PushEndpoint::UnifiedPush {
            url: "https://ntfy.example.com/aether-abc123".into(),
        };
        let fingerprint = "cd".repeat(32);
        let user_data = crate::relay::combine_user_data_with_fingerprint(
            push.to_user_data_string().as_deref(),
            None,
            Some(&fingerprint),
        )
        .unwrap();
        let resolver = FakeResolver {
            info: Some(info_with_user_data(&secret, Some(&user_data))),
        };
        let found = search_with_resolver(&resolver, secret.public(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(found.fingerprint.as_deref(), Some(fingerprint.as_str()));
        assert_eq!(found.push_endpoint.as_ref(), Some(&push));
        // Fingerprint-only record: still a hit, push stays None
        // (the fingerprint segment is not a push endpoint).
        let user_data =
            crate::relay::combine_user_data_with_fingerprint(None, None, Some(&fingerprint))
                .unwrap();
        let resolver = FakeResolver {
            info: Some(info_with_user_data(&secret, Some(&user_data))),
        };
        let found = search_with_resolver(&resolver, secret.public(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(found.fingerprint.as_deref(), Some(fingerprint.as_str()));
        assert_eq!(found.push_endpoint, None);
        // Malformed fingerprint segment: dropped, not half-parsed,
        // and the hit itself survives.
        let resolver = FakeResolver {
            info: Some(info_with_user_data(&secret, Some("yzfp1-AAAA"))),
        };
        let found = search_with_resolver(&resolver, secret.public(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(found.fingerprint, None);
    }

    #[tokio::test]
    async fn search_not_found_is_none_not_an_error() {
        let resolver = FakeResolver { info: None };
        assert_eq!(
            search_with_resolver(
                &resolver,
                SecretKey::generate().public(),
                Duration::from_secs(5)
            )
            .await,
            None
        );
        // Unparseable search text is a clean not-found too; the
        // resolver is never even consulted.
        let resolver = FakeResolver { info: None };
        assert_eq!(search_by_endpoint_id_text(&resolver, "hello").await, None);
        assert_eq!(search_by_endpoint_id_text(&resolver, "").await, None);
    }

    #[tokio::test]
    async fn search_rejects_a_record_for_the_wrong_id() {
        let secret = SecretKey::generate();
        let other = SecretKey::generate();
        let resolver = FakeResolver {
            info: Some(info_for(&secret, None)),
        };
        // The resolver returned a record for `secret`, but the
        // search asked for `other`: the result must be `None`,
        // never an address for the wrong peer.
        assert_eq!(
            search_with_resolver(&resolver, other.public(), Duration::from_secs(5)).await,
            None
        );
    }

    #[tokio::test]
    async fn search_loopback_only_record_is_not_a_hit() {
        // A signed record carrying only loopback must not be
        // handed to the UI/invite layer as a dialable peer.
        use iroh::address_lookup::EndpointData;
        let secret = SecretKey::generate();
        let socket: std::net::SocketAddr = "127.0.0.1:42420".parse().unwrap();
        let data = EndpointData::from_iter([iroh::TransportAddr::Ip(socket)]);
        let resolver = FakeResolver {
            info: Some(EndpointInfo::from_parts(secret.public(), data)),
        };
        assert_eq!(
            search_with_resolver(&resolver, secret.public(), Duration::from_secs(5)).await,
            None
        );
    }

    #[tokio::test]
    #[ignore = "live DHT test: needs real network access to the public mainline DHT (the sandbox has none). Run with `cargo test -p aether-p2p -- --ignored search::tests::live_dht` on a host with internet."]
    async fn live_dht_publish_then_search_round_trip() {
        // Strict when run: a lookup that cannot reach the DHT
        // fails the test instead of passing vacuously, because an
        // ignored test that always passes proves nothing.
        let secret = SecretKey::generate();
        let publisher = DhtDiscovery::with_secret(secret.clone(), false).unwrap();
        let searcher = DhtDiscovery::new().unwrap();
        let socket: std::net::SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let data = iroh::address_lookup::EndpointData::from_iter([iroh::TransportAddr::Ip(socket)]);
        publisher.publish(&data);
        let peer = secret.public();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
        loop {
            if let Some(found) =
                search_by_endpoint_id_with_timeout(&searcher, peer, Duration::from_secs(10)).await
            {
                assert_eq!(found.endpoint_id, peer);
                assert!(
                    found.addr.ip_addrs().any(|addr| *addr == socket),
                    "searched address must carry the published socket, got {:?}",
                    found.addr
                );
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "live DHT test: published record for {peer} was not resolvable within 90s — the public DHT is unreachable from this host"
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
}
