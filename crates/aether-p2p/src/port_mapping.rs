//! Router port mapping (`UPnP` IGD + NAT-PMP) in pure Rust.
//!
//! Clean-room mechanism note (Jami/dhtnet analysis, 2026-12-21):
//! Jami's ICE transport gathers host, server-reflexive (STUN),
//! relayed (TURN) and `UPnP`/NAT-PMP mapped candidates, with a
//! mapping state machine (pending → in-progress → open/failed),
//! lease renewal before expiry, and release on shutdown.
//! Aether already has STUN reflexive discovery (`stun`) and a
//! consenting volunteer relay instead of a TURN server (no
//! central server by design). The missing piece was the router
//! mapping candidate: on home Wi-Fi (the common case where the
//! phone is behind one NAT the user owns), an IGD/NAT-PMP
//! mapping turns the canonical UDP port into a stable,
//! publicly dialable address — no hole-punch timing, no spray.
//! Behind carrier CGNAT there is no IGD to talk to and this
//! module honestly returns `None`; STUN/relay paths carry on.
//!
//! No new dependencies: SSDP + SOAP over tokio UDP/TCP, and
//! NAT-PMP (RFC 6886) over UDP. Everything is bounded
//! (timeouts, response caps) and best-effort: a mapping is an
//! extra candidate, never a requirement.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

/// How a mapping was obtained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingProtocol {
    /// `UPnP` Internet Gateway Device (SSDP + SOAP).
    UpnpIgd,
    /// NAT-PMP (RFC 6886), also spoken by many PCP gateways
    /// for the basic mapping request.
    NatPmp,
    // slice8: PCP (RFC 6887) MAP opcode.
    /// Port Control Protocol (RFC 6887).
    Pcp,
}

// slice8: double-NAT / CGNAT external-address classification.
/// What the router's "external" address actually is. A home
/// router behind an ISP CGNAT or a second router reports a
/// private/CGNAT external address: the mapping it created is
/// real on the parent network but dead from the internet.
/// Ranking such a candidate first (it used to be published
/// ahead of every STUN sample) burns the dial budget on an
/// address no remote peer can reach, so callers publish /
/// rank only `Public` mappings first and demote the rest
/// behind reflexive candidates (never delete the fact: the
/// status UI names double-NAT honestly, and a peer on the
/// parent LAN can still use it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalClass {
    /// Globally routable: publish and rank as mapped.
    Public,
    /// 100.64/10 shared address space: ISP CGNAT upstream.
    Cgnat,
    /// RFC1918 / link-local: a second router upstream
    /// (double NAT).
    Private,
    /// Loopback/unspecified/multicast/documentation/reserved:
    /// never dialable, drop outright.
    Unusable,
}

impl ExternalClass {
    /// Only a public mapping may be advertised as the
    /// stable mapped candidate.
    #[must_use]
    pub const fn is_publishable(self) -> bool {
        matches!(self, Self::Public)
    }
    /// Stable machine code for diagnostics/status.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Cgnat => "cgnat",
            Self::Private => "double-nat",
            Self::Unusable => "unusable",
        }
    }
}

/// Classify a router-reported external IPv4 address.
#[must_use]
pub fn classify_external(ip: Ipv4Addr) -> ExternalClass {
    let o = ip.octets();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || matches!(o, [0 | 240..=255, ..] | [198, 18..=19, ..])
        || matches!(&o[..3], [192, 0, 2] | [198, 51, 100] | [203, 0, 113])
        || matches!(o, [192, 0, 0, 0..=7])
    {
        ExternalClass::Unusable
    } else if o[0] == 100 && (64..128).contains(&o[1]) {
        ExternalClass::Cgnat
    } else if ip.is_private() || ip.is_link_local() {
        ExternalClass::Private
    } else {
        ExternalClass::Public
    }
}

// slice8: IPv6 external classification.
/// Classify a router-reported external IPv6 address, same
/// contract as [`classify_external`].
#[must_use]
pub fn classify_external_v6(ip: std::net::Ipv6Addr) -> ExternalClass {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_external(v4);
    }
    let seg = ip.segments();
    if seg[0] & 0xffc0 == 0xfe80 || seg[0] & 0xfe00 == 0xfc00 {
        // Link-local fe80::/10, unique-local fc00::/7 (the
        // IPv6 double-NAT shape).
        ExternalClass::Private
    } else if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || seg[..2] == [0x2001, 0x0db8]
    // documentation
    {
        ExternalClass::Unusable
    } else {
        ExternalClass::Public
    }
}

/// A live router mapping for one internal UDP port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortMapping {
    /// Publicly dialable address the router forwards to us.
    pub external: SocketAddr,
    /// Internal port the mapping forwards to.
    pub internal_port: u16,
    /// Protocol that created it.
    pub protocol: MappingProtocol,
    /// Lease granted by the router (seconds). Zero from an IGD
    /// means "until deleted"; we still renew on a schedule so a
    /// router reboot is noticed.
    pub lease_secs: u32,
}

impl PortMapping {
    /// Class of the external address (see [`ExternalClass`]).
    /// slice8: external class of this mapping. IPv6 is
    /// classified too — a ULA/link-local "external" address
    /// must demote exactly like RFC1918, never publish as
    /// public by default.
    #[must_use]
    pub fn external_class(&self) -> ExternalClass {
        match self.external.ip() {
            IpAddr::V4(ip) => classify_external(ip),
            IpAddr::V6(ip) => classify_external_v6(ip),
        }
    }

    /// When to renew: half the lease, clamped to [60s, 30min]
    /// so short leases renew in time and permanent mappings
    /// are still re-checked after router reboots.
    #[must_use]
    pub fn renewal_delay(&self) -> Duration {
        let half = u64::from(self.lease_secs) / 2;
        Duration::from_secs(half.clamp(60, 1800))
    }
}

/// Default lease we ask for (1 hour): long enough to be
/// stable, short enough that a crashed app's mapping lapses.
pub const DEFAULT_LEASE_SECS: u32 = 3600;

// ----------------------------------------------------------------
// NAT-PMP (RFC 6886)
// ----------------------------------------------------------------

const NATPMP_PORT: u16 = 5351;
const NATPMP_OP_EXTERNAL: u8 = 0;
const NATPMP_OP_UDP: u8 = 1;

/// Build a NAT-PMP mapping request (version 0). A zero
/// `lifetime_secs` deletes the mapping.
#[must_use]
pub fn natpmp_mapping_request(
    internal_port: u16,
    external_port: u16,
    lifetime_secs: u32,
) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[1] = NATPMP_OP_UDP;
    out[4..6].copy_from_slice(&internal_port.to_be_bytes());
    out[6..8].copy_from_slice(&external_port.to_be_bytes());
    out[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
    out
}

/// Build a NAT-PMP external-address request.
#[must_use]
pub fn natpmp_external_request() -> [u8; 2] {
    [0, NATPMP_OP_EXTERNAL]
}

/// Parse a NAT-PMP mapping response: (external port, lifetime).
/// `None` for malformed or error responses — never guesses.
#[must_use]
pub fn parse_natpmp_mapping_response(bytes: &[u8], internal_port: u16) -> Option<(u16, u32)> {
    if bytes.len() < 16 || bytes[0] != 0 || bytes[1] != 128 + NATPMP_OP_UDP {
        return None;
    }
    let result = u16::from_be_bytes(bytes[2..4].try_into().ok()?);
    if result != 0 {
        return None;
    }
    let internal = u16::from_be_bytes(bytes[8..10].try_into().ok()?);
    if internal != internal_port {
        return None;
    }
    let external = u16::from_be_bytes(bytes[10..12].try_into().ok()?);
    let lifetime = u32::from_be_bytes(bytes[12..16].try_into().ok()?);
    if external == 0 || lifetime == 0 {
        return None;
    }
    Some((external, lifetime))
}

/// Parse a NAT-PMP external-address response.
#[must_use]
pub fn parse_natpmp_external_response(bytes: &[u8]) -> Option<Ipv4Addr> {
    if bytes.len() < 12 || bytes[0] != 0 || bytes[1] != 128 + NATPMP_OP_EXTERNAL {
        return None;
    }
    if u16::from_be_bytes(bytes[2..4].try_into().ok()?) != 0 {
        return None;
    }
    let ip = Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[8..12]).ok()?);
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    Some(ip)
}

/// Ask the default gateway for a NAT-PMP UDP mapping.
/// `gateway` is the LAN default route; callers that cannot
/// determine it skip this path (`UPnP` discovery needs no
/// gateway knowledge). Retransmits with RFC 6886 backoff,
/// bounded by `timeout`.
pub async fn natpmp_map(
    gateway: Ipv4Addr,
    internal_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<PortMapping> {
    natpmp_map_suggested(gateway, internal_port, internal_port, lease_secs, timeout).await
}
// slice8 R2: renewal re-suggests the assigned external port
// so the published address does not churn each lease.
pub async fn natpmp_map_suggested(
    gateway: Ipv4Addr,
    internal_port: u16,
    suggested_external: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<PortMapping> {
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .ok()?;
    let gw = SocketAddr::from((gateway, NATPMP_PORT));
    socket.connect(gw).await.ok()?;
    let deadline = Instant::now() + timeout.min(Duration::from_secs(30));
    // External address first (also proves the gateway speaks
    // NAT-PMP at all), then the mapping request.
    let external_ip = natpmp_exchange(&socket, &natpmp_external_request(), deadline)
        .await
        .and_then(|b| parse_natpmp_external_response(&b))?;
    let request = natpmp_mapping_request(internal_port, suggested_external, lease_secs); // slice8 R2
    let reply = natpmp_exchange(&socket, &request, deadline).await?;
    let (external_port, lifetime) = parse_natpmp_mapping_response(&reply, internal_port)?;
    Some(PortMapping {
        external: SocketAddr::from((external_ip, external_port)),
        internal_port,
        protocol: MappingProtocol::NatPmp,
        lease_secs: lifetime,
    })
}

/// Delete a NAT-PMP mapping (lifetime 0), best-effort.
pub async fn natpmp_unmap(gateway: Ipv4Addr, internal_port: u16) {
    if let Ok(socket) = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await
        && socket
            .connect(SocketAddr::from((gateway, NATPMP_PORT)))
            .await
            .is_ok()
    {
        let _ = socket
            .send(&natpmp_mapping_request(internal_port, 0, 0))
            .await;
    }
}

async fn natpmp_exchange(
    socket: &tokio::net::UdpSocket,
    request: &[u8],
    deadline: Instant,
) -> Option<Vec<u8>> {
    let mut wait = Duration::from_millis(250);
    let mut buf = [0u8; 64];
    loop {
        if Instant::now() >= deadline {
            return None;
        }
        socket.send(request).await.ok()?;
        match tokio::time::timeout(wait, socket.recv(&mut buf)).await {
            Ok(Ok(n)) => return Some(buf[..n].to_vec()),
            _ => {
                wait = (wait * 2).min(Duration::from_secs(4));
            }
        }
    }
}

// ----------------------------------------------------------------
// slice8: PCP (RFC 6887) MAP
// ----------------------------------------------------------------

/// PCP MAP request (version 2, opcode 1): 24-byte common
/// header + 36-byte MAP payload. `client` is our LAN IPv4
/// (sent as IPv4-mapped IPv6); nonce distinguishes our
/// mapping so a reply cannot be matched to another client's.
#[must_use]
pub fn pcp_map_request(
    client: Ipv4Addr,
    nonce: [u8; 12],
    internal_port: u16,
    external_port: u16,
    lifetime_secs: u32,
) -> [u8; 60] {
    let mut out = [0u8; 60];
    out[0] = 2; // version
    out[1] = 1; // MAP opcode, request (R=0)
    out[4..8].copy_from_slice(&lifetime_secs.to_be_bytes());
    out[18] = 0xff;
    out[19] = 0xff;
    out[20..24].copy_from_slice(&client.octets());
    out[24..36].copy_from_slice(&nonce);
    out[36] = 17; // UDP
    out[40..42].copy_from_slice(&internal_port.to_be_bytes());
    out[42..44].copy_from_slice(&external_port.to_be_bytes());
    // Suggested external address: unspecified (server picks).
    out
}

/// Parse a PCP MAP response: (assigned external addr,
/// lifetime). Rejects errors, nonce mismatch, wrong internal
/// port — never guesses an assigned port.
#[must_use]
pub fn parse_pcp_map_response(
    bytes: &[u8],
    nonce: &[u8; 12],
    internal_port: u16,
) -> Option<(SocketAddr, u32)> {
    if bytes.len() < 60 || bytes[0] != 2 || bytes[1] != 0x81 || bytes[3] != 0 {
        return None;
    }
    if &bytes[24..36] != nonce || bytes[36] != 17 {
        return None;
    }
    let lifetime = u32::from_be_bytes(bytes[4..8].try_into().ok()?);
    let internal = u16::from_be_bytes(bytes[40..42].try_into().ok()?);
    let external_port = u16::from_be_bytes(bytes[42..44].try_into().ok()?);
    if internal != internal_port || external_port == 0 || lifetime == 0 {
        return None;
    }
    // Assigned external address: IPv4-mapped IPv6 in last 16.
    if bytes[44..54] != [0; 10] || bytes[54] != 0xff || bytes[55] != 0xff {
        return None;
    }
    let ip = Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[56..60]).ok()?);
    if classify_external(ip) == ExternalClass::Unusable {
        return None;
    }
    Some((SocketAddr::from((ip, external_port)), lifetime))
}

/// Ask the gateway for a PCP UDP mapping. The assigned
/// external port may differ from the request (conflict) —
/// the assigned port is what gets published.
pub async fn pcp_map(
    gateway: Ipv4Addr,
    client: Ipv4Addr,
    internal_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<PortMapping> {
    pcp_map_with(
        gateway,
        client,
        internal_port,
        internal_port,
        pcp_nonce(internal_port),
        lease_secs,
        timeout,
    )
    .await
    .map(|(m, _)| m)
}
// slice8 R2: nonce is the mapping identity (RFC 6887) —
// renewal/unmap MUST reuse it or the server creates a second
// mapping / deletes nothing. Returns the nonce to store.
pub async fn pcp_map_with(
    gateway: Ipv4Addr,
    client: Ipv4Addr,
    internal_port: u16,
    suggested_external: u16,
    nonce: [u8; 12],
    lease_secs: u32,
    timeout: Duration,
) -> Option<(PortMapping, [u8; 12])> {
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .ok()?;
    socket
        .connect(SocketAddr::from((gateway, NATPMP_PORT)))
        .await
        .ok()?;
    let deadline = Instant::now() + timeout.min(Duration::from_secs(30));
    let request = pcp_map_request(client, nonce, internal_port, suggested_external, lease_secs);
    let reply = natpmp_exchange(&socket, &request, deadline).await?;
    let (external, lifetime) = parse_pcp_map_response(&reply, &nonce, internal_port)?;
    Some((
        PortMapping {
            external,
            internal_port,
            protocol: MappingProtocol::Pcp,
            lease_secs: lifetime,
        },
        nonce,
    ))
}

/// Delete a PCP mapping (lifetime 0), best-effort.
pub async fn pcp_unmap(gateway: Ipv4Addr, client: Ipv4Addr, internal_port: u16) {
    pcp_unmap_with(gateway, client, internal_port, 0, pcp_nonce(internal_port)).await;
}
// slice8 R2: delete with stored nonce + assigned port.
pub async fn pcp_unmap_with(
    gateway: Ipv4Addr,
    client: Ipv4Addr,
    internal_port: u16,
    assigned_external: u16,
    nonce: [u8; 12],
) {
    if let Ok(socket) = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await
        && socket
            .connect(SocketAddr::from((gateway, NATPMP_PORT)))
            .await
            .is_ok()
    {
        let _ = socket
            .send(&pcp_map_request(
                client,
                nonce,
                internal_port,
                assigned_external,
                0,
            ))
            .await;
    }
}

fn pcp_nonce(internal_port: u16) -> [u8; 12] {
    // slice8 R2: unpredictable nonce (was time+port+pid —
    // guessable, so a LAN attacker could delete/steal the
    // mapping). OS randomness via /dev/urandom (Linux/
    // Android); fallback mixes RandomState's OS-seeded keys.
    let mut nonce = [0u8; 12];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read as _;
        if f.read_exact(&mut nonce).is_ok() {
            return nonce;
        }
    }
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher as _, Hasher as _};
    let mut h = RandomState::new().build_hasher();
    h.write_u16(internal_port);
    h.write_u64(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)),
    );
    nonce[..8].copy_from_slice(&h.finish().to_be_bytes());
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u32(std::process::id());
    nonce[8..].copy_from_slice(&h2.finish().to_be_bytes()[4..]);
    nonce
}

// ----------------------------------------------------------------
// UPnP IGD (SSDP discovery + SOAP control)
// ----------------------------------------------------------------

const SSDP_ADDR: &str = "239.255.255.250:1900";
const IGD_WANIP: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const IGD_WANPPP: &str = "urn:schemas-upnp-org:service:WANPPPConnection:1";
// slice8: IGDv2 service URNs (AddAnyPortMapping lives here).
const IGD_WANIP2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const IGD_WANPPP2: &str = "urn:schemas-upnp-org:service:WANPPPConnection:2";

/// SSDP M-SEARCH for an Internet Gateway Device.
#[must_use]
pub fn ssdp_search_request() -> String {
    ssdp_search_request_for(1)
}

// slice8: SSDP search for a specific IGD version.
#[must_use]
pub fn ssdp_search_request_for(version: u8) -> String {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {SSDP_ADDR}\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:{version}\r\n\r\n"
    )
}

/// Extract the `LOCATION` description URL from an SSDP reply.
#[must_use]
pub fn parse_ssdp_location(reply: &str) -> Option<String> {
    for line in reply.lines() {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("location")
        {
            let url = value.trim().to_string();
            if url.starts_with("http://") && url.len() <= 512 {
                return Some(url);
            }
            return None;
        }
    }
    None
}

// slice8: prefixed-tag extraction.
/// Extract a tag's text, tolerating a namespace prefix
/// (`<u:controlURL>` as some routers emit). First match wins.
#[must_use]
pub fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let mut search_from = 0;
    while let Some(open) = xml[search_from..].find('<') {
        let open = search_from + open;
        let rest = &xml[open + 1..];
        let Some(close) = rest.find('>') else { break };
        let name = rest[..close].trim();
        let local = name.rsplit(':').next().unwrap_or(name);
        if local == tag && !name.starts_with('/') {
            let after = &rest[close + 1..];
            // Closing tag, prefixed or not.
            let mut end_search = 0;
            while let Some(end_open) = after[end_search..].find("</") {
                let end_open = end_search + end_open;
                let end_rest = &after[end_open + 2..];
                let Some(end_close) = end_rest.find('>') else {
                    break;
                };
                let end_name = end_rest[..end_close].trim();
                if end_name.rsplit(':').next().unwrap_or(end_name) == tag {
                    return Some(after[..end_open].trim().to_string());
                }
                end_search = end_open + 2;
            }
            return None;
        }
        search_from = open + 1;
    }
    None
}

/// Find the WANIP/WANPPP control URL in a device description.
/// Returns (service type, control path-or-URL).
#[must_use]
pub fn parse_igd_control_url(description_xml: &str) -> Option<(String, String)> {
    for service in [IGD_WANIP2, IGD_WANPPP2, IGD_WANIP, IGD_WANPPP] {
        // slice8: prefer v2
        if let Some(pos) = description_xml.find(service) {
            let rest = &description_xml[pos..];
            // Bound the search to this service's block: a
            // service entry without a controlURL must not
            // steal the next service's control endpoint.
            let block_end = ["</service>", "<service>"]
                .iter()
                .filter_map(|marker| rest[service.len()..].find(marker))
                .min()
                .map_or(rest.len(), |end| end + service.len());
            if let Some(url) = extract_tag(&rest[..block_end], "controlURL")
                && !url.is_empty()
                && url.len() <= 512
                && !url.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                // slice8 R2: relative controlURL
                // resolves against <URLBase> when present.
                if !url.starts_with("http://")
                    && !url.starts_with('/')
                    && let Some(base) = parse_url_base(description_xml)
                {
                    return Some((
                        service.to_string(),
                        format!("{}/{}", base.trim_end_matches('/'), url),
                    ));
                }
                return Some((service.to_string(), url));
            }
        }
    }
    None
}

// slice8 R2: <URLBase>http://192.168.1.1:5000/</URLBase>
#[must_use]
pub fn parse_url_base(description_xml: &str) -> Option<String> {
    let base = extract_tag(description_xml, "URLBase")?;
    (base.starts_with("http://") && base.len() <= 512).then_some(base)
}

/// SOAP body for `AddPortMapping` (UDP).
#[must_use]
pub fn soap_add_port_mapping(
    service: &str,
    external_port: u16,
    internal_port: u16,
    internal_client: Ipv4Addr,
    lease_secs: u32,
    description: &str,
) -> String {
    format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:AddPortMapping xmlns:u=\"{service}\"><NewRemoteHost></NewRemoteHost><NewExternalPort>{external_port}</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>{internal_port}</NewInternalPort><NewInternalClient>{internal_client}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{description}</NewPortMappingDescription><NewLeaseDuration>{lease_secs}</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>"
    )
}

/// SOAP body for `DeletePortMapping` (UDP).
#[must_use]
pub fn soap_delete_port_mapping(service: &str, external_port: u16) -> String {
    format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:DeletePortMapping xmlns:u=\"{service}\"><NewRemoteHost></NewRemoteHost><NewExternalPort>{external_port}</NewExternalPort><NewProtocol>UDP</NewProtocol></u:DeletePortMapping></s:Body></s:Envelope>"
    )
}

/// SOAP body for `GetExternalIPAddress`.
#[must_use]
pub fn soap_get_external_ip(service: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:GetExternalIPAddress xmlns:u=\"{service}\"></u:GetExternalIPAddress></s:Body></s:Envelope>"
    )
}

// slice8: AddAnyPortMapping (IGDv2) + SOAP fault codes.
/// SOAP body for `AddAnyPortMapping` (UDP, `IGDv2`): the router
/// picks a free external port and returns it — the conflict
/// escape hatch when the requested port is taken (718).
#[must_use]
pub fn soap_add_any_port_mapping(
    service: &str,
    internal_port: u16,
    internal_client: Ipv4Addr,
    lease_secs: u32,
    description: &str,
) -> String {
    format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:AddAnyPortMapping xmlns:u=\"{service}\"><NewRemoteHost></NewRemoteHost><NewExternalPort>0</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>{internal_port}</NewInternalPort><NewInternalClient>{internal_client}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{description}</NewPortMappingDescription><NewLeaseDuration>{lease_secs}</NewLeaseDuration></u:AddAnyPortMapping></s:Body></s:Envelope>"
    )
}

/// Extract `<NewReservedPort>` (`AddAnyPortMapping`'s assigned
/// external port) from a SOAP reply.
#[must_use]
pub fn parse_reserved_port(xml: &str) -> Option<u16> {
    let port: u16 = extract_tag(xml, "NewReservedPort")?.parse().ok()?;
    (port != 0).then_some(port)
}

/// SOAP/`UPnP` fault `errorCode` (718 = mapping conflict,
/// 725/728 = only permanent / external-port conflicts...).
#[must_use]
pub fn soap_error_code(xml: &str) -> Option<u16> {
    extract_tag(xml, "errorCode")?.parse().ok()
}

/// Whether a fault means "external port taken, retry with
/// another / `AddAny`" rather than "mapping refused".
#[must_use]
pub const fn is_port_conflict(code: Option<u16>) -> bool {
    matches!(code, Some(718 | 724 | 728 | 729))
}

/// Extract `<NewExternalIPAddress>` from a SOAP reply.
#[must_use]
pub fn parse_external_ip(xml: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = extract_tag(xml, "NewExternalIPAddress")?.parse().ok()?;
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    Some(ip)
}

/// slice8 R2: SOAP success requires HTTP 2xx AND the
/// action's Response element AND no Fault — a 200 HTML
/// login page / captive portal previously counted as a
/// mapped port. `status` is the HTTP status code.
#[must_use]
pub fn soap_succeeded(status: u16, xml: &str, action: &str) -> bool {
    (200..300).contains(&status)
        && !xml.contains("Fault")
        && !xml.contains("errorCode")
        && xml.contains(&format!("{action}Response"))
}

/// A discovered IGD control endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IgdControl {
    /// `host:port` of the router's HTTP control server.
    pub authority: String,
    /// Control path (absolute) on that server.
    pub path: String,
    /// Service URN (WANIP or WANPPP).
    pub service: String,
}

/// Discover an IGD via SSDP and fetch its description.
/// Bounded by `timeout`; `None` on any failure (CGNAT, `UPnP`
/// disabled, no router) — the caller just skips this candidate.
pub async fn discover_igd(timeout: Duration) -> Option<IgdControl> {
    let deadline = Instant::now() + timeout.min(Duration::from_secs(30));
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .ok()?;
    // slice8: SSDP is UDP multicast — one lost datagram used
    // to mean "no router" for two minutes. Retransmit both
    // IGDv2 and IGDv1 searches on a short cadence until the
    // deadline. Each distinct LOCATION is tried as it
    // arrives with a sub-deadline (half the remaining budget):
    // a dead first responder that accepts TCP and never
    // answers must not consume the whole budget and starve
    // the real router's reply behind it.
    let mut tried: Vec<String> = Vec::new();
    let mut buf = [0u8; 2048];
    let mut next_send = Instant::now();
    while Instant::now() < deadline && tried.len() < 4 {
        let now = Instant::now();
        if now >= next_send {
            for version in [2u8, 1] {
                let _ = socket
                    .send_to(ssdp_search_request_for(version).as_bytes(), SSDP_ADDR)
                    .await;
            }
            next_send = now + Duration::from_millis(700);
        }
        let wait = next_send
            .saturating_duration_since(now)
            .min(deadline.saturating_duration_since(now));
        match tokio::time::timeout(wait, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, _from))) => {
                if let Some(url) = parse_ssdp_location(&String::from_utf8_lossy(&buf[..n]))
                    && !tried.contains(&url)
                {
                    tried.push(url.clone());
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let sub_deadline = Instant::now() + remaining / 2;
                    if let Some(control) = igd_control_at(&url, sub_deadline).await {
                        return Some(control);
                    }
                }
            }
            Ok(Err(_)) => return None,
            Err(_) => {}
        }
    }
    None
}

/// Fetch one SSDP LOCATION's description and resolve its
/// WANIP/WANPPP control endpoint, bounded by `deadline`.
async fn igd_control_at(location: &str, deadline: Instant) -> Option<IgdControl> {
    let (authority, path) = split_http_url(location)?;
    let description = http_get(&authority, &path, deadline).await?;
    let (service, control) = parse_igd_control_url(&description)?;
    let (authority, control_path) = if control.starts_with("http://") {
        split_http_url(&control)?
    } else if control.starts_with('/') {
        (authority, control)
    } else {
        (authority, format!("/{control}"))
    };
    Some(IgdControl {
        authority,
        path: control_path,
        service,
    })
}

/// Ask a discovered IGD to map `internal_port` (UDP) and
/// return the external address. `internal_client` is our LAN
/// address on the router's subnet.
pub async fn igd_map(
    igd: &IgdControl,
    internal_client: Ipv4Addr,
    internal_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<PortMapping> {
    igd_map_suggested(
        igd,
        internal_client,
        internal_port,
        internal_port,
        lease_secs,
        timeout,
    )
    .await
}

/// Conflict fallback for [`igd_map_suggested`]: `AddAnyPortMapping`
/// on `IGDv2`, then shifted external ports on `IGDv1`.
async fn igd_conflict_fallback(
    igd: &IgdControl,
    internal_client: Ipv4Addr,
    internal_port: u16,
    suggested_external: u16,
    effective_lease: u32,
    deadline: Instant,
) -> Option<u16> {
    let mut assigned: Option<u16> = None;
    if igd.service.ends_with(":2") {
        let any = soap_add_any_port_mapping(
            &igd.service,
            internal_port,
            internal_client,
            effective_lease,
            "AetherMesh",
        );
        if let Some((status, reply)) = soap_post(igd, "AddAnyPortMapping", &any, deadline).await
            && soap_succeeded(status, &reply, "AddAnyPortMapping")
        {
            assigned = parse_reserved_port(&reply);
        }
    }
    if assigned.is_none() {
        for shift in [1u16, 16, 256, 1024] {
            let Some(external_port) = suggested_external.checked_add(shift) else {
                continue;
            };
            let add = soap_add_port_mapping(
                &igd.service,
                external_port,
                internal_port,
                internal_client,
                effective_lease,
                "AetherMesh",
            );
            let Some((status, reply)) = soap_post(igd, "AddPortMapping", &add, deadline).await
            else {
                break;
            };
            if soap_succeeded(status, &reply, "AddPortMapping") {
                assigned = Some(external_port);
                break;
            }
            if !is_port_conflict(soap_error_code(&reply)) {
                break;
            }
        }
    }
    assigned
}

// slice8: renewal re-asks assigned port.
/// [`igd_map`] asking for a specific external port first.
/// Renewal passes the currently assigned port (as PCP and
/// NAT-PMP renewal already did): re-asking for the internal
/// port when the router had assigned a shifted one either
/// churns the published address or faults 718 against our
/// own live mapping.
pub async fn igd_map_suggested(
    igd: &IgdControl,
    internal_client: Ipv4Addr,
    internal_port: u16,
    suggested_external: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<PortMapping> {
    let deadline = Instant::now() + timeout.min(Duration::from_secs(30));
    // slice8: external-port conflict retry. Suggested port
    // first; on a conflict fault try AddAnyPortMapping
    // (IGDv2, the router assigns + returns the port), then a
    // few shifted external ports (IGDv1 routers). The
    // *assigned* port is published, never the requested one.
    // `effective_lease` tracks what the router actually
    // granted (725 forces permanent), so renewal timing and
    // status never claim a lease that was refused.
    let mut assigned: Option<u16> = None;
    let mut effective_lease = lease_secs;
    let add = soap_add_port_mapping(
        &igd.service,
        suggested_external,
        internal_port,
        internal_client,
        lease_secs,
        "AetherMesh",
    );
    let (status, reply) = soap_post(igd, "AddPortMapping", &add, deadline).await?;
    let mut reply = reply;
    if soap_succeeded(status, &reply, "AddPortMapping") {
        assigned = Some(suggested_external);
    } else if soap_error_code(&reply) == Some(725) && lease_secs != 0 {
        // slice8 R2: 725 = only permanent leases allowed;
        // retry lease 0 (renewal loop still re-checks). If
        // that retry then faults conflict, fall through to
        // the conflict path below with its reply.
        let add = soap_add_port_mapping(
            &igd.service,
            suggested_external,
            internal_port,
            internal_client,
            0,
            "AetherMesh",
        );
        if let Some((status, retry_reply)) = soap_post(igd, "AddPortMapping", &add, deadline).await
        {
            if soap_succeeded(status, &retry_reply, "AddPortMapping") {
                assigned = Some(suggested_external);
                effective_lease = 0;
            }
            reply = retry_reply;
        }
    }
    if assigned.is_none() && is_port_conflict(soap_error_code(&reply)) {
        assigned = igd_conflict_fallback(
            igd,
            internal_client,
            internal_port,
            suggested_external,
            effective_lease,
            deadline,
        )
        .await;
    }
    let external_port = assigned?;
    let get = soap_get_external_ip(&igd.service);
    let (status, reply) = soap_post(igd, "GetExternalIPAddress", &get, deadline).await?;
    if !soap_succeeded(status, &reply, "GetExternalIPAddress") {
        return None; // slice8 R2
    }
    let external_ip = parse_external_ip(&reply)?;
    Some(PortMapping {
        external: SocketAddr::from((external_ip, external_port)),
        internal_port,
        protocol: MappingProtocol::UpnpIgd,
        lease_secs: effective_lease,
    })
}

/// Delete an IGD mapping, best-effort.
pub async fn igd_unmap(igd: &IgdControl, external_port: u16) {
    let body = soap_delete_port_mapping(&igd.service, external_port);
    let _ = soap_post(
        igd,
        "DeletePortMapping",
        &body,
        Instant::now() + Duration::from_secs(3),
    )
    .await;
}

/// Split `http://host:port/path` into (authority, path).
fn split_http_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    // The path goes verbatim into the request line: a hostile
    // SSDP reply must not smuggle whitespace/control bytes
    // (request splitting against the router's HTTP server).
    if path.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    // Authority must be a literal LAN address:port — never let
    // a hostile SSDP reply point us at an arbitrary host name
    // or a public address.
    let addr: SocketAddr = authority.parse().ok()?;
    let IpAddr::V4(ip) = addr.ip() else {
        return None;
    };
    if !ip.is_private() && !ip.is_link_local() {
        return None;
    }
    Some((authority.to_string(), path.to_string()))
}

async fn http_get(authority: &str, path: &str, deadline: Instant) -> Option<String> {
    let request = format!("GET {path} HTTP/1.0\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    let (status, body) = http_exchange(authority, &request, deadline).await?;
    (200..300).contains(&status).then_some(body) // slice8 R2
}

async fn soap_post(
    igd: &IgdControl,
    action: &str,
    body: &str,
    deadline: Instant,
) -> Option<(u16, String)> {
    // slice8 R2
    let request = format!(
        "POST {} HTTP/1.0\r\nHost: {}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{}#{}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        igd.path,
        igd.authority,
        igd.service,
        action,
        body.len(),
        body
    );
    http_exchange(&igd.authority, &request, deadline).await
}

async fn http_exchange(authority: &str, request: &str, deadline: Instant) -> Option<(u16, String)> {
    // slice8 R2
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let remaining = deadline.checked_duration_since(Instant::now())?;
    let mut stream = tokio::time::timeout(remaining, tokio::net::TcpStream::connect(authority))
        .await
        .ok()?
        .ok()?;
    let remaining = deadline.checked_duration_since(Instant::now())?;
    tokio::time::timeout(remaining, stream.write_all(request.as_bytes()))
        .await
        .ok()?
        .ok()?;
    // Cap the reply: a router description is a few KiB; anything
    // huge is not an IGD we should be parsing. Stop as soon as
    // the body is complete (Content-Length satisfied or the
    // chunked terminal chunk arrived): routers that keep the
    // connection open despite `Connection: close` previously
    // burned the whole deadline and the mapping was lost even
    // though the full reply was already in hand.
    let mut out = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(parsed) = parse_http_response(&out, false) {
            return Some(parsed);
        }
        let remaining = deadline.checked_duration_since(Instant::now())?;
        match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                out.extend_from_slice(&chunk[..n]);
                if out.len() > 256 * 1024 {
                    return None;
                }
            }
            _ => return None,
        }
    }
    parse_http_response(&out, true)
}

// slice8: chunked/content-length completion.
/// Parse an HTTP response head + body. With `eof == false`
/// returns `Some` only when the body is provably complete
/// (Content-Length met, or chunked encoding terminated);
/// with `eof == true` a close-delimited body is accepted.
/// Chunked bodies are decoded — tag parsing over raw chunk
/// framing breaks when a tag straddles a chunk boundary.
fn parse_http_response(bytes: &[u8], eof: bool) -> Option<(u16, String)> {
    let head_end = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&bytes[..head_end]);
    let status: u16 = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    let body = &bytes[head_end + 4..];
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in head.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.parse().ok();
            } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    if chunked {
        return decode_chunked(body)
            .map(|decoded| (status, String::from_utf8_lossy(&decoded).into_owned()));
    }
    if let Some(len) = content_length {
        if body.len() < len {
            return None;
        }
        return Some((status, String::from_utf8_lossy(&body[..len]).into_owned()));
    }
    eof.then(|| (status, String::from_utf8_lossy(body).into_owned()))
}

/// Decode a chunked transfer body; `None` while incomplete
/// or malformed (never a partial body presented as whole).
fn decode_chunked(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size_text = String::from_utf8_lossy(&rest[..line_end]);
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if rest.len() < size + 2 || &rest[size..size + 2] != b"\r\n" {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// A live mapping plus everything needed to renew and
/// release it. `map_port` alone returned only the external
/// address, which made renewal/unmap impossible for the
/// caller (the IGD control endpoint and gateway were lost)
/// — the reason the mechanism sat unwired. The node keeps
/// one of these per bound port.
#[derive(Clone, Debug)]
pub struct ManagedMapping {
    /// Current external mapping (updated on renewal).
    pub mapping: PortMapping,
    gateway: Option<Ipv4Addr>,
    igd: Option<IgdControl>,
    internal_client: Option<Ipv4Addr>,
    /// slice8 R2: PCP mapping nonce, reused renew/unmap.
    pcp_nonce: Option<[u8; 12]>,
}

impl ManagedMapping {
    /// Renew the lease before expiry. Returns the (possibly
    /// changed) external address, or `None` when the router
    /// no longer honours the mapping — the caller then
    /// withdraws the candidate and re-discovers from
    /// scratch instead of advertising a dead address.
    pub async fn renew(&mut self, timeout: Duration) -> Option<SocketAddr> {
        let port = self.mapping.internal_port;
        let fresh = match self.mapping.protocol {
            MappingProtocol::NatPmp => {
                natpmp_map_suggested(
                    self.gateway?,
                    port,
                    self.mapping.external.port(),
                    DEFAULT_LEASE_SECS,
                    timeout,
                )
                .await?
            }
            // slice8: PCP renewal keeps the assigned port ask.
            MappingProtocol::Pcp => {
                let nonce = self.pcp_nonce.unwrap_or_else(|| pcp_nonce(port));
                let (mapping, nonce) = pcp_map_with(
                    self.gateway?,
                    self.internal_client?,
                    port,
                    self.mapping.external.port(),
                    nonce,
                    DEFAULT_LEASE_SECS,
                    timeout,
                )
                .await?;
                self.pcp_nonce = Some(nonce);
                mapping
            }
            MappingProtocol::UpnpIgd => {
                igd_map_suggested(
                    self.igd.as_ref()?,
                    self.internal_client?,
                    port,
                    self.mapping.external.port(),
                    DEFAULT_LEASE_SECS,
                    timeout,
                )
                .await?
            }
        };
        self.mapping = fresh;
        Some(self.mapping.external)
    }

    /// Release the mapping (shutdown / network change),
    /// best-effort and bounded: a crashed app's lease lapses
    /// on its own, so this never blocks exit for long.
    pub async fn unmap(&self) {
        match self.mapping.protocol {
            MappingProtocol::NatPmp => {
                if let Some(gateway) = self.gateway {
                    natpmp_unmap(gateway, self.mapping.internal_port).await;
                }
            }
            MappingProtocol::Pcp => {
                if let (Some(gateway), Some(client)) = (self.gateway, self.internal_client) {
                    pcp_unmap_with(
                        gateway,
                        client,
                        self.mapping.internal_port,
                        self.mapping.external.port(),
                        self.pcp_nonce
                            .unwrap_or_else(|| pcp_nonce(self.mapping.internal_port)),
                    )
                    .await;
                }
            }
            MappingProtocol::UpnpIgd => {
                if let Some(igd) = &self.igd {
                    igd_unmap(igd, self.mapping.external.port()).await;
                }
            }
        }
    }
}

/// Try every router-mapping route for `internal_port` and
/// keep the control state for renewal/unmap: NAT-PMP via
/// the gateway first (one round trip), then `UPnP` IGD
/// discovery. `None` means no mapping candidate — the
/// normal CGNAT/mobile-data outcome, not an error.
pub async fn map_port_managed(
    gateway: Option<Ipv4Addr>,
    internal_client: Option<Ipv4Addr>,
    internal_port: u16,
    timeout: Duration,
) -> Option<ManagedMapping> {
    // slice8: PCP first (assigned-port semantics), then
    // NAT-PMP, then UPnP — under ONE deadline. The old split
    // (timeout/3 + timeout/3 + timeout/2 + timeout/2) could
    // run 1.66x the caller's budget, and multi-port mapping
    // multiplied that again before anything was published.
    let deadline = Instant::now() + timeout.min(Duration::from_secs(30));
    let remaining = |deadline: Instant| deadline.saturating_duration_since(Instant::now());
    if let (Some(gw), Some(client)) = (gateway, internal_client)
        && let Some((mapping, nonce)) = pcp_map_with(
            gw,
            client,
            internal_port,
            internal_port,
            pcp_nonce(internal_port),
            DEFAULT_LEASE_SECS,
            remaining(deadline) / 3,
        )
        .await
    {
        return Some(ManagedMapping {
            mapping,
            gateway: Some(gw),
            igd: None,
            internal_client,
            pcp_nonce: Some(nonce),
        });
    }
    if let Some(gw) = gateway
        && let Some(mapping) = natpmp_map(
            gw,
            internal_port,
            DEFAULT_LEASE_SECS,
            remaining(deadline) / 3,
        )
        .await
    {
        return Some(ManagedMapping {
            mapping,
            gateway: Some(gw),
            igd: None,
            internal_client,
            pcp_nonce: None,
        });
    }
    let igd = discover_igd(remaining(deadline) / 2).await?;
    let client = internal_client?;
    let mapping = igd_map(
        &igd,
        client,
        internal_port,
        DEFAULT_LEASE_SECS,
        remaining(deadline),
    )
    .await?;
    Some(ManagedMapping {
        mapping,
        gateway,
        igd: Some(igd),
        internal_client: Some(client),
        pcp_nonce: None,
    })
}

/// Try every router-mapping route for `internal_port`:
/// NAT-PMP via the gateway first (one round trip), then `UPnP`
/// IGD discovery. `None` means no mapping candidate — the
/// normal CGNAT/mobile-data outcome, not an error.
pub async fn map_port(
    gateway: Option<Ipv4Addr>,
    internal_client: Option<Ipv4Addr>,
    internal_port: u16,
    timeout: Duration,
) -> Option<PortMapping> {
    map_port_managed(gateway, internal_client, internal_port, timeout)
        .await
        .map(|managed| managed.mapping)
}

// slice8: generation-atomic mapping slot store + multi-port.
/// Live mappings keyed by internal port, fenced by a
/// network generation. The old shape (`Arc<Mutex<Option<…>>>`
/// plus a separate generation counter checked *before* the
/// store) had a resurrect race: a renewal task from the old
/// network could pass its generation check, get descheduled,
/// and store the stale mapping after the network-change
/// hook had cleared the slot — advertising the old network's
/// address until the next renewal. Here install/clear and
/// the generation live under one lock: `install` with a
/// stale generation is rejected atomically, and
/// `advance_generation` returns the old mappings for
/// unmap/withdraw in the same critical section that fences
/// them out.
#[derive(Debug, Default)]
pub struct MappingSlots {
    generation: u64,
    slots: std::collections::HashMap<u16, ManagedMapping>,
}

impl MappingSlots {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Current network generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
    /// Install `managed` iff `generation` is still current.
    /// Returns false (mapping dropped by caller, who should
    /// unmap it) when a network change fenced it out.
    pub fn install(&mut self, generation: u64, managed: ManagedMapping) -> bool {
        if generation != self.generation {
            return false;
        }
        self.slots.insert(managed.mapping.internal_port, managed);
        true
    }
    /// Remove one port's mapping (renewal failure), only if
    /// it is still the mapping for `external` — a fresher
    /// install for the same port is never clobbered.
    pub fn remove_if(&mut self, internal_port: u16, external: SocketAddr) -> bool {
        if self
            .slots
            .get(&internal_port)
            .is_some_and(|m| m.mapping.external == external)
        {
            self.slots.remove(&internal_port);
            true
        } else {
            false
        }
    }
    /// Bump the generation (network change / `UPnP` toggled
    /// off) and take every live mapping out atomically.
    pub fn advance_generation(&mut self) -> (u64, Vec<ManagedMapping>) {
        self.generation = self.generation.wrapping_add(1);
        (
            self.generation,
            self.slots.drain().map(|(_, m)| m).collect(),
        )
    }
    /// Mapping for one internal port, if live.
    #[must_use]
    pub fn get(&self, internal_port: u16) -> Option<&ManagedMapping> {
        self.slots.get(&internal_port)
    }
    /// All live mappings (status/diagnostics).
    #[must_use]
    pub fn all(&self) -> Vec<PortMapping> {
        let mut out: Vec<PortMapping> = self.slots.values().map(|m| m.mapping.clone()).collect();
        out.sort_by_key(|m| m.internal_port);
        out
    }
}

/// Ports worth mapping beyond the QUIC bound port: the DHT
/// socket, the rendezvous socket, and the relay-discovery
/// socket (volunteer probes), plus any `WebRTC` media ports
/// the caller has bound. Mapping them makes DHT/relay/media
/// reachable at a stable public address on home Wi-Fi
/// instead of only the message socket. (slice8)
#[must_use]
pub fn auxiliary_mapping_ports(media_ports: &[u16]) -> Vec<u16> {
    let mut ports = vec![
        crate::dht::DHT_SOCKET_PORT,
        crate::RENDEZVOUS_SOCKET_PORT,
        crate::relay_discovery::RELAY_DISCOVERY_PORT,
    ];
    for port in media_ports {
        if *port != 0 && !ports.contains(port) {
            ports.push(*port);
        }
    }
    ports.truncate(12);
    ports
}

/// Map several internal ports (bound + auxiliary), each
/// bounded by `per_port_timeout`; failures are skipped, not
/// fatal — one unmappable media port must not lose the
/// message-socket mapping. (slice8)
pub async fn map_ports_managed(
    gateway: Option<Ipv4Addr>,
    internal_client: Option<Ipv4Addr>,
    internal_ports: &[u16],
    per_port_timeout: Duration,
) -> Vec<ManagedMapping> {
    // Concurrent, order-preserving: mapping five ports
    // sequentially at up to `per_port_timeout` each delayed
    // publishing the bound port's mapping by the sum of every
    // auxiliary failure. Each port still gets its own full
    // budget; results come back in input order.
    let ports = mapping_port_list(internal_ports);
    let mut tasks = tokio::task::JoinSet::new();
    for (index, port) in ports.into_iter().enumerate() {
        tasks.spawn(async move {
            (
                index,
                map_port_managed(gateway, internal_client, port, per_port_timeout).await,
            )
        });
    }
    let mut found: Vec<(usize, ManagedMapping)> = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok((index, Some(managed))) = joined {
            found.push((index, managed));
        }
    }
    found.sort_by_key(|(index, _)| *index);
    found.into_iter().map(|(_, managed)| managed).collect()
}

// slice8: multi-port attempt list.
/// Ports to actually attempt: zero dropped, duplicates
/// collapsed (first wins), capped at 12. Pure.
#[must_use]
pub fn mapping_port_list(internal_ports: &[u16]) -> Vec<u16> {
    let mut ports: Vec<u16> = Vec::new();
    for port in internal_ports {
        if ports.len() >= 12 {
            break;
        }
        if *port != 0 && !ports.contains(port) {
            ports.push(*port);
        }
    }
    ports
}

/// Parse the default-route gateway from `/proc/net/route`
/// contents (Linux/Android): the `00000000` destination row
/// with the lowest metric, gateway in little-endian hex.
/// Pure so it is unit-testable; `None` when there is no
/// IPv4 default route (mobile-data-only, IPv6-only).
#[must_use]
pub fn parse_default_gateway(route_table: &str) -> Option<Ipv4Addr> {
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in route_table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Iface Destination Gateway Flags RefCnt Use Metric …
        if fields.len() < 8 || fields[1] != "00000000" {
            continue;
        }
        let gateway_hex = u32::from_str_radix(fields[2], 16).ok()?;
        if gateway_hex == 0 {
            continue;
        }
        let metric: u32 = fields[6].parse().ok()?;
        let gateway = Ipv4Addr::from(gateway_hex.to_le_bytes());
        if best.is_none_or(|(m, _)| metric < m) {
            best = Some((metric, gateway));
        }
    }
    best.map(|(_, gateway)| gateway)
}

/// This device's IPv4 default gateway, when the OS exposes
/// it. Android may deny `/proc/net/route` to apps; then
/// NAT-PMP is skipped and SSDP IGD discovery (which needs
/// no gateway knowledge) still runs — honest degradation,
/// never a guessed `.1` address probed blindly.
#[must_use]
pub fn default_gateway_ipv4() -> Option<Ipv4Addr> {
    #[cfg(unix)]
    {
        std::fs::read_to_string("/proc/net/route")
            .ok()
            .and_then(|table| parse_default_gateway(&table))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Pick our LAN address on the gateway's subnet for the IGD
/// `NewInternalClient` field: same-/24 private address
/// first, else any private address, else `None` (a public
/// or CGNAT-only interface has no IGD to ask).
#[must_use]
pub fn lan_client_for(gateway: Option<Ipv4Addr>, local_ipv4: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    let private: Vec<Ipv4Addr> = local_ipv4
        .iter()
        .copied()
        .filter(Ipv4Addr::is_private)
        .collect();
    if let Some(gateway) = gateway
        && let Some(same_subnet) = private
            .iter()
            .find(|ip| ip.octets()[..3] == gateway.octets()[..3])
    {
        return Some(*same_subnet);
    }
    private.first().copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natpmp_round_trip() {
        let req = natpmp_mapping_request(42420, 42420, 3600);
        assert_eq!(req[0], 0);
        assert_eq!(req[1], 1);
        let mut resp = vec![0u8, 129, 0, 0, 0, 0, 0, 1];
        resp.extend_from_slice(&42420u16.to_be_bytes());
        resp.extend_from_slice(&51000u16.to_be_bytes());
        resp.extend_from_slice(&3600u32.to_be_bytes());
        assert_eq!(
            parse_natpmp_mapping_response(&resp, 42420),
            Some((51000, 3600))
        );
        // Wrong internal port / error result / garbage: None.
        assert_eq!(parse_natpmp_mapping_response(&resp, 1234), None);
        resp[3] = 2;
        assert_eq!(parse_natpmp_mapping_response(&resp, 42420), None);
        assert_eq!(parse_natpmp_mapping_response(b"junk", 42420), None);
        let mut ext = vec![0u8, 128, 0, 0, 0, 0, 0, 1];
        ext.extend_from_slice(&[93, 184, 216, 9]);
        assert_eq!(
            parse_natpmp_external_response(&ext),
            Some(Ipv4Addr::new(93, 184, 216, 9))
        );
    }

    #[test]
    fn ssdp_and_description_parsing() {
        let reply = "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        assert_eq!(
            parse_ssdp_location(reply).as_deref(),
            Some("http://192.168.1.1:5000/rootDesc.xml")
        );
        let xml = "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service>";
        let (service, control) = parse_igd_control_url(xml).unwrap();
        assert_eq!(service, IGD_WANIP);
        assert_eq!(control, "/ctl/IPConn");
        assert_eq!(parse_igd_control_url("<nothing/>"), None);
    }

    #[test]
    fn soap_bodies_and_replies() {
        let body = soap_add_port_mapping(
            IGD_WANIP,
            42420,
            42420,
            Ipv4Addr::new(192, 168, 1, 50),
            3600,
            "AetherMesh",
        );
        assert!(body.contains("<NewProtocol>UDP</NewProtocol>"));
        assert!(body.contains("<NewInternalClient>192.168.1.50</NewInternalClient>"));
        let reply = "<u:GetExternalIPAddressResponse><NewExternalIPAddress>93.184.216.9</NewExternalIPAddress></u:GetExternalIPAddressResponse>";
        assert_eq!(
            parse_external_ip(reply),
            Some(Ipv4Addr::new(93, 184, 216, 9))
        );
        assert!(soap_succeeded(200, reply, "GetExternalIPAddress"));
        assert!(!soap_succeeded(
            500,
            "<s:Fault><errorCode>718</errorCode></s:Fault>",
            "AddPortMapping"
        ));
    }

    #[test]
    fn hostile_location_rejected() {
        // Public authority or hostname: not a LAN router.
        assert_eq!(split_http_url("http://93.184.216.9:80/x"), None);
        assert_eq!(split_http_url("http://evil.example/x"), None);
        assert_eq!(
            split_http_url("http://192.168.0.1:5000/desc.xml"),
            Some(("192.168.0.1:5000".to_string(), "/desc.xml".to_string()))
        );
    }

    #[test]
    fn default_gateway_parsed_from_route_table() {
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                     wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\n\
                     rmnet0\t00000000\t010A0A0A\t0003\t0\t0\t100\t00000000\n\
                     wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\n";
        // Lowest metric wins; gateway hex is little-endian.
        assert_eq!(
            parse_default_gateway(table),
            Some(Ipv4Addr::new(10, 10, 10, 1))
        );
        assert_eq!(parse_default_gateway("Iface Destination\n"), None);
        assert_eq!(parse_default_gateway(""), None);
    }

    #[test]
    fn lan_client_prefers_gateway_subnet() {
        let locals = [
            Ipv4Addr::new(100, 64, 1, 5),   // CGNAT: not private
            Ipv4Addr::new(10, 0, 0, 5),     // VPN private
            Ipv4Addr::new(192, 168, 1, 50), // Wi-Fi LAN
        ];
        assert_eq!(
            lan_client_for(Some(Ipv4Addr::new(192, 168, 1, 1)), &locals),
            Some(Ipv4Addr::new(192, 168, 1, 50))
        );
        assert_eq!(
            lan_client_for(None, &locals),
            Some(Ipv4Addr::new(10, 0, 0, 5))
        );
        assert_eq!(lan_client_for(None, &[Ipv4Addr::new(100, 64, 1, 5)]), None);
    }

    #[test]
    fn renewal_delay_clamped() {
        let m = |lease_secs| PortMapping {
            external: "93.184.216.9:42420".parse().unwrap(),
            internal_port: 42420,
            protocol: MappingProtocol::UpnpIgd,
            lease_secs,
        };
        assert_eq!(m(0).renewal_delay(), Duration::from_secs(60));
        assert_eq!(m(3600).renewal_delay(), Duration::from_secs(1800));
        assert_eq!(m(86400).renewal_delay(), Duration::from_secs(1800));
    }

    // slice8 tests
    #[test]
    fn external_classification_double_nat_cgnat_public() {
        assert_eq!(
            classify_external(Ipv4Addr::new(93, 184, 216, 9)),
            ExternalClass::Public
        );
        assert_eq!(
            classify_external(Ipv4Addr::new(100, 64, 1, 5)),
            ExternalClass::Cgnat
        );
        assert_eq!(
            classify_external(Ipv4Addr::new(192, 168, 0, 1)),
            ExternalClass::Private
        );
        assert_eq!(
            classify_external(Ipv4Addr::new(10, 0, 0, 1)),
            ExternalClass::Private
        );
        assert_eq!(
            classify_external(Ipv4Addr::new(203, 0, 113, 7)),
            ExternalClass::Unusable
        );
        assert!(!ExternalClass::Cgnat.is_publishable());
        assert!(!ExternalClass::Private.is_publishable());
        assert!(ExternalClass::Public.is_publishable());
    }

    #[test]
    fn pcp_map_round_trip_and_assigned_port() {
        let client = Ipv4Addr::new(192, 168, 1, 50);
        let nonce = [7u8; 12];
        let req = pcp_map_request(client, nonce, 42420, 42420, 3600);
        assert_eq!((req[0], req[1], req[36]), (2, 1, 17));
        // Response: assigned a different external port.
        let mut resp = req;
        resp[1] = 0x81;
        resp[42..44].copy_from_slice(&51000u16.to_be_bytes());
        resp[44..54].copy_from_slice(&[0; 10]);
        resp[54] = 0xff;
        resp[55] = 0xff;
        resp[56..60].copy_from_slice(&[93, 184, 216, 9]);
        assert_eq!(
            parse_pcp_map_response(&resp, &nonce, 42420),
            Some(("93.184.216.9:51000".parse().unwrap(), 3600))
        );
        assert_eq!(parse_pcp_map_response(&resp, &[9u8; 12], 42420), None);
        resp[3] = 2; // error result
        assert_eq!(parse_pcp_map_response(&resp, &nonce, 42420), None);
    }

    #[test]
    fn soap_conflict_and_add_any_parsing() {
        assert_eq!(
            soap_error_code("<s:Fault><errorCode>718</errorCode></s:Fault>"),
            Some(718)
        );
        assert!(is_port_conflict(Some(718)));
        assert!(!is_port_conflict(Some(606)));
        assert_eq!(
            parse_reserved_port(
                "<u:AddAnyPortMappingResponse><NewReservedPort>51001</NewReservedPort></u:AddAnyPortMappingResponse>"
            ),
            Some(51001)
        );
        let body = soap_add_any_port_mapping(
            IGD_WANIP2,
            42420,
            Ipv4Addr::new(192, 168, 1, 50),
            3600,
            "AetherMesh",
        );
        assert!(body.contains("AddAnyPortMapping"));
        // IGDv2 preferred in description parsing.
        let xml = "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl1</controlURL></service><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><controlURL>/ctl2</controlURL></service>";
        assert_eq!(parse_igd_control_url(xml).unwrap().1, "/ctl2");
        assert!(ssdp_search_request_for(2).contains("InternetGatewayDevice:2"));
    }

    #[test]
    fn mapping_slots_reject_stale_generation() {
        let managed = |port: u16, ext: &str| ManagedMapping {
            mapping: PortMapping {
                external: ext.parse().unwrap(),
                internal_port: port,
                protocol: MappingProtocol::UpnpIgd,
                lease_secs: 3600,
            },
            gateway: None,
            igd: None,
            pcp_nonce: None,
            internal_client: None,
        };
        let mut slots = MappingSlots::new();
        let gen0 = slots.generation();
        assert!(slots.install(gen0, managed(42420, "93.184.216.9:42420")));
        let (gen1, old) = slots.advance_generation();
        assert_eq!(old.len(), 1);
        // Stale task from before the network change cannot
        // resurrect its mapping into the new generation.
        assert!(!slots.install(gen0, managed(42420, "93.184.216.9:42420")));
        assert!(slots.get(42420).is_none());
        assert!(slots.install(gen1, managed(42420, "93.184.216.10:51000")));
        // remove_if only removes the exact mapping.
        assert!(!slots.remove_if(42420, "93.184.216.9:42420".parse().unwrap()));
        assert!(slots.remove_if(42420, "93.184.216.10:51000".parse().unwrap()));
        assert!(auxiliary_mapping_ports(&[50000, 0, 50000]).contains(&50000));
    }

    #[test]
    fn soap_requires_2xx_and_response_element() {
        // slice8 R2
        assert!(soap_succeeded(
            200,
            "<u:AddPortMappingResponse/>",
            "AddPortMapping"
        ));
        assert!(!soap_succeeded(
            500,
            "<u:AddPortMappingResponse/>",
            "AddPortMapping"
        ));
        assert!(!soap_succeeded(200, "<html>login</html>", "AddPortMapping"));
        assert!(!soap_succeeded(
            200,
            "<s:Fault><errorCode>718</errorCode></s:Fault>",
            "AddPortMapping"
        ));
        let xml = "<URLBase>http://192.168.1.1:5000/upnp/</URLBase><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>ctl</controlURL>";
        assert_eq!(
            parse_igd_control_url(xml).unwrap().1,
            "http://192.168.1.1:5000/upnp/ctl"
        );
        assert_ne!(pcp_nonce(42420), pcp_nonce(42420));
    }

    #[test]
    fn ipv6_external_classification_demotes_non_public() {
        let class = |addr: &str| {
            PortMapping {
                external: addr.parse().unwrap(),
                internal_port: 42420,
                protocol: MappingProtocol::UpnpIgd,
                lease_secs: 3600,
            }
            .external_class()
        };
        assert_eq!(class("[2606:4700:4700::1111]:42420"), ExternalClass::Public);
        assert_eq!(class("[fd00::1]:42420"), ExternalClass::Private);
        assert_eq!(class("[fe80::1]:42420"), ExternalClass::Private);
        assert_eq!(class("[::1]:42420"), ExternalClass::Unusable);
        assert_eq!(class("[2001:db8::1]:42420"), ExternalClass::Unusable);
        // v4-mapped CGNAT classifies as CGNAT, not public.
        assert_eq!(class("[::ffff:100.64.1.5]:42420"), ExternalClass::Cgnat);
        assert!(!class("[fd00::1]:42420").is_publishable());
    }

    #[test]
    fn prefixed_tags_and_service_block_bounding() {
        // Namespace-prefixed controlURL (some routers).
        let xml = "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><u:controlURL>/ctl/IPConn</u:controlURL></service>";
        assert_eq!(parse_igd_control_url(xml).unwrap().1, "/ctl/IPConn");
        // A WANIP entry without controlURL must not steal the
        // next service's endpoint.
        let xml = "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType></service><service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ctl/PPP</controlURL></service>";
        let (service, control) = parse_igd_control_url(xml).unwrap();
        assert_eq!(service, IGD_WANPPP);
        assert_eq!(control, "/ctl/PPP");
        assert_eq!(
            parse_external_ip("<u:NewExternalIPAddress>93.184.216.9</u:NewExternalIPAddress>"),
            Some(Ipv4Addr::new(93, 184, 216, 9))
        );
        // Request-splitting path rejected.
        assert_eq!(split_http_url("http://192.168.1.1:5000/x y"), None);
    }

    #[test]
    fn http_response_chunked_and_content_length_completion() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(
            parse_http_response(chunked, false),
            Some((200, "hello world".to_string()))
        );
        // Incomplete chunked body is not presented as whole.
        assert_eq!(
            parse_http_response(&chunked[..chunked.len() - 8], false),
            None
        );
        let fixed = b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
        assert_eq!(
            parse_http_response(fixed, false),
            Some((200, "hello".to_string()))
        );
        assert_eq!(parse_http_response(&fixed[..fixed.len() - 8], false), None);
        // Close-delimited only counts at EOF.
        let close = b"HTTP/1.0 500 Err\r\n\r\nfault";
        assert_eq!(parse_http_response(close, false), None);
        assert_eq!(
            parse_http_response(close, true),
            Some((500, "fault".to_string()))
        );
    }

    #[test]
    fn mapping_port_list_dedups_caps_and_aux_ports_distinct() {
        assert_eq!(
            mapping_port_list(&[42420, 0, 42421, 42420, 42424]),
            vec![42420, 42421, 42424]
        );
        let aux = auxiliary_mapping_ports(&[50000]);
        assert!(aux.contains(&crate::relay_discovery::RELAY_DISCOVERY_PORT));
        let mut sorted = aux.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            aux.len(),
            sorted.len(),
            "aux ports must be distinct: {aux:?}"
        );
        assert!(!aux.contains(&crate::endpoints::CANONICAL_PORT));
    }
}
