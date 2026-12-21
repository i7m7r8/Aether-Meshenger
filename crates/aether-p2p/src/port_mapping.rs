//! Router port mapping (UPnP IGD + NAT-PMP) in pure Rust.
//!
//! Clean-room mechanism note (Jami/dhtnet analysis, 2026-12-21):
//! Jami's ICE transport gathers host, server-reflexive (STUN),
//! relayed (TURN) and UPnP/NAT-PMP mapped candidates, with a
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
    /// UPnP Internet Gateway Device (SSDP + SOAP).
    UpnpIgd,
    /// NAT-PMP (RFC 6886), also spoken by many PCP gateways
    /// for the basic mapping request.
    NatPmp,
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
/// determine it skip this path (UPnP discovery needs no
/// gateway knowledge). Retransmits with RFC 6886 backoff,
/// bounded by `timeout`.
pub async fn natpmp_map(
    gateway: Ipv4Addr,
    internal_port: u16,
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
    let request = natpmp_mapping_request(internal_port, internal_port, lease_secs);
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
// UPnP IGD (SSDP discovery + SOAP control)
// ----------------------------------------------------------------

const SSDP_ADDR: &str = "239.255.255.250:1900";
const IGD_WANIP: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const IGD_WANPPP: &str = "urn:schemas-upnp-org:service:WANPPPConnection:1";

/// SSDP M-SEARCH for an Internet Gateway Device.
#[must_use]
pub fn ssdp_search_request() -> String {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {SSDP_ADDR}\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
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

/// Find the WANIP/WANPPP control URL in a device description.
/// Returns (service type, control path-or-URL).
#[must_use]
pub fn parse_igd_control_url(description_xml: &str) -> Option<(String, String)> {
    for service in [IGD_WANIP, IGD_WANPPP] {
        if let Some(pos) = description_xml.find(service) {
            let rest = &description_xml[pos..];
            if let Some(start) = rest.find("<controlURL>") {
                let after = &rest[start + "<controlURL>".len()..];
                if let Some(end) = after.find("</controlURL>") {
                    let url = after[..end].trim().to_string();
                    if !url.is_empty() && url.len() <= 512 {
                        return Some((service.to_string(), url));
                    }
                }
            }
        }
    }
    None
}

/// SOAP body for AddPortMapping (UDP).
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

/// SOAP body for DeletePortMapping (UDP).
#[must_use]
pub fn soap_delete_port_mapping(service: &str, external_port: u16) -> String {
    format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:DeletePortMapping xmlns:u=\"{service}\"><NewRemoteHost></NewRemoteHost><NewExternalPort>{external_port}</NewExternalPort><NewProtocol>UDP</NewProtocol></u:DeletePortMapping></s:Body></s:Envelope>"
    )
}

/// SOAP body for GetExternalIPAddress.
#[must_use]
pub fn soap_get_external_ip(service: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:GetExternalIPAddress xmlns:u=\"{service}\"></u:GetExternalIPAddress></s:Body></s:Envelope>"
    )
}

/// Extract `<NewExternalIPAddress>` from a SOAP reply.
#[must_use]
pub fn parse_external_ip(xml: &str) -> Option<Ipv4Addr> {
    let start = xml.find("<NewExternalIPAddress>")? + "<NewExternalIPAddress>".len();
    let end = xml[start..].find("</NewExternalIPAddress>")? + start;
    let ip: Ipv4Addr = xml[start..end].trim().parse().ok()?;
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    Some(ip)
}

/// Whether a SOAP reply is a success (no Fault element).
#[must_use]
pub fn soap_succeeded(xml: &str) -> bool {
    !xml.contains("Fault") && !xml.contains("errorCode")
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
/// Bounded by `timeout`; `None` on any failure (CGNAT, UPnP
/// disabled, no router) — the caller just skips this candidate.
pub async fn discover_igd(timeout: Duration) -> Option<IgdControl> {
    let deadline = Instant::now() + timeout.min(Duration::from_secs(30));
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .ok()?;
    socket
        .send_to(ssdp_search_request().as_bytes(), SSDP_ADDR)
        .await
        .ok()?;
    let mut buf = [0u8; 2048];
    let location = loop {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        let (n, _from) = tokio::time::timeout(remaining, socket.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        if let Some(url) = parse_ssdp_location(&String::from_utf8_lossy(&buf[..n])) {
            break url;
        }
    };
    let (authority, path) = split_http_url(&location)?;
    let description = http_get(&authority, &path, deadline).await?;
    let (service, control) = parse_igd_control_url(&description)?;
    let control_path = if control.starts_with("http://") {
        split_http_url(&control)?.1
    } else if control.starts_with('/') {
        control
    } else {
        format!("/{control}")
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
    let deadline = Instant::now() + timeout.min(Duration::from_secs(30));
    let add = soap_add_port_mapping(
        &igd.service,
        internal_port,
        internal_port,
        internal_client,
        lease_secs,
        "AetherMesh",
    );
    let reply = soap_post(igd, "AddPortMapping", &add, deadline).await?;
    if !soap_succeeded(&reply) {
        return None;
    }
    let get = soap_get_external_ip(&igd.service);
    let reply = soap_post(igd, "GetExternalIPAddress", &get, deadline).await?;
    let external_ip = parse_external_ip(&reply)?;
    Some(PortMapping {
        external: SocketAddr::from((external_ip, internal_port)),
        internal_port,
        protocol: MappingProtocol::UpnpIgd,
        lease_secs,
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
    http_exchange(authority, &request, deadline).await
}

async fn soap_post(
    igd: &IgdControl,
    action: &str,
    body: &str,
    deadline: Instant,
) -> Option<String> {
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

async fn http_exchange(authority: &str, request: &str, deadline: Instant) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    // huge is not an IGD we should be parsing.
    let mut out = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    loop {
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
    let text = String::from_utf8_lossy(&out).into_owned();
    // Body after the header block; a missing separator means
    // this was not an HTTP reply at all.
    let body_start = text.find("\r\n\r\n").map(|i| i + 4)?;
    Some(text[body_start..].to_string())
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
                natpmp_map(self.gateway?, port, DEFAULT_LEASE_SECS, timeout).await?
            }
            MappingProtocol::UpnpIgd => {
                igd_map(
                    self.igd.as_ref()?,
                    self.internal_client?,
                    port,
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
/// the gateway first (one round trip), then UPnP IGD
/// discovery. `None` means no mapping candidate — the
/// normal CGNAT/mobile-data outcome, not an error.
pub async fn map_port_managed(
    gateway: Option<Ipv4Addr>,
    internal_client: Option<Ipv4Addr>,
    internal_port: u16,
    timeout: Duration,
) -> Option<ManagedMapping> {
    if let Some(gw) = gateway
        && let Some(mapping) = natpmp_map(gw, internal_port, DEFAULT_LEASE_SECS, timeout / 2).await
    {
        return Some(ManagedMapping {
            mapping,
            gateway: Some(gw),
            igd: None,
            internal_client,
        });
    }
    let igd = discover_igd(timeout / 2).await?;
    let client = internal_client?;
    let mapping = igd_map(&igd, client, internal_port, DEFAULT_LEASE_SECS, timeout / 2).await?;
    Some(ManagedMapping {
        mapping,
        gateway,
        igd: Some(igd),
        internal_client: Some(client),
    })
}

/// Try every router-mapping route for `internal_port`:
/// NAT-PMP via the gateway first (one round trip), then UPnP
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
        .filter(|ip| ip.is_private())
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
        assert!(soap_succeeded(reply));
        assert!(!soap_succeeded(
            "<s:Fault><errorCode>718</errorCode></s:Fault>"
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
}
