#![allow(
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::module_name_repetitions,
    clippy::similar_names,
    clippy::too_many_lines
)]

//! Pure-Rust `VLESS` / `Trojan` proxy protocol codecs, share-link
//! parsing, and a real `rustls` TLS transport with SNI.
//!
//! This is the upstream leg used by the mesh VPN exit node (see
//! `exit_forwarder.rs`): the exit node connects to a user-supplied
//! `vless://` or `trojan://` server over TLS (certificate validated
//! against the bundled `webpki-roots` set, or a caller-pinned leaf
//! certificate for self-signed test/private servers) with the SNI
//! hostname from the link, then speaks the real wire request
//! header:
//!
//! - `VLESS`: version(0) + uuid(16) + addons-len(0) + command
//!   (1 TCP / 2 UDP) + port(2 BE) + address + payload; the server
//!   answers with version(0) + addons-len + addons + payload.
//! - `Trojan`: `hex(SHA-224(password))` (56 bytes) + CRLF + command
//!   (1 CONNECT / 3 UDP ASSOCIATE) + address + port(2 BE) + CRLF +
//!   payload; the server relays the TCP payload with no response
//!   header (UDP replies use the address + port + length + CRLF
//!   datagram framing).
//!
//! Honest limits: TCP/UDP transport only (`ws`/`grpc`/`reality`
//! share links are rejected with a clear error instead of being
//! silently mis-parsed); `allowInsecure=1` is refused because
//! skipping certificate validation would defeat the SNI/TLS
//! protection; the UDP framing follows the public `VLESS`/`Trojan`
//! specifications but is only exercised in tests against this
//! module's own server side, not against every third-party server.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, RootCertStore,
    ServerConfig, ServerConnection, SignatureScheme, StreamOwned,
};
use sha2::{Digest, Sha224};
use uuid::Uuid;

/// Default port for both `VLESS` and `Trojan` TLS links.
pub const DEFAULT_PROXY_PORT: u16 = 443;
/// `VLESS` command: TCP stream.
pub const VLESS_CMD_TCP: u8 = 1;
/// `VLESS` command: UDP stream.
pub const VLESS_CMD_UDP: u8 = 2;
/// `Trojan` command: TCP connect.
pub const TROJAN_CMD_TCP: u8 = 1;
/// `Trojan` command: UDP associate.
pub const TROJAN_CMD_UDP: u8 = 3;
/// Largest UDP payload a single `VLESS`/`Trojan` frame carries.
pub const MAX_UDP_FRAME_PAYLOAD: usize = 65_507;
/// Largest domain name accepted in an address field.
const MAX_DOMAIN_LEN: usize = 255;

/// Errors from the tunnel codec / TLS transport.
#[derive(Debug, thiserror::Error)]
pub enum TunnelError {
    /// Malformed or unsupported share link.
    #[error("invalid proxy share link: {0}")]
    InvalidLink(String),
    /// Malformed protocol request / address.
    #[error("invalid proxy request: {0}")]
    InvalidRequest(String),
    /// TLS configuration or handshake failure.
    #[error("TLS error: {0}")]
    Tls(String),
    /// Socket / stream I/O failure.
    #[error("I/O error: {0}")]
    Io(String),
    /// Valid link using a transport this module does not speak.
    #[error("unsupported proxy feature: {0}")]
    Unsupported(String),
}

impl From<io::Error> for TunnelError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<RustlsError> for TunnelError {
    fn from(error: RustlsError) -> Self {
        Self::Tls(error.to_string())
    }
}

/// Proxy protocol family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyProtocol {
    /// `VLESS` (UUID credential, port + address header).
    Vless,
    /// `Trojan` (SHA-224 password hash + CRLF header).
    Trojan,
}

/// Destination address inside a proxy request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// IPv4 address (type 1).
    V4(Ipv4Addr),
    /// Domain name (type 3), ASCII.
    Domain(String),
    /// IPv6 address (type 2 for VLESS, 4 for Trojan).
    V6(Ipv6Addr),
}

impl Address {
    /// Parse a host string (IPv4, IPv6 or domain).
    ///
    /// # Errors
    ///
    /// Rejects empty / oversized / non-ASCII domain names.
    pub fn parse(host: &str) -> Result<Self, TunnelError> {
        let trimmed = host.trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            return Ok(Self::V4(ip));
        }
        if let Ok(ip) = trimmed.parse::<Ipv6Addr>() {
            return Ok(Self::V6(ip));
        }
        if trimmed.is_empty() || trimmed.len() > MAX_DOMAIN_LEN || !trimmed.is_ascii() {
            return Err(TunnelError::InvalidRequest(format!(
                "invalid destination host {host:?}"
            )));
        }
        Ok(Self::Domain(trimmed.to_string()))
    }

    /// Encode the address in `VLESS` address format.
    fn encode_vless(&self, out: &mut Vec<u8>) -> Result<(), TunnelError> {
        match self {
            Self::V4(ip) => {
                out.push(1);
                out.extend_from_slice(&ip.octets());
            }
            Self::Domain(domain) => {
                let len = u8::try_from(domain.len())
                    .map_err(|_| TunnelError::InvalidRequest("domain too long".into()))?;
                out.push(2);
                out.push(len);
                out.extend_from_slice(domain.as_bytes());
            }
            Self::V6(ip) => {
                out.push(3);
                out.extend_from_slice(&ip.octets());
            }
        }
        Ok(())
    }

    /// Encode the address in `Trojan` (SOCKS5-style) format.
    fn encode_trojan(&self, out: &mut Vec<u8>) -> Result<(), TunnelError> {
        match self {
            Self::V4(ip) => {
                out.push(1);
                out.extend_from_slice(&ip.octets());
            }
            Self::Domain(domain) => {
                let len = u8::try_from(domain.len())
                    .map_err(|_| TunnelError::InvalidRequest("domain too long".into()))?;
                out.push(3);
                out.push(len);
                out.extend_from_slice(domain.as_bytes());
            }
            Self::V6(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
        }
        Ok(())
    }

    /// Decode an address with the given type byte set; returns
    /// the address and the number of bytes consumed. `domain_type`
    /// and `v6_type` differ between `VLESS` (2, 3) and `Trojan`
    /// (3, 4).
    fn decode(
        kind: u8,
        buf: &[u8],
        domain_type: u8,
        v6_type: u8,
    ) -> Result<(Self, usize), TunnelError> {
        if kind == 1 {
            let raw: [u8; 4] = buf
                .get(..4)
                .ok_or_else(|| TunnelError::InvalidRequest("truncated IPv4 address".into()))?
                .try_into()
                .map_err(|_| TunnelError::InvalidRequest("truncated IPv4 address".into()))?;
            return Ok((Self::V4(Ipv4Addr::from(raw)), 4));
        }
        if kind == v6_type {
            let raw: [u8; 16] = buf
                .get(..16)
                .ok_or_else(|| TunnelError::InvalidRequest("truncated IPv6 address".into()))?
                .try_into()
                .map_err(|_| TunnelError::InvalidRequest("truncated IPv6 address".into()))?;
            return Ok((Self::V6(Ipv6Addr::from(raw)), 16));
        }
        if kind == domain_type {
            let len =
                usize::from(*buf.first().ok_or_else(|| {
                    TunnelError::InvalidRequest("truncated domain length".into())
                })?);
            let raw = buf
                .get(1..1 + len)
                .ok_or_else(|| TunnelError::InvalidRequest("truncated domain".into()))?;
            let domain = std::str::from_utf8(raw)
                .map_err(|_| TunnelError::InvalidRequest("non-UTF-8 domain".into()))?;
            return Ok((Self::Domain(domain.to_string()), 1 + len));
        }
        Err(TunnelError::InvalidRequest(format!(
            "unknown address type {kind}"
        )))
    }

    /// The address as a dialable host string.
    #[must_use]
    pub fn host_string(&self) -> String {
        match self {
            Self::V4(ip) => ip.to_string(),
            Self::V6(ip) => ip.to_string(),
            Self::Domain(domain) => domain.clone(),
        }
    }
}

/// Parsed `vless://` / `trojan://` share link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyLink {
    /// Protocol family.
    pub protocol: ProxyProtocol,
    /// UUID (`VLESS`) or password (`Trojan`).
    pub credential: String,
    /// Server host name or IP.
    pub host: String,
    /// Server TCP port.
    pub port: u16,
    /// TLS SNI hostname sent in the ClientHello (defaults to `host`).
    pub sni: String,
    /// Optional display name from the link fragment.
    pub name: String,
    /// Optional pinned leaf certificate (DER, base64-encoded) for
    /// self-signed or private-CA servers. When set, the TLS
    /// handshake validates the server's leaf certificate against
    /// this pinned value instead of the public WebPKI roots.
    pub pinned_cert: Option<String>,
}

impl ProxyLink {
    /// Parse a `vless://` or `trojan://` share link. Only TLS over
    /// TCP is accepted; plaintext (`security=none`), `ws`/`grpc`/
    /// `reality` transports and `allowInsecure=1` are refused with
    /// an explicit error instead of being mis-used.
    ///
    /// # Errors
    ///
    /// [`TunnelError::InvalidLink`] for malformed links,
    /// [`TunnelError::Unsupported`] for valid-but-unsupported
    /// transports/options.
    pub fn parse(link: &str) -> Result<Self, TunnelError> {
        let trimmed = link.trim();
        let (protocol, rest) = if let Some(rest) = trimmed.strip_prefix("vless://") {
            (ProxyProtocol::Vless, rest)
        } else if let Some(rest) = trimmed.strip_prefix("trojan://") {
            (ProxyProtocol::Trojan, rest)
        } else {
            return Err(TunnelError::InvalidLink(
                "link must start with vless:// or trojan://".into(),
            ));
        };
        let (body, fragment) = rest.split_once('#').map_or((rest, ""), |(b, f)| (b, f));
        let (authority, query) = body.split_once('?').map_or((body, ""), |(a, q)| (a, q));
        let (credential_raw, host_port) = authority
            .split_once('@')
            .ok_or_else(|| TunnelError::InvalidLink("missing credential@host:port".into()))?;
        if credential_raw.is_empty() {
            return Err(TunnelError::InvalidLink("empty credential".into()));
        }
        let credential = percent_decode(credential_raw)?;
        let (host, port) = split_host_port(host_port)?;
        if host.is_empty() {
            return Err(TunnelError::InvalidLink("empty server host".into()));
        }
        let mut sni = host.clone();
        let mut name = percent_decode(fragment)?;
        let mut pinned_cert: Option<String> = None;
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (key, value) = pair.split_once('=').map_or((pair, ""), |(k, v)| (k, v));
            let value = percent_decode(value)?;
            match key {
                "" => {}
                "sni" | "peer" if !value.is_empty() => sni = value,
                "security" => match value.as_str() {
                    "" | "tls" => {}
                    "none" => {
                        return Err(TunnelError::Unsupported(
                            "plaintext security=none is refused; use TLS".into(),
                        ));
                    }
                    other => {
                        return Err(TunnelError::Unsupported(format!(
                            "security={other} is not supported (TLS only)"
                        )));
                    }
                },
                "type" => match value.as_str() {
                    "" | "tcp" | "raw" => {}
                    other => {
                        return Err(TunnelError::Unsupported(format!(
                            "transport type={other} is not supported (TCP only)"
                        )));
                    }
                },
                "allowInsecure" if value == "1" || value.eq_ignore_ascii_case("true") => {
                    return Err(TunnelError::InvalidLink(
                        "allowInsecure=1 is refused; certificate validation stays on".into(),
                    ));
                }
                "encryption" if !value.is_empty() && value != "none" => {
                    return Err(TunnelError::Unsupported(format!(
                        "VLESS encryption={value} is not supported"
                    )));
                }
                "flow" if !value.is_empty() && value != "none" => {
                    return Err(TunnelError::Unsupported(format!(
                        "VLESS flow={value} is not supported"
                    )));
                }
                "headerType" if !value.is_empty() && value != "none" => {
                    return Err(TunnelError::Unsupported(format!(
                        "TCP obfuscation headerType={value} is not supported"
                    )));
                }
                "name" if !value.is_empty() => name = value,
                "pinned_cert" if !value.is_empty() => {
                    // Validate base64 format
                    if base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &value)
                        .is_err()
                    {
                        return Err(TunnelError::InvalidLink(
                            "pinned_cert must be valid base64-encoded DER".into(),
                        ));
                    }
                    pinned_cert = Some(value);
                }
                _ => {}
            }
        }
        if protocol == ProxyProtocol::Vless && Uuid::parse_str(&credential).is_err() {
            return Err(TunnelError::InvalidLink(
                "VLESS credential is not a valid UUID".into(),
            ));
        }
        if !sni.is_ascii() || sni.is_empty() {
            return Err(TunnelError::InvalidLink(
                "SNI hostname must be non-empty ASCII".into(),
            ));
        }
        Ok(Self {
            protocol,
            credential,
            host,
            port,
            sni,
            name,
            pinned_cert,
        })
    }

    /// Connect a TLS tunnel through this proxy to the given TCP
    /// destination. Uses the `pinned_cert` from this `ProxyLink` if
    /// set (for self-signed / private servers); otherwise validates
    /// against the bundled public root store.
    ///
    /// # Errors
    ///
    /// Resolution, TCP, TLS/SNI and proxy request write failures.
    pub fn connect_stream_tcp(
        &self,
        dst_host: &str,
        dst_port: u16,
        timeout: Duration,
    ) -> Result<ProxyStream, TunnelError> {
        let address = Address::parse(dst_host)?;
        let pinned_bytes = self.pinned_cert.as_deref().and_then(|s| {
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s).ok()
        });
        let pinned = pinned_bytes.as_deref();
        ProxyStream::connect_tcp(self, &address, dst_port, pinned, timeout)
    }

    /// Connect a UDP-associate tunnel through this proxy to the given
    /// destination. Uses the `pinned_cert` from this `ProxyLink` if
    /// set (for self-signed / private servers); `None` validates
    /// against the bundled public root store.
    ///
    /// # Errors
    ///
    /// Resolution, TCP, TLS/SNI and proxy request write failures.
    pub fn connect_stream_udp(
        &self,
        dst_host: &str,
        dst_port: u16,
        timeout: Duration,
    ) -> Result<ProxyStream, TunnelError> {
        let address = Address::parse(dst_host)?;
        let pinned_bytes = self.pinned_cert.as_deref().and_then(|s| {
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s).ok()
        });
        let pinned = pinned_bytes.as_deref();
        ProxyStream::connect_udp(self, &address, dst_port, pinned, timeout)
    }
}

fn split_host_port(host_port: &str) -> Result<(String, u16), TunnelError> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| TunnelError::InvalidLink("unterminated IPv6 literal".into()))?;
        let port = if tail.is_empty() {
            DEFAULT_PROXY_PORT
        } else if let Some(port) = tail.strip_prefix(':') {
            if port.is_empty() {
                return Err(TunnelError::InvalidLink("empty port".into()));
            }
            port.parse::<u16>()
                .map_err(|_| TunnelError::InvalidLink(format!("invalid port {port:?}")))?
        } else {
            return Err(TunnelError::InvalidLink(
                "unexpected text after IPv6 literal".into(),
            ));
        };
        return Ok((host.to_string(), port));
    }
    match host_port.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() => {
            let port = port
                .parse::<u16>()
                .map_err(|_| TunnelError::InvalidLink(format!("invalid port {port:?}")))?;
            Ok((host.to_string(), port))
        }
        Some(_) => Err(TunnelError::InvalidLink("empty port".into())),
        None => Ok((host_port.to_string(), DEFAULT_PROXY_PORT)),
    }
}

fn percent_decode(input: &str) -> Result<String, TunnelError> {
    if !input.contains('%') {
        return Ok(input.to_string());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hi = *bytes
                .get(index + 1)
                .ok_or_else(|| TunnelError::InvalidLink("truncated percent escape".into()))?;
            let lo = *bytes
                .get(index + 2)
                .ok_or_else(|| TunnelError::InvalidLink("truncated percent escape".into()))?;
            let hi = char::from(hi)
                .to_digit(16)
                .ok_or_else(|| TunnelError::InvalidLink("bad percent escape".into()))?;
            let lo = char::from(lo)
                .to_digit(16)
                .ok_or_else(|| TunnelError::InvalidLink("bad percent escape".into()))?;
            out.push(u8::try_from(hi * 16 + lo).unwrap_or(0));
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| TunnelError::InvalidLink("percent-decoded value is not UTF-8".into()))
}

/// Build a `VLESS` request header + initial payload.
///
/// # Errors
///
/// Returns [`TunnelError::InvalidRequest`] for an over-long domain.
pub fn build_vless_request(
    uuid: Uuid,
    command: u8,
    address: &Address,
    port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, TunnelError> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.push(0); // version
    out.extend_from_slice(uuid.as_bytes());
    out.push(0); // addons length
    out.push(command);
    out.extend_from_slice(&port.to_be_bytes());
    address.encode_vless(&mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parsed `VLESS` request (server side / tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VlessRequest {
    /// Client UUID.
    pub uuid: Uuid,
    /// Command byte (`1` TCP, `2` UDP).
    pub command: u8,
    /// Destination address.
    pub address: Address,
    /// Destination port.
    pub port: u16,
    /// Offset where payload bytes begin.
    pub payload_offset: usize,
}

/// Parse a `VLESS` request header.
///
/// # Errors
///
/// [`TunnelError::InvalidRequest`] for truncated/unsupported input.
pub fn parse_vless_request(buf: &[u8]) -> Result<VlessRequest, TunnelError> {
    let min = 1 + 16 + 1 + 1 + 2 + 1;
    if buf.len() < min {
        return Err(TunnelError::InvalidRequest("truncated VLESS header".into()));
    }
    if buf[0] != 0 {
        return Err(TunnelError::InvalidRequest(format!(
            "unsupported VLESS version {}",
            buf[0]
        )));
    }
    let uuid_bytes: [u8; 16] = buf[1..17]
        .try_into()
        .map_err(|_| TunnelError::InvalidRequest("truncated VLESS UUID".into()))?;
    let uuid = Uuid::from_bytes(uuid_bytes);
    let addons_len = usize::from(buf[17]);
    let mut cursor = 18 + addons_len;
    let command = *buf
        .get(cursor)
        .ok_or_else(|| TunnelError::InvalidRequest("truncated VLESS command".into()))?;
    cursor += 1;
    let port_bytes = buf
        .get(cursor..cursor + 2)
        .ok_or_else(|| TunnelError::InvalidRequest("truncated VLESS port".into()))?;
    let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
    cursor += 2;
    let kind = *buf
        .get(cursor)
        .ok_or_else(|| TunnelError::InvalidRequest("truncated VLESS address type".into()))?;
    cursor += 1;
    let (address, consumed) = Address::decode(kind, &buf[cursor..], 2, 3)?;
    cursor += consumed;
    if cursor > buf.len() {
        return Err(TunnelError::InvalidRequest(
            "truncated VLESS address".into(),
        ));
    }
    Ok(VlessRequest {
        uuid,
        command,
        address,
        port,
        payload_offset: cursor,
    })
}

/// Parse the 2-byte `VLESS` response prefix (version, addons
/// length) and return how many header bytes to skip.
///
/// # Errors
///
/// [`TunnelError::InvalidRequest`] for a non-zero version or a
/// truncated addon block.
pub fn parse_vless_response_header(buf: &[u8]) -> Result<usize, TunnelError> {
    if buf.len() < 2 {
        return Err(TunnelError::InvalidRequest(
            "truncated VLESS response header".into(),
        ));
    }
    if buf[0] != 0 {
        return Err(TunnelError::InvalidRequest(format!(
            "unsupported VLESS response version {}",
            buf[0]
        )));
    }
    let skip = 2 + usize::from(buf[1]);
    if buf.len() < skip {
        return Err(TunnelError::InvalidRequest(
            "truncated VLESS response addons".into(),
        ));
    }
    Ok(skip)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// `Trojan` password digest: lowercase hex of SHA-224(password),
/// 56 ASCII bytes.
#[must_use]
pub fn trojan_auth_hash(password: &str) -> String {
    let digest = Sha224::digest(password.as_bytes());
    hex_encode(digest.as_slice())
}

/// Build a `Trojan` request header + initial payload.
///
/// # Errors
///
/// Returns [`TunnelError::InvalidRequest`] for an over-long domain.
pub fn build_trojan_request(
    password: &str,
    command: u8,
    address: &Address,
    port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, TunnelError> {
    let mut out = Vec::with_capacity(58 + 2 + 1 + 18 + 4 + payload.len());
    out.extend_from_slice(trojan_auth_hash(password).as_bytes());
    out.extend_from_slice(b"\r\n");
    out.push(command);
    address.encode_trojan(&mut out)?;
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parsed `Trojan` request (server side / tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrojanRequest {
    /// Whether the password hash matched the expected password.
    pub authenticated: bool,
    /// Command byte (`1` CONNECT, `3` UDP ASSOCIATE).
    pub command: u8,
    /// Destination address.
    pub address: Address,
    /// Destination port.
    pub port: u16,
    /// Offset where payload bytes begin.
    pub payload_offset: usize,
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Parse a `Trojan` request header. Invalid credentials are reported
/// via [`TrojanRequest::authenticated`] = `false` (the caller must
/// close the connection without revealing which field was wrong).
///
/// # Errors
///
/// [`TunnelError::InvalidRequest`] for truncated/malformed requests.
pub fn parse_trojan_request(password: &str, buf: &[u8]) -> Result<TrojanRequest, TunnelError> {
    if buf.len() < 56 + 2 + 1 + 1 + 2 + 2 {
        return Err(TunnelError::InvalidRequest(
            "truncated Trojan header".into(),
        ));
    }
    let expected = trojan_auth_hash(password);
    let authenticated = constant_time_eq(&buf[..56], expected.as_bytes());
    if &buf[56..58] != b"\r\n" {
        return Err(TunnelError::InvalidRequest(
            "Trojan header missing CRLF after password".into(),
        ));
    }
    let command = buf[58];
    let kind = buf[59];
    let (address, consumed) = Address::decode(kind, &buf[60..], 3, 4)?;
    let mut cursor = 60 + consumed;
    let port_bytes = buf
        .get(cursor..cursor + 2)
        .ok_or_else(|| TunnelError::InvalidRequest("truncated Trojan port".into()))?;
    let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
    cursor += 2;
    if buf.get(cursor..cursor + 2) != Some(&b"\r\n"[..]) {
        return Err(TunnelError::InvalidRequest(
            "Trojan header missing CRLF before payload".into(),
        ));
    }
    cursor += 2;
    Ok(TrojanRequest {
        authenticated,
        command,
        address,
        port,
        payload_offset: cursor,
    })
}

/// Encode one `Trojan` UDP datagram frame.
///
/// # Errors
///
/// [`TunnelError::InvalidRequest`] for an over-long domain/payload.
pub fn build_trojan_udp(
    address: &Address,
    port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, TunnelError> {
    let len = u16::try_from(payload.len())
        .map_err(|_| TunnelError::InvalidRequest("UDP payload too long".into()))?;
    let mut out = Vec::with_capacity(18 + payload.len());
    address.encode_trojan(&mut out)?;
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode one `Trojan` UDP datagram frame (address + port + length
/// + CRLF + payload).
///
/// # Errors
///
/// [`TunnelError::InvalidRequest`] for truncated frames.
pub fn parse_trojan_udp(buf: &[u8]) -> Result<(Address, u16, Vec<u8>), TunnelError> {
    let kind = *buf
        .first()
        .ok_or_else(|| TunnelError::InvalidRequest("empty Trojan UDP frame".into()))?;
    let (address, consumed) = Address::decode(kind, &buf[1..], 3, 4)?;
    let mut cursor = 1 + consumed;
    let head = buf
        .get(cursor..cursor + 6)
        .ok_or_else(|| TunnelError::InvalidRequest("truncated Trojan UDP header".into()))?;
    let port = u16::from_be_bytes([head[0], head[1]]);
    let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
    if &head[4..6] != b"\r\n" {
        return Err(TunnelError::InvalidRequest(
            "Trojan UDP frame missing CRLF".into(),
        ));
    }
    cursor += 6;
    let payload = buf
        .get(cursor..cursor + len)
        .ok_or_else(|| TunnelError::InvalidRequest("truncated Trojan UDP payload".into()))?;
    Ok((address, port, payload.to_vec()))
}

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Certificate verifier that accepts exactly one pinned leaf
/// certificate (DER bytes) while still verifying the handshake
/// signatures with the provider's algorithms.
#[derive(Debug)]
struct PinnedCertVerifier {
    cert_der: Vec<u8>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if constant_time_eq(end_entity.as_ref(), &self.cert_der) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::General(
                "server certificate does not match the pinned certificate".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Build a `rustls` client configuration for `sni`. When
/// `pinned_cert` is `Some(der)` only that exact leaf certificate is
/// accepted; otherwise the bundled public `webpki-roots` are used.
///
/// # Errors
///
/// Returns [`TunnelError`] when `sni` is not a valid DNS name / IP or
/// the TLS provider cannot be initialised.
pub fn client_tls_config(
    sni: &str,
    pinned_cert: Option<&[u8]>,
) -> Result<Arc<ClientConfig>, TunnelError> {
    ServerName::try_from(sni.to_string())
        .map_err(|_| TunnelError::InvalidLink(format!("invalid SNI hostname {sni:?}")))?;
    let provider = ring_provider();
    if let Some(pin) = pinned_cert {
        let algorithms = provider.signature_verification_algorithms;
        let verifier = PinnedCertVerifier {
            cert_der: pin.to_vec(),
            algorithms,
        };
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        return Ok(Arc::new(config));
    }
    let mut roots = RootCertStore::empty();
    roots
        .roots
        .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Build a `rustls` server configuration from a DER leaf certificate
/// chain and a PKCS#8 DER private key.
///
/// # Errors
///
/// Returns [`TunnelError`] when the certificate/key pair is invalid.
pub fn server_tls_config(
    cert_chain_der: Vec<Vec<u8>>,
    key_pkcs8_der: Vec<u8>,
) -> Result<Arc<ServerConfig>, TunnelError> {
    let provider = ring_provider();
    let certs: Vec<CertificateDer<'static>> = cert_chain_der
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8_der));
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Arc::new(config))
}

fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, TunnelError> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| TunnelError::Io(format!("resolve {host}:{port}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(TunnelError::Io(format!("no address for {host}:{port}")));
    }
    let mut last_error = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(TunnelError::Io(format!(
        "connect {host}:{port}: {}",
        last_error.map_or_else(|| "no address".to_string(), |e| e.to_string())
    )))
}

/// Open a TLS connection to `host:port` with SNI `sni`, validating
/// the server certificate against the public root store or the
/// optional pinned leaf DER bytes. Performs the full TLS handshake
/// before returning.
///
/// # Errors
///
/// Resolution, TCP connect, TLS config/handshake failures.
pub fn connect_tls_tcp(
    host: &str,
    port: u16,
    sni: &str,
    pinned_cert: Option<&[u8]>,
    timeout: Duration,
) -> Result<StreamOwned<ClientConnection, TcpStream>, TunnelError> {
    let config = client_tls_config(sni, pinned_cert)?;
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|_| TunnelError::InvalidLink(format!("invalid SNI hostname {sni:?}")))?;
    let mut tcp = connect_tcp(host, port, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    let mut conn = ClientConnection::new(config, server_name)?;
    conn.complete_io(&mut tcp)
        .map_err(|e| TunnelError::Io(format!("TLS handshake with {host}:{port}: {e}")))?;
    Ok(StreamOwned::new(conn, tcp))
}

/// Accept one TLS connection on `tcp`, read the ClientHello and
/// enforce `expected_sni` (case-insensitive) before completing the
/// handshake. Returns the server stream and the SNI the client sent.
///
/// # Errors
///
/// TLS handshake failures, missing/disallowed SNI, I/O errors.
pub fn accept_tls_server(
    mut tcp: TcpStream,
    config: Arc<ServerConfig>,
    expected_sni: Option<&[&str]>,
    timeout: Duration,
) -> Result<(StreamOwned<ServerConnection, TcpStream>, Option<String>), TunnelError> {
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    let mut acceptor = rustls::server::Acceptor::default();
    loop {
        match acceptor.accept() {
            Ok(Some(accepted)) => {
                let sni = accepted.client_hello().server_name().map(str::to_string);
                if let Some(allowed) = expected_sni {
                    let matches = sni.as_deref().is_some_and(|name| {
                        allowed.iter().any(|want| want.eq_ignore_ascii_case(name))
                    });
                    if !matches {
                        return Err(TunnelError::Tls(format!(
                            "SNI {:?} is not allowed",
                            sni.as_deref().unwrap_or("<missing>")
                        )));
                    }
                }
                let conn = accepted
                    .into_connection(config)
                    .map_err(|(error, mut alert)| {
                        let _ = alert.write_all(&mut tcp);
                        TunnelError::Tls(error.to_string())
                    })?;
                let mut stream = StreamOwned::new(conn, tcp);
                stream
                    .conn
                    .complete_io(&mut stream.sock)
                    .map_err(|e| TunnelError::Io(format!("server TLS handshake: {e}")))?;
                return Ok((stream, sni));
            }
            Ok(None) => {
                let read = acceptor
                    .read_tls(&mut tcp)
                    .map_err(|e| TunnelError::Io(format!("read ClientHello: {e}")))?;
                if read == 0 {
                    return Err(TunnelError::Io(
                        "connection closed before the TLS ClientHello".into(),
                    ));
                }
            }
            Err((error, mut alert)) => {
                let _ = alert.write_all(&mut tcp);
                return Err(TunnelError::Tls(error.to_string()));
            }
        }
    }
}

/// A connected, TLS-protected proxy stream. Implements [`Read`] and
/// [`Write`] for the payload after the protocol response header is
/// consumed; UDP-associate mode uses [`ProxyStream::send_udp`] /
/// [`ProxyStream::recv_udp`].
pub struct ProxyStream {
    protocol: ProxyProtocol,
    stream: StreamOwned<ClientConnection, TcpStream>,
    header_pending: bool,
    udp_destination: Option<(Address, u16)>,
}

impl ProxyStream {
    /// Connect and send a TCP proxy request for
    /// `address:port`.
    ///
    /// # Errors
    ///
    /// TLS/connection and proxy request encoding/write failures.
    pub fn connect_tcp(
        link: &ProxyLink,
        address: &Address,
        port: u16,
        pinned_cert: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Self, TunnelError> {
        let mut stream = connect_tls_tcp(&link.host, link.port, &link.sni, pinned_cert, timeout)?;
        let _ = stream.sock.set_read_timeout(Some(timeout));
        let _ = stream.sock.set_write_timeout(Some(timeout));
        let header = match link.protocol {
            ProxyProtocol::Vless => {
                let uuid = Uuid::parse_str(&link.credential)
                    .map_err(|_| TunnelError::InvalidLink("invalid VLESS UUID".into()))?;
                build_vless_request(uuid, VLESS_CMD_TCP, address, port, &[])?
            }
            ProxyProtocol::Trojan => {
                build_trojan_request(&link.credential, TROJAN_CMD_TCP, address, port, &[])?
            }
        };
        stream.write_all(&header)?;
        stream.flush()?;
        Ok(Self {
            protocol: link.protocol,
            stream,
            // Only VLESS sends a response header; Trojan relays
            // the TCP payload directly after the request.
            header_pending: link.protocol == ProxyProtocol::Vless,
            udp_destination: None,
        })
    }

    /// Connect and send a UDP-associate proxy request for
    /// `address:port`; use [`ProxyStream::send_udp`] and
    /// [`ProxyStream::recv_udp`] afterwards.
    ///
    /// # Errors
    ///
    /// TLS/connection and proxy request encoding/write failures.
    pub fn connect_udp(
        link: &ProxyLink,
        address: &Address,
        port: u16,
        pinned_cert: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Self, TunnelError> {
        let mut stream = connect_tls_tcp(&link.host, link.port, &link.sni, pinned_cert, timeout)?;
        let _ = stream.sock.set_read_timeout(Some(timeout));
        let _ = stream.sock.set_write_timeout(Some(timeout));
        let header = match link.protocol {
            ProxyProtocol::Vless => {
                let uuid = Uuid::parse_str(&link.credential)
                    .map_err(|_| TunnelError::InvalidLink("invalid VLESS UUID".into()))?;
                build_vless_request(uuid, VLESS_CMD_UDP, address, port, &[])?
            }
            ProxyProtocol::Trojan => {
                build_trojan_request(&link.credential, TROJAN_CMD_UDP, address, port, &[])?
            }
        };
        stream.write_all(&header)?;
        stream.flush()?;
        Ok(Self {
            protocol: link.protocol,
            stream,
            // VLESS UDP replies start with the response header;
            // Trojan UDP replies start directly with a datagram.
            header_pending: link.protocol == ProxyProtocol::Vless,
            udp_destination: Some((address.clone(), port)),
        })
    }

    /// Consume the protocol response header (if not already done).
    fn consume_header(&mut self) -> io::Result<()> {
        if !self.header_pending {
            return Ok(());
        }
        let mut prefix = [0u8; 2];
        self.stream.read_exact(&mut prefix)?;
        if self.protocol == ProxyProtocol::Vless {
            if prefix[0] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported VLESS response version",
                ));
            }
            if prefix[1] > 0 {
                let mut skip = vec![0u8; usize::from(prefix[1])];
                self.stream.read_exact(&mut skip)?;
            }
        }
        self.header_pending = false;
        Ok(())
    }

    /// Send one UDP datagram through the associate tunnel.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] when not in UDP mode or the
    /// payload is too long; I/O errors from the stream.
    pub fn send_udp(&mut self, payload: &[u8]) -> io::Result<()> {
        let Some((address, port)) = self.udp_destination.clone() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "proxy stream is not a UDP associate",
            ));
        };
        if payload.len() > MAX_UDP_FRAME_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP payload exceeds the proxy frame limit",
            ));
        }
        let frame = match self.protocol {
            ProxyProtocol::Vless => {
                let len = u16::try_from(payload.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "UDP payload too long")
                })?;
                let mut frame = Vec::with_capacity(2 + payload.len());
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(payload);
                frame
            }
            ProxyProtocol::Trojan => build_trojan_udp(&address, port, payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?,
        };
        self.stream.write_all(&frame)?;
        self.stream.flush()
    }

    /// Receive one UDP datagram from the associate tunnel.
    ///
    /// # Errors
    ///
    /// I/O errors (including `WouldBlock`/`TimedOut` when the
    /// underlying socket has a read timeout) and malformed frames.
    pub fn recv_udp(&mut self) -> io::Result<Vec<u8>> {
        self.consume_header()?;
        match self.protocol {
            ProxyProtocol::Vless => {
                let mut len_buf = [0u8; 2];
                self.stream.read_exact(&mut len_buf)?;
                let len = usize::from(u16::from_be_bytes(len_buf));
                let mut payload = vec![0u8; len];
                self.stream.read_exact(&mut payload)?;
                Ok(payload)
            }
            ProxyProtocol::Trojan => {
                let mut kind = [0u8; 1];
                self.stream.read_exact(&mut kind)?;
                let skip_len = match kind[0] {
                    1 => 4 + 2 + 2 + 2,
                    3 => {
                        let mut dlen = [0u8; 1];
                        self.stream.read_exact(&mut dlen)?;
                        usize::from(dlen[0]) + 2 + 2 + 2
                    }
                    4 => 16 + 2 + 2 + 2,
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unknown Trojan UDP address type {other}"),
                        ));
                    }
                };
                let mut header = vec![0u8; skip_len];
                self.stream.read_exact(&mut header)?;
                let len = usize::from(u16::from_be_bytes([
                    header[header.len() - 4],
                    header[header.len() - 3],
                ]));
                let mut payload = vec![0u8; len];
                self.stream.read_exact(&mut payload)?;
                Ok(payload)
            }
        }
    }

    /// Signal end-of-stream to the proxy server: TLS
    /// `close_notify` followed by a TCP write half-close.
    pub fn shutdown_write(&mut self) {
        self.stream.conn.send_close_notify();
        let _ = self.stream.flush();
        let _ = self.stream.sock.shutdown(std::net::Shutdown::Write);
    }

    /// Set the underlying socket's read timeout.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        let _ = self.stream.sock.set_read_timeout(timeout);
    }
}

impl Read for ProxyStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.consume_header()?;
        self.stream.read(buf)
    }
}

impl Write for ProxyStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::generate_simple_self_signed;
    use std::net::TcpListener;
    use std::thread;

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    #[test]
    fn share_link_parser_accepts_vless_and_trojan_tls() {
        let vless = format!(
            "vless://{UUID}@proxy.example:443?encryption=none&security=tls&sni=front.example&type=tcp#My%20Node"
        );
        let link = ProxyLink::parse(&vless).unwrap();
        assert_eq!(link.protocol, ProxyProtocol::Vless);
        assert_eq!(link.credential, UUID);
        assert_eq!(link.host, "proxy.example");
        assert_eq!(link.port, 443);
        assert_eq!(link.sni, "front.example");
        assert_eq!(link.name, "My Node");

        let trojan =
            ProxyLink::parse("trojan://s3cret@203.0.113.9:8443?sni=cdn.example#t").unwrap();
        assert_eq!(trojan.protocol, ProxyProtocol::Trojan);
        assert_eq!(trojan.credential, "s3cret");
        assert_eq!(trojan.host, "203.0.113.9");
        assert_eq!(trojan.port, 8443);
        assert_eq!(trojan.sni, "cdn.example");

        let v6 = format!("vless://{UUID}@[2001:db8::1]:443?security=tls");
        let link = ProxyLink::parse(&v6).unwrap();
        assert_eq!(link.host, "2001:db8::1");
        assert_eq!(link.sni, "2001:db8::1");
    }

    #[test]
    fn share_link_parser_rejects_unsafe_or_unsupported_options() {
        assert!(matches!(
            ProxyLink::parse("http://example.com"),
            Err(TunnelError::InvalidLink(_))
        ));
        let no_uuid = ProxyLink::parse("vless://not-a-uuid@proxy.example:443");
        assert!(matches!(no_uuid, Err(TunnelError::InvalidLink(_))));
        let insecure = format!("vless://{UUID}@proxy.example:443?security=tls&allowInsecure=1");
        assert!(matches!(
            ProxyLink::parse(&insecure),
            Err(TunnelError::InvalidLink(_))
        ));
        let plaintext = format!("vless://{UUID}@proxy.example:443?security=none");
        assert!(matches!(
            ProxyLink::parse(&plaintext),
            Err(TunnelError::Unsupported(_))
        ));
        let ws = format!("vless://{UUID}@proxy.example:443?type=ws");
        assert!(matches!(
            ProxyLink::parse(&ws),
            Err(TunnelError::Unsupported(_))
        ));
    }

    #[test]
    fn vless_request_round_trips() {
        let uuid = Uuid::parse_str(UUID).unwrap();
        for address in [
            Address::V4(Ipv4Addr::new(1, 1, 1, 1)),
            Address::Domain("example.com".into()),
            Address::V6("2001:db8::5".parse().unwrap()),
        ] {
            let wire = build_vless_request(uuid, VLESS_CMD_TCP, &address, 443, b"hello").unwrap();
            let parsed = parse_vless_request(&wire).unwrap();
            assert_eq!(parsed.uuid, uuid);
            assert_eq!(parsed.command, VLESS_CMD_TCP);
            assert_eq!(parsed.address, address);
            assert_eq!(parsed.port, 443);
            assert_eq!(&wire[parsed.payload_offset..], b"hello");
        }
        assert_eq!(parse_vless_response_header(&[0, 0, 7]).unwrap(), 2);
        assert_eq!(parse_vless_response_header(&[0, 2, 9, 9, 7]).unwrap(), 4);
        assert!(parse_vless_response_header(&[1, 0]).is_err());
    }

    #[test]
    fn trojan_request_and_udp_frames_round_trip() {
        let address = Address::V4(Ipv4Addr::new(8, 8, 8, 8));
        let wire = build_trojan_request("hunter2", TROJAN_CMD_TCP, &address, 53, b"abc").unwrap();
        assert_eq!(trojan_auth_hash("hunter2").len(), 56);
        let parsed = parse_trojan_request("hunter2", &wire).unwrap();
        assert!(parsed.authenticated);
        assert_eq!(parsed.command, TROJAN_CMD_TCP);
        assert_eq!(parsed.address, address);
        assert_eq!(parsed.port, 53);
        assert_eq!(&wire[parsed.payload_offset..], b"abc");

        let wrong = parse_trojan_request("wrong", &wire).unwrap();
        assert!(!wrong.authenticated);
        assert!(parse_trojan_request("hunter2", &wire[..40]).is_err());

        let frame = build_trojan_udp(&address, 53, b"query").unwrap();
        let (decoded_addr, port, payload) = parse_trojan_udp(&frame).unwrap();
        assert_eq!(decoded_addr, address);
        assert_eq!(port, 53);
        assert_eq!(payload, b"query");
    }

    fn self_signed(host: &str) -> (Vec<u8>, Vec<u8>) {
        let certified = generate_simple_self_signed(vec![host.to_string()]).unwrap();
        let cert = certified.cert.der().as_ref().to_vec();
        let key = certified.signing_key.serialize_der();
        (cert, key)
    }

    #[test]
    fn tls_rejects_wrong_pinned_cert_and_bad_sni() {
        let (cert, key) = self_signed("sni.test");
        let server = server_tls_config(vec![cert.clone()], key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = accept_tls_server(stream, server, Some(&["sni.test"]), Duration::from_secs(5));
        });
        // Wrong SNI: server sees the ClientHello SNI and rejects
        // before the handshake can finish.
        let result = connect_tls_tcp(
            &addr.ip().to_string(),
            addr.port(),
            "evil.test",
            Some(&cert),
            Duration::from_secs(5),
        );
        assert!(result.is_err(), "SNI mismatch must fail");
        let _ = handle.join();

        // Wrong pinned certificate is refused by the verifier.
        let (other_cert, other_key) = self_signed("sni.test");
        let server = server_tls_config(vec![other_cert.clone()], other_key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = accept_tls_server(stream, server, Some(&["sni.test"]), Duration::from_secs(5));
        });
        let result = connect_tls_tcp(
            &addr.ip().to_string(),
            addr.port(),
            "sni.test",
            Some(&cert),
            Duration::from_secs(5),
        );
        assert!(result.is_err(), "wrong pinned certificate must fail");
        let _ = handle.join();
    }

    #[test]
    fn vless_over_tls_with_sni_carries_echo_and_reports_sni() {
        let (cert, key) = self_signed("vless.test");
        let server = server_tls_config(vec![cert.clone()], key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (mut tls, sni) = accept_tls_server(
                stream,
                server,
                Some(&["vless.test"]),
                Duration::from_secs(5),
            )
            .unwrap();
            assert_eq!(sni.as_deref(), Some("vless.test"));
            // IPv4 VLESS request header is 26 bytes:
            // version(1) uuid(16) addons(1) cmd(1) port(2) atyp(1) ipv4(4).
            let mut header = vec![0u8; 26];
            tls.read_exact(&mut header).unwrap();
            let request = parse_vless_request(&header).unwrap();
            assert_eq!(request.command, VLESS_CMD_TCP);
            assert_eq!(request.address, Address::V4(Ipv4Addr::new(1, 2, 3, 4)));
            assert_eq!(request.port, 80);
            assert_eq!(request.payload_offset, 26);
            let mut payload = vec![0u8; b"ping through vless".len()];
            tls.read_exact(&mut payload).unwrap();
            assert_eq!(payload, b"ping through vless");
            // VLESS response: version 0, no addons, then payload.
            tls.write_all(&[0, 0]).unwrap();
            tls.write_all(&payload).unwrap();
            tls.flush().unwrap();
        });
        let link = ProxyLink {
            protocol: ProxyProtocol::Vless,
            credential: UUID.to_string(),
            host: addr.ip().to_string(),
            port: addr.port(),
            sni: "vless.test".to_string(),
            name: String::new(),
            pinned_cert: Some(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &cert,
            )),
        };
        let mut stream = link
            .connect_stream_tcp("1.2.3.4", 80, Duration::from_secs(5))
            .unwrap();
        stream.write_all(b"ping through vless").unwrap();
        stream.flush().unwrap();
        let mut reply = [0u8; 64];
        let read = stream.read(&mut reply).unwrap();
        assert_eq!(&reply[..read], b"ping through vless");
        server_handle.join().unwrap();
    }

    #[test]
    fn trojan_over_tls_with_sni_carries_echo() {
        let (cert, key) = self_signed("trojan.test");
        let server = server_tls_config(vec![cert.clone()], key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (mut tls, sni) = accept_tls_server(
                stream,
                server,
                Some(&["trojan.test"]),
                Duration::from_secs(5),
            )
            .unwrap();
            assert_eq!(sni.as_deref(), Some("trojan.test"));
            // Trojan header: hash(56) CRLF(2) cmd(1) atyp(1)
            // domain-len(1) "example.com"(11) port(2) CRLF(2) = 76.
            let mut header = vec![0u8; 76];
            tls.read_exact(&mut header).unwrap();
            let request = parse_trojan_request("pw-secret", &header).unwrap();
            assert!(request.authenticated);
            assert_eq!(request.command, TROJAN_CMD_TCP);
            assert_eq!(request.port, 443);
            assert_eq!(request.payload_offset, 76);
            let mut payload = vec![0u8; b"hello trojan".len()];
            tls.read_exact(&mut payload).unwrap();
            assert_eq!(payload, b"hello trojan");
            // Trojan relays TCP payload directly (no response header).
            tls.write_all(&payload).unwrap();
            tls.flush().unwrap();
        });
        let link = ProxyLink {
            protocol: ProxyProtocol::Trojan,
            credential: "pw-secret".to_string(),
            host: addr.ip().to_string(),
            port: addr.port(),
            sni: "trojan.test".to_string(),
            name: String::new(),
            pinned_cert: Some(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &cert,
            )),
        };
        let mut stream = link
            .connect_stream_tcp("example.com", 443, Duration::from_secs(5))
            .unwrap();
        stream.write_all(b"hello trojan").unwrap();
        stream.flush().unwrap();
        let mut reply = [0u8; 64];
        let read = stream.read(&mut reply).unwrap();
        assert_eq!(&reply[..read], b"hello trojan");
        server_handle.join().unwrap();
    }
}
