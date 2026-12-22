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
//! Honest limits: TCP/UDP transport only (`ws`/`grpc`/`reality`/
//! `xudp`/`ech` share links and Xray `pcs`/`vcn` cert-pin parameters
//! are rejected with a clear error instead of being silently
//! mis-parsed or ignored); `allowInsecure=1` (and its aliases) is
//! refused because skipping certificate validation would defeat
//! the SNI/TLS protection; an IP-literal SNI sends no SNI extension
//! (per RFC 6066, `rustls` behaviour) and validates the certificate
//! against the IP instead; a pinned leaf certificate is matched
//! exactly and its expiry/name are not separately checked (pin
//! rotation is manual); there is no transparent reconnect or
//! session-resumption cache in this module — a dead stream fails
//! and the caller (exit forwarder) builds a fresh connection per
//! flow; DNS resolution itself is the blocking system resolver and
//! is not bounded by the connect timeout, though the TCP connect
//! attempts and the TLS handshake are deadline-bounded; the UDP
//! framing follows the public `VLESS`/`Trojan` specifications but
//! is only exercised in tests against this module's own server
//! side, not against every third-party server. Partial frame reads
//! are resumable across socket read timeouts, so a caller polling
//! with a short read timeout cannot desynchronise the framing.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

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
    /// IPv4 address (type 1 in both protocols).
    V4(Ipv4Addr),
    /// Domain name (type 2 for `VLESS`, 3 for `Trojan`), ASCII.
    Domain(String),
    /// IPv6 address (type 3 for `VLESS`, 4 for `Trojan`).
    V6(Ipv6Addr),
}

/// A domain we are willing to put on the wire: non-empty ASCII,
/// bounded length, no whitespace/control or URL delimiters that
/// would corrupt the request header or smuggle a second field.
/// Underscores stay allowed (service names resolvers accept).
fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= MAX_DOMAIN_LEN
        && domain.is_ascii()
        && !domain.starts_with('.')
        && !domain.contains("..")
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

impl Address {
    /// Parse a host string (IPv4, IPv6 or domain).
    ///
    /// # Errors
    ///
    /// Rejects empty / oversized / non-ASCII domain names.
    pub fn parse(host: &str) -> Result<Self, TunnelError> {
        let trimmed = host.trim();
        // Brackets are only stripped as a matched pair around an
        // IPv6 literal; `[example.com]` or `[[::1]]` is malformed,
        // not a domain.
        let inner = if let Some(rest) = trimmed.strip_prefix('[') {
            let inside = rest.strip_suffix(']').ok_or_else(|| {
                TunnelError::InvalidRequest(format!("invalid destination host {host:?}"))
            })?;
            let ip = inside.parse::<Ipv6Addr>().map_err(|_| {
                TunnelError::InvalidRequest(format!("invalid destination host {host:?}"))
            })?;
            return Ok(Self::V6(ip));
        } else {
            trimmed
        };
        if let Ok(ip) = inner.parse::<Ipv4Addr>() {
            return Ok(Self::V4(ip));
        }
        if let Ok(ip) = inner.parse::<Ipv6Addr>() {
            return Ok(Self::V6(ip));
        }
        if !valid_domain(inner) {
            return Err(TunnelError::InvalidRequest(format!(
                "invalid destination host {host:?}"
            )));
        }
        Ok(Self::Domain(inner.to_string()))
    }

    /// Encode the address in `VLESS` address format.
    fn encode_vless(&self, out: &mut Vec<u8>) -> Result<(), TunnelError> {
        match self {
            Self::V4(ip) => {
                out.push(1);
                out.extend_from_slice(&ip.octets());
            }
            Self::Domain(domain) => {
                if !valid_domain(domain) {
                    return Err(TunnelError::InvalidRequest("invalid domain".into()));
                }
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
                if !valid_domain(domain) {
                    return Err(TunnelError::InvalidRequest("invalid domain".into()));
                }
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
            if !valid_domain(domain) {
                return Err(TunnelError::InvalidRequest("invalid domain".into()));
            }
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
///
/// `Debug` is implemented manually and redacts `credential`: a
/// share link is a bearer secret and must not land in logs.
#[derive(Clone, PartialEq, Eq)]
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
    /// ALPN protocol list from the link's `alpn=` parameter, in
    /// preference order. Empty means the client offers the default
    /// `http/1.1` (raw `VLESS`/`Trojan` over TLS); a server that
    /// requires a specific ALPN (e.g. `h2`-only) needs it listed
    /// here or the handshake fails with `no_application_protocol`.
    pub alpn: Vec<String>,
}

impl fmt::Debug for ProxyLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyLink")
            .field("protocol", &self.protocol)
            .field("credential", &"<redacted>")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("sni", &self.sni)
            .field("name", &self.name)
            .field(
                "pinned_cert",
                &self.pinned_cert.as_ref().map(|_| "<pinned>"),
            )
            .field("alpn", &self.alpn)
            .finish()
    }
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
        // Scheme is case-insensitive in the wild (`VLESS://...`).
        let lower = trimmed.to_ascii_lowercase();
        let (protocol, rest) = if lower.starts_with("vless://") {
            (ProxyProtocol::Vless, &trimmed["vless://".len()..])
        } else if lower.starts_with("trojan://") {
            (ProxyProtocol::Trojan, &trimmed["trojan://".len()..])
        } else {
            return Err(TunnelError::InvalidLink(
                "link must start with vless:// or trojan://".into(),
            ));
        };
        let (body, fragment) = rest.split_once('#').map_or((rest, ""), |(b, f)| (b, f));
        let (authority_path, query) = body.split_once('?').map_or((body, ""), |(a, q)| (a, q));
        // Many generators emit a root path (`host:443/?...` or
        // `host:443/#name`); a non-root path means a ws/http
        // transport this module does not speak.
        let authority = match authority_path.split_once('/') {
            Some((authority, "")) => authority,
            Some((_, path)) => {
                return Err(TunnelError::Unsupported(format!(
                    "transport path /{path} is not supported (raw TCP only)"
                )));
            }
            None => authority_path,
        };
        // Userinfo ends at the LAST '@' (URL rule): a Trojan
        // password containing an unencoded '@' still parses.
        let (credential_raw, host_port) = authority
            .rsplit_once('@')
            .ok_or_else(|| TunnelError::InvalidLink("missing credential@host:port".into()))?;
        if credential_raw.is_empty() {
            return Err(TunnelError::InvalidLink("empty credential".into()));
        }
        let credential = percent_decode(credential_raw)?;
        let (host_raw, port) = split_host_port(host_port)?;
        let host = percent_decode(&host_raw)?;
        if host.is_empty()
            || !host.is_ascii()
            || host
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(TunnelError::InvalidLink("invalid server host".into()));
        }
        let mut explicit_sni: Option<String> = None;
        let mut host_param: Option<String> = None;
        let mut name = percent_decode(fragment)?;
        let mut pinned_cert: Option<String> = None;
        let mut alpn: Vec<String> = Vec::new();
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (key, value) = pair.split_once('=').map_or((pair, ""), |(k, v)| (k, v));
            let key = percent_decode(key)?.to_ascii_lowercase();
            let value = percent_decode(value)?;
            let value_lower = value.to_ascii_lowercase();
            match key.as_str() {
                // `peer` is the legacy v2ray SNI alias.
                "sni" | "peer" if !value.is_empty() => explicit_sni = Some(value),
                // Camouflage host: SNI fallback when no explicit
                // `sni=` is present (first entry if a list).
                "host" if !value.is_empty() => {
                    host_param = value.split(',').next().map(|h| h.trim().to_string());
                }
                "security" => match value_lower.as_str() {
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
                "type" => match value_lower.as_str() {
                    "" | "tcp" | "raw" => {}
                    other => {
                        return Err(TunnelError::Unsupported(format!(
                            "transport type={other} is not supported (TCP only)"
                        )));
                    }
                },
                "allowinsecure" | "allow_insecure" | "insecure" | "skip-cert-verify"
                | "skipcertverify"
                    if matches!(value_lower.as_str(), "1" | "true" | "yes") =>
                {
                    return Err(TunnelError::InvalidLink(
                        "allowInsecure=1 is refused; certificate validation stays on".into(),
                    ));
                }
                "encryption" if !value.is_empty() && value_lower != "none" => {
                    return Err(TunnelError::Unsupported(format!(
                        "VLESS encryption={value} is not supported"
                    )));
                }
                "flow" if !value.is_empty() && value_lower != "none" => {
                    return Err(TunnelError::Unsupported(format!(
                        "VLESS flow={value} is not supported"
                    )));
                }
                "headertype" if !value.is_empty() && value_lower != "none" => {
                    return Err(TunnelError::Unsupported(format!(
                        "TCP obfuscation headerType={value} is not supported"
                    )));
                }
                // XUDP changes the UDP framing entirely; ignoring
                // it would send length-prefixed frames to a server
                // expecting mux frames.
                "packetencoding" if !value.is_empty() && value_lower != "none" => {
                    return Err(TunnelError::Unsupported(format!(
                        "packetEncoding={value} is not supported"
                    )));
                }
                "mode" if !value.is_empty() => {
                    return Err(TunnelError::Unsupported(format!(
                        "transport mode={value} is not supported (raw TCP only)"
                    )));
                }
                "path" if !value.is_empty() && value != "/" => {
                    return Err(TunnelError::Unsupported(format!(
                        "transport path={value} is not supported (raw TCP only)"
                    )));
                }
                "servicename" if !value.is_empty() => {
                    return Err(TunnelError::Unsupported(
                        "gRPC serviceName is not supported (raw TCP only)".into(),
                    ));
                }
                // Security-relevant parameters that must never be
                // silently ignored: Reality keys, ECH config, and
                // Xray's cert-hash pinning (`pcs`/`vcn`). Accepting
                // the link while dropping them would connect with
                // different security properties than the link asks.
                "pbk" | "sid" | "spx" | "ech" | "pcs" | "vcn" if !value.is_empty() => {
                    return Err(TunnelError::Unsupported(format!(
                        "link parameter {key}= is not supported; refusing to ignore it"
                    )));
                }
                "alpn" if !value.is_empty() => {
                    alpn = parse_alpn_list(&value)?;
                }
                "name" if !value.is_empty() => name = value,
                "pinned_cert" | "pinnedcert" if !value.is_empty() => {
                    decode_pinned_cert(&value)?;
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
        // SNI precedence: explicit `sni=`/`peer=`, then the
        // camouflage `host=`, then the server host itself.
        let sni_raw = explicit_sni.or(host_param).unwrap_or_else(|| host.clone());
        let sni = normalize_sni(&sni_raw)?;
        Ok(Self {
            protocol,
            credential,
            host,
            port,
            sni,
            name,
            pinned_cert,
            alpn,
        })
    }

    /// Decode the pinned leaf certificate, failing closed: a
    /// malformed pin is an error, never a silent fallback to the
    /// public root store.
    fn pinned_cert_bytes(&self) -> Result<Option<Vec<u8>>, TunnelError> {
        self.pinned_cert
            .as_deref()
            .map(decode_pinned_cert)
            .transpose()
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
        let pinned_bytes = self.pinned_cert_bytes()?;
        ProxyStream::connect_tcp(self, &address, dst_port, pinned_bytes.as_deref(), timeout)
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
        let pinned_bytes = self.pinned_cert_bytes()?;
        ProxyStream::connect_udp(self, &address, dst_port, pinned_bytes.as_deref(), timeout)
    }
}

fn parse_port(port: &str) -> Result<u16, TunnelError> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TunnelError::InvalidLink(format!("invalid port {port:?}")));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| TunnelError::InvalidLink(format!("invalid port {port:?}")))?;
    if port == 0 {
        return Err(TunnelError::InvalidLink("port 0 is not dialable".into()));
    }
    Ok(port)
}

fn split_host_port(host_port: &str) -> Result<(String, u16), TunnelError> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| TunnelError::InvalidLink("unterminated IPv6 literal".into()))?;
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(TunnelError::InvalidLink(format!(
                "bracketed host {host:?} is not an IPv6 literal"
            )));
        }
        let port = if tail.is_empty() {
            DEFAULT_PROXY_PORT
        } else if let Some(port) = tail.strip_prefix(':') {
            parse_port(port)?
        } else {
            return Err(TunnelError::InvalidLink(
                "unexpected text after IPv6 literal".into(),
            ));
        };
        return Ok((host.to_string(), port));
    }
    // Unbracketed IPv6 with no port (`trojan://pw@2001:db8::1?...`)
    // is unambiguous; with a port it must be bracketed, otherwise
    // the last hextet would be misread as the port.
    if host_port.matches(':').count() > 1 {
        if host_port.parse::<Ipv6Addr>().is_ok() {
            return Ok((host_port.to_string(), DEFAULT_PROXY_PORT));
        }
        return Err(TunnelError::InvalidLink(
            "IPv6 server host must be bracketed when a port is present".into(),
        ));
    }
    match host_port.rsplit_once(':') {
        Some((host, port)) => Ok((host.to_string(), parse_port(port)?)),
        None => Ok((host_port.to_string(), DEFAULT_PROXY_PORT)),
    }
}

/// Normalise and validate an SNI value at parse time (instead of
/// failing obscurely at handshake time): lowercase, strip a
/// trailing root dot, and require a valid DNS name or IP literal
/// `rustls` will accept. `sni=example.com:443` and underscore
/// names are rejected here with a clear error.
fn normalize_sni(raw: &str) -> Result<String, TunnelError> {
    let sni = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if sni.is_empty() || !sni.is_ascii() {
        return Err(TunnelError::InvalidLink(
            "SNI hostname must be non-empty ASCII (use punycode for IDN)".into(),
        ));
    }
    ServerName::try_from(sni.clone())
        .map_err(|_| TunnelError::InvalidLink(format!("invalid SNI hostname {raw:?}")))?;
    Ok(sni)
}

/// Parse an `alpn=` list (`h2,http/1.1`); each entry must be a
/// valid ALPN protocol id (1-255 bytes, visible ASCII).
fn parse_alpn_list(value: &str) -> Result<Vec<String>, TunnelError> {
    let mut out = Vec::new();
    for entry in value.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.len() > 255 || !entry.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(TunnelError::InvalidLink(format!(
                "invalid ALPN protocol {entry:?}"
            )));
        }
        out.push(entry.to_string());
    }
    if out.is_empty() {
        return Err(TunnelError::InvalidLink("empty alpn list".into()));
    }
    Ok(out)
}

/// Decode a pinned leaf certificate (base64 DER, standard or
/// URL-safe unpadded). Empty/invalid input is an error: the pin
/// must fail closed, never fall back to public roots.
fn decode_pinned_cert(value: &str) -> Result<Vec<u8>, TunnelError> {
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value))
        .map_err(|_| {
            TunnelError::InvalidLink("pinned_cert must be valid base64-encoded DER".into())
        })?;
    if decoded.is_empty() {
        return Err(TunnelError::InvalidLink("pinned_cert is empty".into()));
    }
    Ok(decoded)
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
    if !matches!(command, VLESS_CMD_TCP | VLESS_CMD_UDP) {
        return Err(TunnelError::InvalidRequest(format!(
            "unsupported VLESS command {command}"
        )));
    }
    if port == 0 {
        return Err(TunnelError::InvalidRequest("destination port 0".into()));
    }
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
    if !matches!(command, VLESS_CMD_TCP | VLESS_CMD_UDP) {
        return Err(TunnelError::InvalidRequest(format!(
            "unsupported VLESS command {command} (mux is not supported)"
        )));
    }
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
    if !matches!(command, TROJAN_CMD_TCP | TROJAN_CMD_UDP) {
        return Err(TunnelError::InvalidRequest(format!(
            "unsupported Trojan command {command}"
        )));
    }
    if port == 0 {
        return Err(TunnelError::InvalidRequest("destination port 0".into()));
    }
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
    if !matches!(command, TROJAN_CMD_TCP | TROJAN_CMD_UDP) {
        return Err(TunnelError::InvalidRequest(format!(
            "unsupported Trojan command {command}"
        )));
    }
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
    if port == 0 {
        return Err(TunnelError::InvalidRequest("destination port 0".into()));
    }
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

/// Build a `rustls` client configuration for `sni`, offering the
/// default ALPN `http/1.1`. When `pinned_cert` is `Some(der)` only
/// that exact leaf certificate is accepted; otherwise the bundled
/// public `webpki-roots` are used.
///
/// # Errors
///
/// Returns [`TunnelError`] when `sni` is not a valid DNS name / IP,
/// the pin is empty, or the TLS provider cannot be initialised.
pub fn client_tls_config(
    sni: &str,
    pinned_cert: Option<&[u8]>,
) -> Result<Arc<ClientConfig>, TunnelError> {
    client_tls_config_with_alpn(sni, pinned_cert, &[])
}

/// Like [`client_tls_config`], with an explicit ALPN list (from a
/// share link's `alpn=` parameter). An empty list offers the
/// default `http/1.1` for raw `VLESS`/`Trojan` over TLS.
///
/// # Errors
///
/// As [`client_tls_config`], plus invalid ALPN entries.
pub fn client_tls_config_with_alpn(
    sni: &str,
    pinned_cert: Option<&[u8]>,
    alpn: &[String],
) -> Result<Arc<ClientConfig>, TunnelError> {
    ServerName::try_from(sni.to_string())
        .map_err(|_| TunnelError::InvalidLink(format!("invalid SNI hostname {sni:?}")))?;
    if pinned_cert.is_some_and(<[u8]>::is_empty) {
        return Err(TunnelError::InvalidLink("pinned_cert is empty".into()));
    }
    let alpn_protocols: Vec<Vec<u8>> = if alpn.is_empty() {
        vec![b"http/1.1".to_vec()]
    } else {
        let mut out = Vec::with_capacity(alpn.len());
        for entry in alpn {
            if entry.is_empty()
                || entry.len() > 255
                || !entry.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                return Err(TunnelError::InvalidLink(format!(
                    "invalid ALPN protocol {entry:?}"
                )));
            }
            out.push(entry.as_bytes().to_vec());
        }
        out
    };
    let provider = ring_provider();
    let mut config = if let Some(pin) = pinned_cert {
        let algorithms = provider.signature_verification_algorithms;
        let verifier = PinnedCertVerifier {
            cert_der: pin.to_vec(),
            algorithms,
        };
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots
            .roots
            .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    config.alpn_protocols = alpn_protocols;
    Ok(Arc::new(config))
}

/// Build a `rustls` server configuration from a DER leaf certificate
/// chain and a PKCS#8 DER private key. No ALPN list is configured,
/// so any client ALPN offer is accepted without negotiation
/// (raw-stream servers do not need a negotiated protocol).
///
/// # Errors
///
/// Returns [`TunnelError`] when the certificate/key pair is invalid.
pub fn server_tls_config(
    cert_chain_der: Vec<Vec<u8>>,
    key_pkcs8_der: Vec<u8>,
) -> Result<Arc<ServerConfig>, TunnelError> {
    if cert_chain_der.is_empty() || cert_chain_der.iter().any(Vec::is_empty) {
        return Err(TunnelError::Tls("empty server certificate chain".into()));
    }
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

fn deadline_from(timeout: Duration) -> Result<Instant, TunnelError> {
    if timeout.is_zero() {
        return Err(TunnelError::Io("timeout must be non-zero".into()));
    }
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| TunnelError::Io("timeout overflow".into()))
}

/// Remaining budget until `deadline`; an error once it has passed.
/// Socket timeouts are re-armed to this value before every blocking
/// handshake step so a peer dripping one byte per read-timeout
/// cannot stretch the handshake past the caller's timeout.
fn arm_socket_deadline(tcp: &TcpStream, deadline: Instant) -> Result<(), TunnelError> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| TunnelError::Io("TLS handshake timed out".into()))?;
    tcp.set_read_timeout(Some(remaining))?;
    tcp.set_write_timeout(Some(remaining))?;
    Ok(())
}

/// Drive a `rustls` handshake to completion under an overall
/// deadline (client and server connections share the shape).
macro_rules! drive_handshake {
    ($conn:expr, $tcp:expr, $deadline:expr, $what:expr) => {{
        loop {
            if $conn.wants_write() {
                arm_socket_deadline($tcp, $deadline)?;
                $conn
                    .write_tls($tcp)
                    .map_err(|e| TunnelError::Io(format!("{what}: {e}", what = $what)))?;
                continue;
            }
            if !$conn.is_handshaking() {
                break;
            }
            if $conn.wants_read() {
                arm_socket_deadline($tcp, $deadline)?;
                let read = $conn
                    .read_tls($tcp)
                    .map_err(|e| TunnelError::Io(format!("{what}: {e}", what = $what)))?;
                if read == 0 {
                    return Err(TunnelError::Io(format!(
                        "{}: connection closed during handshake",
                        $what
                    )));
                }
                $conn
                    .process_new_packets()
                    .map_err(|e| TunnelError::Tls(format!("{what}: {e}", what = $what)))?;
                continue;
            }
            return Err(TunnelError::Io(format!(
                "{what}: handshake stalled",
                what = $what
            )));
        }
    }};
}

/// TCP-connect to `host:port` within one overall `timeout` budget
/// shared across every resolved address. Previously each address
/// got the full timeout, so a name resolving to several dead
/// IPv6/IPv4 addresses stalled a flow for `timeout * addrs`. The
/// budget is split across the addresses still untried (with a
/// small floor so later addresses are not starved entirely); this
/// is sequential connect, not Happy Eyeballs racing. DNS
/// resolution itself is the blocking system resolver and is not
/// bounded by `timeout`.
fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, TunnelError> {
    let deadline = deadline_from(timeout)?;
    if port == 0 {
        return Err(TunnelError::Io("port 0 is not dialable".into()));
    }
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| TunnelError::Io(format!("resolve {host}:{port}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(TunnelError::Io(format!("no address for {host}:{port}")));
    }
    let total = addrs.len();
    let mut last_error = None;
    for (index, addr) in addrs.into_iter().enumerate() {
        let remaining = match deadline.checked_duration_since(Instant::now()) {
            Some(remaining) if !remaining.is_zero() => remaining,
            _ => break,
        };
        let untried = u32::try_from(total - index).unwrap_or(u32::MAX);
        // Fair share of the remaining budget, floored at 2s (or
        // whatever is left) so one black-holed address cannot eat
        // the whole timeout while others remain untried.
        let fair_share = remaining / untried;
        let attempt = fair_share
            .max(Duration::from_secs(2).min(remaining))
            .min(remaining);
        match TcpStream::connect_timeout(&addr, attempt) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(TunnelError::Io(format!(
        "connect {host}:{port}: {}",
        last_error.map_or_else(
            || "timed out before any address connected".to_string(),
            |e| e.to_string()
        )
    )))
}

/// Open a TLS connection to `host:port` with SNI `sni`, validating
/// the server certificate against the public root store or the
/// optional pinned leaf DER bytes, offering the default ALPN
/// `http/1.1`. Performs the full TLS handshake before returning;
/// the TCP connect and the handshake each get `timeout` as an
/// overall deadline.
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
    connect_tls_tcp_with_alpn(host, port, sni, pinned_cert, &[], timeout)
}

/// Like [`connect_tls_tcp`], with an explicit ALPN list.
///
/// # Errors
///
/// Resolution, TCP connect, TLS config/handshake failures.
pub fn connect_tls_tcp_with_alpn(
    host: &str,
    port: u16,
    sni: &str,
    pinned_cert: Option<&[u8]>,
    alpn: &[String],
    timeout: Duration,
) -> Result<StreamOwned<ClientConnection, TcpStream>, TunnelError> {
    let config = client_tls_config_with_alpn(sni, pinned_cert, alpn)?;
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|_| TunnelError::InvalidLink(format!("invalid SNI hostname {sni:?}")))?;
    let mut tcp = connect_tcp(host, port, timeout)?;
    let deadline = deadline_from(timeout)?;
    let mut conn = ClientConnection::new(config, server_name)?;
    drive_handshake!(
        conn,
        &mut tcp,
        deadline,
        format!("TLS handshake with {host}:{port}")
    );
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    Ok(StreamOwned::new(conn, tcp))
}

/// Accept one TLS connection on `tcp`, read the ClientHello and
/// enforce `expected_sni` (case-insensitive) before completing the
/// handshake. Returns the server stream and the SNI the client sent.
/// The whole accept (ClientHello + handshake) is bounded by
/// `timeout` as an overall deadline. A disallowed SNI is dropped
/// without a TLS alert, like an SNI router.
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
    let deadline = deadline_from(timeout)?;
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
                        let _ = tcp.shutdown(std::net::Shutdown::Both);
                        return Err(TunnelError::Tls(format!(
                            "SNI {:?} is not allowed",
                            sni.as_deref().unwrap_or("<missing>")
                        )));
                    }
                }
                let mut conn = accepted
                    .into_connection(config)
                    .map_err(|(error, mut alert)| {
                        let _ = alert.write_all(&mut tcp);
                        TunnelError::Tls(error.to_string())
                    })?;
                drive_handshake!(conn, &mut tcp, deadline, "server TLS handshake");
                tcp.set_read_timeout(Some(timeout))?;
                tcp.set_write_timeout(Some(timeout))?;
                return Ok((StreamOwned::new(conn, tcp), sni));
            }
            Ok(None) => {
                arm_socket_deadline(&tcp, deadline)?;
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

/// Response-header consumption state. `VLESS` replies start with
/// version + addons; `Trojan` TCP replies have no header. The
/// state is resumable: a socket read timeout part-way through the
/// header (the exit forwarder polls at 50 ms) must not lose the
/// bytes already read, or every following byte is mis-framed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeaderState {
    /// Waiting for the 2-byte `VLESS` prefix.
    Prefix,
    /// Skipping this many addon bytes.
    Addons(usize),
    /// Header consumed (or protocol has none).
    Done,
    /// Malformed header seen; the stream is desynchronised and
    /// every further read fails instead of reinterpreting bytes.
    Failed,
}

/// UDP reply frame state, likewise resumable across read timeouts
/// at any byte boundary (fragmented TLS records / TCP segments).
#[derive(Clone, Debug, PartialEq, Eq)]
enum UdpRecvState {
    Idle,
    VlessLen,
    VlessPayload(usize),
    TrojanKind,
    TrojanDomainLen,
    TrojanAddress {
        kind: u8,
        len: usize,
    },
    TrojanTail {
        address: Address,
    },
    TrojanPayload {
        address: Address,
        port: u16,
        len: usize,
    },
    Failed,
}

/// A connected, TLS-protected proxy stream. Implements [`Read`] and
/// [`Write`] for the payload after the protocol response header is
/// consumed; UDP-associate mode uses [`ProxyStream::send_udp`] /
/// [`ProxyStream::recv_udp`] (or the `_to`/`_from` variants).
///
/// Reads are timeout-resumable: if the underlying socket has a
/// short read timeout and a header/frame arrives in fragments
/// across several polls, partial progress is retained and the next
/// call continues the same frame instead of desynchronising.
pub struct ProxyStream {
    protocol: ProxyProtocol,
    stream: StreamOwned<ClientConnection, TcpStream>,
    header_state: HeaderState,
    udp_destination: Option<(Address, u16)>,
    udp_state: UdpRecvState,
    /// Partial exact-read buffer shared by header/frame stages.
    exact: Vec<u8>,
    exact_filled: usize,
}

impl ProxyStream {
    /// Effective pin: an explicit `pinned_cert` argument wins,
    /// otherwise the link's own `pinned_cert` is used (decoded
    /// fail-closed). Passing `None` here can no longer silently
    /// drop a pin carried by the link.
    fn effective_pin(
        link: &ProxyLink,
        pinned_cert: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, TunnelError> {
        match pinned_cert {
            Some([]) => Err(TunnelError::InvalidLink("pinned_cert is empty".into())),
            Some(pin) => Ok(Some(pin.to_vec())),
            None => link.pinned_cert_bytes(),
        }
    }

    fn connect(
        link: &ProxyLink,
        address: &Address,
        port: u16,
        pinned_cert: Option<&[u8]>,
        timeout: Duration,
        udp: bool,
    ) -> Result<Self, TunnelError> {
        if port == 0 {
            return Err(TunnelError::InvalidRequest("destination port 0".into()));
        }
        let pin = Self::effective_pin(link, pinned_cert)?;
        let mut stream = connect_tls_tcp_with_alpn(
            &link.host,
            link.port,
            &link.sni,
            pin.as_deref(),
            &link.alpn,
            timeout,
        )?;
        let _ = stream.sock.set_read_timeout(Some(timeout));
        let _ = stream.sock.set_write_timeout(Some(timeout));
        let header = match (link.protocol, udp) {
            (ProxyProtocol::Vless, false) => {
                let uuid = Uuid::parse_str(&link.credential)
                    .map_err(|_| TunnelError::InvalidLink("invalid VLESS UUID".into()))?;
                build_vless_request(uuid, VLESS_CMD_TCP, address, port, &[])?
            }
            (ProxyProtocol::Vless, true) => {
                let uuid = Uuid::parse_str(&link.credential)
                    .map_err(|_| TunnelError::InvalidLink("invalid VLESS UUID".into()))?;
                build_vless_request(uuid, VLESS_CMD_UDP, address, port, &[])?
            }
            (ProxyProtocol::Trojan, false) => {
                build_trojan_request(&link.credential, TROJAN_CMD_TCP, address, port, &[])?
            }
            (ProxyProtocol::Trojan, true) => {
                build_trojan_request(&link.credential, TROJAN_CMD_UDP, address, port, &[])?
            }
        };
        stream.write_all(&header)?;
        stream.flush()?;
        Ok(Self {
            protocol: link.protocol,
            stream,
            // Only VLESS sends a response header; Trojan relays
            // the TCP payload (and UDP datagrams) directly.
            header_state: if link.protocol == ProxyProtocol::Vless {
                HeaderState::Prefix
            } else {
                HeaderState::Done
            },
            udp_destination: udp.then(|| (address.clone(), port)),
            udp_state: UdpRecvState::Idle,
            exact: Vec::new(),
            exact_filled: 0,
        })
    }

    /// Connect and send a TCP proxy request for `address:port`.
    /// `pinned_cert`, when `Some`, overrides the link's pin.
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
        Self::connect(link, address, port, pinned_cert, timeout, false)
    }

    /// Connect and send a UDP-associate proxy request for
    /// `address:port`; use [`ProxyStream::send_udp`] and
    /// [`ProxyStream::recv_udp`] afterwards. `pinned_cert`, when
    /// `Some`, overrides the link's pin.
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
        Self::connect(link, address, port, pinned_cert, timeout, true)
    }

    /// Read exactly `target` bytes, retaining partial progress in
    /// `self.exact` when the socket read times out, so the next
    /// call with the same `target` resumes mid-frame. Callers are
    /// the header/frame state machines, which always retry the
    /// same stage after a timeout.
    fn read_exact_resumable(&mut self, target: usize) -> io::Result<Vec<u8>> {
        if target == 0 {
            return Ok(Vec::new());
        }
        if self.exact.len() != target {
            debug_assert_eq!(self.exact_filled, 0, "exact-read stage changed mid-frame");
            self.exact = vec![0u8; target];
            self.exact_filled = 0;
        }
        while self.exact_filled < target {
            let filled = self.exact_filled;
            match self.stream.read(&mut self.exact[filled..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "proxy stream closed mid-frame",
                    ));
                }
                Ok(read) => self.exact_filled += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                // WouldBlock/TimedOut (poll timeout) and hard
                // errors alike: partial bytes stay buffered.
                Err(error) => return Err(error),
            }
        }
        self.exact_filled = 0;
        Ok(std::mem::take(&mut self.exact))
    }

    /// Consume the protocol response header (if not already done),
    /// resumable across read timeouts.
    fn consume_header(&mut self) -> io::Result<()> {
        loop {
            match self.header_state {
                HeaderState::Done => return Ok(()),
                HeaderState::Failed => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "proxy stream desynchronised by a malformed response header",
                    ));
                }
                HeaderState::Prefix => {
                    let prefix = self.read_exact_resumable(2)?;
                    if prefix[0] != 0 {
                        self.header_state = HeaderState::Failed;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unsupported VLESS response version",
                        ));
                    }
                    self.header_state = HeaderState::Addons(usize::from(prefix[1]));
                }
                HeaderState::Addons(remaining) => {
                    if remaining > 0 {
                        self.read_exact_resumable(remaining)?;
                    }
                    self.header_state = HeaderState::Done;
                }
            }
        }
    }

    /// Send one UDP datagram to the associate destination.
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
        self.send_udp_to(&address, port, payload)
    }

    /// Send one UDP datagram to `address:port`. `Trojan` frames
    /// carry the destination per datagram, so any destination is
    /// allowed; a `VLESS` UDP stream is bound to the destination
    /// from the request header, so a different destination is an
    /// error rather than a silently misrouted datagram.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] when not in UDP mode, the
    /// destination differs on `VLESS`, the port is 0, or the
    /// payload is too long; I/O errors from the stream.
    pub fn send_udp_to(&mut self, address: &Address, port: u16, payload: &[u8]) -> io::Result<()> {
        let Some(destination) = self.udp_destination.clone() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "proxy stream is not a UDP associate",
            ));
        };
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination port 0",
            ));
        }
        if payload.len() > MAX_UDP_FRAME_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP payload exceeds the proxy frame limit",
            ));
        }
        let frame = match self.protocol {
            ProxyProtocol::Vless => {
                if destination.0 != *address || destination.1 != port {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "VLESS UDP stream is bound to its request destination",
                    ));
                }
                let len = u16::try_from(payload.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "UDP payload too long")
                })?;
                let mut frame = Vec::with_capacity(2 + payload.len());
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(payload);
                frame
            }
            ProxyProtocol::Trojan => build_trojan_udp(address, port, payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?,
        };
        self.stream.write_all(&frame)?;
        self.stream.flush()
    }

    /// Receive one UDP datagram from the associate tunnel,
    /// discarding its source. See [`ProxyStream::recv_udp_from`].
    ///
    /// # Errors
    ///
    /// I/O errors (including `WouldBlock`/`TimedOut` when the
    /// underlying socket has a read timeout; retrying resumes the
    /// same frame) and malformed frames.
    pub fn recv_udp(&mut self) -> io::Result<Vec<u8>> {
        Ok(self.recv_udp_from()?.2)
    }

    /// Receive one UDP datagram and its source address/port. For
    /// `VLESS` the source is the bound request destination (the
    /// wire format carries no per-datagram source); for `Trojan`
    /// it is the source from the datagram frame, which may differ
    /// from the destination (anycast DNS, NAT rebinding).
    ///
    /// # Errors
    ///
    /// As [`ProxyStream::recv_udp`].
    pub fn recv_udp_from(&mut self) -> io::Result<(Address, u16, Vec<u8>)> {
        let Some(destination) = self.udp_destination.clone() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "proxy stream is not a UDP associate",
            ));
        };
        self.consume_header()?;
        loop {
            match self.udp_state.clone() {
                UdpRecvState::Failed => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "proxy stream desynchronised by a malformed UDP frame",
                    ));
                }
                UdpRecvState::Idle => {
                    self.udp_state = match self.protocol {
                        ProxyProtocol::Vless => UdpRecvState::VlessLen,
                        ProxyProtocol::Trojan => UdpRecvState::TrojanKind,
                    };
                }
                UdpRecvState::VlessLen => {
                    let len_buf = self.read_exact_resumable(2)?;
                    let len = usize::from(u16::from_be_bytes([len_buf[0], len_buf[1]]));
                    self.udp_state = UdpRecvState::VlessPayload(len);
                }
                UdpRecvState::VlessPayload(len) => {
                    let payload = self.read_exact_resumable(len)?;
                    self.udp_state = UdpRecvState::Idle;
                    return Ok((destination.0, destination.1, payload));
                }
                UdpRecvState::TrojanKind => {
                    let kind = self.read_exact_resumable(1)?[0];
                    self.udp_state = match kind {
                        1 => UdpRecvState::TrojanAddress { kind, len: 4 },
                        3 => UdpRecvState::TrojanDomainLen,
                        4 => UdpRecvState::TrojanAddress { kind, len: 16 },
                        other => {
                            self.udp_state = UdpRecvState::Failed;
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unknown Trojan UDP address type {other}"),
                            ));
                        }
                    };
                }
                UdpRecvState::TrojanDomainLen => {
                    let len = usize::from(self.read_exact_resumable(1)?[0]);
                    self.udp_state = UdpRecvState::TrojanAddress { kind: 3, len };
                }
                UdpRecvState::TrojanAddress { kind, len } => {
                    let raw = self.read_exact_resumable(len)?;
                    let address = match kind {
                        1 => {
                            let octets: [u8; 4] = raw.try_into().map_err(|_| {
                                io::Error::new(io::ErrorKind::InvalidData, "bad IPv4 source")
                            })?;
                            Address::V4(Ipv4Addr::from(octets))
                        }
                        4 => {
                            let octets: [u8; 16] = raw.try_into().map_err(|_| {
                                io::Error::new(io::ErrorKind::InvalidData, "bad IPv6 source")
                            })?;
                            Address::V6(Ipv6Addr::from(octets))
                        }
                        _ => {
                            let Ok(domain) = String::from_utf8(raw) else {
                                self.udp_state = UdpRecvState::Failed;
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "non-UTF-8 Trojan UDP source domain",
                                ));
                            };
                            if !valid_domain(&domain) {
                                self.udp_state = UdpRecvState::Failed;
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "invalid Trojan UDP source domain",
                                ));
                            }
                            Address::Domain(domain)
                        }
                    };
                    self.udp_state = UdpRecvState::TrojanTail { address };
                }
                UdpRecvState::TrojanTail { address } => {
                    // port(2) + length(2) + CRLF(2); the CRLF is
                    // validated — skipping it unchecked would let a
                    // desynchronised stream produce garbage lengths.
                    let tail = self.read_exact_resumable(6)?;
                    if &tail[4..6] != b"\r\n" {
                        self.udp_state = UdpRecvState::Failed;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Trojan UDP frame missing CRLF",
                        ));
                    }
                    let port = u16::from_be_bytes([tail[0], tail[1]]);
                    let len = usize::from(u16::from_be_bytes([tail[2], tail[3]]));
                    self.udp_state = UdpRecvState::TrojanPayload { address, port, len };
                }
                UdpRecvState::TrojanPayload { address, port, len } => {
                    let payload = self.read_exact_resumable(len)?;
                    self.udp_state = UdpRecvState::Idle;
                    return Ok((address, port, payload));
                }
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

    /// Set the underlying socket's read timeout. Polling callers
    /// may use a short timeout safely: partial header/frame reads
    /// resume on the next call.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        let _ = self.stream.sock.set_read_timeout(timeout);
    }

    /// Set the underlying socket's write timeout. The connect
    /// timeout otherwise stays in force for the stream's lifetime,
    /// so a long upload stalled past it fails the flow.
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        let _ = self.stream.sock.set_write_timeout(timeout);
    }
}

impl Read for ProxyStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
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
            alpn: Vec::new(),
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
            alpn: Vec::new(),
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
    #[test]
    fn share_link_parser_handles_real_world_shapes() {
        // Root path, uppercase scheme/keys/values, host= SNI
        // fallback, alpn list.
        let link = ProxyLink::parse(&format!(
            "VLESS://{UUID}@proxy.example:443/?Security=TLS&Type=TCP&host=front.example&alpn=h2,http%2F1.1#n"
        ))
        .unwrap();
        assert_eq!(link.sni, "front.example");
        assert_eq!(link.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);

        // Trojan password with an unencoded '@' (userinfo ends at
        // the last '@'), root path before the fragment.
        let link = ProxyLink::parse("trojan://p@ss@proxy.example:8443/#t").unwrap();
        assert_eq!(link.credential, "p@ss");
        assert_eq!(link.host, "proxy.example");
        assert_eq!(link.port, 8443);

        // Unbracketed IPv6, default port; bracketed with port.
        let link = ProxyLink::parse("trojan://pw@2001:db8::1?sni=cdn.example").unwrap();
        assert_eq!(link.host, "2001:db8::1");
        assert_eq!(link.port, DEFAULT_PROXY_PORT);
        // Nine hextets is neither a valid IPv6 literal nor a
        // bracketed host:port.
        assert!(ProxyLink::parse("trojan://pw@2001:db8:0:0:0:0:2:1:8443?sni=cdn.example").is_err());

        // SNI normalisation: case + trailing root dot.
        let link = ProxyLink::parse(&format!(
            "vless://{UUID}@proxy.example:443?sni=Front.Example."
        ))
        .unwrap();
        assert_eq!(link.sni, "front.example");
        // SNI with a port is rejected at parse time, not handshake.
        assert!(
            ProxyLink::parse(&format!(
                "vless://{UUID}@proxy.example:443?sni=front.example:443"
            ))
            .is_err()
        );
        // Port 0 is not dialable.
        assert!(ProxyLink::parse(&format!("vless://{UUID}@proxy.example:0")).is_err());
    }

    #[test]
    fn share_link_parser_refuses_silently_ignored_security_params() {
        for query in [
            "allow_insecure=1",
            "insecure=true",
            "skip-cert-verify=yes",
            "packetEncoding=xudp",
            "mode=gun",
            "path=/ws",
            "serviceName=grpc",
            "pbk=abc&sid=01",
            "ech=abc",
            "pcs=abc",
            "vcn=example.com",
        ] {
            let link = format!("vless://{UUID}@proxy.example:443?security=tls&{query}");
            assert!(
                ProxyLink::parse(&link).is_err(),
                "query {query} must be refused, not ignored"
            );
        }
        // Non-root path in the authority is a ws-style transport.
        assert!(matches!(
            ProxyLink::parse(&format!("vless://{UUID}@proxy.example:443/ws")),
            Err(TunnelError::Unsupported(_))
        ));
    }

    #[test]
    fn proxy_link_debug_redacts_credential() {
        let link = ProxyLink::parse("trojan://topsecret@proxy.example:443").unwrap();
        let debug = format!("{link:?}");
        assert!(!debug.contains("topsecret"), "credential leaked: {debug}");
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn malformed_pinned_cert_fails_closed_without_network() {
        // A manually constructed link with a garbage pin must error
        // before any connection attempt, never fall back to the
        // public root store.
        let link = ProxyLink {
            protocol: ProxyProtocol::Trojan,
            credential: "pw".to_string(),
            host: "127.0.0.1".to_string(),
            port: 9,
            sni: "pinned.test".to_string(),
            name: String::new(),
            pinned_cert: Some("!!!not-base64!!!".to_string()),
            alpn: Vec::new(),
        };
        assert!(matches!(
            link.connect_stream_tcp("1.2.3.4", 80, Duration::from_millis(200)),
            Err(TunnelError::InvalidLink(_))
        ));
        assert!(matches!(
            link.connect_stream_udp("1.2.3.4", 53, Duration::from_millis(200)),
            Err(TunnelError::InvalidLink(_))
        ));
    }

    #[test]
    fn address_and_command_validation() {
        assert!(Address::parse("exa mple.com").is_err());
        assert!(Address::parse("example.com/path").is_err());
        assert!(Address::parse("[example.com]").is_err());
        assert_eq!(
            Address::parse("[2001:db8::5]").unwrap(),
            Address::V6("2001:db8::5".parse().unwrap())
        );
        let uuid = Uuid::parse_str(UUID).unwrap();
        let address = Address::V4(Ipv4Addr::new(1, 1, 1, 1));
        assert!(build_vless_request(uuid, 3, &address, 443, &[]).is_err());
        assert!(build_vless_request(uuid, VLESS_CMD_TCP, &address, 0, &[]).is_err());
        assert!(build_trojan_request("pw", 2, &address, 443, &[]).is_err());
        assert!(build_trojan_udp(&address, 0, b"x").is_err());
        // Empty domain on the wire is malformed.
        assert!(parse_trojan_udp(&[3, 0, 0, 53, 0, 0, b'\r', b'\n']).is_err());
    }

    fn pinned_link(
        protocol: ProxyProtocol,
        credential: &str,
        addr: std::net::SocketAddr,
        sni: &str,
        cert: &[u8],
    ) -> ProxyLink {
        ProxyLink {
            protocol,
            credential: credential.to_string(),
            host: addr.ip().to_string(),
            port: addr.port(),
            sni: sni.to_string(),
            name: String::new(),
            pinned_cert: Some(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                cert,
            )),
            alpn: Vec::new(),
        }
    }

    #[test]
    fn vless_udp_over_tls_echoes_with_bound_source() {
        let (cert, key) = self_signed("vless-udp.test");
        let server = server_tls_config(vec![cert.clone()], key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (mut tls, _) = accept_tls_server(
                stream,
                server,
                Some(&["vless-udp.test"]),
                Duration::from_secs(5),
            )
            .unwrap();
            let mut header = vec![0u8; 26];
            tls.read_exact(&mut header).unwrap();
            let request = parse_vless_request(&header).unwrap();
            assert_eq!(request.command, VLESS_CMD_UDP);
            assert_eq!(request.port, 53);
            // Length-prefixed datagram in, response header +
            // length-prefixed datagram out.
            let mut len_buf = [0u8; 2];
            tls.read_exact(&mut len_buf).unwrap();
            let len = usize::from(u16::from_be_bytes(len_buf));
            let mut payload = vec![0u8; len];
            tls.read_exact(&mut payload).unwrap();
            tls.write_all(&[0, 0]).unwrap();
            tls.write_all(&len_buf).unwrap();
            tls.write_all(&payload).unwrap();
            tls.flush().unwrap();
        });
        let link = pinned_link(ProxyProtocol::Vless, UUID, addr, "vless-udp.test", &cert);
        let mut stream = link
            .connect_stream_udp("8.8.8.8", 53, Duration::from_secs(5))
            .unwrap();
        stream.send_udp(b"dns-query").unwrap();
        // A different destination cannot be smuggled onto a VLESS
        // UDP stream bound to 8.8.8.8:53.
        assert!(
            stream
                .send_udp_to(&Address::V4(Ipv4Addr::new(1, 1, 1, 1)), 53, b"x")
                .is_err()
        );
        let (source, port, payload) = stream.recv_udp_from().unwrap();
        assert_eq!(source, Address::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(port, 53);
        assert_eq!(payload, b"dns-query");
        handle.join().unwrap();
    }

    #[test]
    fn trojan_udp_over_tls_echoes_with_frame_source() {
        let (cert, key) = self_signed("trojan-udp.test");
        let server = server_tls_config(vec![cert.clone()], key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (mut tls, _) = accept_tls_server(
                stream,
                server,
                Some(&["trojan-udp.test"]),
                Duration::from_secs(5),
            )
            .unwrap();
            // Trojan UDP header: hash(56) CRLF cmd atyp ipv4 port CRLF.
            let mut header = vec![0u8; 56 + 2 + 1 + 1 + 4 + 2 + 2];
            tls.read_exact(&mut header).unwrap();
            let request = parse_trojan_request("pw-udp", &header).unwrap();
            assert_eq!(request.command, TROJAN_CMD_UDP);
            // One datagram frame: atyp ipv4 port len CRLF payload.
            let mut frame_head = vec![0u8; 1 + 4 + 2 + 2 + 2];
            tls.read_exact(&mut frame_head).unwrap();
            let len = usize::from(u16::from_be_bytes([frame_head[7], frame_head[8]]));
            let mut payload = vec![0u8; len];
            tls.read_exact(&mut payload).unwrap();
            // Reply from a different source than the destination
            // (anycast): the client must see the frame's source.
            let reply =
                build_trojan_udp(&Address::V4(Ipv4Addr::new(8, 8, 4, 4)), 53, &payload).unwrap();
            tls.write_all(&reply).unwrap();
            tls.flush().unwrap();
        });
        let link = pinned_link(
            ProxyProtocol::Trojan,
            "pw-udp",
            addr,
            "trojan-udp.test",
            &cert,
        );
        let mut stream = link
            .connect_stream_udp("8.8.8.8", 53, Duration::from_secs(5))
            .unwrap();
        stream.send_udp(b"dns-query").unwrap();
        let (source, port, payload) = stream.recv_udp_from().unwrap();
        assert_eq!(source, Address::V4(Ipv4Addr::new(8, 8, 4, 4)));
        assert_eq!(port, 53);
        assert_eq!(payload, b"dns-query");
        handle.join().unwrap();
    }

    #[test]
    fn fragmented_vless_udp_frame_resumes_across_poll_timeouts() {
        // The exit forwarder polls recv_udp with a 50 ms read
        // timeout. A response header / frame dripping in one byte
        // at a time across polls must resume, not desynchronise.
        let (cert, key) = self_signed("frag.test");
        let server = server_tls_config(vec![cert.clone()], key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (mut tls, _) =
                accept_tls_server(stream, server, Some(&["frag.test"]), Duration::from_secs(5))
                    .unwrap();
            let mut header = vec![0u8; 26];
            tls.read_exact(&mut header).unwrap();
            let mut len_buf = [0u8; 2];
            tls.read_exact(&mut len_buf).unwrap();
            let len = usize::from(u16::from_be_bytes(len_buf));
            let mut payload = vec![0u8; len];
            tls.read_exact(&mut payload).unwrap();
            // Drip the reply: response header, length, payload,
            // one byte per 120 ms (client polls at 50 ms).
            let mut reply = vec![0u8, 0];
            reply.extend_from_slice(&len_buf);
            reply.extend_from_slice(&payload);
            for byte in reply {
                tls.write_all(&[byte]).unwrap();
                tls.flush().unwrap();
                thread::sleep(Duration::from_millis(120));
            }
        });
        let link = pinned_link(ProxyProtocol::Vless, UUID, addr, "frag.test", &cert);
        let mut stream = link
            .connect_stream_udp("8.8.8.8", 53, Duration::from_secs(5))
            .unwrap();
        stream.set_read_timeout(Some(Duration::from_millis(50)));
        stream.send_udp(b"ping").unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let payload = loop {
            match stream.recv_udp() {
                Ok(payload) => break payload,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "frame never completed"
                    );
                }
                Err(error) => panic!("unexpected recv error: {error}"),
            }
        };
        assert_eq!(payload, b"ping");
        handle.join().unwrap();
    }

    #[test]
    fn trojan_udp_bad_crlf_is_rejected_not_misframed() {
        let (cert, key) = self_signed("badcrlf.test");
        let server = server_tls_config(vec![cert.clone()], key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (mut tls, _) = accept_tls_server(
                stream,
                server,
                Some(&["badcrlf.test"]),
                Duration::from_secs(5),
            )
            .unwrap();
            let mut header = vec![0u8; 56 + 2 + 1 + 1 + 4 + 2 + 2];
            tls.read_exact(&mut header).unwrap();
            let mut frame =
                build_trojan_udp(&Address::V4(Ipv4Addr::new(8, 8, 8, 8)), 53, b"x").unwrap();
            let crlf = frame.len() - 3;
            frame[crlf] = b'X';
            frame[crlf + 1] = b'Y';
            tls.write_all(&frame).unwrap();
            tls.flush().unwrap();
        });
        let link = pinned_link(ProxyProtocol::Trojan, "pw", addr, "badcrlf.test", &cert);
        let mut stream = link
            .connect_stream_udp("8.8.8.8", 53, Duration::from_secs(5))
            .unwrap();
        let error = stream.recv_udp().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        // Poisoned: a retry fails the same way instead of
        // reinterpreting the payload as a new frame.
        let error = stream.recv_udp().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        handle.join().unwrap();
    }

    #[test]
    fn alpn_from_link_is_offered_and_negotiated() {
        let (cert, key) = self_signed("alpn.test");
        let mut server_config = server_tls_config(vec![cert.clone()], key).unwrap();
        // Server requires http/1.1 ALPN.
        Arc::get_mut(&mut server_config).unwrap().alpn_protocols = vec![b"http/1.1".to_vec()];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (tls, _) = accept_tls_server(
                stream,
                server_config,
                Some(&["alpn.test"]),
                Duration::from_secs(5),
            )
            .unwrap();
            assert_eq!(tls.conn.alpn_protocol(), Some(&b"http/1.1"[..]));
        });
        let mut link = pinned_link(ProxyProtocol::Trojan, "pw", addr, "alpn.test", &cert);
        link.alpn = vec!["http/1.1".to_string()];
        let _stream = link
            .connect_stream_tcp("example.com", 443, Duration::from_secs(5))
            .unwrap();
        handle.join().unwrap();
    }
}
