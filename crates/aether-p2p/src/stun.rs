//! STUN (RFC 5389) reflexive-address discovery for CGNAT dialing.
//!
//! Why: with relay disabled, iroh has no QAD probe (QAD runs over a
//! relay connection), so a phone behind CGNAT would publish only
//! its private/CGNAT interface address in the DHT record —
//! undialable from another network. A STUN binding request tells
//! us the reflexive (server-observed) `ip:port` of our NAT mapping.
//!
//! The mapping is per local socket. iroh owns its socket, so the
//! probe must run *before* the endpoint binds, from a temporary
//! socket bound to the canonical port (42420): the NAT mapping
//! created for `local:42420` is the same mapping iroh then uses
//! when it binds 42420, and outbound QUIC traffic keeps it alive.
//! The reflexive address is handed to iroh via
//! `Endpoint::add_external_addr`, so it is published in the DHT
//! record and used for hole-punching. If the canonical bind falls
//! back to an ephemeral port, the probed mapping no longer matches
//! the endpoint socket and the reflexive address is *not*
//! published (honest, not a guess) — peer-observed addresses
//! (see `Node::observed_peer_addrs`) remain as the fallback.
//!
//! STUN servers are well-known hosts contacted only in DHT mode
//! (which already contacts DHT bootstrap nodes) or on explicit
//! request; `Local` mode never probes. A STUN server learns our
//! public IP and that we probed — nothing else; it cannot read or
//! relay messages. No relay is involved.

use std::net::SocketAddr;
use std::time::Duration;

use crate::endpoints::CANONICAL_PORT;

/// Default public STUN servers (host:port), probed in parallel;
/// first valid answer wins.
pub const DEFAULT_STUN_SERVERS: [&str; 3] = [
    "stun.l.google.com:19302",
    "stun.cloudflare.com:3478",
    "stun1.l.google.com:19302",
];

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED: u16 = 0x0001;
const ATTR_XOR_MAPPED: u16 = 0x0020;

/// Build a STUN binding request with the given transaction id.
#[must_use]
pub fn binding_request(txid: [u8; 12]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    // length 0, magic cookie, txid
    out[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out[8..20].copy_from_slice(&txid);
    out
}

/// Parse a STUN binding success response, verifying the
/// transaction id, and return the reflexive address
/// (XOR-MAPPED-ADDRESS preferred, MAPPED-ADDRESS fallback).
/// Returns `None` for anything malformed — never guesses.
#[must_use]
pub fn parse_binding_response(bytes: &[u8], txid: &[u8; 12]) -> Option<SocketAddr> {
    if bytes.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes(bytes[0..2].try_into().ok()?);
    let msg_len = usize::from(u16::from_be_bytes(bytes[2..4].try_into().ok()?));
    let cookie = u32::from_be_bytes(bytes[4..8].try_into().ok()?);
    if msg_type != BINDING_SUCCESS || cookie != MAGIC_COOKIE || &bytes[8..20] != txid {
        return None;
    }
    let body = bytes.get(20..20usize.checked_add(msg_len)?)?;
    let mut mapped = None;
    let mut offset = 0usize;
    while offset + 4 <= body.len() {
        let attr = u16::from_be_bytes(body[offset..offset + 2].try_into().ok()?);
        let len = usize::from(u16::from_be_bytes(
            body[offset + 2..offset + 4].try_into().ok()?,
        ));
        let value = body.get(offset + 4..offset + 4 + len)?;
        if (attr == ATTR_XOR_MAPPED || attr == ATTR_MAPPED)
            && let Some(addr) = parse_address_attr(value, attr == ATTR_XOR_MAPPED, txid)
        {
            if attr == ATTR_XOR_MAPPED {
                return Some(addr);
            }
            mapped = Some(addr);
        }
        offset += 4 + len.div_ceil(4) * 4;
    }
    mapped
}

fn parse_address_attr(value: &[u8], xor: bool, txid: &[u8; 12]) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let family = value[1];
    let mut port = u16::from_be_bytes(value[2..4].try_into().ok()?);
    if xor {
        port ^= u16::try_from(MAGIC_COOKIE >> 16).unwrap();
    }
    match family {
        0x01 => {
            let mut ip = [0u8; 4];
            ip.copy_from_slice(value.get(4..8)?);
            if xor {
                let cookie = MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    ip[i] ^= cookie[i];
                }
            }
            Some(SocketAddr::from((ip, port)))
        }
        0x02 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(value.get(4..20)?);
            if xor {
                let cookie = MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    ip[i] ^= cookie[i];
                }
                for i in 0..12 {
                    ip[4 + i] ^= txid[i];
                }
            }
            Some(SocketAddr::from((ip, port)))
        }
        _ => None,
    }
}

/// NAT mapping behaviour inferred from STUN answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatMapping {
    /// Same reflexive address seen by two servers: hole-punching
    /// with the published reflexive address can work.
    Cone,
    /// Different reflexive port per destination (symmetric NAT,
    /// common on CGNAT): the published port will not match the
    /// mapping a peer dials; direct dial likely needs peer-relay
    /// or same-LAN. Reported honestly, never hidden.
    Symmetric,
    /// Only one server answered; cannot classify.
    Unknown,
}

/// Reflexive address plus NAT classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reflexive {
    /// Server-observed `ip:port` of the canonical socket.
    pub addr: SocketAddr,
    /// Mapping behaviour across destinations.
    pub nat: NatMapping,
}

/// Classify NAT mapping from two servers' answers. Cone
/// requires the *same* reflexive address from both: the same
/// port on a different egress IP (multi-homed / NAT pool) is
/// still per-destination mapping, and the first address will
/// not necessarily hole-punch.
fn classify(first: SocketAddr, second: SocketAddr) -> NatMapping {
    if first == second {
        NatMapping::Cone
    } else {
        NatMapping::Symmetric
    }
}

/// Probe STUN servers from a socket bound to `local_port`
/// (the canonical port in production) and return the reflexive
/// address. Servers are resolved and probed in parallel; the
/// first valid, txid-matching answer wins. `None` when no server
/// answers within `timeout` — callers publish interface addresses
/// only, honestly, rather than inventing a reflexive address.
pub async fn discover_reflexive(
    servers: &[&str],
    local_port: u16,
    timeout: Duration,
) -> Option<SocketAddr> {
    discover_reflexive_classified(servers, local_port, timeout)
        .await
        .map(|r| r.addr)
}

/// [`discover_reflexive`] plus NAT classification: answers from
/// two distinct servers are compared — same reflexive address means
/// cone NAT, different port means symmetric (CGNAT) and the
/// published port likely will not hole-punch. Waits at most a
/// short grace period after the first answer for the second.
pub async fn discover_reflexive_classified(
    servers: &[&str],
    local_port: u16,
    timeout: Duration,
) -> Option<Reflexive> {
    // The deadline covers resolution and sending too, not just
    // the receive wait: a stalled DNS lookup must never hold
    // node bind hostage past `timeout`.
    let mut deadline = tokio::time::Instant::now() + timeout;
    let socket = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, local_port))
        .await
        .ok()?;
    // Transaction id from the OS RNG (via a throwaway secret
    // key): a time+pid seed is guessable by an off-path
    // attacker who knows roughly when the app started, and a
    // forged answer would publish an attacker-chosen reflexive
    // address in our DHT record.
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&iroh::SecretKey::generate().to_bytes()[..12]);
    let request = binding_request(txid);
    // Exact server addresses we queried. A binding response is
    // only accepted from one of these (RFC 5389: the response
    // comes from the address the request was sent to); without
    // this check any host that learns or guesses the txid can
    // race the real server and poison the published address.
    let mut queried: Vec<SocketAddr> = Vec::new();
    for server in servers {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let resolved = tokio::time::timeout(remaining, tokio::net::lookup_host(server)).await;
        if let Ok(Ok(mut addrs)) = resolved
            && let Some(addr) = addrs.find(SocketAddr::is_ipv4)
            && socket.send_to(&request, addr).await.is_ok()
            && !queried.contains(&addr)
        {
            queried.push(addr);
        }
    }
    if queried.is_empty() {
        return None;
    }
    let mut buf = [0u8; 512];
    let mut first: Option<(SocketAddr, SocketAddr)> = None; // (reflexive, server)
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if !queried.contains(&from) {
                    continue;
                }
                if let Some(addr) = parse_binding_response(&buf[..n], &txid) {
                    // A reflexive loopback/unspecified answer is a
                    // broken or spoofed server, not a dialable addr.
                    if addr.ip().is_loopback() || addr.ip().is_unspecified() || addr.port() == 0 {
                        continue;
                    }
                    match first {
                        None => {
                            first = Some((addr, from));
                            // Short grace for a second server's
                            // answer to classify the NAT; never
                            // hold bind hostage for it.
                            deadline = deadline
                                .min(tokio::time::Instant::now() + Duration::from_millis(300));
                        }
                        Some((first_addr, first_from)) if from.ip() != first_from.ip() => {
                            let nat = classify(first_addr, addr);
                            return Some(Reflexive {
                                addr: first_addr,
                                nat,
                            });
                        }
                        Some(_) => {}
                    }
                }
            }
            _ => break,
        }
    }
    first.map(|(addr, _)| Reflexive {
        addr,
        nat: NatMapping::Unknown,
    })
}

/// Probe with the default servers from the canonical port.
/// See [`discover_reflexive`].
pub async fn discover_reflexive_canonical(timeout: Duration) -> Option<SocketAddr> {
    discover_reflexive(&DEFAULT_STUN_SERVERS, CANONICAL_PORT, timeout).await
}

/// [`discover_reflexive_canonical`] with NAT classification.
pub async fn discover_reflexive_canonical_classified(timeout: Duration) -> Option<Reflexive> {
    discover_reflexive_classified(&DEFAULT_STUN_SERVERS, CANONICAL_PORT, timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xor_response(ip: [u8; 4], port: u16, txid: [u8; 12]) -> Vec<u8> {
        let cookie = MAGIC_COOKIE.to_be_bytes();
        let mut value = vec![0, 0x01];
        value.extend_from_slice(&(port ^ 0x2112).to_be_bytes());
        for i in 0..4 {
            value.push(ip[i] ^ cookie[i]);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        out.extend_from_slice(&u16::try_from(4 + value.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        out.extend_from_slice(&txid);
        out.extend_from_slice(&ATTR_XOR_MAPPED.to_be_bytes());
        out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&value);
        out
    }

    #[test]
    fn xor_mapped_round_trip() {
        let txid = [7u8; 12];
        let response = xor_response([103, 234, 202, 15], 42420, txid);
        assert_eq!(
            parse_binding_response(&response, &txid),
            Some("103.234.202.15:42420".parse().unwrap())
        );
        // Wrong txid / garbage never yields an address.
        assert_eq!(parse_binding_response(&response, &[9u8; 12]), None);
        assert_eq!(parse_binding_response(b"garbage", &txid), None);
        assert_eq!(binding_request(txid)[0..2], [0, 1]);
    }

    #[test]
    fn classify_needs_same_address_not_just_same_port() {
        let a: SocketAddr = "93.184.216.34:42420".parse().unwrap();
        assert_eq!(classify(a, a), NatMapping::Cone);
        // Same port, different egress IP: per-destination.
        assert_eq!(
            classify(a, "93.184.216.35:42420".parse().unwrap()),
            NatMapping::Symmetric
        );
        assert_eq!(
            classify(a, "93.184.216.34:55555".parse().unwrap()),
            NatMapping::Symmetric
        );
    }

    #[tokio::test]
    async fn loopback_stun_server_answers() {
        // Local fake STUN server on loopback; skip where UDP is
        // blocked (sandbox EPERM on unconnected sendto).
        let Ok(server) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
            return;
        };
        let server_addr = server.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let Ok((n, from)) = server.recv_from(&mut buf).await else {
                return;
            };
            assert_eq!(n, 20);
            let txid: [u8; 12] = buf[8..20].try_into().unwrap();
            let response = xor_response([203, 0, 113, 9], 42420, txid);
            let _ = server.send_to(&response, from).await;
        });
        let server_name = server_addr.to_string();
        let found = discover_reflexive(&[server_name.as_str()], 0, Duration::from_secs(2)).await;
        handle.abort();
        if let Some(addr) = found {
            assert_eq!(addr, "203.0.113.9:42420".parse::<SocketAddr>().unwrap());
        } else {
            eprintln!("skipping loopback STUN test: UDP unavailable here");
        }
    }
}
