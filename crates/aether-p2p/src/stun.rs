//! STUN (RFC 5389) reflexive-address discovery for CGNAT dialing.
//!
//! Why: with relay disabled, iroh has no QAD probe (QAD runs over a
//! relay connection), so a phone behind CGNAT would publish only
//! its private/CGNAT interface address in the relay record —
//! undialable from another network. A STUN binding request tells
//! us the reflexive (server-observed) `ip:port` of our NAT mapping.
//!
//! The mapping is per local socket. iroh owns its socket, so the
//! probe must run *before* the endpoint binds, from a temporary
//! socket bound to the canonical port (42420): the NAT mapping
//! created for `local:42420` is the same mapping iroh then uses
//! when it binds 42420, and outbound QUIC traffic keeps it alive.
//! The reflexive address is handed to iroh via
//! `Endpoint::add_external_addr`, so it is published in the relay
//! record and used for hole-punching. If the canonical bind falls
//! back to an ephemeral port, the probed mapping no longer matches
//! the endpoint socket and the reflexive address is *not*
//! published (honest, not a guess) — peer-observed addresses
//! (see `Node::observed_peer_addrs`) remain as the fallback.
//!
//! STUN servers are well-known hosts contacted only in relay
//! discovery mode (which already contacts Nostr relays) or on
//! explicit
//! request; `Local` mode never probes. A STUN server learns our
//! public IP and that we probed — nothing else; it cannot read or
//! relay messages. No relay is involved.

use std::net::SocketAddr;
use std::time::Duration;

use crate::endpoints::CANONICAL_PORT;

/// Default public STUN servers (host:port), probed in parallel;
/// first valid answer wins.
// slice8: user custom STUN servers (Network settings).
/// Process-wide custom STUN state. `None` = not configured
/// (defaults); `Some(list)` = user configured a list, which
/// may be empty when every entry was invalid. That case must
/// probe *nothing*: the settings UI promises "only these are
/// asked instead of the defaults", so silently falling back
/// to the public defaults would ask servers the user
/// explicitly replaced. Set from settings at startup and
/// live on change; probes after the change use it.
static CUSTOM_STUN_SERVERS: std::sync::Mutex<Option<Vec<String>>> = std::sync::Mutex::new(None);

/// A STUN entry is `host:port` (hostname or IP literal).
/// Kept independent of the relay-URL validator: STUN
/// servers are not Nostr relays.
#[must_use]
pub fn is_valid_stun_entry(entry: &str) -> bool {
    let Some((host, port)) = entry.rsplit_once(':') else {
        return false;
    };
    if host.is_empty()
        || host.contains(char::is_whitespace)
        || host.contains('/')
        || host.contains('@')
    {
        return false;
    }
    matches!(port.parse::<u16>(), Ok(p) if p != 0)
}

// slice8: custom STUN sanitize.
/// Validate custom STUN `host:port` entries: trim, drop
/// invalid, deduplicate (first wins), cap 8. Pure.
#[must_use]
pub fn sanitize_stun_entries(entries: &[String]) -> Vec<String> {
    let mut accepted: Vec<String> = Vec::new();
    for entry in entries {
        if accepted.len() >= 8 {
            break;
        }
        let entry = entry.trim().to_string();
        if is_valid_stun_entry(&entry) && !accepted.contains(&entry) {
            accepted.push(entry);
        }
    }
    accepted
}

/// Validate + set custom STUN `host:port` entries (cap 8).
/// Returns the accepted list; invalid entries are dropped,
/// never probed blindly. An all-blank list clears the custom
/// configuration back to the defaults.
#[must_use]
pub fn set_custom_stun_servers(entries: &[String]) -> Vec<String> {
    let configured = entries.iter().any(|e| !e.trim().is_empty());
    let accepted = sanitize_stun_entries(entries);
    if let Ok(mut guard) = CUSTOM_STUN_SERVERS.lock() {
        *guard = configured.then(|| accepted.clone());
    }
    accepted
}

// slice8 R2: custom list + invalid-entry surfacing.
#[must_use]
pub fn custom_stun_servers() -> Vec<String> {
    CUSTOM_STUN_SERVERS
        .lock()
        .map_or_else(|_| Vec::new(), |g| g.clone().unwrap_or_default())
}
#[must_use]
pub fn invalid_stun_entries(entries: &[String]) -> Vec<String> {
    let mut invalid: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry.trim().to_string();
        if !entry.is_empty() && !is_valid_stun_entry(&entry) && !invalid.contains(&entry) {
            invalid.push(entry);
        }
    }
    invalid
}

// slice8: all-invalid custom != defaults.
/// Effective servers for a custom state: defaults only when
/// unconfigured; a configured list is used exactly as-is,
/// even when empty (all entries invalid). Pure.
#[must_use]
pub fn effective_stun_servers_from(custom: Option<&[String]>) -> Vec<String> {
    match custom {
        None => DEFAULT_STUN_SERVERS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        Some(list) => list.to_vec(),
    }
}

/// Effective STUN servers: custom when configured, else defaults.
#[must_use]
pub fn effective_stun_servers() -> Vec<String> {
    let custom = CUSTOM_STUN_SERVERS
        .lock()
        .map_or_else(|_| None, |g| g.clone());
    effective_stun_servers_from(custom.as_deref())
}

pub const DEFAULT_STUN_SERVERS: [&str; 6] = [
    "stun.l.google.com:19302",
    "stun.cloudflare.com:3478",
    "stun1.l.google.com:19302",
    "stun.twilio.com:3478",
    "stun.sipgate.net:3478",
    "stun.ekiga.net:3478",
];

/// Per-server DNS resolution cap for a STUN probe, scaled
/// to the caller's budget: two thirds of it, clamped to
/// [300 ms, 2 s]. Resolution is parallel and answers are
/// received while it runs, so a generous cap never delays
/// a fast server's answer — the old flat 300 ms only
/// dropped names: a cold Android DNS lookup routinely
/// exceeds 300 ms, so the bind-time probe (1.5 s budget)
/// could resolve *nothing* and publish no reflexive
/// address until the first periodic re-probe a minute
/// later. The remaining third is the UDP answer window;
/// the caller's overall deadline still wins when shorter.
fn dns_resolution_cap(timeout: Duration) -> Duration {
    (timeout * 2 / 3).clamp(Duration::from_millis(300), Duration::from_secs(2))
}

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
    // RFC 5389: message length is a multiple of 4 and counts
    // exactly the attributes after the 20-byte header. Trailing
    // bytes beyond it are ignored only if the length itself is
    // well-formed.
    if msg_type != BINDING_SUCCESS
        || cookie != MAGIC_COOKIE
        || &bytes[8..20] != txid
        || msg_len % 4 != 0
    {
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
        // Padding to a 4-byte boundary must actually be present;
        // a truncated final attribute is malformed, not a
        // usable answer.
        let padded = 4 + len.div_ceil(4) * 4;
        if offset + padded > body.len() {
            return None;
        }
        if (attr == ATTR_XOR_MAPPED || attr == ATTR_MAPPED)
            && let Some(addr) = parse_address_attr(value, attr == ATTR_XOR_MAPPED, txid)
        {
            if attr == ATTR_XOR_MAPPED {
                return Some(addr);
            }
            mapped = Some(addr);
        }
        offset += padded;
    }
    // Leftover bytes that cannot hold an attribute header are
    // malformed too.
    if offset != body.len() {
        return None;
    }
    mapped
}

fn parse_address_attr(value: &[u8], xor: bool, txid: &[u8; 12]) -> Option<SocketAddr> {
    if value.len() < 4 || value[0] != 0 {
        // Reserved byte must be zero (RFC 5389 §15.1).
        return None;
    }
    let family = value[1];
    let mut port = u16::from_be_bytes(value[2..4].try_into().ok()?);
    if xor {
        port ^= u16::try_from(MAGIC_COOKIE >> 16).unwrap();
    }
    match family {
        0x01 => {
            if value.len() != 8 {
                return None;
            }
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
            if value.len() != 20 {
                return None;
            }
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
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
    #[default]
    Unknown,
}

/// How the NAT allocates external ports across destinations,
/// inferred from several STUN samples of the same socket.
/// This is what makes port prediction possible: a sequential
/// allocator's next mapping (the one created when the peer
/// dials us) is a small step from the published samples, so a
/// dialer can spray the predicted window and land the
/// simultaneous-open hole-punch even behind symmetric NAT.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PortAllocation {
    /// Same external port for every destination (cone).
    Preserved,
    /// Ports advance by a consistent small step per new
    /// destination (typical CGNAT sequential allocator).
    Sequential(u16),
    /// Ports jump unpredictably; only a wide birthday spray
    /// or peer-relay can connect.
    Random,
    /// Fewer than two samples; cannot infer.
    #[default]
    Unknown,
}

/// Infer allocation behaviour from reflexive samples.
/// Answer order is a network race (parallel DNS + UDP), not
/// allocation order, so ports are sorted before diffing: a
/// sequential allocator whose answers arrive out of order
/// is still sequential. Samples on different egress IPs
/// are a NAT pool:
/// prediction across pool members is meaningless, so that is
/// `Random` unless every sample is identical (cone).
#[must_use]
pub fn infer_allocation(samples: &[SocketAddr]) -> PortAllocation {
    let mut uniq: Vec<SocketAddr> = Vec::new();
    for a in samples {
        if !uniq.contains(a) {
            uniq.push(*a);
        }
    }
    if uniq.len() < 2 {
        return if samples.len() >= 2 {
            PortAllocation::Preserved
        } else {
            PortAllocation::Unknown
        };
    }
    if uniq.iter().any(|a| a.ip() != uniq[0].ip()) {
        return PortAllocation::Random;
    }
    let mut ports: Vec<i32> = uniq.iter().map(|a| i32::from(a.port())).collect();
    ports.sort_unstable();
    let diffs: Vec<i32> = ports.windows(2).map(|w| w[1] - w[0]).collect();
    // Sorted diffs of distinct ports on one IP are positive;
    // a sequential allocator's diffs are multiples of its
    // step (other apps on the same NAT consume ports
    // between our probes).
    if diffs.iter().all(|d| *d > 0) {
        let step = diffs.iter().copied().min().unwrap_or(0);
        if (1..=64).contains(&step) && diffs.iter().all(|d| d % step == 0) {
            return PortAllocation::Sequential(u16::try_from(step).unwrap_or(1));
        }
    }
    PortAllocation::Random
}

/// Reflexive address plus NAT classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reflexive {
    /// Server-observed `ip:port` of the canonical socket.
    pub addr: SocketAddr,
    /// Mapping behaviour across destinations.
    pub nat: NatMapping,
    /// Every distinct reflexive sample observed (answer
    /// order, capped). Publishing all of them lets a dialer
    /// infer the allocation step itself and predict the
    /// mapping this socket will get when it dials the dialer.
    pub samples: Vec<SocketAddr>,
    /// Inferred external-port allocation behaviour.
    pub allocation: PortAllocation,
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

/// Whether a reflexive answer is a plausible public address
/// for our IPv4 socket. A STUN server outside our NAT can only
/// observe a global IPv4 egress; a private / CGNAT / link-local
/// / documentation / reserved answer is a broken or spoofed
/// server, and publishing it would send peers dialing into
/// their own LANs. IPv6 answers are impossible for the IPv4
/// probe socket and are rejected likewise.
fn is_plausible_reflexive(addr: SocketAddr) -> bool {
    let std::net::IpAddr::V4(ip) = addr.ip() else {
        return false;
    };
    let o = ip.octets();
    addr.port() != 0
        && !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_unspecified()
        && !(o[0] == 100 && (64..128).contains(&o[1])) // CGNAT 100.64/10
        && !matches!(o, [0 | 240..=255, ..] | [198, 18..=19, ..])
        && !matches!(&o[..3], [192, 0, 2] | [198, 51, 100] | [203, 0, 113])
        && !matches!(o, [192, 0, 0, 0..=7])
}

/// Record one distinct server's sample; the first sample
/// starts the short grace window for the rest.
fn record_sample(
    samples: &mut Vec<(SocketAddr, SocketAddr)>,
    deadline: &mut tokio::time::Instant,
    addr: SocketAddr,
    from: SocketAddr,
) {
    if samples.iter().any(|(_, f)| *f == from) {
        return;
    }
    if samples.is_empty() {
        // Short grace for more servers' samples
        // (classification + allocation step); never
        // hold bind hostage for them.
        *deadline = (*deadline).min(tokio::time::Instant::now() + Duration::from_millis(600));
    }
    samples.push((addr, from));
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
    // Cap the wait (a huge caller timeout must not overflow
    // the instant arithmetic or hold bind hostage) and the
    // server list (each entry is a DNS lookup + UDP send).
    let timeout = timeout.min(Duration::from_secs(60));
    let servers = &servers[..servers.len().min(16)];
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
    // Resolve + send to every server concurrently, receiving
    // answers while resolution is still in flight (below). The old
    // sequential loop gave each name only `remaining / count`
    // (250 ms of a 1.5 s budget for six servers): a cold
    // Android DNS lookup routinely exceeds that, so the first
    // servers were skipped before they were ever queried and
    // the probe often reached only the last names — or none,
    // leaving no reflexive address to announce. Parallel
    // resolution plus the budget-scaled per-server cap
    // (`dns_resolution_cap`) bounds the DNS phase inside
    // the caller's deadline, and answers are received
    // throughout, so a slow name never delays a fast one.
    let socket = std::sync::Arc::new(socket);
    let mut sends = spawn_stun_sends(&socket, servers, request, deadline, timeout);
    // Exact server addresses we queried. A binding response
    // is only accepted from one of these (RFC 5389: the
    // response comes from the address the request was sent
    // to); without this check any host that learns or
    // guesses the txid can race the real server and poison
    // the published address.
    let mut queried: Vec<SocketAddr> = Vec::new();
    // (reflexive, server) per distinct answering server, in
    // answer order: several samples are what let us (and,
    // via the published record, the dialer) infer the NAT's
    // port allocation step for prediction.
    let mut samples: Vec<(SocketAddr, SocketAddr)> = Vec::new();
    // Plausible answers received before their send task's
    // completion was polled (the reply beat the `JoinSet`):
    // held untrusted until the sender is confirmed as a
    // queried address, then promoted. Bounded; anything
    // still unconfirmed when sending finishes is dropped.
    let mut early: Vec<(SocketAddr, SocketAddr)> = Vec::new();
    let mut buf = [0u8; 512];
    // Retransmit until the deadline (RFC 5389 §7.2.1): a
    // single UDP packet lost on a mobile path previously
    // meant no reflexive address at all for the whole
    // session, and later servers' samples are needed for
    // allocation inference, not just the first answer.
    let mut next_resend = tokio::time::Instant::now() + Duration::from_millis(250);

    // Receive concurrently with DNS resolution/sending.
    // The old shape awaited every send task before the
    // first recv, so one stalled lookup delayed answers
    // from servers that had already replied — past the
    // grace deadline, losing them. `biased` polls send
    // completions and timers before packets, so a junk
    // packet flood cannot starve queried-set growth,
    // retransmits, or the deadline.
    loop {
        if samples.len() >= 4
            || tokio::time::Instant::now() >= deadline
            || (sends.is_empty()
                && (queried.is_empty()
                    || queried
                        .iter()
                        .all(|addr| samples.iter().any(|(_, from)| from == addr))))
        {
            break;
        }
        tokio::select! {
            biased;
            joined = sends.join_next(), if !sends.is_empty() => {
                if let Ok(addrs) = joined.unwrap_or(Ok(Vec::new())) {
                    for addr in addrs {
                        if queried.contains(&addr) {
                            continue;
                        }
                        if queried.is_empty() {
                            next_resend =
                                tokio::time::Instant::now() + Duration::from_millis(250);
                        }
                        queried.push(addr);
                        if let Some(index) = early.iter().position(|(_, from)| *from == addr) {
                            let (reflexive, from) = early.swap_remove(index);
                            record_sample(&mut samples, &mut deadline, reflexive, from);
                        }
                    }
                }
            }
            () = tokio::time::sleep_until(deadline) => break,
            () = tokio::time::sleep_until(next_resend), if !queried.is_empty() => {
                for addr in &queried {
                    if !samples.iter().any(|(_, from)| from == addr) {
                        let _ = socket.send_to(&request, *addr).await;
                    }
                }
                next_resend = tokio::time::Instant::now() + Duration::from_millis(250);
            }
            received = socket.recv_from(&mut buf) => {
                match received {
                    Ok((n, from)) => {
                        if samples.iter().any(|(_, f)| *f == from) {
                            continue;
                        }
                        let Some(addr) = parse_binding_response(&buf[..n], &txid) else {
                            continue;
                        };
                        if !is_plausible_reflexive(addr) {
                            continue;
                        }
                        if queried.contains(&from) {
                            record_sample(&mut samples, &mut deadline, addr, from);
                        } else if !sends.is_empty()
                            && early.len() < 16
                            && !early.iter().any(|(_, f)| *f == from)
                        {
                            early.push((addr, from));
                        }
                    }
                    // Recv error: keep samples so far
                    // (previous behaviour), never spin.
                    Err(_) => break,
                }
            }
        }
    }
    reflexive_from_samples(&samples)
}

// Resolve + send the binding request to every server
// concurrently (see `discover_reflexive_classified`).
fn spawn_stun_sends(
    socket: &std::sync::Arc<tokio::net::UdpSocket>,
    servers: &[&str],
    request: [u8; 20],
    deadline: tokio::time::Instant,
    timeout: Duration,
) -> tokio::task::JoinSet<Vec<SocketAddr>> {
    let mut sends = tokio::task::JoinSet::new();
    for server in servers {
        let socket = std::sync::Arc::clone(socket);
        let server = (*server).to_string();
        sends.spawn(async move {
            let cap = dns_resolution_cap(timeout)
                .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            let resolved =
                tokio::time::timeout(cap, tokio::net::lookup_host(server.as_str())).await;
            let Ok(Ok(addrs)) = resolved else {
                return Vec::new();
            };
            // Probe up to three A records, not just the
            // first: a hostname whose first address is dead
            // (stale anycast member, filtered route) gave
            // no sample at all even though the name
            // resolved fine. Each destination is a distinct
            // NAT mapping, so answers also count as distinct
            // classification samples.
            let mut sent: Vec<SocketAddr> = Vec::new();
            for addr in addrs.filter(SocketAddr::is_ipv4) {
                if sent.len() >= 3 {
                    break;
                }
                if !sent.contains(&addr) && socket.send_to(&request, addr).await.is_ok() {
                    sent.push(addr);
                }
            }
            sent
        });
    }
    sends
}

// NAT classification + allocation inference from the
// answering servers' samples.
fn reflexive_from_samples(samples: &[(SocketAddr, SocketAddr)]) -> Option<Reflexive> {
    let (first_addr, _) = *samples.first()?;
    let addrs: Vec<SocketAddr> = samples.iter().map(|(a, _)| *a).collect();
    let nat = if addrs.len() < 2 {
        NatMapping::Unknown
    } else {
        // Any differing sample is per-destination mapping,
        // even if the first two happened to agree.
        let differing = addrs
            .iter()
            .find(|a| **a != first_addr)
            .unwrap_or(&first_addr);
        classify(first_addr, *differing)
    };
    let allocation = infer_allocation(&addrs);
    Some(Reflexive {
        addr: first_addr,
        nat,
        samples: addrs,
        allocation,
    })
}

/// Probe from an ephemeral local port. This is the only
/// probe possible while the iroh endpoint already holds the
/// canonical port: binding a second socket to 42420 fails
/// `EADDRINUSE` (neither tokio nor iroh sets `SO_REUSEPORT`),
/// so a canonical re-probe after bind can never succeed.
/// The samples still reveal the current egress IP and the
/// allocator's port step; the caller derives the dialable
/// candidate (`egress_ip:bound_port`, exact under cone /
/// port-preserved NAT) and keeps the samples for spray
/// prediction under symmetric NAT.
pub async fn discover_reflexive_ephemeral_classified(timeout: Duration) -> Option<Reflexive> {
    discover_reflexive_classified(
        &effective_stun_servers()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        0,
        timeout,
    )
    .await // slice8
}

/// Probe with the default servers from the canonical port.
/// See [`discover_reflexive`].
pub async fn discover_reflexive_canonical(timeout: Duration) -> Option<SocketAddr> {
    discover_reflexive(
        &effective_stun_servers()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        CANONICAL_PORT,
        timeout,
    )
    .await // slice8
}

/// [`discover_reflexive_canonical`] with NAT classification.
pub async fn discover_reflexive_canonical_classified(timeout: Duration) -> Option<Reflexive> {
    discover_reflexive_classified(
        &effective_stun_servers()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        CANONICAL_PORT,
        timeout,
    )
    .await // slice8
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

    #[test]
    fn allocation_inference_sequential_random_preserved() {
        let sa = |p: u16| -> SocketAddr { format!("93.184.216.9:{p}").parse().unwrap() };
        assert_eq!(infer_allocation(&[sa(5000)]), PortAllocation::Unknown);
        assert_eq!(
            infer_allocation(&[sa(5000), sa(5000), sa(5000)]),
            PortAllocation::Preserved
        );
        // Sequential step 1, other NAT users consumed ports.
        assert_eq!(
            infer_allocation(&[sa(5000), sa(5003), sa(5004)]),
            PortAllocation::Sequential(1)
        );
        assert_eq!(
            infer_allocation(&[sa(5000), sa(5016), sa(5032)]),
            PortAllocation::Sequential(16)
        );
        // Answer order is a race, not allocation order:
        // out-of-order sequential answers still infer the
        // step (sorted ports before diffing).
        assert_eq!(
            infer_allocation(&[sa(5003), sa(5000), sa(5004)]),
            PortAllocation::Sequential(1)
        );
        assert_eq!(
            infer_allocation(&[sa(5032), sa(5000), sa(5016)]),
            PortAllocation::Sequential(16)
        );
        // Widely scattered / pool egress: unpredictable.
        assert_eq!(
            infer_allocation(&[sa(5000), sa(61000), sa(5200)]),
            PortAllocation::Random
        );
        let pool: SocketAddr = "93.184.216.10:5001".parse().unwrap();
        assert_eq!(infer_allocation(&[sa(5000), pool]), PortAllocation::Random);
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
            let response = xor_response([93, 184, 216, 9], 42420, txid);
            let _ = server.send_to(&response, from).await;
        });
        let server_name = server_addr.to_string();
        let found = discover_reflexive(&[server_name.as_str()], 0, Duration::from_secs(2)).await;
        handle.abort();
        if let Some(addr) = found {
            assert_eq!(addr, "93.184.216.9:42420".parse::<SocketAddr>().unwrap());
        } else {
            eprintln!("skipping loopback STUN test: UDP unavailable here");
        }
    }

    #[tokio::test]
    async fn slow_dns_name_does_not_block_fast_server_answer() {
        // Receive runs concurrently with resolution and each
        // name is capped (~300 ms): an unresolvable first
        // server must not delay or lose the loopback
        // server's answer. Skip where UDP is blocked.
        let Ok(server) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
            return;
        };
        let server_addr = server.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            // Answer every retransmit until aborted.
            while let Ok((n, from)) = server.recv_from(&mut buf).await {
                if n == 20 {
                    let txid: [u8; 12] = buf[8..20].try_into().unwrap();
                    let response = xor_response([93, 184, 216, 9], 42420, txid);
                    let _ = server.send_to(&response, from).await;
                }
            }
        });
        let server_name = server_addr.to_string();
        let started = tokio::time::Instant::now();
        let found = discover_reflexive(
            &["nonexistent.invalid:3478", server_name.as_str()],
            0,
            Duration::from_secs(5),
        )
        .await;
        handle.abort();
        if let Some(addr) = found {
            assert_eq!(addr, "93.184.216.9:42420".parse::<SocketAddr>().unwrap());
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "fast answer waited on slow DNS: {:?}",
                started.elapsed()
            );
        } else {
            eprintln!("skipping concurrent STUN test: UDP unavailable here");
        }
    }

    #[test]
    fn dns_cap_scales_with_probe_budget() {
        // Bind-time 1.5 s probe: cold DNS gets 1 s, not the
        // old flat 300 ms that resolved nothing.
        assert_eq!(
            dns_resolution_cap(Duration::from_millis(1500)),
            Duration::from_secs(1)
        );
        // Tiny budgets keep a floor; huge budgets a ceiling.
        assert_eq!(
            dns_resolution_cap(Duration::from_millis(100)),
            Duration::from_millis(300)
        );
        assert_eq!(
            dns_resolution_cap(Duration::from_secs(60)),
            Duration::from_secs(2)
        );
    }

    #[test]
    fn custom_stun_all_invalid_never_falls_back_to_defaults() {
        // slice8: UI promise is "only these are asked".
        assert_eq!(
            effective_stun_servers_from(None).len(),
            DEFAULT_STUN_SERVERS.len()
        );
        assert_eq!(effective_stun_servers_from(Some(&[])), Vec::<String>::new());
        let one = vec!["stun.example:3478".to_string()];
        assert_eq!(effective_stun_servers_from(Some(&one)), one);
    }

    #[test]
    fn custom_stun_entries_sanitized_deduped_capped() {
        let entries: Vec<String> = [
            " stun.example:3478 ",
            "stun.example:3478",
            "not a host",
            "bad:0",
            "",
            "a.example:3478",
            "b.example:3478",
            "c.example:3478",
            "d.example:3478",
            "e.example:3478",
            "f.example:3478",
            "g.example:3478",
            "h.example:3478",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        let accepted = sanitize_stun_entries(&entries);
        assert_eq!(accepted.len(), 8);
        assert_eq!(accepted[0], "stun.example:3478");
        assert_eq!(
            invalid_stun_entries(&entries),
            vec!["not a host".to_string(), "bad:0".to_string()]
        );
    }
}
