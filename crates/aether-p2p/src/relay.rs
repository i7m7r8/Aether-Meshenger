//! Peer relay for hard CGNAT: a consenting peer forwards sealed
//! datagrams between two peers that cannot reach each other
//! directly or by hole-punching. No server: the relay is
//! an ordinary aether peer that opted in.
//!
//! # Why this exists
//!
//! Direct dial + STUN hole-punching (see `crate::stun`) fails when
//! both sides sit behind symmetric NAT / hard CGNAT with
//! address-and-port-dependent mapping: the reflexive address one
//! peer observes is not the mapping the other peer's packets
//! arrive from, so no punch lands. The only remaining path is a
//! third peer both sides *can* reach, forwarding for them. That
//! peer must be a volunteer, never infrastructure: relaying is
//! off by default, explicitly opted into, capped, and revocable
//! instantly ([`RelayConsent`]).
//!
//! # Discovery: DHT capability record
//!
//! A volunteer advertises itself in the user-data of its existing
//! signed pkarr DHT record (see `crate::dht`) as a compact
//! [`RelayCapability`] segment (`yzrelay1-…`). The record is
//! already signed by the volunteer's endpoint key and already
//! carries its dialable addresses, so the capability inherits
//! both: it cannot be forged for someone else's endpoint id, and
//! a resolver gets address + capability in one lookup. The
//! segment coexists with the push-endpoint segment in the same
//! 245-byte user-data via [`combine_user_data`] /
//! [`split_user_data`] (push wire form contains no `.`, so `.` is
//! the separator). Capabilities expire (`valid_until_unix`);
//! [`rank_relay_candidates`] drops expired / overloaded /
//! too-slow volunteers and ranks the rest (trusted contacts
//! first, then load, then rate, then RTT).
//!
//! Honest limit: this discovers volunteers among endpoint ids the
//! caller already resolved (contacts, known peers, ids handed over
//! in an invite). Enumerating *unknown* volunteers worldwide would
//! need a rendezvous index on the DHT (many publishers under one
//! key), which BEP 44 mutable items do not support — one key, one
//! publisher. That index is future work; nothing here fakes it.
//!
//! # Session protocol
//!
//! TURN-shaped, over the existing authenticated iroh connection
//! to the relay (the transport authenticates the peer id; this
//! module never trusts a claimed sender inside a frame):
//!
//! 1. The reachable-by-relay peer registers presence
//!    ([`RelayControl::RegisterPresence`], short TTL, refreshed).
//! 2. The initiator asks to bind a session to a target
//!    ([`RelayControl::Bind`]) with requested caps; the relay
//!    clamps them to its policy and forwards an
//!    [`RelayControl::Invite`]. No session exists yet.
//! 3. The target explicitly accepts or rejects. A relay session
//!    can never be forced on a peer: pending invites expire,
//!    are capped per peer, and repeat invites are cooled down.
//! 4. Both sides get [`RelayControl::Bound`] with the granted
//!    caps, then exchange [`SealedDatagram`]s. The relay forwards
//!    the bytes unchanged to the other party and nothing else.
//!
//! # Sealing: the relay cannot read
//!
//! Datagram payloads are ChaCha20-Poly1305 sealed end-to-end
//! ([`RelayPeerSession::seal`] / [`RelayPeerSession::open`]) with
//! directional keys HKDF-derived from the peers' session secret
//! (the Noise/KEM session secret from `aether-crypto`; the relay
//! never sees it). The outer header carries only a random-looking
//! session id (derived from the secret, unlinkable across
//! sessions), a sequence number and a direction bit, all bound as
//! AEAD associated data. Payload kind and content are inside the
//! ciphertext. What the relay *does* learn, stated plainly: the
//! two endpoint ids of a session it forwards (it must, to route),
//! packet sizes and timing. It cannot read, forge, reflect
//! (directional keys) or replay (sequence windows on both the
//! relay and the receiver) datagrams.
//!
//! # Caps and abuse limits
//!
//! Every volunteer limit is enforced relay-side in
//! [`RelayService`], not trusted to clients: per-session and
//! global token-bucket bandwidth, per-session total bytes,
//! session duration and idle timeout, datagram size, concurrent
//! sessions (global and per peer), pending invites per peer,
//! invite cooldown per pair, presence table size, control-frame
//! rate per peer, a local blocklist, and an audience setting
//! (anyone vs contacts only). Policy values have hard ceilings
//! ([`RelayPolicy::validate`]) so a config typo cannot volunteer
//! unbounded bandwidth. Revoking consent tears down every
//! session and presence registration immediately.
//!
//! # Fallback ordering
//!
//! [`FallbackPlanner`] encodes the connection order as a state
//! machine: direct first, then hole-punch, then relay — relay is
//! only attempted after the earlier routes fail, only when the
//! user consented to relay use, and only with a discovered
//! candidate. A known symmetric/CGNAT peer shortens the
//! hole-punch timeout; it never reorders relay ahead of it.
//!
//! # Wiring status
//!
//! This module is the complete protocol + policy engine and is
//! transport-agnostic: [`RelayService::handle_control`] and
//! [`RelayService::handle_datagram`] take the transport-
//! authenticated peer id and return actions for the caller to
//! send over its iroh connections. `Node::publish_dht_user_data`
//! publishes the capability segment and
//! `Node::find_peer_relay_info_with_timeout` reads it back, and
//! `crate::relay_router` plus the app layer wire it to live
//! connections (router dispatch, candidate dial, consent
//! settings). Consent still defaults to off and nothing
//! publishes a capability unprompted.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use iroh::{EndpointAddr, EndpointId};
use zeroize::{Zeroize as _, Zeroizing};

/// Relay protocol version carried in every frame and capability.
pub const RELAY_PROTOCOL_VERSION: u8 = 1;

/// Frame magic: `YZRL` + version byte.
pub const RELAY_FRAME_MAGIC: [u8; 5] = *b"YZRL\x01";

/// User-data segment prefix for the capability record. Contains
/// no `.`, so `.` separates it from the push segment.
pub const RELAY_USER_DATA_PREFIX: &str = "yzrelay1-";

/// User-data segment prefix for the identity fingerprint
/// (`yzfp1-<base64url of the 32 fingerprint bytes>`, 49 chars).
/// The segment always rides last in the combined value, so an
/// older build's `split_user_data` (which knows only push/relay)
/// ignores it when a push segment precedes it and never mistakes
/// it for a usable push endpoint when it does not (it does not
/// decode as a `yzpush1` compact string). The record is signed
/// by the endpoint key, so the fingerprint is the endpoint
/// holder's own assertion — the same trust as a v2 invite's
/// `?fp=`, i.e. unverified until the safety number is checked.
pub const FINGERPRINT_USER_DATA_PREFIX: &str = "yzfp1-";

/// The iroh-dns `UserData` limit for the signed DHT record
/// (mirrors `aether_push::MAX_PUSH_USER_DATA_BYTES`).
pub const MAX_DHT_USER_DATA_BYTES: usize = 245;

/// Ceiling for a volunteered per-session rate: the largest
/// value the capability wire format can advertise
/// (u16 `KiB`/s). This is a wire-format bound, not a product
/// cap — the volunteer's own [`RelayPolicy`] (conservative
/// by default, opt-in, revocable) is the real limit, and a
/// volunteer on fast unmetered Wi-Fi may offer all of it.
pub const MAX_POLICY_BYTES_PER_SEC: u32 = 65_535 * 1024;

/// Ceiling for concurrent relay sessions on one volunteer
/// (state-table safety bound; the volunteer's policy
/// default is far below it).
pub const MAX_POLICY_SESSIONS: usize = 4_096;

/// Ceiling for one relay session's total forwarded bytes:
/// the largest value the capability wire format can
/// advertise (u16 `MiB`).
pub const MAX_POLICY_SESSION_BYTES: u64 = 65_535 * 1024 * 1024;

/// Ceiling for one relay session's lifetime (365 days; the
/// volunteer's own policy default is far below it, and
/// consent expiry / idle timeout still end sessions sooner).
pub const MAX_POLICY_SESSION_DURATION: Duration = Duration::from_hours(365 * 24);

/// Largest sealed datagram the relay will forward (header +
/// ciphertext): 1 `MiB`, a per-datagram memory bound only.
/// Messaging frames fragment above this in the caller (see
/// `crate::fragment`); whole media envelopes and call frames
/// fit comfortably, and the volunteer's rate buckets bound
/// aggregate bandwidth regardless.
pub const MAX_RELAY_DATAGRAM_BYTES: usize = 1024 * 1024;

/// Sealed-datagram header length: magic(5) + kind(1) +
/// session id(16) + seq(8) + direction(1) + ciphertext len(4).
pub(crate) const DATAGRAM_HEADER_BYTES: usize = 5 + 1 + 16 + 8 + 1 + 4;
/// AEAD overhead inside the ciphertext: nonce(12) + tag(16),
/// plus the inner payload-kind byte.
const SEAL_OVERHEAD_BYTES: usize = 12 + 16 + 1;
/// Largest plaintext one sealed datagram can carry.
pub const MAX_RELAY_PLAINTEXT_BYTES: usize =
    MAX_RELAY_DATAGRAM_BYTES - DATAGRAM_HEADER_BYTES - SEAL_OVERHEAD_BYTES;

const FRAME_KIND_CONTROL: u8 = 1;
pub(crate) const FRAME_KIND_DATAGRAM: u8 = 2;
/// Largest control frame on the wire: magic(5) + kind(1) +
/// tag(1) + the largest body (`Bind`/`Invite`: session(16) +
/// endpoint(32) + rate(4) + session bytes(8)). Anything longer
/// is malformed by construction and rejected by length alone,
/// before any parsing work.
const MAX_CONTROL_FRAME_BYTES: usize = 7 + 16 + 32 + 4 + 8 + 1;
/// Smallest useful session byte cap / datagram cap: one minimal
/// sealed datagram (header + AEAD overhead, empty payload).
const MIN_RELAY_DATAGRAM_BYTES: usize = DATAGRAM_HEADER_BYTES + SEAL_OVERHEAD_BYTES;
/// [`MIN_RELAY_DATAGRAM_BYTES`] as a session-byte cap value.
const MIN_RELAY_SESSION_BYTES: u64 = 64;
const _: () = assert!(MIN_RELAY_DATAGRAM_BYTES == 64);
/// Hard cap for the auxiliary abuse tables (closed-session
/// tombstones, invite cooldowns, control buckets). At the cap
/// the oldest entries are evicted in batches — never cleared
/// wholesale, which would reset every tombstone/cooldown/
/// rate limit at once for an attacker who flooded the table.
const MAX_AUX_TABLE_ENTRIES: usize = 65_536;
/// Per-directional-key sealed-message cap (random-nonce AEAD
/// birthday bound; see `RelayPeerSession::seal`).
const MAX_SEALED_MESSAGES_PER_KEY: u64 = 1 << 25;

/// Errors returned by relay operations.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    /// A policy / capability value was zero, over its hard
    /// ceiling, or otherwise unusable.
    #[error("invalid relay policy: {0}")]
    InvalidPolicy(String),
    /// A frame or record was malformed, truncated, or of an
    /// unknown version/kind. Never half-parsed.
    #[error("malformed relay frame: {0}")]
    Malformed(String),
    /// Sealing/opening failed: wrong key, tampered bytes, replay,
    /// wrong session, or an expired local session.
    #[error("sealed datagram rejected: {0}")]
    Sealed(String),
    /// Plaintext / datagram over the size cap.
    #[error("relay datagram too large: {0}")]
    TooLarge(String),
}

impl From<RelayError> for crate::P2pError {
    fn from(error: RelayError) -> Self {
        crate::P2pError::Frame(error.to_string())
    }
}

/// Result type for relay operations.
pub type RelayResult<T> = std::result::Result<T, RelayError>;

fn malformed<T>(reason: &str) -> RelayResult<T> {
    Err(RelayError::Malformed(reason.to_string()))
}

/// `now + ttl`, saturating to `now` (already expired) instead of
/// panicking on an absurd TTL from a caller or a `Bound` frame.
fn instant_after(now: Instant, ttl: Duration) -> Instant {
    now.checked_add(ttl).unwrap_or(now)
}

// ---------------------------------------------------------------------
// Base64url (unpadded), small self-contained codec: aether-p2p has
// no base64 dependency and the capability segment must survive the
// DHT TXT record exactly like the push segment does.
// ---------------------------------------------------------------------

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(char::from(
            B64_ALPHABET[usize::try_from((n >> 18) & 63).unwrap_or(0)],
        ));
        out.push(char::from(
            B64_ALPHABET[usize::try_from((n >> 12) & 63).unwrap_or(0)],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                B64_ALPHABET[usize::try_from((n >> 6) & 63).unwrap_or(0)],
            ));
        }
        if chunk.len() > 2 {
            out.push(char::from(
                B64_ALPHABET[usize::try_from(n & 63).unwrap_or(0)],
            ));
        }
    }
    out
}

fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let value = |byte: u8| -> Option<u32> {
        B64_ALPHABET
            .iter()
            .position(|&c| c == byte)
            .map(|pos| u32::try_from(pos).unwrap_or(0))
    };
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 3);
    for chunk in bytes.chunks(4) {
        let mut n: u32 = 0;
        for (i, &byte) in chunk.iter().enumerate() {
            n |= value(byte)? << (18 - 6 * i);
        }
        out.push(u8::try_from(n >> 16).unwrap_or(0));
        if chunk.len() > 2 {
            out.push(u8::try_from((n >> 8) & 0xff).unwrap_or(0));
        }
        if chunk.len() > 3 {
            out.push(u8::try_from(n & 0xff).unwrap_or(0));
        }
    }
    // Canonical form only: re-encoding must reproduce the input,
    // so non-zero padding bits cannot smuggle a second encoding
    // of the same record past a string comparison.
    if b64url_encode(&out) != text {
        return None;
    }
    Some(out)
}

// ---------------------------------------------------------------------
// Capability record (DHT user-data segment)
// ---------------------------------------------------------------------

/// What a volunteer relay offers to carry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayFeatures {
    /// Sealed messaging datagrams.
    pub messaging: bool,
    /// Sealed call media datagrams (higher sustained rate).
    pub calls: bool,
}

impl RelayFeatures {
    /// Messaging + calls.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            messaging: true,
            calls: true,
        }
    }

    fn to_bits(self) -> u8 {
        u8::from(self.messaging) | (u8::from(self.calls) << 1)
    }

    fn from_bits(bits: u8) -> Option<Self> {
        if bits & !0b11 != 0 {
            return None;
        }
        Some(Self {
            messaging: bits & 1 != 0,
            calls: bits & 2 != 0,
        })
    }
}

/// A volunteer's relay capability, as published in its signed DHT
/// record. The endpoint id is not in the wire bytes: the record
/// key *is* the endpoint id, and decoding binds the segment to
/// the id the record was resolved for, so a segment copied into
/// another peer's record names that peer, never the original.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayCapability {
    /// The volunteer relay's endpoint id (the DHT record key).
    pub relay: EndpointId,
    /// What it will carry.
    pub features: RelayFeatures,
    /// Advertised per-session rate cap, bytes/sec.
    pub max_bytes_per_sec: u32,
    /// Advertised per-session total byte cap.
    pub max_session_bytes: u64,
    /// Current load, 0–100 percent of its session cap. Advisory:
    /// the relay enforces its real caps at bind time regardless.
    pub load_percent: u8,
    /// Unix seconds after which this advertisement is stale and
    /// must be ignored (the volunteer stopped, or moved).
    pub valid_until_unix: u64,
}

impl RelayCapability {
    /// Build a validated capability.
    ///
    /// # Errors
    /// [`RelayError::InvalidPolicy`] when the rate or session cap
    /// is zero / over its hard ceiling, load is over 100, or no
    /// feature is offered (a capability that carries nothing is a
    /// bug, not an advertisement).
    pub fn new(
        relay: EndpointId,
        features: RelayFeatures,
        max_bytes_per_sec: u32,
        max_session_bytes: u64,
        load_percent: u8,
        valid_until_unix: u64,
    ) -> RelayResult<Self> {
        let capability = Self {
            relay,
            features,
            max_bytes_per_sec,
            max_session_bytes,
            load_percent,
            valid_until_unix,
        };
        capability.validate()?;
        Ok(capability)
    }

    fn validate(&self) -> RelayResult<()> {
        if self.max_bytes_per_sec == 0 || self.max_bytes_per_sec > MAX_POLICY_BYTES_PER_SEC {
            return Err(RelayError::InvalidPolicy(format!(
                "advertised rate {} B/s outside 1..={MAX_POLICY_BYTES_PER_SEC}",
                self.max_bytes_per_sec
            )));
        }
        if self.max_session_bytes == 0 || self.max_session_bytes > MAX_POLICY_SESSION_BYTES {
            return Err(RelayError::InvalidPolicy(format!(
                "advertised session cap {} B outside 1..={MAX_POLICY_SESSION_BYTES}",
                self.max_session_bytes
            )));
        }
        if self.load_percent > 100 {
            return Err(RelayError::InvalidPolicy(format!(
                "load {}% over 100",
                self.load_percent
            )));
        }
        if !self.features.messaging && !self.features.calls {
            return Err(RelayError::InvalidPolicy(
                "capability offers neither messaging nor calls".to_string(),
            ));
        }
        if self.valid_until_unix > u64::from(u32::MAX) {
            return Err(RelayError::InvalidPolicy(
                "valid_until_unix over the u32 wire field".to_string(),
            ));
        }
        Ok(())
    }

    /// Whether the advertisement is still fresh at `now_unix`.
    #[must_use]
    pub fn is_fresh(&self, now_unix: u64) -> bool {
        now_unix < self.valid_until_unix
    }

    /// Encode as the DHT user-data segment (`yzrelay1-…`, 32
    /// chars: 21 binary bytes base64url). Binary layout:
    /// version(1) features(1) `rate_kib_s`(2 BE) `session_mib`(2 BE)
    /// load(1) `valid_until_unix`(4 BE) reserved(10, zero) — rate
    /// and session cap are advertised at `KiB`/`MiB` granularity; the
    /// exact granted caps come back in `Bound`.
    #[must_use]
    pub fn to_user_data_segment(&self) -> String {
        let mut raw = [0u8; 21];
        raw[0] = RELAY_PROTOCOL_VERSION;
        raw[1] = self.features.to_bits();
        let rate_kib = u16::try_from(self.max_bytes_per_sec.div_ceil(1024)).unwrap_or(u16::MAX);
        raw[2..4].copy_from_slice(&rate_kib.to_be_bytes());
        let session_mib =
            u16::try_from(self.max_session_bytes.div_ceil(1024 * 1024)).unwrap_or(u16::MAX);
        raw[4..6].copy_from_slice(&session_mib.to_be_bytes());
        raw[6] = self.load_percent;
        let valid_until = u32::try_from(self.valid_until_unix).unwrap_or(u32::MAX);
        raw[7..11].copy_from_slice(&valid_until.to_be_bytes());
        format!("{RELAY_USER_DATA_PREFIX}{}", b64url_encode(&raw))
    }

    /// Decode a user-data segment, binding it to `relay` (the
    /// endpoint id whose signed record carried it). `None` for
    /// anything malformed, of an unknown version, or with
    /// non-zero reserved bytes — never a half-parsed capability.
    #[must_use]
    pub fn from_user_data_segment(segment: &str, relay: EndpointId) -> Option<Self> {
        let encoded = segment.strip_prefix(RELAY_USER_DATA_PREFIX)?;
        // 21 binary bytes encode to exactly 28 base64url chars.
        // Reject any other length before decoding so a huge
        // segment cannot force a proportional allocation.
        if encoded.len() != 28 {
            return None;
        }
        let raw = b64url_decode(encoded)?;
        if raw.len() != 21 || raw[0] != RELAY_PROTOCOL_VERSION || raw[11..].iter().any(|&b| b != 0)
        {
            return None;
        }
        let capability = Self {
            relay,
            features: RelayFeatures::from_bits(raw[1])?,
            max_bytes_per_sec: u32::from(u16::from_be_bytes([raw[2], raw[3]])) * 1024,
            max_session_bytes: u64::from(u16::from_be_bytes([raw[4], raw[5]])) * 1024 * 1024,
            load_percent: raw[6],
            valid_until_unix: u64::from(u32::from_be_bytes([raw[7], raw[8], raw[9], raw[10]])),
        };
        capability.validate().ok()?;
        Some(capability)
    }
}

/// Combine the push segment and the relay capability segment
/// into one DHT user-data value. Either may be absent; both
/// absent yields `None` (publish no user data). Returns `None`
/// when the combination would exceed the 245-byte record limit —
/// the caller must then choose (push wakeability vs relay
/// discoverability), never publish a truncated value. A push
/// segment containing `.` is rejected for the same reason: it
/// could not be split back unambiguously.
#[must_use]
pub fn combine_user_data(
    push_segment: Option<&str>,
    capability: Option<&RelayCapability>,
) -> Option<String> {
    if let Some(push) = push_segment
        && (push.is_empty()
            || push.len() > MAX_DHT_USER_DATA_BYTES
            || push.contains('.')
            || push.starts_with(RELAY_USER_DATA_PREFIX)
            || push.starts_with(FINGERPRINT_USER_DATA_PREFIX))
    {
        return None;
    }
    // Capability fields are public, so a caller can construct one
    // that `RelayCapability::new` would have refused (zero/over-
    // ceiling caps, load over 100, no feature, expiry past the
    // wire field). Publishing it would advertise a segment every
    // decoder rejects — or worse, caps the volunteer never
    // validated. Refuse to combine it at all.
    if let Some(capability) = capability
        && capability.validate().is_err()
    {
        return None;
    }
    let combined = match (push_segment, capability) {
        (None, None) => return None,
        (Some(push), None) => push.to_string(),
        (None, Some(capability)) => capability.to_user_data_segment(),
        (Some(push), Some(capability)) => {
            format!("{push}.{}", capability.to_user_data_segment())
        }
    };
    (combined.len() <= MAX_DHT_USER_DATA_BYTES).then_some(combined)
}

/// Encode a 64-hex identity fingerprint as its DHT user-data
/// segment (`yzfp1-…`). `None` for anything that is not exactly
/// 64 hex characters — never publish a malformed pin.
#[must_use]
pub fn fingerprint_user_data_segment(fingerprint: &str) -> Option<String> {
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut raw = [0u8; 32];
    for (index, pair) in fingerprint.as_bytes().chunks_exact(2).enumerate() {
        let digit = |byte: u8| -> Option<u8> {
            match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            }
        };
        raw[index] = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(format!(
        "{FINGERPRINT_USER_DATA_PREFIX}{}",
        b64url_encode(&raw)
    ))
}

/// Read the identity fingerprint out of a DHT user-data value,
/// as 64 lowercase hex. `None` when the record carries no
/// fingerprint segment (every record published by an older
/// build) or the segment is malformed — never a half-parsed
/// pin. The first fingerprint segment wins, like push/relay.
#[must_use]
pub fn fingerprint_from_user_data(value: &str) -> Option<String> {
    if value.len() > MAX_DHT_USER_DATA_BYTES {
        return None;
    }
    let segment = value
        .split('.')
        .find(|segment| segment.starts_with(FINGERPRINT_USER_DATA_PREFIX))?;
    let encoded = segment.strip_prefix(FINGERPRINT_USER_DATA_PREFIX)?;
    // 32 bytes encode to exactly 43 base64url chars; reject any
    // other length before decoding.
    if encoded.len() != 43 {
        return None;
    }
    let raw = b64url_decode(encoded)?;
    if raw.len() != 32 {
        return None;
    }
    let mut fingerprint = String::with_capacity(64);
    for byte in raw {
        fingerprint.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        fingerprint.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
    }
    Some(fingerprint)
}

/// Like [`combine_user_data`], plus the identity fingerprint
/// segment appended last (see [`FINGERPRINT_USER_DATA_PREFIX`]
/// for why last is the backward-compatible position). Returns
/// `None` when the fingerprint is malformed or the combination
/// would exceed the 245-byte record limit — the caller then
/// falls back to [`combine_user_data`] so a long push segment
/// keeps wakeability and only the fingerprint is dropped.
#[must_use]
pub fn combine_user_data_with_fingerprint(
    push_segment: Option<&str>,
    capability: Option<&RelayCapability>,
    fingerprint: Option<&str>,
) -> Option<String> {
    let Some(fingerprint) = fingerprint else {
        return combine_user_data(push_segment, capability);
    };
    let segment = fingerprint_user_data_segment(fingerprint)?;
    let combined = match combine_user_data(push_segment, capability) {
        Some(base) => format!("{base}.{segment}"),
        // No push/relay segment: still publish the fingerprint
        // alone, unless combine refused a segment that was
        // actually supplied (overflow/invalid) — publishing
        // fingerprint-only then would silently unpublish it.
        None if push_segment.is_none() && capability.is_none() => segment,
        None => return None,
    };
    (combined.len() <= MAX_DHT_USER_DATA_BYTES).then_some(combined)
}

/// Split a DHT user-data value into `(push_segment,
/// relay_segment)`. A legacy value with no `.` is a push segment
/// (or a lone relay segment, by prefix). The fingerprint
/// segment is skipped here (read it with
/// [`fingerprint_from_user_data`]) so it is never mistaken for
/// the push segment. Unknown segments are dropped, not guessed
/// at.
#[must_use]
pub fn split_user_data(value: &str) -> (Option<String>, Option<String>) {
    // A DHT user-data value cannot exceed the record limit;
    // anything longer is not a record we published or resolved,
    // and copying its segments would be unbounded work.
    if value.len() > MAX_DHT_USER_DATA_BYTES {
        return (None, None);
    }
    let mut push = None;
    let mut relay = None;
    for segment in value.split('.') {
        if segment.starts_with(RELAY_USER_DATA_PREFIX) {
            // First relay segment wins, like the push segment:
            // a duplicated segment cannot silently replace it.
            if relay.is_none() {
                relay = Some(segment.to_string());
            }
        } else if segment.starts_with(FINGERPRINT_USER_DATA_PREFIX) {
            // Fingerprint segment: not push, not relay; see
            // `fingerprint_from_user_data`.
        } else if !segment.is_empty() && push.is_none() {
            push = Some(segment.to_string());
        }
    }
    (push, relay)
}

/// Read the relay capability out of a DHT user-data value,
/// binding it to `relay` (see
/// [`RelayCapability::from_user_data_segment`]).
#[must_use]
pub fn capability_from_user_data(value: &str, relay: EndpointId) -> Option<RelayCapability> {
    let (_, segment) = split_user_data(value);
    RelayCapability::from_user_data_segment(&segment?, relay)
}

/// One discovered relay candidate: its capability, its dialable
/// address (from the same signed record), and caller-side
/// knowledge used for ranking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayCandidate {
    /// Advertised capability.
    pub capability: RelayCapability,
    /// Dialable address of the relay peer.
    pub addr: EndpointAddr,
    /// The relay is a known contact (preferred: accountable,
    /// and its metadata exposure is to someone already trusted).
    pub trusted_contact: bool,
    /// Last measured RTT to the relay, when known.
    pub rtt_ms: Option<u32>,
}

/// Filter and rank relay candidates for one session need.
/// Drops: the `exclude` endpoint (the caller excludes itself
/// or the target — this function cannot know both), stale
/// advertisements, full relays
/// (load 100), relays not offering the needed feature, and
/// relays advertising less than `min_bytes_per_sec`. Ranks:
/// trusted contacts first, then lower load, then higher rate,
/// then lower RTT (unknown RTT last), then endpoint id for a
/// deterministic order. Capped at `cap` entries.
#[must_use]
pub fn rank_relay_candidates(
    candidates: impl IntoIterator<Item = RelayCandidate>,
    now_unix: u64,
    need: RelayFeatures,
    min_bytes_per_sec: u32,
    exclude: Option<EndpointId>,
    cap: usize,
) -> Vec<RelayCandidate> {
    let mut kept: Vec<RelayCandidate> = candidates
        .into_iter()
        .filter(|candidate| {
            let capability = &candidate.capability;
            capability.validate().is_ok()
                && capability.is_fresh(now_unix)
                && capability.load_percent < 100
                && capability.max_bytes_per_sec >= min_bytes_per_sec
                && (!need.messaging || capability.features.messaging)
                && (!need.calls || capability.features.calls)
                && Some(capability.relay) != exclude
                && candidate.addr.id == capability.relay
        })
        .collect();
    kept.sort_by(|a, b| {
        b.trusted_contact
            .cmp(&a.trusted_contact)
            .then(a.capability.load_percent.cmp(&b.capability.load_percent))
            .then(
                b.capability
                    .max_bytes_per_sec
                    .cmp(&a.capability.max_bytes_per_sec),
            )
            .then(
                a.rtt_ms
                    .unwrap_or(u32::MAX)
                    .cmp(&b.rtt_ms.unwrap_or(u32::MAX)),
            )
            .then(
                a.capability
                    .relay
                    .as_bytes()
                    .cmp(b.capability.relay.as_bytes()),
            )
    });
    // One attempt per relay: duplicate sightings of the same
    // volunteer must not burn several fallback attempts.
    let mut seen = HashSet::new();
    kept.retain(|candidate| seen.insert(candidate.capability.relay));
    kept.truncate(cap);
    kept
}

// ---------------------------------------------------------------------
// Volunteer policy and consent
// ---------------------------------------------------------------------

/// Enforced limits for one volunteer relay. Every value is
/// checked relay-side at bind/forward time; clients requesting
/// more are clamped, never trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayPolicy {
    /// Concurrent active + pending sessions, total.
    pub max_sessions: usize,
    /// Concurrent sessions one peer may take part in.
    pub max_sessions_per_peer: usize,
    /// Unanswered invites one initiator may have outstanding.
    pub max_pending_invites_per_peer: usize,
    /// Presence registrations held at once.
    pub max_presence: usize,
    /// Per-session rate cap, bytes/sec, each direction.
    pub bytes_per_sec_per_session: u32,
    /// Per-session burst allowance, bytes.
    pub burst_bytes: u32,
    /// Aggregate forwarded rate cap across all sessions, B/s.
    pub global_bytes_per_sec: u32,
    /// Per-session total forwarded bytes, both directions.
    pub max_session_bytes: u64,
    /// Per-session lifetime cap.
    pub max_session_duration: Duration,
    /// Session is closed after this long with no datagram.
    pub idle_timeout: Duration,
    /// Largest datagram forwarded.
    pub max_datagram_bytes: usize,
    /// Minimum gap between invites from one initiator to one
    /// target, accepted or not (invite-spam brake).
    pub invite_cooldown: Duration,
    /// How long a presence registration lasts without refresh.
    pub presence_ttl: Duration,
    /// How long an unanswered invite stays pending.
    pub pending_ttl: Duration,
}

impl Default for RelayPolicy {
    /// Generous consent-based defaults: relaying is opt-in,
    /// revocable, audience-scoped and off on metered links by
    /// default, so the defaults no longer strangle legitimate
    /// use — 64 sessions, 4 `MiB`/s each, 16 `MiB`/s aggregate,
    /// 8 `GiB` and 24 h per session. A volunteer who wants
    /// tighter limits sets them deliberately; the ceilings
    /// (`MAX_POLICY_*`) allow far more.
    fn default() -> Self {
        Self {
            max_sessions: 64,
            max_sessions_per_peer: 16,
            max_pending_invites_per_peer: 16,
            max_presence: 8192,
            bytes_per_sec_per_session: 4 * 1024 * 1024,
            burst_bytes: 8 * 1024 * 1024,
            global_bytes_per_sec: 16 * 1024 * 1024,
            max_session_bytes: 8 * 1024 * 1024 * 1024,
            max_session_duration: Duration::from_hours(24),
            idle_timeout: Duration::from_secs(600),
            max_datagram_bytes: MAX_RELAY_DATAGRAM_BYTES,
            invite_cooldown: Duration::from_secs(2),
            presence_ttl: Duration::from_secs(600),
            pending_ttl: Duration::from_secs(120),
        }
    }
}

impl RelayPolicy {
    /// Check every limit is non-zero and within its hard ceiling.
    ///
    /// # Errors
    /// [`RelayError::InvalidPolicy`] naming the offending field.
    pub fn validate(&self) -> RelayResult<()> {
        let invalid = |field: &str| {
            Err(RelayError::InvalidPolicy(format!(
                "{field} is zero or over its hard ceiling"
            )))
        };
        if self.max_sessions == 0 || self.max_sessions > MAX_POLICY_SESSIONS {
            return invalid("max_sessions");
        }
        if self.max_sessions_per_peer == 0 || self.max_sessions_per_peer > self.max_sessions {
            return invalid("max_sessions_per_peer");
        }
        if self.max_pending_invites_per_peer == 0
            || self.max_pending_invites_per_peer > self.max_sessions
        {
            return invalid("max_pending_invites_per_peer");
        }
        if self.max_presence == 0 || self.max_presence > 65_536 {
            return invalid("max_presence");
        }
        if self.bytes_per_sec_per_session == 0
            || self.bytes_per_sec_per_session > MAX_POLICY_BYTES_PER_SEC
        {
            return invalid("bytes_per_sec_per_session");
        }
        if self.burst_bytes == 0 || self.burst_bytes > MAX_POLICY_BYTES_PER_SEC * 16 {
            return invalid("burst_bytes");
        }
        if self.global_bytes_per_sec == 0
            || self.global_bytes_per_sec > MAX_POLICY_BYTES_PER_SEC * 4
        {
            return invalid("global_bytes_per_sec");
        }
        if self.max_session_bytes < MIN_RELAY_SESSION_BYTES
            || self.max_session_bytes > MAX_POLICY_SESSION_BYTES
        {
            return invalid("max_session_bytes");
        }
        if self.max_session_duration < Duration::from_secs(1)
            || self.max_session_duration > MAX_POLICY_SESSION_DURATION
        {
            return invalid("max_session_duration");
        }
        if self.idle_timeout.is_zero() || self.idle_timeout > self.max_session_duration {
            return invalid("idle_timeout");
        }
        if self.max_datagram_bytes < MIN_RELAY_DATAGRAM_BYTES
            || self.max_datagram_bytes > MAX_RELAY_DATAGRAM_BYTES
        {
            return invalid("max_datagram_bytes");
        }
        if self.presence_ttl < Duration::from_secs(1)
            || self.presence_ttl > MAX_POLICY_SESSION_DURATION
            || self.pending_ttl < Duration::from_secs(1)
            || self.pending_ttl > MAX_POLICY_SESSION_DURATION
            || self.invite_cooldown > MAX_POLICY_SESSION_DURATION
        {
            return invalid("presence_ttl/pending_ttl/invite_cooldown");
        }
        Ok(())
    }

    /// The capability this policy advertises at `load_percent`,
    /// valid until `valid_until_unix`.
    ///
    /// # Errors
    /// [`RelayError::InvalidPolicy`] when the policy is invalid.
    pub fn capability(
        &self,
        relay: EndpointId,
        features: RelayFeatures,
        load_percent: u8,
        valid_until_unix: u64,
    ) -> RelayResult<RelayCapability> {
        self.validate()?;
        RelayCapability::new(
            relay,
            features,
            self.bytes_per_sec_per_session,
            self.max_session_bytes,
            load_percent,
            valid_until_unix,
        )
    }
}

/// Who may ask this volunteer to relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayAudience {
    /// Any peer may bind (the target still must accept).
    Anyone,
    /// Only the listed contacts may initiate; everyone else is
    /// refused before an invite is ever sent. An empty set (the
    /// default) admits nobody.
    ContactsOnly(HashSet<EndpointId>),
}

impl Default for RelayAudience {
    fn default() -> Self {
        Self::ContactsOnly(HashSet::new())
    }
}

/// Explicit, revocable consent to relay for others. Default is
/// **off**: a node relays nothing and advertises nothing until
/// the user opts in, and [`RelayConsent::revoke`] (or expiry)
/// stops it immediately.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayConsent {
    /// Master switch. `false` = relay nothing, advertise nothing.
    pub enabled: bool,
    /// Enforced limits while enabled.
    pub policy: RelayPolicy,
    /// Who may initiate sessions through this volunteer.
    pub audience: RelayAudience,
    /// Endpoint ids never relayed for, as initiator or target.
    pub blocked: HashSet<EndpointId>,
    /// Relay while on a metered connection. Default `false`:
    /// volunteering must not silently spend a capped data plan.
    pub allow_on_metered: bool,
    /// Consent lapses at this instant when set ("relay for the
    /// next hour"), after which the volunteer stops on its own.
    pub expires_at: Option<Instant>,
}

impl RelayConsent {
    /// Opt in with `policy` for `audience`. Metered relaying
    /// stays off and consent does not expire unless the caller
    /// sets those fields afterwards.
    ///
    /// # Errors
    /// [`RelayError::InvalidPolicy`] when the policy is invalid —
    /// consent to an unusable policy is refused, not stored.
    pub fn opt_in(policy: RelayPolicy, audience: RelayAudience) -> RelayResult<Self> {
        policy.validate()?;
        Ok(Self {
            enabled: true,
            policy,
            audience,
            ..Self::default()
        })
    }

    /// Withdraw consent. The service tears down all sessions and
    /// presence when this is applied via
    /// [`RelayService::set_consent`].
    pub fn revoke(&mut self) {
        self.enabled = false;
    }

    /// Whether relaying is currently consented at all (switch on,
    /// not expired, metered rule satisfied).
    #[must_use]
    pub fn is_active(&self, now: Instant, metered: bool) -> bool {
        self.enabled
            && self.expires_at.is_none_or(|expiry| now < expiry)
            && (!metered || self.allow_on_metered)
    }

    /// Whether `initiator` may start a session to `target`
    /// through this volunteer right now.
    #[must_use]
    pub fn permits(
        &self,
        initiator: &EndpointId,
        target: &EndpointId,
        now: Instant,
        metered: bool,
    ) -> bool {
        if !self.is_active(now, metered)
            || self.blocked.contains(initiator)
            || self.blocked.contains(target)
        {
            return false;
        }
        match &self.audience {
            RelayAudience::Anyone => true,
            RelayAudience::ContactsOnly(contacts) => contacts.contains(initiator),
        }
    }
}

// ---------------------------------------------------------------------
// Fallback ordering: direct > hole-punch > relay
// ---------------------------------------------------------------------

/// One way of reaching a peer, in fallback order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RouteKind {
    /// Dial a known direct address.
    Direct,
    /// STUN reflexive address + simultaneous open (hole-punch).
    HolePunch,
    /// Sealed datagrams via a consenting peer relay.
    Relay,
}

/// What is known about the peer's NAT, for timeout shaping only.
/// It never changes the route order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NatKind {
    /// Publicly reachable.
    Open,
    /// Cone NAT: hole-punching usually works.
    Cone,
    /// Symmetric NAT / hard CGNAT: hole-punching rarely works;
    /// its attempt is shortened, not skipped or reordered.
    SymmetricOrCgnat,
    /// Not probed yet.
    #[default]
    Unknown,
}

/// Inputs to [`FallbackPlanner::new`].
#[derive(Clone, Debug)]
pub struct RoutePlanInput {
    /// A dialable direct address is known (DHT record, invite,
    /// observed address).
    pub has_direct_addr: bool,
    /// A reflexive address is known for hole-punching.
    pub has_reflexive_addr: bool,
    /// Peer's NAT class, when probed.
    pub nat: NatKind,
    /// The user consented to relay *use* (metadata exposure to
    /// the relay peer). Without it, relay is never attempted.
    pub relay_use_consented: bool,
    /// Ranked relay candidates (see [`rank_relay_candidates`]).
    /// The planner tries them in order, one attempt each.
    pub relay_candidates: Vec<EndpointId>,
    /// Total time budget across all attempts.
    pub total_budget: Duration,
}

/// One planned connection attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteAttempt {
    /// Which route this attempt uses.
    pub kind: RouteKind,
    /// Relay peer for [`RouteKind::Relay`] attempts.
    pub relay: Option<EndpointId>,
    /// Give up on this attempt after this long.
    pub timeout: Duration,
}

/// Ordered connection attempts: direct, then hole-punch, then
/// each relay candidate. Relay attempts exist only when relay
/// use is consented *and* a candidate was discovered; the
/// planner can only advance forward, so relay can never be
/// tried before direct and hole-punch have failed.
#[derive(Clone, Debug)]
pub struct FallbackPlanner {
    attempts: Vec<RouteAttempt>,
    index: usize,
    succeeded: Option<RouteKind>,
}

impl FallbackPlanner {
    /// Build the plan. Timeouts: direct 5 s, hole-punch 8 s
    /// (2 s against known symmetric/CGNAT), relay 10 s each;
    /// attempts whose cumulative timeout would exceed
    /// `total_budget` are dropped, keeping the order intact.
    #[must_use]
    pub fn new(input: &RoutePlanInput) -> Self {
        let mut attempts = Vec::new();
        if input.has_direct_addr {
            attempts.push(RouteAttempt {
                kind: RouteKind::Direct,
                relay: None,
                timeout: Duration::from_secs(5),
            });
        }
        if input.has_reflexive_addr {
            let timeout = if input.nat == NatKind::SymmetricOrCgnat {
                Duration::from_secs(2)
            } else {
                Duration::from_secs(8)
            };
            attempts.push(RouteAttempt {
                kind: RouteKind::HolePunch,
                relay: None,
                timeout,
            });
        }
        if input.relay_use_consented {
            // One attempt per relay even when the caller did not
            // rank/dedupe first: a duplicated candidate must not
            // burn two 10 s attempts (and two invite cooldowns)
            // on the same volunteer.
            let mut seen_relays = HashSet::new();
            for relay in input
                .relay_candidates
                .iter()
                .filter(|relay| seen_relays.insert(**relay))
            {
                attempts.push(RouteAttempt {
                    kind: RouteKind::Relay,
                    relay: Some(*relay),
                    timeout: Duration::from_secs(10),
                });
            }
        }
        // Keep attempts in order while their cumulative timeout
        // fits the budget. A dropped attempt must not consume
        // budget: with a 4 s budget the 5 s direct attempt is
        // dropped, but the 2 s symmetric-NAT hole-punch that
        // follows it still fits and must be tried.
        let mut spent = Duration::ZERO;
        attempts.retain(|attempt| match spent.checked_add(attempt.timeout) {
            Some(total) if total <= input.total_budget => {
                spent = total;
                true
            }
            _ => false,
        });
        Self {
            attempts,
            index: 0,
            succeeded: None,
        }
    }

    /// The attempt to run now, or `None` when exhausted/succeeded.
    #[must_use]
    pub fn current(&self) -> Option<RouteAttempt> {
        if self.succeeded.is_some() {
            return None;
        }
        self.attempts.get(self.index).copied()
    }

    /// All planned attempts, in order (for UI/diagnostics).
    #[must_use]
    pub fn attempts(&self) -> &[RouteAttempt] {
        &self.attempts
    }

    /// Record the current attempt failed; advance to the next.
    /// Returns the next attempt, if any.
    pub fn record_failure(&mut self) -> Option<RouteAttempt> {
        if self.succeeded.is_none() && self.index < self.attempts.len() {
            self.index += 1;
        }
        self.current()
    }

    /// Record the current attempt connected. The plan is done;
    /// returns the route that worked.
    pub fn record_success(&mut self) -> Option<RouteKind> {
        let kind = self.current()?.kind;
        self.succeeded = Some(kind);
        Some(kind)
    }

    /// The route that connected, once one has.
    #[must_use]
    pub fn succeeded(&self) -> Option<RouteKind> {
        self.succeeded
    }

    /// Whether every planned attempt failed (or none was
    /// plannable — e.g. no address and no relay consent: an
    /// honest dead end, not a fake attempt).
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.succeeded.is_none() && self.index >= self.attempts.len()
    }
}

// ---------------------------------------------------------------------
// Sealed datagrams (end-to-end; the relay forwards blind)
// ---------------------------------------------------------------------

/// Random-looking session identifier, derived from the peers'
/// session secret so both sides compute it and nobody else can
/// link it to the peers or to another session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelaySessionId(pub [u8; 16]);

/// Which side of a relay session this peer is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayRole {
    /// Asked the relay to bind the session.
    Initiator,
    /// Accepted the invite.
    Responder,
}

impl RelayRole {
    fn direction_bit(self) -> u8 {
        match self {
            Self::Initiator => 0,
            Self::Responder => 1,
        }
    }

    fn other(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }
}

/// Inner payload kind, inside the ciphertext: the relay cannot
/// tell data from keepalive from close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayPayloadKind {
    /// Application bytes (message frame, call media, …).
    Data,
    /// Liveness probe; peer answers [`RelayPayloadKind::Pong`].
    Ping,
    /// Answer to a ping.
    Pong,
    /// Sender is closing the session.
    Close,
}

impl RelayPayloadKind {
    fn to_byte(self) -> u8 {
        match self {
            Self::Data => 0,
            Self::Ping => 1,
            Self::Pong => 2,
            Self::Close => 3,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Data),
            1 => Some(Self::Ping),
            2 => Some(Self::Pong),
            3 => Some(Self::Close),
            _ => None,
        }
    }
}

/// Directional session keys + session id, HKDF-derived from the
/// peers' shared session secret (Noise/KEM output). Both peers
/// derive identical material from the same secret and the same
/// ordered endpoint-id pair; the relay is never given any of it.
#[derive(Clone)]
pub struct RelaySessionKeys {
    session_id: RelaySessionId,
    initiator_to_responder: Zeroizing<[u8; 32]>,
    responder_to_initiator: Zeroizing<[u8; 32]>,
}

impl RelaySessionKeys {
    /// Derive from `shared_secret` (32 bytes from the session
    /// handshake) bound to the ordered pair
    /// (`initiator`, `responder`): swapping the roles derives a
    /// different session, so a reflected handshake cannot alias.
    #[must_use]
    pub fn derive(
        shared_secret: &[u8; 32],
        initiator: &EndpointId,
        responder: &EndpointId,
    ) -> Self {
        let mut salt = Vec::with_capacity(64);
        salt.extend_from_slice(initiator.as_bytes());
        salt.extend_from_slice(responder.as_bytes());
        let id_key = aether_crypto::derive_key(shared_secret, &salt, b"aether relay session id v1");
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&id_key[..16]);
        Self {
            session_id: RelaySessionId(session_id),
            initiator_to_responder: aether_crypto::derive_key(
                shared_secret,
                &salt,
                b"aether relay initiator-to-responder v1",
            ),
            responder_to_initiator: aether_crypto::derive_key(
                shared_secret,
                &salt,
                b"aether relay responder-to-initiator v1",
            ),
        }
    }

    /// Derive keys for an initiator-chosen random `session_id`
    /// (the call-media path: the id travels in `Bind`/`Invite`,
    /// so both ends bind the same volunteer session while the
    /// keys stay unlinkable across calls). The id is mixed into
    /// the HKDF salt, so keys from one call can never open
    /// another call's datagrams even for the same peer pair.
    #[must_use]
    pub fn derive_for_session(
        shared_secret: &[u8; 32],
        initiator: &EndpointId,
        responder: &EndpointId,
        session_id: RelaySessionId,
    ) -> Self {
        let mut salt = Vec::with_capacity(80);
        salt.extend_from_slice(initiator.as_bytes());
        salt.extend_from_slice(responder.as_bytes());
        salt.extend_from_slice(&session_id.0);
        Self {
            session_id,
            initiator_to_responder: aether_crypto::derive_key(
                shared_secret,
                &salt,
                b"aether relay call initiator-to-responder v1",
            ),
            responder_to_initiator: aether_crypto::derive_key(
                shared_secret,
                &salt,
                b"aether relay call responder-to-initiator v1",
            ),
        }
    }

    /// The derived session id both peers present to the relay.
    #[must_use]
    pub fn session_id(&self) -> RelaySessionId {
        self.session_id
    }

    fn send_key(&self, role: RelayRole) -> &[u8; 32] {
        match role {
            RelayRole::Initiator => &self.initiator_to_responder,
            RelayRole::Responder => &self.responder_to_initiator,
        }
    }

    fn recv_key(&self, role: RelayRole) -> &[u8; 32] {
        self.send_key(role.other())
    }
}

impl Drop for RelaySessionKeys {
    fn drop(&mut self) {
        self.initiator_to_responder.zeroize();
        self.responder_to_initiator.zeroize();
    }
}

impl std::fmt::Debug for RelaySessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keys are never printed, even in debug logs.
        f.debug_struct("RelaySessionKeys")
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

/// One sealed datagram as the relay sees it: session id, sequence
/// number, direction bit, ciphertext. Nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedDatagram {
    /// Session this datagram belongs to.
    pub session_id: RelaySessionId,
    /// Sender sequence number, from 0, strictly increasing.
    pub seq: u64,
    /// Direction: `false` initiator→responder, `true` reverse.
    pub from_responder: bool,
    /// AEAD output (`nonce || ciphertext || tag`); the plaintext
    /// is `kind byte || payload`.
    pub ciphertext: Vec<u8>,
}

impl SealedDatagram {
    fn header(&self) -> [u8; DATAGRAM_HEADER_BYTES] {
        let mut header = [0u8; DATAGRAM_HEADER_BYTES];
        header[..5].copy_from_slice(&RELAY_FRAME_MAGIC);
        header[5] = FRAME_KIND_DATAGRAM;
        header[6..22].copy_from_slice(&self.session_id.0);
        header[22..30].copy_from_slice(&self.seq.to_be_bytes());
        header[30] = u8::from(self.from_responder);
        let len = u32::try_from(self.ciphertext.len()).unwrap_or(u32::MAX);
        header[31..35].copy_from_slice(&len.to_be_bytes());
        header
    }

    /// Wire bytes. The header is the AEAD associated data, so any
    /// relay-side edit to session/seq/direction fails opening.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DATAGRAM_HEADER_BYTES + self.ciphertext.len());
        out.extend_from_slice(&self.header());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Parse wire bytes strictly: exact length, known magic/kind,
    /// direction 0/1, ciphertext within the datagram cap.
    ///
    /// # Errors
    /// [`RelayError::Malformed`] / [`RelayError::TooLarge`].
    pub fn from_bytes(bytes: &[u8]) -> RelayResult<Self> {
        if bytes.len() > MAX_RELAY_DATAGRAM_BYTES {
            return Err(RelayError::TooLarge(format!(
                "{} bytes over {MAX_RELAY_DATAGRAM_BYTES}",
                bytes.len()
            )));
        }
        if bytes.len() < DATAGRAM_HEADER_BYTES {
            return malformed("datagram shorter than header");
        }
        if bytes[..5] != RELAY_FRAME_MAGIC || bytes[5] != FRAME_KIND_DATAGRAM {
            return malformed("bad datagram magic or frame kind");
        }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&bytes[6..22]);
        let seq = u64::from_be_bytes(bytes[22..30].try_into().unwrap_or([0; 8]));
        let from_responder = match bytes[30] {
            0 => false,
            1 => true,
            _ => return malformed("direction byte not 0/1"),
        };
        let len = usize::try_from(u32::from_be_bytes(
            bytes[31..35].try_into().unwrap_or([0; 4]),
        ))
        .unwrap_or(usize::MAX);
        if DATAGRAM_HEADER_BYTES.checked_add(len) != Some(bytes.len()) || len < SEAL_OVERHEAD_BYTES
        {
            return malformed("ciphertext length mismatch or too short");
        }
        Ok(Self {
            session_id: RelaySessionId(session_id),
            seq,
            from_responder,
            ciphertext: bytes[DATAGRAM_HEADER_BYTES..].to_vec(),
        })
    }
}

/// Sliding replay window over sequence numbers (128 wide).
#[derive(Clone, Copy, Debug, Default)]
struct ReplayWindow {
    highest: Option<u64>,
    bitmap: u128,
}

impl ReplayWindow {
    /// Mark `seq` seen; `false` when it is a replay or too old.
    fn check_and_mark(&mut self, seq: u64) -> bool {
        match self.highest {
            None => {
                self.highest = Some(seq);
                self.bitmap = 1;
                true
            }
            Some(highest) if seq > highest => {
                let shift = seq - highest;
                self.bitmap = if shift >= 128 {
                    1
                } else {
                    (self.bitmap << shift) | 1
                };
                self.highest = Some(seq);
                true
            }
            Some(highest) => {
                let behind = highest - seq;
                if behind >= 128 {
                    return false;
                }
                let bit = 1u128 << behind;
                if self.bitmap & bit != 0 {
                    return false;
                }
                self.bitmap |= bit;
                true
            }
        }
    }
}

/// One peer's end of a relay session: seals outgoing datagrams,
/// opens incoming ones, enforces the granted byte cap locally
/// too (defense in depth — the relay enforces it regardless),
/// and rejects replays/reflections.
#[derive(Debug)]
pub struct RelayPeerSession {
    keys: RelaySessionKeys,
    role: RelayRole,
    next_seq: u64,
    replay: ReplayWindow,
    bytes_sent: u64,
    bytes_received: u64,
    max_session_bytes: u64,
    expires_at: Instant,
}

impl RelayPeerSession {
    /// Start the local end. `granted_session_bytes` and
    /// `ttl` come from the relay's `Bound` frame; both are
    /// clamped to the hard policy ceilings here as well as in
    /// the client, so a forged or buggy `Bound` cannot inflate
    /// the local byte cap or session lifetime past what any
    /// real relay may grant.
    #[must_use]
    pub fn new(
        keys: RelaySessionKeys,
        role: RelayRole,
        granted_session_bytes: u64,
        ttl: Duration,
        now: Instant,
    ) -> Self {
        Self {
            keys,
            role,
            next_seq: 0,
            replay: ReplayWindow::default(),
            bytes_sent: 0,
            bytes_received: 0,
            max_session_bytes: granted_session_bytes.min(MAX_POLICY_SESSION_BYTES),
            expires_at: instant_after(now, ttl.min(MAX_POLICY_SESSION_DURATION)),
        }
    }

    /// Session id presented to the relay.
    #[must_use]
    pub fn session_id(&self) -> RelaySessionId {
        self.keys.session_id()
    }

    /// Wire bytes sent / received so far (header + ciphertext).
    #[must_use]
    pub fn bytes_sent(&self) -> u64 {
        self.bytes_sent
    }

    /// See [`RelayPeerSession::bytes_sent`].
    #[must_use]
    pub fn bytes_received(&self) -> u64 {
        self.bytes_received
    }

    /// Seal one payload for the other peer.
    ///
    /// # Errors
    /// [`RelayError::TooLarge`] over
    /// [`MAX_RELAY_PLAINTEXT_BYTES`]; [`RelayError::Sealed`] when
    /// the session expired or the granted byte cap is reached.
    pub fn seal(
        &mut self,
        kind: RelayPayloadKind,
        payload: &[u8],
        now: Instant,
    ) -> RelayResult<SealedDatagram> {
        if payload.len() > MAX_RELAY_PLAINTEXT_BYTES {
            return Err(RelayError::TooLarge(format!(
                "plaintext {} bytes over {MAX_RELAY_PLAINTEXT_BYTES}",
                payload.len()
            )));
        }
        if now >= self.expires_at {
            return Err(RelayError::Sealed("relay session expired".to_string()));
        }
        let wire_len = DATAGRAM_HEADER_BYTES + SEAL_OVERHEAD_BYTES + payload.len();
        if self
            .bytes_sent
            .saturating_add(self.bytes_received)
            .saturating_add(u64::try_from(wire_len).unwrap_or(u64::MAX))
            > self.max_session_bytes
        {
            return Err(RelayError::Sealed(
                "granted relay session byte cap reached".to_string(),
            ));
        }
        let seq = self.next_seq;
        // Two ceilings, both fail loudly rather than wedge or
        // weaken the session: the u64::MAX sentinel (reusing a
        // seq would be replay-dropped by the peer), and a
        // per-key message cap. Sealing uses a fresh random
        // 96-bit AEAD nonce under a long-lived directional key,
        // so message count per key must stay far below the
        // nonce birthday bound (~2^32) — 2^25 messages is
        // ~186 hours at 50 datagrams/sec, beyond any session
        // lifetime cap a sane policy grants. Either way the
        // caller must rekey with a fresh session secret.
        if seq >= MAX_SEALED_MESSAGES_PER_KEY {
            return Err(RelayError::Sealed(
                "relay session sequence exhausted; rekey required".to_string(),
            ));
        }
        let mut datagram = SealedDatagram {
            session_id: self.keys.session_id(),
            seq,
            from_responder: self.role.direction_bit() == 1,
            ciphertext: Vec::new(),
        };
        // AAD needs the final header, whose length field covers
        // the ciphertext: nonce(12) + kind+payload + tag(16).
        let ciphertext_len = 12 + 1 + payload.len() + 16;
        datagram.ciphertext = vec![0u8; ciphertext_len];
        let aad = datagram.header();
        let mut plaintext = Vec::with_capacity(1 + payload.len());
        plaintext.push(kind.to_byte());
        plaintext.extend_from_slice(payload);
        datagram.ciphertext =
            aether_crypto::encrypt(self.keys.send_key(self.role), &plaintext, &aad)
                .map_err(|e| RelayError::Sealed(e.to_string()))?;
        self.next_seq = seq + 1;
        self.bytes_sent = self
            .bytes_sent
            .saturating_add(u64::try_from(wire_len).unwrap_or(u64::MAX));
        Ok(datagram)
    }

    /// Open one datagram from the other peer. Rejects: wrong
    /// session, own-direction reflection, replay/too-old seq,
    /// tampered header or ciphertext, unknown inner kind,
    /// expired session, over-cap totals. A rejected datagram
    /// does not consume its sequence number, so a forged packet
    /// cannot burn a legitimate seq and wedge the session.
    ///
    /// # Errors
    /// [`RelayError::Sealed`] with the reason.
    pub fn open(
        &mut self,
        datagram: &SealedDatagram,
        now: Instant,
    ) -> RelayResult<(RelayPayloadKind, Vec<u8>)> {
        if now >= self.expires_at {
            return Err(RelayError::Sealed("relay session expired".to_string()));
        }
        if datagram.session_id != self.keys.session_id() {
            return Err(RelayError::Sealed(
                "datagram for another session".to_string(),
            ));
        }
        if datagram.from_responder != (self.role == RelayRole::Initiator) {
            return Err(RelayError::Sealed(
                "datagram direction is our own (reflection)".to_string(),
            ));
        }
        // The cap is on the whole wire datagram (header +
        // ciphertext), matching `SealedDatagram::from_bytes`; a
        // directly constructed datagram must not bypass it by
        // header length, and a ciphertext shorter than the AEAD
        // overhead can never open.
        if datagram.ciphertext.len() < SEAL_OVERHEAD_BYTES
            || DATAGRAM_HEADER_BYTES + datagram.ciphertext.len() > MAX_RELAY_DATAGRAM_BYTES
        {
            return Err(RelayError::Sealed(
                "datagram over the relay size cap".to_string(),
            ));
        }
        let wire_len = DATAGRAM_HEADER_BYTES + datagram.ciphertext.len();
        if self
            .bytes_sent
            .saturating_add(self.bytes_received)
            .saturating_add(u64::try_from(wire_len).unwrap_or(u64::MAX))
            > self.max_session_bytes
        {
            return Err(RelayError::Sealed(
                "granted relay session byte cap reached".to_string(),
            ));
        }
        // Peek the replay window without marking: only an
        // authenticated datagram may consume its seq.
        let mut probe = self.replay;
        if !probe.check_and_mark(datagram.seq) {
            return Err(RelayError::Sealed(
                "replayed or too-old sequence".to_string(),
            ));
        }
        let plaintext = aether_crypto::decrypt(
            self.keys.recv_key(self.role),
            &datagram.ciphertext,
            &datagram.header(),
        )
        .map_err(|_| RelayError::Sealed("AEAD authentication failed".to_string()))?;
        let (kind_byte, payload) = plaintext
            .split_first()
            .ok_or_else(|| RelayError::Sealed("empty sealed payload".to_string()))?;
        let kind = RelayPayloadKind::from_byte(*kind_byte)
            .ok_or_else(|| RelayError::Sealed("unknown sealed payload kind".to_string()))?;
        self.replay = probe;
        self.bytes_received = self
            .bytes_received
            .saturating_add(u64::try_from(wire_len).unwrap_or(u64::MAX));
        Ok((kind, payload.to_vec()))
    }
}

// ---------------------------------------------------------------------
// Control protocol frames
// ---------------------------------------------------------------------

/// Why a bind/invite was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayRejectReason {
    /// Relay consent is off, expired, or metered-blocked.
    ConsentOff,
    /// Initiator is outside the volunteer's audience, or a party
    /// is on the volunteer's blocklist.
    NotPermitted,
    /// Target has no live presence registration at this relay.
    /// (Presence oracle, stated plainly: anyone the audience
    /// admits can learn whether a target is registered here.
    /// Contacts-only audience is the mitigation.)
    TargetOffline,
    /// A session/pending/presence cap is full.
    AtCapacity,
    /// Target declined the invite.
    Declined,
    /// Invite cooldown for this pair has not elapsed.
    Cooldown,
    /// Session id already in use, or initiator == target.
    InvalidSession,
}

impl RelayRejectReason {
    fn to_byte(self) -> u8 {
        match self {
            Self::ConsentOff => 0,
            Self::NotPermitted => 1,
            Self::TargetOffline => 2,
            Self::AtCapacity => 3,
            Self::Declined => 4,
            Self::Cooldown => 5,
            Self::InvalidSession => 6,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::ConsentOff),
            1 => Some(Self::NotPermitted),
            2 => Some(Self::TargetOffline),
            3 => Some(Self::AtCapacity),
            4 => Some(Self::Declined),
            5 => Some(Self::Cooldown),
            6 => Some(Self::InvalidSession),
            _ => None,
        }
    }
}

/// Why a session was closed by the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayCloseReason {
    /// A party asked to close.
    PeerClosed,
    /// Session lifetime or idle timeout reached.
    Expired,
    /// Granted session byte cap reached.
    ByteCapReached,
    /// Volunteer revoked consent / went metered / consent lapsed.
    ConsentRevoked,
    /// Pending invite was never answered.
    InviteExpired,
}

impl RelayCloseReason {
    fn to_byte(self) -> u8 {
        match self {
            Self::PeerClosed => 0,
            Self::Expired => 1,
            Self::ByteCapReached => 2,
            Self::ConsentRevoked => 3,
            Self::InviteExpired => 4,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::PeerClosed),
            1 => Some(Self::Expired),
            2 => Some(Self::ByteCapReached),
            3 => Some(Self::ConsentRevoked),
            4 => Some(Self::InviteExpired),
            _ => None,
        }
    }
}

/// Relay control messages. Sent over the authenticated iroh
/// connection to the relay; the sender's identity is the
/// connection's, never a field in the frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayControl {
    /// "I can be reached through you; hold my presence."
    RegisterPresence {
        /// What the registrant wants relayed to it.
        features: RelayFeatures,
    },
    /// Relay → registrant: presence held for `ttl_secs`.
    PresenceRegistered {
        /// Presence lifetime; refresh before it lapses.
        ttl_secs: u32,
    },
    /// Drop my presence registration now.
    UnregisterPresence,
    /// Initiator → relay: bind `session_id` to `target`.
    /// Requested caps are clamped to policy; granted caps come
    /// back in [`RelayControl::Bound`].
    Bind {
        /// Session id derived from the peers' secret.
        session_id: RelaySessionId,
        /// Peer to reach through the relay.
        target: EndpointId,
        /// Requested rate cap, bytes/sec (0 = policy default).
        requested_bytes_per_sec: u32,
        /// Requested total byte cap (0 = policy default).
        requested_session_bytes: u64,
        /// What this session will carry. Messaging binds encode
        /// byte-identically to the original wire form (no
        /// trailing byte) so older volunteers still accept
        /// them; a call-media bind appends the feature byte,
        /// which an older volunteer rejects — the caller then
        /// fails over to another candidate instead of silently
        /// relaying call media as messaging.
        features: RelayFeatures,
    },
    /// Relay → target: `initiator` wants a session. Nothing is
    /// forwarded until the target accepts.
    Invite {
        /// Session id the initiator derived.
        session_id: RelaySessionId,
        /// Who is asking.
        initiator: EndpointId,
        /// Rate cap that would be granted, bytes/sec.
        granted_bytes_per_sec: u32,
        /// Total byte cap that would be granted.
        granted_session_bytes: u64,
        /// What the initiator wants carried (see `Bind`).
        features: RelayFeatures,
    },
    /// Target → relay: accept the invite.
    Accept {
        /// Session being accepted.
        session_id: RelaySessionId,
    },
    /// Refusal, relay → initiator or target → relay (decline).
    Reject {
        /// Session refused.
        session_id: RelaySessionId,
        /// Why.
        reason: RelayRejectReason,
    },
    /// Relay → both parties: session is live with these caps.
    Bound {
        /// Live session.
        session_id: RelaySessionId,
        /// Granted rate cap, bytes/sec per direction.
        granted_bytes_per_sec: u32,
        /// Granted total byte cap, both directions.
        granted_session_bytes: u64,
        /// Session lifetime from now, seconds.
        ttl_secs: u32,
    },
    /// Either party → relay, or relay → both: session over.
    Closed {
        /// Session closed.
        session_id: RelaySessionId,
        /// Why.
        reason: RelayCloseReason,
    },
    /// Keep presence/session alive without data.
    Keepalive {
        /// Session to keep alive; all-zero id = presence only.
        session_id: RelaySessionId,
    },
}

/// One relay wire frame: control or sealed datagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayFrame {
    /// Control message.
    Control(RelayControl),
    /// Sealed datagram to forward blind.
    Datagram(SealedDatagram),
}

struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, value: u8) {
        self.0.push(value);
    }
    fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }
    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }
    fn session(&mut self, id: &RelaySessionId) {
        self.0.extend_from_slice(&id.0);
    }
    fn endpoint(&mut self, id: &EndpointId) {
        self.0.extend_from_slice(id.as_bytes());
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> RelayResult<&'a [u8]> {
        let slice = self
            .bytes
            .get(self.offset..self.offset + len)
            .ok_or_else(|| RelayError::Malformed("control frame truncated".to_string()))?;
        self.offset += len;
        Ok(slice)
    }
    fn u8(&mut self) -> RelayResult<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> RelayResult<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().unwrap_or([0; 4]),
        ))
    }
    fn u64(&mut self) -> RelayResult<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().unwrap_or([0; 8]),
        ))
    }
    fn session(&mut self) -> RelayResult<RelaySessionId> {
        let mut id = [0u8; 16];
        id.copy_from_slice(self.take(16)?);
        Ok(RelaySessionId(id))
    }
    fn endpoint(&mut self) -> RelayResult<EndpointId> {
        let mut raw = [0u8; 32];
        raw.copy_from_slice(self.take(32)?);
        EndpointId::from_bytes(&raw)
            .map_err(|_| RelayError::Malformed("invalid endpoint id in frame".to_string()))
    }
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }
    fn finish(&self) -> RelayResult<()> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            malformed("trailing bytes in control frame")
        }
    }
}

impl RelayControl {
    fn tag(&self) -> u8 {
        match self {
            Self::RegisterPresence { .. } => 1,
            Self::PresenceRegistered { .. } => 2,
            Self::UnregisterPresence => 3,
            Self::Bind { .. } => 4,
            Self::Invite { .. } => 5,
            Self::Accept { .. } => 6,
            Self::Reject { .. } => 7,
            Self::Bound { .. } => 8,
            Self::Closed { .. } => 9,
            Self::Keepalive { .. } => 10,
        }
    }

    fn write_body(&self, writer: &mut Writer) {
        match self {
            Self::RegisterPresence { features } => writer.u8(features.to_bits()),
            Self::PresenceRegistered { ttl_secs } => writer.u32(*ttl_secs),
            Self::UnregisterPresence => {}
            Self::Bind {
                session_id,
                target,
                requested_bytes_per_sec,
                requested_session_bytes,
                features,
            } => {
                writer.session(session_id);
                writer.endpoint(target);
                writer.u32(*requested_bytes_per_sec);
                writer.u64(*requested_session_bytes);
                if features.calls {
                    writer.u8(features.to_bits());
                }
            }
            Self::Invite {
                session_id,
                initiator,
                granted_bytes_per_sec,
                granted_session_bytes,
                features,
            } => {
                writer.session(session_id);
                writer.endpoint(initiator);
                writer.u32(*granted_bytes_per_sec);
                writer.u64(*granted_session_bytes);
                if features.calls {
                    writer.u8(features.to_bits());
                }
            }
            Self::Accept { session_id } | Self::Keepalive { session_id } => {
                writer.session(session_id);
            }
            Self::Reject { session_id, reason } => {
                writer.session(session_id);
                writer.u8(reason.to_byte());
            }
            Self::Closed { session_id, reason } => {
                writer.session(session_id);
                writer.u8(reason.to_byte());
            }
            Self::Bound {
                session_id,
                granted_bytes_per_sec,
                granted_session_bytes,
                ttl_secs,
            } => {
                writer.session(session_id);
                writer.u32(*granted_bytes_per_sec);
                writer.u64(*granted_session_bytes);
                writer.u32(*ttl_secs);
            }
        }
    }

    fn read_body(tag: u8, reader: &mut Reader<'_>) -> RelayResult<Self> {
        let control = match tag {
            1 => Self::RegisterPresence {
                features: RelayFeatures::from_bits(reader.u8()?)
                    .ok_or_else(|| RelayError::Malformed("bad feature bits".to_string()))?,
            },
            2 => Self::PresenceRegistered {
                ttl_secs: reader.u32()?,
            },
            3 => Self::UnregisterPresence,
            4 => {
                let session_id = reader.session()?;
                let target = reader.endpoint()?;
                let requested_bytes_per_sec = reader.u32()?;
                let requested_session_bytes = reader.u64()?;
                // Optional trailing feature byte: absent is the
                // original messaging-only wire form.
                let features = if reader.remaining() == 1 {
                    RelayFeatures::from_bits(reader.u8()?)
                        .filter(|f| f.messaging || f.calls)
                        .ok_or_else(|| RelayError::Malformed("bad feature bits".to_string()))?
                } else {
                    RelayFeatures {
                        messaging: true,
                        calls: false,
                    }
                };
                Self::Bind {
                    session_id,
                    target,
                    requested_bytes_per_sec,
                    requested_session_bytes,
                    features,
                }
            }
            5 => {
                let session_id = reader.session()?;
                let initiator = reader.endpoint()?;
                let granted_bytes_per_sec = reader.u32()?;
                let granted_session_bytes = reader.u64()?;
                let features = if reader.remaining() == 1 {
                    RelayFeatures::from_bits(reader.u8()?)
                        .filter(|f| f.messaging || f.calls)
                        .ok_or_else(|| RelayError::Malformed("bad feature bits".to_string()))?
                } else {
                    RelayFeatures {
                        messaging: true,
                        calls: false,
                    }
                };
                Self::Invite {
                    session_id,
                    initiator,
                    granted_bytes_per_sec,
                    granted_session_bytes,
                    features,
                }
            }
            6 => Self::Accept {
                session_id: reader.session()?,
            },
            7 => Self::Reject {
                session_id: reader.session()?,
                reason: RelayRejectReason::from_byte(reader.u8()?)
                    .ok_or_else(|| RelayError::Malformed("bad reject reason".to_string()))?,
            },
            8 => Self::Bound {
                session_id: reader.session()?,
                granted_bytes_per_sec: reader.u32()?,
                granted_session_bytes: reader.u64()?,
                ttl_secs: reader.u32()?,
            },
            9 => Self::Closed {
                session_id: reader.session()?,
                reason: RelayCloseReason::from_byte(reader.u8()?)
                    .ok_or_else(|| RelayError::Malformed("bad close reason".to_string()))?,
            },
            10 => Self::Keepalive {
                session_id: reader.session()?,
            },
            _ => return malformed("unknown control tag"),
        };
        reader.finish()?;
        Ok(control)
    }
}

impl RelayFrame {
    /// Encode to wire bytes (magic + kind + body).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Datagram(datagram) => datagram.to_bytes(),
            Self::Control(control) => {
                let mut writer = Writer(Vec::with_capacity(80));
                writer.0.extend_from_slice(&RELAY_FRAME_MAGIC);
                writer.u8(FRAME_KIND_CONTROL);
                writer.u8(control.tag());
                control.write_body(&mut writer);
                writer.0
            }
        }
    }

    /// Decode wire bytes strictly (exact lengths, known
    /// magic/kind/tag, valid endpoint ids).
    ///
    /// # Errors
    /// [`RelayError::Malformed`] / [`RelayError::TooLarge`].
    pub fn from_bytes(bytes: &[u8]) -> RelayResult<Self> {
        if bytes.len() > MAX_RELAY_DATAGRAM_BYTES {
            return Err(RelayError::TooLarge(format!(
                "{} bytes over {MAX_RELAY_DATAGRAM_BYTES}",
                bytes.len()
            )));
        }
        if bytes.len() < 7 || bytes[..5] != RELAY_FRAME_MAGIC {
            return malformed("bad relay frame magic");
        }
        match bytes[5] {
            FRAME_KIND_DATAGRAM => Ok(Self::Datagram(SealedDatagram::from_bytes(bytes)?)),
            FRAME_KIND_CONTROL => {
                if bytes.len() > MAX_CONTROL_FRAME_BYTES {
                    return malformed("control frame over maximum length");
                }
                let mut reader = Reader {
                    bytes: &bytes[7..],
                    offset: 0,
                };
                Ok(Self::Control(RelayControl::read_body(
                    bytes[6],
                    &mut reader,
                )?))
            }
            _ => malformed("unknown relay frame kind"),
        }
    }
}

// ---------------------------------------------------------------------
// Relay-side service: consent, presence, sessions, caps, abuse
// ---------------------------------------------------------------------

/// Token bucket: `rate` units/sec, `burst` capacity. Tokens are
/// tracked in micro-units so fractional refill is never lost:
/// with whole-token integer refill, a peer retrying faster than
/// one token's refill period reset the refill clock on every
/// attempt and the bucket starved forever. A single amount
/// larger than `burst` (e.g. a 1 `MiB` datagram against a small
/// burst/global rate) may overdraft a *full* bucket, going into
/// debt that refill must repay first — sustained rate is still
/// capped, but the datagram is not permanently unforwardable.
#[derive(Clone, Copy, Debug)]
struct TokenBucket {
    rate_per_sec: u64,
    burst: u64,
    tokens_micro: i128,
    last_refill: Instant,
}

const MICRO: i128 = 1_000_000;

impl TokenBucket {
    fn new(rate_per_sec: u64, burst: u64, now: Instant) -> Self {
        Self {
            rate_per_sec,
            burst,
            tokens_micro: i128::from(burst) * MICRO,
            last_refill: now,
        }
    }

    fn burst_micro(&self) -> i128 {
        i128::from(self.burst) * MICRO
    }

    fn refill(&mut self, now: Instant) {
        let elapsed_micros = now.saturating_duration_since(self.last_refill).as_micros();
        if elapsed_micros == 0 {
            return;
        }
        // Refill in micro-units: rate/sec * elapsed micros is
        // already micro-units. Cap at the burst ceiling so a
        // long idle gap cannot overflow or bank extra credit.
        let ceiling = self.burst_micro();
        if self.tokens_micro < ceiling {
            let refill =
                i128::try_from(u128::from(self.rate_per_sec).saturating_mul(elapsed_micros))
                    .unwrap_or(i128::MAX);
            self.tokens_micro = self.tokens_micro.saturating_add(refill).min(ceiling);
        }
        self.last_refill = now;
    }

    /// Whether `amount` may be consumed after [`Self::refill`]:
    /// enough tokens, or a full bucket overdrafting one oversize
    /// amount into debt (see the type docs).
    fn can_consume(&self, amount: u64) -> bool {
        if self.burst == 0 {
            return false;
        }
        let amount_micro = i128::from(amount) * MICRO;
        amount_micro <= self.tokens_micro || self.tokens_micro >= self.burst_micro()
    }

    fn consume(&mut self, amount: u64) {
        self.tokens_micro -= i128::from(amount) * MICRO;
    }

    fn try_consume(&mut self, amount: u64, now: Instant) -> bool {
        self.refill(now);
        if !self.can_consume(amount) {
            return false;
        }
        self.consume(amount);
        true
    }

    /// Apply new rate/burst (policy change), refilling at the old
    /// rate first and preserving any debt.
    fn set_limits(&mut self, rate_per_sec: u64, burst: u64, now: Instant) {
        self.refill(now);
        self.rate_per_sec = rate_per_sec;
        self.burst = burst;
        self.tokens_micro = self.tokens_micro.min(self.burst_micro());
    }
}

/// What the transport should do after a control frame / tick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayAction {
    /// Send this frame to this peer over its relay connection.
    SendTo {
        /// Recipient endpoint id.
        peer: EndpointId,
        /// Frame to send.
        frame: RelayFrame,
    },
}

/// Why a datagram was not forwarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayDropReason {
    /// No such session, or it is still pending acceptance.
    UnknownOrPendingSession,
    /// Sender is not a party to the session.
    NotAParty,
    /// Direction bit does not match the sender's role.
    WrongDirection,
    /// Sequence replay / too old (amplification brake).
    Replay,
    /// Over the policy datagram size.
    TooLarge,
    /// Per-session or global bandwidth bucket empty.
    RateLimited,
    /// Granted session byte cap would be exceeded.
    ByteCapReached,
    /// Session expired / idle-timed-out / consent no longer live.
    Expired,
}

/// Outcome of [`RelayService::handle_datagram`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayForward {
    /// Forward these exact bytes to `to` (unchanged: the relay
    /// cannot read or alter them without breaking the AEAD).
    Forward {
        /// Recipient endpoint id.
        to: EndpointId,
        /// Datagram, byte-identical to what arrived.
        datagram: SealedDatagram,
    },
    /// Dropped, with the reason (also counted in stats).
    Drop(RelayDropReason),
}

/// Relay counters, for the volunteer's own diagnostics. Counts
/// only; no peer ids or content are recorded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayStats {
    /// Sessions that reached `Bound`.
    pub sessions_bound: u64,
    /// Binds refused (any reason).
    pub binds_rejected: u64,
    /// Invites declined by targets.
    pub invites_declined: u64,
    /// Datagrams forwarded.
    pub datagrams_forwarded: u64,
    /// Bytes forwarded (wire bytes).
    pub bytes_forwarded: u64,
    /// Datagrams dropped (any reason).
    pub datagrams_dropped: u64,
    /// Control frames dropped by the per-peer rate limit.
    pub control_rate_limited: u64,
}

#[derive(Clone, Copy, Debug)]
struct Presence {
    features: RelayFeatures,
    expires_at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionState {
    Pending,
    Active,
}

#[derive(Debug)]
struct RelaySession {
    initiator: EndpointId,
    target: EndpointId,
    state: SessionState,
    granted_bytes_per_sec: u32,
    granted_session_bytes: u64,
    bytes_forwarded: u64,
    buckets: [TokenBucket; 2], // [initiator→target, target→initiator]
    replay: [ReplayWindow; 2],
    created_at: Instant,
    expires_at: Instant,
    last_activity: Instant,
}

impl RelaySession {
    fn other_party(&self, peer: &EndpointId) -> Option<(EndpointId, usize)> {
        if *peer == self.initiator {
            Some((self.target, 0))
        } else if *peer == self.target {
            Some((self.initiator, 1))
        } else {
            None
        }
    }
}

/// Evict the `batch` oldest entries (by the extracted instant)
/// from an auxiliary abuse table. Scanning the whole table once
/// per batch is amortized-cheap, and evicting only the oldest
/// slice — instead of clearing the table — means flooding a
/// table cannot reset every tombstone/cooldown/rate limit in
/// it at once.
fn evict_oldest<K: Copy + Eq + std::hash::Hash, V>(
    table: &mut HashMap<K, V>,
    batch: usize,
    at: impl Fn(&V) -> Instant,
) {
    if table.len() <= batch {
        table.clear();
        return;
    }
    let mut entries: Vec<(Instant, K)> = table.iter().map(|(k, v)| (at(v), *k)).collect();
    entries.sort_unstable_by_key(|(instant, _)| *instant);
    for (_, key) in entries.into_iter().take(batch) {
        table.remove(&key);
    }
}

/// One bind decision's inputs, grouped so `bind` stays a
/// single cohesive check rather than a long argument list.
#[derive(Clone, Copy)]
struct BindRequest {
    initiator: EndpointId,
    session_id: RelaySessionId,
    target: EndpointId,
    requested_bytes_per_sec: u32,
    requested_session_bytes: u64,
    features: RelayFeatures,
    now: Instant,
}

/// The volunteer relay engine. Transport-agnostic: feed it
/// control frames and datagrams with the transport-authenticated
/// sender id and a monotonic `now`; send back the returned
/// actions. All caps are enforced here, relay-side.
#[derive(Debug)]
pub struct RelayService {
    consent: RelayConsent,
    metered: bool,
    presence: HashMap<EndpointId, Presence>,
    sessions: HashMap<RelaySessionId, RelaySession>,
    /// Recently closed *active* session ids and when the
    /// tombstone lapses. A bound session id must not be
    /// immediately rebindable: the peers' replay windows start
    /// fresh on a new session, so reusing the id (deterministic
    /// for `RelayPeerSession` keys, or replayed by a malicious
    /// initiator who learned it) would let captured datagrams
    /// from the closed session be forwarded into the new one,
    /// and a late `Closed` for the old session could tear down
    /// the new one at the app layer. Pending invites that never
    /// bound are not tombstoned — retrying the same bind after
    /// a decline/expiry is legitimate.
    closed_sessions: HashMap<RelaySessionId, Instant>,
    last_invite: HashMap<(EndpointId, EndpointId), Instant>,
    control_buckets: HashMap<EndpointId, TokenBucket>,
    global_bucket: TokenBucket,
    stats: RelayStats,
    last_prune: Option<Instant>,
}

impl RelayService {
    /// A service with the given consent (default: off, relays
    /// nothing). `now` seeds the global bandwidth bucket.
    #[must_use]
    pub fn new(mut consent: RelayConsent, now: Instant) -> Self {
        // Consent fields are public, so a caller can bypass
        // `RelayConsent::opt_in`'s validation. An invalid policy
        // (unbounded sessions/presence/rate, overflowing TTLs)
        // must fail closed, never volunteer unbounded resources.
        if consent.policy.validate().is_err() {
            consent.enabled = false;
        }
        let global_bucket = TokenBucket::new(
            u64::from(consent.policy.global_bytes_per_sec),
            u64::from(consent.policy.global_bytes_per_sec),
            now,
        );
        Self {
            consent,
            metered: false,
            presence: HashMap::new(),
            sessions: HashMap::new(),
            closed_sessions: HashMap::new(),
            last_invite: HashMap::new(),
            control_buckets: HashMap::new(),
            global_bucket,
            stats: RelayStats::default(),
            last_prune: None,
        }
    }

    /// Current consent.
    #[must_use]
    pub fn consent(&self) -> &RelayConsent {
        &self.consent
    }

    /// Counters so far.
    #[must_use]
    pub fn stats(&self) -> RelayStats {
        self.stats
    }

    /// Live sessions (pending + active).
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Presence registrations held.
    #[must_use]
    pub fn presence_count(&self) -> usize {
        self.presence.len()
    }

    /// Load percent for the capability advertisement.
    #[must_use]
    pub fn load_percent(&self) -> u8 {
        let cap = self.consent.policy.max_sessions.max(1);
        u8::try_from((self.sessions.len() * 100 / cap).min(100)).unwrap_or(100)
    }

    /// Apply new consent. If relaying is no longer active
    /// (revoked, expired, metered-blocked), every session is
    /// closed with [`RelayCloseReason::ConsentRevoked`] and
    /// presence is dropped — immediately, not at next expiry.
    /// Returns the close notifications to send.
    #[expect(
        clippy::too_many_lines,
        reason = "consent transition tears down sessions, presence and buckets atomically"
    )]
    pub fn set_consent(&mut self, mut consent: RelayConsent, now: Instant) -> Vec<RelayAction> {
        if consent.policy.validate().is_err() {
            consent.enabled = false;
        }
        self.consent = consent;
        self.global_bucket.set_limits(
            u64::from(self.consent.policy.global_bytes_per_sec),
            u64::from(self.consent.policy.global_bytes_per_sec),
            now,
        );
        if !self.consent.is_active(now, self.metered) {
            return self.teardown_all(RelayCloseReason::ConsentRevoked, now);
        }
        // Still active, but the audience/blocklist/policy may have
        // tightened (the app re-applies consent as contacts
        // change): a peer the volunteer no longer permits must not
        // keep relaying until session expiry, and granted caps are
        // clamped to the new policy.
        let policy = self.consent.policy;
        self.presence
            .retain(|peer, _| !self.consent.blocked.contains(peer));
        // A tightened presence TTL / table cap applies to
        // registrations already held, not only future ones:
        // clamp expiries, then evict (non-contacts first, then
        // earliest expiry) down to the new cap.
        let presence_deadline = instant_after(now, policy.presence_ttl);
        for presence in self.presence.values_mut() {
            presence.expires_at = presence.expires_at.min(presence_deadline);
        }
        if self.presence.len() > policy.max_presence {
            let mut held: Vec<(bool, Instant, EndpointId)> = self
                .presence
                .iter()
                .map(|(peer, presence)| {
                    let is_contact = match &self.consent.audience {
                        RelayAudience::ContactsOnly(contacts) => contacts.contains(peer),
                        RelayAudience::Anyone => false,
                    };
                    (is_contact, presence.expires_at, *peer)
                })
                .collect();
            // Evict non-contacts before contacts, earliest
            // expiry first within each class.
            held.sort_by_key(|(is_contact, expiry, _)| (*is_contact, *expiry));
            let excess = self.presence.len() - policy.max_presence;
            for (_, _, peer) in held.into_iter().take(excess) {
                self.presence.remove(&peer);
            }
        }
        let mut ids: Vec<RelaySessionId> = self.sessions.keys().copied().collect();
        ids.sort();
        let mut actions = Vec::new();
        for id in ids {
            let permitted = self.sessions.get(&id).is_some_and(|session| {
                self.consent
                    .permits(&session.initiator, &session.target, now, self.metered)
            });
            if !permitted {
                if let Some(session) = self.remove_session(&id, now) {
                    for peer in [session.initiator, session.target] {
                        actions.push(RelayAction::SendTo {
                            peer,
                            frame: RelayFrame::Control(RelayControl::Closed {
                                session_id: id,
                                reason: RelayCloseReason::ConsentRevoked,
                            }),
                        });
                    }
                }
            } else if let Some(session) = self.sessions.get_mut(&id) {
                session.granted_bytes_per_sec = session
                    .granted_bytes_per_sec
                    .min(policy.bytes_per_sec_per_session);
                session.granted_session_bytes =
                    session.granted_session_bytes.min(policy.max_session_bytes);
                for bucket in &mut session.buckets {
                    bucket.set_limits(
                        u64::from(session.granted_bytes_per_sec),
                        u64::from(policy.burst_bytes),
                        now,
                    );
                }
                // A tightened lifetime applies to sessions
                // already live: clamp to the same absolute
                // deadline `accept` would grant under the new
                // policy (never extend). `expire` below closes
                // any session this pushes into the past, and
                // applies a tightened idle timeout too.
                let deadline = match session.state {
                    SessionState::Pending => instant_after(session.created_at, policy.pending_ttl),
                    SessionState::Active => instant_after(
                        instant_after(session.created_at, policy.pending_ttl),
                        policy.max_session_duration,
                    ),
                };
                session.expires_at = session.expires_at.min(deadline);
            }
        }
        // A tightened session cap (global or per peer) also
        // applies now, not at expiry: keep the oldest sessions
        // that fit both caps, close the rest.
        let mut sessions_per_peer: HashMap<EndpointId, usize> = HashMap::new();
        for session in self.sessions.values() {
            *sessions_per_peer.entry(session.initiator).or_insert(0) += 1;
            *sessions_per_peer.entry(session.target).or_insert(0) += 1;
        }
        if self.sessions.len() > policy.max_sessions
            || sessions_per_peer
                .values()
                .any(|count| *count > policy.max_sessions_per_peer)
        {
            let mut ordered: Vec<(Instant, RelaySessionId)> = self
                .sessions
                .iter()
                .map(|(id, session)| (session.created_at, *id))
                .collect();
            ordered.sort_unstable();
            let mut kept = 0usize;
            let mut kept_per_peer: HashMap<EndpointId, usize> = HashMap::new();
            let mut excess_ids = Vec::new();
            for (_, id) in ordered {
                let Some(session) = self.sessions.get(&id) else {
                    continue;
                };
                let (initiator, target) = (session.initiator, session.target);
                let fits = kept < policy.max_sessions
                    && kept_per_peer.get(&initiator).copied().unwrap_or(0)
                        < policy.max_sessions_per_peer
                    && kept_per_peer.get(&target).copied().unwrap_or(0)
                        < policy.max_sessions_per_peer;
                if fits {
                    kept += 1;
                    *kept_per_peer.entry(initiator).or_insert(0) += 1;
                    *kept_per_peer.entry(target).or_insert(0) += 1;
                } else {
                    excess_ids.push(id);
                }
            }
            for id in excess_ids {
                if let Some(session) = self.remove_session(&id, now) {
                    for peer in [session.initiator, session.target] {
                        actions.push(RelayAction::SendTo {
                            peer,
                            frame: RelayFrame::Control(RelayControl::Closed {
                                session_id: id,
                                reason: RelayCloseReason::ConsentRevoked,
                            }),
                        });
                    }
                }
            }
        }
        actions.extend(self.expire(now));
        actions
    }

    /// Tell the service whether the volunteer's connection is
    /// metered. Going metered without `allow_on_metered` tears
    /// everything down, like revoking consent.
    pub fn set_metered(&mut self, metered: bool, now: Instant) -> Vec<RelayAction> {
        self.metered = metered;
        if self.consent.is_active(now, self.metered) {
            Vec::new()
        } else {
            self.teardown_all(RelayCloseReason::ConsentRevoked, now)
        }
    }

    /// Remove a session, tombstoning its id when it had bound
    /// (see `closed_sessions`). Every removal path goes through
    /// here so no close route forgets the tombstone.
    fn remove_session(
        &mut self,
        session_id: &RelaySessionId,
        now: Instant,
    ) -> Option<RelaySession> {
        let session = self.sessions.remove(session_id)?;
        if session.state == SessionState::Active {
            // Only prune when at the cap: retaining over the
            // whole tombstone table on every close made each
            // close O(table) — a teardown of thousands of
            // sessions against a full table was quadratic.
            // `expire` prunes lapsed tombstones periodically.
            if self.closed_sessions.len() >= MAX_AUX_TABLE_ENTRIES
                && !self.closed_sessions.contains_key(session_id)
            {
                self.closed_sessions.retain(|_, expiry| now < *expiry);
                if self.closed_sessions.len() >= MAX_AUX_TABLE_ENTRIES {
                    evict_oldest(&mut self.closed_sessions, 1024, |expiry| *expiry);
                }
            }
            self.closed_sessions
                .insert(*session_id, instant_after(now, Duration::from_hours(24)));
        }
        Some(session)
    }

    fn teardown_all(&mut self, reason: RelayCloseReason, now: Instant) -> Vec<RelayAction> {
        let mut actions = Vec::new();
        let mut ids: Vec<RelaySessionId> = self.sessions.keys().copied().collect();
        ids.sort();
        for id in ids {
            if let Some(session) = self.remove_session(&id, now) {
                for peer in [session.initiator, session.target] {
                    actions.push(RelayAction::SendTo {
                        peer,
                        frame: RelayFrame::Control(RelayControl::Closed {
                            session_id: id,
                            reason,
                        }),
                    });
                }
            }
        }
        self.presence.clear();
        actions
    }

    fn control_allowed(&mut self, peer: EndpointId, now: Instant) -> bool {
        // 10 control frames/sec sustained, burst 20, per peer.
        // The bucket table itself is capped: a flood of distinct
        // ids cannot grow it without bound (only the oldest
        // entries are forgotten, resetting their allowance —
        // never the whole table at once).
        if self.control_buckets.len() >= MAX_AUX_TABLE_ENTRIES
            && !self.control_buckets.contains_key(&peer)
        {
            evict_oldest(&mut self.control_buckets, 1024, |bucket| bucket.last_refill);
        }
        self.control_buckets
            .entry(peer)
            .or_insert_with(|| TokenBucket::new(10, 20, now))
            .try_consume(1, now)
    }

    fn sessions_of(&self, peer: &EndpointId) -> usize {
        self.sessions
            .values()
            .filter(|s| s.initiator == *peer || s.target == *peer)
            .count()
    }

    fn pending_to(&self, target: &EndpointId) -> usize {
        self.sessions
            .values()
            .filter(|s| s.state == SessionState::Pending && s.target == *target)
            .count()
    }

    fn pending_of(&self, initiator: &EndpointId) -> usize {
        self.sessions
            .values()
            .filter(|s| s.state == SessionState::Pending && s.initiator == *initiator)
            .count()
    }

    fn reject(
        &mut self,
        initiator: EndpointId,
        session_id: RelaySessionId,
        reason: RelayRejectReason,
    ) -> Vec<RelayAction> {
        self.stats.binds_rejected = self.stats.binds_rejected.saturating_add(1);
        vec![RelayAction::SendTo {
            peer: initiator,
            frame: RelayFrame::Control(RelayControl::Reject { session_id, reason }),
        }]
    }

    /// Handle one control frame from authenticated `peer`.
    /// Returns frames to send (possibly none, possibly to the
    /// other party). Frames that are relay→peer only (`Invite`,
    /// `Bound`, `PresenceRegistered`) arriving from a peer are
    /// ignored: a peer cannot forge relay statements.
    pub fn handle_control(
        &mut self,
        peer: EndpointId,
        control: RelayControl,
        now: Instant,
    ) -> Vec<RelayAction> {
        // Expire stale presence/sessions first (throttled to one
        // scan/sec): without this, expired entries count against
        // the presence/session caps until someone calls `tick`,
        // and a full table of dead registrations would refuse
        // every live peer. Close notifications from expiry are
        // returned even if this frame itself is rate-limited.
        let mut actions = self.expire_due(now);
        if !self.control_allowed(peer, now) {
            self.stats.control_rate_limited = self.stats.control_rate_limited.saturating_add(1);
            return actions;
        }
        actions.extend(match control {
            RelayControl::RegisterPresence { features } => {
                self.register_presence(peer, features, now)
            }
            RelayControl::UnregisterPresence => {
                self.presence.remove(&peer);
                Vec::new()
            }
            RelayControl::Bind {
                session_id,
                target,
                requested_bytes_per_sec,
                requested_session_bytes,
                features,
            } => self.bind(BindRequest {
                initiator: peer,
                session_id,
                target,
                requested_bytes_per_sec,
                requested_session_bytes,
                features,
                now,
            }),
            RelayControl::Accept { session_id } => self.accept(peer, session_id, now),
            RelayControl::Reject { session_id, .. } => self.decline(peer, session_id, now),
            RelayControl::Closed { session_id, .. } => self.close(peer, session_id, now),
            RelayControl::Keepalive { session_id } => {
                self.keepalive(peer, session_id, now);
                Vec::new()
            }
            // Relay→peer statements; never accepted from a peer.
            RelayControl::PresenceRegistered { .. }
            | RelayControl::Invite { .. }
            | RelayControl::Bound { .. } => Vec::new(),
        });
        actions
    }

    fn register_presence(
        &mut self,
        peer: EndpointId,
        features: RelayFeatures,
        now: Instant,
    ) -> Vec<RelayAction> {
        let policy = self.consent.policy;
        if !self.consent.is_active(now, self.metered)
            || self.consent.blocked.contains(&peer)
            || (!features.messaging && !features.calls)
        {
            return Vec::new();
        }
        if !self.presence.contains_key(&peer) && self.presence.len() >= policy.max_presence {
            // A flood of distinct non-contact ids must not lock
            // the volunteer's own contacts out of presence:
            // when the table is full, a contact registrant
            // evicts one non-contact registration. Non-contacts
            // still register freely while space remains (the
            // target of a contact's session need not be the
            // volunteer's contact). The scan only runs for a
            // contact against a full table, so non-contact
            // floods cannot force repeated full-table scans.
            let evictable = match &self.consent.audience {
                RelayAudience::ContactsOnly(contacts) if contacts.contains(&peer) => self
                    .presence
                    .keys()
                    .find(|held| !contacts.contains(*held))
                    .copied(),
                _ => None,
            };
            match evictable {
                Some(held) => {
                    self.presence.remove(&held);
                }
                None => return Vec::new(),
            }
        }
        self.presence.insert(
            peer,
            Presence {
                features,
                expires_at: instant_after(now, policy.presence_ttl),
            },
        );
        vec![RelayAction::SendTo {
            peer,
            frame: RelayFrame::Control(RelayControl::PresenceRegistered {
                ttl_secs: u32::try_from(policy.presence_ttl.as_secs()).unwrap_or(u32::MAX),
            }),
        }]
    }

    fn bind(&mut self, request: BindRequest) -> Vec<RelayAction> {
        let BindRequest {
            initiator,
            session_id,
            target,
            requested_session_bytes,
            features,
            now,
            ..
        } = request;
        let policy = self.consent.policy;
        if self
            .closed_sessions
            .get(&session_id)
            .is_some_and(|expiry| now >= *expiry)
        {
            self.closed_sessions.remove(&session_id);
        }
        if initiator == target
            || session_id.0 == [0u8; 16]
            || self.sessions.contains_key(&session_id)
            || self.closed_sessions.contains_key(&session_id)
            // A granted cap below one minimal datagram could
            // never forward anything; the session would only
            // occupy a slot until idle expiry.
            || (requested_session_bytes != 0
                && requested_session_bytes < MIN_RELAY_SESSION_BYTES)
        {
            return self.reject(initiator, session_id, RelayRejectReason::InvalidSession);
        }
        if !self.consent.is_active(now, self.metered) {
            return self.reject(initiator, session_id, RelayRejectReason::ConsentOff);
        }
        if !self.consent.permits(&initiator, &target, now, self.metered) {
            return self.reject(initiator, session_id, RelayRejectReason::NotPermitted);
        }
        if self.sessions.len() >= policy.max_sessions
            || self.sessions_of(&initiator) >= policy.max_sessions_per_peer
            || self.sessions_of(&target) >= policy.max_sessions_per_peer
            || self.pending_of(&initiator) >= policy.max_pending_invites_per_peer
            // The same bound on the receiving side: without it,
            // many initiators (or one per cooldown pair) can fill
            // a target's whole per-peer session budget with
            // unanswered invites, blocking legitimate binds and
            // spamming invite notifications.
            || self.pending_to(&target) >= policy.max_pending_invites_per_peer
        {
            return self.reject(initiator, session_id, RelayRejectReason::AtCapacity);
        }
        if let Some(last) = self.last_invite.get(&(initiator, target))
            && now.saturating_duration_since(*last) < policy.invite_cooldown
        {
            return self.reject(initiator, session_id, RelayRejectReason::Cooldown);
        }
        // Record the invite attempt before the presence check:
        // the cooldown is documented "accepted or not", and
        // without this a prober could enumerate which targets
        // hold presence here (TargetOffline oracle) and flood
        // offline-target binds at the full control rate, never
        // cooling down. A target that comes online inside the
        // cooldown is reachable on the next retry after it.
        self.record_invite_attempt(initiator, target, &policy, now);
        // Presence only counts while unexpired and still offering
        // at least one relayed feature (registration rejects
        // featureless presence; re-checking here keeps bind honest
        // if a registration path ever changes).
        // The target must have registered for exactly what
        // this bind will carry: a call-media bind to a peer
        // that only registered messaging presence is refused
        // here, never invited as a messaging session.
        let target_present = self.presence.get(&target).is_some_and(|presence| {
            now < presence.expires_at
                && (!features.messaging || presence.features.messaging)
                && (!features.calls || presence.features.calls)
        });
        if !target_present {
            self.presence.remove(&target);
            return self.reject(initiator, session_id, RelayRejectReason::TargetOffline);
        }
        self.create_pending_invite(&request, policy)
    }

    // Clamp caps, store the pending session and invite the
    // target (tail of `bind`, after every rejection check).
    fn create_pending_invite(
        &mut self,
        request: &BindRequest,
        policy: RelayPolicy,
    ) -> Vec<RelayAction> {
        // Clamp requested caps to policy; 0 means "policy default".
        let granted_bytes_per_sec = if request.requested_bytes_per_sec == 0 {
            policy.bytes_per_sec_per_session
        } else {
            request
                .requested_bytes_per_sec
                .min(policy.bytes_per_sec_per_session)
        };
        let granted_session_bytes = if request.requested_session_bytes == 0 {
            policy.max_session_bytes
        } else {
            request
                .requested_session_bytes
                .min(policy.max_session_bytes)
        };
        let bucket = TokenBucket::new(
            u64::from(granted_bytes_per_sec),
            u64::from(policy.burst_bytes),
            request.now,
        );
        self.sessions.insert(
            request.session_id,
            RelaySession {
                initiator: request.initiator,
                target: request.target,
                state: SessionState::Pending,
                granted_bytes_per_sec,
                granted_session_bytes,
                bytes_forwarded: 0,
                buckets: [bucket, bucket],
                replay: [ReplayWindow::default(), ReplayWindow::default()],
                created_at: request.now,
                expires_at: instant_after(request.now, policy.pending_ttl),
                last_activity: request.now,
            },
        );
        vec![RelayAction::SendTo {
            peer: request.target,
            frame: RelayFrame::Control(RelayControl::Invite {
                session_id: request.session_id,
                initiator: request.initiator,
                granted_bytes_per_sec,
                granted_session_bytes,
                features: request.features,
            }),
        }]
    }

    // Record an invite attempt for cooldown, bounding
    // the table (see `bind`).
    fn record_invite_attempt(
        &mut self,
        initiator: EndpointId,
        target: EndpointId,
        policy: &RelayPolicy,
        now: Instant,
    ) {
        if self.last_invite.len() >= MAX_AUX_TABLE_ENTRIES
            && !self.last_invite.contains_key(&(initiator, target))
        {
            self.last_invite
                .retain(|_, at| now.saturating_duration_since(*at) < policy.invite_cooldown);
            if self.last_invite.len() >= MAX_AUX_TABLE_ENTRIES {
                evict_oldest(&mut self.last_invite, 1024, |at| *at);
            }
        }
        self.last_invite.insert((initiator, target), now);
    }
    fn accept(
        &mut self,
        peer: EndpointId,
        session_id: RelaySessionId,
        now: Instant,
    ) -> Vec<RelayAction> {
        let policy = self.consent.policy;
        let Some(session) = self.sessions.get_mut(&session_id) else {
            return Vec::new();
        };
        // Only the invited target can accept, only while pending
        // and unexpired, only while consent is still live.
        if session.state != SessionState::Pending
            || session.target != peer
            || now >= session.expires_at
            || !self
                .consent
                .permits(&session.initiator, &session.target, now, self.metered)
        {
            return Vec::new();
        }
        session.state = SessionState::Active;
        // Absolute lifetime cap from creation (pending invite time
        // plus the active duration), so a late accept cannot stretch
        // a session past what the volunteer's policy granted.
        session.expires_at = instant_after(now, policy.max_session_duration).min(instant_after(
            instant_after(session.created_at, policy.pending_ttl),
            policy.max_session_duration,
        ));
        session.last_activity = now;
        let bound = RelayControl::Bound {
            session_id,
            granted_bytes_per_sec: session.granted_bytes_per_sec,
            granted_session_bytes: session.granted_session_bytes,
            // Remaining lifetime, not the full policy duration:
            // a policy change since bind can make them differ.
            ttl_secs: u32::try_from(session.expires_at.saturating_duration_since(now).as_secs())
                .unwrap_or(u32::MAX),
        };
        let (initiator, target) = (session.initiator, session.target);
        self.stats.sessions_bound = self.stats.sessions_bound.saturating_add(1);
        vec![
            RelayAction::SendTo {
                peer: initiator,
                frame: RelayFrame::Control(bound),
            },
            RelayAction::SendTo {
                peer: target,
                frame: RelayFrame::Control(bound),
            },
        ]
    }

    fn decline(
        &mut self,
        peer: EndpointId,
        session_id: RelaySessionId,
        now: Instant,
    ) -> Vec<RelayAction> {
        let Some(session) = self.sessions.get(&session_id) else {
            return Vec::new();
        };
        if session.state != SessionState::Pending || session.target != peer {
            return Vec::new();
        }
        let initiator = session.initiator;
        self.remove_session(&session_id, now);
        self.stats.invites_declined = self.stats.invites_declined.saturating_add(1);
        self.reject(initiator, session_id, RelayRejectReason::Declined)
    }

    fn close(
        &mut self,
        peer: EndpointId,
        session_id: RelaySessionId,
        now: Instant,
    ) -> Vec<RelayAction> {
        let Some(session) = self.sessions.get(&session_id) else {
            return Vec::new();
        };
        let Some((other, _)) = session.other_party(&peer) else {
            return Vec::new();
        };
        self.remove_session(&session_id, now);
        vec![RelayAction::SendTo {
            peer: other,
            frame: RelayFrame::Control(RelayControl::Closed {
                session_id,
                reason: RelayCloseReason::PeerClosed,
            }),
        }]
    }

    fn keepalive(&mut self, peer: EndpointId, session_id: RelaySessionId, now: Instant) {
        let policy = self.consent.policy;
        if !self.consent.is_active(now, self.metered) || self.consent.blocked.contains(&peer) {
            return;
        }
        if session_id.0 == [0u8; 16] {
            if let Some(presence) = self.presence.get_mut(&peer)
                && now < presence.expires_at
            {
                presence.expires_at = instant_after(now, policy.presence_ttl);
            }
            return;
        }
        if let Some(session) = self.sessions.get_mut(&session_id)
            && session.other_party(&peer).is_some()
            && session.state == SessionState::Active
            && now < session.expires_at
            && self
                .consent
                .permits(&session.initiator, &session.target, now, self.metered)
        {
            session.last_activity = now;
        }
    }

    /// All forwarding checks for one datagram header, without
    /// consuming rate tokens, replay state, or byte budget.
    /// Shared by [`Self::handle_datagram`] and the router's
    /// pre-decode check, so a flood of unknown-session /
    /// not-a-party / replay / rate-limited datagrams is dropped
    /// from the header alone — before the router copies up to
    /// 1 `MiB` of ciphertext out of the wire frame. (Bucket
    /// refill timestamps advance; that is not consumption.
    /// Expired / no-longer-permitted sessions are removed, as
    /// in `handle_datagram`.) On success returns the recipient,
    /// direction index, and the replay window with `seq`
    /// marked, for the caller to commit only on forward.
    fn check_datagram(
        &mut self,
        peer: EndpointId,
        session_id: RelaySessionId,
        seq: u64,
        from_responder: bool,
        wire_len: usize,
        now: Instant,
    ) -> Result<(EndpointId, usize, ReplayWindow), RelayDropReason> {
        if wire_len < MIN_RELAY_DATAGRAM_BYTES || wire_len > self.consent.policy.max_datagram_bytes
        {
            return Err(RelayDropReason::TooLarge);
        }
        if !self.consent.is_active(now, self.metered) {
            return Err(RelayDropReason::Expired);
        }
        let Some(session) = self.sessions.get_mut(&session_id) else {
            return Err(RelayDropReason::UnknownOrPendingSession);
        };
        if session.state != SessionState::Active {
            return Err(RelayDropReason::UnknownOrPendingSession);
        }
        let Some((to, direction)) = session.other_party(&peer) else {
            return Err(RelayDropReason::NotAParty);
        };
        if from_responder != (direction == 1) {
            return Err(RelayDropReason::WrongDirection);
        }
        let (initiator, target) = (session.initiator, session.target);
        let permitted = self.consent.permits(&initiator, &target, now, self.metered);
        let expired = now >= session.expires_at
            || now.saturating_duration_since(session.last_activity)
                > self.consent.policy.idle_timeout;
        if !permitted || expired {
            // Audience/blocklist no longer permits this pair
            // (set_consent normally tears it down with closes;
            // this is the backstop so no datagram forwards), or
            // the session lifetime/idle timeout has passed.
            self.remove_session(&session_id, now);
            return Err(RelayDropReason::Expired);
        }
        let Some(session) = self.sessions.get_mut(&session_id) else {
            return Err(RelayDropReason::UnknownOrPendingSession);
        };
        // Replay peek: a rate-limited datagram must not consume
        // its seq either — the sender may retry it legitimately.
        let mut probe = session.replay[direction];
        if !probe.check_and_mark(seq) {
            return Err(RelayDropReason::Replay);
        }
        let wire_bytes = u64::try_from(wire_len).unwrap_or(u64::MAX);
        if session.bytes_forwarded.saturating_add(wire_bytes) > session.granted_session_bytes {
            return Err(RelayDropReason::ByteCapReached);
        }
        // Atomic across both buckets: consuming the per-session
        // bucket and then failing the global bucket would burn
        // the session's allowance (or push it into debt) for a
        // datagram that never forwarded.
        session.buckets[direction].refill(now);
        self.global_bucket.refill(now);
        if !session.buckets[direction].can_consume(wire_bytes)
            || !self.global_bucket.can_consume(wire_bytes)
        {
            return Err(RelayDropReason::RateLimited);
        }
        Ok((to, direction, probe))
    }

    /// Router pre-decode check: `Some(reason)` when a datagram
    /// with this header would be dropped (counted in stats),
    /// `None` when it may proceed to decode + forward. See
    /// [`Self::check_datagram`].
    pub(crate) fn precheck_datagram(
        &mut self,
        peer: EndpointId,
        session_id: RelaySessionId,
        seq: u64,
        from_responder: bool,
        wire_len: usize,
        now: Instant,
    ) -> Option<RelayDropReason> {
        match self.check_datagram(peer, session_id, seq, from_responder, wire_len, now) {
            Ok(_) => None,
            Err(reason) => {
                self.stats.datagrams_dropped = self.stats.datagrams_dropped.saturating_add(1);
                Some(reason)
            }
        }
    }

    /// Forward one sealed datagram from authenticated `peer`,
    /// enforcing session state, party/direction, replay window,
    /// size, per-session + global rate, total byte cap, expiry
    /// and idle timeout. The datagram is forwarded byte-identical
    /// or dropped; the relay never modifies it.
    pub fn handle_datagram(
        &mut self,
        peer: EndpointId,
        datagram: SealedDatagram,
        now: Instant,
    ) -> RelayForward {
        let wire_len = DATAGRAM_HEADER_BYTES + datagram.ciphertext.len();
        let (to, direction, probe) = match self.check_datagram(
            peer,
            datagram.session_id,
            datagram.seq,
            datagram.from_responder,
            wire_len,
            now,
        ) {
            Ok(checked) => checked,
            Err(reason) => {
                self.stats.datagrams_dropped = self.stats.datagrams_dropped.saturating_add(1);
                return RelayForward::Drop(reason);
            }
        };
        let wire_bytes = u64::try_from(wire_len).unwrap_or(u64::MAX);
        let Some(session) = self.sessions.get_mut(&datagram.session_id) else {
            // Unreachable without interleaving mutation, but
            // never panic on a session table surprise.
            self.stats.datagrams_dropped = self.stats.datagrams_dropped.saturating_add(1);
            return RelayForward::Drop(RelayDropReason::UnknownOrPendingSession);
        };
        session.buckets[direction].consume(wire_bytes);
        self.global_bucket.consume(wire_bytes);
        session.replay[direction] = probe;
        session.bytes_forwarded = session.bytes_forwarded.saturating_add(wire_bytes);
        session.last_activity = now;
        self.stats.datagrams_forwarded = self.stats.datagrams_forwarded.saturating_add(1);
        self.stats.bytes_forwarded = self.stats.bytes_forwarded.saturating_add(wire_bytes);
        RelayForward::Forward { to, datagram }
    }

    /// Expire presence, pending invites, and active sessions
    /// (lifetime or idle). Returns close notifications to send.
    /// Call periodically (e.g. every few seconds) and before
    /// advertising load. (`handle_control` also expires lazily,
    /// throttled, so caps cannot wedge if tick is never called;
    /// tick is still what sends idle/lifetime closes promptly
    /// when no control traffic arrives.)
    pub fn tick(&mut self, now: Instant) -> Vec<RelayAction> {
        self.last_prune = Some(now);
        let cooldown = self.consent.policy.invite_cooldown;
        self.last_invite
            .retain(|_, at| now.saturating_duration_since(*at) < cooldown);
        self.control_buckets.retain(|_, bucket| {
            now.saturating_duration_since(bucket.last_refill) < Duration::from_hours(1)
        });
        self.expire(now)
    }

    fn expire_due(&mut self, now: Instant) -> Vec<RelayAction> {
        if let Some(last) = self.last_prune
            && now.saturating_duration_since(last) < Duration::from_secs(1)
        {
            return Vec::new();
        }
        self.last_prune = Some(now);
        self.expire(now)
    }

    fn expire(&mut self, now: Instant) -> Vec<RelayAction> {
        self.closed_sessions.retain(|_, expiry| now < *expiry);
        self.presence
            .retain(|_, presence| now < presence.expires_at);
        if !self.consent.is_active(now, self.metered) {
            return self.teardown_all(RelayCloseReason::ConsentRevoked, now);
        }
        let idle_timeout = self.consent.policy.idle_timeout;
        let mut expired: Vec<(RelaySessionId, RelayCloseReason)> = self
            .sessions
            .iter()
            .filter_map(|(id, session)| {
                if now >= session.expires_at {
                    let reason = if session.state == SessionState::Pending {
                        RelayCloseReason::InviteExpired
                    } else {
                        RelayCloseReason::Expired
                    };
                    Some((*id, reason))
                } else if session.state == SessionState::Active
                    && now.saturating_duration_since(session.last_activity) > idle_timeout
                {
                    Some((*id, RelayCloseReason::Expired))
                } else {
                    None
                }
            })
            .collect();
        expired.sort_by_key(|(id, _)| *id);
        let mut actions = Vec::new();
        for (id, reason) in expired {
            if let Some(session) = self.remove_session(&id, now) {
                // Pending expiry notifies the initiator (the
                // target never agreed to anything); active expiry
                // notifies both.
                let peers: &[EndpointId] = if session.state == SessionState::Pending {
                    &[session.initiator]
                } else {
                    &[session.initiator, session.target]
                };
                for peer in peers {
                    actions.push(RelayAction::SendTo {
                        peer: *peer,
                        frame: RelayFrame::Control(RelayControl::Closed {
                            session_id: id,
                            reason,
                        }),
                    });
                }
            }
        }
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    fn peer() -> EndpointId {
        SecretKey::generate().public()
    }

    fn capability(relay: EndpointId) -> RelayCapability {
        RelayCapability::new(
            relay,
            RelayFeatures::all(),
            256 * 1024,
            128 * 1024 * 1024,
            25,
            2_000_000_000,
        )
        .unwrap()
    }

    fn anyone_service(now: Instant) -> RelayService {
        RelayService::new(
            RelayConsent::opt_in(RelayPolicy::default(), RelayAudience::Anyone).unwrap(),
            now,
        )
    }

    /// Register `target`, bind `initiator`→`target`, accept.
    /// Returns the session id.
    fn bound_session(
        service: &mut RelayService,
        initiator: EndpointId,
        target: EndpointId,
        session_id: RelaySessionId,
        now: Instant,
    ) -> RelaySessionId {
        let actions = service.handle_control(
            target,
            RelayControl::RegisterPresence {
                features: RelayFeatures::all(),
            },
            now,
        );
        assert_eq!(actions.len(), 1, "presence ack expected: {actions:?}");
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id,
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now,
        );
        assert!(
            matches!(
                &actions[..],
                [RelayAction::SendTo {
                    peer,
                    frame: RelayFrame::Control(RelayControl::Invite { .. })
                }] if *peer == target
            ),
            "invite to target expected: {actions:?}"
        );
        let actions = service.handle_control(target, RelayControl::Accept { session_id }, now);
        assert_eq!(actions.len(), 2, "Bound to both parties: {actions:?}");
        session_id
    }

    fn peer_sessions(
        initiator: EndpointId,
        target: EndpointId,
        now: Instant,
    ) -> (RelayPeerSession, RelayPeerSession, RelaySessionId) {
        let keys = RelaySessionKeys::derive(&[7u8; 32], &initiator, &target);
        let session_id = keys.session_id();
        let ttl = Duration::from_mins(30);
        (
            RelayPeerSession::new(
                keys.clone(),
                RelayRole::Initiator,
                128 * 1024 * 1024,
                ttl,
                now,
            ),
            RelayPeerSession::new(keys, RelayRole::Responder, 128 * 1024 * 1024, ttl, now),
            session_id,
        )
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one cohesive bind wire and feature-gate scenario"
    )]
    fn call_media_bind_wire_and_presence_feature_gate() {
        let initiator = peer();
        let target = peer();
        let session_id = RelaySessionId([9u8; 16]);
        // Messaging bind encodes byte-identically to the
        // original wire form (no trailing feature byte), so
        // older volunteers still accept it.
        let messaging = RelayFrame::Control(RelayControl::Bind {
            session_id,
            target,
            requested_bytes_per_sec: 0,
            requested_session_bytes: 0,
            features: RelayFeatures {
                messaging: true,
                calls: false,
            },
        });
        assert_eq!(messaging.to_bytes().len(), 7 + 16 + 32 + 4 + 8);
        assert_eq!(
            RelayFrame::from_bytes(&messaging.to_bytes()).unwrap(),
            messaging
        );
        // Call-media bind appends the feature byte and
        // round-trips with calls set.
        let call = RelayFrame::Control(RelayControl::Bind {
            session_id,
            target,
            requested_bytes_per_sec: 0,
            requested_session_bytes: 0,
            features: RelayFeatures {
                messaging: false,
                calls: true,
            },
        });
        assert_eq!(call.to_bytes().len(), 7 + 16 + 32 + 4 + 8 + 1);
        assert_eq!(RelayFrame::from_bytes(&call.to_bytes()).unwrap(), call);

        // A call bind to messaging-only presence is refused;
        // after the target registers call presence it invites
        // with the call feature carried through.
        let now = Instant::now();
        let mut service = anyone_service(now);
        service.handle_control(
            target,
            RelayControl::RegisterPresence {
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now,
        );
        let bind = |session_id| RelayControl::Bind {
            session_id,
            target,
            requested_bytes_per_sec: 0,
            requested_session_bytes: 0,
            features: RelayFeatures {
                messaging: false,
                calls: true,
            },
        };
        let actions = service.handle_control(initiator, bind(session_id), now);
        assert!(
            matches!(
                &actions[..],
                [RelayAction::SendTo {
                    frame: RelayFrame::Control(RelayControl::Reject {
                        reason: RelayRejectReason::TargetOffline,
                        ..
                    }),
                    ..
                }]
            ),
            "call bind to messaging-only presence refused: {actions:?}"
        );
        service.handle_control(
            target,
            RelayControl::RegisterPresence {
                features: RelayFeatures::all(),
            },
            now,
        );
        // Invite cooldown from the refused attempt: step past it.
        let later = now + Duration::from_secs(3);
        let actions = service.handle_control(initiator, bind(RelaySessionId([10u8; 16])), later);
        assert!(
            matches!(
                &actions[..],
                [RelayAction::SendTo {
                    peer,
                    frame: RelayFrame::Control(RelayControl::Invite { features, .. })
                }] if *peer == target && features.calls
            ),
            "call invite carries the feature: {actions:?}"
        );

        // derive_for_session: both ends seal/open, and a
        // different session id derives different keys.
        let keys_a =
            RelaySessionKeys::derive_for_session(&[7u8; 32], &initiator, &target, session_id);
        let keys_b =
            RelaySessionKeys::derive_for_session(&[7u8; 32], &initiator, &target, session_id);
        let mut alice = RelayPeerSession::new(
            keys_a,
            RelayRole::Initiator,
            1 << 20,
            Duration::from_mins(5),
            now,
        );
        let mut bob = RelayPeerSession::new(
            keys_b,
            RelayRole::Responder,
            1 << 20,
            Duration::from_mins(5),
            now,
        );
        let datagram = alice.seal(RelayPayloadKind::Data, b"opus", now).unwrap();
        assert_eq!(bob.open(&datagram, now).unwrap().1, b"opus");
        let other_keys = RelaySessionKeys::derive_for_session(
            &[7u8; 32],
            &initiator,
            &target,
            RelaySessionId([11u8; 16]),
        );
        let mut other = RelayPeerSession::new(
            other_keys,
            RelayRole::Responder,
            1 << 20,
            Duration::from_mins(5),
            now,
        );
        assert!(other.open(&datagram, now).is_err());
    }

    #[test]
    fn relay_capability_user_data_round_trip_and_binding() {
        let relay = peer();
        let cap = capability(relay);
        let segment = cap.to_user_data_segment();
        assert!(segment.starts_with(RELAY_USER_DATA_PREFIX));
        assert_eq!(segment.len(), 9 + 28, "compact segment: {segment}");
        assert_eq!(
            RelayCapability::from_user_data_segment(&segment, relay),
            Some(cap)
        );
        // Bound to the record key: decoded under another id it
        // names that id, never the original volunteer.
        let other = peer();
        assert_eq!(
            RelayCapability::from_user_data_segment(&segment, other)
                .unwrap()
                .relay,
            other
        );
        // Malformed segments never half-parse.
        for bad in [
            "",
            "yzrelay1-",
            "yzrelay1-!!!",
            "yzpush1-AAAA",
            "yzrelay2-AAAA",
        ] {
            assert_eq!(
                RelayCapability::from_user_data_segment(bad, relay),
                None,
                "{bad}"
            );
        }
        // Combined with a push segment and split back losslessly.
        let push = "eXpwdXNoMTt1cD1odHRwczovL2V4YW1wbGU";
        let combined = combine_user_data(Some(push), Some(&cap)).unwrap();
        assert!(combined.len() <= MAX_DHT_USER_DATA_BYTES);
        assert_eq!(
            split_user_data(&combined),
            (Some(push.to_string()), Some(segment.clone()))
        );
        assert_eq!(capability_from_user_data(&combined, relay), Some(cap));
        // Legacy push-only and relay-only values split correctly.
        assert_eq!(split_user_data(push), (Some(push.to_string()), None));
        assert_eq!(split_user_data(&segment), (None, Some(segment)));
        assert_eq!(combine_user_data(None, None), None);
        // Over-limit combination is refused, not truncated.
        let long_push = "A".repeat(230);
        assert_eq!(combine_user_data(Some(&long_push), Some(&cap)), None);
        // Freshness.
        assert!(cap.is_fresh(1_999_999_999));
        assert!(!cap.is_fresh(2_000_000_000));
    }

    #[test]
    fn fingerprint_user_data_round_trip_and_backward_compat() {
        let relay = peer();
        let cap = capability(relay);
        let fingerprint = "ab".repeat(32);
        let segment = fingerprint_user_data_segment(&fingerprint).unwrap();
        assert!(segment.starts_with(FINGERPRINT_USER_DATA_PREFIX));
        assert_eq!(segment.len(), 6 + 43);
        // Uppercase hex encodes to the same segment; decoding
        // yields lowercase hex.
        assert_eq!(
            fingerprint_user_data_segment(&fingerprint.to_ascii_uppercase()),
            Some(segment.clone())
        );
        assert_eq!(
            fingerprint_from_user_data(&segment).as_deref(),
            Some(fingerprint.as_str())
        );
        // Malformed fingerprints never encode or decode.
        for bad in ["", "ab", &"zz".repeat(32), &"a".repeat(63)] {
            assert_eq!(fingerprint_user_data_segment(bad), None, "{bad}");
        }
        for bad in ["yzfp1-", "yzfp1-!!!", "yzfp1-AAAA"] {
            assert_eq!(fingerprint_from_user_data(bad), None, "{bad}");
        }
        // Combined push + relay + fingerprint: fingerprint rides
        // last, split still yields push/relay, fingerprint reads
        // back. An old build's split (push = first non-relay
        // segment) likewise keeps the push segment.
        let push = "eXpwdXNoMTt1cD1odHRwczovL2V4YW1wbGU";
        let combined =
            combine_user_data_with_fingerprint(Some(push), Some(&cap), Some(&fingerprint)).unwrap();
        assert!(combined.len() <= MAX_DHT_USER_DATA_BYTES);
        assert!(combined.ends_with(&segment));
        assert_eq!(
            split_user_data(&combined),
            (Some(push.to_string()), Some(cap.to_user_data_segment()))
        );
        assert_eq!(
            fingerprint_from_user_data(&combined).as_deref(),
            Some(fingerprint.as_str())
        );
        // Fingerprint alone, and fingerprint without push: split
        // must not mistake it for the push segment.
        assert_eq!(
            combine_user_data_with_fingerprint(None, None, Some(&fingerprint)),
            Some(segment.clone())
        );
        assert_eq!(split_user_data(&segment), (None, None));
        let relay_and_fp =
            combine_user_data_with_fingerprint(None, Some(&cap), Some(&fingerprint)).unwrap();
        assert_eq!(
            split_user_data(&relay_and_fp),
            (None, Some(cap.to_user_data_segment()))
        );
        // Old records without a fingerprint segment parse None.
        assert_eq!(fingerprint_from_user_data(push), None);
        assert_eq!(
            fingerprint_from_user_data(&combine_user_data(Some(push), Some(&cap)).unwrap()),
            None
        );
        // Overflow refuses the combination (caller falls back to
        // push+relay without the fingerprint); a malformed
        // fingerprint refuses too, and a push segment wearing
        // the fingerprint prefix cannot be combined at all.
        let long_push = "A".repeat(200);
        assert_eq!(
            combine_user_data_with_fingerprint(Some(&long_push), None, Some(&fingerprint)),
            None
        );
        assert_eq!(
            combine_user_data_with_fingerprint(Some(push), None, Some("nope")),
            None
        );
        assert_eq!(
            combine_user_data(Some("yzfp1-notpush"), None),
            None,
            "a push segment with the fingerprint prefix would not split back"
        );
    }

    #[test]
    fn relay_capability_and_policy_validation_ceilings() {
        let relay = peer();
        assert!(RelayCapability::new(relay, RelayFeatures::all(), 0, 1024, 0, 100).is_err());
        assert!(
            RelayCapability::new(
                relay,
                RelayFeatures::all(),
                MAX_POLICY_BYTES_PER_SEC + 1,
                1024,
                0,
                100
            )
            .is_err()
        );
        assert!(RelayCapability::new(relay, RelayFeatures::default(), 1024, 1024, 0, 100).is_err());
        assert!(RelayCapability::new(relay, RelayFeatures::all(), 1024, 1024, 101, 100).is_err());
        assert!(
            RelayCapability::new(
                relay,
                RelayFeatures::all(),
                1024,
                1024,
                0,
                u64::from(u32::MAX) + 1
            )
            .is_err(),
            "valid_until over the u32 wire field must not saturate silently"
        );
        assert_eq!(
            combine_user_data(Some("yzrelay1-notpush"), Some(&capability(relay))),
            None,
            "a push segment with the relay prefix would not split back"
        );
        let mut policy = RelayPolicy::default();
        assert!(policy.validate().is_ok());
        policy.max_sessions = MAX_POLICY_SESSIONS + 1;
        assert!(policy.validate().is_err());
        policy = RelayPolicy::default();
        policy.presence_ttl = Duration::MAX;
        assert!(policy.validate().is_err(), "presence TTL must be bounded");
        policy = RelayPolicy::default();
        policy.pending_ttl = Duration::from_millis(500);
        assert!(
            policy.validate().is_err(),
            "sub-second pending TTL cannot be reported"
        );
        policy = RelayPolicy::default();
        policy.invite_cooldown = Duration::MAX;
        assert!(
            policy.validate().is_err(),
            "invite cooldown must be bounded"
        );
        policy = RelayPolicy::default();
        policy.bytes_per_sec_per_session = 0;
        assert!(RelayConsent::opt_in(policy, RelayAudience::Anyone).is_err());
        // Default consent is off and admits nobody.
        let consent = RelayConsent::default();
        assert!(!consent.enabled);
        assert!(!consent.permits(&peer(), &peer(), Instant::now(), false));
    }

    #[test]
    fn relay_candidate_ranking_filters_and_orders() {
        let now = 1_000_000;
        let me = peer();
        let mk = |load: u8, rate: u32, trusted: bool, fresh: bool| {
            let relay = peer();
            RelayCandidate {
                capability: RelayCapability::new(
                    relay,
                    RelayFeatures::all(),
                    rate,
                    64 * 1024 * 1024,
                    load,
                    if fresh { now + 3600 } else { now - 1 },
                )
                .unwrap(),
                addr: EndpointAddr::new(relay),
                trusted_contact: trusted,
                rtt_ms: None,
            }
        };
        let stale = mk(0, 1024 * 1024, true, false);
        let full = mk(100, 1024 * 1024, true, true);
        let slow = mk(0, 1024, true, true);
        let stranger_fast = mk(10, 1024 * 1024, false, true);
        let contact_busy = mk(80, 256 * 1024, true, true);
        let contact_idle = mk(5, 256 * 1024, true, true);
        let ranked = rank_relay_candidates(
            [
                stale,
                full,
                slow,
                stranger_fast.clone(),
                contact_busy.clone(),
                contact_idle.clone(),
                contact_idle.clone(),
            ],
            now,
            RelayFeatures {
                messaging: true,
                calls: false,
            },
            64 * 1024,
            Some(me),
            10,
        );
        let ids: Vec<EndpointId> = ranked.iter().map(|c| c.capability.relay).collect();
        assert_eq!(
            ids,
            vec![
                contact_idle.capability.relay,
                contact_busy.capability.relay,
                stranger_fast.capability.relay,
            ],
            "trusted first (idle before busy), then strangers; stale/full/slow dropped"
        );
    }

    #[test]
    fn relay_fallback_ordering_direct_holepunch_relay() {
        let relay_a = peer();
        let relay_b = peer();
        let input = RoutePlanInput {
            has_direct_addr: true,
            has_reflexive_addr: true,
            nat: NatKind::SymmetricOrCgnat,
            relay_use_consented: true,
            relay_candidates: vec![relay_a, relay_b],
            total_budget: Duration::from_secs(60),
        };
        let mut planner = FallbackPlanner::new(&input);
        let kinds: Vec<RouteKind> = planner.attempts().iter().map(|a| a.kind).collect();
        assert_eq!(
            kinds,
            vec![
                RouteKind::Direct,
                RouteKind::HolePunch,
                RouteKind::Relay,
                RouteKind::Relay
            ]
        );
        // Symmetric NAT shortens hole-punch; order is unchanged.
        assert_eq!(planner.attempts()[1].timeout, Duration::from_secs(2));
        assert_eq!(planner.current().unwrap().kind, RouteKind::Direct);
        assert_eq!(planner.record_failure().unwrap().kind, RouteKind::HolePunch);
        let relay_attempt = planner.record_failure().unwrap();
        assert_eq!(relay_attempt.kind, RouteKind::Relay);
        assert_eq!(relay_attempt.relay, Some(relay_a));
        assert_eq!(planner.record_success(), Some(RouteKind::Relay));
        assert_eq!(planner.succeeded(), Some(RouteKind::Relay));
        assert!(planner.current().is_none());

        // No relay consent: relay is never attempted, even with
        // candidates and both earlier routes failing.
        let mut planner = FallbackPlanner::new(&RoutePlanInput {
            relay_use_consented: false,
            ..input.clone()
        });
        assert!(
            planner
                .attempts()
                .iter()
                .all(|a| a.kind != RouteKind::Relay)
        );
        planner.record_failure();
        planner.record_failure();
        assert!(planner.is_exhausted());

        // No addresses and no candidates: honest empty plan.
        let planner = FallbackPlanner::new(&RoutePlanInput {
            has_direct_addr: false,
            has_reflexive_addr: false,
            relay_candidates: Vec::new(),
            ..input
        });
        assert_eq!(planner.attempts(), [] as [_; 0]);
        assert!(planner.is_exhausted());
    }

    #[test]
    fn relay_sealed_datagram_relay_cannot_read_or_forge() {
        let now = Instant::now();
        let (initiator, target) = (peer(), peer());
        let (mut alice, mut bob, session_id) = peer_sessions(initiator, target, now);
        let mut service = anyone_service(now);
        bound_session(&mut service, initiator, target, session_id, now);

        let secret_text = b"meet at the usual place, bring the ledger";
        let datagram = alice
            .seal(RelayPayloadKind::Data, secret_text, now)
            .unwrap();
        // Ciphertext does not contain the plaintext, and the wire
        // form round-trips through the frame codec.
        assert!(
            !datagram
                .ciphertext
                .windows(secret_text.len())
                .any(|w| w == secret_text)
        );
        let wire = RelayFrame::Datagram(datagram.clone()).to_bytes();
        assert_eq!(
            RelayFrame::from_bytes(&wire).unwrap(),
            RelayFrame::Datagram(datagram.clone())
        );
        // Relay forwards byte-identical; bob opens it.
        let forwarded = service.handle_datagram(initiator, datagram.clone(), now);
        let RelayForward::Forward { to, datagram: fwd } = forwarded else {
            panic!("expected forward, got {forwarded:?}");
        };
        assert_eq!(to, target);
        assert_eq!(fwd, datagram);
        let (kind, payload) = bob.open(&fwd, now).unwrap();
        assert_eq!(kind, RelayPayloadKind::Data);
        assert_eq!(payload, secret_text);
        // Replay: relay drops it, and bob would too.
        assert_eq!(
            service.handle_datagram(initiator, datagram.clone(), now),
            RelayForward::Drop(RelayDropReason::Replay)
        );
        assert!(bob.open(&datagram, now).is_err());
        // Tamper: flipping a ciphertext or header byte fails AEAD.
        let mut forged = alice.seal(RelayPayloadKind::Data, b"second", now).unwrap();
        forged.ciphertext[20] ^= 1;
        assert!(bob.open(&forged, now).is_err());
        let mut forged = alice.seal(RelayPayloadKind::Data, b"third", now).unwrap();
        forged.seq += 100;
        assert!(bob.open(&forged, now).is_err());
        // Reflection: alice's own datagram back to alice fails.
        let own = alice.seal(RelayPayloadKind::Ping, b"", now).unwrap();
        assert!(alice.open(&own, now).is_err());
        // Wrong session secret: a third party deriving keys from
        // another secret cannot open anything.
        let wrong_keys = RelaySessionKeys::derive(&[9u8; 32], &initiator, &target);
        let mut eve = RelayPeerSession::new(
            wrong_keys,
            RelayRole::Responder,
            u64::MAX,
            Duration::from_secs(60),
            now,
        );
        assert!(eve.open(&own, now).is_err());
        // Reverse direction works with its own key/seq space.
        let reply = bob.seal(RelayPayloadKind::Pong, b"ok", now).unwrap();
        assert!(matches!(
            service.handle_datagram(target, reply.clone(), now),
            RelayForward::Forward { to, .. } if to == initiator
        ));
        assert_eq!(alice.open(&reply, now).unwrap().1, b"ok");
        assert_eq!(service.stats().datagrams_forwarded, 2);
    }

    #[test]
    fn relay_consent_gates_presence_bind_and_revoke_tears_down() {
        let now = Instant::now();
        let (initiator, target) = (peer(), peer());
        let (_, _, session_id) = peer_sessions(initiator, target, now);
        // Default consent off: no presence ack, bind refused.
        let mut service = RelayService::new(RelayConsent::default(), now);
        assert_eq!(
            service.handle_control(
                target,
                RelayControl::RegisterPresence {
                    features: RelayFeatures::all()
                },
                now
            ),
            [] as [_; 0]
        );
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id,
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now,
        );
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                frame: RelayFrame::Control(RelayControl::Reject {
                    reason: RelayRejectReason::ConsentOff,
                    ..
                }),
                ..
            }]
        ));
        // Opt in, bind a live session, then revoke: both parties
        // are notified and nothing forwards afterwards.
        let mut service = anyone_service(now);
        bound_session(&mut service, initiator, target, session_id, now);
        assert_eq!(service.session_count(), 1);
        let mut revoked = service.consent().clone();
        revoked.revoke();
        let actions = service.set_consent(revoked, now);
        assert_eq!(actions.len(), 2);
        assert_eq!(service.session_count(), 0);
        assert_eq!(service.presence_count(), 0);
        // Metered without allow_on_metered behaves the same.
        let mut service = anyone_service(now);
        bound_session(&mut service, initiator, target, session_id, now);
        let actions = service.set_metered(true, now);
        assert_eq!(actions.len(), 2);
        assert_eq!(service.session_count(), 0);
    }

    #[test]
    #[expect(clippy::too_many_lines)] // one cohesive consent scenario
    fn relay_audience_blocklist_and_target_consent() {
        let now = Instant::now();
        let (initiator, target, stranger) = (peer(), peer(), peer());
        let (_, _, session_id) = peer_sessions(initiator, target, now);
        // Contacts-only: stranger initiator refused before any
        // invite; listed contact gets through.
        let mut contacts = HashSet::new();
        contacts.insert(initiator);
        let mut service = RelayService::new(
            RelayConsent::opt_in(
                RelayPolicy::default(),
                RelayAudience::ContactsOnly(contacts),
            )
            .unwrap(),
            now,
        );
        service.handle_control(
            target,
            RelayControl::RegisterPresence {
                features: RelayFeatures::all(),
            },
            now,
        );
        let actions = service.handle_control(
            stranger,
            RelayControl::Bind {
                session_id,
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now,
        );
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                frame: RelayFrame::Control(RelayControl::Reject {
                    reason: RelayRejectReason::NotPermitted,
                    ..
                }),
                ..
            }]
        ));
        assert_eq!(service.session_count(), 0);
        // Target declines: initiator is told, session is gone,
        // and an immediate re-invite hits the cooldown.
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id,
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now,
        );
        assert_eq!(actions.len(), 1);
        // A third party cannot accept on the target's behalf.
        assert_eq!(
            service.handle_control(stranger, RelayControl::Accept { session_id }, now),
            [] as [_; 0]
        );
        let actions = service.handle_control(
            target,
            RelayControl::Reject {
                session_id,
                reason: RelayRejectReason::Declined,
            },
            now,
        );
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                peer,
                frame: RelayFrame::Control(RelayControl::Reject {
                    reason: RelayRejectReason::Declined,
                    ..
                })
            }] if *peer == initiator
        ));
        assert_eq!(service.session_count(), 0);
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id,
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now,
        );
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                frame: RelayFrame::Control(RelayControl::Reject {
                    reason: RelayRejectReason::Cooldown,
                    ..
                }),
                ..
            }]
        ));
        // Blocklist: even an Anyone relay refuses a blocked party.
        let mut consent =
            RelayConsent::opt_in(RelayPolicy::default(), RelayAudience::Anyone).unwrap();
        consent.blocked.insert(target);
        let mut service = RelayService::new(consent, now);
        service.handle_control(
            target,
            RelayControl::RegisterPresence {
                features: RelayFeatures::all(),
            },
            now,
        );
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id,
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now + Duration::from_secs(60),
        );
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                frame: RelayFrame::Control(RelayControl::Reject {
                    reason: RelayRejectReason::NotPermitted,
                    ..
                }),
                ..
            }]
        ));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one cohesive caps, rate, size and clamping scenario"
    )]
    fn relay_caps_rate_bytes_size_and_clamping() {
        let now = Instant::now();
        let (initiator, target) = (peer(), peer());
        // Tiny policy: 1 KiB/s, 2 KiB burst, 3200 B session cap
        // (one 1500 B payload seals to 1564 wire bytes).
        let policy = RelayPolicy {
            bytes_per_sec_per_session: 1024,
            burst_bytes: 2048,
            global_bytes_per_sec: 4096,
            max_session_bytes: 3200,
            ..RelayPolicy::default()
        };
        let mut service = RelayService::new(
            RelayConsent::opt_in(policy, RelayAudience::Anyone).unwrap(),
            now,
        );
        let (mut alice, _bob, session_id) = peer_sessions(initiator, target, now);
        service.handle_control(
            target,
            RelayControl::RegisterPresence {
                features: RelayFeatures::all(),
            },
            now,
        );
        // Requesting far over policy is clamped in the invite.
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id,
                target,
                requested_bytes_per_sec: u32::MAX,
                requested_session_bytes: u64::MAX,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now,
        );
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                frame: RelayFrame::Control(RelayControl::Invite {
                    granted_bytes_per_sec: 1024,
                    granted_session_bytes: 3200,
                    ..
                }),
                ..
            }]
        ));
        service.handle_control(target, RelayControl::Accept { session_id }, now);
        // Burst allows ~2 KiB immediately, then rate-limits.
        let big = vec![0u8; 1500];
        let d1 = alice.seal(RelayPayloadKind::Data, &big, now).unwrap();
        assert!(matches!(
            service.handle_datagram(initiator, d1, now),
            RelayForward::Forward { .. }
        ));
        let d2 = alice.seal(RelayPayloadKind::Data, &big, now).unwrap();
        assert_eq!(
            service.handle_datagram(initiator, d2.clone(), now),
            RelayForward::Drop(RelayDropReason::RateLimited)
        );
        // The rate-limited seq was not consumed: after refill the
        // same datagram forwards (but then the byte cap bites).
        let later = now + Duration::from_secs(2);
        assert!(matches!(
            service.handle_datagram(initiator, d2, later),
            RelayForward::Forward { .. }
        ));
        let d3 = alice
            .seal(RelayPayloadKind::Data, &[0u8; 100], later)
            .unwrap();
        assert_eq!(
            service.handle_datagram(initiator, d3, later + Duration::from_secs(2)),
            RelayForward::Drop(RelayDropReason::ByteCapReached)
        );
        // Oversize plaintext cannot even be sealed; oversize wire
        // datagrams are dropped by the relay.
        assert!(
            alice
                .seal(
                    RelayPayloadKind::Data,
                    &vec![0u8; MAX_RELAY_PLAINTEXT_BYTES + 1],
                    now
                )
                .is_err()
        );
        let oversize = SealedDatagram {
            session_id,
            seq: 99,
            from_responder: false,
            ciphertext: vec![0u8; MAX_RELAY_DATAGRAM_BYTES],
        };
        assert_eq!(
            service.handle_datagram(initiator, oversize, later),
            RelayForward::Drop(RelayDropReason::TooLarge)
        );
        // Non-party and wrong-direction datagrams are dropped.
        let stranger = peer();
        let d4 = alice.seal(RelayPayloadKind::Data, b"hi", now).unwrap();
        assert_eq!(
            service.handle_datagram(stranger, d4.clone(), later),
            RelayForward::Drop(RelayDropReason::NotAParty)
        );
        let mut flipped = d4;
        flipped.from_responder = true;
        assert_eq!(
            service.handle_datagram(initiator, flipped, later),
            RelayForward::Drop(RelayDropReason::WrongDirection)
        );
    }

    #[test]
    fn relay_abuse_caps_pending_sessions_presence_control_rate() {
        let now = Instant::now();
        let policy = RelayPolicy {
            max_sessions: 2,
            max_sessions_per_peer: 2,
            max_pending_invites_per_peer: 1,
            max_presence: 2,
            invite_cooldown: Duration::ZERO,
            ..RelayPolicy::default()
        };
        let mut service = RelayService::new(
            RelayConsent::opt_in(policy, RelayAudience::Anyone).unwrap(),
            now,
        );
        let (a, b, c) = (peer(), peer(), peer());
        // Presence cap: third registration gets no ack.
        for (index, who) in [a, b, c].into_iter().enumerate() {
            let actions = service.handle_control(
                who,
                RelayControl::RegisterPresence {
                    features: RelayFeatures::all(),
                },
                now,
            );
            assert_eq!(actions.len(), usize::from(index < 2));
        }
        // Pending cap: a's second outstanding invite is refused.
        let bind = |target: EndpointId, n: u8| RelayControl::Bind {
            session_id: RelaySessionId([n; 16]),
            target,
            requested_bytes_per_sec: 0,
            requested_session_bytes: 0,
            features: RelayFeatures {
                messaging: true,
                calls: false,
            },
        };
        assert_eq!(service.handle_control(a, bind(b, 1), now).len(), 1);
        let actions = service.handle_control(a, bind(c, 2), now);
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                frame: RelayFrame::Control(RelayControl::Reject {
                    reason: RelayRejectReason::AtCapacity,
                    ..
                }),
                ..
            }]
        ));
        // Self-bind and duplicate session id are invalid.
        let actions = service.handle_control(b, bind(b, 3), now);
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                frame: RelayFrame::Control(RelayControl::Reject {
                    reason: RelayRejectReason::InvalidSession,
                    ..
                }),
                ..
            }]
        ));
        // Offline target (never registered, presence cap full):
        // refused, and no session is created.
        let offline = peer();
        let actions = service.handle_control(b, bind(offline, 4), now);
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                frame: RelayFrame::Control(RelayControl::Reject {
                    reason: RelayRejectReason::TargetOffline,
                    ..
                }),
                ..
            }]
        ));
        // Control flood: burst 20 then silent drops, counted.
        let flooder = peer();
        let mut acked = 0;
        for _ in 0..40 {
            acked += service
                .handle_control(
                    flooder,
                    RelayControl::Keepalive {
                        session_id: RelaySessionId([0; 16]),
                    },
                    now,
                )
                .len();
        }
        assert_eq!(acked, 0, "keepalive has no ack");
        assert!(service.stats().control_rate_limited > 0);
        // Forged relay statements from a peer are ignored.
        assert_eq!(
            service.handle_control(
                flooder,
                RelayControl::Bound {
                    session_id: RelaySessionId([1; 16]),
                    granted_bytes_per_sec: u32::MAX,
                    granted_session_bytes: u64::MAX,
                    ttl_secs: u32::MAX,
                },
                now + Duration::from_secs(60),
            ),
            [] as [_; 0]
        );
    }

    #[test]
    fn relay_expiry_pending_presence_session_and_idle() {
        let now = Instant::now();
        let policy = RelayPolicy {
            presence_ttl: Duration::from_secs(10),
            pending_ttl: Duration::from_secs(5),
            max_session_duration: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(20),
            invite_cooldown: Duration::ZERO,
            ..RelayPolicy::default()
        };
        let mut service = RelayService::new(
            RelayConsent::opt_in(policy, RelayAudience::Anyone).unwrap(),
            now,
        );
        let (initiator, target) = (peer(), peer());
        let (mut alice, _bob, session_id) = peer_sessions(initiator, target, now);
        service.handle_control(
            target,
            RelayControl::RegisterPresence {
                features: RelayFeatures::all(),
            },
            now,
        );
        service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id,
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now,
        );
        // Datagrams do not forward while pending.
        let early = alice.seal(RelayPayloadKind::Data, b"early", now).unwrap();
        assert_eq!(
            service.handle_datagram(initiator, early, now),
            RelayForward::Drop(RelayDropReason::UnknownOrPendingSession)
        );
        // Pending invite expires: initiator notified, presence
        // (10 s TTL) also lapses by then.
        let actions = service.tick(now + Duration::from_secs(11));
        assert_eq!(service.session_count(), 0);
        assert_eq!(service.presence_count(), 0);
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                peer,
                frame: RelayFrame::Control(RelayControl::Closed {
                    reason: RelayCloseReason::InviteExpired,
                    ..
                })
            }] if *peer == initiator
        ));
        // Accept after expiry does nothing.
        assert_eq!(
            service.handle_control(
                target,
                RelayControl::Accept { session_id },
                now + Duration::from_secs(12),
            ),
            [] as [_; 0]
        );
        // Live session idle-times-out via tick.
        let later = now + Duration::from_secs(20);
        bound_session(&mut service, initiator, target, session_id, later);
        let actions = service.tick(later + Duration::from_secs(21));
        assert_eq!(service.session_count(), 0);
        assert_eq!(actions.len(), 2, "both parties notified: {actions:?}");
    }

    #[test]
    fn relay_token_bucket_fractional_refill_and_oversize_debt() {
        let now = Instant::now();
        // Control-rate bucket: retrying every 50 ms must not
        // starve refill (whole-token refill reset the clock on
        // every attempt and never refilled).
        let mut bucket = TokenBucket::new(10, 20, now);
        for _ in 0..20 {
            assert!(bucket.try_consume(1, now));
        }
        assert!(!bucket.try_consume(1, now + Duration::from_millis(50)));
        assert!(
            bucket.try_consume(1, now + Duration::from_millis(100)),
            "fractional refill must accumulate across retries"
        );
        // Oversize amount against a small burst: a full bucket
        // overdrafts once, then debt must be repaid at rate.
        let mut bucket = TokenBucket::new(1024, 2048, now);
        assert!(bucket.try_consume(100_000, now));
        assert!(!bucket.try_consume(1, now + Duration::from_secs(50)));
        assert!(bucket.try_consume(1, now + Duration::from_secs(100)));
        // A zero-burst bucket never forwards.
        let mut bucket = TokenBucket::new(1024, 0, now);
        assert!(!bucket.try_consume(1, now));
    }

    #[test]
    fn relay_global_rate_limit_does_not_burn_session_bucket() {
        let now = Instant::now();
        let (initiator, target) = (peer(), peer());
        // Session bucket: burst fits two 1564 B datagrams, rate
        // ~0. Global bucket: 1024 B/s, burst 1024 (one datagram
        // overdrafts it into debt).
        let policy = RelayPolicy {
            bytes_per_sec_per_session: 1,
            burst_bytes: 3200,
            global_bytes_per_sec: 1024,
            ..RelayPolicy::default()
        };
        let mut service = RelayService::new(
            RelayConsent::opt_in(policy, RelayAudience::Anyone).unwrap(),
            now,
        );
        let (mut alice, _bob, session_id) = peer_sessions(initiator, target, now);
        bound_session(&mut service, initiator, target, session_id, now);
        let big = vec![0u8; 1500];
        let d1 = alice.seal(RelayPayloadKind::Data, &big, now).unwrap();
        assert!(matches!(
            service.handle_datagram(initiator, d1, now),
            RelayForward::Forward { .. }
        ));
        let d2 = alice.seal(RelayPayloadKind::Data, &big, now).unwrap();
        assert_eq!(
            service.handle_datagram(initiator, d2.clone(), now),
            RelayForward::Drop(RelayDropReason::RateLimited),
            "global bucket is in debt"
        );
        // After the global bucket refills, the same datagram must
        // forward: the failed attempt must not have consumed the
        // per-session bucket (which refills at 1 B/s).
        assert!(
            matches!(
                service.handle_datagram(initiator, d2, now + Duration::from_secs(2)),
                RelayForward::Forward { .. }
            ),
            "session bucket must not be burned by a global rate-limit drop"
        );
    }

    #[test]
    fn relay_expired_presence_and_sessions_do_not_wedge_caps() {
        let now = Instant::now();
        let policy = RelayPolicy {
            max_sessions: 1,
            max_sessions_per_peer: 1,
            max_pending_invites_per_peer: 1,
            max_presence: 2,
            presence_ttl: Duration::from_secs(10),
            pending_ttl: Duration::from_secs(5),
            invite_cooldown: Duration::ZERO,
            ..RelayPolicy::default()
        };
        let mut service = RelayService::new(
            RelayConsent::opt_in(policy, RelayAudience::Anyone).unwrap(),
            now,
        );
        let (a, b, c, d) = (peer(), peer(), peer(), peer());
        let register = RelayControl::RegisterPresence {
            features: RelayFeatures::all(),
        };
        assert_eq!(service.handle_control(a, register, now).len(), 1);
        assert_eq!(service.handle_control(b, register, now).len(), 1);
        assert_eq!(
            service.handle_control(c, register, now),
            [] as [_; 0],
            "presence cap full"
        );
        // One pending session fills the session cap.
        let bind = |n: u8| RelayControl::Bind {
            session_id: RelaySessionId([n; 16]),
            target: b,
            requested_bytes_per_sec: 0,
            requested_session_bytes: 0,
            features: RelayFeatures {
                messaging: true,
                calls: false,
            },
        };
        assert_eq!(service.handle_control(a, bind(1), now).len(), 1);
        // No tick(): the next control frame after pending expiry
        // must lazily expire it instead of refusing AtCapacity.
        let later = now + Duration::from_secs(6);
        let actions = service.handle_control(c, bind(2), later);
        assert!(
            actions.iter().any(|action| matches!(
                action,
                RelayAction::SendTo {
                    peer,
                    frame: RelayFrame::Control(RelayControl::Invite { .. })
                } if *peer == b
            )),
            "expired pending session must not wedge the session cap: {actions:?}"
        );
        // Same for presence: after both registrations lapse, a
        // new peer registers without any tick().
        let actions = service.handle_control(d, register, now + Duration::from_secs(11));
        assert!(
            actions.iter().any(|action| matches!(
                action,
                RelayAction::SendTo {
                    peer,
                    frame: RelayFrame::Control(RelayControl::PresenceRegistered { .. })
                } if *peer == d
            )),
            "expired presence must not wedge the cap: {actions:?}"
        );
    }

    #[test]
    fn relay_consent_tightening_and_invalid_policy_fail_closed() {
        let now = Instant::now();
        let (initiator, target) = (peer(), peer());
        let (_, _, session_id) = peer_sessions(initiator, target, now);
        // Live session under Anyone; tightening the audience to
        // contacts-only (initiator not listed) tears it down now,
        // not at session expiry.
        let mut service = anyone_service(now);
        bound_session(&mut service, initiator, target, session_id, now);
        let tightened = RelayConsent::opt_in(
            RelayPolicy::default(),
            RelayAudience::ContactsOnly(HashSet::new()),
        )
        .unwrap();
        let actions = service.set_consent(tightened, now);
        assert_eq!(actions.len(), 2, "both parties closed: {actions:?}");
        assert_eq!(service.session_count(), 0);
        // Invalid policy smuggled past opt_in via public fields
        // fails closed in both new() and set_consent().
        let mut bad = RelayConsent::opt_in(RelayPolicy::default(), RelayAudience::Anyone).unwrap();
        bad.policy.max_sessions = usize::MAX;
        bad.policy.presence_ttl = Duration::MAX;
        let mut service = RelayService::new(bad.clone(), now);
        assert!(!service.consent().enabled);
        assert_eq!(
            service.handle_control(
                target,
                RelayControl::RegisterPresence {
                    features: RelayFeatures::all()
                },
                now
            ),
            [] as [_; 0]
        );
        let mut service = anyone_service(now);
        bound_session(&mut service, initiator, target, session_id, now);
        let actions = service.set_consent(bad, now);
        assert_eq!(actions.len(), 2);
        assert_eq!(service.session_count(), 0);
        assert!(!service.consent().enabled);
        // Zero session id is the keepalive presence sentinel and
        // can never be bound.
        let mut service = anyone_service(now);
        service.handle_control(
            target,
            RelayControl::RegisterPresence {
                features: RelayFeatures::all(),
            },
            now,
        );
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id: RelaySessionId([0; 16]),
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now,
        );
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                frame: RelayFrame::Control(RelayControl::Reject {
                    reason: RelayRejectReason::InvalidSession,
                    ..
                }),
                ..
            }]
        ));
    }

    #[test]
    fn relay_peer_session_seq_exhaustion_fails_loudly() {
        let now = Instant::now();
        let (initiator, target) = (peer(), peer());
        let (mut alice, _bob, _session_id) = peer_sessions(initiator, target, now);
        alice.next_seq = u64::MAX;
        assert!(
            alice.seal(RelayPayloadKind::Data, b"x", now).is_err(),
            "seq must never repeat at u64::MAX"
        );
        // Random-nonce per-key message cap: the last allowed
        // message seals, the next refuses and demands a rekey.
        alice.next_seq = MAX_SEALED_MESSAGES_PER_KEY - 1;
        assert!(alice.seal(RelayPayloadKind::Data, b"x", now).is_ok());
        assert!(alice.seal(RelayPayloadKind::Data, b"x", now).is_err());
    }

    #[test]
    fn relay_control_frame_codec_round_trip_and_malformed() {
        let (a, b) = (peer(), peer());
        let session_id = RelaySessionId([3u8; 16]);
        let frames = [
            RelayControl::RegisterPresence {
                features: RelayFeatures::all(),
            },
            RelayControl::PresenceRegistered { ttl_secs: 120 },
            RelayControl::UnregisterPresence,
            RelayControl::Bind {
                session_id,
                target: b,
                requested_bytes_per_sec: 1024,
                requested_session_bytes: 2048,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            RelayControl::Invite {
                session_id,
                initiator: a,
                granted_bytes_per_sec: 1024,
                granted_session_bytes: 2048,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            RelayControl::Accept { session_id },
            RelayControl::Reject {
                session_id,
                reason: RelayRejectReason::Cooldown,
            },
            RelayControl::Bound {
                session_id,
                granted_bytes_per_sec: 1024,
                granted_session_bytes: 2048,
                ttl_secs: 1800,
            },
            RelayControl::Closed {
                session_id,
                reason: RelayCloseReason::ByteCapReached,
            },
            RelayControl::Keepalive { session_id },
        ];
        for control in frames {
            let frame = RelayFrame::Control(control);
            assert_eq!(RelayFrame::from_bytes(&frame.to_bytes()).unwrap(), frame);
        }
        // Malformed: bad magic, unknown kind/tag, truncation,
        // trailing bytes.
        assert!(RelayFrame::from_bytes(b"nope").is_err());
        let mut wire = RelayFrame::Control(RelayControl::Accept { session_id }).to_bytes();
        wire[5] = 99;
        assert!(RelayFrame::from_bytes(&wire).is_err());
        let mut wire = RelayFrame::Control(RelayControl::Accept { session_id }).to_bytes();
        wire[6] = 99;
        assert!(RelayFrame::from_bytes(&wire).is_err());
        let wire = RelayFrame::Control(RelayControl::Accept { session_id }).to_bytes();
        assert!(RelayFrame::from_bytes(&wire[..wire.len() - 1]).is_err());
        let mut wire = RelayFrame::Control(RelayControl::Accept { session_id }).to_bytes();
        wire.push(0);
        assert!(RelayFrame::from_bytes(&wire).is_err());
        assert!(RelayFrame::from_bytes(&vec![0u8; MAX_RELAY_DATAGRAM_BYTES + 1]).is_err());
    }

    #[test]
    fn relay_closed_active_session_id_cannot_rebind_but_pending_retry_can() {
        let now = Instant::now();
        let (initiator, target) = (peer(), peer());
        let mut service = anyone_service(now);
        let session_id = RelaySessionId([42; 16]);
        bound_session(&mut service, initiator, target, session_id, now);
        // Close the bound session, then try to rebind the same id:
        // replay windows would restart, so this must be refused.
        let later = now + Duration::from_secs(10);
        service.handle_control(
            initiator,
            RelayControl::Closed {
                session_id,
                reason: RelayCloseReason::PeerClosed,
            },
            later,
        );
        assert_eq!(service.session_count(), 0);
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id,
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            later + Duration::from_secs(10),
        );
        assert!(
            matches!(
                &actions[..],
                [RelayAction::SendTo {
                    frame: RelayFrame::Control(RelayControl::Reject {
                        reason: RelayRejectReason::InvalidSession,
                        ..
                    }),
                    ..
                }]
            ),
            "closed active id must stay tombstoned: {actions:?}"
        );
        // A fresh id still binds (presence is still registered).
        let fresh = RelaySessionId([43; 16]);
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id: fresh,
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            later + Duration::from_secs(20),
        );
        assert_eq!(actions.len(), 1, "fresh bind invites: {actions:?}");
        // Declining that pending invite does not tombstone it:
        // the same bind may be retried after the cooldown.
        service.handle_control(
            target,
            RelayControl::Reject {
                session_id: fresh,
                reason: RelayRejectReason::Declined,
            },
            later + Duration::from_secs(21),
        );
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id: fresh,
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            later + Duration::from_secs(30),
        );
        assert_eq!(actions.len(), 1, "pending retry invites: {actions:?}");
    }

    #[test]
    fn relay_pending_invites_capped_per_target_not_just_initiator() {
        let now = Instant::now();
        let target = peer();
        let policy = RelayPolicy {
            max_pending_invites_per_peer: 1,
            invite_cooldown: Duration::ZERO,
            ..RelayPolicy::default()
        };
        let mut service = RelayService::new(
            RelayConsent::opt_in(policy, RelayAudience::Anyone).unwrap(),
            now,
        );
        service.handle_control(
            target,
            RelayControl::RegisterPresence {
                features: RelayFeatures::all(),
            },
            now,
        );
        let bind = |service: &mut RelayService, initiator: EndpointId, id: u8| {
            service.handle_control(
                initiator,
                RelayControl::Bind {
                    session_id: RelaySessionId([id; 16]),
                    target,
                    requested_bytes_per_sec: 0,
                    requested_session_bytes: 0,
                    features: RelayFeatures {
                        messaging: true,
                        calls: false,
                    },
                },
                now,
            )
        };
        assert_eq!(bind(&mut service, peer(), 1).len(), 1, "first invite");
        // A different initiator is under its own pending cap, but
        // the target already holds the maximum unanswered invites.
        let actions = bind(&mut service, peer(), 2);
        assert!(
            matches!(
                &actions[..],
                [RelayAction::SendTo {
                    frame: RelayFrame::Control(RelayControl::Reject {
                        reason: RelayRejectReason::AtCapacity,
                        ..
                    }),
                    ..
                }]
            ),
            "second pending invite to same target refused: {actions:?}"
        );
    }

    #[test]
    fn relay_invalid_capability_never_combined_or_ranked() {
        let relay = peer();
        // Public fields bypass `RelayCapability::new`.
        let invalid = RelayCapability {
            relay,
            features: RelayFeatures::all(),
            max_bytes_per_sec: 0,
            max_session_bytes: 1024,
            load_percent: 0,
            valid_until_unix: 2_000_000_000,
        };
        assert!(combine_user_data(None, Some(&invalid)).is_none());
        let ranked = rank_relay_candidates(
            [RelayCandidate {
                capability: invalid,
                addr: EndpointAddr::new(relay),
                trusted_contact: true,
                rtt_ms: None,
            }],
            1_700_000_000,
            RelayFeatures::all(),
            0,
            None,
            4,
        );
        assert_eq!(ranked, [] as [_; 0]);
    }

    #[test]
    fn relay_offline_bind_cools_down_and_tiny_caps_rejected() {
        let now = Instant::now();
        let (initiator, target) = (peer(), peer());
        let mut service = anyone_service(now);
        // First probe of an offline target: TargetOffline.
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id: RelaySessionId([1; 16]),
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now,
        );
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                frame: RelayFrame::Control(RelayControl::Reject {
                    reason: RelayRejectReason::TargetOffline,
                    ..
                }),
                ..
            }]
        ));
        // Immediate re-probe is cooled down, not another
        // presence-oracle answer.
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id: RelaySessionId([2; 16]),
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now,
        );
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                frame: RelayFrame::Control(RelayControl::Reject {
                    reason: RelayRejectReason::Cooldown,
                    ..
                }),
                ..
            }]
        ));
        // A requested session cap below one minimal datagram
        // can never forward; rejected, no slot occupied.
        service.handle_control(
            target,
            RelayControl::RegisterPresence {
                features: RelayFeatures::all(),
            },
            now,
        );
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id: RelaySessionId([3; 16]),
                target,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 10,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now + Duration::from_secs(3),
        );
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                frame: RelayFrame::Control(RelayControl::Reject {
                    reason: RelayRejectReason::InvalidSession,
                    ..
                }),
                ..
            }]
        ));
        assert_eq!(service.session_count(), 0);
        // Policy floors: sub-datagram caps are invalid policy.
        let policy = RelayPolicy {
            max_datagram_bytes: MIN_RELAY_DATAGRAM_BYTES - 1,
            ..RelayPolicy::default()
        };
        assert!(policy.validate().is_err());
        let policy = RelayPolicy {
            max_session_bytes: MIN_RELAY_SESSION_BYTES - 1,
            ..RelayPolicy::default()
        };
        assert!(policy.validate().is_err());
    }

    #[test]
    fn relay_oversize_inputs_rejected_by_length() {
        let relay = peer();
        // Capability segment of the wrong length never decodes.
        let huge = format!("{RELAY_USER_DATA_PREFIX}{}", "A".repeat(10_000));
        assert!(RelayCapability::from_user_data_segment(&huge, relay).is_none());
        // User-data values over the DHT record limit split to
        // nothing, and an oversize push segment never combines.
        assert_eq!(split_user_data(&"x".repeat(300)), (None, None));
        assert!(combine_user_data(Some(&"x".repeat(10_000)), None).is_none());
        // Control frames over the largest valid body are
        // malformed by length alone. The largest is a call-media
        // bind, which carries the trailing feature byte.
        let mut wire = RelayFrame::Control(RelayControl::Bind {
            session_id: RelaySessionId([4; 16]),
            target: relay,
            requested_bytes_per_sec: 0,
            requested_session_bytes: 0,
            features: RelayFeatures {
                messaging: true,
                calls: true,
            },
        })
        .to_bytes();
        assert_eq!(wire.len(), MAX_CONTROL_FRAME_BYTES);
        wire.push(0);
        assert!(RelayFrame::from_bytes(&wire).is_err());
    }

    #[test]
    fn relay_consent_tightening_closes_excess_sessions() {
        let now = Instant::now();
        let mut service = anyone_service(now);
        bound_session(&mut service, peer(), peer(), RelaySessionId([5; 16]), now);
        bound_session(&mut service, peer(), peer(), RelaySessionId([6; 16]), now);
        assert_eq!(service.session_count(), 2);
        let policy = RelayPolicy {
            max_sessions: 1,
            max_sessions_per_peer: 1,
            max_pending_invites_per_peer: 1,
            ..RelayPolicy::default()
        };
        let actions = service.set_consent(
            RelayConsent::opt_in(policy, RelayAudience::Anyone).unwrap(),
            now,
        );
        assert_eq!(service.session_count(), 1, "excess session closed now");
        assert_eq!(actions.len(), 2, "both parties of excess notified");
    }

    #[test]
    fn relay_contact_presence_evicts_non_contact_when_full() {
        let now = Instant::now();
        let (initiator, contact, stranger) = (peer(), peer(), peer());
        let policy = RelayPolicy {
            max_presence: 1,
            ..RelayPolicy::default()
        };
        let audience = RelayAudience::ContactsOnly([initiator, contact].into_iter().collect());
        let mut service = RelayService::new(RelayConsent::opt_in(policy, audience).unwrap(), now);
        // Stranger fills the single presence slot first.
        let actions = service.handle_control(
            stranger,
            RelayControl::RegisterPresence {
                features: RelayFeatures::all(),
            },
            now,
        );
        assert_eq!(actions.len(), 1);
        // The volunteer's contact is not locked out by the flood.
        let actions = service.handle_control(
            contact,
            RelayControl::RegisterPresence {
                features: RelayFeatures::all(),
            },
            now,
        );
        assert_eq!(actions.len(), 1, "contact presence ack: {actions:?}");
        assert_eq!(service.presence_count(), 1);
        // And is reachable: bind invites the contact, not
        // TargetOffline.
        let actions = service.handle_control(
            initiator,
            RelayControl::Bind {
                session_id: RelaySessionId([7; 16]),
                target: contact,
                requested_bytes_per_sec: 0,
                requested_session_bytes: 0,
                features: RelayFeatures {
                    messaging: true,
                    calls: false,
                },
            },
            now,
        );
        assert!(matches!(
            &actions[..],
            [RelayAction::SendTo {
                frame: RelayFrame::Control(RelayControl::Invite { .. }),
                ..
            }]
        ));
    }

    #[test]
    fn relay_tiny_datagram_dropped_not_forwarded() {
        let now = Instant::now();
        let (initiator, target) = (peer(), peer());
        let mut service = anyone_service(now);
        let session_id = bound_session(
            &mut service,
            initiator,
            target,
            RelaySessionId([8; 16]),
            now,
        );
        let forward = service.handle_datagram(
            initiator,
            SealedDatagram {
                session_id,
                seq: 0,
                from_responder: false,
                ciphertext: vec![0; 1],
            },
            now,
        );
        assert_eq!(forward, RelayForward::Drop(RelayDropReason::TooLarge));
    }

    #[test]
    fn relay_fallback_planner_dedupes_candidates() {
        let relay = peer();
        let planner = FallbackPlanner::new(&RoutePlanInput {
            has_direct_addr: false,
            has_reflexive_addr: false,
            nat: NatKind::Unknown,
            relay_use_consented: true,
            relay_candidates: vec![relay, relay, relay],
            total_budget: Duration::from_mins(5),
        });
        assert_eq!(planner.attempts().len(), 1);
        // A budget too small for the direct attempt still
        // admits the shorter symmetric-NAT hole-punch after it.
        let planner = FallbackPlanner::new(&RoutePlanInput {
            has_direct_addr: true,
            has_reflexive_addr: true,
            nat: NatKind::SymmetricOrCgnat,
            relay_use_consented: false,
            relay_candidates: Vec::new(),
            total_budget: Duration::from_secs(4),
        });
        assert_eq!(planner.attempts().len(), 1);
        assert_eq!(planner.attempts()[0].kind, RouteKind::HolePunch);
    }
}
