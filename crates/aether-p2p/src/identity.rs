//! Peer identity: the iroh endpoint id is a public key.
//!
//! A `PeerId` is the hex encoding of an iroh `EndpointId` (an Ed25519
//! public key). It is *not* a username or a phone number. Two peers
//! verify each other by comparing safety numbers out of band.
//!
//! Invite safety numbers: an invite carries the inviter's public key
//! material as the fingerprint of their hybrid signing + KEM public
//! keys (see `Identity::fingerprint` in `aether-crypto`), so a safety
//! number can be computed from the invite alone, with no extra fetch:
//! - v1 (endpoint id only): `<endpoint-id-hex>[@<ip:port>,...]`.
//!   No key material, so no safety number is available from the
//!   invite; `safety_number_for_invite` returns `None` until the
//!   fingerprint is exchanged, and a number is never invented.
//! - v2: `aether2:<endpoint-id-hex>[@<ip:port>,...]?fp=<fingerprint>`
//!   (legacy `#<fingerprint>` still parses),
//!   where `<fingerprint>` is the 64-hex-char BLAKE3 fingerprint of
//!   the inviter's hybrid signing public key concatenated with their
//!   hybrid KEM public key. The fingerprint *is* the key material in
//!   compact form — it is exactly what the safety number is derived
//!   from — so a v2 invite yields a real safety number immediately.
//!   The full keys can still be fetched later (handshake) and checked
//!   against the fingerprint with `safety_number_from_public_identity`.
//!
//! The invite text itself is built and parsed by `KnownPeerCache` in
//! the `discovery` module; the version is unchanged (v2 already
//! carries the fingerprint), so no format bump was needed.

use aether_crypto::PublicIdentity;
use aether_crypto::hash::safety_number;
use iroh::EndpointId;

/// A peer, identified by its endpoint id.
pub type PeerId = EndpointId;

/// Fingerprint of a peer id (BLAKE3 hex of the raw key bytes).
#[must_use]
pub fn fingerprint_of(peer: &PeerId) -> String {
    aether_crypto::hash::blake3_hex(peer.as_bytes())
}

/// Safety number for two peer ids, for out-of-band verification.
#[must_use]
pub fn safety_number_for(local: &PeerId, remote: &PeerId) -> String {
    safety_number(&fingerprint_of(local), &fingerprint_of(remote))
}

/// Safety number for two identity fingerprints (64-hex-char BLAKE3
/// fingerprints of the peers' hybrid signing + KEM public keys).
///
/// This is the same number `Identity::safety_number_against` computes
/// in `aether-crypto`; it takes fingerprints directly so a safety
/// number can be computed from an invite, which carries the
/// fingerprint rather than the full public keys. Argument order
/// does not matter (the derivation sorts), and hex case is
/// normalised, so both sides compute the same number.
fn normalized_fingerprint(text: &str) -> Option<String> {
    (text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| text.to_ascii_lowercase())
}

#[must_use]
pub fn safety_number_from_fingerprints(a: &str, b: &str) -> String {
    // Fingerprints are hex; case must not change the number, or
    // the same identity pasted in uppercase would verify against
    // a different number than the lowercase original. Invalid
    // (non-fingerprint) inputs pass through unchanged for API
    // compatibility; `safety_number_for_invite` rejects them.
    match (normalized_fingerprint(a), normalized_fingerprint(b)) {
        (Some(a), Some(b)) => safety_number(&a, &b),
        _ => safety_number(a, b),
    }
}

/// Safety number for a peer learned from an invite, when the invite
/// carried their identity fingerprint.
///
/// Returns `Some(number)` for a v2 invite (fingerprint present) and
/// `None` for a v1 invite (endpoint id only): the safety number is
/// unavailable until the fingerprint is exchanged, and a number is
/// never invented in its place.
#[must_use]
pub fn safety_number_for_invite(
    local_fingerprint: &str,
    remote_fingerprint: Option<&str>,
) -> Option<String> {
    // A malformed fingerprint (not 64 hex chars) is no
    // fingerprint: never mint a plausible-looking safety number
    // from garbage an invite supplied.
    let local = normalized_fingerprint(local_fingerprint)?;
    let remote = normalized_fingerprint(remote_fingerprint?)?;
    Some(safety_number(&local, &remote))
}

/// Safety number against a peer's full public key material (hybrid
/// signing + KEM public keys), for when the keys themselves — not
/// just their fingerprint — have been received, for example in a
/// handshake exchange. The fingerprint is recomputed from the keys,
/// so this equals the invite-derived number whenever the keys match
/// the fingerprint the invite carried.
#[must_use]
pub fn safety_number_from_public_identity(
    local_fingerprint: &str,
    remote: &PublicIdentity,
) -> String {
    safety_number_from_fingerprints(local_fingerprint, &remote.fingerprint())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_id_round_trips_through_string() {
        // A fixed 32-byte key, parsed from hex.
        let hex = "00".repeat(32);
        let id: PeerId = hex.parse().unwrap();
        assert_eq!(id.to_string().len(), 64);
        assert_eq!(safety_number_for(&id, &id).len(), 60 + 4); // 60 digits + 4 spaces
    }

    #[test]
    fn safety_number_from_fingerprints_matches_identity() {
        let local = aether_crypto::Identity::generate();
        let remote = aether_crypto::Identity::generate();
        assert_eq!(
            safety_number_from_fingerprints(&local.fingerprint(), &remote.fingerprint()),
            local.safety_number_against(&remote.fingerprint())
        );
        // From the peer's full public keys, the same number again.
        assert_eq!(
            safety_number_from_public_identity(&local.fingerprint(), &remote.to_public_identity()),
            local.safety_number_against(&remote.fingerprint())
        );
        // A v2 invite fingerprint yields the number; a v1 invite
        // (no fingerprint) leaves it unavailable, never faked.
        assert_eq!(
            safety_number_for_invite(&local.fingerprint(), Some(&remote.fingerprint())),
            Some(local.safety_number_against(&remote.fingerprint()))
        );
        assert_eq!(safety_number_for_invite(&local.fingerprint(), None), None);
    }

    #[test]
    fn safety_number_rejects_garbage_and_ignores_hex_case() {
        let local = aether_crypto::Identity::generate();
        let remote = aether_crypto::Identity::generate();
        assert_eq!(
            safety_number_for_invite(&local.fingerprint(), Some("not-a-fingerprint")),
            None
        );
        assert_eq!(
            safety_number_for_invite("zz", Some(&remote.fingerprint())),
            None
        );
        assert_eq!(
            safety_number_from_fingerprints(
                &local.fingerprint().to_ascii_uppercase(),
                &remote.fingerprint()
            ),
            local.safety_number_against(&remote.fingerprint())
        );
    }
}
