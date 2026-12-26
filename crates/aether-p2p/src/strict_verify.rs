//! Strict Ed25519 re-verification for records verified upstream
//! with plain `Verifier::verify`.
//!
//! Audit (2026-12-19, `verify_strict` sweep): every signature check
//! in our own code already used `verify_strict` (hybrid identity
//! signatures in `aether-crypto::sig`, username claims in
//! `aether-messaging::username_dht`). The two exceptions were
//! *inside* dependencies whose results we trusted:
//!
//! - `mainline` 8.0.1 `MutableItem::from_dht_message` verifies
//!   BEP 44 items with plain `key.verify(...)`;
//! - `pkarr` 9.0.0 `SignedPacket::from_bytes` and `iroh-dns` 1.7.0
//!   `SignedPacket::from_bytes` verify pkarr packets with plain
//!   `public_key.verify(...)`.
//!
//! Plain dalek verification is cofactored and accepts small-order
//! public keys / `R` components and other malleable encodings that
//! `verify_strict` rejects. For a record whose key is already
//! pinned by the caller (endpoint id / expected record key) that
//! is mostly a malleability / cross-implementation-consistency
//! issue rather than a straight forgery of a known honest key,
//! but a small-order endpoint id could otherwise be made to
//! "sign" arbitrary address records, and inconsistent acceptance
//! between implementations is exactly how DHT poisoning records
//! get believed by one client and rejected by another. So both
//! call sites re-verify strictly here before trusting the record;
//! upstream verification stays as a first filter, never the only
//! one.
//!
//! The signable encodings below are the BEP 44 / pkarr wire
//! formats, byte-for-byte the ones the upstream crates sign:
//! `4:salt<len>:<salt>3:seqi<seq>e1:v<len>:<value>` for mutable
//! items and `3:seqi<timestamp>e1:v<len>:<dns packet>` for pkarr.

use ed25519_dalek::{Signature, VerifyingKey};

/// Strictly verify `signature` over `message` under `public_key`.
///
/// Returns `false` for a malformed key, a small-order key or `R`,
/// a non-canonical scalar, or a plain signature mismatch — the
/// caller never needs to distinguish them.
#[must_use]
pub(crate) fn verify_strict_ed25519(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let signature = Signature::from_bytes(signature);
    key.verify_strict(message, &signature).is_ok()
}
