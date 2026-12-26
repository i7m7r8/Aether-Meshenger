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

/// Largest BEP 44 mutable-item value (and pkarr DNS packet) the
/// DHT stores. A larger "record" is not a record any storing
/// node accepted — it is a hand-crafted response — so it is
/// rejected before its bytes are copied into a signable buffer,
/// however genuine its signature. Mirrors
/// `crate::rendezvous::MAX_RECORD_VALUE_BYTES`.
const MAX_VALUE_BYTES: usize = 8192;

/// Longest BEP 44 salt (spec cap). Mirrors
/// `crate::rendezvous::MAX_RECORD_SALT_BYTES`.
const MAX_SALT_BYTES: usize = 64;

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

/// BEP 44 mutable-item signable bytes (see module docs).
#[must_use]
pub(crate) fn bep44_signable(seq: i64, value: &[u8], salt: Option<&[u8]>) -> Vec<u8> {
    let mut signable = Vec::new();
    if let Some(salt) = salt {
        signable.extend_from_slice(format!("4:salt{}:", salt.len()).as_bytes());
        signable.extend_from_slice(salt);
    }
    signable.extend_from_slice(format!("3:seqi{seq}e1:v{}:", value.len()).as_bytes());
    signable.extend_from_slice(value);
    signable
}

/// Strictly verify a BEP 44 mutable item returned by `mainline`.
///
/// `expected_key` / `expected_salt` are what the caller asked the
/// DHT for; an item for any other key or salt is rejected even if
/// its signature is genuine, so a poisoned answer can never be
/// substituted for the requested record.
#[must_use]
pub(crate) fn verify_bep44_record_strict(
    expected_key: &[u8; 32],
    expected_salt: Option<&[u8]>,
    item_key: &[u8; 32],
    item_salt: Option<&[u8]>,
    seq: i64,
    value: &[u8],
    signature: &[u8; 64],
) -> bool {
    if item_key != expected_key
        || item_salt != expected_salt
        || value.len() > MAX_VALUE_BYTES
        || expected_salt.is_some_and(|salt| salt.len() > MAX_SALT_BYTES)
    {
        return false;
    }
    verify_strict_ed25519(
        expected_key,
        &bep44_signable(seq, value, expected_salt),
        signature,
    )
}

/// Strictly verify a pkarr signed packet's wire bytes
/// (`public_key(32) || signature(64) || timestamp_be(8) || dns`)
/// under the exact endpoint key the caller resolved.
#[must_use]
pub(crate) fn verify_pkarr_packet_strict(bytes: &[u8], expected_key: &[u8; 32]) -> bool {
    const HEADER: usize = 32 + 64 + 8;
    if bytes.len() < HEADER
        || bytes.len() > HEADER + MAX_VALUE_BYTES
        || &bytes[..32] != expected_key.as_slice()
    {
        return false;
    }
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&bytes[32..96]);
    let Ok(timestamp_bytes) = bytes[96..HEADER].try_into() else {
        return false;
    };
    let timestamp = u64::from_be_bytes(timestamp_bytes);
    let encoded_packet = &bytes[HEADER..];
    let mut signable = format!("3:seqi{timestamp}e1:v{}:", encoded_packet.len()).into_bytes();
    signable.extend_from_slice(encoded_packet);
    verify_strict_ed25519(expected_key, &signable, &signature)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    fn keypair() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn bep44_record_strict_accepts_genuine_and_rejects_tamper() {
        let signer = keypair();
        let public = signer.verifying_key().to_bytes();
        let salt = b"epoch-salt";
        let signature = signer
            .sign(&bep44_signable(42, b"record-value", Some(salt)))
            .to_bytes();
        assert!(verify_bep44_record_strict(
            &public,
            Some(salt),
            &public,
            Some(salt),
            42,
            b"record-value",
            &signature,
        ));
        // Tampered value, seq, salt, and substituted key all fail.
        assert!(!verify_bep44_record_strict(
            &public,
            Some(salt),
            &public,
            Some(salt),
            42,
            b"record-valuf",
            &signature,
        ));
        assert!(!verify_bep44_record_strict(
            &public,
            Some(salt),
            &public,
            Some(salt),
            43,
            b"record-value",
            &signature,
        ));
        assert!(!verify_bep44_record_strict(
            &public,
            Some(b"other-salt"),
            &public,
            Some(b"other-salt"),
            42,
            b"record-value",
            &signature,
        ));
        let other = SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(!verify_bep44_record_strict(
            &public,
            Some(salt),
            &other,
            Some(salt),
            42,
            b"record-value",
            &signature,
        ));
    }

    #[test]
    fn oversized_genuine_records_are_rejected() {
        // A hand-crafted response can carry a genuine signature
        // over a value no storing node would accept (>1000 B) or
        // an over-long salt; bounds are checked before verify.
        let signer = keypair();
        let public = signer.verifying_key().to_bytes();
        let big = vec![b'x'; MAX_VALUE_BYTES + 1];
        let signature = signer.sign(&bep44_signable(1, &big, None)).to_bytes();
        assert!(!verify_bep44_record_strict(
            &public, None, &public, None, 1, &big, &signature,
        ));
        let salt = vec![b's'; MAX_SALT_BYTES + 1];
        let signature = signer
            .sign(&bep44_signable(1, b"value", Some(&salt)))
            .to_bytes();
        assert!(!verify_bep44_record_strict(
            &public,
            Some(&salt),
            &public,
            Some(&salt),
            1,
            b"value",
            &signature,
        ));
        // Same for pkarr: DNS tail over the BEP 44 cap.
        let timestamp: u64 = 1_700_000_000_000_000;
        let mut signable = format!("3:seqi{timestamp}e1:v{}:", big.len()).into_bytes();
        signable.extend_from_slice(&big);
        let mut packet = Vec::new();
        packet.extend_from_slice(&public);
        packet.extend_from_slice(&signer.sign(&signable).to_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&big);
        assert!(!verify_pkarr_packet_strict(&packet, &public));
    }

    #[test]
    fn bep44_empty_salt_is_not_no_salt() {
        // `Some(b"")` and `None` produce different signable
        // bytes (mainline encodes `4:salt0:` for the former),
        // so a record signed under one must not verify under
        // the other.
        let signer = keypair();
        let public = signer.verifying_key().to_bytes();
        let signature = signer
            .sign(&bep44_signable(1, b"value", Some(b"")))
            .to_bytes();
        assert!(verify_bep44_record_strict(
            &public,
            Some(b""),
            &public,
            Some(b""),
            1,
            b"value",
            &signature,
        ));
        assert!(!verify_bep44_record_strict(
            &public, None, &public, None, 1, b"value", &signature,
        ));
    }

    #[test]
    fn strict_rejects_small_order_key_and_r() {
        // Identity point encoding (y = 1): a small-order public
        // key. Plain cofactored verify can accept signatures
        // under such keys; verify_strict must not, whatever the
        // signature bytes are.
        let mut identity_key = [0u8; 32];
        identity_key[0] = 1;
        assert!(!verify_strict_ed25519(
            &identity_key,
            b"anything",
            &[0u8; 64],
        ));
        // Small-order R (identity) under an honest key.
        let signer = keypair();
        let public = signer.verifying_key().to_bytes();
        let mut signature = signer.sign(b"message").to_bytes();
        signature[..32].copy_from_slice(&identity_key);
        assert!(!verify_strict_ed25519(&public, b"message", &signature));
    }

    #[test]
    fn pkarr_packet_strict_accepts_genuine_and_rejects_tamper() {
        let signer = keypair();
        let public = signer.verifying_key().to_bytes();
        let timestamp: u64 = 1_700_000_000_000_000;
        let dns = b"fake-dns-packet";
        let mut signable = format!("3:seqi{timestamp}e1:v{}:", dns.len()).into_bytes();
        signable.extend_from_slice(dns);
        let mut packet = Vec::new();
        packet.extend_from_slice(&public);
        packet.extend_from_slice(&signer.sign(&signable).to_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(dns);
        assert!(verify_pkarr_packet_strict(&packet, &public));
        // Tampered DNS tail and wrong expected key both fail.
        let mut tampered = packet.clone();
        *tampered.last_mut().expect("packet non-empty") ^= 1;
        assert!(!verify_pkarr_packet_strict(&tampered, &public));
        let other = SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(!verify_pkarr_packet_strict(&packet, &other));
        // Truncated header never panics, just fails.
        assert!(!verify_pkarr_packet_strict(&packet[..50], &public));
    }
}
