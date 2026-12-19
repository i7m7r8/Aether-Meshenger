//! BLAKE3 hashing, fingerprints and safety numbers.

/// BLAKE3 hash of `data`, hex-encoded (64 chars).
#[must_use]
pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Fingerprint of a public key: `BLAKE3(public_bytes)`, hex-encoded.
///
/// A peer's identity is this fingerprint. Two peers compare safety numbers
/// (derived from both fingerprints) out of band to detect impersonation.
#[must_use]
pub fn fingerprint_hex(public_bytes: &[u8]) -> String {
    blake3_hex(public_bytes)
}

/// Safety number for two fingerprints: 60 decimal digits, grouped in
/// 5 groups of 12, as in Signal. It is derived deterministically from
/// `BLAKE3(local_fingerprint || remote_fingerprint)`.
///
/// This is a display value only; it is not a secret.
#[must_use]
pub fn safety_number(local_fingerprint: &str, remote_fingerprint: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(local_fingerprint.as_bytes());
    hasher.update(remote_fingerprint.as_bytes());
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    // Turn 32 bytes into 60 decimal digits: take 5 chunks of 6 bytes,
    // interpret each as a big-endian integer mod 10^12.
    let mut groups = Vec::with_capacity(5);
    for chunk in bytes.chunks(6).take(5) {
        let mut value: u64 = 0;
        for &b in chunk {
            value = (value << 8) | u64::from(b);
        }
        groups.push(format!("{:012}", value % 1_000_000_000_000));
    }
    groups.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable_and_hex() {
        assert_eq!(fingerprint_hex(b"hello"), fingerprint_hex(b"hello"));
        assert_eq!(fingerprint_hex(b"hello").len(), 64);
        assert_ne!(fingerprint_hex(b"hello"), fingerprint_hex(b"world"));
    }

    #[test]
    fn safety_number_is_60_digits() {
        let s = safety_number("aaaa", "bbbb");
        let digits: String = s.chars().filter(char::is_ascii_digit).collect();
        assert_eq!(digits.len(), 60);
        assert_eq!(s.split(' ').count(), 5);
    }
}
