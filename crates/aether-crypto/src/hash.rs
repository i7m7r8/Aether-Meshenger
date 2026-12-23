//! BLAKE3 hashing, fingerprints and safety numbers.

/// BLAKE3 hash of `data`, hex-encoded (64 chars).
#[must_use]
pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Keyed BLAKE3 hash of `data`, hex-encoded (64 chars).
///
/// For index keys over small, guessable inputs (the store's
/// substring-search trigrams): a plain hash of a 3-character
/// string is dictionary-reversible by anyone holding the
/// database file, and overlapping trigrams would reconstruct
/// the text. Keying the hash with a store-derived subkey
/// means the index reveals nothing without that key.
#[must_use]
pub fn blake3_keyed_hex(key: &[u8; 32], data: &[u8]) -> String {
    blake3::keyed_hash(key, data).to_hex().to_string()
}

/// BLAKE3 hash of everything readable from `reader`,
/// hex-encoded, streamed in 64 KiB blocks so hashing a
/// multi-gigabyte file never buffers it in RAM.
///
/// # Errors
/// Returns the reader's I/O error unchanged.
pub fn blake3_hex_reader(mut reader: impl std::io::Read) -> std::io::Result<String> {
    let mut hasher = Blake3Hasher::new();
    let mut buf = vec![0u8; 64 * 1024].into_boxed_slice();
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finalize_hex())
}

/// Incremental BLAKE3 hasher for streaming copies: hash bytes as
/// they pass through a bounded buffer (backup export/import,
/// file transfer) instead of buffering or re-reading the whole
/// file to verify it.
#[derive(Clone)]
pub struct Blake3Hasher {
    inner: blake3::Hasher,
}

impl Blake3Hasher {
    /// A fresh hasher with nothing fed yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: blake3::Hasher::new(),
        }
    }

    /// Feed the next block of bytes.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// The hex digest of everything fed so far.
    #[must_use]
    pub fn finalize_hex(&self) -> String {
        self.inner.finalize().to_hex().to_string()
    }
}

impl Default for Blake3Hasher {
    fn default() -> Self {
        Self::new()
    }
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
/// 5 groups of 12, as in Signal.
///
/// Symmetric (audit C2): the two fingerprints are sorted before hashing,
/// so Alice and Bob compute the *same* number regardless of which side
/// passes its own fingerprint first — `safety_number(a, b)` always
/// equals `safety_number(b, a)`. Derivation is domain-separated
/// (BLAKE3 derive-key mode, context `aether safety number v2`) and each
/// fingerprint is length-prefixed, so no concatenation ambiguity exists.
/// Digits come from 40 XOF bytes: five disjoint 8-byte chunks, each
/// reduced mod 10^12 (bias below 2^-24, negligible).
///
/// This is a display value only; it is not a secret. The v2 derivation
/// changes every displayed number versus the old order-dependent v1;
/// peers must both be on v2 to compare.
#[must_use]
pub fn safety_number(fingerprint_a: &str, fingerprint_b: &str) -> String {
    let (lo, hi) = if fingerprint_a <= fingerprint_b {
        (fingerprint_a, fingerprint_b)
    } else {
        (fingerprint_b, fingerprint_a)
    };
    let mut hasher = blake3::Hasher::new_derive_key("aether safety number v2");
    for fingerprint in [lo, hi] {
        hasher.update(
            &u64::try_from(fingerprint.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        hasher.update(fingerprint.as_bytes());
    }
    let mut xof = [0u8; 40];
    hasher.finalize_xof().fill(&mut xof);
    let mut groups = Vec::with_capacity(5);
    for chunk in xof.chunks_exact(8) {
        let value = u64::from_be_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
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
    fn keyed_hash_depends_on_key_and_is_not_the_plain_hash() {
        let a = blake3_keyed_hex(&[1u8; 32], b"hel");
        assert_eq!(a, blake3_keyed_hex(&[1u8; 32], b"hel"));
        assert_eq!(a.len(), 64);
        assert_ne!(a, blake3_keyed_hex(&[2u8; 32], b"hel"));
        assert_ne!(a, blake3_hex(b"hel"));
    }

    #[test]
    fn safety_number_is_60_digits() {
        let s = safety_number("aaaa", "bbbb");
        let digits: String = s.chars().filter(char::is_ascii_digit).collect();
        assert_eq!(digits.len(), 60);
        assert_eq!(s.split(' ').count(), 5);
    }

    /// Audit C2 regression: both peers must see the same number no
    /// matter who is "local". The old `BLAKE3(local || remote)`
    /// derivation failed this for every pair.
    #[test]
    fn safety_number_is_symmetric() {
        let a = fingerprint_hex(b"alice identity");
        let b = fingerprint_hex(b"bob identity");
        assert_eq!(safety_number(&a, &b), safety_number(&b, &a));
        assert_eq!(safety_number("aaaa", "bbbb"), safety_number("bbbb", "aaaa"));
        // Same fingerprint on both sides (self-comparison) is stable.
        assert_eq!(safety_number(&a, &a), safety_number(&a, &a));
        // A different peer gives a different number.
        let c = fingerprint_hex(b"mallory identity");
        assert_ne!(safety_number(&a, &b), safety_number(&a, &c));
    }
}
