//! ChaCha20-Poly1305 AEAD and HKDF-SHA-256 key derivation.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand::{TryRng, rngs::SysRng};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::CryptoError;

/// AEAD errors.
pub type AeadError = CryptoError;

/// Derive a 32-byte key from input key material.
///
/// `salt` may be empty; `info` binds the key to its purpose
/// (for example `b"aether message key v1"`).
#[must_use]
pub fn derive_key(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    // `expand` only fails for an over-long output; 32 bytes cannot fail.
    let _ = hk.expand(info, &mut *out);
    out
}

/// Encrypt `plaintext` under `key`, binding `associated_data` (AAD).
///
/// Output is `nonce (12 bytes) || ciphertext || tag (16 bytes)`.
/// The nonce is fresh random per call; never reuse a nonce with a key.
/// Random 96-bit nonces bound safe use to roughly 2^32 messages
/// per key (birthday bound); ratchet message keys are unique per
/// message and header keys rekey at 100, but a direct caller with
/// a long-lived key must rotate well before that count.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn encrypt(
    key: &[u8; 32],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    let mut nonce_bytes = [0u8; 12];
    SysRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|e| CryptoError::Other(format!("OS random source unavailable: {e}")))?;
    let nonce = Nonce::from(nonce_bytes);
    let mut ciphertext = cipher
        .encrypt(
            &nonce,
            chacha20poly1305::aead::Payload {
                msg: plaintext,
                aad: associated_data,
            },
        )
        .map_err(|e| CryptoError::Other(e.to_string()))?;
    let mut out = nonce_bytes.to_vec();
    out.append(&mut ciphertext);
    Ok(out)
}

/// Decrypt output produced by [`encrypt`].
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn decrypt(
    key: &[u8; 32],
    ciphertext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, AeadError> {
    if ciphertext.len() < 12 + 16 {
        return Err(CryptoError::InvalidInput(
            "ciphertext too short for nonce + tag".to_string(),
        ));
    }
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    let (nonce_bytes, body) = ciphertext.split_at(12);
    let nonce = Nonce::try_from(nonce_bytes)
        .map_err(|_| CryptoError::InvalidInput("ciphertext nonce must be 12 bytes".to_string()))?;
    cipher
        .decrypt(
            &nonce,
            chacha20poly1305::aead::Payload {
                msg: body,
                aad: associated_data,
            },
        )
        .map_err(|_| CryptoError::VerificationFailed("AEAD authentication failed".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper_detection() {
        let key = derive_key(b"shared secret", b"salt", b"aether test v1");
        let ct = encrypt(&key, b"hello aether", b"header").unwrap();
        assert_eq!(decrypt(&key, &ct, b"header").unwrap(), b"hello aether");
        // Tamper with the last byte: authentication must fail.
        let mut bad = ct.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(decrypt(&key, &bad, b"header").is_err());
        // Wrong AAD must also fail.
        assert!(decrypt(&key, &ct, b"other header").is_err());
    }
}
