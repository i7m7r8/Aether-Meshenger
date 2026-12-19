//! Hybrid KEM: ML-KEM-768 (FIPS 203) + X25519.
//!
//! The shared secret is `BLAKE3(mlkem_shared_secret || x25519_shared_secret)`.
//! An attacker would need to break both the post-quantum KEM *and* the
//! classical ECDH to recover it. ML-KEM-768 is the NIST level-3 parameter
//! set (`kyber768` in `pqcrypto-kyber`).

use pqcrypto_kyber::kyber768::{
    self, Ciphertext as MlKemCiphertext, PublicKey as MlKemPublicKey, SecretKey as MlKemSecretKey,
    SharedSecret as MlKemSharedSecret,
};
use pqcrypto_traits::kem::{
    Ciphertext as KemCiphertext, PublicKey as KemPublicKey, SecretKey as KemSecretKey,
    SharedSecret as KemSharedSecret,
};
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::{blake3_hex, CryptoError, Result};

/// Offset of the ML-KEM-768 public key inside the ML-KEM-768 secret key
/// (`PQClean` layout: 1152-byte IND-CPA secret, then the 1184-byte public
/// key, then the 32-byte hash of the public key and the 32-byte implicit
/// rejection value; verified empirically against `pqcrypto-kyber`).
const MLKEM_SECRET_PUBLIC_OFFSET: usize = 1152;
#[derive(Clone, Debug)]
pub struct HybridKemPublicKey {
    /// ML-KEM-768 public key bytes (`kyber768::public_key_bytes()`).
    pub mlkem: Vec<u8>,
    /// X25519 public key bytes (32).
    pub x25519: [u8; 32],
}

impl HybridKemPublicKey {
    /// Serialise as `mlkem_bytes || x25519_bytes`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.mlkem.clone();
        out.extend_from_slice(&self.x25519);
        out
    }

    /// Parse from [`HybridKemPublicKey::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mlkem_len = kyber768::public_key_bytes();
        if bytes.len() != mlkem_len + 32 {
            return Err(CryptoError::InvalidInput(format!(
                "hybrid KEM public key must be {} bytes, got {}",
                mlkem_len + 32,
                bytes.len()
            )));
        }
        let mut x25519 = [0u8; 32];
        x25519.copy_from_slice(&bytes[mlkem_len..]);
        Ok(Self {
            mlkem: bytes[..mlkem_len].to_vec(),
            x25519,
        })
    }
}

/// A hybrid KEM keypair. The secret half must be stored encrypted at rest
/// (see `aether-store`); it is never sent over the network.
pub struct HybridKemKeypair {
    mlkem_public: MlKemPublicKey,
    mlkem_secret: MlKemSecretKey,
    x25519_secret: StaticSecret,
    x25519_public: X25519PublicKey,
}

impl HybridKemKeypair {
    /// Generate a fresh keypair.
    #[must_use]
    pub fn generate() -> Self {
        let (mlkem_public, mlkem_secret) = kyber768::keypair();
        let x25519_secret = StaticSecret::random_from_rng(OsRng);
        let x25519_public = X25519PublicKey::from(&x25519_secret);
        Self {
            mlkem_public,
            mlkem_secret,
            x25519_secret,
            x25519_public,
        }
    }

    /// Public half.
    #[must_use]
    pub fn public_key(&self) -> HybridKemPublicKey {
        HybridKemPublicKey {
            mlkem: self.mlkem_public.as_bytes().to_vec(),
            x25519: *self.x25519_public.as_bytes(),
        }
    }

    /// Serialised ML-KEM secret key bytes (store encrypted, never transmit).
    #[must_use]
    pub fn mlkem_secret_bytes(&self) -> Vec<u8> {
        self.mlkem_secret.as_bytes().to_vec()
    }

    /// X25519 secret key bytes (store encrypted, never transmit).
    #[must_use]
    pub fn x25519_secret_bytes(&self) -> [u8; 32] {
        self.x25519_secret.to_bytes()
    }

    /// This side's X25519 static secret, used as the Noise IK static
    /// key for a session handshake (see `noise.rs`): the peer knows
    /// the matching public half from our hybrid KEM public key
    /// (`HybridKemPublicKey::x25519`), so no separate static-key
    /// exchange is needed. The secret itself is never transmitted.
    #[must_use]
    pub fn x25519_static_secret(&self) -> StaticSecret {
        self.x25519_secret.clone()
    }

    /// Restore a keypair from secret bytes produced by
    /// [`HybridKemKeypair::mlkem_secret_bytes`] and
    /// [`HybridKemKeypair::x25519_secret_bytes`].
    ///
    /// Both public halves are recovered from the secrets: the ML-KEM
    /// public key is embedded in the ML-KEM secret key (see
    /// `MLKEM_SECRET_PUBLIC_OFFSET`), and the X25519 public key is
    /// derived from the X25519 secret.
    ///
    /// # Errors
    ///
    /// Returns an error if either input has the wrong length or format.
    pub fn from_secret_bytes(mlkem_secret: Vec<u8>, x25519_secret: [u8; 32]) -> Result<Self> {
        if mlkem_secret.len() != kyber768::secret_key_bytes() {
            return Err(CryptoError::InvalidInput(format!(
                "ML-KEM secret key must be {} bytes, got {}",
                kyber768::secret_key_bytes(),
                mlkem_secret.len()
            )));
        }
        let mlkem_secret = mlkem_secret.into_boxed_slice();
        let mlkem_secret_key = MlKemSecretKey::from_bytes(&mlkem_secret)
            .map_err(|e| CryptoError::InvalidInput(format!("invalid ML-KEM secret key: {e}")))?;
        let public_start = MLKEM_SECRET_PUBLIC_OFFSET;
        let public_end = public_start + kyber768::public_key_bytes();
        let mlkem_public = MlKemPublicKey::from_bytes(&mlkem_secret[public_start..public_end])
            .map_err(|e| CryptoError::InvalidInput(format!("invalid ML-KEM public key: {e}")))?;
        let x25519_secret = StaticSecret::from(x25519_secret);
        let x25519_public = X25519PublicKey::from(&x25519_secret);
        Ok(Self {
            mlkem_public,
            mlkem_secret: mlkem_secret_key,
            x25519_secret,
            x25519_public,
        })
    }

    /// Encapsulate to `public`: returns `(shared_secret_32, ciphertext)`.
    ///
    /// Ciphertext layout is `mlkem_ciphertext || x25519_ephemeral_public`.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn encapsulate(public: &HybridKemPublicKey) -> Result<([u8; 32], Vec<u8>)> {
        let mlkem_pk = MlKemPublicKey::from_bytes(&public.mlkem)
            .map_err(|e| CryptoError::InvalidInput(format!("invalid ML-KEM public key: {e}")))?;
        let (mlkem_ss, mlkem_ct) = kyber768::encapsulate(&mlkem_pk);
        let ephemeral = x25519_dalek::EphemeralSecret::random_from_rng(OsRng);
        let ephemeral_public = X25519PublicKey::from(&ephemeral);
        let peer_pk = X25519PublicKey::from(public.x25519);
        let x_ss = ephemeral.diffie_hellman(&peer_pk);
        Ok((combine(&mlkem_ss, x_ss.as_bytes()), {
            let mut ct = mlkem_ct.as_bytes().to_vec();
            ct.extend_from_slice(ephemeral_public.as_bytes());
            ct
        }))
    }

    /// Decapsulate a ciphertext produced by [`HybridKemKeypair::encapsulate`].
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; 32]> {
        let mlkem_len = kyber768::ciphertext_bytes();
        if ciphertext.len() != mlkem_len + 32 {
            return Err(CryptoError::InvalidInput(format!(
                "hybrid KEM ciphertext must be {} bytes, got {}",
                mlkem_len + 32,
                ciphertext.len()
            )));
        }
        let mlkem_ct = MlKemCiphertext::from_bytes(&ciphertext[..mlkem_len])
            .map_err(|e| CryptoError::InvalidInput(format!("invalid ML-KEM ciphertext: {e}")))?;
        let mlkem_ss = kyber768::decapsulate(&mlkem_ct, &self.mlkem_secret);
        let ephemeral_public = X25519PublicKey::from(
            <[u8; 32]>::try_from(&ciphertext[mlkem_len..])
                .map_err(|_| CryptoError::InvalidInput("bad ephemeral key".to_string()))?,
        );
        let x_ss = self.x25519_secret.diffie_hellman(&ephemeral_public);
        Ok(combine(&mlkem_ss, x_ss.as_bytes()))
    }
}

fn combine(mlkem_ss: &MlKemSharedSecret, x_ss: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(mlkem_ss.as_bytes());
    hasher.update(x_ss);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

/// Fingerprint helper used by `identity.rs`.
#[must_use]
pub fn fingerprint(public: &HybridKemPublicKey) -> String {
    blake3_hex(&public.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_kem_round_trip() {
        let kp = HybridKemKeypair::generate();
        let pk = kp.public_key();
        let (ss1, ct) = HybridKemKeypair::encapsulate(&pk).unwrap();
        let ss2 = kp.decapsulate(&ct).unwrap();
        assert_eq!(ss1, ss2);
        assert_eq!(
            HybridKemPublicKey::from_bytes(&pk.to_bytes())
                .unwrap()
                .mlkem,
            pk.mlkem
        );
    }

    #[test]
    fn hybrid_kem_restores_from_secret_bytes() {
        let kp = HybridKemKeypair::generate();
        let pk = kp.public_key();
        let restored =
            HybridKemKeypair::from_secret_bytes(kp.mlkem_secret_bytes(), kp.x25519_secret_bytes())
                .unwrap();
        assert_eq!(restored.public_key().to_bytes(), pk.to_bytes());
        // The restored keypair decapsulates what was encapsulated to it.
        let (ss1, ct) = HybridKemKeypair::encapsulate(&pk).unwrap();
        let ss2 = restored.decapsulate(&ct).unwrap();
        assert_eq!(ss1, ss2);
        assert!(HybridKemKeypair::from_secret_bytes(vec![0u8; 10], [0u8; 32]).is_err());
    }
}
