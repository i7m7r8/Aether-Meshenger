//! Hybrid signatures: ML-DSA-65 (FIPS 204, `dilithium3`) + Ed25519.
//!
//! A message is signed with both schemes and verification requires both
//! signatures to be valid. Serialised public keys are
//! `ed25519_public (32 bytes) || dilithium3_public (1952 bytes)`.
//! Serialised signatures are
//! `ed25519_signature (64 bytes) || dilithium3_signature`.

use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use pqcrypto_dilithium::dilithium3::{
    self, DetachedSignature as MlDsaSignature, PublicKey as MlDsaPublicKey,
    SecretKey as MlDsaSecretKey,
};
use pqcrypto_traits::sign::{
    DetachedSignature as SignDetachedSignature, PublicKey as SignPublicKey,
    SecretKey as SignSecretKey,
};
use rand::rngs::OsRng;

use crate::{CryptoError, Result};

/// Lengths from the underlying schemes (checked at runtime, not assumed).
const ED25519_PK_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;

/// A hybrid verifying (public) key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridVerifyingKey {
    /// Ed25519 verifying key bytes.
    pub ed25519: [u8; 32],
    /// ML-DSA-65 verifying key bytes.
    pub mldsa: Vec<u8>,
}

impl HybridVerifyingKey {
    /// Serialise as `ed25519 || mldsa`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.ed25519.to_vec();
        out.extend_from_slice(&self.mldsa);
        out
    }

    /// Parse from [`HybridVerifyingKey::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mldsa_len = dilithium3::public_key_bytes();
        if bytes.len() != ED25519_PK_LEN + mldsa_len {
            return Err(CryptoError::InvalidInput(format!(
                "hybrid verifying key must be {} bytes, got {}",
                ED25519_PK_LEN + mldsa_len,
                bytes.len()
            )));
        }
        let mut ed25519 = [0u8; 32];
        ed25519.copy_from_slice(&bytes[..ED25519_PK_LEN]);
        Ok(Self {
            ed25519,
            mldsa: bytes[ED25519_PK_LEN..].to_vec(),
        })
    }
}

/// A hybrid signature: Ed25519 signature + ML-DSA-65 detached signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridSignature {
    /// Ed25519 signature bytes.
    pub ed25519: [u8; 64],
    /// ML-DSA-65 detached signature bytes.
    pub mldsa: Vec<u8>,
}

impl HybridSignature {
    /// Serialise as `ed25519 || mldsa`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.ed25519.to_vec();
        out.extend_from_slice(&self.mldsa);
        out
    }

    /// Parse from [`HybridSignature::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mldsa_len = dilithium3::signature_bytes();
        if bytes.len() != ED25519_SIG_LEN + mldsa_len {
            return Err(CryptoError::InvalidInput(format!(
                "hybrid signature must be {} bytes, got {}",
                ED25519_SIG_LEN + mldsa_len,
                bytes.len()
            )));
        }
        let mut ed25519 = [0u8; 64];
        ed25519.copy_from_slice(&bytes[..ED25519_SIG_LEN]);
        Ok(Self {
            ed25519,
            mldsa: bytes[ED25519_SIG_LEN..].to_vec(),
        })
    }
}

/// A hybrid signing keypair.
pub struct HybridSigningKeypair {
    ed25519: SigningKey,
    mldsa_public: MlDsaPublicKey,
    mldsa_secret: MlDsaSecretKey,
}

impl HybridSigningKeypair {
    /// Generate a fresh keypair.
    pub fn generate() -> Self {
        let ed25519 = SigningKey::generate(&mut OsRng);
        let (mldsa_public, mldsa_secret) = dilithium3::keypair();
        Self {
            ed25519,
            mldsa_public,
            mldsa_secret,
        }
    }

    /// Public half.
    #[must_use]
    pub fn verifying_key(&self) -> HybridVerifyingKey {
        HybridVerifyingKey {
            ed25519: self.ed25519.verifying_key().to_bytes(),
            mldsa: self.mldsa_public.as_bytes().to_vec(),
        }
    }

    /// Ed25519 secret key bytes (store encrypted, never transmit).
    #[must_use]
    pub fn ed25519_secret_bytes(&self) -> [u8; 32] {
        self.ed25519.to_bytes()
    }

    /// ML-DSA secret material in the restorable encoding understood by
    /// [`HybridSigningKeypair::from_secret_bytes`]: the raw secret key
    /// followed by the public key.
    ///
    /// The public key is included because it cannot be derived from the
    /// ML-DSA secret key alone: the secret key holds rho, s1, s2 and t0,
    /// while the public key's t1 is not stored in it (verified against
    /// the `pqcrypto-dilithium` key layout: only the 32-byte rho is
    /// shared between the two).
    #[must_use]
    pub fn mldsa_secret_bytes(&self) -> Vec<u8> {
        let mut out = self.mldsa_secret.as_bytes().to_vec();
        out.extend_from_slice(self.mldsa_public.as_bytes());
        out
    }

    /// Restore a keypair from secret bytes produced by
    /// [`HybridSigningKeypair::ed25519_secret_bytes`] and
    /// [`HybridSigningKeypair::mldsa_secret_bytes`].
    ///
    /// `mldsa_secret` must be the restorable encoding: the raw ML-DSA
    /// secret key followed by the ML-DSA public key. A bare secret key
    /// is rejected, because the public key cannot be recovered from it.
    ///
    /// # Errors
    ///
    /// Returns an error if either input has the wrong length or format.
    pub fn from_secret_bytes(ed25519_secret: [u8; 32], mldsa_secret: Vec<u8>) -> Result<Self> {
        let expected = dilithium3::secret_key_bytes() + dilithium3::public_key_bytes();
        if mldsa_secret.len() != expected {
            return Err(CryptoError::InvalidInput(format!(
                "ML-DSA restorable secret must be {expected} bytes (secret + public), got {}",
                mldsa_secret.len()
            )));
        }
        let mldsa_secret = mldsa_secret.into_boxed_slice();
        let (secret_bytes, public_bytes) = mldsa_secret.split_at(dilithium3::secret_key_bytes());
        let ed25519 = SigningKey::from_bytes(&ed25519_secret);
        let mldsa_secret = MlDsaSecretKey::from_bytes(secret_bytes)
            .map_err(|e| CryptoError::InvalidInput(format!("invalid ML-DSA secret key: {e}")))?;
        let mldsa_public = MlDsaPublicKey::from_bytes(public_bytes)
            .map_err(|e| CryptoError::InvalidInput(format!("invalid ML-DSA public key: {e}")))?;
        Ok(Self {
            ed25519,
            mldsa_public,
            mldsa_secret,
        })
    }

    /// Sign `message` with both schemes.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> HybridSignature {
        let ed_sig = self.ed25519.sign(message);
        let ml_sig = dilithium3::detached_sign(message, &self.mldsa_secret);
        HybridSignature {
            ed25519: ed_sig.to_bytes(),
            mldsa: ml_sig.as_bytes().to_vec(),
        }
    }

    /// Verify a hybrid signature. Both halves must verify.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn verify(
        public: &HybridVerifyingKey,
        message: &[u8],
        signature: &HybridSignature,
    ) -> Result<()> {
        let ed_pk = VerifyingKey::from_bytes(&public.ed25519)
            .map_err(|e| CryptoError::InvalidInput(format!("invalid Ed25519 key: {e}")))?;
        let ed_sig = EdSignature::from_bytes(&signature.ed25519);
        ed_pk
            .verify(message, &ed_sig)
            .map_err(|_| CryptoError::VerificationFailed("Ed25519 verification failed".into()))?;
        let ml_pk = MlDsaPublicKey::from_bytes(&public.mldsa)
            .map_err(|e| CryptoError::InvalidInput(format!("invalid ML-DSA public key: {e}")))?;
        let ml_sig = MlDsaSignature::from_bytes(&signature.mldsa)
            .map_err(|e| CryptoError::InvalidInput(format!("invalid ML-DSA signature: {e}")))?;
        dilithium3::verify_detached_signature(&ml_sig, message, &ml_pk)
            .map_err(|_| CryptoError::VerificationFailed("ML-DSA verification failed".into()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_sign_round_trip_and_tamper() {
        let kp = HybridSigningKeypair::generate();
        let pk = kp.verifying_key();
        let sig = kp.sign(b"aether identity proof");
        assert!(HybridSigningKeypair::verify(&pk, b"aether identity proof", &sig).is_ok());
        assert!(HybridSigningKeypair::verify(&pk, b"tampered", &sig).is_err());
        let rt = HybridVerifyingKey::from_bytes(&pk.to_bytes()).unwrap();
        assert_eq!(rt, pk);
        let rt_sig = HybridSignature::from_bytes(&sig.to_bytes()).unwrap();
        assert_eq!(rt_sig, sig);
    }

    #[test]
    fn signing_keypair_restores_from_secret_bytes() {
        let kp = HybridSigningKeypair::generate();
        let pk = kp.verifying_key();
        let restored = HybridSigningKeypair::from_secret_bytes(
            kp.ed25519_secret_bytes(),
            kp.mldsa_secret_bytes(),
        )
        .unwrap();
        assert_eq!(restored.verifying_key(), pk);
        // The restored keypair signs, and the signature verifies
        // against the original public key.
        let sig = restored.sign(b"restored keypair signs");
        assert!(HybridSigningKeypair::verify(&pk, b"restored keypair signs", &sig).is_ok());
    }

    #[test]
    fn signing_keypair_rejects_bare_mldsa_secret() {
        let kp = HybridSigningKeypair::generate();
        // A bare 4032-byte ML-DSA secret key (no public key appended)
        // cannot be restored: the public key is not recoverable from it.
        let bare = kp.mldsa_secret_bytes()[..dilithium3::secret_key_bytes()].to_vec();
        assert_eq!(bare.len(), dilithium3::secret_key_bytes());
        assert!(HybridSigningKeypair::from_secret_bytes(kp.ed25519_secret_bytes(), bare).is_err());
    }
}
