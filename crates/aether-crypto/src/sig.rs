//! Hybrid signatures: ML-DSA-65 (FIPS 204) + Ed25519.
//!
//! ML-DSA-65 via `RustCrypto` `ml-dsa` (audit C4: the previous
//! `pqcrypto-dilithium` `dilithium3` was pre-standard Dilithium,
//! unmaintained, and carried a known AVX2 verifier bug). Wire sizes
//! are unchanged: public key 1952 bytes, signature 3309 bytes. The
//! stored secret is now the 32-byte ML-DSA seed, not the expanded
//! secret+public pair; old encodings are rejected.
//!
//! A message is signed with both schemes and verification requires
//! both signatures to be valid. Both halves are domain-separated
//! (audit M2): ML-DSA signs with FIPS 204 context
//! `aether hybrid signature v2`, Ed25519 signs the same tag prefixed
//! to the message, and Ed25519 verification is `verify_strict`.
//! Serialised public keys are
//! `ed25519_public (32 bytes) || mldsa65_public (1952 bytes)`.
//! Serialised signatures are
//! `ed25519_signature (64 bytes) || mldsa65_signature (3309 bytes)`.

use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, VerifyingKey};
use ml_dsa::{
    Generate, Keypair, MlDsa65, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zeroize::Zeroizing;

use crate::{CryptoError, Result};

/// Domain-separation tag for both signature halves (audit M2). Used
/// as the FIPS 204 context string (must be <= 255 bytes) and as an
/// Ed25519 message prefix.
const SIGNATURE_CONTEXT: &[u8] = b"aether hybrid signature v2";

/// Lengths from the underlying schemes.
const ED25519_PK_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;
/// ML-DSA-65 verifying (public) key length in bytes.
pub const MLDSA_PUBLIC_KEY_LEN: usize = 1952;
/// ML-DSA-65 signature length in bytes.
pub const MLDSA_SIGNATURE_LEN: usize = 3309;
/// ML-DSA-65 seed (stored secret) length in bytes.
pub const MLDSA_SEED_LEN: usize = 32;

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
    /// Returns an error if the length is wrong.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ED25519_PK_LEN + MLDSA_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidInput(format!(
                "hybrid verifying key must be {} bytes, got {}",
                ED25519_PK_LEN + MLDSA_PUBLIC_KEY_LEN,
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

/// A hybrid signature: Ed25519 signature + ML-DSA-65 signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridSignature {
    /// Ed25519 signature bytes.
    pub ed25519: [u8; 64],
    /// ML-DSA-65 signature bytes.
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
    /// Returns an error if the length is wrong.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ED25519_SIG_LEN + MLDSA_SIGNATURE_LEN {
            return Err(CryptoError::InvalidInput(format!(
                "hybrid signature must be {} bytes, got {}",
                ED25519_SIG_LEN + MLDSA_SIGNATURE_LEN,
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
    mldsa: MlDsaSigningKey<MlDsa65>,
}

impl std::fmt::Debug for HybridSigningKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridSigningKeypair")
            .field("ed25519", &"[redacted]")
            .field("mldsa", &"[redacted]")
            .finish()
    }
}

impl HybridSigningKeypair {
    /// Generate a fresh keypair.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            ed25519: SigningKey::generate(&mut UnwrapErr(SysRng)),
            mldsa: MlDsaSigningKey::<MlDsa65>::generate(),
        }
    }

    /// Public half.
    #[must_use]
    pub fn verifying_key(&self) -> HybridVerifyingKey {
        HybridVerifyingKey {
            ed25519: self.ed25519.verifying_key().to_bytes(),
            mldsa: self.mldsa.verifying_key().encode().to_vec(),
        }
    }

    /// Ed25519 secret key bytes (store encrypted, never transmit).
    #[must_use]
    pub fn ed25519_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.ed25519.to_bytes())
    }

    /// ML-DSA secret material: the 32-byte seed (store encrypted,
    /// never transmit). The public key is re-derived from the seed on
    /// restore, so it is not stored separately.
    #[must_use]
    pub fn mldsa_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.mldsa.to_seed().to_vec())
    }

    /// Restore a keypair from secret bytes produced by
    /// [`HybridSigningKeypair::ed25519_secret_bytes`] and
    /// [`HybridSigningKeypair::mldsa_secret_bytes`] (the 32-byte
    /// seed). Pre-C4 expanded secret+public encodings are rejected:
    /// those identities must regenerate.
    ///
    /// # Errors
    ///
    /// Returns an error if the ML-DSA seed has the wrong length.
    #[expect(clippy::needless_pass_by_value)] // owned-buffer API kept for callers
    pub fn from_secret_bytes(
        ed25519_secret: Zeroizing<[u8; 32]>,
        mldsa_seed: Zeroizing<Vec<u8>>,
    ) -> Result<Self> {
        let seed = ml_dsa::Seed::try_from(mldsa_seed.as_slice()).map_err(|_| {
            CryptoError::InvalidInput(format!(
                "ML-DSA secret seed must be {MLDSA_SEED_LEN} bytes, got {}",
                mldsa_seed.len()
            ))
        })?;
        Ok(Self {
            ed25519: SigningKey::from_bytes(&ed25519_secret),
            mldsa: MlDsaSigningKey::<MlDsa65>::from_seed(&seed),
        })
    }

    /// Sign `message` with both schemes (domain-separated, see the
    /// module docs). ML-DSA uses the FIPS 204 hedged randomized
    /// variant with our context string and OS randomness, so a
    /// fault or repeated-message observation does not reuse the
    /// deterministic signing nonce derivation.
    ///
    /// # Panics
    ///
    /// Panics only if ML-DSA signing fails internally (OS random
    /// source unavailable, or rejection sampling exhausts), which
    /// the fixed in-limit context string cannot cause.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> HybridSignature {
        let ed_sig = self.ed25519.sign(&ed25519_signed_bytes(message));
        let ml_sig = self
            .mldsa
            .expanded_key()
            .sign_randomized(message, SIGNATURE_CONTEXT, &mut UnwrapErr(SysRng))
            .expect("hedged ML-DSA signing with OS randomness");
        HybridSignature {
            ed25519: ed_sig.to_bytes(),
            mldsa: ml_sig.encode().to_vec(),
        }
    }

    /// Verify a hybrid signature. Both halves must verify.
    ///
    /// # Errors
    ///
    /// Returns an error if either half is malformed or fails
    /// verification.
    pub fn verify(
        public: &HybridVerifyingKey,
        message: &[u8],
        signature: &HybridSignature,
    ) -> Result<()> {
        let ed_pk = VerifyingKey::from_bytes(&public.ed25519)
            .map_err(|e| CryptoError::InvalidInput(format!("invalid Ed25519 key: {e}")))?;
        let ed_sig = EdSignature::from_bytes(&signature.ed25519);
        ed_pk
            .verify_strict(&ed25519_signed_bytes(message), &ed_sig)
            .map_err(|_| CryptoError::VerificationFailed("Ed25519 verification failed".into()))?;
        let encoded_vk = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(public.mldsa.as_slice())
            .map_err(|_| {
                CryptoError::InvalidInput(format!(
                    "ML-DSA public key must be {MLDSA_PUBLIC_KEY_LEN} bytes, got {}",
                    public.mldsa.len()
                ))
            })?;
        let ml_pk = MlDsaVerifyingKey::<MlDsa65>::decode(&encoded_vk);
        let ml_sig = MlDsaSignature::<MlDsa65>::try_from(signature.mldsa.as_slice())
            .map_err(|_| CryptoError::InvalidInput("invalid ML-DSA signature encoding".into()))?;
        if ml_pk.verify_with_context(message, SIGNATURE_CONTEXT, &ml_sig) {
            Ok(())
        } else {
            Err(CryptoError::VerificationFailed(
                "ML-DSA verification failed".into(),
            ))
        }
    }
}

/// Bytes the Ed25519 half actually signs: domain tag, NUL separator,
/// message (audit M2).
fn ed25519_signed_bytes(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGNATURE_CONTEXT.len() + 1 + message.len());
    out.extend_from_slice(SIGNATURE_CONTEXT);
    out.push(0);
    out.extend_from_slice(message);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_sign_round_trip_and_tamper() {
        let kp = HybridSigningKeypair::generate();
        let pk = kp.verifying_key();
        assert_eq!(pk.mldsa.len(), 1952);
        assert_eq!(pk.to_bytes().len(), 32 + 1952);
        let sig = kp.sign(b"aether identity proof");
        assert_eq!(sig.mldsa.len(), 3309);
        assert_eq!(sig.to_bytes().len(), 64 + 3309);
        assert!(HybridSigningKeypair::verify(&pk, b"aether identity proof", &sig).is_ok());
        assert!(HybridSigningKeypair::verify(&pk, b"tampered", &sig).is_err());
        let mut bad_ml = sig.clone();
        bad_ml.mldsa[100] ^= 1;
        assert!(HybridSigningKeypair::verify(&pk, b"aether identity proof", &bad_ml).is_err());
        let mut bad_ed = sig.clone();
        bad_ed.ed25519[0] ^= 1;
        assert!(HybridSigningKeypair::verify(&pk, b"aether identity proof", &bad_ed).is_err());
        let rt = HybridVerifyingKey::from_bytes(&pk.to_bytes()).unwrap();
        assert_eq!(rt, pk);
        let rt_sig = HybridSignature::from_bytes(&sig.to_bytes()).unwrap();
        assert_eq!(rt_sig, sig);
    }

    #[test]
    fn signing_keypair_restores_from_seed_bytes() {
        let kp = HybridSigningKeypair::generate();
        let pk = kp.verifying_key();
        assert_eq!(kp.mldsa_secret_bytes().len(), 32);
        let restored = HybridSigningKeypair::from_secret_bytes(
            kp.ed25519_secret_bytes(),
            kp.mldsa_secret_bytes(),
        )
        .unwrap();
        assert_eq!(restored.verifying_key(), pk);
        let sig = restored.sign(b"restored keypair signs");
        assert!(HybridSigningKeypair::verify(&pk, b"restored keypair signs", &sig).is_ok());
        // Pre-C4 expanded secret+public encoding is rejected.
        assert!(
            HybridSigningKeypair::from_secret_bytes(
                kp.ed25519_secret_bytes(),
                Zeroizing::new(vec![0u8; 4032 + 1952])
            )
            .is_err()
        );
    }
}
