//! Hybrid KEM: ML-KEM-768 (FIPS 203) + `X25519`.
//!
//! ML-KEM-768 is the NIST level-3 parameter set, via `RustCrypto`
//! `ml-kem` (audit C4: the previous `pqcrypto-kyber` `kyber768` was
//! pre-standard Kyber, unmaintained, and not wire-compatible with
//! FIPS 203 despite identical sizes). Wire sizes are unchanged:
//! public key 1184 bytes, ciphertext 1088 bytes, shared secret 32.
//! The stored secret is now the 64-byte ML-KEM seed, not the
//! 2400-byte expanded key; old expanded secrets are rejected.
//!
//! The hybrid shared secret is a domain-separated BLAKE3 derive-key
//! over both component secrets bound to the ML-KEM public key and
//! ciphertext (audit M1), so an attacker must break both the
//! post-quantum KEM *and* classical ECDH, and the result cannot be
//! replayed against a different key/ciphertext pair.

use ml_kem::kem::{Ciphertext, Decapsulate, Encapsulate, Kem, Key, KeyExport};
use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
use ml_kem::{MlKem768, Seed};
use x25519_dalek::{PublicKey as X25519PublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroizing;

use crate::{CryptoError, Result, blake3_hex};

/// ML-KEM-768 encapsulation (public) key length in bytes.
pub const MLKEM_PUBLIC_KEY_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length in bytes.
pub const MLKEM_CIPHERTEXT_LEN: usize = 1088;
/// ML-KEM-768 seed (stored secret) length in bytes.
pub const MLKEM_SEED_LEN: usize = 64;

#[derive(Clone, Debug)]
pub struct HybridKemPublicKey {
    /// ML-KEM-768 public key bytes (1184).
    pub mlkem: Vec<u8>,
    /// `X25519` public key bytes (32).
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

    /// Parse from [`HybridKemPublicKey::to_bytes`]. The ML-KEM half is
    /// validated (FIPS 203 modulus check) here, so a malformed key is
    /// rejected at parse time rather than at encapsulation.
    ///
    /// # Errors
    ///
    /// Returns an error if the length is wrong or the ML-KEM key
    /// fails validation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != MLKEM_PUBLIC_KEY_LEN + 32 {
            return Err(CryptoError::InvalidInput(format!(
                "hybrid KEM public key must be {} bytes, got {}",
                MLKEM_PUBLIC_KEY_LEN + 32,
                bytes.len()
            )));
        }
        let key = Self {
            mlkem: bytes[..MLKEM_PUBLIC_KEY_LEN].to_vec(),
            x25519: bytes[MLKEM_PUBLIC_KEY_LEN..]
                .try_into()
                .map_err(|_| CryptoError::InvalidInput("bad X25519 public key".into()))?,
        };
        key.encapsulation_key()?;
        Ok(key)
    }

    /// The validated ML-KEM encapsulation key.
    fn encapsulation_key(&self) -> Result<EncapsulationKey> {
        let encoded = Key::<EncapsulationKey>::try_from(self.mlkem.as_slice()).map_err(|_| {
            CryptoError::InvalidInput(format!(
                "ML-KEM public key must be {MLKEM_PUBLIC_KEY_LEN} bytes, got {}",
                self.mlkem.len()
            ))
        })?;
        EncapsulationKey::new(&encoded)
            .map_err(|_| CryptoError::InvalidInput("invalid ML-KEM public key".into()))
    }
}

/// A hybrid KEM keypair. The secret half must be stored encrypted at rest
/// (see `aether-store`); it is never sent over the network.
pub struct HybridKemKeypair {
    /// Stored seed form of `mlkem_secret`, kept explicitly so
    /// serialising the secret never depends on `to_seed()`
    /// returning `Some` (a silent all-zero default there would
    /// change the identity on restore).
    mlkem_seed: Zeroizing<[u8; MLKEM_SEED_LEN]>,
    mlkem_secret: DecapsulationKey,
    x25519_secret: StaticSecret,
    x25519_public: X25519PublicKey,
}

impl std::fmt::Debug for HybridKemKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridKemKeypair")
            .field("mlkem_secret", &"[redacted]")
            .field("x25519_secret", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl HybridKemKeypair {
    /// Generate a fresh keypair.
    ///
    /// # Panics
    ///
    /// Panics if the freshly generated ML-KEM keypair is not
    /// seed-backed, which the `ml-kem` crate guarantees for
    /// keypairs it generates itself.
    #[must_use]
    pub fn generate() -> Self {
        let (mlkem_secret, _encapsulation_key) = MlKem768::generate_keypair();
        // Generated keypairs are seed-backed; capture the seed
        // now, at the one point it is guaranteed present.
        let seed = mlkem_secret
            .to_seed()
            .expect("freshly generated ML-KEM keypair is seed-backed");
        let mut mlkem_seed = Zeroizing::new([0u8; MLKEM_SEED_LEN]);
        mlkem_seed.copy_from_slice(&seed);
        let x25519_secret = StaticSecret::random();
        let x25519_public = X25519PublicKey::from(&x25519_secret);
        Self {
            mlkem_seed,
            mlkem_secret,
            x25519_secret,
            x25519_public,
        }
    }

    /// Public half.
    #[must_use]
    pub fn public_key(&self) -> HybridKemPublicKey {
        HybridKemPublicKey {
            mlkem: self.mlkem_secret.encapsulation_key().to_bytes().to_vec(),
            x25519: *self.x25519_public.as_bytes(),
        }
    }

    /// Serialised ML-KEM secret: the 64-byte seed (store encrypted,
    /// never transmit). The public key is re-derived from the seed on
    /// restore, so it is not stored separately.
    #[must_use]
    pub fn mlkem_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.mlkem_seed.to_vec())
    }

    /// `X25519` secret key bytes (store encrypted, never transmit).
    #[must_use]
    pub fn x25519_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.x25519_secret.to_bytes())
    }

    /// This side's `X25519` static secret, used as the Noise IK static
    /// key for a session handshake (see `noise.rs`): the peer knows
    /// the matching public half from our hybrid KEM public key
    /// (`HybridKemPublicKey::x25519`), so no separate static-key
    /// exchange is needed. The secret itself is never transmitted.
    #[must_use]
    pub fn x25519_static_secret(&self) -> StaticSecret {
        self.x25519_secret.clone()
    }

    /// Static `X25519` DH with a peer's KEM public key: both sides
    /// derive the same secret with no ciphertext to transmit.
    /// Used only where a hybrid KEM ciphertext cannot fit (the
    /// SOS DHT mailbox: a BEP 44 record is 1000 bytes, an ML-KEM
    /// ciphertext alone is larger). This half is **not**
    /// post-quantum and has no forward secrecy — callers must
    /// derive a purpose-bound key from it and never use it as a
    /// session key; authenticity still comes from signatures.
    ///
    /// # Errors
    ///
    /// Returns an error for a low-order peer public key.
    pub fn static_dh(&self, peer_public: &HybridKemPublicKey) -> Result<Zeroizing<[u8; 32]>> {
        let shared = self
            .x25519_secret
            .diffie_hellman(&X25519PublicKey::from(peer_public.x25519));
        check_contributory(&shared)?;
        Ok(Zeroizing::new(*shared.as_bytes()))
    }

    /// Restore a keypair from secret bytes produced by
    /// [`HybridKemKeypair::mlkem_secret_bytes`] (the 64-byte seed) and
    /// [`HybridKemKeypair::x25519_secret_bytes`]. Both public halves
    /// are re-derived from the secrets. Pre-C4 expanded (2400-byte)
    /// ML-KEM secrets are rejected: those identities must regenerate.
    ///
    /// # Errors
    ///
    /// Returns an error if either input has the wrong length.
    #[expect(clippy::needless_pass_by_value)] // owned-buffer API kept for callers
    pub fn from_secret_bytes(
        mlkem_seed: Zeroizing<Vec<u8>>,
        x25519_secret: Zeroizing<[u8; 32]>,
    ) -> Result<Self> {
        let seed = Seed::try_from(mlkem_seed.as_slice()).map_err(|_| {
            CryptoError::InvalidInput(format!(
                "ML-KEM secret seed must be {MLKEM_SEED_LEN} bytes, got {}",
                mlkem_seed.len()
            ))
        })?;
        let mlkem_secret = DecapsulationKey::from_seed(seed);
        let mut stored_seed = Zeroizing::new([0u8; MLKEM_SEED_LEN]);
        stored_seed.copy_from_slice(&seed);
        let x25519_secret = StaticSecret::from(*x25519_secret);
        let x25519_public = X25519PublicKey::from(&x25519_secret);
        Ok(Self {
            mlkem_seed: stored_seed,
            mlkem_secret,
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
    /// Returns an error if the ML-KEM public key is invalid or the
    /// `X25519` half is a low-order point (non-contributory DH).
    pub fn encapsulate(public: &HybridKemPublicKey) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>)> {
        let encapsulation_key = public.encapsulation_key()?;
        let (mlkem_ct, mlkem_ss) = encapsulation_key.encapsulate();
        let ephemeral = x25519_dalek::EphemeralSecret::random();
        let ephemeral_public = X25519PublicKey::from(&ephemeral);
        let peer_pk = X25519PublicKey::from(public.x25519);
        let x_ss = ephemeral.diffie_hellman(&peer_pk);
        check_contributory(&x_ss)?;
        let mut ct = mlkem_ct.to_vec();
        ct.extend_from_slice(ephemeral_public.as_bytes());
        let shared = combine(&mlkem_ss, x_ss.as_bytes(), &public.mlkem, &ct);
        Ok((shared, ct))
    }

    /// Decapsulate a ciphertext produced by [`HybridKemKeypair::encapsulate`].
    ///
    /// # Errors
    ///
    /// Returns an error if the ciphertext has the wrong length or the
    /// ephemeral `X25519` half is a low-order point.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        if ciphertext.len() != MLKEM_CIPHERTEXT_LEN + 32 {
            return Err(CryptoError::InvalidInput(format!(
                "hybrid KEM ciphertext must be {} bytes, got {}",
                MLKEM_CIPHERTEXT_LEN + 32,
                ciphertext.len()
            )));
        }
        let mlkem_ct = Ciphertext::<MlKem768>::try_from(&ciphertext[..MLKEM_CIPHERTEXT_LEN])
            .map_err(|_| CryptoError::InvalidInput("invalid ML-KEM ciphertext".into()))?;
        let mlkem_ss = self.mlkem_secret.decapsulate(&mlkem_ct);
        let ephemeral_public = X25519PublicKey::from(
            <[u8; 32]>::try_from(&ciphertext[MLKEM_CIPHERTEXT_LEN..])
                .map_err(|_| CryptoError::InvalidInput("bad ephemeral key".to_string()))?,
        );
        let x_ss = self.x25519_secret.diffie_hellman(&ephemeral_public);
        check_contributory(&x_ss)?;
        let public = self.public_key();
        Ok(combine(
            &mlkem_ss,
            x_ss.as_bytes(),
            &public.mlkem,
            ciphertext,
        ))
    }
}

/// Reject a low-order peer public key, which would force an all-zero
/// (known) DH output (audit H2, KEM path).
fn check_contributory(shared: &SharedSecret) -> Result<()> {
    if shared.was_contributory() {
        Ok(())
    } else {
        Err(CryptoError::VerificationFailed(
            "non-contributory X25519 DH (low-order public key)".into(),
        ))
    }
}

/// Hybrid combiner: domain-separated, bound to the ML-KEM public key
/// and the full hybrid ciphertext (audit M1).
fn combine(
    mlkem_ss: &[u8],
    x_ss: &[u8],
    mlkem_public: &[u8],
    ciphertext: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key("aether hybrid kem v2");
    for part in [mlkem_ss, x_ss, mlkem_public, ciphertext] {
        hasher.update(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
        hasher.update(part);
    }
    Zeroizing::new(*hasher.finalize().as_bytes())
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
    fn hybrid_kem_round_trip_and_wire_sizes() {
        let kp = HybridKemKeypair::generate();
        let pk = kp.public_key();
        assert_eq!(pk.mlkem.len(), 1184);
        assert_eq!(pk.to_bytes().len(), 1184 + 32);
        let (ss1, ct) = HybridKemKeypair::encapsulate(&pk).unwrap();
        assert_eq!(ct.len(), 1088 + 32);
        let ss2 = kp.decapsulate(&ct).unwrap();
        assert_eq!(ss1, ss2);
        assert_eq!(
            HybridKemPublicKey::from_bytes(&pk.to_bytes())
                .unwrap()
                .mlkem,
            pk.mlkem
        );
        // A second encapsulation gives a fresh secret.
        let (ss3, _ct3) = HybridKemKeypair::encapsulate(&pk).unwrap();
        assert_ne!(ss1, ss3);
    }

    #[test]
    fn hybrid_kem_restores_from_seed_bytes() {
        let kp = HybridKemKeypair::generate();
        let pk = kp.public_key();
        assert_eq!(kp.mlkem_secret_bytes().len(), 64);
        let restored =
            HybridKemKeypair::from_secret_bytes(kp.mlkem_secret_bytes(), kp.x25519_secret_bytes())
                .unwrap();
        assert_eq!(restored.public_key().to_bytes(), pk.to_bytes());
        let (ss1, ct) = HybridKemKeypair::encapsulate(&pk).unwrap();
        let ss2 = restored.decapsulate(&ct).unwrap();
        assert_eq!(ss1, ss2);
        // Old expanded (2400-byte) secrets and junk are rejected.
        assert!(
            HybridKemKeypair::from_secret_bytes(
                Zeroizing::new(vec![0u8; 2400]),
                Zeroizing::new([0u8; 32])
            )
            .is_err()
        );
        assert!(
            HybridKemKeypair::from_secret_bytes(
                Zeroizing::new(vec![0u8; 10]),
                Zeroizing::new([0u8; 32])
            )
            .is_err()
        );
    }

    #[test]
    fn hybrid_kem_rejects_invalid_public_key_and_low_order_x25519() {
        // All-0xff ML-KEM key fails the FIPS 203 modulus check.
        let mut bad = vec![0xffu8; MLKEM_PUBLIC_KEY_LEN];
        bad.extend_from_slice(&[7u8; 32]);
        assert!(HybridKemPublicKey::from_bytes(&bad).is_err());
        // Low-order X25519 public key (all zero) is non-contributory.
        let kp = HybridKemKeypair::generate();
        let mut pk = kp.public_key();
        pk.x25519 = [0u8; 32];
        assert!(HybridKemKeypair::encapsulate(&pk).is_err());
    }
}
