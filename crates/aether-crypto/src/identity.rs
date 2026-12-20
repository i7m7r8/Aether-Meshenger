//! A aether identity: long-term hybrid signing + hybrid KEM keys.
//!
//! There is no username, phone number or account. An identity *is* its
//! public keys. The fingerprint is `BLAKE3(signing_public || kem_public)`.
//! Peers are addressed by fingerprint / endpoint id and verified by
//! comparing safety numbers out of band.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::hash::{fingerprint_hex, safety_number};
use crate::kem::HybridKemKeypair;
use crate::sig::{HybridSigningKeypair, HybridVerifyingKey};
use crate::{CryptoError, Result};

/// Magic bytes at the start of a serialised identity (see
/// [`Identity::to_bytes`]).
const IDENTITY_MAGIC: &[u8; 6] = b"YZID02";
/// Magic bytes at the start of serialised public identity bytes (see
/// [`Identity::public_identity_bytes`]).
const PUBLIC_IDENTITY_MAGIC: &[u8; 6] = b"YZPB02";

fn write_field(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(field);
}

fn read_field(bytes: &[u8], offset: &mut usize) -> Result<Vec<u8>> {
    if offset.checked_add(4).is_none_or(|end| bytes.len() < end) {
        return Err(CryptoError::InvalidInput(
            "truncated identity: missing field length".to_string(),
        ));
    }
    let len = u32::from_le_bytes(
        bytes[*offset..*offset + 4]
            .try_into()
            .map_err(|_| CryptoError::InvalidInput("bad field length".to_string()))?,
    ) as usize;
    *offset += 4;
    if bytes.len() < offset.checked_add(len).unwrap_or(usize::MAX) {
        return Err(CryptoError::InvalidInput(
            "truncated identity: field extends past the end".to_string(),
        ));
    }
    let field = bytes[*offset..*offset + len].to_vec();
    *offset += len;
    Ok(field)
}

/// A local identity (holds secret keys — keep in encrypted storage).
/// `Debug` is redacted; the keypairs zeroize their secrets on drop
/// (dalek/ml-kem/ml-dsa `zeroize` features).
pub struct Identity {
    signing: HybridSigningKeypair,
    kem: HybridKemKeypair,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("signing", &"[redacted]")
            .field("kem", &"[redacted]")
            .finish()
    }
}

impl Identity {
    /// Generate a fresh identity.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            signing: HybridSigningKeypair::generate(),
            kem: HybridKemKeypair::generate(),
        }
    }

    /// Public signing key.
    #[must_use]
    pub fn signing_public(&self) -> HybridVerifyingKey {
        self.signing.verifying_key()
    }

    /// Public KEM key.
    #[must_use]
    pub fn kem_public(&self) -> crate::kem::HybridKemPublicKey {
        self.kem.public_key()
    }

    /// Sign a message with the hybrid signing key.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> crate::sig::HybridSignature {
        self.signing.sign(message)
    }

    /// Encapsulate a shared secret to a peer's KEM public key.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn encapsulate_to(
        public: &crate::kem::HybridKemPublicKey,
    ) -> crate::Result<(Zeroizing<[u8; 32]>, Vec<u8>)> {
        HybridKemKeypair::encapsulate(public)
    }

    /// Decapsulate a ciphertext addressed to this identity.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> crate::Result<Zeroizing<[u8; 32]>> {
        self.kem.decapsulate(ciphertext)
    }

    /// Static `X25519` DH with a peer's KEM public key (see
    /// [`crate::kem::HybridKemKeypair::static_dh`] for the
    /// honest limits: not post-quantum, no forward secrecy,
    /// purpose-bound derivation required).
    ///
    /// # Errors
    ///
    /// Returns an error for a low-order peer public key.
    pub fn static_dh(
        &self,
        peer_public: &crate::kem::HybridKemPublicKey,
    ) -> crate::Result<Zeroizing<[u8; 32]>> {
        self.kem.static_dh(peer_public)
    }

    /// Fingerprint of this identity's public keys.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let mut bytes = self.signing_public().to_bytes();
        bytes.extend_from_slice(&self.kem_public().to_bytes());
        fingerprint_hex(&bytes)
    }

    /// Safety number against a remote fingerprint.
    #[must_use]
    pub fn safety_number_against(&self, remote_fingerprint: &str) -> String {
        safety_number(&self.fingerprint(), remote_fingerprint)
    }

    /// Serialise this identity, including its secret keys, to bytes.
    ///
    /// Format (v2, audit C4 — FIPS ML-KEM/ML-DSA, seed-form secrets):
    /// ```text
    /// magic "YZID02" (6 bytes)
    /// u32 little-endian length || Ed25519 secret key (32 bytes)
    /// u32 little-endian length || ML-DSA seed (32 bytes)
    /// u32 little-endian length || ML-KEM seed (64 bytes)
    /// u32 little-endian length || `X25519` secret key (32 bytes)
    /// ```
    /// Public halves are re-derived from the seeds on restore. v1
    /// (`YZID01`, pre-standard Kyber/Dilithium expanded secrets) is
    /// rejected: those identities must regenerate.
    ///
    /// These bytes contain secret key material: store them encrypted
    /// (see [`crate::persist::IdentityStore`]) and never transmit them.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(IDENTITY_MAGIC.to_vec());
        // Intermediate secret copies are wiped; `out` itself holds
        // the secrets by design — callers must encrypt it promptly
        // and wipe their copy (persist.rs does).
        write_field(&mut out, &*self.signing.ed25519_secret_bytes());
        write_field(&mut out, &self.signing.mldsa_secret_bytes());
        write_field(&mut out, &self.kem.mlkem_secret_bytes());
        write_field(&mut out, &*self.kem.x25519_secret_bytes());
        out
    }

    /// Restore an identity from bytes produced by [`Identity::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes have the wrong magic, are
    /// truncated, or hold keys of the wrong length or format.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < IDENTITY_MAGIC.len() || &bytes[..IDENTITY_MAGIC.len()] != IDENTITY_MAGIC {
            return Err(CryptoError::InvalidInput(
                "bad identity magic (expected YZID02)".to_string(),
            ));
        }
        let mut offset = IDENTITY_MAGIC.len();
        let ed25519_field = Zeroizing::new(read_field(bytes, &mut offset)?);
        let mldsa_field = Zeroizing::new(read_field(bytes, &mut offset)?);
        let mlkem_field = Zeroizing::new(read_field(bytes, &mut offset)?);
        let x25519_field = Zeroizing::new(read_field(bytes, &mut offset)?);
        if offset != bytes.len() {
            return Err(CryptoError::InvalidInput(
                "trailing bytes after identity".to_string(),
            ));
        }
        let ed25519_secret: [u8; 32] = ed25519_field
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidInput("Ed25519 secret must be 32 bytes".into()))?;
        let x25519_secret: [u8; 32] = x25519_field
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidInput("X25519 secret must be 32 bytes".into()))?;
        let signing =
            HybridSigningKeypair::from_secret_bytes(Zeroizing::new(ed25519_secret), mldsa_field)?;
        let kem = HybridKemKeypair::from_secret_bytes(mlkem_field, Zeroizing::new(x25519_secret))?;
        Ok(Self { signing, kem })
    }

    /// The public half of this identity (no secrets).
    #[must_use]
    pub fn to_public_identity(&self) -> PublicIdentity {
        PublicIdentity {
            signing_public: self.signing_public().to_bytes(),
            kem_public: self.kem_public().to_bytes(),
        }
    }

    /// Serialise the public half of this identity to bytes.
    ///
    /// Format (v2): magic `"YZPB02"` (6 bytes), then two
    /// u32 little-endian length-prefixed fields: the serialised hybrid
    /// signing public key, then the serialised hybrid KEM public key.
    /// Parse with [`PublicIdentity::from_bytes`]. These bytes are safe
    /// to share with a peer.
    #[must_use]
    pub fn public_identity_bytes(&self) -> Vec<u8> {
        let public = self.to_public_identity();
        let mut out = PUBLIC_IDENTITY_MAGIC.to_vec();
        write_field(&mut out, &public.signing_public);
        write_field(&mut out, &public.kem_public);
        out
    }
}

/// Public identity as shared with a peer (no secrets).
///
/// Deserialisation validates both key shapes: a peer-supplied
/// bundle (prekeys, key rotation) must not be able to construct
/// a `PublicIdentity` with arbitrary-length fields, whose
/// fingerprint concatenation would be ambiguous and whose keys
/// would only fail later at first use.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct PublicIdentity {
    /// Serialised hybrid signing public key.
    pub signing_public: Vec<u8>,
    /// Serialised hybrid KEM public key.
    pub kem_public: Vec<u8>,
}

impl<'de> Deserialize<'de> for PublicIdentity {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Wire {
            signing_public: Vec<u8>,
            kem_public: Vec<u8>,
        }
        let wire = Wire::deserialize(deserializer)?;
        HybridVerifyingKey::from_bytes(&wire.signing_public).map_err(serde::de::Error::custom)?;
        crate::kem::HybridKemPublicKey::from_bytes(&wire.kem_public)
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            signing_public: wire.signing_public,
            kem_public: wire.kem_public,
        })
    }
}

impl PublicIdentity {
    /// Fingerprint of this public identity.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let mut bytes = self.signing_public.clone();
        bytes.extend_from_slice(&self.kem_public);
        fingerprint_hex(&bytes)
    }

    /// Parse public identity bytes produced by
    /// [`Identity::public_identity_bytes`].
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes have the wrong magic, are
    /// truncated, or hold keys of the wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < PUBLIC_IDENTITY_MAGIC.len()
            || &bytes[..PUBLIC_IDENTITY_MAGIC.len()] != PUBLIC_IDENTITY_MAGIC
        {
            return Err(CryptoError::InvalidInput(
                "bad public identity magic (expected YZPB02)".to_string(),
            ));
        }
        let mut offset = PUBLIC_IDENTITY_MAGIC.len();
        let signing_public = read_field(bytes, &mut offset)?;
        let kem_public = read_field(bytes, &mut offset)?;
        if offset != bytes.len() {
            return Err(CryptoError::InvalidInput(
                "trailing bytes after public identity".to_string(),
            ));
        }
        // Validate the key shapes, so a corrupt blob is rejected here
        // instead of later at first use.
        HybridVerifyingKey::from_bytes(&signing_public)?;
        crate::kem::HybridKemPublicKey::from_bytes(&kem_public)?;
        Ok(Self {
            signing_public,
            kem_public,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_fingerprint_is_stable() {
        let id = Identity::generate();
        assert_eq!(id.fingerprint().len(), 64);
        let other = Identity::generate();
        assert_ne!(id.fingerprint(), other.fingerprint());
        assert_ne!(id.safety_number_against(&other.fingerprint()), "");
        // Audit C2: both sides compute the same safety number.
        assert_eq!(
            id.safety_number_against(&other.fingerprint()),
            other.safety_number_against(&id.fingerprint())
        );
    }

    #[test]
    fn identity_round_trips_with_secrets_intact() {
        let id = Identity::generate();
        let restored = Identity::from_bytes(&id.to_bytes()).unwrap();
        assert_eq!(restored.fingerprint(), id.fingerprint());
        assert_eq!(restored.to_public_identity(), id.to_public_identity());
        // Signing still works and verifies against the original public key.
        let sig = restored.sign(b"still me");
        assert!(HybridSigningKeypair::verify(&id.signing_public(), b"still me", &sig).is_ok());
        // KEM still works: encapsulate to the restored public key,
        // decapsulate with the original identity, and vice versa.
        let (ss1, ct) = Identity::encapsulate_to(&restored.kem_public()).unwrap();
        assert_eq!(id.decapsulate(&ct).unwrap(), ss1);
        let (ss2, ct2) = Identity::encapsulate_to(&id.kem_public()).unwrap();
        assert_eq!(restored.decapsulate(&ct2).unwrap(), ss2);
    }

    #[test]
    fn identity_from_bytes_rejects_bad_input() {
        let id = Identity::generate();
        let bytes = id.to_bytes();
        assert!(Identity::from_bytes(b"nonsense").is_err());
        assert!(Identity::from_bytes(&bytes[..20]).is_err());
        let mut bad_magic = (*bytes).clone();
        bad_magic[0] = b'X';
        assert!(Identity::from_bytes(&bad_magic).is_err());
        let mut trailing = (*bytes).clone();
        trailing.push(0);
        assert!(Identity::from_bytes(&trailing).is_err());
    }

    #[test]
    fn public_identity_bytes_round_trip() {
        let id = Identity::generate();
        let bytes = id.public_identity_bytes();
        let parsed = PublicIdentity::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, id.to_public_identity());
        assert_eq!(parsed.fingerprint(), id.fingerprint());
        assert!(PublicIdentity::from_bytes(b"junk").is_err());
        assert!(PublicIdentity::from_bytes(&bytes[..10]).is_err());
    }
    #[test]
    fn public_identity_deserialize_validates_key_shapes() {
        // Arbitrary-length fields must not construct a
        // PublicIdentity through serde (fingerprint ambiguity /
        // late failure at first use).
        let bad = r#"{"signing_public":[1,2,3],"kem_public":[4,5]}"#;
        assert!(serde_json::from_str::<PublicIdentity>(bad).is_err());
        let id = Identity::generate();
        let json = serde_json::to_string(&id.to_public_identity()).unwrap();
        let parsed: PublicIdentity = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, id.to_public_identity());
    }

    #[test]
    fn debug_never_prints_secret_material() {
        let id = Identity::generate();
        let shown = format!("{id:?} {:?} {:?}", id.signing, id.kem);
        assert!(shown.contains("[redacted]"));
        // No long byte-array dump of any secret half.
        assert!(!shown.contains(", 0,") && shown.len() < 260, "{shown}");
    }
}
