//! Quantum-resistant cryptography for aether.
//!
//! Design (v2):
//! - Hybrid KEM: ML-KEM-768 (FIPS 203, `RustCrypto` `ml-kem`) combined
//!   with `X25519`; the shared secret is a domain-separated BLAKE3
//!   derive-key bound to the public key and ciphertext.
//! - Hybrid signatures: ML-DSA-65 (FIPS 204, `RustCrypto` `ml-dsa`)
//!   combined with Ed25519, both domain-separated. Both signatures
//!   must verify. Stored PQ secrets are seed-form (ML-KEM 64 bytes,
//!   ML-DSA 32 bytes); v1 pre-standard identities must regenerate.
//! - AEAD: ChaCha20-Poly1305, with keys derived by HKDF-SHA-256.
//! - Hashing / fingerprints: BLAKE3.
//! - Identity persistence: an identity serialises to bytes
//!   ([`Identity::to_bytes`]) and restores from them
//!   ([`Identity::from_bytes`]); [`persist::IdentityStore`] keeps those
//!   bytes encrypted at rest, preferring the OS keychain and falling back
//!   to a passphrase-derived key.
//! - Triple Ratchet: a Signal-style `X25519` DH ratchet + symmetric
//!   ratchet over ChaCha20-Poly1305, plus a sparse post-quantum
//!   ratchet (SPQR-style): every DH rotation also encapsulates
//!   ML-KEM-768 to the peer's rotating announced key and mixes the
//!   secret into the root key, so post-compromise healing is not
//!   classical-only. Encrypted headers, a bounded skipped-message
//!   store for out-of-order delivery, and
//!   [`ratchet::MultiDeviceRatchet`] for one session per peer device.
//!   This is a real, tested construction, but it is NOT an audited
//!   Signal implementation and not Signal wire-compatible.
//! - Noise IK: a 2-message handshake following the IK DH pattern
//!   (`-> e, es, s, ss` / `<- e, ee, se, s, ss`), with the hybrid KEM
//!   shared secret mixed into the initial chaining key (see `noise.rs`).
//!   It is NOT a certified `NoiseSocket` implementation and has not been
//!   audited.
//! - Full session handshake (see `noise.rs`): per session, a fresh
//!   ML-KEM-768 encapsulation to the peer's hybrid KEM public key plus
//!   fresh ephemeral `X25519` keys, Noise IK over the KEM secret, hybrid
//!   signatures binding each handshake message to the sender's
//!   long-term signing identity, and a Double Ratchet root key derived
//!   by HKDF from the handshake hash and the KEM secret
//!   ([`noise::derive_ratchet_root_key`]). No static shared secret is
//!   reused across sessions.
//!
//! No crypto in this crate is faked: where an operation cannot be done,
//! the function returns an error, it never returns a constant or a hash
//! of nothing and pretends it is a key.

pub mod aead;
pub mod hash;
pub mod identity;
pub mod kem;
pub mod noise;
pub mod padding;
pub mod persist;
pub mod ratchet;
pub mod secret_string;
pub mod sig;

pub use aead::{AeadError, decrypt, derive_key, derive_passphrase_key, encrypt};
pub use hash::{Blake3Hasher, blake3_hex, blake3_hex_reader, fingerprint_hex, safety_number};
pub use identity::{Identity, PublicIdentity};
pub use kem::{HybridKemKeypair, HybridKemPublicKey};
pub use noise::{
    EstablishedSession, HandshakeMessage1, HandshakeMessage2, InitiatorSessionHandshake,
    SESSION_PROLOGUE, SessionHandshakeMessage1, SessionHandshakeMessage2, SessionKeys,
    derive_ratchet_root_key, initiator_begin_session, responder_accept_session,
};
pub use persist::IdentityStore;
pub use ratchet::{
    MAX_SKIPPED_KEYS, MultiDeviceRatchet, PQ_MATERIAL_REPEATS, PqCiphertext, PqKeyAnnouncement,
    Ratchet, RatchetHeader, RatchetMessage,
};
pub use secret_string::SecretString;
pub use sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
/// Secret buffers handed across this crate's API boundary are
/// wrapped so they are wiped on drop; re-exported so callers
/// need no direct `zeroize` dependency to name the type.
pub use zeroize::Zeroizing;

/// Errors returned by this crate.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// A supplied key, ciphertext or signature had the wrong length/format.
    #[error("invalid key or ciphertext: {0}")]
    InvalidInput(String),
    /// Decryption or signature verification failed.
    #[error("verification failed: {0}")]
    VerificationFailed(String),
    /// The requested operation is not supported by this implementation.
    #[error("unsupported operation: {0}")]
    UnsupportedOperation(String),
    /// An underlying crypto library reported an error.
    #[error("crypto error: {0}")]
    Other(String),
}

/// Result type for crypto operations.
pub type Result<T> = std::result::Result<T, CryptoError>;
