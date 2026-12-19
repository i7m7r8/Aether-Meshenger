//! Quantum-resistant cryptography for aether.
//!
//! Design (v1):
//! - Hybrid KEM: ML-KEM-768 (FIPS 203, via `pqcrypto-kyber` `kyber768`)
//!   combined with X25519. A shared secret is `BLAKE3(mlkem_ss || x25519_ss)`.
//! - Hybrid signatures: ML-DSA-65 (FIPS 204, via `pqcrypto-dilithium`
//!   `dilithium3`) combined with Ed25519. Both signatures must verify.
//! - AEAD: ChaCha20-Poly1305, with keys derived by HKDF-SHA-256.
//! - Hashing / fingerprints: BLAKE3.
//! - Identity persistence: an identity serialises to bytes
//!   ([`Identity::to_bytes`]) and restores from them
//!   ([`Identity::from_bytes`]); [`persist::IdentityStore`] keeps those
//!   bytes encrypted at rest, preferring the OS keychain and falling back
//!   to a passphrase-derived key.
//! - Double Ratchet: a Signal-style X25519 DH ratchet + symmetric ratchet
//!   over ChaCha20-Poly1305, with encrypted headers, a bounded
//!   skipped-message store for out-of-order delivery, and
//!   [`ratchet::MultiDeviceRatchet`] for one session per peer device.
//!   This is a real, tested construction, but it is NOT an audited Signal
//!   implementation.
//! - Noise IK: a 2-message handshake following the IK DH pattern
//!   (`-> e, es, s, ss` / `<- e, ee, se, s, ss`), with the hybrid KEM
//!   shared secret mixed into the initial chaining key (see `noise.rs`).
//!   It is NOT a certified `NoiseSocket` implementation and has not been
//!   audited.
//! - Full session handshake (see `noise.rs`): per session, a fresh
//!   ML-KEM-768 encapsulation to the peer's hybrid KEM public key plus
//!   fresh ephemeral X25519 keys, Noise IK over the KEM secret, hybrid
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
pub mod persist;
pub mod ratchet;
pub mod sig;

pub use aead::{decrypt, derive_key, encrypt, AeadError};
pub use hash::{blake3_hex, fingerprint_hex, safety_number};
pub use identity::{Identity, PublicIdentity};
pub use kem::{HybridKemKeypair, HybridKemPublicKey};
pub use noise::{
    derive_ratchet_root_key, initiator_begin_session, responder_accept_session, EstablishedSession,
    HandshakeMessage1, HandshakeMessage2, InitiatorSessionHandshake, SessionHandshakeMessage1,
    SessionHandshakeMessage2, SessionKeys, SESSION_PROLOGUE,
};
pub use persist::IdentityStore;
pub use ratchet::{MultiDeviceRatchet, Ratchet, RatchetMessage};
pub use sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};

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
