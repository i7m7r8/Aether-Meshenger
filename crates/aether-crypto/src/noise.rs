//! Noise IK handshake (2 messages, following the IK DH pattern) plus
//! the full hybrid session handshake built on it.
//!
//! Message pattern:
//! ```text
//! -> e, es, s, ss
//! <- e, ee, se, s, ss
//! ```
//! `e` = ephemeral DH, `s` = static DH. The initiator must already know
//! the responder's static public key (that is what makes this IK, not XX).
//!
//! Implementation: a chaining key `ck` starts as
//! `BLAKE3(prologue || hybrid_secret)`, where `hybrid_secret` is the
//! shared secret from the hybrid KEM handshake (`kem.rs`) — run that
//! first and pass its secret to the `*_with_kem` functions. `ck` is
//! mixed (`ck = BLAKE3(ck || dh_output)`) after every DH operation, in
//! IK order. Each payload is ChaCha20-Poly1305 encrypted under
//! `HKDF(ck, info)` for that step. Session keys are HKDF-derived from
//! the final chaining key.
//!
//! ## Full session handshake (`initiator_begin_session` /
//! `responder_accept_session` / `InitiatorSessionHandshake::finish`)
//!
//! A session is established per conversation, never reused across
//! sessions, in this order:
//!
//! 1. The initiator generates a **fresh** ML-KEM-768 encapsulation to
//!    the responder's hybrid KEM public key (fresh randomness every
//!    session) and a **fresh** ephemeral `X25519` keypair.
//! 2. Both sides run Noise IK over the KEM shared secret. The Noise
//!    static keys are the two sides' KEM `X25519` keys: the responder's
//!    static public key is `responder_kem_public.x25519`, which the
//!    initiator already knows from the responder's public identity,
//!    and the initiator's static public key is its own KEM `X25519`
//!    public key, authenticated inside message 1.
//! 3. Each handshake message is signed with the sender's long-term
//!    hybrid signing key (ML-DSA-65 + Ed25519) and verified against
//!    the peer's signing public key, so the handshake is bound to the
//!    peer's aether identity, not only to its transport key.
//! 4. The Double Ratchet root key is derived from the handshake hash
//!    and the KEM secret (see [`derive_ratchet_root_key`]):
//!    `handshake_hash = BLAKE3(prologue || msg1_bytes || msg2_bytes
//!    || kem_secret)` and `ratchet_root =
//!    HKDF-SHA-256(handshake_hash || kem_secret, info =
//!    "aether ratchet root from handshake v1")`. The ratchet is then
//!    built with the handshake's fresh ephemeral keys as its initial
//!    DH keys, so the ratchet root is additionally mixed with a fresh
//!    ephemeral DH shared secret. No static shared secret is ever
//!    reused across sessions: every session has fresh KEM randomness,
//!    fresh ephemerals, and therefore fresh session keys.
//!
//! Honest limits: this follows the IK *pattern* with `X25519` +
//! ChaCha20-Poly1305 + BLAKE3/HKDF. It is not a certified `NoiseSocket` /
//! `snow` implementation and it has not been audited. Do not present this
//! as a formally verified Noise implementation.

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{decrypt, derive_key, encrypt};
use crate::kem::{HybridKemKeypair, HybridKemPublicKey, MLKEM_CIPHERTEXT_LEN};
use crate::ratchet::Ratchet;
use crate::sig::MLDSA_SIGNATURE_LEN;
use crate::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use crate::{CryptoError, Result};

/// Prologue for a full session handshake. Callers that run the
/// session handshake should pass this (or a caller-chosen prologue
/// both sides agree on) to the `*_session` functions.
pub const SESSION_PROLOGUE: &[u8] = b"aether session handshake v1";

/// Session keys established by a completed handshake. `Debug` is
/// redacted and both keys are zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionKeys {
    /// Key for initiator -> responder traffic.
    pub initiator_to_responder: [u8; 32],
    /// Key for responder -> initiator traffic.
    pub responder_to_initiator: [u8; 32],
}

impl std::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKeys")
            .field("initiator_to_responder", &"[redacted]")
            .field("responder_to_initiator", &"[redacted]")
            .finish()
    }
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.initiator_to_responder.zeroize();
        self.responder_to_initiator.zeroize();
    }
}

/// Initial chaining key: `BLAKE3(prologue || hybrid_secret)`.
fn initial_chaining_key(prologue: &[u8], hybrid_secret: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(prologue);
    hasher.update(hybrid_secret);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

fn mix(ck: &[u8; 32], dh: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ck);
    hasher.update(dh);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

fn step_key(ck: &[u8; 32], info: &[u8]) -> [u8; 32] {
    derive_key(ck, b"", info)
}

fn session_keys(ck: &[u8; 32]) -> SessionKeys {
    SessionKeys {
        initiator_to_responder: derive_key(ck, b"", b"aether session i->r v1"),
        responder_to_initiator: derive_key(ck, b"", b"aether session r->i v1"),
    }
}

/// Length of a hybrid KEM ciphertext (`ML-KEM-768 ciphertext || X25519
/// ephemeral public`).
fn kem_ciphertext_len() -> usize {
    MLKEM_CIPHERTEXT_LEN + 32
}

/// Length of a serialised hybrid signature (`Ed25519 || ML-DSA-65`).
fn signature_len() -> usize {
    64 + MLDSA_SIGNATURE_LEN
}

/// Bytes signed by the initiator over handshake message 1: the
/// prologue, the KEM ciphertext and the Noise message-1 fields.
fn msg1_signed_bytes(prologue: &[u8], kem_ciphertext: &[u8], noise: &HandshakeMessage1) -> Vec<u8> {
    let mut out = prologue.to_vec();
    out.extend_from_slice(kem_ciphertext);
    out.extend_from_slice(&noise.ephemeral_public);
    out.extend_from_slice(&noise.encrypted_static);
    out
}

/// Bytes signed by the responder over handshake message 2: the
/// prologue, the whole of message 1 (including its signature) and the
/// Noise message-2 fields.
fn msg2_signed_bytes(
    prologue: &[u8],
    msg1: &SessionHandshakeMessage1,
    noise: &HandshakeMessage2,
) -> Vec<u8> {
    let mut out = prologue.to_vec();
    out.extend_from_slice(&msg1.to_bytes());
    out.extend_from_slice(&noise.ephemeral_public);
    out.extend_from_slice(&noise.encrypted_static);
    out
}

/// Handshake hash binding a completed handshake: `BLAKE3(prologue ||
/// msg1_bytes || msg2_bytes || kem_secret)`. Both sides compute the
/// same hash from the messages they sent and received.
fn handshake_hash(
    prologue: &[u8],
    msg1_bytes: &[u8],
    msg2_bytes: &[u8],
    kem_secret: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(prologue);
    hasher.update(msg1_bytes);
    hasher.update(msg2_bytes);
    hasher.update(kem_secret);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

/// Derive the Double Ratchet root key for a session from its
/// handshake hash and KEM secret: `HKDF-SHA-256(ikm =
/// handshake_hash || kem_secret, info = "aether ratchet root from
/// handshake v1")`. The ratchet is then built with the handshake's
/// fresh ephemeral keys as its initial DH keys, so the ratchet root
/// is additionally mixed with a fresh ephemeral DH shared secret
/// (see `Ratchet::new_initiator` / `Ratchet::new_responder`).
#[must_use]
pub fn derive_ratchet_root_key(handshake_hash: &[u8; 32], kem_secret: &[u8; 32]) -> [u8; 32] {
    derive_ratchet_root_key_with_prekey(handshake_hash, kem_secret, None)
}

/// Derive the ratchet root key mixing in a signed/one-time prekey
/// secret (Signal-style forward secrecy): `HKDF-SHA-256(ikm =
/// handshake_hash || kem_secret || prekey_secret, info = "aether
/// ratchet root from handshake+prekey v2")`. With `None` this is
/// exactly the v1 derivation, so pre-prekey peers still interop;
/// with `Some`, a peer that strips or substitutes the prekey
/// encapsulation derives a different root and cannot read the
/// session — never a silently weaker same root.
#[must_use]
pub fn derive_ratchet_root_key_with_prekey(
    handshake_hash: &[u8; 32],
    kem_secret: &[u8; 32],
    prekey_secret: Option<&[u8; 32]>,
) -> [u8; 32] {
    let mut ikm = Zeroizing::new(handshake_hash.to_vec());
    ikm.extend_from_slice(kem_secret);
    match prekey_secret {
        Some(secret) => {
            ikm.extend_from_slice(secret);
            derive_key(&ikm, b"", b"aether ratchet root from handshake+prekey v2")
        }
        None => derive_key(&ikm, b"", b"aether ratchet root from handshake v1"),
    }
}

/// First handshake message: ephemeral public + encrypted initiator static.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeMessage1 {
    /// Ephemeral public key (32 bytes).
    pub ephemeral_public: [u8; 32],
    /// AEAD-encrypted initiator static public key.
    pub encrypted_static: Vec<u8>,
}

impl HandshakeMessage1 {
    /// Serialise as `ephemeral_public (32) || encrypted_static`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.ephemeral_public.to_vec();
        out.extend_from_slice(&self.encrypted_static);
        out
    }

    /// Parse from [`HandshakeMessage1::to_bytes`]. The encrypted
    /// static key holds a 32-byte public key, so the wire form is
    /// exactly 92 bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes have the wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 92 {
            return Err(CryptoError::InvalidInput(format!(
                "noise message 1 must be 92 bytes, got {}",
                bytes.len()
            )));
        }
        let mut ephemeral_public = [0u8; 32];
        ephemeral_public.copy_from_slice(&bytes[..32]);
        Ok(Self {
            ephemeral_public,
            encrypted_static: bytes[32..].to_vec(),
        })
    }
}

/// Second handshake message: ephemeral public + encrypted responder static.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeMessage2 {
    /// Ephemeral public key (32 bytes).
    pub ephemeral_public: [u8; 32],
    /// AEAD-encrypted responder static public key.
    pub encrypted_static: Vec<u8>,
}

impl HandshakeMessage2 {
    /// Serialise as `ephemeral_public (32) || encrypted_static`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.ephemeral_public.to_vec();
        out.extend_from_slice(&self.encrypted_static);
        out
    }

    /// Parse from [`HandshakeMessage2::to_bytes`]. The encrypted
    /// static key holds a 32-byte public key, so the wire form is
    /// exactly 92 bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes have the wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 92 {
            return Err(CryptoError::InvalidInput(format!(
                "noise message 2 must be 92 bytes, got {}",
                bytes.len()
            )));
        }
        let mut ephemeral_public = [0u8; 32];
        ephemeral_public.copy_from_slice(&bytes[..32]);
        Ok(Self {
            ephemeral_public,
            encrypted_static: bytes[32..].to_vec(),
        })
    }
}

/// First message of a full session handshake: a fresh hybrid KEM
/// encapsulation to the responder, the Noise IK message 1, and the
/// initiator's hybrid signature over both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionHandshakeMessage1 {
    /// Fresh hybrid KEM ciphertext (`ML-KEM-768 ciphertext || X25519
    /// ephemeral public`).
    pub kem_ciphertext: Vec<u8>,
    /// Noise IK message 1.
    pub noise: HandshakeMessage1,
    /// Serialised hybrid signature over the prologue, KEM ciphertext
    /// and Noise message-1 fields.
    pub signature: Vec<u8>,
}

impl SessionHandshakeMessage1 {
    /// Serialise as `kem_ciphertext || noise message 1 || signature`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.kem_ciphertext.clone();
        out.extend_from_slice(&self.noise.to_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parse from [`SessionHandshakeMessage1::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes have the wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let expected = kem_ciphertext_len() + 92 + signature_len();
        if bytes.len() != expected {
            return Err(CryptoError::InvalidInput(format!(
                "session handshake message 1 must be {expected} bytes, got {}",
                bytes.len()
            )));
        }
        let kem_len = kem_ciphertext_len();
        Ok(Self {
            kem_ciphertext: bytes[..kem_len].to_vec(),
            noise: HandshakeMessage1::from_bytes(&bytes[kem_len..kem_len + 92])?,
            signature: bytes[kem_len + 92..].to_vec(),
        })
    }
}

/// Second message of a full session handshake: the Noise IK message 2
/// and the responder's hybrid signature over message 1 and message 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionHandshakeMessage2 {
    /// Noise IK message 2.
    pub noise: HandshakeMessage2,
    /// Serialised hybrid signature over the prologue, message 1 and
    /// the Noise message-2 fields.
    pub signature: Vec<u8>,
}

impl SessionHandshakeMessage2 {
    /// Serialise as `noise message 2 || signature`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.noise.to_bytes();
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parse from [`SessionHandshakeMessage2::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes have the wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let expected = 92 + signature_len();
        if bytes.len() != expected {
            return Err(CryptoError::InvalidInput(format!(
                "session handshake message 2 must be {expected} bytes, got {}",
                bytes.len()
            )));
        }
        Ok(Self {
            noise: HandshakeMessage2::from_bytes(&bytes[..92])?,
            signature: bytes[92..].to_vec(),
        })
    }
}

/// A completed session handshake: the Double Ratchet for the session,
/// the Noise session keys, the authenticated peer static public key,
/// and the handshake hash the ratchet root was derived from.
pub struct EstablishedSession {
    /// Double Ratchet for this session. Encrypt and decrypt with
    /// this; the ratchet's initial DH keys are the handshake's fresh
    /// ephemeral keys.
    pub ratchet: Ratchet,
    /// Noise session keys (initiator -> responder and responder ->
    /// initiator directions).
    pub session_keys: SessionKeys,
    /// The peer's authenticated static public key (their KEM `X25519`
    /// public key).
    pub peer_static_public: [u8; 32],
    /// `BLAKE3(prologue || msg1_bytes || msg2_bytes || kem_secret)`.
    pub handshake_hash: [u8; 32],
    kem_secret: Zeroizing<[u8; 32]>,
}

impl EstablishedSession {
    /// The hybrid KEM shared secret for this session. Sensitive: it
    /// is part of the ratchet-root derivation and must never be
    /// transmitted or logged.
    #[must_use]
    pub fn kem_secret(&self) -> &[u8; 32] {
        &self.kem_secret
    }

    /// Take the Double Ratchet out of this session.
    #[must_use]
    pub fn into_ratchet(self) -> Ratchet {
        self.ratchet
    }
}

/// Initiator-side handshake state (between message 1 and message 2).
pub struct InitiatorHandshake {
    ephemeral_secret: StaticSecret,
    static_secret: StaticSecret,
    responder_static_public: [u8; 32],
    chaining_key: Zeroizing<[u8; 32]>,
    transcript: Vec<u8>,
}

/// Start an IK handshake as initiator, mixing the hybrid KEM shared
/// secret into the initial chaining key
/// (`BLAKE3(prologue || hybrid_secret)`).
///
/// `responder_static_public` must be known in advance (IK).
/// `hybrid_secret` is the 32-byte shared secret from the hybrid KEM
/// handshake in `kem.rs`; both sides must pass the same secret.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn initiator_start_with_kem(
    static_secret: StaticSecret,
    responder_static_public: [u8; 32],
    prologue: &[u8],
    hybrid_secret: &[u8; 32],
) -> Result<(HandshakeMessage1, InitiatorHandshake)> {
    let static_public = *PublicKey::from(&static_secret).as_bytes();
    let ephemeral_secret = StaticSecret::random();
    let ephemeral_public = *PublicKey::from(&ephemeral_secret).as_bytes();
    let responder_pk = PublicKey::from(responder_static_public);

    let mut ck = Zeroizing::new(initial_chaining_key(prologue, hybrid_secret));
    let mut transcript = prologue.to_vec();
    transcript.extend_from_slice(&ephemeral_public);

    // es
    let es = ephemeral_secret.diffie_hellman(&responder_pk);
    *ck = mix(&ck, es.as_bytes());
    let key = step_key(&ck, b"aether noise ik msg1 v1");
    let encrypted_static = encrypt(&key, &static_public, &transcript)
        .map_err(|e| CryptoError::Other(format!("handshake message 1 encryption failed: {e}")))?;
    // ss (mixed after encrypting s, per IK order)
    let ss = static_secret.diffie_hellman(&responder_pk);
    *ck = mix(&ck, ss.as_bytes());

    let state = InitiatorHandshake {
        ephemeral_secret,
        static_secret,
        responder_static_public,
        chaining_key: Zeroizing::new(ck),
        transcript,
    };
    Ok((
        HandshakeMessage1 {
            ephemeral_public,
            encrypted_static,
        },
        state,
    ))
}

/// Start an IK handshake as initiator.
/// `responder_static_public` must be known in advance (IK).
///
/// This is a convenience wrapper around
/// [`initiator_start_with_kem`] with a zero hybrid secret; callers
/// that have run the hybrid KEM handshake should use
/// [`initiator_start_with_kem`] instead, so the KEM shared secret is
/// mixed into the chaining key.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn initiator_start(
    static_secret: StaticSecret,
    responder_static_public: [u8; 32],
    prologue: &[u8],
) -> Result<(HandshakeMessage1, InitiatorHandshake)> {
    initiator_start_with_kem(static_secret, responder_static_public, prologue, &[0u8; 32])
}

impl InitiatorHandshake {
    /// Shared core of [`InitiatorHandshake::finish`] and
    /// [`InitiatorHandshake::finish_session`]: process message 2 and
    /// return the session keys, the authenticated responder static
    /// public key, this side's ephemeral secret and the responder's
    /// ephemeral public key (the ratchet's initial DH keys).
    fn finish_inner(
        self,
        msg2: &HandshakeMessage2,
    ) -> Result<(SessionKeys, [u8; 32], StaticSecret, [u8; 32])> {
        let Self {
            ephemeral_secret,
            static_secret,
            responder_static_public,
            mut chaining_key,
            transcript,
        } = self;
        let responder_ephemeral = PublicKey::from(msg2.ephemeral_public);
        // ee, then se
        let ee = ephemeral_secret.diffie_hellman(&responder_ephemeral);
        *chaining_key = mix(&chaining_key, ee.as_bytes());
        let se = static_secret.diffie_hellman(&responder_ephemeral);
        *chaining_key = mix(&chaining_key, se.as_bytes());

        let mut transcript = transcript;
        transcript.extend_from_slice(&msg2.ephemeral_public);
        let key = step_key(&chaining_key, b"aether noise ik msg2 v1");
        let payload = decrypt(&key, &msg2.encrypted_static, &transcript).map_err(|e| {
            CryptoError::VerificationFailed(format!("handshake message 2 failed: {e}"))
        })?;
        if payload.len() != 32 || payload != responder_static_public {
            return Err(CryptoError::VerificationFailed(
                "responder static key does not match the expected peer".into(),
            ));
        }
        let mut responder_public = [0u8; 32];
        responder_public.copy_from_slice(&payload);
        Ok((
            session_keys(&chaining_key),
            responder_public,
            ephemeral_secret,
            msg2.ephemeral_public,
        ))
    }

    /// Process message 2 and derive session keys.
    /// Returns `(session_keys, responder_static_public)`.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn finish(self, msg2: &HandshakeMessage2) -> Result<(SessionKeys, [u8; 32])> {
        let (keys, peer, _, _) = self.finish_inner(msg2)?;
        Ok((keys, peer))
    }

    /// Process message 2 and build the established session: derive
    /// the ratchet root key from `handshake_hash` and `kem_secret`
    /// (see [`derive_ratchet_root_key`]) and build the Double
    /// Ratchet with this handshake's fresh ephemeral keys.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn finish_session(
        self,
        msg2: &HandshakeMessage2,
        kem_secret: &[u8; 32],
        handshake_hash: [u8; 32],
    ) -> Result<EstablishedSession> {
        let (session_keys, peer_static_public, ephemeral_secret, responder_ephemeral) =
            self.finish_inner(msg2)?;
        let root_key = Zeroizing::new(derive_ratchet_root_key(&handshake_hash, kem_secret));
        let ratchet = Ratchet::new_initiator(&root_key, ephemeral_secret, responder_ephemeral);
        Ok(EstablishedSession {
            ratchet,
            session_keys,
            peer_static_public,
            handshake_hash,
            kem_secret: Zeroizing::new(*kem_secret),
        })
    }
}

impl InitiatorHandshake {
    /// [`Self::finish_session`] mixing a prekey secret into the
    /// ratchet root (see [`derive_ratchet_root_key_with_prekey`]).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn finish_session_with_prekey(
        self,
        msg2: &HandshakeMessage2,
        kem_secret: &[u8; 32],
        handshake_hash: [u8; 32],
        prekey_secret: Option<&[u8; 32]>,
    ) -> Result<EstablishedSession> {
        let (session_keys, peer_static_public, ephemeral_secret, responder_ephemeral) =
            self.finish_inner(msg2)?;
        let root_key = Zeroizing::new(derive_ratchet_root_key_with_prekey(
            &handshake_hash,
            kem_secret,
            prekey_secret,
        ));
        let ratchet = Ratchet::new_initiator(&root_key, ephemeral_secret, responder_ephemeral);
        Ok(EstablishedSession {
            ratchet,
            session_keys,
            peer_static_public,
            handshake_hash,
            kem_secret: Zeroizing::new(*kem_secret),
        })
    }
}

/// Initiator-side state for a full session handshake, between
/// message 1 and message 2.
pub struct InitiatorSessionHandshake {
    inner: InitiatorHandshake,
    kem_secret: Zeroizing<[u8; 32]>,
    msg1: SessionHandshakeMessage1,
    responder_kem_public: HybridKemPublicKey,
    prologue: Vec<u8>,
}

impl InitiatorSessionHandshake {
    /// Process message 2 and establish the session: verify the
    /// responder's hybrid signature against `responder_sig_pub`,
    /// check the authenticated responder static key matches the
    /// responder's KEM public key, then derive the ratchet root key
    /// and build the Double Ratchet.
    ///
    /// # Errors
    ///
    /// Returns an error if the signature or the Noise handshake
    /// fails, or the responder static key does not match.
    pub fn finish(
        self,
        msg2: &SessionHandshakeMessage2,
        responder_sig_pub: &HybridVerifyingKey,
    ) -> Result<EstablishedSession> {
        self.finish_with_prekey(msg2, responder_sig_pub, None)
    }

    /// [`Self::finish`] mixing the prekey secret encapsulated to
    /// the responder's signed/one-time prekeys into the ratchet
    /// root. Both sides must pass the same secret (initiator from
    /// encapsulation, responder from decapsulation) or the roots
    /// differ and no message decrypts.
    ///
    /// # Errors
    ///
    /// Returns an error if the signature or the Noise handshake
    /// fails, or the responder static key does not match.
    pub fn finish_with_prekey(
        self,
        msg2: &SessionHandshakeMessage2,
        responder_sig_pub: &HybridVerifyingKey,
        prekey_secret: Option<&[u8; 32]>,
    ) -> Result<EstablishedSession> {
        let signed = msg2_signed_bytes(&self.prologue, &self.msg1, &msg2.noise);
        let signature = HybridSignature::from_bytes(&msg2.signature).map_err(|e| {
            CryptoError::VerificationFailed(format!("bad responder signature encoding: {e}"))
        })?;
        HybridSigningKeypair::verify(responder_sig_pub, &signed, &signature).map_err(|e| {
            CryptoError::VerificationFailed(format!("responder signature verification failed: {e}"))
        })?;
        let hash = handshake_hash(
            &self.prologue,
            &self.msg1.to_bytes(),
            &msg2.to_bytes(),
            &self.kem_secret,
        );
        let established = self.inner.finish_session_with_prekey(
            &msg2.noise,
            &self.kem_secret,
            hash,
            prekey_secret,
        )?;
        if established.peer_static_public != self.responder_kem_public.x25519 {
            return Err(CryptoError::VerificationFailed(
                "responder static key does not match their KEM public key".into(),
            ));
        }
        Ok(established)
    }
}

/// Begin a full session handshake as initiator.
///
/// Steps, all fresh per session: encapsulate a new hybrid KEM shared
/// secret to `responder_kem_public`, generate a fresh ephemeral
/// `X25519` keypair, run Noise IK with the KEM secret mixed into the
/// chaining key (static keys are the two sides' KEM `X25519` keys),
/// and sign message 1 with `signing`.
///
/// Returns message 1 (send it to the responder) and the state to
/// finish with [`InitiatorSessionHandshake::finish`] when message 2
/// arrives.
///
/// # Errors
///
/// Returns an error if encapsulation or the Noise handshake fails.
pub fn initiator_begin_session(
    own_kem: &HybridKemKeypair,
    responder_kem_public: &HybridKemPublicKey,
    signing: &HybridSigningKeypair,
    prologue: &[u8],
) -> Result<(SessionHandshakeMessage1, InitiatorSessionHandshake)> {
    let (kem_secret, kem_ciphertext) = HybridKemKeypair::encapsulate(responder_kem_public)?;
    let static_secret = own_kem.x25519_static_secret();
    let (noise_msg1, inner) = initiator_start_with_kem(
        static_secret,
        responder_kem_public.x25519,
        prologue,
        &kem_secret,
    )?;
    let signed = msg1_signed_bytes(prologue, &kem_ciphertext, &noise_msg1);
    let signature = signing.sign(&signed).to_bytes();
    let msg1 = SessionHandshakeMessage1 {
        kem_ciphertext,
        noise: noise_msg1,
        signature,
    };
    let state = InitiatorSessionHandshake {
        inner,
        kem_secret: Zeroizing::new(kem_secret),
        msg1: msg1.clone(),
        responder_kem_public: responder_kem_public.clone(),
        prologue: prologue.to_vec(),
    };
    Ok((msg1, state))
}

/// Responder-side core of [`responder_respond_with_kem`]: process
/// message 1 and return message 2, the session keys, the
/// authenticated initiator static public key, and this side's fresh
/// ephemeral secret (the ratchet's initial DH key).
fn responder_respond_inner(
    static_secret: &StaticSecret,
    msg1: &HandshakeMessage1,
    prologue: &[u8],
    hybrid_secret: &[u8; 32],
) -> Result<(HandshakeMessage2, SessionKeys, [u8; 32], StaticSecret)> {
    let static_public = *PublicKey::from(static_secret).as_bytes();
    let initiator_ephemeral = PublicKey::from(msg1.ephemeral_public);

    let mut ck = Zeroizing::new(initial_chaining_key(prologue, hybrid_secret));
    let mut transcript = prologue.to_vec();
    transcript.extend_from_slice(&msg1.ephemeral_public);

    // es
    let es = static_secret.diffie_hellman(&initiator_ephemeral);
    *ck = mix(&ck, es.as_bytes());
    let key = step_key(&ck, b"aether noise ik msg1 v1");
    let initiator_static = decrypt(&key, &msg1.encrypted_static, &transcript)
        .map_err(|e| CryptoError::VerificationFailed(format!("handshake message 1 failed: {e}")))?;
    if initiator_static.len() != 32 {
        return Err(CryptoError::VerificationFailed(
            "handshake message 1 static key has wrong length".into(),
        ));
    }
    let mut initiator_public = [0u8; 32];
    initiator_public.copy_from_slice(&initiator_static);
    // ss
    let initiator_pk = PublicKey::from(initiator_public);
    let ss = static_secret.diffie_hellman(&initiator_pk);
    *ck = mix(&ck, ss.as_bytes());

    // e, ee, se, then encrypt s
    let ephemeral_secret = StaticSecret::random();
    let ephemeral_public = *PublicKey::from(&ephemeral_secret).as_bytes();
    let ee = ephemeral_secret.diffie_hellman(&initiator_ephemeral);
    *ck = mix(&ck, ee.as_bytes());
    let se = ephemeral_secret.diffie_hellman(&initiator_pk);
    *ck = mix(&ck, se.as_bytes());

    transcript.extend_from_slice(&ephemeral_public);
    let key2 = step_key(&ck, b"aether noise ik msg2 v1");
    let encrypted_static = encrypt(&key2, &static_public, &transcript)
        .map_err(|e| CryptoError::Other(format!("handshake message 2 encryption failed: {e}")))?;

    Ok((
        HandshakeMessage2 {
            ephemeral_public,
            encrypted_static,
        },
        session_keys(&ck),
        initiator_public,
        ephemeral_secret,
    ))
}

/// Responder-side: process message 1, return
/// `(message_2, session_keys, initiator_static_public)`, mixing the
/// hybrid KEM shared secret into the initial chaining key
/// (`BLAKE3(prologue || hybrid_secret)`).
///
/// `hybrid_secret` is the 32-byte shared secret from the hybrid KEM
/// handshake in `kem.rs`; both sides must pass the same secret.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn responder_respond_with_kem(
    static_secret: &StaticSecret,
    msg1: &HandshakeMessage1,
    prologue: &[u8],
    hybrid_secret: &[u8; 32],
) -> Result<(HandshakeMessage2, SessionKeys, [u8; 32])> {
    let (msg2, keys, initiator_public, _) =
        responder_respond_inner(static_secret, msg1, prologue, hybrid_secret)?;
    Ok((msg2, keys, initiator_public))
}

/// Responder-side: process message 1, return
/// `(message_2, session_keys, initiator_static_public)`.
///
/// This is a convenience wrapper around
/// [`responder_respond_with_kem`] with a zero hybrid secret; callers
/// that have run the hybrid KEM handshake should use
/// [`responder_respond_with_kem`] instead, so the KEM shared secret is
/// mixed into the chaining key.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn responder_respond(
    static_secret: &StaticSecret,
    msg1: &HandshakeMessage1,
    prologue: &[u8],
) -> Result<(HandshakeMessage2, SessionKeys, [u8; 32])> {
    responder_respond_with_kem(static_secret, msg1, prologue, &[0u8; 32])
}

/// Accept a full session handshake as responder.
///
/// Verifies the initiator's hybrid signature against
/// `initiator_sig_pub`, decapsulates the fresh KEM ciphertext with
/// `own_kem`, checks the authenticated initiator static key matches
/// `initiator_kem_public`, runs Noise IK, signs message 2 with
/// `signing`, and derives the ratchet root key and Double Ratchet.
///
/// Returns message 2 (send it back to the initiator) and the
/// established session, ready to encrypt and decrypt.
///
/// # Errors
///
/// Returns an error if the signature, decapsulation, or Noise
/// handshake fails, or the initiator static key does not match.
pub fn responder_accept_session(
    msg1: &SessionHandshakeMessage1,
    own_kem: &HybridKemKeypair,
    signing: &HybridSigningKeypair,
    initiator_kem_public: &HybridKemPublicKey,
    initiator_sig_pub: &HybridVerifyingKey,
    prologue: &[u8],
) -> Result<(SessionHandshakeMessage2, EstablishedSession)> {
    responder_accept_session_with_prekey(
        msg1,
        own_kem,
        signing,
        initiator_kem_public,
        initiator_sig_pub,
        prologue,
        None,
    )
}

/// [`responder_accept_session`] mixing the decapsulated prekey
/// secret into the ratchet root; see
/// [`InitiatorSessionHandshake::finish_with_prekey`].
///
/// # Errors
///
/// Returns an error if the signature, decapsulation, or Noise
/// handshake fails, or the initiator static key does not match.
#[allow(clippy::too_many_arguments)]
pub fn responder_accept_session_with_prekey(
    msg1: &SessionHandshakeMessage1,
    own_kem: &HybridKemKeypair,
    signing: &HybridSigningKeypair,
    initiator_kem_public: &HybridKemPublicKey,
    initiator_sig_pub: &HybridVerifyingKey,
    prologue: &[u8],
    prekey_secret: Option<&[u8; 32]>,
) -> Result<(SessionHandshakeMessage2, EstablishedSession)> {
    let signed = msg1_signed_bytes(prologue, &msg1.kem_ciphertext, &msg1.noise);
    let signature = HybridSignature::from_bytes(&msg1.signature).map_err(|e| {
        CryptoError::VerificationFailed(format!("bad initiator signature encoding: {e}"))
    })?;
    HybridSigningKeypair::verify(initiator_sig_pub, &signed, &signature).map_err(|e| {
        CryptoError::VerificationFailed(format!("initiator signature verification failed: {e}"))
    })?;
    let kem_secret = own_kem.decapsulate(&msg1.kem_ciphertext)?;
    let static_secret = own_kem.x25519_static_secret();
    let (noise_msg2, session_keys, initiator_static_public, ephemeral_secret) =
        responder_respond_inner(&static_secret, &msg1.noise, prologue, &kem_secret)?;
    if initiator_static_public != initiator_kem_public.x25519 {
        return Err(CryptoError::VerificationFailed(
            "initiator static key does not match their KEM public key".into(),
        ));
    }
    let signed2 = msg2_signed_bytes(prologue, msg1, &noise_msg2);
    let signature2 = signing.sign(&signed2).to_bytes();
    let msg2 = SessionHandshakeMessage2 {
        noise: noise_msg2,
        signature: signature2,
    };
    let hash = handshake_hash(prologue, &msg1.to_bytes(), &msg2.to_bytes(), &kem_secret);
    let root_key = Zeroizing::new(derive_ratchet_root_key_with_prekey(
        &hash,
        &kem_secret,
        prekey_secret,
    ));
    let ratchet = Ratchet::new_responder(&root_key, ephemeral_secret, msg1.noise.ephemeral_public);
    Ok((
        msg2,
        EstablishedSession {
            ratchet,
            session_keys,
            peer_static_public: initiator_static_public,
            handshake_hash: hash,
            kem_secret: Zeroizing::new(kem_secret),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::HybridKemKeypair;
    use crate::sig::HybridSigningKeypair;

    struct Party {
        kem: HybridKemKeypair,
        signing: HybridSigningKeypair,
    }

    impl Party {
        fn generate() -> Self {
            Self {
                kem: HybridKemKeypair::generate(),
                signing: HybridSigningKeypair::generate(),
            }
        }
    }

    fn handshake(
        initiator: &Party,
        responder: &Party,
        prologue: &[u8],
    ) -> (EstablishedSession, EstablishedSession) {
        let (msg1, state) = initiator_begin_session(
            &initiator.kem,
            &responder.kem.public_key(),
            &initiator.signing,
            prologue,
        )
        .unwrap();
        let (msg2, established_r) = responder_accept_session(
            &msg1,
            &responder.kem,
            &responder.signing,
            &initiator.kem.public_key(),
            &initiator.signing.verifying_key(),
            prologue,
        )
        .unwrap();
        let established_i = state
            .finish(&msg2, &responder.signing.verifying_key())
            .unwrap();
        assert_eq!(established_i.session_keys, established_r.session_keys);
        assert_eq!(established_i.handshake_hash, established_r.handshake_hash);
        (established_i, established_r)
    }

    #[test]
    fn noise_ik_round_trip() {
        let initiator_secret = StaticSecret::random();
        let responder_secret = StaticSecret::random();
        let initiator_pub = *PublicKey::from(&initiator_secret).as_bytes();
        let responder_pub = *PublicKey::from(&responder_secret).as_bytes();
        let prologue = b"aether noise ik v1";

        let (msg1, state) = initiator_start(initiator_secret, responder_pub, prologue).unwrap();
        let (msg2, keys_r, initiator_seen) =
            responder_respond(&responder_secret, &msg1, prologue).unwrap();
        assert_eq!(initiator_seen, initiator_pub);
        let (keys_i, responder_seen) = state.finish(&msg2).unwrap();
        assert_eq!(responder_seen, responder_pub);
        assert_eq!(keys_i, keys_r);
    }

    #[test]
    fn noise_ik_rejects_tampered_message2() {
        let initiator_secret = StaticSecret::random();
        let responder_secret = StaticSecret::random();
        let responder_pub = *PublicKey::from(&responder_secret).as_bytes();
        let prologue = b"aether noise ik v1";
        let (msg1, state) = initiator_start(initiator_secret, responder_pub, prologue).unwrap();
        let (mut msg2, _, _) = responder_respond(&responder_secret, &msg1, prologue).unwrap();
        // Flip a byte in the encrypted payload: AEAD must fail.
        let last = msg2.encrypted_static.len() - 1;
        msg2.encrypted_static[last] ^= 1;
        assert!(state.finish(&msg2).is_err());
    }

    #[test]
    fn noise_kem_same_secret_succeeds() {
        let initiator_secret = StaticSecret::random();
        let responder_secret = StaticSecret::random();
        let initiator_pub = *PublicKey::from(&initiator_secret).as_bytes();
        let responder_pub = *PublicKey::from(&responder_secret).as_bytes();
        let prologue = b"aether noise ik v1";
        let hybrid_secret = [42u8; 32];

        let (msg1, state) =
            initiator_start_with_kem(initiator_secret, responder_pub, prologue, &hybrid_secret)
                .unwrap();
        let (msg2, keys_r, initiator_seen) =
            responder_respond_with_kem(&responder_secret, &msg1, prologue, &hybrid_secret).unwrap();
        assert_eq!(initiator_seen, initiator_pub);
        let (keys_i, responder_seen) = state.finish(&msg2).unwrap();
        assert_eq!(responder_seen, responder_pub);
        assert_eq!(keys_i, keys_r);
    }

    #[test]
    fn noise_kem_mismatched_secret_fails() {
        let initiator_secret = StaticSecret::random();
        let responder_secret = StaticSecret::random();
        let responder_pub = *PublicKey::from(&responder_secret).as_bytes();
        let prologue = b"aether noise ik v1";

        // Initiator uses secret 1, responder uses secret 2: message 1
        // fails authentication on the responder side.
        let (msg1, _) =
            initiator_start_with_kem(initiator_secret, responder_pub, prologue, &[1u8; 32])
                .unwrap();
        assert!(
            responder_respond_with_kem(&responder_secret, &msg1, prologue, &[2u8; 32]).is_err()
        );

        // The other direction: the responder answers with secret 1, but
        // a different initiator started with secret 9, so message 2
        // fails on the initiator side.
        let (msg2, _, _) =
            responder_respond_with_kem(&responder_secret, &msg1, prologue, &[1u8; 32]).unwrap();
        let initiator_secret2 = StaticSecret::random();
        let (_, state_b) =
            initiator_start_with_kem(initiator_secret2, responder_pub, prologue, &[9u8; 32])
                .unwrap();
        assert!(state_b.finish(&msg2).is_err());
    }

    #[test]
    fn noise_kem_different_secrets_give_different_keys() {
        let run_handshake = |hybrid_secret: &[u8; 32]| {
            let initiator_secret = StaticSecret::random();
            let responder_secret = StaticSecret::random();
            let responder_pub = *PublicKey::from(&responder_secret).as_bytes();
            let prologue = b"aether noise ik v1";
            let (msg1, state) =
                initiator_start_with_kem(initiator_secret, responder_pub, prologue, hybrid_secret)
                    .unwrap();
            let (msg2, keys_r, _) =
                responder_respond_with_kem(&responder_secret, &msg1, prologue, hybrid_secret)
                    .unwrap();
            let (keys_i, _) = state.finish(&msg2).unwrap();
            assert_eq!(keys_i, keys_r);
            keys_i
        };
        let keys_a = run_handshake(&[1u8; 32]);
        let keys_b = run_handshake(&[2u8; 32]);
        // The chaining keys differ (and the ephemerals are fresh), so
        // the session keys differ.
        assert_ne!(keys_a, keys_b);
    }

    #[test]
    fn session_handshake_completes_and_ratchets_exchange_messages() {
        let initiator = Party::generate();
        let responder = Party::generate();
        let (mut established_i, mut established_r) =
            handshake(&initiator, &responder, SESSION_PROLOGUE);
        // The authenticated peer static keys are the KEM X25519 keys.
        assert_eq!(
            established_i.peer_static_public,
            responder.kem.public_key().x25519
        );
        assert_eq!(
            established_r.peer_static_public,
            initiator.kem.public_key().x25519
        );
        // Both sides agree on the KEM secret and the handshake hash.
        assert_eq!(established_i.kem_secret(), established_r.kem_secret());
        // The ratchets exchange messages in both directions.
        let m1 = established_i
            .ratchet
            .encrypt(b"hello from initiator", b"aad")
            .unwrap();
        assert_eq!(
            established_r.ratchet.decrypt(&m1, b"aad").unwrap(),
            b"hello from initiator"
        );
        let m2 = established_r
            .ratchet
            .encrypt(b"hello from responder", b"aad")
            .unwrap();
        assert_eq!(
            established_i.ratchet.decrypt(&m2, b"aad").unwrap(),
            b"hello from responder"
        );
    }

    #[test]
    fn session_keys_differ_per_session() {
        let initiator = Party::generate();
        let responder = Party::generate();
        let (first_i, first_r) = handshake(&initiator, &responder, SESSION_PROLOGUE);
        let (second_i, second_r) = handshake(&initiator, &responder, SESSION_PROLOGUE);
        // Same long-term identities, two handshakes: fresh KEM
        // encapsulations and fresh ephemerals give different session
        // keys, different handshake hashes and different KEM secrets.
        assert_ne!(first_i.session_keys, second_i.session_keys);
        assert_ne!(first_i.handshake_hash, second_i.handshake_hash);
        assert_ne!(first_i.kem_secret(), second_i.kem_secret());
        assert_ne!(first_r.session_keys, second_r.session_keys);
        // The two sessions' ratchet keys also differ.
        assert_ne!(first_i.ratchet.public_key(), second_i.ratchet.public_key());
    }

    #[test]
    fn old_session_keys_cannot_decrypt_new_session_messages() {
        let initiator = Party::generate();
        let responder = Party::generate();
        let (mut old_i, mut old_r) = handshake(&initiator, &responder, SESSION_PROLOGUE);
        let (mut new_i, mut new_r) = handshake(&initiator, &responder, SESSION_PROLOGUE);
        // Messages under the new session fail on the old session's
        // ratchets, in both directions.
        let fresh = new_i.ratchet.encrypt(b"new session message", b"").unwrap();
        assert!(old_r.ratchet.decrypt(&fresh, b"").is_err());
        let fresh_reply = new_r.ratchet.encrypt(b"new session reply", b"").unwrap();
        assert!(old_i.ratchet.decrypt(&fresh_reply, b"").is_err());
        // And the new session still works.
        assert_eq!(
            new_r.ratchet.decrypt(&fresh, b"").unwrap(),
            b"new session message"
        );
        assert_eq!(
            new_i.ratchet.decrypt(&fresh_reply, b"").unwrap(),
            b"new session reply"
        );
        // Messages under the old session fail on the new session too.
        let stale = old_i.ratchet.encrypt(b"old session message", b"").unwrap();
        assert!(new_r.ratchet.decrypt(&stale, b"").is_err());
    }

    #[test]
    fn rekey_via_new_handshake_old_session_fails() {
        let initiator = Party::generate();
        let responder = Party::generate();
        let (mut old_i, mut old_r) = handshake(&initiator, &responder, SESSION_PROLOGUE);
        // The old session works before the rekey.
        let before = old_i.ratchet.encrypt(b"before rekey", b"").unwrap();
        assert_eq!(
            old_r.ratchet.decrypt(&before, b"").unwrap(),
            b"before rekey"
        );
        // Rekey = a fresh full handshake (fresh KEM + fresh
        // ephemerals). The rekeyed session has new keys.
        let (mut new_i, mut new_r) = handshake(&initiator, &responder, SESSION_PROLOGUE);
        assert_ne!(old_i.session_keys, new_i.session_keys);
        let after = new_i.ratchet.encrypt(b"after rekey", b"").unwrap();
        assert_eq!(new_r.ratchet.decrypt(&after, b"").unwrap(), b"after rekey");
        // The old session's ratchet cannot read the rekeyed session.
        assert!(old_r.ratchet.decrypt(&after, b"").is_err());
        // The rekeyed session cannot read the old session either.
        let stale = old_i.ratchet.encrypt(b"stale after rekey", b"").unwrap();
        assert!(new_r.ratchet.decrypt(&stale, b"").is_err());
    }

    #[test]
    fn session_handshake_out_of_order_after_handshake() {
        let initiator = Party::generate();
        let responder = Party::generate();
        let (mut established_i, mut established_r) =
            handshake(&initiator, &responder, SESSION_PROLOGUE);
        let m0 = established_i.ratchet.encrypt(b"message zero", b"").unwrap();
        let m1 = established_i.ratchet.encrypt(b"message one", b"").unwrap();
        let m2 = established_i.ratchet.encrypt(b"message two", b"").unwrap();
        assert_eq!(
            established_r.ratchet.decrypt(&m2, b"").unwrap(),
            b"message two"
        );
        assert_eq!(
            established_r.ratchet.decrypt(&m0, b"").unwrap(),
            b"message zero"
        );
        assert_eq!(
            established_r.ratchet.decrypt(&m1, b"").unwrap(),
            b"message one"
        );
    }

    #[test]
    fn session_handshake_rejects_wrong_peer_signature() {
        let initiator = Party::generate();
        let responder = Party::generate();
        let third = Party::generate();
        let prologue = SESSION_PROLOGUE;
        // A message 1 signed by the initiator does not verify against
        // a third party's signing key.
        let (msg1, _) = initiator_begin_session(
            &initiator.kem,
            &responder.kem.public_key(),
            &initiator.signing,
            prologue,
        )
        .unwrap();
        assert!(
            responder_accept_session(
                &msg1,
                &responder.kem,
                &responder.signing,
                &initiator.kem.public_key(),
                &third.signing.verifying_key(),
                prologue,
            )
            .is_err()
        );
        // A tampered signature on message 1 is rejected.
        let mut bad_msg1 = msg1.clone();
        let last = bad_msg1.signature.len() - 1;
        bad_msg1.signature[last] ^= 1;
        assert!(
            responder_accept_session(
                &bad_msg1,
                &responder.kem,
                &responder.signing,
                &initiator.kem.public_key(),
                &initiator.signing.verifying_key(),
                prologue,
            )
            .is_err()
        );
        // A tampered signature on message 2 is rejected by the initiator.
        let (msg1, state) = initiator_begin_session(
            &initiator.kem,
            &responder.kem.public_key(),
            &initiator.signing,
            prologue,
        )
        .unwrap();
        let (mut msg2, _) = responder_accept_session(
            &msg1,
            &responder.kem,
            &responder.signing,
            &initiator.kem.public_key(),
            &initiator.signing.verifying_key(),
            prologue,
        )
        .unwrap();
        let last = msg2.signature.len() - 1;
        msg2.signature[last] ^= 1;
        assert!(
            state
                .finish(&msg2, &responder.signing.verifying_key())
                .is_err()
        );
    }

    #[test]
    fn session_handshake_rejects_tampered_kem_ciphertext() {
        let initiator = Party::generate();
        let responder = Party::generate();
        let (mut msg1, _) = initiator_begin_session(
            &initiator.kem,
            &responder.kem.public_key(),
            &initiator.signing,
            SESSION_PROLOGUE,
        )
        .unwrap();
        // Flip a byte in the KEM ciphertext: the signature still
        // covers the original bytes, so verification fails first;
        // re-signing the tampered bytes would still fail at
        // decapsulation, which the responder checks via the Noise
        // handshake. Either way the handshake must not complete.
        msg1.kem_ciphertext[10] ^= 1;
        assert!(
            responder_accept_session(
                &msg1,
                &responder.kem,
                &responder.signing,
                &initiator.kem.public_key(),
                &initiator.signing.verifying_key(),
                SESSION_PROLOGUE,
            )
            .is_err()
        );
    }

    #[test]
    fn session_handshake_message_bytes_round_trip() {
        let initiator = Party::generate();
        let responder = Party::generate();
        let (msg1, state) = initiator_begin_session(
            &initiator.kem,
            &responder.kem.public_key(),
            &initiator.signing,
            SESSION_PROLOGUE,
        )
        .unwrap();
        let parsed1 = SessionHandshakeMessage1::from_bytes(&msg1.to_bytes()).unwrap();
        assert_eq!(parsed1, msg1);
        let (msg2, _) = responder_accept_session(
            &msg1,
            &responder.kem,
            &responder.signing,
            &initiator.kem.public_key(),
            &initiator.signing.verifying_key(),
            SESSION_PROLOGUE,
        )
        .unwrap();
        let parsed2 = SessionHandshakeMessage2::from_bytes(&msg2.to_bytes()).unwrap();
        assert_eq!(parsed2, msg2);
        let established = state
            .finish(&msg2, &responder.signing.verifying_key())
            .unwrap();
        assert_eq!(
            established.peer_static_public,
            responder.kem.public_key().x25519
        );
        // Truncated or extended bytes are rejected.
        assert!(SessionHandshakeMessage1::from_bytes(&msg1.to_bytes()[..100]).is_err());
        let mut long = msg1.to_bytes();
        long.push(0);
        assert!(SessionHandshakeMessage1::from_bytes(&long).is_err());
        assert!(SessionHandshakeMessage2::from_bytes(&msg2.to_bytes()[..50]).is_err());
        // The ratchet root derivation is deterministic for a given
        // handshake hash and KEM secret.
        assert_eq!(
            derive_ratchet_root_key(&established.handshake_hash, established.kem_secret()),
            derive_ratchet_root_key(&established.handshake_hash, established.kem_secret())
        );
    }

    #[test]
    fn session_handshake_rejects_wrong_kem_public_key() {
        let initiator = Party::generate();
        let responder = Party::generate();
        let other = Party::generate();
        // The initiator encapsulates to `other`, but the responder
        // tries to accept as itself: decapsulation produces a
        // different secret and the Noise handshake fails.
        let (msg1, state) = initiator_begin_session(
            &initiator.kem,
            &other.kem.public_key(),
            &initiator.signing,
            SESSION_PROLOGUE,
        )
        .unwrap();
        assert!(
            responder_accept_session(
                &msg1,
                &responder.kem,
                &responder.signing,
                &initiator.kem.public_key(),
                &initiator.signing.verifying_key(),
                SESSION_PROLOGUE,
            )
            .is_err()
        );
        // The intended recipient accepts the same message 1.
        let (msg2, _) = responder_accept_session(
            &msg1,
            &other.kem,
            &other.signing,
            &initiator.kem.public_key(),
            &initiator.signing.verifying_key(),
            SESSION_PROLOGUE,
        )
        .unwrap();
        assert!(state.finish(&msg2, &other.signing.verifying_key()).is_ok());
    }
}
