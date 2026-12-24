//! Signed prekeys, one-time prekeys, and rotating DHT rendezvous
//! infohashes.
//!
//! Today a session handshake encapsulates to the peer's *long-term*
//! hybrid KEM key (see `aether-crypto` `noise`). If that long-term
//! secret is ever compromised, recorded handshakes to it can be
//! decapsulated after the fact. This module adds the Signal-style
//! answer, adapted to the hybrid ML-KEM-768 + `X25519` KEM:
//!
//! - A **signed prekey**: a medium-term hybrid KEM keypair whose
//!   public half is signed by the long-term identity, rotated
//!   weekly, with the previous generation retained for a grace
//!   period so in-flight initiations still decapsulate.
//! - **One-time prekeys**: single-use hybrid KEM keypairs. The
//!   initiator encapsulates to both the signed prekey and one
//!   one-time prekey and combines both secrets; the responder
//!   consumes (deletes) the one-time secret on use, so later
//!   compromise of the device does not expose that session's root
//!   material. When no one-time prekey is available the initiation
//!   still works on the signed prekey alone, but it is *flagged*
//!   ([`PrekeyEncapsulation::used_one_time_prekey`]) and the
//!   responder can refuse it (`require_one_time`), so the weaker
//!   mode is never silent.
//! - A **signed bundle** ([`PrekeyBundle`]) carrying the identity,
//!   signed prekey, and a batch of one-time prekeys, verifiable
//!   offline against the identity fingerprint learned out of band.
//!
//! # Bundle distribution, honestly
//!
//! A bundle is large: hybrid post-quantum keys are ~1.2 KiB each and
//! the hybrid signature ~3.4 KiB, so a bundle with 20 one-time
//! prekeys is ~32 KiB. That does **not** fit a mainline DHT mutable
//! item (BEP 44 values are ~1 KiB), and this module does not pretend
//! otherwise. A full bundle with one-time prekeys therefore
//! travels only over the direct peer connection rendezvous
//! enables. The one exception (2026-12-21, CGNAT first contact):
//! a *signed-only* bundle (no one-time prekeys, ~8.6 KiB) is
//! published chunked over BEP 44 as the identity record in
//! `crate::first_contact_dht`, so a requester who cannot dial
//! can still encapsulate and deposit a sealed contact request.
//! Sessions from that record are flagged signed-only.
//!
//! One-time prekey allocation matters: if the same bundle copy is
//! handed to two initiators, both may pick the same one-time
//! prekey and the second initiation fails after the first consumes
//! it. [`PrekeyStore::bundle`] therefore *allocates* the one-time
//! prekeys it includes — each call hands out a fresh set, marked
//! allocated until used or until the allocation ages out — so a
//! bundle is per-requester, handed out over the live direct
//! connection to a known contact. There is no publicly posted
//! bundle: when the one-time pool is empty the handout is
//! signed-only and the initiation is flagged as such.
//!
//! # Rotating rendezvous infohashes
//!
//! Publishing presence under a permanent infohash lets any DHT
//! observer link a peer across time. Instead, rendezvous uses a
//! 20-byte mainline infohash derived per 6 h epoch and per purpose
//! ([`RendezvousPurpose`]), so presence and prekey
//! announcements are unlinkable to each other and across epochs for
//! anyone who does not know the identity. Two flavours:
//!
//! - [`rendezvous_infohash`]: derived from the public fingerprint.
//!   Any contact who knows the fingerprint can find the peer;
//!   strangers cannot enumerate or link epochs. But anyone who
//!   *learns* the fingerprint can compute every past and future
//!   epoch and watch for announcements (a confirmation attack).
//! - [`secret_rendezvous_infohash`]: derived from a contact-shared
//!   secret. Even knowing the fingerprint is not enough to find or
//!   watch the peer. Preferred whenever a shared secret exists.
//!
//! Neither hides the announcing IP address from DHT nodes that
//! store the announcement — that is inherent to mainline DHT
//! announce, and is why purposes and epochs rotate. Lookups check
//! the current, next, and previous epoch (freshest first) to
//! absorb clock skew and boundary races ([`lookup_infohashes`]).
//!
//! # Integration status
//!
//! Wired end to end: the DHT half is `crate::prekey_dht` over
//! `aether_p2p::rendezvous` (rotating-infohash announce/lookup
//! for online peers) plus `crate::first_contact_dht` (chunked
//! signed-only identity record + sealed first-contact deposit),
//! the app lifecycle (`aether-app` `rendezvous_app`) drives
//! announce timers,
//! bundle fetch over the direct connection, and encapsulation at
//! handshake time, and the combined prekey secret mixes into the
//! ratchet root (`derive_ratchet_root_key_with_prekey`, v2) via a
//! trailer on the Initiate frame. Sessions without a fetched
//! bundle still run the legacy long-term-KEM handshake and are
//! flagged (`peer_used_one_time_prekey`), never silent.

use std::collections::BTreeMap;

use aether_crypto::aead::derive_key;
use aether_crypto::kem::{HybridKemKeypair, HybridKemPublicKey};
use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use aether_crypto::{CryptoError, Identity, PublicIdentity};
use rand::TryRng;
use rand::rngs::SysRng;
use zeroize::Zeroizing;

/// Wire version of a [`PrekeyBundle`].
pub const PREKEY_BUNDLE_VERSION: u8 = 1;
/// Most one-time prekeys the store may hold.
pub const MAX_ONE_TIME_PREKEYS: usize = 1_000_000;
/// Most one-time prekeys one bundle may carry. A bundle is a
/// per-requester allocation handed over a live connection;
/// more than this in one handout only serves to make the
/// verifier parse/hash thousands of peer-supplied keys and to
/// burn the allocation pool, so bundles past it are refused
/// before signature verification.
pub const MAX_BUNDLE_ONE_TIME_PREKEYS: usize = 1_024;
/// Serialised hybrid KEM public key length.
const KEM_PUBLIC_LEN: usize = 1_216;
/// Serialised hybrid KEM ciphertext length.
const KEM_CIPHERTEXT_LEN: usize = 1_120;
/// Serialised hybrid verifying key length.
const SIGNING_PUBLIC_LEN: usize = 1_984;
/// Serialised hybrid signature length.
const SIGNATURE_LEN: usize = 3_373;
/// Stored ML-KEM secret (seed) length.
const MLKEM_SECRET_LEN: usize = 64;
/// Default one-time prekey batch size for a fresh store/bundle.
pub const DEFAULT_ONE_TIME_PREKEY_COUNT: usize = 20;
/// How long a signed prekey stays valid for new initiations (14 d).
pub const SIGNED_PREKEY_VALIDITY_MILLIS: u64 = 14 * 24 * 60 * 60 * 1000;
/// Rotate the signed prekey after this long (7 d), well before it
/// expires, so bundles in circulation stay usable.
pub const SIGNED_PREKEY_ROTATE_AFTER_MILLIS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Longest signed-prekey validity a bundle verifier accepts (30 d).
/// A bundle claiming a longer-lived signed prekey is refused, so a
/// compromised or lazy peer cannot pin initiators to an ancient key.
pub const MAX_SIGNED_PREKEY_VALIDITY_MILLIS: u64 = 30 * 24 * 60 * 60 * 1000;
/// How long the previous signed prekey is retained after rotation
/// for in-flight initiations (14 d).
pub const PREVIOUS_SIGNED_PREKEY_GRACE_MILLIS: u64 = 14 * 24 * 60 * 60 * 1000;
/// How long a one-time prekey allocation (handed out in a bundle
/// that was never used) blocks re-allocation before it is recycled
/// (7 d).
pub const ONE_TIME_ALLOCATION_TTL_MILLIS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Rendezvous infohashes rotate on this epoch (6 h).
pub const RENDEZVOUS_EPOCH_MILLIS: u64 = 6 * 60 * 60 * 1000;
/// Mainline DHT infohash length (BEP 5).
pub const INFOHASH_LEN: usize = 20;
/// Clock skew tolerated on bundle timestamps (5 min).
pub const MAX_CLOCK_SKEW_MILLIS: u64 = 5 * 60 * 1000;

const BUNDLE_MAGIC: &[u8; 6] = b"AEPR01";
const ENCAPSULATION_MAGIC: &[u8; 6] = b"AEPE01";
const STORE_MAGIC: &[u8; 6] = b"AEPS01";
const BUNDLE_SIGNATURE_DOMAIN: &[u8] = b"aether prekey bundle v1";
const SESSION_INFO: &[u8] = b"aether prekey session v1";
const RENDEZVOUS_INFO: &[u8] = b"aether dht rendezvous v1";

/// Errors from the prekeys module.
#[derive(Debug, thiserror::Error)]
pub enum PrekeyError {
    /// Malformed bundle, encapsulation, store snapshot, or argument.
    #[error("invalid prekey data: {0}")]
    Invalid(String),
    /// The bundle's signed prekey has expired (or is not yet valid).
    #[error("prekey bundle is expired or not yet valid")]
    ExpiredBundle,
    /// The encapsulation names a signed or one-time prekey this
    /// store does not hold (already consumed, pruned, or never ours).
    #[error("unknown prekey id {0}")]
    UnknownPrekey(u32),
    /// A one-time prekey was required but the encapsulation used
    /// the signed prekey alone.
    #[error("one-time prekey required but encapsulation has none")]
    OneTimePrekeyRequired,
    /// Underlying crypto failed (decapsulation, signature).
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
}

impl From<PrekeyError> for crate::MessagingError {
    fn from(error: PrekeyError) -> Self {
        match error {
            PrekeyError::Crypto(crypto) => Self::Crypto(crypto),
            other => Self::Invalid(other.to_string()),
        }
    }
}

/// Result type for this module.
pub type Result<T> = std::result::Result<T, PrekeyError>;

fn invalid(message: impl Into<String>) -> PrekeyError {
    PrekeyError::Invalid(message.into())
}

/// Public half of the medium-term signed prekey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPrekey {
    /// Random nonzero id, unique per generation.
    pub id: u32,
    /// Serialised hybrid KEM public key (1216 bytes).
    pub kem_public: Vec<u8>,
    /// When this generation was created (Unix millis).
    pub created_at_millis: u64,
    /// After this time initiators must refuse the bundle.
    pub expires_at_millis: u64,
}

/// Public half of a single-use one-time prekey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTimePrekey {
    /// Random nonzero id, unique within the owner's store.
    pub id: u32,
    /// Serialised hybrid KEM public key (1216 bytes).
    pub kem_public: Vec<u8>,
}

/// A signed prekey bundle: everything an initiator needs to start a
/// forward-secret session to an offline peer, verifiable offline.
///
/// Never encapsulate to a bundle that has not passed
/// [`PrekeyBundle::verify`] (or use [`encapsulate_to_bundle`], which
/// verifies first). [`PrekeyBundle::from_bytes`] is structural only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrekeyBundle {
    /// Wire version ([`PREKEY_BUNDLE_VERSION`]).
    pub version: u8,
    /// The owner's public identity; the signature is checked
    /// against it, and its fingerprint against the expected contact.
    pub identity: PublicIdentity,
    /// Current signed prekey.
    pub signed_prekey: SignedPrekey,
    /// Allocated one-time prekeys (may be empty; see module docs).
    pub one_time_prekeys: Vec<OneTimePrekey>,
    /// Owner hybrid signature over the canonical bundle bytes.
    pub signature: Vec<u8>,
}

impl PrekeyBundle {
    /// Fingerprint of the bundle owner's identity.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.identity.fingerprint()
    }

    /// Canonical bytes the owner signs: domain, version, identity,
    /// signed prekey, and every one-time prekey, all length-prefixed
    /// so no field-boundary ambiguity exists.
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(BUNDLE_SIGNATURE_DOMAIN);
        out.push(self.version);
        write_field(&mut out, &self.identity.signing_public);
        write_field(&mut out, &self.identity.kem_public);
        out.extend_from_slice(&self.signed_prekey.id.to_be_bytes());
        write_field(&mut out, &self.signed_prekey.kem_public);
        out.extend_from_slice(&self.signed_prekey.created_at_millis.to_be_bytes());
        out.extend_from_slice(&self.signed_prekey.expires_at_millis.to_be_bytes());
        out.extend_from_slice(
            &u32::try_from(self.one_time_prekeys.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for prekey in &self.one_time_prekeys {
            out.extend_from_slice(&prekey.id.to_be_bytes());
            write_field(&mut out, &prekey.kem_public);
        }
        out
    }

    /// Verify the bundle: signature, key shapes, signed-prekey
    /// freshness, one-time prekey count and id uniqueness, and —
    /// when `expected_fingerprint` is given — that this bundle
    /// belongs to the contact the initiator meant to reach (without
    /// it, a bundle is only self-consistent, and anyone can mint
    /// one for a fresh identity).
    ///
    /// # Errors
    ///
    /// [`PrekeyError::ExpiredBundle`] for a stale/not-yet-valid
    /// signed prekey, [`PrekeyError::Invalid`] for structural or
    /// fingerprint problems, [`PrekeyError::Crypto`] for signature
    /// failure.
    pub fn verify(&self, now_millis: u64, expected_fingerprint: Option<&str>) -> Result<()> {
        if self.version != PREKEY_BUNDLE_VERSION {
            return Err(invalid(format!(
                "unsupported prekey bundle version {}",
                self.version
            )));
        }
        // Canonicalise like every DHT slot derivation does
        // (trim + lowercase): an invite pin / membership /
        // username-claim fingerprint in another spelling is
        // the same identity, and rejecting it here read as a
        // squatter record (`Invalid`) at deposit creation.
        if let Some(expected) = expected_fingerprint
            && self.fingerprint() != expected.trim().to_ascii_lowercase()
        {
            return Err(invalid("prekey bundle fingerprint mismatch"));
        }
        if self.one_time_prekeys.len() > MAX_BUNDLE_ONE_TIME_PREKEYS {
            return Err(invalid(format!(
                "bundle carries {} one-time prekeys, max {MAX_BUNDLE_ONE_TIME_PREKEYS}",
                self.one_time_prekeys.len()
            )));
        }
        // Exact field shapes before `signing_bytes` copies the
        // whole bundle: a peer-supplied bundle with megabyte
        // "keys" must be refused by length, not hashed first.
        if self.identity.signing_public.len() != SIGNING_PUBLIC_LEN
            || self.identity.kem_public.len() != KEM_PUBLIC_LEN
            || self.signed_prekey.kem_public.len() != KEM_PUBLIC_LEN
            || self.signature.len() != SIGNATURE_LEN
            || self
                .one_time_prekeys
                .iter()
                .any(|prekey| prekey.kem_public.len() != KEM_PUBLIC_LEN)
        {
            return Err(invalid("prekey bundle field has the wrong length"));
        }
        if self.signed_prekey.id == 0 {
            return Err(invalid("zero signed prekey id"));
        }
        self.verify_freshness(now_millis)?;
        // Signature first, before parsing every one-time key: a
        // bundle is peer-supplied, and key-shape parsing of up to
        // MAX_ONE_TIME_PREKEYS keys must not be reachable with an
        // unauthenticated bundle (CPU denial of service). Only the
        // identity keys needed to verify are parsed before this.
        let verifying = HybridVerifyingKey::from_bytes(&self.identity.signing_public)?;
        let signature = HybridSignature::from_bytes(&self.signature)?;
        HybridSigningKeypair::verify(&verifying, &self.signing_bytes(), &signature)?;
        HybridKemPublicKey::from_bytes(&self.identity.kem_public)?;
        HybridKemPublicKey::from_bytes(&self.signed_prekey.kem_public)?;
        if self.signed_prekey.kem_public == self.identity.kem_public {
            return Err(invalid(
                "signed prekey reuses the identity KEM key (no forward secrecy)",
            ));
        }
        let mut seen_ids = std::collections::HashSet::new();
        let mut seen_keys = std::collections::HashSet::new();
        seen_keys.insert(self.identity.kem_public.as_slice());
        seen_keys.insert(self.signed_prekey.kem_public.as_slice());
        for prekey in &self.one_time_prekeys {
            if prekey.id == 0 || !seen_ids.insert(prekey.id) {
                return Err(invalid("duplicate or zero one-time prekey id"));
            }
            if !seen_keys.insert(prekey.kem_public.as_slice()) {
                return Err(invalid(
                    "one-time prekey reuses another prekey/identity KEM key",
                ));
            }
            HybridKemPublicKey::from_bytes(&prekey.kem_public)?;
        }
        Ok(())
    }

    fn verify_freshness(&self, now_millis: u64) -> Result<()> {
        let signed = &self.signed_prekey;
        if signed.expires_at_millis <= signed.created_at_millis {
            return Err(invalid("signed prekey expires before it was created"));
        }
        if signed.expires_at_millis - signed.created_at_millis > MAX_SIGNED_PREKEY_VALIDITY_MILLIS {
            return Err(invalid("signed prekey validity exceeds maximum"));
        }
        if signed.created_at_millis > now_millis.saturating_add(MAX_CLOCK_SKEW_MILLIS) {
            return Err(PrekeyError::ExpiredBundle);
        }
        if now_millis >= signed.expires_at_millis {
            return Err(PrekeyError::ExpiredBundle);
        }
        Ok(())
    }

    /// Serialise for transport over the live direct connection
    /// only (see module docs on size).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(BUNDLE_MAGIC);
        out.push(self.version);
        write_field(&mut out, &self.identity.signing_public);
        write_field(&mut out, &self.identity.kem_public);
        out.extend_from_slice(&self.signed_prekey.id.to_be_bytes());
        write_field(&mut out, &self.signed_prekey.kem_public);
        out.extend_from_slice(&self.signed_prekey.created_at_millis.to_be_bytes());
        out.extend_from_slice(&self.signed_prekey.expires_at_millis.to_be_bytes());
        out.extend_from_slice(
            &u32::try_from(self.one_time_prekeys.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for prekey in &self.one_time_prekeys {
            out.extend_from_slice(&prekey.id.to_be_bytes());
            write_field(&mut out, &prekey.kem_public);
        }
        write_field(&mut out, &self.signature);
        out
    }

    /// Parse bytes from [`PrekeyBundle::to_bytes`], strictly.
    /// Structural only — call [`PrekeyBundle::verify`] before use.
    ///
    /// # Errors
    ///
    /// Returns [`PrekeyError::Invalid`] on malformed input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        reader.expect_magic(BUNDLE_MAGIC)?;
        let version = reader.u8()?;
        let identity = PublicIdentity {
            signing_public: reader.field_exact(SIGNING_PUBLIC_LEN)?,
            kem_public: reader.field_exact(KEM_PUBLIC_LEN)?,
        };
        let signed_prekey = SignedPrekey {
            id: reader.u32()?,
            kem_public: reader.field_exact(KEM_PUBLIC_LEN)?,
            created_at_millis: reader.u64()?,
            expires_at_millis: reader.u64()?,
        };
        let count = reader.u32()?;
        if usize::try_from(count).unwrap_or(usize::MAX) > MAX_BUNDLE_ONE_TIME_PREKEYS {
            return Err(invalid("bundle one-time prekey count exceeds maximum"));
        }
        let mut one_time_prekeys = Vec::new();
        for _ in 0..count {
            one_time_prekeys.push(OneTimePrekey {
                id: reader.u32()?,
                kem_public: reader.field_exact(KEM_PUBLIC_LEN)?,
            });
        }
        let signature = reader.field_exact(SIGNATURE_LEN)?;
        reader.finish()?;
        Ok(Self {
            version,
            identity,
            signed_prekey,
            one_time_prekeys,
            signature,
        })
    }
}

/// What the initiator sends the responder: which prekeys were used
/// and the KEM ciphertexts to them. Carries no secret material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrekeyEncapsulation {
    /// Signed prekey generation encapsulated to.
    pub signed_prekey_id: u32,
    /// One-time prekey consumed, if any.
    pub one_time_prekey_id: Option<u32>,
    /// Hybrid KEM ciphertext to the signed prekey (1120 bytes).
    pub signed_ciphertext: Vec<u8>,
    /// Hybrid KEM ciphertext to the one-time prekey, if used.
    pub one_time_ciphertext: Option<Vec<u8>>,
}

impl PrekeyEncapsulation {
    /// Whether a one-time prekey contributed to the session secret.
    /// `false` means signed-prekey-only: still authenticated and
    /// encrypted, but without one-time forward secrecy. Surface
    /// this; never let it pass silently.
    #[must_use]
    pub fn used_one_time_prekey(&self) -> bool {
        self.one_time_prekey_id.is_some() && self.one_time_ciphertext.is_some()
    }

    /// Whether the one-time id and ciphertext agree (both present
    /// or both absent). A mismatch is malformed, never a silent
    /// downgrade to signed-only.
    #[must_use]
    pub fn one_time_consistent(&self) -> bool {
        self.one_time_prekey_id.is_some() == self.one_time_ciphertext.is_some()
    }

    /// Serialise for transport to the responder (in practice inside
    /// the first sealed/ratchet frame of the session).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(ENCAPSULATION_MAGIC);
        out.extend_from_slice(&self.signed_prekey_id.to_be_bytes());
        write_field(&mut out, &self.signed_ciphertext);
        match (self.one_time_prekey_id, &self.one_time_ciphertext) {
            (Some(id), Some(ciphertext)) => {
                out.push(1);
                out.extend_from_slice(&id.to_be_bytes());
                write_field(&mut out, ciphertext);
            }
            _ => out.push(0),
        }
        out
    }

    /// Parse bytes from [`PrekeyEncapsulation::to_bytes`], strictly.
    ///
    /// # Errors
    ///
    /// Returns [`PrekeyError::Invalid`] on malformed input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        reader.expect_magic(ENCAPSULATION_MAGIC)?;
        let signed_prekey_id = reader.u32()?;
        if signed_prekey_id == 0 {
            return Err(invalid("zero signed prekey id in encapsulation"));
        }
        let signed_ciphertext = reader.field_exact(KEM_CIPHERTEXT_LEN)?;
        let (one_time_prekey_id, one_time_ciphertext) = match reader.u8()? {
            0 => (None, None),
            1 => {
                let id = reader.u32()?;
                if id == 0 {
                    return Err(invalid("zero one-time prekey id in encapsulation"));
                }
                let ciphertext = reader.field_exact(KEM_CIPHERTEXT_LEN)?;
                (Some(id), Some(ciphertext))
            }
            other => return Err(invalid(format!("bad one-time flag {other}"))),
        };
        reader.finish()?;
        Ok(Self {
            signed_prekey_id,
            one_time_prekey_id,
            signed_ciphertext,
            one_time_ciphertext,
        })
    }
}

/// Combine the component secrets into session root material, bound
/// to the transcript (owner fingerprint, prekey ids, ciphertexts)
/// so a downgrade or substitution produces a different root, never
/// a silently weaker same root.
fn combine_secrets(
    owner_fingerprint: &str,
    encapsulation: &PrekeyEncapsulation,
    signed_secret: &Zeroizing<[u8; 32]>,
    one_time_secret: Option<&Zeroizing<[u8; 32]>>,
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new(signed_secret.to_vec());
    if let Some(secret) = one_time_secret {
        ikm.extend_from_slice(&**secret);
    }
    let mut transcript = Vec::new();
    write_field(&mut transcript, owner_fingerprint.as_bytes());
    transcript.extend_from_slice(&encapsulation.signed_prekey_id.to_be_bytes());
    write_field(&mut transcript, &encapsulation.signed_ciphertext);
    match (
        encapsulation.one_time_prekey_id,
        &encapsulation.one_time_ciphertext,
    ) {
        (Some(id), Some(ciphertext)) => {
            transcript.push(1);
            transcript.extend_from_slice(&id.to_be_bytes());
            write_field(&mut transcript, ciphertext);
        }
        _ => transcript.push(0),
    }
    derive_key(&ikm, &transcript, SESSION_INFO)
}

/// Initiator side: verify `bundle`, encapsulate to its signed
/// prekey and (when present) its first one-time prekey, and return
/// `(session_root_material, encapsulation_to_send)`.
///
/// The root material is input keying material for session
/// establishment (mix it into the ratchet root derivation); it is
/// not itself a message key.
///
/// # Errors
///
/// Propagates bundle verification errors; never encapsulates to an
/// unverified bundle.
pub fn encapsulate_to_bundle(
    bundle: &PrekeyBundle,
    now_millis: u64,
    expected_fingerprint: Option<&str>,
) -> Result<(Zeroizing<[u8; 32]>, PrekeyEncapsulation)> {
    bundle.verify(now_millis, expected_fingerprint)?;
    let signed_public = HybridKemPublicKey::from_bytes(&bundle.signed_prekey.kem_public)?;
    let (signed_secret, signed_ciphertext) = Identity::encapsulate_to(&signed_public)?;
    let (one_time_prekey_id, one_time_ciphertext, one_time_secret) =
        match bundle.one_time_prekeys.first() {
            Some(prekey) => {
                let public = HybridKemPublicKey::from_bytes(&prekey.kem_public)?;
                let (secret, ciphertext) = Identity::encapsulate_to(&public)?;
                (Some(prekey.id), Some(ciphertext), Some(secret))
            }
            None => (None, None, None),
        };
    let encapsulation = PrekeyEncapsulation {
        signed_prekey_id: bundle.signed_prekey.id,
        one_time_prekey_id,
        signed_ciphertext,
        one_time_ciphertext,
    };
    let root = combine_secrets(
        &bundle.fingerprint(),
        &encapsulation,
        &signed_secret,
        one_time_secret.as_ref(),
    );
    Ok((root, encapsulation))
}

struct StoredSignedPrekey {
    id: u32,
    keypair: HybridKemKeypair,
    created_at_millis: u64,
    expires_at_millis: u64,
    /// For the previous generation: retain secrets until this time.
    retained_until_millis: u64,
}

impl StoredSignedPrekey {
    fn generate(now_millis: u64) -> Self {
        Self {
            id: random_prekey_id(),
            keypair: HybridKemKeypair::generate(),
            created_at_millis: now_millis,
            expires_at_millis: now_millis.saturating_add(SIGNED_PREKEY_VALIDITY_MILLIS),
            retained_until_millis: now_millis.saturating_add(SIGNED_PREKEY_VALIDITY_MILLIS),
        }
    }

    fn public(&self) -> SignedPrekey {
        SignedPrekey {
            id: self.id,
            kem_public: self.keypair.public_key().to_bytes(),
            created_at_millis: self.created_at_millis,
            expires_at_millis: self.expires_at_millis,
        }
    }
}

fn random_prekey_id() -> u32 {
    let mut bytes = [0u8; 4];
    loop {
        SysRng
            .try_fill_bytes(&mut bytes)
            .expect("OS random source unavailable");
        let id = u32::from_be_bytes(bytes);
        if id != 0 {
            return id;
        }
    }
}

/// The owner's prekey secrets: current and previous signed prekey
/// generations plus the one-time prekey pool.
///
/// Secrets live here and in [`PrekeyStore::to_bytes`] snapshots
/// only; snapshots must be stored encrypted (the identity store),
/// never transmitted. One-time secrets are deleted on consumption —
/// that deletion *is* the forward secrecy, so snapshots taken
/// before consumption must not be restorable afterwards by an
/// attacker; keep snapshot retention short.
pub struct PrekeyStore {
    owner_fingerprint: String,
    signed: StoredSignedPrekey,
    previous: Option<StoredSignedPrekey>,
    one_time: BTreeMap<u32, HybridKemKeypair>,
    /// One-time ids handed out in a bundle, with allocation time.
    allocated_at: BTreeMap<u32, u64>,
}

impl PrekeyStore {
    /// Fresh store for `owner`: one signed prekey generation and
    /// [`DEFAULT_ONE_TIME_PREKEY_COUNT`] one-time prekeys.
    #[must_use]
    pub fn new(owner: &Identity, now_millis: u64) -> Self {
        let mut store = Self {
            owner_fingerprint: owner.fingerprint(),
            signed: StoredSignedPrekey::generate(now_millis),
            previous: None,
            one_time: BTreeMap::new(),
            allocated_at: BTreeMap::new(),
        };
        store.replenish_one_time(DEFAULT_ONE_TIME_PREKEY_COUNT);
        store
    }

    /// Fingerprint of the identity this store belongs to.
    #[must_use]
    pub fn owner_fingerprint(&self) -> &str {
        &self.owner_fingerprint
    }

    /// Current signed prekey generation id.
    #[must_use]
    pub fn signed_prekey_id(&self) -> u32 {
        self.signed.id
    }

    /// When the current signed prekey generation was created
    /// (status display only; never key material).
    #[must_use]
    pub fn signed_prekey_created_at_millis(&self) -> u64 {
        self.signed.created_at_millis
    }

    /// When the current signed prekey generation expires
    /// (status display only).
    #[must_use]
    pub fn signed_prekey_expires_at_millis(&self) -> u64 {
        self.signed.expires_at_millis
    }

    /// Whether the previous signed prekey generation is still
    /// retained for its grace window.
    #[must_use]
    pub fn has_previous_signed_prekey(&self) -> bool {
        self.previous.is_some()
    }

    /// One-time prekeys handed out in a bundle and awaiting
    /// consumption or allocation expiry.
    #[must_use]
    pub fn allocated_one_time_count(&self) -> usize {
        self.allocated_at
            .keys()
            .filter(|id| self.one_time.contains_key(id))
            .count()
    }

    /// One-time prekeys held (allocated and unallocated).
    #[must_use]
    pub fn one_time_count(&self) -> usize {
        self.one_time.len()
    }

    /// One-time prekeys not yet handed out in a bundle.
    #[must_use]
    pub fn unallocated_one_time_count(&self) -> usize {
        self.one_time
            .keys()
            .filter(|id| !self.allocated_at.contains_key(id))
            .count()
    }

    /// Generate one-time prekeys until the pool holds `target`
    /// (clamped to [`MAX_ONE_TIME_PREKEYS`]). Returns how many were
    /// added. Call after consumption to keep the pool topped up.
    pub fn replenish_one_time(&mut self, target: usize) -> usize {
        let target = target.min(MAX_ONE_TIME_PREKEYS);
        let mut added = 0;
        while self.one_time.len() < target {
            let mut id = random_prekey_id();
            while self.one_time.contains_key(&id) {
                id = random_prekey_id();
            }
            self.one_time.insert(id, HybridKemKeypair::generate());
            added += 1;
        }
        added
    }

    /// Whether the signed prekey should rotate at `now_millis`
    /// (age past the rotation interval, or expiry approaching).
    #[must_use]
    pub fn needs_rotation(&self, now_millis: u64) -> bool {
        now_millis
            >= self
                .signed
                .created_at_millis
                .saturating_add(SIGNED_PREKEY_ROTATE_AFTER_MILLIS)
            || now_millis >= self.signed.expires_at_millis
    }

    /// Rotate to a fresh signed prekey generation. The outgoing
    /// generation becomes the retained previous one (replacing any
    /// older previous, whose secrets are dropped — initiations to
    /// generations older than the previous will fail, which is the
    /// documented grace bound).
    pub fn rotate_signed_prekey(&mut self, now_millis: u64) {
        // The new generation id must differ from the outgoing
        // one: a collision would make the retained previous
        // generation unreachable (current id wins lookup) and
        // initiations to it silently decapsulate under the
        // wrong key.
        let mut fresh = StoredSignedPrekey::generate(now_millis);
        while fresh.id == self.signed.id
            || self
                .previous
                .as_ref()
                .is_some_and(|prev| prev.id == fresh.id)
        {
            fresh.id = random_prekey_id();
        }
        let mut outgoing = std::mem::replace(&mut self.signed, fresh);
        outgoing.retained_until_millis =
            now_millis.saturating_add(PREVIOUS_SIGNED_PREKEY_GRACE_MILLIS);
        self.previous = Some(outgoing);
    }

    /// Routine upkeep: rotate when due, drop the previous
    /// generation past its grace, recycle stale one-time
    /// allocations, and top the one-time pool back up to
    /// [`DEFAULT_ONE_TIME_PREKEY_COUNT`]. Safe to call on every
    /// app start / network regain.
    pub fn maintain(&mut self, now_millis: u64) {
        if self.needs_rotation(now_millis) {
            self.rotate_signed_prekey(now_millis);
        }
        if let Some(previous) = &self.previous
            && now_millis >= previous.retained_until_millis
        {
            self.previous = None;
        }
        self.allocated_at.retain(|id, allocated| {
            self.one_time.contains_key(id)
                && now_millis < allocated.saturating_add(ONE_TIME_ALLOCATION_TTL_MILLIS)
        });
        self.replenish_one_time(DEFAULT_ONE_TIME_PREKEY_COUNT);
    }

    /// Mint a signed bundle for one requester, allocating up to
    /// `max_one_time` fresh one-time prekeys into it (allocated ids
    /// are not handed to another requester until the allocation
    /// ages out via [`PrekeyStore::maintain`]).
    ///
    /// # Errors
    ///
    /// [`PrekeyError::Invalid`] if `owner` is not this store's
    /// identity — a bundle signed by the wrong identity would
    /// verify against the wrong fingerprint.
    /// [`PrekeyError::ExpiredBundle`] if the signed prekey has
    /// expired (rotate via [`PrekeyStore::maintain`] first). A
    /// failed handout allocates nothing.
    pub fn bundle(
        &mut self,
        owner: &Identity,
        now_millis: u64,
        max_one_time: usize,
    ) -> Result<PrekeyBundle> {
        if owner.fingerprint() != self.owner_fingerprint {
            return Err(invalid("prekey store belongs to a different identity"));
        }
        if now_millis >= self.signed.expires_at_millis
            || self.signed.created_at_millis > now_millis.saturating_add(MAX_CLOCK_SKEW_MILLIS)
        {
            return Err(PrekeyError::ExpiredBundle);
        }
        let unallocated: Vec<u32> = self
            .one_time
            .keys()
            .filter(|id| !self.allocated_at.contains_key(id))
            .take(max_one_time.min(MAX_BUNDLE_ONE_TIME_PREKEYS))
            .copied()
            .collect();
        let bundle = self.build_bundle(owner, &unallocated)?;
        // Allocate only once the bundle actually built: a failed
        // handout must not block these one-time prekeys for the
        // allocation TTL.
        for id in &unallocated {
            self.allocated_at.insert(*id, now_millis);
        }
        Ok(bundle)
    }

    fn build_bundle(&self, owner: &Identity, one_time_ids: &[u32]) -> Result<PrekeyBundle> {
        if owner.fingerprint() != self.owner_fingerprint {
            return Err(invalid("prekey store belongs to a different identity"));
        }
        let mut bundle = PrekeyBundle {
            version: PREKEY_BUNDLE_VERSION,
            identity: owner.to_public_identity(),
            signed_prekey: self.signed.public(),
            one_time_prekeys: one_time_ids
                .iter()
                .filter_map(|id| {
                    self.one_time.get(id).map(|keypair| OneTimePrekey {
                        id: *id,
                        kem_public: keypair.public_key().to_bytes(),
                    })
                })
                .collect(),
            signature: Vec::new(),
        };
        bundle.signature = owner.sign(&bundle.signing_bytes()).to_bytes();
        Ok(bundle)
    }

    /// Responder side: decapsulate an initiator's
    /// [`PrekeyEncapsulation`] into the same session root material
    /// [`encapsulate_to_bundle`] produced, consuming the one-time
    /// prekey secret in the process.
    ///
    /// With `require_one_time`, a signed-only encapsulation is
    /// refused — set this when policy demands one-time forward
    /// secrecy, so an attacker stripping the one-time ciphertext
    /// (or a stale signed-only bundle) cannot silently downgrade
    /// the session. The one-time secret is deleted only after both
    /// decapsulations structurally succeed, so a malformed
    /// ciphertext cannot burn a prekey; a well-formed encapsulation
    /// from anyone holding the bundle still can, which is inherent
    /// to one-time prekeys — replenish and rate-limit bundle
    /// handout.
    ///
    /// # Errors
    ///
    /// [`PrekeyError::UnknownPrekey`] for a consumed/pruned/foreign
    /// prekey id, [`PrekeyError::OneTimePrekeyRequired`] under the
    /// policy above, [`PrekeyError::Crypto`] for decapsulation
    /// failure.
    pub fn decapsulate(
        &mut self,
        encapsulation: &PrekeyEncapsulation,
        now_millis: u64,
        require_one_time: bool,
    ) -> Result<Zeroizing<[u8; 32]>> {
        let root = self.decapsulate_trial(encapsulation, now_millis, require_one_time)?;
        self.consume_one_time(encapsulation.one_time_prekey_id);
        Ok(root)
    }

    /// [`PrekeyStore::decapsulate`] without consuming the one-time
    /// secret. The session layer runs this first, authenticates
    /// the initiator's handshake, and only then calls
    /// [`PrekeyStore::consume_one_time`] — otherwise anyone who
    /// captured a bundle could burn its one-time prekeys by
    /// attaching the encapsulation to a garbage initiation, since
    /// hybrid decapsulation of a well-formed-length ciphertext
    /// succeeds (implicit rejection) for arbitrary bytes.
    ///
    /// # Errors
    ///
    /// [`PrekeyError::Invalid`] for a one-time id/ciphertext
    /// mismatch, [`PrekeyError::OneTimePrekeyRequired`] under
    /// the policy above, [`PrekeyError::UnknownPrekey`] for a
    /// consumed/pruned/foreign prekey id, and
    /// [`PrekeyError::Crypto`] for decapsulation failure.
    pub(crate) fn decapsulate_trial(
        &self,
        encapsulation: &PrekeyEncapsulation,
        now_millis: u64,
        require_one_time: bool,
    ) -> Result<Zeroizing<[u8; 32]>> {
        if !encapsulation.one_time_consistent() {
            return Err(invalid("one-time id/ciphertext mismatch"));
        }
        if require_one_time && !encapsulation.used_one_time_prekey() {
            return Err(PrekeyError::OneTimePrekeyRequired);
        }
        let signed_keypair = self.signed_keypair(encapsulation.signed_prekey_id, now_millis)?;
        let signed_secret = signed_keypair.decapsulate(&encapsulation.signed_ciphertext)?;
        let one_time_secret = match (
            encapsulation.one_time_prekey_id,
            &encapsulation.one_time_ciphertext,
        ) {
            (Some(id), Some(ciphertext)) => {
                let keypair = self
                    .one_time
                    .get(&id)
                    .ok_or(PrekeyError::UnknownPrekey(id))?;
                Some(keypair.decapsulate(ciphertext)?)
            }
            _ => None,
        };
        Ok(combine_secrets(
            &self.owner_fingerprint,
            encapsulation,
            &signed_secret,
            one_time_secret.as_ref(),
        ))
    }

    /// Delete a one-time secret after the session it seeded has
    /// been authenticated. Idempotent; `None` is a no-op.
    pub(crate) fn consume_one_time(&mut self, one_time_prekey_id: Option<u32>) {
        if let Some(id) = one_time_prekey_id {
            self.one_time.remove(&id);
            self.allocated_at.remove(&id);
        }
    }

    fn signed_keypair(&self, id: u32, now_millis: u64) -> Result<&HybridKemKeypair> {
        // The current generation stays decapsulatable for the same
        // grace the previous generation gets after rotation (an
        // initiation made against a then-valid bundle may arrive
        // after expiry), but not forever: if maintain() never ran,
        // an ancient signed secret must stop seeding sessions.
        if self.signed.id == id
            && now_millis
                < self
                    .signed
                    .expires_at_millis
                    .saturating_add(PREVIOUS_SIGNED_PREKEY_GRACE_MILLIS)
        {
            return Ok(&self.signed.keypair);
        }
        if let Some(previous) = &self.previous
            && previous.id == id
            && now_millis < previous.retained_until_millis
        {
            return Ok(&previous.keypair);
        }
        Err(PrekeyError::UnknownPrekey(id))
    }

    /// Serialise the store, **including secret keys**, for encrypted
    /// at-rest storage. Never transmit these bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::new());
        out.extend_from_slice(STORE_MAGIC);
        write_field(&mut out, self.owner_fingerprint.as_bytes());
        write_stored_signed(&mut out, &self.signed);
        match &self.previous {
            Some(previous) => {
                out.push(1);
                write_stored_signed(&mut out, previous);
            }
            None => out.push(0),
        }
        out.extend_from_slice(
            &u32::try_from(self.one_time.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for (id, keypair) in &self.one_time {
            out.extend_from_slice(&id.to_be_bytes());
            write_field(&mut out, &keypair.mlkem_secret_bytes());
            out.extend_from_slice(&*keypair.x25519_secret_bytes());
            let allocated = self.allocated_at.get(id).copied().unwrap_or(0);
            out.extend_from_slice(&allocated.to_be_bytes());
        }
        out
    }

    /// Restore a store from [`PrekeyStore::to_bytes`], strictly.
    ///
    /// # Errors
    ///
    /// Returns [`PrekeyError::Invalid`] on malformed input or bad
    /// secret lengths.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        reader.expect_magic(STORE_MAGIC)?;
        let owner_fingerprint = String::from_utf8(reader.field_exact(64)?)
            .map_err(|_| invalid("owner fingerprint is not UTF-8"))?;
        decode_fingerprint(&owner_fingerprint)?;
        let signed = read_stored_signed(&mut reader)?;
        let previous = match reader.u8()? {
            0 => None,
            1 => Some(read_stored_signed(&mut reader)?),
            other => return Err(invalid(format!("bad previous flag {other}"))),
        };
        if previous.as_ref().is_some_and(|prev| prev.id == signed.id) {
            return Err(invalid(
                "previous signed prekey id duplicates the current generation",
            ));
        }
        let count = reader.u32()?;
        if usize::try_from(count).unwrap_or(usize::MAX) > MAX_ONE_TIME_PREKEYS {
            return Err(invalid("one-time prekey count exceeds maximum"));
        }
        let mut one_time = BTreeMap::new();
        let mut allocated_at = BTreeMap::new();
        // The same secret under two ids (or as both signed and
        // one-time) would survive one-time consumption under
        // the other id, defeating forward secrecy on restore.
        let mut seen_publics = std::collections::HashSet::new();
        seen_publics.insert(signed.keypair.public_key().to_bytes());
        if let Some(previous) = &previous
            && !seen_publics.insert(previous.keypair.public_key().to_bytes())
        {
            return Err(invalid("previous signed prekey reuses the current key"));
        }
        for _ in 0..count {
            let id = reader.u32()?;
            let mlkem_secret = reader.field_exact(MLKEM_SECRET_LEN)?;
            let x25519_secret = reader.array::<32>()?;
            let allocated = reader.u64()?;
            if id == 0 || one_time.contains_key(&id) {
                return Err(invalid("duplicate or zero one-time prekey id in store"));
            }
            let keypair = HybridKemKeypair::from_secret_bytes(
                Zeroizing::new(mlkem_secret),
                Zeroizing::new(x25519_secret),
            )?;
            if !seen_publics.insert(keypair.public_key().to_bytes()) {
                return Err(invalid("one-time prekey reuses another prekey secret"));
            }
            one_time.insert(id, keypair);
            if allocated != 0 {
                allocated_at.insert(id, allocated);
            }
        }
        reader.finish()?;
        Ok(Self {
            owner_fingerprint,
            signed,
            previous,
            one_time,
            allocated_at,
        })
    }
}

fn write_stored_signed(out: &mut Vec<u8>, stored: &StoredSignedPrekey) {
    out.extend_from_slice(&stored.id.to_be_bytes());
    write_field(out, &stored.keypair.mlkem_secret_bytes());
    out.extend_from_slice(&*stored.keypair.x25519_secret_bytes());
    out.extend_from_slice(&stored.created_at_millis.to_be_bytes());
    out.extend_from_slice(&stored.expires_at_millis.to_be_bytes());
    out.extend_from_slice(&stored.retained_until_millis.to_be_bytes());
}

fn read_stored_signed(reader: &mut Reader<'_>) -> Result<StoredSignedPrekey> {
    let id = reader.u32()?;
    if id == 0 {
        return Err(invalid("zero signed prekey id in store"));
    }
    let mlkem_secret = reader.field_exact(MLKEM_SECRET_LEN)?;
    let x25519_secret = reader.array::<32>()?;
    let created_at_millis = reader.u64()?;
    let expires_at_millis = reader.u64()?;
    let retained_until_millis = reader.u64()?;
    if expires_at_millis <= created_at_millis || retained_until_millis < created_at_millis {
        return Err(invalid("stored signed prekey has inverted timestamps"));
    }
    // A restored snapshot must not pin an ancient signed secret
    // forever: validity and retention are bounded exactly as
    // bundle verification bounds them.
    if expires_at_millis - created_at_millis > MAX_SIGNED_PREKEY_VALIDITY_MILLIS
        || retained_until_millis
            > created_at_millis
                .saturating_add(MAX_SIGNED_PREKEY_VALIDITY_MILLIS)
                .saturating_add(2 * PREVIOUS_SIGNED_PREKEY_GRACE_MILLIS)
    {
        return Err(invalid("stored signed prekey validity exceeds maximum"));
    }
    Ok(StoredSignedPrekey {
        id,
        keypair: HybridKemKeypair::from_secret_bytes(
            Zeroizing::new(mlkem_secret),
            Zeroizing::new(x25519_secret),
        )?,
        created_at_millis,
        expires_at_millis,
        retained_until_millis,
    })
}

/// What a rendezvous announcement is for. Purposes are
/// domain-separated, so announcing presence does not reveal the
/// prekey rendezvous point, and vice versa. There is no mailbox
/// rendezvous purpose: mailbox/first-contact records are BEP 44
/// items, not announce infohashes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RendezvousPurpose {
    /// "I am online at this address" presence announcement.
    Presence,
    /// "I am online; fetch my current prekey bundle from me
    /// directly at this address."
    PrekeyBundle,
}

impl RendezvousPurpose {
    fn domain(self) -> &'static [u8] {
        match self {
            Self::Presence => b"presence",
            Self::PrekeyBundle => b"prekey-bundle",
        }
    }
}

/// Rendezvous epoch containing `now_millis`.
#[must_use]
pub fn rendezvous_epoch(now_millis: u64) -> u64 {
    now_millis / RENDEZVOUS_EPOCH_MILLIS
}

fn derive_infohash(ikm: &[u8], epoch: u64, purpose: RendezvousPurpose) -> [u8; INFOHASH_LEN] {
    debug_assert!(
        ikm.len() >= 32,
        "rendezvous ikm must carry at least 32 bytes of entropy"
    );
    let mut info = RENDEZVOUS_INFO.to_vec();
    info.push(0);
    info.extend_from_slice(purpose.domain());
    let derived = derive_key(ikm, &epoch.to_be_bytes(), &info);
    let mut infohash = [0u8; INFOHASH_LEN];
    infohash.copy_from_slice(&derived[..INFOHASH_LEN]);
    infohash
}

/// Public rendezvous infohash for `fingerprint_hex` in `epoch`:
/// findable by anyone who knows the fingerprint, unlinkable across
/// epochs and purposes to anyone who does not. See module docs for
/// the confirmation-attack limit and the secret flavour.
///
/// # Errors
///
/// Returns [`PrekeyError::Invalid`] if the fingerprint is not
/// 64 hex characters.
pub fn rendezvous_infohash(
    fingerprint_hex: &str,
    epoch: u64,
    purpose: RendezvousPurpose,
) -> Result<[u8; INFOHASH_LEN]> {
    let fingerprint = decode_fingerprint(fingerprint_hex)?;
    Ok(derive_infohash(&fingerprint, epoch, purpose))
}

/// Secret rendezvous infohash from a contact-shared secret: knowing
/// the peer's fingerprint is not enough to find or watch them.
/// Both sides must hold the same secret (for example derived from
/// an established session; at least 32 bytes of entropy) and agree
/// on the purpose.
#[must_use]
pub fn secret_rendezvous_infohash(
    shared_secret: &[u8],
    epoch: u64,
    purpose: RendezvousPurpose,
) -> [u8; INFOHASH_LEN] {
    derive_infohash(shared_secret, epoch, purpose)
}

/// Infohashes to look up at `now_millis`: current, next, and
/// previous epoch (freshest first), absorbing clock skew and
/// boundary races. Announce
/// under the current epoch (and the next one shortly before the
/// boundary, so lookups never fall in a gap).
///
/// # Errors
///
/// Returns [`PrekeyError::Invalid`] if the fingerprint is not
/// 64 hex characters.
pub fn lookup_infohashes(
    fingerprint_hex: &str,
    now_millis: u64,
    purpose: RendezvousPurpose,
) -> Result<Vec<(u64, [u8; INFOHASH_LEN])>> {
    let fingerprint = decode_fingerprint(fingerprint_hex)?;
    Ok(lookup_infohashes_from_ikm(
        &fingerprint,
        now_millis,
        purpose,
    ))
}

/// Secret flavour of [`lookup_infohashes`]: current/next/previous
/// epoch infohashes derived from a contact-shared secret, so even
/// knowing the fingerprint does not let an observer compute where
/// to watch. Preferred whenever a shared secret exists.
#[must_use]
pub fn secret_lookup_infohashes(
    shared_secret: &[u8],
    now_millis: u64,
    purpose: RendezvousPurpose,
) -> Vec<(u64, [u8; INFOHASH_LEN])> {
    lookup_infohashes_from_ikm(shared_secret, now_millis, purpose)
}

fn lookup_infohashes_from_ikm(
    ikm: &[u8],
    now_millis: u64,
    purpose: RendezvousPurpose,
) -> Vec<(u64, [u8; INFOHASH_LEN])> {
    let epoch = rendezvous_epoch(now_millis);
    // Freshest first: candidate order is dial order, so a stale
    // previous-epoch announcement must never outrank the current
    // epoch's endpoint (port/IP churn makes the old one dead).
    // Next epoch second (early-announce window / clock skew),
    // previous last as the skew fallback.
    // Order-preserving dedup: at epoch 0 the saturating
    // previous epoch equals the current one but is not
    // adjacent to it, so `Vec::dedup` would keep a duplicate
    // lookup (and a duplicate dial) of epoch 0.
    let mut epochs: Vec<u64> = Vec::with_capacity(3);
    for candidate in [epoch, epoch.saturating_add(1), epoch.saturating_sub(1)] {
        if !epochs.contains(&candidate) {
            epochs.push(candidate);
        }
    }
    epochs
        .into_iter()
        .map(|e| (e, derive_infohash(ikm, e, purpose)))
        .collect()
}

/// Infohash(es) to announce under at `now_millis`: the current
/// epoch, plus the next epoch when within 10 minutes of the
/// boundary so contacts looking up the next epoch find us without
/// a gap.
///
/// # Errors
///
/// Returns [`PrekeyError::Invalid`] if the fingerprint is not
/// 64 hex characters.
pub fn announce_infohashes(
    fingerprint_hex: &str,
    now_millis: u64,
    purpose: RendezvousPurpose,
) -> Result<Vec<(u64, [u8; INFOHASH_LEN])>> {
    let fingerprint = decode_fingerprint(fingerprint_hex)?;
    Ok(announce_infohashes_from_ikm(
        &fingerprint,
        now_millis,
        purpose,
    ))
}

/// Secret flavour of [`announce_infohashes`]: current epoch (plus
/// next near the boundary) derived from a contact-shared secret.
#[must_use]
pub fn secret_announce_infohashes(
    shared_secret: &[u8],
    now_millis: u64,
    purpose: RendezvousPurpose,
) -> Vec<(u64, [u8; INFOHASH_LEN])> {
    announce_infohashes_from_ikm(shared_secret, now_millis, purpose)
}

fn announce_infohashes_from_ikm(
    ikm: &[u8],
    now_millis: u64,
    purpose: RendezvousPurpose,
) -> Vec<(u64, [u8; INFOHASH_LEN])> {
    let epoch = rendezvous_epoch(now_millis);
    let mut out = vec![(epoch, derive_infohash(ikm, epoch, purpose))];
    let into_epoch = now_millis % RENDEZVOUS_EPOCH_MILLIS;
    if RENDEZVOUS_EPOCH_MILLIS - into_epoch <= 10 * 60 * 1000 {
        let next = epoch.saturating_add(1);
        if next != epoch {
            out.push((next, derive_infohash(ikm, next, purpose)));
        }
    }
    out
}

fn decode_fingerprint(fingerprint_hex: &str) -> Result<[u8; 32]> {
    // Byte-wise, never &str slicing: a 64-byte multibyte string
    // would slice across a char boundary and panic on peer input.
    fn nibble(byte: u8) -> Result<u8> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(invalid("fingerprint is not hex")),
        }
    }
    if fingerprint_hex.len() != 64 {
        return Err(invalid("fingerprint must be 64 hex characters"));
    }
    let bytes = fingerprint_hex.as_bytes();
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = (nibble(bytes[i * 2])? << 4) | nibble(bytes[i * 2 + 1])?;
    }
    Ok(out)
}

fn write_field(out: &mut Vec<u8>, field: &[u8]) {
    debug_assert!(
        u32::try_from(field.len()).is_ok(),
        "field longer than u32::MAX would truncate its length prefix"
    );
    out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(field);
}

/// Strict big-endian reader.
struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| invalid("length overflow"))?;
        if end > self.bytes.len() {
            return Err(invalid("truncated data"));
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn expect_magic(&mut self, magic: &[u8]) -> Result<()> {
        if self.take(magic.len())? == magic {
            Ok(())
        } else {
            Err(invalid("bad magic"))
        }
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes: [u8; 4] = self.take(4)?.try_into().map_err(|_| invalid("bad u32"))?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64> {
        let bytes: [u8; 8] = self.take(8)?.try_into().map_err(|_| invalid("bad u64"))?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| invalid("bad fixed array"))
    }

    fn field_exact(&mut self, expected: usize) -> Result<Vec<u8>> {
        let len = usize::try_from(self.u32()?).map_err(|_| invalid("field too large"))?;
        if len != expected {
            return Err(invalid("field has the wrong length"));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn finish(&self) -> Result<()> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(invalid("trailing bytes"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    #[test]
    fn bundle_verifies_and_encapsulation_round_trips_with_one_time() {
        let owner = Identity::generate();
        let mut store = PrekeyStore::new(&owner, NOW);
        let bundle = store.bundle(&owner, NOW, 5).unwrap();
        assert_eq!(bundle.one_time_prekeys.len(), 5);
        bundle.verify(NOW, Some(&owner.fingerprint())).unwrap();
        // Serialised bundle verifies identically.
        let parsed = PrekeyBundle::from_bytes(&bundle.to_bytes()).unwrap();
        assert_eq!(parsed, bundle);

        let (initiator_root, encapsulation) =
            encapsulate_to_bundle(&bundle, NOW, Some(&owner.fingerprint())).unwrap();
        assert!(encapsulation.used_one_time_prekey());
        let wire = PrekeyEncapsulation::from_bytes(&encapsulation.to_bytes()).unwrap();
        assert_eq!(wire, encapsulation);
        let responder_root = store.decapsulate(&wire, NOW, true).unwrap();
        assert_eq!(initiator_root, responder_root);
        // One-time secret is consumed: replay fails.
        assert!(matches!(
            store.decapsulate(&wire, NOW, true),
            Err(PrekeyError::UnknownPrekey(_))
        ));
    }

    #[test]
    fn bundles_allocate_disjoint_one_time_prekeys() {
        let owner = Identity::generate();
        let mut store = PrekeyStore::new(&owner, NOW);
        let first = store.bundle(&owner, NOW, 5).unwrap();
        let second = store.bundle(&owner, NOW, 5).unwrap();
        let first_ids: Vec<u32> = first.one_time_prekeys.iter().map(|p| p.id).collect();
        assert!(
            second
                .one_time_prekeys
                .iter()
                .all(|p| !first_ids.contains(&p.id))
        );
        assert_eq!(store.unallocated_one_time_count(), 10);
        // Stale allocations recycle on maintain.
        store.maintain(NOW + ONE_TIME_ALLOCATION_TTL_MILLIS + 1);
        assert_eq!(store.unallocated_one_time_count(), store.one_time_count());
    }

    #[test]
    fn signed_only_bundle_is_flagged_and_refusable() {
        let owner = Identity::generate();
        let mut store = PrekeyStore::new(&owner, NOW);
        let bundle = store.bundle(&owner, NOW, 0).unwrap();
        let (root, encapsulation) = encapsulate_to_bundle(&bundle, NOW, None).unwrap();
        assert!(!encapsulation.used_one_time_prekey());
        assert!(matches!(
            store.decapsulate(&encapsulation, NOW, true),
            Err(PrekeyError::OneTimePrekeyRequired)
        ));
        assert_eq!(store.decapsulate(&encapsulation, NOW, false).unwrap(), root);
    }

    #[test]
    fn tampered_or_wrong_identity_bundle_is_rejected() {
        let owner = Identity::generate();
        let mut store = PrekeyStore::new(&owner, NOW);
        let bundle = store.bundle(&owner, NOW, 2).unwrap();
        // Wrong expected contact.
        let stranger = Identity::generate();
        assert!(bundle.verify(NOW, Some(&stranger.fingerprint())).is_err());
        // Swapped one-time prekey breaks the signature.
        let mut tampered = bundle.clone();
        tampered.one_time_prekeys[0].kem_public = Identity::generate().kem_public().to_bytes();
        assert!(tampered.verify(NOW, None).is_err());
        assert!(encapsulate_to_bundle(&tampered, NOW, None).is_err());
        // Extended signed-prekey expiry breaks the signature too.
        let mut extended = bundle.clone();
        extended.signed_prekey.expires_at_millis += SIGNED_PREKEY_VALIDITY_MILLIS;
        assert!(extended.verify(NOW, None).is_err());
        // Expired bundle refused even though signature is genuine.
        assert!(matches!(
            bundle.verify(bundle.signed_prekey.expires_at_millis, None),
            Err(PrekeyError::ExpiredBundle)
        ));
        // Bundle minting for the wrong identity is refused.
        assert!(store.bundle(&stranger, NOW, 1).is_err());
    }

    #[test]
    fn rotation_keeps_previous_generation_for_grace_then_drops_it() {
        let owner = Identity::generate();
        let mut store = PrekeyStore::new(&owner, NOW);
        let old_bundle = store.bundle(&owner, NOW, 1).unwrap();
        let (_root, encapsulation) = encapsulate_to_bundle(&old_bundle, NOW, None).unwrap();
        assert!(!store.needs_rotation(NOW));
        let rotate_at = NOW + SIGNED_PREKEY_ROTATE_AFTER_MILLIS;
        assert!(store.needs_rotation(rotate_at));
        store.rotate_signed_prekey(rotate_at);
        assert_ne!(store.signed_prekey_id(), old_bundle.signed_prekey.id);
        // In-flight initiation to the previous generation still works.
        assert!(store.decapsulate(&encapsulation, rotate_at, true).is_ok());
        // After grace, the previous generation is gone.
        let old_bundle2 = {
            let mut fresh = PrekeyStore::new(&owner, NOW);
            let bundle = fresh.bundle(&owner, NOW, 0).unwrap();
            let (_r, enc) = encapsulate_to_bundle(&bundle, NOW, None).unwrap();
            fresh.rotate_signed_prekey(NOW);
            assert!(
                fresh
                    .decapsulate(&enc, NOW + PREVIOUS_SIGNED_PREKEY_GRACE_MILLIS + 1, false)
                    .is_err()
            );
            bundle
        };
        assert_eq!(old_bundle2.one_time_prekeys.len(), 0);
    }

    #[test]
    fn store_snapshot_restores_secrets_and_allocations() {
        let owner = Identity::generate();
        let mut store = PrekeyStore::new(&owner, NOW);
        let bundle = store.bundle(&owner, NOW, 3).unwrap();
        let (root, encapsulation) = encapsulate_to_bundle(&bundle, NOW, None).unwrap();
        let mut restored = PrekeyStore::from_bytes(&store.to_bytes()).unwrap();
        assert_eq!(restored.owner_fingerprint(), owner.fingerprint());
        assert_eq!(restored.signed_prekey_id(), store.signed_prekey_id());
        assert_eq!(restored.one_time_count(), store.one_time_count());
        assert_eq!(
            restored.unallocated_one_time_count(),
            store.unallocated_one_time_count()
        );
        assert_eq!(
            restored.decapsulate(&encapsulation, NOW, true).unwrap(),
            root
        );
        assert!(PrekeyStore::from_bytes(b"junk").is_err());
    }

    #[test]
    fn replenish_beyond_old_cap() {
        // No small fixed cap: replenishing past the old
        // 100-prekey ceiling works (the safety ceiling is
        // MAX_ONE_TIME_PREKEYS, far above any real batch).
        const _: () = assert!(MAX_ONE_TIME_PREKEYS >= 1_000_000);
        let owner = Identity::generate();
        let mut store = PrekeyStore::new(&owner, NOW);
        store.replenish_one_time(150);
        assert_eq!(store.one_time_count(), 150);
    }

    #[test]
    fn rendezvous_infohashes_rotate_and_separate_purposes() {
        let owner = Identity::generate();
        let fingerprint = owner.fingerprint();
        let epoch = rendezvous_epoch(NOW);
        let presence =
            rendezvous_infohash(&fingerprint, epoch, RendezvousPurpose::Presence).unwrap();
        assert_eq!(presence.len(), INFOHASH_LEN);
        // Deterministic for contacts who know the fingerprint.
        assert_eq!(
            presence,
            rendezvous_infohash(&fingerprint, epoch, RendezvousPurpose::Presence).unwrap()
        );
        // Unlinkable across epochs and purposes.
        assert_ne!(
            presence,
            rendezvous_infohash(&fingerprint, epoch + 1, RendezvousPurpose::Presence).unwrap()
        );
        assert_ne!(
            presence,
            rendezvous_infohash(&fingerprint, epoch, RendezvousPurpose::PrekeyBundle).unwrap()
        );
        // Different identity, different rendezvous.
        let other = Identity::generate();
        assert_ne!(
            presence,
            rendezvous_infohash(&other.fingerprint(), epoch, RendezvousPurpose::Presence).unwrap()
        );
        // Secret flavour: fingerprint knowledge alone does not derive it.
        let secret = [9u8; 32];
        assert_ne!(
            presence,
            secret_rendezvous_infohash(&secret, epoch, RendezvousPurpose::Presence)
        );
        assert_eq!(
            secret_rendezvous_infohash(&secret, epoch, RendezvousPurpose::Presence),
            secret_rendezvous_infohash(&secret, epoch, RendezvousPurpose::Presence)
        );
        assert!(rendezvous_infohash("not-hex", epoch, RendezvousPurpose::Presence).is_err());
    }

    #[test]
    fn lookup_and_announce_windows_cover_boundaries() {
        let owner = Identity::generate();
        let fingerprint = owner.fingerprint();
        let lookups = lookup_infohashes(&fingerprint, NOW, RendezvousPurpose::Presence).unwrap();
        assert_eq!(lookups.len(), 3);
        let epoch = rendezvous_epoch(NOW);
        // Freshest first: current, next (early-announce/skew),
        // previous (skew fallback) — candidate order is dial
        // order, a stale previous-epoch endpoint must not
        // outrank the current one.
        assert_eq!(lookups[0].0, epoch);
        assert_eq!(lookups[1].0, epoch + 1);
        assert_eq!(lookups[2].0, epoch - 1);
        // Epoch 0: previous saturates to current; no duplicate.
        let epoch_zero = lookup_infohashes(&fingerprint, 0, RendezvousPurpose::Presence).unwrap();
        assert_eq!(
            epoch_zero.iter().map(|(e, _)| *e).collect::<Vec<_>>(),
            vec![0, 1]
        );
        // Mid-epoch: announce current only.
        let mid_epoch = epoch * RENDEZVOUS_EPOCH_MILLIS + RENDEZVOUS_EPOCH_MILLIS / 2;
        assert_eq!(
            announce_infohashes(&fingerprint, mid_epoch, RendezvousPurpose::Presence)
                .unwrap()
                .len(),
            1
        );
        // Near boundary: announce current and next; the next matches
        // what a contact's lookup window will ask for.
        let near_boundary = (epoch + 1) * RENDEZVOUS_EPOCH_MILLIS - 60_000;
        let announces =
            announce_infohashes(&fingerprint, near_boundary, RendezvousPurpose::Presence).unwrap();
        assert_eq!(announces.len(), 2);
        assert_eq!(announces[1].0, epoch + 1);
        assert_eq!(
            announces[1].1,
            rendezvous_infohash(&fingerprint, epoch + 1, RendezvousPurpose::Presence).unwrap()
        );
    }

    #[test]
    fn decode_fingerprint_multibyte_input_errors_instead_of_panicking() {
        // 64 bytes, 32 chars: byte-offset &str slicing would panic.
        let multibyte = "\u{e9}".repeat(32);
        assert_eq!(multibyte.len(), 64);
        assert!(decode_fingerprint(&multibyte).is_err());
        assert!(rendezvous_infohash(&multibyte, 0, RendezvousPurpose::Presence).is_err());
    }

    #[test]
    fn failed_bundle_handout_does_not_burn_allocation() {
        let owner = Identity::generate();
        let stranger = Identity::generate();
        let now = 1_800_000_000_000;
        let mut store = PrekeyStore::new(&owner, now);
        assert!(store.bundle(&stranger, now, 3).is_err());
        assert_eq!(store.allocated_one_time_count(), 0);
        // Expired signed prekey: refuse to mint, allocate nothing.
        let expired = now + SIGNED_PREKEY_VALIDITY_MILLIS;
        assert!(matches!(
            store.bundle(&owner, expired, 3),
            Err(PrekeyError::ExpiredBundle)
        ));
        assert_eq!(store.allocated_one_time_count(), 0);
    }

    #[test]
    fn oversized_bundle_and_wrong_length_fields_are_refused() {
        let owner = Identity::generate();
        let mut store = PrekeyStore::new(&owner, NOW);
        let mut bundle = store.bundle(&owner, NOW, 2).unwrap();
        // Wrong-length key field: refused by shape, before the
        // signature over a copied bundle is checked.
        bundle.one_time_prekeys[0].kem_public = vec![0u8; 64 * 1024];
        assert!(bundle.verify(NOW, None).is_err());
        // More one-time prekeys than one handout may carry.
        let mut bundle = store.bundle(&owner, NOW, 2).unwrap();
        let filler = bundle.one_time_prekeys[0].clone();
        bundle.one_time_prekeys = vec![filler; MAX_BUNDLE_ONE_TIME_PREKEYS + 1];
        assert!(bundle.verify(NOW, None).is_err());
        // Encapsulation with a truncated ciphertext is malformed
        // at parse, never decapsulated.
        let (_root, encapsulation) =
            encapsulate_to_bundle(&store.bundle(&owner, NOW, 1).unwrap(), NOW, None).unwrap();
        let mut wire = encapsulation.to_bytes();
        wire.truncate(wire.len() - 1);
        assert!(PrekeyEncapsulation::from_bytes(&wire).is_err());
    }

    #[test]
    fn verify_refuses_prekey_reusing_signed_or_identity_key() {
        let owner = Identity::generate();
        let now = 1_800_000_000_000;
        let mut store = PrekeyStore::new(&owner, now);
        let mut bundle = store.bundle(&owner, now, 2).unwrap();
        bundle.one_time_prekeys[0].kem_public = bundle.signed_prekey.kem_public.clone();
        bundle.signature = owner.sign(&bundle.signing_bytes()).to_bytes();
        let err = bundle.verify(now, None).unwrap_err();
        assert!(err.to_string().contains("reuses"), "error: {err}");
    }
}
