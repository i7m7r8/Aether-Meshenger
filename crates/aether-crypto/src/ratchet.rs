//! Triple Ratchet: Signal-style Double Ratchet plus a sparse
//! post-quantum ratchet (SPQR-style, ML-KEM-768), v3 wire format.
//!
//! Construction:
//! - A DH ratchet over `X25519`: each side rotates its DH keypair with
//!   [`Ratchet::rotate`]; a new remote DH public key in a message header
//!   triggers a root-key ratchet.
//! - A symmetric ratchet over HKDF-SHA-256: each chain step derives a
//!   fresh message key and the next chain key.
//! - Headers are encrypted: each chain has a direction-separated
//!   header key (initiator->responder and responder->initiator keys
//!   differ, audit H1) derived from the root key before the chain was
//!   created, and the 40-byte header
//!   is ChaCha20-Poly1305 encrypted under it. Message bodies are
//!   ChaCha20-Poly1305 AEAD, AAD-bound to the encrypted header.
//! - Out-of-order delivery: a memory-bounded skipped-message store
//!   ([`MAX_SKIPPED_KEYS`] keys, oldest evicted first) holds message
//!   keys for messages that arrive
//!   late. A message that arrives after a DH rotation finalises the
//!   previous receiving chain up to the header's previous-chain length,
//!   caching its skipped keys.
//!
//! Post-quantum ratchet (the third ratchet, Signal SPQR-style):
//! every DH rotation also performs a sparse ML-KEM-768 step. Each
//! side holds a rotating ML-KEM keypair; its encapsulation key is
//! announced inside the encrypted header of the first
//! [`PQ_MATERIAL_REPEATS`] messages of a chain, and a rotation
//! encapsulates to the peer's announced key, mixing the ML-KEM
//! shared secret (bound to the ciphertext) into the root key
//! before the new sending chain is derived. The ciphertext rides
//! in the same repeated headers, so losing or reordering the
//! first messages of a chain does not lose the PQ step; the
//! receiver decapsulates and mixes the same secret before
//! deriving its new receiving chain. PQ material is therefore
//! sparse (about 2.3 KiB on a few messages per rotation, none
//! otherwise) while post-compromise healing no longer rests on
//! X25519 alone: after both sides rotate once with fresh ML-KEM
//! keys, a quantum adversary who recorded everything and later
//! compromises the classical state still cannot derive the new
//! root. The initial chain's PQ protection comes from the
//! PQXDH-style hybrid-KEM handshake (see `noise.rs`/`prekeys`).
//!
//! Properties: forward secrecy (old chain/message keys are overwritten)
//! and post-compromise security after a DH+PQ rotation.
//!
//! Honest limits: this has not been audited and is not a drop-in Signal
//! implementation. Messages must be processed in causal order across DH
//! rotations: a message from a newer chain that arrives before an older
//! rotation message is processed cannot be decrypted yet, and both sides
//! rotating at the same time (before processing each other's rotation)
//! diverges the root keys. Within one chain, out-of-order delivery is
//! fully supported. Only the previous chain's header key is kept, so a
//! message from two chains ago that arrives after two rotations is
//! rejected. This is not Signal's wire format and has not been
//! audited; the PQ step is epoch-per-rotation rather than
//! Signal's chunked Braid, so a rotation message is visibly
//! larger (rotation timing leaks, content does not), and a peer
//! that never announces an ML-KEM key gets classical-only
//! rotations, which [`Ratchet::pq_ratchet_steps`] makes visible
//! instead of silent. v3 headers are variable-length; v2 peers
//! cannot parse them — both sides must update.

use std::collections::{HashMap, VecDeque};

use ml_kem::kem::{Ciphertext, Decapsulate, Encapsulate, Kem, Key, KeyExport};
use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
use ml_kem::{MlKem768, Seed};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{decrypt, derive_key, encrypt};
use crate::{CryptoError, Result};

/// Fixed part of a v3 header plaintext: DH public key (32) +
/// message number (4) + previous chain length (4) + PQ flags (1).
const HEADER_FIXED_LEN: usize = 41;
/// ML-KEM-768 encapsulation key length.
const PQ_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length.
const PQ_CT_LEN: usize = 1088;
/// PQ key identifier length: first bytes of BLAKE3(encapsulation
/// key), enough to pick the right retained decapsulation key.
const PQ_KEY_ID_LEN: usize = 8;
/// Header flag: an ML-KEM encapsulation-key announcement follows
/// the fixed part (`epoch u64be || key_id || ek`).
const PQ_FLAG_EK: u8 = 0x01;
/// Header flag: an ML-KEM ciphertext for the peer's announced
/// key follows (`epoch u64be || key_id || ct`).
const PQ_FLAG_CT: u8 = 0x02;
/// How many leading messages of a chain repeat the PQ
/// announcement/ciphertext, so loss or reordering of the first
/// messages of a chain cannot lose the PQ step.
pub const PQ_MATERIAL_REPEATS: u8 = 8;
/// Own ML-KEM decapsulation keys retained (newest last), so a
/// ciphertext encapsulated to a recently rotated-away key still
/// decapsulates. Bounded memory; older keys are wiped.
const PQ_OWN_KEYS_RETAINED: usize = 8;
/// Maximum number of skipped message keys held per ratchet:
/// `65_536`. This is a memory/work bound, not a usage limit — a
/// peer who was offline while a busy group sent tens of
/// thousands of messages still decrypts the backlog arriving
/// out of order, where the old 1000-key bound rejected it.
/// Each cached key costs roughly 128 bytes with map overhead,
/// so the worst case is ~8 MiB per session, reached only when
/// an authenticated peer really sent that many undelivered
/// messages (the header AEAD must verify before any stepping
/// happens, so a stranger cannot force the allocation).
/// Older keys are evicted first. A single gap larger than
/// this is rejected instead of being stepped through, which
/// bounds the HKDF work one message can force.
pub const MAX_SKIPPED_KEYS: u32 = 65_536;

/// Rotate the DH keypair (rekey) after this many messages have been
/// sent in the current chain. [`Ratchet::should_rekey`] reports when
/// the threshold is reached; [`Ratchet::rekey`] performs the rotation.
pub const REKEY_AFTER_MESSAGES: u32 = 100;

/// ML-KEM encapsulation-key announcement carried in a header:
/// the sender's current sparse-PQ-ratchet key, so the peer can
/// encapsulate to it at its next rotation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PqKeyAnnouncement {
    /// Sender's PQ epoch (increments at every rotation); stale
    /// announcements arriving late never replace a newer key.
    pub epoch: u64,
    /// Identifier of `encapsulation_key` (see [`pq_key_id`]).
    pub key_id: [u8; PQ_KEY_ID_LEN],
    /// ML-KEM-768 encapsulation key (1184 bytes).
    pub encapsulation_key: Vec<u8>,
}

/// ML-KEM ciphertext carried in a header: the sender's sparse
/// PQ ratchet step for this chain, encapsulated to the key the
/// receiver announced under `key_id`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PqCiphertext {
    /// Sender's PQ epoch at the rotation that produced this.
    pub epoch: u64,
    /// Identifier of the receiver key this was encapsulated to.
    pub key_id: [u8; PQ_KEY_ID_LEN],
    /// ML-KEM-768 ciphertext (1088 bytes).
    pub ciphertext: Vec<u8>,
}

/// Identifier for an ML-KEM encapsulation key.
fn pq_key_id(encapsulation_key: &[u8]) -> [u8; PQ_KEY_ID_LEN] {
    let hash = blake3::hash(encapsulation_key);
    let mut id = [0u8; PQ_KEY_ID_LEN];
    id.copy_from_slice(&hash.as_bytes()[..PQ_KEY_ID_LEN]);
    id
}

/// Header of a ratchet message: DH public key + counters + the
/// sparse post-quantum ratchet material for this chain, if any.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RatchetHeader {
    /// Sender's current DH public key (32 bytes).
    pub dh_public: [u8; 32],
    /// Message number in the current sending chain.
    pub message_number: u32,
    /// Number of messages the sender sent in its previous sending
    /// chain. The receiver uses this to finalise its previous
    /// receiving chain (caching skipped keys) when it sees a new DH
    /// public key.
    pub previous_chain_length: u32,
    /// Sender's ML-KEM key announcement (first messages of a
    /// chain only).
    pub pq_key: Option<PqKeyAnnouncement>,
    /// ML-KEM ciphertext mixing fresh PQ secret into this
    /// chain's root (first messages of a rotated chain only).
    pub pq_ciphertext: Option<PqCiphertext>,
}

impl RatchetHeader {
    fn to_bytes(&self) -> Vec<u8> {
        let mut flags = 0u8;
        if self.pq_key.is_some() {
            flags |= PQ_FLAG_EK;
        }
        if self.pq_ciphertext.is_some() {
            flags |= PQ_FLAG_CT;
        }
        let mut out = Vec::with_capacity(HEADER_FIXED_LEN);
        out.extend_from_slice(&self.dh_public);
        out.extend_from_slice(&self.message_number.to_be_bytes());
        out.extend_from_slice(&self.previous_chain_length.to_be_bytes());
        out.push(flags);
        if let Some(key) = &self.pq_key {
            out.extend_from_slice(&key.epoch.to_be_bytes());
            out.extend_from_slice(&key.key_id);
            out.extend_from_slice(&key.encapsulation_key);
        }
        if let Some(ct) = &self.pq_ciphertext {
            out.extend_from_slice(&ct.epoch.to_be_bytes());
            out.extend_from_slice(&ct.key_id);
            out.extend_from_slice(&ct.ciphertext);
        }
        out
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_FIXED_LEN {
            return Err(CryptoError::InvalidInput(format!(
                "ratchet header must be at least {HEADER_FIXED_LEN} bytes"
            )));
        }
        let mut dh_public = [0u8; 32];
        dh_public.copy_from_slice(&bytes[..32]);
        let message_number = u32::from_be_bytes(
            bytes[32..36]
                .try_into()
                .map_err(|_| CryptoError::InvalidInput("bad message number".to_string()))?,
        );
        let previous_chain_length = u32::from_be_bytes(
            bytes[36..40]
                .try_into()
                .map_err(|_| CryptoError::InvalidInput("bad previous chain length".to_string()))?,
        );
        let flags = bytes[40];
        if flags & !(PQ_FLAG_EK | PQ_FLAG_CT) != 0 {
            return Err(CryptoError::InvalidInput(
                "unknown ratchet header PQ flags".into(),
            ));
        }
        let mut offset = HEADER_FIXED_LEN;
        let mut take = |len: usize| -> Result<&[u8]> {
            let end = offset
                .checked_add(len)
                .filter(|end| *end <= bytes.len())
                .ok_or_else(|| CryptoError::InvalidInput("truncated PQ header material".into()))?;
            let slice = &bytes[offset..end];
            offset = end;
            Ok(slice)
        };
        let pq_key = if flags & PQ_FLAG_EK != 0 {
            let epoch = u64::from_be_bytes(
                take(8)?
                    .try_into()
                    .map_err(|_| CryptoError::InvalidInput("bad PQ epoch".into()))?,
            );
            let key_id: [u8; PQ_KEY_ID_LEN] = take(PQ_KEY_ID_LEN)?
                .try_into()
                .map_err(|_| CryptoError::InvalidInput("bad PQ key id".into()))?;
            let encapsulation_key = take(PQ_EK_LEN)?.to_vec();
            if pq_key_id(&encapsulation_key) != key_id {
                return Err(CryptoError::InvalidInput(
                    "PQ key announcement id does not match key".into(),
                ));
            }
            Some(PqKeyAnnouncement {
                epoch,
                key_id,
                encapsulation_key,
            })
        } else {
            None
        };
        let pq_ciphertext = if flags & PQ_FLAG_CT != 0 {
            let epoch = u64::from_be_bytes(
                take(8)?
                    .try_into()
                    .map_err(|_| CryptoError::InvalidInput("bad PQ epoch".into()))?,
            );
            let key_id: [u8; PQ_KEY_ID_LEN] = take(PQ_KEY_ID_LEN)?
                .try_into()
                .map_err(|_| CryptoError::InvalidInput("bad PQ key id".into()))?;
            let ciphertext = take(PQ_CT_LEN)?.to_vec();
            Some(PqCiphertext {
                epoch,
                key_id,
                ciphertext,
            })
        } else {
            None
        };
        if offset != bytes.len() {
            return Err(CryptoError::InvalidInput(
                "trailing bytes in ratchet header".into(),
            ));
        }
        Ok(Self {
            dh_public,
            message_number,
            previous_chain_length,
            pq_key,
            pq_ciphertext,
        })
    }
}

/// A ratchet-encrypted message: encrypted header + AEAD ciphertext.
///
/// Wire layout (see [`RatchetMessage::to_bytes`]): a u32be length
/// prefix, the encrypted header (`nonce 12 bytes || AEAD(header) ||
/// tag 16 bytes`; variable length since v3 because the header may
/// carry sparse PQ material), then the message ciphertext
/// (`nonce || ciphertext || tag`). The header itself is encrypted
/// under the sending chain's header key, so the counters and PQ
/// material are not visible on the wire.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RatchetMessage {
    /// AEAD-encrypted v3 header (variable length: sparse PQ
    /// material rides in the first messages of a chain).
    pub encrypted_header: Vec<u8>,
    /// AEAD ciphertext (nonce || ciphertext || tag).
    pub ciphertext: Vec<u8>,
}

impl RatchetMessage {
    /// Serialise as `u32be header_len || encrypted_header ||
    /// ciphertext`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.encrypted_header.len() + self.ciphertext.len());
        out.extend_from_slice(
            &u32::try_from(self.encrypted_header.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.encrypted_header);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Parse from [`RatchetMessage::to_bytes`]. The header length
    /// is bounded by the largest legitimate v3 header (fixed part,
    /// key announcement, ciphertext and AEAD overhead), so a
    /// hostile length prefix cannot force a huge allocation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const MAX_HEADER_CIPHERTEXT_LEN: usize = 12
            + HEADER_FIXED_LEN
            + (8 + PQ_KEY_ID_LEN + PQ_EK_LEN)
            + (8 + PQ_KEY_ID_LEN + PQ_CT_LEN)
            + 16;
        if bytes.len() < 4 {
            return Err(CryptoError::InvalidInput(
                "ratchet message too short for a header length".into(),
            ));
        }
        let header_len = usize::try_from(u32::from_be_bytes(
            bytes[..4]
                .try_into()
                .map_err(|_| CryptoError::InvalidInput("bad header length".into()))?,
        ))
        .map_err(|_| CryptoError::InvalidInput("bad header length".into()))?;
        if header_len > MAX_HEADER_CIPHERTEXT_LEN || 4 + header_len > bytes.len() {
            return Err(CryptoError::InvalidInput(
                "ratchet message header length out of bounds".into(),
            ));
        }
        Ok(Self {
            encrypted_header: bytes[4..4 + header_len].to_vec(),
            ciphertext: bytes[4 + header_len..].to_vec(),
        })
    }
}

/// Direction a header travels. Header keys are separated by
/// direction (audit H1): the initiator->responder header key differs
/// from the responder->initiator one, so a reflected message's header
/// cannot authenticate under the sender's own receiving keys. The v2
/// labels intentionally break wire compatibility with the shared v1
/// header key; both peers must run v2.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderDirection {
    InitiatorToResponder,
    ResponderToInitiator,
}

impl HeaderDirection {
    fn initial_info(self) -> &'static [u8] {
        match self {
            Self::InitiatorToResponder => b"aether header initial initiator->responder v2",
            Self::ResponderToInitiator => b"aether header initial responder->initiator v2",
        }
    }

    fn info(self) -> &'static [u8] {
        match self {
            Self::InitiatorToResponder => b"aether header initiator->responder v2",
            Self::ResponderToInitiator => b"aether header responder->initiator v2",
        }
    }
}

/// Header key for a chain created from `root_key` in `direction`:
/// the header key is derived from the root key *before* the chain was
/// created, so the peer can decrypt the first headers of a new chain
/// before it learns the new DH public key (which is inside the
/// encrypted header). The sender's sending direction is the peer's
/// receiving direction, so both sides derive the same key for a
/// chain while the opposite direction's key stays distinct.
fn header_key(root_key: &[u8; 32], direction: HeaderDirection) -> Zeroizing<[u8; 32]> {
    derive_key(root_key, b"", direction.info())
}

/// Header key for the *initial* chain in `direction`, derived from
/// the handshake shared secret under a distinct label. This matters
/// for rotation hygiene (audit H1): the first rotated chain's header
/// key is `header_key(root_before_rotation, direction)`, so if the
/// initial chain also used that derivation the first rotation would
/// reuse the initial header key unchanged.
fn initial_header_key(shared_secret: &[u8; 32], direction: HeaderDirection) -> Zeroizing<[u8; 32]> {
    derive_key(shared_secret, b"", direction.initial_info())
}

/// Reject a low-order peer DH public key (all-zero DH output).
fn check_contributory(shared: &SharedSecret) -> Result<()> {
    if shared.was_contributory() {
        Ok(())
    } else {
        Err(CryptoError::VerificationFailed(
            "non-contributory X25519 DH (low-order public key)".into(),
        ))
    }
}

/// One symmetric-ratchet step: derive the message key for this step and
/// the next chain key from `chain_key`.
fn step_chain_keys(chain_key: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    (
        derive_key(chain_key, b"", b"aether ratchet message v1"),
        derive_key(chain_key, b"", b"aether ratchet chain v1"),
    )
}

/// One retained own ML-KEM keypair for the sparse PQ ratchet.
/// The secret is the 64-byte seed (wiped on drop); the
/// decapsulation key is rebuilt from it on use.
struct PqOwnKey {
    epoch: u64,
    key_id: [u8; PQ_KEY_ID_LEN],
    seed: Zeroizing<[u8; 64]>,
    encapsulation_key: Vec<u8>,
}

impl PqOwnKey {
    fn generate(epoch: u64) -> Self {
        let (secret, _ek) = MlKem768::generate_keypair();
        let seed_bytes = secret
            .to_seed()
            .expect("freshly generated ML-KEM keypair is seed-backed");
        let mut seed = Zeroizing::new([0u8; 64]);
        seed.copy_from_slice(&seed_bytes);
        let encapsulation_key = secret.encapsulation_key().to_bytes().to_vec();
        Self {
            epoch,
            key_id: pq_key_id(&encapsulation_key),
            seed,
            encapsulation_key,
        }
    }

    fn announcement(&self) -> PqKeyAnnouncement {
        PqKeyAnnouncement {
            epoch: self.epoch,
            key_id: self.key_id,
            encapsulation_key: self.encapsulation_key.clone(),
        }
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let seed = Seed::try_from(self.seed.as_slice())
            .map_err(|_| CryptoError::Other("stored ML-KEM seed has wrong length".into()))?;
        let secret = DecapsulationKey::from_seed(seed);
        let ct = Ciphertext::<MlKem768>::try_from(ciphertext)
            .map_err(|_| CryptoError::InvalidInput("invalid ML-KEM ciphertext".into()))?;
        Ok(Zeroizing::new(secret.decapsulate(&ct).to_vec()))
    }
}

impl Clone for PqOwnKey {
    /// Only for the private trial copy in [`Ratchet::decrypt`],
    /// same contract as `Ratchet::clone_state`.
    fn clone(&self) -> Self {
        Self {
            epoch: self.epoch,
            key_id: self.key_id,
            seed: self.seed.clone(),
            encapsulation_key: self.encapsulation_key.clone(),
        }
    }
}

/// Mix a sparse-PQ-ratchet shared secret into the root key,
/// bound to the ciphertext and the key it was encapsulated to,
/// so the same secret can never be replayed into another root.
fn pq_mix_root(
    root_key: &[u8; 32],
    shared_secret: &[u8],
    pq_ciphertext: &PqCiphertext,
) -> Zeroizing<[u8; 32]> {
    let ct_hash = blake3::hash(&pq_ciphertext.ciphertext);
    derive_key(
        &Zeroizing::new(
            [
                root_key.as_slice(),
                shared_secret,
                ct_hash.as_bytes().as_slice(),
                pq_ciphertext.key_id.as_slice(),
            ]
            .concat(),
        ),
        b"",
        b"aether triple ratchet pq root v1",
    )
}

/// Triple Ratchet state for one peer session.
///
/// Deliberately not `Clone` (audit M4): duplicating live ratchet
/// state would fork the chains and reuse message keys. The only
/// copy ever made is the private trial copy inside
/// [`Ratchet::decrypt`], which is committed or discarded atomically.
pub struct Ratchet {
    root_key: Zeroizing<[u8; 32]>,
    sending_chain_key: Option<Zeroizing<[u8; 32]>>,
    receiving_chain_key: Option<Zeroizing<[u8; 32]>>,
    sending_header_key: Option<Zeroizing<[u8; 32]>>,
    receiving_header_key: Option<Zeroizing<[u8; 32]>>,
    previous_receiving_header_key: Option<Zeroizing<[u8; 32]>>,
    send_number: u32,
    recv_number: u32,
    previous_chain_length: u32,
    dh_secret: StaticSecret,
    dh_public: [u8; 32],
    remote_public: Option<[u8; 32]>,
    previous_remote_public: Option<[u8; 32]>,
    skipped_keys: HashMap<([u8; 32], u32), Zeroizing<[u8; 32]>>,
    skipped_order: VecDeque<([u8; 32], u32)>,
    initiator: bool,
    /// Retained own ML-KEM keys, newest last.
    pq_own_keys: VecDeque<PqOwnKey>,
    /// Peer's latest announced ML-KEM key, if any.
    pq_peer_key: Option<PqKeyAnnouncement>,
    /// Own PQ epoch: increments at every rotation.
    pq_epoch: u64,
    /// Announcement repeats still to send on this chain.
    pq_announce_repeats: u8,
    /// Ciphertext for the peer's key, produced at the last
    /// rotation, with repeats still to send on this chain.
    pq_pending_ciphertext: Option<(PqCiphertext, u8)>,
    /// PQ steps mixed into the root (sent + received). Zero
    /// means rotations so far were classical-only.
    pq_steps: u64,
    /// A rotation happened since the last sent message;
    /// rotating again before sending would step the root twice
    /// while the peer steps once, diverging the session.
    rotated_since_send: bool,
}

impl Drop for Ratchet {
    /// Wipe every live key on drop (session end, trial-copy
    /// discard, replacement by `*self = trial`): root, chain and
    /// header keys plus every cached skipped-message key. The DH
    /// secret is a `StaticSecret`, which zeroizes itself via the
    /// x25519-dalek `zeroize` feature.
    fn drop(&mut self) {
        self.root_key.zeroize();
        for key in [
            &mut self.sending_chain_key,
            &mut self.receiving_chain_key,
            &mut self.sending_header_key,
            &mut self.receiving_header_key,
            &mut self.previous_receiving_header_key,
        ]
        .into_iter()
        .flatten()
        {
            key.zeroize();
        }
        for key in self.skipped_keys.values_mut() {
            key.zeroize();
        }
        for key in &mut self.pq_own_keys {
            key.seed.zeroize();
        }
    }
}

impl Ratchet {
    fn new_with_role(
        shared_secret: &[u8; 32],
        dh_secret: StaticSecret,
        remote_public: [u8; 32],
        initiator: bool,
    ) -> Result<Self> {
        let dh_public = *PublicKey::from(&dh_secret).as_bytes();
        let remote = PublicKey::from(remote_public);
        let dh_shared = dh_secret.diffie_hellman(&remote);
        // A low-order remote public key forces an all-zero DH
        // output known to anyone; the root would then rest on
        // the shared secret alone and post-compromise security
        // would never recover. Reject at construction.
        check_contributory(&dh_shared)?;
        let root_key = derive_key(
            &Zeroizing::new([shared_secret.as_slice(), dh_shared.as_bytes()].concat()),
            b"",
            b"aether ratchet root v1",
        );
        let (sending, receiving) = if initiator {
            (
                derive_key(&*root_key, b"", b"aether chain initiator->responder v1"),
                derive_key(&*root_key, b"", b"aether chain responder->initiator v1"),
            )
        } else {
            (
                derive_key(&*root_key, b"", b"aether chain responder->initiator v1"),
                derive_key(&*root_key, b"", b"aether chain initiator->responder v1"),
            )
        };
        let (sending_direction, receiving_direction) = if initiator {
            (
                HeaderDirection::InitiatorToResponder,
                HeaderDirection::ResponderToInitiator,
            )
        } else {
            (
                HeaderDirection::ResponderToInitiator,
                HeaderDirection::InitiatorToResponder,
            )
        };
        let pq_own_keys = VecDeque::from([PqOwnKey::generate(0)]);
        Ok(Self {
            root_key,
            sending_chain_key: Some(sending),
            receiving_chain_key: Some(receiving),
            sending_header_key: Some(initial_header_key(shared_secret, sending_direction)),
            receiving_header_key: Some(initial_header_key(shared_secret, receiving_direction)),
            previous_receiving_header_key: None,
            send_number: 0,
            recv_number: 0,
            previous_chain_length: 0,
            dh_secret,
            dh_public,
            remote_public: Some(remote_public),
            previous_remote_public: None,
            skipped_keys: HashMap::new(),
            skipped_order: VecDeque::new(),
            initiator,
            pq_own_keys,
            pq_peer_key: None,
            pq_epoch: 0,
            pq_announce_repeats: PQ_MATERIAL_REPEATS,
            pq_pending_ciphertext: None,
            pq_steps: 0,
            rotated_since_send: false,
        })
    }

    /// Info string for this side's sending chain (matches the peer's
    /// receiving chain, and vice versa).
    fn sending_info(&self) -> &'static [u8] {
        if self.initiator {
            b"aether chain initiator->responder v1"
        } else {
            b"aether chain responder->initiator v1"
        }
    }

    /// Info string for this side's receiving chain.
    fn receiving_info(&self) -> &'static [u8] {
        if self.initiator {
            b"aether chain responder->initiator v1"
        } else {
            b"aether chain initiator->responder v1"
        }
    }

    /// Direction our sent headers travel (the peer's receiving
    /// direction).
    fn sending_direction(&self) -> HeaderDirection {
        if self.initiator {
            HeaderDirection::InitiatorToResponder
        } else {
            HeaderDirection::ResponderToInitiator
        }
    }

    /// Direction headers we receive travel (the peer's sending
    /// direction).
    fn receiving_direction(&self) -> HeaderDirection {
        if self.initiator {
            HeaderDirection::ResponderToInitiator
        } else {
            HeaderDirection::InitiatorToResponder
        }
    }

    /// Private trial copy for [`Ratchet::decrypt`] (audit C3/M4).
    /// This is the only way ratchet state is ever duplicated, and the
    /// copy is either committed wholesale on AEAD success or dropped;
    /// it must never escape as a second live session.
    fn clone_state(&self) -> Self {
        Self {
            root_key: self.root_key.clone(),
            sending_chain_key: self.sending_chain_key.clone(),
            receiving_chain_key: self.receiving_chain_key.clone(),
            sending_header_key: self.sending_header_key.clone(),
            receiving_header_key: self.receiving_header_key.clone(),
            previous_receiving_header_key: self.previous_receiving_header_key.clone(),
            send_number: self.send_number,
            recv_number: self.recv_number,
            previous_chain_length: self.previous_chain_length,
            dh_secret: self.dh_secret.clone(),
            dh_public: self.dh_public,
            remote_public: self.remote_public,
            previous_remote_public: self.previous_remote_public,
            skipped_keys: self.skipped_keys.clone(),
            skipped_order: self.skipped_order.clone(),
            initiator: self.initiator,
            pq_own_keys: self.pq_own_keys.clone(),
            pq_peer_key: self.pq_peer_key.clone(),
            pq_epoch: self.pq_epoch,
            pq_announce_repeats: self.pq_announce_repeats,
            pq_pending_ciphertext: self.pq_pending_ciphertext.clone(),
            pq_steps: self.pq_steps,
            rotated_since_send: self.rotated_since_send,
        }
    }

    /// Create the initiator side of a session.
    ///
    /// `dh_secret` is this side's DH secret (generated by the caller,
    /// for example during the Noise handshake); `remote_public` is
    /// the peer's DH public key, exchanged in the handshake.
    ///
    /// # Errors
    ///
    /// Returns an error if `remote_public` is a low-order point
    /// (non-contributory DH).
    pub fn new_initiator(
        shared_secret: &[u8; 32],
        dh_secret: StaticSecret,
        remote_public: [u8; 32],
    ) -> Result<Self> {
        Self::new_with_role(shared_secret, dh_secret, remote_public, true)
    }

    /// Create the responder side of a session.
    ///
    /// # Errors
    ///
    /// Returns an error if `remote_public` is a low-order point
    /// (non-contributory DH).
    pub fn new_responder(
        shared_secret: &[u8; 32],
        dh_secret: StaticSecret,
        remote_public: [u8; 32],
    ) -> Result<Self> {
        Self::new_with_role(shared_secret, dh_secret, remote_public, false)
    }

    /// Our current DH public key (sent in every header).
    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        self.dh_public
    }

    /// Number of messages sent in the current sending chain (since
    /// the last DH rotation).
    #[must_use]
    pub fn messages_sent_in_chain(&self) -> u32 {
        self.send_number
    }

    /// Whether this ratchet has sent [`REKEY_AFTER_MESSAGES`]
    /// messages in the current chain and should be rekeyed.
    #[must_use]
    pub fn should_rekey(&self) -> bool {
        self.send_number >= REKEY_AFTER_MESSAGES
    }

    /// Number of sparse post-quantum ratchet steps mixed into
    /// this session's root key so far (sent + received). Zero
    /// means no rotation has yet carried ML-KEM material — for
    /// example the peer has not announced a PQ key — so
    /// post-compromise healing is classical-only so far and the
    /// UI must not claim otherwise.
    #[must_use]
    pub fn pq_ratchet_steps(&self) -> u64 {
        self.pq_steps
    }

    /// Whether the peer has announced an ML-KEM key we can
    /// encapsulate to at the next rotation.
    #[must_use]
    pub fn pq_peer_key_known(&self) -> bool {
        self.pq_peer_key.is_some()
    }

    /// Rekey this session: rotate our DH keypair and ratchet the
    /// sending chain (see [`Ratchet::rotate`]). Messages the peer
    /// already sent in the current chain still decrypt, and messages
    /// sent after the rekey use fresh DH material, so a compromised
    /// sending chain key does not carry forward. A full rekey — a
    /// fresh hybrid KEM encapsulation and Noise handshake, with new
    /// session keys — is a new session (see `noise.rs`); this is the
    /// lighter in-session rekey.
    pub fn rekey(&mut self) {
        self.rotate();
    }

    /// Rotate our DH keypair and ratchet the sending chain.
    /// Call periodically (for example every 100 messages) for
    /// post-compromise security. This only touches the sending side:
    /// the receiving chain and its counters are left alone, so messages
    /// the peer already sent in the current chain still decrypt.
    pub fn rotate(&mut self) {
        if self.rotated_since_send {
            // Rotating twice before sending steps our root
            // twice while the peer can only step once (it sees
            // just the latest DH key / PQ ciphertext), which
            // would diverge the session permanently. The
            // pending rotation already gives fresh DH+PQ
            // material; the next rotation happens after a send.
            return;
        }
        let Some(remote) = self.remote_public else {
            return;
        };
        let remote_pk = PublicKey::from(remote);
        // The header key for the new chain comes from the root key
        // before this rotation, so the peer can decrypt the first
        // headers of the new chain (see `header_key`).
        let new_header_key = header_key(&self.root_key, self.sending_direction());
        let candidate = StaticSecret::random();
        let dh_shared = candidate.diffie_hellman(&remote_pk);
        if check_contributory(&dh_shared).is_err() {
            // Remote key is low-order (only possible if state was
            // built before contributory checks existed): keep the
            // current chain rather than ratcheting the root with
            // a known all-zero DH output.
            return;
        }
        self.dh_secret = candidate;
        self.dh_public = *PublicKey::from(&self.dh_secret).as_bytes();
        self.root_key = derive_key(
            &Zeroizing::new([self.root_key.as_slice(), dh_shared.as_bytes()].concat()),
            b"",
            b"aether ratchet root v1",
        );
        // Sparse PQ ratchet step: fresh own ML-KEM keypair for
        // the peer's next rotation, and — if the peer has
        // announced a key — an encapsulation to it whose secret
        // is mixed into the root before the new sending chain
        // is derived. The ciphertext rides in the first
        // PQ_MATERIAL_REPEATS headers of the new chain; the
        // receiver mixes the same secret before deriving its
        // receiving chain. An unusable announced key (invalid
        // encoding) skips the PQ step for this rotation rather
        // than breaking the classical rotation; `pq_steps` then
        // honestly does not advance.
        self.pq_epoch = self.pq_epoch.saturating_add(1);
        self.pq_own_keys
            .push_back(PqOwnKey::generate(self.pq_epoch));
        while self.pq_own_keys.len() > PQ_OWN_KEYS_RETAINED {
            if let Some(mut evicted) = self.pq_own_keys.pop_front() {
                evicted.seed.zeroize();
            }
        }
        self.pq_announce_repeats = PQ_MATERIAL_REPEATS;
        self.pq_pending_ciphertext = None;
        if let Some(peer_key) = self.pq_peer_key.clone()
            && let Ok(encoded) =
                Key::<EncapsulationKey>::try_from(peer_key.encapsulation_key.as_slice())
            && let Ok(encapsulation_key) = EncapsulationKey::new(&encoded)
        {
            let (ct, shared_secret) = encapsulation_key.encapsulate();
            let pq_ciphertext = PqCiphertext {
                epoch: self.pq_epoch,
                key_id: peer_key.key_id,
                ciphertext: ct.to_vec(),
            };
            self.root_key = pq_mix_root(&self.root_key, &shared_secret, &pq_ciphertext);
            self.pq_steps = self.pq_steps.saturating_add(1);
            self.pq_pending_ciphertext = Some((pq_ciphertext, PQ_MATERIAL_REPEATS));
        }
        self.rotated_since_send = true;
        let info = self.sending_info();
        self.sending_chain_key = Some(derive_key(&*self.root_key, b"", info));
        self.sending_header_key = Some(new_header_key);
        // The peer finalises our previous sending chain up to this
        // length when it sees our new DH public key.
        self.previous_chain_length = self.send_number;
        self.send_number = 0;
    }

    fn step_receiving_chain(
        &mut self,
        remote_public: [u8; 32],
        pq_ciphertext: Option<&PqCiphertext>,
    ) -> Result<()> {
        // Resolve the PQ secret before touching state: a
        // ciphertext naming a key we no longer retain (or never
        // held) rejects the message instead of silently
        // deriving a classical-only chain the sender did not
        // derive. ML-KEM decapsulation itself never fails
        // (implicit rejection), so a forged ciphertext yields a
        // wrong secret and the body AEAD then fails on the
        // trial copy, leaving live state untouched.
        let pq_secret = match pq_ciphertext {
            Some(ct) => {
                let own = self
                    .pq_own_keys
                    .iter()
                    .find(|key| key.key_id == ct.key_id)
                    .ok_or_else(|| {
                        CryptoError::VerificationFailed(
                            "PQ ciphertext names an unknown ML-KEM key".into(),
                        )
                    })?;
                Some(own.decapsulate(&ct.ciphertext)?)
            }
            None => None,
        };
        let remote_pk = PublicKey::from(remote_public);
        let dh_shared = self.dh_secret.diffie_hellman(&remote_pk);
        // Reject a low-order DH public key in the header before
        // touching state: it would make the rotated root
        // predictable to anyone holding the old root.
        check_contributory(&dh_shared)?;
        let new_header_key = header_key(&self.root_key, self.receiving_direction());
        self.root_key = derive_key(
            &Zeroizing::new([self.root_key.as_slice(), dh_shared.as_bytes()].concat()),
            b"",
            b"aether ratchet root v1",
        );
        if let (Some(ct), Some(secret)) = (pq_ciphertext, &pq_secret) {
            self.root_key = pq_mix_root(&self.root_key, secret, ct);
            self.pq_steps = self.pq_steps.saturating_add(1);
        }
        let info = self.receiving_info();
        self.receiving_chain_key = Some(derive_key(&*self.root_key, b"", info));
        self.previous_receiving_header_key = self.receiving_header_key.take();
        self.receiving_header_key = Some(new_header_key);
        self.previous_remote_public = self.remote_public;
        self.remote_public = Some(remote_public);
        self.recv_number = 0;
        Ok(())
    }

    /// Cache a message key for a message that has not arrived yet.
    /// When the store is full, the oldest cached keys are evicted
    /// until there is room. `skipped_order` may hold stale ids
    /// (keys already taken); eviction skips those, and the order
    /// queue is compacted whenever stale entries dominate, so
    /// both structures stay proportional to live keys.
    fn store_skipped_key(
        &mut self,
        dh_public: [u8; 32],
        message_number: u32,
        key: Zeroizing<[u8; 32]>,
    ) {
        let id = (dh_public, message_number);
        if self.skipped_keys.contains_key(&id) {
            return;
        }
        while self.skipped_keys.len() >= MAX_SKIPPED_KEYS as usize {
            let Some(oldest) = self.skipped_order.pop_front() else {
                break;
            };
            if let Some(mut evicted) = self.skipped_keys.remove(&oldest) {
                evicted.zeroize();
            }
        }
        if self.skipped_order.len() > self.skipped_keys.len() * 2 + 1024 {
            let live = &self.skipped_keys;
            self.skipped_order
                .retain(|stored| live.contains_key(stored));
        }
        self.skipped_order.push_back(id);
        self.skipped_keys.insert(id, key);
    }

    /// Take a cached skipped key, deleting it after use.
    ///
    /// # Errors
    ///
    /// Returns an error if no key was cached for this message (it was
    /// already delivered, or it was never cached).
    fn take_skipped_key(
        &mut self,
        dh_public: [u8; 32],
        message_number: u32,
    ) -> Result<Zeroizing<[u8; 32]>> {
        let id = (dh_public, message_number);
        // The id stays in `skipped_order` as a stale entry:
        // removing it eagerly would make every late delivery
        // O(store size), which matters at 65k cached keys.
        // Eviction/compaction in `store_skipped_key` reclaims it.
        self.skipped_keys.remove(&id).ok_or_else(|| {
            CryptoError::VerificationFailed(format!(
                "no skipped message key for message {message_number} (already delivered or never cached)"
            ))
        })
    }

    /// Derive the message key for the current `recv_number`, advance
    /// the receiving chain, and increment `recv_number`.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no receiving chain key or the
    /// message number overflows.
    fn advance_receiving(&mut self) -> Result<Zeroizing<[u8; 32]>> {
        let chain_key = self
            .receiving_chain_key
            .clone()
            .ok_or_else(|| CryptoError::Other("no receiving chain key".to_string()))?;
        let (message_key, next_chain) = step_chain_keys(&chain_key);
        self.receiving_chain_key = Some(next_chain);
        self.recv_number = self
            .recv_number
            .checked_add(1)
            .ok_or_else(|| CryptoError::Other("ratchet message number overflow".to_string()))?;
        Ok(message_key)
    }

    /// Step the current receiving chain forward to `target`, caching
    /// the skipped message keys, and return the key for `target`.
    /// The caller must have checked that `target >= recv_number`.
    ///
    /// # Errors
    ///
    /// Returns an error if the gap exceeds [`MAX_SKIPPED_KEYS`] or
    /// there is no receiving chain key.
    fn step_receiving_to(&mut self, target: u32) -> Result<Zeroizing<[u8; 32]>> {
        let gap = target.saturating_sub(self.recv_number);
        if gap > MAX_SKIPPED_KEYS {
            return Err(CryptoError::InvalidInput(format!(
                "ratchet message gap {gap} exceeds the skipped-message limit {MAX_SKIPPED_KEYS}"
            )));
        }
        let remote = self
            .remote_public
            .ok_or_else(|| CryptoError::Other("no remote public key".to_string()))?;
        let mut key = Zeroizing::new([0u8; 32]);
        while self.recv_number <= target {
            let number = self.recv_number;
            let derived = self.advance_receiving()?;
            if number == target {
                key = derived;
            } else {
                self.store_skipped_key(remote, number, derived);
            }
        }
        Ok(key)
    }

    /// Step the current receiving chain forward to
    /// `previous_chain_length`, caching the message keys for messages
    /// the sender sent in its previous chain that have not arrived.
    /// Called when a new DH public key arrives, before the chain is
    /// replaced.
    ///
    /// # Errors
    ///
    /// Returns an error if the gap exceeds [`MAX_SKIPPED_KEYS`] or
    /// there is no receiving chain key.
    fn finalize_receiving_chain(&mut self, previous_chain_length: u32) -> Result<()> {
        let gap = previous_chain_length.saturating_sub(self.recv_number);
        if gap > MAX_SKIPPED_KEYS {
            return Err(CryptoError::InvalidInput(format!(
                "previous chain gap {gap} exceeds the skipped-message limit {MAX_SKIPPED_KEYS}"
            )));
        }
        let remote = self
            .remote_public
            .ok_or_else(|| CryptoError::Other("no remote public key".to_string()))?;
        while self.recv_number < previous_chain_length {
            let number = self.recv_number;
            let key = self.advance_receiving()?;
            self.store_skipped_key(remote, number, key);
        }
        Ok(())
    }

    /// Resolve the message key for a message in the current receiving
    /// chain, stepping the chain forward and caching skipped keys when
    /// the message arrives out of order.
    ///
    /// # Errors
    ///
    /// Returns an error if the message was already delivered, the gap
    /// is too large, or there is no receiving chain key.
    fn current_chain_message_key(&mut self, message_number: u32) -> Result<Zeroizing<[u8; 32]>> {
        match message_number.cmp(&self.recv_number) {
            std::cmp::Ordering::Less => {
                let remote = self
                    .remote_public
                    .ok_or_else(|| CryptoError::Other("no remote public key".to_string()))?;
                self.take_skipped_key(remote, message_number)
            }
            std::cmp::Ordering::Equal => self.advance_receiving(),
            std::cmp::Ordering::Greater => self.step_receiving_to(message_number),
        }
    }

    /// Decrypt a message header. The header key for a chain is derived
    /// from the root key before that chain was created, so a message
    /// from the current chain, the previous chain, or a new chain (whose
    /// header key comes from the current root key) can all be opened.
    ///
    /// # Errors
    ///
    /// Returns an error if no candidate header key authenticates.
    fn decrypt_header(
        &self,
        message: &RatchetMessage,
        associated_data: &[u8],
    ) -> Result<RatchetHeader> {
        let mut candidates: Vec<Zeroizing<[u8; 32]>> = Vec::new();
        for key in [
            self.receiving_header_key.clone(),
            self.previous_receiving_header_key.clone(),
            Some(header_key(&self.root_key, self.receiving_direction())),
        ]
        .into_iter()
        .flatten()
        {
            if !candidates.iter().any(|held| **held == *key) {
                candidates.push(key);
            }
        }
        for key in candidates {
            if let Ok(plain) = decrypt(&key, &message.encrypted_header, associated_data)
                && plain.len() >= HEADER_FIXED_LEN
                && let Ok(header) = RatchetHeader::from_bytes(&plain)
            {
                return Ok(header);
            }
        }
        Err(CryptoError::VerificationFailed(
            "ratchet header authentication failed".to_string(),
        ))
    }

    /// Encrypt a message. `associated_data` is bound to the ciphertext
    /// in addition to the encrypted header.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn encrypt(&mut self, plaintext: &[u8], associated_data: &[u8]) -> Result<RatchetMessage> {
        let chain_key = self
            .sending_chain_key
            .clone()
            .ok_or_else(|| CryptoError::Other("no sending chain key".to_string()))?;
        let (message_key, next_chain) = step_chain_keys(&chain_key);
        let header = RatchetHeader {
            dh_public: self.dh_public,
            message_number: self.send_number,
            previous_chain_length: self.previous_chain_length,
            pq_key: if self.pq_announce_repeats > 0 {
                self.pq_own_keys.back().map(PqOwnKey::announcement)
            } else {
                None
            },
            pq_ciphertext: match &self.pq_pending_ciphertext {
                Some((ct, repeats)) if *repeats > 0 => Some(ct.clone()),
                _ => None,
            },
        };
        let next_number = self
            .send_number
            .checked_add(1)
            .ok_or_else(|| CryptoError::Other("ratchet message number overflow".to_string()))?;
        let header_key = self
            .sending_header_key
            .clone()
            .ok_or_else(|| CryptoError::Other("no sending header key".to_string()))?;
        // Encrypt everything before committing the chain step:
        // an RNG/AEAD failure must not consume a message number
        // or advance the sending chain past a message the peer
        // will never see.
        let encrypted_header = encrypt(&header_key, &header.to_bytes(), associated_data)?;
        let mut aad = encrypted_header.clone();
        aad.extend_from_slice(associated_data);
        let ciphertext = encrypt(&message_key, &crate::padding::pad(plaintext)?, &aad)?;
        self.sending_chain_key = Some(next_chain);
        self.send_number = next_number;
        self.rotated_since_send = false;
        self.pq_announce_repeats = self.pq_announce_repeats.saturating_sub(1);
        if let Some((_, repeats)) = &mut self.pq_pending_ciphertext {
            *repeats = repeats.saturating_sub(1);
            if *repeats == 0 {
                self.pq_pending_ciphertext = None;
            }
        }
        Ok(RatchetMessage {
            encrypted_header,
            ciphertext,
        })
    }

    /// Decrypt a message. Out-of-order messages are held in the
    /// skipped-message store: if a message arrives ahead of its
    /// predecessors, the chain is stepped forward and the skipped keys
    /// cached; if it arrives late, its cached key is used and deleted.
    /// A new DH public key in the header rotates the receiving chain,
    /// after finalising the previous chain up to the header's
    /// previous-chain length.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn decrypt(&mut self, message: &RatchetMessage, associated_data: &[u8]) -> Result<Vec<u8>> {
        // Fast path for a late message whose key is already in
        // the skipped store: verify the AEAD against a copy of
        // the cached key and only then delete it. This mutates
        // nothing on failure (audit C3) and avoids cloning the
        // whole skipped store — which can now hold tens of
        // thousands of keys — for every backlog message.
        if let Ok(header) = self.decrypt_header(message, associated_data)
            && header.dh_public != self.dh_public
            && ((Some(header.dh_public) == self.remote_public
                && header.message_number < self.recv_number)
                || Some(header.dh_public) == self.previous_remote_public)
            && let Some(message_key) = self
                .skipped_keys
                .get(&(header.dh_public, header.message_number))
                .cloned()
        {
            let mut aad = message.encrypted_header.clone();
            aad.extend_from_slice(associated_data);
            let padded = decrypt(&message_key, &message.ciphertext, &aad)?;
            let plaintext = crate::padding::unpad(&padded)?;
            if let Some(mut used) = self
                .skipped_keys
                .remove(&(header.dh_public, header.message_number))
            {
                used.zeroize();
            }
            return Ok(plaintext);
        }
        // Audit C3: verify before mutating. Run the whole decrypt
        // (header, chain finalisation, DH step, skipped-key caching)
        // on a trial copy and commit only on AEAD success, so a
        // corrupted, tampered or reflected message can never advance
        // or destroy the live session state.
        let mut trial = self.clone_state();
        let plaintext = trial.decrypt_inner(message, associated_data)?;
        *self = trial;
        Ok(plaintext)
    }

    /// Body of [`Ratchet::decrypt`], run on a trial copy; see there.
    fn decrypt_inner(
        &mut self,
        message: &RatchetMessage,
        associated_data: &[u8],
    ) -> Result<Vec<u8>> {
        let header = self.decrypt_header(message, associated_data)?;
        // Reflection defence in depth: direction-separated header
        // keys (audit H1) already stop our own header authenticating
        // here, but if one ever does (for example a future key-schedule
        // change), a header naming our own DH public key is our own
        // message bounced back at us. An honest peer never sends our
        // keypair, so reject instead of treating it as a rotation.
        if header.dh_public == self.dh_public {
            return Err(CryptoError::VerificationFailed(
                "ratchet header names our own DH public key (reflected message)".into(),
            ));
        }
        // Record the peer's ML-KEM announcement (trial copy:
        // committed only if the body AEAD verifies). A stale
        // announcement from a late previous-chain message never
        // replaces a newer key. The announced key is validated
        // now so an unusable key is refused here, not silently
        // skipped at our next rotation.
        if let Some(announced) = &header.pq_key
            && self
                .pq_peer_key
                .as_ref()
                .is_none_or(|held| announced.epoch >= held.epoch)
        {
            let encoded = Key::<EncapsulationKey>::try_from(announced.encapsulation_key.as_slice())
                .map_err(|_| CryptoError::InvalidInput("bad PQ encapsulation key".into()))?;
            EncapsulationKey::new(&encoded)
                .map_err(|_| CryptoError::InvalidInput("invalid PQ encapsulation key".into()))?;
            self.pq_peer_key = Some(announced.clone());
        }
        let message_key = if Some(header.dh_public) == self.remote_public {
            self.current_chain_message_key(header.message_number)?
        } else if Some(header.dh_public) == self.previous_remote_public {
            // Late message from the previous chain: its key was cached
            // when the chain was finalised.
            self.take_skipped_key(header.dh_public, header.message_number)?
        } else {
            // A new DH public key: finalise the old receiving chain,
            // then start the new one, mixing the sparse PQ secret
            // the sender mixed at its rotation.
            self.finalize_receiving_chain(header.previous_chain_length)?;
            self.step_receiving_chain(header.dh_public, header.pq_ciphertext.as_ref())?;
            self.current_chain_message_key(header.message_number)?
        };
        let mut aad = message.encrypted_header.clone();
        aad.extend_from_slice(associated_data);
        let padded = decrypt(&message_key, &message.ciphertext, &aad)?;
        crate::padding::unpad(&padded)
    }
}

/// One Double Ratchet session per peer device, keyed by device id.
/// Each device has its own ratchet state, so a message is encrypted
/// separately for every device and each device decrypts only its own
/// copy.
pub struct MultiDeviceRatchet {
    sessions: HashMap<String, Ratchet>,
}

impl MultiDeviceRatchet {
    /// Create an empty multi-device session set.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }

    /// Add (or replace) the session for `device_id`.
    pub fn add_device(&mut self, device_id: String, ratchet: Ratchet) {
        self.sessions.insert(device_id, ratchet);
    }

    /// Encrypt `plaintext` for one device.
    ///
    /// # Errors
    ///
    /// Returns an error if the device is unknown or encryption fails.
    pub fn encrypt_for(
        &mut self,
        device_id: &str,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<RatchetMessage> {
        let session = self
            .sessions
            .get_mut(device_id)
            .ok_or_else(|| CryptoError::InvalidInput(format!("unknown device: {device_id}")))?;
        session.encrypt(plaintext, associated_data)
    }

    /// Device ids with sessions, sorted.
    #[must_use]
    pub fn device_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.sessions.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Remove the session for `device_id`, returning it when present.
    #[must_use]
    pub fn remove_device(&mut self, device_id: &str) -> Option<Ratchet> {
        self.sessions.remove(device_id)
    }
}

impl Default for MultiDeviceRatchet {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Ratchet, Ratchet) {
        // Two static DH keys, exchanged out of band, plus a shared secret
        // from the hybrid KEM handshake.
        let a_secret = StaticSecret::random();
        let b_secret = StaticSecret::random();
        let a_pub = *PublicKey::from(&a_secret).as_bytes();
        let b_pub = *PublicKey::from(&b_secret).as_bytes();
        let shared = [7u8; 32];
        (
            Ratchet::new_initiator(&shared, a_secret, b_pub).unwrap(),
            Ratchet::new_responder(&shared, b_secret, a_pub).unwrap(),
        )
    }

    #[test]
    fn ratchet_rejects_low_order_remote_public_key() {
        // All-zero is a low-order X25519 point: DH output would
        // be all-zero and known to anyone.
        let secret = StaticSecret::random();
        assert!(Ratchet::new_initiator(&[7u8; 32], secret.clone(), [0u8; 32]).is_err());
        assert!(Ratchet::new_responder(&[7u8; 32], secret, [0u8; 32]).is_err());
    }

    #[test]
    fn ratchet_round_trip_both_directions() {
        let (mut a, mut b) = pair();
        let m1 = a.encrypt(b"hello from A", b"aad").unwrap();
        assert_eq!(b.decrypt(&m1, b"aad").unwrap(), b"hello from A");
        let m2 = b.encrypt(b"hello from B", b"aad").unwrap();
        assert_eq!(a.decrypt(&m2, b"aad").unwrap(), b"hello from B");
    }

    #[test]
    fn ratchet_ciphertext_hides_exact_size() {
        let (mut a, mut b) = pair();
        let short = a.encrypt(b"hi", b"").unwrap();
        let longer = a.encrypt(&[b'x'; 200], b"").unwrap();
        assert_eq!(short.ciphertext.len(), longer.ciphertext.len());
        assert_eq!(b.decrypt(&short, b"").unwrap(), b"hi");
        assert_eq!(b.decrypt(&longer, b"").unwrap().len(), 200);
    }

    #[test]
    fn ratchet_rotation_keeps_working() {
        let (mut a, mut b) = pair();
        let m1 = a.encrypt(b"before rotation", b"").unwrap();
        assert_eq!(b.decrypt(&m1, b"").unwrap(), b"before rotation");
        a.rotate();
        let m2 = a.encrypt(b"after rotation", b"").unwrap();
        assert_eq!(b.decrypt(&m2, b"").unwrap(), b"after rotation");
    }

    #[test]
    fn ratchet_out_of_order_delivery() {
        let (mut a, mut b) = pair();
        let m0 = a.encrypt(b"message zero", b"").unwrap();
        let m1 = a.encrypt(b"message one", b"").unwrap();
        let m2 = a.encrypt(b"message two", b"").unwrap();
        // Deliver 2 first, then 0, then 1.
        assert_eq!(b.decrypt(&m2, b"").unwrap(), b"message two");
        assert_eq!(b.decrypt(&m0, b"").unwrap(), b"message zero");
        assert_eq!(b.decrypt(&m1, b"").unwrap(), b"message one");
        // A replay of an already-delivered message is rejected.
        assert!(b.decrypt(&m0, b"").is_err());
        // In-order delivery still works afterwards.
        let m3 = a.encrypt(b"message three", b"").unwrap();
        assert_eq!(b.decrypt(&m3, b"").unwrap(), b"message three");
    }

    #[test]
    fn ratchet_header_bytes_round_trip() {
        let (mut a, mut b) = pair();
        let msg = a.encrypt(b"header test", b"aad").unwrap();
        // First message of the chain carries the ML-KEM key
        // announcement: nonce+tag around fixed part + epoch +
        // key id + 1184-byte encapsulation key.
        assert_eq!(
            msg.encrypted_header.len(),
            12 + HEADER_FIXED_LEN + 8 + PQ_KEY_ID_LEN + PQ_EK_LEN + 16
        );
        let wire = msg.to_bytes();
        let parsed = RatchetMessage::from_bytes(&wire).unwrap();
        assert_eq!(parsed.to_bytes(), wire);
        assert_eq!(b.decrypt(&parsed, b"aad").unwrap(), b"header test");
        // Tampering with the encrypted header must fail.
        let mut bad_wire = wire.clone();
        bad_wire[10] ^= 1;
        let bad = RatchetMessage::from_bytes(&bad_wire).unwrap();
        assert!(b.decrypt(&bad, b"aad").is_err());
        // Tampering with the body must fail.
        let mut bad_wire = wire.clone();
        let last = bad_wire.len() - 1;
        bad_wire[last] ^= 1;
        let bad = RatchetMessage::from_bytes(&bad_wire).unwrap();
        assert!(b.decrypt(&bad, b"aad").is_err());
        assert!(RatchetMessage::from_bytes(&wire[..10]).is_err());
    }

    #[test]
    fn ratchet_rotation_after_receiving() {
        let (mut a, mut b) = pair();
        let m1 = a.encrypt(b"a first", b"").unwrap();
        assert_eq!(b.decrypt(&m1, b"").unwrap(), b"a first");
        let m2 = b.encrypt(b"b first", b"").unwrap();
        assert_eq!(a.decrypt(&m2, b"").unwrap(), b"b first");
        // A rotates its sending key. B's next message still uses B's
        // old chain, and A must still decrypt it: rotating the sending
        // side must not disturb the receiving side.
        a.rotate();
        let m3 = a.encrypt(b"a after rotation", b"").unwrap();
        assert_eq!(b.decrypt(&m3, b"").unwrap(), b"a after rotation");
        let m4 = b.encrypt(b"b second", b"").unwrap();
        assert_eq!(a.decrypt(&m4, b"").unwrap(), b"b second");
        let m5 = a.encrypt(b"a again", b"").unwrap();
        assert_eq!(b.decrypt(&m5, b"").unwrap(), b"a again");
    }

    #[test]
    fn ratchet_late_previous_chain_message() {
        let (mut a, mut b) = pair();
        let m0 = a.encrypt(b"old zero", b"").unwrap();
        let m1 = a.encrypt(b"old one", b"").unwrap();
        assert_eq!(b.decrypt(&m0, b"").unwrap(), b"old zero");
        // B has not received m1 yet. A rotates and sends in the new chain.
        a.rotate();
        let m2 = a.encrypt(b"new zero", b"").unwrap();
        assert_eq!(b.decrypt(&m2, b"").unwrap(), b"new zero");
        // The late message from the previous chain still decrypts,
        // from the keys cached when the chain was finalised.
        assert_eq!(b.decrypt(&m1, b"").unwrap(), b"old one");
    }

    #[test]
    fn ratchet_large_gap_within_bound_decrypts_out_of_order() {
        // Far past the old 1000-key bound: an offline peer's
        // backlog arriving newest-first still decrypts, and
        // the oldest skipped message is still cached after.
        let (mut a, mut b) = pair();
        let mut messages = Vec::new();
        for i in 0..5001 {
            messages.push(a.encrypt(format!("message {i}").as_bytes(), b"").unwrap());
        }
        assert_eq!(b.decrypt(&messages[5000], b"").unwrap(), b"message 5000");
        assert_eq!(b.decrypt(&messages[0], b"").unwrap(), b"message 0");
        assert_eq!(b.decrypt(&messages[2500], b"").unwrap(), b"message 2500");
    }

    #[test]
    fn ratchet_gap_beyond_memory_bound_is_rejected() {
        let (_a, mut b) = pair();
        // A gap past MAX_SKIPPED_KEYS is refused before any
        // chain stepping (work/memory bound), and the failed
        // attempt changes nothing.
        assert!(b.step_receiving_to(MAX_SKIPPED_KEYS + 1).is_err());
        assert_eq!(b.recv_number, 0);
        assert_eq!(b.skipped_keys.len(), 0);
    }

    #[test]
    fn ratchet_multi_device() {
        let shared = [9u8; 32];
        let mut sender = MultiDeviceRatchet::new();
        // Build two independent sessions: one per peer device. Each
        // device has its own DH keypair; the sender holds the matching
        // initiator side for each.
        let make_session = |shared: &[u8; 32]| {
            let a_secret = StaticSecret::random();
            let b_secret = StaticSecret::random();
            let a_pub = *PublicKey::from(&a_secret).as_bytes();
            let b_pub = *PublicKey::from(&b_secret).as_bytes();
            (
                Ratchet::new_initiator(shared, a_secret, b_pub).unwrap(),
                Ratchet::new_responder(shared, b_secret, a_pub).unwrap(),
            )
        };
        let (sender_phone, mut phone) = make_session(&shared);
        let (sender_laptop, mut laptop) = make_session(&shared);
        sender.add_device("phone".to_string(), sender_phone);
        sender.add_device("laptop".to_string(), sender_laptop);
        assert_eq!(sender.device_ids(), vec!["laptop", "phone"]);

        let to_phone = sender.encrypt_for("phone", b"for phone", b"").unwrap();
        let to_laptop = sender.encrypt_for("laptop", b"for laptop", b"").unwrap();
        assert_eq!(phone.decrypt(&to_phone, b"").unwrap(), b"for phone");
        assert_eq!(laptop.decrypt(&to_laptop, b"").unwrap(), b"for laptop");
        // A message encrypted for one device does not decrypt on the other.
        assert!(phone.decrypt(&to_laptop, b"").is_err());
        assert!(sender.encrypt_for("tablet", b"x", b"").is_err());
        assert!(sender.remove_device("laptop").is_some());
        assert_eq!(sender.device_ids(), vec!["phone"]);
        assert!(sender.remove_device("laptop").is_none());
    }

    #[test]
    fn ratchet_rekey_rotates_and_continues() {
        let (mut a, mut b) = pair();
        for i in 0..REKEY_AFTER_MESSAGES {
            let msg = a
                .encrypt(format!("before rekey {i}").as_bytes(), b"")
                .unwrap();
            assert_eq!(
                b.decrypt(&msg, b"").unwrap(),
                format!("before rekey {i}").into_bytes()
            );
        }
        assert!(a.should_rekey());
        assert_eq!(a.messages_sent_in_chain(), REKEY_AFTER_MESSAGES);
        a.rekey();
        assert!(!a.should_rekey());
        assert_eq!(a.messages_sent_in_chain(), 0);
        // Messages sent after the rekey still flow, and messages the
        // peer sends on its old chain still decrypt.
        let after_a = a.encrypt(b"after rekey", b"").unwrap();
        assert_eq!(b.decrypt(&after_a, b"").unwrap(), b"after rekey");
        let after_b = b.encrypt(b"reply after rekey", b"").unwrap();
        assert_eq!(a.decrypt(&after_b, b"").unwrap(), b"reply after rekey");
        // A replay of a pre-rekey message is rejected.
        let (mut a2, mut b2) = pair();
        let stale = a2.encrypt(b"stale", b"").unwrap();
        a2.rekey();
        let fresh = a2.encrypt(b"fresh", b"").unwrap();
        assert_eq!(b2.decrypt(&fresh, b"").unwrap(), b"fresh");
        assert_eq!(b2.decrypt(&stale, b"").unwrap(), b"stale");
        assert!(b2.decrypt(&stale, b"").is_err());
    }

    #[test]
    fn ratchet_rekey_threshold_is_not_reached_early() {
        let (mut a, mut b) = pair();
        for _ in 0..REKEY_AFTER_MESSAGES - 1 {
            let msg = a.encrypt(b"x", b"").unwrap();
            assert_eq!(b.decrypt(&msg, b"").unwrap(), b"x");
        }
        assert!(!a.should_rekey());
        let msg = a.encrypt(b"one hundredth", b"").unwrap();
        assert_eq!(b.decrypt(&msg, b"").unwrap(), b"one hundredth");
        assert!(a.should_rekey());
    }

    /// Audit C3 regression: a tampered body must not advance the
    /// receiving chain — the genuine message still decrypts after it.
    #[test]
    fn ratchet_tampered_body_does_not_advance_state() {
        let (mut a, mut b) = pair();
        let m0 = a.encrypt(b"zero", b"").unwrap();
        let m1 = a.encrypt(b"one", b"").unwrap();
        // Tamper m1's body and deliver it first: stepping to message 1
        // (caching key 0) must be rolled back on AEAD failure.
        let mut bad = m1.clone();
        let last = bad.ciphertext.len() - 1;
        bad.ciphertext[last] ^= 1;
        assert!(b.decrypt(&bad, b"").is_err());
        // State untouched: m0 and the genuine m1 both still decrypt.
        assert_eq!(b.decrypt(&m0, b"").unwrap(), b"zero");
        assert_eq!(b.decrypt(&m1, b"").unwrap(), b"one");
    }

    /// Audit C3 regression: a tampered message that would trigger a
    /// DH rotation must not rotate the receiving chain.
    #[test]
    fn ratchet_tampered_rotation_does_not_destroy_session() {
        let (mut a, mut b) = pair();
        let m0 = a.encrypt(b"before", b"").unwrap();
        assert_eq!(b.decrypt(&m0, b"").unwrap(), b"before");
        a.rotate();
        let m1 = a.encrypt(b"after rotation", b"").unwrap();
        let mut bad = m1.clone();
        let last = bad.ciphertext.len() - 1;
        bad.ciphertext[last] ^= 1;
        assert!(b.decrypt(&bad, b"").is_err());
        // The genuine rotation message still decrypts, and the session
        // continues in both directions.
        assert_eq!(b.decrypt(&m1, b"").unwrap(), b"after rotation");
        let reply = b.encrypt(b"reply", b"").unwrap();
        assert_eq!(a.decrypt(&reply, b"").unwrap(), b"reply");
    }

    /// Audit C3 regression: reflecting Alice's own message back to
    /// Alice is rejected and leaves her session fully usable.
    #[test]
    fn ratchet_reflected_message_is_rejected_without_damage() {
        let (mut a, mut b) = pair();
        let mine = a.encrypt(b"from alice", b"").unwrap();
        assert!(a.decrypt(&mine, b"").is_err());
        // Bob can still receive it, and Alice can still receive Bob's.
        assert_eq!(b.decrypt(&mine, b"").unwrap(), b"from alice");
        let reply = b.encrypt(b"from bob", b"").unwrap();
        assert_eq!(a.decrypt(&reply, b"").unwrap(), b"from bob");
        // Also after Alice rotates: reflection of a new-chain message.
        a.rotate();
        let mine2 = a.encrypt(b"alice rotated", b"").unwrap();
        assert!(a.decrypt(&mine2, b"").is_err());
        assert_eq!(b.decrypt(&mine2, b"").unwrap(), b"alice rotated");
    }

    /// Audit C3 regression: a tampered skipped (late) message must not
    /// consume its cached key.
    #[test]
    fn ratchet_tampered_skipped_message_keeps_cached_key() {
        let (mut a, mut b) = pair();
        let m0 = a.encrypt(b"zero", b"").unwrap();
        let m1 = a.encrypt(b"one", b"").unwrap();
        assert_eq!(b.decrypt(&m1, b"").unwrap(), b"one");
        let mut bad = m0.clone();
        let last = bad.ciphertext.len() - 1;
        bad.ciphertext[last] ^= 1;
        assert!(b.decrypt(&bad, b"").is_err());
        assert_eq!(b.decrypt(&m0, b"").unwrap(), b"zero");
    }

    /// Audit H1: header keys are direction-separated. Each side's
    /// sending key equals the peer's receiving key, the two
    /// directions differ, and that stays true across a rotation.
    #[test]
    fn ratchet_header_keys_are_direction_separated() {
        let (mut a, mut b) = pair();
        assert_ne!(a.sending_header_key, a.receiving_header_key);
        assert_ne!(b.sending_header_key, b.receiving_header_key);
        assert_eq!(a.sending_header_key, b.receiving_header_key);
        assert_eq!(b.sending_header_key, a.receiving_header_key);
        let alice_initial_sending = a.sending_header_key.clone();
        // Rotate Alice: her new sending header key must match the
        // receiving key Bob derives when he steps his chain, and
        // still differ from Alice's receiving key.
        a.rotate();
        let msg = a.encrypt(b"rotated", b"").unwrap();
        assert_eq!(b.decrypt(&msg, b"").unwrap(), b"rotated");
        assert_eq!(a.sending_header_key, b.receiving_header_key);
        assert_ne!(a.sending_header_key, a.receiving_header_key);
        // First rotation must not reuse the initial header key (H1).
        assert_ne!(a.sending_header_key, alice_initial_sending);
        // And the reverse rotation.
        b.rotate();
        let reply = b.encrypt(b"bob rotated", b"").unwrap();
        assert_eq!(a.decrypt(&reply, b"").unwrap(), b"bob rotated");
        assert_eq!(b.sending_header_key, a.receiving_header_key);
        assert_ne!(b.sending_header_key, b.receiving_header_key);
    }

    /// Triple Ratchet: after both sides announce ML-KEM keys, a
    /// rotation carries a PQ ciphertext and both roots mix the
    /// same ML-KEM secret; `pq_steps` advances on both sides and
    /// messages keep flowing in both directions.
    #[test]
    fn triple_ratchet_pq_step_on_rotation() {
        let (mut a, mut b) = pair();
        assert_eq!(a.pq_ratchet_steps(), 0);
        assert!(!a.pq_peer_key_known());
        // First messages announce each side's ML-KEM key.
        let m1 = a.encrypt(b"a1", b"").unwrap();
        assert_eq!(b.decrypt(&m1, b"").unwrap(), b"a1");
        assert!(b.pq_peer_key_known());
        let m2 = b.encrypt(b"b1", b"").unwrap();
        assert_eq!(a.decrypt(&m2, b"").unwrap(), b"b1");
        assert!(a.pq_peer_key_known());
        // Alice rotates: PQ ciphertext in the new chain's first
        // headers, secret mixed on both sides.
        a.rotate();
        assert_eq!(a.pq_ratchet_steps(), 1);
        let m3 = a.encrypt(b"a after pq rotation", b"").unwrap();
        assert_eq!(b.decrypt(&m3, b"").unwrap(), b"a after pq rotation");
        assert_eq!(b.pq_ratchet_steps(), 1);
        assert_eq!(a.root_key, b.root_key);
        // Bob rotates back, encapsulating to Alice's fresh key.
        b.rotate();
        let m4 = b.encrypt(b"b after pq rotation", b"").unwrap();
        assert_eq!(a.decrypt(&m4, b"").unwrap(), b"b after pq rotation");
        assert_eq!(a.pq_ratchet_steps(), 2);
        assert_eq!(b.pq_ratchet_steps(), 2);
        assert_eq!(a.root_key, b.root_key);
        // Steady-state messages carry no PQ material: header is
        // back to fixed size once repeats are exhausted.
        for i in 0..PQ_MATERIAL_REPEATS {
            let m = a.encrypt(b"steady", b"").unwrap();
            assert_eq!(b.decrypt(&m, b"").unwrap(), b"steady");
            if i == PQ_MATERIAL_REPEATS - 1 {
                assert_eq!(m.encrypted_header.len(), 12 + HEADER_FIXED_LEN + 16);
            }
        }
    }

    /// Losing the first messages of a PQ-rotated chain does not
    /// lose the PQ step: repeats carry the ciphertext, and the
    /// skipped early messages still decrypt afterwards.
    #[test]
    fn triple_ratchet_pq_step_survives_lost_chain_head() {
        let (mut a, mut b) = pair();
        let m1 = a.encrypt(b"a1", b"").unwrap();
        b.decrypt(&m1, b"").unwrap();
        let m2 = b.encrypt(b"b1", b"").unwrap();
        a.decrypt(&m2, b"").unwrap();
        a.rotate();
        let mut chain = Vec::new();
        for i in 0..4 {
            chain.push(a.encrypt(format!("rotated {i}").as_bytes(), b"").unwrap());
        }
        // Deliver message 3 first: PQ step applies from its
        // repeated ciphertext.
        assert_eq!(b.decrypt(&chain[3], b"").unwrap(), b"rotated 3");
        assert_eq!(b.pq_ratchet_steps(), 1);
        assert_eq!(b.decrypt(&chain[0], b"").unwrap(), b"rotated 0");
        assert_eq!(b.decrypt(&chain[1], b"").unwrap(), b"rotated 1");
        assert_eq!(b.decrypt(&chain[2], b"").unwrap(), b"rotated 2");
        assert_eq!(a.root_key, b.root_key);
    }

    /// A tampered PQ-rotation message must not advance state:
    /// the genuine message still decrypts and mixes PQ once.
    #[test]
    fn triple_ratchet_tampered_pq_message_keeps_state() {
        let (mut a, mut b) = pair();
        let m1 = a.encrypt(b"a1", b"").unwrap();
        b.decrypt(&m1, b"").unwrap();
        let m2 = b.encrypt(b"b1", b"").unwrap();
        a.decrypt(&m2, b"").unwrap();
        a.rotate();
        let m3 = a.encrypt(b"pq rotated", b"").unwrap();
        let mut bad = m3.clone();
        let last = bad.ciphertext.len() - 1;
        bad.ciphertext[last] ^= 1;
        assert!(b.decrypt(&bad, b"").is_err());
        assert_eq!(b.pq_ratchet_steps(), 0);
        assert_eq!(b.decrypt(&m3, b"").unwrap(), b"pq rotated");
        assert_eq!(b.pq_ratchet_steps(), 1);
    }

    /// Rotating twice before sending is a no-op the second
    /// time, instead of diverging the roots.
    #[test]
    fn ratchet_double_rotate_before_send_does_not_diverge() {
        let (mut a, mut b) = pair();
        let m1 = a.encrypt(b"a1", b"").unwrap();
        b.decrypt(&m1, b"").unwrap();
        let m2 = b.encrypt(b"b1", b"").unwrap();
        a.decrypt(&m2, b"").unwrap();
        a.rotate();
        a.rotate();
        a.rekey();
        let m3 = a.encrypt(b"after double rotate", b"").unwrap();
        assert_eq!(b.decrypt(&m3, b"").unwrap(), b"after double rotate");
        assert_eq!(a.root_key, b.root_key);
        let m4 = b.encrypt(b"reply", b"").unwrap();
        assert_eq!(a.decrypt(&m4, b"").unwrap(), b"reply");
    }

    /// Rotation before the peer ever announced a PQ key is
    /// classical-only and honestly reported as zero PQ steps;
    /// once the peer announces, the next rotation goes PQ.
    #[test]
    fn triple_ratchet_classical_until_peer_announces() {
        let (mut a, mut b) = pair();
        a.rotate();
        let m1 = a.encrypt(b"classical rotation", b"").unwrap();
        assert_eq!(b.decrypt(&m1, b"").unwrap(), b"classical rotation");
        assert_eq!(a.pq_ratchet_steps(), 0);
        assert_eq!(b.pq_ratchet_steps(), 0);
        // Bob's first message announces his key to Alice.
        let m2 = b.encrypt(b"b1", b"").unwrap();
        a.decrypt(&m2, b"").unwrap();
        a.rotate();
        let m3 = a.encrypt(b"pq rotation", b"").unwrap();
        assert_eq!(b.decrypt(&m3, b"").unwrap(), b"pq rotation");
        assert_eq!(a.pq_ratchet_steps(), 1);
        assert_eq!(b.pq_ratchet_steps(), 1);
    }
}
