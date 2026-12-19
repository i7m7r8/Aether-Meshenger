//! Offline store-and-forward mesh: sealed-envelope custody via nearby
//! peers.
//!
//! When the recipient is offline and no direct path exists, the sender
//! seals the payload to the recipient's hybrid KEM key
//! ([`seal`]) and hands the resulting [`SealedEnvelope`] to any nearby
//! peer willing to carry it. Carriers hold it in a [`CustodyStore`],
//! re-offer it to other nearby peers (bounded by a hop limit and a
//! TTL), and hand it over when a peer presents a matching delivery
//! tag. The carrier signs a [`CustodyReceipt`] on acceptance so the
//! depositor knows custody actually transferred and can drop (or keep,
//! for redundancy) its own copy. There is no server and no relay
//! account at any point: custody moves device to device.
//!
//! # What a carrier can and cannot see
//!
//! The carrier sees only the outer envelope: a random envelope id, a
//! rotating delivery tag, a (hour-quantised) expiry, the remaining hop
//! count, the KEM ciphertext, and the AEAD-sealed body padded to a
//! coarse size bucket. It cannot read the payload, and it does not
//! learn the sender (the sender's public identity and signature are
//! *inside* the sealed body — sealed-sender style), the recipient's
//! identity, the conversation id, or the exact payload size.
//!
//! Honest limits of that privacy:
//! - The delivery tag is derived from the recipient's *public*
//!   identity and a 24 h epoch, so a carrier that already knows a
//!   candidate recipient can test whether an envelope is for them
//!   (a confirmation attack). Rotation limits long-term linkability
//!   of tags across days; it does not stop a targeted test. A tag
//!   keyed by a contact-only shared secret would, but needs a secret
//!   distribution step this module does not invent.
//! - Expiry, hop count, size bucket, and the timing of deposits and
//!   claims are visible metadata. Padding and expiry quantisation
//!   coarsen them; they do not erase them.
//! - A carrier can always drop, delay, or refuse an envelope. Custody
//!   receipts prove *acceptance* by a named carrier at a time, never
//!   eventual delivery. Redundant copies (epidemic forwarding) are
//!   the mitigation, traded against quota and flood risk.
//!
//! # Abuse bounds
//!
//! A [`CustodyStore`] enforces a global envelope/byte cap, a per-peer
//! envelope/byte quota, a maximum TTL, a maximum hop count, strict
//! envelope shape validation (including padding-bucket sizes), and
//! duplicate suppression via tombstones that outlive delivery and
//! expiry. The per-peer quota is only as strong as the peer id it is
//! keyed by: callers **must** pass the authenticated transport
//! identity (endpoint id / fingerprint from the handshake), never a
//! self-claimed string, or a Sybil peer can mint fresh quotas.
//!
//! # Integration
//!
//! The payload is opaque bytes — in practice the existing ratchet
//! envelope for the conversation — so this module composes with
//! `session`/`envelope` without changing them. Encounter transport
//! (LAN, mDNS, Bluetooth, …), deciding which nearby peers to offer
//! custody to, and returning receipts to the sender are the caller's
//! job; this module is the envelope, custody, quota, and receipt
//! logic, with snapshot persistence so custody survives a restart.

use std::collections::{HashMap, HashSet, VecDeque};

use aether_crypto::aead::{decrypt, derive_key, encrypt};
use aether_crypto::kem::HybridKemPublicKey;
use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use aether_crypto::{CryptoError, Identity, PublicIdentity};
use rand::TryRng;
use rand::rngs::SysRng;

/// Wire version of a [`SealedEnvelope`].
pub const STORE_FORWARD_VERSION: u8 = 1;
/// Largest payload [`seal`] accepts: the 1 MiB text safety
/// bound, so any text message can travel by custody. Media
/// does not travel by custody; it moves via the chunked
/// transfer path once a direct or relayed connection exists.
/// Custody is for messages and control frames. This is a
/// safety bound against carriers being handed bulk data,
/// not a product cap on messages.
pub const MAX_SEALED_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Default time-to-live for a sealed envelope (72 h).
pub const DEFAULT_TTL_MILLIS: u64 = 72 * 60 * 60 * 1000;
/// Longest TTL [`seal`] will mint and the default custody
/// acceptance bound (30 d). A carrier's own
/// [`CustodyPolicy::max_ttl_millis`] may be shorter; this
/// ceiling only stops envelopes claiming storage forever.
pub const MAX_TTL_MILLIS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Largest hop limit [`seal`] will mint. Each custody transfer to a
/// new carrier consumes one hop; delivery to the recipient does not.
/// Carriers enforce their own policy bound on acceptance, so
/// epidemic spread stays bounded by each volunteer's choice.
pub const MAX_HOPS: u8 = 32;
/// Delivery tags rotate on this epoch (24 h). See the module docs
/// for what rotation does and does not hide.
pub const DELIVERY_TAG_EPOCH_MILLIS: u64 = 24 * 60 * 60 * 1000;
/// Expiries are rounded up to this quantum (1 h) so the exact seal
/// time is not leaked through the expiry field.
pub const EXPIRY_QUANTUM_MILLIS: u64 = 60 * 60 * 1000;

/// Inner-plaintext padding buckets. The sealed body a carrier sees is
/// `nonce (12) || bucket || tag (16)`, so only the bucket is visible,
/// never the exact payload length. The smallest bucket must hold the
/// sender's public identity plus hybrid signature (~6.6 KiB), which
/// is the real per-envelope cost of post-quantum sealed sender.
const PADDING_BUCKETS: [usize; 8] = [
    8_192, 16_384, 32_768, 65_536, 131_072, 327_680, 655_360, 1_310_720,
];
const ENVELOPE_MAGIC: &[u8; 6] = b"AESF01";
const RECEIPT_MAGIC: &[u8; 6] = b"AESR01";
const SNAPSHOT_MAGIC: &[u8; 6] = b"AESC01";
const SEALED_KEY_INFO: &[u8] = b"aether store-forward sealed v1";
const DELIVERY_TAG_INFO: &[u8] = b"aether store-forward delivery tag v1";
const SENDER_SIGNATURE_DOMAIN: &[u8] = b"aether store-forward sender v1";
const RECEIPT_SIGNATURE_DOMAIN: &[u8] = b"aether store-forward custody receipt v1";
/// Longest depositor peer id a custody store accepts.
const MAX_PEER_ID_LEN: usize = 128;

/// Random, unlinkable envelope identifier (16 bytes). Carriers use it
/// for duplicate suppression; it encodes nothing about sender,
/// recipient, or content.
pub type EnvelopeId = [u8; 16];
/// Rotating recipient delivery tag (16 bytes). See [`delivery_tag`].
pub type DeliveryTag = [u8; 16];

/// Errors from the store-and-forward module.
#[derive(Debug, thiserror::Error)]
pub enum StoreForwardError {
    /// Malformed envelope, receipt, snapshot, or argument.
    #[error("invalid store-forward data: {0}")]
    Invalid(String),
    /// The envelope's TTL has elapsed.
    #[error("sealed envelope has expired")]
    Expired,
    /// The envelope's delivery tag does not match this identity, so
    /// it is not addressed to us (checked before any decapsulation,
    /// so carriers cannot use us as a decapsulation oracle for other
    /// people's mail).
    #[error("sealed envelope is not addressed to this identity")]
    NotForRecipient,
    /// A custody quota (global or per-peer) would be exceeded. The
    /// depositor keeps custody and may try another carrier.
    #[error("custody quota exceeded: {0}")]
    QuotaExceeded(String),
    /// Underlying crypto failed (decapsulation, AEAD, signature).
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
}

impl From<StoreForwardError> for crate::MessagingError {
    fn from(error: StoreForwardError) -> Self {
        match error {
            StoreForwardError::Crypto(crypto) => Self::Crypto(crypto),
            other => Self::Invalid(other.to_string()),
        }
    }
}

/// Result type for this module.
pub type Result<T> = std::result::Result<T, StoreForwardError>;

fn invalid(message: impl Into<String>) -> StoreForwardError {
    StoreForwardError::Invalid(message.into())
}

/// A sealed envelope: everything a carrier holds, nothing it can read.
///
/// Fields are public for transport code, but every entry point in
/// this module ([`open`], [`CustodyStore::accept`],
/// [`SealedEnvelope::from_bytes`]) re-validates the shape, so a
/// hand-assembled or tampered envelope is rejected, not trusted.
/// `hops_remaining` is the one field a carrier legitimately mutates
/// (decrementing on forward), so it is deliberately excluded from
/// the AEAD associated data and the sender signature; every other
/// outer field is bound by both, so a carrier cannot extend the TTL,
/// retag, or re-id an envelope without detection at [`open`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedEnvelope {
    /// Wire version ([`STORE_FORWARD_VERSION`]).
    pub version: u8,
    /// Random envelope id (duplicate suppression key).
    pub envelope_id: EnvelopeId,
    /// Rotating recipient delivery tag.
    pub delivery_tag: DeliveryTag,
    /// Expiry (Unix millis, hour-quantised). Carriers must drop the
    /// envelope at this time; [`open`] refuses it afterwards.
    pub expires_at_millis: u64,
    /// Custody transfers still allowed. `1` means: deliver to the
    /// recipient only, do not forward to another carrier.
    pub hops_remaining: u8,
    /// Hybrid KEM ciphertext to the recipient (1120 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// AEAD-sealed, bucket-padded body (`nonce || ciphertext || tag`).
    pub sealed_body: Vec<u8>,
}

impl SealedEnvelope {
    /// Whether the TTL has elapsed at `now_millis`.
    #[must_use]
    pub fn is_expired(&self, now_millis: u64) -> bool {
        now_millis >= self.expires_at_millis
    }

    /// Serialised size in bytes — the unit custody quotas charge.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        ENVELOPE_MAGIC.len()
            + 1
            + self.envelope_id.len()
            + self.delivery_tag.len()
            + 8
            + 1
            + 4
            + self.kem_ciphertext.len()
            + 4
            + self.sealed_body.len()
    }

    /// Structural validation: version, hop range, ciphertext and
    /// body sizes, and that the body is exactly one padding bucket
    /// (rejecting unpadded or odd-sized junk before it eats quota).
    /// Does not check expiry; callers compare against their clock.
    ///
    /// # Errors
    ///
    /// Returns [`StoreForwardError::Invalid`] on any shape violation.
    pub fn validate_shape(&self) -> Result<()> {
        if self.version != STORE_FORWARD_VERSION {
            return Err(invalid(format!(
                "unsupported sealed envelope version {}",
                self.version
            )));
        }
        if self.hops_remaining == 0 || self.hops_remaining > MAX_HOPS {
            return Err(invalid(format!(
                "hops_remaining {} outside 1..={MAX_HOPS}",
                self.hops_remaining
            )));
        }
        // Hybrid KEM ciphertext: ML-KEM-768 (1088) || X25519 ephemeral (32).
        if self.kem_ciphertext.len() != 1088 + 32 {
            return Err(invalid(format!(
                "KEM ciphertext must be 1120 bytes, got {}",
                self.kem_ciphertext.len()
            )));
        }
        let body_ok = PADDING_BUCKETS
            .iter()
            .any(|bucket| self.sealed_body.len() == 12 + bucket + 16);
        if !body_ok {
            return Err(invalid(format!(
                "sealed body of {} bytes is not a padding bucket",
                self.sealed_body.len()
            )));
        }
        Ok(())
    }

    /// Serialise for transport or custody persistence.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len());
        out.extend_from_slice(ENVELOPE_MAGIC);
        out.push(self.version);
        out.extend_from_slice(&self.envelope_id);
        out.extend_from_slice(&self.delivery_tag);
        out.extend_from_slice(&self.expires_at_millis.to_be_bytes());
        out.push(self.hops_remaining);
        write_field(&mut out, &self.kem_ciphertext);
        write_field(&mut out, &self.sealed_body);
        out
    }

    /// Parse bytes from [`SealedEnvelope::to_bytes`], strictly:
    /// bad magic, truncation, trailing bytes, and shape violations
    /// are all rejected.
    ///
    /// # Errors
    ///
    /// Returns [`StoreForwardError::Invalid`] on malformed input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        reader.expect_magic(ENVELOPE_MAGIC)?;
        let version = reader.u8()?;
        let envelope_id = reader.array::<16>()?;
        let delivery_tag = reader.array::<16>()?;
        let expires_at_millis = reader.u64()?;
        let hops_remaining = reader.u8()?;
        let kem_ciphertext = reader.field()?;
        let sealed_body = reader.field()?;
        reader.finish()?;
        let envelope = Self {
            version,
            envelope_id,
            delivery_tag,
            expires_at_millis,
            hops_remaining,
            kem_ciphertext,
            sealed_body,
        };
        envelope.validate_shape()?;
        Ok(envelope)
    }

    /// The copy handed to the next carrier: same envelope, one hop
    /// consumed. `None` when no forwarding hop remains (the envelope
    /// may still be delivered directly to the recipient).
    #[must_use]
    pub fn forward_copy(&self) -> Option<Self> {
        if self.hops_remaining <= 1 {
            return None;
        }
        let mut copy = self.clone();
        copy.hops_remaining -= 1;
        Some(copy)
    }
}

/// A successfully opened envelope: authenticated sender plus payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedEnvelope {
    /// The envelope that was opened.
    pub envelope_id: EnvelopeId,
    /// Authenticated sender public identity (from inside the seal,
    /// signature-verified). Whether this sender is a known contact
    /// is the caller's decision.
    pub sender: PublicIdentity,
    /// Fingerprint of `sender`, for contact lookup.
    pub sender_fingerprint: String,
    /// The opaque payload the sender sealed.
    pub payload: Vec<u8>,
    /// The envelope's expiry (Unix millis).
    pub expires_at_millis: u64,
}

/// The delivery tag for `recipient` in `epoch`
/// (`epoch = now_millis / DELIVERY_TAG_EPOCH_MILLIS`).
///
/// Derived from the recipient's public identity, so any sender who
/// knows the recipient can compute it, and the recipient can
/// recognise its own envelopes in a carrier's store without the
/// carrier holding the recipient's identity. See the module docs
/// for the confirmation-attack limit.
#[must_use]
pub fn delivery_tag(recipient: &PublicIdentity, epoch: u64) -> DeliveryTag {
    let mut ikm = recipient.signing_public.clone();
    ikm.extend_from_slice(&recipient.kem_public);
    let derived = derive_key(&ikm, &epoch.to_be_bytes(), DELIVERY_TAG_INFO);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&derived[..16]);
    tag
}

/// Delivery-tag epoch containing `now_millis`.
#[must_use]
pub fn delivery_tag_epoch(now_millis: u64) -> u64 {
    now_millis / DELIVERY_TAG_EPOCH_MILLIS
}

/// This identity's delivery tags for claiming from carriers: every
/// epoch from `lookback_millis` ago through the next epoch (the
/// next epoch covers a sender whose clock runs ahead). Presenting a
/// tag to a carrier tells that carrier "envelopes with this tag are
/// mine" — unavoidable for claiming, and one more reason tags
/// rotate. `lookback_millis` is clamped to [`MAX_TTL_MILLIS`] plus
/// one epoch, the longest an envelope can legitimately be in flight.
#[must_use]
pub fn delivery_tags_for(
    identity: &PublicIdentity,
    now_millis: u64,
    lookback_millis: u64,
) -> Vec<(u64, DeliveryTag)> {
    let lookback = lookback_millis.min(MAX_TTL_MILLIS + DELIVERY_TAG_EPOCH_MILLIS);
    let first_epoch = delivery_tag_epoch(now_millis.saturating_sub(lookback));
    let last_epoch = delivery_tag_epoch(now_millis).saturating_add(1);
    (first_epoch..=last_epoch)
        .map(|epoch| (epoch, delivery_tag(identity, epoch)))
        .collect()
}

/// Seal `payload` to `recipient`, authenticated as `sender`.
///
/// `ttl_millis` must be in `1..=MAX_TTL_MILLIS` and `hops` in
/// `1..=MAX_HOPS`. The expiry is quantised up to the next hour, so
/// the effective TTL is `ttl_millis` plus up to one quantum.
///
/// # Errors
///
/// Returns [`StoreForwardError::Invalid`] for out-of-range arguments
/// or a malformed recipient identity, and
/// [`StoreForwardError::Crypto`] if encapsulation or AEAD fails.
///
/// # Panics
///
/// Panics if the OS random source is unavailable (envelope id
/// generation); sealing without randomness would be unsafe.
pub fn seal(
    sender: &Identity,
    recipient: &PublicIdentity,
    payload: &[u8],
    now_millis: u64,
    ttl_millis: u64,
    hops: u8,
) -> Result<SealedEnvelope> {
    if payload.len() > MAX_SEALED_PAYLOAD_BYTES {
        return Err(invalid(format!(
            "payload of {} bytes exceeds custody limit {MAX_SEALED_PAYLOAD_BYTES}",
            payload.len()
        )));
    }
    if ttl_millis == 0 || ttl_millis > MAX_TTL_MILLIS {
        return Err(invalid(format!(
            "ttl {ttl_millis}ms outside 1..={MAX_TTL_MILLIS}"
        )));
    }
    if hops == 0 || hops > MAX_HOPS {
        return Err(invalid(format!("hops {hops} outside 1..={MAX_HOPS}")));
    }
    let expires_at_millis = quantise_expiry(
        now_millis
            .checked_add(ttl_millis)
            .ok_or_else(|| invalid("expiry overflow"))?,
    );
    let tag = delivery_tag(recipient, delivery_tag_epoch(now_millis));
    let mut envelope_id = [0u8; 16];
    SysRng
        .try_fill_bytes(&mut envelope_id)
        .expect("OS random source unavailable");

    let recipient_kem = HybridKemPublicKey::from_bytes(&recipient.kem_public)?;
    let (mut shared, kem_ciphertext) = Identity::encapsulate_to(&recipient_kem)?;
    let mut key = derive_key(&shared, &envelope_id, SEALED_KEY_INFO);
    shared.fill(0);

    let inner = build_inner(
        sender,
        recipient,
        &envelope_id,
        &tag,
        expires_at_millis,
        payload,
    );
    let padded = pad_to_bucket(&inner)
        .ok_or_else(|| invalid("payload plus sender identity exceeds largest bucket"))?;
    let aad = envelope_aad(&envelope_id, &tag, expires_at_millis, &kem_ciphertext);
    let sealed_body = encrypt(&key, &padded, &aad);
    key.fill(0);
    Ok(SealedEnvelope {
        version: STORE_FORWARD_VERSION,
        envelope_id,
        delivery_tag: tag,
        expires_at_millis,
        hops_remaining: hops,
        kem_ciphertext,
        sealed_body: sealed_body?,
    })
}

/// Open an envelope addressed to `recipient`, verifying the sender
/// signature inside the seal.
///
/// The delivery tag is checked against this identity's tags for
/// every epoch the envelope could have been sealed in *before* any
/// decapsulation, and expiry is enforced, so stale or other people's
/// envelopes are refused cheaply.
///
/// # Errors
///
/// [`StoreForwardError::Expired`], [`StoreForwardError::NotForRecipient`],
/// [`StoreForwardError::Invalid`] for malformed data, or
/// [`StoreForwardError::Crypto`] for AEAD/signature failure (which is
/// also what a tampered envelope produces).
pub fn open(
    recipient: &Identity,
    envelope: &SealedEnvelope,
    now_millis: u64,
) -> Result<OpenedEnvelope> {
    envelope.validate_shape()?;
    if envelope.is_expired(now_millis) {
        return Err(StoreForwardError::Expired);
    }
    let public = recipient.to_public_identity();
    if !tag_matches_identity(&public, envelope) {
        return Err(StoreForwardError::NotForRecipient);
    }
    let mut shared = recipient.decapsulate(&envelope.kem_ciphertext)?;
    let mut key = derive_key(&shared, &envelope.envelope_id, SEALED_KEY_INFO);
    shared.fill(0);
    let aad = envelope_aad(
        &envelope.envelope_id,
        &envelope.delivery_tag,
        envelope.expires_at_millis,
        &envelope.kem_ciphertext,
    );
    let padded = decrypt(&key, &envelope.sealed_body, &aad);
    key.fill(0);
    parse_inner(recipient, envelope, &padded?)
}

/// Whether `envelope`'s tag is one of `identity`'s tags for an epoch
/// it could have been sealed in (expiry minus max TTL, through
/// expiry). Compared in constant time over the candidate set.
fn tag_matches_identity(identity: &PublicIdentity, envelope: &SealedEnvelope) -> bool {
    let earliest_seal = envelope
        .expires_at_millis
        .saturating_sub(MAX_TTL_MILLIS + EXPIRY_QUANTUM_MILLIS);
    let first = delivery_tag_epoch(earliest_seal);
    let last = delivery_tag_epoch(envelope.expires_at_millis);
    let mut matched = 0u8;
    for epoch in first..=last {
        let candidate = delivery_tag(identity, epoch);
        let mut diff = 0u8;
        for i in 0..16 {
            diff |= candidate[i] ^ envelope.delivery_tag[i];
        }
        matched |= u8::from(diff == 0);
    }
    matched == 1
}

/// AEAD associated data: binds every carrier-visible field except the
/// legitimately mutable hop count.
fn envelope_aad(
    envelope_id: &EnvelopeId,
    tag: &DeliveryTag,
    expires_at_millis: u64,
    kem_ciphertext: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + kem_ciphertext.len());
    aad.extend_from_slice(b"aether store-forward envelope v1");
    aad.extend_from_slice(envelope_id);
    aad.extend_from_slice(tag);
    aad.extend_from_slice(&expires_at_millis.to_be_bytes());
    aad.extend_from_slice(kem_ciphertext);
    aad
}

/// Bytes the sender signs: domain, envelope binding, recipient
/// fingerprint (so a recipient cannot re-seal the signed payload to
/// a third party and claim the sender wrote to them), and payload.
fn sender_signed_bytes(
    envelope_id: &EnvelopeId,
    tag: &DeliveryTag,
    expires_at_millis: u64,
    recipient_fingerprint: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + payload.len());
    out.extend_from_slice(SENDER_SIGNATURE_DOMAIN);
    out.extend_from_slice(envelope_id);
    out.extend_from_slice(tag);
    out.extend_from_slice(&expires_at_millis.to_be_bytes());
    write_field(&mut out, recipient_fingerprint.as_bytes());
    write_field(&mut out, payload);
    out
}

fn build_inner(
    sender: &Identity,
    recipient: &PublicIdentity,
    envelope_id: &EnvelopeId,
    tag: &DeliveryTag,
    expires_at_millis: u64,
    payload: &[u8],
) -> Vec<u8> {
    let signature = sender.sign(&sender_signed_bytes(
        envelope_id,
        tag,
        expires_at_millis,
        &recipient.fingerprint(),
        payload,
    ));
    let mut inner = Vec::new();
    inner.push(STORE_FORWARD_VERSION);
    write_field(&mut inner, &sender.public_identity_bytes());
    write_field(&mut inner, &signature.to_bytes());
    write_field(&mut inner, payload);
    inner
}

fn parse_inner(
    recipient: &Identity,
    envelope: &SealedEnvelope,
    padded: &[u8],
) -> Result<OpenedEnvelope> {
    let mut reader = Reader::new(padded);
    let version = reader.u8()?;
    if version != STORE_FORWARD_VERSION {
        return Err(invalid(format!("unsupported inner version {version}")));
    }
    let sender_bytes = reader.field()?;
    let signature_bytes = reader.field()?;
    let payload = reader.field()?;
    // Everything after the payload field must be zero padding.
    if reader.remaining().iter().any(|byte| *byte != 0) {
        return Err(invalid("non-zero padding inside sealed envelope"));
    }
    let sender = PublicIdentity::from_bytes(&sender_bytes)?;
    let signature = HybridSignature::from_bytes(&signature_bytes)?;
    let verifying = HybridVerifyingKey::from_bytes(&sender.signing_public)?;
    let signed = sender_signed_bytes(
        &envelope.envelope_id,
        &envelope.delivery_tag,
        envelope.expires_at_millis,
        &recipient.fingerprint(),
        &payload,
    );
    HybridSigningKeypair::verify(&verifying, &signed, &signature)?;
    Ok(OpenedEnvelope {
        envelope_id: envelope.envelope_id,
        sender_fingerprint: sender.fingerprint(),
        sender,
        payload,
        expires_at_millis: envelope.expires_at_millis,
    })
}

fn pad_to_bucket(inner: &[u8]) -> Option<Vec<u8>> {
    let bucket = PADDING_BUCKETS
        .iter()
        .find(|bucket| inner.len() <= **bucket)?;
    let mut padded = Vec::with_capacity(*bucket);
    padded.extend_from_slice(inner);
    padded.resize(*bucket, 0);
    Some(padded)
}

fn quantise_expiry(expiry: u64) -> u64 {
    expiry
        .checked_add(EXPIRY_QUANTUM_MILLIS - 1)
        .map_or(u64::MAX, |value| {
            value / EXPIRY_QUANTUM_MILLIS * EXPIRY_QUANTUM_MILLIS
        })
}

/// A carrier's signed proof that it accepted custody of an envelope.
///
/// Proves acceptance by that carrier at that time — not delivery.
/// The depositor verifies it against the carrier's public identity
/// (learned from the transport handshake) before dropping its copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyReceipt {
    /// Envelope accepted.
    pub envelope_id: EnvelopeId,
    /// Fingerprint of the carrier that accepted custody.
    pub carrier_fingerprint: String,
    /// When custody was accepted (Unix millis, carrier clock).
    pub accepted_at_millis: u64,
    /// The envelope's expiry, as accepted.
    pub expires_at_millis: u64,
    /// Hop count as accepted.
    pub hops_remaining: u8,
    /// Carrier hybrid signature over the fields above.
    pub signature: Vec<u8>,
}

impl CustodyReceipt {
    fn issue(carrier: &Identity, envelope: &SealedEnvelope, now_millis: u64) -> Self {
        let carrier_fingerprint = carrier.fingerprint();
        let signed = receipt_signed_bytes(
            &envelope.envelope_id,
            &carrier_fingerprint,
            now_millis,
            envelope.expires_at_millis,
            envelope.hops_remaining,
        );
        Self {
            envelope_id: envelope.envelope_id,
            carrier_fingerprint,
            accepted_at_millis: now_millis,
            expires_at_millis: envelope.expires_at_millis,
            hops_remaining: envelope.hops_remaining,
            signature: carrier.sign(&signed).to_bytes(),
        }
    }

    /// Verify this receipt was issued by `carrier` and is untampered.
    ///
    /// # Errors
    ///
    /// [`StoreForwardError::Invalid`] if the carrier fingerprint does
    /// not match, [`StoreForwardError::Crypto`] if the signature
    /// fails.
    pub fn verify(&self, carrier: &PublicIdentity) -> Result<()> {
        if self.carrier_fingerprint != carrier.fingerprint() {
            return Err(invalid("receipt carrier fingerprint mismatch"));
        }
        let signature = HybridSignature::from_bytes(&self.signature)?;
        let verifying = HybridVerifyingKey::from_bytes(&carrier.signing_public)?;
        let signed = receipt_signed_bytes(
            &self.envelope_id,
            &self.carrier_fingerprint,
            self.accepted_at_millis,
            self.expires_at_millis,
            self.hops_remaining,
        );
        HybridSigningKeypair::verify(&verifying, &signed, &signature)?;
        Ok(())
    }

    /// Serialise for transport back to the depositor/sender.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(RECEIPT_MAGIC);
        out.extend_from_slice(&self.envelope_id);
        write_field(&mut out, self.carrier_fingerprint.as_bytes());
        out.extend_from_slice(&self.accepted_at_millis.to_be_bytes());
        out.extend_from_slice(&self.expires_at_millis.to_be_bytes());
        out.push(self.hops_remaining);
        write_field(&mut out, &self.signature);
        out
    }

    /// Parse bytes from [`CustodyReceipt::to_bytes`], strictly.
    /// Call [`CustodyReceipt::verify`] before trusting the result.
    ///
    /// # Errors
    ///
    /// Returns [`StoreForwardError::Invalid`] on malformed input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        reader.expect_magic(RECEIPT_MAGIC)?;
        let envelope_id = reader.array::<16>()?;
        let fingerprint_bytes = reader.field()?;
        let carrier_fingerprint = String::from_utf8(fingerprint_bytes)
            .map_err(|_| invalid("carrier fingerprint is not UTF-8"))?;
        let accepted_at_millis = reader.u64()?;
        let expires_at_millis = reader.u64()?;
        let hops_remaining = reader.u8()?;
        let signature = reader.field()?;
        reader.finish()?;
        Ok(Self {
            envelope_id,
            carrier_fingerprint,
            accepted_at_millis,
            expires_at_millis,
            hops_remaining,
            signature,
        })
    }
}

fn receipt_signed_bytes(
    envelope_id: &EnvelopeId,
    carrier_fingerprint: &str,
    accepted_at_millis: u64,
    expires_at_millis: u64,
    hops_remaining: u8,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(RECEIPT_SIGNATURE_DOMAIN);
    out.extend_from_slice(envelope_id);
    write_field(&mut out, carrier_fingerprint.as_bytes());
    out.extend_from_slice(&accepted_at_millis.to_be_bytes());
    out.extend_from_slice(&expires_at_millis.to_be_bytes());
    out.push(hops_remaining);
    out
}

/// Custody limits for a [`CustodyStore`]. These are the
/// volunteer's own resource-safety bounds, not product caps:
/// carrying is opt-in, every value is the carrier's choice,
/// and raising them is a deliberate act. Defaults are sized
/// generously for a phone carrying for nearby peers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyPolicy {
    /// Most envelopes held at once, across all depositors.
    pub max_envelopes: usize,
    /// Most custody bytes held at once (sum of wire lengths).
    pub max_bytes: usize,
    /// Most envelopes accepted from one depositor peer.
    pub max_per_peer_envelopes: usize,
    /// Most custody bytes accepted from one depositor peer.
    pub max_per_peer_bytes: usize,
    /// Longest remaining TTL accepted. Envelopes expiring further in
    /// the future than this are refused, however valid their seal.
    pub max_ttl_millis: u64,
    /// Largest hop count accepted.
    pub max_hops: u8,
    /// How long a delivered/expired envelope id stays tombstoned for
    /// duplicate suppression.
    pub tombstone_retention_millis: u64,
    /// Most tombstones kept; oldest are evicted beyond this (an
    /// evicted id could be re-accepted — the bound exists so
    /// tombstones themselves cannot exhaust memory).
    pub max_tombstones: usize,
}

impl Default for CustodyPolicy {
    fn default() -> Self {
        Self {
            max_envelopes: 4_096,
            max_bytes: 128 * 1024 * 1024,
            max_per_peer_envelopes: 256,
            max_per_peer_bytes: 16 * 1024 * 1024,
            max_ttl_millis: MAX_TTL_MILLIS,
            max_hops: MAX_HOPS,
            tombstone_retention_millis: MAX_TTL_MILLIS,
            max_tombstones: 65_536,
        }
    }
}

/// Outcome of [`CustodyStore::accept`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptOutcome {
    /// Signed receipt for the depositor, issued for duplicates too
    /// (so a depositor re-offering an envelope we already hold can
    /// safely drop its copy).
    pub receipt: CustodyReceipt,
    /// `true` when the envelope was already held or tombstoned and
    /// nothing new was stored (and no quota was charged).
    pub duplicate: bool,
}

/// What a snapshot restore kept and dropped. See
/// [`CustodyStore::from_bytes`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreReport {
    /// Envelopes restored into custody.
    pub restored: usize,
    /// Envelopes dropped because they expired while we were offline
    /// (tombstoned, so they are not re-accepted).
    pub dropped_expired: usize,
    /// Envelopes dropped because the (possibly shrunken) policy no
    /// longer has room; earliest-expiring are kept first.
    pub dropped_over_quota: usize,
}

#[derive(Clone, Debug)]
struct CustodyEntry {
    envelope: SealedEnvelope,
    depositor: String,
    accepted_at_millis: u64,
}

/// A carrier's custody store: sealed envelopes held for nearby peers.
///
/// In-memory with snapshot persistence ([`CustodyStore::to_bytes`] /
/// [`CustodyStore::from_bytes`]); the caller decides where snapshots
/// live (the encrypted store) and how often to write them. All
/// methods take `now_millis` explicitly so behaviour is testable and
/// clock policy stays with the caller.
#[derive(Clone, Debug)]
pub struct CustodyStore {
    policy: CustodyPolicy,
    entries: HashMap<EnvelopeId, CustodyEntry>,
    tombstones: HashMap<EnvelopeId, u64>,
    tombstone_order: VecDeque<EnvelopeId>,
}

impl CustodyStore {
    /// Empty store under `policy`.
    #[must_use]
    pub fn new(policy: CustodyPolicy) -> Self {
        Self {
            policy,
            entries: HashMap::new(),
            tombstones: HashMap::new(),
            tombstone_order: VecDeque::new(),
        }
    }

    /// The policy this store enforces.
    #[must_use]
    pub fn policy(&self) -> &CustodyPolicy {
        &self.policy
    }

    /// Envelopes currently held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether custody is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total custody bytes held (sum of wire lengths).
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.entries
            .values()
            .map(|entry| entry.envelope.wire_len())
            .sum()
    }

    /// Whether this envelope id is held or tombstoned (i.e. an
    /// offer of it would be a duplicate).
    #[must_use]
    pub fn knows(&self, envelope_id: &EnvelopeId) -> bool {
        self.entries.contains_key(envelope_id) || self.tombstones.contains_key(envelope_id)
    }

    /// `(envelopes, bytes)` currently charged to one depositor peer.
    #[must_use]
    pub fn peer_usage(&self, depositor_peer_id: &str) -> (usize, usize) {
        self.entries
            .values()
            .filter(|entry| entry.depositor == depositor_peer_id)
            .fold((0, 0), |(count, bytes), entry| {
                (count + 1, bytes + entry.envelope.wire_len())
            })
    }

    /// Accept custody of `envelope` from `depositor_peer_id`,
    /// signing the receipt as `carrier`.
    ///
    /// Expired entries are swept first so they cannot block quota.
    /// Duplicates (held or tombstoned) are not an error: the outcome
    /// carries a fresh receipt and `duplicate: true`.
    ///
    /// # Errors
    ///
    /// [`StoreForwardError::Invalid`] for a malformed envelope or
    /// peer id, [`StoreForwardError::Expired`] for a dead envelope,
    /// [`StoreForwardError::QuotaExceeded`] when a global or
    /// per-peer quota (or the TTL/hop policy) refuses it.
    pub fn accept(
        &mut self,
        carrier: &Identity,
        depositor_peer_id: &str,
        envelope: SealedEnvelope,
        now_millis: u64,
    ) -> Result<AcceptOutcome> {
        if depositor_peer_id.is_empty() || depositor_peer_id.len() > MAX_PEER_ID_LEN {
            return Err(invalid("depositor peer id empty or too long"));
        }
        envelope.validate_shape()?;
        self.expire(now_millis);
        if envelope.is_expired(now_millis) {
            return Err(StoreForwardError::Expired);
        }
        if envelope.expires_at_millis - now_millis > self.policy.max_ttl_millis {
            return Err(StoreForwardError::QuotaExceeded(
                "envelope TTL exceeds custody policy".into(),
            ));
        }
        if envelope.hops_remaining > self.policy.max_hops {
            return Err(StoreForwardError::QuotaExceeded(
                "envelope hop count exceeds custody policy".into(),
            ));
        }
        let receipt = CustodyReceipt::issue(carrier, &envelope, now_millis);
        if self.knows(&envelope.envelope_id) {
            return Ok(AcceptOutcome {
                receipt,
                duplicate: true,
            });
        }
        self.check_quota(depositor_peer_id, envelope.wire_len())?;
        self.entries.insert(
            envelope.envelope_id,
            CustodyEntry {
                envelope,
                depositor: depositor_peer_id.to_string(),
                accepted_at_millis: now_millis,
            },
        );
        Ok(AcceptOutcome {
            receipt,
            duplicate: false,
        })
    }

    fn check_quota(&self, depositor_peer_id: &str, incoming_bytes: usize) -> Result<()> {
        if self.entries.len() + 1 > self.policy.max_envelopes {
            return Err(StoreForwardError::QuotaExceeded(
                "global envelope cap reached".into(),
            ));
        }
        if self.total_bytes() + incoming_bytes > self.policy.max_bytes {
            return Err(StoreForwardError::QuotaExceeded(
                "global custody byte cap reached".into(),
            ));
        }
        let (peer_count, peer_bytes) = self.peer_usage(depositor_peer_id);
        if peer_count + 1 > self.policy.max_per_peer_envelopes {
            return Err(StoreForwardError::QuotaExceeded(
                "per-peer envelope quota reached".into(),
            ));
        }
        if peer_bytes + incoming_bytes > self.policy.max_per_peer_bytes {
            return Err(StoreForwardError::QuotaExceeded(
                "per-peer custody byte quota reached".into(),
            ));
        }
        Ok(())
    }

    /// Ids of held envelopes claimable by a peer presenting `tags`,
    /// earliest-expiring first. Does not remove anything.
    #[must_use]
    pub fn claimable_ids(&self, tags: &[DeliveryTag], now_millis: u64) -> Vec<EnvelopeId> {
        let wanted: HashSet<DeliveryTag> = tags.iter().copied().collect();
        let mut matches: Vec<&CustodyEntry> = self
            .entries
            .values()
            .filter(|entry| {
                !entry.envelope.is_expired(now_millis)
                    && wanted.contains(&entry.envelope.delivery_tag)
            })
            .collect();
        matches.sort_by_key(|entry| entry.envelope.expires_at_millis);
        matches
            .iter()
            .map(|entry| entry.envelope.envelope_id)
            .collect()
    }

    /// Hand over up to `max` envelopes claimable by `tags` (the
    /// recipient is present), earliest-expiring first. Delivered
    /// envelopes are removed and tombstoned, so a later re-offer of
    /// the same envelope is suppressed as a duplicate.
    pub fn deliver(
        &mut self,
        tags: &[DeliveryTag],
        now_millis: u64,
        max: usize,
    ) -> Vec<SealedEnvelope> {
        self.expire(now_millis);
        let ids = self.claimable_ids(tags, now_millis);
        let mut delivered = Vec::new();
        for id in ids.into_iter().take(max) {
            if let Some(entry) = self.entries.remove(&id) {
                self.tombstone(id, now_millis);
                delivered.push(entry.envelope);
            }
        }
        delivered
    }

    /// Copies to offer another carrier, earliest-expiring first,
    /// each with one hop consumed. Envelopes on their last hop are
    /// never forwarded, only delivered. Originals stay in custody:
    /// call [`CustodyStore::release`] after the next carrier's
    /// receipt verifies for single-copy custody transfer, or keep
    /// them for epidemic redundancy until expiry.
    #[must_use]
    pub fn forward_copies(&self, now_millis: u64, max: usize) -> Vec<SealedEnvelope> {
        let mut entries: Vec<&CustodyEntry> = self
            .entries
            .values()
            .filter(|entry| {
                !entry.envelope.is_expired(now_millis) && entry.envelope.hops_remaining > 1
            })
            .collect();
        entries.sort_by_key(|entry| entry.envelope.expires_at_millis);
        entries
            .iter()
            .take(max)
            .filter_map(|entry| entry.envelope.forward_copy())
            .collect()
    }

    /// Drop our copy after custody transferred onward (or the sender
    /// cancelled), tombstoning the id so the envelope does not
    /// bounce back to us. Returns `true` when an envelope was held.
    pub fn release(&mut self, envelope_id: &EnvelopeId, now_millis: u64) -> bool {
        if self.entries.remove(envelope_id).is_some() {
            self.tombstone(*envelope_id, now_millis);
            true
        } else {
            false
        }
    }

    /// Sweep expired envelopes (tombstoning their ids) and prune
    /// tombstones past their retention. Returns the expired ids.
    pub fn expire(&mut self, now_millis: u64) -> Vec<EnvelopeId> {
        let expired: Vec<EnvelopeId> = self
            .entries
            .values()
            .filter(|entry| entry.envelope.is_expired(now_millis))
            .map(|entry| entry.envelope.envelope_id)
            .collect();
        for id in &expired {
            self.entries.remove(id);
            self.tombstone(*id, now_millis);
        }
        self.tombstones.retain(|_, until| *until > now_millis);
        self.tombstone_order
            .retain(|id| self.tombstones.contains_key(id));
        expired
    }

    fn tombstone(&mut self, envelope_id: EnvelopeId, now_millis: u64) {
        let until = now_millis.saturating_add(self.policy.tombstone_retention_millis);
        if self.tombstones.insert(envelope_id, until).is_none() {
            self.tombstone_order.push_back(envelope_id);
        }
        while self.tombstones.len() > self.policy.max_tombstones {
            match self.tombstone_order.pop_front() {
                Some(oldest) => {
                    self.tombstones.remove(&oldest);
                }
                None => break,
            }
        }
    }

    /// Snapshot custody (entries, depositors, tombstones) for
    /// persistence across restarts. Contains sealed envelopes only —
    /// no payload plaintext, no keys — but still belongs in the
    /// encrypted store, since depositors and tags are metadata.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.extend_from_slice(
            &u32::try_from(self.entries.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        let mut entries: Vec<&CustodyEntry> = self.entries.values().collect();
        entries.sort_by_key(|entry| entry.envelope.expires_at_millis);
        for entry in entries {
            write_field(&mut out, entry.depositor.as_bytes());
            out.extend_from_slice(&entry.accepted_at_millis.to_be_bytes());
            write_field(&mut out, &entry.envelope.to_bytes());
        }
        out.extend_from_slice(
            &u32::try_from(self.tombstones.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for id in &self.tombstone_order {
            if let Some(until) = self.tombstones.get(id) {
                out.extend_from_slice(id);
                out.extend_from_slice(&until.to_be_bytes());
            }
        }
        out
    }

    /// Restore a snapshot under `policy` at `now_millis`.
    ///
    /// Envelopes that expired while offline are dropped and
    /// tombstoned; if the policy has shrunk, earliest-expiring
    /// envelopes are kept first and the rest counted in the report
    /// rather than failing the whole restore.
    ///
    /// # Errors
    ///
    /// Returns [`StoreForwardError::Invalid`] on a malformed snapshot.
    pub fn from_bytes(
        bytes: &[u8],
        policy: CustodyPolicy,
        now_millis: u64,
    ) -> Result<(Self, RestoreReport)> {
        let mut reader = Reader::new(bytes);
        reader.expect_magic(SNAPSHOT_MAGIC)?;
        let entry_count = reader.u32()?;
        let mut restored_entries = Vec::new();
        for _ in 0..entry_count {
            let depositor_bytes = reader.field()?;
            let depositor = String::from_utf8(depositor_bytes)
                .map_err(|_| invalid("snapshot depositor is not UTF-8"))?;
            if depositor.is_empty() || depositor.len() > MAX_PEER_ID_LEN {
                return Err(invalid("snapshot depositor id out of range"));
            }
            let accepted_at_millis = reader.u64()?;
            let envelope = SealedEnvelope::from_bytes(&reader.field()?)?;
            restored_entries.push(CustodyEntry {
                envelope,
                depositor,
                accepted_at_millis,
            });
        }
        let tombstone_count = reader.u32()?;
        let mut tombstones = Vec::new();
        for _ in 0..tombstone_count {
            let id = reader.array::<16>()?;
            let until = reader.u64()?;
            tombstones.push((id, until));
        }
        reader.finish()?;

        let mut store = Self::new(policy);
        let mut report = RestoreReport::default();
        for (id, until) in tombstones {
            if until > now_millis && store.tombstones.insert(id, until).is_none() {
                store.tombstone_order.push_back(id);
            }
        }
        restored_entries.sort_by_key(|entry| entry.envelope.expires_at_millis);
        for entry in restored_entries {
            if entry.envelope.is_expired(now_millis) {
                store.tombstone(entry.envelope.envelope_id, now_millis);
                report.dropped_expired += 1;
            } else if store.knows(&entry.envelope.envelope_id)
                || store
                    .check_quota(&entry.depositor, entry.envelope.wire_len())
                    .is_err()
            {
                report.dropped_over_quota += 1;
            } else {
                store.entries.insert(entry.envelope.envelope_id, entry);
                report.restored += 1;
            }
        }
        Ok((store, report))
    }
}

fn write_field(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(field);
}

/// Strict big-endian reader: every read bounds-checked, trailing
/// bytes rejected by [`Reader::finish`].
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

    fn field(&mut self) -> Result<Vec<u8>> {
        let len = usize::try_from(self.u32()?).map_err(|_| invalid("field too large"))?;
        Ok(self.take(len)?.to_vec())
    }

    fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.offset..]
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

    fn sealed(payload: &[u8]) -> (Identity, Identity, SealedEnvelope) {
        let sender = Identity::generate();
        let recipient = Identity::generate();
        let envelope = seal(
            &sender,
            &recipient.to_public_identity(),
            payload,
            NOW,
            DEFAULT_TTL_MILLIS,
            4,
        )
        .unwrap();
        (sender, recipient, envelope)
    }

    #[test]
    fn seal_open_round_trip_authenticates_sender() {
        let (sender, recipient, envelope) = sealed(b"meet at the usual place");
        let opened = open(&recipient, &envelope, NOW + 1000).unwrap();
        assert_eq!(opened.payload, b"meet at the usual place");
        assert_eq!(opened.sender_fingerprint, sender.fingerprint());
        assert_eq!(opened.envelope_id, envelope.envelope_id);
    }

    #[test]
    fn carrier_visible_fields_leak_no_sender_or_payload() {
        let (sender, _recipient, envelope) = sealed(b"secret rendezvous coordinates");
        let wire = envelope.to_bytes();
        // Neither the payload nor the sender fingerprint appears on
        // the wire a carrier holds.
        assert!(!wire.windows(6).any(|window| window == b"secret"));
        assert!(
            !wire
                .windows(16)
                .any(|window| window == &sender.fingerprint().as_bytes()[..16])
        );
        // Expiry is hour-quantised.
        assert_eq!(envelope.expires_at_millis % EXPIRY_QUANTUM_MILLIS, 0);
    }

    #[test]
    fn payload_size_is_bucketed_not_exact() {
        let sender = Identity::generate();
        let recipient = Identity::generate().to_public_identity();
        let small = seal(&sender, &recipient, b"a", NOW, DEFAULT_TTL_MILLIS, 2).unwrap();
        let bigger = seal(
            &sender,
            &recipient,
            &vec![7u8; 500],
            NOW,
            DEFAULT_TTL_MILLIS,
            2,
        )
        .unwrap();
        assert_eq!(small.sealed_body.len(), bigger.sealed_body.len());
        assert_eq!(small.sealed_body.len(), 12 + 8_192 + 16);
    }

    #[test]
    fn open_rejects_wrong_recipient_expired_and_tampered() {
        let (_sender, recipient, envelope) = sealed(b"for bob only");
        let stranger = Identity::generate();
        assert!(matches!(
            open(&stranger, &envelope, NOW),
            Err(StoreForwardError::NotForRecipient)
        ));
        assert!(matches!(
            open(&recipient, &envelope, envelope.expires_at_millis),
            Err(StoreForwardError::Expired)
        ));
        // Carrier extending the TTL breaks the AEAD binding.
        let mut extended = envelope.clone();
        extended.expires_at_millis += EXPIRY_QUANTUM_MILLIS;
        assert!(open(&recipient, &extended, NOW).is_err());
        // Carrier flipping body bits breaks AEAD.
        let mut flipped = envelope.clone();
        let last = flipped.sealed_body.len() - 1;
        flipped.sealed_body[last] ^= 1;
        assert!(open(&recipient, &flipped, NOW).is_err());
        // Hop decrement is the one legitimate carrier mutation and
        // still opens.
        let forwarded = envelope.forward_copy().unwrap();
        assert_eq!(forwarded.hops_remaining, envelope.hops_remaining - 1);
        assert!(open(&recipient, &forwarded, NOW).is_ok());
    }

    #[test]
    fn seal_rejects_out_of_range_arguments() {
        let sender = Identity::generate();
        let recipient = Identity::generate().to_public_identity();
        assert!(seal(&sender, &recipient, b"x", NOW, 0, 1).is_err());
        assert!(seal(&sender, &recipient, b"x", NOW, MAX_TTL_MILLIS + 1, 1).is_err());
        assert!(seal(&sender, &recipient, b"x", NOW, DEFAULT_TTL_MILLIS, 0).is_err());
        assert!(
            seal(
                &sender,
                &recipient,
                b"x",
                NOW,
                DEFAULT_TTL_MILLIS,
                MAX_HOPS + 1
            )
            .is_err()
        );
        assert!(
            seal(
                &sender,
                &recipient,
                &vec![0u8; MAX_SEALED_PAYLOAD_BYTES + 1],
                NOW,
                DEFAULT_TTL_MILLIS,
                1
            )
            .is_err()
        );
    }

    #[test]
    fn delivery_tags_rotate_by_epoch_and_claim_window_covers_ttl() {
        let recipient = Identity::generate();
        let public = recipient.to_public_identity();
        let epoch = delivery_tag_epoch(NOW);
        assert_ne!(
            delivery_tag(&public, epoch),
            delivery_tag(&public, epoch + 1)
        );
        let tags = delivery_tags_for(&public, NOW, MAX_TTL_MILLIS);
        assert!(tags.iter().any(|(e, _)| *e == epoch));
        assert!(tags.iter().any(|(e, _)| *e == epoch + 1));
        assert!(tags.len() <= 10);
    }

    #[test]
    fn custody_accept_receipt_duplicate_and_delivery() {
        let (_sender, recipient, envelope) = sealed(b"carry this");
        let carrier = Identity::generate();
        let mut store = CustodyStore::new(CustodyPolicy::default());
        let outcome = store
            .accept(&carrier, "peer-a", envelope.clone(), NOW)
            .unwrap();
        assert!(!outcome.duplicate);
        outcome
            .receipt
            .verify(&carrier.to_public_identity())
            .unwrap();
        // Receipt survives serialisation; a forged carrier fails.
        let receipt = CustodyReceipt::from_bytes(&outcome.receipt.to_bytes()).unwrap();
        assert_eq!(receipt, outcome.receipt);
        assert!(
            receipt
                .verify(&Identity::generate().to_public_identity())
                .is_err()
        );
        // Re-offer is a duplicate: receipt issued, no double storage.
        let again = store
            .accept(&carrier, "peer-b", envelope.clone(), NOW)
            .unwrap();
        assert!(again.duplicate);
        assert_eq!(store.len(), 1);
        // Recipient claims by tag; delivery tombstones the id.
        let tags: Vec<DeliveryTag> =
            delivery_tags_for(&recipient.to_public_identity(), NOW, MAX_TTL_MILLIS)
                .into_iter()
                .map(|(_, tag)| tag)
                .collect();
        assert_eq!(store.claimable_ids(&tags, NOW), vec![envelope.envelope_id]);
        let delivered = store.deliver(&tags, NOW, 10);
        assert_eq!(delivered.len(), 1);
        assert!(store.is_empty());
        let reoffer = store.accept(&carrier, "peer-a", envelope, NOW).unwrap();
        assert!(reoffer.duplicate, "tombstone suppresses re-acceptance");
    }

    #[test]
    fn custody_quotas_and_policy_are_enforced() {
        let sender = Identity::generate();
        let recipient = Identity::generate().to_public_identity();
        let carrier = Identity::generate();
        let policy = CustodyPolicy {
            max_per_peer_envelopes: 2,
            ..CustodyPolicy::default()
        };
        let mut store = CustodyStore::new(policy);
        for _ in 0..2 {
            let envelope = seal(&sender, &recipient, b"x", NOW, DEFAULT_TTL_MILLIS, 2).unwrap();
            store.accept(&carrier, "peer-a", envelope, NOW).unwrap();
        }
        let third = seal(&sender, &recipient, b"x", NOW, DEFAULT_TTL_MILLIS, 2).unwrap();
        assert!(matches!(
            store.accept(&carrier, "peer-a", third.clone(), NOW),
            Err(StoreForwardError::QuotaExceeded(_))
        ));
        // A different depositor still has quota.
        store.accept(&carrier, "peer-b", third, NOW).unwrap();
        assert_eq!(store.peer_usage("peer-a").0, 2);
        // Expired and over-TTL envelopes are refused outright.
        let stale = seal(&sender, &recipient, b"x", NOW, 1000, 2).unwrap();
        assert!(matches!(
            store.accept(&carrier, "peer-c", stale.clone(), stale.expires_at_millis),
            Err(StoreForwardError::Expired)
        ));
        let mut strict = CustodyStore::new(CustodyPolicy {
            max_ttl_millis: 60_000,
            ..CustodyPolicy::default()
        });
        let long = seal(&sender, &recipient, b"x", NOW, DEFAULT_TTL_MILLIS, 2).unwrap();
        assert!(matches!(
            strict.accept(&carrier, "peer-a", long, NOW),
            Err(StoreForwardError::QuotaExceeded(_))
        ));
    }

    #[test]
    fn forwarding_respects_hop_limit_and_release_tombstones() {
        let sender = Identity::generate();
        let recipient = Identity::generate().to_public_identity();
        let carrier = Identity::generate();
        let mut store = CustodyStore::new(CustodyPolicy::default());
        let last_hop = seal(&sender, &recipient, b"x", NOW, DEFAULT_TTL_MILLIS, 1).unwrap();
        let multi = seal(&sender, &recipient, b"x", NOW, DEFAULT_TTL_MILLIS, 3).unwrap();
        store
            .accept(&carrier, "peer-a", last_hop.clone(), NOW)
            .unwrap();
        store
            .accept(&carrier, "peer-a", multi.clone(), NOW)
            .unwrap();
        let copies = store.forward_copies(NOW, 10);
        assert_eq!(copies.len(), 1, "last-hop envelope is never forwarded");
        assert_eq!(copies[0].envelope_id, multi.envelope_id);
        assert_eq!(copies[0].hops_remaining, 2);
        assert!(store.release(&multi.envelope_id, NOW));
        assert!(store.knows(&multi.envelope_id));
        assert!(!store.release(&multi.envelope_id, NOW));
    }

    #[test]
    fn expiry_sweep_frees_quota_and_tombstones() {
        let (_sender, _recipient, envelope) = sealed(b"short lived");
        let carrier = Identity::generate();
        let mut store = CustodyStore::new(CustodyPolicy::default());
        store
            .accept(&carrier, "peer-a", envelope.clone(), NOW)
            .unwrap();
        let expired = store.expire(envelope.expires_at_millis);
        assert_eq!(expired, vec![envelope.envelope_id]);
        assert!(store.is_empty());
        assert_eq!(store.total_bytes(), 0);
        assert!(store.knows(&envelope.envelope_id));
    }

    #[test]
    fn envelope_and_snapshot_round_trip_with_restore_report() {
        let sender = Identity::generate();
        let recipient = Identity::generate().to_public_identity();
        let carrier = Identity::generate();
        let mut store = CustodyStore::new(CustodyPolicy::default());
        let live = seal(&sender, &recipient, b"live", NOW, DEFAULT_TTL_MILLIS, 2).unwrap();
        let dying = seal(&sender, &recipient, b"dying", NOW, 1000, 2).unwrap();
        assert_eq!(SealedEnvelope::from_bytes(&live.to_bytes()).unwrap(), live);
        assert!(SealedEnvelope::from_bytes(b"junk").is_err());
        let mut trailing = live.to_bytes();
        trailing.push(0);
        assert!(SealedEnvelope::from_bytes(&trailing).is_err());
        store.accept(&carrier, "peer-a", live.clone(), NOW).unwrap();
        store
            .accept(&carrier, "peer-a", dying.clone(), NOW)
            .unwrap();
        let snapshot = store.to_bytes();
        // Restore after `dying` expired but before `live` does.
        let (restored, report) =
            CustodyStore::from_bytes(&snapshot, CustodyPolicy::default(), dying.expires_at_millis)
                .unwrap();
        assert_eq!(report.restored, 1);
        assert_eq!(report.dropped_expired, 1);
        assert_eq!(report.dropped_over_quota, 0);
        assert!(restored.knows(&live.envelope_id));
        assert!(restored.knows(&dying.envelope_id), "expired id tombstoned");
        assert_eq!(restored.peer_usage("peer-a").0, 1);
        assert!(CustodyStore::from_bytes(b"junk", CustodyPolicy::default(), NOW).is_err());
    }
}
