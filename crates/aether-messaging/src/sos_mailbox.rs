//! Encrypted SOS mailbox on the public mainline DHT (BEP 44).
//!
//! The mesh needs a live path. An SOS is exactly the payload
//! that must survive having none: the sender may lose signal,
//! battery or consciousness seconds after sending, and a
//! trusted-circle member may be offline at that moment and
//! online ten minutes later. So, in addition to the live
//! mesh, the alert (and later its cancel, and acks travelling
//! back) is deposited in a per-recipient DHT mailbox:
//!
//! - The slot is a BEP 44 mutable record signed by the
//!   *publisher's endpoint key* (the endpoint id contacts
//!   already know) under a salt derived from publisher +
//!   recipient ids. The recipient polls the slots of their
//!   trusted circle; nobody else can write the slot, and the
//!   salt is not derivable without knowing both ids.
//! - A BEP 44 value is at most 1000 bytes and a hybrid-signed
//!   alert is several KiB, so the payload is sealed, split
//!   into chunks, and each chunk is its own record under a
//!   payload-bound salt. A small encrypted manifest in the
//!   slot record names the chunk count, total length, hash
//!   and expiry. Publishing the manifest last is the commit
//!   point: a half-published mailbox reads as the previous
//!   payload or nothing, never a torn alert.
//! - Sealing is X25519 static DH between the two identity
//!   keys + ChaCha20-Poly1305 (see
//!   `Identity::static_dh`): a hybrid KEM ciphertext alone
//!   exceeds a BEP 44 record. That half is not post-quantum
//!   and has no forward secrecy — stated plainly. The alert
//!   inside is still hybrid-signed, so authenticity and the
//!   emergency contents are PQ-protected; what a future
//!   quantum attacker with a recorded mailbox could read is
//!   a years-expired SOS note/location. DHT nodes storing
//!   the records see ciphertext sizes and timing only.
//! - One slot per (publisher, recipient, purpose): a cancel
//!   overwrites the alert slot, so a recipient who comes
//!   online after the cancel never sees a stale alarm. An
//!   ack uses its own slot back to the origin.
//! - Honest limits: BEP 44 records live on volunteer DHT
//!   nodes and expire as they churn (hours, not days) — the
//!   publisher republishes while the alert is live and the
//!   recipient polls while online, but a mailbox deposit is
//!   best-effort, never a delivery guarantee. `stored_at`
//!   counts are reported, never rounded up to "delivered".
//!   Nothing here runs when DHT discovery is off.

use std::time::Duration;

use aether_crypto::Identity;
use aether_crypto::aead::{decrypt, derive_key, encrypt};
use aether_crypto::kem::HybridKemPublicKey;
use aether_p2p::{RecordLookup, RendezvousDht};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::sos::{SosAck, SosAlert, SosCancel};
use crate::{MessagingError, Result};

/// Mailbox wire version.
pub const SOS_MAILBOX_VERSION: u8 = 1;
/// Sealed-blob bytes per BEP 44 chunk record. Under the
/// 1000-byte BEP 44 value limit with room to spare.
pub const SOS_MAILBOX_CHUNK_BYTES: usize = 900;
/// Most chunks accepted from a manifest. A signed alert with
/// the longest note seals to well under this; the bound stops
/// a malicious manifest making the recipient fetch forever.
/// Frame sanity, not a feature cap.
pub const SOS_MAILBOX_MAX_CHUNKS: usize = 64;

const MANIFEST_DOMAIN: &[u8] = b"aether sos mailbox manifest v1";
const PAYLOAD_DOMAIN: &[u8] = b"aether sos mailbox payload v1";

/// Which mailbox slot a payload belongs in. Alert and cancel
/// share a slot (cancel overwrites alert); acks travel in
/// their own slot back to the origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SosMailboxSlot {
    /// Alert or its cancel, publisher → circle member.
    Alert,
    /// Ack, acknowledger → alert origin.
    Ack,
}

impl SosMailboxSlot {
    fn code(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Ack => "ack",
        }
    }
}

/// What a mailbox deposit carries. The inner alert/cancel/ack
/// keeps its own hybrid signature — the mailbox adds
/// confidentiality and persistence, never trust.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "payload")]
pub enum SosMailboxPayload {
    /// A signed SOS alert.
    Alert(SosAlert),
    /// A signed SOS cancel.
    Cancel(SosCancel),
    /// A signed SOS ack.
    Ack(SosAck),
}

impl SosMailboxPayload {
    /// The slot this payload belongs in.
    #[must_use]
    pub fn slot(&self) -> SosMailboxSlot {
        match self {
            Self::Alert(_) | Self::Cancel(_) => SosMailboxSlot::Alert,
            Self::Ack(_) => SosMailboxSlot::Ack,
        }
    }

    /// Alert id the payload names (manifest + chunk salts).
    #[must_use]
    pub fn alert_id(&self) -> Uuid {
        match self {
            Self::Alert(alert) => alert.alert_id,
            Self::Cancel(cancel) => cancel.alert_id,
            Self::Ack(ack) => ack.alert_id,
        }
    }

    /// Unix millis after which the deposit is dead.
    #[must_use]
    pub fn expires_millis(&self, now_millis: u64) -> u64 {
        match self {
            Self::Alert(alert) => alert.expires_millis,
            // Cancel/ack deposits only need to outlive the
            // alert window they refer to; two hours matches
            // the default alert lifetime.
            Self::Cancel(_) | Self::Ack(_) => {
                now_millis.saturating_add(crate::sos::SOS_DEFAULT_TTL_MILLIS)
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Manifest {
    v: u8,
    alert_id: Uuid,
    chunks: usize,
    total_len: usize,
    /// BLAKE3 hex of the sealed blob.
    blob_hash_hex: String,
    expires_millis: u64,
}

/// Outcome of a mailbox fetch, distinguishing "no deposit"
/// from "never got an answer" (see `RecordLookup`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SosMailboxLookup {
    /// A complete, hash-checked, decrypted payload. The
    /// inner signature still needs the caller's verify.
    Found(Box<SosMailboxPayload>),
    /// The DHT answered: no (live) deposit in this slot.
    NotFound,
    /// A deposit exists but is unusable (expired, torn,
    /// undecryptable, hash mismatch). Never shown as an SOS.
    Invalid(String),
    /// No lookup completed in time; existence is unknown.
    TimedOut,
}

/// Receipt for a mailbox deposit: honest stored counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SosMailboxReceipt {
    /// DHT nodes that acknowledged the manifest (the commit
    /// point). Zero means the deposit reached nobody.
    pub manifest_stored_at: u32,
    /// Lowest stored count across chunk records.
    pub chunk_min_stored_at: u32,
    /// Chunk records published.
    pub chunks: usize,
}

fn salt_for(parts: &[&[u8]]) -> [u8; 20] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aether sos mailbox salt v1");
    for part in parts {
        hasher.update(&(part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    let hash = hasher.finalize();
    let mut salt = [0u8; 20];
    salt.copy_from_slice(&hash.as_bytes()[..20]);
    salt
}

/// Salt of the slot (manifest) record for
/// publisher → recipient.
#[must_use]
pub fn slot_salt(
    publisher_peer_id: &str,
    recipient_peer_id: &str,
    slot: SosMailboxSlot,
) -> [u8; 20] {
    salt_for(&[
        publisher_peer_id.as_bytes(),
        recipient_peer_id.as_bytes(),
        slot.code().as_bytes(),
    ])
}

/// Salt of one chunk record.
#[must_use]
pub fn chunk_salt(
    publisher_peer_id: &str,
    recipient_peer_id: &str,
    alert_id: Uuid,
    index: usize,
) -> [u8; 20] {
    salt_for(&[
        publisher_peer_id.as_bytes(),
        recipient_peer_id.as_bytes(),
        alert_id.as_bytes(),
        &index.to_be_bytes(),
    ])
}

fn mailbox_key(
    identity: &Identity,
    peer_kem_public: &HybridKemPublicKey,
    publisher_peer_id: &str,
    recipient_peer_id: &str,
    domain: &[u8],
) -> Result<[u8; 32]> {
    let shared = identity
        .static_dh(peer_kem_public)
        .map_err(|e| MessagingError::Invalid(format!("sos mailbox dh failed: {e}")))?;
    let mut salt = Vec::new();
    salt.extend_from_slice(publisher_peer_id.as_bytes());
    salt.push(0);
    salt.extend_from_slice(recipient_peer_id.as_bytes());
    Ok(derive_key(&shared, &salt, domain))
}

fn seal(
    identity: &Identity,
    peer_kem_public: &HybridKemPublicKey,
    publisher_peer_id: &str,
    recipient_peer_id: &str,
    domain: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let key = mailbox_key(
        identity,
        peer_kem_public,
        publisher_peer_id,
        recipient_peer_id,
        domain,
    )?;
    encrypt(&key, plaintext, domain)
        .map_err(|e| MessagingError::Invalid(format!("sos mailbox seal failed: {e}")))
}

fn open(
    identity: &Identity,
    peer_kem_public: &HybridKemPublicKey,
    publisher_peer_id: &str,
    recipient_peer_id: &str,
    domain: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>> {
    let key = mailbox_key(
        identity,
        peer_kem_public,
        publisher_peer_id,
        recipient_peer_id,
        domain,
    )?;
    decrypt(&key, sealed, domain)
        .map_err(|_| MessagingError::Invalid("sos mailbox open failed".into()))
}

/// A deposit ready to publish: chunk records first, manifest
/// (slot) record last as the commit point. Pure, so the
/// sealing/chunking is testable without a DHT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SosMailboxDeposit {
    /// Sealed blob split into chunk record values.
    pub chunks: Vec<Vec<u8>>,
    /// Sealed manifest, the slot record value.
    pub manifest: Vec<u8>,
    /// Alert id (chunk salts derive from it).
    pub alert_id: Uuid,
}

/// Seal + chunk a payload for `recipient_peer_id`.
/// `recipient_kem_public` is the recipient's identity KEM
/// public key (from their public identity / session keys).
///
/// # Errors
///
/// Returns an error when sealing fails or the payload seals
/// to more than [`SOS_MAILBOX_MAX_CHUNKS`] chunks.
pub fn build_deposit(
    identity: &Identity,
    publisher_peer_id: &str,
    recipient_peer_id: &str,
    recipient_kem_public: &HybridKemPublicKey,
    payload: &SosMailboxPayload,
    now_millis: u64,
) -> Result<SosMailboxDeposit> {
    let plaintext =
        serde_json::to_vec(payload).map_err(|e| MessagingError::Invalid(e.to_string()))?;
    let blob = seal(
        identity,
        recipient_kem_public,
        publisher_peer_id,
        recipient_peer_id,
        PAYLOAD_DOMAIN,
        &plaintext,
    )?;
    let chunks: Vec<Vec<u8>> = blob
        .chunks(SOS_MAILBOX_CHUNK_BYTES)
        .map(<[u8]>::to_vec)
        .collect();
    if chunks.is_empty() || chunks.len() > SOS_MAILBOX_MAX_CHUNKS {
        return Err(MessagingError::Invalid(format!(
            "sos mailbox payload seals to {} chunks, max {SOS_MAILBOX_MAX_CHUNKS}",
            chunks.len()
        )));
    }
    let manifest = Manifest {
        v: SOS_MAILBOX_VERSION,
        alert_id: payload.alert_id(),
        chunks: chunks.len(),
        total_len: blob.len(),
        blob_hash_hex: blake3::hash(&blob).to_hex().to_string(),
        expires_millis: payload.expires_millis(now_millis),
    };
    let manifest_plaintext =
        serde_json::to_vec(&manifest).map_err(|e| MessagingError::Invalid(e.to_string()))?;
    let manifest = seal(
        identity,
        recipient_kem_public,
        publisher_peer_id,
        recipient_peer_id,
        MANIFEST_DOMAIN,
        &manifest_plaintext,
    )?;
    Ok(SosMailboxDeposit {
        chunks,
        manifest,
        alert_id: payload.alert_id(),
    })
}

/// Reassemble + open a deposit from its manifest and chunk
/// values (in index order). Pure counterpart of
/// [`build_deposit`] for the fetch path and tests.
///
/// # Errors
///
/// Returns an error for an expired/malformed manifest, a
/// torn or hash-mismatched blob, or a decrypt failure.
pub fn open_deposit(
    identity: &Identity,
    publisher_peer_id: &str,
    recipient_peer_id: &str,
    publisher_kem_public: &HybridKemPublicKey,
    manifest_sealed: &[u8],
    chunk_values: &[Vec<u8>],
    now_millis: u64,
) -> Result<SosMailboxPayload> {
    let manifest = parse_manifest(
        identity,
        publisher_peer_id,
        recipient_peer_id,
        publisher_kem_public,
        manifest_sealed,
        now_millis,
    )?;
    assemble_payload(
        identity,
        publisher_peer_id,
        recipient_peer_id,
        publisher_kem_public,
        &manifest,
        chunk_values,
    )
}

fn parse_manifest(
    identity: &Identity,
    publisher_peer_id: &str,
    recipient_peer_id: &str,
    publisher_kem_public: &HybridKemPublicKey,
    manifest_sealed: &[u8],
    now_millis: u64,
) -> Result<Manifest> {
    let plaintext = open(
        identity,
        publisher_kem_public,
        publisher_peer_id,
        recipient_peer_id,
        MANIFEST_DOMAIN,
        manifest_sealed,
    )?;
    let manifest: Manifest = serde_json::from_slice(&plaintext)
        .map_err(|e| MessagingError::Invalid(format!("sos mailbox manifest malformed: {e}")))?;
    if manifest.v != SOS_MAILBOX_VERSION {
        return Err(MessagingError::Invalid(
            "sos mailbox manifest version unsupported".into(),
        ));
    }
    if manifest.chunks == 0 || manifest.chunks > SOS_MAILBOX_MAX_CHUNKS {
        return Err(MessagingError::Invalid(
            "sos mailbox manifest chunk count implausible".into(),
        ));
    }
    if now_millis >= manifest.expires_millis {
        return Err(MessagingError::Invalid(
            "sos mailbox deposit expired".into(),
        ));
    }
    Ok(manifest)
}

fn assemble_payload(
    identity: &Identity,
    publisher_peer_id: &str,
    recipient_peer_id: &str,
    publisher_kem_public: &HybridKemPublicKey,
    manifest: &Manifest,
    chunk_values: &[Vec<u8>],
) -> Result<SosMailboxPayload> {
    if chunk_values.len() != manifest.chunks {
        return Err(MessagingError::Invalid(
            "sos mailbox deposit is torn (missing chunks)".into(),
        ));
    }
    let mut blob = Vec::with_capacity(manifest.total_len);
    for chunk in chunk_values {
        blob.extend_from_slice(chunk);
    }
    if blob.len() != manifest.total_len
        || blake3::hash(&blob).to_hex().to_string() != manifest.blob_hash_hex
    {
        return Err(MessagingError::Invalid(
            "sos mailbox deposit hash mismatch".into(),
        ));
    }
    let plaintext = open(
        identity,
        publisher_kem_public,
        publisher_peer_id,
        recipient_peer_id,
        PAYLOAD_DOMAIN,
        &blob,
    )?;
    let payload: SosMailboxPayload = serde_json::from_slice(&plaintext)
        .map_err(|e| MessagingError::Invalid(format!("sos mailbox payload malformed: {e}")))?;
    if payload.alert_id() != manifest.alert_id {
        return Err(MessagingError::Invalid(
            "sos mailbox payload does not match manifest".into(),
        ));
    }
    Ok(payload)
}

/// Publish a deposit to the DHT: chunks first, manifest last
/// (commit point). `endpoint_secret` is the publisher's
/// 32-byte endpoint secret seed; its public half is the
/// publisher peer id recipients poll. BEP 44 seq is
/// `now_millis`, monotonic across republishes while the
/// clock behaves.
///
/// # Errors
///
/// Returns an error when sealing or a publish query fails.
/// A receipt with `manifest_stored_at == 0` stored nowhere —
/// retry, never report as deposited.
#[allow(clippy::too_many_arguments)]
pub async fn publish_sos_mailbox(
    dht: &RendezvousDht,
    endpoint_secret: &[u8; 32],
    identity: &Identity,
    publisher_peer_id: &str,
    recipient_peer_id: &str,
    recipient_kem_public: &HybridKemPublicKey,
    payload: &SosMailboxPayload,
    now_millis: u64,
) -> Result<SosMailboxReceipt> {
    let deposit = build_deposit(
        identity,
        publisher_peer_id,
        recipient_peer_id,
        recipient_kem_public,
        payload,
        now_millis,
    )?;
    let seq = i64::try_from(now_millis).unwrap_or(i64::MAX);
    let mut chunk_min_stored_at = u32::MAX;
    for (index, chunk) in deposit.chunks.iter().enumerate() {
        let salt = chunk_salt(
            publisher_peer_id,
            recipient_peer_id,
            deposit.alert_id,
            index,
        );
        let receipt = dht
            .publish_record(endpoint_secret, Some(&salt), chunk, seq)
            .await
            .map_err(|e| MessagingError::Invalid(format!("sos mailbox publish failed: {e}")))?;
        chunk_min_stored_at = chunk_min_stored_at.min(receipt.stored_at);
    }
    let salt = slot_salt(publisher_peer_id, recipient_peer_id, payload.slot());
    let manifest_receipt = dht
        .publish_record(endpoint_secret, Some(&salt), &deposit.manifest, seq)
        .await
        .map_err(|e| MessagingError::Invalid(format!("sos mailbox publish failed: {e}")))?;
    Ok(SosMailboxReceipt {
        manifest_stored_at: manifest_receipt.stored_at,
        chunk_min_stored_at: if deposit.chunks.is_empty() {
            0
        } else {
            chunk_min_stored_at
        },
        chunks: deposit.chunks.len(),
    })
}

/// Fetch the deposit in `publisher_peer_id`'s slot for me.
/// `publisher_endpoint_public` is the publisher's endpoint
/// public key bytes; `publisher_kem_public` their identity
/// KEM public key (needed to open the seal — without a known
/// identity for the publisher the deposit is unopenable and
/// the caller should not poll).
#[allow(clippy::too_many_arguments)]
pub async fn fetch_sos_mailbox(
    dht: &RendezvousDht,
    identity: &Identity,
    publisher_peer_id: &str,
    publisher_endpoint_public: &[u8; 32],
    publisher_kem_public: &HybridKemPublicKey,
    recipient_peer_id: &str,
    slot: SosMailboxSlot,
    now_millis: u64,
    timeout: Duration,
) -> SosMailboxLookup {
    let salt = slot_salt(publisher_peer_id, recipient_peer_id, slot);
    let manifest_sealed = match dht
        .lookup_record(publisher_endpoint_public, Some(&salt), timeout)
        .await
    {
        RecordLookup::Found(record) => record.value,
        RecordLookup::NotFound => return SosMailboxLookup::NotFound,
        RecordLookup::TimedOut => return SosMailboxLookup::TimedOut,
    };
    let manifest = match parse_manifest(
        identity,
        publisher_peer_id,
        recipient_peer_id,
        publisher_kem_public,
        &manifest_sealed,
        now_millis,
    ) {
        Ok(manifest) => manifest,
        Err(e) => return SosMailboxLookup::Invalid(e.to_string()),
    };
    let lookups = futures::future::join_all((0..manifest.chunks).map(|index| {
        let salt = chunk_salt(
            publisher_peer_id,
            recipient_peer_id,
            manifest.alert_id,
            index,
        );
        async move {
            dht.lookup_record(publisher_endpoint_public, Some(&salt), timeout)
                .await
        }
    }))
    .await;
    let mut chunk_values = Vec::with_capacity(manifest.chunks);
    for lookup in lookups {
        match lookup {
            RecordLookup::Found(record) => chunk_values.push(record.value),
            RecordLookup::NotFound => {
                return SosMailboxLookup::Invalid(
                    "sos mailbox deposit is torn (chunk expired from DHT)".into(),
                );
            }
            RecordLookup::TimedOut => return SosMailboxLookup::TimedOut,
        }
    }
    match assemble_payload(
        identity,
        publisher_peer_id,
        recipient_peer_id,
        publisher_kem_public,
        &manifest,
        &chunk_values,
    ) {
        Ok(payload) => SosMailboxLookup::Found(Box::new(payload)),
        Err(e) => SosMailboxLookup::Invalid(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sos::{SOS_ACK_DEFAULT_HOPS, SOS_DEFAULT_HOPS, SosKind};

    fn alert(identity: &Identity, now: u64) -> SosAlert {
        SosAlert::new_signed(
            identity,
            "peer-origin".into(),
            "Imran".into(),
            SosKind::Medical,
            "need help ".repeat(50),
            None,
            now,
            crate::sos::SOS_DEFAULT_TTL_MILLIS,
            SOS_DEFAULT_HOPS,
        )
    }

    #[test]
    fn deposit_round_trip_chunks_and_tamper() {
        let origin = Identity::generate();
        let recipient = Identity::generate();
        let now = 1_800_000_000_000;
        let payload = SosMailboxPayload::Alert(alert(&origin, now));
        let deposit = build_deposit(
            &origin,
            "peer-origin",
            "peer-recipient",
            &recipient.kem_public(),
            &payload,
            now,
        )
        .unwrap();
        // Hybrid signature + key hex makes the sealed alert
        // several KiB: it really chunks, every chunk fits a
        // BEP 44 record, and the manifest does too.
        assert!(deposit.chunks.len() > 1);
        assert!(
            deposit
                .chunks
                .iter()
                .all(|c| c.len() <= SOS_MAILBOX_CHUNK_BYTES)
        );
        assert!(deposit.manifest.len() <= 1000);

        let opened = open_deposit(
            &recipient,
            "peer-origin",
            "peer-recipient",
            &origin.kem_public(),
            &deposit.manifest,
            &deposit.chunks,
            now + 60_000,
        )
        .unwrap();
        assert_eq!(opened, payload);
        // Inner signature still verifies after the mailbox.
        let SosMailboxPayload::Alert(opened_alert) = &opened else {
            panic!("alert payload");
        };
        opened_alert.verify(Some(&origin.signing_public())).unwrap();

        // Wrong recipient cannot open it.
        let stranger = Identity::generate();
        assert!(
            open_deposit(
                &stranger,
                "peer-origin",
                "peer-recipient",
                &origin.kem_public(),
                &deposit.manifest,
                &deposit.chunks,
                now + 60_000,
            )
            .is_err()
        );
        // Torn deposit (missing chunk) and tampered chunk fail.
        assert!(
            open_deposit(
                &recipient,
                "peer-origin",
                "peer-recipient",
                &origin.kem_public(),
                &deposit.manifest,
                &deposit.chunks[..deposit.chunks.len() - 1],
                now + 60_000,
            )
            .is_err()
        );
        let mut tampered = deposit.chunks.clone();
        tampered[0][0] ^= 1;
        assert!(
            open_deposit(
                &recipient,
                "peer-origin",
                "peer-recipient",
                &origin.kem_public(),
                &deposit.manifest,
                &tampered,
                now + 60_000,
            )
            .is_err()
        );
        // Expired deposit is dead even if DHT nodes kept it.
        assert!(
            open_deposit(
                &recipient,
                "peer-origin",
                "peer-recipient",
                &origin.kem_public(),
                &deposit.manifest,
                &deposit.chunks,
                now + crate::sos::SOS_DEFAULT_TTL_MILLIS,
            )
            .is_err()
        );
    }

    #[test]
    fn ack_and_cancel_slots_and_salts() {
        let acker = Identity::generate();
        let origin = Identity::generate();
        let now = 1_800_000_000_000;
        let signed = alert(&origin, now);
        let ack = SosAck::new_signed(
            &acker,
            signed.alert_id,
            "peer-acker".into(),
            "Aku".into(),
            "peer-origin".into(),
            SOS_ACK_DEFAULT_HOPS,
            now + 1_000,
        );
        let payload = SosMailboxPayload::Ack(ack);
        assert_eq!(payload.slot(), SosMailboxSlot::Ack);
        let deposit = build_deposit(
            &acker,
            "peer-acker",
            "peer-origin",
            &origin.kem_public(),
            &payload,
            now + 1_000,
        )
        .unwrap();
        let opened = open_deposit(
            &origin,
            "peer-acker",
            "peer-origin",
            &acker.kem_public(),
            &deposit.manifest,
            &deposit.chunks,
            now + 2_000,
        )
        .unwrap();
        assert_eq!(opened, payload);

        // Cancel shares the alert slot (overwrites it); ack
        // slot and chunk salts are all distinct.
        let cancel = SosCancel::new_signed(&origin, &signed, now + 3_000, SOS_DEFAULT_HOPS);
        assert_eq!(
            SosMailboxPayload::Cancel(cancel).slot(),
            SosMailboxSlot::Alert
        );
        assert_ne!(
            slot_salt("a", "b", SosMailboxSlot::Alert),
            slot_salt("a", "b", SosMailboxSlot::Ack)
        );
        assert_ne!(
            slot_salt("a", "b", SosMailboxSlot::Alert),
            slot_salt("b", "a", SosMailboxSlot::Alert)
        );
        assert_ne!(
            chunk_salt("a", "b", signed.alert_id, 0),
            chunk_salt("a", "b", signed.alert_id, 1)
        );
    }
}
