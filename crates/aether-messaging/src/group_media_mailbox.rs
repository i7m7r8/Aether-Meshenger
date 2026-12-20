//! Group-media DHT mailbox core: encrypted BEP 44 chunk
//! deposits for group/channel media whose member could not be
//! reached live.
//!
//! Owner task (2026-12-19, latest): group media goes live to
//! every reachable member, and a member who is unreachable gets
//! the real media bytes from the public mainline DHT when they
//! next come online — no server, no peer custody. This module
//! is the transport-agnostic core; `aether-app` wires it to the
//! `RendezvousDht` BEP 44 client and the media store.
//!
//! Design:
//! - One deposit per (sender, member) pair, sealed under keys
//!   derived from that pair's 1:1 session handshake secret, so
//!   only the two endpoints can read or even locate the records
//!   (record target = hash of a derived public key + derived
//!   salt; a DHT observer sees opaque ciphertext records).
//! - The file is split into [`CHUNK_PLAIN_BYTES`] plaintext
//!   chunks; each chunk is one AEAD-sealed BEP 44 record
//!   (value ≤ 1000 bytes, the BEP 44 limit). Chunk count is
//!   uncapped — cost scales linearly with file size, which is
//!   the honest DHT trade-off (a 10 MiB video is ~11k records;
//!   live delivery is always tried first).
//! - A manifest record (sealed header JSON) is published
//!   **last**, as the commit point: a receiver that sees a
//!   manifest can fetch every chunk it names. Manifests live in
//!   [`SLOT_COUNT`] rotating slots per pair so a receiver can
//!   discover deposits without knowing message ids in advance.
//! - The receiver acks by publishing an ack record for the
//!   slot; the sender's keeper then tombstones the manifest
//!   and stops re-seeding. Until ack or expiry the keeper
//!   re-publishes (re-seeds) ageing deposits, because DHT
//!   storage is best-effort and expires with node churn.
//! - Nothing here claims guaranteed delivery: if every storing
//!   node drops the records before the member returns and the
//!   sender never re-seeds, the deposit is gone and the sender
//!   marks it expired honestly.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::media_mailbox::{
    MEDIA_MAILBOX_KINDS, valid_blake3_hex, valid_media_file_name, valid_uuid_id,
};

/// BEP 44 mutable-item value limit, bytes.
const MAX_RECORD_VALUE_BYTES: usize = 1000;
/// AEAD overhead per sealed record (12 nonce + 16 tag).
const AEAD_OVERHEAD_BYTES: usize = 28;
/// Clock-skew allowance for a manifest's sent time and
/// deposit lifetime (same bound as the generic mailbox).
const MAX_SKEW_MILLIS: u64 = 5 * 60 * 1000;

/// Plaintext bytes per DHT chunk record. AEAD overhead is
/// 28 bytes (12 nonce + 16 tag), so the sealed value stays
/// under the 1000-byte BEP 44 limit with framing headroom.
pub const CHUNK_PLAIN_BYTES: usize = 900;

/// Manifest slots per (sender, member) pair. This bounds
/// *concurrent* deposits per pair, never group size or file
/// size: further deposits queue locally until a slot frees
/// (ack/expiry), exactly like a mailbox with finite slots.
pub const SLOT_COUNT: u32 = 16;

// `free_slot` tracks used slots in a `u64` bitmask.
const _: () = assert!(SLOT_COUNT <= 64);

/// Default deposit lifetime: 7 days of keeper re-seeding.
/// After this the sender stops and marks the copy expired.
pub const DEFAULT_TTL_MILLIS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Re-seed when a deposit's last publish is older than this
/// (DHT records typically survive hours, not days, without
/// republication).
pub const RESEED_AFTER_MILLIS: u64 = 60 * 60 * 1000;

/// Sealed manifest header for one group-media deposit. The
/// receiver rebuilds the exact live-transfer header from this,
/// so a DHT-fetched file finalizes through the same
/// hash-verify/download path as a live one.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupMediaManifest {
    /// Always `"aether-group-media-manifest-v1"`.
    pub kind: String,
    /// Message/transfer id (same id as the sender's row).
    pub transfer_id: Uuid,
    /// Group/channel conversation id.
    pub group_id: String,
    /// Sender peer id (must match the pair the keys came from).
    pub sender_id: String,
    /// Generic outgoing file name (never the picked name).
    pub file_name: String,
    /// Media kind (`image`, `video`, `voice`, `file`, …).
    pub media_kind: String,
    /// Total media bytes.
    pub size_bytes: u64,
    /// BLAKE3 of the media bytes, hex.
    pub blake3_hex: String,
    /// Number of DHT chunk records.
    pub chunk_count: u64,
    /// View-once flag, carried like the live header.
    #[serde(default)]
    pub view_once: bool,
    /// Disappearing-message expiry, when set.
    #[serde(default)]
    pub expires_at_millis: Option<u64>,
    /// Caption text, if any. The manifest is one BEP 44
    /// record, so a long caption may not fit; the publisher
    /// then deposits without it rather than not at all
    /// (the live header still carries it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    /// Reply target message id, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// Sender sent time, Unix millis.
    pub sent_millis: u64,
    /// Deposit expiry (keeper stops re-seeding after this).
    pub deposit_expires_millis: u64,
    /// Album position, when this item was sent as part of
    /// a multi-pick album (see `media_album`). Older
    /// builds ignore the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album: Option<crate::media_album::AlbumRef>,
}

impl fmt::Debug for GroupMediaManifest {
    /// Redacted: file name and caption are user content
    /// and must never reach a log line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupMediaManifest")
            .field("kind", &self.kind)
            .field("transfer_id", &self.transfer_id)
            .field("group_id", &self.group_id)
            .field("sender_id", &self.sender_id)
            .field(
                "file_name",
                &format_args!("[{} bytes redacted]", self.file_name.len()),
            )
            .field("media_kind", &self.media_kind)
            .field("size_bytes", &self.size_bytes)
            .field(
                "blake3_hex",
                &format_args!("[{} bytes redacted]", self.blake3_hex.len()),
            )
            .field("chunk_count", &self.chunk_count)
            .field("view_once", &self.view_once)
            .field("expires_at_millis", &self.expires_at_millis)
            .field(
                "caption",
                &self
                    .caption
                    .as_ref()
                    .map(|caption| format!("[{} bytes redacted]", caption.len())),
            )
            .field("reply_to", &self.reply_to)
            .field("sent_millis", &self.sent_millis)
            .field("deposit_expires_millis", &self.deposit_expires_millis)
            .field("album", &self.album)
            .finish()
    }
}

impl GroupMediaManifest {
    /// Chunk count for `size_bytes` (empty file = one chunk,
    /// matching the live transfer shape).
    #[must_use]
    pub fn chunk_count_for(size_bytes: u64) -> u64 {
        size_bytes.div_ceil(CHUNK_PLAIN_BYTES as u64).max(1)
    }

    /// Time-independent shape: kind tag, non-nil ids,
    /// media-kind allowlist, safe single-component file
    /// name, canonical hash, chunk-count/size agreement,
    /// parseable reply target, caption that can fit one
    /// record, sane expiry ordering. Enforced on seal and
    /// on open, so neither side can publish or accept a
    /// manifest the other must refuse. File size itself
    /// is uncapped.
    #[must_use]
    pub fn is_structurally_valid(&self) -> bool {
        self.kind == "aether-group-media-manifest-v1"
            && !self.transfer_id.is_nil()
            && valid_uuid_id(&self.group_id)
            && !self.sender_id.is_empty()
            && self.sender_id.len() <= 256
            && !self.sender_id.chars().any(char::is_control)
            && valid_media_file_name(&self.file_name)
            && MEDIA_MAILBOX_KINDS.contains(&self.media_kind.as_str())
            && self.chunk_count == Self::chunk_count_for(self.size_bytes)
            && valid_blake3_hex(&self.blake3_hex)
            && self
                .caption
                .as_ref()
                .is_none_or(|caption| caption.len() <= MAX_RECORD_VALUE_BYTES)
            && self.reply_to.as_deref().is_none_or(valid_uuid_id)
            && self.expires_at_millis.is_none_or(|expiry| expiry > 0)
            && self.deposit_expires_millis > self.sent_millis
            && self
                .album
                .as_ref()
                .is_none_or(super::media_album::AlbumRef::is_valid)
    }

    /// Validate before fetching anything: structural shape
    /// plus liveness at `now_millis`. A deposit whose
    /// disappearing expiry has passed is dead even while
    /// its DHT lifetime remains (a stale manifest must
    /// never resurrect expired media), a future-dated
    /// manifest beyond clock skew is refused, and the
    /// deposit lifetime is bounded by
    /// [`DEFAULT_TTL_MILLIS`] plus skew so a pair member
    /// cannot pin a slot (and the receiver's polling) to
    /// a manifest expiring years out. Chunk fetching is
    /// bounded by records actually present, and the final
    /// BLAKE3 check binds the bytes.
    #[must_use]
    pub fn is_well_formed(&self, now_millis: u64) -> bool {
        self.is_structurally_valid()
            && self.deposit_expires_millis > now_millis
            && self.deposit_expires_millis
                <= now_millis
                    .saturating_add(DEFAULT_TTL_MILLIS)
                    .saturating_add(MAX_SKEW_MILLIS)
            && self.sent_millis <= now_millis.saturating_add(MAX_SKEW_MILLIS)
            && self
                .expires_at_millis
                .is_none_or(|expiry| expiry > now_millis)
    }
}

/// Keys for one directed (sender → member) mailbox pair,
/// derived from the pair's session handshake secret. Both
/// endpoints derive identical keys; nobody else can.
#[derive(Clone)]
pub struct PairKeys {
    aead_key: [u8; 32],
    signing_seed: [u8; 32],
    public_key: [u8; 32],
}

impl Drop for PairKeys {
    /// Pair keys are bearer secrets for the mailbox (read,
    /// publish, ack): wipe them instead of leaving copies
    /// in freed heap for the process lifetime.
    fn drop(&mut self) {
        self.aead_key.zeroize();
        self.signing_seed.zeroize();
        self.public_key.zeroize();
    }
}

/// Whether `slot` names a manifest slot receivers probe.
/// Sealing/opening outside `0..SLOT_COUNT` would publish
/// records nobody ever fetches or acks (a corrupt or
/// legacy persisted slot), so every seal/open refuses it
/// and the deposit fails honestly instead.
fn valid_slot(slot: u32) -> bool {
    slot < SLOT_COUNT
}

impl PairKeys {
    /// Derive from the 1:1 session handshake secret. Direction
    /// is bound in: A→B and B→A deposits use different keys,
    /// salts and record targets.
    #[must_use]
    pub fn derive(secret: &[u8; 32], from_peer: &str, to_peer: &str) -> Self {
        let pair = format!("{from_peer}\0{to_peer}");
        let aead_key = aether_crypto::aead::derive_key(
            secret,
            pair.as_bytes(),
            b"aether group media mailbox aead v1",
        );
        let signing_seed = aether_crypto::aead::derive_key(
            secret,
            pair.as_bytes(),
            b"aether group media mailbox bep44 signing v1",
        );
        let public_key = ed25519_dalek::SigningKey::from_bytes(&signing_seed)
            .verifying_key()
            .to_bytes();
        Self {
            aead_key: *aead_key,
            signing_seed: *signing_seed,
            public_key,
        }
    }

    /// BEP 44 signing seed for publishing records.
    #[must_use]
    pub fn signing_seed(&self) -> &[u8; 32] {
        &self.signing_seed
    }

    /// BEP 44 public key for looking records up.
    #[must_use]
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    fn salt(&self, what: &str, slot: u32, index: u64) -> Vec<u8> {
        // Salt is derived, never descriptive: a DHT node storing
        // the record learns nothing about group, sender or file.
        let material = format!("{what}\0{slot}\0{index}");
        aether_crypto::aead::derive_key(
            &self.aead_key,
            material.as_bytes(),
            b"aether group media mailbox salt v1",
        )[..32]
            .to_vec()
    }

    /// Salt of the manifest record for `slot`.
    #[must_use]
    pub fn manifest_salt(&self, slot: u32) -> Vec<u8> {
        self.salt("manifest", slot, 0)
    }

    /// Salt of chunk `index` of the deposit in `slot`.
    #[must_use]
    pub fn chunk_salt(&self, slot: u32, index: u64) -> Vec<u8> {
        self.salt("chunk", slot, index)
    }

    /// Salt of the receiver ack record for `slot`.
    #[must_use]
    pub fn ack_salt(&self, slot: u32) -> Vec<u8> {
        self.salt("ack", slot, 0)
    }

    fn aad(what: &str, slot: u32, index: u64) -> Vec<u8> {
        format!("aether group media mailbox {what} v1\0{slot}\0{index}").into_bytes()
    }

    /// Seal a manifest for publication. `None` when the
    /// slot is out of range, the manifest is structurally
    /// invalid, or the sealed JSON would exceed the BEP 44
    /// value limit (long caption) — the caller must not
    /// publish a truncated or unfetchable manifest.
    #[must_use]
    pub fn seal_manifest(&self, slot: u32, manifest: &GroupMediaManifest) -> Option<Vec<u8>> {
        if !valid_slot(slot) || !manifest.is_structurally_valid() {
            return None;
        }
        let plain = serde_json::to_vec(manifest).ok()?;
        let sealed =
            aether_crypto::aead::encrypt(&self.aead_key, &plain, &Self::aad("manifest", slot, 0))
                .ok()?;
        (sealed.len() <= MAX_RECORD_VALUE_BYTES).then_some(sealed)
    }

    /// Open a fetched manifest record. The sealed length
    /// is bounded by the BEP 44 value limit before any
    /// decrypt/parse allocation, and the parsed manifest
    /// must be structurally valid (liveness is
    /// [`GroupMediaManifest::is_well_formed`], which needs
    /// the receiver's clock).
    #[must_use]
    pub fn open_manifest(&self, slot: u32, sealed: &[u8]) -> Option<GroupMediaManifest> {
        if !valid_slot(slot)
            || sealed.len() < AEAD_OVERHEAD_BYTES
            || sealed.len() > MAX_RECORD_VALUE_BYTES
        {
            return None;
        }
        let plain =
            aether_crypto::aead::decrypt(&self.aead_key, sealed, &Self::aad("manifest", slot, 0))
                .ok()?;
        let manifest: GroupMediaManifest = serde_json::from_slice(&plain).ok()?;
        manifest.is_structurally_valid().then_some(manifest)
    }

    /// Seal one media chunk (≤ [`CHUNK_PLAIN_BYTES`]).
    #[must_use]
    pub fn seal_chunk(&self, slot: u32, index: u64, plain: &[u8]) -> Option<Vec<u8>> {
        if !valid_slot(slot) || plain.len() > CHUNK_PLAIN_BYTES {
            return None;
        }
        aether_crypto::aead::encrypt(&self.aead_key, plain, &Self::aad("chunk", slot, index)).ok()
    }

    /// Open one fetched chunk record. AAD binds slot+index, so
    /// a chunk replayed at another position never decrypts.
    /// The sealed length is bounded before decrypting.
    #[must_use]
    pub fn open_chunk(&self, slot: u32, index: u64, sealed: &[u8]) -> Option<Vec<u8>> {
        if !valid_slot(slot)
            || sealed.len() < AEAD_OVERHEAD_BYTES
            || sealed.len() > CHUNK_PLAIN_BYTES + AEAD_OVERHEAD_BYTES
        {
            return None;
        }
        aether_crypto::aead::decrypt(&self.aead_key, sealed, &Self::aad("chunk", slot, index)).ok()
    }

    /// Seal the receiver ack for `transfer_id` in `slot`.
    /// The ack is authenticated to the pair: a DHT outsider
    /// can neither forge nor alter one (AEAD + BEP 44
    /// signature under pair-derived keys), and the sender
    /// only retires a deposit when the acked id matches
    /// that deposit, so a replayed ack for an earlier
    /// transfer in the same slot retires nothing.
    #[must_use]
    pub fn seal_ack(&self, slot: u32, transfer_id: Uuid) -> Option<Vec<u8>> {
        if !valid_slot(slot) || transfer_id.is_nil() {
            return None;
        }
        aether_crypto::aead::encrypt(
            &self.aead_key,
            transfer_id.as_bytes(),
            &Self::aad("ack", slot, 0),
        )
        .ok()
    }

    /// Open an ack record; returns the acked transfer id.
    /// Exact sealed length only (16-byte id + AEAD
    /// overhead); anything else is not an ack.
    #[must_use]
    pub fn open_ack(&self, slot: u32, sealed: &[u8]) -> Option<Uuid> {
        if !valid_slot(slot) || sealed.len() != 16 + AEAD_OVERHEAD_BYTES {
            return None;
        }
        let plain =
            aether_crypto::aead::decrypt(&self.aead_key, sealed, &Self::aad("ack", slot, 0))
                .ok()?;
        let transfer_id = Uuid::from_slice(&plain).ok()?;
        (!transfer_id.is_nil()).then_some(transfer_id)
    }

    /// Tombstone value that replaces a manifest after ack or
    /// expiry (sealed empty marker; receivers ignore it).
    #[must_use]
    pub fn seal_tombstone(&self, slot: u32) -> Option<Vec<u8>> {
        if !valid_slot(slot) {
            return None;
        }
        aether_crypto::aead::encrypt(
            &self.aead_key,
            b"tombstone",
            &Self::aad("manifest", slot, 0),
        )
        .ok()
    }
}

/// One sender-side deposit the keeper maintains until ack or
/// expiry. Persisted by the app in the encrypted store.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupMediaDeposit {
    /// Group/channel conversation id.
    pub group_id: String,
    /// Message/transfer id.
    pub transfer_id: Uuid,
    /// Member this copy is for.
    pub member_id: String,
    /// Manifest slot, once published (`None` = still queued
    /// for a free slot / first publish).
    pub slot: Option<u32>,
    /// Last BEP 44 seq used (republish must exceed it).
    pub last_seq: i64,
    /// Last successful publish, Unix millis (0 = never).
    pub last_published_millis: u64,
    /// Deposit expiry, Unix millis.
    pub expires_millis: u64,
    /// Failed publish attempts (backoff input).
    pub attempts: u32,
    /// Next attempt time, Unix millis.
    pub next_retry_millis: u64,
    /// When this copy was queued, Unix millis.
    pub created_millis: u64,
}

impl GroupMediaDeposit {
    /// Whether the keeper should (re)publish now: never
    /// published or ageing past the re-seed horizon, and
    /// not inside a failure backoff. Expiry approaching
    /// alone is *not* due: a deposit published minutes ago
    /// is as seeded as it gets, and treating its last
    /// hour as perpetually due would re-publish every
    /// chunk on every keeper tick until expiry.
    #[must_use]
    pub fn publish_due(&self, now_millis: u64) -> bool {
        if now_millis >= self.expires_millis || now_millis < self.next_retry_millis {
            return false;
        }
        self.last_published_millis == 0
            // Future publish stamp (clock rollback): age is
            // unknown and copies may have churned out; a
            // saturating age of 0 would park the deposit
            // until that future time plus the horizon.
            || self.last_published_millis > now_millis.saturating_add(MAX_SKEW_MILLIS)
            || now_millis.saturating_sub(self.last_published_millis) >= RESEED_AFTER_MILLIS
    }

    /// Next BEP 44 seq: strictly greater than the last, seeded
    /// from wall-clock millis so a restart never reuses one.
    #[must_use]
    pub fn next_seq(&self, now_millis: u64) -> i64 {
        let now_seq = i64::try_from(now_millis).unwrap_or(i64::MAX - 1);
        now_seq.max(self.last_seq.saturating_add(1))
    }
}

/// Pick a free manifest slot for `member_id` given the live
/// deposits (slots of other members do not collide: keys and
/// salts are per-pair). `None` = all slots busy; the deposit
/// stays queued, never dropped.
#[must_use]
pub fn free_slot(deposits: &[GroupMediaDeposit], member_id: &str) -> Option<u32> {
    // Single pass into a slot bitmask: the deposit list is
    // uncapped (every member × queued media), so this must
    // not rescan it once per slot on every publish.
    let mut used: u64 = 0;
    for deposit in deposits {
        if deposit.member_id == member_id
            && let Some(slot) = deposit.slot
            && slot < SLOT_COUNT
        {
            used |= 1_u64 << slot;
        }
    }
    (0..SLOT_COUNT).find(|slot| used & (1_u64 << slot) == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(size: u64) -> GroupMediaManifest {
        GroupMediaManifest {
            kind: "aether-group-media-manifest-v1".to_string(),
            transfer_id: Uuid::now_v7(),
            group_id: Uuid::now_v7().to_string(),
            sender_id: "alice".to_string(),
            file_name: "photo.jpg".to_string(),
            media_kind: "image".to_string(),
            size_bytes: size,
            blake3_hex: "a".repeat(64),
            chunk_count: GroupMediaManifest::chunk_count_for(size),
            view_once: false,
            expires_at_millis: None,
            caption: Some("caption".to_string()),
            reply_to: Some(Uuid::now_v7().to_string()),
            sent_millis: 1_000,
            deposit_expires_millis: 9_999_999,
            album: None,
        }
    }

    #[test]
    fn pair_keys_are_directional_and_deterministic() {
        let secret = [7u8; 32];
        let ab = PairKeys::derive(&secret, "alice", "bob");
        let ab2 = PairKeys::derive(&secret, "alice", "bob");
        let ba = PairKeys::derive(&secret, "bob", "alice");
        assert_eq!(ab.public_key(), ab2.public_key());
        assert_ne!(ab.public_key(), ba.public_key());
        assert_ne!(ab.manifest_salt(0), ba.manifest_salt(0));
        assert_ne!(ab.manifest_salt(0), ab.chunk_salt(0, 0));
        assert_ne!(ab.chunk_salt(0, 0), ab.chunk_salt(0, 1));
        assert!(ab.manifest_salt(0).len() <= 64);
    }

    #[test]
    fn manifest_and_chunks_round_trip_and_reject_tamper() {
        let keys = PairKeys::derive(&[3u8; 32], "alice", "bob");
        let m = manifest(2_500);
        assert_eq!(m.chunk_count, 3);
        assert!(m.is_well_formed(2_000));
        let sealed = keys.seal_manifest(5, &m).unwrap();
        assert!(sealed.len() <= 1000);
        assert_eq!(keys.open_manifest(5, &sealed), Some(m.clone()));
        assert!(keys.open_manifest(6, &sealed).is_none());
        let other = PairKeys::derive(&[3u8; 32], "alice", "carol");
        assert!(other.open_manifest(5, &sealed).is_none());
        let mut bad = sealed.clone();
        bad[20] ^= 1;
        assert!(keys.open_manifest(5, &bad).is_none());

        let chunk = vec![9u8; CHUNK_PLAIN_BYTES];
        let sealed_chunk = keys.seal_chunk(5, 2, &chunk).unwrap();
        assert!(sealed_chunk.len() <= 1000);
        assert_eq!(keys.open_chunk(5, 2, &sealed_chunk), Some(chunk));
        assert!(keys.open_chunk(5, 1, &sealed_chunk).is_none());
        assert!(
            keys.seal_chunk(5, 0, &vec![0u8; CHUNK_PLAIN_BYTES + 1])
                .is_none()
        );

        let ack = keys.seal_ack(5, m.transfer_id).unwrap();
        assert_eq!(keys.open_ack(5, &ack), Some(m.transfer_id));
        assert!(keys.open_ack(4, &ack).is_none());
        let tomb = keys.seal_tombstone(5).unwrap();
        assert!(keys.open_manifest(5, &tomb).is_none());
    }

    #[test]
    fn manifest_shape_validation() {
        let mut m = manifest(0);
        assert_eq!(m.chunk_count, 1);
        assert!(m.is_well_formed(2_000));
        m.chunk_count = 2;
        assert!(!m.is_well_formed(2_000));
        let mut expired = manifest(10);
        expired.deposit_expires_millis = 1_500;
        assert!(!expired.is_well_formed(2_000));
        let mut bad_hash = manifest(10);
        bad_hash.blake3_hex = "zz".to_string();
        assert!(!bad_hash.is_well_formed(2_000));
    }

    #[test]
    fn deposit_due_and_slot_allocation() {
        let mut d = GroupMediaDeposit {
            group_id: Uuid::now_v7().to_string(),
            transfer_id: Uuid::now_v7(),
            member_id: "bob".to_string(),
            slot: None,
            last_seq: 10,
            last_published_millis: 0,
            expires_millis: 10_000_000,
            attempts: 0,
            next_retry_millis: 0,
            created_millis: 0,
        };
        assert!(d.publish_due(1_000));
        d.last_published_millis = 1_000;
        assert!(!d.publish_due(2_000));
        assert!(d.publish_due(1_000 + RESEED_AFTER_MILLIS));
        d.next_retry_millis = u64::MAX;
        assert!(!d.publish_due(1_000 + RESEED_AFTER_MILLIS));
        // Future publish stamp (clock rollback) is due,
        // not parked until that future time + horizon.
        d.next_retry_millis = 0;
        d.last_published_millis = 1_000 + MAX_SKEW_MILLIS + 1;
        assert!(d.publish_due(1_000));
        assert_eq!(d.next_seq(5), 11);
        assert_eq!(d.next_seq(1_000), 1_000);

        d.slot = Some(0);
        assert_eq!(free_slot(&[d.clone()], "bob"), Some(1));
        assert_eq!(free_slot(&[d], "carol"), Some(0));
    }

    #[test]
    fn manifest_liveness_and_shape_blockers() {
        let now = 2_000;
        // Disappearing expiry passed: dead even though the
        // DHT deposit lifetime remains.
        let mut disappearing = manifest(10);
        disappearing.expires_at_millis = Some(now);
        assert!(!disappearing.is_well_formed(now));
        disappearing.expires_at_millis = Some(now + 1);
        assert!(disappearing.is_well_formed(now));
        // Deposit lifetime pinned years out is refused.
        let mut pinned = manifest(10);
        pinned.deposit_expires_millis = now + DEFAULT_TTL_MILLIS + MAX_SKEW_MILLIS + 1;
        assert!(!pinned.is_well_formed(now));
        // Future-dated beyond skew is refused.
        let mut future = manifest(10);
        future.sent_millis = now + MAX_SKEW_MILLIS + 1;
        future.deposit_expires_millis = future.sent_millis + DEFAULT_TTL_MILLIS;
        assert!(!future.is_well_formed(now));
        // Hostile shapes never seal or open.
        let keys = PairKeys::derive(&[3u8; 32], "alice", "bob");
        let mutators: [fn(&mut GroupMediaManifest); 5] = [
            |m: &mut GroupMediaManifest| m.media_kind = "executable".into(),
            |m: &mut GroupMediaManifest| m.file_name = "../store-key.bin".into(),
            |m: &mut GroupMediaManifest| m.blake3_hex = "A".repeat(64),
            |m: &mut GroupMediaManifest| m.transfer_id = Uuid::nil(),
            |m: &mut GroupMediaManifest| m.reply_to = Some("not-a-uuid".into()),
        ];
        for mutate in mutators {
            let mut bad = manifest(10);
            mutate(&mut bad);
            assert!(!bad.is_structurally_valid(), "{bad:?}");
            assert!(keys.seal_manifest(0, &bad).is_none(), "{bad:?}");
        }
        let shown = format!("{:?}", manifest(10));
        assert!(
            shown.contains("redacted") && !shown.contains("photo.jpg"),
            "{shown}"
        );
    }

    #[test]
    fn out_of_range_slots_and_oversized_records_refused() {
        let keys = PairKeys::derive(&[3u8; 32], "alice", "bob");
        let m = manifest(10);
        assert!(keys.seal_manifest(SLOT_COUNT, &m).is_none());
        assert!(keys.seal_chunk(SLOT_COUNT, 0, b"x").is_none());
        assert!(keys.seal_ack(SLOT_COUNT, m.transfer_id).is_none());
        assert!(keys.seal_tombstone(SLOT_COUNT).is_none());
        assert!(keys.seal_ack(0, Uuid::nil()).is_none());
        let sealed = keys.seal_manifest(0, &m).unwrap();
        assert!(keys.open_manifest(SLOT_COUNT, &sealed).is_none());
        assert!(
            keys.open_manifest(0, &vec![0u8; MAX_RECORD_VALUE_BYTES + 1])
                .is_none()
        );
        assert!(
            keys.open_chunk(
                0,
                0,
                &vec![0u8; CHUNK_PLAIN_BYTES + AEAD_OVERHEAD_BYTES + 1]
            )
            .is_none()
        );
        let ack = keys.seal_ack(0, m.transfer_id).unwrap();
        assert_eq!(ack.len(), 16 + AEAD_OVERHEAD_BYTES);
        assert!(keys.open_ack(0, &ack[..ack.len() - 1]).is_none());
        let mut long_ack = ack.clone();
        long_ack.push(0);
        assert!(keys.open_ack(0, &long_ack).is_none());
    }

    #[test]
    fn expiry_approaching_alone_never_reseeds() {
        // Published a minute ago, expiring in a minute:
        // already seeded; re-publishing every chunk on
        // every tick until expiry is a self-DoS.
        let deposit = GroupMediaDeposit {
            group_id: Uuid::now_v7().to_string(),
            transfer_id: Uuid::now_v7(),
            member_id: "bob".to_string(),
            slot: Some(0),
            last_seq: 10,
            last_published_millis: 9_940_000,
            expires_millis: 10_000_000,
            attempts: 0,
            next_retry_millis: 0,
            created_millis: 0,
        };
        assert!(!deposit.publish_due(9_999_000));
        // Ageing past the horizon still re-seeds.
        let ageing = GroupMediaDeposit {
            last_published_millis: 10_000_000 - RESEED_AFTER_MILLIS - 60_000,
            ..deposit
        };
        assert!(ageing.publish_due(10_000_000 - 60_000));
    }
}
