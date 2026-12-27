//! DHT mailbox storage check + expiry auto-seed helper.
//!
//! Owner directive (2026-12-19, latest): "DHT storage check
//! helper বানাও, এক্সপায়ার হলে যেন ইনস্টান্ট অটো আপলোড
//! বা সিড করে" — the public DHT mailbox and this
//! auto-seed/refresh helper are PRESERVED; only peer-custody
//! offline delivery is removed. Earlier online-only
//! tombstones over this file are superseded.
//!
//! A BEP 44 deposit is not fire-and-forget: storing nodes
//! churn, so records quietly disappear within hours, and
//! the mailbox expiry approaches whether or not anyone
//! fetched the message. This module is the keeper policy
//! that notices both and re-seeds before either bites:
//!
//! - [`assess`] is the pure policy: given a seeded entry,
//!   its measured health and the environment (online? DHT
//!   enabled?), decide [`StorageAction::Wait`],
//!   [`StorageAction::CheckNow`], [`StorageAction::ReseedNow`]
//!   or [`StorageAction::Expired`].
//! - [`ensure_seeded`] is the IO half: verify the manifest
//!   plus chunks are still whole, and if anything is missing
//!   (or the last publish is old enough that record churn
//!   is imminent, or expiry is near with thin replication),
//!   instantly re-seal and republish (auto-seed), updating
//!   outbox entry, seed entry and health honestly.
//! - [`summarise`] / [`health_summary`] render the honest
//!   one-line state for the UI (EN + BN): weakest measured
//!   replication, deposits at risk, re-seeds done — "not
//!   measured" until a publish/check really measured it.
//!
//! Honest limits: `stored_at` counts are what storing
//! nodes acknowledged at publish time; a later check can
//! prove a record is still fetchable, not how many copies
//! remain. Auto-seeding only runs while the sender's app
//! is online periodically; it cannot resurrect a deposit
//! after mailbox expiry and never extends the expiry the
//! recipient was promised. The app persists seed entries
//! plus health in the encrypted store with the outbox.

use std::time::Duration;

use aether_p2p::DhtRecordStore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dht_mailbox::{
    MailboxError, MailboxOutboxEntry, MailboxPublishReceipt, MailboxRecordReceipt,
    MailboxStreamingDeposit, ManifestSlotState, SEGMENT_PLAINTEXT_BYTES, deposit_links_present,
    fetch_payload_to_writer, mailbox_epoch, publish_payload_streaming, read_manifest_slot,
};

/// How often a healthy deposit is re-verified on the DHT.
pub const STORAGE_CHECK_INTERVAL_MILLIS: u64 = 30 * 60 * 1000;
/// Publish age after which the deposit is re-seeded
/// unconditionally: aligned with the 30-minute mailbox
/// republish policy — at 90 minutes a churned-out copy
/// sat missing for up to an hour past policy.
pub const AUTO_SEED_INTERVAL_MILLIS: u64 = 30 * 60 * 1000;
/// Window before mailbox expiry inside which checks turn
/// urgent and thin replication re-seeds immediately.
pub const EXPIRY_REFRESH_WINDOW_MILLIS: u64 = 6 * 60 * 60 * 1000;
/// Replication below this many storing nodes is thin.
pub const MIN_HEALTHY_STORED_AT: u32 = 3;
/// Retry delay when offline / DHT disabled.
pub const OFFLINE_RETRY_MILLIS: u64 = 5 * 60 * 1000;
/// Per-record lookup timeout for verification.
const CHECK_LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);

/// One record of a seeded deposit, as last published.
pub type SeedRecord = MailboxRecordReceipt;

/// A deposit the keeper keeps seeded: mirrors the outbox
/// entry plus per-record outcomes of its last publish.
/// Persisted by the app in the encrypted store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedEntry {
    /// Message deposited.
    pub message_id: Uuid,
    /// Recipient peer id.
    pub to_peer: String,
    /// Last BEP 44 seq used.
    pub last_seq: i64,
    /// When last published (0 = never stored anywhere).
    pub last_published_millis: u64,
    /// When the deposit expires unacked.
    pub expires_millis: u64,
    /// Per-record outcomes of the last publish.
    pub records: Vec<SeedRecord>,
}

impl SeedEntry {
    /// Build from an outbox entry + its publish receipt.
    #[must_use]
    pub fn from_outbox(entry: &MailboxOutboxEntry, receipt: &MailboxPublishReceipt) -> Self {
        Self {
            message_id: entry.message_id,
            to_peer: entry.to_peer.clone(),
            last_seq: entry.last_seq,
            last_published_millis: entry.last_published_millis,
            expires_millis: entry.expires_millis,
            records: receipt.records.clone(),
        }
    }

    /// Weakest measured replication, or `None` unmeasured.
    #[must_use]
    pub fn min_stored_at(&self) -> Option<u32> {
        self.records.iter().map(|r| r.stored_at).min()
    }

    /// Whether the deposit has expired unacked.
    #[must_use]
    pub fn is_expired(&self, now_millis: u64) -> bool {
        self.expires_millis <= now_millis
    }
}

/// Measured health of one seeded deposit. Counts are only
/// set from a real publish receipt or DHT verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageHealth {
    /// Message this record describes.
    pub message_id: Uuid,
    /// Weakest replication measured; `None` = not measured.
    pub min_stored_at: Option<u32>,
    /// Chunks found missing/unverifiable at last check.
    pub missing_chunks: u32,
    /// Auto-seed republications performed.
    pub reseed_count: u32,
    /// When storage was last verified on the DHT.
    pub last_checked_millis: Option<u64>,
    /// When the deposit was last auto-seeded.
    pub last_reseed_millis: Option<u64>,
}

impl StorageHealth {
    /// Fresh health, optionally with measured replication.
    #[must_use]
    pub fn new(message_id: Uuid, min_stored_at: Option<u32>) -> Self {
        Self {
            message_id,
            min_stored_at,
            missing_chunks: 0,
            reseed_count: 0,
            last_checked_millis: None,
            last_reseed_millis: None,
        }
    }

    /// At risk of being unfindable: chunks missing, or a
    /// record measured stored nowhere.
    #[must_use]
    pub fn at_risk(&self) -> bool {
        self.missing_chunks > 0 || self.min_stored_at == Some(0)
    }
}

/// Persisted per-deposit health records (encrypted store).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageHealthBook {
    /// One record per seeded deposit.
    pub records: Vec<StorageHealth>,
}

impl StorageHealthBook {
    /// Health for `message_id`, if tracked.
    #[must_use]
    pub fn get(&self, message_id: Uuid) -> Option<&StorageHealth> {
        self.records.iter().find(|r| r.message_id == message_id)
    }

    /// Mutable health, creating an unmeasured record if
    /// none exists yet. Never duplicates.
    pub fn entry_mut(&mut self, message_id: Uuid) -> &mut StorageHealth {
        if let Some(index) = self.records.iter().position(|r| r.message_id == message_id) {
            &mut self.records[index]
        } else {
            self.records.push(StorageHealth::new(message_id, None));
            let last = self.records.len() - 1;
            &mut self.records[last]
        }
    }

    /// Drop the record for `message_id` (acked/expired).
    pub fn remove(&mut self, message_id: Uuid) -> bool {
        let before = self.records.len();
        self.records.retain(|r| r.message_id != message_id);
        self.records.len() != before
    }

    /// Drop health for deposits no longer seeded.
    pub fn retain_seeded(&mut self, entries: &[SeedEntry]) {
        self.records
            .retain(|r| entries.iter().any(|e| e.message_id == r.message_id));
    }
}

/// Keeper environment. Defaults are online + DHT-enabled;
/// the app reports honestly when either is off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageCheckEnv {
    /// Device currently has network connectivity.
    pub online: bool,
    /// DHT discovery enabled in Settings.
    pub dht_enabled: bool,
}

impl Default for StorageCheckEnv {
    fn default() -> Self {
        Self {
            online: true,
            dht_enabled: true,
        }
    }
}

impl StorageCheckEnv {
    fn can_run(self) -> bool {
        self.online && self.dht_enabled
    }
}

/// What the keeper should do with one deposit now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageAction {
    /// Nothing due; re-assess at `until_millis`.
    Wait {
        /// When to assess again, Unix millis.
        until_millis: u64,
    },
    /// Verify the deposit is still whole on the DHT.
    CheckNow {
        /// Expiry near / replication thin: outranks routine.
        urgent: bool,
    },
    /// Republish immediately: missing, stored nowhere,
    /// churn-age reached, or expiry near with thin copies.
    ReseedNow,
    /// Past mailbox expiry: stop seeding, mark failed.
    Expired,
}

/// Pure keeper policy. Order matters: expiry first,
/// environment second, measured damage before schedule.
///
/// Re-seeds are spaced: a deposit that stays thin or
/// at-risk after a re-seed (DHT unreachable, replication
/// stuck at 1-2 nodes) must not re-upload its whole
/// payload every keeper tick until expiry. Damage waits
/// [`OFFLINE_RETRY_MILLIS`] between attempts, schedule
/// re-seeds a full check interval. Waits never run past
/// expiry or past the next auto-seed deadline, and a
/// future check/publish stamp (clock rollback) counts as
/// stale, never as fresh.
#[must_use]
pub fn assess(
    entry: &SeedEntry,
    health: &StorageHealth,
    env: StorageCheckEnv,
    now_millis: u64,
) -> StorageAction {
    if entry.is_expired(now_millis) {
        return StorageAction::Expired;
    }
    if !env.can_run() {
        return StorageAction::Wait {
            until_millis: now_millis
                .saturating_add(OFFLINE_RETRY_MILLIS)
                .min(entry.expires_millis),
        };
    }
    // Earliest re-seed attempt the spacing rules allow.
    let reseed_not_before = |spacing: u64| {
        health.last_reseed_millis.map_or(0, |at| {
            // Future attempt stamp (clock rollback): it
            // cannot space anything, and waiting until it
            // plus the spacing (capped at expiry) would
            // park a damaged deposit unseeded until expiry.
            // The re-seed itself re-stamps with `now`.
            if at > now_millis {
                0
            } else {
                at.saturating_add(spacing)
            }
        })
    };
    let reseed_or_wait = |spacing: u64| {
        let not_before = reseed_not_before(spacing);
        if now_millis >= not_before {
            StorageAction::ReseedNow
        } else {
            StorageAction::Wait {
                until_millis: not_before.min(entry.expires_millis),
            }
        }
    };
    if health.at_risk() {
        return reseed_or_wait(OFFLINE_RETRY_MILLIS);
    }
    let min_stored_at = health.min_stored_at.or_else(|| entry.min_stored_at());
    let thin = min_stored_at.is_some_and(|n| n < MIN_HEALTHY_STORED_AT);
    let to_expiry = entry.expires_millis.saturating_sub(now_millis);
    let stale_check = health.last_checked_millis.is_none_or(|at| {
        at > now_millis || now_millis.saturating_sub(at) >= STORAGE_CHECK_INTERVAL_MILLIS
    });
    if to_expiry <= EXPIRY_REFRESH_WINDOW_MILLIS {
        if thin {
            return reseed_or_wait(STORAGE_CHECK_INTERVAL_MILLIS);
        }
        if stale_check {
            return StorageAction::CheckNow { urgent: true };
        }
    }
    if thin && stale_check {
        // Thin replication: verify what is actually stored before
        // spending an unconditional churn re-seed.
        return StorageAction::CheckNow { urgent: true };
    }
    if entry.last_published_millis == 0
        || entry.last_published_millis > now_millis
        || now_millis.saturating_sub(entry.last_published_millis) >= AUTO_SEED_INTERVAL_MILLIS
    {
        return reseed_or_wait(STORAGE_CHECK_INTERVAL_MILLIS);
    }
    if stale_check {
        return StorageAction::CheckNow { urgent: thin };
    }
    let checked_at = health.last_checked_millis.unwrap_or(now_millis);
    StorageAction::Wait {
        until_millis: checked_at
            .saturating_add(STORAGE_CHECK_INTERVAL_MILLIS)
            .min(
                entry
                    .last_published_millis
                    .saturating_add(AUTO_SEED_INTERVAL_MILLIS),
            )
            .min(entry.expires_millis),
    }
}

/// Aggregate health across seeded deposits, for the UI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageHealthSummary {
    /// Deposits waiting unacked on the DHT.
    pub waiting: usize,
    /// Deposits measured at risk.
    pub at_risk: usize,
    /// Weakest measured replication; `None` unmeasured.
    pub min_stored_at: Option<u32>,
    /// Total auto-seed republications.
    pub total_reseeds: u32,
    /// Nearest mailbox expiry among waiting deposits.
    pub next_expiry_millis: Option<u64>,
}

/// Aggregate entries + health. Unmeasured deposits count
/// as waiting but never invent a replication count.
#[must_use]
pub fn summarise(entries: &[SeedEntry], book: &StorageHealthBook) -> StorageHealthSummary {
    let mut summary = StorageHealthSummary {
        waiting: entries.len(),
        ..StorageHealthSummary::default()
    };
    for entry in entries {
        summary.next_expiry_millis = Some(
            summary
                .next_expiry_millis
                .map_or(entry.expires_millis, |next| next.min(entry.expires_millis)),
        );
        let health = book.get(entry.message_id);
        if health.is_some_and(StorageHealth::at_risk) {
            summary.at_risk += 1;
        }
        if let Some(health) = health {
            summary.total_reseeds = summary.total_reseeds.saturating_add(health.reseed_count);
        }
        let measured = health
            .and_then(|h| h.min_stored_at)
            .or_else(|| entry.min_stored_at());
        if let Some(n) = measured {
            summary.min_stored_at = Some(summary.min_stored_at.map_or(n, |min| min.min(n)));
        }
    }
    summary
}

/// One-line honest health summary for the UI, EN or BN.
#[must_use]
pub fn health_summary(summary: &StorageHealthSummary, bn: bool) -> String {
    if summary.waiting == 0 {
        return if bn {
            "Nostr রিলে মেইলবক্স: অপেক্ষমাণ বার্তা নেই".to_string()
        } else {
            "Nostr relay mailbox: no waiting messages".to_string()
        };
    }
    match summary.min_stored_at {
        None => {
            if bn {
                format!(
                    "Nostr রিলে মেইলবক্স: {}টি অপেক্ষমাণ · সংরক্ষণের অবস্থা এখনো জানা নেই",
                    summary.waiting
                )
            } else {
                format!(
                    "Nostr relay mailbox: {} waiting · storage not measured yet",
                    summary.waiting
                )
            }
        }
        Some(min) => {
            if bn {
                format!(
                    "Nostr রিলে মেইলবক্স: {}টি অপেক্ষমাণ · সবচেয়ে দুর্বল কপি {}টি রিলেতে · {}টি ঝুঁকিতে · {}বার পুনঃপ্রকাশ",
                    summary.waiting, min, summary.at_risk, summary.total_reseeds
                )
            } else {
                format!(
                    "Nostr relay mailbox: {} waiting · weakest copy on {} relays · {} at risk · re-published {} times",
                    summary.waiting, min, summary.at_risk, summary.total_reseeds
                )
            }
        }
    }
}

/// Run the assessed keeper action for one deposit against
/// the real DHT, updating `outbox`, `seed` and `health`
/// in place; the caller persists all three encrypted and
/// retires acked/expired deposits. A re-seed that stores
/// nowhere is not an error: health records
/// `min_stored_at = 0` and the UI summary says so; the
/// next attempt is spaced by [`assess`], never immediate.
///
/// An ack tombstone, a replacement deposit or an expired
/// manifest in the slot blocks seeding from inside this
/// function (the caller's ack guard still retires the
/// entry): re-seeding over an ack would resurrect a
/// delivered message. A slot lookup timeout is
/// inconclusive and triggers no upload.
///
/// # Errors
/// On mismatched entry ids, sealing failure, or DHT
/// transport failure during republication.
#[allow(clippy::too_many_arguments)] // deposit identity + the three books it updates
pub async fn ensure_seeded(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    outbox: &mut MailboxOutboxEntry,
    seed: &mut SeedEntry,
    health: &mut StorageHealth,
    env: StorageCheckEnv,
    now_millis: u64,
) -> Result<StorageAction, MailboxError> {
    // A media source whose header names another transfer
    // (or a kind/media mismatch) can only ever seed a
    // deposit the recipient refuses on header/manifest
    // mismatch; fail here instead of re-uploading it
    // until expiry.
    let media_consistent = match (&outbox.media, outbox.kind) {
        (Some(source), crate::dht_mailbox::MailboxPayloadKind::MediaBytes) => {
            source.header.transfer_id == outbox.message_id
        }
        (None, crate::dht_mailbox::MailboxPayloadKind::MediaBytes) | (Some(_), _) => false,
        (None, _) => true,
    };
    if outbox.message_id != seed.message_id
        || outbox.message_id != health.message_id
        || outbox.to_peer != seed.to_peer
        || outbox.expires_millis != seed.expires_millis
        || !media_consistent
    {
        return Err(MailboxError::Invalid(
            "storage check entries describe different deposits".into(),
        ));
    }
    let action = assess(seed, health, env, now_millis);
    match action {
        StorageAction::Wait { .. } | StorageAction::Expired => Ok(action),
        StorageAction::CheckNow { urgent } => {
            match verify_deposit(dht, secret, sender, outbox, now_millis).await {
                VerifyOutcome::Whole => {
                    health.missing_chunks = 0;
                    health.last_checked_millis = Some(now_millis);
                    if health.min_stored_at.is_none() {
                        // Fetchable proves at least one copy.
                        health.min_stored_at = Some(1);
                    }
                    Ok(StorageAction::CheckNow { urgent })
                }
                VerifyOutcome::Missing => {
                    health.missing_chunks = health.missing_chunks.max(1);
                    reseed(dht, secret, sender, outbox, seed, health, now_millis).await?;
                    Ok(StorageAction::ReseedNow)
                }
                // Acked, superseded or expired in the slot:
                // seeding over it would resurrect a delivered
                // deposit or clobber its replacement. The
                // caller's ack guard retires the entry; until
                // then this deposit costs one slot lookup per
                // check interval, never a re-upload.
                VerifyOutcome::Blocked => {
                    health.missing_chunks = 0;
                    health.last_checked_millis = Some(now_millis);
                    Ok(StorageAction::Wait {
                        until_millis: outbox.expires_millis,
                    })
                }
                // The slot lookup itself timed out: that says
                // nothing about the deposit, so it must not
                // trigger a whole-payload re-upload. Re-check
                // next interval; the auto-seed cadence still
                // republishes on schedule.
                VerifyOutcome::Inconclusive => {
                    health.last_checked_millis = Some(now_millis);
                    Ok(StorageAction::CheckNow { urgent })
                }
            }
        }
        StorageAction::ReseedNow => {
            // Same guard on the direct re-seed path: an ack
            // or replacement that landed since the caller's
            // own guard must not be seeded over. Only the
            // manifest slot is read, never the payload.
            if slot_outcome(dht, secret, sender, outbox, now_millis).await == VerifyOutcome::Blocked
            {
                health.missing_chunks = 0;
                health.last_checked_millis = Some(now_millis);
                Ok(StorageAction::Wait {
                    until_millis: outbox.expires_millis,
                })
            } else {
                reseed(dht, secret, sender, outbox, seed, health, now_millis).await?;
                Ok(StorageAction::ReseedNow)
            }
        }
    }
}

/// What a deposit verification found.
#[derive(PartialEq, Eq)]
enum VerifyOutcome {
    /// Manifest is ours and the deposit verifies.
    Whole,
    /// Manifest/chunks missing or corrupt: re-seed.
    Missing,
    /// Slot acked, reused by another deposit, or expired:
    /// never seed over it.
    Blocked,
    /// Slot lookup timed out: no information.
    Inconclusive,
}

/// Classify the manifest slot alone (no payload traffic).
async fn slot_outcome(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    outbox: &MailboxOutboxEntry,
    now_millis: u64,
) -> VerifyOutcome {
    match read_manifest_slot(
        dht,
        secret,
        sender,
        &outbox.to_peer,
        outbox.epoch,
        outbox.slot,
        now_millis,
        CHECK_LOOKUP_TIMEOUT,
    )
    .await
    {
        ManifestSlotState::Manifest(manifest) if manifest.message_id == outbox.message_id => {
            VerifyOutcome::Whole
        }
        ManifestSlotState::Manifest(_)
        | ManifestSlotState::Tombstone { .. }
        | ManifestSlotState::Expired { .. } => VerifyOutcome::Blocked,
        ManifestSlotState::Empty | ManifestSlotState::Invalid => VerifyOutcome::Missing,
        ManifestSlotState::TimedOut => VerifyOutcome::Inconclusive,
    }
}

/// Verify the manifest slot still holds this deposit and
/// the deposit is whole. Small deposits verify exactly
/// (every chunk fetched and hash-verified into a sink);
/// large ones use the bounded links+samples probe, so a
/// routine check never downloads gigabytes — the
/// unconditional auto-seed cadence republishes every
/// record anyway, which repairs anything the probe
/// cannot see.
async fn verify_deposit(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    outbox: &MailboxOutboxEntry,
    now_millis: u64,
) -> VerifyOutcome {
    // Exact whole-payload verification up to ~1 MiB;
    // bounded probe beyond that.
    const EXACT_VERIFY_MAX_PAYLOAD_BYTES: u64 = 8 * SEGMENT_PLAINTEXT_BYTES as u64;
    let state = read_manifest_slot(
        dht,
        secret,
        sender,
        &outbox.to_peer,
        outbox.epoch,
        outbox.slot,
        now_millis,
        CHECK_LOOKUP_TIMEOUT,
    )
    .await;
    let manifest = match state {
        ManifestSlotState::Manifest(manifest) if manifest.message_id == outbox.message_id => {
            manifest
        }
        ManifestSlotState::Manifest(_)
        | ManifestSlotState::Tombstone { .. }
        | ManifestSlotState::Expired { .. } => return VerifyOutcome::Blocked,
        ManifestSlotState::Empty | ManifestSlotState::Invalid => return VerifyOutcome::Missing,
        ManifestSlotState::TimedOut => return VerifyOutcome::Inconclusive,
    };
    let whole = if manifest.payload_len <= EXACT_VERIFY_MAX_PAYLOAD_BYTES {
        matches!(
            fetch_payload_to_writer(
                dht,
                secret,
                sender,
                &outbox.to_peer,
                outbox.epoch,
                &manifest,
                CHECK_LOOKUP_TIMEOUT,
                &mut std::io::sink(),
            )
            .await,
            Ok(Some(_))
        )
    } else {
        deposit_links_present(
            dht,
            secret,
            sender,
            &outbox.to_peer,
            &manifest,
            CHECK_LOOKUP_TIMEOUT,
        )
        .await
    };
    if whole {
        VerifyOutcome::Whole
    } else {
        VerifyOutcome::Missing
    }
}

async fn reseed(
    dht: &dyn DhtRecordStore,
    secret: &[u8; 32],
    sender: &str,
    outbox: &mut MailboxOutboxEntry,
    seed: &mut SeedEntry,
    health: &mut StorageHealth,
    now_millis: u64,
) -> Result<(), MailboxError> {
    let ttl = outbox.expires_millis.saturating_sub(now_millis);
    if ttl == 0 {
        return Err(MailboxError::Invalid(
            "mailbox deposit expired; not re-seeding".into(),
        ));
    }
    // Stamp the attempt before any IO: a failing re-seed
    // (transport error, missing media file, stored
    // nowhere) must still space the next attempt via
    // `assess`, not retry a whole upload every tick.
    health.last_reseed_millis = Some(now_millis);
    let epoch = mailbox_epoch(now_millis);
    // Streaming re-seed: chained segment manifests, u32
    // indexes, no payload cap, bounded RAM at any size.
    // Media deposits re-seed the actual bytes streamed
    // from the local file, re-verified (size + BLAKE3)
    // first: a deleted/changed file fails honestly
    // instead of seeding wrong bytes under the header.
    let mut reader: Box<dyn std::io::Read + Send> = match &outbox.media {
        Some(source) => {
            if !crate::media_mailbox::verify_media_source(source) {
                return Err(MailboxError::Invalid(
                    "media mailbox source file missing or changed; not re-seeding".into(),
                ));
            }
            Box::new(crate::media_mailbox::MediaMailboxReader::open(source)?)
        }
        None => Box::new(std::io::Cursor::new(outbox.payload.clone())),
    };
    let (receipt, seq, _manifest) = publish_payload_streaming(
        dht,
        MailboxStreamingDeposit {
            secret,
            from_peer: sender,
            to_peer: &outbox.to_peer,
            slot: outbox.slot,
            message_id: outbox.message_id,
            kind: outbox.kind,
            now_millis,
            ttl_millis: ttl,
            last_seq: outbox.last_seq,
            // slice9 residual: a re-seed declares the same
            // media kind as the first deposit (from the
            // outbox media header); non-media stays None.
            media_kind: outbox
                .media
                .as_ref()
                .map(|source| source.header.media_kind.as_str()),
        },
        &mut reader,
    )
    .await?;
    health.min_stored_at = Some(receipt.min_stored_at);
    health.last_checked_millis = Some(now_millis);
    health.reseed_count = health.reseed_count.saturating_add(1);
    // The seq advances even when nothing stored: orphan
    // chunk records from this attempt carry it, and the
    // retry must beat them (re-sealed values differ, so
    // an equal seq would keep the orphan bytes and the
    // new root hash would never match).
    outbox.last_seq = seq;
    seed.last_seq = seq;
    if receipt.min_stored_at >= 1 {
        health.missing_chunks = 0;
        outbox.epoch = epoch;
        outbox.last_published_millis = now_millis;
        seed.last_published_millis = now_millis;
        seed.records.clone_from(&receipt.records);
    } else {
        // Stored nowhere: keep old publish stamps so the
        // deposit stays due, spaced by the attempt stamp.
        health.missing_chunks = health.missing_chunks.max(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dht_mailbox::{MailboxPayloadKind, MailboxRecordRole};

    const NOW: u64 = 1_800_000_000_000;
    const DAY: u64 = 86_400_000;

    fn entry(id: u128) -> SeedEntry {
        SeedEntry {
            message_id: Uuid::from_u128(id),
            to_peer: "bob".into(),
            last_seq: 1,
            last_published_millis: NOW,
            expires_millis: NOW + 7 * DAY,
            records: Vec::new(),
        }
    }

    fn healthy(id: u128) -> StorageHealth {
        let mut health = StorageHealth::new(Uuid::from_u128(id), Some(8));
        health.last_checked_millis = Some(NOW);
        health
    }

    #[test]
    fn assess_waits_when_healthy_and_recent() {
        assert_eq!(
            assess(
                &entry(1),
                &healthy(1),
                StorageCheckEnv::default(),
                NOW + 60_000
            ),
            StorageAction::Wait {
                until_millis: NOW + STORAGE_CHECK_INTERVAL_MILLIS
            }
        );
    }

    #[test]
    fn assess_checks_when_never_checked_or_stale() {
        let never = StorageHealth::new(Uuid::from_u128(1), Some(8));
        assert_eq!(
            assess(&entry(1), &never, StorageCheckEnv::default(), NOW),
            StorageAction::CheckNow { urgent: false }
        );
        let mut thin = healthy(1);
        thin.min_stored_at = Some(1);
        assert_eq!(
            assess(
                &entry(1),
                &thin,
                StorageCheckEnv::default(),
                NOW + STORAGE_CHECK_INTERVAL_MILLIS
            ),
            StorageAction::CheckNow { urgent: true }
        );
    }

    #[test]
    fn assess_reseeds_on_damage_churn_and_near_expiry() {
        let mut missing = healthy(1);
        missing.missing_chunks = 1;
        assert_eq!(
            assess(&entry(1), &missing, StorageCheckEnv::default(), NOW),
            StorageAction::ReseedNow
        );
        let mut churn = entry(1);
        churn.last_published_millis = NOW - AUTO_SEED_INTERVAL_MILLIS;
        assert_eq!(
            assess(&churn, &healthy(1), StorageCheckEnv::default(), NOW),
            StorageAction::ReseedNow
        );
        let mut near = entry(1);
        near.expires_millis = NOW + EXPIRY_REFRESH_WINDOW_MILLIS - 1;
        let thin = StorageHealth::new(Uuid::from_u128(1), Some(1));
        assert_eq!(
            assess(&near, &thin, StorageCheckEnv::default(), NOW),
            StorageAction::ReseedNow
        );
        near.expires_millis = NOW - 1;
        assert_eq!(
            assess(&near, &thin, StorageCheckEnv::default(), NOW),
            StorageAction::Expired
        );
    }

    #[test]
    fn assess_waits_offline_but_expiry_wins() {
        let mut missing = healthy(1);
        missing.missing_chunks = 2;
        let offline = StorageCheckEnv {
            online: false,
            dht_enabled: true,
        };
        assert_eq!(
            assess(&entry(1), &missing, offline, NOW),
            StorageAction::Wait {
                until_millis: NOW + OFFLINE_RETRY_MILLIS
            }
        );
        let mut expired = entry(1);
        expired.expires_millis = NOW - 1;
        assert_eq!(
            assess(&expired, &missing, offline, NOW),
            StorageAction::Expired
        );
    }

    #[test]
    fn assess_spaces_reseeds_and_caps_waits() {
        // At-risk right after a failed re-seed waits out
        // the retry spacing instead of re-uploading every
        // keeper tick.
        let mut missing = healthy(1);
        missing.missing_chunks = 1;
        missing.last_reseed_millis = Some(NOW);
        assert_eq!(
            assess(
                &entry(1),
                &missing,
                StorageCheckEnv::default(),
                NOW + 60_000
            ),
            StorageAction::Wait {
                until_millis: NOW + OFFLINE_RETRY_MILLIS
            }
        );
        assert_eq!(
            assess(
                &entry(1),
                &missing,
                StorageCheckEnv::default(),
                NOW + OFFLINE_RETRY_MILLIS
            ),
            StorageAction::ReseedNow
        );
        // Thin near expiry after a re-seed waits a check
        // interval, not one tick.
        let mut near = entry(1);
        near.expires_millis = NOW + EXPIRY_REFRESH_WINDOW_MILLIS - 1;
        let mut thin = StorageHealth::new(Uuid::from_u128(1), Some(1));
        thin.last_reseed_millis = Some(NOW);
        assert_eq!(
            assess(&near, &thin, StorageCheckEnv::default(), NOW + 60_000),
            StorageAction::Wait {
                until_millis: NOW + STORAGE_CHECK_INTERVAL_MILLIS
            }
        );
        // A healthy wait never runs past the auto-seed
        // deadline or expiry.
        let mut soon = entry(1);
        soon.last_published_millis = NOW - AUTO_SEED_INTERVAL_MILLIS + 60_000;
        assert_eq!(
            assess(&soon, &healthy(1), StorageCheckEnv::default(), NOW),
            StorageAction::Wait {
                until_millis: NOW + 60_000
            }
        );
        // A future re-seed stamp cannot space a damaged
        // deposit into waiting until expiry.
        let mut future_reseed = healthy(1);
        future_reseed.missing_chunks = 1;
        future_reseed.last_reseed_millis = Some(NOW + DAY);
        assert_eq!(
            assess(&entry(1), &future_reseed, StorageCheckEnv::default(), NOW),
            StorageAction::ReseedNow
        );
        // Future stamps (clock rollback) are stale.
        let mut future = healthy(1);
        future.last_checked_millis = Some(NOW + DAY);
        assert_eq!(
            assess(&entry(1), &future, StorageCheckEnv::default(), NOW),
            StorageAction::CheckNow { urgent: false }
        );
    }

    #[test]
    fn summary_bilingual_honest() {
        let entries = vec![entry(1)];
        let mut book = StorageHealthBook::default();
        let summary = summarise(&entries, &book);
        assert_eq!(summary.min_stored_at, None);
        assert!(health_summary(&summary, false).contains("not measured"));
        assert!(health_summary(&summary, true).contains("জানা নেই"));
        let record = book.entry_mut(Uuid::from_u128(1));
        record.min_stored_at = Some(2);
        record.missing_chunks = 1;
        record.reseed_count = 3;
        let summary = summarise(&entries, &book);
        assert_eq!(summary.at_risk, 1);
        assert_eq!(summary.total_reseeds, 3);
        assert!(health_summary(&summary, false).contains("2 relays"));
        assert!(health_summary(&summary, true).contains("ঝুঁকিতে"));
        assert!(health_summary(&StorageHealthSummary::default(), false).contains("no waiting"));
    }

    #[test]
    fn seed_entry_from_outbox_and_book_housekeeping() {
        let outbox = MailboxOutboxEntry {
            to_peer: "bob".into(),
            message_id: Uuid::from_u128(5),
            slot: 0,
            epoch: mailbox_epoch(NOW),
            last_seq: 7,
            last_published_millis: NOW,
            expires_millis: NOW + DAY,
            payload: b"x".to_vec(),
            kind: MailboxPayloadKind::Envelope,
            media: None,
            session_hash: None,
        };
        let receipt = MailboxPublishReceipt {
            min_stored_at: 4,
            items: 2,
            records: vec![
                MailboxRecordReceipt {
                    role: MailboxRecordRole::Chunk(0),
                    target: [1u8; 20],
                    stored_at: 9,
                },
                MailboxRecordReceipt {
                    role: MailboxRecordRole::Manifest,
                    target: [2u8; 20],
                    stored_at: 4,
                },
            ],
            records_truncated: false,
        };
        let seed = SeedEntry::from_outbox(&outbox, &receipt);
        assert_eq!(seed.min_stored_at(), Some(4));
        let mut book = StorageHealthBook::default();
        book.entry_mut(Uuid::from_u128(5)).reseed_count = 1;
        book.entry_mut(Uuid::from_u128(6));
        book.entry_mut(Uuid::from_u128(5));
        assert_eq!(book.records.len(), 2);
        book.retain_seeded(std::slice::from_ref(&seed));
        assert_eq!(book.records.len(), 1);
        assert!(book.remove(Uuid::from_u128(5)));
        assert!(!book.remove(Uuid::from_u128(5)));
    }
}
