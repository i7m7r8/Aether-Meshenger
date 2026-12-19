//! DHT mailbox app wiring: instant send, seen when the
//! recipient next comes online, no server and no peer
//! custody (core: `aether_messaging::dht_mailbox`), kept
//! seeded by the DHT storage check helper (core:
//! `aether_messaging::dht_storage_check`).
//!
//! Owner directive (2026-12-19, latest): the public DHT
//! mailbox and its expiry auto-seed helper are preserved;
//! only peer-custody offline delivery is removed. Restored
//! over the earlier online-only tombstone.
//!
//! - Send path: when the live flush cannot reach the peer
//!   (no address, dial failure, timeout), the sealed
//!   envelope is published as encrypted BEP 44 chunks on
//!   the public mainline DHT. A media message deposits its
//!   real bytes the same way (`MediaBytes`: header prefix
//!   + file streamed from disk, never buffered whole and
//!   never an envelope-only pointer the recipient cannot
//!   open). The message stays `queued` locally: direct
//!   delivery may still win, the recipient dedupes by
//!   message id, and the tombstone ack marks it delivered.
//! - Keeper: every publish also records a [`SeedEntry`]
//!   (per-record storage receipts) and a storage-health
//!   record. Outbox, seed entries and health all persist
//!   in the encrypted store (`put_app_state`, AEAD under
//!   the store key — the outbox holds the plaintext
//!   envelope payload for re-sealing, so it must never sit
//!   in a plaintext side file). Each node-loop poll runs
//!   the keeper tick: due entries (missing/thin/ageing
//!   copies, expiry near) are verified and instantly
//!   re-seeded via `ensure_seeded`, then all three books
//!   are persisted again encrypted.
//! - Receive path: while online, manifest slots of every
//!   session peer are polled once a minute (current +
//!   previous epoch). A fetched envelope goes through the
//!   exact session ingest the live path uses; media bytes
//!   stream to a spool file and finalize through the same
//!   hash-verify/download path as a live transfer. Only a
//!   successful ingest tombstones the slot as the ack — a
//!   failed ingest retries next poll instead of acking
//!   mail nobody received.
//! - Maintenance: ack tombstones retire the deposit
//!   (delivered); expired unacked entries mark the message
//!   failed — honestly, never as delivered. Ack/expire
//!   also drop the seed + health records, so the
//!   constellation health line never counts ghosts.
//!
//! Honest limits live in the core modules: DHT retention
//! is best-effort (hours without re-seeding; the keeper
//! only runs while this app is online periodically),
//! media bytes ride the DHT sealed like everything else
//! (anyone without the session secret sees only BEP 44
//! ciphertext records), payload size is uncapped (chained
//! segment manifests, streaming deposit/fetch, keeper
//! re-seeds media from the local file), cost scales
//! linearly with size, and nothing runs with DHT off.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use aether_messaging::dht_mailbox::{
    DEFAULT_MAILBOX_TTL_MILLIS, MAILBOX_POLL_INTERVAL_MILLIS, MANIFEST_SLOTS, MailboxInboxBook,
    MailboxMediaSource, MailboxOutboxBook, MailboxOutboxEntry, MailboxPayloadKind,
    MailboxStreamingDeposit, ManifestSlotState, ack_manifest_slot, fetch_payload,
    fetch_payload_to_writer, mailbox_epoch, publish_payload_streaming, read_manifest_slot,
};
use aether_messaging::dht_storage_check::{
    SeedEntry, StorageAction, StorageCheckEnv, StorageHealthBook, StorageHealthSummary,
    ensure_seeded, summarise,
};
use aether_messaging::envelope::{CustomFrame, Envelope};
use aether_messaging::media_mailbox::{
    MediaMailboxHeader, MediaMailboxReader, read_media_mailbox_header,
};
use aether_messaging::sos_mailbox::{
    SOS_MAILBOX_KIND, parse_sos_mailbox_payload, sos_deposit_ttl_millis, sos_mailbox_payload,
};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, Message, app_weak, bump_unread, dht_storage_health_app, ensure_conversation,
    is_blocked, now_millis, refresh_messages_from_event_loop, rendezvous_app, sos_app,
    touch_conversation, unarchive_on_message,
};

/// Encrypted-store keys. All sender books go through
/// `put_app_state` (AEAD under the store key): the outbox
/// carries plaintext envelope payloads for re-sealing.
const APP_STATE_OUTBOX: &str = "dht_mailbox_outbox";
const APP_STATE_INBOX: &str = "dht_mailbox_inbox";
const APP_STATE_SEED_ENTRIES: &str = "dht_mailbox_seed_entries";
const APP_STATE_STORAGE_HEALTH: &str = "dht_storage_health";
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);

static LAST_POLL_MILLIS: AtomicU64 = AtomicU64::new(0);

fn load_outbox(state: &AppState) -> MailboxOutboxBook {
    state
        .store
        .get_app_state::<MailboxOutboxBook>(APP_STATE_OUTBOX)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_outbox(state: &AppState, book: &MailboxOutboxBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_OUTBOX, book) {
        warn!("dht mailbox outbox persist failed: {e}");
    }
}

fn load_inbox(state: &AppState) -> MailboxInboxBook {
    state
        .store
        .get_app_state::<MailboxInboxBook>(APP_STATE_INBOX)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_inbox(state: &AppState, book: &MailboxInboxBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_INBOX, book) {
        warn!("dht mailbox inbox persist failed: {e}");
    }
}

fn load_seed_entries(state: &AppState) -> Vec<SeedEntry> {
    state
        .store
        .get_app_state::<Vec<SeedEntry>>(APP_STATE_SEED_ENTRIES)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_seed_entries(state: &AppState, entries: &[SeedEntry]) {
    if let Err(e) = state.store.put_app_state(APP_STATE_SEED_ENTRIES, &entries) {
        warn!("dht mailbox seed entries persist failed: {e}");
    }
}

fn load_health(state: &AppState) -> StorageHealthBook {
    state
        .store
        .get_app_state::<StorageHealthBook>(APP_STATE_STORAGE_HEALTH)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_health(state: &AppState, book: &StorageHealthBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_STORAGE_HEALTH, book) {
        warn!("dht storage health persist failed: {e}");
    }
}

/// Persist all three sender-side books encrypted. Called
/// after every publish, keeper round and retire so a crash
/// or restart never loses the keeper's memory of a live
/// deposit (or resurrects a retired one).
fn persist_sender_books(
    state: &AppState,
    outbox: &MailboxOutboxBook,
    seed_entries: &[SeedEntry],
    health: &StorageHealthBook,
) {
    save_outbox(state, outbox);
    save_seed_entries(state, seed_entries);
    save_health(state, health);
}

fn upsert_seed_entry(entries: &mut Vec<SeedEntry>, entry: SeedEntry) {
    if let Some(existing) = entries
        .iter_mut()
        .find(|e| e.message_id == entry.message_id)
    {
        *existing = entry;
    } else {
        entries.push(entry);
    }
}

/// Backfill seed entries for deposits published before the
/// keeper existed (or whose seed record was lost): stamps
/// from the outbox, records unmeasured, first assessment
/// verifies or instantly re-seeds from the real age.
fn backfill_seed_entries(outbox: &MailboxOutboxBook, entries: &mut Vec<SeedEntry>) -> bool {
    let mut added = false;
    for entry in &outbox.entries {
        if !entries.iter().any(|e| e.message_id == entry.message_id) {
            entries.push(SeedEntry {
                message_id: entry.message_id,
                to_peer: entry.to_peer.clone(),
                last_seq: entry.last_seq,
                last_published_millis: entry.last_published_millis,
                expires_millis: entry.expires_millis,
                records: Vec::new(),
            });
            added = true;
        }
    }
    added
}

/// Drop seed + health for deposits no longer in the
/// outbox, so health never counts ghosts.
fn prune_seed_and_health(
    outbox: &MailboxOutboxBook,
    entries: &mut Vec<SeedEntry>,
    health: &mut StorageHealthBook,
) -> bool {
    let before = entries.len() + health.records.len();
    entries.retain(|e| outbox.contains(e.message_id));
    health.retain_seeded(entries);
    entries.len() + health.records.len() != before
}

fn retire_deposit(
    outbox: &mut MailboxOutboxBook,
    entries: &mut Vec<SeedEntry>,
    health: &mut StorageHealthBook,
    message_id: Uuid,
) {
    outbox.remove(message_id);
    entries.retain(|e| e.message_id != message_id);
    health.remove(message_id);
}

/// Whether `message_id` is already published to the DHT
/// mailbox (the flush must not fail it on the short online
/// retry window while the mailbox copy is live).
pub(crate) fn is_published(state: &AppState, message_id: Uuid) -> bool {
    load_outbox(state).contains(message_id)
}

/// Live storage-health aggregate for the constellation
/// line, from the encrypted seed + health books.
pub(crate) fn storage_summary(state: &AppState) -> StorageHealthSummary {
    summarise(&load_seed_entries(state), &load_health(state))
}

/// Keeper environment from platform facts: known-offline
/// waits, unknown network counts as online (the DHT
/// operation reports failure honestly), DHT-off waits.
fn keeper_env(state: &AppState) -> StorageCheckEnv {
    let facts = crate::android::call_platform_facts();
    StorageCheckEnv {
        online: facts.network_kind_code != 4,
        dht_enabled: state.dht_enabled(),
    }
}

/// Publish a queued direct message to the recipient's DHT
/// mailbox and register it with the storage keeper.
/// Returns true when at least one DHT node stored every
/// item. No-op (false) with DHT off, without a session
/// secret, for non-direct conversations, or when all
/// manifest slots for this contact are in flight.
pub(crate) async fn publish_queued(
    state: &Arc<AppState>,
    message: &Message,
    peer_id: &str,
) -> bool {
    if !state.dht_enabled() || is_blocked(state, peer_id) {
        return false;
    }
    let direct = state
        .store
        .list_conversations()
        .unwrap_or_default()
        .iter()
        .any(|conversation| {
            conversation.id == message.conversation_id.to_string() && conversation.kind == "direct"
        });
    if !direct {
        return false;
    }
    let Ok(secret) = state.session.session_handshake_hash(peer_id) else {
        return false;
    };
    let now = now_millis();
    let mut book = load_outbox(state);
    if let Some(entry) = book.entries.iter().find(|e| e.message_id == message.id) {
        if !entry.republish_due(now) {
            // Already on the DHT; the keeper owns refresh.
            // Backfill its seed entry if it predates the
            // keeper, so it is actually kept seeded.
            let mut seed_entries = load_seed_entries(state);
            if backfill_seed_entries(&book, &mut seed_entries) {
                save_seed_entries(state, &seed_entries);
            }
            return true;
        }
    }
    let Some(slot) = book
        .entries
        .iter()
        .find(|e| e.message_id == message.id)
        .map(|e| e.slot)
        .or_else(|| book.free_slot(peer_id))
    else {
        info!(
            "dht mailbox slots full for {peer_id}; message {} stays queued",
            message.id
        );
        return false;
    };
    // Media messages deposit the real bytes, streamed
    // from the local file (header prefix + bytes); text
    // deposits the sealed envelope. A media message whose
    // bytes are missing/changed deposits nothing — never
    // an envelope-only pointer marked delivered later.
    // Bulk battery/network deferral holds a big media
    // deposit for better conditions, like the live path.
    let record = state
        .store
        .get_message(&message.id.to_string())
        .ok()
        .flatten();
    let media_record = record
        .as_ref()
        .and_then(|r| r.media_id.as_ref())
        .and_then(|id| state.store.get_media(id).ok().flatten());
    let (kind, payload, media_source, mut reader): (
        MailboxPayloadKind,
        Vec<u8>,
        Option<MailboxMediaSource>,
        Box<dyn std::io::Read>,
    ) = if let Some(media) = media_record {
        if state.bulk_deferred(media.size_bytes) {
            info!(
                "dht mailbox media {} ({} bytes) bulk-deferred; stays queued",
                message.id, media.size_bytes
            );
            return false;
        }
        let Some(local_path) = media.local_path.clone() else {
            warn!(
                "dht mailbox media {} has no local bytes; not depositing a pointer",
                message.id
            );
            return false;
        };
        let Ok(mut file) = std::fs::File::open(&local_path) else {
            warn!("dht mailbox media {} local file unreadable", message.id);
            return false;
        };
        let size_ok = file.metadata().map(|m| m.len()).ok() == Some(media.size_bytes);
        let hash_ok = aether_crypto::blake3_hex_reader(&mut file)
            .map(|hash| hash == media.blake3_hex)
            .unwrap_or(false);
        if !size_ok || !hash_ok {
            warn!(
                "dht mailbox media {} local file size/hash mismatch; not depositing",
                message.id
            );
            return false;
        }
        use std::io::{Seek, SeekFrom};
        if file.seek(SeekFrom::Start(0)).is_err() {
            return false;
        }
        let header = MediaMailboxHeader {
            transfer_id: message.id,
            file_name: media
                .file_name
                .clone()
                .unwrap_or_else(|| "file".to_string()),
            media_kind: record
                .as_ref()
                .map_or_else(|| media.kind.clone(), |r| r.kind.clone()),
            conversation_id: message.conversation_id.to_string(),
            size_bytes: media.size_bytes,
            blake3_hex: media.blake3_hex.clone(),
            view_once: crate::view_once_app::suppress_thumbnail(state, &message.id.to_string()),
            expires_at_millis: record.as_ref().and_then(|r| r.expires_at_millis),
            reply_to: record.as_ref().and_then(|r| r.reply_to.clone()),
            forwarded_from: record.as_ref().and_then(|r| r.forwarded_from.clone()),
            sent_millis: record
                .as_ref()
                .map_or(message.sent_millis, |r| r.sent_millis),
        };
        let Ok(reader) = MediaMailboxReader::new(&header, file) else {
            warn!("dht mailbox media {} header invalid", message.id);
            return false;
        };
        (
            MailboxPayloadKind::MediaBytes,
            Vec::new(),
            Some(MailboxMediaSource { local_path, header }),
            Box::new(reader),
        )
    } else if record.as_ref().is_some_and(|r| r.media_id.is_some()) {
        warn!(
            "dht mailbox media {} record missing; not depositing a pointer",
            message.id
        );
        return false;
    } else {
        let envelope = Envelope::for_message(state.local_peer_id.clone(), message.clone());
        let Ok(payload) = serde_json::to_vec(&envelope) else {
            return false;
        };
        let reader: Box<dyn std::io::Read> = Box::new(std::io::Cursor::new(payload.clone()));
        (MailboxPayloadKind::Envelope, payload, None, reader)
    };
    let epoch = mailbox_epoch(now);
    // Republish never extends the promised expiry.
    let ttl = book
        .entries
        .iter()
        .find(|e| e.message_id == message.id)
        .map_or(DEFAULT_MAILBOX_TTL_MILLIS, |e| {
            e.expires_millis.saturating_sub(now)
        });
    if ttl == 0 {
        return false;
    }
    let Some(dht) = rendezvous_app::dht_client(state) else {
        return false;
    };
    let last_seq = book
        .entries
        .iter()
        .find(|e| e.message_id == message.id)
        .map_or(0, |e| e.last_seq);
    // Streaming deposit: chained segment manifests, u32
    // indexes, no payload cap, bounded RAM at any size.
    match publish_payload_streaming(
        &dht,
        MailboxStreamingDeposit {
            secret: &secret,
            from_peer: &state.local_peer_id,
            to_peer: peer_id,
            slot,
            message_id: message.id,
            kind,
            now_millis: now,
            ttl_millis: ttl,
            last_seq,
        },
        &mut *reader,
    )
    .await
    {
        Ok((receipt, seq, manifest)) if receipt.min_stored_at >= 1 => {
            let expires_millis =
                manifest.map_or_else(|| now.saturating_add(ttl), |m| m.expires_millis);
            info!(
                "dht mailbox published {} for {peer_id}: {} items, min stored_at {}",
                message.id, receipt.items, receipt.min_stored_at
            );
            let entry = MailboxOutboxEntry {
                to_peer: peer_id.to_string(),
                message_id: message.id,
                slot,
                epoch,
                last_seq: seq,
                last_published_millis: now,
                expires_millis,
                payload,
                kind,
                media: media_source,
            };
            // Register with the keeper in the same encrypted
            // persist as the outbox.
            let mut seed_entries = load_seed_entries(state);
            upsert_seed_entry(&mut seed_entries, SeedEntry::from_outbox(&entry, &receipt));
            let mut health = load_health(state);
            let record = health.entry_mut(message.id);
            record.min_stored_at = Some(receipt.min_stored_at);
            record.missing_chunks = 0;
            record.last_checked_millis = Some(now);
            book.upsert(entry);
            persist_sender_books(state, &book, &seed_entries, &health);
            true
        }
        Ok((receipt, _, _)) => {
            warn!(
                "dht mailbox publish for {} stored nowhere (min stored_at {})",
                message.id, receipt.min_stored_at
            );
            false
        }
        Err(e) => {
            warn!("dht mailbox publish failed for {}: {e}", message.id);
            false
        }
    }
}

fn session_peers(state: &AppState) -> Vec<String> {
    let mut peers: Vec<String> = state
        .known_peers
        .lock()
        .map(|guard| guard.keys().cloned().collect())
        .unwrap_or_default();
    if let Ok(guard) = state.chat_peer.lock() {
        for peer in guard.values() {
            if !peers.contains(peer) {
                peers.push(peer.clone());
            }
        }
    }
    peers.retain(|peer| {
        peer != &state.local_peer_id && !is_blocked(state, peer) && state.session.has_session(peer)
    });
    peers
}

/// Poll manifest slots, retire acked/expired deposits, run
/// the storage keeper tick (verify + instant re-seed), and
/// fetch incoming deposits. Throttled to
/// [`MAILBOX_POLL_INTERVAL_MILLIS`], spawned off the node
/// loop, no-op with DHT discovery off. Call every node
/// tick.
pub(crate) async fn poll(state: &Arc<AppState>) {
    if !state.dht_enabled() {
        return;
    }
    let now = now_millis();
    let last = LAST_POLL_MILLIS.load(Ordering::SeqCst);
    if now.saturating_sub(last) < MAILBOX_POLL_INTERVAL_MILLIS {
        return;
    }
    if LAST_POLL_MILLIS
        .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let Some(dht) = rendezvous_app::dht_client(&state) else {
            return;
        };
        maintain_outbox(&state, &dht).await;
        keeper_tick(&state, &dht).await;
        fetch_incoming(&state, &dht).await;
    });
}

fn mark_message_outcome(state: &AppState, message_id: Uuid, status: &str) {
    if let Ok(Some(record)) = state.store.get_message(&message_id.to_string()) {
        if record.status == "queued" {
            crate::set_message_status(state, &record, status);
        }
    }
}

/// Retire acked (tombstone) and expired deposits. Refresh
/// is the keeper tick's job — this pass only reads
/// manifest slots, so an ack is honoured before any
/// re-seed could resurrect a delivered deposit.
async fn maintain_outbox(state: &Arc<AppState>, dht: &aether_p2p::RendezvousDht) {
    let now = now_millis();
    let mut book = load_outbox(state);
    let mut seed_entries = load_seed_entries(state);
    let mut health = load_health(state);
    let mut changed = backfill_seed_entries(&book, &mut seed_entries);
    changed |= prune_seed_and_health(&book, &mut seed_entries, &mut health);
    if book.entries.is_empty() {
        if changed {
            persist_sender_books(state, &book, &seed_entries, &health);
        }
        return;
    }
    for entry in book.entries.clone() {
        if entry.is_expired(now) {
            retire_deposit(&mut book, &mut seed_entries, &mut health, entry.message_id);
            changed = true;
            mark_message_outcome(state, entry.message_id, "failed");
            warn!(
                "dht mailbox entry {} expired unacked; marked failed",
                entry.message_id
            );
            continue;
        }
        let Ok(secret) = state.session.session_handshake_hash(&entry.to_peer) else {
            continue;
        };
        let slot_state = read_manifest_slot(
            dht,
            &secret,
            &state.local_peer_id,
            &entry.to_peer,
            entry.epoch,
            entry.slot,
            now,
            LOOKUP_TIMEOUT,
        )
        .await;
        if let ManifestSlotState::Tombstone { message_id } = slot_state {
            if message_id == entry.message_id {
                retire_deposit(&mut book, &mut seed_entries, &mut health, entry.message_id);
                changed = true;
                mark_message_outcome(state, entry.message_id, "delivered");
                info!("dht mailbox ack for {}", entry.message_id);
            }
        }
    }
    if changed {
        persist_sender_books(state, &book, &seed_entries, &health);
    }
}

/// One storage-keeper round over every seeded deposit:
/// assess, verify, instantly re-seed missing/thin/ageing
/// copies, persist outbox + seed + health encrypted after
/// each deposit. Runs inside the mailbox poll (once a
/// minute); `assess` decides what is due, so a healthy
/// deposit costs no DHT traffic most ticks.
async fn keeper_tick(state: &Arc<AppState>, dht: &aether_p2p::RendezvousDht) {
    let now = now_millis();
    let mut book = load_outbox(state);
    let mut seed_entries = load_seed_entries(state);
    let mut health = load_health(state);
    let mut changed = backfill_seed_entries(&book, &mut seed_entries);
    changed |= prune_seed_and_health(&book, &mut seed_entries, &mut health);
    if seed_entries.is_empty() {
        if changed {
            persist_sender_books(state, &book, &seed_entries, &health);
        }
        return;
    }
    let env = keeper_env(state);
    let due = dht_storage_health_app::due_actions(&seed_entries, &health, env, now);
    for (message_id, action) in due {
        let Some(outbox_index) = book.entries.iter().position(|e| e.message_id == message_id)
        else {
            continue;
        };
        if action == StorageAction::Expired {
            retire_deposit(&mut book, &mut seed_entries, &mut health, message_id);
            mark_message_outcome(state, message_id, "failed");
            warn!("dht mailbox keeper: {message_id} expired unacked; marked failed");
            persist_sender_books(state, &book, &seed_entries, &health);
            changed = false;
            continue;
        }
        let peer_id = book.entries[outbox_index].to_peer.clone();
        let Ok(secret) = state.session.session_handshake_hash(&peer_id) else {
            continue;
        };
        // Ack guard immediately before the keeper round: a
        // tombstone (or another deposit now holding the
        // slot) must never be re-seeded over.
        let (epoch, slot) = (
            book.entries[outbox_index].epoch,
            book.entries[outbox_index].slot,
        );
        match read_manifest_slot(
            dht,
            &secret,
            &state.local_peer_id,
            &peer_id,
            epoch,
            slot,
            now,
            LOOKUP_TIMEOUT,
        )
        .await
        {
            ManifestSlotState::Tombstone { message_id: acked } if acked == message_id => {
                retire_deposit(&mut book, &mut seed_entries, &mut health, message_id);
                mark_message_outcome(state, message_id, "delivered");
                info!("dht mailbox keeper: ack for {message_id}; seeding stopped");
                persist_sender_books(state, &book, &seed_entries, &health);
                changed = false;
                continue;
            }
            ManifestSlotState::Manifest(manifest) if manifest.message_id != message_id => {
                warn!(
                    "dht mailbox keeper: slot for {message_id} now holds {}; not re-seeding over it",
                    manifest.message_id
                );
                continue;
            }
            _ => {}
        }
        let Some(seed_index) = seed_entries.iter().position(|e| e.message_id == message_id) else {
            continue;
        };
        health.entry_mut(message_id);
        let Some(health_index) = health
            .records
            .iter()
            .position(|r| r.message_id == message_id)
        else {
            continue;
        };
        let outcome = ensure_seeded(
            dht,
            &secret,
            &state.local_peer_id,
            &mut book.entries[outbox_index],
            &mut seed_entries[seed_index],
            &mut health.records[health_index],
            env,
            now,
        )
        .await;
        match outcome {
            Ok(performed) => info!("dht mailbox keeper: {message_id} {action:?} -> {performed:?}"),
            Err(e) => warn!("dht mailbox keeper round for {message_id} failed: {e}"),
        }
        // Persist after every deposit: a crash mid-tick
        // must not lose a re-seed's seq/stamps or health.
        persist_sender_books(state, &book, &seed_entries, &health);
        changed = false;
    }
    if changed {
        persist_sender_books(state, &book, &seed_entries, &health);
    }
}

async fn fetch_incoming(state: &Arc<AppState>, dht: &aether_p2p::RendezvousDht) {
    let now = now_millis();
    let epoch = mailbox_epoch(now);
    let mut inbox = load_inbox(state);
    inbox.prune(now);
    let mut inbox_changed = false;
    let mut messages_changed = false;
    for peer in session_peers(state) {
        let Ok(secret) = state.session.session_handshake_hash(&peer) else {
            continue;
        };
        for check_epoch in [epoch, epoch.saturating_sub(1)] {
            for slot in 0..MANIFEST_SLOTS {
                let slot_state = read_manifest_slot(
                    dht,
                    &secret,
                    &peer,
                    &state.local_peer_id,
                    check_epoch,
                    slot,
                    now,
                    LOOKUP_TIMEOUT,
                )
                .await;
                let ManifestSlotState::Manifest(manifest) = slot_state else {
                    continue;
                };
                if inbox.contains(manifest.message_id)
                    || state
                        .store
                        .get_message(&manifest.message_id.to_string())
                        .ok()
                        .flatten()
                        .is_some()
                {
                    let _ = ack_manifest_slot(
                        dht,
                        &secret,
                        &peer,
                        &state.local_peer_id,
                        check_epoch,
                        slot,
                        manifest.message_id,
                        now,
                    )
                    .await;
                    continue;
                }
                // Media bytes stream to a spool file (RAM
                // never scales with file size); small kinds
                // fetch in memory as before. Only a
                // successful ingest records dedupe + acks:
                // acking a failed ingest would lose mail
                // nobody received.
                let ingested = if manifest.kind == MailboxPayloadKind::MediaBytes {
                    fetch_and_ingest_media(state, dht, &secret, &peer, check_epoch, &manifest).await
                } else {
                    match fetch_payload(
                        dht,
                        &secret,
                        &peer,
                        &state.local_peer_id,
                        check_epoch,
                        &manifest,
                        LOOKUP_TIMEOUT,
                    )
                    .await
                    {
                        Ok(Some(payload)) => Some(ingest(state, &peer, manifest.kind, &payload)),
                        Ok(None) => {
                            info!(
                                "dht mailbox manifest {} from {peer} has missing chunks; retry next poll",
                                manifest.message_id
                            );
                            None
                        }
                        Err(e) => {
                            warn!("dht mailbox fetch from {peer} failed: {e}");
                            None
                        }
                    }
                };
                if let Some(true) = ingested {
                    messages_changed = true;
                    inbox.record(manifest.message_id, now);
                    inbox_changed = true;
                    let _ = ack_manifest_slot(
                        dht,
                        &secret,
                        &peer,
                        &state.local_peer_id,
                        check_epoch,
                        slot,
                        manifest.message_id,
                        now,
                    )
                    .await;
                }
            }
        }
    }
    if inbox_changed {
        save_inbox(state, &inbox);
    }
    if messages_changed {
        if let Some(weak) = app_weak() {
            refresh_messages_from_event_loop(state, &weak);
        }
    }
}

/// Fetch one media-bytes deposit streaming into a spool
/// file under `incoming/`, then ingest from disk.
/// `None` = missing chunks / transport failure (retry
/// next poll, no ack); `Some(false)` = fetched but
/// rejected; `Some(true)` = ingested (caller acks).
async fn fetch_and_ingest_media(
    state: &Arc<AppState>,
    dht: &aether_p2p::RendezvousDht,
    secret: &[u8; 32],
    peer: &str,
    epoch: u64,
    manifest: &aether_messaging::dht_mailbox::MailboxManifest,
) -> Option<bool> {
    let dir = state.data_dir.join("incoming");
    if std::fs::create_dir_all(&dir).is_err() {
        return None;
    }
    let spool = dir.join(format!("mailbox-{}.spool", manifest.message_id));
    // A stale spool from a crashed fetch is replaced; the
    // manifest hash chain re-verifies every segment.
    let _ = std::fs::remove_file(&spool);
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&spool)
    {
        Ok(file) => file,
        Err(e) => {
            warn!("dht mailbox media spool create failed: {e}");
            return None;
        }
    };
    let fetched = fetch_payload_to_writer(
        dht,
        secret,
        peer,
        &state.local_peer_id,
        epoch,
        manifest,
        LOOKUP_TIMEOUT,
        &mut file,
    )
    .await;
    drop(file);
    let result = match fetched {
        Ok(Some(written)) if written == manifest.payload_len => {
            Some(ingest_media_spool(state, peer, manifest, &spool))
        }
        Ok(Some(written)) => {
            warn!(
                "dht mailbox media {} size mismatch: wrote {written}, manifest {}",
                manifest.message_id, manifest.payload_len
            );
            Some(false)
        }
        Ok(None) => {
            info!(
                "dht mailbox media {} from {peer} has missing chunks; retry next poll",
                manifest.message_id
            );
            None
        }
        Err(e) => {
            warn!("dht mailbox media fetch from {peer} failed: {e}");
            None
        }
    };
    let _ = std::fs::remove_file(&spool);
    result
}

/// Ingest a fetched media spool: parse + validate the
/// header prefix, then hand the byte range to the same
/// hash-verify/finalize path a live transfer uses.
/// Disappearing media already expired is consumed
/// (acked) without creating a row nobody may see.
fn ingest_media_spool(
    state: &Arc<AppState>,
    peer: &str,
    manifest: &aether_messaging::dht_mailbox::MailboxManifest,
    spool: &std::path::Path,
) -> bool {
    let Ok(mut file) = std::fs::File::open(spool) else {
        return false;
    };
    let Ok((header, offset)) = read_media_mailbox_header(&mut file) else {
        warn!(
            "dht mailbox media {} from {peer} has a malformed header",
            manifest.message_id
        );
        return false;
    };
    if header.transfer_id != manifest.message_id
        || offset.saturating_add(header.size_bytes) != manifest.payload_len
    {
        warn!(
            "dht mailbox media {} header/manifest mismatch; refused",
            manifest.message_id
        );
        return false;
    }
    if header
        .expires_at_millis
        .is_some_and(|expiry| expiry <= now_millis())
    {
        info!(
            "dht mailbox media {} already expired; consumed without a row",
            manifest.message_id
        );
        return true;
    }
    let changed = crate::ingest_mailbox_media(state, peer, &header, spool, offset);
    if changed {
        if let Ok(conversation_id) = Uuid::parse_str(&header.conversation_id) {
            crate::push::notify_for_incoming_message(state, conversation_id, peer, None);
        }
        info!(
            "dht mailbox media {} ingested from {peer}: {} bytes",
            manifest.message_id, header.size_bytes
        );
    }
    changed
}

fn ingest(state: &Arc<AppState>, peer: &str, kind: MailboxPayloadKind, payload: &[u8]) -> bool {
    match kind {
        MailboxPayloadKind::Envelope => {
            let Ok(envelope) = serde_json::from_slice::<Envelope>(payload) else {
                warn!("dht mailbox envelope from {peer} is malformed");
                return false;
            };
            match state.session.handle_envelope(peer, envelope) {
                Ok(handled) => {
                    if let Some(message) = handled.message {
                        let conversation_id = message.conversation_id;
                        ensure_conversation(state, &conversation_id.to_string(), peer);
                        bump_unread(state, conversation_id);
                        touch_conversation(state, conversation_id);
                        unarchive_on_message(state, conversation_id);
                        crate::push::notify_for_incoming_message(
                            state,
                            conversation_id,
                            peer,
                            None,
                        );
                    }
                    info!("dht mailbox message ingested from {peer}");
                    true
                }
                Err(e) => {
                    warn!("dht mailbox envelope from {peer} rejected: {e}");
                    false
                }
            }
        }
        MailboxPayloadKind::MediaBytes => {
            // Bytes never take the in-memory path; fetch
            // streams them to a spool (see
            // `fetch_and_ingest_media`).
            warn!("dht mailbox media bytes from {peer} reached in-memory ingest; refused");
            false
        }
        MailboxPayloadKind::MediaPointer => {
            info!(
                "dht mailbox media pointer from {peer}: {} bytes",
                payload.len()
            );
            false
        }
        MailboxPayloadKind::SosFrame => {
            // SOS deposit: same verify/dedupe/banner/
            // notification/relay path as the live mesh.
            // `peer` is the depositing peer — the ack-return
            // parent if this alert is relayed/acked onward.
            let Some(frame) = parse_sos_mailbox_payload(payload) else {
                warn!("dht mailbox SOS payload from {peer} is malformed or non-SOS");
                return false;
            };
            let Some(weak) = app_weak() else {
                warn!("dht mailbox SOS from {peer}: no UI handle yet; retry next poll");
                return false;
            };
            let handled = sos_app::handle_frame(state, &weak, peer, &frame);
            info!("dht mailbox SOS frame from {peer} handled={handled}");
            handled
        }
        MailboxPayloadKind::StoryFrame => {
            // Story deposits are owned by the story DHT poll;
            // the generic mailbox fetch only logs them.
            info!(
                "dht mailbox story frame from {peer}: {} bytes (story poll owns ingest)",
                payload.len()
            );
            false
        }
    }
}

/// Deterministic deposit id for an SOS frame to one
/// recipient: identical re-deposits (send + relay seeing
/// the same frame) dedupe against the outbox instead of
/// burning another manifest slot.
fn sos_deposit_id(frame: &CustomFrame, recipient: &str) -> Uuid {
    let mut material = b"aether sos dht deposit v1".to_vec();
    material.extend_from_slice(frame.kind.as_bytes());
    material.push(0);
    material.extend_from_slice(frame.payload_json.as_bytes());
    material.push(0);
    material.extend_from_slice(recipient.as_bytes());
    let hex = aether_crypto::blake3_hex(&material);
    let mut bytes = [0u8; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    Uuid::from_bytes(bytes)
}

/// Deposit an SOS frame on each recipient's pairwise DHT
/// mailbox, kept seeded by the storage keeper until the
/// tombstone ack or the alert's own expiry. Eligible =
/// DHT on, not blocked, established session (pairwise
/// secret), SOS still live. Publishing runs on the app
/// runtime per recipient; the return count is eligibility,
/// not stored proof — a deposit that stores nowhere is
/// still registered with `min_stored_at = 0` so the keeper
/// instantly re-seeds it, and the health line says so.
pub(crate) fn deposit_sos(
    state: &Arc<AppState>,
    frame: &CustomFrame,
    recipients: &[String],
    expires_millis: u64,
) -> usize {
    let now = now_millis();
    if !state.dht_enabled() || sos_deposit_ttl_millis(expires_millis, now).is_none() {
        return 0;
    }
    let Some(payload) = sos_mailbox_payload(frame) else {
        return 0;
    };
    let mut eligible = 0_usize;
    for recipient in recipients {
        if recipient == &state.local_peer_id
            || is_blocked(state, recipient)
            || !state.session.has_session(recipient)
        {
            continue;
        }
        eligible += 1;
        let state = state.clone();
        let payload = payload.clone();
        let recipient = recipient.clone();
        let message_id = sos_deposit_id(frame, &recipient);
        state.runtime.spawn(async move {
            deposit_sos_one(&state, message_id, &recipient, payload, expires_millis).await;
        });
    }
    eligible
}

async fn deposit_sos_one(
    state: &Arc<AppState>,
    message_id: Uuid,
    recipient: &str,
    payload: Vec<u8>,
    expires_millis: u64,
) {
    let now = now_millis();
    let Some(ttl) = sos_deposit_ttl_millis(expires_millis, now) else {
        return;
    };
    let Ok(secret) = state.session.session_handshake_hash(recipient) else {
        return;
    };
    let book = load_outbox(state);
    if book.contains(message_id) {
        info!("dht mailbox SOS deposit {message_id} for {recipient} already in flight; deduped");
        return;
    }
    let Some(slot) = book.free_slot(recipient) else {
        warn!("dht mailbox SOS slots full for {recipient}; deposit {message_id} not seeded");
        return;
    };
    let epoch = mailbox_epoch(now);
    let Some(dht) = rendezvous_app::dht_client(state) else {
        return;
    };
    // Streaming publish (chained, uncapped); stored-nowhere
    // and transport failure both register with
    // min_stored_at = 0 for instant keeper re-seed (an SOS
    // must not silently vanish).
    let mut reader = std::io::Cursor::new(payload.as_slice());
    let (receipt, seq, published_millis, expires_millis) = match publish_payload_streaming(
        &dht,
        MailboxStreamingDeposit {
            secret: &secret,
            from_peer: &state.local_peer_id,
            to_peer: recipient,
            slot,
            message_id,
            kind: SOS_MAILBOX_KIND,
            now_millis: now,
            ttl_millis: ttl,
            last_seq: 0,
        },
        &mut reader,
    )
    .await
    {
        Ok((receipt, seq, manifest)) => {
            let published = if receipt.min_stored_at >= 1 { now } else { 0 };
            let expires = manifest.map_or_else(|| now.saturating_add(ttl), |m| m.expires_millis);
            (Some(receipt), seq, published, expires)
        }
        Err(e) => {
            warn!("dht mailbox SOS publish for {recipient} failed: {e}; keeper will re-seed");
            (None, 0, 0, now.saturating_add(ttl))
        }
    };
    let min_stored_at = receipt.as_ref().map_or(0, |r| r.min_stored_at);
    let entry = MailboxOutboxEntry {
        to_peer: recipient.to_string(),
        message_id,
        slot,
        epoch,
        last_seq: seq,
        last_published_millis: published_millis,
        expires_millis,
        payload,
        kind: SOS_MAILBOX_KIND,
        media: None,
    };
    // Merge into freshly loaded books (parallel deposits /
    // keeper tick may have persisted meanwhile), then one
    // encrypted persist of outbox + seed + health.
    let mut book = load_outbox(state);
    if book.contains(message_id) {
        return;
    }
    let mut seed_entries = load_seed_entries(state);
    let seed_entry = match &receipt {
        Some(receipt) => SeedEntry::from_outbox(&entry, receipt),
        None => SeedEntry {
            message_id,
            to_peer: recipient.to_string(),
            last_seq: seq,
            last_published_millis: 0,
            expires_millis: entry.expires_millis,
            records: Vec::new(),
        },
    };
    upsert_seed_entry(&mut seed_entries, seed_entry);
    let mut health = load_health(state);
    let record = health.entry_mut(message_id);
    record.min_stored_at = Some(min_stored_at);
    record.missing_chunks = if min_stored_at == 0 { 1 } else { 0 };
    record.last_checked_millis = Some(now);
    book.upsert(entry);
    persist_sender_books(state, &book, &seed_entries, &health);
    info!(
        "dht mailbox SOS deposit {message_id} for {recipient}: min stored_at {min_stored_at}, keeper seeding until ack/expiry"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outbox_entry(id: u128) -> MailboxOutboxEntry {
        MailboxOutboxEntry {
            to_peer: "bob".into(),
            message_id: Uuid::from_u128(id),
            slot: 0,
            epoch: 1,
            last_seq: 7,
            last_published_millis: 1_000,
            expires_millis: 2_000,
            payload: b"envelope".to_vec(),
            kind: MailboxPayloadKind::Envelope,
            media: None,
        }
    }

    #[test]
    fn backfill_registers_legacy_deposits_with_keeper() {
        let mut book = MailboxOutboxBook::default();
        book.upsert(outbox_entry(1));
        book.upsert(outbox_entry(2));
        let mut entries: Vec<SeedEntry> = Vec::new();
        assert!(backfill_seed_entries(&book, &mut entries));
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].last_seq, 7);
        assert_eq!(entries[0].last_published_millis, 1_000);
        assert!(entries[0].records.is_empty());
        assert_eq!(entries[0].min_stored_at(), None);
        assert!(!backfill_seed_entries(&book, &mut entries));
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn retire_and_prune_drop_seed_and_health() {
        let mut book = MailboxOutboxBook::default();
        book.upsert(outbox_entry(1));
        let mut entries: Vec<SeedEntry> = Vec::new();
        backfill_seed_entries(&book, &mut entries);
        let mut health = StorageHealthBook::default();
        health.entry_mut(Uuid::from_u128(1)).min_stored_at = Some(5);
        health.entry_mut(Uuid::from_u128(99)).min_stored_at = Some(1);
        assert!(prune_seed_and_health(&book, &mut entries, &mut health));
        assert_eq!(health.records.len(), 1);
        retire_deposit(&mut book, &mut entries, &mut health, Uuid::from_u128(1));
        assert!(book.entries.is_empty());
        assert!(entries.is_empty());
        assert!(health.records.is_empty());
        assert_eq!(summarise(&entries, &health).waiting, 0);
    }

    #[test]
    fn upsert_seed_entry_replaces_never_duplicates() {
        let mut entries: Vec<SeedEntry> = Vec::new();
        let mut entry = SeedEntry {
            message_id: Uuid::from_u128(1),
            to_peer: "bob".into(),
            last_seq: 1,
            last_published_millis: 100,
            expires_millis: 200,
            records: Vec::new(),
        };
        upsert_seed_entry(&mut entries, entry.clone());
        entry.last_seq = 2;
        entry.last_published_millis = 150;
        upsert_seed_entry(&mut entries, entry);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].last_seq, 2);
    }
}
