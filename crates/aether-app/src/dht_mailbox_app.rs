//! DHT mailbox app wiring: instant send, seen when the
//! recipient next comes online, no server and no peer
//! custody (core: `aether_messaging::dht_mailbox`), kept
//! seeded by the DHT storage check helper (core:
//! `aether_messaging::dht_storage_check`).
//!
//! Owner directive (2026-12-19, latest): the public DHT
//! mailbox and its expiry auto-seed helper are preserved;
//! only peer-custody offline delivery is removed. This
//! module is restored over the earlier online-only
//! tombstone.
//!
//! - Send path: when the live flush cannot reach the peer
//!   (no address, dial failure, timeout), the sealed
//!   envelope is published as encrypted BEP 44 chunks on
//!   the public mainline DHT. The message stays `queued`
//!   locally: direct delivery may still win, the recipient
//!   dedupes by message id, and the tombstone ack marks it
//!   delivered.
//! - Keeper: every publish also records a [`SeedEntry`]
//!   (per-record storage receipts) and a [`StorageHealth`]
//!   record. Outbox, seed entries and health all persist
//!   in the encrypted store (`put_app_state`, AEAD under
//!   the store key — the outbox holds the plaintext
//!   envelope payload for re-sealing, so it must never sit
//!   in a plaintext side file). Each node-loop poll runs
//!   the keeper tick: due entries (missing/thin/ageing
//!   copies, expiry near) are verified and instantly
//!   re-seeded via `ensure_seeded`, then all three books
//!   are persisted again encrypted.
//! - SOS path: `deposit_sos` deposits an SOS alert /
//!   cancel / ack for trusted-circle members the live mesh
//!   did not reach (same keeper seeding); a fetched SOS
//!   frame goes to the live SOS handler unchanged.
//! - Receive path: while online, manifest slots of every
//!   session peer are polled once a minute (current +
//!   previous epoch). A fetched envelope goes through the
//!   exact session ingest the live path uses, then the
//!   slot is tombstoned as the delivery ack.
//! - Maintenance: ack tombstones retire the deposit
//!   (delivered); expired unacked entries mark the message
//!   failed — honestly, never as delivered. Ack/expire
//!   also drop the seed + health records, so the
//!   constellation health line never counts ghosts.
//!
//! Honest limits live in the core modules: DHT retention
//! is best-effort (hours without re-seeding; the keeper
//! only runs while this app is online periodically),
//! media bytes stay off the DHT (pointer only), payloads
//! over the core cap are refused at seal time, and
//! nothing runs with DHT discovery off in Settings.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use aether_messaging::dht_mailbox::{
    DEFAULT_MAILBOX_TTL_MILLIS, MAILBOX_POLL_INTERVAL_MILLIS, MANIFEST_SLOTS, MailboxInboxBook,
    MailboxOutboxBook, MailboxOutboxEntry, MailboxPayloadKind, ManifestSlotState,
    ack_manifest_slot, fetch_payload, mailbox_epoch, publish_payload, read_manifest_slot,
    seal_payload,
};
use aether_messaging::dht_storage_check::{
    SeedEntry, StorageAction, StorageCheckEnv, StorageHealth, StorageHealthBook,
    StorageHealthSummary, ensure_seeded, summarise,
};
use aether_messaging::envelope::{CustomFrame, Envelope};
use aether_messaging::sos_mailbox::{
    SOS_MAILBOX_KIND, parse_sos_mailbox_payload, sos_deposit_ttl_millis, sos_mailbox_payload,
};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, Message, app_weak, bump_unread, dht_storage_health_app, ensure_conversation,
    is_blocked, now_millis, refresh_messages_from_event_loop, rendezvous_app, touch_conversation,
    unarchive_on_message,
};

/// Encrypted-store keys. All three books go through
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

/// Insert or replace the seed entry for its message id.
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

/// Backfill seed entries for outbox deposits published
/// before the keeper existed (or whose seed record was
/// lost): stamps come from the outbox, records start
/// unmeasured, and the keeper's first assessment verifies
/// or instantly re-seeds from the real publish age.
/// Returns whether anything was added.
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

/// Drop seed + health records for deposits no longer in
/// the outbox (acked/expired elsewhere), so health never
/// counts ghosts. Returns whether anything changed.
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

/// Retire one deposit everywhere: outbox, seed, health.
/// The caller marks the message delivered/failed and
/// persists the books.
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
/// line, from the encrypted seed + health books. Counts
/// are measured ones only (see core `summarise`).
pub(crate) fn storage_summary(state: &AppState) -> StorageHealthSummary {
    let entries = load_seed_entries(state);
    let health = load_health(state);
    summarise(&entries, &health)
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
/// secret, for non-direct conversations, when the sealed
/// envelope exceeds the mailbox payload cap, or when all
/// manifest slots for this contact are in flight (the
/// message stays queued and a later flush retries).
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
            // Still backfill its seed entry if this deposit
            // predates the keeper, so it is actually kept.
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
    let envelope = Envelope::for_message(state.local_peer_id.clone(), message.clone());
    let Ok(payload) = serde_json::to_vec(&envelope) else {
        return false;
    };
    let epoch = mailbox_epoch(now);
    // A republish of an existing deposit must never extend
    // the expiry the recipient was promised; only a fresh
    // deposit gets the full TTL.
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
    let sealed = match seal_payload(
        &secret,
        &state.local_peer_id,
        peer_id,
        slot,
        epoch,
        message.id,
        MailboxPayloadKind::Envelope,
        &payload,
        now,
        ttl,
    ) {
        Ok(sealed) => sealed,
        Err(e) => {
            warn!("dht mailbox seal failed for {}: {e}", message.id);
            return false;
        }
    };
    let Some(dht) = rendezvous_app::dht_client(state) else {
        return false;
    };
    let last_seq = book
        .entries
        .iter()
        .find(|e| e.message_id == message.id)
        .map_or(0, |e| e.last_seq);
    match publish_payload(
        &dht,
        &secret,
        &state.local_peer_id,
        peer_id,
        &sealed,
        last_seq,
        now,
    )
    .await
    {
        Ok((receipt, seq)) if receipt.min_stored_at >= 1 => {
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
                expires_millis: sealed.manifest.expires_millis,
                payload,
                kind: MailboxPayloadKind::Envelope,
            };
            // Register with the keeper in the same encrypted
            // persist as the outbox: seed entry from the
            // real publish receipt, health measured from it.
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
        Ok((receipt, _)) => {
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

/// Deposit an SOS frame (alert / cancel / ack) on the
/// public DHT mailbox for every recipient the live mesh did
/// not reach, and register each deposit with the storage
/// keeper: the keeper tick verifies the BEP 44 records and
/// instantly re-seeds when a copy is lost or the alert
/// expiry nears, until the recipient fetches it (tombstone
/// ack) or the SOS expires. The recipient sees it the
/// moment they come online, even if the sender is offline
/// by then — no server, no peer custody.
///
/// Returns how many recipients were eligible for a deposit
/// (DHT on, established session, frame fits the mailbox,
/// SOS still live); publishing runs on the app runtime so
/// the SOS send path never waits on DHT round-trips. The
/// count is eligibility, not stored proof — the keeper
/// health line reports measured storage honestly.
pub(crate) fn deposit_sos(
    state: &Arc<AppState>,
    frame: &CustomFrame,
    recipients: &[String],
    expires_millis: u64,
) -> usize {
    if !state.dht_enabled() {
        return 0;
    }
    let now = now_millis();
    let Some(ttl) = sos_deposit_ttl_millis(expires_millis, now) else {
        return 0;
    };
    let Some(payload) = sos_mailbox_payload(frame) else {
        warn!(
            "sos frame {} does not fit the DHT mailbox; live mesh only",
            frame.kind
        );
        return 0;
    };
    let eligible: Vec<String> = recipients
        .iter()
        .filter(|peer| {
            peer.as_str() != state.local_peer_id
                && !is_blocked(state, peer)
                && state.session.session_handshake_hash(peer).is_ok()
        })
        .cloned()
        .collect();
    if eligible.is_empty() {
        return 0;
    }
    let count = eligible.len();
    let state = state.clone();
    state.runtime.spawn(async move {
        for peer in eligible {
            publish_sos_one(&state, &peer, &payload, ttl).await;
        }
    });
    count
}

/// Publish one SOS deposit and register it with the keeper
/// (seed entry from the real receipt + measured health, in
/// the same encrypted persist as the outbox). An identical
/// deposit already in flight for this recipient is left to
/// the keeper instead of duplicated.
async fn publish_sos_one(state: &Arc<AppState>, peer_id: &str, payload: &[u8], ttl: u64) -> bool {
    let Ok(secret) = state.session.session_handshake_hash(peer_id) else {
        return false;
    };
    let now = now_millis();
    let mut book = load_outbox(state);
    if book
        .entries
        .iter()
        .any(|e| e.to_peer == peer_id && e.kind == SOS_MAILBOX_KIND && e.payload == payload)
    {
        return true; // Already deposited; keeper owns refresh.
    }
    let Some(slot) = book.free_slot(peer_id) else {
        info!("dht mailbox slots full for {peer_id}; SOS deposit waits for a free slot");
        return false;
    };
    let deposit_id = Uuid::new_v4();
    let epoch = mailbox_epoch(now);
    let sealed = match seal_payload(
        &secret,
        &state.local_peer_id,
        peer_id,
        slot,
        epoch,
        deposit_id,
        SOS_MAILBOX_KIND,
        payload,
        now,
        ttl,
    ) {
        Ok(sealed) => sealed,
        Err(e) => {
            warn!("sos dht mailbox seal failed for {peer_id}: {e}");
            return false;
        }
    };
    let Some(dht) = rendezvous_app::dht_client(state) else {
        return false;
    };
    match publish_payload(
        &dht,
        &secret,
        &state.local_peer_id,
        peer_id,
        &sealed,
        0,
        now,
    )
    .await
    {
        Ok((receipt, seq)) if receipt.min_stored_at >= 1 => {
            info!(
                "sos dht mailbox deposited {deposit_id} for {peer_id}: {} items, min stored_at {}",
                receipt.items, receipt.min_stored_at
            );
            let entry = MailboxOutboxEntry {
                to_peer: peer_id.to_string(),
                message_id: deposit_id,
                slot,
                epoch,
                last_seq: seq,
                last_published_millis: now,
                expires_millis: sealed.manifest.expires_millis,
                payload: payload.to_vec(),
                kind: SOS_MAILBOX_KIND,
            };
            let mut seed_entries = load_seed_entries(state);
            upsert_seed_entry(&mut seed_entries, SeedEntry::from_outbox(&entry, &receipt));
            let mut health = load_health(state);
            let record = health.entry_mut(deposit_id);
            record.min_stored_at = Some(receipt.min_stored_at);
            record.missing_chunks = 0;
            record.last_checked_millis = Some(now);
            book.upsert(entry);
            persist_sender_books(state, &book, &seed_entries, &health);
            true
        }
        Ok((receipt, _)) => {
            warn!(
                "sos dht mailbox deposit for {peer_id} stored nowhere (min stored_at {}); keeper will retry while the SOS is live",
                receipt.min_stored_at
            );
            // Register the unstored deposit anyway: health
            // records stored-nowhere, so the keeper's next
            // assessment is an instant re-seed, not silence.
            let entry = MailboxOutboxEntry {
                to_peer: peer_id.to_string(),
                message_id: deposit_id,
                slot,
                epoch,
                last_seq: 0,
                last_published_millis: 0,
                expires_millis: sealed.manifest.expires_millis,
                payload: payload.to_vec(),
                kind: SOS_MAILBOX_KIND,
            };
            let mut seed_entries = load_seed_entries(state);
            upsert_seed_entry(&mut seed_entries, SeedEntry::from_outbox(&entry, &receipt));
            let mut health = load_health(state);
            let record = health.entry_mut(deposit_id);
            record.min_stored_at = Some(0);
            record.missing_chunks = 1;
            book.upsert(entry);
            persist_sender_books(state, &book, &seed_entries, &health);
            false
        }
        Err(e) => {
            warn!("sos dht mailbox publish failed for {peer_id}: {e}");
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

/// Mark a queued message's final mailbox outcome.
fn mark_message_outcome(state: &AppState, message_id: Uuid, status: &str) {
    if let Ok(Some(record)) = state.store.get_message(&message_id.to_string()) {
        if record.status == "queued" {
            crate::set_message_status(state, &record, status);
        }
    }
}

/// Retire acked (tombstone) and expired deposits. Refresh
/// itself is the keeper tick's job — this pass only reads
/// manifest slots, so an ack is always honoured before any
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
/// minute); `assess` decides what is actually due, so a
/// healthy deposit costs no DHT traffic most ticks.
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
        // Ack guard, immediately before the keeper round:
        // a tombstone (or another deposit now holding the
        // slot) must never be re-seeded over. The maintain
        // pass already checked this poll; this re-check
        // closes the race where the ack lands between the
        // two passes.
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
        // Health record must exist for ensure_seeded; a
        // backfilled deposit starts unmeasured.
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
            Ok(performed) => {
                info!("dht mailbox keeper: {message_id} {action:?} -> {performed:?}");
            }
            Err(e) => {
                warn!("dht mailbox keeper round for {message_id} failed: {e}");
            }
        }
        // Persist after every deposit: a crash mid-tick
        // must not lose a re-seed's seq/stamps (the next
        // round would re-verify from honest ages anyway,
        // but the health line should never go backwards).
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
                    Ok(Some(payload)) => {
                        if ingest(state, &peer, manifest.kind, &payload) {
                            messages_changed = true;
                        }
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
                    Ok(None) => {
                        info!(
                            "dht mailbox manifest {} from {peer} has missing chunks; retry next poll",
                            manifest.message_id
                        );
                    }
                    Err(e) => {
                        warn!("dht mailbox fetch from {peer} failed: {e}");
                    }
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
        MailboxPayloadKind::SosFrame => {
            // Fetched SOS: the exact handler the live mesh
            // uses (signature verify, dedupe, banner,
            // notification, relay). The depositing peer is
            // the mesh parent for ack return routing.
            let Some(frame) = parse_sos_mailbox_payload(payload) else {
                warn!("dht mailbox SOS payload from {peer} is malformed");
                return false;
            };
            if let Some(weak) = app_weak() {
                let handled = crate::sos_app::handle_frame(state, &weak, peer, &frame);
                info!(
                    "dht mailbox SOS {} from {peer} handled: {handled}",
                    frame.kind
                );
            }
            false
        }
        MailboxPayloadKind::MediaPointer => {
            info!(
                "dht mailbox media pointer from {peer}: {} bytes",
                payload.len()
            );
            false
        }
    }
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
        // Stamps mirror the outbox; records unmeasured.
        assert_eq!(entries[0].last_seq, 7);
        assert_eq!(entries[0].last_published_millis, 1_000);
        assert!(entries[0].records.is_empty());
        assert_eq!(entries[0].min_stored_at(), None);
        // Idempotent: a second pass adds nothing.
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
        // Ghost health (no seed entry) is pruned.
        assert!(prune_seed_and_health(&book, &mut entries, &mut health));
        assert_eq!(health.records.len(), 1);
        // Retire drops all three books' records.
        retire_deposit(&mut book, &mut entries, &mut health, Uuid::from_u128(1));
        assert!(book.entries.is_empty());
        assert!(entries.is_empty());
        assert!(health.records.is_empty());
        // Summary over the retired state is the honest empty.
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
        assert_eq!(entries[0].last_published_millis, 150);
    }
}
