//! Story DHT mailbox app wiring: stories reach audience
//! members who are offline at post time, via encrypted
//! BEP 44 chunks on the public mainline DHT (core:
//! `aether_messaging::story_dht_mailbox` over the generic
//! segmented mailbox). No server, no peer custody.
//!
//! - Send: every story post/delete queues one deposit per
//!   audience member in the encrypted store. The node tick
//!   stream-publishes due deposits (chunks, segment
//!   manifests, root manifest last), checks tombstone acks,
//!   republishes unacked deposits every 30 min / on epoch
//!   rollover while online, backs off after failures, and
//!   expires deposits with the story. Media streams from
//!   its spool file — never buffered whole, no size cap.
//! - Receive: story manifest slots of every accepted
//!   contact with a session are polled once a minute
//!   (current + previous epoch). The payload spools to disk
//!   segment by segment with hash verification, then enters
//!   the story book through the same privacy/blocked gates
//!   as live delivery; only then is the slot tombstoned.
//!
//! Honest limits live in the core module: DHT retention is
//! best-effort (hours without republish), a missing chunk
//! retries next poll rather than showing a partial story,
//! and nothing runs with DHT discovery off in Settings.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use aether_messaging::stories::{STORY_TTL_MILLIS, StoryAction, StoryFrame, StoryPrivacy};
use aether_messaging::story_dht_mailbox::{
    STORY_DHT_POLL_INTERVAL_MILLIS, STORY_DHT_SLOTS, StoryDhtDeposit, StoryDhtManifest,
    StoryManifestSlotState, ack_story_manifest_slot, fetch_story_deposit, publish_story_deposit,
    read_story_manifest_slot, story_dht_epoch,
};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, is_blocked, now_millis, peer_is_accepted_contact, rendezvous_app, stories_app,
};

const APP_STATE_OUTBOX: &str = "story_dht_outbox";
const APP_STATE_INBOX: &str = "story_dht_inbox";
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);
const PUBLISH_RETRY_MILLIS: u64 = 5 * 60 * 1000;

/// Storm caps (Extra6): the outbox book is persisted whole
/// (encrypted JSON rewritten on every queue/remove/mark)
/// and cloned whole on every maintain pass, and only
/// [`STORY_DHT_SLOTS`] deposits per peer can ever publish —
/// so an uncapped book (many stories x a large audience,
/// all queued slotless for the story's 24 h TTL) is
/// unbounded store bloat plus an O(n) clone/rewrite and a
/// serial DHT lookup per entry on every poll. Cap the book
/// globally and per peer (twice the publishable slots:
/// the published set plus an equal waiting set), evicting
/// the oldest never-published entries first; an evicted
/// deposit simply never seeds on the DHT — the story itself
/// and live delivery are unaffected.
const MAX_OUTBOX_ENTRIES: usize = 512;
const MAX_OUTBOX_PER_PEER: usize = 2 * STORY_DHT_SLOTS as usize;
/// Most entries one maintain pass touches (tombstone read
/// and/or publish) before yielding to the next poll, so a
/// full book cannot turn one pass into hundreds of serial
/// 8 s DHT lookups. The pass rotates its start point, so
/// entries past the cap are reached on later polls instead
/// of starving behind the oldest ones.
const MAX_MAINTAIN_PER_PASS: usize = 64;
static MAINTAIN_CURSOR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

static LAST_POLL_MILLIS: AtomicU64 = AtomicU64::new(0);
static POLL_RUNNING: AtomicBool = AtomicBool::new(false);
static BOOK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn book_guard() -> std::sync::MutexGuard<'static, ()> {
    BOOK_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OutboxEntry {
    to_peer: String,
    deposit_id: Uuid,
    story_id: Uuid,
    slot: Option<u8>,
    epoch: u64,
    last_seq: i64,
    last_published_millis: u64,
    next_attempt_millis: u64,
    expires_millis: u64,
    frame: StoryFrame,
    media_path: Option<String>,
    #[serde(default)]
    last_min_stored_at: Option<usize>,
    #[serde(default)]
    chunk_count: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct OutboxBook {
    entries: Vec<OutboxEntry>,
}

impl OutboxBook {
    fn free_slot(&self, to_peer: &str) -> Option<u8> {
        (0..STORY_DHT_SLOTS).find(|slot| {
            !self
                .entries
                .iter()
                .any(|entry| entry.to_peer == to_peer && entry.slot == Some(*slot))
        })
    }
}

/// Enforce [`MAX_OUTBOX_ENTRIES`] / [`MAX_OUTBOX_PER_PEER`],
/// evicting oldest never-published entries first (published
/// deposits are already seeded and ack-tracked; dropping
/// one early only loses its republish/ack tracking, so it
/// is the last resort). Returns how many were evicted.
fn prune_outbox_caps(book: &mut OutboxBook) -> usize {
    fn evict_one(book: &mut OutboxBook, peer: Option<&str>) -> bool {
        let in_scope = |entry: &OutboxEntry| peer.is_none_or(|p| entry.to_peer == p);
        let victim = book
            .entries
            .iter()
            .position(|entry| in_scope(entry) && entry.last_published_millis == 0)
            .or_else(|| book.entries.iter().position(in_scope));
        match victim {
            Some(index) => {
                book.entries.remove(index);
                true
            }
            None => false,
        }
    }
    let mut evicted = 0;
    // Per-peer first: one large-audience story must not
    // evict other peers' deposits to satisfy its own cap.
    let mut peers: Vec<String> = Vec::new();
    for entry in &book.entries {
        if !peers.contains(&entry.to_peer) {
            peers.push(entry.to_peer.clone());
        }
    }
    for peer in &peers {
        while book.entries.iter().filter(|e| &e.to_peer == peer).count() > MAX_OUTBOX_PER_PEER
            && evict_one(book, Some(peer))
        {
            evicted += 1;
        }
    }
    while book.entries.len() > MAX_OUTBOX_ENTRIES && evict_one(book, None) {
        evicted += 1;
    }
    evicted
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct InboxBook {
    done: Vec<(Uuid, u64)>,
}

impl InboxBook {
    fn is_done(&self, deposit_id: Uuid) -> bool {
        self.done.iter().any(|(id, _)| *id == deposit_id)
    }

    fn prune(&mut self, now: u64) {
        self.done.retain(|(_, expires)| now <= *expires);
    }
}

fn load_outbox(state: &AppState) -> OutboxBook {
    state
        .store
        .get_app_state::<OutboxBook>(APP_STATE_OUTBOX)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_outbox(state: &AppState, book: &OutboxBook) {
    let _ = state.store.put_app_state(APP_STATE_OUTBOX, book);
}

fn load_inbox(state: &AppState) -> InboxBook {
    state
        .store
        .get_app_state::<InboxBook>(APP_STATE_INBOX)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_inbox(state: &AppState, book: &InboxBook) {
    let _ = state.store.put_app_state(APP_STATE_INBOX, book);
}

/// Payload prefix: header length + frame JSON (local path
/// stripped). The medium, if any, follows raw.
fn payload_prefix(frame: &StoryFrame) -> Option<Vec<u8>> {
    let mut frame = frame.clone();
    if let StoryAction::Post {
        media: Some(media), ..
    } = &mut frame.action
    {
        media.local_path = None;
    }
    let json = serde_json::to_vec(&frame).ok()?;
    let mut prefix = Vec::with_capacity(4 + json.len());
    prefix.extend_from_slice(&u32::try_from(json.len()).ok()?.to_be_bytes());
    prefix.extend_from_slice(&json);
    Some(prefix)
}

/// Queue one DHT deposit per audience member for a story
/// post/delete. Local bookkeeping only; publishing happens
/// on the node tick. No-op with DHT discovery off.
/// Measured story-mailbox health line for the constellation
/// (EN/BN): live deposits, published vs waiting, soonest
/// expiry. Counts only what the encrypted outbox holds —
/// no invented replication numbers.
pub(crate) fn health_summary(state: &AppState, bn: bool) -> String {
    let now = now_millis();
    let book = load_outbox(state);
    let live: Vec<&OutboxEntry> = book
        .entries
        .iter()
        .filter(|entry| now <= entry.expires_millis)
        .collect();
    if live.is_empty() {
        return if bn {
            "কোনো স্টোরি Nostr রিলেতে প্রকাশিত হচ্ছে না".to_string()
        } else {
            "No story copies published to the Nostr relays".to_string()
        };
    }
    let published = live
        .iter()
        .filter(|entry| entry.last_published_millis > 0)
        .count();
    let chunks: u64 = live.iter().filter_map(|entry| entry.chunk_count).sum();
    let soonest_hours = live
        .iter()
        .map(|entry| entry.expires_millis.saturating_sub(now) / 3_600_000)
        .min()
        .unwrap_or(0);
    if bn {
        format!(
            "{}টি স্টোরি কপি সিড হচ্ছে ({published} প্রকাশিত, {chunks} chunk) · সবচেয়ে আগে মেয়াদ শেষ ~{soonest_hours} ঘণ্টায়",
            live.len()
        )
    } else {
        format!(
            "{} story copies seeding ({published} published, {chunks} chunks) · soonest expiry ~{soonest_hours}h",
            live.len()
        )
    }
}

pub(crate) fn queue_story(
    state: &AppState,
    frame: &StoryFrame,
    peers: &[String],
    media_path: Option<&Path>,
) {
    if !state.dht_enabled() || peers.is_empty() {
        return;
    }
    let now = now_millis();
    let expires_millis = match &frame.action {
        StoryAction::Post { created_millis, .. } => created_millis.saturating_add(STORY_TTL_MILLIS),
        StoryAction::Delete => now.saturating_add(STORY_TTL_MILLIS),
        _ => return,
    };
    if now > expires_millis || payload_prefix(frame).is_none() {
        return;
    }
    if let Some(path) = media_path
        && std::fs::metadata(path).is_err()
    {
        warn!("story dht queue: media spool missing");
        return;
    }
    let mut stored_frame = frame.clone();
    if let StoryAction::Post {
        media: Some(media), ..
    } = &mut stored_frame.action
    {
        media.local_path = None;
    }
    let _guard = book_guard();
    let mut book = load_outbox(state);
    book.entries.retain(|entry| now <= entry.expires_millis);
    for peer in peers {
        // Deposit only for accepted contacts: the caller's
        // audience is privacy-filtered, this is the second
        // lock so a pending requester never gets a deposit.
        if peer == &state.local_peer_id
            || is_blocked(state, peer)
            || !peer_is_accepted_contact(state, peer)
        {
            continue;
        }
        book.entries.retain(|entry| {
            !(entry.to_peer == *peer
                && entry.story_id == frame.story_id
                && std::mem::discriminant(&entry.frame.action)
                    == std::mem::discriminant(&frame.action))
        });
        book.entries.push(OutboxEntry {
            to_peer: peer.clone(),
            deposit_id: Uuid::now_v7(),
            story_id: frame.story_id,
            slot: None,
            epoch: story_dht_epoch(now),
            last_seq: 0,
            last_published_millis: 0,
            next_attempt_millis: 0,
            expires_millis,
            frame: stored_frame.clone(),
            media_path: media_path.map(|path| path.to_string_lossy().into_owned()),
            last_min_stored_at: None,
            chunk_count: None,
        });
    }
    prune_outbox_caps(&mut book);
    save_outbox(state, &book);
}

/// Node-tick entry: publish due deposits, maintain the
/// outbox, poll contacts' story slots. Spawned off the node
/// loop, overlapping runs refused. Urgent first publishes
/// bypass the minute throttle (15 s floor).
pub(crate) fn poll(state: &Arc<AppState>) {
    if !state.dht_enabled() {
        return;
    }
    let now = now_millis();
    let urgent = {
        let _guard = book_guard();
        load_outbox(state)
            .entries
            .iter()
            .any(|entry| entry.last_published_millis == 0 && now >= entry.next_attempt_millis)
    };
    let last = LAST_POLL_MILLIS.load(Ordering::SeqCst);
    let routine_due = now.saturating_sub(last) >= STORY_DHT_POLL_INTERVAL_MILLIS;
    let urgent_due = urgent && now.saturating_sub(last) >= 15_000;
    if !routine_due && !urgent_due {
        return;
    }
    if POLL_RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    LAST_POLL_MILLIS.store(now, Ordering::SeqCst);
    let state = state.clone();
    tokio::spawn(async move {
        if let Some(dht) = rendezvous_app::dht_client(&state) {
            maintain_outbox(&state, &dht).await;
            if routine_due {
                fetch_incoming(&state, &dht).await;
            }
        }
        POLL_RUNNING.store(false, Ordering::SeqCst);
    });
}

async fn maintain_outbox(state: &Arc<AppState>, dht: &aether_p2p::RendezvousDht) {
    let now = now_millis();
    let mut entries = {
        let _guard = book_guard();
        let mut book = load_outbox(state);
        let before = book.entries.len();
        book.entries.retain(|entry| now <= entry.expires_millis);
        // Also shrink a book persisted before the caps (or
        // grown past them) instead of only capping new queues.
        prune_outbox_caps(&mut book);
        if book.entries.len() != before {
            save_outbox(state, &book);
        }
        book.entries.clone()
    };
    // Due first publishes go first (a fresh story must not
    // wait behind tombstone checks); the rest rotate so a
    // full book is swept over successive polls.
    entries.sort_by_key(|entry| {
        !(entry.last_published_millis == 0 && now >= entry.next_attempt_millis)
    });
    let urgent = entries
        .iter()
        .take_while(|entry| entry.last_published_millis == 0 && now >= entry.next_attempt_millis)
        .count();
    if entries.len() > urgent {
        let start = MAINTAIN_CURSOR.load(Ordering::SeqCst) % (entries.len() - urgent);
        entries[urgent..].rotate_left(start);
        MAINTAIN_CURSOR.store(
            start.saturating_add(MAX_MAINTAIN_PER_PASS),
            Ordering::SeqCst,
        );
    }
    entries.truncate(MAX_MAINTAIN_PER_PASS);
    for entry in entries {
        if is_blocked(state, &entry.to_peer) {
            remove_entry(state, entry.deposit_id);
            continue;
        }
        let Ok(secret) = state.session.session_handshake_hash(&entry.to_peer) else {
            continue;
        };
        if let Some(slot) = entry.slot
            && entry.last_published_millis > 0
        {
            let slot_state = read_story_manifest_slot(
                dht,
                &secret,
                &state.local_peer_id,
                &entry.to_peer,
                entry.epoch,
                slot,
                now,
                LOOKUP_TIMEOUT,
            )
            .await;
            if let StoryManifestSlotState::Tombstone { message_id } = slot_state
                && message_id == entry.deposit_id
            {
                remove_entry(state, entry.deposit_id);
                info!("story dht ack for {} to {}", entry.story_id, entry.to_peer);
                continue;
            }
        }
        let due = aether_messaging::dht_seed_keeper::story_reseed_due(
            entry.last_published_millis,
            entry.epoch,
            story_dht_epoch(now),
            entry.next_attempt_millis,
            entry.expires_millis,
            now,
        );
        if due {
            publish_entry(state, dht, &secret, &entry, now).await;
        }
    }
}

fn remove_entry(state: &AppState, deposit_id: Uuid) {
    let _guard = book_guard();
    let mut book = load_outbox(state);
    book.entries.retain(|kept| kept.deposit_id != deposit_id);
    save_outbox(state, &book);
}

fn mark_attempt_failed(state: &AppState, deposit_id: Uuid, now: u64) {
    let _guard = book_guard();
    let mut book = load_outbox(state);
    if let Some(kept) = book
        .entries
        .iter_mut()
        .find(|kept| kept.deposit_id == deposit_id)
    {
        kept.next_attempt_millis = now.saturating_add(PUBLISH_RETRY_MILLIS);
    }
    save_outbox(state, &book);
}

async fn publish_entry(
    state: &Arc<AppState>,
    dht: &aether_p2p::RendezvousDht,
    secret: &[u8; 32],
    entry: &OutboxEntry,
    now: u64,
) {
    let slot = if let Some(slot) = entry.slot {
        slot
    } else {
        let _guard = book_guard();
        let mut book = load_outbox(state);
        if let Some(slot) = book.free_slot(&entry.to_peer) {
            if let Some(kept) = book
                .entries
                .iter_mut()
                .find(|kept| kept.deposit_id == entry.deposit_id)
            {
                kept.slot = Some(slot);
            }
            save_outbox(state, &book);
            slot
        } else {
            info!(
                "story dht slots full for {}; story {} stays queued",
                entry.to_peer, entry.story_id
            );
            return;
        }
    };
    let Some(prefix) = payload_prefix(&entry.frame) else {
        return;
    };
    let mut reader: Box<dyn std::io::Read + Send> = match &entry.media_path {
        Some(path) => match std::fs::File::open(path) {
            Ok(file) => Box::new(std::io::Cursor::new(prefix).chain(file)),
            Err(e) => {
                warn!("story dht publish: media spool unreadable: {e}");
                mark_attempt_failed(state, entry.deposit_id, now);
                return;
            }
        },
        None => Box::new(std::io::Cursor::new(prefix)),
    };
    let epoch = story_dht_epoch(now);
    let ttl_millis = entry.expires_millis.saturating_sub(now);
    match publish_story_deposit(
        dht,
        StoryDhtDeposit {
            secret,
            from_peer: &state.local_peer_id,
            to_peer: &entry.to_peer,
            slot,
            deposit_id: entry.deposit_id,
            now_millis: now,
            ttl_millis,
            last_seq: entry.last_seq,
        },
        &mut reader,
    )
    .await
    {
        Ok((receipt, seq, Some(manifest))) if receipt.min_stored_at >= 1 => {
            let _guard = book_guard();
            let mut book = load_outbox(state);
            if let Some(kept) = book
                .entries
                .iter_mut()
                .find(|kept| kept.deposit_id == entry.deposit_id)
            {
                kept.slot = Some(slot);
                kept.epoch = epoch;
                kept.last_seq = seq;
                kept.last_published_millis = now;
                kept.next_attempt_millis = 0;
                kept.last_min_stored_at = Some(receipt.min_stored_at as usize);
                kept.chunk_count = Some(u64::from(manifest.chunk_count));
            }
            save_outbox(state, &book);
            info!(
                "story dht published {} for {}: {} chunks, min stored_at {}",
                entry.story_id, entry.to_peer, manifest.chunk_count, receipt.min_stored_at
            );
        }
        Ok((receipt, _, _)) => {
            warn!(
                "story dht publish for {} stored nowhere (min stored_at {})",
                entry.story_id, receipt.min_stored_at
            );
            mark_attempt_failed(state, entry.deposit_id, now);
        }
        Err(e) => {
            warn!("story dht publish failed for {}: {e}", entry.story_id);
            mark_attempt_failed(state, entry.deposit_id, now);
        }
    }
}

fn story_authors(state: &AppState) -> Vec<String> {
    let mut peers: Vec<String> = state
        .store
        .list_contacts()
        .unwrap_or_default()
        .into_iter()
        .filter(|contact| !contact.blocked)
        .map(|contact| contact.peer_id.clone())
        .collect();
    if let Ok(book) = state.contact_book.lock() {
        for peer in book.accepted_peers() {
            if !peers.contains(&peer) {
                peers.push(peer);
            }
        }
    }
    // Accepted-contact gate: a pending/declined requester
    // with a legacy contact row is not a story author we
    // fetch from (canonical rule, pending book entry wins).
    peers.retain(|peer| {
        peer != &state.local_peer_id
            && !is_blocked(state, peer)
            && peer_is_accepted_contact(state, peer)
            && state.session.has_session(peer)
    });
    peers
}

fn deposit_spool(state: &AppState, deposit_id: Uuid) -> PathBuf {
    state
        .data_dir
        .join("story-dht")
        .join(format!("{deposit_id}.partial"))
}

async fn fetch_incoming(state: &Arc<AppState>, dht: &aether_p2p::RendezvousDht) {
    if stories_app::story_privacy(state) == StoryPrivacy::Hidden {
        return;
    }
    let now = now_millis();
    let epoch = story_dht_epoch(now);
    {
        let _guard = book_guard();
        let mut inbox = load_inbox(state);
        inbox.prune(now);
        save_inbox(state, &inbox);
    }
    for peer in story_authors(state) {
        let Ok(secret) = state.session.session_handshake_hash(&peer) else {
            continue;
        };
        for check_epoch in [epoch, epoch.saturating_sub(1)] {
            for slot in 0..STORY_DHT_SLOTS {
                let slot_state = read_story_manifest_slot(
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
                let StoryManifestSlotState::Manifest(manifest) = slot_state else {
                    continue;
                };
                let done = {
                    let _guard = book_guard();
                    load_inbox(state).is_done(manifest.message_id)
                };
                if done {
                    let _ = ack_story_manifest_slot(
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
                fetch_deposit(state, dht, &secret, &peer, check_epoch, slot, &manifest).await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn fetch_deposit(
    state: &Arc<AppState>,
    dht: &aether_p2p::RendezvousDht,
    secret: &[u8; 32],
    peer: &str,
    epoch: u64,
    slot: u8,
    manifest: &StoryDhtManifest,
) {
    let spool = deposit_spool(state, manifest.message_id);
    if let Some(dir) = spool.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let fetched = match std::fs::File::create(&spool) {
        Ok(mut file) => {
            fetch_story_deposit(
                dht,
                secret,
                peer,
                &state.local_peer_id,
                epoch,
                manifest,
                LOOKUP_TIMEOUT,
                &mut file,
            )
            .await
        }
        Err(e) => {
            warn!("story dht spool create failed: {e}");
            return;
        }
    };
    match fetched {
        Ok(Some(_)) => {}
        Ok(None) => {
            info!(
                "story dht deposit {} from {peer} has missing chunks; retry next poll",
                manifest.message_id
            );
            let _ = std::fs::remove_file(&spool);
            return;
        }
        Err(e) => {
            warn!("story dht fetch from {peer} failed: {e}");
            let _ = std::fs::remove_file(&spool);
            return;
        }
    }
    let accepted = ingest_payload(state, peer, manifest, &spool);
    {
        let _guard = book_guard();
        let mut inbox = load_inbox(state);
        inbox
            .done
            .push((manifest.message_id, manifest.expires_millis));
        save_inbox(state, &inbox);
    }
    let _ = std::fs::remove_file(&spool);
    if accepted {
        let _ = ack_story_manifest_slot(
            dht,
            secret,
            peer,
            &state.local_peer_id,
            epoch,
            slot,
            manifest.message_id,
            now_millis(),
        )
        .await;
        info!(
            "story dht fetched deposit {} from {peer} ({} chunks)",
            manifest.message_id, manifest.chunk_count
        );
    } else {
        warn!(
            "story dht deposit {} from {peer} rejected; not acked",
            manifest.message_id
        );
    }
}

fn ingest_payload(
    state: &Arc<AppState>,
    peer: &str,
    manifest: &StoryDhtManifest,
    spool: &Path,
) -> bool {
    let Ok(mut file) = std::fs::File::open(spool) else {
        return false;
    };
    let mut len_bytes = [0u8; 4];
    if file.read_exact(&mut len_bytes).is_err() {
        return false;
    }
    let header_len = u64::from(u32::from_be_bytes(len_bytes));
    if header_len == 0 || 4 + header_len > manifest.payload_len {
        return false;
    }
    let frame: StoryFrame = match serde_json::from_reader((&mut file).take(header_len)) {
        Ok(frame) => frame,
        Err(e) => {
            warn!("story dht frame from {peer} malformed: {e}");
            return false;
        }
    };
    if frame.peer_id != peer {
        return false;
    }
    let media_len = manifest.payload_len - 4 - header_len;
    let media_path = match &frame.action {
        StoryAction::Post {
            media: Some(media), ..
        } if media.chunked => {
            if media_len != media.size_bytes {
                return false;
            }
            let ext: String = Path::new(&media.file_name)
                .extension()
                .and_then(|ext| ext.to_str())
                .unwrap_or("bin")
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .take(8)
                .collect::<String>()
                .to_ascii_lowercase();
            let dir = state.data_dir.join("story-media");
            let _ = std::fs::create_dir_all(&dir);
            let dest = dir.join(format!(
                "{}.{}",
                frame.story_id,
                if ext.is_empty() { "bin" } else { &ext }
            ));
            let copied = std::fs::File::create(&dest)
                .and_then(|mut out| std::io::copy(&mut file.take(media_len), &mut out));
            match copied {
                Ok(written) if written == media_len => Some(dest),
                _ => {
                    let _ = std::fs::remove_file(&dest);
                    return false;
                }
            }
        }
        _ => {
            if media_len != 0 {
                return false;
            }
            None
        }
    };
    stories_app::ingest_dht_frame(state, peer, &frame, media_path).is_some()
}
