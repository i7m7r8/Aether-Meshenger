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
//!   the public mainline DHT. The message stays `queued`
//!   locally: direct delivery may still win, the recipient
//!   dedupes by message id, and the tombstone ack marks it
//!   delivered.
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
//!   session peer (current + previous epoch) are polled on
//!   an adaptive cadence — 8 s in the foreground or during
//!   a post-activity burst, stretching with battery/metered
//!   pressure and empty polls — with all slot reads in
//!   parallel (bounded). A UnifiedPush wake ping, a
//!   foreground return, or a landed deposit forces an
//!   immediate poll and opens the burst window, so a
//!   mailbox message lands in seconds, not a minute. A
//!   fetched envelope goes through the exact session
//!   ingest the live path uses, then the slot is
//!   tombstoned as the delivery ack. Publishing a deposit
//!   also wake-pings the recipient's push endpoint (when
//!   they published one), so a sleeping phone fetches at
//!   once instead of waiting for its next poll.
//! - Key-rotation gossip deposits ride the same mailbox
//!   (`KeyRotationGossipFrame` kind): the gossip sender
//!   durably queues a pending deposit per fellow member
//!   (encrypted store, survives restart), the poll drains
//!   it onto the DHT, and the keeper seeds it until the
//!   tombstone ack or statement expiry — so an offline
//!   member's seat rewrites on their next online even if
//!   every live gossiper went offline. Fetch goes through
//!   the exact live gossip gates (group relevance, sender
//!   membership, accepted-contact anchor); only an applied
//!   statement earns the ack, an unanchored/refused copy
//!   retries until expiry.
//! - Leave deposits ride the same mailbox (`LeaveFrame`
//!   kind): leaving queues a pending deposit per remaining
//!   member/admin (and own linked devices), the poll drains
//!   it onto the DHT, and the keeper seeds it until the
//!   tombstone ack or the bounded deposit expiry — so an
//!   offline member drops the leaver and the deterministic
//!   rotator rotates the key on their next online. Fetch
//!   goes through the exact live leave gates; only an
//!   applied (or already-gone) leave earns the ack.
//! - Contact request/accept deposits ride the same mailbox
//!   (`Envelope` kind carrying the custom frame): a request
//!   whose live dial fails is deposited instead of relying
//!   on the sender app staying alive for retransmits, and a
//!   small envelope deposit is fetched before acceptance so
//!   the request itself can land — the ingest gate still
//!   refuses everything except the contact flow (and its
//!   fellow exemptions) from a pending peer, unacked. The
//!   pairwise secret still needs an established session, so
//!   identity/handshake bootstrap itself remains live/relay
//!   only; the deposit covers peer-offline *after* session
//!   establishment. A locally-live copy can still be sealed
//!   to a zombie session hash the receiver never polls
//!   (accepted contact, asymmetric sessions), so every
//!   contact-frame deposit also triggers the first-contact
//!   deposit route the receiver polls regardless of session
//!   state (throttled), and a contact deposit that cannot
//!   take a manifest slot preempts a re-depositable copy or
//!   queues durably for the poll drain — never silently
//!   undeposited. Contact publishes are read back from the
//!   DHT slot; an unverified read-back marks the copy
//!   at-risk so the next retransmit republishes instead of
//!   deduping against a copy nobody can fetch.
//! - Maintenance: ack tombstones retire the deposit
//!   (delivered); expired unacked entries mark the message
//!   failed — honestly, never as delivered. Ack/expire
//!   also drop the seed + health records, so the
//!   constellation health line never counts ghosts.
//!
//! Honest limits live in the core modules: DHT retention
//! is best-effort (hours without re-seeding; the keeper
//! only runs while this app is online periodically),
//! 1:1 media deposits carry the actual bytes streamed
//! (`MediaBytes`: header prefix + raw file, outbox keeps
//! only local path + header), payload
//! size is uncapped (chained segment manifests, streaming
//! deposit), and nothing runs with DHT discovery off.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use aether_messaging::dht_mailbox::{
    DEFAULT_MAILBOX_TTL_MILLIS, MAILBOX_MAX_SKEW_MILLIS, MAILBOX_POLL_INTERVAL_MILLIS,
    MANIFEST_SLOTS, MailboxInboxBook, MailboxManifest, MailboxOutboxBook, MailboxOutboxEntry,
    MailboxPayloadKind, MailboxStreamingDeposit, ManifestSlotState, ack_manifest_slot,
    fetch_payload, fetch_payload_to_writer, mailbox_epoch, publish_payload_streaming,
    read_manifest_slot,
};
use aether_messaging::dht_storage_check::{
    SeedEntry, StorageAction, StorageCheckEnv, StorageHealth, StorageHealthBook,
    StorageHealthSummary, ensure_seeded, summarise,
};
use aether_messaging::envelope::{CustomFrame, Envelope};
use aether_messaging::group_leave::{
    LEAVE_MAILBOX_KIND, leave_deposit_expires_millis, leave_frame_created_millis,
    leave_mailbox_payload, parse_leave_mailbox_payload,
};
use aether_messaging::key_rotation::{
    KEY_ROTATION_MAILBOX_KIND, key_rotation_deposit_ttl_millis, key_rotation_mailbox_payload,
    parse_key_rotation_mailbox_payload,
};
use aether_messaging::media_mailbox::{
    MailboxMediaSource, MediaMailboxHeader, MediaMailboxReader, read_media_mailbox_header,
    verify_media_source,
};
use aether_messaging::sos_mailbox::{
    SOS_MAILBOX_KIND, parse_sos_mailbox_payload, sos_deposit_ttl_millis,
    sos_location_update_identity, sos_mailbox_payload,
};
use tracing::{info, warn};
use uuid::Uuid;

use crate::battery_node::{NodeMode, NodePolicyReason};
use crate::{
    AppState, FILE_CHUNK_BYTES, FileHeader, Message, app_weak, bump_unread, dht_storage_health_app,
    ensure_conversation, ensure_download_placeholder, finalize_partial_inner, handle_custom_frame,
    inbound_envelope_allowed, is_blocked, key_rotation_app, leave_app, now_millis,
    peer_may_use_mailbox, refresh_messages_from_event_loop, rendezvous_app, sos_app,
    touch_conversation, transfer_offer_app, unarchive_on_message, view_once_app,
};

/// Encrypted-store keys. All sender books go through
/// `put_app_state` (AEAD under the store key): the outbox
/// carries plaintext envelope payloads for re-sealing.
const APP_STATE_OUTBOX: &str = "dht_mailbox_outbox";
const APP_STATE_INBOX: &str = "dht_mailbox_inbox";
const APP_STATE_SEED_ENTRIES: &str = "dht_mailbox_seed_entries";
const APP_STATE_STORAGE_HEALTH: &str = "dht_storage_health";
const APP_STATE_PENDING_ROTATION_DEPOSITS: &str = "dht_mailbox_pending_rotation_deposits";
const APP_STATE_PENDING_LEAVE_DEPOSITS: &str = "dht_mailbox_pending_leave_deposits";
const APP_STATE_PENDING_CONTACT_DEPOSITS: &str = "dht_mailbox_pending_contact_deposits";
const APP_STATE_REFUSED_DEPOSITS: &str = "dht_mailbox_refused_deposits";
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);
/// Whole fetch-round bound: per-lookup 8 s bounds do not
/// bound the round (slot scan is peers x epochs x slots,
/// payload/media fetches chain chunk lookups after it).
/// Without a round bound one hung phase holds
/// `POLL_RUNNING` and every wake coalesces behind it.
const FETCH_TIMEOUT: Duration = Duration::from_secs(180);
/// Whole housekeeping bound (drains + maintain + keeper,
/// serial per entry/deposit). A timed-out round retries
/// on the next due cadence, it does not spin
/// (`LAST_HOUSEKEEPING_MILLIS` is stamped before running).
const HOUSEKEEPING_TIMEOUT: Duration = Duration::from_secs(120);

static LAST_POLL_MILLIS: AtomicU64 = AtomicU64::new(0);
static LAST_HOUSEKEEPING_MILLIS: AtomicU64 = AtomicU64::new(0);
/// One poll at a time: at the 4 s fast cadence a slow DHT
/// round must not stack overlapping polls (the old fixed
/// 60 s cadence had no guard at all).
static POLL_RUNNING: AtomicBool = AtomicBool::new(false);
/// Claim generation of the current poll owner, bumped on
/// every successful claim (mirrors first-contact
/// `round_generation`).
static POLL_GENERATION: AtomicU64 = AtomicU64::new(0);

/// RAII release of the poll claim: `Drop` resets
/// `POLL_RUNNING` even if the poll task panics or is
/// dropped, generation-checked so a stale owner can
/// never clear a newer owner's claim.
struct PollGuard(u64);

impl Drop for PollGuard {
    fn drop(&mut self) {
        if POLL_GENERATION.load(Ordering::SeqCst) == self.0 {
            POLL_RUNNING.store(false, Ordering::SeqCst);
        }
    }
}
/// A wake arrived mid-poll: rerun once immediately after,
/// so the wake is never swallowed by the overlap guard.
static WAKE_PENDING: AtomicBool = AtomicBool::new(false);
/// Fast-cadence window after activity (wake ping,
/// foreground return, landed deposit).
static BURST_UNTIL_MILLIS: AtomicU64 = AtomicU64::new(0);
/// Consecutive polls that landed nothing; stretches the
/// background cadence (never foreground/burst).
static EMPTY_STREAK: AtomicU64 = AtomicU64::new(0);
static WAS_FOREGROUND: AtomicBool = AtomicBool::new(false);

/// Foreground / burst poll cadence: a mailbox deposit is
/// seen within roughly this plus one parallel slot round.
const FAST_POLL_MILLIS: u64 = 4_000;
/// Housekeeping cadence while foregrounded: ack-tombstone
/// retirement (the sender seeing its message delivered) must
/// not wait out the one-minute background interval.
const FOREGROUND_HOUSEKEEPING_MILLIS: u64 = 8_000;
/// Extra7 anti-spin floor between poll-round starts. A
/// round can finish instantly (no DHT client yet, no
/// session peers, every slot read refused locally), and
/// wake sources are not rate-limited by the cadence:
/// push `WakeFetch` spam, a flapping foreground signal, or
/// a network-change storm each re-arm `WAKE_PENDING` /
/// `wake_poll`, so the rerun loop re-fetched back-to-back
/// with no wait at all — a pure CPU (and, when a client
/// exists, radio) spin for as long as wakes kept landing.
/// One round a second is still far inside the 4 s fast
/// cadence, so a genuine wake loses at most this floor
/// and only when a round literally just ran.
const WAKE_RERUN_MIN_INTERVAL_MILLIS: u64 = 1_000;

/// How long to wait before starting a wake-driven round
/// whose predecessor started at `last_start_millis`, so
/// round starts are never closer than
/// [`WAKE_RERUN_MIN_INTERVAL_MILLIS`]. `0` last start
/// (never polled) and a predecessor at least one floor
/// old wait nothing; a future stamp (clock step) waits
/// the full floor rather than trusting the skew.
fn wake_rerun_delay_millis(last_start_millis: u64, now_millis: u64) -> u64 {
    if last_start_millis == 0 {
        return 0;
    }
    WAKE_RERUN_MIN_INTERVAL_MILLIS.saturating_sub(now_millis.saturating_sub(last_start_millis))
}
/// How long activity keeps the fast cadence in background.
const BURST_WINDOW_MILLIS: u64 = 120_000;
/// Parallel manifest-slot reads per fetch round. Slot
/// reads are independent BEP 44 lookups; serial reads made
/// latency peers x epochs x slots x lookup-time. 32 since
/// slots widened 4 -> 16, so a full empty scan stays a
/// few semaphore batches; a found deposit exits early
/// instead of waiting out the scan either way.
const SLOT_READ_CONCURRENCY: usize = 32;
/// Session peers scanned per fetch round. Phase 1 spawns
/// peers x 2 epochs x 16 slots lookups; uncapped, an
/// all-empty scan with many contacts ran minutes of
/// 8 s-timeout batches holding `POLL_RUNNING` (wakes
/// coalescing behind it, housekeeping starved) and the
/// join set itself grew without bound. 8 peers is at
/// most 256 slot reads — 8 semaphore batches — while
/// the rotation cursor below walks the sorted peer list
/// so every peer is scanned once per cycle instead of
/// the same first peers winning every round. A round
/// that finds a deposit rewinds the cursor to its window
/// start, so the burst follow-up drains sibling deposits
/// from the same peers before rotation moves on; an
/// empty window advances. With 8 or fewer peers nothing
/// changes.
const MAILBOX_PEERS_PER_ROUND: usize = 8;
/// Rotation start (index into the sorted session-peer
/// list) for the next fetch round. Approximate fairness
/// only: the peer set changing between rounds shifts
/// indices, which can repeat or skip a peer for one
/// cycle, never starve one — the cursor keeps advancing
/// through whatever list exists.
static MAILBOX_PEER_CURSOR: AtomicUsize = AtomicUsize::new(0);

/// Take at most `cap` items starting at `cursor`
/// (wrapping), returning the window, its start index,
/// and the cursor for the next round. Pure for tests.
/// `cap == 0` or an empty list scans nothing and keeps
/// the cursor; a list no longer than `cap` is taken
/// whole from 0 so small contact lists never rotate.
fn peer_scan_window<T>(items: Vec<T>, cursor: usize, cap: usize) -> (Vec<T>, usize, usize) {
    if items.is_empty() || cap == 0 {
        return (Vec::new(), 0, cursor);
    }
    if items.len() <= cap {
        return (items, 0, 0);
    }
    let start = cursor % items.len();
    let next = (start + cap) % items.len();
    let mut items = items;
    items.rotate_left(start);
    items.truncate(cap);
    (items, start, next)
}
/// Parallel payload fetches per round (different peers /
/// slots are independent deposits; ingest stays serial
/// in slot order). Bounded by count AND in-flight bytes
/// so parallel large envelopes cannot OOM the poll.
const PAYLOAD_FETCH_CONCURRENCY: usize = 16;
/// In-flight payload byte budget, in KiB permits.
const PAYLOAD_FETCH_BUDGET_KIB: usize = 8 * 1024;
/// Parallel media spool downloads per round. Each one
/// already runs a 16-wide chunk window inside
/// `fetch_payload_to_writer`, so this bounds concurrent
/// chunk lookups and coexisting spool files, not RAM
/// (spool streaming never scales with size). Serial
/// media fetch made every later deposit — including
/// already-fetched text envelopes waiting for ingest —
/// sit behind each large media download in slot order.
const MEDIA_FETCH_CONCURRENCY: usize = 4;
/// Parallel ack tombstones, globally bounded across
/// poll rounds. Acks are probe+publish (two DHT rounds,
/// worst case the 8 s probe timeout plus the put
/// timeout); joining them at the end of a fetch round
/// held `POLL_RUNNING` for that whole tail, delaying
/// the wake-pending rerun and the burst follow-up fetch
/// behind acks for messages already on screen. They are
/// detached instead: the keeper/maintain rounds after a
/// fetch only read this device's outgoing slots
/// (sender/recipient order differs, so different slot
/// keys), never the incoming slots these acks tombstone,
/// so nothing downstream needs them landed first. A lost
/// ack only means republish + dedupe, and the
/// already-landed branch re-acks next poll; the
/// in-flight claim below stops overlapping rounds from
/// stacking duplicate probe+publish pairs for one slot
/// while an earlier ack is still running.
const ACK_CONCURRENCY: usize = 16;

/// Ack slots with a tombstone publish already running:
/// (peer, epoch, slot, message id). Memory-only by
/// design: process death mid-ack leaves the manifest
/// live and the next poll's dedupe branch re-acks.
type AckClaim = (String, String, u64, u8, Uuid);

fn acks_in_flight() -> &'static Mutex<HashSet<AckClaim>> {
    static IN_FLIGHT: std::sync::OnceLock<Mutex<HashSet<AckClaim>>> = std::sync::OnceLock::new();
    IN_FLIGHT.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Negative cache for deposits whose ingest was
/// Refused/Retry (or whose payload fetch failed):
/// (peer, message id) -> (attempts, retry-after millis,
/// mailbox gate was open when noted). Without it a
/// gate-refused/malformed/held deposit was re-fetched
/// and re-ingested on every 4 s burst poll until
/// expiry — media re-downloaded the whole file each
/// round — saturating the 2-4 Tokio workers and
/// re-forming the same wedge after every reopen.
/// Persisted encrypted (like the inbox/outbox books)
/// so a restart no longer resets the backoff and
/// re-forms that wedge at full rate until it rebuilds:
/// attempts/retry-after survive, clamped on load to
/// one max backoff so a clock step or stale row can
/// never strand a deposit longer than that. Nothing
/// is acked or deduped here, so no mail can be lost
/// by this cache, only delayed. A deposit noted while
/// the accepted-contact gate was closed becomes due
/// the moment the gate opens (accept), so acceptance
/// never waits out a backoff.
type RefusedKey = (String, Uuid);
type RefusedEntry = (u32, u64, bool);

/// Anti-DoS bound on the refused cache, in memory and
/// persisted alike.
const MAX_REFUSED_DEPOSITS: usize = 1024;

/// One persisted refused-deposit backoff row.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PersistedRefusedDeposit {
    /// None only for pre-peer-keying rows; dropped on load.
    #[serde(default)]
    peer: Option<String>,
    message_id: Uuid,
    attempts: u32,
    retry_after_millis: u64,
    gate_open: bool,
}

#[derive(Default)]
struct RefusedCache {
    /// Persisted rows merged in (once per process).
    loaded: bool,
    /// Mutated since the last successful persist.
    dirty: bool,
    entries: HashMap<RefusedKey, RefusedEntry>,
}

fn refused_deposits() -> &'static Mutex<RefusedCache> {
    static REFUSED: std::sync::OnceLock<Mutex<RefusedCache>> = std::sync::OnceLock::new();
    REFUSED.get_or_init(|| Mutex::new(RefusedCache::default()))
}

/// Lock the refused cache, recovering a poisoned lock:
/// the map is plain data with no invariant a panic
/// mid-update can break, and treating poison as
/// "everything due" (the old fail-open) re-formed the
/// refused-flood wedge this cache exists to stop.
fn lock_refused() -> MutexGuard<'static, RefusedCache> {
    refused_deposits()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Backoff after the `attempts`-th refusal: 15 s
/// doubling to an 8-minute cap. Pure for tests.
fn refused_backoff_millis(attempts: u32) -> u64 {
    15_000u64 << attempts.saturating_sub(1).min(5)
}

/// Whether a deposit may be fetched again now, over
/// one entries map. Due when never refused, when its
/// backoff elapsed, or when it was refused behind a
/// closed mailbox gate that has since opened (the
/// entry is then dropped). Returns (due, changed).
/// Pure for tests.
fn refused_due_in(
    entries: &mut HashMap<RefusedKey, RefusedEntry>,
    peer: &str,
    message_id: Uuid,
    gate_open: bool,
    now: u64,
) -> (bool, bool) {
    let key = (peer.to_owned(), message_id);
    match entries.get(&key) {
        None => (true, false),
        Some(&(_, retry_after, gate_open_at_note)) => {
            if gate_open && !gate_open_at_note {
                entries.remove(&key);
                (true, true)
            } else {
                (now >= retry_after, false)
            }
        }
    }
}

/// Note one refusal into an entries map, bounded:
/// expired entries go first, then the soonest-due, so
/// a flood of refused deposits cannot grow it without
/// limit. Pure for tests.
fn note_refused_in(
    entries: &mut HashMap<RefusedKey, RefusedEntry>,
    peer: &str,
    message_id: Uuid,
    gate_open: bool,
    now: u64,
) {
    let key = (peer.to_owned(), message_id);
    if entries.len() >= MAX_REFUSED_DEPOSITS && !entries.contains_key(&key) {
        entries.retain(|_, &mut (_, retry_after, _)| retry_after > now);
        while entries.len() >= MAX_REFUSED_DEPOSITS {
            let Some(victim) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.1)
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            entries.remove(&victim);
        }
    }
    let entry = entries.entry(key).or_insert((0, 0, gate_open));
    entry.0 = entry.0.saturating_add(1);
    entry.1 = now.saturating_add(refused_backoff_millis(entry.0));
    entry.2 = gate_open;
}

/// Persisted rows for an entries map, in a stable
/// order. Pure for tests.
fn refused_snapshot(entries: &HashMap<RefusedKey, RefusedEntry>) -> Vec<PersistedRefusedDeposit> {
    let mut rows: Vec<PersistedRefusedDeposit> = entries
        .iter()
        .map(
            |((peer, message_id), &(attempts, retry_after_millis, gate_open))| {
                PersistedRefusedDeposit {
                    peer: Some(peer.clone()),
                    message_id: *message_id,
                    attempts,
                    retry_after_millis,
                    gate_open,
                }
            },
        )
        .collect();
    rows.sort_by(|a, b| {
        a.peer
            .cmp(&b.peer)
            .then_with(|| a.message_id.cmp(&b.message_id))
    });
    rows
}

/// Entries map from persisted rows: retry-after is
/// clamped to one max backoff from `now` (a clock
/// step backwards or a stale/tampered row must not
/// strand a deposit past that), and an over-cap row
/// set keeps the longest-backed-off entries. Pure
/// for tests.
fn refused_from_persisted(
    mut rows: Vec<PersistedRefusedDeposit>,
    now: u64,
) -> HashMap<RefusedKey, RefusedEntry> {
    rows.retain(|row| row.peer.is_some());
    let latest = now.saturating_add(refused_backoff_millis(u32::MAX));
    rows.sort_by_key(|row| std::cmp::Reverse(row.retry_after_millis));
    rows.truncate(MAX_REFUSED_DEPOSITS);
    let mut entries = HashMap::new();
    for row in rows {
        let Some(peer) = row.peer else { continue };
        entries.entry((peer, row.message_id)).or_insert((
            row.attempts,
            row.retry_after_millis.min(latest),
            row.gate_open,
        ));
    }
    entries
}

/// Merge the persisted refused rows into the cache,
/// once per process. In-memory entries (noted this
/// process before the first load) win over persisted
/// ones. An unreadable row resets the backoff — the
/// same fail-open as the other mailbox books — and
/// the next flush overwrites it, so it self-heals
/// instead of warning on every poll.
fn ensure_refused_loaded(state: &AppState, cache: &mut RefusedCache, now: u64) {
    if cache.loaded {
        return;
    }
    cache.loaded = true;
    match state
        .store
        .get_app_state::<Vec<PersistedRefusedDeposit>>(APP_STATE_REFUSED_DEPOSITS)
    {
        Ok(Some(rows)) => {
            for (key, entry) in refused_from_persisted(rows, now) {
                cache.entries.entry(key).or_insert(entry);
            }
        }
        Ok(None) => {}
        Err(e) => warn!("dht mailbox refused deposits load failed: {e}"),
    }
}

/// Persist the refused cache if it changed since the
/// last flush. Batched per fetch round (the caller
/// flushes at round start — covering a previous
/// round cancelled by the fetch timeout — and at
/// round end) instead of one encrypted write per
/// refused deposit. A failed write re-marks dirty so
/// the next flush retries; the in-memory backoff
/// holds either way.
fn flush_refused_deposits(state: &AppState) {
    let snapshot = {
        let mut cache = lock_refused();
        if !cache.loaded || !cache.dirty {
            return;
        }
        cache.dirty = false;
        refused_snapshot(&cache.entries)
    };
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_REFUSED_DEPOSITS, &snapshot)
    {
        warn!("dht mailbox refused deposits persist failed: {e}");
        lock_refused().dirty = true;
    }
}

/// Round-start refused sync: load persisted rows,
/// then flush anything a cancelled round left dirty.
fn sync_refused_deposits(state: &AppState, now: u64) {
    {
        let mut cache = lock_refused();
        ensure_refused_loaded(state, &mut cache, now);
    }
    flush_refused_deposits(state);
}

fn refused_retry_due(
    state: &AppState,
    peer: &str,
    message_id: Uuid,
    gate_open: bool,
    now: u64,
) -> bool {
    let mut cache = lock_refused();
    ensure_refused_loaded(state, &mut cache, now);
    let (due, changed) = refused_due_in(&mut cache.entries, peer, message_id, gate_open, now);
    cache.dirty |= changed;
    due
}

fn note_refused_deposit(state: &AppState, peer: &str, message_id: Uuid, gate_open: bool, now: u64) {
    let mut cache = lock_refused();
    ensure_refused_loaded(state, &mut cache, now);
    note_refused_in(&mut cache.entries, peer, message_id, gate_open, now);
    cache.dirty = true;
}

fn clear_refused_deposit(state: &AppState, peer: &str, message_id: Uuid, now: u64) {
    let mut cache = lock_refused();
    ensure_refused_loaded(state, &mut cache, now);
    if cache
        .entries
        .remove(&(peer.to_owned(), message_id))
        .is_some()
    {
        cache.dirty = true;
    }
}

/// Fire one ack tombstone detached from the fetch path.
/// A slot whose ack is already in flight is skipped —
/// that ack tombstones the same deposit, and a second
/// concurrent one would only CAS-race it.
#[allow(clippy::too_many_arguments)]
fn spawn_ack(
    dht: aether_p2p::SharedDhtStore,
    secret: [u8; 32],
    peer: String,
    local: String,
    epoch: u64,
    slot: u8,
    message_id: Uuid,
    now: u64,
) {
    let claim = (peer.clone(), local.clone(), epoch, slot, message_id);
    // Poison-recovering lock (plain set, no breakable
    // invariant): a poisoned claim set must not refuse
    // every future ack for the process lifetime.
    let claimed = acks_in_flight()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(claim.clone());
    if !claimed {
        return;
    }
    tokio::spawn(async move {
        // RAII claim release: if this task is dropped (runtime
        // teardown in tests, shutdown) before the ack lands,
        // the claim must not leak in the process-global set —
        // a leaked claim blocks re-ack of that slot forever
        // and makes every quiescence wait burn its full bound.
        struct ClaimGuard(AckClaim);
        impl Drop for ClaimGuard {
            fn drop(&mut self) {
                acks_in_flight()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&self.0);
            }
        }
        static SEMAPHORE: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
            std::sync::OnceLock::new();
        let _claim_guard = ClaimGuard(claim);
        let semaphore = SEMAPHORE
            .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(ACK_CONCURRENCY)))
            .clone();
        // Fail-closed: a closed semaphore must not turn
        // into unbounded ack publishes. Skipping is
        // safe — the claim drops with this task and the
        // next poll's dedupe branch re-acks.
        let Ok(_permit) = semaphore.acquire_owned().await else {
            return;
        };
        let _ =
            ack_manifest_slot(&*dht, &secret, &peer, &local, epoch, slot, message_id, now).await;
    });
}

/// Adaptive mailbox poll interval. Pure over the battery
/// schedule facts so the cadence table is unit-testable.
/// Critical battery is never overridden by burst (an
/// explicit wake still polls once immediately); metered /
/// cellular floors the fast cadence; a long empty streak
/// doubles only the idle background cadence.
fn adaptive_poll_interval_millis(
    mode: NodeMode,
    foreground: bool,
    metered_or_cellular: bool,
    burst: bool,
    empty_streak: u64,
) -> u64 {
    let fast = if metered_or_cellular {
        8_000
    } else {
        FAST_POLL_MILLIS
    };
    let base = match mode {
        NodeMode::Offline => MAILBOX_POLL_INTERVAL_MILLIS,
        NodeMode::Critical => {
            if foreground {
                15_000
            } else {
                30_000
            }
        }
        NodeMode::Saver => {
            if foreground || burst {
                fast.max(8_000)
            } else {
                MAILBOX_POLL_INTERVAL_MILLIS
            }
        }
        NodeMode::Full | NodeMode::Balanced => {
            if foreground || burst {
                fast
            } else if metered_or_cellular {
                30_000
            } else if mode == NodeMode::Full {
                10_000
            } else {
                15_000
            }
        }
    };
    if !foreground && !burst && empty_streak >= 6 && mode != NodeMode::Critical {
        (base * 2).min(60_000)
    } else {
        base
    }
}

fn load_outbox(state: &AppState) -> MailboxOutboxBook {
    state
        .store
        .get_app_state::<MailboxOutboxBook>(APP_STATE_OUTBOX)
        .ok()
        .flatten()
        .unwrap_or_default()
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
    // One batch transaction for all three books: this runs
    // after every publish/keeper round, and three serial
    // puts meant three fsync'd commits plus a crash window
    // where outbox/seed/health disagreed.
    let batch = (|| -> Result<Vec<(&str, serde_json::Value)>, serde_json::Error> {
        Ok(vec![
            (APP_STATE_OUTBOX, serde_json::to_value(outbox)?),
            (APP_STATE_SEED_ENTRIES, serde_json::to_value(seed_entries)?),
            (APP_STATE_STORAGE_HEALTH, serde_json::to_value(health)?),
        ])
    })();
    match batch {
        Ok(entries) => {
            if let Err(e) = state.store.put_app_state_batch(&entries) {
                warn!("dht mailbox sender books persist failed: {e}");
            }
        }
        Err(e) => warn!("dht mailbox sender books serialise failed: {e}"),
    }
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

/// BLAKE3 hex tag stored on an outbox entry for the session
/// handshake hash it was sealed under.
fn session_hash_hex(secret: &[u8; 32]) -> String {
    aether_crypto::blake3_hex(secret)
}

/// Whether `entry` was sealed under the session currently
/// installed for its recipient. An older entry (no tag) is
/// trusted for compatibility; a tagged entry whose session
/// was replaced is stale: its slot keys no longer match the
/// keys the recipient polls, so it must be re-deposited.
fn entry_matches_current_session(state: &AppState, entry: &MailboxOutboxEntry) -> bool {
    let Some(stored) = entry.session_hash.as_deref() else {
        return true;
    };
    state
        .session
        .session_handshake_hash(&entry.to_peer)
        .is_ok_and(|secret| session_hash_hex(&secret) == stored)
}

/// Whether an outbox entry is *live* on the DHT mailbox
/// right now — the only state a chip/diagnostic may call
/// "on DHT mailbox". Registration alone is not storage:
/// frame deposits register even when the publish stored
/// nowhere or errored (`last_published_millis == 0`, keeper
/// re-seeds), and a once-stored copy whose health check
/// found chunks missing / stored nowhere is not whole
/// enough to deliver. A future publish stamp (clock
/// rollback) proves nothing about copy age either.
/// No health record (legacy deposit) falls back to the
/// stored-at-least-once publish stamp.
fn entry_live_published(
    entry: &MailboxOutboxEntry,
    health: Option<&StorageHealth>,
    now: u64,
) -> bool {
    !entry.is_expired(now)
        && entry.last_published_millis > 0
        && entry.last_published_millis <= now.saturating_add(MAILBOX_MAX_SKEW_MILLIS)
        && health.is_none_or(|health| !health.at_risk())
}

/// Whether `message_id` is already live on the DHT
/// mailbox (the flush must not fail it on the short online
/// retry window while the mailbox copy is live, and the
/// chip must not claim a stored-nowhere registration).
pub(crate) fn is_published(state: &AppState, message_id: Uuid) -> bool {
    let now = now_millis();
    let health = load_health(state);
    load_outbox(state).entries.iter().any(|entry| {
        entry.message_id == message_id
            && entry_matches_current_session(state, entry)
            && entry_live_published(entry, health.get(message_id), now)
    })
}

/// slice15: the subset of `message_ids` with a live DHT
/// mailbox deposit, one outbox + health load for the whole
/// set (global queued surface counts stages without N
/// loads).
pub(crate) fn published_ids(
    state: &AppState,
    message_ids: &[Uuid],
) -> std::collections::HashSet<Uuid> {
    if message_ids.is_empty() {
        return std::collections::HashSet::new();
    }
    let now = now_millis();
    let book = load_outbox(state);
    let health = load_health(state);
    message_ids
        .iter()
        .copied()
        .filter(|id| {
            book.entries.iter().any(|entry| {
                entry.message_id == *id
                    && entry_matches_current_session(state, entry)
                    && entry_live_published(entry, health.get(*id), now)
            })
        })
        .collect()
}

/// Live storage-health aggregate for the constellation
/// line, from the encrypted seed + health books.
/// Expired-but-unpruned deposits are not waiting on the
/// DHT any more and must not inflate the count until the
/// keeper's next prune.
pub(crate) fn storage_summary(state: &AppState) -> StorageHealthSummary {
    let now = now_millis();
    let entries: Vec<SeedEntry> = load_seed_entries(state)
        .into_iter()
        .filter(|entry| entry.expires_millis > now)
        .collect();
    summarise(&entries, &load_health(state))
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
    publish_queued_inner(state, message, peer_id, None).await
}

/// Synchronous publish against an explicit store: the
/// simulation gate's send path. Same choke point, same
/// keeper registration; only the store differs. Must not
/// be called from inside `state`'s runtime.
#[cfg(test)]
pub(crate) fn publish_queued_once(
    state: &Arc<AppState>,
    message: &Message,
    peer_id: &str,
    store: &aether_p2p::SharedDhtStore,
) -> bool {
    state.runtime.block_on(publish_queued_inner(
        state,
        message,
        peer_id,
        Some(store.clone()),
    ))
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn publish_queued_inner(
    state: &Arc<AppState>,
    message: &Message,
    peer_id: &str,
    injected_store: Option<aether_p2p::SharedDhtStore>,
) -> bool {
    // slice9 R3: single choke point — held/paused outgoing
    // files never deposit to the DHT before Accept, on any
    // caller path.
    let record = state
        .store
        .get_message(&message.id.to_string())
        .ok()
        .flatten();
    if !matches!(
        record.as_ref().map(|r| r.status.as_str()),
        Some("queued" | "sent")
    ) {
        return false;
    }
    let record_kind = record.map_or_default(|record| record.kind.clone());
    if transfer_offer_app::any_held(state, message.id)
        || transfer_offer_app::outgoing_paused(state, message.id)
        || !transfer_offer_app::outgoing_bytes_allowed(state, peer_id, message.id, &record_kind)
    {
        info!(
            "dht mailbox deposit {} held until accept; not depositing",
            message.id
        );
        return false;
    }
    if crate::direct_send_gate(state, peer_id) != crate::DirectSendGate::Allow {
        info!(
            "dht mailbox deposit {} parked until contact accepted",
            message.id
        );
        return false;
    }
    if !state.dht_enabled() || is_blocked(state, peer_id) {
        // Named, never silent: a queued row whose deposit
        // cannot start must say why in diagnostics instead
        // of sitting on the clock with no trace.
        info!(
            "dht mailbox deposit {} for {peer_id} not started: {}",
            message.id,
            if is_blocked(state, peer_id) {
                "peer blocked"
            } else {
                "DHT discovery off"
            }
        );
        // Route A: DHT off must not mean no wake. The queued
        // message still exists; pinging the recipient's
        // GMS/UP endpoint lets their app re-dial and pull it
        // live. Blocked peers are never woken.
        if !is_blocked(state, peer_id) {
            wake_recipient(state, peer_id);
        }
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
        // The first-contact wedge: no ratchet session means
        // no session secret to seal under, so no deposit
        // exists however long the row queues. The flush's
        // heal (identity + handshake + contact request) is
        // the only path out; log the blocker by name.
        info!(
            "dht mailbox deposit {} for {peer_id} waiting: no secure session yet",
            message.id
        );
        // Route A: no session = no deposit, but a held
        // endpoint (invite/DHT UnifiedPush, or GMS from an
        // earlier acceptance) can still wake the peer so the
        // handshake/heal runs now instead of on cadence.
        wake_recipient(state, peer_id);
        return false;
    };
    let now = now_millis();
    let session_tag = session_hash_hex(&secret);
    let mut book = load_outbox(state);
    if let Some(entry) = book.entries.iter().find(|e| e.message_id == message.id)
        && entry
            .session_hash
            .as_deref()
            .is_none_or(|stored| stored == session_tag)
        && !entry.republish_due(now)
        && entry_live_published(entry, load_health(state).get(message.id), now)
    {
        // Already live on the DHT; the keeper owns refresh.
        // An at-risk copy (health found chunks missing /
        // stored nowhere) falls through and republishes
        // now instead of parking the flush on a copy that
        // cannot deliver.
        // Backfill its seed entry if it predates the
        // keeper, so it is actually kept seeded.
        let mut seed_entries = load_seed_entries(state);
        if backfill_seed_entries(&book, &mut seed_entries) {
            save_seed_entries(state, &seed_entries);
        }
        wake_recipient(state, peer_id);
        return true;
    }
    let Some(slot) = book
        .entries
        .iter()
        .find(|e| e.message_id == message.id)
        .map(|e| e.slot)
        .or_else(|| book.free_slot_at(peer_id, now))
    else {
        info!(
            "dht mailbox slots full for {peer_id}; message {} stays queued",
            message.id
        );
        // No slot, but a wake may still let the recipient
        // pull the queued message live.
        wake_recipient(state, peer_id);
        return false;
    };
    // Media messages deposit the actual bytes streamed
    // from the local file (`MediaBytes`), never an
    // envelope-only pointer. Missing/changed/bulk-deferred
    // bytes deposit nothing and stay queued honestly.
    let (kind, payload, media) = match media_deposit_source(state, message) {
        MediaDeposit::NotMedia => {
            let envelope = Envelope::for_message(state.local_peer_id.clone(), message.clone());
            let Ok(payload) = serde_json::to_vec(&envelope) else {
                return false;
            };
            (MailboxPayloadKind::Envelope, payload, None)
        }
        MediaDeposit::Source(source) => (MailboxPayloadKind::MediaBytes, Vec::new(), Some(*source)),
        MediaDeposit::Unavailable => {
            // Route A: media bytes unavailable locally must
            // not silence the wake; the recipient coming
            // online is what lets the live media path run.
            wake_recipient(state, peer_id);
            return false;
        }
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
    let dht: aether_p2p::SharedDhtStore = match injected_store {
        Some(store) => store,
        None => {
            if let Some(client) = rendezvous_app::dht_client(state) {
                Arc::new(client)
            } else {
                warn!(
                    "dht mailbox deposit {} for {peer_id} not started: rendezvous DHT client unavailable",
                    message.id
                );
                // Route A: wake independent of the deposit.
                wake_recipient(state, peer_id);
                return false;
            }
        }
    };
    // Wake in parallel with the deposit, not only after
    // it: push delivery (GMS/distributor) is often slower
    // than the DHT put, and the woken recipient burst-polls
    // for two minutes, so it fetches the moment the
    // manifest lands instead of starting its wake journey
    // only then. The post-deposit wake below still fires
    // (throttle may coalesce the pair; burst covers it).
    wake_recipient(state, peer_id);
    let last_seq = book
        .entries
        .iter()
        .find(|e| e.message_id == message.id)
        .map_or(0, |e| e.last_seq);
    // Streaming deposit: chained segment manifests, u32
    // indexes, no payload cap, bounded RAM at any size.
    let mut reader: Box<dyn std::io::Read + Send> = match &media {
        Some(source) => match MediaMailboxReader::open(source) {
            Ok(reader) => Box::new(reader),
            Err(e) => {
                warn!("dht mailbox media {} unreadable: {e}", message.id);
                return false;
            }
        },
        None => Box::new(std::io::Cursor::new(payload.clone())),
    };
    match publish_payload_streaming(
        &*dht,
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
            // slice9 residual: direct media deposits declare
            // the exact media kind in the manifest so the
            // recipient can skip a held file pre-Accept;
            // envelope deposits stay legacy (None).
            media_kind: media
                .as_ref()
                .map(|source| source.header.media_kind.as_str()),
        },
        &mut reader,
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
                media,
                session_hash: Some(session_tag.clone()),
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
            wake_recipient(state, peer_id);
            true
        }
        Ok((receipt, _, _)) => {
            warn!(
                "dht mailbox publish for {} stored nowhere (min stored_at {})",
                message.id, receipt.min_stored_at
            );
            // Route A: deposit failed, wake anyway — the
            // recipient online is the other delivery path.
            wake_recipient(state, peer_id);
            false
        }
        Err(e) => {
            warn!("dht mailbox publish failed for {}: {e}", message.id);
            wake_recipient(state, peer_id);
            false
        }
    }
}

enum MediaDeposit {
    NotMedia,
    // Boxed: the source dwarfs the unit variants.
    Source(Box<MailboxMediaSource>),
    Unavailable,
}

/// Media deposit source for a queued message: header from
/// stored records (privacy-renamed name, view-once/
/// disappearing/reply/forward/sent-time kept), bytes
/// verified (size + BLAKE3) before promising the DHT.
fn media_deposit_source(state: &AppState, message: &Message) -> MediaDeposit {
    // A media-kind message must never fall back to an
    // envelope-only pointer the recipient cannot open:
    // without its stored record/media it deposits nothing.
    let is_media_kind = !matches!(
        message.kind,
        aether_messaging::types::MessageKind::Text { .. }
            | aether_messaging::types::MessageKind::Unknown
    );
    let Some(record) = state
        .store
        .get_message(&message.id.to_string())
        .ok()
        .flatten()
    else {
        return if is_media_kind {
            warn!("dht mailbox media {}: message record gone", message.id);
            MediaDeposit::Unavailable
        } else {
            MediaDeposit::NotMedia
        };
    };
    let Some(media_id) = &record.media_id else {
        return if is_media_kind {
            warn!("dht mailbox media {}: no media record linked", message.id);
            MediaDeposit::Unavailable
        } else {
            MediaDeposit::NotMedia
        };
    };
    let Some(media) = state.store.get_media(media_id).ok().flatten() else {
        warn!("dht mailbox media {}: media record gone", message.id);
        return MediaDeposit::Unavailable;
    };
    if state.bulk_deferred(media.size_bytes) {
        info!(
            "dht mailbox media {} bulk-deferred; stays queued",
            message.id
        );
        return MediaDeposit::Unavailable;
    }
    let Some(local_path) = media.local_path.clone() else {
        warn!("dht mailbox media {}: no local bytes", message.id);
        return MediaDeposit::Unavailable;
    };
    let source = MailboxMediaSource {
        local_path,
        header: MediaMailboxHeader {
            transfer_id: message.id,
            file_name: media
                .file_name
                .clone()
                .unwrap_or_else(|| "file".to_string()),
            media_kind: record.kind.clone(),
            conversation_id: record.conversation_id.clone(),
            size_bytes: media.size_bytes,
            blake3_hex: media.blake3_hex.clone(),
            view_once: view_once_app::suppress_thumbnail(state, &record.id),
            expires_at_millis: record.expires_at_millis,
            caption: crate::media_caption(
                &record.body,
                media.file_name.as_deref().unwrap_or("file"),
            ),
            reply_to: record.reply_to.clone(),
            forwarded_from: record.forwarded_from.clone(),
            sent_millis: record.sent_millis,
            album: crate::media_album_app::lookup(state, &record.id),
        },
    };
    if source.header.validate().is_err() || !verify_media_source(&source) {
        warn!(
            "dht mailbox media {}: local file missing/changed; depositing nothing",
            message.id
        );
        return MediaDeposit::Unavailable;
    }
    MediaDeposit::Source(Box::new(source))
}

fn session_peers(state: &AppState) -> Vec<String> {
    // HashSet dedupe: the three source maps overlap
    // heavily and `Vec::contains` made building this
    // list O(peers^2) sync work on the poll task.
    let mut seen: HashSet<String> = state
        .known_peers
        .lock()
        .map_or_default(|guard| guard.keys().cloned().collect());
    if let Ok(guard) = state.chat_peer.lock() {
        seen.extend(guard.values().cloned());
    }
    // A first-contact requester we never added is in neither
    // map above: no invite address was recorded and no
    // conversation exists until we accept. Their exchanged
    // public identity is the record that a session (hence a
    // pairwise mailbox) exists, so poll those peers too —
    // otherwise their deposited contact request sits in
    // slots nobody ever reads.
    if let Ok(guard) = state.peer_identities.lock() {
        seen.extend(guard.keys().cloned());
    }
    let mut peers: Vec<String> = seen
        .into_iter()
        .filter(|peer| {
            peer != &state.local_peer_id
                && !is_blocked(state, peer)
                && state.session.has_session(peer)
        })
        .collect();
    // Sorted so the per-round scan rotation cursor
    // walks a stable order instead of hash order.
    peers.sort_unstable();
    peers
}

/// Wake-ping the recipient after a deposit (or while one
/// waits): their distributor wakes the app, which polls
/// the mailbox at once instead of on its next cadence.
/// Throttled inside the push manager; no endpoint / FCM
/// endpoint is a silent no-op (poll cadence still covers
/// delivery, just slower). Fire-and-forget.
fn wake_recipient(state: &Arc<AppState>, peer_id: &str) {
    let runtime = state.runtime.handle().clone();
    let state = state.clone();
    let peer_id = peer_id.to_string();
    runtime.spawn(async move {
        match state.push.wake_peer(&peer_id, &state.local_peer_id).await {
            aether_push::WakeOutcome::Pinged => {
                info!("dht mailbox wake ping sent to {peer_id}");
            }
            aether_push::WakeOutcome::Failed(e) => {
                warn!("dht mailbox wake ping to {peer_id} failed: {e}");
            }
            // NoEndpoint / Throttled / FcmNeedsCredentials:
            // expected steady states, not errors.
            _ => {}
        }
    });
}

/// Force an immediate mailbox poll and open the fast
/// burst window. Called on a UnifiedPush wake ping: the
/// sender may have deposited and gone offline, so the
/// live dial alone would find nobody — the mailbox is
/// where the message actually is.
pub(crate) fn wake_poll(state: &Arc<AppState>) {
    BURST_UNTIL_MILLIS.store(
        now_millis().saturating_add(BURST_WINDOW_MILLIS),
        Ordering::SeqCst,
    );
    EMPTY_STREAK.store(0, Ordering::SeqCst);
    start_poll(state, true);
}

/// Poll manifest slots, retire acked/expired deposits, run
/// the storage keeper tick (verify + instant re-seed), and
/// fetch incoming deposits. Adaptive cadence (see
/// [`adaptive_poll_interval_millis`]), spawned off the node
/// loop, overlapping runs coalesced, no-op with DHT
/// discovery off. Call every node tick.
pub(crate) fn poll(state: &Arc<AppState>) {
    if !state.dht_enabled() {
        return;
    }
    let now = now_millis();
    let foreground = crate::android::app_in_foreground();
    // Foreground return is a wake: whatever arrived while
    // backgrounded is fetched now, not at the next cadence.
    if foreground && !WAS_FOREGROUND.swap(true, Ordering::SeqCst) {
        wake_poll(state);
        return;
    }
    if !foreground {
        WAS_FOREGROUND.store(false, Ordering::SeqCst);
    }
    let (mode, metered_or_cellular) =
        state
            .node_schedule
            .lock()
            .map_or((NodeMode::Balanced, false), |schedule| {
                (
                    schedule.mode,
                    schedule.reasons.iter().any(|reason| {
                        matches!(
                            reason,
                            NodePolicyReason::MeteredNetwork | NodePolicyReason::CellularNetwork
                        )
                    }),
                )
            });
    let interval = adaptive_poll_interval_millis(
        mode,
        foreground,
        metered_or_cellular,
        now < BURST_UNTIL_MILLIS.load(Ordering::SeqCst),
        EMPTY_STREAK.load(Ordering::SeqCst),
    );
    let last = LAST_POLL_MILLIS.load(Ordering::SeqCst);
    if now.saturating_sub(last) < interval {
        return;
    }
    start_poll(state, false);
}

fn start_poll(state: &Arc<AppState>, force: bool) {
    if !state.dht_enabled() {
        return;
    }
    if POLL_RUNNING.swap(true, Ordering::SeqCst) {
        if force {
            WAKE_PENDING.store(true, Ordering::SeqCst);
        }
        return;
    }
    let generation = POLL_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    let poll_guard = PollGuard(generation);
    // Extra7: a wake that lands just after an instant
    // round finished must not start the next round in the
    // same breath (see WAKE_RERUN_MIN_INTERVAL_MILLIS).
    // Claim the running slot first, then sleep out the
    // remainder inside the task: wakes landing during the
    // sleep coalesce into WAKE_PENDING and rerun after
    // this round, so no wake is lost to the floor. The
    // cadence path already waited its interval, so only
    // forced (wake) starts pay the floor.
    let now = now_millis();
    let initial_delay_millis = if force {
        wake_rerun_delay_millis(LAST_POLL_MILLIS.load(Ordering::SeqCst), now)
    } else {
        0
    };
    LAST_POLL_MILLIS.store(now, Ordering::SeqCst);
    let state = state.clone();
    // Spawn on the app runtime, never `tokio::spawn`:
    // wake_poll is called from accept (UI/background
    // threads, no runtime context — `tokio::spawn` panics
    // there) as well as from the node task.
    let runtime = state.runtime.handle().clone();
    runtime.spawn(async move {
        // Held for the task's whole life; `Drop` is the
        // only `POLL_RUNNING` release (normal/panic/abort).
        let _poll_guard = poll_guard;
        if initial_delay_millis > 0 {
            tokio::time::sleep(Duration::from_millis(initial_delay_millis)).await;
        }
        loop {
            let round_started_millis = now_millis();
            if let Some(dht) = rendezvous_app::dht_client(&state) {
                let dht: aether_p2p::SharedDhtStore = Arc::new(dht);
                // Fetch FIRST: a wake ping / foreground
                // return means a message is waiting, and
                // housekeeping (drain, ack retire, keeper
                // re-seed — serial DHT rounds) must not sit
                // in front of it. Fetch acks land before the
                // keeper round below, whose ack guard then
                // sees the tombstone; maintain-before-keeper
                // ordering is preserved inside housekeeping.
                let landed = fetch_incoming_bounded(&state, &dht).await;
                // Housekeeping stays on the slow cadence
                // even when fetching is fast; a wake may
                // pull it forward to 15 s so a waiting
                // ack/drain is not stuck behind the minute.
                let now = now_millis();
                let housekeeping_interval = if force || crate::android::app_in_foreground() {
                    FOREGROUND_HOUSEKEEPING_MILLIS
                } else {
                    MAILBOX_POLL_INTERVAL_MILLIS
                };
                let housekeeping_due = now
                    .saturating_sub(LAST_HOUSEKEEPING_MILLIS.load(Ordering::SeqCst))
                    >= housekeeping_interval;
                if housekeeping_due {
                    LAST_HOUSEKEEPING_MILLIS.store(now, Ordering::SeqCst);
                    housekeeping_bounded(&state, &dht).await;
                }
                if landed > 0 {
                    // A conversation is active: stay fast
                    // for the follow-up messages.
                    EMPTY_STREAK.store(0, Ordering::SeqCst);
                    BURST_UNTIL_MILLIS.store(
                        now_millis().saturating_add(BURST_WINDOW_MILLIS),
                        Ordering::SeqCst,
                    );
                } else {
                    EMPTY_STREAK.fetch_add(1, Ordering::SeqCst);
                }
            }
            if !WAKE_PENDING.swap(false, Ordering::SeqCst) {
                break;
            }
            // Extra7: the wake rerun honours the same
            // anti-spin floor from this round's start. A
            // round that did real DHT work already outlasts
            // the floor and reruns at once; an instant round
            // (no client / no peers) sleeps the remainder
            // instead of spinning on the next wake.
            let rerun_delay_millis = wake_rerun_delay_millis(round_started_millis, now_millis());
            if rerun_delay_millis > 0 {
                tokio::time::sleep(Duration::from_millis(rerun_delay_millis)).await;
            }
            LAST_POLL_MILLIS.store(now_millis(), Ordering::SeqCst);
        }
    });
}

/// One housekeeping round: pending-deposit drains, ack
/// retire, keeper re-seed, in that order
/// (maintain-before-keeper preserved). Bounded as a
/// whole by the caller; every phase is crash-safe under
/// cancellation, so a timeout mid-round only defers work
/// to the next due round.
async fn fetch_incoming_bounded(state: &Arc<AppState>, dht: &aether_p2p::SharedDhtStore) -> usize {
    if let Ok(landed) = tokio::time::timeout(FETCH_TIMEOUT, fetch_incoming(state, dht)).await {
        landed
    } else {
        warn!(
            "dht mailbox fetch timed out after {}s; continuing",
            FETCH_TIMEOUT.as_secs()
        );
        0
    }
}

async fn housekeeping_bounded(state: &Arc<AppState>, dht: &aether_p2p::SharedDhtStore) {
    if tokio::time::timeout(HOUSEKEEPING_TIMEOUT, housekeeping(state, dht))
        .await
        .is_err()
    {
        warn!(
            "dht mailbox housekeeping timed out after {}s; continuing",
            HOUSEKEEPING_TIMEOUT.as_secs()
        );
    }
}

async fn housekeeping(state: &Arc<AppState>, dht: &aether_p2p::SharedDhtStore) {
    drain_pending_rotation_deposits(state, &**dht).await;
    drain_pending_leave_deposits(state, &**dht).await;
    drain_pending_contact_deposits(state, &**dht).await;
    maintain_outbox(state, dht).await;
    keeper_tick(state, &**dht).await;
}

/// Synchronous single mailbox round against an explicit
/// store: fetch first, then housekeeping (pending drains,
/// ack retire, keeper), then wait for detached ack
/// tombstones to land so the sender's next maintain round
/// can retire them deterministically. The exact production
/// poll phases, driven by the simulation gate; cadence
/// statics are bypassed because the caller is the cadence.
/// Returns deposits landed. Must not be called from inside
/// `state`'s runtime.
#[cfg(test)]
pub(crate) fn mailbox_round_once(
    state: &Arc<AppState>,
    store: &aether_p2p::SharedDhtStore,
) -> usize {
    state.runtime.block_on(async {
        let landed = fetch_incoming(state, store).await;
        drain_pending_rotation_deposits(state, &**store).await;
        drain_pending_leave_deposits(state, &**store).await;
        drain_pending_contact_deposits(state, &**store).await;
        maintain_outbox(state, store).await;
        keeper_tick(state, &**store).await;
        // Detached acks: bounded wait for quiescence.
        for _ in 0..500 {
            if acks_in_flight().lock().is_ok_and(|guard| guard.is_empty()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        landed
    })
}

fn mark_message_outcome(state: &AppState, message_id: Uuid, status: &str) {
    if let Ok(Some(record)) = state.store.get_message(&message_id.to_string()) {
        // A mailbox ack tombstone proves the recipient landed the
        // message, so it retires both a queued row and a still-
        // unconfirmed "sent" row to delivered. Expiry only ever
        // fails rows that were still queued.
        let should_mark = match status {
            "delivered" => matches!(record.status.as_str(), "queued" | "sent"),
            _ => record.status == "queued",
        };
        if should_mark {
            crate::set_message_status(state, &record, status);
            if let Some(state_arc) = state.arc_self() {
                crate::refresh_delivery_status(&state_arc);
            }
        }
    }
}

/// Retire acked (tombstone) and expired deposits. Refresh
/// is the keeper tick's job — this pass only reads
/// manifest slots, so an ack is honoured before any
/// re-seed could resurrect a delivered deposit.
async fn maintain_outbox(state: &Arc<AppState>, dht: &aether_p2p::SharedDhtStore) {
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
    // Slot reads in parallel (bounded): serial reads made
    // ack-retire latency entries x lookup-time, delaying
    // the delivered tick and the keeper behind it.
    // Applying retirements stays serial in entry order.
    let semaphore = Arc::new(tokio::sync::Semaphore::new(SLOT_READ_CONCURRENCY));
    let mut joins = tokio::task::JoinSet::new();
    for entry in book.entries.clone() {
        // A deposit sealed under a replaced session is not
        // fetchable at the keys the recipient now polls; a
        // stale tag makes the flush re-deposit it below
        // (`publish_queued_inner`), so no read is needed here.
        if !entry_matches_current_session(state, &entry) {
            continue;
        }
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
        let dht = dht.clone();
        let semaphore = semaphore.clone();
        let local = state.local_peer_id.clone();
        joins.spawn(async move {
            let _permit = semaphore.acquire_owned().await.ok()?;
            let slot_state = read_manifest_slot(
                &*dht,
                &secret,
                &local,
                &entry.to_peer,
                entry.epoch,
                entry.slot,
                now,
                LOOKUP_TIMEOUT,
            )
            .await;
            Some((entry.message_id, slot_state))
        });
    }
    while let Some(joined) = joins.join_next().await {
        if let Ok(Some((entry_id, ManifestSlotState::Tombstone { message_id }))) = joined
            && message_id == entry_id
        {
            retire_deposit(&mut book, &mut seed_entries, &mut health, entry_id);
            changed = true;
            mark_message_outcome(state, entry_id, "delivered");
            info!("dht mailbox ack for {entry_id}");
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
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn keeper_tick(state: &Arc<AppState>, dht: &dyn aether_p2p::DhtRecordStore) {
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
        if !entry_matches_current_session(state, &book.entries[outbox_index]) {
            continue;
        }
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
            Ok(performed) => {
                info!("dht mailbox keeper: {message_id} {action:?} -> {performed:?}");
                if performed == StorageAction::ReseedNow && !is_blocked(state, &peer_id) {
                    wake_recipient(state, &peer_id);
                }
            }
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

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn fetch_incoming(state: &Arc<AppState>, dht: &aether_p2p::SharedDhtStore) -> usize {
    struct SlotHit {
        order: usize,
        peer: String,
        secret: [u8; 32],
        epoch: u64,
        slot: u8,
        manifest: MailboxManifest,
    }
    enum SlotAction {
        Media(
            SlotHit,
            Option<std::result::Result<std::path::PathBuf, IngestOutcome>>,
        ),
        Payload(
            SlotHit,
            Option<std::result::Result<Option<Vec<u8>>, String>>,
        ),
    }
    static MAILBOX_LAST_REWOUND: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(usize::MAX);
    let now = now_millis();
    let epoch = mailbox_epoch(now);
    // Persisted refused backoff in before any fetch
    // decision; dirty rows from a timeout-cancelled
    // round flush here too.
    sync_refused_deposits(state, now);
    let mut inbox = load_inbox(state);
    inbox.prune(now);
    let mut inbox_changed = false;
    let mut messages_changed = false;
    let mut landed = 0usize;
    // Phase 1: every manifest slot of this round's
    // session peers read in parallel (bounded). Serial
    // reads made one poll peers x 2 epochs x 4 slots
    // sequential DHT lookups — minutes with a handful of
    // contacts, which is where mailbox latency actually
    // lived. The peer list itself is capped per round
    // with rotation (see MAILBOX_PEERS_PER_ROUND): the
    // cap counts peers actually scanned, so peers whose
    // handshake hash is unavailable never eat a slot in
    // the window. Phase 2 (ingest + ack) stays serial in
    // the original peer/epoch/slot order: ingest mutates
    // session/store.
    let eligible: Vec<(String, _)> = session_peers(state)
        .into_iter()
        .filter_map(|peer| {
            state
                .session
                .session_handshake_hash(&peer)
                .ok()
                .map(|secret| (peer, secret))
        })
        .collect();
    let (scan_peers, scan_start, scan_next) = peer_scan_window(
        eligible,
        MAILBOX_PEER_CURSOR.load(Ordering::SeqCst),
        MAILBOX_PEERS_PER_ROUND,
    );
    MAILBOX_PEER_CURSOR.store(scan_next, Ordering::SeqCst);
    let semaphore = Arc::new(tokio::sync::Semaphore::new(SLOT_READ_CONCURRENCY));
    let mut joins = tokio::task::JoinSet::new();
    let mut order = 0usize;
    for (peer, secret) in scan_peers {
        for check_epoch in [epoch, epoch.saturating_sub(1)] {
            for slot in 0..MANIFEST_SLOTS {
                let dht = dht.clone();
                let semaphore = semaphore.clone();
                let peer = peer.clone();
                let secret = secret.clone();
                let local = state.local_peer_id.clone();
                joins.spawn(async move {
                    let _permit = semaphore.acquire_owned().await.ok()?;
                    let slot_state = read_manifest_slot(
                        &*dht,
                        &secret,
                        &peer,
                        &local,
                        check_epoch,
                        slot,
                        now,
                        LOOKUP_TIMEOUT,
                    )
                    .await;
                    if let ManifestSlotState::Manifest(manifest) = slot_state {
                        Some(SlotHit {
                            order,
                            peer,
                            secret: *secret,
                            epoch: check_epoch,
                            slot,
                            manifest,
                        })
                    } else {
                        None
                    }
                });
                order += 1;
            }
        }
    }
    let mut hits: Vec<SlotHit> = Vec::new();
    // Early exit once a deposit is in hand: joining every
    // slot read made a found message wait out all empty
    // slots of all peers (each up to the 8 s lookup
    // timeout, batched by the semaphore) before ingest —
    // with 16 slots that tail is the mailbox latency.
    // After the first hit, only a short grace remains for
    // sibling deposits in the same round; abandoned reads
    // are read-only lookups, and whatever they would have
    // found lands on the next poll (the burst window a
    // landed deposit opens keeps that poll seconds away).
    let mut first_hit_at: Option<tokio::time::Instant> = None;
    loop {
        let joined = match first_hit_at {
            Some(at) => {
                let grace = Duration::from_millis(750);
                match tokio::time::timeout(grace.saturating_sub(at.elapsed()), joins.join_next())
                    .await
                {
                    Ok(joined) => joined,
                    Err(_) => break,
                }
            }
            None => joins.join_next().await,
        };
        let Some(joined) = joined else {
            break;
        };
        if let Ok(Some(hit)) = joined {
            first_hit_at.get_or_insert_with(tokio::time::Instant::now);
            hits.push(hit);
        }
    }
    hits.sort_by_key(|hit| hit.order);
    // Drain before rotating, but rewind each window at
    // most once consecutively: a persistent hit (gate-
    // blocked / refused-backoff / busy peer) otherwise
    // pins the cursor and peers outside the window are
    // never scanned.
    if hits.is_empty() {
        MAILBOX_LAST_REWOUND.store(usize::MAX, Ordering::SeqCst);
    } else if MAILBOX_LAST_REWOUND.swap(scan_start, Ordering::SeqCst) != scan_start {
        MAILBOX_PEER_CURSOR.store(scan_start, Ordering::SeqCst);
    }
    // Phase 2a: classify in slot order (gates + dedupe,
    // cheap local reads) and start every payload fetch
    // concurrently — deposits in different slots/peers
    // are independent DHT rounds, and serial fetch made
    // message N wait behind messages 1..N-1 plus their
    // acks. Phase 2b ingests serially in the original
    // order (session/store mutation, ratchet order) and
    // fires acks detached. Media spool downloads start
    // here too (bounded, streaming, RAM-bounded; the
    // chunk window is parallel inside
    // `fetch_payload_to_writer`) — only finalize/ingest
    // stays serial in phase 2b, so a large media deposit
    // no longer blocks ingest of every later message.
    let fetch_semaphore = Arc::new(tokio::sync::Semaphore::new(PAYLOAD_FETCH_CONCURRENCY));
    let byte_semaphore = Arc::new(tokio::sync::Semaphore::new(PAYLOAD_FETCH_BUDGET_KIB));
    let media_semaphore = Arc::new(tokio::sync::Semaphore::new(MEDIA_FETCH_CONCURRENCY));
    let mut media_download_ids: HashSet<Uuid> = HashSet::new();
    let mut actions: Vec<SlotAction> = Vec::new();
    let mut fetches = tokio::task::JoinSet::new();
    let mut media_fetches = tokio::task::JoinSet::new();
    for hit in hits {
        // Accepted-contact gate (inbound audit): a
        // pending/declined/unknown peer's deposit is
        // never fetched and never acked — no online
        // confirmation, no bandwidth burn. It lands
        // on the first poll after acceptance instead.
        // SOS is the deliberate emergency exemption
        // (blocked senders already excluded from
        // `session_peers`; signature verified in the
        // SOS handler), mirroring the live path. A small
        // envelope deposit is the other exemption: the
        // contact request/accept that acceptance depends
        // on rides it, and refusing to fetch it until
        // acceptance was a chicken-and-egg that stranded
        // every offline-first request. Ingest still
        // refuses (unacked, undeduped) anything but the
        // contact-flow exemptions from a pending peer,
        // and the size cap bounds the bandwidth a pending
        // peer can make us spend finding that out.
        let gate_open = peer_may_use_mailbox(state, &hit.peer);
        if !mailbox_fetch_allowed(hit.manifest.kind, hit.manifest.payload_len, gate_open) {
            continue;
        }
        // Media placeholder rows (header live, bytes
        // missing) must still fetch; only a row with
        // media landed counts as done.
        let existing = state
            .store
            .get_message(&hit.manifest.message_id.to_string())
            .ok()
            .flatten();
        if inbox.contains(hit.manifest.message_id)
            || existing.as_ref().is_some_and(|record| {
                hit.manifest.kind != MailboxPayloadKind::MediaBytes || record.media_id.is_some()
            })
        {
            // Already landed (or gate-refused and
            // deduped locally): ack only deposits we
            // were allowed to fetch, so a refused
            // deposit never confirms we are online.
            if mailbox_fetch_allowed(hit.manifest.kind, hit.manifest.payload_len, gate_open) {
                spawn_ack(
                    dht.clone(),
                    hit.secret,
                    hit.peer.clone(),
                    state.local_peer_id.clone(),
                    hit.epoch,
                    hit.slot,
                    hit.manifest.message_id,
                    now,
                );
            }
            continue;
        }
        // Refused/Retry deposits back off instead of
        // re-fetching + re-ingesting every burst poll
        // (media: whole-file re-download) until expiry.
        // No ack, no dedupe: the deposit stays live and
        // lands on the first due poll — immediately if
        // the mailbox gate has opened since the refusal.
        if !refused_retry_due(state, &hit.peer, hit.manifest.message_id, gate_open, now) {
            continue;
        }
        if hit.manifest.kind == MailboxPayloadKind::MediaBytes
            && !transfer_offer_app::dht_download_wanted_for(
                state,
                &hit.peer,
                hit.manifest.message_id,
                hit.manifest.media_kind.as_deref(),
            )
        {
            // slice9: held file deposit (known offered/
            // paused/declined entry, or a manifest declaring
            // `file` with no entry yet from a capable/
            // unknown sender): do not download or spool it
            // before Accept; no ack, retry after the entry
            // goes Active. Legacy manifests (no media kind)
            // and non-file kinds download once and park at
            // ingest instead.
            continue;
        }
        if hit.manifest.kind == MailboxPayloadKind::MediaBytes {
            // One spool download per message id per round:
            // the same deposit visible in two slots/epochs
            // must not race itself on one spool path or
            // burn the bandwidth twice. The duplicate
            // action carries a Retry outcome; phase 2b
            // acks it instead if the first copy landed,
            // and the next poll retries if it did not.
            if !media_download_ids.insert(hit.manifest.message_id) {
                actions.push(SlotAction::Media(hit, Some(Err(IngestOutcome::Retry))));
                continue;
            }
            let action_index = actions.len();
            let dht = dht.clone();
            let media_semaphore = media_semaphore.clone();
            let data_dir = state.data_dir.clone();
            let local = state.local_peer_id.clone();
            let secret = hit.secret;
            let peer = hit.peer.clone();
            let epoch = hit.epoch;
            let manifest = hit.manifest.clone();
            media_fetches.spawn(async move {
                // Fail-closed: no permit, no download —
                // proceeding unbounded is how a closed
                // semaphore becomes a spool/bandwidth
                // flood. Retry backs off like any other
                // refused deposit; nothing is acked.
                let Ok(_permit) = media_semaphore.acquire_owned().await else {
                    return (action_index, Err(IngestOutcome::Retry));
                };
                let downloaded = download_media_deposit(
                    &data_dir, &local, &*dht, &secret, &peer, epoch, &manifest,
                )
                .await;
                (action_index, downloaded)
            });
            actions.push(SlotAction::Media(hit, None));
            continue;
        }
        let action_index = actions.len();
        let dht = dht.clone();
        let fetch_semaphore = fetch_semaphore.clone();
        let byte_semaphore = byte_semaphore.clone();
        let secret = hit.secret;
        let peer = hit.peer.clone();
        let local = state.local_peer_id.clone();
        let epoch = hit.epoch;
        let manifest = hit.manifest.clone();
        fetches.spawn(async move {
            // Fail-closed, as for media above: a closed
            // fetch/byte semaphore refuses the fetch
            // (backed off, unacked) instead of running
            // it outside the count/byte bounds.
            let Ok(_permit) = fetch_semaphore.acquire_owned().await else {
                return (
                    action_index,
                    Err("dht mailbox fetch semaphore closed".to_string()),
                );
            };
            // Byte budget: a 30 MiB envelope fetches alone,
            // text envelopes fetch fully parallel.
            let kib = u32::try_from(
                manifest
                    .payload_len
                    .div_ceil(1024)
                    .clamp(1, PAYLOAD_FETCH_BUDGET_KIB as u64),
            )
            .unwrap_or(1);
            let Ok(_bytes) = byte_semaphore.acquire_many_owned(kib).await else {
                return (
                    action_index,
                    Err("dht mailbox fetch byte semaphore closed".to_string()),
                );
            };
            let payload_outcome = fetch_payload(
                &*dht,
                &secret,
                &peer,
                &local,
                epoch,
                &manifest,
                LOOKUP_TIMEOUT,
            )
            .await
            .map_err(|e| e.to_string());
            (action_index, payload_outcome)
        });
        actions.push(SlotAction::Payload(hit, None));
    }
    while let Some(joined) = fetches.join_next().await {
        if let Ok((action_index, payload_outcome)) = joined
            && let Some(SlotAction::Payload(_, slot)) = actions.get_mut(action_index)
        {
            *slot = Some(payload_outcome);
        }
    }
    // Phase 2b: payload ingest BEFORE joining media
    // downloads. A large media spool (minutes on a slow
    // DHT) used to sit in front of every text/contact
    // payload in the round — an accept/request deposit
    // landed only after the media finished. Payloads
    // ingest first (slot order among themselves), then
    // media joins and ingests (slot order among media);
    // ratchet order within each kind is unchanged, and a
    // media placeholder's header message is a payload
    // that now lands before its bytes finalize.
    let mut actions: Vec<Option<SlotAction>> = actions.into_iter().map(Some).collect();
    for pass in 0..2 {
        if pass == 1 {
            // Media downloads ran concurrently with the
            // payload fetches + ingest above; collect
            // their spool outcomes now.
            while let Some(joined) = media_fetches.join_next().await {
                if let Ok((action_index, downloaded)) = joined
                    && let Some(Some(SlotAction::Media(_, slot))) = actions.get_mut(action_index)
                {
                    *slot = Some(downloaded);
                }
            }
        }
        for slot in &mut actions {
            let take = matches!(
                slot,
                Some(SlotAction::Payload(..)) if pass == 0
            ) || matches!(slot, Some(SlotAction::Media(..)) if pass == 1);
            if !take {
                continue;
            }
            let Some(action) = slot.take() else {
                continue;
            };
            match action {
                SlotAction::Media(hit, downloaded) => {
                    // A duplicate deposit of an id that landed
                    // earlier in this same round: ack, and
                    // drop any spool downloaded for it.
                    if inbox.contains(hit.manifest.message_id) {
                        if let Some(Ok(spool_path)) = &downloaded {
                            let _ = std::fs::remove_file(spool_path);
                        }
                        spawn_ack(
                            dht.clone(),
                            hit.secret,
                            hit.peer.clone(),
                            state.local_peer_id.clone(),
                            hit.epoch,
                            hit.slot,
                            hit.manifest.message_id,
                            now,
                        );
                        continue;
                    }
                    // Spool already downloaded in phase 2a;
                    // finalize serially here, ack only after
                    // successful finalize.
                    let outcome = match downloaded {
                        Some(Ok(spool_path)) => {
                            // Finalize = full-file hash + copy +
                            // store writes: synchronous heavy work
                            // that must not occupy a Tokio worker
                            // (2-4 total; node/DHT/signalling starve
                            // behind it and the fetch timeout cannot
                            // cancel sync code). spawn_blocking,
                            // awaited here so slot order stays serial.
                            let blocking_state = state.clone();
                            let peer = hit.peer.clone();
                            let manifest = hit.manifest.clone();
                            let blocking_spool = spool_path.clone();
                            let outcome = tokio::task::spawn_blocking(move || {
                                ingest_media_spool(
                                    &blocking_state,
                                    &peer,
                                    &manifest,
                                    &blocking_spool,
                                )
                            })
                            .await
                            .unwrap_or(IngestOutcome::Retry);
                            let _ = std::fs::remove_file(&spool_path);
                            outcome
                        }
                        Some(Err(outcome)) => outcome,
                        None => {
                            warn!(
                                "dht mailbox media fetch from {} did not complete; retry next poll",
                                hit.peer
                            );
                            IngestOutcome::Retry
                        }
                    };
                    if outcome == IngestOutcome::Landed {
                        clear_refused_deposit(state, &hit.peer, hit.manifest.message_id, now);
                        landed += 1;
                        messages_changed = true;
                        inbox.record(hit.manifest.message_id, now);
                        inbox_changed = true;
                        spawn_ack(
                            dht.clone(),
                            hit.secret,
                            hit.peer.clone(),
                            state.local_peer_id.clone(),
                            hit.epoch,
                            hit.slot,
                            hit.manifest.message_id,
                            now,
                        );
                    } else {
                        // Refused/Retry: no dedupe record, no
                        // ack — the deposit stays live until
                        // expiry instead of losing mail nobody
                        // received, but the next attempt backs
                        // off (see `refused_deposits`) instead
                        // of re-downloading the whole file on
                        // every burst poll.
                        note_refused_deposit(
                            state,
                            &hit.peer,
                            hit.manifest.message_id,
                            peer_may_use_mailbox(state, &hit.peer),
                            now_millis(),
                        );
                    }
                }
                SlotAction::Payload(hit, payload_outcome) => {
                    if inbox.contains(hit.manifest.message_id) {
                        spawn_ack(
                            dht.clone(),
                            hit.secret,
                            hit.peer.clone(),
                            state.local_peer_id.clone(),
                            hit.epoch,
                            hit.slot,
                            hit.manifest.message_id,
                            now,
                        );
                        continue;
                    }
                    match payload_outcome {
                        Some(Ok(Some(payload))) => {
                            // Ingest = ratchet decrypt + custom-frame
                            // cascade + encrypted-store writes, all
                            // synchronous: on a Tokio worker it starves
                            // the node task and cannot be cancelled by
                            // the fetch timeout. spawn_blocking, awaited
                            // here so slot/ratchet order stays serial.
                            // A panicked ingest task is Retry (no ack,
                            // no dedupe), never a lost deposit.
                            let blocking_state = state.clone();
                            let peer = hit.peer.clone();
                            let kind = hit.manifest.kind;
                            let outcome = tokio::task::spawn_blocking(move || {
                                ingest(&blocking_state, &peer, kind, &payload)
                            })
                            .await
                            .unwrap_or(IngestOutcome::Retry);
                            if outcome == IngestOutcome::Landed {
                                clear_refused_deposit(
                                    state,
                                    &hit.peer,
                                    hit.manifest.message_id,
                                    now,
                                );
                                landed += 1;
                                messages_changed = true;
                                // Dedupe + ack only after a
                                // successful ingest (all kinds):
                                // a refused deposit retries next
                                // poll until mailbox expiry. Ack
                                // (= sender marks delivered) only
                                // what actually landed; a refused
                                // deposit confirms nothing.
                                inbox.record(hit.manifest.message_id, now);
                                inbox_changed = true;
                                spawn_ack(
                                    dht.clone(),
                                    hit.secret,
                                    hit.peer.clone(),
                                    state.local_peer_id.clone(),
                                    hit.epoch,
                                    hit.slot,
                                    hit.manifest.message_id,
                                    now,
                                );
                            } else {
                                note_refused_deposit(
                                    state,
                                    &hit.peer,
                                    hit.manifest.message_id,
                                    peer_may_use_mailbox(state, &hit.peer),
                                    now_millis(),
                                );
                            }
                        }
                        Some(Ok(None)) => {
                            info!(
                                "dht mailbox manifest {} from {} has missing chunks; backing off",
                                hit.manifest.message_id, hit.peer
                            );
                            note_refused_deposit(
                                state,
                                &hit.peer,
                                hit.manifest.message_id,
                                peer_may_use_mailbox(state, &hit.peer),
                                now_millis(),
                            );
                        }
                        Some(Err(e)) => {
                            warn!("dht mailbox fetch from {} failed: {e}", hit.peer);
                            note_refused_deposit(
                                state,
                                &hit.peer,
                                hit.manifest.message_id,
                                peer_may_use_mailbox(state, &hit.peer),
                                now_millis(),
                            );
                        }
                        None => {
                            warn!(
                                "dht mailbox fetch from {} did not complete; backing off",
                                hit.peer
                            );
                            note_refused_deposit(
                                state,
                                &hit.peer,
                                hit.manifest.message_id,
                                peer_may_use_mailbox(state, &hit.peer),
                                now_millis(),
                            );
                        }
                    }
                }
            }
        }
    }
    if inbox_changed {
        save_inbox(state, &inbox);
    }
    flush_refused_deposits(state);
    if messages_changed && let Some(weak) = app_weak() {
        refresh_messages_from_event_loop(state, &weak);
    }
    // Acks are detached (see `spawn_ack`): messages are
    // visible, and the poll loop must not sit out the
    // ack tail before its wake-pending rerun or the
    // housekeeping round. The keeper's ack guard reads
    // outgoing slots only, so it never needed these
    // incoming tombstones landed first.
    landed
}

/// What one fetched deposit did, for ack/inbox honesty.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IngestOutcome {
    /// Applied through the same gates as the live path.
    Landed,
    /// Refused by the accepted-contact/conversation gate
    /// or malformed: no dedupe record, no ack; retry next
    /// poll until mailbox expiry.
    Refused,
    /// Transient (no UI handle yet): retry next poll,
    /// no inbox record, no ack.
    Retry,
}

/// Whether trust-gate admission discards a contact request
/// before it ever surfaces (blocked, revoked device,
/// identity changed, pre-decline replay, cooldown,
/// credential expired). Such a request must not earn the
/// mailbox ack/dedupe: it did not land. `AlreadyAccepted`
/// passes through — the contact book ignores the duplicate
/// and re-sends our accept, so landed is honest there.
/// Pure for tests; mirrors the pass-through in
/// `contact_presence::handle_frame_inner`.
fn contact_request_discarded(admission: aether_messaging::trust::RequestAdmission) -> bool {
    !matches!(
        admission,
        aether_messaging::trust::RequestAdmission::Admit
            | aether_messaging::trust::RequestAdmission::Discard(
                aether_messaging::trust::DiscardReason::AlreadyAccepted
            )
    )
}

#[expect(clippy::too_many_lines)] // one cohesive ingest dispatch
fn ingest(
    state: &Arc<AppState>,
    peer: &str,
    kind: MailboxPayloadKind,
    payload: &[u8],
) -> IngestOutcome {
    match kind {
        MailboxPayloadKind::Envelope => {
            let Ok(envelope) = serde_json::from_slice::<Envelope>(payload) else {
                warn!("dht mailbox envelope from {peer} is malformed");
                return IngestOutcome::Refused;
            };
            // Same accepted-contact/conversation gate as
            // the live path, before the store mutates: a
            // deposit must not bypass it (pending peer,
            // foreign direct chat, Saved Messages, ...).
            if !inbound_envelope_allowed(state, peer, &envelope) {
                info!("dht mailbox envelope from {peer} refused by inbound gate");
                return IngestOutcome::Refused;
            }
            match state.session.handle_envelope(peer, envelope) {
                Ok(handled) => {
                    if let Some(custom) = handled.custom {
                        // Custom frames (the contact request/
                        // accept above all) dispatch through the
                        // exact live handler. Swallowing them
                        // here acked the deposit as landed while
                        // the request never reached the contact
                        // book — deposited, fetched, and lost.
                        // Contact bootstrap frames must surface
                        // with no live window (push-woken /
                        // background process): book transition,
                        // notification and Accept surface run
                        // from stored state, exactly like the
                        // first-contact deposit surface. Gating
                        // them on `app_weak()` left a deposited
                        // request unacked and unsurfaced until
                        // the user happened to open the UI —
                        // the receiver never saw PendingIncoming
                        // or the notification. Other custom
                        // kinds still retry for a UI handle.
                        //
                        // Ack honesty: a contact request the
                        // trust gate discards never surfaces,
                        // so this mailbox copy must not be
                        // acked/deduped as landed — the
                        // tombstone retired the sender's only
                        // store-forward copy (and its keeper
                        // seeding) while the receiver showed
                        // nothing. Refused leaves it unacked
                        // and undeduped: the next poll retries
                        // (cooldown/cutoff may pass, an identity
                        // decision may resolve) until deposit
                        // expiry. Admission is a pure read and
                        // dispatch re-checks it in
                        // contact_presence; checking here
                        // threads the outcome into the ack
                        // decision on both the UI and
                        // background dispatch paths. A room
                        // redeem `Rejected` is terminal-consumed
                        // in its handler and stays Landed below.
                        if custom.kind == "contact_request"
                            && let Ok(Some(frame)) =
                                aether_messaging::contact::ContactFrame::from_custom_frame(&custom)
                            && frame.action == aether_messaging::contact::ContactAction::Request
                            && frame.peer_id == peer
                            && contact_request_discarded(
                                crate::trust_gate_app::admit_contact_request(
                                    state,
                                    peer,
                                    frame.created_millis,
                                ),
                            )
                        {
                            // Preserve the handler discard
                            // branch's punch: a discarded
                            // duplicate must not kill dialling
                            // for a request already pending or
                            // accepted (eligibility and the
                            // punch limiter inside refuse/throttle
                            // the rest, so per-poll retries are
                            // harmless).
                            crate::warm_pool_app::schedule_punch(
                                state,
                                peer,
                                crate::warm_pool_app::PunchTrigger::ContactRequest,
                            );
                            warn!(
                                "dht mailbox contact request from {peer} discarded by trust gate; left unacked/undeduped for retry"
                            );
                            return IngestOutcome::Refused;
                        }
                        // Room redeem ack honesty: a retryable
                        // redeem (unknown room, burn without
                        // surface) must not ack/dedupe.
                        if custom.kind == "ephemeral_room_redeem" {
                            let consumption = match app_weak() {
                                Some(weak) => crate::ephemeral_room_app::handle_frame_typed(
                                    state, &weak, peer, &custom,
                                ),
                                None => crate::ephemeral_room_app::handle_frame_background_typed(
                                    state, peer, &custom,
                                ),
                            };
                            if !consumption.settled() {
                                warn!(
                                    "dht mailbox room redeem from {peer} unsettled ({consumption:?}); left unacked/undeduped for retry"
                                );
                                return IngestOutcome::Refused;
                            }
                            info!("dht mailbox room redeem from {peer} ingested");
                            return IngestOutcome::Landed;
                        }
                        match app_weak() {
                            Some(weak) => {
                                let _ = handle_custom_frame(state, &weak, peer, &custom);
                            }
                            None if matches!(
                                custom.kind.as_str(),
                                "contact_request"
                                    | "contact_accept"
                                    | "contact_decline"
                                    | "contact_block"
                            ) =>
                            {
                                let _ = crate::contact_presence::handle_frame_background(
                                    state, peer, &custom,
                                );
                            }
                            None if custom.kind == "ephemeral_room_redeem" => {
                                let _ = crate::ephemeral_room_app::handle_frame_background(
                                    state, peer, &custom,
                                );
                            }
                            None => {
                                warn!(
                                    "dht mailbox custom frame from {peer}: no UI handle yet; retry next poll"
                                );
                                return IngestOutcome::Retry;
                            }
                        }
                        // Ack honesty for accepts, mirroring
                        // the discarded-request check above:
                        // an accept the book ignored as stale
                        // (still PendingOutgoing after
                        // dispatch) must not be acked/deduped
                        // as landed, or the tombstone retires
                        // the sender's only store-forward copy
                        // while the requester never transitions.
                        // Refused retries next poll; once the
                        // book leaves PendingOutgoing (accepted
                        // via any route) the copy lands/acks.
                        if custom.kind == "contact_accept"
                            && state.contact_book.lock().is_ok_and(|book| {
                                book.state(peer)
                                    == Some(
                                        aether_messaging::contact::ContactState::PendingOutgoing,
                                    )
                            })
                        {
                            warn!(
                                "dht mailbox contact accept from {peer} did not transition book from PendingOutgoing; left unacked/undeduped for retry"
                            );
                            return IngestOutcome::Refused;
                        }
                        if custom.kind == "contact_accept" {
                            // Acceptance landed off the node
                            // task: a gate-parked first
                            // message replays now.
                            crate::queue_replay_parked_frames(state, peer);
                        }
                        info!("dht mailbox custom frame from {peer} ingested");
                        return IngestOutcome::Landed;
                    }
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
                    IngestOutcome::Landed
                }
                Err(e) => {
                    warn!("dht mailbox envelope from {peer} rejected: {e}");
                    IngestOutcome::Refused
                }
            }
        }
        MailboxPayloadKind::MediaPointer => {
            info!(
                "dht mailbox media pointer from {peer}: {} bytes",
                payload.len()
            );
            IngestOutcome::Refused
        }
        MailboxPayloadKind::SosFrame => {
            // SOS deposit: same verify/dedupe/banner/
            // notification/relay path as the live mesh.
            // `peer` is the depositing peer — the ack-return
            // parent if this alert is relayed/acked onward.
            let Some(frame) = parse_sos_mailbox_payload(payload) else {
                warn!("dht mailbox SOS payload from {peer} is malformed or non-SOS");
                return IngestOutcome::Refused;
            };
            let Some(weak) = app_weak() else {
                warn!("dht mailbox SOS from {peer}: no UI handle yet; retry next poll");
                return IngestOutcome::Retry;
            };
            let handled = sos_app::handle_frame(state, &weak, peer, &frame);
            info!("dht mailbox SOS frame from {peer} handled={handled}");
            if handled {
                IngestOutcome::Landed
            } else {
                IngestOutcome::Refused
            }
        }
        MailboxPayloadKind::MediaBytes => {
            warn!("dht mailbox media bytes from {peer} reached envelope ingest");
            IngestOutcome::Refused
        }
        MailboxPayloadKind::StoryFrame => {
            // Story deposits are owned by the story DHT poll;
            // the generic mailbox fetch only logs them.
            info!(
                "dht mailbox story frame from {peer}: {} bytes (story poll owns ingest)",
                payload.len()
            );
            IngestOutcome::Refused
        }
        MailboxPayloadKind::KeyRotationGossipFrame => {
            // Key-rotation gossip deposit: exact live gossip
            // gates (statement signatures, local group
            // relevance, sender membership, accepted-contact
            // anchor). Only an applied statement is Landed
            // (earns the ack); unanchored/refused retries on
            // later polls until statement expiry, so a
            // predecessor accepted — or a group joined — in
            // the meantime still links.
            let Some(frame) = parse_key_rotation_mailbox_payload(payload) else {
                warn!("dht mailbox key-rotation payload from {peer} is malformed or non-gossip");
                return IngestOutcome::Refused;
            };
            if matches!(
                key_rotation_app::handle_frame_outcome(state, peer, &frame),
                key_rotation_app::GossipOutcome::Landed
            ) {
                info!("dht mailbox key-rotation gossip from {peer} applied");
                IngestOutcome::Landed
            } else {
                IngestOutcome::Refused
            }
        }
        MailboxPayloadKind::LeaveFrame => {
            // Leave deposit: exact live leave gates
            // (envelope sender == leaver, current
            // membership, owner guard). Applied — or the
            // leaver already gone via the live copy —
            // earns the ack; refused (unknown group,
            // owner guard, stale/future frame) retries on
            // later polls until deposit expiry.
            let Some(frame) = parse_leave_mailbox_payload(payload) else {
                warn!("dht mailbox leave payload from {peer} is malformed or non-leave");
                return IngestOutcome::Refused;
            };
            match leave_app::handle_deposit_frame(state, peer, &frame) {
                leave_app::LeaveIngest::Applied | leave_app::LeaveIngest::AlreadyGone => {
                    info!("dht mailbox leave from {peer} applied");
                    IngestOutcome::Landed
                }
                leave_app::LeaveIngest::Retry => IngestOutcome::Retry,
                leave_app::LeaveIngest::Refused => IngestOutcome::Refused,
            }
        }
        MailboxPayloadKind::CallSignalFrame => {
            // Call offer/answer deposit: the payload is the
            // exact sealed (`AESS01`) signalling frame the
            // live path carries. Decrypt + hybrid-verify +
            // ring through the identical gates
            // (`open_signaling_envelope` +
            // `handle_call_signaling`); a deposit can never
            // ring anyone the live copy could not. Handling
            // is async (answer setup), so it runs on the
            // runtime; Landed here means the frame verified
            // and was handed to the call handler — the ack
            // then stops the keeper re-seeding a ringing
            // offer. A frame that does not verify (duplicate
            // of a live copy already consumed, expired,
            // forged) is Refused and retries until the
            // short deposit expiry, never acked.
            let Some(sealed) = payload.strip_prefix(crate::SEALED_MEDIA_MAGIC.as_slice()) else {
                warn!("dht mailbox call-signal payload from {peer} is not a sealed frame");
                return IngestOutcome::Refused;
            };
            let Ok(plain) = state.session.decrypt_bytes_for_peer(peer, sealed) else {
                // No session yet + accepted contact: park
                // for replay on handshake and trigger
                // establishment, instead of retrying a
                // deposit that can never decrypt.
                if !state.session.has_session(peer) && crate::peer_is_accepted_contact(state, peer)
                {
                    let parked = crate::park_pending_ratchet_frame(state, peer, payload);
                    crate::contact_presence::on_parked_ratchet_frame(state, peer);
                    info!(
                        "dht mailbox call-signal from {peer} {} (no session yet)",
                        if parked {
                            "parked for replay"
                        } else {
                            "dropped"
                        }
                    );
                } else {
                    info!(
                        "dht mailbox call-signal from {peer} did not decrypt (duplicate or stale)"
                    );
                }
                return IngestOutcome::Refused;
            };
            let Some(signal) = crate::open_signaling_envelope(state, peer, &plain) else {
                info!("dht mailbox call-signal from {peer} refused by signalling gates");
                return IngestOutcome::Refused;
            };
            let Ok(peer_id) = peer.parse::<iroh::EndpointId>() else {
                return IngestOutcome::Refused;
            };
            let state = state.clone();
            let peer_owned = peer.to_string();
            let runtime = state.runtime.handle().clone();
            runtime.spawn(async move {
                let handled = crate::handle_call_signaling(&state, &peer_id, signal).await;
                info!("dht mailbox call-signal from {peer_owned} handled={handled}");
                // A ring from a DHT deposit must reach the same
                // surfaces as a live offer: repaint/incoming
                // screen and the Telecom snapshot that opens
                // the full-screen ringing UI in the background.
                if handled && let Some(weak) = crate::app_weak() {
                    crate::schedule_ui_refresh(&state, &weak, crate::ui_refresh::CALL);
                }
            });
            IngestOutcome::Landed
        }
    }
}

/// Download a `MediaBytes` deposit into a spool file
/// (phase 2a, parallel across deposits; finalize stays
/// serial in phase 2b via [`ingest_media_spool`], the
/// exact live-transfer path). RAM never scales with
/// size. `Ok(spool_path)` hands spool ownership to the
/// caller, which removes it after finalize; every
/// failure path removes its partial spool here and
/// reports the ingest outcome to record.
#[allow(clippy::too_many_arguments)]
async fn download_media_deposit(
    data_dir: &std::path::Path,
    local_peer_id: &str,
    dht: &dyn aether_p2p::DhtRecordStore,
    secret: &[u8; 32],
    peer: &str,
    epoch: u64,
    manifest: &MailboxManifest,
) -> std::result::Result<std::path::PathBuf, IngestOutcome> {
    let incoming = data_dir.join("incoming");
    if std::fs::create_dir_all(&incoming).is_err() {
        return Err(IngestOutcome::Retry);
    }
    let spool_path = incoming.join(format!("mailbox-{}.spool", manifest.message_id));
    let fetched = {
        let Ok(mut spool) = std::fs::File::create(&spool_path) else {
            return Err(IngestOutcome::Retry);
        };
        fetch_payload_to_writer(
            dht,
            secret,
            peer,
            local_peer_id,
            epoch,
            manifest,
            LOOKUP_TIMEOUT,
            &mut spool,
        )
        .await
    };
    match fetched {
        Ok(Some(written)) if written == manifest.payload_len => Ok(spool_path),
        Ok(Some(_)) => {
            let _ = std::fs::remove_file(&spool_path);
            Err(IngestOutcome::Refused)
        }
        Ok(None) => {
            let _ = std::fs::remove_file(&spool_path);
            Err(IngestOutcome::Retry)
        }
        Err(e) => {
            warn!("dht mailbox media fetch from {peer} failed: {e}");
            let _ = std::fs::remove_file(&spool_path);
            Err(IngestOutcome::Retry)
        }
    }
}

fn ingest_media_spool(
    state: &Arc<AppState>,
    peer: &str,
    manifest: &MailboxManifest,
    spool_path: &std::path::Path,
) -> IngestOutcome {
    let Ok(mut spool) = std::fs::File::open(spool_path) else {
        return IngestOutcome::Retry;
    };
    let Ok((header, offset)) = read_media_mailbox_header(&mut spool) else {
        warn!("dht mailbox media from {peer}: malformed header");
        return IngestOutcome::Refused;
    };
    drop(spool);
    if header.transfer_id != manifest.message_id
        || offset.saturating_add(header.size_bytes) != manifest.payload_len
    {
        warn!("dht mailbox media from {peer}: header/manifest mismatch");
        return IngestOutcome::Refused;
    }
    // Conversation gate: existing conversation must be the
    // direct chat with this peer; no foreign/group inject.
    if let Ok(Some(conversation)) = state.store.get_conversation(&header.conversation_id) {
        let peer_of = Uuid::parse_str(&header.conversation_id)
            .ok()
            .and_then(|id| state.session.peer_of_conversation(id).ok());
        if conversation.kind != "direct"
            || peer_of.as_deref().is_some_and(|owner| {
                owner != peer
                    && state.session.canonical_identity(owner)
                        != state.session.canonical_identity(peer)
            })
        {
            warn!("dht mailbox media from {peer} refused by conversation gate");
            return IngestOutcome::Refused;
        }
    }
    if header
        .expires_at_millis
        .is_some_and(|expiry| expiry <= now_millis())
    {
        info!(
            "dht mailbox media {} already expired; consumed",
            header.transfer_id
        );
        return IngestOutcome::Landed;
    }
    let Ok(endpoint) = peer.parse::<iroh::EndpointId>() else {
        return IngestOutcome::Refused;
    };
    let file_header = FileHeader {
        kind: "file-header".to_string(),
        transfer_id: header.transfer_id,
        file_name: header.file_name.clone(),
        media_kind: header.media_kind.clone(),
        conversation_id: header.conversation_id.clone(),
        size_bytes: header.size_bytes,
        total_chunks: u32::try_from(header.size_bytes.div_ceil(FILE_CHUNK_BYTES as u64).max(1))
            .unwrap_or(u32::MAX),
        blake3_hex: header.blake3_hex.clone(),
        view_once: header.view_once,
        expires_at_millis: header.expires_at_millis,
        caption: header.caption.clone(),
        reply_to: header.reply_to.clone(),
        forwarded_from: header.forwarded_from.clone(),
        sent_millis: header.sent_millis,
        album: header.album.clone(),
    };
    // slice9 falsify (DHT bypass): a deposited file is
    // held to the live receiver gate. Capable/unknown
    // sender with no accepted entry: park as a waiting
    // offer and refuse finalize (spool removed by the
    // caller, deposit unacked until Accept + re-fetch).
    if !transfer_offer_app::dht_file_admitted(
        state,
        peer,
        header.transfer_id,
        &header.media_kind,
        &header.file_name,
        &header.blake3_hex,
        header.size_bytes,
        &header.conversation_id,
    ) {
        info!(
            "dht mailbox file {} held until accept; not finalizing",
            header.transfer_id
        );
        return IngestOutcome::Refused;
    }
    // In-progress row first (id == transfer/message id),
    // exactly as the live header path, so finalize updates
    // that row and a failed finalize retries into it.
    ensure_download_placeholder(state, &endpoint, &file_header);
    if finalize_partial_inner(
        state,
        &endpoint,
        spool_path,
        header.size_bytes,
        &file_header,
        offset,
    ) {
        if let Ok(conversation_id) = Uuid::parse_str(&header.conversation_id) {
            crate::push::notify_for_incoming_message(state, conversation_id, peer, None);
        }
        IngestOutcome::Landed
    } else {
        warn!("dht mailbox media from {peer} did not finalize; retry next poll");
        IngestOutcome::Retry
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
        let handle = state.runtime.handle().clone();
        handle.spawn(async move {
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
    if state.session.session_handshake_hash(recipient).is_err() {
        return;
    }
    let book = load_outbox(state);
    if book.contains(message_id) {
        info!("dht mailbox SOS deposit {message_id} for {recipient} already in flight; deduped");
        return;
    }
    // Location-update supersede: updates land about once a
    // minute, a recipient pair has only MANIFEST_SLOTS
    // slots. Keep at most one update deposit per (alert,
    // recipient): a newer sequence retires the older ones
    // and reuses a slot (the DHT manifest is overwritten in
    // place); an older sequence arriving after a newer
    // deposit is dropped, never seeded — the receiver's
    // book would reject it as stale anyway.
    let update_identity =
        parse_sos_mailbox_payload(&payload).and_then(|frame| sos_location_update_identity(&frame));
    let mut superseded_ids: Vec<Uuid> = Vec::new();
    let mut reused_slot: Option<u8> = None;
    let mut last_seq: i64 = 0;
    if let Some((alert_id, sequence)) = update_identity {
        for entry in &book.entries {
            if entry.to_peer != recipient || entry.kind != MailboxPayloadKind::SosFrame {
                continue;
            }
            let Some((entry_alert, entry_sequence)) = parse_sos_mailbox_payload(&entry.payload)
                .and_then(|frame| sos_location_update_identity(&frame))
            else {
                continue;
            };
            if entry_alert != alert_id {
                continue;
            }
            if entry_sequence > sequence {
                info!(
                    "dht mailbox SOS location update #{sequence} for {recipient} superseded by deposited #{entry_sequence}; not seeded"
                );
                return;
            }
            superseded_ids.push(entry.message_id);
            reused_slot.get_or_insert(entry.slot);
            last_seq = last_seq.max(entry.last_seq);
        }
    }
    let Some(slot) = reused_slot.or_else(|| book.free_slot_at(recipient, now_millis())) else {
        warn!("dht mailbox SOS slots full for {recipient}; deposit {message_id} not seeded");
        return;
    };
    let Some(dht) = rendezvous_app::dht_client(state) else {
        return;
    };
    publish_and_register_deposit(
        state,
        &dht,
        DepositPublish {
            message_id,
            recipient,
            payload,
            kind: SOS_MAILBOX_KIND,
            label: "SOS",
            slot,
            last_seq,
            ttl_millis: ttl,
            superseded_ids: &superseded_ids,
        },
    )
    .await;
}

/// Deposit TTL for a call offer/answer: just past the
/// 45 s ring window, so a sleeping peer woken by the push
/// ping (or returning to the app) still fetches and rings
/// inside the caller's retransmit window, and a stale
/// offer never rings minutes later.
const CALL_SIGNAL_DEPOSIT_TTL_MILLIS: u64 = 60_000;

/// Deposit one sealed call-signalling frame (offer/answer)
/// on the recipient's DHT mailbox and wake-ping them: the
/// last-resort delivery path when the direct dial fails
/// (backgrounded app, stale address, hard CGNAT) and no
/// volunteer relay is bound. Fire-and-forget; deduped by
/// payload hash, so offer retransmits deposit once. No-op
/// with DHT off, no session, or no free manifest slot —
/// the direct/relay retransmits keep running regardless.
pub(crate) fn deposit_call_signal(state: &Arc<AppState>, peer_id: &str, payload: &[u8]) -> bool {
    if !state.dht_enabled()
        || peer_id == state.local_peer_id
        || is_blocked(state, peer_id)
        || !state.session.has_session(peer_id)
        || !payload.starts_with(crate::SEALED_MEDIA_MAGIC.as_slice())
    {
        return false;
    }
    let mut material = b"aether call signal dht deposit v1".to_vec();
    material.extend_from_slice(peer_id.as_bytes());
    material.push(0);
    material.extend_from_slice(payload);
    let hex = aether_crypto::blake3_hex(&material);
    let mut bytes = [0u8; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    let message_id = Uuid::from_bytes(bytes);
    let book = load_outbox(state);
    if book.contains(message_id) {
        return true;
    }
    if rendezvous_app::dht_client(state).is_none() {
        return false;
    }
    let Some(slot) = book.free_slot_at(peer_id, now_millis()) else {
        info!("dht mailbox slots full for {peer_id}; call signal not deposited");
        wake_recipient(state, peer_id);
        return false;
    };
    let state = state.clone();
    let peer_id = peer_id.to_string();
    let payload = payload.to_vec();
    let runtime = state.runtime.handle().clone();
    runtime.spawn(async move {
        if load_outbox(&state).contains(message_id) {
            return;
        }
        let Some(dht) = rendezvous_app::dht_client(&state) else {
            return;
        };
        let registered = publish_and_register_deposit(
            &state,
            &dht,
            DepositPublish {
                message_id,
                recipient: &peer_id,
                payload,
                kind: MailboxPayloadKind::CallSignalFrame,
                label: "call-signal",
                slot,
                last_seq: 0,
                ttl_millis: CALL_SIGNAL_DEPOSIT_TTL_MILLIS,
                superseded_ids: &[],
            },
        )
        .await;
        if registered {
            wake_recipient(&state, &peer_id);
        }
    });
    true
}

/// Largest envelope deposit fetched from a peer who is not
/// (yet) an accepted contact: a contact frame payload is
/// capped at 64 KiB by the core parser, so twice that covers
/// the envelope wrapping with room to spare while bounding
/// pre-acceptance bandwidth.
const MAX_PRE_ACCEPTANCE_ENVELOPE_BYTES: u64 = 128 * 1_024;

/// Whether a manifest hit may be fetched at all. Accepted
/// contacts / own devices / fellow group members
/// (`peer_may_use_mailbox`) fetch everything; SOS always
/// fetches (emergency exemption); a small envelope fetches
/// pre-acceptance so the contact request/accept inside it
/// can land, with the ingest gate refusing the rest.
fn mailbox_fetch_allowed(
    kind: MailboxPayloadKind,
    payload_len: u64,
    may_use_mailbox: bool,
) -> bool {
    may_use_mailbox
        || kind == MailboxPayloadKind::SosFrame
        || (kind == MailboxPayloadKind::Envelope
            && payload_len <= MAX_PRE_ACCEPTANCE_ENVELOPE_BYTES)
}

/// Deterministic deposit id for a contact frame to one
/// recipient: retransmit rounds re-depositing the identical
/// request/accept dedupe against the outbox instead of
/// burning another manifest slot each round.
///
/// slice2 sender: identity is the stable request binding
/// (kind + request/conversation ids + crossed pair), NOT
/// the whole payload. Every retransmit rebuilds the frame
/// with a fresh `created_millis` (and possibly a renamed
/// display name), so hashing the payload minted a new
/// deposit id — and a new manifest slot — every 15 s round
/// until slots filled and the copy stopped depositing at
/// all, one of the ways Pending outlived every path.
/// Unparseable payloads keep the whole-payload identity.
fn contact_deposit_id(frame: &CustomFrame, recipient: &str) -> Uuid {
    let mut material = b"aether contact dht deposit v1".to_vec();
    material.extend_from_slice(frame.kind.as_bytes());
    material.push(0);
    let stable = serde_json::from_str::<serde_json::Value>(&frame.payload_json)
        .ok()
        .and_then(|value| {
            let field = |name: &str| value.get(name).and_then(|v| v.as_str()).map(str::to_string);
            Some(format!(
                "{}|{}|{}|{}",
                field("request_id")?,
                field("conversation_id")?,
                field("crossed_request_id").unwrap_or_default(),
                field("crossed_conversation_id").unwrap_or_default(),
            ))
        });
    match &stable {
        Some(stable) => material.extend_from_slice(stable.as_bytes()),
        None => material.extend_from_slice(frame.payload_json.as_bytes()),
    }
    material.push(0);
    material.extend_from_slice(recipient.as_bytes());
    let hex = aether_crypto::blake3_hex(&material);
    let mut bytes = [0u8; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    Uuid::from_bytes(bytes)
}

/// Frame kinds the contact mailbox deposit accepts: the
/// contact bootstrap pair plus the ephemeral-room redeem
/// (the node task's direct-failure fallback deposits all
/// three; refusing redeem here stranded the burn proof
/// whenever the live dial and the relay bind both failed).
/// Pure for tests.
fn contact_deposit_kind_allowed(kind: &str) -> bool {
    matches!(
        kind,
        "contact_request" | "contact_accept" | "ephemeral_room_redeem"
    )
}

/// How often a contact-frame deposit may re-trigger the
/// first-contact heal route for one peer. The mailbox copy
/// is sealed to the local session handshake hash; when the
/// sessions are asymmetric (accepted contact, one side
/// re-handshaked or sessionless) the receiver polls a
/// different hash — or no mailbox at all — and the copy is
/// stranded however live it looks locally. The first-contact
/// inbox is the one slot the receiver polls regardless of
/// session state, and its deposit re-establishes a symmetric
/// session, so contact deposits dual-route there. Throttled
/// because the trigger clears first-contact create throttles:
/// one heal round per interval is enough, the deposit it
/// creates is keeper-seeded between rounds.
const CONTACT_HEAL_ROUTE_INTERVAL_MILLIS: u64 = 600_000;

/// Whether the first-contact heal route is due for a peer
/// last triggered at `last_millis`. Pure for tests; a future
/// stamp (clock step) is not due.
fn heal_route_due(last_millis: Option<u64>, now_millis: u64) -> bool {
    last_millis
        .is_none_or(|last| now_millis.saturating_sub(last) >= CONTACT_HEAL_ROUTE_INTERVAL_MILLIS)
}

/// Trigger the first-contact deposit route for `peer_id`
/// (see [`CONTACT_HEAL_ROUTE_INTERVAL_MILLIS`]), throttled
/// per peer unless `force` (slot-full / undeposited: the
/// mailbox copy does not exist at all, so the heal route is
/// the only store-forward path and must not wait out the
/// throttle). Memory-only throttle: a restart re-triggers
/// once, which is the safe direction.
fn trigger_first_contact_heal(state: &AppState, peer_id: &str, now: u64, force: bool) {
    static LAST_HEAL: Mutex<Option<std::collections::HashMap<String, u64>>> = Mutex::new(None);
    let due = {
        let Ok(mut guard) = LAST_HEAL.lock() else {
            return;
        };
        let map = guard.get_or_insert_with(std::collections::HashMap::new);
        if force || heal_route_due(map.get(peer_id).copied(), now) {
            map.retain(|_, at| now.saturating_sub(*at) < CONTACT_HEAL_ROUTE_INTERVAL_MILLIS * 2);
            map.insert(peer_id.to_string(), now);
            true
        } else {
            false
        }
    };
    if due {
        info!(
            "dht mailbox contact deposit for {peer_id}: also triggering first-contact route (receiver may never poll this session hash)"
        );
        crate::first_contact_app::request_deposit_now(state, peer_id);
    }
}

/// Whether an outbox payload is itself a contact-frame
/// envelope (request/accept/redeem): such copies have no
/// queued message row to re-deposit from, so slot
/// preemption must never evict one for another.
fn payload_is_contact_frame(payload: &[u8]) -> bool {
    serde_json::from_slice::<Envelope>(payload).is_ok_and(|envelope| {
        envelope
            .custom
            .is_some_and(|custom| contact_deposit_kind_allowed(&custom.kind))
    })
}

/// Manifest slot a contact frame may preempt when all
/// [`MANIFEST_SLOTS`] slots for `peer_id` are busy, as
/// `(slot, victim message id)`. A contact frame is the
/// bootstrap every other copy depends on and has no queued
/// row: undeposited, it waits for a retransmit round that
/// may never run, while the copies it displaces here all
/// re-deposit from durable local state (queued message/media
/// rows) or are stale by design (call signal past its ring
/// window). Never evicted: another contact frame, SOS,
/// leave and key-rotation deposits (no re-deposit source, or
/// safety/group state). Within a class, never-published
/// copies go first, then earliest expiry. Pure for tests.
fn contact_slot_victim(
    entries: &[MailboxOutboxEntry],
    peer_id: &str,
    now: u64,
    self_id: Uuid,
) -> Option<(u8, Uuid)> {
    entries
        .iter()
        .filter(|entry| entry.to_peer == peer_id && entry.message_id != self_id)
        .filter_map(|entry| {
            let rank = if entry.is_expired(now) {
                0
            } else {
                match entry.kind {
                    MailboxPayloadKind::CallSignalFrame => 1,
                    MailboxPayloadKind::MediaBytes | MailboxPayloadKind::MediaPointer => 2,
                    MailboxPayloadKind::Envelope if !payload_is_contact_frame(&entry.payload) => 3,
                    MailboxPayloadKind::StoryFrame => 4,
                    MailboxPayloadKind::Envelope
                    | MailboxPayloadKind::SosFrame
                    | MailboxPayloadKind::LeaveFrame
                    | MailboxPayloadKind::KeyRotationGossipFrame => return None,
                }
            };
            Some((
                rank,
                u8::from(entry.last_published_millis > 0),
                entry.expires_millis,
                entry.slot,
                entry.message_id,
            ))
        })
        .min()
        .map(|(_, _, _, slot, message_id)| (slot, message_id))
}

/// One contact-frame deposit waiting for a manifest slot
/// (or a session, or the DHT client): persisted encrypted
/// like the rotation/leave queues, drained by the mailbox
/// poll. Without it a slot-full contact frame existed only
/// in the caller's retransmit schedule — if that schedule
/// ended (accept rounds exhausted, app killed), the frame
/// was silently never deposited.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PendingContactDeposit {
    message_id: Uuid,
    recipient: String,
    /// Serialized envelope carrying the contact frame.
    payload: Vec<u8>,
    expires_millis: u64,
}

/// Anti-DoS bound on pending contact deposits; expired
/// entries prune first and a full queue refuses loudly.
const MAX_PENDING_CONTACT_DEPOSITS: usize = 256;

fn load_pending_contact_deposits(state: &AppState) -> Vec<PendingContactDeposit> {
    state
        .store
        .get_app_state::<Vec<PendingContactDeposit>>(APP_STATE_PENDING_CONTACT_DEPOSITS)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_pending_contact_deposits(state: &AppState, pending: &[PendingContactDeposit]) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_PENDING_CONTACT_DEPOSITS, &pending)
    {
        warn!("dht mailbox pending contact deposits persist failed: {e}");
    }
}

/// Queue (or refresh) a pending contact deposit. Returns
/// `false` only when the bounded queue is full of live
/// entries — named in the log, never silent.
fn queue_pending_contact_deposit(
    state: &AppState,
    message_id: Uuid,
    recipient: &str,
    payload: Vec<u8>,
    now: u64,
) -> bool {
    let mut pending = load_pending_contact_deposits(state);
    pending.retain(|entry| entry.expires_millis > now);
    let entry = PendingContactDeposit {
        message_id,
        recipient: recipient.to_string(),
        payload,
        expires_millis: now.saturating_add(DEFAULT_MAILBOX_TTL_MILLIS),
    };
    if let Some(existing) = pending
        .iter_mut()
        .find(|existing| existing.message_id == message_id)
    {
        *existing = entry;
    } else if pending.len() >= MAX_PENDING_CONTACT_DEPOSITS {
        warn!("dht mailbox pending contact deposits full; {message_id} for {recipient} NOT queued");
        save_pending_contact_deposits(state, &pending);
        return false;
    } else {
        pending.push(entry);
    }
    save_pending_contact_deposits(state, &pending);
    true
}

/// Publish pending contact deposits onto the DHT. Runs
/// inside the mailbox poll housekeeping (and the simulation
/// round) before maintenance, so a deposit queued behind
/// full slots lands as soon as an ack frees one — or
/// preempts a re-depositable copy, exactly like the direct
/// path. Entries stay pending while no session exists (the
/// first-contact heal route is what establishes one);
/// expired/blocked/already-registered entries drop.
async fn drain_pending_contact_deposits(
    state: &Arc<AppState>,
    dht: &dyn aether_p2p::DhtRecordStore,
) {
    let now = now_millis();
    let pending = load_pending_contact_deposits(state);
    if pending.is_empty() {
        return;
    }
    let mut remaining: Vec<PendingContactDeposit> = Vec::new();
    let mut stuck = 0usize;
    for entry in pending {
        if entry.expires_millis <= now {
            warn!(
                "dht mailbox pending contact deposit {} for {} expired undeposited",
                entry.message_id, entry.recipient
            );
            continue;
        }
        if is_blocked(state, &entry.recipient) || load_outbox(state).contains(entry.message_id) {
            continue;
        }
        if !state.session.has_session(&entry.recipient) {
            trigger_first_contact_heal(state, &entry.recipient, now, false);
            stuck += 1;
            remaining.push(entry);
            continue;
        }
        let book = load_outbox(state);
        let (slot, superseded) = match book.free_slot_at(&entry.recipient, now) {
            Some(slot) => (Some(slot), Vec::new()),
            None => {
                match contact_slot_victim(&book.entries, &entry.recipient, now, entry.message_id) {
                    Some((slot, victim)) => {
                        warn!(
                            "dht mailbox contact deposit {} for {} preempts slot {slot} from {victim} (slots full; victim re-deposits from its queued row)",
                            entry.message_id, entry.recipient
                        );
                        (Some(slot), vec![victim])
                    }
                    None => (None, Vec::new()),
                }
            }
        };
        let Some(slot) = slot else {
            stuck += 1;
            remaining.push(entry);
            continue;
        };
        let registered = publish_and_register_deposit(
            state,
            dht,
            DepositPublish {
                message_id: entry.message_id,
                recipient: &entry.recipient,
                payload: entry.payload.clone(),
                kind: MailboxPayloadKind::Envelope,
                label: "contact",
                slot,
                last_seq: 0,
                ttl_millis: entry.expires_millis.saturating_sub(now),
                superseded_ids: &superseded,
            },
        )
        .await;
        if registered {
            wake_recipient(state, &entry.recipient);
        } else {
            stuck += 1;
            remaining.push(entry);
        }
    }
    if stuck > 0 {
        warn!(
            "dht mailbox: {stuck} pending contact deposit(s) still undeposited (slots full or no session); retrying next poll"
        );
    }
    save_pending_contact_deposits(state, &remaining);
}

/// Deposit a contact request/accept (or room-redeem) frame
/// on the recipient's pairwise DHT mailbox and wake-ping them: the store-forward
/// path when the live dial fails (peer offline/backgrounded,
/// stale address, hard CGNAT). Without it the request only
/// ever travelled while both apps were simultaneously alive
/// for a retransmit round. Fire-and-forget; deduped by frame
/// identity. With DHT off, no session (the pairwise secret
/// is the session handshake hash, so a pre-session request
/// cannot seal), no DHT client, or no free/preemptable
/// manifest slot, the frame queues durably for the poll
/// drain and the first-contact heal route triggers — never
/// silently undeposited; only a blocked peer or an
/// unallowed kind is refused outright. The live/relay
/// retransmits keep running regardless.
pub(crate) fn deposit_contact_frame(
    state: &Arc<AppState>,
    peer_id: &str,
    conversation_id: Uuid,
    frame: &CustomFrame,
) {
    let state = state.clone();
    let peer_id = peer_id.to_string();
    let frame = frame.clone();
    let runtime = state.runtime.handle().clone();
    runtime.spawn(async move {
        deposit_contact_frame_async(&state, &peer_id, conversation_id, &frame, None).await;
    });
}

/// Synchronous contact-frame deposit against an explicit
/// store: the simulation gate's accept path, modelling the
/// node task's direct-dial failure exactly (that failure is
/// the only production trigger for this deposit). Returns
/// whether the deposit registered. Must not be called from
/// inside `state`'s runtime.
#[cfg(test)]
pub(crate) fn deposit_contact_frame_once(
    state: &Arc<AppState>,
    peer_id: &str,
    conversation_id: Uuid,
    frame: &CustomFrame,
    store: &aether_p2p::SharedDhtStore,
) -> bool {
    state.runtime.block_on(deposit_contact_frame_async(
        state,
        peer_id,
        conversation_id,
        frame,
        Some(store.clone()),
    ))
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn deposit_contact_frame_async(
    state: &Arc<AppState>,
    peer_id: &str,
    conversation_id: Uuid,
    frame: &CustomFrame,
    injected_store: Option<aether_p2p::SharedDhtStore>,
) -> bool {
    if peer_id == state.local_peer_id
        || is_blocked(state, peer_id)
        || !contact_deposit_kind_allowed(&frame.kind)
    {
        return false;
    }
    let envelope =
        Envelope::for_custom(state.local_peer_id.clone(), conversation_id, frame.clone());
    let Ok(payload) = serde_json::to_vec(&envelope) else {
        warn!("dht mailbox contact frame for {peer_id} could not be encoded; not deposited");
        return false;
    };
    let message_id = contact_deposit_id(frame, peer_id);
    let now = now_millis();
    // Every undeposited outcome below queues durably and
    // names itself: a contact frame has no queued message
    // row, so returning `false` into a retransmit schedule
    // that may already have ended was silent loss. The heal
    // route is production-only (an injected store is the
    // simulation gate; its first-contact state is separate).
    let heal = injected_store.is_none();
    if !state.dht_enabled() {
        if heal {
            warn!(
                "dht mailbox contact deposit {message_id} for {peer_id} queued: DHT discovery off"
            );
            queue_pending_contact_deposit(state, message_id, peer_id, payload, now);
        }
        // Route A: contact frame queued with DHT off still
        // wakes the peer (invite/DHT endpoint) so the live
        // request path can run.
        if heal {
            wake_recipient(state, peer_id);
        }
        return false;
    }
    if !state.session.has_session(peer_id) {
        // No session hash to seal under. The first-contact
        // inbox is the slot the receiver actually polls in
        // this state; queue the mailbox copy for the poll
        // drain once that route establishes the session.
        warn!(
            "dht mailbox contact deposit {message_id} for {peer_id} queued: no session yet; first-contact route triggered"
        );
        queue_pending_contact_deposit(state, message_id, peer_id, payload, now);
        if heal {
            trigger_first_contact_heal(state, peer_id, now, true);
            // Route A: wake at queue time, not only after a
            // deposit lands.
            wake_recipient(state, peer_id);
        }
        return false;
    }
    let book = load_outbox(state);
    let existing = book
        .entries
        .iter()
        .find(|entry| entry.message_id == message_id);
    // Dedupe heal (mirror `publish_queued_inner`): dedupe
    // only against a copy that is actually live on the DHT
    // and not republish-due. Registration alone is not
    // storage — frame deposits register even when the
    // publish stored nowhere or errored, and health may
    // since have found the copy at-risk — so an unexpired
    // but not-live entry (or an expired-but-unpruned one,
    // slice2) must republish on this retransmit round
    // instead of parking the request on a copy that cannot
    // deliver until keeper re-seed or expiry.
    if let Some(entry) = existing
        && !entry.republish_due(now)
        && entry_live_published(entry, load_health(state).get(message_id), now)
    {
        // Registration is not storage in the store this
        // call targets: a parallel production copy may
        // have registered the deterministic id against a
        // different store, or under a session hash since
        // superseded by handshake churn, while the slot
        // the receiver polls holds nothing. Probe the
        // manifest slot in the target store before
        // deduping; only a verified/acked copy (or a
        // probe timeout, which proves nothing) may park
        // this retransmit. Empty/invalid/foreign falls
        // through and republishes reusing slot/seq.
        let probe_store: Option<aether_p2p::SharedDhtStore> = if let Some(store) = &injected_store {
            Some(store.clone())
        } else {
            rendezvous_app::dht_client(state).map(|client| {
                let shared: aether_p2p::SharedDhtStore = Arc::new(client);
                shared
            })
        };
        let probe = match (probe_store, state.session.session_handshake_hash(peer_id)) {
            (Some(store), Ok(secret)) => {
                let slot_state = read_manifest_slot(
                    &*store,
                    &secret,
                    &state.local_peer_id,
                    peer_id,
                    entry.epoch,
                    entry.slot,
                    now,
                    LOOKUP_TIMEOUT,
                )
                .await;
                classify_deposit_probe(&slot_state, message_id)
            }
            // No store to probe or no session hash: cannot
            // prove the copy fetchable here, so do not
            // dedupe on registration alone.
            _ => DepositProbe::Unverified,
        };
        if probe != DepositProbe::Unverified {
            // Live under our session hash is not proof the
            // receiver polls that hash (zombie/asymmetric
            // session): keep the first-contact heal route
            // armed (throttled) for as long as the copy
            // stays unacked and retransmit rounds arrive.
            if heal {
                trigger_first_contact_heal(state, peer_id, now, false);
            }
            return true;
        }
        warn!(
            "dht mailbox contact deposit {message_id} for {peer_id} registered live but manifest unverified in target store; republishing"
        );
    }
    // A republish reuses the existing slot and sequence and
    // never extends the promised expiry (mirror
    // `publish_queued_inner`); only an expired/absent entry
    // is a fresh deposit with a free slot and full TTL.
    let (slot, last_seq, ttl_millis) = match existing {
        Some(entry) if !entry.is_expired(now) => (
            Some(entry.slot),
            entry.last_seq,
            entry.expires_millis.saturating_sub(now),
        ),
        _ => (
            book.free_slot_at(peer_id, now),
            0,
            DEFAULT_MAILBOX_TTL_MILLIS,
        ),
    };
    // Slots full: the contact frame outranks copies that
    // re-deposit from a queued row (see
    // `contact_slot_victim`); only when every slot holds a
    // non-evictable copy does it queue for the poll drain.
    let mut superseded: Vec<Uuid> = Vec::new();
    let slot = match slot {
        Some(slot) => Some(slot),
        None => match contact_slot_victim(&book.entries, peer_id, now, message_id) {
            Some((slot, victim)) => {
                warn!(
                    "dht mailbox slots full for {peer_id}; contact deposit {message_id} preempts slot {slot} from {victim} (victim re-deposits from its queued row)"
                );
                superseded.push(victim);
                Some(slot)
            }
            None => None,
        },
    };
    let Some(slot) = slot else {
        warn!(
            "dht mailbox slots full for {peer_id} with no preemptable copy; contact deposit {message_id} queued pending, not deposited yet"
        );
        queue_pending_contact_deposit(state, message_id, peer_id, payload, now);
        if heal {
            trigger_first_contact_heal(state, peer_id, now, true);
        }
        wake_recipient(state, peer_id);
        return false;
    };
    let dht: aether_p2p::SharedDhtStore = if let Some(store) = injected_store {
        store
    } else if let Some(client) = rendezvous_app::dht_client(state) {
        Arc::new(client)
    } else {
        warn!(
            "dht mailbox contact deposit {message_id} for {peer_id} queued: rendezvous DHT client unavailable"
        );
        queue_pending_contact_deposit(state, message_id, peer_id, payload, now);
        wake_recipient(state, peer_id);
        return false;
    };
    let queued_payload = payload.clone();
    let registered = publish_and_register_deposit(
        state,
        &*dht,
        DepositPublish {
            message_id,
            recipient: peer_id,
            payload,
            kind: MailboxPayloadKind::Envelope,
            label: "contact",
            slot,
            last_seq,
            ttl_millis,
            superseded_ids: &superseded,
        },
    )
    .await;
    if registered {
        wake_recipient(state, peer_id);
        // Dual-route from the first copy, not only after an
        // unacked age threshold: asymmetry is undetectable
        // from the sender side (read-back under our own hash
        // succeeds either way), so waiting would strand the
        // frame for exactly that threshold.
        if heal {
            trigger_first_contact_heal(state, peer_id, now, false);
        }
    } else {
        warn!(
            "dht mailbox contact deposit {message_id} for {peer_id} not registered; queued pending"
        );
        queue_pending_contact_deposit(state, message_id, peer_id, queued_payload, now);
        if heal {
            trigger_first_contact_heal(state, peer_id, now, true);
        }
        // Route A: undeposited contact frame still wakes.
        wake_recipient(state, peer_id);
    }
    registered
}

/// One frame deposit to publish + register with the keeper.
struct DepositPublish<'a> {
    message_id: Uuid,
    recipient: &'a str,
    payload: Vec<u8>,
    kind: MailboxPayloadKind,
    label: &'a str,
    slot: u8,
    last_seq: i64,
    ttl_millis: u64,
    superseded_ids: &'a [Uuid],
}

/// What a deposit read-back probe proved. `Unknown` (lookup
/// timed out) says nothing about the slot and must not
/// downgrade a stored copy; `Unverified` (empty, invalid,
/// expired, or a foreign manifest/tombstone where our
/// manifest should be) means the publish receipt cannot be
/// trusted as fetchable. Pure for tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DepositProbe {
    Verified,
    Acked,
    Unknown,
    Unverified,
}

fn classify_deposit_probe(state: &ManifestSlotState, message_id: Uuid) -> DepositProbe {
    match state {
        ManifestSlotState::Manifest(manifest) if manifest.message_id == message_id => {
            DepositProbe::Verified
        }
        ManifestSlotState::Tombstone { message_id: acked } if *acked == message_id => {
            DepositProbe::Acked
        }
        ManifestSlotState::TimedOut => DepositProbe::Unknown,
        _ => DepositProbe::Unverified,
    }
}

/// Streaming-publish one deposit (chained, uncapped) and
/// register it in outbox + seed + health in one encrypted
/// persist. Stored-nowhere and transport failure both
/// register with `min_stored_at = 0` for instant keeper
/// re-seed: a deposit must not silently vanish. Returns
/// `true` when registered (or already in flight).
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn publish_and_register_deposit(
    state: &Arc<AppState>,
    dht: &dyn aether_p2p::DhtRecordStore,
    deposit: DepositPublish<'_>,
) -> bool {
    let DepositPublish {
        message_id,
        recipient,
        payload,
        kind,
        label,
        slot,
        last_seq,
        ttl_millis: ttl,
        superseded_ids,
    } = deposit;
    let now = now_millis();
    let Ok(secret) = state.session.session_handshake_hash(recipient) else {
        return false;
    };
    let epoch = mailbox_epoch(now);
    let session_tag = session_hash_hex(&secret);
    let mut reader = std::io::Cursor::new(payload.as_slice());
    let (receipt, seq, published_millis, expires_millis) = match publish_payload_streaming(
        dht,
        MailboxStreamingDeposit {
            secret: &secret,
            from_peer: &state.local_peer_id,
            to_peer: recipient,
            slot,
            message_id,
            kind,
            now_millis: now,
            ttl_millis: ttl,
            last_seq,
            // slice9 residual: frame deposits (contact/SOS/
            // call-signal/gossip/leave) are never direct
            // media; legacy manifest shape (None).
            media_kind: None,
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
            warn!("dht mailbox {label} publish for {recipient} failed: {e}; keeper will re-seed");
            (None, 0, 0, now.saturating_add(ttl))
        }
    };
    let min_stored_at = receipt.as_ref().map_or(0, |r| r.min_stored_at);
    // Read-back probe for contact deposits: a publish
    // receipt (`min_stored_at >= 1`) is one node's claim,
    // and the dedupe above parks every later retransmit
    // round on it. Reading the manifest slot back under the
    // same secret proves the copy is fetchable at the key
    // the receiver polls *if* their session hash matches
    // ours — asymmetry stays undetectable here and is what
    // the first-contact heal route covers. An unverified
    // read-back marks health at-risk below, so the next
    // retransmit republishes instead of deduping; a probe
    // timeout downgrades nothing.
    let mut probe_unverified = false;
    if label == "contact" && min_stored_at >= 1 {
        let slot_state = read_manifest_slot(
            dht,
            &secret,
            &state.local_peer_id,
            recipient,
            epoch,
            slot,
            now,
            LOOKUP_TIMEOUT,
        )
        .await;
        match classify_deposit_probe(&slot_state, message_id) {
            DepositProbe::Verified => {
                info!(
                    "dht mailbox contact deposit {message_id} for {recipient} read-back verified in slot {slot}"
                );
            }
            DepositProbe::Acked => {
                info!(
                    "dht mailbox contact deposit {message_id} for {recipient} already acked at read-back"
                );
            }
            DepositProbe::Unknown => {
                warn!(
                    "dht mailbox contact deposit {message_id} for {recipient} read-back timed out; keeping publish receipt"
                );
            }
            DepositProbe::Unverified => {
                probe_unverified = true;
                warn!(
                    "dht mailbox contact deposit {message_id} for {recipient} read-back UNVERIFIED in slot {slot}; marking at-risk for republish"
                );
            }
        }
    }
    let entry = MailboxOutboxEntry {
        to_peer: recipient.to_string(),
        message_id,
        slot,
        epoch,
        last_seq: seq,
        last_published_millis: published_millis,
        expires_millis,
        payload,
        kind,
        media: None,
        session_hash: Some(session_tag.clone()),
    };
    // Merge into freshly loaded books (parallel deposits /
    // keeper tick may have persisted meanwhile), then one
    // encrypted persist of outbox + seed + health.
    let mut book = load_outbox(state);
    let mut health = load_health(state);
    // A parallel deposit that already landed a live copy
    // keeps its registration. A merely-registered copy
    // (stored nowhere / at-risk / expired) must not swallow
    // this publish: upsert below supersedes it with this
    // receipt, or the dedupe heal above would republish
    // every round while the books stayed dead forever.
    if let Some(existing) = book
        .entries
        .iter()
        .find(|entry| entry.message_id == message_id)
        && existing
            .session_hash
            .as_deref()
            .is_none_or(|stored| stored == session_tag)
        && entry_live_published(existing, health.get(message_id), now)
    {
        return true;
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
    for superseded_id in superseded_ids {
        retire_deposit(&mut book, &mut seed_entries, &mut health, *superseded_id);
    }
    let record = health.entry_mut(message_id);
    if probe_unverified {
        // Receipt claimed storage the slot does not show:
        // at-risk health makes `entry_live_published` false,
        // so dedupe cannot park retransmits on this copy and
        // the keeper re-seeds it.
        record.min_stored_at = Some(0);
        record.missing_chunks = record.missing_chunks.max(1);
    } else {
        record.min_stored_at = Some(min_stored_at);
        record.missing_chunks = u32::from(min_stored_at == 0);
    }
    record.last_checked_millis = Some(now);
    book.upsert(entry);
    persist_sender_books(state, &book, &seed_entries, &health);
    info!(
        "dht mailbox {label} deposit {message_id} for {recipient}: min stored_at {min_stored_at}, keeper seeding until ack/expiry"
    );
    true
}

/// Deterministic deposit id for a key-rotation gossip
/// frame to one recipient: identical re-deposits (replay
/// gossip rounds, several members forwarding the same
/// copy) dedupe against the pending queue and the outbox
/// instead of burning another manifest slot.
fn key_rotation_deposit_id(frame: &CustomFrame, recipient: &str) -> Uuid {
    let mut material = b"aether key rotation dht deposit v1".to_vec();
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

/// One key-rotation gossip deposit waiting for the mailbox
/// poll to publish it. Persisted encrypted: the gossip
/// sender runs on `&AppState` (UI/apply paths) while
/// publishing is async on the poll's `Arc`, and the queue
/// must survive a restart between gossip and deposit.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PendingRotationDeposit {
    message_id: Uuid,
    recipient: String,
    payload: Vec<u8>,
    expires_millis: u64,
}

/// Anti-DoS bound on pending rotation deposits (same
/// order as the gossip dedupe book). Expired entries
/// prune first; a full queue refuses new deposits and
/// the live gossip copy still went out.
const MAX_PENDING_ROTATION_DEPOSITS: usize = 4096;

fn load_pending_rotation_deposits(state: &AppState) -> Vec<PendingRotationDeposit> {
    state
        .store
        .get_app_state::<Vec<PendingRotationDeposit>>(APP_STATE_PENDING_ROTATION_DEPOSITS)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_pending_rotation_deposits(state: &AppState, pending: &[PendingRotationDeposit]) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_PENDING_ROTATION_DEPOSITS, &pending)
    {
        warn!("dht mailbox pending rotation deposits persist failed: {e}");
    }
}

/// Queue a key-rotation gossip copy for DHT mailbox
/// deposit to `recipient`, kept seeded by the storage
/// keeper until the tombstone ack or statement expiry.
/// Returns `true` only when the deposit will actually be
/// attempted by the poll (DHT on, established session to
/// seal under, statement live) — the gossip dedupe book
/// marks sent on that, and retries otherwise. The
/// pending entry is stored either way (deduplicated), so
/// enabling DHT / establishing the session before expiry
/// still deposits it.
pub(crate) fn queue_key_rotation_deposit(
    state: &AppState,
    frame: &CustomFrame,
    recipient: &str,
    expires_millis: u64,
) -> bool {
    let now = now_millis();
    if recipient == state.local_peer_id
        || is_blocked(state, recipient)
        || key_rotation_deposit_ttl_millis(expires_millis, now).is_none()
    {
        return false;
    }
    let Some(payload) = key_rotation_mailbox_payload(frame) else {
        return false;
    };
    let message_id = key_rotation_deposit_id(frame, recipient);
    if !load_outbox(state).contains(message_id) {
        let mut pending = load_pending_rotation_deposits(state);
        pending.retain(|entry| entry.expires_millis > now);
        if !pending.iter().any(|entry| entry.message_id == message_id) {
            if pending.len() >= MAX_PENDING_ROTATION_DEPOSITS {
                warn!("dht mailbox pending rotation deposits full; {message_id} not queued");
                return false;
            }
            pending.push(PendingRotationDeposit {
                message_id,
                recipient: recipient.to_string(),
                payload,
                expires_millis,
            });
            save_pending_rotation_deposits(state, &pending);
        }
    }
    state.dht_enabled() && state.session.has_session(recipient)
}

/// Publish pending key-rotation deposits onto the DHT.
/// Runs inside the mailbox poll before maintenance, so a
/// deposit queued since the last tick is seeded (and
/// keeper-owned) within one poll interval. Entries stay
/// pending while slots are full or no session exists yet;
/// expired/blocked/already-registered entries drop.
async fn drain_pending_rotation_deposits(
    state: &Arc<AppState>,
    dht: &dyn aether_p2p::DhtRecordStore,
) {
    let now = now_millis();
    let pending = load_pending_rotation_deposits(state);
    if pending.is_empty() {
        return;
    }
    let mut remaining: Vec<PendingRotationDeposit> = Vec::new();
    for entry in pending {
        if entry.expires_millis <= now
            || is_blocked(state, &entry.recipient)
            || load_outbox(state).contains(entry.message_id)
        {
            continue;
        }
        let Some(ttl) = key_rotation_deposit_ttl_millis(entry.expires_millis, now) else {
            continue;
        };
        if !state.session.has_session(&entry.recipient) {
            remaining.push(entry);
            continue;
        }
        let Some(slot) = load_outbox(state).free_slot_at(&entry.recipient, now) else {
            // Slots full: retry next poll — a delivered
            // deposit acking frees one.
            remaining.push(entry);
            continue;
        };
        let registered = publish_and_register_deposit(
            state,
            dht,
            DepositPublish {
                message_id: entry.message_id,
                recipient: &entry.recipient,
                payload: entry.payload.clone(),
                kind: KEY_ROTATION_MAILBOX_KIND,
                label: "key-rotation gossip",
                slot,
                last_seq: 0,
                ttl_millis: ttl,
                superseded_ids: &[],
            },
        )
        .await;
        if !registered {
            remaining.push(entry);
        }
    }
    save_pending_rotation_deposits(state, &remaining);
}

/// Deterministic deposit id for a leave frame to one
/// recipient: identical re-deposits dedupe against the
/// pending queue and the outbox instead of burning
/// another manifest slot.
fn leave_deposit_id(frame: &CustomFrame, recipient: &str) -> Uuid {
    let mut material = b"aether leave dht deposit v1".to_vec();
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

/// One leave deposit waiting for the mailbox poll to
/// publish it. Persisted encrypted, like the rotation
/// queue: leaving runs on `&AppState` while publishing is
/// async on the poll's `Arc`, and the queue must survive
/// a restart between leaving and deposit — the leaver may
/// close the app right after leaving.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PendingLeaveDeposit {
    message_id: Uuid,
    recipient: String,
    payload: Vec<u8>,
    expires_millis: u64,
}

/// Anti-DoS bound on pending leave deposits. Expired
/// entries prune first; a full queue refuses new deposits
/// and the live leave copy still went out.
const MAX_PENDING_LEAVE_DEPOSITS: usize = 4096;

fn load_pending_leave_deposits(state: &AppState) -> Vec<PendingLeaveDeposit> {
    state
        .store
        .get_app_state::<Vec<PendingLeaveDeposit>>(APP_STATE_PENDING_LEAVE_DEPOSITS)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_pending_leave_deposits(state: &AppState, pending: &[PendingLeaveDeposit]) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_PENDING_LEAVE_DEPOSITS, &pending)
    {
        warn!("dht mailbox pending leave deposits persist failed: {e}");
    }
}

/// Queue a leave copy for DHT mailbox deposit to
/// `recipient`, kept seeded by the storage keeper until
/// the tombstone ack or the bounded deposit expiry.
/// Returns `true` only when the deposit will actually be
/// attempted by the poll (DHT on, established session to
/// seal under, frame live). The pending entry is stored
/// either way (deduplicated), so enabling DHT /
/// establishing the session before expiry still deposits
/// it.
pub(crate) fn queue_leave_deposit(state: &AppState, frame: &CustomFrame, recipient: &str) -> bool {
    let now = now_millis();
    if recipient == state.local_peer_id || is_blocked(state, recipient) {
        return false;
    }
    let Some(expires_millis) = leave_frame_created_millis(frame)
        .and_then(|created| leave_deposit_expires_millis(created, now))
    else {
        return false;
    };
    let Some(payload) = leave_mailbox_payload(frame) else {
        return false;
    };
    let message_id = leave_deposit_id(frame, recipient);
    if !load_outbox(state).contains(message_id) {
        let mut pending = load_pending_leave_deposits(state);
        pending.retain(|entry| entry.expires_millis > now);
        if !pending.iter().any(|entry| entry.message_id == message_id) {
            if pending.len() >= MAX_PENDING_LEAVE_DEPOSITS {
                warn!("dht mailbox pending leave deposits full; {message_id} not queued");
                return false;
            }
            pending.push(PendingLeaveDeposit {
                message_id,
                recipient: recipient.to_string(),
                payload,
                expires_millis,
            });
            save_pending_leave_deposits(state, &pending);
        }
    }
    state.dht_enabled() && state.session.has_session(recipient)
}

/// Publish pending leave deposits onto the DHT. Runs
/// inside the mailbox poll before maintenance, so a
/// deposit queued since the last tick is seeded (and
/// keeper-owned) within one poll interval. Entries stay
/// pending while slots are full or no session exists yet;
/// expired/blocked/already-registered entries drop.
async fn drain_pending_leave_deposits(state: &Arc<AppState>, dht: &dyn aether_p2p::DhtRecordStore) {
    let now = now_millis();
    let pending = load_pending_leave_deposits(state);
    if pending.is_empty() {
        return;
    }
    let mut remaining: Vec<PendingLeaveDeposit> = Vec::new();
    for entry in pending {
        if entry.expires_millis <= now
            || is_blocked(state, &entry.recipient)
            || load_outbox(state).contains(entry.message_id)
        {
            continue;
        }
        if !state.session.has_session(&entry.recipient) {
            remaining.push(entry);
            continue;
        }
        let Some(slot) = load_outbox(state).free_slot_at(&entry.recipient, now) else {
            remaining.push(entry);
            continue;
        };
        let registered = publish_and_register_deposit(
            state,
            dht,
            DepositPublish {
                message_id: entry.message_id,
                recipient: &entry.recipient,
                payload: entry.payload.clone(),
                kind: LEAVE_MAILBOX_KIND,
                label: "leave",
                slot,
                last_seq: 0,
                ttl_millis: entry.expires_millis.saturating_sub(now),
                superseded_ids: &[],
            },
        )
        .await;
        if !registered {
            remaining.push(entry);
        }
    }
    save_pending_leave_deposits(state, &remaining);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outbox_entry(id: u128) -> MailboxOutboxEntry {
        MailboxOutboxEntry {
            to_peer: "bob".into(),
            message_id: Uuid::from_u128(id),
            // Distinct slot per entry: one peer+slot holds
            // one deposit, so same-slot entries supersede.
            slot: u8::try_from(id).unwrap_or(0),
            epoch: 1,
            last_seq: 7,
            last_published_millis: 1_000,
            expires_millis: 2_000,
            payload: b"envelope".to_vec(),
            kind: MailboxPayloadKind::Envelope,
            media: None,
            session_hash: None,
        }
    }

    #[test]
    fn key_rotation_deposit_id_is_deterministic_per_recipient() {
        let frame = CustomFrame {
            kind: "key_rotation_gossip".into(),
            payload_json: "{\"conversation_id\":\"x\"}".into(),
        };
        assert_eq!(
            key_rotation_deposit_id(&frame, "alice"),
            key_rotation_deposit_id(&frame, "alice")
        );
        assert_ne!(
            key_rotation_deposit_id(&frame, "alice"),
            key_rotation_deposit_id(&frame, "bob")
        );
        let pending = PendingRotationDeposit {
            message_id: key_rotation_deposit_id(&frame, "alice"),
            recipient: "alice".into(),
            payload: b"payload".to_vec(),
            expires_millis: 2_000,
        };
        let back: PendingRotationDeposit =
            serde_json::from_slice(&serde_json::to_vec(&pending).unwrap()).unwrap();
        assert_eq!(back.message_id, pending.message_id);
        assert_eq!(back.payload, pending.payload);
    }

    #[test]
    fn leave_deposit_id_is_deterministic_per_recipient() {
        let frame = CustomFrame {
            kind: "group_leave".into(),
            payload_json: "{\"group_id\":\"x\"}".into(),
        };
        assert_eq!(
            leave_deposit_id(&frame, "alice"),
            leave_deposit_id(&frame, "alice")
        );
        assert_ne!(
            leave_deposit_id(&frame, "alice"),
            leave_deposit_id(&frame, "bob")
        );
        let pending = PendingLeaveDeposit {
            message_id: leave_deposit_id(&frame, "alice"),
            recipient: "alice".into(),
            payload: b"payload".to_vec(),
            expires_millis: 2_000,
        };
        let back: PendingLeaveDeposit =
            serde_json::from_slice(&serde_json::to_vec(&pending).unwrap()).unwrap();
        assert_eq!(back.message_id, pending.message_id);
        assert_eq!(back.payload, pending.payload);
    }

    #[test]
    fn contact_deposit_id_is_deterministic_per_recipient() {
        let frame = CustomFrame {
            kind: "contact_request".into(),
            payload_json: "{\"action\":\"request\"}".into(),
        };
        assert_eq!(
            contact_deposit_id(&frame, "alice"),
            contact_deposit_id(&frame, "alice")
        );
        assert_ne!(
            contact_deposit_id(&frame, "alice"),
            contact_deposit_id(&frame, "bob")
        );
        let mut accept = frame.clone();
        accept.kind = "contact_accept".into();
        assert_ne!(
            contact_deposit_id(&frame, "alice"),
            contact_deposit_id(&accept, "alice")
        );
    }

    #[test]
    fn contact_deposit_gate_admits_redeem_and_refuses_others() {
        // The node task deposits ephemeral_room_redeem on
        // direct failure exactly like contact_request/accept;
        // the gate must not refuse it.
        for kind in ["contact_request", "contact_accept", "ephemeral_room_redeem"] {
            assert!(contact_deposit_kind_allowed(kind), "{kind}");
        }
        for kind in ["presence", "contact_decline", ""] {
            assert!(!contact_deposit_kind_allowed(kind), "{kind}");
        }
    }

    #[test]
    fn trust_discarded_contact_request_never_earns_ack() {
        use aether_messaging::trust::{DiscardReason, RequestAdmission};
        // Admitted, and already-accepted (book ignores the
        // duplicate, re-sends our accept): landed is honest.
        assert!(!contact_request_discarded(RequestAdmission::Admit));
        assert!(!contact_request_discarded(RequestAdmission::Discard(
            DiscardReason::AlreadyAccepted
        )));
        // Every other discard never surfaces: ingest must
        // refuse it so the mailbox copy stays unacked and
        // undeduped for the next poll, not tombstoned as
        // delivered.
        for reason in [
            DiscardReason::Blocked,
            DiscardReason::RevokedDevice,
            DiscardReason::IdentityChanged,
            DiscardReason::DiscardedByCutoff,
            DiscardReason::Cooldown,
            DiscardReason::CredentialExpired,
        ] {
            assert!(
                contact_request_discarded(RequestAdmission::Discard(reason)),
                "{reason:?}"
            );
        }
    }

    #[test]
    fn contact_deposit_id_stable_across_retransmit_rebuilds() {
        // slice2 sender: every retransmit rebuilds the frame
        // with fresh created_millis / display name; the
        // deposit identity must not change with them, or
        // each round burns a new manifest slot.
        let frame = |created: u64, name: &str, request: &str| CustomFrame {
            kind: "contact_request".into(),
            payload_json: format!(
                "{{\"action\":\"request\",\"request_id\":\"{request}\",\
                 \"conversation_id\":\"conv-1\",\"display_name\":\"{name}\",\
                 \"created_millis\":{created}}}"
            ),
        };
        assert_eq!(
            contact_deposit_id(&frame(1_000, "Me", "req-1"), "alice"),
            contact_deposit_id(&frame(9_999, "Renamed", "req-1"), "alice")
        );
        assert_ne!(
            contact_deposit_id(&frame(1_000, "Me", "req-1"), "alice"),
            contact_deposit_id(&frame(1_000, "Me", "req-2"), "alice")
        );
    }

    #[test]
    fn mailbox_fetch_gate_admits_small_envelope_pre_acceptance_only() {
        use MailboxPayloadKind::{Envelope, MediaBytes, SosFrame};
        // Accepted contact: everything fetches, any size.
        assert!(mailbox_fetch_allowed(MediaBytes, u64::MAX, true));
        // Pending peer: SOS and a small envelope (the contact
        // request) fetch; media and a bulk envelope do not.
        assert!(mailbox_fetch_allowed(SosFrame, u64::MAX, false));
        assert!(mailbox_fetch_allowed(
            Envelope,
            MAX_PRE_ACCEPTANCE_ENVELOPE_BYTES,
            false
        ));
        assert!(!mailbox_fetch_allowed(
            Envelope,
            MAX_PRE_ACCEPTANCE_ENVELOPE_BYTES + 1,
            false
        ));
        assert!(!mailbox_fetch_allowed(MediaBytes, 1, false));
    }

    #[test]
    fn live_published_requires_stored_whole_unexpired_copy() {
        // outbox_entry: published at 1_000, expires 2_000.
        let entry = outbox_entry(1);
        let healthy = StorageHealth::new(Uuid::from_u128(1), Some(3));
        assert!(entry_live_published(&entry, Some(&healthy), 1_500));
        // Legacy deposit, no health record: stored stamp
        // alone is the truth available.
        assert!(entry_live_published(&entry, None, 1_500));
        // Registered but stored nowhere / publish errored:
        // keeper owns it, chip must not claim "on DHT".
        let mut nowhere = entry.clone();
        nowhere.last_published_millis = 0;
        assert!(!entry_live_published(&nowhere, Some(&healthy), 1_500));
        // Once stored, health now at-risk (stored nowhere
        // measured, or chunks missing): not deliverable.
        let mut at_risk = healthy.clone();
        at_risk.min_stored_at = Some(0);
        assert!(!entry_live_published(&entry, Some(&at_risk), 1_500));
        let mut missing = healthy.clone();
        missing.missing_chunks = 1;
        assert!(!entry_live_published(&entry, Some(&missing), 1_500));
        // Expired copy is not on the DHT any more.
        assert!(!entry_live_published(&entry, Some(&healthy), 2_000));
        // Future publish stamp (clock rollback) proves
        // nothing about copy age.
        let mut future = entry.clone();
        future.last_published_millis = 1_500 + MAILBOX_MAX_SKEW_MILLIS + 1;
        future.expires_millis = future.last_published_millis + 1_000;
        assert!(!entry_live_published(&future, Some(&healthy), 1_500));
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
        assert_eq!(entries[0].records.len(), 0);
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
        assert_eq!(book.entries.len(), 0);
        assert_eq!(entries.len(), 0);
        assert_eq!(health.records.len(), 0);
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

    #[test]
    fn adaptive_poll_cadence_table() {
        use NodeMode::{Balanced, Critical, Full, Offline, Saver};
        let iv = adaptive_poll_interval_millis;
        // Foreground / burst: instant-feel fast cadence.
        assert_eq!(iv(Full, true, false, false, 0), 4_000);
        assert_eq!(iv(Balanced, false, false, true, 0), 4_000);
        // Metered/cellular floors the fast cadence.
        assert_eq!(iv(Full, true, true, false, 0), 8_000);
        assert_eq!(iv(Full, false, true, false, 0), 30_000);
        // Idle background by mode.
        assert_eq!(iv(Full, false, false, false, 0), 10_000);
        assert_eq!(iv(Balanced, false, false, false, 0), 15_000);
        assert_eq!(iv(Saver, false, false, false, 0), 60_000);
        assert_eq!(iv(Saver, true, false, false, 0), 8_000);
        // Critical: burst never overrides; foreground 30 s.
        assert_eq!(iv(Critical, false, false, true, 0), 30_000);
        assert_eq!(iv(Critical, true, false, false, 0), 15_000);
        assert_eq!(iv(Offline, true, false, true, 0), 60_000);
        // Empty streak doubles only idle background, capped.
        assert_eq!(iv(Balanced, false, false, false, 6), 30_000);
        assert_eq!(iv(Critical, false, false, false, 99), 30_000);
        assert_eq!(iv(Full, true, false, false, 99), 4_000);
        assert_eq!(iv(Full, false, false, true, 99), 4_000);
    }

    #[test]
    fn heal_route_throttle_bounds_first_contact_triggers() {
        // Never triggered: due. Inside the interval: not
        // due, so retransmit rounds cannot clear first-contact
        // throttles every round. At/after it: due again, so an
        // unacked zombie-hash copy keeps the heal route armed.
        assert!(heal_route_due(None, 1_000));
        assert!(!heal_route_due(Some(1_000), 1_000));
        assert!(!heal_route_due(
            Some(1_000),
            1_000 + CONTACT_HEAL_ROUTE_INTERVAL_MILLIS - 1
        ));
        assert!(heal_route_due(
            Some(1_000),
            1_000 + CONTACT_HEAL_ROUTE_INTERVAL_MILLIS
        ));
        // Clock step backwards: not due.
        assert!(!heal_route_due(Some(9_999), 1_000));
    }

    #[test]
    fn contact_slot_victim_preempts_redepositable_only() {
        let contact_payload = serde_json::to_vec(&Envelope::for_custom(
            "me".into(),
            Uuid::from_u128(900),
            CustomFrame {
                kind: "contact_accept".into(),
                payload_json: "{}".into(),
            },
        ))
        .unwrap();
        let mut entries: Vec<MailboxOutboxEntry> = Vec::new();
        let mut push = |id: u128, slot: u8, kind: MailboxPayloadKind, payload: Vec<u8>| {
            let mut entry = outbox_entry(id);
            entry.slot = slot;
            entry.kind = kind;
            entry.payload = payload;
            entry.expires_millis = 10_000;
            entries.push(entry);
        };
        // All 16 slots busy: contact/SOS/leave/rotation are
        // never evicted; a message envelope is.
        push(1, 0, MailboxPayloadKind::Envelope, contact_payload);
        push(2, 1, MailboxPayloadKind::SosFrame, Vec::new());
        push(3, 2, MailboxPayloadKind::LeaveFrame, Vec::new());
        push(4, 3, MailboxPayloadKind::KeyRotationGossipFrame, Vec::new());
        for slot in 4..MANIFEST_SLOTS {
            push(
                u128::from(slot) + 10,
                slot,
                MailboxPayloadKind::Envelope,
                b"message".to_vec(),
            );
        }
        let (slot, victim) =
            contact_slot_victim(&entries, "bob", 1_500, Uuid::from_u128(999)).unwrap();
        assert_eq!(slot, 4);
        assert_eq!(victim, Uuid::from_u128(14));
        // A stale call signal outranks media, which outranks
        // a message envelope.
        entries[5].kind = MailboxPayloadKind::MediaBytes;
        entries[6].kind = MailboxPayloadKind::CallSignalFrame;
        let (slot, victim) =
            contact_slot_victim(&entries, "bob", 1_500, Uuid::from_u128(999)).unwrap();
        assert_eq!((slot, victim), (6, Uuid::from_u128(16)));
        entries[6].kind = MailboxPayloadKind::Envelope;
        let (slot, _) = contact_slot_victim(&entries, "bob", 1_500, Uuid::from_u128(999)).unwrap();
        assert_eq!(slot, 5);
        // Only non-evictable copies: no victim (caller queues).
        let protected: Vec<MailboxOutboxEntry> = entries[..4].to_vec();
        assert_eq!(
            contact_slot_victim(&protected, "bob", 1_500, Uuid::from_u128(999)),
            None
        );
        // Other peers and self are never victims.
        assert_eq!(
            contact_slot_victim(&entries, "carol", 1_500, Uuid::from_u128(999)),
            None
        );
        assert_eq!(
            contact_slot_victim(&entries[4..5], "bob", 1_500, Uuid::from_u128(14)),
            None
        );
    }

    #[test]
    fn deposit_probe_classification_never_downgrades_on_timeout() {
        let id = Uuid::from_u128(7);
        let manifest = MailboxManifest {
            message_id: id,
            kind: MailboxPayloadKind::Envelope,
            slot: 0,
            created_millis: 1_000,
            expires_millis: 2_000,
            chunk_count: 1,
            sealed_len: 10,
            sealed_hash: [0; 32],
            payload_len: 1,
            segment_count: 0,
            media_kind: None,
        };
        assert_eq!(
            classify_deposit_probe(&ManifestSlotState::Manifest(manifest.clone()), id),
            DepositProbe::Verified
        );
        assert_eq!(
            classify_deposit_probe(&ManifestSlotState::Manifest(manifest), Uuid::from_u128(8)),
            DepositProbe::Unverified
        );
        assert_eq!(
            classify_deposit_probe(&ManifestSlotState::Tombstone { message_id: id }, id),
            DepositProbe::Acked
        );
        // Timeout says nothing: never at-risk on no answer.
        assert_eq!(
            classify_deposit_probe(&ManifestSlotState::TimedOut, id),
            DepositProbe::Unknown
        );
        for state in [
            ManifestSlotState::Empty,
            ManifestSlotState::Invalid,
            ManifestSlotState::Expired { message_id: id },
        ] {
            assert_eq!(classify_deposit_probe(&state, id), DepositProbe::Unverified);
        }
    }

    #[test]
    fn pending_contact_deposit_round_trips() {
        let pending = PendingContactDeposit {
            message_id: Uuid::from_u128(3),
            recipient: "bob".into(),
            payload: b"envelope".to_vec(),
            expires_millis: 2_000,
        };
        let back: PendingContactDeposit =
            serde_json::from_slice(&serde_json::to_vec(&pending).unwrap()).unwrap();
        assert_eq!(back.message_id, pending.message_id);
        assert_eq!(back.payload, pending.payload);
    }

    #[test]
    fn wake_rerun_floor_bounds_instant_rounds() {
        // Extra7: never polled / predecessor a floor old
        // or older: the wake round starts at once.
        assert_eq!(wake_rerun_delay_millis(0, 50_000), 0);
        assert_eq!(wake_rerun_delay_millis(50_000, 51_000), 0);
        assert_eq!(wake_rerun_delay_millis(50_000, 90_000), 0);
        // Instant predecessor: wait out the remainder of
        // the floor, so wake spam cannot spin rounds
        // back-to-back.
        assert_eq!(wake_rerun_delay_millis(50_000, 50_000), 1_000);
        assert_eq!(wake_rerun_delay_millis(50_000, 50_250), 750);
        assert_eq!(wake_rerun_delay_millis(50_000, 50_999), 1);
        // Clock step backwards: full floor, never a
        // negative/zero wait from trusting the skew.
        assert_eq!(wake_rerun_delay_millis(50_000, 49_000), 1_000);
    }

    #[test]
    fn refused_deposit_backoff_and_gate_open() {
        assert_eq!(refused_backoff_millis(1), 15_000);
        assert_eq!(refused_backoff_millis(2), 30_000);
        assert_eq!(refused_backoff_millis(6), 480_000);
        assert_eq!(refused_backoff_millis(99), 480_000);
        let id = Uuid::from_u128(0xBEEF);
        let mut entries: HashMap<RefusedKey, RefusedEntry> = HashMap::new();
        assert_eq!(
            refused_due_in(&mut entries, "alice", id, true, 1_000),
            (true, false)
        );
        // Refused behind a closed gate: not due inside
        // the backoff while the gate stays closed, due
        // immediately once it opens (accept), and the
        // entry drops so the removal persists.
        note_refused_in(&mut entries, "alice", id, false, 1_000);
        assert_eq!(
            refused_due_in(&mut entries, "alice", id, false, 2_000),
            (false, false)
        );
        assert_eq!(
            refused_due_in(&mut entries, "alice", id, true, 2_000),
            (true, true)
        );
        assert_eq!(entries.len(), 0);
        // Refused with the gate open: only time opens it.
        note_refused_in(&mut entries, "alice", id, true, 1_000);
        assert!(!refused_due_in(&mut entries, "alice", id, true, 15_999).0);
        assert!(refused_due_in(&mut entries, "alice", id, true, 16_000).0);
        entries.remove(&("alice".to_owned(), id));
        assert!(refused_due_in(&mut entries, "alice", id, true, 2_000).0);
        // Same id, different peer: fully independent.
        note_refused_in(&mut entries, "alice", id, false, 1_000);
        assert_eq!(
            refused_due_in(&mut entries, "bob", id, false, 2_000),
            (true, false)
        );
        note_refused_in(&mut entries, "bob", id, true, 1_000);
        assert_eq!(
            refused_due_in(&mut entries, "alice", id, true, 2_000),
            (true, true)
        );
        assert!(!refused_due_in(&mut entries, "bob", id, true, 2_000).0);
    }

    #[test]
    fn refused_deposits_persist_round_trip_clamped_and_capped() {
        let id = Uuid::from_u128(0xBEEF);
        let mut entries: HashMap<RefusedKey, RefusedEntry> = HashMap::new();
        note_refused_in(&mut entries, "alice", id, false, 1_000);
        note_refused_in(&mut entries, "alice", id, false, 2_000);
        // Snapshot -> JSON (the encrypted-store shape)
        // -> entries: attempts and retry-after survive
        // a restart, so the backoff does not reset.
        let rows: Vec<PersistedRefusedDeposit> =
            serde_json::from_slice(&serde_json::to_vec(&refused_snapshot(&entries)).unwrap())
                .unwrap();
        let back = refused_from_persisted(rows, 3_000);
        assert_eq!(
            back.get(&("alice".to_owned(), id)),
            Some(&(2, 32_000, false))
        );
        // A retry-after far in the future (clock step /
        // stale row) clamps to one max backoff from
        // load, never stranding the deposit past it.
        let stale = vec![PersistedRefusedDeposit {
            peer: Some("alice".into()),
            message_id: id,
            attempts: 99,
            retry_after_millis: u64::MAX,
            gate_open: true,
        }];
        let back = refused_from_persisted(stale, 3_000);
        assert_eq!(
            back.get(&("alice".to_owned(), id)),
            Some(&(99, 3_000 + 480_000, true))
        );
        // Over-cap persisted rows keep the
        // longest-backed-off entries only.
        let rows: Vec<PersistedRefusedDeposit> = (0..MAX_REFUSED_DEPOSITS as u128 + 10)
            .map(|i| PersistedRefusedDeposit {
                peer: Some("alice".into()),
                message_id: Uuid::from_u128(i),
                attempts: 1,
                retry_after_millis: 10_000 + u64::try_from(i).unwrap(),
                gate_open: true,
            })
            .collect();
        let back = refused_from_persisted(rows, 3_000);
        assert_eq!(back.len(), MAX_REFUSED_DEPOSITS);
        assert!(!back.contains_key(&("alice".to_owned(), Uuid::from_u128(0))));
        assert!(back.contains_key(&(
            "alice".to_owned(),
            Uuid::from_u128(MAX_REFUSED_DEPOSITS as u128 + 9)
        )));
    }

    #[test]
    fn peer_scan_window_caps_and_rotates() {
        let peers: Vec<u32> = (0..20).collect();
        // One round scans at most the cap, starting at
        // the cursor.
        let (window, start, next) = peer_scan_window(peers.clone(), 0, 8);
        assert_eq!(window, (0..8).collect::<Vec<_>>());
        assert_eq!((start, next), (0, 8));
        // Successive rounds walk the whole list: every
        // peer scanned within ceil(20/8) rounds, wrapping
        // past the end instead of restarting early.
        let (window, start, next) = peer_scan_window(peers.clone(), next, 8);
        assert_eq!(window, (8..16).collect::<Vec<_>>());
        assert_eq!((start, next), (8, 16));
        let (window, start, next) = peer_scan_window(peers.clone(), next, 8);
        assert_eq!(window, vec![16, 17, 18, 19, 0, 1, 2, 3]);
        assert_eq!((start, next), (16, 4));
        // A stale cursor past a shrunk list wraps into
        // range instead of scanning nothing.
        let (window, start, _) = peer_scan_window(peers, 999, 8);
        assert_eq!(start, 999 % 20);
        assert_eq!(window.len(), 8);
        // At or under the cap: whole list, no rotation,
        // so small contact lists behave exactly as
        // before the cap existed.
        let (window, start, next) = peer_scan_window(vec![1, 2, 3], 2, 8);
        assert_eq!(window, vec![1, 2, 3]);
        assert_eq!((start, next), (0, 0));
        // Empty / zero cap scan nothing.
        let (window, _, next) = peer_scan_window(Vec::<u32>::new(), 5, 8);
        assert_eq!(window.len(), 0);
        assert_eq!(next, 5);
        let (window, _, _) = peer_scan_window(vec![1, 2, 3], 0, 0);
        assert_eq!(window.len(), 0);
    }

    #[test]
    fn poll_guard_releases_only_its_generation() {
        POLL_RUNNING.store(true, Ordering::SeqCst);
        let first = POLL_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        drop(PollGuard(first));
        assert!(!POLL_RUNNING.load(Ordering::SeqCst));
        // A stale guard must not clear a newer owner.
        POLL_RUNNING.store(true, Ordering::SeqCst);
        let second = POLL_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        drop(PollGuard(first));
        assert!(POLL_RUNNING.load(Ordering::SeqCst));
        // Panic path: Drop during unwind releases.
        let panicked = std::panic::catch_unwind(|| {
            let _guard = PollGuard(second);
            panic!("poll round died");
        });
        assert!(panicked.is_err());
        assert!(!POLL_RUNNING.load(Ordering::SeqCst));
    }
}
