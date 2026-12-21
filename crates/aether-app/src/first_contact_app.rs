//! First-contact DHT bootstrap wiring: signed identity-record
//! publish, sealed contact-request deposit, inbox poll/ingest.
//!
//! Core crypto/records live in
//! `aether_messaging::first_contact_dht`. This module drives
//! them from the node tick so a CGNAT pair with no direct dial
//! and no volunteer relay still exchanges keys, handshakes, and
//! surfaces the contact request:
//!
//! 1. While online (DHT discovery on) we publish our signed-only
//!    identity/prekey record, refreshed every 30 minutes.
//! 2. For a pending-outgoing contact with no session, we fetch
//!    the peer's identity record by invite fingerprint, start
//!    the PQXDH handshake against its bundle, and deposit the
//!    sealed Initiate + contact request into the peer's DHT
//!    inbox. The deposit is republished while pending; while it
//!    is active this boot, direct re-initiation is suppressed
//!    (`deposit_active`) so it cannot overwrite the pending
//!    handshake the deposit's Respond will complete.
//! 3. We poll our own inbox slots; an Initiate deposit is
//!    unsealed, verified, run through the normal handshake +
//!    contact gates, and answered with a Respond deposit back
//!    into the requester's inbox (plus a direct/relay attempt).
//!    A Respond deposit completes our handshake, after which
//!    the ordinary pairwise mailbox carries request/accept/mail.
//!
//! Honest limits are in the core module docs: slot squatting can
//! deny (never impersonate), DHT retention is best-effort, and
//! nothing runs with DHT discovery off.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aether_messaging::contact::{ContactAction, ContactFrame, ContactState};
use aether_messaging::first_contact_dht::{
    ChunkedFetch, DEPOSIT_TTL_MILLIS, DepositKind, DepositSeal, FirstContactDeposit,
    IdentityRecordFetch, SealedDeposit, fetch_identity_record, inbox_slot, parse_deposit_header,
    poll_inbox, publish_deposit, publish_identity_record, seal_initiate_deposit,
    seal_respond_deposit, unseal_deposit,
};
use aether_messaging::prekeys::encapsulate_to_bundle;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::{
    AppState, NodeRequest, app_weak, contact_presence, handle_handshake_bytes, is_blocked,
    linked_devices_app, note_peer_identity, now_millis, relay_forward_app, rendezvous_app,
};

/// Encrypted-store keys (deposit payloads are sealed, but the
/// peer/fingerprint mapping is still private metadata).
const APP_STATE_DEPOSITS: &str = "first_contact_deposits";
const APP_STATE_PROCESSED: &str = "first_contact_processed";
/// Identity-record refresh cadence while online. BEP 44 records
/// churn out within hours; 30 min keeps live copies without
/// hammering the DHT with ~10 chunk puts. Cadences come from
/// the unified DHT value-type policy registry
/// (`aether_p2p::dht_value_policy`) so TTL, refresh and
/// listen-emulation poll cannot drift apart.
const IDENTITY_PUBLISH_INTERVAL_MILLIS: u64 = aether_p2p::DhtValueClass::IdentityRecord
    .policy()
    .refresh_millis;
/// Inbox poll cadence (foreground/background/burst) lives in
/// the FirstContactDeposit value policy; see
/// `poll_interval_millis`.
/// Listen emulation: mainline DHT has no subscription push
/// (OpenDHT `listen` has no BEP 44 equivalent), so a wake ping
/// opens a bounded fast-poll burst — the deposit may still be
/// propagating when the ping lands, and waiting out the 120 s
/// background cadence would strand the contact request.
const BURST_WINDOW_MILLIS: u64 = 60_000;
/// Deposit republish cadence while pending (also covers epoch
/// rollover: the same payload re-publishes into the new epoch).
const DEPOSIT_REPUBLISH_MILLIS: u64 = aether_p2p::DhtValueClass::FirstContactDeposit
    .policy()
    .refresh_millis;
/// Minimum gap between deposit-creation attempts per peer
/// (identity-record fetch + handshake initiation).
const DEPOSIT_CREATE_THROTTLE_MILLIS: u64 = 2 * 60 * 1000;
/// Per-lookup DHT timeout for record/deposit fetches.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);
/// Processed deposit ids remembered (dedupe across polls).
const MAX_PROCESSED_DEPOSITS: usize = 256;
/// Unseal attempts per poll round (anti-spam bound; the rest
/// wait for the next round).
const MAX_INGEST_PER_ROUND: usize = 8;

static LAST_ROUND_MILLIS: AtomicU64 = AtomicU64::new(0);
static BURST_UNTIL_MILLIS: AtomicU64 = AtomicU64::new(0);
static WAS_FOREGROUND: AtomicBool = AtomicBool::new(false);
static ROUND_RUNNING: AtomicBool = AtomicBool::new(false);
static LAST_IDENTITY_PUBLISH_MILLIS: AtomicU64 = AtomicU64::new(0);
static LAST_PUBLISHED_PREKEY_ID: AtomicU64 = AtomicU64::new(0);
static LAST_MEMBERSHIP_PUBLISH_MILLIS: AtomicU64 = AtomicU64::new(0);
static LAST_PUBLISHED_MEMBERSHIP_SEQ: AtomicU64 = AtomicU64::new(0);
static LAST_MEMBERSHIP_FETCH_MILLIS: AtomicU64 = AtomicU64::new(0);

/// Peers whose deposit handshake is pending *this boot*, with
/// creation millis. The pending handshake itself is in-memory
/// only, so a persisted deposit from a previous boot must never
/// suppress direct initiation — it is recreated fresh instead.
/// Suppression is also time-boxed (see [`deposit_active`]): a
/// recipient who never answers must not block the direct path
/// for the deposit's whole 7-day life.
fn active_deposits() -> &'static Mutex<HashMap<String, u64>> {
    static ACTIVE: std::sync::OnceLock<Mutex<HashMap<String, u64>>> = std::sync::OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Peers whose deposit actually stored somewhere on the DHT at
/// least once this boot. A deposit that stored nowhere must not
/// suppress direct initiation.
fn published_deposits() -> &'static Mutex<HashSet<String>> {
    static PUBLISHED: std::sync::OnceLock<Mutex<HashSet<String>>> = std::sync::OnceLock::new();
    PUBLISHED.get_or_init(|| Mutex::new(HashSet::new()))
}

/// How long a published deposit suppresses direct re-initiation
/// while awaiting its Respond. Past this the direct path may
/// overwrite the pending handshake; a late Respond then fails
/// completion and a fresh deposit follows — bounded, never a
/// 7-day wedge.
const DEPOSIT_SUPPRESS_MILLIS: u64 = 30 * 60 * 1000;

fn create_attempts() -> &'static Mutex<HashMap<String, u64>> {
    static ATTEMPTS: std::sync::OnceLock<Mutex<HashMap<String, u64>>> = std::sync::OnceLock::new();
    ATTEMPTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Whether a first-contact deposit handshake is pending for
/// `peer_id` this boot. Direct initiation must not overwrite
/// the pending handshake the deposit's Respond will complete.
pub(crate) fn deposit_active(peer_id: &str) -> bool {
    let now = now_millis();
    active_deposits().lock().is_ok_and(|active| {
        active
            .get(peer_id)
            .is_some_and(|created| now.saturating_sub(*created) < DEPOSIT_SUPPRESS_MILLIS)
    }) && published_deposits()
        .lock()
        .is_ok_and(|published| published.contains(peer_id))
}

/// Whether a deposit handshake is pending this boot at all
/// (published or not, suppression window or not): creation and
/// republish bookkeeping key off this, not [`deposit_active`].
fn deposit_pending(peer_id: &str) -> bool {
    active_deposits()
        .lock()
        .is_ok_and(|active| active.contains_key(peer_id))
}

/// One pending outgoing deposit, persisted so it can be
/// republished across epoch rollover within this boot.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingDeposit {
    peer_id: String,
    recipient_fingerprint: String,
    slot: u8,
    /// Sealed payload, hex (JSON number arrays would bloat it 4x).
    payload_hex: String,
    deposit_id_hex: String,
    created_millis: u64,
    expires_millis: u64,
    last_published_millis: u64,
}

fn load_deposits(state: &AppState) -> Vec<PendingDeposit> {
    state
        .store
        .get_app_state::<Vec<PendingDeposit>>(APP_STATE_DEPOSITS)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_deposits(state: &AppState, deposits: &[PendingDeposit]) {
    if let Err(e) = state.store.put_app_state(APP_STATE_DEPOSITS, &deposits) {
        warn!("first-contact deposits persist failed: {e}");
    }
}

fn load_processed(state: &AppState) -> Vec<(String, u64)> {
    state
        .store
        .get_app_state::<Vec<(String, u64)>>(APP_STATE_PROCESSED)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn record_processed(state: &AppState, deposit_id_hex: &str) {
    let now = now_millis();
    let mut processed = load_processed(state);
    if processed.iter().any(|(id, _)| id == deposit_id_hex) {
        return;
    }
    processed.push((deposit_id_hex.to_string(), now));
    // Prune past deposit TTL + dedupe window, cap oldest-first.
    processed.retain(|(_, at)| now.saturating_sub(*at) < DEPOSIT_TTL_MILLIS + 24 * 60 * 60 * 1000);
    if processed.len() > MAX_PROCESSED_DEPOSITS {
        let excess = processed.len() - MAX_PROCESSED_DEPOSITS;
        processed.drain(..excess);
    }
    if let Err(e) = state.store.put_app_state(APP_STATE_PROCESSED, &processed) {
        warn!("first-contact processed persist failed: {e}");
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// Node-tick entry: identity-record publish, inbox poll/ingest,
/// pending-deposit drive. Throttled and coalesced inside;
/// no-op with DHT discovery off. Call every node tick.
pub(crate) fn tick(state: &Arc<AppState>) {
    if !state.dht_enabled() {
        return;
    }
    let now = now_millis();
    let foreground = crate::android::app_in_foreground();
    // Foreground return is a wake: a request deposited while
    // backgrounded surfaces now, not at the next cadence.
    if foreground && !WAS_FOREGROUND.swap(true, Ordering::SeqCst) {
        wake_poll(state);
        return;
    }
    if !foreground {
        WAS_FOREGROUND.store(false, Ordering::SeqCst);
    }
    let interval = poll_interval_millis(foreground, now, BURST_UNTIL_MILLIS.load(Ordering::SeqCst));
    if now.saturating_sub(LAST_ROUND_MILLIS.load(Ordering::SeqCst)) < interval {
        return;
    }
    start_round(state);
}

/// Pure cadence decision (unit-tested): burst wins while its
/// window is live, else foreground/background cadence.
fn poll_interval_millis(foreground: bool, now_millis: u64, burst_until_millis: u64) -> u64 {
    aether_p2p::DhtValueClass::FirstContactDeposit
        .policy()
        .poll_interval_millis(foreground, now_millis, burst_until_millis)
}

/// Force an immediate inbox round and open the fast burst
/// window. Called on a wake ping / network change: the sender
/// deposited a sealed request and may already be offline, so
/// the live dial alone finds nobody — the DHT inbox is where
/// the request actually is. Coalesced with any running round;
/// the burst cadence then re-polls while propagation settles.
pub(crate) fn wake_poll(state: &Arc<AppState>) {
    BURST_UNTIL_MILLIS.store(
        now_millis().saturating_add(BURST_WINDOW_MILLIS),
        Ordering::SeqCst,
    );
    start_round(state);
}

fn start_round(state: &Arc<AppState>) {
    if ROUND_RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    LAST_ROUND_MILLIS.store(now_millis(), Ordering::SeqCst);
    let state = Arc::clone(state);
    let runtime = state.runtime.handle().clone();
    runtime.spawn(async move {
        round(&state).await;
        ROUND_RUNNING.store(false, Ordering::SeqCst);
    });
}

async fn round(state: &Arc<AppState>) {
    let Some(dht) = rendezvous_app::dht_client(state) else {
        return;
    };
    maybe_publish_identity_record(state, &dht).await;
    maybe_publish_membership(state, &dht).await;
    maybe_fetch_peer_memberships(state, &dht).await;
    poll_and_ingest(state, &dht).await;
    drive_pending_deposits(state, &dht).await;
}

/// Publish/refresh our signed identity record when due or when
/// the signed prekey rotated.
async fn maybe_publish_identity_record(state: &Arc<AppState>, dht: &aether_p2p::RendezvousDht) {
    let now = now_millis();
    let prekey_id = state
        .session
        .with_prekey_store(|prekeys| u64::from(prekeys.signed_prekey_id()))
        .unwrap_or(0);
    let due = now.saturating_sub(LAST_IDENTITY_PUBLISH_MILLIS.load(Ordering::SeqCst))
        >= IDENTITY_PUBLISH_INTERVAL_MILLIS
        || LAST_IDENTITY_PUBLISH_MILLIS.load(Ordering::SeqCst) == 0
        || prekey_id != LAST_PUBLISHED_PREKEY_ID.load(Ordering::SeqCst);
    if !due {
        return;
    }
    let identity = match state.identity.identity() {
        Ok(identity) => identity,
        Err(e) => {
            warn!("first-contact identity record skipped, identity unavailable: {e}");
            return;
        }
    };
    // Signed-only bundle: a public record cannot allocate
    // one-time prekeys per requester (see core module docs).
    let bundle = state.session.with_prekey_store(|prekeys| {
        prekeys.maintain(now);
        prekeys.bundle(&identity, now, 0)
    });
    let Some(Ok(bundle)) = bundle else {
        warn!("first-contact identity record skipped, no prekey bundle");
        return;
    };
    match publish_identity_record(dht, &identity, &bundle, &state.local_peer_id, now).await {
        Ok(receipt) if receipt.stored_at > 0 => {
            LAST_IDENTITY_PUBLISH_MILLIS.store(now, Ordering::SeqCst);
            LAST_PUBLISHED_PREKEY_ID.store(prekey_id, Ordering::SeqCst);
            info!(
                "first-contact identity record published (weakest chunk stored_at {})",
                receipt.stored_at
            );
        }
        Ok(_) => warn!("first-contact identity record stored nowhere; will retry"),
        Err(e) => warn!("first-contact identity record publish failed: {e}"),
    }
}

/// Publish/refresh our signed device-membership record (Jami
/// device-announce/revocation mechanism): device ids + primary
/// flag only, never names/platforms. Due every identity-record
/// interval or immediately when the device-list seq changes
/// (link/revoke), so peers learn revocation with no session.
async fn maybe_publish_membership(state: &Arc<AppState>, dht: &aether_p2p::RendezvousDht) {
    let now = now_millis();
    let Some(book) = linked_devices_app::load_book(state) else {
        return;
    };
    // Only the primary holds the identity secret that signs the
    // membership; a secondary's book mirrors the primary's list
    // and must not republish it under a stale seq.
    if !book
        .list
        .devices
        .iter()
        .any(|d| d.primary && d.device_id == state.local_peer_id)
    {
        return;
    }
    let due = LAST_MEMBERSHIP_PUBLISH_MILLIS.load(Ordering::SeqCst) == 0
        || now.saturating_sub(LAST_MEMBERSHIP_PUBLISH_MILLIS.load(Ordering::SeqCst))
            >= IDENTITY_PUBLISH_INTERVAL_MILLIS
        || book.list.seq != LAST_PUBLISHED_MEMBERSHIP_SEQ.load(Ordering::SeqCst);
    if !due {
        return;
    }
    let Ok(identity) = state.identity.identity() else {
        return;
    };
    match aether_messaging::device_membership_dht::publish_membership(
        dht, &identity, &book.list, now,
    )
    .await
    {
        Ok(receipt) if receipt.stored_at > 0 => {
            LAST_MEMBERSHIP_PUBLISH_MILLIS.store(now, Ordering::SeqCst);
            LAST_PUBLISHED_MEMBERSHIP_SEQ.store(book.list.seq, Ordering::SeqCst);
            info!(
                "device membership seq {} published (weakest chunk stored_at {})",
                book.list.seq, receipt.stored_at
            );
        }
        Ok(_) => warn!("device membership stored nowhere; will retry"),
        Err(e) => warn!("device membership publish failed: {e}"),
    }
}

/// Fetch accepted peers' membership records (throttled to the
/// identity interval) and tombstone revoked devices locally.
/// Only peers whose identity we exchanged can be verified;
/// unknown/pending peers are never fetched for application.
async fn maybe_fetch_peer_memberships(state: &Arc<AppState>, dht: &aether_p2p::RendezvousDht) {
    let now = now_millis();
    if LAST_MEMBERSHIP_FETCH_MILLIS.load(Ordering::SeqCst) != 0
        && now.saturating_sub(LAST_MEMBERSHIP_FETCH_MILLIS.load(Ordering::SeqCst))
            < IDENTITY_PUBLISH_INTERVAL_MILLIS
    {
        return;
    }
    LAST_MEMBERSHIP_FETCH_MILLIS.store(now, Ordering::SeqCst);
    let peers = state
        .contact_book
        .lock()
        .map(|book| book.accepted_peers())
        .unwrap_or_default();
    for peer_id in peers {
        if peer_id == state.local_peer_id {
            continue;
        }
        let Some(public) = state.peer_public_identity(&peer_id) else {
            continue;
        };
        let Ok(verifying) =
            aether_crypto::sig::HybridVerifyingKey::from_bytes(&public.signing_public)
        else {
            continue;
        };
        match aether_messaging::device_membership_dht::fetch_membership(
            dht,
            &public.fingerprint(),
            &verifying,
            now,
            Duration::from_secs(4),
        )
        .await
        {
            Ok(aether_messaging::device_membership_dht::MembershipFetch::Found(membership)) => {
                linked_devices_app::apply_dht_membership(state, &membership);
                fetch_device_announcements(state, dht, &peer_id, &membership, now).await;
            }
            Ok(_) => {}
            Err(e) => warn!("device membership fetch for {peer_id} failed: {e}"),
        }
    }
}

/// Per-device announcement fetch (Jami device announce):
/// the primary-signed membership names each device's own
/// identity fingerprint; that device publishes its signed
/// identity/prekey record under it (every device does, in
/// `maybe_publish_identity_record`). Fetching it learns the
/// device is alive, its current endpoint, and its prekey
/// bundle — with no live session to the primary. The record
/// must name exactly the member endpoint id, or it is
/// refused: a fingerprint pointer alone never rebinds a
/// device id to different keys. Verified announcements seed
/// the peer-identity map + address book so fan-out to that
/// device can dial/session it directly.
async fn fetch_device_announcements(
    state: &Arc<AppState>,
    dht: &aether_p2p::RendezvousDht,
    peer_id: &str,
    membership: &aether_messaging::device_membership_dht::DeviceMembership,
    now: u64,
) {
    for device in &membership.devices {
        if device.device_id == peer_id
            || device.device_id == state.local_peer_id
            || device.fingerprint.is_empty()
        {
            continue;
        }
        match fetch_identity_record(dht, &device.fingerprint, now, Duration::from_secs(4)).await {
            Ok(IdentityRecordFetch::Found(record)) => {
                if record.endpoint_id != device.device_id {
                    warn!(
                        "device announcement for {} names endpoint {}; refused",
                        device.device_id, record.endpoint_id
                    );
                    continue;
                }
                if let Err(e) =
                    note_peer_identity(state, &device.device_id, &record.bundle.identity)
                {
                    warn!(
                        "device announcement identity for {} rejected: {e}",
                        device.device_id
                    );
                    continue;
                }
                if let Ok(id) = device.device_id.parse::<iroh::EndpointId>() {
                    state.remember_peer_addr(&device.device_id, &iroh::EndpointAddr::new(id));
                }
                info!(
                    "device announcement verified for {} (member of {peer_id})",
                    device.device_id
                );
            }
            Ok(_) => {}
            Err(e) => warn!(
                "device announcement fetch for {} failed: {e}",
                device.device_id
            ),
        }
    }
}

/// Create/republish deposits for pending-outgoing contacts with
/// no session. This is the path that unblocks the CGNAT pair:
/// no dial, no volunteer — identity record fetch + sealed
/// deposit on the public DHT.
async fn drive_pending_deposits(state: &Arc<AppState>, dht: &aether_p2p::RendezvousDht) {
    let now = now_millis();
    // Retire deposits whose session landed or which expired.
    let mut deposits = load_deposits(state);
    let before = deposits.len();
    deposits.retain(|deposit| {
        let live = deposit.expires_millis > now && !state.session.has_session(&deposit.peer_id);
        if !live {
            if let Ok(mut active) = active_deposits().lock() {
                active.remove(&deposit.peer_id);
            }
            if let Ok(mut published) = published_deposits().lock() {
                published.remove(&deposit.peer_id);
            }
        }
        live
    });
    if deposits.len() != before {
        save_deposits(state, &deposits);
    }
    // Republish active deposits on cadence (keeper + epoch
    // rollover). A persisted deposit that is not active this
    // boot is stale (its pending handshake died with the old
    // process): drop it and recreate fresh below.
    let mut changed = false;
    for deposit in &mut deposits {
        if !deposit_pending(&deposit.peer_id) {
            continue;
        }
        if now.saturating_sub(deposit.last_published_millis) < DEPOSIT_REPUBLISH_MILLIS
            && deposit.last_published_millis != 0
        {
            continue;
        }
        let Some(payload) = hex_decode(&deposit.payload_hex) else {
            continue;
        };
        let sealed = SealedDeposit {
            deposit_id: hex_decode(&deposit.deposit_id_hex)
                .and_then(|bytes| bytes.try_into().ok())
                .unwrap_or([0u8; 32]),
            payload,
            created_millis: deposit.created_millis,
            expires_millis: deposit.expires_millis,
        };
        match publish_deposit(
            dht,
            &deposit.recipient_fingerprint,
            deposit.slot,
            &sealed,
            now,
        )
        .await
        {
            Ok(receipt) if receipt.stored_at > 0 => {
                deposit.last_published_millis = now;
                changed = true;
                if let Ok(mut published) = published_deposits().lock() {
                    published.insert(deposit.peer_id.clone());
                }
                info!(
                    "first-contact deposit for {} republished (weakest stored_at {})",
                    deposit.peer_id, receipt.stored_at
                );
                wake_peer(state, &deposit.peer_id);
            }
            Ok(_) => warn!(
                "first-contact deposit for {} stored nowhere; will retry",
                deposit.peer_id
            ),
            Err(e) => warn!(
                "first-contact deposit republish for {} failed: {e}",
                deposit.peer_id
            ),
        }
    }
    if changed {
        save_deposits(state, &deposits);
    }
    // Create deposits for pending-outgoing peers with no session
    // and no active deposit.
    let pending: Vec<String> = state.contact_book.lock().map_or_default(|book| {
        book.pending_outgoing()
            .into_iter()
            .map(|entry| entry.peer_id.clone())
            .collect()
    });
    for peer_id in pending {
        if state.session.has_session(&peer_id)
            || deposit_pending(&peer_id)
            || is_blocked(state, &peer_id)
        {
            continue;
        }
        let Some(fingerprint) = state.expected_fingerprint(&peer_id) else {
            // v1 invite (no fingerprint): the identity record
            // cannot be addressed or verified. Direct/relay only,
            // honestly — never deposit to an unverified identity.
            continue;
        };
        {
            let Ok(mut attempts) = create_attempts().lock() else {
                continue;
            };
            if attempts
                .get(&peer_id)
                .is_some_and(|at| now.saturating_sub(*at) < DEPOSIT_CREATE_THROTTLE_MILLIS)
            {
                continue;
            }
            attempts.insert(peer_id.clone(), now);
        }
        create_deposit(state, dht, &peer_id, &fingerprint, now).await;
    }
}

/// Fetch the peer's identity record, initiate the handshake
/// against its bundle, seal + publish the deposit.
async fn create_deposit(
    state: &Arc<AppState>,
    dht: &aether_p2p::RendezvousDht,
    peer_id: &str,
    fingerprint: &str,
    now: u64,
) {
    let record = match fetch_identity_record(dht, fingerprint, now, LOOKUP_TIMEOUT).await {
        Ok(IdentityRecordFetch::Found(record)) => record,
        Ok(IdentityRecordFetch::NotFound) => {
            info!("first-contact identity record for {peer_id} not on DHT yet");
            return;
        }
        Ok(IdentityRecordFetch::Invalid) => {
            warn!(
                "first-contact identity record for {peer_id} present but unverified (squatter/expired)"
            );
            return;
        }
        Ok(IdentityRecordFetch::TimedOut) => {
            warn!("first-contact identity record fetch for {peer_id} timed out");
            return;
        }
        Err(e) => {
            warn!("first-contact identity record fetch for {peer_id} failed: {e}");
            return;
        }
    };
    if record.endpoint_id != peer_id {
        // The record verifies against the invite fingerprint but
        // names a different endpoint (reinstall/rotation without
        // a fresh invite). Depositing would start a session keyed
        // to an endpoint the peer no longer uses; a fresh invite
        // is the honest fix.
        warn!(
            "first-contact identity record for {peer_id} names endpoint {}; not depositing",
            record.endpoint_id
        );
        return;
    }
    if let Err(e) = note_peer_identity(state, peer_id, &record.bundle.identity) {
        warn!("first-contact identity for {peer_id} rejected: {e}");
        return;
    }
    let identity = match state.identity.identity() {
        Ok(identity) => identity,
        Err(e) => {
            warn!("first-contact deposit skipped, identity unavailable: {e}");
            return;
        }
    };
    // Session trailer encapsulation (separate from the deposit
    // seal encapsulation inside `seal_initiate_deposit`).
    let prekey = match encapsulate_to_bundle(&record.bundle, now, Some(fingerprint)) {
        Ok(pair) => pair,
        Err(e) => {
            warn!("first-contact prekey encapsulation for {peer_id} failed: {e}");
            return;
        }
    };
    let kem = match aether_crypto::kem::HybridKemPublicKey::from_bytes(
        &record.bundle.identity.kem_public,
    ) {
        Ok(kem) => kem,
        Err(e) => {
            warn!("first-contact peer KEM key malformed for {peer_id}: {e}");
            return;
        }
    };
    let sig = match aether_crypto::sig::HybridVerifyingKey::from_bytes(
        &record.bundle.identity.signing_public,
    ) {
        Ok(sig) => sig,
        Err(e) => {
            warn!("first-contact peer signing key malformed for {peer_id}: {e}");
            return;
        }
    };
    let frame = match state
        .session
        .establish_session_with_prekey(peer_id, &kem, &sig, Some(prekey))
    {
        Ok(frame) => frame,
        Err(e) => {
            warn!("first-contact handshake initiation for {peer_id} failed: {e}");
            return;
        }
    };
    state.mark_handshake_inflight(peer_id);
    // The exact contact-request frame the retransmit loop sends
    // (same request/conversation ids), so the deposit copy and
    // any live copy dedupe receiver-side.
    let display_name = state
        .store
        .settings()
        .map_or_default(|settings| settings.display_name);
    let contact_frame = state.contact_book.lock().ok().and_then(|mut book| {
        book.request(&state.local_peer_id, peer_id, Some(&display_name), None)
            .ok()
    });
    let Some(contact_frame) = contact_frame else {
        warn!("first-contact deposit for {peer_id}: no pending request frame");
        return;
    };
    contact_presence::save_contact_book(state);
    let contact_json = match serde_json::to_string(&contact_frame) {
        Ok(json) => json,
        Err(e) => {
            warn!("first-contact contact frame encode failed: {e}");
            return;
        }
    };
    let sealed = match seal_initiate_deposit(
        &identity,
        &state.local_peer_id,
        &record.bundle,
        &frame.to_bytes(),
        &contact_json,
        now,
    ) {
        Ok(sealed) => sealed,
        Err(e) => {
            warn!("first-contact deposit seal for {peer_id} failed: {e}");
            return;
        }
    };
    let slot = inbox_slot(&state.fingerprint, fingerprint);
    // Persist + mark active before publishing: from here the
    // deposit owns the pending handshake, and a crash must not
    // leave a published deposit nobody republishes this boot
    // (next boot recreates fresh, which is also safe).
    let mut deposits = load_deposits(state);
    deposits.retain(|deposit| deposit.peer_id != peer_id);
    deposits.push(PendingDeposit {
        peer_id: peer_id.to_string(),
        recipient_fingerprint: fingerprint.to_string(),
        slot,
        payload_hex: hex_encode(&sealed.payload),
        deposit_id_hex: hex_encode(&sealed.deposit_id),
        created_millis: sealed.created_millis,
        expires_millis: sealed.expires_millis,
        last_published_millis: 0,
    });
    save_deposits(state, &deposits);
    if let Ok(mut active) = active_deposits().lock() {
        active.insert(peer_id.to_string(), now);
    }
    match publish_deposit(dht, fingerprint, slot, &sealed, now).await {
        Ok(receipt) if receipt.stored_at > 0 => {
            info!(
                "first-contact deposit for {peer_id} published to DHT inbox slot {slot} (weakest stored_at {})",
                receipt.stored_at
            );
            let mut deposits = load_deposits(state);
            for deposit in &mut deposits {
                if deposit.peer_id == peer_id {
                    deposit.last_published_millis = now;
                }
            }
            save_deposits(state, &deposits);
            if let Ok(mut published) = published_deposits().lock() {
                published.insert(peer_id.to_string());
            }
            wake_peer(state, peer_id);
        }
        Ok(_) => warn!("first-contact deposit for {peer_id} stored nowhere; keeper will retry"),
        Err(e) => warn!("first-contact deposit publish for {peer_id} failed: {e}"),
    }
}

/// Wake-ping a peer after a deposit (throttled in the push
/// manager; no endpoint is a silent no-op, poll still covers).
fn wake_peer(state: &Arc<AppState>, peer_id: &str) {
    let state = Arc::clone(state);
    let peer_id = peer_id.to_string();
    tokio::spawn(async move {
        let _ = state.push.wake_peer(&peer_id, &state.local_peer_id).await;
    });
}

/// Poll our inbox slots and ingest verified deposits.
async fn poll_and_ingest(state: &Arc<AppState>, dht: &aether_p2p::RendezvousDht) {
    let now = now_millis();
    let fetches = match poll_inbox(dht, &state.fingerprint, now, LOOKUP_TIMEOUT).await {
        Ok(fetches) => fetches,
        Err(e) => {
            warn!("first-contact inbox poll failed: {e}");
            return;
        }
    };
    let processed: HashSet<String> = load_processed(state)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let mut ingested = 0usize;
    for fetch in fetches {
        if ingested >= MAX_INGEST_PER_ROUND {
            break;
        }
        let ChunkedFetch::Found { payload, .. } = fetch.fetch else {
            continue;
        };
        let deposit_id_hex = aether_crypto::blake3_hex(&payload);
        if processed.contains(&deposit_id_hex) {
            continue;
        }
        ingested += 1;
        ingest_deposit(state, dht, &payload, &deposit_id_hex, now).await;
    }
}

/// Unseal, verify, and act on one deposit. Definitive rejects
/// (forged, blocked, fingerprint-pin mismatch) are recorded
/// processed so they are not re-unsealed every poll; transient
/// failures (no prekey store/window yet) retry next round.
async fn ingest_deposit(
    state: &Arc<AppState>,
    dht: &aether_p2p::RendezvousDht,
    payload: &[u8],
    deposit_id_hex: &str,
    now: u64,
) {
    let header = match parse_deposit_header(payload, now) {
        Ok(header) => header,
        Err(e) => {
            warn!("first-contact deposit header rejected: {e}");
            record_processed(state, deposit_id_hex);
            return;
        }
    };
    let secret = match &header.seal {
        DepositSeal::SignedPrekey(encapsulation) => {
            match state
                .session
                .with_prekey_store(|prekeys| prekeys.decapsulate(encapsulation, now, false))
            {
                Some(Ok(secret)) => secret,
                Some(Err(e)) => {
                    warn!("first-contact deposit decapsulation failed: {e}");
                    record_processed(state, deposit_id_hex);
                    return;
                }
                None => {
                    warn!("first-contact deposit waiting on prekey store");
                    return;
                }
            }
        }
        DepositSeal::IdentityKem(ciphertext) => {
            let identity = match state.identity.identity() {
                Ok(identity) => identity,
                Err(e) => {
                    warn!("first-contact respond deposit skipped, identity unavailable: {e}");
                    return;
                }
            };
            match identity.decapsulate(ciphertext) {
                Ok(secret) => secret,
                Err(e) => {
                    warn!("first-contact respond deposit decapsulation failed: {e}");
                    record_processed(state, deposit_id_hex);
                    return;
                }
            }
        }
    };
    let deposit = match unseal_deposit(payload, &secret, &state.fingerprint, now) {
        Ok(deposit) => deposit,
        Err(e) => {
            warn!("first-contact deposit unseal/verify failed: {e}");
            record_processed(state, deposit_id_hex);
            return;
        }
    };
    let peer_id = deposit.sender_endpoint_id.clone();
    if peer_id == state.local_peer_id || is_blocked(state, &peer_id) {
        record_processed(state, deposit_id_hex);
        return;
    }
    // Invite fingerprint pin, when we hold one for this endpoint:
    // a deposit from different keys is impersonation/reinstall,
    // never a session.
    if let Some(expected) = state.expected_fingerprint(&peer_id)
        && deposit.sender_fingerprint() != expected
    {
        warn!("first-contact deposit from {peer_id} fingerprint mismatch; refused");
        record_processed(state, deposit_id_hex);
        return;
    }
    if let Err(e) = note_peer_identity(state, &peer_id, &deposit.sender_identity) {
        warn!("first-contact deposit identity from {peer_id} rejected: {e}");
        record_processed(state, deposit_id_hex);
        return;
    }
    state.remember_peer_addr(
        &peer_id,
        &match peer_id.parse::<iroh::EndpointId>() {
            Ok(id) => iroh::EndpointAddr::new(id),
            Err(_) => {
                warn!("first-contact deposit sender {peer_id} is not a valid endpoint id");
                record_processed(state, deposit_id_hex);
                return;
            }
        },
    );
    match deposit.kind {
        DepositKind::Initiate => {
            ingest_initiate(state, dht, &deposit, deposit_id_hex, now).await;
        }
        DepositKind::Respond => {
            ingest_respond(state, &deposit, deposit_id_hex);
        }
    }
}

/// Initiate deposit: accept the handshake (responder session
/// installs), deposit the Respond back, surface the contact
/// request through the normal contact gate.
async fn ingest_initiate(
    state: &Arc<AppState>,
    dht: &aether_p2p::RendezvousDht,
    deposit: &FirstContactDeposit,
    deposit_id_hex: &str,
    now: u64,
) {
    let peer_id = &deposit.sender_endpoint_id;
    let Some(weak) = app_weak() else {
        // Contact outcome needs the window for notification/UI;
        // retry next poll rather than swallowing the request.
        warn!("first-contact deposit from {peer_id} waiting on app window");
        return;
    };
    // Contact frame must name the authenticated sender and be a
    // request; anything else is refused before handshake state
    // changes.
    let contact_frame: Option<ContactFrame> = deposit
        .contact_frame_json
        .as_deref()
        .and_then(|json| serde_json::from_str(json).ok());
    let Some(contact_frame) = contact_frame
        .filter(|frame| frame.action == ContactAction::Request && frame.peer_id == *peer_id)
    else {
        warn!("first-contact deposit from {peer_id} carries a bad contact frame; refused");
        record_processed(state, deposit_id_hex);
        return;
    };
    let reply = match handle_handshake_bytes(state, peer_id, &deposit.handshake_frame) {
        Ok(reply) => reply,
        Err(e) => {
            // Replay of an already-accepted Initiate lands here
            // too: the session exists, the contact frame below
            // dedupes, and the requester heals via its own
            // retransmit/deposit cycle. Still surface the request.
            warn!("first-contact handshake from {peer_id} rejected: {e}");
            None
        }
    };
    if let Some(reply) = reply {
        let own_initiate = matches!(reply, aether_p2p::HandshakeFrame::Initiate(_));
        if own_initiate {
            state.mark_handshake_inflight(peer_id);
        } else {
            state.clear_handshake_inflight(peer_id);
        }
        // Direct/relay attempt first (fast when a route exists),
        // Respond deposit as the CGNAT-proof carrier.
        // Sender endpoint id was validated in `ingest_deposit`.
        let addr = state.peer_addr(peer_id).unwrap_or_else(|| {
            iroh::EndpointAddr::new(
                peer_id
                    .parse::<iroh::EndpointId>()
                    .expect("validated sender endpoint id"),
            )
        });
        if !state.send_handshake_via_node_task(&addr, reply.clone()) {
            relay_forward_app::send_bootstrap_via_relay(state, peer_id, &reply.to_bytes());
        }
        if !own_initiate {
            deposit_respond(state, dht, deposit, &reply.to_bytes(), now).await;
        }
    }
    // Surface the request through the exact live gate
    // (book transition, notification, banner, accept reply on
    // crossed requests).
    if let Ok(custom) = contact_frame.to_custom_frame() {
        contact_presence::handle_frame(state, &weak, peer_id, &custom);
    }
    record_processed(state, deposit_id_hex);
    info!("first-contact deposit from {peer_id} ingested; contact request surfaced");
}

/// Deposit the Respond frame into the requester's inbox.
async fn deposit_respond(
    state: &Arc<AppState>,
    dht: &aether_p2p::RendezvousDht,
    deposit: &FirstContactDeposit,
    respond_frame: &[u8],
    now: u64,
) {
    let identity = match state.identity.identity() {
        Ok(identity) => identity,
        Err(e) => {
            warn!("first-contact respond deposit skipped, identity unavailable: {e}");
            return;
        }
    };
    let sealed = match seal_respond_deposit(
        &identity,
        &state.local_peer_id,
        &deposit.sender_identity,
        respond_frame,
        now,
    ) {
        Ok(sealed) => sealed,
        Err(e) => {
            warn!("first-contact respond deposit seal failed: {e}");
            return;
        }
    };
    let recipient_fingerprint = deposit.sender_fingerprint();
    let slot = inbox_slot(&state.fingerprint, &recipient_fingerprint);
    match publish_deposit(dht, &recipient_fingerprint, slot, &sealed, now).await {
        Ok(receipt) if receipt.stored_at > 0 => {
            info!(
                "first-contact respond deposit for {} published (weakest stored_at {})",
                deposit.sender_endpoint_id, receipt.stored_at
            );
            wake_peer(state, &deposit.sender_endpoint_id);
        }
        Ok(_) => warn!(
            "first-contact respond deposit for {} stored nowhere",
            deposit.sender_endpoint_id
        ),
        Err(e) => warn!(
            "first-contact respond deposit publish for {} failed: {e}",
            deposit.sender_endpoint_id
        ),
    }
}

/// Respond deposit: complete our handshake, then re-send the
/// contact request + flush queued mail over the fresh session
/// (pairwise mailbox now works — both sides hold the hash).
fn ingest_respond(state: &Arc<AppState>, deposit: &FirstContactDeposit, deposit_id_hex: &str) {
    let peer_id = &deposit.sender_endpoint_id;
    match handle_handshake_bytes(state, peer_id, &deposit.handshake_frame) {
        Ok(_) => {
            state.clear_handshake_inflight(peer_id);
            clear_deposit(state, peer_id);
            record_processed(state, deposit_id_hex);
            info!("first-contact session with {peer_id} established via DHT deposit");
            let conversation_id = state
                .contact_book
                .lock()
                .ok()
                .and_then(|book| book.get(peer_id).map(|entry| entry.conversation_id));
            if let Some(conversation_id) = conversation_id {
                // Re-send the request over the fresh session; the
                // node dispatch deposits it on the pairwise
                // mailbox + relay if the direct dial still fails.
                if state.contact_book.lock().is_ok_and(|book| {
                    matches!(book.state(peer_id), Some(ContactState::PendingOutgoing))
                }) {
                    contact_presence::request_contact(state, peer_id, conversation_id);
                }
                let _ = state
                    .node_tx
                    .try_send(NodeRequest::ForceRetryQueued { conversation_id });
            }
        }
        Err(e) => {
            // Stale Respond (pending handshake replaced/lost):
            // drop the deposit state so a fresh Initiate deposit
            // goes out next round instead of waiting on a
            // handshake that can never complete.
            warn!("first-contact respond from {peer_id} rejected: {e}; fresh deposit will follow");
            clear_deposit(state, peer_id);
            record_processed(state, deposit_id_hex);
        }
    }
}

/// Drop active + persisted deposit state for a peer.
fn clear_deposit(state: &AppState, peer_id: &str) {
    if let Ok(mut active) = active_deposits().lock() {
        active.remove(peer_id);
    }
    if let Ok(mut published) = published_deposits().lock() {
        published.remove(peer_id);
    }
    let mut deposits = load_deposits(state);
    let before = deposits.len();
    deposits.retain(|deposit| deposit.peer_id != peer_id);
    if deposits.len() != before {
        save_deposits(state, &deposits);
    }
    if let Ok(mut attempts) = create_attempts().lock() {
        attempts.remove(peer_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips() {
        assert_eq!(
            hex_decode(&hex_encode(&[0, 1, 254, 255])),
            Some(vec![0, 1, 254, 255])
        );
        assert_eq!(hex_decode("xyz"), None);
        assert_eq!(hex_decode("abc"), None);
    }

    #[test]
    fn burst_cadence_wins_then_expires() {
        // Cadence values pinned: burst 4 s, background 120 s,
        // foreground 15 s (value-policy registry).
        assert_eq!(poll_interval_millis(false, 1_000, 61_000), 4_000);
        assert_eq!(poll_interval_millis(true, 1_000, 61_000), 4_000);
        assert_eq!(poll_interval_millis(false, 61_000, 61_000), 120_000);
        assert_eq!(poll_interval_millis(true, 61_000, 61_000), 15_000);
    }

    #[test]
    fn deposit_active_defaults_false() {
        assert!(!deposit_active("no-such-peer-first-contact-test"));
    }
}
