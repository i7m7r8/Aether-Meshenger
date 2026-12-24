//! Group media live fan-out support + DHT mailbox wiring.
//!
//! Live path (in `send_media_source_to`): header + chunks are
//! ratchet-sealed per member *device* (primary + linked, plus
//! our own other devices as the self-sync copy; view-once
//! stays primary-only — see [`device_recipients`]), exactly
//! like 1:1 media, with the group conversation id in the
//! sealed header. A device that
//! cannot be reached live (no address, no session, dial
//! failure) gets a [`GroupMediaDeposit`] instead of a silent
//! drop: this module publishes the real media bytes as
//! encrypted BEP 44 chunks on the public mainline DHT
//! (core: `aether_messaging::group_media_mailbox`), keeps them
//! re-seeded until the member acks or the deposit expires, and
//! fetches deposits addressed to us when we come online.
//! No server and no peer custody; DHT retention is
//! best-effort and the sender marks expired copies honestly.

use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use aether_messaging::group_media_mailbox::{
    CHUNK_PLAIN_BYTES, DEFAULT_TTL_MILLIS, GroupMediaDeposit, GroupMediaManifest, PairKeys,
    SLOT_COUNT, free_slot,
};
use aether_p2p::rendezvous::RecordLookup;
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, FileHeader, app_weak, capabilities_app, channel_media_poster_allowed,
    conversation_record, ensure_download_placeholder, finalize_partial_inner, is_blocked,
    linked_devices_app, now_millis, peer_is_group_member, peer_may_use_mailbox,
    refresh_messages_from_event_loop, rendezvous_app, send_chunks_reader_async, set_message_status,
    transfer_offer_app,
};

const APP_STATE_DEPOSITS: &str = "group_media_deposits";
/// Transfers where at least one group copy expired/was
/// dropped: the row must end `failed`, never `sent`, even
/// when a later ack retires the last remaining deposit.
const APP_STATE_FAILED: &str = "group_media_failed_transfers";
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const TICK_INTERVAL_MILLIS: u64 = 30_000;
static LAST_TICK_MILLIS: AtomicU64 = AtomicU64::new(0);
static TICK_RUNNING: AtomicBool = AtomicBool::new(false);

fn load_deposits(state: &AppState) -> Vec<GroupMediaDeposit> {
    state
        .store
        .get_app_state::<Vec<GroupMediaDeposit>>(APP_STATE_DEPOSITS)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_deposits(state: &AppState, deposits: &[GroupMediaDeposit]) {
    if let Err(e) = state.store.put_app_state(APP_STATE_DEPOSITS, &deposits) {
        warn!("group media deposits persist failed: {e}");
    }
}

fn load_failed(state: &AppState) -> Vec<Uuid> {
    state
        .store
        .get_app_state::<Vec<Uuid>>(APP_STATE_FAILED)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn mark_failed_copy(state: &AppState, transfer_id: Uuid) {
    let mut failed = load_failed(state);
    if !failed.contains(&transfer_id) {
        failed.push(transfer_id);
        if let Err(e) = state.store.put_app_state(APP_STATE_FAILED, &failed) {
            warn!("group media failed-copy persist failed: {e}");
        }
    }
}

fn is_own_device(state: &AppState, member_id: &str) -> bool {
    linked_devices_app::own_other_device_ids(state)
        .iter()
        .any(|id| id == member_id)
}

/// Every member a group-media copy must reach: all other
/// members, no size limit, blocked excluded, duplicates
/// collapsed. Falls back to the stored conversation record
/// when the live group session is gone (restored backup).
pub(crate) fn recipients(state: &AppState, conversation_id: Uuid) -> Vec<String> {
    let candidates = state
        .session
        .group_members(conversation_id)
        .ok()
        .or_else(|| conversation_record(state, conversation_id).map(|record| record.members))
        .unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    for member in candidates {
        if member != state.local_peer_id && !is_blocked(state, &member) && !out.contains(&member) {
            out.push(member);
        }
    }
    out
}

/// Every *device* a group-media copy must reach: each other
/// member expanded to the devices in its signed list
/// (primary + linked, like the reaction/envelope fan-out),
/// plus a self-sync copy to each of our own other devices so
/// the media shows there too. No size limit; this device and
/// blocked identities/devices are excluded; duplicates
/// collapse; member order is preserved.
///
/// View-once media stays primary-only per member and gets no
/// own-device copy: fanning the bytes out to every linked
/// device would give one identity a fresh view per device,
/// which is exactly what view-once promises not to do. A
/// member whose primary is offline therefore does not get a
/// view-once copy on a linked device (same as 1:1 today).
pub(crate) fn device_recipients(
    state: &AppState,
    conversation_id: Uuid,
    view_once: bool,
) -> Vec<String> {
    let members = recipients(state, conversation_id);
    if view_once {
        return members;
    }
    let member_devices: Vec<Vec<String>> = members
        .iter()
        .map(|member| linked_devices_app::peer_device_ids(state, member))
        .collect();
    let own_devices = linked_devices_app::own_other_device_ids(state);
    expand_device_recipients(&member_devices, &own_devices, &state.local_peer_id, |id| {
        is_blocked(state, id)
    })
}

/// Pure expansion behind [`device_recipients`]: flatten each
/// member's device list, append own devices, drop this
/// device and blocked ids, collapse duplicates, keep order.
pub(crate) fn expand_device_recipients(
    member_devices: &[Vec<String>],
    own_devices: &[String],
    local_peer_id: &str,
    blocked: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let push = |out: &mut Vec<String>, device_id: &str| {
        if device_id != local_peer_id
            && !blocked(device_id)
            && !out.iter().any(|id| id == device_id)
        {
            out.push(device_id.to_string());
        }
    };
    for devices in member_devices {
        for device_id in devices {
            push(&mut out, device_id);
        }
    }
    for device_id in own_devices {
        push(&mut out, device_id);
    }
    out
}

/// Queue DHT-mailbox copies for member/own devices the live fan-out could
/// not reach. Idempotent per (transfer, member): a retry of
/// the send path never duplicates a deposit.
pub(crate) fn enqueue_deposits(
    state: &AppState,
    group_id: Uuid,
    transfer_id: Uuid,
    members: &[String],
) {
    if members.is_empty() {
        return;
    }
    // slice9 R3: capable file recipients hold-until-accept;
    // a DHT deposit must not bypass the hold (bulk-deferred
    // group files reach here before any offer). Register
    // the hold and skip their deposit; legacy members keep
    // deposits. Refused members get neither.
    let file_record = state
        .store
        .get_message(&transfer_id.to_string())
        .ok()
        .flatten()
        .filter(|record| record.kind == "file");
    let mut deposit_members: Vec<String> = Vec::new();
    for member in members {
        if let Some(record) = &file_record {
            let media = record
                .media_id
                .as_ref()
                .and_then(|id| state.store.get_media(id).ok().flatten());
            if let Some(media) = media {
                let decision = transfer_offer_app::register_file_send(
                    state,
                    capabilities_app::gate(state, member, "transfer_control")
                        == aether_messaging::capabilities::CapabilityGate::Supported,
                    member,
                    group_id,
                    transfer_id,
                    media.file_name.as_deref().unwrap_or("file"),
                    "file",
                    media.size_bytes,
                    &media.blake3_hex,
                    media.local_path.clone(),
                );
                if decision != aether_messaging::transfer_control::RegistrationDecision::Legacy {
                    continue;
                }
            }
        }
        deposit_members.push(member.clone());
    }
    let members = &deposit_members[..];
    if members.is_empty() {
        return;
    }
    let now = now_millis();
    let mut deposits = load_deposits(state);
    for member in members {
        if deposits
            .iter()
            .any(|d| d.transfer_id == transfer_id && &d.member_id == member)
        {
            continue;
        }
        deposits.push(GroupMediaDeposit {
            group_id: group_id.to_string(),
            transfer_id,
            member_id: member.clone(),
            slot: None,
            last_seq: 0,
            last_published_millis: 0,
            expires_millis: now.saturating_add(DEFAULT_TTL_MILLIS),
            attempts: 0,
            next_retry_millis: 0,
            created_millis: now,
        });
    }
    save_deposits(state, &deposits);
    // Route A: wake the queued members at the media queue
    // event itself, independent of the DHT deposit outcome
    // (DHT off / no session / slots full / publish failure
    // all used to mean no wake at all). Held-until-accept
    // file recipients were filtered out above, so this never
    // pings a member about a file they have not accepted.
    crate::push::wake_peers_now(state, members);
}

/// Whether any deposit for this transfer is still outstanding
/// (the message must stay `queued`, not flip to `sent`).
pub(crate) fn has_deposits(state: &AppState, transfer_id: Uuid) -> bool {
    load_deposits(state)
        .iter()
        .any(|d| d.transfer_id == transfer_id)
}

/// Late-joiner backfill for a channel subscriber: queue a
/// DHT-mailbox deposit of every channel media post *we* sent
/// (only our bytes can be seeded by us; another admin's posts
/// are theirs to backfill) for each of the subscriber's
/// devices. View-once posts are never backfilled (one view
/// per identity, and a late joiner was not an audience) and
/// disappearing posts past expiry are skipped. No count cap:
/// every post is queued, deposits publish as slots free.
/// Returns how many deposits were queued.
pub(crate) fn backfill_channel_media_for_subscriber(
    state: &AppState,
    channel_id: Uuid,
    subscriber: &str,
) -> usize {
    if subscriber == state.local_peer_id || is_blocked(state, subscriber) {
        return 0;
    }
    let devices = linked_devices_app::peer_device_ids(state, subscriber);
    let now = now_millis();
    let Ok(messages) = state.store.list_messages_for(&channel_id.to_string()) else {
        return 0;
    };
    let mut queued = 0usize;
    for record in messages {
        if record.sender_id != state.local_peer_id || record.media_id.is_none() {
            continue;
        }
        if record.expires_at_millis.is_some_and(|expiry| expiry <= now) {
            continue;
        }
        if crate::view_once_app::suppress_thumbnail(state, &record.id) {
            continue;
        }
        let Ok(transfer_id) = Uuid::parse_str(&record.id) else {
            continue;
        };
        enqueue_deposits(state, channel_id, transfer_id, &devices);
        queued += devices.len();
    }
    if queued > 0 {
        info!(
            "channel media backfill: {queued} deposit(s) queued for subscriber {subscriber} in {channel_id}"
        );
    }
    queued
}

fn pair_keys(state: &AppState, from: &str, to: &str) -> Option<PairKeys> {
    let other = if from == state.local_peer_id {
        to
    } else {
        from
    };
    let secret = state.session.session_handshake_hash(other).ok()?;
    Some(PairKeys::derive(&secret, from, to))
}

/// Node-loop tick (throttled): keeper publish/re-seed/ack for
/// our deposits, then fetch deposits addressed to us.
/// Returns true when a message row changed.
pub(crate) fn tick(state: &Arc<AppState>) -> bool {
    let now = now_millis();
    let last = LAST_TICK_MILLIS.load(Ordering::Relaxed);
    if now.saturating_sub(last) < TICK_INTERVAL_MILLIS {
        return false;
    }
    LAST_TICK_MILLIS.store(now, Ordering::Relaxed);
    if !state.dht_enabled() || TICK_RUNNING.swap(true, Ordering::SeqCst) {
        return false;
    }
    let Some(dht) = rendezvous_app::dht_client(state) else {
        TICK_RUNNING.store(false, Ordering::SeqCst);
        return false;
    };
    // Off the node loop: publishing/fetching a large file is
    // many sequential DHT records and must not stall frames.
    let state = state.clone();
    tokio::spawn(async move {
        let mut changed = keeper_tick(&state, &dht, now).await;
        changed |= fetch_tick(&state, &dht, now).await;
        TICK_RUNNING.store(false, Ordering::SeqCst);
        if changed && let Some(weak) = app_weak() {
            refresh_messages_from_event_loop(&state, &weak);
        }
    });
    false
}

async fn keeper_tick(
    state: &Arc<AppState>,
    dht: &aether_p2p::rendezvous::RendezvousDht,
    now: u64,
) -> bool {
    let mut deposits = load_deposits(state);
    if deposits.is_empty() {
        return false;
    }
    let mut changed = false;
    let mut i = 0;
    while i < deposits.len() {
        let deposit = deposits[i].clone();
        // Expiry: stop honestly. If this was the last copy and
        // the row never reached `sent`, it fails — never a
        // fake delivered.
        if now >= deposit.expires_millis {
            deposits.remove(i);
            changed = true;
            // Own-device copies never hold/fail the group row.
            if !is_own_device(state, &deposit.member_id) {
                mark_failed_copy(state, deposit.transfer_id);
                finish_transfer_if_done(state, &deposits, deposit.transfer_id);
            }
            continue;
        }
        // Blocked, left the group, or device revoked from the
        // signed list: this copy can never land. Drop it and
        // record the failed copy honestly.
        let still_recipient = Uuid::parse_str(&deposit.group_id).is_ok_and(|group_id| {
            device_recipients(state, group_id, false)
                .iter()
                .any(|id| id == &deposit.member_id)
        });
        if is_blocked(state, &deposit.member_id) || !still_recipient {
            deposits.remove(i);
            changed = true;
            if !is_own_device(state, &deposit.member_id) {
                mark_failed_copy(state, deposit.transfer_id);
                finish_transfer_if_done(state, &deposits, deposit.transfer_id);
            }
            continue;
        }
        // Live first, every tick: the member may be back.
        if try_live_delivery(state, &deposit).await {
            deposits.remove(i);
            changed = true;
            finish_transfer_if_done(state, &deposits, deposit.transfer_id);
            continue;
        }
        // Ack poll for published deposits.
        if let Some(slot) = deposit.slot
            && let Some(keys) = pair_keys(state, &state.local_peer_id, &deposit.member_id)
            && let RecordLookup::Found(record) = dht
                .lookup_record(
                    keys.public_key(),
                    Some(&keys.ack_salt(slot)),
                    LOOKUP_TIMEOUT,
                )
                .await
            && keys.open_ack(slot, &record.value) == Some(deposit.transfer_id)
        {
            // Retire: tombstone the manifest so the slot is
            // clean, then drop the deposit.
            if let Some(tombstone) = keys.seal_tombstone(slot) {
                let _ = dht
                    .publish_record(
                        keys.signing_seed(),
                        Some(&keys.manifest_salt(slot)),
                        &tombstone,
                        deposit.next_seq(now),
                    )
                    .await;
            }
            info!(
                "group media {} acked by {}; deposit retired",
                deposit.transfer_id, deposit.member_id
            );
            deposits.remove(i);
            changed = true;
            finish_transfer_if_done(state, &deposits, deposit.transfer_id);
            continue;
        }
        if deposit.publish_due(now) {
            match publish_deposit(state, dht, &mut deposits, i, now).await {
                PublishOutcome::Published | PublishOutcome::Deferred => {}
                PublishOutcome::Failed => {
                    let d = &mut deposits[i];
                    d.attempts = d.attempts.saturating_add(1);
                    let backoff = 30_000u64
                        .saturating_mul(1u64 << d.attempts.min(5))
                        .min(15 * 60 * 1000);
                    d.next_retry_millis = now.saturating_add(backoff);
                }
            }
            changed = true;
        }
        i += 1;
    }
    save_deposits(state, &deposits);
    changed
}

fn finish_transfer_if_done(state: &AppState, deposits: &[GroupMediaDeposit], transfer_id: Uuid) {
    // Own-device sync copies resolve apart: they never hold
    // the group row at `queued`.
    if deposits
        .iter()
        .any(|d| d.transfer_id == transfer_id && !is_own_device(state, &d.member_id))
    {
        return;
    }
    if let Ok(Some(record)) = state.store.get_message(&transfer_id.to_string())
        && record.status == "queued"
    {
        let status = if load_failed(state).contains(&transfer_id) {
            "failed"
        } else {
            "sent"
        };
        set_message_status(state, &record, status);
    }
}

/// Try the live ratchet chunk path for one deposit copy.
/// True only when every frame was accepted.
async fn try_live_delivery(state: &Arc<AppState>, deposit: &GroupMediaDeposit) -> bool {
    let Some(addr) = state.peer_addr(&deposit.member_id) else {
        return false;
    };
    if !state.session.has_session(&deposit.member_id) {
        return false;
    }
    let Ok(group_id) = Uuid::parse_str(&deposit.group_id) else {
        return false;
    };
    let Some((record, media, path)) = deposit_media(state, deposit) else {
        return false;
    };
    if state.bulk_deferred(media.size_bytes) {
        return false;
    }
    // slice9 falsify: keeper live-retry must not push file
    // bytes to a capable member before Accept (deposit
    // created before capability was known, or held entry).
    if !transfer_offer_app::outgoing_bytes_allowed(
        state,
        &deposit.member_id,
        deposit.transfer_id,
        &record.kind,
    ) {
        return false;
    }
    let Ok(file) = std::fs::File::open(&path) else {
        return false;
    };
    send_chunks_reader_async(
        state,
        None,
        &addr,
        &deposit.member_id,
        group_id,
        file,
        media.size_bytes,
        media.file_name.as_deref().unwrap_or("file"),
        &record.kind,
        &media.blake3_hex,
        deposit.transfer_id,
        crate::view_once_app::suppress_thumbnail(state, &deposit.transfer_id.to_string()),
        record.expires_at_millis,
        &crate::MediaSendMeta::from_record(
            &record,
            media.file_name.as_deref().unwrap_or("file"),
            crate::media_album_app::lookup(state, &record.id),
        ),
    )
    .await
}

/// Stored message + media + verified local path for a deposit.
/// `None` when bytes are missing/changed — never deposit or
/// send a pointer the member cannot open.
fn deposit_media(
    state: &AppState,
    deposit: &GroupMediaDeposit,
) -> Option<(
    aether_store::MessageRecord,
    aether_store::MediaRecord,
    String,
)> {
    let record = state
        .store
        .get_message(&deposit.transfer_id.to_string())
        .ok()
        .flatten()?;
    let media = record
        .media_id
        .as_ref()
        .and_then(|id| state.store.get_media(id).ok().flatten())?;
    let path = media.local_path.clone()?;
    let mut file = std::fs::File::open(&path).ok()?;
    if file.metadata().map(|m| m.len()).ok() != Some(media.size_bytes) {
        return None;
    }
    let hash = aether_crypto::blake3_hex_reader(&mut file).ok()?;
    (hash == media.blake3_hex).then_some((record, media, path))
}

enum PublishOutcome {
    Published,
    Deferred,
    Failed,
}

/// Publish (or re-seed) one deposit: chunks first, manifest
/// last as the commit point. Every record must be stored by
/// at least one DHT node or the publish counts as failed.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn publish_deposit(
    state: &Arc<AppState>,
    dht: &aether_p2p::rendezvous::RendezvousDht,
    deposits: &mut [GroupMediaDeposit],
    index: usize,
    now: u64,
) -> PublishOutcome {
    let deposit = deposits[index].clone();
    let Some(keys) = pair_keys(state, &state.local_peer_id, &deposit.member_id) else {
        // No 1:1 session yet (a channel subscriber who joined
        // by link may not be a contact): the pair keys cannot
        // exist until the handshake lands. Defer without
        // burning attempts — the keeper retries and publishes
        // once the session exists, until deposit expiry.
        deposits[index].next_retry_millis = now.saturating_add(5 * 60 * 1000);
        return PublishOutcome::Deferred;
    };
    let Some((record, media, path)) = deposit_media(state, &deposit) else {
        warn!(
            "group media deposit {} has no verified local bytes; not publishing",
            deposit.transfer_id
        );
        return PublishOutcome::Failed;
    };
    if state.bulk_deferred(media.size_bytes) {
        return PublishOutcome::Deferred;
    }
    // slice9 falsify: same hold gate on the deposit
    // publish path; defer (not fail) until Accept.
    if !transfer_offer_app::outgoing_bytes_allowed(
        state,
        &deposit.member_id,
        deposit.transfer_id,
        &record.kind,
    ) {
        return PublishOutcome::Deferred;
    }
    let slot = match deposit.slot {
        Some(slot) => slot,
        None => match free_slot(deposits, &deposit.member_id) {
            Some(slot) => slot,
            None => return PublishOutcome::Deferred,
        },
    };
    let manifest = GroupMediaManifest {
        kind: "aether-group-media-manifest-v1".to_string(),
        transfer_id: deposit.transfer_id,
        group_id: deposit.group_id.clone(),
        sender_id: state.local_peer_id.clone(),
        file_name: media
            .file_name
            .clone()
            .unwrap_or_else(|| "file".to_string()),
        media_kind: record.kind.clone(),
        size_bytes: media.size_bytes,
        blake3_hex: media.blake3_hex.clone(),
        chunk_count: GroupMediaManifest::chunk_count_for(media.size_bytes),
        view_once: crate::view_once_app::suppress_thumbnail(
            state,
            &deposit.transfer_id.to_string(),
        ),
        expires_at_millis: record.expires_at_millis,
        caption: crate::media_caption(&record.body, media.file_name.as_deref().unwrap_or("file")),
        reply_to: record.reply_to.clone(),
        sent_millis: record.sent_millis,
        deposit_expires_millis: deposit.expires_millis,
        album: crate::media_album_app::lookup(state, &record.id),
    };
    // One BEP 44 record: a long caption can push the sealed
    // manifest past 1000 bytes. Deposit without the caption
    // rather than not at all — the bytes still arrive, and
    // the live header (keeper live-retry) carries it.
    let sealed_manifest = keys.seal_manifest(slot, &manifest).or_else(|| {
        let mut bare = manifest.clone();
        bare.caption = None;
        warn!(
            "group media deposit {} caption too large for BEP 44 manifest; depositing without it",
            deposit.transfer_id
        );
        keys.seal_manifest(slot, &bare)
    });
    let Some(sealed_manifest) = sealed_manifest else {
        warn!(
            "group media deposit {} manifest too large for BEP 44",
            deposit.transfer_id
        );
        return PublishOutcome::Failed;
    };
    let seq = deposit.next_seq(now);
    // Stream chunks from disk; one record in flight at a time
    // keeps RAM bounded at any file size.
    let Ok(mut file) = std::fs::File::open(&path) else {
        return PublishOutcome::Failed;
    };
    let mut buf = vec![0u8; CHUNK_PLAIN_BYTES];
    for chunk_index in 0..manifest.chunk_count {
        let mut filled = 0usize;
        while filled < CHUNK_PLAIN_BYTES {
            match file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(_) => return PublishOutcome::Failed,
            }
        }
        if manifest.size_bytes > 0 && filled == 0 {
            return PublishOutcome::Failed;
        }
        let Some(sealed) = keys.seal_chunk(slot, chunk_index, &buf[..filled]) else {
            return PublishOutcome::Failed;
        };
        match dht
            .publish_record(
                keys.signing_seed(),
                Some(&keys.chunk_salt(slot, chunk_index)),
                &sealed,
                seq,
            )
            .await
        {
            Ok(receipt) if receipt.stored_at >= 1 => {}
            _ => return PublishOutcome::Failed,
        }
    }
    match dht
        .publish_record(
            keys.signing_seed(),
            Some(&keys.manifest_salt(slot)),
            &sealed_manifest,
            seq,
        )
        .await
    {
        Ok(receipt) if receipt.stored_at >= 1 => {
            let d = &mut deposits[index];
            d.slot = Some(slot);
            d.last_seq = seq;
            d.last_published_millis = now;
            d.attempts = 0;
            d.next_retry_millis = 0;
            info!(
                "group media {} deposited for {} (slot {slot}, {} chunks)",
                deposit.transfer_id, deposit.member_id, manifest.chunk_count
            );
            PublishOutcome::Published
        }
        _ => PublishOutcome::Failed,
    }
}

/// Fetch deposits addressed to us from every session peer.
/// Manifest slots are probed concurrently per peer; a found
/// manifest is validated (sender, group membership, shape)
/// before any chunk is fetched.
async fn fetch_tick(
    state: &Arc<AppState>,
    dht: &aether_p2p::rendezvous::RendezvousDht,
    now: u64,
) -> bool {
    let mut peers: Vec<String> = Vec::new();
    if let Ok(contacts) = state.store.list_contacts() {
        for contact in contacts {
            peers.push(contact.peer_id.clone());
        }
    }
    if let Ok(conversations) = state.store.list_conversations() {
        for conversation in conversations {
            peers.extend(conversation.members);
        }
    }
    // Deposits are per sending *device*: probe each peer's
    // linked devices and our own other devices too, not just
    // primaries named in the member list.
    let primaries = peers.clone();
    for peer in &primaries {
        peers.extend(linked_devices_app::peer_device_ids(state, peer));
    }
    peers.extend(linked_devices_app::own_other_device_ids(state));
    peers.sort();
    peers.dedup();
    let mut changed = false;
    for peer in peers {
        // Accepted-contact gate (owner directive): deposits are
        // only probed for accepted contacts, own linked devices,
        // or fellow group/channel members. Pending/declined/
        // unknown peers are never fetched and never acked; a
        // deposit made before acceptance lands on the first
        // tick after acceptance.
        if peer == state.local_peer_id
            || is_blocked(state, &peer)
            || !peer_may_use_mailbox(state, &peer)
        {
            continue;
        }
        let Some(keys) = pair_keys(state, &peer, &state.local_peer_id) else {
            continue;
        };
        // Probe all slots concurrently: sequential 5 s lookups
        // would take minutes per peer.
        let mut probes = tokio::task::JoinSet::new();
        for slot in 0..SLOT_COUNT {
            let dht = dht.clone();
            let keys = keys.clone();
            probes.spawn(async move {
                let found = dht
                    .lookup_record(
                        keys.public_key(),
                        Some(&keys.manifest_salt(slot)),
                        LOOKUP_TIMEOUT,
                    )
                    .await;
                (slot, found)
            });
        }
        while let Some(joined) = probes.join_next().await {
            let Ok((slot, RecordLookup::Found(record))) = joined else {
                continue;
            };
            let Some(manifest) = keys.open_manifest(slot, &record.value) else {
                continue;
            };
            if manifest.sender_id != peer || !manifest.is_well_formed(now) {
                continue;
            }
            changed |= fetch_deposit(state, dht, &keys, &peer, slot, &manifest, now).await;
        }
    }
    changed
}

/// Fetch + ingest one deposit, then ack. Already-delivered
/// transfers ack without re-downloading (live copy won).
async fn fetch_deposit(
    state: &Arc<AppState>,
    dht: &aether_p2p::rendezvous::RendezvousDht,
    keys: &PairKeys,
    peer: &str,
    slot: u32,
    manifest: &GroupMediaManifest,
    now: u64,
) -> bool {
    let Ok(group_id) = Uuid::parse_str(&manifest.group_id) else {
        return false;
    };
    // Only accept group media for a group we are in, from a
    // current member — a deposit must not inject rows into a
    // conversation the sender does not belong to.
    if !peer_may_use_mailbox(state, peer) || !peer_is_group_member(state, group_id, peer) {
        warn!(
            "group media deposit {} refused: sender not a member of {}",
            manifest.transfer_id, manifest.group_id
        );
        return false;
    }
    // Channel admin-only, same as live media and channel
    // text: a plain subscriber's deposit is never fetched and
    // never acked (no online confirmation for a refused post).
    if !channel_media_poster_allowed(state, group_id, peer) {
        warn!(
            "channel media deposit {} refused: sender is not a channel admin",
            manifest.transfer_id
        );
        return false;
    }
    // slice9 falsify (DHT bypass): a group file deposit is
    // held to the live receiver gate before any spool is
    // fetched; a capable/unknown sender's file parks as a
    // waiting offer until Accept makes it Active.
    if !transfer_offer_app::dht_file_admitted(
        state,
        peer,
        manifest.transfer_id,
        &manifest.media_kind,
        &manifest.file_name,
        &manifest.blake3_hex,
        manifest.size_bytes,
        &manifest.group_id,
    ) {
        info!(
            "group media deposit {} held until accept; not fetching",
            manifest.transfer_id
        );
        return false;
    }
    let existing = state
        .store
        .get_message(&manifest.transfer_id.to_string())
        .ok()
        .flatten();
    if existing.as_ref().is_some_and(|r| r.media_id.is_some()) {
        publish_ack(state, dht, keys, slot, manifest.transfer_id, now).await;
        return false;
    }
    // Spool chunks to disk at their offsets; RAM stays bounded
    // however large the file.
    let spool_dir = state.data_dir.join("incoming");
    if std::fs::create_dir_all(&spool_dir).is_err() {
        return false;
    }
    let spool = spool_dir.join(format!("{}-dht.partial", manifest.transfer_id));
    let fetched = fetch_chunks(dht, keys, slot, manifest, &spool).await;
    if !fetched {
        let _ = std::fs::remove_file(&spool);
        return false;
    }
    let Ok(peer_id) = peer.parse::<iroh::EndpointId>() else {
        let _ = std::fs::remove_file(&spool);
        return false;
    };
    let header = FileHeader {
        kind: "file-header".to_string(),
        transfer_id: manifest.transfer_id,
        file_name: manifest.file_name.clone(),
        media_kind: manifest.media_kind.clone(),
        conversation_id: manifest.group_id.clone(),
        size_bytes: manifest.size_bytes,
        total_chunks: u32::try_from(
            manifest
                .size_bytes
                .div_ceil(crate::FILE_CHUNK_BYTES as u64)
                .max(1),
        )
        .unwrap_or(u32::MAX),
        blake3_hex: manifest.blake3_hex.clone(),
        view_once: manifest.view_once,
        expires_at_millis: manifest.expires_at_millis,
        caption: manifest.caption.clone(),
        reply_to: manifest.reply_to.clone(),
        forwarded_from: None,
        sent_millis: manifest.sent_millis,
        album: manifest.album.clone(),
    };
    ensure_download_placeholder(state, &peer_id, &header);
    // Same finalize as live: hash verify, safe name,
    // create-new download, media + message records.
    let ok = finalize_partial_inner(state, &peer_id, &spool, manifest.size_bytes, &header, 0);
    let _ = std::fs::remove_file(&spool);
    if ok {
        info!(
            "group media {} fetched from DHT mailbox ({} bytes)",
            manifest.transfer_id, manifest.size_bytes
        );
        publish_ack(state, dht, keys, slot, manifest.transfer_id, now).await;
    }
    ok
}

async fn fetch_chunks(
    dht: &aether_p2p::rendezvous::RendezvousDht,
    keys: &PairKeys,
    slot: u32,
    manifest: &GroupMediaManifest,
    spool: &std::path::Path,
) -> bool {
    // Bounded concurrency window; results written in order.
    const WINDOW: u64 = 32;

    let Ok(mut file) = std::fs::File::create(spool) else {
        return false;
    };
    let mut index = 0u64;
    while index < manifest.chunk_count {
        let batch_end = (index + WINDOW).min(manifest.chunk_count);
        let mut probes = tokio::task::JoinSet::new();
        for chunk_index in index..batch_end {
            let dht = dht.clone();
            let keys = keys.clone();
            probes.spawn(async move {
                let found = dht
                    .lookup_record(
                        keys.public_key(),
                        Some(&keys.chunk_salt(slot, chunk_index)),
                        LOOKUP_TIMEOUT,
                    )
                    .await;
                (chunk_index, found)
            });
        }
        let mut batch: Vec<(u64, Vec<u8>)> = Vec::new();
        while let Some(joined) = probes.join_next().await {
            let Ok((chunk_index, RecordLookup::Found(record))) = joined else {
                return false;
            };
            let Some(plain) = keys.open_chunk(slot, chunk_index, &record.value) else {
                return false;
            };
            // Exact length except the final chunk.
            let expected = if chunk_index + 1 == manifest.chunk_count {
                let rem = manifest.size_bytes % CHUNK_PLAIN_BYTES as u64;
                if rem == 0 && manifest.size_bytes > 0 {
                    CHUNK_PLAIN_BYTES as u64
                } else {
                    rem
                }
            } else {
                CHUNK_PLAIN_BYTES as u64
            };
            if plain.len() as u64 != expected {
                return false;
            }
            batch.push((chunk_index, plain));
        }
        batch.sort_by_key(|(chunk_index, _)| *chunk_index);
        for (chunk_index, plain) in batch {
            if file
                .seek(SeekFrom::Start(chunk_index * CHUNK_PLAIN_BYTES as u64))
                .is_err()
                || file.write_all(&plain).is_err()
            {
                return false;
            }
        }
        index = batch_end;
    }
    file.flush().is_ok()
}

async fn publish_ack(
    state: &AppState,
    dht: &aether_p2p::rendezvous::RendezvousDht,
    keys: &PairKeys,
    slot: u32,
    transfer_id: Uuid,
    now: u64,
) {
    let _ = state;
    if let Some(sealed) = keys.seal_ack(slot, transfer_id) {
        let seq = i64::try_from(now).unwrap_or(i64::MAX - 1);
        let _ = dht
            .publish_record(
                keys.signing_seed(),
                Some(&keys.ack_salt(slot)),
                &sealed,
                seq,
            )
            .await;
    }
}
