//! Transfer offer UI + waiting persistence + resume wiring
//! (Jami round 2, clean-room): the pull-model control
//! protocol in `aether_messaging::transfer_control` bound
//! to the app.
//!
//! - Incoming `Offer` frames persist in the encrypted
//!   store (waiting book) and surface as a chat-list
//!   banner with Accept / Decline; while Active the same
//!   banner offers Pause, while Paused Resume, always
//!   Cancel. Declined/paused/ended transfers gate chunk
//!   admission, so control is real, not decorative.
//! - Accept/Resume send the exact missing chunk ranges
//!   (from the persisted received bitmap); the sender
//!   resends only those chunks from its local file.
//! - Waiting entries survive restart: spool files are
//!   kept, pool entries + bitmap + header restore on
//!   launch, and Resume continues where it stopped.
//! - Outgoing file sends register a waiting entry and
//!   send the offer first (capability-gated peers);
//!   legacy peers keep the push path unchanged.
//! - Entries expire after 30 days idle; expiry deletes
//!   the spool. Terminal entries are dropped at once.

use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;

use aether_messaging::envelope::CustomFrame;
use aether_messaging::transfer::ResumeState;
use aether_messaging::transfer_control::{
    ChannelDecision, ChannelPurpose as NegotiatedPurpose, ChannelRequest, ChunkRange, ContentEntry,
    ContentIndex, HolderRanges, RateEstimator, RegistrationDecision, SendMode, TransferControl,
    TransferEndReason, TransferOffer, TransferParty, TransferPhase, already_have_reply,
    auto_accept, chunk_spool_allowed, conflict_free_name, holder_advertise_allowed, missing_ranges,
    negotiate_channel, plan_multi_source, registration_decision, unknown_transfer_spool_allowed,
    validate_ranges, verify_chunk, waiting_retry_due,
};
use serde::{Deserialize, Serialize};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, AppWindow, FileHeader, NodeRequest, TransferOfferItem, capabilities_app,
    display_name_for, ensure_download_placeholder, is_blocked, is_bn, linked_devices_app,
    now_millis, peer_is_accepted_contact, peer_is_group_member, seal_frame,
};

const BOOK_KEY: &str = "transfer_waiting_v1";
// slice9: persisted BLAKE3 content index + auto-accept setting.
const CONTENT_INDEX_KEY: &str = "transfer_content_index_v1";
const AUTO_ACCEPT_KEY: &str = "transfer_auto_accept_mb_v1";
const WAITING_TTL_MILLIS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Persist the bitmap at most every this many new chunks
/// (plus on pause/complete): a crash loses at most this
/// many chunk marks, which resume simply re-requests.
const BITMAP_PERSIST_EVERY: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Direction {
    Incoming,
    Outgoing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Offered,
    Active,
    Paused,
    // slice9: declined/cancelled tombstone — kept so late
    // chunks for this id cannot spool as "legacy".
    Ended,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WaitingTransfer {
    offer: TransferOffer,
    peer_id: String,
    conversation_id: String,
    media_kind: String,
    direction: Direction,
    phase: Phase,
    /// Received chunk indexes (incoming resume bitmap).
    #[serde(default)]
    received: Vec<u32>,
    #[serde(default)]
    received_bytes: u64,
    /// Outgoing source file for missing-range resend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_path: Option<String>,
    updated_millis: u64,
    // slice9: "hold" (capable peer, parked until Accept)
    // or "legacy" (labelled push fallback).
    #[serde(default = "default_mode")]
    mode: String,
    // slice9: advertised group holders for this transfer.
    #[serde(default)]
    holders: Vec<HolderRecord>,
    // slice9: save-as destination choice at accept:
    // "downloads" (default) or "documents" (export folder).
    #[serde(default = "default_dest")]
    dest_choice: String,
    // slice9: resolved destination name when the plain
    // name already exists ("name (1).ext"), for UI state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    conflict_name: Option<String>,
    // slice9 R3: user paused outgoing in bubble; a peer
    // Resume must not override it.
    #[serde(default)]
    paused_by_user: bool,
}

fn default_mode() -> String {
    "hold".to_string()
}
fn default_dest() -> String {
    "downloads".to_string()
}

// slice9: one advertised holder + its ranges.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct HolderRecord {
    peer_id: String,
    held: Vec<ChunkRange>,
}

fn load(state: &AppState) -> Vec<WaitingTransfer> {
    let now = now_millis();
    let mut book: Vec<WaitingTransfer> = state
        .store
        .get_app_state(BOOK_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    let before = book.len();
    book.retain(|entry| {
        let live = now.saturating_sub(entry.updated_millis) < WAITING_TTL_MILLIS;
        if !live {
            // Expired waiting download: spool is orphaned.
            let spool = state
                .data_dir
                .join("incoming")
                .join(format!("{}.partial", entry.offer.transfer_id));
            let _ = std::fs::remove_file(spool);
        }
        live
    });
    if book.len() != before {
        save(state, &book);
    }
    book
}

fn save(state: &AppState, book: &[WaitingTransfer]) {
    if let Err(e) = state.store.put_app_state(BOOK_KEY, &book.to_vec()) {
        warn!("could not persist waiting transfers: {e}");
    }
}

// slice9 R3: one mutex serialises waiting-book and
// content-index load-modify-save across threads.
fn book_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

fn upsert(state: &AppState, entry: WaitingTransfer) {
    let _guard = book_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut book = load(state);
    // slice9: keyed by (transfer, peer, direction) so a
    // group/multi-device send holds one entry per
    // recipient instead of overwriting the previous one.
    if let Some(existing) = book.iter_mut().find(|item| {
        item.offer.transfer_id == entry.offer.transfer_id
            && item.peer_id == entry.peer_id
            && item.direction == entry.direction
    }) {
        // slice9 falsify (decline race): an Ended tombstone
        // is terminal in the book. A stale snapshot taken
        // before Decline/End (accept thread, holder
        // advertise, chunk note) must never resurrect it
        // back to Offered/Active and re-admit chunks.
        if existing.phase == Phase::Ended && entry.phase != Phase::Ended {
            return;
        }
        *existing = entry;
    } else {
        book.push(entry);
    }
    save(state, &book);
}

// slice9: remove only one peer's entry for a transfer.
fn remove_peer(state: &AppState, transfer_id: Uuid, peer_id: &str) {
    let _guard = book_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut book = load(state);
    book.retain(|item| !(item.offer.transfer_id == transfer_id && item.peer_id == peer_id));
    save(state, &book);
}

// slice9: entry for one peer, and all entries for a transfer.
fn get_peer(state: &AppState, transfer_id: Uuid, peer_id: &str) -> Option<WaitingTransfer> {
    load(state)
        .into_iter()
        .find(|item| item.offer.transfer_id == transfer_id && item.peer_id == peer_id)
}

fn entries_for(state: &AppState, transfer_id: Uuid) -> Vec<WaitingTransfer> {
    load(state)
        .into_iter()
        .filter(|item| item.offer.transfer_id == transfer_id)
        .collect()
}

fn get(state: &AppState, transfer_id: Uuid) -> Option<WaitingTransfer> {
    load(state)
        .into_iter()
        .find(|item| item.offer.transfer_id == transfer_id)
}

/// ANR slice E: hand a request to the node task without ever
/// blocking the caller. `blocking_send` here ran on the Slint
/// UI thread (banner/bubble taps via [`act`]) — a full node
/// queue (64) froze the UI until the node task drained, the
/// classic ANR shape — and on async contexts (inbound
/// `handle_frame` from the node loop), where `blocking_send`
/// panics outright. Now: `try_send` first; on Full the
/// request goes to a single FIFO overflow thread that does
/// the `blocking_send` off-thread, so control frames
/// (Pause/End/Offer) are neither dropped nor reordered
/// relative to each other. The overflow queue is bounded
/// (256): past that the send reports `false` honestly
/// instead of blocking or growing without bound. `false`
/// also means the node channel is closed.
fn send_node_request(
    node_tx: &tokio::sync::mpsc::Sender<NodeRequest>,
    request: NodeRequest,
) -> bool {
    use tokio::sync::mpsc::error::TrySendError;
    match node_tx.try_send(request) {
        Ok(()) => true,
        Err(TrySendError::Closed(_)) => false,
        Err(TrySendError::Full(request)) => {
            let queued = overflow_queue().try_send((node_tx.clone(), request));
            if queued.is_err() {
                warn!("transfer control overflow queue full; frame dropped");
            }
            queued.is_ok()
        }
    }
}

/// The one overflow dispatcher thread (see
/// [`send_node_request`]): serial FIFO `blocking_send`s on a
/// plain thread, never the UI thread or an async context.
fn overflow_queue()
-> &'static std::sync::mpsc::SyncSender<(tokio::sync::mpsc::Sender<NodeRequest>, NodeRequest)> {
    static QUEUE: std::sync::OnceLock<
        std::sync::mpsc::SyncSender<(tokio::sync::mpsc::Sender<NodeRequest>, NodeRequest)>,
    > = std::sync::OnceLock::new();
    QUEUE.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<(
            tokio::sync::mpsc::Sender<NodeRequest>,
            NodeRequest,
        )>(256);
        std::thread::spawn(move || {
            for (node_tx, request) in rx {
                let _ = node_tx.blocking_send(request);
            }
        });
        tx
    })
}

// slice9: send a control frame to one peer/conversation.
fn send_custom_to(
    state: &AppState,
    peer_id: &str,
    conversation_id: &str,
    control: &TransferControl,
) -> bool {
    let Some(addr) = state.peer_addr(peer_id) else {
        return false;
    };
    let Ok(frame) = control.to_custom_frame() else {
        return false;
    };
    let Ok(conversation_id) = Uuid::parse_str(conversation_id) else {
        return false;
    };
    send_node_request(
        &state.node_tx,
        NodeRequest::SendCustom {
            addr,
            conversation_id,
            frame,
        },
    )
}

fn send_control(state: &AppState, entry: &WaitingTransfer, control: &TransferControl) -> bool {
    let Some(addr) = state.peer_addr(&entry.peer_id) else {
        return false;
    };
    let Ok(frame) = control.to_custom_frame() else {
        return false;
    };
    let Ok(conversation_id) = Uuid::parse_str(&entry.conversation_id) else {
        return false;
    };
    send_node_request(
        &state.node_tx,
        NodeRequest::SendCustom {
            addr,
            conversation_id,
            frame,
        },
    )
}

fn missing_for(entry: &WaitingTransfer) -> Vec<ChunkRange> {
    let Ok(mut resume) = ResumeState::new(
        entry.offer.transfer_id,
        entry.offer.total_chunks,
        entry.offer.size_bytes,
    ) else {
        return Vec::new();
    };
    for index in &entry.received {
        let _ = resume.mark_received(*index);
    }
    missing_ranges(&resume)
}

fn header_for(entry: &WaitingTransfer) -> FileHeader {
    FileHeader {
        kind: "file-header".to_string(),
        transfer_id: entry.offer.transfer_id,
        file_name: entry.offer.name.clone(),
        media_kind: entry.media_kind.clone(),
        conversation_id: entry.conversation_id.clone(),
        size_bytes: entry.offer.size_bytes,
        total_chunks: entry.offer.total_chunks,
        blake3_hex: entry.offer.blake3_hex.clone(),
        view_once: false,
        expires_at_millis: None,
        caption: None,
        reply_to: None,
        forwarded_from: None,
        sent_millis: entry.updated_millis,
        album: None,
    }
}

/// Restore waiting incoming transfers into the pool after
/// restart (spool + bitmap + header), once per process.
/// Called from the banner refresh, which runs at startup.
pub fn restore_waiting(state: &AppState) {
    static RESTORED: std::sync::Once = std::sync::Once::new();
    RESTORED.call_once(|| {
        for entry in load(state) {
            if entry.direction != Direction::Incoming
                || matches!(entry.phase, Phase::Ended | Phase::Offered)
            {
                // slice9: tombstones never restore, and an
                // unaccepted offer restores no pool entry or
                // placeholder row before Accept.
                continue;
            }
            if let Ok(mut guard) = state.reassemblers.lock() {
                guard.restore(
                    &entry.peer_id,
                    entry.offer.transfer_id,
                    entry.offer.total_chunks,
                    Some(header_for(&entry)),
                    &entry.received,
                    entry.received_bytes,
                    std::time::Instant::now(),
                );
            }
            if let Ok(peer) = entry.peer_id.parse::<iroh::EndpointId>() {
                ensure_download_placeholder(state, &peer, &header_for(&entry));
            }
            info!(
                "waiting transfer {} restored ({} chunks already spooled)",
                entry.offer.transfer_id,
                entry.received.len()
            );
        }
    });
}

/// slice9 R3: unknown-transfer admission by capability:
/// only a peer that advertised WITHOUT `transfer_control`
/// is legacy push. Capable or unknown-capability senders
/// must offer first — their chunks/headers never spool
/// pre-accept (hold is receiver-enforced, not merely
/// sender-cooperative).
#[must_use]
pub fn unknown_transfer_admitted(gate: aether_messaging::capabilities::CapabilityGate) -> bool {
    // The messaging-layer predicate (black-box tested in
    // transfer_security); own-device admission is layered
    // on at the call sites below.
    unknown_transfer_spool_allowed(gate, false)
}

fn sender_capability(
    state: &AppState,
    peer_id: &str,
) -> aether_messaging::capabilities::CapabilityGate {
    capabilities_app::gate(state, peer_id, "transfer_control")
}

fn is_own_device(state: &AppState, peer_id: &str) -> bool {
    linked_devices_app::own_other_device_ids(state)
        .iter()
        .any(|id| id == peer_id)
}

/// Whether chunks for this transfer may spool right now.
/// slice9 R3: known incoming entry -> Active + author/
/// holder + purpose gate only. Unknown transfer -> only
/// legacy (Unsupported) senders, plus our own other
/// devices (self-sync copy; the offer path auto-accepts
/// those, and a lost offer must not strand the copy).
/// Outgoing-only -> never.
#[must_use]
pub fn chunk_admitted(state: &AppState, peer_id: &str, transfer_id: Uuid) -> bool {
    let entries = entries_for(state, transfer_id);
    let Some(entry) = entries
        .iter()
        .find(|entry| entry.direction == Direction::Incoming)
    else {
        return entries.is_empty()
            && (unknown_transfer_admitted(sender_capability(state, peer_id))
                || is_own_device(state, peer_id));
    };
    let phase = match entry.phase {
        Phase::Offered => TransferPhase::Offered,
        Phase::Active => TransferPhase::Active,
        Phase::Paused => TransferPhase::Paused,
        Phase::Ended => TransferPhase::Ended,
    };
    let mode = if entry.mode == "legacy" {
        SendMode::LegacyPush
    } else {
        SendMode::HoldUntilAccept
    };
    let sender_ok =
        peer_id == entry.peer_id || entry.holders.iter().any(|holder| holder.peer_id == peer_id);
    sender_ok
        && chunk_spool_allowed(mode, phase)
        && authorize_bulk(state, peer_id, Uuid::parse_str(&entry.conversation_id).ok())
}

/// slice9 R3: header admission hold gate. A file header
/// from a capable/unknown sender with no Active incoming
/// entry (not accepted yet) is refused — no placeholder
/// row, no spool. Non-file media, legacy senders and own
/// devices pass (upstream contact/group gates already
/// ran). An Active entry's author/holder header passes
/// only when bound to the accepted offer (same hash,
/// size and conversation): accepting one file must not
/// admit a different file under the same transfer id.
#[must_use]
pub fn header_admitted(
    state: &AppState,
    peer_id: &str,
    transfer_id: Uuid,
    media_kind: &str,
    blake3_hex: &str,
    size_bytes: u64,
    conversation_id: &str,
) -> bool {
    if media_kind != "file" {
        return true;
    }
    let entries = entries_for(state, transfer_id);
    if let Some(entry) = entries
        .iter()
        .find(|entry| entry.direction == Direction::Incoming)
    {
        return entry.phase == Phase::Active
            && (entry.peer_id == peer_id || entry.holders.iter().any(|h| h.peer_id == peer_id))
            && entry.offer.blake3_hex.eq_ignore_ascii_case(blake3_hex)
            && entry.offer.size_bytes == size_bytes
            && entry.conversation_id == conversation_id;
    }
    entries.is_empty()
        && (unknown_transfer_admitted(sender_capability(state, peer_id))
            || is_own_device(state, peer_id))
}

/// slice9 falsify (DHT bypass): a file arriving via a DHT
/// mailbox deposit is held to the same receiver gate as
/// the live header path. Admitted only as
/// [`header_admitted`]; a capable/unknown sender's file
/// with no waiting entry is converted into a waiting
/// offer (banner Accept/Decline) instead of finalizing,
/// and a known non-Active entry (offered/paused/declined)
/// stays held. Returns true only when bytes may land.
#[must_use]
pub fn dht_file_admitted(
    state: &AppState,
    peer_id: &str,
    transfer_id: Uuid,
    media_kind: &str,
    file_name: &str,
    blake3_hex: &str,
    size_bytes: u64,
    conversation_id: &str,
) -> bool {
    if header_admitted(
        state,
        peer_id,
        transfer_id,
        media_kind,
        blake3_hex,
        size_bytes,
        conversation_id,
    ) {
        return true;
    }
    if media_kind != "file" {
        return false;
    }
    // No entry yet and not legacy/own: park it as an offer
    // so the user decides; the deposit is not acked and
    // re-fetches only after Accept makes the entry Active
    // (the pre-download gate then lets it through).
    let entries = entries_for(state, transfer_id);
    if entries.is_empty()
        && let Ok(offer) = TransferOffer::new(transfer_id, file_name, size_bytes, blake3_hex, None)
    {
        let mut entry = WaitingTransfer {
            offer,
            peer_id: peer_id.to_string(),
            conversation_id: conversation_id.to_string(),
            media_kind: media_kind.to_string(),
            direction: Direction::Incoming,
            phase: Phase::Offered,
            received: Vec::new(),
            received_bytes: 0,
            local_path: None,
            updated_millis: now_millis(),
            mode: "hold".to_string(),
            holders: Vec::new(),
            dest_choice: default_dest(),
            conflict_name: None,
            paused_by_user: false,
        };
        entry.conflict_name = conflict_state(state, &entry);
        upsert(state, entry);
    }
    false
}

/// slice9 falsify (DHT bypass, direct mailbox): whether a
/// `MediaBytes` deposit for `transfer_id` from `peer_id`
/// should be downloaded at all. A known incoming entry
/// that is not Active (offered/paused/declined) means a
/// held file: skip the download (no spool, no bandwidth)
/// until Accept. Unknown ids download and are gated at
/// ingest by [`dht_file_admitted`]; callers whose manifest
/// declares the media kind use [`dht_download_wanted_for`]
/// so an unknown declared file is not downloaded at all.
#[must_use]
pub fn dht_download_wanted(state: &AppState, transfer_id: Uuid) -> bool {
    dht_download_wanted_for(state, "", transfer_id, None)
}

/// slice9 residual (direct-DHT manifest media kind): pure
/// pre-download decision once the manifest carries the
/// media kind. `entry_phase` is the known incoming entry
/// phase, if any. A manifest that declares `file` from a
/// capable/unknown-capability sender with no entry is NOT
/// downloaded at all: the sender must offer first (its
/// waiting-retry re-offers; the deposit stays unacked and
/// is fetched only after Accept makes an entry Active),
/// so no bandwidth/spool is spent discovering what the
/// manifest already declared. Legacy manifests without a
/// media kind (`None`) keep the download-once-then-park
/// path at ingest, since non-file media must not strand.
/// Non-file kinds, legacy (Unsupported) senders and own
/// devices always download; a known entry downloads only
/// when Active.
#[must_use]
fn dht_download_decision(
    entry_phase: Option<Phase>,
    manifest_media_kind: Option<&str>,
    gate: aether_messaging::capabilities::CapabilityGate,
    own_device: bool,
) -> bool {
    match entry_phase {
        Some(phase) => phase == Phase::Active,
        None => {
            manifest_media_kind != Some("file") || own_device || unknown_transfer_admitted(gate)
        }
    }
}

/// slice9 residual: [`dht_download_wanted`] with the
/// manifest-declared media kind and sender, for callers
/// whose manifest carries it. Passing `None` preserves
/// the legacy download-once-then-park behaviour exactly.
#[must_use]
pub fn dht_download_wanted_for(
    state: &AppState,
    peer_id: &str,
    transfer_id: Uuid,
    manifest_media_kind: Option<&str>,
) -> bool {
    let entry_phase = entries_for(state, transfer_id)
        .iter()
        .find(|entry| entry.direction == Direction::Incoming)
        .map(|entry| entry.phase);
    dht_download_decision(
        entry_phase,
        manifest_media_kind,
        sender_capability(state, peer_id),
        !peer_id.is_empty() && is_own_device(state, peer_id),
    )
}

/// slice9 falsify (sender-side DHT/live bypass): whether
/// file bytes for `transfer_id` may move to `peer_id`
/// right now on a keeper/deposit/flush path. Held
/// (Offered/Paused) entries never move; a capable peer
/// with no outgoing entry yet (bulk-deferred before any
/// offer) never receives bytes before the offer/accept
/// round; legacy/unknown peers and own devices keep the
/// labelled push path. Non-file media is unaffected.
#[must_use]
pub fn outgoing_bytes_allowed(
    state: &AppState,
    peer_id: &str,
    transfer_id: Uuid,
    media_kind: &str,
) -> bool {
    if media_kind != "file" || is_own_device(state, peer_id) {
        return true;
    }
    // Parked hold-until-accept (or user-paused) for this
    // peer: no chunk moves on any flush/deposit path.
    if is_held(state, transfer_id, peer_id) {
        return false;
    }
    if let Some(entry) = get_peer(state, transfer_id, peer_id)
        && entry.direction == Direction::Outgoing
    {
        return entry.mode == "legacy" || entry.phase == Phase::Active;
    }
    sender_capability(state, peer_id) != aether_messaging::capabilities::CapabilityGate::Supported
}

/// Record spooled progress into the waiting book
/// (throttled bitmap persistence).
pub fn note_chunk(state: &AppState, transfer_id: Uuid, index: u32, received_bytes: u64) {
    note_rate(transfer_id, received_bytes); // slice9:
    let Some(mut entry) = entries_for(state, transfer_id)
        .into_iter()
        .find(|entry| entry.direction == Direction::Incoming)
    else {
        return;
    };
    if entry.direction != Direction::Incoming || entry.received.contains(&index) {
        return;
    }
    entry.received.push(index);
    // The pool bitmap is authoritative (restored chunks
    // included); fall back to the incremental list when
    // the transfer is no longer in flight.
    if let Ok(guard) = state.reassemblers.lock()
        && let Some(indexes) = guard.received_indexes(&transfer_id)
    {
        entry.received = indexes;
    }
    entry.received_bytes = received_bytes;
    entry.updated_millis = now_millis();
    if entry.received.len() % BITMAP_PERSIST_EVERY == 0
        || entry.received.len() == entry.offer.total_chunks as usize
    {
        upsert(state, entry);
    }
}

/// Finalize hook: verified complete -> tell the sender,
/// drop the waiting entry.
pub fn note_complete(state: &AppState, transfer_id: Uuid) {
    // slice9: only the incoming entry completes here;
    // outgoing entries for the same id (group) survive.
    if let Some(entry) = entries_for(state, transfer_id)
        .into_iter()
        .find(|entry| entry.direction == Direction::Incoming)
    {
        send_control(state, &entry, &TransferControl::Complete { transfer_id });
        remove_peer(state, transfer_id, &entry.peer_id);
    }
}

// slice9: finalize with the verified local path: register
// in the content index (dedupe/holder serving), tell the
// author Complete, and advertise as a group holder so
// other members can fetch ranges from us.
pub fn note_finalized(state: &Arc<AppState>, header: &FileHeader, local_path: &str) {
    register_content(state, &header.blake3_hex, header.size_bytes, local_path);
    note_complete(state, header.transfer_id);
    advertise_holder(state, header);
}

// slice9: holder advertisement via the group frame path
// (ratchet custom frame to each group member device
// identity). No-op outside groups.
fn advertise_holder(state: &AppState, header: &FileHeader) {
    let Ok(conversation_id) = Uuid::parse_str(&header.conversation_id) else {
        return;
    };
    if !crate::is_group_conversation(state, conversation_id) {
        return;
    }
    let total = header.total_chunks.max(1);
    let control = TransferControl::HolderAdvertise {
        transfer_id: header.transfer_id,
        blake3_hex: header.blake3_hex.clone(),
        conversation_id: header.conversation_id.clone(),
        held: vec![ChunkRange {
            start: 0,
            end: total - 1,
        }],
    };
    for member in crate::group_media_app::recipients(state, conversation_id) {
        // wire-gate: a member known to lack the holder ops
        // (freeze advertisement) only warn-and-drops this;
        // unknown/new members still receive it.
        let known_unsupported = capabilities_app::gate(state, &member, "transfer_holder_fetch")
            == aether_messaging::capabilities::CapabilityGate::Unsupported;
        if holder_advertise_allowed(known_unsupported) {
            send_custom_to(state, &member, &header.conversation_id, &control);
        }
    }
}

// slice9: message status by id (complete/failed honesty
// for outgoing holds), never downgrading delivered/read.
fn set_status(state: &AppState, transfer_id: Uuid, status: &str) {
    if let Ok(Some(mut record)) = state.store.get_message(&transfer_id.to_string()) {
        if matches!(record.status.as_str(), "delivered" | "read") && status == "sent" {
            return;
        }
        record.status = status.to_string();
        let _ = state.store.put_message(&record);
    }
}

// slice9: after one recipient completes/declines, settle
// the row when no outgoing entry remains.
fn settle_outgoing(state: &AppState, transfer_id: Uuid, any_failed: bool) {
    let remaining = entries_for(state, transfer_id)
        .iter()
        .any(|entry| entry.direction == Direction::Outgoing);
    if !remaining {
        set_status(
            state,
            transfer_id,
            if any_failed { "failed" } else { "sent" },
        );
    }
}

// slice9 R3: unified outgoing file registration.
// Held = offer only, chunks parked. Legacy = labelled
// push. Refused = purpose gate said no: caller sends
// NOTHING (no legacy fall-through), row stays queued.
#[expect(clippy::too_many_arguments)]
pub fn register_file_send(
    state: &AppState,
    capable: bool,
    peer_id: &str,
    conversation_id: Uuid,
    transfer_id: Uuid,
    file_name: &str,
    media_kind: &str,
    size_bytes: u64,
    blake3_hex: &str,
    local_path: Option<String>,
) -> RegistrationDecision {
    let authorized = authorize_bulk(state, peer_id, Some(conversation_id));
    let decision = registration_decision(capable, authorized);
    if decision == RegistrationDecision::Refused {
        warn!("transfer to {peer_id} refused by purpose gate; sending nothing");
        return decision;
    }
    let Ok(offer) = TransferOffer::new(transfer_id, file_name, size_bytes, blake3_hex, None) else {
        return RegistrationDecision::Refused;
    };
    // slice9 falsify: re-registration (group deposit
    // enqueue, backfill, queued flush) must not reset an
    // accepted/paused entry back to Offered or re-offer a
    // conflicting file under the same id. An Offered entry
    // falls through and re-offers (retry); Active/Paused
    // keeps its phase and reports Held so callers neither
    // push nor deposit pre-accept bytes.
    if let Some(existing) = get_peer(state, transfer_id, peer_id)
        && existing.direction == Direction::Outgoing
    {
        if !existing.offer.blake3_hex.eq_ignore_ascii_case(blake3_hex)
            || existing.offer.size_bytes != size_bytes
            || existing.conversation_id != conversation_id.to_string()
        {
            warn!("transfer {transfer_id} re-register conflict for {peer_id}; refused");
            return RegistrationDecision::Refused;
        }
        if existing.phase != Phase::Offered {
            return if existing.mode == "legacy" {
                RegistrationDecision::Legacy
            } else {
                RegistrationDecision::Held
            };
        }
    }
    if let Some(path) = &local_path {
        register_content(state, blake3_hex, size_bytes, path);
    }
    let held = decision == RegistrationDecision::Held;
    let entry = WaitingTransfer {
        offer: offer.clone(),
        peer_id: peer_id.to_string(),
        conversation_id: conversation_id.to_string(),
        media_kind: media_kind.to_string(),
        direction: Direction::Outgoing,
        phase: if held { Phase::Offered } else { Phase::Active },
        received: Vec::new(),
        received_bytes: 0,
        local_path,
        updated_millis: now_millis(),
        mode: if held { "hold" } else { "legacy" }.to_string(),
        holders: Vec::new(),
        dest_choice: default_dest(),
        conflict_name: None,
        paused_by_user: false,
    };
    // slice9 P1: persist BEFORE sending the Offer, so a
    // fast Accept can never arrive before the entry.
    upsert(state, entry.clone());
    if held {
        send_control(
            state,
            &entry,
            &TransferControl::Offer {
                protocol: aether_messaging::transfer_control::TRANSFER_CONTROL_PROTOCOL,
                offer,
                conversation_id: Some(conversation_id.to_string()),
                media_kind: Some(media_kind.to_string()),
            },
        );
    }
    decision
}

// slice9: legacy push landed live; drop its entry so the
// bubble label clears (queued legacy entries remain).
pub fn note_legacy_sent(state: &AppState, transfer_id: Uuid, peer_id: &str) {
    if get_peer(state, transfer_id, peer_id).is_some_and(|entry| entry.mode == "legacy") {
        remove_peer(state, transfer_id, peer_id);
    }
}

/// Sender/holder side: send exactly `missing` chunks from
/// a verified local file, header first. slice9: the file
/// is re-verified whole-file BLAKE3 + per-chunk before
/// any chunk is resent; a changed/corrupt source fails
/// honestly via `on_fail` instead of serving bad bytes.
/// Pause/cancel (entry paused/removed) stops between
/// chunks. Runs on a worker thread.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn send_ranges_verified(
    state: Arc<AppState>,
    peer_id: String,
    header: FileHeader,
    path: String,
    missing: Vec<ChunkRange>,
    gate_entry_peer: Option<String>,
    on_fail: Option<TransferControl>,
    fail_conversation: String,
) {
    // slice9 R3: duplicate Accept/Fetch cannot spawn a
    // second concurrent sender for the same peer.
    if !claim_inflight(header.transfer_id, &peer_id) {
        info!(
            "transfer {} serve already in flight for {peer_id}; duplicate ignored",
            header.transfer_id
        );
        return;
    }
    std::thread::spawn(move || {
        struct Release(Uuid, String);
        impl Drop for Release {
            fn drop(&mut self) {
                release_inflight(self.0, &self.1);
            }
        }
        let transfer_id = header.transfer_id;
        let _release = Release(transfer_id, peer_id.clone());
        let fail = |state: &AppState| {
            if let Some(control) = &on_fail {
                send_custom_to(state, &peer_id, &fail_conversation, control);
            }
        };
        // slice9: holder/author re-verify before resend.
        let verified = std::fs::File::open(&path).and_then(|file| {
            aether_messaging::transfer_control::hash_chunks_reader(file)
                .map_err(|e| std::io::Error::other(e.to_string()))
        });
        let (hash, size, chunk_hashes) = match verified {
            Ok(values) => values,
            Err(e) => {
                warn!("transfer {transfer_id} serve: source unreadable: {e}");
                fail(&state);
                return;
            }
        };
        if hash != header.blake3_hex || size != header.size_bytes {
            warn!(
                "transfer {transfer_id} serve: source changed (hash/size mismatch); refusing to resend"
            );
            fail(&state);
            return;
        }
        // Persist per-chunk hashes for future verifies.
        let _book_guard = book_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut index = load_content_index(&state);
        index.register(ContentEntry {
            blake3_hex: hash.clone(),
            size_bytes: size,
            local_ref: path.clone(),
            chunk_blake3_hex: chunk_hashes.clone(),
        });
        let _ = state.store.put_app_state(CONTENT_INDEX_KEY, &index);
        let entry = ContentEntry {
            blake3_hex: hash,
            size_bytes: size,
            local_ref: path.clone(),
            chunk_blake3_hex: chunk_hashes,
        };
        // slice9 falsify: re-check the gate entry after the
        // (slow) verify, before the header moves — a pause/
        // cancel during hashing must not emit header+chunks.
        if let Some(gate_peer) = &gate_entry_peer {
            if !matches!(
                get_peer(&state, transfer_id, gate_peer),
                Some(current) if current.phase == Phase::Active
            ) {
                info!("transfer {transfer_id} serve stopped before header (paused/cancelled)");
                return;
            }
        }
        let Some(addr) = state.peer_addr(&peer_id) else {
            return;
        };
        let Ok(mut file) = std::fs::File::open(&path) else {
            fail(&state);
            return;
        };
        let Ok(plain) = serde_json::to_vec(&header) else {
            return;
        };
        let Some(sealed) = seal_frame(&state, &peer_id, &plain) else {
            return;
        };
        if !state.send_envelope_with(
            &addr,
            &sealed,
            aether_p2p::ChannelPurpose::BulkTransfer, // slice2
            aether_p2p::DialIntent::Background,
        ) {
            return;
        }
        let mut sent = 0usize;
        let mut sent_bytes: u64 = 0;
        for range in &missing {
            for chunk_index in range.start..=range.end {
                // slice9: outgoing pause/cancel in bubble
                // stops the resend between chunks.
                if let Some(gate_peer) = &gate_entry_peer {
                    if !matches!(
                        get_peer(&state, transfer_id, gate_peer),
                        Some(current) if current.phase == Phase::Active
                    ) {
                        info!("transfer {transfer_id} resend stopped (paused/cancelled)");
                        return;
                    }
                }
                let offset = u64::from(chunk_index) * crate::FILE_CHUNK_BYTES as u64;
                let remaining = header.size_bytes.saturating_sub(offset);
                let len =
                    usize::try_from(remaining.min(crate::FILE_CHUNK_BYTES as u64)).unwrap_or(0);
                let mut data = vec![0u8; len];
                if file.seek(SeekFrom::Start(offset)).is_err()
                    || file.read_exact(&mut data).is_err()
                {
                    fail(&state);
                    return;
                }
                // slice9: per-chunk BLAKE3 before resend.
                if !verify_chunk(&entry, chunk_index, &data) {
                    warn!("transfer {transfer_id} chunk {chunk_index} failed per-chunk verify");
                    fail(&state);
                    return;
                }
                let chunk = aether_messaging::Chunk {
                    transfer_id,
                    index: chunk_index,
                    total: header.total_chunks,
                    data,
                };
                let Ok(plain) = serde_json::to_vec(&chunk) else {
                    return;
                };
                let Some(sealed) = seal_frame(&state, &peer_id, &plain) else {
                    return;
                };
                if !state.send_envelope_with(
                    &addr,
                    &sealed,
                    aether_p2p::ChannelPurpose::BulkTransfer, // slice2
                    aether_p2p::DialIntent::Background,
                ) {
                    return;
                }
                sent += 1;
                sent_bytes += len as u64;
                // slice9: outgoing progress for the bubble.
                note_rate(transfer_id, sent_bytes);
                if let Ok(mut guard) = state.downloads.lock() {
                    guard.insert(
                        transfer_id,
                        (
                            transfer_id.to_string(),
                            sent_bytes,
                            header.size_bytes,
                            now_millis(),
                        ),
                    );
                }
            }
        }
        info!("transfer {transfer_id} served {sent} chunk(s) to {peer_id}");
    });
}

/// Sender side: resend exactly the missing chunks from
/// the local file, header first. Runs on a worker thread.
fn resend_missing(state: Arc<AppState>, entry: WaitingTransfer, missing: Vec<ChunkRange>) {
    let Some(path) = entry.local_path.clone() else {
        warn!(
            "transfer {} resume: no local source file recorded",
            entry.offer.transfer_id
        );
        // slice9: honest failure, never silent waiting.
        send_control(
            &state,
            &entry,
            &TransferControl::End {
                transfer_id: entry.offer.transfer_id,
                reason: TransferEndReason::Other("source file missing".to_string()),
            },
        );
        remove_peer(&state, entry.offer.transfer_id, &entry.peer_id);
        settle_outgoing(&state, entry.offer.transfer_id, true);
        return;
    };
    let header = header_for(&entry);
    let fail = TransferControl::End {
        transfer_id: entry.offer.transfer_id,
        reason: TransferEndReason::HashMismatch,
    };
    send_ranges_verified(
        state,
        entry.peer_id.clone(),
        header,
        path,
        missing,
        Some(entry.peer_id.clone()),
        Some(fail),
        entry.conversation_id.clone(),
    );
}

// slice9 falsify (decline race): atomic phase claims
// under the book lock. Reload-then-upsert left a window
// where Decline/End landed between the check and the
// write and the stale snapshot resurrected the transfer
// (or sent Accept/Fetch/AlreadyHave after End). A claim
// is the decision point: exactly one side wins.
fn claim_incoming_active(
    state: &AppState,
    transfer_id: Uuid,
    peer_id: &str,
    first_accept: bool,
) -> Option<WaitingTransfer> {
    let _guard = book_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut book = load(state);
    let entry = book.iter_mut().find(|item| {
        item.offer.transfer_id == transfer_id
            && item.peer_id == peer_id
            && item.direction == Direction::Incoming
    })?;
    let phase_ok = if first_accept {
        entry.phase == Phase::Offered
    } else {
        matches!(entry.phase, Phase::Active | Phase::Paused)
    };
    if !phase_ok {
        return None;
    }
    entry.phase = Phase::Active;
    entry.updated_millis = now_millis();
    let claimed = entry.clone();
    save(state, &book);
    Some(claimed)
}

fn claim_outgoing_active(
    state: &AppState,
    transfer_id: Uuid,
    peer_id: &str,
    first_accept: bool,
) -> Option<WaitingTransfer> {
    let _guard = book_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut book = load(state);
    let entry = book.iter_mut().find(|item| {
        item.offer.transfer_id == transfer_id
            && item.peer_id == peer_id
            && item.direction == Direction::Outgoing
    })?;
    let phase_ok = if first_accept {
        entry.phase == Phase::Offered
    } else {
        matches!(entry.phase, Phase::Active | Phase::Paused)
    };
    if !phase_ok || entry.paused_by_user {
        return None;
    }
    entry.phase = Phase::Active;
    entry.updated_millis = now_millis();
    let claimed = entry.clone();
    save(state, &book);
    Some(claimed)
}

/// Atomically drop an incoming Offered entry (already-have
/// completion claim). `None` when a decline/cancel won
/// the race first.
fn take_incoming_offered(
    state: &AppState,
    transfer_id: Uuid,
    peer_id: &str,
) -> Option<WaitingTransfer> {
    let _guard = book_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut book = load(state);
    let at = book.iter().position(|item| {
        item.offer.transfer_id == transfer_id
            && item.peer_id == peer_id
            && item.direction == Direction::Incoming
            && item.phase == Phase::Offered
    })?;
    let entry = book.remove(at);
    save(state, &book);
    Some(entry)
}

// slice9 R3: one in-flight serve per (transfer, peer);
// duplicate Accept/Fetch frames cannot spawn parallel
// senders for the same ranges.
fn inflight_book() -> &'static std::sync::Mutex<std::collections::HashSet<(Uuid, String)>> {
    static BOOK: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<(Uuid, String)>>> =
        std::sync::OnceLock::new();
    BOOK.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

fn claim_inflight(transfer_id: Uuid, peer_id: &str) -> bool {
    inflight_book()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert((transfer_id, peer_id.to_string()))
}

fn release_inflight(transfer_id: Uuid, peer_id: &str) {
    inflight_book()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&(transfer_id, peer_id.to_string()));
}

/// slice9 R3: a holder Fetch is bound to a transfer we
/// actually hold in that conversation: either the
/// message row (id == transfer id) or a waiting entry
/// must name the same conversation and content hash.
/// Knowing a hash alone never authorises serving a file
/// from a private chat into a group.
#[must_use]
pub fn fetch_binding_ok(
    message_conversation: Option<&str>,
    message_hash: Option<&str>,
    entry_conversation: Option<&str>,
    entry_hash: Option<&str>,
    conversation_id: &str,
    blake3_hex: &str,
) -> bool {
    let bound = |conv: Option<&str>, hash: Option<&str>| {
        conv == Some(conversation_id)
            && hash.is_some_and(|hash| hash.eq_ignore_ascii_case(blake3_hex))
    };
    bound(message_conversation, message_hash) || bound(entry_conversation, entry_hash)
}

/// slice9 R3: per-requester holder-serve budget cap
/// (bytes per window, see `serve_budget_reserve`).
pub const SERVE_BUDGET_BYTES: u64 = 512 * 1024 * 1024;

/// Whether serving `bytes` more stays within the budget
/// given `already_served` bytes in the window.
#[must_use]
pub const fn serve_budget_ok(already_served: u64, bytes: u64) -> bool {
    already_served.saturating_add(bytes) <= SERVE_BUDGET_BYTES
}

/// Reserve `bytes` of holder-serve budget for `peer_id`
/// in a rolling one-hour window; false when the budget
/// is exhausted (requester re-plans to author/other
/// holders instead of amplifying through us).
fn serve_budget_reserve(peer_id: &str, bytes: u64) -> bool {
    static BOOK: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, (u64, u64)>>,
    > = std::sync::OnceLock::new();
    let book = BOOK.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut guard = book
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = now_millis();
    guard.retain(|_, (_, window_start)| now.saturating_sub(*window_start) < 3_600_000);
    let entry = guard.entry(peer_id.to_string()).or_insert((0, now));
    if !serve_budget_ok(entry.0, bytes) {
        return false;
    }
    entry.0 = entry.0.saturating_add(bytes);
    true
}

// slice9: accept/resume an incoming entry: plan missing
// ranges across advertised holders, fetch those, and ask
// the author only for uncovered ranges. Wakes the author
// device only when it cannot be reached live.
fn accept_entry(state: &Arc<AppState>, entry: &WaitingTransfer, first_accept: bool) {
    // slice9 falsify (decline race): atomic claim — a
    // decline/cancel that landed while a thread verified
    // wins, and this snapshot can never resurrect it.
    let Some(mut entry) =
        claim_incoming_active(state, entry.offer.transfer_id, &entry.peer_id, first_accept)
    else {
        return;
    };
    entry.conflict_name = conflict_state(state, &entry);
    let missing = missing_for(&entry);
    // Restore pool + authorise holders before any fetch.
    if let Ok(mut guard) = state.reassemblers.lock() {
        guard.restore(
            &entry.peer_id,
            entry.offer.transfer_id,
            entry.offer.total_chunks,
            Some(header_for(&entry)),
            &entry.received,
            entry.received_bytes,
            std::time::Instant::now(),
        );
        for holder in &entry.holders {
            guard.authorise_holder(&entry.offer.transfer_id, &holder.peer_id);
        }
    }
    if let Ok(peer) = entry.peer_id.parse::<iroh::EndpointId>() {
        ensure_download_placeholder(state, &peer, &header_for(&entry));
    }
    if missing.is_empty() {
        // slice9 P1: everything already spooled — finalize
        // instead of asking anyone for zero ranges. The
        // claim already persisted Active; no stale upsert.
        if let Ok(peer) = entry.peer_id.parse::<iroh::EndpointId>() {
            crate::try_finalize_transfer(state, &peer, entry.offer.transfer_id);
        }
        return;
    }
    let holders: Vec<HolderRanges> = entry
        .holders
        .iter()
        .filter(|holder| holder.peer_id != entry.peer_id)
        .map(|holder| HolderRanges {
            holder: holder.peer_id.clone(),
            held: holder.held.clone(),
        })
        .collect();
    let (assignments, uncovered) = plan_multi_source(&missing, &holders);
    for assignment in &assignments {
        send_custom_to(
            state,
            &assignment.holder,
            &entry.conversation_id,
            &TransferControl::Fetch {
                transfer_id: entry.offer.transfer_id,
                blake3_hex: entry.offer.blake3_hex.clone(),
                conversation_id: entry.conversation_id.clone(),
                missing: assignment.ranges.clone(),
            },
        );
    }
    if !uncovered.is_empty() || assignments.is_empty() {
        let control = if first_accept {
            TransferControl::Accept {
                transfer_id: entry.offer.transfer_id,
                missing: uncovered,
            }
        } else {
            TransferControl::Resume {
                transfer_id: entry.offer.transfer_id,
                missing: uncovered,
            }
        };
        if !send_control(state, &entry, &control) {
            wake_author(state, &entry.peer_id);
        }
    }
    // No final upsert: the atomic claim persisted Active,
    // and writing this snapshot back could overwrite a
    // decline that landed while Fetch/Accept were sent
    // (the tombstone guard is the second line of defence).
}

// slice9: already-have completion: attach the verified
// local copy to the message row (complete state, zero
// transfer), reply AlreadyHave, advertise as holder.
fn complete_already_have(state: &Arc<AppState>, entry: &WaitingTransfer, content: &ContentEntry) {
    // slice9 falsify (decline race): atomically take the
    // Offered entry; a decline that landed first wins and
    // no AlreadyHave is sent after End.
    let Some(current) = take_incoming_offered(state, entry.offer.transfer_id, &entry.peer_id)
    else {
        return;
    };
    let entry = &current;
    if let Ok(peer) = entry.peer_id.parse::<iroh::EndpointId>() {
        ensure_download_placeholder(state, &peer, &header_for(entry));
    }
    let id = entry.offer.transfer_id.to_string();
    if let Ok(Some(mut record)) = state.store.get_message(&id)
        && record.media_id.is_none()
    {
        let media_id = Uuid::now_v7().to_string();
        let _ = state.store.put_media(&aether_store::records::MediaRecord {
            id: media_id.clone(),
            kind: entry.media_kind.clone(),
            file_name: Some(entry.offer.name.clone()),
            mime_type: entry.offer.mime.clone(),
            size_bytes: entry.offer.size_bytes,
            blake3_hex: entry.offer.blake3_hex.clone(),
            local_path: Some(content.local_ref.clone()),
        });
        record.media_id = Some(media_id);
        record.status = "delivered".to_string();
        let _ = state.store.put_message(&record);
    }
    // wire-gate: AlreadyHave only to a sender known to
    // support the holder ops; a freeze/unknown sender gets
    // legacy Complete, which settles its send identically
    // instead of being warn-and-dropped there.
    let supports_holder_fetch =
        capabilities_app::gate(state, &entry.peer_id, "transfer_holder_fetch")
            == aether_messaging::capabilities::CapabilityGate::Supported;
    send_control(
        state,
        entry,
        &already_have_reply(
            supports_holder_fetch,
            entry.offer.transfer_id,
            &entry.offer.blake3_hex,
        ),
    );
    advertise_holder(state, &header_for(entry));
    // Entry already taken by the atomic claim above.
    info!(
        "transfer {} already-have: zero chunks transferred",
        entry.offer.transfer_id
    );
}

// slice9: serve a holder Fetch from the content index,
// or fail honestly (FetchFailed) so the requester
// re-plans to the author/another holder.
fn serve_fetch(
    state: &Arc<AppState>,
    requester: &str,
    transfer_id: Uuid,
    blake3_hex: &str,
    conversation_id: &str,
    missing: Vec<ChunkRange>,
) {
    let fail = TransferControl::FetchFailed {
        transfer_id,
        reason: TransferEndReason::Other("holder cannot serve".to_string()),
    };
    let conv = Uuid::parse_str(conversation_id).ok();
    if !authorize_bulk(state, requester, conv)
        || !conv.is_some_and(|conv| peer_is_group_member(state, conv, requester))
    {
        send_custom_to(state, requester, conversation_id, &fail);
        return;
    }
    // slice9 falsify (fetch binding): the transfer must be
    // bound to this conversation + hash by our message row
    // or a waiting entry. A group member who merely knows
    // a hash cannot pull a private-chat file through us.
    let message = state
        .store
        .get_message(&transfer_id.to_string())
        .ok()
        .flatten();
    let message_hash = message
        .as_ref()
        .and_then(|record| record.media_id.as_ref())
        .and_then(|id| state.store.get_media(id).ok().flatten())
        .map(|media| media.blake3_hex);
    let entry = entries_for(state, transfer_id).into_iter().next();
    if !fetch_binding_ok(
        message
            .as_ref()
            .map(|record| record.conversation_id.as_str()),
        message_hash.as_deref(),
        entry.as_ref().map(|entry| entry.conversation_id.as_str()),
        entry.as_ref().map(|entry| entry.offer.blake3_hex.as_str()),
        conversation_id,
        blake3_hex,
    ) {
        warn!("transfer {transfer_id} fetch from {requester} refused: unbound conversation/hash");
        send_custom_to(state, requester, conversation_id, &fail);
        return;
    }
    // Size/name/kind from the media store hash index.
    let media = state.store.get_media_by_hash(blake3_hex).ok().flatten();
    let Some(media) = media else {
        send_custom_to(state, requester, conversation_id, &fail);
        return;
    };
    let Some(content) = lookup_content(state, blake3_hex, media.size_bytes) else {
        send_custom_to(state, requester, conversation_id, &fail);
        return;
    };
    if validate_ranges(
        &missing,
        aether_messaging::transfer::total_chunks_for(media.size_bytes).unwrap_or(0),
    )
    .is_err()
    {
        send_custom_to(state, requester, conversation_id, &fail);
        return;
    }
    // slice9 R3: per-requester serve budget (anti-
    // amplification); over budget fails honestly so the
    // requester re-plans to the author/other holders.
    let requested_bytes: u64 = missing
        .iter()
        .map(|range| u64::from(range.end - range.start + 1) * crate::FILE_CHUNK_BYTES as u64)
        .sum::<u64>()
        .min(media.size_bytes.max(1));
    if !serve_budget_reserve(requester, requested_bytes) {
        warn!("transfer {transfer_id} fetch from {requester} refused: serve budget exhausted");
        send_custom_to(state, requester, conversation_id, &fail);
        return;
    }
    let header = FileHeader {
        kind: "file-header".to_string(),
        transfer_id,
        file_name: media
            .file_name
            .clone()
            .unwrap_or_else(|| "file".to_string()),
        media_kind: media.kind.clone(),
        conversation_id: conversation_id.to_string(),
        size_bytes: media.size_bytes,
        total_chunks: aether_messaging::transfer::total_chunks_for(media.size_bytes).unwrap_or(1),
        blake3_hex: blake3_hex.to_ascii_lowercase(),
        view_once: false,
        expires_at_millis: None,
        caption: None,
        reply_to: None,
        forwarded_from: None,
        sent_millis: now_millis(),
        album: None,
    };
    send_ranges_verified(
        state.clone(),
        requester.to_string(),
        header,
        content.local_ref,
        missing,
        None,
        Some(fail),
        conversation_id.to_string(),
    );
}

// slice9: waiting-request retry on peer-online /
// session-established (not only manual Resume): re-offer
// parked outgoing files to that peer, re-Resume active
// incoming downloads from that author, and re-fetch
// from that holder. User-paused/terminal never retry.
pub fn retry_waiting_for_peer(state: &Arc<AppState>, peer_id: &str) {
    for entry in load(state) {
        let phase = match entry.phase {
            Phase::Offered => TransferPhase::Offered,
            Phase::Active => TransferPhase::Active,
            Phase::Paused => TransferPhase::Paused,
            Phase::Ended => TransferPhase::Ended,
        };
        if !waiting_retry_due(phase, true) {
            continue;
        }
        match entry.direction {
            Direction::Outgoing if entry.peer_id == peer_id && entry.phase == Phase::Offered => {
                send_control(
                    state,
                    &entry,
                    &TransferControl::Offer {
                        protocol: aether_messaging::transfer_control::TRANSFER_CONTROL_PROTOCOL,
                        offer: entry.offer.clone(),
                        conversation_id: Some(entry.conversation_id.clone()),
                        media_kind: Some(entry.media_kind.clone()),
                    },
                );
            }
            Direction::Incoming
                if entry.phase == Phase::Active
                    && (entry.peer_id == peer_id
                        || entry.holders.iter().any(|h| h.peer_id == peer_id)) =>
            {
                // Re-check the waiting book before fetching:
                // a pause/decline landing after `load` must
                // not restart a held download.
                if dht_download_wanted(state, entry.offer.transfer_id) {
                    accept_entry(state, &entry, false);
                }
            }
            _ => {}
        }
    }
}

/// slice9 in-bubble transfer labels (phase/mode/conflict +
/// rate/ETA) for many transfers from one book load. The
/// per-row predecessor decrypted the whole book from the
/// store (plus a possible expiry save / spool delete inside
/// `load`) — 60 rows meant
/// 60 book decrypts on the UI thread per refresh, text rows
/// included. Ids with no waiting entry are absent from the
/// map (label is empty, as before).
pub fn bubble_labels(
    state: &AppState,
    transfer_ids: &std::collections::HashSet<String>,
) -> std::collections::HashMap<String, String> {
    if transfer_ids.is_empty() {
        return std::collections::HashMap::new();
    }
    let book = load(state);
    if book.is_empty() {
        return std::collections::HashMap::new();
    }
    let mut labels = std::collections::HashMap::new();
    for id in transfer_ids {
        let Ok(transfer_id) = Uuid::parse_str(id) else {
            continue;
        };
        let Some(entry) = book
            .iter()
            .filter(|entry| entry.offer.transfer_id == transfer_id)
            .find(|entry| entry.phase != Phase::Ended)
            .or_else(|| {
                book.iter()
                    .find(|entry| entry.offer.transfer_id == transfer_id)
            })
        else {
            continue;
        };
        labels.insert(
            id.clone(),
            bubble_label_for_entry(state, entry, transfer_id),
        );
    }
    labels
}

fn bubble_label_for_entry(state: &AppState, entry: &WaitingTransfer, transfer_id: Uuid) -> String {
    let bn = is_bn(state);
    let base = match (entry.direction, entry.phase, entry.mode.as_str()) {
        (_, Phase::Ended, _) => if bn {
            "বাতিল হয়েছে"
        } else {
            "Declined/cancelled"
        }
        .to_string(),
        (Direction::Outgoing, Phase::Offered, _) => if bn {
            "গ্রহণের অপেক্ষায় — এখনো পাঠানো হয়নি"
        } else {
            "Waiting for accept — not sent yet"
        }
        .to_string(),
        (_, Phase::Paused, _) => if bn {
            "বিরতি দেওয়া"
        } else {
            "Paused"
        }
        .to_string(),
        (_, _, "legacy") => if bn {
            "পুরনো পদ্ধতিতে পাঠানো হচ্ছে (legacy)"
        } else {
            "Sending via legacy push"
        }
        .to_string(),
        (Direction::Incoming, Phase::Offered, _) => if bn {
            "ফাইল অফার"
        } else {
            "File offer"
        }
        .to_string(),
        _ => if bn {
            "স্থানান্তর চলছে"
        } else {
            "Transferring"
        }
        .to_string(),
    };
    let done = if entry.direction == Direction::Incoming {
        entry.received_bytes
    } else {
        state
            .downloads
            .lock()
            .ok()
            .and_then(|guard| guard.get(&transfer_id).map(|(_, done, _, _)| *done))
            .unwrap_or(0)
    };
    let rate = rate_label(transfer_id, done, entry.offer.size_bytes, bn);
    let conflict = entry
        .conflict_name
        .as_ref()
        .map_or_else(String::new, |name| {
            if bn {
                format!(" · সংরক্ষিত হবে {name} নামে")
            } else {
                format!(" · will save as {name}")
            }
        });
    if rate.is_empty() {
        format!("{base}{conflict}")
    } else {
        format!("{base} · {rate}{conflict}")
    }
}

// slice9 R3: Accept only from Offered, Resume only
// from Active/receiver-Paused, never over user pause.
fn handle_accept_resume(
    state: &Arc<AppState>,
    peer: &str,
    transfer_id: Uuid,
    missing: Vec<ChunkRange>,
    first_accept: bool,
) {
    // Validate against a snapshot first; the claim below
    // is the atomic decision point (a user cancel that
    // landed first removes the entry and wins).
    let Some(snapshot) = get_peer(state, transfer_id, peer) else {
        return;
    };
    if snapshot.direction != Direction::Outgoing
        || validate_ranges(&missing, snapshot.offer.total_chunks).is_err()
        || !authorize_bulk(state, peer, Uuid::parse_str(&snapshot.conversation_id).ok())
    {
        return;
    }
    let Some(entry) = claim_outgoing_active(state, transfer_id, peer, first_accept) else {
        return;
    };
    if missing.is_empty() {
        remove_peer(state, transfer_id, peer);
        settle_outgoing(state, transfer_id, false);
    } else {
        resend_missing(state.clone(), entry, missing);
    }
}

/// App-layer direction gate: a group transfer can hold
/// entries in both directions; the op must be
/// direction-valid for at least one of them (handlers
/// still bind the exact peer entry before acting). With
/// no entry, only Offer (new incoming) and Fetch
/// (binding-gated at serve time) may proceed.
fn control_direction_allowed(entries: &[WaitingTransfer], control: &TransferControl) -> bool {
    if entries.is_empty() {
        return matches!(
            control,
            TransferControl::Offer { .. } | TransferControl::Fetch { .. }
        );
    }
    entries.iter().any(|entry| {
        control.allowed_from_peer(match entry.direction {
            Direction::Incoming => TransferParty::Receiver,
            Direction::Outgoing => TransferParty::Sender,
        })
    })
}

/// Inbound transfer-control frame. Returns true when the
/// kind was ours (handled or honestly refused).
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn handle_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &CustomFrame,
) -> bool {
    if custom.kind != aether_messaging::transfer_control::TRANSFER_CONTROL_FRAME_KIND {
        return false;
    }
    let control = match TransferControl::from_custom_frame(custom) {
        Ok(control) => control,
        Err(e) => {
            warn!("bad transfer-control frame from {peer}: {e}");
            return true;
        }
    };
    // slice9: control-op direction, enforced with the
    // messaging predicate against the waiting entry's
    // direction (incoming entry = we are the receiver;
    // outgoing = we are the sender). An Accept/Pause/
    // Complete from the author, or an Offer/Advertise
    // from the recipient, is refused before any handler
    // runs. No entry: only Offer (new incoming) and Fetch
    // (binding-gated at serve time) may proceed; the rest
    // have nothing to act on.
    {
        let entries = entries_for(state, control.transfer_id());
        if !control_direction_allowed(&entries, &control) {
            warn!(
                "transfer-control op from {peer} refused: wrong direction for transfer {}",
                control.transfer_id()
            );
            return true;
        }
    }
    match control {
        TransferControl::Offer {
            offer,
            conversation_id,
            media_kind,
            ..
        } => {
            let conversation_id = conversation_id.unwrap_or_default();
            let Ok(conv) = Uuid::parse_str(&conversation_id) else {
                warn!("transfer offer from {peer} refused: no conversation");
                return true;
            };
            // slice9: purpose gate (accepted contact, own
            // device, or group member; blocked/unknown
            // refused) before any row/spool exists.
            if !authorize_bulk(state, peer, Some(conv)) {
                info!("transfer offer from {peer} refused by purpose gate");
                return true;
            }
            // slice9 P1: conflicting re-offer is an error,
            // identical re-offer is idempotent.
            if let Some(existing) = get_peer(state, offer.transfer_id, peer) {
                if existing.direction != Direction::Incoming
                    || existing.offer.blake3_hex != offer.blake3_hex
                    || existing.offer.size_bytes != offer.size_bytes
                    || existing.conversation_id != conversation_id
                {
                    warn!(
                        "conflicting re-offer {} from {peer} refused",
                        offer.transfer_id
                    );
                    send_custom_to(
                        state,
                        peer,
                        &conversation_id,
                        &TransferControl::End {
                            transfer_id: offer.transfer_id,
                            reason: TransferEndReason::Other("conflicting re-offer".to_string()),
                        },
                    );
                }
            } else {
                let mut entry = WaitingTransfer {
                    offer,
                    peer_id: peer.to_string(),
                    conversation_id,
                    media_kind: media_kind.unwrap_or_else(|| "file".to_string()),
                    direction: Direction::Incoming,
                    phase: Phase::Offered,
                    received: Vec::new(),
                    received_bytes: 0,
                    local_path: None,
                    updated_millis: now_millis(),
                    mode: "hold".to_string(), // slice9:
                    holders: Vec::new(),
                    dest_choice: default_dest(),
                    conflict_name: None,
                    paused_by_user: false,
                };
                entry.conflict_name = conflict_state(state, &entry);
                upsert(state, entry.clone());
                // slice9: already-have short-circuit —
                // verify the local copy off-thread, then
                // complete with zero transfer; otherwise
                // auto-accept by size setting / own device.
                let state = state.clone();
                let weak = weak.clone();
                std::thread::spawn(move || {
                    // slice9 P1: already-have is disclosed
                    // only with consent — own device or the
                    // auto-accept size setting (plus storage
                    // room). Otherwise it waits for manual
                    // Accept, which checks again there.
                    let consented = trust_for(&state, &entry.peer_id, Some(conv))
                        == aether_p2p::PeerTrust::OwnDevice
                        || (auto_accept(entry.offer.size_bytes, auto_accept_limit(&state))
                            && storage_room_for(&state, entry.offer.size_bytes));
                    if consented
                        && let Some(content) =
                            lookup_content(&state, &entry.offer.blake3_hex, entry.offer.size_bytes)
                        && verify_content(&content)
                    {
                        complete_already_have(&state, &entry, &content);
                    } else if consented {
                        accept_entry(&state, &entry, true);
                    }
                    refresh_from_event_loop(&state, &weak);
                });
            }
        }
        TransferControl::Accept {
            transfer_id,
            missing,
        } => handle_accept_resume(state, peer, transfer_id, missing, true),
        TransferControl::Resume {
            transfer_id,
            missing,
        } => handle_accept_resume(state, peer, transfer_id, missing, false),
        TransferControl::Pause { transfer_id } => {
            // slice9 R3: only the recipient may pause our
            // outgoing transfer; author cannot pause our
            // incoming download.
            if let Some(mut entry) = get_peer(state, transfer_id, peer)
                && entry.direction == Direction::Outgoing
                && entry.phase == Phase::Active
            {
                entry.phase = Phase::Paused;
                entry.paused_by_user = false;
                entry.updated_millis = now_millis();
                upsert(state, entry);
            }
        }
        TransferControl::End {
            transfer_id,
            reason,
        } => {
            if let Some(entry) = get_peer(state, transfer_id, peer)
                && entry.phase != Phase::Ended
            {
                info!("transfer {transfer_id} ended by peer: {reason:?}");
                if entry.direction == Direction::Incoming {
                    if let Ok(mut guard) = state.reassemblers.lock() {
                        guard.remove(&transfer_id);
                    }
                    // slice9: tombstone, late chunks gate.
                    let mut entry = entry;
                    entry.phase = Phase::Ended;
                    entry.updated_millis = now_millis();
                    upsert(state, entry);
                } else {
                    remove_peer(state, transfer_id, peer);
                    settle_outgoing(state, transfer_id, true);
                }
            }
        }
        TransferControl::Complete { transfer_id } => {
            // slice9 R3: only recipient completes our send.
            if get_peer(state, transfer_id, peer)
                .is_some_and(|entry| entry.direction == Direction::Outgoing)
            {
                remove_peer(state, transfer_id, peer);
                settle_outgoing(state, transfer_id, false);
            }
        }
        // slice9: already-have reply settles the send.
        TransferControl::AlreadyHave {
            transfer_id,
            blake3_hex,
        } => {
            if let Some(entry) = get_peer(state, transfer_id, peer)
                && entry.direction == Direction::Outgoing
                && blake3_hex.eq_ignore_ascii_case(&entry.offer.blake3_hex)
            {
                remove_peer(state, transfer_id, peer);
                settle_outgoing(state, transfer_id, false);
            }
        }
        // slice9: holder advertisement from a group member.
        TransferControl::HolderAdvertise {
            transfer_id,
            blake3_hex,
            conversation_id,
            held,
        } => {
            let conv = Uuid::parse_str(&conversation_id).ok();
            if conv.is_some_and(|conv| peer_is_group_member(state, conv, peer))
                && authorize_bulk(state, peer, conv)
                && let Some(mut entry) = entries_for(state, transfer_id)
                    .into_iter()
                    .find(|entry| entry.direction == Direction::Incoming)
                && entry.conversation_id == conversation_id
                && entry.phase != Phase::Ended
                && entry.offer.blake3_hex.eq_ignore_ascii_case(&blake3_hex)
                && validate_ranges(&held, entry.offer.total_chunks).is_ok()
            {
                entry.holders.retain(|holder| holder.peer_id != peer);
                entry.holders.push(HolderRecord {
                    peer_id: peer.to_string(),
                    held,
                });
                entry.updated_millis = now_millis();
                let active = entry.phase == Phase::Active;
                upsert(state, entry.clone());
                if active {
                    // Re-plan missing across holders now.
                    accept_entry(state, &entry, false);
                }
            }
        }
        // slice9: holder fetch request.
        TransferControl::Fetch {
            transfer_id,
            blake3_hex,
            conversation_id,
            missing,
        } => {
            serve_fetch(
                state,
                peer,
                transfer_id,
                &blake3_hex,
                &conversation_id,
                missing,
            );
        }
        // slice9: holder failed honestly; re-plan the
        // still-missing ranges to the author.
        TransferControl::FetchFailed {
            transfer_id,
            reason,
        } => {
            info!("transfer {transfer_id} holder fetch failed: {reason:?}; re-planning");
            if let Some(mut entry) = entries_for(state, transfer_id)
                .into_iter()
                .find(|entry| entry.direction == Direction::Incoming)
                && entry.phase == Phase::Active
                && entry.holders.iter().any(|holder| holder.peer_id == peer)
            {
                entry.holders.retain(|holder| holder.peer_id != peer);
                upsert(state, entry.clone());
                accept_entry(state, &entry, false);
            }
        }
    }
    refresh_from_event_loop(state, weak);
    true
}

fn refresh_from_event_loop(state: &Arc<AppState>, weak: &Weak<AppWindow>) {
    let weak = weak.clone();
    let state = state.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            refresh_offers(&app, &state);
        }
    });
}

#[expect(clippy::cast_precision_loss)] // display only, 1 decimal
fn human_size(bytes: u64, bn: bool) -> String {
    // slice9 P1: Bengali units + numerals.
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    const UNITS_BN: [&str; 5] = ["বাইট", "কেবি", "এমবি", "জিবি", "টিবি"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    let text = if unit == 0 {
        format!("{bytes} {}", if bn { UNITS_BN[0] } else { UNITS[0] })
    } else {
        format!(
            "{value:.1} {}",
            if bn { UNITS_BN[unit] } else { UNITS[unit] }
        )
    };
    if bn {
        text.chars()
            .map(|c| match c {
                '0'..='9' => char::from_u32('০' as u32 + (c as u32 - '0' as u32)).unwrap_or(c),
                '.' => '.',
                other => other,
            })
            .collect()
    } else {
        text
    }
}

/// Fill the chat-list transfer banner from the waiting
/// book (incoming offers + paused/active downloads).
pub fn refresh_offers(app: &AppWindow, state: &AppState) {
    restore_waiting(state);
    // slice9: auto-accept setting property for Settings.
    app.set_auto_accept_transfer_mb(i32::try_from(auto_accept_mb(state)).unwrap_or(0));
    let bn = is_bn(state);
    let items: Vec<TransferOfferItem> = load(state)
        .into_iter()
        .filter(|entry| entry.direction == Direction::Incoming && entry.phase != Phase::Ended)
        .map(|entry| {
            let name = display_name_for(state, &entry.peer_id);
            let phase = match entry.phase {
                Phase::Offered => "offered",
                Phase::Active => "active",
                Phase::Paused => "paused",
                Phase::Ended => "ended", // slice9:
            };
            // slice9: progress + rate/ETA + conflict state.
            let percent = entry.received.len() * 100 / (entry.offer.total_chunks.max(1) as usize);
            let rate = rate_label(
                entry.offer.transfer_id,
                entry.received_bytes,
                entry.offer.size_bytes,
                bn,
            );
            let conflict = conflict_state(state, &entry)
                .or_else(|| entry.conflict_name.clone())
                .map_or_else(String::new, |resolved| {
                    if bn {
                        format!(" · {resolved} নামে সংরক্ষিত হবে")
                    } else {
                        format!(" · will save as {resolved}")
                    }
                });
            let detail = format!(
                "{} · {name} · {percent}%{}{conflict}",
                human_size(entry.offer.size_bytes, bn),
                if rate.is_empty() {
                    String::new()
                } else {
                    format!(" · {rate}")
                }
            );
            // slice9: save-as destination label at accept.
            let dest_label = if entry.dest_choice == "documents" {
                if bn {
                    "ডকুমেন্টসে সংরক্ষণ"
                } else {
                    "Save to Documents"
                }
            } else if bn {
                "ডাউনলোডে সংরক্ষণ"
            } else {
                "Save to Downloads"
            };
            // slice9: in-banner progress bar fraction.
            #[expect(clippy::cast_precision_loss)] // display fraction only
            let progress = if entry.offer.total_chunks == 0 {
                0.0
            } else {
                entry.received.len() as f32 / entry.offer.total_chunks as f32
            };
            TransferOfferItem {
                transfer_id: SharedString::from(entry.offer.transfer_id.to_string()),
                file_name: SharedString::from(entry.offer.name.clone()),
                detail: SharedString::from(detail),
                phase: SharedString::from(phase),
                progress,
                dest_label: SharedString::from(dest_label),
            }
        })
        .collect();
    app.set_transfer_offers(ModelRc::new(VecModel::from(items)));
}

/// Banner/bubble action: accept / decline / pause /
/// resume / cancel / dest (save-as cycle) one waiting
/// transfer by id. slice9: outgoing entries (bubble
/// pause/cancel) act on every recipient entry.
pub fn act(state: &Arc<AppState>, weak: &Weak<AppWindow>, transfer_id: &str, action: &str) {
    // ANR slice E: banner/bubble taps land here on the Slint
    // UI thread, and the body is sync store IO end to end
    // (book load/decrypt per entry, load-modify-save per
    // upsert, spool delete, accept/resume work). Run it on a
    // worker; the repaint posts back via
    // `refresh_from_event_loop`. Tap order is preserved for
    // the common single-tap case by the book lock inside
    // `upsert`/`remove_peer`; a double-tap race resolves the
    // same way it did on-thread (last writer wins per entry,
    // Ended tombstones stay terminal).
    let state = state.clone();
    let weak = weak.clone();
    let transfer_id = transfer_id.to_string();
    let action = action.to_string();
    std::thread::spawn(move || {
        act_blocking(&state, &weak, &transfer_id, &action);
    });
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn act_blocking(state: &Arc<AppState>, weak: &Weak<AppWindow>, transfer_id: &str, action: &str) {
    let Ok(transfer_id) = Uuid::parse_str(transfer_id) else {
        return;
    };
    let entries = entries_for(state, transfer_id);
    if entries.is_empty() {
        return;
    }
    // slice9: outgoing bubble controls.
    if entries
        .iter()
        .all(|entry| entry.direction == Direction::Outgoing)
    {
        match action {
            "pause" => {
                for mut entry in entries {
                    entry.phase = Phase::Paused;
                    entry.paused_by_user = true; // slice9 R3:
                    entry.updated_millis = now_millis();
                    send_control(state, &entry, &TransferControl::Pause { transfer_id });
                    upsert(state, entry);
                }
            }
            "resume" => {
                for mut entry in entries {
                    let was_offered = entry.phase == Phase::Offered;
                    entry.paused_by_user = false; // slice9 R3:
                    entry.phase = Phase::Active;
                    entry.updated_millis = now_millis();
                    upsert(state, entry.clone());
                    if was_offered {
                        // Still parked: re-offer, chunks
                        // wait for Accept as before.
                        let mut parked = entry.clone();
                        parked.phase = Phase::Offered;
                        upsert(state, parked);
                        send_control(
                            state,
                            &entry,
                            &TransferControl::Offer {
                                protocol:
                                    aether_messaging::transfer_control::TRANSFER_CONTROL_PROTOCOL,
                                offer: entry.offer.clone(),
                                conversation_id: Some(entry.conversation_id.clone()),
                                media_kind: Some(entry.media_kind.clone()),
                            },
                        );
                    } else {
                        // Resume resends all ranges; the
                        // receiver dedupes by bitmap.
                        let all = vec![ChunkRange {
                            start: 0,
                            end: entry.offer.total_chunks.saturating_sub(1),
                        }];
                        resend_missing(state.clone(), entry, all);
                    }
                }
            }
            "cancel" | "decline" => {
                for entry in entries {
                    send_control(
                        state,
                        &entry,
                        &TransferControl::End {
                            transfer_id,
                            reason: TransferEndReason::Cancelled,
                        },
                    );
                    remove_peer(state, transfer_id, &entry.peer_id);
                }
                set_status(state, transfer_id, "failed");
            }
            _ => return,
        }
        refresh_from_event_loop(state, weak);
        return;
    }
    let Some(snapshot) = entries
        .into_iter()
        .find(|entry| entry.direction == Direction::Incoming)
    else {
        return;
    };
    // slice9 falsify (decline race): act on a fresh entry,
    // not the snapshot taken before the outgoing check —
    // a phase change in between must not be overwritten
    // by stale received/holder state.
    let Some(mut entry) = get_peer(state, transfer_id, &snapshot.peer_id)
        .filter(|entry| entry.direction == Direction::Incoming)
    else {
        return;
    };
    match action {
        "accept" => {
            // slice9 P1: manual accept is the consent for
            // already-have disclosure; verify off-thread.
            let state = state.clone();
            let weak = weak.clone();
            std::thread::spawn(move || {
                if let Some(content) =
                    lookup_content(&state, &entry.offer.blake3_hex, entry.offer.size_bytes)
                    && verify_content(&content)
                {
                    complete_already_have(&state, &entry, &content);
                } else {
                    accept_entry(&state, &entry, true);
                }
                refresh_from_event_loop(&state, &weak);
            });
            return;
        }
        "resume" => accept_entry(state, &entry, false),
        // slice9: save-as/export choice at accept.
        "dest" => {
            entry.dest_choice = if entry.dest_choice == "documents" {
                "downloads".to_string()
            } else {
                "documents".to_string()
            };
            entry.conflict_name = conflict_state(state, &entry);
            entry.updated_millis = now_millis();
            upsert(state, entry);
        }
        "pause" => {
            entry.phase = Phase::Paused;
            entry.updated_millis = now_millis();
            send_control(state, &entry, &TransferControl::Pause { transfer_id });
            upsert(state, entry);
        }
        "decline" | "cancel" => {
            send_control(
                state,
                &entry,
                &TransferControl::End {
                    transfer_id,
                    reason: if action == "decline" {
                        TransferEndReason::Declined
                    } else {
                        TransferEndReason::Cancelled
                    },
                },
            );
            if let Ok(mut guard) = state.reassemblers.lock() {
                guard.remove(&transfer_id);
            }
            let spool = state
                .data_dir
                .join("incoming")
                .join(format!("{transfer_id}.partial"));
            let _ = std::fs::remove_file(spool);
            // slice9: tombstone so late chunks never spool;
            // no spool was created before Accept on the
            // hold path, and any partial is deleted above.
            entry.phase = Phase::Ended;
            entry.received.clear();
            entry.received_bytes = 0;
            entry.updated_millis = now_millis();
            upsert(state, entry);
        }
        _ => return,
    }
    refresh_from_event_loop(state, weak);
}

/// Wire banner callbacks.
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    macro_rules! hook {
        ($method:ident, $action:literal) => {{
            let weak = app.as_weak();
            let state = state.clone();
            app.$method(move |transfer_id| act(&state, &weak, &transfer_id, $action));
        }};
    }
    hook!(on_accept_transfer_offer, "accept");
    hook!(on_decline_transfer_offer, "decline");
    hook!(on_pause_transfer_offer, "pause");
    hook!(on_resume_transfer_offer, "resume");
    hook!(on_cancel_transfer_offer, "cancel");
    // slice9: save-as destination cycle + auto-accept size.
    hook!(on_dest_transfer_offer, "dest");
    let weak = app.as_weak();
    let callback_state = state.clone();
    app.on_auto_accept_transfer_changed(move |mb| {
        // ANR slice E: persisting the setting is a sync
        // encrypted-store write; keep it off the UI thread.
        let state = callback_state.clone();
        let weak = weak.clone();
        std::thread::spawn(move || {
            set_auto_accept_mb(&state, i64::from(mb));
            refresh_from_event_loop(&state, &weak);
        });
    });
    app.set_auto_accept_transfer_mb(i32::try_from(auto_accept_mb(state)).unwrap_or(0));
}

// slice9: ---- purpose gate, content index, rate, wake ----
//
// Purpose-header integration (slice2 landed): every
// stream's first 5 bytes are the transport purpose
// header ("AEP2" + purpose byte; BulkTransfer = 3, the
// "bulk-transfer" tag). The receiver protocol gate runs
// on that tag BEFORE any payload byte is buffered:
// trust re-check, channel_allowed(trust, BulkTransfer),
// per-purpose stream caps with signalling reserve;
// refusal resets the stream (codes 7/8/9) with no
// payload read. App-side, IncomingFrame.purpose is
// cross-checked against payload kind (sealed chunk /
// header must be BulkTransfer) and authorize_bulk below
// re-runs negotiate_channel + channel_allowed before
// any offer/fetch/serve/spool work. Transport gate and
// app gate are the same decision at two depths.

/// Trust level for the purpose gate.
fn trust_for(
    state: &AppState,
    peer_id: &str,
    conversation_id: Option<Uuid>,
) -> aether_p2p::PeerTrust {
    if is_blocked(state, peer_id) {
        aether_p2p::PeerTrust::Banned
    } else if linked_devices_app::own_other_device_ids(state)
        .iter()
        .any(|id| id == peer_id)
    {
        aether_p2p::PeerTrust::OwnDevice
    } else if peer_is_accepted_contact(state, peer_id)
        || conversation_id.is_some_and(|conv| peer_is_group_member(state, conv, peer_id))
    {
        aether_p2p::PeerTrust::Accepted
    } else {
        aether_p2p::PeerTrust::Unknown
    }
}

/// slice9 P1: free-space check before auto-accept
/// (statvfs on unix/Android; unknown = allow, finalize
/// still fails honestly on a full disk).
#[must_use]
#[cfg_attr(unix, allow(unsafe_code))] // statvfs(2) on a NUL-terminated path copy
pub fn storage_room_for(state: &AppState, size_bytes: u64) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let Ok(path) = std::ffi::CString::new(state.data_dir.as_os_str().as_bytes()) else {
            return true;
        };
        // SAFETY: `path` is a live NUL-terminated CString for
        // the call; `stat` is a zeroed, valid out-param that
        // statvfs fully overwrites on success, and its fields
        // are only read when it returns 0.
        unsafe {
            let mut stat: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(path.as_ptr(), &mut stat) == 0 {
                let free = u128::from(stat.f_bavail).saturating_mul(u128::from(stat.f_frsize));
                return free >= u128::from(size_bytes.saturating_add(16 * 1024 * 1024));
            }
        }
        true
    }
    #[cfg(not(unix))]
    {
        let _ = (state, size_bytes);
        true
    }
}

/// slice9: production caller for `channel_allowed` +
/// `negotiate_channel`: bulk transfer may proceed only
/// for an authorised trust level at a common channel
/// version. Fail closed.
#[must_use]
pub fn authorize_bulk(state: &AppState, peer_id: &str, conversation_id: Option<Uuid>) -> bool {
    let request = ChannelRequest {
        name: "aether/file-transfer".to_string(),
        purpose: NegotiatedPurpose::BulkTransfer, // slice2: canonical purpose
        min_version: 1,
        max_version: 1,
    };
    negotiate_channel(&request, 1, 1) == ChannelDecision::Accepted(1)
        && aether_p2p::channel_allowed(
            trust_for(state, peer_id, conversation_id),
            aether_p2p::ChannelPurpose::BulkTransfer,
        )
}

/// slice9: auto-accept size setting in `MiB`: 0 = off
/// (default), -1 = unlimited, else the `MiB` limit.
#[must_use]
pub fn auto_accept_mb(state: &AppState) -> i64 {
    state
        .store
        .get_app_state::<i64>(AUTO_ACCEPT_KEY)
        .ok()
        .flatten()
        .unwrap_or(0)
}

/// slice9: persist the auto-accept setting.
pub fn set_auto_accept_mb(state: &AppState, mb: i64) {
    let mb = if mb < 0 { -1 } else { mb.min(1024 * 1024) };
    if let Err(e) = state.store.put_app_state(AUTO_ACCEPT_KEY, &mb) {
        warn!("could not persist auto-accept setting: {e}");
    }
}

fn auto_accept_limit(state: &AppState) -> Option<u64> {
    match auto_accept_mb(state) {
        0 => None,
        -1 => Some(u64::MAX),
        mb => u64::try_from(mb).ok().map(|mb| mb * 1024 * 1024),
    }
}

fn load_content_index(state: &AppState) -> ContentIndex {
    state
        .store
        .get_app_state::<ContentIndex>(CONTENT_INDEX_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// slice9: register a verified local copy in the BLAKE3
/// content index (re-share/forward dedupe + holder
/// serving). Chunk hashes are filled in on first serve.
pub fn register_content(state: &AppState, blake3_hex: &str, size_bytes: u64, local_path: &str) {
    let _guard = book_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut index = load_content_index(state);
    let chunk_hashes = index
        .lookup(blake3_hex, size_bytes)
        .map_or_default(|entry| entry.chunk_blake3_hex.clone());
    index.register(ContentEntry {
        blake3_hex: blake3_hex.to_ascii_lowercase(),
        size_bytes,
        local_ref: local_path.to_string(),
        chunk_blake3_hex: chunk_hashes,
    });
    if let Err(e) = state.store.put_app_state(CONTENT_INDEX_KEY, &index) {
        warn!("could not persist content index: {e}");
    }
}

/// slice9: look up identical content by BLAKE3 + size,
/// in the content index first, then the media store's
/// hash index (covers copies received before this index
/// existed). The caller must still verify the bytes.
#[must_use]
pub fn lookup_content(state: &AppState, blake3_hex: &str, size_bytes: u64) -> Option<ContentEntry> {
    if let Some(entry) = load_content_index(state).lookup(blake3_hex, size_bytes) {
        return Some(entry.clone());
    }
    let media = state.store.get_media_by_hash(blake3_hex).ok().flatten()?;
    if media.size_bytes != size_bytes {
        return None;
    }
    media.local_path.map(|path| ContentEntry {
        blake3_hex: blake3_hex.to_ascii_lowercase(),
        size_bytes,
        local_ref: path,
        chunk_blake3_hex: Vec::new(),
    })
}

/// slice9: re-verify a local copy whole-file (streaming
/// BLAKE3 + size). An index hit is never proof by itself.
#[must_use]
pub fn verify_content(entry: &ContentEntry) -> bool {
    let Ok(meta) = std::fs::metadata(&entry.local_ref) else {
        return false;
    };
    if meta.len() != entry.size_bytes {
        return false;
    }
    std::fs::File::open(&entry.local_ref)
        .and_then(|mut file| aether_crypto::blake3_hex_reader(&mut file))
        .is_ok_and(|hash| hash.eq_ignore_ascii_case(&entry.blake3_hex))
}

/// slice9: rate/ETA tracking per transfer (production
/// `RateEstimator` caller): fed by incoming chunk notes
/// and outgoing resend progress, read by the bubble and
/// banner labels.
fn rate_book() -> &'static std::sync::Mutex<std::collections::HashMap<Uuid, (RateEstimator, u64)>> {
    static BOOK: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<Uuid, (RateEstimator, u64)>>,
    > = std::sync::OnceLock::new();
    BOOK.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn note_rate(transfer_id: Uuid, bytes_done: u64) {
    if let Ok(mut guard) = rate_book().lock() {
        let now = now_millis();
        // slice9 P1: prune stale estimators.
        if guard.len() > 64 {
            guard.retain(|_, (_, last)| now.saturating_sub(*last) < 3_600_000);
        }
        let entry = guard
            .entry(transfer_id)
            .or_insert_with(|| (RateEstimator::new(), now));
        entry.0.sample(bytes_done, now);
        entry.1 = now;
    }
}

fn rate_label(transfer_id: Uuid, bytes_done: u64, total: u64, bn: bool) -> String {
    let (rate, eta) = rate_book().lock().map_or((None, None), |guard| {
        guard.get(&transfer_id).map_or((None, None), |(est, _)| {
            (
                est.rate_bps(),
                est.eta_seconds(total.saturating_sub(bytes_done)),
            )
        })
    });
    match (rate, eta) {
        (Some(rate), Some(eta)) if total > bytes_done => {
            #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            // estimator rates are finite and non-negative; display only
            let rate = human_size(rate as u64, bn);
            #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            // estimator ETA is finite and non-negative; display only
            let secs = eta.ceil() as u64;
            if bn {
                format!("{rate}/s · আর ~{secs}s")
            } else {
                format!("{rate}/s · ~{secs}s left")
            }
        }
        _ => String::new(),
    }
}

/// slice9: typed wake for the author device only: when
/// an accept/resume/fetch cannot reach the author live,
/// wake exactly that peer — never the whole group, never
/// holders. slice10 added `WakeKind::Transfer` to
/// aether-push (opaque wake-only ping, separately
/// throttled, collapses to the message kind in opaque
/// wake-kind mode), so this no longer borrows the
/// Message kind.
fn wake_author(state: &Arc<AppState>, author_peer_id: &str) {
    if state.peer_addr(author_peer_id).is_some() {
        return;
    }
    let state = state.clone();
    let peer_id = author_peer_id.to_string();
    let handle = state.runtime.handle().clone();
    handle.spawn(async move {
        let _ = state
            .push
            .wake_peer_for_transfer(&peer_id, &state.local_peer_id)
            .await;
    });
}

/// slice9: destination directory for a save-as choice.
fn dest_dir(state: &AppState, choice: &str) -> std::path::PathBuf {
    if choice == "documents" {
        state.data_dir.join("documents")
    } else {
        state.data_dir.join("downloads")
    }
}

/// slice9: final destination path for a completed
/// transfer: the accept-time save-as choice, with
/// conflict rename `name (1).ext` — never overwriting.
/// Used by finalization in `lib.rs`.
#[must_use]
pub fn destination_for(state: &AppState, transfer_id: Uuid, safe_name: &str) -> std::path::PathBuf {
    let choice = get(state, transfer_id).map_or_else(default_dest, |entry| entry.dest_choice);
    let dir = dest_dir(state, &choice);
    let _ = std::fs::create_dir_all(&dir);
    let name = conflict_free_name(safe_name, &|candidate| dir.join(candidate).exists());
    dir.join(name)
}

/// slice9: conflict state for an incoming offer: the
/// resolved name when the plain destination is taken.
fn conflict_state(state: &AppState, entry: &WaitingTransfer) -> Option<String> {
    let dir = dest_dir(state, &entry.dest_choice);
    let resolved = conflict_free_name(&entry.offer.name, &|candidate| dir.join(candidate).exists());
    (resolved != entry.offer.name).then_some(resolved)
}

/// slice9: is this outgoing file parked hold-until-accept
/// for `peer_id` (queued flush / DHT deposit must not
/// move its chunks yet)?
#[must_use]
pub fn is_held(state: &AppState, transfer_id: Uuid, peer_id: &str) -> bool {
    get_peer(state, transfer_id, peer_id).is_some_and(|entry| {
        entry.direction == Direction::Outgoing
            && entry.mode == "hold"
            && matches!(entry.phase, Phase::Offered | Phase::Paused)
    })
}

/// slice9: any held/paused outgoing entry for a transfer
/// (flush gate when the peer is not yet resolved).
#[must_use]
pub fn any_held(state: &AppState, transfer_id: Uuid) -> bool {
    entries_for(state, transfer_id).iter().any(|entry| {
        entry.direction == Direction::Outgoing
            && entry.mode == "hold"
            && matches!(entry.phase, Phase::Offered | Phase::Paused)
    })
}

/// slice9 R3: any outgoing waiting entry for a transfer.
#[must_use]
pub fn has_outgoing_entry(state: &AppState, transfer_id: Uuid) -> bool {
    entries_for(state, transfer_id)
        .iter()
        .any(|entry| entry.direction == Direction::Outgoing)
}

/// slice9: outgoing transfer user-paused (bubble pause):
/// flush/resend must not move chunks.
#[must_use]
pub fn outgoing_paused(state: &AppState, transfer_id: Uuid) -> bool {
    entries_for(state, transfer_id)
        .iter()
        .any(|entry| entry.direction == Direction::Outgoing && entry.phase == Phase::Paused)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(received: Vec<u32>) -> WaitingTransfer {
        WaitingTransfer {
            offer: TransferOffer::new(Uuid::now_v7(), "a.bin", 200_000, &"ab".repeat(32), None)
                .unwrap(),
            peer_id: "peer".into(),
            conversation_id: Uuid::now_v7().to_string(),
            media_kind: "file".into(),
            direction: Direction::Incoming,
            phase: Phase::Paused,
            received,
            received_bytes: 0,
            local_path: None,
            updated_millis: 0,
            mode: "hold".to_string(), // slice9:
            holders: Vec::new(),
            dest_choice: default_dest(),
            conflict_name: None,
            paused_by_user: false,
        }
    }

    #[test]
    fn missing_ranges_come_from_persisted_bitmap() {
        assert_eq!(
            missing_for(&entry(vec![0, 2])),
            vec![
                ChunkRange { start: 1, end: 1 },
                ChunkRange { start: 3, end: 3 }
            ]
        );
        assert_eq!(missing_for(&entry(vec![0, 1, 2, 3])), Vec::new());
    }

    #[test]
    fn waiting_entry_round_trips_json() {
        let entry = entry(vec![1]);
        let json = serde_json::to_string(&vec![entry.clone()]).unwrap();
        let back: Vec<WaitingTransfer> = serde_json::from_str(&json).unwrap();
        assert_eq!(back[0].offer, entry.offer);
        assert_eq!(back[0].received, vec![1]);
        assert_eq!(back[0].phase, Phase::Paused);
        // slice9: mode/dest survive persistence.
        assert_eq!(back[0].mode, "hold");
        assert_eq!(back[0].dest_choice, "downloads");
    }
    #[test]
    fn slice9_r3_unknown_transfer_only_legacy_admitted() {
        use aether_messaging::capabilities::CapabilityGate;
        assert!(unknown_transfer_admitted(CapabilityGate::Unsupported));
        assert!(!unknown_transfer_admitted(CapabilityGate::Supported));
        assert!(!unknown_transfer_admitted(CapabilityGate::Unknown));
    }

    #[test]
    fn slice9_r3_fetch_binding_and_serve_budget() {
        assert!(fetch_binding_ok(
            Some("conv"),
            Some("AB"),
            None,
            None,
            "conv",
            "ab"
        ));
        assert!(!fetch_binding_ok(
            Some("other"),
            Some("ab"),
            None,
            None,
            "conv",
            "ab"
        ));
        assert!(!fetch_binding_ok(None, None, None, None, "conv", "ab"));
        assert!(fetch_binding_ok(
            None,
            None,
            Some("conv"),
            Some("ab"),
            "conv",
            "AB"
        ));
        assert!(serve_budget_ok(0, 1024));
        assert!(!serve_budget_ok(512 * 1024 * 1024, 1));
    }

    #[test]
    fn slice9_r3_control_direction_gate_by_entry() {
        let incoming = entry(vec![]);
        let id = incoming.offer.transfer_id;
        let mut outgoing = incoming.clone();
        outgoing.direction = Direction::Outgoing;
        let accept = TransferControl::Accept {
            transfer_id: id,
            missing: vec![ChunkRange { start: 0, end: 1 }],
        };
        let offer = TransferControl::Offer {
            protocol: aether_messaging::transfer_control::TRANSFER_CONTROL_PROTOCOL,
            offer: incoming.offer.clone(),
            conversation_id: None,
            media_kind: None,
        };
        // Accept only against our outgoing entry; Offer
        // only against our incoming entry (or none).
        assert!(control_direction_allowed(
            std::slice::from_ref(&outgoing),
            &accept
        ));
        assert!(!control_direction_allowed(
            std::slice::from_ref(&incoming),
            &accept
        ));
        assert!(control_direction_allowed(
            std::slice::from_ref(&incoming),
            &offer
        ));
        assert!(!control_direction_allowed(
            std::slice::from_ref(&outgoing),
            &offer
        ));
        assert!(control_direction_allowed(&[], &offer));
        assert!(!control_direction_allowed(&[], &accept));
        // Both directions present (group): either valid
        // direction admits, peer binding still applies in
        // the handler.
        assert!(control_direction_allowed(&[incoming, outgoing], &accept));
    }

    #[test]
    fn slice9_residual_manifest_file_kind_skips_download_pre_accept() {
        use aether_messaging::capabilities::CapabilityGate;
        // Manifest declares file, no entry: capable and
        // unknown-capability senders are not downloaded
        // before offer/accept; legacy and own-device are.
        assert!(!dht_download_decision(
            None,
            Some("file"),
            CapabilityGate::Supported,
            false
        ));
        assert!(!dht_download_decision(
            None,
            Some("file"),
            CapabilityGate::Unknown,
            false
        ));
        assert!(dht_download_decision(
            None,
            Some("file"),
            CapabilityGate::Unsupported,
            false
        ));
        assert!(dht_download_decision(
            None,
            Some("file"),
            CapabilityGate::Supported,
            true
        ));
        // Legacy manifest (no kind) and non-file kinds
        // still download once; ingest parks held files.
        assert!(dht_download_decision(
            None,
            None,
            CapabilityGate::Supported,
            false
        ));
        assert!(dht_download_decision(
            None,
            Some("image"),
            CapabilityGate::Supported,
            false
        ));
        // Known entry: only Active downloads, any kind.
        assert!(dht_download_decision(
            Some(Phase::Active),
            Some("file"),
            CapabilityGate::Supported,
            false
        ));
        assert!(!dht_download_decision(
            Some(Phase::Offered),
            Some("file"),
            CapabilityGate::Supported,
            false
        ));
        assert!(!dht_download_decision(
            Some(Phase::Paused),
            None,
            CapabilityGate::Unsupported,
            true
        ));
        assert!(!dht_download_decision(
            Some(Phase::Ended),
            Some("image"),
            CapabilityGate::Unsupported,
            true
        ));
    }

    #[test]
    fn anr_e_send_node_request_never_blocks_on_full_queue() {
        // Capacity 1, already full: the send must return at
        // once (queued on the overflow thread), not block
        // until a receiver drains — and the overflowed frame
        // must still arrive, in order, once it does.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<NodeRequest>(1);
        assert!(send_node_request(
            &tx,
            NodeRequest::SetPortMapping { enabled: true }
        ));
        let started = std::time::Instant::now();
        assert!(send_node_request(
            &tx,
            NodeRequest::SetPortMapping { enabled: false }
        ));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "full-queue send blocked the caller"
        );
        match rx.blocking_recv() {
            Some(NodeRequest::SetPortMapping { enabled: true }) => {}
            _ => panic!("first frame lost or reordered"),
        }
        match rx.blocking_recv() {
            Some(NodeRequest::SetPortMapping { enabled: false }) => {}
            _ => panic!("overflow frame lost or reordered"),
        }
        // Closed channel reports false, never blocks/panics.
        drop(rx);
        assert!(!send_node_request(
            &tx,
            NodeRequest::SetPortMapping { enabled: true }
        ));
    }

    #[test]
    fn slice9_r3_human_size_bengali() {
        assert_eq!(human_size(2048, true), "২.০ কেবি");
        assert_eq!(human_size(2048, false), "2.0 KB");
    }
}
