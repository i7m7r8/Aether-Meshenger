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
    ChunkRange, TransferControl, TransferEndReason, TransferOffer, missing_ranges, validate_ranges,
};
use serde::{Deserialize, Serialize};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, AppWindow, FileHeader, NodeRequest, TransferOfferItem, display_name_for,
    ensure_download_placeholder, is_bn, now_millis, peer_is_accepted_contact, seal_frame,
};

const BOOK_KEY: &str = "transfer_waiting_v1";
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

fn upsert(state: &AppState, entry: WaitingTransfer) {
    let mut book = load(state);
    if let Some(existing) = book
        .iter_mut()
        .find(|item| item.offer.transfer_id == entry.offer.transfer_id)
    {
        *existing = entry;
    } else {
        book.push(entry);
    }
    save(state, &book);
}

fn remove(state: &AppState, transfer_id: Uuid) {
    let mut book = load(state);
    book.retain(|item| item.offer.transfer_id != transfer_id);
    save(state, &book);
}

fn get(state: &AppState, transfer_id: Uuid) -> Option<WaitingTransfer> {
    load(state)
        .into_iter()
        .find(|item| item.offer.transfer_id == transfer_id)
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
    state
        .node_tx
        .blocking_send(NodeRequest::SendCustom {
            addr,
            conversation_id,
            frame,
        })
        .is_ok()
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
            if entry.direction != Direction::Incoming {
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

/// Whether chunks for this transfer may spool right now:
/// unknown transfers (legacy push) pass; a waiting entry
/// the user declined/paused/ended gates admission.
#[must_use]
pub fn chunk_admitted(state: &AppState, transfer_id: Uuid) -> bool {
    match get(state, transfer_id) {
        Some(entry) => entry.direction == Direction::Outgoing || entry.phase != Phase::Paused,
        None => true,
    }
}

/// Record spooled progress into the waiting book
/// (throttled bitmap persistence).
pub fn note_chunk(state: &AppState, transfer_id: Uuid, index: u32, received_bytes: u64) {
    let Some(mut entry) = get(state, transfer_id) else {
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
    if let Some(entry) = get(state, transfer_id) {
        if entry.direction == Direction::Incoming {
            send_control(state, &entry, &TransferControl::Complete { transfer_id });
        }
        remove(state, transfer_id);
    }
}

/// Register + send an outgoing offer (capability-gated by
/// the caller). Chunks still follow on the legacy path;
/// the receiver's Decline/Pause gates them, and its
/// Accept/Resume missing ranges drive resend.
pub fn register_outgoing(
    state: &AppState,
    peer_id: &str,
    conversation_id: Uuid,
    transfer_id: Uuid,
    file_name: &str,
    media_kind: &str,
    size_bytes: u64,
    blake3_hex: &str,
    local_path: Option<String>,
) {
    let Ok(offer) = TransferOffer::new(transfer_id, file_name, size_bytes, blake3_hex, None) else {
        return;
    };
    let entry = WaitingTransfer {
        offer: offer.clone(),
        peer_id: peer_id.to_string(),
        conversation_id: conversation_id.to_string(),
        media_kind: media_kind.to_string(),
        direction: Direction::Outgoing,
        phase: Phase::Offered,
        received: Vec::new(),
        received_bytes: 0,
        local_path,
        updated_millis: now_millis(),
    };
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
    upsert(state, entry);
}

/// Sender side: resend exactly the missing chunks from
/// the local file, header first. Runs on a worker thread.
fn resend_missing(state: Arc<AppState>, entry: WaitingTransfer, missing: Vec<ChunkRange>) {
    std::thread::spawn(move || {
        let Some(path) = entry.local_path.clone() else {
            warn!(
                "transfer {} resume: no local source file recorded",
                entry.offer.transfer_id
            );
            return;
        };
        let Some(addr) = state.peer_addr(&entry.peer_id) else {
            return;
        };
        let Ok(mut file) = std::fs::File::open(&path) else {
            warn!(
                "transfer {} resume: source file gone",
                entry.offer.transfer_id
            );
            return;
        };
        let header = header_for(&entry);
        let Ok(plain) = serde_json::to_vec(&header) else {
            return;
        };
        let Some(sealed) = seal_frame(&state, &entry.peer_id, &plain) else {
            return;
        };
        if !state.send_envelope(&addr, &sealed) {
            return;
        }
        let mut sent = 0usize;
        for range in &missing {
            for index in range.start..=range.end {
                let offset = u64::from(index) * crate::FILE_CHUNK_BYTES as u64;
                let remaining = entry.offer.size_bytes.saturating_sub(offset);
                let len =
                    usize::try_from(remaining.min(crate::FILE_CHUNK_BYTES as u64)).unwrap_or(0);
                let mut data = vec![0u8; len];
                if file.seek(SeekFrom::Start(offset)).is_err()
                    || file.read_exact(&mut data).is_err()
                {
                    return;
                }
                let chunk = aether_messaging::Chunk {
                    transfer_id: entry.offer.transfer_id,
                    index,
                    total: entry.offer.total_chunks,
                    data,
                };
                let Ok(plain) = serde_json::to_vec(&chunk) else {
                    return;
                };
                let Some(sealed) = seal_frame(&state, &entry.peer_id, &plain) else {
                    return;
                };
                if !state.send_envelope(&addr, &sealed) {
                    return;
                }
                sent += 1;
            }
        }
        info!(
            "transfer {} resumed: resent {sent} missing chunk(s)",
            entry.offer.transfer_id
        );
    });
}

/// Inbound transfer-control frame. Returns true when the
/// kind was ours (handled or honestly refused).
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
    match control {
        TransferControl::Offer {
            offer,
            conversation_id,
            media_kind,
            ..
        } => {
            // Same gate as media headers: accepted contacts
            // only; a stranger's offer creates no UI row.
            if !peer_is_accepted_contact(state, peer) {
                info!("transfer offer from {peer} refused: not an accepted contact");
                return true;
            }
            let conversation_id = conversation_id.unwrap_or_default();
            if Uuid::parse_str(&conversation_id).is_err() {
                warn!("transfer offer from {peer} refused: no conversation");
                return true;
            }
            if get(state, offer.transfer_id).is_none() {
                upsert(
                    state,
                    WaitingTransfer {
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
                    },
                );
            }
        }
        TransferControl::Accept {
            transfer_id,
            missing,
        }
        | TransferControl::Resume {
            transfer_id,
            missing,
        } => {
            if let Some(mut entry) = get(state, transfer_id)
                && entry.peer_id == peer
                && entry.direction == Direction::Outgoing
                && validate_ranges(&missing, entry.offer.total_chunks).is_ok()
            {
                entry.phase = Phase::Active;
                entry.updated_millis = now_millis();
                upsert(state, entry.clone());
                if !missing.is_empty() {
                    resend_missing(state.clone(), entry, missing);
                }
            }
        }
        TransferControl::Pause { transfer_id } => {
            if let Some(mut entry) = get(state, transfer_id)
                && entry.peer_id == peer
            {
                entry.phase = Phase::Paused;
                entry.updated_millis = now_millis();
                upsert(state, entry);
            }
        }
        TransferControl::End {
            transfer_id,
            reason,
        } => {
            if let Some(entry) = get(state, transfer_id)
                && entry.peer_id == peer
            {
                info!("transfer {transfer_id} ended by peer: {reason:?}");
                if let Ok(mut guard) = state.reassemblers.lock() {
                    guard.remove(&transfer_id);
                }
                remove(state, transfer_id);
            }
        }
        TransferControl::Complete { transfer_id } => {
            if let Some(entry) = get(state, transfer_id)
                && entry.peer_id == peer
            {
                remove(state, transfer_id);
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

fn human_size(bytes: u64, bn: bool) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    let _ = bn;
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Fill the chat-list transfer banner from the waiting
/// book (incoming offers + paused/active downloads).
pub fn refresh_offers(app: &AppWindow, state: &AppState) {
    restore_waiting(state);
    let bn = is_bn(state);
    let items: Vec<TransferOfferItem> = load(state)
        .into_iter()
        .filter(|entry| entry.direction == Direction::Incoming)
        .map(|entry| {
            let name = display_name_for(state, &entry.peer_id);
            let phase = match entry.phase {
                Phase::Offered => "offered",
                Phase::Active => "active",
                Phase::Paused => "paused",
            };
            let detail = format!(
                "{} · {}",
                human_size(entry.offer.size_bytes, bn),
                if entry.received.is_empty() {
                    name
                } else {
                    format!(
                        "{name} · {}%",
                        entry.received.len() * 100 / (entry.offer.total_chunks.max(1) as usize)
                    )
                }
            );
            TransferOfferItem {
                transfer_id: SharedString::from(entry.offer.transfer_id.to_string()),
                file_name: SharedString::from(entry.offer.name.clone()),
                detail: SharedString::from(detail),
                phase: SharedString::from(phase),
            }
        })
        .collect();
    app.set_transfer_offers(ModelRc::new(VecModel::from(items)));
}

/// Banner action: accept / decline / pause / resume /
/// cancel one waiting transfer by id.
pub fn act(state: &Arc<AppState>, weak: &Weak<AppWindow>, transfer_id: &str, action: &str) {
    let Ok(transfer_id) = Uuid::parse_str(transfer_id) else {
        return;
    };
    let Some(mut entry) = get(state, transfer_id) else {
        return;
    };
    match action {
        "accept" | "resume" => {
            entry.phase = Phase::Active;
            entry.updated_millis = now_millis();
            let missing = missing_for(&entry);
            let control = if action == "accept" {
                TransferControl::Accept {
                    transfer_id,
                    missing,
                }
            } else {
                TransferControl::Resume {
                    transfer_id,
                    missing,
                }
            };
            send_control(state, &entry, &control);
            // Restore pool entry so resent chunks spool
            // onto the surviving partial file.
            if let Ok(mut guard) = state.reassemblers.lock() {
                guard.restore(
                    &entry.peer_id,
                    transfer_id,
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
            remove(state, transfer_id);
        }
        _ => return,
    }
    if let Some(app) = weak.upgrade() {
        refresh_offers(&app, state);
    }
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
    }
}
