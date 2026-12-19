//! Linked devices app wiring: Signal-style device list in
//! Settings, persisted in the encrypted store.
//!
//! Core rules live in `aether_messaging::linked_devices`
//! (signed list, link code + explicit approval, revocation by
//! newer signed list, self-sync frames). This module owns the
//! book's persistence and the Settings surface: list own
//! devices with primary/last-active honesty, start a link
//! (shows a 5-minute code), unlink a secondary.
//!
//! Frame dispatch (`LinkRequest` / `DeviceList` / `SyncSent`
//! / `SyncEdit` / `SyncDelete` / `SyncDeleteForMe` /
//! `SyncRead` / `SyncContact`), per-device
//! fan-out to a peer's known
//! devices and to own devices, and the secondary-side code
//! entry (`join_as_secondary`) live here too. Reactions ride
//! the same per-device copies (the app's `toggle_reaction`
//! expands recipients through [`peer_device_ids`] plus
//! [`own_other_device_ids`]), and [`refresh_reaction_aliases`]
//! keeps the session's device -> identity map current so a
//! reaction from any device of an identity is one row. Every frame
//! arrives inside the ratchet-encrypted envelope, so the
//! sender endpoint id is authenticated; a frame naming a
//! different device than its sender is dropped.
//!
//! Honest limits: fan-out reaches only devices whose signed
//! list we hold and whose address/session we know — a peer
//! device linked while we were offline gets nothing until we
//! next receive the list. Linking still needs the primary
//! reachable and approving in person; nothing claims a
//! device is linked before approval.

use std::collections::HashMap;
use std::sync::Arc;

use aether_crypto::hash::blake3_hex;
use aether_crypto::sig::HybridVerifyingKey;
use aether_messaging::envelope::{CustomFrame, DeleteFrame, EditFrame};
use aether_messaging::linked_devices::{
    DeviceRecord, LinkRefusal, LinkedDeviceBook, LinkedDeviceFrame, SignedDeviceList, SyncDedupe,
};
use aether_store::records::MessageRecord;
use rand::{TryRng, rngs::SysRng};
use slint::{ModelRc, SharedString, VecModel, Weak};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, AppWindow, LinkedDeviceItem, NodeRequest, now_millis, route_hops_app, tr,
    view_once_app,
};

const APP_STATE_LINKED_DEVICES: &str = "linked_devices";
const APP_STATE_PEER_DEVICE_LISTS: &str = "peer_device_lists";
const APP_STATE_SYNC_DEDUPE: &str = "linked_sync_dedupe";
const APP_STATE_SYNC_PENDING: &str = "linked_sync_pending_edits";

/// An own-device edit/delete that arrived before the
/// `SyncSent` copy of its message. Held (encrypted store)
/// and applied the moment the message lands, so copies
/// arriving in any order converge instead of the edit being
/// dropped as unknown or the delete resurrecting.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
enum PendingSync {
    Edit {
        new_body: String,
        edited_millis: u64,
    },
    Delete {
        deleted_millis: u64,
    },
    /// Delete-for-me beat the message here (own sent copy or
    /// the peer's delivery): remove the row the moment it
    /// lands, with no unread bump or notification.
    DeleteForMe {
        deleted_millis: u64,
    },
}

fn load_pending_sync(state: &AppState) -> HashMap<String, PendingSync> {
    state
        .store
        .get_app_state::<HashMap<String, PendingSync>>(APP_STATE_SYNC_PENDING)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_pending_sync(state: &AppState, pending: &HashMap<String, PendingSync>) {
    if let Err(e) = state.store.put_app_state(APP_STATE_SYNC_PENDING, pending) {
        warn!("could not save pending sync edits: {e}");
    }
}

fn own_record(state: &AppState) -> DeviceRecord {
    DeviceRecord {
        device_id: state.local_peer_id.clone(),
        name: if cfg!(target_os = "android") {
            "This phone".to_string()
        } else {
            "This computer".to_string()
        },
        platform: if cfg!(target_os = "android") {
            "android".to_string()
        } else {
            "desktop".to_string()
        },
        linked_at_millis: now_millis(),
        last_active_millis: now_millis(),
        primary: true,
    }
}

/// Load the book, creating a primary-only signed list on
/// first use. Corrupt/missing starts fresh as primary — the
/// identity secret on this device is the root of trust.
pub fn load_book(state: &AppState) -> Option<LinkedDeviceBook> {
    if let Ok(Some(book)) = state
        .store
        .get_app_state::<LinkedDeviceBook>(APP_STATE_LINKED_DEVICES)
    {
        return Some(book);
    }
    let identity = state.identity.identity().ok()?;
    let book = LinkedDeviceBook::new_primary(&identity, own_record(state));
    save_book(state, &book);
    Some(book)
}

fn save_book(state: &AppState, book: &LinkedDeviceBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_LINKED_DEVICES, book) {
        warn!("could not save linked-device book: {e}");
    }
}

/// (EN, BN) status lines for the Settings card.
#[must_use]
pub fn status_text(state: &AppState) -> (String, String) {
    let Some(book) = load_book(state) else {
        return (
            "Linked devices unavailable: identity could not be loaded.".into(),
            "লিংক করা ডিভাইস পাওয়া যাচ্ছে না: পরিচয় লোড হয়নি।".into(),
        );
    };
    let count = book.list.devices.len();
    let pending = book
        .pending
        .as_ref()
        .is_some_and(|p| p.requesting.is_some());
    let en = format!(
        "{count} devices linked, no fixed limit{}. No server: a new device links only with the code shown here plus your approval, and peers learn the signed list from you.",
        if pending {
            " · a device is waiting for your approval"
        } else {
            ""
        }
    );
    let bn = format!(
        "{count}টি ডিভাইস লিংক করা, কোনো নির্দিষ্ট সীমা নেই{}। কোনো সার্ভার নেই: নতুন ডিভাইস শুধু এখানে দেখানো কোড ও আপনার অনুমোদনেই লিংক হবে, আর স্বাক্ষরিত তালিকা যোগাযোগরা আপনার কাছ থেকেই জানবে।",
        if pending {
            " · একটি ডিভাইস আপনার অনুমোদনের অপেক্ষায়"
        } else {
            ""
        }
    );
    (en, bn)
}

/// Fill the Settings device model + status line.
pub fn refresh(app: &AppWindow, state: &AppState) {
    let (en, bn) = status_text(state);
    app.set_linked_devices_status(SharedString::from(tr(state, &en, &bn).to_string()));
    let items: Vec<LinkedDeviceItem> = load_book(state)
        .map(|book| {
            book.list
                .devices
                .iter()
                .map(|d| LinkedDeviceItem {
                    device_id: SharedString::from(d.device_id.clone()),
                    name: SharedString::from(d.name.clone()),
                    detail: SharedString::from(if d.primary {
                        tr(state, "Primary device", "প্রধান ডিভাইস").to_string()
                    } else {
                        tr(state, "Linked device", "লিংক করা ডিভাইস").to_string()
                    }),
                    primary: d.primary,
                })
                .collect()
        })
        .unwrap_or_default();
    app.set_linked_devices(ModelRc::new(VecModel::from(items)));
}

/// Start a link: returns the code to show, or an honest error.
pub fn begin_link(state: &AppState) -> Result<String, LinkRefusal> {
    let mut book = load_book(state).ok_or(LinkRefusal::NoPendingLink)?;
    let mut bytes = [0u8; 4];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| LinkRefusal::NoPendingLink)?;
    let code = format!("{:08}", u32::from_be_bytes(bytes) % 100_000_000);
    book.begin_link(&code, now_millis())?;
    save_book(state, &book);
    Ok(code)
}

/// Approve the parked device (primary action).
pub fn approve_link(state: &AppState) -> Result<(), LinkRefusal> {
    let mut book = load_book(state).ok_or(LinkRefusal::NothingToApprove)?;
    let identity = state
        .identity
        .identity()
        .map_err(|_| LinkRefusal::NothingToApprove)?;
    let list = book.approve_link(&identity, now_millis())?;
    save_book(state, &book);
    refresh_reaction_aliases(state);
    broadcast_device_list(state, &list);
    Ok(())
}

/// Unlink a secondary device.
pub fn unlink(state: &AppState, device_id: &str) -> Result<(), LinkRefusal> {
    let mut book = load_book(state).ok_or(LinkRefusal::UnknownDevice)?;
    let identity = state
        .identity
        .identity()
        .map_err(|_| LinkRefusal::UnknownDevice)?;
    let list = book.unlink(&identity, device_id)?;
    save_book(state, &book);
    refresh_reaction_aliases(state);
    broadcast_device_list(state, &list);
    Ok(())
}

/// Peers' signed device lists, keyed by the peer (primary)
/// endpoint id we learned them from. Encrypted store only.
fn load_peer_lists(state: &AppState) -> HashMap<String, SignedDeviceList> {
    state
        .store
        .get_app_state::<HashMap<String, SignedDeviceList>>(APP_STATE_PEER_DEVICE_LISTS)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_peer_lists(state: &AppState, lists: &HashMap<String, SignedDeviceList>) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_PEER_DEVICE_LISTS, lists)
    {
        warn!("could not save peer device lists: {e}");
    }
}

/// Queue one ratchet custom frame to a device (best-effort;
/// no known address = not sent, never faked).
fn send_custom(state: &AppState, device_id: &str, conversation_id: Uuid, frame: CustomFrame) {
    let Some(addr) = state.peer_addr(device_id) else {
        warn!("linked-device frame for {device_id}: no known address yet");
        return;
    };
    if state
        .node_tx
        .try_send(NodeRequest::SendCustom {
            addr,
            conversation_id,
            frame,
        })
        .is_err()
    {
        warn!("linked-device frame for {device_id}: node queue full");
    }
}

/// Direct conversation id for a device, creating the row if
/// needed (the ratchet session is keyed by endpoint id).
fn conversation_for(state: &AppState, device_id: &str) -> Option<Uuid> {
    crate::open_direct_chat(state, device_id).ok()
}

/// Fan-out targets for a peer: the peer itself plus every
/// other device in its signed list, deduplicated, never
/// ourselves. Pure, so it is unit-tested.
#[must_use]
pub fn fan_out_targets(
    peer_id: &str,
    list: Option<&SignedDeviceList>,
    own_id: &str,
) -> Vec<String> {
    let mut targets = vec![peer_id.to_string()];
    if let Some(list) = list {
        for device in &list.devices {
            if device.device_id != own_id && !targets.contains(&device.device_id) {
                targets.push(device.device_id.clone());
            }
        }
    }
    targets.retain(|target| target != own_id);
    targets
}

/// Send a custom frame to a peer and each of its known
/// linked devices (per-device ratchet copy). Returns how
/// many devices it was queued to.
pub fn fan_out_to_peer_devices(
    state: &AppState,
    peer_id: &str,
    conversation_id: Uuid,
    frame: &CustomFrame,
) -> usize {
    let lists = load_peer_lists(state);
    let targets = fan_out_targets(peer_id, lists.get(peer_id), &state.local_peer_id);
    let mut queued = 0;
    for target in targets {
        if state.peer_addr(&target).is_some() {
            send_custom(state, &target, conversation_id, frame.clone());
            queued += 1;
        }
    }
    queued
}

/// A peer plus its known linked devices (fan-out targets).
#[must_use]
pub fn peer_device_ids(state: &AppState, peer_id: &str) -> Vec<String> {
    let lists = load_peer_lists(state);
    fan_out_targets(peer_id, lists.get(peer_id), &state.local_peer_id)
}

/// Rebuild the session's device -> canonical identity alias
/// map from our own signed list plus every peer list we hold,
/// so a reaction arriving from any linked device is stored
/// under that identity once (see
/// `MessagingSession::apply_remote_reaction`). Called at
/// startup and whenever a list changes; a revoked device
/// drops out with the list that revoked it.
pub fn refresh_reaction_aliases(state: &AppState) {
    let mut aliases: Vec<(String, String)> = own_other_devices(state)
        .into_iter()
        .map(|device| (device, state.local_peer_id.clone()))
        .collect();
    for (peer_id, list) in load_peer_lists(state) {
        // The canonical identity is the list's primary device;
        // the key we learned the list from is the fallback.
        let canonical = list
            .devices
            .iter()
            .find(|d| d.primary)
            .map_or(peer_id, |d| d.device_id.clone());
        for device in list.devices {
            aliases.push((device.device_id, canonical.clone()));
        }
    }
    state.session.set_device_identity_aliases(aliases);
}

/// Our canonical identity id: the primary device in our
/// signed list, which is the id rosters and contact books
/// name us by on every device. On the primary itself (or
/// before any list exists) this is simply our endpoint id;
/// on a linked tablet it is the phone's id, so an invite
/// addressed to the identity is recognised as ours here.
#[must_use]
pub fn own_identity_id(state: &AppState) -> String {
    load_book(state)
        .and_then(|book| {
            book.list
                .devices
                .iter()
                .find(|d| d.primary)
                .map(|d| d.device_id.clone())
        })
        .unwrap_or_else(|| state.local_peer_id.clone())
}

/// Own other devices from our signed list.
#[must_use]
pub fn own_other_device_ids(state: &AppState) -> Vec<String> {
    own_other_devices(state)
}

/// Own other devices from our signed list.
fn own_other_devices(state: &AppState) -> Vec<String> {
    load_book(state)
        .map(|book| {
            book.list
                .devices
                .iter()
                .map(|d| d.device_id.clone())
                .filter(|id| id != &state.local_peer_id)
                .collect()
        })
        .unwrap_or_default()
}

/// Broadcast our signed list to own devices and every known
/// peer (approve/revoke): peers replace their copy only on
/// a newer verified seq, so replays cannot resurrect a
/// revoked device.
pub fn broadcast_device_list(state: &AppState, list: &SignedDeviceList) {
    let frame = LinkedDeviceFrame::DeviceList { list: list.clone() };
    let Ok(custom) = frame.to_custom_frame() else {
        return;
    };
    let mut targets = own_other_devices(state);
    // Accepted contacts only (external-handoffs audit): every
    // known peer used to learn our device inventory and
    // last-active times, including pending requesters.
    if let Ok(book) = state.contact_book.lock() {
        for peer_id in book.accepted_peers() {
            if peer_id != state.local_peer_id && !targets.contains(&peer_id) {
                targets.push(peer_id);
            }
        }
    }
    for target in targets {
        if let Some(conversation_id) = conversation_for(state, &target) {
            send_custom(state, &target, conversation_id, custom.clone());
        }
    }
}

/// Self-sync a sent text message to own linked devices,
/// carrying the stored record's reply reference, expiry and
/// forwarded attribution — a disappearing message must
/// expire on every own device, not only the sending one.
pub fn sync_sent_to_own_devices(state: &AppState, record: &MessageRecord) {
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncSent {
            conversation_id: record.conversation_id.clone(),
            message_id: record.id.clone(),
            body: record.body.clone(),
            sent_at_millis: record.sent_millis,
            reply_to: record.reply_to.clone(),
            expires_at_millis: record.expires_at_millis,
            forwarded_from: record.forwarded_from.clone(),
        },
    );
}

/// Self-sync a conversation read to own linked devices, so
/// reading on the phone clears the badge (and, on receipt,
/// the notification) on the tablet too. The receiver
/// applies it through a no-echo path, so devices cannot
/// ping-pong SyncRead frames forever.
pub fn sync_read_to_own_devices(state: &AppState, conversation_id: Uuid) {
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncRead {
            conversation_id: conversation_id.to_string(),
            read_up_to_millis: now_millis(),
        },
    );
}

/// Self-sync one contact-book entry to own linked
/// devices, so accept/decline/block/request state is per
/// identity, not per device. No entry, no frame.
pub fn sync_contact_to_own_devices(state: &AppState, peer_id: &str) {
    let entry = state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.get(peer_id).cloned());
    if let Some(entry) = entry {
        sync_frame_to_own_devices(state, &LinkedDeviceFrame::SyncContact { entry });
    }
}

/// Send one self-sync frame to every own other device.
fn sync_frame_to_own_devices(state: &AppState, frame: &LinkedDeviceFrame) {
    let devices = own_other_devices(state);
    if devices.is_empty() {
        return;
    }
    let Ok(custom) = frame.to_custom_frame() else {
        return;
    };
    for device_id in devices {
        if let Some(sync_conversation) = conversation_for(state, &device_id) {
            send_custom(state, &device_id, sync_conversation, custom.clone());
        }
    }
}

/// Self-sync an edit of our own message to own linked
/// devices, so every device shows the edited body — the
/// peer fan-out alone left our other devices on the old
/// text.
pub fn sync_edit_to_own_devices(
    state: &AppState,
    conversation_id: Uuid,
    message_id: &str,
    new_body: &str,
    edited_millis: u64,
) {
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncEdit {
            conversation_id: conversation_id.to_string(),
            message_id: message_id.to_string(),
            new_body: new_body.to_string(),
            edited_millis,
        },
    );
}

/// Self-sync a delete-for-everyone of our own message to
/// own linked devices, so the tombstone lands everywhere —
/// the peer fan-out alone left our other devices showing
/// the deleted content.
pub fn sync_delete_to_own_devices(
    state: &AppState,
    conversation_id: Uuid,
    message_id: &str,
    deleted_millis: u64,
) {
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncDelete {
            conversation_id: conversation_id.to_string(),
            message_id: message_id.to_string(),
            deleted_millis,
        },
    );
}

/// Self-sync a delete-for-me to own linked devices, so the
/// local copy disappears everywhere we own — the peer is
/// never told and keeps their copy exactly as it was.
pub fn sync_delete_for_me_to_own_devices(
    state: &AppState,
    conversation_id: Uuid,
    message_id: &str,
    deleted_millis: u64,
) {
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncDeleteForMe {
            conversation_id: conversation_id.to_string(),
            message_id: message_id.to_string(),
            deleted_millis,
        },
    );
}

/// Delete one message for me on this device: row, reactions
/// and pin (core), online-retry queue entry, route-hop and
/// seen records, and the media file under our data directory
/// when no remaining message references it (a sender's
/// original elsewhere is never touched). Works for anyone's
/// message and for tombstones. Returns `false` when the row
/// was already gone (idempotent). Nothing is sent anywhere;
/// callers sync own devices separately.
pub(crate) fn delete_message_for_me_local(state: &AppState, message_id: Uuid) -> bool {
    let record = state
        .store
        .get_message(&message_id.to_string())
        .ok()
        .flatten();
    let media_id = record.and_then(|record| record.media_id);
    match state.session.delete_for_me(message_id) {
        Ok(true) => {}
        Ok(false) => return false,
        Err(e) => {
            warn!("could not delete message for me: {e}");
            return false;
        }
    }
    route_hops_app::forget(state, &message_id.to_string());
    if let Ok(mut book) = state.seen_book.lock()
        && book.forget(&message_id.to_string())
    {
        drop(book);
        crate::save_seen_book(state);
    }
    if let Some(media_id) = media_id {
        let still_referenced = state.store.list_messages().is_ok_and(|messages| {
            messages
                .iter()
                .any(|message| message.media_id.as_deref() == Some(media_id.as_str()))
        });
        if !still_referenced
            && let Ok(Some(media)) = state.store.get_media(&media_id)
            && let Some(path) = media.local_path
        {
            view_once_app::remove_under_data_dir(state, &path);
        }
    }
    true
}

/// Secondary side: enter the code shown on the primary.
/// Sends a `LinkRequest` carrying only the code's hash; the
/// device is linked only after the primary approves and
/// broadcasts the signed list containing us.
///
/// # Errors
/// Malformed code/primary id, or the session could not start.
pub fn join_as_secondary(state: &AppState, primary_id: &str, code: &str) -> anyhow::Result<()> {
    let primary_id = primary_id.trim();
    let code = code.trim();
    if primary_id.is_empty() || primary_id == state.local_peer_id {
        anyhow::bail!("enter the primary device's id");
    }
    if code.len() != 8 || !code.bytes().all(|b| b.is_ascii_digit()) {
        anyhow::bail!("the link code is 8 digits");
    }
    crate::establish_peer_session(state, primary_id)?;
    let conversation_id = conversation_for(state, primary_id)
        .ok_or_else(|| anyhow::anyhow!("could not open a conversation with the primary"))?;
    let mut record = own_record(state);
    record.primary = false;
    let frame = LinkedDeviceFrame::LinkRequest {
        device: record,
        code_hash: blake3_hex(code.as_bytes()),
    };
    let custom = frame
        .to_custom_frame()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if state.peer_addr(primary_id).is_none() {
        anyhow::bail!("primary device not reachable yet — add it as a contact first");
    }
    send_custom(state, primary_id, conversation_id, custom);
    info!("link request sent to primary {primary_id}; waiting for approval");
    Ok(())
}

fn refresh_ui(state: &Arc<AppState>, weak: &Weak<AppWindow>) {
    let weak = weak.clone();
    let state = state.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            refresh(&app, &state);
            // Sync/link frames change the device list, chat
            // previews and the open conversation — not
            // stories, folders, contacts or pinned/scheduled.
            crate::refresh_chat_list_only(&app, &state);
            crate::refresh_messages_targeted(&app, &state);
        }
    });
}

/// Park an edit/delete whose message has not landed yet.
/// Delete-for-me (row gone) beats delete-for-everyone
/// (tombstone), which beats an edit; between edits the
/// newest wins.
fn park_pending_sync(state: &AppState, message_id: &str, held: PendingSync) {
    let mut pending = load_pending_sync(state);
    let keep = match (pending.get(message_id), &held) {
        (Some(PendingSync::DeleteForMe { .. }), _) => false,
        (Some(PendingSync::Delete { .. }), PendingSync::DeleteForMe { .. }) => true,
        (Some(PendingSync::Delete { .. }), _) => false,
        (
            Some(PendingSync::Edit {
                edited_millis: held_millis,
                ..
            }),
            PendingSync::Edit { edited_millis, .. },
        ) => edited_millis > held_millis,
        _ => true,
    };
    if keep {
        pending.insert(message_id.to_string(), held);
        save_pending_sync(state, &pending);
    }
}

/// Apply a held edit/delete right after its message landed.
fn apply_pending_sync(state: &AppState, message_id: &str, held: PendingSync) {
    let Ok(id) = Uuid::parse_str(message_id) else {
        return;
    };
    match held {
        PendingSync::Edit {
            new_body,
            edited_millis,
        } => {
            let _ = aether_messaging::edit::apply_remote_edit(
                &state.store,
                &state.local_peer_id,
                &EditFrame {
                    message_id: id,
                    new_body,
                    edited_millis,
                },
            );
        }
        PendingSync::Delete { deleted_millis } => {
            let _ = aether_messaging::delete::apply_remote_delete(
                &state.store,
                &state.local_peer_id,
                &DeleteFrame {
                    message_id: id,
                    deleted_millis,
                },
            );
        }
        PendingSync::DeleteForMe { .. } => {
            delete_message_for_me_local(state, id);
        }
    }
}

/// A peer message just landed: if a delete-for-me from an
/// own device beat it here, remove the row now and report
/// `true` so the caller skips the unread bump and
/// notification (the delivered receipt still goes out —
/// the frame did arrive). Only a parked delete-for-me is
/// consumed; a parked edit/delete-for-everyone belongs to
/// an own message and stays parked for its `SyncSent` copy.
pub(crate) fn apply_parked_delete_for_me(state: &AppState, message_id: &str) -> bool {
    let mut pending = load_pending_sync(state);
    if !matches!(
        pending.get(message_id),
        Some(PendingSync::DeleteForMe { .. })
    ) {
        return false;
    }
    pending.remove(message_id);
    save_pending_sync(state, &pending);
    if let Ok(id) = Uuid::parse_str(message_id) {
        delete_message_for_me_local(state, id);
    }
    true
}

/// Apply a `SyncEdit` from an own device. Authorised as
/// ourselves, so only a message stored as ours can change —
/// a sync copy can never rewrite a peer's message. Unknown
/// message: parked until its `SyncSent` copy lands.
fn apply_sync_edit(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    message_id: &str,
    new_body: String,
    edited_millis: u64,
) {
    let Ok(id) = Uuid::parse_str(message_id) else {
        return;
    };
    match aether_messaging::edit::apply_remote_edit(
        &state.store,
        &state.local_peer_id,
        &EditFrame {
            message_id: id,
            new_body: new_body.clone(),
            edited_millis,
        },
    ) {
        Ok(aether_messaging::edit::EditOutcome::Applied { .. }) => refresh_ui(state, weak),
        Ok(aether_messaging::edit::EditOutcome::UnknownMessage { .. }) => {
            park_pending_sync(
                state,
                message_id,
                PendingSync::Edit {
                    new_body,
                    edited_millis,
                },
            );
        }
        Ok(_) => {}
        Err(e) => warn!("could not apply synced edit: {e}"),
    }
}

/// Apply a `SyncDelete` from an own device: tombstone our
/// copy. Same authorisation and parking as [`apply_sync_edit`].
fn apply_sync_delete(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    message_id: &str,
    deleted_millis: u64,
) {
    let Ok(id) = Uuid::parse_str(message_id) else {
        return;
    };
    match aether_messaging::delete::apply_remote_delete(
        &state.store,
        &state.local_peer_id,
        &DeleteFrame {
            message_id: id,
            deleted_millis,
        },
    ) {
        Ok(aether_messaging::delete::DeleteOutcome::Applied { .. }) => {
            // A tombstoned message must not go out afterwards
            // from the online retry queue either.
            state.session.drop_queued(id);
            refresh_ui(state, weak);
        }
        Ok(aether_messaging::delete::DeleteOutcome::UnknownMessage { .. }) => {
            park_pending_sync(state, message_id, PendingSync::Delete { deleted_millis });
        }
        Ok(_) => {}
        Err(e) => warn!("could not apply synced delete: {e}"),
    }
}

/// Apply a `SyncDeleteForMe` from an own device: remove our
/// local copy outright, whoever sent the message. The peer
/// is never told. A conversation mismatch is dropped (the
/// frame does not describe the row we hold); an unknown
/// message is parked until it lands, so arrival order
/// cannot resurrect it.
fn apply_sync_delete_for_me(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    conversation_id: &str,
    message_id: &str,
    deleted_millis: u64,
) {
    let Ok(id) = Uuid::parse_str(message_id) else {
        return;
    };
    match state.store.get_message(message_id) {
        Ok(Some(record)) => {
            if !conversation_id.is_empty() && record.conversation_id != conversation_id {
                warn!("sync delete-for-me conversation mismatch; dropped");
                return;
            }
            if delete_message_for_me_local(state, id) {
                refresh_ui(state, weak);
            }
        }
        Ok(None) => {
            park_pending_sync(
                state,
                message_id,
                PendingSync::DeleteForMe { deleted_millis },
            );
        }
        Err(e) => warn!("could not apply synced delete-for-me: {e}"),
    }
}

/// Dispatch one linked-device frame. Returns true when the
/// frame was ours (handled or deliberately dropped).
pub fn handle_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &CustomFrame,
) -> bool {
    let Some(frame) = LinkedDeviceFrame::from_custom_frame(custom) else {
        return false;
    };
    match frame {
        LinkedDeviceFrame::LinkRequest { device, code_hash } => {
            // Authenticated sender must be the requesting device.
            if device.device_id != peer {
                warn!("link request from {peer} naming another device; dropped");
                return true;
            }
            let Some(mut book) = load_book(state) else {
                return true;
            };
            match book.present_code(device, &code_hash, now_millis()) {
                Ok(()) => {
                    info!("device {peer} presented the link code; awaiting approval");
                    save_book(state, &book);
                    refresh_ui(state, weak);
                }
                Err(refusal) => {
                    // Persist attempt-burning/expiry side effects.
                    save_book(state, &book);
                    warn!("link request from {peer} refused: {refusal:?}");
                }
            }
        }
        LinkedDeviceFrame::DeviceList { list } => {
            if !list.is_sane() || !list.devices.iter().any(|d| d.device_id == peer) {
                warn!("device list from {peer} not sane or sender not in it; dropped");
                return true;
            }
            let own = list
                .devices
                .iter()
                .any(|d| d.device_id == state.local_peer_id);
            if own {
                // Our own list from the primary: verify against
                // our identity key, newer seq wins.
                let Ok(identity) = state.identity.identity() else {
                    return true;
                };
                let Some(mut book) = load_book(state) else {
                    return true;
                };
                if book.apply_remote_list(list, &identity.signing_public()) {
                    save_book(state, &book);
                    refresh_reaction_aliases(state);
                    info!("own device list updated from {peer}");
                    refresh_ui(state, weak);
                }
            } else {
                // A peer's list: accepted contacts only. A
                // pending/unknown peer must not plant a device
                // inventory (or reaction aliases) here; our own
                // list and the code-gated link request above are
                // the only exemptions.
                if !crate::peer_is_accepted_contact(state, peer) {
                    warn!("device list from {peer} dropped: not an accepted contact");
                    return true;
                }
                // Verify against the peer identity we exchanged;
                // unknown identity = cannot trust.
                let Some(public) = state.peer_public_identity(peer) else {
                    warn!("device list from {peer}: no exchanged identity; dropped");
                    return true;
                };
                let Ok(verifying) = HybridVerifyingKey::from_bytes(&public.signing_public) else {
                    return true;
                };
                if list.verify(&verifying).is_err() {
                    warn!("device list from {peer} failed verification; dropped");
                    return true;
                }
                let mut lists = load_peer_lists(state);
                let newer = lists.get(peer).is_none_or(|held| list.seq > held.seq);
                if newer {
                    lists.insert(peer.to_string(), list);
                    save_peer_lists(state, &lists);
                    refresh_reaction_aliases(state);
                    info!("peer device list updated from {peer}");
                }
            }
        }
        LinkedDeviceFrame::SyncSent {
            conversation_id,
            message_id,
            body,
            sent_at_millis,
            reply_to,
            expires_at_millis,
            forwarded_from,
        } => {
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-sent from non-own device {peer}; dropped");
                return true;
            }
            let mut dedupe = state
                .store
                .get_app_state::<SyncDedupe>(APP_STATE_SYNC_DEDUPE)
                .ok()
                .flatten()
                .unwrap_or_default();
            if !dedupe.first_time(&message_id) {
                return true;
            }
            let _ = state.store.put_app_state(APP_STATE_SYNC_DEDUPE, &dedupe);
            let record = MessageRecord {
                id: message_id,
                conversation_id,
                sender_id: state.local_peer_id.clone(),
                kind: "text".to_string(),
                body,
                reply_to,
                media_id: None,
                sent_millis: sent_at_millis,
                status: "sent".to_string(),
                edited_millis: None,
                forwarded_from,
                expires_at_millis,
            };
            // Insert-only: a re-delivered copy must never
            // clobber a body an edit already updated here.
            if matches!(state.store.get_message(&record.id), Ok(Some(_))) {
                return true;
            }
            match state.store.put_message(&record) {
                Ok(()) => {
                    // An edit/delete sync copy may have beaten
                    // this message here; apply it now so the
                    // devices converge in any arrival order.
                    let mut pending = load_pending_sync(state);
                    if let Some(held) = pending.remove(&record.id) {
                        save_pending_sync(state, &pending);
                        apply_pending_sync(state, &record.id, held);
                    }
                    refresh_ui(state, weak);
                }
                Err(e) => warn!("could not store synced message: {e}"),
            }
        }
        LinkedDeviceFrame::SyncEdit {
            conversation_id: _,
            message_id,
            new_body,
            edited_millis,
        } => {
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-edit from non-own device {peer}; dropped");
                return true;
            }
            apply_sync_edit(state, weak, &message_id, new_body, edited_millis);
        }
        LinkedDeviceFrame::SyncDelete {
            conversation_id: _,
            message_id,
            deleted_millis,
        } => {
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-delete from non-own device {peer}; dropped");
                return true;
            }
            apply_sync_delete(state, weak, &message_id, deleted_millis);
        }
        LinkedDeviceFrame::SyncDeleteForMe {
            conversation_id,
            message_id,
            deleted_millis,
        } => {
            // Own devices only: a peer sending this could
            // otherwise delete messages from our devices.
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync delete-for-me from non-own device {peer}; dropped");
                return true;
            }
            apply_sync_delete_for_me(state, weak, &conversation_id, &message_id, deleted_millis);
        }
        LinkedDeviceFrame::SyncRead {
            conversation_id,
            read_up_to_millis,
        } => {
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-read from non-own device {peer}; dropped");
                return true;
            }
            let _ = read_up_to_millis;
            if let Ok(id) = Uuid::parse_str(&conversation_id) {
                // No-echo path: applying a SyncRead must not
                // send another SyncRead back.
                crate::mark_conversation_read_from_sync(state, id);
                refresh_ui(state, weak);
            }
        }
        LinkedDeviceFrame::SyncContact { entry } => {
            // Own devices only: a peer syncing a contact
            // entry could otherwise accept/block itself on
            // our devices.
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-contact from non-own device {peer}; dropped");
                return true;
            }
            let applied = state
                .contact_book
                .lock()
                .is_ok_and(|mut book| book.apply_synced_entry(entry.clone()));
            if applied {
                crate::contact_presence::save_contact_book(state);
                // Mirror the block flag onto the contact row
                // the inbound gates read, and make sure an
                // accepted peer has a row + conversation here.
                if let Ok(Some(mut contact)) = state.store.get_contact(&entry.peer_id) {
                    contact.blocked =
                        entry.state == aether_messaging::contact::ContactState::Blocked;
                    let _ = state.store.put_contact(&contact);
                } else if entry.state == aether_messaging::contact::ContactState::Accepted {
                    let _ = state
                        .store
                        .put_contact(&aether_store::records::ContactRecord {
                            peer_id: entry.peer_id.clone(),
                            display_name: entry
                                .display_name
                                .clone()
                                .unwrap_or_else(|| entry.peer_id.chars().take(12).collect()),
                            safety_number: None,
                            verified: false,
                            blocked: false,
                            push_endpoint: None,
                            created_millis: now_millis(),
                        });
                }
                if entry.state == aether_messaging::contact::ContactState::Accepted {
                    crate::ensure_conversation(
                        state,
                        &entry.conversation_id.to_string(),
                        &entry.peer_id,
                    );
                }
                refresh_ui(state, weak);
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_crypto::Identity;

    fn record(id: &str, primary: bool) -> DeviceRecord {
        DeviceRecord {
            device_id: id.into(),
            name: id.into(),
            platform: "android".into(),
            linked_at_millis: 0,
            last_active_millis: 0,
            primary,
        }
    }

    #[test]
    fn fan_out_targets_peer_plus_devices_never_self() {
        let identity = Identity::generate();
        let list = SignedDeviceList::sign(
            &identity,
            2,
            vec![
                record("peer", true),
                record("peer-tab", false),
                record("me", false),
            ],
        );
        assert_eq!(
            fan_out_targets("peer", Some(&list), "me"),
            vec!["peer".to_string(), "peer-tab".to_string()]
        );
        assert_eq!(
            fan_out_targets("peer", None, "me"),
            vec!["peer".to_string()]
        );
        assert!(fan_out_targets("me", None, "me").is_empty());
    }
}
