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
//! `SyncRead` / `SyncContact` / `SyncSearchHistory` /
//! `SyncCallAnswered` / `SyncOutgoingCall` /
//! `SyncIncomingCall` / `SyncCallHistoryDelete` /
//! `SyncCallHistoryClear` / `SyncDraft` /
//! `SyncPrivacySettings` / `SyncChatOrganization` /
//! `SyncReadState`),
//! per-device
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
use std::sync::atomic::{AtomicU64, Ordering};

use aether_crypto::hash::blake3_hex;
use aether_crypto::sig::HybridVerifyingKey;
use aether_messaging::envelope::{CustomFrame, DeleteFrame, EditFrame};
use aether_messaging::linked_devices::{
    DeviceRecord, LinkRefusal, LinkedDeviceBook, LinkedDeviceFrame, SignedDeviceList, SyncDedupe,
};
use aether_messaging::sync_watermark::{SyncDomain, SyncWatermarkBook};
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
const APP_STATE_REVOKED_DEVICES: &str = "linked_revoked_devices";
const APP_STATE_SYNC_WATERMARKS: &str = "linked_sync_watermarks";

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
        fingerprint: state.fingerprint.clone(),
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
    let items: Vec<LinkedDeviceItem> = load_book(state).map_or_default(|book| {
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
    });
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
    {
        let mut watermarks = load_watermarks(state);
        watermarks.retain_devices(own_other_devices(state).iter().map(String::as_str));
        save_watermarks(state, &watermarks);
    }
    refresh_reaction_aliases(state);
    broadcast_device_list(state, &list);
    // A newly linked device starts with our saved/recent
    // searches; merge on its side makes this idempotent.
    sync_search_history_to_own_devices(state);
    // Same for call history: the new device's Calls tab
    // starts with the calls dialled and received here,
    // minus the rows the user deleted or cleared.
    sync_call_history_to_own_devices(state);
    // Same for composer drafts (including clear
    // tombstones): half-typed text is waiting on the new
    // device, and cleared text stays cleared.
    sync_all_drafts_to_own_devices(state);
    // Same for the story draft (including its clear
    // tombstone): the half-written story is waiting in the
    // new device's composer, posted text stays cleared.
    sync_stored_story_draft_to_own_devices(state);
    // Same for identity-level privacy settings: the new
    // device must not start with weaker defaults than the
    // choices already made here. The stored stamp rides
    // along, so this cannot overwrite a newer change.
    sync_privacy_settings_to_own_devices(state, crate::privacy_settings_app::updated_millis(state));
    // Same for chat organisation: the new device starts
    // with our folders, mutes and archive state.
    sync_chat_organization_to_own_devices(
        state,
        &crate::chat_organization_app::snapshot_for_link(state),
    );
    // Notification profiles only when the user opted in
    // here; the new device defaults to off and drops this
    // unstored until it opts in too (then it converges via
    // the request/reply exchange).
    sync_notification_profiles_to_own_devices(state, false);
    // Same for read/unread state: the new device starts
    // with our badges (read watermarks + manual unread),
    // not a wall of unread or a falsely clean list.
    sync_read_state_to_own_devices(state, &crate::read_state_app::snapshot_for_link(state));
    // Same for unread reminder timers: the new device
    // sees (and can read-cancel) timers set here.
    sync_unread_reminders_to_own_devices(
        state,
        &crate::unread_reminder_app::snapshot_for_link(state),
    );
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
    {
        let mut watermarks = load_watermarks(state);
        watermarks.forget_device(device_id);
        save_watermarks(state, &watermarks);
    }
    refresh_reaction_aliases(state);
    broadcast_device_list(state, &list);
    Ok(())
}

/// Peers' signed device lists, keyed by the list's primary
/// device id (see [`apply_peer_list`]). Encrypted store only.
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

/// The canonical key for a peer list: its primary device id.
/// Lists used to be keyed by whichever device sent them, so
/// a revoked secondary replaying a pre-revocation list found
/// no held entry under its own id, was stored again, and
/// resurrected itself in reaction aliases / fan-out even
/// though the newer revocation list was already held under
/// the primary. Keying (and seq comparison) by primary
/// closes that: one list per identity, highest `seq` wins,
/// whoever relays it.
fn peer_list_primary(list: &SignedDeviceList) -> Option<&str> {
    list.devices
        .iter()
        .find(|d| d.primary)
        .map(|d| d.device_id.as_str())
}

/// Offer a verified peer list to the held map. Returns true
/// when it replaced what was held. Legacy entries keyed by a
/// non-primary sender for the same identity are pruned on
/// accept, and their `seq` still counts for the replay
/// check, so a pre-fix store cannot be rolled back either.
fn apply_peer_list(lists: &mut HashMap<String, SignedDeviceList>, list: SignedDeviceList) -> bool {
    let Some(primary) = peer_list_primary(&list).map(str::to_string) else {
        return false;
    };
    let held_seq = lists
        .values()
        .filter(|held| peer_list_primary(held) == Some(primary.as_str()))
        .map(|held| held.seq)
        .max();
    if held_seq.is_some_and(|seq| list.seq <= seq) {
        return false;
    }
    lists.retain(|_, held| peer_list_primary(held) != Some(primary.as_str()));
    lists.insert(primary, list);
    true
}

/// The current list for `peer_id`, whether it names the
/// primary or one of its linked devices. Only the highest
/// `seq` list per identity counts: a device present only in
/// a superseded list (revoked) resolves to no list, so it
/// is never added as a fan-out copy for the identity.
fn best_peer_list<'a>(
    lists: &'a HashMap<String, SignedDeviceList>,
    peer_id: &str,
) -> Option<&'a SignedDeviceList> {
    // Highest-seq list per primary identity first.
    let mut best: HashMap<&str, &SignedDeviceList> = HashMap::new();
    for list in lists.values() {
        if let Some(primary) = peer_list_primary(list) {
            let entry = best.entry(primary).or_insert(list);
            if list.seq > entry.seq {
                *entry = list;
            }
        }
    }
    best.into_values()
        .find(|list| list.devices.iter().any(|d| d.device_id == peer_id))
}

/// Queue one ratchet custom frame to a device (best-effort;
/// no known address = not sent, never faked).
fn send_custom(
    state: &AppState,
    device_id: &str,
    conversation_id: Uuid,
    frame: CustomFrame,
) -> bool {
    let Some(addr) = state.peer_addr(device_id) else {
        warn!("linked-device frame for {device_id}: no known address yet");
        return false;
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
        return false;
    }
    true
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
#[expect(dead_code)] // kept for the wiring that consumes it; not yet called
pub fn fan_out_to_peer_devices(
    state: &AppState,
    peer_id: &str,
    conversation_id: Uuid,
    frame: &CustomFrame,
) -> usize {
    let lists = load_peer_lists(state);
    let targets = fan_out_targets(
        peer_id,
        best_peer_list(&lists, peer_id),
        &state.local_peer_id,
    );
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
/// Revoked-device tombstones learned from a peer's DHT
/// device-membership record (Jami revocation-list mechanism,
/// `aether_messaging::device_membership_dht`): device id ->
/// membership seq that revoked it. A session-carried signed
/// list with a higher seq naming the device again (re-link)
/// clears the tombstone; an older/equal list never does, so a
/// revoked device replaying its pre-revocation list stays out
/// of fan-out and aliases even if we never synced with the
/// primary since the revocation.
fn load_revoked(state: &AppState) -> HashMap<String, u64> {
    state
        .store
        .get_app_state::<HashMap<String, u64>>(APP_STATE_REVOKED_DEVICES)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_revoked(state: &AppState, revoked: &HashMap<String, u64>) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_REVOKED_DEVICES, revoked)
    {
        warn!("could not save revoked devices: {e}");
    }
}

/// Apply a verified DHT membership record for a peer identity:
/// every device in our held signed list for that identity but
/// absent from a newer membership is tombstoned at that seq.
/// Returns true when anything changed.
pub fn apply_dht_membership(
    state: &AppState,
    membership: &aether_messaging::device_membership_dht::DeviceMembership,
) -> bool {
    let Some(primary) = membership.primary_id().map(str::to_string) else {
        return false;
    };
    let lists = load_peer_lists(state);
    let held = lists
        .values()
        .filter(|list| peer_list_primary(list) == Some(primary.as_str()))
        .max_by_key(|list| list.seq);
    // Only a strictly newer membership revokes; equal/older is
    // already reflected in (or superseded by) the held list.
    if held.is_some_and(|list| membership.seq <= list.seq) {
        return false;
    }
    let mut revoked = load_revoked(state);
    let mut changed = false;
    if let Some(list) = held {
        for device in &list.devices {
            if !membership.contains(&device.device_id)
                && revoked
                    .get(&device.device_id)
                    .is_none_or(|seq| *seq < membership.seq)
            {
                revoked.insert(device.device_id.clone(), membership.seq);
                changed = true;
            }
        }
    }
    // A member present in the newer membership is not revoked.
    for device in &membership.devices {
        if revoked
            .get(&device.device_id)
            .is_some_and(|seq| *seq < membership.seq)
        {
            revoked.remove(&device.device_id);
            changed = true;
        }
    }
    if changed {
        save_revoked(state, &revoked);
        refresh_reaction_aliases(state);
        info!(
            "peer device membership seq {} applied for {primary}",
            membership.seq
        );
    }
    changed
}

/// Whether `device_id` is tombstoned at a seq at least the
/// held list's seq (a newer signed list re-adding it wins).
fn device_revoked(state: &AppState, device_id: &str, held_seq: u64) -> bool {
    load_revoked(state)
        .get(device_id)
        .is_some_and(|seq| *seq >= held_seq)
}

pub fn peer_device_ids(state: &AppState, peer_id: &str) -> Vec<String> {
    let lists = load_peer_lists(state);
    let best = best_peer_list(&lists, peer_id);
    let held_seq = best.map_or(0, |list| list.seq);
    fan_out_targets(peer_id, best, &state.local_peer_id)
        .into_iter()
        .filter(|id| id == peer_id || !device_revoked(state, id, held_seq))
        .collect()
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
    // Only the highest-seq list per identity aliases: a
    // superseded list still sitting in the store (legacy
    // sender-keyed entry) must not resurrect a revoked
    // device as an alias of the identity.
    let lists = load_peer_lists(state);
    let mut best: HashMap<String, &SignedDeviceList> = HashMap::new();
    for (peer_id, list) in &lists {
        let canonical = peer_list_primary(list).unwrap_or(peer_id.as_str());
        let entry = best.entry(canonical.to_string()).or_insert(list);
        if list.seq > entry.seq {
            *entry = list;
        }
    }
    for (canonical, list) in best {
        for device in &list.devices {
            if device_revoked(state, &device.device_id, list.seq) {
                continue;
            }
            aliases.push((device.device_id.clone(), canonical.clone()));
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
    load_book(state).map_or_default(|book| {
        book.list
            .devices
            .iter()
            .map(|d| d.device_id.clone())
            .filter(|id| id != &state.local_peer_id)
            .collect()
    })
}

/// Broadcast our signed list to own devices and every known
/// peer (approve/revoke): peers replace their copy only on
/// a newer verified seq, so replays cannot resurrect a
/// revoked device.
pub fn broadcast_device_list(state: &AppState, list: &SignedDeviceList) {
    bump_domain(state, SyncDomain::DeviceList);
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
    let own = own_other_devices(state);
    let mut book = load_watermarks(state);
    for target in targets {
        if let Some(conversation_id) = conversation_for(state, &target)
            && send_custom(state, &target, conversation_id, custom.clone())
            && own.contains(&target)
        {
            let plan = book.plan(&target);
            book.mark_synced(&plan);
        }
    }
    save_watermarks(state, &book);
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

/// Self-sync "I answered this incoming call" to own
/// linked devices, so a forked ring stops everywhere and
/// no sibling records the call as missed. Sent the moment
/// the answer succeeds here (1:1 accept, waiting accept,
/// group join); siblings apply it idempotently in any
/// order against the caller-cancel.
pub fn sync_call_answered_to_own_devices(
    state: &AppState,
    snapshot: &crate::calls_app::AnsweredSnapshot,
) {
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncCallAnswered {
            call_id: snapshot.call_id.to_string(),
            peer_id: snapshot.peer_id.clone(),
            display_name: snapshot.display_name.clone(),
            group_id: snapshot.group_id.map(|id| id.to_string()),
            media: snapshot.media,
            started_millis: snapshot.started_millis,
            answered_millis: now_millis(),
        },
    );
}

/// Self-sync one finished outgoing call (dialled or
/// group-hosted here) to own linked devices, so every
/// device's Calls tab shows it with its real outcome and
/// duration. Sent from `calls_app::finish`, exactly once
/// per call; receivers apply idempotently, never echo.
pub fn sync_outgoing_call_to_own_devices(
    state: &AppState,
    record: &aether_messaging::call_history::CallRecord,
) {
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncOutgoingCall {
            record: record.clone(),
        },
    );
}

/// Self-sync one finished incoming call (missed /
/// declined / completed / failed here) to own linked
/// devices, so a device that never rang shows the same
/// row and badge. Sent from `calls_app::finish` and the
/// busy-missed path, exactly once per call, and re-sent
/// with `seen = true` when the user looks at the missed
/// call here; receivers merge, never echo.
pub fn sync_incoming_call_to_own_devices(
    state: &AppState,
    record: &aether_messaging::call_history::CallRecord,
) {
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncIncomingCall {
            record: record.clone(),
        },
    );
}

/// Self-sync one call-history row deletion to own linked
/// devices, so deleted history stays deleted everywhere
/// and cannot resurrect from a backlog.
pub fn sync_call_history_delete_to_own_devices(
    state: &AppState,
    tombstone: &aether_messaging::call_history::CallHistoryTombstone,
) {
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncCallHistoryDelete {
            tombstone: tombstone.clone(),
        },
    );
}

/// Self-sync a clear-history to own linked devices:
/// siblings drop the same rows and raise their clear
/// watermark.
pub fn sync_call_history_clear_to_own_devices(state: &AppState, cleared_millis: u64) {
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncCallHistoryClear { cleared_millis },
    );
}

/// Resend the whole call-history backlog to own linked
/// devices (link approval: a newly linked device starts
/// with our dialled and received history). Deletions go
/// first — clear watermark, then row tombstones — so a
/// fresh device learns what must stay deleted before
/// any record arrives, and a device that still holds a
/// row the user deleted elsewhere drops it. One frame
/// per record/tombstone, no count cap; receivers apply
/// idempotently, so devices that already hold the rows
/// are unaffected.
pub fn sync_call_history_to_own_devices(state: &AppState) {
    if own_other_devices(state).is_empty() {
        return;
    }
    let (tombstones, cleared_before_millis) = crate::calls_app::call_history_deletions(state);
    if cleared_before_millis > 0 {
        sync_call_history_clear_to_own_devices(state, cleared_before_millis);
    }
    for tombstone in &tombstones {
        sync_call_history_delete_to_own_devices(state, tombstone);
    }
    for record in crate::calls_app::outgoing_records(state) {
        sync_outgoing_call_to_own_devices(state, &record);
    }
    for record in crate::calls_app::incoming_records(state) {
        sync_incoming_call_to_own_devices(state, &record);
    }
}

/// Self-sync the saved/recent search book to own linked
/// devices as a ratchet-sealed snapshot; receivers merge
/// per entry (LWW + tombstones), so this is safe to send
/// after every local mutation and on link approval (a
/// newly linked device starts with our searches).
pub fn sync_search_history_to_own_devices(state: &AppState) {
    if own_other_devices(state).is_empty() {
        return;
    }
    let book = crate::search_history_app::load(&state.store);
    let Ok(book_json) = serde_json::to_string(&book) else {
        return;
    };
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncSearchHistory {
            book_json,
            updated_millis: now_millis(),
        },
    );
}

/// Build the sync frame for one stored draft row. Direct
/// chats name the peer by canonical identity (each device
/// may hold that conversation under a different local id);
/// saved/group/channel drafts key on the shared
/// conversation id. A row whose conversation is not known
/// here yet (a group draft that synced ahead of the join)
/// forwards as a group draft under its id.
fn draft_frame(state: &AppState, draft: &aether_store::records::DraftRecord) -> LinkedDeviceFrame {
    let conversation = state
        .store
        .get_conversation(&draft.conversation_id)
        .ok()
        .flatten();
    let (kind, peer_id) = match &conversation {
        Some(conversation) if conversation.is_saved_messages => ("saved".to_string(), None),
        Some(conversation) if conversation.kind == "direct" => {
            let own = own_identity_id(state);
            let peer = conversation
                .members
                .iter()
                .map(|member| state.session.canonical_identity(member))
                .find(|canonical| *canonical != own);
            ("direct".to_string(), peer)
        }
        Some(conversation) => (conversation.kind.clone(), None),
        None => ("group".to_string(), None),
    };
    LinkedDeviceFrame::SyncDraft {
        conversation_id: draft.conversation_id.clone(),
        conversation_kind: kind,
        peer_id,
        body: draft.body.clone(),
        updated_millis: draft.updated_millis,
    }
}

/// Self-sync one conversation's draft state (text, or the
/// empty clear tombstone after send/erase) to own linked
/// devices. Receivers merge last-writer-wins and never
/// echo, so this is safe after every debounced save.
pub fn sync_draft_to_own_devices(state: &AppState, conversation_id: Uuid) {
    if own_other_devices(state).is_empty() {
        return;
    }
    if let Ok(Some(draft)) = state.store.get_draft(&conversation_id.to_string()) {
        sync_frame_to_own_devices(state, &draft_frame(state, &draft));
    }
}

/// Resend every draft row (text + clear tombstones) to own
/// linked devices: link approval, so a newly linked device
/// starts with the same half-typed text — and the same
/// cleared state — as this one. One frame per row, no
/// count cap; receivers merge idempotently.
pub fn sync_all_drafts_to_own_devices(state: &AppState) {
    if own_other_devices(state).is_empty() {
        return;
    }
    if let Ok(drafts) = aether_messaging::drafts::list_drafts(&state.store) {
        for draft in &drafts {
            sync_frame_to_own_devices(state, &draft_frame(state, draft));
        }
    }
}

/// Self-sync one story-draft state (text + colour, or the
/// empty clear tombstone after posting/discarding) to own
/// linked devices. Receivers merge last-writer-wins and
/// never echo, so this is safe after every autosave.
pub fn sync_story_draft_to_own_devices(
    state: &AppState,
    draft: &aether_messaging::drafts::StoryDraft,
) {
    if own_other_devices(state).is_empty() {
        return;
    }
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncStoryDraft {
            body: draft.body.clone(),
            color_index: draft.color_index,
            media: draft.media.clone(),
            updated_millis: draft.updated_millis,
        },
    );
}

/// Resend the stored story draft (or its clear tombstone)
/// to own linked devices: link approval, so a newly
/// linked device starts with the same half-written story
/// — and the same cleared state — as this one.
pub fn sync_stored_story_draft_to_own_devices(state: &AppState) {
    if let Some(draft) = crate::stories_app::load_story_draft(&state.store) {
        sync_story_draft_to_own_devices(state, &draft);
    }
}

/// Self-sync the identity-level privacy settings snapshot
/// to own linked devices (ratchet-sealed, own devices
/// only on receipt). Sent on every local privacy change
/// and on link approval; receivers merge last-writer-wins
/// and never echo.
pub fn sync_privacy_settings_to_own_devices(state: &AppState, updated_millis: u64) {
    if own_other_devices(state).is_empty() {
        return;
    }
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncPrivacySettings {
            settings: crate::privacy_settings_app::snapshot(state),
            updated_millis,
        },
    );
}

/// Self-sync the folder/mute/archive organisation book to
/// own linked devices (ratchet-sealed, own devices only on
/// receipt). Sent on every local organisation change and
/// on link approval; receivers merge per entry and never
/// echo.
pub fn sync_chat_organization_to_own_devices(
    state: &AppState,
    book: &aether_messaging::chat_organization::ChatOrganizationBook,
) {
    if own_other_devices(state).is_empty() {
        return;
    }
    let Ok(book_json) = serde_json::to_string(book) else {
        return;
    };
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncChatOrganization {
            book_json,
            updated_millis: now_millis(),
        },
    );
}

/// Self-sync the read/unread state book to own linked
/// devices (ratchet-sealed, own devices only on receipt).
/// Sent on every local read / mark-as-unread and on link
/// approval; receivers merge per entry and never echo.
pub fn sync_read_state_to_own_devices(
    state: &AppState,
    book: &aether_messaging::read_state::ReadStateBook,
) {
    if own_other_devices(state).is_empty() {
        return;
    }
    let Ok(book_json) = serde_json::to_string(book) else {
        return;
    };
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncReadState {
            book_json,
            updated_millis: now_millis(),
        },
    );
}

/// Self-sync the unread-reminder book to own linked
/// devices (ratchet-sealed, own devices only on
/// receipt). Sent on every set / cancel / read-cancel
/// and on link approval; receivers merge per entry and
/// never echo.
pub fn sync_unread_reminders_to_own_devices(
    state: &AppState,
    book: &aether_messaging::unread_reminders::UnreadReminderBook,
) {
    if own_other_devices(state).is_empty() {
        return;
    }
    let Ok(book_json) = serde_json::to_string(book) else {
        return;
    };
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncUnreadReminders {
            book_json,
            updated_millis: now_millis(),
        },
    );
}

/// Self-sync the notification-profile book to own linked
/// devices — only when the user opted in on this device
/// (`sync_snapshot` is `None` otherwise). Receivers that
/// have not opted in drop it unstored; opted-in receivers
/// merge per profile and never echo, except the one reply
/// `request_reply` asks for on opt-in enable.
pub fn sync_notification_profiles_to_own_devices(state: &AppState, request_reply: bool) {
    if own_other_devices(state).is_empty() {
        return;
    }
    let Some(book) = crate::notification_profiles_app::sync_snapshot(state) else {
        return;
    };
    let Ok(book_json) = serde_json::to_string(&book) else {
        return;
    };
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncNotificationProfiles {
            book_json,
            request_reply,
        },
    );
}

/// Per-sibling sync watermarks (Jami `KnownDeviceSync`
/// mechanism, `aether_messaging::sync_watermark`): which
/// state domains each own device is known to hold, so a
/// sibling that was offline during a change is caught up on
/// its next appearance and a current sibling is never woken
/// for sync. Local bookkeeping only, encrypted store.
fn load_watermarks(state: &AppState) -> SyncWatermarkBook {
    let mut book = state
        .store
        .get_app_state::<SyncWatermarkBook>(APP_STATE_SYNC_WATERMARKS)
        .ok()
        .flatten()
        .unwrap_or_default();
    book.sanitise();
    book
}

fn save_watermarks(state: &AppState, book: &SyncWatermarkBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_SYNC_WATERMARKS, book) {
        warn!("could not save sync watermarks: {e}");
    }
}

/// Record that `domain` changed here (or was learned from a
/// sibling): every own device is now behind on it until a
/// send to it queues successfully.
fn bump_domain(state: &AppState, domain: SyncDomain) {
    let mut book = load_watermarks(state);
    book.bump(domain);
    save_watermarks(state, &book);
}

/// A sibling sent us `domain` state: bump (a third device
/// may still lack it) and mark the sender current for the
/// new version, so catch-up never echoes it back to them.
fn note_learned_domain(state: &AppState, sender: &str, domain: SyncDomain) {
    let mut book = load_watermarks(state);
    book.bump(domain);
    let plan = book.plan(sender);
    book.mark_synced(&plan);
    save_watermarks(state, &book);
}

/// Send self-sync frames to own devices, watermark-aware.
/// With `bump`, this is a fresh change: the domain version
/// rises first, so every sibling (including one linked
/// later, or offline now) is owed it. Without `bump` this is
/// catch-up: only siblings behind on the domain are sent
/// anything — current siblings are not woken. A sibling's
/// watermark advances only when every frame queued to it;
/// no known address / full queue leaves it pending for the
/// next catch-up tick, never falsely marked delivered.
fn send_frames_domain(
    state: &AppState,
    frames: &[LinkedDeviceFrame],
    domain: Option<SyncDomain>,
    bump: bool,
) {
    if frames.is_empty() {
        return;
    }
    let mut book = load_watermarks(state);
    if bump && let Some(domain) = domain {
        book.bump(domain);
    }
    let customs: Vec<CustomFrame> = frames
        .iter()
        .filter_map(|frame| frame.to_custom_frame().ok())
        .collect();
    if customs.len() != frames.len() {
        // A frame that cannot encode must not mark anyone
        // current for state they never received.
        if bump {
            save_watermarks(state, &book);
        }
        return;
    }
    for device_id in own_other_devices(state) {
        let plan = domain.map(|_| book.plan(&device_id));
        if plan.as_ref().is_some_and(|plan| plan.is_empty()) {
            continue;
        }
        let Some(sync_conversation) = conversation_for(state, &device_id) else {
            continue;
        };
        let queued = customs
            .iter()
            .all(|custom| send_custom(state, &device_id, sync_conversation, custom.clone()));
        if queued && let Some(plan) = &plan {
            book.mark_synced(plan);
        }
    }
    save_watermarks(state, &book);
}

/// Which watermark domain a self-sync frame belongs to.
/// Message-content frames (sent/edit/delete) have no
/// snapshot to catch up from, so they are unversioned:
/// a sibling offline for one relies on the pairwise
/// mailbox copy, never on a domain resend claiming it.
fn domain_of(frame: &LinkedDeviceFrame) -> Option<SyncDomain> {
    Some(match frame {
        LinkedDeviceFrame::DeviceList { .. } => SyncDomain::DeviceList,
        LinkedDeviceFrame::SyncContact { .. } => SyncDomain::Contacts,
        LinkedDeviceFrame::SyncSearchHistory { .. } => SyncDomain::SearchHistory,
        LinkedDeviceFrame::SyncCallAnswered { .. }
        | LinkedDeviceFrame::SyncOutgoingCall { .. }
        | LinkedDeviceFrame::SyncIncomingCall { .. }
        | LinkedDeviceFrame::SyncCallHistoryDelete { .. }
        | LinkedDeviceFrame::SyncCallHistoryClear { .. } => SyncDomain::CallHistory,
        LinkedDeviceFrame::SyncDraft { .. } | LinkedDeviceFrame::SyncStoryDraft { .. } => {
            SyncDomain::Drafts
        }
        LinkedDeviceFrame::SyncPrivacySettings { .. } => SyncDomain::PrivacySettings,
        LinkedDeviceFrame::SyncChatOrganization { .. } => SyncDomain::ChatOrganization,
        LinkedDeviceFrame::SyncRead { .. }
        | LinkedDeviceFrame::SyncReadState { .. }
        | LinkedDeviceFrame::SyncUnreadReminders { .. } => SyncDomain::ReadState,
        LinkedDeviceFrame::SyncNotificationProfiles { .. } => SyncDomain::NotificationProfiles,
        LinkedDeviceFrame::LinkRequest { .. }
        | LinkedDeviceFrame::SyncSent { .. }
        | LinkedDeviceFrame::SyncEdit { .. }
        | LinkedDeviceFrame::SyncDelete { .. }
        | LinkedDeviceFrame::SyncDeleteForMe { .. } => return None,
    })
}

/// Send one self-sync frame to every own other device.
/// Domain frames bump their watermark version first, so a
/// sibling that cannot be reached now stays owed the domain
/// and catch-up resends its snapshot later.
fn sync_frame_to_own_devices(state: &AppState, frame: &LinkedDeviceFrame) {
    send_frames_domain(state, std::slice::from_ref(frame), domain_of(frame), true);
}

static LAST_CATCHUP_MILLIS: AtomicU64 = AtomicU64::new(0);
const CATCHUP_INTERVAL_MILLIS: u64 = 60_000;

/// Node-tick catch-up: resend exactly the domains some
/// sibling is behind on (offline during the change, newly
/// linked, or a send that never queued). Current siblings
/// receive nothing. Throttled; no-op with no other devices.
pub fn tick(state: &AppState) {
    let now = now_millis();
    if now.saturating_sub(LAST_CATCHUP_MILLIS.load(Ordering::SeqCst)) < CATCHUP_INTERVAL_MILLIS
        && LAST_CATCHUP_MILLIS.load(Ordering::SeqCst) != 0
    {
        return;
    }
    LAST_CATCHUP_MILLIS.store(now, Ordering::SeqCst);
    let devices = own_other_devices(state);
    if devices.is_empty() {
        return;
    }
    let mut book = load_watermarks(state);
    if book.retain_devices(devices.iter().map(String::as_str)) > 0 {
        save_watermarks(state, &book);
    }
    let pending = book.pending_devices(devices.iter().map(String::as_str));
    if pending.is_empty() {
        return;
    }
    let mut needed: Vec<SyncDomain> = Vec::new();
    for device_id in &pending {
        for domain in book.needs_sync(device_id) {
            if !needed.contains(&domain) {
                needed.push(domain);
            }
        }
    }
    info!(
        "own-device sync catch-up: {} sibling(s) behind on {:?}",
        pending.len(),
        needed.iter().map(|d| d.as_str()).collect::<Vec<_>>()
    );
    for domain in needed {
        resend_domain_snapshot(state, domain);
    }
}

/// Rebuild and resend one domain's snapshot, catch-up style
/// (no version bump; only behind siblings are sent to).
fn resend_domain_snapshot(state: &AppState, domain: SyncDomain) {
    match domain {
        SyncDomain::Contacts => {
            let peer_ids: Vec<String> = state.contact_book.lock().map_or_default(|book| {
                let mut ids = book.accepted_peers();
                for entry in book
                    .pending_incoming()
                    .into_iter()
                    .chain(book.pending_outgoing())
                {
                    if !ids.contains(&entry.peer_id) {
                        ids.push(entry.peer_id.clone());
                    }
                }
                ids
            });
            let frames: Vec<LinkedDeviceFrame> = peer_ids
                .iter()
                .filter_map(|peer_id| {
                    state
                        .contact_book
                        .lock()
                        .ok()
                        .and_then(|book| book.get(peer_id).cloned())
                        .map(|entry| LinkedDeviceFrame::SyncContact { entry })
                })
                .collect();
            send_frames_domain(state, &frames, Some(domain), false);
        }
        SyncDomain::CallHistory => {
            let mut frames = Vec::new();
            let (tombstones, cleared_before_millis) =
                crate::calls_app::call_history_deletions(state);
            if cleared_before_millis > 0 {
                frames.push(LinkedDeviceFrame::SyncCallHistoryClear {
                    cleared_millis: cleared_before_millis,
                });
            }
            for tombstone in tombstones {
                frames.push(LinkedDeviceFrame::SyncCallHistoryDelete { tombstone });
            }
            for record in crate::calls_app::outgoing_records(state) {
                frames.push(LinkedDeviceFrame::SyncOutgoingCall { record });
            }
            for record in crate::calls_app::incoming_records(state) {
                frames.push(LinkedDeviceFrame::SyncIncomingCall { record });
            }
            send_frames_domain(state, &frames, Some(domain), false);
        }
        SyncDomain::Drafts => {
            let mut frames: Vec<LinkedDeviceFrame> =
                aether_messaging::drafts::list_drafts(&state.store).map_or_default(|drafts| {
                    drafts
                        .iter()
                        .map(|draft| draft_frame(state, draft))
                        .collect()
                });
            if let Some(mut draft) = crate::stories_app::load_story_draft(&state.store) {
                frames.push(LinkedDeviceFrame::SyncStoryDraft {
                    body: std::mem::take(&mut draft.body),
                    color_index: draft.color_index,
                    media: draft.media.take(),
                    updated_millis: draft.updated_millis,
                });
            }
            send_frames_domain(state, &frames, Some(domain), false);
        }
        SyncDomain::SearchHistory => {
            let book = crate::search_history_app::load(&state.store);
            if let Ok(book_json) = serde_json::to_string(&book) {
                send_frames_domain(
                    state,
                    &[LinkedDeviceFrame::SyncSearchHistory {
                        book_json,
                        updated_millis: now_millis(),
                    }],
                    Some(domain),
                    false,
                );
            }
        }
        SyncDomain::PrivacySettings => {
            send_frames_domain(
                state,
                &[LinkedDeviceFrame::SyncPrivacySettings {
                    settings: crate::privacy_settings_app::snapshot(state),
                    updated_millis: crate::privacy_settings_app::updated_millis(state),
                }],
                Some(domain),
                false,
            );
        }
        SyncDomain::ChatOrganization => {
            let book = crate::chat_organization_app::snapshot_for_link(state);
            if let Ok(book_json) = serde_json::to_string(&book) {
                send_frames_domain(
                    state,
                    &[LinkedDeviceFrame::SyncChatOrganization {
                        book_json,
                        updated_millis: now_millis(),
                    }],
                    Some(domain),
                    false,
                );
            }
        }
        SyncDomain::ReadState => {
            let book = crate::read_state_app::snapshot_for_link(state);
            if let Ok(book_json) = serde_json::to_string(&book) {
                send_frames_domain(
                    state,
                    &[LinkedDeviceFrame::SyncReadState {
                        book_json,
                        updated_millis: now_millis(),
                    }],
                    Some(domain),
                    false,
                );
            }
            let reminders = crate::unread_reminder_app::snapshot_for_link(state);
            if let Ok(book_json) = serde_json::to_string(&reminders) {
                send_frames_domain(
                    state,
                    &[LinkedDeviceFrame::SyncUnreadReminders {
                        book_json,
                        updated_millis: now_millis(),
                    }],
                    Some(domain),
                    false,
                );
            }
        }
        SyncDomain::NotificationProfiles => {
            if let Some(book) = crate::notification_profiles_app::sync_snapshot(state)
                && let Ok(book_json) = serde_json::to_string(&book)
            {
                send_frames_domain(
                    state,
                    &[LinkedDeviceFrame::SyncNotificationProfiles {
                        book_json,
                        request_reply: false,
                    }],
                    Some(domain),
                    false,
                );
            }
        }
        SyncDomain::DeviceList => {
            if let Some(book) = load_book(state) {
                send_frames_domain(
                    state,
                    &[LinkedDeviceFrame::DeviceList { list: book.list }],
                    Some(domain),
                    false,
                );
            }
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
    let media_id = record.and_then(|record| record.media_id.clone());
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
        (Some(PendingSync::Delete { .. }), PendingSync::DeleteForMe { .. }) => true,
        (Some(PendingSync::DeleteForMe { .. } | PendingSync::Delete { .. }), _) => false,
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
            let _ = state.session.drop_queued(id);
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
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn handle_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &CustomFrame,
) -> bool {
    let Some(frame) = LinkedDeviceFrame::from_custom_frame(custom) else {
        return false;
    };
    // Watermark: state learned from a sibling bumps its
    // domain (a third device may lack it) with the sender
    // marked current, so catch-up forwards it onwards
    // without echoing it back. Only own devices count.
    if let Some(domain) = domain_of(&frame)
        && own_other_devices(state).iter().any(|id| id == peer)
    {
        note_learned_domain(state, peer, domain);
    }
    // Borrow-match: `LinkedDeviceFrame` impls `Drop` (zeroizes
    // sync bodies / book_json), so fields cannot move out of it.
    // Clone only where an owned value is required; `frame` still
    // drops (and zeroizes) at the end of dispatch.
    match &frame {
        LinkedDeviceFrame::LinkRequest { device, code_hash } => {
            // Authenticated sender must be the requesting device.
            if device.device_id != peer {
                warn!("link request from {peer} naming another device; dropped");
                return true;
            }
            let Some(mut book) = load_book(state) else {
                return true;
            };
            match book.present_code(device.clone(), code_hash, now_millis()) {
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
                if book.apply_remote_list(list.clone(), &identity.signing_public()) {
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
                if apply_peer_list(&mut lists, list.clone()) {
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
            if !dedupe.first_time(message_id) {
                return true;
            }
            let _ = state.store.put_app_state(APP_STATE_SYNC_DEDUPE, &dedupe);
            let record = MessageRecord {
                id: message_id.clone(),
                conversation_id: conversation_id.clone(),
                sender_id: state.local_peer_id.clone(),
                kind: "text".to_string(),
                body: body.clone(),
                reply_to: reply_to.clone(),
                media_id: None,
                sent_millis: *sent_at_millis,
                status: "sent".to_string(),
                edited_millis: None,
                forwarded_from: forwarded_from.clone(),
                expires_at_millis: *expires_at_millis,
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
            apply_sync_edit(state, weak, message_id, new_body.clone(), *edited_millis);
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
            apply_sync_delete(state, weak, message_id, *deleted_millis);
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
            apply_sync_delete_for_me(state, weak, conversation_id, message_id, *deleted_millis);
        }
        LinkedDeviceFrame::SyncRead {
            conversation_id,
            read_up_to_millis,
        } => {
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-read from non-own device {peer}; dropped");
                return true;
            }
            if let Ok(id) = Uuid::parse_str(conversation_id) {
                // Legacy frame (older build): raw local id,
                // but honour the read-up-to time so messages
                // that arrived after that read stay unread.
                // No echo either way.
                crate::read_state_app::apply_legacy_sync_read(state, id, *read_up_to_millis);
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
        LinkedDeviceFrame::SyncSearchHistory {
            book_json,
            updated_millis: _,
        } => {
            // Own devices only: search terms are sensitive,
            // and a peer planting searches on our devices
            // would be a privacy/tamper hole.
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-search-history from non-own device {peer}; dropped");
                return true;
            }
            let Ok(remote) =
                serde_json::from_str::<crate::search_history_app::SearchHistoryBook>(book_json)
            else {
                warn!("sync-search-history malformed book; dropped");
                return true;
            };
            let mut book = crate::search_history_app::load(&state.store);
            if book.merge_synced(&remote) {
                crate::search_history_app::persist(&state.store, &book);
                // No echo: applying a snapshot never sends
                // one back (merge is idempotent anyway).
                refresh_ui(state, weak);
            }
        }
        LinkedDeviceFrame::SyncCallAnswered {
            call_id,
            peer_id,
            display_name,
            group_id,
            media,
            started_millis,
            answered_millis,
        } => {
            // Own devices only: a peer sending this could
            // otherwise silence our ring and rewrite our
            // call history.
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-call-answered from non-own device {peer}; dropped");
                return true;
            }
            let (Ok(call_id), group_id) = (
                Uuid::parse_str(call_id),
                group_id.as_deref().map(Uuid::parse_str).transpose(),
            ) else {
                warn!("sync-call-answered with malformed ids; dropped");
                return true;
            };
            let Ok(group_id) = group_id else {
                warn!("sync-call-answered with malformed group id; dropped");
                return true;
            };
            if peer_id.is_empty() || *answered_millis == 0 {
                warn!("sync-call-answered with empty peer/time; dropped");
                return true;
            }
            // Cancel our ring for this call without telling
            // the caller anything: they are already talking
            // to our sibling, and a Hangup/Decline from here
            // must never reach the winning call. Group
            // invite slots clear by shared call id; a 1:1
            // offer clears by canonical caller identity.
            let mut was_ringing = false;
            if let Ok(mut manager) = state.group_call.lock() {
                if manager
                    .pending_invite()
                    .is_some_and(|invite| invite.call_id == call_id)
                {
                    manager.decline_invite();
                    was_ringing = true;
                } else if manager
                    .waiting_invite()
                    .is_some_and(|invite| invite.call_id == call_id)
                {
                    manager.decline_waiting_invite();
                }
            }
            if !was_ringing {
                let canonical = state.session.canonical_identity(peer_id);
                let pending_match = state.pending_call_offer.lock().is_ok_and(|guard| {
                    guard.as_ref().is_some_and(|offer| {
                        state.session.canonical_identity(&offer.peer_id) == canonical
                    })
                });
                if pending_match {
                    if let Ok(mut guard) = state.pending_call_offer.lock() {
                        *guard = None;
                    }
                    was_ringing = true;
                } else {
                    let waiting_match = state.waiting_call_offer.lock().is_ok_and(|guard| {
                        guard.as_ref().is_some_and(|offer| {
                            state.session.canonical_identity(&offer.peer_id) == canonical
                        })
                    });
                    if waiting_match && let Ok(mut guard) = state.waiting_call_offer.lock() {
                        *guard = None;
                    }
                }
                if was_ringing {
                    crate::clear_early_ice(state, peer_id);
                }
            }
            if was_ringing {
                state.push.ringtone().stop_ringing();
            }
            let event = aether_messaging::call_history::AnsweredElsewhereEvent {
                call_id,
                peer_id: peer_id.clone(),
                display_name: display_name.clone(),
                group_id,
                media: *media,
                started_millis: *started_millis,
                answered_millis: *answered_millis,
            };
            let changed = crate::calls_app::apply_answered_elsewhere(state, &event);
            crate::push::sync_incoming_call_notification(state);
            if changed || was_ringing {
                info!("incoming call answered on another own device; ring/history settled");
            }
            // Call screen + Calls tab repaint: the ringing
            // panel must clear and the row must read
            // answered-elsewhere, not missed.
            let weak = weak.clone();
            let state = state.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    crate::sync_call_ui(&app, &state);
                    crate::calls_app::refresh_calls(&app, &state);
                }
            });
        }
        LinkedDeviceFrame::SyncOutgoingCall { record } => {
            // Own devices only: a peer sending this could
            // otherwise plant call history (who we called,
            // when, for how long) on our devices.
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-outgoing-call from non-own device {peer}; dropped");
                return true;
            }
            // Validation + dedupe live in the core book
            // (outgoing-only outcomes, plausible times,
            // exact-id identity, never downgrade). No echo.
            if crate::calls_app::apply_synced_outgoing(state, record) {
                info!("outgoing call history synced from own device {peer}");
                let weak = weak.clone();
                let state = state.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade() {
                        crate::calls_app::refresh_calls(&app, &state);
                    }
                });
            }
        }
        LinkedDeviceFrame::SyncIncomingCall { record } => {
            // Own devices only: a peer sending this could
            // otherwise plant missed-call rows and badge
            // state on our devices.
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-incoming-call from non-own device {peer}; dropped");
                return true;
            }
            // Validation + merge live in the core book
            // (incoming-only outcomes, plausible times,
            // per-device-id matching, outcome rank, seen
            // only towards seen, deleted stays deleted).
            // No echo, no missed-call notification for a
            // synced row — the badge is the signal here.
            if crate::calls_app::apply_synced_incoming(state, record) {
                info!("incoming call history synced from own device {peer}");
                let weak = weak.clone();
                let state = state.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade() {
                        crate::calls_app::refresh_calls(&app, &state);
                    }
                });
            }
        }
        LinkedDeviceFrame::SyncCallHistoryDelete { tombstone } => {
            // Own devices only: a peer sending this could
            // otherwise erase our call history.
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-call-history-delete from non-own device {peer}; dropped");
                return true;
            }
            if crate::calls_app::apply_synced_call_delete(state, tombstone) {
                info!("call history deletion synced from own device {peer}");
                let weak = weak.clone();
                let state = state.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade() {
                        crate::calls_app::refresh_calls(&app, &state);
                    }
                });
            }
        }
        LinkedDeviceFrame::SyncCallHistoryClear { cleared_millis } => {
            // Own devices only, same reason as delete.
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-call-history-clear from non-own device {peer}; dropped");
                return true;
            }
            if *cleared_millis == 0 {
                warn!("sync-call-history-clear with zero time; dropped");
                return true;
            }
            if crate::calls_app::apply_synced_call_clear(state, *cleared_millis) {
                info!("call history clear synced from own device {peer}");
                let weak = weak.clone();
                let state = state.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade() {
                        crate::calls_app::refresh_calls(&app, &state);
                    }
                });
            }
        }
        LinkedDeviceFrame::SyncDraft {
            conversation_id,
            conversation_kind,
            peer_id,
            body,
            updated_millis,
        } => {
            // Own devices only: a peer sending this could
            // otherwise plant unsent text in our composer
            // (or erase a draft we are writing).
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-draft from non-own device {peer}; dropped");
                return true;
            }
            let Ok(sender_conversation) = Uuid::parse_str(conversation_id) else {
                warn!("sync-draft with malformed conversation id; dropped");
                return true;
            };
            if *updated_millis == 0
                || !matches!(
                    conversation_kind.as_str(),
                    "direct" | "group" | "channel" | "saved"
                )
            {
                warn!("sync-draft with bad kind/time; dropped");
                return true;
            }
            // Resolve to this device's conversation row:
            // saved messages have one row per device under
            // different ids, and a direct chat may too, so
            // those map by identity; group/channel ids are
            // shared and key the draft row directly, even
            // before this device joins (the draft waits).
            let resolved = if conversation_kind.as_str() == "saved" {
                match aether_messaging::saved::ensure_saved_conversation(
                    &state.store,
                    &state.local_peer_id,
                ) {
                    Ok(conversation) => Uuid::parse_str(&conversation.id).ok(),
                    Err(_) => None,
                }
            } else if let Ok(Some(existing)) = state.store.get_conversation(conversation_id) {
                if existing.is_saved_messages {
                    warn!("sync-draft kind mismatch for saved chat; dropped");
                    return true;
                }
                Some(sender_conversation)
            } else if conversation_kind.as_str() == "direct" {
                match peer_id.as_deref().filter(|peer| !peer.is_empty()) {
                    Some(peer_id) => {
                        let canonical = state.session.canonical_identity(peer_id);
                        let local = state.store.list_conversations().ok().and_then(|rows| {
                            rows.into_iter()
                                .find(|row| {
                                    row.kind == "direct"
                                        && !row.is_saved_messages
                                        && row.members.iter().any(|member| {
                                            state.session.canonical_identity(member) == canonical
                                        })
                                })
                                .and_then(|row| Uuid::parse_str(&row.id).ok())
                        });
                        if local.is_none() {
                            // No local row yet: create it under
                            // the sender's id so opening the
                            // chat finds this draft.
                            crate::ensure_conversation(state, conversation_id, peer_id);
                        }
                        Some(local.unwrap_or(sender_conversation))
                    }
                    // Direct chat with our own identity (no
                    // other side to name): key on the id.
                    None => Some(sender_conversation),
                }
            } else {
                Some(sender_conversation)
            };
            let Some(resolved) = resolved else {
                warn!("sync-draft could not resolve conversation; dropped");
                return true;
            };
            match aether_messaging::drafts::apply_synced_draft(
                &state.store,
                resolved,
                body,
                *updated_millis,
            ) {
                Ok(true) => {
                    // Owned copy for the 'static UI closure below;
                    // the frame's own body still zeroizes on drop.
                    let body = body.clone();
                    // No echo: applying a draft never sends
                    // one back. If that chat is open here
                    // (and the composer is not holding an
                    // edit), the synced text replaces the
                    // composer live — including clearing it
                    // after a send on the sibling.
                    let weak = weak.clone();
                    let state = state.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = weak.upgrade() {
                            refresh(&app, &state);
                            crate::refresh_chat_list_only(&app, &state);
                            let is_current = state
                                .current_conversation
                                .lock()
                                .ok()
                                .and_then(|guard| *guard)
                                == Some(resolved);
                            let editing = state
                                .editing_message_id
                                .lock()
                                .is_ok_and(|guard| guard.is_some());
                            if is_current && !editing {
                                app.set_composer_sendable(!body.trim().is_empty());
                                app.set_message_input(SharedString::from(body));
                            }
                        }
                    });
                }
                Ok(false) => {}
                Err(e) => warn!("could not apply synced draft: {e}"),
            }
        }
        LinkedDeviceFrame::SyncStoryDraft {
            body,
            color_index,
            media,
            updated_millis,
        } => {
            // Own devices only: a peer sending this could
            // otherwise plant unsent text in our story
            // composer (or erase a story we are writing).
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-story-draft from non-own device {peer}; dropped");
                return true;
            }
            if *updated_millis == 0 {
                warn!("sync-story-draft with zero time; dropped");
                return true;
            }
            let incoming = aether_messaging::drafts::StoryDraft {
                body: body.clone(),
                color_index: *color_index,
                media: media.clone(),
                updated_millis: *updated_millis,
            };
            // No echo: applying a story draft never sends
            // one back. If the composer is open here, the
            // synced text/colour replaces it live —
            // including clearing after a post on the
            // sibling.
            if crate::stories_app::apply_synced_story_draft(state, &incoming).is_some() {
                let weak = weak.clone();
                let state = state.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade()
                        && app.get_story_composer_visible()
                    {
                        crate::stories_app::restore_story_draft(&app, &state);
                    }
                });
            }
        }
        LinkedDeviceFrame::SyncPrivacySettings {
            settings,
            updated_millis,
        } => {
            // Own devices only: a peer sending this could
            // otherwise weaken our privacy choices or turn
            // always-relay off and expose our IP in calls.
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-privacy-settings from non-own device {peer}; dropped");
                return true;
            }
            if crate::privacy_settings_app::apply_synced(state, weak, settings, *updated_millis) {
                info!("privacy settings synced from own device {peer}");
            }
        }
        LinkedDeviceFrame::SyncChatOrganization {
            book_json,
            updated_millis: _,
        } => {
            // Own devices only: a peer sending this could
            // otherwise reorganise our chat list, silence
            // chats, or archive them away.
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-chat-organization from non-own device {peer}; dropped");
                return true;
            }
            let Ok(remote) = serde_json::from_str::<
                aether_messaging::chat_organization::ChatOrganizationBook,
            >(book_json) else {
                warn!("sync-chat-organization malformed book; dropped");
                return true;
            };
            if crate::chat_organization_app::apply_synced(state, &remote) {
                info!("chat organisation synced from own device {peer}");
                // Folders/mute/archive change the chat list
                // and folder tabs, not just previews.
                let weak = weak.clone();
                let state = state.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade() {
                        crate::refresh_chats(&app, &state);
                    }
                });
            }
        }
        LinkedDeviceFrame::SyncReadState {
            book_json,
            updated_millis: _,
        } => {
            // Own devices only: a peer sending this could
            // otherwise clear our badges or mark chats
            // unread on our devices.
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-read-state from non-own device {peer}; dropped");
                return true;
            }
            let Ok(remote) =
                serde_json::from_str::<aether_messaging::read_state::ReadStateBook>(book_json)
            else {
                warn!("sync-read-state malformed book; dropped");
                return true;
            };
            if crate::read_state_app::apply_synced(state, &remote) {
                info!("read state synced from own device {peer}");
            }
            refresh_ui(state, weak);
        }
        LinkedDeviceFrame::SyncUnreadReminders {
            book_json,
            updated_millis: _,
        } => {
            // Own devices only: a peer sending this could
            // otherwise plant reminder notifications on
            // our devices or cancel real ones.
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-unread-reminders from non-own device {peer}; dropped");
                return true;
            }
            let Ok(remote) = serde_json::from_str::<
                aether_messaging::unread_reminders::UnreadReminderBook,
            >(book_json) else {
                warn!("sync-unread-reminders malformed book; dropped");
                return true;
            };
            if crate::unread_reminder_app::apply_synced(state, &remote) {
                info!("unread reminders synced from own device {peer}");
            }
            refresh_ui(state, weak);
        }
        LinkedDeviceFrame::SyncNotificationProfiles {
            book_json,
            request_reply,
        } => {
            // Own devices only, and only when the user
            // opted in here too: a peer (or a sibling this
            // device never agreed to sync with) must not
            // silence our notifications and calls.
            if !own_other_devices(state).iter().any(|id| id == peer) {
                warn!("sync-notification-profiles from non-own device {peer}; dropped");
                return true;
            }
            let Ok(remote) = serde_json::from_str::<
                aether_messaging::notification_profiles::NotificationProfileSyncBook,
            >(book_json) else {
                warn!("sync-notification-profiles malformed book; dropped");
                return true;
            };
            if crate::notification_profiles_app::apply_synced(state, &remote) {
                info!("notification profiles synced from own device {peer}");
                let weak = weak.clone();
                let state_clone = state.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade() {
                        crate::notification_profiles_app::refresh_profiles_ui(&app, &state_clone);
                    }
                });
                if *request_reply {
                    // The one sanctioned echo: a device that
                    // just opted in converges with our merged
                    // book now. Our reply never asks again.
                    sync_notification_profiles_to_own_devices(state, false);
                }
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
            fingerprint: String::new(),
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
        assert_eq!(fan_out_targets("me", None, "me").len(), 0);
    }

    #[test]
    fn revoked_device_cannot_replay_old_peer_list() {
        let identity = Identity::generate();
        // seq 2: primary + tablet. seq 3: tablet revoked.
        let with_tablet = SignedDeviceList::sign(
            &identity,
            2,
            vec![record("peer", true), record("peer-tab", false)],
        );
        let revoked = SignedDeviceList::sign(&identity, 3, vec![record("peer", true)]);
        let mut lists = HashMap::new();
        assert!(apply_peer_list(&mut lists, with_tablet.clone()));
        assert!(apply_peer_list(&mut lists, revoked));
        // The revoked tablet replays the seq-2 list it still
        // holds: refused, and it resolves to no current list.
        assert!(!apply_peer_list(&mut lists, with_tablet));
        assert!(best_peer_list(&lists, "peer-tab").is_none());
        assert_eq!(best_peer_list(&lists, "peer").unwrap().seq, 3);
        // Legacy sender-keyed store: seq-3 list under the
        // primary, stale seq-2 under the tablet. The tablet
        // still gets no alias/fan-out list, and a seq-4 list
        // relayed by anyone prunes the legacy entry.
        let mut legacy = HashMap::new();
        legacy.insert(
            "peer".to_string(),
            SignedDeviceList::sign(&identity, 3, vec![record("peer", true)]),
        );
        legacy.insert(
            "peer-tab".to_string(),
            SignedDeviceList::sign(
                &identity,
                2,
                vec![record("peer", true), record("peer-tab", false)],
            ),
        );
        assert!(best_peer_list(&legacy, "peer-tab").is_none());
        assert!(apply_peer_list(
            &mut legacy,
            SignedDeviceList::sign(
                &identity,
                4,
                vec![record("peer", true), record("peer-desk", false)],
            ),
        ));
        assert_eq!(legacy.len(), 1);
        assert!(legacy.contains_key("peer"));
        assert_eq!(
            fan_out_targets("peer-desk", best_peer_list(&legacy, "peer-desk"), "me"),
            vec!["peer-desk".to_string(), "peer".to_string()]
        );
    }
}
