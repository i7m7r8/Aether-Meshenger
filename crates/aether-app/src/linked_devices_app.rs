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
    ContactTombstones, ConversationInfoSync, DeviceRecord, DeviceRole, LinkRefusal,
    LinkedDeviceBook, LinkedDeviceFrame, MetadataBook, SignedDeviceList, SyncDedupe,
    link_qr_payload, merge_conversation_infos, parse_link_qr_payload,
};
use aether_messaging::sync_watermark::{
    SyncClass, SyncDomain, SyncTriggerBook, SyncWatermarkBook, TriggerDecision,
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
const APP_STATE_REVOKED_DEVICES: &str = "linked_revoked_devices";
const APP_STATE_SYNC_WATERMARKS: &str = "linked_sync_watermarks";
// slice5: secondary sync state, encrypted store only.
const APP_STATE_CONTACT_TOMBSTONES: &str = "linked_contact_tombstones";
const APP_STATE_CONVERSATION_INFOS: &str = "linked_conversation_infos";
const APP_STATE_METADATA_BOOK: &str = "linked_metadata_book";
const APP_STATE_SYNC_TRIGGERS: &str = "linked_sync_triggers";
const APP_STATE_BUNDLE_PROGRESS: &str = "linked_bundle_progress";
const APP_STATE_TRUST_SNAPSHOT_VERSIONS: &str = "linked_trust_snapshot_versions";

/// In-memory link code for QR/countdown display. The book
/// stores only its hash; the code itself is never
/// persisted, so a restart hides the QR (begin again).
static LINK_CODE_DISPLAY: std::sync::Mutex<Option<(String, u64)>> = std::sync::Mutex::new(None);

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

/// Load the book. Only a genuinely absent book (fresh
/// install) creates a primary list; a corrupt or
/// inconsistent book fails closed (`None`) and is never
/// overwritten — see slice5 note inside.
pub fn load_book(state: &AppState) -> Option<LinkedDeviceBook> {
    // slice5: fail closed. A corrupt/inconsistent book is
    // NOT silently replaced by a fresh self-primary list
    // (that would resurrect a revoked secondary as its
    // own primary and destroy the evidence). Only a
    // genuinely absent book (fresh install) creates one.
    match state
        .store
        .get_app_state::<LinkedDeviceBook>(APP_STATE_LINKED_DEVICES)
    {
        Ok(Some(mut book)) => {
            if book.own_device_id.is_empty() {
                book.own_device_id.clone_from(&state.local_peer_id);
            }
            // slice5: full verification, not just shape —
            // held list signature under own identity
            // (primary) or pinned primary key (secondary),
            // fingerprint bindings, role/list consistency.
            // A tampered-but-parseable book fails closed.
            let own_public = if let Ok(identity) = state.identity.identity() {
                Some(identity.to_public_identity())
            } else {
                None
            };
            if !book.verify_persisted(
                &state.local_peer_id,
                &state.fingerprint,
                own_public.as_ref(),
            ) {
                warn!(
                    "linked-device book inconsistent/unverified for this device; failing closed (no sync, no re-primary)"
                );
                return None;
            }
            Some(book)
        }
        Ok(None) => {
            let identity = state.identity.identity().ok()?;
            let book = LinkedDeviceBook::new_primary(&identity, own_record(state));
            save_book(state, &book);
            Some(book)
        }
        Err(e) => {
            warn!("linked-device book corrupt ({e}); failing closed, not re-creating primary");
            None
        }
    }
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
        // slice5: honest label — this is corrupt/inconsistent
        // linked-device state locked fail-closed, not an
        // identity load failure.
        return (
            "Linked devices locked: saved device state is corrupt or belongs to another device. Sync is off; restore from backup or reset this device.".into(),
            "লিংক করা ডিভাইস বন্ধ: সংরক্ষিত ডিভাইসের তথ্য নষ্ট অথবা অন্য ডিভাইসের। সিঙ্ক বন্ধ আছে; ব্যাকআপ থেকে ফিরিয়ে আনুন অথবা এই ডিভাইস রিসেট করুন।".into(),
        );
    };
    let now = now_millis();
    // slice5: secondary states are stated honestly.
    if let DeviceRole::Secondary { primary_id, .. } = &book.role {
        return secondary_status_text(state, &book, primary_id);
    }
    let count = book.list.devices.len();
    let (english_extra, bangla_extra) = primary_status_extra(&book, now);
    let english = format!(
        "{count} devices linked, no fixed limit{english_extra} No server: a new device links only with the code shown here plus your approval, and peers learn the signed list from you."
    );
    let bangla = format!(
        "{count}টি ডিভাইস লিংক করা, কোনো নির্দিষ্ট সীমা নেই{bangla_extra} কোনো সার্ভার নেই: নতুন ডিভাইস শুধু এখানে দেখানো কোড ও আপনার অনুমোদনেই লিংক হবে, আর স্বাক্ষরিত তালিকা যোগাযোগরা আপনার কাছ থেকেই জানবে।"
    );
    (english, bangla)
}

/// Secondary-device status lines (revoked / waiting / linked).
fn secondary_status_text(
    state: &AppState,
    book: &LinkedDeviceBook,
    primary_id: &str,
) -> (String, String) {
    let short: String = primary_id.chars().take(12).collect();
    if book.is_revoked() {
        return (
            format!(
                "This device was removed by the primary ({short}…). It no longer syncs; link again or leave to use it standalone."
            ),
            format!(
                "প্রধান ডিভাইস ({short}…) এই ডিভাইসটি সরিয়ে দিয়েছে। এটি আর সিঙ্ক হবে না; আবার লিংক করুন অথবা আলাদাভাবে ব্যবহার করতে ছেড়ে দিন।"
            ),
        );
    }
    if !book.is_linked() {
        let (note_en, note_bangla) = waiting_note_text(state, book, primary_id);
        return (
            format!(
                "Waiting for approval on the primary device ({short}…). This device is not linked yet and receives no sync until the primary approves.{note_en}"
            ),
            format!(
                "প্রধান ডিভাইসে ({short}…) অনুমোদনের অপেক্ষায়। এই ডিভাইস এখনো লিংক হয়নি; প্রধান অনুমোদন না দিলে কোনো সিঙ্ক পাবে না।{note_bangla}"
            ),
        );
    }
    let (progress_en, progress_bangla) = bundle_progress_text(state);
    let count = book.list.devices.len();
    (
        format!(
            "Linked to primary {short}… — {count} devices. Sync is direct between your devices; no server.{progress_en}"
        ),
        format!(
            "প্রধান ডিভাইস {short}…-এর সঙ্গে লিংক করা — {count}টি ডিভাইস। সিঙ্ক আপনার ডিভাইসগুলোর মধ্যে সরাসরি হয়; কোনো সার্ভার নেই।{progress_bangla}"
        ),
    )
}

/// slice5: TOFU confirm detail while waiting for approval —
/// show the pinned primary fingerprint prefix to compare with
/// the primary device, or state the pin happens on the first
/// verified list. An invite-pinned expected fingerprint is
/// the confirm target when present.
fn waiting_note_text(
    state: &AppState,
    book: &LinkedDeviceBook,
    primary_id: &str,
) -> (String, String) {
    if let Some(expected) = state.expected_fingerprint(primary_id) {
        let fp: String = expected.chars().take(16).collect();
        return (
            format!(
                " Invite fingerprint starts {fp}… — the primary identity must match it or linking is refused."
            ),
            format!(
                " আমন্ত্রণের fingerprint শুরু {fp}… দিয়ে — প্রধান পরিচয় এর সঙ্গে না মিললে লিংক প্রত্যাখ্যান করা হবে।"
            ),
        );
    }
    if let DeviceRole::Secondary {
        primary_public: Some(public),
        ..
    } = &book.role
    {
        let fp: String = public.fingerprint().chars().take(16).collect();
        return (
            format!(
                " Primary fingerprint starts {fp}… — check it matches the primary device before approving there."
            ),
            format!(" প্রধান ডিভাইসের fingerprint শুরু {fp}… দিয়ে — সেখানে অনুমোদনের আগে মিলিয়ে নিন।"),
        );
    }
    (
        " The primary identity will be pinned from the first verified signed list; compare its fingerprint afterwards.".to_string(),
        " প্রধান পরিচয় প্রথম যাচাই করা স্বাক্ষরিত তালিকা থেকে পিন হবে; পরে fingerprint মিলিয়ে নিন।".to_string(),
    )
}

/// slice5: primary approve confirm detail + expiry countdown.
fn primary_status_extra(book: &LinkedDeviceBook, now: u64) -> (String, String) {
    let Some(pending) = &book.pending else {
        return (String::new(), String::new());
    };
    let secs = pending.expires_at_millis.saturating_sub(now) / 1_000;
    if let Some(req) = &pending.requesting {
        let short: String = req.device_id.chars().take(12).collect();
        // slice5: fingerprint confirm detail — the approver
        // compares this prefix with the new device's own
        // fingerprint before approving.
        let fp: String = req.fingerprint.chars().take(16).collect();
        let (fp_en, fp_bangla) = if fp.is_empty() {
            (String::new(), String::new())
        } else {
            (
                format!(" Fingerprint starts {fp}… — check it matches that device."),
                format!(" Fingerprint শুরু {fp}… দিয়ে — ওই ডিভাইসের সঙ্গে মিলিয়ে নিন।"),
            )
        };
        let name = &req.name;
        let platform = &req.platform;
        return (
            format!(" · Approve {name} ({platform}, {short}…)?{fp_en} Code expires in {secs}s."),
            format!(
                " · {name} ({platform}, {short}…) অনুমোদন করবেন?{fp_bangla} কোডের মেয়াদ {secs} সেকেন্ড।"
            ),
        );
    }
    if secs > 0 {
        return (
            format!(" · Link code expires in {secs}s."),
            format!(" · লিংক কোডের মেয়াদ {secs} সেকেন্ড।"),
        );
    }
    (String::new(), String::new())
}

/// slice5: initial-sync progress: (bundle id, unique
/// frame indices received, total frames, complete).
/// Only tagged `SyncBundleFrame`s count — ordinary sync
/// traffic between begin/end must not inflate progress.
type BundleProgress = (String, Vec<u32>, u32, bool);

fn load_bundle_progress(state: &AppState) -> Option<BundleProgress> {
    state
        .store
        .get_app_state::<BundleProgress>(APP_STATE_BUNDLE_PROGRESS)
        .ok()
        .flatten()
}

fn save_bundle_progress(state: &AppState, progress: &BundleProgress) {
    let _ = state
        .store
        .put_app_state(APP_STATE_BUNDLE_PROGRESS, progress);
}

/// Begin (or replayed begin) for a bundle. A replayed
/// begin for the open bundle keeps the seen set; a new
/// bundle resets it.
fn bundle_begin(held: Option<BundleProgress>, bundle_id: &str, total: u32) -> BundleProgress {
    if let Some((id, seen, held_total, _)) = held
        && id == bundle_id
        && held_total == total
    {
        (id, seen, total, false)
    } else {
        (bundle_id.to_string(), Vec::new(), total, false)
    }
}

/// Note one tagged bundle frame. `None` when it does not
/// belong to the open bundle or its index is out of
/// range; duplicates count once.
fn bundle_note(
    held: Option<BundleProgress>,
    bundle_id: &str,
    index: u32,
) -> Option<BundleProgress> {
    let (id, mut seen, total, done) = held?;
    if id != bundle_id || index >= total {
        return None;
    }
    if !seen.contains(&index) {
        seen.push(index);
    }
    Some((id, seen, total, done))
}

/// End for the open bundle: complete only when every
/// index was actually received; a short bundle stays
/// visibly incomplete.
fn bundle_end(held: Option<BundleProgress>, bundle_id: &str) -> Option<BundleProgress> {
    let (id, seen, total, _) = held?;
    if id != bundle_id {
        return None;
    }
    let complete = total > 0 && u32::try_from(seen.len()).unwrap_or(u32::MAX) >= total;
    Some((id, seen, total, complete))
}

/// slice5: initial-sync progress line, from bundle frames.
fn bundle_progress_text(state: &AppState) -> (String, String) {
    match load_bundle_progress(state) {
        Some((_, seen, total, false)) if total > 0 => {
            let received = seen.len();
            (
                format!(" Initial sync: {received}/{total} frames received."),
                format!(" প্রাথমিক সিঙ্ক: {received}/{total} ফ্রেম পাওয়া গেছে।"),
            )
        }
        Some((_, _, _, true)) => (
            " Initial sync complete.".to_string(),
            " প্রাথমিক সিঙ্ক সম্পূর্ণ।".to_string(),
        ),
        _ => (String::new(), String::new()),
    }
}

/// slice5: relative last-active label (EN, BN).
fn last_active_label(state: &AppState, millis: u64) -> String {
    if millis == 0 {
        return tr(state, "never seen", "কখনো দেখা যায়নি").to_string();
    }
    let age = now_millis().saturating_sub(millis) / 1_000;
    if age < 120 {
        tr(state, "active just now", "এইমাত্র সক্রিয়").to_string()
    } else if age < 3_600 {
        let minutes = age / 60;
        if tr(state, "en", "bn") == "bn" {
            format!("{minutes} মিনিট আগে সক্রিয়")
        } else {
            format!("active {minutes}m ago")
        }
    } else if age < 86_400 {
        let hours = age / 3_600;
        if tr(state, "en", "bn") == "bn" {
            format!("{hours} ঘণ্টা আগে সক্রিয়")
        } else {
            format!("active {hours}h ago")
        }
    } else {
        let days = age / 86_400;
        if tr(state, "en", "bn") == "bn" {
            format!("{days} দিন আগে সক্রিয়")
        } else {
            format!("active {days}d ago")
        }
    }
}

/// Fill the Settings device model + status line.
pub fn refresh(app: &AppWindow, state: &AppState) {
    let (english, bangla) = status_text(state);
    app.set_linked_devices_status(SharedString::from(tr(state, &english, &bangla)));
    let book = load_book(state);
    // slice5: role drives which actions the UI offers.
    app.set_linked_is_secondary(book.as_ref().is_some_and(|b| !b.is_primary()));
    let items: Vec<LinkedDeviceItem> = book.map_or_default(|book| {
        book.list
            .devices
            .iter()
            .map(|d| {
                let role = if d.primary {
                    tr(state, "Primary device", "প্রধান ডিভাইস")
                } else if d.device_id == state.local_peer_id {
                    tr(state, "This device", "এই ডিভাইস")
                } else {
                    tr(state, "Linked device", "লিংক করা ডিভাইস")
                };
                LinkedDeviceItem {
                    device_id: SharedString::from(d.device_id.as_str()),
                    name: SharedString::from(d.name.as_str()),
                    // slice5: last-active in the detail line.
                    detail: SharedString::from(format!(
                        "{role} · {} · {}",
                        d.platform,
                        last_active_label(state, d.last_active_millis)
                    )),
                    primary: d.primary,
                }
            })
            .collect()
    });
    app.set_linked_devices(ModelRc::new(VecModel::from(items)));
    // slice5: link QR + code while a code is live.
    let display = LINK_CODE_DISPLAY.lock().ok().and_then(|g| g.clone());
    if let Some((code, expires)) = display
        && expires > now_millis()
    {
        let payload = link_qr_payload(&state.local_peer_id, &code);
        if let Some(png) = crate::invite_qr_png(&payload) {
            app.set_link_qr_image(
                slint::Image::load_from_data(&png, Some("png")).unwrap_or_default(),
            );
        }
        app.set_link_code_text(SharedString::from(code));
    } else {
        app.set_link_qr_image(slint::Image::default());
        app.set_link_code_text(SharedString::from(""));
    }
}

/// Start a link: returns the code to show, or an honest error.
///
/// # Errors
/// Returns a refusal when no link can be started on this device.
pub fn begin_link(state: &AppState) -> Result<String, LinkRefusal> {
    let mut book = load_book(state).ok_or(LinkRefusal::NoPendingLink)?;
    let mut bytes = [0u8; 4];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| LinkRefusal::NoPendingLink)?;
    let code = format!("{:08}", u32::from_be_bytes(bytes) % 100_000_000);
    // slice5: book refuses on a secondary (NotPrimary).
    book.begin_link(&code, now_millis())?;
    save_book(state, &book);
    if let Ok(mut display) = LINK_CODE_DISPLAY.lock() {
        *display = Some((
            code.clone(),
            now_millis() + aether_messaging::linked_devices::LINK_CODE_TTL_MILLIS,
        ));
    }
    Ok(code)
}

/// Approve the parked device (primary action).
///
/// # Errors
/// Returns a refusal when there is nothing to approve, or this
/// device is not the primary.
pub fn approve_link(state: &AppState) -> Result<(), LinkRefusal> {
    let mut book = load_book(state).ok_or(LinkRefusal::NothingToApprove)?;
    // slice5: primary-only guard surfaces before identity
    // loading, so a secondary gets NotPrimary, not a
    // misleading NothingToApprove.
    if !book.is_primary() {
        return Err(LinkRefusal::NotPrimary);
    }
    let new_device = book
        .pending
        .as_ref()
        .and_then(|pending| pending.requesting.as_ref())
        .map(|device| device.device_id.clone());
    let identity = state
        .identity
        .identity()
        .map_err(|_| LinkRefusal::NothingToApprove)?;
    let list = book.approve_link(&identity, now_millis())?;
    save_book(state, &book);
    if let Ok(mut display) = LINK_CODE_DISPLAY.lock() {
        *display = None;
    }
    {
        let mut watermarks = load_watermarks(state);
        watermarks.retain_devices(own_other_devices(state).iter().map(String::as_str));
        save_watermarks(state, &watermarks);
    }
    // slice5: own trust book learns the verified list, so
    // the trust snapshot synced to siblings authorises the
    // new device instead of leaving it unknown there.
    apply_trust_device_list(state, &state.local_peer_id, &list);
    refresh_reaction_aliases(state);
    // slice5: ordered full-state bundle to the new device
    // (list first, so it can adopt and trust the rest),
    // then the list broadcast to everyone else.
    if let Some(new_device) = new_device {
        send_full_state_bundle(state, &new_device, &list);
    }
    broadcast_device_list(state, &list);
    Ok(())
}

/// slice5: ordered full-state bundle for a newly linked
/// device: device list, contacts + requests + tombstones,
/// conversation infos, prefs (metadata + privacy), read
/// state, then the remaining snapshots, framed by bundle
/// begin/end for progress. Sent only to `device_id`;
/// frames that fail to queue leave their domains
/// watermark-owed, so catch-up resends them on connect.
fn send_full_state_bundle(state: &AppState, device_id: &str, list: &SignedDeviceList) {
    let mut frames: Vec<LinkedDeviceFrame> = Vec::new();
    frames.push(LinkedDeviceFrame::DeviceList { list: list.clone() });
    frames.extend(domain_snapshot_frames(state, SyncDomain::Contacts));
    frames.extend(domain_snapshot_frames(state, SyncDomain::ContactTombstones));
    frames.extend(domain_snapshot_frames(state, SyncDomain::Trust));
    frames.extend(domain_snapshot_frames(state, SyncDomain::ConversationInfo));
    frames.extend(domain_snapshot_frames(state, SyncDomain::Metadata));
    frames.extend(domain_snapshot_frames(state, SyncDomain::PrivacySettings));
    frames.extend(domain_snapshot_frames(state, SyncDomain::ReadState));
    for domain in [
        SyncDomain::ChatOrganization,
        SyncDomain::Drafts,
        SyncDomain::CallHistory,
        SyncDomain::SearchHistory,
        SyncDomain::NotificationProfiles,
    ] {
        frames.extend(domain_snapshot_frames(state, domain));
    }
    let bundle_id = Uuid::new_v4().to_string();
    let count = u32::try_from(frames.len()).unwrap_or(u32::MAX);
    let mut wire = vec![LinkedDeviceFrame::SyncBundle {
        bundle_id: bundle_id.clone(),
        begin: true,
        frame_count: count,
    }];
    // slice5: tag + index every bundle frame so receiver
    // progress counts exactly these, once each.
    wire.extend(frames.into_iter().enumerate().map(|(index, frame)| {
        LinkedDeviceFrame::SyncBundleFrame {
            bundle_id: bundle_id.clone(),
            index: u32::try_from(index).unwrap_or(u32::MAX),
            frame: Box::new(frame),
        }
    }));
    wire.push(LinkedDeviceFrame::SyncBundle {
        bundle_id,
        begin: false,
        frame_count: count,
    });
    send_frames_to_device(state, device_id, &wire);
    // Watermarks: bump every domain so an unqueued bundle
    // frame is owed, then mark this device current only
    // for domains whose frames all queued (checked inside
    // send_frames_to_device via its return per frame is
    // overkill; catch-up snapshots are idempotent, so
    // leaving domains owed is the safe side).
    let mut watermarks = load_watermarks(state);
    for domain in SyncDomain::ALL {
        watermarks.bump(domain);
    }
    save_watermarks(state, &watermarks);
}

/// slice5: queue frames to one own device, in order.
/// Returns how many queued.
fn send_frames_to_device(state: &AppState, device_id: &str, frames: &[LinkedDeviceFrame]) -> usize {
    let Some(conversation_id) = conversation_for(state, device_id) else {
        return 0;
    };
    let mut queued = 0;
    for frame in frames {
        if let Ok(custom) = frame.to_custom_frame()
            && send_custom(state, device_id, conversation_id, custom)
        {
            queued += 1;
        }
    }
    queued
}

/// Unlink a secondary device.
///
/// # Errors
/// Returns a refusal when this device is not the primary, or the
/// named device is unknown.
pub fn unlink(state: &AppState, device_id: &str) -> Result<(), LinkRefusal> {
    let mut book = load_book(state).ok_or(LinkRefusal::UnknownDevice)?;
    // slice5: primary-only.
    if !book.is_primary() {
        return Err(LinkRefusal::NotPrimary);
    }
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
    // slice4 R1 P0-2: record the revocation where the
    // revocation-list publisher reads it — linked revoked
    // map (device -> list seq) plus the trust-book
    // tombstone via note_own_device_revoked (dedicated seq
    // bump + publish). Without this the published list was
    // empty and peers kept trusting the unlinked device.
    {
        let mut revoked = load_revoked(state);
        revoked.insert(device_id.to_string(), list.seq);
        save_revoked(state, &revoked);
    }
    crate::trust_gate_app::note_own_device_revoked(state, device_id);
    // slice5: trust book tombstones the revoked device at
    // this list seq too (apply_device_list), so a later
    // trust snapshot cannot re-authorise it.
    apply_trust_device_list(state, &state.local_peer_id, &list);
    refresh_reaction_aliases(state);
    broadcast_device_list(state, &list);
    Ok(())
}

/// slice4 R1 P0-2: revoked-device tombstone seqs
/// (`linked_revoked_devices`), for the revocation-list
/// publisher's entry union.
#[must_use]
pub fn revoked_device_seqs(state: &AppState) -> std::collections::HashMap<String, u64> {
    load_revoked(state)
}

/// slice5: rename a device. Primary: re-sign + broadcast.
/// Secondary: ask the primary (names are primary-signed);
/// the rename lands when the new list arrives.
///
/// # Errors
/// Returns a refusal for an invalid name, a non-primary rename of
/// another device, or a rename that could not be queued.
pub fn rename_device(state: &AppState, device_id: &str, name: &str) -> Result<(), LinkRefusal> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(LinkRefusal::InvalidName);
    }
    let mut book = load_book(state).ok_or(LinkRefusal::UnknownDevice)?;
    if book.is_primary() {
        let identity = state
            .identity
            .identity()
            .map_err(|_| LinkRefusal::NotPrimary)?;
        let list = book.rename_device(&identity, device_id, name)?;
        save_book(state, &book);
        apply_trust_device_list(state, &state.local_peer_id, &list);
        broadcast_device_list(state, &list);
        return Ok(());
    }
    // Secondary: only itself, via the primary.
    if device_id != state.local_peer_id {
        return Err(LinkRefusal::NotPrimary);
    }
    let primary_id = book
        .primary_id()
        .map(str::to_string)
        .ok_or(LinkRefusal::UnknownDevice)?;
    let queued = send_frames_to_device(
        state,
        &primary_id,
        &[LinkedDeviceFrame::SyncDeviceRename {
            device_id: device_id.to_string(),
            name: name.to_string(),
            updated_millis: now_millis(),
        }],
    );
    if queued == 0 {
        return Err(LinkRefusal::NotQueued);
    }
    Ok(())
}

/// slice5: secondary self-remove / leave. Tells the
/// primary (best-effort; it unlinks + broadcasts when it
/// receives this), then resets this device to standalone
/// primary of its own identity. Local state (chats,
/// contacts) stays — leaving is not wiping. Honest limit:
/// until the primary processes the leave, peers may still
/// fan out copies here; they are dropped as non-own sync
/// and handled as ordinary peer traffic only where the
/// contact gates allow.
///
/// # Errors
/// Returns a refusal when this device is not a linked secondary,
/// or the primary could not be notified.
pub fn leave_as_secondary(state: &AppState) -> Result<(), LinkRefusal> {
    let book = load_book(state).ok_or(LinkRefusal::UnknownDevice)?;
    let Some(primary_id) = book.primary_id().map(str::to_string) else {
        return Err(LinkRefusal::CannotUnlinkPrimary);
    };
    let frame = LinkedDeviceFrame::SyncDeviceLeave {
        device_id: state.local_peer_id.clone(),
        left_millis: now_millis(),
    };
    // Primary is always a target, even when pending/
    // revoked (own_other_devices is empty then).
    let mut targets = own_other_devices(state);
    if !targets.contains(&primary_id) {
        targets.push(primary_id.clone());
    }
    let mut primary_notified = false;
    for target in targets {
        let queued = send_frames_to_device(state, &target, std::slice::from_ref(&frame));
        if target == primary_id && queued > 0 {
            primary_notified = true;
        }
    }
    let identity = state
        .identity
        .identity()
        .map_err(|_| LinkRefusal::UnknownDevice)?;
    let fresh = LinkedDeviceBook::new_primary(&identity, own_record(state));
    save_book(state, &fresh);
    refresh_reaction_aliases(state);
    info!("left linked identity; standalone primary of own identity");
    if primary_notified {
        Ok(())
    } else {
        Err(LinkRefusal::LeaveNotNotified)
    }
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
    // slice2: own-device sync rides DeviceSync purpose;
    // peer-device fan-out / pairing stays Messaging (the
    // receiver sees us as Accepted/Unknown there, and
    // DeviceSync is own-device-only at the accept gate).
    let own_device = own_other_device_ids(state).iter().any(|id| id == device_id);
    let request = if own_device {
        NodeRequest::SendCustomPurpose {
            addr,
            conversation_id,
            frame,
            purpose: aether_p2p::ChannelPurpose::DeviceSync,
            intent: aether_p2p::DialIntent::Background,
        }
    } else {
        NodeRequest::SendCustom {
            addr,
            conversation_id,
            frame,
        }
    };
    if state.node_tx.try_send(request).is_err() {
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

#[must_use]
pub fn peer_device_ids(state: &AppState, peer_id: &str) -> Vec<String> {
    let lists = load_peer_lists(state);
    // Addressed alias absent from the best list (revoked):
    // seal to the identity's current devices, never to the
    // revoked alias alone. Unknown standalone peers (in no
    // list, not tombstoned) still return themselves.
    let addressed = if best_peer_list(&lists, peer_id).is_none() {
        lists
            .values()
            .find_map(|l| {
                l.devices
                    .iter()
                    .any(|d| d.device_id == peer_id)
                    .then(|| peer_list_primary(l))
                    .flatten()
            })
            .unwrap_or(peer_id)
    } else {
        peer_id
    };
    let best = best_peer_list(&lists, addressed);
    let held_seq = best.map_or(0, |list| list.seq);
    fan_out_targets(addressed, best, &state.local_peer_id)
        .into_iter()
        .filter(|id| !device_revoked(state, id, held_seq))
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
    // slice5: canonical identity is the primary device,
    // also on a secondary (its siblings alias to the
    // primary, not to this endpoint).
    let canonical_own = own_identity_id(state);
    let mut aliases: Vec<(String, String)> = own_other_devices(state)
        .into_iter()
        .map(|device| (device, canonical_own.clone()))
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
            // slice5: a pending secondary's placeholder list
            // names no primary yet; the role's pinned
            // primary id is the canonical identity already.
            book.primary_id().map(str::to_string).or_else(|| {
                book.list
                    .devices
                    .iter()
                    .find(|d| d.primary)
                    .map(|d| d.device_id.clone())
            })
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
    // slice5: book decides trust (pending/revoked
    // secondary trusts nobody; see own_other_device_ids).
    load_book(state).map_or_default(|book| book.own_other_device_ids())
}

/// slice5: is `peer` currently a trusted own device?
fn is_own_device(state: &AppState, peer: &str) -> bool {
    own_other_devices(state).iter().any(|id| id == peer)
}

/// slice5: connected own siblings (live ratchet session,
/// not merely a known address) — the only siblings
/// list-class pushes and metadata sends may target
/// without dialling.
fn connected_siblings(state: &AppState) -> Vec<String> {
    own_other_devices(state)
        .into_iter()
        .filter(|id| state.session.has_session(id) && state.peer_addr(id).is_some())
        .collect()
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
            let mut plan = book.plan(&target);
            plan.versions.retain(|d, _| *d == SyncDomain::DeviceList);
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
/// Self-sync one explicit contact entry (unblock's
/// Declined form, where the local entry was forgotten).
pub fn sync_contact_entry_to_own_devices(
    state: &AppState,
    entry: aether_messaging::contact::ContactEntry,
) {
    sync_frame_to_own_devices(state, &LinkedDeviceFrame::SyncContact { entry });
}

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
            group_id: snapshot.group_id.map(|id| format!("{id}")),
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

// slice5: contact tombstones / metadata / conversation
// infos persistence + application.

fn load_tombstones(state: &AppState) -> ContactTombstones {
    state
        .store
        .get_app_state::<ContactTombstones>(APP_STATE_CONTACT_TOMBSTONES)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_tombstones(state: &AppState, tombstones: &ContactTombstones) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_CONTACT_TOMBSTONES, tombstones)
    {
        warn!("could not save contact tombstones: {e}");
    }
}

/// slice5: a contact was deleted on this device: record
/// the tombstone and sync it (list-class: immediate to
/// connected siblings). Callers in `lib.rs` delete-contact
/// path should call this; until wired there, tombstones
/// still arrive/apply from siblings and ride bundles.
pub fn note_contact_deleted(state: &AppState, peer_id: &str) {
    let deleted_millis = now_millis();
    let mut tombstones = load_tombstones(state);
    if tombstones.apply(peer_id, deleted_millis) {
        save_tombstones(state, &tombstones);
    }
    sync_frame_to_own_devices(
        state,
        &LinkedDeviceFrame::SyncContactTombstone {
            peer_id: peer_id.to_string(),
            deleted_millis,
        },
    );
}

/// slice5: apply a contact tombstone from an own device:
/// suppress the contact everywhere (book entry becomes
/// declined at the tombstone time so accepted-peer gates
/// close, store row + direct chat removed), unless a
/// strictly newer entry already revived the peer.
fn apply_contact_tombstone(state: &AppState, peer_id: &str, deleted_millis: u64) -> bool {
    let mut tombstones = load_tombstones(state);
    let advanced = tombstones.apply(peer_id, deleted_millis);
    if advanced {
        save_tombstones(state, &tombstones);
    }
    let entry_updated = state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.get(peer_id).map(|entry| entry.updated_millis));
    if entry_updated.is_some_and(|updated| updated > deleted_millis) {
        return advanced;
    }
    if let Ok(mut book) = state.contact_book.lock()
        && let Some(mut entry) = book.get(peer_id).cloned()
    {
        entry.state = aether_messaging::contact::ContactState::Declined;
        entry.updated_millis = deleted_millis;
        book.apply_synced_entry(entry);
        drop(book);
        crate::contact_presence::save_contact_book(state);
    }
    let _ = state.store.delete_contact(peer_id);
    if let Ok(conversations) = state.store.list_conversations() {
        for conversation in conversations {
            if conversation.kind == "direct" && conversation.members.iter().any(|m| m == peer_id) {
                let _ = state.store.delete_conversation(&conversation.id);
            }
        }
    }
    true
}

fn load_metadata(state: &AppState) -> MetadataBook {
    state
        .store
        .get_app_state::<MetadataBook>(APP_STATE_METADATA_BOOK)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_metadata(state: &AppState, book: &MetadataBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_METADATA_BOOK, book) {
        warn!("could not save metadata book: {e}");
    }
}

/// white-default: seed any *missing* metadata register
/// from current settings (per key, not only when the whole
/// book is empty — a book holding e.g. only `display_name`
/// must still seed an explicitly chosen theme). Seeded
/// registers carry `updated_millis = 1`: the value's real
/// change time is unknown, so any dated register from a
/// sibling wins over the seed, while a sibling with no
/// register still receives it. The implicit white default
/// is never seeded as an explicit choice. Returns whether
/// the book changed.
fn seed_missing_metadata(
    book: &mut MetadataBook,
    settings: &aether_store::records::SettingsRecord,
    origin_device: &str,
) -> bool {
    let mut changed = false;
    for (key, value) in [
        ("profile.display_name", settings.display_name.as_str()),
        (
            "settings.theme",
            if settings.theme_chosen {
                settings.theme.as_str()
            } else {
                ""
            },
        ),
        ("settings.accent", settings.accent.as_str()),
        (
            "settings.max_video_quality",
            settings.max_video_quality.as_str(),
        ),
        (
            "settings.active_emoji_set_id",
            settings.active_emoji_set_id.as_str(),
        ),
    ] {
        if !value.is_empty() && !book.registers.contains_key(key) {
            changed |= book.set_local(key, value, 1, origin_device);
        }
    }
    changed
}

/// slice5: seed metadata registers from current settings
/// (first run / link snapshot) without overwriting newer
/// synced registers. Returns the snapshot to send.
fn metadata_snapshot(state: &AppState) -> Vec<aether_messaging::linked_devices::MetadataRegister> {
    let mut book = load_metadata(state);
    if let Ok(settings) = state.store.settings()
        && seed_missing_metadata(&mut book, &settings, &state.local_peer_id)
    {
        save_metadata(state, &book);
    }
    book.snapshot()
}

/// slice5: local profile/settings change -> LWW register
/// plus metadata-class sync (debounced, never dials).
pub fn note_metadata_changed(state: &AppState, key: &str, value: &str) {
    let mut book = load_metadata(state);
    if book.set_local_superseding(key, value, now_millis(), &state.local_peer_id) {
        save_metadata(state, &book);
        sync_frame_to_own_devices(
            state,
            &LinkedDeviceFrame::SyncMetadata {
                registers: book.snapshot(),
            },
        );
    }
}

/// slice5: apply synced metadata registers to settings.
fn apply_metadata(
    state: &AppState,
    registers: &[aether_messaging::linked_devices::MetadataRegister],
) -> bool {
    let mut book = load_metadata(state);
    let mut changed = false;
    for register in registers {
        changed |= book.apply(register.clone());
    }
    if !changed {
        return false;
    }
    save_metadata(state, &book);
    if let Ok(mut settings) = state.store.settings() {
        if let Some(value) = book.get("profile.display_name") {
            settings.display_name = value.to_string();
        }
        if let Some(value) = book.get("settings.theme")
            && matches!(value, "dark" | "light")
        {
            settings.theme = value.to_string();
            // white-default: a synced theme is an explicit
            // choice on the sending device; preserve it here
            // instead of resolving it as the implicit default.
            settings.theme_chosen = true;
        }
        if let Some(value) = book.get("settings.accent")
            && value.len() <= 16
        {
            settings.accent = value.to_string();
        }
        if let Some(value) = book.get("settings.max_video_quality")
            && matches!(value, "720p" | "1080p" | "4k" | "4k60")
        {
            settings.max_video_quality = value.to_string();
        }
        if let Some(value) = book.get("settings.active_emoji_set_id")
            && value.len() <= 64
        {
            settings.active_emoji_set_id = value.to_string();
        }
        let _ = state.store.put_settings(&settings);
    }
    true
}

fn load_conversation_infos(
    state: &AppState,
) -> std::collections::BTreeMap<String, ConversationInfoSync> {
    state
        .store
        .get_app_state::<std::collections::BTreeMap<String, ConversationInfoSync>>(
            APP_STATE_CONVERSATION_INFOS,
        )
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_conversation_infos(
    state: &AppState,
    infos: &std::collections::BTreeMap<String, ConversationInfoSync>,
) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_CONVERSATION_INFOS, infos)
    {
        warn!("could not save conversation infos: {e}");
    }
}

/// slice5: snapshot group/channel infos from the store,
/// merged over held synced infos (newer wins either way).
fn conversation_info_snapshot(state: &AppState) -> Vec<ConversationInfoSync> {
    refresh_conversation_infos(state).1
}

/// slice5: rebuild held infos from local group rows,
/// stamping a strictly newer `updated_millis` only when
/// title/roster/admins/owner/kind actually changed (the
/// merge is strictly-newer-wins, so reusing the old stamp
/// would silently never propagate a rename). Held infos
/// whose group row is gone become deleted tombstones.
/// Returns (changed, snapshot).
fn refresh_conversation_infos(state: &AppState) -> (bool, Vec<ConversationInfoSync>) {
    let mut held = load_conversation_infos(state);
    let now = now_millis();
    let mut changed = false;
    let mut local_ids = std::collections::BTreeSet::new();
    // Fail closed: a group-list load error must not read
    // as "all groups gone" and mass-tombstone every held
    // conversation info at a fresh stamp.
    let groups = match state.store.list_group_records() {
        Ok(groups) => groups,
        Err(e) => {
            warn!("group list load failed ({e}); not tombstoning conversation infos");
            return (false, held.values().cloned().collect());
        }
    };
    {
        for group in groups {
            local_ids.insert(group.id.clone());
            let kind = if group.is_channel { "channel" } else { "group" }.to_string();
            let invite = held.get(&group.id).and_then(|info| info.invite.clone());
            let same = held.get(&group.id).is_some_and(|info| {
                !info.deleted
                    && info.kind == kind
                    && info.title == group.name
                    && info.members == group.members
                    && info.admins == group.admins
                    && info.owner_id == group.owner_id
            });
            if same {
                continue;
            }
            let stamp = held
                .get(&group.id)
                .map_or(group.created_millis.max(1), |info| {
                    now.max(info.updated_millis + 1)
                });
            held.insert(
                group.id.clone(),
                ConversationInfoSync {
                    conversation_id: group.id.clone(),
                    kind,
                    title: group.name.clone(),
                    members: group.members.clone(),
                    admins: group.admins.clone(),
                    owner_id: group.owner_id.clone(),
                    invite,
                    updated_millis: stamp,
                    deleted: false,
                },
            );
            changed = true;
        }
    }
    // Tombstone creation: held, not deleted, group gone.
    for info in held.values_mut() {
        if !info.deleted && !local_ids.contains(&info.conversation_id) {
            info.deleted = true;
            info.updated_millis = now.max(info.updated_millis + 1);
            changed = true;
        }
    }
    if changed {
        save_conversation_infos(state, &held);
    }
    (changed, held.values().cloned().collect())
}

/// slice5: explicit conversation deletion tombstone +
/// sync (list-class).
pub fn note_conversation_deleted(state: &AppState, conversation_id: &str) {
    let mut held = load_conversation_infos(state);
    let now = now_millis();
    if let Some(info) = held.get_mut(conversation_id) {
        info.deleted = true;
        info.updated_millis = now.max(info.updated_millis + 1);
        save_conversation_infos(state, &held);
    }
    sync_conversation_infos_to_own_devices(state);
}

/// slice5: apply synced conversation infos: create/update
/// conversation + group rows so a new device shows the
/// same groups/channels with the same roster/title.
/// Tombstones remove the rows. Message history is not
/// fabricated — it arrives via normal group delivery.
fn apply_conversation_infos(state: &AppState, infos: Vec<ConversationInfoSync>) -> bool {
    let mut held = load_conversation_infos(state);
    let changed = merge_conversation_infos(&mut held, infos);
    if changed.is_empty() {
        return false;
    }
    save_conversation_infos(state, &held);
    for info in &changed {
        if info.deleted {
            let _ = state.store.delete_conversation(&info.conversation_id);
            continue;
        }
        let existing = state
            .store
            .get_conversation(&info.conversation_id)
            .ok()
            .flatten();
        let mut conversation =
            existing.unwrap_or_else(|| aether_store::records::ConversationRecord {
                id: info.conversation_id.clone(),
                kind: info.kind.clone(),
                title: info.title.clone(),
                members: info.members.clone(),
                last_message_millis: 0,
                unread_count: 0,
                muted: false,
                folder: None,
                archived: false,
                disappearing_timer_secs: None,
                is_saved_messages: false,
                pinned_message_ids: Vec::new(),
            });
        conversation.kind.clone_from(&info.kind);
        conversation.title.clone_from(&info.title);
        conversation.members.clone_from(&info.members);
        let _ = state.store.put_conversation(&conversation);
        let created = state
            .store
            .get_group_record(&info.conversation_id)
            .ok()
            .flatten()
            .map_or(info.updated_millis, |group| group.created_millis);
        let _ = state
            .store
            .put_group_record(&aether_store::records::GroupRecord {
                id: info.conversation_id.clone(),
                name: info.title.clone(),
                members: info.members.clone(),
                admins: info.admins.clone(),
                owner_id: info.owner_id.clone(),
                is_channel: info.kind == "channel",
                created_millis: created,
            });
    }
    true
}

/// slice5: local group/channel change -> sync infos
/// (list-class).
pub fn sync_conversation_infos_to_own_devices(state: &AppState) {
    let infos = conversation_info_snapshot(state);
    if !infos.is_empty() {
        sync_frame_to_own_devices(
            state,
            &LinkedDeviceFrame::SyncConversationInfo {
                infos,
                updated_millis: now_millis(),
            },
        );
    }
}

/// slice5: apply a verified signed device list to the
/// trust book (slice4 `apply_device_list`): disappearing
/// devices tombstone, higher-seq re-adds re-authorise.
/// Caller must have verified the list signature already.
fn apply_trust_device_list(state: &AppState, identity_id: &str, list: &SignedDeviceList) {
    let mut book = crate::trust_gate_app::load_book(state);
    let device_ids: Vec<String> = list.devices.iter().map(|d| d.device_id.clone()).collect();
    let outcome = book.apply_device_list(identity_id, list.seq, &device_ids, now_millis());
    if let Err(e) = state
        .store
        .put_app_state(crate::trust_gate_app::APP_STATE_KEY, &book)
    {
        warn!("could not save trust book: {e}");
    }
    info!(
        "trust device list seq {} for {identity_id}: {outcome:?}",
        list.seq
    );
    // slice2: device-list change is live at accept at once
    // (revoked devices Banned, re-added devices restored).
    crate::refresh_inbound_trust_cache(state);
    // slice5: trust state changed here — siblings are owed
    // a trust snapshot (catch-up/bundle), even when this
    // list was learned from a peer or the primary.
    bump_domain(state, SyncDomain::Trust);
}

/// slice5: trust changed locally -> sync (list-class).
pub fn sync_trust_to_own_devices(state: &AppState) {
    for frame in domain_snapshot_frames(state, SyncDomain::Trust) {
        sync_frame_to_own_devices(state, &frame);
    }
}

/// slice5: apply a trust snapshot from an own device,
/// with per-sender replay refusal: a snapshot at/older
/// than the last applied version from that sender is
/// dropped, so a replayed old snapshot cannot roll
/// trust back. Versions persist across restarts.
/// slice5: trust-snapshot replay decision, pure for tests.
/// A version must be non-zero, strictly newer than the last
/// applied version from this sender, and not implausibly
/// future-dated (a far-future version would poison the
/// per-sender floor and refuse every later snapshot).
fn trust_snapshot_version_acceptable(
    held: Option<u64>,
    version_millis: u64,
    now_millis: u64,
) -> bool {
    version_millis > 0
        && version_millis <= now_millis.saturating_add(5 * 60 * 1_000)
        && held.is_none_or(|held| version_millis > held)
}

fn apply_trust_snapshot(
    state: &AppState,
    sender: &str,
    snapshot_json: &str,
    version_millis: u64,
) -> bool {
    if snapshot_json.len() > 4 * 1024 * 1024 {
        return false;
    }
    // slice5: corrupt version store fails closed — treating
    // it as empty would re-open the replay window.
    let mut versions = match state
        .store
        .get_app_state::<std::collections::HashMap<String, u64>>(APP_STATE_TRUST_SNAPSHOT_VERSIONS)
    {
        Ok(versions) => versions.unwrap_or_default(),
        Err(e) => {
            warn!("trust snapshot versions corrupt ({e}); refusing snapshot");
            return false;
        }
    };
    if !trust_snapshot_version_acceptable(
        versions.get(sender).copied(),
        version_millis,
        now_millis(),
    ) {
        warn!(
            "trust snapshot replay/stale/future from {sender} refused (version {version_millis})"
        );
        return false;
    }
    let Ok(snapshot) =
        serde_json::from_str::<aether_messaging::trust::TrustSyncSnapshot>(snapshot_json)
    else {
        warn!("trust snapshot malformed; dropped");
        return false;
    };
    if snapshot.version_millis != version_millis {
        warn!("trust snapshot version mismatch; dropped");
        return false;
    }
    // slice5: persist the replay floor BEFORE applying, and
    // refuse if it cannot be persisted. Applying first and
    // persisting after left a crash window where the same
    // (or an older) snapshot could replay after restart;
    // a snapshot lost to the floor-first order is resent by
    // watermark catch-up at a newer version.
    versions.insert(sender.to_string(), version_millis);
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_TRUST_SNAPSHOT_VERSIONS, &versions)
    {
        warn!("could not persist trust snapshot version: {e}; refusing snapshot");
        return false;
    }
    let mut book = crate::trust_gate_app::load_book(state);
    let changed = book.apply_sync_snapshot(snapshot, now_millis());
    if let Err(e) = state
        .store
        .put_app_state(crate::trust_gate_app::APP_STATE_KEY, &book)
    {
        warn!("could not save trust book: {e}");
        return false;
    }
    info!("trust snapshot from {sender} applied ({changed} records changed)");
    // slice2: snapshot bans/revocations/changed levels are
    // live at accept at once, not at the next cadence tick.
    crate::refresh_inbound_trust_cache(state);
    true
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
    let mut plan = book.plan(sender);
    plan.versions.retain(|d, _| *d == domain);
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
fn load_triggers(state: &AppState) -> SyncTriggerBook {
    state
        .store
        .get_app_state::<SyncTriggerBook>(APP_STATE_SYNC_TRIGGERS)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_triggers(state: &AppState, triggers: &SyncTriggerBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_SYNC_TRIGGERS, triggers) {
        warn!("could not save sync triggers: {e}");
    }
}

// slice5: sync trigger discipline. List-class domains
// push immediately to connected siblings only; metadata
// domains debounce and never wake/dial a sibling — their
// snapshot rides an existing connection at the deadline
// (tick) or the next connection's catch-up. Watermarks
// record what is still owed either way.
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
        let connected = connected_siblings(state);
        let mut triggers = load_triggers(state);
        let decision = triggers.on_change(domain, now_millis(), &connected);
        save_triggers(state, &triggers);
        if domain.class() == SyncClass::Metadata {
            // Debounced: snapshot goes out from tick when
            // due, to connected siblings only.
            save_watermarks(state, &book);
            return;
        }
        if matches!(decision, TriggerDecision::WaitForConnection) {
            save_watermarks(state, &book);
            return;
        }
    }
    let customs: Vec<CustomFrame> = frames
        .iter()
        .filter_map(|frame| frame.to_custom_frame().ok())
        .collect();
    if customs.len() != frames.len() {
        if bump {
            save_watermarks(state, &book);
        }
        return;
    }
    // Domain frames only ever ride existing connections;
    // unversioned content frames keep the old behaviour
    // (known address, node dials) because a sent message
    // must not wait for a sync tick.
    let targets = if domain.is_some() {
        connected_siblings(state)
    } else {
        own_other_devices(state)
    };
    for device_id in targets {
        // slice5: plan scoped to this domain only — marking
        // the whole plan would falsely clear other owed
        // domains this send did not carry.
        let plan = domain.map(|domain| {
            let mut plan = book.plan(&device_id);
            plan.versions.retain(|d, _| *d == domain);
            plan
        });
        if let Some(plan) = &plan
            && plan.is_empty()
        {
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
        // slice5:
        LinkedDeviceFrame::SyncConversationInfo { .. } => SyncDomain::ConversationInfo,
        LinkedDeviceFrame::SyncContactTombstone { .. } => SyncDomain::ContactTombstones,
        LinkedDeviceFrame::SyncMetadata { .. } => SyncDomain::Metadata,
        LinkedDeviceFrame::SyncTrust { .. } => SyncDomain::Trust,
        LinkedDeviceFrame::SyncBundleFrame { frame, .. } => return domain_of(frame),
        LinkedDeviceFrame::LinkRequest { .. }
        | LinkedDeviceFrame::SyncDeviceRename { .. }
        | LinkedDeviceFrame::SyncDeviceLeave { .. }
        | LinkedDeviceFrame::SyncBundle { .. }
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
    // slice5: metadata debounce flush runs on a short
    // throttle; catch-up keeps the 60s throttle. Neither
    // dials: both only ride connected siblings.
    let connected = connected_siblings(state);
    if !connected.is_empty() {
        let mut triggers = load_triggers(state);
        let due = triggers.due_domains(now);
        if !due.is_empty() {
            for domain in &due {
                resend_domain_snapshot(state, *domain);
                triggers.mark_sent(*domain);
            }
            save_triggers(state, &triggers);
        }
    }
    if now.saturating_sub(LAST_CATCHUP_MILLIS.load(Ordering::SeqCst)) < CATCHUP_INTERVAL_MILLIS
        && LAST_CATCHUP_MILLIS.load(Ordering::SeqCst) != 0
    {
        return;
    }
    LAST_CATCHUP_MILLIS.store(now, Ordering::SeqCst);
    // slice5: conversation-info change detection (rename /
    // roster / deletion) — production caller for the
    // domain, list-class push to connected siblings.
    if !own_other_devices(state).is_empty() {
        let (changed, infos) = refresh_conversation_infos(state);
        if changed && !infos.is_empty() {
            sync_frame_to_own_devices(
                state,
                &LinkedDeviceFrame::SyncConversationInfo {
                    infos,
                    updated_millis: now,
                },
            );
        }
    }
    let devices = own_other_devices(state);
    if devices.is_empty() || connected.is_empty() {
        return;
    }
    let mut book = load_watermarks(state);
    if book.retain_devices(devices.iter().map(String::as_str)) > 0 {
        save_watermarks(state, &book);
    }
    // Catch-up only for connected siblings: an offline
    // sibling is owed state, not a wake-up.
    let pending = book.pending_devices(connected.iter().map(String::as_str));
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
        "own-device sync catch-up: {} connected sibling(s) behind on {:?}",
        pending.len(),
        needed
            .iter()
            .copied()
            .map(SyncDomain::as_str)
            .collect::<Vec<_>>()
    );
    for domain in needed {
        resend_domain_snapshot(state, domain);
    }
}

/// Contact snapshot frames for catch-up / bundle.
fn contact_snapshot_frames(state: &AppState) -> Vec<LinkedDeviceFrame> {
    let mut peer_ids: Vec<String> = state.contact_book.lock().map_or_default(|book| {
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
    // slice5: blocked/declined entries are known via the store
    // contact rows. Read them after dropping the contact-book
    // guard: holding the book across a store read inverted the
    // contact-book -> store order and could deadlock against a
    // writer that takes the contact book after its store work.
    if let Ok(contacts) = state.store.list_contacts() {
        for contact in contacts {
            if !peer_ids.contains(&contact.peer_id) {
                peer_ids.push(contact.peer_id.clone());
            }
        }
    }
    let tombstones = load_tombstones(state);
    let frames: Vec<LinkedDeviceFrame> = peer_ids
        .iter()
        .filter_map(|peer_id| {
            state
                .contact_book
                .lock()
                .ok()
                .and_then(|book| book.get(peer_id).cloned())
                .filter(|entry| !tombstones.suppresses(&entry.peer_id, entry.updated_millis))
                .map(|entry| LinkedDeviceFrame::SyncContact { entry })
        })
        .collect();
    frames
}

/// Call-history snapshot frames for catch-up / bundle.
fn call_history_snapshot_frames(state: &AppState) -> Vec<LinkedDeviceFrame> {
    let mut frames = Vec::new();
    let (tombstones, cleared_before_millis) = crate::calls_app::call_history_deletions(state);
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
    frames
}

/// Draft snapshot frames for catch-up / bundle.
fn draft_snapshot_frames(state: &AppState) -> Vec<LinkedDeviceFrame> {
    let mut frames: Vec<LinkedDeviceFrame> = aether_messaging::drafts::list_drafts(&state.store)
        .map_or_default(|drafts| {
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
    frames
}

/// Read-state snapshot frames for catch-up / bundle.
fn read_state_snapshot_frames(state: &AppState) -> Vec<LinkedDeviceFrame> {
    let mut frames = Vec::new();
    let book = crate::read_state_app::snapshot_for_link(state);
    if let Ok(book_json) = serde_json::to_string(&book) {
        frames.push(LinkedDeviceFrame::SyncReadState {
            book_json,
            updated_millis: now_millis(),
        });
    }
    let reminders = crate::unread_reminder_app::snapshot_for_link(state);
    if let Ok(book_json) = serde_json::to_string(&reminders) {
        frames.push(LinkedDeviceFrame::SyncUnreadReminders {
            book_json,
            updated_millis: now_millis(),
        });
    }
    frames
}

/// Rebuild and resend one domain's snapshot, catch-up style
/// (no version bump; only behind siblings are sent to).
// slice5: snapshot frame builder shared by catch-up and
// the ordered full-state bundle.
fn domain_snapshot_frames(state: &AppState, domain: SyncDomain) -> Vec<LinkedDeviceFrame> {
    match domain {
        SyncDomain::Contacts => contact_snapshot_frames(state),
        SyncDomain::CallHistory => call_history_snapshot_frames(state),
        SyncDomain::Drafts => draft_snapshot_frames(state),
        SyncDomain::SearchHistory => {
            let book = crate::search_history_app::load(&state.store);
            serde_json::to_string(&book).map_or_default(|book_json| {
                vec![LinkedDeviceFrame::SyncSearchHistory {
                    book_json,
                    updated_millis: now_millis(),
                }]
            })
        }
        SyncDomain::PrivacySettings => {
            vec![LinkedDeviceFrame::SyncPrivacySettings {
                settings: crate::privacy_settings_app::snapshot(state),
                updated_millis: crate::privacy_settings_app::updated_millis(state),
            }]
        }
        SyncDomain::ChatOrganization => {
            let book = crate::chat_organization_app::snapshot_for_link(state);
            serde_json::to_string(&book).map_or_default(|book_json| {
                vec![LinkedDeviceFrame::SyncChatOrganization {
                    book_json,
                    updated_millis: now_millis(),
                }]
            })
        }
        SyncDomain::ReadState => read_state_snapshot_frames(state),
        SyncDomain::NotificationProfiles => crate::notification_profiles_app::sync_snapshot(state)
            .and_then(|book| serde_json::to_string(&book).ok())
            .map_or_default(|book_json| {
                vec![LinkedDeviceFrame::SyncNotificationProfiles {
                    book_json,
                    request_reply: false,
                }]
            }),
        SyncDomain::DeviceList => load_book(state)
            .map_or_default(|book| vec![LinkedDeviceFrame::DeviceList { list: book.list }]),
        // slice5: new domains.
        SyncDomain::ConversationInfo => {
            let infos = conversation_info_snapshot(state);
            if infos.is_empty() {
                Vec::new()
            } else {
                vec![LinkedDeviceFrame::SyncConversationInfo {
                    infos,
                    updated_millis: now_millis(),
                }]
            }
        }
        SyncDomain::Metadata => {
            let registers = metadata_snapshot(state);
            if registers.is_empty() {
                Vec::new()
            } else {
                vec![LinkedDeviceFrame::SyncMetadata { registers }]
            }
        }
        SyncDomain::Trust => {
            let snapshot = crate::trust_gate_app::load_book(state).sync_snapshot(now_millis());
            let version_millis = snapshot.version_millis;
            serde_json::to_string(&snapshot).map_or_default(|snapshot_json| {
                vec![LinkedDeviceFrame::SyncTrust {
                    snapshot_json,
                    version_millis,
                }]
            })
        }
        SyncDomain::ContactTombstones => load_tombstones(state)
            .deleted
            .into_iter()
            .map(
                |(peer_id, deleted_millis)| LinkedDeviceFrame::SyncContactTombstone {
                    peer_id,
                    deleted_millis,
                },
            )
            .collect(),
    }
}

/// Rebuild and resend one domain's snapshot, catch-up style
/// (no version bump; only behind, connected siblings).
fn resend_domain_snapshot(state: &AppState, domain: SyncDomain) {
    let frames = domain_snapshot_frames(state, domain);
    send_frames_domain(state, &frames, Some(domain), false);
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

/// slice5: decide the book a join attempt may persist.
/// `None` = refuse without touching the held book:
/// already-linked secondary (re-join guard), a secondary
/// bound to another primary (pending or revoked — leave
/// first), or a primary that still has linked devices.
/// A retry/re-join to the SAME primary keeps the held
/// book exactly: its list `seq` is the replay floor, so
/// overwriting a revoked book with a seq-0 placeholder
/// would let a replayed pre-revocation list re-adopt us
/// without a fresh approval. Only a standalone primary
/// (or no book) mints a fresh pending-secondary book, and
/// an invite-pinned fingerprint that disagrees with the
/// exchanged key is never pinned.
fn join_book(
    existing: Option<LinkedDeviceBook>,
    own: DeviceRecord,
    primary_id: &str,
    primary_public: Option<aether_crypto::PublicIdentity>,
    expected_fingerprint: Option<&str>,
    now_millis: u64,
) -> Option<LinkedDeviceBook> {
    if let Some(expected) = expected_fingerprint
        && let Some(public) = &primary_public
        && public.fingerprint() != expected
    {
        return None;
    }
    match existing {
        Some(book) if !book.is_primary() => {
            if book.is_linked() || book.primary_id() != Some(primary_id) {
                None
            } else {
                // Pending retry or revoked re-join, same
                // primary: preserve seq floor + pin. Fill
                // the pin only if none is held yet.
                let mut book = book;
                if let DeviceRole::Secondary {
                    primary_public: held,
                    ..
                } = &mut book.role
                    && held.is_none()
                {
                    *held = primary_public;
                }
                Some(book)
            }
        }
        Some(book) if book.list.devices.len() > 1 => None,
        _ => Some(LinkedDeviceBook::new_secondary(
            own,
            primary_id,
            primary_public,
            now_millis,
        )),
    }
}

/// slice5: persist the pending-secondary book (primary id,
/// plus public identity when exchanged). Split from the
/// network send so the adoption path is testable and the
/// role is durable before any frame leaves.
pub(crate) fn begin_join_local(state: &AppState, primary_id: &str) {
    let primary_public = state.peer_public_identity(primary_id);
    let expected = state.expected_fingerprint(primary_id);
    if let Some(book) = join_book(
        load_book(state),
        own_record(state),
        primary_id,
        primary_public,
        expected.as_deref(),
        now_millis(),
    ) {
        save_book(state, &book);
    } else {
        warn!("join to {primary_id} refused locally; held linked-device book unchanged");
    }
}

/// Secondary side: enter the code shown on the primary.
/// Sends a `LinkRequest` carrying only the code's hash; the
/// device is linked only after the primary approves and
/// broadcasts the signed list containing us.
///
/// # Errors
/// Malformed code/primary id, or the session could not start.
pub fn join_as_secondary(state: &AppState, primary_id: &str, code: &str) -> anyhow::Result<()> {
    // slice5: accept a scanned/pasted link QR payload in
    // either field.
    let (primary_owned, code_owned);
    let (primary_id, code) = match parse_link_qr_payload(primary_id.trim())
        .or_else(|| parse_link_qr_payload(code.trim()))
    {
        Some((primary, code)) => {
            primary_owned = primary;
            code_owned = code;
            (primary_owned.as_str(), code_owned.as_str())
        }
        None => (primary_id.trim(), code.trim()),
    };
    if primary_id.is_empty() || primary_id == state.local_peer_id {
        anyhow::bail!("enter the primary device's id");
    }
    if code.len() != 8 || !code.bytes().all(|b| b.is_ascii_digit()) {
        anyhow::bail!("the link code is 8 digits");
    }
    // slice5: role guards. A primary with linked devices
    // cannot demote itself; an already-linked secondary
    // cannot re-join (leave first); a pending secondary
    // may retry the same primary but not silently switch.
    match load_book(state) {
        None => anyhow::bail!(
            "linked-device state is corrupt and locked — restore from backup or reset this device"
        ),
        Some(book) if book.is_primary() && book.list.devices.len() > 1 => {
            anyhow::bail!(
                "this device is a primary with linked devices — unlink them before linking this device to another primary"
            );
        }
        Some(book) if !book.is_primary() && book.is_linked() => {
            anyhow::bail!(
                "this device is already linked — leave the current identity before linking again"
            );
        }
        Some(book)
            if !book.is_primary() && book.primary_id().is_some_and(|id| id != primary_id) =>
        {
            anyhow::bail!(
                "this device is bound to another primary (pending or removed) — leave it before linking elsewhere"
            );
        }
        _ => {}
    }
    // slice5: TOFU vs expected invite fingerprint. When an
    // invite pinned the primary's fingerprint and we hold
    // its exchanged public identity, they must agree
    // before we pin anything.
    if let (Some(expected), Some(public)) = (
        state.expected_fingerprint(primary_id),
        state.peer_public_identity(primary_id),
    ) && public.fingerprint() != expected
    {
        anyhow::bail!("primary identity does not match the invite fingerprint — refusing to link");
    }
    crate::establish_peer_session(state, primary_id)?;
    let conversation_id = conversation_for(state, primary_id)
        .ok_or_else(|| anyhow::anyhow!("could not open a conversation with the primary"))?;
    if state.peer_addr(primary_id).is_none() {
        anyhow::bail!("primary device not reachable yet — add it as a contact first");
    }
    // slice5: persist the secondary role + primary id +
    // primary public identity (when already exchanged)
    // BEFORE sending, suppressing auto-primary. The list
    // that comes back is verified against the primary's
    // key, never our own.
    begin_join_local(state, primary_id);
    let mut record = own_record(state);
    record.primary = false;
    let frame = LinkedDeviceFrame::LinkRequest {
        device: record,
        code_hash: blake3_hex(code.as_bytes()),
    };
    let custom = frame
        .to_custom_frame()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if !send_custom(state, primary_id, conversation_id, custom) {
        anyhow::bail!("link request could not be queued — try again");
    }
    info!("link request sent to primary {primary_id}; waiting for approval");
    Ok(())
}

fn refresh_ui(state: &Arc<AppState>, weak: &Weak<AppWindow>) {
    let weak = weak.clone();
    let state = state.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            // white-default: synced metadata (theme/display
            // name) must repaint live, not only persist for
            // the next restart.
            if let Ok(settings) = state.store.settings() {
                app.set_theme_dark(settings.theme_dark());
                crate::apply_theme_system_bars(
                    settings.theme_dark() || app.get_current_page() == "call",
                );
                app.set_display_name(SharedString::from(settings.display_name));
            }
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
#[must_use]
pub fn handle_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &CustomFrame,
) -> bool {
    let Some(frame) = LinkedDeviceFrame::from_custom_frame(custom) else {
        return false;
    };
    // slice5: tagged bundle frame — count it (unique
    // index, open bundle only), then dispatch the inner
    // frame through the normal gates. Counting requires
    // the sender to be a trusted own device, or the
    // inner DeviceList from our primary (the adoption
    // frame, before we are linked): a bundle whose list
    // frame failed adoption must not report progress for
    // frames that were dropped as non-own.
    if let LinkedDeviceFrame::SyncBundleFrame {
        bundle_id,
        index,
        frame: inner,
    } = &frame
    {
        if matches!(**inner, LinkedDeviceFrame::SyncBundleFrame { .. }) {
            warn!("nested bundle frame from {peer}; dropped");
            return true;
        }
        let from_primary = load_book(state).is_some_and(|book| book.primary_id() == Some(peer));
        let countable = is_own_device(state, peer)
            || (from_primary && matches!(**inner, LinkedDeviceFrame::DeviceList { .. }));
        if countable
            && let Some(progress) = bundle_note(load_bundle_progress(state), bundle_id, *index)
        {
            save_bundle_progress(state, &progress);
        }
        if let Ok(inner_custom) = inner.to_custom_frame() {
            return handle_frame(state, weak, peer, &inner_custom);
        }
        return true;
    }
    // Watermark: state learned from a sibling bumps its
    // domain (a third device may lack it) with the sender
    // marked current, so catch-up forwards it onwards
    // without echoing it back. Only own devices count.
    if let Some(domain) = domain_of(&frame)
        && own_other_devices(state).iter().any(|id| id == peer)
    {
        note_learned_domain(state, peer, domain);
    }
    // slice5: last-active from any authenticated own
    // device frame (unsigned annotation, no re-sign).
    if is_own_device(state, peer)
        && let Some(mut book) = load_book(state)
    {
        book.note_active(peer, now_millis());
        save_book(state, &book);
    }
    // slice5: bundle progress counts ONLY tagged
    // SyncBundleFrames (handled above). The old counter
    // incremented for any domain frame from the primary
    // while a bundle was open, so ordinary sync (or the
    // post-approve list broadcast) could complete a
    // bundle whose frames never arrived.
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
            let list_primary = peer_list_primary(list).map(str::to_string);
            let Some(mut book) = load_book(state) else {
                return true;
            };
            // slice5: only OUR primary's list goes through
            // secondary adoption. A peer identity's list
            // arriving on a secondary is a peer list (fan-out
            // + trust), not an adoption attempt — the old
            // role-only branch dropped every peer list here.
            if !book.is_primary()
                && book
                    .primary_id()
                    .is_some_and(|id| Some(id) == list_primary.as_deref())
            {
                // slice5: secondary adoption — verify with
                // the PRIMARY's pinned/exchanged public
                // identity, never our own. Also adopts a
                // newer list that revokes us.
                let exchanged = state.peer_public_identity(peer);
                // slice5: TOFU vs invite fingerprint at
                // adoption time too. Join only checks when
                // the key was already exchanged; if the
                // invite pinned a fingerprint and the key
                // arrived later, it must still match before
                // anything is pinned/adopted.
                let pinned_fp = if let DeviceRole::Secondary {
                    primary_public: Some(public),
                    ..
                } = &book.role
                {
                    Some(public.fingerprint())
                } else {
                    exchanged
                        .as_ref()
                        .map(aether_crypto::PublicIdentity::fingerprint)
                };
                if let (Some(expected), Some(actual)) =
                    (state.expected_fingerprint(peer), pinned_fp)
                    && expected != actual
                {
                    warn!("primary identity does not match invite fingerprint; list refused");
                    return true;
                }
                if book.adopt_primary_list(list.clone(), peer, exchanged.as_ref()) {
                    let revoked = book.is_revoked();
                    save_book(state, &book);
                    // slice5: trust book learns the verified list.
                    apply_trust_device_list(state, peer, list);
                    refresh_reaction_aliases(state);
                    info!("primary device list adopted from {peer} (revoked={revoked})");
                    refresh_ui(state, weak);
                } else {
                    warn!("device list from {peer} not adopted (sender/seq/signature)");
                }
            } else if book.is_primary()
                && list_primary.as_deref() == Some(state.local_peer_id.as_str())
            {
                // Our own list relayed back: verify against
                // our identity key, newer seq wins.
                let Ok(identity) = state.identity.identity() else {
                    return true;
                };
                if book.apply_remote_list(list.clone(), &identity.signing_public()) {
                    save_book(state, &book);
                    // slice5: verified own list -> trust book.
                    apply_trust_device_list(state, &state.local_peer_id, list);
                    refresh_reaction_aliases(state);
                    info!("own device list updated from {peer}");
                    refresh_ui(state, weak);
                }
            } else {
                // A peer's list. slice5: the signer is the
                // list's PRIMARY identity, whoever relayed
                // it — verifying against the sender's key
                // dropped every list relayed by a peer's
                // secondary device. Accepted-contact gate is
                // on the primary identity (or the sender);
                // a pending/unknown identity must not plant
                // a device inventory here.
                let Some(primary) = list_primary.clone() else {
                    return true;
                };
                if !crate::peer_is_accepted_contact(state, &primary)
                    && !crate::peer_is_accepted_contact(state, peer)
                {
                    warn!("device list from {peer} dropped: not an accepted contact");
                    return true;
                }
                // Verify against the primary identity we
                // exchanged; unknown identity = cannot trust.
                let Some(public) = state.peer_public_identity(&primary) else {
                    warn!("device list from {peer}: no exchanged primary identity; dropped");
                    return true;
                };
                if let Some(expected) = state.expected_fingerprint(&primary)
                    && expected != public.fingerprint()
                {
                    warn!("peer primary identity does not match invite fingerprint; dropped");
                    return true;
                }
                // Fingerprint binding: a non-empty primary
                // record fingerprint must name the signing
                // identity (empty is a legacy list).
                if list.devices.iter().find(|d| d.primary).is_some_and(|d| {
                    !d.fingerprint.is_empty() && d.fingerprint != public.fingerprint()
                }) {
                    warn!("device list from {peer} primary fingerprint mismatch; dropped");
                    return true;
                }
                let Ok(verifying) = HybridVerifyingKey::from_bytes(&public.signing_public) else {
                    return true;
                };
                if list.verify(&verifying).is_err() {
                    warn!("device list from {peer} failed verification; dropped");
                    return true;
                }
                let mut held_lists = load_peer_lists(state);
                if apply_peer_list(&mut held_lists, list.clone()) {
                    save_peer_lists(state, &held_lists);
                    // slice5: verified peer list -> trust book
                    // (revoked devices tombstone there too).
                    apply_trust_device_list(state, &primary, list);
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
            // slice5: tombstone merge — a deleted contact
            // is not resurrected by a stale entry; a newer
            // entry revives it.
            let mut tombstones = load_tombstones(state);
            if tombstones.suppresses(&entry.peer_id, entry.updated_millis) {
                return true;
            }
            if tombstones.revive_if_newer(&entry.peer_id, entry.updated_millis) {
                save_tombstones(state, &tombstones);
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
                // Book entry changed: pending/contacts and
                // the redeemed room's Accept row derive
                // from it; refresh_ui paints neither.
                crate::schedule_ui_refresh(
                    state,
                    weak,
                    crate::ui_refresh::CHAT_LIST
                        | crate::ui_refresh::FOLDERS
                        | crate::ui_refresh::CONTACTS
                        | crate::ui_refresh::ROOMS
                        | crate::ui_refresh::MESSAGES,
                );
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
                let ui_state = state.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade() {
                        crate::notification_profiles_app::refresh_profiles_ui(&app, &ui_state);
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
        // slice5: new sync domains. All own-device only.
        LinkedDeviceFrame::SyncConversationInfo { infos, .. } => {
            if !is_own_device(state, peer) {
                warn!("sync-conversation-info from non-own device {peer}; dropped");
                return true;
            }
            if apply_conversation_infos(state, infos.clone()) {
                info!("conversation infos synced from own device {peer}");
                refresh_ui(state, weak);
            }
        }
        LinkedDeviceFrame::SyncContactTombstone {
            peer_id,
            deleted_millis,
        } => {
            if !is_own_device(state, peer) {
                warn!("sync-contact-tombstone from non-own device {peer}; dropped");
                return true;
            }
            if apply_contact_tombstone(state, peer_id, *deleted_millis) {
                info!("contact tombstone synced from own device {peer}");
                refresh_ui(state, weak);
                // Book entry changed: pending/contacts and
                // the redeemed room's Accept row derive
                // from it; refresh_ui paints neither.
                crate::schedule_ui_refresh(
                    state,
                    weak,
                    crate::ui_refresh::CHAT_LIST
                        | crate::ui_refresh::FOLDERS
                        | crate::ui_refresh::CONTACTS
                        | crate::ui_refresh::ROOMS
                        | crate::ui_refresh::MESSAGES,
                );
            }
        }
        LinkedDeviceFrame::SyncMetadata { registers } => {
            if !is_own_device(state, peer) {
                warn!("sync-metadata from non-own device {peer}; dropped");
                return true;
            }
            if apply_metadata(state, registers) {
                info!("profile/settings metadata synced from own device {peer}");
                refresh_ui(state, weak);
            }
        }
        LinkedDeviceFrame::SyncTrust {
            snapshot_json,
            version_millis,
        } => {
            if !is_own_device(state, peer) {
                warn!("sync-trust from non-own device {peer}; dropped");
                return true;
            }
            if apply_trust_snapshot(state, peer, snapshot_json, *version_millis) {
                refresh_ui(state, weak);
            }
        }
        LinkedDeviceFrame::SyncDeviceRename {
            device_id, name, ..
        } => {
            if !is_own_device(state, peer) {
                warn!("sync-device-rename from non-own device {peer}; dropped");
                return true;
            }
            // Only the primary re-signs; a secondary may
            // rename only itself.
            let Some(book) = load_book(state) else {
                return true;
            };
            if book.is_primary() && device_id == peer {
                match rename_device(state, device_id, name) {
                    Ok(()) => refresh_ui(state, weak),
                    Err(refusal) => warn!("device rename refused: {refusal:?}"),
                }
            }
        }
        LinkedDeviceFrame::SyncDeviceLeave { device_id, .. } => {
            if !is_own_device(state, peer) || device_id != peer {
                warn!("sync-device-leave from non-own/mismatched {peer}; dropped");
                return true;
            }
            let Some(book) = load_book(state) else {
                return true;
            };
            if book.is_primary() {
                match unlink(state, device_id) {
                    Ok(()) => {
                        info!("device {device_id} left; unlinked and broadcast");
                        refresh_ui(state, weak);
                    }
                    Err(refusal) => warn!("device leave unlink refused: {refusal:?}"),
                }
            }
        }
        LinkedDeviceFrame::SyncBundle {
            bundle_id,
            begin,
            frame_count,
        } => {
            // Bundle framing is trusted from the primary
            // even before adoption completes (begin may
            // precede the list frame in flight), else own
            // devices only.
            let from_primary = load_book(state).is_some_and(|book| book.primary_id() == Some(peer));
            if !is_own_device(state, peer) && !from_primary {
                return true;
            }
            if *begin {
                let progress = bundle_begin(load_bundle_progress(state), bundle_id, *frame_count);
                save_bundle_progress(state, &progress);
            } else {
                // End must name the open bundle; complete
                // only when every tagged index arrived. A
                // short bundle stays visibly incomplete
                // (catch-up owes the missing domains).
                if let Some(progress) = bundle_end(load_bundle_progress(state), bundle_id) {
                    save_bundle_progress(state, &progress);
                } else {
                    warn!("bundle end for unknown bundle {bundle_id}; ignored");
                }
            }
            refresh_ui(state, weak);
        }
        // slice5: handled before dispatch (count + recurse);
        // unreachable here, kept exhaustive.
        LinkedDeviceFrame::SyncBundleFrame { .. } => {}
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
    fn white_default_seed_missing_theme_into_nonempty_book() {
        // Book already holds a register, theme missing: the
        // explicit theme must still seed (old code seeded
        // only an empty book, so it never synced).
        let mut book = MetadataBook::default();
        assert!(book.set_local("profile.display_name", "Ada", 100, "me"));
        let settings = aether_store::records::SettingsRecord {
            theme: "dark".to_string(),
            theme_chosen: true,
            ..aether_store::records::SettingsRecord::default()
        };
        assert!(seed_missing_metadata(&mut book, &settings, "me"));
        assert_eq!(book.get("settings.theme"), Some("dark"));
        // Existing registers are never overwritten by seeding.
        assert_eq!(book.get("profile.display_name"), Some("Ada"));
        // Seed is undated (millis=1): a dated sibling choice
        // wins over it.
        let mut sibling = MetadataBook::default();
        assert!(sibling.set_local("settings.theme", "light", 50, "sibling"));
        for register in book.snapshot() {
            sibling.apply(register);
        }
        assert_eq!(sibling.get("settings.theme"), Some("light"));
        // Implicit white default never seeds as explicit.
        let mut implicit = MetadataBook::default();
        let _ = seed_missing_metadata(
            &mut implicit,
            &aether_store::records::SettingsRecord::default(),
            "me",
        );
        assert_eq!(implicit.get("settings.theme"), None);
    }

    #[test]
    fn white_default_synced_theme_repaints_live() {
        // Source pin: refresh_ui (the SyncMetadata caller's
        // repaint path) must push the persisted theme into
        // the window + system bars, not just refresh lists.
        let source = include_str!("linked_devices_app.rs");
        let refresh_ui = source
            .split("fn refresh_ui(state: &Arc<AppState>, weak: &Weak<AppWindow>)")
            .nth(1)
            .expect("refresh_ui exists");
        let body = &refresh_ui[..refresh_ui.find("fn park_pending_sync").unwrap_or(2_000)];
        assert!(body.contains("app.set_theme_dark(settings.theme_dark())"));
        assert!(body.contains("apply_theme_system_bars"));
    }

    // slice5 completion: re-join guards + seq-floor
    // preservation, trust replay decision.
    #[test]
    fn slice5_join_book_guards_and_revoked_seq_floor() {
        let primary = Identity::generate();
        let secondary = Identity::generate();
        let mut phone = record("phone", true);
        phone.fingerprint = primary.fingerprint();
        let mut tablet = record("tablet", false);
        tablet.fingerprint = secondary.fingerprint();
        let mut primary_book = LinkedDeviceBook::new_primary(&primary, phone);
        primary_book.begin_link("12345678", 10).unwrap();
        primary_book
            .present_code(tablet.clone(), &blake3_hex(b"12345678"), 11)
            .unwrap();
        let list = primary_book.approve_link(&primary, 12).unwrap();
        let mut adopted = LinkedDeviceBook::new_secondary(
            tablet.clone(),
            "phone",
            Some(primary.to_public_identity()),
            10,
        );
        assert!(adopted.adopt_primary_list(list, "phone", None));
        // Already-linked secondary cannot re-join anywhere.
        assert!(
            join_book(
                Some(adopted.clone()),
                tablet.clone(),
                "phone",
                None,
                None,
                20
            )
            .is_none()
        );
        // Revoked: re-join same primary keeps the revoked
        // book (seq floor), so the pre-revocation list
        // cannot replay-adopt; another primary is refused.
        // Clone before unlink mutates the primary book
        // down to one device: the demote guard below must
        // see the book that still has linked devices.
        let primary_with_linked = primary_book.clone();
        let revoked_list = primary_book.unlink(&primary, "tablet").unwrap();
        assert!(adopted.adopt_primary_list(revoked_list, "phone", None));
        assert!(adopted.is_revoked());
        let rejoined = join_book(
            Some(adopted.clone()),
            tablet.clone(),
            "phone",
            None,
            None,
            21,
        )
        .unwrap();
        assert_eq!(rejoined.list.seq, adopted.list.seq);
        assert!(rejoined.is_revoked());
        assert!(join_book(Some(adopted), tablet.clone(), "other-phone", None, None, 22).is_none());
        // Primary with linked devices cannot demote itself.
        assert!(
            join_book(
                Some(primary_with_linked),
                record("phone", true),
                "other-phone",
                None,
                None,
                23
            )
            .is_none()
        );
        // Invite fingerprint mismatch is never pinned.
        let attacker = Identity::generate();
        assert!(
            join_book(
                None,
                tablet,
                "phone",
                Some(attacker.to_public_identity()),
                Some(&primary.fingerprint()),
                24
            )
            .is_none()
        );
    }

    #[test]
    fn slice5_trust_snapshot_version_decision() {
        assert!(trust_snapshot_version_acceptable(None, 1_000, 1_000));
        assert!(!trust_snapshot_version_acceptable(
            Some(1_000),
            1_000,
            2_000
        ));
        assert!(!trust_snapshot_version_acceptable(Some(1_000), 999, 2_000));
        assert!(trust_snapshot_version_acceptable(Some(1_000), 1_001, 2_000));
        assert!(!trust_snapshot_version_acceptable(None, 0, 2_000));
        // Far-future version must not poison the floor.
        assert!(!trust_snapshot_version_acceptable(None, u64::MAX, 2_000));
    }

    // slice5 completion: bundle counting hypothesis —
    // only tagged indices count, duplicates once, short
    // bundle never completes, replayed begin keeps seen.
    #[test]
    fn slice5_bundle_progress_counts_tagged_unique_only() {
        let mut progress = Some(bundle_begin(None, "b1", 3));
        progress = bundle_note(progress, "b1", 0);
        // Duplicate delivery counts once.
        progress = bundle_note(progress, "b1", 0);
        // Other bundle / out-of-range index never counts.
        assert_eq!(bundle_note(progress.clone(), "other", 1), None);
        assert_eq!(bundle_note(progress.clone(), "b1", 3), None);
        // Replayed begin keeps the seen set.
        let (_, seen, _, _) = bundle_begin(progress.clone(), "b1", 3);
        assert_eq!(seen, vec![0]);
        // End with 1/3 seen: visibly incomplete.
        let (_, seen, total, complete) = bundle_end(progress.clone(), "b1").unwrap();
        assert_eq!((seen.len(), total, complete), (1, 3, false));
        // All indices, any order: complete.
        progress = bundle_note(progress, "b1", 2);
        progress = bundle_note(progress, "b1", 1);
        let (_, seen, _, complete) = bundle_end(progress, "b1").unwrap();
        assert_eq!(seen.len(), 3);
        assert!(complete);
        // End for an unknown bundle is ignored.
        assert_eq!(bundle_end(None, "b1"), None);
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
        assert_eq!(fan_out_targets("me", None, "me"), Vec::<String>::new());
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
