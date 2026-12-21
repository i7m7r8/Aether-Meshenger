//! Contact-request + presence app wiring.
//!
//! Core state machines live in `aether_messaging::{contact,
//! presence}`; this module persists them in the encrypted
//! store (`app_state` blobs, migrating and deleting the
//! legacy plaintext `contact-book.json` / `presence.json`
//! side records), dispatches their ratchet custom frames,
//! sends foreground heartbeats, and surfaces pending requests
//! to the Signal-style contacts UI. Accept is enough: no
//! second verification step.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use aether_messaging::contact::{ContactBook, ContactFrame, ContactOutcome, ContactState};
use aether_messaging::envelope::CustomFrame;
use aether_messaging::presence::{
    PresenceFrame, PresenceHeartbeat, PresencePrivacy, PresenceState, PresenceStatus,
    PresenceTracker,
};
use slint::{ModelRc, SharedString, VecModel, Weak};
use tracing::warn;
use uuid::Uuid;

use crate::{
    AppState, AppWindow, NodeRequest, PendingContactItem, avatar_index, avatar_initial,
    display_name_for, ensure_conversation, format_time, now_millis, patch_chat_presence,
    refresh_chat_list_only, refresh_contacts, refresh_folder_tabs, tr,
};

/// App-state keys in the encrypted store; the legacy file
/// names are kept only so first load can migrate and delete
/// the plaintext side records (audit C5).
const APP_STATE_CONTACT_BOOK: &str = "contact_book";
const APP_STATE_PRESENCE_TRACKER: &str = "presence_tracker";
const LEGACY_CONTACT_BOOK_FILE: &str = "contact-book.json";
const LEGACY_PRESENCE_FILE: &str = "presence.json";

fn remove_legacy(data_dir: &Path, name: &str) {
    if let Err(e) = std::fs::remove_file(data_dir.join(name))
        && e.kind() != std::io::ErrorKind::NotFound
    {
        warn!("could not delete legacy plaintext {name}: {e}");
    }
}

/// Load one record from the encrypted store, migrating (and
/// deleting) its legacy plaintext JSON side file on first
/// load. Missing/corrupt starts empty — contact/presence
/// display state is never worth failing startup over.
fn load_record<T: serde::Serialize + serde::de::DeserializeOwned + Default>(
    store: &aether_store::Store,
    data_dir: &Path,
    key: &str,
    legacy_name: &str,
) -> T {
    match store.get_app_state(key) {
        Ok(Some(record)) => {
            remove_legacy(data_dir, legacy_name);
            record
        }
        Ok(None) => {
            let legacy_path = data_dir.join(legacy_name);
            let record: T = std::fs::read(&legacy_path)
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or_default();
            if legacy_path.exists() {
                save_record(store, data_dir, key, legacy_name, &record);
            }
            record
        }
        Err(e) => {
            warn!("could not load {key} from encrypted store: {e}");
            T::default()
        }
    }
}

fn save_record<T: serde::Serialize>(
    store: &aether_store::Store,
    data_dir: &Path,
    key: &str,
    legacy_name: &str,
    value: &T,
) {
    match store.put_app_state(key, value) {
        Ok(()) => remove_legacy(data_dir, legacy_name),
        Err(e) => warn!("could not save {key}: {e}"),
    }
}

pub fn load_contact_book(store: &aether_store::Store, data_dir: &Path) -> ContactBook {
    load_record(
        store,
        data_dir,
        APP_STATE_CONTACT_BOOK,
        LEGACY_CONTACT_BOOK_FILE,
    )
}

pub fn load_presence_tracker(store: &aether_store::Store, data_dir: &Path) -> PresenceTracker {
    load_record(
        store,
        data_dir,
        APP_STATE_PRESENCE_TRACKER,
        LEGACY_PRESENCE_FILE,
    )
}

pub fn save_contact_book(state: &AppState) {
    if let Ok(book) = state.contact_book.lock() {
        save_record(
            &state.store,
            &state.data_dir,
            APP_STATE_CONTACT_BOOK,
            LEGACY_CONTACT_BOOK_FILE,
            &*book,
        );
    }
}

/// Whether a recorded heartbeat must persist the tracker
/// now: any visible status change (online/away/last-seen/
/// unknown, including the exact last-seen instant of an
/// offline frame) saves at once; a repeat beat that only
/// advances last-seen saves at most once a minute. Without
/// this, every peer's 15 s foreground heartbeat was an
/// encrypted-store write. A kill inside the throttle window
/// leaves last-seen up to a minute early — the safe
/// direction, never fake online.
fn presence_save_due(previous: PresenceStatus, current: PresenceStatus, now: u64) -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST_SAVE_MILLIS: AtomicU64 = AtomicU64::new(0);
    let last = LAST_SAVE_MILLIS.load(Ordering::Relaxed);
    let due = presence_save_due_at(previous, current, last, now);
    if due {
        LAST_SAVE_MILLIS.store(now, Ordering::Relaxed);
    }
    due
}

/// Pure decision behind [`presence_save_due`].
fn presence_save_due_at(
    previous: PresenceStatus,
    current: PresenceStatus,
    last_save_millis: u64,
    now: u64,
) -> bool {
    previous != current
        || last_save_millis == 0
        || now < last_save_millis
        || now - last_save_millis >= 60_000
}

fn save_presence(state: &AppState) {
    if let Ok(tracker) = state.presence_tracker.lock() {
        save_record(
            &state.store,
            &state.data_dir,
            APP_STATE_PRESENCE_TRACKER,
            LEGACY_PRESENCE_FILE,
            &*tracker,
        );
    }
}

/// Presence privacy from settings (string form in
/// `ExtraSettings::presence_privacy`).
pub fn presence_privacy(state: &AppState) -> PresencePrivacy {
    match state
        .extra_settings
        .lock()
        .map_or_default(|guard| guard.presence_privacy.clone())
        .as_str()
    {
        "everyone" => PresencePrivacy::Everyone,
        "hidden" => PresencePrivacy::Hidden,
        _ => PresencePrivacy::ContactsOnly,
    }
}

/// Presence for the pre-call readiness check: same
/// privacy-gated status as the header label, mapped to the
/// readiness enum. Privacy-hidden reads `Unknown`, never
/// "offline" — the check warns, it does not block.
pub fn readiness_presence(
    state: &AppState,
    peer_id: &str,
) -> crate::call_readiness_app::PeerPresence {
    use crate::call_readiness_app::PeerPresence;
    let Ok(tracker) = state.presence_tracker.lock() else {
        return PeerPresence::Unknown;
    };
    match tracker.status_with_privacy(
        peer_id,
        now_millis(),
        presence_privacy(state),
        peer_is_accepted_contact(state, peer_id),
    ) {
        PresenceStatus::Online => PeerPresence::Online,
        PresenceStatus::Away => PeerPresence::Away,
        PresenceStatus::LastSeen(_) => PeerPresence::LastSeen,
        PresenceStatus::Unknown => PeerPresence::Unknown,
    }
}

fn peer_is_accepted_contact(state: &AppState, peer_id: &str) -> bool {
    // One canonical rule for every inbound/outbound gate
    // (accepted-contact inbound audit): accepted in the book,
    // or a legacy contact row with no book entry; a
    // pending/declined/blocked book entry overrides the row.
    crate::peer_is_accepted_contact(state, peer_id)
}

/// Presence eligibility: accepted, or a request *we* sent is
/// still pending. The pending-outgoing side initiated contact,
/// so sharing our heartbeat leaks nothing new; and the peer's
/// heartbeat only exists if they accepted us locally, so
/// recording it before their accept frame lands is honest —
/// without this both phones showed "online: 0" for the whole
/// pending window (and forever if the accept was lost).
/// Pending-incoming / declined / blocked / unknown stay gated.
pub(crate) fn peer_presence_eligible(state: &AppState, peer_id: &str) -> bool {
    if !crate::trust_gate_app::gate_open(state, peer_id) {
        return false;
    }
    if peer_is_accepted_contact(state, peer_id) {
        return true;
    }
    let canonical = state.session.canonical_identity(peer_id);
    state.contact_book.lock().is_ok_and(|book| {
        matches!(book.state(peer_id), Some(ContactState::PendingOutgoing))
            || matches!(book.state(&canonical), Some(ContactState::PendingOutgoing))
    })
}

/// Queue one ratchet custom frame to a peer (best-effort).
/// Returns whether it was actually queued: presence
/// heartbeats must not mark a peer beaten when nothing went
/// out (no known address / full queue), or one transient
/// failure costs a whole saver-cadence of false last-seen.
fn send_custom(state: &AppState, peer_id: &str, conversation_id: Uuid, frame: CustomFrame) -> bool {
    send_custom_logged(state, peer_id, conversation_id, frame, true)
}

/// [`send_custom`] with optional warnings: heartbeats to a
/// peer with no known address yet are routine (offline /
/// not yet resolved), not a warning every retry.
fn send_custom_logged(
    state: &AppState,
    peer_id: &str,
    conversation_id: Uuid,
    frame: CustomFrame,
    log: bool,
) -> bool {
    // No known address is not a dead end: an id-only address
    // still dials — the node merges the route observed on the
    // peer's incoming connection and resolves the id through
    // the public DHT while connecting (same fallback as
    // `reply_addr` for identity exchange). Dropping the frame
    // here stranded contact requests/accepts forever whenever
    // the receiver had never added the sender (no invite
    // address on file) or the known address had been evicted:
    // the session existed, the request retransmitted every
    // 15 s, and every copy died at this lookup.
    let addr = match state.peer_addr(peer_id) {
        Some(addr) => addr,
        None => match peer_id.parse::<iroh::EndpointId>() {
            Ok(id) => iroh::EndpointAddr::new(id),
            Err(_) => {
                if log {
                    warn!("contact/presence frame for {peer_id}: not a valid peer id");
                }
                return false;
            }
        },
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
        if log {
            warn!("contact/presence frame for {peer_id}: node queue full");
        }
        return false;
    }
    true
}

/// Our own presence state right now: online in the
/// foreground, away in the background. The node poll used
/// to heartbeat Online unconditionally, so peers saw
/// "online" for a backgrounded app that might not answer.
pub fn current_presence_state() -> PresenceState {
    if crate::android::app_in_foreground() {
        PresenceState::Online
    } else {
        PresenceState::Away
    }
}

/// Whether we hold a fresh authenticated heartbeat from this
/// peer (online or away). Used to skip redundant DHT
/// candidate lookups for peers already proven reachable.
pub fn peer_freshly_present(state: &AppState, peer_id: &str) -> bool {
    state.presence_tracker.lock().is_ok_and(|tracker| {
        matches!(
            tracker.status(peer_id, now_millis()),
            PresenceStatus::Online | PresenceStatus::Away
        )
    })
}

fn send_contact_frame(state: &AppState, peer_id: &str, frame: &ContactFrame) {
    match frame.to_custom_frame() {
        Ok(custom) => {
            // Request/accept reach every known device of
            // the identity, not only its primary.
            for device in crate::linked_devices_app::peer_device_ids(state, peer_id) {
                send_custom(state, &device, frame.conversation_id, custom.clone());
            }
        }
        Err(e) => warn!("could not encode contact frame: {e}"),
    }
}

/// After adding a contact by invite/QR: record + send the
/// contact request (accept from the other side is enough).
pub fn request_contact(state: &AppState, peer_id: &str, conversation_id: Uuid) {
    // Already accepted (re-adding an existing contact): do
    // not send a fresh request — the book would hand back
    // the old request frame and the peer would re-notify.
    // A crossed PendingIncoming still goes through: the
    // book turns our request into the accept.
    if state
        .contact_book
        .lock()
        .is_ok_and(|book| book.state(peer_id) == Some(ContactState::Accepted))
    {
        return;
    }
    let display_name = state
        .store
        .settings()
        .map_or_default(|settings| settings.display_name);
    let frame = state.contact_book.lock().ok().and_then(|mut book| {
        // Keep the conversation the app already created for
        // this peer when the book is fresh: seed via request,
        // then adopt the app conversation id is not possible
        // through the core API, so the book's proposed id is
        // the agreed one and `ensure_conversation` creates it
        // on accept. `conversation_id` is only the local row.
        let _ = conversation_id;
        book.request(&state.local_peer_id, peer_id, Some(&display_name), None)
            .ok()
    });
    if let Some(frame) = frame {
        save_contact_book(state);
        send_contact_frame(state, peer_id, &frame);
        crate::linked_devices_app::sync_contact_to_own_devices(state, peer_id);
    }
}

/// Retransmit every still-pending outgoing contact request
/// (throttled to one round per 15 s, called from the node
/// tick). The first send is best-effort and routinely races
/// session establishment — no ratchet yet means the frame is
/// dropped — or a stale address; without retransmission the
/// request never arrives, the peer gets no notification, and
/// the sender waits forever. When no session exists yet the
/// handshake is (re)started on a worker thread first; the
/// next round sends over the fresh session. Duplicate
/// requests are harmless receiver-side (adopted ids, no
/// second notification), and an already-accepted peer
/// re-sends its accept, which also heals a lost accept.
pub fn resend_pending_requests(state: &Arc<AppState>) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST_ROUND_MILLIS: AtomicU64 = AtomicU64::new(0);
    let now = now_millis();
    let last = LAST_ROUND_MILLIS.load(Ordering::Relaxed);
    if now.saturating_sub(last) < 15_000
        || LAST_ROUND_MILLIS
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    resend_due_accepts(state);
    let pending: Vec<String> = state.contact_book.lock().map_or_default(|book| {
        book.pending_outgoing()
            .into_iter()
            .map(|entry| entry.peer_id.clone())
            .collect()
    });
    for peer_id in pending {
        // Wake the peer's distributor endpoint (throttled
        // inside the push manager): a backgrounded/frozen
        // receiver cannot answer identity/handshake/request
        // frames until something raises it, and the request
        // retransmit alone only dials a sleeping phone.
        // The ping names only our endpoint id; the receiver
        // bounds non-accepted wakes (see push.rs).
        {
            let state = state.clone();
            let peer_id = peer_id.clone();
            let handle = state.runtime.handle().clone();
            handle.spawn(async move {
                let _ = state.push.wake_peer(&peer_id, &state.local_peer_id).await;
            });
        }
        if state.session.has_session(&peer_id) {
            // Rebuild the identical request frame (same
            // request/conversation ids) and send it again —
            // but refresh the dial candidates through the
            // public DHT first, on a worker thread. With a
            // session but a stale invite address (peer moved
            // networks since the invite was captured) every
            // retransmission dialled the same dead candidate
            // and failed silently in the node task, while the
            // peer's fresh DHT record sat unread: the request
            // never arrived however long both phones stayed
            // online. The lookup merges fresh candidates ahead
            // of the known set and is negative-cached, so this
            // does not stall the tick or hammer the DHT.
            let display_name = state
                .store
                .settings()
                .map_or_default(|settings| settings.display_name);
            let frame = state.contact_book.lock().ok().and_then(|mut book| {
                book.request(&state.local_peer_id, &peer_id, Some(&display_name), None)
                    .ok()
            });
            if let Some(frame) = frame {
                let state = state.clone();
                std::thread::spawn(move || {
                    let _ = state.lookup_peer_via_dht(&peer_id);
                    send_contact_frame(&state, &peer_id, &frame);
                });
            }
        } else {
            // No ratchet yet: (re)start identity exchange +
            // handshake off the tick thread (DHT lookup can
            // block); a later round sends the request.
            let state = state.clone();
            std::thread::spawn(move || {
                if let Err(e) = crate::establish_peer_session(&state, &peer_id) {
                    warn!("contact request session setup for {peer_id} deferred: {e}");
                }
            });
        }
    }
}

/// Accept-frame retransmission schedule: peer -> (rounds
/// left, next round millis). The accept is a single
/// best-effort ratchet frame; if its dial fails (peer
/// backgrounded, stale address, session lost to a restart
/// on either side) nothing ever re-sent it — the accepter
/// showed Accepted, the requester stayed pending forever,
/// and only a duplicate request (which a backgrounded
/// requester may never send) healed it. Bounded rounds on
/// the existing 15 s retransmit tick; duplicate accepts are
/// ignored receiver-side.
fn accept_resend_schedule() -> &'static std::sync::Mutex<HashMap<String, (u8, u64)>> {
    static SCHEDULE: std::sync::OnceLock<std::sync::Mutex<HashMap<String, (u8, u64)>>> =
        std::sync::OnceLock::new();
    SCHEDULE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn schedule_accept_resends(peer_id: &str) {
    if let Ok(mut schedule) = accept_resend_schedule().lock() {
        schedule.insert(peer_id.to_string(), (4, now_millis() + 15_000));
    }
}

/// One due accept-retransmit round, called from
/// [`resend_pending_requests`]' tick.
fn resend_due_accepts(state: &AppState) {
    let now = now_millis();
    let due: Vec<String> = accept_resend_schedule()
        .lock()
        .map_or_default(|mut schedule| {
            let mut due = Vec::new();
            schedule.retain(|peer_id, (rounds, next)| {
                if *rounds == 0 {
                    return false;
                }
                if now >= *next {
                    *rounds -= 1;
                    *next = now + 15_000;
                    due.push(peer_id.clone());
                }
                *rounds > 0
            });
            due
        });
    for peer_id in due {
        // No session (restart since the request landed):
        // the accept cannot be encrypted yet. Heal the
        // session on a worker; a later round sends over it.
        if !state.session.has_session(&peer_id) {
            warn!("accept resend for {peer_id} waiting on a session");
            continue;
        }
        if let Some(frame) = state
            .contact_book
            .lock()
            .ok()
            .and_then(|book| book.accept_frame_for(&state.local_peer_id, &peer_id))
        {
            send_contact_frame(state, &peer_id, &frame);
        }
    }
}

/// Accept a pending incoming request from the UI.
pub fn accept_contact(state: &AppState, peer_id: &str) -> anyhow::Result<()> {
    let frame = state
        .contact_book
        .lock()
        .map_err(|_| anyhow::anyhow!("contact book unavailable"))?
        .accept(&state.local_peer_id, peer_id)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    save_contact_book(state);
    crate::trust_gate_app::note_accepted(state, peer_id);
    state
        .push
        .cancel_contact_request_notification(&frame.conversation_id.to_string());
    ensure_conversation(state, &frame.conversation_id.to_string(), peer_id);
    send_contact_frame(state, peer_id, &frame);
    schedule_accept_resends(peer_id);
    crate::linked_devices_app::sync_contact_to_own_devices(state, peer_id);
    send_presence_heartbeats_to(state, &[peer_id.to_string()], current_presence_state());
    Ok(())
}

/// Decline a pending incoming request from the UI.
pub fn decline_contact(state: &AppState, peer_id: &str) -> anyhow::Result<()> {
    let frame = state
        .contact_book
        .lock()
        .map_err(|_| anyhow::anyhow!("contact book unavailable"))?
        .decline(&state.local_peer_id, peer_id)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    save_contact_book(state);
    // Arm the trust gate's discard cutoffs: a replayed
    // pre-decline request (fresh id included) and any
    // re-request inside the cooldown are discarded silently.
    crate::trust_gate_app::note_declined(state, peer_id);
    // Silent decline (external-handoffs audit): the requester
    // is not told the exact decline moment, matching Signal.
    // `frame` is the local tombstone only; it is never sent
    // to the requester — but own devices sync the decline.
    state
        .push
        .cancel_contact_request_notification(&frame.conversation_id.to_string());
    let _ = frame;
    crate::linked_devices_app::sync_contact_to_own_devices(state, peer_id);
    Ok(())
}

/// Handle a contact/presence custom frame. Returns `true`
/// when the kind was one of ours.
pub fn handle_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &CustomFrame,
) -> bool {
    if let Ok(Some(frame)) = PresenceFrame::from_custom_frame(custom) {
        // Presence gate: accepted, or pending-outgoing (see
        // `peer_presence_eligible`). A pending-incoming /
        // declined / unknown peer's heartbeat is not
        // recorded, does not clear a delivery retry gate,
        // and does not repaint presence. (The central
        // envelope gate already drops these; this keeps the
        // handler safe if called directly.)
        if !peer_presence_eligible(state, peer) {
            return true;
        }
        // Record under the identity, not the device: a
        // heartbeat from the peer's tablet is that peer
        // being online, and the header looks the identity up.
        // The frame must still name the authenticated device
        // or its identity: rewriting `peer_id` unchecked
        // would accept a frame claiming to be someone else
        // and silently re-attribute it.
        let canonical = state.session.canonical_identity(peer);
        if frame.peer_id != peer && frame.peer_id != canonical {
            warn!(
                "presence frame from {peer} names {}; dropped",
                frame.peer_id
            );
            return true;
        }
        let canonical_frame = PresenceFrame {
            peer_id: canonical.clone(),
            ..frame.clone()
        };
        let now = now_millis();
        let (recorded, save_due) =
            state
                .presence_tracker
                .lock()
                .map_or((false, false), |mut tracker| {
                    let previous = tracker.status(&canonical, now);
                    let recorded = tracker.record(&canonical, &canonical_frame, now);
                    let current = tracker.status(&canonical, now);
                    // Persist on a visible change at once; a repeat
                    // heartbeat only advances last-seen, so its
                    // encrypted-store write is throttled (below)
                    // instead of one write per peer per beat.
                    (
                        recorded,
                        recorded && presence_save_due(previous, current, now),
                    )
                });
        if recorded {
            if save_due {
                save_presence(state);
            }
            // Peer is reachable again (online or away: both
            // are a live authenticated heartbeat): drop any
            // adaptive delivery retry gate so queued mail
            // flushes on the next cycle, not after a learned
            // delay.
            if matches!(frame.state, PresenceState::Online | PresenceState::Away) {
                crate::delivery_planner_app::clear_gate(state, &canonical);
            }
            // Targeted: patch only this peer's presence on
            // its chat rows / the open header, and only when
            // the rendered value changed. A repeat heartbeat
            // repaints nothing; previously every heartbeat
            // rebuilt the chat list with its full cascade.
            let weak = weak.clone();
            let state = state.clone();
            let peer = canonical;
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    patch_chat_presence(&app, &state, &peer);
                }
            });
        }
        return true;
    }
    match ContactFrame::from_custom_frame(custom) {
        Ok(Some(frame)) => {
            // Trust gate admission for requests: blocked /
            // revoked-device / identity-changed / replayed
            // pre-decline / in-cooldown requests are discarded
            // before the contact book (and notification) ever
            // sees them. Accept/decline/block frames keep
            // their existing bound-to-request checks.
            if frame.action == aether_messaging::contact::ContactAction::Request
                && frame.peer_id == peer
                && !matches!(
                    crate::trust_gate_app::admit_contact_request(state, peer, frame.created_millis),
                    aether_messaging::trust::RequestAdmission::Admit
                        // Already accepted: let the contact book
                        // ignore it and re-send our lost accept.
                        | aether_messaging::trust::RequestAdmission::Discard(
                            aether_messaging::trust::DiscardReason::AlreadyAccepted
                        )
                )
            {
                return true;
            }
            let outcome = state
                .contact_book
                .lock()
                .map(|mut book| book.apply_remote_frame(peer, &frame));
            if let Ok(outcome) = outcome {
                save_contact_book(state);
                on_contact_outcome(state, weak, &frame, outcome);
            }
            true
        }
        Ok(None) => false,
        Err(e) => {
            warn!("bad contact frame from {peer}: {e}");
            true
        }
    }
}

/// Post the contact-request notification: heads-up with
/// Accept / Decline shade actions (no Reply — replying before
/// accepting would bypass the accept flow), tap opens
/// Contacts where the same request sits in the banner/list.
/// One helper for the first arrival and the duplicate-request
/// re-notify, so the two can never drift apart.
pub fn notify_contact_request(state: &AppState, peer_id: &str, conversation_id: Uuid) {
    if !state
        .extra_settings
        .lock()
        .map_or(true, |guard| guard.notifications)
    {
        return;
    }
    let name = display_name_for(state, peer_id);
    let mut request = aether_push::NotificationRequest::plain_with_kind(
        aether_push::NotificationKind::ContactRequest,
        &name,
        tr(state, "Contact request", "যোগাযোগের অনুরোধ"),
        &conversation_id.to_string(),
    );
    request.peer_id = peer_id.to_string();
    request.labels.summary = tr(state, "New messages", "নতুন বার্তা").to_string();
    request.labels.accept = tr(state, "Accept", "গ্রহণ করুন").to_string();
    request.labels.decline = tr(state, "Decline", "প্রত্যাখ্যান").to_string();
    state.push.notify_request(request);
}

fn on_contact_outcome(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    frame: &ContactFrame,
    outcome: ContactOutcome,
) {
    match outcome {
        ContactOutcome::RequestReceived { peer_id } => {
            // Persist a contact row so the requester is named
            // in the pending list / notification.
            if state.store.get_contact(&peer_id).ok().flatten().is_none() {
                let name = frame
                    .display_name
                    .clone()
                    .unwrap_or_else(|| peer_id.chars().take(12).collect());
                let _ = state
                    .store
                    .put_contact(&aether_store::records::ContactRecord {
                        peer_id: peer_id.clone(),
                        display_name: name,
                        safety_number: None,
                        verified: false,
                        blocked: false,
                        push_endpoint: None,
                        created_millis: now_millis(),
                    });
            }
            crate::trust_gate_app::note_pending(state, &peer_id);
            notify_contact_request(state, &peer_id, frame.conversation_id);
        }
        ContactOutcome::Accepted {
            peer_id,
            conversation_id,
        } => {
            // Crossed requests (or their accept landing):
            // answer with our accept too. If this outcome
            // came from their request crossing ours, they
            // may still be pending on a request of ours
            // that never arrived; without this reply both
            // sides wait on the other. Duplicate accepts
            // are ignored receiver-side.
            if frame.action == aether_messaging::contact::ContactAction::Request
                && let Some(accept) = state
                    .contact_book
                    .lock()
                    .ok()
                    .and_then(|book| book.accept_frame_for(&state.local_peer_id, &peer_id))
            {
                send_contact_frame(state, &peer_id, &accept);
                schedule_accept_resends(&peer_id);
            }
            crate::trust_gate_app::note_accepted(state, &peer_id);
            ensure_conversation(state, &conversation_id.to_string(), &peer_id);
            send_presence_heartbeats_to(state, &[peer_id.clone()], current_presence_state());
            // Advertise our feature set so the peer can gate
            // negotiated features honestly; their reply (on
            // learned update) converges both sides.
            crate::capabilities_app::send_advertisement(state, conversation_id, &peer_id);
        }
        ContactOutcome::Declined { .. } | ContactOutcome::Blocked { .. } => {}
        ContactOutcome::Ignored { peer_id, .. } => {
            // A request arriving again from a peer we already
            // accepted means our accept frame was lost: re-send
            // it, or they stay pending (and cannot call/message)
            // while we show accepted. A duplicate still-pending
            // request re-notifies, so a request whose first
            // notification was suppressed/missed surfaces again
            // on the sender's retransmission round.
            if frame.action == aether_messaging::contact::ContactAction::Request {
                let accept = state
                    .contact_book
                    .lock()
                    .ok()
                    .and_then(|book| book.accept_frame_for(&state.local_peer_id, &peer_id));
                if let Some(accept) = accept {
                    send_contact_frame(state, &peer_id, &accept);
                } else if state
                    .contact_book
                    .lock()
                    .is_ok_and(|book| book.state(&peer_id) == Some(ContactState::PendingIncoming))
                {
                    notify_contact_request(state, &peer_id, frame.conversation_id);
                }
            }
        }
    }
    // Whatever just changed in the book (request received,
    // accepted, declined, blocked) converges on own devices.
    crate::linked_devices_app::sync_contact_to_own_devices(state, &frame.peer_id);
    refresh_ui(state, weak);
}

fn refresh_ui(state: &Arc<AppState>, weak: &Weak<AppWindow>) {
    let weak = weak.clone();
    let state = state.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            // Contact outcomes change the chat list, folder
            // counts (accepted = new conversation), contacts
            // and pending requests — not stories, the node
            // pill or the pinned bar.
            refresh_chat_list_only(&app, &state);
            refresh_folder_tabs(&app, &state);
            refresh_contacts(&app, &state);
            refresh_pending_contacts(&app, &state);
        }
    });
}

/// Pending incoming requests for the contacts UI (Signal
/// message-requests style), oldest first, EN/BN labels.
pub fn refresh_pending_contacts(app: &AppWindow, state: &AppState) {
    let items: Vec<PendingContactItem> = state.contact_book.lock().map_or_default(|book| {
        book.pending_incoming()
            .into_iter()
            .map(|entry| {
                let name = entry
                    .display_name
                    .clone()
                    .unwrap_or_else(|| display_name_for(state, &entry.peer_id));
                PendingContactItem {
                    initial: SharedString::from(avatar_initial(&name)),
                    avatar_index: avatar_index(&entry.peer_id),
                    name: SharedString::from(name),
                    peer_id: SharedString::from(entry.peer_id.clone()),
                    greeting: SharedString::from(entry.greeting.clone().unwrap_or_default()),
                }
            })
            .collect()
    });
    app.set_pending_contacts(ModelRc::new(VecModel::from(items)));
}

/// `(local day difference, local HH:MM)` for a last-seen
/// instant, given the UTC offsets (minutes, east positive)
/// at that instant and at `now`. Pure for tests: the label
/// must read in the device's local time — a bare UTC clock
/// was hours off for most users and said nothing about
/// which day it was.
fn last_seen_local(millis: u64, now: u64, offset_at_millis: i32, offset_now: i32) -> (i64, String) {
    let local = i64::try_from(millis).unwrap_or(i64::MAX) + i64::from(offset_at_millis) * 60_000;
    let local_now = i64::try_from(now).unwrap_or(i64::MAX) + i64::from(offset_now) * 60_000;
    let day_diff = local_now.div_euclid(86_400_000) - local.div_euclid(86_400_000);
    let clock = format_time(u64::try_from(local.rem_euclid(86_400_000)).unwrap_or(0));
    (day_diff, clock)
}

/// Localised last-seen label: today shows the local clock,
/// yesterday is named, older is an honest day count (the
/// 30 s presence patch repaints it as days pass).
fn last_seen_label(state: &AppState, millis: u64, now: u64) -> String {
    let (day_diff, clock) = last_seen_local(
        millis,
        now,
        crate::notification_profiles_app::local_utc_offset_minutes_at(millis),
        crate::notification_profiles_app::local_utc_offset_minutes_at(now),
    );
    let (en, bn) = match day_diff {
        i64::MIN..=0 => (format!("last seen {clock}"), format!("শেষ দেখা {clock}")),
        1 => (
            format!("last seen yesterday {clock}"),
            format!("শেষ দেখা গতকাল {clock}"),
        ),
        days => (
            format!("last seen {days} days ago"),
            format!("শেষ দেখা {days} দিন আগে"),
        ),
    };
    tr(state, &en, &bn).to_string()
}

/// Header/chat-list presence from authenticated heartbeats:
/// `(known, online, label)`. `None` when no heartbeat is
/// known / privacy hides it — caller falls back to LAN.
pub fn presence_label(state: &AppState, peer_id: &str) -> Option<(bool, bool, String)> {
    let now = now_millis();
    let status = state.presence_tracker.lock().ok()?.status_with_privacy(
        peer_id,
        now,
        presence_privacy(state),
        peer_presence_eligible(state, peer_id),
    );
    match status {
        PresenceStatus::Online => Some((true, true, tr(state, "online", "অনলাইন").to_string())),
        PresenceStatus::Away => Some((true, false, tr(state, "away", "দূরে").to_string())),
        PresenceStatus::LastSeen(millis) => {
            Some((true, false, last_seen_label(state, millis, now)))
        }
        PresenceStatus::Unknown => None,
    }
}

/// Send throttled presence heartbeats to accepted contacts
/// (foreground cadence; the node poll calls this, the
/// per-peer throttle enforces the cadence / state-change).
pub fn send_presence_heartbeats(state: &AppState, presence: PresenceState) {
    send_presence_heartbeats_with_interval(
        state,
        presence,
        aether_messaging::presence::PRESENCE_HEARTBEAT_MILLIS,
    );
}

/// The battery policy's heartbeat cadence currently in
/// force. Forced beats announce this — not the foreground
/// 15 s — or a saver/critical peer flaps to last-seen
/// minutes after a forced beat while the next regular beat
/// is still minutes away.
fn current_heartbeat_interval_millis(state: &AppState) -> u64 {
    state.node_schedule.lock().map_or(
        aether_messaging::presence::PRESENCE_HEARTBEAT_MILLIS,
        |schedule| {
            u64::try_from(schedule.heartbeat_interval.as_millis())
                .unwrap_or(aether_messaging::presence::PRESENCE_HEARTBEAT_MILLIS)
                .max(1_000)
        },
    )
}

/// [`send_presence_heartbeats`] at the battery policy's
/// cadence. `interval_millis == 0` forces a beat to every
/// contact now (network changed under us) while still
/// announcing the cadence in force for the next beat.
pub fn send_presence_heartbeats_with_interval(
    state: &AppState,
    presence: PresenceState,
    interval_millis: u64,
) {
    if interval_millis == 0 {
        send_heartbeats(
            state,
            None,
            presence,
            current_heartbeat_interval_millis(state),
            true,
        );
    } else {
        send_heartbeats(state, None, presence, interval_millis, false);
    }
}

/// Heartbeat specific peers immediately, ignoring the
/// cadence throttle: a contact just accepted, or a peer the
/// DHT just showed online with fresh dial candidates (the
/// outbound beat also punches our NAT mapping open for
/// their simultaneous dial). Targeted, so one peer coming
/// online does not beat every contact on the list.
pub fn send_presence_heartbeats_to(state: &AppState, peer_ids: &[String], presence: PresenceState) {
    send_heartbeats(
        state,
        Some(peer_ids),
        presence,
        current_heartbeat_interval_millis(state),
        true,
    );
}

/// A heartbeat frame was queued but the actual send failed
/// (dial to a stale address, no session yet, transport
/// error): schedule the throttle's retry instead of leaving
/// the peer marked beaten for the whole cadence. Queueing
/// alone used to count as sent, so one failed dial at saver
/// cadence cost up to 10 minutes of false away/last-seen —
/// and a foreground return whose first Online beat failed
/// kept showing the previous Away until the next beat.
/// `peer_id` is the device the frame was addressed to; for
/// the primary device that is the identity the throttle is
/// keyed by.
pub(crate) fn note_heartbeat_send_failed(state: &AppState, peer_id: &str) {
    if let Ok(mut beats) = state.presence_heartbeats.lock()
        && let Some(beat) = beats.get_mut(peer_id)
    {
        beat.note_failed(now_millis(), current_heartbeat_interval_millis(state));
    }
}

fn send_heartbeats(
    state: &AppState,
    only_peers: Option<&[String]>,
    presence: PresenceState,
    interval_millis: u64,
    force: bool,
) {
    let privacy = presence_privacy(state);
    if privacy == PresencePrivacy::Hidden && presence != PresenceState::Offline {
        return;
    }
    // One offline frame always goes out (even when hidden)
    // so peers stop showing us online immediately instead of
    // waiting out the presence TTL.
    let share_privacy = if presence == PresenceState::Offline {
        PresencePrivacy::Everyone
    } else {
        privacy
    };
    let peers: Vec<String> = match only_peers {
        Some(peer_ids) => peer_ids.to_vec(),
        None => {
            // Store contacts ∪ accepted / pending-outgoing
            // book entries: an accepted peer with no contact
            // row (accept paths that only ensure a
            // conversation, linked-device sync) otherwise
            // never received a regular heartbeat.
            let mut peers: Vec<String> = state
                .store
                .list_contacts()
                .unwrap_or_default()
                .into_iter()
                .filter(|contact| !contact.blocked)
                .map(|contact| contact.peer_id.clone())
                .collect();
            if let Ok(book) = state.contact_book.lock() {
                for peer_id in book.accepted_peers().into_iter().chain(
                    book.pending_outgoing()
                        .into_iter()
                        .map(|entry| entry.peer_id.clone()),
                ) {
                    if !peers.contains(&peer_id) {
                        peers.push(peer_id);
                    }
                }
            }
            peers
        }
    };
    let now = now_millis();
    // The cadence receivers should expect the next beat at
    // is the cadence in force, forced beat or not: the
    // receiver-side fresh window is sized from it.
    let announced_interval = if interval_millis == 0 {
        current_heartbeat_interval_millis(state)
    } else {
        interval_millis
    };
    for peer_id in peers {
        // Declined/blocked in the book: never beat them,
        // whatever the privacy mode — under Everyone they
        // otherwise got a heartbeat every cadence forever,
        // leaking presence to someone the user turned away
        // (their side drops it as non-accepted anyway).
        if state.contact_book.lock().is_ok_and(|book| {
            matches!(
                book.state(&peer_id),
                Some(ContactState::Declined | ContactState::Blocked)
            )
        }) {
            continue;
        }
        let is_contact = peer_presence_eligible(state, &peer_id);
        if !share_privacy.may_share(is_contact) {
            continue;
        }
        let due = state.presence_heartbeats.lock().is_ok_and(
            |mut beats: std::sync::MutexGuard<'_, HashMap<String, PresenceHeartbeat>>| {
                let beat = beats.entry(peer_id.clone()).or_default();
                if force {
                    // Restart the cadence clock from the
                    // forced beat instead of leaving the old
                    // clock to fire a duplicate regular beat
                    // moments later.
                    beat.note_sent(presence, now);
                    true
                } else {
                    beat.should_send_with_interval(
                        presence,
                        now,
                        share_privacy,
                        is_contact,
                        announced_interval,
                    )
                }
            },
        );
        if !due {
            continue;
        }
        let conversation_id = state
            .contact_book
            .lock()
            .ok()
            .and_then(|book| book.get(&peer_id).map(|entry| entry.conversation_id))
            .unwrap_or_else(Uuid::now_v7);
        let frame = PresenceFrame::new(state.local_peer_id.clone(), presence, now)
            .with_next_heartbeat_millis(announced_interval);
        let mut queued = false;
        if let Ok(custom) = frame.to_custom_frame() {
            // Every known device of the identity: presence
            // on the phone must show on the tablet too.
            for device in crate::linked_devices_app::peer_device_ids(state, &peer_id) {
                queued |=
                    send_custom_logged(state, &device, conversation_id, custom.clone(), false);
            }
        }
        if !queued {
            // Nothing went out (no known address yet / queue
            // full): retry soon instead of marking the peer
            // beaten for the whole battery cadence.
            if let Ok(mut beats) = state.presence_heartbeats.lock()
                && let Some(beat) = beats.get_mut(&peer_id)
            {
                beat.note_failed(now, announced_interval);
            }
        }
    }
}

/// Contact state label for diagnostics/UI, EN/BN.
#[must_use]
#[expect(dead_code)] // kept for the wiring that consumes it; not yet called
pub fn contact_state_label(state: &AppState, peer_id: &str) -> String {
    match state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.state(peer_id))
    {
        Some(ContactState::PendingOutgoing) => {
            tr(state, "Request sent", "অনুরোধ পাঠানো হয়েছে").to_string()
        }
        Some(ContactState::PendingIncoming) => {
            tr(state, "Wants to connect", "যোগাযোগ করতে চায়").to_string()
        }
        Some(ContactState::Accepted) => tr(state, "Connected", "সংযুক্ত").to_string(),
        Some(ContactState::Declined) => tr(state, "Declined", "প্রত্যাখ্যাত").to_string(),
        Some(ContactState::Blocked) => tr(state, "Blocked", "ব্লক করা").to_string(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn side_records_migrate_into_encrypted_store_and_corrupt_starts_empty() {
        let dir = std::env::temp_dir().join(format!("aether-cp-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let store =
            aether_store::Store::open(dir.join("aether.db"), zeroize::Zeroizing::new([7u8; 32]))
                .unwrap();
        let mut book = ContactBook::new();
        book.request("me", "bob", Some("Me"), None).unwrap();
        std::fs::write(
            dir.join("contact-book.json"),
            serde_json::to_vec(&book).unwrap(),
        )
        .unwrap();
        // Legacy plaintext migrates into the encrypted store
        // and the side file is deleted; reload is store-only.
        assert_eq!(load_contact_book(&store, &dir), book);
        assert!(!dir.join("contact-book.json").exists());
        assert_eq!(load_contact_book(&store, &dir), book);
        std::fs::write(dir.join("presence.json"), b"not json").unwrap();
        assert_eq!(load_presence_tracker(&store, &dir), PresenceTracker::new());
        assert!(!dir.join("presence.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn last_seen_label_uses_local_day_and_clock() {
        // 2026-12-20 20:00 UTC; Dhaka offset +360.
        let day = 20_807_u64 * 86_400_000;
        let now = day + 20 * 3_600_000;
        // Seen 30 min ago: local clock 01:30, same local
        // day as now (02:00 local) — not UTC 19:30.
        assert_eq!(
            last_seen_local(now - 30 * 60_000, now, 360, 360),
            (0, "01:30".to_string())
        );
        // Seen at 17:00 UTC = 23:00 local yesterday.
        assert_eq!(
            last_seen_local(day + 17 * 3_600_000, now, 360, 360),
            (1, "23:00".to_string())
        );
        // Three local days back, and a negative-offset zone.
        assert_eq!(last_seen_local(now - 3 * 86_400_000, now, 360, 360).0, 3);
        assert_eq!(
            last_seen_local(day + 2 * 3_600_000, day + 12 * 3_600_000, -300, -300),
            (1, "21:00".to_string())
        );
    }

    #[test]
    fn presence_save_throttles_repeat_beats_only() {
        // Repeat online beat inside a minute: no store write.
        assert!(!presence_save_due_at(
            PresenceStatus::Online,
            PresenceStatus::Online,
            100_000,
            115_000
        ));
        // A minute later the advanced last-seen persists.
        assert!(presence_save_due_at(
            PresenceStatus::Online,
            PresenceStatus::Online,
            100_000,
            160_000
        ));
        // Visible changes save at once, including an offline
        // frame's exact last-seen instant.
        assert!(presence_save_due_at(
            PresenceStatus::Online,
            PresenceStatus::LastSeen(115_000),
            100_000,
            115_000
        ));
        assert!(presence_save_due_at(
            PresenceStatus::Unknown,
            PresenceStatus::Away,
            100_000,
            100_001
        ));
    }
}
