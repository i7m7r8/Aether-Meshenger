//! Emergency SOS mesh broadcast + trusted circle, app layer.
//!
//! Core: `aether_messaging::sos`. This module wires it:
//!
//! - The trusted circle and the seen-alert book live in the
//!   encrypted store (`app_state` keys `sos_circle` /
//!   `sos_book`) — never plaintext side files.
//! - Sending: one tap signs an alert (with a real GPS fix
//!   when the platform gives one within a short wait, never
//!   a fabricated position) and fans it out to every circle
//!   member we can dial. The status line reports exactly how
//!   many members it was queued to — an SOS to an empty
//!   circle says so instead of pretending.
//! - Receiving: signature verified, bound to the known
//!   contact key when the origin is known (labelled
//!   unverified when not), blocked senders dropped, dedupe
//!   and flood bound from the core book. A new alert raises
//!   a banner on every page plus a system notification that
//!   bypasses per-chat mute and notification profiles — that
//!   is the point of an SOS — but never a block.
//! - Relaying: when relay is on, a new alert is forwarded to
//!   my circle (except where it came from) with one hop
//!   spent, so circles mesh outward. Relay reveals to my
//!   circle that an alert passed through me; the toggle and
//!   the UI note say so.
//! - Ack: "I'm responding" sends a signed ack back to the
//!   origin — direct when a path exists, otherwise along
//!   the reverse mesh route (each relay remembers the peer
//!   it first received the alert from), otherwise into the
//!   origin's DHT mailbox. The origin's banner counts
//!   acknowledgers. Cancel: origin-signed, fanned out like
//!   the alert, clears banners it reaches.
//! - DHT mailbox (`aether_messaging::sos_mailbox`): alert /
//!   cancel copies for circle members who could not be
//!   reached live are deposited encrypted on the public
//!   mainline DHT, and this device polls its circle's slots
//!   (throttled) so an SOS sent while this phone was offline
//!   still surfaces — sender offline by then is fine, the
//!   deposit is already on volunteer DHT nodes. Best-effort
//!   with honest stored counts, never "delivered". Nothing
//!   publishes or polls when DHT discovery is off.
//!
//! Honest limits: delivery needs at least one circle member
//! reachable (directly or through relaying circles) — with
//! no network path at all nothing can leave the phone, and
//! the status line says how many were actually queued. This
//! is not a replacement for calling emergency services; the
//! UI note says that too.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aether_crypto::kem::HybridKemPublicKey;
use aether_messaging::envelope::CustomFrame;
use aether_messaging::sos::{
    SOS_ACK_DEFAULT_HOPS, SOS_DEFAULT_HOPS, SOS_DEFAULT_TTL_MILLIS, SosAck, SosAckRoute, SosAlert,
    SosBook, SosCancel, SosDecision, SosKind, SosLocation, TrustedCircle,
};
use aether_messaging::sos_mailbox::{
    SosMailboxLookup, SosMailboxPayload, SosMailboxSlot, fetch_sos_mailbox, publish_sos_mailbox,
};
use slint::{SharedString, Weak};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, AppWindow, NodeRequest, app_weak, display_name_for, hex_decode, is_blocked,
    now_millis, rendezvous_app, run_in_background, show_error, tr,
};

const CIRCLE_KEY: &str = "sos_circle";
const BOOK_KEY: &str = "sos_book";
/// Short GPS wait before sending: an emergency alert must
/// not sit behind a 20 s fix timeout. No fix in time = send
/// without location and say so.
const SOS_GPS_WAIT_MILLIS: u64 = 5_000;

static CIRCLE: Mutex<Option<TrustedCircle>> = Mutex::new(None);
static BOOK: Mutex<Option<SosBook>> = Mutex::new(None);

fn with_circle<R>(state: &AppState, f: impl FnOnce(&mut TrustedCircle) -> R) -> R {
    let mut guard = CIRCLE.lock().unwrap_or_else(|p| p.into_inner());
    if guard.is_none() {
        *guard = Some(
            state
                .store
                .get_app_state(CIRCLE_KEY)
                .ok()
                .flatten()
                .unwrap_or_default(),
        );
    }
    let circle = guard.as_mut().expect("circle just loaded");
    let result = f(circle);
    if let Err(e) = state.store.put_app_state(CIRCLE_KEY, circle) {
        warn!("sos circle could not be persisted: {e}");
    }
    result
}

fn with_book<R>(state: &AppState, f: impl FnOnce(&mut SosBook) -> R) -> R {
    let mut guard = BOOK.lock().unwrap_or_else(|p| p.into_inner());
    if guard.is_none() {
        *guard = Some(
            state
                .store
                .get_app_state(BOOK_KEY)
                .ok()
                .flatten()
                .unwrap_or_default(),
        );
    }
    let book = guard.as_mut().expect("book just loaded");
    let result = f(book);
    if let Err(e) = state.store.put_app_state(BOOK_KEY, book) {
        warn!("sos book could not be persisted: {e}");
    }
    result
}

/// The direct conversation with `peer`, if one exists
/// (custom frames ride a conversation's ratchet).
fn direct_conversation_for(state: &AppState, peer: &str) -> Option<Uuid> {
    state
        .store
        .list_conversations()
        .ok()?
        .into_iter()
        .find_map(|c| {
            (c.kind == "direct" && c.members.iter().any(|m| m == peer))
                .then(|| Uuid::parse_str(&c.id).ok())
                .flatten()
        })
}

/// Queue a custom frame to one peer; true when queued.
fn send_frame_to(state: &Arc<AppState>, peer: &str, frame: CustomFrame) -> bool {
    let Some(addr) = state.peer_addr(peer) else {
        return false;
    };
    let Some(conversation_id) = direct_conversation_for(state, peer) else {
        return false;
    };
    state
        .node_tx
        .try_send(NodeRequest::SendCustom {
            addr,
            conversation_id,
            frame,
        })
        .is_ok()
}

/// Fan a frame out to my trusted circle (minus `except`).
/// Returns how many members it was actually queued to.
fn fan_out(state: &Arc<AppState>, frame: &CustomFrame, except: Option<&str>) -> usize {
    let members = with_circle(state, |circle| circle.members.clone());
    let mut queued = 0;
    for member in members {
        if Some(member.as_str()) == except || member == state.local_peer_id {
            continue;
        }
        if is_blocked(state, &member) {
            continue;
        }
        if send_frame_to(state, &member, frame.clone()) {
            queued += 1;
        }
    }
    queued
}

/// Like [`fan_out`], but returns the members actually queued
/// (so the caller knows who still needs a mailbox deposit).
fn fan_out_members(state: &Arc<AppState>, frame: &CustomFrame, except: Option<&str>) -> Vec<String> {
    let members = with_circle(state, |circle| circle.members.clone());
    let mut queued = Vec::new();
    for member in members {
        if Some(member.as_str()) == except || member == state.local_peer_id {
            continue;
        }
        if is_blocked(state, &member) {
            continue;
        }
        if send_frame_to(state, &member, frame.clone()) {
            queued.push(member);
        }
    }
    queued
}

/// Deposit a payload in each recipient's DHT mailbox slot on
/// a background thread. Returns how many deposits were
/// started (DHT on + recipient identity known); the stored
/// counts are logged, never inflated into "delivered".
fn mailbox_deposit_background(
    state: &Arc<AppState>,
    recipients: Vec<String>,
    payload: SosMailboxPayload,
) -> usize {
    if recipients.is_empty() || !state.dht_enabled() {
        return 0;
    }
    let Ok(identity) = state.identity.identity() else {
        return 0;
    };
    let mut jobs = Vec::new();
    for recipient in recipients {
        let Some(public) = state.peer_public_identity(&recipient) else {
            continue;
        };
        let Ok(kem_public) = HybridKemPublicKey::from_bytes(&public.kem_public) else {
            continue;
        };
        jobs.push((recipient, kem_public));
    }
    let started = jobs.len();
    if started == 0 {
        return 0;
    }
    let state = state.clone();
    std::thread::spawn(move || {
        let Some(dht) = rendezvous_app::dht_client(&state) else {
            return;
        };
        let secret = rendezvous_app::endpoint_secret_for(&state);
        for (recipient, kem_public) in jobs {
            let result = state.runtime.block_on(publish_sos_mailbox(
                &dht,
                &secret,
                &identity,
                &state.local_peer_id,
                &recipient,
                &kem_public,
                &payload,
                now_millis(),
            ));
            match result {
                Ok(receipt) => info!(
                    "sos mailbox deposit for {recipient}: manifest stored_at {}, chunk min {}, {} chunks",
                    receipt.manifest_stored_at, receipt.chunk_min_stored_at, receipt.chunks
                ),
                Err(e) => warn!("sos mailbox deposit for {recipient} failed: {e}"),
            }
        }
    });
    started
}

fn kind_label(state: &AppState, kind: SosKind) -> &'static str {
    match kind {
        SosKind::Medical => tr(state, "Medical emergency", "চিকিৎসা জরুরি অবস্থা"),
        SosKind::Fire => tr(state, "Fire", "আগুন"),
        SosKind::Accident => tr(state, "Accident", "দুর্ঘটনা"),
        SosKind::Disaster => tr(state, "Disaster / flood", "দুর্যোগ / বন্যা"),
        SosKind::PersonalSafety => tr(state, "Personal safety", "ব্যক্তিগত নিরাপত্তা"),
        SosKind::Other | SosKind::Unknown => tr(state, "Emergency", "জরুরি অবস্থা"),
    }
}

/// Banner + panel repaint from the book. The banner shows
/// the newest live alert that is not mine; when only my own
/// alert is live it shows the ack count instead.
pub(crate) fn refresh(app: &AppWindow, state: &AppState) {
    let now = now_millis();
    let (banner, banner_id, mine_active) = with_book(state, |book| {
        book.prune(now);
        let live = book.live(now);
        if let Some(record) = live.iter().find(|r| !r.mine) {
            let alert = &record.alert;
            let who = display_name_for(state, &alert.origin_peer_id);
            let verified = state
                .session
                .peer_signing_public(&alert.origin_peer_id)
                .is_ok();
            let mut text = format!("SOS — {}: {}", who, kind_label(state, alert.kind));
            if !alert.note.trim().is_empty() {
                text.push_str(&format!(" — {}", alert.note.trim()));
            }
            if let Some(loc) = alert.location {
                text.push_str(&format!(
                    " ({:.5}, {:.5} ±{} m)",
                    loc.lat(),
                    loc.lon(),
                    loc.accuracy_meters
                ));
            }
            if !verified {
                text.push_str(tr(
                    state,
                    " (sender not a known contact — unverified)",
                    " (প্রেরক পরিচিত নন — যাচাই হয়নি)",
                ));
            }
            if record.i_acked {
                text.push_str(tr(state, " · You responded", " · আপনি সাড়া দিয়েছেন"));
            }
            (text, alert.alert_id.to_string(), false)
        } else if let Some(record) = live.iter().find(|r| r.mine) {
            let acks = record.acked_by.len();
            let text = format!(
                "{} — {} {}",
                tr(state, "Your SOS is active", "আপনার SOS চালু আছে"),
                acks,
                tr(state, "people responded", "জন সাড়া দিয়েছেন",)
            );
            (text, record.alert.alert_id.to_string(), true)
        } else {
            (String::new(), String::new(), false)
        }
    });
    app.set_sos_banner_text(SharedString::from(banner));
    app.set_sos_banner_alert_id(SharedString::from(banner_id));
    app.set_sos_mine_active(mine_active);

    let (circle_text, relay_enabled) = with_circle(state, |circle| {
        let names: Vec<String> = circle
            .members
            .iter()
            .map(|peer| display_name_for(state, peer))
            .collect();
        let text = if names.is_empty() {
            tr(
                state,
                "Trusted circle is empty — select a contact below and add them. An SOS with an empty circle reaches nobody.",
                "বিশ্বস্ত বৃত্ত খালি — নিচে একজন পরিচিতকে বেছে যোগ করুন। খালি বৃত্তে SOS কারো কাছে পৌঁছাবে না।",
            )
            .to_string()
        } else {
            format!(
                "{} ({}): {}",
                tr(state, "Trusted circle", "বিশ্বস্ত বৃত্ত"),
                names.len(),
                names.join(", ")
            )
        };
        (text, circle.relay_enabled)
    });
    app.set_sos_circle_text(SharedString::from(circle_text));
    app.set_sos_relay_enabled(relay_enabled);

    let selected = app.get_selected_contact().to_string();
    let trusted = !selected.is_empty() && with_circle(state, |c| c.contains(&selected));
    app.set_sos_selected_trusted(trusted);
}

fn refresh_from_event_loop(state: &Arc<AppState>, weak: &Weak<AppWindow>) {
    let weak = weak.clone();
    let state = state.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            refresh(&app, &state);
        }
    });
}

/// Build, sign, record and fan out my SOS. Returns the
/// status line (honest queued count).
fn send_sos(
    state: &Arc<AppState>,
    kind: SosKind,
    note: String,
    location: Option<SosLocation>,
) -> Result<String, String> {
    let identity = state
        .identity
        .identity()
        .map_err(|e| format!("identity unavailable: {e}"))?;
    let my_name = display_name_for(state, &state.local_peer_id);
    let alert = SosAlert::new_signed(
        &identity,
        state.local_peer_id.clone(),
        my_name,
        kind,
        note,
        location,
        now_millis(),
        SOS_DEFAULT_TTL_MILLIS,
        SOS_DEFAULT_HOPS,
    );
    let frame = alert
        .to_custom_frame()
        .map_err(|e| format!("sos frame failed: {e}"))?;
    with_book(state, |book| {
        book.record_alert(alert.clone(), true, now_millis());
    });
    let circle = with_circle(state, |c| c.members.clone());
    let circle_size = circle.len();
    let queued_members = fan_out_members(state, &frame, None);
    let queued = queued_members.len();
    // Members not reached live get an encrypted DHT mailbox
    // deposit: they see the SOS when they come online, even
    // if this phone is offline by then.
    let unreached: Vec<String> = circle
        .into_iter()
        .filter(|member| !queued_members.contains(member))
        .collect();
    let deposited = mailbox_deposit_background(
        state,
        unreached,
        SosMailboxPayload::Alert(alert),
    );
    Ok(if circle_size == 0 {
        tr(
            state,
            "SOS recorded, but your trusted circle is empty — it reached nobody. Add people to the circle.",
            "SOS রেকর্ড হয়েছে, কিন্তু বিশ্বস্ত বৃত্ত খালি — কারো কাছে পৌঁছায়নি। বৃত্তে মানুষ যোগ করুন।",
        )
        .to_string()
    } else if queued == 0 && deposited == 0 {
        tr(
            state,
            "SOS recorded, but no circle member could be reached right now and no DHT mailbox deposit could start (DHT discovery off or member identity unknown). It stays active; send again when someone is reachable.",
            "SOS রেকর্ড হয়েছে, কিন্তু এখন বৃত্তের কাউকে পাওয়া যাচ্ছে না এবং DHT মেইলবক্সেও রাখা যায়নি (DHT আবিষ্কার বন্ধ বা সদস্যের পরিচয় অজানা)। এটি চালু থাকবে; কাউকে পেলে আবার পাঠান।",
        )
        .to_string()
    } else if queued == 0 {
        format!(
            "{} {deposited} {}",
            tr(
                state,
                "SOS deposited in the DHT mailbox for",
                "SOS DHT মেইলবক্সে রাখা হয়েছে",
            ),
            tr(
                state,
                "circle member(s) — they will see it when they come online, even if this phone goes offline.",
                "জন বৃত্ত সদস্যের জন্য — তাঁরা অনলাইনে এলেই দেখবেন, এই ফোন অফলাইন হলেও।",
            )
        )
    } else {
        let mut status = format!(
            "{} {queued}/{circle_size} {}",
            tr(state, "SOS sent to", "SOS পাঠানো হয়েছে"),
            tr(
                state,
                "trusted-circle members; they can relay it onward.",
                "জন বিশ্বস্ত-বৃত্ত সদস্যকে; তাঁরা এটি এগিয়ে পাঠাতে পারবেন।",
            )
        );
        if deposited > 0 {
            status.push_str(&format!(
                " {} {deposited} {}.",
                tr(state, "DHT mailbox deposit started for", "DHT মেইলবক্সে রাখা শুরু হয়েছে"),
                tr(state, "unreached member(s)", "জন অপৌঁছানো সদস্যের জন্য"),
            ));
        }
        status
    })
}

/// Handle an incoming SOS frame; `true` when it was one
/// (valid or not — it must not fall through).
pub(crate) fn handle_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &CustomFrame,
) -> bool {
    match SosAlert::from_custom_frame(custom) {
        Ok(Some(alert)) => {
            handle_alert(state, weak, peer, alert);
            return true;
        }
        Ok(None) => {}
        Err(e) => {
            warn!("malformed sos alert from {peer}: {e}");
            return true;
        }
    }
    match SosCancel::from_custom_frame(custom) {
        Ok(Some(cancel)) => {
            handle_cancel(state, weak, peer, cancel);
            return true;
        }
        Ok(None) => {}
        Err(e) => {
            warn!("malformed sos cancel from {peer}: {e}");
            return true;
        }
    }
    match SosAck::from_custom_frame(custom) {
        Ok(Some(ack)) => {
            handle_ack(state, weak, peer, ack);
            return true;
        }
        Ok(None) => {}
        Err(e) => {
            warn!("malformed sos ack from {peer}: {e}");
            return true;
        }
    }
    false
}

/// Handle an ack: verify, count it, and when I am not the
/// origin forward it along the reverse mesh route (parent
/// link the alert arrived on), falling back to the origin's
/// DHT mailbox when no live route exists. Only a *new* ack
/// is forwarded, so mesh duplicates cannot loop it.
fn handle_ack(state: &Arc<AppState>, weak: &Weak<AppWindow>, peer: &str, ack: SosAck) {
    if is_blocked(state, peer) || is_blocked(state, &ack.from_peer_id) {
        return;
    }
    let known = state.session.peer_signing_public(&ack.from_peer_id).ok();
    if let Err(e) = ack.verify(known.as_ref()) {
        warn!("sos ack from {peer} failed verification: {e}");
        return;
    }
    let (is_new, route) = with_book(state, |book| {
        let is_new = book.record_ack(&ack);
        let route = book.ack_route(&ack, peer, &state.local_peer_id);
        (is_new, route)
    });
    if !is_new {
        return;
    }
    info!("sos ack from {} via {peer}: {route:?}", ack.from_peer_id);
    match route {
        SosAckRoute::DeliverLocal => refresh_from_event_loop(state, weak),
        SosAckRoute::Forward(next) => {
            let forwarded = ack
                .relay_copy()
                .and_then(|copy| copy.to_custom_frame().ok())
                .is_some_and(|frame| send_frame_to(state, &next, frame));
            if !forwarded && !ack.target_peer_id.is_empty() {
                // Live return route broken: deposit for the
                // origin's next time online.
                mailbox_deposit_background(
                    state,
                    vec![ack.target_peer_id.clone()],
                    SosMailboxPayload::Ack(ack),
                );
            }
        }
        SosAckRoute::NoRoute => {
            if !ack.target_peer_id.is_empty() && ack.target_peer_id != state.local_peer_id {
                mailbox_deposit_background(
                    state,
                    vec![ack.target_peer_id.clone()],
                    SosMailboxPayload::Ack(ack),
                );
            }
        }
    }
}

/// Last mailbox poll (unix millis), throttling DHT lookups.
static LAST_MAILBOX_POLL_MILLIS: AtomicU64 = AtomicU64::new(0);
/// Mailbox poll cadence while online. SOS latency matters,
/// DHT lookups cost battery; one minute is the balance.
const MAILBOX_POLL_INTERVAL_MILLIS: u64 = 60_000;
/// Per-record DHT lookup timeout during a poll.
const MAILBOX_LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);

/// Poll trusted-circle members' SOS mailbox slots for
/// deposits addressed to me (alerts/cancels they sent while
/// I was offline, acks to my own SOS). Throttled, spawned
/// off the node loop, no-op with DHT discovery off. Found
/// payloads go through the exact live-frame handlers —
/// signature verify, dedupe, banner, relay — with the
/// publisher as the arriving peer.
pub(crate) async fn poll_dht_mailbox(state: &Arc<AppState>) {
    if !state.dht_enabled() {
        return;
    }
    let now = now_millis();
    let last = LAST_MAILBOX_POLL_MILLIS.load(Ordering::SeqCst);
    if now.saturating_sub(last) < MAILBOX_POLL_INTERVAL_MILLIS {
        return;
    }
    if LAST_MAILBOX_POLL_MILLIS
        .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let members = with_circle(state, |circle| circle.members.clone());
    if members.is_empty() {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let Some(dht) = rendezvous_app::dht_client(&state) else {
            return;
        };
        let Ok(identity) = state.identity.identity() else {
            return;
        };
        let weak = app_weak().unwrap_or_default();
        for member in members {
            if member == state.local_peer_id || is_blocked(&state, &member) {
                continue;
            }
            let Some(public) = state.peer_public_identity(&member) else {
                continue;
            };
            let Ok(kem_public) = HybridKemPublicKey::from_bytes(&public.kem_public) else {
                continue;
            };
            let Ok(endpoint_bytes) = hex_decode(&member) else {
                continue;
            };
            let Ok(endpoint_public) = <[u8; 32]>::try_from(endpoint_bytes.as_slice()) else {
                continue;
            };
            for slot in [SosMailboxSlot::Alert, SosMailboxSlot::Ack] {
                let lookup = fetch_sos_mailbox(
                    &dht,
                    &identity,
                    &member,
                    &endpoint_public,
                    &kem_public,
                    &state.local_peer_id,
                    slot,
                    now_millis(),
                    MAILBOX_LOOKUP_TIMEOUT,
                )
                .await;
                match lookup {
                    SosMailboxLookup::Found(payload) => {
                        info!("sos mailbox deposit from {member} ({slot:?})");
                        match *payload {
                            SosMailboxPayload::Alert(alert) => {
                                handle_alert(&state, &weak, &member, alert);
                            }
                            SosMailboxPayload::Cancel(cancel) => {
                                handle_cancel(&state, &weak, &member, cancel);
                            }
                            SosMailboxPayload::Ack(ack) => {
                                handle_ack(&state, &weak, &member, ack);
                            }
                        }
                    }
                    SosMailboxLookup::Invalid(reason) => {
                        warn!("sos mailbox deposit from {member} unusable: {reason}");
                    }
                    SosMailboxLookup::NotFound | SosMailboxLookup::TimedOut => {}
                }
            }
        }
    });
}

fn handle_alert(state: &Arc<AppState>, weak: &Weak<AppWindow>, peer: &str, alert: SosAlert) {
    if alert.origin_peer_id == state.local_peer_id {
        return; // My own alert coming back around the mesh.
    }
    if is_blocked(state, peer) || is_blocked(state, &alert.origin_peer_id) {
        return;
    }
    if let Err(e) = alert.validate(now_millis()) {
        warn!("sos alert from {peer} rejected: {e}");
        return;
    }
    let known = state
        .session
        .peer_signing_public(&alert.origin_peer_id)
        .ok();
    if let Err(e) = alert.verify(known.as_ref()) {
        warn!("sos alert from {peer} failed verification: {e}");
        return;
    }
    let decision = with_book(state, |book| {
        book.record_alert_from(alert.clone(), false, now_millis(), Some(peer))
    });
    if decision != SosDecision::New {
        info!("sos alert from {peer}: {decision:?}");
        return;
    }
    // Loud notification: bypasses per-chat mute / profiles
    // by design; blocked senders were dropped above.
    let who = display_name_for(state, &alert.origin_peer_id);
    let mut body = kind_label(state, alert.kind).to_string();
    if !alert.note.trim().is_empty() {
        body.push_str(&format!(" — {}", alert.note.trim()));
    }
    let conversation_id = direct_conversation_for(state, &alert.origin_peer_id)
        .map(|id| id.to_string())
        .unwrap_or_default();
    state
        .push
        .notify_request(aether_push::NotificationRequest::plain(
            &format!("SOS — {who}"),
            &body,
            &conversation_id,
        ));
    // Mesh relay: forward to my circle with one hop spent.
    let relay = with_circle(state, |c| c.relay_enabled);
    if relay && let Some(copy) = alert.relay_copy() {
        if let Ok(frame) = copy.to_custom_frame() {
            let queued = fan_out(state, &frame, Some(peer));
            info!("sos alert relayed to {queued} circle member(s)");
        }
    }
    refresh_from_event_loop(state, weak);
}

fn handle_cancel(state: &Arc<AppState>, weak: &Weak<AppWindow>, peer: &str, cancel: SosCancel) {
    if cancel.origin_peer_id == state.local_peer_id || is_blocked(state, peer) {
        return;
    }
    if let Err(e) = cancel.verify() {
        warn!("sos cancel from {peer} failed verification: {e}");
        return;
    }
    // When we hold the alert, the cancel key must be the
    // alert's origin key; a tombstone-only cancel is bound
    // later, when/if the alert arrives (core book).
    let known_alert = with_book(state, |book| book.get(cancel.alert_id).cloned());
    if let Some(record) = &known_alert
        && let Err(e) = cancel.verify_for(&record.alert)
    {
        warn!("sos cancel from {peer} rejected: {e}");
        return;
    }
    let was_live = known_alert
        .as_ref()
        .is_some_and(|r| !r.cancelled && now_millis() < r.alert.expires_millis);
    with_book(state, |book| book.record_cancel(&cancel, now_millis()));
    if was_live {
        let who = display_name_for(state, &cancel.origin_peer_id);
        state
            .push
            .notify_request(aether_push::NotificationRequest::plain(
                &format!("SOS — {who}"),
                tr(
                    state,
                    "SOS cancelled — they are safe.",
                    "SOS বাতিল — তিনি নিরাপদ।",
                ),
                "",
            ));
    }
    // Relay the cancel like the alert so banners clear
    // across the mesh, not just here.
    let relay = with_circle(state, |c| c.relay_enabled);
    if relay && let Some(copy) = cancel.relay_copy() {
        if let Ok(frame) = copy.to_custom_frame() {
            fan_out(state, &frame, Some(peer));
        }
    }
    refresh_from_event_loop(state, weak);
}

/// Wire the SOS panel (Contacts page) and banner actions.
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_send_sos(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let kind = SosKind::from_code(app.get_sos_kind_code().as_str());
        let note = app.get_sos_note_input().to_string();
        app.set_sos_status(SharedString::from(tr(
            &state_clone,
            "Sending SOS…",
            "SOS পাঠানো হচ্ছে…",
        )));
        // Short GPS wait on a worker; no fix = send without
        // location, never delay the alert behind a long fix.
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || {
                crate::android::request_gps_fix(SOS_GPS_WAIT_MILLIS)
                    .ok()
                    .and_then(|fix| {
                        SosLocation::from_fix(fix.lat, fix.lon, fix.accuracy_meters).ok()
                    })
            },
            move |app, location| {
                match send_sos(&state_for_done, kind, note, location) {
                    Ok(status) => {
                        let status = if location.is_none() {
                            format!(
                                "{status} {}",
                                tr(
                                    &state_for_done,
                                    "(No location attached — no GPS fix in time.)",
                                    "(অবস্থান যোগ হয়নি — সময়মতো GPS পাওয়া যায়নি।)",
                                )
                            )
                        } else {
                            status
                        };
                        app.set_sos_status(SharedString::from(status));
                    }
                    Err(message) => show_error(&weak_for_done, &message),
                }
                refresh(app, &state_for_done);
            },
        );
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_cancel_sos(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let mine = with_book(&state_clone, |book| {
            book.my_live_alert(now_millis()).map(|r| r.alert.clone())
        });
        let Some(alert) = mine else {
            app.set_sos_status(SharedString::from(tr(
                &state_clone,
                "No active SOS of yours to cancel.",
                "বাতিল করার মতো আপনার কোনো চালু SOS নেই।",
            )));
            return;
        };
        let Ok(identity) = state_clone.identity.identity() else {
            show_error(&weak, "identity unavailable");
            return;
        };
        let cancel = SosCancel::new_signed(&identity, &alert, now_millis(), SOS_DEFAULT_HOPS);
        with_book(&state_clone, |book| {
            book.record_cancel(&cancel, now_millis());
        });
        let queued = cancel
            .to_custom_frame()
            .map(|frame| fan_out(&state_clone, &frame, None))
            .unwrap_or(0);
        app.set_sos_status(SharedString::from(format!(
            "{} {queued} {}",
            tr(
                &state_clone,
                "SOS cancelled; sent to",
                "SOS বাতিল; পাঠানো হয়েছে"
            ),
            tr(&state_clone, "circle member(s).", "জন বৃত্ত সদস্যকে।"),
        )));
        refresh(&app, &state_clone);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_ack_sos(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let Ok(alert_id) = app.get_sos_banner_alert_id().parse::<Uuid>() else {
            return;
        };
        let record = with_book(&state_clone, |book| book.get(alert_id).cloned());
        let Some(record) = record.filter(|r| !r.mine && !r.cancelled) else {
            return;
        };
        let Ok(identity) = state_clone.identity.identity() else {
            show_error(&weak, "identity unavailable");
            return;
        };
        let ack = SosAck::new_signed(
            &identity,
            alert_id,
            state_clone.local_peer_id.clone(),
            display_name_for(&state_clone, &state_clone.local_peer_id),
            now_millis(),
        );
        with_book(&state_clone, |book| book.mark_i_acked(alert_id));
        let sent = ack
            .to_custom_frame()
            .is_ok_and(|frame| send_frame_to(&state_clone, &record.alert.origin_peer_id, frame));
        app.set_sos_status(SharedString::from(if sent {
            tr(
                &state_clone,
                "Response sent — they will see you are responding.",
                "সাড়া পাঠানো হয়েছে — তিনি দেখবেন আপনি সাড়া দিচ্ছেন।",
            )
        } else {
            tr(
                &state_clone,
                "Marked as responding here, but no direct path to them right now — open their chat to reach them.",
                "এখানে সাড়া দেওয়া হিসেবে চিহ্নিত, কিন্তু এখন সরাসরি পথ নেই — তাঁর চ্যাট খুলে যোগাযোগ করুন।",
            )
        }));
        refresh(&app, &state_clone);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_toggle_trusted_circle(move |peer_id| {
        let Some(app) = weak.upgrade() else {
            return;
        };
        if peer_id.is_empty() {
            return;
        }
        let now_in = with_circle(&state_clone, |c| c.toggle(&peer_id));
        app.set_sos_status(SharedString::from(if now_in {
            tr(
                &state_clone,
                "Added to your trusted circle.",
                "বিশ্বস্ত বৃত্তে যোগ হয়েছে।",
            )
        } else {
            tr(
                &state_clone,
                "Removed from your trusted circle.",
                "বিশ্বস্ত বৃত্ত থেকে সরানো হয়েছে।",
            )
        }));
        refresh(&app, &state_clone);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_toggle_sos_relay(move |enabled| {
        let Some(app) = weak.upgrade() else {
            return;
        };
        with_circle(&state_clone, |c| c.relay_enabled = enabled);
        refresh(&app, &state_clone);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_refresh_sos(move || {
        if let Some(app) = weak.upgrade() {
            refresh(&app, &state_clone);
        }
    });

    refresh(app, state);
}
