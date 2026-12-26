//! Ephemeral identity rooms, app layer: one-time QR invites.
//!
//! "One-time room QR" in the My QR panel issues a room invite
//! (core: `aether_messaging::ephemeral_room`) wrapping the
//! permanent invite, valid for the expiry-picker preset the
//! issuer chose (`ROOM_TTL_PRESETS_MILLIS`, default
//! `DEFAULT_ROOM_TTL_MILLIS`) and redeemable exactly once.
//! The choice is session-only: every launch starts back at
//! the 10-minute default, so a long-lived QR is always a
//! deliberate per-room decision, never a sticky setting.
//! The scanner's app unwraps it in `add_contact`, names the
//! contact by the room pseudonym, and proves redemption over
//! the ratchet; this device burns the token on that proof.
//! Showing My QR again restores the permanent invite QR.
//!
//! Honest limit (also in the UI note): the scanner still
//! learns the dialable invite inside — serverless dialling
//! needs an address. What dies is the QR itself: expiry, one
//! redemption, or revocation makes every copy worthless.

use std::sync::{Arc, Mutex};

use aether_messaging::envelope::CustomFrame;
use aether_messaging::ephemeral_room::{
    EphemeralRoomBook, EphemeralRoomInvite, EphemeralRoomOutcome, EphemeralRoomRedeemFrame,
    EphemeralRoomState, is_room_ttl_preset,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, AppWindow, EphemeralRoomItem, NodeRequest, invite_qr_png, now_millis, show_error, tr,
};

const APP_STATE_ROOM_BOOK: &str = "ephemeral_room_book";

/// Cached issuer book tagged with store instance +
/// app-state generation (token hashes only). A different
/// store or any app-state write since misses and reloads,
/// so a foreign/stale book is never served or saved back.
struct BookSlot {
    store_instance_id: u64,
    app_state_generation: u64,
    book: EphemeralRoomBook,
}
impl BookSlot {
    fn key(&self) -> (u64, u64) {
        (self.store_instance_id, self.app_state_generation)
    }
}
static BOOK: Mutex<Option<BookSlot>> = Mutex::new(None);

/// Serialises room-book mutation+persist so a cloned
/// snapshot can be written after the `BOOK` lock drops
/// (readers/repaints never wait on the store write) without
/// an older clone overwriting a newer save.
static BOOK_PERSIST_LOCK: Mutex<()> = Mutex::new(());

fn load_book_locked(state: &AppState, guard: &mut Option<BookSlot>) -> Option<(u64, u64)> {
    let key = (
        state.store.instance_id(),
        state.store.app_state_generation(),
    );
    if guard.as_ref().is_some_and(|slot| slot.key() == key) {
        return Some(key);
    }
    match state.store.get_app_state(APP_STATE_ROOM_BOOK) {
        Ok(book) => {
            *guard = Some(BookSlot {
                store_instance_id: key.0,
                app_state_generation: key.1,
                book: book.unwrap_or_default(),
            });
            Some(key)
        }
        Err(e) => {
            warn!("ephemeral room book unreadable ({e}); refusing to use/overwrite");
            None
        }
    }
}

fn transact_book<R>(
    state: &AppState,
    f: impl FnOnce(&mut EphemeralRoomBook) -> R,
) -> Result<R, String> {
    let _persist_guard = BOOK_PERSIST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (base_key, base) = {
        let mut guard = BOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(key) = load_book_locked(state, &mut guard) else {
            return Err("room book unavailable".to_string());
        };
        (key, guard.as_ref().expect("loaded").book.clone())
    };
    let mut next = base.clone();
    let result = f(&mut next);
    if next == base {
        return Ok(result);
    }
    state
        .store
        .put_app_state(APP_STATE_ROOM_BOOK, &next)
        .map_err(|e| {
            warn!("ephemeral room book could not be persisted: {e}");
            e.to_string()
        })?;
    // Tag base_generation + 1 (our put bumps once): any
    // interleaved app-state write then mismatches and the
    // next access reloads instead of serving stale.
    *BOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(BookSlot {
        store_instance_id: base_key.0,
        app_state_generation: base_key.1.saturating_add(1),
        book: next,
    });
    Ok(result)
}

fn with_book<R>(
    state: &AppState,
    f: impl FnOnce(&mut EphemeralRoomBook) -> R,
) -> Result<R, String> {
    transact_book(state, f)
}

fn with_book_persisted<R>(
    state: &AppState,
    f: impl FnOnce(&mut EphemeralRoomBook) -> R,
) -> (Option<R>, bool) {
    match transact_book(state, f) {
        Ok(result) => (Some(result), true),
        Err(_) => (None, false),
    }
}

/// Typed redeem consumption for processed/ack decisions:
/// only `Consumed`/`TerminalRejected` may consume the
/// carrying deposit; `RetryableRejected` must re-drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedeemConsumption {
    NotRedeem,
    Consumed,
    TerminalRejected,
    RetryableRejected,
}

impl RedeemConsumption {
    #[must_use]
    pub fn settled(self) -> bool {
        matches!(self, Self::Consumed | Self::TerminalRejected)
    }
}

/// Pure state check: is this room's redeem settled for
/// `peer` (no re-burn)? Unknown room / Active-unexpired /
/// redeemed-by-peer without an Accept surface = unsettled.
#[must_use]
pub fn redeem_settled(state: &AppState, room_id: Uuid, peer: &str) -> bool {
    let now = now_millis();
    // Snapshot the room facts under the BOOK lock, then release
    // it: the contact-book and session-alias reads below must not
    // run under BOOK, because other paths take the contact book
    // first and then the room book (BOOK -> contact_book here
    // inverted that order and could deadlock).
    let snapshot: Option<(bool, Option<(String, bool)>)> = with_book_read(state, |book| {
        let Some(record) = book
            .rooms_newest_first()
            .into_iter()
            .find(|record| record.room_id == room_id)
        else {
            return (true, None);
        };
        match record.state {
            EphemeralRoomState::Revoked => (true, None),
            EphemeralRoomState::Active => (
                now >= record
                    .expires_millis
                    .saturating_add(aether_messaging::ephemeral_room::ROOM_REDEEM_GRACE_MILLIS),
                None,
            ),
            EphemeralRoomState::Redeemed => {
                let Some(redeemer) = record.redeemed_by.clone() else {
                    return (true, None);
                };
                (false, Some((redeemer, record.consent_live(now))))
            }
        }
    });
    let Some((settled, redeemed)) = snapshot else {
        return false;
    };
    if settled {
        return true;
    }
    let Some((redeemer, consent_live)) = redeemed else {
        return false;
    };
    if !redeem_peer_matches(state, &redeemer, peer) {
        return true;
    }
    if !consent_live {
        return true;
    }
    let canonical = state.session.canonical_identity(peer);
    state.contact_book.lock().is_ok_and(|book| {
        [peer, canonical.as_str()].iter().any(|id| {
            matches!(
                book.state(id),
                Some(
                    aether_messaging::contact::ContactState::PendingIncoming
                        | aether_messaging::contact::ContactState::PendingOutgoing
                        | aether_messaging::contact::ContactState::Accepted
                        | aether_messaging::contact::ContactState::Declined
                        | aether_messaging::contact::ContactState::Blocked
                )
            )
        })
    })
}

/// Read-only room-book access: no store write. Repaints
/// (`refresh_rooms`, `room_redeemed_by` per pending row)
/// used to persist the whole book on every read — an
/// encrypted-store write on the UI thread per repaint,
/// part of the accept/reopen freeze.
fn with_book_read<R>(state: &AppState, f: impl FnOnce(&EphemeralRoomBook) -> R) -> Option<R> {
    let mut guard = BOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    load_book_locked(state, &mut guard).map(|_| f(&guard.as_ref().expect("loaded").book))
}

/// The permanent invite, remembered when the first room QR
/// replaces it in the panel so My QR can restore it.
static PERMANENT_INVITE: Mutex<Option<String>> = Mutex::new(None);

/// Permanent invite remembered at first room issue, if any.
pub fn permanent_invite() -> Option<String> {
    PERMANENT_INVITE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Localised lifetime label for a picker preset, for the
/// status line after issuing ("valid 1 hour").
fn ttl_label(state: &AppState, ttl_millis: u64) -> &'static str {
    match ttl_millis {
        60_000 => tr(state, "1 minute", "১ মিনিট"),
        3_600_000 => tr(state, "1 hour", "১ ঘণ্টা"),
        86_400_000 => tr(state, "1 day", "১ দিন"),
        604_800_000 => tr(state, "7 days", "৭ দিন"),
        _ => tr(state, "10 minutes", "১০ মিনিট"),
    }
}

/// Issue a one-time room QR wrapping `inner_invite` (the
/// permanent invite currently shown), valid for the chosen
/// picker preset `ttl_millis`. Returns the QR text and the
/// room pseudonym. A non-preset lifetime is refused rather
/// than clamped: the picker is the whole contract.
pub fn issue_room_qr(
    state: &Arc<AppState>,
    inner_invite: &str,
    ttl_millis: u64,
) -> Result<(String, String), String> {
    if !is_room_ttl_preset(ttl_millis) {
        return Err(
            "Pick a room expiry first: 1 minute, 10 minutes, 1 hour, 1 day or 7 days.".to_string(),
        );
    }
    if inner_invite.trim().is_empty() {
        return Err(
            "Your invite isn't ready yet — the P2P node hasn't bound. Try again in a moment."
                .to_string(),
        );
    }
    if EphemeralRoomInvite::is_room_invite(inner_invite) {
        return Err(
            "A one-time room QR is already showing. Hide it and tap My QR for your permanent invite first."
                .to_string(),
        );
    }
    if let Ok(mut guard) = PERMANENT_INVITE.lock() {
        *guard = Some(inner_invite.trim().to_string());
    }
    let invite = with_book(state, |book| {
        book.issue(inner_invite, ttl_millis, now_millis())
    })?
    .map_err(|e| e.message().to_string())?;
    let pseudonym = invite.pseudonym.clone();
    let qr_text = invite
        .to_qr_text()
        .map_err(|e| format!("could not encode room invite: {e}"))?;
    info!("ephemeral room issued: {pseudonym}");
    // Issuer burst: poll now instead of waiting out the
    // background interval (a 1-minute room could expire
    // before the first scheduled poll).
    crate::first_contact_app::wake_poll(state);
    crate::dht_mailbox_app::wake_poll(state);
    Ok((qr_text, pseudonym))
}

/// Queue one redeem frame to the node task. Returns whether
/// it queued. No known address is not a dead end: an id-only
/// address still dials (observed-route merge + DHT resolution
/// in the node), the same fallback contact frames use —
/// dropping the frame here stranded the burn whenever the
/// invite address had been evicted.
fn queue_redeem_once(
    state: &AppState,
    peer_id: &str,
    conversation_id: Uuid,
    custom: &CustomFrame,
) -> bool {
    let addr = match state.peer_addr(peer_id) {
        Some(addr) => addr,
        None => {
            if let Ok(id) = peer_id.parse::<iroh::EndpointId>() {
                iroh::EndpointAddr::new(id)
            } else {
                warn!("ephemeral room redeem for {peer_id}: not a valid peer id");
                return false;
            }
        }
    };
    if state
        .node_tx
        .try_send(NodeRequest::SendCustom {
            addr,
            conversation_id,
            frame: custom.clone(),
        })
        .is_err()
    {
        warn!("ephemeral room redeem for {peer_id}: node queue full");
        return false;
    }
    true
}

/// Scanner-side pending redeem, persisted in the encrypted
/// store until the room expires. The token lives here (and
/// only here) on the scanner: without persistence the burn
/// proof existed solely in a retry thread's memory, so an
/// Android process kill / background freeze between scan and
/// session landing lost it forever — the contact request
/// still surfaced via its persisted deposit, but the issuer's
/// room stayed "Live — one scan left" + Revoke with no
/// Accept on the room row, and nothing re-drove the redeem
/// on reopen. `Debug` is redacted via `SecretString`.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct PendingRedeem {
    peer_id: String,
    conversation_id: Uuid,
    room_id: Uuid,
    token: aether_crypto::SecretString,
    expires_millis: u64,
}

const APP_STATE_PENDING_REDEEMS: &str = "ephemeral_room_pending_redeems";

fn load_pending_redeems(state: &AppState) -> Vec<PendingRedeem> {
    state
        .store
        .get_app_state(APP_STATE_PENDING_REDEEMS)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_pending_redeems(state: &AppState, pending: &[PendingRedeem]) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_PENDING_REDEEMS, &pending)
    {
        warn!("ephemeral room pending redeems could not be persisted: {e}");
    }
}

/// Drop expired entries and upsert `item` by room id (a
/// re-scan of the same room refreshes, never duplicates).
/// Pure for tests.
fn upsert_pending_redeem(
    mut pending: Vec<PendingRedeem>,
    item: PendingRedeem,
    now: u64,
) -> Vec<PendingRedeem> {
    pending.retain(|entry| now < entry.expires_millis && entry.room_id != item.room_id);
    if now < item.expires_millis {
        pending.push(item);
    }
    pending
}

/// Latest-expiring unexpired entry among `entries`. Pure
/// for tests.
fn latest_unexpired_redeem<'a>(
    entries: impl Iterator<Item = &'a PendingRedeem>,
    now: u64,
) -> Option<&'a PendingRedeem> {
    entries
        .filter(|entry| now < entry.expires_millis)
        .max_by_key(|entry| entry.expires_millis)
}

/// Encode one pending redeem as the serialised `CustomFrame`
/// JSON the first-contact deposit carries inside its seal
/// (host parses it back and dispatches through
/// `handle_frame_background`, exactly like a ratchet-carried
/// proof). Pure for tests.
fn pending_redeem_frame_json_of(entry: &PendingRedeem) -> Option<String> {
    let frame = EphemeralRoomRedeemFrame {
        room_id: entry.room_id,
        token: entry.token.clone(),
    };
    let custom = frame.to_custom_frame().ok()?;
    serde_json::to_string(&custom).ok()
}

/// Scanner side: the persisted, unexpired pending redeem for
/// `peer` as deposit-ready frame JSON, if any. Sourced by
/// first-contact deposit creation so the burn proof rides
/// the sealed Initiate deposit and the issuer burns +
/// surfaces Accept pre-session, instead of the proof waiting
/// on a ratchet session hard CGNAT may never form. Matching
/// is canonical-aware (pending entry and deposit target may
/// name the device and the identity respectively); the
/// latest-expiring live entry wins. Expired entries yield
/// `None` — a dead room's token is never re-disclosed.
pub fn pending_redeem_frame_json(state: &AppState, peer: &str) -> Option<String> {
    let now = now_millis();
    let canonical_peer = state.session.canonical_identity(peer);
    let pending = load_pending_redeems(state);
    let entry = latest_unexpired_redeem(
        pending.iter().filter(|entry| {
            entry.peer_id == peer
                || entry.peer_id == canonical_peer
                || state.session.canonical_identity(&entry.peer_id) == canonical_peer
        }),
        now,
    )?;
    pending_redeem_frame_json_of(entry)
}

/// Scanner-side record that `peer_id` issued a room we
/// scanned. The issuer surfaces the redeem by synthesising
/// a contact request with fresh random ids (the redeem
/// frame carries only room + token, never our real
/// request/conversation pair), so the Accept they later
/// tap echoes those synthesised ids and our book
/// stale-ignores it against the real pair we are waiting
/// on. This record is the binding proof
/// `contact_presence` uses to crossed-bind that accept to
/// our real pair instead. No token is kept here, and the
/// record deliberately outlives the room: an accept tapped
/// inside the room window can land by mailbox long after
/// expiry pruned the pending redeem. It is consumed when
/// the relationship resolves (accepted/declined), so a
/// replayed accept cannot bind a later re-request.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct RedeemPeer {
    peer_id: String,
    expires_millis: u64,
}

const APP_STATE_REDEEM_PEERS: &str = "ephemeral_room_redeem_peers";
const MAX_REDEEM_PEERS: usize = 64;

fn load_redeem_peers(state: &AppState) -> Vec<RedeemPeer> {
    state
        .store
        .get_app_state(APP_STATE_REDEEM_PEERS)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_redeem_peers(state: &AppState, peers: &[RedeemPeer]) {
    if let Err(e) = state.store.put_app_state(APP_STATE_REDEEM_PEERS, &peers) {
        warn!("ephemeral room redeem peers could not be persisted: {e}");
    }
}

/// Upsert `item` by peer id, newest last, capped at
/// [`MAX_REDEEM_PEERS`] (oldest dropped). Pure for tests.
fn upsert_redeem_peer(mut peers: Vec<RedeemPeer>, item: RedeemPeer) -> Vec<RedeemPeer> {
    peers.retain(|entry| entry.peer_id != item.peer_id);
    peers.push(item);
    if peers.len() > MAX_REDEEM_PEERS {
        peers.drain(..peers.len() - MAX_REDEEM_PEERS);
    }
    peers
}

/// Canonical-aware peer match, the same rule the pending
/// redeem deposit lookup uses: the scanned invite may name
/// the device while frames arrive under the identity (or
/// the reverse).
fn redeem_peer_matches(state: &AppState, recorded: &str, peer: &str) -> bool {
    recorded == peer
        || recorded == state.session.canonical_identity(peer)
        || state.session.canonical_identity(recorded) == state.session.canonical_identity(peer)
}

/// Scanner side: remember `peer_id` as a room issuer we
/// scanned (see [`RedeemPeer`]). Called from `send_redeem`
/// before any send attempt, beside the pending redeem.
fn record_redeem_peer(state: &AppState, peer_id: &str, expires_millis: u64) {
    let updated = upsert_redeem_peer(
        load_redeem_peers(state),
        RedeemPeer {
            peer_id: peer_id.to_string(),
            expires_millis,
        },
    );
    save_redeem_peers(state, &updated);
}

/// Whether `peer` issued a room we scanned and the
/// relationship has not resolved since. Also honours a
/// still-live pending redeem, so installs from before the
/// redeem-peer record existed bind their first accept.
pub fn is_redeem_peer(state: &AppState, peer: &str) -> bool {
    load_redeem_peers(state).iter().any(|entry| {
        redeem_peer_matches(state, &entry.peer_id, peer)
            && now_millis()
                < entry
                    .expires_millis
                    .saturating_add(aether_messaging::ephemeral_room::REDEEMED_CONSENT_GRACE_MILLIS)
    }) || load_pending_redeems(state)
        .iter()
        .any(|entry| redeem_peer_matches(state, &entry.peer_id, peer))
}

/// Consume the redeem-peer record for `peer` once the
/// relationship resolves, so it can never bind a later
/// re-request's accept/decline.
pub fn forget_redeem_peer(state: &AppState, peer: &str) {
    let peers = load_redeem_peers(state);
    let kept: Vec<RedeemPeer> = peers
        .iter()
        .filter(|entry| !redeem_peer_matches(state, &entry.peer_id, peer))
        .cloned()
        .collect();
    if kept.len() != peers.len() {
        save_redeem_peers(state, &kept);
    }
    // `is_redeem_peer` also honours a still-live pending
    // redeem (pre-record installs), so consuming only the
    // redeem-peer record left the peer reading as a redeem
    // peer until room expiry — a replayed synthesised-id
    // reply could still bind a later re-request, and the
    // pending token kept re-driving after settlement.
    // Consume the pending redeem for this peer too.
    let pending = load_pending_redeems(state);
    let kept_pending: Vec<PendingRedeem> = pending
        .iter()
        .filter(|entry| !redeem_peer_matches(state, &entry.peer_id, peer))
        .cloned()
        .collect();
    if kept_pending.len() != pending.len() {
        save_pending_redeems(state, &kept_pending);
    }
}

/// Rooms with a live watcher thread in this process, so the
/// node tick's resume round never stacks duplicate watchers.
static ACTIVE_REDEEM_WATCHERS: Mutex<Option<std::collections::HashSet<Uuid>>> = Mutex::new(None);

fn claim_redeem_watcher(room_id: Uuid) -> bool {
    ACTIVE_REDEEM_WATCHERS
        .lock()
        .is_ok_and(|mut guard| guard.get_or_insert_with(Default::default).insert(room_id))
}

fn release_redeem_watcher(room_id: Uuid) {
    if let Ok(mut guard) = ACTIVE_REDEEM_WATCHERS.lock()
        && let Some(active) = guard.as_mut()
    {
        active.remove(&room_id);
    }
}

/// One watcher per pending redeem: wait for the ratchet
/// session, then send spaced copies until expiry. Each round
/// queues the direct frame AND deposits the pairwise mailbox
/// copy explicitly (deduped in `dht_mailbox_app`), exactly
/// like the contact-frame watcher — relying on the node
/// task's dial-failure fallback alone meant a copy whose
/// dial hung, queued behind a dead path, or died with the
/// process never reached store-forward, while the contact
/// request (explicit deposit) did.
fn spawn_redeem_watcher(state: Arc<AppState>, pending: PendingRedeem) {
    if !claim_redeem_watcher(pending.room_id) {
        return;
    }
    std::thread::spawn(move || {
        let frame = EphemeralRoomRedeemFrame {
            room_id: pending.room_id,
            token: pending.token.clone(),
        };
        let Ok(custom) = frame.to_custom_frame() else {
            warn!("could not encode ephemeral room redeem frame");
            release_redeem_watcher(pending.room_id);
            return;
        };
        // Wait for the ratchet session (identity exchange +
        // handshake / first-contact deposit Respond), backing
        // off so a peer who never answers costs one parked
        // thread, not a spin.
        let mut wait = std::time::Duration::from_millis(500);
        while !state.session.has_session(&pending.peer_id) {
            if now_millis() >= pending.expires_millis {
                warn!(
                    "ephemeral room redeem for {}: room expired before a session formed; QR dies at expiry unburned",
                    pending.peer_id
                );
                break;
            }
            std::thread::sleep(wait);
            wait = (wait * 2).min(std::time::Duration::from_secs(15));
        }
        // Session-ready copy, then spaced repeats until
        // expiry (no acknowledgement exists to wait for).
        let mut gap = std::time::Duration::from_secs(5);
        while now_millis() < pending.expires_millis {
            // A session lost mid-window (re-handshake) must
            // not prune the pending redeem early: skip this
            // round and keep watching until expiry.
            if state.session.has_session(&pending.peer_id) {
                queue_redeem_once(&state, &pending.peer_id, pending.conversation_id, &custom);
                crate::dht_mailbox_app::deposit_contact_frame(
                    &state,
                    &pending.peer_id,
                    pending.conversation_id,
                    &custom,
                );
            }
            std::thread::sleep(gap);
            gap = (gap * 6).min(std::time::Duration::from_secs(300));
        }
        // Expired (or session lost for good): prune the
        // persisted entry so the token does not outlive the
        // room, then free the watcher slot.
        let remaining: Vec<PendingRedeem> = load_pending_redeems(&state)
            .into_iter()
            .filter(|entry| entry.room_id != pending.room_id && now_millis() < entry.expires_millis)
            .collect();
        save_pending_redeems(&state, &remaining);
        release_redeem_watcher(pending.room_id);
    });
}

/// Re-drive every persisted pending redeem. Called from the
/// node tick beside `resend_pending_requests`, so a redeem
/// whose watcher died with the process (background kill
/// between scan and session) resumes on reopen / next tick
/// instead of stranding the issuer at Live + Revoke.
pub fn resume_pending_redeems(state: &Arc<AppState>) {
    // The node tick is frequent; the persisted list only
    // needs re-reading on the contact retransmit cadence.
    // The static starts at 0, so the first tick after a
    // process restart always resumes immediately.
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST_RESUME_MILLIS: AtomicU64 = AtomicU64::new(0);
    let now = now_millis();
    let last = LAST_RESUME_MILLIS.load(Ordering::Relaxed);
    if now.saturating_sub(last) < 15_000
        || LAST_RESUME_MILLIS
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    let pending = load_pending_redeems(state);
    if pending.is_empty() {
        return;
    }
    let live: Vec<PendingRedeem> = pending
        .into_iter()
        .filter(|entry| now < entry.expires_millis)
        .collect();
    save_pending_redeems(state, &live);
    for entry in live {
        spawn_redeem_watcher(Arc::clone(state), entry);
    }
}

/// Scanner side: prove redemption to the issuer over the
/// ratchet so their book burns the token.
///
/// This must retransmit, exactly like the contact request:
/// `add_contact` calls it before `establish_peer_session`,
/// which only *starts* identity exchange — on a genuine
/// first contact no ratchet session exists yet, so a single
/// fire-and-forget frame failed encryption in the node task
/// and the burn proof was lost forever, leaving the QR
/// replayable by a second scanner until expiry. The pending
/// redeem is persisted first (see [`PendingRedeem`]), then a
/// watcher sends copies when the session lands, again at
/// +5 s and +30 s, then every 5 minutes until the room
/// expires; the node tick resumes it after a process kill.
/// Duplicates are harmless: the issuer burns exactly once
/// (same-peer retransmits re-surface Accept) and rejects
/// replays. The contact itself is unaffected either way;
/// the room still dies at expiry regardless.
pub fn send_redeem(
    state: &AppState,
    peer_id: &str,
    conversation_id: Uuid,
    invite: &EphemeralRoomInvite,
) {
    let pending = PendingRedeem {
        peer_id: peer_id.to_string(),
        conversation_id,
        room_id: invite.room_id,
        token: invite.token.clone(),
        expires_millis: invite
            .expires_millis
            .saturating_add(aether_messaging::ephemeral_room::ROOM_REDEEM_GRACE_MILLIS),
    };
    // Persist before any send attempt: this is the only
    // scanner-side record that survives a process kill.
    let updated = upsert_pending_redeem(load_pending_redeems(state), pending.clone(), now_millis());
    save_pending_redeems(state, &updated);
    // Bind the issuer's later Accept (which echoes the
    // synthesised redeem ids, not our real request pair)
    // back to this peer; see `RedeemPeer`.
    record_redeem_peer(state, peer_id, invite.expires_millis);
    // Fast path: session already installed (re-scan of an
    // existing contact) — first copy leaves now, the watcher
    // below only covers dial failure.
    if state.session.has_session(peer_id) {
        let frame = EphemeralRoomRedeemFrame {
            room_id: invite.room_id,
            token: invite.token.clone(),
        };
        if let Ok(custom) = frame.to_custom_frame() {
            queue_redeem_once(state, peer_id, conversation_id, &custom);
        }
    }
    if let Some(state) = state.arc_self() {
        spawn_redeem_watcher(state, pending);
    } else {
        // Persisted above: the node tick's resume round owns
        // it from here, so this is no longer a dead end.
        warn!(
            "ephemeral room redeem for {peer_id}: no owning Arc, watcher deferred to resume tick"
        );
    }
}

/// Issuer side: handle a redemption proof. `peer` is the
/// authenticated ratchet sender. Returns `true` when consumed.
pub fn handle_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &CustomFrame,
) -> bool {
    handle_frame_inner(state, Some(weak), peer, custom) != RedeemConsumption::NotRedeem
}

/// Typed form for deposit/mailbox processed decisions.
pub fn handle_frame_typed(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &CustomFrame,
) -> RedeemConsumption {
    handle_frame_inner(state, Some(weak), peer, custom)
}

/// Background form (mailbox ingest with no live window):
/// burn + `PendingIncoming` + notification run from stored
/// state; only the repaint is skipped. A redeemed room
/// must surface its Accept surface even when the deposit
/// is fetched before any UI exists.
/// Validate deposit-carried redeem proof without burning.
#[must_use]
pub fn redeem_proof_created_millis(
    state: &AppState,
    custom: &CustomFrame,
    peer: &str,
) -> Option<u64> {
    let frame = EphemeralRoomRedeemFrame::from_custom_frame(custom).ok()??;
    let canonical = state.session.canonical_identity(peer);
    with_book_read(state, |book| {
        book.redeem_proof_created_millis(frame.room_id, &frame.token, &canonical, now_millis())
            .or_else(|| {
                book.redeem_proof_created_millis(frame.room_id, &frame.token, peer, now_millis())
            })
    })
    .flatten()
}

pub fn handle_frame_background(state: &Arc<AppState>, peer: &str, custom: &CustomFrame) -> bool {
    handle_frame_inner(state, None, peer, custom) != RedeemConsumption::NotRedeem
}

/// Typed background form for deposit/mailbox decisions.
pub fn handle_frame_background_typed(
    state: &Arc<AppState>,
    peer: &str,
    custom: &CustomFrame,
) -> RedeemConsumption {
    handle_frame_inner(state, None, peer, custom)
}

fn handle_frame_inner(
    state: &Arc<AppState>,
    weak: Option<&Weak<AppWindow>>,
    peer: &str,
    custom: &CustomFrame,
) -> RedeemConsumption {
    let frame = match EphemeralRoomRedeemFrame::from_custom_frame(custom) {
        Ok(Some(frame)) => frame,
        Ok(None) => return RedeemConsumption::NotRedeem,
        // Our kind, malformed token: sealed bytes immutable, retry cannot heal.
        Err(e) => {
            warn!("ephemeral room redeem from {peer} malformed: {e}");
            return RedeemConsumption::TerminalRejected;
        }
    };
    // Alias-aware idempotent re-redeem: the first burn may
    // have recorded a device id, this retransmit may name
    // the canonical identity (or vice versa); both are the
    // same authenticated peer and must re-surface Accept,
    // not reject as already redeemed.
    if crate::contact_presence::is_self_identity(state, peer) {
        warn!("room redeem from own device {peer}; QR not burned");
        return RedeemConsumption::TerminalRejected;
    }
    let canonical = state.session.canonical_identity(peer);
    let (outcome, persisted) = with_book_persisted(state, |book| {
        book.redeem_alias_aware(
            frame.room_id,
            &frame.token,
            &canonical,
            now_millis(),
            |recorded| redeem_peer_matches(state, recorded, peer),
        )
    });
    let Some(outcome) = outcome else {
        return RedeemConsumption::RetryableRejected;
    };
    let consumption = match outcome {
        EphemeralRoomOutcome::Redeemed {
            pseudonym,
            created_millis,
            ..
        } => {
            info!("ephemeral room {pseudonym} redeemed by {peer}; QR burned");
            // Wire receiver UI: PendingIncoming + notification
            // Accept/Decline + pending list/room row. Redeem
            // alone left no accept surface at all.
            // `created_millis` lets the surface tell a fresh
            // post-decline QR (new consent) from a replay of
            // the declined room.
            let surfaced = crate::contact_presence::surface_room_redeem_request(
                state,
                weak,
                peer,
                &pseudonym,
                created_millis,
            );
            if surfaced && persisted {
                RedeemConsumption::Consumed
            } else {
                // Burn without surface/persist must re-drive:
                // consuming the deposit here stranded the
                // room Live+Revoke with no Accept forever.
                RedeemConsumption::RetryableRejected
            }
        }
        EphemeralRoomOutcome::Rejected { reason } => {
            warn!("ephemeral room redeem from {peer} rejected: {reason}");
            match reason {
                "room revoked"
                | "room expired"
                | "wrong token"
                | "room already redeemed"
                | "room consent expired" => RedeemConsumption::TerminalRejected,
                // "unknown room" (book load/restore race) and
                // any unknown reason: retryable, bounded by
                // ingest backoff + deposit TTL.
                _ => RedeemConsumption::RetryableRejected,
            }
        }
    };
    // The list must show the burn (and the Accept row) at
    // once if it is open. This handler runs on the node /
    // mailbox-poll thread, never the UI thread: repainting
    // the Slint model inline left the row stale at
    // "Live — one scan left" + Revoke even though the book
    // had burned and PendingIncoming existed. Go through
    // the event loop, like contact_presence::refresh_ui.
    if let Some(weak) = weak {
        let weak = weak.clone();
        let state = Arc::clone(state);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = weak.upgrade() {
                refresh_rooms(&app, &state);
            }
        });
    }
    consumption
}

/// Remaining-life detail for one room row, localised.
/// Expired rows are pruned before listing, so the smallest
/// honest value here is "under a minute".
fn room_detail(state: &AppState, expires_millis: u64, now: u64) -> String {
    let remaining_secs = expires_millis.saturating_sub(now) / 1_000;
    if remaining_secs < 60 {
        tr(
            state,
            "Expires in under a minute",
            "এক মিনিটের কম সময়ে মেয়াদ শেষ",
        )
        .to_string()
    } else if remaining_secs < 3_600 {
        let minutes = remaining_secs / 60;
        format!(
            "{} {minutes} {}",
            tr(state, "Expires in", "মেয়াদ শেষ হতে বাকি"),
            tr(state, "min", "মিনিট")
        )
    } else if remaining_secs < 86_400 {
        let hours = remaining_secs / 3_600;
        format!(
            "{} {hours} {}",
            tr(state, "Expires in", "মেয়াদ শেষ হতে বাকি"),
            tr(state, "h", "ঘণ্টা")
        )
    } else {
        // Day-scale presets must not read as "Expires in 167 h".
        let days = remaining_secs / 86_400;
        format!(
            "{} {days} {}",
            tr(state, "Expires in", "মেয়াদ শেষ হতে বাকি"),
            tr(state, "d", "দিন")
        )
    }
}

/// Whether a room row carries Accept/Decline: the room was
/// redeemed and the redeemer is still `PendingIncoming`
/// (the state `surface_room_redeem_request` creates). Pure
/// for tests; the caller resolves the book state under both
/// the device and canonical identity keys.
fn room_pending_accept(
    room_state: EphemeralRoomState,
    redeemed_by: Option<&str>,
    contact_state: Option<aether_messaging::contact::ContactState>,
) -> bool {
    room_state == EphemeralRoomState::Redeemed
        && redeemed_by.is_some_and(|peer| !peer.is_empty())
        && matches!(
            contact_state,
            Some(
                aether_messaging::contact::ContactState::PendingIncoming
                    | aether_messaging::contact::ContactState::PendingOutgoing
            )
        )
}

/// Whether `peer` redeemed one of our rooms and the contact
/// is still unsettled (crossed `PendingOutgoing` Accept/
/// Decline gate in `contact_presence`).
pub fn room_redeemed_by(state: &AppState, peer: &str) -> bool {
    let now = now_millis();
    // Collect redeemers under BOOK, match after releasing it:
    // `redeem_peer_matches` reads the session alias map, and
    // holding BOOK across that read inverted the contact-book
    // -> room-book lock order callers use.
    let redeemers: Vec<String> = with_book_read(state, |book| {
        book.rooms_newest_first()
            .iter()
            .filter(|record| record.consent_live(now))
            .filter_map(|record| record.redeemed_by.clone())
            .collect()
    })
    .unwrap_or_default();
    redeemers
        .iter()
        .any(|redeemer| redeem_peer_matches(state, redeemer, peer))
}

/// Test seed: issue a room and burn it as redeemed by
/// `redeemer`, through the real issue/redeem path, so
/// crossed-accept tests exercise `room_redeemed_by`
/// against a genuinely redeemed record. The book is a
/// process-global, so tests must use unique redeemer ids.
#[cfg(test)]
pub(crate) fn seed_redeemed_room_for_test(state: &AppState, redeemer: &str) {
    with_book(state, |book| {
        let invite = book
            .issue("test-invite", 600_000, now_millis())
            .expect("issue test room");
        let outcome = book.redeem(invite.room_id, &invite.token, redeemer, now_millis());
        assert!(
            matches!(outcome, EphemeralRoomOutcome::Redeemed { .. }),
            "seed redeem must burn the room: {outcome:?}"
        );
    })
    .expect("seed room txn");
}

/// Whether a redeemed room row must self-repair its
/// missing Accept surface: the book burned and names the
/// redeemer, but the contact book holds no entry for them
/// (`None`: the redeem landed without the surface running
/// — background ingest, process kill between burn and
/// surface, an older build) or only our own outgoing
/// request (`PendingOutgoing`: crossed requests whose
/// redeem surface never ran), or a `Declined` entry older
/// than this room (the issuer declined, then issued a
/// fresh QR — new consent — whose burn landed without
/// the surface, e.g. kill between burn and surface).
/// Accepted/Blocked, an already-pending incoming request,
/// and a decline at/after this room's creation are never
/// repaired: that decline is the user's decision on this
/// very invite and must not resurrect. Pure for tests.
fn room_repair_needed(
    room_state: EphemeralRoomState,
    redeemed_by: Option<&str>,
    contact_state: Option<aether_messaging::contact::ContactState>,
    room_created_millis: u64,
    contact_updated_millis: Option<u64>,
) -> bool {
    room_state == EphemeralRoomState::Redeemed
        && redeemed_by.is_some_and(|peer| !peer.is_empty())
        && (matches!(
            contact_state,
            None | Some(aether_messaging::contact::ContactState::PendingOutgoing)
        ) || (contact_state == Some(aether_messaging::contact::ContactState::Declined)
            && contact_updated_millis.is_some_and(|declined_millis| {
                crate::contact_presence::room_issued_after_decline(
                    room_created_millis,
                    declined_millis,
                )
            })))
}

/// Diagnostic contact-book state for a redeemed room row,
/// so a missing Accept button is diagnosable from the row
/// itself instead of guesswork. Pure for tests.
fn book_state_label(
    contact_state: Option<aether_messaging::contact::ContactState>,
) -> &'static str {
    use aether_messaging::contact::ContactState;
    match contact_state {
        None => "none",
        Some(ContactState::PendingOutgoing) => "PendingOutgoing",
        Some(ContactState::PendingIncoming) => "PendingIncoming",
        Some(ContactState::Accepted) => "Accepted",
        Some(ContactState::Declined) => "Declined",
        Some(ContactState::Blocked) => "Blocked",
    }
}

/// Contact-book state for a redeemer, alias-aware across
/// every book key of the identity (see
/// `contact_presence::room_redeem_effective_entry`): a
/// decline/block under a sibling-device key must hide the
/// row's Accept exactly like a canonical one, and an alias
/// pending entry must show it.
fn redeemer_contact_state(
    state: &AppState,
    peer: &str,
    room_created_millis: u64,
) -> Option<aether_messaging::contact::ContactState> {
    redeemer_contact_entry(state, peer, room_created_millis).map(|(contact_state, _)| contact_state)
}

/// Contact-book state + `updated_millis` for a redeemer
/// (same key resolution as [`redeemer_contact_state`]).
/// The timestamp is the decline stamp the fresh-room
/// repair compares the room's creation against.
fn redeemer_contact_entry(
    state: &AppState,
    peer: &str,
    room_created_millis: u64,
) -> Option<(aether_messaging::contact::ContactState, u64)> {
    crate::contact_presence::room_redeemer_entry(state, peer, room_created_millis)
}

/// Repaint the one-time rooms list from the issuer book.
/// Prunes expired rooms first (their QRs are already dead),
/// then lists live rooms plus redeemed/revoked tombstones
/// until expiry so the issuer can see a QR really died.
/// A redeemed room whose redeemer is `PendingIncoming`
/// carries Accept/Decline on the row (`peer_id` = canonical
/// redeemer, the key `accept_contact` expects).
///
/// Self-repair: a redeemed room naming its redeemer whose
/// contact book holds no entry (or only our outgoing
/// request) means the burn landed without the Accept
/// surface ever running — the row showed "Redeemed — QR
/// burned" with no Accept and nothing re-drove it. Surface
/// the redeem request here (the exact transition the
/// redeem handler runs), then re-read the book state for
/// the row, so this repaint already carries the Accept
/// button. The repair transitions the book out of the
/// repair-needed states, so later repaints never
/// re-notify; settled states are left alone (see
/// [`room_repair_needed`]). Redeemed rows also carry the
/// diagnostic book state in their status.
/// Never shows a token or token hash.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn refresh_rooms(app: &AppWindow, state: &AppState) {
    static ROOM_REPAIR_CLAIMS: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<String, u64>>,
    > = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let now = now_millis();
    // Snapshot first: the contact-book join below must not
    // run under the room-book lock.
    // Read-only snapshot (no persist on repaint): expired
    // non-redeemed rows are filtered for display exactly
    // as `prune` would drop them; the persisted prune
    // rides the next real mutation.
    let records: Vec<_> = with_book_read(state, |book| {
        book.rooms_newest_first()
            .into_iter()
            .filter(|record| {
                now < record
                    .expires_millis
                    .saturating_add(aether_messaging::ephemeral_room::ROOM_REDEEM_GRACE_MILLIS)
                    || record.consent_live(now)
            })
            .cloned()
            .collect::<Vec<_>>()
    })
    .unwrap_or_default();
    // Self-repair pass off the UI thread, per-room 60s claim:
    // surfacing locks the contact book, persists and
    // notifies — none of that may run inside a repaint
    // (accept-freeze). The surface queues its own
    // repaint, so the Accept button lands next drain.
    // Need-check BEFORE claiming: claiming first burned
    // the 60s window on rows that needed no repair, and
    // keying by pseudonym let one room's claim suppress
    // another's. Claim is per room id, only when repair
    // is actually needed right now.
    let repair_records: Vec<_> = records
        .iter()
        .filter(|record| {
            let Some(peer) = record.redeemed_by.as_deref() else {
                return false;
            };
            let contact_entry = redeemer_contact_entry(state, peer, record.created_millis);
            room_repair_needed(
                record.state,
                Some(peer),
                contact_entry.map(|(contact_state, _)| contact_state),
                record.created_millis,
                contact_entry.map(|(_, updated_millis)| updated_millis),
            )
        })
        .filter(|record| {
            ROOM_REPAIR_CLAIMS.lock().is_ok_and(|mut claims| {
                let key = record.room_id.to_string();
                let due = claims
                    .get(&key)
                    .is_none_or(|at| now.saturating_sub(*at) >= 60_000);
                if due {
                    claims.insert(key, now);
                }
                due
            })
        })
        .cloned()
        .collect();
    if !repair_records.is_empty()
        && let Some(state_arc) = state.arc_self()
    {
        let weak = app.as_weak();
        std::thread::spawn(move || {
            for record in &repair_records {
                let Some(peer) = record.redeemed_by.as_deref() else {
                    continue;
                };
                let contact_entry = redeemer_contact_entry(&state_arc, peer, record.created_millis);
                let contact_state = contact_entry.map(|(contact_state, _)| contact_state);
                if !room_repair_needed(
                    record.state,
                    Some(peer),
                    contact_state,
                    record.created_millis,
                    contact_entry.map(|(_, updated_millis)| updated_millis),
                ) {
                    continue;
                }
                warn!(
                    "ephemeral room {} redeemed by {peer} but contact book is {}; surfacing Accept",
                    record.pseudonym,
                    book_state_label(contact_state)
                );
                let surfaced = crate::contact_presence::surface_room_redeem_request(
                    &state_arc,
                    Some(&weak),
                    peer,
                    &record.pseudonym,
                    record.created_millis,
                );
                if !surfaced {
                    // Release the claim so the next
                    // repaint retries instead of hiding
                    // Accept for the whole 60s window.
                    if let Ok(mut claims) = ROOM_REPAIR_CLAIMS.lock() {
                        claims.remove(&record.room_id.to_string());
                    }
                }
            }
        });
    }
    let items: Vec<EphemeralRoomItem> = records
        .iter()
        .map(|record| {
            let peer_id = record
                .redeemed_by
                .as_deref()
                .map_or_default(|peer| state.session.canonical_identity(peer));
            // Re-read after the repair pass: a just-surfaced
            // redeemer is PendingIncoming (or crossed-
            // Accepted) in this same repaint.
            let contact_state = record
                .redeemed_by
                .as_deref()
                .and_then(|peer| redeemer_contact_state(state, peer, record.created_millis));
            let pending_accept =
                room_pending_accept(record.state, record.redeemed_by.as_deref(), contact_state);
            let (status, revocable) = match record.state {
                EphemeralRoomState::Active => (
                    tr(state, "Live — one scan left", "Live — একবার স্ক্যান বাকি").to_string(),
                    true,
                ),
                EphemeralRoomState::Redeemed if pending_accept => (
                    format!(
                        "{} [book: {}]",
                        tr(
                            state,
                            "Redeemed — waiting for your accept",
                            "স্ক্যান হয়ে গেছে — আপনার গ্রহণের অপেক্ষায়",
                        ),
                        book_state_label(contact_state)
                    ),
                    false,
                ),
                EphemeralRoomState::Redeemed => (
                    format!(
                        "{} [book: {}]",
                        tr(state, "Redeemed — QR burned", "স্ক্যান হয়ে গেছে — QR পুড়ে গেছে"),
                        book_state_label(contact_state)
                    ),
                    false,
                ),
                EphemeralRoomState::Revoked => (
                    tr(state, "Revoked — QR dead", "বাতিল — QR মরে গেছে").to_string(),
                    false,
                ),
            };
            EphemeralRoomItem {
                id: SharedString::from(record.room_id.to_string()),
                pseudonym: SharedString::from(record.pseudonym.clone()),
                status: SharedString::from(status),
                detail: SharedString::from(room_detail(state, record.expires_millis, now)),
                revocable,
                peer_id: SharedString::from(peer_id),
                pending_accept,
            }
        })
        .collect();
    app.set_ephemeral_rooms(ModelRc::new(VecModel::from(items)));
}

/// If the QR currently shown in the panel is a room that was
/// just killed, restore the permanent invite QR — never keep
/// displaying a dead (or worse, still-copyable) room QR.
fn restore_permanent_if_showing(app: &AppWindow, killed: Option<Uuid>) {
    let showing = app.get_invite_text().to_string();
    let showing_killed = EphemeralRoomInvite::parse(&showing, now_millis())
        .is_ok_and(|invite| killed.is_none_or(|room_id| invite.room_id == room_id));
    if !showing_killed {
        return;
    }
    let Some(permanent) = permanent_invite() else {
        return;
    };
    match invite_qr_png(&permanent) {
        Some(png) => app.set_invite_qr_image(
            slint::Image::load_from_data(&png, Some("png")).unwrap_or_default(),
        ),
        None => app.set_invite_qr_image(slint::Image::default()),
    }
    app.set_invite_text(SharedString::from(permanent));
}

/// Wire the "One-time room QR" button in the My QR panel,
/// plus the rooms list: refresh, per-room revoke and the
/// revoke-all panic button.
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_create_ephemeral_room(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        // Picker value in seconds; validated as a preset in
        // `issue_room_qr`, never trusted blindly.
        let ttl_millis = u64::try_from(app.get_ephemeral_room_ttl_secs())
            .unwrap_or(0)
            .saturating_mul(1_000);
        match issue_room_qr(&state_clone, &app.get_invite_text(), ttl_millis) {
            Ok((qr_text, pseudonym)) => {
                match invite_qr_png(&qr_text) {
                    Some(png) => app.set_invite_qr_image(
                        slint::Image::load_from_data(&png, Some("png"))
                            .unwrap_or_default(),
                    ),
                    // Oversize room invite: clear, never show
                    // the permanent QR under a one-time label.
                    None => app.set_invite_qr_image(slint::Image::default()),
                }
                app.set_invite_text(SharedString::from(qr_text));
                app.set_qr_scan_status(SharedString::from(format!(
                    "{} {} — {} ({pseudonym})",
                    tr(&state_clone, "One-time room QR: valid", "একবারের রুম QR: বৈধ"),
                    ttl_label(&state_clone, ttl_millis),
                    tr(
                        &state_clone,
                        "one scan only. The scanner still learns your invite inside; the QR itself dies after use.",
                        "একবারই স্ক্যান হবে। স্ক্যানকারী ভেতরের invite পাবেন; QR-টা ব্যবহারের পর মরে যাবে।",
                    )
                )));
            }
            Err(message) => show_error(&weak, &message),
        }
        if let Some(app) = weak.upgrade() {
            refresh_rooms(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_refresh_ephemeral_rooms(move || {
        if let Some(app) = weak.upgrade() {
            refresh_rooms(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_revoke_ephemeral_room(move |room_id| {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let Ok(room_id) = room_id.parse::<Uuid>() else {
            return;
        };
        let revoked = with_book(&state_clone, |book| book.revoke(room_id)).unwrap_or(false);
        if revoked {
            restore_permanent_if_showing(&app, Some(room_id));
            app.set_qr_scan_status(SharedString::from(tr(
                &state_clone,
                "Room revoked — every copy of that QR is now worthless.",
                "রুম বাতিল — ওই QR-এর সব কপি এখন অকেজো।",
            )));
        }
        refresh_rooms(&app, &state_clone);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_revoke_all_ephemeral_rooms(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let revoked =
            with_book(&state_clone, |book| book.revoke_all_live(now_millis())).unwrap_or(0);
        if revoked > 0 {
            restore_permanent_if_showing(&app, None);
            app.set_qr_scan_status(SharedString::from(format!(
                "{revoked} {}",
                tr(
                    &state_clone,
                    "live room(s) revoked — every copy of those QRs is now worthless.",
                    "live রুম বাতিল — ওই QR-গুলোর সব কপি এখন অকেজো।",
                )
            )));
        }
        refresh_rooms(&app, &state_clone);
    });

    // First paint: rooms issued in an earlier session (book
    // is persisted) must be listed/revocable immediately.
    refresh_rooms(app, state);
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_messaging::contact::ContactState;

    #[test]
    fn redeemed_crossed_room_row_offers_accept() {
        assert!(room_pending_accept(
            EphemeralRoomState::Redeemed,
            Some("peer-a"),
            Some(ContactState::PendingOutgoing),
        ));
    }

    #[test]
    fn redeemed_pending_incoming_room_row_offers_accept() {
        assert!(room_pending_accept(
            EphemeralRoomState::Redeemed,
            Some("peer-a"),
            Some(ContactState::PendingIncoming),
        ));
    }

    #[test]
    fn redeemed_room_without_book_entry_self_repairs() {
        // Burn landed, surface never ran: no entry, or only
        // our outgoing request (crossed) — repair both.
        for contact_state in [None, Some(ContactState::PendingOutgoing)] {
            assert!(room_repair_needed(
                EphemeralRoomState::Redeemed,
                Some("peer-a"),
                contact_state,
                1_000,
                Some(500),
            ));
        }
        // Already surfaced or settled: never repair, a
        // block must not resurrect as Accept, and neither
        // must a decline of this very room (room created
        // at/before the decline stamp).
        for contact_state in [
            Some(ContactState::PendingIncoming),
            Some(ContactState::Accepted),
            Some(ContactState::Blocked),
        ] {
            assert!(!room_repair_needed(
                EphemeralRoomState::Redeemed,
                Some("peer-a"),
                contact_state,
                2_000,
                Some(500),
            ));
        }
        for room_created_millis in [499, 500] {
            assert!(!room_repair_needed(
                EphemeralRoomState::Redeemed,
                Some("peer-a"),
                Some(ContactState::Declined),
                room_created_millis,
                Some(500),
            ));
        }
        // Declined, then a fresh room issued after the
        // decline burned without surfacing: repair it —
        // the fresh QR was the issuer's new consent.
        assert!(room_repair_needed(
            EphemeralRoomState::Redeemed,
            Some("peer-a"),
            Some(ContactState::Declined),
            501,
            Some(500),
        ));
        // No decline stamp to compare: never guess fresh.
        assert!(!room_repair_needed(
            EphemeralRoomState::Redeemed,
            Some("peer-a"),
            Some(ContactState::Declined),
            501,
            None,
        ));
        // Live/revoked rooms and a missing redeemer have
        // nobody to surface.
        assert!(!room_repair_needed(
            EphemeralRoomState::Active,
            Some("peer-a"),
            None,
            1_000,
            None,
        ));
        assert!(!room_repair_needed(
            EphemeralRoomState::Revoked,
            Some("peer-a"),
            None,
            1_000,
            None,
        ));
        assert!(!room_repair_needed(
            EphemeralRoomState::Redeemed,
            None,
            None,
            1_000,
            None,
        ));
        assert!(!room_repair_needed(
            EphemeralRoomState::Redeemed,
            Some(""),
            None,
            1_000,
            None,
        ));
        // Diagnostic label names every state incl. missing.
        assert_eq!(book_state_label(None), "none");
        assert_eq!(
            book_state_label(Some(ContactState::PendingOutgoing)),
            "PendingOutgoing"
        );
        assert_eq!(
            book_state_label(Some(ContactState::PendingIncoming)),
            "PendingIncoming"
        );
        assert_eq!(book_state_label(Some(ContactState::Accepted)), "Accepted");
    }

    #[test]
    fn redeem_peer_upsert_dedupes_and_caps() {
        let peer = |peer_id: &str, expires_millis: u64| RedeemPeer {
            peer_id: peer_id.to_string(),
            expires_millis,
        };
        let list = upsert_redeem_peer(vec![peer("peer-a", 100)], peer("peer-a", 200));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].expires_millis, 200);
        // Cap drops the oldest, never the just-scanned peer.
        let mut list = Vec::new();
        for i in 0..=MAX_REDEEM_PEERS {
            list = upsert_redeem_peer(list, peer(&format!("peer-{i}"), 1_000));
        }
        assert_eq!(list.len(), MAX_REDEEM_PEERS);
        assert_eq!(list[0].peer_id, "peer-1");
        assert_eq!(
            list[MAX_REDEEM_PEERS - 1].peer_id,
            format!("peer-{MAX_REDEEM_PEERS}")
        );
    }

    #[test]
    fn pending_redeem_upsert_dedupes_and_prunes_expired() {
        let pending = |room_id: Uuid, expires_millis: u64| PendingRedeem {
            peer_id: "peer-a".to_string(),
            conversation_id: Uuid::new_v4(),
            room_id,
            token: aether_crypto::SecretString::new("00".repeat(32)),
            expires_millis,
        };
        let room = Uuid::new_v4();
        let expired = Uuid::new_v4();
        // Re-scan of the same room refreshes one entry; an
        // expired entry is pruned, never resumed.
        let list = upsert_pending_redeem(vec![pending(expired, 100)], pending(room, 1_000), 500);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].room_id, room);
        let list = upsert_pending_redeem(list, pending(room, 2_000), 600);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].expires_millis, 2_000);
        // An already-expired redeem is not persisted at all.
        assert!(upsert_pending_redeem(Vec::new(), pending(room, 100), 500).is_empty());
    }

    #[test]
    fn pending_redeem_frame_json_is_unexpired_custom_frame() {
        let entry = |peer: &str, expires_millis: u64| PendingRedeem {
            peer_id: peer.to_string(),
            conversation_id: Uuid::new_v4(),
            room_id: Uuid::new_v4(),
            token: aether_crypto::SecretString::new("ab".repeat(32)),
            expires_millis,
        };
        let live = entry("peer-a", 2_000);
        let room_id = live.room_id;
        let list = [entry("peer-a", 1_500), live, entry("peer-b", 9_000)];
        // Latest-expiring unexpired entry for the peer wins;
        // the other peer's later entry never leaks across.
        let picked =
            latest_unexpired_redeem(list.iter().filter(|entry| entry.peer_id == "peer-a"), 1_000)
                .expect("live redeem");
        assert_eq!(picked.room_id, room_id);
        // Expired (now == expiry) yields nothing.
        assert!(
            latest_unexpired_redeem(list.iter().filter(|e| e.peer_id == "peer-a"), 2_000).is_none()
        );
        // Encoded form round-trips as the redeem CustomFrame
        // the host background handler consumes.
        let json = pending_redeem_frame_json_of(picked).expect("encode");
        let custom: CustomFrame = serde_json::from_str(&json).expect("custom frame json");
        assert_eq!(custom.kind, "ephemeral_room_redeem");
        let frame = EphemeralRoomRedeemFrame::from_custom_frame(&custom)
            .expect("parse")
            .expect("redeem frame");
        assert_eq!(frame.room_id, room_id);
    }

    #[test]
    fn live_or_settled_room_row_offers_no_accept() {
        // Live room: Revoke only, nobody to accept yet.
        assert!(!room_pending_accept(
            EphemeralRoomState::Active,
            None,
            Some(ContactState::PendingIncoming),
        ));
        // Already accepted / declined / unknown: no stale
        // Accept button on the tombstone row.
        for contact_state in [
            Some(ContactState::Accepted),
            Some(ContactState::Declined),
            Some(ContactState::Blocked),
            None,
        ] {
            assert!(!room_pending_accept(
                EphemeralRoomState::Redeemed,
                Some("peer-a"),
                contact_state,
            ));
        }
        assert!(!room_pending_accept(
            EphemeralRoomState::Redeemed,
            None,
            Some(ContactState::PendingIncoming),
        ));
    }
}
