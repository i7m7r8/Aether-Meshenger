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

use std::collections::{HashMap, HashSet};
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
    display_name_for, ensure_conversation, format_time, is_bn, now_millis, patch_chat_presence, tr,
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
                let _ = save_record(store, data_dir, key, legacy_name, &record);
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
) -> bool {
    match store.put_app_state(key, value) {
        Ok(()) => {
            remove_legacy(data_dir, legacy_name);
            true
        }
        Err(e) => {
            warn!("could not save {key}: {e}");
            false
        }
    }
}

/// Set when a contact-book save failed (store error or a
/// poisoned book lock): the in-memory book is ahead of the
/// encrypted store, so a restart would silently lose the
/// last transition (a pending request, an accept). The
/// retransmit tick retries the save while this is set
/// instead of the failure being swallowed for good.
static CONTACT_BOOK_SAVE_DIRTY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn load_contact_book(store: &aether_store::Store, data_dir: &Path) -> ContactBook {
    load_record(
        store,
        data_dir,
        APP_STATE_CONTACT_BOOK,
        LEGACY_CONTACT_BOOK_FILE,
    )
}

pub fn load_presence_tracker(store: &aether_store::Store, data_dir: &Path) -> PresenceTracker {
    let mut tracker: PresenceTracker = load_record(
        store,
        data_dir,
        APP_STATE_PRESENCE_TRACKER,
        LEGACY_PRESENCE_FILE,
    );
    tracker.age_out_live_states();
    tracker
}

/// Serialises contact-book saves: the book lock is released
/// before the encrypted-store write (clone first), so a slow
/// write never blocks accept/decline/ingest behind the book
/// lock — the accept freeze. This lock keeps clone+write
/// ordered, so an older clone can never overwrite a newer
/// save that started after it.
static CONTACT_BOOK_SAVE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Forget every contact-book entry for one identity
/// (canonical key, raw key, sibling-device alias keys):
/// delete/unblock must not leave a surviving
/// `Accepted`/`PendingOutgoing`/`Declined` row that replays
/// against the next genuine request. Persists the book.
/// Returns how many entries were removed.
pub fn forget_contact_book_identity(state: &AppState, peer_id: &str) -> usize {
    let canonical = state.session.canonical_identity(peer_id);
    // Alias scan after the book lock drops:
    // `canonical_identity` takes the session lock.
    let all_keys: Vec<String> = state
        .contact_book
        .lock()
        .map_or_else(|_| Vec::new(), |book| book.keys());
    let keys: Vec<String> = all_keys
        .into_iter()
        .filter(|key| {
            key == &canonical
                || key == peer_id
                || state.session.canonical_identity(key) == canonical
        })
        .collect();
    let removed = state.contact_book.lock().map_or(0, |mut book| {
        keys.iter().filter(|key| book.forget(key)).count()
    });
    if removed > 0 {
        save_contact_book(state);
    }
    removed
}

pub fn save_contact_book(state: &AppState) {
    use std::sync::atomic::Ordering;
    let _save_guard = CONTACT_BOOK_SAVE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let snapshot = state.contact_book.lock().map(|book| book.clone());
    match snapshot {
        Ok(book) => {
            if save_record(
                &state.store,
                &state.data_dir,
                APP_STATE_CONTACT_BOOK,
                LEGACY_CONTACT_BOOK_FILE,
                &book,
            ) {
                CONTACT_BOOK_SAVE_DIRTY.store(false, Ordering::Relaxed);
            } else {
                CONTACT_BOOK_SAVE_DIRTY.store(true, Ordering::Relaxed);
                warn!("contact book save failed; will retry on the retransmit tick");
            }
        }
        Err(e) => {
            CONTACT_BOOK_SAVE_DIRTY.store(true, Ordering::Relaxed);
            warn!("contact book save skipped, book lock poisoned: {e}; will retry");
        }
    }
}

/// Retry a failed contact-book save (see
/// [`CONTACT_BOOK_SAVE_DIRTY`]); called on the retransmit
/// tick, so a transient store failure heals within one
/// tick instead of losing the transition at restart.
fn retry_dirty_contact_book_save(state: &AppState) {
    if CONTACT_BOOK_SAVE_DIRTY.load(std::sync::atomic::Ordering::Relaxed) {
        save_contact_book(state);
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

/// Whether a recorded heartbeat changes anything the UI
/// renders. A repeat online/away beat only advances the
/// freshness window — the badge, label and header are
/// identical, so posting `patch_chat_presence` would make
/// the UI thread re-derive the badge (trust/safety books,
/// notes blob) and decrypt the whole conversation list
/// just to discover nothing changed, once per peer per
/// 15 s beat. Expiry is not lost: the 30 s patch-all
/// cadence repaints a peer whose beats stop, and a note
/// change patches through its own frame. Last-seen is
/// bucketed to the minute, the finest grain its label
/// renders.
fn presence_repaint_due(previous: PresenceStatus, current: PresenceStatus) -> bool {
    if let (PresenceStatus::LastSeen(before), PresenceStatus::LastSeen(after)) = (previous, current)
    {
        before / 60_000 != after / 60_000
    } else {
        previous != current
    }
}

fn save_presence(state: &AppState) {
    // Clone under the lock, then write: holding the tracker
    // across the store write/fsync made every repaint that
    // reads the tracker wait on disk I/O.
    let Ok(tracker) = state.presence_tracker.lock().map(|tracker| tracker.clone()) else {
        return;
    };
    let _ = save_record(
        &state.store,
        &state.data_dir,
        APP_STATE_PRESENCE_TRACKER,
        LEGACY_PRESENCE_FILE,
        &tracker,
    );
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

/// slice1: hidden presence ("Nobody") — the single decision
/// every DHT announce/publish path gates on (rendezvous,
/// first-contact identity/membership, username, pkarr
/// endpoint record via `DhtDiscovery::set_listen_only`).
/// Heartbeat gating alone was not enough: periodic DHT
/// publishes are presence announcements to anyone who knows
/// the slot.
pub fn hidden_presence(state: &AppState) -> bool {
    presence_privacy(state) == PresencePrivacy::Hidden
}

/// slice1: hidden decision from the persisted settings
/// string, for node build — the publish gate must be born
/// in this state, before `AppState` exists to ask.
#[must_use]
pub fn hidden_presence_from_stored(stored: &str) -> bool {
    stored == "hidden"
}

/// slice1: tri-state presence badge for contacts / profile /
/// chat rows. `state` is the stable UI code
/// (`"online" | "away" | "offline"`); `label` is the
/// localised text (last-seen included); `a11y_label` is
/// what a screen reader announces — never colour alone.
/// `None` from [`presence_badge`] means unknown/hidden: no
/// dot at all, never a fake offline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresenceBadge {
    pub state: &'static str,
    pub label: String,
    pub a11y_label: String,
}

/// Pure badge derivation from a display status. `last_seen`
/// is the already-localised last-seen label.
#[must_use]
pub fn badge_for_status(
    status: PresenceStatus,
    online_label: &str,
    away_label: &str,
    last_seen_label: &str,
) -> Option<PresenceBadge> {
    let (state, label) = match status {
        PresenceStatus::Online => ("online", online_label.to_string()),
        PresenceStatus::Away => ("away", away_label.to_string()),
        PresenceStatus::LastSeen(_) => ("offline", last_seen_label.to_string()),
        PresenceStatus::Unknown => return None,
    };
    Some(PresenceBadge {
        state,
        a11y_label: label.clone(),
        label,
    })
}

/// Once-per-refresh presence inputs. The chat/contact row
/// loops used to call [`presence_badge`] per row, and every
/// call re-read privacy, re-ran eligibility twice (badge +
/// note, each reloading trust/safety books through
/// `gate_open`), re-locked the tracker and announcement
/// book, and decrypted the whole presence-notes blob —
/// O(rows) encrypted-store work on the UI thread inside
/// every accept/startup repaint cascade. A snapshot loads
/// each input once; eligibility is still derived per peer
/// exactly once (its trust-gate semantics are unchanged).
struct PresenceSnapshot {
    now: u64,
    privacy: PresencePrivacy,
    tracker: PresenceTracker,
    notes: HashMap<String, StoredNote>,
    freshness: HashMap<String, AnnouncementFreshness>,
}

impl PresenceSnapshot {
    fn load(state: &AppState, visible: &[(&str, bool)]) -> Option<Self> {
        let now = now_millis();
        let privacy = presence_privacy(state);
        // slice10: rendering a badge is visibility demand for
        // the announcement poller (leased, refcounted book).
        // Hidden demands and polls nothing. One lock for the
        // whole list, and the freshness map is cloned under
        // the same lock with verdicts aged exactly as
        // `announcement_freshness` ages them.
        let freshness = match announcement_book().lock() {
            Ok(mut book) => {
                for (peer_id, eligible) in visible {
                    if privacy.may_see(*eligible) {
                        book.demand.touch_visible(peer_id, now);
                    }
                }
                book.freshness
                    .iter()
                    .map(|(peer_id, freshness)| {
                        let mut freshness = *freshness;
                        freshness.fresh = book.is_fresh(peer_id)
                            && !announcement_age_out(freshness.last_round_millis, now);
                        freshness.last_issued_millis =
                            book.issued.get(peer_id).copied().unwrap_or(0);
                        (peer_id.clone(), freshness)
                    })
                    .collect()
            }
            Err(_) => HashMap::new(),
        };
        Some(Self {
            now,
            privacy,
            tracker: state.presence_tracker.lock().ok()?.clone(),
            notes: load_notes(state),
            freshness,
        })
    }

    fn note_for(&self, state: &AppState, peer_id: &str, eligible: bool) -> Option<String> {
        if !self.privacy.may_see(eligible) {
            return None;
        }
        let canonical = state.session.canonical_identity(peer_id);
        let stored = self
            .notes
            .get(&canonical)
            .or_else(|| self.notes.get(peer_id))?;
        if self.now.saturating_sub(stored.received_millis) > PRESENCE_NOTE_TTL_MILLIS {
            return None;
        }
        (!stored.note.is_empty()).then(|| stored.note.clone())
    }

    /// `live` is the single-peer (header/profile) path: the
    /// freshest announcement verdict + presence note read
    /// live via [`announcement_freshness`] /
    /// [`presence_note_for`], so a poll/note landing after
    /// the snapshot load still renders. Row loops pass
    /// `None` and use the snapshot only (no per-row reload).
    fn badge(
        &self,
        state: &AppState,
        peer_id: &str,
        eligible: bool,
        live: Option<(Option<AnnouncementFreshness>, Option<String>)>,
    ) -> Option<PresenceBadge> {
        let now = self.now;
        let status = self
            .tracker
            .status_with_privacy(peer_id, now, self.privacy, eligible);
        let last_seen = if let PresenceStatus::LastSeen(millis) = status {
            last_seen_label(state, millis, now)
        } else {
            String::new()
        };
        let base = badge_for_status(
            status,
            tr(state, "online", "অনলাইন"),
            tr(state, "away", "দূরে"),
            &last_seen,
        )
        .or_else(|| {
            // slice10: announcement layer under the heartbeat.
            // The peer's own announce timestamp (when carried)
            // is the honest last-seen anchor; the poll round
            // time is only the fallback for older records.
            let freshness = if self.privacy.may_see(eligible) {
                match &live {
                    Some((live_freshness, _)) => *live_freshness,
                    None => self.freshness.get(peer_id).copied(),
                }
            } else {
                None
            }?;
            let last_seen = if freshness.last_issued_millis > 0 {
                freshness.last_issued_millis
            } else {
                freshness.last_seen_millis()
            };
            if last_seen == 0
                || now.saturating_sub(last_seen) > ANNOUNCEMENT_LAST_SEEN_VISIBLE_MILLIS
            {
                return None;
            }
            if freshness.fresh {
                // Seen in the current polling round: show the
                // active state with the filled green disc.
                let label = tr(state, "Active now", "এখন সক্রিয়").to_string();
                Some(PresenceBadge {
                    state: "online",
                    a11y_label: label.clone(),
                    label,
                })
            } else {
                // No fresh sighting: say when they were last
                // seen, with the hollow ring (not proven online).
                let label = last_seen_label(state, last_seen, now);
                Some(PresenceBadge {
                    state: "offline",
                    a11y_label: label.clone(),
                    label,
                })
            }
        });
        // slice10: presence note appended to the header label,
        // privacy-gated; a fresh note alone still renders.
        let note = match live {
            Some((_, live_note)) => live_note,
            None => self.note_for(state, peer_id, eligible),
        };
        match (base, note) {
            (Some(mut badge), Some(note)) => {
                use std::fmt::Write as _;
                let _ = write!(badge.label, " \u{b7} {note}");
                badge.a11y_label.clone_from(&badge.label);
                Some(badge)
            }
            (Some(badge), None) => Some(badge),
            (None, Some(note)) => Some(PresenceBadge {
                state: "offline",
                a11y_label: note.clone(),
                label: note,
            }),
            (None, None) => None,
        }
    }
}

/// Tri-state badge for one peer, privacy-gated exactly like
/// [`presence_label`].
pub fn presence_badge(state: &AppState, peer_id: &str) -> Option<PresenceBadge> {
    let eligible = peer_presence_eligible(state, peer_id);
    PresenceSnapshot::load(state, &[(peer_id, eligible)])?.badge(
        state,
        peer_id,
        eligible,
        Some((
            announcement_freshness(peer_id),
            presence_note_for(state, peer_id),
        )),
    )
}

/// Badges for many peers from one snapshot (chat/contact
/// rows, presence patch-all). Duplicate ids derive once.
#[must_use]
pub fn presence_badges(
    state: &AppState,
    peer_ids: &[String],
) -> HashMap<String, Option<PresenceBadge>> {
    // Trust gate for every row from one snapshot, not a
    // book reload per peer inside eligibility.
    let gates = crate::trust_gate_app::gates_open(state, peer_ids);
    let mut eligible: HashMap<&str, bool> = HashMap::new();
    for peer_id in peer_ids {
        eligible.entry(peer_id.as_str()).or_insert_with(|| {
            peer_presence_eligible_with_gate(
                state,
                peer_id,
                gates.get(peer_id).copied().unwrap_or(false),
            )
        });
    }
    let visible: Vec<(&str, bool)> = eligible.iter().map(|(id, e)| (*id, *e)).collect();
    let Some(snapshot) = PresenceSnapshot::load(state, &visible) else {
        return peer_ids.iter().map(|id| (id.clone(), None)).collect();
    };
    eligible
        .into_iter()
        .map(|(peer_id, eligible)| {
            (
                peer_id.to_string(),
                snapshot.badge(state, peer_id, eligible, None),
            )
        })
        .collect()
}

/// slice1: per-device presence refcount. Presence is
/// recorded under the canonical identity, but heartbeats
/// arrive per device: the tablet going offline must not
/// mark the identity offline while the phone is still
/// beating (and vice versa). Live devices are reference
/// counted through the DHT value-policy
/// `PresenceRefcount`; the aggregated state (any online >
/// any away > offline) is what gets recorded.
#[derive(Default)]
struct DevicePresence {
    /// identity -> device -> (state, fresh-until millis)
    devices: HashMap<String, HashMap<String, (PresenceState, u64)>>,
    refcount: Option<aether_p2p::PresenceRefcount>,
}

fn device_presence() -> &'static std::sync::Mutex<DevicePresence> {
    static DEVICES: std::sync::OnceLock<std::sync::Mutex<DevicePresence>> =
        std::sync::OnceLock::new();
    DEVICES.get_or_init(|| std::sync::Mutex::new(DevicePresence::default()))
}

/// Stable value id for one device in the refcount tracker.
fn device_value_id(device_id: &str) -> u64 {
    let hash = aether_crypto::blake3_hex(device_id.as_bytes());
    u64::from_str_radix(hash.get(..16).unwrap_or_default(), 16).unwrap_or(0)
}

/// slice1 (R1 P1-7): expiry anti-flap grace from the
/// value-policy registry — one background poll interval of
/// the rendezvous class, same grace as announcement
/// presence. Never zero: a single missed heartbeat round
/// must not flap the identity offline.
fn device_presence_grace_millis() -> u64 {
    aether_p2p::DhtValueClass::RendezvousAnnounce
        .policy()
        .poll_background_millis
}

/// Aggregate one device heartbeat into the identity state
/// to record. Pure over the passed table for tests.
/// Explicit offline removes that device at once (last
/// device offline = identity offline, no grace); expiry
/// (missed beats) goes through the refcount grace.
fn aggregate_device_presence(
    table: &mut DevicePresence,
    identity: &str,
    device_id: &str,
    frame_state: PresenceState,
    fresh_window_millis: u64,
    now: u64,
) -> PresenceState {
    let devices = table.devices.entry(identity.to_string()).or_default();
    match frame_state {
        PresenceState::Online | PresenceState::Away => {
            devices.insert(
                device_id.to_string(),
                (frame_state, now.saturating_add(fresh_window_millis)),
            );
        }
        PresenceState::Offline | PresenceState::Unknown => {
            devices.remove(device_id);
        }
    }
    // Refcount feed: one value per *unexpired* device of
    // every identity we track. Expired entries stay in the
    // table until grace passes so their last state can be
    // held through a missed round; they are pruned once
    // expired beyond grace.
    let grace = device_presence_grace_millis();
    for devices in table.devices.values_mut() {
        devices.retain(|_, (_, fresh_until)| fresh_until.saturating_add(grace) > now);
    }
    let observed: Vec<(String, u64)> = table
        .devices
        .iter()
        .flat_map(|(owner, devices)| {
            devices
                .iter()
                .filter(|(_, (_, fresh_until))| *fresh_until > now)
                .map(move |(device, _)| (owner.clone(), device_value_id(device)))
        })
        .collect();
    let refcount = table
        .refcount
        .get_or_insert_with(|| aether_p2p::PresenceRefcount::new(grace));
    refcount.observe_complete_round_at(&observed, now);
    let devices = table.devices.get(identity);
    let any_device = devices.is_some_and(|d| !d.is_empty());
    if !any_device || !refcount.is_present(identity) {
        return PresenceState::Offline;
    }
    // Any online (fresh, or held within grace) wins.
    if devices.is_some_and(|d| d.values().any(|(s, _)| *s == PresenceState::Online)) {
        PresenceState::Online
    } else {
        PresenceState::Away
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
    // Resolve the contact-book/settings inputs before taking
    // the tracker lock: the tracker is also taken by presence
    // writers, and nesting those locks inverted the usual
    // book-before-tracker order.
    let privacy = presence_privacy(state);
    let accepted = peer_is_accepted_contact(state, peer_id);
    let Ok(tracker) = state.presence_tracker.lock() else {
        return PeerPresence::Unknown;
    };
    match tracker.status_with_privacy(peer_id, now_millis(), privacy, accepted) {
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
    peer_presence_eligible_with_gate(
        state,
        peer_id,
        crate::trust_gate_app::gate_open(state, peer_id),
    )
}

fn peer_presence_eligible_with_gate(state: &AppState, peer_id: &str, gate_open: bool) -> bool {
    if !gate_open {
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
        None => {
            if let Ok(id) = peer_id.parse::<iroh::EndpointId>() {
                iroh::EndpointAddr::new(id)
            } else {
                if log {
                    warn!("contact/presence frame for {peer_id}: not a valid peer id");
                }
                return false;
            }
        }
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

/// slice1: per-identity device fan-out cap (see [`capped_device_fanout`]).
pub const MAX_PRESENCE_FANOUT_DEVICES: usize = 16;

/// slice1: bound one frame's device fan-out (see above).
#[must_use]
pub fn capped_device_fanout(mut devices: Vec<String>) -> Vec<String> {
    devices.truncate(MAX_PRESENCE_FANOUT_DEVICES);
    devices
}

/// slice2 sender: devices a contact frame can actually be
/// queued to. The frame is ratchet-encrypted per device, so
/// a device with no session can never receive it: queueing
/// it anyway burned a bounded node-queue slot, the node
/// task dropped it at encrypt time, and its relay/mailbox
/// fallback also needs a session — a doomed copy that could
/// crowd out a deliverable frame (room/group queue rows are
/// persisted and flushed only when sealable; the contact
/// frame had no such gate). Pure for tests.
fn contact_frame_targets(devices: Vec<String>, has_session: impl Fn(&str) -> bool) -> Vec<String> {
    devices
        .into_iter()
        .filter(|device| has_session(device))
        .collect()
}

fn send_contact_frame(state: &AppState, peer_id: &str, frame: &ContactFrame) -> bool {
    let Ok(custom) = frame.to_custom_frame() else {
        warn!("could not encode contact frame");
        return false;
    };
    let devices: Vec<String> = crate::linked_devices_app::peer_device_ids(state, peer_id);
    // Filter session-capable first, then cap: capping first
    // could drop the only deliverable device.
    let devices = capped_device_fanout(contact_frame_targets(devices, |device| {
        state.session.has_session(device)
    }));
    if devices.is_empty() {
        warn!("contact frame for {peer_id}: no known devices");
        return false;
    }
    let devices = contact_frame_targets(devices, |device| state.session.has_session(device));
    if devices.is_empty() {
        // No session anywhere yet: the sealed first-contact
        // deposit (already event-triggered by the caller) is
        // the sender path, not a queue slot that drops.
        return false;
    }
    let mut sent_any = false;
    for device_id in devices {
        if send_custom(state, &device_id, frame.conversation_id, custom.clone()) {
            sent_any = true;
        }
    }
    sent_any
}

/// slice2 sender: store-forward mailbox copy of a pending
/// request frame for every session-holding device. The
/// live dial alone stranded Pending forever when it kept
/// failing (stale candidates / CGNAT) or the bounded node
/// queue dropped the frame before the node task could run
/// its failure fallback; room/group sends survive exactly
/// this via persisted queue rows + mailbox deposits. The
/// copy is deduped by stable request identity in
/// `dht_mailbox_app`, so re-arming it every retransmit
/// round burns no extra manifest slot.
pub(crate) fn deposit_contact_frame_copies(
    state: &Arc<AppState>,
    peer_id: &str,
    frame: &ContactFrame,
) {
    let _ = deposit_contact_frame_copies_dispatched(state, peer_id, frame);
}

/// [`deposit_contact_frame_copies`] reporting whether a
/// store-forward copy is actually in flight: dispatched by
/// this call, or dispatched within the throttle window by
/// an earlier round (the deduped copy is already out
/// there). `false` means nothing was deposited — no
/// session-holding target, encode failure, or a poisoned
/// throttle lock — so callers must not count the round as
/// delivered. The deposit itself stays fire-and-forget in
/// `dht_mailbox_app`; this reports dispatch, not DHT
/// storage confirmation.
fn deposit_contact_frame_copies_dispatched(
    state: &Arc<AppState>,
    peer_id: &str,
    frame: &ContactFrame,
) -> bool {
    // Resolve the frame and the session-holding targets
    // BEFORE stamping the throttle: a round with no session
    // anywhere deposits nothing, and stamping it burned the
    // minute — a session landing seconds later still had
    // its mailbox copy suppressed until the stamp aged out.
    let Ok(custom) = frame.to_custom_frame() else {
        warn!("could not encode contact frame for mailbox deposit to {peer_id}");
        return false;
    };
    let targets = capped_device_fanout(contact_frame_targets(
        crate::linked_devices_app::peer_device_ids(state, peer_id),
        |device| state.session.has_session(device),
    ));
    if targets.is_empty() {
        return false;
    }
    // Re-arm at most once a minute per peer+request: the
    // resend tick and deposit rounds both call this, and
    // the deduped copy needs no faster refresh — a failed
    // attempt (slots full, DHT client down) retries on
    // the next minute instead of spawning store reads
    // every 15 s round. Stamped only now, on an actual
    // deposit attempt.
    {
        use std::sync::Mutex;
        static LAST_COPY: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);
        let key = format!("{peer_id}|{:?}|{}", frame.action, frame.request_id);
        let now = now_millis();
        let Ok(mut guard) = LAST_COPY.lock() else {
            return false;
        };
        let map = guard.get_or_insert_with(HashMap::new);
        if map
            .get(&key)
            .is_some_and(|at| now.saturating_sub(*at) < 60_000)
        {
            // A copy was dispatched under a minute ago and
            // is deduped by request identity: it counts as
            // deposited for round-burning purposes.
            return true;
        }
        map.retain(|_, at| now.saturating_sub(*at) < 3_600_000);
        map.insert(key, now);
    }
    for device_id in targets {
        crate::dht_mailbox_app::deposit_contact_frame(
            state,
            &device_id,
            frame.conversation_id,
            &custom,
        );
    }
    true
}

/// Frame creation in `request_contact_with_trigger`
/// failed. This used to no-op after the deposit trigger:
/// no watcher, no retransmit arming from this call,
/// nothing in the log — the request silently never
/// existed. If the book still holds a `PendingOutgoing`
/// row, rebuild the (idempotent) frame so the caller's
/// send/watcher path runs exactly as on success; the
/// retransmit tick also re-arms the watcher for every
/// pending peer. With no pending row there is nothing to
/// retransmit (blocked / self / empty id / poisoned
/// lock) — log the blocker state instead of pretending.
fn recover_request_frame(
    state: &Arc<AppState>,
    peer_id: &str,
    canonical: &str,
    display_name: &str,
) -> Option<ContactFrame> {
    let book_state = state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.state(canonical).or_else(|| book.state(peer_id)));
    match book_state {
        Some(ContactState::PendingOutgoing) => {
            let frame = state.contact_book.lock().ok().and_then(|mut book| {
                book.request(&state.local_peer_id, peer_id, Some(display_name), None)
                    .ok()
            });
            if frame.is_none() {
                warn!(
                    concat!(
                        "request_contact for {peer_id}: book is PendingOutgoing but the ",
                        "request frame still cannot be built; deposit trigger + punch + ",
                        "retransmit tick watcher re-arm are the remaining paths"
                    ),
                    peer_id = peer_id
                );
                crate::warm_pool_app::schedule_punch(
                    state,
                    peer_id,
                    crate::warm_pool_app::PunchTrigger::ContactRequest,
                );
            }
            frame
        }
        other => {
            warn!(
                concat!(
                    "request_contact for {peer_id}: no request frame and no ",
                    "pending-outgoing book row (state: {other:?}); nothing to retransmit"
                ),
                peer_id = peer_id,
                other = other
            );
            None
        }
    }
}

/// After adding a contact by invite/QR: record + send the
/// contact request (accept from the other side is enough).
pub fn request_contact(state: &Arc<AppState>, peer_id: &str, conversation_id: Uuid) {
    request_contact_with_trigger(
        state,
        peer_id,
        conversation_id,
        crate::first_contact_app::request_deposit_now,
    );
}

/// Explicit user re-add (invite/QR/username add of an
/// existing contact): a still-pending outgoing request
/// rotates to a fresh request id, because a silent
/// decline leaves this side pending and the peer rejects
/// the old id forever. Background re-fires keep using
/// [`request_contact`] and never rotate.
pub fn request_contact_explicit_readd(state: &Arc<AppState>, peer_id: &str, conversation_id: Uuid) {
    request_contact_inner(
        state,
        peer_id,
        conversation_id,
        crate::first_contact_app::request_deposit_now,
        true,
    );
}

/// The trigger is injected so a test can inspect the request at the exact
/// instant the node tick is allowed to observe it.
pub(crate) fn request_contact_with_trigger(
    state: &Arc<AppState>,
    peer_id: &str,
    conversation_id: Uuid,
    trigger: impl FnOnce(&AppState, &str),
) {
    request_contact_inner(state, peer_id, conversation_id, trigger, false);
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn request_contact_inner(
    state: &Arc<AppState>,
    peer_id: &str,
    conversation_id: Uuid,
    trigger: impl FnOnce(&AppState, &str),
    explicit_readd: bool,
) {
    // Already accepted (re-adding an existing contact): do
    // not send a fresh request — the book would hand back
    // the old request frame and the peer would re-notify.
    // A crossed PendingIncoming still goes through: the
    // book turns our request into the accept.
    let canonical = state.session.canonical_identity(peer_id);
    if state.contact_book.lock().is_ok_and(|book| {
        book.state(peer_id) == Some(ContactState::Accepted)
            || book.state(&canonical) == Some(ContactState::Accepted)
    }) {
        // Preserve the explicit event for accepted contacts as well.
        trigger(state, peer_id);
        // Accepted here does not prove the peer ever got
        // our accept: if it was lost they stay
        // PendingOutgoing while we show Accepted, and this
        // re-add / message-path call is the explicit event
        // that must heal it. Re-send the bound accept frame
        // (never a fresh request, so no re-notify), its
        // deduped mailbox copy, and the session-landed
        // watcher — rate-limited on the same gate as the
        // duplicate-request accept heal. Previously this
        // branch only punched, so healing depended entirely
        // on the peer's next retransmitted request arriving.
        if duplicate_frame_gate(&format!("accept|{canonical}"), now_millis()) {
            // Room redeem surfaces on a fresh receiver because
            // it synthesises PendingIncoming; an accept frame
            // for an unknown peer is ignored there. So also
            // send the real Request: fresh receiver gets
            // PendingIncoming + Accept button, truly-accepted
            // receiver ignores it and re-sends its accept.
            let display_name = state
                .store
                .settings()
                .map_or_default(|settings| settings.display_name);
            let frames = state.contact_book.lock().ok().and_then(|mut book| {
                // Entry may be device-keyed; build frames from
                // the key that actually matched Accepted.
                let key = if book.state(&canonical) == Some(ContactState::Accepted) {
                    canonical.clone()
                } else {
                    peer_id.to_string()
                };
                let accept = book.accept_frame_for(&state.local_peer_id, &key)?;
                let request = book
                    .request(&state.local_peer_id, &key, Some(&display_name), None)
                    .ok()?;
                Some((request, accept))
            });
            if let Some((request, accept)) = frames {
                deposit_contact_frame_copies(state, &canonical, &request);
                let _ = send_contact_frame(state, &canonical, &request);
                spawn_contact_frame_watcher(state, &canonical, &request);
                deposit_contact_frame_copies(state, &canonical, &accept);
                let _ = send_contact_frame(state, &canonical, &accept);
                spawn_contact_frame_watcher(state, &canonical, &accept);
            } else {
                // Book said Accepted but no heal frames could
                // be built (lock poisoned / entry vanished):
                // the accept-resend schedule below still arms,
                // and the retransmit tick re-arms the watcher,
                // but never fail this silently.
                warn!(
                    concat!(
                        "request_contact for {peer_id}: book is Accepted but heal frames ",
                        "could not be built; relying on accept-resend schedule + watcher re-arm"
                    ),
                    peer_id = peer_id
                );
            }
        }
        // Outside the duplicate gate: a closed gate must not
        // leave the heal unscheduled forever.
        schedule_accept_resends(state, &canonical);
        // Accepted but sessionless/cold (message/call path
        // lands here): epoch punch still drives the path.
        crate::warm_pool_app::schedule_punch(
            state,
            peer_id,
            crate::warm_pool_app::PunchTrigger::ContactRequest,
        );
        return;
    }
    // ANR slice D: already pending-outgoing — this call is
    // a re-fire (message path, deposit re-ingest, re-add),
    // not a new request. Rate-limit the frame/deposit/
    // punch/sync fan-out with the same backoff gate; the
    // backed-off retransmit round remains the sender of
    // record, and the deposit trigger event still fires.
    // Fresh / declined / crossed-pending-incoming calls
    // are transitions and always go through (and arm the
    // gate so an immediate re-fire is suppressed).
    let already_pending = state.contact_book.lock().is_ok_and(|book| {
        book.state(peer_id) == Some(ContactState::PendingOutgoing)
            || book.state(&canonical) == Some(ContactState::PendingOutgoing)
    });
    if already_pending
        && !explicit_readd
        && !duplicate_frame_gate(&format!("request|{peer_id}"), now_millis())
    {
        trigger(state, peer_id);
        return;
    }
    if !already_pending || explicit_readd {
        let _ = duplicate_frame_gate(&format!("request|{peer_id}"), now_millis());
    }
    let display_name = state
        .store
        .settings()
        .map_or_default(|settings| settings.display_name);
    // Seed a fresh book entry with the app conversation
    // row id so agreed id == local row (no X/Y split);
    // existing entries keep their agreed id.
    let mut frame = match state.contact_book.lock() {
        Ok(mut book) => {
            // Explicit re-add rotates a pending request id
            // (silent-decline wedge); fall through to the
            // normal request for every other state.
            let rotated = if explicit_readd {
                book.rotate_pending_outgoing(
                    &state.local_peer_id,
                    peer_id,
                    Some(&display_name),
                    conversation_id,
                )
                .or_else(|| {
                    book.rotate_pending_outgoing(
                        &state.local_peer_id,
                        &canonical,
                        Some(&display_name),
                        conversation_id,
                    )
                })
            } else {
                None
            };
            if let Some(frame) = rotated {
                Some(frame)
            } else {
                match book.request_with_conversation(
                    &state.local_peer_id,
                    peer_id,
                    Some(&display_name),
                    None,
                    conversation_id,
                ) {
                    Ok(frame) => Some(frame),
                    Err(e) => {
                        warn!("request_contact for {peer_id}: could not create request frame: {e}");
                        None
                    }
                }
            }
        }
        Err(e) => {
            warn!("request_contact for {peer_id}: contact book lock poisoned: {e}");
            None
        }
    };
    if frame.is_none() {
        frame = recover_request_frame(state, peer_id, &canonical, &display_name);
    }
    if frame.is_some() {
        // Best effort: keep pending requests across a restart.
        save_contact_book(state);
        // Refresh pending peer admission before triggering delivery.
        crate::refresh_inbound_trust_cache(state);
    }
    // Publish the event only after the request is visible to the DHT
    // round. Even if persistence fails, try delivery while still online.
    trigger(state, peer_id);
    if let Some(frame) = frame {
        // slice2 sender: punch + own-device sync + mailbox
        // copy run whether or not the live frame queued.
        // Gating them on `sent` meant a full node queue (or
        // no session yet, so nothing queueable) also lost
        // the simultaneous-open punch and the store-forward
        // copy, leaving only the deposit cadence between
        // the sender and Pending forever.
        let _sent = send_contact_frame(state, peer_id, &frame);
        deposit_contact_frame_copies(state, peer_id, &frame);
        spawn_contact_frame_watcher(state, peer_id, &frame);
        crate::warm_pool_app::schedule_punch(
            state,
            peer_id,
            crate::warm_pool_app::PunchTrigger::ContactRequest,
        );
        crate::linked_devices_app::sync_contact_to_own_devices(state, peer_id);
    }
}

/// ANR slice D: exponential backoff shared by every
/// contact retransmit path. Both phones used to re-run
/// the full round (punch + wake + DHT lookup thread +
/// mailbox deposit + frame send, and on receipt a store
/// write + own-device sync + full UI refresh) on a flat
/// 15 s cadence forever, and every duplicate request
/// frame — live retransmit, mailbox fast-poll
/// re-delivery, first-contact re-ingest — re-sent the
/// accept heal / re-notified with no rate limit at all.
/// The two sides fed each other: request → accept heal →
/// duplicate request → accept heal …, saturating both
/// phones. Intervals now double from the base to a cap;
/// the first attempt is always immediate so a fresh
/// request/accept/heal is never delayed.
fn backoff_interval_millis(base_millis: u64, attempt: u32, cap_millis: u64) -> u64 {
    base_millis
        .saturating_mul(1u64 << attempt.min(16))
        .min(cap_millis)
}

/// Per-key retransmit gate: `attempts` sends so far, next
/// send not before `next_millis`, last send at
/// `last_millis` (quiet-period reset for heal gates).
#[derive(Clone, Copy, Debug, Default)]
struct ResendGate {
    attempts: u32,
    next_millis: u64,
    last_millis: u64,
}

impl ResendGate {
    /// Pure gate step (unit-tested): true when a send may
    /// go out now; records it and arms the doubled
    /// interval. A send after a long quiet period starts
    /// from the base interval again instead of inheriting
    /// a stale capped cadence.
    fn allow(
        &mut self,
        now_millis: u64,
        base_millis: u64,
        cap_millis: u64,
        quiet_reset_millis: u64,
    ) -> bool {
        if self.attempts > 0 && now_millis.saturating_sub(self.last_millis) >= quiet_reset_millis {
            *self = Self::default();
        }
        if now_millis < self.next_millis {
            return false;
        }
        let interval = backoff_interval_millis(base_millis, self.attempts, cap_millis);
        self.attempts = self.attempts.saturating_add(1);
        self.last_millis = now_millis;
        self.next_millis = now_millis.saturating_add(interval);
        true
    }
}

/// Duplicate-frame heal / re-notify gates, keyed
/// `accept|<peer>` / `renotify|<peer>`. In-memory only:
/// a restart may heal once immediately, which is the
/// lost-accept recovery working as intended.
pub(crate) fn duplicate_frame_gate(key: &str, now_millis: u64) -> bool {
    static GATES: std::sync::OnceLock<std::sync::Mutex<HashMap<String, ResendGate>>> =
        std::sync::OnceLock::new();
    let mut gates = GATES
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Bound the map: gates idle past the quiet reset carry
    // no information worth keeping.
    gates.retain(|_, gate| now_millis.saturating_sub(gate.last_millis) < 600_000);
    gates
        .entry(key.to_string())
        .or_default()
        .allow(now_millis, 15_000, 60_000, 600_000)
}

/// Retransmit every still-pending outgoing contact request
/// (one round per 15 s tick at most, per-peer exponential
/// backoff inside, called from the node tick). The first send is best-effort and routinely races
/// session establishment — no ratchet yet means the frame is
/// dropped — or a stale address; without retransmission the
/// request never arrives, the peer gets no notification, and
/// the sender waits forever. When no session exists yet the
/// handshake is (re)started on a worker thread first; the
/// next round sends over the fresh session. Duplicate
/// requests are harmless receiver-side (adopted ids, no
/// second notification), and an already-accepted peer
/// re-sends its accept, which also heals a lost accept.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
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
    retry_dirty_contact_book_save(state);
    // Foreground return observed on this tick: repost any
    // dropped pending-incoming notification (the repaint
    // half needs a window handle this tick does not hold;
    // see `on_foreground_resume`). Starts backgrounded so
    // the first foreground tick after a process restart
    // reposts a request whose notification died with the
    // old process; the renotify gate inside bounds it.
    {
        use std::sync::atomic::AtomicBool;
        static LAST_FOREGROUND: AtomicBool = AtomicBool::new(false);
        let foreground = crate::android::app_in_foreground();
        if foreground_returned(
            LAST_FOREGROUND.swap(foreground, Ordering::Relaxed),
            foreground,
        ) {
            on_foreground_resume(state, None);
        }
    }
    resend_due_accepts(state);
    let pending: Vec<(String, Uuid)> = state.contact_book.lock().map_or_default(|book| {
        book.pending_outgoing()
            .into_iter()
            .map(|entry| (entry.peer_id.clone(), entry.request_id))
            .collect()
    });
    // Watcher re-arm: the session-landed watcher was only
    // ever spawned from `request_contact` / `accept_contact`,
    // so after a restart — or after its 10-minute deadline
    // expired sessionless — nothing watched for the session
    // landing and delivery fell back to this tick's backed-off
    // round alone (room redeem has `resume_pending_redeems`
    // for exactly this). Re-arm every tick, before the
    // per-peer backoff gate below: the watcher is
    // single-flight per peer+action+request, so a live
    // watcher makes this a no-op and no spawn storm is
    // possible; a dead/expired one is replaced within one
    // tick. Session-holding peers are skipped inside — the
    // retransmit round / accept schedule own those sends at
    // their backed-off rates.
    rearm_contact_watchers(state, &pending);
    // ANR slice D: per-peer exponential backoff
    // (15 s → 30 s → 60 s cap) instead of the full round
    // every 15 s forever. A peer stuck pending (offline,
    // CGNAT, accept never landing) otherwise cost both
    // phones a punch + wake + DHT lookup + deposit + send
    // four times a minute indefinitely, and each arrival
    // re-triggered the receiver's accept heal. A fresh
    // request id (re-request after decline) resets the
    // gate; peers no longer pending are pruned, so an
    // accepted-then-re-requested peer starts fast again.
    // The no-session watcher below still sends the moment
    // a session lands, so backoff never delays the send
    // that can actually arrive.
    let pending: Vec<String> = {
        static GATES: std::sync::OnceLock<std::sync::Mutex<HashMap<String, (Uuid, ResendGate)>>> =
            std::sync::OnceLock::new();
        let mut gates = GATES
            .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        gates.retain(|peer_id, _| pending.iter().any(|(pending_id, _)| pending_id == peer_id));
        pending
            .into_iter()
            .filter(|(peer_id, request_id)| {
                let entry_gate = gates
                    .entry(peer_id.clone())
                    .or_insert((*request_id, ResendGate::default()));
                if entry_gate.0 != *request_id {
                    *entry_gate = (*request_id, ResendGate::default());
                }
                entry_gate.1.allow(now, 15_000, 60_000, u64::MAX)
            })
            .map(|(peer_id, _)| peer_id)
            .collect()
    };
    for peer_id in pending {
        // Coordinated punch, sender side: epoch-aligned warm
        // dials overlapping the receiver's arrival-triggered
        // schedule (rate-limited inside). The retransmit /
        // establish below dials immediately; this is the
        // simultaneous-open half that was missing.
        crate::warm_pool_app::schedule_punch(
            state,
            &peer_id,
            crate::warm_pool_app::PunchTrigger::ContactRequest,
        );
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
                // slice2 sender: a session existing turned
                // OFF every deposit path (first-contact
                // create skips session-holding targets, the
                // mailbox copy only ran on a node-task dial
                // failure), so a pending request whose live
                // dial kept failing — or whose frame the
                // bounded queue dropped — stayed Pending
                // forever while room/group queue rows kept
                // their mailbox copies. Re-arm the deduped
                // store-forward copy every round; it is the
                // copy that lands when the peer next polls.
                deposit_contact_frame_copies(state, &peer_id, &frame);
                let state = state.clone();
                let peer_id = peer_id.clone();
                std::thread::spawn(move || {
                    let _ = state.lookup_peer_via_dht(&peer_id);
                    let _ = send_contact_frame(&state, &peer_id, &frame);
                });
            }
        } else {
            // Deposit livelock fix: trigger the sealed
            // first-contact deposit BEFORE the direct
            // establish below when identity exchange never
            // landed (identity not held) or the last dial
            // did not land (still no session and no handshake
            // in flight on a retransmit round). Previously
            // this branch only re-dialled: a dial failure
            // never triggered a deposit, so a CGNAT pair
            // whose direct path cannot work re-dialled every
            // 15 s forever and the request was never
            // deposited. The deposit is independent of dial
            // success; if a handshake is in flight it defers
            // behind it and re-flags urgent (first_contact),
            // so it still lands the moment that dial fails.
            // Identity held + handshake in flight is the one
            // case left to the dial alone: it may yet land,
            // and its failure is caught by the next round.
            if state.peer_public_identity(&peer_id).is_none() || !state.handshake_inflight(&peer_id)
            {
                // Soft: this retransmit round repeats every
                // 15 s; hard-clearing create/prelim stamps
                // each round phase-locked deposit creation
                // behind the dial it spawns below.
                crate::first_contact_app::flag_deposit_urgent_soft(state, &peer_id);
            }
            // No ratchet yet: (re)start identity exchange +
            // handshake off the tick thread (DHT lookup can
            // block). Start a watcher thread so that once the
            // session lands, the pending request is retried
            // immediately instead of waiting up to 15 s for the
            // next round.
            let state = state.clone();
            let peer_id = peer_id.clone();
            std::thread::spawn(move || {
                if let Err(e) = crate::establish_peer_session(&state, &peer_id) {
                    warn!("contact request session setup for {peer_id} deferred: {e}");
                    return;
                }
                // `establish_peer_session` returning Ok does
                // not mean a session landed (identity still
                // waiting, handshake in flight, deposit owns
                // the pending handshake). Only send over a
                // real session; otherwise re-arm the sealed
                // deposit instead of queueing a frame the
                // node task must drop at encrypt time.
                if !state.session.has_session(&peer_id) {
                    // Soft: watcher repeats on the retransmit
                    // cadence; do not clear create stamps.
                    crate::first_contact_app::flag_deposit_urgent_soft(&state, &peer_id);
                    return;
                }
                // Session landed: refresh candidates and send
                // the request over the fresh session now,
                // plus its deduped mailbox copy.
                let _ = state.lookup_peer_via_dht(&peer_id);
                if let Some(frame) = state.contact_book.lock().ok().and_then(|mut book| {
                    let display_name = state
                        .store
                        .settings()
                        .map_or_default(|settings| settings.display_name);
                    book.request(&state.local_peer_id, &peer_id, Some(&display_name), None)
                        .ok()
                }) {
                    deposit_contact_frame_copies(&state, &peer_id, &frame);
                    let _ = send_contact_frame(&state, &peer_id, &frame);
                }
            });
        }
    }
}

/// Accept-frame retransmission schedule, persisted in the
/// encrypted store (`accept_resend_schedule` app-state):
/// peer -> rounds left. The accept is a single best-effort
/// ratchet frame; if its dial fails (peer backgrounded,
/// stale address, session lost to a restart on either
/// side) nothing ever re-sent it — the accepter showed
/// Accepted, the requester stayed pending forever, and
/// only a duplicate request (which a backgrounded
/// requester may never send) healed it. Bounded send
/// rounds on the existing 15 s retransmit tick; duplicate
/// accepts are ignored receiver-side.
///
/// Sessionless due rounds do NOT burn send rounds: the
/// accept cannot be encrypted without a session, so the
/// round heals the session on a worker instead and the
/// send rounds stay intact for when it lands. A send round
/// burns only when the frame was actually queued or its
/// mailbox copy dispatched — decrementing before the
/// attempt meant queue-full / no-device failures burned
/// the whole budget with nothing sent. Persisted, not
/// in-memory: a restart between accept and retransmission
/// used to lose the schedule entirely.
///
/// There is no terminal drop while the book still says
/// Accepted and the peer has never acked (no ack signal
/// exists, so schedule presence IS the unacked marker):
/// the old count bounds abandoned the accept after ~74
/// minutes and the requester stayed pending forever.
/// Exhausting the fast budget only drops the cadence to
/// the slow interval cap — rate is capped by backoff, not
/// by giving up. The entry is dropped when the book
/// leaves Accepted (decline/block/remove). The persisted
/// shape is unchanged, so schedules written by older
/// builds (including zero-round entries) load as-is and
/// simply continue in slow mode.
const APP_STATE_ACCEPT_RESEND_SCHEDULE: &str = "accept_resend_schedule";
const ACCEPT_RESEND_SEND_ROUNDS: u8 = 4;
const ACCEPT_RESEND_HEAL_ROUNDS: u8 = 40;
const ACCEPT_RESEND_INTERVAL_MILLIS: u64 = 15_000;
/// ANR slice D: accept retransmit/heal intervals double
/// from the base to this cap instead of a flat 15 s —
/// 40 sessionless heal rounds at 15 s spawned a session
/// setup thread four times a minute for ten minutes.
const ACCEPT_RESEND_MAX_INTERVAL_MILLIS: u64 = 120_000;
/// Cadence cap once the fast send/heal budget is spent
/// but the accept is still unacked: one slow round an
/// hour, indefinitely, instead of abandoning the peer.
const ACCEPT_RESEND_SLOW_INTERVAL_MILLIS: u64 = 3_600_000;

fn default_accept_resend_interval() -> u64 {
    ACCEPT_RESEND_INTERVAL_MILLIS
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct AcceptResend {
    rounds_left: u8,
    heal_rounds_left: u8,
    next_millis: u64,
    /// Interval until the round after next; doubles each
    /// round to the cap. Defaulted so schedules persisted
    /// before backoff existed still load.
    #[serde(default = "default_accept_resend_interval")]
    interval_millis: u64,
}

impl AcceptResend {
    fn new(now_millis: u64) -> Self {
        Self {
            rounds_left: ACCEPT_RESEND_SEND_ROUNDS,
            heal_rounds_left: ACCEPT_RESEND_HEAL_ROUNDS,
            next_millis: now_millis.saturating_add(ACCEPT_RESEND_INTERVAL_MILLIS),
            interval_millis: ACCEPT_RESEND_INTERVAL_MILLIS,
        }
    }

    /// Arm the next round one interval out, then double
    /// the interval (capped at `cap_millis`) for the round
    /// after. The cap is the fast cap while budget remains
    /// and the slow cap once it is spent, so an exhausted
    /// entry keeps backing off past the fast cap instead
    /// of being dropped.
    fn arm_next(&mut self, now_millis: u64, cap_millis: u64) {
        self.next_millis = now_millis.saturating_add(self.interval_millis.max(1_000));
        self.interval_millis = self.interval_millis.saturating_mul(2).min(cap_millis);
    }
}

/// Interval cap for a budget: fast cap while rounds
/// remain, slow cap once spent (never a drop).
fn accept_resend_interval_cap(budget_left: u8) -> u64 {
    if budget_left > 0 {
        ACCEPT_RESEND_MAX_INTERVAL_MILLIS
    } else {
        ACCEPT_RESEND_SLOW_INTERVAL_MILLIS
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AcceptResendAction {
    Wait,
    HealSession,
    Send,
    Drop,
}

/// Pure schedule step (unit-tested). Session is checked
/// BEFORE any send round burns, and this step never burns
/// a send round at all: it only arms the next backed-off
/// instant and reports `Send`; the caller burns one round
/// via [`accept_resend_burn_send_round`] only after the
/// frame was queued or its mailbox copy dispatched, so a
/// failed attempt costs cadence, not budget. While
/// `still_accepted` holds there is no `Drop` — exhausted
/// budgets continue at the slow cadence cap. `Drop` is
/// only for a book that left Accepted.
fn accept_resend_step(
    schedule: &mut HashMap<String, AcceptResend>,
    peer_id: &str,
    now_millis: u64,
    has_session: bool,
    still_accepted: bool,
) -> AcceptResendAction {
    if !still_accepted {
        // Declined/blocked/removed since the accept: the
        // one legitimate terminal state.
        return if schedule.remove(peer_id).is_some() {
            AcceptResendAction::Drop
        } else {
            AcceptResendAction::Wait
        };
    }
    let Some(entry) = schedule.get_mut(peer_id) else {
        return AcceptResendAction::Wait;
    };
    if now_millis < entry.next_millis {
        return AcceptResendAction::Wait;
    }
    if !has_session {
        // Cap from the budget at round start (as the send
        // path does pre-burn): the last fast heal stays at
        // the fast cap; slow growth starts next round.
        let cap = accept_resend_interval_cap(entry.heal_rounds_left);
        entry.heal_rounds_left = entry.heal_rounds_left.saturating_sub(1);
        entry.arm_next(now_millis, cap);
        return AcceptResendAction::HealSession;
    }
    let cap = accept_resend_interval_cap(entry.rounds_left);
    entry.arm_next(now_millis, cap);
    AcceptResendAction::Send
}

/// Burn one fast send round after a queued-or-deposited
/// success. Saturates at zero: zero is slow mode, not
/// removal. Returns whether the schedule changed.
fn accept_resend_burn_send_round(
    schedule: &mut HashMap<String, AcceptResend>,
    peer_id: &str,
) -> bool {
    match schedule.get_mut(peer_id) {
        Some(entry) if entry.rounds_left > 0 => {
            entry.rounds_left -= 1;
            true
        }
        _ => false,
    }
}

/// Whether the book still holds this peer Accepted, under
/// the schedule key, its canonical identity, or any
/// sibling-device alias key (see [`effective_book_state`]:
/// a sibling `Blocked` vetoes, a stale split-key
/// `Declined` does not suppress a newer accept).
fn book_is_accepted(state: &AppState, peer_id: &str) -> bool {
    effective_book_state(state, peer_id) == Some(ContactState::Accepted)
}

/// In-memory copy of the persisted accept-resend
/// schedule, keyed on `(store instance, app-state
/// generation)`. Every schedule path used to decrypt the
/// blob from the encrypted store on every call — the
/// retransmit tick alone loaded it twice (due-round step
/// and watcher re-arm), and the accept tail re-loaded it
/// just to find the entry the transition had armed. The
/// persisted blob stays the source of truth across
/// restarts; this only skips re-decrypting it while
/// nothing has written app-state since. Any app-state
/// write through the store (a direct put of this key, a
/// backup restore, an unrelated book) bumps the
/// generation and invalidates the entry, and a reopened
/// store is a new instance, so a stale schedule can
/// never be served — or saved back over a newer one.
/// All schedule load/modify/save paths already serialise
/// on [`accept_resend_lock`]; the cache lock only guards
/// the slot itself and is never held across a store read.
type AcceptResendCacheEntry = (u64, u64, HashMap<String, AcceptResend>);

static ACCEPT_RESEND_CACHE: std::sync::Mutex<Option<AcceptResendCacheEntry>> =
    std::sync::Mutex::new(None);

fn accept_resend_cache() -> std::sync::MutexGuard<'static, Option<AcceptResendCacheEntry>> {
    ACCEPT_RESEND_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Tag the cache with `schedule` as of the store's
/// current generation. Callers that just persisted the
/// schedule (single put or the accept batch) use this so
/// the next load hits instead of re-decrypting.
fn cache_accept_resend_schedule(
    store: &aether_store::Store,
    schedule: &HashMap<String, AcceptResend>,
) {
    *accept_resend_cache() = Some((
        store.instance_id(),
        store.app_state_generation(),
        schedule.clone(),
    ));
}

fn load_accept_resend_schedule(store: &aether_store::Store) -> HashMap<String, AcceptResend> {
    // Capture the generation BEFORE reading: a write that
    // lands during the read bumps it, so the entry cached
    // below is tagged stale and the next load re-reads
    // instead of serving a schedule that predates it.
    let key = (store.instance_id(), store.app_state_generation());
    if let Some((instance, generation, schedule)) = &*accept_resend_cache()
        && (*instance, *generation) == key
    {
        return schedule.clone();
    }
    let schedule: HashMap<String, AcceptResend> = store
        .get_app_state(APP_STATE_ACCEPT_RESEND_SCHEDULE)
        .ok()
        .flatten()
        .unwrap_or_default();
    *accept_resend_cache() = Some((key.0, key.1, schedule.clone()));
    schedule
}

/// Persist the schedule and refresh the cache to the
/// post-write generation. Returns whether the write
/// landed; on failure the cache is dropped so the next
/// load re-reads the persisted truth instead of serving
/// a schedule that never reached disk.
fn save_accept_resend_schedule(
    store: &aether_store::Store,
    schedule: &HashMap<String, AcceptResend>,
) -> bool {
    match store.put_app_state(APP_STATE_ACCEPT_RESEND_SCHEDULE, schedule) {
        Ok(()) => {
            cache_accept_resend_schedule(store, schedule);
            true
        }
        Err(e) => {
            warn!("could not save accept resend schedule: {e}");
            *accept_resend_cache() = None;
            false
        }
    }
}

/// Serialises load-modify-save of the persisted schedule.
fn accept_resend_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

fn schedule_accept_resends(state: &AppState, peer_id: &str) {
    let _guard = accept_resend_lock().lock();
    let mut schedule = load_accept_resend_schedule(&state.store);
    // ANR slice D: never reset a live schedule. Every
    // crossed/duplicate accept event used to re-arm the
    // full 4 send + 40 heal rounds at the base interval,
    // so a peer whose frames kept arriving kept both
    // phones retransmitting at full rate forever. An
    // exhausted schedule now persists in slow mode (see
    // the module note above); the explicit accept event
    // itself already sent a frame + watcher, so not
    // resetting the cadence here loses nothing.
    if schedule.contains_key(peer_id) {
        return;
    }
    schedule.insert(peer_id.to_string(), AcceptResend::new(now_millis()));
    save_accept_resend_schedule(&state.store, &schedule);
}

/// Restore one accept-resend entry to the fast budget, due
/// now. A peer-restart signal (see
/// [`on_peer_identity_restart_signal`]) is proof the
/// previous rounds may have sealed under a ratchet the
/// peer no longer holds: leaving an exhausted entry in
/// slow mode would abandon the accept for up to an hour
/// after the session heals, and a missing entry (accepted
/// before the schedule existed, or via a path that never
/// armed one) would never re-send at all.
fn accept_resend_expedite(entry: &mut AcceptResend, now_millis: u64) {
    entry.rounds_left = entry.rounds_left.max(ACCEPT_RESEND_SEND_ROUNDS);
    entry.heal_rounds_left = entry.heal_rounds_left.max(ACCEPT_RESEND_HEAL_ROUNDS);
    entry.interval_millis = ACCEPT_RESEND_INTERVAL_MILLIS;
    entry.next_millis = now_millis;
}

/// Expedite (or arm) the accept-resend schedule for a peer
/// under both its device and canonical keys: entries are
/// armed under whichever key the arming path held, and
/// expediting only one would leave a slow-mode twin
/// behind. With no entry under either key, arm one under
/// the canonical key, due now.
fn expedite_accept_resends(state: &AppState, peer_id: &str, canonical: &str) {
    let _guard = accept_resend_lock().lock();
    let mut schedule = load_accept_resend_schedule(&state.store);
    let now = now_millis();
    let mut found = false;
    for key in [peer_id, canonical] {
        if let Some(entry) = schedule.get_mut(key) {
            accept_resend_expedite(entry, now);
            found = true;
        }
    }
    if !found {
        let mut entry = AcceptResend::new(now);
        accept_resend_expedite(&mut entry, now);
        schedule.insert(canonical.to_string(), entry);
    }
    save_accept_resend_schedule(&state.store, &schedule);
}

/// What a peer-restart / parked-frame signal must do about
/// the session. `Reestablish` forces a fresh handshake
/// even though `has_session` holds; `InitiateHandshake`
/// starts one from this side regardless of the
/// deterministic-initiator rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZombieSessionAction {
    None,
    Reestablish,
    InitiateHandshake,
}

/// Pure decision for an identity restart signal: the peer
/// re-sent its public identity, which a peer with a live
/// session never needs to do — it restarted and lost the
/// ratchet our installed session seals under (the zombie
/// session). Both-accepted plus a restart on the
/// non-initiator side wedged permanently: the restarted
/// side waited for the designated initiator, and this
/// side's identity handler gated every re-establish on
/// `!has_session`, so the zombie was kept forever and
/// every frame sealed under it parked undecryptable on
/// the restarted side. An accepted (or pending-outgoing)
/// peer therefore re-establishes *even when* `has_session`
/// holds; with no session a plain initiate suffices (and
/// must not force past a first-contact deposit that owns
/// the pending handshake). Pending-incoming / declined /
/// blocked / unknown peers get nothing: no session is
/// initiated before accept, and a stranger's identity
/// re-send must not make us dial.
fn identity_restart_action(
    book_state: Option<ContactState>,
    accepted_contact: bool,
    has_session: bool,
) -> ZombieSessionAction {
    if accepted_contact || book_state == Some(ContactState::PendingOutgoing) {
        if has_session {
            ZombieSessionAction::Reestablish
        } else {
            ZombieSessionAction::InitiateHandshake
        }
    } else {
        ZombieSessionAction::None
    }
}

/// Pure decision for a parked pre-session ratchet frame:
/// the peer sealed under a session this side no longer
/// holds (we restarted), so the parked-frame side must
/// initiate the handshake itself instead of waiting for
/// the deterministic initiator — the restarted side is
/// often the non-initiator, and waiting left the parked
/// contact request/accept undecryptable forever. Only
/// peers with a live contact state qualify; a stranger's
/// parked frame keeps the existing identity-request path
/// and cannot make us dial.
fn parked_frame_action(
    book_state: Option<ContactState>,
    accepted_contact: bool,
) -> ZombieSessionAction {
    if accepted_contact
        || matches!(
            book_state,
            Some(
                ContactState::Accepted
                    | ContactState::PendingOutgoing
                    | ContactState::PendingIncoming,
            )
        )
    {
        ZombieSessionAction::InitiateHandshake
    } else {
        ZombieSessionAction::None
    }
}

/// Effective book state across canonical and raw keys for
/// session heals, timestamp-aware: `Blocked` under either
/// key always wins (safety, never dial a blocked peer on a
/// newer alias row). Otherwise the newer transition wins,
/// so a stale split-key `Declined` no longer suppresses a
/// later `Accepted`/`PendingOutgoing` under the other key
/// (and a newer decline still suppresses an older accept);
/// equal timestamps keep canonical-first, then refused.
fn heal_book_state(
    canonical: Option<(ContactState, u64)>,
    alias: Option<(ContactState, u64)>,
) -> Option<ContactState> {
    let entries = [canonical, alias];
    if entries
        .into_iter()
        .flatten()
        .any(|(state, _)| state == ContactState::Blocked)
    {
        return Some(ContactState::Blocked);
    }
    match (canonical, alias) {
        (Some((canonical_state, canonical_at)), Some((alias_state, alias_at))) => {
            if alias_at > canonical_at {
                Some(alias_state)
            } else if canonical_at > alias_at {
                Some(canonical_state)
            } else if canonical_state == ContactState::Declined
                || alias_state == ContactState::Declined
            {
                Some(ContactState::Declined)
            } else {
                Some(canonical_state)
            }
        }
        (Some((state, _)), None) | (None, Some((state, _))) => Some(state),
        (None, None) => None,
    }
}

/// [`heal_book_state`] across every book key of one
/// identity: entries are `(is_canonical_key, state,
/// updated_millis)`, alias entries in deterministic (key)
/// order. A `Blocked` under any sibling-device alias key
/// vetoes the identity exactly like a canonical block —
/// checking only `[canonical, raw]` left a sibling block
/// invisible to heal/send/call gates. Otherwise the
/// newest transition wins; equal stamps keep canonical
/// first, then refused. Pure for tests.
fn heal_book_entries(entries: &[(bool, ContactState, u64)]) -> Option<ContactState> {
    let mut result = entries
        .iter()
        .find(|entry| entry.0)
        .map(|entry| (entry.1, entry.2));
    for entry in entries.iter().filter(|entry| !entry.0) {
        result = heal_book_state(result, Some((entry.1, entry.2)))
            .map(|state| (state, result.map_or(entry.2, |(_, at)| at.max(entry.2))));
    }
    result.map(|(state, _)| state)
}

/// Effective book state for `peer_id`'s identity across
/// the canonical key, the raw key, and every
/// sibling-device alias key learned since ingest
/// (timestamp-aware, sibling `Blocked` vetoes; see
/// [`heal_book_entries`]). The alias scan runs after the
/// book lock drops: `canonical_identity` takes the
/// session lock, never the book lock. A poisoned book
/// lock yields `None` (callers fail closed on their own
/// lock checks / legacy rows).
pub(crate) fn effective_book_state(state: &AppState, peer_id: &str) -> Option<ContactState> {
    let canonical = state.session.canonical_identity(peer_id);
    effective_book_state_for(state, peer_id, &canonical)
}

fn effective_book_state_for(
    state: &AppState,
    peer_id: &str,
    canonical: &str,
) -> Option<ContactState> {
    let mut snapshot: Vec<(String, ContactState, u64)> = state.contact_book.lock().map_or_else(
        |_| Vec::new(),
        |book| {
            book.keys()
                .into_iter()
                .filter_map(|key| {
                    book.get(&key)
                        .map(|entry| (key, entry.state, entry.updated_millis))
                })
                .collect()
        },
    );
    snapshot.sort_by_key(|entry| entry.0.clone());
    let entries: Vec<(bool, ContactState, u64)> = snapshot
        .into_iter()
        .filter(|(key, ..)| {
            key == canonical || key == peer_id || state.session.canonical_identity(key) == canonical
        })
        .map(|(key, entry_state, updated_millis)| (key == canonical, entry_state, updated_millis))
        .collect();
    heal_book_entries(&entries)
}

fn book_state_either_key(state: &AppState, peer_id: &str, canonical: &str) -> Option<ContactState> {
    effective_book_state_for(state, peer_id, canonical)
}

/// Spawn session establishment on a worker thread (it
/// blocks on the node task). `force` re-handshakes even
/// with a session installed — the zombie-session heal;
/// the old ratchet stays installed until the peer
/// answers, so a failed attempt loses nothing.
fn spawn_session_establish(state: &Arc<AppState>, peer_id: &str, force: bool) {
    let state = Arc::clone(state);
    let peer_id = peer_id.to_string();
    std::thread::spawn(move || {
        let result = if force {
            crate::reestablish_peer_session(&state, &peer_id)
        } else {
            crate::establish_peer_session(&state, &peer_id)
        };
        if let Err(e) = result {
            warn!("zombie-session heal for {peer_id} deferred: {e}");
        }
    });
}

/// Identity restart signal from `peer_id`: its public
/// identity arrived again while (typically) a session is
/// installed here. See [`identity_restart_action`] for
/// why `has_session` must not gate the re-establish.
/// Rate-limited on the shared duplicate-frame gate so a
/// peer re-sending identity at frame rate cannot make us
/// re-handshake in a loop; the first signal always acts.
/// Also expedites the accept-resend schedule (never
/// abandons the accept to slow mode after a restart) and
/// re-arms the accept watcher, whose repeats re-send the
/// accept once the fresh session lands. Returns whether
/// a heal was triggered.
pub fn on_peer_identity_restart_signal(state: &Arc<AppState>, peer_id: &str) -> bool {
    let canonical = state.session.canonical_identity(peer_id);
    let action = identity_restart_action(
        book_state_either_key(state, peer_id, &canonical),
        peer_is_accepted_contact(state, peer_id),
        state.session.has_session(peer_id),
    );
    if action == ZombieSessionAction::None
        || !duplicate_frame_gate(&format!("zombie-reestablish|{canonical}"), now_millis())
    {
        return false;
    }
    warn!("identity restart signal from {peer_id} ({action:?}); healing session even if installed");
    expedite_accept_resends(state, peer_id, &canonical);
    crate::warm_pool_app::schedule_punch(
        state,
        peer_id,
        crate::warm_pool_app::PunchTrigger::ContactRequest,
    );
    spawn_session_establish(state, peer_id, action == ZombieSessionAction::Reestablish);
    if let Some(accept) = state.contact_book.lock().ok().and_then(|book| {
        book.accept_frame_for(&state.local_peer_id, &canonical)
            .or_else(|| book.accept_frame_for(&state.local_peer_id, peer_id))
    }) {
        spawn_contact_frame_watcher(state, peer_id, &accept);
    }
    true
}

/// A ratchet frame from `peer_id` was parked pre-session
/// (this side holds no session for it). The parked-frame
/// side initiates the handshake — see
/// [`parked_frame_action`] — instead of only asking for
/// the peer's identity and waiting on the deterministic
/// initiator. Rate-limited like the restart signal; a
/// first-contact deposit that already owns the pending
/// handshake still wins inside establishment. Returns
/// whether initiation was triggered.
pub fn on_parked_ratchet_frame(state: &Arc<AppState>, peer_id: &str) -> bool {
    let canonical = state.session.canonical_identity(peer_id);
    let book_state = book_state_either_key(state, peer_id, &canonical);
    let action = parked_frame_action(book_state, peer_is_accepted_contact(state, peer_id));
    if action == ZombieSessionAction::None
        || !duplicate_frame_gate(&format!("parked-handshake|{canonical}"), now_millis())
    {
        return false;
    }
    crate::warm_pool_app::schedule_punch(
        state,
        peer_id,
        crate::warm_pool_app::PunchTrigger::ContactRequest,
    );
    // Accepted / pending-outgoing is deposit-eligible: the
    // sealed deposit is the path that lands when the dial
    // cannot (CGNAT pair). Pending-incoming is not — no
    // deposit before accept.
    if peer_is_accepted_contact(state, peer_id) || book_state == Some(ContactState::PendingOutgoing)
    {
        crate::first_contact_app::request_deposit_now(state, peer_id);
    }
    spawn_session_establish(state, peer_id, false);
    true
}

/// Whether this tick observes a foreground return.
fn foreground_returned(previous_foreground: bool, foreground: bool) -> bool {
    !previous_foreground && foreground
}

/// Foreground return: repaint the pending-contact
/// surfaces (a request that landed while backgrounded —
/// or whose repaint was skipped for want of a window —
/// must show its Accept button without waiting for the
/// next contact outcome) and repost the notification for
/// every still-pending incoming request, so one dropped
/// while backgrounded/killed surfaces again. Reposts
/// share the duplicate-request renotify gate, so repeated
/// resumes back off instead of heads-up spamming, and a
/// request the user is looking at is not re-notified at
/// frame rate. `weak` is `None` on the retransmit-tick
/// path (no window handle there): the repost still runs,
/// only the repaint waits for the wired call. Returns
/// how many notifications were reposted.
pub fn on_foreground_resume(state: &Arc<AppState>, weak: Option<&Weak<AppWindow>>) -> usize {
    refresh_ui(state, weak);
    let pending: Vec<(String, Uuid)> = state.contact_book.lock().map_or_default(|book| {
        book.pending_incoming()
            .into_iter()
            .chain(
                book.pending_outgoing()
                    .into_iter()
                    .filter(|entry| entry.crossed_incoming),
            )
            .map(|entry| {
                (
                    entry.peer_id.clone(),
                    if entry.crossed_incoming {
                        entry.peer_conversation_id.unwrap_or(entry.conversation_id)
                    } else {
                        entry.conversation_id
                    },
                )
            })
            .collect()
    });
    let mut reposted = 0;
    for (peer_id, conversation_id) in pending {
        if renotify_due(state, &peer_id, now_millis()) {
            notify_contact_request(state, &peer_id, conversation_id);
            reposted += 1;
        }
    }
    reposted
}

/// One due accept-retransmit round, called from
/// [`resend_pending_requests`]' tick.
fn resend_due_accepts(state: &Arc<AppState>) {
    let now = now_millis();
    let actions: Vec<(String, AcceptResendAction)> = {
        let _guard = accept_resend_lock().lock();
        let mut schedule = load_accept_resend_schedule(&state.store);
        let peers: Vec<String> = schedule.keys().cloned().collect();
        let mut actions = Vec::new();
        for peer_id in peers {
            let action = accept_resend_step(
                &mut schedule,
                &peer_id,
                now,
                state.session.has_session(&peer_id),
                book_is_accepted(state, &peer_id),
            );
            if action != AcceptResendAction::Wait {
                actions.push((peer_id, action));
            }
        }
        // ANR slice D: an all-Wait round changed nothing —
        // do not rewrite the encrypted schedule every tick.
        if !actions.is_empty() {
            save_accept_resend_schedule(&state.store, &schedule);
        }
        actions
    };

    for (peer_id, due_action) in actions {
        match due_action {
            AcceptResendAction::HealSession => {
                // Heal rounds used to only dial: a CGNAT
                // pair whose direct path cannot work healed
                // forever without ever triggering the sealed
                // first-contact deposit, the one path that
                // does not need the dial to land. Trigger it
                // alongside the session setup (accepted-but-
                // sessionless is deposit-eligible).
                // Soft: heal rounds repeat; hard stamp
                // clearing phase-locked deposit creation.
                crate::first_contact_app::flag_deposit_urgent_soft(state, &peer_id);
                let state = Arc::clone(state);
                let peer_id = peer_id.clone();
                std::thread::spawn(move || {
                    if let Err(e) = crate::establish_peer_session(&state, &peer_id) {
                        warn!("accept resend session setup for {peer_id} deferred: {e}");
                    }
                });
            }
            AcceptResendAction::Send => send_due_accept(state, &peer_id),
            AcceptResendAction::Wait | AcceptResendAction::Drop => {}
        }
    }
}

/// One due accept send: mailbox copy alongside the live
/// frame, and the fast round burns only on
/// queued-or-deposited success.
fn send_due_accept(state: &Arc<AppState>, peer_id: &str) {
    // Entry may be keyed by canonical identity
    // while the schedule key is a device id (or
    // vice versa): try both, like the watcher.
    let canonical = state.session.canonical_identity(peer_id);
    let frame = state.contact_book.lock().ok().and_then(|book| {
        book.accept_frame_for(&state.local_peer_id, &canonical)
            .or_else(|| book.accept_frame_for(&state.local_peer_id, peer_id))
    });
    if let Some(frame) = frame {
        // slice2 sender: mailbox copy alongside
        // the live frame — a queue-full drop
        // here burned a bounded send round with
        // nothing store-forwarded. Burn the round
        // only on queued-or-deposited success; a
        // failed attempt retries at the armed
        // backoff with its budget intact.
        let deposited = deposit_contact_frame_copies_dispatched(state, peer_id, &frame);
        let queued = send_contact_frame(state, peer_id, &frame);
        if queued || deposited {
            let _guard = accept_resend_lock().lock();
            let mut schedule = load_accept_resend_schedule(&state.store);
            if accept_resend_burn_send_round(&mut schedule, peer_id) {
                save_accept_resend_schedule(&state.store, &schedule);
            }
        } else {
            warn!(
                concat!(
                    "accept resend for {peer_id}: frame neither queued nor ",
                    "deposited; send round not burned, retrying at backoff"
                ),
                peer_id = peer_id
            );
        }
    } else {
        warn!(
            concat!(
                "accept resend for {peer_id}: no accept frame could be ",
                "built; send round not burned"
            ),
            peer_id = peer_id
        );
    }
}

/// Re-arm the session-landed watcher for every peer whose
/// contact frame may still be undelivered: pending-outgoing
/// requests, and accepted-but-unacked peers (present in the
/// persisted accept-resend schedule while the book still
/// says Accepted). Called from every retransmit tick; the
/// watcher is single-flight per peer+action+request, so
/// re-arming a live watcher is a no-op and this cannot
/// spawn-storm. Peers with a session on any known device
/// are skipped: the retransmit round / accept schedule
/// already send to them at backed-off rates, and the
/// watcher's job is only the session-landed moment. If the
/// session later drops, the next tick re-arms.
fn rearm_contact_watchers(state: &Arc<AppState>, pending: &[(String, Uuid)]) {
    let sessionless = |peer_id: &str| {
        !state.session.has_session(peer_id)
            && !crate::linked_devices_app::peer_device_ids(state, peer_id)
                .iter()
                .any(|device| state.session.has_session(device))
    };
    let pending_sessionless: Vec<&str> = pending
        .iter()
        .map(|(peer_id, _)| peer_id.as_str())
        .filter(|peer_id| sessionless(peer_id))
        .collect();
    if !pending_sessionless.is_empty() {
        let display_name = state
            .store
            .settings()
            .map_or_default(|settings| settings.display_name);
        let frames: Vec<(String, ContactFrame)> =
            state.contact_book.lock().map_or_default(|book| {
                pending_sessionless
                    .iter()
                    .filter_map(|peer_id| {
                        book.get(peer_id).and_then(|entry| {
                            (entry.state == ContactState::PendingOutgoing).then(|| {
                                (
                                    (*peer_id).to_string(),
                                    ContactFrame {
                                        action: aether_messaging::contact::ContactAction::Request,
                                        request_id: entry.request_id,
                                        peer_id: state.local_peer_id.clone(),
                                        conversation_id: entry.conversation_id,
                                        display_name: Some(display_name.clone()),
                                        greeting: None,
                                        created_millis: now_millis(),
                                        crossed_request_id: None,
                                        crossed_conversation_id: None,
                                    },
                                )
                            })
                        })
                    })
                    .collect()
            });
        for (peer_id, frame) in &frames {
            spawn_contact_frame_watcher(state, peer_id, frame);
        }
    }
    // Accepted-unacked: schedule presence is the unacked
    // marker (no ack signal exists to clear it earlier).
    let scheduled: Vec<String> = {
        let _guard = accept_resend_lock().lock();
        load_accept_resend_schedule(&state.store)
            .into_keys()
            .collect()
    };
    for peer_id in scheduled {
        if !sessionless(&peer_id) || !book_is_accepted(state, &peer_id) {
            continue;
        }
        let canonical = state.session.canonical_identity(&peer_id);
        let frame = state.contact_book.lock().ok().and_then(|book| {
            book.accept_frame_for(&state.local_peer_id, &canonical)
                .or_else(|| book.accept_frame_for(&state.local_peer_id, &peer_id))
        });
        if let Some(frame) = frame {
            spawn_contact_frame_watcher(state, &peer_id, &frame);
        }
    }
}

/// Room-pattern session-landed watcher: the first contact
/// frame is fired before a session exists and filtered out;
/// without this, delivery waited for the 15 s retransmit
/// tick + DHT lookup while room redeem (same transport)
/// fired within 500 ms of session install. Polls
/// `has_session`, sends immediately on session-ready,
/// repeats until the book leaves the pending state.
/// Single-flight per peer+request+action.
pub(crate) fn spawn_contact_frame_watcher(
    state: &Arc<AppState>,
    peer_id: &str,
    frame: &ContactFrame,
) {
    use std::collections::HashSet;
    use std::sync::Mutex;
    static ACTIVE: Mutex<Option<HashSet<String>>> = Mutex::new(None);
    let key = format!("{peer_id}|{:?}|{}", frame.action, frame.request_id);
    {
        let Ok(mut guard) = ACTIVE.lock() else { return };
        let set = guard.get_or_insert_with(HashSet::new);
        if !set.insert(key.clone()) {
            return;
        }
    }
    let state = Arc::clone(state);
    let peer_id = peer_id.to_string();
    let frame = frame.clone();
    std::thread::spawn(move || {
        let mut delay = std::time::Duration::from_millis(500);
        let deadline = now_millis().saturating_add(10 * 60 * 1000);
        loop {
            let canonical = state.session.canonical_identity(&peer_id);
            let book_state = state
                .contact_book
                .lock()
                .ok()
                .and_then(|book| book.state(&peer_id).or_else(|| book.state(&canonical)));
            let still_pending = match frame.action {
                // Accepted re-add also sends the real Request
                // (fresh receiver needs PendingIncoming); the
                // watcher must stay live for it or the request
                // dies when the session lands after the send.
                aether_messaging::contact::ContactAction::Request => matches!(
                    book_state,
                    Some(ContactState::PendingOutgoing | ContactState::Accepted)
                ),
                aether_messaging::contact::ContactAction::Accept => {
                    book_state == Some(ContactState::Accepted)
                }
                _ => false,
            };
            if !still_pending || now_millis() >= deadline {
                break;
            }
            if state.session.has_session(&peer_id)
                || crate::linked_devices_app::peer_device_ids(&state, &peer_id)
                    .iter()
                    .any(|device| state.session.has_session(device))
            {
                let _ = send_contact_frame(&state, &peer_id, &frame);
                deposit_contact_frame_copies(&state, &peer_id, &frame);
                // Repeat a few times like room redeem;
                // receiver dedup makes duplicates harmless.
                for gap_secs in [5_u64, 30, 300] {
                    std::thread::sleep(std::time::Duration::from_secs(gap_secs));
                    let canonical = state.session.canonical_identity(&peer_id);
                    let book_state =
                        state.contact_book.lock().ok().and_then(|book| {
                            book.state(&peer_id).or_else(|| book.state(&canonical))
                        });
                    let done = if frame.action == aether_messaging::contact::ContactAction::Request
                    {
                        !matches!(
                            book_state,
                            Some(ContactState::PendingOutgoing | ContactState::Accepted)
                        )
                    } else {
                        book_state != Some(ContactState::Accepted)
                    };
                    if done {
                        break;
                    }
                    let _ = send_contact_frame(&state, &peer_id, &frame);
                }
                break;
            }
            std::thread::sleep(delay);
            delay = (delay * 2).min(std::time::Duration::from_secs(15));
        }
        if let Ok(mut guard) = ACTIVE.lock()
            && let Some(set) = guard.as_mut()
        {
            set.remove(&key);
        }
    });
}

/// Whether a room was issued after the decline that
/// settled this peer (`updated_millis` is stamped by
/// decline). Strictly after: a room created in the same
/// millisecond as the decline cannot be proven fresh
/// consent, so the decline stands. Pure for tests.
pub(crate) fn room_issued_after_decline(room_created_millis: u64, declined_millis: u64) -> bool {
    room_created_millis > declined_millis
}

/// Effective contact entry for a room redeemer across every
/// book key of one identity. Entries are
/// `(is_canonical_key, state, updated_millis,
/// conversation_id)`. Checking only `[canonical, raw]` left
/// a decline/block recorded under a sibling-device alias
/// key invisible: a pre-decline room replay then resurfaced
/// Accept beside the settled alias entry, and an alias
/// `PendingIncoming` row showed no Accept at all.
/// Precedence: canonical Accepted/Blocked, then any
/// Blocked, then any Declined stamped at/after this room
/// was issued (replay of the declined invite — beats a
/// stale pending entry under another key), then pending
/// (canonical first, incoming before outgoing), then any
/// Accepted, then the freshest Declined (a room issued
/// after it is fresh consent and surfaces). Pure for tests.
type RoomRedeemEntry = (bool, ContactState, u64, Uuid);

pub(crate) fn room_redeem_effective_entry(
    entries: &[RoomRedeemEntry],
    room_created_millis: u64,
) -> Option<(ContactState, u64, Uuid)> {
    let pick = |want: &dyn Fn(&RoomRedeemEntry) -> bool| {
        entries
            .iter()
            .filter(|entry| want(entry))
            .max_by_key(|entry| entry.2)
            .map(|entry| (entry.1, entry.2, entry.3))
    };
    if let Some(settled) =
        pick(&|entry| entry.0 && matches!(entry.1, ContactState::Accepted | ContactState::Blocked))
            .or_else(|| pick(&|entry| entry.1 == ContactState::Blocked))
    {
        return Some(settled);
    }
    // Declined vetoes only pending not newer than it: a
    // fresh request after decline must surface Accept.
    let declined = pick(&|entry| {
        entry.1 == ContactState::Declined
            && !room_issued_after_decline(room_created_millis, entry.2)
    });
    let pending = pick(&|entry| entry.0 && entry.1 == ContactState::PendingIncoming)
        .or_else(|| pick(&|entry| entry.0 && entry.1 == ContactState::PendingOutgoing))
        .or_else(|| pick(&|entry| entry.1 == ContactState::PendingIncoming))
        .or_else(|| pick(&|entry| entry.1 == ContactState::PendingOutgoing));
    match (pending, declined) {
        (Some(pending), Some(declined)) if pending.1 <= declined.1 => Some(declined),
        (Some(pending), _) => Some(pending),
        (None, Some(declined)) => Some(declined),
        (None, None) => pick(&|entry| entry.1 == ContactState::Accepted)
            .or_else(|| pick(&|entry| entry.1 == ContactState::Declined)),
    }
}

/// Snapshot every book entry belonging to `peer`'s identity
/// (canonical key, the raw key, and any sibling-device
/// alias key learned since ingest) as
/// [`room_redeem_effective_entry`] input. The alias scan
/// runs after the book lock drops: `canonical_identity`
/// takes the session lock, never the book lock.
fn room_redeemer_entries(state: &AppState, peer: &str, canonical: &str) -> Vec<RoomRedeemEntry> {
    let snapshot: Vec<(String, ContactState, u64, Uuid)> = state.contact_book.lock().map_or_else(
        |_| Vec::new(),
        |book| {
            book.keys()
                .into_iter()
                .filter_map(|key| {
                    book.get(&key).map(|entry| {
                        (
                            key,
                            entry.state,
                            entry.updated_millis,
                            entry.conversation_id,
                        )
                    })
                })
                .collect()
        },
    );
    snapshot
        .into_iter()
        .filter(|(key, ..)| {
            key == canonical || key == peer || state.session.canonical_identity(key) == canonical
        })
        .map(|(key, entry_state, updated_millis, conversation_id)| {
            (
                key == canonical,
                entry_state,
                updated_millis,
                conversation_id,
            )
        })
        .collect()
}

/// Effective `(state, updated_millis)` for a room redeemer
/// (see [`room_redeem_effective_entry`]); shared by the
/// redeem surface and the rooms-list repair/row join so
/// they can never disagree about a decline.
pub(crate) fn room_redeemer_entry(
    state: &AppState,
    peer: &str,
    room_created_millis: u64,
) -> Option<(ContactState, u64)> {
    let canonical = state.session.canonical_identity(peer);
    room_redeem_effective_entry(
        &room_redeemer_entries(state, peer, &canonical),
        room_created_millis,
    )
    .map(|(entry_state, updated_millis, _)| (entry_state, updated_millis))
}

/// Room redeem surface: a redeemed one-time room is proof
/// the scanner holds our invite, but redeem alone created
/// no `PendingIncoming`, no notification and no Accept
/// button — the receiver could not accept at all. Synthesise
/// the request transition through the exact contact-outcome
/// path (book, notification with Accept/Decline, pending UI,
/// conversation row) unless already accepted/pending/
/// blocked, or declined by a decision newer than this
/// room. A room issued *after* the decline is the
/// issuer's fresh consent (they created a new QR), so it
/// surfaces again; a room issued before the decline is a
/// replay/retransmit of the declined invite and stays
/// declined. The synthesised ids are fresh: the
/// redeem frame carries no request pair, so our Accept
/// echoes them and the scanner crossed-binds it to their
/// real pair via their redeem-peer record
/// (`bind_redeem_reply_frame`). If the scanner's real
/// request arrives first (or later, while still pending),
/// the book adopts its real ids and the Accept echoes
/// those directly. Also re-driven by
/// `ephemeral_room_app::refresh_rooms` self-repair when a
/// redeemed room's book entry is missing/outgoing.
/// Whether `peer` is our own identity under any alias.
pub(crate) fn is_self_identity(state: &AppState, peer: &str) -> bool {
    !peer.is_empty()
        && state.session.canonical_identity(peer)
            == state.session.canonical_identity(&state.local_peer_id)
}

pub fn surface_room_redeem_request(
    state: &Arc<AppState>,
    weak: Option<&Weak<AppWindow>>,
    peer: &str,
    pseudonym: &str,
    room_created_millis: u64,
) -> bool {
    if is_self_identity(state, peer) {
        warn!("room redeem from own device {peer}; not surfacing self-accept");
        return true;
    }
    let canonical = state.session.canonical_identity(peer);
    // Alias-aware: a decline/block under a sibling-device
    // key settles this identity exactly like a canonical
    // one (see `room_redeem_effective_entry`).
    let existing = room_redeem_effective_entry(
        &room_redeemer_entries(state, peer, &canonical),
        room_created_millis,
    );
    match existing {
        Some((ContactState::Accepted | ContactState::Blocked, _, _)) => return true,
        Some((ContactState::Declined, declined_millis, _))
            if !room_issued_after_decline(room_created_millis, declined_millis) =>
        {
            return true;
        }
        Some((ContactState::PendingIncoming, _, conversation_id)) => {
            // Already surfaced: a redeem retransmit / mailbox
            // re-delivery must not re-notify at frame rate.
            // Share the duplicate-request renotify gate
            // (15 s -> 60 s backoff) with every other
            // re-notify path for this peer.
            if renotify_due(state, &canonical, now_millis()) {
                notify_contact_request(state, &canonical, conversation_id);
            }
            refresh_ui(state, weak);
            return true;
        }
        Some((ContactState::PendingOutgoing, _, conversation_id)) => {
            // Crossed: we already requested the scanner and
            // their redeem proved consent, but auto-accept
            // left no Accept button (user report). Keep
            // PendingOutgoing; the redeemed room row carries
            // Accept/Decline (`room_pending_accept`) and
            // `accept_contact` transitions via
            // `accept_redeemed_crossed`. Notify once per
            // renotify gate; no refresh here (refresh_rooms
            // repair re-enters this and would loop).
            if renotify_due(state, &canonical, now_millis()) {
                notify_contact_request(state, &canonical, conversation_id);
            }
            // Repaint pending surfaces incl. ROOMS: the
            // redeemed room row itself carries Accept, and
            // without ROOMS it stayed stale. No loop:
            // refresh_rooms repair is claim-gated per room.
            if let Some(weak) = weak {
                crate::schedule_ui_refresh(
                    state,
                    weak,
                    crate::ui_refresh::CHAT_LIST
                        | crate::ui_refresh::FOLDERS
                        | crate::ui_refresh::CONTACTS
                        | crate::ui_refresh::MESSAGES
                        | crate::ui_refresh::ROOMS,
                );
            }
            return true;
        }
        // Declined with a room issued after the decline
        // falls through: creating that fresh QR was the
        // issuer's new consent, so the redeem surfaces a
        // fresh PendingIncoming + notification. A room
        // issued at/before the decline returned above.
        _ => {}
    }
    let frame = ContactFrame {
        action: aether_messaging::contact::ContactAction::Request,
        request_id: Uuid::new_v4(),
        peer_id: peer.to_string(),
        conversation_id: Uuid::new_v4(),
        display_name: Some(pseudonym.to_string()),
        greeting: None,
        created_millis: now_millis(),
        crossed_request_id: None,
        crossed_conversation_id: None,
    };
    let outcome = state.contact_book.lock().map(|mut book| {
        let before = book.clone();
        let outcome = book.apply_remote_frame_canonical(peer, &canonical, &frame);
        let changed = *book != before;
        (outcome, changed)
    });
    let Ok((outcome, changed)) = outcome else {
        return false;
    };
    if changed {
        save_contact_book(state);
    }
    on_contact_outcome(state, weak, &frame, outcome, changed);
    // Confirmed only when the post-apply effective entry
    // is an Accept/terminal surface state.
    matches!(
        room_redeem_effective_entry(
            &room_redeemer_entries(state, peer, &canonical),
            room_created_millis,
        ),
        Some((
            ContactState::Accepted
                | ContactState::Blocked
                | ContactState::PendingIncoming
                | ContactState::PendingOutgoing,
            _,
            _
        ))
    )
}

/// Resolve which book key an Accept/Decline tap acts on.
///
/// Actionable means `PendingIncoming`, or crossed
/// `PendingOutgoing` whose room redeem already proved
/// consent (`room_redeemed_by`). The crossed entry can sit
/// under a device-id alias key `D` while the UI passes the
/// canonical identity `C` (room row / contacts surface):
/// checking only `[canonical, raw]` left that Accept button
/// dead with "no pending request" even though the redeem
/// was recorded. Precedence: canonical actionable, then raw
/// actionable, then any alias key of the canonical identity
/// (alias `PendingIncoming` before crossed
/// `PendingOutgoing`), then canonical (error path
/// unchanged). A settled canonical entry
/// (`Blocked`/`Declined`/`Accepted`) never falls back to an
/// alias: a block/decline decision must not be bypassed by
/// a stale device-keyed entry, and an accepted contact
/// stays on the canonical key.
fn resolve_actionable_key(state: &AppState, raw: &str, canonical: &str) -> String {
    // One snapshot under one lock: key -> state for every
    // entry. `room_redeemed_by` takes the room-book lock,
    // never the contact-book lock, so it runs after.
    let snapshot: Vec<(String, Option<ContactState>, bool)> =
        state.contact_book.lock().map_or_else(
            |_| Vec::new(),
            |book| {
                book.keys()
                    .into_iter()
                    .map(|key| {
                        let entry = book.get(&key);
                        (
                            key,
                            entry.map(|entry| entry.state),
                            entry.is_some_and(|entry| entry.crossed_incoming),
                        )
                    })
                    .collect()
            },
        );
    let state_of = |key: &str| {
        snapshot
            .iter()
            .find(|(candidate, _, _)| candidate == key)
            .and_then(|(_, entry_state, _)| *entry_state)
    };
    let crossed_of = |key: &str| {
        snapshot
            .iter()
            .find(|(candidate, _, _)| candidate == key)
            .is_some_and(|(_, _, crossed)| *crossed)
    };
    if matches!(
        state_of(canonical),
        Some(ContactState::Blocked | ContactState::Declined | ContactState::Accepted)
    ) {
        return canonical.to_string();
    }
    let actionable = |key: &str| match state_of(key) {
        Some(ContactState::PendingIncoming) => true,
        // Crossed marker (their request arrived while ours
        // was outgoing) or room redeem: both owe an
        // explicit Accept/Decline tap.
        Some(ContactState::PendingOutgoing) => {
            crossed_of(key) || crate::ephemeral_room_app::room_redeemed_by(state, key)
        }
        _ => false,
    };
    if actionable(canonical) {
        return canonical.to_string();
    }
    if raw != canonical && actionable(raw) {
        return raw.to_string();
    }
    let mut crossed_alias: Option<String> = None;
    for (key, entry_state, crossed) in &snapshot {
        if key == canonical || key == raw {
            continue;
        }
        if state.session.canonical_identity(key) != canonical {
            continue;
        }
        match entry_state {
            Some(ContactState::PendingIncoming) => return key.clone(),
            Some(ContactState::PendingOutgoing)
                if crossed_alias.is_none()
                    && (*crossed || crate::ephemeral_room_app::room_redeemed_by(state, key)) =>
            {
                crossed_alias = Some(key.clone());
            }
            _ => {}
        }
    }
    crossed_alias.unwrap_or_else(|| canonical.to_string())
}

/// Accept a pending incoming request from the UI.
///
/// # Errors
///
/// When the contact book is unavailable or has no pending
/// incoming request from this peer.
pub fn accept_contact(state: &Arc<AppState>, peer_id: &str) -> anyhow::Result<()> {
    let transition = accept_contact_transition(state, peer_id)?;
    accept_contact_tail(state, transition);
    Ok(())
}

/// Shade Accept variant (freeze audit 6, shade split): the
/// book transition + persist run synchronously on the
/// caller's serial notification-action thread, preserving
/// tap order against a following Decline/Open, but the
/// heavy tail (deposit copies, frame send/watcher,
/// presence/push fan-out, mailbox wake) runs on its own
/// thread. Before this split the whole tail ran on the
/// sole action thread, so every later shade action queued
/// behind serial encrypted-store writes and fan-out, and
/// the shade read as frozen. The tail repaints once more
/// (coalesced) when it lands; the caller repaints right
/// after the transition so the accepted row shows at once.
///
/// # Errors
///
/// Same as [`accept_contact`]: the transition is the only
/// fallible part, and it stays synchronous, so a stale or
/// unavailable request still errors to the caller.
#[cfg(target_os = "android")]
pub fn accept_contact_shade(state: &Arc<AppState>, peer_id: &str) -> anyhow::Result<()> {
    let transition = accept_contact_transition(state, peer_id)?;
    let state = Arc::clone(state);
    std::thread::spawn(move || {
        // A panicking tail must not take the repaint (or
        // the process) with it: the transition already
        // persisted, and the deposit/resend machinery
        // re-drives an accepted-but-unannounced peer.
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            accept_contact_tail(&state, transition);
        }))
        .is_err()
        {
            warn!("push: shade accept tail panicked; transition already persisted");
        }
        crate::refresh_contacts_from_notification(&state);
    });
    Ok(())
}

/// What the synchronous accept transition hands to the
/// tail: the resolved book key (canonical or alias) and
/// the accept frame to announce.
struct AcceptTransition {
    peer_id: String,
    frame: ContactFrame,
}

/// Persist an accept transition's three app-state books
/// — contact book, trust book, accept-resend schedule —
/// in ONE `put_app_state_batch` commit. The serial form
/// paid three fsync'd commits on the accept tap (shade
/// Accept runs this on the sole notification-action
/// thread) and could crash between them, leaving e.g.
/// Accepted persisted with no resend schedule armed.
/// Lock order is save lock → resend lock, held across
/// the batch: the save lock keeps clone+write ordered
/// against other contact-book saves (an older clone can
/// never overwrite a newer save), and the resend lock
/// keeps the schedule load-modify-write atomic against
/// the retransmit tick. A live schedule entry is never
/// reset (same rule as [`schedule_accept_resends`]).
/// On any batch failure nothing was written (the batch
/// is atomic), so fall back to the old serial writes —
/// each piece keeps its previous failure isolation and
/// the dirty-book retry still arms.
fn persist_accept_transition(state: &AppState, peer_id: &str) {
    use std::sync::atomic::Ordering;
    let _save_guard = CONTACT_BOOK_SAVE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let book = match state.contact_book.lock().map(|book| book.clone()) {
        Ok(book) => book,
        Err(e) => {
            CONTACT_BOOK_SAVE_DIRTY.store(true, Ordering::Relaxed);
            warn!("accept persist: contact book lock poisoned: {e}; will retry book save");
            crate::trust_gate_app::note_accepted(state, peer_id);
            schedule_accept_resends(state, peer_id);
            return;
        }
    };
    let _resend_guard = accept_resend_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut schedule = load_accept_resend_schedule(&state.store);
    schedule
        .entry(peer_id.to_string())
        .or_insert_with(|| AcceptResend::new(now_millis()));
    let trust = crate::trust_gate_app::prepare_accepted(state, peer_id);
    let values = (serde_json::to_value(&book), serde_json::to_value(&schedule));
    let (Ok(book_value), Ok(schedule_value)) = values else {
        warn!("accept persist: book/schedule serialise failed; serial fallback");
        persist_accept_serial(state, peer_id, &book, &schedule);
        return;
    };
    let mut entries = vec![
        (APP_STATE_CONTACT_BOOK, book_value),
        (APP_STATE_ACCEPT_RESEND_SCHEDULE, schedule_value),
    ];
    if let Some((key, value)) = trust {
        entries.push((key, value));
    }
    match state.store.put_app_state_batch(&entries) {
        Ok(()) => {
            CONTACT_BOOK_SAVE_DIRTY.store(false, Ordering::Relaxed);
            remove_legacy(&state.data_dir, LEGACY_CONTACT_BOOK_FILE);
            if entries.len() == 2 {
                // Trust book could not be prepared for the
                // batch; its own write still runs.
                crate::trust_gate_app::note_accepted(state, peer_id);
            }
            // Tag the cache at the post-write generation so
            // the tail's `schedule_accept_resends` and the
            // next tick hit it instead of re-decrypting.
            cache_accept_resend_schedule(&state.store, &schedule);
        }
        Err(e) => {
            warn!("accept persist: batch put failed ({e}); serial fallback");
            persist_accept_serial(state, peer_id, &book, &schedule);
        }
    }
}

/// Serial fallback for [`persist_accept_transition`]:
/// the pre-batch writes, in the pre-batch order, each
/// failing independently. Caller holds the save and
/// resend locks. The trust write is always owed here:
/// preparing it for the batch wrote nothing.
fn persist_accept_serial(
    state: &AppState,
    peer_id: &str,
    book: &ContactBook,
    schedule: &HashMap<String, AcceptResend>,
) {
    use std::sync::atomic::Ordering;
    if save_record(
        &state.store,
        &state.data_dir,
        APP_STATE_CONTACT_BOOK,
        LEGACY_CONTACT_BOOK_FILE,
        book,
    ) {
        CONTACT_BOOK_SAVE_DIRTY.store(false, Ordering::Relaxed);
    } else {
        CONTACT_BOOK_SAVE_DIRTY.store(true, Ordering::Relaxed);
        warn!("contact book save failed; will retry on the retransmit tick");
    }
    crate::trust_gate_app::note_accepted(state, peer_id);
    let _ = save_accept_resend_schedule(&state.store, schedule);
}

/// Fast, fallible half of accept: resolve the book key,
/// transition the entry to Accepted, persist the book,
/// arm the trust gate, ensure the conversation row and
/// persist the accept-resend schedule. Everything that
/// must survive process death or be visible to the very
/// next repaint/action happens here; only fan-out is
/// deferred to [`accept_contact_tail`].
fn accept_contact_transition(
    state: &Arc<AppState>,
    peer_id: &str,
) -> anyhow::Result<AcceptTransition> {
    if is_self_identity(state, peer_id) {
        anyhow::bail!("cannot accept a contact request from ourselves");
    }
    // Slice5 in-app Accept (contact list, banner, pending
    // route and the conversation room): the book is keyed by
    // canonical identity, but a room's member row can name a
    // sibling device. Canonicalise here, at the one entry
    // every Accept surface shares, so no surface can pass a
    // device id the book then rejects as "no pending request"
    // and leave the button looking dead.
    // Dual-key: an entry ingested under a device id (alias
    // unknown then) must still accept after the alias is
    // learned — canonicalising unconditionally dead-ended
    // every tap with "no pending request".
    let canonical = state.session.canonical_identity(peer_id);
    let peer_id = resolve_actionable_key(state, peer_id, &canonical);
    let peer_id = peer_id.as_str();
    // Crossed marker entries transition via the plain
    // accept path (smaller-pair converge / peer-pair decline
    // binding in the book); only a marker-less redeemed
    // room entry needs the redeemed-crossed transition.
    // Drop the contact-book guard before the room-book lookup: a
    // guard temporary in one `let` lives to the end of the
    // statement, which nested contact_book -> room book.
    let unmarked_crossed = state.contact_book.lock().is_ok_and(|book| {
        book.get(peer_id).is_some_and(|entry| {
            entry.state == ContactState::PendingOutgoing && !entry.crossed_incoming
        })
    });
    let crossed_redeem =
        unmarked_crossed && crate::ephemeral_room_app::room_redeemed_by(state, peer_id);
    let frame = {
        let mut book = state
            .contact_book
            .lock()
            .map_err(|_| anyhow::anyhow!("contact book unavailable"))?;
        if crossed_redeem {
            book.accept_redeemed_crossed(&state.local_peer_id, peer_id)
        } else {
            book.accept(&state.local_peer_id, peer_id)
        }
        .map_err(|e| anyhow::anyhow!("{e}"))?
    };
    // Contact book + trust book + accept-resend schedule
    // in one batch commit (see `persist_accept_transition`).
    // The schedule persists in the transition, not the
    // tail: if the process dies before the tail runs, the
    // schedule (plus the sessionless-accept deposit path)
    // still re-drives the accept announcement.
    persist_accept_transition(state, peer_id);
    state
        .push
        .cancel_contact_request_notification(&frame.conversation_id.to_string());
    ensure_conversation(state, &frame.conversation_id.to_string(), peer_id);
    Ok(AcceptTransition {
        peer_id: peer_id.to_string(),
        frame,
    })
}

/// Heavy, infallible half of accept: punch, session
/// setup, deposit copies, live frame + watcher, trust
/// cache, presence/push fan-out and the mailbox wake.
/// Runs inline for in-app Accept (already on a worker)
/// and on a spawned thread for shade Accept.
fn accept_contact_tail(state: &Arc<AppState>, transition: AcceptTransition) {
    let AcceptTransition { peer_id, frame } = transition;
    let peer_id = peer_id.as_str();
    // slice2: accept is live at the accept gate at once —
    // first in the tail, before punch/deposit/send fan-out,
    // so a shade accept's background tail cannot leave the
    // peer Pending-gated behind deposit store work. It stays
    // out of the fast transition: the rebuild scans contacts
    // + trust levels, exactly the store work the split keeps
    // off the serial notification-action thread.
    crate::refresh_inbound_trust_cache(state);
    // Parked first-message replay in shared tail: shade
    // Accept runs this tail too; UI-only queueing stranded
    // shade-accepted peers' parked messages.
    crate::queue_replay_parked_frames(state, peer_id);
    crate::warm_pool_app::schedule_punch(
        state,
        peer_id,
        crate::warm_pool_app::PunchTrigger::Accept,
    );
    // Urgent deposit either way: sessionless bootstrap, or
    // zombie-session re-bootstrap.
    crate::first_contact_app::request_deposit_now(state, peer_id);
    if !state.session.has_session(peer_id) {
        let state = Arc::clone(state);
        let peer_id = peer_id.to_string();
        std::thread::spawn(move || {
            if let Err(e) = crate::establish_peer_session(&state, &peer_id) {
                warn!("accept session setup for {peer_id} deferred: {e}");
            }
        });
    }
    crate::queue_flush_after_accept(state, peer_id, frame.conversation_id);
    deposit_contact_frame_copies(state, peer_id, &frame);
    let _ = send_contact_frame(state, peer_id, &frame);
    spawn_contact_frame_watcher(state, peer_id, &frame);
    // Shade split gap: the tail runs behind the tap, so a
    // block/delete landing in between must not still receive
    // presence, endpoint exchange (GMS wake keys) or our
    // presence note. The accept frame above was the tap's
    // own announcement; this fan-out is not. Re-check the
    // book at fan-out time (in-app accept takes the same
    // guard — a concurrent block wins there too).
    if peer_is_accepted_contact(state, peer_id) {
        send_presence_heartbeats_to(state, &[peer_id.to_string()], current_presence_state());
        // slice10: endpoint exchange + key-watch lease to the
        // newly accepted contact (GMS wake keys only ever travel
        // to accepted contacts, over the sealed session).
        crate::push::on_contact_accepted(state, peer_id);
        // slice10: share our presence note with the new contact.
        share_presence_note(state, true);
    } else {
        warn!("accept tail for {peer_id}: no longer accepted; presence/push fan-out skipped");
    }
    // Deposits from this peer were gate-refused while
    // pending; fetch them now instead of at the next
    // cadence. Safe from any thread: the poll spawns on
    // the app runtime, not the caller's (accept runs on
    // UI/background threads with no runtime context).
    crate::dht_mailbox_app::wake_poll(state);
}

/// Decline a pending incoming request from the UI.
///
/// # Errors
///
/// When the contact book is unavailable or has no pending
/// incoming request from this peer.
pub fn decline_contact(state: &AppState, peer_id: &str) -> anyhow::Result<()> {
    let peer_id = decline_contact_transition(state, peer_id)?;
    decline_contact_tail(state, &peer_id);
    Ok(())
}

/// Shade Decline variant, same split as
/// [`accept_contact_shade`]: transition + persist stay
/// synchronous on the serial action thread (tap order,
/// trust cooldown armed before any later action), the
/// own-device sync + trust-cache refresh tail runs on
/// its own thread and repaints (coalesced) when done.
///
/// # Errors
///
/// Same as [`decline_contact`].
#[cfg(target_os = "android")]
pub fn decline_contact_shade(state: &Arc<AppState>, peer_id: &str) -> anyhow::Result<()> {
    let peer_id = decline_contact_transition(state, peer_id)?;
    let state = Arc::clone(state);
    std::thread::spawn(move || {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            decline_contact_tail(&state, &peer_id);
        }))
        .is_err()
        {
            warn!("push: shade decline tail panicked; transition already persisted");
        }
        crate::refresh_contacts_from_notification(&state);
    });
    Ok(())
}

/// Fast, fallible half of decline: resolve the book key,
/// transition to Declined, persist, arm the trust
/// cooldown and cancel the shade entry. Returns the
/// resolved book key for the tail.
fn decline_contact_transition(state: &AppState, peer_id: &str) -> anyhow::Result<String> {
    // Same dual-key resolution as `accept_contact`: Decline
    // sits beside Accept on every surface, room included.
    let canonical = state.session.canonical_identity(peer_id);
    let peer_id = resolve_actionable_key(state, peer_id, &canonical);
    let peer_id = peer_id.as_str();
    // Crossed marker entries transition via the plain
    // decline path (smaller-pair converge / peer-pair decline
    // binding in the book); only a marker-less redeemed
    // room entry needs the redeemed-crossed transition.
    // Drop the contact-book guard before the room-book lookup (see
    // `accept_contact_transition`).
    let unmarked_crossed = state.contact_book.lock().is_ok_and(|book| {
        book.get(peer_id).is_some_and(|entry| {
            entry.state == ContactState::PendingOutgoing && !entry.crossed_incoming
        })
    });
    let crossed_redeem =
        unmarked_crossed && crate::ephemeral_room_app::room_redeemed_by(state, peer_id);
    let frame = {
        let mut book = state
            .contact_book
            .lock()
            .map_err(|_| anyhow::anyhow!("contact book unavailable"))?;
        if crossed_redeem {
            book.decline_redeemed_crossed(&state.local_peer_id, peer_id)
        } else {
            book.decline(&state.local_peer_id, peer_id)
        }
        .map_err(|e| anyhow::anyhow!("{e}"))?
    };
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
    Ok(peer_id.to_string())
}

/// Infallible decline tail: sync the decline to own
/// devices and demote at the accept gate.
fn decline_contact_tail(state: &AppState, peer_id: &str) {
    // slice2: decline demotes at the accept gate at once —
    // before the own-device sync, so the background tail
    // never leaves a declined peer Accepted-gated behind
    // sync fan-out.
    crate::refresh_inbound_trust_cache(state);
    // Discard any parked first message: pre-consent
    // retention ends at decline (replay discard branch).
    crate::queue_replay_parked_frames(state, peer_id);
    crate::linked_devices_app::sync_contact_to_own_devices(state, peer_id);
}

/// Bind a redeem peer's accept/decline reply to the real
/// request pair we are waiting on. The issuer surfaces a
/// room redeem by synthesising a request with fresh random
/// ids (the redeem frame carries no request pair), so
/// their Accept echoes synthesised ids our book
/// stale-ignores forever against our real
/// `PendingOutgoing` pair — both phones wedged, issuer
/// Accepted, scanner still pending. When the sender is a
/// recorded redeem peer (we scanned their room) and the
/// reply does not already match our pair, rewrite the
/// binding to the real ids: an accept crossed-binds to our
/// pair and adopts the issuer's pair as the agreed
/// conversation (both sides converge, exactly the crossed
/// path), a decline echoes our pair directly (the book
/// checks no crossed pair for declines). Already-matching
/// replies and non-redeem peers are untouched, so the
/// stale-reply protection stands for everyone else.
/// Pure frame mutation for tests; the caller gates on
/// `PendingOutgoing` + authenticated sender.
fn bind_redeem_reply_frame(
    frame: &mut ContactFrame,
    entry_request_id: Uuid,
    entry_conversation_id: Uuid,
    redeem_peer: bool,
) -> bool {
    use aether_messaging::contact::ContactAction;
    if !redeem_peer || !matches!(frame.action, ContactAction::Accept | ContactAction::Decline) {
        return false;
    }
    let already_bound = (frame.request_id == entry_request_id
        && frame.conversation_id == entry_conversation_id)
        || (frame.crossed_request_id == Some(entry_request_id)
            && frame.crossed_conversation_id == Some(entry_conversation_id));
    if already_bound {
        return false;
    }
    match frame.action {
        ContactAction::Accept => {
            frame.crossed_request_id = Some(entry_request_id);
            frame.crossed_conversation_id = Some(entry_conversation_id);
        }
        ContactAction::Decline => {
            frame.request_id = entry_request_id;
            frame.conversation_id = entry_conversation_id;
        }
        ContactAction::Request | ContactAction::Block => return false,
    }
    true
}

/// Stateful gate for [`bind_redeem_reply_frame`]: the frame
/// must name the authenticated sender, our book must hold
/// that peer `PendingOutgoing` (canonical key first, then
/// the raw device key), and the peer must be a recorded
/// room issuer we scanned. Returns whether the frame was
/// rebound to our real pair.
fn bind_redeem_reply(
    state: &AppState,
    peer: &str,
    canonical: &str,
    frame: &mut ContactFrame,
) -> bool {
    if frame.peer_id != peer {
        return false;
    }
    // Alias scan: our PendingOutgoing entry can sit under
    // a device-id alias key while the reply names the
    // canonical identity (or vice versa); checking only
    // [canonical, peer] left the synthesised-id reply
    // unbound and stale-ignored forever. A settled
    // canonical entry never falls back to an alias.
    let snapshot: Vec<(String, aether_messaging::contact::ContactEntry)> =
        state.contact_book.lock().map_or_else(
            |_| Vec::new(),
            |book| {
                book.keys()
                    .into_iter()
                    .filter_map(|key| book.get(&key).map(|entry| (key, entry.clone())))
                    .collect()
            },
        );
    if snapshot.iter().any(|(key, entry)| {
        key == canonical
            && matches!(
                entry.state,
                ContactState::Blocked | ContactState::Declined | ContactState::Accepted
            )
    }) {
        return false;
    }
    let entry = snapshot
        .iter()
        .find(|(key, entry)| key == canonical && entry.state == ContactState::PendingOutgoing)
        .or_else(|| {
            snapshot
                .iter()
                .find(|(key, entry)| key == peer && entry.state == ContactState::PendingOutgoing)
        })
        .or_else(|| {
            snapshot.iter().find(|(key, entry)| {
                entry.state == ContactState::PendingOutgoing
                    && state.session.canonical_identity(key) == canonical
            })
        })
        .map(|(_, entry)| (entry.request_id, entry.conversation_id));
    let Some((entry_request_id, entry_conversation_id)) = entry else {
        return false;
    };
    // Already-bound replies (the common duplicate accept)
    // must not pay the redeem-peer store reads below.
    if (frame.request_id == entry_request_id && frame.conversation_id == entry_conversation_id)
        || (frame.crossed_request_id == Some(entry_request_id)
            && frame.crossed_conversation_id == Some(entry_conversation_id))
    {
        return false;
    }
    let bound = bind_redeem_reply_frame(
        frame,
        entry_request_id,
        entry_conversation_id,
        crate::ephemeral_room_app::is_redeem_peer(state, peer)
            || crate::ephemeral_room_app::is_redeem_peer(state, canonical),
    );
    if bound {
        warn!(
            "contact {:?} from redeem peer {peer} carried synthesised room ids; bound to our real request pair",
            frame.action
        );
    }
    bound
}

/// Handle a contact/presence custom frame. Returns `true`
/// when the kind was one of ours.
pub fn handle_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &CustomFrame,
) -> bool {
    handle_frame_inner(state, Some(weak), peer, custom)
}

/// urgent-rx: same gate with no live window (background /
/// push-woken process): contact book, notification and
/// accept-reply all run from stored state; only the repaint
/// is skipped. Ingest must never wait for a UI weak ref.
pub fn handle_frame_background(state: &Arc<AppState>, peer: &str, custom: &CustomFrame) -> bool {
    handle_frame_inner(state, None, peer, custom)
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn handle_frame_inner(
    state: &Arc<AppState>,
    weak: Option<&Weak<AppWindow>>,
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
            // Pending-incoming heartbeat: not recorded and
            // no presence leaks back, but the peer just
            // proved itself awake and dialling — that is
            // exactly when the receiver side must punch, or
            // simultaneous open stays one-sided. Frame must
            // name the authenticated peer/identity.
            let canonical = state.session.canonical_identity(peer);
            if (frame.peer_id == peer || frame.peer_id == canonical)
                && matches!(frame.state, PresenceState::Online | PresenceState::Away)
                && state.contact_book.lock().is_ok_and(|book| {
                    book.state(peer) == Some(ContactState::PendingIncoming)
                        || book.state(&canonical) == Some(ContactState::PendingIncoming)
                })
            {
                crate::warm_pool_app::schedule_punch(
                    state,
                    &canonical,
                    crate::warm_pool_app::PunchTrigger::Presence,
                );
            }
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
        let now = now_millis();
        // slice1: aggregate per device before recording
        // under the identity — one device's offline frame
        // must not flap the identity offline while another
        // device is still beating (refcount), and an away
        // tablet must not mask an online phone.
        let aggregated = device_presence().lock().map_or(frame.state, |mut table| {
            aggregate_device_presence(
                &mut table,
                &canonical,
                peer,
                frame.state,
                aether_messaging::presence::presence_fresh_window_millis(
                    frame.next_heartbeat_millis,
                ),
                now,
            )
        });
        let canonical_frame = PresenceFrame {
            peer_id: canonical.clone(),
            state: aggregated,
            ..frame
        };
        let (recorded, save_due, repaint_due) =
            state
                .presence_tracker
                .lock()
                .map_or((false, false, false), |mut tracker| {
                    let previous = tracker.status(&canonical, now);
                    let recorded = tracker.record(&canonical, &canonical_frame, now);
                    let current = tracker.status(&canonical, now);
                    // Persist on a visible change at once; a repeat
                    // heartbeat only advances last-seen, so its
                    // encrypted-store write is throttled (below)
                    // instead of one write per peer per beat.
                    // The repaint is gated the same way: a repeat
                    // beat renders identically, so it must not
                    // queue UI-thread badge/conversation work.
                    (
                        recorded,
                        recorded && presence_save_due(previous, current, now),
                        recorded && presence_repaint_due(previous, current),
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
            if matches!(aggregated, PresenceState::Online | PresenceState::Away) {
                crate::delivery_planner_app::clear_gate(state, &canonical);
                // Presence trigger: peer just proved itself
                // online; if identity exchange never completed
                // (no session), punch on epoch boundaries while
                // it is demonstrably awake and dialling too.
                if !state.session.has_session(&canonical) {
                    crate::warm_pool_app::schedule_punch(
                        state,
                        &canonical,
                        crate::warm_pool_app::PunchTrigger::Presence,
                    );
                }
            }
            // Targeted: patch only this peer's presence on
            // its chat rows / the open header, and only when
            // the rendered value changed. A repeat heartbeat
            // posts nothing at all (`repaint_due` gate above);
            // previously every heartbeat queued a UI-thread
            // badge derivation + conversation-list decrypt.
            if repaint_due && let Some(weak) = weak {
                let weak = weak.clone();
                let state = state.clone();
                let peer = canonical;
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade() {
                        patch_chat_presence(&app, &state, &peer);
                    }
                });
            }
        }
        return true;
    }
    // slice10: sealed presence note (privacy-gated record).
    // A changed note is part of the rendered badge label, so
    // it patches this peer's rows/header at once; an
    // unchanged re-share (periodic refresh) posts nothing.
    if let Some(frame) = PresenceNoteFrame::from_custom_frame(custom) {
        if let Some(canonical) = record_presence_note(state, peer, &frame)
            && let Some(weak) = weak
        {
            // Contacts/profile rows render the note too.
            crate::schedule_ui_refresh(state, weak, crate::ui_refresh::CONTACTS);
            let weak = weak.clone();
            let state = state.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    patch_chat_presence(&app, &state, &canonical);
                }
            });
        }
        return true;
    }
    match ContactFrame::from_custom_frame(custom) {
        Ok(Some(mut frame)) => {
            // Trust gate admission for requests: blocked /
            // revoked-device / identity-changed / replayed
            // pre-decline / in-cooldown requests are discarded
            // before the contact book (and notification) ever
            // sees them. Accept/decline/block frames keep
            // their existing bound-to-request checks.
            if frame.action == aether_messaging::contact::ContactAction::Request
                && frame.peer_id == peer
            {
                let admission =
                    crate::trust_gate_app::admit_contact_request(state, peer, frame.created_millis);
                if !matches!(
                    admission,
                    aether_messaging::trust::RequestAdmission::Admit
                        // Already accepted: let the contact book
                        // ignore it and re-send our lost accept.
                        | aether_messaging::trust::RequestAdmission::Discard(
                            aether_messaging::trust::DiscardReason::AlreadyAccepted
                        )
                ) {
                    // urgent-rx: a discarded genuine request
                    // must be diagnosable, not info-log only.
                    warn!(
                        "contact request from {peer} discarded by trust gate: {admission:?};                          not surfaced, sender retransmit/deposit will retry"
                    );
                    // A discarded duplicate must not kill the
                    // punch path for a request already pending
                    // (or accepted): eligibility inside
                    // schedule_punch refuses declined/blocked/
                    // unknown, so this only fires when a live
                    // contact state still authorises dialling.
                    crate::warm_pool_app::schedule_punch(
                        state,
                        peer,
                        crate::warm_pool_app::PunchTrigger::ContactRequest,
                    );
                    return true;
                }
            }
            // urgent-rx-p13-surface-fix: transition the
            // canonical identity entry, not the sending
            // device's. A sibling-device frame previously
            // created a spurious device entry + notification
            // beside a canonical Accepted/PendingIncoming,
            // lost a canonical PendingOutgoing crossed
            // accept, and resurrected a canonical Declined.
            // The frame must still name the authenticated
            // device exactly (checked in the book).
            let canonical = state.session.canonical_identity(peer);
            // Room-redeem accept/decline: the issuer's reply
            // echoes the synthesised redeem ids, not our
            // real request pair, and stale-ignored forever.
            // Rebind it to the real pair when this peer is a
            // recorded room issuer we scanned (see
            // `bind_redeem_reply_frame`).
            bind_redeem_reply(state, peer, &canonical, &mut frame);
            // ANR slice D: duplicate frames (the peer's
            // retransmit round, mailbox re-delivery,
            // first-contact re-ingest) usually change
            // nothing in the book, yet every one used to
            // rewrite the encrypted book, re-sync own
            // devices and rebuild the chat/contacts UI —
            // on both phones, feeding the resend storm.
            // Persist/sync/repaint only on a real change;
            // the rate-limited heal in `on_contact_outcome`
            // still runs for duplicates.
            let outcome = state.contact_book.lock().map(|mut book| {
                let before = book.clone();
                let outcome = book.apply_remote_frame_canonical(peer, &canonical, &frame);
                let changed = *book != before;
                (outcome, changed)
            });
            if let Ok((outcome, changed)) = outcome {
                if changed {
                    save_contact_book(state);
                }
                // Relationship resolved either way: consume
                // the redeem-peer record so a replayed
                // synthesised-id reply can never bind a
                // later re-request.
                let settled = matches!(
                    outcome,
                    ContactOutcome::Accepted { .. } | ContactOutcome::Declined { .. }
                ) || (matches!(
                    frame.action,
                    aether_messaging::contact::ContactAction::Accept
                        | aether_messaging::contact::ContactAction::Decline
                ) && state.contact_book.lock().is_ok_and(|book| {
                    matches!(
                        book.state(&canonical),
                        Some(ContactState::Accepted | ContactState::Declined)
                    ) || matches!(
                        book.state(peer),
                        Some(ContactState::Accepted | ContactState::Declined)
                    )
                }));
                if settled {
                    crate::ephemeral_room_app::forget_redeem_peer(state, peer);
                    crate::ephemeral_room_app::forget_redeem_peer(state, &canonical);
                }
                on_contact_outcome(state, weak, &frame, outcome, changed);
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

/// Peers (canonical identity) whose latest contact-request
/// shade post was refused (`NotPosted`/`WorkerUnavailable`,
/// or the ack channel closed under a panicking backend):
/// re-notify is owed on the next foreground/duplicate,
/// bypassing the renotify gate — the deposit/frame that
/// carried the request is already recorded processed, so
/// this bypass is the only heal. Attempt ids stop a stale
/// ack thread clearing/setting owed for a newer post.
#[derive(Default)]
struct NotifyOwed {
    owed: HashSet<String>,
    latest_attempt: HashMap<String, u64>,
    next_attempt: u64,
}

impl NotifyOwed {
    fn claim(&mut self, peer: &str) -> u64 {
        self.next_attempt = self.next_attempt.wrapping_add(1);
        let attempt = self.next_attempt;
        self.latest_attempt.insert(peer.to_string(), attempt);
        self.owed.remove(peer);
        attempt
    }

    fn settle(&mut self, peer: &str, attempt: u64, posted: bool) {
        if self.latest_attempt.get(peer) != Some(&attempt) {
            return;
        }
        self.latest_attempt.remove(peer);
        if posted {
            self.owed.remove(peer);
        } else {
            self.owed.insert(peer.to_string());
        }
    }

    fn forget(&mut self, peer: &str) {
        self.owed.remove(peer);
        self.latest_attempt.remove(peer);
    }
}

fn notify_owed() -> &'static std::sync::Mutex<NotifyOwed> {
    static OWED: std::sync::OnceLock<std::sync::Mutex<NotifyOwed>> = std::sync::OnceLock::new();
    OWED.get_or_init(|| std::sync::Mutex::new(NotifyOwed::default()))
}

fn lock_notify_owed() -> std::sync::MutexGuard<'static, NotifyOwed> {
    notify_owed()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Shared renotify decision (foreground, duplicate live/
/// mailbox frame, first-contact dedupe, room redeem):
/// gate due OR owed bypass. The gate is evaluated first
/// so a due gate still stamps on an owed bypass, and
/// owed is taken atomically so concurrent duplicates
/// cannot all bypass. Call only when the caller will
/// actually notify a still-pending request.
pub(crate) fn renotify_due(state: &AppState, peer_id: &str, now_millis: u64) -> bool {
    if peer_id.trim().is_empty() {
        return false;
    }
    let canonical = state.session.canonical_identity(peer_id);
    let gate_due = duplicate_frame_gate(&format!("renotify|{canonical}"), now_millis);
    let owed = lock_notify_owed().owed.remove(&canonical);
    gate_due || owed
}

/// Repaint pending surfaces for a duplicate that changed
/// nothing in the book (first arrival landed backgrounded
/// with no window, so its Accept row never painted). Own
/// gate, consumed only when a window exists, so a
/// background duplicate cannot burn the foreground
/// repaint and duplicates cannot storm the UI thread.
pub(crate) fn repaint_duplicate_pending(
    state: &Arc<AppState>,
    weak: Option<&Weak<AppWindow>>,
    peer_id: &str,
) {
    if weak.is_none() {
        return;
    }
    let canonical = state.session.canonical_identity(peer_id);
    if duplicate_frame_gate(&format!("repaint|{canonical}"), now_millis()) {
        refresh_ui(state, weak);
    }
}

/// Post the contact-request notification: heads-up with
/// Accept / Decline shade actions (no Reply — replying before
/// accepting would bypass the accept flow), tap opens
/// Contacts where the same request sits in the banner/list.
/// One helper for the first arrival and the duplicate-request
/// re-notify, so the two can never drift apart.
pub fn notify_contact_request(state: &AppState, peer_id: &str, conversation_id: Uuid) {
    if peer_id.trim().is_empty() {
        warn!("contact-request notification skipped: empty peer_id");
        return;
    }
    let canonical = state.session.canonical_identity(peer_id);
    if !state
        .extra_settings
        .lock()
        .map_or(true, |guard| guard.notifications)
    {
        // Opted out: drop any owed bypass instead of
        // re-firing it on every duplicate/foreground.
        lock_notify_owed().forget(&canonical);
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
    // Typed ack, observational only: processed recording
    // never waits on the shade. Claim owed at enqueue;
    // refusal (incl. closed ack) re-marks it owed, a
    // landed post clears it, stale acks are ignored.
    let attempt = lock_notify_owed().claim(&canonical);
    let ack = state.push.notify_request_acked(request);
    std::thread::spawn(move || {
        let posted = match ack.recv() {
            Ok(aether_push::NotificationPostOutcome::Posted) => true,
            Ok(outcome) => {
                warn!("contact-request shade post {outcome:?} for {canonical}; re-notify owed");
                false
            }
            Err(_) => {
                warn!("contact-request shade ack closed for {canonical}; re-notify owed");
                false
            }
        };
        lock_notify_owed().settle(&canonical, attempt, posted);
    });
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn on_contact_outcome(
    state: &Arc<AppState>,
    weak: Option<&Weak<AppWindow>>,
    frame: &ContactFrame,
    outcome: ContactOutcome,
    book_changed: bool,
) {
    // urgent-rx-p13-surface-fix: the outcome peer is the
    // canonical identity the book transitioned; the frame
    // peer is only the sending device.
    let outcome_peer = match &outcome {
        ContactOutcome::RequestReceived { peer_id }
        | ContactOutcome::Accepted { peer_id, .. }
        | ContactOutcome::Declined { peer_id }
        | ContactOutcome::Blocked { peer_id }
        | ContactOutcome::Ignored { peer_id, .. } => peer_id.clone(),
    };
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
            // Signal-style entry point: pending request gets a
            // conversation row so Accept/Decline is reachable
            // from chats, not only contacts/banner.
            ensure_conversation(state, &frame.conversation_id.to_string(), &peer_id);
            notify_contact_request(state, &peer_id, frame.conversation_id);
            // Receiver side of simultaneous open: dial back
            // on epoch boundaries (connection warming only,
            // anti-abuse capped; no session before accept) so
            // our NAT filtering opens for the requester's
            // identity exchange instead of one-sided dialling
            // into a closed CGNAT mapping.
            crate::warm_pool_app::schedule_punch(
                state,
                &peer_id,
                crate::warm_pool_app::PunchTrigger::ContactRequest,
            );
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
                deposit_contact_frame_copies(state, &peer_id, &accept);
                let _ = send_contact_frame(state, &peer_id, &accept);
                spawn_contact_frame_watcher(state, &peer_id, &accept);
                schedule_accept_resends(state, &peer_id);
            }
            crate::trust_gate_app::note_accepted(state, &peer_id);
            crate::refresh_inbound_trust_cache(state);
            crate::warm_pool_app::schedule_punch(
                state,
                &peer_id,
                crate::warm_pool_app::PunchTrigger::Accept,
            );
            if !state.session.has_session(&peer_id) {
                // urgent-sender-finish: crossed-accept /
                // accept-landed sessionless heal event-drives
                // the deposit as well as the dial (see
                // accept_contact); background crossed accepts
                // otherwise waited out the 120 s cadence.
                crate::first_contact_app::request_deposit_now(state, &peer_id);
                let state = Arc::clone(state);
                let peer_id = peer_id.clone();
                std::thread::spawn(move || {
                    if let Err(e) = crate::establish_peer_session(&state, &peer_id) {
                        warn!("accepted session setup for {peer_id} deferred: {e}");
                    }
                });
            }
            ensure_conversation(state, &conversation_id.to_string(), &peer_id);
            crate::queue_flush_after_accept(state, &peer_id, conversation_id);
            // slice10 parity with accept_contact: an accept
            // landing remotely (or crossed requests) is the
            // same newly-accepted contact — endpoint exchange
            // + key-watch lease must run here too, or the
            // peer never gets our wake endpoint until some
            // later local accept that will never come.
            crate::push::on_contact_accepted(state, &peer_id);
            send_presence_heartbeats_to(
                state,
                std::slice::from_ref(&peer_id),
                current_presence_state(),
            );
            // Advertise our feature set so the peer can gate
            // negotiated features honestly; their reply (on
            // learned update) converges both sides.
            crate::capabilities_app::send_advertisement(state, conversation_id, &peer_id);
        }
        ContactOutcome::Declined { .. } | ContactOutcome::Blocked { .. } => {}
        ContactOutcome::Ignored { peer_id, .. } => {
            // Duplicate accept while Accepted-but-sessionless:
            // first trigger may have been suppressed; retransmit
            // proves peer awake now — re-drive session setup.
            if frame.action == aether_messaging::contact::ContactAction::Accept
                && book_is_accepted(state, &peer_id)
                && !state.session.has_session(&peer_id)
                && !state.session.has_session(&frame.peer_id)
                && duplicate_frame_gate(&format!("accept-session-heal|{peer_id}"), now_millis())
            {
                crate::warm_pool_app::schedule_punch(
                    state,
                    &peer_id,
                    crate::warm_pool_app::PunchTrigger::Accept,
                );
                crate::first_contact_app::request_deposit_now(state, &peer_id);
                let state = Arc::clone(state);
                let peer_id = peer_id.clone();
                std::thread::spawn(move || {
                    if let Err(e) = crate::establish_peer_session(&state, &peer_id) {
                        warn!("duplicate-accept session setup for {peer_id} deferred: {e}");
                    }
                });
            } else if frame.action == aether_messaging::contact::ContactAction::Accept
                && book_is_accepted(state, &peer_id)
            {
                // Duplicate accept with a live session:
                // re-flush queued messages (accept-time
                // flush may have fired pre-session).
                crate::queue_flush_after_accept(state, &peer_id, frame.conversation_id);
            }
            // A request arriving again from a peer we already
            // accepted means our accept frame was lost: re-send
            // it, or they stay pending (and cannot call/message)
            // while we show accepted. A duplicate still-pending
            // request re-notifies, so a request whose first
            // notification was suppressed/missed surfaces again
            // on the sender's retransmission round.
            if frame.action == aether_messaging::contact::ContactAction::Request {
                // ANR slice D: rate-limit the duplicate
                // heal / re-notify with backoff. This ran
                // on EVERY duplicate request frame — the
                // peer's retransmits, mailbox fast-poll
                // re-deliveries and first-contact
                // re-ingests (which deliberately re-run
                // this gate for accepted peers) — so both
                // phones answered each other's duplicates
                // at whatever rate frames arrived. First
                // duplicate heals at once; repeats back
                // off 15 s → 30 s → 60 s cap, which still
                // answers every backed-off retransmit
                // round the requester sends.
                let accept = state
                    .contact_book
                    .lock()
                    .ok()
                    .and_then(|book| book.accept_frame_for(&state.local_peer_id, &peer_id));
                if let Some(accept) = accept
                    && duplicate_frame_gate(&format!("accept|{peer_id}"), now_millis())
                {
                    deposit_contact_frame_copies(state, &peer_id, &accept);
                    let _ = send_contact_frame(state, &peer_id, &accept);
                    spawn_contact_frame_watcher(state, &peer_id, &accept);
                } else if state.contact_book.lock().is_ok_and(|book| {
                    book.get(&peer_id).is_some_and(|entry| {
                        entry.state == ContactState::PendingIncoming
                            || (entry.state == ContactState::PendingOutgoing
                                && entry.crossed_incoming)
                    })
                }) && renotify_due(state, &peer_id, now_millis())
                {
                    notify_contact_request(state, &peer_id, frame.conversation_id);
                    crate::warm_pool_app::schedule_punch(
                        state,
                        &peer_id,
                        crate::warm_pool_app::PunchTrigger::ContactRequest,
                    );
                }
            }
        }
    }
    // Whatever just changed in the book (request received,
    // accepted, declined, blocked) converges on own
    // devices. ANR slice D: a duplicate frame that
    // changed nothing syncs and repaints nothing — the
    // unconditional sync + full UI rebuild per duplicate
    // was half the storm on each phone.
    if book_changed {
        crate::linked_devices_app::sync_contact_to_own_devices(state, &outcome_peer);
        refresh_ui(state, weak);
    } else if frame.action == aether_messaging::contact::ContactAction::Request
        && state.contact_book.lock().is_ok_and(|book| {
            [outcome_peer.as_str(), frame.peer_id.as_str()]
                .iter()
                .any(|id| {
                    book.get(id).is_some_and(|entry| {
                        entry.state == ContactState::PendingIncoming
                            || (entry.state == ContactState::PendingOutgoing
                                && entry.crossed_incoming)
                    })
                })
        })
    {
        // Duplicate of a still-pending request: book
        // unchanged, but the Accept surface may never
        // have painted (background first arrival).
        repaint_duplicate_pending(state, weak, &outcome_peer);
    }
}

fn refresh_ui(state: &Arc<AppState>, weak: Option<&Weak<AppWindow>>) {
    // urgent-rx: no window = no repaint; book/notification
    // already applied from stored state.
    let Some(weak) = weak else { return };
    // Coalesced through the UI-refresh scheduler: a burst
    // of contact outcomes (or an outcome plus the accept
    // tap's own repaint) merges into one drain instead of
    // queueing back-to-back full rebuilds on the UI thread.
    // Contact outcomes change the chat list, folder counts
    // (accepted = new conversation), contacts and pending
    // requests (contacts rebuilds pending) — not stories,
    // the node pill or the pinned bar. Rooms: a redeemed
    // room's Accept row derives from the same book state.
    // Messages: the open room's mode derives from the book
    // too — a request arriving (or an accept landing)
    // while that room is open must swap its bottom panel
    // to/from the Accept row live.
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

/// Actionable pending surfaces from a book snapshot,
/// deduped by canonical identity, oldest first. Pure for
/// tests. Actionable: `PendingIncoming` under any key
/// (canonical or device alias), or crossed
/// `PendingOutgoing` whose room redeem proved consent
/// (`redeemed`). A settled canonical entry
/// (`Accepted`/`Declined`/`Blocked`) suppresses the whole
/// identity: a stale alias must never resurrect an Accept
/// row after the decision. Preference within an identity:
/// canonical incoming, alias incoming, canonical crossed,
/// alias crossed.
fn pending_surface_entries(
    snapshot: &[(String, aether_messaging::contact::ContactEntry)],
    canonical_of: impl Fn(&str) -> String,
    redeemed: impl Fn(&str) -> bool,
) -> Vec<(String, aether_messaging::contact::ContactEntry)> {
    let mut chosen: Vec<(u8, String, aether_messaging::contact::ContactEntry)> = Vec::new();
    for (key, entry) in snapshot {
        let canonical = canonical_of(key);
        let settled_canonical = snapshot.iter().any(|(other_key, other)| {
            other_key == &canonical
                && matches!(
                    other.state,
                    ContactState::Accepted | ContactState::Declined | ContactState::Blocked
                )
        });
        if settled_canonical {
            continue;
        }
        let rank = match entry.state {
            ContactState::PendingIncoming if key == &canonical => 0,
            ContactState::PendingIncoming => 1,
            ContactState::PendingOutgoing
                if entry.crossed_incoming || redeemed(key) || redeemed(&canonical) =>
            {
                if key == &canonical { 2 } else { 3 }
            }
            _ => continue,
        };
        match chosen.iter_mut().find(|(_, id, _)| id == &canonical) {
            Some(slot) if rank < slot.0 => {
                *slot = (rank, canonical, entry.clone());
            }
            Some(_) => {}
            None => chosen.push((rank, canonical, entry.clone())),
        }
    }
    chosen.sort_by_key(|(_, _, entry)| entry.updated_millis);
    chosen
        .into_iter()
        .map(|(_, canonical, entry)| (canonical, entry))
        .collect()
}

/// Pending requests for the contacts UI (Signal
/// message-requests style), oldest first, EN/BN labels.
/// Surfaces crossed redeemed `PendingOutgoing` and alias
/// `PendingIncoming` too (see `pending_surface_entries`):
/// those rows carry a real Accept/Decline and were
/// invisible here, so the request looked lost.
pub fn refresh_pending_contacts(app: &AppWindow, state: &AppState) {
    let snapshot: Vec<(String, aether_messaging::contact::ContactEntry)> =
        state.contact_book.lock().map_or_else(
            |_| Vec::new(),
            |book| {
                book.keys()
                    .into_iter()
                    .filter_map(|key| book.get(&key).map(|entry| (key, entry.clone())))
                    .collect()
            },
        );
    let surfaces = pending_surface_entries(
        &snapshot,
        |key| state.session.canonical_identity(key),
        |key| crate::ephemeral_room_app::room_redeemed_by(state, key),
    );
    let items: Vec<PendingContactItem> = surfaces
        .into_iter()
        .map(|(canonical, entry)| {
            let name = entry
                .display_name
                .clone()
                .unwrap_or_else(|| display_name_for(state, &canonical));
            PendingContactItem {
                initial: SharedString::from(avatar_initial(&name)),
                avatar_index: avatar_index(&canonical),
                name: SharedString::from(name),
                peer_id: SharedString::from(canonical.clone()),
                greeting: SharedString::from(entry.greeting.clone().unwrap_or_default()),
                // slice11: fingerprint + safety in row.
                fingerprint: SharedString::from(
                    state
                        .expected_fingerprint(&canonical)
                        .map_or_else(String::new, |fp| {
                            let short: String = fp.chars().take(16).collect();
                            format!("{short}…")
                        }),
                ),
                safety_number: SharedString::from(
                    crate::safety_number_for_peer(state, &canonical).unwrap_or_default(),
                ),
            }
        })
        .collect();
    // slice11: collapse-banner hidden count from the
    // tested cap table, not a Slint-side literal.
    let hidden = crate::navigation_app::pending_cap(items.len(), false).1;
    app.set_pending_hidden_count(i32::try_from(hidden).unwrap_or(0));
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
    // slice1: derived from the tri-state badge so chat rows,
    // contacts and profile can never disagree. `online`
    // stays true only for the online state (away is its own
    // state now, not a grey offline dot).
    let badge = presence_badge(state, peer_id)?;
    Some((true, badge.state == "online", badge.label))
}

/// Send throttled presence heartbeats to accepted contacts
/// (foreground cadence; the node poll calls this, the
/// per-peer throttle enforces the cadence / state-change).
pub fn send_presence_heartbeats(state: &AppState, presence: PresenceState) {
    // slice10: note refresh rides the heartbeat cadence
    // (throttled/change-gated inside).
    share_presence_note(state, false);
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
    // slice13: a paused account stays offline — periodic
    // heartbeats must not undo the pause.
    if presence != PresenceState::Offline && crate::settings_profile_app::account_paused(state) {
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
    let peers: Vec<String> = if let Some(peer_ids) = only_peers {
        peer_ids.to_vec()
    } else {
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
            // on the phone must show on the tablet too
            // (slice1: fan-out capped per identity).
            for device in
                capped_device_fanout(crate::linked_devices_app::peer_device_ids(state, &peer_id))
            {
                queued |=
                    send_custom_logged(state, &device, conversation_id, custom.clone(), false);
            }
        }
        // Nothing went out (no known address yet / queue
        // full): retry soon instead of marking the peer
        // beaten for the whole battery cadence.
        if !queued
            && let Ok(mut beats) = state.presence_heartbeats.lock()
            && let Some(beat) = beats.get_mut(&peer_id)
        {
            beat.note_failed(now, announced_interval);
        }
    }
}

/// Contact state label for diagnostics/UI, EN/BN.
#[must_use]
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

// ---------------------------------------------------------------------------
// slice10: announcement-freshness presence layer + presence note.
//
// Heartbeats only exist between accepted contacts with a live
// session path. Underneath them, the public rendezvous
// announcement (fingerprint-derived Presence infohash, rotating
// 6 h epoch) is observable by anyone who knows the fingerprint.
// This layer polls that announcement — demand-refcounted, only
// for visible/recent peers — and records current/previous epoch
// freshness with anti-flap, so:
//   * a contact whose heartbeat path is down still shows an
//     honest "active recently" instead of unknown, and
//   * PresencePrivacy::Everyone becomes real: a non-contact who
//     knows our fingerprint can see announcement presence, and
//     we can see theirs, without a session. ContactsOnly keeps
//     announcement presence to eligible contacts; Hidden shows
//     and polls nothing. The Settings note states this (EN/BN).
// Announcement presence is coarse (epoch-scale, unauthenticated
// candidates): it never renders as "online", never overrides a
// heartbeat, and a poisoned announcement can at worst show
// "active recently" for someone who is not — the same trust
// level as the dial candidates it already feeds.
//
// Coordination with slice1: value-set liveness is tracked with
// aether_p2p::ValueSetTracker (one value id per epoch per peer,
// complete rounds only) so an expiring previous-epoch copy never
// toggles presence while the current epoch is alive; the
// freshness/anti-flap policy below is this slice's own layer on
// top of those owner-level changes.
// ---------------------------------------------------------------------------

/// slice10: one epoch's announcement observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochObservation {
    /// Announced candidates present for this epoch.
    Seen,
    /// Lookup completed, nobody announced.
    Empty,
    /// Lookup did not complete: says nothing.
    Unknown,
}

/// slice10: announcement freshness for one peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AnnouncementFreshness {
    /// Last round the current epoch was seen (millis, 0 = never).
    pub current_epoch_seen_millis: u64,
    /// Last round the previous epoch was seen (millis, 0 = never).
    pub previous_epoch_seen_millis: u64,
    /// Consecutive complete both-empty rounds.
    pub consecutive_misses: u32,
    /// Anti-flap verdict: fresh until two consecutive
    /// both-empty rounds say otherwise.
    pub fresh: bool,
    /// Last complete round (millis).
    pub last_round_millis: u64,
    /// Peer's own newest announcement issue time (millis, 0 =
    /// none): the real "last seen" anchor, unlike the poll
    /// round time, which stays fresh while an old record is
    /// still within its relay retention window.
    pub last_issued_millis: u64,
}

/// How long a last-seen label derived from announcement
/// presence stays visible after the last sighting.
pub const ANNOUNCEMENT_LAST_SEEN_VISIBLE_MILLIS: u64 = 24 * 60 * 60 * 1000;

/// slice10: both-empty rounds required before announcement
/// presence drops (one empty round is DHT churn, not absence).
pub const ANNOUNCEMENT_MISS_LIMIT: u32 = 2;

impl AnnouncementFreshness {
    /// Latest round either epoch was seen (0 = never): the
    /// honest "active recently" anchor — a previous-epoch
    /// sighting is older evidence than a current-epoch one,
    /// and the badge age must say which.
    #[must_use]
    pub fn last_seen_millis(&self) -> u64 {
        self.current_epoch_seen_millis
            .max(self.previous_epoch_seen_millis)
    }

    /// Feed one poll round. Returns whether `fresh` changed.
    /// Incomplete rounds (any `Unknown` with no `Seen`) change
    /// nothing: a timeout is not evidence of absence.
    pub fn observe(
        &mut self,
        current: EpochObservation,
        previous: EpochObservation,
        now_millis: u64,
    ) -> bool {
        let was = self.fresh;
        if current == EpochObservation::Seen {
            self.current_epoch_seen_millis = now_millis;
        }
        if previous == EpochObservation::Seen {
            self.previous_epoch_seen_millis = now_millis;
        }
        if current == EpochObservation::Seen || previous == EpochObservation::Seen {
            self.consecutive_misses = 0;
            self.fresh = true;
            self.last_round_millis = now_millis;
        } else if current == EpochObservation::Empty && previous == EpochObservation::Empty {
            // Anti-flap: both epochs empty counts as one miss;
            // presence drops only on consecutive misses.
            self.consecutive_misses = self.consecutive_misses.saturating_add(1);
            self.last_round_millis = now_millis;
            if self.consecutive_misses >= ANNOUNCEMENT_MISS_LIMIT {
                self.fresh = false;
            }
        }
        self.fresh != was
    }
}

/// slice10: demand refcount for announcement polling. Only
/// peers somebody is looking at (visible rows/header, leased
/// by [`presence_label`]) or recently active contacts are
/// polled — never the whole contact list, never strangers
/// under `ContactsOnly`/`Hidden`.
#[derive(Clone, Debug, Default)]
pub struct PresenceDemand {
    entries: HashMap<String, u64>, // peer -> lease expiry millis
}

/// slice10: how long one visible-label lease keeps a peer in
/// the poll set without being looked at again.
pub const PRESENCE_DEMAND_LEASE_MILLIS: u64 = 180_000;

/// slice1: demand-book bound. Badge renders touch demand;
/// without a cap, scrolling a huge contact/group list grows
/// the book until the next poll prunes expired leases (and
/// while Hidden the poller returns before pruning). Oldest
/// lease evicts first — it is the least recently looked at.
pub const MAX_PRESENCE_DEMAND_PEERS: usize = 256;

/// slice1: hard cap on peers per announcement poll round
/// (demanded first, then recently-active, then pending).
/// Lookups run in parallel, so the cap bounds DHT query
/// fan-out per round, not round latency.
pub const ANNOUNCEMENT_POLL_PEER_CAP: usize = 16;

/// slice1: bound one poll round's peer set (see above).
#[must_use]
pub fn cap_announcement_poll_peers(mut peers: Vec<String>) -> Vec<String> {
    peers.truncate(ANNOUNCEMENT_POLL_PEER_CAP);
    peers
}

impl PresenceDemand {
    /// Lease demand from a visibility surface (chat list /
    /// header render): refcount-free, expiry-driven.
    pub fn touch_visible(&mut self, peer_id: &str, now_millis: u64) {
        if !self.entries.contains_key(peer_id)
            && self.entries.len() >= MAX_PRESENCE_DEMAND_PEERS
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, expiry)| **expiry)
                .map(|(peer, _)| peer.clone())
        {
            self.entries.remove(&oldest);
        }
        let entry = self.entries.entry(peer_id.to_string()).or_insert(0);
        *entry = (*entry).max(now_millis.saturating_add(PRESENCE_DEMAND_LEASE_MILLIS));
    }

    /// Peers to poll now; expired unreferenced leases prune.
    pub fn demanded(&mut self, now_millis: u64) -> Vec<String> {
        self.entries.retain(|_, expiry| *expiry > now_millis);
        self.entries.keys().cloned().collect()
    }
}

/// slice10: announcement poll cadence from the slice1 DHT
/// value-policy registry (`RendezvousAnnounce` listen
/// emulation), never a local literal: foreground/background
/// poll intervals come from the one auditable table.
#[must_use]
pub const fn announcement_poll_interval_millis(foreground: bool) -> u64 {
    let policy = aether_p2p::DhtValueClass::RendezvousAnnounce.policy();
    if foreground {
        policy.poll_foreground_millis
    } else {
        policy.poll_background_millis
    }
}

/// slice10: anti-flap grace for the announcement refcount:
/// one background poll interval, so a single lost/empty
/// round never toggles the badge, at either cadence.
#[must_use]
pub const fn announcement_grace_millis() -> u64 {
    aether_p2p::DhtValueClass::RendezvousAnnounce
        .policy()
        .poll_background_millis
}

/// slice10: shared announcement state (one `AppState` per
/// phone; pure cores above are unit-tested directly).
///
/// The badge verdict is driven per-owner by slice1's
/// `PresenceRefcount` (epoch value ids refcounted, expiry
/// grace anti-flap): `AnnouncementFreshness` only records
/// the epoch observations behind it. Owners not polled in a
/// round (demand subset, cap, incomplete lookup) are fed a
/// keep-alive sentinel value for that round only, so a
/// partial/demand-subset round can never expire an owner it
/// did not actually observe — `observe_complete_round` is
/// only complete with respect to the owners fed real
/// observations.
struct AnnouncementBook {
    freshness: HashMap<String, AnnouncementFreshness>,
    /// Peer's own newest announcement issue time (millis).
    issued: HashMap<String, u64>,
    demand: PresenceDemand,
    refcount: aether_p2p::PresenceRefcount,
    /// Owners the refcount currently reports present (mirror
    /// for the keep-alive feed; `PresenceRefcount` exposes no
    /// owner list).
    reported: std::collections::HashSet<String>,
    /// Owners force-expired by the wall-clock age-out: their
    /// last real observation is older than
    /// `announcement_max_age_millis`, so the badge is stale
    /// even though the refcount — which only starts its
    /// grace countdown on the first round an owner is
    /// missing, and has no force-expire — still reports
    /// them present. Cleared when the owner is seen again
    /// or the refcount's own expiry lands.
    aged_out: std::collections::HashSet<String>,
    last_polled_millis: HashMap<String, u64>,
}

impl Default for AnnouncementBook {
    fn default() -> Self {
        Self {
            freshness: HashMap::new(),
            issued: HashMap::new(),
            demand: PresenceDemand::default(),
            refcount: aether_p2p::PresenceRefcount::new(announcement_grace_millis()),
            reported: std::collections::HashSet::new(),
            aged_out: std::collections::HashSet::new(),
            last_polled_millis: HashMap::new(),
        }
    }
}

/// slice10: keep-alive value id for owners not observed in a
/// round (never a real epoch id).
const ANNOUNCEMENT_KEEPALIVE_VALUE: u64 = u64::MAX;

impl AnnouncementBook {
    /// Feed one round of per-owner epoch observations.
    /// `round` holds only owners with a complete observation
    /// (seen in an epoch, or both epochs empty); owners
    /// absent from `round` were not observed and keep their
    /// reported state. Returns owners whose badge verdict
    /// changed.
    fn observe_round(
        &mut self,
        round: &[(String, EpochObservation, EpochObservation)],
        epoch: u64,
        now_millis: u64,
    ) -> Vec<String> {
        let mut observed: Vec<(String, u64)> = Vec::new();
        let mut observed_owners = std::collections::HashSet::new();
        for (peer_id, current, previous) in round {
            observed_owners.insert(peer_id.clone());
            self.freshness
                .entry(peer_id.clone())
                .or_default()
                .observe(*current, *previous, now_millis);
            if *current == EpochObservation::Seen {
                observed.push((peer_id.clone(), epoch));
            }
            if *previous == EpochObservation::Seen {
                observed.push((peer_id.clone(), epoch.saturating_sub(1)));
            }
            if *current == EpochObservation::Seen || *previous == EpochObservation::Seen {
                // Seen again: any earlier age-out no longer
                // applies.
                self.aged_out.remove(peer_id);
            }
        }
        // Keep-alive for reported owners this round did not
        // observe: demand-subset/capped/incomplete rounds
        // must not expire them.
        let mut force_expired: Vec<String> = Vec::new();
        for owner in &self.reported {
            if observed_owners.contains(owner) {
                continue;
            }
            // R3: keep-alive only while the owner's last real
            // observation is inside the age-out window; past
            // it the owner expires instead of living forever
            // on the sentinel. Dropping the keep-alive alone
            // is not enough: the refcount starts its grace
            // countdown on the first round an owner is
            // missing, so a poller that stopped long ago
            // would still report the owner present for one
            // more grace window. Force-expire at the book
            // level instead (the refcount has no
            // force-expire); owners inside the window keep
            // their keep-alive and are never expired early.
            let last_round = self
                .freshness
                .get(owner)
                .map_or(0, |freshness| freshness.last_round_millis);
            if announcement_age_out(last_round, now_millis) {
                force_expired.push(owner.clone());
            } else {
                observed.push((owner.clone(), ANNOUNCEMENT_KEEPALIVE_VALUE));
            }
        }
        let changes = self
            .refcount
            .observe_complete_round_at(&observed, now_millis);
        for owner in &changes.appeared {
            self.reported.insert(owner.clone());
            self.aged_out.remove(owner);
        }
        let mut delta_owners = changes.appeared;
        for owner in changes.expired {
            self.reported.remove(&owner);
            // An owner already force-expired by the age-out
            // was reported in that round; the refcount's own
            // expiry landing later is not a second change.
            if !self.aged_out.remove(&owner) {
                delta_owners.push(owner);
            }
        }
        for owner in force_expired {
            self.reported.remove(&owner);
            if self.aged_out.insert(owner.clone()) && !delta_owners.contains(&owner) {
                delta_owners.push(owner);
            }
        }
        // The refcount verdict (minus force-expired owners)
        // is the badge truth; sync the per-owner freshness
        // record to it.
        for (peer_id, freshness) in &mut self.freshness {
            freshness.fresh = self.refcount.is_present(peer_id)
                && !self.aged_out.contains(peer_id)
                && !announcement_age_out(freshness.last_round_millis, now_millis);
        }
        delta_owners
    }

    /// Badge verdict for one owner (refcount + grace, minus
    /// wall-clock force-expired owners).
    fn is_fresh(&self, peer_id: &str) -> bool {
        !self.aged_out.contains(peer_id) && self.refcount.is_present(peer_id)
    }
}

fn announcement_book() -> &'static std::sync::Mutex<AnnouncementBook> {
    static BOOK: std::sync::OnceLock<std::sync::Mutex<AnnouncementBook>> =
        std::sync::OnceLock::new();
    BOOK.get_or_init(|| std::sync::Mutex::new(AnnouncementBook::default()))
}

/// slice10-compile-fix: the freshness doc + `#[must_use]`
/// belong to `announcement_freshness` below; stacking both
/// here left that fn bare and this one double-marked.
/// slice10/R3: wall-clock age-out for announcement presence.
/// If the poller stops (DHT off, Hidden, process parked),
/// the refcount verdict alone would keep the badge fresh
/// forever via the keep-alive feed; a verdict older than
/// this at read time is stale, whatever the refcount says.
#[must_use]
pub const fn announcement_max_age_millis() -> u64 {
    announcement_grace_millis()
        + 2 * aether_p2p::DhtValueClass::RendezvousAnnounce
            .policy()
            .poll_background_millis
}

/// Pure age-out decision (unit-tested).
#[must_use]
pub const fn announcement_age_out(last_round_millis: u64, now_millis: u64) -> bool {
    last_round_millis == 0
        || now_millis.saturating_sub(last_round_millis) > announcement_max_age_millis()
}

/// slice10: announcement freshness for a peer, if polled.
#[must_use]
pub fn announcement_freshness(peer_id: &str) -> Option<AnnouncementFreshness> {
    let book = announcement_book().lock().ok()?;
    let mut freshness = book.freshness.get(peer_id).copied()?;
    // slice10: verdict is the PresenceRefcount's, per-owner,
    // aged out by wall clock if polling stopped.
    freshness.fresh =
        book.is_fresh(peer_id) && !announcement_age_out(freshness.last_round_millis, now_millis());
    freshness.last_issued_millis = book.issued.get(peer_id).copied().unwrap_or(0);
    Some(freshness)
}

/// slice10: whether the announcement poller task has been
/// started (wiring evidence: `push::start_push` ->
/// `start_slice10_tasks` -> [`start_announcement_poller`]).
#[must_use]
pub fn announcement_poller_started() -> bool {
    ANNOUNCEMENT_POLLER_STARTED.load(std::sync::atomic::Ordering::SeqCst)
}

static ANNOUNCEMENT_POLLER_STARTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// slice1 (V4 P1): expire all announcement freshness at
/// once. Called when the user hides: stale "active
/// recently" verdicts must not survive the hide and
/// resurface on unhide.
pub fn clear_announcement_presence() {
    if let Ok(mut book) = announcement_book().lock() {
        *book = AnnouncementBook::default();
    }
}

/// slice1 (V4/V7): shared publish-gate registry. The
/// live pkarr `DhtDiscovery` is registered at node
/// bind/startup (before any settings flip can happen)
/// and re-registered by the rendezvous tick after a node
/// rebuild. A settings flip syncs through
/// `set_listen_only`, which wakes the publish task:
/// hiding parks a task about to PUT, unhiding
/// republishes retained endpoint data immediately.
fn shared_discovery() -> &'static std::sync::Mutex<Option<aether_p2p::DhtDiscovery>> {
    static SLOT: std::sync::OnceLock<std::sync::Mutex<Option<aether_p2p::DhtDiscovery>>> =
        std::sync::OnceLock::new();
    SLOT.get_or_init(|| std::sync::Mutex::new(None))
}

/// Register (or replace, after node rebuild) the live
/// pkarr discovery handle.
pub fn register_shared_discovery(discovery: aether_p2p::DhtDiscovery) {
    if let Ok(mut slot) = shared_discovery().lock() {
        *slot = Some(discovery);
    }
}

/// Sync listen-only to a settings flip at once. Returns
/// false when no discovery is registered yet (pre-bind:
/// born-hidden construction already covers startup).
pub fn sync_shared_publish_gate(hidden: bool) -> bool {
    match shared_discovery().lock() {
        Ok(slot) => match slot.as_ref() {
            Some(discovery) => {
                discovery.set_listen_only(hidden);
                true
            }
            None => false,
        },
        Err(_) => false,
    }
}

/// slice1 (falsification P1-1): every hidden flip —
/// local settings toggle OR synced snapshot from an own
/// device — runs the same immediate side effects: pkarr
/// gate sync (wake/park now, not next rendezvous tick),
/// announcement freshness expiry on hide, relay
/// volunteer advert stop/resume with close frames out
/// now. One helper so the two paths cannot drift.
pub fn apply_hidden_flip_side_effects(state: &AppState, hidden: bool) {
    sync_shared_publish_gate(hidden);
    if hidden {
        clear_announcement_presence();
    }
    for (peer, frame) in crate::relay_forward_app::on_presence_privacy_changed(state) {
        if let Some(addr) = state.peer_addr(&peer.to_string()) {
            let (done, _rx) = tokio::sync::oneshot::channel();
            let _ = state.node_tx.try_send(NodeRequest::SendPurpose {
                addr,
                payload: frame,
                purpose: aether_p2p::ChannelPurpose::Relay,
                intent: aether_p2p::DialIntent::Background,
                done,
            });
        }
    }
}

fn peer_fingerprint(state: &AppState, peer_id: &str) -> Option<String> {
    if let Some(fingerprint) = state.expected_fingerprint(peer_id) {
        return Some(fingerprint);
    }
    state
        .peer_identities
        .lock()
        .ok()?
        .get(peer_id)
        .map(aether_crypto::PublicIdentity::fingerprint)
}

/// slice10: start the announcement poller (once). Polls only
/// demanded + recently-active peers, capped per round, and
/// only while DHT discovery is on and presence is not Hidden.
pub fn start_announcement_poller(state: Arc<AppState>) {
    use std::sync::atomic::Ordering;
    if ANNOUNCEMENT_POLLER_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let runtime = state.runtime.handle().clone();
    runtime.spawn(async move {
        loop {
            // slice10: cadence from the DHT value policy
            // (RendezvousAnnounce listen emulation), not a
            // hardcoded literal; first round runs at once so
            // Everyone-announcement presence is live from
            // startup, not one interval later.
            announcement_poll_round(&state).await;
            let interval = announcement_poll_interval_millis(crate::android::app_in_foreground());
            tokio::time::sleep(std::time::Duration::from_millis(interval.max(1_000))).await;
        }
    });
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn announcement_poll_round(state: &Arc<AppState>) {
    let privacy = presence_privacy(state);
    if privacy == PresencePrivacy::Hidden || !state.dht_enabled() {
        return;
    }
    let now = now_millis();
    let demanded: Vec<String> = announcement_book()
        .lock()
        .map_or_default(|mut book| book.demand.demanded(now));
    let mut recent: Vec<String> = Vec::new();
    if let Ok(contacts) = state.store.list_contacts() {
        for contact in contacts {
            if contact.blocked {
                continue;
            }
            let is_recent = state.presence_tracker.lock().is_ok_and(|tracker| {
                match tracker.status(&contact.peer_id, now) {
                    PresenceStatus::Online | PresenceStatus::Away => true,
                    PresenceStatus::LastSeen(millis) => {
                        now.saturating_sub(millis) < 60 * 60 * 1_000
                    }
                    PresenceStatus::Unknown => false,
                }
            });
            if is_recent {
                recent.push(contact.peer_id.clone());
            }
        }
    }
    let mut pending: Vec<String> = Vec::new();
    if let Ok(book) = state.contact_book.lock() {
        for entry in book.pending_incoming() {
            if now.saturating_sub(entry.updated_millis) < 24 * 60 * 60 * 1_000 {
                pending.push(entry.peer_id.clone());
            }
        }
    }
    let eligible = |peer_id: &String| {
        (privacy.may_see(peer_presence_eligible(state, peer_id))
            || state
                .contact_book
                .lock()
                .is_ok_and(|book| book.state(peer_id) == Some(ContactState::PendingIncoming)))
            && peer_fingerprint(state, peer_id).is_some()
    };
    let mut classes: [Vec<String>; 3] = [pending, demanded, recent];
    for class in &mut classes {
        class.retain(&eligible);
    }
    // Quota rotation: pending 4 / demanded 8 / recent 4,
    // work-conserving borrow, least-recently-polled first.
    let quotas = [4usize, 8, 4];
    let peers: Vec<String> = announcement_book().lock().map_or_default(|mut book| {
        let mut selected: Vec<String> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (class, quota) in classes.iter_mut().zip(quotas) {
            class.retain(|peer| seen.insert(peer.clone()));
            class.sort_by(|a, b| {
                book.last_polled_millis
                    .get(a)
                    .copied()
                    .unwrap_or(0)
                    .cmp(&book.last_polled_millis.get(b).copied().unwrap_or(0))
                    .then_with(|| a.cmp(b))
            });
            for peer in class.iter().take(quota) {
                selected.push(peer.clone());
            }
        }
        for class in &classes {
            for peer in class {
                if selected.len() >= ANNOUNCEMENT_POLL_PEER_CAP {
                    break;
                }
                if !selected.contains(peer) {
                    selected.push(peer.clone());
                }
            }
        }
        let candidates: std::collections::HashSet<&String> = classes.iter().flatten().collect();
        book.last_polled_millis
            .retain(|peer, _| candidates.contains(peer));
        let selected = cap_announcement_poll_peers(selected);
        for peer in &selected {
            book.last_polled_millis.insert(peer.clone(), now);
        }
        selected
    });
    let Some(dht) = crate::rendezvous_app::dht_client(state) else {
        return;
    };
    let epoch = now / aether_messaging::RENDEZVOUS_EPOCH_MILLIS;
    // slice10: parallel per-peer lookups (current+previous
    // epoch joined per peer, peers concurrent): worst case
    // is one lookup timeout, not peers x epochs x timeout
    // sequential (16 x 2 x 5 s = 160 s before).
    let mut tasks = Vec::new();
    for peer_id in peers {
        let Some(fingerprint) = peer_fingerprint(state, &peer_id) else {
            continue;
        };
        let dht = dht.clone();
        tasks.push(tokio::spawn(async move {
            let lookup_epoch = |ep: u64| {
                let dht = dht.clone();
                let fingerprint = fingerprint.clone();
                async move {
                    let Ok(infohash) = aether_messaging::rendezvous_infohash(
                        &fingerprint,
                        ep,
                        aether_messaging::RendezvousPurpose::Presence,
                    ) else {
                        return (EpochObservation::Unknown, 0);
                    };
                    let lookup = dht
                        .lookup_peers(infohash, std::time::Duration::from_secs(5))
                        .await;
                    let observation = if !lookup.peers.is_empty() || !lookup.peers6.is_empty() {
                        EpochObservation::Seen
                    } else if lookup.completed {
                        EpochObservation::Empty
                    } else {
                        EpochObservation::Unknown
                    };
                    (observation, lookup.latest_issued_millis)
                }
            };
            let (current, previous) =
                tokio::join!(lookup_epoch(epoch), lookup_epoch(epoch.saturating_sub(1)));
            (peer_id, current.0, previous.0, current.1.max(previous.1))
        }));
    }
    let mut round: Vec<(String, EpochObservation, EpochObservation)> = Vec::new();
    let mut issued_updates: Vec<(String, u64)> = Vec::new();
    for lookup_task in tasks {
        if let Ok((peer_id, current, previous, issued)) = lookup_task.await {
            // Incomplete observations (any Unknown, no Seen)
            // are not fed as complete: the owner keeps its
            // reported state via the keep-alive feed.
            let complete = current == EpochObservation::Seen
                || previous == EpochObservation::Seen
                || (current == EpochObservation::Empty && previous == EpochObservation::Empty);
            if complete {
                if issued > 0 {
                    issued_updates.push((peer_id.clone(), issued));
                }
                round.push((peer_id, current, previous));
            }
        }
    }
    // slice1 (V7 P2): a flip to hidden mid-poll must not
    // repopulate freshness cleared on hide.
    if hidden_presence(state) {
        clear_announcement_presence();
        return;
    }
    // slice10: PresenceRefcount drives the badge per-owner
    // (epoch values refcounted + grace anti-flap); changed
    // owners are logged by id only, next label read repaints.
    let changed = announcement_book().lock().map_or_default(|mut book| {
        for (peer_id, issued) in issued_updates {
            book.issued.insert(peer_id, issued);
        }
        book.observe_round(&round, epoch, now)
    });
    for peer_id in changed {
        tracing::info!("announcement presence changed for {peer_id}");
        // Announcement-presence trigger: peer is publishing
        // (awake, on the DHT) but identity exchange may never
        // have completed; punch while both sides are active.
        // Eligibility + rate limits inside `schedule_punch`.
        if !state.session.has_session(&peer_id) {
            crate::warm_pool_app::schedule_punch(
                state,
                &peer_id,
                crate::warm_pool_app::PunchTrigger::Presence,
            );
        }
    }
}
// --- slice10: presence note / status text -------------------------------

/// slice10: custom-frame kind for the sealed presence note.
pub const PRESENCE_NOTE_KIND: &str = "presence_note";
/// slice10: longest note shared (chars); longer input is
/// truncated at a char boundary, never split mid-grapheme
/// cluster beyond char safety.
pub const PRESENCE_NOTE_MAX_CHARS: usize = 140;
/// slice10: a received note renders for at most this long.
pub const PRESENCE_NOTE_TTL_MILLIS: u64 = 24 * 60 * 60 * 1_000;
const APP_STATE_PRESENCE_NOTES: &str = "presence_notes_v1";
/// slice10 completion: last shared note hash + time,
/// persisted so the share/clear decision survives restart.
const APP_STATE_PRESENCE_NOTE_SHARE: &str = "presence_note_share_v1";

/// slice10 completion: persisted share state. Before this
/// the hash/time were process statics: after a restart the
/// app forgot it had ever shared, so turning share off /
/// going Hidden in the new process sent no clear frame
/// (peers kept the stale note until TTL), and the periodic
/// refresh clock restarted from zero.
#[derive(Clone, Copy, Debug, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct NoteShareState {
    /// Hash of the last effective note shared; `None` =
    /// nothing ever shared.
    last_hash: Option<u64>,
    /// When it was shared (unix millis).
    last_share_millis: u64,
}

/// slice10: sanitise a note for sharing/rendering: single
/// line, no control characters, length-capped.
#[must_use]
pub fn sanitise_presence_note(raw: &str) -> String {
    // R3 P1: strip bidi/format controls (U+202A-202E,
    // U+2066-2069, marks, BOM) so a note cannot spoof the
    // header label direction or impersonate UI text.
    let cleaned: String = raw
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{061c}'
                    | '\u{feff}'
            )
        })
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(PRESENCE_NOTE_MAX_CHARS).collect()
}

/// slice10: sealed presence-note frame payload.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PresenceNoteFrame {
    /// Sender peer id; must equal the envelope sender.
    pub peer_id: String,
    /// Note text (empty = cleared).
    pub note: String,
    /// Sender clock (unix millis).
    pub sent_millis: u64,
}

impl PresenceNoteFrame {
    /// Wrap as a ratchet custom frame (sealed by the session).
    ///
    /// # Errors
    /// On serialisation failure.
    pub fn to_custom_frame(&self) -> anyhow::Result<CustomFrame> {
        Ok(CustomFrame {
            kind: PRESENCE_NOTE_KIND.to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Parse a custom frame; `None` for other kinds/malformed.
    #[must_use]
    pub fn from_custom_frame(frame: &CustomFrame) -> Option<Self> {
        if frame.kind != PRESENCE_NOTE_KIND {
            return None;
        }
        let mut parsed: Self = serde_json::from_str(&frame.payload_json).ok()?;
        parsed.note = sanitise_presence_note(&parsed.note);
        Some(parsed)
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct StoredNote {
    note: String,
    received_millis: u64,
    sent_millis: u64,
}

fn load_notes(state: &AppState) -> HashMap<String, StoredNote> {
    state
        .store
        .get_app_state(APP_STATE_PRESENCE_NOTES)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// slice10: record a received note (eligible peers only,
/// monotonic sender clock, cleared notes remove the entry).
/// Returns the canonical peer id when the *rendered* note
/// changed (new text, or a clear that removed a held note)
/// and the change persisted — the caller patches that
/// peer's presence rows. A periodic re-share of the same
/// text only extends the TTL and returns `None`, so it
/// queues no UI work.
fn record_presence_note(state: &AppState, peer: &str, frame: &PresenceNoteFrame) -> Option<String> {
    if !peer_presence_eligible(state, peer) {
        return None;
    }
    let canonical = state.session.canonical_identity(peer);
    if frame.peer_id != peer && frame.peer_id != canonical {
        warn!("presence note from {peer} names {}; dropped", frame.peer_id);
        return None;
    }
    let mut notes = load_notes(state);
    if notes
        .get(&canonical)
        .is_some_and(|held| frame.sent_millis <= held.sent_millis)
    {
        return None;
    }
    let rendered_changed = notes
        .get(&canonical)
        .map_or(!frame.note.is_empty(), |held| held.note != frame.note);
    if frame.note.is_empty() {
        notes.remove(&canonical);
    } else {
        notes.insert(
            canonical.clone(),
            StoredNote {
                note: frame.note.clone(),
                received_millis: now_millis(),
                sent_millis: frame.sent_millis,
            },
        );
    }
    if let Err(e) = state.store.put_app_state(APP_STATE_PRESENCE_NOTES, &notes) {
        warn!("could not save presence notes: {e}");
        return None;
    }
    rendered_changed.then_some(canonical)
}

/// slice10: the note to render for a peer, privacy-gated:
/// `Hidden` shows nothing, `ContactsOnly` only eligible
/// contacts, Everyone anyone we hold a note from (notes only
/// ever arrive over a session, so in practice contacts).
/// Stale notes never render.
#[must_use]
pub fn presence_note_for(state: &AppState, peer_id: &str) -> Option<String> {
    let privacy = presence_privacy(state);
    if !privacy.may_see(peer_presence_eligible(state, peer_id)) {
        return None;
    }
    let canonical = state.session.canonical_identity(peer_id);
    let notes = load_notes(state);
    let stored = notes.get(&canonical).or_else(|| notes.get(peer_id))?;
    if now_millis().saturating_sub(stored.received_millis) > PRESENCE_NOTE_TTL_MILLIS {
        return None;
    }
    (!stored.note.is_empty()).then(|| stored.note.clone())
}

/// slice10: share our note with eligible peers when it
/// changed or the periodic refresh is due. Gated by the
/// note-share setting AND presence privacy (Hidden shares
/// nothing, including a cleared-note frame once so peers
/// drop the old text).
/// R3: pure recipient decision for the presence note.
/// The note text goes only to accepted contacts (never
/// pending/declined/blocked, whatever Everyone says — a
/// session existing is not consent to status text). A clear
/// frame (empty note) goes to accepted contacts even under
/// Hidden/share-off, exactly so stale text is dropped.
#[must_use]
pub const fn note_recipient_allowed(accepted: bool, _privacy: PresencePrivacy) -> bool {
    accepted
}

/// R3: pure share decision. Returns true when a frame
/// (note or clear) should go out now. A clear is sent once
/// on the transition to empty (Hidden/share-off/note
/// cleared) and never repeatedly; an empty note that was
/// never shared sends nothing.
#[must_use]
pub const fn note_share_due(
    previous_hash: Option<u64>,
    effective_hash: u64,
    effective_empty: bool,
    force: bool,
    periodic_due: bool,
) -> bool {
    match previous_hash {
        None => !effective_empty,
        Some(previous) => {
            previous != effective_hash
                || (force && !effective_empty)
                || (periodic_due && !effective_empty)
        }
    }
}

pub fn share_presence_note(state: &AppState, force: bool) {
    let (note, share) = state.extra_settings.lock().map_or_else(
        |_| (String::new(), false),
        |guard| {
            (
                sanitise_presence_note(&guard.presence_note),
                guard.presence_note_share,
            )
        },
    );
    let privacy = presence_privacy(state);
    let effective = if share && privacy != PresencePrivacy::Hidden {
        note
    } else {
        String::new()
    };
    let hash = {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        effective.hash(&mut hasher);
        hasher.finish()
    };
    let now = now_millis();
    // slice10 completion: share state is persisted, not a
    // process static (see NoteShareState).
    let share_state: NoteShareState = state
        .store
        .get_app_state(APP_STATE_PRESENCE_NOTE_SHARE)
        .ok()
        .flatten()
        .unwrap_or_default();
    let periodic_due = now.saturating_sub(share_state.last_share_millis) >= 15 * 60 * 1_000;
    if !note_share_due(
        share_state.last_hash,
        hash,
        effective.is_empty(),
        force,
        periodic_due,
    ) {
        return;
    }
    if let Err(e) = state.store.put_app_state(
        APP_STATE_PRESENCE_NOTE_SHARE,
        &NoteShareState {
            last_hash: Some(hash),
            last_share_millis: now,
        },
    ) {
        warn!("could not save presence note share state: {e}");
    }
    let frame = PresenceNoteFrame {
        peer_id: state.local_peer_id.clone(),
        note: effective,
        sent_millis: now,
    };
    let Ok(custom) = frame.to_custom_frame() else {
        return;
    };
    // Accepted contacts only (R3): store rows include
    // pending/declined strangers, and Everyone must not
    // widen status-text sharing to them.
    let mut peers: Vec<String> = state
        .store
        .list_contacts()
        .unwrap_or_default()
        .into_iter()
        .filter(|contact| !contact.blocked)
        .map(|contact| contact.peer_id.clone())
        .collect();
    if let Ok(book) = state.contact_book.lock() {
        for peer_id in book.accepted_peers() {
            if !peers.contains(&peer_id) {
                peers.push(peer_id);
            }
        }
    }
    for peer_id in peers {
        if !note_recipient_allowed(crate::peer_is_accepted_contact(state, &peer_id), privacy) {
            continue;
        }
        let conversation_id = state
            .contact_book
            .lock()
            .ok()
            .and_then(|book| book.get(&peer_id).map(|entry| entry.conversation_id))
            .unwrap_or_else(Uuid::now_v7);
        // slice1: fan-out capped per identity.
        for device in
            capped_device_fanout(crate::linked_devices_app::peer_device_ids(state, &peer_id))
        {
            send_custom_logged(state, &device, conversation_id, custom.clone(), false);
        }
    }
}

/// slice10: wire the presence-note Settings controls
/// (text field + share toggle, one callback).
pub fn wire_presence_note(app: &AppWindow, state: &Arc<AppState>) {
    let (note, share) = state.extra_settings.lock().map_or_else(
        |_| (String::new(), false),
        |guard| (guard.presence_note.clone(), guard.presence_note_share),
    );
    app.set_presence_note(SharedString::from(note));
    app.set_presence_note_share(share);
    let state_clone = state.clone();
    app.on_presence_note_changed(move |note, share| {
        let mut extra = state_clone
            .extra_settings
            .lock()
            .map_or_else(|_| crate::ExtraSettings::default(), |guard| guard.clone());
        extra.presence_note = sanitise_presence_note(note.as_str());
        extra.presence_note_share = share;
        if let Err(e) =
            crate::save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra)
        {
            warn!("could not save presence note settings: {e}");
            return;
        }
        if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
        share_presence_note(&state_clone, true);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_surface_crossed_alias_dedupe_and_settled_guard() {
        let entry = |peer: &str, state: ContactState, updated: u64| {
            aether_messaging::contact::ContactEntry {
                peer_id: peer.into(),
                state,
                request_id: Uuid::now_v7(),
                conversation_id: Uuid::now_v7(),
                display_name: None,
                greeting: None,
                updated_millis: updated,
                peer_request_id: None,
                peer_conversation_id: None,
                crossed_incoming: false,
            }
        };
        let canonical_of = |key: &str| match key {
            "dev-a" => "alice".to_string(),
            "dev-b" => "bob".to_string(),
            "dev-c" => "carol".to_string(),
            other => other.to_string(),
        };
        let snapshot = vec![
            // Crossed redeemed outgoing (canonical) surfaces.
            (
                "alice".into(),
                entry("alice", ContactState::PendingOutgoing, 30),
            ),
            // Alias incoming surfaces under canonical bob.
            (
                "dev-b".into(),
                entry("dev-b", ContactState::PendingIncoming, 10),
            ),
            // Settled canonical suppresses stale alias.
            ("carol".into(), entry("carol", ContactState::Declined, 20)),
            (
                "dev-c".into(),
                entry("dev-c", ContactState::PendingIncoming, 5),
            ),
            // Plain outgoing without redeem stays hidden.
            (
                "dave".into(),
                entry("dave", ContactState::PendingOutgoing, 1),
            ),
            // Duplicate alias incoming for bob dedupes.
            ("bob".into(), entry("bob", ContactState::PendingIncoming, 9)),
            // Crossed marker (no room redeem) surfaces too.
            ("erin".into(), {
                let mut crossed = entry("erin", ContactState::PendingOutgoing, 40);
                crossed.crossed_incoming = true;
                crossed
            }),
        ];
        let surfaces = pending_surface_entries(&snapshot, canonical_of, |key| key == "alice");
        let ids: Vec<&str> = surfaces.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(
            ids,
            ["bob", "alice", "erin"],
            "oldest first, deduped, settled hidden, crossed marker surfaces"
        );
        // Canonical incoming preferred over alias for bob.
        assert_eq!(surfaces[0].1.peer_id, "bob");
    }

    #[test]
    fn contact_frame_targets_only_session_holding_devices() {
        // slice2 sender: a sessionless device can never
        // decrypt the frame; queueing to it only burns the
        // bounded node queue and drops at encrypt time.
        let devices = vec!["phone".to_string(), "tablet".to_string()];
        assert_eq!(
            contact_frame_targets(devices.clone(), |device| device == "tablet"),
            vec!["tablet".to_string()]
        );
        assert_eq!(contact_frame_targets(devices, |_| false), [] as [String; 0]);
    }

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
    #[expect(clippy::too_many_lines)] // heal + persist proof in one fixture
    fn accept_resend_sessionless_heals_without_burning_send_rounds_and_persists() {
        // Sessionless due rounds must heal, not burn the
        // bounded send rounds; the schedule must survive a
        // restart (persisted, not in-memory only).
        let mut schedule: HashMap<String, AcceptResend> = HashMap::new();
        schedule.insert("bob".to_string(), AcceptResend::new(100_000));
        assert_eq!(schedule["bob"].rounds_left, 4);
        assert_eq!(schedule["bob"].next_millis, 115_000);
        assert_eq!(
            accept_resend_step(&mut schedule, "bob", 114_999, false, true),
            AcceptResendAction::Wait
        );
        // ANR slice D: heal intervals back off
        // 15 s → 30 s → 60 s instead of a flat 15 s.
        for (now, next) in [(115_000, 130_000), (130_000, 160_000), (160_000, 220_000)] {
            assert_eq!(
                accept_resend_step(&mut schedule, "bob", now, false, true),
                AcceptResendAction::HealSession,
                "sessionless due round heals the session"
            );
            assert_eq!(
                schedule["bob"].rounds_left, 4,
                "heal rounds must not burn send rounds"
            );
            assert_eq!(schedule["bob"].next_millis, next, "interval doubles");
            assert_eq!(
                accept_resend_step(&mut schedule, "bob", next - 1, false, true),
                AcceptResendAction::Wait,
                "not due before the backed-off instant"
            );
        }
        // Persist + reload (restart): rounds and due time intact.
        let dir = std::env::temp_dir().join(format!("aether-cp-accept-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let store =
            aether_store::Store::open(dir.join("aether.db"), zeroize::Zeroizing::new([7u8; 32]))
                .unwrap();
        save_accept_resend_schedule(&store, &schedule);
        let mut schedule = load_accept_resend_schedule(&store);
        assert_eq!(schedule["bob"].rounds_left, 4);
        assert_eq!(schedule["bob"].heal_rounds_left, 37);
        // Session lands. A failed attempt (neither queued
        // nor deposited) burns nothing: the step reports
        // Send and arms the next instant, budget intact.
        let mut now = schedule["bob"].next_millis;
        assert_eq!(
            accept_resend_step(&mut schedule, "bob", now, true, true),
            AcceptResendAction::Send
        );
        assert_eq!(
            schedule["bob"].rounds_left, 4,
            "unburned until queued-or-deposited success"
        );
        // Successful sends burn one round each; after the
        // 4 fast rounds the entry is NOT dropped while the
        // book says Accepted — it continues in slow mode.
        let mut sends = 0;
        now = schedule["bob"].next_millis;
        while schedule["bob"].rounds_left > 0 {
            assert_eq!(
                accept_resend_step(&mut schedule, "bob", now, true, true),
                AcceptResendAction::Send
            );
            assert!(accept_resend_burn_send_round(&mut schedule, "bob"));
            sends += 1;
            now = schedule["bob"].next_millis;
        }
        assert_eq!(sends, 4);
        assert!(
            schedule.contains_key("bob"),
            "no terminal drop while Accepted"
        );
        assert!(
            !accept_resend_burn_send_round(&mut schedule, "bob"),
            "burn saturates at zero (slow mode)"
        );
        // Slow mode still sends, backing off past the fast
        // cap toward the slow cap instead of giving up.
        let mut slow_sends = 0;
        while schedule["bob"].interval_millis <= ACCEPT_RESEND_MAX_INTERVAL_MILLIS {
            assert_eq!(
                accept_resend_step(&mut schedule, "bob", now, true, true),
                AcceptResendAction::Send
            );
            slow_sends += 1;
            assert!(slow_sends < 20, "interval must grow past the fast cap");
            now = schedule["bob"].next_millis;
        }
        assert!(schedule["bob"].interval_millis <= ACCEPT_RESEND_SLOW_INTERVAL_MILLIS);
        // The one terminal state: book leaves Accepted.
        assert_eq!(
            accept_resend_step(&mut schedule, "bob", now, true, false),
            AcceptResendAction::Drop
        );
        assert!(!schedule.contains_key("bob"));
        // Heal budget likewise never drops while Accepted:
        // 40 fast heals, then slow-cadence heals.
        schedule.insert("carol".to_string(), AcceptResend::new(0));
        let mut heals = 0;
        let mut now = 15_000;
        while schedule["carol"].heal_rounds_left > 0 {
            assert_eq!(
                accept_resend_step(&mut schedule, "carol", now, false, true),
                AcceptResendAction::HealSession
            );
            heals += 1;
            now = schedule["carol"].next_millis;
            assert!(schedule["carol"].interval_millis <= ACCEPT_RESEND_MAX_INTERVAL_MILLIS);
        }
        assert_eq!(heals, 40);
        assert!(
            schedule.contains_key("carol"),
            "heal exhaustion is slow mode, not drop"
        );
        assert_eq!(
            accept_resend_step(&mut schedule, "carol", now, false, true),
            AcceptResendAction::HealSession
        );
        now = schedule["carol"].next_millis;
        while schedule["carol"].interval_millis <= ACCEPT_RESEND_MAX_INTERVAL_MILLIS {
            assert_eq!(
                accept_resend_step(&mut schedule, "carol", now, false, true),
                AcceptResendAction::HealSession
            );
            now = schedule["carol"].next_millis;
        }
        assert!(schedule["carol"].interval_millis <= ACCEPT_RESEND_SLOW_INTERVAL_MILLIS);
        assert_eq!(
            accept_resend_step(&mut schedule, "carol", now, false, false),
            AcceptResendAction::Drop
        );
        assert!(!schedule.contains_key("carol"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resend_gate_backs_off_caps_and_resets_after_quiet() {
        // ANR slice D: first send immediate, then
        // 15 s → 30 s → 60 s cap; duplicates inside the
        // interval are refused; a long quiet period
        // restarts at the base interval.
        assert_eq!(backoff_interval_millis(15_000, 0, 60_000), 15_000);
        assert_eq!(backoff_interval_millis(15_000, 1, 60_000), 30_000);
        assert_eq!(backoff_interval_millis(15_000, 2, 60_000), 60_000);
        assert_eq!(backoff_interval_millis(15_000, 30, 60_000), 60_000);
        let mut gate = ResendGate::default();
        assert!(gate.allow(100_000, 15_000, 60_000, 600_000));
        assert!(!gate.allow(100_001, 15_000, 60_000, 600_000));
        assert!(!gate.allow(114_999, 15_000, 60_000, 600_000));
        assert!(gate.allow(115_000, 15_000, 60_000, 600_000));
        assert!(!gate.allow(144_999, 15_000, 60_000, 600_000));
        assert!(gate.allow(145_000, 15_000, 60_000, 600_000));
        // Capped: next is +60 s, not +120 s.
        assert!(!gate.allow(204_999, 15_000, 60_000, 600_000));
        assert!(gate.allow(205_000, 15_000, 60_000, 600_000));
        assert_eq!(gate.next_millis, 265_000);
        // Quiet for the reset window: immediate again and
        // the following interval is the base, not the cap.
        assert!(gate.allow(805_000, 15_000, 60_000, 600_000));
        assert_eq!(gate.next_millis, 820_000);
        // The duplicate-frame gate shares the cadence and
        // keeps keys independent.
        assert!(duplicate_frame_gate("accept|gate-test-peer", 1_000_000));
        assert!(!duplicate_frame_gate("accept|gate-test-peer", 1_001_000));
        assert!(duplicate_frame_gate("renotify|gate-test-peer", 1_001_000));
    }

    #[test]
    fn notify_owed_bypass_taken_once_and_stale_ack_ignored() {
        let mut owed = NotifyOwed::default();
        let first = owed.claim("peer");
        owed.settle("peer", first, false);
        assert!(owed.owed.contains("peer"));
        assert!(owed.owed.remove("peer"));
        assert!(!owed.owed.remove("peer"));
        let stale = owed.claim("peer");
        let latest = owed.claim("peer");
        owed.settle("peer", stale, false);
        assert!(!owed.owed.contains("peer"));
        owed.settle("peer", latest, false);
        assert!(owed.owed.contains("peer"));
        let retry = owed.claim("peer");
        assert!(!owed.owed.contains("peer"));
        owed.settle("peer", retry, true);
        assert!(!owed.owed.contains("peer"));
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
    fn announcement_freshness_anti_flap_both_empty() {
        // slice10: current/previous epoch freshness, one
        // both-empty round keeps presence, two drop it,
        // incomplete rounds say nothing.
        use EpochObservation::{Empty, Seen, Unknown};
        let mut freshness = AnnouncementFreshness::default();
        assert!(freshness.observe(Seen, Empty, 1_000));
        assert!(freshness.fresh);
        assert_eq!(freshness.current_epoch_seen_millis, 1_000);
        assert!(!freshness.observe(Empty, Seen, 2_000));
        assert_eq!(freshness.previous_epoch_seen_millis, 2_000);
        assert!(!freshness.observe(Unknown, Empty, 3_000));
        assert_eq!(freshness.consecutive_misses, 0);
        assert!(!freshness.observe(Empty, Empty, 4_000));
        assert!(freshness.fresh);
        assert_eq!(freshness.consecutive_misses, 1);
        assert!(freshness.observe(Empty, Empty, 5_000));
        assert!(!freshness.fresh);
        assert!(freshness.observe(Seen, Seen, 6_000));
        assert_eq!(freshness.consecutive_misses, 0);
    }

    #[test]
    fn announcement_cadence_comes_from_value_policy() {
        // slice10/QE4: no hardcoded 90 s; cadence is the
        // RendezvousAnnounce listen-emulation policy.
        let policy = aether_p2p::DhtValueClass::RendezvousAnnounce.policy();
        assert_eq!(
            announcement_poll_interval_millis(true),
            policy.poll_foreground_millis
        );
        assert_eq!(
            announcement_poll_interval_millis(false),
            policy.poll_background_millis
        );
        assert_eq!(announcement_grace_millis(), policy.poll_background_millis);
    }

    #[test]
    fn announcement_refcount_drives_badge_anti_flap_per_owner() {
        // slice10/QE4: PresenceRefcount per-owner verdict;
        // demand-subset rounds never expire unobserved
        // owners; one both-empty round holds (grace), expiry
        // lands only after the grace window.
        use EpochObservation::{Empty, Seen};
        let mut book = AnnouncementBook::default();
        let epoch = 100;
        let changed = book.observe_round(
            &[("bob".into(), Seen, Empty), ("carol".into(), Empty, Seen)],
            epoch,
            1_000,
        );
        assert_eq!(changed.len(), 2);
        assert!(book.is_fresh("bob") && book.is_fresh("carol"));
        // Demand-subset round observing only bob (both
        // empty): carol unobserved -> keep-alive, stays
        // fresh; bob inside grace -> still fresh.
        let changed = book.observe_round(&[("bob".into(), Empty, Empty)], epoch, 2_000);
        assert_eq!(changed, [] as [String; 0]);
        assert!(book.is_fresh("bob"), "grace holds one empty round");
        assert!(book.is_fresh("carol"), "unobserved owner never expires");
        // Bob still empty past grace: expires. Carol still
        // unobserved: still fresh (subset rounds are not
        // complete rounds for her).
        let after_grace = 2_000 + announcement_grace_millis() + 1;
        let changed = book.observe_round(&[("bob".into(), Empty, Empty)], epoch, after_grace);
        assert_eq!(changed, ["bob"]);
        assert!(!book.is_fresh("bob"));
        assert!(book.is_fresh("carol"));
        assert!(!book.freshness["bob"].fresh);
        assert!(book.freshness["carol"].fresh);
        // Reappearing restores bob at once.
        let changed =
            book.observe_round(&[("bob".into(), Seen, Empty)], epoch, after_grace + 1_000);
        assert_eq!(changed, ["bob"]);
        assert!(book.is_fresh("bob"));
    }

    #[test]
    fn presence_note_privacy_matrix_and_clear_transition() {
        // R3: note only to accepted, every privacy mode;
        // clear sent once on transition, never repeated,
        // never when nothing was shared.
        for privacy in [
            PresencePrivacy::Everyone,
            PresencePrivacy::ContactsOnly,
            PresencePrivacy::Hidden,
        ] {
            assert!(note_recipient_allowed(true, privacy));
            assert!(!note_recipient_allowed(false, privacy));
        }
        // Nothing shared yet + empty: no clear spam.
        assert!(!note_share_due(None, 7, true, true, true));
        // First non-empty share goes out.
        assert!(note_share_due(None, 7, false, false, false));
        // Transition to empty (Hidden/share-off): one clear.
        assert!(note_share_due(Some(7), 9, true, false, false));
        // Same empty hash again: no repeat clear, even forced.
        assert!(!note_share_due(Some(9), 9, true, true, true));
        // Unchanged non-empty: only force/periodic refresh.
        assert!(!note_share_due(Some(7), 7, false, false, false));
        assert!(note_share_due(Some(7), 7, false, true, false));
    }

    #[test]
    fn presence_note_share_state_survives_restart() {
        // slice10 completion: shared in one process, share
        // turned off after restart -> the persisted hash
        // makes the clear frame due exactly once.
        let dir = std::env::temp_dir().join(format!("aether-cp-note-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let store =
            aether_store::Store::open(dir.join("aether.db"), zeroize::Zeroizing::new([7u8; 32]))
                .unwrap();
        let shared = NoteShareState {
            last_hash: Some(7),
            last_share_millis: 1_000,
        };
        store
            .put_app_state(APP_STATE_PRESENCE_NOTE_SHARE, &shared)
            .unwrap();
        // "Restart": reload from the store only.
        let loaded: NoteShareState = store
            .get_app_state(APP_STATE_PRESENCE_NOTE_SHARE)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, shared);
        // Effective note now empty (share off / Hidden):
        // clear is due; after recording it, not due again.
        assert!(note_share_due(loaded.last_hash, 9, true, false, false));
        assert!(!note_share_due(Some(9), 9, true, true, true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn announcement_age_out_when_poller_stops() {
        use EpochObservation::{Empty, Seen};

        // R3: badge cannot stay fresh forever on keep-alive.
        let max_age = announcement_max_age_millis();
        assert!(!announcement_age_out(1_000, 1_000 + max_age));
        assert!(announcement_age_out(1_000, 1_000 + max_age + 1));
        assert!(announcement_age_out(0, 1_000));
        // Book level: unobserved owner expires past age-out
        // instead of living on the sentinel.
        let mut book = AnnouncementBook::default();
        book.observe_round(&[("bob".into(), Seen, Empty)], 100, 1_000);
        assert!(book.is_fresh("bob"));
        let later = 1_000 + max_age + announcement_grace_millis() + 1;
        book.observe_round(&[("carol".into(), Seen, Empty)], 100, later);
        assert!(!book.is_fresh("bob"), "stale owner aged out");
        assert!(book.is_fresh("carol"));
    }

    #[test]
    fn presence_demand_lease_expires() {
        // slice1: only demanded peers poll; render-touch
        // leases expire on their own (no acquire/release).
        let mut demand = PresenceDemand::default();
        demand.touch_visible("bob", 1_000);
        demand.touch_visible("carol", 2_000);
        let mut demanded = demand.demanded(3_000);
        demanded.sort();
        assert_eq!(demanded, ["bob", "carol"]);
        assert_eq!(
            demand.demanded(1_000 + PRESENCE_DEMAND_LEASE_MILLIS + 1),
            ["carol"]
        );
        assert_eq!(
            demand.demanded(2_000 + PRESENCE_DEMAND_LEASE_MILLIS + 1),
            [] as [String; 0]
        );
    }

    #[test]
    fn slice1_device_fanout_and_poll_caps_bound_rounds() {
        // slice1: a signed-but-hostile device list (no fixed
        // device limit) must not turn one heartbeat/contact/
        // note frame into an unbounded fan-out that floods
        // the 64-deep node queue; primary (first) survives.
        let devices: Vec<String> = (0..64).map(|i| format!("dev{i}")).collect();
        let capped = capped_device_fanout(devices);
        assert_eq!(capped.len(), MAX_PRESENCE_FANOUT_DEVICES);
        assert_eq!(capped[0], "dev0");
        assert_eq!(capped_device_fanout(vec!["a".into()]), ["a"]);
        // Poll round cap: demanded peers first, hard bound.
        let peers: Vec<String> = (0..64).map(|i| format!("peer{i}")).collect();
        let capped = cap_announcement_poll_peers(peers);
        assert_eq!(capped.len(), ANNOUNCEMENT_POLL_PEER_CAP);
        assert_eq!(capped[0], "peer0");
        // Demand book itself is bounded: rendering badges for
        // thousands of peers cannot grow it without limit.
        let mut demand = PresenceDemand::default();
        for i in 0..1_000 {
            demand.touch_visible(&format!("peer{i}"), 1_000 + i);
        }
        assert!(demand.demanded(2_000).len() <= MAX_PRESENCE_DEMAND_PEERS);
    }

    #[test]
    fn presence_note_sanitise_and_frame_round_trip() {
        // slice10: single line, capped, sealed-frame codec.
        assert_eq!(sanitise_presence_note("  busy\n\ttoday  "), "busy today");
        // R3 P1: bidi overrides stripped.
        assert_eq!(
            sanitise_presence_note("hi\u{202e}evil\u{2066}x\u{feff}"),
            "hievilx"
        );
        assert_eq!(
            sanitise_presence_note(&"x".repeat(300)).chars().count(),
            PRESENCE_NOTE_MAX_CHARS
        );
        let frame = PresenceNoteFrame {
            peer_id: "bob".into(),
            note: "in a meeting".into(),
            sent_millis: 42,
        };
        let custom = frame.to_custom_frame().unwrap();
        assert_eq!(PresenceNoteFrame::from_custom_frame(&custom), Some(frame));
        let other = CustomFrame {
            kind: "typing".into(),
            payload_json: "{}".into(),
        };
        assert_eq!(PresenceNoteFrame::from_custom_frame(&other), None);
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

    #[test]
    fn presence_repaint_gates_repeat_beats_only() {
        // Repeat online/away beats render identically: no
        // UI-thread patch is queued for them.
        assert!(!presence_repaint_due(
            PresenceStatus::Online,
            PresenceStatus::Online
        ));
        assert!(!presence_repaint_due(
            PresenceStatus::Away,
            PresenceStatus::Away
        ));
        assert!(!presence_repaint_due(
            PresenceStatus::Unknown,
            PresenceStatus::Unknown
        ));
        // Every visible transition repaints at once.
        assert!(presence_repaint_due(
            PresenceStatus::Unknown,
            PresenceStatus::Online
        ));
        assert!(presence_repaint_due(
            PresenceStatus::Online,
            PresenceStatus::Away
        ));
        assert!(presence_repaint_due(
            PresenceStatus::Online,
            PresenceStatus::LastSeen(115_000)
        ));
        assert!(presence_repaint_due(
            PresenceStatus::LastSeen(115_000),
            PresenceStatus::Online
        ));
        // Repeat offline frames inside one minute render
        // the same last-seen label; crossing a minute does
        // not.
        assert!(!presence_repaint_due(
            PresenceStatus::LastSeen(115_000),
            PresenceStatus::LastSeen(119_000)
        ));
        assert!(presence_repaint_due(
            PresenceStatus::LastSeen(115_000),
            PresenceStatus::LastSeen(180_000)
        ));
    }

    #[test]
    fn badge_is_tri_state_with_a11y_label() {
        // slice1: away is its own state (not offline-grey),
        // offline carries last-seen, unknown shows nothing.
        let online = badge_for_status(PresenceStatus::Online, "online", "away", "").unwrap();
        assert_eq!(online.state, "online");
        assert_eq!(online.a11y_label, "online");
        let away = badge_for_status(PresenceStatus::Away, "online", "away", "").unwrap();
        assert_eq!(away.state, "away");
        assert_eq!(away.a11y_label, "away");
        let offline = badge_for_status(
            PresenceStatus::LastSeen(42),
            "online",
            "away",
            "last seen 01:30",
        )
        .unwrap();
        assert_eq!(offline.state, "offline");
        assert_eq!(offline.a11y_label, "last seen 01:30");
        assert_eq!(
            badge_for_status(PresenceStatus::Unknown, "online", "away", ""),
            None
        );
    }

    #[tokio::test]
    async fn flip_to_hidden_before_first_tick_publishes_nothing() {
        // slice1 V7 P0: discovery registered at startup
        // (born visible), settings flip before any
        // rendezvous tick syncs listen-only at once and
        // wakes/parks the publish task: zero attempts.
        // Unhide wakes an immediate republish attempt.
        // All-invalid bootstrap = no relays. Empty is
        // NOT no-relays: sanitize_relays maps empty to
        // the 8 default public relays, so the unhide
        // half of this test used to publish to the real
        // relays and only count the attempt after the
        // round-trip (up to the 10s publish deadline) —
        // past this test's 300ms wait on CI. With no
        // relays the attempt is network-free.
        let discovery = aether_p2p::DhtDiscovery::with_secret_and_bootstrap(
            iroh::SecretKey::generate(),
            &["not-a-relay".to_string()],
            false,
        )
        .expect("no-relay discovery builds");
        assert_eq!(discovery.bootstrap_nodes(), [] as [String; 0]);
        register_shared_discovery(discovery.clone());
        assert!(sync_shared_publish_gate(true));
        assert!(discovery.listen_only());
        let data = iroh::address_lookup::EndpointData::from_iter([iroh::TransportAddr::Ip(
            "103.234.202.15:42420".parse().unwrap(),
        )]);
        discovery.publish(&data);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(discovery.diagnostics().publishes_attempted, 0);
        assert!(sync_shared_publish_gate(false));
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            discovery.diagnostics().publishes_attempted >= 1,
            "unhide must wake immediate republish"
        );
        // Do not leak this test's handle/task into the
        // process-global registry for parallel tests.
        discovery.shutdown();
        if let Ok(mut slot) = shared_discovery().lock() {
            *slot = None;
        }
    }

    #[test]
    fn gate_initial_hidden_from_persisted_settings() {
        // slice1 V4 P0-3: only the exact persisted
        // "hidden" births the gate hidden.
        assert!(hidden_presence_from_stored("hidden"));
        assert!(!hidden_presence_from_stored("everyone"));
        assert!(!hidden_presence_from_stored("contacts_only"));
        assert!(!hidden_presence_from_stored(""));
    }

    #[test]
    fn device_refcount_one_offline_device_does_not_flap_identity() {
        // slice1: phone online + tablet away; tablet offline
        // keeps identity online; phone away then wins over
        // nothing; last device offline is offline.
        let mut table = DevicePresence::default();
        let agg = |table: &mut DevicePresence, device: &str, state: PresenceState, now: u64| {
            aggregate_device_presence(table, "peer", device, state, 180_000, now)
        };
        assert_eq!(
            agg(&mut table, "phone", PresenceState::Online, 1_000),
            PresenceState::Online
        );
        assert_eq!(
            agg(&mut table, "tablet", PresenceState::Away, 2_000),
            PresenceState::Online,
            "away tablet must not mask online phone"
        );
        assert_eq!(
            agg(&mut table, "tablet", PresenceState::Offline, 3_000),
            PresenceState::Online,
            "one device offline, identity still present (refcount)"
        );
        assert_eq!(
            agg(&mut table, "phone", PresenceState::Away, 4_000),
            PresenceState::Away
        );
        assert_eq!(
            agg(&mut table, "phone", PresenceState::Offline, 5_000),
            PresenceState::Offline
        );
        // Expiry anti-flap (R1 P1-7): phone entry just
        // expired, policy grace holds it; after grace it is
        // pruned and only the tablet counts.
        assert_eq!(
            agg(&mut table, "phone", PresenceState::Online, 10_000),
            PresenceState::Online
        );
        assert_eq!(
            agg(&mut table, "tablet", PresenceState::Away, 10_000 + 180_001),
            PresenceState::Online,
            "phone expired 1ms ago; grace holds identity online"
        );
        assert_eq!(
            agg(
                &mut table,
                "tablet",
                PresenceState::Away,
                10_000 + 180_001 + device_presence_grace_millis() + 1
            ),
            PresenceState::Away,
            "grace passed; expired phone pruned, only tablet"
        );
    }

    #[test]
    fn identity_restart_reestablishes_even_with_a_session_installed() {
        // Zombie-session wedge: both Accepted, peer
        // restarted (identity re-sent), we still hold the
        // old ratchet. `has_session` must not gate the
        // re-establish, whichever side is the designated
        // initiator.
        assert_eq!(
            identity_restart_action(Some(ContactState::Accepted), true, true),
            ZombieSessionAction::Reestablish
        );
        // Legacy accepted row with no book entry: same.
        assert_eq!(
            identity_restart_action(None, true, true),
            ZombieSessionAction::Reestablish
        );
        // Pending-outgoing under a zombie session: the
        // accept would seal under a ratchet the peer lost.
        assert_eq!(
            identity_restart_action(Some(ContactState::PendingOutgoing), false, true),
            ZombieSessionAction::Reestablish
        );
        // No session: plain initiate, never forced past a
        // first-contact deposit owning the handshake.
        assert_eq!(
            identity_restart_action(Some(ContactState::Accepted), true, false),
            ZombieSessionAction::InitiateHandshake
        );
        assert_eq!(
            identity_restart_action(Some(ContactState::PendingOutgoing), false, false),
            ZombieSessionAction::InitiateHandshake
        );
        // No session is initiated before accept, and a
        // declined/blocked/unknown peer cannot make us dial
        // by re-sending identity.
        for book_state in [
            Some(ContactState::PendingIncoming),
            Some(ContactState::Declined),
            Some(ContactState::Blocked),
            None,
        ] {
            assert_eq!(
                identity_restart_action(book_state, false, true),
                ZombieSessionAction::None
            );
            assert_eq!(
                identity_restart_action(book_state, false, false),
                ZombieSessionAction::None
            );
        }
    }

    #[test]
    fn parked_frame_side_initiates_the_handshake() {
        // The side holding the parked frame (restarted, no
        // session) initiates itself instead of waiting for
        // the deterministic initiator.
        for book_state in [
            Some(ContactState::Accepted),
            Some(ContactState::PendingOutgoing),
            Some(ContactState::PendingIncoming),
        ] {
            assert_eq!(
                parked_frame_action(book_state, false),
                ZombieSessionAction::InitiateHandshake
            );
        }
        assert_eq!(
            parked_frame_action(None, true),
            ZombieSessionAction::InitiateHandshake,
            "legacy accepted row"
        );
        for book_state in [
            Some(ContactState::Declined),
            Some(ContactState::Blocked),
            None,
        ] {
            assert_eq!(
                parked_frame_action(book_state, false),
                ZombieSessionAction::None,
                "a stranger's parked frame must not make us dial"
            );
        }
    }

    #[test]
    fn heal_book_state_canonical_first_refused_either_key() {
        use ContactState::*;
        // Equal timestamps: canonical first, refused wins.
        assert_eq!(
            heal_book_state(Some((PendingOutgoing, 1)), Some((PendingIncoming, 1))),
            Some(PendingOutgoing)
        );
        assert_eq!(
            heal_book_state(Some((PendingIncoming, 1)), Some((PendingOutgoing, 1))),
            Some(PendingIncoming)
        );
        assert_eq!(
            heal_book_state(Some((Blocked, 1)), Some((PendingOutgoing, 1))),
            Some(Blocked)
        );
        assert_eq!(
            heal_book_state(Some((Accepted, 1)), Some((Blocked, 1))),
            Some(Blocked)
        );
        assert_eq!(
            heal_book_state(Some((PendingOutgoing, 1)), Some((Declined, 1))),
            Some(Declined)
        );
        assert_eq!(
            heal_book_state(None, Some((PendingOutgoing, 1))),
            Some(PendingOutgoing)
        );
        assert_eq!(heal_book_state(None, None), None);
        // Timestamp-aware: a stale split-key Declined must
        // not suppress a later Accepted / PendingOutgoing
        // under the other key (accept-resend/watcher heal).
        assert_eq!(
            heal_book_state(Some((Declined, 1)), Some((Accepted, 2))),
            Some(Accepted)
        );
        assert_eq!(
            heal_book_state(Some((Accepted, 2)), Some((Declined, 1))),
            Some(Accepted)
        );
        assert_eq!(
            heal_book_state(Some((Declined, 1)), Some((PendingOutgoing, 2))),
            Some(PendingOutgoing)
        );
        // A newer Declined still suppresses an older accept.
        assert_eq!(
            heal_book_state(Some((Accepted, 1)), Some((Declined, 2))),
            Some(Declined)
        );
        assert_eq!(
            heal_book_state(Some((Declined, 2)), Some((Accepted, 1))),
            Some(Declined)
        );
        // Blocked wins regardless of timestamp (safety).
        assert_eq!(
            heal_book_state(Some((Accepted, 9)), Some((Blocked, 1))),
            Some(Blocked)
        );
        assert_eq!(
            heal_book_state(Some((Blocked, 1)), Some((Accepted, 9))),
            Some(Blocked)
        );
        // Newer alias Accepted beats older canonical pending.
        assert_eq!(
            heal_book_state(Some((PendingOutgoing, 1)), Some((Accepted, 2))),
            Some(Accepted)
        );
        let refused = heal_book_state(Some((Blocked, 1)), Some((PendingOutgoing, 1)));
        assert_eq!(
            identity_restart_action(refused, false, true),
            ZombieSessionAction::None
        );
        assert_eq!(
            parked_frame_action(refused, false),
            ZombieSessionAction::None
        );
    }

    #[test]
    fn heal_book_entries_sibling_blocked_vetoes_and_timestamps_decide() {
        use ContactState::*;
        // A Blocked under a sibling-device alias key vetoes
        // a newer canonical accept (safety).
        assert_eq!(
            heal_book_entries(&[(true, Accepted, 9), (false, Blocked, 1)]),
            Some(Blocked)
        );
        assert_eq!(
            heal_book_entries(&[(false, Blocked, 1), (true, Accepted, 9)]),
            Some(Blocked)
        );
        // A stale sibling Declined does not suppress a
        // newer canonical accept; a newer sibling Declined
        // still suppresses an older accept.
        assert_eq!(
            heal_book_entries(&[(true, Accepted, 2), (false, Declined, 1)]),
            Some(Accepted)
        );
        assert_eq!(
            heal_book_entries(&[(true, Accepted, 1), (false, Declined, 2)]),
            Some(Declined)
        );
        // No canonical row: newest alias transition wins,
        // equal stamps keep the first alias, refused wins
        // an equal-stamp tie.
        assert_eq!(
            heal_book_entries(&[(false, PendingOutgoing, 1), (false, Accepted, 2)]),
            Some(Accepted)
        );
        assert_eq!(
            heal_book_entries(&[(false, PendingIncoming, 1), (false, PendingOutgoing, 1)]),
            Some(PendingIncoming)
        );
        assert_eq!(
            heal_book_entries(&[(false, Accepted, 1), (false, Declined, 1)]),
            Some(Declined)
        );
        assert_eq!(heal_book_entries(&[]), None);
    }

    #[test]
    fn accept_resend_expedite_restores_fast_budget_due_now() {
        // Exhausted slow-mode entry: a restart signal must
        // not leave the accept abandoned for up to an hour.
        let mut entry = AcceptResend {
            rounds_left: 0,
            heal_rounds_left: 0,
            next_millis: 10_000_000,
            interval_millis: ACCEPT_RESEND_SLOW_INTERVAL_MILLIS,
        };
        accept_resend_expedite(&mut entry, 5_000_000);
        assert_eq!(entry.rounds_left, ACCEPT_RESEND_SEND_ROUNDS);
        assert_eq!(entry.heal_rounds_left, ACCEPT_RESEND_HEAL_ROUNDS);
        assert_eq!(entry.interval_millis, ACCEPT_RESEND_INTERVAL_MILLIS);
        assert_eq!(entry.next_millis, 5_000_000, "due on the next tick");
        // A partially-spent entry keeps the larger budget,
        // never shrinks.
        entry.rounds_left = ACCEPT_RESEND_SEND_ROUNDS + 2;
        accept_resend_expedite(&mut entry, 6_000_000);
        assert_eq!(entry.rounds_left, ACCEPT_RESEND_SEND_ROUNDS + 2);
    }

    #[test]
    fn redeem_peer_accept_binds_to_real_request_pair() {
        use aether_messaging::contact::ContactAction;
        let (real_request, real_conversation) = (Uuid::now_v7(), Uuid::now_v7());
        let frame = |action: ContactAction| ContactFrame {
            action,
            // Synthesised redeem ids, as surface creates.
            request_id: Uuid::now_v7(),
            peer_id: "issuer".to_string(),
            conversation_id: Uuid::now_v7(),
            display_name: None,
            greeting: None,
            created_millis: now_millis(),
            crossed_request_id: None,
            crossed_conversation_id: None,
        };
        // Accept: crossed-binds to our real pair, keeps the
        // issuer pair as the agreed conversation.
        let mut accept = frame(ContactAction::Accept);
        let issuer_pair = (accept.request_id, accept.conversation_id);
        assert!(bind_redeem_reply_frame(
            &mut accept,
            real_request,
            real_conversation,
            true,
        ));
        assert_eq!(accept.crossed_request_id, Some(real_request));
        assert_eq!(accept.crossed_conversation_id, Some(real_conversation));
        assert_eq!(
            (accept.request_id, accept.conversation_id),
            issuer_pair,
            "agreed pair stays the issuer's, both sides converge"
        );
        // The bound accept lands in the core book instead of
        // stale-ignoring: PendingOutgoing -> Accepted.
        let mut book = ContactBook::new();
        let ours = book.request("me", "issuer", Some("Me"), None).unwrap();
        let mut accept = frame(ContactAction::Accept);
        assert!(bind_redeem_reply_frame(
            &mut accept,
            ours.request_id,
            ours.conversation_id,
            true,
        ));
        assert!(matches!(
            book.apply_remote_frame("issuer", &accept),
            ContactOutcome::Accepted { .. }
        ));
        // Decline: echoes our real pair directly.
        let mut decline = frame(ContactAction::Decline);
        assert!(bind_redeem_reply_frame(
            &mut decline,
            real_request,
            real_conversation,
            true,
        ));
        assert_eq!(decline.request_id, real_request);
        assert_eq!(decline.conversation_id, real_conversation);
        // Non-redeem peer: stale protection untouched.
        let mut accept = frame(ContactAction::Accept);
        assert!(!bind_redeem_reply_frame(
            &mut accept,
            real_request,
            real_conversation,
            false,
        ));
        assert_eq!(accept.crossed_request_id, None);
        // Already real-bound accept: no rewrite.
        let mut accept = frame(ContactAction::Accept);
        accept.request_id = real_request;
        accept.conversation_id = real_conversation;
        assert!(!bind_redeem_reply_frame(
            &mut accept,
            real_request,
            real_conversation,
            true,
        ));
        // Requests/blocks never bind.
        for action in [ContactAction::Request, ContactAction::Block] {
            let mut other = frame(action);
            assert!(!bind_redeem_reply_frame(
                &mut other,
                real_request,
                real_conversation,
                true,
            ));
        }
    }

    #[test]
    fn foreground_return_is_an_edge_not_a_level() {
        assert!(foreground_returned(false, true));
        assert!(!foreground_returned(true, true));
        assert!(!foreground_returned(true, false));
        assert!(!foreground_returned(false, false));
    }

    /// Crossed dual-key fixture: our outgoing request sits
    /// under device key `D`, the alias `D -> C` is learned,
    /// and (optionally) `D` redeemed our room. The UI passes
    /// canonical `C`, which has no book entry at all.
    /// Unique endpoint ids per fixture: the room book is a
    /// process-global shared across parallel tests.
    type CrossedAliasFixture = (
        tempfile::TempDir,
        Arc<AppState>,
        tokio::sync::mpsc::Receiver<NodeRequest>,
        String,
        String,
    );

    fn crossed_alias_fixture(redeemed: bool) -> CrossedAliasFixture {
        let dir = crate::tests::temp_dir();
        let endpoint = || iroh::SecretKey::generate().public().to_string();
        let (state, rx) = crate::tests::test_state_with_id_and_node_rx(dir.path(), &endpoint());
        let canonical = endpoint();
        let device = endpoint();
        state
            .session
            .set_device_identity_aliases([(device.clone(), canonical.clone())]);
        state
            .contact_book
            .lock()
            .expect("contact book")
            .request(&state.local_peer_id, &device, None, None)
            .expect("outgoing request under device key");
        if redeemed {
            crate::ephemeral_room_app::seed_redeemed_room_for_test(&state, &device);
        }
        (dir, state, rx, canonical, device)
    }

    fn book_state(state: &AppState, key: &str) -> Option<ContactState> {
        state
            .contact_book
            .lock()
            .ok()
            .and_then(|book| book.state(key))
    }

    #[test]
    fn fresh_room_after_decline_surfaces_pre_decline_room_does_not() {
        // Room issued after the decline stamp: issuer's
        // fresh consent, surface. At/before: replay of the
        // declined invite, decline stands.
        assert!(room_issued_after_decline(501, 500));
        assert!(!room_issued_after_decline(500, 500));
        assert!(!room_issued_after_decline(499, 500));
    }

    #[test]
    fn room_redeem_effective_entry_honours_alias_decline_and_block() {
        let conv = Uuid::new_v4();
        let entry = |canonical: bool, state: ContactState, updated_millis: u64| {
            (canonical, state, updated_millis, conv)
        };
        // Decline under a sibling-device alias key, room
        // issued before it: replay, decline stands even
        // beside a stale canonical outgoing entry or no
        // canonical entry at all.
        for entries in [
            vec![entry(false, ContactState::Declined, 500)],
            vec![
                entry(true, ContactState::PendingOutgoing, 400),
                entry(false, ContactState::Declined, 500),
            ],
        ] {
            assert_eq!(
                room_redeem_effective_entry(&entries, 499).map(|e| e.0),
                Some(ContactState::Declined)
            );
            // Same millisecond cannot prove fresh consent.
            assert_eq!(
                room_redeem_effective_entry(&entries, 500).map(|e| e.0),
                Some(ContactState::Declined)
            );
        }
        // Fresh room issued after the alias decline: the
        // Declined entry is what surfaces (fresh consent),
        // unless a pending entry already carries Accept.
        let declined = [entry(false, ContactState::Declined, 500)];
        assert_eq!(
            room_redeem_effective_entry(&declined, 501),
            Some((ContactState::Declined, 500, conv))
        );
        let pending_alias = [
            entry(false, ContactState::Declined, 500),
            entry(false, ContactState::PendingIncoming, 600),
        ];
        assert_eq!(
            room_redeem_effective_entry(&pending_alias, 501).map(|e| e.0),
            Some(ContactState::PendingIncoming)
        );
        // Alias block beats any pending entry; a fresh
        // room never resurrects a blocked identity.
        let blocked = [
            entry(true, ContactState::PendingIncoming, 600),
            entry(false, ContactState::Blocked, 500),
        ];
        assert_eq!(
            room_redeem_effective_entry(&blocked, 501).map(|e| e.0),
            Some(ContactState::Blocked)
        );
        // Canonical accepted settles it; no entries, none.
        let accepted = [
            entry(true, ContactState::Accepted, 600),
            entry(false, ContactState::Declined, 500),
        ];
        assert_eq!(
            room_redeem_effective_entry(&accepted, 501).map(|e| e.0),
            Some(ContactState::Accepted)
        );
        assert_eq!(room_redeem_effective_entry(&[], 501), None);
    }

    #[test]
    fn crossed_alias_redeemed_room_accept_via_canonical_succeeds() {
        let (_dir, state, _rx, canonical, device) = crossed_alias_fixture(true);
        assert_eq!(
            book_state(&state, &device),
            Some(ContactState::PendingOutgoing)
        );
        assert_eq!(book_state(&state, &canonical), None);
        accept_contact(&state, &canonical).expect("crossed alias accept must not be dead");
        assert_eq!(book_state(&state, &device), Some(ContactState::Accepted));
    }

    #[test]
    fn crossed_alias_redeemed_room_decline_via_canonical_succeeds() {
        let (_dir, state, _rx, canonical, device) = crossed_alias_fixture(true);
        decline_contact(&state, &canonical).expect("crossed alias decline must not be dead");
        assert_eq!(book_state(&state, &device), Some(ContactState::Declined));
    }

    #[test]
    fn crossed_alias_without_redeemed_room_still_errors() {
        // No redeem proof: a bare PendingOutgoing alias is
        // not actionable, so Accept/Decline keep erroring
        // and the entry is untouched.
        let (_dir, state, _rx, canonical, device) = crossed_alias_fixture(false);
        assert!(accept_contact(&state, &canonical).is_err());
        assert!(decline_contact(&state, &canonical).is_err());
        assert_eq!(
            book_state(&state, &device),
            Some(ContactState::PendingOutgoing)
        );
    }

    #[test]
    fn blocked_canonical_never_falls_back_to_crossed_alias() {
        // Canonical Blocked is the user's decision: even a
        // redeemed crossed alias must not resurrect it.
        let (_dir, state, _rx, canonical, device) = crossed_alias_fixture(true);
        state
            .contact_book
            .lock()
            .expect("contact book")
            .block(&state.local_peer_id, &canonical);
        assert!(accept_contact(&state, &canonical).is_err());
        assert!(decline_contact(&state, &canonical).is_err());
        assert_eq!(book_state(&state, &canonical), Some(ContactState::Blocked));
        assert_eq!(
            book_state(&state, &device),
            Some(ContactState::PendingOutgoing)
        );
    }
}
