//! Trust gate app wiring (Jami deep round 2, slice 5).
//!
//! The policy core is `aether_messaging::trust::TrustBook`
//! (levels Unknown/Pending/Tofu/Verified/Changed/Blocked,
//! request-discard cutoffs, revoked-device tombstones). This
//! module persists that book in the encrypted store and wires
//! it into the app's scattered gates so they all answer from
//! one level:
//!
//! - **Identity change blocks.** An accepted contact whose
//!   safety number changed (persisted `safety_change_app`
//!   Accepted alert, or a `Changed` trust record) may not
//!   message, ring, or show presence until the user
//!   re-verifies the new number out of band (or acknowledges
//!   the change). Before this wiring the alert was only a
//!   banner: frames kept flowing to keys nobody had accepted.
//!   A *rejected* presentation does not gate — the pinned
//!   keys are unchanged, and gating on it would let an
//!   impersonator lock a legitimate chat by presenting junk.
//! - **Ban / decline discards.** Declining or blocking arms
//!   the trust book's dual request cutoffs (sender-time +
//!   local cooldown), and incoming contact requests are
//!   admitted through `TrustBook::admit_trust_request`
//!   before the contact book sees them: a mailbox replay of
//!   a pre-decline request under a fresh request id is
//!   discarded, a future-dated sender clock cannot jump the
//!   cooldown, and a blocked identity's request never
//!   reappears. A genuine re-request after the cooldown is
//!   still admitted — decline is not a ban.
//! - **Accept is enough.** `Tofu` permits message/call/
//!   presence exactly like `Verified`; verification stays
//!   the optional out-of-band promotion it already was.
//!
//! The level is *derived* on every read from the sources of
//! truth that already exist (contact book state, contact row
//! blocked/verified flags, safety-change alert) merged with
//! the persisted trust record (pin, cutoffs, tombstones,
//! Changed/Blocked level). Derivation means a legacy install
//! with no trust book yet gates correctly from its existing
//! records, and the two books can never disagree about
//! whether someone is accepted or blocked.

use aether_messaging::contact::ContactState;
use aether_messaging::trust::{RequestAdmission, TrustBook, TrustLevel};
use tracing::{info, warn};

use crate::{AppState, is_blocked, now_millis, safety_change_app};

/// Encrypted `app_state` key for the persisted trust book.
pub const APP_STATE_KEY: &str = "trust_book_v1";

/// Local no-new-request window after a decline: 60s. The
/// sender never learns of a silent decline, so a long
/// cooldown plus the exact-id replay guard wedged genuine
/// re-requests (worked once, then never again); 60s still
/// stops immediate shade re-ringing, and the sender-time
/// cutoff keeps discarding true replays.
pub const DECLINE_COOLDOWN_MILLIS: u64 = 60 * 1_000;

/// Load the persisted trust book (empty when absent/corrupt —
/// derivation from contact records still gates correctly).
#[must_use]
pub fn load_book(state: &AppState) -> TrustBook {
    let mut book: TrustBook = state
        .store
        .get_app_state::<TrustBook>(APP_STATE_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    // slice4: loaded records are untrusted input too
    // (legacy/corrupt rows): validate device keys and
    // resolve ban/unban + tombstone conflicts on read.
    book.repair_invariants();
    book
}

fn save_book(state: &AppState, book: &TrustBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_KEY, book) {
        warn!("could not persist trust book: {e}");
    }
}

/// Mutate the persisted book and save it back.
fn with_book(state: &AppState, mutate: impl FnOnce(&mut TrustBook)) {
    let mut book = load_book(state);
    mutate(&mut book);
    save_book(state, &book);
}

/// Canonical identity id for trust purposes: a linked device
/// is its identity (the alias map only holds devices from
/// signed lists we hold, so this cannot be spoofed).
fn canonical(state: &AppState, peer_id: &str) -> String {
    state.session.canonical_identity(peer_id)
}

/// One contact row as the snapshot keeps it: every field
/// trust derivation or the overview can name, so neither
/// re-reads (decrypts) the row per peer.
struct SnapshotContact {
    blocked: bool,
    verified: bool,
    display_name: String,
}

/// The store-derived inputs [`level`] merges, loaded once.
/// ANR slice A: the chat-list refresh derived a trust label
/// per row, and every derivation reloaded the trust book,
/// reloaded the safety-alert book twice, and re-read contact
/// rows — O(rows × books) encrypted-store decrypts on the UI
/// thread at startup. A snapshot loads each book once for
/// the whole list; [`level`] builds a one-peer snapshot so
/// both paths share the exact derivation below.
struct LevelSnapshot {
    book: TrustBook,
    alerts: std::collections::HashMap<String, safety_change_app::SafetyChangeAlert>,
    contacts: std::collections::HashMap<String, SnapshotContact>,
    /// Contact peer ids in store order (overview rows keep
    /// the order the contacts list showed).
    contact_order: Vec<String>,
    /// Contact-book states, taken under one lock: the
    /// derivation previously re-locked the book per row.
    contact_states: std::collections::HashMap<String, ContactState>,
}

impl LevelSnapshot {
    /// Full snapshot: trust book, safety alerts, every
    /// contact row and every contact-book state, each
    /// loaded exactly once for however many peers derive
    /// from it (chat/contacts/group-picker rows, overview
    /// counts, group fan-out, inbound-cache refresh).
    fn load_all(state: &AppState) -> Self {
        let mut contacts = std::collections::HashMap::new();
        let mut contact_order = Vec::new();
        for contact in state.store.list_contacts().unwrap_or_default() {
            contact_order.push(contact.peer_id.clone());
            contacts.insert(
                contact.peer_id.clone(),
                SnapshotContact {
                    blocked: contact.blocked,
                    verified: contact.verified,
                    display_name: contact.display_name.clone(),
                },
            );
        }
        let contact_states = state.contact_book.lock().map_or_default(|book| {
            book.states()
                .map(|(peer_id, contact_state)| (peer_id.to_string(), contact_state))
                .collect()
        });
        Self {
            book: load_book(state),
            alerts: safety_change_app::load_book(&state.store),
            contacts,
            contact_order,
            contact_states,
        }
    }

    /// One-peer snapshot for [`level`]: only the rows the
    /// derivation can name (peer, identity, and the
    /// identity's canonical form `is_blocked` would chase).
    fn load_for(state: &AppState, peer_id: &str, identity: &str) -> Self {
        let mut contacts = std::collections::HashMap::new();
        let mut contact_order = Vec::new();
        for id in [peer_id, identity, &canonical(state, identity)] {
            if let Ok(Some(contact)) = state.store.get_contact(id)
                && !contacts.contains_key(&contact.peer_id)
            {
                contact_order.push(contact.peer_id.clone());
                contacts.insert(
                    contact.peer_id.clone(),
                    SnapshotContact {
                        blocked: contact.blocked,
                        verified: contact.verified,
                        display_name: contact.display_name.clone(),
                    },
                );
            }
        }
        let contact_states = state.contact_book.lock().map_or_default(|book| {
            [identity, peer_id]
                .into_iter()
                .filter_map(|id| {
                    book.state(id)
                        .map(|contact_state| (id.to_string(), contact_state))
                })
                .collect()
        });
        Self {
            book: load_book(state),
            alerts: safety_change_app::load_book(&state.store),
            contacts,
            contact_order,
            contact_states,
        }
    }

    fn blocked(&self, peer_id: &str) -> bool {
        self.contacts
            .get(peer_id)
            .is_some_and(|contact| contact.blocked)
    }

    fn verified(&self, peer_id: &str, identity: &str) -> bool {
        [identity, peer_id].into_iter().any(|id| {
            self.contacts
                .get(id)
                .is_some_and(|contact| contact.verified)
        })
    }

    /// Contact-book state, canonical identity first with
    /// the presented device id as fallback (the lookup
    /// [`level`] has always used), from the snapshot.
    fn contact_state(&self, peer_id: &str, identity: &str) -> Option<ContactState> {
        self.contact_states
            .get(identity)
            .or_else(|| self.contact_states.get(peer_id))
            .copied()
    }

    /// Display name from the snapshot, matching
    /// `display_name_for`: "Me" for the local peer, the
    /// contact row's name, else the first 12 chars. No
    /// per-row store read.
    fn display_name(&self, state: &AppState, peer_id: &str) -> String {
        if peer_id == state.local_peer_id {
            return "Me".to_string();
        }
        self.contacts.get(peer_id).map_or_else(
            || peer_id.chars().take(12).collect(),
            |contact| contact.display_name.clone(),
        )
    }
}

/// Contact-book state for a peer, canonical identity first
/// with the presented device id as fallback (the lookup
/// [`level`] has always used).
fn contact_state_for(state: &AppState, peer_id: &str, identity: &str) -> Option<ContactState> {
    state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.state(identity).or_else(|| book.state(peer_id)))
}

/// The one trust level every gate reads. See module docs for
/// the derivation rules; order matters — Blocked and Changed
/// (fail-closed) outrank everything else.
#[must_use]
pub fn level(state: &AppState, peer_id: &str) -> TrustLevel {
    let identity = canonical(state, peer_id);
    // Fast path preserved: a blocked row answers without
    // loading either book, exactly as before.
    if is_blocked(state, peer_id) || is_blocked(state, &identity) {
        return TrustLevel::Blocked;
    }
    let snapshot = LevelSnapshot::load_for(state, peer_id, &identity);
    level_and_contact_state_from(state, peer_id, &identity, &snapshot).0
}

/// Trust levels for many peers from one snapshot: books/contacts
/// load once, not per peer (inbound-cache refresh previously
/// called `level` in three loops, reloading both books each time).
#[must_use]
pub fn levels(
    state: &AppState,
    peer_ids: &[String],
) -> std::collections::HashMap<String, TrustLevel> {
    let snapshot = LevelSnapshot::load_all(state);
    peer_ids
        .iter()
        .map(|peer_id| {
            let identity = canonical(state, peer_id);
            (
                peer_id.clone(),
                level_and_contact_state_from(state, peer_id, &identity, &snapshot).0,
            )
        })
        .collect()
}

/// Trust labels for many peers from one snapshot (chat-list
/// rows). Empty label for ourselves / empty id, matching
/// [`row_label`].
#[must_use]
pub fn row_labels(
    state: &AppState,
    peer_ids: &[String],
    bn: bool,
) -> std::collections::HashMap<String, String> {
    let snapshot = LevelSnapshot::load_all(state);
    peer_ids
        .iter()
        .map(|peer_id| {
            let label = if peer_id.is_empty() || peer_id == &state.local_peer_id {
                String::new()
            } else {
                let identity = canonical(state, peer_id);
                let (level, contact_state) =
                    level_and_contact_state_from(state, peer_id, &identity, &snapshot);
                directional_label(level, contact_state, bn).to_string()
            };
            (peer_id.clone(), label)
        })
        .collect()
}

/// [`level`] derivation plus the contact-book state it was
/// derived from. `TrustLevel::Pending` stays direction-blind
/// (gate semantics unchanged); the state rides along only so
/// row labels can say who is waiting on whom. Early
/// fail-closed returns (Blocked/Changed/tombstone) report no
/// state: their labels never depend on direction.
fn level_and_contact_state_from(
    state: &AppState,
    peer_id: &str,
    identity: &str,
    snapshot: &LevelSnapshot,
) -> (TrustLevel, Option<ContactState>) {
    if snapshot.blocked(peer_id)
        || snapshot.blocked(identity)
        || snapshot.blocked(&canonical(state, identity))
    {
        return (TrustLevel::Blocked, None);
    }
    let book = &snapshot.book;
    let recorded = book.level(identity);
    if recorded == TrustLevel::Blocked {
        return (TrustLevel::Blocked, None);
    }
    // Identity change: an Accepted safety-change alert means
    // the keys now in use are not the keys that were
    // accepted. Gate until re-verified/acknowledged.
    let changed_alert = [identity, peer_id].iter().any(|id| {
        snapshot
            .alerts
            .get(*id)
            .is_some_and(|alert| alert.kind == safety_change_app::SafetyChangeKind::Accepted)
    });
    if changed_alert || recorded == TrustLevel::Changed {
        return (TrustLevel::Changed, None);
    }
    // slice4: removal tombstone beats a stale accepted
    // contact-book entry (merge CRDT).
    if book.contact_tombstoned(identity) {
        return (TrustLevel::Unknown, None);
    }
    let contact_state = snapshot.contact_state(peer_id, identity);
    let level = match contact_state {
        Some(ContactState::Accepted) => {
            let verified = recorded == TrustLevel::Verified || snapshot.verified(peer_id, identity);
            if verified {
                TrustLevel::Verified
            } else {
                TrustLevel::Tofu
            }
        }
        Some(ContactState::PendingIncoming | ContactState::PendingOutgoing) => TrustLevel::Pending,
        Some(ContactState::Blocked) => TrustLevel::Blocked,
        Some(ContactState::Declined) | None => {
            // A trust record alone (e.g. synced from an own
            // device before the contact entry lands) still
            // counts; Unknown/Pending pass through. Such a
            // Pending has no known direction, so its row
            // label stays the generic one.
            if matches!(
                recorded,
                TrustLevel::Tofu | TrustLevel::Verified | TrustLevel::Pending
            ) {
                recorded
            } else {
                TrustLevel::Unknown
            }
        }
    };
    (level, contact_state)
}

/// Whether the identity-change / ban gate is shut for this
/// peer. This is the check layered over the existing
/// accepted-contact gates: it never *opens* anything the
/// contact book closed, it only closes Changed/Blocked.
#[must_use]
pub fn gate_open(state: &AppState, peer_id: &str) -> bool {
    !matches!(
        level(state, peer_id),
        TrustLevel::Changed | TrustLevel::Blocked
    )
}

/// [`gate_open`] for many peers from one snapshot (presence
/// badge rows previously reloaded both books per peer).
#[must_use]
pub fn gates_open(
    state: &AppState,
    peer_ids: &[String],
) -> std::collections::HashMap<String, bool> {
    levels(state, peer_ids)
        .into_iter()
        .map(|(peer_id, level)| {
            (
                peer_id,
                !matches!(level, TrustLevel::Changed | TrustLevel::Blocked),
            )
        })
        .collect()
}

/// Whether an incoming contact request may be shown.
/// Discards (blocked, revoked device, identity changed,
/// pre-decline replay, cooldown) are silent to the sender —
/// no online confirmation — and logged with the reason.
#[must_use]
pub fn admit_contact_request(
    state: &AppState,
    peer_id: &str,
    created_millis: u64,
) -> RequestAdmission {
    let identity = canonical(state, peer_id);
    let book = load_book(state);
    // urgent-rx-p15: a revoked/banned device drops out of
    // the alias map, so canonical(peer) == peer and the
    // tombstone (stored under the owner identity) is
    // invisible to an identity-keyed lookup. Scan every
    // record for the presented peer id first — framed and
    // frame-less alike, before AlreadyAccepted can
    // launder a dead device of an accepted identity.
    if book.device_revoked_anywhere(peer_id) {
        warn!("contact request from {peer_id} discarded by trust gate: RevokedDevice (anywhere)"); // urgent-rx-p15
        return RequestAdmission::Discard(aether_messaging::trust::DiscardReason::RevokedDevice);
    }
    // A request from a linked device names the device; the
    // tombstone check needs that device id, the level check
    // the identity. When peer == identity there is no
    // separate device to check.
    let device = (peer_id != identity).then_some(peer_id);
    let admission = book.admit_trust_request(&identity, device, created_millis, now_millis());
    // The persisted book may not know about a block/decline
    // recorded only in the contact book (legacy install, or
    // a decline synced from an own device): layer those on.
    // urgent-rx-p15: layer over AlreadyAccepted too — it is
    // a caller pass-through, so an accepted-then-blocked or
    // identity-changed peer must not slip through it.
    if matches!(
        admission,
        RequestAdmission::Admit
            | RequestAdmission::Discard(aether_messaging::trust::DiscardReason::AlreadyAccepted)
    ) {
        if is_blocked(state, peer_id) || is_blocked(state, &identity) {
            warn!("contact request from {peer_id} discarded by trust gate: Blocked (layered)"); // urgent-rx-p15
            return RequestAdmission::Discard(aether_messaging::trust::DiscardReason::Blocked);
        }
        if level(state, peer_id) == TrustLevel::Changed {
            warn!(
                "contact request from {peer_id} discarded by trust gate: IdentityChanged (layered)"
            ); // urgent-rx-p15
            return RequestAdmission::Discard(
                aether_messaging::trust::DiscardReason::IdentityChanged,
            );
        }
    }
    // Crossed request: we already sent them a request
    // (PendingOutgoing, either key) — that is explicit
    // consent, so a decline cooldown/cutoff must not eat
    // their crossing request forever. Likewise a peer
    // already PendingIncoming (e.g. resurfaced by a fresh
    // post-decline room redeem): their real request frame
    // must be admitted so the book adopts its real ids,
    // or the Accept echoes synthesised ids forever.
    if matches!(
        admission,
        RequestAdmission::Discard(
            aether_messaging::trust::DiscardReason::Cooldown
                | aether_messaging::trust::DiscardReason::DiscardedByCutoff
        )
    ) && state.contact_book.lock().is_ok_and(|book| {
        matches!(
            book.state(peer_id),
            Some(
                aether_messaging::contact::ContactState::PendingOutgoing
                    | aether_messaging::contact::ContactState::PendingIncoming
            )
        ) || matches!(
            book.state(&identity),
            Some(
                aether_messaging::contact::ContactState::PendingOutgoing
                    | aether_messaging::contact::ContactState::PendingIncoming
            )
        )
    }) {
        return RequestAdmission::Admit;
    }
    if let RequestAdmission::Discard(reason) = admission {
        warn!("contact request from {peer_id} discarded by trust gate: {reason:?}"); // urgent-rx: diagnosable, not info-only
    }
    admission
}

/// Record an accepted contact (either direction).
pub fn note_accepted(state: &AppState, peer_id: &str) {
    let identity = canonical(state, peer_id);
    with_book(state, |book| {
        book.on_contact_accepted(&identity, now_millis());
    });
}

/// [`note_accepted`] without the write: the mutated trust
/// book as a batch-ready `(key, value)` for
/// `Store::put_app_state_batch`, so the accept transition
/// persists contact book + trust book + accept-resend
/// schedule in one commit instead of three fsync'd puts.
/// `None` when the book cannot be serialised — the caller
/// falls back to [`note_accepted`]'s own write.
#[must_use]
pub fn prepare_accepted(
    state: &AppState,
    peer_id: &str,
) -> Option<(&'static str, serde_json::Value)> {
    let identity = canonical(state, peer_id);
    let mut book = load_book(state);
    book.on_contact_accepted(&identity, now_millis());
    serde_json::to_value(&book)
        .ok()
        .map(|value| (APP_STATE_KEY, value))
}

/// Record an outstanding request.
pub fn note_pending(state: &AppState, peer_id: &str) {
    let identity = canonical(state, peer_id);
    with_book(state, |book| {
        book.on_contact_pending(&identity, now_millis());
    });
}

/// Record a contact (re-)add: clears a removal tombstone
/// newer-add wins, so delete -> re-add is not tombstoned.
pub fn note_contact_added(state: &AppState, peer_id: &str) {
    let identity = canonical(state, peer_id);
    with_book(state, |book| {
        book.note_contact_added(&identity, now_millis());
    });
}

/// Record a decline: arms both request-discard cutoffs so
/// replays of the declined request (any request id) and
/// immediate re-requests are discarded.
pub fn note_declined(state: &AppState, peer_id: &str) {
    let identity = canonical(state, peer_id);
    with_book(state, |book| {
        book.on_contact_declined(&identity, now_millis(), DECLINE_COOLDOWN_MILLIS);
    });
}

/// Record a block (ban): requests and frames discard, and a
/// fingerprint presented while blocked never re-pins.
pub fn note_blocked(state: &AppState, peer_id: &str) {
    let identity = canonical(state, peer_id);
    with_book(state, |book| {
        book.on_contact_blocked(&identity, now_millis());
    });
}

/// Record an unblock: back to Unknown, pin/tombstones
/// survive, request cutoffs clear (fresh start).
pub fn note_unblocked(state: &AppState, peer_id: &str) {
    let identity = canonical(state, peer_id);
    with_book(state, |book| {
        book.on_contact_unblocked(&identity, now_millis());
    });
}

/// Whether observing an identity may sync acceptance into
/// the trust record (promoting it to `Tofu`) before the pin
/// is evaluated. Pure core of [`note_identity_observed`].
///
/// The contact book's `Accepted` is the only unconditional
/// proof. The legacy heuristic — a contact row carrying a
/// safety number — is honoured only with no contact-book
/// entry at all and no decline/block evidence: a declined
/// (or merely pending-incoming) requester also has a contact
/// row with a safety number, and syncing acceptance from it
/// on a re-deposit flipped the record to `Tofu` *before*
/// admission ran, so `admit_trust_request` answered
/// `AlreadyAccepted` and the decline cooldown/cutoff was
/// bypassed entirely (contact round 2). `decline_evidence`
/// is any armed request cutoff/cooldown on the trust record.
#[must_use]
fn observed_acceptance_sync(
    contact_state: Option<ContactState>,
    row_blocked: bool,
    row_has_safety_number: bool,
    decline_evidence: bool,
) -> bool {
    match contact_state {
        Some(ContactState::Accepted) => true,
        // A book entry in any other state is a decision (or
        // a pending decision) the safety-number row must not
        // override: Declined/Blocked obviously, and
        // PendingIncoming is not yet accepted — accept is
        // the consent.
        Some(_) => false,
        None => row_has_safety_number && !row_blocked && !decline_evidence,
    }
}

/// Whether a pin must be refused because admission would
/// discard this presentation right now: pin only after
/// admission, never before it. Pure core of
/// [`note_identity_observed`].
///
/// Refused while blocked (record or contact row), while a
/// decline cooldown is still running, and while `Changed`
/// with a fingerprint that is not the existing pin (the
/// pinned identity reappearing is the one presentation that
/// resolves `Changed`, so it is never refused). A sender-time
/// cutoff alone (cooldown already expired) does not refuse:
/// without the request's creation time this layer cannot
/// tell a replay from a genuine re-request, and refusing
/// would block pinning the genuine re-request forever, since
/// the cutoff stamp never clears. Callers that know the
/// admission verdict should use
/// [`note_identity_observed_admitted`], which refuses on any
/// discard including cutoff replays.
#[must_use]
fn pin_refused_before_admission(
    record_level: TrustLevel,
    pinned_fingerprint: Option<&str>,
    presented_fingerprint: &str,
    request_cooldown_until_millis: u64,
    row_or_book_blocked: bool,
    now_millis: u64,
) -> bool {
    if row_or_book_blocked || record_level == TrustLevel::Blocked {
        return true;
    }
    if now_millis < request_cooldown_until_millis {
        return true;
    }
    record_level == TrustLevel::Changed && pinned_fingerprint != Some(presented_fingerprint)
}

/// Present an exchanged identity fingerprint + safety
/// number. Pins on first sight; a different fingerprint for
/// an accepted identity flips the record to `Changed`
/// (gated) and returns that outcome so the caller can log /
/// alert. The contact-book state is synced into the record
/// first, so a legacy accepted contact with no trust record
/// still gates on change instead of silently re-pinning.
///
/// Pin-after-admission (contact round 2): a presentation
/// admission would discard right now — blocked, inside a
/// decline cooldown, or a non-pin fingerprint while
/// `Changed` — is refused without pinning or syncing
/// acceptance, returning `ObserveOutcome::RejectedBlocked`
/// (the outcome enum has no cooldown variant; the log line
/// carries the real reason). Deposit ingest calls this
/// before `admit_contact_request`, and previously the
/// safety-number heuristic promoted a declined requester to
/// `Tofu` here, laundering the re-deposit past the cooldown
/// as `AlreadyAccepted`. Callers that already hold an
/// admission verdict should prefer
/// [`note_identity_observed_admitted`].
pub fn note_identity_observed(
    state: &AppState,
    peer_id: &str,
    fingerprint: &str,
    safety_number: &str,
) -> aether_messaging::trust::ObserveOutcome {
    note_identity_observed_inner(state, peer_id, fingerprint, safety_number, None)
}

/// [`note_identity_observed`] for callers that already ran
/// [`admit_contact_request`] for this presentation: the pin
/// (and any acceptance sync) happens only when admission
/// admitted it (`Admit`, or `AlreadyAccepted` for an
/// established contact re-presenting its identity). Any
/// discard — cooldown, cutoff replay, blocked, changed,
/// revoked — refuses the pin, so a discarded deposit leaves
/// no trust state behind.
#[allow(dead_code)] // no caller yet; -D warnings in CI
pub fn note_identity_observed_admitted(
    state: &AppState,
    peer_id: &str,
    fingerprint: &str,
    safety_number: &str,
    admission: RequestAdmission,
) -> aether_messaging::trust::ObserveOutcome {
    note_identity_observed_inner(state, peer_id, fingerprint, safety_number, Some(admission))
}

fn note_identity_observed_inner(
    state: &AppState,
    peer_id: &str,
    fingerprint: &str,
    safety_number: &str,
    admission: Option<RequestAdmission>,
) -> aether_messaging::trust::ObserveOutcome {
    let identity = canonical(state, peer_id);
    let mut book = load_book(state);
    let now = now_millis();
    let contact_state = contact_state_for(state, peer_id, &identity);
    let contact_row = state.store.get_contact(&identity).ok().flatten();
    let row_blocked = contact_row.as_ref().is_some_and(|contact| contact.blocked)
        || is_blocked(state, peer_id)
        || is_blocked(state, &identity);
    let record = book.get(&identity);
    let decline_evidence = record.is_some_and(|record| {
        record.discard_requests_until_millis > 0 || now < record.request_cooldown_until_millis
    });
    // Pin only after admission: an explicit discard verdict
    // refuses outright; without one, refuse the presentations
    // admission would certainly discard (blocked / cooldown /
    // non-pin while Changed), plus revoked devices, whose
    // tombstone may live under another identity.
    let admission_refused = matches!(
        admission,
        Some(RequestAdmission::Discard(
            reason
        )) if reason
            != aether_messaging::trust::DiscardReason::AlreadyAccepted
    );
    let pin_refused = admission_refused
        || book.device_revoked_anywhere(peer_id)
        || pin_refused_before_admission(
            book.level(&identity),
            record.and_then(|record| record.pinned_fingerprint.as_deref()),
            fingerprint,
            record.map_or(0, |record| record.request_cooldown_until_millis),
            row_blocked,
            now,
        );
    if pin_refused {
        warn!(
            "identity presentation from {peer_id} not pinned: admission would discard it \
             (blocked, decline cooldown, changed, or revoked); pin waits for an admitted request"
        );
        return aether_messaging::trust::ObserveOutcome::RejectedBlocked;
    }
    // Sync acceptance into the record before observing, or
    // `observe_identity` would treat an accepted legacy
    // contact as a stranger and re-pin on change. The
    // safety-number heuristic is fenced by
    // `observed_acceptance_sync`: it can no longer promote a
    // declined/pending requester past the cooldown.
    let accepted = observed_acceptance_sync(
        contact_state,
        row_blocked,
        contact_row
            .as_ref()
            .is_some_and(|contact| contact.safety_number.is_some()),
        decline_evidence,
    );
    if accepted {
        book.on_contact_accepted(&identity, now);
    }
    let outcome = book.observe_identity(&identity, fingerprint, safety_number, now);
    save_book(state, &book);
    // slice2: a Changed identity is demoted at accept at
    // once (tight budgets, messaging-only), not <=5s later
    // at the cadence refresh.
    if matches!(
        outcome,
        aether_messaging::trust::ObserveOutcome::Changed { .. }
    ) {
        crate::refresh_inbound_trust_cache(state);
    }
    outcome
}

#[cfg(test)]
mod declined_redeposit_tests {
    use super::{DECLINE_COOLDOWN_MILLIS, observed_acceptance_sync, pin_refused_before_admission};
    use aether_messaging::contact::ContactState;
    use aether_messaging::trust::{DiscardReason, RequestAdmission, TrustBook, TrustLevel};

    const PEER: &str = "peer-endpoint-id";
    const FINGERPRINT: &str = "ab";
    const SAFETY: &str = "12345";

    /// Regression (contact round 2): decline, then the same
    /// peer re-deposits inside the cooldown. Deposit ingest
    /// observes the identity *before* admission, and the
    /// contact row still carries a safety number from the
    /// first request. The old safety-number heuristic synced
    /// acceptance here, flipping the record to `Tofu`, so
    /// admission answered `AlreadyAccepted` and the cooldown
    /// never discarded anything. Now: no acceptance sync, no
    /// pin, admission discards with `Cooldown`; after the
    /// cooldown a genuine re-request is admitted as a fresh
    /// request, not laundered into an accepted contact.
    #[test]
    fn declined_redeposit_inside_cooldown_is_discarded_not_accepted() {
        let declined_at = 1_800_000_000_000;
        let mut book = TrustBook::default();
        book.on_contact_pending(PEER, declined_at - 1_000);
        // First presentation pinned (admitted then).
        book.observe_identity(PEER, FINGERPRINT, SAFETY, declined_at - 1_000);
        book.on_contact_declined(PEER, declined_at, DECLINE_COOLDOWN_MILLIS);
        assert_eq!(book.level(PEER), TrustLevel::Unknown);

        // Re-deposit inside the cooldown: identity observed
        // before admission, contact row has a safety number,
        // contact book says Declined.
        let redeposit_at = declined_at + DECLINE_COOLDOWN_MILLIS / 2;
        let record = book.get(PEER).unwrap();
        let decline_evidence = record.discard_requests_until_millis > 0
            || redeposit_at < record.request_cooldown_until_millis;
        assert!(decline_evidence);
        assert!(
            !observed_acceptance_sync(Some(ContactState::Declined), false, true, decline_evidence),
            "safety-number row must not sync acceptance for a declined peer"
        );
        assert!(
            pin_refused_before_admission(
                book.level(PEER),
                record.pinned_fingerprint.as_deref(),
                FINGERPRINT,
                record.request_cooldown_until_millis,
                false,
                redeposit_at,
            ),
            "pin must wait for admission inside the cooldown"
        );
        // Admission still discards: not AlreadyAccepted.
        assert_eq!(
            book.admit_trust_request(PEER, None, redeposit_at, redeposit_at),
            RequestAdmission::Discard(DiscardReason::Cooldown)
        );
        assert_eq!(book.level(PEER), TrustLevel::Unknown);

        // After the cooldown, a genuinely fresh re-request
        // is admitted — as a request for the user to decide,
        // never auto-accepted by the heuristic.
        let after_cooldown = declined_at + DECLINE_COOLDOWN_MILLIS + 1;
        assert!(!observed_acceptance_sync(
            Some(ContactState::Declined),
            false,
            true,
            true
        ));
        assert_eq!(
            book.admit_trust_request(PEER, None, after_cooldown, after_cooldown),
            RequestAdmission::Admit
        );
        assert_eq!(book.level(PEER), TrustLevel::Unknown);
    }

    #[test]
    fn acceptance_sync_heuristic_is_fenced_to_legacy_rows() {
        // Contact book Accepted always syncs (legacy record
        // with no trust entry still gates on change).
        assert!(observed_acceptance_sync(
            Some(ContactState::Accepted),
            false,
            false,
            false
        ));
        // Pending-incoming is not accepted yet: accept is
        // the consent, a safety-number row changes nothing.
        assert!(!observed_acceptance_sync(
            Some(ContactState::PendingIncoming),
            false,
            true,
            false
        ));
        assert!(!observed_acceptance_sync(
            Some(ContactState::Blocked),
            false,
            true,
            false
        ));
        // The legacy row-only heuristic survives only with
        // no book entry, no block, and no decline evidence.
        assert!(observed_acceptance_sync(None, false, true, false));
        assert!(!observed_acceptance_sync(None, false, true, true));
        assert!(!observed_acceptance_sync(None, true, true, false));
        assert!(!observed_acceptance_sync(None, false, false, false));
    }

    #[test]
    fn pin_refusal_covers_blocked_cooldown_and_changed() {
        // Blocked record or row: never pin.
        assert!(pin_refused_before_admission(
            TrustLevel::Blocked,
            None,
            FINGERPRINT,
            0,
            false,
            1_000
        ));
        assert!(pin_refused_before_admission(
            TrustLevel::Unknown,
            None,
            FINGERPRINT,
            0,
            true,
            1_000
        ));
        // Changed: a non-pin fingerprint is refused, the
        // pinned identity reappearing is not (it resolves
        // the change alert).
        assert!(pin_refused_before_admission(
            TrustLevel::Changed,
            Some(FINGERPRINT),
            "cd",
            0,
            false,
            1_000
        ));
        assert!(!pin_refused_before_admission(
            TrustLevel::Changed,
            Some(FINGERPRINT),
            FINGERPRINT,
            0,
            false,
            1_000
        ));
        // Ordinary first sight / accepted re-presentation:
        // pin proceeds.
        assert!(!pin_refused_before_admission(
            TrustLevel::Unknown,
            None,
            FINGERPRINT,
            0,
            false,
            1_000
        ));
        assert!(!pin_refused_before_admission(
            TrustLevel::Tofu,
            Some(FINGERPRINT),
            FINGERPRINT,
            0,
            false,
            1_000
        ));
    }
}

/// Mark verified after out-of-band comparison. Only the
/// exact current (or, while Changed, pending) number
/// verifies; returns whether the identity is Verified after.
pub fn note_verified(state: &AppState, peer_id: &str, compared_safety_number: &str) -> bool {
    let identity = canonical(state, peer_id);
    let mut book = load_book(state);
    let now = now_millis();
    // Legacy accepted contact with no record yet: seed the
    // pin from the stored safety number so verification has
    // something exact to compare against.
    if book.get(&identity).is_none() {
        book.on_contact_accepted(&identity, now);
        if let Some(contact) = state.store.get_contact(&identity).ok().flatten()
            && let Some(number) = contact.safety_number.as_deref()
        {
            book.observe_identity(&identity, number, number, now);
        }
    }
    let verified = book.mark_verified(&identity, compared_safety_number, now);
    save_book(state, &book);
    if verified {
        // slice2: re-verification restores accept trust now.
        crate::refresh_inbound_trust_cache(state);
    }
    verified
}

/// Acknowledge an identity change without comparing the
/// safety number: pending fingerprint becomes the pin at
/// Tofu, and the safety-change alert clears. Returns false
/// when there is no change to acknowledge.
pub fn acknowledge_change(state: &AppState, peer_id: &str) -> bool {
    let identity = canonical(state, peer_id);
    let mut book = load_book(state);
    let acknowledged = book.acknowledge_change(&identity, now_millis());
    if acknowledged {
        save_book(state, &book);
        safety_change_app::clear_alert(&state.store, &identity);
        safety_change_app::clear_alert(&state.store, peer_id);
        // slice2: acknowledged change restores accept trust now.
        crate::refresh_inbound_trust_cache(state);
        return true;
    }
    // slice4: explicit user acknowledge also resolves a
    // legacy safety-change alert with no trust-book pending
    // fingerprint (the alert itself is the Changed fact).
    let alerted = [&identity, peer_id].iter().any(|id| {
        safety_change_app::alert_for(&state.store, id)
            .is_some_and(|a| a.kind == safety_change_app::SafetyChangeKind::Accepted)
    });
    if alerted {
        safety_change_app::clear_alert(&state.store, &identity);
        safety_change_app::clear_alert(&state.store, peer_id);
        // slice2: legacy-alert acknowledge restores trust now.
        crate::refresh_inbound_trust_cache(state);
        return true;
    }
    false
}

// slice4: revocation DHT fetch-verify + cache, device ban
// quick-check, node trust callback, credential renewal,
// own-device trust sync domain, group gating, trust UI data.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use aether_messaging::revocation_dht::{
    FanoutDecision, RevocationCache, RevocationFetch, RevokedEntry,
};
use aether_messaging::trust::{CredentialStatus, DeviceCredential, GroupMemberGate};

/// Encrypted `app_state` key for the revocation cache.
pub const REVOCATION_CACHE_KEY: &str = "revocation_cache_v1";
/// Encrypted `app_state` key for own device credentials.
pub const CREDENTIALS_KEY: &str = "device_credentials_v1";
// Custom frame kind for own-device trust sync.

static STATE_WEAK: OnceLock<Mutex<Option<Weak<AppState>>>> = OnceLock::new();
static LAST_TICK_MILLIS: AtomicU64 = AtomicU64::new(0);
static LAST_PUBLISH_MILLIS: AtomicU64 = AtomicU64::new(0);
/// slice4: last own-revocation publish attempt (module
/// level so an immediate spawn and the tick share it).
static LAST_PUBLISH_ATTEMPT_MILLIS: AtomicU64 = AtomicU64::new(0);
/// slice4: (in-flight, pending) for own-revocation
/// publish spawns; a revocation landing mid-publish sets
/// pending and re-publishes instead of waiting for a tick.
static PUBLISH_STATE: OnceLock<Mutex<(bool, bool)>> = OnceLock::new();
static CREDENTIAL_DISTRIBUTION_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static FETCH_IN_FLIGHT: OnceLock<Mutex<std::collections::BTreeSet<String>>> = OnceLock::new();

/// Register the app state for background revocation
/// fetch/publish spawns (called once from UI wiring).
pub fn register(state: &Arc<AppState>) {
    if let Ok(mut guard) = STATE_WEAK.get_or_init(|| Mutex::new(None)).lock() {
        *guard = Some(Arc::downgrade(state));
    }
}

fn registered_state() -> Option<Arc<AppState>> {
    STATE_WEAK
        .get()?
        .lock()
        .ok()?
        .as_ref()
        .and_then(Weak::upgrade)
}

fn load_cache(state: &AppState) -> RevocationCache {
    state
        .store
        .get_app_state::<RevocationCache>(REVOCATION_CACHE_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_cache(state: &AppState, cache: &RevocationCache) {
    if let Err(e) = state.store.put_app_state(REVOCATION_CACHE_KEY, cache) {
        warn!("could not persist revocation cache: {e}");
    }
}

/// Localised trust-level label. `Pending` here is the
/// generic, direction-blind wording: right for aggregate
/// surfaces (trust overview counts) and for a Pending whose
/// direction is unknown. Per-peer rows use
/// [`directional_label`] instead.
#[must_use]
pub fn level_label(level: TrustLevel, bn: bool) -> &'static str {
    match (level, bn) {
        (TrustLevel::Unknown, true) => "অজানা",
        (TrustLevel::Unknown, false) => "Unknown",
        (TrustLevel::Pending, true) => "অপেক্ষমাণ",
        (TrustLevel::Pending, false) => "Pending",
        (TrustLevel::Tofu, true) => "গৃহীত · যাচাই হয়নি",
        (TrustLevel::Tofu, false) => "Accepted · unverified",
        (TrustLevel::Verified, true) => "যাচাইকৃত",
        (TrustLevel::Verified, false) => "Verified",
        (TrustLevel::Changed, true) => "পরিচয় বদলেছে",
        (TrustLevel::Changed, false) => "Identity changed",
        (TrustLevel::Blocked, true) => "ব্লক করা",
        (TrustLevel::Blocked, false) => "Blocked",
    }
}

/// Per-peer row label: like [`level_label`], except a
/// `Pending` level says who is waiting on whom, from the
/// contact-book direction. The level itself (and every gate
/// reading it) is unchanged. A Pending with no contact-book
/// direction (trust record only) keeps the generic label
/// rather than guessing a direction. Same Rust-side bn/en
/// pair mechanism as [`level_label`]; the incoming Bengali
/// reuses `strings.slint`'s `wants-to-connect` wording.
#[must_use]
fn directional_label(
    level: TrustLevel,
    contact_state: Option<ContactState>,
    bn: bool,
) -> &'static str {
    match (level, contact_state, bn) {
        (TrustLevel::Pending, Some(ContactState::PendingOutgoing), true) => {
            "অনুরোধ পাঠানো হয়েছে — গ্রহণের অপেক্ষায়"
        }
        (TrustLevel::Pending, Some(ContactState::PendingOutgoing), false) => {
            "Request sent — waiting for accept"
        }
        (TrustLevel::Pending, Some(ContactState::PendingIncoming), true) => "যোগাযোগ করতে চায়",
        (TrustLevel::Pending, Some(ContactState::PendingIncoming), false) => "Wants to connect",
        _ => level_label(level, bn),
    }
}

/// Trust label for one peer row (empty for ourselves).
#[must_use]
pub fn row_label(state: &AppState, peer_id: &str, bn: bool) -> String {
    if peer_id.is_empty() || peer_id == state.local_peer_id {
        return String::new();
    }
    let level = level(state, peer_id);
    // Direction only refines Pending; other levels never
    // pay the contact-book lookup.
    let contact_state = (level == TrustLevel::Pending)
        .then(|| contact_state_for(state, peer_id, &canonical(state, peer_id)))
        .flatten();
    directional_label(level, contact_state, bn).to_string()
}

/// Device-level ban quick-check at inbound start: identity
/// blocked, sending device locally banned, or device
/// owner-revoked in the trust book. Positive facts only —
/// unknown peers still reach the contact gate so first
/// contact can arrive (accept is enough, unchanged).
#[must_use]
pub fn inbound_device_banned(state: &AppState, peer_id: &str) -> bool {
    if is_blocked(state, peer_id) {
        return true;
    }
    let identity = canonical(state, peer_id);
    let book = load_book(state);
    // urgent-rx-p15: alias-gone revoked/banned device —
    // canonical(peer) == peer, tombstone under the owner.
    if book.device_revoked_anywhere(peer_id) || book.device_banned(&identity, peer_id) {
        return true;
    }
    // slice4: credential expiry gates 1:1 inbound too, not
    // only groups (secondary devices; primary exempt in
    // the book decision so renewal can still arrive).
    if book.credential_expired(&identity, peer_id, now_millis()) {
        return true;
    }
    // slice4: cache/book divergence — a fresh verified
    // revocation list naming this device bans it even if
    // the book refused the list (equal-seq equivocation)
    // or has not applied it yet. Fresh-only, so a
    // re-linked device is bounded by the cache TTL and
    // the tick warm-fetch refreshes it.
    let public = state
        .peer_public_identity(&identity)
        .or_else(|| state.peer_public_identity(peer_id));
    if let Some(public) = public {
        let cache = load_cache(state);
        if let Some(cached) = cache.get(&public.fingerprint())
            && cached.is_fresh(now_millis())
            && cached
                .list
                .as_ref()
                .is_some_and(|list| list.contains(peer_id))
        {
            return true;
        }
    }
    false
}

/// urgent-rx-p15: verdict for a frame-less `IdentityKem`
/// Initiate deposit (glare back-deposit shape: handshake
/// only, no contact frame). `Hold` = do not process the
/// handshake, do not record the deposit processed; retry
/// with backoff so a later accept/outgoing request (or
/// unblock/re-verify) revives the same republished deposit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FramelessInitiateGate {
    /// Consent state allows installing the session.
    Process,
    /// No consent surface exists for this peer: hold.
    Hold,
}

/// urgent-rx-p15: pure consent-state core. A frame-less
/// Initiate is legitimate only as glare/continuation of a
/// relationship we already started or accepted
/// (`PendingOutgoing | Accepted`, same set as
/// `glare_contact_frame_allowed`). Anyone holding our
/// public identity KEM key can seal an Initiate, so
/// `PendingIncoming` (not yet accepted — accept is the
/// consent), `Declined`, `Blocked` and unknown peers must
/// never silently install/overwrite a ratchet session.
/// `canonical_state` is the contact-book state under the
/// canonical identity, `raw_state` under the presented
/// device id; canonical wins when present (mirrors
/// `level()`), raw is the fallback for entries keyed by
/// device id.
#[must_use]
pub fn frameless_initiate_consent(
    canonical_state: Option<ContactState>,
    raw_state: Option<ContactState>,
) -> FramelessInitiateGate {
    if matches!(
        canonical_state.or(raw_state),
        Some(ContactState::PendingOutgoing | ContactState::Accepted)
    ) {
        FramelessInitiateGate::Process
    } else {
        FramelessInitiateGate::Hold
    }
}

/// urgent-rx-p15: app gate for a frame-less Initiate from
/// `peer_id`. Canonicalises via
/// `session.canonical_identity`, reads the contact book
/// canonical-or-raw, and additionally holds revoked/
/// banned devices and Changed/Blocked identities even
/// when the contact state alone would process (defence in
/// depth alongside `admit_contact_request`, which the
/// caller must still run for both framed and frame-less
/// deposits).
#[must_use]
pub fn frameless_initiate_gate(state: &AppState, peer_id: &str) -> FramelessInitiateGate {
    // slice4: revoked/banned/credential-expired/cache-
    // revoked all hold (inbound_device_banned is the one
    // device-level check; gate_open covers Changed/Blocked).
    if inbound_device_banned(state, peer_id) || !gate_open(state, peer_id) {
        return FramelessInitiateGate::Hold;
    }
    let identity = canonical(state, peer_id);
    let (canonical_state, raw_state) = state.contact_book.lock().map_or((None, None), |book| {
        (book.state(&identity), book.state(peer_id))
    });
    frameless_initiate_consent(canonical_state, raw_state)
}

/// Connection-ready re-check: re-run the ban/trust verdict
/// when a connection becomes ready (and at first frame),
/// because a ban/revocation may have landed while the dial
/// was in flight. False = drop, do not process frames.
#[must_use]
pub fn connection_ready_recheck(state: &AppState, peer_id: &str) -> bool {
    // The node-trust verdict is Banned exactly when
    // inbound_device_banned holds or the level is Blocked,
    // and inbound_device_banned already covers blocked
    // identity/device facts — one check, not two book
    // loads per frame.
    !inbound_device_banned(state, peer_id) && level(state, peer_id) != TrustLevel::Blocked
}

/// Group-member identity-change gating for inbound group
/// frames and group fan-out.
#[must_use]
pub fn group_member_allowed(state: &AppState, peer_id: &str) -> bool {
    if is_blocked(state, peer_id) {
        return false;
    }
    let identity = canonical(state, peer_id);
    // Derived level (safety alert / contact book) gates even
    // when the persisted record has not caught up.
    if matches!(
        level(state, peer_id),
        TrustLevel::Changed | TrustLevel::Blocked
    ) {
        return false;
    }
    load_book(state).group_member_gate(&identity, peer_id, now_millis()) == GroupMemberGate::Allow
}

/// [`group_member_allowed`] for many members from one
/// snapshot: group fan-out previously reloaded the trust
/// book, safety alerts and contact rows per member (twice:
/// `level` + `load_book`). Same verdicts, one load.
#[must_use]
pub fn group_members_allowed(
    state: &AppState,
    peer_ids: &[String],
) -> std::collections::HashMap<String, bool> {
    let snapshot = LevelSnapshot::load_all(state);
    let now = now_millis();
    peer_ids
        .iter()
        .map(|peer_id| {
            let identity = canonical(state, peer_id);
            let level = level_and_contact_state_from(state, peer_id, &identity, &snapshot).0;
            let allowed = !matches!(level, TrustLevel::Changed | TrustLevel::Blocked)
                && snapshot.book.group_member_gate(&identity, peer_id, now)
                    == GroupMemberGate::Allow;
            (peer_id.clone(), allowed)
        })
        .collect()
}

/// Mandatory fetch-verify before peer device fan-out.
/// Returns the targets cleared for a copy: with a fresh
/// verified revocation list, revoked devices are filtered;
/// without one, only the primary target clears (fail
/// honest — no copy to a possibly-revoked secondary on
/// stale facts) and a background fetch-verify starts so
/// the next send is fully informed. Peers whose identity
/// was never exchanged cannot be verified: primary only.
#[must_use]
pub fn fanout_targets_checked(
    state: &AppState,
    peer_id: &str,
    targets: Vec<String>,
) -> Vec<String> {
    // slice4: trust-book facts filter FIRST, cache second.
    // Cache-only fan-out let a fresh verified-absence (or
    // older-list) cache clear a device the book already
    // tombstoned via membership/sync, and never checked
    // credential expiry or a revoked primary target.
    let identity = canonical(state, peer_id);
    let book = load_book(state);
    let now = now_millis();
    let mut targets: Vec<String> = targets
        .into_iter()
        .filter(|target| {
            let allowed = book.device_fanout_allowed(&identity, target, now);
            if !allowed {
                info!(
                    "fan-out to {peer_id}: device {target} filtered by trust book (revoked/banned/credential-expired)"
                );
            }
            allowed
        })
        .collect();
    {
        let mut seen = std::collections::BTreeSet::new();
        targets.retain(|target| seen.insert(target.clone()));
    }
    let secondaries: Vec<String> = targets.iter().filter(|t| *t != peer_id).cloned().collect();
    if secondaries.is_empty() {
        return targets;
    }
    // Primary copy only, and only if a primary target
    // cleared the book filter above.
    let primary_only = |targets: &[String]| primary_only_target(peer_id, &identity, targets);
    // Resolve through the signed-list alias: fan-out may be
    // addressed to a linked device, but the revocation list
    // is signed by (and keyed to) the identity.
    let Some(public) = state
        .peer_public_identity(&identity)
        .or_else(|| state.peer_public_identity(peer_id))
    else {
        warn!("fan-out to {peer_id} devices held: identity not exchanged, revocation unverifiable");
        return primary_only(&targets);
    };
    let fingerprint = public.fingerprint();
    let cache = load_cache(state);
    match cache.fanout_decision(&fingerprint, &targets, now) {
        FanoutDecision::Allow {
            targets: allowed,
            revoked_filtered,
        } => {
            if !revoked_filtered.is_empty() {
                info!(
                    "fan-out to {peer_id}: revoked device(s) filtered: {}",
                    revoked_filtered.join(",")
                );
            }
            allowed
        }
        FanoutDecision::NeedsFetch => {
            info!(
                "fan-out to {peer_id} secondary devices held pending revocation fetch-verify (primary copy only)"
            );
            spawn_revocation_fetch(&identity);
            primary_only(&targets)
        }
    }
}

/// slice4: the one target cleared when fan-out is held
/// pending fetch-verify: the canonical primary if it
/// cleared the book filter, else the addressed peer if
/// it cleared, else nobody. (Addressed-to-tablet sends
/// previously returned the filtered-out tablet and lost
/// the primary copy too.)
fn primary_only_target(peer_id: &str, identity: &str, targets: &[String]) -> Vec<String> {
    if targets.iter().any(|t| t == identity) {
        vec![identity.to_string()]
    } else if targets.iter().any(|t| t == peer_id) {
        vec![peer_id.to_string()]
    } else {
        Vec::new()
    }
}

fn spawn_revocation_fetch(peer_id: &str) {
    let Some(state) = registered_state() else {
        return;
    };
    // slice4: dedup/fetch by canonical identity — callers
    // pass both device ids (tick warm) and identity ids
    // (fan-out), which previously double-fetched and could
    // miss the exchanged identity entirely.
    let peer_id = canonical(&state, peer_id);
    {
        let in_flight =
            FETCH_IN_FLIGHT.get_or_init(|| Mutex::new(std::collections::BTreeSet::default()));
        let Ok(mut guard) = in_flight.lock() else {
            return;
        };
        if !guard.insert(peer_id.clone()) {
            return;
        }
    }
    let runtime = state.runtime.handle().clone();
    runtime.spawn(async move {
        fetch_and_apply_revocation(&state, &peer_id).await;
        if let Some(in_flight) = FETCH_IN_FLIGHT.get()
            && let Ok(mut guard) = in_flight.lock()
        {
            guard.remove(&peer_id);
        }
    });
}

/// Fetch + verify one peer's revocation list and apply it:
/// cache the verified outcome (list or verified absence),
/// tombstone revoked devices in the trust book. Invalid /
/// timed-out outcomes cache nothing and authorise nothing.
pub async fn fetch_and_apply_revocation(state: &Arc<AppState>, peer_id: &str) {
    let Some(dht) = crate::rendezvous_app::dht_client(state) else {
        return;
    };
    let identity = canonical(state, peer_id);
    // slice4: canonical-or-raw identity lookup (tick warm
    // passes accepted device ids; the exchanged identity
    // is keyed by the primary).
    let Some(public) = state
        .peer_public_identity(&identity)
        .or_else(|| state.peer_public_identity(peer_id))
    else {
        warn!("revocation fetch for {peer_id} skipped: identity not exchanged");
        return;
    };
    let Ok(verifying) = aether_crypto::sig::HybridVerifyingKey::from_bytes(&public.signing_public)
    else {
        return;
    };
    let fingerprint = public.fingerprint();
    let now = now_millis();
    match aether_messaging::revocation_dht::fetch_revocation_list(
        &dht,
        &fingerprint,
        &verifying,
        now,
        Duration::from_secs(4),
    )
    .await
    {
        Ok(RevocationFetch::Found(list)) => {
            let mut book = load_book(state);
            let outcome = book.apply_revocation_list(&identity, list.seq, &list.pairs(), now);
            save_book(state, &book);
            // slice4 R1 P0-3: never cache-downgrade.
            if !matches!(
                outcome,
                aether_messaging::trust::RevocationOutcome::RejectedInvalid
            ) {
                let mut cache = load_cache(state);
                if cache.record(&fingerprint, Some(list), now) {
                    save_cache(state, &cache);
                } else {
                    warn!("revocation cache rollback refused for {peer_id}");
                }
            }
            info!("revocation list for {peer_id} verified and applied: {outcome:?}");
            // slice4: dial-accept cache must learn the new
            // tombstones now, not at the next unrelated
            // refresh event.
            crate::refresh_inbound_trust_cache(state);
        }
        Ok(RevocationFetch::NotFound) => {
            let mut cache = load_cache(state);
            // slice4 R1 P0-3: absence never downgrades a known list.
            if cache.record(&fingerprint, None, now) {
                save_cache(state, &cache);
            } else {
                warn!("revocation NotFound for {peer_id} ignored: a list is already known");
            }
        }
        Ok(RevocationFetch::Equivocated { seq, revoked }) => {
            // slice4: neither equivocated list is cached or
            // applied as a list (fan-out stays held), but
            // every device either owner-signed copy revokes
            // tombstones now, so inbound/fan-out book checks
            // fail closed until a higher seq resolves it.
            warn!(
                "revocation list for {peer_id} equivocated at seq {seq}; tombstoning {} device(s) from the union, fan-out stays held",
                revoked.len()
            );
            with_book(state, |book| {
                for entry in &revoked {
                    book.record_revoked_device(
                        &identity,
                        &entry.device_id,
                        seq,
                        if entry.revoked_at_millis == 0 {
                            now
                        } else {
                            entry.revoked_at_millis
                        },
                        now,
                    );
                }
            });
            crate::refresh_inbound_trust_cache(state);
        }
        Ok(RevocationFetch::Invalid) => {
            // Includes equal-seq equivocation across epochs:
            // neither copy is cached/applied, fan-out stays
            // primary-only until a higher seq resolves it.
            warn!(
                "revocation list for {peer_id} present but invalid/equivocated; fan-out stays held"
            );
        }
        Ok(RevocationFetch::TimedOut) => {
            warn!("revocation fetch for {peer_id} timed out; fan-out stays held");
        }
        Err(e) => warn!("revocation fetch for {peer_id} failed: {e}"),
    }
}

/// slice1 (R1 P0-6, coordinate slice4): revocation
/// publish decision. Hidden: only a *known* change since
/// the last stored publish (new revocation) may publish;
/// unknown-at-startup / unchanged refresh is gated, so
/// hidden startup leaks nothing. Visible: always allowed.
fn revocation_publish_kind(
    hidden: bool,
    digest: &str,
    last_published_digest: Option<&str>,
    has_revoked_entries: bool,
) -> Option<aether_p2p::PublishKind> {
    let kind = match last_published_digest {
        Some(last) if last != digest => aether_p2p::PublishKind::Change,
        Some(_) => aether_p2p::PublishKind::Refresh,
        // slice4: hidden + never published + a real revoked
        // entry is a known safety change (unlink while
        // hidden), not startup noise — suppressing it left
        // peers trusting the revoked device indefinitely.
        // Only the empty-list startup publish is gated.
        None if hidden && !has_revoked_entries => return None,
        None => aether_p2p::PublishKind::Change,
    };
    aether_p2p::hidden_publish_allowed(hidden, aether_p2p::DhtValueClass::DeviceRevocation, kind)
        .then_some(kind)
}

/// slice4: publish-attempt throttle. A known change
/// retries after 60 s (the immediate spawn on revocation
/// is the first attempt); unchanged refresh attempts are
/// throttled to 5 min so a hidden-gated tick cannot
/// respawn every minute.
fn publish_attempt_due(last_attempt_millis: u64, now_millis: u64, changed: bool) -> bool {
    if last_attempt_millis == 0 {
        return true;
    }
    let throttle = if changed { 60_000 } else { 5 * 60 * 1_000 };
    now_millis.saturating_sub(last_attempt_millis) >= throttle
}

/// slice4: spawn an own-revocation publish now (primary
/// check + hidden gate inside), deduped with a pending
/// re-run if a revocation lands mid-publish. This is the
/// immediate path the unlink flow was missing: previously
/// a revocation waited for the 60 s tick plus the 5 min
/// attempt throttle.
fn spawn_own_revocation_publish() {
    let Some(state) = registered_state() else {
        return;
    };
    {
        let guard = PUBLISH_STATE.get_or_init(|| Mutex::new((false, false)));
        let Ok(mut state_guard) = guard.lock() else {
            return;
        };
        if state_guard.0 {
            state_guard.1 = true;
            return;
        }
        state_guard.0 = true;
    }
    LAST_PUBLISH_ATTEMPT_MILLIS.store(now_millis(), Ordering::SeqCst);
    let runtime = state.runtime.handle().clone();
    runtime.spawn(async move {
        loop {
            publish_own_revocation(&state).await;
            let guard = PUBLISH_STATE.get_or_init(|| Mutex::new((false, false)));
            let Ok(mut state_guard) = guard.lock() else {
                return;
            };
            if state_guard.1 {
                state_guard.1 = false;
                LAST_PUBLISH_ATTEMPT_MILLIS.store(now_millis(), Ordering::SeqCst);
                continue;
            }
            state_guard.0 = false;
            return;
        }
    });
}

const APP_STATE_REVOCATION_PUBLISHED: &str = "revocation_last_published";

fn revocation_digest(seq: u64, entries: &[RevokedEntry]) -> String {
    let mut sorted: Vec<String> = entries
        .iter()
        .map(|e| format!("{}:{}", e.device_id, e.revoked_at_millis))
        .collect();
    sorted.sort();
    aether_crypto::blake3_hex(format!("{seq}|{}", sorted.join(",")).as_bytes())
}

/// slice4 R1 P1-4: dedicated monotonic revocation sequence,
/// persisted independently of the device-list sequence.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct OwnRevocationState {
    seq: u64,
    content_hash: String,
}

const OWN_REVOCATION_STATE_KEY: &str = "own_revocation_seq_v1";

fn load_own_revocation_state(state: &AppState) -> OwnRevocationState {
    state
        .store
        .get_app_state::<OwnRevocationState>(OWN_REVOCATION_STATE_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// slice4: pure own-revocation entry union. Trust-book
/// tombstones keep their real timestamp; a linked-only
/// revocation (only a list seq was stored) or a zero
/// timestamp is stamped at materialisation time — never
/// published as `revoked_at = 0`. Empty ids and currently
/// linked (re-linked) devices are excluded.
fn merge_own_revocation_entries(
    trust_tombstones: &BTreeMap<String, u64>,
    linked_revoked: &std::collections::BTreeSet<String>,
    current_devices: &std::collections::BTreeSet<String>,
    now_millis: u64,
) -> Vec<RevokedEntry> {
    let mut by_id: BTreeMap<String, u64> = BTreeMap::new();
    for (device_id, revoked_at) in trust_tombstones {
        by_id.insert(
            device_id.clone(),
            if *revoked_at == 0 {
                now_millis
            } else {
                *revoked_at
            },
        );
    }
    for device_id in linked_revoked {
        by_id.entry(device_id.clone()).or_insert(now_millis);
    }
    by_id.retain(|device_id, _| !device_id.is_empty() && !current_devices.contains(device_id));
    by_id
        .into_iter()
        .map(|(device_id, revoked_at_millis)| RevokedEntry {
            device_id,
            revoked_at_millis,
        })
        .collect()
}

/// slice4 R1 P0-2: own revoked entries = trust-book
/// tombstones UNION `linked_revoked_devices`, excluding
/// devices currently in the signed list (re-linked).
/// Materialised timestamps are persisted back into the
/// trust book so the published content is stable across
/// calls (no per-publish timestamp churn / seq bumps).
fn own_revocation_entries(state: &AppState, now_millis: u64) -> Vec<RevokedEntry> {
    let current: std::collections::BTreeSet<String> = crate::linked_devices_app::load_book(state)
        .map_or_default(|book| {
            book.list
                .devices
                .iter()
                .map(|d| d.device_id.clone())
                .collect()
        });
    let trust_tombstones: BTreeMap<String, u64> = load_book(state)
        .get(&state.local_peer_id)
        .map_or_default(|record| {
            record
                .revoked_devices
                .iter()
                .map(|(id, revoked)| (id.clone(), revoked.revoked_at_millis))
                .collect()
        });
    let linked_seqs = crate::linked_devices_app::revoked_device_seqs(state);
    let linked: std::collections::BTreeSet<String> = linked_seqs.keys().cloned().collect();
    let entries = merge_own_revocation_entries(&trust_tombstones, &linked, &current, now_millis);
    // Persist any materialised (missing/zero) timestamp.
    let materialised: Vec<(String, u64, u64)> = entries
        .iter()
        .filter(|entry| trust_tombstones.get(&entry.device_id) != Some(&entry.revoked_at_millis))
        .map(|entry| {
            (
                entry.device_id.clone(),
                linked_seqs.get(&entry.device_id).copied().unwrap_or(0),
                entry.revoked_at_millis,
            )
        })
        .collect();
    if !materialised.is_empty() {
        with_book(state, |book| {
            for (device_id, seq, revoked_at) in &materialised {
                book.record_revoked_device(
                    &state.local_peer_id,
                    device_id,
                    *seq,
                    *revoked_at,
                    now_millis,
                );
            }
        });
    }
    entries
}

fn entries_hash(entries: &[RevokedEntry]) -> String {
    let pairs: Vec<(String, u64)> = entries
        .iter()
        .map(|e| (e.device_id.clone(), e.revoked_at_millis))
        .collect();
    aether_messaging::trust::revocation_content_hash(&pairs)
}

/// Dedicated seq for `entries`: bumps (and persists) only
/// when content changed; retries reuse the seq.
fn own_revocation_seq(state: &AppState, entries: &[RevokedEntry]) -> u64 {
    let hash = entries_hash(entries);
    let mut stored = load_own_revocation_state(state);
    if stored.content_hash != hash {
        stored.seq = stored.seq.saturating_add(1).max(1);
        stored.content_hash = hash;
        if let Err(e) = state.store.put_app_state(OWN_REVOCATION_STATE_KEY, &stored) {
            warn!("could not persist own revocation seq: {e}");
        }
    }
    stored.seq.max(1)
}

/// Publish our own revocation list (primary only): entry
/// union above, dedicated monotonic sequence, hidden gate
/// (Change allowed / Refresh gated), refresh cadence from
/// the `DeviceRevocation` value policy.
async fn publish_own_revocation(state: &Arc<AppState>) {
    let Some(book) = crate::linked_devices_app::load_book(state) else {
        return;
    };
    if !book
        .list
        .devices
        .iter()
        .any(|d| d.primary && d.device_id == state.local_peer_id)
    {
        return;
    }
    let Some(dht) = crate::rendezvous_app::dht_client(state) else {
        return;
    };
    let Ok(identity) = state.identity.identity() else {
        return;
    };
    let now = now_millis();
    let entries = own_revocation_entries(state, now);
    let seq = own_revocation_seq(state, &entries);
    // slice1 (R1 P0-6): hidden gate + live recheck
    // immediately before publish.
    let digest = revocation_digest(seq, &entries);
    let last_published = state
        .store
        .get_app_state::<(String, u64)>(APP_STATE_REVOCATION_PUBLISHED)
        .ok()
        .flatten();
    let Some(kind) = revocation_publish_kind(
        crate::contact_presence::hidden_presence(state),
        &digest,
        last_published.as_ref().map(|(d, _)| d.as_str()),
        !entries.is_empty(),
    ) else {
        return;
    };
    // slice4 R1 P0-6b: refresh cadence from the
    // DeviceRevocation DhtValueClass policy; Change forces.
    let last_publish_millis = last_published.as_ref().map_or(0, |(_, at)| *at);
    if !aether_p2p::DhtValueClass::DeviceRevocation
        .policy()
        .refresh_due(
            last_publish_millis,
            now,
            kind == aether_p2p::PublishKind::Change,
        )
    {
        return;
    }
    match aether_messaging::revocation_dht::publish_revocation_list(
        &dht, &identity, seq, &entries, now,
    )
    .await
    {
        Ok(receipt) if receipt.stored_at > 0 => {
            LAST_PUBLISH_MILLIS.store(now, Ordering::SeqCst);
            // slice1: persist digest+millis so hidden
            // startup knows this list is already out.
            if let Err(e) = state
                .store
                .put_app_state(APP_STATE_REVOCATION_PUBLISHED, &(digest, now))
            {
                warn!("persist revocation publish state failed: {e}");
            }
            info!(
                "revocation list seq {seq} published ({} entries)",
                entries.len()
            );
        }
        Ok(_) => warn!("revocation list stored nowhere; will retry"),
        Err(e) => warn!("revocation list publish failed: {e}"),
    }
}

/// Record an own-device revocation locally (primary unlink
/// path / UI) so the next publish carries it and inbound
/// frames from that device drop immediately.
pub fn note_own_device_revoked(state: &AppState, device_id: &str) {
    // urgent-rx-p15-wire: empty id would poison every
    // subsequent apply/publish of the whole list.
    if device_id.is_empty() {
        warn!("note_own_device_revoked refused empty device id");
        return;
    }
    // slice4 R1 P0-2/P1-4: full entry union + this device,
    // dedicated seq bumped per content change.
    let now = now_millis();
    let mut entries = own_revocation_entries(state, now);
    // Already revoked with a real timestamp: keep it, so a
    // duplicate note does not churn content/seq.
    if !entries.iter().any(|e| e.device_id == device_id) {
        entries.push(RevokedEntry {
            device_id: device_id.to_string(),
            revoked_at_millis: now,
        });
    }
    let seq = own_revocation_seq(state, &entries);
    let pairs: Vec<(String, u64)> = entries
        .iter()
        .map(|e| (e.device_id.clone(), e.revoked_at_millis))
        .collect();
    with_book(state, |book| {
        book.apply_revocation_list(&state.local_peer_id, seq, &pairs, now);
    });
    LAST_PUBLISH_MILLIS.store(0, Ordering::SeqCst);
    // slice2: revoked own device refused at accept at once.
    crate::refresh_inbound_trust_cache(state);
    // slice4: publish NOW (primary/hidden checks inside),
    // not at the next 60 s tick + 5 min attempt throttle.
    spawn_own_revocation_publish();
}

// --- Device credentials: issue + primary re-sign renewal ---

fn load_credentials(state: &AppState) -> BTreeMap<String, DeviceCredential> {
    state
        .store
        .get_app_state::<BTreeMap<String, DeviceCredential>>(CREDENTIALS_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_credentials(state: &AppState, credentials: &BTreeMap<String, DeviceCredential>) {
    if let Err(e) = state.store.put_app_state(CREDENTIALS_KEY, credentials) {
        warn!("could not persist device credentials: {e}");
    }
}

/// Issue/renew credentials for every device in our signed
/// list (primary only — only the identity holder can sign).
/// A credential inside its renewal window (or expired, or
/// missing) is re-signed with a fresh window; a valid one
/// is left alone. Returns how many were (re-)signed.
pub fn renew_due_credentials(state: &AppState) -> usize {
    let Some(book) = crate::linked_devices_app::load_book(state) else {
        return 0;
    };
    if !book
        .list
        .devices
        .iter()
        .any(|d| d.primary && d.device_id == state.local_peer_id)
    {
        return 0;
    }
    let Ok(identity) = state.identity.identity() else {
        return 0;
    };
    let now = now_millis();
    let mut credentials = load_credentials(state);
    let mut renewed = 0;
    for device in &book.list.devices {
        let due = credentials
            .get(&device.device_id)
            .is_none_or(|cred| cred.status(now) != CredentialStatus::Valid);
        if !due {
            continue;
        }
        let fresh = match credentials.get(&device.device_id) {
            Some(existing) => existing.renew(&identity, book.list.seq, now),
            None => DeviceCredential::issue(
                &identity,
                &device.device_id,
                &device.fingerprint,
                book.list.seq,
                now,
            ),
        };
        if let Some(credential) = fresh {
            with_book(state, |trust| {
                trust.note_device_credential(
                    &state.local_peer_id,
                    &device.device_id,
                    credential.window(),
                    now,
                );
            });
            credentials.insert(device.device_id.clone(), credential);
            renewed += 1;
        }
    }
    // Credentials for devices no longer in the list are
    // dropped: renewal must never resurrect a revoked device.
    let held_before = credentials.len();
    credentials.retain(|device_id, _| book.list.devices.iter().any(|d| &d.device_id == device_id));
    // slice4: persist retain-drops too — a revoked device's
    // credential must not survive on disk (and be
    // redistributed) just because nothing renewed.
    if renewed > 0 || credentials.len() != held_before {
        save_credentials(state, &credentials);
        info!("device credentials renewed for {renewed} device(s)");
    }
    if renewed > 0 {
        // slice4 R1 P1-5: distribute, don't keep local-only.
        // The tick also flushes the distribution queue, so
        // offline targets / new contacts are retried even
        // when nothing renewed.
        distribute_credentials(state);
    }
    renewed
}

// Own-device trust sync domain: slice5 path only
// (linked_devices_app::sync_trust_to_own_devices ->
// LinkedDeviceFrame::SyncTrust, per-sender replay guard +
// sync dial discipline). The earlier slice4 custom-frame
// transport (TRUST_SYNC_KIND) duplicated it without a
// replay guard and is retired; the feature is preserved
// via the slice5 path, snapshot format unchanged.

/// Periodic trust maintenance (throttled, called from the
/// chat refresh): renew due credentials, publish our
/// revocation list when due, warm the revocation cache for
/// accepted peers so fan-out rarely waits, prune cache.
pub fn tick(state: &AppState) {
    let now = now_millis();
    let last = LAST_TICK_MILLIS.load(Ordering::SeqCst);
    if last != 0 && now.saturating_sub(last) < 60_000 {
        return;
    }
    LAST_TICK_MILLIS.store(now, Ordering::SeqCst);
    renew_due_credentials(state);
    // slice4: flush/retry the credential distribution
    // queue every tick (new contacts, previously offline
    // targets); delivered markers prevent re-send spam.
    distribute_credentials(state);
    // slice4: a credential window crossing expiry since
    // the last tick must reach the dial-accept cache.
    {
        let book = load_book(state);
        let crossed = book.records().any(|record| {
            record.device_credentials.iter().any(|(device_id, window)| {
                device_id != &record.identity_id
                    && window.expires_millis <= now
                    && window.expires_millis > now.saturating_sub(90_000)
            })
        });
        if crossed {
            crate::refresh_inbound_trust_cache(state);
        }
    }
    let mut cache = load_cache(state);
    cache.prune(now);
    save_cache(state, &cache);
    // Warm cache for accepted peers and group/channel
    // members with secondary devices at stake; fetch is
    // deduped and TTL-bounded.
    {
        // slice4: canonical identities, deduped — accepted
        // entries may name a linked device, whose exchanged
        // identity is keyed by the primary.
        let mut identities: BTreeMap<String, String> = BTreeMap::new();
        if let Ok(book) = state.contact_book.lock() {
            for peer_id in book.accepted_peers() {
                if peer_id == state.local_peer_id {
                    continue;
                }
                identities
                    .entry(canonical(state, &peer_id))
                    .or_insert(peer_id);
            }
        }
        // slice4: group/channel members too — their
        // revocation facts gate group fan-out/inbound, and
        // they may not be accepted 1:1 contacts.
        for conversation in state.store.list_conversations().unwrap_or_default() {
            if matches!(conversation.kind.as_str(), "group" | "channel") {
                for member in conversation.members {
                    if member != state.local_peer_id {
                        identities
                            .entry(canonical(state, &member))
                            .or_insert(member);
                    }
                }
            }
        }
        for (identity, raw_peer_id) in identities {
            let public = state
                .peer_public_identity(&identity)
                .or_else(|| state.peer_public_identity(&raw_peer_id));
            if let Some(public) = public {
                let fresh = cache
                    .get(&public.fingerprint())
                    .is_some_and(|cached| cached.is_fresh(now));
                if !fresh {
                    spawn_revocation_fetch(&identity);
                }
            }
        }
    }
    // slice4: changed = current digest differs from the
    // last *published* digest. Comparing against the seq
    // state's content hash lost the change as soon as
    // own_revocation_seq persisted it (before any publish
    // succeeded), so a failed/hidden-gated first attempt
    // was never retried as a Change.
    let entries = own_revocation_entries(state, now);
    let seq = load_own_revocation_state(state).seq.max(1);
    let digest = revocation_digest(seq, &entries);
    let last_published = state
        .store
        .get_app_state::<(String, u64)>(APP_STATE_REVOCATION_PUBLISHED)
        .ok()
        .flatten();
    let changed = match &last_published {
        Some((published_digest, _)) => *published_digest != digest,
        None => !entries.is_empty(),
    };
    let last_publish = LAST_PUBLISH_MILLIS
        .load(Ordering::SeqCst)
        .max(last_published.as_ref().map_or(0, |(_, at)| *at));
    let due = aether_p2p::DhtValueClass::DeviceRevocation
        .policy()
        .refresh_due(last_publish, now, changed);
    if due
        && publish_attempt_due(
            LAST_PUBLISH_ATTEMPT_MILLIS.load(Ordering::SeqCst),
            now,
            changed,
        )
    {
        spawn_own_revocation_publish();
    }
}

// --- Trust overview UI data ---

/// One trust overview row (label + detail), localised.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustOverviewRow {
    /// Row label.
    pub label: String,
    /// Row detail.
    pub detail: String,
}

/// Trust overview: counts per level, blocked list, revoked
/// device list. Built from real records only, all derived
/// from one full snapshot: previously every contact ran
/// [`level`] (reloading both books and re-reading contact
/// rows per contact) and every blocked/revoked row ran a
/// per-row `display_name_for` store read. Counts cover the
/// union of contact rows and trust-book identities (a
/// blocked/changed identity known only to the book was
/// listed below but missing from its own count), each
/// canonical identity counted once (book-only `Unknown`
/// records — identities merely observed, never contacts —
/// stay out of the counts); the local peer is not a
/// contact and never counts.
#[must_use]
#[expect(clippy::too_many_lines)] // one snapshot pass; splitting hurts locality
pub fn overview(
    state: &AppState,
    bn: bool,
) -> (
    Vec<TrustOverviewRow>,
    Vec<TrustOverviewRow>,
    Vec<TrustOverviewRow>,
) {
    let snapshot = LevelSnapshot::load_all(state);
    let book = &snapshot.book;
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut blocked_rows = Vec::new();
    let mut counted: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut count_identity =
        |peer_id: &str,
         count_unknown: bool,
         counts: &mut BTreeMap<&'static str, usize>,
         blocked_rows: &mut Vec<TrustOverviewRow>| {
            let identity = canonical(state, peer_id);
            if identity == state.local_peer_id || counted.contains(&identity) {
                return;
            }
            let lvl = level_and_contact_state_from(state, peer_id, &identity, &snapshot).0;
            if lvl == TrustLevel::Unknown && !count_unknown {
                return;
            }
            counted.insert(identity);
            *counts.entry(lvl.code()).or_insert(0) += 1;
            if lvl == TrustLevel::Blocked {
                blocked_rows.push(TrustOverviewRow {
                    label: snapshot.display_name(state, peer_id),
                    detail: peer_id.to_string(),
                });
            }
        };
    for peer_id in &snapshot.contact_order {
        count_identity(peer_id, true, &mut counts, &mut blocked_rows);
    }
    // Pending outgoing/incoming rows may exist only in the
    // contact book (no store contact row yet): count them.
    let mut book_only: Vec<&String> = snapshot.contact_states.keys().collect();
    book_only.sort();
    for peer_id in book_only {
        count_identity(peer_id, true, &mut counts, &mut blocked_rows);
    }
    // Identities known only to the trust book (synced from
    // an own device, or a contact row since removed).
    for record in book.records() {
        count_identity(&record.identity_id, false, &mut counts, &mut blocked_rows);
    }
    // Identities known only by a safety-change alert (no
    // contact row, no book entry, no trust record): level
    // derives Changed from the alert, but no loop above
    // ever visited them, so the overview under-counted
    // Identity changed (0 for an alert-only peer).
    let mut alert_only: Vec<&String> = snapshot.alerts.keys().collect();
    alert_only.sort();
    for peer_id in alert_only {
        count_identity(peer_id, false, &mut counts, &mut blocked_rows);
    }
    let mut overview_rows = Vec::new();
    for lvl in [
        TrustLevel::Verified,
        TrustLevel::Tofu,
        TrustLevel::Pending,
        TrustLevel::Changed,
        TrustLevel::Blocked,
        TrustLevel::Unknown,
    ] {
        overview_rows.push(TrustOverviewRow {
            label: level_label(lvl, bn).to_string(),
            detail: counts.get(lvl.code()).copied().unwrap_or(0).to_string(),
        });
    }
    let now = now_millis();
    let mut revoked_rows = Vec::new();
    for record in book.records() {
        let owner = snapshot.display_name(state, &record.identity_id);
        for (device_id, revoked) in &record.revoked_devices {
            revoked_rows.push(TrustOverviewRow {
                label: device_id.clone(),
                detail: format!("{owner} · seq {}", revoked.seq),
            });
        }
        for (device_id, banned_at) in &record.banned_devices {
            // slice4: unban tombstone supersedes the ban.
            if record
                .unbanned_devices
                .get(device_id)
                .is_some_and(|unbanned_at| unbanned_at > banned_at)
            {
                continue;
            }
            revoked_rows.push(TrustOverviewRow {
                label: device_id.clone(),
                detail: format!(
                    "{owner} · {}",
                    if bn {
                        "ব্যান করা ডিভাইস"
                    } else {
                        "banned device"
                    }
                ),
            });
        }
        // slice4: credential-expired secondary devices, EN/BN.
        for (device_id, window) in &record.device_credentials {
            if device_id != &record.identity_id
                && book.credential_expired(&record.identity_id, device_id, now)
            {
                revoked_rows.push(TrustOverviewRow {
                    label: device_id.clone(),
                    detail: format!(
                        "{owner} · {} · {}",
                        if bn {
                            "ক্রেডেনশিয়াল মেয়াদ শেষ"
                        } else {
                            "credential expired"
                        },
                        window.expires_millis
                    ),
                });
            }
        }
    }
    (overview_rows, blocked_rows, revoked_rows)
}

/// slice4: contact removal tombstone + own-device sync.
pub fn note_contact_removed_peer(state: &AppState, peer_id: &str) {
    let identity = canonical(state, peer_id);
    with_book(state, |book| {
        book.note_contact_removed(&identity, now_millis());
    });
    // slice2: removal tombstone demotes at accept at once;
    // `delete_contact_and_chat` refreshes again after the
    // contact row itself is gone.
    crate::refresh_inbound_trust_cache(state);
    crate::linked_devices_app::sync_trust_to_own_devices(state);
}

#[cfg(test)]
mod slice1_revocation_gate_tests {
    use super::revocation_publish_kind;

    #[test]
    fn hidden_revocation_startup_publishes_nothing() {
        // R1 P0-6: unknown-at-startup + unchanged refresh
        // gated while hidden; known change publishes.
        assert_eq!(revocation_publish_kind(true, "abc", None, false), None);
        assert_eq!(
            revocation_publish_kind(true, "abc", Some("abc"), true),
            None
        );
        assert_eq!(
            revocation_publish_kind(true, "def", Some("abc"), true),
            Some(aether_p2p::PublishKind::Change)
        );
        assert_eq!(
            revocation_publish_kind(false, "abc", None, false),
            Some(aether_p2p::PublishKind::Change)
        );
        assert_eq!(
            revocation_publish_kind(false, "abc", Some("abc"), false),
            Some(aether_p2p::PublishKind::Refresh)
        );
    }
}

// slice4 R1 P1-5: credential distribution + verification,
// and a real ban-device caller. Credentials are no longer
// local-only: the primary distributes each signed
// credential to own devices and accepted contacts (same
// audience as the signed device list); receivers verify
// the hybrid signature against the sender identity before
// noting the window, and device_decision_at / group gate
// enforce expiry. Ban is explicitly local-only (labelled
// in the UI): it never leaves this device except via
// own-device trust sync.

/// Custom frame kind for device credential distribution.
pub const CREDENTIAL_KIND: &str = "device_credential";

fn send_custom_to(
    state: &AppState,
    target: &str,
    frame: &aether_messaging::envelope::CustomFrame,
) -> bool {
    // slice4: report whether the node queue accepted the
    // frame; the distribution queue retries until it does.
    // (No delivery ack exists for custom frames — queued
    // to the node is the honest success boundary.)
    let Some(addr) = state.peer_addr(target) else {
        return false;
    };
    let Ok(conversation_id) = crate::open_direct_chat(state, target) else {
        return false;
    };
    state
        .node_tx
        .try_send(crate::NodeRequest::SendCustom {
            addr,
            conversation_id,
            frame: frame.clone(),
        })
        .is_ok()
}

/// slice4: one queued credential distribution.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct PendingCredential {
    target: String,
    device_id: String,
    expires_millis: u64,
}

/// slice4: persistent credential-distribution queue.
/// Previously distribution ran only when a credential
/// renewed and silently dropped offline targets, so a
/// peer offline at renewal (or accepted afterwards) never
/// learned the window and expiry enforcement had nothing
/// to enforce. Pending work retries every tick until the
/// node queue accepts it; delivered markers (per target +
/// device + expiry) prevent per-tick re-send spam, and a
/// renewed credential (new expiry) is new work.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct CredentialDistributionState {
    pending: Vec<PendingCredential>,
    #[serde(default)]
    delivered: std::collections::BTreeSet<String>,
}

impl CredentialDistributionState {
    fn key(target: &str, device_id: &str, expires_millis: u64) -> String {
        format!("{target}\u{0}{device_id}\u{0}{expires_millis}")
    }

    fn enqueue(&mut self, target: &str, device_id: &str, expires_millis: u64) -> bool {
        if self
            .delivered
            .contains(&Self::key(target, device_id, expires_millis))
            || self.pending.iter().any(|pending| {
                pending.target == target
                    && pending.device_id == device_id
                    && pending.expires_millis == expires_millis
            })
        {
            return false;
        }
        self.pending.push(PendingCredential {
            target: target.to_string(),
            device_id: device_id.to_string(),
            expires_millis,
        });
        true
    }

    fn mark_queued(&mut self, target: &str, device_id: &str, expires_millis: u64) -> bool {
        let before = self.pending.len();
        self.pending.retain(|pending| {
            !(pending.target == target
                && pending.device_id == device_id
                && pending.expires_millis == expires_millis)
        });
        if self.pending.len() == before {
            return false;
        }
        self.delivered
            .insert(Self::key(target, device_id, expires_millis));
        true
    }

    /// Drop pending/delivered work outside the current
    /// audience + current credentials (superseded expiry,
    /// removed contact/device). Returns whether it changed.
    fn prune(&mut self, current: &std::collections::BTreeSet<(String, String, u64)>) -> bool {
        let pending_before = self.pending.len();
        let delivered_before = self.delivered.len();
        self.pending.retain(|pending| {
            current.contains(&(
                pending.target.clone(),
                pending.device_id.clone(),
                pending.expires_millis,
            ))
        });
        let current_keys: std::collections::BTreeSet<String> = current
            .iter()
            .map(|(target, device_id, expires)| Self::key(target, device_id, *expires))
            .collect();
        self.delivered.retain(|key| current_keys.contains(key));
        self.pending.len() != pending_before || self.delivered.len() != delivered_before
    }
}

const CREDENTIAL_DISTRIBUTION_KEY: &str = "credential_distribution_v1";

fn load_distribution_state(state: &AppState) -> CredentialDistributionState {
    state
        .store
        .get_app_state::<CredentialDistributionState>(CREDENTIAL_DISTRIBUTION_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_distribution_state(state: &AppState, distribution: &CredentialDistributionState) {
    if let Err(e) = state
        .store
        .put_app_state(CREDENTIAL_DISTRIBUTION_KEY, distribution)
    {
        warn!("could not persist credential distribution queue: {e}");
    }
}

/// Distribute all held own credentials to own devices and
/// accepted contacts, via the persistent queue above.
/// Called after any (re-)issue and every trust tick.
pub fn distribute_credentials(state: &AppState) {
    if CREDENTIAL_DISTRIBUTION_IN_FLIGHT.swap(true, Ordering::SeqCst) {
        return;
    }
    distribute_credentials_inner(state);
    CREDENTIAL_DISTRIBUTION_IN_FLIGHT.store(false, Ordering::SeqCst);
}

fn distribute_credentials_inner(state: &AppState) {
    let Some(linked) = crate::linked_devices_app::load_book(state) else {
        return;
    };
    // Only credentials for devices still in the signed
    // list ever distribute (never resurrect a revoked one).
    let credentials: BTreeMap<String, DeviceCredential> = load_credentials(state)
        .into_iter()
        .filter(|(device_id, _)| {
            linked
                .list
                .devices
                .iter()
                .any(|d| &d.device_id == device_id)
        })
        .collect();
    if credentials.is_empty() {
        return;
    }
    let mut targets = crate::linked_devices_app::own_other_device_ids(state);
    // Snapshot the accepted peers and drop the contact-book
    // lock before deriving levels: `level()` (and its
    // snapshot loader) locks the same non-reentrant book, so
    // calling it under this guard self-deadlocked the worker
    // while holding the book — every chat-list refresh then
    // blocked on the contact book in `row_labels`.
    let accepted_peers: Vec<String> = state
        .contact_book
        .lock()
        .map_or_default(|book| book.accepted_peers());
    let candidates: Vec<String> = accepted_peers
        .into_iter()
        .filter(|peer_id| peer_id != &state.local_peer_id && !targets.contains(peer_id))
        .collect();
    let candidate_levels = levels(state, &candidates);
    for peer_id in candidates {
        // slice4: never distribute device facts to a
        // blocked / identity-changed contact.
        if matches!(
            candidate_levels.get(&peer_id),
            Some(TrustLevel::Tofu | TrustLevel::Verified)
        ) {
            targets.push(peer_id);
        }
    }
    let current: std::collections::BTreeSet<(String, String, u64)> = targets
        .iter()
        .flat_map(|target| {
            credentials.values().map(move |credential| {
                (
                    target.clone(),
                    credential.device_id.clone(),
                    credential.expires_millis,
                )
            })
        })
        .collect();
    let mut distribution = load_distribution_state(state);
    let mut dirty = distribution.prune(&current);
    for (target, device_id, expires_millis) in &current {
        dirty |= distribution.enqueue(target, device_id, *expires_millis);
    }
    if dirty {
        save_distribution_state(state, &distribution);
    }
    // Flush pending work; failures stay queued for the
    // next tick instead of being silently dropped.
    let pending = distribution.pending.clone();
    let mut queued_any = false;
    for work in pending {
        let Some(credential) = credentials.get(&work.device_id) else {
            continue;
        };
        if credential.expires_millis != work.expires_millis {
            continue;
        }
        let Ok(payload_json) = serde_json::to_string(credential) else {
            continue;
        };
        let frame = aether_messaging::envelope::CustomFrame {
            kind: CREDENTIAL_KIND.to_string(),
            payload_json,
        };
        if send_custom_to(state, &work.target, &frame) {
            queued_any |=
                distribution.mark_queued(&work.target, &work.device_id, work.expires_millis);
        }
    }
    if queued_any {
        save_distribution_state(state, &distribution);
    }
}

/// Handle an inbound credential frame: verify against the
/// sender identity (canonical; own identity for own
/// devices), then note the window. Unverified credentials
/// change nothing.
pub fn handle_credential_frame(
    state: &AppState,
    peer_id: &str,
    custom: &aether_messaging::envelope::CustomFrame,
) -> bool {
    if custom.kind != CREDENTIAL_KIND {
        return false;
    }
    let Ok(credential) = serde_json::from_str::<DeviceCredential>(&custom.payload_json) else {
        warn!("device credential frame from {peer_id} malformed; ignored");
        return true;
    };
    let identity_id = canonical(state, peer_id);
    let own = crate::linked_devices_app::own_other_device_ids(state)
        .iter()
        .any(|id| id == peer_id);
    let public = if own {
        state
            .identity
            .identity()
            .ok()
            .map(|identity| (identity.fingerprint(), identity.signing_public()))
    } else {
        state.peer_public_identity(&identity_id).and_then(|public| {
            aether_crypto::sig::HybridVerifyingKey::from_bytes(&public.signing_public)
                .ok()
                .map(|key| (public.fingerprint(), key))
        })
    };
    let Some((fingerprint, verifying)) = public else {
        warn!("device credential from {peer_id}: sender identity unknown; ignored");
        return true;
    };
    if !credential.verify(&verifying, &fingerprint) {
        warn!("device credential from {peer_id} failed verification; ignored");
        return true;
    }
    let record_id = if own {
        state.local_peer_id.clone()
    } else {
        identity_id
    };
    with_book(state, |book| {
        book.note_device_credential(
            &record_id,
            &credential.device_id,
            credential.window(),
            now_millis(),
        );
    });
    info!(
        "device credential verified for {} (expires {})",
        credential.device_id, credential.expires_millis
    );
    // slice4: an already-expired window bans at dial
    // accept immediately, not at the next refresh event.
    crate::refresh_inbound_trust_cache(state);
    true
}

/// Ban the peer's current device locally (UI caller in the
/// safety screen). Local-only by design: frames from that
/// device drop at inbound start; the identity itself stays
/// accepted via its other devices. Syncs to own devices.
pub fn ban_device_peer(state: &AppState, peer_id: &str) -> bool {
    let identity = canonical(state, peer_id);
    let mut book = load_book(state);
    let banned = book.ban_device(&identity, peer_id, now_millis());
    if banned {
        save_book(state, &book);
        crate::linked_devices_app::sync_trust_to_own_devices(state);
        crate::refresh_inbound_trust_cache(state);
        info!("device {peer_id} banned locally (identity {identity})");
    }
    banned
}

/// slice4: lift a local device ban (counterpart of
/// `ban_device_peer`; the unban tombstone syncs to own
/// devices so a stale sync cannot resurrect the ban).
/// Owner revocation is untouched — unbanning never
/// un-revokes. Test-only until the safety screen grows an
/// unban button + strings (the ban button's static label
/// must not silently toggle).
#[cfg(test)]
pub fn unban_device_peer(state: &AppState, peer_id: &str) -> bool {
    let identity = canonical(state, peer_id);
    let mut book = load_book(state);
    let unbanned = book.unban_device(&identity, peer_id, now_millis());
    // Persist + sync even when this copy never saw the ban:
    // the tombstone stamp itself is the fact that must
    // reach own devices still carrying the ban.
    save_book(state, &book);
    crate::linked_devices_app::sync_trust_to_own_devices(state);
    crate::refresh_inbound_trust_cache(state);
    if unbanned {
        info!("device {peer_id} unbanned locally (identity {identity})");
    }
    unbanned
}

#[cfg(test)]
mod urgent_rx_p15_frameless_gate_tests {
    // urgent-rx-p15
    use super::{FramelessInitiateGate, frameless_initiate_consent};
    use aether_messaging::contact::ContactState;

    #[test]
    fn frameless_consent_pending_outgoing_and_accepted_pass() {
        // Legit glare recipient shapes only.
        assert_eq!(
            frameless_initiate_consent(Some(ContactState::PendingOutgoing), None),
            FramelessInitiateGate::Process
        );
        assert_eq!(
            frameless_initiate_consent(Some(ContactState::Accepted), None),
            FramelessInitiateGate::Process
        );
    }

    #[test]
    fn frameless_consent_everything_else_holds() {
        for state in [
            Some(ContactState::PendingIncoming),
            Some(ContactState::Declined),
            Some(ContactState::Blocked),
            None,
        ] {
            assert_eq!(
                frameless_initiate_consent(state, None),
                FramelessInitiateGate::Hold,
                "frame-less Initiate from {state:?} must hold, not install a session"
            );
        }
    }

    #[test]
    fn frameless_consent_sibling_device_canonical_passes() {
        // Entry lives under the canonical identity; the
        // sending sibling device has no raw entry.
        assert_eq!(
            frameless_initiate_consent(Some(ContactState::Accepted), None),
            FramelessInitiateGate::Process
        );
        // Entry lives under the raw device id only.
        assert_eq!(
            frameless_initiate_consent(None, Some(ContactState::PendingOutgoing)),
            FramelessInitiateGate::Process
        );
        // Canonical state wins over a stale raw entry: a
        // declined identity is not revived by its device row.
        assert_eq!(
            frameless_initiate_consent(Some(ContactState::Declined), Some(ContactState::Accepted)),
            FramelessInitiateGate::Hold
        );
    }
}

#[cfg(test)]
mod slice4_completion_tests {
    use super::{
        CredentialDistributionState, merge_own_revocation_entries, publish_attempt_due,
        revocation_publish_kind,
    };
    use aether_messaging::revocation_dht::RevokedEntry;
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn slice4_hidden_known_revocation_publishes_even_if_never_published() {
        // Hidden + no last-published digest + a real revoked
        // entry is a known safety change, not startup noise:
        // suppressing it leaves peers trusting the device.
        assert_eq!(
            revocation_publish_kind(true, "abc", None, true),
            Some(aether_p2p::PublishKind::Change)
        );
        // Hidden + nothing revoked + never published: still
        // suppressed (pure presence leak, no safety fact).
        assert_eq!(revocation_publish_kind(true, "abc", None, false), None);
        assert_eq!(
            revocation_publish_kind(true, "abc", Some("abc"), true),
            None,
            "unchanged refresh stays gated while hidden"
        );
    }

    #[test]
    fn slice4_publish_attempt_change_bypasses_five_minute_throttle() {
        assert!(publish_attempt_due(0, 1_000, false));
        assert!(!publish_attempt_due(1_000, 61_000, false));
        assert!(
            publish_attempt_due(1_000, 61_000, true),
            "change: 60s retry"
        );
        assert!(!publish_attempt_due(1_000, 30_000, true));
        assert!(publish_attempt_due(1_000, 1_000 + 5 * 60_000, false));
    }

    #[test]
    fn slice4_linked_only_revocation_gets_real_timestamp() {
        let trust: BTreeMap<String, u64> = BTreeMap::from([("old-phone".to_string(), 4_000_u64)]);
        let linked: BTreeSet<String> =
            BTreeSet::from(["old-phone".into(), "tablet".into(), String::new()]);
        let current: BTreeSet<String> = BTreeSet::from(["me".into()]);
        let entries = merge_own_revocation_entries(&trust, &linked, &current, 9_000);
        assert_eq!(
            entries,
            vec![
                RevokedEntry {
                    device_id: "old-phone".into(),
                    revoked_at_millis: 4_000
                },
                RevokedEntry {
                    device_id: "tablet".into(),
                    revoked_at_millis: 9_000
                },
            ],
            "linked-only entry stamped at materialisation, never 0"
        );
        // A trust tombstone stamped 0 is repaired the same way;
        // a re-linked (current) device is excluded.
        let trust_zero: BTreeMap<String, u64> =
            [("tablet".to_string(), 0_u64), ("me".to_string(), 1_000)]
                .into_iter()
                .collect();
        let entries = merge_own_revocation_entries(&trust_zero, &BTreeSet::new(), &current, 9_500);
        assert_eq!(
            entries,
            vec![RevokedEntry {
                device_id: "tablet".into(),
                revoked_at_millis: 9_500
            }]
        );
    }

    #[test]
    fn slice4_credential_distribution_queue_retries_until_queued() {
        let mut state = CredentialDistributionState::default();
        // Enqueue is idempotent and delivered work is not
        // re-enqueued (no per-tick spam to every contact).
        assert!(state.enqueue("alice", "tablet", 100_000));
        assert!(!state.enqueue("alice", "tablet", 100_000));
        assert!(state.enqueue("bob", "tablet", 100_000));
        // Alice offline: stays pending. Bob queued: delivered.
        assert!(state.mark_queued("bob", "tablet", 100_000));
        assert_eq!(state.pending.len(), 1);
        assert!(!state.enqueue("bob", "tablet", 100_000));
        // Renewed credential (new expiry) is new work for both.
        assert!(state.enqueue("bob", "tablet", 200_000));
        // Pruning to the current audience/credentials drops
        // superseded pending + delivered markers.
        let current: BTreeSet<(String, String, u64)> = [
            ("alice".into(), "tablet".into(), 200_000),
            ("bob".into(), "tablet".into(), 200_000),
        ]
        .into_iter()
        .collect();
        state.prune(&current);
        assert!(state.pending.iter().all(|p| p.expires_millis == 200_000));
        assert!(state.enqueue("alice", "tablet", 200_000));
    }

    #[test]
    fn slice4_fanout_primary_only_prefers_cleared_primary() {
        use super::primary_only_target;
        // Addressed to the tablet, tablet filtered out by
        // the book: the cleared primary still gets its copy.
        assert_eq!(
            primary_only_target("tablet", "bob", &["bob".to_string()]),
            vec!["bob".to_string()]
        );
        assert_eq!(
            primary_only_target("bob", "bob", &["bob".to_string(), "tablet".to_string()]),
            vec!["bob".to_string()]
        );
        assert_eq!(primary_only_target("tablet", "bob", &[]).len(), 0);
    }
}

#[cfg(test)]
mod unban_device_peer_tests {
    use super::{ban_device_peer, load_book, unban_device_peer};
    use crate::tests::{temp_dir, test_state};

    #[test]
    fn unban_device_peer_lifts_ban_and_stamps_tombstone() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer = "peer-device-1";
        assert!(ban_device_peer(&state, peer));
        assert!(
            load_book(&state)
                .records()
                .any(|record| record.banned_devices.contains_key(peer)),
            "ban persisted in the trust book"
        );
        assert!(unban_device_peer(&state, peer));
        let book = load_book(&state);
        assert!(
            book.records()
                .all(|record| !record.banned_devices.contains_key(peer)),
            "ban lifted"
        );
        assert!(
            book.records()
                .any(|record| record.unbanned_devices.contains_key(peer)),
            "unban tombstone stamped so a stale own-device sync cannot resurrect the ban"
        );
        // Second unban: nothing left to lift, tombstone stays.
        assert!(!unban_device_peer(&state, peer));
        assert!(
            load_book(&state)
                .records()
                .any(|record| record.unbanned_devices.contains_key(peer))
        );
    }
}

#[cfg(test)]
mod row_labels_snapshot_tests {
    use super::{
        directional_label, level, note_blocked, note_pending, overview, row_label, row_labels,
    };
    use crate::tests::{temp_dir, test_state};
    use aether_messaging::contact::{ContactAction, ContactFrame, ContactState};
    use aether_messaging::trust::TrustLevel;

    // ANR slice A replay: the snapshot labels the chat list
    // paints must equal the per-row derivation they replaced,
    // for every level the first frame can show.
    // Seed one peer per first-frame level (blocked,
    // verified, changed, pending both ways, recorded).
    fn seed_row_label_peers(state: &crate::AppState) {
        let contact =
            |peer_id: &str, blocked: bool, verified: bool| aether_store::records::ContactRecord {
                peer_id: peer_id.to_string(),
                display_name: peer_id.to_string(),
                safety_number: None,
                verified,
                blocked,
                push_endpoint: None,
                created_millis: 1,
            };
        state
            .store
            .put_contact(&contact("blocked-peer", true, false))
            .unwrap();
        state
            .store
            .put_contact(&contact("verified-peer", false, true))
            .unwrap();
        // Accepted safety-change alert => Changed, fail-closed.
        assert!(crate::safety_change_app::record_alert(
            &state.store,
            crate::safety_change_app::SafetyChangeAlert {
                peer_id: "changed-peer".to_string(),
                old_safety_number: "111".to_string(),
                new_safety_number: "222".to_string(),
                was_verified: true,
                kind: crate::safety_change_app::SafetyChangeKind::Accepted,
                signed_rotation: false,
                detected_millis: 2,
            },
        ));
        // Pending in both directions, plus a trust-record-only
        // Pending with no contact-book direction.
        {
            let mut book = state.contact_book.lock().unwrap();
            book.request(&state.local_peer_id, "outgoing-peer", None, None)
                .unwrap();
            let _ = book.apply_remote_frame(
                "incoming-peer",
                &ContactFrame {
                    action: ContactAction::Request,
                    request_id: uuid::Uuid::now_v7(),
                    peer_id: "incoming-peer".to_string(),
                    conversation_id: uuid::Uuid::now_v7(),
                    display_name: None,
                    greeting: None,
                    created_millis: 3,
                    crossed_request_id: None,
                    crossed_conversation_id: None,
                },
            );
            assert_eq!(
                book.state("outgoing-peer"),
                Some(ContactState::PendingOutgoing)
            );
            assert_eq!(
                book.state("incoming-peer"),
                Some(ContactState::PendingIncoming)
            );
        }
        note_pending(state, "recorded-peer");
    }

    #[test]
    fn row_labels_match_per_row_labels() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        seed_row_label_peers(&state);
        let peers: Vec<String> = [
            "unknown-peer",
            "blocked-peer",
            "verified-peer",
            "changed-peer",
            "outgoing-peer",
            "incoming-peer",
            "recorded-peer",
            "",
            state.local_peer_id.as_str(),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        for bn in [false, true] {
            let snapshot = row_labels(&state, &peers, bn);
            for peer in &peers {
                assert_eq!(
                    snapshot.get(peer).map(String::as_str),
                    Some(row_label(&state, peer, bn).as_str()),
                    "peer {peer} bn={bn}"
                );
            }
        }
        assert_eq!(row_labels(&state, &peers, false)["blocked-peer"], "Blocked");
        assert_eq!(
            row_labels(&state, &peers, false)["changed-peer"],
            "Identity changed"
        );
        // Directional Pending: the level stays Pending both
        // ways (gate semantics unchanged), only the row label
        // says who is waiting on whom.
        for peer in ["outgoing-peer", "incoming-peer", "recorded-peer"] {
            assert_eq!(level(&state, peer), TrustLevel::Pending, "peer {peer}");
        }
        assert_eq!(
            row_labels(&state, &peers, false)["outgoing-peer"],
            "Request sent — waiting for accept"
        );
        assert_eq!(
            row_labels(&state, &peers, false)["incoming-peer"],
            "Wants to connect"
        );
        assert_eq!(
            row_label(&state, "outgoing-peer", true),
            "অনুরোধ পাঠানো হয়েছে — গ্রহণের অপেক্ষায়"
        );
        assert_eq!(row_label(&state, "incoming-peer", true), "যোগাযোগ করতে চায়");
        // No known direction: generic label, never a guess.
        assert_eq!(
            row_labels(&state, &peers, false)["recorded-peer"],
            "Pending"
        );
        assert_eq!(row_label(&state, "recorded-peer", true), "অপেক্ষমাণ");
    }

    #[test]
    fn overview_counts_book_only_blocked_from_one_snapshot() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        seed_row_label_peers(&state);
        // Blocked identity known only to the trust book (no
        // contact row): listed and counted, not one or other.
        note_blocked(&state, "book-only-blocked");
        // Merely-observed Unknown record: not a contact, no count.
        note_pending(&state, "book-only-pending");
        let (rows, blocked, _revoked) = overview(&state, false);
        let count = |label: &str| {
            rows.iter()
                .find(|row| row.label == label)
                .map(|row| row.detail.as_str())
        };
        // blocked-peer row + book-only-blocked.
        assert_eq!(count("Blocked"), Some("2"));
        // outgoing + incoming + recorded + book-only pending.
        assert_eq!(count("Pending"), Some("4"));
        assert_eq!(count("Identity changed"), Some("1"));
        assert!(blocked.iter().any(|row| row.detail == "blocked-peer"));
        assert!(blocked.iter().any(|row| row.detail == "book-only-blocked"));
        assert_eq!(blocked.len(), 2);
    }

    #[test]
    fn directional_label_only_refines_pending() {
        // Fail-closed levels outrank a stale pending direction.
        assert_eq!(
            directional_label(
                TrustLevel::Blocked,
                Some(ContactState::PendingOutgoing),
                false
            ),
            "Blocked"
        );
        assert_eq!(
            directional_label(
                TrustLevel::Changed,
                Some(ContactState::PendingIncoming),
                false
            ),
            "Identity changed"
        );
        // Pending without a pending direction stays generic.
        for contact_state in [None, Some(ContactState::Accepted)] {
            assert_eq!(
                directional_label(TrustLevel::Pending, contact_state, false),
                "Pending"
            );
        }
    }
}
