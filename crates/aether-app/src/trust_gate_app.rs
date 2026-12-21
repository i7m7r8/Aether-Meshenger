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

/// Local no-new-request window after a decline. Long enough
/// that a declined requester cannot immediately re-ring the
/// notification shade, short enough that a genuine
/// re-request the same day still lands.
pub const DECLINE_COOLDOWN_MILLIS: u64 = 60 * 60 * 1_000;

/// Load the persisted trust book (empty when absent/corrupt —
/// derivation from contact records still gates correctly).
#[must_use]
pub fn load_book(state: &AppState) -> TrustBook {
    state
        .store
        .get_app_state::<TrustBook>(APP_STATE_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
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

/// The one trust level every gate reads. See module docs for
/// the derivation rules; order matters — Blocked and Changed
/// (fail-closed) outrank everything else.
#[must_use]
pub fn level(state: &AppState, peer_id: &str) -> TrustLevel {
    let identity = canonical(state, peer_id);
    if is_blocked(state, peer_id) || is_blocked(state, &identity) {
        return TrustLevel::Blocked;
    }
    let book = load_book(state);
    let recorded = book.level(&identity);
    if recorded == TrustLevel::Blocked {
        return TrustLevel::Blocked;
    }
    // Identity change: an Accepted safety-change alert means
    // the keys now in use are not the keys that were
    // accepted. Gate until re-verified/acknowledged.
    let changed_alert = safety_change_app::alert_for(&state.store, &identity)
        .is_some_and(|alert| alert.kind == safety_change_app::SafetyChangeKind::Accepted)
        || safety_change_app::alert_for(&state.store, peer_id)
            .is_some_and(|alert| alert.kind == safety_change_app::SafetyChangeKind::Accepted);
    if changed_alert || recorded == TrustLevel::Changed {
        return TrustLevel::Changed;
    }
    let contact_state = state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.state(&identity).or_else(|| book.state(peer_id)));
    match contact_state {
        Some(ContactState::Accepted) => {
            let verified = recorded == TrustLevel::Verified
                || state
                    .store
                    .get_contact(&identity)
                    .ok()
                    .flatten()
                    .is_some_and(|contact| contact.verified);
            if verified {
                TrustLevel::Verified
            } else {
                TrustLevel::Tofu
            }
        }
        Some(ContactState::PendingIncoming | ContactState::PendingOutgoing) => TrustLevel::Pending,
        Some(ContactState::Blocked) => TrustLevel::Blocked,
        Some(ContactState::Declined) | None => match recorded {
            // A trust record alone (e.g. synced from an own
            // device before the contact entry lands) still
            // counts; Unknown/Pending pass through.
            TrustLevel::Tofu | TrustLevel::Verified | TrustLevel::Pending => recorded,
            _ => TrustLevel::Unknown,
        },
    }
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
    // A request from a linked device names the device; the
    // tombstone check needs that device id, the level check
    // the identity. When peer == identity there is no
    // separate device to check.
    let device = (peer_id != identity).then_some(peer_id);
    let admission =
        load_book(state).admit_trust_request(&identity, device, created_millis, now_millis());
    // The persisted book may not know about a block/decline
    // recorded only in the contact book (legacy install, or
    // a decline synced from an own device): layer those on.
    if admission == RequestAdmission::Admit {
        if is_blocked(state, peer_id) || is_blocked(state, &identity) {
            return RequestAdmission::Discard(aether_messaging::trust::DiscardReason::Blocked);
        }
        if level(state, peer_id) == TrustLevel::Changed {
            return RequestAdmission::Discard(
                aether_messaging::trust::DiscardReason::IdentityChanged,
            );
        }
    }
    if let RequestAdmission::Discard(reason) = admission {
        info!("contact request from {peer_id} discarded by trust gate: {reason:?}");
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

/// Record an outstanding request.
pub fn note_pending(state: &AppState, peer_id: &str) {
    let identity = canonical(state, peer_id);
    with_book(state, |book| {
        book.on_contact_pending(&identity, now_millis());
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

/// Record an unblock: back to Unknown, pin/cutoffs/
/// tombstones survive in the trust book.
pub fn note_unblocked(state: &AppState, peer_id: &str) {
    let identity = canonical(state, peer_id);
    with_book(state, |book| {
        book.on_contact_unblocked(&identity, now_millis());
    });
}

/// Present an exchanged identity fingerprint + safety
/// number. Pins on first sight; a different fingerprint for
/// an accepted identity flips the record to `Changed`
/// (gated) and returns that outcome so the caller can log /
/// alert. The contact-book state is synced into the record
/// first, so a legacy accepted contact with no trust record
/// still gates on change instead of silently re-pinning.
pub fn note_identity_observed(
    state: &AppState,
    peer_id: &str,
    fingerprint: &str,
    safety_number: &str,
) -> aether_messaging::trust::ObserveOutcome {
    let identity = canonical(state, peer_id);
    let mut book = load_book(state);
    let now = now_millis();
    // Sync acceptance into the record before observing, or
    // `observe_identity` would treat an accepted legacy
    // contact as a stranger and re-pin on change.
    let accepted = state.contact_book.lock().is_ok_and(|contacts| {
        matches!(
            contacts
                .state(&identity)
                .or_else(|| contacts.state(peer_id)),
            Some(ContactState::Accepted)
        )
    }) || state
        .store
        .get_contact(&identity)
        .ok()
        .flatten()
        .is_some_and(|contact| !contact.blocked && contact.safety_number.is_some());
    if accepted {
        book.on_contact_accepted(&identity, now);
    }
    let outcome = book.observe_identity(&identity, fingerprint, safety_number, now);
    save_book(state, &book);
    outcome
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
    }
    acknowledged
}
