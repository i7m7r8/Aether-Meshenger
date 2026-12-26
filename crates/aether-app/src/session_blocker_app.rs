//! Session/contact blocker reason codes (diagnostics honesty).
//!
//! A queued message to a peer with no ratchet session used to
//! say only "Waiting for session" for hours, whether the
//! real blocker was no DHT
//! candidate, a failed dial, a handshake that never answered,
//! or a prekey bundle that never arrived. A screenshot of that
//! chip proved nothing about which step was stuck.
//!
//! Every establishment step now records its exact failure
//! here as a stable reason code, and the retry chip renders
//! the latest code with its age, EN/BN:
//! `Waiting for session · NO_CANDIDATE — no DHT address
//! (2 min ago) · Send now`, wrapped inside the screen.
//!
//! Honesty rules:
//! - A code is recorded only at the site that observed the
//!   failure (lookup returned nothing, dial timed out,
//!   in-flight marker expired, bundle request could not be
//!   sent / never answered). Nothing is inferred from the
//!   mere absence of a session: with no recorded failure the
//!   chip says `NO_ATTEMPT_YET` instead of guessing.
//! - The age is real (record time), so a stale code from an
//!   hour ago cannot masquerade as the current blocker.
//! - A live session clears the peer's code; the chip only
//!   reads this registry while no session exists, or while
//!   the contact request is still pending acceptance.
//!
//! Deposit stages (P0): the first-contact deposit is the
//! path that must work exactly when dialing cannot (CGNAT
//! pair, peer offline), yet its state was invisible — the
//! chip showed only `DIAL_FAILED` while the deposit was
//! publishing, stored nowhere, or waiting for a Respond.
//! Session and deposit blockers therefore live in separate
//! slots per peer: a later dial failure can no longer
//! overwrite the deposit stage (or vice versa). Selection
//! ([`select`]): a recorded deposit stage is primary and
//! the session code rides along compact (`· HANDSHAKE_DIAL_FAILED
//! (9s ago)`), except `NODE_DOWN`, which is the root cause
//! of both and stays primary with the deposit secondary.
//! Deposit callers record via [`record`] /
//! [`record_deposit`] / [`record_deposit_retry`] at the
//! exact branch observed in `first_contact_app` — the
//! codes are the sender/receiver contract:
//! `DEPOSIT_NO_FINGERPRINT`, `RECORD_NOT_FOUND`,
//! `RECORD_INVALID`, `RECORD_TIMEOUT`,
//! `DEPOSIT_FETCH_FAILED`, `DEPOSIT_SEAL_FAILED`,
//! `DEPOSIT_PUBLISHING`, `DEPOSIT_PUT_FAILED`,
//! `DEPOSIT_READBACK_FAILED`,
//! `DEPOSIT_WAITING_RESPONSE`, `DEPOSIT_SUPPRESSED`
//! (with the suppression-end retry time),
//! `DEPOSIT_UNPUBLISHED`, and `DHT_OFF`
//! (urgent-sender-finish2: DHT discovery off in Settings
//! was recorded as `DEPOSIT_FETCH_FAILED`, blaming a
//! fetch that never ran). `DIAL_FAILED` alone is
//! dishonest when the deposit is not active/eligible, so
//! with nothing recorded the chip derives the deposit
//! stage from observed facts (no fingerprint / DHT off /
//! deposit active-suppressed / not published), and a
//! recorded stage contradicted by those facts (fresh
//! invite landed, DHT re-enabled, suppression window
//! ended) yields to the observed truth — see
//! `chip_suffix_observed` / `derive_deposit`. No-fingerprint and
//! record-not-found carry a fresh-invite CTA: Send-now
//! event-drives the deposit, but it cannot invent a
//! fingerprint or a peer record.
//!
//! Dial stages are split the same way: a generic
//! `DIAL_FAILED` hid *which* frame failed, so identity
//! and handshake dials record `IDENTITY_DIAL_FAILED` /
//! `HANDSHAKE_DIAL_FAILED` at their send sites. Relay
//! refusals are typed too (`RELAY_NO_CANDIDATE`,
//! `RELAY_CALL_NO_CANDIDATE`, `RELAY_CONSENT_OFF`,
//! `RELAY_PAYLOAD_TOO_LARGE`, `RELAY_BIND_REJECTED`,
//! `RELAY_TARGET_OFFLINE`, `RELAY_BIND_TIMEOUT`) with
//! exact known/ranked counts and cooldown retry time,
//! recorded via [`record_relay`] from every relay path
//! (message, bootstrap, call signalling, call media,
//! reject/closed, bind timeout). Relay stages live in a
//! third slot: session, deposit and relay never overwrite
//! each other, and the chip renders primary + compact
//! secondaries so one screenshot carries all three.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use crate::now_millis;
use crate::ui_error_app::UiError; // slice15

/// Why the last session/contact establishment attempt for a
/// peer did not produce a session. Codes are stable strings
/// for screenshots/support; never rename a shipped code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionBlocker {
    /// No dialable address: DHT lookup found no candidate
    /// and no invite/known address exists.
    NoCandidate,
    /// The public-identity frame dial failed (direct and
    /// relay): the peer never got our keys, so no
    /// handshake can start. Distinct from a handshake
    /// dial failure — different frame, different fix.
    IdentityDialFailed,
    /// The handshake Initiate dial failed (direct timed
    /// out/errored and relay fallback did not carry it).
    HandshakeDialFailed,
    /// Relay fallback was needed but refused for lack of
    /// a volunteer candidate. Recorded with the exact
    /// candidate/volunteer counts via [`record_relay`]
    /// (urgent-sender-finish2: the dedicated
    /// `record_relay_no_candidate` wrapper here had zero
    /// production callers — `relay_forward` routes through
    /// `record_refusal` -> `record_relay` — so the dead
    /// wrapper was removed, not left as a fake contract),
    /// so the chip shows whether the swarm is empty or
    /// merely unbound.
    RelayNoCandidate,
    /// Relay was needed but "use peer relay help" consent
    /// is off: a Settings fix, not a retry.
    RelayConsentOff,
    /// Frame exceeds one relay datagram; relaying a prefix
    /// would fake delivery.
    RelayPayloadTooLarge,
    /// A volunteer rejected the bind (capacity/consent/
    /// audience/declined/cooldown/invalid session).
    RelayBindRejected,
    /// Volunteer rejected with `TargetOffline`: the peer has
    /// no live presence registration at that volunteer.
    /// Distinct from a dead volunteer — no relay cooldown,
    /// re-drive through other volunteers / discovery.
    RelayTargetOffline,
    /// Bind started, no Bound/Reject inside the window.
    RelayBindTimeout,
    /// Call-media relay needed but no call-capable
    /// volunteer ranked (message relay may still exist).
    RelayCallNoCandidate,
    /// The Initiate went out but no Respond arrived before
    /// the in-flight marker expired.
    HandshakeTimeout,
    /// The Initiate was sent (direct or relay) and the
    /// Respond is still within its window.
    HandshakeWaiting,
    /// The prekey bundle request could not be sent, or was
    /// sent and no verified bundle came back in the grace
    /// window.
    BundleFailed,
    /// The peer's current public identity has not arrived
    /// (or no longer matches the pinned fingerprint), so
    /// initiating would address stale keys.
    IdentityWaiting,
    /// The P2P node task is not running, so nothing can be
    /// sent at all.
    NodeDown,
    /// A session exists but the contact request is still
    /// pending the peer's acceptance.
    ContactPending,
    /// Deposit cannot start: the contact carries no invite
    /// fingerprint (v1 invite), so the peer's identity
    /// record cannot be addressed or verified. Fresh
    /// invite is the fix; retrying cannot invent one.
    DepositNoFingerprint,
    /// Deposit sealed and its DHT publish is in flight.
    DepositPublishing,
    /// Deposit publish finished but stored nowhere, or
    /// errored: no copy exists on the DHT yet.
    DepositPutFailed,
    /// Deposit put acked but no stored copy read back
    /// verbatim within the probe budget: receipt alone
    /// never earns WAITING; degraded retry re-probes.
    DepositReadbackFailed,
    /// Deposit stored on the DHT; awaiting the peer's
    /// Respond deposit (peer may be offline meanwhile).
    DepositWaitingResponse,
    /// Identity-record fetch for the deposit errored
    /// (distinct from not-found and from a timeout).
    DepositFetchFailed,
    /// The peer's identity record is not on the DHT yet
    /// (never published, expired, or not propagated).
    RecordNotFound,
    /// An identity record exists but does not verify
    /// (expired/squatter), or names a different endpoint
    /// than the invite: depositing would address stale
    /// keys, so it is refused.
    RecordInvalid,
    /// Local failure sealing the deposit (prekey
    /// encapsulation, malformed peer keys, handshake
    /// initiation, deposit seal): never reached the DHT.
    DepositSealFailed,
    /// Identity-record fetch timed out (clean timeout,
    /// distinct from not-found and from a fetch error).
    RecordTimeout,
    /// A pending deposit (created; a confirmed store is
    /// `DepositWaitingResponse`, not this) pauses direct
    /// initiation so it cannot overwrite the pending
    /// handshake (suppression window). The
    /// dial code beside it is stale by design; the chip
    /// shows this stage plus when dial retry resumes.
    DepositSuppressed,
    /// No live published deposit is known: the deposit
    /// has not been published (yet) this boot — drive not
    /// run, throttled, or persisted copy never stored
    /// (DHT off / no fingerprint derive their own codes). Recorded at the skip site when known;
    /// otherwise the chip derives it from observed facts
    /// (fingerprint present, deposit not active, nothing
    /// recorded) rather than showing `DIAL_FAILED` alone.
    DepositUnpublished,
    /// urgent-sender-finish2: DHT discovery is off in
    /// Settings, so no deposit fetch/publish was even
    /// attempted. A Settings fix, not a retry; distinct
    /// from `DEPOSIT_FETCH_FAILED` (a fetch that ran and
    /// errored) and from `NODE_DOWN` (node task dead).
    DepositDhtOff,
}

impl SessionBlocker {
    /// Stable machine-readable code shown verbatim in the UI.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::NoCandidate => "NO_CANDIDATE",
            Self::IdentityDialFailed => "IDENTITY_DIAL_FAILED",
            Self::HandshakeDialFailed => "HANDSHAKE_DIAL_FAILED",
            Self::RelayNoCandidate => "RELAY_NO_CANDIDATE",
            Self::RelayConsentOff => "RELAY_CONSENT_OFF",
            Self::RelayPayloadTooLarge => "RELAY_PAYLOAD_TOO_LARGE",
            Self::RelayBindRejected => "RELAY_BIND_REJECTED",
            Self::RelayTargetOffline => "RELAY_TARGET_OFFLINE",
            Self::RelayBindTimeout => "RELAY_BIND_TIMEOUT",
            Self::RelayCallNoCandidate => "RELAY_CALL_NO_CANDIDATE",
            Self::HandshakeTimeout => "HANDSHAKE_TIMEOUT",
            Self::HandshakeWaiting => "HANDSHAKE_WAITING",
            Self::BundleFailed => "BUNDLE_FAILED",
            Self::IdentityWaiting => "IDENTITY_WAITING",
            Self::NodeDown => "NODE_DOWN",
            Self::ContactPending => "CONTACT_PENDING",
            Self::DepositNoFingerprint => "DEPOSIT_NO_FINGERPRINT",
            Self::DepositPublishing => "DEPOSIT_PUBLISHING",
            Self::DepositPutFailed => "DEPOSIT_PUT_FAILED",
            Self::DepositReadbackFailed => "DEPOSIT_READBACK_FAILED",
            Self::DepositWaitingResponse => "DEPOSIT_WAITING_RESPONSE",
            Self::DepositFetchFailed => "DEPOSIT_FETCH_FAILED",
            Self::RecordNotFound => "RECORD_NOT_FOUND",
            Self::RecordInvalid => "RECORD_INVALID",
            Self::DepositSealFailed => "DEPOSIT_SEAL_FAILED",
            Self::RecordTimeout => "RECORD_TIMEOUT",
            Self::DepositSuppressed => "DEPOSIT_SUPPRESSED",
            Self::DepositUnpublished => "DEPOSIT_UNPUBLISHED",
            Self::DepositDhtOff => "DHT_OFF",
        }
    }

    /// Whether this is a first-contact deposit stage. Such
    /// codes live in the deposit slot, never overwriting
    /// (or overwritten by) the session/dial slot.
    pub(crate) const fn is_deposit_stage(self) -> bool {
        matches!(
            self,
            Self::DepositNoFingerprint
                | Self::DepositPublishing
                | Self::DepositPutFailed
                | Self::DepositReadbackFailed
                | Self::DepositWaitingResponse
                | Self::DepositFetchFailed
                | Self::RecordNotFound
                | Self::RecordInvalid
                | Self::DepositSealFailed
                | Self::RecordTimeout
                | Self::DepositSuppressed
                | Self::DepositUnpublished
                | Self::DepositDhtOff
        )
    }

    /// Whether this is a relay stage. Such codes live in
    /// their own slot: a later generic dial failure or
    /// deposit stage must never overwrite the exact relay
    /// refusal (the previous single-slot design lost it
    /// the moment the caller recorded `DIAL_FAILED`).
    pub(crate) const fn is_relay_stage(self) -> bool {
        matches!(
            self,
            Self::RelayNoCandidate
                | Self::RelayConsentOff
                | Self::RelayPayloadTooLarge
                | Self::RelayBindRejected
                | Self::RelayTargetOffline
                | Self::RelayBindTimeout
                | Self::RelayCallNoCandidate
        )
    }

    /// Fresh-invite CTA applies: no fingerprint to address
    /// a deposit to, or no identity record on the DHT for
    /// the fingerprint we hold. Send-now cannot fix either;
    /// re-adding the peer from a fresh invite can.
    pub(crate) const fn needs_fresh_invite(self) -> bool {
        matches!(self, Self::DepositNoFingerprint | Self::RecordNotFound)
    }

    /// slice15: the typed cause behind this blocker. The
    /// retry chip and error surfaces render from the
    /// `UiError` arms (code + retryable + action + EN/BN),
    /// not from string matching.
    pub(crate) const fn to_ui_error(self) -> UiError {
        match self {
            Self::NoCandidate => UiError::NoCandidate,
            Self::IdentityDialFailed => UiError::IdentityDialFailed,
            Self::HandshakeDialFailed => UiError::HandshakeDialFailed,
            Self::RelayNoCandidate => UiError::RelayNoCandidate,
            Self::RelayConsentOff => UiError::RelayConsentOff,
            Self::RelayPayloadTooLarge => UiError::RelayPayloadTooLarge,
            Self::RelayBindRejected => UiError::RelayBindRejected,
            Self::RelayTargetOffline => UiError::RelayTargetOffline,
            Self::RelayBindTimeout => UiError::RelayBindTimeout,
            Self::RelayCallNoCandidate => UiError::RelayCallNoCandidate,
            Self::HandshakeTimeout => UiError::HandshakeTimeout,
            Self::HandshakeWaiting => UiError::HandshakeWaiting,
            Self::BundleFailed => UiError::BundleFailed,
            Self::IdentityWaiting => UiError::IdentityWaiting,
            Self::NodeDown => UiError::NodeDown,
            Self::ContactPending => UiError::ContactPending,
            Self::DepositNoFingerprint => UiError::DepositNoFingerprint,
            Self::DepositPublishing => UiError::DepositPublishing,
            Self::DepositPutFailed => UiError::DepositPutFailed,
            Self::DepositReadbackFailed => UiError::DepositReadbackFailed,
            Self::DepositWaitingResponse => UiError::DepositWaitingResponse,
            Self::DepositFetchFailed => UiError::DepositFetchFailed,
            Self::RecordNotFound => UiError::RecordNotFound,
            Self::RecordInvalid => UiError::RecordInvalid,
            Self::DepositSealFailed => UiError::DepositSealFailed,
            Self::RecordTimeout => UiError::RecordTimeout,
            Self::DepositSuppressed => UiError::DepositSuppressed,
            Self::DepositUnpublished => UiError::DepositUnpublished,
            Self::DepositDhtOff => UiError::DhtOff,
        }
    }

    /// Short human explanation, EN/BN (delegates to the
    /// typed `UiError` arms; one source of truth).
    pub(crate) fn explain(self, bn: bool) -> String {
        // UiError::message returns Cow<'_, str> borrowed from
        // the temporary UiError, so it cannot be returned as
        // &'static str even though blocker arms are static
        // literals. Own it; callers format it into a String.
        self.to_ui_error().message(bn).into_owned()
    }
}

/// One recorded blocker: code, when observed, and — for
/// deposit stages with a known next attempt (suppression
/// end, republish/create retry) — when that retry is due.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Recorded {
    pub(crate) blocker: SessionBlocker,
    pub(crate) at: u64,
    pub(crate) retry_at: Option<u64>,
    /// `(relay candidates known, candidates ranked for this
    /// attempt)` for relay stages; `None` otherwise. Known>0
    /// with ranked=0 means discovery worked but every known
    /// volunteer was expired/feature-mismatched/cooling.
    pub(crate) relay_counts: Option<(u32, u32)>,
}

impl Recorded {
    const fn new(blocker: SessionBlocker, at: u64) -> Self {
        Self {
            blocker,
            at,
            retry_at: None,
            relay_counts: None,
        }
    }
}

/// Per-peer slots: session/dial and deposit never overwrite
/// each other. A dial failure recorded after a deposit
/// failure (the common CGNAT case) must not hide the
/// deposit stage, and vice versa.
#[derive(Clone, Copy, Default)]
struct PeerBlockers {
    session: Option<Recorded>,
    deposit: Option<Recorded>,
    relay: Option<Recorded>,
}

fn registry() -> &'static Mutex<HashMap<String, PeerBlockers>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, PeerBlockers>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Record the exact failure observed for `peer_id` just now.
/// Deposit stages route to the deposit slot, everything
/// else to the session slot; within a slot the latest
/// observation wins.
pub(crate) fn record(peer_id: &str, blocker: SessionBlocker) {
    record_at(peer_id, blocker, now_millis(), None, None);
}

/// Record a deposit stage (contract entry for the
/// first-contact sender/receiver paths).
pub(crate) fn record_deposit(peer_id: &str, stage: SessionBlocker) {
    debug_assert!(stage.is_deposit_stage());
    record_at(peer_id, stage, now_millis(), None, None);
}

/// Record a deposit stage with its known next-retry time
/// (e.g. `DEPOSIT_SUPPRESSED` until the suppression window
/// ends, `DEPOSIT_PUT_FAILED` until the keeper republishes).
/// The chip renders the countdown, so a paused dial never
/// reads as a stale, unexplained `DIAL_FAILED`.
pub(crate) fn record_deposit_retry(peer_id: &str, stage: SessionBlocker, retry_at: u64) {
    debug_assert!(stage.is_deposit_stage());
    record_at(peer_id, stage, now_millis(), Some(retry_at), None);
}

/// Record `DEPOSIT_SUPPRESSED` (dial paused for a pending
/// deposit) without erasing the exact deposit stage.
/// Suppression starts at deposit *creation*, before any
/// confirmed store, so a dial-skip site that recorded it
/// unconditionally overwrote `DEPOSIT_PUT_FAILED` /
/// `RECORD_NOT_FOUND` / `DEPOSIT_WAITING_RESPONSE` with a
/// stage whose copy read as if a DHT copy existed. Only an
/// empty slot, a stale `DEPOSIT_UNPUBLISHED`, or an earlier
/// suppression (refresh its retry time) is replaced; every
/// exact stage stands.
pub(crate) fn record_deposit_suppressed(peer_id: &str, retry_at: u64) {
    let current = current_deposit(peer_id).map(|recorded| recorded.blocker);
    if matches!(
        current,
        None | Some(SessionBlocker::DepositSuppressed | SessionBlocker::DepositUnpublished)
    ) {
        record_deposit_retry(peer_id, SessionBlocker::DepositSuppressed, retry_at);
    }
}

/// urgent-sender-finish2 pure precedence: may `incoming`
/// replace the deposit stage already shown for a peer?
/// Fan-out deposits to sibling devices record under the
/// primary peer id, in target order (primary first), so
/// a sibling fetch/put failure used to overwrite the
/// primary's `DEPOSIT_WAITING_RESPONSE` — the chip then
/// blamed a fetch while a stored copy awaited its
/// Respond. Primary-first rule: a sibling stage never
/// overwrites a stored (`DepositWaitingResponse`) or
/// in-flight (`DepositPublishing`) primary stage, except
/// a sibling store itself, which proves the same
/// waiting state. The primary's own stage always wins
/// (it is the canonical copy), and a sibling failure
/// still replaces an older failure (latest exact cause).
pub(crate) const fn deposit_stage_wins(
    current: Option<SessionBlocker>,
    incoming_is_primary: bool,
    incoming: SessionBlocker,
) -> bool {
    if incoming_is_primary {
        return true;
    }
    match current {
        Some(SessionBlocker::DepositWaitingResponse | SessionBlocker::DepositPublishing) => {
            matches!(incoming, SessionBlocker::DepositWaitingResponse)
        }
        _ => true,
    }
}

/// Record a deposit stage for one fan-out target device
/// under the primary peer id, primary-first (see
/// [`deposit_stage_wins`]). `is_primary` is
/// `device_id == peer_id` at the call site.
pub(crate) fn record_deposit_for_device(peer_id: &str, is_primary: bool, stage: SessionBlocker) {
    debug_assert!(stage.is_deposit_stage());
    let current = current_deposit(peer_id).map(|recorded| recorded.blocker);
    if deposit_stage_wins(current, is_primary, stage) {
        record_at(peer_id, stage, now_millis(), None, None);
    }
}

/// Record any typed relay refusal with exact
/// known/ranked counts and, when a cooldown bounds the
/// next attempt through that volunteer, its end time.
/// Production entry for every relay path (message,
/// bootstrap, call signalling, call media, reject,
/// timeout) — previously this recorder had zero
/// production callers and the chip guessed from a
/// separate relay-local map.
pub(crate) fn record_relay(
    peer_id: &str,
    blocker: SessionBlocker,
    known: usize,
    ranked: usize,
    retry_at: Option<u64>,
) {
    debug_assert!(blocker.is_relay_stage());
    let counts = (
        u32::try_from(known).unwrap_or(u32::MAX),
        u32::try_from(ranked).unwrap_or(u32::MAX),
    );
    record_at(peer_id, blocker, now_millis(), retry_at, Some(counts));
}

fn record_at(
    peer_id: &str,
    blocker: SessionBlocker,
    at: u64,
    retry_at: Option<u64>,
    relay_counts: Option<(u32, u32)>,
) {
    if let Ok(mut guard) = registry().lock() {
        let entry = guard.entry(peer_id.to_string()).or_default();
        let recorded = Recorded {
            blocker,
            at,
            retry_at,
            relay_counts,
        };
        if blocker.is_deposit_stage() {
            entry.deposit = Some(recorded);
        } else if blocker.is_relay_stage() {
            entry.relay = Some(recorded);
        } else {
            entry.session = Some(recorded);
            // A handshake now in flight / acceptance pending
            // proves a route exists; a stale relay refusal
            // beside it would mislead.
            if matches!(
                blocker,
                SessionBlocker::HandshakeWaiting | SessionBlocker::ContactPending
            ) {
                entry.relay = None;
            }
        }
    }
}

/// A session (or acceptance) landed: both blockers are over.
#[cfg(test)]
pub(crate) fn clear(peer_id: &str) {
    if let Ok(mut guard) = registry().lock() {
        guard.remove(peer_id);
    }
}

/// Session established + accepted: establishment codes are
/// stale, but a relay delivery refusal for queued mail is
/// still current — clear only session/deposit slots.
pub(crate) fn clear_establishment(peer_id: &str) {
    if let Ok(mut guard) = registry().lock()
        && let Some(entry) = guard.get_mut(peer_id)
    {
        entry.session = None;
        entry.deposit = None;
    }
}

/// Deposit completed/retired but no session yet: drop only
/// the deposit stage, keep any session blocker honest.
#[cfg(test)]
pub(crate) fn clear_deposit(peer_id: &str) {
    if let Ok(mut guard) = registry().lock()
        && let Some(entry) = guard.get_mut(peer_id)
    {
        entry.deposit = None;
    }
}

/// Latest recorded session/dial blocker for a peer.
#[cfg(test)]
pub(crate) fn current(peer_id: &str) -> Option<(SessionBlocker, u64)> {
    registry()
        .lock()
        .ok()?
        .get(peer_id)?
        .session
        .map(|recorded| (recorded.blocker, recorded.at))
}

/// Latest recorded deposit stage for a peer, if the
/// deposit path has reported one this process run.
pub(crate) fn current_deposit(peer_id: &str) -> Option<Recorded> {
    registry().lock().ok()?.get(peer_id)?.deposit
}

/// Relay bound / route proven: drop only the relay stage.
pub(crate) fn clear_relay(peer_id: &str) {
    if let Ok(mut guard) = registry().lock()
        && let Some(entry) = guard.get_mut(peer_id)
    {
        entry.relay = None;
    }
}

/// Latest recorded relay stage for a peer.
pub(crate) fn current_relay(peer_id: &str) -> Option<Recorded> {
    registry().lock().ok()?.get(peer_id)?.relay
}

/// Whether any slot has a recorded stage (chip peer pick).
pub(crate) fn has_recorded(peer_id: &str) -> bool {
    registry().lock().is_ok_and(|guard| {
        guard.get(peer_id).is_some_and(|entry| {
            entry.session.is_some() || entry.deposit.is_some() || entry.relay.is_some()
        })
    })
}

/// Compact blocker code for surfaces with no chip (contact
/// profile path line): the primary stage's code only, same
/// precedence as the chip (`NODE_DOWN` > deposit > session >
/// relay). Code only — no new EN/BN strings.
pub(crate) fn compact_code(peer_id: &str) -> Option<&'static str> {
    let guard = registry().lock().ok()?;
    let entry = guard.get(peer_id)?;
    let primary = match entry.session {
        Some(recorded) if recorded.blocker == SessionBlocker::NodeDown => Some(recorded),
        _ => entry.deposit.or(entry.session).or(entry.relay),
    };
    primary.map(|recorded| recorded.blocker.code())
}

/// Compact age for a recorded blocker, rounded down so it
/// never overstates freshness.
pub(crate) fn age_label(age_ms: u64, bn: bool) -> String {
    let seconds = age_ms / 1_000;
    // slice15: BN digits via the single number formatter.
    if seconds < 60 {
        if bn {
            format!(
                "{} সেকেন্ড আগে",
                crate::ui_error_app::format_number(true, seconds)
            )
        } else {
            format!("{seconds}s ago")
        }
    } else if seconds < 3_600 {
        let minutes = seconds / 60;
        if bn {
            format!(
                "{} মিনিট আগে",
                crate::ui_error_app::format_number(true, minutes)
            )
        } else {
            format!("{minutes} min ago")
        }
    } else if seconds >= 86_400 {
        let days = seconds / 86_400;
        if bn {
            format!("{} দিন আগে", crate::ui_error_app::format_number(true, days))
        } else {
            format!("{days}d ago")
        }
    } else {
        let hours = seconds / 3_600;
        if bn {
            format!(
                "{} ঘণ্টা আগে",
                crate::ui_error_app::format_number(true, hours)
            )
        } else {
            format!("{hours} h ago")
        }
    }
}

/// Compact next-retry label, rounded up so it never
/// promises an attempt sooner than scheduled.
fn retry_label(retry_at: u64, now: u64, bn: bool) -> String {
    if retry_at <= now {
        return if bn {
            "আবার চেষ্টার সময় হয়েছে".to_string()
        } else {
            "retry due".to_string()
        };
    }
    let seconds = (retry_at - now).div_ceil(1_000);
    let num = |value: u64| crate::ui_error_app::format_number(bn, value);
    if seconds < 60 {
        if bn {
            format!("{} সেকেন্ড পরে আবার চেষ্টা", num(seconds))
        } else {
            format!("retry in {seconds}s")
        }
    } else if seconds < 3_600 {
        let minutes = seconds.div_ceil(60);
        if bn {
            format!("{} মিনিট পরে আবার চেষ্টা", num(minutes))
        } else {
            format!("retry in {minutes} min")
        }
    } else {
        let hours = seconds.div_ceil(3_600);
        if bn {
            format!("{} ঘণ্টা পরে আবার চেষ্টা", num(hours))
        } else {
            format!("retry in {hours} h")
        }
    }
}

/// Fresh-invite CTA text (EN/BN), appended when the shown
/// deposit stage is one Send-now cannot fix.
fn fresh_invite_cta(bn: bool) -> &'static str {
    if bn {
        "নতুন invite যোগ করুন"
    } else {
        "add fresh invite"
    }
}

/// Priority selection (pure, tested): which code is
/// primary on the chip, which rides along compact.
///
/// - A deposit stage (recorded or derived from observed
///   facts) is primary whenever one exists: it is the
///   path that must work when dialing cannot, and
///   `DIAL_FAILED` alone hid it for hours.
/// - `NODE_DOWN` is the root cause of both paths failing,
///   so it stays primary with the deposit secondary.
/// - The losing code is never dropped: it renders compact
///   (`· HANDSHAKE_DIAL_FAILED (31 min ago)`) so one screenshot
///   carries both stages with real ages.
fn select(
    session: Option<Recorded>,
    deposit: Option<Recorded>,
) -> (Option<Recorded>, Option<Recorded>) {
    match (session, deposit) {
        (Some(session), Some(deposit)) if session.blocker == SessionBlocker::NodeDown => {
            (Some(session), Some(deposit))
        }
        (session, Some(deposit)) => (Some(deposit), session),
        (session, None) => (session, None),
    }
}

/// A `DEPOSIT_PUBLISHING` record older than this with no
/// active deposit is stale: the publish round ended (its
/// outcome recorder was lost / the claim was released) and
/// claiming "publishing" hours later is false. Matches the
/// 30 min suppression window in `first_contact_app`.
const PUBLISHING_STALE_MILLIS: u64 = 30 * 60 * 1_000;
/// Deposit TTL: WAITING past this is no longer true.
const WAITING_EXPIRY_MILLIS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// Derive the deposit stage from facts the chip can
/// observe right now. A recorded stage is an exact
/// observation *at its record time*; when a fact the chip
/// can observe now contradicts it, the observed fact wins
/// (age unknown, never fabricated) instead of the chip
/// repeating a stage that stopped being true:
/// - `DEPOSIT_NO_FINGERPRINT` after a fresh invite landed
///   (fingerprint now held) must not keep the CTA up;
/// - `DHT_OFF` after DHT discovery was re-enabled, and
///   conversely a deposit failure recorded before DHT was
///   switched off must not hide the current root cause;
/// - `DEPOSIT_SUPPRESSED` after the suppression window
///   ended (dial is no longer paused; recreation is due);
/// - `DEPOSIT_UNPUBLISHED` / ineligible recordings while a
///   deposit is in fact active (pending, dial paused);
/// - stale `DEPOSIT_PUBLISHING` (see above).
///   `DEPOSIT_WAITING_RESPONSE` is exempt: a copy stored on
///   the DHT stays stored whatever local fingerprint/DHT
///   settings do afterwards, and its age is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Derived {
    Recorded(Recorded),
    /// Observed now; no honest age / retry deadline.
    Observed(SessionBlocker),
}

fn derive_deposit(
    session: Option<Recorded>,
    recorded: Option<Recorded>,
    deposit_active: bool,
    has_fingerprint: bool,
    dht_enabled: bool,
    now: u64,
) -> Option<Derived> {
    use SessionBlocker as B;
    // The stage that is true *now* when no deposit is
    // active, from observed eligibility facts alone.
    let idle_stage = if !has_fingerprint {
        B::DepositNoFingerprint
    } else if !dht_enabled {
        B::DepositDhtOff
    } else {
        B::DepositUnpublished
    };
    if let Some(recorded) = recorded {
        let stage = recorded.blocker;
        if stage == B::DepositWaitingResponse
            && now.saturating_sub(recorded.at) < WAITING_EXPIRY_MILLIS
        {
            return Some(Derived::Recorded(recorded));
        }
        if deposit_active
            && matches!(
                stage,
                B::DepositNoFingerprint | B::DepositDhtOff | B::DepositUnpublished
            )
        {
            // A deposit is pending and pausing the dial;
            // the ineligible/unpublished record predates it.
            return Some(Derived::Observed(B::DepositSuppressed));
        }
        if !deposit_active {
            if stage == B::DepositSuppressed
                || (stage == B::DepositNoFingerprint && has_fingerprint)
                || (stage == B::DepositDhtOff && dht_enabled)
                || (stage == B::DepositPublishing
                    && now.saturating_sub(recorded.at) >= PUBLISHING_STALE_MILLIS)
            {
                // A derived "unpublished" must not nag over
                // a direct handshake genuinely in flight:
                // deposit absence is not its blocker.
                if idle_stage == B::DepositUnpublished
                    && matches!(
                        session.map(|recorded| recorded.blocker),
                        Some(B::HandshakeWaiting | B::ContactPending)
                    )
                {
                    return None;
                }
                return Some(Derived::Observed(idle_stage));
            }
            // Current root cause beats an older exact
            // failure: with no fingerprint held / DHT off
            // the deposit cannot run at all now, whatever
            // it failed with before. A fresh publish still
            // in flight is exempt — it is happening now,
            // and its outcome recorder will name the result.
            if stage != B::DepositPublishing
                && idle_stage != B::DepositUnpublished
                && stage != idle_stage
            {
                return Some(Derived::Observed(idle_stage));
            }
        }
        return Some(Derived::Recorded(recorded));
    }
    if deposit_active {
        // Pending deposit (created, maybe not stored yet);
        // direct initiation is suppressed (<=30 min
        // window), so the dial code beside it is stale by
        // design. Never claimed as "on DHT" here.
        return Some(Derived::Observed(B::DepositSuppressed));
    }
    if !has_fingerprint {
        // Deposit cannot run at all: say exactly why.
        return Some(Derived::Observed(B::DepositNoFingerprint));
    }
    match session.map(|recorded| recorded.blocker) {
        // Direct path genuinely in progress / accepted
        // pending: deposit absence is not the blocker.
        Some(B::HandshakeWaiting | B::ContactPending) => None,
        // Dial path failed (or node down, or nothing tried
        // yet) and no live deposit exists: the deposit not
        // running is itself the missing half of the story
        // — `DHT_OFF` when that is the observed reason,
        // never a bare `DEPOSIT_UNPUBLISHED`.
        _ => Some(Derived::Observed(idle_stage)),
    }
}

/// Compact candidate/volunteer counts, EN/BN digits.
fn relay_counts_label(counts: (u32, u32), bn: bool) -> String {
    let num = |value: u32| crate::ui_error_app::format_number(bn, u64::from(value));
    if bn {
        format!("জানা {}, ranked {}", num(counts.0), num(counts.1))
    } else {
        format!("known {}, ranked {}", counts.0, counts.1)
    }
}

fn render_primary(recorded: Recorded, now: u64, bn: bool) -> String {
    let mut out = format!(
        "{} — {}",
        recorded.blocker.code(),
        recorded.blocker.explain(bn)
    );
    if let Some(counts) = recorded.relay_counts {
        out.push_str(" · ");
        out.push_str(&relay_counts_label(counts, bn));
    }
    {
        use std::fmt::Write as _;
        let _ = write!(out, " ({})", age_label(now.saturating_sub(recorded.at), bn));
    }
    if let Some(retry_at) = recorded.retry_at {
        out.push_str(" · ");
        out.push_str(&retry_label(retry_at, now, bn));
    }
    out
}

fn render_secondary(recorded: Recorded, now: u64, bn: bool) -> String {
    let mut out = match recorded.relay_counts {
        Some(counts) => format!(
            "{} ({}, {})",
            recorded.blocker.code(),
            relay_counts_label(counts, bn),
            age_label(now.saturating_sub(recorded.at), bn)
        ),
        None => format!(
            "{} ({})",
            recorded.blocker.code(),
            age_label(now.saturating_sub(recorded.at), bn)
        ),
    };
    if let Some(retry_at) = recorded.retry_at {
        out.push_str(" · ");
        out.push_str(&retry_label(retry_at, now, bn));
    }
    out
}

/// Standalone relay suffix for chips whose primary text is
/// not the session blocker (session exists, group gate):
/// exact code + counts + age + retry, EN/BN.
pub(crate) fn relay_chip_suffix(peer_id: &str, bn: bool) -> Option<String> {
    current_relay(peer_id).map(|recorded| render_secondary(recorded, now_millis(), bn))
}

/// Pure chip suffix from both slots plus observed deposit
/// facts. Split out for tests.
#[cfg(test)]
fn suffix_observed(
    session: Option<Recorded>,
    recorded_deposit: Option<Recorded>,
    deposit_active: bool,
    has_fingerprint: bool,
    now: u64,
    bn: bool,
) -> String {
    suffix_all(
        session,
        recorded_deposit,
        None,
        DepositFacts {
            deposit_active,
            has_fingerprint,
            dht_enabled: true,
        },
        now,
        bn,
    )
}

/// Observed deposit facts for [`suffix_all`]: bundled
/// so the pure chip selection takes one facts value
/// instead of loose bools.
#[derive(Clone, Copy)]
struct DepositFacts {
    deposit_active: bool,
    has_fingerprint: bool,
    dht_enabled: bool,
}

/// Pure chip suffix from all three slots. Priority:
/// `NODE_DOWN` > deposit > session > relay for primary;
/// every other recorded stage rides compact — no slot
/// overwrites or hides another.
fn suffix_all(
    session: Option<Recorded>,
    recorded_deposit: Option<Recorded>,
    relay: Option<Recorded>,
    facts: DepositFacts,
    now: u64,
    bn: bool,
) -> String {
    let DepositFacts {
        deposit_active,
        has_fingerprint,
        dht_enabled,
    } = facts;
    let deposit = derive_deposit(
        session,
        recorded_deposit,
        deposit_active,
        has_fingerprint,
        dht_enabled,
        now,
    );
    // Normalize derived stages into Recorded with at=now
    // only for selection; rendering drops the fake age.
    let deposit_recorded = deposit.map(|derived| match derived {
        Derived::Recorded(recorded) => recorded,
        Derived::Observed(blocker) => Recorded::new(blocker, now),
    });
    let (primary, secondary) = select(session, deposit_recorded);
    let (primary, mut secondaries): (Option<Recorded>, Vec<Recorded>) =
        match (primary, secondary, relay) {
            // No deposit/session primary: relay is the story.
            (None, _, Some(relay)) => (Some(relay), Vec::new()),
            (primary, secondary, relay) => (primary, secondary.into_iter().chain(relay).collect()),
        };
    // Relay primary with a session secondary cannot occur
    // above (session would be primary), keep order stable.
    secondaries.retain(|recorded| Some(*recorded) != primary);
    let Some(primary) = primary else {
        // slice15: typed NoAttemptYet arm, same wording.
        return format!(
            "{} — {}",
            UiError::NoAttemptYet.code(),
            UiError::NoAttemptYet.message(bn)
        );
    };
    // A derived stage is observed now with unknown age,
    // even when it replaced a contradicted recorded stage:
    // the normalized `at = now` must never render as a
    // fabricated "0s ago".
    let deposit_is_observed = matches!(deposit, Some(Derived::Observed(_)));
    let primary_is_derived = deposit_is_observed && primary.blocker.is_deposit_stage();
    let mut out = if primary_is_derived {
        // Observed fact, unknown age: no age, no deadline.
        // Suppression is bounded by its 30 min window, so
        // the honest next-retry bound rides along.
        let mut out = format!(
            "{} — {}",
            primary.blocker.code(),
            primary.blocker.explain(bn)
        );
        if primary.blocker == SessionBlocker::DepositSuppressed {
            out.push_str(if bn {
                " · ৩০ মিনিটের মধ্যে আবার চেষ্টা"
            } else {
                " · retry within 30 min"
            });
        }
        out
    } else {
        render_primary(primary, now, bn)
    };
    for secondary in &secondaries {
        out.push_str(" · ");
        // A derived deposit secondary (NODE_DOWN primary)
        // has no honest age either, recorded stage or not.
        if secondary.blocker.is_deposit_stage() && deposit_is_observed {
            out.push_str(secondary.blocker.code());
        } else {
            out.push_str(&render_secondary(*secondary, now, bn));
        }
    }
    // Fresh-invite CTA whenever the deposit stage shown
    // (primary or secondary) is one Send-now cannot fix.
    let shown_deposit = std::iter::once(primary)
        .chain(secondaries.iter().copied())
        .find(|recorded| recorded.blocker.is_deposit_stage());
    if shown_deposit.is_some_and(|recorded| recorded.blocker.needs_fresh_invite()) {
        out.push_str(" · ");
        out.push_str(fresh_invite_cta(bn));
    }
    out
}

/// Reason-code suffix with observed deposit facts:
/// `deposit_active` (published, suppression window live)
/// and `has_fingerprint` (invite fingerprint held). This
/// is the no-session chip path: `DIAL_FAILED` alone is
/// never shown while the deposit stage explains more.
#[expect(clippy::fn_params_excessive_bools)] // caller contract in retry_chip_app; facts bundled internally
pub(crate) fn chip_suffix_observed(
    peer_id: &str,
    bn: bool,
    deposit_active: bool,
    has_fingerprint: bool,
    dht_enabled: bool,
) -> String {
    let (session, deposit, relay) = registry()
        .lock()
        .ok()
        .and_then(|guard| {
            guard
                .get(peer_id)
                .map(|entry| (entry.session, entry.deposit, entry.relay))
        })
        .unwrap_or_default();
    suffix_all(
        session,
        deposit,
        relay,
        DepositFacts {
            deposit_active,
            has_fingerprint,
            dht_enabled,
        },
        now_millis(),
        bn,
    )
}

/// Whether a deposit stage will show for this peer (the
/// chip shortens its prefix then, keeping 360px compact).
pub(crate) fn deposit_stage_shown(
    peer_id: &str,
    deposit_active: bool,
    has_fingerprint: bool,
    dht_enabled: bool,
) -> bool {
    let session = registry()
        .lock()
        .ok()
        .and_then(|guard| guard.get(peer_id).and_then(|entry| entry.session));
    derive_deposit(
        session,
        current_deposit(peer_id),
        deposit_active,
        has_fingerprint,
        dht_enabled,
        now_millis(),
    )
    .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [SessionBlocker; 29] = [
        SessionBlocker::NoCandidate,
        SessionBlocker::IdentityDialFailed,
        SessionBlocker::HandshakeDialFailed,
        SessionBlocker::RelayNoCandidate,
        SessionBlocker::RelayConsentOff,
        SessionBlocker::RelayPayloadTooLarge,
        SessionBlocker::RelayBindRejected,
        SessionBlocker::RelayTargetOffline,
        SessionBlocker::RelayBindTimeout,
        SessionBlocker::RelayCallNoCandidate,
        SessionBlocker::HandshakeTimeout,
        SessionBlocker::HandshakeWaiting,
        SessionBlocker::BundleFailed,
        SessionBlocker::IdentityWaiting,
        SessionBlocker::NodeDown,
        SessionBlocker::ContactPending,
        SessionBlocker::DepositNoFingerprint,
        SessionBlocker::DepositPublishing,
        SessionBlocker::DepositPutFailed,
        SessionBlocker::DepositReadbackFailed,
        SessionBlocker::DepositWaitingResponse,
        SessionBlocker::DepositFetchFailed,
        SessionBlocker::RecordNotFound,
        SessionBlocker::RecordInvalid,
        SessionBlocker::DepositSealFailed,
        SessionBlocker::RecordTimeout,
        SessionBlocker::DepositSuppressed,
        SessionBlocker::DepositUnpublished,
        SessionBlocker::DepositDhtOff,
    ];

    #[test]
    fn codes_are_stable_and_explained_in_both_languages() {
        for blocker in ALL {
            assert_ne!(blocker.code(), "");
            assert!(
                blocker
                    .code()
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c == '_')
            );
            // Code shown verbatim equals the typed cause.
            assert_eq!(blocker.code(), blocker.to_ui_error().code().as_ref());
            assert_ne!(blocker.explain(false), "");
            assert_ne!(blocker.explain(true), "");
            assert_ne!(blocker.explain(false), blocker.explain(true));
        }
        // Exact contract codes (sender/receiver record
        // these; never rename).
        assert_eq!(
            SessionBlocker::DepositNoFingerprint.code(),
            "DEPOSIT_NO_FINGERPRINT"
        );
        assert_eq!(SessionBlocker::RecordNotFound.code(), "RECORD_NOT_FOUND");
        assert_eq!(SessionBlocker::RecordInvalid.code(), "RECORD_INVALID");
        assert_eq!(SessionBlocker::RecordTimeout.code(), "RECORD_TIMEOUT");
        assert_eq!(
            SessionBlocker::DepositPutFailed.code(),
            "DEPOSIT_PUT_FAILED"
        );
        assert_eq!(
            SessionBlocker::DepositWaitingResponse.code(),
            "DEPOSIT_WAITING_RESPONSE"
        );
        assert_eq!(
            SessionBlocker::DepositSuppressed.code(),
            "DEPOSIT_SUPPRESSED"
        );
        assert_eq!(
            SessionBlocker::DepositUnpublished.code(),
            "DEPOSIT_UNPUBLISHED"
        );
        assert_eq!(
            SessionBlocker::IdentityDialFailed.code(),
            "IDENTITY_DIAL_FAILED"
        );
        assert_eq!(
            SessionBlocker::HandshakeDialFailed.code(),
            "HANDSHAKE_DIAL_FAILED"
        );
        assert_eq!(
            SessionBlocker::RelayNoCandidate.code(),
            "RELAY_NO_CANDIDATE"
        );
    }

    #[test]
    fn deposit_stage_is_primary_over_dial_failed_with_ages() {
        let at = 1_000_000;
        let session = Some(Recorded::new(SessionBlocker::HandshakeDialFailed, at));
        // Deposit failed after the dial: deposit primary,
        // dial compact secondary, both ages real.
        let deposit = Some(Recorded::new(SessionBlocker::DepositPutFailed, at + 60_000));
        assert_eq!(
            suffix_observed(session, deposit, false, true, at + 180_000, false),
            "DEPOSIT_PUT_FAILED — deposit not stored on Nostr relays (2 min ago) \
 · HANDSHAKE_DIAL_FAILED (3 min ago)"
        );
        // Deposit in progress also outranks dial failure.
        let deposit = Some(Recorded::new(
            SessionBlocker::DepositWaitingResponse,
            at + 60_000,
        ));
        assert_eq!(
            suffix_observed(session, deposit, false, true, at + 69_000, true),
            "DEPOSIT_WAITING_RESPONSE — deposit Nostr রিলেতে আছে, উত্তরের অপেক্ষায় \
 (৯ সেকেন্ড আগে) · HANDSHAKE_DIAL_FAILED (১ মিনিট আগে)"
        );
        // Dial failure recorded *after* the deposit stage
        // still cannot hide it (separate slots).
        let (primary, secondary) = select(
            Some(Recorded::new(
                SessionBlocker::HandshakeDialFailed,
                at + 600_000,
            )),
            Some(Recorded::new(SessionBlocker::RecordTimeout, at)),
        );
        assert_eq!(primary.unwrap().blocker, SessionBlocker::RecordTimeout);
        assert_eq!(
            secondary.unwrap().blocker,
            SessionBlocker::HandshakeDialFailed
        );
    }

    #[test]
    fn node_down_stays_primary_deposit_secondary() {
        let at = 1_000_000;
        let (primary, secondary) = select(
            Some(Recorded::new(SessionBlocker::NodeDown, at + 60_000)),
            Some(Recorded::new(SessionBlocker::DepositPutFailed, at)),
        );
        assert_eq!(primary.unwrap().blocker, SessionBlocker::NodeDown);
        assert_eq!(secondary.unwrap().blocker, SessionBlocker::DepositPutFailed);
        assert_eq!(
            suffix_observed(
                Some(Recorded::new(SessionBlocker::NodeDown, at)),
                Some(Recorded::new(SessionBlocker::DepositUnpublished, at)),
                false,
                true,
                at + 9_000,
                false
            ),
            "NODE_DOWN — P2P node is not running (9s ago) \
 · DEPOSIT_UNPUBLISHED (9s ago)"
        );
    }

    #[test]
    fn suppressed_shows_stage_age_and_next_retry_not_stale_dial() {
        let at = 1_000_000;
        // Dial failed 31 min ago; suppression has paused
        // dialing since, retry due in 12 min.
        let session = Some(Recorded::new(SessionBlocker::HandshakeDialFailed, at));
        let deposit = Some(Recorded {
            blocker: SessionBlocker::DepositSuppressed,
            at: at + 60_000,
            retry_at: Some(at + 31 * 60_000 + 12 * 60_000),
            relay_counts: None,
        });
        assert_eq!(
            suffix_observed(session, deposit, true, true, at + 31 * 60_000, false),
            "DEPOSIT_SUPPRESSED — deposit pending, dial paused (30 min ago) \
 · retry in 12 min · HANDSHAKE_DIAL_FAILED (31 min ago)"
        );
        // Derived from deposit_active alone (nothing
        // recorded yet): stage + honest retry bound, no
        // fabricated age.
        assert_eq!(
            suffix_observed(session, None, true, true, at + 31 * 60_000, false),
            "DEPOSIT_SUPPRESSED — deposit pending, dial paused \
 · retry within 30 min · HANDSHAKE_DIAL_FAILED (31 min ago)"
        );
        // Retry time passed: stated, not a negative timer.
        let deposit = Some(Recorded {
            blocker: SessionBlocker::DepositSuppressed,
            at,
            retry_at: Some(at + 1_000),
            relay_counts: None,
        });
        assert!(
            suffix_observed(None, deposit, true, true, at + 2_000, true)
                .contains("আবার চেষ্টার সময় হয়েছে")
        );
    }

    #[test]
    fn dial_failed_alone_never_shown_when_deposit_not_running() {
        let at = 1_000_000;
        let session = Some(Recorded::new(SessionBlocker::HandshakeDialFailed, at));
        // No fingerprint: exact why + fresh-invite CTA.
        assert_eq!(
            suffix_observed(session, None, false, false, at + 9_000, false),
            "DEPOSIT_NO_FINGERPRINT — no invite fingerprint \
 · HANDSHAKE_DIAL_FAILED (9s ago) · add fresh invite"
        );
        assert_eq!(
            suffix_observed(session, None, false, false, at + 9_000, true),
            "DEPOSIT_NO_FINGERPRINT — invite fingerprint নেই \
 · HANDSHAKE_DIAL_FAILED (৯ সেকেন্ড আগে) · নতুন invite যোগ করুন"
        );
        // Fingerprint held, deposit not active/recorded:
        // unpublished is the missing half of the story.
        assert_eq!(
            suffix_observed(session, None, false, true, at + 9_000, false),
            "DEPOSIT_UNPUBLISHED — deposit not published yet · HANDSHAKE_DIAL_FAILED (9s ago)"
        );
        // Nothing tried yet, deposit not running either.
        assert_eq!(
            suffix_observed(None, None, false, true, at, false),
            "DEPOSIT_UNPUBLISHED — deposit not published yet"
        );
        // Direct handshake genuinely in flight: no
        // deposit nag, session code alone.
        let waiting = Some(Recorded::new(SessionBlocker::HandshakeWaiting, at));
        assert_eq!(
            suffix_observed(waiting, None, false, true, at + 9_000, false),
            "HANDSHAKE_WAITING — handshake sent, awaiting reply (9s ago)"
        );
    }

    #[test]
    fn fresh_invite_cta_only_for_no_fingerprint_and_record_not_found() {
        let at = 1_000_000;
        for blocker in ALL {
            assert_eq!(
                blocker.needs_fresh_invite(),
                matches!(
                    blocker,
                    SessionBlocker::DepositNoFingerprint | SessionBlocker::RecordNotFound
                ),
                "{blocker:?}"
            );
        }
        let deposit = Some(Recorded::new(SessionBlocker::RecordNotFound, at));
        assert_eq!(
            suffix_observed(None, deposit, false, true, at + 125_000, false),
            "RECORD_NOT_FOUND — identity record not on Nostr relays yet (2 min ago) \
 · add fresh invite"
        );
        assert_eq!(
            suffix_observed(None, deposit, false, true, at + 125_000, true),
            "RECORD_NOT_FOUND — identity record এখনো Nostr রিলেতে নেই (২ মিনিট আগে) \
 · নতুন invite যোগ করুন"
        );
        // Record invalid / timeout: retryable, no CTA.
        for stage in [SessionBlocker::RecordInvalid, SessionBlocker::RecordTimeout] {
            let text = suffix_observed(
                None,
                Some(Recorded::new(stage, at)),
                false,
                true,
                at + 9_000,
                false,
            );
            assert!(text.starts_with(stage.code()), "{text}");
            assert!(!text.contains("fresh invite"), "{text}");
        }
    }

    #[test]
    fn dial_stage_split_and_relay_counts_render() {
        let at = 1_000_000;
        // Identity vs handshake dial failure are distinct
        // chips, EN/BN, each with its age; deposit not
        // running rides primary, dial stage secondary.
        assert_eq!(
            suffix_observed(
                Some(Recorded::new(SessionBlocker::IdentityDialFailed, at)),
                None,
                false,
                true,
                at + 9_000,
                false
            ),
            "DEPOSIT_UNPUBLISHED — deposit not published yet · IDENTITY_DIAL_FAILED (9s ago)"
        );
        assert_eq!(
            suffix_observed(
                Some(Recorded::new(SessionBlocker::HandshakeDialFailed, at)),
                Some(Recorded::new(SessionBlocker::DepositWaitingResponse, at)),
                true,
                true,
                at + 9_000,
                true
            ),
            "DEPOSIT_WAITING_RESPONSE — deposit Nostr রিলেতে আছে, উত্তরের অপেক্ষায় (৯ সেকেন্ড আগে) · HANDSHAKE_DIAL_FAILED (৯ সেকেন্ড আগে)"
        );
        // Relay refusal carries exact counts, primary and
        // secondary, EN/BN digits.
        let relay = Recorded {
            blocker: SessionBlocker::RelayNoCandidate,
            at,
            retry_at: None,
            relay_counts: Some((0, 0)),
        };
        assert_eq!(
            suffix_observed(Some(relay), None, false, false, at + 9_000, false),
            "DEPOSIT_NO_FINGERPRINT — no invite fingerprint · RELAY_NO_CANDIDATE (known 0, ranked 0, 9s ago) · add fresh invite"
        );
        let relay = Recorded {
            relay_counts: Some((3, 0)),
            ..relay
        };
        assert_eq!(
            render_primary(relay, at + 125_000, true),
            "RELAY_NO_CANDIDATE — relay volunteer candidate নেই · জানা ৩, ranked ০ (২ মিনিট আগে)"
        );
        // Registry entry point stores counts in the
        // session slot.
        let peer = "blocker-test-peer-relay";
        clear(peer);
        record_relay(peer, SessionBlocker::RelayNoCandidate, 2, 0, None);
        assert_eq!(
            current_relay(peer).map(|recorded| recorded.blocker),
            Some(SessionBlocker::RelayNoCandidate)
        );
        assert_eq!(current(peer), None);
        clear(peer);
    }

    #[test]
    fn relay_slot_survives_dial_and_deposit_with_exact_counts_and_retry() {
        let peer = "blocker-test-peer-relay-slot";
        clear(peer);
        record_relay(
            peer,
            SessionBlocker::RelayTargetOffline,
            3,
            0,
            Some(now_millis() + 120_000),
        );
        record(peer, SessionBlocker::HandshakeDialFailed);
        record(peer, SessionBlocker::DepositPutFailed);
        assert_eq!(
            current_relay(peer).map(|r| (r.blocker, r.relay_counts)),
            Some((SessionBlocker::RelayTargetOffline, Some((3, 0))))
        );
        let chip = chip_suffix_observed(peer, false, false, true, true);
        assert!(chip.contains("DEPOSIT_PUT_FAILED"), "{chip}");
        assert!(chip.contains("HANDSHAKE_DIAL_FAILED"), "{chip}");
        assert!(
            chip.contains("RELAY_TARGET_OFFLINE (known 3, ranked 0"),
            "{chip}"
        );
        assert!(chip.contains("retry in 2 min"), "{chip}");
        let chip_bn = chip_suffix_observed(peer, true, false, true, true);
        assert!(chip_bn.contains("জানা ৩, ranked ০"), "{chip_bn}");
        // A later successful handshake clears only relay.
        record(peer, SessionBlocker::HandshakeWaiting);
        assert_eq!(current_relay(peer), None);
        clear(peer);
    }

    #[test]
    fn relay_blocker_codes_are_exact() {
        assert_eq!(SessionBlocker::RelayConsentOff.code(), "RELAY_CONSENT_OFF");
        assert_eq!(
            SessionBlocker::RelayPayloadTooLarge.code(),
            "RELAY_PAYLOAD_TOO_LARGE"
        );
        assert_eq!(
            SessionBlocker::RelayBindRejected.code(),
            "RELAY_BIND_REJECTED"
        );
        assert_eq!(
            SessionBlocker::RelayTargetOffline.code(),
            "RELAY_TARGET_OFFLINE"
        );
        assert_eq!(
            SessionBlocker::RelayBindTimeout.code(),
            "RELAY_BIND_TIMEOUT"
        );
        assert_eq!(
            SessionBlocker::RelayCallNoCandidate.code(),
            "RELAY_CALL_NO_CANDIDATE"
        );
        for blocker in [
            SessionBlocker::RelayConsentOff,
            SessionBlocker::RelayPayloadTooLarge,
            SessionBlocker::RelayBindRejected,
            SessionBlocker::RelayTargetOffline,
            SessionBlocker::RelayBindTimeout,
            SessionBlocker::RelayCallNoCandidate,
        ] {
            assert!(blocker.is_relay_stage(), "{blocker:?}");
            assert_eq!(blocker.code(), blocker.to_ui_error().code().as_ref());
            assert_ne!(blocker.explain(false), blocker.explain(true));
        }
    }

    #[test]
    fn registry_slots_do_not_overwrite_each_other() {
        let peer = "blocker-test-peer-deposit";
        clear(peer);
        record(peer, SessionBlocker::DepositPutFailed);
        record(peer, SessionBlocker::HandshakeDialFailed);
        assert_eq!(
            current(peer).map(|(blocker, _)| blocker),
            Some(SessionBlocker::HandshakeDialFailed)
        );
        assert_eq!(
            current_deposit(peer).map(|recorded| recorded.blocker),
            Some(SessionBlocker::DepositPutFailed)
        );
        // Latest within a slot wins; retry deadline kept.
        record_deposit_retry(
            peer,
            SessionBlocker::DepositSuppressed,
            now_millis() + 60_000,
        );
        let deposit = current_deposit(peer).unwrap();
        assert_eq!(deposit.blocker, SessionBlocker::DepositSuppressed);
        assert!(deposit.retry_at.is_some());
        clear_deposit(peer);
        assert_eq!(current_deposit(peer), None);
        assert!(current(peer).is_some());
        clear(peer);
        assert_eq!(current(peer), None);
        assert_eq!(current_deposit(peer), None);
    }

    #[test]
    fn sibling_failure_never_overwrites_primary_waiting_or_publishing() {
        // urgent-sender-finish2: fan-out sibling fetch/put
        // failure after the primary stored.
        for current in [
            SessionBlocker::DepositWaitingResponse,
            SessionBlocker::DepositPublishing,
        ] {
            for sibling in [
                SessionBlocker::DepositFetchFailed,
                SessionBlocker::RecordNotFound,
                SessionBlocker::DepositPutFailed,
                SessionBlocker::DepositPublishing,
                SessionBlocker::DepositDhtOff,
            ] {
                assert!(
                    !deposit_stage_wins(Some(current), false, sibling),
                    "{current:?} vs sibling {sibling:?}"
                );
            }
            // A sibling store proves the same waiting state.
            assert!(deposit_stage_wins(
                Some(current),
                false,
                SessionBlocker::DepositWaitingResponse
            ));
            // The primary's own later stage always wins.
            assert!(deposit_stage_wins(
                Some(current),
                true,
                SessionBlocker::DepositFetchFailed
            ));
        }
        // Sibling failure replaces an older failure / empty.
        assert!(deposit_stage_wins(
            Some(SessionBlocker::DepositPutFailed),
            false,
            SessionBlocker::DepositFetchFailed
        ));
        assert!(deposit_stage_wins(
            None,
            false,
            SessionBlocker::DepositFetchFailed
        ));
        // Registry path: primary WAITING survives sibling.
        let peer = "blocker-test-peer-fanout";
        clear(peer);
        record_deposit_for_device(peer, true, SessionBlocker::DepositWaitingResponse);
        record_deposit_for_device(peer, false, SessionBlocker::DepositFetchFailed);
        assert_eq!(
            current_deposit(peer).map(|r| r.blocker),
            Some(SessionBlocker::DepositWaitingResponse)
        );
        clear(peer);
    }

    #[test]
    fn dht_off_code_is_exact_and_explained_en_bn() {
        assert_eq!(SessionBlocker::DepositDhtOff.code(), "DHT_OFF");
        assert!(SessionBlocker::DepositDhtOff.is_deposit_stage());
        // The recorded stage is only still true while DHT
        // discovery is actually off: pass `dht_enabled:
        // false` (the `suffix_observed` helper hardcodes it
        // on, which correctly derives DEPOSIT_UNPUBLISHED
        // instead — covered by the observed-truth test).
        let suffix_dht_off = |bn| {
            suffix_all(
                None,
                Some(Recorded::new(SessionBlocker::DepositDhtOff, 1_000_000)),
                None,
                DepositFacts {
                    deposit_active: false,
                    has_fingerprint: true,
                    dht_enabled: false,
                },
                1_009_000,
                bn,
            )
        };
        assert_eq!(
            suffix_dht_off(false),
            "DHT_OFF — Nostr relay discovery is off in Settings (9s ago)"
        );
        assert_eq!(
            suffix_dht_off(true),
            "DHT_OFF — Settings-এ Nostr রিলে আবিষ্কার বন্ধ (৯ সেকেন্ড আগে)"
        );
    }

    #[test]
    fn recorded_stage_yields_to_contradicting_observed_facts() {
        let at = 1_000_000;
        let rec = |stage| Some(Recorded::new(stage, at));
        // Suppression window ended: dial is no longer
        // paused, so no DEPOSIT_SUPPRESSED / retry-due lie.
        let suppressed = Some(Recorded {
            blocker: SessionBlocker::DepositSuppressed,
            at,
            retry_at: Some(at + 60_000),
            relay_counts: None,
        });
        assert_eq!(
            suffix_observed(None, suppressed, false, true, at + 3_600_000, false),
            "DEPOSIT_UNPUBLISHED — deposit not published yet"
        );
        // Fresh invite landed: no-fingerprint record and
        // its CTA must not outlive the fingerprint.
        assert_eq!(
            suffix_observed(
                None,
                rec(SessionBlocker::DepositNoFingerprint),
                false,
                true,
                at + 9_000,
                false
            ),
            "DEPOSIT_UNPUBLISHED — deposit not published yet"
        );
        // Deposit active contradicts unpublished/ineligible
        // records: pending + dial paused, never "on DHT".
        for stage in [
            SessionBlocker::DepositUnpublished,
            SessionBlocker::DepositNoFingerprint,
            SessionBlocker::DepositDhtOff,
        ] {
            let text = suffix_observed(None, rec(stage), true, true, at + 9_000, false);
            assert!(
                text.starts_with("DEPOSIT_SUPPRESSED — deposit pending, dial paused"),
                "{stage:?}: {text}"
            );
            assert!(!text.contains("on DHT"), "{text}");
        }
        // Stale publishing with no active deposit is not
        // still publishing; a fresh one is.
        assert_eq!(
            suffix_observed(
                None,
                rec(SessionBlocker::DepositPublishing),
                false,
                true,
                at + PUBLISHING_STALE_MILLIS,
                false
            ),
            "DEPOSIT_UNPUBLISHED — deposit not published yet"
        );
        assert!(
            suffix_observed(
                None,
                rec(SessionBlocker::DepositPublishing),
                false,
                true,
                at + 9_000,
                false
            )
            .starts_with("DEPOSIT_PUBLISHING")
        );
        // Fingerprint lost since the failure: current root
        // cause + CTA, not the older exact failure.
        assert_eq!(
            suffix_observed(
                None,
                rec(SessionBlocker::DepositPutFailed),
                false,
                false,
                at + 9_000,
                false
            ),
            "DEPOSIT_NO_FINGERPRINT — no invite fingerprint · add fresh invite"
        );
        // A stored copy awaiting Respond stays true even
        // if fingerprint/DHT settings changed afterwards.
        assert!(
            suffix_observed(
                None,
                rec(SessionBlocker::DepositWaitingResponse),
                false,
                false,
                at + 9_000,
                false
            )
            .starts_with("DEPOSIT_WAITING_RESPONSE")
        );
    }

    #[test]
    fn dht_off_observed_truth_both_directions() {
        let at = 1_000_000;
        let suffix_dht = |recorded, active, fp, dht_on| {
            suffix_all(
                None,
                recorded,
                None,
                DepositFacts {
                    deposit_active: active,
                    has_fingerprint: fp,
                    dht_enabled: dht_on,
                },
                at + 9_000,
                false,
            )
        };
        // Nothing recorded + DHT off: exact root cause,
        // not a bare DEPOSIT_UNPUBLISHED.
        assert_eq!(
            suffix_dht(None, false, true, false),
            "DHT_OFF — Nostr relay discovery is off in Settings"
        );
        // DHT re-enabled since the record: stale DHT_OFF
        // must not keep blaming Settings.
        assert_eq!(
            suffix_dht(
                Some(Recorded::new(SessionBlocker::DepositDhtOff, at)),
                false,
                true,
                true
            ),
            "DEPOSIT_UNPUBLISHED — deposit not published yet"
        );
        // DHT switched off after an exact failure: the
        // current root cause is primary.
        assert_eq!(
            suffix_dht(
                Some(Recorded::new(SessionBlocker::DepositPutFailed, at)),
                false,
                true,
                false
            ),
            "DHT_OFF — Nostr relay discovery is off in Settings"
        );
        // Stored copy + DHT now off: waiting still true.
        assert!(
            suffix_dht(
                Some(Recorded::new(SessionBlocker::DepositWaitingResponse, at)),
                false,
                true,
                false
            )
            .starts_with("DEPOSIT_WAITING_RESPONSE")
        );
        // BN exact text for the derived stage.
        assert_eq!(
            suffix_all(
                None,
                None,
                None,
                DepositFacts {
                    deposit_active: false,
                    has_fingerprint: true,
                    dht_enabled: false,
                },
                at,
                true,
            ),
            "DHT_OFF — Settings-এ Nostr রিলে আবিষ্কার বন্ধ"
        );
    }

    #[test]
    fn suppressed_recorder_never_erases_exact_stage() {
        let peer = "blocker-test-peer-suppressed";
        clear(peer);
        // Empty slot: suppression fills it, with retry.
        record_deposit_suppressed(peer, now_millis() + 60_000);
        assert_eq!(
            current_deposit(peer).map(|r| r.blocker),
            Some(SessionBlocker::DepositSuppressed)
        );
        // Exact failure stands against a later dial-skip.
        record_deposit(peer, SessionBlocker::DepositPutFailed);
        record_deposit_suppressed(peer, now_millis() + 60_000);
        assert_eq!(
            current_deposit(peer).map(|r| r.blocker),
            Some(SessionBlocker::DepositPutFailed)
        );
        // Stored-and-waiting stands too.
        record_deposit(peer, SessionBlocker::DepositWaitingResponse);
        record_deposit_suppressed(peer, now_millis() + 60_000);
        assert_eq!(
            current_deposit(peer).map(|r| r.blocker),
            Some(SessionBlocker::DepositWaitingResponse)
        );
        // Stale unpublished yields to suppression.
        record_deposit(peer, SessionBlocker::DepositUnpublished);
        record_deposit_suppressed(peer, now_millis() + 60_000);
        assert_eq!(
            current_deposit(peer).map(|r| r.blocker),
            Some(SessionBlocker::DepositSuppressed)
        );
        clear(peer);
    }

    #[test]
    fn compact_code_picks_chip_primary_stage() {
        let peer = "compact-code-test-peer";
        clear(peer);
        assert_eq!(compact_code(peer), None);
        record(peer, SessionBlocker::IdentityWaiting);
        assert_eq!(compact_code(peer), Some("IDENTITY_WAITING"));
        record_deposit(peer, SessionBlocker::DepositWaitingResponse);
        assert_eq!(compact_code(peer), Some("DEPOSIT_WAITING_RESPONSE"));
        record(peer, SessionBlocker::NodeDown);
        assert_eq!(compact_code(peer), Some("NODE_DOWN"));
        clear(peer);
        assert_eq!(compact_code(peer), None);
    }

    #[test]
    fn suffix_names_code_reason_and_real_age() {
        let at = 1_000_000;
        assert_eq!(
            suffix_observed(
                Some(Recorded::new(SessionBlocker::NoCandidate, at)),
                Some(Recorded::new(SessionBlocker::DepositPublishing, at)),
                false,
                true,
                at + 125_000,
                false
            ),
            "DEPOSIT_PUBLISHING — publishing deposit to Nostr relays (2 min ago) \
 · NO_CANDIDATE (2 min ago)"
        );
    }
}
