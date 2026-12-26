//! First-contact DHT bootstrap wiring: signed identity-record
//! publish, sealed contact-request deposit, inbox poll/ingest.
//!
//! Core crypto/records live in
//! `aether_messaging::first_contact_dht`. This module drives
//! them from the node tick so a CGNAT pair with no direct dial
//! and no volunteer relay still exchanges keys, handshakes, and
//! surfaces the contact request:
//!
//! 1. While online (DHT discovery on) we publish our signed-only
//!    identity/prekey record, refreshed every 30 minutes.
//! 2. For a pending-outgoing contact with no session, we fetch
//!    the peer's identity record by invite fingerprint, start
//!    the PQXDH handshake against its bundle, and deposit the
//!    sealed Initiate + contact request into the peer's DHT
//!    inbox. The deposit is republished while pending; direct
//!    re-initiation is suppressed (`deposit_active`) only for
//!    a brief pre-store window or once a put has confirmed
//!    stored, so it cannot overwrite the pending handshake
//!    the deposit's Respond will complete — and a deposit
//!    that stores nowhere does not block the direct path.
//! 3. We poll our own inbox slots; an Initiate deposit is
//!    unsealed, verified, run through the normal handshake +
//!    contact gates, and answered with a Respond deposit back
//!    into the requester's inbox (plus a direct/relay attempt).
//!    A Respond deposit completes our handshake, after which
//!    the ordinary pairwise mailbox carries request/accept/mail.
//!
//! Honest limits are in the core module docs: slot squatting can
//! deny (never impersonate), DHT retention is best-effort, and
//! nothing runs with DHT discovery off.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aether_messaging::contact::{ContactAction, ContactFrame, ContactState};
use aether_messaging::envelope::CustomFrame;
use aether_messaging::first_contact_dht::{
    ChunkedFetch, DEPOSIT_TTL_MILLIS, DepositKind, DepositSeal, FirstContactDeposit,
    FirstContactRecordKind, IDENTITY_RECORD_TTL_MILLIS, INBOX_SLOTS_PER_KIND, IdentityRecordFetch,
    InboxSlotFetch, SealedDeposit, build_identity_record, fetch_chunked, first_contact_epoch,
    inbox_slot, parse_deposit_header, parse_identity_record, poll_inbox, poll_inbox_archive,
    publish_chunked, publish_deposit, publish_stamp, record_fetch_epochs,
    seal_initiate_deposit_to_identity_with_room_redeem, seal_initiate_deposit_with_room_redeem,
    seal_respond_deposit, unseal_deposit,
};
use aether_messaging::prekeys::{PrekeyBundle, encapsulate_to_bundle};
use serde::{Deserialize, Serialize};
use slint::Weak;
use tracing::{info, warn};

use crate::session_blocker_app::{self, SessionBlocker};
use crate::{
    AppState, AppWindow, InitiateOutcome, NodeRequest, RecoveringMutex, app_weak, contact_presence,
    handle_handshake_bytes, is_blocked, linked_devices_app, note_peer_identity, now_millis,
    record_expected_fingerprint, relay_forward_app, rendezvous_app, username_tofu,
};

/// Encrypted-store keys (deposit payloads are sealed, but the
/// peer/fingerprint mapping is still private metadata).
const APP_STATE_DEPOSITS: &str = "first_contact_deposits";
const APP_STATE_PROCESSED: &str = "first_contact_processed";
/// Processed v2: records carry the exact peer+request they
/// consumed so a processed-without-keeper wedge can heal
/// (drop code 21) instead of skipping forever on state
/// alone. Legacy `APP_STATE_PROCESSED` tuples merge in as
/// permanent with no binding recorded, but owe one heal
/// re-ingest (drop code 22): the pre-v2 consume may have
/// run before the request ever surfaced. Every v2 save
/// clears the legacy list in the same atomic batch, so a
/// pruned legacy record can never resurrect on next load.
const APP_STATE_PROCESSED_V2: &str = "first_contact_processed_v2";
/// Identity-record / deposit refresh cadences while online
/// come from the unified DHT value-type policy registry
/// (`aether_p2p::dht_value_policy`, slice1 `refresh_due`
/// callers) so TTL, refresh and listen-emulation poll
/// cannot drift apart. BEP 44 records churn out within
/// hours; the registry cadence keeps live copies without
/// hammering the DHT with chunk puts.
/// Inbox poll cadence (foreground/background/burst) lives in
/// the `FirstContactDeposit` value policy; see
/// `poll_interval_millis`.
/// Listen emulation: mainline DHT has no subscription push
/// (`OpenDHT` `listen` has no BEP 44 equivalent), so a wake ping
/// opens a bounded fast-poll burst — the deposit may still be
/// propagating when the ping lands, and waiting out the 120 s
/// background cadence would strand the contact request.
const BURST_WINDOW_MILLIS: u64 = 60_000;
/// slice1: membership publish cadence comes from its OWN
/// value class via `refresh_due` in
/// `maybe_publish_membership` (it previously reused the
/// identity-record interval — same value today, wrong
/// registry entry, so a policy change to either would have
/// silently desynced).
/// slice1: membership fetch cadence from its own class
/// listen-emulation poll interval.
const MEMBERSHIP_FETCH_INTERVAL_MILLIS: u64 = aether_p2p::DhtValueClass::DeviceMembership
    .policy()
    .poll_foreground_millis;
/// slice1: most devices one first-contact fan-out deposits
/// to (primary + known linked devices). Bounded so a
/// poisoned/huge device list cannot multiply deposits.
const MAX_FANOUT_DEVICES: usize = 8;
/// Minimum gap between deposit-creation attempts per peer
/// (identity-record fetch + handshake initiation).
const DEPOSIT_CREATE_THROTTLE_MILLIS: u64 = 30 * 1000;
/// Republish backoff base after a put stored nowhere /
/// errored: far faster than the 5 min keeper refresh (a
/// deposit that stored nowhere does not exist yet), doubling
/// per consecutive failure to the cap.
const DEPOSIT_REPUBLISH_BACKOFF_BASE_MILLIS: u64 = 30 * 1000;
const DEPOSIT_REPUBLISH_BACKOFF_CAP_MILLIS: u64 = 8 * 60 * 1000;
/// Per-lookup DHT timeout for record/deposit fetches.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);
/// Total budget for one identity-record fetch across all
/// epochs/slots/chunks. Sequential worst case was
/// 3 epochs x 3 slots x chunked fetches at `LOOKUP_TIMEOUT`
/// each (~144 s), longer than the 120 s deposits phase:
/// the phase timeout cancelled the fetch mid-scan, the
/// held-identity fallback and create-throttle stamp after
/// it never ran, and the next round re-fetched identically
/// (livelock, request never deposited). 20 s bounds the
/// scan well inside the phase so the outcome (found /
/// mismatch / timeout) always reaches the fallback logic.
const IDENTITY_FETCH_DEADLINE: Duration = Duration::from_secs(20);

/// Pure budget for the next slot fetch: `(per_lookup,
/// remaining)` where `per_lookup` is the per-lookup timeout
/// clamped to the remaining total deadline and `remaining`
/// is the whole time left in the scan, or `None` once the
/// deadline is spent. The two must not be conflated: a
/// chunked fetch spends its per-lookup timeout twice
/// (manifest lookup, then the parallel chunk lookups), so
/// wrapping the whole slot fetch in `per_lookup` cancels a
/// slot whose manifest already arrived and aborts the scan
/// before later slots are tried. The outer wrap uses
/// `remaining`; only the inner lookups use `per_lookup`.
fn identity_fetch_budget(
    elapsed: Duration,
    per_lookup: Duration,
    total: Duration,
) -> Option<(Duration, Duration)> {
    let remaining = total.checked_sub(elapsed)?;
    if remaining.is_zero() {
        None
    } else {
        Some((per_lookup.min(remaining), remaining))
    }
}
/// urgent-rx-p13-surface-fix: processed deposit ids
/// remembered (dedupe across polls). Soft cap: ids younger
/// than the deposit TTL are never evicted to meet it (an
/// evicted young id re-ingests a still-live deposit), so
/// only grace-window ids (past TTL, inside TTL+24 h) evict
/// oldest-first. 4096 ids x ~85 B JSON (64 hex + stamp)
/// is ~350 KB of store record — far above legitimate
/// first-contact volume (ingest is capped at
/// `MAX_INGEST_PER_ROUND` per poll and deposits are
/// per-contact, not per-message).
const MAX_PROCESSED_DEPOSITS: usize = 4096;
/// urgent-rx-p13-surface-fix: hard anti-flood cap (~2.8 MB
/// at the same ~85 B/id). Only past this may a young id
/// evict, oldest-first and logged: unbounded growth under
/// a sealed-deposit flood is worse than re-ingesting the
/// oldest deposit, whose surface is deduped/healed.
const MAX_PROCESSED_DEPOSITS_HARD: usize = 32_768;
/// Unseal attempts per poll round (anti-spam bound; the rest
/// wait for the next round).
const MAX_INGEST_PER_ROUND: usize = 8;

/// Per-instance first-contact state: every cadence stamp,
/// backoff ledger, deposit claim and vec lock the round
/// drives. Production runs one app instance and uses the
/// process-global instance ([`global_fc`]) exactly as the
/// old statics behaved; the contact simulation gate builds
/// one per simulated phone, which is what makes two
/// instances in one process possible at all — with process
/// globals, instance A's deposit claim suppressed instance
/// B's initiation and their publish stamps overwrote each
/// other.
type KnownMemberships = HashMap<String, (String, u64, Vec<(String, String)>)>;

#[derive(Default)]
pub(crate) struct FirstContactState {
    last_round_millis: AtomicU64,
    burst_until_millis: AtomicU64,
    was_foreground: AtomicBool,
    round_running: AtomicBool,
    // urgent-rx: round generation + start stamp for panic
    // guard / stale takeover (a panicked round must not
    // wedge round_running=true and silence inbox poll).
    round_generation: AtomicU64,
    round_started_millis: AtomicU64,
    round_heartbeat_millis: AtomicU64,
    round_phase_code: AtomicU64,
    round_phase_started_millis: AtomicU64,
    round_stale_phase_code: AtomicU64,
    /// Independent urgent-deposit lane: add-contact must
    /// not queue behind a running routine round's
    /// identity/membership phases (device 2026-12-26:
    /// `sender_create=0`, `round_starts=1`, coalesced=92).
    deposit_lane_running: AtomicBool,
    deposit_lane_generation: AtomicU64,
    deposit_lane_heartbeat_millis: AtomicU64,
    deposit_lane_no_dht_millis: AtomicU64,
    /// Cooldown after lane re-runs exhaust with urgent
    /// work still pending (flag kept, not discarded).
    deposit_lane_cooldown_millis: AtomicU64,
    deposit_lane_starts: AtomicU64,
    /// Single ownership token for `drive_pending_deposits`:
    /// lane and round deposits phase never drive at once.
    deposits_driving: AtomicBool,
    deposits_drive_generation: AtomicU64,
    deposits_drive_claimed_millis: AtomicU64,
    last_no_dht_warn_millis: AtomicU64,
    // urgent-rx: identity/membership publish failure
    // backoff (a stored-nowhere 14-chunk publish must not
    // re-run every 15 s foreground round and starve
    // poll/deposit).
    identity_publish_last_attempt_millis: AtomicU64,
    identity_publish_failures: AtomicU64,
    membership_publish_last_attempt_millis: AtomicU64,
    membership_publish_failures: AtomicU64,
    // urgent-rx-falsify-fix P1-4: value (prekey id /
    // membership seq) of the last publish attempt. A change
    // bypasses failure backoff only until that value has
    // been attempted once; the change flag itself stays
    // true until a publish succeeds, so without this stamp
    // a stored-nowhere publish retried every round forever.
    identity_publish_attempted_prekey_id: AtomicU64,
    membership_publish_attempted_seq: AtomicU64,
    membership_publish_attempted: AtomicBool,
    /// Event-driven deposit request (add contact / queued
    /// message / Send now): next tick starts a deposit-first
    /// round at once, and a round already running re-runs
    /// on completion instead of coalescing it away.
    deposit_urgent: AtomicBool,
    /// Peers an event explicitly requested a deposit for
    /// (`request_deposit_now`): an accepted peer holding a
    /// possibly-zombie session is deposit-eligible while
    /// listed, so the mailbox heal route can re-bootstrap
    /// via the first-contact inbox instead of being skipped
    /// by the session check. Consumed by the create loop.
    urgent_deposit_peers: Mutex<HashSet<String>>,
    /// Peers whose Respond completed a session recently
    /// (peer id -> completion millis). A session that just
    /// completed from a Respond proves the receiver holds
    /// the matching responder ratchet, so it is not a
    /// zombie and the request is not unacked at the
    /// transport layer: recreating an Initiate deposit
    /// would make the receiver replace that ratchet and
    /// churn the handshake hash every resend tick, racing
    /// mailbox frames sealed under the previous hash.
    /// Deposit recreation is suppressed for the same
    /// window a fresh Respond keeper is protected.
    respond_completed_millis: Mutex<HashMap<String, u64>>,
    /// Cached invite bundles re-noted once per boot.
    invite_bundles_restored: AtomicBool,
    /// A non-urgent (cadence/wake/foreground) round was
    /// coalesced into a running round: re-run one ordinary
    /// round on completion. Kept separate from
    /// `deposit_urgent` — coalescing a receiver poll used
    /// to flag deposit-urgent, converting every long round
    /// into a 12x3s deposit-retry loop that delayed the
    /// next inbox poll by >=36s even with no deposits.
    poll_rerun: AtomicBool,
    /// Wake/network requests need the inbox poll before any
    /// potentially slow identity publish, without inheriting
    /// sender-side deposit urgency.
    inbox_urgent: AtomicBool,
    last_identity_publish_millis: AtomicU64,
    last_published_prekey_id: AtomicU64,
    last_membership_publish_millis: AtomicU64,
    last_published_membership_seq: AtomicU64,
    /// slice1 (V4 P0-1): distinguishes "unknown at startup"
    /// from a known published membership seq.
    membership_publish_state_loaded: AtomicBool,
    last_membership_fetch_millis: AtomicU64,
    last_archive_poll_millis: AtomicU64,
    /// Archive sweep gate: no archive poll until one
    /// routine (current+previous epoch) poll has completed
    /// this boot, so a slow archive fetch can never replace
    /// the first routine poll that surfaces fresh requests.
    routine_poll_completed: AtomicBool,
    /// Degraded identity publish (weakest chunk stored on
    /// fewer than 4 nodes): retry at this millis instead of
    /// waiting out the full 30 min refresh — a 1-node copy
    /// can vanish with one node's churn and the peer's
    /// identity fetch then finds nothing. 0 = not degraded.
    identity_publish_retry_after_millis: AtomicU64,
    /// Receiver diagnostics ledger (see
    /// [`inbox_poll_ledger_line`]): last completed inbox
    /// poll fetch stamp + slot outcome counts, and the
    /// last ingest drop code/stamp. Numbers only, so the
    /// status line needs no new UI strings.
    inbox_last_poll_finished_millis: AtomicU64,
    inbox_last_found: AtomicU64,
    inbox_last_not_found: AtomicU64,
    inbox_last_invalid: AtomicU64,
    inbox_last_timed_out: AtomicU64,
    inbox_last_drop_code: AtomicU64,
    /// Per-code drop totals (index = drop code): the
    /// last-code slot alone is overwritten within one
    /// poll, so screenshots could not prove the hop.
    inbox_drop_counts: [AtomicU64; 24],
    inbox_last_drop_millis: AtomicU64,
    /// Routine poll outcome code (see `poll_outcome_code`).
    inbox_last_outcome: AtomicU64,
    /// Archive poll ledger, kept separate so an archive
    /// sweep never overwrites the routine counts above.
    archive_last_poll_finished_millis: AtomicU64,
    archive_last_found: AtomicU64,
    archive_last_not_found: AtomicU64,
    archive_last_invalid: AtomicU64,
    archive_last_timed_out: AtomicU64,
    archive_last_outcome: AtomicU64,
    /// Diag totals since boot (routine + archive) for
    /// ingest outcomes that used to skip silently:
    /// deposits handed to `ingest_deposit`, framed
    /// deposits confirmed surfaced-or-terminal, and
    /// first-match skips (processed / keeper shield /
    /// retry backoff / ingest cap). Numbers only.
    inbox_ingested_total: AtomicU64,
    inbox_surfaced_total: AtomicU64,
    inbox_skip_processed_total: AtomicU64,
    inbox_skip_shield_total: AtomicU64,
    inbox_skip_backoff_total: AtomicU64,
    inbox_skip_cap_total: AtomicU64,
    /// Last trust-gate discard reason at drop code 12
    /// (see `admit_discard_code`); 0 = none this boot.
    inbox_last_admit_discard_code: AtomicU64,
    /// Last first-contact wake outcome token code:
    /// 0 never, 1 `WAKE_PINGED`, 2 `WAKE_NO_ENDPOINT`,
    /// 3 `WAKE_THROTTLED`, 4 `WAKE_FCM_NO_CREDENTIALS`,
    /// 5 `WAKE_FAILED`. Diagnostics token, no peer id.
    last_wake_code: AtomicU64,
    last_wake_millis: AtomicU64,
    /// Sender-side Initiate deposit diagnostic totals. Aggregate-only:
    /// never store peer/device ids or DHT keys. A started publish
    /// without a completed outcome is in-flight or interrupted.
    tick_calls: AtomicU64,
    round_starts: AtomicU64,
    round_coalesced: AtomicU64,
    round_stale_takeovers: AtomicU64,
    round_no_dht: AtomicU64,
    sender_create_calls: AtomicU64,
    sender_create_deferred: AtomicU64,
    sender_identity_found: AtomicU64,
    sender_identity_not_found: AtomicU64,
    sender_identity_invalid: AtomicU64,
    sender_identity_timeout: AtomicU64,
    sender_identity_error: AtomicU64,
    sender_publish_started: AtomicU64,
    sender_publish_healthy: AtomicU64,
    sender_publish_degraded: AtomicU64,
    sender_publish_empty: AtomicU64,
    sender_publish_slots: AtomicU64,
    sender_publish_stored_at_sum: AtomicU64,
    sender_publish_errors: AtomicU64,
    sender_publish_readback_verified: AtomicU64,
    sender_publish_last_finished_millis: AtomicU64,
    /// Own identity-record publish ledger: attempts that
    /// reached the relay publish, outcome split, last
    /// weakest-chunk `stored_at`, and gate refusals
    /// (hidden / no endpoint / not due / backoff). A
    /// peer's `sender_identity_not_found` is only
    /// diagnosable if this side proves it published.
    identity_publish_attempts: AtomicU64,
    identity_publish_healthy: AtomicU64,
    identity_publish_degraded: AtomicU64,
    identity_publish_empty: AtomicU64,
    identity_publish_last_stored_at: AtomicU64,
    identity_publish_gated: AtomicU64,
    identity_publish_readback_verified: AtomicU64,
    identity_publish_readback_failed: AtomicU64,
    /// Verified invite bundles handed in by invite parsing
    /// (see [`note_verified_invite_bundle`]): deposit
    /// creation seals to one directly, skipping the DHT
    /// identity-record fetch. Keyed by endpoint id.
    verified_invite_bundles: Mutex<HashMap<String, VerifiedInviteBundle>>,
    /// Peers whose deposit handshake is pending this boot,
    /// with creation millis (see `deposit_active_in`).
    active_deposits: Mutex<HashMap<String, u64>>,
    /// Peers whose deposit stored somewhere at least once
    /// this boot.
    published_deposits: Mutex<HashSet<String>>,
    /// Targets whose previous deposit was retired (dead /
    /// recreation-due) and whose next creation must fetch
    /// the fresh identity record instead of re-sealing to
    /// a cached invite bundle. Survives the dead-path
    /// clearing `published_deposits` — checking that set
    /// in `create_deposit` was dead on the normal path,
    /// because retirement removed the target first, so a
    /// rotated signed prekey repeated undecryptable.
    recreation_refetch_targets: Mutex<HashSet<String>>,
    /// slice1: verified device lists for fan-out planning.
    known_memberships: Mutex<KnownMemberships>,
    create_attempts: Mutex<HashMap<String, u64>>,
    /// Per-peer stamp of the last missing-fingerprint
    /// re-resolve attempt. Separate ledger from
    /// `create_attempts`: sharing it made a successful
    /// resolve stamp the very throttle the same-round
    /// create check then read, so creation always waited
    /// out 30 s despite the fingerprint just being pinned.
    fingerprint_resolve_attempts: Mutex<HashMap<String, u64>>,
    /// urgent-sender-finish2: per-peer stamp of the last
    /// preliminary fan-out membership fetch (identity +
    /// membership + announcements in
    /// `create_deposits_for_peer`). It was unstamped: when
    /// every target already had a session/deposit, no
    /// create ran, no throttle stamp was taken, and the
    /// preliminary fetch re-ran every round.
    prelim_membership_attempts: Mutex<HashMap<String, u64>>,
    /// Serializes load-modify-save of the persisted vecs.
    deposits_vec_lock: Mutex<()>,
    processed_vec_lock: Mutex<()>,
    pending_responds_vec_lock: Mutex<()>,
    /// urgent-rx: transient ingest failure backoff ledger.
    ingest_failures: Mutex<HashMap<String, (u64, u64)>>,
    /// Serializes deposit-create vs direct-dial establish
    /// claim segments (see [`establish_claim_lock`]).
    establish_claim_lock: RecoveringMutex<()>,
}

impl FirstContactState {
    pub(crate) fn new() -> Self {
        Self::default()
    }
}

/// The production instance: one phone, one state, exactly
/// the old process-global behaviour.
fn global_fc() -> &'static FirstContactState {
    static GLOBAL: std::sync::OnceLock<FirstContactState> = std::sync::OnceLock::new();
    GLOBAL.get_or_init(FirstContactState::new)
}

/// Ingest drop codes for the receiver ledger (stable
/// numbers, surfaced verbatim in diagnostics):
/// 1 header, 2 signed-prekey decap, 3 identity unavailable,
/// 4 identity-KEM decap, 5 unseal/verify, 6 self deposit,
/// 7 blocked, 8 fingerprint mismatch, 9 identity rejected,
/// 10 bad endpoint id, 11 bad contact frame, 12 trust-gate
/// discard (reason: `admit_discard_code`), 13 frame-less hold, 14 handshake transient,
/// 15 not recorded processed (surface owed), 16 Respond
/// transient, 17 Respond rejected, 18 inbox poll fetch error,
/// 19 keeper shield lifted (unsurfaced source re-ingested),
/// 20 keeper shield lifted (stale book state names a
/// different request than the keeper source),
/// 21 processed-without-keeper heal (processed record
/// names a request no longer surfaced exact; re-ingested),
/// 22 legacy processed heal (pre-v2 permanent record with
/// no exact binding re-ingested once to surface it),
/// 23 room redeem unsettled (source not consumed).
fn note_inbox_drop(fc: &FirstContactState, code: u64) {
    if let Some(count) = usize::try_from(code)
        .ok()
        .and_then(|i| fc.inbox_drop_counts.get(i))
    {
        count.fetch_add(1, Ordering::SeqCst);
    }
    fc.inbox_last_drop_code.store(code, Ordering::SeqCst);
    fc.inbox_last_drop_millis
        .store(now_millis(), Ordering::SeqCst);
}

/// Stable codes for the trust-gate discard reason behind
/// drop code 12: 0 admit/none, 1 blocked, 2 revoked
/// device, 3 already accepted, 4 identity changed,
/// 5 discarded by cutoff, 6 cooldown, 7 credential
/// expired. Exhaustive: a new `DiscardReason` variant is
/// a compile error forcing a code assignment.
fn admit_discard_code(admission: aether_messaging::trust::RequestAdmission) -> u64 {
    use aether_messaging::trust::{DiscardReason, RequestAdmission};
    match admission {
        RequestAdmission::Admit => 0,
        RequestAdmission::Discard(DiscardReason::Blocked) => 1,
        RequestAdmission::Discard(DiscardReason::RevokedDevice) => 2,
        RequestAdmission::Discard(DiscardReason::AlreadyAccepted) => 3,
        RequestAdmission::Discard(DiscardReason::IdentityChanged) => 4,
        RequestAdmission::Discard(DiscardReason::DiscardedByCutoff) => 5,
        RequestAdmission::Discard(DiscardReason::Cooldown) => 6,
        RequestAdmission::Discard(DiscardReason::CredentialExpired) => 7,
    }
}

/// Poll outcome codes for the receiver ledger: 0 never,
/// 1 found, 2 empty, 3 invalid, 4 `timed_out`, 5 error.
/// Pure (unit-tested): a found slot outranks invalid /
/// `timed_out` noise in sibling slots; invalid outranks a
/// timeout (bytes exist but do not verify is the more
/// specific diagnosis).
fn poll_outcome_code(found: u64, invalid: u64, timed_out: u64) -> u64 {
    if found > 0 {
        1
    } else if invalid > 0 {
        3
    } else if timed_out > 0 {
        4
    } else {
        2
    }
}

fn poll_outcome_name(code: u64) -> &'static str {
    match code {
        1 => "found",
        2 => "empty",
        3 => "invalid",
        4 => "timed_out",
        5 => "error",
        _ => "never",
    }
}

fn round_phase_code(name: &str) -> u64 {
    match name {
        "pre_round" => 1,
        "inbox_poll" => 2,
        "identity_record" => 3,
        "pending_responds" => 4,
        "deposits" => 5,
        "membership_publish" => 6,
        "membership_fetch" => 7,
        "channel_descriptors" => 8,
        "deposit_retry" => 9,
        _ => 0,
    }
}

fn round_phase_name(code: u64) -> &'static str {
    match code {
        1 => "pre_round",
        2 => "inbox_poll",
        3 => "identity_record",
        4 => "pending_responds",
        5 => "deposits",
        6 => "membership_publish",
        7 => "membership_fetch",
        8 => "channel_descriptors",
        9 => "deposit_retry",
        _ => "idle",
    }
}

fn note_round_phase(fc: &FirstContactState, name: &str) {
    let now = now_millis();
    fc.round_phase_started_millis.store(now, Ordering::SeqCst);
    fc.round_phase_code
        .store(round_phase_code(name), Ordering::SeqCst);
    fc.round_heartbeat_millis.store(now, Ordering::SeqCst);
}

/// Age of a ledger stamp for display: `-1` when the event
/// never happened (stamp 0), so a raw epoch alone never
/// has to be eyeballed against the current clock.
fn ledger_age_millis(stamp_millis: u64, now_millis: u64) -> i64 {
    if stamp_millis == 0 {
        -1
    } else {
        i64::try_from(now_millis.saturating_sub(stamp_millis)).unwrap_or(i64::MAX)
    }
}

/// Receiver ledger for the DHT status line: last completed
/// routine inbox poll (age + outcome + found/`not_found`/
/// invalid/`timed_out` slot counts), the archive sweep's
/// own counts (never overwriting the routine ones), and
/// the last ingest drop code/age. Codes/numbers only — no
/// peer ids, no new UI strings.
fn drop_counts_token(fc: &FirstContactState) -> String {
    let parts: Vec<String> = fc
        .inbox_drop_counts
        .iter()
        .enumerate()
        .filter_map(|(code, count)| {
            let count = count.load(Ordering::SeqCst);
            (count > 0).then(|| format!("{code}:{count}"))
        })
        .collect();
    if parts.is_empty() {
        "-".to_string()
    } else {
        parts.join(",")
    }
}

/// Aggregate one sender-side Initiate publish result. `stored_at`
/// is BEP 44's weakest-chunk replication receipt, not a count of
/// unique DHT nodes across attempts. Error strings remain local to
/// existing warnings and are deliberately not exported.
fn record_sender_publish_outcome(fc: &FirstContactState, outcome: &DepositPublishOutcome) {
    if outcome.healthy() {
        fc.sender_publish_healthy.fetch_add(1, Ordering::SeqCst);
    } else if outcome.degraded() {
        fc.sender_publish_degraded.fetch_add(1, Ordering::SeqCst);
    } else {
        fc.sender_publish_empty.fetch_add(1, Ordering::SeqCst);
    }
    fc.sender_publish_slots
        .fetch_add(outcome.slots_tried as u64, Ordering::SeqCst);
    fc.sender_publish_stored_at_sum
        .fetch_add(u64::from(outcome.best_stored_at), Ordering::SeqCst);
    fc.sender_publish_errors
        .fetch_add(outcome.errors as u64, Ordering::SeqCst);
    if outcome.verified_stored_at > 0 {
        fc.sender_publish_readback_verified
            .fetch_add(1, Ordering::SeqCst);
    }
    fc.sender_publish_last_finished_millis
        .store(now_millis(), Ordering::SeqCst);
}

/// Scrubbed at source: raw epoch never emitted; age carries staleness.
pub(crate) fn inbox_poll_ledger_line() -> String {
    let fc = global_fc();
    let now = now_millis();
    let finished = fc.inbox_last_poll_finished_millis.load(Ordering::SeqCst);
    let archive_finished = fc.archive_last_poll_finished_millis.load(Ordering::SeqCst);
    let drop = fc.inbox_last_drop_millis.load(Ordering::SeqCst);
    format!(
        "inbox_poll age_ms={} outcome={} found={} not_found={} invalid={} timed_out={} archive_age_ms={} archive_outcome={} archive_found={} archive_not_found={} archive_invalid={} archive_timed_out={} drop_code={} drop_age_ms={} ingested_total={} surfaced_total={} skip_processed={} skip_shield={} skip_backoff={} skip_cap={} admit_discard_code={} drop_counts={} wake_code={} wake_age_ms={} sender_create={} sender_deferred={} sender_identity_found={} sender_identity_not_found={} sender_identity_invalid={} sender_identity_timeout={} sender_identity_error={} sender_publish_started={} sender_publish_age_ms={} sender_publish_healthy={} sender_publish_degraded={} sender_publish_empty={} sender_publish_slots={} sender_publish_stored_at_sum={} sender_publish_errors={} sender_publish_readback_verified={} tick={} round_starts={} round_coalesced={} stale_takeovers={} no_dht_rounds={} round_running={} phase={} phase_age_ms={} stale_phase={} lane_starts={} lane_running={} identity_publish_attempts={} identity_publish_healthy={} identity_publish_degraded={} identity_publish_empty={} identity_publish_last_stored_at={} identity_publish_gated={} identity_publish_readback_verified={} identity_publish_readback_failed={}",
        ledger_age_millis(finished, now),
        poll_outcome_name(fc.inbox_last_outcome.load(Ordering::SeqCst)),
        fc.inbox_last_found.load(Ordering::SeqCst),
        fc.inbox_last_not_found.load(Ordering::SeqCst),
        fc.inbox_last_invalid.load(Ordering::SeqCst),
        fc.inbox_last_timed_out.load(Ordering::SeqCst),
        ledger_age_millis(archive_finished, now),
        poll_outcome_name(fc.archive_last_outcome.load(Ordering::SeqCst)),
        fc.archive_last_found.load(Ordering::SeqCst),
        fc.archive_last_not_found.load(Ordering::SeqCst),
        fc.archive_last_invalid.load(Ordering::SeqCst),
        fc.archive_last_timed_out.load(Ordering::SeqCst),
        fc.inbox_last_drop_code.load(Ordering::SeqCst),
        ledger_age_millis(drop, now),
        fc.inbox_ingested_total.load(Ordering::SeqCst),
        fc.inbox_surfaced_total.load(Ordering::SeqCst),
        fc.inbox_skip_processed_total.load(Ordering::SeqCst),
        fc.inbox_skip_shield_total.load(Ordering::SeqCst),
        fc.inbox_skip_backoff_total.load(Ordering::SeqCst),
        fc.inbox_skip_cap_total.load(Ordering::SeqCst),
        fc.inbox_last_admit_discard_code.load(Ordering::SeqCst),
        drop_counts_token(fc),
        fc.last_wake_code.load(Ordering::SeqCst),
        ledger_age_millis(fc.last_wake_millis.load(Ordering::SeqCst), now),
        fc.sender_create_calls.load(Ordering::SeqCst),
        fc.sender_create_deferred.load(Ordering::SeqCst),
        fc.sender_identity_found.load(Ordering::SeqCst),
        fc.sender_identity_not_found.load(Ordering::SeqCst),
        fc.sender_identity_invalid.load(Ordering::SeqCst),
        fc.sender_identity_timeout.load(Ordering::SeqCst),
        fc.sender_identity_error.load(Ordering::SeqCst),
        fc.sender_publish_started.load(Ordering::SeqCst),
        ledger_age_millis(
            fc.sender_publish_last_finished_millis
                .load(Ordering::SeqCst),
            now
        ),
        fc.sender_publish_healthy.load(Ordering::SeqCst),
        fc.sender_publish_degraded.load(Ordering::SeqCst),
        fc.sender_publish_empty.load(Ordering::SeqCst),
        fc.sender_publish_slots.load(Ordering::SeqCst),
        fc.sender_publish_stored_at_sum.load(Ordering::SeqCst),
        fc.sender_publish_errors.load(Ordering::SeqCst),
        fc.sender_publish_readback_verified.load(Ordering::SeqCst),
        fc.tick_calls.load(Ordering::SeqCst),
        fc.round_starts.load(Ordering::SeqCst),
        fc.round_coalesced.load(Ordering::SeqCst),
        fc.round_stale_takeovers.load(Ordering::SeqCst),
        fc.round_no_dht.load(Ordering::SeqCst),
        u64::from(fc.round_running.load(Ordering::SeqCst)),
        round_phase_name(fc.round_phase_code.load(Ordering::SeqCst)),
        ledger_age_millis(fc.round_phase_started_millis.load(Ordering::SeqCst), now),
        round_phase_name(fc.round_stale_phase_code.load(Ordering::SeqCst)),
        fc.deposit_lane_starts.load(Ordering::SeqCst),
        u64::from(fc.deposit_lane_running.load(Ordering::SeqCst)),
        fc.identity_publish_attempts.load(Ordering::SeqCst),
        fc.identity_publish_healthy.load(Ordering::SeqCst),
        fc.identity_publish_degraded.load(Ordering::SeqCst),
        fc.identity_publish_empty.load(Ordering::SeqCst),
        fc.identity_publish_last_stored_at.load(Ordering::SeqCst),
        fc.identity_publish_gated.load(Ordering::SeqCst),
        fc.identity_publish_readback_verified.load(Ordering::SeqCst),
        fc.identity_publish_readback_failed.load(Ordering::SeqCst),
    )
}

/// A prekey bundle carried by a verified invite (slice 2
/// parses the invite; this is the hand-off hook). Deposit
/// creation seals to it directly and skips the DHT
/// identity-record fetch, so a first contact whose record
/// has not propagated (or whose slot is squatted) still
/// deposits. The bundle must be signed-only, exactly like
/// an identity-record bundle.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedInviteBundle {
    /// Endpoint id the invite names.
    pub(crate) endpoint_id: String,
    /// Invite-pinned identity fingerprint (hex).
    pub(crate) fingerprint: String,
    /// Signed-only prekey bundle from the invite.
    pub(crate) bundle: PrekeyBundle,
}

/// Pure invite-bundle acceptance (unit-tested): endpoint
/// named, signed-only, bundle fingerprint equals the
/// invite pin, and the bundle verifies fresh at `now`.
/// Anything else is refused here so deposit creation can
/// never seal to an unverified bundle.
fn verified_invite_bundle_accepted(invite: &VerifiedInviteBundle, now: u64) -> bool {
    !invite.endpoint_id.is_empty()
        && invite.bundle.one_time_prekeys.is_empty()
        && invite.bundle.fingerprint() == invite.fingerprint.trim().to_ascii_lowercase()
        && invite.bundle.verify(now, Some(&invite.fingerprint)).is_ok()
}

/// Hand a verified invite bundle to first contact (invite
/// parse / add-contact path). Returns whether it was
/// accepted; a refused bundle leaves any previous entry
/// for the endpoint untouched.
pub(crate) fn note_verified_invite_bundle(invite: VerifiedInviteBundle) -> bool {
    note_verified_invite_bundle_in(global_fc(), invite)
}

/// Per-instance [`note_verified_invite_bundle`].
pub(crate) fn note_verified_invite_bundle_in(
    fc: &FirstContactState,
    invite: VerifiedInviteBundle,
) -> bool {
    if !verified_invite_bundle_accepted(&invite, now_millis()) {
        warn!(
            "first-contact verified invite bundle for {} refused (endpoint/fingerprint/bundle check)",
            invite.endpoint_id
        );
        return false;
    }
    fc.verified_invite_bundles.lock().is_ok_and(|mut bundles| {
        bundles.insert(invite.endpoint_id.clone(), invite);
        true
    })
}

/// Drop a held invite bundle (contact declined / removed /
/// superseded by a fresher invite handled by re-noting).
pub(crate) fn clear_verified_invite_bundle(endpoint_id: &str) {
    if let Ok(mut bundles) = global_fc().verified_invite_bundles.lock() {
        bundles.remove(endpoint_id);
    }
}

/// The held invite bundle for `device_id` when it still
/// matches `fingerprint` and verifies fresh; a stale or
/// mismatched entry is dropped so creation falls back to
/// the DHT fetch instead of sealing to dead keys.
fn held_verified_invite_bundle(
    fc: &FirstContactState,
    device_id: &str,
    fingerprint: &str,
    now: u64,
) -> Option<PrekeyBundle> {
    let mut bundles = fc.verified_invite_bundles.lock().ok()?;
    let invite = bundles.get(device_id)?;
    let usable = invite
        .fingerprint
        .trim()
        .eq_ignore_ascii_case(fingerprint.trim())
        && verified_invite_bundle_accepted(invite, now);
    if usable {
        Some(invite.bundle.clone())
    } else {
        bundles.remove(device_id);
        None
    }
}

/// Synchronous single round against an explicit store:
/// the simulation gate's entry point (and the honest shape
/// of "one round" for tests). Runs the exact production
/// phase order (`round_order`: non-urgent identity record
/// first, then inbox poll, pending Responds, deposits and
/// membership/channel maintenance; urgent inbox poll,
/// then deposits)
/// on `state`'s runtime
/// and returns when the round is done. Must not be called
/// from inside that runtime (it blocks on it). A round
/// already running for this instance coalesces to an
/// urgent re-run flag, never a concurrent second round.
#[cfg(test)]
pub(crate) fn round_once(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    store: &aether_p2p::SharedDhtStore,
) {
    struct RoundGuard<'a>(&'a FirstContactState);
    impl Drop for RoundGuard<'_> {
        fn drop(&mut self) {
            self.0.round_running.store(false, Ordering::SeqCst);
        }
    }
    if round_start_decision(fc.round_running.swap(true, Ordering::SeqCst))
        == RoundStart::CoalesceUrgent
    {
        fc.deposit_urgent.store(true, Ordering::SeqCst);
        return;
    }
    let _guard = RoundGuard(fc);
    fc.last_round_millis.store(now_millis(), Ordering::SeqCst);
    // An urgent flag raised before this round (add contact /
    // queued message / deposit deferred behind a dial) runs
    // deposit-first, exactly like the production tick path.
    let priority = if take_deposit_urgent(fc) {
        RoundPriority::DepositUrgent
    } else {
        RoundPriority::Routine
    };
    state
        .runtime
        .block_on(round_with(state, fc, &**store, priority));
    // An urgent flag raised mid-round is honoured by the
    // caller's next round_once / tick, not by looping here:
    // simulation rounds are explicit and countable.
}

/// Simulation time-passage seam (test-only): clear every
/// retry backoff/throttle stamp so the next round retries
/// immediately, modelling the minutes of cadence that
/// would pass on a phone. Persisted deposit/respond
/// attempt stamps are zeroed the same way.
#[cfg(test)]
pub(crate) fn clear_retry_backoffs(fc: &FirstContactState, state: &AppState) {
    fc.identity_publish_last_attempt_millis
        .store(0, Ordering::SeqCst);
    fc.identity_publish_failures.store(0, Ordering::SeqCst);
    fc.membership_publish_last_attempt_millis
        .store(0, Ordering::SeqCst);
    fc.membership_publish_failures.store(0, Ordering::SeqCst);
    // urgent-rx-falsify-fix P1-4: attempted-value stamps
    // reset with the backoffs they latch.
    fc.identity_publish_attempted_prekey_id
        .store(0, Ordering::SeqCst);
    fc.membership_publish_attempted_seq
        .store(0, Ordering::SeqCst);
    fc.membership_publish_attempted
        .store(false, Ordering::SeqCst);
    fc.last_identity_publish_millis.store(0, Ordering::SeqCst);
    fc.identity_publish_retry_after_millis
        .store(0, Ordering::SeqCst);
    fc.last_membership_fetch_millis.store(0, Ordering::SeqCst);
    fc.last_archive_poll_millis.store(0, Ordering::SeqCst);
    if let Ok(mut attempts) = fc.create_attempts.lock() {
        attempts.clear();
    }
    if let Ok(mut attempts) = fc.prelim_membership_attempts.lock() {
        attempts.clear();
    }
    if let Ok(mut attempts) = fc.fingerprint_resolve_attempts.lock() {
        attempts.clear();
    }
    if let Ok(mut failures) = fc.ingest_failures.lock() {
        failures.clear();
    }
    update_deposits(state, fc, |deposits| {
        for deposit in deposits {
            deposit.last_attempt_millis = 0;
            deposit.publish_failures = 0;
            deposit.degraded_retry_after_millis = 0;
        }
    });
    update_pending_responds(state, fc, |pending| {
        for entry in pending {
            entry.last_attempt_millis = 0;
            entry.publish_failures = 0;
            entry.degraded_retry_after_millis = 0;
        }
    });
}

// urgent-rx: round generation + start stamp for panic
// guard / stale takeover (a panicked round must not wedge
// fc.round_running=true and silence inbox poll forever).
// urgent-rx: identity/membership publish failure backoff
// (a stored-nowhere 14-chunk publish must not re-run every
// 15 s foreground round and starve poll/deposit).

/// urgent-rx: pure publish retry backoff: 30 s doubling to
/// an 8 min cap (unit-tested).
fn publish_backoff_millis(consecutive_failures: u64) -> u64 {
    if consecutive_failures == 0 {
        return 0;
    }
    let shift = (consecutive_failures - 1).min(4);
    (30_000u64 << shift).min(8 * 60 * 1000)
}

/// urgent-rx-falsify-fix P1-4 pure: a changed value (prekey
/// rotation / membership seq change) bypasses failure
/// backoff only for the first attempt at that value
/// (`change_attempted` = the attempted-value stamp already
/// equals the current value). Thereafter the ordinary
/// backoff governs, however long the change flag stays up.
fn publish_attempt_due(
    changed: bool,
    change_attempted: bool,
    consecutive_failures: u64,
    last_attempt_millis: u64,
    now_millis: u64,
) -> bool {
    if changed && !change_attempted {
        return true;
    }
    now_millis.saturating_sub(last_attempt_millis) >= publish_backoff_millis(consecutive_failures)
}

/// Healthy store threshold, shared by identity records
/// and deposits: the weakest chunk stored on at least
/// this many nodes. Below it (1..4) the publish is
/// degraded — one node's churn can erase the only copy —
/// so it retries in 90 s, is never reported as a full
/// success (`DEPOSIT_WAITING_RESPONSE` / confirmed-store
/// suppression for deposits, the 30 min refresh for the
/// identity record), and extra slot copies are tried
/// first (see `publish_deposit_copies` and the identity
/// slots 1/2 copies).
const HEALTHY_STORED_AT: u32 = 4; // = aether_p2p HEALTHY_RELAY_OKS
const DEGRADED_RETRY_MILLIS: u64 = 90 * 1000;
const IDENTITY_PUBLISH_DEGRADED_RETRY_MILLIS: u64 = DEGRADED_RETRY_MILLIS;

fn store_healthy(stored_at: u32) -> bool {
    stored_at >= HEALTHY_STORED_AT
}

fn store_degraded(stored_at: u32) -> bool {
    stored_at > 0 && stored_at < HEALTHY_STORED_AT
}

fn identity_publish_degraded(stored_at: u32) -> bool {
    store_degraded(stored_at)
}

/// Identity-record slots: slot 0 is the original (old
/// peers fetch only it); copies go to slots 1 and 2 until
/// one slot stores healthy, and fetches cover all three,
/// so a squatted / weakly-stored slot 0 cannot hide the
/// record. Wire-compatible: same record kind and payload,
/// only the slot byte of the chunk keys differs.
const IDENTITY_RECORD_SLOTS: [u8; 3] = [0, 1, 2];

/// urgent-rx: pure stale-round check (unit-tested).
fn round_stale(started_millis: u64, now_millis: u64) -> bool {
    started_millis != 0 && now_millis.saturating_sub(started_millis) >= 180_000
}

/// urgent-rx falsification: a glare back-deposit may carry
/// our contact-request frame only with real outgoing
/// consent (pending-outgoing request we made, or an
/// accepted contact). Pending-incoming / declined / no
/// entry = handshake-only, never a fabricated request
/// (crossed-request auto-accept would bypass consent).
fn glare_contact_frame_allowed(state: Option<ContactState>) -> bool {
    matches!(
        state,
        Some(ContactState::PendingOutgoing | ContactState::Accepted)
    )
}

/// Sessionless-accept seal: an Accepted peer's deposit must
/// carry the bound Accept frame, never a fresh Request.
/// Sealing Request (the old behaviour, incl. room-redeem
/// accepts tapped with no session) surfaced a new
/// `PendingIncoming` on the scanner under the issuer's
/// conversation pair — conversation split, accept lost.
/// The Accept echoes our pair and binds the peer's crossed
/// pair, so ingest converges on one conversation.
fn deposit_contact_frame(
    entry: &aether_messaging::contact::ContactEntry,
    local_peer_id: &str,
    display_name: &str,
    now: u64,
) -> ContactFrame {
    let accepted = entry.state == ContactState::Accepted;
    ContactFrame {
        action: if accepted {
            ContactAction::Accept
        } else {
            ContactAction::Request
        },
        request_id: entry.request_id,
        peer_id: local_peer_id.to_string(),
        conversation_id: entry.conversation_id,
        display_name: (!display_name.is_empty()).then(|| display_name.to_string()),
        greeting: None,
        created_millis: now,
        crossed_request_id: accepted.then_some(entry.peer_request_id).flatten(),
        crossed_conversation_id: accepted.then_some(entry.peer_conversation_id).flatten(),
    }
}

/// Pure consent gate for a deposit-carried Accept: only a
/// peer we requested (`PendingOutgoing` — incl. room scanner)
/// or already Accepted may unlock us. Anything else holds
/// for retry, never installs consent from a stranger.
fn deposit_accept_consented(states: &[Option<ContactState>]) -> bool {
    states.iter().any(|state| {
        matches!(
            state,
            Some(ContactState::PendingOutgoing | ContactState::Accepted)
        )
    })
}

/// urgent-rx falsification: round start decision. A stale
/// round is NEVER taken over concurrently — two rounds
/// racing load-modify-save persisted stores and double
/// ingest is worse than a delayed round; DHT put/lookup
/// are individually timeout-bounded, and the panic guard
/// resets a dead round. Stale = coalesce + urgent re-run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoundStart {
    Start,
    CoalesceUrgent,
}

fn round_start_decision(running: bool) -> RoundStart {
    if running {
        RoundStart::CoalesceUrgent
    } else {
        RoundStart::Start
    }
}

/// A wake needs an inbox-first round without triggering the
/// sender-side deposit retry path. Keep all three request
/// classes distinct when a running round coalesces them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoundPriority {
    Routine,
    InboxFirst,
    // Production urgent deposits run on the independent
    // deposit lane; this ordering is exercised by the
    // test-only `round_once` path and ordering contract.
    #[cfg_attr(not(test), expect(dead_code, reason = "test-only round_once ordering"))]
    DepositUrgent,
}

fn coalesce_round_priority(fc: &FirstContactState, priority: RoundPriority) {
    match priority {
        RoundPriority::Routine => fc.poll_rerun.store(true, Ordering::SeqCst),
        RoundPriority::InboxFirst => fc.inbox_urgent.store(true, Ordering::SeqCst),
        RoundPriority::DepositUrgent => fc.deposit_urgent.store(true, Ordering::SeqCst),
    }
}

fn request_round_start(
    fc: &FirstContactState,
    running: bool,
    priority: RoundPriority,
) -> RoundStart {
    let decision = round_start_decision(running);
    if decision == RoundStart::CoalesceUrgent {
        coalesce_round_priority(fc, priority);
    }
    decision
}

/// Consume pending poll requests once a round is known idle.
/// Inbox-first dominates ordinary cadence; deposit urgency is
/// handled separately by its sender retry loop.
fn take_pending_poll_priority(fc: &FirstContactState) -> Option<RoundPriority> {
    let inbox_first = fc.inbox_urgent.swap(false, Ordering::SeqCst);
    let routine = fc.poll_rerun.swap(false, Ordering::SeqCst);
    if inbox_first {
        Some(RoundPriority::InboxFirst)
    } else if routine {
        Some(RoundPriority::Routine)
    } else {
        None
    }
}

/// Event-driven deposit request (add contact / queued
/// message / Send now): next tick starts a deposit-first
/// round at once, and a round already running re-runs on
/// completion instead of coalescing the request away.
/// slice1 (V4 P0-1): last-published membership seq/millis
/// are persisted; `loaded` distinguishes "unknown at
/// startup" (never published / pre-persistence install)
/// from a known seq. Unknown must NOT read as a Change
/// while hidden, or every hidden startup leaks one
/// membership publish.
const APP_STATE_MEMBERSHIP_PUBLISHED: &str = "membership_last_published";

/// slice1: pure membership publish decision. Returns the
/// publish kind when publishing is allowed at all.
/// Hidden: only a *known* seq change (link/revoke since
/// the last stored publish) may publish; unknown-at-
/// startup is treated as Refresh and gated.
fn membership_publish_kind(
    hidden: bool,
    book_seq: u64,
    last_published_seq: Option<u64>,
) -> Option<aether_p2p::PublishKind> {
    let kind = match last_published_seq {
        Some(seq) if seq != book_seq => aether_p2p::PublishKind::Change,
        Some(_) => aether_p2p::PublishKind::Refresh,
        // Unknown: visible may publish (first publish);
        // hidden may not claim a change it cannot prove.
        None if hidden => return None,
        None => aether_p2p::PublishKind::Change,
    };
    aether_p2p::hidden_publish_allowed(hidden, aether_p2p::DhtValueClass::DeviceMembership, kind)
        .then_some(kind)
}

/// Load persisted (seq, millis) once; returns known seq.
fn load_membership_publish_state(state: &Arc<AppState>, fc: &FirstContactState) -> Option<u64> {
    if !fc
        .membership_publish_state_loaded
        .swap(true, Ordering::SeqCst)
    {
        if let Ok(Some((seq, millis))) = state
            .store
            .get_app_state::<(u64, u64)>(APP_STATE_MEMBERSHIP_PUBLISHED)
        {
            fc.last_published_membership_seq
                .store(seq, Ordering::SeqCst);
            fc.last_membership_publish_millis
                .store(millis, Ordering::SeqCst);
            return Some(seq);
        }
        return None;
    }
    // Loaded earlier this boot: known only if a publish
    // (persisted or this boot) recorded a seq. Seq 0 with
    // millis 0 = never published.
    let millis = fc.last_membership_publish_millis.load(Ordering::SeqCst);
    (millis != 0).then(|| fc.last_published_membership_seq.load(Ordering::SeqCst))
}

// Peers whose deposit handshake is pending *this boot*, with
// creation millis. The pending handshake itself is in-memory
// only, so a persisted deposit from a previous boot must never
// suppress direct initiation — it is recreated fresh instead.
// Suppression is also time-boxed (see `deposit_active`): a
// recipient who never answers must not block the direct path
// for the deposit's whole 7-day life.

// Peers whose deposit actually stored somewhere on the DHT at
// least once this boot. A deposit that stored nowhere must not
// suppress direct initiation.

/// How long a confirmed-stored deposit suppresses direct
/// re-initiation while awaiting its Respond. Past this the
/// direct path may overwrite the pending handshake; a late
/// Respond then fails completion and a fresh deposit
/// follows — bounded, never a 7-day wedge.
const DEPOSIT_SUPPRESS_MILLIS: u64 = 30 * 60 * 1000;
/// Pre-store grace: from claim/creation until the first put
/// confirms stored, direct re-initiation is suppressed for
/// at most this long (the first put is normally in flight).
/// A deposit that has stored nowhere past this window must
/// not keep blocking direct establish for the full
/// confirmed-store window — the keeper still republishes it
/// (`deposit_pending` is unchanged), but the direct path
/// may proceed.
const DEPOSIT_PRE_STORE_SUPPRESS_MILLIS: u64 = 2 * 60 * 1000;

/// Pure suppression decision (unit-tested): suppress iff
/// the claim is within the pre-store window (age
/// `<= DEPOSIT_PRE_STORE_SUPPRESS_MILLIS`, stored or not),
/// or a put has confirmed stored (`published_deposits`,
/// inserted only on a healthy store,
/// `stored_at >= HEALTHY_STORED_AT`) and the claim is
/// still inside the confirmed-store window (age
/// `< DEPOSIT_SUPPRESS_MILLIS`).
fn deposit_suppresses(created_millis: u64, now_millis: u64, confirmed_stored: bool) -> bool {
    let age = now_millis.saturating_sub(created_millis);
    age <= DEPOSIT_PRE_STORE_SUPPRESS_MILLIS || (confirmed_stored && age < DEPOSIT_SUPPRESS_MILLIS)
}

/// When suppression ends for a claim in its current state:
/// the pre-store window end (+1 ms, the window is
/// inclusive) until a store confirms, then the
/// confirmed-store window end.
fn deposit_suppression_end(created_millis: u64, confirmed_stored: bool) -> u64 {
    if confirmed_stored {
        created_millis.saturating_add(DEPOSIT_SUPPRESS_MILLIS)
    } else {
        created_millis.saturating_add(DEPOSIT_PRE_STORE_SUPPRESS_MILLIS + 1)
    }
}

/// slice1: known device lists learned from verified DHT
/// membership records: identity peer id -> `(device id,
/// device fingerprint)` pairs. This is what makes
/// first-contact fan-out possible before any session (the
/// session-carried signed list only arrives after contact).
fn note_known_membership(
    fc: &FirstContactState,
    peer_id: &str,
    membership: &aether_messaging::device_membership_dht::DeviceMembership,
) -> bool {
    let mut devices: Vec<(String, String)> = membership
        .devices
        .iter()
        .map(|d| (d.device_id.clone(), d.fingerprint.clone()))
        .collect();
    devices.sort();
    let Ok(mut known) = fc.known_memberships.lock() else {
        return false;
    };
    // Seq floor per identity fingerprint: a replayed
    // older signed membership must never downgrade the
    // held list, but a rotated identity under the same
    // endpoint restarts seq and must not inherit the
    // old floor/device list.
    match known.get(peer_id) {
        Some((held_fp, seq, held))
            if *held_fp == membership.fingerprint
                && (membership.seq < *seq || (membership.seq == *seq && *held != devices)) =>
        {
            false
        }
        _ => {
            known.insert(
                peer_id.to_string(),
                (membership.fingerprint.clone(), membership.seq, devices),
            );
            true
        }
    }
}

/// Pure deposit session-skip: a held session skips the
/// deposit except the primary target of an unacked
/// outgoing request (asymmetric receiver) or an urgent
/// primary. A fresh Respond keeper owed (`respond_owed`)
/// or a just-completed Respond (`respond_recent`) proves
/// the session is live, so neither bypass may create a
/// redundant Initiate that overwrites the Respond's slot.
#[expect(clippy::fn_params_excessive_bools)] // truth-table inputs, unit-tested exhaustively
fn deposit_session_skip(
    has_session: bool,
    pending_outgoing: bool,
    respond_recent: bool,
    respond_owed: bool,
    urgent_primary: bool,
    is_primary: bool,
) -> bool {
    has_session
        && !(((pending_outgoing && !respond_recent && !respond_owed) || urgent_primary)
            && is_primary)
}

/// slice1: plan first-contact fan-out targets: the primary
/// first, then every known device with a usable fingerprint
/// (a device without one cannot be addressed or verified —
/// never deposit to an unverified identity), deduplicated
/// by device and fingerprint, never ourselves, capped.
/// Pure for tests.
fn fanout_targets(
    primary_id: &str,
    primary_fingerprint: &str,
    known_devices: &[(String, String)],
    self_id: &str,
) -> Vec<(String, String)> {
    let mut targets: Vec<(String, String)> = Vec::new();
    let mut push = |device_id: &str, fingerprint: &str| {
        if device_id.is_empty()
            || fingerprint.is_empty()
            || device_id == self_id
            || targets.len() >= MAX_FANOUT_DEVICES
            || targets
                .iter()
                .any(|(id, fp)| id == device_id || fp == fingerprint)
        {
            return;
        }
        targets.push((device_id.to_string(), fingerprint.to_string()));
    };
    push(primary_id, primary_fingerprint);
    for (device_id, fingerprint) in known_devices {
        push(device_id, fingerprint);
    }
    targets
}

/// Device a persisted deposit copy targets (pre-fan-out
/// deposits have no device id and target the primary).
fn deposit_target(deposit: &PendingDeposit) -> &str {
    if deposit.device_id.is_empty() {
        &deposit.peer_id
    } else {
        &deposit.device_id
    }
}

/// Whether a first-contact deposit handshake is pending for
/// `peer_id` this boot. Direct initiation must not overwrite
/// the pending handshake the deposit's Respond will complete.
pub(crate) fn deposit_active(peer_id: &str) -> bool {
    deposit_active_in(global_fc(), peer_id)
}

/// Per-instance [`deposit_active`] (simulation gate).
pub(crate) fn deposit_active_in(fc: &FirstContactState, peer_id: &str) -> bool {
    let Some(created) = fc
        .active_deposits
        .lock()
        .ok()
        .and_then(|active| active.get(peer_id).copied())
    else {
        return false;
    };
    // `published_deposits` is inserted only where a publish
    // receipt reports a healthy store, so membership is
    // the confirmed-store fact. Locks are taken one at a
    // time (never nested), as at every insert/remove site.
    let confirmed_stored = fc
        .published_deposits
        .lock()
        .is_ok_and(|published| published.contains(peer_id));
    deposit_suppresses(created, now_millis(), confirmed_stored)
}

/// When direct initiation may resume for a peer whose
/// deposit currently suppresses it, if it does: the
/// pre-store window end while unstored, the
/// confirmed-store window end once stored. `None` when
/// nothing is suppressing (no claim, unstored past the
/// pre-store window, or past the confirmed window), so a
/// stale claim never records a suppression chip.
pub(crate) fn deposit_suppression_retry_at(peer_id: &str) -> Option<u64> {
    let fc = global_fc();
    let created = fc
        .active_deposits
        .lock()
        .ok()
        .and_then(|active| active.get(peer_id).copied())?;
    let confirmed_stored = fc
        .published_deposits
        .lock()
        .is_ok_and(|published| published.contains(peer_id));
    deposit_suppresses(created, now_millis(), confirmed_stored)
        .then(|| deposit_suppression_end(created, confirmed_stored))
}

/// Record `DEPOSIT_SUPPRESSED` with `retry_at` at a site that
/// skipped direct initiation because a deposit owns the
/// pending handshake — the chip then explains the paused
/// dial instead of showing a stale `DIAL_FAILED`. Guarded in
/// `session_blocker_app`: suppression can start at
/// creation, before any confirmed store, so it must never erase an
/// exact stage (`DEPOSIT_PUT_FAILED`, `RECORD_NOT_FOUND`,
/// `DEPOSIT_WAITING_RESPONSE`, …).
pub(crate) fn record_deposit_suppressed(peer_id: &str) {
    if let Some(retry_at) = deposit_suppression_retry_at(peer_id) {
        session_blocker_app::record_deposit_suppressed(peer_id, retry_at);
    }
}

/// Whether a deposit handshake is pending this boot at all
/// (published or not, suppression window or not): creation and
/// republish bookkeeping key off this, not [`deposit_active`].
fn deposit_pending(fc: &FirstContactState, peer_id: &str) -> bool {
    fc.active_deposits
        .lock()
        .is_ok_and(|active| active.contains_key(peer_id))
}

/// Claim the deposit-pending slot for `peer_id` before any
/// pending handshake is installed: from the claim on,
/// `deposit_active` suppresses direct re-initiation for
/// the pre-store window (and the confirmed-store window
/// once a put stores) and `deposit_pending` blocks a
/// concurrent create, so the
/// handshake installed next has exactly one owner. Returns
/// the claim stamp, or `None` when another owner already
/// holds the slot (concurrent create / glare back-deposit).
fn claim_deposit_pending(fc: &FirstContactState, peer_id: &str, now: u64) -> Option<u64> {
    {
        let mut active = fc.active_deposits.lock().ok()?;
        if active.contains_key(peer_id) {
            return None;
        }
        active.insert(peer_id.to_string(), now);
    }
    // A fresh claim is unstored until its own put confirms:
    // drop any confirmed flag left by a retired deposit for
    // this peer, or it would extend this claim's
    // suppression past the pre-store window on a store
    // that belongs to the old handshake.
    if let Ok(mut published) = fc.published_deposits.lock() {
        published.remove(peer_id);
    }
    Some(now)
}

/// Release a claim taken by [`claim_deposit_pending`], only
/// if it is still ours (a newer owner may have replaced it
/// after recreation retired ours).
fn release_deposit_claim(fc: &FirstContactState, peer_id: &str, claim_stamp: u64) {
    if let Ok(mut active) = fc.active_deposits.lock()
        && active.get(peer_id) == Some(&claim_stamp)
    {
        active.remove(peer_id);
    }
}

/// Serializes the synchronous establish segments of the
/// deposit-create path and the direct-dial path: claim
/// check + pending-handshake install + inflight mark must
/// be atomic against each other, or a concurrent establish
/// overwrites the pending handshake the other path's
/// Respond will complete. Held only across sync code
/// (never across an await).
pub(crate) fn establish_claim_lock() -> &'static RecoveringMutex<()> {
    &global_fc().establish_claim_lock
}

/// One pending outgoing deposit, persisted so it can be
/// republished across epoch rollover within this boot.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingDeposit {
    peer_id: String,
    /// slice1: device this copy was deposited to (fan-out).
    /// Empty in deposits persisted before fan-out existed;
    /// those target the primary (`peer_id`).
    #[serde(default)]
    device_id: String,
    recipient_fingerprint: String,
    slot: u8,
    /// Sealed payload, hex (JSON number arrays would bloat it 4x).
    payload_hex: String,
    deposit_id_hex: String,
    created_millis: u64,
    expires_millis: u64,
    last_published_millis: u64,
    /// Last publish attempt (success or failure); drives
    /// the fast republish backoff after stored-nowhere.
    #[serde(default)]
    last_attempt_millis: u64,
    /// Consecutive publish failures (stored nowhere /
    /// error); reset on a stored publish.
    #[serde(default)]
    publish_failures: u32,
    /// urgent-rx: source Initiate deposit id for a glare
    /// back-deposit; urgent-rx-p13-surface: recorded
    /// processed once this keeper persist is verified AND
    /// the contact request is confirmed surfaced/terminal,
    /// before the publish await.
    /// Empty otherwise.
    #[serde(default)]
    source_deposit_id_hex: String,
    /// Exact contact request the source deposit carried
    /// (keeper-exact shield): the keeper may shield its
    /// source only while THIS request is surfaced/terminal,
    /// never because a stale book entry for an older
    /// request is `PendingIncoming`/Declined. `"frameless"`
    /// = source carried no contact frame (terminal by
    /// construction); empty = legacy keeper persisted
    /// before this binding (unprovable, heal re-ingests).
    #[serde(default)]
    source_request_id: String,
    /// Exact request id sealed in payload; rotation makes
    /// it stale (peer replay guard rejects old id forever).
    /// "frameless" = handshake-only; empty = legacy.
    #[serde(default)]
    carried_request_id: String,
    /// Publish attempts so far (initial put + keeper
    /// republishes); drives slot rotation so a phase-locked
    /// slot collision / squatter on the deterministic slot
    /// cannot hide this deposit forever — the recipient
    /// polls every slot.
    #[serde(default)]
    publish_attempts: u64,
    /// Sealed payload carries a room-redeem proof. A
    /// redeem scanned after this deposit was created is
    /// not in the frozen payload; such a deposit retires
    /// immediately so recreation carries the redeem
    /// inside the room's 10-minute expiry instead of
    /// after the 30-minute recreation window.
    #[serde(default)]
    carries_room_redeem: bool,
    /// Sealed payload carries an Accept contact frame.
    /// A deposit frozen as Request before the user
    /// accepted retires immediately once the book is
    /// Accepted, so recreation carries the Accept
    /// instead of republishing a stale Request for up
    /// to the 30-minute recreation window.
    #[serde(default)]
    carries_accept: bool,
    /// Degraded store (weakest chunk on 1..4 nodes after
    /// every slot copy): republish at this millis (90 s
    /// retry), never the keeper cadence a healthy store
    /// earns. 0 = not degraded.
    #[serde(default)]
    degraded_retry_after_millis: u64,
}

const FRAMELESS_CARRIED_REQUEST: &str = "frameless";

fn carried_request_id_of(entry: Option<&aether_messaging::contact::ContactEntry>) -> String {
    entry.map_or_else(
        || FRAMELESS_CARRIED_REQUEST.to_string(),
        |entry| entry.request_id.to_string(),
    )
}

fn carried_request_stale(
    carried_request_id: &str,
    glare_back_deposit: bool,
    book: Option<(ContactState, uuid::Uuid)>,
) -> bool {
    match book {
        Some((ContactState::PendingOutgoing | ContactState::Accepted, request_id)) => {
            carried_request_id != request_id.to_string()
        }
        Some((ContactState::Blocked | ContactState::Declined, _)) => true,
        _ => {
            carried_request_id != FRAMELESS_CARRIED_REQUEST
                && !(carried_request_id.is_empty() && glare_back_deposit)
        }
    }
}

/// Slot for publish attempt `attempt` of a `kind` deposit
/// whose deterministic base slot is `base_slot`: attempt 0
/// is the base slot within the kind's half, each republish
/// rotates one slot on inside that half only. Keeper slot
/// partition 4+4: Initiate rotates through `0..4`, Respond
/// through `4..8`, so the two keepers can never overwrite
/// each other. A legacy persisted base slot (pre-partition
/// `0..8`) normalises by `% INBOX_SLOTS_PER_KIND` — the
/// legacy slot modulo 4 is exactly the within-half index
/// `inbox_slot` now derives. Two senders of one kind
/// colliding on one slot (or a squatter re-putting garbage
/// there) phase-lock at keeper cadence and the recipient
/// only ever sees whoever published last; rotation breaks
/// the lock within one republish.
fn deposit_slot_for_attempt(base_slot: u8, kind: DepositKind, attempt: u64) -> u8 {
    let offset = u8::try_from(attempt % u64::from(INBOX_SLOTS_PER_KIND)).unwrap_or(0);
    let within_half =
        (base_slot % INBOX_SLOTS_PER_KIND).wrapping_add(offset) % INBOX_SLOTS_PER_KIND;
    match kind {
        DepositKind::Initiate => within_half,
        DepositKind::Respond => within_half + INBOX_SLOTS_PER_KIND,
    }
}

/// Slot copies for one deposit publish, starting at
/// `base_slot` and rotating through every slot of the
/// kind's half exactly once (pure, unit-tested). The
/// recipient polls all inbox slots and dedupes by deposit
/// id, so extra copies are wire-compatible with old peers;
/// copies never spray into the other kind's half.
fn deposit_copy_slots(base_slot: u8, kind: DepositKind) -> [u8; INBOX_SLOTS_PER_KIND as usize] {
    let mut slots = [0u8; INBOX_SLOTS_PER_KIND as usize];
    for (offset, slot) in slots.iter_mut().enumerate() {
        *slot = deposit_slot_for_attempt(base_slot, kind, u64::try_from(offset).unwrap_or(0));
    }
    slots
}

/// Read-back probes per publish: a put receipt
/// (`stored_at >= HEALTHY_STORED_AT`) proves nodes acked
/// the put, not that the recipient can fetch the record
/// back (churn / bad neighbourhood / squatter overwrite
/// between put and poll). Two probes bound the extra
/// lookups; an unverified copy earns one next-slot copy,
/// never a spray across the whole half.
const DEPOSIT_READBACK_MAX_PROBES: usize = 2;
/// Whole-probe budget (manifest + chunks), so read-back
/// cannot eat the deposits phase: worst case
/// `2 * 6 s` on top of the puts.
const DEPOSIT_READBACK_TIMEOUT: Duration = Duration::from_secs(6);

/// Pure: keep publishing slot copies while nothing stored
/// anywhere, or while the stored copy is not yet
/// read-back verified and a probe remains. A verified
/// copy already exists in its slot; spraying copies into
/// every remaining slot overwrites other senders'
/// deposits there (one record per slot), so in glare the
/// last writer would own all slots and the crossed
/// request would never surface. Unverified/degraded
/// stores earn the 90 s retry instead.
fn deposit_copy_should_continue(
    best_stored_at: u32,
    slots_tried: usize,
    readback_verified: bool,
    readback_probes: usize,
) -> bool {
    slots_tried < usize::from(INBOX_SLOTS_PER_KIND)
        && (best_stored_at == 0
            || (!readback_verified && readback_probes < DEPOSIT_READBACK_MAX_PROBES))
}

/// Pure: a read-back fetch verifies the deposit only if
/// the exact sealed payload comes back. A different
/// payload in the slot (squatter / crossed sender) or
/// any non-`Found` outcome verifies nothing.
fn deposit_readback_verified(fetch: &ChunkedFetch, payload: &[u8]) -> bool {
    matches!(fetch, ChunkedFetch::Found { payload: found, .. } if found == payload)
}

/// Pure: `stored_at` the outcome may claim. An
/// unverified healthy receipt is capped into the
/// degraded band, so keeper cadence, WAITING stage and
/// direct-dial suppression are never earned on receipt
/// alone; the 90 s degraded retry re-publishes (slot
/// rotates) and re-probes.
fn deposit_effective_stored_at(best_stored_at: u32, verified_stored_at: u32) -> u32 {
    if verified_stored_at > 0 {
        // Claim only what a fetchable copy proved: a healthy
        // receipt on an unverified copy must not inflate a
        // weak verified copy into WAITING/suppression.
        verified_stored_at
    } else {
        best_stored_at.min(HEALTHY_STORED_AT - 1)
    }
}

/// Pure per-copy fold: only a copy whose OWN probe verified
/// contributes its receipt to the verified count.
fn deposit_verified_stored_at(current: u32, receipt_stored_at: u32, copy_verified: bool) -> u32 {
    if copy_verified {
        current.max(receipt_stored_at)
    } else {
        current
    }
}

/// Outcome of one multi-slot deposit publish: the best
/// (largest) weakest-chunk `stored_at` across copies,
/// plus whether any stored copy was read back verbatim.
struct DepositPublishOutcome {
    best_stored_at: u32,
    slots_tried: usize,
    verified_stored_at: u32,
    readback_probes: usize,
    last_error: Option<String>,
    /// Number of slot publish calls that returned an error.
    /// Error strings remain local to logs and are not exported.
    errors: usize,
}

impl DepositPublishOutcome {
    fn effective_stored_at(&self) -> u32 {
        deposit_effective_stored_at(self.best_stored_at, self.verified_stored_at)
    }

    fn healthy(&self) -> bool {
        store_healthy(self.effective_stored_at())
    }

    fn degraded(&self) -> bool {
        store_degraded(self.effective_stored_at())
    }

    /// Stored (receipt) but no copy read back verbatim:
    /// the exact stage is `DEPOSIT_READBACK_FAILED`, not a
    /// generic publishing/weak-store stage.
    fn readback_failed(&self) -> bool {
        self.best_stored_at > 0 && self.readback_probes > 0 && self.verified_stored_at == 0
    }

    fn degraded_stage(&self) -> SessionBlocker {
        if self.readback_failed() {
            SessionBlocker::DepositReadbackFailed
        } else {
            SessionBlocker::DepositPublishing
        }
    }
}

/// Publish a sealed deposit into successive inbox slots
/// of its kind's half until a stored copy reads back
/// verbatim, all slots of the half were tried, or the
/// read-back probe budget is spent. A weakly stored,
/// stored-nowhere or unverifiable copy in one slot
/// (squatter, bad neighbourhood, churn) must not be the
/// deposit's only existence proof when the recipient
/// polls every slot and dedupes identical payloads.
/// Receipt-only health previously earned WAITING +
/// suppression for a deposit nobody could fetch.
async fn publish_deposit_copies(
    dht: &dyn aether_p2p::DhtRecordStore,
    recipient_fingerprint: &str,
    base_slot: u8,
    kind: DepositKind,
    sealed: &SealedDeposit,
    now: u64,
) -> DepositPublishOutcome {
    let mut outcome = DepositPublishOutcome {
        best_stored_at: 0,
        slots_tried: 0,
        verified_stored_at: 0,
        readback_probes: 0,
        last_error: None,
        errors: 0,
    };
    for slot in deposit_copy_slots(base_slot, kind) {
        if !deposit_copy_should_continue(
            outcome.best_stored_at,
            outcome.slots_tried,
            outcome.verified_stored_at > 0,
            outcome.readback_probes,
        ) {
            break;
        }
        outcome.slots_tried += 1;
        match publish_deposit(dht, recipient_fingerprint, slot, sealed, now).await {
            Ok(receipt) => {
                outcome.best_stored_at = outcome.best_stored_at.max(receipt.stored_at);
                if receipt.stored_at == 0 || outcome.readback_probes >= DEPOSIT_READBACK_MAX_PROBES
                {
                    continue;
                }
                outcome.readback_probes += 1;
                let probe_now = publish_stamp(now, now_millis());
                let probe = tokio::time::timeout(
                    DEPOSIT_READBACK_TIMEOUT,
                    fetch_chunked(
                        dht,
                        recipient_fingerprint,
                        FirstContactRecordKind::Inbox,
                        slot,
                        first_contact_epoch(probe_now),
                        probe_now,
                        DEPOSIT_READBACK_TIMEOUT,
                    ),
                )
                .await;
                let copy_verified = matches!(
                    &probe,
                    Ok(Ok(fetch)) if deposit_readback_verified(fetch, &sealed.payload)
                );
                outcome.verified_stored_at = deposit_verified_stored_at(
                    outcome.verified_stored_at,
                    receipt.stored_at,
                    copy_verified,
                );
                if !copy_verified {
                    warn!(
                        "DEPOSIT_READBACK_FAILED slot={slot} probe={} stored_at={} outcome={}",
                        outcome.readback_probes,
                        receipt.stored_at,
                        match &probe {
                            Ok(Ok(ChunkedFetch::Found { .. })) => "different_payload",
                            Ok(Ok(ChunkedFetch::NotFound)) => "not_found",
                            Ok(Ok(ChunkedFetch::Invalid(_))) => "invalid",
                            Ok(Ok(ChunkedFetch::TimedOut)) => "timed_out",
                            Ok(Err(_)) => "fetch_error",
                            Err(_) => "probe_timeout",
                        }
                    );
                }
            }
            Err(e) => {
                outcome.errors += 1;
                outcome.last_error = Some(e.to_string());
            }
        }
    }
    outcome
}

/// Pure: apply a deposit publish outcome to its persisted
/// entry. Healthy earns the keeper cadence; degraded
/// stamps the 90 s retry and is not a full success (no
/// `last_published_millis` advance, so a never-healthy
/// deposit still reads unpublished); stored-nowhere
/// counts a failure for the fast backoff.
fn apply_deposit_publish_outcome(entry: &mut PendingDeposit, best_stored_at: u32, now: u64) {
    entry.last_attempt_millis = now;
    if store_healthy(best_stored_at) {
        entry.last_published_millis = now;
        entry.publish_failures = 0;
        entry.degraded_retry_after_millis = 0;
    } else if store_degraded(best_stored_at) {
        entry.publish_failures = 0;
        entry.degraded_retry_after_millis = now.saturating_add(DEGRADED_RETRY_MILLIS);
    } else {
        entry.publish_failures = entry.publish_failures.saturating_add(1);
        entry.degraded_retry_after_millis = 0;
    }
}

// Serializes load-modify-save of the deposits vec:
// concurrent keeper/ingest/create paths rewriting the
// whole vec lost each other's deposits.

/// Load-modify-save under the vec lock; closure must not
/// await (std lock, held briefly).
fn update_deposits(
    state: &AppState,
    fc: &FirstContactState,
    update: impl FnOnce(&mut Vec<PendingDeposit>),
) {
    let _guard = fc
        .deposits_vec_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut deposits = load_deposits(state);
    update(&mut deposits);
    save_deposits(state, &deposits);
}

fn load_deposits(state: &AppState) -> Vec<PendingDeposit> {
    state
        .store
        .get_app_state::<Vec<PendingDeposit>>(APP_STATE_DEPOSITS)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_deposits(state: &AppState, deposits: &[PendingDeposit]) {
    if let Err(e) = state.store.put_app_state(APP_STATE_DEPOSITS, &deposits) {
        warn!("first-contact deposits persist failed: {e}");
    }
}

/// One consumed deposit. `permanent` = permanent-invalid
/// or legacy tuple: skip forever (within prune window),
/// except a legacy record whose one-shot heal is still
/// owed (below). Non-permanent records name the exact
/// request whose surface consumed the source; the poll
/// skip then holds only while that exact request is
/// still surfaced/terminal — if the book entry regressed
/// (deleted, crossed `PendingOutgoing`, replaced by a
/// newer request) and no keeper shields the source, the
/// deposit re-ingests (drop code 21) instead of the
/// request being wedged behind a bare processed id.
/// `legacy` marks a record that came from (or was
/// cross-marked by) the pre-v2 tuple list: it was
/// consumed with no exact peer+request binding, so it
/// may be the old consume-before-surface wedge.
/// `heal_consumed` closes that heal: the first terminal
/// re-record after the heal re-ingest (exact surface or
/// permanent verdict) sets it, so the heal never
/// re-arms. Records written by this build are never
/// `legacy`, and old v2 JSON defaults both flags false
/// (a v2-only permanent record owes no heal; a migrated
/// legacy record is cross-marked on load while the
/// legacy list still exists, then persists the flag).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct ProcessedDeposit {
    id: String,
    at: u64,
    #[serde(default)]
    peer_id: String,
    /// Exact request id, `"frameless"`, or empty (legacy /
    /// permanent-invalid with no request binding).
    #[serde(default)]
    request_id: String,
    #[serde(default)]
    permanent: bool,
    #[serde(default)]
    legacy: bool,
    #[serde(default)]
    heal_consumed: bool,
}

impl ProcessedDeposit {
    /// Legacy one-shot heal still owed: a pre-v2 permanent
    /// record no terminal re-record has closed yet.
    fn legacy_heal_owed(&self) -> bool {
        self.permanent && self.legacy && !self.heal_consumed
    }
}

/// Merge the pre-v2 tuple list into the v2 records
/// (pure). A legacy id already in v2 cross-marks that
/// record `legacy` (its stamp/binding win: an earlier
/// build may already have migrated the poison into v2
/// while leaving the tuple list behind); a legacy-only
/// id appends as a permanent, heal-owed record.
fn merge_legacy_processed(
    mut processed: Vec<ProcessedDeposit>,
    legacy: Vec<(String, u64)>,
) -> Vec<ProcessedDeposit> {
    for (id, at) in legacy {
        let mut known = false;
        for entry in processed.iter_mut().filter(|entry| entry.id == id) {
            entry.legacy = true;
            if entry.permanent {
                entry.heal_consumed = false;
            }
            known = true;
        }
        if !known {
            processed.push(ProcessedDeposit {
                id,
                at,
                peer_id: String::new(),
                request_id: String::new(),
                permanent: true,
                legacy: true,
                heal_consumed: false,
            });
        }
    }
    processed
}

fn load_processed(state: &AppState) -> Vec<ProcessedDeposit> {
    let processed = state
        .store
        .get_app_state::<Vec<ProcessedDeposit>>(APP_STATE_PROCESSED_V2)
        .ok()
        .flatten()
        .unwrap_or_default();
    let legacy = state
        .store
        .get_app_state::<Vec<(String, u64)>>(APP_STATE_PROCESSED)
        .ok()
        .flatten()
        .unwrap_or_default();
    merge_legacy_processed(processed, legacy)
}

/// Persist the v2 records and clear the legacy tuple
/// list in ONE atomic batch. Writing v2 alone left the
/// tuples behind: a legacy record pruned from the v2
/// vec resurrected as a permanent veto on the next load.
/// A failed batch writes nothing, so the legacy list
/// survives for the next save to retry the migration.
fn save_processed_and_clear_legacy(state: &AppState, processed: &[ProcessedDeposit]) {
    let values = (
        serde_json::to_value(processed),
        serde_json::to_value(Vec::<(String, u64)>::new()),
    );
    let (Ok(processed_value), Ok(legacy_clear)) = values else {
        warn!("first-contact processed serialise failed; legacy list left for retry");
        return;
    };
    if let Err(e) = state.store.put_app_state_batch(&[
        (APP_STATE_PROCESSED_V2, processed_value),
        (APP_STATE_PROCESSED, legacy_clear),
    ]) {
        warn!("first-contact processed persist failed: {e}");
    }
}

/// urgent-rx-p13-surface-fix pure: prune past deposit
/// TTL + 24 h dedupe window; evict oldest grace-window
/// ids (age >= deposit TTL) down to the soft cap, never
/// a younger id; only the hard anti-flood cap evicts
/// young ids, oldest-first. Returns how many young ids
/// the hard cap evicted (for the caller's log). Entries
/// are in record order (oldest first).
fn prune_processed(processed: &mut Vec<ProcessedDeposit>, now: u64) -> usize {
    processed
        .retain(|entry| now.saturating_sub(entry.at) < DEPOSIT_TTL_MILLIS + 24 * 60 * 60 * 1000);
    if processed.len() > MAX_PROCESSED_DEPOSITS {
        let mut excess = processed.len() - MAX_PROCESSED_DEPOSITS;
        processed.retain(|entry| {
            if excess > 0 && now.saturating_sub(entry.at) >= DEPOSIT_TTL_MILLIS {
                excess -= 1;
                false
            } else {
                true
            }
        });
    }
    if processed.len() > MAX_PROCESSED_DEPOSITS_HARD {
        let excess = processed.len() - MAX_PROCESSED_DEPOSITS_HARD;
        let young_evicted = processed[..excess]
            .iter()
            .filter(|entry| now.saturating_sub(entry.at) < DEPOSIT_TTL_MILLIS)
            .count();
        processed.drain(..excess);
        young_evicted
    } else {
        0
    }
}

/// Permanent consume: permanent-invalid deposits and
/// Respond completion. Never heals at poll, and closes
/// any legacy heal owed for the same id.
fn record_processed(state: &AppState, fc: &FirstContactState, deposit_id_hex: &str) {
    record_processed_bound(state, fc, deposit_id_hex, "", "", true);
}

/// Exact consume: the source was consumed because THIS
/// request surfaced/settled. If that exact surface later
/// regresses and no keeper shields the source, poll
/// re-ingests it (drop code 21) instead of wedging. A
/// bound exact re-record also clears a prior permanent
/// (legacy-poisoned) record for the same id.
fn record_processed_exact(
    state: &AppState,
    fc: &FirstContactState,
    deposit_id_hex: &str,
    peer_id: &str,
    request_id: &str,
) {
    record_processed_bound(state, fc, deposit_id_hex, peer_id, request_id, false);
}

fn record_processed_bound(
    state: &AppState,
    fc: &FirstContactState,
    deposit_id_hex: &str,
    peer_id: &str,
    request_id: &str,
    permanent: bool,
) {
    // Load-modify-save under lock: concurrent ingest /
    // keeper-confirm paths overwrote each other's processed
    // ids, resurrecting already-consumed deposits.
    let _guard = fc
        .processed_vec_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = now_millis();
    let mut processed = load_processed(state);
    upsert_processed(
        &mut processed,
        deposit_id_hex,
        peer_id,
        request_id,
        permanent,
        now,
    );
    let young_evicted = prune_processed(&mut processed, now);
    if young_evicted > 0 {
        warn!(
            "first-contact processed hard cap evicted {young_evicted} ids younger than the deposit TTL (flood bound)"
        );
    }
    save_processed_and_clear_legacy(state, &processed);
}

/// Insert or refresh one processed record (pure).
/// Clear-on-exact: a bound exact re-record (non-empty
/// peer AND request, `"frameless"` included) proves this
/// exact request surfaced/settled, so it clears a prior
/// permanent verdict for the same id — previously
/// `entry.permanent || permanent` kept a legacy-poisoned record
/// permanent forever, binding or not. A permanent
/// re-record is the other terminal verdict and closes
/// the legacy heal the same way. An exact-but-unbound
/// re-record (empty request: legacy keeper, Accepted-only
/// proof) leaves permanent/heal state untouched: the
/// shielded verdict skips while the book stays settled,
/// and the heal is still owed if it regresses. Fresh
/// records are never legacy and owe no heal.
fn upsert_processed(
    processed: &mut Vec<ProcessedDeposit>,
    deposit_id_hex: &str,
    peer_id: &str,
    request_id: &str,
    permanent: bool,
    now: u64,
) {
    if let Some(entry) = processed
        .iter_mut()
        .find(|entry| entry.id == deposit_id_hex)
    {
        entry.at = now;
        if !peer_id.is_empty() {
            entry.peer_id = peer_id.to_string();
        }
        if !request_id.is_empty() {
            entry.request_id = request_id.to_string();
        }
        if permanent || (!peer_id.is_empty() && !request_id.is_empty()) {
            entry.permanent = permanent;
            entry.legacy = false;
            entry.heal_consumed = true;
        }
    } else {
        processed.push(ProcessedDeposit {
            id: deposit_id_hex.to_string(),
            at: now,
            peer_id: peer_id.to_string(),
            request_id: request_id.to_string(),
            permanent,
            legacy: false,
            heal_consumed: true,
        });
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// Node-tick entry: identity-record publish, inbox poll/ingest,
/// pending-deposit drive. Throttled and coalesced inside;
/// no-op with DHT discovery off. Call every node tick.
pub(crate) fn tick(state: &Arc<AppState>) {
    let fc = global_fc();
    fc.tick_calls.fetch_add(1, Ordering::SeqCst);
    if !state.dht_enabled() {
        return;
    }
    // Restart: re-note persisted invite bundles for
    // pending-outgoing peers so deposits keep sealing
    // without an identity-record fetch.
    if !fc.invite_bundles_restored.swap(true, Ordering::SeqCst) {
        let pending: Vec<String> = state.contact_book.lock().map_or_default(|book| {
            book.pending_outgoing()
                .into_iter()
                .map(|entry| entry.peer_id.clone())
                .collect()
        });
        for peer_id in pending {
            if let Some(fingerprint) = deposit_fingerprint(state, &peer_id)
                && let Some(bundle) = crate::invite_qr::cached_invite_prekey_bundle(
                    state,
                    &fingerprint,
                    &peer_id,
                    now_millis(),
                )
            {
                note_verified_invite_bundle_in(
                    fc,
                    VerifiedInviteBundle {
                        endpoint_id: peer_id,
                        fingerprint,
                        bundle,
                    },
                );
            }
        }
    }
    // Event-driven deposit (add/queue/Send now) runs on
    // its own lane, parallel with any running round:
    // coalescing into a boot routine round starved
    // sender_create for minutes (device 2026-12-26,
    // coalesced=92). Fall through: poll cadence proceeds.
    if fc.deposit_urgent.load(Ordering::SeqCst) {
        start_deposit_lane(state);
    }
    // A coalesced wake/cadence request left by a running
    // round starts as soon as the round is idle, not after
    // the normal cadence. Wake priority is kept distinct
    // from sender-side deposit urgency.
    if !fc.round_running.load(Ordering::SeqCst)
        && let Some(priority) = take_pending_poll_priority(fc)
    {
        start_round(state, priority);
        return;
    }
    let now = now_millis();
    let foreground = crate::android::app_in_foreground();
    // Foreground return is a wake: a request deposited while
    // backgrounded surfaces now, not at the next cadence.
    if foreground && !fc.was_foreground.swap(true, Ordering::SeqCst) {
        wake_poll(state);
        return;
    }
    if !foreground {
        fc.was_foreground.store(false, Ordering::SeqCst);
    }
    if fc.round_running.load(Ordering::SeqCst)
        && !round_stale(
            fc.round_heartbeat_millis
                .load(Ordering::SeqCst)
                .max(fc.round_started_millis.load(Ordering::SeqCst)),
            now,
        )
    {
        // Cadence attempt while running only inflated
        // round_coalesced every tick; running task honours
        // coalesced poll flags on completion. A stale
        // round falls through to takeover in start_round.
        return;
    }
    let interval = poll_interval_millis(
        foreground,
        now,
        fc.burst_until_millis.load(Ordering::SeqCst),
    );
    if now.saturating_sub(fc.last_round_millis.load(Ordering::SeqCst)) < interval {
        return;
    }
    start_round(state, RoundPriority::Routine);
}

/// Pure cadence decision (unit-tested): burst wins while its
/// window is live, else foreground/background cadence.
fn poll_interval_millis(foreground: bool, now_millis: u64, burst_until_millis: u64) -> u64 {
    aether_p2p::DhtValueClass::FirstContactDeposit
        .policy()
        .poll_interval_millis(foreground, now_millis, burst_until_millis)
}

/// Force an immediate inbox round and open the fast burst
/// window. Called on a wake ping / network change: the sender
/// deposited a sealed request and may already be offline, so
/// the live dial alone finds nobody — the DHT inbox is where
/// the request actually is. Coalesced with any running round;
/// the burst cadence then re-polls while propagation settles.
pub(crate) fn wake_poll(state: &Arc<AppState>) {
    // slice1: only urgent value classes may open a wake
    // burst (value-policy may_wake). First-contact deposits
    // are urgent; if that policy ever changes, this caller
    // follows the registry instead of open-coding a burst.
    if !aether_p2p::wake_burst_allowed(aether_p2p::DhtValueClass::FirstContactDeposit) {
        start_round(state, RoundPriority::InboxFirst);
        return;
    }
    global_fc().burst_until_millis.store(
        now_millis().saturating_add(BURST_WINDOW_MILLIS),
        Ordering::SeqCst,
    );
    start_round(state, RoundPriority::InboxFirst);
}

/// Ownership token for one `drive_pending_deposits` run.
/// Generation + claim stamp: a drive wedged in blocking
/// sync work past 180s can be taken over, and the wedged
/// guard's drop cannot clear the new owner's token.
struct DepositsDriveGuard<'a> {
    fc: &'a FirstContactState,
    generation: u64,
}

impl Drop for DepositsDriveGuard<'_> {
    fn drop(&mut self) {
        if self.fc.deposits_drive_generation.load(Ordering::SeqCst) == self.generation {
            self.fc.deposits_driving.store(false, Ordering::SeqCst);
        }
    }
}

fn try_claim_deposits_drive(fc: &FirstContactState) -> Option<DepositsDriveGuard<'_>> {
    let now = now_millis();
    if !fc.deposits_driving.swap(true, Ordering::SeqCst) {
        let generation = fc.deposits_drive_generation.fetch_add(1, Ordering::SeqCst) + 1;
        fc.deposits_drive_claimed_millis
            .store(now, Ordering::SeqCst);
        return Some(DepositsDriveGuard { fc, generation });
    }
    let claimed = fc.deposits_drive_claimed_millis.load(Ordering::SeqCst);
    if claimed == 0 || now.saturating_sub(claimed) < 180_000 {
        return None;
    }
    // Wedged owner: exactly one takeover wins the stamp CAS.
    if fc
        .deposits_drive_claimed_millis
        .compare_exchange(claimed, now, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return None;
    }
    warn!("deposits drive wedged >180s; taking over");
    let generation = fc.deposits_drive_generation.fetch_add(1, Ordering::SeqCst) + 1;
    Some(DepositsDriveGuard { fc, generation })
}

struct DepositLaneGuard(u64);

impl Drop for DepositLaneGuard {
    fn drop(&mut self) {
        let fc = global_fc();
        if fc.deposit_lane_generation.load(Ordering::SeqCst) == self.0 {
            fc.deposit_lane_running.store(false, Ordering::SeqCst);
        }
    }
}

fn start_deposit_lane(state: &Arc<AppState>) {
    let fc = global_fc();
    let now = now_millis();
    let no_dht = fc.deposit_lane_no_dht_millis.load(Ordering::SeqCst);
    if no_dht != 0 && now.saturating_sub(no_dht) < 15_000 {
        return;
    }
    let cooldown = fc.deposit_lane_cooldown_millis.load(Ordering::SeqCst);
    if cooldown != 0 && now.saturating_sub(cooldown) < 30_000 {
        return;
    }
    // Read the running lane's heartbeat before claiming:
    // stamping it here first would make a wedged lane
    // look forever fresh and block stale takeover.
    let heartbeat = fc.deposit_lane_heartbeat_millis.load(Ordering::SeqCst);
    if fc.deposit_lane_running.swap(true, Ordering::SeqCst) && !round_stale(heartbeat, now) {
        return;
    }
    fc.deposit_lane_starts.fetch_add(1, Ordering::SeqCst);
    let generation = fc.deposit_lane_generation.fetch_add(1, Ordering::SeqCst) + 1;
    fc.deposit_lane_heartbeat_millis
        .store(now, Ordering::SeqCst);
    let state = Arc::clone(state);
    let runtime = state.runtime.handle().clone();
    runtime.spawn(run_deposit_lane_task(state, generation));
}

async fn run_deposit_lane_task(state: Arc<AppState>, generation: u64) {
    let fc = global_fc();
    let _guard = DepositLaneGuard(generation);
    let mut reruns = 0u8;
    loop {
        fc.deposit_lane_heartbeat_millis
            .store(now_millis(), Ordering::SeqCst);
        let _ = take_deposit_urgent(fc);
        // Wait out a round deposits phase already driving;
        // its snapshot may predate this urgent peer.
        let mut waited = 0u32;
        while fc.deposits_driving.load(Ordering::SeqCst) && waited < 150 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            fc.deposit_lane_heartbeat_millis
                .store(now_millis(), Ordering::SeqCst);
            waited += 1;
        }
        fc.deposit_lane_heartbeat_millis
            .store(now_millis(), Ordering::SeqCst);
        if !deposit_retry_round(&state, fc).await {
            fc.deposit_lane_no_dht_millis
                .store(now_millis(), Ordering::SeqCst);
            return;
        }
        fc.deposit_lane_no_dht_millis.store(0, Ordering::SeqCst);
        if !fc.deposit_urgent.load(Ordering::SeqCst) {
            break;
        }
        reruns = reruns.saturating_add(1);
        if reruns > 3 {
            // Keep the urgent flag: discarding it stranded
            // a peer whose identity record was not found
            // yet until the cadence round happened to
            // drive deposits again. Cooldown stops the
            // tick restarting the lane in a hot loop.
            fc.deposit_lane_cooldown_millis
                .store(now_millis(), Ordering::SeqCst);
            warn!("deposit lane re-runs exhausted; urgent kept, lane cooldown");
            break;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

fn start_round(state: &Arc<AppState>, priority: RoundPriority) {
    let fc = global_fc();
    // urgent-rx falsification: no concurrent takeover of a
    // stale round (races on persisted stores / double
    // ingest). Stale is diagnosed and the requested class is
    // coalesced; the running round honours it on completion.
    let now = now_millis();
    if request_round_start(fc, fc.round_running.swap(true, Ordering::SeqCst), priority)
        == RoundStart::CoalesceUrgent
        && !round_stale(
            fc.round_heartbeat_millis
                .load(Ordering::SeqCst)
                .max(fc.round_started_millis.load(Ordering::SeqCst)),
            now,
        )
    {
        fc.round_coalesced.fetch_add(1, Ordering::SeqCst);
        return;
    }
    if fc.round_running.load(Ordering::SeqCst)
        && round_stale(
            fc.round_heartbeat_millis
                .load(Ordering::SeqCst)
                .max(fc.round_started_millis.load(Ordering::SeqCst)),
            now,
        )
    {
        // A round wedged past every phase bound (blocking
        // sync work inside an async phase defeats the
        // timeouts) must not suppress inbox poll/deposits
        // for the life of the process: device regression
        // inbox_poll never + sender_create=0. Take over;
        // the generation guard stops the wedged round
        // clearing the new round's flag when it unwinds.
        fc.round_stale_takeovers.fetch_add(1, Ordering::SeqCst);
        fc.round_stale_phase_code
            .store(fc.round_phase_code.load(Ordering::SeqCst), Ordering::SeqCst);
        warn!("first-contact round stale >180s; taking over");
    }
    fc.round_starts.fetch_add(1, Ordering::SeqCst);
    let generation = fc.round_generation.fetch_add(1, Ordering::SeqCst) + 1;
    fc.round_started_millis.store(now, Ordering::SeqCst);
    fc.last_round_millis.store(now, Ordering::SeqCst);
    note_round_phase(fc, "pre_round");
    let state = Arc::clone(state);
    let runtime = state.runtime.handle().clone();
    runtime.spawn(run_round_task(state, priority, generation));
}

/// urgent-rx: panic guard — Drop resets `round_running`
/// even if `round()` panics (generation-checked).
struct RoundGuard(u64);

impl Drop for RoundGuard {
    fn drop(&mut self) {
        let fc = global_fc();
        if fc.round_generation.load(Ordering::SeqCst) == self.0 {
            fc.round_running.store(false, Ordering::SeqCst);
            fc.round_phase_code.store(0, Ordering::SeqCst);
        }
    }
}

async fn run_round_task(state: Arc<AppState>, priority: RoundPriority, generation: u64) {
    let fc = global_fc();
    // urgent-rx: panic guard — Drop resets round_running
    // even if round() panics (generation-checked).
    let _guard = RoundGuard(generation);
    let mut priority = priority;
    // Bound consecutive urgent re-runs: a deposit that
    // keeps deferring (or no DHT client at all, which
    // re-flags urgent in `round`/`deposit_retry_round`)
    // otherwise loops this task forever at the retry
    // cadence, holding `round_running` and refreshing
    // the round stamps so neither stale detection nor
    // the tick cadence ever takes over. Each re-run
    // already includes the 12x3 s deposit retries, so
    // three cover the in-flight marker many times over;
    // past that the cadence round (which also drives
    // deposits) and the resend tick own the retry.
    let mut urgent_reruns = 0u8;
    loop {
        round(&state, priority).await;
        // Deposit urgency is owned by the independent
        // lane; never steal its flag here.
        if fc.deposit_urgent.load(Ordering::SeqCst) {
            start_deposit_lane(&state);
        }
        if urgent_reruns < 3
            && let Some(poll_priority) = take_pending_poll_priority(fc)
        {
            urgent_reruns = urgent_reruns.saturating_add(1);
            priority = poll_priority;
            fc.round_started_millis
                .store(now_millis(), Ordering::SeqCst);
            fc.last_round_millis.store(now_millis(), Ordering::SeqCst);
            continue;
        }
        break;
    }
}

/// urgent-sender-finish: every deposit-stage recorder in
/// this module goes through `record_deposit` /
/// `record_deposit_retry` (zero-caller contract entry
/// before; `record` routed identically but hid the stage).
///
/// Event-drive a first-contact deposit attempt NOW:
/// contact added, message queued with no session, or Send
/// now tapped. Independent of dial success — the deposit
/// is the path that must work when dialing cannot. Clears
/// the create throttle for `peer_id` (the user's action
/// outranks the retry cadence) and flags an urgent
/// deposit-first round for the next node tick. With DHT
/// discovery off the exact blocker is recorded, never a
/// silent no-op.
pub(crate) fn request_deposit_now(state: &AppState, peer_id: &str) {
    request_deposit_now_in(global_fc(), state, peer_id);
}

/// Per-instance [`request_deposit_now`] (simulation gate).
pub(crate) fn request_deposit_now_in(fc: &FirstContactState, state: &AppState, peer_id: &str) {
    // slice6: clear + flag BEFORE the DHT-off return.
    // `tick` early-returns with DHT off without consuming
    // the urgent flag, so the event survives until DHT is
    // enabled and then runs a deposit-first round at once
    // instead of waiting out the poll cadence from a stale
    // last-round stamp. The exact blocker is still recorded.
    clear_create_attempt(fc, peer_id);
    if let Ok(mut peers) = fc.urgent_deposit_peers.lock() {
        peers.insert(peer_id.to_string());
    }
    flag_deposit_urgent(fc);
    if !state.dht_enabled() {
        warn!("first-contact deposit for {peer_id} cannot run: DHT discovery is off in Settings");
        // urgent-sender-finish2: exact DHT_OFF, not
        // DEPOSIT_FETCH_FAILED for a fetch never attempted.
        session_blocker_app::record_deposit(peer_id, SessionBlocker::DepositDhtOff);
        return;
    }
    info!("first-contact deposit for {peer_id} event-triggered");
}

/// Soft deposit trigger for background establish/heal:
/// flag urgent + urgent-peer only, WITHOUT clearing
/// create/prelim/fingerprint stamps. Clearing stamps on
/// every 15s heal re-ran prelim discovery before the
/// defer check and phase-locked deposit creation behind
/// the dial (contact regression 2026-12-24).
pub(crate) fn flag_deposit_urgent_soft(state: &AppState, peer_id: &str) {
    flag_deposit_urgent_soft_in(global_fc(), state, peer_id);
}

/// Per-instance [`flag_deposit_urgent_soft`] (simulation
/// gate / tests): urgent flag + urgent-peer only, create /
/// prelim / fingerprint stamps untouched.
pub(crate) fn flag_deposit_urgent_soft_in(fc: &FirstContactState, state: &AppState, peer_id: &str) {
    flag_deposit_urgent_soft_core(fc, peer_id);
    if !state.dht_enabled() {
        session_blocker_app::record_deposit(peer_id, SessionBlocker::DepositDhtOff);
    }
}

/// Stamp-preserving core of the soft trigger (unit-tested):
/// urgent-peer + urgent flag only.
fn flag_deposit_urgent_soft_core(fc: &FirstContactState, peer_id: &str) {
    if let Ok(mut peers) = fc.urgent_deposit_peers.lock() {
        peers.insert(peer_id.to_string());
    }
    flag_deposit_urgent(fc);
}

/// Mark `target` for fresh-identity fetch on its next
/// deposit creation (previous deposit retired).
fn mark_recreation_refetch(fc: &FirstContactState, target: &str) {
    if let Ok(mut targets) = fc.recreation_refetch_targets.lock() {
        targets.insert(target.to_string());
    }
}

/// Consume the recreation-refetch mark for `target`.
fn take_recreation_refetch(fc: &FirstContactState, target: &str) -> bool {
    fc.recreation_refetch_targets
        .lock()
        .is_ok_and(|mut targets| targets.remove(target))
}

/// Flag an urgent deposit-first round (event trigger).
fn flag_deposit_urgent(fc: &FirstContactState) {
    fc.deposit_urgent.store(true, Ordering::SeqCst);
}

/// Consume the urgent flag (tick / round re-run).
fn take_deposit_urgent(fc: &FirstContactState) -> bool {
    fc.deposit_urgent.swap(false, Ordering::SeqCst)
}

/// Clear only one peer's create throttle: a deferral is
/// not an attempt, so it must not stamp (or keep) the
/// 30 s throttle — but it is not user intent either, so
/// the preliminary membership stamp stays (no refetch
/// storm while a direct dial owns the handshake).
fn clear_create_throttle(fc: &FirstContactState, peer_id: &str) {
    if let Ok(mut attempts) = fc.create_attempts.lock() {
        attempts.remove(peer_id);
    }
}

/// Clear one peer's create throttle (explicit user intent:
/// add contact / queued message / Send now).
fn clear_create_attempt(fc: &FirstContactState, peer_id: &str) {
    clear_create_throttle(fc, peer_id);
    // urgent-sender-finish2: explicit user intent also
    // re-runs the preliminary membership fetch at once
    // (a sibling device may have appeared since the stamp).
    if let Ok(mut attempts) = fc.prelim_membership_attempts.lock() {
        attempts.remove(peer_id);
    }
    // Explicit user intent also re-resolves a missing
    // fingerprint at once, not after a failed resolve.
    if let Ok(mut attempts) = fc.fingerprint_resolve_attempts.lock() {
        attempts.remove(peer_id);
    }
}

/// urgent-sender-finish2 pure: preliminary fan-out
/// membership fetch cadence = the `DeviceMembership` class
/// poll interval (30 min), stamped on attempt (success or
/// failure), so a not-found membership is negative-cached
/// instead of refetched every deposit round. The cached
/// verified list (`known_memberships`) still plans
/// fan-out between fetches; Send now / add / queued
/// message clears the stamp via `clear_create_attempt`.
fn prelim_membership_fetch_due(last_attempt_millis: Option<u64>, now_millis: u64) -> bool {
    last_attempt_millis
        .is_none_or(|at| now_millis.saturating_sub(at) >= MEMBERSHIP_FETCH_INTERVAL_MILLIS)
}

/// urgent-sender-finish2 pure: a keeper republish that
/// stored nowhere after an earlier confirmed store does
/// not make `DEPOSIT_PUT_FAILED` ("deposit not stored on
/// DHT") true — the stored copy still awaits its
/// Respond. Only a never-stored deposit is `PUT_FAILED`.
fn republish_failure_stage(
    last_published_millis: u64,
    expires_millis: u64,
    now: u64,
) -> SessionBlocker {
    if last_published_millis > 0
        && now < expires_millis
        && now.saturating_sub(last_published_millis) < DEPOSIT_SUPPRESS_MILLIS
    {
        SessionBlocker::DepositWaitingResponse
    } else {
        SessionBlocker::DepositPutFailed
    }
}

/// urgent-sender-finish2 pure: which queued group-send
/// recipients get a first-contact deposit event trigger.
/// Recipients are device ids; the deposit is keyed by the
/// canonical member, so devices collapse to their member.
/// Only deposit-eligible members (pending-outgoing, or
/// accepted-but-sessionless — the exact create-loop
/// eligibility) are triggered: triggering an ineligible
/// member would clear throttles / record `DHT_OFF` for a
/// deposit that can never run. Deduped, never ourselves.
fn queued_group_deposit_targets(
    recipients: &[String],
    self_id: &str,
    canonical: impl Fn(&str) -> String,
    has_session: impl Fn(&str) -> bool,
    book_state: impl Fn(&str) -> Option<ContactState>,
) -> Vec<String> {
    let mut targets: Vec<String> = Vec::new();
    for recipient in recipients {
        let member = canonical(recipient);
        if member == self_id || targets.contains(&member) {
            continue;
        }
        if deposit_eligible(book_state(&member), has_session(&member)) {
            targets.push(member);
        }
    }
    targets
}

/// urgent-sender-finish2: group-send queue event trigger.
/// A group text queued for sessionless members used to
/// wait for the deposit cadence (direct text/media queue
/// and Send-now already event-drive); the send event now
/// triggers each eligible member's deposit at once.
/// Send-event only — the cadence flush must never call
/// this (`request_deposit_now` clears create throttles).
pub(crate) fn request_deposit_now_for_queued_group_members(
    state: &AppState,
    recipients: &[String],
) {
    let targets = queued_group_deposit_targets(
        recipients,
        &state.local_peer_id,
        |recipient| state.session.canonical_identity(recipient),
        |member| state.session.has_session(member),
        |member| {
            state
                .contact_book
                .lock()
                .ok()
                .and_then(|book| book.state(member))
        },
    );
    for member in &targets {
        request_deposit_now(state, member);
    }
    // Route A: wake EVERY queued recipient directly at the
    // group queue event, not only deposit-eligible members
    // and not only after a deposit lands. An accepted member
    // with a session but no dialable address holds a GMS/UP
    // endpoint we can ping now; the woken app re-dials and
    // burst-polls, so the queued group copy is pulled live
    // or fetched the moment a deposit lands. Throttled and
    // deduped inside the push helper.
    crate::push::wake_peers_now(state, recipients);
}

/// urgent-sender-finish2 pure: deterministic source id
/// for a live-dial glare back-deposit marker. There is no
/// source deposit (the crossed Initiate arrived live), so
/// the id is a domain-separated hash of peer + our
/// winning Initiate frame: stable across retries of the
/// same frame (dedupe/shield semantics hold), never
/// colliding with a real deposit id in practice, and
/// recording it processed on keeper confirm is harmless.
fn live_glare_marker_source_id(peer_id: &str, initiate_frame: &[u8]) -> String {
    let mut material = Vec::with_capacity(peer_id.len() + initiate_frame.len() + 16);
    material.extend_from_slice(b"live-glare:");
    material.extend_from_slice(peer_id.as_bytes());
    material.push(0);
    material.extend_from_slice(initiate_frame);
    aether_crypto::blake3_hex(&material)
}

/// urgent-sender-finish2: persist a back-deposit marker
/// for a live-dial glare winner whose Initiate re-send
/// failed on dial AND relay. Before, that frame existed
/// only in the failed dial: a never-added / pending-
/// incoming winner is outside the ordinary create loop,
/// so nothing ever deposited it and first contact died
/// with the dial. The marker is the same persisted
/// `PendingDeposit` the deposit-glare path keeps: the
/// keeper republishes it next round (urgent flag set)
/// and age/restart recreation rotates it fresh, both
/// already eligible for never-added winners
/// (`deposit_recreation_eligible`).
///
/// Consent-safe: the contact-request frame rides only
/// with real outgoing consent (`glare_contact_frame_allowed`,
/// identical to `deposit_glare_initiate`); otherwise the
/// deposit is handshake-only and fabricates no request.
/// Never clobbers an existing deposit for the peer (that
/// keeper already owns a copy), never runs for a blocked
/// peer or a live session. Returns whether a marker was
/// persisted. Partial by design: only an observed
/// re-send failure persists a marker — an apparently
/// delivered Initiate that draws no Respond still relies
/// on heal/retransmit, and with DHT off the marker waits
/// for the keeper (chip says `DHT_OFF`, exact).
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub(crate) fn persist_live_glare_back_deposit(
    state: &AppState,
    peer_id: &str,
    initiate_frame: &[u8],
) -> bool {
    let fc = global_fc();
    if is_blocked(state, peer_id) || state.session.has_session(peer_id) {
        return false;
    }
    if load_deposits(state)
        .iter()
        .any(|deposit| deposit_target(deposit) == peer_id)
    {
        return false;
    }
    let Some(public) = state.peer_public_identity(peer_id) else {
        warn!("first-contact live glare marker for {peer_id} skipped: peer identity not held");
        return false;
    };
    let identity = match state.identity.identity() {
        Ok(identity) => identity,
        Err(e) => {
            warn!("first-contact live glare marker skipped, identity unavailable: {e}");
            return false;
        }
    };
    let now = now_millis();
    let display_name = state
        .store
        .settings()
        .map_or_default(|settings| settings.display_name);
    let entry = state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.get(peer_id).cloned())
        .filter(|entry| glare_contact_frame_allowed(Some(entry.state)));
    let contact_json = match &entry {
        Some(entry) => {
            let contact_frame =
                deposit_contact_frame(entry, &state.local_peer_id, &display_name, now);
            match serde_json::to_string(&contact_frame) {
                Ok(json) => Some(json),
                Err(_) => return false,
            }
        }
        None => None,
    };
    // Room redeem (if we scanned this peer's one-time QR)
    // rides the sealed deposit: issuer burns + surfaces
    // Accept pre-session, no ratchet needed.
    let room_redeem_json = crate::ephemeral_room_app::pending_redeem_frame_json(state, peer_id);
    let sealed = match seal_initiate_deposit_to_identity_with_room_redeem(
        &identity,
        &state.local_peer_id,
        &public,
        initiate_frame,
        contact_json.as_deref(),
        room_redeem_json.as_deref(),
        now,
    ) {
        Ok(sealed) => sealed,
        Err(e) => {
            warn!("first-contact live glare marker seal for {peer_id} failed: {e}");
            return false;
        }
    };
    let recipient_fingerprint = public.fingerprint();
    let slot = inbox_slot(
        &state.fingerprint,
        &recipient_fingerprint,
        DepositKind::Initiate,
    );
    let marker = PendingDeposit {
        peer_id: peer_id.to_string(),
        device_id: peer_id.to_string(),
        recipient_fingerprint,
        slot,
        payload_hex: hex_encode(&sealed.payload),
        deposit_id_hex: hex_encode(&sealed.deposit_id),
        created_millis: sealed.created_millis,
        expires_millis: sealed.expires_millis,
        last_published_millis: 0,
        last_attempt_millis: 0,
        publish_failures: 0,
        source_deposit_id_hex: live_glare_marker_source_id(peer_id, initiate_frame),
        source_request_id: String::new(),
        carried_request_id: carried_request_id_of(entry.as_ref()),
        // No put yet: the keeper's first republish is
        // attempt 0 (base slot), due immediately.
        publish_attempts: 0,
        carries_room_redeem: room_redeem_json.is_some(),
        carries_accept: state
            .contact_book
            .lock()
            .is_ok_and(|book| book.state(peer_id) == Some(ContactState::Accepted)),
        degraded_retry_after_millis: 0,
    };
    let mut persisted = false;
    update_deposits(state, fc, |deposits| {
        // Recheck inside the vec lock: a deposit created
        // concurrently owns the peer; never clobber it.
        if deposits
            .iter()
            .any(|deposit| deposit_target(deposit) == peer_id)
        {
            return;
        }
        deposits.push(marker);
        persisted = true;
    });
    if !persisted {
        return false;
    }
    // Claim like deposit_glare_initiate: pre-store
    // suppression runs from the winning initiation, and
    // deposit_pending lets the keeper republish. Keep an
    // existing stamp.
    if let Ok(mut active) = fc.active_deposits.lock() {
        active.entry(peer_id.to_string()).or_insert(now);
    }
    // slice6: flag urgent even with DHT off (tick does not
    // consume it while off), so enabling DHT publishes the
    // marker immediately instead of at the next cadence.
    flag_deposit_urgent(fc);
    if state.dht_enabled() {
        session_blocker_app::record_deposit(peer_id, SessionBlocker::DepositUnpublished);
    } else {
        session_blocker_app::record_deposit(peer_id, SessionBlocker::DepositDhtOff);
    }
    info!(
        "first-contact live glare back-deposit marker persisted for {peer_id}; keeper will publish"
    );
    true
}

/// Pure ordering contract (unit-tested). Non-urgent
/// (cadence) rounds publish the identity record FIRST,
/// ahead of inbox poll / pending Responds / deposits, so
/// a peer woken by this round's Respond or deposit — or
/// fetching us for its own first contact — finds a fresh
/// record instead of the one from before a long
/// poll/respond/deposit round. Safe to move ahead: the
/// phase is due-gated (value-policy refresh / prekey
/// rotation) with failure backoff, so most rounds return
/// immediately; when it does publish it is bounded by the
/// 60 s phase timeout in `round_with`, the bundle is
/// signed-only (no one-time prekeys allocated), and
/// prekey `maintain` retains the previous signed prekey
/// for its grace window, so ingest/Respond handshakes
/// later in the round still complete. Membership/channel
/// maintenance stays last. Urgent rounds poll the inbox
/// first, then deposit (below), so an event deposit never
/// queues behind the publish or maintenance.
const ROUND_ORDER: [&str; 7] = [
    "inbox_poll",
    "identity_record",
    "pending_responds",
    "deposits",
    "membership_publish",
    "membership_fetch",
    // Public-channel descriptor publish + pending channel
    // join flush: maintenance, last, like membership.
    "channel_descriptors",
];

/// Urgent round order (add contact / queued message / Send
/// now / deposit deferred behind a failed dial): inbox
/// poll FIRST, deposits immediately after. The peer's
/// Respond / crossed request may already sit in our inbox;
/// depositing before polling re-initiated over a handshake
/// that was about to complete and delayed surfacing the
/// received request behind the whole deposit phase (identity
/// fetches + multi-slot chunk puts). The poll is one bounded
/// 45 s phase and deposits follow at once, ahead of pending
/// Responds, identity record and maintenance — an urgent
/// deposit still never queues behind publish/maintenance.
const URGENT_ROUND_ORDER: [&str; 7] = [
    "inbox_poll",
    "deposits",
    "pending_responds",
    "identity_record",
    "membership_publish",
    "membership_fetch",
    "channel_descriptors",
];

/// Wake poll order: surface received deposits immediately,
/// while leaving ordinary sender-side work in its normal
/// relative order instead of activating deposit urgency.
const INBOX_FIRST_ROUND_ORDER: [&str; 7] = [
    "inbox_poll",
    "identity_record",
    "pending_responds",
    "deposits",
    "membership_publish",
    "membership_fetch",
    "channel_descriptors",
];

/// Pure ordering contract (unit-tested).
fn round_order(priority: RoundPriority) -> &'static [&'static str; 7] {
    match priority {
        RoundPriority::Routine => &ROUND_ORDER,
        RoundPriority::InboxFirst => &INBOX_FIRST_ROUND_ORDER,
        RoundPriority::DepositUrgent => &URGENT_ROUND_ORDER,
    }
}

async fn round(state: &Arc<AppState>, priority: RoundPriority) {
    let fc = global_fc();
    let Some(dht) = rendezvous_app::dht_client(state) else {
        fc.round_no_dht.fetch_add(1, Ordering::SeqCst);
        // urgent-rx: diagnosable, throttled (dht_client also
        // logs the build failure itself).
        let now = now_millis();
        if now.saturating_sub(fc.last_no_dht_warn_millis.load(Ordering::SeqCst)) >= 300_000 {
            fc.last_no_dht_warn_millis.store(now, Ordering::SeqCst);
            warn!("first-contact round skipped: no DHT client (inbox poll + deposits unavailable)");
        }
        // Do not lose event-driven work when the DHT client
        // is briefly unavailable; preserve the request class.
        match priority {
            RoundPriority::Routine => {}
            RoundPriority::InboxFirst => fc.inbox_urgent.store(true, Ordering::SeqCst),
            RoundPriority::DepositUrgent => flag_deposit_urgent(fc),
        }
        return;
    };
    let store: aether_p2p::SharedDhtStore = Arc::new(dht);
    round_with(state, fc, &*store, priority).await;
}

/// slice2 sender: deposits phase alone, for the urgent
/// re-run retry cadence in `start_round`. Returns `false`
/// when no DHT client exists (urgent re-flagged, caller
/// falls through to the full round / tick cadence).
async fn deposit_retry_round(state: &Arc<AppState>, fc: &FirstContactState) -> bool {
    let Some(dht) = rendezvous_app::dht_client(state) else {
        flag_deposit_urgent(fc);
        return false;
    };
    let Some(_drive_guard) = try_claim_deposits_drive(fc) else {
        flag_deposit_urgent(fc);
        return true;
    };
    let store: aether_p2p::SharedDhtStore = Arc::new(dht);
    // Same stale-pending expiry the deposits phase of a
    // full round runs first, so a dead pending handshake
    // cannot suppress the retry either.
    for peer_id in state.session.expire_stale_pending_handshakes() {
        warn!("first-contact pending handshake for {peer_id} expired; re-driving fresh");
        state.clear_handshake_inflight(&peer_id);
        clear_deposit(state, fc, &peer_id, true, true);
    }
    if tokio::time::timeout(
        Duration::from_secs(120),
        drive_pending_deposits(state, fc, &*store),
    )
    .await
    .is_err()
    {
        warn!("first-contact deposit retry phase timed out; continuing");
    }
    true
}

/// One full first-contact round against an explicit store
/// and per-instance state: the exact phase order production
/// runs, driven synchronously by `round_once` in the
/// simulation gate against the fake store.
async fn round_with(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
    priority: RoundPriority,
) {
    debug_assert_eq!(round_order(priority)[0], "inbox_poll");
    // Every phase is time-bounded. Routine rounds publish the
    // identity record first; wake rounds poll first without
    // activating sender urgency; deposit-urgent rounds retain
    // their poll-then-deposit ordering and retry path.
    for name in round_order(priority).iter().copied() {
        note_round_phase(fc, name);
        let timed_out = match name {
            "identity_record" => tokio::time::timeout(
                Duration::from_secs(60),
                maybe_publish_identity_record(state, fc, dht),
            )
            .await
            .is_err(),
            "inbox_poll" => {
                tokio::time::timeout(Duration::from_secs(45), poll_and_ingest(state, fc, dht))
                    .await
                    .is_err()
            }
            "pending_responds" => tokio::time::timeout(
                Duration::from_secs(60),
                drive_pending_responds(state, fc, dht),
            )
            .await
            .is_err(),
            "deposits" => {
                // Urgent lane already driving deposits:
                // its full drive covers this phase.
                let Some(_drive_guard) = try_claim_deposits_drive(fc) else {
                    continue;
                };
                // urgent-rx: expire stale pending handshakes
                // and clear their deposit state so a fresh
                // deposit re-drives this same round instead
                // of a dead pending winning glare /
                // suppressing initiation forever.
                for peer_id in state.session.expire_stale_pending_handshakes() {
                    warn!(
                        "first-contact pending handshake for {peer_id} expired; re-driving fresh"
                    );
                    state.clear_handshake_inflight(&peer_id);
                    // Keep a glare back-deposit marker for
                    // recreation in drive_pending_deposits
                    // below: a PendingIncoming / never-added
                    // glare winner is not in the ordinary
                    // create loop, so clearing it lost the
                    // deposit.
                    clear_deposit(state, fc, &peer_id, true, true);
                }
                tokio::time::timeout(
                    Duration::from_secs(120),
                    drive_pending_deposits(state, fc, dht),
                )
                .await
                .is_err()
            }
            "membership_publish" => tokio::time::timeout(
                Duration::from_secs(60),
                maybe_publish_membership(state, fc, dht),
            )
            .await
            .is_err(),
            "membership_fetch" => tokio::time::timeout(
                Duration::from_secs(60),
                maybe_fetch_peer_memberships(state, fc, dht),
            )
            .await
            .is_err(),
            // "channel_descriptors" (the only remaining
            // contract phase).
            _ => tokio::time::timeout(Duration::from_secs(60), async {
                // Owner-side public descriptors stay fresh
                // (once per epoch / meta change, private and
                // hidden gated inside), and queued channel
                // join requests flush once their owner
                // session exists.
                crate::channel_dht_app::publish_owned_public(state, dht).await;
                // Flush dials through `send_envelope`
                // (block_on): never inline in this async
                // round, or the runtime panics.
                let state_for_flush = Arc::clone(state);
                let _ = tokio::task::spawn_blocking(move || {
                    crate::channel_dht_app::flush_pending_joins(&state_for_flush);
                })
                .await;
            })
            .await
            .is_err(),
        };
        if timed_out {
            warn!("first-contact round phase {name} timed out; continuing");
            if name == "membership_publish" {
                fc.membership_publish_failures
                    .fetch_add(1, Ordering::SeqCst);
                fc.membership_publish_last_attempt_millis
                    .store(now_millis(), Ordering::SeqCst);
            }
            if name == "identity_record" {
                // A 60 s phase timeout cancels the publish
                // await before its outcome arms can run:
                // count it as a publish failure, or the
                // attempt stamp + zero failures made the
                // next round retry at full cadence with no
                // backoff and no degraded-retry stamp.
                fc.identity_publish_failures.fetch_add(1, Ordering::SeqCst);
                fc.identity_publish_last_attempt_millis
                    .store(now_millis(), Ordering::SeqCst);
            }
        }
    }
}

/// Publish our identity record to slots 0-2 in parallel. Returns
/// the best weakest-chunk `stored_at` across slots plus
/// the last transport error, if any. Same payload / record
/// kind as the single-slot publish old peers fetch.
async fn publish_identity_record_slots(
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
    identity: &aether_crypto::identity::Identity,
    bundle: &PrekeyBundle,
    endpoint_id: &str,
    now: u64,
) -> (u32, Option<String>) {
    let payload = match build_identity_record(identity, bundle, endpoint_id, now) {
        Ok(payload) => payload,
        Err(e) => return (0, Some(e.to_string())),
    };
    let expires_millis = now
        .saturating_add(IDENTITY_RECORD_TTL_MILLIS)
        .min(bundle.signed_prekey.expires_at_millis);
    let stamp = publish_stamp(now, now_millis());
    // Slots in parallel, not sequentially: each slot's
    // chunked publish can spend the full relay publish
    // deadline (plus in-place retries) when few relays
    // answer OK, so the serial 0 -> 1 -> 2 walk blew the
    // 60 s identity phase budget and the phase timeout
    // cancelled the publish before any copy was proven
    // stored (device 2026-12-26: phase `identity_record`
    // age 52 s, peer fetch `identity_not_found`). Three
    // concurrent copies also land on different relay
    // subsets, which is the point of the copies.
    let fingerprint = identity.fingerprint();
    let epoch = first_contact_epoch(stamp);
    let publish_slot = |slot: u8| {
        publish_chunked(
            dht,
            &fingerprint,
            FirstContactRecordKind::Identity,
            slot,
            epoch,
            &payload,
            now,
            expires_millis,
            stamp,
        )
    };
    let (slot0, slot1, slot2) = tokio::join!(
        publish_slot(IDENTITY_RECORD_SLOTS[0]),
        publish_slot(IDENTITY_RECORD_SLOTS[1]),
        publish_slot(IDENTITY_RECORD_SLOTS[2])
    );
    let results = [slot0, slot1, slot2];
    let mut best_stored_at = 0u32;
    let mut last_error = None;
    let mut slot_stored_at = [0u32; 3];
    for (index, result) in results.into_iter().enumerate() {
        match result {
            Ok(receipt) => {
                slot_stored_at[index] = receipt.stored_at;
                best_stored_at = best_stored_at.max(receipt.stored_at);
            }
            Err(e) => last_error = Some(e.to_string()),
        }
    }
    if best_stored_at == 0 {
        return (0, last_error);
    }
    // Read-back verify, mirroring deposit publish: relay
    // OKs alone never proved a peer can fetch the record
    // (squat, relay-visibility failure, or an addressing
    // split would all read healthy and earn the 30 min
    // refresh while peers got `identity_not_found`).
    // Only a copy fetched back verbatim counts toward
    // healthy; unverified receipts cap into the degraded
    // band and earn the 90 s retry.
    let probe_now = publish_stamp(now, now_millis());
    let probe_slot = |slot: u8| {
        tokio::time::timeout(
            DEPOSIT_READBACK_TIMEOUT,
            fetch_chunked(
                dht,
                &fingerprint,
                FirstContactRecordKind::Identity,
                slot,
                epoch,
                probe_now,
                DEPOSIT_READBACK_TIMEOUT,
            ),
        )
    };
    let (probe0, probe1, probe2) = tokio::join!(
        probe_slot(IDENTITY_RECORD_SLOTS[0]),
        probe_slot(IDENTITY_RECORD_SLOTS[1]),
        probe_slot(IDENTITY_RECORD_SLOTS[2])
    );
    let mut verified_stored_at = 0u32;
    for (index, probe) in [probe0, probe1, probe2].into_iter().enumerate() {
        if slot_stored_at[index] == 0 {
            continue;
        }
        let verified = matches!(
            &probe,
            Ok(Ok(fetch)) if deposit_readback_verified(fetch, &payload)
        );
        if verified {
            fc.identity_publish_readback_verified
                .fetch_add(1, Ordering::SeqCst);
            verified_stored_at =
                deposit_verified_stored_at(verified_stored_at, slot_stored_at[index], true);
        } else {
            fc.identity_publish_readback_failed
                .fetch_add(1, Ordering::SeqCst);
            warn!(
                "IDENTITY_READBACK_FAILED slot={} stored_at={}",
                IDENTITY_RECORD_SLOTS[index], slot_stored_at[index]
            );
        }
    }
    (
        deposit_effective_stored_at(best_stored_at, verified_stored_at),
        last_error,
    )
}

/// Outcome of one identity-record fetch, threaded from the
/// preliminary membership discovery into the primary deposit
/// so the same record is never fetched twice in one round.
type IdentityFetchOutcome =
    Result<IdentityRecordFetch, aether_messaging::first_contact_dht::FirstContactError>;

/// Fetch + verify a peer identity record from slots 0-2
/// (newest epoch first, slot order within an epoch): a
/// squatted or weakly-propagated slot 0 falls through to
/// the slot 1/2 copies instead of reading as no record.
/// The whole scan is bounded by `IDENTITY_FETCH_DEADLINE`
/// (each slot fetch also wrapped in the remaining budget,
/// since a chunked fetch can spend its per-lookup timeout
/// more than once). A verified record naming a different
/// endpoint than `expected_endpoint` does not end the
/// scan: an older/rotated copy in slot 0 must not shadow
/// the current endpoint's copy in a later slot/epoch, so
/// scanning continues and the first mismatched record is
/// returned only when no matching copy exists (callers'
/// held-identity fallback then applies unchanged).
/// Outcome precedence: matching found, else mismatched
/// found, else invalid, else `timed_out`, else not found.
///
/// # Errors
/// Only a malformed fingerprint.
async fn fetch_identity_record_slots(
    dht: &dyn aether_p2p::DhtRecordStore,
    fingerprint: &str,
    expected_endpoint: &str,
    now: u64,
    timeout: Duration,
    total_deadline: Duration,
) -> IdentityFetchOutcome {
    let started = tokio::time::Instant::now();
    let mut saw_invalid = false;
    let mut saw_timeout = false;
    let mut mismatched: Option<Box<aether_messaging::first_contact_dht::IdentityRecord>> = None;
    let epochs = record_fetch_epochs(now, IDENTITY_RECORD_TTL_MILLIS);
    // Explicit: the fast-return epoch is the wall-clock current
    // epoch, never assumed from the returned order.
    let current_epoch = Some(first_contact_epoch(now));
    let mut best_match: Option<(
        u64,
        Box<aether_messaging::first_contact_dht::IdentityRecord>,
    )> = None;
    // Slot-major fair order: slot 0 exists every epoch the
    // owner was online; epoch-major burns the budget on
    // never-published current-epoch slots before reaching
    // yesterday's valid copy.
    'scan: for slot in IDENTITY_RECORD_SLOTS {
        for &epoch in &epochs {
            if best_match
                .as_ref()
                .is_some_and(|(best_epoch, _)| epoch <= *best_epoch)
            {
                continue;
            }
            let Some((budget, remaining)) =
                identity_fetch_budget(started.elapsed(), timeout, total_deadline)
            else {
                saw_timeout = true;
                break 'scan;
            };
            // Outer wrap is the total remaining deadline, not
            // the per-lookup budget: fetch_chunked spends the
            // budget on the manifest and again on the chunks,
            // so a per-lookup outer wrap would cancel a slot
            // mid-chunks and discard every later slot.
            let fetched = tokio::time::timeout(
                remaining,
                fetch_chunked(
                    dht,
                    fingerprint,
                    FirstContactRecordKind::Identity,
                    slot,
                    epoch,
                    now,
                    budget,
                ),
            )
            .await;
            let chunked = match fetched {
                Ok(result) => result?,
                Err(_elapsed) => {
                    saw_timeout = true;
                    break 'scan;
                }
            };
            match chunked {
                ChunkedFetch::Found { payload, .. } => {
                    match parse_identity_record(&payload, fingerprint, now) {
                        Ok(record) if record.endpoint_id == expected_endpoint => {
                            if Some(epoch) == current_epoch {
                                return Ok(IdentityRecordFetch::Found(Box::new(record)));
                            }
                            best_match = Some((epoch, Box::new(record)));
                        }
                        Ok(record) => {
                            // Verified but for another endpoint
                            // (rotation/reinstall): keep scanning
                            // for this endpoint's copy.
                            if mismatched
                                .as_ref()
                                .is_none_or(|m| record.created_millis > m.created_millis)
                            {
                                mismatched = Some(Box::new(record));
                            }
                        }
                        Err(_) => saw_invalid = true,
                    }
                }
                ChunkedFetch::NotFound => {}
                ChunkedFetch::Invalid(_) => saw_invalid = true,
                ChunkedFetch::TimedOut => saw_timeout = true,
            }
        }
    }
    Ok(if let Some((_, record)) = best_match {
        IdentityRecordFetch::Found(record)
    } else if let Some(record) = mismatched {
        IdentityRecordFetch::Found(record)
    } else if saw_invalid {
        IdentityRecordFetch::Invalid
    } else if saw_timeout {
        IdentityRecordFetch::TimedOut
    } else {
        IdentityRecordFetch::NotFound
    })
}

/// Publish/refresh our signed identity record when due or when
/// the signed prekey rotated.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn maybe_publish_identity_record(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
) {
    // slice1: hidden presence gates the identity record —
    // it is a first-contact announcement ("this identity is
    // reachable, here is its prekey"). Listen-only still
    // polls the inbox and deposits to peers; new contacts
    // simply cannot discover us until unhidden. Existing
    // copies expire on their TTL (honest limit, in UI text).
    if !aether_p2p::hidden_publish_allowed(
        contact_presence::hidden_presence(state),
        aether_p2p::DhtValueClass::IdentityRecord,
        aether_p2p::PublishKind::Refresh,
    ) {
        fc.identity_publish_gated.fetch_add(1, Ordering::SeqCst);
        return;
    }
    // Node bind failed/timed out: local_peer_id is the
    // fingerprint fallback, not an endpoint. Publishing it
    // would poison the identity slot with a non-endpoint.
    if state.local_peer_id == state.fingerprint {
        fc.identity_publish_gated.fetch_add(1, Ordering::SeqCst);
        return;
    }
    let now = now_millis();
    let prekey_id = state
        .session
        .with_prekey_store(|prekeys| u64::from(prekeys.signed_prekey_id()))
        .unwrap_or(0);
    // slice1: refresh decision from the value policy
    // (refresh_due), prekey rotation forcing through.
    let degraded_retry_after = fc
        .identity_publish_retry_after_millis
        .load(Ordering::SeqCst);
    let due = aether_p2p::DhtValueClass::IdentityRecord
        .policy()
        .refresh_due(
            fc.last_identity_publish_millis.load(Ordering::SeqCst),
            now,
            prekey_id != fc.last_published_prekey_id.load(Ordering::SeqCst),
        )
        // Degraded (weakest chunk on <4 nodes) publish:
        // due again at the short retry stamp, not after
        // the full 30 min refresh.
        || (degraded_retry_after != 0 && now >= degraded_retry_after);
    if !due {
        fc.identity_publish_gated.fetch_add(1, Ordering::SeqCst);
        return;
    }
    // urgent-rx: failure backoff (prekey rotation bypasses).
    // urgent-rx-falsify-fix P1-4: the bypass is first-attempt
    // only — prekey_rotated stays true until a publish
    // succeeds, so it must not bypass every round.
    let prekey_rotated = prekey_id != fc.last_published_prekey_id.load(Ordering::SeqCst)
        && fc.last_identity_publish_millis.load(Ordering::SeqCst) != 0;
    if !publish_attempt_due(
        prekey_rotated,
        fc.identity_publish_attempted_prekey_id
            .load(Ordering::SeqCst)
            == prekey_id,
        fc.identity_publish_failures.load(Ordering::SeqCst),
        fc.identity_publish_last_attempt_millis
            .load(Ordering::SeqCst),
        now,
    ) {
        fc.identity_publish_gated.fetch_add(1, Ordering::SeqCst);
        return;
    }
    let identity = match state.identity.identity() {
        Ok(identity) => identity,
        Err(e) => {
            warn!("first-contact identity record skipped, identity unavailable: {e}");
            fc.identity_publish_gated.fetch_add(1, Ordering::SeqCst);
            return;
        }
    };
    // Signed-only bundle: a public record cannot allocate
    // one-time prekeys per requester (see core module docs).
    let bundle = state.session.with_prekey_store(|prekeys| {
        prekeys.maintain(now);
        prekeys.bundle(&identity, now, 0)
    });
    let Some(Ok(bundle)) = bundle else {
        warn!("first-contact identity record skipped, no prekey bundle");
        fc.identity_publish_gated.fetch_add(1, Ordering::SeqCst);
        return;
    };
    // slice1 (V4 P0-2): live recheck immediately before
    // publish; flip-to-hidden mid-round emits nothing.
    if !aether_p2p::hidden_publish_allowed(
        contact_presence::hidden_presence(state),
        aether_p2p::DhtValueClass::IdentityRecord,
        aether_p2p::PublishKind::Refresh,
    ) {
        fc.identity_publish_gated.fetch_add(1, Ordering::SeqCst);
        return;
    }
    fc.identity_publish_attempts.fetch_add(1, Ordering::SeqCst);
    fc.identity_publish_last_attempt_millis
        .store(now, Ordering::SeqCst); // urgent-rx
    // urgent-rx-falsify-fix P1-4: this prekey id has now had
    // its bypass attempt; failures back off from here.
    fc.identity_publish_attempted_prekey_id
        .store(prekey_id, Ordering::SeqCst);
    let (best_stored_at, publish_error) =
        publish_identity_record_slots(fc, dht, &identity, &bundle, &state.local_peer_id, now).await;
    match (best_stored_at, publish_error) {
        (stored_at, _) if stored_at > 0 => {
            fc.identity_publish_last_stored_at
                .store(u64::from(stored_at), Ordering::SeqCst);
            if identity_publish_degraded(stored_at) {
                fc.identity_publish_degraded.fetch_add(1, Ordering::SeqCst);
            } else {
                fc.identity_publish_healthy.fetch_add(1, Ordering::SeqCst);
            }
            fc.identity_publish_failures.store(0, Ordering::SeqCst); // urgent-rx
            fc.identity_publish_attempted_prekey_id
                .store(0, Ordering::SeqCst); // urgent-rx-falsify-fix P1-4
            fc.last_identity_publish_millis.store(now, Ordering::SeqCst);
            fc.last_published_prekey_id
                .store(prekey_id, Ordering::SeqCst);
            if identity_publish_degraded(stored_at) {
                // Stored, but weakly: schedule the short
                // degraded retry instead of the 30 min
                // refresh a healthy publish earns.
                fc.identity_publish_retry_after_millis.store(
                    now.saturating_add(IDENTITY_PUBLISH_DEGRADED_RETRY_MILLIS),
                    Ordering::SeqCst,
                );
                warn!(
                    "first-contact identity record published weakly (best weakest chunk stored_at {stored_at}); degraded retry in {}s",
                    IDENTITY_PUBLISH_DEGRADED_RETRY_MILLIS / 1000
                );
            } else {
                fc.identity_publish_retry_after_millis
                    .store(0, Ordering::SeqCst);
                info!(
                    "first-contact identity record published (best weakest chunk stored_at {stored_at})"
                );
            }
        }
        (0, None) => {
            fc.identity_publish_empty.fetch_add(1, Ordering::SeqCst);
            fc.identity_publish_last_stored_at
                .store(0, Ordering::SeqCst);
            fc.identity_publish_failures.fetch_add(1, Ordering::SeqCst); // urgent-rx
            warn!("first-contact identity record stored nowhere in slots 0-2; backoff retry");
        }
        (0, Some(e)) => {
            fc.identity_publish_empty.fetch_add(1, Ordering::SeqCst);
            fc.identity_publish_last_stored_at
                .store(0, Ordering::SeqCst);
            fc.identity_publish_failures.fetch_add(1, Ordering::SeqCst); // urgent-rx
            warn!("first-contact identity record publish failed: {e}; backoff retry");
        }
        // Unreachable: stored_at > 0 handled above.
        (_, _) => {}
    }
}

/// Publish/refresh our signed device-membership record (Jami
/// device-announce/revocation mechanism): device ids + primary
/// flag only, never names/platforms. Due on the membership
/// class's own refresh interval (slice1) or immediately when
/// the device-list seq changes (link/revoke), so peers learn
/// revocation with no session. While presence is hidden the
/// periodic refresh is gated, but a seq change still
/// publishes: suppressing a revocation would leave peers
/// trusting a revoked device (documented in the UI note).
async fn maybe_publish_membership(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
) {
    let now = now_millis();
    let Some(book) = linked_devices_app::load_book(state) else {
        return;
    };
    // Only the primary holds the identity secret that signs the
    // membership; a secondary's book mirrors the primary's list
    // and must not republish it under a stale seq.
    if !book
        .list
        .devices
        .iter()
        .any(|d| d.primary && d.device_id == state.local_peer_id)
    {
        return;
    }
    let last_published_seq = load_membership_publish_state(state, fc);
    let seq_changed = last_published_seq != Some(book.list.seq);
    // slice1: hidden gate — refresh gated, known change
    // allowed, unknown-at-startup gated (V4 P0-1).
    let Some(kind) = membership_publish_kind(
        contact_presence::hidden_presence(state),
        book.list.seq,
        last_published_seq,
    ) else {
        return;
    };
    let _ = kind;
    // slice1: due judged by the membership class policy
    // (its own refresh interval), seq change forcing.
    let due = aether_p2p::DhtValueClass::DeviceMembership
        .policy()
        .refresh_due(
            fc.last_membership_publish_millis.load(Ordering::SeqCst),
            now,
            seq_changed,
        );
    if !due {
        return;
    }
    // urgent-rx: failure backoff; a seq change (revocation)
    // bypasses it. urgent-rx-falsify-fix P1-4: first attempt
    // at the new seq only — seq_changed stays true (incl.
    // last-published None) until a publish succeeds.
    if !publish_attempt_due(
        seq_changed,
        fc.membership_publish_attempted.load(Ordering::SeqCst)
            && fc.membership_publish_attempted_seq.load(Ordering::SeqCst) == book.list.seq,
        fc.membership_publish_failures.load(Ordering::SeqCst),
        fc.membership_publish_last_attempt_millis
            .load(Ordering::SeqCst),
        now,
    ) {
        return;
    }
    let Ok(identity) = state.identity.identity() else {
        return;
    };
    // slice1 (V4 P0-2): recheck live settings immediately
    // before the publish — a flip to hidden during this
    // round must not emit one last membership refresh.
    if membership_publish_kind(
        contact_presence::hidden_presence(state),
        book.list.seq,
        load_membership_publish_state(state, fc),
    )
    .is_none()
    {
        return;
    }
    fc.membership_publish_last_attempt_millis
        .store(now, Ordering::SeqCst); // urgent-rx
    // urgent-rx-falsify-fix P1-4: this seq has now had its
    // bypass attempt; failures back off from here.
    fc.membership_publish_attempted_seq
        .store(book.list.seq, Ordering::SeqCst);
    fc.membership_publish_attempted
        .store(true, Ordering::SeqCst);
    match aether_messaging::device_membership_dht::publish_membership(
        dht, &identity, &book.list, now,
    )
    .await
    {
        Ok(receipt) if receipt.stored_at > 0 => {
            fc.membership_publish_failures.store(0, Ordering::SeqCst); // urgent-rx
            fc.membership_publish_attempted
                .store(false, Ordering::SeqCst); // urgent-rx-falsify-fix P1-4
            fc.last_membership_publish_millis
                .store(now, Ordering::SeqCst);
            fc.last_published_membership_seq
                .store(book.list.seq, Ordering::SeqCst);
            fc.membership_publish_state_loaded
                .store(true, Ordering::SeqCst);
            // slice1: persist so next hidden startup knows
            // this seq is already published (no leak).
            if let Err(e) = state
                .store
                .put_app_state(APP_STATE_MEMBERSHIP_PUBLISHED, &(book.list.seq, now))
            {
                warn!("persist membership publish state failed: {e}");
            }
            info!(
                "device membership seq {} published (weakest chunk stored_at {})",
                book.list.seq, receipt.stored_at
            );
        }
        Ok(_) => {
            fc.membership_publish_failures
                .fetch_add(1, Ordering::SeqCst); // urgent-rx
            warn!("device membership stored nowhere; backoff retry");
        }
        Err(e) => {
            fc.membership_publish_failures
                .fetch_add(1, Ordering::SeqCst); // urgent-rx
            warn!("device membership publish failed: {e}; backoff retry");
        }
    }
}

/// Fetch accepted peers' membership records (throttled to
/// the membership class's own poll interval, slice1) and
/// tombstone revoked devices locally. Only peers whose
/// identity we exchanged can be verified for application;
/// pending-outgoing peers are fetched separately at deposit
/// creation for fan-out planning (verified the same way,
/// never applied as trust). Also triggers own-other-device
/// discovery (slice1): our own membership + device
/// announcements, so a linked tablet/phone is found with no
/// live session to it. Fetching is listen-only work and
/// continues while presence is hidden.
async fn maybe_fetch_peer_memberships(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
) {
    let now = now_millis();
    if fc.last_membership_fetch_millis.load(Ordering::SeqCst) != 0
        && now.saturating_sub(fc.last_membership_fetch_millis.load(Ordering::SeqCst))
            < MEMBERSHIP_FETCH_INTERVAL_MILLIS
    {
        return;
    }
    fc.last_membership_fetch_millis.store(now, Ordering::SeqCst);
    fetch_own_membership(state, fc, dht, now).await;
    let peers = state
        .contact_book
        .lock()
        .map_or_default(|book| book.accepted_peers());
    for peer_id in peers {
        if peer_id == state.local_peer_id {
            continue;
        }
        let Some(public) = state.peer_public_identity(&peer_id) else {
            continue;
        };
        let Ok(verifying) =
            aether_crypto::sig::HybridVerifyingKey::from_bytes(&public.signing_public)
        else {
            continue;
        };
        match aether_messaging::device_membership_dht::fetch_membership(
            dht,
            &public.fingerprint(),
            &verifying,
            now,
            Duration::from_secs(4),
            Duration::from_secs(8),
        )
        .await
        {
            Ok(aether_messaging::device_membership_dht::MembershipFetch::Found(membership)) => {
                // slice1: cache the verified device list for
                // first-contact fan-out planning.
                if note_known_membership(fc, &peer_id, &membership) {
                    linked_devices_app::apply_dht_membership(state, &membership);
                    fetch_device_announcements(state, fc, dht, &peer_id, &membership, now).await;
                }
            }
            Ok(_) => {}
            Err(e) => warn!("device membership fetch for {peer_id} failed: {e}"),
        }
    }
}

/// slice1: own-other-device discovery trigger. Fetch our
/// own identity's membership record (published by the
/// primary) and each sibling device's announcement, so
/// own devices are discoverable/dialable with no live
/// session — e.g. a freshly linked tablet finding the
/// phone, or the phone noticing the tablet came online.
/// Verification is the same as for peers: membership
/// signed by the primary identity, announcement naming
/// exactly the member device id. No book / no primary
/// fingerprint / no verifying key = honestly skipped.
async fn fetch_own_membership(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
    now: u64,
) {
    let Some(book) = linked_devices_app::load_book(state) else {
        return;
    };
    let Some(primary) = book.list.devices.iter().find(|d| d.primary) else {
        return;
    };
    if book.list.devices.len() < 2 || primary.fingerprint.is_empty() {
        return;
    }
    let primary_id = primary.device_id.clone();
    let primary_fingerprint = primary.fingerprint.clone();
    // Verifying key for the primary identity: our own when
    // we are the primary, else the exchanged public identity.
    let verifying = if primary_id == state.local_peer_id {
        state
            .identity
            .identity()
            .ok()
            .map(|identity| identity.to_public_identity().signing_public)
    } else {
        state
            .peer_public_identity(&primary_id)
            .map(|public| public.signing_public)
    };
    let Some(signing_public) = verifying else {
        return;
    };
    let Ok(verifying) = aether_crypto::sig::HybridVerifyingKey::from_bytes(&signing_public) else {
        return;
    };
    match aether_messaging::device_membership_dht::fetch_membership(
        dht,
        &primary_fingerprint,
        &verifying,
        now,
        Duration::from_secs(4),
        Duration::from_secs(8),
    )
    .await
    {
        Ok(aether_messaging::device_membership_dht::MembershipFetch::Found(membership)) => {
            if !note_known_membership(fc, &primary_id, &membership) {
                return;
            }
            info!(
                "own membership seq {} discovered ({} devices); fetching sibling announcements",
                membership.seq,
                membership.devices.len()
            );
            fetch_device_announcements(state, fc, dht, &primary_id, &membership, now).await;
        }
        Ok(_) => {}
        Err(e) => warn!("own membership fetch failed: {e}"),
    }
}

/// Per-device announcement fetch (Jami device announce):
/// the primary-signed membership names each device's own
/// identity fingerprint; that device publishes its signed
/// identity/prekey record under it (every device does, in
/// `maybe_publish_identity_record`). Fetching it learns the
/// device is alive, its current endpoint, and its prekey
/// bundle — with no live session to the primary. The record
/// must name exactly the member endpoint id, or it is
/// refused: a fingerprint pointer alone never rebinds a
/// device id to different keys. Verified announcements seed
/// the peer-identity map + address book so fan-out to that
/// device can dial/session it directly.
async fn fetch_device_announcements(
    state: &Arc<AppState>,
    _fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
    peer_id: &str,
    membership: &aether_messaging::device_membership_dht::DeviceMembership,
    now: u64,
) {
    // Cap + rotate: 64 devices x 20s scan starved the
    // phase; 8 per round, cursor advances each round.
    // Per-owner cursor: one global cursor parity-locked
    // interleaved identities (half the devices of each
    // were never fetched).
    static ANNOUNCE_CURSORS: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<String, usize>>,
    > = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let eligible: Vec<_> = membership
        .devices
        .iter()
        .filter(|device| {
            device.device_id != peer_id
                && device.device_id != state.local_peer_id
                && !device.fingerprint.is_empty()
        })
        .collect();
    let start = if eligible.is_empty() {
        0
    } else {
        let mut cursors = ANNOUNCE_CURSORS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cursors.len() >= 512 && !cursors.contains_key(peer_id) {
            // Evict one owner, never reset every cursor
            // (a full clear starved devices past the
            // first window for interleaved owners).
            if let Some(victim) = cursors.keys().next().cloned() {
                cursors.remove(&victim);
            }
        }
        let cursor = cursors.entry(peer_id.to_string()).or_insert(0);
        *cursor % eligible.len()
    };
    // Aggregate budget: 8 devices x 20s identity scan
    // blew the 60s membership phase. Stop starting new
    // devices after 8s; cursor advances only by devices
    // attempted so deferred ones are not skipped.
    let announce_started = std::time::Instant::now();
    let mut attempted = 0usize;
    // Commit cursor progress per completed device, not
    // only after the loop: a phase-timeout cancel
    // mid-window used to discard all progress and retry
    // the same window every round, starving the tail.
    let commit_cursor = |attempted: usize| {
        if attempted > 0 {
            let mut cursors = ANNOUNCE_CURSORS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let cursor = cursors.entry(peer_id.to_string()).or_insert(0);
            *cursor = start.wrapping_add(attempted);
        }
    };
    for device in eligible
        .iter()
        .cycle()
        .skip(start)
        .take(8.min(eligible.len()))
    {
        commit_cursor(attempted);
        // Aggregate budget is a real budget, not a
        // start-gate: clamp each later device to the
        // remaining slice (first device keeps the full
        // grant so a slow DHT still makes progress).
        let remaining = Duration::from_secs(24).saturating_sub(announce_started.elapsed());
        if attempted > 0 && remaining < Duration::from_millis(500) {
            break;
        }
        let total = if attempted == 0 {
            Duration::from_secs(8)
        } else {
            remaining.min(Duration::from_secs(8))
        };
        attempted += 1;
        match fetch_identity_record_slots(
            dht,
            &device.fingerprint,
            &device.device_id,
            now,
            Duration::from_secs(4).min(total),
            total,
        )
        .await
        {
            Ok(IdentityRecordFetch::Found(record)) => {
                if record.endpoint_id != device.device_id {
                    warn!(
                        "device announcement for {} names endpoint {}; refused",
                        device.device_id, record.endpoint_id
                    );
                    continue;
                }
                if let Err(e) =
                    note_peer_identity(state, &device.device_id, &record.bundle.identity)
                {
                    warn!(
                        "device announcement identity for {} rejected: {e}",
                        device.device_id
                    );
                    continue;
                }
                if let Ok(id) = device.device_id.parse::<iroh::EndpointId>() {
                    state.remember_peer_addr(&device.device_id, &iroh::EndpointAddr::new(id));
                }
                info!(
                    "device announcement verified for {} (member of {peer_id})",
                    device.device_id
                );
            }
            Ok(_) => {}
            Err(e) => warn!(
                "device announcement fetch for {} failed: {e}",
                device.device_id
            ),
        }
    }
    commit_cursor(attempted);
}

/// Pure: a deposit whose suppression window elapsed with
/// no session is recreated fresh (new handshake, new
/// payload/deposit id — rotation also defeats a receiver
/// that processed/poisoned the identical payload).
fn deposit_recreation_due(active_since_millis: u64, now_millis: u64) -> bool {
    now_millis.saturating_sub(active_since_millis) >= DEPOSIT_SUPPRESS_MILLIS
}

/// Pure republish decision: a degraded store retries at
/// its 90 s stamp; a deposit that stored nowhere retries
/// on a fast doubling backoff (it does not exist on the
/// DHT yet); a healthy stored deposit keeper-refreshes
/// on the value-policy cadence.
fn deposit_republish_due(
    last_published_millis: u64,
    last_attempt_millis: u64,
    publish_failures: u32,
    degraded_retry_after_millis: u64,
    now_millis: u64,
) -> bool {
    if degraded_retry_after_millis != 0 {
        return now_millis >= degraded_retry_after_millis;
    }
    if publish_failures > 0 {
        let shift = publish_failures.saturating_sub(1).min(4);
        let backoff = DEPOSIT_REPUBLISH_BACKOFF_BASE_MILLIS
            .saturating_mul(1u64 << shift)
            .min(DEPOSIT_REPUBLISH_BACKOFF_CAP_MILLIS);
        return now_millis.saturating_sub(last_attempt_millis) >= backoff;
    }
    aether_p2p::DhtValueClass::FirstContactDeposit
        .policy()
        .refresh_due(last_published_millis, now_millis, false)
}

/// Pure create-throttle decision: the timestamp is taken
/// AFTER the identity-record fetch completes, so a
/// `NotFound`/Invalid/`TimedOut` outcome retries in
/// [`DEPOSIT_CREATE_THROTTLE_MILLIS`], not 2 min after the
/// attempt merely started.
fn deposit_create_throttled(last_attempt_millis: Option<u64>, now_millis: u64) -> bool {
    last_attempt_millis
        .is_some_and(|at| now_millis.saturating_sub(at) < DEPOSIT_CREATE_THROTTLE_MILLIS)
}

/// Claim one throttled attempt slot: `true` (and stamped
/// at `now`) when the last attempt is outside the window.
/// Stamp-before-await is the phase-cancel guard.
fn claim_attempt(attempts: &Mutex<HashMap<String, u64>>, peer_id: &str, now: u64) -> bool {
    attempts.lock().map_or(true, |mut attempts| {
        if deposit_create_throttled(attempts.get(peer_id).copied(), now) {
            false
        } else {
            attempts.insert(peer_id.to_string(), now);
            true
        }
    })
}

/// Pure eligibility: pending-outgoing always; accepted
/// only while sessionless (an accepted contact whose
/// session was lost must re-bootstrap via deposit, not
/// sit queued behind a dead dial forever).
fn deposit_eligible(state: Option<ContactState>, has_session: bool) -> bool {
    match state {
        Some(ContactState::PendingOutgoing) => true,
        Some(ContactState::Accepted) => !has_session,
        _ => false,
    }
}

/// A persisted glare back-deposit is identified by its
/// source Initiate deposit id (empty on ordinary deposits).
fn is_glare_back_deposit(deposit: &PendingDeposit) -> bool {
    !deposit.source_deposit_id_hex.is_empty()
}

/// Pure recreation eligibility: ordinary eligibility, plus
/// a glare winner holding a persisted back-deposit while
/// sessionless — including `PendingIncoming` / never-added
/// peers the ordinary create loop never recreates for, so
/// age/restart retirement used to lose the deposit (and
/// the session) forever. Blocked/declined ends it; a live
/// session retires it.
fn deposit_recreation_eligible(
    state: Option<ContactState>,
    has_session: bool,
    glare_back_deposit: bool,
) -> bool {
    if has_session {
        return deposit_eligible(state, has_session);
    }
    deposit_eligible(state, has_session)
        || (glare_back_deposit
            && !matches!(state, Some(ContactState::Blocked | ContactState::Declined)))
}

/// Fingerprint source for deposit eligibility, in trust
/// order: invite pin, TOFU-pinned username claim,
/// exchanged public identity. Any source heals the invite
/// pin so eligibility survives restart.
fn deposit_fingerprint(state: &AppState, peer_id: &str) -> Option<String> {
    if let Some(fingerprint) = state.expected_fingerprint(peer_id) {
        return Some(fingerprint);
    }
    let healed = username_tofu::fingerprint_for_peer(state, peer_id).or_else(|| {
        state
            .peer_public_identity(peer_id)
            .map(|public| public.fingerprint())
    })?;
    info!("first-contact fingerprint for {peer_id} healed from username pin / exchanged identity");
    record_expected_fingerprint(state, peer_id, &healed);
    Some(healed)
}

/// urgent-sender-finish: chip-side fingerprint check over
/// the exact `deposit_fingerprint` sources (invite pin,
/// username pin, exchanged identity), without healing.
/// The chip checked the invite pin only, so a v1-invite
/// peer whose identity had exchanged read
/// `DEPOSIT_NO_FINGERPRINT` + fresh-invite CTA until the
/// first deposit round healed the pin — a false blocker.
pub(crate) fn deposit_fingerprint_held(state: &AppState, peer_id: &str) -> bool {
    state.expected_fingerprint(peer_id).is_some()
        || username_tofu::fingerprint_for_peer(state, peer_id).is_some()
        || state.peer_public_identity(peer_id).is_some()
}

/// Re-resolve a missing fingerprint from the peer's
/// endpoint-signed DHT record (the same source add-time
/// uses for bare/v1 invites) and pin it. Only called when
/// no pin exists, so a DHT read can never replace one.
async fn resolve_fingerprint_from_dht(state: &AppState, peer_id: &str) -> Option<String> {
    let endpoint = peer_id.parse::<iroh::EndpointId>().ok()?;
    let dht = state.dht.lock().ok().and_then(|guard| guard.clone())?;
    let found =
        aether_p2p::search_by_endpoint_id_with_timeout(&dht, endpoint, Duration::from_secs(5))
            .await
            .filter(|found| found.endpoint_id == endpoint)?;
    let fingerprint = found.fingerprint?;
    info!("first-contact fingerprint for {peer_id} re-resolved from signed DHT record");
    record_expected_fingerprint(state, peer_id, &fingerprint);
    Some(fingerprint)
}

/// Create/republish deposits for pending-outgoing contacts with
/// no session. This is the path that unblocks the CGNAT pair:
/// no dial, no volunteer — identity record fetch + sealed
/// deposit on the public DHT.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn drive_pending_deposits(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
) {
    let now = now_millis();
    // Snapshot, then merge every mutation back by deposit id:
    // this phase awaits chunk puts for minutes, and saving a
    // whole stale vec afterwards overwrote deposits created /
    // cleared concurrently (ingest glare, Respond completion).
    let deposits = load_deposits(state);
    // Retire deposits whose session landed or which expired.
    let mut dead: Vec<(String, String, String, Option<u64>)> = Vec::new();
    // Glare back-deposits due recreation (age window,
    // restart-inactive, or expired) whose winner is still
    // sessionless: kept as markers and recreated fresh
    // below, never retired into the ordinary create loop
    // (PendingIncoming / never-added winners are not in it).
    let mut glare_recreate: Vec<PendingDeposit> = Vec::new();
    // Two-phase recreation: deposits dead only by age /
    // restart-inactivity stay persisted until a fresh
    // replacement actually exists; retiring first meant
    // an identity-fetch failure left no deposit at all.
    let mut recreation_dead: Vec<(String, String, String, Option<u64>)> = Vec::new();
    for deposit in &deposits {
        // slice1: retire per target device — a session to
        // the phone does not retire the tablet copy, whose
        // session is still owed for fan-out delivery.
        let target = deposit_target(deposit).to_string();
        // Age-limit: past the suppression window with no
        // session, retire so the create loop below makes a
        // FRESH deposit (new handshake/payload/id). Before
        // this, deposit_pending blocked recreation until
        // session/7-day expiry while deposit_active stopped
        // suppressing direct at 30 min — a >30 min cycle
        // with a stale chip. A persisted deposit not active
        // this boot is stale (pending handshake died with
        // the old process) and likewise recreates fresh.
        let active_since = fc
            .active_deposits
            .lock()
            .ok()
            .and_then(|active| active.get(&target).copied());
        let book_entry = state
            .contact_book
            .lock()
            .ok()
            .and_then(|book| book.get(&deposit.peer_id).cloned());
        let book_state = book_entry.as_ref().map(|entry| entry.state);
        let glare_eligible = is_glare_back_deposit(deposit)
            && deposit_recreation_eligible(book_state, state.session.has_session(&target), true)
            && !is_blocked(state, &deposit.peer_id);
        let recreation_due = deposit.expires_millis <= now
            || active_since.is_none_or(|since| deposit_recreation_due(since, now));
        let accept_missing = book_state == Some(ContactState::Accepted) && !deposit.carries_accept;
        let request_stale = carried_request_stale(
            &deposit.carried_request_id,
            is_glare_back_deposit(deposit),
            book_entry
                .as_ref()
                .map(|entry| (entry.state, entry.request_id)),
        );
        if glare_eligible && (recreation_due || accept_missing || request_stale) {
            glare_recreate.push(deposit.clone());
            // Release the aged claim so recreation can
            // claim fresh; the persisted marker stays.
            if let Ok(mut active) = fc.active_deposits.lock()
                && active.get(&target) == active_since.as_ref()
            {
                active.remove(&target);
            }
            continue;
        }
        // Asymmetric-session heal: sender holds a ratchet
        // but the request is still unacked (PendingOutgoing)
        // — the receiver may be fresh/sessionless and can
        // only fetch this deposit. Retiring on session-land
        // stranded the request forever; keep it live until
        // accept/ack moves the book out of PendingOutgoing.
        let redeem_missing = target == deposit.peer_id
            && deposit.source_deposit_id_hex.is_empty()
            && !deposit.carries_room_redeem
            && crate::ephemeral_room_app::pending_redeem_frame_json(state, &deposit.peer_id)
                .is_some();
        let live = deposit.expires_millis > now
            && !redeem_missing
            && !accept_missing
            && !request_stale
            && (!state.session.has_session(&target)
                || book_state == Some(ContactState::PendingOutgoing))
            && active_since.is_some_and(|since| !deposit_recreation_due(since, now));
        if !live {
            let recreation_only = deposit.expires_millis > now
                && !redeem_missing
                && !accept_missing
                && !request_stale
                && (!state.session.has_session(&target)
                    || book_state == Some(ContactState::PendingOutgoing));
            if recreation_only {
                recreation_dead.push((
                    deposit.deposit_id_hex.clone(),
                    target,
                    deposit.peer_id.clone(),
                    active_since,
                ));
            } else {
                dead.push((
                    deposit.deposit_id_hex.clone(),
                    target,
                    deposit.peer_id.clone(),
                    active_since,
                ));
            }
        }
    }
    if !dead.is_empty() {
        let dead_ids: HashSet<&str> = dead.iter().map(|(id, ..)| id.as_str()).collect();
        update_deposits(state, fc, |current| {
            current.retain(|deposit| !dead_ids.contains(deposit.deposit_id_hex.as_str()));
        });
        for (_, target, peer_id, active_since) in &dead {
            // Only clear bookkeeping still owned by the dead
            // deposit's claim; a fresh claim for the same
            // target (recreation) must survive.
            if let Ok(mut active) = fc.active_deposits.lock()
                && active.get(target) == active_since.as_ref()
            {
                active.remove(target);
            }
            if let Ok(mut published) = fc.published_deposits.lock() {
                published.remove(target);
            }
            // Recreation after a retired deposit must fetch
            // the fresh identity record: mark it here, where
            // retirement happens, because clearing
            // `published_deposits` above made the
            // already-published check in `create_deposit`
            // unreachable on this normal path. Forget the
            // cached bundle here too: the mark is in-memory
            // only, and a restart before recreation must not
            // lazy-seed the rotated-out bundle back in.
            mark_recreation_refetch(fc, target);
            forget_held_and_cached_bundle(state, fc, target);
            if let Ok(mut attempts) = fc.create_attempts.lock() {
                attempts.remove(target);
                attempts.remove(peer_id);
            }
        }
    }
    for (_, target, peer_id, active_since) in &recreation_dead {
        if let Ok(mut active) = fc.active_deposits.lock()
            && active.get(target) == active_since.as_ref()
        {
            active.remove(target);
        }
        if let Ok(mut published) = fc.published_deposits.lock() {
            published.remove(target);
        }
        mark_recreation_refetch(fc, target);
        forget_held_and_cached_bundle(state, fc, target);
        if let Ok(mut attempts) = fc.create_attempts.lock() {
            attempts.remove(target);
            attempts.remove(peer_id);
        }
    }
    let dead_ids: HashSet<&str> = dead.iter().map(|(id, ..)| id.as_str()).collect();
    let glare_recreate_ids: HashSet<&str> = glare_recreate
        .iter()
        .map(|deposit| deposit.deposit_id_hex.as_str())
        .collect();
    // Create deposits for pending-outgoing peers FIRST,
    // before any keeper republish below. Sender
    // starvation: republish ran first and awaits a chunk
    // publish per active deposit, so the 120 s deposits
    // phase timeout could cancel round after round
    // before a brand-new pending peer ever got its first
    // deposit created — existing keepers (already stored
    // at least once, or retrying on backoff) starved the
    // one deposit that did not exist yet. Creation skips
    // targets with a deposit already pending, and a
    // just-created deposit is not in the republish
    // snapshot, so nothing publishes twice this round;
    // a phase timeout during creation leaves republish
    // due (attempt stamps untouched) for the next round.
    // slice1: per-device fan-out — a session/deposit for
    // the primary no longer suppresses deposits to the
    // peer's other known devices; each target is skipped
    // individually inside `create_deposits_for_peer`.
    let mut pending: Vec<String> = state.contact_book.lock().map_or_default(|book| {
        let mut peers: Vec<String> = book
            .pending_outgoing()
            .into_iter()
            .map(|entry| entry.peer_id.clone())
            .collect();
        // Accepted-but-sessionless is eligible too: the
        // accept landed once, the session is gone, and
        // only a fresh deposit re-bootstraps cross-network.
        for peer_id in book.accepted_peers() {
            // Urgent-flagged accepted peers deposit even with
            // a session: it may be a zombie the receiver
            // lost on restart, and only the first-contact
            // inbox deposit re-bootstraps it.
            let urgent = fc
                .urgent_deposit_peers
                .lock()
                .is_ok_and(|set| set.contains(&peer_id));
            if (urgent
                || deposit_eligible(
                    Some(ContactState::Accepted),
                    state.session.has_session(&peer_id),
                ))
                && !peers.contains(&peer_id)
            {
                peers.push(peer_id);
            }
        }
        peers
    });
    // Fairness: urgent first, then least-recently attempted
    // (never attempted first). Fixed book order let >=6
    // peers with 20 s identity-scan timeouts fill the 120 s
    // deposits phase every round, so tail peers were never
    // attempted; attempt stamps rotate the queue.
    {
        let create_attempts = fc
            .create_attempts
            .lock()
            .map_or_default(|attempts| attempts.clone());
        let urgent_peers = fc
            .urgent_deposit_peers
            .lock()
            .map_or_default(|peers| peers.clone());
        pending.sort_by_key(|peer_id| {
            (
                !urgent_peers.contains(peer_id),
                create_attempts.get(peer_id).copied().unwrap_or(0),
            )
        });
    }
    let glare_peers: HashSet<&str> = glare_recreate
        .iter()
        .map(|deposit| deposit.peer_id.as_str())
        .collect();
    for peer_id in pending {
        if is_blocked(state, &peer_id) || glare_peers.contains(peer_id.as_str()) {
            // Glare recreation below owns this peer this
            // round (ordinary create would fabricate /
            // accept-convert the contact frame for
            // PendingIncoming / never-added winners).
            continue;
        }
        // slice2 sender: session landed != request
        // delivered. `deposit_eligible` says a pending
        // request is always eligible, but the create loop
        // skipped every session-holding target and the
        // keeper retired the sealed deposit the moment a
        // session appeared — so a pending request whose
        // live frame kept failing to dial (or was dropped
        // by the bounded node queue) had NO deposit path
        // left and stayed Pending forever, unlike
        // room/group queue rows with mailbox copies.
        // Re-arm the deduped mailbox copy for any
        // session-holding device; when the primary itself
        // holds a session that copy is the deposit path
        // (a fresh Initiate deposit would overwrite the
        // live ratchet), so skip first-contact creation.
        let pending_outgoing = state
            .contact_book
            .lock()
            .is_ok_and(|book| book.state(&peer_id) == Some(ContactState::PendingOutgoing));
        if pending_outgoing {
            let display_name = state
                .store
                .settings()
                .map_or_default(|settings| settings.display_name);
            if let Some(frame) = state.contact_book.lock().ok().and_then(|mut book| {
                book.request(&state.local_peer_id, &peer_id, Some(&display_name), None)
                    .ok()
            }) {
                contact_presence::deposit_contact_frame_copies(state, &peer_id, &frame);
            }
            // No session skip: PendingOutgoing is unacked by
            // definition. A sender-side ratchet proves
            // nothing about a fresh/reinstalled receiver,
            // whose only fetchable copy is this deposit
            // (mailbox copies need the handshake hash it
            // never received). Deposit creation installs a
            // pending handshake only; the live ratchet is
            // untouched until a Respond completes.
        }
        let fingerprint = if let Some(fingerprint) = deposit_fingerprint(state, &peer_id) {
            fingerprint
        } else {
            // No fingerprint from invite, username pin, or
            // exchanged identity. Add-time resolve was
            // one-shot: a peer offline / not yet propagated
            // then, behind CGNAT now, could never heal —
            // deposit skipped forever. Re-resolve here
            // (same endpoint-signed trust as add-time,
            // throttled by the create-attempt stamp) and
            // pin on endpoint match, then fall through to
            // create in this same round.
            let resolved =
                if claim_attempt(&fc.fingerprint_resolve_attempts, &peer_id, now_millis()) {
                    resolve_fingerprint_from_dht(state, &peer_id).await
                } else {
                    None
                };
            if let Some(fingerprint) = resolved {
                fingerprint
            } else {
                warn!(
                    "first-contact deposit for {peer_id} skipped: no invite/username/exchanged fingerprint (DEPOSIT_NO_FINGERPRINT)"
                );
                session_blocker_app::record_deposit(&peer_id, SessionBlocker::DepositNoFingerprint);
                continue;
            }
        };
        // Fresh clock: resolve/earlier peers may have
        // awaited for minutes since the phase start, and a
        // successful resolve must create in this same round.
        let create_now = now_millis();
        let throttled = fc.create_attempts.lock().is_ok_and(|attempts| {
            deposit_create_throttled(attempts.get(&peer_id).copied(), create_now)
        });
        if throttled {
            continue;
        }
        create_deposits_for_peer(state, fc, dht, &peer_id, &fingerprint, create_now).await;
    }
    // Recreate glare back-deposits fresh (new handshake /
    // payload / id), throttled like ordinary creation.
    // Creation, like the loop above, so it also runs
    // before keeper republish.
    for deposit in &glare_recreate {
        let throttled = fc.create_attempts.lock().is_ok_and(|attempts| {
            deposit_create_throttled(attempts.get(&deposit.peer_id).copied(), now)
        });
        if throttled {
            continue;
        }
        if let Ok(mut attempts) = fc.create_attempts.lock() {
            attempts.insert(deposit.peer_id.clone(), now);
        }
        recreate_glare_deposit(state, fc, dht, deposit, now).await;
    }
    // Two-phase recreation settle: retire the old copy
    // only when a replacement for its target now exists;
    // otherwise restore its claim so the keeper below
    // republishes the old copy this same round.
    let mut recreation_retired: HashSet<String> = HashSet::new();
    if !recreation_dead.is_empty() {
        let current = load_deposits(state);
        for (old_id, target, _, active_since) in &recreation_dead {
            let replaced = current.iter().any(|deposit| {
                deposit.deposit_id_hex != *old_id && deposit_target(deposit) == target.as_str()
            });
            if replaced {
                recreation_retired.insert(old_id.clone());
            } else if let Ok(mut active) = fc.active_deposits.lock() {
                active
                    .entry(target.clone())
                    .or_insert_with(|| active_since.unwrap_or(now));
            }
        }
        if !recreation_retired.is_empty() {
            update_deposits(state, fc, |current| {
                current.retain(|deposit| !recreation_retired.contains(&deposit.deposit_id_hex));
            });
        }
    }
    // Republish active deposits on cadence (keeper + epoch
    // rollover), rotating slot per attempt — after new
    // creation above, so a slow republish queue can never
    // starve a first deposit. Glare markers due
    // recreation are not republished: their pending
    // handshake is dead; recreation replaces the payload.
    // Fresh clock: creation above may have awaited for
    // minutes, and due/backoff stamps must date from the
    // republish attempt, not the phase start.
    let now = now_millis();
    for deposit in deposits.iter().filter(|deposit| {
        !dead_ids.contains(deposit.deposit_id_hex.as_str())
            && !recreation_retired.contains(&deposit.deposit_id_hex)
            && !glare_recreate_ids.contains(deposit.deposit_id_hex.as_str())
    }) {
        let target = deposit_target(deposit).to_string();
        if !deposit_pending(fc, &target) {
            continue;
        }
        if !deposit_republish_due(
            deposit.last_published_millis,
            deposit.last_attempt_millis,
            deposit.publish_failures,
            deposit.degraded_retry_after_millis,
            now,
        ) {
            continue;
        }
        let Some(payload) = hex_decode(&deposit.payload_hex) else {
            continue;
        };
        let sealed = SealedDeposit {
            deposit_id: hex_decode(&deposit.deposit_id_hex)
                .and_then(|bytes| bytes.try_into().ok())
                .unwrap_or([0u8; 32]),
            payload,
            created_millis: deposit.created_millis,
            expires_millis: deposit.expires_millis,
        };
        let slot = deposit_slot_for_attempt(
            deposit.slot,
            DepositKind::Initiate,
            deposit.publish_attempts,
        );
        // urgent-sender-finish2: DEPOSIT_PUBLISHING pre-put
        // (zero recorders before; the variant was dead).
        // Primary-first guard: a sibling republish in
        // flight never overwrites the primary's WAITING.
        session_blocker_app::record_deposit_for_device(
            &deposit.peer_id,
            target == deposit.peer_id,
            SessionBlocker::DepositPublishing,
        );
        // Stamp the attempt BEFORE the put: a phase-timeout
        // cancel mid-publish previously left no stamp, so
        // this same head deposit was immediately due again
        // next round and later peers starved behind it.
        let deposit_id_hex = deposit.deposit_id_hex.clone();
        update_deposits(state, fc, |current| {
            for entry in current
                .iter_mut()
                .filter(|entry| entry.deposit_id_hex == deposit_id_hex)
            {
                entry.publish_attempts = entry.publish_attempts.saturating_add(1);
                entry.last_attempt_millis = now;
            }
        });
        fc.sender_publish_started.fetch_add(1, Ordering::SeqCst);
        let outcome = publish_deposit_copies(
            dht,
            &deposit.recipient_fingerprint,
            slot,
            DepositKind::Initiate,
            &sealed,
            now,
        )
        .await;
        record_sender_publish_outcome(fc, &outcome);
        // Merge by deposit id into fresh state; if the entry
        // was replaced/cleared while the puts were in flight,
        // the outcome belongs to a dead deposit — drop it.
        update_deposits(state, fc, |current| {
            for entry in current
                .iter_mut()
                .filter(|entry| entry.deposit_id_hex == deposit_id_hex)
            {
                apply_deposit_publish_outcome(entry, outcome.effective_stored_at(), now);
            }
        });
        if outcome.healthy() {
            // Glare back-deposit confirmed healthy-stored:
            // the source Initiate may be consumed only with
            // the request surfaced/terminal, never on keeper
            // confirmation alone.
            if !deposit.source_deposit_id_hex.is_empty()
                && peer_surface_terminal_exact(state, &deposit.peer_id, &deposit.source_request_id)
            {
                record_processed_exact(
                    state,
                    fc,
                    &deposit.source_deposit_id_hex,
                    &deposit.peer_id,
                    &deposit.source_request_id,
                );
                clear_ingest_failure(fc, &deposit.source_deposit_id_hex);
            }
            session_blocker_app::record_deposit_for_device(
                &deposit.peer_id,
                target == deposit.peer_id,
                SessionBlocker::DepositWaitingResponse,
            );
            if let Ok(mut published) = fc.published_deposits.lock() {
                published.insert(target.clone());
            }
            info!(
                "first-contact deposit for {} (device {target}) republished from slot {slot} ({} slot copies, best weakest stored_at {})",
                deposit.peer_id, outcome.slots_tried, outcome.best_stored_at
            );
            wake_peer(state, &target);
        } else if outcome.degraded() {
            // Stored, but weakly in every slot: not a full
            // success — no WAITING stage, no confirmed-store
            // suppression, 90 s degraded retry (stamped by
            // `apply_deposit_publish_outcome`).
            session_blocker_app::record_deposit_for_device(
                &deposit.peer_id,
                target == deposit.peer_id,
                outcome.degraded_stage(),
            );
            if let Ok(mut published) = fc.published_deposits.lock() {
                published.remove(&target);
            }
            warn!(
                "first-contact deposit for {} (device {target}) stored weakly (best weakest stored_at {} across {} slots); degraded retry in {}s",
                deposit.peer_id,
                outcome.best_stored_at,
                outcome.slots_tried,
                DEGRADED_RETRY_MILLIS / 1000
            );
            wake_peer(state, &target);
        } else {
            // urgent-sender-finish2: primary-first +
            // previously-healthy copy stays WAITING.
            session_blocker_app::record_deposit_for_device(
                &deposit.peer_id,
                target == deposit.peer_id,
                republish_failure_stage(
                    deposit.last_published_millis,
                    deposit.expires_millis,
                    now_millis(),
                ),
            );
            warn!(
                "first-contact deposit for {} stored nowhere in {} slots{}; fast republish backoff (failure {})",
                deposit.peer_id,
                outcome.slots_tried,
                outcome
                    .last_error
                    .as_deref()
                    .map_or_default(|e| format!(": {e}")),
                deposit.publish_failures.saturating_add(1)
            );
        }
    }
}

/// Recreate a glare winner's back-deposit fresh: new
/// handshake against the peer identity learned from its
/// original deposit, sealed to that identity, contact
/// frame only with real outgoing consent (never fabricated
/// for `PendingIncoming` / never-added winners, and never
/// through `book.request`, which would accept-convert or
/// create a pending-outgoing entry). The persisted marker
/// is replaced only after the fresh payload seals, so a
/// failure keeps recreation eligible next round.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn recreate_glare_deposit(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
    marker: &PendingDeposit,
    now: u64,
) {
    let peer_id = &marker.peer_id;
    let Some(public) = state.peer_public_identity(peer_id) else {
        warn!(
            "first-contact glare recreation for {peer_id} deferred: peer identity not held; marker kept"
        );
        return;
    };
    if public.fingerprint() != marker.recipient_fingerprint {
        warn!(
            "first-contact glare recreation for {peer_id} deferred: held identity fingerprint mismatch; marker kept"
        );
        return;
    }
    let identity = match state.identity.identity() {
        Ok(identity) => identity,
        Err(e) => {
            warn!("first-contact glare recreation skipped, identity unavailable: {e}");
            return;
        }
    };
    let kem = match aether_crypto::kem::HybridKemPublicKey::from_bytes(&public.kem_public) {
        Ok(kem) => kem,
        Err(e) => {
            warn!("first-contact glare recreation peer KEM malformed for {peer_id}: {e}");
            return;
        }
    };
    let sig = match aether_crypto::sig::HybridVerifyingKey::from_bytes(&public.signing_public) {
        Ok(sig) => sig,
        Err(e) => {
            warn!("first-contact glare recreation peer signing key malformed for {peer_id}: {e}");
            return;
        }
    };
    let display_name = state
        .store
        .settings()
        .map_or_default(|settings| settings.display_name);
    let entry = state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.get(peer_id).cloned())
        .filter(|entry| glare_contact_frame_allowed(Some(entry.state)));
    let contact_json = match &entry {
        Some(entry) => {
            let contact_frame =
                deposit_contact_frame(entry, &state.local_peer_id, &display_name, now);
            match serde_json::to_string(&contact_frame) {
                Ok(json) => Some(json),
                Err(_) => return,
            }
        }
        None => None,
    };
    let slot = inbox_slot(
        &state.fingerprint,
        &marker.recipient_fingerprint,
        DepositKind::Initiate,
    );
    // Claim + establish + seal + persist as one synchronous
    // segment, exactly like ordinary deposit creation.
    let sealed = {
        let _establish_guard = establish_claim_lock().lock();
        if state.handshake_inflight(peer_id) {
            info!(
                "first-contact glare recreation for {peer_id} deferred: direct handshake in flight; marker kept"
            );
            // slice6: the drive loop stamped the create
            // throttle before calling here; a deferral is
            // not an attempt, so clear it — recreation
            // retries next round once the marker clears,
            // not 30 s after the dial already failed.
            // Re-flag urgent for the same reason as
            // `deferred_behind_dial`: dial failure alone
            // never re-triggers the deposit, so without
            // this the recreation waited out the cadence.
            clear_create_throttle(fc, peer_id);
            flag_deposit_urgent(fc);
            return;
        }
        let Some(claim) = claim_deposit_pending(fc, peer_id, now) else {
            info!("first-contact glare recreation for {peer_id} deferred: deposit already pending");
            return;
        };
        let frame = match state.session.establish_session(peer_id, &kem, &sig) {
            Ok(frame) => frame,
            Err(e) => {
                release_deposit_claim(fc, peer_id, claim);
                warn!("first-contact glare recreation initiation for {peer_id} failed: {e}");
                return;
            }
        };
        state.mark_handshake_inflight(peer_id);
        let room_redeem_json = crate::ephemeral_room_app::pending_redeem_frame_json(state, peer_id);
        let sealed = match seal_initiate_deposit_to_identity_with_room_redeem(
            &identity,
            &state.local_peer_id,
            &public,
            &frame.to_bytes(),
            contact_json.as_deref(),
            room_redeem_json.as_deref(),
            now,
        ) {
            Ok(sealed) => sealed,
            Err(e) => {
                release_deposit_claim(fc, peer_id, claim);
                state.clear_handshake_inflight(peer_id);
                warn!("first-contact glare recreation seal for {peer_id} failed: {e}");
                return;
            }
        };
        let entry = PendingDeposit {
            peer_id: peer_id.clone(),
            device_id: peer_id.clone(),
            recipient_fingerprint: marker.recipient_fingerprint.clone(),
            slot,
            payload_hex: hex_encode(&sealed.payload),
            deposit_id_hex: hex_encode(&sealed.deposit_id),
            created_millis: sealed.created_millis,
            expires_millis: sealed.expires_millis,
            last_published_millis: 0,
            last_attempt_millis: 0,
            publish_failures: 0,
            source_deposit_id_hex: marker.source_deposit_id_hex.clone(),
            source_request_id: marker.source_request_id.clone(),
            carried_request_id: carried_request_id_of(entry.as_ref()),
            publish_attempts: 1,
            carries_room_redeem: room_redeem_json.is_some(),
            carries_accept: state
                .contact_book
                .lock()
                .is_ok_and(|book| book.state(peer_id.as_str()) == Some(ContactState::Accepted)),
            degraded_retry_after_millis: 0,
        };
        update_deposits(state, fc, |deposits| {
            deposits.retain(|deposit| deposit_target(deposit) != peer_id.as_str());
            deposits.push(entry);
        });
        sealed
    };
    let deposit_id_hex = hex_encode(&sealed.deposit_id);
    // urgent-sender-finish2: DEPOSIT_PUBLISHING pre-put,
    // exactly like ordinary create; UNPUBLISHED now means
    // only no-put-attempted/derived, never in-flight.
    session_blocker_app::record_deposit(peer_id, SessionBlocker::DepositPublishing);
    fc.sender_publish_started.fetch_add(1, Ordering::SeqCst);
    let outcome = publish_deposit_copies(
        dht,
        &marker.recipient_fingerprint,
        slot,
        DepositKind::Initiate,
        &sealed,
        now,
    )
    .await;
    record_sender_publish_outcome(fc, &outcome);
    update_deposits(state, fc, |deposits| {
        for pending in deposits
            .iter_mut()
            .filter(|pending| pending.deposit_id_hex == deposit_id_hex)
        {
            apply_deposit_publish_outcome(pending, outcome.effective_stored_at(), now);
        }
    });
    if outcome.healthy() {
        info!(
            "first-contact glare Initiate deposit for {peer_id} recreated + published ({} slot copies, best weakest stored_at {})",
            outcome.slots_tried, outcome.best_stored_at
        );
        if !marker.source_deposit_id_hex.is_empty()
            && peer_surface_terminal_exact(state, peer_id, &marker.source_request_id)
        {
            record_processed_exact(
                state,
                fc,
                &marker.source_deposit_id_hex,
                peer_id,
                &marker.source_request_id,
            );
            clear_ingest_failure(fc, &marker.source_deposit_id_hex);
        }
        if let Ok(mut published) = fc.published_deposits.lock() {
            published.insert(peer_id.clone());
        }
        session_blocker_app::record_deposit(peer_id, SessionBlocker::DepositWaitingResponse);
        wake_peer(state, peer_id);
    } else if outcome.degraded() {
        // Weak store in every slot: no WAITING / suppression,
        // 90 s degraded retry stamped on the entry.
        if let Ok(mut published) = fc.published_deposits.lock() {
            published.remove(peer_id);
        }
        session_blocker_app::record_deposit(peer_id, outcome.degraded_stage());
        warn!(
            "first-contact glare recreation deposit for {peer_id} stored weakly (best weakest stored_at {} across {} slots); degraded retry in {}s",
            outcome.best_stored_at,
            outcome.slots_tried,
            DEGRADED_RETRY_MILLIS / 1000
        );
        wake_peer(state, peer_id);
    } else {
        session_blocker_app::record_deposit(peer_id, SessionBlocker::DepositPutFailed);
        warn!(
            "first-contact glare recreation deposit for {peer_id} stored nowhere in {} slots{}; keeper republishes",
            outcome.slots_tried,
            outcome
                .last_error
                .as_deref()
                .map_or_default(|e| format!(": {e}"))
        );
    }
}

/// Best-effort membership discovery for fan-out planning.
/// Verification: membership signed by the primary
/// identity, whose signing key comes from the verified
/// identity record (or an already-exchanged identity).
/// urgent-sender-finish2: stamped on attempt at the
/// `DeviceMembership` poll cadence — unstamped, this
/// preliminary fetch (identity + membership +
/// announcements, seconds of DHT lookups ahead of the
/// primary deposit) re-ran every round whenever no
/// create took the throttle stamp. Cached
/// `known_memberships` plans fan-out between fetches.
///
/// Returns the identity-record fetch outcome when this
/// discovery actually fetched one, so the primary
/// deposit seals from that same outcome instead of
/// re-fetching the identical record seconds later
/// (double DHT lookup ahead of every first deposit).
/// `None` when discovery was not due or the signing key
/// came from an already-exchanged identity — the deposit
/// then fetches for itself, exactly as before.
async fn prelim_membership_discovery(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
    peer_id: &str,
    fingerprint: &str,
    now: u64,
) -> Option<IdentityFetchOutcome> {
    let prelim_due = fc
        .prelim_membership_attempts
        .lock()
        .is_ok_and(|attempts| prelim_membership_fetch_due(attempts.get(peer_id).copied(), now));
    if !prelim_due {
        return None;
    }
    if let Ok(mut attempts) = fc.prelim_membership_attempts.lock() {
        attempts.insert(peer_id.to_string(), now);
    }
    let (signing_public, identity_fetch) = if let Some(public) = state.peer_public_identity(peer_id)
    {
        (Some(public.signing_public), None)
    } else {
        let fetched = fetch_identity_record_slots(
            dht,
            fingerprint,
            peer_id,
            now,
            LOOKUP_TIMEOUT,
            IDENTITY_FETCH_DEADLINE,
        )
        .await;
        let signing = match &fetched {
            Ok(IdentityRecordFetch::Found(record)) if record.endpoint_id == peer_id => {
                let signing = record.bundle.identity.signing_public.clone();
                if note_peer_identity(state, peer_id, &record.bundle.identity).is_ok() {
                    Some(signing)
                } else {
                    None
                }
            }
            _ => None,
        };
        (signing, Some(fetched))
    };
    if let Some(signing_public) = signing_public
        && let Ok(verifying) = aether_crypto::sig::HybridVerifyingKey::from_bytes(&signing_public)
        && let Ok(aether_messaging::device_membership_dht::MembershipFetch::Found(membership)) =
            aether_messaging::device_membership_dht::fetch_membership(
                dht,
                fingerprint,
                &verifying,
                now,
                Duration::from_secs(4),
                Duration::from_secs(8),
            )
            .await
        && note_known_membership(fc, peer_id, &membership)
    {
        fetch_device_announcements(state, fc, dht, peer_id, &membership, now).await;
    }
    identity_fetch
}

/// slice1: first-contact fan-out. Learn the peer's device
/// list where possible (verified DHT membership, fetched
/// with the primary identity from its identity record;
/// plus any session-carried list already held), then
/// deposit to *each* known device — a request that only
/// reaches the phone strands on a tablet-only-online peer,
/// and vice versa. Devices without a fingerprint are
/// skipped honestly (unaddressable/unverifiable). Each
/// copy seals to that device's own identity record and
/// initiates a session to that device; the contact frame
/// is the identical request, so whichever device accepts,
/// receiver-side dedupe + linked-device sync converge.
async fn create_deposits_for_peer(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
    peer_id: &str,
    fingerprint: &str,
    now: u64,
) {
    // Single-use: handed to the primary target's
    // `create_deposit` below; sibling devices fetch their
    // own records (different fingerprints) as before.
    // Prelim discovery (identity+membership+announces,
    // up to ~36s) must not run when the primary target
    // will defer behind an in-flight dial / pending
    // deposit: paying it first phase-locked creation
    // behind each fresh dial marker.
    let primary_will_defer = state.handshake_inflight(peer_id) || deposit_pending(fc, peer_id);
    let mut prelim_identity = if primary_will_defer {
        None
    } else {
        prelim_membership_discovery(state, fc, dht, peer_id, fingerprint, now).await
    };
    let (known_seq, mut known_devices): (u64, Vec<(String, String)>) = fc
        .known_memberships
        .lock()
        .ok()
        .and_then(|known| {
            known
                .get(peer_id)
                .filter(|(fp, _, _)| fp == fingerprint)
                .map(|(_, seq, devices)| (*seq, devices.clone()))
        })
        .unwrap_or_default();
    // Drop devices tombstoned at/after the cached seq.
    let revoked = linked_devices_app::revoked_device_seqs(state);
    known_devices.retain(|(id, _)| revoked.get(id).is_none_or(|seq| *seq < known_seq));
    // Session-carried device list (post-contact knowledge):
    // fingerprint from the exchanged identity per device.
    for device_id in linked_devices_app::peer_device_ids(state, peer_id) {
        if known_devices.iter().any(|(id, _)| id == &device_id) {
            continue;
        }
        if let Some(public) = state.peer_public_identity(&device_id) {
            known_devices.push((device_id, public.fingerprint()));
        }
    }
    let targets = fanout_targets(peer_id, fingerprint, &known_devices, &state.local_peer_id);
    if targets.len() > 1 {
        info!(
            "first-contact fan-out for {peer_id}: {} known devices",
            targets.len()
        );
    }
    let pending_outgoing = state
        .contact_book
        .lock()
        .is_ok_and(|book| book.state(peer_id) == Some(ContactState::PendingOutgoing));
    for (device_id, device_fingerprint) in &targets {
        // Primary target of an unacked request deposits
        // even with a sender-side session (asymmetric
        // receiver); sibling/accepted targets keep the
        // session skip.
        // A fresh Respond keeper owed to this peer proves
        // the session just installed from their Initiate
        // is live, not a zombie: the urgent override must
        // not create a new Initiate deposit in the same
        // deterministic pair slot, which would overwrite
        // the Respond's only copy before the peer polls
        // it (glare livelock: both Accepted, initiator
        // session never installs). Likewise a Respond
        // that just completed our session proves the peer
        // holds the matching ratchet; recreating an
        // Initiate would churn the handshake hash and
        // strand mailbox frames sealed under it.
        let respond_owed = load_pending_responds(state).iter().any(|keeper| {
            keeper.peer_id == peer_id
                && keeper.expires_millis > now
                && now.saturating_sub(keeper.created_millis) < DEPOSIT_PRE_STORE_SUPPRESS_MILLIS
        });
        let respond_recent = fc.respond_completed_millis.lock().is_ok_and(|map| {
            map.get(peer_id).is_some_and(|completed| {
                now.saturating_sub(*completed) < DEPOSIT_PRE_STORE_SUPPRESS_MILLIS
            })
        });
        let urgent_primary = device_id == peer_id
            && !respond_owed
            && !respond_recent
            && fc
                .urgent_deposit_peers
                .lock()
                .is_ok_and(|set| set.contains(peer_id));
        let session_skip = deposit_session_skip(
            state.session.has_session(device_id),
            pending_outgoing,
            respond_recent,
            respond_owed,
            urgent_primary,
            device_id == peer_id,
        );
        if session_skip || deposit_pending(fc, device_id) {
            continue;
        }
        // The preliminary fetch was for the primary
        // identity's fingerprint: only the primary target
        // may reuse it, and only once.
        let primary_prelim = if device_id == peer_id {
            prelim_identity.take()
        } else {
            None
        };
        create_deposit(
            state,
            fc,
            dht,
            peer_id,
            device_id,
            device_fingerprint,
            now,
            primary_prelim,
        )
        .await;
    }
    finish_create_deposits_for_peer(state, fc, peer_id, &targets);
}

/// Tail of [`create_deposits_for_peer`]: drop the urgent
/// mark, then re-arm it when a target deferred behind a
/// direct handshake.
fn finish_create_deposits_for_peer(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    peer_id: &str,
    targets: &[(String, String)],
) {
    if let Ok(mut peers) = fc.urgent_deposit_peers.lock() {
        peers.remove(peer_id);
    }
    // slice4 review: a target deferred behind a direct
    // handshake must not inherit the peer-keyed throttle.
    // Two shapes stamp it anyway: the dial marks inflight
    // during create_deposit's identity fetch (claim
    // segment defers after the stamp), and a sibling
    // device's successful create stamps the shared peer
    // key while this target deferred unstamped. Either
    // way the deposit waited 30 s past the dial's failure
    // — the exact bypass failure. Clearing is cheap: the
    // next round's deferred create returns before any
    // fetch, and the prelim membership stamp is untouched.
    let deferred_behind_dial = targets.iter().any(|(device_id, _)| {
        state.handshake_inflight(device_id)
            && !state.session.has_session(device_id)
            && !deposit_pending(fc, device_id)
    });
    if deferred_behind_dial {
        // Keep urgent-peer eligibility (accepted-zombie
        // peers are eligible only via this set).
        if let Ok(mut peers) = fc.urgent_deposit_peers.lock() {
            peers.insert(peer_id.to_string());
        }
        clear_create_throttle(fc, peer_id);
        // Deposit livelock fix: the urgent event that drove
        // this round was already consumed, and a dial failure
        // never re-triggers a deposit by itself — without
        // re-flagging, the deferred deposit waited for the
        // next cadence round (minutes) after the dial died,
        // and each cadence round that again found a fresh
        // dial in flight deferred it again. Re-flag urgent
        // so the round loop re-runs deposit-first at once;
        // the re-run defers again (before any DHT fetch)
        // while the handshake is genuinely in flight and
        // creates the deposit the moment the marker clears
        // (dial failure) or expires, with no throttle stamp.
        flag_deposit_urgent(fc);
    }
}

/// What deposit creation seals to: a verified prekey
/// bundle (identity record or verified invite — signed-
/// prekey seal + prekey session trailer), or the held
/// public identity alone (identity-KEM seal, no trailer)
/// when the record fetch failed but the identity was
/// already exchanged and matches the fingerprint.
enum DepositSealTarget {
    Bundle(PrekeyBundle),
    HeldIdentity(aether_crypto::PublicIdentity),
}

impl DepositSealTarget {
    fn identity(&self) -> &aether_crypto::PublicIdentity {
        match self {
            Self::Bundle(bundle) => &bundle.identity,
            Self::HeldIdentity(public) => public,
        }
    }
}

/// Pure held-identity acceptance (unit-tested): the held
/// identity's fingerprint must equal the deposit
/// fingerprint (canonicalised), never seal to a different
/// identity that happens to be held for the endpoint.
fn held_identity_matches(public: &aether_crypto::PublicIdentity, fingerprint: &str) -> bool {
    public.fingerprint() == fingerprint.trim().to_ascii_lowercase()
}

/// Fetch the peer's identity record (slots 0-2), initiate
/// the handshake against its bundle, seal + publish the
/// deposit. A verified invite bundle skips the fetch; a
/// failed fetch (`RECORD_NOT_FOUND` / `RECORD_INVALID` /
/// `RECORD_TIMEOUT`) or a record naming a different
/// endpoint falls back to the held identity instead of
/// hard-failing when one is held.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn create_deposit(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
    peer_id: &str,
    // slice1: target device (== peer_id for the primary).
    device_id: &str,
    fingerprint: &str,
    now: u64,
    // Identity-record outcome already fetched by the
    // preliminary membership discovery for this primary
    // target; `None` fetches here (siblings, or discovery
    // not due / identity already held).
    prelim_identity: Option<IdentityFetchOutcome>,
) {
    fc.sender_create_calls.fetch_add(1, Ordering::SeqCst);
    // slice6 deposit-bypass-dial: a direct initiation in
    // flight owns the pending handshake, so creation must
    // defer — but BEFORE the identity fetch and WITHOUT
    // taking the create-throttle stamp. Previously the
    // fetch ran first and stamped the 30 s throttle, then
    // the claim segment deferred: when the dial failed a
    // second later and cleared the in-flight marker, the
    // deposit still waited out the throttle (and the
    // urgent event was already consumed), so the deposit
    // did not bypass the failed dial for up to ~60 s.
    // Deferring here costs no DHT fetch and the next
    // cadence round retries the moment the marker clears
    // (dial failure) or expires (30 s, no Respond).
    if state.handshake_inflight(device_id) || deposit_pending(fc, device_id) {
        fc.sender_create_deferred.fetch_add(1, Ordering::SeqCst);
        info!(
            "first-contact deposit for {peer_id} deferred: direct handshake in flight or deposit already pending"
        );
        return;
    }
    // Verified invite bundle: seal to it directly, no DHT
    // identity-record fetch (the record may not have
    // propagated, or its slots may be squatted).
    let is_primary = device_id == peer_id;
    let mut adopted_endpoint: Option<String> = None;
    let already_published = fc
        .published_deposits
        .lock()
        .is_ok_and(|set| set.contains(device_id));
    // Recreation mark set at retirement (dead path clears
    // `published_deposits` first, so that check alone was
    // dead); consume it and drop held + persistent cached
    // bundles so neither lazy-seed nor a later round can
    // re-seal to a rotated-out signed prekey.
    let recreation_refetch = take_recreation_refetch(fc, device_id);
    if recreation_refetch {
        if let Ok(mut bundles) = fc.verified_invite_bundles.lock() {
            bundles.remove(device_id);
        }
        crate::invite_qr::forget_cached_invite_prekey_bundle(state, fingerprint, device_id);
    }
    let invite_bundle = if already_published || recreation_refetch {
        // Recreation after an unacked published deposit:
        // fetch the fresh identity record instead of
        // re-sealing to a possibly rotated-out cached
        // signed prekey forever.
        None
    } else {
        held_verified_invite_bundle(fc, device_id, fingerprint, now).or_else(|| {
            // Lazy-seed from the persistent cache at point of
            // use: the boot pass is one-shot-latched and
            // pending-outgoing-only, so accepted-sessionless,
            // late fingerprint healing, and re-added peers
            // missed it and paid the DHT identity fetch the
            // cache exists to skip.
            let bundle =
                crate::invite_qr::cached_invite_prekey_bundle(state, fingerprint, device_id, now)?;
            note_verified_invite_bundle_in(
                fc,
                VerifiedInviteBundle {
                    endpoint_id: device_id.to_string(),
                    fingerprint: fingerprint.to_string(),
                    bundle: bundle.clone(),
                },
            )
            .then_some(bundle)
        })
    };
    let target = if let Some(bundle) = invite_bundle {
        if let Ok(mut attempts) = fc.create_attempts.lock() {
            attempts.insert(peer_id.to_string(), now_millis());
        }
        info!(
            "first-contact deposit for {peer_id} sealing to verified invite bundle (identity fetch skipped)"
        );
        DepositSealTarget::Bundle(bundle)
    } else {
        // Create-attempt stamp BEFORE the fetch (guard):
        // stamping after it meant a deposits-phase cancel
        // mid-fetch discarded the stamp with the outcome,
        // so every round re-ran the full scan and the
        // deposit never got created (livelock). With the
        // 20 s fetch deadline the 30 s throttle still
        // retries ~10 s after a worst-case outcome.
        if let Ok(mut attempts) = fc.create_attempts.lock() {
            attempts.insert(peer_id.to_string(), now_millis());
        }
        let fetched = match prelim_identity {
            Some(outcome) => outcome,
            None => {
                fetch_identity_record_slots(
                    dht,
                    fingerprint,
                    device_id,
                    now,
                    LOOKUP_TIMEOUT,
                    IDENTITY_FETCH_DEADLINE,
                )
                .await
            }
        };
        // Held-identity fallback: an already-exchanged
        // identity matching the fingerprint seals via the
        // identity KEM (the glare back-deposit shape), so a
        // missing / squatted / timed-out record does not
        // hard-fail first contact we already have keys for.
        let held_fallback = |stage: SessionBlocker, why: &str| -> Option<DepositSealTarget> {
            match state.peer_public_identity(device_id) {
                Some(public) if held_identity_matches(&public, fingerprint) => {
                    warn!(
                        "first-contact identity record for {peer_id} {why}; sealing to held identity instead"
                    );
                    Some(DepositSealTarget::HeldIdentity(public))
                }
                _ => {
                    session_blocker_app::record_deposit_for_device(
                        peer_id,
                        device_id == peer_id,
                        stage,
                    );
                    None
                }
            }
        };
        let resolved = match fetched {
            Ok(IdentityRecordFetch::Found(record)) => {
                fc.sender_identity_found.fetch_add(1, Ordering::SeqCst);
                if record.endpoint_id == device_id {
                    // Seed the persistent cache from a fetched
                    // signed-only bundle (QR invites carry no
                    // pk1): next deposit/boot then skips the
                    // identity fetch even if the record churns
                    // out. Never persist one-time prekeys.
                    if record.bundle.one_time_prekeys.is_empty() {
                        crate::invite_qr::cache_invite_prekey_bundle(
                            state,
                            &crate::invite_qr::InvitePrekeyBundle {
                                endpoint_id: device_id.to_string(),
                                fingerprint: fingerprint.to_string(),
                                bundle: record.bundle.clone(),
                            },
                            now_millis(),
                        );
                    }
                    Some(DepositSealTarget::Bundle(record.bundle))
                } else {
                    // The record verifies against the invite
                    // fingerprint but names a different endpoint
                    // (reinstall/rotation without a fresh
                    // invite). Sealing to that bundle would
                    // start a session keyed to an endpoint the
                    // peer no longer uses — but hard-returning
                    // starved the sender forever when an
                    // identity for THIS endpoint was already
                    // exchanged: every round re-fetched the
                    // same mismatched record and never
                    // deposited. Fall back to the held
                    // identity (fingerprint-checked inside
                    // `held_fallback`, exactly like the
                    // not-found/invalid/timeout arms); with
                    // none held it records `RecordInvalid`
                    // and a fresh invite stays the honest fix.
                    let why = format!(
                        "names endpoint {} instead of {device_id}",
                        record.endpoint_id
                    );
                    // The record is verified against the
                    // invite fingerprint, just bound to the
                    // peer's other/rotated endpoint: note
                    // that identity under its own endpoint
                    // so rotation knowledge is not thrown
                    // away every round.
                    if let Err(e) =
                        note_peer_identity(state, &record.endpoint_id, &record.bundle.identity)
                    {
                        warn!(
                            "first-contact mismatched-endpoint identity for {peer_id} rejected: {e}"
                        );
                    }
                    match held_fallback(SessionBlocker::RecordInvalid, &why) {
                        Some(target) => Some(target),
                        // No held identity: adopt the verified
                        // rotated endpoint and seal to its
                        // bundle, rekeying the deposit below.
                        // Guards: parseable, not self, not
                        // blocked.
                        None if record.endpoint_id.parse::<iroh::EndpointId>().is_ok()
                            && record.endpoint_id != state.local_peer_id
                            && !is_blocked(state, &record.endpoint_id) =>
                        {
                            adopted_endpoint = Some(record.endpoint_id.clone());
                            Some(DepositSealTarget::Bundle(record.bundle))
                        }
                        None => None,
                    }
                }
            }
            Ok(IdentityRecordFetch::NotFound) => {
                fc.sender_identity_not_found.fetch_add(1, Ordering::SeqCst);
                info!("first-contact identity record for {peer_id} not on DHT yet");
                held_fallback(SessionBlocker::RecordNotFound, "not on DHT yet")
            }
            Ok(IdentityRecordFetch::Invalid) => {
                fc.sender_identity_invalid.fetch_add(1, Ordering::SeqCst);
                warn!(
                    "first-contact identity record for {peer_id} present but unverified (squatter/expired)"
                );
                held_fallback(
                    SessionBlocker::RecordInvalid,
                    "present but unverified (squatter/expired)",
                )
            }
            Ok(IdentityRecordFetch::TimedOut) => {
                fc.sender_identity_timeout.fetch_add(1, Ordering::SeqCst);
                warn!("first-contact identity record fetch for {peer_id} timed out");
                held_fallback(SessionBlocker::RecordTimeout, "fetch timed out")
            }
            Err(e) => {
                fc.sender_identity_error.fetch_add(1, Ordering::SeqCst);
                warn!("first-contact identity record fetch for {peer_id} failed: {e}");
                held_fallback(SessionBlocker::DepositFetchFailed, "fetch failed")
            }
        };
        let Some(target) = resolved else {
            return;
        };
        target
    };
    let device_id: &str = adopted_endpoint.as_deref().unwrap_or(device_id);
    if adopted_endpoint.is_some() && deposit_pending(fc, device_id) {
        fc.sender_create_deferred.fetch_add(1, Ordering::SeqCst);
        return;
    }
    if let Err(e) = note_peer_identity(state, device_id, target.identity()) {
        warn!("first-contact identity for {peer_id} rejected: {e}");
        session_blocker_app::record_deposit_for_device(
            peer_id,
            is_primary,
            SessionBlocker::DepositSealFailed,
        );
        return;
    }
    let identity = match state.identity.identity() {
        Ok(identity) => identity,
        Err(e) => {
            warn!("first-contact deposit skipped, identity unavailable: {e}");
            return;
        }
    };
    // Session trailer encapsulation (bundle path only;
    // separate from the deposit seal encapsulation inside
    // `seal_initiate_deposit`). The held-identity path has
    // no bundle, so it initiates without a prekey trailer.
    let prekey = match &target {
        DepositSealTarget::Bundle(bundle) => {
            match encapsulate_to_bundle(bundle, now, Some(fingerprint)) {
                Ok(pair) => Some(pair),
                Err(e) => {
                    warn!("first-contact prekey encapsulation for {peer_id} failed: {e}");
                    session_blocker_app::record_deposit_for_device(
                        peer_id,
                        is_primary,
                        SessionBlocker::DepositSealFailed,
                    );
                    return;
                }
            }
        }
        DepositSealTarget::HeldIdentity(_) => None,
    };
    let kem =
        match aether_crypto::kem::HybridKemPublicKey::from_bytes(&target.identity().kem_public) {
            Ok(kem) => kem,
            Err(e) => {
                warn!("first-contact peer KEM key malformed for {peer_id}: {e}");
                session_blocker_app::record_deposit_for_device(
                    peer_id,
                    is_primary,
                    SessionBlocker::DepositSealFailed,
                );
                return;
            }
        };
    let sig =
        match aether_crypto::sig::HybridVerifyingKey::from_bytes(&target.identity().signing_public)
        {
            Ok(sig) => sig,
            Err(e) => {
                warn!("first-contact peer signing key malformed for {peer_id}: {e}");
                session_blocker_app::record_deposit_for_device(
                    peer_id,
                    is_primary,
                    SessionBlocker::DepositSealFailed,
                );
                return;
            }
        };
    // Everything that can fail must fail BEFORE the pending
    // handshake is installed: contact frame, JSON encode,
    // bundle sealability (probe seal with an exact-size dummy
    // Initiate — validates signed-only bundle, signed-prekey
    // encapsulation and payload bound; the probe consumes
    // nothing, signed prekeys are reusable). Installing the
    // pending handshake first left it ownerless on seal
    // failure, and a concurrent direct establish overwrote
    // it before the deposit claimed it.
    let display_name = state
        .store
        .settings()
        .map_or_default(|settings| settings.display_name);
    // Accepted-but-sessionless (incl. room accept tapped
    // pre-session) seals the bound Accept, not a Request:
    // `book.request` returns a Request even when Accepted,
    // which split the conversation on the peer.
    let contact_frame = state.contact_book.lock().ok().and_then(|mut book| {
        if book.state(peer_id) == Some(ContactState::Accepted) {
            book.accept_frame_for(&state.local_peer_id, peer_id)
                .map(|mut frame| {
                    frame.display_name = (!display_name.is_empty()).then(|| display_name.clone());
                    frame
                })
        } else {
            book.request(&state.local_peer_id, peer_id, Some(&display_name), None)
                .ok()
        }
    });
    let Some(contact_frame) = contact_frame else {
        warn!("first-contact deposit for {peer_id}: no pending request frame");
        return;
    };
    contact_presence::save_contact_book(state);
    let contact_json = match serde_json::to_string(&contact_frame) {
        Ok(json) => json,
        Err(e) => {
            warn!("first-contact contact frame encode failed: {e}");
            return;
        }
    };
    // Room redeem (if we scanned this peer's one-time QR)
    // rides the sealed deposit so the issuer burns +
    // surfaces Accept pre-session. Fetched once, before the
    // probe, so the probe validates the exact payload.
    let room_redeem_json = crate::ephemeral_room_app::pending_redeem_frame_json(state, peer_id);
    // Exact Initiate payload lengths: msg1 4585 B; bundle
    // arm adds the 4518 B signed-prekey trailer = 9103 B.
    // A smaller probe passes the sealed-payload bound for
    // contact JSON the real frame then exceeds, after
    // establish installed the pending handshake.
    let probe_payload_len = match &target {
        DepositSealTarget::Bundle(_) => 9_103,
        DepositSealTarget::HeldIdentity(_) => 4_585,
    };
    let probe_frame = aether_p2p::HandshakeFrame::Initiate(vec![0u8; probe_payload_len]).to_bytes();
    let probe = match &target {
        DepositSealTarget::Bundle(bundle) => seal_initiate_deposit_with_room_redeem(
            &identity,
            &state.local_peer_id,
            bundle,
            &probe_frame,
            &contact_json,
            room_redeem_json.as_deref(),
            now,
        ),
        DepositSealTarget::HeldIdentity(public) => {
            seal_initiate_deposit_to_identity_with_room_redeem(
                &identity,
                &state.local_peer_id,
                public,
                &probe_frame,
                Some(&contact_json),
                room_redeem_json.as_deref(),
                now,
            )
        }
    };
    if let Err(e) = probe {
        warn!("first-contact deposit for {peer_id} not sealable: {e}");
        session_blocker_app::record_deposit_for_device(
            peer_id,
            is_primary,
            SessionBlocker::DepositSealFailed,
        );
        return;
    }
    let slot = inbox_slot(&state.fingerprint, fingerprint, DepositKind::Initiate);
    // Claim + establish + seal + persist as one synchronous
    // segment under the establish-claim lock (the direct
    // path takes the same lock around its recheck +
    // establish): exactly one pending-handshake owner.
    let sealed = {
        let _establish_guard = establish_claim_lock().lock();
        if state.handshake_inflight(device_id) {
            fc.sender_create_deferred.fetch_add(1, Ordering::SeqCst);
            // A direct initiation already owns the pending
            // handshake; depositing now would overwrite it
            // and strand its Respond. Next round retries.
            info!("first-contact deposit for {peer_id} deferred: direct handshake in flight");
            return;
        }
        let Some(claim) = claim_deposit_pending(fc, device_id, now) else {
            fc.sender_create_deferred.fetch_add(1, Ordering::SeqCst);
            info!("first-contact deposit for {peer_id} deferred: deposit already pending");
            return;
        };
        let frame = match state
            .session
            .establish_session_with_prekey(device_id, &kem, &sig, prekey)
        {
            Ok(frame) => frame,
            Err(e) => {
                release_deposit_claim(fc, device_id, claim);
                warn!("first-contact handshake initiation for {peer_id} failed: {e}");
                session_blocker_app::record_deposit_for_device(
                    peer_id,
                    is_primary,
                    SessionBlocker::DepositSealFailed,
                );
                return;
            }
        };
        state.mark_handshake_inflight(device_id);
        let seal_result = match &target {
            DepositSealTarget::Bundle(bundle) => seal_initiate_deposit_with_room_redeem(
                &identity,
                &state.local_peer_id,
                bundle,
                &frame.to_bytes(),
                &contact_json,
                room_redeem_json.as_deref(),
                now,
            ),
            DepositSealTarget::HeldIdentity(public) => {
                seal_initiate_deposit_to_identity_with_room_redeem(
                    &identity,
                    &state.local_peer_id,
                    public,
                    &frame.to_bytes(),
                    Some(&contact_json),
                    room_redeem_json.as_deref(),
                    now,
                )
            }
        };
        let sealed = match seal_result {
            Ok(sealed) => sealed,
            Err(e) => {
                release_deposit_claim(fc, device_id, claim);
                state.clear_handshake_inflight(device_id);
                warn!("first-contact deposit seal for {peer_id} failed: {e}");
                session_blocker_app::record_deposit_for_device(
                    peer_id,
                    is_primary,
                    SessionBlocker::DepositSealFailed,
                );
                return;
            }
        };
        // Persist before publishing: from here the deposit
        // owns the pending handshake, and a crash must not
        // leave a published deposit nobody republishes this
        // boot (next boot recreates fresh, also safe).
        let entry = PendingDeposit {
            peer_id: peer_id.to_string(),
            device_id: device_id.to_string(),
            recipient_fingerprint: fingerprint.to_string(),
            slot,
            payload_hex: hex_encode(&sealed.payload),
            deposit_id_hex: hex_encode(&sealed.deposit_id),
            created_millis: sealed.created_millis,
            expires_millis: sealed.expires_millis,
            last_published_millis: 0,
            last_attempt_millis: 0,
            publish_failures: 0,
            source_deposit_id_hex: String::new(),
            source_request_id: String::new(),
            carried_request_id: contact_frame.request_id.to_string(),
            // The initial put below is attempt 0 (base slot);
            // keeper republishes rotate from attempt 1.
            publish_attempts: 1,
            carries_room_redeem: room_redeem_json.is_some(),
            carries_accept: state
                .contact_book
                .lock()
                .is_ok_and(|book| book.state(peer_id) == Some(ContactState::Accepted)),
            degraded_retry_after_millis: 0,
        };
        update_deposits(state, fc, |deposits| {
            deposits.retain(|deposit| deposit_target(deposit) != device_id);
            deposits.push(entry);
        });
        sealed
    };
    // urgent-sender-finish2: persisted and the put is
    // starting now: DEPOSIT_PUBLISHING (distinct from
    // DEPOSIT_UNPUBLISHED = no put attempted/derived)
    // until the publish outcome replaces it. A sibling
    // put never overwrites the primary's WAITING stage.
    session_blocker_app::record_deposit_for_device(
        peer_id,
        is_primary,
        SessionBlocker::DepositPublishing,
    );
    let deposit_id_hex = hex_encode(&sealed.deposit_id);
    fc.sender_publish_started.fetch_add(1, Ordering::SeqCst);
    let outcome =
        publish_deposit_copies(dht, fingerprint, slot, DepositKind::Initiate, &sealed, now).await;
    record_sender_publish_outcome(fc, &outcome);
    update_deposits(state, fc, |deposits| {
        for deposit in deposits
            .iter_mut()
            .filter(|deposit| deposit.deposit_id_hex == deposit_id_hex)
        {
            apply_deposit_publish_outcome(deposit, outcome.effective_stored_at(), now);
        }
    });
    if outcome.healthy() {
        info!(
            "first-contact deposit for {peer_id} published to DHT inbox from slot {slot} ({} slot copies, best weakest stored_at {})",
            outcome.slots_tried, outcome.best_stored_at
        );
        if let Ok(mut published) = fc.published_deposits.lock() {
            published.insert(device_id.to_string());
        }
        session_blocker_app::record_deposit_for_device(
            peer_id,
            is_primary,
            SessionBlocker::DepositWaitingResponse,
        );
        wake_peer(state, peer_id);
    } else if outcome.degraded() {
        // Weak store in every slot: not WAITING, no
        // confirmed-store suppression, 90 s degraded retry.
        if let Ok(mut published) = fc.published_deposits.lock() {
            published.remove(device_id);
        }
        session_blocker_app::record_deposit_for_device(
            peer_id,
            is_primary,
            outcome.degraded_stage(),
        );
        warn!(
            "first-contact deposit for {peer_id} stored weakly (best weakest stored_at {} across {} slots); degraded retry in {}s",
            outcome.best_stored_at,
            outcome.slots_tried,
            DEGRADED_RETRY_MILLIS / 1000
        );
        wake_peer(state, peer_id);
    } else {
        session_blocker_app::record_deposit_for_device(
            peer_id,
            is_primary,
            SessionBlocker::DepositPutFailed,
        );
        warn!(
            "first-contact deposit for {peer_id} stored nowhere in {} slots{}; fast republish backoff",
            outcome.slots_tried,
            outcome
                .last_error
                .as_deref()
                .map_or_default(|e| format!(": {e}"))
        );
    }
}

/// Wake-ping a peer after a deposit (throttled in the push
/// manager; no endpoint is a silent no-op, poll still covers).
/// Route A: first-contact ping kind + its own throttle (a
/// message ping must not swallow the contact-request wake),
/// spawned on the app runtime handle so queue-event callers
/// outside a Tokio context cannot panic on `tokio::spawn`.
/// Pre-acceptance the endpoint held is the invite/identity
/// one (`UnifiedPush`, or the GMS wake capability the owner
/// chose to share in their invite — see
/// `PushEndpoint::is_first_contact_shareable`).
fn wake_peer(state: &Arc<AppState>, peer_id: &str) {
    // slice1: a deposit may wake the peer (urgent class);
    // presence/membership refreshes never reach this path.
    if !aether_p2p::wake_burst_allowed(aether_p2p::DhtValueClass::FirstContactDeposit) {
        return;
    }
    let runtime = state.runtime.handle().clone();
    let peer_id = state.session.canonical_identity(peer_id);
    let state = Arc::clone(state);
    runtime.spawn(async move {
        // Record the outcome: discarding it made a dead
        // wake path indistinguishable from a working one
        // in diagnostics (WAKE_* tokens).
        let outcome = state
            .push
            .wake_peer_first_contact(&peer_id, &state.local_peer_id)
            .await;
        let wake_code = match &outcome {
            aether_push::WakeOutcome::Pinged => 1,
            aether_push::WakeOutcome::NoEndpoint => 2,
            aether_push::WakeOutcome::Throttled => 3,
            aether_push::WakeOutcome::FcmNeedsCredentials => 4,
            aether_push::WakeOutcome::Failed(_) => 5,
        };
        global_fc()
            .last_wake_code
            .store(wake_code, Ordering::SeqCst);
        global_fc()
            .last_wake_millis
            .store(now_millis(), Ordering::SeqCst);
        match outcome {
            aether_push::WakeOutcome::Pinged => {
                info!("first-contact wake ping sent to {peer_id} (WAKE_PINGED)");
            }
            aether_push::WakeOutcome::NoEndpoint => {
                warn!("first-contact wake for {peer_id}: WAKE_NO_ENDPOINT");
            }
            aether_push::WakeOutcome::Throttled => {
                info!("first-contact wake for {peer_id}: WAKE_THROTTLED");
            }
            aether_push::WakeOutcome::FcmNeedsCredentials => {
                warn!("first-contact wake for {peer_id}: WAKE_FCM_NO_CREDENTIALS");
            }
            aether_push::WakeOutcome::Failed(e) => {
                warn!("first-contact wake for {peer_id} failed (WAKE_FAILED): {e}");
            }
        }
    });
}

// urgent-rx: persisted pending Respond deposits. A Respond
// put that stored nowhere was warn-only one-shot while the
// source Initiate was recorded processed (has_session is
// already true responder-side), so the sender's identical
// republish was dedupe-skipped forever. Now the sealed
// Respond persists before the first put and republishes
// with backoff until stored confirmed.
// urgent-rx-p13-surface: the verified keeper persist
// records the source processed only with the contact
// request confirmed surfaced/terminal (keeper ownership
// alone never consumes an unsurfaced source), so a
// phase-timeout cancel mid-publish cannot strand a
// shielded-but-unprocessed source.
const APP_STATE_PENDING_RESPONDS: &str = "first_contact_pending_responds";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingRespond {
    peer_id: String,
    recipient_fingerprint: String,
    slot: u8,
    payload_hex: String,
    source_deposit_id_hex: String,
    /// Exact source request binding, as on
    /// `PendingDeposit::source_request_id`.
    #[serde(default)]
    source_request_id: String,
    created_millis: u64,
    expires_millis: u64,
    last_attempt_millis: u64,
    publish_failures: u64,
    /// A put confirmed healthy-stored (`stored_at >=
    /// HEALTHY_STORED_AT`) at least once. The entry is
    /// still kept as keeper (see
    /// `apply_respond_publish_outcome`): even a healthy
    /// store is not delivery proof, and a degraded store
    /// never sets this.
    #[serde(default)]
    confirmed_stored: bool,
    #[serde(default)]
    last_published_millis: u64,
    /// Publish attempts so far; drives slot rotation.
    #[serde(default)]
    publish_attempts: u64,
    /// Degraded store retry stamp, as on `PendingDeposit`.
    #[serde(default)]
    degraded_retry_after_millis: u64,
}

fn load_pending_responds(state: &AppState) -> Vec<PendingRespond> {
    state
        .store
        .get_app_state::<Vec<PendingRespond>>(APP_STATE_PENDING_RESPONDS)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_pending_responds(state: &AppState, pending: &[PendingRespond]) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_PENDING_RESPONDS, &pending)
    {
        warn!("first-contact pending responds persist failed: {e}");
    }
}

/// Load-modify-save under the vec lock; closure must not
/// await. Post-await outcomes merge through here by
/// peer+payload identity, never by saving a stale snapshot
/// over entries created/cleared while a put was in flight.
fn update_pending_responds(
    state: &AppState,
    fc: &FirstContactState,
    update: impl FnOnce(&mut Vec<PendingRespond>),
) {
    let _guard = fc
        .pending_responds_vec_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut pending = load_pending_responds(state);
    update(&mut pending);
    save_pending_responds(state, &pending);
}

/// Pure republish decision: a degraded store retries at
/// its 90 s stamp; unconfirmed retries on fast backoff;
/// confirmed keeper-refreshes on the value-policy cadence
/// (epoch rollover + DHT churn) until retired.
fn pending_respond_due(pending: &PendingRespond, now: u64) -> bool {
    if pending.degraded_retry_after_millis != 0 {
        return now >= pending.degraded_retry_after_millis;
    }
    if pending.publish_failures > 0 || !pending.confirmed_stored {
        return pending.last_attempt_millis == 0
            || now.saturating_sub(pending.last_attempt_millis)
                >= publish_backoff_millis(pending.publish_failures.max(1));
    }
    aether_p2p::DhtValueClass::FirstContactDeposit
        .policy()
        .refresh_due(pending.last_published_millis, now, false)
}

/// Pure keeper-retirement decision: expiry, responder
/// session gone (the Respond's ratchet is dead), or a newer
/// outgoing deposit to the same peer supersedes it — the
/// keeper must never overwrite that newer deposit in the
/// shared deterministic slot. There is no ack channel for
/// a Respond, so absent those, the keeper republishes for
/// the deposit's whole TTL.
/// urgent-rx-falsify-fix P1-1: session-gone retires only a
/// confirmed keeper. Ratchets are in-memory only, so after
/// a restart every peer reads sessionless; retiring an
/// unconfirmed entry there deleted every keeper on the
/// first round, before any put, while its source Initiate
/// was still unconsumed. Unconfirmed entries republish
/// anyway until confirmed, expired, or superseded.
fn respond_keeper_retired(
    entry: &PendingRespond,
    now: u64,
    has_session: bool,
    newer_deposit_created_millis: Option<u64>,
) -> bool {
    entry.expires_millis <= now
        || (!has_session && entry.confirmed_stored)
        || newer_deposit_created_millis.is_some_and(|created| created > entry.created_millis)
}

/// Pure: apply a publish outcome to the entry identified by
/// peer+payload. A healthy store marks it confirmed and
/// KEEPS it as keeper: no ack ever proves the initiator
/// completed — retiring on first store stranded the
/// initiator while the source Initiate was already
/// consumed. A degraded store (1..4 nodes) is not a full
/// success: it stamps the 90 s retry and does not confirm.
/// Stored-nowhere keeps it with failure accounting for
/// fast retry. Returns healthy-confirmed.
/// Stamp a Respond publish attempt BEFORE the put,
/// mirroring the Initiate keeper: a phase-timeout cancel
/// mid-publish previously left no counter/stamp, so the
/// same head keeper was immediately due again next round
/// and later peers starved behind it.
fn stamp_respond_attempt(
    pending: &mut [PendingRespond],
    peer_id: &str,
    payload_hex: &str,
    now: u64,
) {
    for entry in pending
        .iter_mut()
        .filter(|entry| entry.peer_id == peer_id && entry.payload_hex == payload_hex)
    {
        entry.publish_attempts = entry.publish_attempts.saturating_add(1);
        entry.last_attempt_millis = now;
    }
}

fn apply_respond_publish_outcome(
    pending: &mut [PendingRespond],
    peer_id: &str,
    payload_hex: &str,
    stored_at: u32,
    now: u64,
) -> bool {
    let mut confirmed = false;
    for entry in pending
        .iter_mut()
        .filter(|entry| entry.peer_id == peer_id && entry.payload_hex == payload_hex)
    {
        // Counter/stamp are pre-put (`stamp_respond_attempt`
        // / initial entry), exactly like Initiate; only the
        // outcome fields land here.
        entry.last_attempt_millis = now;
        if store_healthy(stored_at) {
            entry.confirmed_stored = true;
            entry.last_published_millis = now;
            entry.publish_failures = 0;
            entry.degraded_retry_after_millis = 0;
            confirmed = true;
        } else if store_degraded(stored_at) {
            entry.publish_failures = 0;
            entry.degraded_retry_after_millis = now.saturating_add(DEGRADED_RETRY_MILLIS);
        } else {
            entry.publish_failures = entry.publish_failures.saturating_add(1);
            entry.degraded_retry_after_millis = 0;
        }
    }
    confirmed
}

/// Republish persisted Responds: fast retry until stored
/// confirmed, then keeper refresh until expiry /
/// superseded / session gone. Confirm also records the
/// source processed (legacy keepers persisted before
/// urgent-rx-p13-surface keeper-owns recording).
#[expect(clippy::too_many_lines)] // one cohesive keeper flow; splitting hurts locality
async fn drive_pending_responds(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
) {
    let now = now_millis();
    let pending = load_pending_responds(state);
    let deposits = load_deposits(state);
    let mut retired: Vec<(String, String)> = Vec::new();
    // urgent-rx-p13-surface: a keeper retired because a
    // newer outgoing deposit superseded it orphans its
    // source Initiate (shield removed, handshake dead);
    // record that source processed below or the identical
    // republish re-ingests a superseded handshake.
    let mut superseded_sources: Vec<(String, String, String)> = Vec::new();
    for entry in &pending {
        let newer = deposits
            .iter()
            .filter(|deposit| deposit_target(deposit) == entry.peer_id)
            .map(|deposit| deposit.created_millis)
            .max();
        if respond_keeper_retired(entry, now, state.session.has_session(&entry.peer_id), newer) {
            retired.push((entry.peer_id.clone(), entry.payload_hex.clone()));
            if newer.is_some_and(|created| created > entry.created_millis)
                && !entry.source_deposit_id_hex.is_empty()
            {
                superseded_sources.push((
                    entry.peer_id.clone(),
                    entry.source_deposit_id_hex.clone(),
                    entry.source_request_id.clone(),
                ));
            }
        }
    }
    if !retired.is_empty() {
        update_pending_responds(state, fc, |current| {
            current.retain(|entry| {
                !retired
                    .iter()
                    .any(|(peer, payload)| peer == &entry.peer_id && payload == &entry.payload_hex)
            });
        });
        for (peer_id, source_deposit_id_hex, source_request_id) in &superseded_sources {
            // Processed wedge: an unsurfaced peer's source
            // must stay re-ingestable or the request can
            // never surface (keeper shield is gone).
            if peer_surface_terminal_exact(state, peer_id, source_request_id) {
                warn!(
                    "first-contact pending respond keeper for {peer_id} superseded by newer deposit; recording orphaned source {source_deposit_id_hex} processed"
                );
                record_processed_exact(
                    state,
                    fc,
                    source_deposit_id_hex,
                    peer_id,
                    source_request_id,
                );
            } else {
                warn!(
                    "first-contact pending respond keeper for {peer_id} superseded by newer deposit; source {source_deposit_id_hex} NOT recorded processed: request not surfaced"
                );
            }
            clear_ingest_failure(fc, source_deposit_id_hex);
        }
    }
    for entry in pending.iter().filter(|entry| {
        !retired
            .iter()
            .any(|(peer, payload)| peer == &entry.peer_id && payload == &entry.payload_hex)
    }) {
        if !pending_respond_due(entry, now) {
            continue;
        }
        let Some(payload) = hex_decode(&entry.payload_hex) else {
            continue;
        };
        let sealed = SealedDeposit {
            deposit_id: hex_decode(&aether_crypto::blake3_hex(&payload))
                .and_then(|bytes| bytes.try_into().ok())
                .unwrap_or([0u8; 32]),
            payload,
            created_millis: entry.created_millis,
            expires_millis: entry.expires_millis,
        };
        let slot =
            deposit_slot_for_attempt(entry.slot, DepositKind::Respond, entry.publish_attempts);
        // Stamp the attempt BEFORE the put (mirror
        // Initiate): a cancel mid-publish must not leave
        // this keeper immediately due again.
        update_pending_responds(state, fc, |current| {
            stamp_respond_attempt(current, &entry.peer_id, &entry.payload_hex, now);
        });
        let outcome = publish_deposit_copies(
            dht,
            &entry.recipient_fingerprint,
            slot,
            DepositKind::Respond,
            &sealed,
            now,
        )
        .await;
        let was_confirmed = entry.confirmed_stored;
        let mut confirmed = false;
        update_pending_responds(state, fc, |current| {
            confirmed = apply_respond_publish_outcome(
                current,
                &entry.peer_id,
                &entry.payload_hex,
                outcome.effective_stored_at(),
                now,
            );
        });
        if confirmed {
            info!(
                "first-contact pending respond for {} stored from slot {slot} ({} slot copies, best weakest stored_at {}); keeper retained",
                entry.peer_id, outcome.slots_tried, outcome.best_stored_at
            );
            // Keeper confirmation alone never consumes an
            // unsurfaced source (exact verdict only).
            if !was_confirmed
                && peer_surface_terminal_exact(state, &entry.peer_id, &entry.source_request_id)
            {
                record_processed_exact(
                    state,
                    fc,
                    &entry.source_deposit_id_hex,
                    &entry.peer_id,
                    &entry.source_request_id,
                );
                clear_ingest_failure(fc, &entry.source_deposit_id_hex);
            }
            wake_peer(state, &entry.peer_id);
        } else if outcome.degraded() {
            warn!(
                "first-contact pending respond for {} stored weakly (best weakest stored_at {} across {} slots); degraded retry in {}s",
                entry.peer_id,
                outcome.best_stored_at,
                outcome.slots_tried,
                DEGRADED_RETRY_MILLIS / 1000
            );
            wake_peer(state, &entry.peer_id);
        } else {
            warn!(
                "first-contact pending respond for {} stored nowhere in {} slots{}; will republish with backoff",
                entry.peer_id,
                outcome.slots_tried,
                outcome
                    .last_error
                    .as_deref()
                    .map_or_default(|e| format!(": {e}"))
            );
        }
    }
}

// urgent-rx: transient/trust ingest failures are NOT
// recorded processed (sender republishes the identical
// deposit for 7 days; a permanent poison record wedged
// first contact on any transient failure). Instead retry
// with in-memory backoff so garbage cannot consume the
// ingest cap every poll.

/// urgent-rx pure: retry backoff 60 s doubling to 30 min.
fn ingest_retry_backoff_millis(consecutive_failures: u64) -> u64 {
    if consecutive_failures == 0 {
        return 0;
    }
    let shift = (consecutive_failures - 1).min(5);
    (60_000u64 << shift).min(30 * 60 * 1000)
}

fn ingest_retry_due(fc: &FirstContactState, deposit_id_hex: &str, now: u64) -> bool {
    fc.ingest_failures.lock().is_ok_and(|failures| {
        failures.get(deposit_id_hex).is_none_or(|(count, last)| {
            now.saturating_sub(*last) >= ingest_retry_backoff_millis(*count)
        })
    })
}

/// urgent-rx-p13-surface-fix: hard cap on the in-memory
/// ingest-failure ledger. The stale prune alone let fresh
/// ids grow it without bound inside the 30 min window.
const MAX_INGEST_FAILURES: usize = 512;

/// urgent-rx-p13-surface-fix pure: note one failure,
/// hard-capped. Stale entries prune first; a new id at
/// cap evicts the oldest entry (by last-failure stamp,
/// id tie-break for determinism) instead of growing the
/// ledger. Updating an existing id evicts nobody.
fn note_ingest_failure_in(
    failures: &mut HashMap<String, (u64, u64)>,
    deposit_id_hex: &str,
    now: u64,
) {
    if failures.len() >= MAX_INGEST_FAILURES {
        failures.retain(|_, (_, last)| now.saturating_sub(*last) < 30 * 60 * 1000);
    }
    if !failures.contains_key(deposit_id_hex) {
        while failures.len() >= MAX_INGEST_FAILURES {
            let Some(oldest) = failures
                .iter()
                .min_by(|(left_id, (_, left_last)), (right_id, (_, right_last))| {
                    left_last
                        .cmp(right_last)
                        .then_with(|| left_id.cmp(right_id))
                })
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            failures.remove(&oldest);
        }
    }
    let entry = failures.entry(deposit_id_hex.to_string()).or_insert((0, 0));
    entry.0 = entry.0.saturating_add(1);
    entry.1 = now;
}

fn note_ingest_failure(fc: &FirstContactState, deposit_id_hex: &str, now: u64) {
    if let Ok(mut failures) = fc.ingest_failures.lock() {
        note_ingest_failure_in(&mut failures, deposit_id_hex, now);
    }
}

fn clear_ingest_failure(fc: &FirstContactState, deposit_id_hex: &str) {
    if let Ok(mut failures) = fc.ingest_failures.lock() {
        failures.remove(deposit_id_hex);
    }
}

/// Poll our inbox slots and ingest verified deposits.
/// Archive inbox poll cadence: deposits whose sender stored
/// once and went offline sit in epochs older than
/// current+previous for most of their 7-day TTL; an hourly
/// archive sweep reaches them without paying 64 manifest
/// lookups on the foreground cadence. The archive sweep
/// runs only AFTER a routine poll in the same round (never
/// instead of it, and never on the first boot round before
/// one routine poll completes): stamp-before-fetch used to
/// let a 45 s phase timeout during the archive fetch mean
/// zero ingest that round plus a full hour of archive
/// suppression, with fresh current-epoch requests stranded
/// behind it.
const ARCHIVE_POLL_INTERVAL_MILLIS: u64 = 60 * 60 * 1000;
/// Archive fetch error/timeout retry: 5 min, not the full
/// hourly suppression a stamp-before-fetch imposed.
const ARCHIVE_POLL_RETRY_MILLIS: u64 = 5 * 60 * 1000;
/// Inner bound on the archive fetch itself, inside the
/// 45 s inbox phase: on expiry the short retry stamp below
/// is written instead of the phase timeout cancelling the
/// fetch with no stamp at all.
const ARCHIVE_FETCH_TIMEOUT: Duration = Duration::from_secs(25);

fn archive_poll_due(last_archive_millis: u64, now: u64) -> bool {
    last_archive_millis == 0
        || now.saturating_sub(last_archive_millis) >= ARCHIVE_POLL_INTERVAL_MILLIS
}

/// Stamp that makes the archive sweep due again after
/// [`ARCHIVE_POLL_RETRY_MILLIS`] (pure, unit-tested).
fn archive_retry_stamp(now: u64) -> u64 {
    now.saturating_sub(ARCHIVE_POLL_INTERVAL_MILLIS - ARCHIVE_POLL_RETRY_MILLIS)
}

/// Source carried no contact frame: terminal by
/// construction, nothing to surface on re-ingest.
const FRAMELESS_SOURCE_REQUEST: &str = "frameless";

/// Exact request binding of a source deposit, persisted
/// on its keeper / processed record. Empty = legacy or
/// unparseable frame: exactness unprovable, heal paths
/// re-ingest rather than shield/skip on state alone.
fn source_request_id_of(deposit: &FirstContactDeposit) -> String {
    match deposit.contact_frame_json.as_deref() {
        // Frameless + room redeem: bind the room so an
        // unsettled redeem (burn/surface failed) is not
        // keeper-shielded forever; re-ingest re-dispatches.
        None => deposit
            .room_redeem_json
            .as_deref()
            .and_then(room_redeem_custom_frame)
            .and_then(|custom| {
                aether_messaging::ephemeral_room::EphemeralRoomRedeemFrame::from_custom_frame(
                    &custom,
                )
                .ok()
                .flatten()
            })
            .map_or_else(
                || FRAMELESS_SOURCE_REQUEST.to_string(),
                |frame| format!("frameless-redeem:{}", frame.room_id),
            ),
        Some(json) => match serde_json::from_str::<ContactFrame>(json) {
            Ok(frame) => deposit
                .room_redeem_json
                .as_deref()
                .and_then(room_redeem_custom_frame)
                .and_then(|custom| {
                    aether_messaging::ephemeral_room::EphemeralRoomRedeemFrame::from_custom_frame(
                        &custom,
                    )
                    .ok()
                    .flatten()
                })
                .map_or_else(
                    || frame.request_id.to_string(),
                    |redeem| format!("framed-redeem:{}:{}", frame.request_id, redeem.room_id),
                ),
            Err(_) => String::new(),
        },
    }
}

/// Keeper-shield verdict for one exact source request
/// (pure). State alone never shields: a stale
/// `PendingIncoming`/`Declined` entry naming an OLDER
/// request must not shield a NEWER request's source —
/// that was the state-not-request wedge (keeper
/// republishes the reply while the only copy that could
/// surface the new request is skipped every poll).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeeperShieldVerdict {
    /// This exact request surfaced/settled, or the peer
    /// is `Accepted`/`Blocked`, or the source was frame-less.
    Shielded,
    /// No entry / `PendingOutgoing`: never surfaced.
    Unsurfaced,
    /// `PendingIncoming`/`Declined` exists but names a
    /// different (or, legacy, unprovable) request.
    StaleState,
}

type KeeperEntry = Option<(ContactState, uuid::Uuid, bool, Option<uuid::Uuid>)>;

fn keeper_shield_verdict(entry: KeeperEntry, source_request_id: &str) -> KeeperShieldVerdict {
    if source_request_id == FRAMELESS_SOURCE_REQUEST {
        return KeeperShieldVerdict::Shielded;
    }
    if source_request_id.starts_with("frameless-redeem:")
        || source_request_id.starts_with("framed-redeem:")
    {
        // Pure verdict cannot know redeem settlement;
        // peer_keeper_shield_verdict decides. Never shield
        // on entry state alone.
        return KeeperShieldVerdict::Unsurfaced;
    }
    match entry {
        // Crossed: peer request already surfaced as
        // Accept row on our PendingOutgoing entry.
        Some((ContactState::PendingOutgoing, _, true, Some(peer_request_id)))
            if !source_request_id.is_empty()
                && peer_request_id.to_string() == source_request_id =>
        {
            KeeperShieldVerdict::Shielded
        }
        Some((ContactState::Accepted | ContactState::Blocked, _, _, _)) => {
            KeeperShieldVerdict::Shielded
        }
        Some((ContactState::PendingIncoming | ContactState::Declined, request_id, _, _)) => {
            if !source_request_id.is_empty() && request_id.to_string() == source_request_id {
                KeeperShieldVerdict::Shielded
            } else {
                KeeperShieldVerdict::StaleState
            }
        }
        _ => KeeperShieldVerdict::Unsurfaced,
    }
}

/// Combine raw-device + canonical-identity verdicts:
/// shielded anywhere shields; stale anywhere (and
/// shielded nowhere) is the stale-state heal.
fn keeper_shield_verdicts(entries: &[KeeperEntry], source_request_id: &str) -> KeeperShieldVerdict {
    let mut verdict = KeeperShieldVerdict::Unsurfaced;
    for entry in entries {
        match keeper_shield_verdict(*entry, source_request_id) {
            KeeperShieldVerdict::Shielded => return KeeperShieldVerdict::Shielded,
            KeeperShieldVerdict::StaleState => verdict = KeeperShieldVerdict::StaleState,
            KeeperShieldVerdict::Unsurfaced => {}
        }
    }
    verdict
}

/// Processed-wedged heal (pure): whether the processed
/// record skips this deposit at poll. Permanent records
/// skip, except a legacy record whose one-shot heal is
/// still owed: it re-ingests (drop code 22) unless its
/// bound request is already surfaced/terminal exact
/// (`Shielded` verdict — skip without consuming the
/// heal, which stays owed if the book regresses), and
/// an unshielded keeper source re-ingests regardless
/// (drop codes 19/20, keeper-exempt: the heal is not
/// spent on a keeper-owned source). Exact records skip
/// only while that exact request is still
/// surfaced/terminal — a regressed surface with no
/// keeper shielding the source re-ingests (drop 21).
fn processed_skip_applies(
    record: Option<&ProcessedDeposit>,
    unshielded_keeper_source: bool,
    exact_verdict: KeeperShieldVerdict,
) -> bool {
    match record {
        None => false,
        Some(record) if record.permanent => {
            !(record.legacy_heal_owed()
                && (unshielded_keeper_source || exact_verdict != KeeperShieldVerdict::Shielded))
        }
        Some(_) => !unshielded_keeper_source && exact_verdict == KeeperShieldVerdict::Shielded,
    }
}

/// Exact shield verdict for `peer_id` (raw sender
/// endpoint or its canonical identity, matching the
/// surface checks) and one bound source request.
fn peer_keeper_shield_verdict(
    state: &AppState,
    peer_id: &str,
    source_request_id: &str,
) -> KeeperShieldVerdict {
    if source_request_id == FRAMELESS_SOURCE_REQUEST {
        return KeeperShieldVerdict::Shielded;
    }
    if let Some(room_id) = source_request_id
        .strip_prefix("frameless-redeem:")
        .and_then(|id| uuid::Uuid::parse_str(id).ok())
    {
        return if crate::ephemeral_room_app::redeem_settled(state, room_id, peer_id) {
            KeeperShieldVerdict::Shielded
        } else {
            KeeperShieldVerdict::Unsurfaced
        };
    }
    let framed = source_request_id
        .strip_prefix("framed-redeem:")
        .and_then(|rest| rest.split_once(':'))
        .and_then(|(request, room)| {
            Some((
                uuid::Uuid::parse_str(request).ok()?,
                uuid::Uuid::parse_str(room).ok()?,
            ))
        });
    if source_request_id.starts_with("framed-redeem:") {
        let Some((request_id, room_id)) = framed else {
            return KeeperShieldVerdict::Unsurfaced;
        };
        if !crate::ephemeral_room_app::redeem_settled(state, room_id, peer_id) {
            return KeeperShieldVerdict::Unsurfaced;
        }
        return peer_keeper_shield_verdict(state, peer_id, &request_id.to_string());
    }
    let canonical = state.session.canonical_identity(peer_id);
    state
        .contact_book
        .lock()
        .map_or(KeeperShieldVerdict::Unsurfaced, |book| {
            let entries = [peer_id, canonical.as_str()].map(|id| {
                book.get(id).map(|entry| {
                    (
                        entry.state,
                        entry.request_id,
                        entry.crossed_incoming,
                        entry.peer_request_id,
                    )
                })
            });
            keeper_shield_verdicts(&entries, source_request_id)
        })
}

/// `(peer_id, source_deposit_id_hex, source_request_id)`
/// for every persisted keeper — Responds and glare
/// back-deposits, confirmed or not — with a non-empty
/// source.
fn keeper_sources<'a>(
    responds: &'a [PendingRespond],
    deposits: &'a [PendingDeposit],
) -> Vec<(&'a str, &'a str, &'a str)> {
    responds
        .iter()
        .map(|entry| {
            (
                entry.peer_id.as_str(),
                entry.source_deposit_id_hex.as_str(),
                entry.source_request_id.as_str(),
            )
        })
        .chain(
            deposits
                .iter()
                .filter(|deposit| is_glare_back_deposit(deposit))
                .map(|deposit| {
                    (
                        deposit.peer_id.as_str(),
                        deposit.source_deposit_id_hex.as_str(),
                        deposit.source_request_id.as_str(),
                    )
                }),
        )
        .filter(|(_, source, _)| !source.is_empty())
        .collect()
}

/// urgent-rx-falsify-fix P1-2/P1-3 pure: source Initiate
/// ids owned by a persisted keeper whose exact source
/// request surfaced/settled. Poll must not re-ingest
/// these: a glare re-ingest after the ingest backoff
/// sealed a NEW payload and replaced the persisted
/// keeper instead of letting it republish, and a
/// confirmed keeper's source can outlive its processed
/// record (capped/pruned) while the keeper still
/// republishes. Shielding the exact source id cannot
/// shadow a fresh deposit: a fresh payload has a fresh
/// id. Keeper-exact heal: unsurfaced (drop 19) and
/// stale-state (drop 20) sources stay unshielded so the
/// poll re-ingests them and the surface finally runs.
fn pending_source_ids(
    responds: &[PendingRespond],
    deposits: &[PendingDeposit],
    verdict: impl Fn(&str, &str) -> KeeperShieldVerdict,
) -> HashSet<String> {
    keeper_sources(responds, deposits)
        .into_iter()
        .filter(|(peer_id, _, request_id)| {
            verdict(peer_id, request_id) == KeeperShieldVerdict::Shielded
        })
        .map(|(_, source, _)| source.to_string())
        .collect()
}

/// Keeper sources deliberately left unshielded, as
/// `source_id -> (peer_id, verdict)` so the poll can log
/// and ledger the heal (drop 19 unsurfaced / drop 20
/// stale-state) at the moment such a source is actually
/// re-ingested — not on every poll that merely holds
/// the keeper.
fn unshielded_keeper_sources(
    responds: &[PendingRespond],
    deposits: &[PendingDeposit],
    verdict: impl Fn(&str, &str) -> KeeperShieldVerdict,
) -> HashMap<String, (String, KeeperShieldVerdict)> {
    keeper_sources(responds, deposits)
        .into_iter()
        .filter_map(|(peer_id, source, request_id)| {
            let verdict = verdict(peer_id, request_id);
            (verdict != KeeperShieldVerdict::Shielded)
                .then(|| (source.to_string(), (peer_id.to_string(), verdict)))
        })
        .collect()
}

async fn poll_and_ingest(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
) {
    let now = now_millis();
    // Routine poll FIRST, always: current+previous epochs
    // are where a fresh contact request sits, and the
    // archive sweep must never replace (or precede, on the
    // first boot round) the poll that surfaces it.
    let fetches = match poll_inbox(dht, &state.fingerprint, now, LOOKUP_TIMEOUT).await {
        Ok(fetches) => fetches,
        Err(e) => {
            warn!("first-contact inbox poll failed: {e}");
            note_inbox_drop(fc, 18);
            fc.inbox_last_poll_finished_millis
                .store(now_millis(), Ordering::SeqCst);
            fc.inbox_last_outcome.store(5, Ordering::SeqCst);
            return;
        }
    };
    fc.routine_poll_completed.store(true, Ordering::SeqCst);
    ingest_poll_fetches(state, fc, dht, fetches, now, false).await;
    // Archive sweep additionally, only once a routine poll
    // has completed this boot and the hourly cadence is
    // due. The stamp is written on COMPLETION (fetch +
    // ingest), never before the fetch: a phase timeout
    // cancelling mid-archive leaves the sweep due for the
    // next round — whose routine poll still runs first —
    // instead of suppressing archive for an hour after a
    // zero-ingest round. A fetch error / inner timeout
    // stamps the short 5 min retry instead.
    if !fc.routine_poll_completed.load(Ordering::SeqCst)
        || !archive_poll_due(fc.last_archive_poll_millis.load(Ordering::SeqCst), now)
    {
        return;
    }
    let archive_fetches = match tokio::time::timeout(
        ARCHIVE_FETCH_TIMEOUT,
        poll_inbox_archive(dht, &state.fingerprint, now, LOOKUP_TIMEOUT),
    )
    .await
    {
        Ok(Ok(fetches)) => fetches,
        Ok(Err(e)) => {
            warn!("first-contact archive inbox poll failed: {e}; retry in 5m");
            note_inbox_drop(fc, 18);
            fc.archive_last_poll_finished_millis
                .store(now_millis(), Ordering::SeqCst);
            fc.archive_last_outcome.store(5, Ordering::SeqCst);
            fc.last_archive_poll_millis
                .store(archive_retry_stamp(now_millis()), Ordering::SeqCst);
            return;
        }
        Err(_) => {
            warn!("first-contact archive inbox poll timed out; retry in 5m");
            note_inbox_drop(fc, 18);
            fc.archive_last_poll_finished_millis
                .store(now_millis(), Ordering::SeqCst);
            fc.archive_last_outcome.store(4, Ordering::SeqCst);
            fc.last_archive_poll_millis
                .store(archive_retry_stamp(now_millis()), Ordering::SeqCst);
            return;
        }
    };
    ingest_poll_fetches(state, fc, dht, archive_fetches, now, true).await;
    fc.last_archive_poll_millis
        .store(now_millis(), Ordering::SeqCst);
}

/// Log + ledger + ingest one completed poll fetch (routine
/// or archive). Every poll is logged, including empty
/// ones: an all-`not_found` poll is the receiver-side proof
/// the inbox was actually checked, and suppressing that
/// line made a wedged inbox indistinguishable from an
/// empty one in diagnostics.
fn stamp_poll_ledger(
    fc: &FirstContactState,
    archive: bool,
    found: usize,
    not_found: usize,
    invalid: usize,
    timed_out: usize,
) {
    let outcome = poll_outcome_code(found as u64, invalid as u64, timed_out as u64);
    if archive {
        fc.archive_last_poll_finished_millis
            .store(now_millis(), Ordering::SeqCst);
        fc.archive_last_found.store(found as u64, Ordering::SeqCst);
        fc.archive_last_not_found
            .store(not_found as u64, Ordering::SeqCst);
        fc.archive_last_invalid
            .store(invalid as u64, Ordering::SeqCst);
        fc.archive_last_timed_out
            .store(timed_out as u64, Ordering::SeqCst);
        fc.archive_last_outcome.store(outcome, Ordering::SeqCst);
    } else {
        fc.inbox_last_poll_finished_millis
            .store(now_millis(), Ordering::SeqCst);
        fc.inbox_last_found.store(found as u64, Ordering::SeqCst);
        fc.inbox_last_not_found
            .store(not_found as u64, Ordering::SeqCst);
        fc.inbox_last_invalid
            .store(invalid as u64, Ordering::SeqCst);
        fc.inbox_last_timed_out
            .store(timed_out as u64, Ordering::SeqCst);
        fc.inbox_last_outcome.store(outcome, Ordering::SeqCst);
    }
}

#[expect(clippy::too_many_lines)]
async fn ingest_poll_fetches(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
    fetches: Vec<InboxSlotFetch>,
    now: u64,
    archive: bool,
) {
    let processed: HashMap<String, ProcessedDeposit> = load_processed(state)
        .into_iter()
        .map(|entry| (entry.id.clone(), entry))
        .collect();
    // urgent-rx: sources with a persisted pending Respond
    // are owned by drive_pending_responds; re-ingesting
    // would re-surface/re-notify. Not recorded processed
    // until the Respond is confirmed stored.
    // urgent-rx-falsify-fix P1-2/P1-3: glare back-deposits
    // own their source the same way, and confirmed keepers
    // stay shielded too (see `pending_source_ids`).
    // Keeper-exact heal: the shield holds only while the
    // keeper's bound source request is surfaced/settled
    // exact (raw or canonical). Unsurfaced (drop 19) and
    // stale-state (drop 20: book entry names an older
    // request) sources stay unshielded so this poll
    // re-ingests them and the surface finally runs,
    // instead of the keeper shielding them forever —
    // including when a processed record names the source
    // (`processed_skip_applies`, drop 21 without keeper).
    let keeper_responds = load_pending_responds(state);
    let keeper_deposits = load_deposits(state);
    let pending_sources =
        pending_source_ids(&keeper_responds, &keeper_deposits, |peer_id, request_id| {
            peer_keeper_shield_verdict(state, peer_id, request_id)
        });
    let unshielded_sources =
        unshielded_keeper_sources(&keeper_responds, &keeper_deposits, |peer_id, request_id| {
            peer_keeper_shield_verdict(state, peer_id, request_id)
        });
    let (mut found, mut not_found, mut invalid, mut timed_out) = (0usize, 0usize, 0usize, 0usize);
    let mut invalid_slots: Vec<String> = Vec::new();
    for fetch in &fetches {
        match &fetch.fetch {
            ChunkedFetch::Found { .. } => found += 1,
            ChunkedFetch::NotFound => not_found += 1,
            ChunkedFetch::Invalid(reason) => {
                invalid += 1;
                invalid_slots.push(format!("slot{} epoch{}: {reason}", fetch.slot, fetch.epoch));
            }
            ChunkedFetch::TimedOut => timed_out += 1,
        }
    }
    info!(
        "first-contact inbox poll{}: found={found} not_found={not_found} invalid={invalid} timed_out={timed_out} invalid_slots=[{}]",
        if archive { " (archive)" } else { "" },
        invalid_slots.join(", ")
    );
    // Receiver ledger, stamped at fetch completion (before
    // ingest) so a phase timeout during ingest cannot erase
    // the proof this poll ran. Archive counts land on the
    // archive ledger only — an archive sweep (64 slots,
    // mostly not_found) must never overwrite the routine
    // counts that prove the fresh-request poll ran.
    stamp_poll_ledger(fc, archive, found, not_found, invalid, timed_out);
    if !archive {
        crate::rendezvous_app::note_first_contact_poll(
            state,
            timed_out > 0 && found + not_found + invalid == 0,
        );
    }
    let mut ingested = 0usize;
    // The same payload legitimately appears in several
    // slot/epoch copies (slot rotation, epoch rollover,
    // archive sweep); ingest each deposit id once per poll
    // and never let copies consume the ingest cap. Archive
    // copies of a just-ingested routine deposit are caught
    // by the reloaded processed/pending-source sets above.
    let mut seen_this_poll: HashSet<String> = HashSet::new();
    for fetch in fetches {
        let ChunkedFetch::Found { payload, .. } = fetch.fetch else {
            continue;
        };
        // Diag: past the cap, count remaining Found
        // copies instead of breaking silently.
        if ingested >= MAX_INGEST_PER_ROUND {
            fc.inbox_skip_cap_total.fetch_add(1, Ordering::SeqCst);
            continue;
        }
        let deposit_id_hex = aether_crypto::blake3_hex(&payload);
        if !seen_this_poll.insert(deposit_id_hex.clone()) {
            continue;
        }
        let processed_record = processed.get(&deposit_id_hex);
        let processed_verdict = processed_record
            .map_or(KeeperShieldVerdict::Unsurfaced, |record| {
                peer_keeper_shield_verdict(state, &record.peer_id, &record.request_id)
            });
        if processed_skip_applies(
            processed_record,
            unshielded_sources.contains_key(&deposit_id_hex),
            processed_verdict,
        ) {
            fc.inbox_skip_processed_total.fetch_add(1, Ordering::SeqCst);
            continue;
        }
        // Processed-without-keeper heal: exact record, no
        // keeper shields this source, and the bound
        // request is no longer surfaced exact. Ledger at
        // re-ingest below (drop 21), after backoff gate.
        let processed_heal = processed_record.is_some_and(|record| !record.permanent)
            && !unshielded_sources.contains_key(&deposit_id_hex);
        // Legacy one-shot heal (drop 22): pre-v2 permanent
        // record, no exact binding. Keeper-exempt: a
        // shielded keeper source skips below without
        // spending the heal, an unshielded keeper source
        // re-ingests as drop 19/20. The heal is consumed
        // only by the terminal re-record inside ingest
        // (exact clears it, permanent closes it); a
        // transient failure retries after backoff, like
        // any unprocessed deposit, and never re-arms once
        // a terminal record lands.
        let legacy_heal = processed_record.is_some_and(ProcessedDeposit::legacy_heal_owed)
            && !unshielded_sources.contains_key(&deposit_id_hex)
            && !pending_sources.contains(&deposit_id_hex);
        if pending_sources.contains(&deposit_id_hex) {
            fc.inbox_skip_shield_total.fetch_add(1, Ordering::SeqCst);
            continue;
        }
        if !ingest_retry_due(fc, &deposit_id_hex, now) {
            fc.inbox_skip_backoff_total.fetch_add(1, Ordering::SeqCst);
            continue;
        }
        // Keeper-exact heal, at the moment it bites: this
        // source has a persisted keeper but its exact
        // request never surfaced (19) or the book entry
        // names a different request (20), so it was
        // deliberately not shielded above. A shielded
        // copy of the same source (another keeper, exact
        // surface) already continued above.
        if let Some((peer_id, verdict)) = unshielded_sources.get(&deposit_id_hex) {
            let code = if *verdict == KeeperShieldVerdict::StaleState {
                20
            } else {
                19
            };
            note_inbox_drop(fc, code);
            warn!(
                "first-contact keeper shield lifted for {peer_id} ({verdict:?}): source deposit re-ingesting to surface the exact request (drop_code={code})"
            );
        } else if legacy_heal {
            note_inbox_drop(fc, 22);
            warn!(
                "first-contact legacy processed heal: pre-v2 permanent record re-ingesting once to surface the exact request (drop_code=22)"
            );
        } else if processed_heal {
            note_inbox_drop(fc, 21);
            warn!(
                "first-contact processed-without-keeper heal: source deposit re-ingesting, bound request no longer surfaced exact (drop_code=21)"
            );
        }
        ingested += 1;
        fc.inbox_ingested_total.fetch_add(1, Ordering::SeqCst);
        ingest_deposit(state, fc, dht, &payload, &deposit_id_hex, now).await;
    }
}

/// Unseal, verify, and act on one deposit. urgent-rx: only
/// permanent-invalid deposits (self, malformed endpoint id,
/// bad contact frame — identical republish can never fix
/// them) are recorded processed, with the reason logged.
/// Header/decap/unseal/blocked/fingerprint/identity/trust
/// failures retry with backoff: the sender republishes the
/// identical deposit for 7 days and any of those can clear
/// (clock skew, prekey store, unblock, pin update).
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn ingest_deposit(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
    payload: &[u8],
    deposit_id_hex: &str,
    now: u64,
) {
    let header = match parse_deposit_header(payload, now) {
        Ok(header) => header,
        Err(e) => {
            note_inbox_drop(fc, 1);
            warn!("first-contact deposit header rejected (retry with backoff): {e}");
            note_ingest_failure(fc, deposit_id_hex, now); // urgent-rx
            return;
        }
    };
    let secret = match &header.seal {
        DepositSeal::SignedPrekey(encapsulation) => {
            match state
                .session
                .with_prekey_store(|prekeys| prekeys.decapsulate(encapsulation, now, false))
            {
                Some(Ok(secret)) => secret,
                Some(Err(e)) => {
                    note_inbox_drop(fc, 2);
                    warn!("first-contact deposit decapsulation failed (retry with backoff): {e}");
                    note_ingest_failure(fc, deposit_id_hex, now); // urgent-rx
                    return;
                }
                None => {
                    note_inbox_drop(fc, 3);
                    warn!("first-contact deposit waiting on prekey store");
                    return;
                }
            }
        }
        DepositSeal::IdentityKem(ciphertext) => {
            let identity = match state.identity.identity() {
                Ok(identity) => identity,
                Err(e) => {
                    note_inbox_drop(fc, 3);
                    warn!("first-contact respond deposit skipped, identity unavailable: {e}");
                    return;
                }
            };
            match identity.decapsulate(ciphertext) {
                Ok(secret) => secret,
                Err(e) => {
                    note_inbox_drop(fc, 4);
                    warn!(
                        "first-contact respond deposit decapsulation failed (retry with backoff): {e}"
                    );
                    note_ingest_failure(fc, deposit_id_hex, now); // urgent-rx
                    return;
                }
            }
        }
    };
    let deposit = match unseal_deposit(payload, &secret, &state.fingerprint, now) {
        Ok(deposit) => deposit,
        Err(e) => {
            note_inbox_drop(fc, 5);
            warn!("first-contact deposit unseal/verify failed (retry with backoff): {e}");
            note_ingest_failure(fc, deposit_id_hex, now); // urgent-rx
            return;
        }
    };
    let peer_id = deposit.sender_endpoint_id.clone();
    if peer_id == state.local_peer_id {
        note_inbox_drop(fc, 6);
        // urgent-rx permanent-invalid: our own deposit.
        record_processed(state, fc, deposit_id_hex);
        return;
    }
    if is_blocked(state, &peer_id) {
        // urgent-rx trust failure: unblock must revive it.
        note_inbox_drop(fc, 7);
        warn!("first-contact deposit from blocked {peer_id} held (retry with backoff)");
        note_ingest_failure(fc, deposit_id_hex, now);
        return;
    }
    // Invite fingerprint pin, when we hold one for this endpoint:
    // a deposit from different keys is impersonation/reinstall,
    // never a session.
    if let Some(expected) = state.expected_fingerprint(&peer_id)
        && deposit.sender_fingerprint() != expected
    {
        note_inbox_drop(fc, 8);
        warn!(
            "first-contact deposit from {peer_id} fingerprint mismatch; held (retry with backoff)"
        );
        note_ingest_failure(fc, deposit_id_hex, now); // urgent-rx
        return;
    }
    if let Err(e) = note_peer_identity(state, &peer_id, &deposit.sender_identity) {
        note_inbox_drop(fc, 9);
        warn!("first-contact deposit identity from {peer_id} rejected (retry with backoff): {e}");
        note_ingest_failure(fc, deposit_id_hex, now); // urgent-rx
        return;
    }
    state.remember_peer_addr(
        &peer_id,
        &if let Ok(id) = peer_id.parse::<iroh::EndpointId>() {
            iroh::EndpointAddr::new(id)
        } else {
            // urgent-rx permanent-invalid: authenticated
            // sender id can never parse on republish.
            note_inbox_drop(fc, 10);
            warn!("first-contact deposit sender {peer_id} is not a valid endpoint id; permanent-invalid");
            record_processed(state, fc, deposit_id_hex);
            return;
        },
    );
    match deposit.kind {
        DepositKind::Initiate => {
            ingest_initiate(state, fc, dht, &deposit, deposit_id_hex, now).await;
        }
        DepositKind::Respond => {
            ingest_respond(state, fc, &deposit, deposit_id_hex);
        }
    }
}

/// Initiate deposit: accept the handshake (responder session
/// installs), deposit the Respond back, surface the contact
/// request through the normal contact gate.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn ingest_initiate(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
    deposit: &FirstContactDeposit,
    deposit_id_hex: &str,
    now: u64,
) {
    let peer_id = &deposit.sender_endpoint_id;
    // urgent-rx-p15-wire: NO punch before the trust/
    // consent gates below — a discarded/held deposit must
    // not wake/punch. Punch fires only after admission
    // (and, frame-less, consent) passes.
    // urgent-rx: no app_weak gate — background/push-woken
    // ingest runs book + notification from stored state;
    // only the repaint needs a window.
    let weak = app_weak();
    // Contact frame, when present, must name the
    // authenticated sender and be a request; anything else
    // is permanent-invalid. Absent is the glare back-deposit
    // (handshake only, no fabricated request).
    let contact_frame: Option<ContactFrame> = match deposit.contact_frame_json.as_deref() {
        None => None,
        Some(json) => match serde_json::from_str::<ContactFrame>(json) {
            Ok(frame)
                if matches!(frame.action, ContactAction::Request | ContactAction::Accept)
                    && frame.peer_id == *peer_id =>
            {
                Some(frame)
            }
            _ => {
                note_inbox_drop(fc, 11);
                warn!(
                    "first-contact deposit from {peer_id} carries a bad contact frame; permanent-invalid"
                );
                record_processed(state, fc, deposit_id_hex);
                return;
            }
        },
    };
    // urgent-rx-p15-wire trust pre-check, BOTH paths: a
    // frame-less Initiate (anyone holding our public
    // identity KEM key can seal one) previously skipped
    // admission entirely and went straight to the
    // handshake — a revoked/banned/declined/unknown peer
    // could install/overwrite a ratchet session with no
    // consent surface. Admission runs framed and
    // frame-less alike (created = frame time, else deposit
    // seal time); frame-less additionally needs consent
    // state PendingOutgoing|Accepted (canonical-or-raw,
    // revoked/banned/Changed/Blocked hold) via
    // `frameless_initiate_gate`. Discard/Hold: warn +
    // backoff, never recorded processed, and no handshake,
    // keeper back-deposit, wake or punch — retry revives
    // the same republished deposit after accept/outgoing
    // request/unblock/cooldown expiry.
    let created_millis = contact_frame
        .as_ref()
        .map_or(deposit.created_millis, |frame| frame.created_millis);
    let admission = crate::trust_gate_app::admit_contact_request(state, peer_id, created_millis);
    // A deposit carrying a room redeem proves the sender
    // scanned a QR we issued — issuer consent that must
    // burn/surface even inside a decline cooldown/cutoff,
    // or the room row stays Live/Revoke with no Accept.
    // Blocked/Changed/Revoked still discard below.
    // Deposit-carried Accept (sessionless room/contact
    // accept): consent is our own PendingOutgoing/Accepted
    // row; without it hold for retry (a request we make
    // later revives the republish), never surface/unlock.
    if contact_frame
        .as_ref()
        .is_some_and(|frame| frame.action == ContactAction::Accept)
    {
        let canonical = state.session.canonical_identity(peer_id);
        let states = state.contact_book.lock().map_or_default(|book| {
            [peer_id, canonical.as_str()]
                .map(|id| book.state(id))
                .to_vec()
        });
        if !deposit_accept_consented(&states) {
            note_inbox_drop(fc, 13);
            warn!(
                "first-contact deposit accept from {peer_id} held: no PendingOutgoing/Accepted consent"
            );
            note_ingest_failure(fc, deposit_id_hex, now);
            return;
        }
    }
    let redeem_proof_fresh = deposit.room_redeem_json.as_deref().is_some_and(|json| {
        room_redeem_custom_frame(json).is_some_and(|custom| {
            crate::ephemeral_room_app::redeem_proof_created_millis(state, &custom, peer_id)
                .is_some_and(|created| {
                    let canonical = state.session.canonical_identity(peer_id);
                    let declined = state.contact_book.lock().ok().and_then(|book| {
                        [peer_id, canonical.as_str()]
                            .iter()
                            .filter_map(|id| book.get(id))
                            .filter(|entry| {
                                entry.state == aether_messaging::contact::ContactState::Declined
                            })
                            .map(|entry| entry.updated_millis)
                            .max()
                    });
                    declined.is_none_or(|declined| created > declined)
                })
        })
    });
    let redeem_consent = (redeem_proof_fresh
        || contact_frame
            .as_ref()
            .is_some_and(|frame| frame.action == ContactAction::Accept))
        && matches!(
            admission,
            aether_messaging::trust::RequestAdmission::Discard(
                aether_messaging::trust::DiscardReason::Cooldown
                    | aether_messaging::trust::DiscardReason::DiscardedByCutoff
            )
        );
    if !redeem_consent
        && !matches!(
            admission,
            aether_messaging::trust::RequestAdmission::Admit
                | aether_messaging::trust::RequestAdmission::Discard(
                    aether_messaging::trust::DiscardReason::AlreadyAccepted
                )
        )
    {
        fc.inbox_last_admit_discard_code
            .store(admit_discard_code(admission), Ordering::SeqCst);
        note_inbox_drop(fc, 12);
        warn!(
            "first-contact initiate from {peer_id} discarded by trust gate: {admission:?}; held for retry, not surfaced"
        );
        note_ingest_failure(fc, deposit_id_hex, now);
        return;
    }
    if contact_frame.is_none()
        && crate::trust_gate_app::frameless_initiate_gate(state, peer_id)
            == crate::trust_gate_app::FramelessInitiateGate::Hold
        && !(redeem_proof_fresh
            && !crate::trust_gate_app::inbound_device_banned(state, peer_id)
            && crate::trust_gate_app::gate_open(state, peer_id))
    {
        note_inbox_drop(fc, 13);
        warn!(
            "first-contact frame-less initiate from {peer_id} held: no PendingOutgoing/Accepted consent; held for retry, no session installed"
        );
        note_ingest_failure(fc, deposit_id_hex, now);
        return;
    }
    // urgent-rx-p15-wire: gates passed — deposit-arrival
    // punch now (sender actively dialling/retransmitting;
    // eligibility + rate limits inside schedule_punch).
    // The end-of-ingest trigger covers the first-contact
    // peer who only becomes pending when surfaced below.
    crate::warm_pool_app::schedule_punch(
        state,
        peer_id,
        crate::warm_pool_app::PunchTrigger::Deposit,
    );
    // urgent-rx-p13-surface: typed handshake outcome
    // (lib.rs `InitiateOutcome`, classified from
    // `MessagingError::handshake_failure_class` at the
    // source) — processed/retry below matches the
    // variant, never an error string.
    let outcome = handle_handshake_bytes(state, peer_id, &deposit.handshake_frame);
    let handshake_class = DepositHandshakeClass::from_outcome(&outcome);
    let reply = match outcome {
        InitiateOutcome::Reply(reply) => Some(reply),
        InitiateOutcome::RespondCompleted => {
            info!(
                "first-contact handshake from {peer_id} completed a pending handshake; no reply owed"
            );
            None
        }
        InitiateOutcome::ReplayConverged(e) => {
            // Session already converged past this frame;
            // the request surfaces below (dedupe inside)
            // and no back-deposit is owed for this copy.
            warn!("first-contact handshake from {peer_id} replay-converged: {e}");
            None
        }
        InitiateOutcome::Transient(e) => {
            note_inbox_drop(fc, 14);
            warn!("first-contact handshake from {peer_id} transient failure, held for retry: {e}");
            None
        }
        InitiateOutcome::PermanentInvalid(e) => {
            warn!("first-contact handshake from {peer_id} permanent-invalid: {e}");
            None
        }
    };
    // Direct/relay attempt first (fast when a route
    // exists), exactly as before; only the back-deposit
    // publish moves after the surface. Sender endpoint id
    // was validated in `ingest_deposit`.
    let back_deposit = reply.map(|reply| {
        let own_initiate = matches!(reply, aether_p2p::HandshakeFrame::Initiate(_));
        if own_initiate {
            state.mark_handshake_inflight(peer_id);
        } else {
            state.clear_handshake_inflight(peer_id);
        }
        let addr = state.peer_addr(peer_id).unwrap_or_else(|| {
            iroh::EndpointAddr::new(
                peer_id
                    .parse::<iroh::EndpointId>()
                    .expect("validated sender endpoint id"),
            )
        });
        if let Err(queue_full) = state.send_handshake_via_node_task(&addr, reply.clone()) {
            warn!(
                "first-contact reply for {peer_id} not queued for direct send (queue_full={queue_full}); trying relay bootstrap"
            );
            relay_forward_app::send_bootstrap_via_relay(state, peer_id, &reply.to_bytes());
        }
        (own_initiate, reply.to_bytes())
    });
    // urgent-rx-p13-surface: surface the contact request
    // (book + notification, exact live gate) BEFORE the
    // back-deposit publish await. Consent already passed
    // above and a Respond reply means the responder
    // session is installed, so nothing about surfacing
    // needs the put. Previously surface sat after the
    // publish await: a 45 s inbox-phase timeout cancelling
    // mid-publish left the keeper persisted + source
    // shielded, the keeper later confirmed + recorded the
    // source processed, and the request never surfaced
    // unless the sender rotated a fresh deposit.
    // `surface_before_back_deposit` runs the surface
    // synchronously on first poll, before the back-deposit
    // future's first await, so phase-timeout cancellation
    // cannot strand it; the keeper persist + processed
    // record inside deposit_respond/deposit_glare_initiate
    // are likewise synchronous before their publish await.
    let ((surfaced_or_terminal, redeem_settled), back_outcome) = surface_before_back_deposit(
        || {
            let surfaced =
                surface_contact_request(state, weak.as_ref(), peer_id, contact_frame.as_ref());
            if surfaced && contact_frame.is_some() {
                fc.inbox_surfaced_total.fetch_add(1, Ordering::SeqCst);
            }
            // Ephemeral-room redeem carried inside the seal:
            // burn + surface Accept now, pre-session — the
            // whole point is not waiting for a ratchet that
            // hard CGNAT may never form. Runs after the
            // contact surface (so PendingIncoming exists for
            // the room row's Accept) and inside the same
            // synchronous pre-await segment (phase-timeout
            // cancellation cannot strand the burn behind a
            // persisted keeper). Trust/contact gates above
            // already passed; the deposit signature
            // authenticated this sender. Same-peer re-ingest
            // re-surfaces Accept, never double-burns.
            // Thread the live window through when one exists:
            // `handle_frame_background` passes `None` for the
            // weak, so the burn + PendingIncoming landed in
            // the book but neither the rooms list nor the
            // contact surface repainted — the row stayed
            // "Live — one scan left" + Revoke with no Accept
            // until some unrelated refresh. `handle_frame`
            // is the same handler with the weak threaded
            // (surface + event-loop repaint); the background
            // form stays for push-woken ingest with no UI.
            // Redeem consumption gates processed recording:
            // a retryable redeem (unknown room, burn
            // without surface/persist) must re-drive, never
            // be consumed behind the keeper shield.
            let redeem_settled = match deposit.room_redeem_json.as_deref() {
                None => true,
                Some(json) => {
                    if let Some(custom) = room_redeem_custom_frame(json) {
                        let consumption = match weak.as_ref() {
                            Some(weak) => crate::ephemeral_room_app::handle_frame_typed(
                                state, weak, peer_id, &custom,
                            ),
                            None => crate::ephemeral_room_app::handle_frame_background_typed(
                                state, peer_id, &custom,
                            ),
                        };
                        if consumption.settled() {
                            info!(
                                "first-contact deposit from {peer_id} carried a room redeem; settled pre-session"
                            );
                        } else {
                            warn!(
                                "first-contact deposit from {peer_id} room redeem unsettled ({consumption:?}); source not consumed"
                            );
                            note_inbox_drop(fc, 23);
                        }
                        consumption.settled()
                    } else {
                        warn!(
                            "first-contact deposit from {peer_id} carries a malformed room redeem; ignored"
                        );
                        true
                    }
                }
            };
            (surfaced, redeem_settled)
        },
        move || async move {
            let Some((own_initiate, reply_bytes)) = back_deposit else {
                return BackDepositOutcome::NoKeeper;
            };
            // Glare-won Initiate is deposited back exactly
            // like a Respond: direct queue alone never lands
            // cross-network, which is the whole point.
            if own_initiate {
                deposit_glare_initiate(
                    state,
                    fc,
                    dht,
                    deposit,
                    &reply_bytes,
                    now,
                    deposit_id_hex,
                    source_request_id_of(deposit),
                )
                .await
            } else {
                deposit_respond(
                    state,
                    fc,
                    dht,
                    deposit,
                    &reply_bytes,
                    now,
                    deposit_id_hex,
                    source_request_id_of(deposit),
                )
                .await
            }
        },
    )
    .await;
    // urgent-rx-p13-surface processed decision (pure fn
    // below): the request surfaced/terminal AND (confirmed
    // back-deposit stored, OR a persisted keeper owns the
    // source, OR a converged handshake). Keeper ownership
    // or a stored back-deposit alone never consumes an
    // unsurfaced source. Transient never consumes: the
    // identical republish must retry.
    let has_session = state.session.has_session(peer_id)
        || state
            .session
            .has_session(&state.session.canonical_identity(peer_id));
    if deposit_processed_decision(
        back_outcome.back_stored(),
        back_outcome.keeper_owns_source(),
        handshake_class,
        has_session,
        surfaced_or_terminal,
        redeem_settled,
    ) {
        record_processed_exact(
            state,
            fc,
            deposit_id_hex,
            peer_id,
            &source_request_id_of(deposit),
        );
        clear_ingest_failure(fc, deposit_id_hex);
    } else {
        note_inbox_drop(fc, 15);
        warn!(
            "first-contact deposit from {peer_id} NOT recorded processed: handshake={handshake_class:?} back_deposit={back_outcome:?} has_session={has_session} surfaced_or_terminal={surfaced_or_terminal}; retry will re-drive"
        );
        note_ingest_failure(fc, deposit_id_hex, now);
    }
    // Session may have just installed here (Respond reply /
    // completed pending handshake / replay-converged with a
    // live session): ratchet frames that beat the handshake
    // live are parked and only live-handshake ingest used
    // to replay them. Queue the replay so a parked contact
    // accept/request surfaces instead of waiting on the
    // sender's retransmit round.
    if has_session {
        crate::queue_replay_parked_frames(state, peer_id);
        crate::on_session_installed(state, peer_id);
    }
    info!("first-contact deposit from {peer_id} ingested; contact request surfaced");
    // Deposit-arrival punch (receiver side): the requester
    // is actively dialling/retransmitting; dial back on
    // shared epoch boundaries so simultaneous open is
    // two-sided. Rate-limited + eligibility-gated inside;
    // the contact-frame trigger above may already have
    // admitted this schedule, in which case this is a no-op.
    crate::warm_pool_app::schedule_punch(
        state,
        peer_id,
        crate::warm_pool_app::PunchTrigger::Deposit,
    );
}

/// urgent-rx-p13-surface: local copy of the typed
/// handshake outcome class (error payload dropped), so
/// the pure processed decision matches variants only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DepositHandshakeClass {
    Reply,
    RespondCompleted,
    ReplayConverged,
    Transient,
    PermanentInvalid,
}

impl DepositHandshakeClass {
    fn from_outcome(outcome: &InitiateOutcome) -> Self {
        match outcome {
            InitiateOutcome::Reply(_) => Self::Reply,
            InitiateOutcome::RespondCompleted => Self::RespondCompleted,
            InitiateOutcome::ReplayConverged(_) => Self::ReplayConverged,
            InitiateOutcome::Transient(_) => Self::Transient,
            InitiateOutcome::PermanentInvalid(_) => Self::PermanentInvalid,
        }
    }
}

/// urgent-rx-p13-surface: what a back-deposit attempt
/// proved. `Stored` also retains its keeper;
/// `KeeperPersisted` means the sealed payload is persisted
/// and owns/shields the source even though this put stored
/// nowhere (or was phase-timeout-cancelled after the
/// persist); `NoKeeper` means nothing was persisted
/// (identity/seal failure, or the persist did not land).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackDepositOutcome {
    Stored,
    KeeperPersisted,
    NoKeeper,
}

impl BackDepositOutcome {
    fn back_stored(self) -> bool {
        matches!(self, Self::Stored)
    }

    fn keeper_owns_source(self) -> bool {
        matches!(self, Self::Stored | Self::KeeperPersisted)
    }
}

/// urgent-rx-p13-surface pure processed decision, tightened:
/// keeper ownership / a confirmed back-store alone NEVER
/// consume the source — `surfaced_or_terminal` is required
/// in addition (frame-less deposits are terminal by
/// construction: `surface_contact_request` returns true
/// with no frame). Previously a persisted keeper consumed
/// the source even when the contact request had not
/// surfaced, so the request was stranded behind the keeper
/// shield with a processed record claiming otherwise.
/// Transient never consumes (the identical republish must
/// retry). `RespondCompleted` is proven converged at the
/// source — it is only produced when `complete_session`
/// succeeded, so the session is installed and no reply is
/// owed; with the surface confirmed it consumes without
/// the `has_session` key check (raw-or-canonical keying
/// could read false for the just-installed session).
/// `ReplayConverged` additionally needs the live session.
/// `PermanentInvalid` alone never consumes — the sender's
/// rotation, not a poison record, ends it.
/// Full truth table unit-tested.
#[expect(clippy::fn_params_excessive_bools)] // truth-table inputs, unit-tested exhaustively
fn deposit_processed_decision(
    back_stored: bool,
    keeper_owns_source: bool,
    handshake: DepositHandshakeClass,
    has_session: bool,
    surfaced_or_terminal: bool,
    redeem_settled: bool,
) -> bool {
    if handshake == DepositHandshakeClass::Transient || !surfaced_or_terminal || !redeem_settled {
        return false;
    }
    back_stored
        || keeper_owns_source
        || handshake == DepositHandshakeClass::RespondCompleted
        || (handshake == DepositHandshakeClass::ReplayConverged && has_session)
}

/// Whether this deposit's contact request is confirmed
/// surfaced/terminal right now (frame-less = terminal).
/// Keeper-persist sites consult this before recording the
/// source processed: the surface ran synchronously before
/// the back-deposit, so the book state read here is the
/// post-surface state, and an unsurfaced request must not
/// be consumed by keeper ownership alone.
fn deposit_surface_confirmed(state: &AppState, deposit: &FirstContactDeposit) -> bool {
    // Keeper-persist processed gate: contact surface AND
    // carried room redeem settled (pure state check, no
    // re-burn — the surface closure already attempted it).
    if let Some(json) = deposit.room_redeem_json.as_deref()
        && let Some(custom) = room_redeem_custom_frame(json)
        && let Ok(Some(redeem)) =
            aether_messaging::ephemeral_room::EphemeralRoomRedeemFrame::from_custom_frame(&custom)
        && !crate::ephemeral_room_app::redeem_settled(
            state,
            redeem.room_id,
            &deposit.sender_endpoint_id,
        )
    {
        return false;
    }
    let Some(json) = deposit.contact_frame_json.as_deref() else {
        return true;
    };
    let Ok(frame) = serde_json::from_str::<ContactFrame>(json) else {
        return false;
    };
    contact_surfaced_or_terminal(state, &deposit.sender_endpoint_id, Some(&frame))
}

/// Exact surface check for keeper-confirm sites that no
/// longer hold the source deposit's contact frame
/// (keeper republish / recreation / pending-Respond
/// confirm): only THIS bound request surfaced/settled
/// (or Accepted/Blocked, or frame-less) proves the
/// source may be consumed. A stale entry naming an
/// older request proves nothing about this source.
fn peer_surface_terminal_exact(state: &AppState, peer_id: &str, source_request_id: &str) -> bool {
    peer_keeper_shield_verdict(state, peer_id, source_request_id) == KeeperShieldVerdict::Shielded
}

/// urgent-rx-p13-surface: run `surface` synchronously
/// before the back-deposit future is first polled, so a
/// phase timeout cancelling the publish await can never
/// strand an unsurfaced request behind a persisted,
/// source-shielding keeper. Unit-tested with a pending
/// back-deposit future under a timeout.
async fn surface_before_back_deposit<S, F, Fut>(
    surface: S,
    back_deposit: F,
) -> ((bool, bool), BackDepositOutcome)
where
    S: FnOnce() -> (bool, bool),
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = BackDepositOutcome>,
{
    let surfaced_or_terminal = surface();
    let back_outcome = back_deposit().await;
    (surfaced_or_terminal, back_outcome)
}

/// urgent-rx-p13-surface: whether the request needs no
/// further surfacing: no frame (frame-less glare), already
/// accepted/blocked, or this exact request is
/// pending-incoming / declined (terminal for this request
/// id). Checked under both the sending device id and its
/// canonical identity: a sibling-device deposit must see
/// the identity's entry.
/// Crossed request already surfaced: entry still
/// `PendingOutgoing`, exact peer pair recorded under
/// crossed marker awaiting Accept/Decline. Pair-bound:
/// bare marker must not terminalize a newer request.
fn crossed_request_surfaced(
    entry: &aether_messaging::contact::ContactEntry,
    frame: &ContactFrame,
) -> bool {
    frame.action == ContactAction::Request
        && entry.state == ContactState::PendingOutgoing
        && entry.crossed_incoming
        && entry.peer_request_id == Some(frame.request_id)
        && entry.peer_conversation_id == Some(frame.conversation_id)
}

fn contact_surfaced_or_terminal(
    state: &AppState,
    peer_id: &str,
    frame: Option<&ContactFrame>,
) -> bool {
    let Some(frame) = frame else {
        return true;
    };
    let canonical = state.session.canonical_identity(peer_id);
    state.contact_book.lock().is_ok_and(|book| {
        [peer_id, canonical.as_str()].iter().any(|id| {
            book.get(id).is_some_and(|entry| {
                if frame.action == ContactAction::Accept {
                    // Landed (Accepted), blocked, or stale:
                    // a PendingOutgoing pair this accept
                    // neither echoes nor crossed-binds can
                    // never become valid for this frame, so
                    // it is terminal, not a retry loop.
                    return matches!(
                        entry.state,
                        ContactState::Accepted
                            | ContactState::Blocked
                            | ContactState::Declined
                            | ContactState::PendingIncoming
                    ) || (entry.state == ContactState::PendingOutgoing
                        && !((frame.request_id == entry.request_id
                            && frame.conversation_id == entry.conversation_id)
                            || (frame.crossed_request_id == Some(entry.request_id)
                                && frame.crossed_conversation_id == Some(entry.conversation_id))));
                }
                matches!(entry.state, ContactState::Accepted | ContactState::Blocked)
                    || crossed_request_surfaced(entry, frame)
                    || (entry.request_id == frame.request_id
                        && matches!(
                            entry.state,
                            ContactState::PendingIncoming | ContactState::Declined
                        ))
            })
        })
    })
}

/// urgent-rx-p13-surface-fix pure: whether surfacing this
/// exact request is deduped away, given the book entries
/// under the sending device id and its canonical identity
/// (`(state, request_id)` each). Only an already
/// pending-incoming/declined exact request, or a blocked
/// identity, dedupes — that is the notify/resurrection
/// suppression. Accepted still runs the gate so the
/// Ignored heal re-sends a lost accept, and
/// `PendingOutgoing` still runs it so the crossed accept
/// lands on the canonical entry; both outrank a spurious
/// raw pending entry for the same request.
fn surface_deduped(entries: &[Option<(ContactState, uuid::Uuid)>], request_id: uuid::Uuid) -> bool {
    let mut present = entries.iter().flatten();
    if present.clone().any(|(state, _)| {
        matches!(
            state,
            ContactState::Accepted | ContactState::PendingOutgoing
        )
    }) {
        return false;
    }
    present.any(|(state, entry_request_id)| {
        *state == ContactState::Blocked
            || (*entry_request_id == request_id
                && matches!(
                    state,
                    ContactState::PendingIncoming | ContactState::Declined
                ))
    })
}

/// Parse a deposit-carried room redeem JSON into its
/// `CustomFrame`, accepting only the redeem kind: a deposit
/// must never smuggle an arbitrary custom frame into the
/// room dispatch. Token/room validation stays in
/// `ephemeral_room_app::handle_frame` /
/// `handle_frame_background` (book redeem). Pure for tests.
fn room_redeem_custom_frame(json: &str) -> Option<CustomFrame> {
    let custom: CustomFrame = serde_json::from_str(json).ok()?;
    (custom.kind == "ephemeral_room_redeem").then_some(custom)
}

/// urgent-rx-p13-surface: surface the request through the
/// exact live gate (book transition, notification, banner,
/// accept reply on crossed requests).
/// urgent-rx-p13-surface-fix: dedupe is canonical-aware
/// (`surface_deduped` over device + identity entries) —
/// the raw-only check created a spurious sibling-device
/// entry + notification beside a canonical
/// Accepted/`PendingIncoming`, lost a canonical
/// `PendingOutgoing` crossed accept, and resurrected a
/// canonical Declined. The gate itself now transitions
/// the canonical entry (`handle_frame` ->
/// `apply_remote_frame_canonical`). Returns
/// surfaced-or-terminal for the processed decision.
fn surface_contact_request(
    state: &Arc<AppState>,
    weak: Option<&Weak<AppWindow>>,
    peer_id: &str,
    frame: Option<&ContactFrame>,
) -> bool {
    let Some(frame) = frame else {
        return true;
    };
    let canonical = state.session.canonical_identity(peer_id);
    let (deduped, still_pending) = state.contact_book.lock().map_or((false, false), |book| {
        let entries = [peer_id, canonical.as_str()]
            .map(|id| book.get(id).map(|entry| (entry.state, entry.request_id)));
        // An Accept for an already-Accepted peer is a
        // duplicate: no re-apply, no request notification.
        let deduped = (frame.action == ContactAction::Accept
            && entries
                .iter()
                .flatten()
                .any(|(state, _)| matches!(state, ContactState::Accepted | ContactState::Blocked)))
            || surface_deduped(&entries, frame.request_id);
        // Deduped also covers exact Declined/Blocked:
        // renotify/repaint only a still-pending request.
        let still_pending = frame.action == ContactAction::Request
            && [peer_id, canonical.as_str()].iter().any(|id| {
                book.get(id).is_some_and(|entry| {
                    (entry.state == ContactState::PendingIncoming
                        && entry.request_id == frame.request_id)
                        || crossed_request_surfaced(entry, frame)
                })
            });
        (deduped, still_pending)
    });
    // Sessionless duplicate accept must reach handle_frame
    // so its heal re-drives session setup (CGNAT path).
    let deduped = deduped
        && !(frame.action == ContactAction::Accept
            && !state.session.has_session(peer_id)
            && !state.session.has_session(&canonical));
    // Re-notify (gate, or owed bypass when the first post
    // was refused — this deposit is recorded processed
    // either way) and repaint the pending surface: the
    // first arrival may have landed with no window.
    if deduped && still_pending {
        if crate::contact_presence::renotify_due(state, &canonical, crate::now_millis()) {
            crate::contact_presence::notify_contact_request(
                state,
                &canonical,
                frame.conversation_id,
            );
        }
        crate::contact_presence::repaint_duplicate_pending(state, weak, &canonical);
    }
    if !deduped && let Ok(custom) = frame.to_custom_frame() {
        match weak {
            Some(weak) => {
                contact_presence::handle_frame(state, weak, peer_id, &custom);
            }
            None => {
                contact_presence::handle_frame_background(state, peer_id, &custom);
            }
        }
    }
    contact_surfaced_or_terminal(state, peer_id, Some(frame))
}

/// Deposit the Respond frame into the requester's inbox.
/// urgent-rx: persisted as a pending Respond BEFORE the
/// first put and republished by `drive_pending_responds`
/// until stored confirmed.
/// urgent-rx-p13-surface: returns the typed
/// [`BackDepositOutcome`]; once the keeper persist is
/// verified AND the request is confirmed surfaced the
/// source is recorded processed before the publish
/// await, and any older pending
/// Respond this replaces has its orphaned source recorded
/// processed with a log.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn deposit_respond(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
    deposit: &FirstContactDeposit,
    respond_frame: &[u8],
    now: u64,
    source_deposit_id_hex: &str,
    source_request_id: String,
) -> BackDepositOutcome {
    let identity = match state.identity.identity() {
        Ok(identity) => identity,
        Err(e) => {
            warn!("first-contact respond deposit skipped, identity unavailable: {e}");
            return BackDepositOutcome::NoKeeper;
        }
    };
    let sealed = match seal_respond_deposit(
        &identity,
        &state.local_peer_id,
        &deposit.sender_identity,
        respond_frame,
        now,
    ) {
        Ok(sealed) => sealed,
        Err(e) => {
            warn!("first-contact respond deposit seal failed: {e}");
            return BackDepositOutcome::NoKeeper;
        }
    };
    let recipient_fingerprint = deposit.sender_fingerprint();
    let slot = inbox_slot(
        &state.fingerprint,
        &recipient_fingerprint,
        DepositKind::Respond,
    );
    // Persist first (replace any older pending Respond for
    // this peer — it answers a superseded Initiate), then
    // publish. The entry stays as keeper after a confirmed
    // store; see `apply_respond_publish_outcome`.
    let payload_hex = hex_encode(&sealed.payload);
    let entry = PendingRespond {
        peer_id: deposit.sender_endpoint_id.clone(),
        recipient_fingerprint: recipient_fingerprint.clone(),
        slot,
        payload_hex: payload_hex.clone(),
        source_deposit_id_hex: source_deposit_id_hex.to_string(),
        source_request_id: source_request_id.clone(),
        created_millis: sealed.created_millis,
        expires_millis: sealed.expires_millis,
        last_attempt_millis: 0,
        publish_failures: 0,
        confirmed_stored: false,
        last_published_millis: 0,
        // The initial put below is attempt 0 (base slot);
        // keeper republishes rotate from attempt 1, exactly
        // like the Initiate entry.
        publish_attempts: 1,
        degraded_retry_after_millis: 0,
    };
    let mut superseded_sources: Vec<(String, String)> = Vec::new();
    update_pending_responds(state, fc, |pending| {
        superseded_sources = replace_pending_respond(pending, entry);
    });
    // urgent-rx-p13-surface: the replaced keeper's source
    // is orphaned (shield gone, its handshake superseded
    // by this one); consume it explicitly instead of
    // letting the identical republish re-ingest it.
    for (superseded, superseded_request_id) in &superseded_sources {
        if peer_surface_terminal_exact(state, &deposit.sender_endpoint_id, superseded_request_id) {
            warn!(
                "first-contact respond deposit for {} replaced a pending Respond; recording superseded source {superseded} processed",
                deposit.sender_endpoint_id
            );
            record_processed_exact(
                state,
                fc,
                superseded,
                &deposit.sender_endpoint_id,
                superseded_request_id,
            );
        } else {
            warn!(
                "first-contact respond deposit for {} replaced a pending Respond; superseded source {superseded} NOT recorded processed: request not surfaced",
                deposit.sender_endpoint_id
            );
        }
        clear_ingest_failure(fc, superseded);
    }
    // urgent-rx-p13-surface: keeper ownership plus a
    // confirmed surface is the processed proof, recorded
    // synchronously before the publish await so a
    // phase-timeout cancel mid-publish leaves surfaced +
    // processed + keeper. Keeper ownership ALONE no longer
    // consumes: if the request has not surfaced, the
    // source stays unprocessed (the keeper still shields
    // and republishes the Respond exactly as before) so a
    // later re-ingest can surface it. Verified by reload:
    // a persist that did not land claims no ownership.
    let keeper_persisted = load_pending_responds(state).iter().any(|pending| {
        pending.peer_id == deposit.sender_endpoint_id
            && pending.payload_hex == payload_hex
            && pending.source_deposit_id_hex == source_deposit_id_hex
    });
    if keeper_persisted && deposit_surface_confirmed(state, deposit) {
        record_processed_exact(
            state,
            fc,
            source_deposit_id_hex,
            &deposit.sender_endpoint_id,
            &source_request_id,
        );
        clear_ingest_failure(fc, source_deposit_id_hex);
    } else if keeper_persisted {
        warn!(
            "first-contact respond keeper for {} persisted but contact request not surfaced; source NOT recorded processed",
            deposit.sender_endpoint_id
        );
        note_inbox_drop(fc, 15);
    } else {
        warn!(
            "first-contact respond keeper for {} did not persist; source not consumed by keeper ownership",
            deposit.sender_endpoint_id
        );
    }
    let outcome = publish_deposit_copies(
        dht,
        &recipient_fingerprint,
        slot,
        DepositKind::Respond,
        &sealed,
        now,
    )
    .await;
    let mut confirmed = false;
    update_pending_responds(state, fc, |pending| {
        confirmed = apply_respond_publish_outcome(
            pending,
            &deposit.sender_endpoint_id,
            &payload_hex,
            outcome.effective_stored_at(),
            now,
        );
    });
    if confirmed {
        info!(
            "first-contact respond deposit for {} published ({} slot copies, best weakest stored_at {}); keeper retained",
            deposit.sender_endpoint_id, outcome.slots_tried, outcome.best_stored_at
        );
        wake_peer(state, &deposit.sender_endpoint_id);
        BackDepositOutcome::Stored
    } else if outcome.degraded() {
        // Weak store in every slot: keeper owns the source
        // and retries in 90 s, but this is not `Stored`.
        warn!(
            "first-contact respond deposit for {} stored weakly (best weakest stored_at {} across {} slots); degraded retry in {}s",
            deposit.sender_endpoint_id,
            outcome.best_stored_at,
            outcome.slots_tried,
            DEGRADED_RETRY_MILLIS / 1000
        );
        wake_peer(state, &deposit.sender_endpoint_id);
        if keeper_persisted {
            BackDepositOutcome::KeeperPersisted
        } else {
            BackDepositOutcome::NoKeeper
        }
    } else {
        warn!(
            "first-contact respond deposit for {} stored nowhere in {} slots{}; persisted pending Respond will republish",
            deposit.sender_endpoint_id,
            outcome.slots_tried,
            outcome
                .last_error
                .as_deref()
                .map_or_default(|e| format!(": {e}"))
        );
        if keeper_persisted {
            BackDepositOutcome::KeeperPersisted
        } else {
            BackDepositOutcome::NoKeeper
        }
    }
}

/// urgent-rx-p13-surface pure: replace any pending
/// Respond for `entry`'s peer with `entry`, returning the
/// superseded entries' source deposit ids (non-empty,
/// not the new entry's own source, deduplicated) for the
/// caller to record processed. The replaced keeper
/// answered a superseded Initiate; its source must not
/// re-ingest once the shield is gone.
fn replace_pending_respond(
    pending: &mut Vec<PendingRespond>,
    entry: PendingRespond,
) -> Vec<(String, String)> {
    let mut superseded: Vec<(String, String)> = Vec::new();
    pending.retain(|old| {
        if old.peer_id != entry.peer_id {
            return true;
        }
        if !old.source_deposit_id_hex.is_empty()
            && old.source_deposit_id_hex != entry.source_deposit_id_hex
            && !superseded
                .iter()
                .any(|(source, _)| source == &old.source_deposit_id_hex)
        {
            superseded.push((
                old.source_deposit_id_hex.clone(),
                old.source_request_id.clone(),
            ));
        }
        false
    });
    pending.push(entry);
    superseded
}

/// Deposit our glare-winning Initiate back into the
/// requester's inbox, sealed to its identity KEM key from
/// its own deposit (no dial, no record fetch). Persisted
/// as a pending deposit so the keeper republishes it and
/// age-limited recreation rotates it; returns the typed
/// [`BackDepositOutcome`] (urgent-rx-p13-surface).
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
async fn deposit_glare_initiate(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    dht: &dyn aether_p2p::DhtRecordStore,
    deposit: &FirstContactDeposit,
    initiate_frame: &[u8],
    now: u64,
    source_deposit_id_hex: &str,
    source_request_id: String,
) -> BackDepositOutcome {
    let peer_id = &deposit.sender_endpoint_id;
    let identity = match state.identity.identity() {
        Ok(identity) => identity,
        Err(e) => {
            warn!("first-contact glare deposit skipped, identity unavailable: {e}");
            return BackDepositOutcome::NoKeeper;
        }
    };
    // Our contact-request frame ONLY when we actually
    // requested/accepted this peer (real book ids). No
    // outgoing consent: handshake-only deposit (None) —
    // never fabricate a request the user never made.
    let display_name = state
        .store
        .settings()
        .map_or_default(|settings| settings.display_name);
    let entry = state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.get(peer_id).cloned())
        .filter(|entry| glare_contact_frame_allowed(Some(entry.state)));
    let contact_json = match &entry {
        Some(entry) => {
            let contact_frame =
                deposit_contact_frame(entry, &state.local_peer_id, &display_name, now);
            match serde_json::to_string(&contact_frame) {
                Ok(json) => Some(json),
                Err(_) => return BackDepositOutcome::NoKeeper,
            }
        }
        None => None,
    };
    let room_redeem_json = crate::ephemeral_room_app::pending_redeem_frame_json(state, peer_id);
    let sealed = match seal_initiate_deposit_to_identity_with_room_redeem(
        &identity,
        &state.local_peer_id,
        &deposit.sender_identity,
        initiate_frame,
        contact_json.as_deref(),
        room_redeem_json.as_deref(),
        now,
    ) {
        Ok(sealed) => sealed,
        Err(e) => {
            warn!("first-contact glare deposit seal failed: {e}");
            return BackDepositOutcome::NoKeeper;
        }
    };
    let recipient_fingerprint = deposit.sender_fingerprint();
    let slot = inbox_slot(
        &state.fingerprint,
        &recipient_fingerprint,
        DepositKind::Initiate,
    );
    let deposit_id_hex = hex_encode(&sealed.deposit_id);
    let entry = PendingDeposit {
        peer_id: peer_id.clone(),
        device_id: peer_id.clone(),
        recipient_fingerprint: recipient_fingerprint.clone(),
        slot,
        payload_hex: hex_encode(&sealed.payload),
        deposit_id_hex: deposit_id_hex.clone(),
        created_millis: sealed.created_millis,
        expires_millis: sealed.expires_millis,
        last_published_millis: 0,
        last_attempt_millis: 0,
        publish_failures: 0,
        // urgent-rx-p13-surface: source consumed once this
        // keeper persist is verified (below, before the
        // publish await), not only on a confirmed store.
        source_deposit_id_hex: source_deposit_id_hex.to_string(),
        source_request_id: source_request_id.clone(),
        carried_request_id: carried_request_id_of(entry.as_ref()),
        publish_attempts: 1,
        carries_room_redeem: room_redeem_json.is_some(),
        carries_accept: state
            .contact_book
            .lock()
            .is_ok_and(|book| book.state(peer_id.as_str()) == Some(ContactState::Accepted)),
        degraded_retry_after_millis: 0,
    };
    // urgent-rx-p13-surface: replacing an older deposit
    // for this peer orphans its glare source (if any);
    // collect it for explicit processed recording.
    let mut superseded_sources: Vec<(String, String)> = Vec::new();
    update_deposits(state, fc, |deposits| {
        deposits.retain(|pending| {
            if deposit_target(pending) != peer_id.as_str() {
                return true;
            }
            if !pending.source_deposit_id_hex.is_empty()
                && pending.source_deposit_id_hex != source_deposit_id_hex
                && !superseded_sources
                    .iter()
                    .any(|(source, _)| source == &pending.source_deposit_id_hex)
            {
                superseded_sources.push((
                    pending.source_deposit_id_hex.clone(),
                    pending.source_request_id.clone(),
                ));
            }
            false
        });
        deposits.push(entry);
    });
    for (superseded, superseded_request_id) in &superseded_sources {
        if peer_surface_terminal_exact(state, peer_id, superseded_request_id) {
            warn!(
                "first-contact glare deposit for {peer_id} replaced an older deposit; recording superseded source {superseded} processed"
            );
            record_processed_exact(state, fc, superseded, peer_id, superseded_request_id);
        } else {
            warn!(
                "first-contact glare deposit for {peer_id} replaced an older deposit; superseded source {superseded} NOT recorded processed: request not surfaced"
            );
        }
        clear_ingest_failure(fc, superseded);
    }
    // urgent-rx-p13-surface: keeper ownership + confirmed
    // surface recorded synchronously before the publish
    // await (verified by reload), exactly like
    // deposit_respond; ownership alone does not consume an
    // unsurfaced source.
    let keeper_persisted = load_deposits(state).iter().any(|pending| {
        pending.deposit_id_hex == deposit_id_hex
            && pending.source_deposit_id_hex == source_deposit_id_hex
    });
    if keeper_persisted && deposit_surface_confirmed(state, deposit) {
        record_processed_exact(
            state,
            fc,
            source_deposit_id_hex,
            peer_id,
            &source_request_id,
        );
        clear_ingest_failure(fc, source_deposit_id_hex);
    } else if keeper_persisted {
        warn!(
            "first-contact glare keeper for {peer_id} persisted but contact request not surfaced; source NOT recorded processed"
        );
        note_inbox_drop(fc, 15);
    } else {
        warn!(
            "first-contact glare keeper for {peer_id} did not persist; source not consumed by keeper ownership"
        );
    }
    // Claim if unclaimed; keep an existing claim's stamp so
    // the suppression/recreation window still runs from the
    // original initiation, not this back-deposit.
    if let Ok(mut active) = fc.active_deposits.lock() {
        active.entry(peer_id.clone()).or_insert(now);
    }
    // urgent-sender-finish2: DEPOSIT_PUBLISHING pre-put,
    // as in ordinary create / glare recreation above.
    session_blocker_app::record_deposit(peer_id, SessionBlocker::DepositPublishing);
    let outcome = publish_deposit_copies(
        dht,
        &recipient_fingerprint,
        slot,
        DepositKind::Initiate,
        &sealed,
        now,
    )
    .await;
    update_deposits(state, fc, |deposits| {
        for pending in deposits
            .iter_mut()
            .filter(|pending| pending.deposit_id_hex == deposit_id_hex)
        {
            apply_deposit_publish_outcome(pending, outcome.effective_stored_at(), now);
        }
    });
    if outcome.healthy() {
        info!(
            "first-contact glare Initiate deposit for {peer_id} published ({} slot copies, best weakest stored_at {})",
            outcome.slots_tried, outcome.best_stored_at
        );
        if let Ok(mut published) = fc.published_deposits.lock() {
            published.insert(peer_id.clone());
        }
        session_blocker_app::record_deposit(peer_id, SessionBlocker::DepositWaitingResponse);
        wake_peer(state, peer_id);
        BackDepositOutcome::Stored
    } else if outcome.degraded() {
        if let Ok(mut published) = fc.published_deposits.lock() {
            published.remove(peer_id);
        }
        session_blocker_app::record_deposit(peer_id, outcome.degraded_stage());
        warn!(
            "first-contact glare Initiate deposit for {peer_id} stored weakly (best weakest stored_at {} across {} slots); degraded retry in {}s",
            outcome.best_stored_at,
            outcome.slots_tried,
            DEGRADED_RETRY_MILLIS / 1000
        );
        wake_peer(state, peer_id);
        if keeper_persisted {
            BackDepositOutcome::KeeperPersisted
        } else {
            BackDepositOutcome::NoKeeper
        }
    } else {
        session_blocker_app::record_deposit(peer_id, SessionBlocker::DepositPutFailed);
        warn!(
            "first-contact glare Initiate deposit for {peer_id} stored nowhere in {} slots{}",
            outcome.slots_tried,
            outcome
                .last_error
                .as_deref()
                .map_or_default(|e| format!(": {e}"))
        );
        if keeper_persisted {
            BackDepositOutcome::KeeperPersisted
        } else {
            BackDepositOutcome::NoKeeper
        }
    }
}

/// Respond deposit: complete our handshake, then re-send the
/// contact request + flush queued mail over the fresh session
/// (pairwise mailbox now works — both sides hold the hash).
fn ingest_respond(
    state: &Arc<AppState>,
    fc: &FirstContactState,
    deposit: &FirstContactDeposit,
    deposit_id_hex: &str,
) {
    let peer_id = &deposit.sender_endpoint_id;
    // Punch before handshake outcome: a stale/rejected
    // Respond still proves the peer is depositing/dialling
    // now, and pending-outgoing eligibility authorises it.
    let canonical = state.session.canonical_identity(peer_id);
    crate::warm_pool_app::schedule_punch(
        state,
        &canonical,
        crate::warm_pool_app::PunchTrigger::Deposit,
    );
    // urgent-rx-p13-surface: typed outcome; Transient
    // holds for retry below, never consumed.
    match handle_handshake_bytes(state, peer_id, &deposit.handshake_frame) {
        InitiateOutcome::Reply(_) | InitiateOutcome::RespondCompleted => {
            state.clear_handshake_inflight(peer_id);
            clear_deposit(state, fc, peer_id, false, false);
            // The peer demonstrably holds the matching
            // responder ratchet: suppress Initiate-deposit
            // recreation for the keeper window so resend
            // ticks cannot churn the handshake hash under
            // mailbox frames sealed with it.
            if let Ok(mut map) = fc.respond_completed_millis.lock() {
                map.insert(peer_id.clone(), now_millis());
            }
            record_processed(state, fc, deposit_id_hex);
            // Parked pre-session ratchet frames (a contact
            // accept above all) decrypt under the session
            // this deposit just completed; replay them via
            // the node task like live-handshake ingest does.
            crate::queue_replay_parked_frames(state, peer_id);
            crate::on_session_installed(state, peer_id);
            info!("first-contact session with {peer_id} established via DHT deposit");
            // slice1: Respond may come from a sibling device
            // (fan-out copy); the contact book names the
            // canonical identity, not the device.
            let canonical = state.session.canonical_identity(peer_id);
            // Deposit-arrival punch (requester side): session
            // exists via store-and-forward, but no direct path
            // was ever punched; epoch-aligned dials overlapping
            // the responder's schedule give the re-sent request
            // / accept a direct route instead of mailbox-only.
            crate::warm_pool_app::schedule_punch(
                state,
                &canonical,
                crate::warm_pool_app::PunchTrigger::Deposit,
            );
            let conversation_id = state
                .contact_book
                .lock()
                .ok()
                .and_then(|book| book.get(&canonical).map(|entry| entry.conversation_id));
            if let Some(conversation_id) = conversation_id {
                // Re-send the request over the fresh session; the
                // node dispatch deposits it on the pairwise
                // mailbox + relay if the direct dial still fails.
                // PendingOutgoing re-sends the request;
                // Accepted re-sends the bound accept heal
                // (the peer may still be PendingOutgoing if
                // our accept was the frame that got lost).
                // `request_contact` dispatches on book state.
                if state.contact_book.lock().is_ok_and(|book| {
                    matches!(
                        book.state(&canonical),
                        Some(ContactState::PendingOutgoing | ContactState::Accepted)
                    )
                }) {
                    contact_presence::request_contact(state, &canonical, conversation_id);
                }
                let _ = state
                    .node_tx
                    .try_send(NodeRequest::ForceRetryQueued { conversation_id });
            }
        }
        InitiateOutcome::Transient(e) => {
            // urgent-rx-p13-surface: local temporary
            // failure; the identical republish may complete
            // later, so neither consume it nor drop the
            // deposit state a fresh Initiate would replace.
            note_inbox_drop(fc, 16);
            warn!("first-contact respond from {peer_id} transient failure, held for retry: {e}");
            note_ingest_failure(fc, deposit_id_hex, now_millis());
        }
        InitiateOutcome::ReplayConverged(e) | InitiateOutcome::PermanentInvalid(e) => {
            // Stale Respond (pending handshake replaced/lost):
            // drop the deposit state so a fresh Initiate deposit
            // goes out next round instead of waiting on a
            // handshake that can never complete.
            note_inbox_drop(fc, 17);
            warn!("first-contact respond from {peer_id} rejected: {e}; fresh deposit will follow");
            // Keep a glare back-deposit marker: recreation
            // re-drives a fresh winning Initiate instead of
            // losing it with the stale Respond.
            clear_deposit(state, fc, peer_id, true, true);
            record_processed(state, fc, deposit_id_hex);
        }
    }
}

/// Drop the held + persistent cached invite bundle for
/// `device_id` at deposit retirement, so recreation —
/// including after a restart that loses the in-memory
/// recreation-refetch mark — cannot lazy-seed and
/// re-seal to a possibly rotated-out signed prekey.
fn forget_held_and_cached_bundle(state: &AppState, fc: &FirstContactState, device_id: &str) {
    if let Ok(mut bundles) = fc.verified_invite_bundles.lock() {
        bundles.remove(device_id);
    }
    crate::invite_qr::forget_cached_invite_prekey_bundles_for_endpoint(state, device_id);
}

/// Drop active + persisted deposit state for one target
/// device (slice1 fan-out: other devices' copies remain).
/// `keep_glare` retains a glare back-deposit as a
/// recreation marker (active claim still dropped, so
/// recreation is due at once). `retired` marks the
/// target for fresh-identity fetch on recreation and
/// forgets its cached bundle at retirement (stale
/// pending expiry, stale Respond); a completed Respond
/// is not a retirement and keeps the bundle.
fn clear_deposit(
    state: &AppState,
    fc: &FirstContactState,
    device_id: &str,
    keep_glare: bool,
    retired: bool,
) {
    if let Ok(mut active) = fc.active_deposits.lock() {
        active.remove(device_id);
    }
    if let Ok(mut published) = fc.published_deposits.lock() {
        published.remove(device_id);
    }
    update_deposits(state, fc, |deposits| {
        deposits.retain(|deposit| {
            deposit_target(deposit) != device_id || (keep_glare && is_glare_back_deposit(deposit))
        });
    });
    if let Ok(mut attempts) = fc.create_attempts.lock() {
        attempts.remove(device_id);
    }
    if retired {
        mark_recreation_refetch(fc, device_id);
        forget_held_and_cached_bundle(state, fc, device_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_publish_diagnostics_aggregate_only_counts_and_receipts() {
        let fc = FirstContactState::new();
        let healthy = DepositPublishOutcome {
            best_stored_at: 4,
            slots_tried: 3,
            verified_stored_at: 4,
            readback_probes: 1,
            last_error: None,
            errors: 0,
        };
        let failed = DepositPublishOutcome {
            best_stored_at: 0,
            slots_tried: 4,
            verified_stored_at: 0,
            readback_probes: 0,
            last_error: Some("test-only secret-like detail".to_string()),
            errors: 4,
        };
        record_sender_publish_outcome(&fc, &healthy);
        record_sender_publish_outcome(&fc, &failed);
        assert_eq!(fc.sender_publish_healthy.load(Ordering::SeqCst), 1);
        assert_eq!(fc.sender_publish_degraded.load(Ordering::SeqCst), 0);
        assert_eq!(fc.sender_publish_empty.load(Ordering::SeqCst), 1);
        assert_eq!(fc.sender_publish_slots.load(Ordering::SeqCst), 7);
        assert_eq!(fc.sender_publish_stored_at_sum.load(Ordering::SeqCst), 4);
        assert_eq!(fc.sender_publish_errors.load(Ordering::SeqCst), 4);
        assert_eq!(
            fc.sender_publish_readback_verified.load(Ordering::SeqCst),
            1
        );
        assert!(
            fc.sender_publish_last_finished_millis
                .load(Ordering::SeqCst)
                > 0
        );
    }

    #[test]
    fn hidden_linked_book_startup_publishes_nothing() {
        // slice1 V4 P0-1: book seq>=1, last-published
        // unknown at startup, hidden => no publish (was:
        // seq_changed vs static 0 => Change leak).
        assert_eq!(membership_publish_kind(true, 3, None), None);
        // Known unchanged seq hidden: refresh gated.
        assert_eq!(membership_publish_kind(true, 3, Some(3)), None);
        // Known change hidden: revocation/link publishes.
        assert_eq!(
            membership_publish_kind(true, 4, Some(3)),
            Some(aether_p2p::PublishKind::Change)
        );
        // Visible: unknown first-publishes, unchanged refreshes.
        assert_eq!(
            membership_publish_kind(false, 3, None),
            Some(aether_p2p::PublishKind::Change)
        );
        assert_eq!(
            membership_publish_kind(false, 3, Some(3)),
            Some(aether_p2p::PublishKind::Refresh)
        );
    }

    #[test]
    fn room_redeem_json_accepts_only_redeem_custom_frame() {
        let json = serde_json::to_string(&CustomFrame {
            kind: "ephemeral_room_redeem".to_string(),
            payload_json: "{\"room_id\":\"x\"}".to_string(),
        })
        .unwrap();
        let custom = room_redeem_custom_frame(&json).expect("redeem frame");
        assert_eq!(custom.kind, "ephemeral_room_redeem");
        // Other kinds / garbage never reach background dispatch.
        let other = serde_json::to_string(&CustomFrame {
            kind: "contact_accept".to_string(),
            payload_json: "{}".to_string(),
        })
        .unwrap();
        assert!(room_redeem_custom_frame(&other).is_none());
        assert!(room_redeem_custom_frame("not json").is_none());
        assert!(room_redeem_custom_frame("{}").is_none());
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(
            hex_decode(&hex_encode(&[0, 1, 254, 255])),
            Some(vec![0, 1, 254, 255])
        );
        assert_eq!(hex_decode("xyz"), None);
        assert_eq!(hex_decode("abc"), None);
    }

    #[test]
    fn burst_cadence_wins_then_expires() {
        // Cadence values pinned: burst 4 s, background 120 s,
        // foreground 15 s (value-policy registry).
        assert_eq!(poll_interval_millis(false, 1_000, 61_000), 4_000);
        assert_eq!(poll_interval_millis(true, 1_000, 61_000), 4_000);
        assert_eq!(poll_interval_millis(false, 61_000, 61_000), 120_000);
        assert_eq!(poll_interval_millis(true, 61_000, 61_000), 15_000);
    }

    #[test]
    fn deposit_active_suppresses_only_pre_store_or_confirmed() {
        // Pure boundaries: unstored suppresses up to and
        // including 2 min, then direct establish resumes;
        // confirmed-stored suppresses until (not at) the
        // 30 min window end.
        assert_eq!(DEPOSIT_PRE_STORE_SUPPRESS_MILLIS, 2 * 60 * 1000);
        let created = 1_000_000;
        assert!(deposit_suppresses(created, created, false));
        assert!(deposit_suppresses(
            created,
            created + DEPOSIT_PRE_STORE_SUPPRESS_MILLIS,
            false
        ));
        assert!(!deposit_suppresses(
            created,
            created + DEPOSIT_PRE_STORE_SUPPRESS_MILLIS + 1,
            false
        ));
        assert!(deposit_suppresses(
            created,
            created + DEPOSIT_PRE_STORE_SUPPRESS_MILLIS + 1,
            true
        ));
        assert!(deposit_suppresses(
            created,
            created + DEPOSIT_SUPPRESS_MILLIS - 1,
            true
        ));
        assert!(!deposit_suppresses(
            created,
            created + DEPOSIT_SUPPRESS_MILLIS,
            true
        ));
        assert_eq!(
            deposit_suppression_end(created, false),
            created + DEPOSIT_PRE_STORE_SUPPRESS_MILLIS + 1
        );
        assert_eq!(
            deposit_suppression_end(created, true),
            created + DEPOSIT_SUPPRESS_MILLIS
        );

        // Wiring: `deposit_active_in` keys the confirmed
        // arm off `published_deposits` (healthy store)
        // and requires a live claim.
        let fc = FirstContactState::new();
        let peer = "deposit-active-unstored-test-peer";
        let now = now_millis();
        let set_claim = |created: u64, published: bool| {
            if let Ok(mut active) = fc.active_deposits.lock() {
                active.insert(peer.to_string(), created);
            }
            if let Ok(mut set) = fc.published_deposits.lock() {
                if published {
                    set.insert(peer.to_string());
                } else {
                    set.remove(peer);
                }
            }
        };
        // Fresh claim, first put not yet confirmed.
        set_claim(now, false);
        assert!(deposit_active_in(&fc, peer));
        // Unstored past the pre-store window: no suppression.
        set_claim(now - DEPOSIT_PRE_STORE_SUPPRESS_MILLIS - 60_000, false);
        assert!(!deposit_active_in(&fc, peer));
        // Same age, confirmed stored: suppression holds.
        set_claim(now - DEPOSIT_PRE_STORE_SUPPRESS_MILLIS - 60_000, true);
        assert!(deposit_active_in(&fc, peer));
        // Confirmed but past the 30 min window: released.
        set_claim(now - DEPOSIT_SUPPRESS_MILLIS - 60_000, true);
        assert!(!deposit_active_in(&fc, peer));
        // Published without a claim never suppresses.
        if let Ok(mut active) = fc.active_deposits.lock() {
            active.remove(peer);
        }
        assert!(!deposit_active_in(&fc, peer));
    }

    /// urgent-rx-p13-surface: the surface runs before the
    /// back-deposit future's first await, so a phase
    /// timeout cancelling a pending publish cannot strand
    /// the request behind the persisted keeper (the proven
    /// 45 s inbox-phase wedge).
    #[test]
    fn surface_survives_back_deposit_phase_timeout() {
        use std::cell::Cell;
        let surfaced = Cell::new(false);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("test runtime");
        let outcome = runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_millis(10),
                surface_before_back_deposit(
                    || {
                        surfaced.set(true);
                        (true, true)
                    },
                    // Publish that never lands: the timeout
                    // cancels here, mid-back-deposit.
                    std::future::pending::<BackDepositOutcome>,
                ),
            )
            .await
        });
        assert!(outcome.is_err(), "back-deposit must time out");
        assert!(
            surfaced.get(),
            "surface must already have run before the publish await"
        );
    }

    /// urgent-rx-p13-surface: replay-converged consumes
    /// only with a live session and a surfaced/terminal
    /// request; back-stored / keeper-owns consume only
    /// WITH a surfaced/terminal request, never alone.
    #[test]
    fn processed_on_replay_converged_with_session_and_surfaced() {
        use DepositHandshakeClass as Class;
        assert!(deposit_processed_decision(
            false,
            false,
            Class::ReplayConverged,
            true,
            true,
            true
        ));
        // No session or unsurfaced: not consumed.
        assert!(!deposit_processed_decision(
            false,
            false,
            Class::ReplayConverged,
            false,
            true,
            true
        ));
        assert!(!deposit_processed_decision(
            false,
            false,
            Class::ReplayConverged,
            true,
            false,
            true
        ));
        // Confirmed store / keeper ownership prove
        // consumption only with the surface confirmed;
        // unsurfaced, neither consumes (the stranded-
        // behind-the-keeper bug).
        assert!(deposit_processed_decision(
            true,
            false,
            Class::Reply,
            false,
            true,
            true
        ));
        assert!(deposit_processed_decision(
            false,
            true,
            Class::Reply,
            false,
            true,
            true
        ));
        assert!(!deposit_processed_decision(
            true,
            true,
            Class::Reply,
            true,
            false,
            true
        ));
        // Neither proof: a fresh reply whose back-deposit
        // neither stored nor persisted a keeper retries.
        assert!(!deposit_processed_decision(
            false,
            false,
            Class::Reply,
            true,
            true,
            true
        ));
        // Permanent-invalid alone never consumes.
        assert!(!deposit_processed_decision(
            false,
            false,
            Class::PermanentInvalid,
            true,
            true,
            true
        ));
    }

    /// urgent-rx-p13-surface: Transient never consumes,
    /// even if a caller claims a stored/keeper back-deposit
    /// or a converged session — the identical republish
    /// must retry.
    #[test]
    fn processed_never_on_transient_even_with_other_proofs() {
        use DepositHandshakeClass as Class;
        for (back_stored, keeper_owns, has_session, surfaced) in [
            (false, false, false, false),
            (true, true, true, true),
            (false, true, true, true),
            (true, false, true, true),
        ] {
            assert!(
                !deposit_processed_decision(
                    back_stored,
                    keeper_owns,
                    Class::Transient,
                    has_session,
                    surfaced,
                    true
                ),
                "transient must never consume ({back_stored}, {keeper_owns}, {has_session}, {surfaced})"
            );
        }
    }

    /// urgent-rx-p13-surface-fix P1/P2: surface dedupe is
    /// canonical-aware and only suppresses the notify for
    /// an already-pending/terminal exact request. Accepted
    /// still runs the gate (Ignored heal re-sends the lost
    /// accept) and `PendingOutgoing` still runs it (crossed
    /// accept), even when a spurious raw device entry for
    /// the same request also exists.
    #[test]
    fn surface_dedupe_canonical_pending_terminal_only() {
        use ContactState as State;
        let req = uuid::Uuid::now_v7();
        let other = uuid::Uuid::now_v7();
        let entry = |state: State, id: uuid::Uuid| Some((state, id));
        // Already pending-incoming / declined / blocked
        // for this exact request: skip (no re-notify, no
        // resurrection), whichever key holds the entry.
        assert!(surface_deduped(&[entry(State::PendingIncoming, req)], req));
        assert!(surface_deduped(&[entry(State::Declined, req)], req));
        assert!(surface_deduped(&[entry(State::Blocked, req)], req));
        assert!(surface_deduped(&[entry(State::Blocked, other)], req));
        assert!(surface_deduped(
            &[
                entry(State::PendingIncoming, req),
                entry(State::Declined, req)
            ],
            req
        ));
        // Accepted heal and crossed PendingOutgoing must
        // still run the gate.
        assert!(!surface_deduped(&[entry(State::Accepted, req)], req));
        assert!(!surface_deduped(&[entry(State::Accepted, other)], req));
        assert!(!surface_deduped(
            &[entry(State::PendingOutgoing, other)],
            req
        ));
        // Heal/crossed precedence over a spurious raw
        // pending entry for the same request.
        assert!(!surface_deduped(
            &[
                entry(State::PendingIncoming, req),
                entry(State::Accepted, req)
            ],
            req
        ));
        assert!(!surface_deduped(
            &[
                entry(State::PendingIncoming, req),
                entry(State::PendingOutgoing, other)
            ],
            req
        ));
        // Fresh request after decline / superseding a
        // pending one, and no entry at all: surface it.
        assert!(!surface_deduped(&[entry(State::Declined, other)], req));
        assert!(!surface_deduped(
            &[entry(State::PendingIncoming, other)],
            req
        ));
        assert!(!surface_deduped(&[None, None], req));
    }

    /// urgent-rx-p13-surface-fix P2: full processed-decision
    /// truth table. `RespondCompleted` proves the session
    /// (`complete_session` succeeded; no reply owed), so it
    /// consumes exactly when the request surfaced/terminal
    /// — `has_session` (keyed raw-or-canonical) must not
    /// strand it in a retry loop — and never when the
    /// surface is still owed.
    #[test]
    fn processed_decision_full_truth_table() {
        use DepositHandshakeClass as Class;
        for class in [
            Class::Reply,
            Class::RespondCompleted,
            Class::ReplayConverged,
            Class::Transient,
            Class::PermanentInvalid,
        ] {
            for bits in 0..16u8 {
                let (back, keeper, session, surfaced) =
                    (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0);
                let expected = surfaced
                    && match class {
                        Class::Transient => false,
                        Class::RespondCompleted => true,
                        Class::ReplayConverged => back || keeper || session,
                        Class::Reply | Class::PermanentInvalid => back || keeper,
                    };
                assert_eq!(
                    deposit_processed_decision(back, keeper, class, session, surfaced, true),
                    expected,
                    "{class:?} back={back} keeper={keeper} session={session} surfaced={surfaced}"
                );
            }
        }
    }

    #[test]
    fn processed_never_when_room_redeem_unsettled() {
        use DepositHandshakeClass as Class;
        for class in [
            Class::Reply,
            Class::RespondCompleted,
            Class::ReplayConverged,
            Class::PermanentInvalid,
        ] {
            assert!(!deposit_processed_decision(
                true, true, class, true, true, false
            ));
        }
    }

    /// urgent-rx-p13-surface-fix P2: the ingest-failure
    /// ledger is hard-capped — fresh entries cannot grow
    /// it past the cap by arriving inside the stale-prune
    /// window; the oldest is evicted instead.
    #[test]
    fn ingest_failure_ledger_hard_capped_evicts_oldest() {
        let now = 10_000_000u64;
        let mut failures: HashMap<String, (u64, u64)> = HashMap::new();
        for i in 0..MAX_INGEST_FAILURES {
            note_ingest_failure_in(&mut failures, &format!("id-{i:04}"), now + i as u64);
        }
        assert_eq!(failures.len(), MAX_INGEST_FAILURES);
        // One more fresh id: still capped, oldest gone.
        note_ingest_failure_in(&mut failures, "id-new", now + MAX_INGEST_FAILURES as u64);
        assert_eq!(failures.len(), MAX_INGEST_FAILURES);
        assert!(!failures.contains_key("id-0000"), "oldest evicted");
        assert!(failures.contains_key("id-new"));
        // Updating an existing id at cap evicts nobody and
        // increments its count.
        let before: HashSet<String> = failures.keys().cloned().collect();
        note_ingest_failure_in(&mut failures, "id-new", now + 999_999);
        assert_eq!(failures.len(), MAX_INGEST_FAILURES);
        assert_eq!(failures.keys().cloned().collect::<HashSet<_>>(), before);
        assert_eq!(failures["id-new"].0, 2);
    }

    /// urgent-rx-p13-surface-fix P2: processed ids younger
    /// than the deposit TTL are never evicted by the soft
    /// cap (an evicted young id re-ingests a live deposit);
    /// grace-window ids evict oldest-first, expired ids
    /// prune, and only the hard anti-flood cap may evict
    /// young ids.
    #[test]
    fn processed_cap_never_evicts_younger_than_deposit_ttl() {
        let now = DEPOSIT_TTL_MILLIS + 48 * 60 * 60 * 1000;
        let rec = |id: String, at: u64| ProcessedDeposit {
            id,
            at,
            peer_id: String::new(),
            request_id: String::new(),
            permanent: true,
            legacy: false,
            heal_consumed: true,
        };
        // Soft cap exceeded by young ids only: all kept.
        let mut processed: Vec<ProcessedDeposit> = (0..=MAX_PROCESSED_DEPOSITS)
            .map(|i| rec(format!("young-{i}"), now))
            .collect();
        assert_eq!(prune_processed(&mut processed, now), 0);
        assert_eq!(processed.len(), MAX_PROCESSED_DEPOSITS + 1);
        // Grace-window ids (past TTL, inside TTL+24h)
        // evict oldest-first down to the soft cap.
        let grace = now - DEPOSIT_TTL_MILLIS - 60 * 60 * 1000;
        let mut processed: Vec<ProcessedDeposit> = (0..=MAX_PROCESSED_DEPOSITS)
            .map(|i| rec(format!("grace-{i}"), grace + i as u64))
            .collect();
        assert_eq!(prune_processed(&mut processed, now), 0);
        assert_eq!(processed.len(), MAX_PROCESSED_DEPOSITS);
        assert_eq!(processed[0].id, "grace-1", "oldest grace id evicted");
        // Past TTL+24h: pruned outright.
        let mut processed = vec![rec(
            "expired".to_string(),
            now - DEPOSIT_TTL_MILLIS - 25 * 60 * 60 * 1000,
        )];
        assert_eq!(prune_processed(&mut processed, now), 0);
        assert!(processed.is_empty());
        // Hard cap: bounded even under a young-id flood,
        // evicting oldest and reporting the young eviction.
        let mut processed: Vec<ProcessedDeposit> = (0..=MAX_PROCESSED_DEPOSITS_HARD)
            .map(|i| rec(format!("flood-{i}"), now))
            .collect();
        assert_eq!(prune_processed(&mut processed, now), 1);
        assert_eq!(processed.len(), MAX_PROCESSED_DEPOSITS_HARD);
        assert_eq!(processed[0].id, "flood-1");
    }

    /// urgent-rx-p13-surface: replacing a pending Respond
    /// returns exactly the superseded source ids the
    /// caller records processed (orphan source), never the
    /// new entry's own source or another peer's.
    #[test]
    fn respond_replace_records_superseded_source_processed() {
        let respond = |peer: &str, source: &str, payload: &str| PendingRespond {
            peer_id: peer.into(),
            recipient_fingerprint: "fp".into(),
            slot: 1,
            payload_hex: payload.into(),
            source_deposit_id_hex: source.into(),
            source_request_id: String::new(),
            created_millis: 1_000,
            expires_millis: 1_000 + DEPOSIT_TTL_MILLIS,
            last_attempt_millis: 0,
            publish_failures: 0,
            confirmed_stored: false,
            last_published_millis: 0,
            publish_attempts: 0,
            degraded_retry_after_millis: 0,
        };
        let mut pending = vec![
            respond("peer", "old-src", "00"),
            respond("peer", "old-src", "01"),
            respond("peer", "new-src", "02"),
            respond("other", "other-src", "03"),
            respond("peer", "", "04"),
        ];
        let superseded = replace_pending_respond(&mut pending, respond("peer", "new-src", "ff"));
        assert_eq!(superseded, vec![("old-src".to_string(), String::new())]);
        assert_eq!(pending.len(), 2);
        assert!(
            pending
                .iter()
                .any(|entry| entry.peer_id == "peer" && entry.payload_hex == "ff"),
            "new keeper installed"
        );
        assert!(
            pending.iter().any(|entry| entry.peer_id == "other"),
            "other peer's keeper untouched"
        );
        // Replacing with no prior keeper orphans nothing.
        let mut empty: Vec<PendingRespond> = Vec::new();
        assert_eq!(
            replace_pending_respond(&mut empty, respond("peer", "src", "00")),
            Vec::<(String, String)>::new()
        );
    }

    #[test]
    fn deposit_claim_is_exclusive_and_release_is_owner_checked() {
        let fc = FirstContactState::new();
        let peer = "deposit-claim-test-peer";
        if let Ok(mut active) = fc.active_deposits.lock() {
            active.remove(peer);
        }
        // A fresh claim clears a retired deposit's
        // confirmed flag (see claim_deposit_pending).
        if let Ok(mut published) = fc.published_deposits.lock() {
            published.insert(peer.to_string());
        }
        assert_eq!(claim_deposit_pending(&fc, peer, 1_000), Some(1_000));
        assert!(
            fc.published_deposits
                .lock()
                .is_ok_and(|published| !published.contains(peer))
        );
        // Concurrent create/glare cannot claim over the owner.
        assert_eq!(claim_deposit_pending(&fc, peer, 2_000), None);
        // A stale owner cannot release the current claim.
        release_deposit_claim(&fc, peer, 2_000);
        assert!(deposit_pending(&fc, peer));
        release_deposit_claim(&fc, peer, 1_000);
        assert!(!deposit_pending(&fc, peer));
        assert_eq!(claim_deposit_pending(&fc, peer, 3_000), Some(3_000));
        // Per-instance: a second instance's claim ledger is
        // independent (the simulation gate's premise).
        let other = FirstContactState::new();
        assert!(!deposit_pending(&other, peer));
        assert_eq!(claim_deposit_pending(&other, peer, 3_500), Some(3_500));
        release_deposit_claim(&fc, peer, 3_000);
    }

    #[test]
    fn deposit_slot_rotates_each_attempt_within_its_kind_half() {
        // Keeper slot partition 4+4: rotation stays inside
        // the kind's half, wrapping after 4 attempts.
        let initiate: Vec<u8> = (0..4)
            .map(|attempt| deposit_slot_for_attempt(3, DepositKind::Initiate, attempt))
            .collect();
        assert_eq!(initiate, vec![3, 0, 1, 2]);
        let respond: Vec<u8> = (0..4)
            .map(|attempt| deposit_slot_for_attempt(3, DepositKind::Respond, attempt))
            .collect();
        assert_eq!(respond, vec![7, 4, 5, 6]);
        assert_eq!(deposit_slot_for_attempt(3, DepositKind::Initiate, 4), 3);
        assert_eq!(deposit_slot_for_attempt(3, DepositKind::Respond, 4), 7);
        assert_eq!(deposit_slot_for_attempt(0, DepositKind::Initiate, 1), 1);
        assert_eq!(deposit_slot_for_attempt(0, DepositKind::Respond, 1), 5);
        // Legacy base slot 6 (pre-partition persisted):
        // normalises by %4 into each half — Initiate 2..,
        // Respond 6.. — and the two rotations are disjoint.
        let legacy_initiate: Vec<u8> = (0..4)
            .map(|attempt| deposit_slot_for_attempt(6, DepositKind::Initiate, attempt))
            .collect();
        assert_eq!(legacy_initiate, vec![2, 3, 0, 1]);
        let legacy_respond: Vec<u8> = (0..4)
            .map(|attempt| deposit_slot_for_attempt(6, DepositKind::Respond, attempt))
            .collect();
        assert_eq!(legacy_respond, vec![6, 7, 4, 5]);
        assert!(
            legacy_initiate
                .iter()
                .all(|slot| !legacy_respond.contains(slot)),
            "legacy rotations must stay disjoint"
        );
        // Legacy equivalence: attempt 0 is the legacy slot
        // modulo 4 (Initiate) / that index +4 (Respond).
        assert_eq!(deposit_slot_for_attempt(6, DepositKind::Initiate, 0), 6 % 4);
        assert_eq!(
            deposit_slot_for_attempt(6, DepositKind::Respond, 0),
            6 % 4 + INBOX_SLOTS_PER_KIND
        );
        assert_eq!(deposit_slot_for_attempt(7, DepositKind::Initiate, 0), 3);
        assert_eq!(deposit_slot_for_attempt(7, DepositKind::Respond, 0), 7);
    }

    #[test]
    fn archive_poll_due_on_boot_then_hourly() {
        assert!(archive_poll_due(0, 1_000));
        assert!(!archive_poll_due(
            1_000,
            1_000 + ARCHIVE_POLL_INTERVAL_MILLIS - 1
        ));
        assert!(archive_poll_due(
            1_000,
            1_000 + ARCHIVE_POLL_INTERVAL_MILLIS
        ));
        assert_eq!(ARCHIVE_POLL_INTERVAL_MILLIS, 60 * 60 * 1000);
        // Error/timeout retry stamp: due again in 5 min,
        // not suppressed for the full hour.
        let now = 10 * ARCHIVE_POLL_INTERVAL_MILLIS;
        assert!(!archive_poll_due(
            archive_retry_stamp(now),
            now + ARCHIVE_POLL_RETRY_MILLIS - 1
        ));
        assert!(archive_poll_due(
            archive_retry_stamp(now),
            now + ARCHIVE_POLL_RETRY_MILLIS
        ));
    }

    #[test]
    fn identity_publish_degraded_below_four_nodes() {
        assert!(!identity_publish_degraded(0));
        assert!(identity_publish_degraded(1));
        assert!(identity_publish_degraded(3));
        assert!(!identity_publish_degraded(4));
        assert!(!identity_publish_degraded(20));
        assert_eq!(IDENTITY_PUBLISH_DEGRADED_RETRY_MILLIS, 90_000);
        // Shared deposit/identity threshold + identity slots.
        assert_eq!(HEALTHY_STORED_AT, 4);
        assert_eq!(DEGRADED_RETRY_MILLIS, 90_000);
        assert!(!store_healthy(3));
        assert!(store_healthy(4));
        assert!(store_degraded(3));
        assert!(!store_degraded(0));
        assert!(!store_degraded(4));
        assert_eq!(IDENTITY_RECORD_SLOTS, [0, 1, 2]);
    }

    #[test]
    fn deposit_copies_cover_kind_half_until_healthy() {
        // Every slot of the kind's half exactly once,
        // starting at the base; never the other half.
        assert_eq!(deposit_copy_slots(3, DepositKind::Initiate), [3, 0, 1, 2]);
        assert_eq!(deposit_copy_slots(0, DepositKind::Initiate), [0, 1, 2, 3]);
        assert_eq!(deposit_copy_slots(3, DepositKind::Respond), [7, 4, 5, 6]);
        assert_eq!(deposit_copy_slots(0, DepositKind::Respond), [4, 5, 6, 7]);
        // Legacy base 6: copies normalise into each half
        // and stay disjoint across kinds.
        let legacy_initiate = deposit_copy_slots(6, DepositKind::Initiate);
        assert_eq!(legacy_initiate, [2, 3, 0, 1]);
        let legacy_respond = deposit_copy_slots(6, DepositKind::Respond);
        assert_eq!(legacy_respond, [6, 7, 4, 5]);
        assert!(
            legacy_initiate
                .iter()
                .all(|slot| !legacy_respond.contains(slot)),
            "legacy copy slots must stay disjoint"
        );
        let mut sorted = legacy_initiate;
        sorted.sort_unstable();
        assert_eq!(sorted, [0, 1, 2, 3]);
        // Continue while stored nowhere; a stored copy
        // continues only until read-back verified or the
        // 2-probe budget is spent; never past the half.
        assert!(deposit_copy_should_continue(0, 0, false, 0));
        assert!(deposit_copy_should_continue(0, 3, false, 0));
        assert!(
            !deposit_copy_should_continue(0, 4, false, 0),
            "copy spray capped at the kind's half"
        );
        assert!(
            deposit_copy_should_continue(3, 1, false, 1),
            "unverified degraded copy earns one next slot"
        );
        assert!(
            !deposit_copy_should_continue(3, 2, false, 2),
            "probe budget spent: no further spray"
        );
        assert!(!deposit_copy_should_continue(3, 1, true, 1));
        assert!(!deposit_copy_should_continue(4, 1, true, 1));
        assert!(deposit_copy_should_continue(20, 1, false, 1));
        assert!(!deposit_copy_should_continue(20, 2, false, 2));
        // Read-back verdict: exact payload only.
        let manifest = aether_messaging::first_contact_dht::ChunkManifest {
            kind: FirstContactRecordKind::Inbox,
            slot: 1,
            epoch: 7,
            total_len: 3,
            chunk_count: 1,
            created_millis: 1_000,
            expires_millis: 2_000,
            payload_hash: [0; 32],
        };
        assert!(deposit_readback_verified(
            &ChunkedFetch::Found {
                manifest,
                payload: vec![1, 2, 3],
            },
            &[1, 2, 3]
        ));
        assert!(!deposit_readback_verified(
            &ChunkedFetch::Found {
                manifest,
                payload: vec![9, 9, 9],
            },
            &[1, 2, 3]
        ));
        assert!(!deposit_readback_verified(
            &ChunkedFetch::NotFound,
            &[1, 2, 3]
        ));
        assert!(!deposit_readback_verified(
            &ChunkedFetch::TimedOut,
            &[1, 2, 3]
        ));
        // Unverified healthy receipt caps to degraded;
        // verified keeps it; nowhere stays nowhere.
        assert_eq!(deposit_effective_stored_at(20, 0), 3);
        assert_eq!(deposit_effective_stored_at(20, 20), 20);
        assert_eq!(deposit_effective_stored_at(3, 0), 3);
        assert_eq!(deposit_effective_stored_at(0, 0), 0);
        // Mixed copy: healthy receipt unverified, weak copy
        // verified — claim only the verified copy's count.
        let verified = deposit_verified_stored_at(0, 20, false);
        let verified = deposit_verified_stored_at(verified, 1, true);
        assert_eq!(verified, 1);
        assert_eq!(deposit_effective_stored_at(20, verified), 1);
        assert!(!store_healthy(deposit_effective_stored_at(20, 3)));
        assert!(store_healthy(deposit_effective_stored_at(20, 4)));
    }

    #[test]
    fn deposit_publish_outcome_degraded_is_not_full_success() {
        let mut entry = PendingDeposit {
            peer_id: "bob".into(),
            device_id: "bob".into(),
            recipient_fingerprint: "fp".into(),
            slot: 1,
            payload_hex: "00".into(),
            deposit_id_hex: "11".into(),
            created_millis: 1_000,
            expires_millis: 1_000 + DEPOSIT_TTL_MILLIS,
            last_published_millis: 0,
            last_attempt_millis: 0,
            publish_failures: 2,
            source_deposit_id_hex: String::new(),
            source_request_id: String::new(),
            carried_request_id: String::new(),
            publish_attempts: 1,
            carries_room_redeem: false,
            carries_accept: false,
            degraded_retry_after_millis: 0,
        };
        // Degraded (3 nodes): 90 s retry stamp, no published advance.
        apply_deposit_publish_outcome(&mut entry, 3, 100_000);
        assert_eq!(entry.last_published_millis, 0);
        assert_eq!(entry.publish_failures, 0);
        assert_eq!(entry.degraded_retry_after_millis, 190_000);
        assert!(!deposit_republish_due(0, 100_000, 0, 190_000, 189_999));
        assert!(deposit_republish_due(0, 100_000, 0, 190_000, 190_000));
        // Healthy (4 nodes): keeper cadence, degraded stamp cleared.
        apply_deposit_publish_outcome(&mut entry, 4, 200_000);
        assert_eq!(entry.last_published_millis, 200_000);
        assert_eq!(entry.degraded_retry_after_millis, 0);
        // Stored nowhere: failure counted, stamp cleared.
        apply_deposit_publish_outcome(&mut entry, 0, 300_000);
        assert_eq!(entry.publish_failures, 1);
        assert_eq!(entry.degraded_retry_after_millis, 0);
        assert_eq!(entry.last_published_millis, 200_000);
    }

    #[test]
    fn inbox_ledger_outcome_and_age() {
        assert_eq!(poll_outcome_code(1, 2, 3), 1);
        assert_eq!(poll_outcome_code(0, 2, 3), 3);
        assert_eq!(poll_outcome_code(0, 0, 3), 4);
        assert_eq!(poll_outcome_code(0, 0, 0), 2);
        assert_eq!(poll_outcome_name(0), "never");
        assert_eq!(poll_outcome_name(1), "found");
        assert_eq!(poll_outcome_name(2), "empty");
        assert_eq!(poll_outcome_name(3), "invalid");
        assert_eq!(poll_outcome_name(4), "timed_out");
        assert_eq!(poll_outcome_name(5), "error");
        assert_eq!(ledger_age_millis(0, 100_000), -1);
        assert_eq!(ledger_age_millis(40_000, 100_000), 60_000);
        assert_eq!(ledger_age_millis(100_000, 40_000), 0);
        // Archive ledger fields are distinct state: writing
        // them cannot move the routine counts.
        let fc = FirstContactState::new();
        fc.inbox_last_found.store(2, Ordering::SeqCst);
        fc.archive_last_found.store(9, Ordering::SeqCst);
        fc.archive_last_outcome.store(1, Ordering::SeqCst);
        assert_eq!(fc.inbox_last_found.load(Ordering::SeqCst), 2);
        assert_eq!(fc.inbox_last_outcome.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn admit_discard_code_numbering_is_stable() {
        use aether_messaging::trust::{DiscardReason, RequestAdmission};
        assert_eq!(admit_discard_code(RequestAdmission::Admit), 0);
        for (reason, code) in [
            (DiscardReason::Blocked, 1),
            (DiscardReason::RevokedDevice, 2),
            (DiscardReason::AlreadyAccepted, 3),
            (DiscardReason::IdentityChanged, 4),
            (DiscardReason::DiscardedByCutoff, 5),
            (DiscardReason::Cooldown, 6),
            (DiscardReason::CredentialExpired, 7),
        ] {
            assert_eq!(admit_discard_code(RequestAdmission::Discard(reason)), code);
        }
        let fc = FirstContactState::new();
        fc.inbox_skip_shield_total.fetch_add(1, Ordering::SeqCst);
        assert_eq!(fc.inbox_skip_shield_total.load(Ordering::SeqCst), 1);
        assert_eq!(fc.inbox_skip_processed_total.load(Ordering::SeqCst), 0);
        assert_eq!(fc.inbox_last_admit_discard_code.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn deposit_session_skip_respond_owed_blocks_redundant_initiate() {
        // Unacked outgoing + session, nothing owed: bypass.
        assert!(!deposit_session_skip(true, true, false, false, false, true));
        // Respond owed: no redundant Initiate over its slot.
        assert!(deposit_session_skip(true, true, false, true, false, true));
        // Respond just completed: same protection.
        assert!(deposit_session_skip(true, true, true, false, false, true));
        // Urgent primary bypasses; sibling never does.
        assert!(!deposit_session_skip(true, false, false, false, true, true));
        assert!(deposit_session_skip(true, true, false, false, true, false));
        // No session: never skip.
        assert!(!deposit_session_skip(false, true, false, true, false, true));
    }

    #[test]
    fn held_identity_fallback_requires_fingerprint_match() {
        let identity = aether_crypto::identity::Identity::generate();
        let public = identity.to_public_identity();
        assert!(held_identity_matches(&public, &public.fingerprint()));
        assert!(held_identity_matches(
            &public,
            &public.fingerprint().to_ascii_uppercase()
        ));
        let other = aether_crypto::identity::Identity::generate().to_public_identity();
        assert!(!held_identity_matches(&public, &other.fingerprint()));
        assert!(!held_identity_matches(&public, ""));
    }

    #[test]
    fn verified_invite_bundle_hook_accepts_only_verified_signed_only() {
        let now = now_millis();
        let owner = aether_crypto::identity::Identity::generate();
        let mut store = aether_messaging::prekeys::PrekeyStore::new(&owner, now);
        let bundle = store.bundle(&owner, now, 0).unwrap();
        let fingerprint = owner.fingerprint();
        let fc = FirstContactState::new();
        // Accepted and retrievable for the matching endpoint
        // + fingerprint (the seal-skip-fetch path).
        assert!(note_verified_invite_bundle_in(
            &fc,
            VerifiedInviteBundle {
                endpoint_id: "peer-endpoint".into(),
                fingerprint: fingerprint.clone(),
                bundle: bundle.clone(),
            }
        ));
        assert_eq!(
            held_verified_invite_bundle(&fc, "peer-endpoint", &fingerprint, now),
            Some(bundle.clone())
        );
        // Fingerprint mismatch: refused at note time, and a
        // mismatched take drops the entry.
        assert!(!note_verified_invite_bundle_in(
            &fc,
            VerifiedInviteBundle {
                endpoint_id: "other-endpoint".into(),
                fingerprint: "00".repeat(32),
                bundle: bundle.clone(),
            }
        ));
        assert_eq!(
            held_verified_invite_bundle(&fc, "peer-endpoint", &"00".repeat(32), now),
            None
        );
        assert_eq!(
            held_verified_invite_bundle(&fc, "peer-endpoint", &fingerprint, now),
            None,
            "mismatched lookup must drop the stale entry"
        );
        // One-time prekeys in an invite bundle: refused
        // (deposit seal requires signed-only).
        let with_one_time = store.bundle(&owner, now, 1).unwrap();
        assert_ne!(with_one_time.one_time_prekeys.len(), 0);
        assert!(!verified_invite_bundle_accepted(
            &VerifiedInviteBundle {
                endpoint_id: "peer-endpoint".into(),
                fingerprint,
                bundle: with_one_time,
            },
            now
        ));
    }

    #[test]
    fn deposit_active_defaults_false() {
        assert!(!deposit_active("no-such-peer-first-contact-test"));
    }

    #[test]
    fn event_trigger_flags_urgent_and_clears_throttle() {
        // Add-contact / queued-message / Send-now all call
        // request_deposit_now, whose two effects are these:
        // throttle cleared for the peer, urgent flag set
        // for the next tick's deposit-first round.
        let fc = FirstContactState::new();
        let peer = "event-trigger-test-peer";
        if let Ok(mut attempts) = fc.create_attempts.lock() {
            attempts.insert(peer.to_string(), now_millis());
        }
        assert!(deposit_create_throttled(
            fc.create_attempts
                .lock()
                .ok()
                .and_then(|attempts| attempts.get(peer).copied()),
            now_millis()
        ));
        clear_create_attempt(&fc, peer);
        flag_deposit_urgent(&fc);
        assert!(!deposit_create_throttled(
            fc.create_attempts
                .lock()
                .ok()
                .and_then(|attempts| attempts.get(peer).copied()),
            now_millis()
        ));
        assert!(take_deposit_urgent(&fc));
        assert!(!take_deposit_urgent(&fc));
    }

    #[test]
    fn soft_trigger_preserves_stamps_and_recreation_mark_survives() {
        // Soft background trigger: urgent flag + urgent-peer
        // set, create/prelim/fingerprint stamps untouched
        // (hard clearing every heal phase-locked creation).
        let fc = FirstContactState::new();
        let peer = "soft-trigger-test-peer";
        let stamp = now_millis();
        for ledger in [
            &fc.create_attempts,
            &fc.prelim_membership_attempts,
            &fc.fingerprint_resolve_attempts,
        ] {
            ledger.lock().unwrap().insert(peer.to_string(), stamp);
        }
        flag_deposit_urgent_soft_core(&fc, peer);
        assert!(fc.urgent_deposit_peers.lock().unwrap().contains(peer));
        for ledger in [
            &fc.create_attempts,
            &fc.prelim_membership_attempts,
            &fc.fingerprint_resolve_attempts,
        ] {
            assert_eq!(ledger.lock().unwrap().get(peer).copied(), Some(stamp));
        }
        assert!(take_deposit_urgent(&fc));
        // Recreation mark: set at retirement, consumed once
        // by the next creation, independent of
        // published_deposits clearing.
        assert!(!take_recreation_refetch(&fc, peer));
        if let Ok(mut published) = fc.published_deposits.lock() {
            published.insert(peer.to_string());
        }
        mark_recreation_refetch(&fc, peer);
        if let Ok(mut published) = fc.published_deposits.lock() {
            published.remove(peer);
        }
        assert!(take_recreation_refetch(&fc, peer));
        assert!(!take_recreation_refetch(&fc, peer));
    }

    #[test]
    fn identity_fetch_budget_clamps_to_total_deadline() {
        // Fresh scan: full per-lookup timeout inside, whole
        // deadline as the outer wrap — a slot may spend the
        // per-lookup budget on manifest and again on chunks
        // without the outer wrap cancelling it and
        // discarding later slots.
        assert_eq!(
            identity_fetch_budget(Duration::ZERO, LOOKUP_TIMEOUT, IDENTITY_FETCH_DEADLINE),
            Some((LOOKUP_TIMEOUT, IDENTITY_FETCH_DEADLINE))
        );
        assert!(
            IDENTITY_FETCH_DEADLINE > LOOKUP_TIMEOUT * 2,
            "outer wrap must fit manifest + chunk phases"
        );
        // Near the deadline: only the remainder is granted,
        // so the scan can never outlive the 20 s budget
        // (and therefore never the 120 s deposits phase).
        assert_eq!(
            identity_fetch_budget(
                Duration::from_secs(17),
                LOOKUP_TIMEOUT,
                IDENTITY_FETCH_DEADLINE
            ),
            Some((Duration::from_secs(3), Duration::from_secs(3)))
        );
        // Deadline spent: no further slot fetch starts.
        assert_eq!(
            identity_fetch_budget(
                IDENTITY_FETCH_DEADLINE,
                LOOKUP_TIMEOUT,
                IDENTITY_FETCH_DEADLINE
            ),
            None
        );
        assert_eq!(
            identity_fetch_budget(
                Duration::from_secs(144),
                LOOKUP_TIMEOUT,
                IDENTITY_FETCH_DEADLINE
            ),
            None
        );
        assert!(IDENTITY_FETCH_DEADLINE < Duration::from_secs(120));
    }

    #[test]
    fn deposit_eligibility_pending_and_accepted_sessionless() {
        assert!(deposit_eligible(Some(ContactState::PendingOutgoing), false));
        assert!(deposit_eligible(Some(ContactState::PendingOutgoing), true));
        // Accepted-but-sessionless re-bootstraps via deposit.
        assert!(deposit_eligible(Some(ContactState::Accepted), false));
        assert!(!deposit_eligible(Some(ContactState::Accepted), true));
        assert!(!deposit_eligible(
            Some(ContactState::PendingIncoming),
            false
        ));
        assert!(!deposit_eligible(Some(ContactState::Blocked), false));
        assert!(!deposit_eligible(None, false));
    }

    #[test]
    fn glare_winner_deposit_recreation_eligible_pending_incoming_and_never_added() {
        // A glare winner who never added the peer (no book
        // entry) or only holds their pending-incoming
        // request is not deposit-eligible in the ordinary
        // create loop, so age/restart retirement lost its
        // back-deposit forever. The persisted glare marker
        // makes recreation eligible sessionless — without
        // fabricating a contact request.
        for state in [None, Some(ContactState::PendingIncoming)] {
            assert!(
                deposit_recreation_eligible(state, false, true),
                "glare winner {state:?} sessionless must recreate"
            );
            assert!(
                !deposit_recreation_eligible(state, false, false),
                "ordinary eligibility unchanged for {state:?}"
            );
            assert!(!deposit_recreation_eligible(state, true, true));
            assert!(
                !glare_contact_frame_allowed(state),
                "recreation must not fabricate a request for {state:?}"
            );
        }
        assert!(deposit_recreation_eligible(
            Some(ContactState::PendingOutgoing),
            false,
            false
        ));
        assert!(deposit_recreation_eligible(
            Some(ContactState::Accepted),
            false,
            false
        ));
        assert!(!deposit_recreation_eligible(
            Some(ContactState::Accepted),
            true,
            true
        ));
        for state in [ContactState::Blocked, ContactState::Declined] {
            assert!(
                !deposit_recreation_eligible(Some(state), false, true),
                "{state:?} ends glare recreation"
            );
            assert!(!glare_contact_frame_allowed(Some(state)));
        }
        assert!(glare_contact_frame_allowed(Some(
            ContactState::PendingOutgoing
        )));
        assert!(glare_contact_frame_allowed(Some(ContactState::Accepted)));
        // The marker is the persisted source deposit id:
        // ordinary deposits (empty) never claim glare
        // recreation, glare back-deposits (source set) do.
        let mut deposit = PendingDeposit {
            peer_id: "bob".into(),
            device_id: "bob".into(),
            recipient_fingerprint: "fp".into(),
            slot: 1,
            payload_hex: "00".into(),
            deposit_id_hex: "11".into(),
            created_millis: 1_000,
            expires_millis: 1_000 + DEPOSIT_TTL_MILLIS,
            last_published_millis: 0,
            last_attempt_millis: 0,
            publish_failures: 0,
            source_deposit_id_hex: String::new(),
            source_request_id: String::new(),
            carried_request_id: String::new(),
            publish_attempts: 0,
            carries_room_redeem: false,
            carries_accept: false,
            degraded_retry_after_millis: 0,
        };
        assert!(!is_glare_back_deposit(&deposit));
        deposit.source_deposit_id_hex = "src".into();
        assert!(is_glare_back_deposit(&deposit));
    }

    #[test]
    fn deposit_create_throttle_is_30s_from_fetch_outcome() {
        assert!(!deposit_create_throttled(None, 100_000));
        assert!(deposit_create_throttled(Some(100_000), 100_000));
        assert!(deposit_create_throttled(Some(100_000), 129_999));
        assert!(!deposit_create_throttled(Some(100_000), 130_000));
        assert_eq!(DEPOSIT_CREATE_THROTTLE_MILLIS, 30_000);
    }

    #[test]
    fn fingerprint_resolve_claim_does_not_throttle_same_round_create() {
        let fc = FirstContactState::new();
        let peer = "resolve-self-throttle-peer";
        assert!(claim_attempt(
            &fc.fingerprint_resolve_attempts,
            peer,
            100_000
        ));
        for now in [99_000, 100_000] {
            assert!(!deposit_create_throttled(
                fc.create_attempts
                    .lock()
                    .ok()
                    .and_then(|attempts| attempts.get(peer).copied()),
                now
            ));
        }
        assert!(!claim_attempt(
            &fc.fingerprint_resolve_attempts,
            peer,
            129_999
        ));
        clear_create_throttle(&fc, peer);
        assert!(!claim_attempt(
            &fc.fingerprint_resolve_attempts,
            peer,
            129_999
        ));
        clear_create_attempt(&fc, peer);
        assert!(claim_attempt(
            &fc.fingerprint_resolve_attempts,
            peer,
            129_999
        ));
    }

    #[test]
    fn deposit_republish_backoff_fast_then_keeper() {
        // Stored nowhere: 30 s, 60 s, 120 s ... capped 8 min,
        // never the 5 min keeper cadence.
        assert!(!deposit_republish_due(0, 100_000, 1, 0, 129_999));
        assert!(deposit_republish_due(0, 100_000, 1, 0, 130_000));
        assert!(!deposit_republish_due(0, 100_000, 2, 0, 159_999));
        assert!(deposit_republish_due(0, 100_000, 2, 0, 160_000));
        assert!(deposit_republish_due(
            0,
            100_000,
            99,
            0,
            100_000 + 8 * 60 * 1000
        ));
        assert!(!deposit_republish_due(
            0,
            100_000,
            99,
            0,
            100_000 + 8 * 60 * 1000 - 1
        ));
        // Healthy stored: keeper refresh (5 min policy), not backoff.
        assert!(!deposit_republish_due(
            100_000,
            100_000,
            0,
            0,
            100_000 + 60_000
        ));
        assert!(deposit_republish_due(
            100_000,
            100_000,
            0,
            0,
            100_000 + 5 * 60 * 1000
        ));
        // Degraded stamp outranks keeper cadence and the
        // failure backoff: due exactly at the 90 s stamp.
        assert!(!deposit_republish_due(
            100_000, 100_000, 0, 190_000, 189_999
        ));
        assert!(deposit_republish_due(100_000, 100_000, 0, 190_000, 190_000));
    }

    #[test]
    fn deposit_recreation_after_suppression_window_rotates() {
        assert!(!deposit_recreation_due(
            1_000,
            1_000 + DEPOSIT_SUPPRESS_MILLIS - 1
        ));
        assert!(deposit_recreation_due(
            1_000,
            1_000 + DEPOSIT_SUPPRESS_MILLIS
        ));
        // Suppression and recreation share the window: no
        // gap where neither direct nor fresh deposit runs.
        assert_eq!(DEPOSIT_SUPPRESS_MILLIS, 30 * 60 * 1000);
    }

    #[test]
    fn round_orders_keep_wake_poll_separate_from_sender_urgency() {
        // Routine cadence is inbox-first: a slow identity
        // publish must never delay surfacing requests.
        assert_eq!(round_order(RoundPriority::Routine), &ROUND_ORDER);
        assert_eq!(ROUND_ORDER[0], "inbox_poll");
        assert_eq!(ROUND_ORDER[1], "identity_record");

        // Wake/network events poll first but preserve the
        // ordinary relative order of sender work and publish.
        assert_eq!(round_order(RoundPriority::InboxFirst)[0], "inbox_poll");
        assert_eq!(round_order(RoundPriority::InboxFirst)[1], "identity_record");
        assert_eq!(
            round_order(RoundPriority::InboxFirst)[2],
            "pending_responds"
        );
        assert_eq!(round_order(RoundPriority::InboxFirst)[3], "deposits");

        // Explicit sender urgency still polls, then deposits
        // before publishing/maintenance as before.
        assert_eq!(round_order(RoundPriority::DepositUrgent)[0], "inbox_poll");
        assert_eq!(round_order(RoundPriority::DepositUrgent)[1], "deposits");
        assert_eq!(URGENT_ROUND_ORDER[6], "channel_descriptors");
        for name in [
            "pre_round",
            "inbox_poll",
            "identity_record",
            "pending_responds",
            "deposits",
            "membership_publish",
            "membership_fetch",
            "channel_descriptors",
            "deposit_retry",
        ] {
            assert_eq!(round_phase_name(round_phase_code(name)), name);
        }
        let fc = FirstContactState::new();
        let guard = try_claim_deposits_drive(&fc).expect("first claim");
        assert!(try_claim_deposits_drive(&fc).is_none());
        drop(guard);
        assert!(try_claim_deposits_drive(&fc).is_some());
    }

    #[tokio::test]
    async fn wake_during_busy_round_is_handed_off_inbox_first() {
        let fc = Arc::new(FirstContactState::new());
        fc.round_running.store(true, Ordering::SeqCst);
        let runner_fc = Arc::clone(&fc);
        let (round_started_tx, round_started_rx) = tokio::sync::oneshot::channel();
        let (finish_round_tx, finish_round_rx) = tokio::sync::oneshot::channel();
        let in_flight_round = tokio::spawn(async move {
            let _ = round_started_tx.send(());
            let _ = finish_round_rx.await;
            runner_fc.round_running.store(false, Ordering::SeqCst);
            take_pending_poll_priority(&runner_fc)
        });

        round_started_rx.await.unwrap();
        assert_eq!(
            request_round_start(&fc, true, RoundPriority::InboxFirst),
            RoundStart::CoalesceUrgent
        );
        tokio::task::yield_now().await;
        finish_round_tx.send(()).unwrap();

        assert_eq!(
            in_flight_round.await.unwrap(),
            Some(RoundPriority::InboxFirst)
        );
        assert_eq!(round_order(RoundPriority::InboxFirst)[0], "inbox_poll");
        assert!(!fc.deposit_urgent.load(Ordering::SeqCst));
    }

    #[test]
    fn wake_poll_dispatches_idle_and_coalesces_busy_without_sender_work() {
        let idle = FirstContactState::new();
        assert_eq!(
            request_round_start(&idle, false, RoundPriority::InboxFirst),
            RoundStart::Start
        );
        assert_eq!(round_order(RoundPriority::InboxFirst)[0], "inbox_poll");
        assert!(!idle.inbox_urgent.load(Ordering::SeqCst));
        assert!(!idle.deposit_urgent.load(Ordering::SeqCst));

        let busy = FirstContactState::new();
        assert_eq!(
            request_round_start(&busy, true, RoundPriority::InboxFirst),
            RoundStart::CoalesceUrgent
        );
        assert_eq!(
            take_pending_poll_priority(&busy),
            Some(RoundPriority::InboxFirst)
        );
        assert_eq!(round_order(RoundPriority::InboxFirst)[0], "inbox_poll");
        assert!(!busy.deposit_urgent.load(Ordering::SeqCst));
        assert!(!busy.poll_rerun.load(Ordering::SeqCst));

        // A queued-message/add-contact request still signals
        // sender urgency and the deposit-first follow-up order.
        assert_eq!(
            request_round_start(&busy, true, RoundPriority::DepositUrgent),
            RoundStart::CoalesceUrgent
        );
        assert!(busy.deposit_urgent.load(Ordering::SeqCst));
        assert_eq!(round_order(RoundPriority::DepositUrgent)[1], "deposits");
    }

    /// Respond stored-nowhere retries fast; a degraded
    /// store retries in 90 s without confirming; a healthy
    /// store is still NOT delivery proof, so the entry stays
    /// as keeper on the refresh cadence until expiry /
    /// superseded / session gone.
    #[test]
    fn pending_respond_stored_once_stays_keeper_until_retired() {
        let mut pending = vec![PendingRespond {
            peer_id: "peer".into(),
            recipient_fingerprint: "fp".into(),
            slot: 1,
            payload_hex: "00".into(),
            source_deposit_id_hex: "src".into(),
            source_request_id: String::new(),
            created_millis: 1_000,
            expires_millis: 1_000 + DEPOSIT_TTL_MILLIS,
            last_attempt_millis: 0,
            publish_failures: 0,
            confirmed_stored: false,
            last_published_millis: 0,
            publish_attempts: 0,
            degraded_retry_after_millis: 0,
        }];
        assert!(pending_respond_due(&pending[0], 1_000));
        stamp_respond_attempt(&mut pending, "peer", "00", 1_000);
        assert!(!apply_respond_publish_outcome(
            &mut pending,
            "peer",
            "00",
            0,
            1_000
        ));
        assert_eq!(pending.len(), 1, "stored-nowhere must persist");
        assert_eq!(pending[0].publish_failures, 1);
        assert_eq!(pending[0].publish_attempts, 1);
        assert!(!pending[0].confirmed_stored);
        assert!(!pending_respond_due(&pending[0], 1_000 + 29_999));
        assert!(pending_respond_due(&pending[0], 1_000 + 30_000));
        // Weakest chunk stored at exactly 3 nodes: degraded,
        // NOT confirmed — 90 s retry, keeper retained.
        stamp_respond_attempt(&mut pending, "peer", "00", 31_000);
        assert!(!apply_respond_publish_outcome(
            &mut pending,
            "peer",
            "00",
            3,
            31_000
        ));
        assert_eq!(pending.len(), 1, "degraded store must keep the keeper");
        assert!(!pending[0].confirmed_stored);
        assert_eq!(pending[0].publish_failures, 0);
        assert_eq!(pending[0].publish_attempts, 2);
        assert_eq!(pending[0].last_published_millis, 0);
        assert_eq!(pending[0].degraded_retry_after_millis, 121_000);
        assert!(!pending_respond_due(&pending[0], 120_999));
        assert!(pending_respond_due(&pending[0], 121_000));
        // Healthy store (4 nodes): confirmed, retained as
        // keeper, degraded stamp cleared.
        stamp_respond_attempt(&mut pending, "peer", "00", 121_000);
        assert!(apply_respond_publish_outcome(
            &mut pending,
            "peer",
            "00",
            4,
            121_000
        ));
        assert_eq!(pending.len(), 1, "healthy store must keep the keeper");
        assert!(pending[0].confirmed_stored);
        assert_eq!(pending[0].publish_failures, 0);
        assert_eq!(pending[0].publish_attempts, 3);
        assert_eq!(pending[0].last_published_millis, 121_000);
        assert_eq!(pending[0].degraded_retry_after_millis, 0);
        // Keeper cadence is the 5 min refresh, not fast retry.
        assert!(!pending_respond_due(
            &pending[0],
            121_000 + 5 * 60 * 1000 - 1
        ));
        assert!(pending_respond_due(&pending[0], 121_000 + 5 * 60 * 1000));
        // A stale outcome for a different payload touches nothing.
        assert!(!apply_respond_publish_outcome(
            &mut pending,
            "peer",
            "ff",
            9,
            400_000
        ));
        assert_eq!(pending[0].publish_attempts, 3);
        // Retirement: exactly expiry / no session / superseded.
        let entry = pending[0].clone();
        assert!(!respond_keeper_retired(&entry, 400_000, true, None));
        assert!(!respond_keeper_retired(
            &entry,
            entry.expires_millis - 1,
            true,
            Some(entry.created_millis)
        ));
        assert!(respond_keeper_retired(
            &entry,
            entry.expires_millis,
            true,
            None
        ));
        assert!(respond_keeper_retired(&entry, 400_000, false, None));
        assert!(respond_keeper_retired(
            &entry,
            400_000,
            true,
            Some(entry.created_millis + 1)
        ));
    }

    /// urgent-rx: publish + ingest retry backoffs bounded.
    #[test]
    fn publish_and_ingest_backoffs_are_bounded() {
        assert_eq!(publish_backoff_millis(0), 0);
        assert_eq!(publish_backoff_millis(1), 30_000);
        assert_eq!(publish_backoff_millis(2), 60_000);
        assert_eq!(publish_backoff_millis(99), 8 * 60 * 1000);
        assert_eq!(ingest_retry_backoff_millis(0), 0);
        assert_eq!(ingest_retry_backoff_millis(1), 60_000);
        assert_eq!(ingest_retry_backoff_millis(99), 30 * 60 * 1000);
        assert!(!round_stale(0, 10_000_000));
        assert!(!round_stale(1_000, 1_000 + 179_999));
        assert!(round_stale(1_000, 1_000 + 180_000));
    }

    #[test]
    fn no_fingerprint_blocker_code_is_exact() {
        assert_eq!(
            SessionBlocker::DepositNoFingerprint.code(),
            "DEPOSIT_NO_FINGERPRINT"
        );
        assert_eq!(SessionBlocker::RecordNotFound.code(), "RECORD_NOT_FOUND");
        assert_eq!(SessionBlocker::RecordInvalid.code(), "RECORD_INVALID");
        assert_eq!(
            SessionBlocker::DepositFetchFailed.code(),
            "DEPOSIT_FETCH_FAILED"
        );
    }

    #[test]
    fn sessionless_accept_deposit_seals_bound_accept_not_request() {
        let mut entry = aether_messaging::contact::ContactEntry {
            peer_id: "peer".into(),
            state: ContactState::Accepted,
            request_id: uuid::Uuid::now_v7(),
            conversation_id: uuid::Uuid::now_v7(),
            display_name: None,
            greeting: None,
            updated_millis: 1,
            peer_request_id: Some(uuid::Uuid::now_v7()),
            peer_conversation_id: Some(uuid::Uuid::now_v7()),
            crossed_incoming: false,
        };
        let frame = deposit_contact_frame(&entry, "me", "Me", 42);
        assert_eq!(frame.action, ContactAction::Accept);
        assert_eq!(frame.crossed_request_id, entry.peer_request_id);
        assert_eq!(frame.crossed_conversation_id, entry.peer_conversation_id);
        entry.state = ContactState::PendingOutgoing;
        let frame = deposit_contact_frame(&entry, "me", "Me", 42);
        assert_eq!(frame.action, ContactAction::Request);
        assert_eq!(frame.crossed_request_id, None);
        assert!(deposit_accept_consented(&[Some(
            ContactState::PendingOutgoing
        )]));
        assert!(deposit_accept_consented(&[
            None,
            Some(ContactState::Accepted)
        ]));
        assert!(!deposit_accept_consented(&[
            None,
            Some(ContactState::PendingIncoming)
        ]));
        assert!(!deposit_accept_consented(&[Some(ContactState::Declined)]));
    }

    #[test]
    fn prelim_membership_fetch_is_stamped_at_membership_cadence() {
        // urgent-sender-finish2: unstamped preliminary
        // fetch refetched every round; now attempt-stamped
        // (negative cache included) at the class cadence.
        assert!(prelim_membership_fetch_due(None, 1_000_000));
        assert!(!prelim_membership_fetch_due(Some(1_000_000), 1_000_000));
        assert!(!prelim_membership_fetch_due(
            Some(1_000_000),
            1_000_000 + MEMBERSHIP_FETCH_INTERVAL_MILLIS - 1
        ));
        assert!(prelim_membership_fetch_due(
            Some(1_000_000),
            1_000_000 + MEMBERSHIP_FETCH_INTERVAL_MILLIS
        ));
        // Clock step backwards never refetches early.
        assert!(!prelim_membership_fetch_due(Some(5_000_000), 1_000_000));
    }

    #[test]
    fn republish_failure_after_store_stays_waiting_response() {
        assert_eq!(
            republish_failure_stage(0, u64::MAX, 1_000_000),
            SessionBlocker::DepositPutFailed
        );
        assert_eq!(
            republish_failure_stage(1_000_000, u64::MAX, 1_000_000),
            SessionBlocker::DepositWaitingResponse
        );
        assert_eq!(
            republish_failure_stage(1_000_000, u64::MAX, 1_000_000 + DEPOSIT_SUPPRESS_MILLIS),
            SessionBlocker::DepositPutFailed
        );
    }

    #[test]
    fn queued_group_members_trigger_only_eligible_canonical_members() {
        // urgent-sender-finish2: devices collapse to the
        // canonical member; only create-loop-eligible
        // members trigger (pending-outgoing, accepted
        // sessionless); never-added / accepted-with-session
        // / ourselves never do.
        let recipients = vec![
            "alice-phone".to_string(),
            "alice-tablet".to_string(),
            "bob".to_string(),
            "carol".to_string(),
            "dave".to_string(),
            "me".to_string(),
        ];
        let targets = queued_group_deposit_targets(
            &recipients,
            "me",
            |recipient| recipient.split('-').next().unwrap_or(recipient).to_string(),
            |member| member == "carol",
            |member| match member {
                "alice" => Some(ContactState::PendingOutgoing),
                "bob" | "carol" => Some(ContactState::Accepted),
                _ => None,
            },
        );
        assert_eq!(targets, vec!["alice".to_string(), "bob".to_string()]);
    }

    #[test]
    fn live_glare_marker_source_id_is_stable_and_frame_bound() {
        // urgent-sender-finish2: same winning frame ->
        // same marker source (dedupe); different frame or
        // peer -> different source; never empty (empty
        // would read as an ordinary deposit and lose
        // never-added recreation eligibility).
        let a = live_glare_marker_source_id("peer-a", b"initiate-1");
        assert_eq!(a, live_glare_marker_source_id("peer-a", b"initiate-1"));
        assert_ne!(a, live_glare_marker_source_id("peer-a", b"initiate-2"));
        assert_ne!(a, live_glare_marker_source_id("peer-b", b"initiate-1"));
        assert_eq!(a.len(), 64);
        // Consent gate the marker shares with deposit
        // glare: no outgoing consent, no contact frame.
        assert!(!glare_contact_frame_allowed(None));
        assert!(!glare_contact_frame_allowed(Some(
            ContactState::PendingIncoming
        )));
        assert!(glare_contact_frame_allowed(Some(
            ContactState::PendingOutgoing
        )));
    }

    #[test]
    fn dht_off_blocker_code_is_exact() {
        assert_eq!(SessionBlocker::DepositDhtOff.code(), "DHT_OFF");
        assert_eq!(
            SessionBlocker::DepositPublishing.code(),
            "DEPOSIT_PUBLISHING"
        );
    }

    #[test]
    fn fanout_targets_primary_first_deduped_capped() {
        // slice1: each known device gets a copy; devices
        // without fingerprints, duplicates and ourselves
        // never do.
        let known = vec![
            ("phone".to_string(), "fp-phone".to_string()),
            ("tablet".to_string(), "fp-tablet".to_string()),
            ("tablet".to_string(), "fp-tablet".to_string()),
            ("watch".to_string(), String::new()),
            ("me".to_string(), "fp-me".to_string()),
            ("laptop".to_string(), "fp-phone".to_string()),
        ];
        assert_eq!(
            fanout_targets("phone", "fp-phone", &known, "me"),
            vec![
                ("phone".to_string(), "fp-phone".to_string()),
                ("tablet".to_string(), "fp-tablet".to_string()),
            ]
        );
        // Cap: a huge device list cannot multiply deposits.
        let many: Vec<(String, String)> = (0..32)
            .map(|i| (format!("dev{i}"), format!("fp{i}")))
            .collect();
        assert_eq!(
            fanout_targets("dev0", "fp0", &many, "me").len(),
            MAX_FANOUT_DEVICES
        );
        // No known devices: primary only (pre-fan-out shape).
        assert_eq!(
            fanout_targets("phone", "fp-phone", &[], "me"),
            vec![("phone".to_string(), "fp-phone".to_string())]
        );
    }

    /// urgent-rx-falsify-fix P1-1: ratchets are in-memory
    /// only, so after a restart every peer is sessionless.
    /// An unconfirmed Respond keeper must survive that and
    /// republish (its source Initiate is not yet consumed);
    /// retiring it on session-gone deleted every keeper on
    /// the first round after restart, before any put.
    #[test]
    fn unconfirmed_respond_keeper_survives_session_loss_restart() {
        let entry = PendingRespond {
            peer_id: "peer".into(),
            recipient_fingerprint: "fp".into(),
            slot: 1,
            payload_hex: "00".into(),
            source_deposit_id_hex: "src".into(),
            source_request_id: String::new(),
            created_millis: 1_000,
            expires_millis: 1_000 + DEPOSIT_TTL_MILLIS,
            last_attempt_millis: 0,
            publish_failures: 1,
            confirmed_stored: false,
            last_published_millis: 0,
            publish_attempts: 1,
            degraded_retry_after_millis: 0,
        };
        // Restart shape: persisted entry, no ratchet.
        assert!(!respond_keeper_retired(&entry, 400_000, false, None));
        // And it is due to republish, not parked.
        assert!(pending_respond_due(&entry, 400_000));
        // Expiry and supersession still retire it.
        assert!(respond_keeper_retired(
            &entry,
            entry.expires_millis,
            false,
            None
        ));
        assert!(respond_keeper_retired(
            &entry,
            400_000,
            false,
            Some(entry.created_millis + 1)
        ));
        // Confirmed keeper + session gone keeps the old
        // retirement (source already consumed).
        let confirmed = PendingRespond {
            confirmed_stored: true,
            publish_failures: 0,
            last_published_millis: 31_000,
            ..entry.clone()
        };
        assert!(respond_keeper_retired(&confirmed, 400_000, false, None));
        assert!(!respond_keeper_retired(&confirmed, 400_000, true, None));
    }

    /// Keeper-exact shield: ownership holds only while
    /// the keeper's bound source request surfaced/settled
    /// exact. A stale `PendingIncoming`/Declined naming an
    /// older request (drop 20), an unsurfaced peer
    /// (drop 19), and a legacy unbound keeper all stay
    /// unshielded so poll re-ingests and surfaces.
    #[test]
    #[expect(clippy::too_many_lines)] // exhaustive source matrix
    fn pending_sources_own_glare_and_respond_sources_including_confirmed() {
        let exact = uuid::Uuid::from_u128(7);
        let stale = uuid::Uuid::from_u128(9);
        let exact_id = exact.to_string();
        // Exact truth table.
        for state in [ContactState::PendingIncoming, ContactState::Declined] {
            assert_eq!(
                keeper_shield_verdict(Some((state, exact, false, None)), &exact_id),
                KeeperShieldVerdict::Shielded,
                "{state:?} exact must shield"
            );
            assert_eq!(
                keeper_shield_verdict(Some((state, stale, false, None)), &exact_id),
                KeeperShieldVerdict::StaleState,
                "{state:?} stale must not shield a newer request"
            );
            // Legacy unbound keeper: unprovable, heal.
            assert_eq!(
                keeper_shield_verdict(Some((state, exact, false, None)), ""),
                KeeperShieldVerdict::StaleState
            );
        }
        for state in [ContactState::Accepted, ContactState::Blocked] {
            assert_eq!(
                keeper_shield_verdict(Some((state, stale, false, None)), &exact_id),
                KeeperShieldVerdict::Shielded
            );
        }
        assert_eq!(
            keeper_shield_verdict(
                Some((ContactState::PendingOutgoing, exact, false, None)),
                &exact_id
            ),
            KeeperShieldVerdict::Unsurfaced
        );
        // Crossed marker: peer request surfaced on our
        // PendingOutgoing entry, so the keeper shields.
        assert_eq!(
            keeper_shield_verdict(
                Some((ContactState::PendingOutgoing, stale, true, Some(exact))),
                &exact_id,
            ),
            KeeperShieldVerdict::Shielded
        );
        assert_eq!(
            keeper_shield_verdict(None, &exact_id),
            KeeperShieldVerdict::Unsurfaced
        );
        assert_eq!(
            keeper_shield_verdict(None, FRAMELESS_SOURCE_REQUEST),
            KeeperShieldVerdict::Shielded
        );
        let respond = |peer: &str, source: &str, confirmed: bool| PendingRespond {
            peer_id: peer.into(),
            recipient_fingerprint: "fp".into(),
            slot: 1,
            payload_hex: "00".into(),
            source_deposit_id_hex: source.into(),
            source_request_id: exact_id.clone(),
            created_millis: 1_000,
            expires_millis: 1_000 + DEPOSIT_TTL_MILLIS,
            last_attempt_millis: 0,
            publish_failures: 0,
            confirmed_stored: confirmed,
            last_published_millis: 0,
            publish_attempts: 0,
            degraded_retry_after_millis: 0,
        };
        let deposit = |peer: &str, source: &str, last_published: u64| PendingDeposit {
            peer_id: peer.into(),
            device_id: peer.into(),
            recipient_fingerprint: "fp".into(),
            slot: 1,
            payload_hex: "00".into(),
            deposit_id_hex: "11".into(),
            created_millis: 1_000,
            expires_millis: 1_000 + DEPOSIT_TTL_MILLIS,
            last_published_millis: last_published,
            last_attempt_millis: 0,
            publish_failures: 0,
            source_deposit_id_hex: source.into(),
            source_request_id: exact_id.clone(),
            carried_request_id: String::new(),
            publish_attempts: 1,
            carries_room_redeem: false,
            carries_accept: false,
            degraded_retry_after_millis: 0,
        };
        let responds = [
            respond("surfaced-peer", "respond-src", false),
            respond("surfaced-peer", "done-src", true),
            respond("unsurfaced-peer", "wedged-respond-src", true),
            respond("stale-peer", "stale-respond-src", true),
        ];
        let deposits = [
            deposit("surfaced-peer", "glare-src", 0),
            deposit("surfaced-peer", "glare-done-src", 5_000),
            deposit("unsurfaced-peer", "wedged-glare-src", 5_000),
            deposit("surfaced-peer", "", 0),
        ];
        let verdict = |peer: &str, _request: &str| match peer {
            "surfaced-peer" => KeeperShieldVerdict::Shielded,
            "stale-peer" => KeeperShieldVerdict::StaleState,
            _ => KeeperShieldVerdict::Unsurfaced,
        };
        let owned = pending_source_ids(&responds, &deposits, verdict);
        assert!(owned.contains("respond-src"));
        assert!(owned.contains("glare-src"));
        // Confirmed keepers stay shielded too.
        assert!(owned.contains("done-src"));
        assert!(owned.contains("glare-done-src"));
        assert!(!owned.contains(""));
        assert!(!owned.contains("wedged-respond-src"));
        assert!(!owned.contains("wedged-glare-src"));
        assert!(!owned.contains("stale-respond-src"));
        assert_eq!(owned.len(), 4);
        let unshielded = unshielded_keeper_sources(&responds, &deposits, verdict);
        assert_eq!(
            unshielded.get("wedged-respond-src"),
            Some(&(
                "unsurfaced-peer".to_string(),
                KeeperShieldVerdict::Unsurfaced
            ))
        );
        assert_eq!(
            unshielded.get("stale-respond-src"),
            Some(&("stale-peer".to_string(), KeeperShieldVerdict::StaleState))
        );
        assert_eq!(unshielded.len(), 3);
    }

    /// Legacy merge: a legacy id already migrated into v2
    /// is cross-marked heal-owed (v2 stamp/binding win), a
    /// legacy-only id appends heal-owed, and a v2-only
    /// permanent record owes no heal.
    #[test]
    fn legacy_processed_merge_cross_marks_v2_and_owes_one_heal() {
        let v2 = vec![
            ProcessedDeposit {
                id: "migrated".into(),
                at: 10,
                peer_id: "peer".into(),
                request_id: "req".into(),
                permanent: true,
                legacy: false,
                heal_consumed: false,
            },
            ProcessedDeposit {
                id: "v2-permanent".into(),
                at: 11,
                peer_id: String::new(),
                request_id: String::new(),
                permanent: true,
                legacy: false,
                heal_consumed: true,
            },
        ];
        let merged = merge_legacy_processed(
            v2,
            vec![("migrated".to_string(), 5), ("legacy-only".to_string(), 6)],
        );
        assert_eq!(merged.len(), 3);
        assert!(merged[0].legacy_heal_owed());
        assert_eq!(merged[0].at, 10, "v2 stamp wins over the tuple stamp");
        assert_eq!(merged[0].request_id, "req", "v2 binding wins");
        assert!(!merged[1].legacy && !merged[1].legacy_heal_owed());
        assert!(merged[2].permanent && merged[2].legacy_heal_owed());
        assert!(merged[2].peer_id.is_empty() && merged[2].request_id.is_empty());
    }

    /// Clear-on-exact: a bound exact re-record un-poisons
    /// a legacy permanent record; an unbound exact
    /// re-record leaves the heal owed; a permanent
    /// re-record closes it; fresh records owe no heal.
    #[test]
    fn processed_rerecord_clears_legacy_poison_only_on_exact_or_permanent() {
        let legacy = || {
            vec![ProcessedDeposit {
                id: "src".into(),
                at: 1_000,
                peer_id: String::new(),
                request_id: String::new(),
                permanent: true,
                legacy: true,
                heal_consumed: false,
            }]
        };
        let mut processed = legacy();
        upsert_processed(&mut processed, "src", "peer", "req", false, 2_000);
        assert!(!processed[0].permanent && !processed[0].legacy);
        assert!(processed[0].heal_consumed && !processed[0].legacy_heal_owed());
        assert_eq!(processed[0].peer_id, "peer");
        assert_eq!(processed[0].request_id, "req");
        let mut processed = legacy();
        upsert_processed(&mut processed, "src", "peer", "", false, 2_000);
        assert!(processed[0].legacy_heal_owed(), "unbound exact keeps heal");
        assert_eq!(processed[0].peer_id, "peer");
        assert_eq!(processed[0].request_id, "");
        let mut processed = legacy();
        upsert_processed(&mut processed, "src", "", "", true, 2_000);
        assert!(processed[0].permanent && !processed[0].legacy);
        assert!(processed[0].heal_consumed && !processed[0].legacy_heal_owed());
        let mut processed = Vec::new();
        upsert_processed(&mut processed, "src", "peer", "req", false, 2_000);
        assert!(!processed[0].legacy && processed[0].heal_consumed);
    }

    /// Legacy heal skip truth table: owed + unsurfaced or
    /// stale re-ingests (drop 22), owed + shielded exact
    /// skips without consuming, owed + unshielded keeper
    /// re-ingests (19/20), consumed always skips.
    #[test]
    fn legacy_processed_heal_skip_truth_table() {
        let owed = ProcessedDeposit {
            id: "legacy-src".into(),
            at: 1_000,
            peer_id: String::new(),
            request_id: String::new(),
            permanent: true,
            legacy: true,
            heal_consumed: false,
        };
        for verdict in [
            KeeperShieldVerdict::Unsurfaced,
            KeeperShieldVerdict::StaleState,
        ] {
            assert!(!processed_skip_applies(Some(&owed), false, verdict));
        }
        assert!(processed_skip_applies(
            Some(&owed),
            false,
            KeeperShieldVerdict::Shielded
        ));
        assert!(!processed_skip_applies(
            Some(&owed),
            true,
            KeeperShieldVerdict::Shielded
        ));
        let consumed = ProcessedDeposit {
            heal_consumed: true,
            ..owed.clone()
        };
        for verdict in [
            KeeperShieldVerdict::Shielded,
            KeeperShieldVerdict::Unsurfaced,
            KeeperShieldVerdict::StaleState,
        ] {
            assert!(processed_skip_applies(Some(&consumed), false, verdict));
            assert!(processed_skip_applies(Some(&consumed), true, verdict));
        }
    }

    /// Processed heal: exact records skip only while the
    /// bound request is still surfaced exact; regressed
    /// surface without a keeper re-ingests (drop 21),
    /// unshielded keeper sources re-ingest (19/20), and
    /// non-legacy permanent records always skip.
    #[test]
    fn processed_skip_exempts_unshielded_keeper_source() {
        let exact = ProcessedDeposit {
            id: "wedged-src".into(),
            at: 1_000,
            peer_id: "wedged-peer".into(),
            request_id: uuid::Uuid::from_u128(7).to_string(),
            permanent: false,
            legacy: false,
            heal_consumed: true,
        };
        let permanent = ProcessedDeposit {
            permanent: true,
            ..exact.clone()
        };
        // Exact + still shielded: skip.
        assert!(processed_skip_applies(
            Some(&exact),
            false,
            KeeperShieldVerdict::Shielded
        ));
        // Exact + regressed surface, no keeper: heal.
        for verdict in [
            KeeperShieldVerdict::Unsurfaced,
            KeeperShieldVerdict::StaleState,
        ] {
            assert!(!processed_skip_applies(Some(&exact), false, verdict));
        }
        // Exact + unshielded keeper: heal even if shielded
        // verdict raced in from another entry.
        assert!(!processed_skip_applies(
            Some(&exact),
            true,
            KeeperShieldVerdict::Shielded
        ));
        // Non-legacy permanent always skips; absent never does.
        assert!(processed_skip_applies(
            Some(&permanent),
            true,
            KeeperShieldVerdict::Unsurfaced
        ));
        assert!(!processed_skip_applies(
            None,
            false,
            KeeperShieldVerdict::Shielded
        ));
    }

    /// urgent-rx-falsify-fix P1-4: a prekey rotation / seq
    /// change bypasses publish backoff for the first attempt
    /// at the new value only. The change flag stays true
    /// until a publish succeeds, so an unlatched bypass
    /// retried a stored-nowhere publish every round forever.
    #[test]
    fn publish_change_bypass_is_first_attempt_only() {
        let now = 1_000_000;
        // Changed, not yet attempted at the new value:
        // bypass even mid-backoff (failures=3, attempted now).
        assert!(publish_attempt_due(true, false, 3, now, now));
        // Changed but already attempted at this value and
        // stored nowhere: backoff applies (3 failures = 120 s).
        assert!(!publish_attempt_due(true, true, 3, now, now));
        assert!(!publish_attempt_due(true, true, 3, now, now + 119_999));
        assert!(publish_attempt_due(true, true, 3, now, now + 120_000));
        // Unchanged: plain backoff, attempted flag irrelevant.
        assert!(!publish_attempt_due(false, false, 3, now, now));
        assert!(!publish_attempt_due(false, true, 1, now, now + 29_999));
        assert!(publish_attempt_due(false, true, 1, now, now + 30_000));
        // No failures: always due.
        assert!(publish_attempt_due(false, true, 0, now, now));
        assert!(publish_attempt_due(true, true, 0, now, now));
    }

    /// urgent-rx-falsify-fix: direct round start/stale
    /// decision coverage (previously zero tests named it).
    #[test]
    fn round_start_decision_starts_once_then_coalesces() {
        assert_eq!(round_start_decision(false), RoundStart::Start);
        assert_eq!(round_start_decision(true), RoundStart::CoalesceUrgent);
        // Stale never takes over concurrently: the decision
        // has no stale input, a running round always
        // coalesces; staleness is only a diagnostic bound.
        assert!(!round_stale(0, u64::MAX / 2));
        assert!(!round_stale(1_000, 1_000));
        assert!(!round_stale(1_000, 1_000 + 179_999));
        assert!(round_stale(1_000, 1_000 + 180_000));
    }
}
