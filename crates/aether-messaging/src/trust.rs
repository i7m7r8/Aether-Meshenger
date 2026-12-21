//! Unified contact trust model: one explicit level per identity,
//! instead of every feature re-deriving trust from scattered
//! facts (contact-book state, a `verified` bool, a `blocked`
//! bool, a safety-change alert, device-list membership).
//!
//! Clean-room note: the *concepts* are the ones any
//! certificate-based P2P messenger needs — an account identity
//! authorising devices, a trust store with allowed / banned /
//! undefined states, trust requests that can be discarded up to
//! a point in time, and revoked devices staying revoked. The
//! design and code here are Aether's own, fitted to its existing
//! primitives: the identity key signs the device list
//! (`linked_devices::SignedDeviceList`, the account->device
//! chain link), the fingerprint is pinned on first sight
//! (TOFU), and the safety number is the out-of-band check that
//! promotes TOFU to verified.
//!
//! Levels ([`TrustLevel`]):
//! - `Unknown` — never accepted (or declined / unblocked).
//! - `Pending` — a trust/contact request is outstanding.
//! - `Tofu` — accepted; the first-seen fingerprint is pinned
//!   but nobody compared the safety number yet. Per the
//!   product rule (request + accept is enough) this level may
//!   message and call immediately.
//! - `Verified` — the safety number for the *pinned*
//!   fingerprint was compared out of band.
//! - `Changed` — a different fingerprint was presented for an
//!   accepted identity. Messaging/ringing/presence gate shut
//!   until the user either re-verifies the new safety number
//!   or explicitly acknowledges the change (demoting to
//!   `Tofu`); the old pin is kept meanwhile, so the original
//!   identity reappearing simply resolves the alert. Verified
//!   status never carries across a fingerprint change.
//! - `Blocked` — banned locally. Frames and requests are
//!   discarded, and a fingerprint presented while blocked
//!   never re-pins the identity (an impersonator cannot use
//!   the block period to replace the pin). Unblocking returns
//!   to `Unknown` but keeps the pin, the request-discard
//!   cutoff and revoked-device tombstones.
//!
//! Revoked devices: absence from a newer signed device list
//! is ambiguous on its own (revoked vs never known), so
//! [`TrustBook::apply_device_list`] turns every disappearance
//! into a persistent tombstone keyed by device id and list
//! sequence. A tombstoned device is denied even if it
//! re-presents itself; only reappearing in a *higher-sequence*
//! identity-signed list (explicit owner re-authorisation)
//! clears the tombstone. Callers must verify the list
//! signature before applying it, exactly as with
//! `ContactBook::mark_accepted_via_rotation`.
//!
//! Trust-request admission ([`TrustBook::admit_trust_request`])
//! combines two cutoffs, because each alone is bypassable:
//! a sender-time cutoff discards delayed/replayed requests
//! created at or before a decline (mailbox re-delivery must
//! not resurrect a declined request, even under a fresh
//! request id), and a local-time cooldown after a decline
//! discards *any* request until it expires, so future-dating
//! the sender clock cannot jump the queue. A genuinely fresh
//! request after both pass is admitted — re-asking stays
//! possible, it just cannot be a replay.
//!
//! The book is serialisable (one JSON side record, like
//! `ContactBook`) and mergeable across own devices
//! ([`TrustBook::merge_record`]): revocations and cutoffs
//! union/max, a fingerprint conflict demotes to `Changed`
//! rather than silently picking a winner, and `Blocked` wins
//! ties. This module is the policy core only; wiring it into
//! the app's scattered checks is a separate, deliberate step.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Most identities tracked. Beyond this, new unknown
/// identities are refused rather than evicting an existing
/// record — evicting a blocked or verified record to make
/// room for a stranger would silently unban / unverify them.
pub const MAX_TRUST_RECORDS: usize = 4_096;
/// Most revoked-device tombstones kept per identity. The
/// oldest (lowest list sequence) are dropped past this; a
/// device revoked that long ago reappearing is still denied
/// as an unknown device for a known identity.
pub const MAX_REVOKED_DEVICES_PER_IDENTITY: usize = 256;
/// Longest identity / device id stored (endpoint ids are far
/// shorter; this only bounds hostile input).
pub const MAX_TRUST_ID_LEN: usize = 128;
/// Longest fingerprint / safety-number string stored.
pub const MAX_TRUST_FINGERPRINT_LEN: usize = 256;
/// Sender clocks further than this ahead of ours are clamped
/// to now for cutoff comparisons (they cannot be trusted to
/// order requests, and clamping keeps an honest skewed clock
/// from looking like a replay).
pub const TRUST_REQUEST_MAX_FUTURE_SKEW_MILLIS: u64 = 5 * 60 * 1_000;

/// How much an identity is trusted. See the module docs.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    /// Never accepted, declined, or unblocked.
    #[default]
    Unknown,
    /// A contact/trust request is outstanding.
    Pending,
    /// Accepted, fingerprint pinned on first sight, safety
    /// number not yet compared.
    Tofu,
    /// Safety number for the pinned fingerprint compared
    /// out of band.
    Verified,
    /// A different fingerprint was presented; gated until
    /// re-verified or acknowledged.
    Changed,
    /// Banned locally; everything is discarded.
    Blocked,
}

impl TrustLevel {
    /// Whether 1:1 messaging is unlocked. Accept is enough:
    /// `Tofu` passes, verification is not required. `Changed`
    /// fails closed — the keys on the other end are not the
    /// keys that were accepted.
    #[must_use]
    pub const fn permits_message(self) -> bool {
        matches!(self, Self::Tofu | Self::Verified)
    }

    /// Whether this identity may ring us / host a call.
    /// Same gate as messaging: a pending requester must not
    /// take over the screen or learn we are online from a
    /// busy-decline.
    #[must_use]
    pub const fn permits_call(self) -> bool {
        self.permits_message()
    }

    /// Whether presence may be shown to / accepted from this
    /// identity.
    #[must_use]
    pub const fn permits_presence(self) -> bool {
        self.permits_message()
    }

    /// Tie-break severity for merging two records with equal
    /// timestamps: the more restrictive / more alarming state
    /// wins, so a sync race can never unban or un-alert.
    const fn severity(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Pending => 1,
            Self::Tofu => 2,
            Self::Verified => 3,
            Self::Changed => 4,
            Self::Blocked => 5,
        }
    }
}

/// One revoked device: removed by the signed list at `seq`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevokedDevice {
    /// Device-list sequence that removed the device.
    pub seq: u64,
    /// Unix millis when we applied that list.
    pub revoked_at_millis: u64,
}

/// Trust state for one identity.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustRecord {
    /// Canonical identity id (the contact-book peer id).
    pub identity_id: String,
    /// Current level.
    pub level: TrustLevel,
    /// Pinned fingerprint (first seen / last acknowledged).
    #[serde(default)]
    pub pinned_fingerprint: Option<String>,
    /// Safety number implied by the pinned fingerprint.
    #[serde(default)]
    pub safety_number: Option<String>,
    /// Fingerprint presented while `Changed`, awaiting the
    /// user's re-verify / acknowledge decision. The pin
    /// above is untouched until then.
    #[serde(default)]
    pub pending_fingerprint: Option<String>,
    /// Safety number implied by `pending_fingerprint`.
    #[serde(default)]
    pub pending_safety_number: Option<String>,
    /// Level to restore if the pinned identity reappears
    /// while `Changed` (the alert was a rejected
    /// presentation, not a real key change).
    #[serde(default)]
    pub level_before_change: Option<TrustLevel>,
    /// Unix millis the fingerprint was first pinned.
    #[serde(default)]
    pub first_seen_millis: u64,
    /// Unix millis the safety number was verified, if ever
    /// for the current pin.
    #[serde(default)]
    pub verified_at_millis: Option<u64>,
    /// Sender-time cutoff: trust requests created at or
    /// before this are discarded as delayed/replayed.
    #[serde(default)]
    pub discard_requests_until_millis: u64,
    /// Local-time cooldown: any trust request arriving
    /// before this (our clock) is discarded, whatever
    /// timestamp it claims.
    #[serde(default)]
    pub request_cooldown_until_millis: u64,
    /// Highest signed device-list sequence applied.
    #[serde(default)]
    pub device_list_seq: u64,
    /// Devices authorised by that list. Empty means no list
    /// seen yet (legacy single-device identity).
    #[serde(default)]
    pub authorized_devices: BTreeSet<String>,
    /// Revoked-device tombstones, by device id.
    #[serde(default)]
    pub revoked_devices: BTreeMap<String, RevokedDevice>,
    /// Unix millis of the last local transition (merge key).
    #[serde(default)]
    pub updated_millis: u64,
}

/// What presenting an identity fingerprint did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObserveOutcome {
    /// First sight: fingerprint pinned (TOFU anchor).
    FirstSeen,
    /// Matches the pin (also resolves a `Changed` alert).
    Unchanged,
    /// Differs from the pin: level is now `Changed`, gated.
    /// `was_verified` says whether the old pin had been
    /// verified — the UI must say so, it is the difference
    /// between a reinstall and a possible impersonation.
    Changed {
        /// The previous pin had been safety-verified.
        was_verified: bool,
    },
    /// Identity is blocked: presentation ignored, pin kept.
    RejectedBlocked,
    /// Empty/oversized input, or the book is full of
    /// existing records and this is a new stranger.
    RejectedInvalid,
}

/// Whether an incoming trust/contact request may proceed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestAdmission {
    /// Show it as a pending request.
    Admit,
    /// Drop it silently; the reason is for logs/UI honesty.
    Discard(DiscardReason),
}

/// Why a trust request was discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscardReason {
    /// The identity is blocked.
    Blocked,
    /// The sending device is revoked for this identity.
    RevokedDevice,
    /// Already accepted: caller should re-send the accept
    /// instead of showing a new request.
    AlreadyAccepted,
    /// A fingerprint change is unresolved; a fresh request
    /// must not bypass that decision.
    IdentityChanged,
    /// Created at/before the decline cutoff: a delayed or
    /// replayed pre-decline request.
    DiscardedByCutoff,
    /// Inside the local post-decline cooldown.
    Cooldown,
}

/// What applying a signed device list did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceListOutcome {
    /// Applied; lists the devices this list revoked and any
    /// tombstoned devices it explicitly re-authorised.
    Applied {
        /// Devices that disappeared and are now tombstoned.
        revoked: Vec<String>,
        /// Tombstoned devices the owner signed back in.
        reauthorized: Vec<String>,
    },
    /// Sequence not newer than the one held: a replayed or
    /// duplicate list changes nothing (in particular it
    /// cannot resurrect a revoked device).
    Stale,
    /// Empty/oversized ids, or a new identity while the
    /// book is full.
    RejectedInvalid,
}

/// Whether a device may act for an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceDecision {
    /// In the current signed list (or the legacy
    /// single-device identity itself, no list seen yet).
    Authorized,
    /// Tombstoned by the signed list at this sequence.
    Revoked {
        /// List sequence that revoked it.
        seq: u64,
    },
    /// Known identity, device not in its list: fail closed
    /// for identity-level actions.
    UnknownDevice,
    /// The identity itself is blocked.
    BlockedIdentity,
    /// No record of the identity at all.
    UnknownIdentity,
}

fn id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_TRUST_ID_LEN
}

fn fingerprint_ok(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_TRUST_FINGERPRINT_LEN
}

/// All trust records, keyed by identity id. Serialisable so
/// the app can persist it as one JSON side record.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustBook {
    records: BTreeMap<String, TrustRecord>,
}

impl TrustBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record for an identity, if any.
    #[must_use]
    pub fn get(&self, identity_id: &str) -> Option<&TrustRecord> {
        self.records.get(identity_id)
    }

    /// Level for an identity (`Unknown` when unrecorded).
    #[must_use]
    pub fn level(&self, identity_id: &str) -> TrustLevel {
        self.records
            .get(identity_id)
            .map_or(TrustLevel::Unknown, |r| r.level)
    }

    /// Whether messaging this identity is unlocked.
    #[must_use]
    pub fn can_message(&self, identity_id: &str) -> bool {
        self.level(identity_id).permits_message()
    }

    fn record_mut(&mut self, identity_id: &str, now_millis: u64) -> Option<&mut TrustRecord> {
        if !id_ok(identity_id) {
            return None;
        }
        if !self.records.contains_key(identity_id) && self.records.len() >= MAX_TRUST_RECORDS {
            return None;
        }
        let record = self
            .records
            .entry(identity_id.to_string())
            .or_insert_with(|| TrustRecord {
                identity_id: identity_id.to_string(),
                ..TrustRecord::default()
            });
        record.updated_millis = record.updated_millis.max(now_millis);
        Some(record)
    }

    /// Present an identity's fingerprint + implied safety
    /// number (from identity exchange, an invite, or a LAN
    /// advertisement). Pins on first sight, gates on change,
    /// never re-pins while blocked. Does not by itself accept
    /// anyone: pair with [`Self::on_contact_accepted`].
    pub fn observe_identity(
        &mut self,
        identity_id: &str,
        fingerprint: &str,
        safety_number: &str,
        now_millis: u64,
    ) -> ObserveOutcome {
        if !fingerprint_ok(fingerprint) || !fingerprint_ok(safety_number) {
            return ObserveOutcome::RejectedInvalid;
        }
        let Some(record) = self.record_mut(identity_id, now_millis) else {
            return ObserveOutcome::RejectedInvalid;
        };
        if record.level == TrustLevel::Blocked {
            return ObserveOutcome::RejectedBlocked;
        }
        match record.pinned_fingerprint.as_deref() {
            None => {
                record.pinned_fingerprint = Some(fingerprint.to_string());
                record.safety_number = Some(safety_number.to_string());
                record.first_seen_millis = now_millis;
                ObserveOutcome::FirstSeen
            }
            Some(pinned) if pinned == fingerprint => {
                if record.level == TrustLevel::Changed {
                    // The pinned identity is back: the change
                    // alert was a rejected presentation.
                    record.level = record
                        .level_before_change
                        .take()
                        .unwrap_or(TrustLevel::Tofu);
                    record.pending_fingerprint = None;
                    record.pending_safety_number = None;
                }
                ObserveOutcome::Unchanged
            }
            Some(_) => {
                let was_verified = record.level == TrustLevel::Verified
                    || (record.level == TrustLevel::Changed
                        && record.level_before_change == Some(TrustLevel::Verified));
                if record.level != TrustLevel::Changed {
                    record.level_before_change = Some(record.level);
                }
                // Only an accepted identity gates on change;
                // a stranger/pending peer presenting new keys
                // simply re-pins (nothing was trusted yet).
                if matches!(
                    record.level_before_change,
                    Some(TrustLevel::Tofu | TrustLevel::Verified)
                ) {
                    record.level = TrustLevel::Changed;
                    record.pending_fingerprint = Some(fingerprint.to_string());
                    record.pending_safety_number = Some(safety_number.to_string());
                    ObserveOutcome::Changed { was_verified }
                } else {
                    record.pinned_fingerprint = Some(fingerprint.to_string());
                    record.safety_number = Some(safety_number.to_string());
                    record.verified_at_millis = None;
                    record.level_before_change = None;
                    ObserveOutcome::FirstSeen
                }
            }
        }
    }

    /// The contact request was accepted (either direction).
    /// Promotes `Unknown`/`Pending` to `Tofu`; never
    /// downgrades `Verified`, never overrides `Changed` or
    /// `Blocked` (accepting must not silently resolve either).
    /// Returns the resulting level.
    pub fn on_contact_accepted(&mut self, identity_id: &str, now_millis: u64) -> TrustLevel {
        let Some(record) = self.record_mut(identity_id, now_millis) else {
            return TrustLevel::Unknown;
        };
        if matches!(record.level, TrustLevel::Unknown | TrustLevel::Pending) {
            record.level = TrustLevel::Tofu;
        }
        record.level
    }

    /// A request from/to this identity is outstanding.
    /// Only moves `Unknown` to `Pending`.
    pub fn on_contact_pending(&mut self, identity_id: &str, now_millis: u64) {
        if let Some(record) = self.record_mut(identity_id, now_millis)
            && record.level == TrustLevel::Unknown
        {
            record.level = TrustLevel::Pending;
        }
    }

    /// We declined their request: back to `Unknown`, and
    /// arm both request cutoffs (see module docs).
    /// `cooldown_millis` is the local no-new-request window;
    /// pass 0 to allow an immediate genuine re-request while
    /// still discarding pre-decline replays.
    pub fn on_contact_declined(
        &mut self,
        identity_id: &str,
        now_millis: u64,
        cooldown_millis: u64,
    ) {
        if let Some(record) = self.record_mut(identity_id, now_millis) {
            if record.level == TrustLevel::Pending {
                record.level = TrustLevel::Unknown;
            }
            record.discard_requests_until_millis =
                record.discard_requests_until_millis.max(now_millis);
            record.request_cooldown_until_millis = record
                .request_cooldown_until_millis
                .max(now_millis.saturating_add(cooldown_millis));
        }
    }

    /// Block (ban) the identity from any level. Pending
    /// change state is dropped; pin, cutoffs and tombstones
    /// are kept.
    pub fn on_contact_blocked(&mut self, identity_id: &str, now_millis: u64) {
        if let Some(record) = self.record_mut(identity_id, now_millis) {
            record.level = TrustLevel::Blocked;
            record.pending_fingerprint = None;
            record.pending_safety_number = None;
            record.level_before_change = None;
            record.discard_requests_until_millis =
                record.discard_requests_until_millis.max(now_millis);
        }
    }

    /// Unblock: back to `Unknown`, but the pin, cutoffs and
    /// revoked-device tombstones survive — unblocking a
    /// person must not un-revoke their stolen device or let
    /// a pre-block request replay in. Returns false when
    /// the identity was not blocked.
    pub fn on_contact_unblocked(&mut self, identity_id: &str, now_millis: u64) -> bool {
        let Some(record) = self.record_mut(identity_id, now_millis) else {
            return false;
        };
        if record.level != TrustLevel::Blocked {
            return false;
        }
        record.level = TrustLevel::Unknown;
        record.verified_at_millis = None;
        true
    }

    /// Mark verified after the user compared the safety
    /// number out of band. Only the exact current (or, while
    /// `Changed`, pending) number verifies; a stale number
    /// from before a key change verifies nothing. Returns
    /// true when the identity is `Verified` afterwards.
    pub fn mark_verified(
        &mut self,
        identity_id: &str,
        compared_safety_number: &str,
        now_millis: u64,
    ) -> bool {
        let Some(record) = self.record_mut(identity_id, now_millis) else {
            return false;
        };
        match record.level {
            TrustLevel::Tofu if record.safety_number.as_deref() == Some(compared_safety_number) => {
                record.level = TrustLevel::Verified;
                record.verified_at_millis = Some(now_millis);
                true
            }
            TrustLevel::Changed
                if record.pending_safety_number.as_deref() == Some(compared_safety_number) =>
            {
                record.pinned_fingerprint = record.pending_fingerprint.take();
                record.safety_number = record.pending_safety_number.take();
                record.level_before_change = None;
                record.level = TrustLevel::Verified;
                record.verified_at_millis = Some(now_millis);
                true
            }
            TrustLevel::Verified => record.safety_number.as_deref() == Some(compared_safety_number),
            _ => false,
        }
    }

    /// Acknowledge a fingerprint change without comparing
    /// the safety number: the pending fingerprint becomes
    /// the pin at `Tofu` level (never back to `Verified`).
    /// Returns false when there is no change to acknowledge.
    pub fn acknowledge_change(&mut self, identity_id: &str, now_millis: u64) -> bool {
        let Some(record) = self.record_mut(identity_id, now_millis) else {
            return false;
        };
        if record.level != TrustLevel::Changed || record.pending_fingerprint.is_none() {
            return false;
        }
        record.pinned_fingerprint = record.pending_fingerprint.take();
        record.safety_number = record.pending_safety_number.take();
        record.level_before_change = None;
        record.verified_at_millis = None;
        record.level = TrustLevel::Tofu;
        true
    }

    /// Decide whether an incoming trust/contact request may
    /// be shown. `device_id` is the authenticated sending
    /// device when known; `sender_created_millis` is the
    /// timestamp embedded in the request.
    #[must_use]
    pub fn admit_trust_request(
        &self,
        identity_id: &str,
        device_id: Option<&str>,
        sender_created_millis: u64,
        now_millis: u64,
    ) -> RequestAdmission {
        let Some(record) = self.records.get(identity_id) else {
            return RequestAdmission::Admit;
        };
        match record.level {
            TrustLevel::Blocked => {
                return RequestAdmission::Discard(DiscardReason::Blocked);
            }
            TrustLevel::Tofu | TrustLevel::Verified => {
                return RequestAdmission::Discard(DiscardReason::AlreadyAccepted);
            }
            TrustLevel::Changed => {
                return RequestAdmission::Discard(DiscardReason::IdentityChanged);
            }
            TrustLevel::Unknown | TrustLevel::Pending => {}
        }
        if let Some(device_id) = device_id
            && record.revoked_devices.contains_key(device_id)
        {
            return RequestAdmission::Discard(DiscardReason::RevokedDevice);
        }
        if now_millis < record.request_cooldown_until_millis {
            return RequestAdmission::Discard(DiscardReason::Cooldown);
        }
        let effective_created = sender_created_millis
            .min(now_millis.saturating_add(TRUST_REQUEST_MAX_FUTURE_SKEW_MILLIS));
        if effective_created <= record.discard_requests_until_millis
            && record.discard_requests_until_millis > 0
        {
            return RequestAdmission::Discard(DiscardReason::DiscardedByCutoff);
        }
        RequestAdmission::Admit
    }

    /// Apply an identity-signed device list (signature
    /// already verified by the caller). Disappearing devices
    /// become tombstones; tombstoned devices signed back in
    /// at a higher sequence are re-authorised.
    pub fn apply_device_list(
        &mut self,
        identity_id: &str,
        seq: u64,
        device_ids: &[String],
        now_millis: u64,
    ) -> DeviceListOutcome {
        if device_ids.is_empty() || device_ids.iter().any(|d| !id_ok(d)) {
            return DeviceListOutcome::RejectedInvalid;
        }
        let Some(record) = self.record_mut(identity_id, now_millis) else {
            return DeviceListOutcome::RejectedInvalid;
        };
        if seq <= record.device_list_seq {
            return DeviceListOutcome::Stale;
        }
        let next: BTreeSet<String> = device_ids.iter().cloned().collect();
        let revoked: Vec<String> = record
            .authorized_devices
            .difference(&next)
            .cloned()
            .collect();
        for device_id in &revoked {
            record.revoked_devices.insert(
                device_id.clone(),
                RevokedDevice {
                    seq,
                    revoked_at_millis: now_millis,
                },
            );
        }
        let mut reauthorized = Vec::new();
        for device_id in &next {
            if record.revoked_devices.remove(device_id).is_some() {
                reauthorized.push(device_id.clone());
            }
        }
        // Bound tombstones: drop the lowest-sequence ones.
        while record.revoked_devices.len() > MAX_REVOKED_DEVICES_PER_IDENTITY {
            let oldest = record
                .revoked_devices
                .iter()
                .min_by_key(|(_, r)| r.seq)
                .map(|(id, _)| id.clone());
            match oldest {
                Some(id) => {
                    record.revoked_devices.remove(&id);
                }
                None => break,
            }
        }
        record.authorized_devices = next;
        record.device_list_seq = seq;
        DeviceListOutcome::Applied {
            revoked,
            reauthorized,
        }
    }

    /// Whether `device_id` may act for `identity_id`.
    #[must_use]
    pub fn device_decision(&self, identity_id: &str, device_id: &str) -> DeviceDecision {
        let Some(record) = self.records.get(identity_id) else {
            return DeviceDecision::UnknownIdentity;
        };
        if record.level == TrustLevel::Blocked {
            return DeviceDecision::BlockedIdentity;
        }
        if let Some(revoked) = record.revoked_devices.get(device_id) {
            return DeviceDecision::Revoked { seq: revoked.seq };
        }
        if record.authorized_devices.contains(device_id) {
            return DeviceDecision::Authorized;
        }
        // No list seen yet: the identity endpoint itself is
        // the legacy single device; any other device is
        // unknown until a signed list authorises it.
        if record.authorized_devices.is_empty() && device_id == identity_id {
            return DeviceDecision::Authorized;
        }
        DeviceDecision::UnknownDevice
    }

    /// Merge a record synced from an own linked device.
    /// Revocations union, cutoffs take the max, the device
    /// list with the higher sequence wins, and a pinned-
    /// fingerprint conflict demotes an accepted identity to
    /// `Changed` instead of picking a winner. Otherwise the
    /// newer record wins, with severity breaking ties so a
    /// race cannot unban. `now_millis` clamps a far-future
    /// synced timestamp so it cannot win forever. Returns
    /// true when local state changed.
    pub fn merge_record(&mut self, mut other: TrustRecord, now_millis: u64) -> bool {
        if !id_ok(&other.identity_id) {
            return false;
        }
        other.updated_millis = other.updated_millis.min(now_millis);
        let Some(local) = self.record_mut(&other.identity_id.clone(), 0) else {
            return false;
        };
        let before = local.clone();

        // Facts that only ever accumulate, whichever side is
        // newer: bans-by-tombstone and request cutoffs must
        // not be lost to a stale sync.
        for (device_id, revoked) in &other.revoked_devices {
            let entry = local
                .revoked_devices
                .entry(device_id.clone())
                .or_insert(*revoked);
            if revoked.seq > entry.seq {
                *entry = *revoked;
            }
        }
        local.discard_requests_until_millis = local
            .discard_requests_until_millis
            .max(other.discard_requests_until_millis);
        local.request_cooldown_until_millis = local
            .request_cooldown_until_millis
            .max(other.request_cooldown_until_millis);
        if other.device_list_seq > local.device_list_seq {
            local.device_list_seq = other.device_list_seq;
            local
                .authorized_devices
                .clone_from(&other.authorized_devices);
            // Devices the newer list authorises are not
            // revoked, even if an older tombstone says so.
            local
                .revoked_devices
                .retain(|id, _| !local.authorized_devices.contains(id));
        }

        let fingerprint_conflict = match (
            local.pinned_fingerprint.as_deref(),
            other.pinned_fingerprint.as_deref(),
        ) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        };
        let other_wins = other.updated_millis > local.updated_millis
            || (other.updated_millis == local.updated_millis
                && other.level.severity() > local.level.severity());
        if other_wins {
            local.level = other.level;
            local
                .pinned_fingerprint
                .clone_from(&other.pinned_fingerprint);
            local.safety_number.clone_from(&other.safety_number);
            local
                .pending_fingerprint
                .clone_from(&other.pending_fingerprint);
            local
                .pending_safety_number
                .clone_from(&other.pending_safety_number);
            local.level_before_change = other.level_before_change;
            local.verified_at_millis = other.verified_at_millis;
            if local.first_seen_millis == 0 {
                local.first_seen_millis = other.first_seen_millis;
            }
            local.updated_millis = other.updated_millis;
        } else if local.pinned_fingerprint.is_none() && other.pinned_fingerprint.is_some() {
            local
                .pinned_fingerprint
                .clone_from(&other.pinned_fingerprint);
            local.safety_number.clone_from(&other.safety_number);
            local.first_seen_millis = other.first_seen_millis;
        }
        if fingerprint_conflict && matches!(local.level, TrustLevel::Tofu | TrustLevel::Verified) {
            // Two own devices pinned different keys for an
            // accepted contact: gate until the user decides,
            // whichever copy won the timestamp race.
            local.level_before_change = Some(local.level);
            local.level = TrustLevel::Changed;
            local.verified_at_millis = None;
            if local.pending_fingerprint.is_none() {
                let (fp, safety) = if other_wins {
                    (
                        before.pinned_fingerprint.clone(),
                        before.safety_number.clone(),
                    )
                } else {
                    (
                        other.pinned_fingerprint.clone(),
                        other.safety_number.clone(),
                    )
                };
                local.pending_fingerprint = fp;
                local.pending_safety_number = safety;
            }
        }
        *local != before
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepted_verified(book: &mut TrustBook) {
        assert_eq!(
            book.observe_identity("bob", "fp1", "11111", 100),
            ObserveOutcome::FirstSeen
        );
        book.on_contact_pending("bob", 110);
        assert_eq!(book.level("bob"), TrustLevel::Pending);
        assert!(!book.can_message("bob"));
        assert_eq!(book.on_contact_accepted("bob", 120), TrustLevel::Tofu);
        assert!(book.can_message("bob"), "accept is enough at TOFU");
        assert!(book.mark_verified("bob", "11111", 130));
        assert_eq!(book.level("bob"), TrustLevel::Verified);
    }

    #[test]
    fn tofu_then_verified_and_stale_number_verifies_nothing() {
        let mut book = TrustBook::new();
        accepted_verified(&mut book);
        assert!(!book.mark_verified("bob", "99999", 140));
        assert_eq!(book.level("bob"), TrustLevel::Verified);
        // Re-accept never downgrades verified.
        assert_eq!(book.on_contact_accepted("bob", 150), TrustLevel::Verified);
    }

    #[test]
    fn identity_change_gates_until_reverified_or_acknowledged() {
        let mut book = TrustBook::new();
        accepted_verified(&mut book);
        assert_eq!(
            book.observe_identity("bob", "fp2", "22222", 200),
            ObserveOutcome::Changed { was_verified: true }
        );
        assert_eq!(book.level("bob"), TrustLevel::Changed);
        assert!(!book.can_message("bob"));
        assert!(!book.level("bob").permits_call());
        // Old safety number verifies nothing now.
        assert!(!book.mark_verified("bob", "11111", 210));
        // Accepting again must not silently resolve it.
        assert_eq!(book.on_contact_accepted("bob", 220), TrustLevel::Changed);
        // Comparing the new number re-verifies and re-pins.
        assert!(book.mark_verified("bob", "22222", 230));
        assert_eq!(book.level("bob"), TrustLevel::Verified);
        assert_eq!(
            book.get("bob").unwrap().pinned_fingerprint.as_deref(),
            Some("fp2")
        );
        // A later change acknowledged without comparison
        // demotes to TOFU, never back to Verified.
        book.observe_identity("bob", "fp3", "33333", 240);
        assert!(book.acknowledge_change("bob", 250));
        assert_eq!(book.level("bob"), TrustLevel::Tofu);
        assert!(book.can_message("bob"));
    }

    #[test]
    fn pinned_identity_reappearing_resolves_change_alert() {
        let mut book = TrustBook::new();
        accepted_verified(&mut book);
        book.observe_identity("bob", "fp-evil", "66666", 200);
        assert_eq!(book.level("bob"), TrustLevel::Changed);
        assert_eq!(
            book.observe_identity("bob", "fp1", "11111", 210),
            ObserveOutcome::Unchanged
        );
        assert_eq!(book.level("bob"), TrustLevel::Verified);
    }

    #[test]
    fn blocked_identity_cannot_repin_and_unblock_keeps_pin() {
        let mut book = TrustBook::new();
        accepted_verified(&mut book);
        book.on_contact_blocked("bob", 200);
        assert_eq!(
            book.observe_identity("bob", "fp-evil", "66666", 210),
            ObserveOutcome::RejectedBlocked
        );
        assert_eq!(
            book.admit_trust_request("bob", None, 300, 300),
            RequestAdmission::Discard(DiscardReason::Blocked)
        );
        assert!(book.on_contact_unblocked("bob", 400));
        assert_eq!(book.level("bob"), TrustLevel::Unknown);
        assert_eq!(
            book.get("bob").unwrap().pinned_fingerprint.as_deref(),
            Some("fp1"),
            "unblock keeps the pin"
        );
        // A pre-block request replay is still discarded.
        assert_eq!(
            book.admit_trust_request("bob", None, 150, 500),
            RequestAdmission::Discard(DiscardReason::DiscardedByCutoff)
        );
    }

    #[test]
    fn decline_cutoff_and_cooldown_stop_replays_not_rerequests() {
        let mut book = TrustBook::new();
        book.on_contact_pending("bob", 100);
        book.on_contact_declined("bob", 200, 1_000);
        // Delayed pre-decline request (fresh id, old stamp).
        assert_eq!(
            book.admit_trust_request("bob", None, 150, 5_000),
            RequestAdmission::Discard(DiscardReason::DiscardedByCutoff)
        );
        // Future-dated sender clock cannot jump the cooldown.
        assert_eq!(
            book.admit_trust_request("bob", None, 999_999, 500),
            RequestAdmission::Discard(DiscardReason::Cooldown)
        );
        // Genuine re-request after both pass is admitted.
        assert_eq!(
            book.admit_trust_request("bob", None, 2_000, 2_000),
            RequestAdmission::Admit
        );
        // Strangers with no record are admitted.
        assert_eq!(
            book.admit_trust_request("carol", None, 2_000, 2_000),
            RequestAdmission::Admit
        );
    }

    #[test]
    fn revoked_device_tombstone_survives_replay_and_needs_resigning() {
        let mut book = TrustBook::new();
        book.on_contact_accepted("bob", 100);
        let list = |ids: &[&str]| ids.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(matches!(
            book.apply_device_list("bob", 1, &list(&["phone", "tablet"]), 110),
            DeviceListOutcome::Applied { .. }
        ));
        assert_eq!(
            book.device_decision("bob", "tablet"),
            DeviceDecision::Authorized
        );
        let outcome = book.apply_device_list("bob", 2, &list(&["phone"]), 120);
        assert_eq!(
            outcome,
            DeviceListOutcome::Applied {
                revoked: vec!["tablet".to_string()],
                reauthorized: vec![],
            }
        );
        assert_eq!(
            book.device_decision("bob", "tablet"),
            DeviceDecision::Revoked { seq: 2 }
        );
        // Replaying the pre-revocation list resurrects nothing.
        assert_eq!(
            book.apply_device_list("bob", 1, &list(&["phone", "tablet"]), 130),
            DeviceListOutcome::Stale
        );
        assert_eq!(
            book.device_decision("bob", "tablet"),
            DeviceDecision::Revoked { seq: 2 }
        );
        // A never-listed device fails closed; a request from
        // the revoked device is discarded.
        assert_eq!(
            book.device_decision("bob", "laptop"),
            DeviceDecision::UnknownDevice
        );
        book.on_contact_blocked("bob", 140);
        book.on_contact_unblocked("bob", 150);
        assert_eq!(
            book.admit_trust_request("bob", Some("tablet"), 10_000, 10_000),
            RequestAdmission::Discard(DiscardReason::RevokedDevice),
            "unblock does not un-revoke"
        );
        // Owner explicitly signing it back in at a higher
        // sequence is the only way back.
        let outcome = book.apply_device_list("bob", 3, &list(&["phone", "tablet"]), 160);
        assert_eq!(
            outcome,
            DeviceListOutcome::Applied {
                revoked: vec![],
                reauthorized: vec!["tablet".to_string()],
            }
        );
        assert_eq!(
            book.device_decision("bob", "tablet"),
            DeviceDecision::Authorized
        );
    }

    #[test]
    fn legacy_single_device_and_unknown_identity() {
        let mut book = TrustBook::new();
        assert_eq!(
            book.device_decision("bob", "bob"),
            DeviceDecision::UnknownIdentity
        );
        book.on_contact_accepted("bob", 100);
        assert_eq!(
            book.device_decision("bob", "bob"),
            DeviceDecision::Authorized
        );
        assert_eq!(
            book.device_decision("bob", "other"),
            DeviceDecision::UnknownDevice
        );
    }

    #[test]
    fn merge_unions_revocations_and_conflict_demotes_to_changed() {
        let mut phone = TrustBook::new();
        accepted_verified(&mut phone);
        phone.apply_device_list("bob", 2, &["phone".to_string()], 200);
        // Tablet copy: older, still TOFU on a different pin,
        // with its own revocation + cutoff facts.
        let mut tablet = TrustBook::new();
        tablet.observe_identity("bob", "fp-other", "99999", 100);
        tablet.on_contact_accepted("bob", 110);
        tablet.apply_device_list(
            "bob",
            1,
            &["phone".to_string(), "old-tablet".to_string()],
            120,
        );
        tablet.on_contact_declined("bob", 130, 0);
        let mut synced = tablet.get("bob").unwrap().clone();
        synced.revoked_devices.insert(
            "stolen".to_string(),
            RevokedDevice {
                seq: 1,
                revoked_at_millis: 125,
            },
        );
        assert!(phone.merge_record(synced, 300));
        let record = phone.get("bob").unwrap();
        assert_eq!(record.level, TrustLevel::Changed);
        assert!(record.revoked_devices.contains_key("stolen"));
        assert_eq!(record.discard_requests_until_millis, 130);
        assert_eq!(record.device_list_seq, 2, "newer device list wins");
        assert!(!phone.can_message("bob"));
    }

    #[test]
    fn merge_blocked_wins_tie_and_future_timestamp_is_clamped() {
        let mut book = TrustBook::new();
        accepted_verified(&mut book);
        let mut other = book.get("bob").unwrap().clone();
        other.level = TrustLevel::Blocked;
        other.updated_millis = u64::MAX;
        assert!(book.merge_record(other, 500));
        assert_eq!(book.level("bob"), TrustLevel::Blocked);
        assert_eq!(book.get("bob").unwrap().updated_millis, 500);
    }

    #[test]
    fn book_round_trips_as_json() {
        let mut book = TrustBook::new();
        accepted_verified(&mut book);
        book.apply_device_list("bob", 1, &["phone".to_string()], 200);
        let json = serde_json::to_string(&book).unwrap();
        let back: TrustBook = serde_json::from_str(&json).unwrap();
        assert_eq!(back, book);
    }
}
