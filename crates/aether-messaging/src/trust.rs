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

use aether_crypto::Identity;
use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};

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
// slice4: device credential validity window. A linked device
// credential is primary-signed for a bounded window; the
// primary re-signs (renews) inside the renewal window, so a
// device the primary never renews stops being authorised
// even if nobody explicitly revokes it.
/** Default device credential lifetime (30 days). */
pub const DEVICE_CREDENTIAL_TTL_MILLIS: u64 = 30 * 24 * 60 * 60 * 1_000;
/** Renew when this much (or less) of the window remains. */
pub const DEVICE_CREDENTIAL_RENEWAL_WINDOW_MILLIS: u64 = 7 * 24 * 60 * 60 * 1_000;
/** Hard cap on one credential window (anti forever-credential). */
pub const DEVICE_CREDENTIAL_MAX_TTL_MILLIS: u64 = 90 * 24 * 60 * 60 * 1_000;
/** Clock skew tolerated on credential issue time. */
pub const DEVICE_CREDENTIAL_MAX_SKEW_MILLIS: u64 = 5 * 60 * 1_000;
/// Most locally banned devices kept per identity.
pub const MAX_BANNED_DEVICES_PER_IDENTITY: usize = 256;
/// slice4: most authorised devices kept per identity
/// (matches the membership-record bound).
pub const MAX_AUTHORIZED_DEVICES_PER_IDENTITY: usize = 64;
/// slice4: most credential windows kept per identity.
pub const MAX_DEVICE_CREDENTIALS_PER_IDENTITY: usize = 64;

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

    /// Stable machine code (UI rows / logs, never localised).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Pending => "pending",
            Self::Tofu => "tofu",
            Self::Verified => "verified",
            Self::Changed => "changed",
            Self::Blocked => "blocked",
        }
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
    /// Clear tombstone for the request cutoffs: a cutoff
    /// armed before this stamp is dead, so a stale
    /// own-device sync cannot resurrect it after an
    /// explicit unblock/delete fresh start.
    #[serde(default)]
    pub request_cutoffs_cleared_millis: u64,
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
    // slice4: contact merge CRDT stamps. Added/removed are
    // independent max-merge stamps; removed > added is a
    // tombstone (contact deleted on an own device) that a
    // stale sync cannot resurrect, while a genuinely later
    // re-add (added > removed) revives it.
    /// Unix millis the contact was (last) added/accepted.
    #[serde(default)]
    pub contact_added_millis: u64,
    /// Unix millis the contact was removed (tombstone stamp).
    #[serde(default)]
    pub contact_removed_millis: u64,
    /// Locally banned devices of this identity: device id ->
    /// ban time. Device-level ban, distinct from identity
    /// block and from owner revocation: frames from a banned
    /// device drop at inbound start even if the identity is
    /// accepted and the device is still in its signed list.
    #[serde(default)]
    pub banned_devices: BTreeMap<String, u64>,
    /// slice4: unban tombstones, device id -> unban time.
    /// Without this a stale own-device sync carrying the
    /// old ban resurrects it after an unban (ban union had
    /// no removal stamp). Effective ban = ban stamp newer
    /// than the unban stamp (tie fails closed to banned).
    #[serde(default)]
    pub unbanned_devices: BTreeMap<String, u64>,
    /// Verified device credential windows by device id.
    #[serde(default)]
    pub device_credentials: BTreeMap<String, DeviceCredentialWindow>,
    /// Highest standalone revocation-list sequence applied.
    /// slice4 R1 P1-4: dedicated monotonic sequence, persisted
    /// here, independent of the device-list sequence — a
    /// device-list bump never makes a revocation list stale
    /// and vice versa.
    #[serde(default)]
    pub revocation_seq: u64,
    /// Content hash of the list at `revocation_seq`, so a
    /// same-sequence list with different content (equivocation
    /// / replay splice) is rejected, not applied.
    #[serde(default)]
    pub revocation_content_hash: String,
}

/// Validity window of a verified device credential.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceCredentialWindow {
    /// Issue time, Unix millis.
    pub issued_millis: u64,
    /// Expiry time, Unix millis (exclusive).
    pub expires_millis: u64,
    /// Device-list sequence the credential was issued under.
    pub seq: u64,
}

/// Primary-signed device credential: the identity authorises
/// `device_id` (with its own identity fingerprint) for a
/// bounded window. Renewal is a fresh primary signature with
/// a later window; there is no self-renewal.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceCredential {
    /// Identity fingerprint (64 hex) of the primary.
    pub identity_fingerprint: String,
    /// Authorised device endpoint id.
    pub device_id: String,
    /// The device's own identity fingerprint (64 hex or empty).
    #[serde(default)]
    pub device_fingerprint: String,
    /// Issue time, Unix millis.
    pub issued_millis: u64,
    /// Expiry time, Unix millis (exclusive).
    pub expires_millis: u64,
    /// Device-list sequence at issue.
    pub seq: u64,
    /// Hybrid signature (hex) over the canonical bytes.
    pub signature_hex: String,
}

/// Where a credential stands at a moment in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialStatus {
    /// Inside the window, renewal not yet due.
    Valid,
    /// Inside the window but renewal is due.
    RenewalDue,
    /// Window has ended: device no longer authorised.
    Expired,
    /// Issue time is beyond tolerated future skew.
    NotYetValid,
    /// Window itself is insane (empty / over the cap).
    InvalidWindow,
}

const DEVICE_CREDENTIAL_DOMAIN: &[u8] = b"aether device credential v1";

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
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

impl DeviceCredential {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = DEVICE_CREDENTIAL_DOMAIN.to_vec();
        for field in [
            self.identity_fingerprint.as_str(),
            self.device_id.as_str(),
            self.device_fingerprint.as_str(),
        ] {
            out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend_from_slice(field.as_bytes());
        }
        out.extend_from_slice(&self.issued_millis.to_be_bytes());
        out.extend_from_slice(&self.expires_millis.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out
    }

    /// Issue (primary signs) a credential for `device_id`
    /// with the default validity window. `None` on bad ids.
    #[must_use]
    pub fn issue(
        primary: &Identity,
        device_id: &str,
        device_fingerprint: &str,
        seq: u64,
        now_millis: u64,
    ) -> Option<Self> {
        Self::issue_with_ttl(
            primary,
            device_id,
            device_fingerprint,
            seq,
            now_millis,
            DEVICE_CREDENTIAL_TTL_MILLIS,
        )
    }

    /// Issue with an explicit TTL (capped at the hard max).
    #[must_use]
    pub fn issue_with_ttl(
        primary: &Identity,
        device_id: &str,
        device_fingerprint: &str,
        seq: u64,
        now_millis: u64,
        ttl_millis: u64,
    ) -> Option<Self> {
        if !id_ok(device_id)
            || ttl_millis == 0
            || ttl_millis > DEVICE_CREDENTIAL_MAX_TTL_MILLIS
            || !(device_fingerprint.is_empty()
                || (device_fingerprint.len() == 64
                    && device_fingerprint.bytes().all(|b| b.is_ascii_hexdigit())))
        {
            return None;
        }
        let mut credential = Self {
            identity_fingerprint: primary.fingerprint(),
            device_id: device_id.to_string(),
            device_fingerprint: device_fingerprint.to_ascii_lowercase(),
            issued_millis: now_millis,
            expires_millis: now_millis.saturating_add(ttl_millis),
            seq,
            signature_hex: String::new(),
        };
        credential.signature_hex =
            hex_encode(&primary.sign(&credential.signing_bytes()).to_bytes());
        Some(credential)
    }

    /// Primary re-sign renewal: same device, fresh window,
    /// sequence never goes backwards. Only the identity that
    /// issued the credential can renew it — checked against
    /// the signing identity's fingerprint, so a secondary
    /// device holding a different identity cannot self-renew.
    #[must_use]
    pub fn renew(&self, primary: &Identity, seq: u64, now_millis: u64) -> Option<Self> {
        if primary.fingerprint() != self.identity_fingerprint {
            return None;
        }
        Self::issue(
            primary,
            &self.device_id,
            &self.device_fingerprint,
            seq.max(self.seq),
            now_millis,
        )
    }

    /// Verify signature + window sanity against the primary
    /// identity key and expected fingerprint.
    #[must_use]
    pub fn verify(&self, public: &HybridVerifyingKey, expected_fingerprint: &str) -> bool {
        if self.identity_fingerprint != expected_fingerprint.to_ascii_lowercase()
            || !id_ok(&self.device_id)
            || self.expires_millis <= self.issued_millis
            || self.expires_millis - self.issued_millis > DEVICE_CREDENTIAL_MAX_TTL_MILLIS
        {
            return false;
        }
        let Some(bytes) = hex_decode(&self.signature_hex) else {
            return false;
        };
        let Ok(signature) = HybridSignature::from_bytes(&bytes) else {
            return false;
        };
        HybridSigningKeypair::verify(public, &self.signing_bytes(), &signature).is_ok()
    }

    /// Window status at `now_millis` (signature aside).
    #[must_use]
    pub fn status(&self, now_millis: u64) -> CredentialStatus {
        credential_status(self.issued_millis, self.expires_millis, now_millis)
    }

    /// The stored window form.
    #[must_use]
    pub const fn window(&self) -> DeviceCredentialWindow {
        DeviceCredentialWindow {
            issued_millis: self.issued_millis,
            expires_millis: self.expires_millis,
            seq: self.seq,
        }
    }
}

/// Window status for raw issued/expires stamps.
#[must_use]
pub fn credential_status(
    issued_millis: u64,
    expires_millis: u64,
    now_millis: u64,
) -> CredentialStatus {
    if expires_millis <= issued_millis
        || expires_millis - issued_millis > DEVICE_CREDENTIAL_MAX_TTL_MILLIS
    {
        return CredentialStatus::InvalidWindow;
    }
    if issued_millis > now_millis.saturating_add(DEVICE_CREDENTIAL_MAX_SKEW_MILLIS) {
        return CredentialStatus::NotYetValid;
    }
    if now_millis >= expires_millis {
        return CredentialStatus::Expired;
    }
    if expires_millis - now_millis <= DEVICE_CREDENTIAL_RENEWAL_WINDOW_MILLIS {
        return CredentialStatus::RenewalDue;
    }
    CredentialStatus::Valid
}

/// Canonical content hash of a revocation entry set
/// (sorted `device_id \0 revoked_at` pairs, BLAKE3 hex).
/// Shared by the trust book (same-seq equivocation check)
/// and the app publish path (change detection / seq bump).
#[must_use]
pub fn revocation_content_hash(revoked: &[(String, u64)]) -> String {
    let mut sorted: Vec<&(String, u64)> = revoked.iter().collect();
    sorted.sort();
    sorted.dedup();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aether revocation content v1");
    for (device_id, revoked_at) in sorted {
        hasher.update(device_id.as_bytes());
        hasher.update(&[0]);
        hasher.update(&revoked_at.to_be_bytes());
    }
    hasher.finalize().to_hex().to_string()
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
    /// slice4: sending secondary device's primary-signed
    /// credential window has ended; the primary must
    /// re-sign before it may act again.
    CredentialExpired,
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
    // slice4:
    /// Locally banned device (identity itself may be fine).
    BannedDevice,
    /// Credential window ended / not yet valid: the primary
    /// must re-sign before this device acts again.
    CredentialExpired,
}

/// What applying a standalone revocation list did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevocationOutcome {
    /// Applied; devices newly tombstoned by this list.
    Applied {
        /// Newly revoked device ids.
        revoked: Vec<String>,
    },
    /// Sequence not newer than the one held: replay, ignored.
    Stale,
    /// Bad ids, or a new identity while the book is full.
    RejectedInvalid,
}

/// Group-member identity gate verdict (slice4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupMemberGate {
    /// May post / receive group fan-out.
    Allow,
    /// Identity changed and not yet re-verified/acknowledged:
    /// group frames to/from this member gate shut exactly
    /// like 1:1 — a group must not be the bypass around a
    /// safety-number change.
    BlockedIdentityChanged,
    /// Identity blocked locally.
    BlockedIdentity,
    /// Sending device banned/revoked/credential-expired.
    BlockedDevice,
}

/// Own-device trust sync snapshot (slice4): the whole book's
/// records, merged record-by-record on receipt. This is the
/// trust sync domain payload; transport is the own-device
/// ratchet, never a server.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustSyncSnapshot {
    /// When the snapshot was built, Unix millis.
    pub version_millis: u64,
    /// Every trust record held by the sender.
    pub records: Vec<TrustRecord>,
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

/// slice4: invariant repair for one record. Conflicts are
/// resolved toward the safer state, never by dropping the
/// alarming fact: revoked/banned beats authorised, a removal
/// tombstone beats a permitting level, pending-change state
/// only lives while `Changed`, verified stamps only while
/// `Verified`, and bounds are re-imposed on hostile/merged
/// input.
/// Stamp superseding an existing fact even in same ms.
fn superseding_stamp(now_millis: u64, superseded_millis: u64) -> u64 {
    if superseded_millis == 0 {
        now_millis
    } else {
        now_millis.max(superseded_millis.saturating_add(1))
    }
}

fn effective_banned(record: &TrustRecord, device_id: &str) -> bool {
    // slice4: ban vs unban tombstone stamps; tie fails
    // closed (a same-millis merge race must not unban).
    record
        .banned_devices
        .get(device_id)
        .is_some_and(|banned_at| {
            *banned_at >= record.unbanned_devices.get(device_id).copied().unwrap_or(0)
        })
}

#[expect(clippy::too_many_lines)]
fn repair_record(record: &mut TrustRecord) {
    // slice4: validate every device key / window first —
    // merged or loaded records are untrusted input, and an
    // empty/oversized tombstone key poisons anywhere-scans
    // and published lists alike.
    record.revoked_devices.retain(|id, _| id_ok(id));
    record.banned_devices.retain(|id, _| id_ok(id));
    record.unbanned_devices.retain(|id, _| id_ok(id));
    record.authorized_devices.retain(|id| id_ok(id));
    record.device_credentials.retain(|id, window| {
        id_ok(id)
            && window.expires_millis > window.issued_millis
            && window.expires_millis - window.issued_millis <= DEVICE_CREDENTIAL_MAX_TTL_MILLIS
    });
    if record
        .pinned_fingerprint
        .as_deref()
        .is_some_and(|fp| !fingerprint_ok(fp))
    {
        record.pinned_fingerprint = None;
    }
    if record
        .pending_fingerprint
        .as_deref()
        .is_some_and(|fp| !fingerprint_ok(fp))
    {
        record.pending_fingerprint = None;
        record.pending_safety_number = None;
    }
    // slice4: an unban tombstone at/after the ban removes
    // the effective ban; the tombstone itself is kept so a
    // stale sync cannot resurrect the ban.
    let unbanned: Vec<String> = record
        .banned_devices
        .keys()
        .filter(|id| !effective_banned(record, id))
        .cloned()
        .collect();
    for id in unbanned {
        record.banned_devices.remove(&id);
    }
    if record.request_cutoffs_cleared_millis > record.discard_requests_until_millis {
        record.discard_requests_until_millis = 0;
        record.request_cooldown_until_millis = 0;
    }
    record
        .authorized_devices
        .retain(|id| !record.revoked_devices.contains_key(id));
    let banned_authorized: Vec<String> = record
        .authorized_devices
        .iter()
        .filter(|id| effective_banned(record, id))
        .cloned()
        .collect();
    for id in banned_authorized {
        record.authorized_devices.remove(&id);
    }
    record
        .device_credentials
        .retain(|id, _| !record.revoked_devices.contains_key(id));
    while record.authorized_devices.len() > MAX_AUTHORIZED_DEVICES_PER_IDENTITY {
        let Some(last) = record.authorized_devices.iter().next_back().cloned() else {
            break;
        };
        record.authorized_devices.remove(&last);
    }
    while record.device_credentials.len() > MAX_DEVICE_CREDENTIALS_PER_IDENTITY {
        let Some(last) = record.device_credentials.keys().next_back().cloned() else {
            break;
        };
        record.device_credentials.remove(&last);
    }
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
    while record.banned_devices.len() > MAX_BANNED_DEVICES_PER_IDENTITY {
        let oldest = record
            .banned_devices
            .iter()
            .min_by_key(|(_, at)| **at)
            .map(|(id, _)| id.clone());
        match oldest {
            Some(id) => {
                record.banned_devices.remove(&id);
            }
            None => break,
        }
    }
    while record.unbanned_devices.len() > MAX_BANNED_DEVICES_PER_IDENTITY {
        let oldest = record
            .unbanned_devices
            .iter()
            .min_by_key(|(_, at)| **at)
            .map(|(id, _)| id.clone());
        match oldest {
            Some(id) => {
                record.unbanned_devices.remove(&id);
            }
            None => break,
        }
    }
    if record.contact_removed_millis > record.contact_added_millis
        && record.contact_removed_millis > 0
        && record.level.permits_message()
    {
        // Tombstoned contact: not messageable until a newer
        // re-add. Blocked/Changed facts are kept as-is.
        record.level = TrustLevel::Unknown;
        record.verified_at_millis = None;
    }
    if record.level != TrustLevel::Changed {
        record.pending_fingerprint = None;
        record.pending_safety_number = None;
        record.level_before_change = None;
    }
    if record.level != TrustLevel::Verified {
        record.verified_at_millis = None;
    }
    if record.pinned_fingerprint.is_none() {
        record.safety_number = None;
        record.verified_at_millis = None;
        if record.level == TrustLevel::Verified {
            record.level = TrustLevel::Tofu;
        }
    }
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

    /// All records (slice2: the app's inbound trust
    /// snapshot marks blocked identities and revoked /
    /// banned devices Banned at accept).
    pub fn records(&self) -> impl Iterator<Item = &TrustRecord> {
        self.records.values()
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
        // slice4: accept is a contact-add stamp for the
        // merge CRDT (a later removal tombstone still wins
        // by its own newer stamp).
        if record.level.permits_message() {
            record.contact_added_millis = record
                .contact_added_millis
                .max(superseding_stamp(now_millis, record.contact_removed_millis));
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
            let discard = superseding_stamp(now_millis, record.request_cutoffs_cleared_millis);
            record.discard_requests_until_millis =
                record.discard_requests_until_millis.max(discard);
            record.request_cooldown_until_millis = record
                .request_cooldown_until_millis
                .max(discard.saturating_add(cooldown_millis));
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
            let discard = superseding_stamp(now_millis, record.request_cutoffs_cleared_millis);
            record.discard_requests_until_millis =
                record.discard_requests_until_millis.max(discard);
        }
    }

    /// Unblock: back to `Unknown`; pin and revoked-device
    /// tombstones survive (unblocking a person must not
    /// un-revoke their stolen device), but the request
    /// cutoffs clear — explicit unblock is a fresh start,
    /// and keeping the sender-time cutoff permanently
    /// discarded the still-pending sender's retransmits
    /// (they never learn of the block). Returns false when
    /// the identity was not blocked.
    pub fn on_contact_unblocked(&mut self, identity_id: &str, now_millis: u64) -> bool {
        let Some(record) = self.record_mut(identity_id, now_millis) else {
            return false;
        };
        // Clear cutoffs at any level: delete-while-declined
        // and sibling-key records may carry armed cutoffs
        // without Blocked level, and explicit unblock /
        // delete is the fresh-start signal for all of them.
        let was_blocked = record.level == TrustLevel::Blocked;
        if was_blocked {
            record.level = TrustLevel::Unknown;
            record.verified_at_millis = None;
        }
        let cleared =
            record.discard_requests_until_millis != 0 || record.request_cooldown_until_millis != 0;
        record.request_cutoffs_cleared_millis = record.request_cutoffs_cleared_millis.max(
            superseding_stamp(now_millis, record.discard_requests_until_millis),
        );
        record.discard_requests_until_millis = 0;
        record.request_cooldown_until_millis = 0;
        was_blocked || cleared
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

    /// urgent-rx-p15: whether `device_id` is owner-revoked
    /// or locally banned under *any* identity's record.
    /// A revoked device drops out of the signed-list alias
    /// map, so callers can no longer canonicalise it to its
    /// owner identity — it presents as itself, and a lookup
    /// keyed by the presented identity misses the tombstone
    /// stored under the owner. Device ids are globally
    /// unique endpoint ids, so scanning every record is
    /// exact, not heuristic. Re-authorisation (higher-seq
    /// signed list) removes the revoked tombstone and
    /// unban removes the ban, so neither false-positives.
    #[must_use]
    pub fn device_revoked_anywhere(&self, device_id: &str) -> bool {
        self.records.values().any(|record| {
            record.revoked_devices.contains_key(device_id) || effective_banned(record, device_id)
        })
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
        // urgent-rx-p15: revoked/banned-device tombstones
        // outrank every level outcome — including
        // AlreadyAccepted, which callers treat as a
        // pass-through, and the no-record Admit below (the
        // alias-gone revoked device presents as an unknown
        // identity). Check both the presented identity
        // (canonical == device shape) and the sending
        // device, across all records.
        if self.device_revoked_anywhere(identity_id)
            || device_id.is_some_and(|device| self.device_revoked_anywhere(device))
        {
            return RequestAdmission::Discard(DiscardReason::RevokedDevice);
        }
        // slice4: expired secondary-device credential
        // outranks AlreadyAccepted exactly like revocation.
        if device_id.is_some_and(|device| self.credential_expired(identity_id, device, now_millis))
        {
            return RequestAdmission::Discard(DiscardReason::CredentialExpired);
        }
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
        // Clamp a persisted legacy 1h cooldown to the
        // current 60s policy, anchored at the decline
        // stamp (discard cutoff), never extended to now+60s.
        let cooldown_until = if record.discard_requests_until_millis > 0 {
            record
                .request_cooldown_until_millis
                .min(record.discard_requests_until_millis.saturating_add(60_000))
        } else {
            record.request_cooldown_until_millis
        };
        if now_millis < cooldown_until {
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
        // slice4 R1 P1-4: dedicated revocation sequence is
        // NOT bumped by device-list application.
        repair_record(record);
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
        // slice4: device-level ban quick-check, before any
        // list membership can authorise the device.
        if effective_banned(record, device_id) {
            return DeviceDecision::BannedDevice;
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

    // slice4: contact CRDT stamps, device ban, revocation
    // list application, credentials, group gating, sync.

    /// Record a contact (re-)add at `now_millis`: clears a
    /// removal tombstone only when strictly newer than it.
    pub fn note_contact_added(&mut self, identity_id: &str, now_millis: u64) {
        if let Some(record) = self.record_mut(identity_id, now_millis) {
            record.contact_added_millis = record
                .contact_added_millis
                .max(superseding_stamp(now_millis, record.contact_removed_millis));
            repair_record(record);
        }
    }

    /// Record a contact removal: arms the tombstone stamp.
    /// Pin/cutoffs/tombstones of devices survive (removing a
    /// contact must not un-revoke its stolen device).
    pub fn note_contact_removed(&mut self, identity_id: &str, now_millis: u64) {
        if let Some(record) = self.record_mut(identity_id, now_millis) {
            record.contact_removed_millis = record
                .contact_removed_millis
                .max(superseding_stamp(now_millis, record.contact_added_millis));
            repair_record(record);
        }
    }

    /// Whether the contact is tombstoned (removed after the
    /// last add). A tombstoned contact must not be
    /// resurrected by a stale own-device sync.
    #[must_use]
    pub fn contact_tombstoned(&self, identity_id: &str) -> bool {
        self.records.get(identity_id).is_some_and(|r| {
            r.contact_removed_millis > r.contact_added_millis && r.contact_removed_millis > 0
        })
    }

    /// Ban one device of an identity locally (quick-check at
    /// inbound start). Returns false on bad ids / full book.
    pub fn ban_device(&mut self, identity_id: &str, device_id: &str, now_millis: u64) -> bool {
        if !id_ok(device_id) {
            return false;
        }
        let Some(record) = self.record_mut(identity_id, now_millis) else {
            return false;
        };
        let stamp = superseding_stamp(
            now_millis,
            record.unbanned_devices.get(device_id).copied().unwrap_or(0),
        );
        record.unbanned_devices.remove(device_id);
        record
            .banned_devices
            .entry(device_id.to_string())
            .and_modify(|at| *at = (*at).max(stamp))
            .or_insert(stamp);
        record.authorized_devices.remove(device_id);
        repair_record(record);
        true
    }

    /// Lift a device ban. Revocation tombstones are not
    /// touched: unbanning never un-revokes.
    pub fn unban_device(&mut self, identity_id: &str, device_id: &str, now_millis: u64) -> bool {
        if !id_ok(device_id) {
            return false;
        }
        let Some(record) = self.record_mut(identity_id, now_millis) else {
            return false;
        };
        let banned_at = record.banned_devices.get(device_id).copied().unwrap_or(0);
        let was_banned = record.banned_devices.remove(device_id).is_some();
        let stamp = superseding_stamp(now_millis, banned_at);
        // slice4: always stamp the unban tombstone (even if
        // this copy never saw the ban) so a stale own-device
        // sync carrying the ban cannot resurrect it.
        let entry = record
            .unbanned_devices
            .entry(device_id.to_string())
            .or_insert(stamp);
        *entry = (*entry).max(stamp);
        repair_record(record);
        was_banned
    }

    /// slice4: record an own-device revocation tombstone
    /// with a real timestamp (materialising a linked-only
    /// revocation whose only stored fact was a list seq, so
    /// the published list never carries `revoked_at = 0`).
    /// Timestamp/seq only ever move forward; empty ids are
    /// refused (they would poison the published list).
    pub fn record_revoked_device(
        &mut self,
        identity_id: &str,
        device_id: &str,
        seq: u64,
        revoked_at_millis: u64,
        now_millis: u64,
    ) -> bool {
        if !id_ok(device_id) || revoked_at_millis == 0 {
            return false;
        }
        let Some(record) = self.record_mut(identity_id, now_millis) else {
            return false;
        };
        let entry = record
            .revoked_devices
            .entry(device_id.to_string())
            .or_insert(RevokedDevice {
                seq,
                revoked_at_millis,
            });
        entry.seq = entry.seq.max(seq);
        entry.revoked_at_millis = entry.revoked_at_millis.max(revoked_at_millis);
        record.authorized_devices.remove(device_id);
        record.device_credentials.remove(device_id);
        repair_record(record);
        true
    }

    /// Device-level ban quick-check for inbound start: true
    /// when the identity is blocked, the device is locally
    /// banned, or the device is owner-revoked. Unknown
    /// identities/devices are not banned by this check (the
    /// contact gate decides those); this only fails closed
    /// on positive ban/revocation facts.
    #[must_use]
    pub fn device_banned(&self, identity_id: &str, device_id: &str) -> bool {
        // urgent-rx-p15: alias-gone revoked/banned devices
        // canonicalise to themselves, so the record keyed by
        // `identity_id` may not exist or may not hold the
        // tombstone; scan everywhere first.
        if self.device_revoked_anywhere(device_id) {
            return true;
        }
        let Some(record) = self.records.get(identity_id) else {
            return false;
        };
        record.level == TrustLevel::Blocked
    }

    /// Apply a verified standalone revocation list (see
    /// `revocation_dht`): every listed device tombstones at
    /// `seq` and leaves the authorised set. Monotonic: a
    /// replayed older list changes nothing. Devices absent
    /// from the list are untouched (a revocation list names
    /// the dead, unlike a membership list naming the living).
    pub fn apply_revocation_list(
        &mut self,
        identity_id: &str,
        seq: u64,
        revoked: &[(String, u64)],
        now_millis: u64,
    ) -> RevocationOutcome {
        if seq == 0
            || revoked.iter().any(|(id, _)| !id_ok(id))
            || revoked.len() > MAX_REVOKED_DEVICES_PER_IDENTITY
        {
            return RevocationOutcome::RejectedInvalid;
        }
        let Some(record) = self.record_mut(identity_id, now_millis) else {
            return RevocationOutcome::RejectedInvalid;
        };
        // slice4 R1 P1-4: stale iff seq <= dedicated
        // revocation_seq. Same seq + same content is an
        // idempotent replay (Stale); same seq + different
        // content is equivocation (rejected, never applied).
        let content_hash = revocation_content_hash(revoked);
        if seq < record.revocation_seq {
            return RevocationOutcome::Stale;
        }
        if seq == record.revocation_seq && record.revocation_seq != 0 {
            return if content_hash == record.revocation_content_hash {
                RevocationOutcome::Stale
            } else {
                RevocationOutcome::RejectedInvalid
            };
        }
        let mut newly = Vec::new();
        for (device_id, revoked_at) in revoked {
            let entry = record
                .revoked_devices
                .entry(device_id.clone())
                .or_insert(RevokedDevice {
                    seq,
                    revoked_at_millis: *revoked_at,
                });
            if seq > entry.seq {
                *entry = RevokedDevice {
                    seq,
                    revoked_at_millis: *revoked_at,
                };
                newly.push(device_id.clone());
            } else if entry.seq == seq && !newly.contains(device_id) {
                newly.push(device_id.clone());
            }
            record.authorized_devices.remove(device_id);
            record.device_credentials.remove(device_id);
        }
        record.revocation_seq = seq;
        record.revocation_content_hash = content_hash;
        repair_record(record);
        RevocationOutcome::Applied { revoked: newly }
    }

    /// Store a device credential window after the caller
    /// verified the credential signature. A window for a
    /// revoked/banned device is refused; an older-sequence
    /// window never replaces a newer one.
    pub fn note_device_credential(
        &mut self,
        identity_id: &str,
        device_id: &str,
        window: DeviceCredentialWindow,
        now_millis: u64,
    ) -> bool {
        if !id_ok(device_id)
            || credential_status(window.issued_millis, window.expires_millis, now_millis)
                == CredentialStatus::InvalidWindow
        {
            return false;
        }
        let Some(record) = self.record_mut(identity_id, now_millis) else {
            return false;
        };
        if record.revoked_devices.contains_key(device_id) || effective_banned(record, device_id) {
            return false;
        }
        if let Some(existing) = record.device_credentials.get(device_id)
            && (existing.seq > window.seq
                || (existing.seq == window.seq && existing.expires_millis >= window.expires_millis))
        {
            return false;
        }
        record
            .device_credentials
            .insert(device_id.to_string(), window);
        true
    }

    /// Device decision including the credential window at
    /// `now_millis`: an authorised device whose credential
    /// expired (and was not renewed by the primary) is
    /// refused until re-signed. Devices with no credential
    /// on file keep the legacy list-only decision.
    #[must_use]
    pub fn device_decision_at(
        &self,
        identity_id: &str,
        device_id: &str,
        now_millis: u64,
    ) -> DeviceDecision {
        // slice4: the identity/primary endpoint itself is
        // exempt from credential expiry — it holds the
        // identity key, its credential is self-signed, and
        // locking it out would also block the renewal
        // distribution that recovers its secondaries.
        // Expiry gates secondary devices only.
        if device_id == identity_id {
            return self.device_decision(identity_id, device_id);
        }
        let decision = self.device_decision(identity_id, device_id);
        if decision != DeviceDecision::Authorized {
            return decision;
        }
        if let Some(window) = self
            .records
            .get(identity_id)
            .and_then(|r| r.device_credentials.get(device_id))
            && matches!(
                credential_status(window.issued_millis, window.expires_millis, now_millis),
                CredentialStatus::Expired
                    | CredentialStatus::NotYetValid
                    | CredentialStatus::InvalidWindow
            )
        {
            return DeviceDecision::CredentialExpired;
        }
        decision
    }

    /// slice4: whether `device_id`'s verified credential
    /// window has ended (secondary devices only; see
    /// [`Self::device_decision_at`]). The one check 1:1
    /// inbound, fan-out, dial and group gates all share.
    #[must_use]
    pub fn credential_expired(&self, identity_id: &str, device_id: &str, now_millis: u64) -> bool {
        self.device_decision_at(identity_id, device_id, now_millis)
            == DeviceDecision::CredentialExpired
    }

    /// slice4: whether a fan-out copy may go to this
    /// device on trust-book facts alone: not blocked, not
    /// revoked/banned anywhere, credential not expired.
    /// The revocation-cache freshness check layers on top
    /// in the app; this stops a fresh-but-older cache (or a
    /// verified-absence cache recorded before the book
    /// learned a tombstone) from clearing a dead device.
    #[must_use]
    pub fn device_fanout_allowed(
        &self,
        identity_id: &str,
        device_id: &str,
        now_millis: u64,
    ) -> bool {
        !self.device_banned(identity_id, device_id)
            && !self.credential_expired(identity_id, device_id, now_millis)
    }

    /// Group-member identity-change gating: a member whose
    /// identity changed (or who is blocked / whose device is
    /// banned, revoked or credential-expired) may not post
    /// into or receive group fan-out until resolved. Unknown
    /// / pending / tofu / verified members pass — group
    /// membership itself is the admission there, and accept
    /// is enough for tofu.
    #[must_use]
    pub fn group_member_gate(
        &self,
        identity_id: &str,
        device_id: &str,
        now_millis: u64,
    ) -> GroupMemberGate {
        match self.level(identity_id) {
            TrustLevel::Blocked => return GroupMemberGate::BlockedIdentity,
            TrustLevel::Changed => return GroupMemberGate::BlockedIdentityChanged,
            _ => {}
        }
        if self.device_banned(identity_id, device_id)
            || self.device_decision_at(identity_id, device_id, now_millis)
                == DeviceDecision::CredentialExpired
        {
            return GroupMemberGate::BlockedDevice;
        }
        GroupMemberGate::Allow
    }

    /// Snapshot for own-device trust sync.
    #[must_use]
    pub fn sync_snapshot(&self, now_millis: u64) -> TrustSyncSnapshot {
        TrustSyncSnapshot {
            version_millis: now_millis,
            records: self.records.values().cloned().collect(),
        }
    }

    /// Merge a snapshot synced from an own device. Returns
    /// how many records changed local state.
    pub fn apply_sync_snapshot(&mut self, snapshot: TrustSyncSnapshot, now_millis: u64) -> usize {
        let mut changed = 0;
        for record in snapshot.records.into_iter().take(MAX_TRUST_RECORDS) {
            if self.merge_record(record, now_millis) {
                changed += 1;
            }
        }
        changed
    }

    /// Repair invariants across the whole book (after load /
    /// merge): see `repair_record`.
    pub fn repair_invariants(&mut self) {
        for record in self.records.values_mut() {
            repair_record(record);
        }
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
    #[expect(clippy::too_many_lines)]
    pub fn merge_record(&mut self, mut other: TrustRecord, now_millis: u64) -> bool {
        if !id_ok(&other.identity_id) {
            return false;
        }
        other.updated_millis = other.updated_millis.min(now_millis);
        // slice4: merged records are untrusted input —
        // validate device keys/windows and clamp stamps a
        // far-future clock could otherwise win with forever
        // (contact tombstone, ban/unban, request cutoffs).
        repair_record(&mut other);
        other.contact_added_millis = other.contact_added_millis.min(now_millis);
        other.contact_removed_millis = other.contact_removed_millis.min(now_millis);
        other.request_cutoffs_cleared_millis = other.request_cutoffs_cleared_millis.min(now_millis);
        other.discard_requests_until_millis = other.discard_requests_until_millis.min(now_millis);
        other.request_cooldown_until_millis = other
            .request_cooldown_until_millis
            .min(now_millis.saturating_add(24 * 60 * 60 * 1_000));
        for at in other.banned_devices.values_mut() {
            *at = (*at).min(now_millis);
        }
        for at in other.unbanned_devices.values_mut() {
            *at = (*at).min(now_millis);
        }
        for revoked in other.revoked_devices.values_mut() {
            revoked.revoked_at_millis = revoked.revoked_at_millis.min(now_millis);
        }
        other.device_credentials.retain(|_, window| {
            window.issued_millis <= now_millis.saturating_add(DEVICE_CREDENTIAL_MAX_SKEW_MILLIS)
        });
        other.first_seen_millis = other.first_seen_millis.min(now_millis);
        if let Some(verified_at) = other.verified_at_millis {
            other.verified_at_millis = Some(verified_at.min(now_millis));
        }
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
        local.request_cutoffs_cleared_millis = local
            .request_cutoffs_cleared_millis
            .max(other.request_cutoffs_cleared_millis);
        // slice4: CRDT stamps and device facts max/union.
        local.contact_added_millis = local.contact_added_millis.max(other.contact_added_millis);
        local.contact_removed_millis = local
            .contact_removed_millis
            .max(other.contact_removed_millis);
        // slice4: only adopt a revocation seq with a
        // well-formed content hash — a seq with a junk hash
        // would make every same-seq list look equivocated.
        if other.revocation_seq > local.revocation_seq
            && other.revocation_content_hash.len() == 64
            && other
                .revocation_content_hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            local.revocation_seq = other.revocation_seq;
            local
                .revocation_content_hash
                .clone_from(&other.revocation_content_hash);
        }
        for (device_id, banned_at) in &other.banned_devices {
            let entry = local
                .banned_devices
                .entry(device_id.clone())
                .or_insert(*banned_at);
            *entry = (*entry).max(*banned_at);
        }
        // slice4: unban tombstones union/max like bans;
        // repair then drops bans the unban supersedes.
        for (device_id, unbanned_at) in &other.unbanned_devices {
            let entry = local
                .unbanned_devices
                .entry(device_id.clone())
                .or_insert(*unbanned_at);
            *entry = (*entry).max(*unbanned_at);
        }
        for (device_id, window) in &other.device_credentials {
            let replace = local
                .device_credentials
                .get(device_id)
                .is_none_or(|existing| {
                    window.seq > existing.seq
                        || (window.seq == existing.seq
                            && window.expires_millis > existing.expires_millis)
                });
            if replace {
                local.device_credentials.insert(device_id.clone(), *window);
            }
        }
        if other.device_list_seq > local.device_list_seq {
            local.device_list_seq = other.device_list_seq;
            local
                .authorized_devices
                .clone_from(&other.authorized_devices);
            // slice4 R1 P1-3: only tombstones strictly older
            // than the authorising list clear. A tombstone at
            // or above that sequence is newer revocation
            // knowledge and must survive the merge (repair
            // then drops the device from authorised).
            let list_seq = other.device_list_seq;
            local.revoked_devices.retain(|id, revoked| {
                !local.authorized_devices.contains(id) || revoked.seq >= list_seq
            });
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
        repair_record(local);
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
        // Explicit unblock clears the cutoffs: the sender's
        // still-pending request can surface again.
        assert_ne!(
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

    // slice4 tests
    #[test]
    fn device_ban_quick_check_and_unban_keeps_revocation() {
        let mut book = TrustBook::new();
        book.on_contact_accepted("bob", 100);
        book.apply_device_list("bob", 1, &["phone".into(), "tablet".into()], 110);
        assert!(book.ban_device("bob", "tablet", 120));
        assert!(book.device_banned("bob", "tablet"));
        assert!(!book.device_banned("bob", "phone"));
        assert_eq!(
            book.device_decision("bob", "tablet"),
            DeviceDecision::BannedDevice
        );
        assert!(book.unban_device("bob", "tablet", 130));
        assert!(!book.device_banned("bob", "tablet"));
        // Owner revocation is a separate fact unbanning
        // cannot clear.
        book.apply_revocation_list("bob", 2, &[("tablet".into(), 140)], 140);
        assert!(book.device_banned("bob", "tablet"));
        assert_eq!(
            book.device_decision("bob", "tablet"),
            DeviceDecision::Revoked { seq: 2 }
        );
        // slice4 R1 P1-4: same seq, different content is
        // equivocation — rejected, never applied.
        assert_eq!(
            book.apply_revocation_list("bob", 2, &[("phone".into(), 150)], 150),
            RevocationOutcome::RejectedInvalid
        );
        assert!(!book.device_banned("bob", "phone"));
        // Same seq, same content: idempotent replay, stale.
        assert_eq!(
            book.apply_revocation_list("bob", 2, &[("tablet".into(), 140)], 160),
            RevocationOutcome::Stale
        );
        // Older seq is stale even with new content; a higher
        // device-list seq does not make a revocation stale.
        book.apply_device_list("bob", 99, &["phone".into()], 170);
        assert!(matches!(
            book.apply_revocation_list("bob", 3, &[("phone".into(), 180)], 180),
            RevocationOutcome::Applied { .. }
        ));
    }

    #[test]
    fn credential_window_expiry_and_primary_renewal() {
        let primary = Identity::generate();
        let secondary = Identity::generate();
        let cred = DeviceCredential::issue(&primary, "tablet", "", 3, 1_000).unwrap();
        assert!(cred.verify(&primary.signing_public(), &primary.fingerprint()));
        assert!(!cred.verify(&secondary.signing_public(), &secondary.fingerprint()));
        assert_eq!(cred.status(1_500), CredentialStatus::Valid);
        assert_eq!(
            cred.status(1_000 + DEVICE_CREDENTIAL_TTL_MILLIS - 1),
            CredentialStatus::RenewalDue
        );
        assert_eq!(
            cred.status(1_000 + DEVICE_CREDENTIAL_TTL_MILLIS),
            CredentialStatus::Expired
        );
        // Secondary cannot self-renew; primary re-signs.
        assert!(cred.renew(&secondary, 4, 2_000).is_none());
        let renewed = cred.renew(&primary, 2, 2_000).unwrap();
        assert_eq!(renewed.seq, 3, "sequence never goes backwards");
        assert_eq!(renewed.status(2_500), CredentialStatus::Valid);
        // Book decision honours expiry.
        let mut book = TrustBook::new();
        book.on_contact_accepted("bob", 100);
        book.apply_device_list("bob", 3, &["tablet".into()], 110);
        assert!(book.note_device_credential("bob", "tablet", cred.window(), 1_200));
        assert_eq!(
            book.device_decision_at("bob", "tablet", 1_500),
            DeviceDecision::Authorized
        );
        assert_eq!(
            book.device_decision_at("bob", "tablet", 1_000 + DEVICE_CREDENTIAL_TTL_MILLIS + 1),
            DeviceDecision::CredentialExpired
        );
    }

    #[test]
    fn contact_crdt_tombstone_merge_and_repair() {
        let mut phone = TrustBook::new();
        phone.on_contact_accepted("bob", 100);
        phone.note_contact_removed("bob", 200);
        assert!(phone.contact_tombstoned("bob"));
        assert!(!phone.can_message("bob"), "tombstone gates messaging");
        // Stale tablet sync (accepted at 100) cannot resurrect.
        let mut tablet = TrustBook::new();
        tablet.on_contact_accepted("bob", 100);
        phone.merge_record(tablet.get("bob").unwrap().clone(), 300);
        assert!(phone.contact_tombstoned("bob"));
        assert!(!phone.can_message("bob"));
        // Genuine later re-add revives.
        phone.note_contact_added("bob", 400);
        phone.on_contact_accepted("bob", 400);
        assert!(!phone.contact_tombstoned("bob"));
        assert!(phone.can_message("bob"));
        // Invariant repair: revoked+banned leave authorised,
        // pending state outside Changed is dropped.
        let mut record = phone.get("bob").unwrap().clone();
        record.authorized_devices.insert("evil".into());
        record.revoked_devices.insert(
            "evil".into(),
            RevokedDevice {
                seq: 9,
                revoked_at_millis: 1,
            },
        );
        record.pending_fingerprint = Some("junk".into());
        let mut book2 = TrustBook::new();
        book2.merge_record(record, 500);
        let repaired = book2.get("bob").unwrap();
        assert!(!repaired.authorized_devices.contains("evil"));
        assert!(repaired.pending_fingerprint.is_none());
    }

    #[test]
    fn group_gate_blocks_changed_and_banned_not_tofu() {
        let mut book = TrustBook::new();
        book.observe_identity("bob", "fp1", "11111", 100);
        book.on_contact_accepted("bob", 110);
        assert_eq!(
            book.group_member_gate("bob", "bob", 120),
            GroupMemberGate::Allow,
            "accept is enough in groups too"
        );
        book.observe_identity("bob", "fp2", "22222", 130);
        assert_eq!(
            book.group_member_gate("bob", "bob", 140),
            GroupMemberGate::BlockedIdentityChanged
        );
        assert!(book.acknowledge_change("bob", 150));
        assert_eq!(
            book.group_member_gate("bob", "bob", 160),
            GroupMemberGate::Allow
        );
        book.ban_device("bob", "tablet", 170);
        assert_eq!(
            book.group_member_gate("bob", "tablet", 180),
            GroupMemberGate::BlockedDevice
        );
        // Sync snapshot round-trips through merge.
        let snapshot = book.sync_snapshot(200);
        let mut other = TrustBook::new();
        assert_eq!(other.apply_sync_snapshot(snapshot, 210), 1);
        assert!(other.device_banned("bob", "tablet"));
    }

    #[test]
    fn merge_newer_tombstone_survives_older_authorising_list() {
        // slice4 R1 P1-3
        let mut phone = TrustBook::new();
        phone.on_contact_accepted("bob", 100);
        phone.apply_device_list("bob", 5, &["phone".into(), "tablet".into()], 110);
        phone.apply_revocation_list("bob", 7, &[("tablet".into(), 120)], 120);
        // Tablet copy: authorising list seq 6 (newer than
        // phone's list 5, older than tombstone seq 7).
        let mut tablet = TrustBook::new();
        tablet.on_contact_accepted("bob", 100);
        tablet.apply_device_list("bob", 6, &["phone".into(), "tablet".into()], 115);
        phone.merge_record(tablet.get("bob").unwrap().clone(), 200);
        assert!(
            phone.device_banned("bob", "tablet"),
            "newer tombstone must survive merge"
        );
        assert!(
            !phone
                .get("bob")
                .unwrap()
                .authorized_devices
                .contains("tablet")
        );
    }

    #[test]
    fn revoked_device_frameless_and_framed_discarded_without_alias() {
        // urgent-rx-p15: a revoked device drops out of the
        // signed-list alias map, so callers canonicalise it
        // to itself and pass device=None (frame-less) or
        // identity=device (framed). The tombstone lives
        // under the *owner* identity's record; admission
        // must find it there, not only under the presented
        // identity, and must outrank AlreadyAccepted (the
        // accepted owner must not launder its dead device).
        let mut book = TrustBook::new();
        book.on_contact_accepted("bob", 100);
        book.apply_device_list("bob", 1, &["bob".into(), "tablet".into()], 110);
        book.apply_device_list("bob", 2, &["bob".into()], 120);
        assert!(book.device_revoked_anywhere("tablet"));
        assert!(!book.device_revoked_anywhere("bob"));
        assert!(!book.device_revoked_anywhere("stranger"));
        // Frame-less Initiate admission shape: canonical ==
        // device, no separate device id to check.
        assert_eq!(
            book.admit_trust_request("tablet", None, 10_000, 10_000),
            RequestAdmission::Discard(DiscardReason::RevokedDevice),
            "frame-less revoked device must discard without an alias"
        );
        // Framed shape with the alias still known.
        assert_eq!(
            book.admit_trust_request("bob", Some("tablet"), 10_000, 10_000),
            RequestAdmission::Discard(DiscardReason::RevokedDevice),
            "revoked device of an accepted identity is not AlreadyAccepted"
        );
        // Inbound ban quick-check, alias gone.
        assert!(book.device_banned("tablet", "tablet"));
        // The surviving primary is unaffected.
        assert_eq!(
            book.admit_trust_request("bob", Some("bob"), 10_000, 10_000),
            RequestAdmission::Discard(DiscardReason::AlreadyAccepted)
        );
        assert!(!book.device_banned("bob", "bob"));
        // A locally banned device is likewise found anywhere,
        // and unbanning (not re-signing) is its way back.
        assert!(book.ban_device("bob", "laptop", 130));
        assert!(book.device_revoked_anywhere("laptop"));
        assert_eq!(
            book.admit_trust_request("laptop", None, 10_000, 10_000),
            RequestAdmission::Discard(DiscardReason::RevokedDevice)
        );
        assert!(book.device_banned("laptop", "laptop"));
        assert!(book.unban_device("bob", "laptop", 140));
        assert!(!book.device_revoked_anywhere("laptop"));
        // Owner re-signing the revoked device back in at a
        // higher sequence clears the anywhere tombstone.
        book.apply_device_list("bob", 3, &["bob".into(), "tablet".into()], 150);
        assert!(!book.device_revoked_anywhere("tablet"));
        assert!(!book.device_banned("tablet", "tablet"));
    }

    // slice4 completion: merge validation, unban tombstone,
    // credential-expiry enforcement beyond groups.
    #[test]
    fn slice4_merge_drops_unvalidated_device_keys() {
        let mut book = TrustBook::new();
        book.on_contact_accepted("bob", 100);
        let mut other = book.get("bob").unwrap().clone();
        other.updated_millis = 200;
        other.revoked_devices.insert(
            String::new(),
            RevokedDevice {
                seq: 9,
                revoked_at_millis: 1,
            },
        );
        other.revoked_devices.insert(
            "x".repeat(MAX_TRUST_ID_LEN + 1),
            RevokedDevice {
                seq: 9,
                revoked_at_millis: 1,
            },
        );
        other.banned_devices.insert(String::new(), 150);
        other.authorized_devices.insert(String::new());
        other.device_credentials.insert(
            String::new(),
            DeviceCredentialWindow {
                issued_millis: 1,
                expires_millis: 2,
                seq: 1,
            },
        );
        other.device_credentials.insert(
            "tablet".into(),
            DeviceCredentialWindow {
                issued_millis: 10,
                expires_millis: 10,
                seq: 1,
            },
        );
        book.merge_record(other, 300);
        let record = book.get("bob").unwrap();
        assert!(
            record.revoked_devices.is_empty(),
            "unvalidated tombstone keys dropped"
        );
        assert!(record.banned_devices.is_empty());
        assert!(!record.authorized_devices.contains(""));
        assert!(
            record.device_credentials.is_empty(),
            "bad key / invalid window dropped"
        );
        assert!(!book.device_revoked_anywhere(""));
    }

    #[test]
    fn slice4_unban_tombstone_beats_stale_ban_merge() {
        let mut phone = TrustBook::new();
        phone.on_contact_accepted("bob", 100);
        phone.apply_device_list("bob", 1, &["bob".into(), "tablet".into()], 110);
        assert!(phone.ban_device("bob", "tablet", 120));
        let stale = phone.get("bob").unwrap().clone();
        assert!(phone.unban_device("bob", "tablet", 200));
        assert!(!phone.device_banned("bob", "tablet"));
        // Stale own-device sync still carrying the ban must
        // not resurrect it after the unban.
        phone.merge_record(stale, 300);
        assert!(
            !phone.device_banned("bob", "tablet"),
            "unban tombstone wins"
        );
        assert!(!phone.device_revoked_anywhere("tablet"));
        // A genuinely later re-ban wins again.
        assert!(phone.ban_device("bob", "tablet", 400));
        assert!(phone.device_banned("bob", "tablet"));
    }

    #[test]
    fn slice4_credential_expiry_gates_secondary_not_primary() {
        let primary = Identity::generate();
        let mut book = TrustBook::new();
        book.on_contact_accepted("bob", 100);
        book.apply_device_list("bob", 1, &["bob".into(), "tablet".into()], 110);
        let tablet_cred = DeviceCredential::issue(&primary, "tablet", "", 1, 1_000).unwrap();
        let primary_cred = DeviceCredential::issue(&primary, "bob", "", 1, 1_000).unwrap();
        assert!(book.note_device_credential("bob", "tablet", tablet_cred.window(), 1_100));
        assert!(book.note_device_credential("bob", "bob", primary_cred.window(), 1_100));
        let expired = 1_000 + DEVICE_CREDENTIAL_TTL_MILLIS + 1;
        assert_eq!(
            book.device_decision_at("bob", "tablet", expired),
            DeviceDecision::CredentialExpired
        );
        assert!(book.credential_expired("bob", "tablet", expired));
        assert!(!book.device_fanout_allowed("bob", "tablet", expired));
        assert_eq!(
            book.admit_trust_request("bob", Some("tablet"), expired, expired),
            RequestAdmission::Discard(DiscardReason::CredentialExpired)
        );
        // The identity/primary endpoint is never locked out
        // by its own self-signed credential window: it holds
        // the identity key and must be able to renew/recover.
        assert_eq!(
            book.device_decision_at("bob", "bob", expired),
            DeviceDecision::Authorized
        );
        assert!(book.device_fanout_allowed("bob", "bob", expired));
        assert_eq!(
            book.group_member_gate("bob", "bob", expired),
            GroupMemberGate::Allow
        );
        assert_eq!(
            book.group_member_gate("bob", "tablet", expired),
            GroupMemberGate::BlockedDevice
        );
    }

    #[test]
    fn slice4_record_revoked_device_materialises_timestamp() {
        let mut book = TrustBook::new();
        assert!(book.record_revoked_device("me", "tablet", 7, 5_000, 5_000));
        assert!(book.device_banned("me", "tablet"));
        assert_eq!(
            book.get("me").unwrap().revoked_devices["tablet"].revoked_at_millis,
            5_000
        );
        // Never moves the timestamp backwards, never accepts
        // an empty id (which would poison the published list).
        assert!(book.record_revoked_device("me", "tablet", 7, 4_000, 6_000));
        assert_eq!(
            book.get("me").unwrap().revoked_devices["tablet"].revoked_at_millis,
            5_000
        );
        assert!(!book.record_revoked_device("me", "", 7, 7_000, 7_000));
    }
}
