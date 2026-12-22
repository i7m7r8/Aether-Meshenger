//! slice10: volunteer key-watch wake for first-contact inbox
//! slots.
//!
//! # Problem
//!
//! A first-contact requester who cannot dial the owner (hard
//! CGNAT both sides) deposits a sealed request into one of the
//! owner's fingerprint-derived DHT inbox slots. If the owner
//! is asleep/killed, nothing wakes them until their own next
//! inbox poll — the requester cannot push-wake them either,
//! because a not-yet-accepted stranger holds no push endpoint
//! for the owner (and must not: a public wake capability for
//! strangers is a wake-spam cannon).
//!
//! # Design (no operated server, no proxy)
//!
//! The owner may opt in to *key-watch*: they sign a short
//! [`KeyWatchLease`] binding their identity fingerprint, their
//! endpoint id and their published push endpoint, and hand it
//! over the existing encrypted session to accepted contacts.
//! A contact who volunteered for the signalling tier (and
//! opted in to watching) polls the owner's fingerprint-derived
//! inbox slots on the public DHT; when a *new* sealed deposit
//! appears, the watcher fires exactly one wake-only ping
//! ([`WakeKind::FirstContact`]) at the lease endpoint. The
//! ping carries only the watcher's public endpoint id — no
//! deposit bytes, no sender identity, no content. The owner
//! wakes, polls their own inbox, and unseals/verifies the
//! deposit through the normal first-contact path.
//!
//! # Trust / privacy, honestly
//!
//! - The watcher **cannot forge content**: a wake ping is only
//!   a hint to poll. A forged ping (or a forged/squatted slot
//!   deposit) causes at most one rate-limited inbox poll; the
//!   deposit itself still has to unseal and verify against the
//!   owner's keys before anything is shown. The lease signature
//!   stops a third party handing a watcher a lease that points
//!   the owner's slot at someone else's endpoint (wake-spam
//!   redirection) or a fake owner at a victim endpoint.
//! - The watcher **learns slot↔endpoint timing**: that a
//!   deposit landed in this owner's inbox at about this time,
//!   and the push endpoint it must ping. It cannot read the
//!   deposit (sealed to the owner) and does not learn the
//!   requester's identity from the slot (the sender is inside
//!   the seal), but deposit timing/size on the DHT is visible
//!   to it, exactly as to any DHT storing node. This is stated
//!   in the Settings disclosure (EN/BN) before opt-in.
//! - Leases are short ([`KEY_WATCH_LEASE_TTL_MILLIS`]), rotate
//!   on refresh (fresh nonce + expiry), and the owner can
//!   revoke at any time with a signed [`KeyWatchRevoke`];
//!   opting out sends revocations and stops new leases.
//!   Revocation is best-effort delivery over the session — a
//!   watcher that never receives it still stops at lease
//!   expiry, which is why the TTL is hours, not days.
//! - Watching is itself opt-in and additionally gated on the
//!   signalling-tier battery policy by the app: a watcher on
//!   power-saver / critical battery does not poll.
//!
//! This module is the pure core: lease sign/verify, the
//! watcher state machine (dedupe by deposit hash, per-lease
//! wake rate limit, expiry/revoke, lease cap). DHT probing
//! and ping delivery are the app's wiring (`push.rs`), which
//! feeds slot observations in and acts on [`WatchAction`]s.

use std::collections::{HashMap, HashSet, VecDeque};

use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use aether_crypto::{Identity, PublicIdentity, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{PushEndpoint, PushError};

/// Lease lifetime: long enough to cover a night asleep,
/// short enough that a lost revocation self-heals the same
/// day. Owners refresh well before expiry while online.
pub const KEY_WATCH_LEASE_TTL_MILLIS: u64 = 12 * 60 * 60 * 1_000;
/// Owner refresh cadence while online (rotate nonce/expiry).
pub const KEY_WATCH_REFRESH_MILLIS: u64 = 4 * 60 * 60 * 1_000;
/// Watcher slot-poll cadence (signalling tier, foreground
/// or charging background; the app may stretch it under the
/// battery policy, never shrink it).
pub const KEY_WATCH_POLL_MILLIS: u64 = 90_000;
/// Minimum gap between wake pings for one lease: a squatter
/// re-depositing garbage must not turn the watcher into a
/// wake-spam relay against the owner.
pub const KEY_WATCH_WAKE_MIN_INTERVAL_MILLIS: u64 = 5 * 60 * 1_000;
/// Most leases one watcher holds at once (bounded DHT poll
/// load: each lease is 16 slot fetches per round).
pub const KEY_WATCH_MAX_LEASES: usize = 16;
/// Bound on remembered deposit hashes per lease.
pub const KEY_WATCH_MAX_SEEN_DEPOSITS: usize = 256;
/// Clock skew tolerated on lease issue/expiry stamps.
pub const KEY_WATCH_MAX_SKEW_MILLIS: u64 = 5 * 60 * 1_000;
/// Bound on remembered revocations (newest kept): a lease
/// lives 12 h, so revocations older than the newest 256
/// owners cannot be replayed as live leases anyway.
pub const KEY_WATCH_MAX_REVOKED: usize = 256;

const LEASE_DOMAIN: &[u8] = b"aether key-watch lease v1";
const REVOKE_DOMAIN: &[u8] = b"aether key-watch revoke v1";

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("formatting into a String is infallible");
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Hash of one observed sealed deposit, for dedupe only.
/// The watcher hashes the sealed bytes and drops them; it
/// never unseals (it cannot) and never logs them.
#[must_use]
pub fn deposit_hash(sealed_payload: &[u8]) -> [u8; 32] {
    Sha256::digest(sealed_payload).into()
}

/// One owner-signed watch lease. Travels only inside the
/// encrypted session to accepted contacts (the endpoint may
/// carry GMS wake keys, exactly like the contact-string
/// endpoint exchange) — never published to the DHT, never
/// logged (Debug is redacted).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyWatchLease {
    /// Wire version (1).
    pub version: u8,
    /// Owner identity fingerprint (hex): the inbox slots are
    /// derived from this.
    pub owner_fingerprint: String,
    /// Owner endpoint id (hex).
    pub owner_endpoint_id: String,
    /// Owner push endpoint, contact-string encoding. Secret:
    /// never log, never publish.
    pub endpoint_contact: SecretString,
    /// Issue time (owner clock, unix millis).
    pub issued_millis: u64,
    /// Expiry (unix millis); watchers stop here even without
    /// a revocation.
    pub expires_millis: u64,
    /// Rotation nonce (hex, 16 bytes): a refreshed lease has
    /// a fresh nonce, so a replayed old lease is recognisable
    /// and never extends watching past its own expiry.
    pub nonce_hex: String,
    /// Hybrid signature (hex) over the lease fields.
    pub signature_hex: String,
}

impl std::fmt::Debug for KeyWatchLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyWatchLease")
            .field("owner_fingerprint", &self.owner_fingerprint)
            .field("expires_millis", &self.expires_millis)
            .finish_non_exhaustive()
    }
}

impl KeyWatchLease {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(LEASE_DOMAIN);
        for field in [
            self.owner_fingerprint.as_bytes(),
            self.owner_endpoint_id.as_bytes(),
            self.endpoint_contact.expose_secret().as_bytes(),
            self.nonce_hex.as_bytes(),
        ] {
            out.extend_from_slice(&(field.len() as u64).to_be_bytes());
            out.extend_from_slice(field);
        }
        out.extend_from_slice(&self.issued_millis.to_be_bytes());
        out.extend_from_slice(&self.expires_millis.to_be_bytes());
        out
    }

    /// Sign a fresh lease for `endpoint` (the owner's own
    /// published push endpoint) valid from `now_millis`.
    ///
    /// # Errors
    /// When the endpoint has no contact-string encoding
    /// (nothing a watcher could ping).
    pub fn sign(
        identity: &Identity,
        owner_endpoint_id: &str,
        endpoint: &PushEndpoint,
        now_millis: u64,
        nonce: [u8; 16],
    ) -> Result<Self, PushError> {
        let endpoint_contact = endpoint.to_contact_string().ok_or_else(|| {
            PushError::InvalidEndpoint("endpoint cannot be carried in a watch lease".into())
        })?;
        let mut lease = Self {
            version: 1,
            owner_fingerprint: identity.fingerprint(),
            owner_endpoint_id: owner_endpoint_id.to_string(),
            endpoint_contact: endpoint_contact.into(),
            issued_millis: now_millis,
            expires_millis: now_millis.saturating_add(KEY_WATCH_LEASE_TTL_MILLIS),
            nonce_hex: hex_encode(&nonce),
            signature_hex: String::new(),
        };
        lease.signature_hex = hex_encode(&identity.sign(&lease.signing_bytes()).to_bytes());
        Ok(lease)
    }

    /// The endpoint a watcher pings, parsed and validated.
    #[must_use]
    pub fn endpoint(&self) -> Option<PushEndpoint> {
        PushEndpoint::from_contact_str(self.endpoint_contact.expose_secret())
    }

    /// Whether the lease is live at `now_millis`.
    #[must_use]
    pub fn is_live(&self, now_millis: u64) -> bool {
        self.issued_millis <= now_millis.saturating_add(KEY_WATCH_MAX_SKEW_MILLIS)
            && now_millis < self.expires_millis
            && self.expires_millis.saturating_sub(self.issued_millis)
                <= KEY_WATCH_LEASE_TTL_MILLIS + KEY_WATCH_MAX_SKEW_MILLIS
    }

    /// Verify against the owner's known public identity:
    /// fingerprint binding, liveness, endpoint shape and the
    /// hybrid signature. A lease that fails any check is
    /// refused whole — never partially watched.
    ///
    /// # Errors
    /// With a short reason (never containing the endpoint).
    pub fn verify(&self, owner: &PublicIdentity, now_millis: u64) -> Result<(), PushError> {
        if self.version != 1 {
            return Err(PushError::InvalidCredential(
                "unknown key-watch lease version".into(),
            ));
        }
        if self.owner_fingerprint != owner.fingerprint() {
            return Err(PushError::InvalidCredential(
                "key-watch lease fingerprint does not match the owner identity".into(),
            ));
        }
        if !self.is_live(now_millis) {
            return Err(PushError::InvalidCredential(
                "key-watch lease is expired or not yet valid".into(),
            ));
        }
        if self.endpoint().is_none() {
            return Err(PushError::InvalidEndpoint(
                "key-watch lease endpoint is malformed".into(),
            ));
        }
        let signature = hex_decode(&self.signature_hex)
            .and_then(|bytes| HybridSignature::from_bytes(&bytes).ok())
            .ok_or_else(|| {
                PushError::InvalidCredential("key-watch lease signature is malformed".into())
            })?;
        let public = HybridVerifyingKey::from_bytes(&owner.signing_public).map_err(|e| {
            PushError::InvalidCredential(format!("owner signing key is malformed: {e}"))
        })?;
        HybridSigningKeypair::verify(&public, &self.signing_bytes(), &signature).map_err(|_| {
            PushError::InvalidCredential("key-watch lease signature does not verify".into())
        })
    }
}

/// Owner-signed revocation: stops watching for every lease
/// issued at or before `revoked_millis` (a later refresh
/// lease, if the owner opts back in, is a new decision).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyWatchRevoke {
    /// Wire version (1).
    pub version: u8,
    /// Owner identity fingerprint (hex).
    pub owner_fingerprint: String,
    /// Revocation time (owner clock, unix millis).
    pub revoked_millis: u64,
    /// Hybrid signature (hex).
    pub signature_hex: String,
}

impl KeyWatchRevoke {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(REVOKE_DOMAIN);
        out.extend_from_slice(self.owner_fingerprint.as_bytes());
        out.extend_from_slice(&self.revoked_millis.to_be_bytes());
        out
    }

    /// Sign a revocation at `now_millis`.
    #[must_use]
    pub fn sign(identity: &Identity, now_millis: u64) -> Self {
        let mut revoke = Self {
            version: 1,
            owner_fingerprint: identity.fingerprint(),
            revoked_millis: now_millis,
            signature_hex: String::new(),
        };
        revoke.signature_hex = hex_encode(&identity.sign(&revoke.signing_bytes()).to_bytes());
        revoke
    }

    /// Verify against the owner's known public identity.
    ///
    /// # Errors
    /// With a short reason.
    pub fn verify(&self, owner: &PublicIdentity) -> Result<(), PushError> {
        if self.version != 1 || self.owner_fingerprint != owner.fingerprint() {
            return Err(PushError::InvalidCredential(
                "key-watch revocation does not match the owner identity".into(),
            ));
        }
        let signature = hex_decode(&self.signature_hex)
            .and_then(|bytes| HybridSignature::from_bytes(&bytes).ok())
            .ok_or_else(|| {
                PushError::InvalidCredential("key-watch revocation signature is malformed".into())
            })?;
        let public = HybridVerifyingKey::from_bytes(&owner.signing_public).map_err(|e| {
            PushError::InvalidCredential(format!("owner signing key is malformed: {e}"))
        })?;
        HybridSigningKeypair::verify(&public, &self.signing_bytes(), &signature).map_err(|_| {
            PushError::InvalidCredential("key-watch revocation signature does not verify".into())
        })
    }
}

/// What the watcher should do after one observation round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchAction {
    /// Fire one wake-only ping at this lease's endpoint.
    Wake {
        /// Owner fingerprint whose inbox changed.
        owner_fingerprint: String,
    },
    /// Nothing (no new deposit, deduped, rate-limited, or
    /// the lease is not live).
    None,
}

#[derive(Clone, Debug)]
struct WatchedLease {
    lease: KeyWatchLease,
    /// Deposit hashes already seen (dedupe across polls and
    /// across the current/previous epoch overlap).
    seen: HashSet<[u8; 32]>,
    /// Insertion order for the bounded seen set (oldest
    /// evicted first; a re-deposit of an evicted hash may
    /// re-wake once, rate-limited — bounded memory wins).
    seen_order: VecDeque<[u8; 32]>,
    /// Whether a baseline round has run: deposits already in
    /// the inbox when watching starts are recorded silently,
    /// so opting in does not wake the owner for old mail they
    /// have presumably already polled. Only *new* deposits
    /// wake.
    baselined: bool,
    last_wake_millis: u64,
}

/// The watcher state machine. Pure: the app feeds verified
/// leases and per-round deposit hashes (from its DHT slot
/// probe) and acts on the returned [`WatchAction`].
#[derive(Clone, Debug, Default)]
pub struct KeyWatcher {
    leases: HashMap<String, WatchedLease>,
    /// Newest revocation per owner fingerprint: leases issued
    /// at/before it are refused even if replayed later.
    revoked_at: HashMap<String, u64>,
}

impl KeyWatcher {
    /// An empty watcher.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept a lease the app has already verified against
    /// the owner's public identity. Returns false when the
    /// lease is revoked, expired, or the lease cap is full
    /// (existing leases keep their slots; a refresh of a
    /// held lease always replaces it).
    pub fn accept_lease(&mut self, lease: KeyWatchLease, now_millis: u64) -> bool {
        if !lease.is_live(now_millis) {
            return false;
        }
        if self
            .revoked_at
            .get(&lease.owner_fingerprint)
            .is_some_and(|revoked| lease.issued_millis <= *revoked)
        {
            return false;
        }
        // Rollback/replay: a lease issued at/before the held
        // one never replaces it (a replayed pre-rotation
        // lease must not resurrect the old endpoint or reset
        // the seen set / wake clock).
        if let Some(entry) = self.leases.get(&lease.owner_fingerprint)
            && lease.issued_millis <= entry.lease.issued_millis
        {
            return false;
        }
        let held = self.leases.contains_key(&lease.owner_fingerprint);
        if !held && self.leases.len() >= KEY_WATCH_MAX_LEASES {
            return false;
        }
        match self.leases.get_mut(&lease.owner_fingerprint) {
            // Refresh/rotation: keep the seen set and wake
            // clock so rotation cannot re-wake for old
            // deposits or reset the rate limit.
            Some(entry) => entry.lease = lease,
            None => {
                self.leases.insert(
                    lease.owner_fingerprint.clone(),
                    WatchedLease {
                        lease,
                        seen: HashSet::new(),
                        seen_order: VecDeque::new(),
                        baselined: false,
                        last_wake_millis: 0,
                    },
                );
            }
        }
        true
    }

    /// Apply a verified revocation: drop the lease and refuse
    /// replays issued at/before it.
    pub fn revoke(&mut self, owner_fingerprint: &str, revoked_millis: u64) {
        self.leases.remove(owner_fingerprint);
        let entry = self
            .revoked_at
            .entry(owner_fingerprint.to_string())
            .or_insert(0);
        *entry = (*entry).max(revoked_millis);
    }

    /// Revocation memory snapshot for persistence across
    /// restarts (slice10 completion): without it a replayed
    /// pre-revoke lease was accepted again after a restart
    /// (the lease itself was dropped, but nothing remembered
    /// the revocation). Sorted for a stable stored form;
    /// bounded to the newest [`KEY_WATCH_MAX_REVOKED`].
    #[must_use]
    pub fn revoked_snapshot(&self) -> Vec<(String, u64)> {
        let mut entries: Vec<(String, u64)> = self
            .revoked_at
            .iter()
            .map(|(fp, at)| (fp.clone(), *at))
            .collect();
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        entries.truncate(KEY_WATCH_MAX_REVOKED);
        entries.sort();
        entries
    }

    /// Restore persisted revocation memory at startup, before
    /// any persisted lease is re-accepted. Max-merge (a stale
    /// snapshot can never roll a revocation back), malformed
    /// fingerprints dropped, and any held lease the restored
    /// revocation covers is dropped at once.
    pub fn restore_revoked(&mut self, entries: impl IntoIterator<Item = (String, u64)>) {
        for (fingerprint, revoked_millis) in entries {
            if fingerprint.len() != 64 || !fingerprint.chars().all(|c| c.is_ascii_hexdigit()) {
                continue;
            }
            let entry = self.revoked_at.entry(fingerprint).or_insert(0);
            *entry = (*entry).max(revoked_millis);
        }
        // Bound memory: keep only the newest revocations.
        if self.revoked_at.len() > KEY_WATCH_MAX_REVOKED {
            let keep: std::collections::HashSet<String> = self
                .revoked_snapshot()
                .into_iter()
                .map(|(fp, _)| fp)
                .collect();
            self.revoked_at.retain(|fp, _| keep.contains(fp));
        }
        let revoked_at = &self.revoked_at;
        self.leases.retain(|fp, entry| {
            revoked_at
                .get(fp)
                .is_none_or(|revoked| entry.lease.issued_millis > *revoked)
        });
    }

    /// Drop every lease (watching opted out / notifications
    /// off). Revocation memory is kept (and persisted by the
    /// app via [`Self::revoked_snapshot`]).
    pub fn clear(&mut self) {
        self.leases.clear();
    }

    /// Leases to poll at `now_millis` (live only; expired
    /// leases are pruned here so polling stops on its own).
    pub fn poll_plan(&mut self, now_millis: u64) -> Vec<KeyWatchLease> {
        self.leases
            .retain(|_, entry| entry.lease.is_live(now_millis));
        self.leases
            .values()
            .map(|entry| entry.lease.clone())
            .collect()
    }

    /// Feed one poll round's deposit hashes for one owner.
    /// First round after acceptance is the silent baseline;
    /// later rounds wake once per genuinely new deposit,
    /// rate-limited per lease. An incomplete round (DHT
    /// timeouts) must be fed as `complete: false` — it never
    /// baselines and never wakes, because a partial view
    /// cannot tell new from merely unseen.
    pub fn observe(
        &mut self,
        owner_fingerprint: &str,
        deposits: &[([u8; 32], u64)],
        complete: bool,
        now_millis: u64,
    ) -> WatchAction {
        let Some(entry) = self.leases.get_mut(owner_fingerprint) else {
            return WatchAction::None;
        };
        if !entry.lease.is_live(now_millis) || !complete {
            return WatchAction::None;
        }
        // Baseline race fix: deposits are (hash, created)
        // where created is the plaintext header stamp (already
        // visible to DHT storing nodes; no unsealing). On the
        // baseline round, deposits created after the lease was
        // issued arrived after opt-in and wake; older ones
        // are pre-existing mail the owner has presumably
        // polled and stay silent.
        let lease_issued = entry.lease.issued_millis;
        let mut wake_worthy = false;
        for (hash, created_millis) in deposits {
            if entry.seen.contains(hash) {
                continue;
            }
            if entry.baselined || *created_millis > lease_issued {
                wake_worthy = true;
            }
            entry.seen.insert(*hash);
            entry.seen_order.push_back(*hash);
            while entry.seen.len() > KEY_WATCH_MAX_SEEN_DEPOSITS {
                match entry.seen_order.pop_front() {
                    Some(oldest) => {
                        entry.seen.remove(&oldest);
                    }
                    None => break,
                }
            }
        }
        entry.baselined = true;
        if !wake_worthy {
            return WatchAction::None;
        }
        if entry.last_wake_millis != 0
            && now_millis.saturating_sub(entry.last_wake_millis)
                < KEY_WATCH_WAKE_MIN_INTERVAL_MILLIS
        {
            return WatchAction::None;
        }
        entry.last_wake_millis = now_millis;
        WatchAction::Wake {
            owner_fingerprint: owner_fingerprint.to_string(),
        }
    }

    /// The lease held for an owner, if any (for the wake
    /// endpoint lookup; never log the endpoint).
    #[must_use]
    pub fn lease_for(&self, owner_fingerprint: &str) -> Option<&KeyWatchLease> {
        self.leases.get(owner_fingerprint).map(|entry| &entry.lease)
    }

    /// How many leases are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.leases.len()
    }

    /// Whether no leases are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.leases.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    fn endpoint() -> PushEndpoint {
        PushEndpoint::UnifiedPush {
            url: "https://push.example.com/topic-secret".into(),
        }
    }

    fn lease(owner: &Identity, now: u64, nonce: u8) -> KeyWatchLease {
        KeyWatchLease::sign(owner, &"ab".repeat(32), &endpoint(), now, [nonce; 16]).unwrap()
    }

    #[test]
    fn lease_signs_verifies_and_binds_fingerprint() {
        let owner = Identity::generate();
        let signed = lease(&owner, NOW, 1);
        signed.verify(&owner.to_public_identity(), NOW).unwrap();
        // Another identity cannot verify it, and a tampered
        // endpoint breaks the signature (no wake redirection).
        let other = Identity::generate();
        assert!(signed.verify(&other.to_public_identity(), NOW).is_err());
        let mut tampered = signed.clone();
        tampered.endpoint_contact = "up:https://evil.example.com/x".to_string().into();
        assert!(tampered.verify(&owner.to_public_identity(), NOW).is_err());
        // Expired leases refuse.
        assert!(
            signed
                .verify(
                    &owner.to_public_identity(),
                    NOW + KEY_WATCH_LEASE_TTL_MILLIS + 1
                )
                .is_err()
        );
        // Debug never carries the endpoint.
        assert!(!format!("{signed:?}").contains("topic-secret"));
    }

    #[test]
    fn watcher_baselines_then_wakes_once_per_new_deposit() {
        let owner = Identity::generate();
        let mut watcher = KeyWatcher::new();
        assert!(watcher.accept_lease(lease(&owner, NOW, 1), NOW));
        let fp = owner.fingerprint();
        let old = deposit_hash(b"old sealed");
        let new = deposit_hash(b"new sealed");
        // Baseline: pre-existing deposit is silent.
        assert_eq!(
            watcher.observe(&fp, &[(old, NOW)], true, NOW),
            WatchAction::None
        );
        // Same deposit again: deduped.
        assert_eq!(
            watcher.observe(&fp, &[(old, NOW)], true, NOW + 90_000),
            WatchAction::None
        );
        // New deposit wakes exactly once.
        assert_eq!(
            watcher.observe(&fp, &[(old, NOW), (new, NOW)], true, NOW + 180_000),
            WatchAction::Wake {
                owner_fingerprint: fp.clone()
            }
        );
        assert_eq!(
            watcher.observe(&fp, &[(old, NOW), (new, NOW)], true, NOW + 270_000),
            WatchAction::None
        );
        // A second new deposit inside the rate window is
        // swallowed (and marked seen, not queued).
        let newer = deposit_hash(b"newer sealed");
        assert_eq!(
            watcher.observe(&fp, &[(newer, NOW)], true, NOW + 300_000),
            WatchAction::None
        );
        // slice10-compile-fix: observe takes (hash, created) pairs.
        assert_eq!(
            watcher.observe(
                &fp,
                &[(newer, NOW)],
                true,
                NOW + 180_000 + KEY_WATCH_WAKE_MIN_INTERVAL_MILLIS + 1
            ),
            WatchAction::None
        );
    }

    #[test]
    fn incomplete_round_never_baselines_or_wakes() {
        let owner = Identity::generate();
        let mut watcher = KeyWatcher::new();
        assert!(watcher.accept_lease(lease(&owner, NOW, 1), NOW));
        let fp = owner.fingerprint();
        let hash = deposit_hash(b"sealed");
        assert_eq!(
            watcher.observe(&fp, &[(hash, NOW)], false, NOW),
            WatchAction::None
        );
        // Still unbaselined: the first complete round is the
        // silent baseline even though it shows the deposit.
        assert_eq!(
            watcher.observe(&fp, &[(hash, NOW)], true, NOW + 90_000),
            WatchAction::None
        );
    }

    #[test]
    fn revoke_and_expiry_stop_watching_and_block_replay() {
        let owner = Identity::generate();
        let public = owner.to_public_identity();
        let mut watcher = KeyWatcher::new();
        let signed = lease(&owner, NOW, 1);
        assert!(watcher.accept_lease(signed.clone(), NOW));
        let revoke = KeyWatchRevoke::sign(&owner, NOW + 1_000);
        revoke.verify(&public).unwrap();
        watcher.revoke(&owner.fingerprint(), revoke.revoked_millis);
        assert!(watcher.is_empty());
        // Replaying the pre-revoke lease is refused; a fresh
        // lease issued after the revocation (opt back in) is
        // a new decision and accepted.
        assert!(!watcher.accept_lease(signed, NOW + 2_000));
        assert!(watcher.accept_lease(lease(&owner, NOW + 3_000, 2), NOW + 3_000));
        // Expiry prunes from the poll plan on its own.
        assert_eq!(watcher.poll_plan(NOW + 3_000).len(), 1);
        assert_eq!(
            watcher
                .poll_plan(NOW + 3_000 + KEY_WATCH_LEASE_TTL_MILLIS + 1)
                .len(),
            0,
            "expired lease must prune from poll plan"
        );
    }

    #[test]
    fn revoke_memory_survives_restart_via_snapshot() {
        // slice10 completion: revoke -> persist snapshot ->
        // fresh watcher (restart) -> replayed pre-revoke
        // lease still refused; post-revoke opt-in accepted.
        let owner = Identity::generate();
        let signed = lease(&owner, NOW, 1);
        let mut watcher = KeyWatcher::new();
        assert!(watcher.accept_lease(signed.clone(), NOW));
        watcher.revoke(&owner.fingerprint(), NOW + 1_000);
        let snapshot = watcher.revoked_snapshot();
        assert_eq!(snapshot, [(owner.fingerprint(), NOW + 1_000)]);
        let mut restarted = KeyWatcher::new();
        // Malformed + stale entries never weaken the memory.
        restarted.restore_revoked([("not-a-fingerprint".to_string(), NOW + 9_999)]);
        restarted.restore_revoked(snapshot);
        restarted.restore_revoked([(owner.fingerprint(), NOW)]);
        assert!(!restarted.accept_lease(signed, NOW + 2_000));
        assert!(restarted.accept_lease(lease(&owner, NOW + 3_000, 2), NOW + 3_000));
        // Restoring over a held lease drops it at once.
        let mut held = KeyWatcher::new();
        assert!(held.accept_lease(lease(&owner, NOW, 1), NOW));
        held.restore_revoked([(owner.fingerprint(), NOW + 1_000)]);
        assert!(held.is_empty());
    }

    #[test]
    fn lease_rollback_replay_rejected() {
        // R3: replayed older/equal lease never replaces held.
        let owner = Identity::generate();
        let mut watcher = KeyWatcher::new();
        assert!(watcher.accept_lease(lease(&owner, NOW + 10_000, 2), NOW + 10_000));
        assert!(!watcher.accept_lease(lease(&owner, NOW, 1), NOW + 10_000));
        assert!(!watcher.accept_lease(lease(&owner, NOW + 10_000, 3), NOW + 10_000));
        assert!(watcher.accept_lease(lease(&owner, NOW + 20_000, 4), NOW + 20_000));
    }

    #[test]
    fn baseline_wakes_for_deposit_created_after_lease() {
        // R3 baseline race: deposit created after opt-in
        // wakes even on the first round; older stays silent.
        let owner = Identity::generate();
        let mut watcher = KeyWatcher::new();
        assert!(watcher.accept_lease(lease(&owner, NOW, 1), NOW));
        let fp = owner.fingerprint();
        let old = deposit_hash(b"old");
        let fresh = deposit_hash(b"fresh");
        assert_eq!(
            watcher.observe(&fp, &[(old, NOW - 1_000)], true, NOW + 1_000),
            WatchAction::None
        );
        let mut watcher2 = KeyWatcher::new();
        assert!(watcher2.accept_lease(lease(&owner, NOW, 1), NOW));
        assert_eq!(
            watcher2.observe(&fp, &[(fresh, NOW + 500)], true, NOW + 1_000),
            WatchAction::Wake {
                owner_fingerprint: fp
            }
        );
    }

    #[test]
    fn lease_cap_and_rotation_keeps_seen_set() {
        let mut watcher = KeyWatcher::new();
        let mut owners = Vec::new();
        for i in 0..KEY_WATCH_MAX_LEASES {
            let owner = Identity::generate();
            assert!(watcher.accept_lease(lease(&owner, NOW, u8::try_from(i).unwrap()), NOW));
            owners.push(owner);
        }
        let extra = Identity::generate();
        assert!(!watcher.accept_lease(lease(&extra, NOW, 99), NOW));
        // Rotating a held lease is always allowed and does
        // not reset the baseline/seen set.
        let first = &owners[0];
        let fp = first.fingerprint();
        let hash = deposit_hash(b"sealed");
        assert_eq!(
            watcher.observe(&fp, &[(hash, NOW)], true, NOW),
            WatchAction::None
        );
        assert!(watcher.accept_lease(lease(first, NOW + 1_000, 42), NOW + 1_000));
        assert_eq!(
            watcher.observe(&fp, &[(hash, NOW)], true, NOW + 2_000),
            WatchAction::None
        );
    }
}
