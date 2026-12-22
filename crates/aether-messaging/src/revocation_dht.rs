//! slice4: standalone signed revocation-list record on the
//! public mainline DHT.
//!
//! The device-membership record (`device_membership_dht`)
//! names the *living* devices; absence is ambiguous to a
//! peer who never saw the device. This record names the
//! *dead*: an explicit, hybrid-signed list of revoked device
//! ids with revocation times, published under its own epoch
//! slot (first-contact `Devices` kind, slot 1 — membership
//! is slot 0) derived from the identity fingerprint, daily
//! epoch rotation, fetch covering every epoch a valid list
//! can sit in, exactly like the first-contact records. Slot
//! keys are publicly derivable; authenticity is the inner
//! hybrid signature bound to the fingerprint, so a squatter
//! can deny but
//! never impersonate or un-revoke.
//!
//! Mandatory fetch-verify before peer device fan-out: a
//! sender must hold a fresh (TTL-bounded) verified list for
//! the peer identity before copies go to that peer's
//! secondary devices. [`RevocationCache`] is the pure
//! decision core — fresh cache filters revoked targets,
//! stale/missing cache yields
//! [`FanoutDecision::NeedsFetch`] and the caller fails
//! honest (primary copy only, logged) rather than fanning
//! out to a possibly-revoked device on stale facts.
//!
//! Privacy: device ids + revocation times only, never names
//! or platforms. Anyone who knows the fingerprint can learn
//! revoked device ids and timing — the same property the
//! membership record already has. Nothing runs with DHT
//! discovery off (app layer).

use std::collections::BTreeMap;
use std::time::Duration;

use aether_crypto::Identity;
use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use aether_p2p::{RecordReceipt, RendezvousDht};
use serde::{Deserialize, Serialize};

use crate::first_contact_dht::{
    ChunkedFetch, FIRST_CONTACT_MAX_SKEW_MILLIS, FirstContactError, FirstContactRecordKind, Result,
    fetch_chunked, first_contact_epoch, publish_chunked, publish_stamp, record_fetch_epochs,
};

/// Revocation record lifetime cap; owner republishes while
/// online, fetch covers every epoch a valid list can sit
/// in (see `record_fetch_epochs`).
pub const REVOCATION_LIST_TTL_MILLIS: u64 = 2 * 24 * 60 * 60 * 1000;
/// How long a fetched+verified list may authorise fan-out
/// before a mandatory re-fetch. Short: revocation is the
/// one fact that must not ride on stale cache.
pub const REVOCATION_CACHE_TTL_MILLIS: u64 = 15 * 60 * 1_000;
/// Most revoked devices in one list (anti-DoS bound).
pub const MAX_REVOKED_ENTRIES: usize = 256;
/// Epoch slot for the revocation list (membership is 0).
pub const REVOCATION_SLOT: u8 = 1;

const MAGIC: &[u8; 6] = b"AERL01";
const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"aether revocation list dht v1";
const MAX_DEVICE_ID_BYTES: usize = 128;

/// One revoked device in the public list.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevokedEntry {
    /// Endpoint id (hex) of the revoked device.
    pub device_id: String,
    /// When the owner revoked it, Unix millis.
    pub revoked_at_millis: u64,
}

/// A verified revocation list.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevocationList {
    /// Identity fingerprint (hex) this list belongs to.
    pub fingerprint: String,
    /// Monotonic sequence (owner device-list sequence space).
    pub seq: u64,
    /// Revoked devices, sorted by device id, deduplicated.
    pub revoked: Vec<RevokedEntry>,
    /// When built, Unix millis.
    pub created_millis: u64,
    /// When it stops being valid, Unix millis.
    pub expires_millis: u64,
}

impl RevocationList {
    /// Whether `device_id` is revoked by this list.
    #[must_use]
    pub fn contains(&self, device_id: &str) -> bool {
        self.revoked.iter().any(|e| e.device_id == device_id)
    }

    /// `(device_id, revoked_at)` pairs for
    /// `TrustBook::apply_revocation_list`.
    #[must_use]
    pub fn pairs(&self) -> Vec<(String, u64)> {
        self.revoked
            .iter()
            .map(|e| (e.device_id.clone(), e.revoked_at_millis))
            .collect()
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = DOMAIN.to_vec();
        out.extend_from_slice(self.fingerprint.as_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.created_millis.to_be_bytes());
        out.extend_from_slice(&self.expires_millis.to_be_bytes());
        for entry in &self.revoked {
            out.extend_from_slice(
                &u32::try_from(entry.device_id.len())
                    .unwrap_or(u32::MAX)
                    .to_be_bytes(),
            );
            out.extend_from_slice(entry.device_id.as_bytes());
            out.extend_from_slice(&entry.revoked_at_millis.to_be_bytes());
        }
        out
    }

    fn is_sane(&self) -> bool {
        self.revoked.len() <= MAX_REVOKED_ENTRIES
            && self
                .revoked
                .iter()
                .all(|e| !e.device_id.is_empty() && e.device_id.len() <= MAX_DEVICE_ID_BYTES)
            && {
                let mut seen = std::collections::BTreeSet::new();
                self.revoked.iter().all(|e| seen.insert(&e.device_id))
            }
            && self.expires_millis > self.created_millis
            && self.expires_millis - self.created_millis <= REVOCATION_LIST_TTL_MILLIS
    }
}

/// Build the signed revocation-list payload. Entries are
/// sorted/deduplicated (newest revocation time wins per
/// device) so the signed bytes are canonical.
///
/// # Errors
/// Too many entries or a bad device id.
pub fn build_revocation_list(
    identity: &Identity,
    seq: u64,
    entries: &[RevokedEntry],
    now_millis: u64,
) -> Result<Vec<u8>> {
    let mut by_id: BTreeMap<String, u64> = BTreeMap::new();
    for entry in entries {
        if entry.device_id.is_empty() || entry.device_id.len() > MAX_DEVICE_ID_BYTES {
            return Err(FirstContactError::Invalid(
                "revocation device id out of range".into(),
            ));
        }
        let slot = by_id.entry(entry.device_id.clone()).or_insert(0);
        *slot = (*slot).max(entry.revoked_at_millis);
    }
    if by_id.len() > MAX_REVOKED_ENTRIES {
        return Err(FirstContactError::Invalid(
            "too many revocation entries".into(),
        ));
    }
    let list = RevocationList {
        fingerprint: identity.fingerprint(),
        seq,
        revoked: by_id
            .into_iter()
            .map(|(device_id, revoked_at_millis)| RevokedEntry {
                device_id,
                revoked_at_millis,
            })
            .collect(),
        created_millis: now_millis,
        expires_millis: now_millis.saturating_add(REVOCATION_LIST_TTL_MILLIS),
    };
    if !list.is_sane() {
        return Err(FirstContactError::Invalid(
            "revocation list not sane".into(),
        ));
    }
    let signature = identity.sign(&list.signing_bytes());
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&list.seq.to_be_bytes());
    out.extend_from_slice(&list.created_millis.to_be_bytes());
    out.extend_from_slice(&list.expires_millis.to_be_bytes());
    out.extend_from_slice(
        &u16::try_from(list.revoked.len())
            .map_err(|_| FirstContactError::Invalid("too many entries".into()))?
            .to_be_bytes(),
    );
    for entry in &list.revoked {
        out.extend_from_slice(
            &u32::try_from(entry.device_id.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(entry.device_id.as_bytes());
        out.extend_from_slice(&entry.revoked_at_millis.to_be_bytes());
    }
    out.extend_from_slice(&signature.to_bytes());
    Ok(out)
}

/// Parse + verify a revocation-list payload against the
/// exchanged peer identity. The fingerprint is bound into
/// the signed bytes, so a list lifted from another
/// identity's slots never verifies here.
///
/// # Errors
/// Malformed, expired/future-dated, insane, or bad signature.
pub fn parse_revocation_list(
    payload: &[u8],
    fingerprint: &str,
    public: &HybridVerifyingKey,
    now_millis: u64,
) -> Result<RevocationList> {
    let invalid = |m: &str| FirstContactError::Invalid(m.into());
    // Header: magic 6 + version 1 + seq/created/expires 24 + count 2.
    if payload.len() < 33 || &payload[..6] != MAGIC || payload[6] != VERSION {
        return Err(invalid("bad revocation-list magic/version"));
    }
    let read_u64 = |at: usize| -> u64 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&payload[at..at + 8]);
        u64::from_be_bytes(buf)
    };
    let seq = read_u64(7);
    let created_millis = read_u64(15);
    let expires_millis = read_u64(23);
    let count = usize::from(u16::from_be_bytes([payload[31], payload[32]]));
    if count > MAX_REVOKED_ENTRIES {
        return Err(invalid("revocation-list count out of range"));
    }
    let mut at = 33usize;
    let mut revoked = Vec::with_capacity(count);
    for _ in 0..count {
        if at + 4 > payload.len() {
            return Err(invalid("revocation list truncated"));
        }
        let len = u32::from_be_bytes([
            payload[at],
            payload[at + 1],
            payload[at + 2],
            payload[at + 3],
        ]) as usize;
        at += 4;
        if len == 0 || len > MAX_DEVICE_ID_BYTES || at + len + 8 > payload.len() {
            return Err(invalid("revocation device id length out of range"));
        }
        let device_id = String::from_utf8(payload[at..at + len].to_vec())
            .map_err(|_| invalid("revocation device id not utf8"))?;
        at += len;
        revoked.push(RevokedEntry {
            device_id,
            revoked_at_millis: read_u64(at),
        });
        at += 8;
    }
    let list = RevocationList {
        fingerprint: fingerprint.trim().to_ascii_lowercase(),
        seq,
        revoked,
        created_millis,
        expires_millis,
    };
    if !list.is_sane()
        || expires_millis <= now_millis
        || created_millis > now_millis.saturating_add(FIRST_CONTACT_MAX_SKEW_MILLIS)
    {
        return Err(invalid("revocation list insane or stale"));
    }
    let signature = HybridSignature::from_bytes(&payload[at..])
        .map_err(|e| FirstContactError::Crypto(format!("revocation signature: {e}")))?;
    HybridSigningKeypair::verify(public, &list.signing_bytes(), &signature)
        .map_err(|e| FirstContactError::Crypto(format!("revocation verify: {e}")))?;
    Ok(list)
}

/// Publish/refresh our revocation list under our
/// fingerprint's epoch slot. Returns the weakest chunk
/// receipt (`stored_at == 0` = reached nobody; retry, never
/// report as published).
///
/// # Errors
/// Build failure or DHT transport failure.
pub async fn publish_revocation_list(
    dht: &RendezvousDht,
    identity: &Identity,
    seq: u64,
    entries: &[RevokedEntry],
    now_millis: u64,
) -> Result<RecordReceipt> {
    let payload = build_revocation_list(identity, seq, entries, now_millis)?;
    // Epoch + seq from the publish stamp, exactly like the
    // identity record / deposit: a round that started before
    // midnight must not publish into yesterday's epoch with
    // a stale seq that loses to the copy already there.
    let stamp = publish_stamp(now_millis, crate::now_millis());
    publish_chunked(
        dht,
        &identity.fingerprint(),
        FirstContactRecordKind::Devices,
        REVOCATION_SLOT,
        first_contact_epoch(stamp),
        &payload,
        now_millis,
        now_millis.saturating_add(REVOCATION_LIST_TTL_MILLIS),
        stamp,
    )
    .await
}

/// Outcome of fetching a peer's revocation list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevocationFetch {
    /// Verified list (signature + fingerprint + freshness).
    Found(RevocationList),
    /// DHT answered: no record in any TTL-window epoch. This
    /// is a positive "nothing published" answer, distinct
    /// from a
    /// timeout — the caller may treat it as an empty list
    /// for the cache TTL, never as proof forever.
    NotFound,
    /// Bytes present but failed validation (squatter/stale).
    Invalid,
    /// slice4: two owner-signed lists at the same seq with
    /// different content (equivocation / seq reuse). The
    /// union of both lists' entries: neither list may
    /// authorise fan-out or be cached/applied as a list,
    /// but every device either copy revokes is a signed
    /// revocation fact and must tombstone inbound too.
    Equivocated {
        /// The conflicting sequence.
        seq: u64,
        /// Union of both lists' revoked entries.
        revoked: Vec<RevokedEntry>,
    },
    /// No answer in time; says nothing about existence.
    TimedOut,
}

/// Fetch + verify a peer's revocation list across every
/// epoch a valid list can sit in.
///
/// # Errors
/// Only a malformed fingerprint.
pub async fn fetch_revocation_list(
    dht: &RendezvousDht,
    fingerprint: &str,
    public: &HybridVerifyingKey,
    now_millis: u64,
    timeout: Duration,
) -> Result<RevocationFetch> {
    // slice4 R1 P0-3: fetch every epoch in the TTL window
    // and take the highest sequence — returning the first
    // found let an older-epoch (or squatted current-epoch)
    // empty list roll back a newer revocation; and a 2-day
    // TTL list published late in epoch E is still valid in
    // E+2, past a current+previous window.
    let mut saw_invalid = false;
    let mut saw_timeout = false;
    // slice4: equal-seq different-content across epochs is
    // equivocation; remember its seq so the outcome can
    // refuse both copies instead of first-epoch-wins.
    let mut conflict: Option<(u64, Vec<RevokedEntry>)> = None;
    let mut best: Option<RevocationList> = None;
    for candidate in record_fetch_epochs(now_millis, REVOCATION_LIST_TTL_MILLIS) {
        match fetch_chunked(
            dht,
            fingerprint,
            FirstContactRecordKind::Devices,
            REVOCATION_SLOT,
            candidate,
            now_millis,
            timeout,
        )
        .await?
        {
            ChunkedFetch::Found { payload, .. } => {
                match parse_revocation_list(&payload, fingerprint, public, now_millis) {
                    Ok(list) => match &best {
                        None => best = Some(list),
                        Some(current) if list.seq > current.seq => best = Some(list),
                        Some(current)
                            if list.seq == current.seq
                                && crate::trust::revocation_content_hash(&list.pairs())
                                    != crate::trust::revocation_content_hash(&current.pairs()) =>
                        {
                            // Same seq, different content across
                            // epochs: equivocation, trust neither
                            // copy — surface Invalid unless a
                            // strictly higher seq also exists.
                            let mut union: BTreeMap<String, u64> = BTreeMap::new();
                            for entry in current.revoked.iter().chain(list.revoked.iter()) {
                                let slot = union.entry(entry.device_id.clone()).or_insert(0);
                                *slot = (*slot).max(entry.revoked_at_millis);
                            }
                            conflict = Some((
                                list.seq,
                                union
                                    .into_iter()
                                    .map(|(device_id, revoked_at_millis)| RevokedEntry {
                                        device_id,
                                        revoked_at_millis,
                                    })
                                    .collect(),
                            ));
                        }
                        Some(_) => {}
                    },
                    Err(_) => saw_invalid = true,
                }
            }
            ChunkedFetch::NotFound => {}
            ChunkedFetch::Invalid(_) => saw_invalid = true, // urgent-rx
            ChunkedFetch::TimedOut => saw_timeout = true,
        }
    }
    Ok(revocation_fetch_outcome(
        best,
        conflict,
        saw_invalid,
        saw_timeout,
    ))
}

/// slice4: pure fetch-outcome choice. A verified list
/// beats squatter garbage / timeouts in the other epoch,
/// but an equal-seq content conflict at the best seq is
/// equivocation: neither copy authorises anything
/// (fan-out stays held, cache/book unchanged) until a
/// strictly higher seq resolves it. This matches the
/// cache/book equal-seq refusal — first-seen must not win
/// by epoch order.
#[must_use]
pub fn revocation_fetch_outcome(
    best: Option<RevocationList>,
    conflict: Option<(u64, Vec<RevokedEntry>)>,
    saw_invalid: bool,
    saw_timeout: bool,
) -> RevocationFetch {
    if let Some(list) = best {
        if let Some((seq, revoked)) = conflict
            && seq == list.seq
        {
            return RevocationFetch::Equivocated { seq, revoked };
        }
        return RevocationFetch::Found(list);
    }
    if saw_invalid || conflict.is_some() {
        RevocationFetch::Invalid
    } else if saw_timeout {
        RevocationFetch::TimedOut
    } else {
        RevocationFetch::NotFound
    }
}

/// One cached verified list (or verified absence).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedRevocation {
    /// The verified list; `None` = DHT answered `NotFound` at
    /// fetch time (empty list for the TTL, honestly labelled).
    pub list: Option<RevocationList>,
    /// When the fetch verified, Unix millis.
    pub fetched_at_millis: u64,
}

impl CachedRevocation {
    /// Whether this cache entry may still authorise fan-out.
    #[must_use]
    pub fn is_fresh(&self, now_millis: u64) -> bool {
        now_millis.saturating_sub(self.fetched_at_millis) < REVOCATION_CACHE_TTL_MILLIS
            && self
                .list
                .as_ref()
                .is_none_or(|list| list.expires_millis > now_millis)
    }
}

/// Fan-out verdict from the revocation cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FanoutDecision {
    /// Fresh verified facts: fan out to exactly these
    /// targets (revoked devices already filtered out).
    Allow {
        /// Targets cleared for a copy.
        targets: Vec<String>,
        /// Targets removed as revoked.
        revoked_filtered: Vec<String>,
    },
    /// No fresh verified list: caller must fetch-verify
    /// first and fail honest meanwhile (primary copy only).
    NeedsFetch,
}

/// TTL cache of verified revocation lists by fingerprint.
/// Serialisable so the app persists it in the encrypted
/// store; freshness is always re-checked against the clock.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevocationCache {
    entries: BTreeMap<String, CachedRevocation>,
    /// slice4 R1 P0-3: persisted high-water (seq, content
    /// hash) per fingerprint. Survives TTL prune, so a
    /// replayed old/empty list can never roll the cache
    /// back even after the fresh entry expires.
    #[serde(default)]
    high_water: BTreeMap<String, (u64, String)>,
}

impl RevocationCache {
    /// Empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a verified fetch outcome, monotonically
    /// (slice4 R1 P0-3). Returns true when recorded.
    /// Rejected (cache unchanged): a list older than the
    /// high-water seq, same-seq different content, and
    /// verified absence (`None`) once any list was seen —
    /// `NotFound` after a revocation existed is churn/squat,
    /// never an un-revocation. `Invalid` / `TimedOut` must
    /// never be recorded here at all.
    pub fn record(
        &mut self,
        fingerprint: &str,
        list: Option<RevocationList>,
        now_millis: u64,
    ) -> bool {
        let key = fingerprint.to_ascii_lowercase();
        // slice4: never cache a list under another
        // identity's fingerprint (cache/book divergence by
        // caller mistake would filter/ban the wrong peer).
        if list
            .as_ref()
            .is_some_and(|list| list.fingerprint.to_ascii_lowercase() != key)
        {
            return false;
        }
        match &list {
            None => {
                if self.high_water.contains_key(&key)
                    || self
                        .entries
                        .get(&key)
                        .is_some_and(|cached| cached.list.is_some())
                {
                    return false;
                }
            }
            Some(list) => {
                let hash = crate::trust::revocation_content_hash(&list.pairs());
                if let Some((seq, known_hash)) = self.high_water.get(&key)
                    && (list.seq < *seq || (list.seq == *seq && hash != *known_hash))
                {
                    return false;
                }
                self.high_water.insert(key.clone(), (list.seq, hash));
            }
        }
        self.entries.insert(
            key,
            CachedRevocation {
                list,
                fetched_at_millis: now_millis,
            },
        );
        true
    }

    /// Cached entry for a fingerprint, fresh or not.
    #[must_use]
    pub fn get(&self, fingerprint: &str) -> Option<&CachedRevocation> {
        self.entries.get(&fingerprint.to_ascii_lowercase())
    }

    /// Mandatory pre-fan-out check: only a fresh verified
    /// list (or fresh verified absence) clears secondary
    /// device copies. The primary target is the caller's
    /// own decision; this filters `targets` as given.
    #[must_use]
    pub fn fanout_decision(
        &self,
        fingerprint: &str,
        targets: &[String],
        now_millis: u64,
    ) -> FanoutDecision {
        let Some(cached) = self.get(fingerprint) else {
            return FanoutDecision::NeedsFetch;
        };
        if !cached.is_fresh(now_millis) {
            return FanoutDecision::NeedsFetch;
        }
        let mut allowed = Vec::new();
        let mut revoked_filtered = Vec::new();
        for target in targets {
            if cached
                .list
                .as_ref()
                .is_some_and(|list| list.contains(target))
            {
                revoked_filtered.push(target.clone());
            } else {
                allowed.push(target.clone());
            }
        }
        FanoutDecision::Allow {
            targets: allowed,
            revoked_filtered,
        }
    }

    /// Drop expired entries (housekeeping; freshness is
    /// enforced on read regardless). High-water marks are
    /// kept forever — they are the rollback guard.
    pub fn prune(&mut self, now_millis: u64) {
        self.entries.retain(|_, cached| cached.is_fresh(now_millis));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, at: u64) -> RevokedEntry {
        RevokedEntry {
            device_id: id.into(),
            revoked_at_millis: at,
        }
    }

    #[test]
    fn revocation_list_round_trip_and_wrong_identity_rejected() {
        let identity = Identity::generate();
        let stranger = Identity::generate();
        let payload = build_revocation_list(
            &identity,
            9,
            &[
                entry("tablet", 100),
                entry("phone-old", 90),
                entry("tablet", 110),
            ],
            10_000,
        )
        .unwrap();
        let parsed = parse_revocation_list(
            &payload,
            &identity.fingerprint(),
            &identity.signing_public(),
            11_000,
        )
        .unwrap();
        assert_eq!(parsed.seq, 9);
        assert_eq!(parsed.revoked.len(), 2, "deduplicated");
        assert!(parsed.contains("tablet"));
        assert_eq!(
            parsed
                .revoked
                .iter()
                .find(|e| e.device_id == "tablet")
                .unwrap()
                .revoked_at_millis,
            110,
            "newest revocation time wins"
        );
        // Lifted into another identity's slots: never verifies.
        assert!(
            parse_revocation_list(
                &payload,
                &stranger.fingerprint(),
                &stranger.signing_public(),
                11_000,
            )
            .is_err()
        );
        // Expired: refused, never applied.
        assert!(
            parse_revocation_list(
                &payload,
                &identity.fingerprint(),
                &identity.signing_public(),
                10_000 + REVOCATION_LIST_TTL_MILLIS + 1,
            )
            .is_err()
        );
        // Tampered byte: signature fails.
        let mut tampered = payload.clone();
        tampered[40] ^= 1;
        assert!(
            parse_revocation_list(
                &tampered,
                &identity.fingerprint(),
                &identity.signing_public(),
                11_000,
            )
            .is_err()
        );
    }

    #[test]
    fn empty_list_is_a_valid_signed_fact() {
        let identity = Identity::generate();
        let payload = build_revocation_list(&identity, 1, &[], 10_000).unwrap();
        let parsed = parse_revocation_list(
            &payload,
            &identity.fingerprint(),
            &identity.signing_public(),
            10_500,
        )
        .unwrap();
        assert_eq!(
            parsed.revoked,
            [] as [crate::revocation_dht::RevokedEntry; 0]
        );
    }

    #[test]
    fn cache_ttl_gates_fanout_and_filters_revoked() {
        let identity = Identity::generate();
        let fp = identity.fingerprint();
        let targets = vec!["primary".to_string(), "tablet".to_string()];
        let mut cache = RevocationCache::new();
        // No verified facts: mandatory fetch, fail honest.
        assert_eq!(
            cache.fanout_decision(&fp, &targets, 10_000),
            FanoutDecision::NeedsFetch
        );
        let payload =
            build_revocation_list(&identity, 3, &[entry("tablet", 9_000)], 10_000).unwrap();
        let list =
            parse_revocation_list(&payload, &fp, &identity.signing_public(), 10_000).unwrap();
        cache.record(&fp, Some(list), 10_000);
        assert_eq!(
            cache.fanout_decision(&fp, &targets, 10_500),
            FanoutDecision::Allow {
                targets: vec!["primary".to_string()],
                revoked_filtered: vec!["tablet".to_string()],
            }
        );
        // Past the TTL the same cache authorises nothing.
        assert_eq!(
            cache.fanout_decision(&fp, &targets, 10_000 + REVOCATION_CACHE_TTL_MILLIS),
            FanoutDecision::NeedsFetch
        );
        // Verified absence is fresh for the TTL only — and
        // only for an identity with no list ever seen
        // (slice4 R1 P0-3: Some -> None never downgrades).
        let other_fp = Identity::generate().fingerprint();
        assert!(cache.record(&other_fp, None, 20_000));
        assert!(matches!(
            cache.fanout_decision(&other_fp, &targets, 20_500),
            FanoutDecision::Allow { .. }
        ));
        cache.prune(20_000 + REVOCATION_CACHE_TTL_MILLIS + 1);
        assert!(cache.get(&other_fp).is_none());
    }

    #[test]
    fn cache_rollback_newer_to_older_and_some_to_none_rejected() {
        // slice4 R1 P0-3
        let identity = Identity::generate();
        let fp = identity.fingerprint();
        let targets = vec!["primary".to_string(), "tablet".to_string()];
        let build = |seq: u64, entries: &[RevokedEntry], at: u64| {
            let payload = build_revocation_list(&identity, seq, entries, at).unwrap();
            parse_revocation_list(&payload, &fp, &identity.signing_public(), at).unwrap()
        };
        let mut cache = RevocationCache::new();
        // Newer list revoking tablet.
        assert!(cache.record(
            &fp,
            Some(build(5, &[entry("tablet", 9_000)], 10_000)),
            10_000
        ));
        // Older empty list replay: rejected, tablet stays filtered.
        assert!(!cache.record(&fp, Some(build(3, &[], 10_500)), 10_500));
        assert_eq!(
            cache.fanout_decision(&fp, &targets, 10_600),
            FanoutDecision::Allow {
                targets: vec!["primary".to_string()],
                revoked_filtered: vec!["tablet".to_string()],
            }
        );
        // Same seq, different content: rejected.
        assert!(!cache.record(&fp, Some(build(5, &[], 10_700)), 10_700));
        // Some -> None (NotFound downgrade): rejected.
        assert!(!cache.record(&fp, None, 10_800));
        // Even after TTL prune, high-water rejects rollback
        // and absence; a genuinely newer list is accepted.
        cache.prune(10_000 + REVOCATION_CACHE_TTL_MILLIS + 1);
        assert!(!cache.record(&fp, Some(build(4, &[], 20_000)), 20_000));
        assert!(!cache.record(&fp, None, 20_000));
        assert!(cache.record(
            &fp,
            Some(build(6, &[entry("tablet", 9_000)], 20_000)),
            20_000
        ));
    }

    #[test]
    fn slice4_cache_record_rejects_fingerprint_mismatch() {
        let identity = Identity::generate();
        let other = Identity::generate();
        let payload =
            build_revocation_list(&identity, 3, &[entry("tablet", 9_000)], 10_000).unwrap();
        let list = parse_revocation_list(
            &payload,
            &identity.fingerprint(),
            &identity.signing_public(),
            10_000,
        )
        .unwrap();
        let mut cache = RevocationCache::new();
        assert!(
            !cache.record(&other.fingerprint(), Some(list), 10_000),
            "a list must never be cached under another identity"
        );
        assert!(cache.get(&other.fingerprint()).is_none());
    }

    #[test]
    fn slice4_equal_seq_conflict_across_epochs_is_invalid_not_first_wins() {
        let identity = Identity::generate();
        let fp = identity.fingerprint();
        let build = |seq: u64, entries: &[RevokedEntry], at: u64| {
            let payload = build_revocation_list(&identity, seq, entries, at).unwrap();
            parse_revocation_list(&payload, &fp, &identity.signing_public(), at).unwrap()
        };
        let held = build(5, &[entry("tablet", 9_000)], 10_000);
        // Same seq, different content in the other epoch:
        // equivocation — neither copy may authorise fan-out.
        assert_eq!(
            revocation_fetch_outcome(
                Some(held.clone()),
                Some((5, vec![entry("tablet", 9_000)])),
                false,
                false
            ),
            RevocationFetch::Equivocated {
                seq: 5,
                revoked: vec![entry("tablet", 9_000)]
            }
        );
        // A strictly higher seq resolves the conflict.
        let newer = build(6, &[entry("tablet", 9_000)], 10_500);
        assert_eq!(
            revocation_fetch_outcome(Some(newer), Some((5, vec![])), false, false),
            RevocationFetch::Found(build(6, &[entry("tablet", 9_000)], 10_500))
        );
        // Garbage/timeout in the other epoch does not
        // invalidate a verified list.
        assert_eq!(
            revocation_fetch_outcome(Some(held), None, true, true),
            RevocationFetch::Found(build(5, &[entry("tablet", 9_000)], 10_000))
        );
    }
}
