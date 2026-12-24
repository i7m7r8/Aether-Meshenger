//! DHT-published signed device-membership record: the Jami
//! device-announce / revocation-list mechanism, reimplemented
//! in pure Rust over the same BEP 44 chunked slots as
//! [`crate::first_contact_dht`].
//!
//! # Gap this closes
//!
//! Before this module the signed device list travelled only
//! inside ratchet sessions to own devices and accepted
//! contacts. A peer who was offline when a device was linked
//! or revoked learned nothing until a session with the primary
//! happened to carry the new list — so a revoked (lost/stolen)
//! device kept receiving fan-out copies from every peer who
//! had not synced since, and a newly linked device got no
//! copies. Jami publishes device certificates and a revocation
//! list on the DHT precisely so any peer can learn the current
//! device set with no live session; this is the same mechanism
//! with Aether's hybrid signatures.
//!
//! # Design / privacy
//!
//! The record carries **only** device endpoint ids, the
//! primary flag, the monotonic list `seq`, and timestamps —
//! never device names, platforms, or last-active times (those
//! stay inside the session-carried signed list, accepted
//! contacts only). It is hybrid-signed by the identity and
//! bound to the identity fingerprint, published under the
//! `Devices` slot kind derived from that fingerprint, and
//! refreshed while online. A fetcher who already exchanged the
//! peer identity verifies the signature against it and applies
//! the membership only when `seq` is newer than what it holds:
//! devices absent from a newer membership are revoked
//! (tombstoned locally), devices present are current members.
//! A replayed older record can never resurrect a revoked
//! device, and a squatter's garbage fails the inner signature.
//!
//! Honest limits: anyone who knows the fingerprint can learn
//! the device-id set and link/revoke timing (Jami's device
//! announce has the same property); DHT retention is
//! best-effort, so the owner republishes while online and the
//! session-carried list remains a parallel path. Nothing runs
//! with DHT discovery off.

use std::time::Duration;

use aether_crypto::Identity;
use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use aether_p2p::{DhtRecordStore, RecordReceipt};

use crate::first_contact_dht::{
    ChunkedFetch, FIRST_CONTACT_MAX_SKEW_MILLIS, FirstContactError, FirstContactRecordKind, Result,
    fetch_chunked, first_contact_epoch, publish_chunked, publish_stamp, record_fetch_epochs,
};
use crate::linked_devices::SignedDeviceList;

/// Membership record lifetime cap; the owner republishes while
/// online, and fetch covers every epoch a valid record can
/// sit in (see `record_fetch_epochs`).
pub const DEVICE_MEMBERSHIP_TTL_MILLIS: u64 = 2 * 24 * 60 * 60 * 1000;

const MAGIC: &[u8; 6] = b"AEDM02";
const MAGIC_V1: &[u8; 6] = b"AEDM01";
const VERSION: u8 = 2;
const DOMAIN: &[u8] = b"aether device membership dht v2";
const DOMAIN_V1: &[u8] = b"aether device membership dht v1";
/// Bound on devices in one record (anti-DoS; far above any
/// real device count, matching the signed-list sanity spirit).
const MAX_DEVICES: usize = 64;
const MAX_DEVICE_ID_BYTES: usize = 128;

/// One member device in the public record: id + primary only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberDevice {
    /// Endpoint id (hex) of the device.
    pub device_id: String,
    /// Exactly one member is the primary.
    pub primary: bool,
    /// The device's own identity fingerprint (64 hex) or
    /// empty (pre-announcement link / v1 record). Primary-
    /// signed here, it is the pointer peers use to fetch
    /// that device's own signed DHT announcement (identity/
    /// prekey record) and verify it names `device_id` —
    /// Jami's per-device announce, public-DHT edition.
    pub fingerprint: String,
}

/// A verified device-membership record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceMembership {
    /// Identity fingerprint (hex) this record belongs to.
    pub fingerprint: String,
    /// Monotonic device-list sequence this membership mirrors.
    pub seq: u64,
    /// Current member devices (revoked devices are absent).
    pub devices: Vec<MemberDevice>,
    /// When built, Unix millis.
    pub created_millis: u64,
    /// When it stops being valid, Unix millis.
    pub expires_millis: u64,
}

impl DeviceMembership {
    /// The primary device id, if the record is well-formed.
    #[must_use]
    pub fn primary_id(&self) -> Option<&str> {
        self.devices
            .iter()
            .find(|d| d.primary)
            .map(|d| d.device_id.as_str())
    }

    /// Whether `device_id` is a current member.
    #[must_use]
    pub fn contains(&self, device_id: &str) -> bool {
        self.devices.iter().any(|d| d.device_id == device_id)
    }

    fn signing_bytes(&self) -> Vec<u8> {
        self.signing_bytes_domain(DOMAIN, true)
    }

    fn signing_bytes_domain(&self, domain: &[u8], bind_fingerprint: bool) -> Vec<u8> {
        let mut out = domain.to_vec();
        out.extend_from_slice(self.fingerprint.as_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.created_millis.to_be_bytes());
        out.extend_from_slice(&self.expires_millis.to_be_bytes());
        for device in &self.devices {
            out.extend_from_slice(
                &u32::try_from(device.device_id.len())
                    .unwrap_or(u32::MAX)
                    .to_be_bytes(),
            );
            out.extend_from_slice(device.device_id.as_bytes());
            out.push(u8::from(device.primary));
            if bind_fingerprint {
                out.extend_from_slice(
                    &u32::try_from(device.fingerprint.len())
                        .unwrap_or(u32::MAX)
                        .to_be_bytes(),
                );
                out.extend_from_slice(device.fingerprint.as_bytes());
            }
        }
        out
    }

    fn is_sane(&self) -> bool {
        !self.devices.is_empty()
            && self.devices.len() <= MAX_DEVICES
            && self.devices.iter().filter(|d| d.primary).count() == 1
            && self.devices.iter().all(|d| {
                !d.device_id.is_empty()
                    && d.device_id.len() <= MAX_DEVICE_ID_BYTES
                    && (d.fingerprint.is_empty()
                        || (d.fingerprint.len() == 64
                            && d.fingerprint.bytes().all(|b| b.is_ascii_hexdigit())))
            })
            && {
                let mut seen = std::collections::BTreeSet::new();
                self.devices.iter().all(|d| seen.insert(&d.device_id))
            }
            && self.expires_millis > self.created_millis
            && self.expires_millis - self.created_millis <= DEVICE_MEMBERSHIP_TTL_MILLIS
    }
}

/// Build the membership record mirroring a signed device list.
/// Names/platforms/last-active are stripped here, by design.
///
/// # Errors
/// The list is not sane, or `now_millis` is out of range.
pub fn build_membership(
    identity: &Identity,
    list: &SignedDeviceList,
    now_millis: u64,
) -> Result<Vec<u8>> {
    if !list.is_sane() {
        return Err(FirstContactError::Invalid("device list not sane".into()));
    }
    let membership = DeviceMembership {
        fingerprint: identity.fingerprint(),
        seq: list.seq,
        devices: list
            .devices
            .iter()
            .map(|d| MemberDevice {
                device_id: d.device_id.clone(),
                primary: d.primary,
                fingerprint: d.fingerprint.clone(),
            })
            .collect(),
        created_millis: now_millis,
        expires_millis: now_millis.saturating_add(DEVICE_MEMBERSHIP_TTL_MILLIS),
    };
    if !membership.is_sane() {
        return Err(FirstContactError::Invalid("membership not sane".into()));
    }
    let signature = identity.sign(&membership.signing_bytes());
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&membership.seq.to_be_bytes());
    out.extend_from_slice(&membership.created_millis.to_be_bytes());
    out.extend_from_slice(&membership.expires_millis.to_be_bytes());
    out.extend_from_slice(
        &u16::try_from(membership.devices.len())
            .map_err(|_| FirstContactError::Invalid("too many devices".into()))?
            .to_be_bytes(),
    );
    for device in &membership.devices {
        out.extend_from_slice(
            &u32::try_from(device.device_id.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(device.device_id.as_bytes());
        out.push(u8::from(device.primary));
        out.extend_from_slice(
            &u32::try_from(device.fingerprint.len())
                .map_err(|_| FirstContactError::Invalid("fingerprint too long".into()))?
                .to_be_bytes(),
        );
        out.extend_from_slice(device.fingerprint.as_bytes());
    }
    out.extend_from_slice(&signature.to_bytes());
    Ok(out)
}

/// Parse + verify a membership payload against the peer
/// identity the caller already exchanged/pinned. The
/// fingerprint is bound into the signed bytes, so a record
/// lifted from another identity's slots never verifies here.
///
/// # Errors
/// Malformed, expired/future-dated, insane, or bad signature.
pub fn parse_membership(
    payload: &[u8],
    fingerprint: &str,
    public: &HybridVerifyingKey,
    now_millis: u64,
) -> Result<DeviceMembership> {
    let invalid = |m: &str| FirstContactError::Invalid(m.into());
    // Header: magic 6 + version 1 + seq/created/expires 24 + count 2.
    let v2 = payload.len() >= 33 && &payload[..6] == MAGIC && payload[6] == VERSION;
    let v1 = payload.len() >= 33 && &payload[..6] == MAGIC_V1 && payload[6] == 1;
    if !v1 && !v2 {
        return Err(invalid("bad device-membership magic/version"));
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
    if count == 0 || count > MAX_DEVICES {
        return Err(invalid("device-membership count out of range"));
    }
    let mut at = 33usize;
    let mut devices = Vec::with_capacity(count);
    for _ in 0..count {
        if at + 4 > payload.len() {
            return Err(invalid("device-membership truncated"));
        }
        let len = u32::from_be_bytes([
            payload[at],
            payload[at + 1],
            payload[at + 2],
            payload[at + 3],
        ]) as usize;
        at += 4;
        if len == 0 || len > MAX_DEVICE_ID_BYTES || at + len + 1 > payload.len() {
            return Err(invalid("device-membership id length out of range"));
        }
        let device_id = String::from_utf8(payload[at..at + len].to_vec())
            .map_err(|_| invalid("device-membership id not utf8"))?;
        at += len;
        let primary = match payload[at] {
            0 => false,
            1 => true,
            _ => return Err(invalid("device-membership primary flag")),
        };
        at += 1;
        let fingerprint = if v2 {
            if at + 4 > payload.len() {
                return Err(invalid("device-membership truncated fingerprint"));
            }
            let flen = u32::from_be_bytes([
                payload[at],
                payload[at + 1],
                payload[at + 2],
                payload[at + 3],
            ]) as usize;
            at += 4;
            if flen > 64 || at + flen > payload.len() {
                return Err(invalid("device-membership fingerprint length"));
            }
            let fp = String::from_utf8(payload[at..at + flen].to_vec())
                .map_err(|_| invalid("device-membership fingerprint not utf8"))?;
            at += flen;
            fp
        } else {
            String::new()
        };
        devices.push(MemberDevice {
            device_id,
            primary,
            fingerprint,
        });
    }
    let mut membership = DeviceMembership {
        fingerprint: fingerprint.trim().to_ascii_lowercase(),
        seq,
        devices,
        created_millis,
        expires_millis,
    };
    if !membership.is_sane()
        || expires_millis <= now_millis
        || created_millis > now_millis.saturating_add(FIRST_CONTACT_MAX_SKEW_MILLIS)
    {
        return Err(invalid("device-membership insane or stale"));
    }
    let signature = HybridSignature::from_bytes(&payload[at..])
        .map_err(|e| FirstContactError::Crypto(format!("membership signature: {e}")))?;
    let signed = if v2 {
        membership.signing_bytes()
    } else {
        membership.signing_bytes_domain(DOMAIN_V1, false)
    };
    HybridSigningKeypair::verify(public, &signed, &signature)
        .map_err(|e| FirstContactError::Crypto(format!("membership verify: {e}")))?;
    // Canonicalise device fingerprints only after the
    // signature verified over the bytes as published: the
    // fan-out fetch/deposit paths address slots by these
    // fingerprints and must not depend on the publisher's
    // hex spelling.
    for device in &mut membership.devices {
        device.fingerprint = device.fingerprint.trim().to_ascii_lowercase();
    }
    Ok(membership)
}

/// Publish our membership record under our fingerprint's
/// `Devices` slot for the current epoch. Returns the weakest
/// chunk receipt (`stored_at == 0` = reached nobody; retry,
/// never report as published).
///
/// # Errors
/// Build failure or DHT transport failure.
pub async fn publish_membership(
    dht: &dyn DhtRecordStore,
    identity: &Identity,
    list: &SignedDeviceList,
    now_millis: u64,
) -> Result<RecordReceipt> {
    let payload = build_membership(identity, list, now_millis)?;
    // Epoch + seq from the publish stamp, exactly like the
    // identity record / deposit: a round that started before
    // midnight must not publish into yesterday's epoch with
    // a stale seq that loses to the copy already there.
    let stamp = publish_stamp(now_millis, crate::now_millis());
    publish_chunked(
        dht,
        &identity.fingerprint(),
        FirstContactRecordKind::Devices,
        0,
        first_contact_epoch(stamp),
        &payload,
        now_millis,
        now_millis.saturating_add(DEVICE_MEMBERSHIP_TTL_MILLIS),
        stamp,
    )
    .await
}

/// Outcome of fetching a peer's membership record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MembershipFetch {
    /// Verified membership (signature + fingerprint + freshness).
    Found(DeviceMembership),
    /// DHT answered: no record in any TTL-window epoch.
    NotFound,
    /// Bytes present but failed validation (squatter/stale).
    Invalid,
    /// No answer in time; says nothing about existence.
    TimedOut,
}

/// Fetch + verify a peer's membership across every epoch a
/// valid record can sit in. `public` is the exchanged peer
/// identity key;
/// without it the record cannot be trusted and must not be
/// fetched for application.
///
/// # Errors
/// Only a malformed fingerprint.
pub async fn fetch_membership(
    dht: &dyn DhtRecordStore,
    fingerprint: &str,
    public: &HybridVerifyingKey,
    now_millis: u64,
    timeout: Duration,
    total: Duration,
) -> Result<MembershipFetch> {
    let started = std::time::Instant::now();
    // slice4: fetch every epoch in the TTL window and take
    // the highest seq, exactly like the revocation list.
    // Returning the first (current-epoch) copy let a
    // replayed older membership — anyone can re-put signed
    // bytes into the publicly derivable slot — shadow a
    // newer revocation still living in an older epoch; and
    // a 2-day TTL record published late in epoch E is still
    // valid in E+2, past a current+previous window.
    let mut saw_invalid = false;
    let mut saw_timeout = false;
    let mut found: Vec<DeviceMembership> = Vec::new();
    for candidate in record_fetch_epochs(now_millis, DEVICE_MEMBERSHIP_TTL_MILLIS) {
        // Total deadline across epochs: expiry before every
        // epoch is checked discards any Found copy — applying
        // a current-epoch record without the older-epoch
        // revocation check reopens the stale-shadow hole.
        let Some(remaining) = total.checked_sub(started.elapsed()) else {
            return Ok(MembershipFetch::TimedOut);
        };
        if remaining.is_zero() {
            return Ok(MembershipFetch::TimedOut);
        }
        let fetched = tokio::time::timeout(
            remaining,
            fetch_chunked(
                dht,
                fingerprint,
                FirstContactRecordKind::Devices,
                0,
                candidate,
                now_millis,
                timeout.min(remaining),
            ),
        )
        .await;
        let fetched = match fetched {
            Ok(result) => result?,
            Err(_elapsed) => return Ok(MembershipFetch::TimedOut),
        };
        match fetched {
            ChunkedFetch::Found { payload, .. } => {
                match parse_membership(&payload, fingerprint, public, now_millis) {
                    Ok(membership) => found.push(membership),
                    Err(_) => saw_invalid = true,
                }
            }
            ChunkedFetch::NotFound => {}
            ChunkedFetch::Invalid(_) => saw_invalid = true, // urgent-rx
            ChunkedFetch::TimedOut => saw_timeout = true,
        }
    }
    Ok(membership_fetch_outcome(found, saw_invalid, saw_timeout))
}

/// slice4: pure membership fetch-outcome choice: highest
/// seq wins; equal seq with different membership is
/// equivocation (`Invalid`, neither copy applied — a
/// membership union would resurrect revoked devices);
/// garbage/timeout in one epoch does not invalidate a
/// verified record from the other.
#[must_use]
pub fn membership_fetch_outcome(
    found: Vec<DeviceMembership>,
    saw_invalid: bool,
    saw_timeout: bool,
) -> MembershipFetch {
    let Some(best_seq) = found.iter().map(|m| m.seq).max() else {
        return if saw_invalid {
            MembershipFetch::Invalid
        } else if saw_timeout {
            MembershipFetch::TimedOut
        } else {
            MembershipFetch::NotFound
        };
    };
    let mut best: Vec<DeviceMembership> = found.into_iter().filter(|m| m.seq == best_seq).collect();
    let first = best.remove(0);
    if best.iter().any(|m| m.devices != first.devices) {
        return MembershipFetch::Invalid;
    }
    MembershipFetch::Found(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linked_devices::DeviceRecord;

    fn record(id: &str, primary: bool) -> DeviceRecord {
        DeviceRecord {
            device_id: id.into(),
            name: "Secret Phone Name".into(),
            platform: "android".into(),
            linked_at_millis: 1_000,
            last_active_millis: 2_000,
            primary,
            fingerprint: "ab".repeat(32),
        }
    }

    #[test]
    fn membership_round_trip_strips_names_and_verifies() {
        let identity = Identity::generate();
        let list = SignedDeviceList::sign(
            &identity,
            7,
            vec![record("primary-id", true), record("tablet-id", false)],
        );
        let payload = build_membership(&identity, &list, 10_000).unwrap();
        // Privacy: names/platforms never reach the public record.
        assert!(!payload.windows(6).any(|w| w == b"Secret" || w == b"androi"));
        let parsed = parse_membership(
            &payload,
            &identity.fingerprint(),
            &identity.signing_public(),
            11_000,
        )
        .unwrap();
        assert_eq!(parsed.seq, 7);
        assert_eq!(parsed.primary_id(), Some("primary-id"));
        assert!(parsed.contains("tablet-id"));
        assert_eq!(parsed.devices[0].fingerprint, "ab".repeat(32));
        assert!(!parsed.contains("revoked-id"));
    }

    #[test]
    fn membership_rejects_wrong_identity_and_expiry() {
        let identity = Identity::generate();
        let stranger = Identity::generate();
        let list = SignedDeviceList::sign(&identity, 3, vec![record("primary-id", true)]);
        let payload = build_membership(&identity, &list, 10_000).unwrap();
        // Lifted into another identity's slots: fingerprint is
        // signed, so verification against the stranger fails.
        assert!(
            parse_membership(
                &payload,
                &stranger.fingerprint(),
                &stranger.signing_public(),
                11_000,
            )
            .is_err()
        );
        // Expired records are refused, never applied.
        assert!(
            parse_membership(
                &payload,
                &identity.fingerprint(),
                &identity.signing_public(),
                10_000 + DEVICE_MEMBERSHIP_TTL_MILLIS + 1,
            )
            .is_err()
        );
    }

    #[test]
    fn slice4_membership_choice_highest_seq_and_equal_seq_conflict() {
        let identity = Identity::generate();
        let list = |seq: u64, ids: &[&str]| {
            let devices = ids
                .iter()
                .enumerate()
                .map(|(i, id)| record(id, i == 0))
                .collect();
            let signed = SignedDeviceList::sign(&identity, seq, devices);
            let payload = build_membership(&identity, &signed, 10_000).unwrap();
            parse_membership(
                &payload,
                &identity.fingerprint(),
                &identity.signing_public(),
                10_500,
            )
            .unwrap()
        };
        // Older current-epoch replay must not beat the newer
        // previous-epoch record (revocation fetch parity).
        let older = list(3, &["primary-id", "tablet-id"]);
        let newer = list(4, &["primary-id"]);
        assert_eq!(
            membership_fetch_outcome(vec![older.clone(), newer.clone()], false, false),
            MembershipFetch::Found(newer)
        );
        // Equal seq, different membership: equivocation.
        let conflict = list(3, &["primary-id"]);
        assert_eq!(
            membership_fetch_outcome(vec![older, conflict], false, false),
            MembershipFetch::Invalid
        );
        assert_eq!(
            membership_fetch_outcome(Vec::new(), false, true),
            MembershipFetch::TimedOut
        );
        assert_eq!(
            membership_fetch_outcome(Vec::new(), false, false),
            MembershipFetch::NotFound
        );
    }

    #[test]
    fn slice7_membership_fetchable_for_whole_ttl_and_fingerprints_canonicalised() {
        // Published late in an epoch, fetched two epochs
        // later inside the signed TTL: still Found (the old
        // current+previous window missed it), and device
        // fingerprints come back canonical for fan-out
        // slot addressing whatever spelling was published.
        let identity = Identity::generate();
        let mut primary = record("primary-id", true);
        primary.fingerprint = "AB".repeat(32);
        let list = SignedDeviceList::sign(&identity, 9, vec![primary]);
        let epoch_millis = crate::first_contact_dht::FIRST_CONTACT_EPOCH_MILLIS;
        // Anchor to real now too: publish_stamp takes
        // max(caller, real), so a fixed past `late` would
        // publish into the real epoch once wall time passes
        // it and the fetch window below would miss.
        let base = 1_800_000_000_000u64.max(crate::now_millis());
        let late = (base / epoch_millis + 1) * epoch_millis - 1_000;
        let store = aether_p2p::FakeDhtStore::new();
        let receipt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let receipt = publish_membership(&store, &identity, &list, late)
                    .await
                    .unwrap();
                assert!(receipt.stored_at > 0);
                fetch_membership(
                    &store,
                    &identity.fingerprint().to_ascii_uppercase(),
                    &identity.signing_public(),
                    late + DEVICE_MEMBERSHIP_TTL_MILLIS - 1_000,
                    Duration::from_secs(1),
                    Duration::from_secs(8),
                )
                .await
                .unwrap()
            });
        let MembershipFetch::Found(membership) = receipt else {
            panic!("membership inside its TTL must stay fetchable, got {receipt:?}");
        };
        assert_eq!(membership.seq, 9);
        assert_eq!(membership.devices[0].fingerprint, "ab".repeat(32));
    }
}
