//! V8 revocation rollback negatives, black-box over the
//! public API only (`aether_messaging::revocation_dht` +
//! `aether_messaging::trust`).
//!
//! A verified revocation list is a monotonic fact: once a
//! cache/trust book holds seq N revoking a device, no later
//! fetch outcome may roll it back — not an older signed list
//! replayed from a previous DHT epoch, not a same-seq list
//! with different contents, and not a `None` (DHT answered
//! `NotFound`) outcome, which says nothing about a list that
//! was already verified. Each refusal also asserts the held
//! state is unchanged, including the cache fetch timestamp
//! (a rejected rollback must not extend freshness either).

use aether_crypto::Identity;
use aether_messaging::revocation_dht::{
    FanoutDecision, RevocationCache, RevocationList, RevokedEntry, build_revocation_list,
    parse_revocation_list,
};
use aether_messaging::trust::{RevocationOutcome, TrustBook};

const TABLET: &str = "tablet";
const PHONE: &str = "phone";

fn entry(id: &str, at: u64) -> RevokedEntry {
    RevokedEntry {
        device_id: id.to_string(),
        revoked_at_millis: at,
    }
}

/// A list that really went through build + parse/verify, the
/// way a fetched DHT record reaches the cache.
fn verified_list(
    identity: &Identity,
    seq: u64,
    entries: &[RevokedEntry],
    now_millis: u64,
) -> RevocationList {
    let payload =
        build_revocation_list(identity, seq, entries, now_millis).expect("build revocation list");
    parse_revocation_list(
        &payload,
        &identity.fingerprint(),
        &identity.signing_public(),
        now_millis,
    )
    .expect("parse revocation list")
}

fn fanout(cache: &RevocationCache, fingerprint: &str, now_millis: u64) -> FanoutDecision {
    cache.fanout_decision(
        fingerprint,
        &[PHONE.to_string(), TABLET.to_string()],
        now_millis,
    )
}

#[test]
fn cache_newer_then_older_seq_rollback_rejected() {
    let identity = Identity::generate();
    let fingerprint = identity.fingerprint();
    let mut cache = RevocationCache::new();

    // Seq 10 revokes the tablet; this is the held fact.
    let newer = verified_list(&identity, 10, &[entry(TABLET, 9_000)], 10_000);
    assert!(cache.record(&fingerprint, Some(newer), 10_000));

    // A replayed seq 9 list (previous DHT epoch, empty) is
    // fetched later. Later fetch time must not beat higher seq.
    let older = verified_list(&identity, 9, &[], 11_000);
    assert!(
        !cache.record(&fingerprint, Some(older), 11_000),
        "older seq refused"
    );

    let cached = cache.get(&fingerprint).expect("cache entry held");
    let held = cached.list.as_ref().expect("held list still present");
    assert_eq!(held.seq, 10, "older seq must not replace newer seq");
    assert!(held.contains(TABLET), "revoked device stays revoked");
    assert_eq!(
        cached.fetched_at_millis, 10_000,
        "rejected rollback must not refresh the cache timestamp"
    );
    assert_eq!(
        fanout(&cache, &fingerprint, 11_500),
        FanoutDecision::Allow {
            targets: vec![PHONE.to_string()],
            revoked_filtered: vec![TABLET.to_string()],
        },
        "fan-out still filters the revoked tablet"
    );
}

#[test]
fn cache_some_then_none_absence_rollback_rejected() {
    let identity = Identity::generate();
    let fingerprint = identity.fingerprint();
    let mut cache = RevocationCache::new();

    let list = verified_list(&identity, 10, &[entry(TABLET, 9_000)], 10_000);
    assert!(cache.record(&fingerprint, Some(list), 10_000));

    // DHT now answers NotFound (record expired, squatted, or
    // the previous-epoch slot is empty). Verified absence
    // cannot un-revoke a device a verified list already named
    // while that list is still fresh.
    assert!(
        !cache.record(&fingerprint, None, 11_000),
        "None after Some refused"
    );

    let cached = cache.get(&fingerprint).expect("cache entry held");
    let held = cached
        .list
        .as_ref()
        .expect("Some must not roll back to None");
    assert_eq!(held.seq, 10);
    assert!(held.contains(TABLET), "revoked device stays revoked");
    assert_eq!(
        cached.fetched_at_millis, 10_000,
        "rejected rollback must not refresh the cache timestamp"
    );
    assert_eq!(
        fanout(&cache, &fingerprint, 11_500),
        FanoutDecision::Allow {
            targets: vec![PHONE.to_string()],
            revoked_filtered: vec![TABLET.to_string()],
        },
        "fan-out still filters the revoked tablet"
    );
}

#[test]
fn cache_equal_seq_conflicting_list_rejected_as_stale() {
    let identity = Identity::generate();
    let fingerprint = identity.fingerprint();
    let mut cache = RevocationCache::new();

    let held_list = verified_list(&identity, 10, &[entry(TABLET, 9_000)], 10_000);
    assert!(cache.record(&fingerprint, Some(held_list), 10_000));

    // Same seq, different contents (tablet dropped), built and
    // fetched later. Equal seq is not newer: stale, ignored.
    let conflicting = verified_list(&identity, 10, &[], 11_000);
    assert!(
        !cache.record(&fingerprint, Some(conflicting), 11_000),
        "equal-seq conflict refused"
    );

    let cached = cache.get(&fingerprint).expect("cache entry held");
    let held = cached.list.as_ref().expect("held list still present");
    assert_eq!(held.seq, 10);
    assert!(
        held.contains(TABLET),
        "same-seq list must not un-revoke the tablet"
    );
    assert_eq!(
        fanout(&cache, &fingerprint, 11_500),
        FanoutDecision::Allow {
            targets: vec![PHONE.to_string()],
            revoked_filtered: vec![TABLET.to_string()],
        },
        "fan-out still filters the revoked tablet"
    );
}

#[test]
fn trust_book_stale_revocation_seq_rejected() {
    let mut book = TrustBook::new();

    // Seq 5 revokes the tablet.
    assert_eq!(
        book.apply_revocation_list("bob", 5, &[(TABLET.to_string(), 9_000)], 10_000),
        RevocationOutcome::Applied {
            revoked: vec![TABLET.to_string()],
        }
    );
    assert!(book.device_banned("bob", TABLET));

    // Replayed older seq 3 naming a different device: stale,
    // changes nothing (per the documented monotonic contract).
    assert_eq!(
        book.apply_revocation_list("bob", 3, &[(PHONE.to_string(), 8_000)], 11_000),
        RevocationOutcome::Stale,
        "older revocation seq is a replay"
    );
    assert!(book.device_banned("bob", TABLET), "tablet stays revoked");
    assert!(
        !book.device_banned("bob", PHONE),
        "stale list must not tombstone new devices"
    );

    // Equal seq with different contents is equivocation,
    // not a replay: RejectedInvalid (same semantics as the
    // cache layer and the internal trust tests). Only
    // same-seq + same-content is the idempotent Stale.
    assert_eq!(
        book.apply_revocation_list("bob", 5, &[(PHONE.to_string(), 11_500)], 12_000),
        RevocationOutcome::RejectedInvalid,
        "equal revocation seq with different content is a fork"
    );
    assert!(book.device_banned("bob", TABLET), "tablet stays revoked");
    assert!(
        !book.device_banned("bob", PHONE),
        "equal-seq list must not tombstone new devices"
    );

    // Same seq + same content is the idempotent replay.
    assert_eq!(
        book.apply_revocation_list("bob", 5, &[(TABLET.to_string(), 9_000)], 13_000),
        RevocationOutcome::Stale,
        "equal revocation seq with same content is a replay"
    );
    assert!(book.device_banned("bob", TABLET), "tablet stays revoked");
}

#[test]
fn cache_newer_seq_replaces_older_and_none_then_some() {
    // Positive control: monotonicity must not freeze the
    // cache. Verified absence first, then a list, then a
    // strictly newer list all take effect.
    let identity = Identity::generate();
    let fingerprint = identity.fingerprint();
    let mut cache = RevocationCache::new();

    assert!(cache.record(&fingerprint, None, 10_000));
    assert_eq!(
        fanout(&cache, &fingerprint, 10_500),
        FanoutDecision::Allow {
            targets: vec![PHONE.to_string(), TABLET.to_string()],
            revoked_filtered: Vec::new(),
        },
        "fresh verified absence clears fan-out"
    );

    let first = verified_list(&identity, 10, &[entry(TABLET, 9_000)], 11_000);
    assert!(cache.record(&fingerprint, Some(first), 11_000));
    let newer = verified_list(
        &identity,
        11,
        &[entry(TABLET, 9_000), entry(PHONE, 11_500)],
        12_000,
    );
    assert!(cache.record(&fingerprint, Some(newer), 12_000));

    let cached = cache.get(&fingerprint).expect("cache entry held");
    let held = cached.list.as_ref().expect("held list present");
    assert_eq!(held.seq, 11, "strictly newer seq replaces older");
    assert!(held.contains(TABLET) && held.contains(PHONE));
    assert_eq!(cached.fetched_at_millis, 12_000);
}
