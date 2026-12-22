//! Protocol tests for the volunteer key-watch / wake / endpoint
//! rotation surface, through the public API only.
//!
//! Scope notes (gaps, not silently skipped):
//!
//! - `KeyWatchLease::sign` / `verify` and `KeyWatchRevoke::sign` /
//!   `verify` need `aether_crypto::{Identity, PublicIdentity}`,
//!   which `aether-push` does not re-export and which is not in
//!   this crate's `[dev-dependencies]`, so an integration test
//!   cannot mint or verify a real signature. Leases below are
//!   therefore built as struct literals with a dummy signature
//!   and fed to `KeyWatcher::accept_lease`, whose documented
//!   contract is exactly "a lease the app has already verified".
//!   The watcher state machine, liveness, rotation, revocation,
//!   wake-ping shape and endpoint-exchange protocol are all
//!   exercised for real; only the signature check itself is out
//!   of reach from here (it is covered by the in-crate unit
//!   tests in `src/watch.rs`).
//! - There is no presence type in `aether-push`: presence frames
//!   live in `aether-messaging` (`presence.rs`) and rendezvous
//!   epochs likewise, neither importable from this crate's tests.
//!   The anti-flap property that *does* exist here is the
//!   watcher's dedupe across the current/previous-epoch slot
//!   overlap plus lease rotation; that is what is pinned below.
//! - `KEY_WATCH_MAX_SKEW_MILLIS` is not re-exported from the
//!   crate root, so the documented 5-minute skew is spelled out
//!   as a literal where a boundary depends on it.

use aether_push::{
    EndpointExchange, ExchangeBook, ExchangeTransport, KEY_WATCH_LEASE_TTL_MILLIS,
    KEY_WATCH_MAX_LEASES, KEY_WATCH_WAKE_MIN_INTERVAL_MILLIS, KeyWatchLease, KeyWatcher,
    PushEndpoint, RotationReport, WakeKind, WakeKindMode, WakePing, WatchAction, deposit_hash,
    drive_rotation, is_rotation,
};

const NOW: u64 = 1_800_000_000_000;
/// Documented lease clock-skew tolerance (5 minutes); the const
/// itself is not re-exported from the crate root.
const SKEW_MILLIS: u64 = 5 * 60 * 1_000;
const POLL_MILLIS: u64 = 90_000;

fn fingerprint(seed: u8) -> String {
    format!("{seed:02x}").repeat(32)
}

fn endpoint(url: &str) -> PushEndpoint {
    PushEndpoint::UnifiedPush { url: url.into() }
}

/// A lease as the app would hand it to the watcher *after*
/// signature verification (see module docs): real endpoint
/// encoding, real validity window, dummy signature bytes.
fn lease(seed: u8, issued_millis: u64, nonce: u8) -> KeyWatchLease {
    lease_to(
        seed,
        issued_millis,
        nonce,
        "https://push.example.com/topic-secret",
    )
}

fn lease_to(seed: u8, issued_millis: u64, nonce: u8, url: &str) -> KeyWatchLease {
    KeyWatchLease {
        version: 1,
        owner_fingerprint: fingerprint(seed),
        owner_endpoint_id: fingerprint(0xab),
        endpoint_contact: endpoint(url)
            .to_contact_string()
            .expect("test endpoint encodes")
            .into(),
        issued_millis,
        expires_millis: issued_millis + KEY_WATCH_LEASE_TTL_MILLIS,
        nonce_hex: format!("{nonce:02x}").repeat(16),
        signature_hex: "00".repeat(32),
    }
}

fn wake(fp: &str) -> WatchAction {
    WatchAction::Wake {
        owner_fingerprint: fp.to_string(),
    }
}

// ----------------------------------------------------------------
// Lease liveness: expiry, skew, over-long TTL
// ----------------------------------------------------------------

#[test]
fn lease_liveness_boundaries() {
    let signed = lease(1, NOW, 1);
    assert!(signed.is_live(NOW), "live at issue time");
    assert!(
        signed.is_live(NOW + KEY_WATCH_LEASE_TTL_MILLIS - 1),
        "live one millisecond before expiry"
    );
    assert!(
        !signed.is_live(NOW + KEY_WATCH_LEASE_TTL_MILLIS),
        "dead exactly at expiry (expiry is exclusive)"
    );
    assert!(
        !signed.is_live(NOW + KEY_WATCH_LEASE_TTL_MILLIS + 1),
        "dead after expiry"
    );
    // Issued slightly in the future (owner clock ahead of the
    // watcher's) is tolerated up to the skew bound, not beyond.
    assert!(signed.is_live(NOW - SKEW_MILLIS), "skew edge is live");
    assert!(
        !signed.is_live(NOW - SKEW_MILLIS - 1),
        "beyond skew is not yet valid"
    );
}

#[test]
fn overlong_or_inverted_lease_is_never_live() {
    // A lease claiming a longer-than-TTL window must not extend
    // watching even while `now` sits inside the claimed window:
    // expiry is a hard bound, not owner-asserted.
    let mut overlong = lease(1, NOW, 1);
    overlong.expires_millis = NOW + KEY_WATCH_LEASE_TTL_MILLIS + SKEW_MILLIS + 1;
    assert!(!overlong.is_live(NOW));
    assert!(!overlong.is_live(NOW + KEY_WATCH_LEASE_TTL_MILLIS));

    let mut inverted = lease(1, NOW, 1);
    inverted.expires_millis = NOW;
    assert!(!inverted.is_live(NOW), "zero-length window is dead");

    let mut backwards = lease(1, NOW, 1);
    backwards.expires_millis = NOW - 1;
    assert!(!backwards.is_live(NOW), "expiry before issue is dead");
}

#[test]
fn lease_endpoint_round_trips_and_debug_redacts_it() {
    let signed = lease(1, NOW, 1);
    assert_eq!(
        signed.endpoint(),
        Some(endpoint("https://push.example.com/topic-secret"))
    );
    let debug = format!("{signed:?}");
    assert!(!debug.contains("topic-secret"), "debug leaks endpoint");
    assert!(!debug.contains("push.example.com"), "debug leaks host");

    // A malformed carried endpoint parses to nothing, so the
    // watcher has no ping target to be redirected to.
    let mut malformed = signed;
    malformed.endpoint_contact = "not-a-contact-string".to_string().into();
    assert_eq!(malformed.endpoint(), None);
}

// ----------------------------------------------------------------
// Watcher: expiry / acceptance gates
// ----------------------------------------------------------------

#[test]
fn expired_and_future_leases_are_refused_and_expiry_prunes() {
    let mut watcher = KeyWatcher::new();
    let fp = fingerprint(1);

    // Already expired at acceptance time.
    assert!(!watcher.accept_lease(lease(1, NOW, 1), NOW + KEY_WATCH_LEASE_TTL_MILLIS));
    // Issued beyond the skew tolerance in the future.
    assert!(!watcher.accept_lease(lease(1, NOW + SKEW_MILLIS + 1, 1), NOW));
    assert!(watcher.is_empty());

    assert!(watcher.accept_lease(lease(1, NOW, 1), NOW));
    let old = deposit_hash(b"old sealed deposit");
    let new = deposit_hash(b"new sealed deposit");
    assert_eq!(
        watcher.observe(&fp, &[(old, NOW)], true, NOW),
        WatchAction::None
    );
    assert_eq!(
        watcher.observe(&fp, &[(old, NOW), (new, NOW)], true, NOW + POLL_MILLIS),
        wake(&fp)
    );

    // After expiry the lease neither wakes nor is polled, and
    // the poll plan prunes it so watching stops on its own
    // (a lost revocation self-heals at expiry).
    let after = NOW + KEY_WATCH_LEASE_TTL_MILLIS;
    let later = deposit_hash(b"post-expiry deposit");
    assert_eq!(
        watcher.observe(&fp, &[(later, NOW)], true, after),
        WatchAction::None
    );
    assert_eq!(watcher.poll_plan(after - 1).len(), 1);
    assert_eq!(watcher.poll_plan(after).len(), 0);
    assert_eq!(watcher.len(), 0);
    assert!(watcher.lease_for(&fp).is_none());
}

// ----------------------------------------------------------------
// Watcher: rotation (refresh) must not reset anti-flap state
// ----------------------------------------------------------------

#[test]
fn rotation_keeps_seen_set_baseline_and_rate_clock() {
    let mut watcher = KeyWatcher::new();
    let fp = fingerprint(1);
    assert!(watcher.accept_lease(lease(1, NOW, 1), NOW));

    let old = deposit_hash(b"pre-existing deposit");
    let new = deposit_hash(b"first new deposit");
    assert_eq!(
        watcher.observe(&fp, &[(old, NOW)], true, NOW),
        WatchAction::None
    );
    let wake_at = NOW + POLL_MILLIS;
    assert_eq!(
        watcher.observe(&fp, &[(old, NOW), (new, NOW)], true, wake_at),
        wake(&fp)
    );

    // Owner rotates: fresh nonce, fresh endpoint, later issue.
    let rotated = lease_to(
        1,
        wake_at + 1_000,
        2,
        "https://push.example.com/topic-rotated",
    );
    assert!(watcher.accept_lease(rotated, wake_at + 1_000));
    let held = watcher.lease_for(&fp).expect("rotated lease held");
    assert_eq!(held.nonce_hex, "02".repeat(16));
    assert_eq!(
        held.endpoint(),
        Some(endpoint("https://push.example.com/topic-rotated"))
    );
    assert_eq!(watcher.len(), 1, "rotation replaces, never duplicates");

    // Rotation must not re-baseline or forget seen deposits:
    // the same inbox view stays silent.
    assert_eq!(
        watcher.observe(&fp, &[(old, NOW), (new, NOW)], true, wake_at + 2_000),
        WatchAction::None
    );
    // Nor reset the wake rate clock: a genuinely new deposit
    // inside the original rate window is still swallowed, and
    // (marked seen) is not queued for when the window opens.
    let squatter = deposit_hash(b"squatter garbage deposit");
    assert_eq!(
        watcher.observe(&fp, &[(squatter, NOW)], true, wake_at + 3_000),
        WatchAction::None
    );
    assert_eq!(
        watcher.observe(
            &fp,
            &[(squatter, NOW)],
            true,
            wake_at + KEY_WATCH_WAKE_MIN_INTERVAL_MILLIS + 1
        ),
        WatchAction::None
    );
    // A deposit first seen after the window wakes exactly once.
    let genuine = deposit_hash(b"genuine later deposit");
    let after_window = wake_at + KEY_WATCH_WAKE_MIN_INTERVAL_MILLIS + 2;
    assert_eq!(
        watcher.observe(&fp, &[(genuine, NOW)], true, after_window),
        wake(&fp)
    );
    assert_eq!(
        watcher.observe(&fp, &[(genuine, NOW)], true, after_window + POLL_MILLIS),
        WatchAction::None
    );
}

#[test]
fn refused_rotation_leaves_the_held_lease_untouched() {
    let mut watcher = KeyWatcher::new();
    let fp = fingerprint(1);
    assert!(watcher.accept_lease(lease(1, NOW, 1), NOW));

    // A refresh that is already expired at acceptance (stale
    // replay / clock fault) must not evict the live lease.
    let stale = lease(1, NOW - KEY_WATCH_LEASE_TTL_MILLIS, 2);
    assert!(!watcher.accept_lease(stale, NOW));
    let held = watcher.lease_for(&fp).expect("original lease still held");
    assert_eq!(held.nonce_hex, "01".repeat(16));
    assert_eq!(held.issued_millis, NOW);
}

#[test]
fn wake_rate_limit_boundary_is_exact() {
    let mut watcher = KeyWatcher::new();
    let fp = fingerprint(1);
    assert!(watcher.accept_lease(lease(1, NOW, 1), NOW));
    assert_eq!(watcher.observe(&fp, &[], true, NOW), WatchAction::None);

    let first = deposit_hash(b"deposit one");
    assert_eq!(
        watcher.observe(&fp, &[(first, NOW)], true, NOW + POLL_MILLIS),
        wake(&fp)
    );

    // One millisecond inside the window: swallowed.
    let second = deposit_hash(b"deposit two");
    assert_eq!(
        watcher.observe(
            &fp,
            &[(second, NOW)],
            true,
            NOW + POLL_MILLIS + KEY_WATCH_WAKE_MIN_INTERVAL_MILLIS - 1
        ),
        WatchAction::None
    );
    // Exactly at the window edge a *new* deposit wakes again.
    let third = deposit_hash(b"deposit three");
    assert_eq!(
        watcher.observe(
            &fp,
            &[(third, NOW)],
            true,
            NOW + POLL_MILLIS + KEY_WATCH_WAKE_MIN_INTERVAL_MILLIS
        ),
        wake(&fp)
    );
}

// ----------------------------------------------------------------
// Watcher: revocation
// ----------------------------------------------------------------

#[test]
fn revoke_drops_lease_blocks_replay_and_survives_clear() {
    let mut watcher = KeyWatcher::new();
    let fp = fingerprint(1);
    let original = lease(1, NOW, 1);
    assert!(watcher.accept_lease(original.clone(), NOW));
    let hash = deposit_hash(b"sealed deposit");
    assert_eq!(
        watcher.observe(&fp, &[(hash, NOW)], true, NOW),
        WatchAction::None
    );

    watcher.revoke(&fp, NOW + 1_000);
    assert!(watcher.is_empty());
    assert!(watcher.lease_for(&fp).is_none());
    // No lease, no wake — even for a brand-new deposit.
    let fresh = deposit_hash(b"post-revoke deposit");
    assert_eq!(
        watcher.observe(&fp, &[(fresh, NOW)], true, NOW + 2_000),
        WatchAction::None
    );
    // Replay of the pre-revoke lease is refused, including a
    // lease issued exactly at the revocation instant.
    assert!(!watcher.accept_lease(original, NOW + 2_000));
    assert!(!watcher.accept_lease(lease(1, NOW + 1_000, 2), NOW + 2_000));

    // An older revocation arriving late must not lower the
    // barrier (revocation time is monotonic per owner).
    watcher.revoke(&fp, NOW + 500);
    assert!(!watcher.accept_lease(lease(1, NOW + 750, 3), NOW + 2_000));

    // Opting back in after the revocation is a new decision.
    assert!(watcher.accept_lease(lease(1, NOW + 3_000, 4), NOW + 3_000));

    // clear() (watching opted out) drops leases but keeps the
    // revocation memory for the process.
    watcher.clear();
    assert!(watcher.is_empty());
    assert!(!watcher.accept_lease(lease(1, NOW, 1), NOW + 4_000));
}

#[test]
fn revoke_is_scoped_to_one_owner() {
    let mut watcher = KeyWatcher::new();
    assert!(watcher.accept_lease(lease(1, NOW, 1), NOW));
    assert!(watcher.accept_lease(lease(2, NOW, 1), NOW));
    watcher.revoke(&fingerprint(1), NOW + 1_000);
    assert_eq!(watcher.len(), 1);
    assert!(watcher.lease_for(&fingerprint(2)).is_some());
    // The other owner's lease is unaffected and still rotates.
    assert!(watcher.accept_lease(lease(2, NOW + 2_000, 2), NOW + 2_000));
}

// ----------------------------------------------------------------
// Watcher: cap, incomplete rounds, epoch-overlap anti-flap
// ----------------------------------------------------------------

#[test]
fn lease_cap_holds_and_expiry_frees_slots() {
    let mut watcher = KeyWatcher::new();
    for seed in 0..KEY_WATCH_MAX_LEASES {
        let seed = u8::try_from(seed).expect("cap fits in u8");
        assert!(watcher.accept_lease(lease(seed, NOW, 1), NOW));
    }
    assert_eq!(watcher.len(), KEY_WATCH_MAX_LEASES);
    // A seventeenth distinct owner is refused...
    assert!(!watcher.accept_lease(lease(0xf0, NOW, 1), NOW));
    // ...but rotating a held lease at the cap still works.
    assert!(watcher.accept_lease(lease(0, NOW + 1_000, 2), NOW + 1_000));
    assert_eq!(watcher.len(), KEY_WATCH_MAX_LEASES);

    // Once the held leases expire and are pruned, slots free up.
    let after = NOW + KEY_WATCH_LEASE_TTL_MILLIS + 1_000;
    assert_eq!(watcher.poll_plan(after).len(), 0);
    assert!(watcher.accept_lease(lease(0xf0, after, 1), after));
}

#[test]
fn incomplete_round_never_baselines_wakes_or_consumes() {
    let mut watcher = KeyWatcher::new();
    let fp = fingerprint(1);
    assert!(watcher.accept_lease(lease(1, NOW, 1), NOW));
    let hash = deposit_hash(b"sealed deposit");

    // Incomplete first round: no baseline is taken from a
    // partial view, so the first complete round is still the
    // silent baseline.
    assert_eq!(
        watcher.observe(&fp, &[(hash, NOW)], false, NOW),
        WatchAction::None
    );
    assert_eq!(
        watcher.observe(&fp, &[(hash, NOW)], true, NOW + POLL_MILLIS),
        WatchAction::None
    );

    // After baselining, an incomplete round showing a new
    // deposit does not wake — and does not consume it either:
    // the next complete round still wakes for it, so a flaky
    // DHT round cannot silently eat a first-contact request.
    let new = deposit_hash(b"new sealed deposit");
    assert_eq!(
        watcher.observe(
            &fp,
            &[(hash, NOW), (new, NOW)],
            false,
            NOW + 2 * POLL_MILLIS
        ),
        WatchAction::None
    );
    assert_eq!(
        watcher.observe(&fp, &[(hash, NOW), (new, NOW)], true, NOW + 3 * POLL_MILLIS),
        wake(&fp)
    );

    // Observations for an owner we do not watch are inert.
    assert_eq!(
        watcher.observe(&fingerprint(9), &[(new, NOW)], true, NOW),
        WatchAction::None
    );
}

#[test]
fn epoch_overlap_and_slot_churn_never_rewake() {
    // The inbox slots are derived per rendezvous epoch and the
    // watcher polls the current+previous overlap, so the same
    // deposit legitimately appears, disappears (epoch roll /
    // slot churn) and reappears across rounds. None of that
    // flapping may produce a second wake.
    let mut watcher = KeyWatcher::new();
    let fp = fingerprint(1);
    assert!(watcher.accept_lease(lease(1, NOW, 1), NOW));

    let prev_epoch = deposit_hash(b"deposit in previous epoch slots");
    let curr_epoch = deposit_hash(b"deposit in current epoch slots");

    // Baseline sees only the previous-epoch view.
    assert_eq!(
        watcher.observe(&fp, &[(prev_epoch, NOW)], true, NOW),
        WatchAction::None
    );
    // Overlap round sees both epochs: the current-epoch
    // deposit is new and wakes once.
    assert_eq!(
        watcher.observe(
            &fp,
            &[(prev_epoch, NOW), (curr_epoch, NOW)],
            true,
            NOW + POLL_MILLIS
        ),
        wake(&fp)
    );
    // Flap between epoch views, empty views and reappearance,
    // well past the rate window: still silent every time.
    let views: [&[([u8; 32], u64)]; 5] = [
        &[(curr_epoch, NOW)],
        &[],
        &[(prev_epoch, NOW)],
        &[(prev_epoch, NOW), (curr_epoch, NOW)],
        &[(curr_epoch, NOW), (prev_epoch, NOW)],
    ];
    for (round, view) in views.iter().enumerate() {
        let at = NOW
            + POLL_MILLIS
            + KEY_WATCH_WAKE_MIN_INTERVAL_MILLIS
            + u64::try_from(round).expect("small") * POLL_MILLIS;
        assert_eq!(
            watcher.observe(&fp, view, true, at),
            WatchAction::None,
            "epoch view {round} re-woke"
        );
    }
}

#[test]
fn baseline_round_wakes_only_for_deposits_created_after_lease_issue() {
    // Baseline race: a deposit that landed after the owner
    // opted in (lease issued) but before the watcher's first
    // poll is genuinely new and must wake on the baseline
    // round; pre-existing mail (created at/before issue)
    // stays silent.
    let fp = fingerprint(1);
    let hash = deposit_hash(b"raced deposit");

    let mut watcher = KeyWatcher::new();
    assert!(watcher.accept_lease(lease(1, NOW, 1), NOW));
    assert_eq!(
        watcher.observe(&fp, &[(hash, NOW - 1)], true, NOW + POLL_MILLIS),
        WatchAction::None,
        "pre-existing deposit is silent on baseline"
    );

    let mut watcher = KeyWatcher::new();
    assert!(watcher.accept_lease(lease(1, NOW, 1), NOW));
    assert_eq!(
        watcher.observe(&fp, &[(hash, NOW)], true, NOW + POLL_MILLIS),
        WatchAction::None,
        "created exactly at issue is not after issue"
    );

    let mut watcher = KeyWatcher::new();
    assert!(watcher.accept_lease(lease(1, NOW, 1), NOW));
    assert_eq!(
        watcher.observe(&fp, &[(hash, NOW + 1)], true, NOW + POLL_MILLIS),
        wake(&fp),
        "deposit created after opt-in wakes even on baseline"
    );
}

#[test]
fn replayed_pre_rotation_lease_never_replaces_the_held_one() {
    // Rollback: a lease issued at/before the held lease (a
    // replayed pre-rotation frame) is refused whole, so it
    // cannot resurrect the old endpoint or reset watcher
    // state; only a strictly newer lease rotates.
    let mut watcher = KeyWatcher::new();
    let fp = fingerprint(1);
    assert!(watcher.accept_lease(lease(1, NOW + 10_000, 2), NOW + 10_000));

    assert!(!watcher.accept_lease(lease(1, NOW, 1), NOW + 11_000));
    assert!(!watcher.accept_lease(lease(1, NOW + 10_000, 3), NOW + 11_000));
    let held = watcher.lease_for(&fp).expect("held lease survives replay");
    assert_eq!(held.nonce_hex, "02".repeat(16));
    assert_eq!(held.issued_millis, NOW + 10_000);

    assert!(watcher.accept_lease(lease(1, NOW + 10_001, 3), NOW + 11_000));
    assert_eq!(
        watcher.lease_for(&fp).expect("rotated").nonce_hex,
        "03".repeat(16)
    );
}

// ----------------------------------------------------------------
// Wake-only ping: cannot carry or forge content
// ----------------------------------------------------------------

#[test]
fn first_contact_ping_is_exactly_prefix_plus_watcher_id() {
    let watcher_id = fingerprint(0xcd);
    let owner_id = fingerprint(0xab);
    let ping = WakePing::encode_kind(&watcher_id, WakeKind::FirstContact)
        .expect("well-formed watcher id encodes");

    // Byte-exact: prefix + watcher endpoint id, nothing else —
    // no deposit bytes, no requester identity, no timestamp,
    // and the owner is not named (the ping names the watcher).
    let expected = format!("{}{watcher_id}", WakePing::FIRST_CONTACT_PREFIX);
    assert_eq!(ping, expected.as_bytes());
    assert!(!String::from_utf8_lossy(&ping).contains(&owner_id));
    assert_eq!(
        WakePing::decode_kind(&ping),
        Some((watcher_id.clone(), WakeKind::FirstContact))
    );
    assert_eq!(WakePing::decode(&ping), Some(watcher_id));
}

#[test]
fn wake_ping_cannot_smuggle_content() {
    let watcher_id = fingerprint(0xcd);
    let ping = WakePing::encode_kind(&watcher_id, WakeKind::FirstContact).unwrap();

    // Anything appended — content, a second id, a separator, a
    // newline — makes the whole ping undecodable rather than
    // being carried along as payload.
    for suffix in ["hello", ":", "\n", " ", &fingerprint(0xef)] {
        let mut forged = ping.clone();
        forged.extend_from_slice(suffix.as_bytes());
        assert_eq!(
            WakePing::decode_kind(&forged),
            None,
            "suffix {suffix:?} was accepted"
        );
    }
    // The id field itself cannot be repurposed as a payload
    // channel: only exactly-64-hex encodes or decodes.
    for bad_id in [
        "",
        "abcd",
        &"zz".repeat(32),
        &"ab".repeat(33),
        &"ab ".repeat(21),
    ] {
        assert_eq!(WakePing::encode_kind(bad_id, WakeKind::FirstContact), None);
        let forged = format!("{}{bad_id}", WakePing::FIRST_CONTACT_PREFIX);
        assert_eq!(WakePing::decode_kind(forged.as_bytes()), None);
    }
    // Spam / garbage POSTs to the endpoint decode to nothing.
    assert_eq!(WakePing::decode_kind(b""), None);
    assert_eq!(WakePing::decode_kind(b"aether-fc-wake-v1:"), None);
    assert_eq!(WakePing::decode_kind(&[0xff; 128]), None);
    assert_eq!(WakePing::decode_kind(&vec![b'a'; 8_192]), None);
}

#[test]
fn wake_kind_modes_pin_the_metadata_tradeoff() {
    let watcher_id = fingerprint(0xcd);
    // Distinct mode (default): first-contact keeps its prefix.
    let distinct =
        WakePing::encode_mode(&watcher_id, WakeKind::FirstContact, WakeKindMode::Distinct).unwrap();
    assert_eq!(
        WakePing::decode_kind(&distinct).map(|(_, kind)| kind),
        Some(WakeKind::FirstContact)
    );
    // Opaque mode: the same wake is indistinguishable from a
    // message wake on the wire.
    let opaque =
        WakePing::encode_mode(&watcher_id, WakeKind::FirstContact, WakeKindMode::Opaque).unwrap();
    assert_eq!(
        WakePing::decode_kind(&opaque),
        Some((watcher_id.clone(), WakeKind::Message))
    );
    assert_eq!(opaque, WakePing::encode(&watcher_id).unwrap());
    // Kinds never cross-decode into each other.
    let call = WakePing::encode_call(&watcher_id).unwrap();
    assert_eq!(
        WakePing::decode_kind(&call).map(|(_, kind)| kind),
        Some(WakeKind::Call)
    );
}

#[test]
fn deposit_hash_is_deterministic_and_distinguishing() {
    assert_eq!(deposit_hash(b"sealed"), deposit_hash(b"sealed"));
    assert_ne!(deposit_hash(b"sealed"), deposit_hash(b"sealed!"));
    assert_ne!(deposit_hash(b""), deposit_hash(b"\0"));
    assert_eq!(deposit_hash(b"sealed").len(), 32);
}

// ----------------------------------------------------------------
// Endpoint rotation exchange protocol
// ----------------------------------------------------------------

#[derive(Default)]
struct RecordingTransport {
    exchanges: Vec<(String, u64, String)>,
    fail_peers: Vec<String>,
}

impl ExchangeTransport for RecordingTransport {
    fn send_exchange(&mut self, peer_id: &str, exchange: &EndpointExchange) -> bool {
        if self.fail_peers.iter().any(|peer| peer == peer_id) {
            return false;
        }
        self.exchanges.push((
            peer_id.to_string(),
            exchange.generation,
            exchange.endpoint_kind.clone(),
        ));
        true
    }

    fn send_wake(&mut self, _endpoint: &PushEndpoint, _kind: WakeKind) -> bool {
        true
    }
}

#[test]
fn exchange_book_is_monotonic_per_peer() {
    let mut book = ExchangeBook::new();
    assert!(book.is_newer("peer-a", 0), "first frame always applies");
    assert!(book.apply("peer-a", 3));
    assert!(!book.is_newer("peer-a", 3), "equal generation is a replay");
    assert!(!book.apply("peer-a", 3));
    assert!(!book.apply("peer-a", 2), "stale frame never rolls back");
    assert_eq!(book.generation_for("peer-a"), Some(3));
    assert!(book.apply("peer-a", 4));
    assert_eq!(book.generation_for("peer-a"), Some(4));
    // Generations are per peer: another peer starts fresh.
    assert!(book.apply("peer-b", 1));
    assert_eq!(book.generation_for("peer-b"), Some(1));
    assert_eq!(book.generation_for("peer-c"), None);
}

#[test]
fn rotation_detection_and_exchange_codec() {
    let old = endpoint("https://push.example.com/topic-old");
    let new = endpoint("https://push.example.com/topic-new");
    assert!(!is_rotation(None, None));
    assert!(!is_rotation(Some(&old), Some(&old.clone())));
    assert!(is_rotation(None, Some(&new)), "first registration");
    assert!(is_rotation(Some(&old), Some(&new)), "token rotation");
    assert!(is_rotation(Some(&old), None), "push cleared");

    // Exchange frame round-trips through its sealed-payload
    // JSON and carries exactly the new endpoint.
    let frame = EndpointExchange::new(7, Some(&new), NOW).unwrap();
    let parsed = EndpointExchange::from_payload_json(&frame.to_payload_json().unwrap())
        .expect("frame round-trips");
    assert_eq!(parsed, frame);
    assert_eq!(parsed.endpoint(), Some(Some(new)));
    assert!(
        !format!("{frame:?}").contains("topic-new"),
        "debug leaks endpoint"
    );

    // Cleared push is an explicit empty endpoint, distinct
    // from a malformed frame.
    let cleared = EndpointExchange::new(8, None, NOW).unwrap();
    assert_eq!(cleared.endpoint(), Some(None));
    assert_eq!(cleared.endpoint_kind, "none");

    // Malformed frames refuse whole: bad JSON, unknown
    // version, garbage endpoint encoding.
    assert!(EndpointExchange::from_payload_json("not json").is_none());
    assert!(EndpointExchange::from_payload_json("{}").is_none());
    let mut future = frame.clone();
    future.version = 2;
    assert_eq!(future.endpoint(), None);
    assert!(EndpointExchange::from_payload_json(&future.to_payload_json().unwrap()).is_none());
    let mut garbage = frame;
    garbage.endpoint_contact = "garbage".to_string().into();
    assert_eq!(garbage.endpoint(), None);
    assert!(EndpointExchange::from_payload_json(&garbage.to_payload_json().unwrap()).is_none());
}

#[test]
fn drive_rotation_reports_counts_and_sends_current_generation() {
    let new = endpoint("https://push.example.com/topic-new");
    let peers = vec![
        "peer-a".to_string(),
        "peer-b".to_string(),
        "peer-c".to_string(),
    ];
    let mut transport = RecordingTransport {
        fail_peers: vec!["peer-b".to_string()],
        ..RecordingTransport::default()
    };
    let report = drive_rotation(&mut transport, &peers, 9, Some(&new), NOW);
    assert_eq!(
        report,
        RotationReport {
            exchanged: 2,
            failed: 1
        }
    );
    assert_eq!(
        transport.exchanges,
        vec![
            ("peer-a".to_string(), 9, "unifiedpush".to_string()),
            ("peer-c".to_string(), 9, "unifiedpush".to_string()),
        ]
    );

    // No peers, no sends, zero report (not an error).
    let mut idle = RecordingTransport::default();
    assert_eq!(
        drive_rotation(&mut idle, &[], 10, Some(&new), NOW),
        RotationReport::default()
    );
    assert_eq!(idle.exchanges.len(), 0);
}
