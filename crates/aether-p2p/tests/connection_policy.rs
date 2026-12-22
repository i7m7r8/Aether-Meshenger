//! Connection-policy hardening tests (extra sub-slice D).
//!
//! Black-box tests over the public API only
//! (`aether_p2p::connection_manager`): reconnect backoff
//! bounds/jitter, the `channel_allowed` trust matrix,
//! generation fencing of stale completions, and
//! `due_for_redial` behaviour as deadlines pass.
//!
//! Known API gap pinned down here by *not* asserting it:
//! `due_for_redial` collects from a hash map, so the order
//! of peers inside one returned `Vec` is unspecified —
//! there is no deadline-ordered (earliest-first) guarantee
//! and no public accessor for a peer's redial deadline
//! other than `DialDecision::BackoffUntil`. These tests
//! therefore assert set membership at each instant (which
//! does pin *when* each peer becomes due, i.e. temporal
//! ordering), and sort copies before comparing. A caller
//! that needs earliest-deadline-first scheduling needs
//! `due_for_redial` to sort by deadline (or a new
//! deadline-exposing API) in the core.

use std::collections::HashMap;

use aether_p2p::connection_manager::{
    ChannelPurpose, ConnectionManager, DialDecision, InboundAdmission, InboundTrustCache,
    MAX_CHANNELS_PER_PEER, PeerLinkState, PeerTrust, RECONNECT_BASE_MILLIS, RECONNECT_MAX_MILLIS,
    channel_allowed,
};

/// Peer id whose first byte (the jitter input) is `first`;
/// `second` distinguishes peers sharing a first byte.
fn peer(first: u8, second: u8) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[0] = first;
    id[1] = second;
    id
}

/// Begin a dial that must start now; return its generation.
fn dial_generation(mgr: &mut ConnectionManager, id: [u8; 32], now_millis: u64, force: bool) -> u64 {
    match mgr.begin_dial(id, now_millis, force) {
        DialDecision::Dial { generation } => generation,
        other => panic!("expected Dial for {id:?} at {now_millis}, got {other:?}"),
    }
}

/// Force a dial at `now_millis` and fail it; return the
/// redial deadline the manager armed.
fn fail_at(mgr: &mut ConnectionManager, id: [u8; 32], now_millis: u64) -> u64 {
    let generation = dial_generation(mgr, id, now_millis, true);
    mgr.dial_failed(id, generation, now_millis)
        .expect("current-generation failure must arm backoff")
}

/// `due_for_redial` order is unspecified (see module docs);
/// compare as a set.
fn due_set(mgr: &ConnectionManager, now_millis: u64) -> Vec<[u8; 32]> {
    let mut due = mgr.due_for_redial(now_millis);
    due.sort_unstable();
    due
}

fn sorted(mut ids: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    ids.sort_unstable();
    ids
}

// ---------------------------------------------------------------------
// channel_allowed matrix
// ---------------------------------------------------------------------

#[test]
fn channel_allowed_full_trust_matrix() {
    // The whole 5 x 7 policy as explicit allowed-lists:
    // banned opens nothing, unknown/pending may only make
    // first contact and use a volunteer relay, accepted
    // opens everything except own-device sync, own device
    // opens everything.
    let matrix: [(PeerTrust, &[ChannelPurpose]); 5] = [
        (PeerTrust::Banned, &[]),
        (
            PeerTrust::Unknown,
            &[ChannelPurpose::Messaging, ChannelPurpose::Relay],
        ),
        (
            PeerTrust::Pending,
            &[ChannelPurpose::Messaging, ChannelPurpose::Relay],
        ),
        (
            PeerTrust::Accepted,
            &[
                ChannelPurpose::Messaging,
                ChannelPurpose::CallSignalling,
                ChannelPurpose::BulkTransfer,
                ChannelPurpose::SwarmSync,
                ChannelPurpose::Relay,
                ChannelPurpose::Plugin,
            ],
        ),
        (PeerTrust::OwnDevice, &ChannelPurpose::ALL),
    ];
    for (trust, allowed) in matrix {
        let mut allowed_count = 0usize;
        for purpose in ChannelPurpose::ALL {
            let expected = allowed.contains(&purpose);
            assert_eq!(
                channel_allowed(trust, purpose),
                expected,
                "channel_allowed({trust:?}, {purpose:?})"
            );
            allowed_count += usize::from(expected);
        }
        assert_eq!(allowed_count, allowed.len(), "allowed count for {trust:?}");
    }
}

#[test]
fn open_channel_agrees_with_channel_allowed_everywhere() {
    // The stateful gate must never diverge from the pure
    // policy, and a refused open must leave no trace.
    for trust in [
        PeerTrust::Banned,
        PeerTrust::Unknown,
        PeerTrust::Pending,
        PeerTrust::Accepted,
        PeerTrust::OwnDevice,
    ] {
        for purpose in ChannelPurpose::ALL {
            let mut mgr = ConnectionManager::new();
            let id = peer(9, 9);
            assert_eq!(
                mgr.open_channel(id, trust, purpose),
                channel_allowed(trust, purpose),
                "open_channel({trust:?}, {purpose:?})"
            );
            assert_eq!(mgr.state(&id), PeerLinkState::Idle);
            assert_eq!(mgr.due_for_redial(u64::MAX), Vec::<[u8; 32]>::new());
        }
    }
}

#[test]
fn channel_cap_is_total_across_purposes_and_close_is_safe() {
    let mut mgr = ConnectionManager::new();
    let id = peer(3, 3);
    // Fill the per-peer budget split across two purposes:
    // the cap is on the total, not per purpose.
    for i in 0..MAX_CHANNELS_PER_PEER {
        let purpose = if i % 2 == 0 {
            ChannelPurpose::Messaging
        } else {
            ChannelPurpose::BulkTransfer
        };
        assert!(mgr.open_channel(id, PeerTrust::Accepted, purpose));
    }
    for purpose in ChannelPurpose::ALL {
        assert!(
            !mgr.open_channel(id, PeerTrust::OwnDevice, purpose),
            "cap must refuse {purpose:?} even for own device"
        );
    }
    // Closing a purpose never opened, and closing an
    // unknown peer, are no-ops that free nothing.
    mgr.close_channel(id, ChannelPurpose::Relay);
    mgr.close_channel(peer(4, 4), ChannelPurpose::Messaging);
    assert!(!mgr.open_channel(id, PeerTrust::Accepted, ChannelPurpose::Relay));
    // One real close frees exactly one slot; a double
    // close of the same slot must not underflow into
    // extra capacity.
    mgr.close_channel(id, ChannelPurpose::Messaging);
    assert!(mgr.open_channel(id, PeerTrust::Accepted, ChannelPurpose::Relay));
    mgr.close_channel(id, ChannelPurpose::Relay);
    mgr.close_channel(id, ChannelPurpose::Relay);
    assert!(mgr.open_channel(id, PeerTrust::Accepted, ChannelPurpose::Relay));
    assert!(!mgr.open_channel(id, PeerTrust::Accepted, ChannelPurpose::Relay));
}

#[test]
fn purpose_wire_bytes_are_unique_and_unknown_bytes_refused() {
    let mut bytes: Vec<u8> = ChannelPurpose::ALL
        .iter()
        .map(|purpose| purpose.to_wire_byte())
        .collect();
    bytes.sort_unstable();
    bytes.dedup();
    assert_eq!(bytes.len(), ChannelPurpose::ALL.len());
    for purpose in ChannelPurpose::ALL {
        assert_eq!(
            ChannelPurpose::from_wire_byte(purpose.to_wire_byte()),
            Some(purpose)
        );
    }
    for unknown in [0u8, 8, 64, 255] {
        assert_eq!(ChannelPurpose::from_wire_byte(unknown), None);
    }
}

#[test]
fn inbound_admission_matrix_and_atomic_replace() {
    let cache = InboundTrustCache::new();
    let banned = peer(1, 0);
    let accepted = peer(2, 0);
    let own = peer(3, 0);
    let stranger = peer(4, 0);
    cache.replace(
        HashMap::from([
            (banned, PeerTrust::Banned),
            (accepted, PeerTrust::Accepted),
            (own, PeerTrust::OwnDevice),
        ]),
        false,
    );
    assert_eq!(cache.trust_for(&stranger), PeerTrust::Unknown);
    assert_eq!(cache.admission(&banned), InboundAdmission::RefuseBanned);
    assert_eq!(
        cache.admission(&stranger),
        InboundAdmission::Allow(PeerTrust::Unknown)
    );
    // "Only accepted contacts" refuses strangers but never
    // own devices or accepted contacts, and banned stays
    // banned rather than being relabelled.
    cache.set_only_accepted_contacts(true);
    assert!(cache.only_accepted_contacts());
    assert_eq!(
        cache.admission(&stranger),
        InboundAdmission::RefuseOnlyAccepted
    );
    assert_eq!(
        cache.admission(&accepted),
        InboundAdmission::Allow(PeerTrust::Accepted)
    );
    assert_eq!(
        cache.admission(&own),
        InboundAdmission::Allow(PeerTrust::OwnDevice)
    );
    assert_eq!(cache.admission(&banned), InboundAdmission::RefuseBanned);
    // A wholesale replace swaps the snapshot: the formerly
    // banned peer is now accepted and vice versa, with no
    // stale entries surviving.
    cache.replace(
        HashMap::from([(banned, PeerTrust::Accepted), (accepted, PeerTrust::Banned)]),
        false,
    );
    assert_eq!(
        cache.admission(&banned),
        InboundAdmission::Allow(PeerTrust::Accepted)
    );
    assert_eq!(cache.admission(&accepted), InboundAdmission::RefuseBanned);
    assert_eq!(cache.trust_for(&own), PeerTrust::Unknown);
}

// ---------------------------------------------------------------------
// Backoff bounds and jitter
// ---------------------------------------------------------------------

#[test]
fn first_failure_jitter_bounds_extremes_and_spread() {
    // Jitter is deterministic per peer, in [0, +25%] of
    // the base delay, driven by the peer id's first byte:
    // 0x00 gets exactly the base, 0xFF exactly base+25%.
    let mut delays = Vec::new();
    for first in [0u8, 1, 64, 127, 128, 192, 254, 255] {
        let mut mgr = ConnectionManager::new();
        let deadline = fail_at(&mut mgr, peer(first, 0), 10_000);
        let delay = deadline - 10_000;
        assert!(
            (RECONNECT_BASE_MILLIS..=RECONNECT_BASE_MILLIS + RECONNECT_BASE_MILLIS / 4)
                .contains(&delay),
            "first-byte {first}: delay {delay} outside jitter bounds"
        );
        delays.push(delay);
    }
    assert_eq!(delays[0], RECONNECT_BASE_MILLIS, "0x00 peer: no jitter");
    assert_eq!(
        delays[delays.len() - 1],
        RECONNECT_BASE_MILLIS + RECONNECT_BASE_MILLIS / 4,
        "0xFF peer: full +25% jitter"
    );
    assert!(
        delays.windows(2).all(|pair| pair[0] <= pair[1]),
        "jitter must be monotonic in the first byte: {delays:?}"
    );
    assert!(
        delays[0] < delays[delays.len() - 1],
        "peers must not all retry in lockstep"
    );
    // Deterministic: the same peer in a fresh manager
    // gets the identical deadline (no hidden randomness
    // a test or a peer could be surprised by).
    let mut again = ConnectionManager::new();
    assert_eq!(
        fail_at(&mut again, peer(128, 0), 10_000) - 10_000,
        delays[4]
    );
}

#[test]
fn backoff_doubles_to_ceiling_then_stays_capped() {
    // Zero-jitter peer: exact exponential sequence.
    let mut mgr = ConnectionManager::new();
    let id = peer(0, 1);
    let mut now = 0u64;
    for failure in 0..14u32 {
        let deadline = fail_at(&mut mgr, id, now);
        let expected = (RECONNECT_BASE_MILLIS << failure.min(7)).min(RECONNECT_MAX_MILLIS);
        assert_eq!(deadline - now, expected, "failure #{}", failure + 1);
        now = deadline;
    }
    // Full-jitter peer: non-decreasing, strictly growing
    // before the ceiling, and never past ceiling + 25%.
    let mut mgr = ConnectionManager::new();
    let id = peer(255, 1);
    let mut now = 0u64;
    let mut previous = 0u64;
    for failure in 0..14u32 {
        let deadline = fail_at(&mut mgr, id, now);
        let delay = deadline - now;
        assert!(delay >= previous, "delay shrank at failure #{failure}");
        assert!(
            delay <= RECONNECT_MAX_MILLIS + RECONNECT_MAX_MILLIS / 4,
            "delay {delay} past capped jitter bound"
        );
        if previous > 0 && previous < RECONNECT_MAX_MILLIS {
            assert!(delay > previous, "delay must grow before the ceiling");
        }
        previous = delay;
        now = deadline;
    }
    assert_eq!(
        previous,
        RECONNECT_MAX_MILLIS + RECONNECT_MAX_MILLIS / 4,
        "capped delay keeps its +25% jitter, no more"
    );
}

#[test]
fn backoff_boundary_force_and_coalescing() {
    let mut mgr = ConnectionManager::new();
    let id = peer(0, 2);
    let deadline = fail_at(&mut mgr, id, 10_000);
    assert_eq!(deadline, 10_000 + RECONNECT_BASE_MILLIS);
    assert_eq!(mgr.state(&id), PeerLinkState::Backoff);
    // One millisecond early, background dials are held
    // with the exact deadline; at the deadline they go.
    assert_eq!(
        mgr.begin_dial(id, deadline - 1, false),
        DialDecision::BackoffUntil(deadline)
    );
    // Force (user intent) jumps the queue but still
    // coalesces: no second dial while one is in flight.
    let generation = dial_generation(&mut mgr, id, deadline - 1, true);
    assert_eq!(
        mgr.begin_dial(id, deadline - 1, true),
        DialDecision::JoinInFlight
    );
    assert_eq!(
        mgr.begin_dial(id, deadline - 1, false),
        DialDecision::JoinInFlight
    );
    // That forced attempt fails too: the streak continues
    // (second-failure delay), it does not reset.
    let deadline2 = mgr
        .dial_failed(id, generation, deadline - 1)
        .expect("deadline");
    assert_eq!(deadline2 - (deadline - 1), RECONNECT_BASE_MILLIS * 2);
    // Background dial exactly at the deadline is allowed,
    // and once connected even force cannot duplicate it.
    let generation = dial_generation(&mut mgr, id, deadline2, false);
    assert!(mgr.dial_succeeded(id, generation));
    assert_eq!(
        mgr.begin_dial(id, deadline2, true),
        DialDecision::AlreadyConnected
    );
    assert_eq!(
        mgr.begin_dial(id, deadline2, false),
        DialDecision::AlreadyConnected
    );
}

#[test]
fn success_resets_failure_streak() {
    let mut mgr = ConnectionManager::new();
    let id = peer(0, 3);
    let mut now = 0u64;
    for _ in 0..3 {
        now = fail_at(&mut mgr, id, now);
    }
    let generation = dial_generation(&mut mgr, id, now, true);
    assert!(mgr.dial_succeeded(id, generation));
    mgr.connection_closed(id, generation);
    assert_eq!(mgr.state(&id), PeerLinkState::Idle);
    // Next failure is a first failure again, not the
    // fourth step of the old streak.
    let deadline = fail_at(&mut mgr, id, now);
    assert_eq!(deadline - now, RECONNECT_BASE_MILLIS);
}

#[test]
fn backoff_saturates_near_clock_max_without_overflow() {
    let mut mgr = ConnectionManager::new();
    let id = peer(255, 4);
    let deadline = fail_at(&mut mgr, id, u64::MAX - 10);
    assert_eq!(deadline, u64::MAX, "deadline must saturate, not wrap");
    assert_eq!(mgr.state(&id), PeerLinkState::Backoff);
    assert_eq!(
        mgr.begin_dial(id, u64::MAX - 1, false),
        DialDecision::BackoffUntil(u64::MAX)
    );
    assert_eq!(due_set(&mgr, u64::MAX), vec![id]);
    // At the saturated deadline a background dial may go.
    let _generation = dial_generation(&mut mgr, id, u64::MAX, false);
}

// ---------------------------------------------------------------------
// Generation fencing
// ---------------------------------------------------------------------

#[test]
fn generation_bumps_monotonically_and_future_is_not_current() {
    let mut mgr = ConnectionManager::new();
    let first = mgr.generation();
    assert!(mgr.is_current(first));
    assert!(!mgr.is_current(first + 1), "future generation fenced");
    let mut previous = first;
    for _ in 0..5 {
        let bumped = mgr.on_network_change();
        assert_eq!(bumped, previous + 1);
        assert_eq!(mgr.generation(), bumped);
        assert!(mgr.is_current(bumped));
        assert!(!mgr.is_current(previous), "old generation now stale");
        previous = bumped;
    }
}

#[test]
fn stale_and_future_completions_are_fenced() {
    let mut mgr = ConnectionManager::new();
    let id = peer(7, 7);
    let stale = dial_generation(&mut mgr, id, 0, false);
    mgr.on_network_change();
    // A success from the old network must not pool, and a
    // failure from it must not arm backoff on the new one.
    assert!(!mgr.dial_succeeded(id, stale));
    assert_eq!(mgr.dial_failed(id, stale, 100), None);
    assert_eq!(mgr.state(&id), PeerLinkState::Idle);
    assert_eq!(mgr.due_for_redial(u64::MAX), Vec::<[u8; 32]>::new());
    // Completions stamped with a generation that has not
    // happened yet are fenced exactly the same way.
    let future = mgr.generation() + 99;
    assert!(!mgr.dial_succeeded(id, future));
    assert_eq!(mgr.dial_failed(id, future, 100), None);
    assert_eq!(mgr.state(&id), PeerLinkState::Idle);
    // And the peer redials immediately in the background:
    // no penalty was inherited across the fence.
    let _generation = dial_generation(&mut mgr, id, 100, false);
}

#[test]
fn stale_abort_and_close_do_not_touch_replacement() {
    let mut mgr = ConnectionManager::new();
    let id = peer(8, 8);
    let stale = dial_generation(&mut mgr, id, 0, false);
    mgr.on_network_change();
    let current = dial_generation(&mut mgr, id, 10, false);
    // Stale abort must not cancel the replacement dial.
    mgr.dial_aborted(id, stale);
    assert_eq!(mgr.state(&id), PeerLinkState::Dialing);
    assert_eq!(mgr.begin_dial(id, 10, false), DialDecision::JoinInFlight);
    assert!(mgr.dial_succeeded(id, current));
    // Stale close, and an abort aimed at a live
    // connection, must not tear the replacement down.
    mgr.connection_closed(id, stale);
    mgr.dial_aborted(id, current);
    assert_eq!(mgr.state(&id), PeerLinkState::Connected);
    mgr.connection_closed(id, current);
    assert_eq!(mgr.state(&id), PeerLinkState::Idle);
    // Close/abort during backoff preserve the penalty:
    // neither event proves the peer reachable.
    let deadline = fail_at(&mut mgr, id, 1_000);
    let generation = mgr.generation();
    mgr.connection_closed(id, generation);
    mgr.dial_aborted(id, generation);
    assert_eq!(mgr.state(&id), PeerLinkState::Backoff);
    assert_eq!(
        mgr.begin_dial(id, deadline - 1, false),
        DialDecision::BackoffUntil(deadline)
    );
}

#[test]
fn network_change_clears_backoff_streak_channels_and_states() {
    let mut mgr = ConnectionManager::new();
    let backed_off = peer(0, 10);
    let connected = peer(0, 11);
    let dialing = peer(0, 12);
    // backed_off: two failures in (streak + deadline).
    let deadline = fail_at(&mut mgr, backed_off, 0);
    let deadline = fail_at(&mut mgr, backed_off, deadline);
    // connected: live, with its channel budget exhausted.
    let generation = dial_generation(&mut mgr, connected, 0, false);
    assert!(mgr.dial_succeeded(connected, generation));
    for _ in 0..MAX_CHANNELS_PER_PEER {
        assert!(mgr.open_channel(connected, PeerTrust::Accepted, ChannelPurpose::Messaging));
    }
    // dialing: attempt in flight on the old network.
    let _stale = dial_generation(&mut mgr, dialing, 0, false);

    mgr.on_network_change();

    for id in [backed_off, connected, dialing] {
        assert_eq!(mgr.state(&id), PeerLinkState::Idle, "{id:?} after change");
    }
    assert_eq!(mgr.due_for_redial(u64::MAX), Vec::<[u8; 32]>::new());
    // The old backoff deadline no longer holds anyone,
    // even well before it would have expired.
    let _generation = dial_generation(&mut mgr, backed_off, 1, false);
    let _generation = dial_generation(&mut mgr, dialing, 1, false);
    assert!(deadline > 1);
    // Failure streak was reset: backed_off's next failure
    // (after aborting the fresh dial) is a first failure.
    let generation = mgr.generation();
    mgr.dial_aborted(backed_off, generation);
    let fresh_deadline = fail_at(&mut mgr, backed_off, 1);
    assert_eq!(fresh_deadline - 1, RECONNECT_BASE_MILLIS);
    // Channels were cleared: the full budget is available.
    for _ in 0..MAX_CHANNELS_PER_PEER {
        assert!(mgr.open_channel(connected, PeerTrust::Accepted, ChannelPurpose::Messaging));
    }
    assert!(!mgr.open_channel(connected, PeerTrust::Accepted, ChannelPurpose::Messaging));
}

// ---------------------------------------------------------------------
// due_for_redial
// ---------------------------------------------------------------------

#[test]
fn due_for_redial_becomes_due_in_deadline_order() {
    let mut mgr = ConnectionManager::new();
    // Same failure instant, different jitter: the 0x00
    // peer is due a full jitter-step before the 0xFF peer.
    let fast = peer(0, 20);
    let slow = peer(255, 20);
    let late = peer(0, 21);
    let fast_deadline = fail_at(&mut mgr, fast, 0);
    let slow_deadline = fail_at(&mut mgr, slow, 0);
    let late_deadline = fail_at(&mut mgr, late, 5_000);
    assert!(fast_deadline < slow_deadline);
    assert!(slow_deadline < late_deadline);

    assert_eq!(due_set(&mgr, fast_deadline - 1), Vec::<[u8; 32]>::new());
    assert_eq!(due_set(&mgr, fast_deadline), vec![fast]);
    assert_eq!(due_set(&mgr, slow_deadline - 1), vec![fast]);
    assert_eq!(
        due_set(&mgr, slow_deadline),
        sorted(vec![fast, slow]),
        "both due; intra-Vec order is unspecified (module docs)"
    );
    assert_eq!(due_set(&mgr, late_deadline - 1), sorted(vec![fast, slow]));
    assert_eq!(due_set(&mgr, late_deadline), sorted(vec![fast, slow, late]));
    // Still due long afterwards: background reconnect
    // never abandons a peer.
    assert_eq!(
        due_set(&mgr, late_deadline + RECONNECT_MAX_MILLIS * 10),
        sorted(vec![fast, slow, late])
    );
}

#[test]
fn due_for_redial_excludes_non_backoff_and_clears_on_redial() {
    let mut mgr = ConnectionManager::new();
    let idle = peer(0, 30);
    let connected = peer(0, 31);
    let dialing = peer(0, 32);
    let backed_off = peer(0, 33);
    let generation = dial_generation(&mut mgr, connected, 0, false);
    assert!(mgr.dial_succeeded(connected, generation));
    let _generation = dial_generation(&mut mgr, dialing, 0, false);
    let deadline = fail_at(&mut mgr, backed_off, 0);

    // Only the backed-off peer is ever listed, however
    // far the clock runs.
    assert_eq!(due_set(&mgr, u64::MAX), vec![backed_off]);
    assert!(!due_set(&mgr, u64::MAX).contains(&idle));

    // Starting the redial removes it from the work list;
    // failing again re-arms it under the new deadline.
    let generation = dial_generation(&mut mgr, backed_off, deadline, false);
    assert_eq!(mgr.due_for_redial(u64::MAX), Vec::<[u8; 32]>::new());
    let deadline2 = mgr
        .dial_failed(backed_off, generation, deadline)
        .expect("deadline");
    assert_eq!(due_set(&mgr, deadline2 - 1), Vec::<[u8; 32]>::new());
    assert_eq!(due_set(&mgr, deadline2), vec![backed_off]);

    // A successful redial removes it for good.
    let generation = dial_generation(&mut mgr, backed_off, deadline2, false);
    assert!(mgr.dial_succeeded(backed_off, generation));
    assert_eq!(mgr.due_for_redial(u64::MAX), Vec::<[u8; 32]>::new());
}
