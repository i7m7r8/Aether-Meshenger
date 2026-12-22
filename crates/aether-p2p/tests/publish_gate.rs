//! Hidden-presence publish-gate flip-race tests (V12).
//!
//! Black-box tests over the public API only
//! (`aether_p2p::{PublishGate, PublishKind,
//! hidden_publish_allowed, DhtValueClass, DhtDiscovery}`):
//! a gate born hidden blocks own-presence publishes before
//! any tick/sync can run, a flip landing before the first
//! publish consultation wins over the born state, unhiding
//! signals exactly one wake/republish, and concurrent flips
//! wake exactly one caller.
//!
//! "First tick" here means the first `may_publish`
//! consultation after construction — the publish task's
//! first gate check. These tests pin that no consultation
//! can observe a stale or default-visible state: the born
//! state holds from construction, a pre-tick flip replaces
//! it, and a post-tick flip is seen by the very next
//! consultation on every clone (no cached decision).
//!
//! Known API gaps pinned down here by *not* asserting them:
//! - The secret-bearing constructors (all require an
//!   explicit `hidden_presence` argument: no visible
//!   default exists),
//!   `Node::bind_with_dht_network_and_hidden_presence`)
//!   cannot be exercised from an integration test:
//!   `iroh::SecretKey` is not re-exported by `aether_p2p`
//!   (only `EndpointAddr`/`EndpointId` are) and `iroh` is
//!   not a dev-dependency, so the argument type cannot be
//!   named or constructed here. Their born-hidden wiring
//!   is covered white-box by the in-crate
//!   `born_hidden_discovery_never_attempts_publish` test;
//!   black-box coverage needs a `SecretKey` re-export or
//!   an `iroh` dev-dependency (gate owner's call).
//! - The wake itself inside `DhtDiscovery::set_listen_only`
//!   (a `tokio::sync::Notify` that republishes retained
//!   data on unhide) is not observable publicly:
//!   `set_listen_only` returns `()`. The observable
//!   contract is the gate-level signal —
//!   `PublishGate::set_hidden` returning `true` exactly
//!   once per actual change — plus `listen_only()` /
//!   `diagnostics().listen_only` flipping in step, which
//!   is what is asserted below. Asserting
//!   `publishes_attempted` on the resolve-only handle
//!   reachable here would be a fake pass (no secret key,
//!   publish is a no-op hidden or not), so it is omitted.

use std::sync::{Arc, Barrier};

use aether_p2p::{DhtDiscovery, DhtValueClass, PublishGate, PublishKind, hidden_publish_allowed};

/// Every publish kind a tick can consult the gate with.
const ALL_KINDS: [PublishKind; 3] = [
    PublishKind::Refresh,
    PublishKind::Change,
    PublishKind::Withdrawal,
];

/// Own-presence announcement classes: gated outright while
/// hidden, whatever the kind.
const OWN_PRESENCE: [DhtValueClass; 4] = [
    DhtValueClass::EndpointRecord,
    DhtValueClass::RendezvousAnnounce,
    DhtValueClass::IdentityRecord,
    DhtValueClass::RelayCapability,
];

/// Every value class the gate decides on.
const ALL_CLASSES: [DhtValueClass; 9] = [
    DhtValueClass::EndpointRecord,
    DhtValueClass::RendezvousAnnounce,
    DhtValueClass::IdentityRecord,
    DhtValueClass::DeviceMembership,
    DhtValueClass::FirstContactDeposit,
    DhtValueClass::MailboxDeposit,
    DhtValueClass::UsernameClaim,
    DhtValueClass::RelayCapability,
    DhtValueClass::DeviceRevocation,
];

#[test]
fn starting_hidden_blocks_publish_before_any_tick() {
    // Born hidden from persisted settings: the very first
    // consultation — before any set_hidden sync tick could
    // run — already blocks every own-presence publish.
    let gate = PublishGate::starting_hidden(true);
    assert!(gate.is_hidden());
    for class in OWN_PRESENCE {
        for kind in ALL_KINDS {
            assert!(
                !gate.may_publish(class, kind),
                "born hidden must block {class:?}/{kind:?} at first tick"
            );
            assert!(!hidden_publish_allowed(true, class, kind));
        }
    }
    // A clone taken before the first tick (the publish
    // task's handle) is born hidden too, not default-visible.
    let task_handle = gate.clone();
    assert!(task_handle.is_hidden());
    assert!(!task_handle.may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh));

    // Listen-only is not offline: sealed deposits to a peer
    // and the documented safety exceptions still flow from
    // the first tick, so hiding never breaks messaging or
    // revocation.
    for kind in ALL_KINDS {
        assert!(gate.may_publish(DhtValueClass::FirstContactDeposit, kind));
        assert!(gate.may_publish(DhtValueClass::MailboxDeposit, kind));
    }
    assert!(gate.may_publish(DhtValueClass::DeviceMembership, PublishKind::Change));
    assert!(!gate.may_publish(DhtValueClass::DeviceMembership, PublishKind::Refresh));
    assert!(gate.may_publish(DhtValueClass::DeviceRevocation, PublishKind::Change));
    assert!(!gate.may_publish(DhtValueClass::DeviceRevocation, PublishKind::Refresh));
    assert!(gate.may_publish(DhtValueClass::UsernameClaim, PublishKind::Withdrawal));
    assert!(!gate.may_publish(DhtValueClass::UsernameClaim, PublishKind::Change));
    assert!(!gate.may_publish(DhtValueClass::UsernameClaim, PublishKind::Refresh));
}

#[test]
fn starting_visible_and_default_publish_everything() {
    // The visible born states must not over-block: a user
    // who never hid publishes every class from tick one.
    for gate in [
        PublishGate::starting_hidden(false),
        PublishGate::new(),
        PublishGate::default(),
    ] {
        assert!(!gate.is_hidden());
        for class in ALL_CLASSES {
            for kind in ALL_KINDS {
                assert!(
                    gate.may_publish(class, kind),
                    "visible gate must allow {class:?}/{kind:?}"
                );
            }
        }
    }
}

#[test]
fn flip_to_hidden_before_first_tick_blocks_first_publish() {
    // Race: settings flip lands after construction but
    // before the publish task's first consultation. The
    // flip, not the born-visible state, decides tick one —
    // there is no one-publish leak window.
    let gate = PublishGate::starting_hidden(false);
    let task_handle = gate.clone();
    assert!(gate.set_hidden(true), "flip before first tick is a change");
    for class in OWN_PRESENCE {
        assert!(
            !task_handle.may_publish(class, PublishKind::Refresh),
            "first tick after pre-tick flip must block {class:?}"
        );
    }
}

#[test]
fn flip_to_visible_before_first_tick_allows_first_publish() {
    // Mirror race: born hidden (persisted Nobody), user
    // unhides before the first tick. Tick one must publish,
    // not stay parked on the stale born state.
    let gate = PublishGate::starting_hidden(true);
    let task_handle = gate.clone();
    assert!(
        gate.set_hidden(false),
        "unhide before first tick is a change"
    );
    assert!(!task_handle.is_hidden());
    for class in ALL_CLASSES {
        for kind in ALL_KINDS {
            assert!(task_handle.may_publish(class, kind), "{class:?}/{kind:?}");
        }
    }
}

#[test]
fn flip_flop_before_first_tick_final_state_wins() {
    // Rapid toggling before any consultation: only the
    // final state is observable at tick one, and redundant
    // sets report no change (no spurious wake).
    let gate = PublishGate::starting_hidden(true);
    assert!(gate.set_hidden(false));
    assert!(gate.set_hidden(true));
    assert!(!gate.set_hidden(true), "redundant hide is not a change");
    assert!(gate.is_hidden());
    assert!(!gate.may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh));

    assert!(gate.set_hidden(false));
    assert!(gate.set_hidden(true));
    assert!(gate.set_hidden(false));
    assert!(!gate.set_hidden(false), "redundant unhide is not a change");
    assert!(!gate.is_hidden());
    assert!(gate.may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh));
}

#[test]
fn flip_after_a_tick_is_seen_by_the_next_tick() {
    // No cached decision: a consultation, then a flip on a
    // different clone (settings handle), then the publish
    // task's next consultation reflects the flip at once.
    // This is the mid-debounce / mid-sleep toggle: the
    // check immediately before the PUT must see it.
    let settings = PublishGate::starting_hidden(false);
    let task_handle = settings.clone();
    assert!(task_handle.may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh));

    assert!(settings.set_hidden(true));
    assert!(
        !task_handle.may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh),
        "tick after hide must park, not slip one last refresh out"
    );

    assert!(settings.set_hidden(false));
    assert!(
        task_handle.may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh),
        "tick after unhide must republish, not stay parked"
    );
}

#[test]
fn unhide_signals_exactly_one_wake() {
    // The republish signal: leaving hidden returns `true`
    // exactly once, so the caller wakes the parked publish
    // task once; a redundant unhide must not re-wake (and
    // re-PUT) on every settings sync tick.
    let gate = PublishGate::starting_hidden(true);
    let mut wakes = 0;
    for _ in 0..4 {
        if gate.set_hidden(false) {
            wakes += 1;
        }
    }
    assert_eq!(wakes, 1, "one unhide, one wake/republish signal");
    // And the woken task's consultation is not re-gated.
    assert!(gate.may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh));

    // Symmetric on hide, and across a full hide/unhide
    // cycle each real transition signals exactly once.
    let mut signals = Vec::new();
    for hidden in [true, true, false, false, true, false] {
        signals.push(gate.set_hidden(hidden));
    }
    assert_eq!(signals, [true, false, true, false, true, true]);
}

#[test]
fn concurrent_identical_flips_wake_exactly_one_caller() {
    // Race: many handles flip the same way at once (app
    // sync, settings toggle, lifecycle callback). Exactly
    // one observes the change and wakes/republishes; the
    // rest must see no change, or every race would fan out
    // into duplicate wakes.
    const THREADS: usize = 32;
    for (born_hidden, target) in [(false, true), (true, false)] {
        let gate = PublishGate::starting_hidden(born_hidden);
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let clone = gate.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    clone.set_hidden(target)
                })
            })
            .collect();
        let changes = handles
            .into_iter()
            .map(|handle| handle.join().expect("flip thread must not panic"))
            .filter(|changed| *changed)
            .count();
        assert_eq!(
            changes, 1,
            "exactly one of {THREADS} concurrent flips to {target} may signal a wake"
        );
        assert_eq!(gate.is_hidden(), target);
        assert_eq!(
            gate.may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh),
            !target
        );
    }
}

#[test]
fn invariants_hold_while_flips_race_consultations() {
    // While one handle flips hidden back and forth, every
    // consultation on another handle must still honour the
    // always-allowed classes (deposits, membership/
    // revocation changes, username withdrawal) — a flip
    // race must never transiently block messaging or a
    // revocation. Own-presence may read either way mid-race,
    // but after the flips settle every clone agrees.
    let gate = PublishGate::starting_hidden(false);
    let flipper = gate.clone();
    let flips = std::thread::spawn(move || {
        for round in 0..2_000 {
            let _ = flipper.set_hidden(round % 2 == 0);
        }
        flipper.set_hidden(true)
    });
    for _ in 0..2_000 {
        assert!(gate.may_publish(DhtValueClass::FirstContactDeposit, PublishKind::Refresh));
        assert!(gate.may_publish(DhtValueClass::MailboxDeposit, PublishKind::Refresh));
        assert!(gate.may_publish(DhtValueClass::DeviceMembership, PublishKind::Change));
        assert!(gate.may_publish(DhtValueClass::DeviceRevocation, PublishKind::Change));
        assert!(gate.may_publish(DhtValueClass::UsernameClaim, PublishKind::Withdrawal));
    }
    assert!(flips.join().expect("flipper thread must not panic"));
    // Settled hidden: all clones converge on blocked.
    let late_clone = gate.clone();
    assert!(gate.is_hidden() && late_clone.is_hidden());
    for class in OWN_PRESENCE {
        assert!(!late_clone.may_publish(class, PublishKind::Refresh));
    }
}

#[test]
fn discovery_flip_before_first_publish_gates_shared_handle() {
    // Constructor born state reachable black-box: the
    // resolve-only handle is born visible, and a
    // set_listen_only flip before any publish consultation
    // gates the shared handle other publish paths consult
    // (rendezvous, identity, username), with diagnostics
    // reporting listen-only instead of a publish failure.
    // Empty bootstrap: no network, nothing is published.
    let discovery = DhtDiscovery::with_bootstrap(&[]).expect("empty-bootstrap discovery builds");
    assert!(
        !discovery.listen_only(),
        "resolve-only handle is born visible"
    );
    assert!(!discovery.diagnostics().listen_only);
    let shared = discovery.publish_gate();
    assert!(!shared.is_hidden());
    assert!(shared.may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh));

    // Flip before the first publish tick: the handle taken
    // before the flip must observe it (shared decision).
    discovery.set_listen_only(true);
    assert!(discovery.listen_only());
    assert!(discovery.diagnostics().listen_only);
    assert!(shared.is_hidden(), "pre-flip clone shares the decision");
    for class in OWN_PRESENCE {
        assert!(
            !shared.may_publish(class, PublishKind::Refresh),
            "{class:?}"
        );
    }
    // Deposits still flow while listen-only.
    assert!(shared.may_publish(DhtValueClass::MailboxDeposit, PublishKind::Refresh));

    // Redundant hide keeps state; unhide releases the gate
    // so retained data can republish on the wake.
    discovery.set_listen_only(true);
    assert!(discovery.listen_only());
    discovery.set_listen_only(false);
    assert!(!discovery.listen_only());
    assert!(!discovery.diagnostics().listen_only);
    assert!(!shared.is_hidden());
    assert!(shared.may_publish(DhtValueClass::EndpointRecord, PublishKind::Refresh));
}
