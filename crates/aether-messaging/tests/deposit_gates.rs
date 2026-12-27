//! Deposit trigger / eligibility gate tests, black-box over
//! the public `aether-messaging` + `aether-p2p` API.
//!
//! Why here and not `crates/aether-app/tests/deposit_trigger.rs`:
//! the app crate exposes no deposit-gate API to integration
//! tests. `first_contact_app` is a private module in
//! `aether-app/src/lib.rs`; its `tick`, `wake_poll` and
//! `deposit_active` are `pub(crate)`, `request_immediate_dht_deposit`
//! is `pub(crate)`, and `AppState` cannot be constructed from
//! outside the crate. So the add/queue/send-now *event trigger*
//! itself (contact added / message queued / send-now tapped ->
//! an immediate first-contact round, not the next node tick)
//! cannot be driven or observed black-box today. That is a
//! missing-API gap for the app-layer owners, recorded here
//! instead of faking a trigger in the test.
//!
//! What these tests pin is every public gate that trigger must
//! compose, at full strength:
//!
//! - add/queue events become deposit-eligible synchronously
//!   (no tick/cadence wait to enter the eligible set), and the
//!   deposit classes may wake + burst-poll, so a triggered
//!   round is never cadence-bound in the foreground;
//! - an accepted-but-sessionless peer stays eligible through
//!   `accepted_peers` / `can_message` / `accept_frame_for`
//!   (it is *not* in `pending_outgoing`, so a deposit driver
//!   keyed only on pending-outgoing strands it — the driver
//!   must union the accepted set, not reclassify accepted as
//!   pending), while pending-incoming / declined / blocked
//!   peers are never eligible;
//! - the foreground fetch-retry throttle for first-contact
//!   deposits sits in the 15-30 s window (burst is faster);
//!   the app-private `DEPOSIT_CREATE_THROTTLE_MILLIS` (120 s at
//!   time of writing) is not reachable from here and must be
//!   brought into the same window by its owners — a failed
//!   identity-record fetch must not park the retry for 2 min;
//! - `stored_at == 0` (stored nowhere) is republish-due
//!   immediately at every layer: mailbox outbox, value-policy
//!   refresh, and storage-keeper `assess` (`ReseedNow`), with
//!   honest `Wait` offline and `Expired` past expiry;
//! - no fingerprint is a hard blocker: an identity record
//!   cannot be verified, and no encapsulation can be made,
//!   against an empty/malformed/wrong expected fingerprint —
//!   never deposit to an unverified identity. (Surfacing that
//!   blocker to the user is app-layer; there is no public
//!   blocker/reason type yet.)

use aether_crypto::Identity;
use aether_messaging::contact::{ContactAction, ContactBook, ContactOutcome, ContactState};
use aether_messaging::dht_mailbox::{
    MailboxOutboxEntry, MailboxPayloadKind, MailboxRecordReceipt, MailboxRecordRole,
};
use aether_messaging::dht_storage_check::{
    SeedEntry, StorageAction, StorageCheckEnv, StorageHealth, assess,
};
use aether_messaging::first_contact_dht::{
    DepositKind, INBOX_SLOTS, INBOX_SLOTS_PER_KIND, build_identity_record, inbox_slot,
    parse_identity_record,
};
use aether_messaging::prekeys::{PrekeyStore, encapsulate_to_bundle};
use aether_messaging::queue::OnlineRetryQueue;
use aether_messaging::types::Message;
use aether_p2p::{DhtValueClass, wake_burst_allowed};
use uuid::Uuid;

const NOW: u64 = 1_800_000_000_000;
const ALICE: &str = "alice-endpoint";
const BOB: &str = "bob-endpoint";

/// Drive alice->bob request + bob accept through the real
/// contact state machines; returns both books post-accept.
fn accepted_books() -> (ContactBook, ContactBook) {
    let mut alice = ContactBook::new();
    let mut bob = ContactBook::new();
    let request = alice.request(ALICE, BOB, Some("Alice"), None).unwrap();
    assert_eq!(
        bob.apply_remote_frame(ALICE, &request),
        ContactOutcome::RequestReceived {
            peer_id: ALICE.to_string()
        }
    );
    let accept = bob.accept(BOB, ALICE).unwrap();
    let outcome = alice.apply_remote_frame(BOB, &accept);
    assert!(
        matches!(outcome, ContactOutcome::Accepted { ref peer_id, .. } if peer_id == BOB),
        "accept must unlock alice's side, got {outcome:?}"
    );
    (alice, bob)
}

#[test]
fn add_and_queue_events_are_eligible_synchronously() {
    // Add-contact event: the request frame and the
    // pending-outgoing entry exist immediately, in the same
    // call — eligibility never waits for a poll tick.
    let mut book = ContactBook::new();
    let frame = book.request(ALICE, BOB, Some("Alice"), None).unwrap();
    assert_eq!(frame.action, ContactAction::Request);
    assert_eq!(book.state(BOB), Some(ContactState::PendingOutgoing));
    let pending = book.pending_outgoing();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].peer_id, BOB);
    assert_eq!(pending[0].conversation_id, frame.conversation_id);

    // Queue event: a queued message is visible to the flush /
    // deposit path immediately, same id, no cadence wait.
    let mut queue = OnlineRetryQueue::new();
    let message = Message::text(frame.conversation_id, ALICE.to_string(), "hi".to_string());
    let message_id = message.id;
    queue.enqueue(message);
    assert_eq!(queue.len(), 1);
    assert_eq!(queue.snapshot()[0].id, message_id);
    assert!(queue.remove(message_id));
    assert!(queue.is_empty());

    // Send-now / wake: both deposit classes are urgent and
    // may open a wake burst, so a triggered round is allowed
    // to run at once instead of waiting out a poll interval.
    for class in [
        DhtValueClass::FirstContactDeposit,
        DhtValueClass::MailboxDeposit,
    ] {
        assert!(class.policy().may_wake(), "{class:?} must may_wake");
        assert!(
            wake_burst_allowed(class),
            "{class:?} must allow a wake burst"
        );
    }
}

#[test]
fn accepted_sessionless_peer_stays_deposit_eligible() {
    let (mut alice, bob) = accepted_books();

    // Accepted is enough (no verify step) and the peer is in
    // the accepted set on both sides...
    assert!(alice.can_message(BOB));
    assert!(bob.can_message(ALICE));
    assert_eq!(alice.accepted_peers(), vec![BOB.to_string()]);
    assert_eq!(bob.accepted_peers(), vec![ALICE.to_string()]);

    // ...but in neither pending-outgoing set. A deposit driver
    // keyed only on `pending_outgoing()` therefore never
    // deposits for an accepted peer whose session is gone
    // (accept lost, session wiped, fresh reinstall): it must
    // union `accepted_peers()` into its eligible set.
    assert_eq!(
        alice.pending_outgoing(),
        [] as [&aether_messaging::ContactEntry; 0]
    );
    assert_eq!(
        bob.pending_outgoing(),
        [] as [&aether_messaging::ContactEntry; 0]
    );

    // The frames a sessionless re-deposit needs are rebuildable
    // with no session: the accept frame (re-send when their
    // request re-arrives) and an idempotent request frame
    // naming the same conversation.
    let accept = alice
        .accept_frame_for(ALICE, BOB)
        .expect("accepted peer must have a rebuildable accept frame");
    assert_eq!(accept.action, ContactAction::Accept);
    let conversation = alice.get(BOB).unwrap().conversation_id;
    assert_eq!(accept.conversation_id, conversation);
    let request = alice.request(ALICE, BOB, None, None).unwrap();
    assert_eq!(request.action, ContactAction::Request);
    assert_eq!(request.conversation_id, conversation);
    // Rebuilding frames must not demote the accepted state.
    assert_eq!(alice.state(BOB), Some(ContactState::Accepted));
}

#[test]
fn non_accepted_states_are_never_deposit_eligible() {
    // Pending incoming: they asked, we have not accepted.
    let mut alice = ContactBook::new();
    let mut bob = ContactBook::new();
    let request = alice.request(ALICE, BOB, None, None).unwrap();
    bob.apply_remote_frame(ALICE, &request);
    assert_eq!(bob.state(ALICE), Some(ContactState::PendingIncoming));
    assert!(!bob.can_message(ALICE));
    assert_eq!(bob.accepted_peers(), [] as [String; 0]);
    assert!(bob.accept_frame_for(BOB, ALICE).is_none());

    // Declined: no eligibility, no accept frame.
    bob.decline(BOB, ALICE).unwrap();
    assert_eq!(bob.state(ALICE), Some(ContactState::Declined));
    assert!(!bob.can_message(ALICE));
    assert_eq!(bob.accepted_peers(), [] as [String; 0]);
    assert!(bob.accept_frame_for(BOB, ALICE).is_none());

    // Blocked: never eligible, even after a prior accept.
    let (mut alice, _bob) = accepted_books();
    alice.block(ALICE, BOB);
    assert_eq!(alice.state(BOB), Some(ContactState::Blocked));
    assert!(!alice.can_message(BOB));
    assert_eq!(alice.accepted_peers(), [] as [String; 0]);
    assert!(alice.accept_frame_for(ALICE, BOB).is_none());
    assert!(
        alice.request(ALICE, BOB, None, None).is_err(),
        "a blocked peer cannot be re-requested into eligibility"
    );
}

#[test]
fn fetch_retry_throttle_is_15_to_30_seconds() {
    let policy = DhtValueClass::FirstContactDeposit.policy();
    // After a fetch round that found nothing (identity record
    // not published yet, deposit not propagated), the next
    // foreground attempt is throttled into the 15-30 s window:
    // never a hammering sub-15 s retry loop, never parked
    // past 30 s while the user watches a queued request.
    assert!(
        (15_000..=30_000).contains(&policy.poll_foreground_millis),
        "foreground fetch throttle {} ms outside 15-30 s",
        policy.poll_foreground_millis
    );
    assert_eq!(
        policy.poll_interval_millis(true, NOW, 0),
        policy.poll_foreground_millis
    );
    // Inside a wake burst the retry is faster than the
    // throttle window (propagation settling after a deposit).
    let burst = policy.poll_interval_millis(true, NOW, NOW + 60_000);
    assert_eq!(burst, policy.poll_burst_millis);
    assert!(burst < 15_000, "burst cadence {burst} ms must beat 15 s");

    // Mailbox deposits (queued message to an accepted peer)
    // retry at least as eagerly in the foreground.
    let mailbox = DhtValueClass::MailboxDeposit.policy();
    assert!(
        mailbox.poll_foreground_millis <= 30_000,
        "mailbox foreground cadence {} ms past 30 s",
        mailbox.poll_foreground_millis
    );
}

fn outbox_entry(last_published_millis: u64, expires_millis: u64) -> MailboxOutboxEntry {
    MailboxOutboxEntry {
        to_peer: BOB.to_string(),
        message_id: Uuid::from_u128(7),
        slot: 0,
        epoch: aether_messaging::dht_mailbox::mailbox_epoch(NOW),
        last_seq: 1,
        last_published_millis,
        expires_millis,
        payload: b"sealed-envelope".to_vec(),
        kind: MailboxPayloadKind::Envelope,
        media: None,
        session_hash: None,
    }
}

#[test]
fn stored_at_zero_is_republish_due_immediately() {
    // Mailbox outbox: never stored anywhere (last published
    // stamp 0, the `stored_at == 0` outcome) is due at once,
    // not after the republish interval.
    let never_stored = outbox_entry(0, NOW + 60_000);
    assert!(never_stored.republish_due(NOW));
    assert!(never_stored.republish_due(NOW + 1));

    // A deposit that did store is not republish-due until its
    // interval / epoch rollover — republish is gated, not a
    // spin loop.
    let stored = outbox_entry(NOW, NOW + 7 * 24 * 60 * 60 * 1000);
    assert!(!stored.republish_due(NOW + 1_000));

    // Expired deposits never republish, stored or not.
    let expired = outbox_entry(0, NOW);
    assert!(!expired.republish_due(NOW));

    // First-contact value policy: never-published (the
    // `stored_at == 0` create outcome, last-published left at
    // 0) is refresh-due immediately; just-stored is not.
    let policy = DhtValueClass::FirstContactDeposit.policy();
    assert!(policy.refresh_due(0, NOW, false));
    assert!(!policy.refresh_due(NOW, NOW + 1_000, false));
    assert!(policy.refresh_due(NOW, NOW + policy.refresh_millis, false));
}

#[test]
fn stored_at_zero_health_reseeds_now_and_waits_honestly() {
    let message_id = Uuid::from_u128(9);
    let entry = SeedEntry {
        message_id,
        to_peer: BOB.to_string(),
        last_seq: 1,
        last_published_millis: 0,
        expires_millis: NOW + 60 * 60 * 1000,
        records: vec![MailboxRecordReceipt {
            role: MailboxRecordRole::Manifest,
            target: [3u8; 20],
            stored_at: 0,
        }],
    };
    assert_eq!(entry.min_stored_at(), Some(0));

    // Measured stored-nowhere is at risk and reseeds now when
    // the keeper can run.
    let health = StorageHealth::new(message_id, Some(0));
    assert!(health.at_risk());
    assert_eq!(
        assess(&entry, &health, StorageCheckEnv::default(), NOW),
        StorageAction::ReseedNow
    );

    // Offline / DHT off: honest wait, never a fake reseed.
    for env in [
        StorageCheckEnv {
            online: false,
            dht_enabled: true,
        },
        StorageCheckEnv {
            online: true,
            dht_enabled: false,
        },
    ] {
        assert!(
            matches!(
                assess(&entry, &health, env, NOW),
                StorageAction::Wait { .. }
            ),
            "env {env:?} must wait, not reseed"
        );
    }

    // Past expiry the deposit stops, at-risk or not.
    let expired = SeedEntry {
        expires_millis: NOW,
        ..entry
    };
    assert_eq!(
        assess(&expired, &health, StorageCheckEnv::default(), NOW),
        StorageAction::Expired
    );
}

#[test]
fn no_fingerprint_is_a_hard_deposit_blocker() {
    let recipient = Identity::generate();
    let mut store = PrekeyStore::new(&recipient, NOW);
    let bundle = store.bundle(&recipient, NOW, 0).unwrap();
    let record = build_identity_record(&recipient, &bundle, BOB, NOW).unwrap();

    // The verified path: correct invite fingerprint parses.
    let parsed = parse_identity_record(&record, &recipient.fingerprint(), NOW).unwrap();
    assert_eq!(parsed.endpoint_id, BOB);

    // No fingerprint (v1 invite), malformed fingerprint, and
    // a stranger's fingerprint all refuse: the record cannot
    // be addressed or verified, so no deposit may be sealed
    // to it.
    let stranger = Identity::generate();
    for expected in ["", "not-hex", &stranger.fingerprint()] {
        assert!(
            parse_identity_record(&record, expected, NOW).is_err(),
            "expected fingerprint {expected:?} must refuse"
        );
        assert!(
            encapsulate_to_bundle(&bundle, NOW, Some(expected)).is_err(),
            "encapsulation against {expected:?} must refuse"
        );
    }
    // Correct fingerprint encapsulates (the unblocked path).
    assert!(encapsulate_to_bundle(&bundle, NOW, Some(&recipient.fingerprint())).is_ok());

    // Slot addressing is a pure function of both fingerprints:
    // deterministic across retries/republishes (a republish
    // overwrites its own slot) and inside the slot space.
    let sender = Identity::generate();
    let slot = inbox_slot(
        &sender.fingerprint(),
        &recipient.fingerprint(),
        DepositKind::Initiate,
    );
    assert_eq!(
        slot,
        inbox_slot(
            &sender.fingerprint(),
            &recipient.fingerprint(),
            DepositKind::Initiate
        )
    );
    // Keeper slot partition 4+4: Initiate in 0..4, Respond
    // the same index +4 in 4..8, halves disjoint.
    assert!(slot < INBOX_SLOTS_PER_KIND);
    let respond_slot = inbox_slot(
        &sender.fingerprint(),
        &recipient.fingerprint(),
        DepositKind::Respond,
    );
    assert_eq!(respond_slot, slot + INBOX_SLOTS_PER_KIND);
    assert!((INBOX_SLOTS_PER_KIND..INBOX_SLOTS).contains(&respond_slot));
}
