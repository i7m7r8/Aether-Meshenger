//! CONTACT SIMULATION GATE (test-only harness).
//!
//! Two real `AppState` instances, one shared fake DHT store,
//! dialling disabled by construction: each instance's node
//! request channel is held by the harness and drained, never
//! executed — there is no node task, no socket, no relay
//! volunteer and no push endpoint in this process. Every
//! byte that moves between the two instances therefore moved
//! through the app-layer DHT rounds (`first_contact_app::
//! round_once`, `dht_mailbox_app::mailbox_round_once`)
//! against the fake store, or it did not move at all.
//!
//! This is the gate the device failures kept bypassing: app
//! DHT publish/poll had zero tests, so identity-record
//! publish, deposit create/poll/ingest, glare back-deposit,
//! accept deposit and mailbox message deposit/fetch were
//! only ever exercised on two physical phones behind CGNAT.

use std::sync::Arc;

use aether_messaging::contact::ContactState;
use aether_messaging::envelope::CustomFrame;
use aether_messaging::types::{DeliveryStatus, Message, MessageKind};
use aether_p2p::{DhtRecordStore, FakeDhtStore};
use aether_store::MessageRecord;
use uuid::Uuid;

use crate::first_contact_app::{self, FirstContactState};
use crate::tests::{temp_dir, test_state_with_id_and_node_rx};
use crate::{
    AppState, NodeRequest, add_contact, contact_presence, dht_mailbox_app, invite_text_for,
    now_millis,
};

/// Dial-disable capture: node requests are counted and
/// dropped, never executed. A contact accept frame captured
/// here is re-driven through the exact node-task failure
/// path (`deposit_contact_frame_once`), because in
/// production that deposit only happens after the direct
/// dial fails — and here the dial always "fails" (disabled).
#[derive(Default)]
struct DialCapture {
    rx: Option<tokio::sync::mpsc::Receiver<NodeRequest>>,
    handshake: usize,
    custom_frames: Vec<(String, Uuid, CustomFrame)>,
}

impl DialCapture {
    fn drain(&mut self) {
        let Some(rx) = self.rx.as_mut() else { return };
        while let Ok(request) = rx.try_recv() {
            match request {
                NodeRequest::SendHandshake { .. } => self.handshake += 1,
                NodeRequest::SendCustom {
                    addr,
                    conversation_id,
                    frame,
                } => {
                    self.custom_frames
                        .push((addr.id.to_string(), conversation_id, frame));
                }
                _ => {}
            }
        }
    }

    /// Take the captured contact-accept frame for `peer_id`,
    /// if the accept path queued one for the (disabled) dial.
    fn take_accept_frame(&mut self, peer_id: &str) -> Option<(Uuid, CustomFrame)> {
        self.drain();
        let index = self
            .custom_frames
            .iter()
            .position(|(peer, _, frame)| peer == peer_id && frame.kind == "contact_accept")?;
        let (_, conversation_id, frame) = self.custom_frames.remove(index);
        Some((conversation_id, frame))
    }
}

struct Instance {
    state: Arc<AppState>,
    fc: FirstContactState,
    dial: DialCapture,
    _dir: tempfile::TempDir,
}

impl Instance {
    fn new() -> Self {
        let dir = temp_dir();
        let endpoint_id = iroh::SecretKey::generate().public();
        let (state, rx) = test_state_with_id_and_node_rx(dir.path(), &endpoint_id.to_string());
        Self {
            state,
            fc: FirstContactState::new(),
            dial: DialCapture {
                rx: Some(rx),
                ..DialCapture::default()
            },
            _dir: dir,
        }
    }

    fn peer_id(&self) -> String {
        self.state.local_peer_id.clone()
    }

    fn invite(&self) -> String {
        invite_text_for(
            &iroh::EndpointAddr::new(self.peer_id().parse().expect("endpoint id")),
            Some(&self.state.fingerprint),
        )
    }

    fn contact_state(&self, peer_id: &str) -> Option<ContactState> {
        self.state
            .contact_book
            .lock()
            .ok()
            .and_then(|book| book.state(peer_id))
    }

    fn crossed_incoming(&self, peer_id: &str) -> bool {
        self.state
            .contact_book
            .lock()
            .ok()
            .and_then(|book| book.get(peer_id).map(|entry| entry.crossed_incoming))
            .unwrap_or(false)
    }

    fn has_session(&self, peer_id: &str) -> bool {
        self.state.session.has_session(peer_id)
    }

    /// One synchronous app-layer round: first-contact
    /// publish/poll/deposit, then mailbox fetch/maintain.
    fn round(&mut self, store: &Arc<dyn DhtRecordStore>, peer_id: &str) {
        first_contact_app::request_deposit_now_in(&self.fc, &self.state, peer_id);
        first_contact_app::round_once(&self.state, &self.fc, store);
        dht_mailbox_app::mailbox_round_once(&self.state, store);
        self.dial.drain();
    }
}

fn shared_store() -> (Arc<FakeDhtStore>, Arc<dyn DhtRecordStore>) {
    let fake = Arc::new(FakeDhtStore::new());
    let store: Arc<dyn DhtRecordStore> = fake.clone();
    (fake, store)
}

/// Drive alternating rounds until `done` or the round budget
/// is spent. Returns the rounds used.
fn drive(
    a: &mut Instance,
    b: &mut Instance,
    store: &Arc<dyn DhtRecordStore>,
    budget: usize,
    done: impl Fn(&Instance, &Instance) -> bool,
) -> usize {
    let (a_id, b_id) = (a.peer_id(), b.peer_id());
    for round in 1..=budget {
        a.round(store, &b_id);
        b.round(store, &a_id);
        if done(a, b) {
            return round;
        }
    }
    budget
}

fn send_text_via_mailbox(
    sender: &mut Instance,
    recipient: &mut Instance,
    store: &Arc<dyn DhtRecordStore>,
    body: &str,
) {
    let recipient_id = recipient.peer_id();
    let conversation_id = sender
        .state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.get(&recipient_id).map(|entry| entry.conversation_id))
        .expect("sender contact entry");
    crate::ensure_conversation(&sender.state, &conversation_id.to_string(), &recipient_id);
    let message = Message {
        id: Uuid::now_v7(),
        conversation_id,
        sender_id: sender.peer_id(),
        kind: MessageKind::Text {
            text: body.to_string(),
        },
        reply_to: None,
        reactions: Vec::new(),
        sent_millis: now_millis(),
        status: DeliveryStatus::Queued,
        edited_millis: None,
        forwarded_from: None,
        expires_at_millis: None,
    };
    sender
        .state
        .store
        .put_message(&MessageRecord {
            id: message.id.to_string(),
            conversation_id: conversation_id.to_string(),
            sender_id: sender.peer_id(),
            kind: "text".to_string(),
            body: body.to_string(),
            reply_to: None,
            media_id: None,
            sent_millis: message.sent_millis,
            status: "queued".to_string(),
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        })
        .expect("queue message row");
    assert!(
        dht_mailbox_app::publish_queued_once(&sender.state, &message, &recipient_id, store),
        "mailbox deposit for {body:?} must publish to the fake DHT"
    );
    sender.dial.drain();
    let landed = dht_mailbox_app::mailbox_round_once(&recipient.state, store);
    recipient.dial.drain();
    assert!(landed >= 1, "recipient mailbox round landed {landed}");
    let record = recipient
        .state
        .store
        .get_message(&message.id.to_string())
        .expect("recipient store read")
        .expect("message row landed on recipient");
    assert_eq!(record.body, body);
    assert_eq!(record.sender_id, sender.peer_id());
}

/// Explicit accept through the deposit-only path: accept in
/// the book, capture the accept frame the disabled dial was
/// handed, deposit it on the pairwise mailbox exactly as
/// the node task does after a direct failure, and let the
/// requester's mailbox round ingest it.
fn accept_via_deposit(
    accepter: &mut Instance,
    requester: &mut Instance,
    store: &Arc<dyn DhtRecordStore>,
) {
    let requester_id = requester.peer_id();
    contact_presence::accept_contact(&accepter.state, &requester_id).expect("accept contact");
    let (conversation_id, frame) = accepter
        .dial
        .take_accept_frame(&requester_id)
        .expect("accept queued a contact_accept frame for the dial");
    assert!(
        dht_mailbox_app::deposit_contact_frame_once(
            &accepter.state,
            &requester_id,
            conversation_id,
            &frame,
            store,
        ),
        "accept frame deposit must register on the fake DHT"
    );
    dht_mailbox_app::mailbox_round_once(&requester.state, store);
    requester.dial.drain();
}

/// Crossed-accept deposit fallback: production crossed
/// accepts deposit mailbox copies and watch the frame
/// (`deposit_contact_frame_copies` + watcher), so when the
/// dial is disabled the captured accept frame must be
/// deposited exactly as the node task does after a direct
/// failure — without re-accepting in the book, which the
/// crossed request already did. No captured frame means
/// the accept was already deposited (explicit path), so
/// there is nothing left to re-drive.
fn deposit_captured_accept(
    accepter: &mut Instance,
    requester: &mut Instance,
    store: &Arc<dyn DhtRecordStore>,
) {
    let requester_id = requester.peer_id();
    let Some((conversation_id, frame)) = accepter.dial.take_accept_frame(&requester_id) else {
        return;
    };
    assert!(
        dht_mailbox_app::deposit_contact_frame_once(
            &accepter.state,
            &requester_id,
            conversation_id,
            &frame,
            store,
        ),
        "crossed accept frame deposit must register on the fake DHT"
    );
    dht_mailbox_app::mailbox_round_once(&requester.state, store);
    requester.dial.drain();
}

#[test]
fn sim_gate_invite_glare_deposit_only_accept_message_both_ways() {
    let (fake, store) = shared_store();
    let mut a = Instance::new();
    let mut b = Instance::new();
    let (a_id, b_id) = (a.peer_id(), b.peer_id());

    // Invite both ways before any round: crossed requests
    // (glare) with real consent on both sides.
    add_contact(&a.state, &b.invite(), "B").expect("A adds B by invite");
    add_contact(&b.state, &a.invite(), "A").expect("B adds A by invite");
    a.dial.drain();
    b.dial.drain();
    assert_eq!(a.contact_state(&b_id), Some(ContactState::PendingOutgoing));
    assert_eq!(b.contact_state(&a_id), Some(ContactState::PendingOutgoing));
    assert!(!a.has_session(&b_id) && !b.has_session(&a_id));
    // Per-instance state: neither instance's deposit
    // bookkeeping exists yet, and A's state is not B's.
    assert!(!first_contact_app::deposit_active_in(&a.fc, &b_id));
    assert!(!first_contact_app::deposit_active_in(&b.fc, &a_id));

    let rounds = drive(&mut a, &mut b, &store, 16, |a, b| {
        a.has_session(&b_id) && b.has_session(&a_id)
    });
    assert!(
        a.has_session(&b_id) && b.has_session(&a_id),
        "glare deposit-only handshake must install sessions both ways \
         (rounds={rounds}, a={:?}, b={:?}, fake={:?})",
        a.contact_state(&b_id),
        b.contact_state(&a_id),
        fake.stats(),
    );
    // Dialling was attempted (handshake replies queued for
    // the node) and never executed: the sessions above can
    // only have come from deposits.
    assert!(
        a.dial.handshake + b.dial.handshake >= 1,
        "expected captured (disabled) handshake dial attempts, a={} b={}",
        a.dial.handshake,
        b.dial.handshake
    );
    assert!(fake.stats().stored_puts > 0, "fake DHT stored deposits");

    // Accept: crossed requests no longer auto-accept; the
    // surfaced marker (or a plain pending-incoming) owes an
    // explicit Accept tap, modelled via deposit. Neither
    // side may read Accepted before that tap.
    assert_ne!(a.contact_state(&b_id), Some(ContactState::Accepted));
    assert_ne!(b.contact_state(&a_id), Some(ContactState::Accepted));
    if a.contact_state(&b_id) == Some(ContactState::PendingIncoming) || a.crossed_incoming(&b_id) {
        accept_via_deposit(&mut a, &mut b, &store);
    }
    if b.contact_state(&a_id) == Some(ContactState::PendingIncoming) || b.crossed_incoming(&a_id) {
        accept_via_deposit(&mut b, &mut a, &store);
    }
    // Crossed accept: one side already Accepted via the
    // crossed request while the other still waits outgoing;
    // production deposits copies for that accept, so model
    // the deposit fallback from the captured frame.
    if a.contact_state(&b_id) == Some(ContactState::Accepted)
        && b.contact_state(&a_id) == Some(ContactState::PendingOutgoing)
    {
        deposit_captured_accept(&mut a, &mut b, &store);
    }
    if b.contact_state(&a_id) == Some(ContactState::Accepted)
        && a.contact_state(&b_id) == Some(ContactState::PendingOutgoing)
    {
        deposit_captured_accept(&mut b, &mut a, &store);
    }
    drive(&mut a, &mut b, &store, 8, |a, b| {
        a.contact_state(&b_id) == Some(ContactState::Accepted)
            && b.contact_state(&a_id) == Some(ContactState::Accepted)
    });
    assert_eq!(
        a.contact_state(&b_id),
        Some(ContactState::Accepted),
        "A must accept B (fake={:?})",
        fake.stats()
    );
    assert_eq!(
        b.contact_state(&a_id),
        Some(ContactState::Accepted),
        "B must accept A (fake={:?})",
        fake.stats()
    );

    send_text_via_mailbox(&mut a, &mut b, &store, "hello B, deposit only");
    send_text_via_mailbox(&mut b, &mut a, &store, "hello A, deposit only");
}

#[test]
fn sim_gate_one_way_invite_explicit_accept_deposit_message_both_ways() {
    let (fake, store) = shared_store();
    let mut a = Instance::new();
    let mut b = Instance::new();
    let (a_id, b_id) = (a.peer_id(), b.peer_id());

    // One-way invite: only A adds B. B has never seen A.
    add_contact(&a.state, &b.invite(), "B").expect("A adds B by invite");
    a.dial.drain();
    assert_eq!(b.contact_state(&a_id), None);

    let rounds = drive(&mut a, &mut b, &store, 16, |a, b| {
        b.contact_state(&a_id) == Some(ContactState::PendingIncoming)
            && a.has_session(&b_id)
            && b.has_session(&a_id)
    });
    assert_eq!(
        b.contact_state(&a_id),
        Some(ContactState::PendingIncoming),
        "B must surface A's request from the deposit alone \
         (rounds={rounds}, a={:?}, fake={:?})",
        a.contact_state(&b_id),
        fake.stats(),
    );
    assert!(
        a.has_session(&b_id) && b.has_session(&a_id),
        "Respond deposit must complete A's handshake"
    );
    // No consent yet on B: A is still pending-outgoing and
    // must not read as accepted before B accepts.
    assert_eq!(a.contact_state(&b_id), Some(ContactState::PendingOutgoing));

    accept_via_deposit(&mut b, &mut a, &store);
    assert_eq!(b.contact_state(&a_id), Some(ContactState::Accepted));
    assert_eq!(
        a.contact_state(&b_id),
        Some(ContactState::Accepted),
        "accept deposit must land on A with dialling disabled (fake={:?})",
        fake.stats()
    );

    send_text_via_mailbox(&mut a, &mut b, &store, "one-way hello B");
    send_text_via_mailbox(&mut b, &mut a, &store, "one-way hello A");
}

#[test]
fn sim_gate_room_redeem_burns_surfaces_accept_deposit_message_both_ways() {
    let (fake, store) = shared_store();
    let mut issuer = Instance::new();
    let mut scanner = Instance::new();
    let (issuer_id, scanner_id) = (issuer.peer_id(), scanner.peer_id());
    let (qr_text, _pseudonym) =
        crate::ephemeral_room_app::issue_room_qr(&issuer.state, &issuer.invite(), 60_000)
            .expect("issue room QR");
    add_contact(&scanner.state, &qr_text, "").expect("scanner adds issuer by room QR");
    scanner.dial.drain();
    assert_eq!(
        scanner.contact_state(&issuer_id),
        Some(ContactState::PendingOutgoing)
    );
    assert_eq!(issuer.contact_state(&scanner_id), None);
    assert!(
        crate::ephemeral_room_app::pending_redeem_frame_json(&scanner.state, &issuer_id).is_some(),
        "pending redeem must persist on the scanner"
    );
    assert!(crate::ephemeral_room_app::is_redeem_peer(
        &scanner.state,
        &issuer_id
    ));
    assert!(
        !crate::ephemeral_room_app::room_redeemed_by(&issuer.state, &scanner_id),
        "room must not read redeemed before any deposit lands"
    );
    let rounds = drive(&mut issuer, &mut scanner, &store, 16, |issuer, scanner| {
        issuer.contact_state(&scanner_id) == Some(ContactState::PendingIncoming)
            && crate::ephemeral_room_app::room_redeemed_by(&issuer.state, &scanner_id)
            && issuer.has_session(&scanner_id)
            && scanner.has_session(&issuer_id)
    });
    assert_eq!(
        issuer.contact_state(&scanner_id),
        Some(ContactState::PendingIncoming),
        "redeem must surface PendingIncoming/Accept on the issuer (rounds={rounds}, fake={:?})",
        fake.stats()
    );
    assert!(
        crate::ephemeral_room_app::room_redeemed_by(&issuer.state, &scanner_id),
        "room QR must be burned by the deposit-carried redeem (fake={:?})",
        fake.stats()
    );
    assert!(issuer.has_session(&scanner_id) && scanner.has_session(&issuer_id));
    assert_eq!(
        scanner.contact_state(&issuer_id),
        Some(ContactState::PendingOutgoing)
    );
    accept_via_deposit(&mut issuer, &mut scanner, &store);
    assert_eq!(
        issuer.contact_state(&scanner_id),
        Some(ContactState::Accepted)
    );
    assert_eq!(
        scanner.contact_state(&issuer_id),
        Some(ContactState::Accepted),
        "room Accept deposit must land on the scanner (fake={:?})",
        fake.stats()
    );
    assert!(
        !crate::ephemeral_room_app::is_redeem_peer(&scanner.state, &issuer_id),
        "redeem-peer record must be consumed once the Accept lands"
    );
    send_text_via_mailbox(&mut issuer, &mut scanner, &store, "room hello scanner");
    send_text_via_mailbox(&mut scanner, &mut issuer, &store, "room hello issuer");
}

#[test]
#[expect(clippy::too_many_lines)]
fn sim_gate_room_accept_sessionless_deposit_message_both_ways() {
    let (fake, store) = shared_store();
    let mut issuer = Instance::new();
    let mut scanner = Instance::new();
    let (issuer_id, scanner_id) = (issuer.peer_id(), scanner.peer_id());
    let (qr_text, _pseudonym) =
        crate::ephemeral_room_app::issue_room_qr(&issuer.state, &issuer.invite(), 60_000)
            .expect("issue room QR");
    add_contact(&scanner.state, &qr_text, "").expect("scanner adds issuer by room QR");
    scanner.dial.drain();
    assert_eq!(
        scanner.contact_state(&issuer_id),
        Some(ContactState::PendingOutgoing)
    );
    scanner.round(&store, &issuer_id);
    issuer.round(&store, &scanner_id);
    assert!(
        !first_contact_app::deposit_active_in(&scanner.fc, &issuer_id),
        "scanner must not deposit before the sessionless accept"
    );
    assert!(!issuer.has_session(&scanner_id) && !scanner.has_session(&issuer_id));
    crate::ephemeral_room_app::seed_redeemed_room_for_test(&issuer.state, &scanner_id);
    assert!(contact_presence::surface_room_redeem_request(
        &issuer.state,
        None,
        &scanner_id,
        "room",
        now_millis(),
    ));
    crate::record_expected_fingerprint(&issuer.state, &scanner_id, &scanner.state.fingerprint);
    assert_eq!(
        issuer.contact_state(&scanner_id),
        Some(ContactState::PendingIncoming)
    );
    assert!(crate::ephemeral_room_app::room_redeemed_by(
        &issuer.state,
        &scanner_id
    ));
    assert!(
        !issuer.has_session(&scanner_id),
        "accept must be tapped sessionless"
    );
    contact_presence::accept_contact(&issuer.state, &scanner_id).expect("accept contact");
    issuer.dial.drain();
    assert_eq!(
        issuer.contact_state(&scanner_id),
        Some(ContactState::Accepted)
    );
    assert_eq!(
        scanner.contact_state(&issuer_id),
        Some(ContactState::PendingOutgoing),
        "scanner must not accept before the deposit lands"
    );
    assert!(!issuer.has_session(&scanner_id) && !scanner.has_session(&issuer_id));
    issuer.round(&store, &scanner_id);
    assert!(
        first_contact_app::deposit_active_in(&issuer.fc, &scanner_id),
        "sessionless accept must create a first-contact deposit (fake={:?})",
        fake.stats()
    );
    assert!(
        !first_contact_app::deposit_active_in(&scanner.fc, &issuer_id),
        "scanner deposit would mask the accept path"
    );
    assert_eq!(
        scanner.contact_state(&issuer_id),
        Some(ContactState::PendingOutgoing)
    );
    let rounds = drive(&mut issuer, &mut scanner, &store, 16, |issuer, scanner| {
        issuer.contact_state(&scanner_id) == Some(ContactState::Accepted)
            && scanner.contact_state(&issuer_id) == Some(ContactState::Accepted)
            && issuer.has_session(&scanner_id)
            && scanner.has_session(&issuer_id)
    });
    assert_eq!(
        scanner.contact_state(&issuer_id),
        Some(ContactState::Accepted),
        "deposit-carried room Accept must land on the scanner (rounds={rounds}, fake={:?})",
        fake.stats()
    );
    assert!(
        issuer.has_session(&scanner_id) && scanner.has_session(&issuer_id),
        "Respond must complete both sessions (rounds={rounds})"
    );
    assert!(
        !crate::ephemeral_room_app::is_redeem_peer(&scanner.state, &issuer_id),
        "redeem-peer record must be consumed once the Accept lands"
    );
    send_text_via_mailbox(
        &mut issuer,
        &mut scanner,
        &store,
        "sessionless room hello scanner",
    );
    send_text_via_mailbox(
        &mut scanner,
        &mut issuer,
        &store,
        "sessionless room hello issuer",
    );
}

#[test]
fn sim_gate_deposit_stored_nowhere_retries_then_lands() {
    let (fake, store) = shared_store();
    let mut a = Instance::new();
    let mut b = Instance::new();
    let (a_id, b_id) = (a.peer_id(), b.peer_id());
    add_contact(&a.state, &b.invite(), "B").expect("A adds B by invite");
    a.dial.drain();

    // Identity records land first (one round each, puts
    // on) — no deposit exists yet, because A's first round
    // ran before B had published. Then every put stores
    // nowhere: the deposit create/publish attempts must
    // actually drop, persist for retry, surface no session,
    // and not be recorded processed. (Driving several
    // rounds here would complete the deposit before the
    // drop injection ever engaged.)
    a.round(&store, &b_id);
    b.round(&store, &a_id);
    fake.set_drop_puts(true);
    drive(&mut a, &mut b, &store, 4, |_, _| false);
    assert!(
        !b.has_session(&a_id) || b.contact_state(&a_id) != Some(ContactState::Accepted),
        "stored-nowhere deposits must not fake acceptance"
    );
    let dropped = fake.stats().dropped_puts;
    assert!(dropped > 0, "drop injection must actually drop puts");

    // DHT heals; simulated time passage clears retry
    // backoffs (the cadences are minutes in production).
    fake.set_drop_puts(false);
    first_contact_app::clear_retry_backoffs(&a.fc, &a.state);
    first_contact_app::clear_retry_backoffs(&b.fc, &b.state);
    let rounds = drive(&mut a, &mut b, &store, 16, |a, b| {
        b.contact_state(&a_id) == Some(ContactState::PendingIncoming) && a.has_session(&b_id)
    });
    assert_eq!(
        b.contact_state(&a_id),
        Some(ContactState::PendingIncoming),
        "retried deposit must land after stored-nowhere \
         (rounds={rounds}, fake={:?})",
        fake.stats(),
    );
    assert!(a.has_session(&b_id), "Respond must complete after retry");
}

// urgent-rx-p15-wire: frame-less Initiate gate, end to end
// through the real inbox ingest. Anyone holding our public
// identity KEM key can seal a frame-less Initiate; only
// PendingOutgoing|Accepted consent may install a session.
// Declined/unknown/revoked-banned must hold: no session, no
// keeper back-deposit, no handshake wake/dial, deposit not
// recorded processed (retry revives it after consent).

/// Craft + publish a real frame-less Initiate deposit from
/// `sender` into `recipient`'s inbox; returns deposit id hex.
fn publish_frameless_initiate(
    sender: &Instance,
    recipient: &Instance,
    store: &Arc<dyn DhtRecordStore>,
) -> String {
    use std::fmt::Write as _;

    use aether_messaging::first_contact_dht::{
        DepositKind, inbox_slot, publish_deposit, seal_initiate_deposit_to_identity,
    };
    let sender_identity = sender.state.identity.identity().expect("sender identity");
    let recipient_identity = recipient
        .state
        .identity
        .identity()
        .expect("recipient identity");
    let frame = sender
        .state
        .session
        .establish_session(
            &recipient.peer_id(),
            &recipient_identity.kem_public(),
            &recipient_identity.signing_public(),
        )
        .expect("establish frameless initiate");
    let now = now_millis();
    let sealed = seal_initiate_deposit_to_identity(
        &sender_identity,
        &sender.peer_id(),
        &recipient_identity.to_public_identity(),
        &frame.to_bytes(),
        None,
        now,
    )
    .expect("seal frameless initiate");
    let slot = inbox_slot(
        &sender.state.fingerprint,
        &recipient.state.fingerprint,
        DepositKind::Initiate,
    );
    let receipt = sender.state.runtime.block_on(publish_deposit(
        &**store,
        &recipient.state.fingerprint,
        slot,
        &sealed,
        now,
    ));
    assert!(
        receipt.is_ok_and(|r| r.stored_at > 0),
        "frameless deposit must store on the fake DHT"
    );
    let mut deposit_id_hex = String::with_capacity(sealed.deposit_id.len() * 2);
    for byte in &sealed.deposit_id {
        write!(deposit_id_hex, "{byte:02x}").expect("writing to a String cannot fail");
    }
    deposit_id_hex
}

fn keeper_respond_for(instance: &Instance, peer_id: &str) -> bool {
    instance
        .state
        .store
        .get_app_state::<Vec<serde_json::Value>>("first_contact_pending_responds")
        .ok()
        .flatten()
        .is_some_and(|pending| {
            pending.iter().any(|entry| {
                entry.get("peer_id").and_then(serde_json::Value::as_str) == Some(peer_id)
            })
        })
}

fn deposit_processed(instance: &Instance, deposit_id_hex: &str) -> bool {
    // Production records consumed deposits in the v2 list
    // (objects with an `id` field) and clears the legacy
    // tuple list in the same batch; check both.
    let v2 = instance
        .state
        .store
        .get_app_state::<Vec<serde_json::Value>>("first_contact_processed_v2")
        .ok()
        .flatten()
        .is_some_and(|processed| {
            processed.iter().any(|entry| {
                entry.get("id").and_then(serde_json::Value::as_str) == Some(deposit_id_hex)
            })
        });
    let legacy = instance
        .state
        .store
        .get_app_state::<Vec<(String, u64)>>("first_contact_processed")
        .ok()
        .flatten()
        .is_some_and(|processed| processed.iter().any(|(id, _)| id == deposit_id_hex));
    v2 || legacy
}

/// One recipient round (inbox ingest first) + assertions
/// shared by every hold case.
fn assert_frameless_held(
    recipient: &mut Instance,
    sender_id: &str,
    deposit_id_hex: &str,
    store: &Arc<dyn DhtRecordStore>,
    case: &str,
) {
    recipient.dial.drain();
    let handshake_before = recipient.dial.handshake;
    first_contact_app::round_once(&recipient.state, &recipient.fc, store);
    recipient.dial.drain();
    assert!(
        !recipient.has_session(sender_id),
        "{case}: frame-less Initiate must not install a session"
    );
    assert!(
        !keeper_respond_for(recipient, sender_id),
        "{case}: held deposit must not create a keeper back-deposit"
    );
    assert_eq!(
        recipient.dial.handshake, handshake_before,
        "{case}: held deposit must not wake/dial a handshake reply"
    );
    assert!(
        !deposit_processed(recipient, deposit_id_hex),
        "{case}: held deposit must not be recorded processed"
    );
}

#[test]
fn sim_gate_frameless_initiate_held_without_consent() {
    // Unknown: recipient never saw the sender.
    {
        let (_fake, store) = shared_store();
        let a = Instance::new();
        let mut b = Instance::new();
        let deposit_id = publish_frameless_initiate(&a, &b, &store);
        assert_frameless_held(&mut b, &a.peer_id(), &deposit_id, &store, "unknown");
        assert_eq!(b.contact_state(&a.peer_id()), None);
    }
    // Declined: recipient asked, sender declined (bound
    // decline frame), then seals a frame-less Initiate.
    {
        let (_fake, store) = shared_store();
        let a = Instance::new();
        let mut b = Instance::new();
        let a_id = a.peer_id();
        add_contact(&b.state, &a.invite(), "A").expect("B adds A");
        let entry = b
            .state
            .contact_book
            .lock()
            .ok()
            .and_then(|book| book.get(&a_id).cloned())
            .expect("B entry for A");
        let decline = aether_messaging::contact::ContactFrame {
            action: aether_messaging::contact::ContactAction::Decline,
            request_id: entry.request_id,
            peer_id: a_id.clone(),
            conversation_id: entry.conversation_id,
            display_name: None,
            greeting: None,
            created_millis: now_millis(),
            crossed_request_id: None,
            crossed_conversation_id: None,
        };
        contact_presence::handle_frame_background(
            &b.state,
            &a_id,
            &decline.to_custom_frame().expect("decline custom frame"),
        );
        assert_eq!(b.contact_state(&a_id), Some(ContactState::Declined));
        let deposit_id = publish_frameless_initiate(&a, &b, &store);
        assert_frameless_held(&mut b, &a_id, &deposit_id, &store, "declined");
        assert_eq!(b.contact_state(&a_id), Some(ContactState::Declined));
    }
    // Revoked/banned device: consent state alone would
    // process (PendingOutgoing), the tombstone must hold.
    {
        let (_fake, store) = shared_store();
        let a = Instance::new();
        let mut b = Instance::new();
        let a_id = a.peer_id();
        add_contact(&b.state, &a.invite(), "A").expect("B adds A");
        assert_eq!(b.contact_state(&a_id), Some(ContactState::PendingOutgoing));
        assert!(
            crate::trust_gate_app::ban_device_peer(&b.state, &a_id),
            "ban sender device"
        );
        let deposit_id = publish_frameless_initiate(&a, &b, &store);
        assert_frameless_held(&mut b, &a_id, &deposit_id, &store, "revoked/banned");
    }
}

#[test]
fn sim_gate_frameless_initiate_completes_with_consent() {
    for accepted in [false, true] {
        let (_fake, store) = shared_store();
        let mut a = Instance::new();
        let mut b = Instance::new();
        let (a_id, b_id) = (a.peer_id(), b.peer_id());
        // B started the relationship: PendingOutgoing, or
        // Accepted via the bound accept frame.
        add_contact(&b.state, &a.invite(), "A").expect("B adds A");
        if accepted {
            let entry = b
                .state
                .contact_book
                .lock()
                .ok()
                .and_then(|book| book.get(&a_id).cloned())
                .expect("B entry for A");
            let accept = aether_messaging::contact::ContactFrame {
                action: aether_messaging::contact::ContactAction::Accept,
                request_id: entry.request_id,
                peer_id: a_id.clone(),
                conversation_id: entry.conversation_id,
                display_name: None,
                greeting: None,
                created_millis: now_millis(),
                crossed_request_id: None,
                crossed_conversation_id: None,
            };
            contact_presence::handle_frame_background(
                &b.state,
                &a_id,
                &accept.to_custom_frame().expect("accept custom frame"),
            );
            assert_eq!(b.contact_state(&a_id), Some(ContactState::Accepted));
        } else {
            assert_eq!(b.contact_state(&a_id), Some(ContactState::PendingOutgoing));
        }
        let deposit_id = publish_frameless_initiate(&a, &b, &store);
        first_contact_app::round_once(&b.state, &b.fc, &store);
        b.dial.drain();
        assert!(
            b.has_session(&a_id),
            "accepted={accepted}: consented frame-less Initiate installs responder session"
        );
        assert!(
            keeper_respond_for(&b, &a_id),
            "accepted={accepted}: keeper back-deposit persisted"
        );
        assert!(
            deposit_processed(&b, &deposit_id),
            "accepted={accepted}: confirmed back-deposit consumes the Initiate"
        );
        // Respond deposit completes the initiator.
        first_contact_app::round_once(&a.state, &a.fc, &store);
        a.dial.drain();
        assert!(
            a.has_session(&b_id),
            "accepted={accepted}: Respond deposit completes initiator session"
        );
    }
}

// slice6: deposit must bypass a failed direct dial. A
// direct initiation in flight defers deposit creation
// (it owns the pending handshake), but the deferral must
// not take the 30 s create throttle: when the dial fails
// and clears the in-flight marker, the very next round
// creates the deposit. Regression shape: fetch-first
// deferral stamped the throttle, so this round created
// nothing and the request waited ~60 s behind a dead dial.
#[test]
fn sim_gate_deposit_deferred_by_direct_inflight_lands_when_dial_fails() {
    let (_fake, store) = shared_store();
    let mut a = Instance::new();
    let mut b = Instance::new();
    let (a_id, b_id) = (a.peer_id(), b.peer_id());
    add_contact(&a.state, &b.invite(), "B").expect("A adds B by invite");
    a.dial.drain();
    // Direct dial owns the pending handshake (add-contact /
    // accept establish thread won the race to the round).
    a.state.mark_handshake_inflight(&b_id);
    a.round(&store, &b_id);
    b.round(&store, &a_id);
    // Cadence round, no event trigger: still deferred, and
    // the deferral must not stamp the create throttle.
    first_contact_app::round_once(&a.state, &a.fc, &store);
    a.dial.drain();
    assert!(
        !first_contact_app::deposit_active_in(&a.fc, &b_id),
        "no deposit while the direct handshake is in flight"
    );
    // Dial fails: node task clears the marker. Next round
    // (again no event trigger to clear throttles) must
    // create + publish the deposit at once.
    a.state.clear_handshake_inflight(&b_id);
    first_contact_app::round_once(&a.state, &a.fc, &store);
    a.dial.drain();
    assert!(
        first_contact_app::deposit_active_in(&a.fc, &b_id),
        "deposit must be created the round after the dial fails, \
         not after a deferral-stamped throttle"
    );
    let rounds = drive(&mut a, &mut b, &store, 16, |a, b| {
        b.contact_state(&a_id) == Some(ContactState::PendingIncoming)
            && a.has_session(&b_id)
            && b.has_session(&a_id)
    });
    assert_eq!(
        b.contact_state(&a_id),
        Some(ContactState::PendingIncoming),
        "deferred deposit must still surface the request (rounds={rounds})"
    );
    assert!(
        a.has_session(&b_id) && b.has_session(&a_id),
        "Respond must complete both sessions after the deferred deposit"
    );
}

// slice6: Respond keeper stored-nowhere. The responder
// surfaces the request and persists the sealed Respond
// before the first put; a put that stores nowhere must
// keep the keeper (source consumed by keeper ownership),
// and the keeper republish after the DHT heals completes
// the initiator — with a fresh per-instance state, as
// after a restart, since the keeper is persisted.
#[test]
fn sim_gate_respond_keeper_stored_nowhere_retries_then_completes() {
    let (fake, store) = shared_store();
    let mut a = Instance::new();
    let mut b = Instance::new();
    let (a_id, b_id) = (a.peer_id(), b.peer_id());
    add_contact(&a.state, &b.invite(), "B").expect("A adds B by invite");
    a.dial.drain();
    // Identity records first, then A's Initiate deposit.
    a.round(&store, &b_id);
    b.round(&store, &a_id);
    a.round(&store, &b_id);
    assert!(
        first_contact_app::deposit_active_in(&a.fc, &b_id),
        "A's Initiate deposit must exist before B ingests"
    );
    // Every put now stores nowhere: B ingests + surfaces,
    // its Respond put drops, the keeper must persist.
    fake.set_drop_puts(true);
    b.round(&store, &a_id);
    assert_eq!(
        b.contact_state(&a_id),
        Some(ContactState::PendingIncoming),
        "request surfaces even when the Respond put stores nowhere"
    );
    assert!(
        keeper_respond_for(&b, &a_id),
        "stored-nowhere Respond must persist as a keeper"
    );
    assert!(
        !a.has_session(&b_id),
        "no session may be faked while the Respond is stored nowhere"
    );
    // Restart shape: fresh cadence/claim state, same store.
    b.fc = FirstContactState::new();
    first_contact_app::clear_retry_backoffs(&b.fc, &b.state);
    b.round(&store, &a_id);
    assert!(
        keeper_respond_for(&b, &a_id),
        "keeper survives a restart-state round with puts still dropping"
    );
    assert!(!a.has_session(&b_id));
    // DHT heals: keeper republishes, initiator completes.
    fake.set_drop_puts(false);
    first_contact_app::clear_retry_backoffs(&b.fc, &b.state);
    b.round(&store, &a_id);
    a.round(&store, &b_id);
    assert!(
        a.has_session(&b_id) && b.has_session(&a_id),
        "keeper Respond republish must complete the initiator session"
    );
    // Accept is enough from here: explicit accept deposit
    // lands on A with dialling still disabled.
    accept_via_deposit(&mut b, &mut a, &store);
    assert_eq!(a.contact_state(&b_id), Some(ContactState::Accepted));
    assert_eq!(b.contact_state(&a_id), Some(ContactState::Accepted));
}

// Resend re-arm variant: a deposit create attempt that
// found no identity record stamps the 30 s create
// throttle; a cadence round inside that window creates
// nothing even after the peer publishes. The 15 s resend
// tick (`contact_presence::resend_pending_requests`)
// re-arms the deposit via `request_deposit_now` when a
// pending request still has no session — here its
// per-instance twin `request_deposit_now_in`, since the
// production call targets the process-global state and
// cannot drive a simulated instance. The re-arm must
// clear the throttle so the very next round creates the
// deposit, with no simulated time passage.
#[test]
fn sim_gate_resend_rearm_clears_create_throttle_and_deposit_lands() {
    let (_fake, store) = shared_store();
    let mut a = Instance::new();
    let mut b = Instance::new();
    let (a_id, b_id) = (a.peer_id(), b.peer_id());
    add_contact(&a.state, &b.invite(), "B").expect("A adds B by invite");
    a.dial.drain();

    // B has published nothing yet: A's first cadence round
    // attempts the deposit, the identity fetch finds no
    // record, and the attempt stamps the create throttle.
    first_contact_app::round_once(&a.state, &a.fc, &store);
    a.dial.drain();
    assert!(
        !first_contact_app::deposit_active_in(&a.fc, &b_id),
        "no deposit while B's identity record is absent"
    );

    // B comes online and publishes its identity record.
    // A's next cadence round is still inside the create
    // throttle, so it creates nothing — the window the
    // resend tick exists to close.
    b.round(&store, &a_id);
    first_contact_app::round_once(&a.state, &a.fc, &store);
    a.dial.drain();
    assert!(
        !first_contact_app::deposit_active_in(&a.fc, &b_id),
        "cadence round inside the create throttle creates nothing"
    );

    // Resend re-arm, then the next round must create the
    // deposit at once.
    first_contact_app::request_deposit_now_in(&a.fc, &a.state, &b_id);
    first_contact_app::round_once(&a.state, &a.fc, &store);
    a.dial.drain();
    assert!(
        first_contact_app::deposit_active_in(&a.fc, &b_id),
        "resend re-arm must clear the throttle and create the deposit"
    );

    let rounds = drive(&mut a, &mut b, &store, 16, |a, b| {
        b.contact_state(&a_id) == Some(ContactState::PendingIncoming)
            && a.has_session(&b_id)
            && b.has_session(&a_id)
    });
    assert_eq!(
        b.contact_state(&a_id),
        Some(ContactState::PendingIncoming),
        "re-armed deposit must surface the request (rounds={rounds})"
    );
    assert!(
        a.has_session(&b_id) && b.has_session(&a_id),
        "Respond must complete both sessions after the re-armed deposit"
    );
}
