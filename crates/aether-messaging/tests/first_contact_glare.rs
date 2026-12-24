//! First-contact glare / deposit regression tests, black-box
//! over the public API (`aether_messaging::first_contact_dht`
//! + `aether_messaging::session::MessagingSession`).
//!
//! "Dial-off" here is literal: the only bytes that ever cross
//! between the two parties in the glare tests are sealed
//! deposit payloads. No handshake frame is handed over
//! directly, so a pass proves the deposit carrier alone can
//! resolve simultaneous initiation — the CGNAT case where
//! both phones added each other, both initiated, and neither
//! can dial the other.
//!
//! The glare contract under test:
//!
//! 1. Both sides initiate (prekey handshake against the
//!    peer's signed-only identity-record bundle) and deposit
//!    an Initiate-kind sealed deposit.
//! 2. The tie-break winner (lexicographically first endpoint
//!    id) ingesting the loser's deposit must NOT install the
//!    loser's ratchet; `accept_session` returns the winner's
//!    own Initiate verbatim, and the winner back-deposits
//!    that frame as an **Initiate-kind** deposit sealed to
//!    the loser's identity KEM key
//!    (`seal_initiate_deposit_to_identity`) — the identity
//!    keys learned from inside the loser's deposit, no
//!    identity-record fetch, no dial.
//! 3. The loser ingesting the back-deposit abandons its
//!    pending initiation, installs the responder session,
//!    and answers with a Respond-kind deposit; the winner
//!    completes from that deposit. One session, same
//!    handshake hash both sides, messages flow both ways.
//!
//! Known API gaps pinned down here by *not* asserting them
//! (they live in the app crate's `pub(crate)` wiring, which
//! this crate cannot reach — aether-app depends on
//! aether-messaging, never the reverse):
//!
//! - The persisted Respond retry queue: when a Respond
//!   deposit publish stores nowhere, keeping the sealed
//!   payload in retry state (and not marking the Initiate
//!   deposit processed-and-dropped) is app-layer state.
//!   What this crate must guarantee for that retry to work
//!   at all — the same sealed payload stays unsealable and
//!   completable on a later republish, with a stable
//!   `deposit_id`, until its TTL — is tested below.
//! - The deposit suppression window (direct re-initiation
//!   suppressed while a published deposit awaits its
//!   Respond, expiring so it cannot wedge for the deposit's
//!   whole life) is likewise app-layer timing state. The
//!   core bound it must respect — a deposit is live
//!   strictly inside `[created, expires)` with the stated
//!   clock-skew tolerance, and refused at/after expiry even
//!   with the correct secret — is tested below.
//! - The no-fingerprint blocker *type* shown to the user
//!   (v1 invite with no invite fingerprint: the identity
//!   record can be neither addressed nor verified) is an
//!   app-layer reason code. The core guarantee is that a
//!   missing/malformed/mismatched fingerprint is a typed
//!   `FirstContactError::Invalid`, never a panic, a
//!   transport error, or a silently unverified bundle —
//!   tested below.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aether_crypto::{HybridKemPublicKey, HybridVerifyingKey, Identity, PublicIdentity};
use aether_messaging::HandshakeFrame;
use aether_messaging::contact::{ContactAction, ContactFrame};
use aether_messaging::first_contact_dht::{
    DEPOSIT_TTL_MILLIS, DepositKind, DepositSeal, FIRST_CONTACT_MAX_SKEW_MILLIS,
    FirstContactDeposit, FirstContactError, INBOX_SLOTS, INBOX_SLOTS_PER_KIND, SealedDeposit,
    build_identity_record, inbox_slot, parse_deposit_header, parse_identity_record,
    seal_initiate_deposit, seal_initiate_deposit_to_identity, seal_respond_deposit, unseal_deposit,
};
use aether_messaging::prekeys::{PrekeyBundle, PrekeyStore, encapsulate_to_bundle};
use aether_messaging::session::MessagingSession;
use aether_store::Store;
use uuid::Uuid;

/// Winner endpoint id: sorts before `BOB`, so Alice's
/// initiation must survive glare.
const ALICE: &str = "alice-ep";
/// Loser endpoint id.
const BOB: &str = "bob-ep";

static STORE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_store() -> (Arc<Store>, PathBuf) {
    let unique = STORE_COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "aether-first-contact-glare-{}-{unique}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let store = Store::open(&path, aether_messaging::Zeroizing::new([7u8; 32])).unwrap();
    (Arc::new(store), path)
}

fn contact_json(sender_endpoint: &str, now: u64) -> String {
    let frame = ContactFrame {
        action: ContactAction::Request,
        request_id: Uuid::new_v4(),
        peer_id: sender_endpoint.to_string(),
        conversation_id: Uuid::new_v4(),
        display_name: Some(sender_endpoint.to_string()),
        greeting: None,
        created_millis: now,
        crossed_request_id: None,
        crossed_conversation_id: None,
    };
    serde_json::to_string(&frame).unwrap()
}

/// One phone: identity, session with prekey store installed,
/// and the signed-only bundle its identity record publishes.
struct Party {
    endpoint: &'static str,
    identity: Identity,
    session: MessagingSession,
    bundle: PrekeyBundle,
    store_path: PathBuf,
}

impl Drop for Party {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.store_path);
    }
}

impl Party {
    fn new(endpoint: &'static str, now: u64) -> Self {
        let identity = Identity::generate();
        let (store, store_path) = temp_store();
        let session = MessagingSession::new(endpoint.to_string(), store);
        session.set_local_identity(&identity).unwrap();
        let mut prekeys = PrekeyStore::new(&identity, now);
        // Signed-only bundle: what a public identity record
        // can carry (no one-time prekeys to allocate).
        let bundle = prekeys.bundle(&identity, now, 0).unwrap();
        assert_eq!(
            bundle.one_time_prekeys,
            [] as [aether_messaging::OneTimePrekey; 0]
        );
        session
            .set_prekey_store(prekeys, Arc::new(|_| {}))
            .expect("installing the prekey store must succeed");
        Self {
            endpoint,
            identity,
            session,
            bundle,
            store_path,
        }
    }

    /// Initiate against the peer's identity-record bundle
    /// and seal the Initiate deposit for the peer's inbox.
    /// Returns the handshake frame (kept only so tests can
    /// assert verbatim re-send; it is never delivered
    /// directly) and the sealed deposit payload carrier.
    fn initiate_deposit(&self, peer: &Party, now: u64) -> (HandshakeFrame, SealedDeposit) {
        let prekey =
            encapsulate_to_bundle(&peer.bundle, now, Some(&peer.identity.fingerprint())).unwrap();
        let frame = self
            .session
            .establish_session_with_prekey(
                peer.endpoint,
                &peer.identity.kem_public(),
                &peer.identity.signing_public(),
                Some(prekey),
            )
            .unwrap();
        assert!(matches!(frame, HandshakeFrame::Initiate(_)));
        let sealed = seal_initiate_deposit(
            &self.identity,
            self.endpoint,
            &peer.bundle,
            &frame.to_bytes(),
            &contact_json(self.endpoint, now),
            now,
        )
        .unwrap();
        (frame, sealed)
    }

    /// Unseal a deposit addressed to us, deriving the secret
    /// from its header seal exactly as the app ingest does:
    /// signed-prekey seal via the prekey store, identity-KEM
    /// seal via our identity.
    fn unseal(&self, payload: &[u8], now: u64) -> FirstContactDeposit {
        let header = parse_deposit_header(payload, now).unwrap();
        let secret = match &header.seal {
            DepositSeal::SignedPrekey(encapsulation) => self
                .session
                .with_prekey_store(|prekeys| prekeys.decapsulate(encapsulation, now, false))
                .unwrap()
                .unwrap(),
            DepositSeal::IdentityKem(ciphertext) => self.identity.decapsulate(ciphertext).unwrap(),
        };
        unseal_deposit(payload, &secret, &self.identity.fingerprint(), now).unwrap()
    }

    /// Ingest an Initiate deposit: unseal, then accept the
    /// handshake with the sender keys from inside the seal
    /// (nothing pre-known, no dial). Returns the deposit and
    /// the reply frame: Respond normally, or our own
    /// Initiate verbatim when we won glare.
    fn ingest_initiate(&self, payload: &[u8], now: u64) -> (FirstContactDeposit, HandshakeFrame) {
        let deposit = self.unseal(payload, now);
        assert_eq!(deposit.kind, DepositKind::Initiate);
        // Contact gate input: a request naming the
        // authenticated sender, as the app requires.
        let contact: ContactFrame =
            serde_json::from_str(deposit.contact_frame_json.as_deref().unwrap()).unwrap();
        assert_eq!(contact.action, ContactAction::Request);
        assert_eq!(contact.peer_id, deposit.sender_endpoint_id);
        let frame = HandshakeFrame::from_bytes(&deposit.handshake_frame).unwrap();
        let kem = HybridKemPublicKey::from_bytes(&deposit.sender_identity.kem_public).unwrap();
        let sig = HybridVerifyingKey::from_bytes(&deposit.sender_identity.signing_public).unwrap();
        let reply = self
            .session
            .accept_session(&deposit.sender_endpoint_id, &kem, &sig, &frame)
            .unwrap();
        (deposit, reply)
    }

    /// Complete our pending initiation from a Respond
    /// deposit payload.
    fn complete_from_respond_deposit(&self, payload: &[u8], now: u64) -> FirstContactDeposit {
        let deposit = self.unseal(payload, now);
        assert_eq!(deposit.kind, DepositKind::Respond);
        assert!(deposit.contact_frame_json.is_none());
        let frame = HandshakeFrame::from_bytes(&deposit.handshake_frame).unwrap();
        let sig = HybridVerifyingKey::from_bytes(&deposit.sender_identity.signing_public).unwrap();
        self.session
            .complete_session(&deposit.sender_endpoint_id, &sig, &frame)
            .unwrap();
        deposit
    }
}

fn assert_messages_flow_both_ways(alice: &Party, bob: &Party) {
    let bytes = alice
        .session
        .encrypt_bytes_for_peer(BOB, b"alice to bob, dial-off")
        .unwrap();
    assert_eq!(
        &*bob.session.decrypt_bytes_for_peer(ALICE, &bytes).unwrap(),
        b"alice to bob, dial-off"
    );
    let bytes = bob
        .session
        .encrypt_bytes_for_peer(ALICE, b"bob to alice, dial-off")
        .unwrap();
    assert_eq!(
        &*alice.session.decrypt_bytes_for_peer(BOB, &bytes).unwrap(),
        b"bob to alice, dial-off"
    );
}

fn assert_one_agreed_session(alice: &Party, bob: &Party) {
    assert!(alice.session.has_session(BOB));
    assert!(bob.session.has_session(ALICE));
    assert_eq!(
        &*alice.session.session_handshake_hash(BOB).unwrap(),
        &*bob.session.session_handshake_hash(ALICE).unwrap(),
        "both sides must hold the same handshake, not competing ratchets"
    );
    // Signed-only identity-record sessions are flagged,
    // never silent.
    assert_eq!(alice.session.peer_used_one_time_prekey(BOB), Some(false));
    assert_eq!(bob.session.peer_used_one_time_prekey(ALICE), Some(false));
    assert_messages_flow_both_ways(alice, bob);
}

/// The headline regression: both initiate, winner ingests
/// first, winner back-deposits Initiate-kind, loser ingest
/// installs the session — all with the dial off.
#[test]
#[allow(clippy::too_many_lines)]
fn glare_both_initiate_winner_back_deposits_initiate_loser_installs_dial_off() {
    let now = aether_messaging::now_millis();
    let alice = Party::new(ALICE, now);
    let bob = Party::new(BOB, now);

    // Both phones add each other at once: both initiate and
    // both deposit before either deposit is ingested.
    let (alice_initiate, alice_deposit) = alice.initiate_deposit(&bob, now);
    let (_bob_initiate, bob_deposit) = bob.initiate_deposit(&alice, now);
    // Alice's own deposit is the Initiate-kind carrier bob
    // would ingest if he polled first; assert it is well-formed
    // even though this scenario drives bob's deposit first.
    assert_eq!(
        parse_deposit_header(&alice_deposit.payload, now)
            .unwrap()
            .kind,
        DepositKind::Initiate,
        "alice's deposit must be Initiate-kind"
    );
    assert!(!alice.session.has_session(BOB));
    assert!(!bob.session.has_session(ALICE));

    // Winner (alice-ep < bob-ep) ingests the loser's
    // deposit first. She must refuse his ratchet and get
    // her own Initiate back verbatim — not a Respond.
    let (bob_deposit_open, reply) = alice.ingest_initiate(&bob_deposit.payload, now);
    assert_eq!(
        bob_deposit_open.sender_fingerprint(),
        bob.identity.fingerprint()
    );
    assert!(
        matches!(reply, HandshakeFrame::Initiate(_)),
        "glare winner's reply must be its own Initiate, got {reply:?}"
    );
    assert_eq!(
        reply.payload(),
        alice_initiate.payload(),
        "winner re-sends its pending Initiate verbatim"
    );
    assert!(
        !alice.session.has_session(BOB),
        "glare winner must not install the loser's ratchet"
    );

    // Winner deposits that Initiate back: Initiate-kind,
    // sealed to the loser's identity KEM key learned from
    // inside his deposit. This is the carrier the dial-off
    // loser can actually receive; a Respond-kind deposit
    // (or a direct-dial-only re-send) strands him.
    let back_deposit = seal_initiate_deposit_to_identity(
        &alice.identity,
        ALICE,
        &bob_deposit_open.sender_identity,
        &reply.to_bytes(),
        Some(&contact_json(ALICE, now)),
        now,
    )
    .unwrap();
    let header = parse_deposit_header(&back_deposit.payload, now).unwrap();
    assert_eq!(
        header.kind,
        DepositKind::Initiate,
        "winner back-deposit must be Initiate-kind"
    );
    assert!(
        matches!(header.seal, DepositSeal::IdentityKem(_)),
        "back-deposit seals to the identity KEM key, no bundle fetch"
    );
    assert_eq!(header.deposit_id, back_deposit.deposit_id);
    // Retry/republish of the back-deposit overwrites the
    // winner's own deterministic inbox slot in the loser's
    // inbox instead of flooding slots.
    let slot = inbox_slot(
        &alice.identity.fingerprint(),
        &bob.identity.fingerprint(),
        DepositKind::Initiate,
    );
    // Keeper slot partition 4+4: the Initiate back-deposit
    // keeper owns the 0..4 half; a Respond keeper to the
    // same recipient owns 4..8 and can never overwrite it.
    assert!(slot < INBOX_SLOTS_PER_KIND);
    assert_eq!(
        slot,
        inbox_slot(
            &alice.identity.fingerprint(),
            &bob.identity.fingerprint(),
            DepositKind::Initiate
        )
    );
    let respond_slot = inbox_slot(
        &alice.identity.fingerprint(),
        &bob.identity.fingerprint(),
        DepositKind::Respond,
    );
    assert_eq!(respond_slot, slot + INBOX_SLOTS_PER_KIND);
    assert!((INBOX_SLOTS_PER_KIND..INBOX_SLOTS).contains(&respond_slot));

    // Loser ingests the back-deposit: abandons his pending
    // initiation, installs the responder session dial-off,
    // answers Respond.
    let (back_open, respond) = bob.ingest_initiate(&back_deposit.payload, now);
    assert_eq!(back_open.sender_endpoint_id, ALICE);
    assert_eq!(back_open.sender_fingerprint(), alice.identity.fingerprint());
    assert_eq!(
        back_open.handshake_frame,
        alice_initiate.to_bytes(),
        "loser receives the winner's original Initiate, not a re-initiation"
    );
    assert!(matches!(respond, HandshakeFrame::Respond(_)));
    assert!(
        bob.session.has_session(ALICE),
        "loser ingest installs the session with no dial"
    );
    assert!(!alice.session.has_session(BOB));

    // Loser deposits the Respond; winner completes from
    // the deposit alone.
    let respond_deposit = seal_respond_deposit(
        &bob.identity,
        BOB,
        &back_open.sender_identity,
        &respond.to_bytes(),
        now,
    )
    .unwrap();
    let respond_header = parse_deposit_header(&respond_deposit.payload, now).unwrap();
    assert_eq!(respond_header.kind, DepositKind::Respond);
    assert!(matches!(respond_header.seal, DepositSeal::IdentityKem(_)));
    alice.complete_from_respond_deposit(&respond_deposit.payload, now);
    assert_one_agreed_session(&alice, &bob);

    // A duplicate delivery of the loser's original Initiate
    // deposit after convergence must not reinstall his
    // ratchet and re-diverge the session.
    let duplicate = alice.unseal(&bob_deposit.payload, now);
    let frame = HandshakeFrame::from_bytes(&duplicate.handshake_frame).unwrap();
    let kem = HybridKemPublicKey::from_bytes(&duplicate.sender_identity.kem_public).unwrap();
    let sig = HybridVerifyingKey::from_bytes(&duplicate.sender_identity.signing_public).unwrap();
    assert!(
        alice
            .session
            .accept_session(BOB, &kem, &sig, &frame)
            .is_err(),
        "refused glare Initiate must stay refused after convergence"
    );
    assert_one_agreed_session(&alice, &bob);
}

/// Same glare, opposite ingest order: loser ingests the
/// winner's deposit first (installs + Responds), then the
/// winner ingests the loser's deposit. The winner's
/// pending handshake must survive that refusal so the
/// already-deposited Respond still completes it.
#[test]
fn glare_loser_ingests_first_winner_pending_survives_refusal() {
    let now = aether_messaging::now_millis();
    let alice = Party::new(ALICE, now);
    let bob = Party::new(BOB, now);

    let (alice_initiate, alice_deposit) = alice.initiate_deposit(&bob, now);
    let (_bob_initiate, bob_deposit) = bob.initiate_deposit(&alice, now);

    // Loser first: normal responder install + Respond
    // deposit back to the winner.
    let (alice_deposit_open, respond) = bob.ingest_initiate(&alice_deposit.payload, now);
    assert!(matches!(respond, HandshakeFrame::Respond(_)));
    assert!(bob.session.has_session(ALICE));
    let respond_deposit = seal_respond_deposit(
        &bob.identity,
        BOB,
        &alice_deposit_open.sender_identity,
        &respond.to_bytes(),
        now,
    )
    .unwrap();

    // Winner then ingests the loser's crossed Initiate
    // deposit: refused, own Initiate returned, no ratchet
    // installed, pending handshake intact.
    let (_bob_deposit_open, reply) = alice.ingest_initiate(&bob_deposit.payload, now);
    assert!(matches!(reply, HandshakeFrame::Initiate(_)));
    assert_eq!(reply.payload(), alice_initiate.payload());
    assert!(!alice.session.has_session(BOB));

    // The Respond deposited before that refusal still
    // completes the winner's pending handshake.
    alice.complete_from_respond_deposit(&respond_deposit.payload, now);
    assert_one_agreed_session(&alice, &bob);
}

/// Core prerequisite for Respond stored-nowhere retry: a
/// sealed Respond deposit whose publish stored nowhere is
/// not consumed by the failed attempt — the identical
/// payload (stable `deposit_id`, so receiver dedupe still
/// applies) unseals and completes the session when the
/// retry finally stores and is polled, right up to its
/// TTL, and is refused at expiry so retry state cannot
/// republish a dead deposit forever.
#[test]
fn respond_deposit_payload_survives_stored_nowhere_retry_until_expiry() {
    let now = aether_messaging::now_millis();
    let alice = Party::new(ALICE, now);
    let bob = Party::new(BOB, now);

    let (_initiate, initiate_deposit) = alice.initiate_deposit(&bob, now);
    let (open, respond) = bob.ingest_initiate(&initiate_deposit.payload, now);
    assert!(bob.session.has_session(ALICE));
    let sealed = seal_respond_deposit(
        &bob.identity,
        BOB,
        &open.sender_identity,
        &respond.to_bytes(),
        now,
    )
    .unwrap();
    assert_eq!(sealed.created_millis, now);
    assert_eq!(sealed.expires_millis, now + DEPOSIT_TTL_MILLIS);

    // Stored nowhere: nothing is delivered. The retry
    // republishes the identical payload later; identity
    // and validity are unchanged.
    let retry_at = now + 30 * 60 * 1000;
    let header = parse_deposit_header(&sealed.payload, retry_at).unwrap();
    assert_eq!(header.kind, DepositKind::Respond);
    assert_eq!(
        header.deposit_id, sealed.deposit_id,
        "retry must keep the same deposit_id for receiver dedupe"
    );
    assert_eq!(header.created_millis, sealed.created_millis);
    assert_eq!(header.expires_millis, sealed.expires_millis);

    // The retried deposit completes the initiator session.
    alice.complete_from_respond_deposit(&sealed.payload, retry_at);
    assert_one_agreed_session(&alice, &bob);

    // Past the TTL the same payload is dead: header and
    // unseal both refuse, so a retry queue holding it must
    // expire it instead of republishing forever.
    let expired = parse_deposit_header(&sealed.payload, sealed.expires_millis);
    assert!(
        matches!(expired, Err(FirstContactError::Invalid(_))),
        "deposit at expiry must be typed Invalid, got {expired:?}"
    );
    let secret = match &header.seal {
        DepositSeal::IdentityKem(ciphertext) => alice.identity.decapsulate(ciphertext).unwrap(),
        DepositSeal::SignedPrekey(_) => panic!("respond deposit must seal to identity KEM"),
    };
    assert!(
        unseal_deposit(
            &sealed.payload,
            &secret,
            &alice.identity.fingerprint(),
            sealed.expires_millis,
        )
        .is_err(),
        "expired deposit must not unseal even with the correct secret"
    );
}

/// Core bound under the app-layer suppression window: a
/// deposit's validity is exactly `[created, created + TTL)`
/// with the stated future-skew tolerance — live at the
/// last valid millisecond, refused at expiry, and a
/// deposit dated beyond the skew is refused rather than
/// trusted early.
#[test]
fn deposit_validity_window_expires_exactly_at_ttl() {
    let now = aether_messaging::now_millis();
    let alice = Party::new(ALICE, now);
    let bob = Party::new(BOB, now);
    let (_initiate, sealed) = alice.initiate_deposit(&bob, now);
    assert_eq!(
        sealed.expires_millis - sealed.created_millis,
        DEPOSIT_TTL_MILLIS
    );

    // Live at creation and at the last valid millisecond.
    assert!(parse_deposit_header(&sealed.payload, sealed.created_millis).is_ok());
    assert!(parse_deposit_header(&sealed.payload, sealed.expires_millis - 1).is_ok());
    // Refused at expiry and beyond.
    for at in [sealed.expires_millis, sealed.expires_millis + 1] {
        let outcome = parse_deposit_header(&sealed.payload, at);
        assert!(
            matches!(outcome, Err(FirstContactError::Invalid(_))),
            "deposit at {at} (expires {}) must be typed Invalid, got {outcome:?}",
            sealed.expires_millis
        );
    }
    // Future-dated within skew: accepted (peer clock
    // ahead). Beyond skew: refused.
    let within_skew = sealed.created_millis - FIRST_CONTACT_MAX_SKEW_MILLIS;
    assert!(parse_deposit_header(&sealed.payload, within_skew).is_ok());
    let beyond_skew = within_skew - 1;
    let outcome = parse_deposit_header(&sealed.payload, beyond_skew);
    assert!(
        matches!(outcome, Err(FirstContactError::Invalid(_))),
        "deposit dated beyond skew must be typed Invalid, got {outcome:?}"
    );
}

/// No-fingerprint / wrong-fingerprint handling at the core
/// boundary: typed `Invalid`, never a panic, never a
/// transport/crypto misclassification, and never a bundle
/// accepted without the invite fingerprint binding. (The
/// user-facing blocker reason code for a v1 invite with no
/// fingerprint at all is app-layer; see module docs.)
#[test]
fn missing_or_wrong_fingerprint_is_typed_invalid() {
    let now = aether_messaging::now_millis();
    let bob = Party::new(BOB, now);
    let record = build_identity_record(&bob.identity, &bob.bundle, BOB, now).unwrap();

    // The real invite fingerprint verifies.
    let parsed = parse_identity_record(&record, &bob.identity.fingerprint(), now).unwrap();
    assert_eq!(parsed.endpoint_id, BOB);

    // No fingerprint, truncated fingerprint, non-hex
    // fingerprint, and another identity's fingerprint all
    // refuse with the same typed Invalid — a deposit must
    // never be sealed to an unverified identity.
    let stranger = Identity::generate();
    for expected in ["", "abcd", &"z".repeat(64), &stranger.fingerprint()] {
        let outcome = parse_identity_record(&record, expected, now);
        assert!(
            matches!(outcome, Err(FirstContactError::Invalid(_))),
            "expected fingerprint {expected:?} must be typed Invalid, got {outcome:?}"
        );
    }

    // A bundle belonging to a different identity cannot be
    // published as ours.
    let alice = Party::new(ALICE, now);
    let outcome = build_identity_record(&alice.identity, &bob.bundle, ALICE, now);
    assert!(
        matches!(outcome, Err(FirstContactError::Invalid(_))),
        "foreign bundle must be typed Invalid, got {outcome:?}"
    );
}

/// Deposit kind/frame agreement for the glare back-deposit
/// path: an Initiate-kind deposit can never carry a
/// Respond frame (or vice versa), and sealing to a
/// malformed recipient identity is a typed error, not a
/// panic — the winner's back-deposit dispatch keys off
/// exactly this kind.
#[test]
fn glare_back_deposit_kind_and_recipient_are_validated() {
    let now = aether_messaging::now_millis();
    let alice = Identity::generate();
    let bob = Identity::generate();
    let initiate = HandshakeFrame::Initiate(vec![7u8; 64]).to_bytes();
    let respond = HandshakeFrame::Respond(vec![3u8; 64]).to_bytes();

    // Correct pairings seal and report their kind.
    let back = seal_initiate_deposit_to_identity(
        &alice,
        ALICE,
        &bob.to_public_identity(),
        &initiate,
        Some(&contact_json(ALICE, now)),
        now,
    )
    .unwrap();
    let header = parse_deposit_header(&back.payload, now).unwrap();
    assert_eq!(header.kind, DepositKind::Initiate);
    assert!(matches!(header.seal, DepositSeal::IdentityKem(_)));
    // And the recipient unseals it via identity
    // decapsulation, sender bound inside the seal.
    let DepositSeal::IdentityKem(ciphertext) = &header.seal else {
        panic!("back-deposit must seal to identity KEM");
    };
    let secret = bob.decapsulate(ciphertext).unwrap();
    let open = unseal_deposit(&back.payload, &secret, &bob.fingerprint(), now).unwrap();
    assert_eq!(open.kind, DepositKind::Initiate);
    assert_eq!(open.sender_fingerprint(), alice.fingerprint());
    assert_eq!(open.handshake_frame, initiate);
    // Wrong recipient binding refuses even with the secret.
    assert!(unseal_deposit(&back.payload, &secret, &alice.fingerprint(), now).is_err());

    // Crossed kind/frame pairings are typed Invalid.
    let outcome = seal_initiate_deposit_to_identity(
        &alice,
        ALICE,
        &bob.to_public_identity(),
        &respond,
        Some(&contact_json(ALICE, now)),
        now,
    );
    assert!(
        matches!(outcome, Err(FirstContactError::Invalid(_))),
        "Respond frame in Initiate back-deposit must be typed Invalid, got {outcome:?}"
    );
    let outcome = seal_respond_deposit(&alice, ALICE, &bob.to_public_identity(), &initiate, now);
    assert!(
        matches!(outcome, Err(FirstContactError::Invalid(_))),
        "Initiate frame in Respond deposit must be typed Invalid, got {outcome:?}"
    );

    // Malformed recipient identity keys: typed error.
    let malformed = PublicIdentity {
        signing_public: Vec::new(),
        kem_public: Vec::new(),
    };
    let outcome = seal_initiate_deposit_to_identity(
        &alice,
        ALICE,
        &malformed,
        &initiate,
        Some(&contact_json(ALICE, now)),
        now,
    );
    assert!(
        matches!(
            outcome,
            Err(FirstContactError::Invalid(_) | FirstContactError::Crypto(_))
        ),
        "malformed recipient identity must be a typed error, got {outcome:?}"
    );
}
