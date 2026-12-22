//! Secondary-adoption negatives (V3 device list), black-box
//! over the public API only
//! (`aether_messaging::linked_devices`).
//!
//! Every refusal below also asserts the held book is
//! byte-for-byte unchanged: a rejected list must not move
//! `seq`, swap the pinned primary key, grant sync trust
//! (`own_other_device_ids`), or flip linked/revoked state.
//!
//! Known API gaps pinned down here by *not* asserting them
//! (asserting current behaviour would codify a fail-open):
//!
//! - No semantic validation of a persisted book. `Deserialize`
//!   rejects corrupt JSON, but a parseable-but-tampered book
//!   (held list with a bad signature, an inserted device, a
//!   role/list mismatch) is trusted by `is_linked` /
//!   `own_other_device_ids` without re-verifying the held
//!   list. There is no `validate`/`from_persisted` API that
//!   re-checks the held signature against the pinned primary
//!   (or own identity) plus role/list consistency, so that
//!   case is omitted, not asserted as trusted.
//! - `SignedDeviceList::verify` falls back to the legacy
//!   v1/v2 signing domains, which do not bind `fingerprint`.
//!   A legacy-signed list therefore still verifies after its
//!   fingerprint fields are rewritten. There is no
//!   v3-only verify/adopt API (and `sign` cannot mint a
//!   legacy list to demonstrate it black-box), so the
//!   downgrade is omitted, not asserted as accepted.
//! - `adopt_primary_list` takes no expected own fingerprint,
//!   so a primary-signed list binding this device to some
//!   other identity's fingerprint cannot be refused through
//!   the public API. Omitted for the same reason.
//! - There is no re-join guard on the book itself:
//!   `new_secondary` is an unconditional constructor, so
//!   refusing to overwrite an already-linked secondary book
//!   is entirely the caller's (app layer's) job. The guards
//!   that do exist in this crate — revoked-device replay,
//!   `AlreadyLinked`, primary demotion — are tested below.

use std::collections::BTreeMap;

use aether_crypto::{Identity, PublicIdentity, blake3_hex};
use aether_messaging::linked_devices::{
    ContactTombstones, ConversationInfoSync, DeviceRecord, LinkRefusal, LinkedDeviceBook,
    LinkedDeviceFrame, MetadataBook, MetadataRegister, SignedDeviceList, merge_conversation_infos,
};

const PHONE: &str = "phone";
const TABLET: &str = "tablet";
const EVIL: &str = "evil";

fn device(id: &str, primary: bool, fingerprint: &str) -> DeviceRecord {
    DeviceRecord {
        device_id: id.to_string(),
        name: format!("dev-{id}"),
        platform: "android".to_string(),
        linked_at_millis: 1_000,
        last_active_millis: 1_000,
        primary,
        fingerprint: fingerprint.to_string(),
    }
}

/// A primary that has really linked the tablet through the
/// code + approval flow, so the held list is seq 2 with both
/// devices' V3 fingerprints bound by the primary signature.
struct Fixture {
    primary: Identity,
    secondary: Identity,
    attacker: Identity,
    primary_book: LinkedDeviceBook,
    list: SignedDeviceList,
}

fn linked_fixture() -> Fixture {
    let primary = Identity::generate();
    let secondary = Identity::generate();
    let attacker = Identity::generate();
    let mut primary_book =
        LinkedDeviceBook::new_primary(&primary, device(PHONE, true, &primary.fingerprint()));
    primary_book.begin_link("12345678", 1_100).unwrap();
    primary_book
        .present_code(
            device(TABLET, false, &secondary.fingerprint()),
            &blake3_hex(b"12345678"),
            1_200,
        )
        .unwrap();
    let list = primary_book.approve_link(&primary, 1_300).unwrap();
    assert_eq!(list.seq, 2);
    Fixture {
        primary,
        secondary,
        attacker,
        primary_book,
        list,
    }
}

impl Fixture {
    fn phone(&self) -> DeviceRecord {
        device(PHONE, true, &self.primary.fingerprint())
    }

    fn tablet(&self) -> DeviceRecord {
        device(TABLET, false, &self.secondary.fingerprint())
    }

    /// Fresh secondary with the primary key pinned at join,
    /// nothing adopted yet.
    fn secondary_book(&self) -> LinkedDeviceBook {
        LinkedDeviceBook::new_secondary(
            self.tablet(),
            PHONE,
            Some(self.primary.to_public_identity()),
            1_400,
        )
    }

    fn adopted_secondary(&self) -> LinkedDeviceBook {
        let mut book = self.secondary_book();
        assert!(book.adopt_primary_list(self.list.clone(), PHONE, None));
        assert!(book.is_linked());
        book
    }
}

/// Adoption must refuse AND leave the book exactly as held.
fn assert_refused_unchanged(
    book: &mut LinkedDeviceBook,
    list: SignedDeviceList,
    sender: &str,
    exchanged: Option<&PublicIdentity>,
) {
    let before = book.clone();
    assert!(
        !book.adopt_primary_list(list, sender, exchanged),
        "list must be refused"
    );
    assert_eq!(*book, before, "refused adoption mutated the book");
}

#[test]
fn forged_list_signed_by_attacker_is_refused_and_book_unchanged() {
    let fixture = linked_fixture();
    let mut book = fixture.secondary_book();

    // Attacker signs a higher-seq list naming itself, and
    // spoofs the authenticated sender as the primary.
    let forged = SignedDeviceList::sign(
        &fixture.attacker,
        99,
        vec![
            device(PHONE, true, &fixture.attacker.fingerprint()),
            fixture.tablet(),
            device(EVIL, false, &fixture.attacker.fingerprint()),
        ],
    );
    assert_refused_unchanged(&mut book, forged, PHONE, None);
    assert!(!book.is_linked());
    assert_eq!(book.own_other_device_ids(), [] as [String; 0]);

    // Genuine list tampered after signing: extra device and
    // a seq bump under the primary's real signature.
    let mut tampered = fixture.list.clone();
    tampered.seq = 99;
    tampered
        .devices
        .push(device(EVIL, false, &fixture.attacker.fingerprint()));
    assert_refused_unchanged(&mut book, tampered, PHONE, None);

    // Signature transplant: genuine signature, newer seq,
    // same membership. The seq is inside the signed bytes.
    let mut transplanted = fixture.list.clone();
    transplanted.seq += 10;
    assert_refused_unchanged(&mut book, transplanted, PHONE, None);
    assert!(!book.is_linked());
}

#[test]
fn wrong_primary_key_pinned_refuses_genuine_list_and_cannot_be_overridden() {
    let fixture = linked_fixture();
    // Join pinned the attacker's key as "the primary".
    let mut book = LinkedDeviceBook::new_secondary(
        fixture.tablet(),
        PHONE,
        Some(fixture.attacker.to_public_identity()),
        1_400,
    );
    // The genuine primary list does not verify under the pin.
    assert_refused_unchanged(&mut book, fixture.list.clone(), PHONE, None);
    // Offering the genuine key as "exchanged" must not
    // override the pin: pins never re-pin.
    let genuine_public = fixture.primary.to_public_identity();
    assert_refused_unchanged(
        &mut book,
        fixture.list.clone(),
        PHONE,
        Some(&genuine_public),
    );
    assert!(!book.is_linked());
    assert_eq!(book.own_other_device_ids(), [] as [String; 0]);
}

#[test]
fn wrong_exchanged_key_is_refused_and_not_pinned() {
    let fixture = linked_fixture();
    let mut book = LinkedDeviceBook::new_secondary(fixture.tablet(), PHONE, None, 1_400);

    // No pin and no exchanged key: nothing to verify against.
    assert_refused_unchanged(&mut book, fixture.list.clone(), PHONE, None);
    // Wrong exchanged key: genuine list must not verify, and
    // the failed attempt must not pin the attacker's key.
    let attacker_public = fixture.attacker.to_public_identity();
    assert_refused_unchanged(
        &mut book,
        fixture.list.clone(),
        PHONE,
        Some(&attacker_public),
    );
    // The genuine exchanged key still adopts afterwards,
    // proving the attacker key was never pinned.
    let genuine_public = fixture.primary.to_public_identity();
    assert!(book.adopt_primary_list(fixture.list.clone(), PHONE, Some(&genuine_public)));
    assert!(book.is_linked());
    // Once pinned by that verified adoption, an attacker list
    // stays refused even when its key is offered again.
    let forged = SignedDeviceList::sign(
        &fixture.attacker,
        99,
        vec![fixture.phone(), fixture.tablet()],
    );
    assert_refused_unchanged(&mut book, forged, PHONE, Some(&attacker_public));
}

#[test]
fn corrupt_signature_encodings_and_corrupt_pinned_key_are_refused() {
    let fixture = linked_fixture();
    let mut book = fixture.secondary_book();
    let genuine_sig = fixture.list.signature_hex.clone();
    let mut flipped = genuine_sig.clone();
    let last = flipped.pop().unwrap();
    flipped.push(if last == '0' { '1' } else { '0' });

    for signature_hex in [
        String::new(),
        "zz".to_string(),
        "abc".to_string(), // odd length
        genuine_sig[..genuine_sig.len() / 2].to_string(),
        flipped,
    ] {
        let mut tampered_list = fixture.list.clone();
        tampered_list.signature_hex = signature_hex;
        assert_refused_unchanged(&mut book, tampered_list, PHONE, None);
    }
    assert!(!book.is_linked());

    // A pinned key whose bytes are not a hybrid verifying
    // key fails closed instead of panicking or adopting.
    let mut corrupt_pin = LinkedDeviceBook::new_secondary(
        fixture.tablet(),
        PHONE,
        Some(PublicIdentity {
            signing_public: vec![7_u8; 8],
            kem_public: Vec::new(),
        }),
        1_400,
    );
    assert_refused_unchanged(&mut corrupt_pin, fixture.list.clone(), PHONE, None);
    assert!(!corrupt_pin.is_linked());
}

#[test]
fn stale_and_equal_seq_lists_are_refused_after_adoption() {
    let fixture = linked_fixture();
    let mut book = fixture.adopted_secondary();
    assert_eq!(book.list.seq, 2);

    // Equal seq, genuinely signed, different membership:
    // replaying a same-version snapshot must not swap the
    // roster under the held version.
    let equal = SignedDeviceList::sign(
        &fixture.primary,
        2,
        vec![
            fixture.phone(),
            fixture.tablet(),
            device(EVIL, false, &fixture.attacker.fingerprint()),
        ],
    );
    assert_refused_unchanged(&mut book, equal, PHONE, None);
    // Lower seq and seq 0, both genuinely signed.
    for seq in [1_u64, 0] {
        let stale = SignedDeviceList::sign(
            &fixture.primary,
            seq,
            vec![fixture.phone(), fixture.tablet()],
        );
        assert_refused_unchanged(&mut book, stale, PHONE, None);
    }
    assert_eq!(book.own_other_device_ids(), vec![PHONE.to_string()]);

    // Positive control: a genuinely newer list still adopts,
    // so the seq gate is a floor, not a brick.
    let newer =
        SignedDeviceList::sign(&fixture.primary, 3, vec![fixture.phone(), fixture.tablet()]);
    assert!(book.adopt_primary_list(newer, PHONE, None));
    assert_eq!(book.list.seq, 3);
}

#[test]
fn first_adoption_must_name_this_device_as_secondary_from_the_primary() {
    let fixture = linked_fixture();
    let mut book = fixture.secondary_book();

    // Approval never happened for us: a genuine list that
    // does not name this device is not a first adoption.
    let not_us = SignedDeviceList::sign(
        &fixture.primary,
        5,
        vec![
            fixture.phone(),
            device(EVIL, false, &fixture.attacker.fingerprint()),
        ],
    );
    assert_refused_unchanged(&mut book, not_us, PHONE, None);

    // We are named, but as the primary, while the phone is
    // demoted: the list's primary is not our primary.
    let swapped_roles = SignedDeviceList::sign(
        &fixture.primary,
        5,
        vec![
            device(PHONE, false, &fixture.primary.fingerprint()),
            device(TABLET, true, &fixture.secondary.fingerprint()),
        ],
    );
    assert_refused_unchanged(&mut book, swapped_roles, PHONE, None);

    // Genuine list, wrong authenticated sender (a sibling or
    // a stranger relaying it is not the primary).
    assert_refused_unchanged(&mut book, fixture.list.clone(), EVIL, None);
    assert_refused_unchanged(&mut book, fixture.list.clone(), TABLET, None);
    assert!(!book.is_linked());
    assert_eq!(book.own_other_device_ids(), [] as [String; 0]);
}

#[test]
fn signed_but_insane_lists_are_refused() {
    let fixture = linked_fixture();
    let phone = fixture.phone();
    let tablet = fixture.tablet();
    let mut oversized_name = tablet.clone();
    oversized_name.name = "x".repeat(129);
    let mut oversized_platform = tablet.clone();
    oversized_platform.platform = "x".repeat(65);
    let mut oversized_id = tablet.clone();
    oversized_id.device_id = "x".repeat(129);
    let mut short_fingerprint = tablet.clone();
    short_fingerprint.fingerprint = "ab".repeat(31) + "a"; // 63 hex
    let mut non_hex_fingerprint = tablet.clone();
    non_hex_fingerprint.fingerprint = "g".repeat(64);

    // Every case is genuinely signed by the primary at a
    // newer seq: shape sanity is a gate of its own, so a
    // signed-but-hostile list cannot plant itself.
    let cases: Vec<Vec<DeviceRecord>> = vec![
        Vec::new(),
        vec![phone.clone(), device(EVIL, true, "")], // two primaries
        vec![
            device(PHONE, false, &fixture.primary.fingerprint()),
            tablet.clone(),
        ], // zero primaries
        vec![phone.clone(), tablet.clone(), tablet.clone()], // duplicate id
        vec![phone.clone(), device("", false, "")],  // empty id
        vec![phone.clone(), oversized_name],
        vec![phone.clone(), oversized_platform],
        vec![phone.clone(), oversized_id],
        vec![phone.clone(), short_fingerprint],
        vec![phone, non_hex_fingerprint],
    ];
    for devices in cases {
        let list = SignedDeviceList::sign(&fixture.primary, 5, devices);
        let mut book = fixture.secondary_book();
        assert_refused_unchanged(&mut book, list, PHONE, None);
        assert!(!book.is_linked());
    }
}

#[test]
fn fingerprint_binding_tampering_is_refused() {
    let fixture = linked_fixture();
    // The genuine list binds each device to its own identity
    // fingerprint under the V3 signature.
    assert_eq!(
        fixture.list.devices[1].fingerprint,
        fixture.secondary.fingerprint()
    );

    let attacker_fp = fixture.attacker.fingerprint();
    let mut variants: Vec<SignedDeviceList> = Vec::new();
    // Rebind the tablet to the attacker's announcement.
    let mut rebound_tablet = fixture.list.clone();
    rebound_tablet.devices[1]
        .fingerprint
        .clone_from(&attacker_fp);
    variants.push(rebound_tablet);
    // Rebind the primary to the attacker's announcement.
    let mut rebound_phone = fixture.list.clone();
    rebound_phone.devices[0]
        .fingerprint
        .clone_from(&attacker_fp);
    variants.push(rebound_phone);
    // Swap the two fingerprints between the records.
    let mut swapped = fixture.list.clone();
    let phone_fp = swapped.devices[0].fingerprint.clone();
    swapped.devices[0].fingerprint = swapped.devices[1].fingerprint.clone();
    swapped.devices[1].fingerprint = phone_fp;
    variants.push(swapped);
    // Strip the binding entirely (silent downgrade to
    // "no announcement") on one device, then on both.
    let mut stripped_tablet = fixture.list.clone();
    stripped_tablet.devices[1].fingerprint.clear();
    variants.push(stripped_tablet);
    let mut stripped_both = fixture.list.clone();
    for record in &mut stripped_both.devices {
        record.fingerprint.clear();
    }
    variants.push(stripped_both);

    for list in variants {
        // Still structurally sane: only the V3 fingerprint
        // binding can be what refuses it.
        assert!(list.is_sane());
        let mut book = fixture.secondary_book();
        assert_refused_unchanged(&mut book, list, PHONE, None);
        assert!(!book.is_linked());
    }

    // Positive control: the untouched list adopts.
    let mut book = fixture.secondary_book();
    assert!(book.adopt_primary_list(fixture.list.clone(), PHONE, None));
}

#[test]
fn revoked_secondary_cannot_rejoin_by_replay_or_forgery() {
    let mut fixture = linked_fixture();
    let mut book = fixture.adopted_secondary();

    // Primary revokes us: newer list without the tablet is
    // adopted, and sync trust ends.
    let revoked = fixture
        .primary_book
        .unlink(&fixture.primary, TABLET)
        .unwrap();
    assert_eq!(revoked.seq, 3);
    assert!(book.adopt_primary_list(revoked, PHONE, None));
    assert!(book.is_revoked());
    assert!(!book.is_linked());
    assert_eq!(book.own_other_device_ids(), [] as [String; 0]);

    // Re-join by replaying the pre-revocation snapshot that
    // still names us: stale seq, refused, still revoked.
    assert_refused_unchanged(&mut book, fixture.list.clone(), PHONE, None);
    assert!(book.is_revoked());

    // Re-join by forgery: attacker-signed newer list that
    // re-adds us (and itself).
    let forged = SignedDeviceList::sign(
        &fixture.attacker,
        99,
        vec![
            fixture.phone(),
            fixture.tablet(),
            device(EVIL, false, &fixture.attacker.fingerprint()),
        ],
    );
    assert_refused_unchanged(&mut book, forged, PHONE, None);
    assert!(book.is_revoked());

    // A genuine re-approval relayed by a stranger is not
    // the primary re-admitting us.
    let readmitted =
        SignedDeviceList::sign(&fixture.primary, 4, vec![fixture.phone(), fixture.tablet()]);
    assert_refused_unchanged(&mut book, readmitted.clone(), EVIL, None);
    assert!(book.is_revoked());

    // Positive control: the same list from the primary
    // itself is a real re-join and adopts.
    assert!(book.adopt_primary_list(readmitted, PHONE, None));
    assert!(book.is_linked());
    assert_eq!(book.own_other_device_ids(), vec![PHONE.to_string()]);
}

#[test]
fn primary_book_cannot_adopt_a_remote_list_or_be_demoted() {
    let fixture = linked_fixture();
    let mut book = fixture.primary_book.clone();
    assert!(book.is_primary());

    // Attacker list claiming our identity, offered with the
    // attacker's key as "exchanged": a primary never adopts.
    let forged = SignedDeviceList::sign(
        &fixture.attacker,
        99,
        vec![
            device(PHONE, true, &fixture.attacker.fingerprint()),
            device(EVIL, false, &fixture.attacker.fingerprint()),
        ],
    );
    let attacker_public = fixture.attacker.to_public_identity();
    assert_refused_unchanged(&mut book, forged, PHONE, Some(&attacker_public));

    // Even a genuine newer list is not adopted through the
    // secondary path; the primary's own list only moves by
    // its own signature.
    let genuine_newer = SignedDeviceList::sign(
        &fixture.primary,
        99,
        vec![fixture.phone(), fixture.tablet()],
    );
    assert_refused_unchanged(&mut book, genuine_newer, PHONE, None);
    assert!(book.is_primary());
    assert_eq!(book.list.seq, 2);
    // Still able to act as primary afterwards.
    book.begin_link("87654321", 2_000).unwrap();
}

#[test]
fn already_linked_device_cannot_present_a_link_code_again() {
    let fixture = linked_fixture();
    let mut book = fixture.primary_book.clone();
    book.begin_link("87654321", 2_000).unwrap();
    let code_hash = blake3_hex(b"87654321");

    // Re-join guard, primary side: the already-linked tablet
    // (and the primary itself) cannot park for re-approval,
    // so a second approval cannot duplicate or rebind them.
    assert_eq!(
        book.present_code(fixture.tablet(), &code_hash, 2_100),
        Err(LinkRefusal::AlreadyLinked)
    );
    assert_eq!(
        book.present_code(fixture.phone(), &code_hash, 2_100),
        Err(LinkRefusal::AlreadyLinked)
    );
    assert_eq!(book.list, fixture.list);
    // Nothing was parked by either attempt.
    assert_eq!(
        book.approve_link(&fixture.primary, 2_200),
        Err(LinkRefusal::NothingToApprove)
    );
}

#[test]
fn corrupt_book_json_fails_closed_without_materialising_a_book() {
    let fixture = linked_fixture();
    let book = fixture.adopted_secondary();
    let valid = serde_json::to_string(&book).unwrap();
    // Positive control: the untouched book round-trips.
    let round_tripped: LinkedDeviceBook = serde_json::from_str(&valid).unwrap();
    assert_eq!(round_tripped, book);

    let value: serde_json::Value = serde_json::from_str(&valid).unwrap();
    let mut variants: Vec<String> = vec![
        "not json".to_string(),
        String::new(),
        "{}".to_string(), // no list at all
        valid[..valid.len() / 2].to_string(),
    ];
    // Type/shape corruption inside an otherwise valid book.
    let mut seq_as_string = value.clone();
    seq_as_string["list"]["seq"] = serde_json::json!("2");
    variants.push(seq_as_string.to_string());
    let mut devices_as_string = value.clone();
    devices_as_string["list"]["devices"] = serde_json::json!(TABLET);
    variants.push(devices_as_string.to_string());
    let mut unknown_role = value.clone();
    unknown_role["role"] = serde_json::json!({"role": "superuser"});
    variants.push(unknown_role.to_string());
    // Truncated pinned primary key: the public-identity
    // deserialiser validates key shapes, so this cannot
    // load as a book pinned to a garbage key.
    let mut truncated_pin = value;
    truncated_pin["role"]["primary_public"]["signing_public"] = serde_json::json!([1, 2, 3]);
    variants.push(truncated_pin.to_string());

    for corrupt in variants {
        assert!(
            serde_json::from_str::<LinkedDeviceBook>(&corrupt).is_err(),
            "corrupt book must not load: {corrupt}"
        );
    }
}

#[test]
fn snapshot_replay_of_old_device_list_frame_is_refused() {
    let fixture = linked_fixture();
    let mut book = fixture.adopted_secondary();

    // Advance to seq 3 (rename), as a bundle snapshot would
    // deliver after a fresh link.
    let mut renamed_tablet = fixture.tablet();
    renamed_tablet.name = "Kitchen tablet".to_string();
    let seq3 = SignedDeviceList::sign(&fixture.primary, 3, vec![fixture.phone(), renamed_tablet]);
    assert!(book.adopt_primary_list(seq3.clone(), PHONE, None));

    // Replay the seq-2 snapshot through the actual sync
    // frame framing: refused, held list untouched.
    for replay in [fixture.list.clone(), seq3] {
        let frame = LinkedDeviceFrame::DeviceList { list: replay };
        let custom = frame.to_custom_frame().unwrap();
        let parsed = LinkedDeviceFrame::from_custom_frame(&custom).unwrap();
        // Match by reference and clone the list out:
        // `LinkedDeviceFrame` implements `Drop` (it zeroizes
        // sync bodies), so moving a field out of it is E0509.
        let LinkedDeviceFrame::DeviceList { list } = &parsed else {
            panic!("frame variant changed in round-trip");
        };
        assert_refused_unchanged(&mut book, list.clone(), PHONE, None);
    }
    assert_eq!(book.list.seq, 3);
    assert_eq!(book.list.devices[1].name, "Kitchen tablet");
}

#[test]
fn stale_snapshot_registers_do_not_roll_back_adopted_state() {
    // Metadata snapshot (bundle domain): newer registers
    // land, an older snapshot replay changes nothing, and a
    // non-allowlisted key is refused even when newer.
    let register = |key: &str, value: &str, updated_millis: u64| MetadataRegister {
        key: key.to_string(),
        value: value.to_string(),
        updated_millis,
        origin_device: PHONE.to_string(),
    };
    let mut metadata = MetadataBook::default();
    for entry in [
        register("profile.display_name", "New name", 20),
        register("settings.theme", "dark", 20),
    ] {
        assert!(metadata.apply(entry));
    }
    for entry in [
        register("profile.display_name", "Old name", 10),
        register("settings.theme", "light", 10),
        register("turn_credential", "secret", 99),
    ] {
        assert!(!metadata.apply(entry));
    }
    assert_eq!(metadata.get("profile.display_name"), Some("New name"));
    assert_eq!(metadata.get("settings.theme"), Some("dark"));
    assert_eq!(metadata.get("turn_credential"), None);

    // Conversation-info snapshot: older replay and invalid
    // newer entries both leave the held roster/title alone.
    let info = |title: &str, kind: &str, updated_millis: u64| ConversationInfoSync {
        conversation_id: "g1".to_string(),
        kind: kind.to_string(),
        title: title.to_string(),
        members: vec!["a".to_string(), "b".to_string()],
        admins: vec!["a".to_string()],
        owner_id: Some("a".to_string()),
        invite: None,
        updated_millis,
        deleted: false,
    };
    let mut held: BTreeMap<String, ConversationInfoSync> = BTreeMap::new();
    assert_eq!(
        merge_conversation_infos(&mut held, vec![info("New", "group", 20)]).len(),
        1
    );
    assert_eq!(
        merge_conversation_infos(&mut held, vec![info("Old", "group", 10)]),
        [] as [aether_messaging::linked_devices::ConversationInfoSync; 0]
    );
    assert_eq!(
        merge_conversation_infos(&mut held, vec![info("Forged", "dm", 30)]),
        [] as [aether_messaging::linked_devices::ConversationInfoSync; 0]
    );
    assert_eq!(held["g1"].title, "New");

    // Contact tombstone replay: an older tombstone does not
    // move the deletion time backwards, and a stale entry
    // cannot revive a deleted contact.
    let mut tombstones = ContactTombstones::default();
    assert!(tombstones.apply("bob", 100));
    assert!(!tombstones.apply("bob", 50));
    assert!(tombstones.suppresses("bob", 90));
    assert!(!tombstones.revive_if_newer("bob", 90));
    assert!(tombstones.suppresses("bob", 90));
}
