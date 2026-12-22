//! V8 DAG checkpoint forgery negatives, black-box over the
//! public API only (`aether_messaging::conversation_dag`).
//!
//! The attack: an empty (pruned/cloning) replica is offered a
//! checkpoint commit whose snapshot claims the signer is
//! Owner/Admin of a fabricated roster. The snapshot cannot
//! certify its own signer — adoption requires the caller to
//! supply an expected admin set (trust anchor) verified
//! outside the snapshot, and the signer must be in it.
//! Without that, or with an anchor naming someone else, the
//! checkpoint must be rejected and the DAG left empty.
//!
//! The resolver below *does* know mallory's key: knowing who
//! signed is not knowing they are an admin of this
//! conversation. That distinction is the whole test.

use std::collections::{BTreeMap, BTreeSet};

use aether_crypto::{HybridSigningKeypair, HybridVerifyingKey};
use aether_messaging::conversation_dag::{
    Commit, ConversationDag, ConversationMode, DagEvent, DagRole, DagState, InsertOutcome,
    PermissionTable, state_hash,
};

const OWNER: &str = "owner";
const MALLORY: &str = "mallory";
const VICTIM: &str = "victim";

struct Peer {
    id: &'static str,
    keypair: HybridSigningKeypair,
}

fn peers() -> Vec<Peer> {
    [OWNER, MALLORY, VICTIM]
        .into_iter()
        .map(|id| Peer {
            id,
            keypair: HybridSigningKeypair::generate(),
        })
        .collect()
}

fn keypair<'a>(peers: &'a [Peer], id: &str) -> &'a HybridSigningKeypair {
    &peers
        .iter()
        .find(|peer| peer.id == id)
        .expect("peer exists")
        .keypair
}

fn resolver(peers: &[Peer]) -> impl Fn(&str) -> Option<HybridVerifyingKey> + '_ {
    move |author: &str| {
        peers
            .iter()
            .find(|peer| peer.id == author)
            .map(|peer| peer.keypair.verifying_key())
    }
}

/// A checkpoint commit, signed by `author`, whose snapshot
/// claims exactly `roles`. Conversation/parent ids are
/// well-formed; the snapshot hash is correct; the signature
/// is valid. Only the missing trust anchor can refuse it.
fn checkpoint_claiming(peers: &[Peer], author: &str, roles: &[(&str, DagRole)]) -> Commit {
    let snapshot = DagState {
        title: "fabricated".to_string(),
        roles: roles
            .iter()
            .map(|(peer, role)| ((*peer).to_string(), *role))
            .collect::<BTreeMap<String, DagRole>>(),
        ..DagState::default()
    };
    Commit::sign(
        "a".repeat(64),
        vec!["b".repeat(64)],
        author.to_string(),
        7,
        5_000,
        DagEvent::Checkpoint {
            state_hash: state_hash(&snapshot),
            covered_count: 7,
            snapshot: Box::new(snapshot),
        },
        keypair(peers, author),
    )
}

fn assert_still_empty(dag: &ConversationDag) {
    assert!(dag.is_empty(), "rejected checkpoint stored nothing");
    assert_eq!(dag.conversation_id(), None);
    assert_eq!(
        dag.state().role(MALLORY),
        None,
        "no self-claimed role adopted"
    );
    assert!(dag.state().roles.is_empty(), "no fabricated roster adopted");
}

#[test]
fn self_claimed_owner_checkpoint_rejected_without_expected_admin_set() {
    let peers = peers();
    let forged = checkpoint_claiming(
        &peers,
        MALLORY,
        &[(MALLORY, DagRole::Owner), (VICTIM, DagRole::Member)],
    );

    // Plain insert supplies no expected admin set at all.
    let mut dag = ConversationDag::new();
    assert!(
        dag.insert(forged, &resolver(&peers)).is_err(),
        "snapshot claiming signer is Owner must not self-certify"
    );
    assert_still_empty(&dag);
}

#[test]
fn self_claimed_admin_checkpoint_rejected_with_empty_or_wrong_anchor() {
    let peers = peers();
    let forged = checkpoint_claiming(
        &peers,
        MALLORY,
        &[(OWNER, DagRole::Owner), (MALLORY, DagRole::Admin)],
    );

    // Explicitly empty expected admin set.
    let mut dag = ConversationDag::new();
    assert!(
        dag.insert_with_trust(forged.clone(), &resolver(&peers), &BTreeSet::new())
            .is_err(),
        "empty trust anchor adopts no checkpoint root"
    );
    assert_still_empty(&dag);

    // Expected admin set names the real owner, not mallory.
    let expected: BTreeSet<String> = std::iter::once(OWNER.to_string()).collect();
    let mut dag = ConversationDag::new();
    assert!(
        dag.insert_with_trust(forged.clone(), &resolver(&peers), &expected)
            .is_err(),
        "signer outside the expected admin set is refused"
    );
    assert_still_empty(&dag);

    // Same forgery arriving as a sync page (the clone path).
    let mut dag = ConversationDag::new();
    let report = dag.merge_page(&[forged], &resolver(&peers));
    assert_eq!(report.inserted, 0, "sync page adopts no forged root");
    assert_eq!(report.rejected.len(), 1);
    assert_still_empty(&dag);
}

#[test]
fn trusted_signer_checkpoint_adoption_accepted() {
    // Positive control: the anchor mechanism must still let a
    // legitimately cloning replica adopt a checkpoint signed
    // by an expected admin who is admin-like in the snapshot.
    let peers = peers();
    let checkpoint = checkpoint_claiming(
        &peers,
        OWNER,
        &[(OWNER, DagRole::Owner), (VICTIM, DagRole::Member)],
    );
    let expected: BTreeSet<String> = std::iter::once(OWNER.to_string()).collect();

    let mut dag = ConversationDag::new();
    assert_eq!(
        dag.insert_with_trust(checkpoint, &resolver(&peers), &expected),
        Ok(InsertOutcome::Inserted)
    );
    assert_eq!(dag.conversation_id(), Some("a".repeat(64).as_str()));
    assert_eq!(dag.state().role(OWNER), Some(DagRole::Owner));
    assert_eq!(dag.state().role(VICTIM), Some(DagRole::Member));
}

#[test]
fn trusted_signer_but_not_admin_in_snapshot_rejected() {
    // Both conditions are required: being in the caller's
    // anchor does not rescue a snapshot where the signer is
    // only a member.
    let peers = peers();
    let checkpoint = checkpoint_claiming(
        &peers,
        MALLORY,
        &[(VICTIM, DagRole::Owner), (MALLORY, DagRole::Member)],
    );
    let expected: BTreeSet<String> = std::iter::once(MALLORY.to_string()).collect();

    let mut dag = ConversationDag::new();
    assert!(
        dag.insert_with_trust(checkpoint, &resolver(&peers), &expected)
            .is_err(),
        "signer must also be admin-like in the snapshot"
    );
    assert_still_empty(&dag);
}

#[test]
fn checkpoint_with_ancestry_verified_exactly_not_trusted() {
    // With ancestry present the snapshot is recomputed, never
    // trusted: a re-signed checkpoint with a tampered snapshot
    // is refused, the honest one is accepted.
    let peers = peers();
    let mut dag = ConversationDag::new();
    let genesis = Commit::sign(
        String::new(),
        Vec::new(),
        OWNER.to_string(),
        0,
        1_000,
        DagEvent::Genesis {
            title: "family".to_string(),
            mode: ConversationMode::AdminInvites,
            permissions: PermissionTable::default(),
        },
        keypair(&peers, OWNER),
    );
    assert_eq!(
        dag.insert(genesis, &resolver(&peers)),
        Ok(InsertOutcome::Inserted)
    );

    let mut forged = dag.make_checkpoint(OWNER.to_string(), String::new(), 4_000, &|bytes| {
        keypair(&peers, OWNER).sign(bytes)
    });
    if let DagEvent::Checkpoint { snapshot, .. } = &mut forged.event {
        snapshot.title = "forged".to_string();
        snapshot.roles.insert(MALLORY.to_string(), DagRole::Owner);
    }
    // Re-sign so only exact snapshot verification can catch it.
    let forged = Commit::sign(
        forged.conversation_id.clone(),
        forged.parents.clone(),
        forged.author.clone(),
        forged.lamport,
        forged.wall_millis,
        forged.event.clone(),
        keypair(&peers, OWNER),
    );
    assert!(
        dag.insert(forged, &resolver(&peers)).is_err(),
        "tampered snapshot refused despite valid owner signature"
    );
    assert_eq!(dag.len(), 1, "only genesis held");
    assert_eq!(dag.state().role(MALLORY), None);

    let honest = dag.make_checkpoint(OWNER.to_string(), String::new(), 4_100, &|bytes| {
        keypair(&peers, OWNER).sign(bytes)
    });
    assert_eq!(
        dag.insert(honest, &resolver(&peers)),
        Ok(InsertOutcome::Inserted)
    );
    assert_eq!(dag.state().role(OWNER), Some(DagRole::Owner));
}
